"""The few AWS calls for the extra server, made with a role that can touch nothing else."""
import json
import re
from decimal import Decimal, InvalidOperation
from xml.etree import ElementTree

from automatic_capacity_worker import LaunchRefused
from aws_guard import GuardDenied
from aws_transport import GuardedTransport, READ_ACTION, aws_error_code

SLOT_TAG, ATTEMPT_TAG = "PaperplanesElasticSlot", "PaperplanesElasticAttempt"
OPERATIONS = {"DescribeInstances", "DescribeVolumes", "RunInstances", "TerminateInstances"}
LAUNCH_FIELD = re.compile(r"Action|Version|ClientToken|MinCount|MaxCount|LaunchTemplate\.(LaunchTemplateId|Version)|TagSpecification\.\d+\..+")
NOT_TERMINATED = ("pending", "running", "stopping", "stopped", "shutting-down")
# Answers that settle a launch. Anything else leaves open whether a server started.
REFUSALS = {
    "InsufficientInstanceCapacity": "no_capacity", "InsufficientHostCapacity": "no_capacity",
    "Unsupported": "not_offered", "VcpuLimitExceeded": "quota_reached", "InstanceLimitExceeded": "quota_reached",
    "MaxSpotInstanceCountExceeded": "quota_reached", "InvalidNetworkInterface.InUse": "slot_in_use",
    "UnauthorizedOperation": "not_allowed", "AuthFailure": "not_allowed", "OptInRequired": "not_allowed",
    "PendingVerification": "not_allowed",
}


class SlotTransport(GuardedTransport):
    """Signs, audits and rate limits like every other call, but knows only the four calls for the slot."""

    def authorize(self, service, operation, parameters, headers, body, *, dry_run=False):
        if service != "ec2" or operation not in OPERATIONS:
            raise GuardDenied("operation", "This AWS operation is outside the extra server's allowlist.")
        if operation == "RunInstances" and (parameters.get("MinCount"), parameters.get("MaxCount")) != ("1", "1"):
            raise GuardDenied("host_count", "Only one extra server can start.")
        # AWS has no permission that stops another startup script. Only this check does, so a manager that somebody
        # took over could still change it. The role's own permissions hold in that case too.
        if operation == "RunInstances" and not all(map(LAUNCH_FIELD.fullmatch, parameters)):
            raise GuardDenied("launch_field", "An extra server starts exactly as its launch template describes it.")
        if not READ_ACTION.match(operation):
            self.consume_mutation()

    def price(self, instance_type):
        """Today's On-Demand list price in micros per hour."""
        fields = {"instanceType": instance_type, "regionCode": self.region, "operatingSystem": "Linux",
                  "tenancy": "Shared", "preInstalledSw": "NA", "capacitystatus": "Used", "marketoption": "OnDemand"}
        body = json.dumps({"ServiceCode": "AmazonEC2", "FormatVersion": "aws_v1", "MaxResults": 10, "Filters": [
            {"Type": "TERM_MATCH", "Field": field, "Value": value} for field, value in fields.items()]}).encode()
        status, _, reply = self.forward("pricing", "GetProducts", self.role_credentials(), "POST", "/", {
            "content-type": "application/x-amz-json-1.1", "x-amz-target": "AWSPriceListService.GetProducts"}, body)
        if status != 200:
            raise OSError("AWS did not return a price")
        answer = json.loads(reply)
        if answer.get("NextToken"):
            raise ValueError("AWS returned more prices than expected")
        prices = [Decimal(dimension["pricePerUnit"]["USD"])
                  for product in map(json.loads, answer["PriceList"])
                  for term in product["terms"]["OnDemand"].values()
                  for dimension in term["priceDimensions"].values()]
        if not prices or max(prices) <= 0:
            raise ValueError("AWS returned no price for this server type")
        return int((max(prices) * 1_000_000).to_integral_value())


def filters(search):
    result = {}
    for index, (name, items) in enumerate(search.items(), 1):
        result[f"Filter.{index}.Name"] = name
        result |= {f"Filter.{index}.Value.{number}": item for number, item in enumerate(items, 1)}
    return result


class Slot:
    """What `Worker` needs from AWS. `tags` mark every server and disk of this setup's slot."""

    def __init__(self, transport, *, interface_id, tags):
        self.transport, self.interface_id, self.tags = transport, interface_id, tags

    def call(self, operation, **parameters):
        status, document = self.transport.query("ec2", operation, "2016-11-15", **parameters)
        for element in document.iter():
            element.tag = element.tag.split("}")[-1]
        if status != 200:
            error = OSError(f"AWS did not accept {operation}")
            error.status, error.code = status, aws_error_code("ec2", {}, ElementTree.tostring(document))
            raise error
        return document

    def pages(self, operation, path, search):
        following = {}
        for _ in range(20):
            document = self.call(operation, **search, **following)
            yield from document.findall(path)
            token = document.findtext("nextToken")
            if not token:
                return
            following = {"NextToken": token}
        raise OSError("AWS returned too many pages")

    def servers(self, *searches):
        found = {}
        for search in searches:
            for item in self.pages("DescribeInstances", "reservationSet/item/instancesSet/item", filters(search)):
                found[item.findtext("instanceId")] = self.server(item)
        return [found[name] for name in sorted(found)]

    @staticmethod
    def server(item):
        tags = {tag.findtext("key"): tag.findtext("value") for tag in item.findall("tagSet/item")}
        interface = next((entry.findtext("networkInterfaceId") for entry in item.findall("networkInterfaceSet/item")
                          if entry.findtext("attachment/deviceIndex") == "0"), None)
        return {"id": item.findtext("instanceId"), "state": item.findtext("instanceState/name"),
                # A server that ended can lose its tags before it leaves the list.
                "attempt": tags.get(ATTEMPT_TAG) or item.findtext("clientToken") or None,
                "instance_type": item.findtext("instanceType"), "interface_id": interface,
                "volumes": [volume.text for volume in item.findall("blockDeviceMapping/item/ebs/volumeId")]}

    def occupants(self):
        states = {"instance-state-name": NOT_TERMINATED}
        return self.servers({"network-interface.network-interface-id": [self.interface_id], **states},
                            {f"tag:{SLOT_TAG}": [self.tags[SLOT_TAG]], **states})

    def find(self, request, instance_id):
        searches = [{"client-token": [request["client_token"]]}, {f"tag:{ATTEMPT_TAG}": [request["client_token"]]}]
        return self.servers(*searches, *([{"instance-id": [instance_id]}] if instance_id else []))

    def launch(self, request):
        try:
            price = self.transport.price(request["instance_type"])
        except (OSError, ValueError, KeyError, TypeError, InvalidOperation) as error:
            # Nothing was sent to EC2, so this launch is settled.
            raise LaunchRefused("price_unknown") from error
        if price > request["compute_micros_per_hour"]:
            raise LaunchRefused("price_higher")
        tags = {**self.tags, **request["tags"]}
        parameters = {"ClientToken": request["client_token"], "MinCount": "1", "MaxCount": "1",
                      "LaunchTemplate.LaunchTemplateId": request["template_id"],
                      "LaunchTemplate.Version": request["template_version"]}
        for index, resource in enumerate(("instance", "volume"), 1):
            parameters[f"TagSpecification.{index}.ResourceType"] = resource
            for number, (key, value) in enumerate(sorted(tags.items()), 1):
                parameters |= {f"TagSpecification.{index}.Tag.{number}.Key": key,
                               f"TagSpecification.{index}.Tag.{number}.Value": value}
        try:
            document = self.call("RunInstances", **parameters)
        except OSError as error:
            code = getattr(error, "code", "")
            if code in REFUSALS:
                raise LaunchRefused(REFUSALS[code]) from error
            # Other refusals of the request itself. A reused token can mean that an earlier request worked.
            if re.match(r"Invalid|Missing|Malformed|Unknown", code) and getattr(error, "status", 500) < 500:
                raise LaunchRefused("refused_by_aws") from error
            raise
        servers = [self.server(item) for item in document.findall("instancesSet/item")]
        if len(servers) != 1 or not servers[0]["id"]:
            # A server may be running. The next step looks for it, and nothing here says that it failed.
            raise OSError("AWS accepted the launch but did not say which server started")
        return servers[0]

    def terminate(self, instance_id):
        try:
            self.call("TerminateInstances", **{"InstanceId.1": instance_id})
        except OSError as error:
            # The next look decides whether it is gone.
            if getattr(error, "code", "") != "InvalidInstanceID.NotFound":
                raise

    def leftover(self, request, volume_ids):
        searches = [{f"tag:{ATTEMPT_TAG}": [request["client_token"]]}, *([{"volume-id": volume_ids}] if volume_ids else [])]
        return sorted({item.findtext("volumeId") for search in searches
                       for item in self.pages("DescribeVolumes", "volumeSet/item", filters(search))})


def open_slot(gate, private):
    """`gate` is the manager's own reviewed settings. `extra_server` in it turns this part on."""
    extra = gate["extra_server"]
    # Only this transport knows the role. Terraform and the other tools cannot ask for it.
    gate = {**gate, "authority": {"extra": {"role_arn": extra["role_arn"]}}}
    transport = SlotTransport(gate, private, "extra", "automatic-capacity", "ppr-extra-server")
    # Enrollment checks the same tags as on the main server.
    return Slot(transport, interface_id=extra["interface_id"],
                tags={**gate["aws_guard"]["required_tags"], SLOT_TAG: gate["deployment"]["name"]})
