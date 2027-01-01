"""The replies follow the EC2 and price list formats. The real calls are checked in AWS, see AUTOMATIC-CAPACITY.md."""
import json
from pathlib import Path
import tempfile
import unittest
from urllib.parse import parse_qsl

from automatic_capacity_aws import REFUSALS, open_slot
from automatic_capacity_worker import LaunchRefused
from aws_guard import GuardDenied

NAME, ENI = "ppr-example", "eni-00000000000000001"
TOKEN = "30100000-0000-4000-8000-000000000009"
REQUEST = {"client_token": TOKEN, "template_id": "lt-00000000000000001", "template_version": "3",
           "region": "us-east-2", "instance_type": "c8i.2xlarge", "interface_id": ENI,
           "compute_micros_per_hour": 374_840,
           "tags": {"PaperplanesElasticAttempt": TOKEN, "PaperplanesLeaseDeadline": "2027-01-01T23:45:00Z",
                    "PaperplanesStopAt": "2027-01-01T23:55:00Z"}}
TAGS = {"PaperplanesDeployment": NAME, "Name": NAME, "ppr.owner": "example"}
GATE = {"deployment": {"name": NAME, "account_id": "123456789012", "region": "us-east-2"},
        "aws_guard": {"log_group": "/example/audit", "mutations_per_minute": 300, "required_tags": TAGS},
        "authority": {"apply": {"role_arn": "arn:aws:iam::123456789012:role/apply"}},
        "extra_server": {"role_arn": "arn:aws:iam::123456789012:role/extra", "interface_id": ENI}}


def instance(number, *, state="running", attempt=TOKEN, token=TOKEN, interface=ENI):
    tag = f"<tagSet><item><key>PaperplanesElasticAttempt</key><value>{attempt}</value></item></tagSet>" if attempt else ""
    network = (f"<networkInterfaceSet><item><networkInterfaceId>{interface}</networkInterfaceId><attachment>"
               "<deviceIndex>0</deviceIndex></attachment></item></networkInterfaceSet>") if interface else ""
    return (f"<item><instanceId>i-{number:017x}</instanceId><instanceState><name>{state}</name></instanceState>"
            f"<clientToken>{token}</clientToken><instanceType>c8i.2xlarge</instanceType>{tag}{network}"
            f"<blockDeviceMapping><item><ebs><volumeId>vol-{number:017x}</volumeId></ebs></item></blockDeviceMapping></item>")


def described(*instances, following=""):
    items = "".join(f"<item><instancesSet>{item}</instancesSet></item>" for item in instances)
    return (f'<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><reservationSet>{items}'
            f"</reservationSet><nextToken>{following}</nextToken></DescribeInstancesResponse>")


def refused(code, status=400):
    return status, f"<Response><Errors><Error><Code>{code}</Code><Message>x</Message></Error></Errors></Response>"


class SlotTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.calls, self.replies, self.price, self.more = [], {}, "0.3748400000", {}
        self.slot = open_slot(GATE, Path(folder.name))
        transport = self.slot.transport
        transport.upstream, transport.credential_source = self.aws, lambda: {"AccessKeyId": "manager"}
        transport.guard.deliver = lambda records: self.calls.extend(("audit", item["op"], item["phase"]) for item in records)

    def aws(self, service, region, credentials, method, target, headers, body):
        if service == "pricing":
            self.calls.append(("pricing", json.loads(body)))
            products = [json.dumps({"terms": {"OnDemand": {"a": {"priceDimensions": {"b": {
                "pricePerUnit": {"USD": self.price}}}}}}})] if self.price else []
            return 200, {}, json.dumps({"PriceList": products, **self.more}).encode()
        fields = dict(parse_qsl(body.decode()))
        operation = fields.pop("Action")
        self.calls.append((operation, fields, credentials["AccessKeyId"]))
        if operation == "AssumeRole":
            return 200, {}, (b'<R xmlns="x"><Credentials><AccessKeyId>extra</AccessKeyId><SecretAccessKey>s</SecretAccessKey>'
                             b"<SessionToken>t</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></R>")
        reply = self.replies[operation]
        reply = reply.pop(0) if isinstance(reply, list) else reply
        if isinstance(reply, Exception):
            raise reply
        status, text = reply if isinstance(reply, tuple) else (200, reply)
        return status, {}, text.encode()

    def sent(self, operation):
        return [call[1] for call in self.calls if call[0] == operation]

    def test_a_launch_uses_the_template_the_token_and_every_tag(self):
        self.replies["RunInstances"] = ("<RunInstancesResponse><instancesSet>" + instance(1, state="pending")
                                        + "</instancesSet></RunInstancesResponse>")
        self.assertEqual(self.slot.launch(REQUEST), {
            "id": "i-00000000000000001", "state": "pending", "attempt": TOKEN, "instance_type": "c8i.2xlarge",
            "interface_id": ENI, "volumes": ["vol-00000000000000001"]})
        sent, = self.sent("RunInstances")
        self.assertEqual({key: value for key, value in sent.items() if not key.startswith("TagSpecification")}, {
            "Version": "2016-11-15", "ClientToken": TOKEN, "MinCount": "1", "MaxCount": "1",
            "LaunchTemplate.LaunchTemplateId": "lt-00000000000000001", "LaunchTemplate.Version": "3"})
        for index, kind in ((1, "instance"), (2, "volume")):
            prefix = f"TagSpecification.{index}."
            self.assertEqual(sent[prefix + "ResourceType"], kind)
            self.assertEqual({sent[f"{prefix}Tag.{number}.Key"]: sent[f"{prefix}Tag.{number}.Value"] for number in range(1, 8)},
                             {**TAGS, "PaperplanesElasticSlot": NAME, **REQUEST["tags"]})
        role, = self.sent("AssumeRole")
        self.assertEqual(role["RoleArn"], GATE["extra_server"]["role_arn"])
        # The audit log has the intent before AWS gets the request.
        order = [call[0] if call[0] != "audit" else call[1:] for call in self.calls]
        self.assertLess(order.index(("ec2:RunInstances", "intent")), order.index("RunInstances"))

    def test_a_higher_or_missing_price_stops_the_launch(self):
        for price, reason in (("0.3748410000", "price_higher"), (None, "price_unknown"), ("0", "price_unknown")):
            self.price = price
            with self.assertRaisesRegex(LaunchRefused, reason):
                self.slot.launch(REQUEST)
        # A second page could hold a higher price.
        self.price, self.more = "0.3748400000", {"NextToken": "more"}
        with self.assertRaisesRegex(LaunchRefused, "price_unknown"):
            self.slot.launch(REQUEST)
        self.assertEqual(self.sent("RunInstances"), [])

    def test_only_a_clear_refusal_settles_a_launch(self):
        for code, reason in {**REFUSALS, "InvalidLaunchTemplateId.NotFound": "refused_by_aws"}.items():
            self.replies["RunInstances"] = refused(code, 500 if code.startswith("Insufficient") else 400)
            with self.assertRaisesRegex(LaunchRefused, f"^{reason}$"):
                self.slot.launch(REQUEST)
        for reply in (refused("InternalError", 500), refused("Unavailable", 503), refused("RequestLimitExceeded", 503),
                      refused("IdempotentParameterMismatch"), refused("InvalidSomething", 500), refused("SomethingNew"),
                      TimeoutError("lost"), (200, "cut off"),
                      "<RunInstancesResponse/>", "<RunInstancesResponse><instancesSet><item/></instancesSet></RunInstancesResponse>"):
            self.replies["RunInstances"] = reply
            with self.subTest(reply=reply), self.assertRaises((OSError, GuardDenied)):
                self.slot.launch(REQUEST)

    def test_occupants_come_from_the_interface_and_from_the_tag(self):
        self.replies["DescribeInstances"] = [
            described(instance(1), following="more"), described(),
            described(instance(1), instance(2, attempt=None, token="other", interface="eni-0000000000000000f"))]
        self.assertEqual([(server["id"][-1], server["attempt"], server["interface_id"]) for server in self.slot.occupants()],
                         [("1", TOKEN, ENI), ("2", "other", "eni-0000000000000000f")])
        first, second, third = self.sent("DescribeInstances")
        self.assertEqual((first["Filter.1.Name"], first["Filter.1.Value.1"]), ("network-interface.network-interface-id", ENI))
        self.assertEqual(second["NextToken"], "more")
        self.assertEqual((third["Filter.1.Name"], third["Filter.1.Value.1"]), ("tag:PaperplanesElasticSlot", NAME))
        for search in (first, third):
            self.assertEqual({search[f"Filter.2.Value.{number}"] for number in range(1, 6)},
                             {"pending", "running", "stopping", "stopped", "shutting-down"})

    def test_a_server_is_found_after_it_lost_its_tags_and_interface(self):
        gone = instance(1, state="terminated", attempt=None, interface=None)
        self.replies["DescribeInstances"] = [described(gone), described(), described(gone)]
        server, = self.slot.find(REQUEST, "i-00000000000000001")
        self.assertEqual((server["state"], server["attempt"], server["interface_id"]), ("terminated", TOKEN, None))
        self.assertEqual([search["Filter.1.Name"] for search in self.sent("DescribeInstances")],
                         ["client-token", "tag:PaperplanesElasticAttempt", "instance-id"])
        self.replies["DescribeInstances"] = refused("RequestLimitExceeded", 503)
        with self.assertRaises(OSError):
            self.slot.find(REQUEST, None)

    def test_the_end_and_its_disks(self):
        self.replies["TerminateInstances"] = [
            "<TerminateInstancesResponse/>", refused("InvalidInstanceID.NotFound"), refused("UnauthorizedOperation", 403)]
        self.slot.terminate("i-00000000000000001")
        self.slot.terminate("i-00000000000000001")
        with self.assertRaises(OSError):
            self.slot.terminate("i-00000000000000001")
        volume = "<R><volumeSet><item><volumeId>vol-1</volumeId></item></volumeSet></R>"
        self.replies["DescribeVolumes"] = [volume, "<R><volumeSet/></R>", "<R><volumeSet/></R>"]
        self.assertEqual(self.slot.leftover(REQUEST, ["vol-1", "vol-2"]), ["vol-1"])
        # A disk without tags is found by its ID.
        self.assertEqual([(search["Filter.1.Name"], search["Filter.1.Value.1"]) for search in self.sent("DescribeVolumes")],
                         [("tag:PaperplanesElasticAttempt", TOKEN), ("volume-id", "vol-1")])
        self.assertEqual(self.slot.leftover(REQUEST, []), [])

    def test_the_role_has_no_other_calls(self):
        for service, operation in (("ec2", "CreateTags"), ("ec2", "StopInstances"), ("sts", "GetCallerIdentity")):
            with self.assertRaises(GuardDenied):
                self.slot.transport.query(service, operation, "2016-11-15")
        with self.assertRaises(GuardDenied):
            self.slot.transport.query("ec2", "RunInstances", "2016-11-15", MinCount="1", MaxCount="2")
        for field in ("UserData", "InstanceType", "ImageId", "IamInstanceProfile.Arn", "NetworkInterface.1.SubnetId",
                      "LaunchTemplate.LaunchTemplateName", "TagSpecification"):
            with self.subTest(field=field), self.assertRaisesRegex(GuardDenied, "launch template describes"):
                self.slot.transport.query("ec2", "RunInstances", "2016-11-15", MinCount="1", MaxCount="1", **{field: "x"})
        self.assertEqual([call for call in self.calls if call[0] != "audit"], [])


if __name__ == "__main__":
    unittest.main()
