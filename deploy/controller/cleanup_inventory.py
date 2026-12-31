"""Read live AWS inventory for guided fleet cleanup."""
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from functools import partial
from hashlib import sha256
from ipaddress import IPv4Network
import json
from pathlib import Path
import re
import subprocess
import tempfile
from threading import Event, Lock


INVENTORY_ERRORS = (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError)

CONTROLLER_STACK_TAG = "PaperplanesControllerStack"
CONTROL_DEFAULTS = {"launch": {"active": None, "approvals": {}}, "certificate": {"arn": None}}
STACK_READY = {"CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "IMPORT_COMPLETE"}
RETAINED_STACK_RESOURCES = {
    "ControllerAuditLog": "AWS::Logs::LogGroup", "ControllerAuditStream": "AWS::Logs::LogStream",
    "SandboxBackupBucket": "AWS::S3::Bucket", "SandboxBackupBucketPolicy": "AWS::S3::BucketPolicy",
}


@contextmanager
def inventory_reads(call, *, max_workers=8, share=True):
    """Schedule independent inventory reads and join their workers before leaving the pass."""
    cancel = Event()
    lock = Lock()
    results = {}
    pool = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="cleanup-inventory")

    def read(*command):
        if cancel.is_set():
            raise InterruptedError("AWS inventory read interrupted.")
        if not share:
            return call(*command, cancel=cancel)
        with lock:
            result = results.get(command)
            first = result is None
            if first:
                result = results[command] = Future()
        if first:
            try:
                result.set_result(call(*command, cancel=cancel))
            except BaseException as error:
                result.set_exception(error)
        return result.result()

    try:
        yield read, lambda operation, *args: pool.submit(operation, *args).result
    finally:
        cancel.set()
        pool.shutdown(wait=True, cancel_futures=True)


# EC2 filters by ID return an empty list once the resource is absent. Some
# terminated instances and deleted NAT gateways remain visible briefly.
EC2_INVENTORY = {
    "aws_ebs_volume": ("describe-volumes", "Volumes", "VolumeId", "volume-id"),
    "aws_eip": ("describe-addresses", "Addresses", "AllocationId", "allocation-id"),
    "aws_internet_gateway": ("describe-internet-gateways", "InternetGateways", "InternetGatewayId", "internet-gateway-id"),
    "aws_key_pair": ("describe-key-pairs", "KeyPairs", "KeyPairId", "key-pair-id"),
    "aws_nat_gateway": ("describe-nat-gateways", "NatGateways", "NatGatewayId", "nat-gateway-id"),
    "aws_network_interface": ("describe-network-interfaces", "NetworkInterfaces", "NetworkInterfaceId", "network-interface-id"),
    "aws_route_table": ("describe-route-tables", "RouteTables", "RouteTableId", "route-table-id"),
    "aws_security_group": ("describe-security-groups", "SecurityGroups", "GroupId", "group-id"),
    "aws_security_group_rule": ("describe-security-group-rules", "SecurityGroupRules", "SecurityGroupRuleId", "security-group-rule-id"),
    "aws_subnet": ("describe-subnets", "Subnets", "SubnetId", "subnet-id"),
    "aws_vpc": ("describe-vpcs", "Vpcs", "VpcId", "vpc-id"),
}
EC2_TAGGED_IDENTITIES = {
    "elastic-ip": "aws_eip",
    "instance": "aws_instance",
    "internet-gateway": "aws_internet_gateway",
    "key-pair": "aws_key_pair",
    "launch-template": "aws_launch_template",
    "natgateway": "aws_nat_gateway",
    "network-interface": "aws_network_interface",
    "route-table": "aws_route_table",
    "security-group": "aws_security_group",
    "security-group-rule": "aws_security_group_rule",
    "spot-instances-request": "aws_spot_instance_request",
    "subnet": "aws_subnet",
    "volume": "aws_ebs_volume",
    "vpc": "aws_vpc",
    "vpc-endpoint": "aws_vpc_endpoint",
}
DIRECT_LOOKUPS = {
    "aws_acm_certificate": ("acm", "describe-certificate", "DescribeCertificate", "ResourceNotFoundException", "--certificate-arn"),
    "aws_iam_role": ("iam", "get-role", "GetRole", "NoSuchEntity", "--role-name"),
    "aws_iam_instance_profile": ("iam", "get-instance-profile", "GetInstanceProfile", "NoSuchEntity", "--instance-profile-name"),
    "aws_iam_role_policy": ("iam", "get-role-policy", "GetRolePolicy", "NoSuchEntity", "--role-name", "--policy-name"),
    "aws_launch_template": ("ec2", "describe-launch-templates", "DescribeLaunchTemplates", "InvalidLaunchTemplateId.NotFound", "--launch-template-ids"),
    "aws_route53_zone": ("route53", "get-hosted-zone", "GetHostedZone", "NoSuchHostedZone", "--id"),
    "aws_lb": ("elbv2", "describe-load-balancers", "DescribeLoadBalancers", "LoadBalancerNotFound", "--load-balancer-arns"),
    "aws_lb_listener": ("elbv2", "describe-listeners", "DescribeListeners", "ListenerNotFound", "--listener-arns"),
    "aws_lb_listener_rule": ("elbv2", "describe-rules", "DescribeRules", "RuleNotFound", "--rule-arns"),
    "aws_lb_target_group": ("elbv2", "describe-target-groups", "DescribeTargetGroups", "TargetGroupNotFound", "--target-group-arns"),
}
STATE_FIELDS = {
    "aws_key_pair": ("key_pair_id",),
    "aws_iam_role_policy": ("role", "name"),
    "aws_route53_record": ("zone_id", "fqdn", "type"),
    "aws_cloudwatch_log_stream": ("log_group_name", "name"),
    "aws_lb_target_group_attachment": ("target_group_arn", "target_id"),
}
ADDITIONAL_KINDS = {
    "aws_instance", "aws_route_table_association", "aws_spot_instance_request",
    "aws_route53_record", "aws_cloudwatch_log_group", "aws_cloudwatch_log_stream", "aws_lb_target_group_attachment",
    "aws_vpc_endpoint",
}


def missing(error, code, operation):
    message = (rf"^(?:aws: \[ERROR\]: )?(?:An error occurred )?\({re.escape(code)}\) when calling the "
               rf"{re.escape(operation)} operation(?: \(reached max retries: [0-9]+\))?:")
    return re.search(message, error.stderr or "", re.MULTILINE) is not None


def lookup(call, service, command, operation, absent, *args):
    try:
        answer = call(service, command, *args)
    except subprocess.CalledProcessError as error:
        if not missing(error, absent, operation):
            raise
        return None
    if not isinstance(answer, dict):
        raise ValueError(f"AWS returned an invalid response for {operation}.")
    return answer


def state_identities(state):
    if state.get("version") != 4:
        raise ValueError("Cannot verify recorded runtime resources from this Terraform state format.")
    for resource in state["resources"]:
        if resource["mode"] != "managed":
            continue
        kind = resource["type"]
        if kind == "aws_acm_certificate_validation":
            continue  # A Terraform wait step. The managed certificate has its own state entry.
        if kind in {"aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule"}:
            kind = "aws_security_group_rule"
        if kind not in EC2_INVENTORY and kind not in DIRECT_LOOKUPS and kind not in ADDITIONAL_KINDS:
            raise ValueError(f"Cannot verify recorded runtime resource type {kind}.")
        for instance in resource["instances"]:
            attr = instance["attributes"]
            identity = tuple(attr[key] for key in STATE_FIELDS.get(kind, ("id",)))
            if kind == "aws_route53_record" and attr.get("set_identifier"):
                identity += (attr["set_identifier"],)
            elif kind == "aws_lb_target_group_attachment" and attr.get("port"):
                identity += (str(attr["port"]),)
            yield (kind, *identity)
            if kind == "aws_instance":
                for device in (*attr.get("root_block_device", []), *attr.get("ebs_block_device", [])):
                    if device.get("volume_id"):
                        yield ("aws_ebs_volume", device["volume_id"])
                for resource_type, field in (("aws_network_interface", "primary_network_interface_id"),
                                             ("aws_spot_instance_request", "spot_instance_request_id")):
                    if attr.get(field):
                        yield (resource_type, attr[field])


def inventory_rows(reply, collection):
    if any(reply.get(key) for key in ("NextToken", "PaginationToken", "NextMarker", "IsTruncated")):
        raise ValueError(f"AWS returned an incomplete {collection} inventory.")
    rows = reply[collection]
    if not isinstance(rows, list):
        raise ValueError(f"AWS returned an invalid {collection} inventory.")
    return rows


def instances(reply):
    return (instance for row in inventory_rows(reply, "Reservations") for instance in row["Instances"])


def resource_exists(call, kind, *identity):
    identifier = identity[0]
    if kind in DIRECT_LOOKUPS:
        service, command, operation, absent, *flags = DIRECT_LOOKUPS[kind]
        arguments = [part for pair in zip(flags, identity, strict=True) for part in pair]
        return lookup(call, service, command, operation, absent, *arguments) is not None
    if kind in EC2_INVENTORY:
        command, collection, key, filter_key = EC2_INVENTORY[kind]
        flag = "--filter" if kind == "aws_nat_gateway" else "--filters"
        rows = inventory_rows(call("ec2", command, flag, f"Name={filter_key},Values={identifier}"), collection)
        return any(row[key] == identifier and row.get("State") != "deleted" for row in rows)
    if kind == "aws_instance":
        reply = lookup(call, "ec2", "describe-instances", "DescribeInstances", "InvalidInstanceID.NotFound",
                       "--instance-ids", identifier)
        return reply is not None and any(row["InstanceId"] == identifier and row["State"]["Name"] != "terminated"
                                         for row in instances(reply))
    if kind == "aws_spot_instance_request":
        reply = call("ec2", "describe-spot-instance-requests", "--filters",
                     f"Name=spot-instance-request-id,Values={identifier}", "Name=state,Values=open,active")
        return any(row["SpotInstanceRequestId"] == identifier for row in reply["SpotInstanceRequests"])
    if kind == "aws_route_table_association":
        reply = call("ec2", "describe-route-tables", "--filters", f"Name=association.route-table-association-id,Values={identifier}")
        return any(association["RouteTableAssociationId"] == identifier
                   for row in reply["RouteTables"] for association in row["Associations"])
    if kind == "aws_vpc_endpoint":
        reply = lookup(call, "ec2", "describe-vpc-endpoints", "DescribeVpcEndpoints", "InvalidVpcEndpointId.NotFound",
                       "--vpc-endpoint-ids", identifier)
        return reply is not None and any(row["VpcEndpointId"] == identifier and row["State"] != "deleted"
                                         for row in reply["VpcEndpoints"])
    if kind == "aws_route53_record":
        _, fqdn, record_type, *set_id = identity
        reply = lookup(call, "route53", "list-resource-record-sets", "ListResourceRecordSets", "NoSuchHostedZone",
                       "--hosted-zone-id", identifier)
        return reply is not None and any(row["Name"].lower().rstrip(".") == fqdn.lower().rstrip(".") and row["Type"] == record_type
                                         and row.get("SetIdentifier") == next(iter(set_id), None)
                                         for row in inventory_rows(reply, "ResourceRecordSets"))
    if kind == "aws_lb_target_group_attachment":
        reply = lookup(call, "elbv2", "describe-target-health", "DescribeTargetHealth", "TargetGroupNotFound",
                       "--target-group-arn", identifier)
        return reply is not None and any(row["Target"]["Id"] == identity[1]
                                         and (len(identity) == 2 or str(row["Target"].get("Port")) == identity[2])
                                         for row in reply["TargetHealthDescriptions"])
    if kind == "aws_cloudwatch_log_group":
        reply = call("logs", "describe-log-groups", "--log-group-name-prefix", identifier)
        return any(row["logGroupName"] == identifier for row in reply["logGroups"])
    if kind == "aws_cloudwatch_log_stream":
        reply = lookup(call, "logs", "describe-log-streams", "DescribeLogStreams", "ResourceNotFoundException",
                       "--log-group-name", identifier, "--log-stream-name-prefix", identity[1])
        return reply is not None and any(row["logStreamName"] == identity[1] for row in reply["logStreams"])
    raise ValueError(f"Cannot verify recorded runtime resource type {kind}.")


def remaining_identities(call, identities):
    launch_tokens = set()
    remaining = set()
    for kind, *identity in sorted(identities):
        if not identity or any(not isinstance(value, str) or not value for value in identity):
            raise ValueError(f"Cannot verify an incomplete recorded identity for {kind}.")
        if kind == "launch_client_token_sha256":
            launch_tokens.add(identity[0])
        elif resource_exists(call, kind, *identity):
            remaining.add(" ".join(identity))
    if launch_tokens:
        # The launch ledger keeps hashes. Match them against the live regional
        # inventory so a committed launch can be found even without its tags.
        reply = call("ec2", "describe-instances", "--filters", "Name=instance-state-name,Values=pending,running,stopping,stopped,shutting-down")
        for row in instances(reply):
            token = row.get("ClientToken")
            if token and sha256(token.encode()).hexdigest() in launch_tokens:
                remaining.add(row["InstanceId"])
    return sorted(remaining)


STACK_IDENTITY_TYPES = {
    "AWS::EC2::EIP": "aws_eip",
    "AWS::EC2::Instance": "aws_instance",
    "AWS::EC2::InternetGateway": "aws_internet_gateway",
    "AWS::EC2::LaunchTemplate": "aws_launch_template",
    "AWS::EC2::NatGateway": "aws_nat_gateway",
    "AWS::EC2::NetworkInterface": "aws_network_interface",
    "AWS::EC2::RouteTable": "aws_route_table",
    "AWS::EC2::SecurityGroup": "aws_security_group",
    "AWS::EC2::Subnet": "aws_subnet",
    "AWS::EC2::Volume": "aws_ebs_volume",
    "AWS::EC2::VPC": "aws_vpc",
    "AWS::CertificateManager::Certificate": "aws_acm_certificate",
    "AWS::ElasticLoadBalancingV2::Listener": "aws_lb_listener",
    "AWS::ElasticLoadBalancingV2::ListenerRule": "aws_lb_listener_rule",
    "AWS::ElasticLoadBalancingV2::LoadBalancer": "aws_lb",
    "AWS::ElasticLoadBalancingV2::TargetGroup": "aws_lb_target_group",
    "AWS::IAM::InstanceProfile": "aws_iam_instance_profile",
    "AWS::IAM::Role": "aws_iam_role",
    "AWS::Route53::HostedZone": "aws_route53_zone",
}


def stack_identity_candidates(resources):
    return {(STACK_IDENTITY_TYPES[kind], identifier) for kind, identifier in resources.values()
            if identifier and kind in STACK_IDENTITY_TYPES}


def ec2_named_instances(call, name):
    rows = instances(call("ec2", "describe-instances", "--filters", f"Name=tag:Name,Values={name}"))
    return {row["InstanceId"] for row in rows if row["State"]["Name"] != "terminated"}


def ec2_rows(call, operation, collection, key, values, flag="--filters"):
    return inventory_rows(call("ec2", operation, flag, f"Name={key},Values={','.join(sorted(values))}"), collection)


class RemainingResources(ValueError):
    """The final check found resources, or could not finish looking for them.

    `unattributed` holds resources in a network that uses the runtime's address
    range when nothing shows whether this installation created that network.
    `owners` names what each interface or volume disappears with: a server, or "AWS" for one that AWS manages.
    """

    def __init__(self, message, remaining=(), unavailable=(), unattributed=(), owners=None):
        super().__init__(message)
        self.owners = owners or {}
        self.remaining, self.unavailable, self.unattributed = list(remaining), list(unavailable), list(unattributed)


def runtime_vpcs(call, cidr):
    # The controller may have lost every runtime tag and resource ID. The
    # primary CIDR is set by CloudFormation and EC2 keeps it for the VPC's life.
    network = IPv4Network(cidr)
    if not 16 <= network.prefixlen <= 28:
        raise ValueError("The stack has no valid runtime VPC CIDR.")
    return {row["VpcId"] for row in ec2_rows(call, "describe-vpcs", "Vpcs", "cidr", {str(network)})}


SAME_RANGE = "matches the stack runtime CIDR)"


def network_inventory(defer, vpcs, subnets, controller):
    remaining = set()
    controller_attachments = set()
    hosts = {}
    interfaces = {}
    if vpcs:
        subnets = subnets | {row["SubnetId"] for row in
                             defer(ec2_rows, "describe-subnets", "Subnets", "vpc-id", vpcs)()}
    scopes = [(key, values) for key, values in (("vpc-id", vpcs), ("subnet-id", subnets)) if values]
    instance_scans = [defer(ec2_rows, "describe-instances", "Reservations", key, values) for key, values in scopes]
    for pending in instance_scans:
        hosts.update((row["InstanceId"], row) for reservation in pending() for row in reservation["Instances"]
                     if row["State"]["Name"] != "terminated")
    # An instance scan can miss a new host whose untagged interface is visible
    # by the time that scan finishes. Start both interface scans after all host reads.
    interface_scans = [defer(ec2_rows, "describe-network-interfaces", "NetworkInterfaces", key, values)
                       for key, values in scopes]
    subnet_rows = defer(ec2_rows, "describe-subnets", "Subnets", "subnet-id", subnets) if subnets else None
    for pending in interface_scans:
        interfaces.update((row["NetworkInterfaceId"], row) for row in pending())
    remaining.update(("aws_instance", identifier) for identifier in hosts)
    controller_host = hosts.get(controller, {})
    advertised_interfaces = {row["NetworkInterfaceId"] for row in controller_host.get("NetworkInterfaces", [])}
    if advertised_interfaces - interfaces.keys():
        raise ValueError("EC2 did not return every interface reported by the controller instance.")
    if subnet_rows:
        remaining.update(("aws_subnet", row["SubnetId"]) for row in subnet_rows())
    for identifier, interface in interfaces.items():
        attachment = interface.get("Attachment", {})
        if controller and attachment.get("InstanceId") == controller and attachment.get("DeleteOnTermination") is True:
            controller_attachments.add(("aws_network_interface", identifier))
        else:
            remaining.add(("aws_network_interface", identifier))
    volumes = defer(ec2_rows, "describe-volumes", "Volumes", "attachment.instance-id", hosts) if hosts else None
    addresses = defer(ec2_rows, "describe-addresses", "Addresses", "network-interface-id", interfaces) if interfaces else None
    gateways = defer(ec2_rows, "describe-nat-gateways", "NatGateways", "vpc-id", vpcs, "--filter") if vpcs else None
    if volumes:
        controller_volumes = {device["Ebs"]["VolumeId"] for device in controller_host.get("BlockDeviceMappings", [])
                              if device.get("Ebs", {}).get("DeleteOnTermination") is True}
        volume_rows = volumes()
        if controller_volumes - {volume["VolumeId"] for volume in volume_rows}:
            raise ValueError("EC2 did not return every volume reported by the controller instance.")
        for volume in volume_rows:
            identifier = volume["VolumeId"]
            if identifier in controller_volumes and {row["InstanceId"] for row in volume["Attachments"]} == {controller}:
                controller_attachments.add(("aws_ebs_volume", identifier))
            else:
                remaining.add(("aws_ebs_volume", identifier))
    if addresses:
        remaining.update(("aws_eip", row["AllocationId"]) for row in addresses())
    if gateways:
        for gateway in gateways():
            if gateway["State"] != "deleted":
                remaining.add(("aws_nat_gateway", gateway["NatGatewayId"]))
                remaining.update(("aws_eip", row["AllocationId"]) for row in gateway.get("NatGatewayAddresses", [])
                                 if row.get("AllocationId"))
    return remaining, controller_attachments


def acm_certificates_for_hostname(call, hostname):
    reply = call("acm", "list-certificates", "--includes",
                 "keyTypes=RSA_1024,RSA_2048,RSA_3072,RSA_4096,EC_prime256v1,EC_secp384r1,EC_secp521r1")
    found = set()
    hostname = hostname.lower().rstrip(".")
    for row in inventory_rows(reply, "CertificateSummaryList"):
        arn = row["CertificateArn"]
        names = [row["DomainName"], *row.get("SubjectAlternativeNameSummaries", [])]
        if hostname in {name.lower().rstrip(".") for name in names}:
            found.add(arn)
        elif row.get("HasAdditionalSubjectAlternativeNames") or "SubjectAlternativeNameSummaries" not in row:
            detail = lookup(call, "acm", "describe-certificate", "DescribeCertificate", "ResourceNotFoundException",
                            "--certificate-arn", arn)
            if detail is not None:
                certificate = detail["Certificate"]
                names = [certificate["DomainName"], *certificate["SubjectAlternativeNames"]]
                if hostname in {name.lower().rstrip(".") for name in names}:
                    found.add(arn)
    return found


def named_runtime_iam(call, name):
    runtime = name + "-runtime"
    found = set()
    for command, operation, flag, field in (
            ("get-role", "GetRole", "--role-name", "Role"),
            ("get-instance-profile", "GetInstanceProfile", "--instance-profile-name", "InstanceProfile")):
        result = lookup(call, "iam", command, operation, "NoSuchEntity", flag, runtime)
        if result is not None:
            found.add(result[field]["Arn"])
    return found


def byo_records(call, hostname, zone):
    result = lookup(call, "route53", "list-resource-record-sets", "ListResourceRecordSets", "NoSuchHostedZone",
                    "--hosted-zone-id", zone)
    found = set()
    if result is not None:
        for row in inventory_rows(result, "ResourceRecordSets"):
            fqdn, kind = row["Name"].lower().rstrip("."), row["Type"]
            label, _, parent = fqdn.partition(".")
            if ((fqdn == hostname and kind in {"A", "AAAA"}) or
                    (parent == hostname and kind == "CNAME" and re.fullmatch(r"_[a-f0-9]{32}", label))):
                found.add(f"Route 53 {zone} {kind} {fqdn}")
    return found


def live_inventory(call, name, hostname, cidr, tracked, identities, byo_dns, *, stack_arn, before_stack_removal, defer=None,
                   unrelated_vpcs=frozenset(), same_range_blocks=True):
    """Collect independent AWS findings and any checks that could not be completed."""
    remaining = set()
    unavailable = []

    if defer is None:
        def defer(operation, *args):
            return partial(operation, call, *args)

    def inspect(label, pending):
        try:
            return set(pending())
        except INVENTORY_ERRORS:
            unavailable.append(label)
            return set()

    physical = stack_identity_candidates(tracked)
    expected = physical if before_stack_removal else set()

    def tagged(call, name):
        result = call("resourcegroupstaggingapi", "get-resources", "--tag-filters", f"Key=PaperplanesDeployment,Values={name}")
        return [row["ResourceARN"] for row in inventory_rows(result, "ResourceTagMappingList")]

    # Discover by tag, name and CIDR first (ACM lists before looking up details).
    # Then scan each network: VPC subnets, instances, interfaces and subnet
    # confirmation, then host volumes, interface addresses and VPC NAT gateways.
    # Regional attachment-tag scans follow those network checks. Exact IDs are
    # checked last, once the tag candidates and expected attachments are known.
    tagging = defer(tagged, name)
    instance_names = defer(ec2_named_instances, name)
    names = [(operation, field, defer(ec2_rows, operation, collection, "tag:Name", {name}))
             for operation, collection, field in (("describe-vpcs", "Vpcs", "VpcId"),
                                                   ("describe-subnets", "Subnets", "SubnetId"),
                                                   ("describe-security-groups", "SecurityGroups", "GroupId"))]
    iam = defer(named_runtime_iam, name)
    certificates = defer(acm_certificates_for_hostname, hostname) if hostname else None
    dns = [(zone, defer(byo_records, byo_dns["hostname"], zone)) for zone in byo_dns["zones"]] if byo_dns else []
    runtime = defer(runtime_vpcs, cidr) if cidr else None
    tagged_arns = inspect("deployment tags", tagging)
    remaining.update(inspect("EC2 instance names", instance_names))
    for operation, field, pending in names:
        try:
            remaining.update(row[field] for row in pending())
        except INVENTORY_ERRORS:
            unavailable.append(operation + " by Name")
    remaining.update(inspect("runtime IAM names", iam))
    if certificates:
        remaining.update(inspect("ACM hostname", certificates))
    else:
        unavailable.append("stack hostname for ACM inventory")
    for zone, pending in dns:
        remaining.update(inspect(f"Route 53 zone {zone}", pending))

    candidates = set()
    if runtime:
        candidates = inspect("VPCs matching the CloudFormation runtime CIDR", runtime)
    else:
        unavailable.append("CloudFormation runtime VPC CIDR")
    vpcs = {row[1] for row in identities | physical if row[0] == "aws_vpc"}
    # The owner can rule out a network that only shares the range. Tags and records still count as ours.
    candidates -= vpcs | unrelated_vpcs
    if not same_range_blocks:
        candidates &= remaining  # Their name shows that these are ours.
    subnets = {row[1] for row in identities | physical if row[0] == "aws_subnet"}
    for vpc in sorted(candidates):
        remaining.add(f"{vpc} ({SAME_RANGE}")
        try:
            contents, _ = network_inventory(defer, {vpc}, set(), None)
            remaining.update(f"{identifier} (in {vpc}, which {SAME_RANGE}" for _, identifier in contents)
        except INVENTORY_ERRORS:
            unavailable.append(f"resources in {vpc}")
    controller = tracked.get("Controller", [None, None])[1] if before_stack_removal else None
    attached = set()
    try:
        discovered, attached = network_inventory(defer, vpcs, subnets, controller)
        remaining.update(identifier for kind, identifier in discovered - expected)
    except INVENTORY_ERRORS:
        unavailable.append("instances, subnets, interfaces, volumes or addresses in the deployment network")
    # Search the whole region by each tag independently, across every AZ.
    # A detached volume has no VPC association and either tag can be changed.
    permitted = expected | attached
    tagged_identities = set()
    stack_scope = stack_arn.split(":")[3:5]
    for arn in tagged_arns:
        parts = arn.split(":", 5)
        if len(parts) == 6 and parts[2] == "ec2" and parts[3:5] == stack_scope:
            kind, _, identifier = parts[5].partition("/")
            if kind in EC2_TAGGED_IDENTITIES and re.fullmatch(r"[a-z]+-[a-f0-9]{8,17}", identifier):
                # The tag index can still return resources after EC2 deletes them.
                # A direct read by ID must resolve each candidate.
                tagged_identities.add((EC2_TAGGED_IDENTITIES[kind], identifier))
                continue
        remaining.add(f"{arn} (still carries the installation tag)")
    tagged_scans = []
    for kind in ("aws_ebs_volume", "aws_network_interface"):
        operation, collection, id_key, _ = EC2_INVENTORY[kind]
        for tag, value in ((CONTROLLER_STACK_TAG, stack_arn), ("PaperplanesDeployment", name)):
            tagged_scans.append((kind, id_key, f"{operation} by {tag}",
                                 defer(ec2_rows, operation, collection, f"tag:{tag}", {value})))
    for kind, id_key, label, pending in tagged_scans:
        try:
            remaining.update(row[id_key] for row in pending() if (kind, row[id_key]) not in permitted
                             and row.get("State") != "deleted")
        except INVENTORY_ERRORS:
            unavailable.append(label)
    checks = [(row, defer(remaining_identities, {row}))
              for row in sorted((identities | physical | tagged_identities) - permitted, key=str)]
    for row, pending in checks:
        remaining.update(inspect("recorded identity " + " ".join(map(str, row)), pending))
    return sorted(remaining), sorted(unavailable), attached


def backend_keys(name, *, early=False):
    prefix = f"installations/{name}/"
    controls = (*CONTROL_DEFAULTS, "zone") if early else CONTROL_DEFAULTS
    return prefix + "terraform.tfstate", {prefix + f"controller-{record}.json": record for record in controls}


def backend_versions(call, bucket, account, *, prefix=None):
    scope = ("--prefix", prefix) if prefix is not None else ()
    page = call("s3api", "list-object-versions", "--bucket", bucket, "--expected-bucket-owner", account, *scope)
    if page.get("IsTruncated") or page.get("NextToken"):
        raise ValueError("S3 did not return the complete backend version inventory.")
    return page


def download_backend_version(call, bucket, account, row, scratch, evidence_keys, *, shared):
    key, version, _ = row["Key"], row["VersionId"], row["IsLatest"]
    if key not in evidence_keys:
        return None
    # Identical version reads share a path and are coalesced by the inventory session.
    if shared:
        path = Path(scratch) / sha256(json.dumps([key, version]).encode()).hexdigest()
    else:
        path = Path(scratch) / "record.json"
        path.unlink(missing_ok=True)
    call("s3api", "get-object", "--bucket", bucket, "--expected-bucket-owner", account, "--key", key,
         "--version-id", version, str(path))
    return path


def read_backend_version(path, key, state_key, records, identities):
    raw = path.read_bytes()
    if key == state_key and not raw:
        return None  # Bootstrap's zero-byte Terraform seed.
    document = json.loads(raw)
    if not isinstance(document, dict):
        raise ValueError("An S3 backend version does not contain an object.")
    if key == state_key:
        identities.update(state_identities(document))
    elif records[key] == "launch":
        active = document["active"]
        if active is not None:
            if not isinstance(active, dict):
                raise ValueError("The S3 launch ledger contains an invalid reservation.")
            if active.get("instance_id"):
                identities.add(("aws_instance", active["instance_id"]))
            else:
                identities.add(("launch_client_token_sha256", active["client_token_sha256"]))
    elif records[key] == "zone":
        if set(document) == {"id", "existing_zone", "hostname"}:
            if (document["id"] is not None or not re.fullmatch(r"Z[A-Z0-9]{1,31}", document["existing_zone"])
                    or not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", document["hostname"])):
                raise ValueError("The hosted zone ledger contains an invalid customer zone.")
        elif document != {"id": None}:
            raise ValueError("The S3 hosted zone ledger contains an invalid endpoint.")
    elif document["arn"]:
        identities.add(("aws_acm_certificate", document["arn"]))
    return document


def inspect_backend(call, bucket, account, name, page, identities, *, read_session=None, early=False, reviewed_launch=None):
    state_key, records = backend_keys(name, early=early)
    lock_key = state_key + ".tflock"
    evidence_keys = {state_key} | records.keys()
    allowed = evidence_keys | {lock_key}
    state_has_marker = any(row["Key"] == state_key for row in page.get("DeleteMarkers", []))
    current = {}
    fingerprint = []
    errors = []
    session = read_session() if read_session else nullcontext((call, partial))
    with tempfile.TemporaryDirectory() as scratch, session as (read, defer):
        download_version = partial(download_backend_version, read, bucket, account, scratch=scratch,
                                   evidence_keys=evidence_keys, shared=read_session is not None)
        downloads = iter([defer(download_version, row) for row in page.get("Versions", [])])
        for collection in ("Versions", "DeleteMarkers"):
            for row in page.get(collection, []):
                key, version, latest = row["Key"], row["VersionId"], row["IsLatest"]
                download = next(downloads) if collection == "Versions" else None
                if key not in allowed:
                    errors.append("State bucket versions include an unexpected key.")
                    continue
                fingerprint.append((collection, key, version, latest))
                if collection == "DeleteMarkers":
                    # Terraform routinely releases .tflock with DeleteObject.
                    # Any marker on evidence can hide a previous partial purge,
                    # even when a newer object was written above it.
                    if key != lock_key or state_has_marker:
                        errors.append(f"A surviving delete marker for {key} makes the backend history incomplete.")
                    continue
                try:
                    document = True if key == lock_key else read_backend_version(
                        download(), key, state_key, records, identities)
                except INVENTORY_ERRORS:
                    errors.append(f"An S3 version of {key} could not be verified.")
                    continue
                if latest:
                    current[key] = document
    if not ({state_key} | records.keys()) <= current.keys():
        errors.append("The current Terraform state or controller ledgers are missing from S3.")
    if lock_key in current:
        errors.append("The state bucket still has a lockfile.")
    for key, record in records.items():
        if key not in current:
            continue
        document = current[key]
        if (record == "launch" and document["active"] is not None and not document["active"].get("instance_id")
                and document["active"] != reviewed_launch):
            errors.append("The controller has an unresolved EC2 launch reservation.")
        if record == "certificate" and "requesting" in document:
            errors.append("The controller has an unresolved ACM certificate request.")
    if errors:
        raise ValueError(" ".join(sorted(set(errors))))
    return current, sha256(json.dumps(sorted(fingerprint)).encode()).hexdigest()


def stack_resources(call, arn):
    result = call("cloudformation", "list-stack-resources", "--stack-name", arn)
    resources = result["StackResourceSummaries"]
    if not resources or result.get("NextToken"):
        raise ValueError("CloudFormation returned no tracked stack resources.")
    return resources


def resource_ids(resources):
    ids = {}
    for row in resources:
        kind, physical = row["ResourceType"], row.get("PhysicalResourceId")
        if kind == "AWS::Route53::HostedZone" and physical:
            physical = physical.split("/")[-1]
        ids[row["LogicalResourceId"]] = [kind, physical]
    return ids


def only_failed_stack_resource(resources, name, kind, physical_id, other_statuses, retained=RETAINED_STACK_RESOURCES):
    """Match the exact failed resource and confirm the disposition of every other resource."""
    failed = [row for row in resources if row["ResourceStatus"] == "DELETE_FAILED"]
    if len(failed) != 1 or not physical_id:
        return False
    resource, = failed
    if (resource["LogicalResourceId"], resource["ResourceType"], resource.get("PhysicalResourceId")) != (name, kind, physical_id):
        return False
    return all(row is resource or row["ResourceStatus"] in other_statuses or (
        row["ResourceStatus"] == "DELETE_SKIPPED" and retained.get(row["LogicalResourceId"]) == row["ResourceType"]
    ) for row in resources)


REQUIRED_INVENTORY_READS = {
    ("ec2", "describe-vpcs"), ("ec2", "describe-instances"), ("ec2", "describe-volumes"),
    ("ec2", "describe-network-interfaces"), ("acm", "list-certificates"),
    ("resourcegroupstaggingapi", "get-resources"),
}


def assert_inventory_empty(call, name, hostname, cidr, tracked, identities, byo_dns, *,
                           stack_arn, before_stack_removal, incomplete=None, defer=partial,
                           unrelated_vpcs=frozenset(), same_range_blocks=True):
    """Raise unless AWS confirms that nothing from this installation is left.

    Pass same_range_blocks=False to accept a network that only shares the address
    range. The guard never creates one without this installation's tags.
    """
    completed = set()
    owners = {}

    def observe(reads, service, operation, *args):
        response = call(service, operation, *args)
        reads.add((service, operation))
        if operation == "describe-network-interfaces":
            for row in response.get("NetworkInterfaces") or []:
                attachment = row.get("Attachment") or {}
                if row.get("RequesterManaged") is True:
                    owners[row["NetworkInterfaceId"]] = "AWS"
                elif attachment.get("DeleteOnTermination") is True:
                    owners[row["NetworkInterfaceId"]] = attachment.get("InstanceId")
        elif operation == "describe-volumes":
            owners.update((row["VolumeId"], attachment.get("InstanceId")) for row in response.get("Volumes") or []
                          for attachment in row.get("Attachments") or [] if attachment.get("DeleteOnTermination") is True)
        return response

    def defer_observed(operation, *args):
        reads = set()
        pending = defer(operation, partial(observe, reads), *args)

        def result():
            try:
                return pending()
            finally:
                # Account for reads when their check consumes them, even if a
                # dependency failed while other independent reads were in flight.
                completed.update(reads)

        return result

    result = live_inventory(partial(observe, completed), name, hostname, cidr, tracked, identities, byo_dns,
                            stack_arn=stack_arn, before_stack_removal=before_stack_removal, defer=defer_observed,
                            unrelated_vpcs=unrelated_vpcs, same_range_blocks=same_range_blocks)
    if not isinstance(result, tuple) or len(result) != 3:
        raise ValueError("Cannot certify zero remaining resources. Live AWS inventory returned no evidence.")
    remaining, unavailable, attachments = result
    owned = {item for item in remaining if not item.endswith(SAME_RANGE)}
    unattributed = set()
    for item in set(remaining) - owned:
        # Tags can still show that the network, and so everything in it, is ours.
        ours = re.search(r"vpc-[a-f0-9]+", item)[0] in owned
        (owned if ours else unattributed).add(item.split(" ", 1)[0])
    owned, unattributed = sorted(owned), sorted(unattributed - owned)
    if incomplete or unavailable or not REQUIRED_INVENTORY_READS <= completed:
        detail = [incomplete] if incomplete else []
        if remaining:
            detail.append("Live resources found: " + ", ".join(remaining))
        if unavailable:
            detail.append("Inventory checks unavailable: " + ", ".join(unavailable))
        if not REQUIRED_INVENTORY_READS <= completed:
            missing_reads = sorted(f"{service}:{operation}" for service, operation in REQUIRED_INVENTORY_READS - completed)
            detail.append("Required live AWS reads did not complete: " + ", ".join(missing_reads))
        raise RemainingResources("Cannot certify zero remaining resources without complete AWS evidence. " + "\n".join(detail),
                                 owned, unavailable or ["installation records in S3" if incomplete else "required AWS lookups"],
                                 unattributed, owners)
    if remaining:
        raise RemainingResources("Review these resources before cleanup:\n" + "\n".join(remaining),
                                 owned, unattributed=unattributed, owners=owners)
    return attachments
