"""Verify the resource identities saved by the guided Terraform deployment."""
from hashlib import sha256
import subprocess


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
}


def missing(error, code, operation):
    return f"({code}) when calling the {operation} operation:" in (error.stderr or "")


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


def instances(reply):
    return (instance for row in reply["Reservations"] for instance in row["Instances"])


def resource_exists(call, kind, *identity):
    identifier = identity[0]
    if kind in DIRECT_LOOKUPS:
        service, command, operation, absent, *flags = DIRECT_LOOKUPS[kind]
        arguments = [part for pair in zip(flags, identity, strict=True) for part in pair]
        return lookup(call, service, command, operation, absent, *arguments) is not None
    if kind in EC2_INVENTORY:
        command, collection, key, filter_key = EC2_INVENTORY[kind]
        flag = "--filter" if kind == "aws_nat_gateway" else "--filters"
        rows = call("ec2", command, flag, f"Name={filter_key},Values={identifier}")[collection]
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
    if kind == "aws_route53_record":
        _, fqdn, record_type, *set_id = identity
        reply = lookup(call, "route53", "list-resource-record-sets", "ListResourceRecordSets", "NoSuchHostedZone",
                       "--hosted-zone-id", identifier)
        return reply is not None and any(row["Name"].lower().rstrip(".") == fqdn.lower().rstrip(".") and row["Type"] == record_type
                                         and row.get("SetIdentifier") == next(iter(set_id), None)
                                         for row in reply["ResourceRecordSets"])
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
