"""Bind fleet launches to one approved node and a durable EC2 reservation."""
from hashlib import sha256
import json
import re
import time
from uuid import NAMESPACE_URL, uuid5

from aws_guard import GuardDenied
from fleet_gate import read, write


FORMAT = "paperplanes.fleet.launch.v2"
NODE_PROGRESS_PHASES = ("launching", "enrolling", "replacing", "failed")
CAPACITY = ("sandbox_volume_gib", "sandbox_volume_iops", "sandbox_volume_throughput", "max_sandboxes")
INSTANCE = re.compile(r"i-[0-9a-f]{17}")
DIGEST = re.compile(r"[0-9a-f]{64}")
OPERATION = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")
SIMPLE_FIELDS = {
    "Action", "Version", "ImageId", "InstanceType", "MinCount", "MaxCount", "ClientToken", "UserData",
    "Placement.AvailabilityZone", "Placement.Tenancy", "IamInstanceProfile.Name", "KeyName", "EbsOptimized",
    "LaunchTemplate.LaunchTemplateId", "LaunchTemplate.Version",
    "SubnetId", "SecurityGroupId.1",
    "CpuOptions.NestedVirtualization", "DisableApiTermination", "InstanceInitiatedShutdownBehavior",
    "Monitoring.Enabled",
    "MetadataOptions.HttpEndpoint", "MetadataOptions.HttpTokens", "MetadataOptions.HttpPutResponseHopLimit",
    "MetadataOptions.HttpProtocolIpv6", "MetadataOptions.InstanceMetadataTags",
}
LIST_FIELDS = re.compile(
    r"(?:TagSpecification\.[1-9][0-9]*\.(?:ResourceType|Tag\.[1-9][0-9]*\.(?:Key|Value))"
    r"|NetworkInterface\.1\.(?:SubnetId|DeviceIndex|AssociatePublicIpAddress|DeleteOnTermination|SecurityGroupId\.1)"
    r"|BlockDeviceMapping\.[12]\.(?:DeviceName|Ebs\.(?:VolumeSize|VolumeType|DeleteOnTermination|Encrypted|Iops|Throughput)))"
)


def digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def ordered_nodes(deployment):
    """Mirror the pinned Runtime contract, independently of any AWS request."""
    namespace = deployment.get("fleet_identity", "")
    extras = deployment.get("additional_nodes")
    if (deployment.get("contract_version") != 2 or not isinstance(namespace, str) or not OPERATION.fullmatch(namespace)
            or type(deployment["host_count"]) is not int or not isinstance(extras, dict)
            or not 1 <= deployment["host_count"] <= 99 or deployment["host_count"] != len(extras) + 1
            or sorted(extras) != [f"n{i:02}" for i in range(2, deployment["host_count"] + 1)]):
        raise GuardDenied("host_count", "The stack does not pin an exact fleet.")
    hostname = deployment["endpoint"]["hostname"]
    rows = [("n01", deployment), *sorted(extras.items())]
    active = deployment.get("fleet_active_nodes")
    if active is not None and (not isinstance(active, list) or not active
                               or active != sorted({"n01", *extras}.intersection(active))):
        raise GuardDenied("host_count", "An active fleet must retain only previously pinned nodes.")
    return [
        {"node_id": key, "instance_type": config["instance_type"], "virtualization": config["virtualization"],
         **{field: config[field] for field in CAPACITY}, "ami_id": deployment["ami_id"],
         "zone": deployment["availability_zones"][0], "hostname": hostname if key == "n01" else f"{key}.{hostname}",
         "host_id": str(uuid5(NAMESPACE_URL, f"paperplanes:{namespace}:{key}")),
         "address": f'module.host.aws_instance.node["{key}"]'}
        for key, config in rows if active is None or key in active
    ]


def approved_nodes(deployment, approval, operation, session):
    if (not isinstance(approval, dict) or approval.get("format") != FORMAT or not OPERATION.fullmatch(operation)
            or approval.get("operation_id") != operation or not DIGEST.fullmatch(session)
            or approval.get("manifest_sha256") != session or not DIGEST.fullmatch(approval.get("plan_sha256", ""))
            or type(approval.get("expires_at_ms")) is not int or approval["expires_at_ms"] <= int(time.time() * 1000)
            or approval.get("nodes") != ordered_nodes(deployment)):
        raise GuardDenied("host_count", "EC2 requires the current approval for the exact fleet.")
    return approval["nodes"]


def launch_node(deployment, approval, operation, session, tags):
    key = tags.get("PaperplanesNode")
    nodes = approved_nodes(deployment, approval, operation, session)
    node = next((row for row in nodes if row["node_id"] == key), None)
    if not node or node["host_id"] != tags.get("PaperplanesHost") or key not in approval.get("allowed_launches", {}):
        raise GuardDenied("required_tags", "EC2 may only launch a node bound to the approved fleet.")
    return node


def launch_scope(deployment, manifest, manifest_sha256, plan, retry=None, replacements=None):
    nodes = ordered_nodes(deployment)
    if manifest.get("nodes") != nodes:
        raise GuardDenied("host_count", "The signed manifest does not match the pinned fleet.")
    by_address = {node["address"]: node for node in nodes}
    pending = {node["node_id"] for node in nodes}
    plan_sha = manifest["plan_sha256"]
    expires = manifest["expires_at_ms"]
    if retry is not None:
        pending = {row["node_id"] for row in retry["nodes"]}
        if (retry["approved_plan_sha256"] != plan_sha or not pending or len(pending) != len(retry["nodes"])
                or not pending <= {node["node_id"] for node in nodes} or any(row["replaces"] is not None for row in retry["nodes"])):
            raise GuardDenied("host_count", "The fleet retry is outside the approved set of missing instances.")
        plan_sha = retry["retry_plan_sha256"]
        expires = int(time.time() * 1000) + 900_000
    launches = {}
    for row in plan["resource_changes"]:
        if row["mode"] != "managed" or row["type"] != "aws_instance":
            continue
        node = by_address.get(row["address"])
        change = row["change"]
        if retry is not None and change["actions"] == ["no-op"]:
            continue
        if not node or node["node_id"] not in pending or node["node_id"] in launches or change["actions"] != ["create"]:
            raise GuardDenied("host_count", "The initial launch plan must create each approved node exactly once.")
        user_data = change["after"].get("user_data_base64")
        if not isinstance(user_data, str) or not user_data:
            raise GuardDenied("resource", "The saved plan must pin the bootstrap for each node.")
        launches[node["node_id"]] = sha256(user_data.encode()).hexdigest()
    if launches.keys() != pending:
        raise GuardDenied("host_count", "The saved plan omitted a node from the approved fleet.")
    replacements = replacements or {}
    if replacements and (retry is None or manifest.get("unserved_replacements") != 1
                         or not replacements.keys() <= pending
                         or any(not INSTANCE.fullmatch(value) for value in replacements.values())):
        raise GuardDenied("host_count", "Replacement needs an exact approved unserved node.")
    return {"format": FORMAT, "operation_id": manifest["operation_id"], "manifest_sha256": manifest_sha256,
            "plan_sha256": plan_sha, "expires_at_ms": expires,
            "nodes": nodes, "allowed_launches": launches, **({"replacements": replacements} if replacements else {})}


def validate_request(deployment, node, request, user_data_hash):
    if any(key not in SIMPLE_FIELDS and not LIST_FIELDS.fullmatch(key) for key in request):
        raise GuardDenied("operation", "EC2 launch includes an option outside the approved fleet contract.")
    name = deployment["name"]
    defaults = {
        "Action": "RunInstances", "Version": "2016-11-15", "EbsOptimized": "true", "Placement.AvailabilityZone": node["zone"],
        "IamInstanceProfile.Name": f"{name}-runtime", "KeyName": f"{name}-operator",
        "MetadataOptions.HttpEndpoint": "enabled", "MetadataOptions.HttpTokens": "required",
        "MetadataOptions.HttpPutResponseHopLimit": "1", "MetadataOptions.HttpProtocolIpv6": "disabled",
        "MetadataOptions.InstanceMetadataTags": "disabled",
    }
    optional = {"Placement.Tenancy": "default", "Monitoring.Enabled": "false",
                "NetworkInterface.1.DeleteOnTermination": "true", "DisableApiTermination": "false",
                "InstanceInitiatedShutdownBehavior": "stop"}
    interfaces = any(key.startswith("NetworkInterface.") for key in request)
    if interfaces:
        if ("SubnetId" in request or "SecurityGroupId.1" in request or request.get("NetworkInterface.1.DeviceIndex") != "0"
                or request.get("NetworkInterface.1.AssociatePublicIpAddress") != "false"):
            raise GuardDenied("network", "EC2 launch must use its one private network interface.")
    elif "SubnetId" not in request or "SecurityGroupId.1" not in request:
        raise GuardDenied("network", "EC2 launch requires its approved private subnet and security group.")
    if (any(request.get(key) != value for key, value in defaults.items())
            or any(key in request and request[key] != value for key, value in optional.items())
            or (node["virtualization"] == "metal" and "CpuOptions.NestedVirtualization" in request)
            or not isinstance(user_data_hash, str) or not DIGEST.fullmatch(user_data_hash)
            or sha256(request.get("UserData", "").encode()).hexdigest() != user_data_hash):
        raise GuardDenied("operation", "EC2 launch does not match the approved profile or bootstrap.")
    tag_specs = {}
    for key, resource in request.items():
        if not key.startswith("TagSpecification.") or not key.endswith(".ResourceType"):
            continue
        if resource not in {"instance", "volume"} or resource in tag_specs:
            raise GuardDenied("required_tags", "EC2 launch cannot repeat or add resource tag specifications.")
        prefix = key.removesuffix(".ResourceType")
        tag_entries = [(value, request.get(field.removesuffix(".Key") + ".Value"))
                       for field, value in request.items() if field.startswith(prefix + ".Tag.") and field.endswith(".Key")]
        tags = dict(tag_entries)
        if len(tags) != len(tag_entries):
            raise GuardDenied("required_tags", "EC2 launch cannot repeat tag names.")
        tag_specs[resource] = tags
    identity = {"PaperplanesDeployment": name, "PaperplanesNode": node["node_id"], "PaperplanesHost": node["host_id"]}
    if any(tag_specs.get(kind, {}).get(key) != value for kind in ("instance", "volume") for key, value in identity.items()):
        raise GuardDenied("required_tags", "The instance and its disks must carry the approved fleet node identity.")
    disks = {}
    for index in range(1, 3):
        prefix = f"BlockDeviceMapping.{index}."
        device = request.get(prefix + "DeviceName")
        if not device or device in disks:
            raise GuardDenied("sandbox_storage", "The launch requires one root disk and one sandbox disk.")
        disks[device] = {key.removeprefix(prefix + "Ebs."): value for key, value in request.items()
                         if key.startswith(prefix + "Ebs.")}
    sandbox = disks.pop("/dev/sdf", None)
    root = disks.pop("/dev/sda1", None)
    baseline = {"VolumeType": "gp3", "DeleteOnTermination": "true", "Encrypted": "true"}
    if (sandbox != {**baseline, "VolumeSize": str(node["sandbox_volume_gib"]), "Iops": str(node["sandbox_volume_iops"]),
                    "Throughput": str(node["sandbox_volume_throughput"])}
            or not root or {key: root.get(key) for key in (*baseline, "VolumeSize")} != {**baseline, "VolumeSize": "24"}
            or root.get("Iops", "3000") != "3000" or root.get("Throughput", "125") != "125" or disks):
        raise GuardDenied("sandbox_storage", "EC2 disk settings differ from the approved node.")


class FleetLaunch:
    """Read and update a node reservation using the installation's S3 CAS ledger."""

    def __init__(self, transport, approval, node, parameters):
        self.transport = transport
        self.approval = approval
        self.node = node["node_id"]
        self.operation = approval["operation_id"]
        self.replaces = approval.get("replacements", {}).get(self.node)
        self.token = digest([self.operation, self.node, 1] if self.replaces else [self.operation, self.node])
        self.expected = {"approval_sha256": approval["manifest_sha256"], "zone": node["zone"],
                         "client_token_sha256": sha256(self.token.encode()).hexdigest(),
                         "request_sha256": digest({**parameters, "ClientToken": self.token}),
                         **({"replaces": self.replaces} if self.replaces else {})}

    def update(self, event_id=None, instance_id=None, live=()):
        for _ in range(5):
            ledger, etag = self.transport.read_control("launch")
            if ledger["active"] is not None:
                raise GuardDenied("host_count", "The installation has a legacy launch reservation.")
            fleets = ledger.setdefault("fleet", {})
            if any(self.node in rows for operation, rows in fleets.items() if operation != self.operation):
                raise GuardDenied("host_count", "This node already belongs to another launch approval.")
            nodes = fleets.setdefault(self.operation, {})
            saved = nodes.get(self.node)
            if (self.replaces and event_id is not None and saved and "replaces" not in saved
                    and saved.get("approval_sha256") == self.approval["manifest_sha256"]
                    and saved.get("instance_id") == self.replaces and self.node not in live):
                nodes[self.node] = {**self.expected, "event_id": event_id,
                                    "reservation_expires_at_ms": self.approval["expires_at_ms"]}
                try:
                    self.transport.write_control("launch", ledger, etag)
                except GuardDenied:
                    continue
                return nodes[self.node]
            if saved is not None and any(saved.get(key) != value for key, value in self.expected.items()):
                raise GuardDenied("host_count", "The repeated EC2 request differs from its reservation.")
            if saved is None:
                if self.replaces:
                    raise GuardDenied("host_count", "A replacement requires the original node reservation.")
                if event_id is None:
                    raise GuardDenied("host_count", "EC2 returned an instance without a launch reservation.")
                nodes[self.node] = {**self.expected, "event_id": event_id,
                                    "reservation_expires_at_ms": self.approval["expires_at_ms"]}
            elif instance_id is not None and "instance_id" not in saved:
                nodes[self.node] = {**saved, "instance_id": instance_id}
            elif instance_id is not None and saved["instance_id"] != instance_id:
                raise GuardDenied("host_count", "EC2 returned a different instance for the same reservation.")
            else:
                return saved
            try:
                self.transport.write_control("launch", ledger, etag)
            except GuardDenied:
                # Re-read after a racing writer or a failed conditional write.
                continue
            return nodes[self.node]
        raise GuardDenied("host_count", "EC2 launch reservation could not be confirmed.")

    def reserve(self, event, live=()):
        saved = self.update(event_id=event["event_id"], live=live)
        if min(self.approval["expires_at_ms"], saved.get("reservation_expires_at_ms", 0)) <= int(time.time() * 1000):
            raise GuardDenied("host_count", "The fleet launch reservation expired before EC2 dispatch.")
        if "instance_id" in saved and self.node not in live:
            raise GuardDenied("host_count", "A previously confirmed fleet instance is missing from live inventory.")
        self.publish("enrolling" if "instance_id" in saved else "replacing" if self.replaces else "launching")

    def record(self, instance):
        if not isinstance(instance, str) or not INSTANCE.fullmatch(instance):
            raise GuardDenied("host_count", "EC2 did not confirm one instance for the approved node.")
        self.update(instance_id=instance)
        self.publish("enrolling")

    def publish(self, phase):
        if phase not in NODE_PROGRESS_PHASES:
            raise ValueError("Unknown fleet node progress phase.")
        guard = self.transport.guard
        if guard.private.name != "private":
            return
        base = guard.private.parent
        path = base / "node-progress.json"
        try:
            with guard.audit_lock():
                current = read(base / "progress.json")
                if current["operation_id"] != self.operation or current["phase"] not in {"applying", "verifying", "recovery_required"}:
                    return
                binding = {"operation_id": self.operation, "revision_sha256": current["revision_sha256"],
                           "manifest_sha256": self.approval["manifest_sha256"]}
                previous = read(path) if path.exists() else {}
                nodes = {}
                if all(previous.get(key) == value for key, value in binding.items()):
                    nodes = {row["node_id"]: row for row in previous["nodes"]}
                old = nodes.get(self.node, {"sequence": 0})
                if old.get("phase") == phase or old.get("phase") == "enrolling" and phase != "replacing":
                    return
                nodes[self.node] = {"node_id": self.node, "sequence": old["sequence"] + 1, "phase": phase}
                write(path, {**binding, "phase": current["phase"], "sequence": current["sequence"],
                             "nodes": [nodes[key] for key in sorted(nodes)]}, mode=0o640, group=(base / "inbox").stat().st_gid)
        except (OSError, ValueError, KeyError):
            # Progress is diagnostic. The persisted launch reservation decides
            # whether a request is safe after a host or manager failure.
            return
