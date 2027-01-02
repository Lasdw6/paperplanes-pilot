"""Qualify candidates on disposable Ohio EC2 infrastructure from Windows."""
import argparse
from base64 import b64decode, b64encode
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from copy import copy
from datetime import datetime, timezone
from decimal import Decimal
import gzip
import json
import os
from pathlib import Path
import re
import shlex
import signal
import subprocess
import tempfile
from threading import Event, Lock
import time
from uuid import uuid4


HERE = Path(__file__).resolve().parent
CATALOG = json.loads((HERE / "runtime-capacity-candidates.json").read_bytes())
REGION = "us-east-2"
REGIONS = ("us-east-2", "us-east-1", "us-west-2", "eu-west-1")
STACK_LIMIT_MINUTES = 8
INSTANCE_LIMIT_MINUTES = 18
ALLOCATION_MINS = STACK_LIMIT_MINUTES + INSTANCE_LIMIT_MINUTES
# A result this late leaves too little time for a larger size, which starts more sandboxes.
LATEST_RESULT_SECONDS = (INSTANCE_LIMIT_MINUTES - 4) * 60
CALL_PAUSE_SECONDS = 3
POLL_SECONDS = 30
# How much slower a result may be than the earlier release on the same size, and
# than the same server without disk limits. A full burst is a single measurement.
RELEASE_MARGIN = {"median_ms": 1.10, "p95_ms": 1.15, "burst_ms": 1.25}
LIMITS_MARGIN = {"median_ms": 1.05, "p95_ms": 1.10, "burst_ms": 1.10}
SLOWEST_COLD_P95_MS = 3000
SWEEP_TYPES = tuple(f"{family}.{size}xlarge" for family in ("c8i", "m8i", "r8i") for size in (2, 4, 8))


@contextmanager
def locked(path):
    import msvcrt

    with path.open("a+b") as lock:
        while True:
            lock.seek(0)
            try:
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                break
            except OSError:
                time.sleep(0.2)
        try:
            yield
        finally:
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)


class AwsError(ValueError):
    def __init__(self, operation, stderr):
        match = re.search(r"An error occurred \(([^)]+)\)", stderr)
        self.code = match[1] if match else "CLI failure"
        if re.search(r"token has expired|expired token|SSO session.*expired|refresh failed", stderr, re.IGNORECASE):
            self.code = "ExpiredToken"
        super().__init__(f"{operation}: {self.code}")


class SpotUnavailable(RuntimeError):
    pass


class CleanupFailed(RuntimeError):
    pass


class Aws:
    def __init__(self, account, region=REGION):
        if region not in REGIONS:
            raise ValueError("AWS region is outside the acceptance harness")
        self.account = account
        self.region = region
        self.lock = Path.home() / ".t3/aws-serial.lock"
        self.thread_lock = Lock()
        self.env = {key: value for key, value in os.environ.items() if not key.startswith("AWS_")}
        self.env.update(AWS_PAGER="", AWS_MAX_ATTEMPTS="2", AWS_CLI_OUTPUT_ENCODING="UTF-8")

    def invoke(self, *args):
        answer = subprocess.run(["aws", "--profile", "pprplanes", "--region", self.region, "--no-cli-pager",
                                 "--output", "json", "--cli-connect-timeout", "8", "--cli-read-timeout", "20", *args],
                                env=self.env, capture_output=True, encoding="utf-8", errors="replace", timeout=60)
        if answer.returncode:
            raise AwsError(" ".join(args[:2]), answer.stderr)
        return json.loads(answer.stdout) if answer.stdout else {}

    def paced(self, *args):
        """Make one call under the shared lock, then leave the lock free for a while."""
        with self.thread_lock:
            try:
                with locked(self.lock):
                    return self.invoke(*args)
            finally:
                time.sleep(CALL_PAUSE_SECONDS)

    def __call__(self, *args, change=False):
        identity = ("sts", "get-caller-identity")
        if change or args == identity:
            result = self.paced(*identity)
            if result["Account"] != self.account:
                raise ValueError("AWS account differs from the approved test account")
            if not change:
                return result
        return self.paced(*args)


def disk_limits(capacity):
    """The node settings that the runtime's Terraform module writes for sandbox_disk_limits."""
    throughput, iops = capacity["sandbox_volume_throughput"], capacity["sandbox_volume_iops"]
    return {"PP_NODE_DISK_READ_MIB_PER_SEC": str(throughput),
            "PP_NODE_DISK_WRITE_MIB_PER_SEC": str(throughput * 4 // 5),
            "PP_NODE_DISK_WRITE_IOPS": str(iops * 4 // 5)}


def repeats(args):
    size = getattr(args, "repeat_comparison", None)
    return size is not None and size == args.instance_type


def userdata(args, capacity):
    limits = disk_limits(capacity) if args.sandbox_disk_limits else {}
    # The timer comes first, so the server also ends itself when a later step fails.
    script = (f"#!/bin/bash\nshutdown -P +{INSTANCE_LIMIT_MINUTES}\nset -euo pipefail\numask 077\n"
            f"export RUNTIME_TAG={shlex.quote(args.runtime_tag)} RUNTIME_COMMIT={args.runtime_commit} "
            f"TERRAFORM_MODULE_COMMIT={args.terraform_module_commit} "
            f"RUNTIME_CHECKSUMS={args.runtime_checksums_sha256} SLOTS={capacity['max_sandboxes']} "
            f"DISK_GIB={capacity['sandbox_volume_gib']} CREATE_MODE={args.mode} "
            f"DISK_LIMITS={shlex.quote(' '.join(f'{key}={value}' for key, value in limits.items()))} "
            f"SLEEP_ENABLED={'true' if args.sleep_enabled else 'false'}\n" +
            ("export REPEAT_COMPARISON=true\n" if repeats(args) else "") +
            (HERE / "capacity_bootstrap.sh").read_text() +
            '\npython3 /root/ppr-capacity-workload.py "$SLOTS" /root/ppr-capacity-tokens.json "$CREATE_MODE" "$TERRAFORM_MODULE_COMMIT"\n').replace(
                "# WORKLOAD", "cat >/root/ppr-capacity-workload.py <<'PY_WORKLOAD'\n" +
                (HERE / "capacity_workload.py").read_text() + "PY_WORKLOAD").encode()
    # EC2 accepts 16 KiB. Cloud-init unpacks a compressed script.
    packed = gzip.compress(script, mtime=0)
    if len(packed) > 16 * 1024:
        raise ValueError("the server script is larger than EC2 accepts")
    return packed


def template(args, capacity, zone, ami, run, spot_ceiling):
    def ref(name):
        return {"Ref": name}

    def resource(kind, **properties):
        return {"Type": "AWS::EC2::" + kind, "Properties": properties}

    tags = [{"Key": "ppr.test", "Value": run}]
    root_device = ami["RootDeviceName"]
    gp3 = {"Encrypted": True, "VolumeType": "gp3", "DeleteOnTermination": True}
    volumes = [{"DeviceName": root_device, "Ebs": {**gp3, "VolumeSize": 20}},
               {"DeviceName": "/dev/sdf", "Ebs": {**gp3, "VolumeSize": capacity["sandbox_volume_gib"],
                                                 "Iops": capacity["sandbox_volume_iops"],
                                                 "Throughput": capacity["sandbox_volume_throughput"]}}]
    network = {"DeviceIndex": 0, "AssociatePublicIpAddress": True, "DeleteOnTermination": True,
               "SubnetId": ref("Subnet"), "Groups": [ref("Firewall")]}
    data = {
        "ImageId": args.ami_id, "InstanceType": args.instance_type, "BlockDeviceMappings": volumes,
        "MetadataOptions": {"HttpEndpoint": "enabled", "HttpTokens": "required", "HttpPutResponseHopLimit": 1},
        "NetworkInterfaces": [network], "InstanceInitiatedShutdownBehavior": "terminate",
        "UserData": b64encode(userdata(args, capacity)).decode(),
        "TagSpecifications": [{"ResourceType": kind, "Tags": tags} for kind in ("instance", "network-interface", "volume")],
    }
    if capacity["virtualization"] == "nested":
        data["CpuOptions"] = {"NestedVirtualization": "enabled"}
    if args.purchase == "spot":
        data["InstanceMarketOptions"] = {"MarketType": "spot", "SpotOptions": {
            "SpotInstanceType": "one-time", "InstanceInterruptionBehavior": "terminate", "MaxPrice": str(spot_ceiling),
        }}
        data["TagSpecifications"].append({"ResourceType": "spot-instances-request", "Tags": tags})
    return {"Resources": {
        "Vpc": resource("VPC", CidrBlock="10.194.0.0/24", EnableDnsSupport=True, Tags=tags),
        "Subnet": resource("Subnet", VpcId=ref("Vpc"), CidrBlock="10.194.0.0/28", AvailabilityZone=zone, Tags=tags),
        "Gateway": resource("InternetGateway", Tags=tags),
        "Attachment": resource("VPCGatewayAttachment", VpcId=ref("Vpc"), InternetGatewayId=ref("Gateway")),
        "Routes": resource("RouteTable", VpcId=ref("Vpc"), Tags=tags),
        "Internet": dict(resource("Route", RouteTableId=ref("Routes"), DestinationCidrBlock="0.0.0.0/0",
                                  GatewayId=ref("Gateway")), DependsOn="Attachment"),
        "Association": resource("SubnetRouteTableAssociation", SubnetId=ref("Subnet"), RouteTableId=ref("Routes")),
        "Firewall": resource("SecurityGroup", VpcId=ref("Vpc"), GroupDescription="Capacity test with no ingress",
                             SecurityGroupEgress=[{"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "CidrIp": "0.0.0.0/0"}
                                                  for port in (80, 443)], Tags=tags),
        "Launch": resource("LaunchTemplate", LaunchTemplateData=data, TagSpecifications=[{"ResourceType": "launch-template", "Tags": tags}]),
        "Instance": dict(resource("Instance", LaunchTemplate={"LaunchTemplateId": ref("Launch"),
                         "Version": {"Fn::GetAtt": ["Launch", "LatestVersionNumber"]}}), DependsOn=["Internet", "Association"]),
    }, "Outputs": {"Instance": {"Value": ref("Instance")}}}


def stack_status(aws, stack):
    return aws("cloudformation", "describe-stacks", "--stack-name", stack)["Stacks"][0]


def wait_stack(aws, stack, pending, deadline):
    while time.monotonic() < deadline:
        try:
            result = stack_status(aws, stack)
        except AwsError as error:
            if pending == "delete" and error.code == "ValidationError":
                return {"StackStatus": "DELETE_COMPLETE"}
            raise
        status = result["StackStatus"]
        if (pending == "create" and status != "CREATE_IN_PROGRESS"
                or pending == "delete" and status in {"DELETE_COMPLETE", "DELETE_FAILED"}):
            return result
        time.sleep(POLL_SECONDS)
    raise TimeoutError(f"stack {pending} did not finish")


def attest_cleanup(aws, run, stack):
    aws("cloudformation", "delete-stack", "--stack-name", stack, change=True)
    result = wait_stack(aws, stack, "delete", time.monotonic() + 600)
    if result["StackStatus"] != "DELETE_COMPLETE":
        raise RuntimeError(f"{run} cleanup failed with {result['StackStatus']}")
    tag = f"Name=tag:ppr.test,Values={run}"
    spot_state = "Name=state,Values=open,active"
    spot = aws("ec2", "describe-spot-instance-requests", "--filters", tag, spot_state)["SpotInstanceRequests"]
    if spot:
        aws("ec2", "cancel-spot-instance-requests", "--spot-instance-request-ids",
            *(request["SpotInstanceRequestId"] for request in spot), change=True)
        deadline = time.monotonic() + 180
        while spot and time.monotonic() < deadline:
            time.sleep(POLL_SECONDS)
            spot = aws("ec2", "describe-spot-instance-requests", "--filters", tag, spot_state)["SpotInstanceRequests"]
        if spot:
            raise RuntimeError(f"{run} still has {len(spot)} active Spot requests")
    return empty_inventory(aws, run)


def empty_inventory(aws, run):
    """Prove that nothing with this test tag is left. The tag may end in a wildcard."""
    tag = f"Name=tag:ppr.test,Values={run}"
    spot_state = "Name=state,Values=open,active"
    operations = (
        ("describe-instances", "Reservations", ["Name=instance-state-name,Values=pending,running,stopping,stopped"]),
        ("describe-volumes", "Volumes", []), ("describe-network-interfaces", "NetworkInterfaces", []),
        ("describe-vpcs", "Vpcs", []), ("describe-subnets", "Subnets", []),
        ("describe-security-groups", "SecurityGroups", []), ("describe-internet-gateways", "InternetGateways", []),
        ("describe-route-tables", "RouteTables", []), ("describe-launch-templates", "LaunchTemplates", []),
        ("describe-spot-instance-requests", "SpotInstanceRequests", [spot_state]),
    )
    for operation, key, filters in operations:
        found = aws("ec2", operation, "--filters", tag, *filters)[key]
        if found:
            raise RuntimeError(f"{run} still has {len(found)} {key}")
    return {key: 0 for _, key, _ in operations}


def spot_in_use(aws):
    """List Spot servers and requests of any test in this region."""
    reservations = aws("ec2", "describe-instances", "--filters", "Name=instance-lifecycle,Values=spot",
                       "Name=instance-state-name,Values=pending,running,shutting-down,stopping,stopped")["Reservations"]
    requests = aws("ec2", "describe-spot-instance-requests", "--filters", "Name=state,Values=open,active")["SpotInstanceRequests"]
    return sorted({f"{row['InstanceId']} {row['InstanceType']}" for group in reservations for row in group["Instances"]}
                  | {request["SpotInstanceRequestId"] for request in requests})


def attest_sweep_cleanup(aws):
    inventory = empty_inventory(aws, "ppr-capacity-*")
    # The AWS CLI reads all pages by itself.
    stacks = [stack["StackName"] for stack in aws("cloudformation", "describe-stacks")["Stacks"]
              if stack["StackName"].startswith("ppr-capacity-")]
    if stacks:
        raise RuntimeError(f"test stacks remain: {', '.join(stacks)}")
    return {**inventory, "Stacks": 0}


def slower_results(result, earlier, margin):
    """List the measurements that are slower than an earlier run by more than the margin."""
    slower = []
    for field in ("warm_create", "cold_create"):
        for value in ("median_ms", "p95_ms"):
            if result[field][value] > earlier[field][value] * margin[value]:
                slower.append(f"{field} {value} {result[field][value]:g} against {earlier[field][value]:g}")
    if result["burst_ms"] > earlier["burst_ms"] * margin["burst_ms"]:
        slower.append(f"burst_ms {result['burst_ms']:g} against {earlier['burst_ms']:g}")
    return slower


def slow_cold_starts(result):
    """List the cold starts that are too slow for any release, whatever the earlier one did."""
    rounds = {"qualification": result, **(result.get("comparison") or {})}
    return [f"{name} cold_create p95_ms {measured['cold_create']['p95_ms']:g}" for name, measured in rounds.items()
            if measured.get("cold_create", {}).get("p95_ms", 0) > SLOWEST_COLD_P95_MS]


def comparison_complete(record):
    """Whether a result has all timings with and without the disk limits."""
    comparison = record.get("comparison")
    sides = [comparison.get(name) for name in ("with_limits", "without_limits")] if isinstance(comparison, dict) else [None]
    return all(isinstance(side, dict) and side.get("burst_ms") and all(
        isinstance(side.get(field), dict) and side[field].get("median_ms") and side[field].get("p95_ms")
        for field in ("warm_create", "cold_create")) for side in sides)


def workload_result(output):
    # The Nitro serial stream can insert a timestamp in the middle of a line.
    output = re.sub(r"\[\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+\]", "", output)
    match = re.search(r"PAPERPLANES_CAPACITY_RESULT (\{[^\r\n]+\})", output)
    if not match:
        return None
    result = json.loads(match[1])
    for field, observations in re.findall(r"PAPERPLANES_CAPACITY_OBSERVATIONS (warm_create|cold_create) (\[[^\r\n]+\])", output):
        result[field]["observations_ms"] = json.loads(observations)
    for field in ("warm_create", "cold_create"):
        if field in result and len(result[field].get("observations_ms", [])) != result[field]["samples"]:
            raise ValueError(f"Missing observations for {field}")
    for name, measured in re.findall(r"PAPERPLANES_CAPACITY_COMPARISON (without_limits|with_limits) (\{[^\r\n]+\})", output):
        result.setdefault("comparison", {})[name] = json.loads(measured)
    if repeats := re.findall(r"PAPERPLANES_CAPACITY_REPEAT (without_limits|with_limits) (\{[^\r\n]+\})", output):
        result["comparison_repeats"] = [{"round": name, **json.loads(measured)} for name, measured in repeats]
    if stopped := re.search(r"PAPERPLANES_CAPACITY_REPEAT_STOPPED ([^\r\n]{1,200})", output):
        result["comparison_repeats_stopped"] = stopped[1]
    if result.get("compared") and not comparison_complete(result):
        raise ValueError("Missing the comparison without disk limits")
    return result


def console_result(aws, instance, deadline, guest_log):
    while time.monotonic() < deadline:
        output = aws("ec2", "get-console-output", "--instance-id", instance, "--latest").get("Output", "")
        if output and "PAPERPLANES_CAPACITY_RESULT" not in output and re.fullmatch("[A-Za-z0-9+/=\n]+", output):
            output = b64decode(output).decode(errors="replace")
        if output:
            guest_log.write_text(output, encoding="utf-8")
        if (result := workload_result(output)) is not None:
            return result
        failure = re.search(r"PAPERPLANES_CAPACITY_FAILED ([a-z]+:[0-9]+)", output)
        if failure:
            errors = re.findall(r"(?:RuntimeError|UnexpectedStatus): ([^\r\n]{1,200})", output[:failure.start()])
            detail = f" ({errors[-1]})" if errors else ""
            progress = ", ".join(re.findall(r"PAPERPLANES_CAPACITY_PROGRESS ([a-z]+=\d+)", output))
            raise RuntimeError(f"guest bootstrap or sandbox workload failed at {failure[1]}{detail}"
                               + (f"; verified {progress}" if progress else ""))
        time.sleep(POLL_SECONDS)
    raise TimeoutError("instance did not finish the sandbox workload")


def qualify(args, aws, capacity, cost, attempt, guest_log):
    selected, = aws("ec2", "describe-instance-types", "--instance-types", args.instance_type)["InstanceTypes"]
    features = selected["ProcessorInfo"]
    if (("x86_64" not in features["SupportedArchitectures"]) or args.purchase not in selected["SupportedUsageClasses"]
            or selected["VCpuInfo"]["DefaultVCpus"] != capacity["vcpu"]
            or selected["MemoryInfo"]["SizeInMiB"] != 1024 * capacity["memory_gib"]
            or bool(selected["BareMetal"]) != (capacity["virtualization"] == "metal")
            or (capacity["virtualization"] == "nested" and "nested-virtualization" not in features.get("SupportedFeatures", []))):
        raise ValueError("EC2 instance hardware or purchase option differs from the reviewed candidate")
    ami, = aws("ec2", "describe-images", "--image-ids", args.ami_id, "--owners", args.ami_owner)["Images"]
    if ami["Architecture"] != "x86_64" or ami["State"] != "available" or "ubuntu-noble" not in ami["Name"]:
        raise ValueError("use the reviewed Ubuntu Noble amd64 AMI")
    quota_code = "L-34B43A08" if args.purchase == "spot" else "L-1216C47A"
    quota = aws("service-quotas", "get-service-quota", "--service-code", "ec2", "--quota-code", quota_code)["Quota"]["Value"]
    if quota < capacity["vcpu"]:
        raise ValueError(f"{args.instance_type} needs {capacity['vcpu']} vCPUs and this EC2 quota is {quota:g}")
    offerings = aws("ec2", "describe-instance-type-offerings", "--location-type", "availability-zone", "--filters",
                    f"Name=instance-type,Values={args.instance_type}")["InstanceTypeOfferings"]
    zone = args.zone or sorted(row["Location"] for row in offerings)[0]
    if not any(row["Location"] == zone for row in offerings):
        raise ValueError("the selected zone does not offer the candidate")
    run = "ppr-capacity-" + uuid4().hex[:12]
    attempt.update(run=run, purchase=args.purchase, zone=zone)
    print(f"{run} {args.instance_type} {zone} {args.purchase} maximum estimate USD {cost:.2f}", flush=True)
    started = time.monotonic()
    stack = run
    with tempfile.TemporaryDirectory() as scratch:
        path = Path(scratch) / "template.json"
        path.write_text(json.dumps(template(args, capacity, zone, ami, run, Decimal(capacity["ohio_on_demand"]))))
        try:
            stack = aws("cloudformation", "create-stack", "--stack-name", run, "--template-body", "file://" + str(path),
                        "--tags", f"Key=ppr.test,Value={run}", "--timeout-in-minutes", str(STACK_LIMIT_MINUTES),
                        change=True)["StackId"]
            result = wait_stack(aws, stack, "create", started + STACK_LIMIT_MINUTES * 60 + 30)
            if result["StackStatus"] != "CREATE_COMPLETE":
                events = aws("cloudformation", "describe-stack-events", "--stack-name", stack)["StackEvents"]
                failed = next((row for row in events if row["ResourceStatus"] == "CREATE_FAILED"
                               and row["LogicalResourceId"] == "Instance"), {})
                reason = re.sub(r"\b[0-9]{12}\b", "[account]", failed.get("ResourceStatusReason", ""))[:300]
                failure = f"{run} launch failed with {result['StackStatus']} {reason}".rstrip()
                if args.purchase == "spot" and re.search(
                    r"InsufficientInstanceCapacity|UnfulfillableCapacity|SpotMaxPriceTooLow|"
                    r"not enough (?:Spot|capacity)|no Spot capacity|insufficient (?:Spot|capacity)|"
                    r"do not have sufficient [\w. -]+ capacity",
                    reason, re.IGNORECASE,
                ):
                    attempt["instance_never_launched"] = not any(
                        re.fullmatch(r"i-[a-f0-9]+", row.get("PhysicalResourceId", ""))
                        for row in events if row["LogicalResourceId"] == "Instance"
                    )
                    raise SpotUnavailable(failure)
                raise RuntimeError(failure)
            attempt["instance_launched"] = True
            instance = next(row["OutputValue"] for row in result["Outputs"] if row["OutputKey"] == "Instance")
            workload = console_result(aws, instance, started + ALLOCATION_MINS * 60, guest_log)
            expected = {"sandbox_creation": args.mode, "filesystem": "xfs", "filesystem_reflink": True,
                        "terraform_module_commit": args.terraform_module_commit, "over_limit_refused": True,
                        "release_files_verified": True, "sandbox_disk_limits": args.sandbox_disk_limits,
                        "node_disk_settings": disk_limits(capacity) if args.sandbox_disk_limits else {},
                        "sleep_enabled": args.sleep_enabled, "sandboxes_verified": capacity["max_sandboxes"]}
            if args.sandbox_disk_limits:
                expected["compared"] = True
            if args.mode in ("sequential", "sequential_and_burst"):
                expected["sequential_sandboxes_verified"] = capacity["max_sandboxes"]
            if args.mode in ("burst", "sequential_and_burst"):
                expected["burst_sandboxes_verified"] = capacity["max_sandboxes"]
            if any(workload.get(key) != value for key, value in expected.items()):
                raise ValueError("capacity workload did not verify the pinned configuration and planned limits")
            print(json.dumps({"run": run, **workload}), flush=True)
        finally:
            try:
                cleanup = attest_cleanup(aws, run, stack)
            except Exception as error:
                raise CleanupFailed(f"{run} teardown could not be verified: {error}") from error
            attempt["cleanup_inventory"] = cleanup
            print(json.dumps({"run": run, "cleanup_inventory": cleanup}), flush=True)
    return {
        "run": run, "completed_at": datetime.now(timezone.utc), "region": REGION, "zone": zone,
        "instance_type": args.instance_type, "ami_id": args.ami_id, "purchase": args.purchase,
        "runtime_commit": args.runtime_commit, "runtime_checksums_sha256": args.runtime_checksums_sha256,
        **capacity, **workload, "cleanup_verified": True, "cleanup_inventory": cleanup,
        "maximum_estimated_usd": str(cost), "elapsed_seconds": round(time.monotonic() - started),
    }


def maximum_cost(capacity):
    # Includes gp3, IPv4, and an allowance for data and AWS rounding.
    return (Decimal(capacity["ohio_on_demand"]) + Decimal("0.005")
            + Decimal(capacity["sandbox_volume_gib"] + 20) * Decimal("0.08") / 730
            + Decimal(max(0, capacity["sandbox_volume_iops"] - 3000)) * Decimal("0.005") / 730
            + Decimal(max(0, capacity["sandbox_volume_throughput"] - 125)) * Decimal("0.04") / 730
            ) * Decimal(ALLOCATION_MINS) / 60 + Decimal("0.15")


def launch_options(args, aws):
    if not args.sweep:
        return [(args.purchase, args.zone)]
    result = aws("ec2", "describe-instance-type-offerings", "--location-type", "availability-zone",
                 "--filters", f"Name=instance-type,Values={args.instance_type}")
    zones = sorted({row["Location"] for row in result["InstanceTypeOfferings"]})
    if args.zone in zones:
        zones.remove(args.zone)
        zones.insert(0, args.zone)
    if not zones:
        raise ValueError(f"No Ohio zones offer {args.instance_type}")
    if args.purchase == "on-demand":
        return [("on-demand", zones[0])]
    return [("spot", zone) for zone in zones] + [("on-demand", zones[0])]


def run_candidate(args, aws, evidence_path, capacity, cost, reserve, refund, stop):
    with evidence_path.open("x", encoding="utf-8") as report:
        attempts = []
        try:
            for index, (purchase, zone) in enumerate(launch_options(args, aws), 1):
                if stop.is_set():
                    raise RuntimeError("sweep stopped before launching this attempt")
                if index > 1 and not reserve(cost):
                    raise RuntimeError("remaining budget cannot cover another launch attempt")
                args.purchase, args.zone = purchase, zone
                attempt = {"maximum_estimated_usd": str(cost)}
                attempts.append(attempt)
                guest_log = evidence_path.with_name(f"{evidence_path.stem}-attempt-{index}.guest.log")
                try:
                    evidence = qualify(args, aws, capacity, cost, attempt, guest_log)
                except SpotUnavailable as error:
                    attempt["failed"] = str(error)
                    if attempt.get("instance_never_launched"):
                        # These stacks use VPC networking without any billed
                        # resources until EC2 allocates the instance and EBS.
                        assert attempt["cleanup_inventory"]
                        attempt["maximum_estimated_usd"] = "0"
                        refund(cost)
                    if not args.sweep:
                        raise
                    continue
                break
            else:
                raise RuntimeError("no launch option completed")
        except Exception as error:
            if attempts:
                attempts[-1].setdefault("failed", str(error))
            json.dump({"instance_type": args.instance_type, "failed": str(error), "attempts": attempts}, report)
            print(f"{args.instance_type}: {error}", flush=True)
            # A server that ran and did not finish its checks says something about the release.
            if attempts and attempts[-1].get("instance_launched") or isinstance(error, CleanupFailed) or isinstance(error, AwsError) and error.code in {
                "ExpiredToken", "ExpiredTokenException", "UnauthorizedSSOToken", "InvalidClientTokenId",
            }:
                stop.set()
            return False
        evidence["attempts"] = attempts
        evidence["slower"] = slower = []
        if earlier := args.earlier.get(args.instance_type):
            slower += [f"than the earlier release: {row}" for row in slower_results(evidence, earlier, RELEASE_MARGIN)]
        if comparison := evidence.get("comparison"):
            slower += [f"than without disk limits: {row}" for row in slower_results(
                comparison["with_limits"], comparison["without_limits"], LIMITS_MARGIN)]
        evidence["slow_cold_starts"] = too_slow = slow_cold_starts(evidence)
        if args.continue_when_slower:
            evidence["continue_when_slower"] = args.continue_when_slower
        print(json.dumps(evidence, default=str), file=report)
        print(json.dumps(evidence, default=str), flush=True)
        if slower:
            after = "the sweep goes on" if args.continue_when_slower else "no more servers will start"
            print(f"{args.instance_type} is slower, {after}: " + "; ".join(slower), flush=True)
        if too_slow:
            print(f"{args.instance_type} takes more than {SLOWEST_COLD_P95_MS} ms, no more servers will start: "
                  + "; ".join(too_slow), flush=True)
        late = evidence.get("seconds_since_boot", 0) > LATEST_RESULT_SECONDS
        if late:
            print(f"{args.instance_type} had less than 4 minutes left, no more servers will start", flush=True)
        if too_slow or late or slower and not args.continue_when_slower:
            stop.set()
            return False
        return True


def summary(kind, path):
    """One line about a size: how it was bought, how long it took and what makes its timings unfair."""
    if not path.exists():
        return f"{kind}: not started"
    try:
        record = json.loads(path.read_bytes())
    except ValueError:
        record = {}  # The file stays empty when the run is interrupted.
    attempts = record.get("attempts", [])
    bought = ", then ".join(f"{row.get('purchase', 'unknown')} in {row.get('zone', 'unknown')}" for row in attempts) or "no server"
    if "failed" in record:
        return f"{kind}: failed, {bought}: {record['failed']}"
    if "slower" not in record:
        return f"{kind}: unfinished"
    line = f"{kind}: {'slower' if record['slower'] else 'passed'}, {bought}"
    if seconds := record.get("seconds_since_boot"):
        line += f", result {seconds} s after boot, the server ends itself after {INSTANCE_LIMIT_MINUTES * 60} s"
    if (waited := record.get("template_waited_s", 0)) >= 1:
        line += f", waited {waited} s for the prepared image"
    if early := [field for field, ready in record.get("template_ready", {}).items() if not ready]:
        line += f", measured before the prepared image was ready: {', '.join(early)}"
    return line


def finish(args, aws, types):
    """Prove that nothing is left in AWS, then print the summary, also when the proof fails."""
    try:
        if args.sweep:
            inventory = attest_sweep_cleanup(aws)
            (args.evidence / "cleanup.json").write_text(json.dumps(inventory))
            print(json.dumps({"cleanup_inventory_of_all_tests": inventory}), flush=True)
    finally:
        for kind in types:
            print(summary(kind, args.evidence / (kind + ".json") if args.sweep else args.evidence), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("instance_type", nargs="?", metavar="INSTANCE_TYPE")
    parser.add_argument("--sweep", action="store_true", help="qualify all nine C8i, M8i and R8i 2xlarge through 8xlarge sizes")
    parser.add_argument("--only", action="append", choices=SWEEP_TYPES, help="limit a sweep to a selected size; repeat for retries")
    parser.add_argument("--probe-xlarge", action="store_true", help="also test c8i.xlarge without offering it")
    parser.add_argument("--parallel", type=int, choices=(1, 2, 3), default=1, help="concurrent sweep hosts, subject to AWS quotas")
    parser.add_argument("--account", required=True, help="approved AWS account used with pprplanes")
    parser.add_argument("--ami-id", required=True)
    parser.add_argument("--ami-owner", required=True)
    parser.add_argument("--runtime-tag", required=True)
    parser.add_argument("--runtime-commit", required=True)
    parser.add_argument("--runtime-checksums-sha256", required=True)
    parser.add_argument("--terraform-module-commit", required=True)
    parser.add_argument("--sandbox-disk-limits", action="store_true",
                        help="limit sandbox disk use as the Terraform module does, and compare with an unlimited runtime")
    parser.add_argument("--repeat-comparison", choices=SWEEP_TYPES, metavar="SIZE",
                        help="on this size, repeat the rounds with and without disk limits twice more, after everything else")
    parser.add_argument("--sleep-enabled", action="store_true",
                        help="allow sleep on the server as the Terraform module does for sleep_enabled")
    parser.add_argument("--earlier", type=Path, metavar="RECEIPTS",
                        help="results of an earlier release; stop the sweep when a size is slower")
    parser.add_argument("--continue-when-slower", metavar="DECISION",
                        help="start the next sizes although one is slower than the margins; "
                             "each result records this text, which says who decided it and why")
    parser.add_argument("--zone", choices=tuple(f"{REGION}{letter}" for letter in "abcdef"))
    parser.add_argument("--purchase", choices=("spot", "on-demand"), default="spot")
    workload = parser.add_mutually_exclusive_group()
    workload.add_argument("--burst", dest="mode", action="store_const", const="burst", help="diagnostic burst only")
    workload.add_argument("--both", dest="mode", action="store_const", const="sequential_and_burst",
                          help="run sequential and all-at-once qualification on the same host")
    parser.add_argument("--budget-usd", type=Decimal, default=Decimal("3.50"))
    parser.add_argument("--evidence", required=True, type=Path, help="new JSON file, or a new directory for --sweep")
    args = parser.parse_args()
    for key, pattern in {"account": "[0-9]{12}", "ami_owner": "[0-9]{12}", "ami_id": "ami-[a-f0-9]{17}",
                         "runtime_tag": "v[0-9][A-Za-z0-9.-]{0,78}", "runtime_commit": "[a-f0-9]{40}",
                         "terraform_module_commit": "[a-f0-9]{40}",
                         "runtime_checksums_sha256": "[a-f0-9]{64}"}.items():
        if not re.fullmatch(pattern, getattr(args, key)):
            parser.error(f"invalid {key}")
    if args.sweep and (args.instance_type or args.mode == "burst"):
        parser.error("--sweep runs both workloads and takes no instance type")
    if not args.sweep and (args.only or args.probe_xlarge or args.parallel != 1):
        parser.error("--only, --probe-xlarge and --parallel require --sweep")
    if args.continue_when_slower is not None and (not args.sweep or not args.continue_when_slower.strip()):
        parser.error("--continue-when-slower requires --sweep and the decision in words")
    if not args.sweep and args.instance_type not in CATALOG:
        parser.error("choose a candidate instance type or specify --sweep")
    args.mode = "sequential_and_burst" if args.sweep else (args.mode or "sequential")
    if args.sandbox_disk_limits and args.mode != "sequential_and_burst":
        parser.error("--sandbox-disk-limits needs --both or --sweep")
    args.earlier = {row["instance_type"]: row for row in json.loads(args.earlier.read_bytes())["qualified"]} if args.earlier else {}
    types = tuple(dict.fromkeys(args.only or SWEEP_TYPES)) if args.sweep else (args.instance_type,)
    if args.probe_xlarge:
        types += ("c8i.xlarge",)
    costs = {kind: maximum_cost(CATALOG[kind]) for kind in types}
    total = sum(costs.values())
    minimum_budget = total.quantize(Decimal("0.01"), rounding="ROUND_CEILING")
    if not args.budget_usd.is_finite() or not total <= args.budget_usd <= Decimal("15"):
        parser.error(f"the bounded run needs a budget of at least USD {minimum_budget} and at most USD 15")
    if os.name != "nt":
        parser.error("run from Windows to share the AWS CLI lock")
    signal.signal(signal.SIGBREAK, signal.default_int_handler)
    aws = Aws(args.account)
    aws("sts", "get-caller-identity")
    with locked(Path.home() / ".t3/ppr-capacity-run.lock"):
        if args.sweep:
            args.evidence.mkdir()
        if args.sweep and (used := spot_in_use(aws)):
            parser.error("another test is using Spot capacity in this region: " + ", ".join(used))
        parallel = args.parallel
        if parallel > 1:
            vpcs = len(aws("ec2", "describe-vpcs")["Vpcs"])
            vpc_quota = aws("service-quotas", "get-service-quota", "--service-code", "vpc",
                            "--quota-code", "L-F678F1CE")["Quota"]["Value"]
            cpu_quotas = [aws("service-quotas", "get-service-quota", "--service-code", "ec2",
                              "--quota-code", code)["Quota"]["Value"] for code in ("L-34B43A08", "L-1216C47A")]
            parallel = min(parallel, int(vpc_quota) - vpcs, int(min(cpu_quotas) // max(CATALOG[k]["vcpu"] for k in types)))
            if parallel < 1:
                parser.error("AWS quotas leave no room for a sweep host")

        remaining = args.budget_usd - total
        budget_lock = Lock()
        stop = Event()

        def reserve(cost):
            nonlocal remaining
            with budget_lock:
                if cost > remaining:
                    return False
                remaining -= cost
                return True

        def refund(cost):
            nonlocal remaining
            with budget_lock:
                remaining += cost

        def run(kind):
            candidate = copy(args)
            candidate.instance_type = kind
            destination = args.evidence / (kind + ".json") if args.sweep else args.evidence
            return run_candidate(candidate, aws, destination, CATALOG[kind], costs[kind], reserve, refund, stop)

        print(f"Primary attempts maximum estimate USD {minimum_budget}; at most {parallel} hosts", flush=True)
        # The first server shows whether the setup works before any others start.
        try:
            passed = [run(types[0])]
            if passed[0]:
                with ThreadPoolExecutor(max_workers=parallel) as workers:
                    try:
                        passed += workers.map(run, types[1:])
                    except BaseException:
                        stop.set()
                        raise
        finally:
            finish(args, aws, types)
        print(f"Maximum estimate for reserved attempts USD {args.budget_usd - remaining:.2f}", flush=True)
        if not all(passed):
            raise SystemExit(1)


if __name__ == "__main__":
    main()
