"""Customer-owned deployment limits for the provisioner's approved apply."""
from contextlib import contextmanager
from contextvars import ContextVar
import fcntl
from http.client import HTTPException
from ipaddress import ip_network
import json
import os
import re
import subprocess
import time
from uuid import UUID, uuid4

from fleet_gate import encoded, read, write


HOST_OPERATIONS = {
    ("sts", "get-caller-identity"), ("ec2", "describe-instances"), ("ec2", "describe-availability-zones"),
    ("ec2", "describe-instance-type-offerings"), ("ec2", "describe-spot-price-history"),
    ("ec2", "describe-instance-types"), ("service-quotas", "get-service-quota"), ("route53", "get-hosted-zone"),
    ("ec2", "describe-vpcs"), ("ec2", "describe-internet-gateways"), ("ec2", "describe-addresses"),
    ("ec2", "describe-nat-gateways"), ("ec2", "describe-subnets"),
    ("s3api", "get-bucket-versioning"), ("s3api", "get-bucket-encryption"), ("s3api", "get-public-access-block"),
    ("s3api", "get-bucket-policy"), ("s3api", "head-object"),
    ("ssm", "send-command"), ("ssm", "get-command-invocation"),
}
EC2_RESOURCE = re.compile(r"(?:i|ami|sg|sgr|subnet|vpc|vpce|igw|rtb|nat|eipalloc|vol|eni|key|lt)-[a-f0-9]{8,17}\Z")
CLI_REQUEST_ID = re.compile(r"['\"](?:x-amz(?:n)?-request-?id|requestid)['\"]\s*:\s*['\"]([a-zA-Z0-9-]{12,64})", re.I)
AUDIT_PHASES = {"intent", "result", "denial"}
AUDIT_RECOVERY_MS = 120_000
# https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_PutLogEvents.html
AUDIT_BATCH_RECORDS = 10_000
AUDIT_BATCH_BYTES = 1_048_576
AUDIT_RECORD_OVERHEAD = 26
AUDIT_BATCH_SPAN_MS = 24 * 60 * 60 * 1000
AUDIT_DELIVERY_SECONDS = 15
AUDIT_READ_ATTEMPTS = 3
request_deadline = ContextVar("request_deadline", default=None)


def remaining_request_time(default=35):
    deadline = request_deadline.get()
    if deadline is None:
        return default
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("guarded AWS request deadline elapsed")
    return min(remaining, default)


class GuardDenied(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class AuditExpired(GuardDenied):
    def __init__(self):
        super().__init__("audit_unavailable", "CloudWatch rejected an audit record outside its retention window.")


class AuditRejected(GuardDenied):
    """CloudWatch refused part of a request: records[:expired] for good, and records[future:] until later.

    It accepted records[accepted:future]. Records between expired and accepted have to be sent alone.
    """

    def __init__(self, expired, accepted, future):
        super().__init__("audit_unavailable", "CloudWatch did not accept every audit record.")
        self.expired, self.accepted, self.future = expired, max(expired, accepted), max(expired, accepted, future)


def supported_instance(kind, virtualization):
    if virtualization == "nested":
        return bool(re.fullmatch(r"[cmr]8i\.(large|xlarge|[0-9]+xlarge)", kind))
    return (virtualization == "metal" and not re.match(r"[cmr][0-9]+g", kind)
            and bool(re.fullmatch(r"[cmr][0-9]+[a-z0-9-]*\.metal(?:-[0-9]+xl)?", kind)))


def check_deployment(deployment, limits):
    if deployment["region"] not in limits["regions"]:
        raise GuardDenied("region", "The deployment region is outside the stack's allowlist.")
    kind = deployment["instance_type"]
    if kind not in limits["instance_types"] or not supported_instance(kind, deployment["virtualization"]):
        raise GuardDenied("instance_type", "The instance type is outside the stack's allowlist.")
    if not 0 < deployment["host_count"] <= limits["max_hosts"]:
        raise GuardDenied("host_count", "The deployment exceeds the stack's host limit.")
    if deployment.get("existing_network") or deployment["vpc_cidr"] != limits["vpc_cidr"]:
        raise GuardDenied("network", "The deployment must use the stack-approved private network.")


def check_plan(plan, deployment, limits):
    check_deployment(deployment, limits)
    changes = {row["address"]: row for row in plan["resource_changes"] if row["mode"] == "managed"}
    hosts = [row for row in changes.values() if row["type"] == "aws_instance"
             and row["change"]["after"] is not None]
    if len(hosts) != deployment["host_count"]:
        raise GuardDenied("host_count", "The saved plan does not have the approved host count.")
    vpc = changes.get("module.host.aws_vpc.host[0]")
    subnet = changes.get("module.host.aws_subnet.host[0]")
    group = changes.get("module.host.aws_security_group.host")
    if not all((vpc, subnet, group)):
        raise GuardDenied("network", "The plan must use its dedicated VPC, private subnet and host security group.")
    network = ip_network(limits["vpc_cidr"])
    expected_cidr = str(next(network.subnets(prefixlen_diff=2)))
    if (vpc["change"]["after"]["cidr_block"] != str(network)
            or subnet["change"]["after"]["cidr_block"] != expected_cidr
            or subnet["change"]["after"]["map_public_ip_on_launch"]):
        raise GuardDenied("network", "The saved plan changes the approved network or permits public host addresses.")
    module = plan["configuration"]["root_module"]["module_calls"]["host"]["module"]
    definitions = {row["address"]: row["expressions"] for row in module["resources"]}
    required_links = (
        ("aws_subnet.host", "vpc_id", "local.vpc_id"),
        ("aws_security_group.host", "vpc_id", "local.vpc_id"),
        ("aws_instance.host", "subnet_id", "local.host_subnet"),
        ("aws_instance.host", "vpc_security_group_ids", "aws_security_group.host.id"),
    )
    for resource, attribute, reference in required_links:
        if reference not in definitions.get(resource, {}).get(attribute, {}).get("references", []):
            raise GuardDenied("network", "The plan does not bind the host to its dedicated network and security group.")
    for row in [vpc, subnet, group, *hosts]:
        value = row["change"]["after"]
        tags = value["tags"] or {}
        if any(tags.get(key) != expected for key, expected in limits["required_tags"].items()):
            raise GuardDenied("required_tags", "The saved plan is missing required installation tags.")
    for host in hosts:
        value = host["change"]["after"]
        if value["ami"] != deployment["ami_id"]:
            raise GuardDenied("ami_owner", "The saved plan does not use the checksum-pinned release's AMI.")
        if value["instance_type"] != deployment["instance_type"]:
            raise GuardDenied("instance_type", "The saved plan changes the approved instance type.")
        if deployment["virtualization"] == "nested" and not any(
                option.get("nested_virtualization") == "enabled" for option in value.get("cpu_options", [])):
            raise GuardDenied("instance_type", "The saved plan does not enable nested virtualization.")
        if value["associate_public_ip_address"] is not False:
            raise GuardDenied("network", "The sandbox host must have a private address only.")
        if deployment.get("pin_agent_capacity"):
            disks = value.get("ebs_block_device") or []
            expected = {
                "device_name": "/dev/sdf", "volume_type": "gp3", "encrypted": True, "delete_on_termination": True,
                "volume_size": deployment["sandbox_volume_gib"], "iops": deployment["sandbox_volume_iops"],
                "throughput": deployment["sandbox_volume_throughput"],
            }
            if len(disks) != 1 or any(disks[0].get(key) != setting for key, setting in expected.items()):
                raise GuardDenied("sandbox_storage", "The saved plan changes the pinned sandbox volume or its performance.")


class AwsGuard:
    def __init__(self, config, private, caller):
        self.config = config
        self.limits = config["aws_guard"]
        self.deployment = config["deployment"]
        self.private = private
        self.caller = caller
        self.transports = {}

    def record(self, operation, decision, *, resources=(), request_id=None, error=None, result=None):
        now = int(time.time() * 1000)
        return {"time_ms": now, "op": operation, "request_id": request_id, "resource_ids": list(resources),
                "guard_decision": decision, "caller": self.caller, "error_code": error, "result": result}

    def deliver(self, records):
        events = [{"timestamp": item["time_ms"], "message": encoded(item)} for item in records]
        # Use the instance role. The Terraform roles cannot write the audit stream.
        from aws_transport import audit_log, aws_error_code

        payload = encoded({"logGroupName": self.limits["log_group"], "logStreamName": "controller", "logEvents": events}).encode()
        headers = {"content-type": "application/x-amz-json-1.1", "x-amz-target": "Logs_20140328.PutLogEvents"}
        # The sender holds the outbox. End it even when nobody set a deadline or the reply trickles in.
        limit = time.monotonic() + AUDIT_DELIVERY_SECONDS
        token = request_deadline.set(min(limit, request_deadline.get() or limit))
        try:
            status, reply, body = audit_log.send(self.deployment["region"], headers, payload)
            response = json.loads(body or "{}") if status == 200 else {}
            if not isinstance(response, dict):
                raise ValueError("invalid CloudWatch acknowledgement")
            rejected = response.get("rejectedLogEventsInfo", {})
            if not isinstance(rejected, dict):
                raise ValueError("invalid CloudWatch rejection details")
        except (OSError, HTTPException, ValueError) as cause:
            raise GuardDenied("audit_unavailable", "The customer CloudWatch audit stream is unavailable.") from cause
        finally:
            request_deadline.reset(token)
        count = len(records)
        if status == 400 and count > 1 and aws_error_code("logs", reply, body) == "InvalidParameterException":
            raise AuditRejected(0, count, count)
        if status != 200:
            raise GuardDenied("audit_unavailable", "The customer CloudWatch audit stream did not acknowledge the record.")
        if not rejected:
            return

        def index(key):
            value = rejected.get(key)
            return value if type(value) is int and value >= 0 else None

        old, expired, future = map(index, ("tooOldLogEventEndIndex", "expiredLogEventEndIndex", "tooNewLogEventStartIndex"))
        if (old, expired, future) == (None, None, None):
            raise GuardDenied("audit_unavailable", "The customer CloudWatch audit stream did not acknowledge the record.")
        end = max(old or 0, expired or 0)
        if count == 1 and (old, expired) != (None, None):
            raise AuditExpired()
        # AWS documents that the old end is outside its range and the new start inside. It does not document
        # the expired end, and an old end of 0 names no record. The record on such a boundary is sent alone.
        unclear = end == expired or end == old == 0
        raise AuditRejected(end, end + unclear, count if future is None else future)

    def deliver_batch(self, batch, required_intent):
        expired, unclear, accepted = [], [], batch
        try:
            self.deliver([event for _, event in batch])
        except AuditExpired:
            expired, accepted = batch, []
        except AuditRejected as answer:
            expired, unclear = batch[:answer.expired], batch[answer.expired:answer.accepted]
            accepted = batch[answer.accepted:answer.future]
        for path, _ in accepted:
            path.unlink()
        for path, _ in expired:
            if path != required_intent:
                self.quarantine(path)
        acknowledged = any(path == required_intent for path, _ in accepted)
        for item in unclear:
            try:
                acknowledged = self.deliver_batch([item], required_intent) or acknowledged
            except GuardDenied:
                if item[0] == required_intent:
                    raise
        if any(path == required_intent for path, _ in expired):
            raise AuditExpired()
        return acknowledged

    def deliver_ready(self, ready, required_intent):
        """Send (path, event) pairs in as few requests as CloudWatch allows. A file leaves only after its acknowledgement."""
        acknowledged = False
        batches = []
        for path, event in sorted(ready, key=lambda item: (item[1]["time_ms"], item[1]["phase"] != "intent")):
            size = len(encoded(event).encode()) + AUDIT_RECORD_OVERHEAD
            if (not batches or len(batches[-1][0]) >= AUDIT_BATCH_RECORDS or batches[-1][1] + size > AUDIT_BATCH_BYTES
                    or event["time_ms"] - batches[-1][0][0][1]["time_ms"] >= AUDIT_BATCH_SPAN_MS):
                batches.append([[], 0])
            batches[-1][0].append((path, event))
            batches[-1][1] += size
        for batch, _ in batches:
            acknowledged = self.deliver_batch(batch, required_intent) or acknowledged
        return acknowledged

    @contextmanager
    def audit_lock(self, waiting_for=None):
        """Hold the outbox. Yield None instead if another caller delivers the record in waiting_for first."""
        outbox = self.private / "aws-audit-outbox"
        outbox.mkdir(mode=0o700, exist_ok=True)
        with (outbox / "delivery.lock").open("a", encoding="ascii") as lock:
            if request_deadline.get() is None:
                fcntl.flock(lock, fcntl.LOCK_EX)
            else:
                while True:
                    remaining = remaining_request_time()
                    try:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        break
                    except BlockingIOError:
                        if waiting_for is not None and not waiting_for.exists():
                            yield None
                            return
                        time.sleep(min(0.05, remaining))
            yield outbox

    def quarantine(self, path):
        dead_letter = self.private / "aws-audit-dead-letter"
        dead_letter.mkdir(mode=0o700, exist_ok=True)
        destination = dead_letter / path.name
        os.replace(path, destination)
        for directory in (dead_letter, path.parent, self.private):
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        return destination

    def acknowledge_audit(self, event_id, phase):
        if not isinstance(event_id, UUID) or phase not in AUDIT_PHASES:
            raise ValueError("Select an audit event UUID and phase.")
        with self.audit_lock() as outbox:
            path = outbox / f"{event_id}-{phase}.json"
            if (time.time() * 1000 - path.stat().st_mtime * 1000 < AUDIT_RECOVERY_MS
                    or self.audit_event_active(outbox / f"{event_id}.lease")):
                raise ValueError("Only historical audit records can be acknowledged.")
            return self.quarantine(path)

    def audit_event_active(self, path):
        try:
            with path.open("rb") as lease:
                fcntl.flock(lease, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        except FileNotFoundError:
            pass
        return False

    def flush(self, record=None):
        with self.audit_lock(record) as outbox:
            if outbox is not None:
                self.flush_locked(outbox)

    def flush_locked(self, outbox, required_intent=None):
        ready = []
        for path in sorted(outbox.glob("*.json")):
            try:
                event = read(path)
                if (not isinstance(event, dict) or not isinstance(event.get("phase"), str) or event["phase"] not in AUDIT_PHASES
                        or type(event.get("time_ms")) is not int or "result" not in event
                        or path.name != f"{event.get('event_id')}-{event['phase']}.json"):
                    raise ValueError("invalid audit record")
            except OSError as cause:
                raise GuardDenied("audit_unavailable", f"Review the unreadable customer audit record {path.name}.") from cause
            except ValueError:
                # Keep the file for review without holding back every other record.
                self.quarantine(path)
                continue
            now = int(time.time() * 1000)
            if event["phase"] == "intent":
                pending = outbox / f"{event['event_id']}-result.json"
                if not pending.exists():
                    write(pending, {**event, "time_ms": now, "phase": "result", "result": "dispatch_pending"})
            if event["result"] == "dispatch_pending":
                lease = outbox / f"{event['event_id']}.lease"
                if event["time_ms"] > now - AUDIT_RECOVERY_MS or self.audit_event_active(lease):
                    continue
                event = {**event, "result": "response_unknown"}
                write(path, event)
                lease.unlink(missing_ok=True)
            ready.append((path, event))
        # Every caller saves its record before it waits for the lock, so one request can carry them all.
        acknowledged = self.deliver_ready(ready, required_intent)
        if required_intent is not None and not acknowledged:
            raise GuardDenied("audit_unavailable", "CloudWatch did not acknowledge the current mutation intent.")

    @contextmanager
    def track(self, operation, resources=(), *, mutation):
        event = {**self.record(operation, "allow", resources=resources, result="dispatch_pending"),
                 "event_id": str(uuid4()), "phase": "result"}
        # Replay also runs in other processes. The kernel releases this lease if
        # the request process exits, even if its recovery marker is left behind.
        outbox = self.private / "aws-audit-outbox"
        outbox.mkdir(mode=0o700, exist_ok=True)
        lease_path = outbox / f"{event['event_id']}.lease"
        with lease_path.open("xb") as lease:
            fcntl.flock(lease, fcntl.LOCK_EX)
            try:
                self.begin_tracked(event, mutation)
                yield event
            finally:
                lease_path.unlink(missing_ok=True)

    def begin_tracked(self, event, mutation):
        if not mutation:
            # Nothing has to reach CloudWatch before a read, and the event lease already protects this marker.
            write(self.private / "aws-audit-outbox" / f"{event['event_id']}-result.json", event)
            return
        with self.audit_lock() as outbox:
            result = outbox / f"{event['event_id']}-result.json"
            intent = outbox / f"{event['event_id']}-intent.json"
            write(intent, {**event, "phase": "intent", "result": "authorized"})
            try:
                self.flush_locked(outbox, required_intent=intent)
            except GuardDenied:
                write(result, {**event, "result": "not_dispatched", "error_code": "audit_unavailable"})
                raise
            event["time_ms"] = int(time.time() * 1000)
            write(result, event)

    def replay(self):
        while True:
            try:
                self.flush()
            except (GuardDenied, OSError):
                pass
            time.sleep(30)

    def accepted(self, path):
        """A record leaves the outbox only when CloudWatch accepts it or when it moves to the dead letters."""
        return not path.exists() and not (self.private / "aws-audit-dead-letter" / path.name).exists()

    def finish(self, event, request_id, result, *, required=False):
        """Save and send the result. With required, fail unless CloudWatch accepted this event's own record."""
        # The active event lease keeps replay from replacing the pending result.
        path = self.private / "aws-audit-outbox" / f"{event['event_id']}-result.json"
        if path.exists() and read(path)["result"] == "dispatch_pending":
            write(path, {**event, "time_ms": int(time.time() * 1000), "request_id": request_id, "result": result})
            for attempt in range(AUDIT_READ_ATTEMPTS if required else 1):
                if attempt:
                    time.sleep(0.2)
                try:
                    self.flush(path)
                except (GuardDenied, TimeoutError):
                    # Keep the durable result for replay if delivery is unavailable or out of time.
                    pass
                if not path.exists():
                    break
        if required and not self.accepted(path):
            remaining_request_time()
            raise GuardDenied("audit_unavailable", "CloudWatch did not accept the audit record for this read.")

    def audit(self, operation, decision, **fields):
        event = {**self.record(operation, decision, **fields), "event_id": str(uuid4()),
                 "phase": "denial" if decision == "deny" else "result"}
        with self.audit_lock() as outbox:
            write(outbox / f"{event['event_id']}-{event['phase']}.json", event)
            self.flush_locked(outbox)

    def ec2(self, env, operation, args, resources=()):
        if operation not in {"describe-images", "describe-instances"}:
            raise GuardDenied("operation", "This AWS operation is outside the controller's allowlist.")
        try:
            return self.aws(env, "ec2", operation, [*args, "--no-paginate"], resources=resources)
        except subprocess.SubprocessError as error:
            raise GuardDenied("aws_unavailable", "The controller could not verify AWS capacity or AMI ownership.") from error

    def host_call(self, env, service, operation, args):
        if not self.config.get("aws_transport"):
            raise GuardDenied("operation", "The guarded AWS transport is required for host operations.")
        private_key_read = (self.config.get("test_runtime_key_parameter")
                            and (service, operation) == ("ssm", "get-parameter"))
        if (service, operation) not in HOST_OPERATIONS and not private_key_read:
            self.audit("fleet.host", "deny", error="operation")
            raise GuardDenied("operation", "This AWS operation is outside the controller's host allowlist.")
        return self.aws(env, service, operation, args, resources=[value for value in args if EC2_RESOURCE.fullmatch(value)])

    def transport(self, phase, session="ppr-controller"):
        from aws_transport import GuardedTransport

        key = (phase, session)
        transport = self.transports.get(key)
        if transport is None:
            transport = GuardedTransport(self.config, self.private, phase, self.caller, session)
            self.transports[key] = transport
        return transport

    def aws(self, env, service, operation, args, *, resources):
        if self.config.get("aws_transport"):
            from aws_transport import guarded_environment, isolated_command

            transport = self.transport(env["AWS_PROFILE"], env.get("PPR_AWS_SESSION", "ppr-controller"))
            with guarded_environment(self.config, self.private, env, self.caller, transport=transport) as scoped:
                command = isolated_command(["aws", "--region", self.deployment["region"], service, operation, *args, "--output", "json"])
                result = subprocess.run(command, env=scoped, check=False, capture_output=True,
                                        text=True, timeout=remaining_request_time(45))
            if result.returncode:
                raise subprocess.CalledProcessError(result.returncode, [service, operation])
            return json.loads(result.stdout or "{}")
        check_deployment(self.deployment, self.limits)
        # Capture IDs in memory. The AWS CLI debug stream can contain credentials,
        # request bodies and AWS responses and is never forwarded to a log sink.
        command = ["aws", "--region", self.deployment["region"], service, operation, *args, "--output", "json", "--debug"]
        try:
            result = subprocess.run(command, check=False, timeout=remaining_request_time(15), capture_output=True, text=True,
                                    env={**env, "AWS_MAX_ATTEMPTS": "1"})
        except subprocess.TimeoutExpired as error:
            self.audit(service + ":" + operation, "allow", resources=resources, result="timeout")
            raise subprocess.TimeoutExpired(command[:6], error.timeout) from None
        # Match response header lines only, so customer-controlled response bodies cannot inject an ID.
        ids = list(dict.fromkeys(match[1] for line in result.stderr.splitlines() if "Response headers:" in line
                                 for match in CLI_REQUEST_ID.finditer(line))) or [None]
        self.deliver([self.record(service + ":" + operation, "allow", resources=resources,
                                  request_id=request, result="error" if result.returncode else "response") for request in ids])
        if result.returncode:
            raise subprocess.CalledProcessError(result.returncode, command[:6])
        return json.loads(result.stdout or "{}")

    def admit_apply(self, env, plan):
        try:
            check_plan(plan, self.deployment, self.limits)
            ami = self.deployment["ami_id"]
            images = self.ec2(env, "describe-images", ["--image-ids", ami], [ami])["Images"]
            if (len(images) != 1 or images[0]["ImageId"] != ami
                    or images[0]["OwnerId"] not in self.limits["ami_owners"] or images[0]["State"] != "available"):
                raise GuardDenied("ami_owner", "The selected AMI is unavailable or its owner is outside the stack's allowlist.")
            inventory = self.ec2(env, "describe-instances", ["--filters",
                "Name=tag:PaperplanesDeployment,Values=" + self.deployment["name"],
                "Name=instance-state-name,Values=pending,running,stopping,stopped,shutting-down"])
            # The extra server has its own limit of one, and only its own role can start it.
            existing = sum(not any(tag["Key"] == "PaperplanesElasticSlot" for tag in instance.get("Tags", []))
                           for row in inventory["Reservations"] for instance in row["Instances"])
            creating = sum(row["type"] == "aws_instance" and row["change"]["actions"] == ["create"]
                           for row in plan["resource_changes"])
            if inventory.get("NextToken") or existing + creating > self.limits["max_hosts"]:
                raise GuardDenied("host_count", "The tagged AWS inventory and saved plan exceed the stack's host limit.")
            now = int(time.time())
            path = self.private / "aws-apply-rate.json"
            recent = [stamp for stamp in (read(path) if path.exists() else [])
                      if stamp > now - 3600]
            if len(recent) >= self.limits["applies_per_hour"]:
                raise GuardDenied("rate_limit", "The stack's hourly deployment limit is reached. Try again later.")
            write(path, [*recent, now])
        except GuardDenied as error:
            if error.code != "audit_unavailable":
                self.audit("fleet.apply", "deny", error=error.code)
            raise
        self.audit("fleet.apply", "allow", resources=[ami])
        return creating
