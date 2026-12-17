"""Customer-owned deployment limits for the provisioner's approved apply."""
from contextlib import contextmanager
from ipaddress import ip_network
import json
import re
import subprocess
import time

from fleet_gate import encoded, read, write


HOST_OPERATIONS = {
    ("sts", "get-caller-identity"), ("ec2", "describe-instances"), ("ec2", "describe-availability-zones"),
    ("ec2", "describe-instance-type-offerings"), ("ec2", "describe-spot-price-history"),
    ("ec2", "describe-instance-types"), ("service-quotas", "get-service-quota"), ("route53", "get-hosted-zone"),
    ("s3api", "get-bucket-versioning"), ("s3api", "get-bucket-encryption"), ("s3api", "get-public-access-block"),
    ("s3api", "get-bucket-policy"), ("s3api", "head-object"),
    ("ssm", "send-command"), ("ssm", "get-command-invocation"),
}
EC2_RESOURCE = re.compile(r"(?:i|ami|sg|sgr|subnet|vpc|igw|rtb|nat|eipalloc|vol|eni|key)-[a-f0-9]{8,17}\Z")
CLI_REQUEST_ID = re.compile(r"['\"](?:x-amz(?:n)?-request-?id|requestid)['\"]\s*:\s*['\"]([a-zA-Z0-9-]{12,64})", re.I)


class GuardDenied(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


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
        command = ["aws", "--region", self.deployment["region"], "logs", "put-log-events",
                   "--log-group-name", self.limits["log_group"], "--log-stream-name", "controller",
                   "--log-events", "file:///dev/stdin", "--output", "json"]
        try:
            response = subprocess.run(command, check=True, timeout=15, capture_output=True, text=True,
                                      input=encoded(events), env={"PATH": "/usr/local/bin:/usr/bin:/bin",
                                                                  "AWS_PAGER": "", "AWS_MAX_ATTEMPTS": "2"})
            if json.loads(response.stdout or "{}").get("rejectedLogEventsInfo"):
                raise ValueError("CloudWatch rejected events")
        except (OSError, ValueError, subprocess.SubprocessError) as cause:
            raise GuardDenied("audit_unavailable", "The customer CloudWatch audit stream is unavailable.") from cause

    def audit(self, operation, decision, **fields):
        self.deliver([self.record(operation, decision, **fields)])

    def audited_apply(self, command, env, cwd):
        # Pin the diagnostic format with the Terraform/provider versions. Raw diagnostics
        # stay in a process pipe; CloudWatch gets only the fields selected below.
        process = subprocess.run(command, check=False, timeout=1800, capture_output=True, text=True,
                                 cwd=cwd, env={**env, "TF_LOG": "JSON"})
        records = []
        for line in process.stderr.splitlines():
            try:
                event = json.loads(line)
            except ValueError:
                continue
            response = provider_response(event)
            if response:
                operation, request_id, resource_ids, result = response
                records.append(self.record(operation, "allow", request_id=request_id, resources=resource_ids, result=result))
        for offset in range(0, len(records), 100):
            self.deliver(records[offset:offset + 100])
        if not records:
            self.audit("fleet.apply", "allow", result="provider_observations_unavailable")
        process.check_returncode()
        return process.stdout

    def ec2(self, env, operation, args, resources=()):
        if operation not in {"describe-images", "describe-instances"}:
            raise GuardDenied("operation", "This AWS operation is outside the controller's allowlist.")
        try:
            return self.aws(env, "ec2", operation, [*args, "--no-paginate"], resources=resources)
        except subprocess.SubprocessError as error:
            raise GuardDenied("aws_unavailable", "The controller could not verify AWS capacity or AMI ownership.") from error

    def host_call(self, env, service, operation, args):
        private_key_read = (self.config.get("aws_transport") and self.config.get("test_runtime_key_parameter")
                            and (service, operation) == ("ssm", "get-parameter"))
        if (service, operation) not in HOST_OPERATIONS and not private_key_read:
            self.audit("fleet.host", "deny", error="operation")
            raise GuardDenied("operation", "This AWS operation is outside the controller's host allowlist.")
        return self.aws(env, service, operation, args, resources=[value for value in args if EC2_RESOURCE.fullmatch(value)])

    def aws(self, env, service, operation, args, *, resources):
        if self.config.get("aws_transport"):
            from aws_transport import GuardedTransport, guarded_environment, isolated_command

            key = (env["AWS_PROFILE"], env.get("PPR_AWS_SESSION", "ppr-controller"))
            transport = self.transports.get(key)
            if transport is None:
                transport = GuardedTransport(self.config, self.private, key[0], self.caller, key[1])
                self.transports[key] = transport
            with guarded_environment(self.config, self.private, env, self.caller, transport=transport) as scoped:
                command = isolated_command(["aws", "--region", self.deployment["region"], service, operation, *args, "--output", "json"])
                result = subprocess.run(command, env=scoped, check=False, capture_output=True,
                                        text=True, timeout=45)
            if result.returncode:
                raise subprocess.CalledProcessError(result.returncode, [service, operation])
            return json.loads(result.stdout or "{}")
        check_deployment(self.deployment, self.limits)
        # Capture IDs in memory. The AWS CLI debug stream can contain credentials,
        # request bodies and AWS responses and is never forwarded to a log sink.
        command = ["aws", "--region", self.deployment["region"], service, operation, *args, "--output", "json", "--debug"]
        try:
            result = subprocess.run(command, check=False, timeout=15, capture_output=True, text=True,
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
            existing = sum(len(row["Instances"]) for row in inventory["Reservations"])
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


def provider_response(event):
    if not isinstance(event, dict) or event.get("@message") != "HTTP Response Received":
        return None
    service = event.get("rpc.service")
    operation = event.get("rpc.method")
    if (not isinstance(service, str) or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9]{0,39}", service)
            or not isinstance(operation, str) or not re.fullmatch(r"[A-Z][a-zA-Z0-9]{0,63}", operation)):
        return None
    request_id = next((event[key] for key in ("http.response.header.x_amzn_requestid", "http.response.header.x_amz_request_id",
                                               "http.response.header.x_amz_requestid", "http.response.header.requestid")
                       if isinstance(event.get(key), str) and re.fullmatch(r"[a-zA-Z0-9-]{12,64}", event[key])), None)
    resource = event.get("tf_aws.resource_attribute.id", "")
    resource_ids = [resource] if isinstance(resource, str) and EC2_RESOURCE.fullmatch(resource) else []
    status = event.get("http.status_code")
    return f"{service}:{operation}", request_id, resource_ids, "error" if isinstance(status, int) and status >= 400 else "response"
