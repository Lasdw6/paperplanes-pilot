"""Loopback AWS endpoints for the pinned Terraform provider, backend and AWS CLI."""
import contextlib
import datetime
import fcntl
import hashlib
import hmac
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_network
import json
from pathlib import Path
import re
import secrets
import tempfile
import threading
import time
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit
from uuid import uuid4
from xml.etree import ElementTree

from aws_guard import AwsGuard, EC2_RESOURCE, GuardDenied, check_deployment
from bootstrap import IMDS, request
from fleet_gate import read, write


MAX_BODY = 32 * 1024 * 1024
AWS_ENDPOINTS = {
    "ec2": ("EC2",), "s3": ("S3",), "sts": ("STS",), "iam": ("IAM",), "acm": ("ACM",),
    "elasticloadbalancing": ("ELASTIC_LOAD_BALANCING", "ELASTIC_LOAD_BALANCING_V2"),
    "route53": ("ROUTE_53", "ROUTE53"), "ssm": ("SSM",), "servicequotas": ("SERVICE_QUOTAS",),
    "tagging": ("RESOURCE_GROUPS_TAGGING_API", "RESOURCE_GROUPS_TAGGING"), "logs": ("CLOUDWATCH_LOGS", "LOGS"),
}
# Headers used by the pinned API models. Hop-by-hop and caller-supplied auth headers stay local.
FORWARDED = {"content-type", "content-md5", "if-match", "if-none-match", "range", "x-amz-expected-bucket-owner",
             "x-amz-server-side-encryption", "x-amz-target", "x-amz-checksum-crc32", "x-amz-checksum-crc32c",
             "x-amz-checksum-sha256", "x-amz-checksum-sha1", "x-amz-sdk-checksum-algorithm", "x-amz-checksum-mode"}
RESPONSE_ID = {"requestid", "x-amzn-requestid", "x-amzn-request-id", "x-amz-request-id"}
QUERY_SERVICES = {"ec2", "sts", "iam", "elasticloadbalancing"}
READ_ACTION = re.compile(r"(?:Describe|Get|List|Head)[A-Z]")


def isolated_command(command):
    return ["systemd-run", "--quiet", "--scope", f"--unit=ppr-aws-{uuid4().hex}",
            "--property=IPAddressDeny=any", "--property=IPAddressAllow=localhost", "--", *command]


def endpoint(service, region):
    if service in {"iam", "route53"}:
        return f"{service}.amazonaws.com", "us-east-1"
    return f"{service}.{region}.amazonaws.com", region


def aws_signature(method, path, query, body, headers, service, region, credentials, now):
    host, signing_region = endpoint(service, region)
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    value_hash = hashlib.sha256(body).hexdigest()
    signed = {key.lower(): " ".join(value.split()) for key, value in headers.items() if key.lower() in FORWARDED}
    signed.update({"host": host, "x-amz-date": stamp, "x-amz-content-sha256": value_hash})
    if credentials.get("SessionToken"):
        signed["x-amz-security-token"] = credentials["SessionToken"]
    keys = sorted(signed)
    fields = ";".join(keys)
    canonical_headers = "".join(f"{key}:{signed[key]}\n" for key in keys)
    # The AWS clients already emit URL-encoded paths. S3 signs the exact object path.
    canonical_path = path if service == "s3" else quote(path, safe="/-_.~")
    query_parts = sorted((quote(key, safe="-_.~"), quote(value, safe="-_.~"))
                         for key, value in parse_qsl(query, keep_blank_values=True))
    canonical_query = "&".join(f"{key}={value}" for key, value in query_parts)
    canonical = "\n".join([method, canonical_path, canonical_query, canonical_headers, fields, value_hash])
    scope = f"{stamp[:8]}/{signing_region}/{service}/aws4_request"
    key = ("AWS4" + credentials["SecretAccessKey"]).encode()
    for part in scope.split("/"):
        key = hmac.digest(key, part.encode(), "sha256")
    to_sign = f"AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{hashlib.sha256(canonical.encode()).hexdigest()}"
    signature = hmac.digest(key, to_sign.encode(), "sha256").hex()
    signed["authorization"] = (f"AWS4-HMAC-SHA256 Credential={credentials['AccessKeyId']}/{scope}, "
                               f"SignedHeaders={fields}, Signature={signature}")
    return host, signed


def http_aws(service, region, credentials, method, target, headers, body):
    url = urlsplit(target)
    host, signed = aws_signature(method, url.path, url.query, body, headers, service, region, credentials,
                                 datetime.datetime.now(datetime.timezone.utc))
    connection = HTTPSConnection(host, timeout=35)
    try:
        connection.request(method, target, body=body, headers=signed)
        response = connection.getresponse()
        result = response.read(MAX_BODY + 1)
        if len(result) > MAX_BODY:
            raise OSError("AWS response exceeded the guarded transport limit")
        return response.status, {key.lower(): value for key, value in response.getheaders()}, result
    finally:
        connection.close()


def instance_credentials():
    token = request(IMDS + "/api/token", 4096, method="PUT", headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"})
    headers = {"X-aws-ec2-metadata-token": token.decode()}
    base = IMDS + "/meta-data/iam/security-credentials/"
    role = request(base, 256, headers=headers).decode().strip()
    if not re.fullmatch(r"[\w+=,.@-]{1,64}", role):
        raise OSError("unexpected instance role")
    credentials = json.loads(request(base + role, 8192, headers=headers))
    credentials["SessionToken"] = credentials.pop("Token")
    return credentials


def read_operation(service, method, url, headers, body):
    if url.scheme or url.netloc or url.fragment or not url.path.startswith("/") or url.path.startswith("//"):
        raise GuardDenied("operation", "Invalid AWS request target.")
    if service in QUERY_SERVICES:
        if method not in {"GET", "POST"} or url.path != "/":
            raise GuardDenied("operation", "Invalid AWS Query request.")
        fields = parse_qsl(url.query, keep_blank_values=True)
        if method == "POST":
            fields += parse_qsl(body.decode(), keep_blank_values=True)
        parameters = dict(fields)
        operation = parameters.get("Action", "")
        if len(fields) != len(parameters) or not re.fullmatch(r"[A-Z][a-zA-Z0-9]{0,63}", operation):
            raise GuardDenied("operation", "Invalid AWS Query operation.")
        return operation, parameters
    if service == "route53":
        routes = {("GET", "hostedzone"): "GetHostedZone", ("GET", "rrset"): "ListResourceRecordSets",
                  ("POST", "rrset"): "ChangeResourceRecordSets", ("GET", "change"): "GetChange",
                  ("GET", "tags"): "ListTagsForResource", ("POST", "tags"): "ChangeTagsForResource",
                  ("POST", "hostedzone"): "CreateHostedZone", ("DELETE", "hostedzone"): "DeleteHostedZone"}
        path = url.path.strip("/").split("/")
        resource = "rrset" if path[-1] == "rrset" else path[1] if len(path) >= 2 else ""
        operation = routes.get((method, resource))
        if method == "GET" and path == ["2013-04-01", "hostedzone"]:
            operation = "ListHostedZones"
        if operation and path[0] == "2013-04-01":
            return operation, {"path": url.path}
    elif service in {"acm", "ssm", "servicequotas", "tagging", "logs"} and method == "POST" and url.path == "/":
        target = headers.get("x-amz-target", "")
        prefixes = {"acm": "CertificateManager", "ssm": "AmazonSSM", "servicequotas": "ServiceQuotasV20190624",
                    "tagging": "ResourceGroupsTaggingAPI_20170126", "logs": "Logs_20140328"}
        prefix, _, operation = target.partition(".")
        value = json.loads(body)
        if prefix == prefixes[service] and re.fullmatch(r"[A-Z][a-zA-Z0-9]{0,63}", operation) and isinstance(value, dict):
            return operation, value
    elif service == "s3":
        queries = dict(parse_qsl(url.query, keep_blank_values=True))
        bucket, _, key = unquote(url.path[1:]).partition("/")
        bucket_reads = {"versioning": "GetBucketVersioning", "encryption": "GetEncryptionConfiguration",
                        "publicAccessBlock": "GetBucketPublicAccessBlock", "policy": "GetBucketPolicy",
                        "location": "GetBucketLocation", "list-type": "ListBucket", "versions": "ListBucketVersions"}
        if not key and method == "GET":
            operation = next((action for name, action in bucket_reads.items() if name in queries), "ListBucket")
        else:
            operation = {"GET": "GetObject", "HEAD": "HeadObject" if key else "HeadBucket",
                         "PUT": "PutObject", "DELETE": "DeleteObject"}.get(method)
        if operation:
            return operation, {"bucket": bucket, "key": key, "query": queries}
    raise GuardDenied("operation", "This AWS API operation is outside the guarded transport.")


class GuardedTransport:
    def __init__(self, config, private, phase, caller, session, *, upstream=http_aws, credential_source=instance_credentials):
        self.config = config
        self.guard = AwsGuard(config, private, caller)
        self.deployment = config["deployment"]
        self.phase = phase
        self.region = self.deployment["region"]
        self.session = session
        self.upstream = upstream
        self.credential_source = credential_source
        self.credentials = None
        self.lock = threading.Lock()
        self.launch_lock = threading.Lock()
        self.launch_token = None
        self.ssm_session = None

    def query(self, service, operation, version, **parameters):
        body = urlencode({"Action": operation, "Version": version, **parameters}).encode()
        status, _, reply = self.dispatch(service, "POST", "/", {"content-type": "application/x-www-form-urlencoded"}, body)
        try:
            return status, ElementTree.fromstring(reply)
        except ElementTree.ParseError as error:
            raise GuardDenied("aws_unavailable", "AWS returned an invalid response to the controller.") from error

    def identity(self):
        status, document = self.query("sts", "GetCallerIdentity", "2011-06-15")
        caller = document.find("{*}GetCallerIdentityResult")
        if status != 200 or caller is None:
            raise GuardDenied("role", "AWS could not verify the scoped customer session.")
        return {key: caller.findtext("{*}" + key, "") for key in ("Account", "Arn")}

    def role_credentials(self):
        with self.lock:
            if self.credentials is not None and self.credentials["Expiration"] > datetime.datetime.now(datetime.timezone.utc):
                return self.credentials
            role = self.config["authority"][self.phase]["role_arn"]
            account = self.deployment["account_id"]
            if not re.fullmatch(rf"arn:aws:iam::{account}:role/[\w+=,.@/-]{{1,128}}", role):
                raise GuardDenied("role", "The runner role is outside this customer account.")
            if not re.fullmatch(r"[\w+=,.@-]{2,64}", self.session):
                raise GuardDenied("role", "Invalid runner session name.")
            body = urlencode({"Action": "AssumeRole", "Version": "2011-06-15", "RoleArn": role,
                              "RoleSessionName": self.session}).encode()
            response = self.forward("sts", "AssumeRole", self.credential_source(), "POST", "/",
                                    {"content-type": "application/x-www-form-urlencoded"}, body, [role])
            if response[0] != 200:
                raise GuardDenied("role", "AWS did not issue the scoped controller session.")
            root = ElementTree.fromstring(response[2])
            credentials = next(element for element in root.iter() if element.tag.endswith("}Credentials"))
            self.credentials = {element.tag.split("}")[-1]: element.text for element in credentials}
            self.credentials["Expiration"] = (datetime.datetime.fromisoformat(self.credentials["Expiration"])
                                               - datetime.timedelta(minutes=2))
            return self.credentials

    def forward(self, service, operation, credentials, method, target, headers, body, resources=(), include_returned=True):
        directory = self.guard.private / "aws-audit-outbox"
        directory.mkdir(mode=0o700, exist_ok=True)
        event = self.guard.record(f"{service}:{operation}", "allow", resources=resources, result="dispatch_pending")
        event["event_id"] = str(uuid4())
        pending = directory / f"{event['event_id']}.json"
        write(pending, event)
        try:
            response = self.upstream(service, self.region, credentials, method, target, headers, body)
        except OSError:
            self.complete_audit(pending, event, None, "transport_error")
            raise
        status, response_headers, response_body = response
        request_id = next((value for key, value in response_headers.items() if key in RESPONSE_ID
                           and re.fullmatch(r"[a-zA-Z0-9-]{12,64}", value)), None)
        if service == "ec2" and status < 400 and include_returned:
            try:
                root = ElementTree.fromstring(response_body)
            except ElementTree.ParseError:
                pass
            else:
                fields = {"instanceId", "imageId", "vpcId", "subnetId", "groupId", "internetGatewayId", "natGatewayId",
                          "routeTableId", "allocationId", "volumeId", "networkInterfaceId", "keyPairId", "securityGroupRuleId",
                          "launchTemplateId"}
                returned = {item.text for item in root.iter()
                            if item.tag.split("}")[-1] in fields and item.text and EC2_RESOURCE.fullmatch(item.text)}
                event["resource_ids"] = sorted(set(resources) | returned)[:100]
        if status >= 400:
            code = response_headers.get("x-amzn-errortype", "").split(":", 1)[0]
            if not code and service in QUERY_SERVICES | {"s3", "route53"}:
                try:
                    root = ElementTree.fromstring(response_body)
                    code = next((item.text for item in root.iter() if item.tag.split("}")[-1] == "Code"), "")
                except ElementTree.ParseError:
                    pass
            if code and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.]{0,63}", code):
                event["error_code"] = code
        self.complete_audit(pending, event, request_id, "response" if status < 400 else "error")
        return response

    def complete_audit(self, pending, event, request_id, result):
        write(pending, {**event, "request_id": request_id, "result": result})
        self.flush_audit()

    def flush_audit(self):
        directory = self.guard.private / "aws-audit-outbox"
        if not directory.is_dir():
            return
        with (directory / "delivery.lock").open("a", encoding="ascii") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            now = int(time.time() * 1000)
            for pending in sorted(directory.glob("*.json")):
                event = read(pending)
                if event["result"] == "dispatch_pending":
                    if event["time_ms"] > now - 120_000:
                        continue
                    event["result"] = "response_unknown"
                self.guard.deliver([event])
                pending.unlink()

    def authorize(self, service, operation, parameters):
        check_deployment(self.deployment, self.guard.limits)
        permissions = self.config["aws_transport"][self.phase]
        permission_service = "tag" if service == "tagging" else service
        if operation == "HeadObject":
            action = "s3:GetObject"
        elif operation == "HeadBucket":
            action = "s3:ListBucket"
        else:
            action = f"{permission_service}:{operation}"
        if action != "sts:GetCallerIdentity" and action not in permissions:
            raise GuardDenied("operation", "This AWS operation is outside the controller role's allowlist.")
        if service == "s3":
            state = self.deployment["state"]
            key = parameters["key"]
            if (parameters["bucket"] != state["bucket"] or
                    (key and key not in {state["key"], state["key"] + ".tflock"}) or
                    (operation in {"GetObject", "PutObject", "DeleteObject", "HeadObject"} and not key)):
                raise GuardDenied("resource", "The S3 request targets a different Terraform state.")
            if operation == "ListBucket":
                prefix = parameters["query"].get("prefix", "")
                if prefix not in {state["key"], state["key"] + ".workspaces/"}:
                    raise GuardDenied("resource", "The S3 listing must be scoped to this Terraform installation.")
            if operation == "DeleteObject" and key != state["key"] + ".tflock":
                raise GuardDenied("resource", "The controller can only delete the Terraform lock object.")
        elif service == "ec2" and operation == "CreateVpc" and parameters.get("CidrBlock") != self.deployment["vpc_cidr"]:
            raise GuardDenied("network", "EC2 must create the stack-reviewed VPC CIDR.")
        elif service == "ec2" and operation == "RunInstances":
            self.authorize_launch(parameters)
        elif service == "ssm" and operation in {"StartSession", "SendCommand"}:
            document = parameters.get("DocumentName")
            expected = "AWS-StartSSHSession" if operation == "StartSession" else "AWS-RunShellScript"
            ids = [parameters.get("Target")] if operation == "StartSession" else parameters.get("InstanceIds")
            if (document != expected or not isinstance(ids, list) or len(ids) != 1
                    or not isinstance(ids[0], str) or not re.fullmatch(r"i-[a-f0-9]{17}", ids[0])):
                raise GuardDenied("resource", "SSM requires the installation's single managed instance and fixed document.")
            self.validate_ssm_instance(ids[0])
        elif service == "ssm" and operation in {"ResumeSession", "TerminateSession"}:
            if operation == "ResumeSession" or not self.ssm_session or parameters.get("SessionId") != self.ssm_session:
                raise GuardDenied("resource", "SSM may close only the guarded SSH session. Start a new session to reconnect.")
        elif service == "ssm" and operation == "GetParameter":
            name = parameters.get("Name")
            is_test_key = (self.phase == "host" and name and name == self.config.get("test_runtime_key_parameter")
                           and parameters.get("WithDecryption") is True)
            if not is_test_key and name != self.config["teardown_parameter"]:
                raise GuardDenied("resource", "The SSM parameter is outside this installation.")
        elif service == "route53" and operation in {"GetHostedZone", "ChangeResourceRecordSets", "ListResourceRecordSets",
                                                    "ListTagsForResource"}:
            zone = self.deployment["endpoint"]["public_zone_id"]
            if zone not in parameters["path"].split("/"):
                raise GuardDenied("resource", "The Route 53 request targets a different runtime zone.")
        elif service == "acm" and operation == "RequestCertificate":
            if (parameters.get("DomainName") != self.deployment["endpoint"]["hostname"]
                    or parameters.get("SubjectAlternativeNames") or parameters.get("ValidationMethod") != "DNS"):
                raise GuardDenied("resource", "The ACM request must match the reviewed runtime hostname.")
        elif service == "iam":
            role_name = self.deployment["name"] + "-runtime"
            if any(name in parameters and parameters[name] != role_name for name in ("RoleName", "InstanceProfileName")):
                raise GuardDenied("resource", "The IAM request targets a different instance role or profile.")
        if not READ_ACTION.match(operation) and parameters.get("DryRun") != "true":
            self.consume_mutation()

    def consume_mutation(self):
        limit = self.guard.limits.get("mutations_per_minute", 300)
        state = self.guard.private / "aws-mutations.json"
        with (self.guard.private / "aws-mutations.lock").open("a", encoding="ascii") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            now = int(time.time())
            recent = [stamp for stamp in (read(state) if state.exists() else []) if stamp > now - 60]
            if len(recent) >= limit:
                raise GuardDenied("rate_limit", "The controller's customer-set AWS mutation limit has been reached.")
            write(state, [*recent, now])

    def ec2_inventory(self, operation, field, resource, path):
        body = urlencode({"Action": operation, "Version": "2016-11-15", field: resource}).encode()
        status, _, reply = self.dispatch("ec2", "POST", "/", {"content-type": "application/x-www-form-urlencoded"}, body)
        if status != 200:
            raise GuardDenied("resource", "AWS could not verify the installation resource.")
        root = ElementTree.fromstring(reply)
        for element in root.iter():
            element.tag = element.tag.split("}")[-1]
        matches = root.findall(path)
        if len(matches) != 1:
            raise GuardDenied("resource", "The installation resource is missing or ambiguous.")
        tags = {item.findtext("key"): item.findtext("value") for item in matches[0].findall("tagSet/item")}
        if any(tags.get(key) != value for key, value in self.guard.limits["required_tags"].items()):
            raise GuardDenied("required_tags", "The AWS resource does not carry the installation tags.")
        return matches[0]

    def validate_ssm_instance(self, instance):
        value = self.ec2_inventory("DescribeInstances", "InstanceId.1", instance,
                                   "reservationSet/item/instancesSet/item")
        if value.findtext("instanceId") != instance or value.findtext("instanceType") != self.deployment["instance_type"]:
            raise GuardDenied("resource", "SSM can only target the stack-reviewed runtime host.")

    def authorize_launch(self, parameters):
        if parameters.get("InstanceType") != self.deployment["instance_type"]:
            raise GuardDenied("instance_type", "EC2 must launch the stack-reviewed instance type.")
        if parameters.get("ImageId") != self.deployment["ami_id"]:
            raise GuardDenied("ami_owner", "EC2 must launch the stack-reviewed AMI.")
        if parameters.get("MinCount") != "1" or parameters.get("MaxCount") != "1":
            raise GuardDenied("host_count", "The controller may launch one instance per operation.")
        if self.deployment["virtualization"] == "nested" and parameters.get("CpuOptions.NestedVirtualization") != "enabled":
            raise GuardDenied("instance_type", "EC2 must enable nested virtualization.")
        if self.deployment["purchase"] == "on-demand" and any(key.startswith("InstanceMarketOptions.") for key in parameters):
            raise GuardDenied("instance_type", "The approved On-Demand launch cannot change its market.")
        for prefix, resource in tags_by_type(parameters).items():
            if resource != "instance":
                continue
            tags = {value: parameters.get(key.removesuffix(".Key") + ".Value") for key, value in parameters.items()
                    if key.startswith(prefix + ".Tag.") and key.endswith(".Key")}
            if all(tags.get(key) == value for key, value in self.guard.limits["required_tags"].items()):
                break
        else:
            raise GuardDenied("required_tags", "EC2 must apply the installation tags at launch.")
        if any(key.startswith("LaunchTemplate.") for key in parameters):
            self.validate_launch_template(parameters)
        interfaces = {key.removesuffix(".SubnetId") for key in parameters if re.fullmatch(r"NetworkInterface\.\d+\.SubnetId", key)}
        groups = sorted({value for key, value in parameters.items() if re.fullmatch(r"(?:NetworkInterface\.\d+\.)?SecurityGroupId\.\d+", key)})
        subnet = parameters.get("SubnetId") or (parameters[next(iter(interfaces)) + ".SubnetId"] if len(interfaces) == 1 else None)
        if (not subnet or not re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet) or len(groups) != 1
                or not re.fullmatch(r"sg-[0-9a-f]{8,17}", groups[0]) or len(interfaces) > 1
                or any(key.startswith("SecondaryInterface.") or key.endswith(".NetworkInterfaceId") for key in parameters)
                or any(key.endswith(".AssociatePublicIpAddress") and value != "false" for key, value in parameters.items())):
            raise GuardDenied("network", "EC2 must launch in one private subnet and one approved security group.")
        self.validate_launch_network(subnet, groups[0])
        token = parameters.get("ClientToken", "")
        if not re.fullmatch(r"[a-zA-Z0-9._-]{1,64}", token):
            raise GuardDenied("host_count", "EC2 launch requires an idempotency token.")
        with self.launch_lock:
            if self.launch_token is not None and self.launch_token != token:
                raise GuardDenied("host_count", "This approved controller operation already dispatched a launch.")
            self.launch_token = token

    def validate_launch_template(self, parameters):
        template = parameters.get("LaunchTemplate.LaunchTemplateId", "")
        version = parameters.get("LaunchTemplate.Version", "")
        fields = {key for key in parameters if key.startswith("LaunchTemplate.")}
        if (not re.fullmatch(r"lt-[0-9a-f]{17}", template) or not re.fullmatch(r"[1-9][0-9]{0,8}", version)
                or fields != {"LaunchTemplate.LaunchTemplateId", "LaunchTemplate.Version"}):
            raise GuardDenied("resource", "EC2 requires the installation launch template's numeric version.")
        resource = self.ec2_inventory("DescribeLaunchTemplates", "LaunchTemplateId.1", template, "launchTemplates/item")
        guided = self.deployment.get("contract_version") is not None
        name = self.deployment["name"] + ("-network" if guided else "-spot")
        if resource.findtext("launchTemplateId") != template or resource.findtext("launchTemplateName") != name:
            raise GuardDenied("resource", "EC2 must use the installation's own launch template.")
        status, document = self.query("ec2", "DescribeLaunchTemplateVersions", "2016-11-15",
                                      LaunchTemplateId=template, **{"LaunchTemplateVersion.1": version})
        entries = document.findall("{*}launchTemplateVersionSet/{*}item")
        if (status != 200 or len(entries) != 1 or entries[0].findtext("{*}launchTemplateId") != template
                or entries[0].findtext("{*}versionNumber") != version):
            raise GuardDenied("resource", "AWS could not verify the installation launch template version.")
        body = entries[0].find("{*}launchTemplateData")
        if body is None:
            raise GuardDenied("resource", "AWS did not return the installation launch template data.")
        # EC2 can return a present but empty UserData field for a tags-only template.
        fields = [item.tag.split("}")[-1] for item in body
                  if not (item.tag.split("}")[-1] == "userData" and not item.text and not len(item) and not item.attrib)]
        if fields != ["tagSpecificationSet"]:
            raise GuardDenied("resource", "The installation launch template may supply only resource tags.")
        allowed = {"network-interface"} if guided else set()
        if self.deployment["purchase"] == "spot":
            allowed.add("spot-instances-request")
        specifications = body.findall("{*}tagSpecificationSet/{*}item")
        if len(specifications) != len(allowed) or {item.findtext("{*}resourceType") for item in specifications} != allowed:
            raise GuardDenied("required_tags", "The installation launch template has unexpected tag specifications.")
        for specification in specifications:
            tags = {tag.findtext("{*}key"): tag.findtext("{*}value") for tag in specification.findall("{*}tagSet/{*}item")}
            if any(tags.get(key) != value for key, value in self.guard.limits["required_tags"].items()):
                raise GuardDenied("required_tags", "The installation launch template must apply the required tags.")

    def validate_launch_network(self, subnet, group):
        host_subnet = self.ec2_inventory("DescribeSubnets", "SubnetId.1", subnet, "subnetSet/item")
        security = self.ec2_inventory("DescribeSecurityGroups", "GroupId.1", group, "securityGroupInfo/item")
        vpc = host_subnet.findtext("vpcId")
        cidr = self.deployment["vpc_cidr"]
        private_subnet = str(next(ip_network(cidr).subnets(prefixlen_diff=2)))
        if (not vpc or not re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc) or security.findtext("vpcId") != vpc
                or host_subnet.findtext("cidrBlock") != private_subnet or host_subnet.findtext("mapPublicIpOnLaunch") != "false"
                or self.ec2_inventory("DescribeVpcs", "VpcId.1", vpc, "vpcSet/item").findtext("cidrBlock") != cidr):
            raise GuardDenied("network", "The EC2 subnet or security group is outside the stack-reviewed VPC.")

    def dispatch(self, service, method, target, headers, body):
        operation = "Unrecognized"
        ids = []
        try:
            operation, parameters = read_operation(service, method, urlsplit(target), headers, body)
            values = list(parameters.values())
            for value in list(values):
                if isinstance(value, list):
                    values.extend(value)
            ids = sorted({value for value in values if isinstance(value, str) and EC2_RESOURCE.fullmatch(value)})
            self.authorize(service, operation, parameters)
        except (GuardDenied, ValueError) as error:
            code = error.code if isinstance(error, GuardDenied) else "operation"
            message = str(error) if isinstance(error, GuardDenied) else "Invalid guarded AWS request."
            write(self.guard.private / "aws-guard-denial.json", {"code": code, "message": message, "operation_id": self.guard.caller})
            self.guard.audit(f"{service}:{operation}", "deny", resources=ids, error=code)
            raise
        if service == "s3":
            target_id = "arn:aws:s3:::" + parameters["bucket"]
            key = parameters["key"]
            ids.append(target_id + "/" + key if key else target_id)
        elif service == "ssm" and operation == "GetParameter":
            name_hash = hashlib.sha256(parameters["Name"].encode()).hexdigest()
            ids.append("ssm-parameter-sha256:" + name_hash)
        elif service == "ssm" and operation == "TerminateSession":
            ids.append(parameters["SessionId"])
        # Quota checks read the account-wide inventory to count usage. They do not need to log those IDs.
        include_returned = operation != "DescribeInstances" or bool(ids) or any(
            key.startswith("Filter.") and key.endswith(".Name") and value == "tag:PaperplanesDeployment"
            for key, value in parameters.items())
        self.flush_audit()
        return self.forward(service, operation, self.role_credentials(), method, target, headers, body, ids, include_returned)


def tags_by_type(parameters):
    return {key.removesuffix(".ResourceType"): value for key, value in parameters.items()
            if key.startswith("TagSpecification.") and key.endswith(".ResourceType")}


def handler_for(transport, service, local_user):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_arguments):
            return

        def exchange(self):
            try:
                self.connection.settimeout(45)
                authorization = self.headers.get("Authorization", "")
                if not authorization.startswith("AWS4-HMAC-SHA256 Credential=" + local_user + "/"):
                    self.send_error(403)
                    return
                length = int(self.headers.get("Content-Length", "0"))
                if self.headers.get("Transfer-Encoding") or not 0 <= length <= MAX_BODY:
                    raise GuardDenied("operation", "Unsupported AWS request framing.")
                status, headers, body = transport.dispatch(service, self.command, self.path,
                    {key.lower(): value for key, value in self.headers.items()}, self.rfile.read(length))
            except GuardDenied as error:
                status, headers, body = 403, {"content-type": "application/json"}, json.dumps({"code": error.code}).encode()
            except (OSError, ValueError, KeyError, StopIteration, ElementTree.ParseError):
                status, headers, body = 502, {}, b"Guarded AWS request could not be completed"
            self.send_response(status)
            for key, value in headers.items():
                if key not in {"connection", "transfer-encoding", "content-length", "keep-alive", "server", "date"}:
                    self.send_header(key, value)
            self.send_header("content-length", headers.get("content-length", str(len(body))) if self.command == "HEAD" else str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        do_GET = do_HEAD = do_POST = do_PUT = do_DELETE = exchange

    return Handler


@contextlib.contextmanager
def guarded_environment(config, private, env, caller, transport=None):
    phase = env["AWS_PROFILE"]
    session = env.get("PPR_AWS_SESSION", "ppr-controller")
    transport = transport or GuardedTransport(config, private, phase, caller, session)
    with tempfile.TemporaryDirectory(dir=private) as directory, contextlib.ExitStack() as servers:
        credentials = Path(directory) / "credentials"
        local_user = "PPRLOCAL" + secrets.token_hex(20)
        password = secrets.token_hex(24)
        profiles = sorted({role["profile"] for role in config["authority"].values()})
        credentials.write_text("\n".join(f"[{profile}]\naws_access_key_id = {local_user}\naws_secret_access_key = {password}\n"
                                         for profile in profiles))
        credentials.chmod(0o600)
        settings = Path(directory) / "config"
        settings.write_text("\n".join(f"[profile {profile}]\nregion = {transport.region}\ns3 =\n  addressing_style = path\n"
                                      for profile in profiles))
        scoped = {**env, "AWS_CONFIG_FILE": str(settings), "AWS_SHARED_CREDENTIALS_FILE": str(credentials),
                  "AWS_EC2_METADATA_DISABLED": "true", "AWS_REQUEST_CHECKSUM_CALCULATION": "WHEN_REQUIRED",
                  "AWS_RESPONSE_CHECKSUM_VALIDATION": "WHEN_REQUIRED", "AWS_MAX_ATTEMPTS": "1",
                  "AWS_ENDPOINT_URL": "http://127.0.0.1:1",
                  "TF_CLI_CONFIG_FILE": str(private / "terraform.rc")}
        for service, aliases in AWS_ENDPOINTS.items():
            server = servers.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), handler_for(transport, service, local_user)))
            worker = threading.Thread(target=lambda listener=server: listener.serve_forever(poll_interval=0.05), daemon=True)
            worker.start()
            servers.callback(server.shutdown)
            for alias in aliases:
                scoped["AWS_ENDPOINT_URL_" + alias] = f"http://127.0.0.1:{server.server_port}"
        yield scoped
