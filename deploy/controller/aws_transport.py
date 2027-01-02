"""Loopback AWS endpoints for the pinned Terraform provider, backend and AWS CLI."""
import contextlib
import datetime
import fcntl
import hashlib
import hmac
from http.client import HTTPConnection, HTTPException, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from ipaddress import ip_address, ip_network
import json
from pathlib import Path
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit
from uuid import uuid4
from xml.etree import ElementTree

from aws_guard import AwsGuard, EC2_RESOURCE, GuardDenied, check_deployment, remaining_request_time, request_deadline
from bootstrap import IMDS, request
from cleanup_inventory import CONTROL_DEFAULTS, backend_keys
from fleet_gate import read, strict_object, write


MAX_BODY = 32 * 1024 * 1024
AWS_ENDPOINTS = {
    "cloudformation": ("CLOUDFORMATION",), "ec2": ("EC2",), "s3": ("S3",), "sts": ("STS",), "iam": ("IAM",), "acm": ("ACM",),
    "elasticloadbalancing": ("ELASTIC_LOAD_BALANCING", "ELASTIC_LOAD_BALANCING_V2"),
    "route53": ("ROUTE_53", "ROUTE53"), "ssm": ("SSM",), "servicequotas": ("SERVICE_QUOTAS",),
    "tagging": ("RESOURCE_GROUPS_TAGGING_API", "RESOURCE_GROUPS_TAGGING"), "logs": ("CLOUDWATCH_LOGS", "LOGS"),
}
# Headers used by the pinned API models. Hop-by-hop and caller-supplied auth headers stay local.
FORWARDED = {"content-type", "content-md5", "if-match", "if-none-match", "range", "x-amz-expected-bucket-owner",
             "x-amz-server-side-encryption", "x-amz-target", "x-amz-checksum-crc32", "x-amz-checksum-crc32c",
             "x-amz-checksum-sha256", "x-amz-checksum-sha1", "x-amz-sdk-checksum-algorithm", "x-amz-checksum-mode"}
RESPONSE_ID = {"requestid", "x-amzn-requestid", "x-amzn-request-id", "x-amz-request-id"}
QUERY_SERVICES = {"cloudformation", "ec2", "sts", "iam", "elasticloadbalancing"}
AUTHORIZATION_CODES = {
    "AccessDenied", "AccessDeniedException", "AuthorizationError", "AuthorizationErrorException",
    "Client.UnauthorizedOperation", "DependencyAccessDeniedException", "Forbidden", "ForbiddenException",
    "NotAuthorized", "NotAuthorizedException", "Unauthorized", "UnauthorizedException", "UnauthorizedOperation",
    "UnauthorizedOperationException",
}
READ_ACTION = re.compile(r"(?:Describe|Get|List|Head)[A-Z]")
ELB_SERVICE = "elasticloadbalancing.amazonaws.com"
AUDIT_IDLE_SECONDS = 20
AUDIT_CREDENTIAL_SECONDS = 600
AUDIT_CREDENTIAL_MARGIN = 120
EXPIRED_SESSION_CODES = {"ExpiredToken", "ExpiredTokenException", "UnrecognizedClientException", "InvalidClientTokenId"}

ELB_ROLE_SETTLE_SECONDS = 60
ELB_ROLE_REQUEST_SECONDS = 8
# Only the controller's scoped permission probe uses EC2 DryRun.
EC2_DRY_RUN_ACTIONS = {"CreateVpc"}
SPOT_MARKET_OPTIONS = {
    "InstanceMarketOptions.MarketType": "spot",
    "InstanceMarketOptions.SpotOptions.InstanceInterruptionBehavior": "terminate",
    "InstanceMarketOptions.SpotOptions.SpotInstanceType": "one-time",
}


class ElbApprovalExpired(GuardDenied):
    def __init__(self):
        super().__init__("approval", "Review and approve a new plan before preparing the load balancer.")


def isolated_command(command, scope=None):
    unit = scope or f"ppr-aws-{uuid4().hex}.scope"
    return ["systemd-run", "--quiet", "--scope", f"--unit={unit}",
            "--property=IPAddressDeny=any", "--property=IPAddressAllow=localhost", "--", *command]


def endpoint(service, region):
    if service in {"iam", "route53"}:
        return f"{service}.amazonaws.com", "us-east-1"
    if service == "pricing":
        # The price list for every region lives here.
        return "api.pricing.us-east-1.amazonaws.com", "us-east-1"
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


def deadline_addresses(host, port):
    try:
        address = ip_address(host)
    except ValueError:
        # System name resolution has no socket timeout. A child can be stopped
        # at the deadline while retaining the controller's usual resolver.
        try:
            resolved = subprocess.run([sys.executable, "-I", "-c",
                "import json,socket,sys; print(json.dumps(socket.getaddrinfo(sys.argv[1], int(sys.argv[2]), type=socket.SOCK_STREAM)))",
                host, str(port)], capture_output=True, check=True, timeout=remaining_request_time())
        except subprocess.TimeoutExpired as error:
            raise TimeoutError("guarded AWS name resolution deadline elapsed") from error
        except subprocess.CalledProcessError as error:
            raise OSError("guarded AWS name resolution failed") from error
        return [(family, tuple(sockaddr)) for family, _, _, _, sockaddr in json.loads(resolved.stdout)]
    if address.version == 4:
        return [(socket.AF_INET, (host, port))]
    return [(socket.AF_INET6, (host, port, 0, 0))]


class DeadlineConnection(HTTPConnection):
    def __init__(self, host, port, *, tls=False):
        super().__init__(host, port)
        self.tls = tls

    def connect(self):
        last_error = None
        for family, address in deadline_addresses(self.host, self.port):
            remaining_request_time()
            peer = socket.socket(family, socket.SOCK_STREAM)
            try:
                peer.settimeout(remaining_request_time())
                peer.connect(address)
                if self.tls:
                    context = ssl.create_default_context()
                    context.set_alpn_protocols(["http/1.1"])
                    peer.settimeout(remaining_request_time())
                    peer = context.wrap_socket(peer, server_hostname=self.host)
                remaining_request_time()
                self.sock = peer
                return
            except OSError as error:
                peer.close()
                last_error = error
        remaining_request_time()
        raise OSError("guarded AWS connection failed") from last_error


def http_exchange(connection, method, target, headers, body, limit, *, keep=False):
    timer = None
    complete = False
    try:
        if connection.sock is not None:
            connection.sock.settimeout(remaining_request_time())
        if request_deadline.get() is not None:
            if connection.sock is None:
                connection.connect()
            peer = connection.sock

            def interrupt():
                try:
                    peer.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

            # A socket's idle timeout restarts on every read. Close the peer
            # at the absolute deadline even if the response is still trickling.
            timer = threading.Timer(remaining_request_time(), interrupt)
            timer.daemon = True
            timer.start()
        connection.request(method, target, body=body, headers=headers)
        with connection.getresponse() as response:
            payload = response.read(limit + 1)
            remaining_request_time()
            if len(payload) > limit:
                raise OSError("response exceeds its size limit")
            response_headers = {key.lower(): value for key, value in response.getheaders()}
            length = response_headers.get("content-length")
            if (method != "HEAD" and response.status >= 200 and response.status not in {204, 304} and length is not None
                    and (not re.fullmatch(r"[0-9]{1,16}", length) or len(payload) != int(length))):
                raise OSError("AWS response did not match its declared length")
            complete = True
            return response.status, response_headers, payload
    finally:
        if timer is not None:
            timer.cancel()
        if not (keep and complete):
            connection.close()


def http_aws(service, region, credentials, method, target, headers, body):
    url = urlsplit(target)
    host, signed = aws_signature(method, url.path, url.query, body, headers, service, region, credentials,
                                 datetime.datetime.now(datetime.timezone.utc))
    connection = (HTTPSConnection(host, timeout=remaining_request_time()) if request_deadline.get() is None else
                  DeadlineConnection(host, 443, tls=True))
    return http_exchange(connection, method, target, signed, body, MAX_BODY)


def metadata_request(url, limit, *, method="GET", headers=None):
    if request_deadline.get() is None:
        return request(url, limit, method=method, headers=headers)
    target = urlsplit(url)
    connection = DeadlineConnection(target.hostname, 80)
    status, _, payload = http_exchange(connection, method, target.path, headers or {}, None, limit)
    if status != 200:
        raise OSError("EC2 instance credentials are unavailable")
    return payload


def instance_credentials():
    token = metadata_request(IMDS + "/api/token", 4096, method="PUT", headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"})
    headers = {"X-aws-ec2-metadata-token": token.decode()}
    base = IMDS + "/meta-data/iam/security-credentials/"
    role = metadata_request(base, 256, headers=headers).decode().strip()
    if not re.fullmatch(r"[\w+=,.@-]{1,64}", role):
        raise OSError("unexpected instance role")
    credentials = json.loads(metadata_request(base + role, 8192, headers=headers))
    credentials["SessionToken"] = credentials.pop("Token")
    return credentials


class AuditLogClient:
    """One CloudWatch Logs connection and instance session for every audit record this process sends.

    A new connection costs a name lookup process, a TLS setup and three metadata requests.
    Paying that for every record kept slow managers from finishing their checks in time.
    """

    def __init__(self):
        self.lock = threading.Lock()
        self.connection = None
        self.used_at = 0.0
        self.credentials = None
        self.credentials_until = 0.0

    def session(self):
        if self.credentials is None or time.time() >= self.credentials_until:
            credentials = instance_credentials()
            expires = datetime.datetime.fromisoformat(credentials["Expiration"]).timestamp()
            # Instance roles get new credentials at least five minutes before the old ones expire.
            self.credentials_until = min(expires - AUDIT_CREDENTIAL_MARGIN, time.time() + AUDIT_CREDENTIAL_SECONDS)
            self.credentials = credentials
        return self.credentials

    def close(self):
        if self.connection is not None:
            self.connection.close()
            self.connection = None

    def exchange(self, region, headers, body):
        host, signed = aws_signature("POST", "/", "", body, headers, "logs", region, self.session(),
                                     datetime.datetime.now(datetime.timezone.utc))
        if self.connection is not None and (self.connection.host != host
                                            or time.monotonic() - self.used_at > AUDIT_IDLE_SECONDS):
            self.close()
        reused = self.connection is not None and self.connection.sock is not None
        if self.connection is None:
            self.connection = DeadlineConnection(host, 443, tls=True)
        try:
            response = http_exchange(self.connection, "POST", "/", signed, body, MAX_BODY, keep=True)
        except (OSError, HTTPException):
            self.close()
            if not reused:
                raise
            # AWS may close an idle connection at any time. The event ID identifies a record that arrives twice.
            remaining_request_time()
            self.connection = DeadlineConnection(host, 443, tls=True)
            try:
                response = http_exchange(self.connection, "POST", "/", signed, body, MAX_BODY, keep=True)
            except (OSError, HTTPException):
                self.close()
                raise
        self.used_at = time.monotonic()
        return response

    def send(self, region, headers, body):
        if not self.lock.acquire(timeout=remaining_request_time()):
            raise TimeoutError("audit delivery deadline elapsed")
        try:
            response = self.exchange(region, headers, body)
            if response[0] in {400, 401, 403} and aws_error_code("logs", response[1], response[2]) in EXPIRED_SESSION_CODES:
                self.credentials = None
                response = self.exchange(region, headers, body)
            return response
        finally:
            self.lock.release()


audit_log = AuditLogClient()


def aws_error_code(service, headers, body):
    code = (headers.get("x-amzn-errortype") or headers.get("x-amz-error-code", "")).split(":", 1)[0]
    if not code and service in QUERY_SERVICES | {"s3", "route53"}:
        try:
            root = ElementTree.fromstring(body)
            code = next((item.text for item in root.iter() if item.tag.split("}")[-1] == "Code"), "")
        except ElementTree.ParseError:
            pass
    elif not code:
        try:
            error = json.loads(body)
            code = error.get("__type", error.get("code", error.get("Code", "")))
            if isinstance(code, str):
                code = code.rsplit("#", 1)[-1]
        except (AttributeError, ValueError):
            pass
    return code if isinstance(code, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.]{0,63}", code) else ""


def read_operation(service, method, url, headers, body):
    if url.scheme or url.netloc or url.fragment or not url.path.startswith("/") or url.path.startswith("//"):
        raise GuardDenied("operation", "Invalid AWS request target.")
    if service in QUERY_SERVICES:
        if method not in {"GET", "POST"} or url.path != "/" or (method == "GET" and body):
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
        value = json.loads(body, object_pairs_hook=strict_object)
        if prefix == prefixes[service] and re.fullmatch(r"[A-Z][a-zA-Z0-9]{0,63}", operation) and isinstance(value, dict):
            return operation, value
    elif service == "s3":
        fields = parse_qsl(url.query, keep_blank_values=True)
        queries = strict_object(fields)
        bucket, _, key = unquote(url.path[1:]).partition("/")
        bucket_reads = {"versioning": "GetBucketVersioning", "encryption": "GetEncryptionConfiguration",
                        "publicAccessBlock": "GetBucketPublicAccessBlock", "policy": "GetBucketPolicy",
                        "location": "GetBucketLocation", "list-type": "ListBucket", "versions": "ListBucketVersions"}
        if not key and method == "GET":
            operation = next((action for name, action in bucket_reads.items() if name in queries), "ListBucket")
        elif key and method == "GET" and "versionId" in queries:
            operation = "GetObjectVersion"
        else:
            operation = {"GET": "GetObject", "HEAD": "HeadObject" if key else "HeadBucket",
                         "PUT": "PutObject", "DELETE": "DeleteObject"}.get(method)
        if operation:
            return operation, {"bucket": bucket, "key": key, "query": queries}
    raise GuardDenied("operation", "This AWS API operation is outside the guarded transport.")


# Terraform deletes the VPC last, after everything it tracks, so in a normal removal the first request succeeds.
# It would otherwise retry in silence for minutes when something it does not track is still in the network.
NETWORK_BLOCKED_SECONDS = 60
NETWORK_BLOCKED = (b"<Response><Errors><Error><Code>PaperplanesVpcStillInUse</Code><Message>The network still contains resources "
               b"that this removal does not track.</Message></Error></Errors></Response>")


# An approved removal can delete only what its list names.
APPROVED_DELETES = {
    "DeleteNatGateway": "NatGatewayId", "DeleteRouteTable": "RouteTableId", "DeleteSecurityGroup": "GroupId",
    "DeleteSubnet": "SubnetId", "DetachInternetGateway": "InternetGatewayId", "DeleteInternetGateway": "InternetGatewayId",
    "DeleteVpc": "VpcId", "ReleaseAddress": "AllocationId", "TerminateInstances": "InstanceId.1",
    "DeleteVpcEndpoints": "VpcEndpointId.1", "DeleteLaunchTemplate": "LaunchTemplateId", "DeleteKeyPair": "KeyName",
    "DisassociateRouteTable": "AssociationId", "DeleteNetworkInterface": "NetworkInterfaceId",
    "RevokeSecurityGroupIngress": "GroupId", "RevokeSecurityGroupEgress": "GroupId",
}


class GuardedTransport:
    def __init__(self, config, private, phase, caller, session, *, launch_approval=None, approved_deletes=None,
                 upstream=http_aws, credential_source=instance_credentials, lock_owner=None, lock_scope=None):
        self.config = config
        self.guard = AwsGuard(config, private, caller)
        self.deployment = config["deployment"]
        self.phase = phase
        self.region = self.deployment["region"]
        self.session = session
        self.upstream = upstream
        self.credential_source = credential_source
        self.credentials_by_tags = {}
        self.lock = threading.Lock()
        self.launch_approval = launch_approval
        self.lock_owner = lock_owner
        self.lock_scope = lock_scope
        self.approved_deletes = approved_deletes
        self.network_blocked_since = {}
        self.ssm_session = None
        self.ssm_commands = {}

    def control_request(self, name, method, value=None, etag=None):
        # Only the controller's own role reaches these objects. They are outside the runner's S3 allowlist.
        if name not in CONTROL_DEFAULTS and not (name == "zone" and self.config.get("early_stack")):
            raise ValueError("unknown controller record")
        state = self.deployment["state"]
        key = state["key"].rsplit("/", 1)[0] + f"/controller-{name}.json"
        target = f"/{state['bucket']}/{key}"
        headers = {"x-amz-expected-bucket-owner": self.deployment["account_id"]}
        body = b""
        if method == "PUT":
            headers.update({"content-type": "application/json", "if-match" if etag else "if-none-match": etag or "*"})
            body = json.dumps(value, separators=(",", ":")).encode()
        return self.forward("s3", "GetObject" if method == "GET" else "PutObject", self.credential_source(),
                            method, target, headers, body, [f"arn:aws:s3:::{state['bucket']}/{key}"])

    def seed_control(self):
        records = CONTROL_DEFAULTS | ({"zone": {"id": None}} if self.config.get("early_stack") else {})
        for name, value in records.items():
            status, _, _ = self.control_request(name, "PUT", value)
            if status not in {200, 412}:
                raise GuardDenied("resource", "AWS could not initialize the installation's controller records.")

    def read_control(self, name):
        status, headers, body = self.control_request(name, "GET")
        etag = headers.get("etag")
        if status != 200 or not etag or not re.fullmatch(r'"[a-f0-9]+(?:-[0-9]+)?"', etag):
            raise GuardDenied("resource", "AWS could not verify the installation's controller record.")
        return json.loads(body), etag

    def write_control(self, name, value, etag):
        status, _, _ = self.control_request(name, "PUT", value, etag)
        if status != 200:
            raise GuardDenied("resource", "The installation's controller record changed or could not be saved.")

    def release_launch(self, instance_id, *, reviewed=None):
        ledger, etag = self.read_control("launch")
        active = ledger["active"]
        if active is None:
            return
        matches = active == reviewed if reviewed is not None else (
            isinstance(instance_id, str) and re.fullmatch(r"i-[a-f0-9]{17}", instance_id)
            and active.get("instance_id") == instance_id)
        if not matches:
            raise GuardDenied("host_count", "The verified teardown does not match the recorded launch.")
        ledger["active"] = None
        self.write_control("launch", ledger, etag)

    def mark_enrollment_requested(self, approval, instance_id):
        ledger, etag = self.read_control("launch")
        active = ledger["active"]
        if active is None:
            return  # Legacy callers with no reservation never qualify for the drain bypass.
        if active["approval_sha256"] != approval or active.get("instance_id") != instance_id:
            raise GuardDenied("recovery_identity", "Enrollment did not match the active AWS launch reservation.")
        if active.get("enrollment") != "requested":
            ledger["active"] = {**active, "enrollment": "requested"}
            self.write_control("launch", ledger, etag)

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

    def ensure_elb_service_role(self, expires_at_ms):
        """Use the approved apply role, and finish IAM propagation before Terraform."""
        marker = self.guard.private / "elb-service-role-wait.json"
        waiting = read(marker) if marker.exists() else None

        def require_approval(seconds=0):
            if expires_at_ms <= (time.time() + seconds) * 1000:
                raise ElbApprovalExpired()

        if waiting is not None and waiting["ready_after"] is not None:
            ready_after = waiting["ready_after"]
        else:
            possibly_created = waiting is not None
            parameters = {"Action": "CreateServiceLinkedRole", "Version": "2010-05-08", "AWSServiceName": ELB_SERVICE}
            headers = {"content-type": "application/x-www-form-urlencoded"}
            body = urlencode(parameters).encode()

            for attempt in range(2):
                require_approval(ELB_ROLE_SETTLE_SECONDS)
                dispatched = False

                def before_dispatch(_event):
                    nonlocal dispatched
                    require_approval(ELB_ROLE_SETTLE_SECONDS)
                    if waiting is None and not possibly_created:
                        write(marker, {"ready_after": None})
                        try:
                            require_approval(ELB_ROLE_SETTLE_SECONDS)
                        except ElbApprovalExpired:
                            marker.unlink()
                            raise
                    dispatched = True

                deadline = time.monotonic() + ELB_ROLE_REQUEST_SECONDS
                if request_deadline.get() is not None:
                    deadline = min(deadline, request_deadline.get())
                token = request_deadline.set(deadline)
                try:
                    self.authorize("iam", "CreateServiceLinkedRole", parameters, headers, body)
                    credentials = self.role_credentials()
                    status, reply_headers, reply = self.forward("iam", "CreateServiceLinkedRole", credentials, "POST", "/",
                                                               headers, body, before_dispatch=before_dispatch)
                except ElbApprovalExpired:
                    raise
                except GuardDenied as error:
                    # Leave Terraform to run its own guarded requests if this optional probe was refused.
                    print(json.dumps({"operation_id": self.guard.caller, "command": "prepare-elb-role", "code": error.code}), flush=True)
                    possibly_created |= dispatched
                    break
                except (OSError, HTTPException):
                    possibly_created |= dispatched
                else:
                    if status == 200:
                        possibly_created = True
                        break
                    code = aws_error_code("iam", reply_headers, reply)
                    uncertain = status >= 500 or code in {"ServiceFailure", "RequestTimeout", "RequestTimeoutException"}
                    throttled = status == 429 or code.startswith("Throttl") or code in {"TooManyRequestsException", "RequestLimitExceeded"}
                    possibly_created |= uncertain
                    if not possibly_created:
                        marker.unlink(missing_ok=True)
                    if not uncertain and not throttled:
                        # The audited result records the AWS code. A definitive refusal
                        # (including an already-existing role) leaves the answer to ELB.
                        break
                finally:
                    request_deadline.reset(token)
                if attempt == 0:
                    time.sleep(1)
            if not possibly_created:
                require_approval()
                return
            ready_after = time.time() + ELB_ROLE_SETTLE_SECONDS
            write(marker, {"ready_after": ready_after})

        # A lost reply or an interrupted wait uses the same persisted propagation deadline.
        delay = max(0, min(ELB_ROLE_SETTLE_SECONDS, ready_after - time.time()))
        require_approval(delay)
        if delay:
            time.sleep(delay)
        require_approval()
        marker.unlink()

    def role_credentials(self, tags=None):
        tag_set = tuple(sorted((tags or {}).items()))
        wait = request_deadline.get() is not None
        if not self.lock.acquire(timeout=remaining_request_time() if wait else -1):
            raise TimeoutError("guarded AWS credential lock deadline elapsed")
        try:
            now = datetime.datetime.now(datetime.timezone.utc)
            self.credentials_by_tags = {key: value for key, value in self.credentials_by_tags.items()
                                        if value["Expiration"] > now}
            if tag_set in self.credentials_by_tags:
                return self.credentials_by_tags[tag_set]
            role = self.config["authority"][self.phase]["role_arn"]
            account = self.deployment["account_id"]
            if not re.fullmatch(rf"arn:aws:iam::{account}:role/[\w+=,.@/-]{{1,128}}", role):
                raise GuardDenied("role", "The runner role is outside this customer account.")
            if not re.fullmatch(r"[\w+=,.@-]{2,64}", self.session):
                raise GuardDenied("role", "Invalid runner session name.")
            request = {"Action": "AssumeRole", "Version": "2011-06-15", "RoleArn": role, "RoleSessionName": self.session}
            for index, (key, value) in enumerate(tag_set, 1):
                request.update({f"Tags.member.{index}.Key": key, f"Tags.member.{index}.Value": value})
            body = urlencode(request).encode()
            response = self.forward("sts", "AssumeRole", self.credential_source(), "POST", "/",
                                    {"content-type": "application/x-www-form-urlencoded"}, body, [role])
            if response[0] != 200:
                raise GuardDenied("role", "AWS did not issue the scoped controller session.")
            root = ElementTree.fromstring(response[2])
            element = next(item for item in root.iter() if item.tag.endswith("}Credentials"))
            credentials = {item.tag.split("}")[-1]: item.text for item in element}
            credentials["Expiration"] = (datetime.datetime.fromisoformat(credentials["Expiration"])
                                         - datetime.timedelta(minutes=2))
            self.credentials_by_tags[tag_set] = credentials
            return credentials
        finally:
            self.lock.release()

    def forward(self, service, operation, credentials, method, target, headers, body, resources=(), include_returned=True,
                *, mutation=None, before_dispatch=None):
        if mutation is None:
            mutation = not READ_ACTION.match(operation)
        with self.guard.track(f"{service}:{operation}", resources, mutation=mutation) as event:
            if before_dispatch:
                try:
                    before_dispatch(event)
                except (GuardDenied, OSError, HTTPException) as error:
                    event["error_code"] = error.code if isinstance(error, GuardDenied) else "transport_error"
                    self.guard.finish(event, None, "not_dispatched")
                    raise
            try:
                response = self.upstream(service, self.region, credentials, method, target, headers, body)
            except (OSError, HTTPException):
                self.guard.finish(event, None, "transport_error")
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
                              "launchTemplateId", "vpcEndpointId"}
                    returned = {item.text for item in root.iter()
                                if item.tag.split("}")[-1] in fields and item.text and EC2_RESOURCE.fullmatch(item.text)}
                    event["resource_ids"] = sorted(set(resources) | returned)[:100]
            if status >= 400:
                code = aws_error_code(service, response_headers, response_body)
                if code:
                    event["error_code"] = code
            elif service == "acm" and operation == "RequestCertificate":
                try:
                    arn = json.loads(response_body).get("CertificateArn")
                except (AttributeError, ValueError):
                    arn = None
                if self.is_certificate_arn(arn):
                    event["resource_ids"] = [arn]
            # A change already happened, so its caller needs the answer. A read can be repeated.
            self.guard.finish(event, request_id, "response" if status < 400 else "error", required=not mutation)
            return response

    def authorize(self, service, operation, parameters, headers, body, *, dry_run=False):
        if self.config.get("early_stack") and "instance_type" not in self.deployment:
            if (self.deployment["region"] not in self.guard.limits["regions"]
                    or self.deployment["vpc_cidr"] != self.guard.limits["vpc_cidr"]
                    or self.deployment.get("existing_network")
                    or not (READ_ACTION.match(operation) or (service, operation) == ("ec2", "CreateVpc") and dry_run
                            or (self.phase, service, operation) == ("bootstrap", "s3", "PutObject"))):
                raise GuardDenied("approval", "Select and approve an exact runtime deployment first.")
        else:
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
            query = parameters["query"]
            valid_keys = {state["key"], state["key"] + ".tflock"}
            if operation == "GetObjectVersion":
                _, records = backend_keys(self.deployment["name"], early=bool(self.config.get("early_stack")))
                valid_keys = {state["key"], *records}
            if (parameters["bucket"] != state["bucket"] or (key and key not in valid_keys)
                    or (operation in {"GetObject", "GetObjectVersion", "PutObject", "DeleteObject", "HeadObject"} and not key)):
                raise GuardDenied("resource", "The S3 request targets a different Terraform state.")
            if operation == "ListBucket":
                prefix = parameters["query"].get("prefix", "")
                prefixes = {state["key"] + ".tflock"} if self.phase == "host" else {state["key"], state["key"] + ".workspaces/"}
                if prefix not in prefixes:
                    raise GuardDenied("resource", "The S3 listing must be scoped to this Terraform installation.")
            if operation in {"GetObjectVersion", "ListBucketVersions"}:
                prefix = state["key"].rsplit("/", 1)[0] + "/"
                if (self.phase != "teardown" or headers.get("x-amz-expected-bucket-owner") != self.deployment["account_id"]
                        or (operation == "GetObjectVersion" and not query.get("versionId"))
                        or (operation == "ListBucketVersions" and (query.get("prefix") != prefix or "delimiter" in query))):
                    raise GuardDenied("resource", "Historical reads require the exact installation state and owner.")
            elif "versionId" in query:
                raise GuardDenied("operation", "Terraform cannot modify historical object versions.")
            if operation == "DeleteObject" and key != state["key"] + ".tflock":
                raise GuardDenied("resource", "The controller can only delete the Terraform lock object.")
            if self.phase == "bootstrap" and (operation != "PutObject" or key != state["key"]):
                raise GuardDenied("resource", "Bootstrap may only initialize missing Terraform state.")
            if operation == "PutObject" and key == state["key"]:
                if self.phase == "bootstrap":
                    if headers.get("if-none-match") != "*" or body:
                        raise GuardDenied("resource", "Bootstrap may only initialize missing Terraform state with an empty object.")
                elif self.phase not in {"apply", "teardown"}:
                    raise GuardDenied("resource", "Planning can only write the Terraform lock object.")
        elif service == "cloudformation":
            if operation not in {"DescribeStacks", "ListStackResources"} or parameters.get("StackName") != self.config["stack_arn"]:
                raise GuardDenied("resource", "CloudFormation reads require the exact controller stack ARN.")
        elif service == "ec2" and operation == "CreateVpc" and parameters.get("CidrBlock") != self.deployment["vpc_cidr"]:
            raise GuardDenied("network", "EC2 must create the stack-reviewed VPC CIDR.")
        elif service == "ec2" and operation == "RunInstances":
            return self.authorize_launch(parameters)
        elif (service == "ec2" and self.approved_deletes is not None and operation in APPROVED_DELETES
              and (parameters.get(APPROVED_DELETES[operation]) not in self.approved_deletes
                   or any(key.endswith(".2") for key in parameters))):
            identifier = parameters.get(APPROVED_DELETES[operation], "")
            raise GuardDenied("resource", "The approved removal does not list this resource" + (
                f": {identifier}." if re.fullmatch(r"[\w-]{1,80}", identifier) else "."))
        elif service == "ec2" and operation == "CreateVpcEndpoint":
            if (not self.config.get("sandbox_backup") or parameters.get("VpcEndpointType") != "Gateway"
                    or parameters.get("ServiceName") != f"com.amazonaws.{self.deployment['region']}.s3"):
                raise GuardDenied("network", "The deployment permits only the reviewed regional S3 gateway endpoint.")
        elif service == "ec2" and operation == "ModifyVpcEndpoint":
            identifier = parameters.get("VpcEndpointId", "")
            if (not self.config.get("sandbox_backup") or not re.fullmatch(r"vpce-[0-9a-f]{8,17}", identifier)
                    or any(key != "VpcEndpointId" and not re.fullmatch(r"(?:Add|Remove)RouteTableId\.[1-9][0-9]*", key)
                           for key in parameters)):
                raise GuardDenied("network", "The deployment permits only route table changes to its S3 gateway endpoint.")
            endpoint = self.ec2_inventory("DescribeVpcEndpoints", "VpcEndpointId.1", identifier, "vpcEndpointSet/item")
            if (endpoint.findtext("vpcEndpointId") != identifier or endpoint.findtext("vpcEndpointType") != "Gateway"
                    or endpoint.findtext("serviceName") != f"com.amazonaws.{self.deployment['region']}.s3"):
                raise GuardDenied("network", "The selected endpoint is not the installation's regional S3 gateway.")
        elif service == "ec2" and operation == "ModifyInstanceAttribute":
            raise GuardDenied("operation", "The controller cannot change instance attributes after launch.")
        elif service == "ssm" and operation in {"StartSession", "SendCommand"}:
            document = parameters.get("DocumentName")
            expected = "AWS-StartSSHSession" if operation == "StartSession" else self.config.get("host_document")
            ids = [parameters.get("Target")] if operation == "StartSession" else parameters.get("InstanceIds")
            if (not expected or document != expected or not isinstance(ids, list) or len(ids) != 1
                    or not isinstance(ids[0], str) or not re.fullmatch(r"i-[a-f0-9]{17}", ids[0])):
                raise GuardDenied("resource", "SSM requires the installation's single managed instance and fixed document.")
            arguments = parameters.get("Parameters")
            if operation == "StartSession":
                valid = set(parameters) == {"Target", "DocumentName", "Parameters"} and arguments == {"portNumber": ["22"]}
            else:
                valid = (set(parameters) == {"InstanceIds", "DocumentName", "DocumentVersion", "Parameters"}
                         and parameters.get("DocumentVersion") == "1" and arguments in (
                             {"Operation": ["Bootstrap"]}, {"Operation": ["RetrySetup"]}, {"Operation": ["HostKey"]},
                         ))
            if not valid:
                raise GuardDenied("operation", "SSM permits only the fixed runtime host document parameters.")
            self.validate_ssm_instance(ids[0])
        elif service == "ssm" and operation == "GetCommandInvocation":
            command_id = parameters.get("CommandId")
            if (set(parameters) != {"CommandId", "InstanceId"} or not isinstance(command_id, str)
                    or self.ssm_commands.get(command_id) != parameters.get("InstanceId")
                    or command_id not in self.ssm_commands):
                raise GuardDenied("resource", "SSM may read only a command issued by this controller for this host.")
        elif service == "ssm" and operation in {"ResumeSession", "TerminateSession"}:
            if operation == "ResumeSession" or not self.ssm_session or parameters.get("SessionId") != self.ssm_session:
                raise GuardDenied("resource", "SSM may close only the guarded SSH session. Start a new session to reconnect.")
        elif service == "ssm" and operation == "GetParameter":
            name = parameters.get("Name")
            is_test_key = (self.phase == "host" and name and name == self.config.get("test_runtime_key_parameter")
                           and parameters.get("WithDecryption") is True)
            if not is_test_key:
                raise GuardDenied("resource", "The SSM parameter is outside this installation.")
        elif service == "route53" and self.config.get("early_stack"):
            return self.authorize_early_dns(operation, parameters["path"], body)
        elif service == "route53" and operation in {"GetHostedZone", "ChangeResourceRecordSets", "ListResourceRecordSets",
                                                    "ListTagsForResource"}:
            zone = self.deployment["endpoint"]["public_zone_id"]
            if zone not in parameters["path"].split("/"):
                raise GuardDenied("resource", "The Route 53 request targets a different runtime zone.")
        elif service == "acm" and operation in {"RequestCertificate", "AddTagsToCertificate", "DeleteCertificate", "RemoveTagsFromCertificate"}:
            return self.authorize_certificate(operation, parameters)
        elif service == "elasticloadbalancing" and operation in {"AddListenerCertificates", "RemoveListenerCertificates"}:
            self.check_listener_certificate(operation, parameters)
        elif service == "iam":
            role_name = self.deployment["name"] + "-runtime"
            if any(name in parameters and parameters[name] != role_name for name in ("RoleName", "InstanceProfileName")):
                raise GuardDenied("resource", "The IAM request targets a different instance role or profile.")
        if not READ_ACTION.match(operation) and not dry_run:
            self.consume_mutation()
        return None

    def record_customer_zone(self):
        endpoint = self.deployment["endpoint"]
        if endpoint["mode"] != "public":
            return
        managed = endpoint.get("managed_public_zone")
        if managed and self.config.get("early_active"):
            return
        current, etag = self.read_control("zone")
        empty = {"id": None}
        reviewed = empty if managed else empty | {
            "existing_zone": endpoint["public_zone_id"], "hostname": endpoint["hostname"]
        }
        if current == reviewed:
            return
        # A failed write before the apply fence must not reserve a customer zone forever.
        previous_selection = (isinstance(current, dict) and current.keys() == {"id", "existing_zone", "hostname"}
                              and current["id"] is None and not self.config.get("early_active"))
        if current == empty or previous_selection:
            self.write_control("zone", reviewed, etag)
        else:
            raise GuardDenied("resource", "The existing hosted zone differs from the approved deployment.")

    def dns_tags(self):
        endpoint = self.deployment["endpoint"]
        if endpoint.get("mode") != "public" or not endpoint.get("public_zone_id"):
            return None
        return {"PprRuntimeHostname": endpoint["hostname"], "PprRuntimeZone": endpoint["public_zone_id"]}

    def hostnames(self):
        """The main server's address and, if the plan has a slot for one, the extra server's."""
        hostname = self.deployment["endpoint"]["hostname"]
        return [hostname, *(["extra." + hostname] if self.deployment.get("extra_server") else [])]

    def authorize_early_dns(self, operation, path, body):
        endpoint = self.deployment["endpoint"]
        zone = endpoint.get("public_zone_id")
        prefix = "/2013-04-01"
        if operation in {"GetChange", "ListHostedZones"}:
            return None
        zone_path = f"{prefix}/hostedzone/{zone}"
        tags_path = f"{prefix}/tags/hostedzone/{zone}"
        expected = {"GetHostedZone": zone_path, "ListResourceRecordSets": zone_path + "/rrset",
                    "ChangeResourceRecordSets": zone_path + "/rrset", "ListTagsForResource": tags_path}
        if not zone or expected.get(operation) != path:
            raise GuardDenied("resource", "The DNS request targets a different runtime zone.")
        if operation == "ChangeResourceRecordSets":
            request = dns_xml(body, "ChangeResourceRecordSetsRequest")
            allowed = {"DELETE"} if self.phase == "teardown" else {"CREATE", "UPSERT"} if self.phase == "apply" else set()
            changes = request.findall("{*}ChangeBatch/{*}Changes/{*}Change")
            if not changes or len(changes) > 2:
                raise GuardDenied("resource", "Unexpected number of runtime DNS record changes.")
            for change in changes:
                name = (change.findtext("{*}ResourceRecordSet/{*}Name") or "").rstrip(".")
                kind = change.findtext("{*}ResourceRecordSet/{*}Type")
                valid = any(kind == "A" and name == hostname or kind == "CNAME"
                            and re.fullmatch(r"_[a-f0-9]+\." + re.escape(hostname), name) for hostname in self.hostnames())
                if not valid or change.findtext("{*}Action") not in allowed:
                    raise GuardDenied("resource", "The DNS record is outside the approved runtime hostname.")
        if not READ_ACTION.match(operation):
            self.consume_mutation()
        return None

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

    def is_certificate_arn(self, arn):
        account = self.deployment["account_id"]
        return isinstance(arn, str) and re.fullmatch(
            rf"arn:aws:acm:{self.region}:{account}:certificate/[a-f0-9]{{8}}(?:-[a-f0-9]{{4}}){{3}}-[a-f0-9]{{12}}", arn,
        ) is not None

    def authorize_certificate(self, operation, parameters):
        endpoint = self.deployment["endpoint"]
        phase = "teardown" if operation == "DeleteCertificate" else "apply"
        if endpoint["mode"] != "public" or self.phase != phase or operation == "RemoveTagsFromCertificate":
            raise GuardDenied("operation", "The controller cannot perform this ACM operation.")
        if operation in {"RequestCertificate", "AddTagsToCertificate"}:
            tags = parameters.get("Tags")
            required = self.guard.limits["required_tags"]
            if (not isinstance(tags, list) or any(not isinstance(tag, dict) or set(tag) != {"Key", "Value"}
                                                or not isinstance(tag["Key"], str) or not isinstance(tag["Value"], str)
                                                for tag in tags)):
                raise GuardDenied("required_tags", "ACM requires the installation tags.")
            values = {tag["Key"]: tag["Value"] for tag in tags}
            if (len(values) != len(tags) or not set(values) <= set(required) | {"PaperplanesTestExpiresAt"}
                    or any(values.get(key) != value for key, value in required.items())):
                raise GuardDenied("required_tags", "ACM requires the installation tags.")
        if operation == "RequestCertificate":
            options = parameters.get("Options", {})
            hostname = parameters.get("DomainName")
            if (hostname not in self.hostnames() or parameters.get("SubjectAlternativeNames", []) not in ([], [hostname])
                    or parameters.get("ValidationMethod") != "DNS" or parameters.get("CertificateAuthorityArn")
                    or not isinstance(options, dict) or options.get("Export", "DISABLED") != "DISABLED"):
                raise GuardDenied("resource", "The ACM request must match the reviewed runtime hostname.")
            self.consume_mutation()
            pending = None
            ledger = "certificate" if hostname == endpoint["hostname"] else "extra-certificate"

            def reserve_certificate(event):
                nonlocal pending
                record, etag = self.read_control(ledger)
                if record != {"arn": None}:
                    raise GuardDenied("resource", "The installation already has a requested or issued ACM certificate.")
                pending = {"arn": None, "requesting": event["event_id"]}
                try:
                    self.write_control(ledger, pending, etag)
                except (GuardDenied, OSError, HTTPException):
                    # The reservation write can have committed even though its response was lost.
                    with contextlib.suppress(GuardDenied, OSError, HTTPException):
                        current, current_etag = self.read_control(ledger)
                        if current == pending:
                            self.write_control(ledger, {"arn": None}, current_etag)
                    raise

            def record_certificate(status, response):
                record, etag = self.read_control(ledger)
                if record != pending:
                    raise GuardDenied("resource", "The installation's certificate request changed.")
                if status == 200:
                    arn = json.loads(response).get("CertificateArn")
                    if not self.is_certificate_arn(arn):
                        raise GuardDenied("resource", "AWS returned an invalid installation certificate ARN.")
                    self.write_control(ledger, {"arn": arn}, etag)
                elif 400 <= status < 500 and status not in {408, 409, 429}:
                    self.write_control(ledger, {"arn": None}, etag)

            return reserve_certificate, record_certificate
        arn = parameters.get("CertificateArn")
        if not self.is_certificate_arn(arn):
            raise GuardDenied("resource", "The ACM operation requires an installation certificate ARN.")
        for ledger in ("certificate", "extra-certificate"):
            record, etag = self.read_control(ledger)
            if record.get("arn") == arn:
                break
        else:
            raise GuardDenied("resource", "The controller did not issue this ACM certificate for the installation.")
        self.consume_mutation()
        if operation == "DeleteCertificate":
            def clear_certificate(status, _response):
                if status == 200:
                    self.write_control(ledger, {"arn": None}, etag)

            return None, clear_certificate
        return None

    def check_listener_certificate(self, operation, parameters):
        """IAM limits both calls to this installation's listener, but it can't limit which certificate they name."""
        listener, certificate = (parameters.get(name) for name in ("ListenerArn", "Certificates.member.1.CertificateArn"))
        balancer = f"{self.region}:{self.deployment['account_id']}:%s/app/{self.deployment['name']}-data/[a-f0-9]{{16}}"
        if (set(parameters) - {"Action", "Version"} != {"ListenerArn", "Certificates.member.1.CertificateArn"}
                or not self.is_certificate_arn(certificate)
                or not re.fullmatch("arn:aws:elasticloadbalancing:" + balancer % "listener" + "/[a-f0-9]{16}", listener)):
            raise GuardDenied("resource", "The request must name one certificate and this installation's listener.")
        if operation == "RemoveListenerCertificates":
            # Terraform's ID for this resource joins both ARNs. An ARN has no underscore here, so the ID names one exact pair.
            if self.phase != "teardown" or f"{listener}_{certificate}" not in (self.approved_deletes or ()):
                raise GuardDenied("resource", "The approved removal does not list this certificate on this listener.")
            return
        endpoint = self.deployment["endpoint"]
        if (self.phase != "apply" or not self.deployment.get("extra_server") or endpoint["mode"] != "public"
                or self.read_control("extra-certificate")[0].get("arn") != certificate):
            raise GuardDenied("resource", "The controller did not issue this certificate for the extra server.")
        main = endpoint.get("public_certificate_arn") or self.read_control("certificate")[0].get("arn")
        status, document = self.query("elasticloadbalancing", "DescribeListeners", "2015-12-01",
                                      **{"ListenerArns.member.1": listener})
        found = document.findall("{*}DescribeListenersResult/{*}Listeners/{*}member") if status == 200 else []
        if (len(found) != 1 or not main or [found[0].findtext("{*}" + name) for name in ("ListenerArn", "Protocol", "Port")]
                != [listener, "HTTPS", "443"]
                or [item.text for item in found[0].findall("{*}Certificates/{*}member/{*}CertificateArn")] != [main]):
            raise GuardDenied("resource", "AWS could not verify this installation's HTTPS listener.")

    def authorize_launch(self, parameters):
        approval = self.launch_approval
        if (self.phase != "apply" or not approval or not re.fullmatch(r"[a-f0-9]{64}", self.session)
                or not re.fullmatch(r"[a-f0-9]{64}", approval["plan_sha256"])
                or approval["expires_at_ms"] <= int(time.time() * 1000) or approval["host_count"] != 1):
            raise GuardDenied("host_count", "EC2 launch requires the current owner-approved plan and host count.")
        if parameters.get("InstanceType") != self.deployment["instance_type"]:
            raise GuardDenied("instance_type", "EC2 must launch the stack-reviewed instance type.")
        if parameters.get("ImageId") != self.deployment["ami_id"]:
            raise GuardDenied("ami_owner", "EC2 must launch the stack-reviewed AMI.")
        if parameters.get("MinCount") != "1" or parameters.get("MaxCount") != "1":
            raise GuardDenied("host_count", "The controller may launch one instance per operation.")
        if self.deployment["virtualization"] == "nested" and parameters.get("CpuOptions.NestedVirtualization") != "enabled":
            raise GuardDenied("instance_type", "EC2 must enable nested virtualization.")
        purchase = self.deployment["purchase"]
        expected_market = SPOT_MARKET_OPTIONS if purchase == "spot" else {}
        market = {key: value for key, value in parameters.items()
                  if key == "InstanceMarketOptions" or key.startswith("InstanceMarketOptions.")}
        if purchase not in {"on-demand", "spot"} or market != expected_market:
            raise GuardDenied("instance_type", "EC2 must use the approved market and Spot options.")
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
        status, inventory = self.query("ec2", "DescribeInstances", "2016-11-15", **{
            "Filter.1.Name": "tag:PaperplanesDeployment", "Filter.1.Value.1": self.deployment["name"],
            "Filter.2.Name": "instance-state-name",
            **{f"Filter.2.Value.{index}": state for index, state in enumerate(
                ("pending", "running", "stopping", "stopped", "shutting-down"), 1)},
        })
        # The extra server has its own limit of one, and only its own role can start it.
        existing = [item for item in inventory.findall("{*}reservationSet/{*}item/{*}instancesSet/{*}item")
                    if not any(tag.text == "PaperplanesElasticSlot" for tag in item.findall("{*}tagSet/{*}item/{*}key"))]
        if (status != 200 or inventory.findtext("{*}nextToken")
                or len(existing) + approval["host_count"] > self.guard.limits["max_hosts"]):
            raise GuardDenied("host_count", "The live tagged AWS inventory would exceed the approved host limit.")
        if approval["expires_at_ms"] <= int(time.time() * 1000):
            raise GuardDenied("host_count", "The owner-approved launch expired while checking AWS inventory.")
        self.consume_mutation()
        ledger, etag = self.read_control("launch")
        if ledger["active"] is not None or self.session in ledger["approvals"]:
            raise GuardDenied("host_count", "This installation or approval already has a launch reservation.")
        reservation = None

        def reserve_launch(event):
            nonlocal reservation
            reservation = {"event_id": event["event_id"], "approval_sha256": self.session, "plan_sha256": approval["plan_sha256"],
                           "host_count": approval["host_count"], "client_token_sha256": hashlib.sha256(token.encode()).hexdigest(),
                           "enrollment": "unrequested", "operation_id": self.guard.caller}
            ledger["approvals"][self.session] = {key: reservation[key] for key in ("event_id", "plan_sha256", "host_count")}
            ledger["active"] = reservation
            try:
                self.write_control("launch", ledger, etag)
                if approval["expires_at_ms"] <= int(time.time() * 1000):
                    raise GuardDenied("host_count", "The owner-approved launch expired before EC2 dispatch.")
            except (GuardDenied, OSError, HTTPException):
                # S3 may have committed before losing the response. EC2 has not
                # received the request, so clear only this event's unconfirmed reservation.
                with contextlib.suppress(GuardDenied, OSError, HTTPException):
                    current, current_etag = self.read_control("launch")
                    if current["active"] == reservation:
                        current["active"] = None
                        self.write_control("launch", current, current_etag)
                raise

        def record_instance(status, response):
            if status != 200:
                return
            result = ElementTree.fromstring(response)
            instances = result.findall("{*}instancesSet/{*}item/{*}instanceId")
            if len(instances) != 1 or not re.fullmatch(r"i-[a-f0-9]{17}", instances[0].text or ""):
                raise GuardDenied("host_count", "AWS did not confirm the single approved launch.")
            ledger, etag = self.read_control("launch")
            if ledger["active"] != reservation:
                raise GuardDenied("host_count", "The installation's launch reservation changed.")
            ledger["active"] = {**reservation, "instance_id": instances[0].text}
            self.write_control("launch", ledger, etag)

        return reserve_launch, record_instance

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
            if service == "acm" and self.is_certificate_arn(parameters.get("CertificateArn")):
                ids.append(parameters["CertificateArn"])
            supports_dry_run = service == "ec2" and operation in EC2_DRY_RUN_ACTIONS
            if "DryRun" in parameters and not supports_dry_run:
                raise GuardDenied("operation", "DryRun is only supported for the controller's EC2 permission probe.")
            dry_run = supports_dry_run and parameters.get("DryRun") == "true"
            before_dispatch, complete = self.authorize(service, operation, parameters, headers, body,
                                                       dry_run=dry_run) or (None, None)
            if operation == "DeleteKeyPair" and self.approved_deletes is not None:
                # Terraform deletes by name. Somebody can reuse the name at any moment, but never the ID.
                target, body = "/", urlencode({key: value for key, value in parameters.items() if key != "KeyName"} | {
                    "Action": operation, "Version": "2016-11-15", "KeyPairId": self.approved_key_pair(parameters.get("KeyName", ""))}).encode()
        except GuardDenied as error:
            self.deny(service, operation, error, ids)
            raise
        except (ValueError, TypeError) as error:
            denial = GuardDenied("operation", "Invalid guarded AWS request.")
            self.deny(service, operation, denial, ids)
            raise denial from error
        if service == "s3":
            target_id = "arn:aws:s3:::" + parameters["bucket"]
            key = parameters["key"]
            ids.append(target_id + "/" + key if key else target_id)
            if self.lock_owner and operation == "PutObject" and key.endswith(".tflock"):
                from interrupted_launch import record_lock

                def before_dispatch(_event):
                    record_lock(self.guard.private, self.lock_owner, self.phase,
                                parameters["bucket"] + "/" + key.removesuffix(".tflock"), body, self.lock_scope)
        elif service == "cloudformation":
            ids.append(parameters["StackName"])
        elif service == "ssm" and operation == "GetParameter":
            name_hash = hashlib.sha256(parameters["Name"].encode()).hexdigest()
            ids.append("ssm-parameter-sha256:" + name_hash)
        elif service == "ssm" and operation == "TerminateSession":
            ids.append(parameters["SessionId"])
        # Host quota diagnostics only need inventory counts.
        include_returned = not (self.phase == "host" and operation in {
            "DescribeVpcs", "DescribeInternetGateways", "DescribeAddresses", "DescribeNatGateways", "DescribeSubnets",
        }) and (operation != "DescribeInstances" or bool(ids) or any(
            key.startswith("Filter.") and key.endswith(".Name") and value == "tag:PaperplanesDeployment"
            for key, value in parameters.items()))
        try:
            tags = self.dns_tags() if self.config.get("early_stack") and service in {"route53", "acm"} else None
            credentials = self.role_credentials(tags) if tags else self.role_credentials()
            response = self.forward(service, operation, credentials, method, target, headers, body, ids,
                                    include_returned, mutation=not READ_ACTION.match(operation) and not dry_run,
                                    before_dispatch=before_dispatch)
        except GuardDenied as error:
            self.deny(service, operation, error, ids)
            raise
        if response[0] >= 400:
            code = aws_error_code(service, response[1], response[2])
            if code in AUTHORIZATION_CODES or response[0] == 403 and not code:
                # Background diagnostics have no fleet operation and should
                # never replace the last operation's authorization failure.
                if self.guard.caller != "controller":
                    self.save_denial(service, operation, "aws_access_denied",
                                     f"AWS denied this request ({code or 'HTTP 403'}). Review the role and account policies.")
            if operation in {"DeleteVpc", "DeleteSubnet", "DetachInternetGateway"} and code == "DependencyViolation":
                since = self.network_blocked_since.setdefault(operation, time.monotonic())
                if (time.monotonic() - since >= NETWORK_BLOCKED_SECONDS
                        and (operation == "DeleteVpc" or self.report_blockers(operation, parameters))):
                    return 400, {"content-type": "text/xml"}, NETWORK_BLOCKED
        if complete:
            complete(response[0], response[2])
        if service == "ssm" and operation == "SendCommand" and response[0] == 200:
            command_id = json.loads(response[2])["Command"]["CommandId"]
            self.ssm_commands[command_id] = parameters["InstanceIds"][0]
        return response

    def approved_key_pair(self, name):
        identifier = self.ec2_inventory("DescribeKeyPairs", "KeyName.1", name, "keySet/item").findtext("keyPairId")
        if identifier not in self.approved_deletes:
            raise GuardDenied("resource", f"The key pair {name[:80]} was replaced after the launch. Delete it in AWS, then try again.")
        return identifier

    def try_query(self, *args, **parameters):
        try:
            return self.query(*args, **parameters)
        except (GuardDenied, OSError, HTTPException):
            return None, None

    def report_blockers(self, operation, parameters):
        """Name what keeps a subnet or gateway in use. AWS removes the interfaces of a deleted load balancer by itself."""
        from fleet_gate import still_in_aws

        scope = ("subnet-id", parameters.get("SubnetId")) if operation == "DeleteSubnet" else ("vpc-id", parameters.get("VpcId"))
        found = []
        for action, rows, field in (("DescribeNatGateways", "natGatewaySet", "natGatewayId"),
                                    ("DescribeNetworkInterfaces", "networkInterfaceSet", "networkInterfaceId")):
            page = {}
            while not found and page is not None:
                status, document = self.try_query("ec2", action, "2016-11-15",
                                                  **{"Filter.1.Name": scope[0], "Filter.1.Value.1": scope[1]}, **page)
                if status != 200:
                    break  # The other read can still name what is there.
                for row in document.findall(f"{{*}}{rows}/{{*}}item"):
                    name = row.findtext("{*}" + field)
                    if balancer := re.fullmatch(r"ELB ((?:app|net|gwy)/[\w-]+/[a-f0-9]+)", row.findtext("{*}description") or ""):
                        name = f"arn:aws:elasticloadbalancing:{self.region}:{self.deployment['account_id']}:loadbalancer/{balancer[1]}"
                        if self.try_query("elasticloadbalancing", "DescribeLoadBalancers", "2015-12-01",
                                          **{"LoadBalancerArns.member.1": name})[0] != 200:
                            continue
                    if row.findtext("{*}state") != "deleted":
                        found.append(name)
                token = document.findtext("{*}nextToken")
                page = {"NextToken": token} if token else None
        if found:
            write(self.guard.private / "aws-guard-denial.json",
                  {"code": "remaining", "message": still_in_aws(found), "operation_id": self.guard.caller})  # Shown while Terraform stops.
        return bool(found)

    def deny(self, service, operation, error, resources=()):
        # Refused by design: the gate releases the address itself once the NAT gateway is gone.
        if self.guard.caller != "controller" and operation != "DisassociateAddress":
            self.save_denial(service, operation, error.code, str(error))
        self.guard.audit(f"{service}:{operation}", "deny", resources=resources, error=error.code)

    def save_denial(self, service, operation, code, message):
        action = f"{service}:{operation}"
        write(self.guard.private / "aws-guard-denial.json",
              {"code": code, "message": message, "action": action, "operation_id": self.guard.caller})


def dns_xml(body, root):
    try:
        value = ElementTree.fromstring(body)
    except ElementTree.ParseError as error:
        raise ValueError("Invalid Route 53 XML") from error
    if value.tag.split("}")[-1] != root:
        raise ValueError("Unexpected Route 53 document")
    return value


def tags_by_type(parameters):
    return {key.removesuffix(".ResourceType"): value for key, value in parameters.items()
            if key.startswith("TagSpecification.") and key.endswith(".ResourceType")}


def handler_for(transport, service, local_user):
    deadline = request_deadline.get()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_arguments):
            return

        def exchange(self):
            token = request_deadline.set(deadline)
            try:
                self.exchange_request()
            finally:
                request_deadline.reset(token)

        def exchange_request(self):
            try:
                self.connection.settimeout(remaining_request_time(45))
                authorization = self.headers.get("Authorization", "")
                if not authorization.startswith("AWS4-HMAC-SHA256 Credential=" + local_user + "/"):
                    self.send_error(403)
                    return
                length = self.headers.get("Content-Length", "0")
                if self.headers.get("Transfer-Encoding") or not re.fullmatch(r"[0-9]{1,8}", length) or int(length) > MAX_BODY:
                    denial = GuardDenied("operation", "Unsupported AWS request framing.")
                    transport.deny(service, "Unrecognized", denial)
                    raise denial
                status, headers, body = transport.dispatch(service, self.command, self.path,
                    {key.lower(): value for key, value in self.headers.items()}, self.rfile.read(int(length)))
            except GuardDenied as error:
                status, headers, body = 403, {"content-type": "application/json"}, json.dumps({"code": error.code}).encode()
            except (OSError, HTTPException, ValueError, KeyError, StopIteration, ElementTree.ParseError):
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
    transport = transport or GuardedTransport(config, private, phase, caller, session,
                                               launch_approval=env.get("PPR_AWS_LAUNCH_APPROVAL"),
                                               approved_deletes=env.get("PPR_AWS_APPROVED_DELETES"),
                                               lock_owner=env.get("PPR_TF_LOCK_OWNER"),
                                               lock_scope=env.get("PPR_TF_LOCK_SCOPE"))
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
        scoped.pop("PPR_AWS_LAUNCH_APPROVAL", None)
        scoped.pop("PPR_AWS_APPROVED_DELETES", None)
        scoped.pop("PPR_TF_LOCK_OWNER", None)
        scoped.pop("PPR_TF_LOCK_SCOPE", None)
        for service, aliases in AWS_ENDPOINTS.items():
            server = servers.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), handler_for(transport, service, local_user)))
            worker = threading.Thread(target=lambda listener=server: listener.serve_forever(poll_interval=0.05), daemon=True)
            worker.start()
            servers.callback(server.shutdown)
            for alias in aliases:
                scoped["AWS_ENDPOINT_URL_" + alias] = f"http://127.0.0.1:{server.server_port}"
        yield scoped
