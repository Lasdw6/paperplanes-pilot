"""Boot a controller using only its instance profile and the pinned Pilot origin."""
import datetime
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tarfile
import tempfile
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

IMDS = "http://169.254.169.254/latest"
STS_BODY = b"Action=GetCallerIdentity&Version=2011-06-15"
ARTIFACT = "/v0/bootstrap/artifacts/v0.1.0-alpha.5/pilot-linux-x86_64.tar.gz"
ARTIFACT_SHA256 = "b5a21005c767dde5b5df18e5478669f535d1ab91433f88bc55892048a2582b9d"
ARTIFACT_BYTES = 7871082
CONF = Path("/etc/pilot")


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request(url, limit, *, data=None, method=None, headers=None, ca_file=None):
    handlers = [NoRedirects(), ProxyHandler({})]
    if ca_file is not None:
        if not url.startswith("https://"):
            raise ValueError("a custom CA requires an HTTPS endpoint")
        handlers.append(HTTPSHandler(context=ssl.create_default_context(cafile=ca_file)))
    opener = build_opener(*handlers)
    with opener.open(Request(url, data=data, method=method, headers=headers or {}), timeout=20) as response:
        payload = response.read(limit + 1)
    if len(payload) > limit:
        raise ValueError("response exceeds its size limit")
    return payload


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode()


def digest(value):
    return hashlib.sha256(value).hexdigest()


def aws_proof(credentials, region, payload, now):
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    day = stamp[:8]
    binding = digest(encode([
        "paperplanes-pilot-enrollment-v1", payload["account_id"], payload["attempt_id"], payload["instance_id"],
        payload["external_id"], digest(payload["csr_pem"].encode()), payload.get("enrollment_token", ""),
    ]))
    headers = {
        "content-type": "application/x-www-form-urlencoded; charset=utf-8",
        "host": f"sts.{region}.amazonaws.com",
        "x-amz-date": stamp,
        "x-amz-security-token": credentials["Token"],
        "x-ppr-pilot-enrollment": binding,
    }
    signed = ";".join(headers)
    canonical = "\n".join(f"{name}:{value}" for name, value in headers.items())
    request_hash = digest(f"POST\n/\n\n{canonical}\n\n{signed}\n{digest(STS_BODY)}".encode())
    scope = f"{day}/{region}/sts/aws4_request"
    key = ("AWS4" + credentials["SecretAccessKey"]).encode()
    for part in scope.split("/"):
        key = hmac.digest(key, part.encode(), "sha256")
    signature = hmac.digest(key, f"AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{request_hash}".encode(), "sha256").hex()
    authorization = (f"AWS4-HMAC-SHA256 Credential={credentials['AccessKeyId']}/{scope}, "
                     f"SignedHeaders={signed}, Signature={signature}")
    return {"authorization": authorization, "date": stamp, "session_token": credentials["Token"]}


def atomic_write(path, contents, mode=0o600, gid=0):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stage:
        try:
            os.fchmod(stage.fileno(), mode)
            os.fchown(stage.fileno(), 0, gid)
            stage.write(contents)
            stage.flush()
            os.fsync(stage.fileno())
            os.replace(stage.name, path)
            directory = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            Path(stage.name).unlink(missing_ok=True)


def run(*args):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout


def download_release(origin):
    archive = request(origin + ARTIFACT, ARTIFACT_BYTES)
    if len(archive) != ARTIFACT_BYTES or digest(archive) != ARTIFACT_SHA256:
        raise ValueError("release digest mismatch")
    return archive


def install_release(origin):
    archive = download_release(origin)
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as package:
        binary = package.extractfile("pilot-linux-x86_64/pilot").read()
        unit = package.extractfile("pilot-linux-x86_64/pilot.service").read()
    atomic_write(Path("/usr/local/bin/pilot"), binary, 0o755)
    atomic_write(Path("/etc/systemd/system/pilot.service"), unit, 0o644)


class InstanceCredentialsPending(Exception):
    """The instance profile has not delivered usable credentials yet."""


def enroll(config, csr, *, exchange_state=None):
    token = request(IMDS + "/api/token", 4096, method="PUT",
                    headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"}).decode()
    headers = {"X-aws-ec2-metadata-token": token}
    identity = json.loads(request(IMDS + "/dynamic/instance-identity/document", 8192, headers=headers))
    if identity["accountId"] != config["aws_account"] or identity["region"] != config["region"]:
        raise ValueError("instance does not match the reviewed AWS account and region")
    role = f"ppr-onboard-{config['attempt']}-controller"
    credentials = json.loads(request(IMDS + "/meta-data/iam/security-credentials/" + role, 8192, headers=headers))
    if not isinstance(credentials, dict) or not all(
        isinstance(credentials.get(key), str) and credentials[key] for key in ("AccessKeyId", "SecretAccessKey", "Token")
    ):
        raise InstanceCredentialsPending("waiting for EC2 instance profile credentials")
    payload = {
        "account_id": config["console_account"], "attempt_id": config["attempt"], "external_id": config["external_id"],
        "instance_id": identity["instanceId"], "csr_pem": csr.decode(),
    }

    def exchange():
        proof = aws_proof(credentials, config["region"], payload, datetime.datetime.now(datetime.timezone.utc))
        return json.loads(request(config["origin"] + "/v0/bootstrap/aws", 8192,
                                  data=encode(dict(payload, proof=proof)), headers={"Content-Type": "application/json"},
                                  ca_file=config.get("gateway_ca")))

    try:
        response = exchange()
    except HTTPError as error:
        # A previous attempt may still own a challenge. Ask without it first
        # so the same instance and CSR can recover a certificate if the
        # successful response was lost.
        if error.code != 409 or not exchange_state:
            raise
        response = exchange_state
    if "enrollment_token" in response:
        payload["enrollment_token"] = response["enrollment_token"]
        if exchange_state is not None:
            exchange_state["enrollment_token"] = payload["enrollment_token"]
        response = exchange()
    return response


def install_identity(config, *, release_installer=install_release, operations=("pilot.info",), enroller=enroll):
    import grp
    import pwd

    try:
        pwd.getpwnam("pilot")
    except KeyError:
        run("useradd", "--system", "--user-group", "--home-dir", "/var/lib/pilot", "--shell", "/sbin/nologin", "pilot")
    gid = grp.getgrnam("pilot").gr_gid
    CONF.mkdir(mode=0o750, exist_ok=True)
    os.chown(CONF, 0, gid)
    os.chmod(CONF, 0o750)
    staging = CONF / "bootstrap"
    staging.mkdir(mode=0o700, exist_ok=True)
    key = staging / "identity.key"
    if not key.exists():
        atomic_write(key, run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"))
    csr = staging / "identity.csr"
    if not csr.exists():
        atomic_write(csr, run("openssl", "req", "-new", "-sha256", "-subj", "/CN=Paperplanes Pilot controller", "-key", str(key)))

    response = enroller(config, csr.read_bytes())
    cert = staging / "identity.pem"
    ca = staging / "client-ca.pem"
    atomic_write(cert, response["certificate"].encode())
    atomic_write(ca, response["client_ca"].encode())
    run("openssl", "verify", "-purpose", "sslclient", "-CAfile", str(ca), str(cert))
    if run("openssl", "x509", "-in", str(cert), "-noout", "-pubkey") != run("openssl", "pkey", "-in", str(key), "-pubout"):
        raise ValueError("certificate does not match the local key")
    uri = f"spiffe://paperplanes/account/{config['console_account']}/pilot/{config['attempt']}"
    san = run("openssl", "x509", "-in", str(cert), "-noout", "-ext", "subjectAltName").decode().splitlines()
    if len(san) != 2 or san[1].strip() != f"URI:{uri}":
        raise ValueError("certificate does not match the reviewed Pilot identity")

    release_installer(config["origin"])
    for path, source in (("pilot-client.key", key), ("pilot-client.pem", cert), ("pilot-client-ca.pem", ca)):
        atomic_write(CONF / path, source.read_bytes(), 0o640, gid)
    # The stock service expects two scoped runtime credentials. This controller
    # has no runtime. These distinct local placeholders grant no access.
    atomic_write(CONF / "runtime.env", (
        f"PILOT_RUNTIME_OPERATE_TOKEN={secrets.token_hex(32)}\n"
        f"PILOT_RUNTIME_ADMIN_TOKEN={secrets.token_hex(32)}\n"
    ).encode())
    gateway_ca = '\nca_cert = "gateway-ca.pem"' if config.get("gateway_ca") else ""
    atomic_write(CONF / "pilot.toml", f"""[identity]
account_id = "{config['console_account']}"
pilot_id = "{config['attempt']}"
[console]
url = "wss://{config['origin'].removeprefix('https://')}/v0"{gateway_ca}
client_cert = "pilot-client.pem"
client_key = "pilot-client.key"
client_ca_cert = "pilot-client-ca.pem"
renewed_credentials = "/var/lib/pilot/client-credentials.pem"
[runtime]
url = "http://127.0.0.1:8080"
operate_token_env = "PILOT_RUNTIME_OPERATE_TOKEN"
admin_token_env = "PILOT_RUNTIME_ADMIN_TOKEN"
[policy]
allowed_ops = {json.dumps(operations)}
requests_per_minute = 60
""".encode(), 0o640, gid)
    key.unlink()


def main():
    os.umask(0o077)
    try:
        if not (CONF / "pilot.toml").exists():
            install_identity(json.loads(Path(sys.argv[1]).read_text()))
        run("systemctl", "daemon-reload")
        run("systemctl", "enable", "--now", "pilot.service")
        run("systemctl", "disable", "--now", "pilot-controller-bootstrap.timer")
    except HTTPError as error:
        print(f"Pilot controller bootstrap received HTTP {error.code}; will retry", file=sys.stderr)
        return 1
    except Exception:
        print("Pilot controller bootstrap could not finish; will retry", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
