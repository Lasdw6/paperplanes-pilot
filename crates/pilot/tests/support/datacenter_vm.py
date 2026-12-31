#!/usr/bin/env python3
"""Installs a Paperplanes address on a real Ubuntu 24.04 virtual machine, with a real test CA.

The machine is a customer's server: stock cloud image, one blank NVMe disk, the real `pilot
connect`, real packages, the real proxy and a real sandbox. This program is the Console, the
public DNS and the internet. Killing QEMU is the power cut. It loses everything the server did
not flush, but not writes that its disk had accepted.

Usage: datacenter_vm.py --image CLOUD_IMAGE --pilot BINARY --runtime SOURCE_FOLDER \\
    --release FOLDER --tools FOLDER --work EMPTY_FOLDER [--port 26100] CASE...
"""

import argparse
import base64
import datetime
import hashlib
import http.client
import importlib.util
import ipaddress
import json
import os
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import traceback
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

REPO = Path(__file__).resolve().parents[4]
SPEC = importlib.util.spec_from_file_location("wire", REPO / "contracts/datacenter-install-v2/generate.py")
wire = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wire)
FIXTURES = REPO / "contracts/datacenter-install-v2/fixtures"

# A sandbox really fetches this page to prove its internet access. The server reaches the test
# Console under the same name, so nothing but that one fetch leaves for the real one.
ORIGIN = "https://example.com"
CA_NAME = "ca.example.test"
ACCOUNT, HOST, ASSESSOR, MANAGED = "fixture-account", "fixture-host", "fixture-assessment", "fixture-managed-pilot"
STATE = "/var/lib/pilot-assess-install"
JOURNAL = f"{STATE}/managed-install.json"
RELAY = ("import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect('/run/pilot-datacenter-install.sock'); "
         "s.sendall(sys.stdin.buffer.read()); s.shutdown(1); sys.stdout.buffer.write(b''.join(iter(lambda: s.recv(65536), b'')))")


def now():
    return int(time.time() * 1000)


def jws(kind, claims, kid, key):
    """Signed like the Console does. Ubuntu 24.04 has no library for repeatable signatures."""
    text = wire.b64(wire.compact({"alg": "ES256", "kid": kid, "typ": kind})) + "." + wire.b64(wire.compact(claims))
    pair = utils.decode_dss_signature(key.sign(text.encode(), ec.ECDSA(hashes.SHA256())))
    return text + "." + wire.b64(b"".join(part.to_bytes(32, "big") for part in pair))


def say(*text):
    print(datetime.datetime.now().strftime("%H:%M:%S"), *text, flush=True)


def pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def certificate(subject, public_key, issuer, issuer_key, names, authority=False, client=False):
    today = datetime.datetime.now(datetime.timezone.utc)
    builder = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
               .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)])).public_key(public_key)
               .serial_number(x509.random_serial_number()).not_valid_before(today - datetime.timedelta(minutes=4))
               .not_valid_after(today + datetime.timedelta(days=20))
               .add_extension(x509.BasicConstraints(authority, None), critical=True))
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    if client:
        builder = builder.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
    digest = None if isinstance(issuer_key, Ed25519PrivateKey) else hashes.SHA256()
    return builder.sign(issuer_key, digest).public_bytes(serialization.Encoding.PEM).decode()


class Lab:
    """The Console, the CA and the public DNS that one server sees."""

    def __init__(self, options, name, port, validity=None):
        self.options, self.port = options, port
        self.root = Path(options.work) / name
        self.root.mkdir(parents=True)
        self.processes = []
        self.name = f"p-{os.urandom(16).hex()}.run.paperplanes.sh"
        self.tls = port + 1
        self.web_key, self.client_key = ec.generate_private_key(ec.SECP256R1()), Ed25519PrivateKey.generate()
        self.web_ca = certificate("Test web CA", self.web_key.public_key(), "Test web CA", self.web_key, [], authority=True)
        self.client_ca = certificate("Test client CA", self.client_key.public_key(), "Test client CA", self.client_key, [], authority=True)
        for host in ("example.com", CA_NAME):
            key = ec.generate_private_key(ec.SECP256R1())
            (self.root / f"{host}.key").write_bytes(pem(key))
            (self.root / f"{host}.pem").write_text(
                certificate(host, key.public_key(), "Test web CA", self.web_key, [x509.DNSName(host)]))
        self.start_console()
        self.start_ca(validity)

    def spawn(self, name, *args, **extra):
        log = open(self.root / f"{name}.log", "ab")
        process = subprocess.Popen([str(arg) for arg in args], stdout=log, stderr=subprocess.STDOUT, start_new_session=True, **extra)
        self.processes.append(process)
        return process

    def close(self):
        for process in self.processes:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()

    def start_console(self):
        lab = self
        lab.pin = wire.compact(json.loads((FIXTURES / "pin.json").read_text())
                               | {"console_origin": ORIGIN, "rp_id": "example.com", "expires_at_ms": now() + 3_000_000})

        class Console(BaseHTTPRequestHandler):
            def answer(self, status, body):
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                self.answer(200, b"{}")

            do_HEAD = do_GET

            def do_POST(self):
                claim = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if self.path == "/v0/hosted-state/authorize":
                    # The gateway takes a first enrollment only from the approved host key.
                    trust = json.loads(lab.trust)
                    proof = "\n".join(["paperplanes.hosted-state.v1", ACCOUNT, MANAGED, trust["host_id"], "initial", wire.sha(lab.trust)])
                    assert claim["enrollment_sha256"] == wire.sha(lab.trust) and claim["kind"] == "initial", claim
                    signed = claim["signature"] + "=" * (-len(claim["signature"]) % 4)
                    lab.authority.verify(base64.urlsafe_b64decode(signed), proof.encode())
                    self.answer(200, b'{"fence_through":0}')
                    return
                assert self.path == "/api/connect/v1/claim", self.path
                key = x509.load_pem_x509_csr(claim["csr_pem"].encode()).public_key()
                lab.spki = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
                self.answer(201, json.dumps({
                    "schema": "paperplanes.connect-claim-result.v1", "pilot_id": ASSESSOR, "account_id": ACCOUNT,
                    "site": "Test", "mode": "assess", "certificate_pem": lab.identity(key, ASSESSOR),
                    "client_ca_pem": lab.client_ca, "gateway_url": "wss://example.com/gateway",
                    "confirm_phrase": words(lab.spki), "install_pin": lab.pin}).encode())

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", self.port + 2), Console)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self.root / "example.com.pem", self.root / "example.com.key")
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=server.serve_forever, daemon=True).start()

    def identity(self, key, pilot):
        uri = x509.UniformResourceIdentifier(f"spiffe://paperplanes/account/{ACCOUNT}/pilot/{pilot}")
        return certificate(pilot, key, "Test client CA", self.client_key, [uri], client=True)

    def start_ca(self, validity):
        tools, port = Path(self.options.tools), self.port
        self.directory = f"https://{CA_NAME}:{port + 3}/dir"
        settings = {"pebble": {
            "listenAddress": f"127.0.0.1:{port + 3}", "managementListenAddress": f"127.0.0.1:{port + 4}",
            "certificate": str(self.root / f"{CA_NAME}.pem"), "privateKey": str(self.root / f"{CA_NAME}.key"),
            "httpPort": port + 9, "tlsPort": self.tls}}
        if validity:
            settings["pebble"]["profiles"] = {"default": {"description": "short", "validityPeriod": validity}}
        (self.root / "pebble.json").write_text(json.dumps(settings))
        # One resolver answers the CA, which reaches the server through this machine. The other one
        # answers the server with the approved address.
        for name, dns, manage in (("dns-ca", port + 5, port + 6), ("dns-server", port + 7, port + 8)):
            self.spawn(name, tools / "pebble-challtestsrv", "-defaultIPv4", "", "-defaultIPv6", "", "-http01", "", "-https01", "",
                       "-tlsalpn01", "", "-doh", "", "-dnsserver", f"127.0.0.1:{dns}", "-management", f"127.0.0.1:{manage}")
        self.spawn("pebble", tools / "pebble", "-config", self.root / "pebble.json", "-dnsserver", f"127.0.0.1:{port + 5}",
                   env={"PEBBLE_VA_NOSLEEP": "1", "PEBBLE_WFE_NONCEREJECT": "20"})
        for wanted in (port + 3, port + 4, port + 6, port + 8):
            wait(lambda: reachable(wanted), 20, "a test service")
        threading.Thread(target=forward_dns, args=(port + 10, port + 7), daemon=True).start()
        roots = self.fetch(f"https://127.0.0.1:{port + 4}/roots/0")
        self.ca_roots = self.web_ca + roots

    @staticmethod
    def fetch(url, body=None):
        extra = ["-d", json.dumps(body)] if body is not None else []
        return subprocess.run(["curl", "-ksSf", *extra, url], check=True, capture_output=True, text=True).stdout

    def publish(self, *addresses, account=None):
        """What the Console's DNS worker does. The CA is told another way to the same server."""
        policies = [] if account is None else [
            {"tag": "issue", "value": f"letsencrypt.org; accounturi={account}; validationmethods=tls-alpn-01"},
            {"tag": "issuewild", "value": ";"}]
        for manage, found in ((self.port + 6, ["127.0.0.1"] if addresses else []), (self.port + 8, addresses)):
            base = f"http://127.0.0.1:{manage}"
            # Adding keeps the older records, so these go first.
            for kind in ("a", "aaaa", "caa"):
                self.fetch(f"{base}/clear-{kind}", {"host": self.name})
            for kind, family in (("a", 4), ("aaaa", 6)):
                if some := [one for one in found if ipaddress.ip_address(one).version == family]:
                    self.fetch(f"{base}/add-{kind}", {"host": self.name, "addresses": some})
            # Pebble does not know this account as one of letsencrypt.org, so only the server sees these.
            if manage == self.port + 8:
                self.fetch(f"{base}/add-caa", {"host": self.name, "policies": policies})


def forward_dns(listen, managed):
    """The server's resolver. Assigned names come from the test, everything else from the internet."""
    zone = b"".join(bytes([len(part)]) + part for part in (b"run", b"paperplanes", b"sh"))

    def upstream(query):
        return ("127.0.0.1", managed) if zone in query.lower() else ("127.0.0.53", 53)

    def stream(connection):
        with connection:
            size = connection.recv(2, socket.MSG_WAITALL)
            query = connection.recv(int.from_bytes(size, "big"), socket.MSG_WAITALL)
            with socket.create_connection(upstream(query), 5) as other:
                other.sendall(size + query)
                size = other.recv(2, socket.MSG_WAITALL)
                connection.sendall(size + other.recv(int.from_bytes(size, "big"), socket.MSG_WAITALL))

    def streams():
        server = socket.create_server(("127.0.0.1", listen))
        while True:
            threading.Thread(target=stream, args=(server.accept()[0],), daemon=True).start()

    def datagram(query, sender):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
            other.settimeout(5)
            other.sendto(query, upstream(query))
            server.sendto(other.recv(65535), sender)

    threading.Thread(target=streams, daemon=True).start()
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", listen))
    while True:
        threading.Thread(target=datagram, args=server.recvfrom(65535), daemon=True).start()


def words(spki):
    listed = (REPO / "contracts/bip39-english.txt").read_text().split()
    digest = hashlib.sha256(b"paperplanes.connect-confirm.v1\0" + hashlib.sha256(spki).digest()).digest()
    bits = int.from_bytes(digest, "big")
    return " ".join(listed[(bits >> (256 - 11 * (word + 1))) & 2047] for word in range(6))


def reachable(port):
    try:
        socket.create_connection(("127.0.0.1", port), 1).close()
        return True
    except OSError:
        return False


def wait(check, seconds, what):
    deadline = time.time() + seconds
    while True:
        found = check()
        if found:
            return found
        assert time.time() < deadline, f"timed out: {what}"
        time.sleep(0.25)


class Server:
    """The customer's machine."""

    ADDRESS = "9.9.9.9"

    def __init__(self, lab):
        self.lab, self.options, self.root, self.process = lab, lab.options, lab.root, None
        self.ssh_port, Server.last = lab.port, self
        self.key = self.root / "ssh"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.key], check=True)
        self.os_disk, self.data_disk = self.root / "os.qcow2", self.root / "data.raw"
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", Path(self.options.image).resolve(),
                        self.os_disk, "40G"], check=True)
        subprocess.run(["truncate", "-s", "40G", self.data_disk], check=True)
        (self.root / "user-data").write_text("#cloud-config\n" + json.dumps({
            "disable_root": False, "users": ["default", {"name": "root", "ssh_authorized_keys": [self.key.with_suffix(".pub").read_text()]}],
            "write_files": [
                {"path": "/etc/hosts", "append": True, "content": f"\n10.0.2.100 example.com\n10.0.2.2 {CA_NAME}\n"},
                {"path": "/etc/systemd/resolved.conf.d/test.conf",
                 "content": f"[Resolve]\nDNS=10.0.2.2:{lab.port + 10}\nDomains=~.\nCache=no\n"}],
            "bootcmd": [["cloud-init-per", "once", "manage-hosts", "true"]], "manage_etc_hosts": False,
            "runcmd": [["systemctl", "restart", "systemd-resolved"]]}))
        (self.root / "meta-data").write_text("instance-id: test\nlocal-hostname: customer-server\n")
        subprocess.run(["cloud-localds", self.root / "seed.img", self.root / "user-data", self.root / "meta-data"], check=True)

    def start(self, data=True):
        lab = self.lab
        console = f"guestfwd=tcp:10.0.2.100:443-cmd:nc -N 127.0.0.1 {lab.port + 2}"
        disk = ["-drive", f"file={self.data_disk},if=none,id=data,format=raw,discard=unmap,cache=unsafe",
                "-device", "nvme,serial=customer-data,drive=data"] if data else []
        self.process = lab.spawn(
            "vm", "qemu-system-x86_64", "-machine", "q35,accel=kvm", "-cpu", "host", "-smp", "4", "-m", "8192", "-nographic",
            # Killing QEMU keeps every write that the server's kernel sent, so skipping the flushes
            # of the test machine's own disk changes nothing here and saves minutes.
            "-drive", f"file={self.os_disk},if=virtio,format=qcow2,cache=unsafe", "-drive", f"file={self.root / 'seed.img'},if=virtio,format=raw",
            *disk, "-device", "virtio-net-pci,netdev=net", "-device", "virtio-rng-pci",
            "-netdev", f"user,id=net,hostfwd=tcp:127.0.0.1:{self.ssh_port}-:22,hostfwd=tcp:127.0.0.1:{lab.tls}-:443,{console}")
        wait(lambda: self.run("true", check=False, limit=10).returncode == 0, 180, "the server to start")

    def cut_power(self):
        os.killpg(self.process.pid, signal.SIGKILL)
        self.process.wait()

    def ssh(self, *extra):
        return ["ssh", "-i", str(self.key), "-p", str(self.ssh_port), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=5", "-o", "ServerAliveInterval=5", "-o", "ControlMaster=no", *extra, "root@127.0.0.1"]

    def run(self, command, check=True, limit=120, data=None, tty=False):
        try:
            done = subprocess.run([*self.ssh(*(["-tt"] if tty else [])), command], input=data, capture_output=True, timeout=limit, check=False)
        except subprocess.TimeoutExpired:
            if check:
                raise
            return subprocess.CompletedProcess(command, 255, b"", b"timed out")
        if check and done.returncode:
            raise AssertionError(f"{command[:300]}\n{done.stdout.decode()[-3000:]}\n{done.stderr.decode()[-3000:]}")
        return done

    def out(self, command, **extra):
        return self.run(command, **extra).stdout.decode().strip()

    def copy(self, source, target, mode="0644"):
        with open(source, "rb") as data:
            subprocess.run([*self.ssh(), f"install -D -m {mode} /dev/stdin {target}"], stdin=data, check=True, timeout=300)

    def journal(self):
        # A server that is busy with its disk can be slow to answer. One without power never does.
        for _ in range(6):
            done = self.run(f"cat {JOURNAL}", check=False, limit=15)
            if done.returncode != 255 or self.process.poll() is not None:
                break
        return json.loads(done.stdout) if done.returncode == 0 and done.stdout else None

    def ask(self, request):
        reply = json.loads(self.run(f'python3 -c "{RELAY}"', data=json.dumps(request).encode(), limit=120).stdout)["result"]
        return reply

    def ok(self, request):
        reply = self.ask(request)
        assert "Ok" in reply, (reply, self.log())
        return reply["Ok"]

    def log(self, lines=40):
        return self.out(f"journalctl -u pilot-datacenter-install -o cat --no-pager | grep -v pam_unix | tail -n {lines}", check=False)


class Install:
    """The owner and the Console, for one install."""

    def __init__(self, server, internet=True):
        self.server, self.lab, self.internet = server, server.lab, internet
        self.operation = str(uuid.uuid4())
        self.seen, self.resumed = [], 0

    def v2(self, verb, request_id=None, **fields):
        return {"verb": "v2", "request_id": request_id or str(uuid.uuid4()),
                "params": {"verb": verb, "operation_id": self.operation, **fields}}

    def catalog(self):
        options, runtime, release = self.lab.options, Path(self.lab.options.runtime), Path(self.lab.options.release)
        archive = self.lab.root / "paperplanes-datacenter-source.tar.gz"
        subprocess.run(["tar", "--create", "--gzip", "--exclude=.git", "--exclude=target", "--file", archive, "--directory", runtime, "."], check=True)
        agent = json.loads((runtime / "profiles/agent.json").read_text())
        on = wire.compact([agent | {"egress": {"mode": "internet", "allowlist": []}}])
        off = wire.compact([agent | {"egress": {"mode": "deny_by_default", "allowlist": []}}])
        digest = lambda path: wire.sha(Path(path).read_bytes())
        body = wire.compact({
            "pilot": {"tag": "v0.1.0-alpha.14", "archive_sha256": digest(options.pilot)},
            "runtime": {"tag": options.tag, "installer_sha256": digest(runtime / "install/install.sh"),
                        "checksums_sha256": digest(release / "SHA256SUMS"), "source_archive_sha256": digest(archive)},
            "profiles_sha256": wire.sha(on), "profiles_off_sha256": wire.sha(off),
            "profiles_bytes": wire.b64(on), "profiles_off_bytes": wire.b64(off), "runtime_reserve_bytes": "1073741824",
            "guard_sha256": digest(runtime / "install/datacenter-guard.sh"),
            "proxy_sha256": digest(runtime / "install/datacenter-hosted.sh"),
            "managed_address": {"caddy": {"version": "2.11.9", "archive_sha256": digest(Path(options.tools) / "caddy.tar.gz")},
                                "ca_directory": self.lab.directory, "ca_root_pem": self.lab.ca_roots}})
        self.catalog_sha = wire.sha(body)
        path = self.lab.root / "catalog.json"
        path.write_text(body)
        self.server.copy(path, f"/etc/paperplanes/datacenter-install-catalogs/{self.catalog_sha}.json")
        return archive

    def connect(self):
        """The one command a customer runs, answered at the terminal."""
        server = self.server
        archive = self.catalog()
        server.copy(self.lab.options.pilot, "/root/pilot", "0755")
        server.run("cat >/root/console-ca.pem", data=self.lab.web_ca.encode())
        code = wire.b64(os.urandom(24))
        done = server.run(f"/root/pilot connect --console {ORIGIN} --console-ca /root/console-ca.pem --code {code} --allow-install "
                          f"--install-pin-sha256 {wire.sha(self.lab.pin)}", data=b"y\ny\n", tty=True, check=False, limit=120)
        (self.lab.root / "connect.log").write_bytes(done.stdout)
        assert b"Installation requires your passkey approval" in done.stdout, done.stdout.decode()[-3000:]
        # The digest decides, not the source. Real downloads are only skipped for what is not released yet.
        artifacts = f"{STATE}/artifacts"
        server.run(f"install -d -m 0700 {artifacts}")
        server.copy(archive, f"{artifacts}/{archive.name}")
        for line in (Path(self.lab.options.release) / "SHA256SUMS").read_text().splitlines():
            name = line.split("  ")[1]
            if not name.startswith("paperplanes-host-upgrade-"):
                server.copy(Path(self.lab.options.release) / name, f"{artifacts}/{name}")
        server.copy(Path(self.lab.options.release) / "SHA256SUMS", f"{artifacts}/SHA256SUMS")

    def prepare(self):
        request = self.v2("prepare", catalog_sha256=self.catalog_sha, data_mode="managed_public",
                          hostname=self.lab.name, addresses=[Server.ADDRESS])
        for _ in range(3):
            answer = self.server.ask(request)
            if "Ok" in answer:
                break
            say("not prepared:", answer, self.server.log(4))
            time.sleep(62)
        assert "Ok" in answer, (answer, self.server.log())
        self.prepared = answer["Ok"]
        self.prep_raw = wire.unb64(self.prepared["prep_bytes"])
        self.prep = json.loads(self.prep_raw)

    def prove(self, phase):
        """Ask for a signed proof and look at the address from outside, as the Console does."""
        request_id = str(uuid.uuid4())
        proof = self.server.ok(self.v2("endpoint-proof", request_id, revision=1, nonce=os.urandom(32).hex(), expires_at_ms=now() + 30_000))
        body = json.loads(proof["body"])
        assert body["phase"] == phase and proof["request_id"] == request_id, body
        chain = self.outside()
        assert body["served_spki_sha256"] == chain, (body, chain)
        return proof, body

    def outside(self, trusted=False):
        context = ssl.create_default_context(cadata=self.lab.ca_roots if trusted else None)
        if not trusted:
            context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        with socket.create_connection(("127.0.0.1", self.lab.tls), 10) as stream, context.wrap_socket(stream, server_hostname=self.lab.name) as tls:
            leaf = x509.load_der_x509_certificate(tls.getpeercert(True))
        self.leaf = leaf
        return wire.sha(leaf.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))

    def web(self, path, *extra):
        roots = self.lab.root / "roots.pem"
        roots.write_text(self.lab.ca_roots)
        done = subprocess.run(["curl", "-sS", "--max-time", "15", "--cacert", roots, "--connect-to", f"{self.lab.name}:443:127.0.0.1:{self.lab.tls}",
                               "-w", "\n%{http_code}", *extra, f"https://{self.lab.name}{path}"], capture_output=True, text=True, check=False)
        body, _, status = done.stdout.rpartition("\n")
        return int(status or 0), body

    def apply(self):
        prep, disk = self.prep, self.prep["disks"][0]
        proof, _ = self.prove("prepared")
        csr = x509.load_pem_x509_csr(self.prepared["csr_pem"].encode())
        trust = json.loads((FIXTURES / "hosted-trust.json").read_text()) | {
            "data_origin": f"https://{self.lab.name}", "max_sandboxes": disk["max_sandboxes"]}
        trust = wire.compact(trust)
        issued = now()
        template = json.loads(json.loads((FIXTURES / "apply.json").read_text())["manifest"])
        copied = ["account_id", "assessment_id", "assessment_spki_sha256", "report_id", "report_sha256", "catalog_sha256", "pilot", "runtime",
                  "packages", "profiles_off_sha256", "runtime_reserve_bytes", "csr_spki_sha256", "authority_pubkey", "guard_sha256",
                  "proxy_sha256", "route_scope_sha256", "caddy", "operation_id"]
        plan = template | {name: prep[name] for name in copied} | {
            "words_sha256": wire.sha(b"paperplanes.datacenter-install-words.v1\0" + words(self.lab.spki).encode()),
            "prep_sha256": wire.sha(self.prep_raw), "install_pin_sha256": wire.sha(self.lab.pin), "issued_at_ms": issued,
            "accept_by_ms": issued + 230_000, "profiles_sha256": prep["profiles_sha256" if self.internet else "profiles_off_sha256"],
            "internet_enabled": self.internet, "max_sandboxes": disk["max_sandboxes"],
            "selected_disk_capacity_bytes": disk["usable_capacity_bytes"], "hosted_trust_sha256": wire.sha(trust),
            "gateway_url": "wss://example.com/gateway", "client_ca_sha256": wire.sha(self.lab.client_ca),
            "disk": {**{name: disk[name] for name in ("id", "model", "size_bytes", "identity_sha256", "sample_sha256")},
                     "known_disposable": True, "residue_confirmed": disk["residue"] == "unsigned", "filesystem_uuid": str(uuid.uuid4())},
            "data": {"mode": "managed_public", "hostname": self.lab.name, "addresses": [Server.ADDRESS], "acme": "tls_alpn_01",
                     "ca_directory": prep["ca_directory"], "acme_account_spki_sha256": prep["acme_account_spki_sha256"],
                     "reachability_sha256": wire.sha(proof["body"])}}
        self.plan, self.trust, self.data, self.endpoint = plan, trust, plan["data"], None
        self.lab.trust, self.lab.authority = trust, Ed25519PublicKey.from_public_bytes(bytes.fromhex(prep["authority_pubkey"]))
        manifest = wire.compact(plan)
        self.plan_sha = wire.sha(manifest)
        self.endpoint = (1, self.plan_sha)
        self.apply_request = self.v2("apply", manifest=manifest, assertion=self.assertion(manifest), enrollment={
            "certificate_pem": self.lab.identity(csr.public_key(), MANAGED), "client_ca_pem": self.lab.client_ca,
            "hosted_trust_bytes": wire.b64(trust)})
        return self.server.ok(self.apply_request)

    def assertion(self, manifest):
        return wire.assertion(manifest, json.loads(self.lab.pin)["credential_id"], "example.com", ORIGIN)

    def status(self):
        return self.server.ok(self.v2("status"))

    def seen_in_dns(self, account):
        """The Console's DNS worker saw the records on every name server."""
        seconds = int(time.time())
        claims = {"account_id": ACCOUNT, "host_id": HOST, "managed_pilot_id": MANAGED, "operation_id": self.operation, "endpoint_revision": 1,
                  "endpoint_sha256": self.plan_sha, "hostname": self.lab.name, "addresses": [Server.ADDRESS],
                  "acme_account_url": account, "iat": seconds, "exp": seconds + 30}
        self.server.ok(self.v2("endpoint-published",
                               authorization=jws("pp-datacenter-dns+jwt", claims, "fixture-endpoint-verifier", wire.CHECKER)))

    def confirm(self):
        proof, body = self.prove("issued")
        self.outside(trusted=True)
        self.https_proof = wire.sha(proof["body"])
        seconds = int(time.time())
        claims = {"account_id": ACCOUNT, "host_id": HOST, "managed_pilot_id": MANAGED, "operation_id": self.operation, "endpoint_revision": 1,
                  "endpoint_sha256": self.plan_sha, "https_proof_sha256": self.https_proof, "proof_request_id": proof["request_id"],
                  "iat": seconds, "exp": seconds + 30}
        answer = self.server.ok(self.v2("endpoint-confirm",
                                        authorization=jws("pp-datacenter-endpoint+jwt", claims, "fixture-endpoint-verifier", wire.CHECKER)))
        assert answer["https_proof_sha256"] == self.https_proof, answer

    def follow(self, on_step=None, limit=1500):
        """Be the Console until the install is done. `on_step` may cut the power at a new step."""
        deadline, last, published = time.time() + limit, None, False
        while time.time() < deadline:
            saved = self.server.journal()
            if saved is None:
                time.sleep(0.5)
                continue
            at = (saved["phase"], saved["step"], saved["error_code"])
            if at != last:
                say(self.lab.root.name, *at)
                self.seen.append(at)
                last = at
                if on_step and on_step(saved):
                    last = None
                    continue
            if at[1:] == ("run_canary", "canary_failed") and self.resumed < 5:
                # A first boot can be too slow on a busy test machine. The owner can try again.
                self.resumed += 1
                say("the first sandbox was not ready in time, resumed:", self.resumed, self.server.ok(self.v2("resume", plan_sha256=self.plan_sha))["phase"])
                continue
            if saved["phase"] in ("retryable", "operator_recovery", "stopped"):
                return saved
            if saved["phase"] in ("local_complete", "ready"):
                return saved
            account = (saved["managed"] or {}).get("account_url")
            if account and not published:
                self.prove("accepted")
                self.lab.publish(Server.ADDRESS, account=account)
                self.seen_in_dns(account)
                published = True
            if saved["step"] == "checking_https" and saved["managed"]["certificate"] and not saved["managed"]["proofs"]["confirmed"] and not saved["error_code"]:
                assert not saved["format_handoff_recorded"], saved
                self.confirm()
            time.sleep(0.4)
        raise AssertionError(f"not finished: {last} {self.server.log()}")

    def activate(self):
        """The worker's half of an activation, asked directly on its socket."""
        saved = self.server.journal()
        completion, epoch = saved["completion"], 7
        nonce, request_id, seconds = wire.b64(os.urandom(32)), str(uuid.uuid4()), int(time.time())
        same = {"account_id": ACCOUNT, "host_id": HOST, "managed_pilot_id": MANAGED, "operation_id": self.operation, "plan_sha256": self.plan_sha,
                "session_epoch": epoch, "session_nonce": nonce, "endpoint_revision": self.endpoint[0], "endpoint_sha256": self.endpoint[1],
                "https_proof_sha256": self.https_proof}
        evidence = {"schema": "paperplanes.datacenter-activation.v2", **same, "nonce": os.urandom(32).hex(), "expires_at_ms": now() + 29_000,
                    "completion_bytes": wire.b64(completion)}
        self.server.ok({"verb": "managed", "action": "prove", "request_id": request_id, "body": wire.compact(evidence)})
        claims = {**same, "proof_request_id": request_id, "completion_sha256": wire.sha(completion), "iat": seconds, "exp": seconds + 30}
        answer = self.server.ok({"verb": "managed", "action": "activate", "session_epoch": epoch, "session_nonce": nonce,
                                 "signed_set": json.loads(self.trust)["initial_signer_set"],
                                 "authorization": jws("pp-datacenter-activate+jwt", claims, "fixture-signer", wire.SIGNER)})
        assert answer["phase"] == "ready", answer

    def remove(self):
        issued, saved = now(), self.server.journal()
        manifest = wire.compact({
            "schema": "datacenter-remove.v2", "operation_id": self.operation, "account_id": ACCOUNT, "assessment_id": ASSESSOR, "host_id": HOST,
            "managed_pilot_id": MANAGED, "plan_sha256": self.plan_sha, "install_pin_sha256": wire.sha(self.lab.pin),
            "footprint_sha256": saved["footprint_sha256"], "storage": "keep_xfs", "filesystem_uuid": self.plan["disk"]["filesystem_uuid"],
            "issued_at_ms": issued, "accept_by_ms": issued + 230_000, "endpoint_revision": self.endpoint[0], "endpoint_sha256": self.endpoint[1],
            "hostname": self.lab.name})
        return self.server.ok(self.v2("remove", manifest=manifest, assertion=self.assertion(manifest)))

    def runtime(self, method, path, body=None, headers=""):
        """The runtime's own local API, with the token that never leaves the server."""
        extra = f"-H 'Content-Type: application/json' -d '{json.dumps(body)}'" if body is not None else ""
        text = self.server.out(f"curl -sS --max-time 100 -X {method} -H \"Authorization: Bearer $(cat {STATE}/runtime-admin)\" {headers} {extra} "
                               f"http://127.0.0.1:8080{path}")
        return json.loads(text) if text else None


FILES = ("find /etc /usr/local /var/lib/paperplanes* /var/lib/private/paperplanes* /opt /srv -xdev -printf '%p %y %m %u %g %l\\n' 2>/dev/null | "
         "grep -vE '^/etc/(apt|ssl|ld.so.cache|resolv.conf|alternatives|systemd/system/[^ ]*wants[^ ]* d|mtab|.pwd.lock|(passwd|group|shadow|gshadow|subuid|subgid)-? )' | sort")


def installed(lab, on_step=None, **extra):
    server = Server(lab)
    server.start()
    server.run("cloud-init status --wait >/dev/null; systemctl is-system-running --wait || :", check=False, limit=180)
    synced = lambda: server.out("timedatectl show --property=NTPSynchronized --value") == "yes"
    wait(synced, 90, "the clock of the server")
    install = Install(server, **extra)
    server.before = server.out(FILES)
    install.connect()
    server.connected = server.out(FILES)
    install.prepare()
    install.apply()
    saved = install.follow(on_step)
    assert saved["phase"] == "local_complete", (saved["phase"], saved["step"], saved["error_code"], server.log())
    return install


def check_running(install):
    """What has to be true on every boot of a finished server."""
    server = install.server
    assert install.web("/data/v1/sandboxes")[0] in (401, 404, 405), install.web("/data/v1/sandboxes")
    assert install.web("/healthz")[0] == 404
    ports = server.out("ss -Hltn | awk '{print $4}' | grep -vE '^(127\\.|\\[::1\\])' | grep -oE '[0-9]+$' | sort -un").split()
    assert set(ports) == {"22", "443"}, ports
    units = "paperplanes-node paperplanes-server paperplanes-datacenter-proxy paperplanes-datacenter-guard pilot"
    states = server.out(f"systemctl is-active {units}", check=False).split()
    assert states == ["active"] * 5, states


def case_install(lab):
    """The whole install, a sandbox, a reboot and the removal."""
    install = installed(lab)
    server = install.server
    saved = server.journal()
    assert saved["internet_profile"] is True, (saved["internet_off_reason"], server.log())
    probe = f"/.well-known/paperplanes-install/{install.prep['probe_token']}"
    assert install.web(probe)[0] == 200
    install.activate()
    wait(lambda: server.journal()["cutover_done"], 60, "the cutover")
    assert install.web(probe)[0] == 404
    check_running(install)
    say("activated, the probe is gone")

    # A running sandbox does not notice that the proxy reloads or starts again.
    sandbox, boot = sandbox_of(install)
    first = boot()
    server.run("systemctl reload paperplanes-datacenter-proxy && systemctl restart paperplanes-datacenter-proxy")
    assert boot() == first and first["exit_code"] == 0, first
    wait(lambda: install.web("/healthz")[0] == 404, 30, "the proxy")
    refused = install.remove()
    say("removal with a running sandbox:", refused["phase"], refused.get("error_code"))
    wait(lambda: server.journal()["error_code"] == "workloads_active", 60, "the refusal")
    assert boot() == first
    install.runtime("DELETE", f"/v0/sandboxes/{sandbox}")
    wait(lambda: server.journal()["phase"] == "removed", 180, "the removal")
    check_removed(install)


def served(install, keep=False):
    """The certificate a new visitor gets now, checked against the CA."""
    context = ssl.create_default_context(cadata=install.lab.ca_roots)
    line = http.client.HTTPSConnection(install.lab.name, install.lab.tls, context=context, timeout=20)
    line._create_connection = lambda _, *rest, **more: socket.create_connection(("127.0.0.1", install.lab.tls), 20)
    line.connect()
    serial = line.sock.getpeercert()["serialNumber"]
    if keep:
        return serial, line
    line.close()
    return serial


def sandbox_of(install):
    created = install.runtime("POST", "/v0/sandboxes", {"profile_id": "agent"}, f"-H 'Idempotency-Key: {uuid.uuid4()}'")
    sandbox = created.get("id") or created["sandbox_id"]
    boot = lambda: install.runtime("POST", f"/v0/sandboxes/{sandbox}/exec", {"argv": ["cat", "/proc/sys/kernel/random/boot_id"]})
    return sandbox, boot


PROCESSES = "systemctl show -p MainPID --value paperplanes-node paperplanes-server paperplanes-datacenter-proxy pilot | xargs"


def case_renew(lab):
    """The proxy replaces a certificate by itself. The proxy looks every ten minutes, so this is slow."""
    install = installed(lab)
    install.activate()
    wait(lambda: install.server.journal()["cutover_done"], 60, "the cutover")
    sandbox, boot = sandbox_of(install)
    first, processes = boot(), install.server.out(PROCESSES)
    assert first["exit_code"] == 0, first
    before, line = served(install, keep=True)
    until = install.server.journal()["managed"]["certificate"]["not_after_ms"]
    say("certificate", before, "ends in", (until - now()) // 1000, "s")

    def renewed():
        # The same connection the whole time.
        line.request("GET", "/healthz")
        reply = line.getresponse()
        reply.read()
        assert reply.status == 404, reply.status
        time.sleep(4)
        return served(install) != before

    wait(renewed, (until - now()) // 1000, "the renewal")
    say("renewed with", (until - now()) // 1000, "s left")
    assert line.sock.getpeercert()["serialNumber"] == before, "the open connection was replaced"
    assert boot() == first
    assert install.server.out(PROCESSES) == processes
    wait(lambda: install.server.journal()["managed"]["certificate"]["not_after_ms"] > until, 400, "the new end date in the journal")
    found = install.server.journal()["managed"]["certificate"]
    assert found["trusted"], found
    check_running(install)
    install.runtime("DELETE", f"/v0/sandboxes/{sandbox}")


def case_expire(lab):
    """The CA cannot reach the server for so long that the certificate runs out. Then it can again."""
    install = installed(lab)
    install.activate()
    server = install.server
    wait(lambda: server.journal()["cutover_done"], 60, "the cutover")
    sandbox, boot = sandbox_of(install)
    first, processes = boot(), server.out(PROCESSES)
    until = server.journal()["managed"]["certificate"]["not_after_ms"]
    lab.publish()
    say("the name is out of DNS, the certificate ends in", (until - now()) // 1000, "s")
    wait(lambda: now() > until + 5000, 3000, "the end of the certificate")
    try:
        served(install)
        raise AssertionError("a visitor still trusts it")
    except ssl.SSLCertVerificationError as error:
        say("a visitor sees:", error.verify_message)
    wait(lambda: not server.journal()["managed"]["certificate"]["trusted"], 400, "the report")
    status = install.status()
    say("reported:", status["certificate"], status.get("admission"))
    assert status["certificate"]["renewal_error"], status
    assert boot() == first and server.out(PROCESSES) == processes
    lab.publish(Server.ADDRESS, account=server.journal()["managed"]["account_url"])

    def back():
        try:
            return served(install)
        except ssl.SSLError:
            time.sleep(3)
            return None

    wait(back, 1500, "a new certificate")
    say("a new certificate came by itself")
    assert boot() == first and server.out(PROCESSES) == processes
    wait(lambda: server.journal()["managed"]["certificate"]["trusted"], 400, "the good report")
    install.runtime("DELETE", f"/v0/sandboxes/{sandbox}")


class Change:
    """The owner and the Console, for one change of the addresses. The hosted Pilot sends all of it."""

    def __init__(self, install, *addresses):
        self.install, self.server, self.addresses = install, install.server, list(addresses)
        self.operation, self.nonce = str(uuid.uuid4()), wire.b64(os.urandom(32))
        self.status_now = install.status()
        self.base = {"base_revision": self.status_now["endpoint_revision"], "base_sha256": self.status_now["endpoint_sha256"]}
        self.data = install.data

    def ask(self, kind, request_id=None, **params):
        return self.server.ask({"verb": "managed", "action": "address", "kind": kind, "request_id": request_id or str(uuid.uuid4()),
                                "session_nonce": self.nonce, "params": params})

    def ok(self, kind, *args, **params):
        reply = self.ask(kind, *args, **params)
        assert "Ok" in reply, (kind, reply, self.server.log())
        return reply["Ok"]

    def prepare(self):
        asked = {"operation_id": self.operation, **self.base, "data_mode": "managed_public", "hostname": self.install.lab.name,
                 "addresses": self.addresses}
        self.prep = base64.urlsafe_b64decode(self.ok("prepare", **asked)["prep_bytes"] + "==").decode()
        assert base64.urlsafe_b64decode(self.ok("prepare", **asked)["prep_bytes"] + "==").decode() == self.prep
        assert json.loads(self.prep)["revision"] == self.base["base_revision"] + 1
        return self

    def prove(self, phase, operation=None, revision=None):
        request_id = str(uuid.uuid4())
        proof = self.ok("proof", request_id, verb="endpoint-proof", operation_id=operation or self.operation,
                        revision=revision or self.base["base_revision"] + 1, nonce=os.urandom(32).hex(), expires_at_ms=now() + 30_000)
        body = json.loads(proof["body"])
        assert body["phase"] == phase and body["session_nonce"] == self.nonce and body["pilot_id"] == MANAGED, body
        assert body["served_spki_sha256"] == self.install.outside(trusted=True), body
        return proof, body

    def apply(self, late=0):
        install, issued, plan = self.install, now() - late, self.install.plan
        proof, _ = self.prove("prepared")
        self.next = {**self.data, "addresses": self.addresses, "reachability_sha256": wire.sha(proof["body"])}
        self.manifest = wire.compact({
            "schema": "paperplanes.datacenter-endpoint-change.v1", "operation_id": self.operation, "install_operation_id": install.operation,
            "account_id": ACCOUNT, "host_id": HOST, "managed_pilot_id": MANAGED, **self.base, "revision": self.base["base_revision"] + 1,
            "purpose": "address_change", "install_plan_sha256": install.plan_sha, "install_pin_sha256": wire.sha(install.lab.pin),
            "prep_sha256": wire.sha(self.prep), "previous": self.data, "next": self.next,
            "previous_hosted_trust_sha256": plan["hosted_trust_sha256"], "hosted_trust_sha256": plan["hosted_trust_sha256"],
            "endpoint_verifier": plan["endpoint_verifier"], "issued_at_ms": issued, "accept_by_ms": issued + 230_000})
        self.sha = wire.sha(self.manifest)
        return self.send()

    def send(self):
        return self.ok("apply", operation_id=self.operation, manifest=self.manifest, assertion=self.install.assertion(self.manifest),
                       hosted_trust_bytes=None)

    def status(self):
        return self.ok("status", operation_id=self.operation)

    def confirm(self):
        proof, _ = self.prove("issued")
        seconds = int(time.time())
        claims = {"account_id": ACCOUNT, "host_id": HOST, "managed_pilot_id": MANAGED, "operation_id": self.operation,
                  "endpoint_revision": self.base["base_revision"] + 1, "endpoint_sha256": self.sha, "https_proof_sha256": wire.sha(proof["body"]),
                  "proof_request_id": proof["request_id"], "iat": seconds, "exp": seconds + 30}
        send = lambda key, kid: self.ask("confirm", verb="endpoint-confirm", operation_id=self.operation,
                                         authorization=jws("pp-datacenter-endpoint+jwt", claims, kid, key))
        assert send(wire.SIGNER, "fixture-signer") == {"Err": "approval_invalid"}
        answer = send(wire.CHECKER, "fixture-endpoint-verifier")["Ok"]
        # A lost answer is asked for again.
        assert send(wire.CHECKER, "fixture-endpoint-verifier")["Ok"]["endpoint_sha256"] == self.sha
        assert (answer["endpoint_revision"], answer["endpoint_sha256"]) == (self.base["base_revision"] + 1, self.sha), answer
        self.install.data, self.install.endpoint = self.next, (answer["endpoint_revision"], self.sha)
        self.install.https_proof = claims["https_proof_sha256"]
        return answer


def case_address(lab):
    """The server gets another address while a sandbox runs, with the power failing in between."""
    install = installed(lab)
    server = install.server
    install.activate()
    wait(lambda: server.journal()["cutover_done"], 60, "the cutover")
    account = server.journal()["managed"]["account_url"]
    sandbox, boot = sandbox_of(install)
    first, processes, serial = boot(), server.out(PROCESSES), served(install)

    # One that was prepared and forgotten gives way. One for another base is refused.
    Change(install, "149.112.112.113").prepare()
    change = Change(install, "149.112.112.112").prepare()
    stale = Change(install, "149.112.112.112")
    stale.base = {**stale.base, "base_sha256": "0" * 64}
    assert stale.ask("prepare", operation_id=stale.operation, **stale.base, data_mode="managed_public", hostname=lab.name,
                     addresses=["9.9.9.10"]) == {"Err": "runtime_conflict"}
    change.prove("active", operation=install.operation, revision=1)
    assert change.apply()["phase"] == "accepted"
    assert change.send()["phase"] in ("accepted", "applying")
    assert Change(install, "9.9.9.10").ask("prepare", operation_id=str(uuid.uuid4()), **change.base, data_mode="managed_public",
                                           hostname=lab.name, addresses=["9.9.9.10"]) == {"Err": "busy"}
    # The old records are still there.
    wait(lambda: change.status().get("error_code") == "dns_conflict", 60, "the DNS report")
    assert "retry_at_ms" in change.status()
    change.prove("accepted")
    assert install.status()["endpoint_revision"] == 1
    assert boot() == first and server.out(PROCESSES) == processes
    say("the change waits for DNS:", change.status())

    server.cut_power()
    server.start()
    wait(lambda: install.web("/healthz")[0] == 404, 90, "the proxy after a power cut")
    lab.publish("149.112.112.112", account=account)
    ready = lambda: change.status()["phase"] == "applying" and "error_code" not in change.status()
    wait(ready, 120, "the new records")
    change.confirm()
    server.cut_power()
    server.start()
    wait(lambda: install.web("/healthz")[0] == 404, 90, "the proxy after a power cut")
    assert change.status()["phase"] == "active", change.status()
    assert install.status()["endpoint_revision"] == 2
    assert served(install) == serial, "the certificate was ordered again"
    change.prove("active")
    say("the new address is in use, with the same certificate")

    # The next session has to name the new revision.
    wait(lambda: "active" == server.out("systemctl is-active paperplanes-server", check=False), 90, "the runtime")
    wait(lambda: server.journal()["error_code"] is None, 90, "a healthy report")
    install.activate()
    check_running(install)

    # A second family opens the port for it, and an old approval cannot come back.
    both = Change(install, "149.112.112.112", "2620:fe::fe").prepare()
    listens = lambda: server.out("ss -Hltn 'sport = :443' | awk '{print $4}'").split()
    assert listens() == ["*:443"], listens()
    wrong = Change(install, "149.112.112.112")
    assert wrong.ask("apply", operation_id=change.operation, manifest=change.manifest, assertion=install.assertion(change.manifest),
                     hosted_trust_bytes=None) == {"Err": "not_found"}
    # Setting the saved time back is a stand-in for waiting an hour.
    server.run("systemctl stop pilot-datacenter-install.socket pilot-datacenter-install.service")
    server.run(f"python3 - <<'PY'\nimport json\np='{JOURNAL}'\ns=json.load(open(p)); s['managed']['change']['since_ms'] -= 3700000\n"
               f"json.dump(s, open(p, 'w'))\nPY\nsystemctl start pilot-datacenter-install.socket pilot-datacenter-install.service")
    wait(lambda: both.status()["phase"] == "cancelled", 60, "the forgotten change")
    wait(lambda: listens() == ["0.0.0.0:443"], 60, "the port to close for IPv6")
    say("a forgotten change is cancelled")

    # An approved one that never works goes back.
    lost = Change(install, "149.112.112.114").prepare()
    lost.apply()
    wait(lambda: lost.status().get("error_code") == "dns_conflict", 60, "the DNS report")
    server.run("systemctl stop pilot-datacenter-install.socket pilot-datacenter-install.service")
    server.run(f"python3 - <<'PY'\nimport json\np='{JOURNAL}'\ns=json.load(open(p)); s['managed']['change']['since_ms'] -= 3700000\n"
               f"json.dump(s, open(p, 'w'))\nPY\nsystemctl start pilot-datacenter-install.socket pilot-datacenter-install.service")
    wait(lambda: lost.status()["phase"] == "restored", 90, "the old address")
    assert install.status()["endpoint_revision"] == 2 and served(install) == serial
    say("a change that never worked is undone")

    for old in install.runtime("GET", "/v0/sandboxes")["items"]:
        install.runtime("DELETE", f"/v0/sandboxes/{old['id']}")
    install.remove()
    wait(lambda: server.journal()["phase"] == "removed", 180, "the removal")
    check_removed(install)


def check_removed(install):
    server = install.server
    saved = server.journal()
    assert saved["kept"] == [], saved["kept"]
    assert install.web("/")[0] == 0
    left = set(server.out(FILES).splitlines()) - set(server.connected.splitlines())
    # The hosted Pilot goes after its receipt, so its own files may still be here.
    left = {line for line in left if not any(name in line for name in ("/etc/pilot", "pilot.service", "/usr/local/bin/pilot"))}
    say("left after the removal:", sorted(left)[:20])
    assert not left, sorted(left)
    assert server.out(f"blkid -s UUID -o value /dev/nvme0n1") == install.plan["disk"]["filesystem_uuid"]
    say("removed")


def case_power(lab):
    """The power fails once in every step, right after the step was saved."""
    cut = set()
    box = []

    def on_step(saved):
        step = saved["step"]
        if step in cut or saved["phase"] in ("retryable", "operator_recovery"):
            return False
        cut.add(step)
        server = box[0]
        time.sleep(1.5)
        server.cut_power()
        say("power cut in", step)
        server.start()
        return True

    original = Server.start

    def remember(self, *args, **extra):
        box[:] = [self]
        original(self, *args, **extra)

    Server.start = remember
    install = installed(lab, on_step)
    say("survived", len(cut), "power cuts:", *sorted(cut))
    check_running(install)
    install.activate()
    wait(lambda: install.server.journal()["cutover_done"], 60, "the cutover")
    install.server.cut_power()
    install.server.start()
    wait(lambda: install.web("/healthz")[0] == 404, 60, "the proxy after a power cut")
    wait(lambda: "active" == install.server.out("systemctl is-active paperplanes-server", check=False), 90, "the runtime")
    check_running(install)
    install.remove()
    cut_removal = set()

    def removed():
        saved = install.server.journal()
        if saved and saved["phase"] == "removing" and saved["step"] not in cut_removal:
            cut_removal.add(saved["step"])
            install.server.cut_power()
            say("power cut in", saved["step"])
            install.server.start()
        return saved and saved["phase"] == "removed"

    wait(removed, 600, "the removal")
    check_removed(install)


def main():
    parser = argparse.ArgumentParser()
    for name in ("image", "pilot", "runtime", "release", "tools", "work"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--tag", default="v0.1.0-alpha.27")
    parser.add_argument("--port", type=int, default=26100)
    parser.add_argument("--keep", type=int, default=0, help="seconds to leave a failed server on")
    parser.add_argument("case")
    options = parser.parse_args()
    # Seconds. The proxy renews with a third left, and looks every ten minutes.
    lab = Lab(options, options.case, options.port, validity={"renew": 2400, "expire": 900}.get(options.case))
    try:
        globals()[f"case_{options.case}"](lab)
        say("PASS", options.case)
    except BaseException:
        say("FAIL", options.case)
        traceback.print_exc()
        if options.keep:
            say("The server stays on. Look at it with:", *Server.last.ssh())
            time.sleep(options.keep)
        raise SystemExit(1) from None
    finally:
        lab.close()


if __name__ == "__main__":
    main()
