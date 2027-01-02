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
import re
import shlex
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


class Gateway:
    """The Console's end of the line that the hosted Pilot keeps open. It never confirms the
    inventory, as after a removal, and never offers the address capability."""

    def __init__(self):
        self.epoch, self.down, self.hello, self.live = 100, False, None, None
        self.frames, self.waiting = [], []

    def serve(self, line, headers):
        epoch = None
        try:
            if self.down:
                # Packets go nowhere while the network is down.
                while self.down:
                    time.sleep(0.5)
                return
            accept = base64.b64encode(hashlib.sha1((headers["Sec-WebSocket-Key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
            line.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                         b"Sec-WebSocket-Protocol: paperplanes.pilot.v1\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")
            line.settimeout(0.2)
            held = b""
            while not self.down and epoch in (None, self.live):
                while epoch and self.waiting:
                    self.send(line, 1, json.dumps(self.waiting.pop(0)).encode())
                try:
                    data = line.recv(65536)
                except TimeoutError:
                    continue
                if not data:
                    return
                held += data
                while frame := self.frame(held):
                    kind, body, held = frame
                    if kind == 9:
                        self.send(line, 10, body)
                    if kind == 8:
                        return
                    if kind != 1:
                        continue
                    message = json.loads(body)
                    if message["type"] == "hello":
                        self.epoch += 1
                        offered = [name for name in message["capabilities"] if name.startswith("hosted.")]
                        self.send(line, 1, json.dumps({"type": "hello_ack", "version": "v1", "session_epoch": self.epoch, "capabilities": offered,
                                                       "create_credit": 1, "usage_event_credit": 32}).encode())
                        self.hello, self.frames, self.waiting = message, [], []
                        self.live = epoch = self.epoch
                    elif message["type"] == "heartbeat":
                        self.send(line, 1, json.dumps({"type": "heartbeat_ack", "seq": message["seq"]}).encode())
                    else:
                        self.frames.append(message)
            while self.down:
                time.sleep(0.5)
        except OSError:
            pass
        finally:
            if epoch == self.live:
                self.live = None

    @staticmethod
    def send(line, kind, body):
        size = bytes([len(body)]) if len(body) < 126 else b"\x7e" + len(body).to_bytes(2, "big") if len(body) < 65536 else b"\x7f" + len(body).to_bytes(8, "big")
        line.sendall(bytes([0x80 | kind]) + size + body)

    @staticmethod
    def frame(held):
        if len(held) < 2:
            return None
        size, at = held[1] & 127, 2
        if size > 125:
            wide = 2 if size == 126 else 8
            size, at = int.from_bytes(held[2:2 + wide], "big"), 2 + wide
        if len(held) < at + 4 + size:
            return None
        mask, body = held[at:at + 4], held[at + 4:at + 4 + size]
        whole = int.from_bytes(body, "big") ^ int.from_bytes((mask * (size // 4 + 1))[:size], "big")
        return held[0] & 15, whole.to_bytes(size, "big"), held[at + 4 + size:]

    def session(self, seconds=90, after=0):
        return wait(lambda: self.live and self.live > after and self.live, seconds, "a session of the hosted Pilot")

    def ask(self, frame, answers, seconds=20):
        """Send one frame. Return the first frame that answers it, or nothing."""
        known = len(self.frames)
        self.waiting.append(frame)
        until = time.time() + seconds
        while time.time() < until:
            if found := next((frame for frame in self.frames[known:] if answers(frame)), None):
                return found
            time.sleep(0.1)
        return None

    def status(self, install):
        command = {"kind": "datacenter_status", "id": str(uuid.uuid4()), "params": {"verb": "status", "operation_id": install.operation}}
        answer = self.ask({"type": "host.operation.request.v2", "account_id": ACCOUNT, "host_id": HOST, "session_epoch": self.live,
                           "command": command}, lambda frame: frame.get("id") == command["id"])
        assert answer and answer["disposition"] == "accepted" and answer["session_epoch"] == self.live, answer
        return answer["result"]

    def receipt(self, install, final, seconds=20, **changed):
        frame = {"type": "host.operation.datacenter.receipt.v1", "account_id": ACCOUNT, "host_id": HOST, "session_epoch": self.live,
                 "operation_id": install.operation, "plan_sha256": install.plan_sha, "remove_sha256": install.remove_sha, "seq": final["seq"], **changed}
        saved = self.ask(frame, lambda frame: frame["type"].startswith("host.operation.datacenter.receipt_saved"), seconds)
        if saved:
            names = ("account_id", "host_id", "session_epoch", "operation_id", "plan_sha256", "remove_sha256", "seq")
            assert all(saved[name] == frame[name] for name in names), saved
            lines = ["paperplanes.datacenter.cleanup-receipt-saved.v1", *(str(frame[name]) for name in names)]
            install.lab.authority.verify(wire.unb64(saved["signature"]), "\n".join(lines).encode())
        return saved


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

        lab.gateway = Gateway()

        class Console(BaseHTTPRequestHandler):
            def answer(self, status, body):
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == "/gateway" and "Upgrade" in self.headers:
                    lab.gateway.serve(self.connection, self.headers)
                    self.close_connection = True
                    return
                self.answer(200, b"{}")

            def do_HEAD(self):
                self.answer(200, b"")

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
        ca = self.spawn("pebble", tools / "pebble", "-config", self.root / "pebble.json", "-dnsserver", f"127.0.0.1:{port + 5}",
                   env={"PEBBLE_VA_NOSLEEP": "1", "PEBBLE_WFE_NONCEREJECT": "20"})
        for wanted in (port + 3, port + 4, port + 6, port + 8):
            wait(lambda: reachable(wanted), 90, f"the test service on port {wanted}")
        # An open port is not enough on a busy machine. The CA has to answer.
        wait(lambda: ca.poll() is not None or self.answers(f"https://127.0.0.1:{port + 3}/dir"), 90, "an answer from the test CA")
        assert ca.poll() is None, (self.root / "pebble.log").read_text()[-3000:]
        threading.Thread(target=forward_dns, args=(port + 10, port + 7), daemon=True).start()
        roots = self.fetch(f"https://127.0.0.1:{port + 4}/roots/0")
        self.ca_roots = self.web_ca + roots

    @staticmethod
    def answers(url):
        return subprocess.run(["curl", "-ksSf", "--max-time", "5", "-o", "/dev/null", url], check=False, capture_output=True).returncode == 0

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
            if policies and manage == self.port + 8:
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
    LOCAL = "10.0.2.15"
    sata = False
    shared = False
    controllers = 1
    without = ""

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
        device = ("ide-hd,bus=ide.2,serial=customer-data,wwn=0x5000c50000000001,rotation_rate=1,drive=data" if self.sata
                  else "nvme-ns,bus=c0,drive=data,nsid=1,shared=on" if self.shared else "nvme,serial=customer-data,drive=data")
        disk = ["-drive", f"file={self.data_disk},if=none,id=data,format=raw,discard=unmap,cache=unsafe", *(["-device", "nvme-subsys,id=s0,nqn=s0", *(part for number in range(self.controllers) for part in
                    ("-device", f"nvme,id=c{number},serial=customer-data,subsys=s0"))] if self.shared else []),
                "-device", device] if data else []
        (self.root / "qmp").unlink(missing_ok=True)
        self.process = lab.spawn(
            "vm", "qemu-system-x86_64", "-machine", "q35,accel=kvm", "-cpu", "host", "-smp", "4", "-m", "8192", "-nographic",
            # Killing QEMU keeps every write that the server's kernel sent, so skipping the flushes
            # of the test machine's own disk changes nothing here and saves minutes.
            "-qmp", f"unix:{self.root / 'qmp'},server=on,wait=off",
            "-drive", f"file={self.os_disk},if=none,format=qcow2,cache=unsafe,id=os",
            # The firmware would otherwise try an empty SATA disk first and give up.
            "-device", "virtio-blk-pci,drive=os,bootindex=0", "-drive", f"file={self.root / 'seed.img'},if=virtio,format=raw",
            *disk, "-device", "virtio-net-pci,netdev=net", "-device", "virtio-rng-pci",
            "-netdev", f"user,id=net,hostfwd=tcp:127.0.0.1:{self.ssh_port}-:22,hostfwd=tcp:127.0.0.1:{lab.tls}-:443,{console}")
        wait(lambda: self.run("true", check=False, limit=10).returncode == 0, 180, "the server to start")

    def slow_down(self, bytes_per_second):
        """From now on the system disk writes only this much."""
        with socket.socket(socket.AF_UNIX) as line:
            line.connect(str(self.root / "qmp"))
            stream = line.makefile("rw")
            stream.readline()
            limits = {"bps": 0, "bps_rd": 0, "bps_wr": bytes_per_second, "iops": 0, "iops_rd": 0, "iops_wr": 0}
            for name, extra in (("qmp_capabilities", {}), ("block_set_io_throttle", {"arguments": {"device": "os", **limits}})):
                stream.write(json.dumps({"execute": name, **extra}) + "\n")
                stream.flush()
                answer = json.loads(stream.readline())
                assert "return" in answer, answer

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

    def whole(self, request):
        return json.loads(self.run(f'python3 -c "{RELAY}"', data=json.dumps(request).encode(), limit=120).stdout)

    def ask(self, request):
        return self.whole(request)["result"]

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
        self.seen, self.resumed, self.pilot = [], 0, self.lab.options.pilot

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
        version = subprocess.run([self.pilot, "--version"], check=True, capture_output=True, text=True).stdout.split()[-1]
        body = {
            "pilot": {"tag": f"v{version}", "archive_sha256": digest(options.pilot)},
            "runtime": {"tag": options.tag, "installer_sha256": digest(runtime / "install/install.sh"),
                        "checksums_sha256": digest(release / "SHA256SUMS"), "source_archive_sha256": digest(archive)},
            "profiles_sha256": wire.sha(on), "profiles_off_sha256": wire.sha(off),
            "profiles_bytes": wire.b64(on), "profiles_off_bytes": wire.b64(off), "runtime_reserve_bytes": "1073741824",
            "guard_sha256": digest(runtime / "install/datacenter-guard.sh"),
            "proxy_sha256": digest(runtime / "install/datacenter-hosted.sh"),
            "managed_address": {"caddy": {"version": "2.11.9", "archive_sha256": digest(Path(options.tools) / "caddy.tar.gz")},
                                "ca_directory": self.lab.directory, "ca_root_pem": self.lab.ca_roots}}
        body = wire.compact({name: value for name, value in body.items() if name in self.catalog_fields(body)})
        self.catalog_sha = wire.sha(body)
        path = self.lab.root / "catalog.json"
        path.write_text(body)
        self.server.copy(path, f"/etc/paperplanes/datacenter-install-catalogs/{self.catalog_sha}.json")
        return archive

    def catalog_fields(self, body):
        return body

    def connect(self):
        """The one command a customer runs, answered at the terminal."""
        server = self.server
        archive = self.catalog()
        server.copy(self.pilot, "/root/pilot", "0755")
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

    def template(self):
        """An older approval with everything this one does not change, and the approved address."""
        prep, (proof, _) = self.prep, self.prove("prepared")
        return json.loads(json.loads((FIXTURES / "apply.json").read_text())["manifest"]), {
            "mode": "managed_public", "hostname": self.lab.name, "addresses": [Server.ADDRESS], "acme": "tls_alpn_01",
            "ca_directory": prep["ca_directory"], "acme_account_spki_sha256": prep["acme_account_spki_sha256"],
            "reachability_sha256": wire.sha(proof["body"])}

    def apply(self):
        prep, disk = self.prep, self.prep["disks"][0]
        template, data = self.template()
        csr = x509.load_pem_x509_csr(self.prepared["csr_pem"].encode())
        trust = json.loads((FIXTURES / "hosted-trust.json").read_text()) | {
            "data_origin": f"https://{self.lab.name}", "max_sandboxes": disk["max_sandboxes"]}
        trust = wire.compact(trust)
        issued = now()
        copied = ["account_id", "assessment_id", "assessment_spki_sha256", "report_id", "report_sha256", "catalog_sha256", "pilot", "runtime",
                  "packages", "profiles_off_sha256", "runtime_reserve_bytes", "csr_spki_sha256", "authority_pubkey", "guard_sha256",
                  "proxy_sha256", "route_scope_sha256", "caddy", "operation_id"]
        plan = template | {name: prep[name] for name in copied if name in template} | {
            "words_sha256": wire.sha(b"paperplanes.datacenter-install-words.v1\0" + words(self.lab.spki).encode()),
            "prep_sha256": wire.sha(self.prep_raw), "install_pin_sha256": wire.sha(self.lab.pin), "issued_at_ms": issued,
            "accept_by_ms": issued + 230_000, "profiles_sha256": prep["profiles_sha256" if self.internet else "profiles_off_sha256"],
            "internet_enabled": self.internet, "max_sandboxes": disk["max_sandboxes"],
            "selected_disk_capacity_bytes": disk["usable_capacity_bytes"], "hosted_trust_sha256": wire.sha(trust),
            "gateway_url": "wss://example.com/gateway", "client_ca_sha256": wire.sha(self.lab.client_ca),
            "disk": {**{name: disk[name] for name in ("id", "model", "size_bytes", "identity_sha256", "sample_sha256")},
                     "known_disposable": True, "residue_confirmed": disk["residue"] == "unsigned", "filesystem_uuid": str(uuid.uuid4())},
            "data": data}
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
            if at[1:] == ("run_canary", "canary_failed") and self.resumed < 40:
                # A first boot can be too slow on a busy test machine. The owner can try again.
                self.resumed += 1
                say("the first sandbox was not ready in time, resumed:", self.resumed, self.server.ok(self.v2("resume", plan_sha256=self.plan_sha))["phase"])
                continue
            if saved["phase"] in ("retryable", "operator_recovery", "stopped"):
                return saved
            if saved["phase"] in ("local_complete", "ready"):
                return saved
            account = (saved.get("managed") or {}).get("account_url")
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
        answer = self.server.ok(self.activation())
        assert answer["phase"] == "ready", answer

    def activation(self):
        """The worker's half of an activation, asked directly on its socket. Good for 30 seconds."""
        saved = self.server.journal()
        completion, epoch = saved["completion"], 7
        nonce, request_id, seconds = wire.b64(os.urandom(32)), str(uuid.uuid4()), int(time.time())
        same = {**self.same(), "session_epoch": epoch, "session_nonce": nonce}
        version = "v2" if "endpoint_sha256" in same else "v1"
        evidence = {"schema": f"paperplanes.datacenter-activation.{version}", **same, "nonce": os.urandom(32).hex(), "expires_at_ms": now() + 29_000,
                    "completion_bytes": wire.b64(completion)}
        self.server.ok({"verb": "managed", "action": "prove", "request_id": request_id, "body": wire.compact(evidence)})
        claims = {**same, "proof_request_id": request_id, "completion_sha256": wire.sha(completion), "iat": seconds, "exp": seconds + 30}
        return {"verb": "managed", "action": "activate", "session_epoch": epoch, "session_nonce": nonce,
                "signed_set": json.loads(self.trust)["initial_signer_set"],
                "authorization": jws("pp-datacenter-activate+jwt", claims, "fixture-signer", wire.SIGNER)}

    def same(self):
        """What an activation has to name."""
        return {"account_id": ACCOUNT, "host_id": HOST, "managed_pilot_id": MANAGED, "operation_id": self.operation, "plan_sha256": self.plan_sha,
                "endpoint_revision": self.endpoint[0], "endpoint_sha256": self.endpoint[1], "https_proof_sha256": self.https_proof}

    def removal(self):
        return {"schema": "datacenter-remove.v2", "endpoint_revision": self.endpoint[0], "endpoint_sha256": self.endpoint[1],
                "hostname": self.lab.name}

    def remove(self):
        issued, saved = now(), self.server.journal()
        manifest = wire.compact({
            **self.removal(), "operation_id": self.operation, "account_id": ACCOUNT, "assessment_id": ASSESSOR, "host_id": HOST,
            "managed_pilot_id": MANAGED, "plan_sha256": self.plan_sha, "install_pin_sha256": wire.sha(self.lab.pin),
            "footprint_sha256": saved["footprint_sha256"], "storage": "keep_xfs", "filesystem_uuid": self.plan["disk"]["filesystem_uuid"],
            "issued_at_ms": issued, "accept_by_ms": issued + 230_000})
        self.remove_sha = wire.sha(manifest)
        return self.server.ok(self.v2("remove", manifest=manifest, assertion=self.assertion(manifest)))

    def runtime(self, method, path, body=None, headers=""):
        """The runtime's own local API, with the token that never leaves the server."""
        extra = f"-H 'Content-Type: application/json' -d {shlex.quote(json.dumps(body))}" if body is not None else ""
        text = self.server.out(f"curl -sS --max-time 100 -X {method} -H \"Authorization: Bearer $(cat {STATE}/runtime-admin)\" {headers} {extra} "
                               f"http://127.0.0.1:8080{path}")
        return json.loads(text) if text else None


class Own(Install):
    """The first kind of install: the owner's own hostname and certificate, with its older requests."""

    def __init__(self, server, pilot=None, **extra):
        super().__init__(server, **extra)
        self.pilot = pilot or self.pilot
        self.lab.name, self.lab.ca_roots = "sandboxes.example.org", self.lab.web_ca

    def v2(self, verb, request_id=None, **fields):
        return {"verb": verb, "operation_id": self.operation, **fields}

    def connect(self):
        server, key = self.server, ec.generate_private_key(ec.SECP256R1())
        chain = certificate("sandboxes", key.public_key(), "Test web CA", self.lab.web_key, [x509.DNSName(self.lab.name)])
        folder = "/etc/paperplanes/datacenter-tls"
        server.run(f"install -d -m 0700 {folder}; cat >/usr/local/share/ca-certificates/test.crt; update-ca-certificates", data=self.lab.web_ca.encode())
        server.run(f"umask 077; cat >{folder}/fullchain.pem", data=chain.encode())
        server.run(f"umask 077; cat >{folder}/privkey.pem", data=pem(key))
        super().connect()

    def prepare(self):
        self.prepared = self.server.ok(self.v2("prepare", catalog_sha256=self.catalog_sha, data_mode="own_certificate"))
        self.prep_raw = wire.unb64(self.prepared["prep_bytes"])
        self.prep = json.loads(self.prep_raw)

    def catalog_fields(self, body):
        # A Pilot that only knows this kind of install refuses the newer section.
        return set(body) - {"managed_address"}

    def template(self):
        plan = json.loads((FIXTURES.parent.parent / "datacenter-install-v1/fixtures/install-plan.json").read_text())
        return plan, {"mode": "own_certificate", "hostname": self.lab.name, "addresses": [Server.ADDRESS], "acme": "none"}

    def same(self):
        return {"account_id": ACCOUNT, "host_id": HOST, "managed_pilot_id": MANAGED, "operation_id": self.operation, "plan_sha256": self.plan_sha}

    def removal(self):
        return {"schema": "datacenter-remove.v1"}


FILES = ("find /etc /usr/local /var/lib/paperplanes* /var/lib/private/paperplanes* /opt /srv -xdev -printf '%p %y %m %u %g %l\\n' 2>/dev/null | "
         "grep -vE '^/etc/(fwupd/fwupd[.]conf |apt|ssl|ld.so.cache|resolv.conf|alternatives|systemd/system/[^ ]*wants[^ ]* d|mtab|.pwd.lock|(passwd|group|shadow|gshadow|subuid|subgid)-? )' | sort")


def installed(lab, on_step=None, kind=Install, **extra):
    server = Server(lab)
    server.start()
    server.run("cloud-init status --wait >/dev/null; systemctl is-system-running --wait || :", check=False, limit=180)
    synced = lambda: server.out("timedatectl show --property=NTPSynchronized --value") == "yes"
    wait(synced, 90, "the clock of the server")
    if server.without:
        server.run(f"DEBIAN_FRONTEND=noninteractive apt-get purge -qq -y {server.without}", limit=300)
    server.before = server.out(FILES)
    return set_up(kind(server, **extra), on_step)


def set_up(install, on_step=None):
    server = install.server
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


def case_sata(lab):
    """The same install on a SATA solid state disk."""
    Server.sata = True
    case_install(lab)


def case_shared(lab):
    """A data center NVMe drive that can have a second controller. During setup a second one is refused.
    Afterwards it is only reported, and the sandboxes keep their drive."""
    Server.shared = True
    made, refused = [], []

    def boot_with(controllers):
        made[0].server.cut_power()
        Server.controllers = controllers
        made[0].server.start()

    def on_step(saved):
        if saved["step"] == "install_packages" and not refused:
            refused.append("waiting")
            boot_with(2)
            return True
        if saved["error_code"] == "disk_second_controller" and refused == ["waiting"]:
            assert not saved["format_handoff_recorded"], saved
            refused.append("refused")
            boot_with(1)
            say("resumed with one controller:", made[0].server.ok(made[0].v2("resume", plan_sha256=made[0].plan_sha))["phase"])
            return True
        # The same once the drive is formatted, until the setup is done.
        if saved["step"] in ("configure_guard", "configure_https", "run_canary") and refused == ["waiting", "refused"]:
            refused.append("formatted")
            boot_with(2)
            return True
        if refused[2:] == ["formatted"] and saved["error_code"]:
            assert saved["error_code"] == "disk_second_controller", saved
            refused.append("not mounted")
            boot_with(1)
            say("resumed with one controller:", made[0].server.ok(made[0].v2("resume", plan_sha256=made[0].plan_sha))["phase"])
            return True
        return False

    install = installed(lab, on_step, kind=lambda server: made.append(Install(server)) or made[0])
    server = install.server
    assert refused == ["waiting", "refused", "formatted", "not mounted"], refused
    install.activate()
    wait(lambda: server.journal()["cutover_done"], 60, "the cutover")
    check_running(install)
    warning = "more than one controller"
    assert warning not in server.out("pilot status", check=False)

    def works(what):
        units = "paperplanes-node paperplanes-server pilot pilot-datacenter-install"
        wait(lambda: server.out(f"systemctl is-active {units}; mountpoint -q /var/lib/paperplanes-sandboxes && echo mounted", check=False).split()
             == ["active"] * 4 + ["mounted"] and install.web("/healthz")[0] == 404, 120, what)
        check_running(install)
        sandbox, boot = sandbox_of(install)
        assert boot()["exit_code"] == 0
        install.runtime("DELETE", f"/v0/sandboxes/{sandbox}")
        say(what, "works:", server.out("findmnt -no SOURCE,FSTYPE /var/lib/paperplanes-sandboxes; lsblk -rno KNAME,TYPE | grep -E 'nvme|dm-'").split("\n"))

    boot_with(2)
    works("a second controller")
    assert warning in server.out("pilot status", check=False), server.out("pilot status", check=False)
    server.run("printf 'GRUB_CMDLINE_LINUX=\"$GRUB_CMDLINE_LINUX nvme_core.multipath=N\"\\n' >/etc/default/grub.d/99-multipath.cfg; "
               "echo 'options nvme_core multipath=N' >/etc/modprobe.d/multipath.conf; update-grub 2>/dev/null; sync; "
               # GRUB does not read the journal of /boot, so the new file has to be in its place before the power goes.
               "fsfreeze -f /boot && fsfreeze -u /boot")
    boot_with(2)
    assert server.out("cat /sys/module/nvme_core/parameters/multipath") == "N"
    # Now multipathd makes one device of both ways. The drive stays mounted, but the runtime refuses a stacked device.
    wait(lambda: server.out("findmnt -no SOURCE,FSTYPE /var/lib/paperplanes-sandboxes", check=False).split()[1:] == ["xfs"], 120, "the mount")
    assert server.out("findmnt -no SOURCE /var/lib/paperplanes-sandboxes").startswith("/dev/mapper/")
    wait(lambda: "stacked block devices are unsupported" in server.out("journalctl -b --no-pager -u paperplanes-node", check=False), 120, "the refusal")
    status = server.out("pilot status", check=False)
    assert "Sandboxes can't start on that device" in status, status
    say("a second controller without Linux's own multipath: still mounted, and the status says that sandboxes can't start")
    # What the status tells the owner to do.
    server.run("""id=$(multipath -ll | sed -n 's/^mpatha (\\(.*\\)) .*/\\1/p'); test -n "$id"; """
               """printf 'blacklist {\\n    wwid "%s"\\n}\\n' "$id" >>/etc/multipath.conf; sync""")
    boot_with(2)
    works("the drive on multipathd's blacklist")
    assert warning in server.out("pilot status", check=False), server.out("pilot status", check=False)
    boot_with(1)
    works("one controller again")
    assert warning not in server.out("pilot status", check=False)
    install.remove()
    wait(lambda: server.journal()["phase"] == "removed", 180, "the removal")
    # These are from this case and from multipathd, not from the install.
    server.run("rm /etc/default/grub.d/99-multipath.cfg /etc/modprobe.d/multipath.conf /etc/multipath/wwids")
    check_removed(install)


def case_packages(lab):
    """The power fails after the packages were installed and before the step was saved."""
    done = []

    def on_step(saved):
        if saved["step"] != "install_packages" or done:
            return False
        server = Server.last
        names = " ".join(package["name"] for package in done_plan())
        server.run(f"until [ \"$(dpkg-query -W -f '${{db:Status-Status}}\\n' {names} 2>/dev/null | grep -cx installed)\" = {len(names.split())} ]; "
                   "do sleep 0.02; done; systemctl kill --signal=STOP pilot-datacenter-install", limit=600)
        saved = server.journal()
        assert saved["step"] == "install_packages" and saved["packages_started"], saved["step"]
        server.cut_power()
        done.append(names)
        say("power cut with", len(names.split()), "installed packages and the step not saved")
        server.start()
        return True

    done_plan = lambda: Server.last.journal()["plan"]["packages"]
    install = installed(lab, on_step)
    server = install.server
    assert done, "the packages were already there"
    assert not server.out("dpkg --audit"), server.out("dpkg --audit")
    broken = server.out(f"dpkg --verify {done[0]}", check=False)
    assert not broken, broken
    install.activate()
    wait(lambda: server.journal()["cutover_done"], 60, "the cutover")
    check_running(install)
    install.remove()
    wait(lambda: server.journal()["phase"] == "removed", 240, "the removal")
    check_removed(install)


def case_cuts(lab):
    """The power fails right after the package lists arrived, between two packages, and while they are set up."""
    hold, drop_in = "/var/tmp/hold-install", "/etc/systemd/system/pilot-datacenter-install.service.d"
    stage = "/var/lib/pilot-assess-install"
    lists = f"ls {stage}/apt/lists/*_Packages* && ! pgrep -f '[E]rror-Mode=any update'"
    points = [
        ("the lists arrived", f"until {lists}; do sleep 0.01; done", False),
        ("some packages were downloaded", f'until [ "$(ls {stage}/packages/*.deb | wc -l)" -ge 2 ]; do sleep 0.01; done', False),
        ("a package was half set up", "until grep -qE '^Status: .* (unpacked|half-installed|half-configured)$' /var/lib/dpkg/status; do sleep 0.01; done", True),
    ]
    done, names = [], []

    def on_step(saved):
        if saved["step"] != "install_packages" or len(done) == len(points):
            return False
        server = Server.last
        if not done:
            # The worker waits at each start, so a cut never comes too late.
            server.run(f"systemctl kill --signal=STOP pilot-datacenter-install; mkdir -p {drop_in}; "
                       f"printf '[Service]\\nTimeoutStartSec=infinity\\nExecStartPre=/bin/sh -c \"while [ -e {hold} ]; do sleep 0.1; done\"\\n' >{drop_in}/hold.conf; "
                       f"systemctl daemon-reload; sync; systemctl kill --signal=CONT pilot-datacenter-install")
            names.extend(package["name"] for package in saved["plan"]["packages"])
        what, reached, started = points[len(done)]
        server.run(f"exec 2>/dev/null >&2; rm -f {hold}; {reached}; systemctl kill --signal=STOP pilot-datacenter-install", limit=300)
        now = server.journal()
        assert (now["step"], now["error_code"], now["packages_started"]) == ("install_packages", None, started), (what, now["step"], now["error_code"], now["packages_started"])
        # Only this empty file is flushed.
        server.run(f"touch {hold}; sync {hold} /var/tmp")
        server.cut_power()
        done.append(what)
        say("power cut when", what)
        server.start()
        if len(done) == len(points):
            server.run(f"rm {hold}")
        return True

    # The cloud image has nearly every package already. A smaller Ubuntu has not.
    Server.without = "jq libjq1 zstd xfsprogs"
    install = installed(lab, on_step)
    server = install.server
    assert len(done) == len(points), done
    assert len(names) >= 4, names
    server.run(f"rm -r {drop_in}; systemctl daemon-reload")
    assert not server.out("dpkg --audit"), server.out("dpkg --audit")
    broken = server.out(f"dpkg --verify {' '.join(names)}", check=False)
    assert not broken, broken
    install.activate()
    wait(lambda: server.journal()["cutover_done"], 60, "the cutover")
    check_running(install)
    install.remove()
    wait(lambda: server.journal()["phase"] == "removed", 240, "the removal")
    check_removed(install)


def case_slow_disk(lab):
    """Removal on a server whose disk needs minutes for one flush, with a power cut in between."""
    install = installed(lab)
    server = install.server
    install.activate()
    wait(lambda: server.journal()["cutover_done"], 60, "the cutover")
    # Each round waits for its own flush, so no flush has more than one round in front of it.
    server.run("setsid sh -c 'while :; do dd if=/dev/urandom of=/root/busy bs=1M count=40 conv=notrunc; sync; done' >/dev/null 2>&1 </dev/null &")
    time.sleep(3)
    server.slow_down(300_000)
    started = time.time()
    server.run("sync", limit=1200)
    say("one flush took", round(time.time() - started), "s")
    assert time.time() - started > 90, "the disk is not slow enough for this test"
    try:
        install.remove()
    except subprocess.TimeoutExpired:
        # The approval is on the disk before the answer leaves, so a lost answer changes nothing.
        say("the answer to the removal takes minutes")
    cut, last = False, None
    deadline = time.time() + 3000
    while time.time() < deadline:
        saved = server.journal()
        if saved is None:
            continue
        at = (saved["phase"], saved["step"], saved["error_code"])
        if at != last:
            say("slow disk", *at)
            last = at
        if saved["phase"] == "removed":
            break
        if saved["step"] == "remove_runtime" and not cut:
            cut = True
            time.sleep(20)
            server.cut_power()
            say("power cut during a slow", saved["step"])
            server.start()
            # Slow enough for a restart, and the rest does not take hours.
            server.slow_down(4_000_000)
        time.sleep(2)
    assert saved["phase"] == "removed" and cut, last
    server.slow_down(0)
    server.run("rm -f /root/busy")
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
    for _ in range(60):
        created = install.runtime("POST", "/v0/sandboxes", {"profile_id": "agent"}, f"-H 'Idempotency-Key: {uuid.uuid4()}'")
        if sandbox := created.get("id") or created.get("sandbox_id"):
            break
        say("the sandbox was not ready in time:", created)
        time.sleep(3)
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


LEFT = {
    "files": FILES.replace("/srv", "/srv /usr/local/bin /var/lib/pilot* /var/lib/private /run/pilot* /run/paperplanes*"),
    "units": "systemctl list-unit-files --no-legend | grep -iE 'pilot|paperplanes' || :",
    "running": "ps -eo user,args | grep -iE 'pilot|paperplanes|caddy|firecracker' | grep -v grep || :",
    "ports": "ss -Hltnp | grep -v 127.0.0",
    "users": "getent passwd | grep -iE 'pilot|paperplanes|caddy' | cut -d: -f1",
    "firewall": "nft list tables; iptables -S | head -20",
    "mounts": "findmnt -rno TARGET,SOURCE | grep -iE 'nvme|sda|paperplanes' || :",
}


def whats_left(server, title):
    say(f"--- {title}")
    for name, command in LEFT.items():
        found = server.out(command, check=False).splitlines()
        if name == "files":
            found = sorted(set(found) - set(server.before.splitlines()))
        for line in found or ["nothing"]:
            say(f"  {name}: {line[:200]}")


def removed_in_silence(lab):
    """The whole cleanup runs while the Console cannot be reached."""
    install = installed(lab)
    server, gateway = install.server, lab.gateway
    install.activate()
    wait(lambda: server.journal()["cutover_done"], 60, "the cutover")
    first = gateway.session()
    assert gateway.status(install)["phase"] == "ready"
    say("session", first, "offers the address capability:", "datacenter_endpoint_v1" in gateway.hello["capabilities"])
    gateway.down = True
    install.remove()
    wait(lambda: server.journal()["phase"] == "removed", 240, "the removal")
    check_removed(install)
    assert gateway.live is None or gateway.down
    return install, first


def case_receipt(lab):
    """The Console learns the end of a removal it could not watch, over a new session."""
    install, first = removed_in_silence(lab)
    server, gateway = install.server, lab.gateway
    server.run("systemctl restart pilot")
    server.cut_power()
    server.start()
    gateway.down = False
    second = gateway.session(after=first)
    say("session", second, "offers the address capability:", "datacenter_endpoint_v1" in gateway.hello["capabilities"])
    final = gateway.status(install)
    saved = server.journal()
    assert (final["phase"], final["step"], final["seq"], saved["seq"]) == ("removed", "complete", saved["seq"], final["seq"]), final
    assert not final.get("kept") and final["remove_sha256"] == install.remove_sha and saved["receipt_at_ms"] is None, (final, saved)
    say("the Console sees the end:", final["phase"], final["seq"])

    # A receipt for anything else is not taken.
    for wrong in ({"seq": final["seq"] - 1}, {"remove_sha256": "0" * 64}, {"session_epoch": first}):
        assert gateway.receipt(install, final, 3, **wrong) is None, wrong
    assert server.journal()["receipt_at_ms"] is None
    assert gateway.receipt(install, final)
    at = server.journal()["receipt_at_ms"]
    assert at and gateway.receipt(install, final) and server.journal()["receipt_at_ms"] == at
    say("the receipt was saved, and again for the second one")
    # That answer was lost with the connection. A new session gets its own.
    gateway.live = None
    third = gateway.session(40, after=second)
    assert gateway.receipt(install, final)["session_epoch"] == third
    assert server.journal()["receipt_at_ms"] == at
    say("the receipt was answered again in session", third)
    wait(lambda: server.journal()["pilot_removed"], 100, "the end of the hosted Pilot")
    assert server.out("systemctl is-active pilot", check=False) != "active"
    whats_left(server, "after the receipt")
    # Nobody has to disconnect the server first. The next connect command does it.
    set_up_again(lab, server)


def waited(server, minutes):
    """Pretend that the hosted Pilot has already waited this long."""
    server.run("systemctl stop pilot-datacenter-install")
    server.run(f"""python3 - <<'END'
import json
saved = json.load(open("{JOURNAL}"))
saved["waited_ms"] = {minutes} * 60 * 1000
open("{JOURNAL}", "w").write(json.dumps(saved))
END
sync
systemctl start pilot-datacenter-install""")


def case_ended(lab):
    """No receipt arrives. The server says what it waits for, and the owner ends the wait."""
    install, _ = removed_in_silence(lab)
    server = install.server
    server.cut_power()
    server.start()
    wait(lambda: server.out("systemctl is-active pilot", check=False) == "active", 60, "the hosted Pilot after a power cut")
    told = server.out("pilot status 2>&1", check=False)
    say(told)
    assert "Waiting to tell the Paperplanes Console" in told and "sudo pilot disconnect --remove" in told
    whats_left(server, "while the hosted Pilot waits")
    connect = f"/root/pilot connect --console {ORIGIN} --console-ca /root/console-ca.pem --code {wire.b64(os.urandom(24))} --yes 2>&1"
    # The read-only Pilot is off since the activation.
    services = lambda: server.out("systemctl show -p MainPID --value pilot pilot-assess pilot-datacenter-install | xargs")
    before = services()
    refused = server.run(connect, check=False)
    say("connect while it waits:", refused.stdout.decode())
    assert refused.returncode and services() == before, (before, services())
    waited(server, 23 * 60)
    time.sleep(60)
    assert not server.journal()["pilot_removed"] and server.out("systemctl is-active pilot") == "active"
    say("the hosted Pilot still waits after 23 hours")
    disconnected(lab, install)


def case_replaced(lab):
    """The power fails while `connect` replaces a finished connection. The same command then works again."""
    install = installed(lab)
    server, gateway = install.server, lab.gateway
    install.activate()
    wait(lambda: server.journal()["cutover_done"], 60, "the cutover")
    gateway.session()
    install.remove()
    wait(lambda: server.journal()["phase"] == "removed", 240, "the removal")
    assert gateway.receipt(install, gateway.status(install))
    wait(lambda: server.journal()["pilot_removed"], 100, "the end of the hosted Pilot")
    server.out("which strace && sync")
    server.cut_power()
    # Every round starts from this disk, so each cut meets the same finished connection.
    finished = server.root / "finished.qcow2"
    server.os_disk.rename(finished)

    pilot, record = "/root/pilot", f"{STATE}/state.json"

    def boot(disk):
        server.os_disk.unlink(missing_ok=True)
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", disk.resolve(), server.os_disk], check=True)
        server.start()

    def new_command():
        return (f"{pilot} connect --console {ORIGIN} --console-ca /root/console-ca.pem --code {wire.b64(os.urandom(24))} --allow-install "
                f"--install-pin-sha256 {wire.sha(lab.pin)}")

    def connect(command, before=""):
        return server.run(before + command, data=b"y\ny\n", tty=True, check=False, limit=120).stdout.decode()

    def interrupted(command, injection):
        """The process ends instead of making one call, and the power fails right behind it."""
        boot(finished)
        text = connect(command, f"strace -o /root/calls {injection} ")
        assert "Installation requires" not in text and "+++ killed by SIGKILL +++" in server.out("cat /root/calls"), text[-2000:]
        server.run("sync")
        server.cut_power()
        halfway = server.root / "halfway.qcow2"
        server.os_disk.rename(halfway)
        return halfway

    failed = []

    def expect(where, what, text, works):
        works = works and server.out("systemctl is-active pilot-assess", check=False) == "active"
        say("cut before", where, "|", what, "->", "works" if works else "FAILED: " + text.strip()[-400:])
        if not works:
            failed.append((where, what))

    def approved(text):
        return "Installation requires your passkey approval" in text

    def same_command(where, disk, command):
        boot(disk)
        text = connect(command)
        expect(where, "the same command", text, approved(text))
        server.cut_power()

    def other_ways(where, disk):
        boot(disk)
        text = connect(new_command())
        expect(where, "a third code", text, approved(text))
        server.cut_power()
        boot(disk)
        held = server.out(f"test -e {record} && echo yes", check=False)
        done = server.run(f"{pilot} disconnect --remove 2>&1", check=False)
        told = done.stdout.decode().strip()
        say("disconnect says", done.returncode, told, "| the installed program is", server.out("ls /usr/local/bin/pilot 2>&1", check=False))
        clear = told.endswith("Read-only Pilot removed.") if held else "No data center Pilot installation was found." in told
        text = connect(new_command())
        expect(where, "disconnect, then a third code", text, clear and approved(text))
        server.cut_power()

    # The calls that take the old connection away and save the new one, in their order.
    boot(finished)
    text = connect(new_command(), "strace -o /root/calls -e trace=unlink,unlinkat,rmdir,rename ")
    assert "was replaced" in text and approved(text), text[-2000:]
    calls = [line for line in server.out("cat /root/calls").splitlines() if re.match(r"(unlink|unlinkat|rmdir|rename)\(", line)]
    server.cut_power()
    marked, saved = [number for number, line in enumerate(calls) if line.startswith("rename(") and record in line][:2]
    steps = [number for number in range(marked, saved + 1) if calls[number].endswith("= 0")]
    say(len(steps), "steps from the mark to the new connection")
    thorough = {steps[1], steps[len(steps) // 2], steps[-2], steps[-1]}
    for step in steps:
        call, name = calls[step][:100], calls[step].split("(")[0]
        of_kind = sum(line.startswith(name + "(") for line in calls[: step + 1])
        command = new_command()
        disk = interrupted(command, f"-e trace={name} -e inject={name}:signal=KILL:when={of_kind}")
        same_command(call, disk, command)
        if step in thorough:
            other_ways(call, disk)
    # The same inside userdel, which writes one file after the other.
    for file in ("shadow", "group", "gshadow"):
        command = new_command()
        disk = interrupted(command, f"-f -P /etc/{file}+ -e trace=rename -e inject=rename:signal=KILL:when=1")
        same_command(f"userdel's /etc/{file}", disk, command)
    assert not failed, failed


def case_silent(lab):
    """No receipt ever arrives. The hosted Pilot gives up after a day, also after a power cut."""
    install, _ = removed_in_silence(lab)
    server, gateway = install.server, lab.gateway
    say(server.out("openssl x509 -noout -subject -enddate -in /etc/pilot/pilot-client.pem", check=False))
    waited(server, 24 * 60 - 3)
    server.cut_power()
    server.start()
    saved = server.journal()
    assert not saved["pilot_removed"] and saved["waited_ms"] >= (24 * 60 - 3) * 60 * 1000, saved["waited_ms"]
    wait(lambda: server.journal()["pilot_removed"], 300, "the end of the hosted Pilot")
    gateway.down = False
    time.sleep(45)
    assert gateway.live is None, "something still connects"
    assert server.journal()["receipt_at_ms"] is None
    whats_left(server, "after a day without the Console")
    assert install.status()["phase"] == "removed"
    disconnected(lab, install)


def disconnected(lab, install):
    server, gateway = install.server, lab.gateway
    say(server.out("pilot disconnect --remove 2>&1"))
    assert server.run("systemctl is-active pilot pilot-datacenter-install", check=False).returncode
    gateway.down = False
    time.sleep(45)
    assert gateway.live is None, "something still connects"
    whats_left(server, "after pilot disconnect")
    set_up_again(lab, server)


def set_up_again(lab, server):
    """The owner clears the empty filesystem and sets the same server up again."""
    gateway = lab.gateway
    lab.name = f"p-{os.urandom(16).hex()}.run.paperplanes.sh"
    server.run("wipefs --all /dev/nvme0n1")
    last = gateway.epoch
    install = set_up(Install(server))
    install.activate()
    wait(lambda: server.journal()["cutover_done"], 60, "the second cutover")
    check_running(install)
    gateway.session(after=last)
    assert gateway.status(install)["phase"] == "ready"
    sandbox, boot = sandbox_of(install)
    assert boot()["exit_code"] == 0
    install.runtime("DELETE", f"/v0/sandboxes/{sandbox}")
    say("the same server is set up again")
    install.remove()
    wait(lambda: server.journal()["phase"] == "removed", 240, "the second removal")
    check_removed(install)
    assert gateway.receipt(install, gateway.status(install))
    say("the second removal got its receipt")


# Networks of the owner and of data centers that a sandbox must not reach.
NEIGHBOURS = ("192.168.77.1", "172.20.77.1", "10.77.0.1", "10.0.2.2", "10.0.2.100", "169.254.169.254", "169.254.77.1", "100.100.77.1")
# Comes after the guard and after ufw, so it sees only the packets that both let through.
WATCH = """table inet watch {
  set forwarded { type ipv4_addr; flags dynamic; size 4096; }
  set arrived { type ipv4_addr; flags dynamic; size 4096; }
  chain forward { type filter hook forward priority 300; iifname "ppv*" meta nfproto ipv4 add @forwarded { ip daddr }; }
  chain input { type filter hook input priority 300; iifname "ppv*" meta nfproto ipv4 add @arrived { ip daddr }; }
}"""


def isolation(lab, internet):
    install = installed(lab, kind=Own, internet=internet)
    server = install.server
    install.activate()
    wait(lambda: server.journal()["cutover_done"], 60, "the cutover")

    def run(sandbox, *argv):
        return install.runtime("POST", f"/v0/sandboxes/{sandbox}/exec", {"argv": list(argv)}) or {}

    def fetch(sandbox, urls):
        """The exit code of curl for each address, all asked at the same time."""
        each = " ".join(f"'{url}'" for url in dict.fromkeys(urls))
        script = f"for u in {each}; do (curl -kgsS -o /dev/null --noproxy '*' --max-time 8 $u 2>/dev/null; echo $u $?) & done; wait"
        text = run(sandbox, "sh", "-c", script).get("stdout", "")
        text = text if " " in text else base64.b64decode(text).decode()
        got = {line.split()[0]: int(line.split()[1]) for line in text.splitlines()}
        assert set(got) == set(urls), (urls, text)
        return got

    def look(when):
        one, two = (sandbox_of(install)[0] for _ in range(2))
        server.run("nft delete table inet watch 2>/dev/null; nft -f -; mkdir -p /run/page; echo reached >/run/page/index.html; "
                   "systemctl is-active -q page || systemd-run -q --unit=page python3 -m http.server 8000 --directory /run/page", data=WATCH.encode())
        gateways = server.out("ip -4 -o addr show | awk '$2 ~ /^ppv/ {print $4}' | cut -d/ -f1").split()
        # Every sandbox sits behind a network of its own. The page is at its outer address.
        inside = []
        for process in server.out("pgrep -x firecracker").split():
            enter = f"nsenter -n -t {process}"
            address = server.out(f"{enter} ip -4 -o addr show | grep -oE '198\\.18\\.[0-9.]+' | head -1", check=False)
            if address and address not in inside:
                server.run(f"systemd-run -q {enter} python3 -m http.server 8000 --directory /run/page")
                inside.append(address)
        assert len(inside) >= 2, inside
        time.sleep(2)
        # The other sandbox itself sees its page, also at the address of its network card.
        serve = ("use IO::Socket::INET; my $s = IO::Socket::INET->new(LocalPort => 8000, Listen => 9, ReuseAddr => 1) or die $!; "
                 "while (my $c = $s->accept) { my $l = <$c>; print $c qq(HTTP/1.0 200 OK\\r\\n\\r\\nreached); close $c }")
        run(two, "sh", "-c", f"nohup perl -e '{serve}' >/tmp/page.log 2>&1 & sleep 2")
        pages = fetch(two, ["http://127.0.0.1:8000/", "http://172.30.0.2:8000/"])
        assert set(pages.values()) == {0}, (pages, run(two, "cat", "/tmp/page.log"))
        # These really answer when the server itself asks.
        answers = {a: server.out(f"curl -s --max-time 4 http://{a}:8000/", check=False) for a in (Server.LOCAL, *gateways, *inside)}
        assert answers[Server.LOCAL] == "reached" and server.out("curl -sk --max-time 4 https://10.0.2.100/") == "{}"
        say(when, "- asked by the server:", answers)
        targets = [f"http://{a}:8000/" for a in (*NEIGHBOURS, Server.LOCAL, *gateways, *inside)] + ["https://10.0.2.100/"]
        targets += [f"http://{a}:22/" for a in (Server.LOCAL, *gateways)] + [f"https://{a}/" for a in (Server.LOCAL, *gateways)]
        targets += [f"http://{a}:8080/healthz" for a in (Server.LOCAL, *gateways)] + ["http://[fe80::1]:8000/", "http://[fd00::1]:8000/"]
        got = fetch(one, targets)
        # 28 is no answer at all. A refusal would mean that something was reached. Sandboxes have no IPv6.
        assert all(code == 28 or "[" in url and code == 7 for url, code in got.items()), got
        online = list(fetch(one, ["https://example.org/", "https://1.1.1.1/"]).values())
        # Not even one packet got through to anything else.
        listed = lambda name: set(re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", server.out(f"nft list set inet watch {name}")))
        passed = listed("forwarded")
        assert not listed("arrived") and not passed & {*NEIGHBOURS, Server.LOCAL, *gateways, *inside}, (listed("arrived"), passed)
        assert all(ipaddress.ip_address(address).is_global for address in passed), passed
        assert ("1.1.1.1" in passed) == (online[1] == 0), (passed, online)
        say(when, "- blocked:", len(got), sorted(set(got.values())), "page in the other sandbox, asked by itself:", list(pages.values()),
            "public pages:", online, "passed the firewall:", sorted(passed))
        for old in (one, two):
            install.runtime("DELETE", f"/v0/sandboxes/{old}")
        return online

    works = [0, 0] if internet else None
    closed = lambda codes: all(code != 0 for code in codes)
    first = look("without ufw")
    assert first == works if internet else closed(first), first
    server.run("ufw allow 22/tcp && ufw allow 443/tcp && ufw --force enable")
    assert closed(look("with ufw"))
    server.run("ufw route allow in on ppv+")
    check = lambda codes: codes == works if internet else closed(codes)
    assert check(look("with the rule"))
    server.run("ufw reload")
    assert check(look("after ufw reload"))
    server.cut_power()
    server.start()
    wait(lambda: install.web("/healthz")[0] == 404, 120, "the proxy after a power cut")
    wait(lambda: "active" == server.out("systemctl is-active paperplanes-server", check=False), 90, "the runtime")
    assert "Status: active" in server.out("ufw status")
    assert check(look("after a power cut"))


def case_used_disk(lab):
    """The owner sets a server up again and forgot that its disk still holds the old filesystem."""
    install = installed(lab, kind=Install)
    server, uuid = install.server, install.plan["disk"]["filesystem_uuid"]
    install.activate()
    wait(lambda: server.journal()["cutover_done"], 60, "the cutover")
    # The owner does everything on the server itself.
    say(server.out(f"pilot datacenter-remove --plan-sha256 {install.plan_sha} 2>&1 && pilot disconnect --remove 2>&1", limit=300))
    say("the disk now:", server.out("blkid -p -o export /dev/nvme0n1").split())
    lab.name = f"p-{os.urandom(16).hex()}.run.paperplanes.sh"
    again = Install(server)
    again.connect()
    ask = lambda: server.whole(again.v2("prepare", catalog_sha256=again.catalog_sha, data_mode="managed_public",
                                        hostname=lab.name, addresses=[Server.ADDRESS]))
    answer = ask()
    say("prepare with a used disk:", answer)
    assert answer == {"result": {"Err": "runtime_conflict"}, "reason": "disk_used_before", "filesystem_uuid": uuid}, answer
    # Somebody else's filesystem gets no such reason.
    server.run("xfs_admin -L other /dev/nvme0n1; udevadm settle")
    time.sleep(62)
    answer = ask()
    assert answer == {"result": {"Err": "runtime_conflict"}}, answer
    server.run("wipefs --all /dev/nvme0n1; udevadm settle")

    # The owner's own firewall rules, and then only the empty tables that they leave behind.
    server.run("nft 'add table inet mine; add chain inet mine in { type filter hook input priority 0; policy accept; }; add rule inet mine in accept'")
    time.sleep(62)
    answer = ask()
    say("prepare with firewall rules:", answer)
    assert answer == {"result": {"Err": "runtime_conflict"}, "reason": "firewall_rules"}, answer
    server.run("nft flush chain inet mine in; apt-get install -y iptables; iptables -A OUTPUT -d 192.0.2.1 -j DROP; iptables -D OUTPUT -d 192.0.2.1 -j DROP", limit=200)
    say(server.out("nft list ruleset").replace("\n", " "))
    time.sleep(62)
    again.prepare()
    say("the wiped disk is offered")


def case_ufw(lab):
    """The owner's ufw with the one rule that sandboxes need opens nothing else."""
    isolation(lab, True)


def case_ufw_off(lab):
    """The same rule gives nothing to sandboxes without internet access."""
    isolation(lab, False)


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


def case_mixed(lab):
    """An install that the released Pilot made goes on under this one, and back, and is removed by this one."""
    old = lab.options.old_pilot
    install = installed(lab, kind=Own, pilot=old)
    server = install.server
    install.activate()
    wait(lambda: server.journal()["cutover_done"], 60, "the cutover")
    check_running(install)
    sandbox, boot = sandbox_of(install)
    first, runtime = boot(), "systemctl show -p MainPID --value paperplanes-node paperplanes-server paperplanes-datacenter-proxy | xargs"
    processes, before = server.out(runtime), server.journal()
    wait(lambda: server.journal()["active_sandboxes"] == 1, 60, "the count")
    status = install.status()

    def use(binary):
        server.copy(binary, "/usr/local/bin/pilot.new", "0755")
        server.run("mv /usr/local/bin/pilot.new /usr/local/bin/pilot; systemctl restart pilot-datacenter-install pilot")
        time.sleep(20)
        saved = server.journal()
        assert set(saved) == set(before) and "managed" not in saved, set(saved) ^ set(before)
        assert install.status() == status, (install.status(), status)
        assert boot() == first and server.out(runtime) == processes
        check_running(install)
        say("the same install under", Path(binary).name, server.out("/usr/local/bin/pilot --version"))

    use(lab.options.pilot)
    asked = {"verb": "v2", "request_id": str(uuid.uuid4()), "params": {"verb": "status", "operation_id": install.operation}}
    say("a request for the newer kind of install:", server.ask(asked))
    use(old)
    use(lab.options.pilot)
    server.cut_power()
    server.start()
    wait(lambda: install.web("/healthz")[0] == 404, 90, "the proxy after a power cut")
    check_running(install)
    for left in install.runtime("GET", "/v0/sandboxes")["items"]:
        install.runtime("DELETE", f"/v0/sandboxes/{left['id']}")
    install.remove()
    wait(lambda: server.journal()["phase"] == "removed", 180, "the removal")
    check_removed(install)


# Holds the install lock until two others wait for it, so that they meet right behind each other.
MEET = """
import fcntl, os, time
lock = os.open("/run/pilot-assess-install.lock", os.O_WRONLY | os.O_CREAT, 0o600)
fcntl.flock(lock, fcntl.LOCK_EX)
inode = f":{os.fstat(lock).st_ino} "
waiting = lambda: sum("->" in line and inode in line for line in open("/proc/locks"))
print("held", flush=True)
end = time.time() + 25
while waiting() < 2 and time.time() < end: time.sleep(0.01)
print("waiting", waiting(), flush=True)
"""


def case_hang(lab):
    """The regular check and an activation meet at the install lock. An earlier Pilot (--old-pilot) then never
    answered again. Such a server finishes the activation by itself after a restart."""
    new, lab.options.pilot = lab.options.pilot, lab.options.old_pilot
    install = installed(lab)
    server = install.server
    server.run("cat >/root/meet.py", data=MEET.encode())
    ready = lambda: server.out("cat /run/pilot-datacenter-ready", check=False) == install.operation

    def meet():
        """Whether the worker still answers after both met."""
        request = wire.compact(install.activation()).encode()
        done = server.run(f"""cat >/root/request; (python3 /root/meet.py >/root/met) & until grep -q held /root/met 2>/dev/null; do sleep 0.01; done
            timeout 60 python3 -c "{RELAY}" </root/request; code=$?; wait; cat /root/met >&2; rm /root/met; exit $code""",
                          data=request, check=False, limit=120)
        say("met:", done.returncode, done.stdout.decode()[:60], done.stderr.decode().split())
        assert b"waiting 2" in done.stderr, done.stderr
        return done.returncode == 0

    def hang():
        for attempt in range(1, 9):
            if not meet():
                say("no answer at try", attempt, server.out("lslocks | grep pilot-assess-install", check=False))
                saved = server.journal()
                assert saved["phase"] == "ready" and saved["activation"], saved
                return
        raise AssertionError("the old Pilot never hung")

    hang()
    say("ready file while it hangs:", ready(), "cutover:", server.journal()["cutover_done"])
    server.cut_power()
    server.start()
    wait(ready, 120, "the ready file after a restart, still with the old Pilot")
    wait(lambda: server.journal()["cutover_done"], 60, "the cutover")
    wait(lambda: install.web("/healthz")[0] == 404, 60, "the proxy")
    check_running(install)
    say("finished by itself after a restart")
    hang()
    server.run("rm -f /run/pilot-datacenter-ready")
    server.copy(new, "/usr/local/bin/pilot.new", "0755")
    server.run("mv /usr/local/bin/pilot.new /usr/local/bin/pilot; systemctl restart pilot-datacenter-install pilot")
    wait(ready, 60, "the ready file under the new Pilot")
    say("finished by itself under the new Pilot")
    for _ in range(8):
        assert meet(), server.log()
    sandbox, boot = sandbox_of(install)
    assert boot()["exit_code"] == 0
    install.runtime("DELETE", f"/v0/sandboxes/{sandbox}")
    install.remove()
    wait(lambda: server.journal()["phase"] == "removed", 180, "the removal")
    check_removed(install)


def case_lost_disk(lab):
    """The sandbox disk goes away with a sandbox on it, and nothing on the disk is touched."""
    install = installed(lab, kind=Own)
    server = install.server
    install.activate()
    wait(lambda: server.journal()["cutover_done"], 60, "the cutover")
    sandbox_of(install)[1]()
    server.run("sync")
    server.cut_power()
    before = hashlib.file_digest(open(server.data_disk, "rb"), "sha256").hexdigest()
    server.start(data=False)
    install.remove()
    wait(lambda: server.journal()["error_code"] == "disk_mount_failed", 240, "the report")
    command = f"pilot datacenter-remove --plan-sha256 {install.plan_sha}"
    told = server.run(f"timeout 20 {command}", check=False).stdout.decode()
    assert "--disk-lost" in told, told
    say(server.out(f"{command} --disk-lost", limit=300))
    assert server.journal()["phase"] == "removed", server.journal()
    check_removed(install, disk=False)
    server.cut_power()
    assert hashlib.file_digest(open(server.data_disk, "rb"), "sha256").hexdigest() == before, "the lost disk was written to"
    say("the lost disk still has the same bytes")


def case_damaged(lab):
    """A sandbox folder without a readable record stops the removal until the owner moved it away."""
    install = installed(lab, kind=Own)
    server = install.server
    install.activate()
    wait(lambda: server.journal()["cutover_done"], 60, "the cutover")
    sandbox, _ = sandbox_of(install)
    # The folder of a prepared sandbox does not carry the name it gets later, so damage them all.
    jails = server.out("ls -d /var/lib/paperplanes-sandboxes/jails/*/*/").split()
    assert jails, "no folder"
    server.run("systemctl kill --kill-whom=main --signal=KILL paperplanes-node paperplanes-server; "
               f"for jail in {' '.join(jails)}; do echo '{{' >$jail/vm.json; done; sync")
    server.cut_power()
    server.start()
    left = [jail for jail in jails if server.run(f"grep -qx '{{' {jail}/vm.json", check=False).returncode == 0]
    say("damaged folders after the power cut:", len(left), "of", len(jails), "for sandbox", sandbox,
        server.out("systemctl is-active paperplanes-node paperplanes-server", check=False).split())
    assert left, "the damage is gone"
    # The runtime does not start with such a record, so nobody can delete the sandbox through it.
    install.remove()
    wait(lambda: server.journal()["error_code"], 120, "a reason")
    time.sleep(20)
    say("the removal waits:", server.journal()["error_code"], server.journal()["active_sandboxes"])
    command = f"pilot datacenter-remove --plan-sha256 {install.plan_sha}"
    say(server.run(f"timeout 20 {command} 2>&1", check=False).stdout.decode())
    assert len(server.out(f"ls -d {' '.join(left)}").split()) == len(left), "a damaged folder was deleted"
    say("the files are still there")

    # The way out: the owner moves the folders to another disk, and then the sandboxes can be deleted.
    server.run(f"mkdir -p /root/saved && mv {' '.join(left)} /root/saved/")
    wait(lambda: server.out("systemctl is-active paperplanes-node paperplanes-server", check=False).split() == ["active"] * 2, 120, "the runtime")
    listed = lambda: (install.runtime("GET", "/v0/sandboxes") or {}).get("items")
    wait(lambda: listed() is not None, 60, "the list of sandboxes")
    say("sandboxes after the move:", [(one["id"] == sandbox, one["state"]) for one in listed()])
    for one in listed():
        say("deleted:", install.runtime("DELETE", f"/v0/sandboxes/{one['id']}"))
    say(server.run(f"timeout 200 {command} 2>&1", check=False, limit=220).stdout.decode())
    assert server.journal()["phase"] == "removed", server.journal()["error_code"]
    check_removed(install)


def case_neighbours(lab):
    """Killed services, creates during a drain, and other software that uses the firewall."""
    install = installed(lab, kind=Own)
    server = install.server
    install.activate()
    wait(lambda: server.journal()["cutover_done"], 60, "the cutover")
    sandbox, boot = sandbox_of(install)
    first = boot()
    online = lambda: install.runtime("POST", f"/v0/sandboxes/{sandbox}/exec", {
        "argv": ["curl", "-ksS", "-o", "/dev/null", "--max-time", "10", "https://example.org/"]})["exit_code"] == 0
    assert online()
    # What `pilot status` tells the owner about sandbox internet access.
    told = lambda: [line for line in server.out("pilot status", check=False).splitlines() if "internet access" in line]
    logged = lambda words: int(server.out(f"journalctl -u pilot-datacenter-install -o cat | grep -c '{words}'", check=False))
    assert told() == [], told()
    server.run("systemctl kill --kill-whom=main --signal=KILL paperplanes-node")
    wait(lambda: server.out("systemctl is-active paperplanes-node", check=False) == "active", 60, "the node service")
    wait(lambda: (boot() or {}).get("stdout") == first["stdout"], 60, "the same sandbox after the node service was killed")
    say("the sandbox outlived its killed node service")

    server.run("ufw allow 22/tcp && ufw allow 443/tcp && ufw --force enable")
    # ufw drops all forwarded traffic. The sandbox stays closed until the owner allows it.
    say("with ufw, the sandbox is online:", online(), told())
    assert len(told()) == 1 and told()[0].endswith("sudo ufw route allow in on ppv+"), told()
    time.sleep(45)
    assert logged("The ufw firewall on this server blocks") == 1, "the reason is not logged once"
    server.run("ufw route allow in on ppv+")
    say(server.out("ufw status verbose; iptables -S ufw-user-forward").replace("\n", " | "))
    assert online(), "ufw blocks the sandbox although the owner allowed it"
    assert told() == [], told()
    check_running(install)
    server.run("apt-get update -qq && apt-get install -y docker.io", limit=400)
    wait(told, 60, "the reason why the sandbox is offline")
    assert "network changed after setup" in told()[0], told()
    # The way back that the status names.
    server.run("apt-get purge -y docker.io && ip link delete docker0", limit=200)
    wait(lambda: told() == [] and online(), 60, "internet access after Docker was removed")
    say("without Docker, the sandbox is online again")
    # Ubuntu's package does not always start Docker again after a purge.
    server.run("apt-get install -y docker.io && systemctl daemon-reload && systemctl restart docker.socket docker", limit=400)
    wait(told, 60, "the reason why the sandbox is offline")
    say("with Docker, the sandbox is online:", online(), "forward policy:", server.out("iptables -S FORWARD | head -1"))
    check_running(install)
    server.cut_power()
    server.start()
    wait(lambda: install.web("/healthz")[0] == 404, 120, "the proxy after a power cut")
    server.out("systemctl is-active docker")
    fresh, _ = sandbox_of(install)
    sandbox = fresh
    say("after a power cut with ufw and Docker, a new sandbox is online:", online())

    # Creates race the drain. Either one wins and the removal waits, or none is left behind.
    server.run("cat >/root/race.sh", data=f'''for n in $(seq 40); do curl -sS --max-time 60 -o /dev/null -w "%{{http_code}}\\n" \\
  -X POST -H "Authorization: Bearer $(cat {STATE}/runtime-admin)" -H "Idempotency-Key: race-$n" -H "Content-Type: application/json" \\
  -d '{{"profile_id": "agent"}}' http://127.0.0.1:8080/v0/sandboxes >>/root/race.log 2>&1 & sleep 0.2; done; wait'''.encode())
    for left in install.runtime("GET", "/v0/sandboxes")["items"]:
        install.runtime("DELETE", f"/v0/sandboxes/{left['id']}")
    server.run("setsid bash /root/race.sh >/dev/null 2>&1 </dev/null & sleep 1")
    install.remove()
    wait(lambda: server.journal()["error_code"] or server.journal()["phase"] == "removed", 240, "an answer")
    say("creates during the drain:", server.out("sort /root/race.log | uniq -c | xargs"), "->", server.journal()["error_code"])
    if server.journal()["phase"] != "removed":
        assert server.journal()["error_code"] == "workloads_active", server.journal()["error_code"]
        server.run("while pgrep -f '[r]ace.sh' >/dev/null; do sleep 1; done", limit=120)

        for left in install.runtime("GET", "/v0/sandboxes")["items"]:
            install.runtime("DELETE", f"/v0/sandboxes/{left['id']}")
        wait(lambda: server.journal()["phase"] == "removed", 300, "the removal")
    assert server.out("sysctl -n net.ipv4.ip_forward") == "1", "Docker lost forwarding"
    server.run("docker network inspect bridge >/dev/null && ufw status | grep -q active")
    say("Docker and ufw still work")


def check_removed(install, disk=True):
    server = install.server
    saved = server.journal()
    assert saved["kept"] == [], saved["kept"]
    assert install.web("/")[0] == 0
    left = set(server.out(FILES).splitlines()) - set(server.connected.splitlines())
    # The hosted Pilot goes after its receipt, so its own files may still be here.
    left = {line for line in left if not any(name in line for name in ("/etc/pilot", "pilot.service", "/usr/local/bin/pilot"))}
    if isinstance(install, Own):
        # This kind of install uses Ubuntu's nginx, and packages stay.
        left = {line for line in left if "nginx" not in line}
    say("left after the removal:", sorted(left)[:20])
    assert not left, sorted(left)
    if not disk:
        say("removed")
        return
    assert server.out(f"blkid -s UUID -o value {'/dev/sda' if server.sata else '/dev/nvme0n1'}") == install.plan["disk"]["filesystem_uuid"]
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


def case_plain(lab):
    """What Ubuntu changes by itself in the compared folders, on a server that never had Pilot."""
    server = Server(lab)
    server.start()
    server.run("cloud-init status --wait >/dev/null; systemctl is-system-running --wait || :", check=False, limit=180)
    every = FILES.replace("fwupd/fwupd[.]conf |", "")
    before = set(server.out(every).splitlines())
    timers = server.out("systemctl list-unit-files --type=timer --state=enabled --no-legend | cut -d' ' -f1").split()
    for timer in timers:
        done = server.run(f"systemctl start $(systemctl show -p Unit --value {timer})", check=False, limit=300)
        after = set(server.out(every).splitlines())
        say(timer, "exit", done.returncode, "| gone:", sorted(before - after), "| new:", sorted(after - before))
        before = after


def main():
    parser = argparse.ArgumentParser()
    for name in ("image", "pilot", "runtime", "release", "tools", "work"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--old-pilot", help="the released binary, for the mixed case")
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
