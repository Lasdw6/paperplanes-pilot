"""Use the AWS plugin for framing, with local control and data endpoints."""
import contextlib
from http.client import HTTPException, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import select
import signal
import subprocess
import sys
import threading
from urllib.parse import urlsplit

from aws_guard import GuardDenied
from aws_transport import GuardedTransport, guarded_environment, isolated_command
from early_stack import active
from fleet_gate import CONFIG, STATE, read


def request_session(transport, operation, parameters):
    status, _, data = transport.dispatch("ssm", "POST", "/", {"x-amz-target": f"AmazonSSM.{operation}",
        "content-type": "application/x-amz-json-1.1"}, json.dumps(parameters).encode())
    if status != 200:
        raise OSError(f"AWS did not accept SSM {operation}")
    return json.loads(data or "{}")


def relay_bytes(left, right):
    while True:
        available, _, _ = select.select([left, right], [], [], 300)
        if not available:
            return
        for source in available:
            destination = right if source is left else left
            data = source.recv(65536)
            if not data:
                return
            destination.sendall(data)
        while right.pending():
            left.sendall(right.recv(65536))


@contextlib.contextmanager
def guarded_stream(guard, region, session):
    url = urlsplit(session["StreamUrl"])
    session_id = session["SessionId"]
    valid_id = re.fullmatch(r"[a-zA-Z0-9+=,.@_-]{1,96}", session_id)
    if (not valid_id or url.scheme != "wss" or url.netloc != f"ssmmessages.{region}.amazonaws.com"
            or url.path != "/v1/data-channel/" + session_id or url.fragment):
        guard.audit("ssmmessages:OpenDataChannel", "deny", error="resource")
        raise GuardDenied("resource", "SSM returned an unexpected data channel.")
    local_path = "/" + secrets.token_urlsafe(32)
    opened = threading.Event()
    lock = threading.Lock()

    class Relay(BaseHTTPRequestHandler):
        def log_message(self, *_arguments):
            return

        def do_GET(self):
            with lock:
                if self.path != local_path or self.headers.get("Upgrade", "").lower() != "websocket" or opened.is_set():
                    self.send_error(403)
                    return
                opened.set()
            headers = {name: value for name, value in self.headers.items()
                       if name.lower().startswith("sec-websocket-") or name.lower() in {"upgrade", "connection"}}
            connection = HTTPSConnection(url.hostname, timeout=20)
            try:
                target = url.path + ("?" + url.query if url.query else "")
                try:
                    with guard.track("ssmmessages:OpenDataChannel", [session_id], mutation=True) as event:
                        try:
                            connection.request("GET", target, headers=headers)
                            response = connection.getresponse()
                        except (OSError, HTTPException):
                            guard.finish(event, None, "transport_error")
                            raise
                        request_id = response.getheader("x-amzn-requestid") or response.getheader("x-amz-request-id")
                        if request_id and not re.fullmatch(r"[a-zA-Z0-9-]{12,64}", request_id):
                            request_id = None
                        guard.finish(event, request_id, "response" if response.status == 101 else "error")
                except GuardDenied:
                    self.send_error(503)
                    return
                if response.status != 101:
                    self.send_error(502)
                    return
                self.send_response_only(101)
                for name, value in response.getheaders():
                    if name.lower().startswith("sec-websocket-") or name.lower() in {"upgrade", "connection"}:
                        self.send_header(name, value)
                self.end_headers()
                relay_bytes(self.connection, connection.sock)
            finally:
                connection.close()

    with ThreadingHTTPServer(("127.0.0.1", 0), Relay) as server:
        worker = threading.Thread(target=lambda: server.serve_forever(poll_interval=0.05), daemon=True)
        worker.start()
        try:
            yield f"ws://127.0.0.1:{server.server_port}{local_path}"
        finally:
            server.shutdown()
            worker.join()


def proxy_interrupted(signum, _frame):
    raise SystemExit(128 + signum)


def main(instance):
    # OpenSSH sends SIGHUP to ProxyCommand when the SSH connection ends.
    signal.signal(signal.SIGHUP, proxy_interrupted)
    signal.signal(signal.SIGTERM, proxy_interrupted)
    private = STATE / "private"
    config = active(read(CONFIG), private)
    caller = os.environ.get("PPR_FLEET_CALLER", "controller")
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "AWS_PROFILE": "host", "AWS_PAGER": ""}
    transport = GuardedTransport(config, private, "host", caller, "ppr-ssh")
    request = {"Target": instance, "DocumentName": "AWS-StartSSHSession", "Parameters": {"portNumber": ["22"]}}
    session = request_session(transport, "StartSession", request)
    transport.ssm_session = session["SessionId"]
    try:
        with guarded_stream(transport.guard, transport.region, session) as stream:
            with guarded_environment(config, private, env, caller, transport) as scoped:
                response_var = "AWS_SSM_START_SESSION_RESPONSE"
                scoped[response_var] = json.dumps({**session, "StreamUrl": stream})
                scoped["AWS_SSM_PLUGIN_ADDITIONAL_STREAM_HOSTS"] = "127.0.0.1"
                command = isolated_command(["session-manager-plugin", response_var, transport.region, "StartSession", "host",
                                            json.dumps(request), scoped["AWS_ENDPOINT_URL_SSM"]])
                return subprocess.run(command, env=scoped, check=False).returncode
    finally:
        try:
            request_session(transport, "TerminateSession", {"SessionId": transport.ssm_session})
        except OSError:
            pass  # The plugin can finish the same pinned session before the wrapper closes it.


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1]))
    except (GuardDenied, OSError, KeyError, ValueError):
        raise SystemExit("The guarded SSH session could not be opened.")
