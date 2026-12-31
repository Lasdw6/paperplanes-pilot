"""Real check rounds and a real audit outbox against a CloudWatch endpoint that is slow on purpose.

The tests use only names that alpha.15 has too, so the same file shows the old faults on the old code.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import socket
import tempfile
from threading import Event, Lock, Thread
import time
import unittest
from unittest.mock import Mock, patch

import aws_transport
from aws_guard import AwsGuard, GuardDenied, request_deadline
from aws_transport import GuardedTransport
from early_stack import plan_candidate
import fleet_diagnostics
from fleet_diagnostics import checks
from fleet_gate import encoded
from fleet_host import Host
import test_early_stack


ROLE = "arn:aws:iam::" + test_early_stack.ACCOUNT + ":role/fixture"
XML = 'xmlns="https://aws.test/"'
DAY = 24 * 60 * 60 * 1000


class SlowCloudWatch:
    """A keep-alive PutLogEvents endpoint that refuses old and early records with the documented indexes."""

    def __init__(self):
        self.delay = 0.0
        self.trickle = 0.0
        self.answers = []
        self.requests = []
        self.accepted = []
        self.connections = 0
        self.hang_up = False
        self.sessions = []
        self.lock = Lock()
        logs = self

        class Reply(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self):
                super().setup()
                with logs.lock:
                    logs.connections += 1

            def do_POST(self):
                events = json.loads(self.rfile.read(int(self.headers["content-length"])))["logEvents"]
                time.sleep(logs.delay)
                with logs.lock:
                    logs.sessions.append(self.headers["x-amz-security-token"])
                    status, body = logs.answers.pop(0) if logs.answers else (200, None)
                    if body is None:
                        body = logs.store(events)
                    logs.requests.append([json.loads(item["message"]) for item in events])
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("content-length", str(len(data) + (1000 if logs.trickle else 0)))
                self.end_headers()
                try:
                    if logs.trickle:
                        until = time.monotonic() + logs.trickle
                        while time.monotonic() < until:
                            self.wfile.write(b" ")
                            self.wfile.flush()
                            time.sleep(0.05)
                        self.close_connection = True
                        return
                    self.wfile.write(data)
                    self.wfile.flush()
                except OSError:
                    self.close_connection = True
                # An idle connection that AWS closes without telling the client in the reply.
                self.close_connection = self.close_connection or logs.hang_up

            def log_message(self, *_):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Reply)
        self.server.daemon_threads = True
        Thread(target=lambda: self.server.serve_forever(poll_interval=0.02), daemon=True).start()

    def store(self, events):
        now = time.time() * 1000
        times = [item["timestamp"] for item in events]
        assert times == sorted(times) and times[-1] - times[0] < DAY
        start = sum(stamp < now - 14 * DAY for stamp in times)
        end = sum(stamp <= now + 2 * 60 * 60 * 1000 for stamp in times)
        self.accepted.extend(json.loads(item["message"]) for item in events[start:end])
        rejected = ({"tooOldLogEventEndIndex": start} if start else {}) | ({"tooNewLogEventStartIndex": end} if end < len(times) else {})
        return {"rejectedLogEventsInfo": rejected} if rejected else {}

    def connect(self, host, *_args, **_options):
        connection = HTTPConnection("127.0.0.1", self.server.server_port, timeout=35)
        dial = connection.connect

        def connect():
            # Keep the AWS name for the client's own comparison and dial the fixture.
            connection.host = "127.0.0.1"
            try:
                dial()
            finally:
                connection.host = host
        connection.connect = connect
        connection.host = host
        return connection


class SlowAuditLogTests(unittest.TestCase):
    def setUp(self):
        self.stack = self.enterContext(ExitStack())
        self.private = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.logs = SlowCloudWatch()
        self.stack.callback(self.logs.server.server_close)
        self.stack.callback(self.logs.server.shutdown)
        self.lifetime = timedelta(hours=6)
        self.logins = 0

        def login():
            self.logins += 1
            return {"AccessKeyId": "test", "SecretAccessKey": "test", "SessionToken": f"session-{self.logins}",
                    "Expiration": (datetime.now(timezone.utc) + self.lifetime).strftime("%Y-%m-%dT%H:%M:%SZ")}

        for change in (patch("aws_transport.instance_credentials", side_effect=login),
                       patch("aws_transport.DeadlineConnection", side_effect=self.logs.connect),
                       patch("aws_transport.HTTPSConnection", side_effect=self.logs.connect)):
            self.stack.enter_context(change)
        self.client = getattr(aws_transport, "audit_log", None)
        if self.client:
            # One client serves the whole process. Start and end each test without its connection and session.
            self.forget()
            self.stack.callback(self.forget)
        self.config = {"aws_guard": {"log_group": "/paperplanes/test/audit"}, "deployment": {"region": "us-east-2"}}
        self.guard = AwsGuard(self.config, self.private, "controller")

    def forget(self):
        self.client.close()
        self.client.credentials = None

    def outbox(self):
        return sorted(path.name for path in (self.private / "aws-audit-outbox").glob("*.json"))

    def read_call(self, number=0, upstream=0.0):
        with self.guard.track("ec2:DescribeVpcs", (), mutation=False) as event:
            time.sleep(upstream)
            self.guard.finish(event, f"test-request-{number:04}", "response")
        return event["event_id"]

    def within(self, seconds, call, *args):
        token = request_deadline.set(time.monotonic() + seconds)
        try:
            return call(*args)
        finally:
            request_deadline.reset(token)

    def aws_read(self, answer=(200, {"x-amzn-requestid": "test-request-0001"}, b"data")):
        """One read through the product's own transport. Only AWS itself is a fixture."""
        config = self.config | {"deployment": {"region": "us-east-2", "account_id": "123456789012"}}
        transport = GuardedTransport(config, self.private, "host", "controller", "test", upstream=lambda *_: answer)
        return transport.forward("ec2", "DescribeVpcs", {}, "POST", "/", {}, b"")

    def save(self, stamp, number, *, name=None, text=None):
        outbox = self.private / "aws-audit-outbox"
        outbox.mkdir(exist_ok=True)
        event = {**self.guard.record("ec2:DescribeVpcs", "allow", result="response"), "time_ms": stamp,
                 "event_id": f"00000000-0000-4000-8000-{number:012}", "phase": "result"}
        path = outbox / (name or f"{event['event_id']}-result.json")
        path.write_text(encoded(event) if text is None else text)
        return path

    def dead_letters(self):
        folder = self.private / "aws-audit-dead-letter"
        return sorted(path.name for path in folder.iterdir()) if folder.exists() else []

    def test_waiting_calls_share_requests_and_every_record_arrives_once(self):
        self.logs.delay = 0.2
        with ThreadPoolExecutor(16) as pool:
            started = time.monotonic()
            identifiers = list(pool.map(lambda number: self.within(20, self.read_call, number), range(48)))
            elapsed = time.monotonic() - started
        self.assertEqual(sorted(event["event_id"] for event in self.logs.accepted), sorted(identifiers))
        self.assertEqual({event["result"] for event in self.logs.accepted}, {"response"})
        self.assertLess(elapsed, 48 * 0.2 / 2)
        self.assertEqual((self.logs.connections, self.logins), (1, 1))
        self.assertEqual(self.outbox(), [])

    def test_two_controllers_share_the_outbox(self):
        self.logs.delay = 0.05
        guards = [AwsGuard(self.config, self.private, caller) for caller in ("controller", "gate")]

        def call(number):
            with guards[number % 2].track("ec2:DescribeVpcs", (), mutation=False) as event:
                guards[number % 2].finish(event, f"test-request-{number:04}", "response")
            self.assertIn(event["event_id"], [item["event_id"] for item in self.logs.accepted])
            return event["event_id"]

        with ThreadPoolExecutor(8) as pool:
            identifiers = list(pool.map(lambda number: self.within(20, call, number), range(24)))
        self.assertEqual(sorted(event["event_id"] for event in self.logs.accepted), sorted(identifiers))

    def test_a_read_fails_without_its_own_accepted_record(self):
        self.assertEqual(self.aws_read()[2], b"data")
        self.logs.answers = [(500, {})] * 10
        with self.assertRaises(GuardDenied) as refused:
            self.aws_read()
        self.assertEqual(refused.exception.code, "audit_unavailable")
        self.assertEqual(len(self.outbox()), 1)
        self.logs.answers = []
        self.guard.flush()
        self.assertEqual(self.outbox(), [])
        self.assertEqual(len(self.logs.accepted), 2)

    def test_a_read_fails_when_its_record_becomes_a_dead_letter(self):
        self.logs.answers = [(200, {"rejectedLogEventsInfo": {"tooOldLogEventEndIndex": 1}})]
        with self.assertRaises(GuardDenied):
            self.aws_read()
        self.assertEqual(len(self.dead_letters()), 1)

    def test_a_short_cloudwatch_failure_does_not_fail_a_read(self):
        self.logs.answers = [(500, {})]
        self.assertEqual(self.aws_read()[2], b"data")
        self.assertEqual(len(self.logs.accepted), 1)

    def test_a_read_out_of_time_reports_a_timeout(self):
        self.logs.delay = 0.4
        started = time.monotonic()
        with self.assertRaises(TimeoutError):
            self.within(0.15, self.aws_read)
        self.assertLess(time.monotonic() - started, 0.6)
        self.assertEqual(len(self.outbox()), 1)

    def test_a_mutation_intent_is_accepted_before_aws_sees_the_call(self):
        self.logs.delay = 0.05
        with ThreadPoolExecutor(8) as pool:
            reads = [pool.submit(self.within, 20, self.read_call, number) for number in range(12)]
            with self.guard.track("ec2:CreateVpc", (), mutation=True) as event:
                intents = [item for item in self.logs.accepted if item["event_id"] == event["event_id"]]
                self.assertEqual([(item["phase"], item["result"]) for item in intents], [("intent", "authorized")])
                self.guard.finish(event, "test-request-9999", "response")
            for item in reads:
                item.result()
        phases = [item["phase"] for item in self.logs.accepted if item["event_id"] == event["event_id"]]
        self.assertEqual(phases, ["intent", "result"])

    def test_a_failed_request_refuses_a_change_and_keeps_every_record(self):
        self.logs.answers = [(500, {})] * 2
        self.read_call(1)
        with self.assertRaises(GuardDenied) as refused:
            with self.guard.track("ec2:CreateVpc", (), mutation=True):
                self.fail("the call must not start without its accepted intent")
        self.assertEqual(refused.exception.code, "audit_unavailable")
        self.guard.flush()
        self.assertEqual(sorted(item["result"] for item in self.logs.accepted), ["authorized", "not_dispatched", "response"])
        self.assertEqual(self.outbox(), [])

    def test_a_change_that_happened_returns_its_answer(self):
        with self.guard.track("ec2:CreateVpc", (), mutation=True) as event:
            self.logs.answers = [(500, {})]
            self.guard.finish(event, "test-request-0001", "response")
        self.assertEqual(len(self.outbox()), 1)

    def test_old_early_and_damaged_records_do_not_hold_back_or_repeat_the_others(self):
        now = int(time.time() * 1000)
        old = self.save(now - 14 * DAY - 500, 9)
        healthy = [self.save(now - 14 * DAY + 60_000 + number, number) for number in (3, 1)]
        self.save(now, 4)
        early = self.save(now + 3 * 60 * 60 * 1000, 0)
        damaged = self.save(now, 2, text="{not json")
        renamed = self.save(now, 5, name="00000000-0000-4000-8000-000000000000-denial.json")
        for _ in range(3):
            try:
                self.guard.flush()
            except GuardDenied:
                pass
        numbers = [int(event["event_id"][-12:]) for event in self.logs.accepted]
        self.assertEqual(sorted(numbers), [1, 3, 4])
        self.assertEqual(self.dead_letters(), sorted(path.name for path in (old, damaged, renamed)))
        self.assertEqual(self.outbox(), [early.name])
        self.assertFalse(any(path.exists() for path in healthy))
        # The early record blocks nobody, and leaves as soon as CloudWatch takes it.
        self.assertEqual(self.aws_read()[2], b"data")

    def test_the_undocumented_expired_index_never_loses_a_record(self):
        now = int(time.time() * 1000)
        paths = [self.save(now + number, number) for number in range(3)]
        # Whether index 1 itself expired is not documented. The client asks about that record alone.
        self.logs.answers = [(200, {"rejectedLogEventsInfo": {"expiredLogEventEndIndex": 1}})]
        self.guard.flush()
        self.assertEqual([[int(event["event_id"][-1]) for event in request] for request in self.logs.requests], [[0, 1, 2], [1]])
        self.assertEqual(self.dead_letters(), [paths[0].name])
        self.assertEqual(self.outbox(), [])
        self.logs.requests.clear()
        paths = [self.save(now + number, number) for number in (4, 5)]
        self.logs.answers = [(200, {"rejectedLogEventsInfo": {"tooOldLogEventEndIndex": 0}})] * 2
        self.guard.flush()
        self.assertEqual([[int(event["event_id"][-1]) for event in request] for request in self.logs.requests], [[4, 5], [4]])
        self.assertEqual(len(self.dead_letters()), 2)

    def test_one_invalid_record_does_not_block_a_request(self):
        now = int(time.time() * 1000)
        paths = [self.save(now + number, number) for number in range(3)]
        invalid = (400, {"__type": "InvalidParameterException"})
        self.logs.answers = [invalid, (200, None), invalid, (200, None)]
        self.guard.flush()
        self.assertEqual([int(event["event_id"][-1]) for event in self.logs.accepted], [0, 2])
        self.assertEqual(self.outbox(), [paths[1].name])

    def test_requests_respect_the_cloudwatch_limits(self):
        def sizes():
            return [len(request) for request in self.logs.requests]

        now = int(time.time() * 1000)
        with patch("aws_guard.AUDIT_BATCH_RECORDS", 4):
            for number in range(6):
                self.save(now - number, number)
            self.guard.flush()
        self.assertEqual(sizes(), [4, 2])
        self.logs.requests.clear()
        one = len(self.save(now, 0).read_bytes()) + 26
        with patch("aws_guard.AUDIT_BATCH_BYTES", 2 * one):
            for number in (1, 2):
                self.save(now, number)
            self.guard.flush()
        self.assertEqual(sizes(), [2, 1])
        self.logs.requests.clear()
        for number, stamp in enumerate((now - DAY, now - 1, now)):
            self.save(stamp, number)
        self.guard.flush()
        self.assertEqual(sizes(), [2, 1])

    def test_a_crash_after_delivery_replays_the_same_event(self):
        unlink = Path.unlink

        def crash(path, missing_ok=False):
            if path.name.endswith("-result.json"):
                raise SystemExit("simulated crash after CloudWatch accepted the record")
            unlink(path, missing_ok=missing_ok)

        with patch.object(Path, "unlink", crash), self.assertRaises(SystemExit):
            self.read_call()
        self.assertEqual(len(self.outbox()), 1)
        AwsGuard(self.config, self.private, "controller").flush()
        first, second = self.logs.accepted
        self.assertEqual(first, second)
        self.assertEqual(self.outbox(), [])

    def test_a_reply_that_trickles_cannot_hold_the_outbox(self):
        self.logs.trickle = 4
        with patch("aws_guard.AUDIT_DELIVERY_SECONDS", 0.3, create=True):
            started = time.monotonic()
            self.read_call()
            self.assertLess(time.monotonic() - started, 1.5)
            self.assertEqual(len(self.outbox()), 1)
        self.logs.trickle = 0
        self.guard.flush()
        self.assertEqual(self.outbox(), [])

    def test_replay_survives_an_error_from_the_disk(self):
        class Stop(BaseException):
            pass

        with patch.object(self.guard, "flush", side_effect=[OSError("disk full"), Stop()]) as flush, \
                patch("aws_guard.time.sleep"), self.assertRaises(Stop):
            self.guard.replay()
        self.assertEqual(flush.call_count, 2)

    def test_a_connection_that_aws_closed_is_replaced(self):
        self.logs.hang_up = True
        for number in range(3):
            self.read_call(number)
            time.sleep(0.05)
        self.assertEqual(self.logs.connections, 3)
        self.assertEqual(len(self.logs.accepted), 3)
        self.assertEqual(self.outbox(), [])

    def test_idle_connections_and_old_sessions_are_not_reused(self):
        self.read_call(1)
        self.client.used_at -= aws_transport.AUDIT_IDLE_SECONDS + 1
        self.read_call(2)
        self.assertEqual((self.logs.connections, self.logins), (2, 1))
        # Inside the safety margin the client asks for a new session every time.
        self.lifetime = timedelta(seconds=60)
        self.client.credentials_until = 0
        self.read_call(3)
        self.read_call(4)
        self.assertEqual(self.logs.sessions, ["session-1", "session-1", "session-2", "session-3"])

    def test_an_expired_session_is_renewed_before_the_call_fails(self):
        self.logs.answers = [(400, {"__type": "ExpiredTokenException"})]
        self.read_call()
        self.assertEqual(self.logs.sessions, ["session-1", "session-2"])
        self.assertEqual(self.outbox(), [])


class SlowManagerRoundTests(unittest.TestCase):
    """The checks, the guard, the outbox and the sender are the product's own. AWS answers in 150 ms."""

    setUp_audit = SlowAuditLogTests.setUp

    def setUp(self):
        self.setUp_audit()
        fixture = test_early_stack.EarlyStackTests()
        fixture.setUp()
        self.fleet = fixture.config | {
            "test_runtime_key_parameter": "/isolated/key", "aws_transport": {"host": [], "plan": [], "apply": []},
            "stack_arn": "fixture", "authority": {phase: {"role_arn": ROLE, "profile": phase} for phase in ("host", "plan", "apply")}}
        self.fleet["aws_guard"] = self.fleet["aws_guard"] | {"log_group": "/paperplanes/test/audit"}
        self.fleet["deployment"] = self.fleet["deployment"] | {
            "name": "fixture", "owner": "fixture", "state": {"bucket": "fixed-state", "key": "fleet/state", "use_lockfile": True}}
        self.zones = [test_early_stack.REGION + "a"]
        self.candidate = plan_candidate(fixture.revision["host"], {"mode": "private", "domain": fixture.config["early_stack"]["hostname"]})
        self.candidate["availability_zones"] = self.zones
        self.candidate["purchase"] = "on-demand"
        self.calls = []
        self.busy = Lock()
        for change in (patch.dict(GuardedTransport.__init__.__kwdefaults__, upstream=self.aws, credential_source=dict),
                       patch.object(GuardedTransport, "authorize", return_value=None),
                       patch("fleet_diagnostics.early_cache", {}, create=True), patch("fleet_diagnostics.instance_capacity_entry", None),
                       patch("fleet_diagnostics.STATE", self.private.parent / "absent"),
                       patch("fleet_diagnostics.Gate", side_effect=self.gate), patch("fleet_diagnostics.Host", side_effect=self.host),
                       patch("fleet_diagnostics.terraform", side_effect=lambda: time.sleep(0.2)),
                       patch("fleet_diagnostics.approval_gate", return_value=None), patch("fleet_diagnostics.trust", return_value=None)):
            self.stack.enter_context(change)

    def aws(self, service, _region, _credentials, method, target, _headers, body):
        time.sleep(0.15)
        text = body.decode()
        with self.busy:
            self.calls.append((service, method, target, text[:80]))
        ok = {"x-amzn-requestid": "test-request-0001"}
        if service == "sts":
            until = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
            return 200, ok, (f"<R {XML}><Credentials><AccessKeyId>a</AccessKeyId><SecretAccessKey>b</SecretAccessKey>"
                             f"<SessionToken>c</SessionToken><Expiration>{until}</Expiration></Credentials></R>").encode()
        if service == "servicequotas":
            return 200, ok, b'{"Quota":{"Value":100}}'
        if service == "s3":
            bucket = "arn:aws:s3:::fixed-state"
            documents = {
                "versioning": f"<V {XML}><Status>Enabled</Status></V>",
                "encryption": f"<E {XML}><Rule/></E>",
                "publicAccessBlock": f"<P {XML}>" + "".join(f"<{name}>true</{name}>" for name in (
                    "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")) + "</P>",
                "policy": json.dumps({"Statement": [{"Effect": "Deny", "Principal": "*", "Action": "s3:*",
                    "Condition": {"Bool": {"aws:SecureTransport": "false"}}, "Resource": [bucket, bucket + "/*"]}]}),
                "list-type": f"<ListBucketResult {XML}><IsTruncated>false</IsTruncated></ListBucketResult>",
            }
            document = next((value for name, value in documents.items() if "?" + name in target), "")
            return 200, ok | {"x-amz-version-id": "v1", "content-length": str(len(document))}, document.encode()
        operation = next(part.removeprefix("Action=") for part in text.split("&") if part.startswith("Action="))
        empty = "".join(f"<{name}/>" for name in ("vpcSet", "internetGatewaySet", "addressesSet", "subnetSet", "natGatewaySet"))
        return 200, ok, f"<{operation}Response {XML}>{empty}</{operation}Response>".encode()

    def gate(self, config, **_):
        def check_iam():
            for phase in ("plan", "apply"):
                transport = AwsGuard(config, self.private, "controller").transport(phase)
                transport.forward("sts", "GetCallerIdentity", transport.role_credentials(), "POST", "/", {}, b"")
            transport.forward("ec2", "CreateVpc", transport.role_credentials(), "POST", "/", {}, b"Action=CreateVpc", mutation=False)
        return Mock(current=None, check_iam=check_iam, config=config)

    def host(self, gate, _config, **_):
        host = Host.__new__(Host)
        host.gate, host.config, host.deployment = gate, {"profile": "host"}, gate["deployment"]
        host.account, host.region = host.deployment["account_id"], host.deployment["region"]
        host.name = host.deployment["name"]
        host.audit_guard = AwsGuard(gate, self.private, "controller")
        kind = host.deployment.get("instance_type", "c8i.2xlarge")
        answers = {
            "describe-availability-zones": {"AvailabilityZones": [{"ZoneName": zone} for zone in self.zones]},
            "describe-instance-type-offerings": {"InstanceTypeOfferings": [{"InstanceType": kind, "Location": zone} for zone in self.zones]},
            "describe-instance-types": {"InstanceTypes": [{"InstanceType": kind, "SupportedUsageClasses": ["on-demand", "spot"],
                                                           "VCpuInfo": {"DefaultVCpus": 8}}]},
            "describe-instances": {"Reservations": []},
        }

        def command(service, operation, *_args):
            transport = host.audit_guard.transport("host")
            transport.forward(service, "Describe" + operation, transport.role_credentials(), "POST", "/", {}, b"Action=" + operation.encode())
            return answers[operation]

        host.aws = command
        transport = host.audit_guard.transport("host")
        transport.forward("sts", "GetCallerIdentity", transport.role_credentials(), "POST", "/", {}, b"")
        return host

    def round(self, candidate=None):
        budget = fleet_diagnostics.CAPABILITIES_TIMEOUT if candidate is None else fleet_diagnostics.DIAGNOSTICS_TIMEOUT
        report = checks(self.fleet, {}, candidate, deadline=time.monotonic() + budget - fleet_diagnostics.SOCKET_REPLY_RESERVE)
        return [row["id"] for row in report["readiness"] if not row["ok"]]

    outbox = SlowAuditLogTests.outbox
    forget = SlowAuditLogTests.forget

    def sizes_then_plan(self, delay):
        self.logs.delay = delay
        self.assertEqual(self.round(), [])
        self.assertEqual(self.round(self.candidate), [])
        reads = {event["event_id"] for event in self.logs.accepted if event["phase"] == "result"}
        self.assertEqual(len(reads), len(self.calls))
        self.assertEqual(self.outbox(), [])

    def test_sizes_and_a_plan_in_one_round_each_at_350_ms(self):
        self.sizes_then_plan(0.35)

    def test_sizes_and_a_plan_in_one_round_each_at_600_ms(self):
        self.sizes_then_plan(0.6)

    def test_every_round_uses_the_current_deployment(self):
        self.assertEqual(self.round(), [])
        self.fleet["deployment"] = self.fleet["deployment"] | {"state": {"bucket": "other-state", "key": "fleet/state", "use_lockfile": True}}
        self.assertEqual(self.round(), ["state_backend"])

    def test_a_round_waits_for_requests_the_earlier_one_left_behind(self):
        release, running, together = Event(), [], []
        lock = Lock()
        self.stack.callback(release.set)
        forward = GuardedTransport.forward

        def slow(transport, service, operation, *args, **options):
            late = service == "s3" and not release.is_set()
            with lock:
                running.append(late)
                together.append(any(running) and not all(running))
            try:
                if late:
                    # A request that notices the deadline only after its caller has answered.
                    release.wait(5)
                    raise TimeoutError
                return forward(transport, service, operation, *args, **options)
            finally:
                with lock:
                    running.remove(late)

        with patch.object(GuardedTransport, "forward", slow):
            report = checks(self.fleet, {}, deadline=time.monotonic() + 1.5)
            self.assertIn("state_backend", [row["id"] for row in report["readiness"] if not row["ok"]])
            together.clear()
            before = len(self.calls)
            report = checks(self.fleet, {}, self.candidate, deadline=time.monotonic() + 0.5)
            self.assertEqual(len(self.calls), before)
            self.assertFalse(report["ready"])
            self.assertFalse([row for row in report["readiness"] if row["ok"] and not row["id"].startswith("quota:")])
            release.set()
            self.assertEqual(self.round(self.candidate), [])
        self.assertFalse(any(together))

    def test_two_requests_to_the_service_run_one_after_the_other(self):
        folder = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        (folder / "inbox").mkdir()
        spans = []

        def fake(*_args, **_options):
            started = time.monotonic()
            time.sleep(0.3)
            spans.append((started, time.monotonic()))
            return {"ready": True}

        def ask(_):
            for _ in range(100):
                try:
                    client = socket.socket(socket.AF_UNIX)
                    client.connect(str(folder / "diagnostics.sock"))
                    break
                except OSError:
                    time.sleep(0.02)
            with client:
                client.sendall(encoded({"op": "fleet.capabilities.v1", "params": {}}).encode() + b"\n")
                return json.loads(client.makefile().read())

        with (patch("fleet_diagnostics.STATE", folder), patch("fleet_diagnostics.checks", side_effect=fake),
              patch("fleet_diagnostics.read", return_value={"early_stack": True}), patch("fleet_diagnostics.protected", return_value="{}"),
              patch("fleet_diagnostics.os.chown"), ThreadPoolExecutor(2) as pool):
            Thread(target=fleet_diagnostics.serve, daemon=True).start()
            self.assertEqual(list(pool.map(ask, range(2))), [{"ready": True}] * 2)
        ordered = sorted(spans)
        self.assertTrue(all(first[1] <= second[0] for first, second in zip(ordered, ordered[1:])))


if __name__ == "__main__":
    unittest.main()
