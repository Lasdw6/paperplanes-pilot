"""Real check rounds and a real audit outbox against a CloudWatch endpoint that is slow on purpose."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
from pathlib import Path
import tempfile
from threading import Event, Lock, Thread
import time
import unittest
from unittest.mock import Mock, patch

import aws_transport
from aws_guard import AwsGuard, GuardDenied, request_deadline
from aws_transport import AuditLogClient, GuardedTransport
from early_stack import plan_candidate
import fleet_diagnostics
from fleet_diagnostics import checks
from fleet_gate import encoded
from fleet_host import Host
import test_early_stack


ROLE = "arn:aws:iam::" + test_early_stack.ACCOUNT + ":role/fixture"
XML = 'xmlns="https://aws.test/"'


class SlowCloudWatch:
    """A keep-alive PutLogEvents endpoint. Answers can be scripted with (status, body) pairs."""

    def __init__(self, delay=0.0):
        self.delay = delay
        self.answers = []
        self.batches = []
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
                payload = json.loads(self.rfile.read(int(self.headers["content-length"])))
                time.sleep(logs.delay)
                with logs.lock:
                    status, body = logs.answers.pop(0) if logs.answers else (200, {})
                    if callable(body):
                        body = body(payload["logEvents"])
                    logs.sessions.append(self.headers["x-amz-security-token"])
                    logs.batches.append((status, body, [json.loads(item["message"]) for item in payload["logEvents"]],
                                         [item["timestamp"] for item in payload["logEvents"]]))
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                self.wfile.flush()
                # An idle connection that AWS closes without telling the client in the reply.
                self.close_connection = logs.hang_up

            def log_message(self, *_):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Reply)
        self.server.daemon_threads = True
        Thread(target=lambda: self.server.serve_forever(poll_interval=0.02), daemon=True).start()

    def connect(self, host, _port, *, tls):
        connection = HTTPConnection("127.0.0.1", self.server.server_port)
        # Keep the AWS name for the client's own comparison and dial the fixture.
        plain = connection.connect

        def dial():
            connection.host = "127.0.0.1"
            try:
                plain()
            finally:
                connection.host = host
        connection.connect = dial
        connection.host = host
        return connection

    def accepted(self):
        return [event for status, body, events, _ in self.batches if status == 200 and not body for event in events]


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

        self.client = AuditLogClient()
        self.stack.callback(self.client.close)
        for change in (patch("aws_transport.instance_credentials", side_effect=login),
                       patch("aws_transport.DeadlineConnection", side_effect=self.logs.connect),
                       patch("aws_transport.audit_log", self.client)):
            self.stack.enter_context(change)
        self.config = {"aws_guard": {"log_group": "/paperplanes/test/audit"}, "deployment": {"region": "us-east-2"}}
        self.guard = AwsGuard(self.config, self.private, "controller")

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

    def test_waiting_calls_share_one_request_and_every_record_arrives_once(self):
        self.logs.delay = 0.2
        with ThreadPoolExecutor(16) as pool:
            started = time.monotonic()
            identifiers = list(pool.map(lambda number: self.within(20, self.read_call, number), range(48)))
            elapsed = time.monotonic() - started
        accepted = self.logs.accepted()
        self.assertEqual(sorted(event["event_id"] for event in accepted), sorted(identifiers))
        self.assertEqual({event["result"] for event in accepted}, {"response"})
        self.assertLess(len(self.logs.batches), 24)
        self.assertLess(elapsed, 48 * 0.2 / 2)
        self.assertEqual((self.logs.connections, self.logins), (1, 1))
        for *_, times in self.logs.batches:
            self.assertEqual(times, sorted(times))
        self.assertEqual(self.outbox(), [])

    def test_a_call_waits_for_its_own_record(self):
        self.logs.delay = 0.3
        started = time.monotonic()
        event_id = self.within(5, self.read_call)
        self.assertGreaterEqual(time.monotonic() - started, 0.3)
        self.assertEqual([event["event_id"] for event in self.logs.accepted()], [event_id])

    def test_a_mutation_intent_is_accepted_before_aws_sees_the_call(self):
        self.logs.delay = 0.05
        with ThreadPoolExecutor(8) as pool:
            reads = [pool.submit(self.within, 20, self.read_call, number) for number in range(12)]
            with self.guard.track("ec2:CreateVpc", (), mutation=True) as event:
                intents = [item for item in self.logs.accepted() if item["event_id"] == event["event_id"]]
                self.assertEqual([(item["phase"], item["result"]) for item in intents], [("intent", "authorized")])
                self.guard.finish(event, "test-request-9999", "response")
            for item in reads:
                item.result()
        phases = [item["phase"] for item in self.logs.accepted() if item["event_id"] == event["event_id"]]
        self.assertEqual(phases, ["intent", "result"])

    def test_a_failed_batch_keeps_its_records_and_refuses_the_mutation(self):
        self.logs.answers = [(500, {})]
        first = self.read_call(1)
        self.assertEqual(len(self.outbox()), 1)
        self.logs.answers = [(500, {})]
        with self.assertRaises(GuardDenied) as refused:
            with self.guard.track("ec2:CreateVpc", (), mutation=True):
                self.fail("the call must not start without its accepted intent")
        self.assertEqual(refused.exception.code, "audit_unavailable")
        self.guard.flush()
        accepted = self.logs.accepted()
        self.assertEqual(accepted[0]["event_id"], first)
        self.assertEqual([item["result"] for item in accepted[1:]], ["authorized", "not_dispatched"])
        self.assertEqual(self.outbox(), [])

    def test_a_partly_refused_batch_quarantines_only_the_expired_record(self):
        def old(events):
            expired = sum(item["timestamp"] == 1 for item in events)
            return {"rejectedLogEventsInfo": {"tooOldLogEventEndIndex": expired}} if expired else {}

        outbox = self.private / "aws-audit-outbox"
        outbox.mkdir()
        now = int(time.time() * 1000)
        names = {}
        for number, stamp in enumerate((now, 1, now + 1)):
            event = {**self.guard.record("ec2:DescribeVpcs", "allow", result="response"), "time_ms": stamp,
                     "event_id": f"00000000-0000-4000-8000-00000000000{number}", "phase": "result"}
            names[stamp] = f"{event['event_id']}-result.json"
            (outbox / names[stamp]).write_text(encoded(event))
        # The old record is alone in its batch because CloudWatch allows 24 hours per request.
        self.logs.answers = [(200, old)] * 4
        self.guard.flush()
        self.assertEqual([len(events) for _, _, events, _ in self.logs.batches], [1, 2])
        self.assertEqual([path.name for path in (self.private / "aws-audit-dead-letter").iterdir()], [names[1]])
        self.assertEqual(self.outbox(), [])

        # A refusal inside a shared batch is resolved record by record.
        self.logs.batches.clear()
        self.logs.answers = [(200, {"rejectedLogEventsInfo": {"tooOldLogEventEndIndex": 1}}),
                             (200, {"rejectedLogEventsInfo": {"tooOldLogEventEndIndex": 1}})]
        for stamp in (now, now + 1):
            (outbox / names[stamp]).write_text(encoded(
                {**self.guard.record("ec2:DescribeVpcs", "allow", result="response"), "time_ms": stamp,
                 "event_id": names[stamp].removesuffix("-result.json"), "phase": "result"}))
        self.guard.flush()
        self.assertEqual([event["time_ms"] for event in self.logs.accepted()], [now + 1])
        self.assertEqual({path.name for path in (self.private / "aws-audit-dead-letter").iterdir()}, {names[1], names[now]})
        self.assertEqual(self.outbox(), [])

    def test_batches_respect_the_cloudwatch_limits(self):
        sent = []
        self.guard.deliver = lambda events: sent.append(events)
        outbox = self.private / "aws-audit-outbox"
        outbox.mkdir()

        def records(times):
            result = []
            for number, stamp in enumerate(times):
                event = {**self.guard.record("ec2:DescribeVpcs", "allow", result="response"), "time_ms": stamp,
                         "event_id": f"00000000-0000-4000-8000-{number:012}", "phase": "result"}
                path = outbox / f"{event['event_id']}-result.json"
                path.touch()
                result.append((path, event))
            return result

        with patch("aws_guard.AUDIT_BATCH_RECORDS", 4):
            self.guard.deliver_ready(records([5, 3, 1, 2, 4, 6]), None)
        self.assertEqual([[event["time_ms"] for event in batch] for batch in sent], [[1, 2, 3, 4], [5, 6]])
        sent.clear()
        one = len(encoded(records([1])[0][1]).encode()) + 26
        with patch("aws_guard.AUDIT_BATCH_BYTES", 2 * one):
            self.guard.deliver_ready(records([1, 2, 3]), None)
        self.assertEqual([len(batch) for batch in sent], [2, 1])
        sent.clear()
        self.guard.deliver_ready(records([1, 86_400_000, 86_400_001]), None)
        self.assertEqual([[event["time_ms"] for event in batch] for batch in sent], [[1, 86_400_000], [86_400_001]])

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
        first, second = self.logs.accepted()
        self.assertEqual(first, second)
        self.assertEqual(self.outbox(), [])

    def test_a_connection_that_aws_closed_is_replaced_once(self):
        self.logs.hang_up = True
        for number in range(3):
            self.read_call(number)
            time.sleep(0.05)
        self.assertEqual(self.logs.connections, 3)
        self.assertEqual(len(self.logs.accepted()), 3)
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
        self.assertEqual(self.logins, 3)
        self.assertEqual(self.logs.sessions, ["session-1", "session-1", "session-2", "session-3"])

    def test_an_expired_session_is_renewed_before_the_call_fails(self):
        self.logs.answers = [(400, {"__type": "ExpiredTokenException"})]
        self.read_call()
        self.assertEqual(self.logs.sessions, ["session-1", "session-2"])
        self.assertEqual(self.outbox(), [])
        self.logs.answers = [(400, {"__type": "ExpiredTokenException"})] * 2
        self.read_call()
        self.assertEqual(len(self.outbox()), 1)

    def test_a_deadline_drops_the_connection_and_keeps_the_record(self):
        self.logs.delay = 0.4
        started = time.monotonic()
        self.within(0.15, self.read_call)
        self.assertLess(time.monotonic() - started, 0.35)
        self.assertEqual(len(self.outbox()), 1)
        self.assertIsNone(self.client.connection)
        self.logs.delay = 0
        self.guard.flush()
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
            "authority": {phase: {"role_arn": ROLE, "profile": phase} for phase in ("host", "plan", "apply")}}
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
                       patch("fleet_diagnostics.early_cache", {}), patch("fleet_diagnostics.late_checks", set()),
                       patch("fleet_diagnostics.unfinished", set()), patch("fleet_diagnostics.instance_capacity_entry", None),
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
        # Pilot sends its deadline, so both kinds of round get the full diagnostics budget.
        budget = fleet_diagnostics.DIAGNOSTICS_TIMEOUT
        started = time.monotonic()
        report = checks(self.fleet, {}, candidate, deadline=started + budget - fleet_diagnostics.SOCKET_REPLY_RESERVE)
        return report, time.monotonic() - started

    def test_a_slow_manager_gets_sizes_and_a_plan_in_one_round_each(self):
        for delay in (0.35, 0.6):
            with self.subTest(delay=delay):
                fleet_diagnostics.early_cache.clear()
                self.logs.delay = delay
                self.logs.batches.clear()
                self.calls.clear()
                sizes, first = self.round()
                self.assertEqual([row for row in sizes["readiness"] if not row["ok"]], [])
                plan, second = self.round(self.candidate)
                self.assertEqual([row for row in plan["readiness"] if not row["ok"]], [])
                self.assertTrue(plan["ready"])
                print(f"CloudWatch {delay * 1000:.0f} ms: sizes {first:.1f} s, plan {second:.1f} s, "
                      f"{len(self.calls)} AWS calls, {len(self.logs.batches)} log requests")
                AwsGuard(self.fleet, self.private, "controller").flush()
                self.assertEqual(len({event["event_id"] for event in self.logs.accepted()}), len(self.calls))
                self.assertEqual(self.outbox(), [])

    outbox = SlowAuditLogTests.outbox

    def test_only_the_late_check_runs_again_and_a_plan_repeats_everything(self):
        stalled = Event()
        self.stack.callback(stalled.set)
        with (patch("fleet_diagnostics.state_backend", side_effect=lambda _: stalled.wait(5) and None) as state,
              patch("fleet_diagnostics.regional_quotas", return_value=None) as quotas):
            report = checks(self.fleet, {}, deadline=time.monotonic() + 1.5)
            self.assertEqual([row["id"] for row in report["readiness"] if not row["ok"]], ["state_backend"])
            self.assertEqual(fleet_diagnostics.late_checks, {"state_backend"})
            stalled.set()
            state.side_effect = None
            state.return_value = None
            self.assertTrue(all(row["ok"] for row in self.round()[0]["readiness"]))
            self.assertEqual((state.call_count, quotas.call_count), (2, 1))
            self.assertEqual(fleet_diagnostics.late_checks, set())
            self.assertTrue(self.round(self.candidate)[0]["ready"])
            self.assertEqual(state.call_count, 3)

    def test_a_passed_check_expires_on_its_own_clock(self):
        with patch("fleet_diagnostics.state_backend", return_value=None) as state, \
                patch("fleet_diagnostics.regional_quotas", return_value=None) as quotas:
            self.round()
            rows = fleet_diagnostics.early_cache["fixture"]
            at, row = rows["state_backend"]
            rows["state_backend"] = (at - fleet_diagnostics.EARLY_CACHE_TTL, row)
            self.round()
            self.assertEqual((state.call_count, quotas.call_count), (2, 1))

    def test_rounds_do_not_overlap(self):
        running, most = 0, 0
        count = Lock()

        def state(_):
            nonlocal running, most
            with count:
                running += 1
                most = max(most, running)
            time.sleep(0.3)
            with count:
                running -= 1

        with patch("fleet_diagnostics.state_backend", side_effect=state), ThreadPoolExecutor(3) as pool:
            reports = [item.result() for item in [pool.submit(self.round, self.candidate) for _ in range(3)]]
        self.assertEqual(most, 1)
        self.assertTrue(all(report["ready"] for report, _ in reports))

    def test_only_a_caller_without_a_deadline_gets_the_shorter_sizes_round(self):
        for extra, expected in (({}, 11), ({"deadline_ms": time.time_ns() // 1_000_000 + 29_000}, 15)):
            handler = fleet_diagnostics.Handler.__new__(fleet_diagnostics.Handler)
            handler.request, handler.wfile = Mock(), io.BytesIO()
            handler.rfile = io.BytesIO(encoded({"op": "fleet.capabilities.v1", "params": {}} | extra).encode())
            started = time.monotonic()
            with (patch("fleet_diagnostics.read", return_value={}), patch("fleet_diagnostics.protected", return_value="{}"),
                  patch("fleet_diagnostics.checks", return_value={}) as run):
                handler.handle()
            self.assertAlmostEqual(run.call_args.kwargs["deadline"] - started,
                                   expected - fleet_diagnostics.SOCKET_REPLY_RESERVE, delta=0.5)

    def test_a_round_that_cannot_start_in_time_reports_every_check_as_late(self):
        with fleet_diagnostics.round_lock:
            started = time.monotonic()
            report = checks(self.fleet, {}, self.candidate, deadline=started + 0.2)
            self.assertLess(time.monotonic() - started, 1)
        self.assertFalse(report["ready"])
        self.assertTrue(all("timed out" in row["detail"] for row in report["readiness"] if row["id"] == "state_backend"))


if __name__ == "__main__":
    unittest.main()
