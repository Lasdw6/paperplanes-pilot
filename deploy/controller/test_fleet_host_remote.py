import base64
import importlib.util
import io
import json
import os
import socket
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError

from contextlib import redirect_stdout

import fleet_host_remote

class FleetHostRemoteTests(unittest.TestCase):
    @unittest.skipUnless(os.environ.get('PPR_TEST_BACKUP_MANAGEMENT_URL'), 'requires the pinned runtime management listener')
    def test_backup_probe_uses_the_real_hosted_management_listener(self):
        expected = os.environ.get('PPR_TEST_BACKUP_EXPECTED', 'not_checked')
        with tempfile.TemporaryDirectory() as scratch:
            lifecycle = Path(scratch) / 'lifecycle'
            lifecycle.write_text(os.environ['PPR_TEST_BACKUP_MANAGEMENT_TOKEN'])
            with patch.multiple(fleet_host_remote, LIFECYCLE=lifecycle,
                                HOSTED_MANAGEMENT=os.environ['PPR_TEST_BACKUP_MANAGEMENT_URL']):
                result = fleet_host_remote.backup_probe()
                reason = os.environ.get('PPR_TEST_BACKUP_EXPECTED_REASON', 'not_configured')
                self.assertEqual(result, {'backup_check': expected, **({'backup_reason': reason} if expected == 'failed' else {})})


    def test_backup_probe_reports_old_busy_and_failed_runtimes_without_claiming_success(self):
        for capabilities, payload, expected in (
            ([], {"status": "passed"}, {"backup_check": "not_checked"}),
            (["backup_self_test"], {"status": "busy"}, {"backup_check": "not_checked"}),
            (["backup_self_test"], {"status": "failed", "reason": "busy"}, {"backup_check": "not_checked"}),
            (["backup_self_test"], {"status": "failed", "reason": "access_denied"},
             {"backup_check": "failed", "backup_reason": "access_denied"}),
        ):
            with self.subTest(payload=payload, capabilities=capabilities), tempfile.TemporaryDirectory() as scratch:
                token = Path(scratch) / "lifecycle"
                token.write_text("fixture-token")
                with patch.object(fleet_host_remote, "LIFECYCLE", token), patch.object(fleet_host_remote, "build_opener") as factory:
                    step = factory.return_value
                    step.open.side_effect = [io.BytesIO(json.dumps({"capabilities": capabilities}).encode()),
                                             io.BytesIO(json.dumps(payload).encode())]
                    self.assertEqual(fleet_host_remote.backup_probe(), expected)
                    self.assertEqual(step.open.call_count, 2 if capabilities else 1)

    def sleep_probe(self, answers, settings=None):
        """Runs the server's check. Only the two network services are replaced: the instance's role and S3."""
        sent = []

        def answer(request, timeout):
            if "169.254.169.254" in request.full_url:
                path = request.full_url.partition("169.254.169.254")[2]
                return io.BytesIO({"/latest/api/token": b"token", "/latest/meta-data/iam/security-credentials/": b"host-role"}.get(
                    path, json.dumps({"AccessKeyId": "AKIDEXAMPLE", "SecretAccessKey": "secret", "Token": "session"}).encode()))
            sent.append(request)
            result = answers[request.get_method()]
            if isinstance(result, Exception):
                raise result
            code, text = result
            if code == 200:
                return io.BytesIO(b"")
            raise HTTPError(request.full_url, code, "refused", {}, io.BytesIO(text.encode()))

        with tempfile.TemporaryDirectory() as scratch:
            path = Path(scratch) / "pilot-backup.env"
            path.write_text(settings or "PP_BACKUP_BUCKET=sandbox-fixture\nPP_BACKUP_REGION=us-east-2\n"
                            "PP_BACKUP_HOSTED_ACCOUNT=test-account\nPP_BACKUP_PREFIX=paperplanes\nPP_BACKUP_SLEEP_COPIES=true\n")
            with patch.object(fleet_host_remote, "BACKUP_ENV", path), patch.object(fleet_host_remote, "build_opener") as factory:
                factory.return_value.open.side_effect = answer
                return fleet_host_remote.sleep_storage_probe(), sent

    def test_the_server_asks_s3_for_its_own_rights_on_sleeping_sandboxes_and_stores_nothing(self):
        gone = (404, "<Error><Code>NoSuchKey</Code></Error>")
        hidden = (403, "<Code>AccessDenied</Code><Message>User: role is not authorized to perform: s3:ListBucket on resource</Message>")
        denied = (403, "<Code>AccessDenied</Code><Message>Access Denied</Message>")
        passed, refused, unreachable = ({"sleep_storage_check": "passed"}, {"sleep_storage_check": "failed", "sleep_storage_reason": "access_denied"},
                                        {"sleep_storage_check": "failed", "sleep_storage_reason": "storage_unreachable"})
        for read, write, expected in (
            (gone, gone, passed), (hidden, gone, passed), (gone, (412, ""), passed),
            (denied, gone, refused), (gone, denied, refused), (denied, denied, refused),
            (gone, (404, "<Code>NoSuchBucket</Code>"), unreachable), ((503, ""), gone, unreachable), (gone, URLError("no route"), unreachable),
        ):
            with self.subTest(read=read, write=write):
                result, sent = self.sleep_probe({"GET": read, "PUT": write})
                self.assertEqual(result, expected)
                names = {request.full_url for request in sent}
                self.assertEqual(len(names), 1)
                # Cleanup stops at a name that it doesn't know. This one has the form of a real file.
                self.assertRegex(names.pop(), r"^https://sandbox-fixture\.s3\.us-east-2\.amazonaws\.com/"
                                 r"paperplanes/hosted/test-account/v1/sleep/[0-9a-f-]{36}/1/[0-9a-f-]{36}/state$")
                for request in sent:
                    self.assertEqual(request.get_header("If-match"), '"' + "0" * 32 + '"' if request.get_method() == "PUT" else None)
        # Without its settings or its role, the server can't ask. That is no failed check.
        self.assertEqual(self.sleep_probe({}, settings="PP_BACKUP_BUCKET=sandbox-fixture\n"), ({"sleep_storage_check": "not_checked"}, []))

    @unittest.skipUnless(importlib.util.find_spec("botocore"), "compares with the signature of the AWS library")
    def test_the_request_has_the_signature_that_the_aws_library_makes(self):
        from botocore.auth import S3SigV4Auth
        from botocore.awsrequest import AWSRequest
        from botocore.credentials import Credentials
        _, sent = self.sleep_probe({"GET": (404, ""), "PUT": (404, "")})
        for request in sent:
            headers = {name.lower(): value for name, value in request.header_items()}
            signature, stamp = headers.pop("authorization"), headers["x-amz-date"]
            theirs = AWSRequest(method=request.get_method(), url=request.full_url, data=b"", headers={
                name: value for name, value in headers.items() if name not in ("host", "x-amz-date", "x-amz-security-token", "x-amz-content-sha256")})
            theirs.context.update(timestamp=stamp, signing={}, payload_signing_enabled=True)
            auth = S3SigV4Auth(Credentials("AKIDEXAMPLE", "secret", "session"), "s3", "us-east-2")
            theirs.headers.add_header("X-Amz-Date", stamp)
            theirs.headers.add_header("X-Amz-Security-Token", "session")
            theirs.headers.add_header("X-Amz-Content-SHA256", headers["x-amz-content-sha256"])
            scope = signature.partition("SignedHeaders=")[2].partition(",")[0]
            ours = signature.rpartition("Signature=")[2]
            self.assertEqual(auth.signature(auth.string_to_sign(theirs, auth.canonical_request(theirs)), theirs), ours)
            self.assertEqual(auth.signed_headers(auth.headers_to_sign(theirs)), scope)

    def test_guided_enrollment_enables_upgrades_before_install_receipt(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            config = root / 'bootstrap.json'
            config.write_text('{"max_sandboxes": 2}')
            server = root / 'server.env'
            server.write_text('MAX_SANDBOXES=2\n')
            (root / 'client.key').write_text('fixture key')
            ops = {'passkeys': [{'credential_id': 'owner'}], 'release_keys': ['release-key'],
                   'releases': {'pilot': {'tag': 'v1.2.3'}, 'runtime': {'tag': 'v1.2.4'}}}
            document = {'operation_id': 'first', 'trust': '{"max_sandboxes": 2}',
                        'trust_sha256': 'fixture', 'gateway': 'wss://fixture.test',
                        'pilot_toml': '[policy]\nmax_concurrent_sandboxes=2\n',
                        'enrollment': {'certificate': 'cert', 'client_ca': 'ca'}, 'host_operations': ops}
            with (patch.multiple(fleet_host_remote, ROOT=root, BOOTSTRAP_CONFIG=config,
                                 SERVER_ENV=server, PILOT_CONFIG=root / 'pilot.toml'),
                  patch.object(fleet_host_remote, 'command'),
                  patch.object(fleet_host_remote, 'check_host_pilot_version') as version,
                  patch.object(fleet_host_remote, 'verify_installed_ceiling'),
                  patch.object(fleet_host_remote.subprocess, 'run') as run):
                run.side_effect = subprocess.CalledProcessError(1, 'host-ops')
                with self.assertRaisesRegex(fleet_host_remote.HostOperationsSetupError, 'could not be enabled'):
                    fleet_host_remote.enroll(document)
                self.assertFalse((root / 'installed').exists())

                def enabled(args, **kwargs):
                    self.assertFalse((root / 'installed').exists())
                    self.assertEqual(args, [fleet_host_remote.HOST_OPS, '--enable', '--guided'])
                    self.assertEqual(json.loads(kwargs['input']), ops)

                run.side_effect = enabled
                fleet_host_remote.enroll(document)
                version.assert_called_with('1.2.3')
                self.assertEqual((root / 'installed').read_text(), 'first')
                run.reset_mock()
                fleet_host_remote.enroll(document)
                run.assert_not_called()

    def test_public_probe_requires_this_runtime_and_its_data_challenge(self):
        operation = '00000000-0000-4000-8000-000000000001'
        origin = 'https://runtime.example'
        url = f'{origin}/data/v1/sandboxes/{operation}/files'
        document = {'operation_id': operation, 'data_origin': origin, 'endpoint_mode': 'public'}
        for reaches_runtime, authenticates in ((True, True), (False, True), (True, False)):
            with (self.subTest(reaches_runtime=reaches_runtime, authenticates=authenticates),
                  tempfile.TemporaryDirectory() as scratch, patch.object(fleet_host_remote, 'PROBE_FILES', Path(scratch)),
                  patch.object(fleet_host_remote, 'runtime') as runtime,
                  patch.object(fleet_host_remote, 'build_opener') as build):
                opener = build.return_value

                def request(target, timeout):
                    self.assertEqual(timeout, 5)
                    if target == url:
                        headers = {'WWW-Authenticate': 'DPoP error="invalid_token"'} if authenticates else {}
                        raise HTTPError(url, 401, 'fixture', headers, io.BytesIO())
                    self.assertTrue(target.startswith(origin + '/data/v1/fleet-readiness/'))
                    proof = Path(scratch) / target.rsplit('/', 1)[-1]
                    response = io.BytesIO(proof.read_bytes() if reaches_runtime else b'previous-runtime')
                    response.status = 200
                    return response

                opener.open.side_effect = request
                if not reaches_runtime:
                    with self.assertRaisesRegex(ValueError, 'did not reach this runtime'):
                        fleet_host_remote.check_endpoint(document)
                elif not authenticates:
                    with self.assertRaises(HTTPError):
                        fleet_host_remote.check_endpoint(document)
                else:
                    fleet_host_remote.check_endpoint(document)
                self.assertEqual(opener.open.call_count, 2 if reaches_runtime else 1)
                self.assertEqual(list(Path(scratch).iterdir()), [])
                runtime.assert_called_once_with('GET', 'healthz')

    def test_probe_retries_network_errors_and_gateway_failures_only(self):
        document = {'endpoint_mode': 'public'}
        transient = [URLError(socket.gaierror(socket.EAI_AGAIN, 'fixture')), ConnectionRefusedError(),
                     *(HTTPError('https://runtime.example', code, 'fixture', {}, io.BytesIO())
                       for code in (502, 503, 504))]
        with (patch.object(fleet_host_remote, 'check_public_endpoint', side_effect=[*transient, None]) as probe,
              patch.object(fleet_host_remote.time, 'sleep')):
            fleet_host_remote.check_endpoint(document)
            self.assertEqual(probe.call_count, len(transient) + 1)

        for fatal in (URLError(ssl.SSLCertVerificationError('hostname mismatch')),
                      HTTPError('https://runtime.example', 302, 'fixture', {}, io.BytesIO())):
            with (self.subTest(fatal=fatal), patch.object(fleet_host_remote, 'check_public_endpoint', side_effect=fatal) as probe,
                  patch.object(fleet_host_remote.time, 'sleep') as sleep, self.assertRaises(type(fatal))):
                fleet_host_remote.check_endpoint(document)
            probe.assert_called_once()
            sleep.assert_not_called()

    def test_probe_stops_at_its_deadline(self):
        deadline = fleet_host_remote.ENDPOINT_CHECK_SECONDS
        with (patch.object(fleet_host_remote, 'check_public_endpoint', side_effect=ConnectionRefusedError()) as probe,
              patch.object(fleet_host_remote.time, 'monotonic', side_effect=[0, deadline]),
              patch.object(fleet_host_remote.time, 'sleep') as sleep,
              self.assertRaisesRegex(TimeoutError, 'readiness timed out')):
            fleet_host_remote.check_endpoint({'endpoint_mode': 'public'})
        probe.assert_called_once()
        sleep.assert_not_called()

    def test_reacquires_only_for_teardown_draining_conflicts(self):
        for code, reacquire in [('teardown_draining', True), ('ownership_mismatch', False)]:
            with self.subTest(code=code):
                response = io.BytesIO(json.dumps({'error': {'code': code}}).encode())
                conflict = HTTPError('http://localhost', 409, 'Conflict', {}, response)
                with patch.object(fleet_host_remote, 'runtime', side_effect=conflict) as runtime:
                    if reacquire:
                        self.assertEqual(fleet_host_remote.begin_teardown_fence({'fence_token': 'old'}),
                                         {'verified': False, 'reacquire': True})
                    else:
                        with self.assertRaises(HTTPError) as result:
                            fleet_host_remote.begin_teardown_fence({'fence_token': 'old'})
                        self.assertIs(result.exception, conflict)
                    runtime.assert_called_once()

    def test_activation_sign_returns_urlsafe_signature(self):
        with patch.object(fleet_host_remote.subprocess, 'check_output', return_value=b'\x11' * 64):
            result = fleet_host_remote.activation_sign({'message': 'paperplanes.fleet.activation.v2\nacct'})
        self.assertRegex(result['signature'], r'^[A-Za-z0-9_-]+$')

    def test_activation_sign_produces_verifiable_ed25519_signature(self):
        message = 'paperplanes.fleet.activation.v2\nalice\noperation'
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            key = root / 'authority.der'
            subprocess.check_call(['openssl', 'genpkey', '-algorithm', 'Ed25519', '-outform', 'DER', '-out', str(key)])
            pub = root / 'authority.pub.der'
            subprocess.check_call(['openssl', 'pkey', '-in', str(key), '-pubout', '-outform', 'DER', '-out', str(pub)])
            with patch.object(fleet_host_remote, 'ROOT', root):
                signed = fleet_host_remote.activation_sign({'message': message})
            pad = '=' * (-len(signed['signature']) % 4)
            signature = base64.urlsafe_b64decode(signed['signature'] + pad)
            raw = root / 'message.txt'
            raw.write_bytes(message.encode())
            sig = root / 'signature.bin'
            sig.write_bytes(signature)
            verify = subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', str(pub), '-keyform', 'DER',
                                     '-rawin', '-in', str(raw), '-sigfile', str(sig)], capture_output=True)
            self.assertEqual(verify.returncode, 0, verify.stderr.decode())

    def test_enrollment_attestation_packages_imds_material(self):
        document = '{"instanceId":"i-abc","accountId":"123","region":"us-east-2"}'
        with patch.object(fleet_host_remote, 'imds_token', return_value='token'), patch.object(
            fleet_host_remote, 'imds_get', side_effect=[document, 'c2lnbmF0dXJl']):
            with patch.object(fleet_host_remote.subprocess, 'check_output', side_effect=[b'0' * 31 + b'k', b'auth-sig']):
                payload = fleet_host_remote.enrollment_attestation({
                    'account_id': 'alice', 'attempt_id': '00000000-0000-4000-8000-000000000001',
                    'operation_id': '00000000-0000-4000-8000-000000000099',
                    'manifest_sha256': 'a' * 64, 'nonce': 'b' * 64,
                })
        self.assertEqual(payload['format'], 'paperplanes.fleet.host-enrollment.v1')
        self.assertEqual(payload['identity_document'], document)
        self.assertTrue(payload['authority_public_key'])

    def test_enrollment_attestation_command_reads_binding_once(self):
        binding = {'account_id': 'alice', 'nonce': 'b' * 64}
        output = io.StringIO()
        with patch.object(fleet_host_remote.sys, 'argv', ['fleet-host', 'enrollment-attestation']), patch.object(
            fleet_host_remote.sys, 'stdin', io.StringIO(json.dumps(binding))
        ), patch.object(fleet_host_remote, 'enrollment_attestation', return_value={'signed': True}) as attest, redirect_stdout(output):
            fleet_host_remote.main()
        attest.assert_called_once_with(binding)
        self.assertEqual(json.loads(output.getvalue()), {'signed': True})

    def test_smoke_reuses_create_key_after_crash_before_marker(self):
        operation = '00000000-0000-4000-8000-000000000001'
        sandbox = '00000000-0000-4000-8000-000000000002'
        with tempfile.TemporaryDirectory() as scratch, patch.object(fleet_host_remote, 'ROOT', Path(scratch)), patch.object(
            fleet_host_remote, 'check_endpoint'
        ), patch.object(fleet_host_remote, 'runtime', side_effect=[
            KeyboardInterrupt(), {'id': sandbox}, {'labels': {'ppr.fleet-canary': operation}},
            {'exit_code': 0, 'stdout': 'paperplanes-fleet-ready'}, None,
        ]) as runtime:
            with self.assertRaises(KeyboardInterrupt):
                fleet_host_remote.smoke({'operation_id': operation, 'manifest_sha256': 'a' * 64})
            fleet_host_remote.smoke({'operation_id': operation, 'manifest_sha256': 'a' * 64})
            fleet_host_remote.smoke({'operation_id': operation, 'manifest_sha256': 'a' * 64})
            creates = [call.kwargs['Idempotency-Key'] for call in runtime.call_args_list if call.args[:2] == ('POST', 'sandboxes')]
            self.assertEqual(creates, ['fleet-canary-' + operation] * 2)
            outcome = json.loads((Path(scratch) / 'probe.json').read_text())
            self.assertTrue(outcome['cleaned'])
            self.assertEqual(outcome['network_mode'], 'runtime-profile')

    def test_smoke_retries_with_a_new_canary_after_network_failure(self):
        operation = '00000000-0000-4000-8000-000000000001'
        sandbox = '00000000-0000-4000-8000-000000000002'
        labels = {'labels': {'ppr.fleet-canary': operation}}
        document = {'operation_id': operation, 'guest_egress': 'internet', 'public_probe_verified': True,
                    'manifest_sha256': 'a' * 64}
        with tempfile.TemporaryDirectory() as scratch, patch.object(fleet_host_remote, 'ROOT', Path(scratch)), patch.object(
            fleet_host_remote, 'runtime', side_effect=[
                {'id': sandbox}, labels, {'exit_code': 1, 'stdout': ''}, None,
                {'id': sandbox}, labels, {'exit_code': 0, 'stdout': 'paperplanes-fleet-ready'}, None,
            ],
        ) as runtime:
            self.assertEqual(fleet_host_remote.smoke(document), {
                'verified': False, 'code': 'sandbox_internet_check_failed',
            })
            self.assertTrue(fleet_host_remote.smoke(document)['verified'])
            creates = [call.kwargs['Idempotency-Key'] for call in runtime.call_args_list
                       if call.args[:2] == ('POST', 'sandboxes')]
            self.assertEqual(creates, ['fleet-canary-' + operation, 'fleet-canary-' + operation + '-1'])
            self.assertEqual(runtime.call_args_list[2].args[3]['argv'][-1], 'internet')

    def test_saved_canary_still_checks_endpoint_and_refreshes_after_expiry(self):
        operation = '00000000-0000-4000-8000-000000000001'
        sandbox = '00000000-0000-4000-8000-000000000002'
        document = {'operation_id': operation, 'guest_egress': 'internet', 'manifest_sha256': 'a' * 64}
        with tempfile.TemporaryDirectory() as scratch, patch.object(fleet_host_remote, 'ROOT', Path(scratch)), patch.object(
            fleet_host_remote, 'check_endpoint',
        ) as endpoint, patch.object(fleet_host_remote.time, 'time', return_value=1100) as clock, patch.object(
            fleet_host_remote, 'runtime', side_effect=[
                {'id': sandbox}, {'labels': {'ppr.fleet-canary': operation}},
                {'exit_code': 0, 'stdout': 'paperplanes-fleet-ready'}, None,
            ],
        ) as runtime:
            (Path(scratch) / 'probe.json').write_text(json.dumps({
                'operation_id': operation, 'network_mode': 'internet', 'manifest_sha256': 'a' * 64,
                'network_checked_at': 1000, 'seconds': 1, 'cleaned': True,
            }))
            self.assertTrue(fleet_host_remote.smoke(document)['verified'])
            runtime.assert_not_called()
            endpoint.assert_called_once_with(document)
            clock.return_value = 1121
            self.assertTrue(fleet_host_remote.smoke(document)['verified'])
            self.assertEqual(endpoint.call_count, 2)
            self.assertEqual(runtime.call_args_list[0].kwargs['Idempotency-Key'], 'fleet-canary-' + operation + '-1')

    def test_canary_cache_requires_same_plan_mode_and_a_recent_check(self):
        outcome = {'network_mode': 'internet', 'manifest_sha256': 'a' * 64, 'network_checked_at': 1000}
        with patch.object(fleet_host_remote.time, 'time', return_value=1120):
            self.assertTrue(fleet_host_remote.canary_current(outcome, 'internet', 'a' * 64))
            self.assertFalse(fleet_host_remote.canary_current(outcome, 'runtime-profile', 'a' * 64))
            self.assertFalse(fleet_host_remote.canary_current(outcome, 'internet', 'b' * 64))
            self.assertFalse(fleet_host_remote.canary_current({}, 'internet', 'a' * 64))
        for stamp in (999, 1121):
            with patch.object(fleet_host_remote.time, 'time', return_value=stamp):
                self.assertFalse(fleet_host_remote.canary_current(outcome, 'internet', 'a' * 64))

    def test_network_probe_checks_both_modes_and_metadata(self):
        import socket
        from unittest.mock import MagicMock

        def probe(mode, metadata, dns, tcp):
            def connects(address, timeout):
                if address[0] == '169.254.169.254':
                    if metadata:
                        raise ConnectionRefusedError()
                    raise TimeoutError()
                if address[0] == '1.1.1.1' or not tcp:
                    raise TimeoutError()
                self.assertEqual(address, ('8.8.8.8', 443))
                return MagicMock()

            def resolves(host, *_):
                if host == 'one.one.one.one' or not dns:
                    raise socket.gaierror()
                self.assertEqual(host, 'dns.google')
                return [True]

            with patch.object(fleet_host_remote.sys, 'argv', ['probe', mode]), patch.object(
                socket, 'create_connection', side_effect=connects,
            ), patch.object(socket, 'getaddrinfo', side_effect=resolves), patch.object(
                fleet_host_remote.time, 'sleep',
            ), patch.dict(fleet_host_remote.os.environ), redirect_stdout(io.StringIO()):
                exec(fleet_host_remote.CANARY_NETWORK_PROBE, {})

        probe('internet', False, True, True)
        probe('runtime-profile', False, False, False)
        with self.assertRaisesRegex(SystemExit, 'metadata'):
            probe('internet', True, True, True)
        with self.assertRaisesRegex(SystemExit, 'metadata'):
            probe('runtime-profile', True, False, False)
        with self.assertRaisesRegex(SystemExit, 'did not both work'):
            probe('internet', False, True, False)
        with self.assertRaisesRegex(SystemExit, 'worked with sandbox internet off'):
            probe('runtime-profile', False, False, True)

    def test_inventory_refusal_releases_acquired_fence(self):
        with patch.object(fleet_host_remote, 'runtime', side_effect=[
            {'fence_token': 'token', 'inventory': {'items': [{'state': 'running'}]}},
            None,
        ]) as runtime:
            with self.assertRaisesRegex(ValueError, 'protected or retained'):
                fleet_host_remote.teardown_fence_view('00000000-0000-4000-8000-000000000001')
            runtime.assert_any_call('DELETE', 'admission/teardown-fence', 'admin',
                                    {'fence_token': 'token', 'lease_ms': fleet_host_remote.FENCE_LEASE_MS})

    def test_finished_sandboxes_with_deleted_files_do_not_hold_the_server(self):
        released, retained = 'released', 'retained'
        listed = [
            {'items': [{'target': {'sandbox_id': released}, 'state': 'expired', 'metadata': {}, 'disk_released': True}],
             'next_cursor': released},
            {'items': [{'target': {'sandbox_id': retained}, 'state': 'stopped', 'metadata': {}}], 'next_cursor': None},
        ]
        dead = {'id': released, 'state': 'dead', 'labels': {}}
        token = '00000000-0000-4000-8000-000000000001'
        cases = (
            ([dead], True),
            ([dead, {'id': retained, 'state': 'dead', 'labels': {}}], False),
            ([dead, {'id': 'unlisted', 'state': 'dead', 'labels': {}}], False),
            ([dead | {'labels': {'ppr.ignore': ''}}], False),
            ([dead | {'state': 'running'}], False),
        )
        for items, allowed in cases:
            with self.subTest(items=items), tempfile.TemporaryDirectory() as scratch:
                config, lifecycle = Path(scratch) / 'hosted.json', Path(scratch) / 'lifecycle'
                config.write_text(json.dumps({'enrollment': {'account_id': 'account', 'host_id': 'host', 'profiles': {}}}))
                lifecycle.write_text('fixture\n')
                requests = []

                def respond(request, timeout):
                    self.assertEqual(request.full_url, 'http://127.0.0.1:8081/hosted/v1/sandboxes/list?disk_released=1')
                    self.assertEqual(request.get_header('Authorization'), 'Bearer fixture')
                    requests.append(json.loads(request.data))
                    return io.BytesIO(json.dumps(listed[len(requests) - 1]).encode())

                with (patch.object(fleet_host_remote, 'HOSTED_CONFIG', config),
                      patch.object(fleet_host_remote, 'LIFECYCLE', lifecycle),
                      patch.object(fleet_host_remote, 'build_opener') as build,
                      patch.object(fleet_host_remote, 'runtime', side_effect=[
                          {'fence_token': token, 'destroy_started': False, 'inventory': {'items': items}}, None]) as runtime):
                    build.return_value.open.side_effect = respond
                    if allowed:
                        view = fleet_host_remote.teardown_fence_view(token)
                        self.assertEqual(view['inventory'], {'items': []})
                        self.assertEqual(requests, [{'account_id': 'account', 'host_id': 'host', 'limit': 100},
                                                    {'account_id': 'account', 'host_id': 'host', 'limit': 100, 'cursor': released}])
                        self.assertEqual(runtime.call_count, 1)
                    else:
                        with self.assertRaisesRegex(ValueError, 'protected or retained'):
                            fleet_host_remote.teardown_fence_view(token)
                        self.assertEqual(runtime.call_args.args[0], 'DELETE')

    def test_unreadable_sandbox_list_releases_acquired_fence(self):
        with (patch.object(fleet_host_remote, 'released_sandboxes', side_effect=URLError('fixture')),
              patch.object(fleet_host_remote, 'runtime', side_effect=[
                  {'fence_token': 'token', 'inventory': {'items': [{'id': 'one', 'state': 'dead', 'labels': {}}]}}, None]) as runtime):
            with self.assertRaises(URLError):
                fleet_host_remote.teardown_fence_view('00000000-0000-4000-8000-000000000001')
            self.assertEqual(runtime.call_args.args[0], 'DELETE')


if __name__ == "__main__":
    unittest.main()
