from contextlib import contextmanager
from email.utils import formatdate
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import ssl
import subprocess
import tempfile
from threading import Event, Thread
import unittest
import uuid
from pathlib import Path
from urllib.error import HTTPError, URLError
from unittest.mock import Mock, patch

from fleet_gate import Gate, digest, read, write
from fleet_host import Host, main


class FakeClock:
    def __init__(self):
        self.seconds = 0

    def monotonic(self):
        return self.seconds

    def time(self):
        return 1_800_000_000 + self.seconds

    def sleep(self, seconds):
        self.seconds += seconds


class EnrollResumeTests(unittest.TestCase):
    def _host(self, scratch, progress):
        operation = Path(scratch) / str(uuid.uuid4())
        operation.mkdir()
        handoff = operation / 'handoff.json'
        write(handoff, {
            'operation_id': operation.name,
            'revision': 1,
            'account_id': 'alice',
            'region': 'us-east-2',
            'installation': 'fixture',
            'pilot_host_id': 'fixture-host',
            'manifest_sha256': 'a' * 64,
            'endpoint': {'mode': 'byo', 'data_origin': 'https://fixture.example'},
            'enrollment': {'build_digest': 'deadbeef'},
            'host': {'instance_id': 'i-0123456789abcdef0'},
        })
        write(operation / 'verify-progress.json', progress)
        write(operation / 'enrollment-response.json', {'pilot_id': operation.name, 'certificate': 'cert', 'client_ca': 'ca'})
        write(operation / 'bootstrap.json', {'csr': 'csr\n-----END CERTIFICATE REQUEST-----\n', 'host_key': 'fixture-key'})
        gate = {
            'host_id': 'fixture-host',
            'pilot_id': str(uuid.uuid4()),
            'account_id': 'alice',
            'deployment': {
                'account_id': 'alice', 'region': 'us-east-2', 'name': 'fixture', 'owner': 'owner',
                'instance_type': 'c8i.large', 'purchase': 'on-demand',
                'endpoint': {'mode': 'byo'}, 'build_digest': 'deadbeef',
            },
            'aws_home': scratch,
        }
        host = Host.__new__(Host)
        host.gate = gate
        host.config = {'profile': 'fixture', 'session_arn_prefix': 'arn:aws:sts::123456789012:assumed-role/fixture'}
        host.deployment = gate['deployment']
        host.account = 'alice'
        host.region = 'us-east-2'
        host.name = 'fixture'
        host.aws_args = []
        host.env = {}
        host.cache = Path(scratch) / 'host-enrollment.json'
        write(host.cache, {'operation_id': operation.name, 'manifest_sha256': 'a' * 64, 'instance_id': 'i-0123456789abcdef0', 'host_key': 'fixture-key'})
        host.retry = lambda work, **kwargs: work()
        host.instance = Mock(return_value={'InstanceType': 'c8i.large', 'Placement': {'AvailabilityZone': 'us-east-2a'}})
        host.trust = Mock(return_value=('{"data_origin":"https://fixture.example","placement":{"zone":"us-east-2a"}}', None))

        def remote(instance_id, action, key, payload=None):
            if action == 'enrollment-attestation':
                return {'authority_public_key': 'c' * 64}
            if action == 'activation-sign':
                return {'signature': 'fixture-signature'}
            return {'verified': True, 'seconds': 1}

        host.remote = Mock(side_effect=remote)
        enrollment = read(operation / 'enrollment-response.json')
        responses = {'record-deployment': {'recorded': True}, 'enrollment-status': {'enrollment': None},
                     'enrollment-nonce': {'nonce': 'b' * 64}, 'enroll': enrollment, 'status': {'verified': True}}
        host.api = Mock(side_effect=lambda action, *args, **kwargs: responses[action])
        host.confirm_activation = Mock()
        host.install_options = Mock(return_value={'gateway': 'wss://fixture/pilot', 'pilot_toml': ''})
        return host, handoff

    @contextmanager
    def _console(self, scratch, host, respond):
        certificate, key = Path(scratch) / 'console.pem', Path(scratch) / 'console.key'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
                        '-nodes', '-days', '1', '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1',
                        '-keyout', str(key), '-out', str(certificate)], check=True, capture_output=True)
        clock = FakeClock()
        requests = []

        class Console(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                requests.append((clock.monotonic(), body))
                response = respond(body, clock)
                if response is None:
                    # The commit happened, but no response reached the client.
                    return
                status, payload, headers = response
                encoded = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header('Content-Length', str(len(encoded)))
                for name, value in headers.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, *_args):
                pass

        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        tls.load_cert_chain(certificate, key)
        tls.load_verify_locations(cafile=certificate)
        tls.verify_mode = ssl.CERT_REQUIRED
        with HTTPServer(('127.0.0.1', 0), Console) as server:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            host.config.update(gateway_url=f'https://127.0.0.1:{server.server_port}', gateway_ca=str(certificate),
                               controller_cert=str(certificate), controller_key=str(key))
            del host.api
            worker = Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01})
            worker.start()
            try:
                with patch('fleet_host.time', clock):
                    yield clock, requests
            finally:
                server.shutdown()
                worker.join()

    def _context(self, handoff):
        document = read(handoff)
        return {**document, 'instance_id': document['host']['instance_id']}

    def test_launch_registration_survives_console_outage_and_honors_retry_after(self):
        transient = iter([429, 500, 502, 504])

        def respond(_body, clock):
            if clock.seconds == 0:
                return 503, {}, {'Retry-After': '35'}
            if clock.seconds < 55:
                return 503, {}, {'Retry-After': formatdate(clock.time() + 20, usegmt=True)}
            if clock.seconds == 55:
                return 503, {}, {'Retry-After': '3600'}
            status = next(transient, 200)
            return status, {'recorded': True}, {}

        with tempfile.TemporaryDirectory() as scratch:
            host, handoff = self._host(scratch, {})
            with (self._console(scratch, host, respond) as (clock, requests),
                  patch('fleet_host.syslog.syslog') as log):
                host.wait_for_launch_evidence(self._context(handoff))
            self.assertEqual([when for when, _ in requests[:4]], [0, 35, 55, 115])
            self.assertEqual(len(requests), 8)
            self.assertGreater(clock.seconds, 115)
            log.assert_called_once()
            self.assertEqual(json.loads(log.call_args.args[1]),
                             {'event': 'console_retry', 'action': 'record-deployment',
                              'cause': 'HTTP 503', 'outcome': 'recovered'})

    def test_launch_registration_stops_on_refusal_or_overall_deadline(self):
        for status, elapsed in [(403, 0), (409, 30), (503, 780)]:
            with self.subTest(status=status), tempfile.TemporaryDirectory() as scratch:
                host, handoff = self._host(scratch, {})
                payload = {'error': 'No matching approved fleet operation.'} if status == 409 else {}
                headers = {'Retry-After': '3600'} if status == 503 else {}
                with (self._console(scratch, host, lambda *_: (status, payload, headers)) as (clock, requests),
                      patch('fleet_host.syslog.syslog') as log):
                    if status == 503:
                        with self.assertRaisesRegex(TimeoutError, 'Console could not be reached'):
                            host.wait_for_launch_evidence(self._context(handoff))
                    else:
                        with self.assertRaises(HTTPError) as refusal:
                            host.wait_for_launch_evidence(self._context(handoff))
                        self.assertEqual(refusal.exception.code, status)
                self.assertEqual(clock.seconds, elapsed)
                if status == 409:
                    self.assertGreater(len(requests), 1)
                    self.assertLess(requests[-1][0], 30)
                elif status == 503:
                    self.assertEqual([when for when, _ in requests], list(range(0, 780, 60)))
                if status == 403:
                    self.assertEqual(len(requests), 1)
                    log.assert_not_called()
                else:
                    log.assert_called_once()
                    self.assertEqual(json.loads(log.call_args.args[1]),
                                     {'event': 'console_retry', 'action': 'record-deployment',
                                      'cause': f'HTTP {status}', 'outcome': 'giving_up'})

    def test_launch_registration_gets_a_new_conflict_budget_after_an_outage(self):
        statuses = iter([409, 409, 503, 409, 409, 200])
        with tempfile.TemporaryDirectory() as scratch:
            host, handoff = self._host(scratch, {})
            with (self._console(scratch, host, lambda *_: (next(statuses), {'recorded': True},
                                                          {'Retry-After': '10'})) as (_, requests),
                  patch('fleet_host.random.uniform', return_value=1)):
                host.wait_for_launch_evidence(self._context(handoff))
            self.assertEqual([when for when, _ in requests], [0, 10, 20, 30, 40, 50])

    def test_console_rejects_untrusted_certificates_without_retrying(self):
        with tempfile.TemporaryDirectory() as scratch:
            host, handoff = self._host(scratch, {})
            with self._console(scratch, host, lambda *_: (200, {'recorded': True}, {})) as (clock, requests):
                host.config['gateway_ca'] = None
                with self.assertRaises(URLError) as refusal:
                    host.wait_for_launch_evidence(self._context(handoff))
                self.assertIsInstance(refusal.exception.reason, ssl.SSLCertVerificationError)
                self.assertEqual(clock.seconds, 0)
                self.assertEqual(requests, [])

    def test_console_refuses_redirects_without_retrying(self):
        with tempfile.TemporaryDirectory() as scratch:
            host, handoff = self._host(scratch, {})
            with self._console(scratch, host, lambda *_: (302, {}, {'Location': '/elsewhere'})) as (clock, requests):
                with self.assertRaises(HTTPError) as refusal:
                    host.wait_for_launch_evidence(self._context(handoff))
                self.assertEqual(refusal.exception.code, 302)
                self.assertEqual(clock.seconds, 0)
                self.assertEqual(len(requests), 1)

    def test_console_request_deadline_includes_reading_the_body(self):
        release, finished = Event(), Event()

        def read_body(_limit):
            release.wait(2)
            finished.set()
            return b'{"verified": true}'

        @contextmanager
        def open_response(*args, **kwargs):
            yield Mock(read=read_body)

        with tempfile.TemporaryDirectory() as scratch:
            host, handoff = self._host(scratch, {})
            with (self._console(scratch, host, lambda *_: (200, {}, {})),
                  patch('fleet_host.build_opener') as opener):
                opener.return_value.open.side_effect = open_response
                try:
                    with self.assertRaises(TimeoutError):
                        host.api('status', self._context(handoff), timeout=0.25)
                    self.assertFalse(finished.is_set())
                finally:
                    release.set()
                self.assertTrue(finished.wait(2))

    def test_drain_fails_immediately_on_conflict(self):
        with tempfile.TemporaryDirectory() as scratch:
            host, handoff = self._host(scratch, {})
            receipt = handoff.parent / 'receipt.json'
            write(receipt, {'account_id': host.account, 'region': host.region, 'name': host.name,
                            'instance_id': self._context(handoff)['instance_id']})
            with self._console(scratch, host, lambda *_: (409, {}, {})) as (clock, requests):
                with self.assertRaises(HTTPError) as refusal:
                    host.drain(receipt)
                self.assertEqual(refusal.exception.code, 409)
                self.assertEqual(clock.seconds, 0)
                self.assertEqual([body['action'] for _, body in requests], ['drain'])
                host.remote.assert_not_called()

    def test_teardown_console_retries_stop_at_160_seconds(self):
        for revoke, action in ((True, 'revoke'), (False, 'revoked')):
            with self.subTest(action=action), tempfile.TemporaryDirectory() as scratch:
                host, handoff = self._host(scratch, {})
                with self._console(scratch, host, lambda *_: (503, {}, {'Retry-After': '3600'})) as (clock, requests):
                    with self.assertRaisesRegex(TimeoutError, 'Console could not be reached'):
                        host.complete_teardown(self._context(handoff), revoke=revoke)
                    self.assertEqual(clock.seconds, 160)
                    self.assertEqual([(when, body['action']) for when, body in requests],
                                     [(0, action), (60, action), (120, action)])
                    self.assertTrue(host.cache.exists())

    def test_activation_refreshes_a_conflicting_signature_once(self):
        for final_status in (200, 409):
            with self.subTest(final_status=final_status), tempfile.TemporaryDirectory() as scratch:
                host, handoff = self._host(scratch, {})
                del host.confirm_activation
                context = self._context(handoff)
                challenges = iter(['old-challenge', 'fresh-challenge'])
                host.remote.side_effect = [{'signature': 'old-signature'}, {'signature': 'fresh-signature'}]

                def respond(body, _clock):
                    signature = body.get('activation_signature')
                    if signature is None:
                        return 200, {'challenge': next(challenges)}, {}
                    if signature == 'old-signature':
                        return 409, {}, {}
                    return final_status, {'verified': True}, {}

                with self._console(scratch, host, respond) as (clock, requests):
                    if final_status == 200:
                        host.confirm_activation(context, 'fixture-key')
                    else:
                        with self.assertRaises(HTTPError) as refusal:
                            host.confirm_activation(context, 'fixture-key')
                        self.assertEqual(refusal.exception.code, 409)
                    self.assertEqual(clock.seconds, 0)
                self.assertEqual([body.get('activation_signature') for _, body in requests],
                                 [None, 'old-signature', None, 'fresh-signature'])
                self.assertEqual([call.args[3]['message'] for call in host.remote.call_args_list],
                                 [host.activation_message(context, challenge)
                                  for challenge in ('old-challenge', 'fresh-challenge')])

    def test_enrollment_replays_committed_requests_after_response_loss(self):
        with tempfile.TemporaryDirectory() as scratch:
            host, handoff = self._host(scratch, {})
            del host.confirm_activation
            saved_response = handoff.parent / 'enrollment-response.json'
            enrollment = read(saved_response)
            saved_response.unlink()
            committed = {}
            responses = {'record-deployment': {'recorded': True}, 'enrollment-nonce': {'nonce': 'b' * 64},
                         'enroll': enrollment, ('activation', False): {'challenge': 'fixture-challenge'},
                         ('activation', True): {'verified': True}}

            def respond(body, _clock):
                action = body['action']
                if action == 'enrollment-status':
                    return 200, {'enrollment': None}, {}
                if action == 'status':
                    return 200, {'verified': True}, {}
                if action == 'activation':
                    action = (action, 'activation_signature' in body)
                if action not in committed:
                    committed[action] = body
                    return None
                if committed[action] != body:
                    return 409, {}, {}
                return 200, responses[action], {}

            with self._console(scratch, host, respond) as (_, requests):
                host.enroll(handoff)
            self.assertEqual(committed.keys(), responses.keys())
            self.assertEqual(len(requests), 12)
            self.assertEqual(committed['enroll']['enrollment_nonce'], responses['enrollment-nonce']['nonce'])
            self.assertEqual(committed['enroll']['authority_key'], 'c' * 64)
            self.assertEqual(committed['activation', True]['activation_signature'], 'fixture-signature')
            self.assertEqual([call.args[1] for call in host.remote.call_args_list],
                             ['enrollment-attestation', 'enroll', 'activation-sign', 'probe'])
            self.assertEqual(read(saved_response), enrollment)

    def test_check_again_resumes_saved_progress_after_console_timeout(self):
        with tempfile.TemporaryDirectory() as scratch:
            progress = {'deployment': True, 'enrollment': True, 'install': True, 'activation': True}
            host, handoff = self._host(scratch, progress)
            operation = handoff.parent
            exact = json.dumps({'action': 'apply'})
            write(operation / 'prepared.json', exact)
            write(operation / 'dispatch.json', digest(exact))
            gate = Gate.__new__(Gate)
            gate.private = gate.base = Path(scratch)
            gate.progress, gate.group = gate.base / 'progress.json', None
            gate.results = gate.base / 'reconcile-results'
            gate.results.mkdir()
            frame = {'operation_id': operation.name, 'revision_sha256': 'a' * 64}
            gate.current = {**frame, 'phase': 'verifying', 'sequence': 1}
            gate.config = {}
            gate.environment = Mock(return_value={})
            gate.capture_handoff = Mock(return_value=handoff)
            gate.hook = Mock(side_effect=lambda action, path: host.enroll(path, verify_only=action == 'verify-enrollment'))

            def check_again():
                command = {'kind': 'reconcile', 'check_id': str(uuid.uuid4()), 'durable_result': True}
                self.assertTrue(gate.step({**frame, 'command': command}))
                return read(gate.results / f"{command['check_id']}.json")['phase']

            def respond(_body, clock):
                if clock.seconds < 300:
                    return 503, {}, {'Retry-After': '60'}
                return 200, {'verified': True}, {}

            with self._console(scratch, host, respond) as (clock, requests):
                self.assertEqual(check_again(), 'recovery_required')
                self.assertEqual(clock.seconds, 300)
                self.assertEqual(read(gate.progress)['phase'], 'recovery_required')
                self.assertEqual(read(operation / 'verify-progress.json'), progress)
                host.remote.assert_not_called()
                self.assertEqual(check_again(), 'verified')
            self.assertEqual(read(gate.progress)['phase'], 'verified')
            self.assertEqual(read(operation / 'verify-progress.json'), {**progress, 'smoke': True})
            self.assertTrue(all(body['action'] == 'status' for _, body in requests))
            host.confirm_activation.assert_not_called()
            self.assertEqual([call.args[1] for call in host.remote.call_args_list], ['probe'])

    def test_enrollment_commands_read_the_handoff_from_the_operation_directory(self):
        for action in ('enroll-and-verify', 'verify-enrollment'):
            with self.subTest(action=action), tempfile.TemporaryDirectory() as scratch:
                host, handoff = self._host(scratch, {'enrollment': True, 'install': True, 'activation': True})
                with patch('fleet_host.Host', return_value=host), patch('fleet_host.protected', return_value='{}'), \
                        patch('fleet_host.os.umask'), patch('sys.argv', ['fleet_host.py', action, str(handoff)]), \
                        patch('builtins.print'):
                    main()
                self.assertTrue(read(handoff.parent / 'verify-progress.json')['smoke'])

    def test_bootstrap_wait_allows_metal_to_register_with_ssm(self):
        for kind, instance, wait in (('nested', 'c8i.large', 600), ('metal', 'c7i.metal-24xl', 1800)):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as scratch:
                host, handoff = self._host(scratch, {'deployment': True})
                host.deployment.update(virtualization=kind, instance_type=instance)
                host.instance.return_value['InstanceType'] = instance
                (handoff.parent / 'bootstrap.json').unlink()
                host.ssm = Mock(return_value='csr\n-----END CERTIFICATE REQUEST-----\nssh key')
                host.retry = Mock(wraps=host.retry)
                host.enroll(handoff, verify_only=True)
                self.assertEqual(host.retry.call_args_list[0].kwargs, {'seconds': wait})
                host.ssm.assert_called_once_with('i-0123456789abcdef0', 'Bootstrap', 400)

    def test_resume_at_install_skips_enrollment(self):
        with tempfile.TemporaryDirectory() as scratch:
            host, handoff = self._host(scratch, {'enrollment': True})
            host.enroll(handoff, verify_only=True)
            api_actions = [call.args[0] for call in host.api.call_args_list]
            self.assertNotIn('enrollment-nonce', api_actions)
            self.assertNotIn('enroll', api_actions)

    def test_resume_at_activation_skips_install(self):
        with tempfile.TemporaryDirectory() as scratch:
            host, handoff = self._host(scratch, {'enrollment': True, 'install': True})
            host.enroll(handoff, verify_only=True)
            remote_actions = [call.args[1] for call in host.remote.call_args_list]
            self.assertNotIn('enroll', remote_actions)
            host.confirm_activation.assert_called_once()

    def test_backup_probe_error_keeps_the_server_verified(self):
        with tempfile.TemporaryDirectory() as scratch:
            host, handoff = self._host(scratch, {"recorded": True, "installed": True, "activated": True, "smoke": True})
            host.gate["sandbox_backup"] = {"bucket": "fixture-backup"}
            def remote(_instance, action, _key, _payload=None, **_options):
                if action == "backup-probe":
                    raise ConnectionError("fixture backup read failed")
                return {"verified": True, "seconds": 1}
            host.remote = Mock(side_effect=remote)
            self.assertEqual(host.enroll(handoff, verify_only=True), {"backup_check": "not_checked"})

    def test_resume_at_smoke_only_probes(self):
        with tempfile.TemporaryDirectory() as scratch:
            host, handoff = self._host(scratch, {'enrollment': True, 'install': True, 'activation': True})
            host.enroll(handoff, verify_only=True)
            host.confirm_activation.assert_not_called()
            self.assertEqual([call.args[1] for call in host.remote.call_args_list], ['probe'])

    def test_resume_after_smoke_checks_the_public_endpoint_again(self):
        for mode in ('internet', 'runtime-profile'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as scratch:
                host, handoff = self._host(scratch, {'enrollment': True, 'install': True, 'activation': True, 'smoke': True})
                doc = read(handoff)
                doc['endpoint']['mode'] = host.deployment['endpoint']['mode'] = 'public'
                doc['network'] = {'guest_egress': mode}
                write(handoff, doc)
                with patch('fleet_host.check_endpoint') as endpoint:
                    host.enroll(handoff, verify_only=True)
                actions = [call.args[1] for call in host.remote.call_args_list]
                probe = host.remote.call_args.args[3]
                self.assertEqual(probe['manifest_sha256'], doc['manifest_sha256'])
                if mode == 'internet':
                    endpoint.assert_called_once()
                    self.assertEqual(actions, ['public-probe-start', 'public-probe-stop', 'probe'])
                    self.assertTrue(probe['public_probe_verified'])
                else:
                    endpoint.assert_not_called()
                    self.assertEqual(actions, ['probe'])
                    self.assertNotIn('public_probe_verified', probe)

    def test_resume_at_enrollment_runs_nonce_and_enroll(self):
        with tempfile.TemporaryDirectory() as scratch:
            host, handoff = self._host(scratch, {})
            host.cache.unlink()
            (handoff.parent / 'enrollment-response.json').unlink()
            host.enroll(handoff, verify_only=True)
            actions = [call.args[0] for call in host.api.call_args_list]
            self.assertEqual(actions, ['record-deployment', 'enrollment-status', 'enrollment-nonce', 'enroll', 'status'])

    def test_resume_after_console_committed_enrollment(self):
        with tempfile.TemporaryDirectory() as scratch:
            host, handoff = self._host(scratch, {'deployment': True})
            host.cache.unlink()
            response = handoff.parent / 'enrollment-response.json'
            enrollment = read(response)
            response.unlink()
            host.api.side_effect = lambda action, *args, **kwargs: {
                'enrollment-status': {'enrollment': enrollment}, 'status': {'verified': True},
            }[action]
            host.enroll(handoff, verify_only=True)
            self.assertEqual(read(response), enrollment)
            self.assertTrue(host.cache.exists())

    def test_resume_after_response_written_before_cache(self):
        with tempfile.TemporaryDirectory() as scratch:
            host, handoff = self._host(scratch, {'deployment': True})
            host.cache.unlink()
            host.enroll(handoff, verify_only=True)
            self.assertEqual([call.args[0] for call in host.api.call_args_list], ['status'])
            self.assertEqual(read(host.cache)['host_key'], 'fixture-key')

    def test_resume_after_deployment_recorded_before_marker(self):
        with tempfile.TemporaryDirectory() as scratch:
            host, handoff = self._host(scratch, {})
            base = host.mark_verify_step

            def crash(operation_dir, step):
                if step == 'deployment':
                    raise KeyboardInterrupt()
                return base(operation_dir, step)

            with patch.object(host, 'mark_verify_step', side_effect=crash):
                with self.assertRaises(KeyboardInterrupt):
                    host.enroll(handoff)
            host.enroll(handoff, verify_only=True)
            self.assertEqual([call.args[0] for call in host.api.call_args_list],
                             ['record-deployment', 'record-deployment', 'status'])


if __name__ == '__main__':
    unittest.main()
