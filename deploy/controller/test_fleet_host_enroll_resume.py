import tempfile
import unittest
import uuid
from pathlib import Path
from unittest.mock import Mock, patch

from fleet_gate import read, write
from fleet_host import Host, main


class EnrollResumeTests(unittest.TestCase):
    def _host(self, scratch, progress):
        operation = Path(scratch) / str(uuid.uuid4())
        operation.mkdir()
        handoff = operation / 'handoff.json'
        write(handoff, {
            'operation_id': operation.name,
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
        host.config = {'profile': 'fixture', 'session_arn_prefix': 'arn:aws:sts::000000000001:assumed-role/fixture'}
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
            return {'verified': True, 'seconds': 1}

        host.remote = Mock(side_effect=remote)
        enrollment = read(operation / 'enrollment-response.json')
        responses = {'record-deployment': {'recorded': True}, 'enrollment-status': {'enrollment': None},
                     'enrollment-nonce': {'nonce': 'b' * 64}, 'enroll': enrollment, 'status': {'verified': True}}
        host.api = Mock(side_effect=lambda action, *args, **kwargs: responses[action])
        host.confirm_activation = Mock()
        host.install_options = Mock(return_value={'gateway': 'wss://fixture/pilot', 'pilot_toml': ''})
        return host, handoff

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
