import json
import subprocess
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import Mock, call, patch

import fleet_host_remote
from fleet_host import Host
from fleet_gate import Gate, SandboxInternetOffNotPersistedError, digest, encoded, read, write


class InternetSettingsTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name)
        for name, value in {
            'INTERNET_MODE': self.path / 'mode',
            'INTERNET_LOCK': self.path / 'internet-operation.lock',
            'INTERNET_VOLATILE': self.path / 'volatile.json',
            'INTERNET_RECEIPT': self.path / 'receipt.json',
        }.items():
            patcher = patch.object(fleet_host_remote, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_gate_binds_the_host_and_requires_approval_before_applying(self):
        with tempfile.TemporaryDirectory() as root:
            gate = Gate.__new__(Gate)
            gate.private = Path(root)
            gate.config = {"host_id": "fixture", "sandbox_internet_toggle": True,
                           "deployment": {"max_sandboxes": 96}}
            gate.emit = Mock()
            gate.hook = Mock()
            gate.verify_execute_approvals = Mock(return_value=True)
            source = gate.private / str(uuid.uuid4())
            source.mkdir()
            write(source / "handoff.json", {"pilot_host_id": "fixture", "network": {"managed_guest_egress": True}})
            write(source / "verify-progress.json", {"smoke": True})
            operation = gate.private / str(uuid.uuid4())
            operation.mkdir()
            revision = encoded({"sandbox_internet_change": {
                "source_operation": source.name, "enabled": False, "expires_at_ms": int(time.time() * 1000) + 100_000,
            }})
            frame = {"account_id": "fixture", "pilot_id": str(uuid.uuid4()), "operation_id": operation.name,
                     "revision_sha256": digest(revision), "command": {
                         "kind": "prepare", "action": "apply", "revision": 1, "revision_json": revision,
                     }}
            gate.onboarding_time = Mock()
            gate.current = None
            gate.prepare(frame, operation)
            exact = read(operation / "prepared.json")
            manifest = json.loads(exact)
            self.assertEqual(manifest["source_operation"], source.name)
            self.assertFalse(manifest["enabled"])
            gate.hook.assert_not_called()
            frame["command"] = {"kind": "execute", "manifest": exact, "assertion": {}}
            gate.verify_execute_approvals.return_value = False
            self.assertFalse(gate.execute(frame, operation))
            gate.hook.assert_not_called()
            gate.verify_execute_approvals.return_value = True
            with patch("fleet_gate.run") as verifier:
                gate.verify_execute_approvals = Gate.verify_execute_approvals.__get__(gate)
                gate.config["passkeys"] = "test-passkeys"
                with patch("fleet_gate.time.time", return_value=manifest["expires_at_ms"] / 1000 + 1):
                    with self.assertRaises(ValueError):
                        gate.execute(frame, operation)
                verifier.assert_not_called()
                gate.execute(frame, operation)
            gate.hook.assert_called_once_with("internet-apply", operation / "internet-request.json")
            self.assertEqual(gate.emit.call_args.args[1], "verified")
            gate.current = {"phase": "recovery_required"}
            gate.verify_execute_approvals = Mock(return_value=True)
            self.assertTrue(gate.execute(frame, operation))
            gate.hook.assert_called_once()

    def test_enabling_checks_guard_and_rolls_back_on_canary_failure(self):
        with tempfile.TemporaryDirectory() as root, \
                patch.object(fleet_host_remote, 'command', return_value='') as command, \
                patch.object(fleet_host_remote, 'internet_requirements') as check, \
                patch.object(fleet_host_remote, 'smoke', return_value={
                    'verified': False, 'code': fleet_host_remote.SANDBOX_INTERNET_FAILURE,
                }) as smoke:
            ordered = Mock()
            ordered.attach_mock(check, 'guard')
            ordered.attach_mock(command, 'command')
            ordered.attach_mock(smoke, 'smoke')
            document = {'guest_egress': 'internet', 'managed_guest_egress': True}
            control = fleet_host_remote.INTERNET_CONTROL
            self.assertEqual(fleet_host_remote.change_internet(document), smoke.return_value)
            self.assertEqual(ordered.mock_calls, [
                call.guard(document),
                call.command(control, 'trial', ''),
                call.smoke(document),
                call.command(control, 'close'),
            ])
            command.side_effect = ['', subprocess.CalledProcessError(1, 'close'), subprocess.CalledProcessError(1, 'confirm')]
            with self.assertRaises(subprocess.CalledProcessError):
                fleet_host_remote.change_internet(document)
            command.side_effect = None
            check.side_effect = subprocess.CalledProcessError(1, 'firewall')
            command.reset_mock()
            smoke.reset_mock()
            self.assertEqual(fleet_host_remote.change_internet(document), {
                'verified': False, 'code': fleet_host_remote.SANDBOX_INTERNET_FAILURE,
            })
            command.assert_called_once_with(control, 'close')
            smoke.assert_not_called()

    def test_host_closes_expired_approvals_and_serializes_concurrent_changes(self):
        import fcntl

        off = {'guest_egress': 'runtime-profile', 'managed_guest_egress': True, 'expires_at_ms': 1}
        on = {**off, 'guest_egress': 'internet'}
        with patch.object(fleet_host_remote, 'internet_requirements') as guard, \
                patch.object(fleet_host_remote, 'command') as command:
            self.assertEqual(fleet_host_remote.locked_internet_action('internet-apply', on), {
                'verified': False, 'code': fleet_host_remote.SANDBOX_INTERNET_FAILURE,
            })
            guard.assert_not_called()
            command.assert_called_once_with(fleet_host_remote.INTERNET_CONTROL, 'close')
            with fleet_host_remote.INTERNET_LOCK.open('a') as other:
                fcntl.flock(other, fcntl.LOCK_EX)
                with self.assertRaises(BlockingIOError):
                    fleet_host_remote.locked_internet_action('internet-close', off)

    def test_off_can_replace_an_on_waiting_for_approval(self):
        source = str(uuid.uuid4())
        prior = {"phase": "prepared", "manifest": encoded({
            "format": "paperplanes.sandbox-internet.v1", "enabled": True, "source_operation": source,
            "expires_at_ms": int(time.time() * 1000) + 100_000,
        })}
        gate = Gate.__new__(Gate)
        change = lambda enabled: {"command": {"action": "apply", "revision_json": encoded({
            "sandbox_internet_change": {"source_operation": source, "enabled": enabled},
        })}}
        self.assertTrue(gate.busy_for_prepare(prior, change(True)))
        self.assertFalse(gate.busy_for_prepare(prior, change(False)))

    def test_read_only_root_still_closes_and_reports_the_runtime_exit_code(self):
        off = {'guest_egress': 'runtime-profile', 'managed_guest_egress': True,
               'operation_id': str(uuid.uuid4()), 'generation': 1}
        original = fleet_host_remote.write

        def write_if_writable(path, contents):
            if path == fleet_host_remote.INTERNET_RECEIPT:
                raise OSError('read-only root')
            original(path, contents)

        error = subprocess.CalledProcessError(3, 'close')
        with patch.object(fleet_host_remote, 'write', side_effect=write_if_writable), \
                patch.object(fleet_host_remote, 'command', side_effect=error) as command:
            self.assertEqual(fleet_host_remote.locked_internet_action('internet-close', off), {
                'verified': False, 'code': 'sandbox_internet_off_not_persisted',
            })
            command.assert_called_once_with(fleet_host_remote.INTERNET_CONTROL, 'close')

    def test_exit_one_proves_off_and_checks_the_durable_record(self):
        control = fleet_host_remote.INTERNET_CONTROL
        failed_write = subprocess.CalledProcessError(1, 'close')
        with patch.object(fleet_host_remote, 'command', side_effect=[failed_write, '']) as command:
            self.assertEqual(fleet_host_remote.close_internet(), {
                'verified': False, 'code': 'sandbox_internet_off_not_saved',
            })
            self.assertEqual(command.mock_calls, [call(control, 'close'), call(control, 'confirm', 'off')])
        with patch.object(fleet_host_remote, 'command', side_effect=[failed_write, failed_write]):
            with self.assertRaises(subprocess.CalledProcessError):
                fleet_host_remote.close_internet()
        fleet_host_remote.INTERNET_MODE.write_text('on')
        with patch.object(fleet_host_remote, 'command', side_effect=[failed_write, '']):
            with self.assertRaises(subprocess.CalledProcessError):
                fleet_host_remote.close_internet()

    def test_recovery_yields_to_inbox_and_stops_after_empty(self):
        gate = Gate.__new__(Gate)
        gate.private = self.path
        gate.config = {"sandbox_internet_toggle": True}
        gate.inbox = self.path / 'inbox'
        gate.inbox.mkdir()
        gate.current = {"phase": "verified", "operation_id": str(uuid.uuid4())}
        gate.hook = Mock()
        source = self.path / str(uuid.uuid4())
        source.mkdir()
        journal = source / 'internet-work.json'
        write(journal, {"operation_id": str(uuid.uuid4()), "attempts": 0, "after": 0})
        (gate.inbox / 'next.json').touch()
        gate.recover_internet()
        gate.hook.assert_not_called()
        self.assertFalse(read(journal).get('done', False))
        (gate.inbox / 'next.json').unlink()
        gate.current["phase"] = "empty"
        gate.recover_internet()
        self.assertTrue(read(journal)['done'])
        gate.hook.assert_not_called()

    def test_background_close_has_a_short_budget(self):
        gate = Gate.__new__(Gate)
        gate.config = {"host_helper": "fixture"}
        with patch("fleet_gate.run", return_value='{"verified":true}') as run:
            gate.hook("internet-close", self.path / "request.json")
        self.assertLessEqual(run.call_args.kwargs["timeout"], 10)

    def test_background_close_logs_only_the_ssh_duration_and_outcome(self):
        host = Host.__new__(Host)
        host.internet_target = Mock(return_value=(None, None, 'i-0123456789abcdef0', 'secret-key', {'token': 'secret'}))
        for outcome, result in (
            ('verified', {'verified': True}),
            ('superseded', {'superseded': True}),
            ('timeout', subprocess.TimeoutExpired(['ssh', 'sensitive'], 8)),
        ):
            with self.subTest(outcome=outcome), patch('fleet_host.syslog') as log, \
                    patch('fleet_host.time.monotonic', side_effect=[10, 17.5]):
                host.remote = Mock(return_value=result)
                if isinstance(result, Exception):
                    host.remote.side_effect = result
                    with self.assertRaises(subprocess.TimeoutExpired):
                        host.close_internet(self.path)
                else:
                    self.assertEqual(host.close_internet(self.path), result)
                self.assertEqual(host.remote.call_args.kwargs, {'timeout': 8})
                self.assertEqual(json.loads(log.syslog.call_args.args[1]), {
                    'event': 'sandbox_internet_background_close', 'outcome': outcome,
                    'duration_ms': 7500, 'timeout_ms': 8000,
                })

    def test_only_a_confirmed_commit_survives_recovery_and_fences_old_closes(self):
        on = {'guest_egress': 'internet', 'managed_guest_egress': True,
              'operation_id': str(uuid.uuid4()), 'generation': 2}
        close = {**on, 'guest_egress': 'runtime-profile'}
        control = fleet_host_remote.INTERNET_CONTROL
        with patch.object(fleet_host_remote, 'internet_requirements'), \
                patch.object(fleet_host_remote, 'smoke', return_value={'verified': True}), \
                patch.object(fleet_host_remote, 'command') as command:
            command.side_effect = ['', '', subprocess.CalledProcessError(1, 'confirm'), '']
            self.assertFalse(fleet_host_remote.locked_internet_action('internet-apply', on)['verified'])
            self.assertEqual(command.mock_calls, [
                call(control, 'trial', ''), call(control, 'commit', 'on', ''),
                call(control, 'confirm', 'on'), call(control, 'close'),
            ])
            newer = {**on, 'operation_id': str(uuid.uuid4()), 'generation': 3}
            command.reset_mock(side_effect=True)
            self.assertTrue(fleet_host_remote.locked_internet_action('internet-apply', newer)['verified'])
            self.assertEqual(command.mock_calls, [
                call(control, 'trial', ''), call(control, 'commit', 'on', ''), call(control, 'confirm', 'on'),
            ])
            fleet_host_remote.INTERNET_VOLATILE.unlink()
            command.reset_mock()
            self.assertEqual(fleet_host_remote.locked_internet_action('internet-close', close),
                             {'verified': False, 'superseded': True})
            command.assert_not_called()
            rollback = {**newer, 'guest_egress': 'runtime-profile'}
            self.assertEqual(fleet_host_remote.locked_internet_action('internet-close', rollback),
                             {'verified': True, 'confirmed_on': True})
            command.assert_called_once_with(control, 'confirm', 'on')
            command.reset_mock()
            command.side_effect = subprocess.CalledProcessError(1, 'confirm')
            with self.assertRaises(subprocess.CalledProcessError):
                fleet_host_remote.locked_internet_action('internet-close', rollback)
            command.assert_called_once_with(control, 'confirm', 'on')
            command.reset_mock(side_effect=True)
            retry = {**newer, 'operation_id': str(uuid.uuid4()), 'generation': 4}
            with patch.object(fleet_host_remote, 'smoke', return_value={
                    'verified': False, 'code': fleet_host_remote.SANDBOX_INTERNET_FAILURE}):
                self.assertFalse(fleet_host_remote.locked_internet_action('internet-apply', retry)['verified'])
            self.assertEqual(command.mock_calls, [call(control, 'trial', ''), call(control, 'close')])

    def test_recovery_survives_manager_restart_and_retries_until_off_is_saved(self):
        source, operation = (self.path / str(uuid.uuid4()) for _ in range(2))
        source.mkdir()
        operation.mkdir()
        frame = {'operation_id': operation.name, 'revision_sha256': 'a' * 64}
        exact = encoded({**frame, 'host_id': 'fixture', 'source_operation': source.name, 'enabled': True})
        write(operation / 'internet-dispatch.json', digest(exact))
        config = {'host_id': 'fixture', 'sandbox_internet_toggle': True, 'deployment': {'max_sandboxes': 16}}
        gate = Gate.__new__(Gate)
        gate.private = self.path
        gate.config = config
        gate.emit = Mock()
        gate.hook = Mock(side_effect=TimeoutError('private transport details'))
        with patch('builtins.print') as log:
            gate.apply_internet(frame, operation, exact)
        log.assert_called_once()
        self.assertEqual(json.loads(log.call_args.args[0]), {
            'operation_id': operation.name, 'action': 'internet-apply', 'failure': 'TimeoutError',
        })
        pending = source / 'internet-work.json'
        self.assertFalse(read(pending).get('done', False))

        restarted = Gate.__new__(Gate)
        restarted.private = self.path
        restarted.config = config
        restarted.current = {**frame, 'phase': 'recovery_required'}
        restarted.emit = Mock()
        restarted.hook = Mock(side_effect=[SandboxInternetOffNotPersistedError('persistence'), {'verified': True}])
        with patch('fleet_gate.time.time', return_value=1000), patch('builtins.print') as log:
            restarted.recover_internet()
            self.assertEqual(read(pending)['reason'], 'sandbox_internet_off_not_persisted')
            restarted.recover_internet()
        log.assert_called_once()
        self.assertEqual(json.loads(log.call_args.args[0]), {
            'operation_id': operation.name, 'action': 'internet-close', 'failure': 'SandboxInternetOffNotPersistedError',
        })
        restarted.hook.assert_called_once_with('internet-close', operation / 'internet-request.json')
        with patch('fleet_gate.time.time', return_value=1010):
            restarted.recover_internet()
            self.assertTrue(read(pending)['done'])
            self.assertEqual(read(pending)['reason'], 'sandbox_internet_closed')
            restarted.recover_internet()
        self.assertEqual(restarted.hook.call_count, 2)

    def test_disabling_closes_and_stays_closed_if_canary_is_unavailable(self):
        with tempfile.TemporaryDirectory() as root, \
                patch.object(fleet_host_remote, 'command', return_value='') as command, \
                patch.object(fleet_host_remote, 'smoke', side_effect=TimeoutError):
            with self.assertRaises(TimeoutError):
                fleet_host_remote.change_internet({'guest_egress': 'runtime-profile', 'managed_guest_egress': True})
            command.assert_called_once_with(fleet_host_remote.INTERNET_CONTROL, 'close')


if __name__ == '__main__':
    unittest.main()
