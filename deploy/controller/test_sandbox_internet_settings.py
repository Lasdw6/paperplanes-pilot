import json
import subprocess
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import Mock, call, patch

import fleet_host_remote
from fleet_gate import Gate, digest, encoded, read, write


class InternetSettingsTests(unittest.TestCase):
    def test_gate_binds_the_host_and_requires_approval_before_applying(self):
        with tempfile.TemporaryDirectory() as root:
            gate = Gate.__new__(Gate)
            gate.private = Path(root)
            gate.config = {"host_id": "fixture", "sandbox_internet_toggle": True}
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
                patch.object(fleet_host_remote, 'INTERNET_STATE', Path(root) / 'mode'), \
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
            command.side_effect = ['', subprocess.CalledProcessError(1, 'close')]
            with self.assertRaises(subprocess.CalledProcessError):
                fleet_host_remote.change_internet(document)
            command.side_effect = None
            check.side_effect = subprocess.CalledProcessError(1, 'firewall')
            command.reset_mock()
            smoke.reset_mock()
            with self.assertRaises(subprocess.CalledProcessError):
                fleet_host_remote.change_internet(document)
            command.assert_not_called()
            smoke.assert_not_called()

    def test_host_rejects_expired_and_overlapping_operations(self):
        import fcntl

        with tempfile.TemporaryDirectory() as root, \
                patch.object(fleet_host_remote, 'ROOT', Path(root)), \
                patch.object(fleet_host_remote, 'change_internet') as apply, \
                patch.object(fleet_host_remote, 'command') as command:
            off = {'guest_egress': 'runtime-profile', 'managed_guest_egress': True, 'expires_at_ms': 1}
            on = {**off, 'guest_egress': 'internet'}
            with self.assertRaises(ValueError):
                fleet_host_remote.locked_internet_action('internet-apply', on)
            with (Path(root) / 'internet-operation.lock').open('a') as other:
                fcntl.flock(other, fcntl.LOCK_EX)
                with self.assertRaises(BlockingIOError):
                    fleet_host_remote.locked_internet_action('internet-apply', off)
            apply.assert_not_called()
            self.assertEqual(fleet_host_remote.locked_internet_action('internet-close', off), {'verified': True})
            command.assert_called_once_with(fleet_host_remote.INTERNET_CONTROL, 'close')
            fleet_host_remote.locked_internet_action('internet-apply', off)
            apply.assert_called_once_with(off)

    def test_disabling_closes_and_stays_closed_if_canary_is_unavailable(self):
        with tempfile.TemporaryDirectory() as root, \
                patch.object(fleet_host_remote, 'INTERNET_STATE', Path(root) / 'mode'), \
                patch.object(fleet_host_remote, 'command', return_value='') as command, \
                patch.object(fleet_host_remote, 'smoke', side_effect=TimeoutError):
            fleet_host_remote.INTERNET_STATE.write_text('on')
            with self.assertRaises(TimeoutError):
                fleet_host_remote.change_internet({'guest_egress': 'runtime-profile', 'managed_guest_egress': True})
            command.assert_called_once_with(fleet_host_remote.INTERNET_CONTROL, 'close')


if __name__ == '__main__':
    unittest.main()
