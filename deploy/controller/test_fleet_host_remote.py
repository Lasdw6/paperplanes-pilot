import io
import json
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

import fleet_host_remote


class FleetHostRemoteTests(unittest.TestCase):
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

    def test_inventory_refusal_releases_acquired_fence(self):
        with patch.object(fleet_host_remote, 'runtime', side_effect=[
            {'fence_token': 'token', 'inventory': {'items': [{'state': 'running'}]}},
            None,
        ]) as runtime:
            with self.assertRaisesRegex(ValueError, 'protected or retained'):
                fleet_host_remote.teardown_fence_view('00000000-0000-4000-8000-000000000001')
            runtime.assert_any_call('DELETE', 'admission/teardown-fence', 'admin',
                                    {'fence_token': 'token', 'lease_ms': fleet_host_remote.FENCE_LEASE_MS})


if __name__ == "__main__":
    unittest.main()
