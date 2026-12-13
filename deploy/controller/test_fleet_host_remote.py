import unittest
from unittest.mock import patch

import fleet_host_remote


class FleetHostRemoteTests(unittest.TestCase):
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