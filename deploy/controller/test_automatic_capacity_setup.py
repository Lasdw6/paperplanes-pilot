import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from automatic_capacity import Ledger
from automatic_capacity_plan import DAY, parse
from automatic_capacity_setup import PRICES, Setup, disk_price
from aws_guard import GuardDenied
from early_stack import select
from fleet_gate import EXTRA_JOURNAL, Gate, read, write
import provisioner_bootstrap as setup
import test_early_stack

REGION = test_early_stack.REGION
LARGE = {"max_sandboxes": 16, "sandbox_volume_gib": 161, "sandbox_volume_iops": 3000, "sandbox_volume_throughput": 139}
MAIN, SCOPE_ID = "i-00000000000000001", str(uuid4())
# The names and values follow the `handoff` output of the runtime's Terraform module.
HANDOFF = {
    "host": {"instance_id": MAIN}, "network": {"vpc_id": "vpc-1", "nat_public_ip": "192.0.2.1"},
    "extra_server": {
        "hostname": "extra.runtime.example.test", "data_origin": "https://extra.runtime.example.test",
        "subnet_id": "subnet-00000000000000001", "zone_id": "use2-az1", "interface_id": "eni-00000000000000001",
        "private_ip": "10.40.1.9", "ami_id": "ami-00000000000000001",
        "profile_arn": "arn:aws:iam::123456789012:instance-profile/ppr-example-runtime",
        "types": {"c8i.4xlarge": {"max_sandboxes": 16, "sandbox_volume_gib": 161, "template_id": "lt-00000000000000001",
                                  "template_version": "2", "template_sha256": "e" * 64}}}}


class SetupTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root, self.private = Path(folder.name), Path(folder.name) / "private"
        self.private.mkdir()
        self.config = {
            "extra_server": {"role_arn": "arn:aws:iam::123456789012:role/extra"}, "early_stack": {"types": {}},
            "authority": {}, "aws_guard": {"log_group": "x", "mutations_per_minute": 9, "required_tags": {"Name": "ppr-example"}},
            "deployment": {"name": "ppr-example", "account_id": "123456789012", "region": REGION,
                           "instance_type": "c8i.4xlarge", "runtime": {"tag": "v0.1.0"}, "build_digest": "sha256:" + "a" * 64,
                           "extra_server": {"types": {"c8i.4xlarge": LARGE}}}}
        write(self.root / "gate.json", self.config)
        write(self.root / "host.json", {"profile": "host"})
        self.scope = {"account_id": "alice", "aws_account_id": "123456789012", "setup_id": SCOPE_ID,
                      "manager_id": SCOPE_ID, "epoch": str(uuid4())}
        self.ledger = Ledger(self.private / EXTRA_JOURNAL, self.scope)
        self.ledger.initialize()
        self.setup = Setup(self.ledger, state=self.root, gate=self.root / "gate.json", host=self.root / "host.json")
        self.gate = Gate.__new__(Gate)
        self.gate.config, self.gate.private = self.config, self.private

    def progress(self, phase, handoff=HANDOFF):
        operation = str(uuid4())
        (self.private / operation).mkdir()
        if handoff:
            write(self.private / operation / "handoff.json", handoff)
        self.gate.remember_extra_slot({"operation_id": operation, "phase": phase})

    def approve(self):
        exact = self.ledger.prepare(self.setup.installed(), {
            "instance_type": "c8i.4xlarge", "lifetime_seconds": DAY, "monthly_micros": 50_000_000})["exact"]
        self.ledger.approve(exact, {"signature": "x"}, trust="", verify=Mock())
        return exact

    def test_the_offer_appears_with_the_checked_setup_and_goes_with_it(self):
        for phase in ("preparing", "applying", "verifying"):
            self.progress(phase)
        self.progress("verified", HANDOFF | {"extra_server": None})
        self.assertIsNone(self.setup.installed())
        self.assertIsNone(self.setup.worker())
        self.progress("verified")
        exact = self.approve()
        plan = parse(exact)
        self.assertEqual((plan["main_instance_id"], plan["slot"]["interface_id"], plan["slot"]["template_version"],
                          plan["server"]), (MAIN, "eni-00000000000000001", "2", {"instance_type": "c8i.4xlarge", "sandboxes": 16}))
        self.assertEqual(self.ledger.exact(1), exact)
        worker = self.setup.worker()
        self.assertIs(self.setup.worker(), worker)
        self.assertEqual(worker.cloud.tags, {"Name": "ppr-example", "PaperplanesElasticSlot": "ppr-example"})
        self.assertEqual(worker.servers.network(), HANDOFF["network"])
        self.progress("verified", HANDOFF | {"host": {"instance_id": "i-00000000000000002"}})
        self.assertIsNot(self.setup.worker(), worker)
        self.assertEqual(self.ledger.status(installed=self.setup.installed())["state"], "setup_changed")
        self.progress("empty", None)
        self.assertIsNone(self.setup.installed())

    def test_prices_come_from_this_release(self):
        prices = json.loads(PRICES.read_bytes())["regions"][REGION]
        self.progress("verified")
        offer, = self.setup.installed()["offers"]
        self.assertEqual(offer["compute_micros_per_hour"], 749_680)
        # 185 GiB at $0.08 and 14 MiB/s above the free 125 at $0.04, over 730 hours, rounded up.
        self.assertEqual(offer["storage_micros_per_hour"], 21_042)
        self.assertGreater(disk_price(prices, LARGE | {"sandbox_volume_iops": 3001}), 21_042)
        # A type that this release has no price for is not offered, and an approval for it starts nothing.
        self.approve()
        book = json.loads(PRICES.read_bytes())
        del book["regions"][REGION]["instances"]["c8i.4xlarge"]
        self.setup.prices = self.root / "prices.json"
        self.setup.prices.write_text(json.dumps(book))
        self.assertEqual(self.setup.installed()["offers"], [])
        self.assertEqual(self.ledger.status(installed=self.setup.installed())["state"], "setup_changed")

    def test_a_removal_needs_the_switch_off_and_no_extra_server(self):
        self.progress("verified")
        write(self.root / "extra.json", {"scope": self.scope})
        with patch("fleet_gate.EXTRA_CONFIG", self.root / "extra.json"):
            self.gate.check_extra_server()
            self.approve()
            with self.assertRaisesRegex(GuardDenied, "Turn them off"):
                self.gate.check_extra_server()
            # An approved removal turns the switch off itself, and then nothing new can start.
            self.gate.check_extra_server(switch_off=True)
            self.assertEqual(self.ledger.status()["state"], "off")
            self.approve()
            self.ledger.demand(str(uuid4()))
            with self.assertRaisesRegex(GuardDenied, "extra server"):
                self.gate.check_extra_server(switch_off=True)
            self.gate.config = {}
            self.gate.check_extra_server(switch_off=True)

    def test_an_interrupted_first_setup_starts_over_and_a_finished_one_keeps_its_approvals(self):
        config = {"console_account": "alice", "aws_account": "123456789012", "attempt": SCOPE_ID}
        journal, settings = self.private / EXTRA_JOURNAL, self.root / "automatic-capacity.json"
        journal.write_bytes(b"")
        with patch.multiple(setup, CONF=self.root, STATE=self.root), patch("bootstrap.os.fchown"):
            setup.prepare_extra_server(config, "/passkeys")
            scope = read(settings)["scope"]
            self.assertEqual(Ledger(journal, scope).status()["state"], "off")
            before = journal.read_bytes()
            setup.prepare_extra_server(config, "/passkeys")
        self.assertEqual((read(settings), journal.read_bytes()), ({"passkeys": "/passkeys", "scope": scope}, before))

    def test_only_nested_on_demand_types_get_a_template(self):
        row = LARGE | {"virtualization": "nested", "purchase_options": ["on-demand", "spot"]}
        self.assertEqual(setup.extra_types({
            "c8i.4xlarge": row, "c7i.metal-24xl": row | {"virtualization": "metal"},
            "m8i.4xlarge": row | {"purchase_options": ["spot"]}}), {"c8i.4xlarge": LARGE})

    def test_an_address_that_is_too_long_gets_no_extra_server(self):
        fixture = test_early_stack.EarlyStackTests()
        fixture.setUp()
        config = copy.deepcopy(fixture.config)
        config["deployment"]["extra_server"] = {"types": {"c8i.4xlarge": LARGE}}
        for length, kept in ((58, True), (59, False)):
            hostname = "a" * (length - 13) + ".example.test"
            config["early_stack"]["hostname"] = hostname
            selected = select(config, {"instance_type": "c8i.4xlarge", "purchase": "spot",
                                       "availability_zones": [REGION + "a", REGION + "b"],
                                       "endpoint": {"mode": "managed", "hostname": hostname, "public_zone_id": None}})
            self.assertEqual((len(hostname), "extra_server" in selected), (length, kept))


if __name__ == "__main__":
    unittest.main()
