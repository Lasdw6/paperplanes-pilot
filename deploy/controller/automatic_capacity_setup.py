"""What this manager can offer as an extra server: the prepared slot in AWS and the prices of this release."""
from decimal import Decimal, ROUND_CEILING
import json
from pathlib import Path

from automatic_capacity_aws import open_slot
from automatic_capacity_enroll import Servers
from automatic_capacity_plan import canonical, digest
from automatic_capacity_worker import Worker
from early_stack import active
from fleet_gate import CONFIG, EXTRA_SLOT, STATE, read
from fleet_host import HOST_CONFIG

PRICES = Path(__file__).with_name("early-stack-prices.json")
LIMITS = {"start_seconds": 1200, "drain_seconds": 600}
ROOT_GIB = 24  # deploy/terraform/aws/extra.tf in the runtime
HOURS_PER_MONTH = 730


def micros(dollars):
    return int((dollars * 1_000_000).to_integral_value(ROUND_CEILING))


def disk_price(prices, server):
    """Two gp3 disks per hour. 3,000 IOPS and 125 MiB/s come with each disk."""
    month = ((ROOT_GIB + server["sandbox_volume_gib"]) * Decimal(prices["gp3_gib_month"])
             + max(0, (server.get("sandbox_volume_iops") or 3000) - 3000) * Decimal(prices["gp3_iops_month"])
             + max(0, (server.get("sandbox_volume_throughput") or 125) - 125) * Decimal(prices["gp3_throughput_month"]))
    return micros(month / HOURS_PER_MONTH)


def describe(gate, ready, book):
    """The fixed parts of a plan. `ready` is what the gate saved after the setup was applied and checked."""
    deployment, slot = gate["deployment"], ready["slot"]
    prices = book["regions"][deployment["region"]]
    asked = deployment["extra_server"]["types"]
    return {
        "runtime_version": deployment["runtime"]["tag"], "guest_sha256": deployment["build_digest"].removeprefix("sha256:"),
        "main_instance_id": ready["main_instance_id"], "main_instance_type": deployment["instance_type"],
        "slot": {"region": deployment["region"], "zone_id": slot["zone_id"], "subnet_id": slot["subnet_id"],
                 "interface_id": slot["interface_id"], "image_id": slot["ami_id"], "profile_arn": slot["profile_arn"],
                 "hostname": slot["hostname"], "market": "on-demand"},
        "price_version": book["as_of"], "limits": LIMITS,
        "offers": [{"instance_type": kind, "sandboxes": server["max_sandboxes"],
                    "compute_micros_per_hour": micros(Decimal(prices["instances"][kind]["on_demand"])),
                    "storage_micros_per_hour": disk_price(prices, asked[kind]),
                    "launch_micros": 1,  # AWS charges nothing for a start, and a plan needs a number above zero.
                    **{key: server[key] for key in ("template_id", "template_version", "template_sha256")}}
                   for kind, server in sorted(slot["types"].items())
                   if kind in prices["instances"]]}  # Without a price in this release a type is not offered.


class Setup:
    """Reads the setup again at every step, because its first server or a new one can come at any time."""

    def __init__(self, ledger, *, state=STATE, gate=CONFIG, host=HOST_CONFIG, prices=PRICES):
        self.ledger, self.private = ledger, Path(state) / "private"
        self.gate_file, self.host_file, self.prices = gate, host, prices
        self.built = (None, None)

    def ready(self):
        path = self.private / EXTRA_SLOT
        return read(path) if path.exists() else None

    def installed(self):
        """None until the setup has been applied and its main server was checked."""
        ready = self.ready()
        return describe(self.gate(), ready, json.loads(self.prices.read_bytes())) if ready else None

    def gate(self):
        return active(read(self.gate_file), self.private)

    def worker(self):
        ready = self.ready()
        if ready is None:
            return None
        gate = self.gate()
        key = digest(canonical([gate, ready]))
        if self.built[0] != key:
            gate["extra_server"] = {**gate["extra_server"], "interface_id": ready["slot"]["interface_id"]}
            servers = Servers(gate, read(self.host_file), self.private, network=lambda: ready["network"],
                              plans=self.ledger.exact)
            self.built = key, Worker(self.ledger, open_slot(gate, self.private), servers)
        return self.built[1]
