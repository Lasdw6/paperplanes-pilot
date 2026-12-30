"""Use the reviewed Linux EC2, storage and networking rates for guided capacity."""
from decimal import Decimal
import json
from pathlib import Path
import sys

OHIO_PRICE_SOURCE = (
    "https://b0.p.awsstatic.com/pricing/2.0/meteredUnitMaps/ec2/USD/current/"
    "ec2-ondemand-without-sec-sel/US%20East%20%28Ohio%29/Linux/index.json"
)
# AWS Ohio metered-unit maps published December 24 and December 28, 2026.
OHIO_ON_DEMAND = {
    "c8i.2xlarge": "0.37484",
    "c8i.4xlarge": "0.74968",
    "c8i.8xlarge": "1.49936",
    "c8i.xlarge": "0.18742",
    "m8i.xlarge": "0.21168",
    "m8i.2xlarge": "0.42336",
    "m8i.4xlarge": "0.84672",
    "m8i.8xlarge": "1.69344",
    "r8i.2xlarge": "0.55568",
    "r8i.4xlarge": "1.11136",
    "r8i.8xlarge": "2.22272",
    "c5d.metal": "4.608",
    "c7i.metal-24xl": "4.284",
    "m7i.metal-24xl": "4.83840",
    "r7i.metal-24xl": "6.35040",
    "r7iz.metal-16xl": "5.952",
}


def add_guided_prices(prices):
    instances = prices["regions"]["us-east-2"]["instances"]
    for instance, hourly in OHIO_ON_DEMAND.items():
        instances.setdefault(instance, {})["on_demand"] = Decimal(hourly)
        prices["sources"].setdefault(instance, OHIO_PRICE_SOURCE)


def add_regional_prices(prices, snapshot):
    prices["as_of"] = snapshot["as_of"]
    for region, row in snapshot["regions"].items():
        prices["regions"][region] = {
            key: Decimal(value) for key, value in row.items() if key != "instances"
        } | {"instances": {kind: {market: Decimal(value) for market, value in rates.items()}
                          for kind, rates in row["instances"].items()}}
    prices["sources"].update(snapshot["sources"])


def main():
    sys.path.insert(0, str(Path.cwd().parent))
    import deployment

    add_guided_prices(deployment.PRICES)
    snapshot = Path(__file__).with_name("early-stack-prices.json")
    if snapshot.is_file():
        add_regional_prices(deployment.PRICES, json.loads(snapshot.read_bytes()))
    deployment.main()


if __name__ == "__main__":
    main()
