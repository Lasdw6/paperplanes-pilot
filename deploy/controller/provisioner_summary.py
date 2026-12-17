"""Add the reviewed Ohio Try price to the pinned runtime estimator."""
from decimal import Decimal
from pathlib import Path
import sys


def main():
    sys.path.insert(0, str(Path.cwd().parent))
    import deployment

    deployment.PRICES["regions"]["us-east-2"]["instances"]["c8i.2xlarge"] = {"on_demand": Decimal("0.37484")}
    deployment.PRICES["sources"]["c8i.2xlarge"] = (
        "https://b0.p.awsstatic.com/pricing/2.0/meteredUnitMaps/ec2/USD/current/"
        "ec2-ondemand-without-sec-sel/US%20East%20%28Ohio%29/Linux/index.json"
    )
    deployment.main()


if __name__ == "__main__":
    main()
