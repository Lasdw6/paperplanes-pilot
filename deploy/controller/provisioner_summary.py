"""Provide the Try price when using an older Ohio runtime estimator."""
from decimal import Decimal
from pathlib import Path
import sys


def main():
    sys.path.insert(0, str(Path.cwd().parent))
    import deployment

    ohio = deployment.PRICES["regions"].get("us-east-2")
    if ohio is not None and "c8i.2xlarge" not in ohio["instances"]:
        ohio["instances"]["c8i.2xlarge"] = {"on_demand": Decimal("0.37484")}
        deployment.PRICES["sources"]["c8i.2xlarge"] = (
            "https://b0.p.awsstatic.com/pricing/2.0/meteredUnitMaps/ec2/USD/current/"
            "ec2-ondemand-without-sec-sel/US%20East%20%28Ohio%29/Linux/index.json"
        )
    deployment.main()


if __name__ == "__main__":
    main()
