"""Select the early stack's runtime scope from its verified capacity table."""
import json
import re


CAPABILITY = "fleet.size-in-plan.v1"
REGIONS = ("us-east-2", "us-east-1", "us-west-2", "eu-west-1")
CAPACITY = ("max_sandboxes", "sandbox_volume_gib", "sandbox_volume_iops", "sandbox_volume_throughput")
ACTIVE = "approved-deployment.json"


class CandidateError(ValueError):
    def __init__(self, code, detail):
        self.code = code
        super().__init__(detail)


def verify_seed(config, trust):
    if (not isinstance(trust, dict) or trust.get("account_id") != config["account_id"]
            or trust.get("host_id") != config["host_id"]
            or trust.get("placement") != {"region": config["deployment"]["region"], "labels": {}}
            or {"max_sandboxes", "data_origin"} & trust.keys()):
        raise ValueError("early-stack trust must match the installation without selecting a host size, zone or origin")


def select(config, candidate):
    base = config["deployment"]
    kind = candidate.get("instance_type")
    types = config["early_stack"]["types"]
    if not isinstance(kind, str) or kind not in types:
        raise CandidateError("instance_type_not_qualified", "This server size is outside the stack's qualified hardware table.")
    row = types[kind]
    purchase, zones = candidate.get("purchase"), candidate.get("availability_zones")
    if (purchase not in row["purchase_options"] or not isinstance(zones, list)
            or not 1 <= len(zones) <= 3 or any(not isinstance(zone, str)
                                              or not re.fullmatch(re.escape(base["region"]) + r"[a-z]", zone) for zone in zones)
            or len(set(zones)) != len(zones)):
        raise CandidateError("instance_type_unavailable", "This size and purchase option are unavailable in the selected zones.")
    for field in (*CAPACITY, "virtualization"):
        if field in candidate and (type(candidate[field]) is not type(row[field]) or candidate[field] != row[field]):
            raise CandidateError("capacity_mismatch", "The requested capacity differs from the manager's pinned hardware table.")
    endpoint = candidate.get("endpoint")
    if not isinstance(endpoint, dict) or set(endpoint) != {"mode", "hostname", "public_zone_id"}:
        raise ValueError("select an endpoint for the early stack")
    mode, domain, zone = (endpoint[key] for key in ("mode", "hostname", "public_zone_id"))
    managed_zone = config["early_stack"].get("managed_zone_id")
    if (mode == "managed" and domain == config["early_stack"]["hostname"] and zone is None
            and managed_zone and re.fullmatch(r"Z[A-Z0-9]{1,31}", managed_zone)):
        public = {"mode": "public", "hostname": domain, "certificate_mode": "acm-dns",
                  "public_zone_id": managed_zone, "managed_public_zone": True}
    elif (mode == "byo" and isinstance(domain, str) and len(domain) <= 64
          and re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", domain)
          and isinstance(zone, str) and re.fullmatch(r"Z[A-Z0-9]{1,31}", zone) and zone != managed_zone):
        public = {"mode": "public", "hostname": domain, "certificate_mode": "acm-dns", "public_zone_id": zone}
    elif config.get("test_runtime_key_parameter") and mode == "private" and domain == config["early_stack"]["hostname"] and zone is None:
        public = {"mode": "private", "hostname": domain, "certificate_mode": "customer-tls"}
    else:
        raise ValueError("the endpoint is outside the reviewed configuration")
    if public["mode"] == "public" and len(zones) < 2:
        raise CandidateError("instance_type_unavailable", "A public runtime endpoint requires two supported zones.")
    # An extra server gets a public address of its own, with "extra." in front. A certificate allows 64 characters.
    if public["mode"] != "public" or len(domain) > 58:
        base = {key: value for key, value in base.items() if key != "extra_server"}
    return base | {key: row[key] for key in CAPACITY} | {
        "instance_type": kind, "virtualization": row["virtualization"], "purchase": purchase,
        "availability_zones": zones, "endpoint": public, "pin_agent_capacity": True,
    }


def plan_candidate(host, endpoint):
    if endpoint["mode"] == "public" and "publicZoneId" not in endpoint:
        raise ValueError("the reviewed public endpoint must include its zone selection")
    zone = endpoint.get("publicZoneId")
    return {"instance_type": host["instance"], "purchase": host["market"], "availability_zones": host["zones"],
            "endpoint": {"mode": "private" if endpoint["mode"] == "private" else "byo" if zone else "managed",
                         "hostname": endpoint["domain"], "public_zone_id": zone}}


def scoped(config, deployment):
    return config | {"deployment": deployment,
                     "aws_guard": config["aws_guard"] | {"instance_types": [deployment["instance_type"]]}}


def active(config, private):
    marker = private / ACTIVE
    if not config.get("early_stack") or not marker.exists():
        return config
    # The marker is written by the gate only after checking the owner's approval.
    with marker.open("rb") as stream:
        deployment = json.load(stream)
    return scoped(config, deployment) | {"early_active": True}


def enrollment_bytes(trust, deployment):
    placement = dict(trust["placement"], zone=deployment["availability_zones"][0])
    document = trust | {"data_origin": "https://" + deployment["endpoint"]["hostname"], "placement": placement,
                        "max_sandboxes": deployment["max_sandboxes"]}
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
