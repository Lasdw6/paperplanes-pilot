"""The exact bytes an owner approves for one automatic extra server, and what that server can cost."""
from datetime import datetime, timezone
from hashlib import sha256
import json
import re
from uuid import UUID

FORMAT = "paperplanes.automatic-capacity.plan.v1"
END_FORMAT = "paperplanes.automatic-capacity.end.v1"
HOUR = 3_600
DAY = 24 * HOUR
APPROVAL_SECONDS = 90 * DAY
END_SECONDS = 600
MIN_LIFETIME = 2 * HOUR
MAX_LIFETIME = 72 * HOUR
DEFAULT_LIFETIME = DAY
# The host shuts itself down at the end of its lifetime. AWS can bill a little past that.
SHUTDOWN_SECONDS = 300
MAX_BYTES = 8192
MAX_VALUE = 2**53 - 1
PATTERNS = {
    "account_id": r"[A-Za-z0-9_-]{1,128}",
    "aws_account_id": r"[0-9]{12}",
    "instance": r"i-[0-9a-f]{17}",
    "instance_type": r"[a-z0-9-]{2,24}\.[a-z0-9-]{2,24}",
    "template": r"lt-[0-9a-f]{17}",
    "template_version": r"[1-9][0-9]{0,8}",
    "image": r"ami-[0-9a-f]{17}",
    "subnet": r"subnet-[0-9a-f]{17}",
    "interface": r"eni-[0-9a-f]{17}",
    "region": r"[a-z]{2}(?:-[a-z]+)+-[1-9]",
    "zone": r"[a-z0-9]{2,12}-az[1-9][0-9]?",
    "sha256": r"[0-9a-f]{64}",
    "version": r"[A-Za-z0-9._-]{1,64}",
    "dns": r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?",
}


def canonical(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def digest(exact):
    return sha256(exact.encode("ascii")).hexdigest()


def fields(value, names):
    if type(value) is not dict or set(value) != set(names.split()):
        raise ValueError("unexpected automatic capacity fields")


def uuid_text(value):
    if not isinstance(value, str) or str(UUID(value)) != value or UUID(value).int == 0:
        raise ValueError("invalid automatic capacity identity")


def match(value, name):
    if not isinstance(value, str) or re.fullmatch(PATTERNS[name], value) is None:
        raise ValueError("invalid automatic capacity " + name)


def number(value, low=1, high=MAX_VALUE):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("automatic capacity number outside its bounds")


def parse(exact):
    if not isinstance(exact, str) or len(exact) > MAX_BYTES or not exact.isascii():
        raise ValueError("invalid automatic capacity bytes")
    try:
        plan = json.loads(exact)
        if canonical(plan) != exact:
            raise ValueError("automatic capacity plan must use canonical bytes")
    except (RecursionError, OverflowError) as error:
        raise ValueError("invalid automatic capacity plan") from error
    fields(plan, "format account_id aws_account_id setup_id manager_id epoch revision nonce issued_at expires_at "
                 "runtime_version guest_sha256 main_instance_id slot server pricing limits")
    if plan["format"] != FORMAT:
        raise ValueError("unsupported automatic capacity plan")
    for name in ("setup_id", "manager_id", "epoch", "nonce"):
        uuid_text(plan[name])
    for name in ("account_id", "aws_account_id"):
        match(plan[name], name)
    match(plan["main_instance_id"], "instance")
    match(plan["runtime_version"], "version")
    match(plan["guest_sha256"], "sha256")
    number(plan["revision"])
    number(plan["issued_at"], high=4_102_444_800)
    number(plan["expires_at"], plan["issued_at"] + 1, plan["issued_at"] + APPROVAL_SECONDS)

    slot = plan["slot"]
    fields(slot, "template_id template_version template_sha256 region zone_id subnet_id interface_id "
                 "image_id profile_arn hostname market")
    if slot["market"] != "on-demand":
        raise ValueError("unsupported automatic capacity market")
    for key, pattern in {"template_id": "template", "template_version": "template_version",
                         "template_sha256": "sha256", "region": "region", "zone_id": "zone", "subnet_id": "subnet",
                         "interface_id": "interface", "image_id": "image", "hostname": "dns"}.items():
        match(slot[key], pattern)
    if not isinstance(slot["profile_arn"], str) or not re.fullmatch(
            rf'arn:aws:iam::{plan["aws_account_id"]}:instance-profile/[A-Za-z0-9_+=,.@-]{{1,128}}', slot["profile_arn"]):
        raise ValueError("invalid automatic capacity instance profile")

    server = plan["server"]
    fields(server, "instance_type sandboxes")
    match(server["instance_type"], "instance_type")
    number(server["sandboxes"], 1, 10_000)

    price = plan["pricing"]
    fields(price, "currency period source_version compute_micros_per_hour storage_micros_per_hour launch_micros")
    if (price["currency"], price["period"]) != ("USD", "UTC-month"):
        raise ValueError("unsupported automatic capacity billing")
    match(price["source_version"], "version")
    for name in ("compute_micros_per_hour", "storage_micros_per_hour", "launch_micros"):
        number(price[name], high=100_000_000)

    limits = plan["limits"]
    fields(limits, "monthly_micros lifetime_seconds start_seconds drain_seconds")
    number(limits["lifetime_seconds"], MIN_LIFETIME, MAX_LIFETIME)
    number(limits["start_seconds"], 60, 1800)
    number(limits["drain_seconds"], 60, 1800)
    # A budget that cannot pay for the shortest server would look switched on and never start one.
    number(limits["monthly_micros"], smallest_budget(plan), 100_000_000_000)
    return plan


def hourly_rate(plan):
    price = plan["pricing"]
    return price["compute_micros_per_hour"] + price["storage_micros_per_hour"]


def smallest_budget(plan):
    return sum(modeled_cost(plan, 0, MIN_LIFETIME + SHUTDOWN_SECONDS).values())


def longest_lease(plan):
    """A sandbox that asks for more than this is sure to fit only on the main server."""
    limits = plan["limits"]
    return limits["lifetime_seconds"] - limits["start_seconds"] - limits["drain_seconds"]


def billing_month(now):
    return datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m")


def modeled_cost(plan, start, end):
    """Round up in each UTC month. AWS charges at least 60 seconds."""
    if end < start:
        raise ValueError("automatic capacity clock moved backwards")
    end = max(end, start + 60)
    amounts = {}
    cursor = start
    while cursor < end:
        date = datetime.fromtimestamp(cursor, timezone.utc)
        boundary = datetime(date.year + (date.month == 12), date.month % 12 + 1, 1, tzinfo=timezone.utc)
        stop = min(end, int(boundary.timestamp()))
        amounts[billing_month(cursor)] = ((stop - cursor) * hourly_rate(plan) + HOUR - 1) // HOUR
        cursor = stop
    amounts[billing_month(start)] += plan["pricing"]["launch_micros"]
    return amounts


def still_offered(plan, installed):
    """The slot, the main server and the type are still the ones that the owner approved. Prices may differ."""
    kind = plan["server"]["instance_type"]
    offer = next((offer for offer in installed["offers"] if offer["instance_type"] == kind), None)
    template = ("template_id", "template_version", "template_sha256")
    return (offer is not None and offer["sandboxes"] == plan["server"]["sandboxes"]
            and plan["slot"] == {**installed["slot"], **{key: offer[key] for key in template}}
            and all(plan[key] == installed[key] for key in ("runtime_version", "guest_sha256", "main_instance_id")))


def processor(instance_type):
    """The part of the name that says which processor it has, such as 8i for c8i, m8i and r8i."""
    return re.sub(r"^[a-z]+", "", instance_type.split(".")[0])


def offers(installed):
    """Server types that can be the extra one. The main server's processor type comes first."""
    main = installed["main_instance_type"]

    def order(offer):
        kind = offer["instance_type"]
        return (processor(kind) != processor(main), kind != main,
                offer["compute_micros_per_hour"] + offer["storage_micros_per_hour"], kind)
    return sorted(installed["offers"], key=order)
