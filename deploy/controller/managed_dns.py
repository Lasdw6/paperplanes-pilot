"""Report the controller's public zone and check its visible delegation."""
import re
import time


AWS_NS = re.compile(r"ns-[0-9]+\.awsdns-[0-9]+\.(?:com|net|org|co\.uk)")
PARENT_NS_TTL_SECONDS = 60
PARENT_CLEAR_MARGIN_SECONDS = 120
ZONE_APEX = "paperplanes.sh"
MANAGED_PARENTS = ("run.paperplanes.sh", "test.run.paperplanes.sh")
MANAGED_PARENT = MANAGED_PARENTS[0]


def zone_report(host):
    endpoint = host.deployment["endpoint"]
    zone_id = endpoint["public_zone_id"]
    result = host.aws("route53", "get-hosted-zone", "--id", zone_id)
    zone = result["HostedZone"]
    servers = {server.lower().rstrip(".") for server in result["DelegationSet"]["NameServers"]}
    if (zone["Id"].removeprefix("/hostedzone/") != zone_id or zone["Config"]["PrivateZone"]
            or zone["Name"].lower().rstrip(".") != endpoint["hostname"]
            or len(servers) != 4 or not all(AWS_NS.fullmatch(server) for server in servers)):
        raise ValueError("The managed public hosted zone did not match this installation.")
    return {"hostname": endpoint["hostname"], "zone_id": zone_id, "name_servers": sorted(servers)}


def _normalize(name):
    return name.lower().rstrip(".")


def _parse_dig(output):
    status = None
    answers = []
    authority = []
    section = None
    for line in output.splitlines():
        if line.startswith(";; ->>HEADER<<-"):
            match = re.search(r"status:\s*([A-Z]+)", line)
            if match:
                status = match.group(1)
            continue
        if line.startswith(";; ANSWER SECTION"):
            section = "answers"
            continue
        if line.startswith(";; AUTHORITY SECTION"):
            section = "authority"
            continue
        if not line.strip() or line.startswith(";"):
            continue
        parts = line.split()
        if len(parts) < 5 or parts[3] != "NS":
            continue
        record = {"name": _normalize(parts[0]), "data": _normalize(parts[4])}
        if section == "authority":
            authority.append(record)
        else:
            answers.append(record)
    return {"status": status or "UNKNOWN", "answers": answers, "authority": authority}


def _dig(run, *args):
    output = run("dig", "+noall", "+authority", "+answer", "+comments", "+time=2", "+tries=1", *args, timeout=4)
    return _parse_dig(output)


def parent_zone_nameservers(zone_apex=ZONE_APEX, run=None):
    run = run or (lambda *cmd, timeout=4: __import__("subprocess").check_output([*cmd], text=True, timeout=timeout))
    result = _dig(run, zone_apex + ".", "NS")
    if result["status"] not in {"NOERROR", "NXDOMAIN"}:
        raise ValueError("Parent zone nameservers are unavailable")
    servers = [record["data"] for record in result["answers"] if record["name"] == _normalize(zone_apex)]
    if not servers:
        raise ValueError("Parent zone nameservers are unavailable")
    return servers


def _delegation_names(parsed, hostname):
    target = _normalize(hostname)
    names = []
    for section in (parsed["answers"], parsed["authority"]):
        for record in section:
            if record["name"] == target:
                names.append(record["data"])
    return names


def authoritative_delegation(hostname, parent_ns, run):
    observed = []
    for server in parent_ns:
        # The controller VPC is IPv4-only. Query each parent directly and
        # leave dig's TCP fallback enabled for truncated UDP replies.
        parsed = _dig(run, "-4", "+norecurse", "@" + server, hostname + ".", "NS")
        if parsed["status"] == "SERVFAIL":
            raise ValueError("Authoritative DNS query failed")
        if parsed["status"] not in {"NOERROR", "NXDOMAIN"}:
            raise ValueError("Authoritative DNS returned an unexpected status")
        observed.append(set(_delegation_names(parsed, hostname)))
    if not observed:
        return set()
    live = observed[0]
    for names in observed[1:]:
        if names != live:
            raise ValueError("Parent nameservers reported different delegated NS sets")
    return live


def managed_parent_for_hostname(hostname):
    host = _normalize(hostname)
    for managed_parent in MANAGED_PARENTS:
        parent = _normalize(managed_parent)
        if host == parent or not host.endswith("." + parent):
            continue
        prefix = host[:-(len(parent) + 1)]
        if not prefix.startswith("p-") or not re.fullmatch(r"p-[0-9a-f]{32}", prefix):
            raise ValueError("Managed DNS hostname has an invalid label")
        return managed_parent
    raise ValueError("Managed DNS hostname has an invalid label")


def parent_zone_for_hostname(hostname, managed_parent=None):
    managed_parent_for_hostname(hostname) if managed_parent is None else None
    return ZONE_APEX


def check_delegation(report, run):
    parent_ns = parent_zone_nameservers(ZONE_APEX, run)
    live = authoritative_delegation(report["hostname"], parent_ns, run)
    if live != set(report["name_servers"]):
        raise ValueError("Public DNS does not delegate to the exact nameservers assigned by Route 53.")
    return "Public DNS delegates to the four customer Route 53 nameservers"


def assert_parent_delegation_removed(hostname, run, deadline_unix, parent_zone=None):
    """Require parent NS removal at the zone apex authoritative nameservers."""
    if deadline_unix is None:
        raise ValueError("Parent delegation clear deadline is required")
    managed_parent_for_hostname(hostname)
    parent_zone = parent_zone or ZONE_APEX
    if parent_zone != ZONE_APEX:
        raise ValueError("Managed DNS parent zone does not match the configured apex")
    parent_ns = parent_zone_nameservers(parent_zone, run)
    if authoritative_delegation(hostname, parent_ns, run):
        raise ValueError("Parent delegation still publishes nameservers in public DNS.")
    if time.time() < deadline_unix:
        raise ValueError("Parent delegation removal is still inside its safety deadline.")
