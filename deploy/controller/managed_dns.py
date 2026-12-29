"""Report the controller's public zone and check its visible delegation."""
import re
import time


AWS_NS = re.compile(r"ns-[0-9]+\.awsdns-[0-9]+\.(?:com|net|org|co\.uk)")
PARENT_NS_TTL_SECONDS = 60
PARENT_CLEAR_MARGIN_SECONDS = 120
ZONE_APEX = "paperplanes.sh"
MANAGED_PARENTS = ("run.paperplanes.sh", "test.run.paperplanes.sh")
MANAGED_PARENT = MANAGED_PARENTS[0]


def zone_report(host, zone_id=None):
    endpoint = host.deployment["endpoint"]
    zone_id = zone_id or endpoint["public_zone_id"]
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
    flags = set()
    answers = []
    authority = []
    section = None
    for line in output.splitlines():
        if line.startswith(";; ->>HEADER<<-"):
            match = re.search(r"status:\s*([A-Z]+)", line)
            if match:
                status = match.group(1)
            continue
        if line.startswith(";; flags:"):
            flags = set(line.removeprefix(";; flags:").split(";", 1)[0].split())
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
        if len(parts) < 5 or parts[2] != "IN" or section is None:
            continue
        record = {"name": _normalize(parts[0]), "type": parts[3], "data": _normalize(parts[4])}
        if section == "authority":
            authority.append(record)
        else:
            answers.append(record)
    return {"status": status or "UNKNOWN", "flags": flags, "answers": answers, "authority": authority}


def _dig(run, *args):
    output = run("dig", "+noall", "+authority", "+answer", "+comments", "+time=2", "+tries=1", *args, timeout=4)
    return _parse_dig(output)


def parent_zone_nameservers(zone_apex=ZONE_APEX, run=None):
    run = run or (lambda *cmd, timeout=4: __import__("subprocess").check_output([*cmd], text=True, timeout=timeout))
    result = _dig(run, zone_apex + ".", "NS")
    if result["status"] not in {"NOERROR", "NXDOMAIN"}:
        raise ValueError("Parent zone nameservers are unavailable")
    servers = _ns_names(result["answers"], _normalize(zone_apex))
    if not servers:
        raise ValueError("Parent zone nameservers are unavailable")
    return servers


def _ns_names(records, hostname):
    return [record["data"] for record in records if record["type"] == "NS" and record["name"] == hostname]


def authoritative_delegation(hostname, parent_ns, run, *, parent_zone=ZONE_APEX, ipv4_only=False):
    target = _normalize(hostname)
    parent = _normalize(parent_zone)
    if not parent_ns or not target.endswith("." + parent):
        raise ValueError("Expected authoritative nameservers for the parent zone")
    family = ("-4",) if ipv4_only else ()
    observed = []
    for server in parent_ns:
        # Keep dig's TCP fallback for truncated UDP replies.
        parsed = _dig(run, *family, "+norecurse", "@" + server, target + ".", "NS")
        if parsed["status"] == "SERVFAIL":
            raise ValueError("Authoritative DNS query failed")
        if parsed["status"] not in {"NOERROR", "NXDOMAIN"}:
            raise ValueError("Authoritative DNS returned an unexpected status")
        if "tc" in parsed["flags"]:
            raise ValueError("Authoritative DNS reply is truncated")
        answers = _ns_names(parsed["answers"], target)
        referrals = _ns_names(parsed["authority"], target)
        authoritative = "aa" in parsed["flags"]
        soa_owners = {record["name"] for record in parsed["authority"] if record["type"] == "SOA"}
        if not answers and not referrals:
            if not authoritative or parent not in soa_owners:
                raise ValueError("DNS response did not prove absence at the authoritative parent")
        elif (parsed["status"] != "NOERROR" or
              not authoritative and (parsed["answers"] or soa_owners or not referrals)):
            raise ValueError("DNS response did not prove delegation at the authoritative parent")
        observed.append(set(answers + referrals))
    live = observed[0]
    for names in observed[1:]:
        if names != live:
            raise ValueError("Parent nameservers reported different delegated NS sets")
    return live


def managed_parent_for_hostname(hostname):
    host = _normalize(hostname)
    for managed_parent in sorted(MANAGED_PARENTS, key=len, reverse=True):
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
    live = authoritative_delegation(report["hostname"], parent_ns, run, ipv4_only=True)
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
    if authoritative_delegation(hostname, parent_ns, run, parent_zone=parent_zone):
        raise ValueError("Parent delegation still publishes nameservers in public DNS.")
    if time.time() < deadline_unix:
        raise ValueError("Parent delegation removal is still inside its safety deadline.")
