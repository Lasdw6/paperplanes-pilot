import unittest

from managed_dns import assert_parent_delegation_removed, authoritative_delegation, parent_zone_nameservers


def apex_query(cmd):
    return len(cmd) >= 2 and cmd[-2] == "paperplanes.sh."


HEADER = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"
ANSWER = ";; ANSWER SECTION:\n"
AUTHORITY = ";; AUTHORITY SECTION:\n"
AUTHORITATIVE = ";; flags: qr aa; QUERY: 1, ANSWER: 0\n"
PARENT_SOA = "paperplanes.sh. 60 IN SOA ns-parent.example. dns.example. 1 2 3 4 5\n"


class ManagedDnsTests(unittest.TestCase):
    def test_referral_is_not_treated_as_live_delegation(self):
        def run(*cmd, timeout=4):
            if apex_query(cmd):
                return HEADER + ANSWER + "paperplanes.sh. 300 IN NS ns-parent.example.\n"
            return HEADER + AUTHORITY + "run.paperplanes.sh. 300 IN NS ns-parent.example.\n"

        servers = parent_zone_nameservers(run=run)
        with self.assertRaisesRegex(ValueError, "did not prove absence"):
            authoritative_delegation("p-" + "a" * 32 + ".run.paperplanes.sh", servers, run)

    def test_ipv4_controller_accepts_referral_from_each_parent_without_recursion(self):
        hostname = "p-" + "d" * 32 + ".run.paperplanes.sh"
        parents = ["ns-first.example", "ns-second.example"]
        queried = []

        def run(*cmd, timeout=4):
            if "-4" not in cmd:
                raise TimeoutError("IPv6 is unreachable")
            self.assertIn("+norecurse", cmd)
            queried.append(cmd[-3])
            return HEADER + AUTHORITY + f"{hostname}. 60 IN NS ns-child.example.\n"

        self.assertEqual(authoritative_delegation(hostname, parents, run, ipv4_only=True), {"ns-child.example"})
        self.assertEqual(queried, ["@" + parent for parent in parents])

    def test_operator_can_prove_absence_without_forcing_ipv4(self):
        hostname = "p-" + "d" * 32 + ".run.paperplanes.sh"

        def run(*cmd, **_kwargs):
            self.assertNotIn("-4", cmd)
            if apex_query(cmd):
                return HEADER + ANSWER + "paperplanes.sh. 300 IN NS ns-parent.example.\n"
            return HEADER.replace("NOERROR", "NXDOMAIN") + AUTHORITATIVE + AUTHORITY + PARENT_SOA

        assert_parent_delegation_removed(hostname, run, 0)

    def test_rejects_cached_answers_and_negatives_without_the_parent_soa(self):
        hostname = "p-" + "d" * 32 + ".run.paperplanes.sh"
        positive = ANSWER + f"{hostname}. 60 IN NS ns-child.example.\n"
        for response in (positive, AUTHORITY + PARENT_SOA, AUTHORITATIVE,
                         AUTHORITATIVE + AUTHORITY + PARENT_SOA.replace("paperplanes.sh.", "other.example.", 1)):
            with self.subTest(response=response), self.assertRaisesRegex(ValueError, "did not prove"):
                authoritative_delegation(hostname, ["ns-parent.example"],
                                          lambda *_args, **_kwargs: HEADER + response)
        self.assertEqual(authoritative_delegation(hostname, ["ns-parent.example"],
                         lambda *_args, **_kwargs: HEADER + AUTHORITATIVE + positive), {"ns-child.example"})

    def test_servfail_is_not_treated_as_absence(self):
        header_ok = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"
        header_fail = ";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 2\n"

        def run(*cmd, timeout=4):
            if apex_query(cmd):
                return header_ok + ANSWER + "paperplanes.sh. 300 IN NS ns-parent.example.\n"
            return header_fail

        servers = parent_zone_nameservers(run=run)
        with self.assertRaisesRegex(ValueError, "Authoritative DNS query failed"):
            authoritative_delegation("p-" + "b" * 32 + ".run.paperplanes.sh", servers, run)

    def test_requires_matching_ns_from_every_parent_server(self):
        header = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"
        hostname = "p-" + "e" * 32 + ".run.paperplanes.sh"

        def run(*cmd, **kwargs):
            if len(cmd) >= 2 and cmd[-2] == "paperplanes.sh.":
                return header + ANSWER + "paperplanes.sh. 300 IN NS parent-a.example.\n"
            if any(arg == "@parent-a.example" for arg in cmd):
                return header + AUTHORITY + f"{hostname}. 60 IN NS ns-a.example.\n"
            if any(arg == "@parent-b.example" for arg in cmd):
                return header + AUTHORITY + f"{hostname}. 60 IN NS ns-b.example.\n"
            raise AssertionError(cmd)

        with self.assertRaisesRegex(ValueError, "different delegated NS sets"):
            authoritative_delegation(hostname, ["parent-a.example", "parent-b.example"], run)

    def test_clear_deadline_is_required(self):
        header = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n"

        def run(*_args, **_kwargs):
            return header + "paperplanes.sh. 300 IN NS ns-parent.example.\n"

        with self.assertRaisesRegex(ValueError, "deadline is required"):
            assert_parent_delegation_removed(
                "p-" + "c" * 32 + ".run.paperplanes.sh", run, None)


if __name__ == "__main__":
    unittest.main()
