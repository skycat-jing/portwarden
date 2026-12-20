import unittest

from portwarden.model import Listener, Rule, Verdict
from portwarden.report import analyse, public_ports


def listener(address="0.0.0.0", port=22, process="sshd", proto="tcp", source="ss"):
    return Listener(address=address, port=port, process=process, proto=proto, source=source)


def allow(port, source=None, proto="tcp", interface=None):
    return Rule(action="allow", port=port, proto=proto, source=source, interface=interface)


def deny(port, proto="tcp"):
    return Rule(action="deny", port=port, proto=proto)


class VerdictTests(unittest.TestCase):
    def test_loopback_is_local(self):
        exposures = analyse([listener("127.0.0.1", 631)], [])
        self.assertEqual(exposures[0].verdict, Verdict.LOCAL)
        self.assertFalse(exposures[0].reachable)

    def test_ipv6_loopback_is_local(self):
        exposures = analyse([listener("::1", 631)], [])
        self.assertEqual(exposures[0].verdict, Verdict.LOCAL)

    def test_open_allow_is_public(self):
        exposures = analyse([listener(port=22)], [allow(22)])
        self.assertEqual(exposures[0].verdict, Verdict.PUBLIC)

    def test_restricted_allow_is_not_public(self):
        exposures = analyse([listener(port=5432)], [allow(5432, source="10.0.0.0/8")])
        self.assertEqual(exposures[0].verdict, Verdict.RESTRICTED)

    def test_interface_restriction_counts(self):
        exposures = analyse([listener(port=9100)], [allow(9100, interface="tailscale0")])
        self.assertEqual(exposures[0].verdict, Verdict.RESTRICTED)

    def test_explicit_deny_restricts(self):
        exposures = analyse([listener(port=8080)], [deny(8080)])
        self.assertEqual(exposures[0].verdict, Verdict.RESTRICTED)

    def test_default_drop_protects_unlisted_port(self):
        exposures = analyse([listener(port=9999)], [allow(22)], {"input": "drop"})
        self.assertEqual(exposures[0].verdict, Verdict.RESTRICTED)

    def test_default_accept_leaves_unlisted_port_public(self):
        exposures = analyse([listener(port=9999)], [allow(22)], {"input": "accept"})
        self.assertEqual(exposures[0].verdict, Verdict.PUBLIC)

    def test_no_rules_at_all_is_public_with_note(self):
        exposures = analyse([listener(port=22)], [])
        self.assertEqual(exposures[0].verdict, Verdict.PUBLIC)
        self.assertTrue(any("No firewall rules" in n for n in exposures[0].notes))

    def test_docker_wildcard_overrides_ufw_deny(self):
        exposures = analyse(
            [listener(port=8080, source="docker", process="docker:web")],
            [deny(8080)],
            {"input": "drop"},
        )
        self.assertEqual(exposures[0].verdict, Verdict.PUBLIC)
        self.assertTrue(any("DNAT" in n for n in exposures[0].notes))

    def test_docker_public_has_no_contradictory_deny_note(self):
        exposures = analyse(
            [listener(port=8080, source="docker", process="docker:web")],
            [deny(8080)],
        )
        notes = exposures[0].notes
        self.assertFalse(any("explicit deny" in n for n in notes))
        self.assertTrue(any("DNAT" in n for n in notes))

    def test_docker_loopback_stays_local(self):
        exposures = analyse(
            [listener("127.0.0.1", 5433, source="docker")],
            [allow(5433)],
        )
        self.assertEqual(exposures[0].verdict, Verdict.LOCAL)

    def test_proto_mismatch_does_not_cover(self):
        exposures = analyse([listener(port=53, proto="udp")], [allow(53, proto="tcp")])
        self.assertEqual(exposures[0].verdict, Verdict.PUBLIC)

    def test_wildcard_note_added(self):
        exposures = analyse([listener(port=22)], [allow(22)])
        self.assertTrue(any("wildcard" in n for n in exposures[0].notes))

    def test_public_sorted_first(self):
        listeners = [listener("127.0.0.1", 631), listener(port=22), listener("10.0.0.5", 5432)]
        exposures = analyse(listeners, [allow(22), allow(5432, source="10.0.0.0/8")])
        self.assertEqual([e.verdict for e in exposures][0], Verdict.PUBLIC)

    def test_public_ports_filter(self):
        listeners = [listener(port=22), listener("127.0.0.1", 631)]
        exposures = analyse(listeners, [allow(22)])
        self.assertEqual([e.listener.port for e in public_ports(exposures)], [22])


if __name__ == "__main__":
    unittest.main()
