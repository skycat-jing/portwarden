import unittest

from portwarden.sources import read_ss_listeners, read_ufw

SS_OUTPUT = """Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      4096   0.0.0.0:22         0.0.0.0:*         users:(("sshd",pid=812,fd=3))
tcp   LISTEN 0      4096   127.0.0.1:631      0.0.0.0:*         users:(("cupsd",pid=700,fd=6))
tcp   LISTEN 0      4096   [::]:443           [::]:*            users:(("nginx",pid=900,fd=8))
udp   UNCONN 0      0      0.0.0.0:68         0.0.0.0:*         users:(("dhclient",pid=301,fd=6))
tcp   LISTEN 0      128    10.0.0.5:5432      0.0.0.0:*         users:(("postgres",pid=1200,fd=5))
"""

UFW_OUTPUT = """Status: active

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW       Anywhere
443/tcp                    ALLOW       Anywhere
5432                       ALLOW       10.0.0.0/8
8080/tcp                   DENY        Anywhere
6000:6010/tcp              ALLOW       Anywhere
22/tcp (v6)                ALLOW       Anywhere (v6)
"""


class SsTests(unittest.TestCase):
    def test_parses_every_listener(self):
        listeners = read_ss_listeners(SS_OUTPUT)
        self.assertEqual(len(listeners), 5)

    def test_header_skipped(self):
        listeners = read_ss_listeners(SS_OUTPUT)
        self.assertEqual(listeners[0].port, 22)

    def test_wildcard_detected(self):
        listeners = {l.port: l for l in read_ss_listeners(SS_OUTPUT)}
        self.assertTrue(listeners[22].wildcard)

    def test_loopback_detected(self):
        listeners = {l.port: l for l in read_ss_listeners(SS_OUTPUT)}
        self.assertTrue(listeners[631].loopback)

    def test_ipv6_wildcard_normalized(self):
        listeners = {l.port: l for l in read_ss_listeners(SS_OUTPUT)}
        self.assertEqual(listeners[443].address, "::")
        self.assertTrue(listeners[443].wildcard)

    def test_udp_proto(self):
        listeners = {l.port: l for l in read_ss_listeners(SS_OUTPUT)}
        self.assertEqual(listeners[68].proto, "udp")

    def test_process_name_extracted(self):
        listeners = {l.port: l for l in read_ss_listeners(SS_OUTPUT)}
        self.assertEqual(listeners[22].process, "sshd")

    def test_specific_address_kept(self):
        listeners = {l.port: l for l in read_ss_listeners(SS_OUTPUT)}
        self.assertEqual(listeners[5432].address, "10.0.0.5")

    def test_garbage_lines_ignored(self):
        self.assertEqual(read_ss_listeners("not a listener\n\n"), [])


class UfwTests(unittest.TestCase):
    def setUp(self):
        self.rules = read_ufw(UFW_OUTPUT)

    def test_counts_real_rules(self):
        self.assertEqual(len(self.rules), 6)

    def test_header_and_status_skipped(self):
        self.assertFalse(any("To" == r.action for r in self.rules))

    def test_port_and_proto_parsed(self):
        first = self.rules[0]
        self.assertEqual(first.port, 22)
        self.assertEqual(first.proto, "tcp")
        self.assertEqual(first.action, "allow")

    def test_anywhere_becomes_no_source(self):
        self.assertIsNone(self.rules[0].source)

    def test_cidr_source_kept(self):
        postgres = [r for r in self.rules if r.port == 5432][0]
        self.assertEqual(postgres.source, "10.0.0.0/8")
        self.assertTrue(postgres.restricted())

    def test_deny_action(self):
        deny = [r for r in self.rules if r.port == 8080][0]
        self.assertTrue(deny.denies)

    def test_port_range_takes_lower_bound(self):
        ranged = [r for r in self.rules if r.port == 6000]
        self.assertEqual(len(ranged), 1)
        self.assertEqual(ranged[0].proto, "tcp")

    def test_v6_suffix_stripped(self):
        v6 = [r for r in self.rules if r.port == 22 and r.source is None]
        self.assertEqual(len(v6), 2)

    def test_limit_treated_as_allow(self):
        rules = read_ufw("22/tcp   LIMIT   Anywhere\n")
        self.assertEqual(rules[0].action, "allow")


if __name__ == "__main__":
    unittest.main()
