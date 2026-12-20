import unittest

from portwarden.sources import nft_default_policies, read_docker_ports, read_nftables

NFT_OUTPUT = """table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		tcp dport 22 accept
		tcp dport 8443 accept
		ip saddr 192.168.0.0/16 tcp dport 3306 accept
		udp dport 53 accept comment "dns"
		iifname "lo" accept
		ct state established,related accept
	}
}
"""

DOCKER_OUTPUT = """web	0.0.0.0:8080->80/tcp, :::8080->80/tcp
db	127.0.0.1:5433->5432/tcp
cache	6379/tcp
"""


class NftTests(unittest.TestCase):
    def setUp(self):
        self.rules = read_nftables(NFT_OUTPUT)

    def test_only_port_rules_kept(self):
        ports = sorted(r.port for r in self.rules)
        self.assertEqual(ports, [22, 53, 3306, 8443])

    def test_proto_inferred(self):
        rules = {r.port: r for r in self.rules}
        self.assertEqual(rules[22].proto, "tcp")
        self.assertEqual(rules[53].proto, "udp")

    def test_source_restricts(self):
        rules = {r.port: r for r in self.rules}
        self.assertEqual(rules[3306].source, "192.168.0.0/16")
        self.assertTrue(rules[3306].restricted())

    def test_open_rule_unrestricted(self):
        rules = {r.port: r for r in self.rules}
        self.assertFalse(rules[8443].restricted())

    def test_origin_records_chain(self):
        rules = {r.port: r for r in self.rules}
        self.assertIn("chain input", rules[22].origin)

    def test_default_policy_drop(self):
        self.assertEqual(nft_default_policies(NFT_OUTPUT), {"input": "drop"})

    def test_default_policy_accept(self):
        text = "chain input {\n  type filter hook input priority filter; policy accept;\n}\n"
        self.assertEqual(nft_default_policies(text), {"input": "accept"})

    def test_loopback_rule_without_port_ignored(self):
        self.assertEqual(len(self.rules), 4)


class DockerTests(unittest.TestCase):
    def setUp(self):
        self.listeners = read_docker_ports(DOCKER_OUTPUT)

    def test_published_ports_parsed(self):
        ports = sorted(l.port for l in self.listeners)
        self.assertEqual(ports, [5433, 8080])

    def test_duplicate_v4_v6_publication_counted_once(self):
        # `docker ps` lists 0.0.0.0:8080 and :::8080 for one publication.
        self.assertEqual(len([l for l in self.listeners if l.port == 8080]), 1)

    def test_unpublished_port_skipped(self):
        self.assertFalse(any(l.port == 6379 for l in self.listeners))

    def test_loopback_binding_kept(self):
        db = [l for l in self.listeners if l.port == 5433][0]
        self.assertTrue(db.loopback)

    def test_wildcard_binding(self):
        web = [l for l in self.listeners if l.port == 8080]
        self.assertTrue(any(l.wildcard for l in web))

    def test_process_names_container(self):
        web = [l for l in self.listeners if l.port == 8080][0]
        self.assertEqual(web.process, "docker:web")


if __name__ == "__main__":
    unittest.main()
