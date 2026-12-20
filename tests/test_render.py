import json
import unittest

from portwarden.model import Listener, Rule
from portwarden.report import analyse, render_json, render_text


def listener(address="0.0.0.0", port=22, process="sshd", proto="tcp", source="ss"):
    return Listener(address=address, port=port, process=process, proto=proto, source=source)


def allow(port, source=None, proto="tcp", interface=None):
    return Rule(action="allow", port=port, proto=proto, source=source, interface=interface)


class RenderTests(unittest.TestCase):
    def setUp(self):
        self.exposures = analyse(
            [listener(port=22), listener("127.0.0.1", 631, process="cupsd")],
            [allow(22)],
        )

    def test_json_counts(self):
        payload = json.loads(render_json(self.exposures))
        self.assertEqual(payload["counts"], {"public": 1, "restricted": 0, "local": 1})
        self.assertEqual(payload["exposures"][0]["verdict"], "public")

    def test_json_includes_rules(self):
        payload = json.loads(render_json(self.exposures))
        self.assertEqual(payload["exposures"][0]["rules"][0]["action"], "allow")

    def test_text_hides_local_by_default(self):
        text = render_text(self.exposures)
        self.assertNotIn("cupsd", text)
        self.assertIn("0.0.0.0:22/tcp", text)

    def test_text_can_show_local(self):
        text = render_text(self.exposures, show_local=True)
        self.assertIn("cupsd", text)

    def test_text_summary_line(self):
        self.assertIn("1 public, 0 restricted, 1 local", render_text(self.exposures))


if __name__ == "__main__":
    unittest.main()
