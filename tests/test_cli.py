import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from portwarden.cli import EXIT_ERROR, EXIT_OK, EXIT_PUBLIC, main


def write(text):
    handle = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
    handle.write(text)
    handle.close()
    return handle.name


SS = """Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      4096   0.0.0.0:22         0.0.0.0:*         users:(("sshd",pid=812,fd=3))
tcp   LISTEN 0      4096   127.0.0.1:631      0.0.0.0:*         users:(("cupsd",pid=700,fd=6))
"""

UFW = """Status: active

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW       Anywhere
"""

UFW_DENY = """Status: active

To                         Action      From
--                         ------      ----
22/tcp                     DENY        Anywhere
"""


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_public_port_exit_zero_without_strict(self):
        code, out, _ = self.run_cli(["--ss", write(SS), "--ufw", write(UFW)])
        self.assertEqual(code, EXIT_OK)
        self.assertIn("PUBLIC", out)

    def test_strict_exits_one_when_public(self):
        code, _, _ = self.run_cli(["--ss", write(SS), "--ufw", write(UFW), "--strict"])
        self.assertEqual(code, EXIT_PUBLIC)

    def test_strict_exits_zero_when_all_restricted(self):
        code, _, _ = self.run_cli(["--ss", write(SS), "--ufw", write(UFW_DENY), "--strict"])
        self.assertEqual(code, EXIT_OK)

    def test_missing_file_reported(self):
        code, _, err = self.run_cli(["--ss", "/nope/ss.txt"])
        self.assertEqual(code, EXIT_ERROR)
        self.assertIn("not a file", err)

    def test_json_output(self):
        code, out, _ = self.run_cli(["--ss", write(SS), "--ufw", write(UFW), "--json"])
        payload = json.loads(out)
        self.assertEqual(code, EXIT_OK)
        self.assertEqual(payload["counts"]["public"], 1)
        self.assertEqual(payload["counts"]["local"], 1)

    def test_docker_input_accepted(self):
        docker = "web\t0.0.0.0:9000->80/tcp\n"
        code, out, _ = self.run_cli(["--docker", write(docker), "--json"])
        payload = json.loads(out)
        self.assertEqual(payload["counts"]["public"], 1)

    def test_nft_policy_respected(self):
        nft = (
            "table inet filter {\n"
            "\tchain input {\n"
            "\t\ttype filter hook input priority filter; policy drop;\n"
            "\t\ttcp dport 22 accept\n"
            "\t}\n"
            "}\n"
        )
        code, out, _ = self.run_cli(["--ss", write(SS), "--nft", write(nft), "--json"])
        payload = json.loads(out)
        # 22 is allowed; 631 is loopback so it stays local regardless.
        self.assertEqual(payload["counts"]["public"], 1)

    def test_no_input_is_usage_error(self):
        with self.assertRaises(SystemExit) as raised:
            self.run_cli([])
        self.assertEqual(raised.exception.code, 2)

    def test_live_and_files_conflict(self):
        with self.assertRaises(SystemExit) as raised:
            self.run_cli(["--live", "--ss", write(SS)])
        self.assertEqual(raised.exception.code, 2)

    def test_show_local_flag(self):
        _, out, _ = self.run_cli(
            ["--ss", write(SS), "--ufw", write(UFW), "--show-local"]
        )
        self.assertIn("cupsd", out)


if __name__ == "__main__":
    unittest.main()
