"""Command-line entry point."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

from .model import Listener, Rule
from .report import analyse, public_ports, render_json, render_text
from .sources import (
    nft_default_policies,
    read_docker_ports,
    read_file,
    read_nftables,
    read_ss_listeners,
    read_ufw,
)

EXIT_OK = 0
EXIT_PUBLIC = 1
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="portwarden",
        description="Report which listening ports are reachable from off the host.",
    )
    parser.add_argument("--ss", metavar="FILE", help="saved `ss -tulpn` output")
    parser.add_argument("--ufw", metavar="FILE", help="saved `ufw status numbered` output")
    parser.add_argument("--nft", metavar="FILE", help="saved `nft list ruleset` output")
    parser.add_argument("--docker", metavar="FILE", help="saved `docker ps` output")
    parser.add_argument(
        "--live",
        action="store_true",
        help="run ss/ufw/nft/docker on this host instead of saved files",
    )
    parser.add_argument("--show-local", action="store_true", help="include loopback-only listeners")
    parser.add_argument("--json", action="store_true", help="print as JSON")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit 1 when a port is reachable from off the host",
    )
    return parser


def _run(command: list[str]) -> str | None:
    if shutil.which(command[0]) is None:
        return None
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    return result.stdout


def gather_live() -> tuple[list[Listener], list[Rule], dict[str, str], list[str]]:
    listeners: list[Listener] = []
    rules: list[Rule] = []
    policies: dict[str, str] = {}
    gaps: list[str] = []

    ss_out = _run(["ss", "-Htulpn"])
    if ss_out is None:
        gaps.append("ss: not available or failed; no listeners read")
    else:
        listeners.extend(read_ss_listeners(ss_out))

    ufw_out = _run(["ufw", "status", "numbered"])
    if ufw_out is None:
        gaps.append("ufw: not available or needs root; no ufw rules read")
    else:
        rules.extend(read_ufw(ufw_out))

    nft_out = _run(["nft", "list", "ruleset"])
    if nft_out is None:
        gaps.append("nft: not available or needs root; no nft rules read")
    else:
        rules.extend(read_nftables(nft_out))
        policies.update(nft_default_policies(nft_out))

    docker_out = _run(["docker", "ps", "--format", "{{.Names}}\t{{.Ports}}"])
    if docker_out is None:
        gaps.append("docker: not available; published container ports not checked")
    else:
        listeners.extend(read_docker_ports(docker_out))

    return listeners, rules, policies, gaps


def gather_files(args: argparse.Namespace) -> tuple[list[Listener], list[Rule], dict[str, str], list[str]]:
    listeners: list[Listener] = []
    rules: list[Rule] = []
    policies: dict[str, str] = {}
    gaps: list[str] = []

    for path, reader, target in (
        (args.ss, read_ss_listeners, "listeners"),
        (args.docker, read_docker_ports, "listeners"),
        (args.ufw, read_ufw, "rules"),
        (args.nft, read_nftables, "rules"),
    ):
        if not path:
            continue
        source = Path(path)
        if not source.is_file():
            gaps.append(f"{path}: not a file")
            continue
        text = read_file(source)
        if target == "listeners":
            listeners.extend(reader(text))
        else:
            rules.extend(reader(text))
        if path == args.nft:
            policies.update(nft_default_policies(text))

    return listeners, rules, policies, gaps


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.live and (args.ss or args.ufw or args.nft or args.docker):
        parser.error("--live cannot be combined with saved input files")
    if not args.live and not (args.ss or args.ufw or args.nft or args.docker):
        parser.error("give --live or at least one saved input file")

    if args.live:
        listeners, rules, policies, gaps = gather_live()
    else:
        listeners, rules, policies, gaps = gather_files(args)

    exposures = analyse(listeners, rules, policies)

    if args.json:
        print(render_json(exposures))
    else:
        print(render_text(exposures, show_local=args.show_local))

    for gap in gaps:
        print(f"note: {gap}", file=sys.stderr)

    if gaps and not listeners:
        return EXIT_ERROR
    if args.strict and public_ports(exposures):
        return EXIT_PUBLIC
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
