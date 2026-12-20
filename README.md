# portwarden

A listening socket and a firewall rule are two separate facts, and a host is safe
only when they agree. `portwarden` reads both and answers one question: **which
ports on this machine can somebody reach from off the machine?**

It reads `ss`, `ufw`, `nftables` and Docker's published ports, joins them on port
and protocol, and gives each listener a verdict: `public`, `restricted` or `local`.
No agent, no daemon, no cloud account.

## The problem it targets

Three failures account for most accidental exposures, and none is visible from a
single command:

1. **A wildcard bind with no rule.** A service starts on `0.0.0.0:9200` and the
   firewall was never told. `ss` shows it; `ufw status` does not mention it.
2. **Docker publishing past the firewall.** `docker run -p 5432:5432` inserts DNAT
   rules evaluated before ufw's INPUT chain. A `ufw deny 5432` is present, looks
   correct, and does nothing. This is the one that surprises people.
3. **A rule that names a source.** `5432 ALLOW 10.0.0.0/8` is not a public port;
   a checker that only greps for "ALLOW" will call it one.

## Install

Requires Python 3.10 or newer. No runtime dependencies.

```bash
pip install .
```

## Use

Live, on the host you are auditing:

```bash
sudo portwarden --live
```

Reading saved captures, which is what you do in CI or when you cannot install:

```bash
ss -Htulpn > ss.txt
sudo ufw status numbered > ufw.txt
sudo nft list ruleset > nft.txt
docker ps --format '{{.Names}}\t{{.Ports}}' > docker.txt

portwarden --ss ss.txt --ufw ufw.txt --nft nft.txt --docker docker.txt
```

Example output:

```text
PUBLIC     0.0.0.0:22/tcp           sshd
           - Bound to a wildcard address, so every interface answers.
PUBLIC     0.0.0.0:8080/tcp         docker:web
           - Docker publishes this port with its own DNAT rules, which are
             evaluated before the ufw INPUT chain; a ufw deny does not block it.
RESTRICTED 10.0.0.5:5432/tcp         postgres
           - Every matching allow rule names a source or interface.

2 public, 1 restricted, 1 local
```

### Options

| Option | Meaning |
| --- | --- |
| `--live` | Run `ss`, `ufw`, `nft` and `docker` here instead of files. |
| `--ss FILE` | Saved `ss -Htulpn` output. |
| `--ufw FILE` | Saved `ufw status numbered` output. |
| `--nft FILE` | Saved `nft list ruleset` output. |
| `--docker FILE` | Saved `docker ps` output with names and ports. |
| `--show-local` | Include loopback-only listeners in the text output. |
| `--json` | Emit exposures and counts as one JSON object. |
| `--strict` | Exit 1 when any port is reachable from off the host. |

`--live` and saved files cannot be combined.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Ran; nothing public, or `--strict` not given. |
| `1` | `--strict` given and a port is reachable from off the host. |
| `2` | Bad arguments, or no listener could be read at all. |

When a command is missing or fails, the tool prints a `note:` on stderr and
carries on. A note is not a clean result: if `ufw` could not be read, an unlisted
port is reported public because nothing is known to block it. That is deliberate.

## How the verdict is decided

For each listener:

1. A loopback address (`127.0.0.0/8`, `::1`) is `local`. Nothing else matters.
2. Collect every rule whose port and protocol match.
3. If any matching `allow`/`accept` rule names no source and no interface, the
   verdict is `public`.
4. If matching allows exist but all name a source or interface, it is `restricted`.
5. If a matching `deny`/`reject`/`drop` exists and no allow, it is `restricted`.
6. If nothing matches and an nftables chain declares `policy drop`, it is
   `restricted`. With `policy accept` or no policy information, it is `public`.
7. A Docker-published port bound to a wildcard is always `public`, whatever the
   firewall says, with the DNAT note attached.

## What it does not do

- **It is not a firewall.** It reads state and reports; it changes nothing.
- **It does not model rule order.** nftables and iptables evaluate in order and the
  first match wins. This tool treats a set of rules as a set. If a file relies on
  ordering to deny something an earlier rule allowed, the verdict here can be more
  permissive than reality. The reverse case shows up as `public`, which is safe.
- **It does not read iptables-save.** nftables is the modern path; add a reader
  for the legacy one if you need it.
- **It does not resolve hostnames** in `ufw` sources. A hostname source still
  counts as a restriction, because it is not `Anywhere`.
- **It only understands Linux.** `ss`, `ufw`, `nft` and Docker's port syntax are
  Linux shapes only.

## Development

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

63 tests, no dependencies.

## License

MIT.
