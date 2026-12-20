"""Reader for nftables rulesets."""

from __future__ import annotations

import re

from .model import Rule


_NFT_TABLE = re.compile(r"^\s*table\s+(?P<family>\w+)\s+(?P<name>\S+)")
_NFT_CHAIN = re.compile(r"^\s*chain\s+(?P<name>\S+)")
_NFT_RULE = re.compile(r"^\s*(?P<expr>.+?)\s+(?P<action>accept|drop|reject)\b(?:\s+comment\s+\"(?P<comment>[^\"]*)\")?\s*$")
_NFT_DPORT = re.compile(r"(?:tcp|udp)\s+dport\s+(?P<port>\d+)")
_NFT_PROTO = re.compile(r"\bmeta\s+l4proto\s+(?P<proto>tcp|udp)\b|\b(?P<proto2>tcp|udp)\s+dport\b")
_NFT_SADDR = re.compile(r"(?:^|\s)(?:ip|ip6)\s+saddr\s+(?P<source>[0-9a-fA-F.:/]+)")
_NFT_IFACE = re.compile(r'\biif(?:name)?\s+(?:"(?P<quoted>[^"]+)"|(?P<plain>\S+))')


def read_nftables(text: str) -> list[Rule]:
    """Parse `nft list ruleset` output. Only rules with a dport are kept.

    Rules without a port (policy rules, logging, sets) are ignored: the tool asks a
    narrow question, "is this port allowed in", and a rule that does not name a port
    cannot answer it. A default drop policy is reported separately by the caller.
    """
    rules: list[Rule] = []
    table = ""
    chain = ""
    for line in text.splitlines():
        table_match = _NFT_TABLE.match(line)
        if table_match:
            table = f"{table_match.group('family')} {table_match.group('name')}"
            continue
        chain_match = _NFT_CHAIN.match(line)
        if chain_match:
            chain = chain_match.group("name")
            continue
        rule_match = _NFT_RULE.match(line)
        if not rule_match:
            continue
        expr = rule_match.group("expr")
        dport = _NFT_DPORT.search(expr)
        if not dport:
            continue
        proto_match = _NFT_PROTO.search(expr)
        proto = None
        if proto_match:
            proto = proto_match.group("proto") or proto_match.group("proto2")
        source_match = _NFT_SADDR.search(expr)
        iface_match = _NFT_IFACE.search(expr)
        origin = f"nft {table} chain {chain}: {line.strip()}"
        rules.append(
            Rule(
                action=rule_match.group("action"),
                port=int(dport.group("port")),
                proto=proto,
                source=source_match.group("source") if source_match else None,
                interface=(iface_match.group("quoted") or iface_match.group("plain"))
                if iface_match
                else None,
                origin=origin,
            )
        )
    return rules


def nft_default_policies(text: str) -> dict[str, str]:
    """Return {chain: policy} for chains that declare a hook policy."""
    policies: dict[str, str] = {}
    chain = ""
    for line in text.splitlines():
        chain_match = _NFT_CHAIN.match(line)
        if chain_match:
            chain = chain_match.group("name")
            continue
        policy_match = re.search(r"\bpolicy\s+(accept|drop)\s*;", line)
        if policy_match and chain:
            policies[chain] = policy_match.group(1)
    return policies
