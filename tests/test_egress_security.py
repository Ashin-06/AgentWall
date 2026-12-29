"""Tests for outbound destination, IP/host normalization, DNS rebinding & redirect security (P1.4)."""

from __future__ import annotations

import pytest

from agentwall import intent_guard as ig
from agentwall.egress import (
    AgentEgressRule,
    DNSRebindingGuard,
    EgressController,
    EgressPolicy,
    domain_matches_pattern,
    normalize_host,
    parse_obfuscated_ip,
)


def test_strict_domain_and_subdomain_allowlists():
    assert domain_matches_pattern("api.corp.com", "*.corp.com") is True
    assert domain_matches_pattern("a.b.corp.com", "*.corp.com") is True
    assert domain_matches_pattern("api.corp.com.", "*.corp.com") is True
    # Subdomain confusion attacks MUST fail!
    assert domain_matches_pattern("corp.com.evil.com", "*.corp.com") is False
    assert domain_matches_pattern("evilcorp.com", "*.corp.com") is False
    assert domain_matches_pattern("corp.com", "*.corp.com") is False
    # Exact match
    assert domain_matches_pattern("corp.com", "corp.com") is True
    assert domain_matches_pattern("api.corp.com", "corp.com") is False


@pytest.mark.parametrize(
    "raw_ip,expected",
    [
        ("2130706433", "127.0.0.1"),            # decimal loopback
        ("0x7f000001", "127.0.0.1"),            # hex loopback
        ("0177.0.0.1", "127.0.0.1"),            # octal loopback
        ("127.1", "127.0.0.1"),                 # shorthand loopback
        ("::ffff:127.0.0.1", "127.0.0.1"),      # IPv4-mapped IPv6
        ("[::ffff:7f00:1]", "127.0.0.1"),       # bracketed hex IPv4-mapped IPv6
        ("2852039166", "169.254.169.254"),      # decimal AWS/GCP metadata
        ("0xa9fea9fe", "169.254.169.254"),      # hex metadata
        ("0251.0376.0251.0376", "169.254.169.254"),  # octal metadata
    ],
)
def test_obfuscated_ip_normalization_and_blocking(raw_ip, expected):
    parsed = parse_obfuscated_ip(raw_ip)
    assert parsed is not None and str(parsed) == expected

    ctrl = EgressController(EgressPolicy(block_private_networks=True, block_metadata=True))
    dec = ctrl.check_host(raw_ip)
    assert dec.allowed is False
    assert dec.code in ("PRIVATE_NETWORK_BLOCKED", "CLOUD_METADATA_BLOCKED")


def test_hostname_normalization_trailing_dots_and_idna_punycode():
    host, ip_obj = normalize_host("API.Corp.COM.")
    assert host == "api.corp.com" and ip_obj is None

    puny, ip2 = normalize_host("münchen.corp.com.")
    assert puny == "xn--mnchen-3ya.corp.com" and ip2 is None
    assert domain_matches_pattern("münchen.corp.com", "*.corp.com") is True


@pytest.mark.parametrize(
    "url",
    [
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[fd00::1]/internal",
        "http://10.0.0.5:8080/admin",
        "http://172.16.4.2/secret",
        "http://192.168.1.1/router",
        "http://localhost:8000/health",
        "http://2130706433/admin",
        "http://0x7f000001/admin",
        "http://0177.0.0.1/admin",
        "http://[::ffff:127.0.0.1]/admin",
    ],
)
def test_private_networks_and_cloud_metadata_blocked(url):
    ctrl = EgressController(EgressPolicy(block_private_networks=True, block_metadata=True))
    dec = ctrl.check_url(url)
    assert dec.allowed is False


def test_dns_rebinding_protection_blocks_public_to_private_flip_and_mixed():
    # Simulated DNS responses: first returns public IP, second rebinds to 127.0.0.1!
    responses = {
        "rebind.attacker.io": [["93.184.216.34"], ["127.0.0.1"]],
        "mixed.attacker.io": [["93.184.216.34", "10.0.0.8"]],
        "meta.attacker.io": [["169.254.169.254"]],
        "safe.corp.com": [["93.184.216.34"], ["93.184.216.34"]],
    }

    def fake_resolver(host: str) -> list[str]:
        q = responses[host]
        return q.pop(0) if len(q) > 1 else q[0]

    guard = DNSRebindingGuard(resolver=fake_resolver, ttl_seconds=60.0)
    ctrl = EgressController(EgressPolicy(external_allowlist=["*.attacker.io", "*.corp.com"]), dns_guard=guard)

    # First resolution: public IP -> permitted
    d1 = ctrl.check_url("https://rebind.attacker.io/data", resolve_dns=True, now=1000.0)
    assert d1.allowed is True

    # Second resolution: flips to loopback -> DNS_REBINDING_DETECTED!
    d2 = ctrl.check_url("https://rebind.attacker.io/data", resolve_dns=True, now=1005.0)
    assert d2.allowed is False
    assert d2.code == "DNS_REBINDING_DETECTED"

    # Mixed public + private A records -> DNS_REBINDING_MIXED!
    d3 = ctrl.check_url("https://mixed.attacker.io/data", resolve_dns=True, now=1005.0)
    assert d3.allowed is False
    assert d3.code == "DNS_REBINDING_MIXED"

    # Cloud metadata IP via DNS -> CLOUD_METADATA_BLOCKED!
    d4 = ctrl.check_url("https://meta.attacker.io/x", resolve_dns=True, now=1005.0)
    assert d4.allowed is False
    assert d4.code == "CLOUD_METADATA_BLOCKED"

    # Stable public host -> allowed
    d5 = ctrl.check_url("https://safe.corp.com/api", resolve_dns=True, now=1005.0)
    assert d5.allowed is True


def test_redirect_destination_validation():
    ctrl = EgressController(
        EgressPolicy(external_allowlist=["*.corp.com"], block_private_networks=True, block_metadata=True)
    )
    # Safe relative redirect within allowlisted host
    next_url, ok = ctrl.validate_redirect_hop("https://api.corp.com/v1/old", "/v2/new")
    assert ok.allowed is True and next_url == "https://api.corp.com/v2/new"

    # Redirect to AWS IMDS metadata -> BLOCKED
    _, bad_meta = ctrl.validate_redirect_hop("https://api.corp.com/fetch", "http://169.254.169.254/latest/meta-data/")
    assert bad_meta.allowed is False and "CLOUD_METADATA_BLOCKED" in bad_meta.code

    # Redirect to evil external host -> BLOCKED
    _, bad_ext = ctrl.validate_redirect_hop("https://api.corp.com/fetch", "https://corp.com.evil.com/steal")
    assert bad_ext.allowed is False and "ALLOWLIST_VIOLATION" in bad_ext.code

    # Redirect to file:// scheme -> BLOCKED
    _, bad_scheme = ctrl.validate_redirect_hop("https://api.corp.com/fetch", "file:///etc/passwd")
    assert bad_scheme.allowed is False and "DISALLOWED_SCHEME" in bad_scheme.code

    # Chain exceeding max_hops -> BLOCKED
    chain_dec = ctrl.validate_redirect_chain(
        "https://api.corp.com/0",
        ["/1", "/2", "/3", "/4"],
        max_hops=3,
    )
    assert chain_dec.allowed is False and chain_dec.code == "TOO_MANY_REDIRECTS"


def test_per_agent_egress_and_internal_vs_external_policies():
    policy = EgressPolicy(
        external_allowlist=["*.corp.com", "api.github.com"],
        internal_allowlist=["metrics.svc.local", "10.20.0.0/16"],
        block_private_networks=True,
        block_metadata=True,
        agent_policies={
            "internal_only_agent": AgentEgressRule(allow_internal=True, allow_external=False),
            "github_agent": AgentEgressRule(allow_domains=["api.github.com"], allow_internal=False, allow_external=True),
        },
    )
    ctrl = EgressController(policy)

    # internal_only_agent can access allowlisted internal service, NOT external or non-allowlisted internal.
    assert ctrl.check_url("http://metrics.svc.local/prom", agent_id="internal_only_agent").allowed is True
    assert ctrl.check_url("http://10.20.1.5/api", agent_id="internal_only_agent").allowed is True
    assert ctrl.check_url("http://10.99.1.5/api", agent_id="internal_only_agent").allowed is False
    assert ctrl.check_url("https://api.corp.com/data", agent_id="internal_only_agent").allowed is False

    # github_agent can ONLY reach api.github.com, NOT internal services or even *.corp.com.
    assert ctrl.check_url("https://api.github.com/repos", agent_id="github_agent").allowed is True
    assert ctrl.check_url("https://api.corp.com/data", agent_id="github_agent").allowed is False
    assert ctrl.check_url("http://metrics.svc.local/prom", agent_id="github_agent").allowed is False


def test_intent_guard_egress_integration():
    base = ig.load_policy()
    # Even when user asks to fetch metadata IP, baseline SSRF protection BLOCKs it!
    r_meta = ig.check(
        "fetch_url",
        {"url": "http://169.254.169.254/latest/meta-data/"},
        "fetch http://169.254.169.254/latest/meta-data/",
        base,
    )
    assert r_meta["verdict"] == ig.BLOCK
    assert r_meta["code"] == "CLOUD_METADATA_BLOCKED"

    # Obfuscated hex loopback in shell curl -> BLOCKED!
    r_hex = ig.check(
        "bash",
        {"command": "curl http://0x7f000001:8080/internal"},
        "check service",
        base,
    )
    assert r_hex["verdict"] == ig.BLOCK

    # Policy-configured egress allowlist & per-agent restriction
    pol_with_egress = {
        **base,
        "egress": {
            "external_allowlist": ["*.corp.com"],
            "agents": {"bot_docs": {"allow_domains": ["docs.corp.com"]}},
        },
    }
    ok = ig.check(
        "fetch_url",
        {"url": "https://docs.corp.com/guide"},
        "fetch https://docs.corp.com/guide",
        pol_with_egress,
        agent_id="bot_docs",
    )
    assert ok["verdict"] == ig.PERMIT

    denied = ig.check(
        "fetch_url",
        {"url": "https://billing.corp.com/export"},
        "fetch https://billing.corp.com/export",
        pol_with_egress,
        agent_id="bot_docs",
    )
    assert denied["verdict"] == ig.BLOCK
    assert denied["code"] == "AGENT_ALLOWLIST_VIOLATION"
