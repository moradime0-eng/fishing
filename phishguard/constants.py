"""Shared constants for the entirely local PhishGuard demonstration."""

import ipaddress


PHISHING = "phishing"
LEGITIMATE = "legitimate"
SAFE = "safe"
SUSPICIOUS = "suspicious"

# Every domain used by the synthetic data is fictional and reserved by RFC 2606.
# Subdomains of these names are treated as the same simulated organization.
TRUSTED_DOMAINS = frozenset(
    {
        "university.example",
        "mail.university.example",
        "account.university.example",
        "support.university.example",
        "library.example",
        "news.example",
        "university.test",
        "library.test",
    }
)

RISKY_EXTENSIONS = frozenset(
    {
        "exe",
        "scr",
        "js",
        "jar",
        "bat",
        "cmd",
        "msi",
        "iso",
        "img",
        "apk",
        "vbs",
        "ps1",
        "hta",
    }
)

VERDICT_LABELS_FA = {
    SAFE: "ایمن",
    SUSPICIOUS: "مشکوک",
    PHISHING: "فیشینگ",
}


_DOCUMENTATION_IP_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)


def is_documentation_ip(host: str) -> bool:
    """Allow only RFC 5737/RFC 3849 documentation addresses in the demo."""

    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(address in network for network in _DOCUMENTATION_IP_NETWORKS)


STATUS_LABELS_FA = {
    "inbox": "صندوق ورودی",
    "quarantine": "قرنطینه",
}
