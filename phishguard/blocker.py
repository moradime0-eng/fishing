"""Quarantine, warning, release and domain-blocklist policy."""

from __future__ import annotations

from typing import Mapping

from .constants import PHISHING, SAFE, SUSPICIOUS
from .database import Database
from .detector import (
    domain_from_email,
    domain_from_url,
    extract_urls,
    is_trusted_domain,
    normalize_message,
)


def action_for_verdict(verdict: str) -> dict:
    """Map a detector verdict to the blocker's conservative default action."""

    if verdict == PHISHING:
        return {"status": "quarantine", "warning": False, "link_enabled": False}
    if verdict == SUSPICIOUS:
        return {"status": "inbox", "warning": True, "link_enabled": False}
    if verdict == SAFE:
        return {"status": "inbox", "warning": False, "link_enabled": True}
    # Unknown verdicts fail closed rather than delivering an unreviewed message.
    return {"status": "quarantine", "warning": True, "link_enabled": False}


def message_hosts(message: Mapping | str) -> list[str]:
    """Return sender/link hosts for display or manual blocking, never for fetching."""

    item = normalize_message(message)
    hosts = [domain_from_email(item.get("sender", ""))]
    hosts.extend(domain_from_url(url) for url in extract_urls(item))
    return list(dict.fromkeys(host for host in hosts if host))


def domains_to_block(message: Mapping | str) -> list[str]:
    """Choose non-trusted hosts involved in a phishing message.

    Trusted university/library domains are deliberately not automatically
    blocked when an attacker spoofs their name; the untrusted host is blocked.
    """

    return [
        host for host in message_hosts(message)
        if not is_trusted_domain(host)
    ]


class Blocker:
    """Apply verdict actions and expose user-controlled safety operations."""

    def __init__(self, database: Database) -> None:
        self.database = database

    def process(self, message: Mapping, analysis: Mapping, *, detection_source: str | None = None) -> int:
        """Analyze-then-deliver: persist the message and apply its verdict."""

        action = action_for_verdict(str(analysis.get("verdict", "")))
        message_id = self.database.insert_message(
            message,
            analysis,
            status=action["status"],
            warning=action["warning"],
            link_enabled=action["link_enabled"],
            detection_source=detection_source,
        )
        if analysis.get("verdict") == PHISHING:
            for domain in domains_to_block(message):
                self.database.block_domain(
                    domain, reason=f"automatic phishing message #{message_id}"
                )
        return message_id

    def quarantine(self, message_id: int) -> bool:
        message = self.database.get_message(message_id)
        if message is None:
            return False
        changed = self.database.quarantine_message(message_id)
        if changed:
            for domain in domains_to_block(message):
                self.database.block_domain(
                    domain, reason=f"manual quarantine message #{message_id}"
                )
        return changed

    def release(self, message_id: int) -> bool:
        # A release restores the message but intentionally leaves an automatically
        # created domain block in place.  The user can explicitly unblock it.
        return self.database.release_message(message_id)

    def warn(self, message_id: int) -> bool:
        return self.database.warn_message(message_id)

    def block_domain(self, domain: str, reason: str = "manual") -> int:
        return self.database.block_domain(domain, reason)

    def unblock_domain(self, domain_id: int) -> bool:
        return self.database.unblock_domain(domain_id)

    def active_domains(self) -> set[str]:
        return self.database.active_blocked_domains()
