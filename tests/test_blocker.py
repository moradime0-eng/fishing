from phishguard.blocker import Blocker
from phishguard.database import Database


def _message():
    return {
        "sample_id": "test-message",
        "template_id": "test-template",
        "group_id": "test-group",
        "language": "en",
        "label": "phishing",
        "sender": "security@university.example.evil.test",
        "subject": "Urgent test",
        "body": "Enter your password",
        "link_url": "https://login.evil.test/verify",
        "attachment_name": "",
        "source": "test",
    }


def _analysis(verdict):
    return {"risk_score": 90 if verdict == "phishing" else 40, "verdict": verdict, "reasons": ["دلیل آزمایشی"]}


def test_blocker_quarantines_releases_and_manages_domain_blocks(tmp_path):
    database = Database(tmp_path / "blocker.db")
    database.init_db()
    blocker = Blocker(database)
    message_id = blocker.process(_message(), _analysis("phishing"))
    message = database.get_message(message_id)
    assert message["status"] == "quarantine"
    assert message["link_enabled"] is False
    assert database.is_domain_blocked("login.evil.test")
    assert blocker.release(message_id)
    assert database.get_message(message_id)["status"] == "inbox"
    assert database.get_message(message_id)["link_enabled"] is True
    # Release and domain unblock are intentionally separate user actions.
    assert database.is_domain_blocked("login.evil.test")
    entry = database.list_blocklist()[0]
    assert blocker.unblock_domain(entry["id"])
    assert not database.is_domain_blocked("login.evil.test")


def test_suspicious_message_gets_warning_and_safe_message_gets_inbox(tmp_path):
    database = Database(tmp_path / "warning.db")
    database.init_db()
    blocker = Blocker(database)
    suspicious_id = blocker.process(_message(), _analysis("suspicious"))
    safe_id = blocker.process(_message(), _analysis("safe"))
    suspicious = database.get_message(suspicious_id)
    safe = database.get_message(safe_id)
    assert suspicious["warning"] is True
    assert suspicious["link_enabled"] is False
    assert safe["status"] == "inbox"
    assert safe["warning"] is False
