import re

from phishguard.constants import PHISHING, SAFE, SUSPICIOUS
from phishguard.detector import CombinedDetector, MLDetector, RuleBasedDetector
from phishguard.evaluation import binary_metrics


def _message(**changes):
    message = {
        "sender": "library@university.example",
        "subject": "Library reminder",
        "body": "Please review the library notice.",
        "link_url": "https://library.example/notice",
        "attachment_name": "",
        "language": "en",
        "label": "legitimate",
    }
    message.update(changes)
    return message


def test_rules_detect_domain_mismatch_and_credential_request():
    result = RuleBasedDetector().analyze(
        _message(
            sender="security@university.example",
            body="Enter your password at the link below.",
            link_url="https://login.evil.test/verify",
        )
    )
    assert "sender_link_mismatch" in result["signals"]
    assert "credential_request" in result["signals"]
    assert result["verdict"] == PHISHING
    assert result["reasons"]
    assert re.search(r"[\u0600-\u06FF]", result["reasons"][0])


def test_rules_detect_lookalike_ip_and_risky_attachment():
    rules = RuleBasedDetector()
    lookalike = rules.analyze(
        _message(sender="it@unıversity.example", link_url="https://unıversity.example/login")
    )
    assert "lookalike_domain" in lookalike["signals"]
    ip_result = rules.analyze(_message(link_url="http://192.0.2.44/verify"))
    assert "ip_address_url" in ip_result["signals"]
    attachment = rules.analyze(_message(attachment_name="invoice.exe "))
    assert "risky_attachment" in attachment["signals"]


def test_urgent_legitimate_and_negated_password_guidance_are_not_phishing():
    rules = RuleBasedDetector()
    urgent = rules.analyze(
        _message(subject="Urgent: books are due today", body="Please return your books today.")
    )
    assert urgent["verdict"] == SAFE
    guidance = rules.analyze(
        _message(body="Never share your password with anyone. Use the official page.")
    )
    assert "credential_request" not in guidance["signals"]
    fa_guidance = rules.analyze(
        _message(
            language="fa",
            body="هرگز رمز عبور خود را با کسی به اشتراک نگذارید. از صفحه رسمی استفاده کنید.",
        )
    )
    assert "credential_request" not in fa_guidance["signals"]
    unrelated_negation = rules.analyze(
        _message(body="Do not ignore this email. Enter your password now.")
    )
    assert "credential_request" in unrelated_negation["signals"]


def test_blocked_domain_rule_and_score_contract():
    result = RuleBasedDetector().analyze(
        _message(link_url="https://login.evil.test/verify"), blocked_domains={"evil.test"}
    )
    assert "blocked_domain" in result["signals"]
    assert 0 <= result["risk_score"] <= 100
    assert result["verdict"] in {SAFE, SUSPICIOUS, PHISHING}


def test_ml_and_combined_outputs_have_persian_explanations(dataset, detector):
    sample = dataset[0]
    ml_result = detector.ml.analyze(sample)
    combined = detector.analyze(sample)
    assert 0 <= ml_result["risk_score"] <= 100
    assert 0 <= combined["risk_score"] <= 100
    assert combined["verdict"] in {SAFE, SUSPICIOUS, PHISHING}
    assert combined["reasons"]
    assert re.search(r"[\u0600-\u06FF]", " ".join(combined["reasons"]))
    assert set(combined["layers"]) == {"rules", "ml"}
    assert isinstance(detector, CombinedDetector)


def test_ml_handles_a_tiny_two_class_corpus():
    samples = [
        _message(label="phishing", body="Enter your password now"),
        _message(label="legitimate", body="Please read the library notice"),
    ]
    model = MLDetector().fit(samples)
    assert 0 <= model.analyze(samples[0])["risk_score"] <= 100


def test_binary_metrics_and_confusion_matrix_order():
    metrics = binary_metrics([0, 0, 1, 1], [0, 1, 0, 1])
    assert metrics["tn"] == 1
    assert metrics["fp"] == 1
    assert metrics["fn"] == 1
    assert metrics["tp"] == 1
    assert metrics["confusion_matrix"] == [[1, 1], [1, 1]]
    assert metrics["accuracy"] == 0.5
