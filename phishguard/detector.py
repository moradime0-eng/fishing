"""Rule-based and TF-IDF/Logistic Regression phishing detectors.

No detector in this module performs network I/O.  URLs are parsed as strings so
that a message can be inspected without ever contacting its link.
"""

from __future__ import annotations

from collections.abc import Mapping
import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import FeatureUnion, Pipeline

from .constants import PHISHING, RISKY_EXTENSIONS, SAFE, SUSPICIOUS, TRUSTED_DOMAINS
from .simulator import parse_pasted_message


# A small, explicit confusable set is easier to audit than a large fuzzy
# matching library.  It covers common Latin/Cyrillic and Arabic/Persian lookalikes.
_CONFUSABLES = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
        "у": "y", "і": "i", "ı": "i", "ſ": "s", "K": "k",
        "к": "k", "ي": "y", "ۀ": "h", "Ａ": "a", "Ｂ": "b", "Ｃ": "c",
        "Ｄ": "d", "Ｅ": "e", "Ｆ": "f", "Ｇ": "g", "Ｈ": "h", "Ｉ": "i",
        "Ｊ": "j", "Ｋ": "k", "Ｌ": "l", "Ｍ": "m", "Ｎ": "n", "Ｏ": "o",
        "Ｐ": "p", "Ｑ": "q", "Ｒ": "r", "Ｓ": "s", "Ｔ": "t", "Ｕ": "u",
        "Ｖ": "v", "Ｗ": "w", "Ｘ": "x", "Ｙ": "y", "Ｚ": "z",
    }
)

_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-\u0600-\u06FF]+@[A-Za-z0-9._\-\u0600-\u06FF]+")

_URGENCY_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\burgent\b", r"\bimmediately\b", r"\bact now\b", r"\bfinal warning\b",
        r"\baccount (?:will be )?(?:suspended|disabled|closed)\b",
        r"\bexpir(?:es|ation)\b", r"\bbefore the deadline\b", r"\bnow or\b",
        "فوری", "بلافاصله", "هشدار نهایی", "آخرین هشدار", "مهلت", "معلق",
        "منقضی", "غیرفعال", "همین حالا", "اکنون اقدام",
    )
)

_RISKY_EXTENSION_RE = re.compile(
    r"\.(?:" + "|".join(
        re.escape(extension)
        for extension in sorted(RISKY_EXTENSIONS, key=len, reverse=True)
    ) + r")(?=$|[?#/\s])",
    re.IGNORECASE,
)

# Request verbs are paired with credential nouns in either order.  Negated
# educational sentences (for example, "never share your password") are excluded
# below rather than treated as phishing requests.
_EN_REQUEST_PATTERNS = (
    re.compile(
        r"\b(?:enter|provide|send|share|confirm|verify|retype|update|submit)\b"
        r"[^.\n]{0,70}\b(?:password|passcode|otp|one-time password|verification code|credentials?|login details?)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:password|passcode|otp|one-time password|verification code|credentials?|login details?)\b"
        r"[^.\n]{0,70}\b(?:enter|provide|send|share|confirm|verify|retype|update|submit)\b",
        re.IGNORECASE,
    ),
)
_FA_REQUEST_PATTERNS = (
    re.compile(
        r"(?:وارد|ارسال|ارائه|به اشتراک|تأیید\s*(?:کنید|نمایید)|تایید\s*(?:کنید|نمایید)|ثبت|ارائه دهید)"
        r"[^.\n]{0,70}(?:رمز|کد|otp|اطلاعات حساب|اطلاعات ورود)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:رمز|کد|otp|اطلاعات حساب|اطلاعات ورود)"
        r"[^.\n]{0,70}(?:وارد|ارسال|ارائه|به اشتراک|تأیید\s*(?:کنید|نمایید)|تایید\s*(?:کنید|نمایید)|ثبت|ارائه دهید)",
        re.IGNORECASE,
    ),
)
_EN_NEGATED_CREDENTIAL_RE = re.compile(
    r"\b(?:never|do not|don't|do not ask|will not ask)\b[^.!\n?]{0,55}"
    r"\b(?:password|passcode|otp|one-time password|verification code|credentials?|login details?)\b",
    re.IGNORECASE,
)
_FA_NEGATION_RE = re.compile(r"(?:هرگز|نمی|نباید|نکنید|نگذارید|پاسخ ندهید|درخواست نمی)")
_FA_CREDENTIAL_NOUN_RE = re.compile(r"(?:رمز|کد|otp|اطلاعات حساب|اطلاعات ورود)", re.IGNORECASE)
_FA_REQUEST_VERB_RE = re.compile(
    r"(?:وارد|ارسال|ارائه|به اشتراک|تأیید\s*(?:کنید|نمایید)|تایید\s*(?:کنید|نمایید)|ثبت)",
    re.IGNORECASE,
)

_SIGNAL_WEIGHTS = {
    "sender_link_mismatch": 28,
    "lookalike_domain": 35,
    "ip_address_url": 30,
    "urgency": 8,
    "credential_request": 26,
    "risky_attachment": 35,
    "fake_sender": 18,
    "untrusted_sender": 12,
    "misleading_link": 15,
    "blocked_domain": 45,
}

_SIGNAL_REASONS = {
    "sender_link_mismatch": "دامنه لینک با دامنه فرستنده مطابقت ندارد.",
    "lookalike_domain": "دامنه دارای کاراکترهای شبیه‌سازی‌شده یا شبیه به دامنه معتبر است.",
    "ip_address_url": "لینک به جای نام دامنه از آدرس IP استفاده می‌کند.",
    "urgency": "پیام برای ایجاد فشار زمانی از واژه‌های فوریت استفاده می‌کند.",
    "credential_request": "پیام ظاهراً رمز عبور، OTP یا اطلاعات ورود را درخواست می‌کند.",
    "risky_attachment": "نام پیوست یا لینک دارای پسوند فایل خطرناک است.",
    "fake_sender": "نام یا دامنه فرستنده با سازمان ادعاشده همخوانی ندارد.",
    "untrusted_sender": "دامنه فرستنده در فهرست سازمان‌های شبیه‌سازی‌شده معتبر نیست.",
    "misleading_link": "مسیر لینک برای ورود، تأیید یا بازیابی حساب طراحی شده است.",
    "blocked_domain": "دامنه در فهرست مسدود‌شده‌های PhishGuard قرار دارد.",
}


def normalize_message(message: Mapping | str) -> dict:
    """Convert a mapping or pasted string to a consistent in-memory message."""

    if isinstance(message, str):
        return parse_pasted_message(message)
    if not isinstance(message, Mapping):
        raise TypeError("message must be a mapping or a pasted string")
    normalized = dict(message)
    # Accept a few common field aliases while keeping one canonical schema.
    if not normalized.get("body") and normalized.get("text") is not None:
        normalized["body"] = normalized["text"]
    if not normalized.get("link_url") and normalized.get("url") is not None:
        normalized["link_url"] = normalized["url"]
    if not normalized.get("attachment_name") and normalized.get("attachment") is not None:
        normalized["attachment_name"] = normalized["attachment"]
    for field in ("sender", "subject", "body", "link_url", "attachment_name", "language", "label", "template_id", "group_id"):
        value = normalized.get(field, "")
        normalized[field] = "" if value is None else str(value)
    return normalized


def message_to_text(message: Mapping | str) -> str:
    """Serialize only message content; labels and evaluation metadata are excluded."""

    item = normalize_message(message)
    return "\n".join(
        (
            f"From: {item['sender']}",
            f"Subject: {item['subject']}",
            item["body"],
            f"Link: {item['link_url']}",
            f"Attachment: {item['attachment_name']}",
        )
    )


def _clean_host(host: str | None) -> str:
    if not host:
        return ""
    return host.strip().strip("[]").lower().rstrip(".")


def domain_from_email(sender: str) -> str:
    """Extract a domain without validating or contacting the sender."""

    sender = str(sender or "").strip()
    match = _EMAIL_RE.search(sender)
    address = match.group(0) if match else sender
    if "@" not in address:
        return ""
    return _clean_host(address.rsplit("@", 1)[1])


def domain_from_url(url: str) -> str:
    """Return a URL hostname, or an empty string for an unparseable value."""

    if not url:
        return ""
    value = str(url).strip()
    try:
        parsed = urlparse(value if "://" in value else "//" + value)
        return _clean_host(parsed.hostname)
    except (ValueError, UnicodeError):
        return ""


def extract_urls(message: Mapping | str) -> list[str]:
    """Collect explicit and in-body URLs as inert strings."""

    item = normalize_message(message)
    candidates = [item.get("link_url", "")]
    candidates.extend(_URL_RE.findall(item.get("body", "")))
    candidates.extend(_URL_RE.findall(item.get("subject", "")))
    urls: list[str] = []
    for candidate in candidates:
        candidate = str(candidate).strip().rstrip(".,;)]}>")
        if candidate and candidate not in urls:
            urls.append(candidate)
    return urls


def _is_ip_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_trusted_domain(domain: str) -> bool:
    """Check the fictional organization allowlist, including its subdomains."""

    domain = _clean_host(domain)
    return any(domain == trusted or domain.endswith("." + trusted) for trusted in TRUSTED_DOMAINS)


def _levenshtein_at_most_one(left: str, right: str) -> bool:
    """Cheap edit-distance check for one-character domain lookalikes."""

    if left == right:
        return True
    if abs(len(left) - len(right)) > 1:
        return False
    if len(left) == len(right):
        differences = sum(a != b for a, b in zip(left, right))
        return differences <= 1
    if len(left) > len(right):
        left, right = right, left
    # left is now one character shorter; test each single insertion.
    for index in range(len(right)):
        if left == right[:index] + right[index + 1:]:
            return True
    return False


def is_lookalike_domain(domain: str) -> bool:
    """Detect confusables, punycode and one-character trusted-domain lookalikes."""

    original = _clean_host(domain)
    if not original or is_trusted_domain(original):
        return False
    if any(ord(char) > 127 for char in original) or "xn--" in original:
        return True
    normalized = original.translate(_CONFUSABLES)
    if normalized in TRUSTED_DOMAINS and normalized != original:
        return True
    # Do not call every unknown domain a lookalike; require a close trusted name.
    return any(
        len(original) >= 8 and _levenshtein_at_most_one(normalized, trusted)
        for trusted in TRUSTED_DOMAINS
    )


def _contains_urgency(text: str) -> tuple[bool, list[str]]:
    found: list[str] = []
    for pattern in _URGENCY_PATTERNS:
        match = pattern.search(text)
        if match and match.group(0) not in found:
            found.append(match.group(0))
    return bool(found), found


def _negated_request(text: str, start: int, end: int) -> bool:
    """Recognize negation within the same sentence, not an unrelated sentence."""

    boundaries = [".", "\n", "!", "?", "؟"]
    sentence_start = max(text.rfind(mark, 0, start) for mark in boundaries) + 1
    following = [text.find(mark, end) for mark in boundaries]
    following = [position for position in following if position >= 0]
    sentence_end = min(following) if following else len(text)
    sentence = text[sentence_start:sentence_end]
    if _EN_NEGATED_CREDENTIAL_RE.search(sentence):
        return True
    # Persian guidance often puts the credential noun before the negated verb.
    return bool(
        _FA_NEGATION_RE.search(sentence)
        and _FA_CREDENTIAL_NOUN_RE.search(sentence)
        and _FA_REQUEST_VERB_RE.search(sentence)
    )


def has_credential_request(text: str) -> bool:
    """Return whether text asks for credentials while allowing safety guidance."""

    for pattern in _EN_REQUEST_PATTERNS + _FA_REQUEST_PATTERNS:
        for match in pattern.finditer(text):
            if not _negated_request(text, match.start(), match.end()):
                return True
    return False


def _risky_extensions(message: Mapping) -> list[str]:
    values = [message.get("attachment_name", ""), message.get("link_url", "")]
    values.extend(_URL_RE.findall(message.get("body", "")))
    found: list[str] = []
    for value in values:
        for match in _RISKY_EXTENSION_RE.finditer(str(value)):
            extension = match.group(0)[1:].split("?")[0].split("#")[0].split("/")[0].lower()
            if extension not in found:
                found.append(extension)
    return found


def _domains_related(sender_domain: str, link_domain: str) -> bool:
    if sender_domain == link_domain:
        return True
    # Different official subdomains (library.example versus university.example)
    # are legitimate in this simulation.  Unknown domains are not assumed related.
    return is_trusted_domain(sender_domain) and is_trusted_domain(link_domain)


def verdict_for_score(score: int | float) -> str:
    """Map a 0–100 risk score to the public three-state verdict."""

    score = max(0, min(100, float(score)))
    if score >= 65:
        return PHISHING
    if score >= 30:
        return SUSPICIOUS
    return SAFE


class RuleBasedDetector:
    """Explainable signals with fixed, auditable weights."""

    def analyze(self, message: Mapping | str, blocked_domains: set[str] | None = None) -> dict:
        item = normalize_message(message)
        sender_domain = domain_from_email(item["sender"])
        urls = extract_urls(item)
        link_domains = [domain_from_url(url) for url in urls]
        link_domains = [domain for domain in link_domains if domain]
        text = message_to_text(item)
        signals: list[str] = []
        details: dict[str, Any] = {
            "sender_domain": sender_domain,
            "link_domains": link_domains,
            "urls": urls,
        }

        mismatch = any(
            not _domains_related(sender_domain, link_domain)
            for link_domain in link_domains
        ) if sender_domain and link_domains else False
        if mismatch:
            signals.append("sender_link_mismatch")

        lookalikes = [domain for domain in [sender_domain, *link_domains] if is_lookalike_domain(domain)]
        if lookalikes:
            signals.append("lookalike_domain")
            details["lookalike_domains"] = lookalikes

        ip_urls = [url for url in urls if _is_ip_host(domain_from_url(url))]
        if ip_urls:
            signals.append("ip_address_url")
            details["ip_urls"] = ip_urls

        urgency, urgency_words = _contains_urgency(text)
        if urgency:
            signals.append("urgency")
            details["urgency_words"] = urgency_words

        credential_request = has_credential_request(text)
        if credential_request:
            signals.append("credential_request")

        risky_extensions = _risky_extensions(item)
        if risky_extensions:
            signals.append("risky_attachment")
            details["risky_extensions"] = risky_extensions

        sender_local = item["sender"].split("@", 1)[0].lower()
        brand_terms = (
            "university", "library", "news", "security", "support", "admin", "it",
            "account", "دانشگاه", "کتابخانه", "خبر", "امنیت", "پشتیبانی",
        )
        fake_sender = bool(sender_domain and not is_trusted_domain(sender_domain)
                           and any(term in sender_local or term in sender_domain for term in brand_terms))
        if fake_sender:
            signals.append("fake_sender")
        if sender_domain and not is_trusted_domain(sender_domain):
            signals.append("untrusted_sender")

        misleading = any(
            not is_trusted_domain(domain)
            and re.search(r"(?:login|log-in|verify|verification|account|password|otp|signin|ورود|تأیید|حساب|رمز)", url, re.IGNORECASE)
            for url, domain in zip(urls, [domain_from_url(url) for url in urls])
            if domain
        )
        if misleading:
            signals.append("misleading_link")

        blocked = { _clean_host(domain) for domain in (blocked_domains or set()) if domain }
        blocked_matches = [
            domain for domain in [sender_domain, *link_domains]
            if domain and any(domain == blocked_domain or domain.endswith("." + blocked_domain) for blocked_domain in blocked)
        ]
        if blocked_matches:
            signals.append("blocked_domain")
            details["blocked_domains"] = blocked_matches

        # Preserve signal order while avoiding duplicate weights.
        signals = list(dict.fromkeys(signals))
        score = min(100, sum(_SIGNAL_WEIGHTS[signal] for signal in signals))
        reasons = [_SIGNAL_REASONS[signal] for signal in signals]
        if not reasons:
            reasons = ["هیچ نشانه خطرناکی توسط قوانین تشخیص داده نشد."]
        details["signals"] = signals
        return {
            "risk_score": int(score),
            "verdict": verdict_for_score(score),
            "reasons": reasons,
            "signals": signals,
            "details": details,
            "layer": "rules",
        }

    # A familiar alias for callers that use detect rather than analyze.
    detect = analyze


class MLDetector:
    """TF-IDF features followed by a balanced logistic regression classifier."""

    def __init__(self) -> None:
        self.pipeline: Pipeline | None = None
        self.fitted = False

    def fit(self, samples: list[Mapping] | tuple[Mapping, ...]) -> "MLDetector":
        if not samples:
            raise ValueError("At least one training sample is required")
        texts = [message_to_text(sample) for sample in samples]
        labels = [1 if sample.get("label") == PHISHING else 0 for sample in samples]
        if len(set(labels)) < 2:
            raise ValueError("Training data must contain both phishing and legitimate samples")
        # Word features capture wording; character features help with domains and
        # lookalike characters.  Both are TF-IDF features feeding one classifier.
        self.pipeline = Pipeline(
            [
                (
                    "tfidf",
                    FeatureUnion(
                        [
                            (
                                "word",
                                TfidfVectorizer(
                                    lowercase=True,
                                    ngram_range=(1, 2),
                                    min_df=1,
                                    max_features=30000,
                                    sublinear_tf=True,
                                    strip_accents="unicode",
                                ),
                            ),
                            (
                                "char",
                                TfidfVectorizer(
                                    analyzer="char_wb",
                                    ngram_range=(3, 5),
                                    min_df=1,
                                    max_features=40000,
                                    sublinear_tf=True,
                                    strip_accents="unicode",
                                ),
                            ),
                        ]
                    ),
                ),
                (
                    "classifier",
                    LogisticRegression(
                        max_iter=1000,
                        class_weight="balanced",
                        solver="liblinear",
                        random_state=42,
                    ),
                ),
            ]
        )
        self.pipeline.fit(texts, labels)
        self.fitted = True
        return self

    def _probability(self, message: Mapping | str) -> float:
        if not self.fitted or self.pipeline is None:
            raise RuntimeError("The ML detector must be fitted before analysis")
        probability = self.pipeline.predict_proba([message_to_text(message)])[0]
        # LogisticRegression classes_ are [0, 1] because fit uses binary labels.
        return float(probability[1])

    def analyze(self, message: Mapping | str) -> dict:
        probability = self._probability(message)
        score = int(round(probability * 100))
        if score >= 65:
            reason = "مدل TF-IDF و Logistic Regression شباهت زیادی به نمونه‌های فیشینگ دارد."
        elif score >= 30:
            reason = "مدل یادگیری ماشین نشانه‌هایی از شباهت به پیام‌های فیشینگ پیدا کرده است."
        else:
            reason = "مدل یادگیری ماشین شباهت قابل‌توجهی به نمونه‌های فیشینگ پیدا نکرد."
        return {
            "risk_score": score,
            "verdict": verdict_for_score(score),
            "reasons": [reason],
            "ml_probability": probability,
            "layer": "ml",
        }

    detect = analyze


class CombinedDetector:
    """Fuse explainable rules with the ML probability and explain both layers."""

    def __init__(self, rules: RuleBasedDetector | None = None, ml: MLDetector | None = None) -> None:
        self.rules = rules or RuleBasedDetector()
        self.ml = ml or MLDetector()

    def analyze(self, message: Mapping | str, blocked_domains: set[str] | None = None) -> dict:
        rule_result = self.rules.analyze(message, blocked_domains=blocked_domains)
        ml_result = self.ml.analyze(message)
        rule_score = int(rule_result["risk_score"])
        ml_score = int(ml_result["risk_score"])
        # Rules provide a floor for strong, explainable evidence; otherwise the
        # weighted score lets the learned content model contribute substantially.
        risk = int(round(0.45 * rule_score + 0.55 * ml_score))
        if rule_result["verdict"] == PHISHING:
            risk = max(risk, 70)
        elif rule_result["verdict"] == SUSPICIOUS:
            risk = max(risk, 32)
        if ml_result["verdict"] == PHISHING and ml_score >= 80:
            risk = max(risk, 70)
        risk = max(0, min(100, risk))
        verdict = verdict_for_score(risk)

        reasons = list(rule_result["reasons"]) if rule_result["signals"] else []
        if ml_score >= 30:
            reasons.extend(ml_result["reasons"])
        elif not reasons:
            reasons.extend(ml_result["reasons"])
        # Keep the explanation readable when many rules fire together.
        reasons = list(dict.fromkeys(reasons))[:7]
        return {
            "risk_score": risk,
            "verdict": verdict,
            "reasons": reasons,
            "rule_score": rule_score,
            "ml_score": ml_score,
            "ml_probability": ml_result["ml_probability"],
            "signals": rule_result["signals"],
            "layers": {"rules": rule_result, "ml": ml_result},
            "layer": "combined",
        }

    detect = analyze

    def analyze_layers(self, message: Mapping | str) -> dict:
        """Return each layer separately for evaluation and diagnostics."""

        return {
            "rules": self.rules.analyze(message),
            "ml": self.ml.analyze(message),
        }


# Short aliases are useful in small teaching notebooks and external tests.
RulesDetector = RuleBasedDetector
CombinedPhishingDetector = CombinedDetector
