"""Deterministic synthetic messages for the PhishGuard simulator.

The generator deliberately uses only reserved ``.example``/``.test`` domains and
RFC 5737 documentation IP addresses.  It never sends a message and never opens a
URL.  A template's ``group_id`` is also its near-duplicate group: all wording
variants of a scenario stay on one side of an evaluation split.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
import random
import re
from typing import Iterable, Mapping
from urllib.parse import urlparse

from .constants import LEGITIMATE, PHISHING, is_documentation_ip


@dataclass(frozen=True)
class MessageTemplate:
    """A family of wording variants belonging to one synthetic scenario."""

    template_id: str
    group_id: str
    label: str
    language: str
    senders: tuple[str, ...]
    subjects: tuple[str, ...]
    bodies: tuple[str, ...]
    links: tuple[str, ...]
    attachments: tuple[str, ...] = ()
    hard_case: bool = False


def _template(
    template_id: str,
    group_id: str,
    label: str,
    language: str,
    senders: tuple[str, ...],
    subjects: tuple[str, ...],
    bodies: tuple[str, ...],
    links: tuple[str, ...],
    attachments: tuple[str, ...] = (),
    hard_case: bool = False,
) -> MessageTemplate:
    return MessageTemplate(
        template_id, group_id, label, language, senders, subjects, bodies, links,
        attachments, hard_case
    )


# English phishing scenarios.  The different template IDs in a credential
# family intentionally share a group_id so a split cannot separate near copies.
PHISHING_TEMPLATES: tuple[MessageTemplate, ...] = (
    _template(
        "en_credential_lookalike", "en_credential_family", PHISHING, "en",
        ("security@university.example.evil.test", "support@university.example.evil.test",
         "it@university.example.evil.test"),
        (
            "Urgent: your university account will be suspended",
            "Final warning: verify your account now",
            "Immediate action required: password verification",
            "Your account needs verification today",
            "Security alert: confirm your login details",
        ),
        (
            "Dear {name}, your account will be suspended in 24 hours. Enter your password and the OTP code at the link below. Reference {ref}.",
            "Dear {name}, we detected unusual login activity. Verify your password immediately to keep your account active. Reference {ref}.",
            "Dear {name}, this is your final warning. Provide your one-time password now or your account will be disabled. Reference {ref}.",
            "Dear {name}, please confirm your account credentials before the deadline. Use the secure link and enter your OTP. Reference {ref}.",
            "Dear {name}, your university account requires an urgent password check. Submit your login details at the link below. Reference {ref}.",
        ),
        (
            "https://login.university.example.evil.test/verify/{path}",
            "https://account.evil.test/login/{path}",
            "https://login.evil.test/verify/{path}",
        ),
    ),
    _template(
        "en_risky_attachment", "en_attachment_family", PHISHING, "en",
        ("admin@university.example.evil.test", "finance@university.example.evil.test"),
        (
            "Urgent: an invoice is attached",
            "Final warning: open the attached report",
            "Immediate payment action required",
            "Your document needs attention now",
            "Security notice: download the attachment",
        ),
        (
            "Dear {name}, an urgent invoice is attached. Open {attachment} immediately to avoid a payment delay. Reference {ref}.",
            "Dear {name}, please open the attached {attachment} now. Your account will be locked if you do not review it. Reference {ref}.",
            "Dear {name}, a time-sensitive document {attachment} is attached. Download and run it today. Reference {ref}.",
            "Dear {name}, verify the attached file {attachment} before the deadline. Reference {ref}.",
            "Dear {name}, your security team attached {attachment}. Open it immediately and confirm receipt. Reference {ref}.",
        ),
        ("https://files.evil.test/download/{path}", "https://files.evil.test/receipt/{path}"),
        ("invoice-{ref}.exe", "report.scr", "receipt.js", "payment.msi", "update.bat"),
    ),
    _template(
        "en_ip_otp", "en_ip_family", PHISHING, "en",
        ("support@university.example", "it@university.example"),
        (
            "Your OTP expires today",
            "Urgent verification code for your account",
            "Final reminder: confirm your login",
            "Account security code inside",
            "Act now to verify your account",
        ),
        (
            "Dear {name}, use verification code {code} and enter your OTP at the link below before it expires. Reference {ref}.",
            "Dear {name}, your account needs an immediate password check. Open the verification link and provide your OTP. Reference {ref}.",
            "Dear {name}, this code {code} expires soon. Confirm your password at the secure link now. Reference {ref}.",
            "Dear {name}, please enter the one-time password {code} at the link below to avoid suspension. Reference {ref}.",
            "Dear {name}, verify your login details immediately using code {code}. Reference {ref}.",
        ),
        ("http://192.0.2.44/verify/{path}", "http://198.51.100.23/otp/{path}"),
    ),
    _template(
        "en_unicode_lookalike", "en_credential_family", PHISHING, "en",
        ("it@unıversity.example", "support@unıversity.example"),
        (
            "Urgent: verify your university profile",
            "Final warning: account password required",
            "Immediate login verification",
            "Your account needs a security check",
            "Confirm your credentials today",
        ),
        (
            "Dear {name}, enter your password at the lookalike university link before your account expires. Reference {ref}.",
            "Dear {name}, provide your OTP now to keep your university account active. Reference {ref}.",
            "Dear {name}, this is a final account warning. Verify your password immediately. Reference {ref}.",
            "Dear {name}, confirm your login credentials before the deadline. Reference {ref}.",
            "Dear {name}, your university profile requires an urgent password verification. Reference {ref}.",
        ),
        ("https://unıversity.example/login/{path}", "https://unıversity.example/verify/{path}"),
    ),
    _template(
        "en_domain_mismatch", "en_domain_family", PHISHING, "en",
        ("library@university.example", "news@university.example"),
        (
            "Urgent: your library account needs verification",
            "Final warning: confirm your news account",
            "Immediate password verification required",
            "Your account will be closed today",
            "Security check for your account",
        ),
        (
            "Dear {name}, verify your library password at the link below before your account is suspended. Reference {ref}.",
            "Dear {name}, provide your OTP to confirm the news account before the deadline. Reference {ref}.",
            "Dear {name}, enter your account password now to avoid closure. Reference {ref}.",
            "Dear {name}, your account needs an urgent credential check. Use the link below. Reference {ref}.",
            "Dear {name}, please verify your password and login code immediately. Reference {ref}.",
        ),
        ("https://library.evil.test/verify/{path}", "https://news.evil.test/account/{path}"),
    ),
    _template(
        "en_fake_sender", "en_credential_family", PHISHING, "en",
        ("security@university.example.evil.test", "admin@university.example.evil.test"),
        (
            "Urgent security alert for your account",
            "Final warning: verify your login",
            "Immediate action: account password",
            "Your university account is at risk",
            "Confirm your account now",
        ),
        (
            "Dear {name}, your account is at risk. Enter your password at the link below immediately. Reference {ref}.",
            "Dear {name}, provide your OTP now or your account will be disabled. Reference {ref}.",
            "Dear {name}, this final warning requires your password verification today. Reference {ref}.",
            "Dear {name}, confirm your login credentials before the deadline. Reference {ref}.",
            "Dear {name}, an urgent password check is required for your account. Reference {ref}.",
        ),
        ("https://login.evil.test/login/{path}", "https://account.evil.test/verify/{path}"),
    ),
)


# Persian phishing scenarios.  These are translations in spirit, not a claim of
# native linguistic perfection; the varied templates are intended for testing.
PHISHING_TEMPLATES += (
    _template(
        "fa_credential_lookalike", "fa_credential_family", PHISHING, "fa",
        ("امنیت@university.example.evil.test", "support@university.example.evil.test"),
        (
            "فوری: حساب دانشگاه شما معلق خواهد شد",
            "هشدار نهایی: حساب خود را تأیید کنید",
            "اقدام فوری: تأیید رمز عبور",
            "حساب شما امروز نیاز به تأیید دارد",
            "هشدار امنیتی: اطلاعات ورود را تأیید کنید",
        ),
        (
            "کاربر {name} عزیز، حساب شما تا ۲۴ ساعت دیگر معلق می‌شود. رمز عبور و کد یکبارمصرف خود را در لینک وارد کنید. مرجع {ref}.",
            "کاربر {name} عزیز، ورود مشکوکی تشخیص داده شد. برای فعال ماندن حساب، رمز عبور خود را بلافاصله تأیید کنید. مرجع {ref}.",
            "کاربر {name} عزیز، این هشدار نهایی است. کد یکبارمصرف خود را حالا ارائه دهید یا حساب غیرفعال می‌شود. مرجع {ref}.",
            "کاربر {name} عزیز، قبل از مهلت، اطلاعات حساب خود را تأیید کنید و OTP را وارد کنید. مرجع {ref}.",
            "کاربر {name} عزیز، حساب دانشگاه شما نیاز به بررسی فوری رمز دارد. اطلاعات ورود را در لینک ارسال کنید. مرجع {ref}.",
        ),
        ("https://login.evil.test/verify/{path}", "https://account.evil.test/login/{path}"),
    ),
    _template(
        "fa_risky_attachment", "fa_attachment_family", PHISHING, "fa",
        ("admin@university.example.evil.test", "finance@university.example.evil.test"),
        (
            "فوری: فاکتور پیوست شد",
            "هشدار نهایی: گزارش پیوست را باز کنید",
            "اقدام فوری پرداخت لازم است",
            "سند شما امروز نیاز به بررسی دارد",
            "اطلاعیه امنیتی: پیوست را دانلود کنید",
        ),
        (
            "کاربر {name} عزیز، فاکتور فوری پیوست شده است. {attachment} را بلافاصله باز کنید تا پرداخت به تأخیر نیفتد. مرجع {ref}.",
            "کاربر {name} عزیز، لطفاً {attachment} پیوست را حالا باز کنید. اگر بررسی نکنید حساب قفل می‌شود. مرجع {ref}.",
            "کاربر {name} عزیز، سند حساس {attachment} پیوست است. امروز آن را دانلود و اجرا کنید. مرجع {ref}.",
            "کاربر {name} عزیز، قبل از مهلت فایل {attachment} را تأیید کنید. مرجع {ref}.",
            "کاربر {name} عزیز، تیم امنیتی {attachment} را پیوست کرده است. بلافاصله آن را باز کنید. مرجع {ref}.",
        ),
        ("https://files.evil.test/download/{path}", "https://files.evil.test/receipt/{path}"),
        ("فاکتور-{ref}.exe", "گزارش.scr", "رسید.js", "پرداخت.msi", "به‌روزرسانی.bat"),
    ),
    _template(
        "fa_ip_otp", "fa_ip_family", PHISHING, "fa",
        ("support@university.example", "it@university.example"),
        (
            "کد یکبارمصرف شما امروز منقضی می‌شود",
            "فوری: کد تأیید حساب",
            "یادآوری نهایی: ورود خود را تأیید کنید",
            "کد امنیتی حساب داخل پیام است",
            "برای تأیید حساب اکنون اقدام کنید",
        ),
        (
            "کاربر {name} عزیز، کد {code} را وارد کنید و OTP خود را در لینک زیر قبل از انقضا ثبت کنید. مرجع {ref}.",
            "کاربر {name} عزیز، حساب شما نیاز به بررسی فوری رمز دارد. لینک تأیید را باز کنید و OTP را ارائه دهید. مرجع {ref}.",
            "کاربر {name} عزیز، این کد {code} به‌زودی منقضی می‌شود. رمز خود را در لینک امن تأیید کنید. مرجع {ref}.",
            "کاربر {name} عزیز، لطفاً کد یکبارمصرف {code} را در لینک وارد کنید تا حساب معلق نشود. مرجع {ref}.",
            "کاربر {name} عزیز، با کد {code} اطلاعات ورود را بلافاصله تأیید کنید. مرجع {ref}.",
        ),
        ("http://198.51.100.23/verify/{path}", "http://192.0.2.44/otp/{path}"),
    ),
    _template(
        "fa_unicode_lookalike", "fa_credential_family", PHISHING, "fa",
        ("it@unıversity.example", "support@unıversity.example"),
        (
            "فوری: نمایه دانشگاه خود را تأیید کنید",
            "هشدار نهایی: رمز حساب لازم است",
            "تأیید فوری ورود",
            "حساب شما نیاز به بررسی امنیتی دارد",
            "امروز اطلاعات ورود را تأیید کنید",
        ),
        (
            "کاربر {name} عزیز، رمز عبور خود را در لینک دانشگاه وارد کنید قبل از اینکه حساب منقضی شود. مرجع {ref}.",
            "کاربر {name} عزیز، برای فعال ماندن حساب دانشگاه، OTP خود را حالا ارائه دهید. مرجع {ref}.",
            "کاربر {name} عزیز، این هشدار نهایی حساب است. رمز خود را بلافاصله تأیید کنید. مرجع {ref}.",
            "کاربر {name} عزیز، قبل از مهلت اطلاعات ورود خود را تأیید کنید. مرجع {ref}.",
            "کاربر {name} عزیز، نمایه دانشگاه شما نیاز به تأیید فوری رمز دارد. مرجع {ref}.",
        ),
        ("https://unıversity.example/verify/{path}", "https://unıversity.example/login/{path}"),
    ),
    _template(
        "fa_domain_mismatch", "fa_domain_family", PHISHING, "fa",
        ("library@university.example", "news@university.example"),
        (
            "فوری: حساب کتابخانه شما نیاز به تأیید دارد",
            "هشدار نهایی: حساب خبری خود را تأیید کنید",
            "تأیید فوری رمز عبور لازم است",
            "حساب شما امروز بسته می‌شود",
            "بررسی امنیتی حساب",
        ),
        (
            "کاربر {name} عزیز، قبل از معلق شدن حساب، رمز کتابخانه خود را در لینک تأیید کنید. مرجع {ref}.",
            "کاربر {name} عزیز، برای تأیید حساب خبری قبل از مهلت، OTP خود را ارائه دهید. مرجع {ref}.",
            "کاربر {name} عزیز، برای جلوگیری از بسته شدن حساب، رمز خود را حالا وارد کنید. مرجع {ref}.",
            "کاربر {name} عزیز، حساب شما نیاز به بررسی فوری اطلاعات ورود دارد. از لینک استفاده کنید. مرجع {ref}.",
            "کاربر {name} عزیز، لطفاً رمز و کد ورود خود را بلافاصله تأیید کنید. مرجع {ref}.",
        ),
        ("https://library.evil.test/verify/{path}", "https://news.evil.test/account/{path}"),
    ),
    _template(
        "fa_fake_sender", "fa_credential_family", PHISHING, "fa",
        ("security@university.example.evil.test", "admin@university.example.evil.test"),
        (
            "هشدار فوری امنیتی برای حساب",
            "هشدار نهایی: ورود خود را تأیید کنید",
            "اقدام فوری: رمز حساب",
            "حساب دانشگاه شما در خطر است",
            "حساب خود را اکنون تأیید کنید",
        ),
        (
            "کاربر {name} عزیز، حساب شما در خطر است. رمز عبور خود را بلافاصله در لینک وارد کنید. مرجع {ref}.",
            "کاربر {name} عزیز، OTP خود را حالا ارائه دهید یا حساب غیرفعال می‌شود. مرجع {ref}.",
            "کاربر {name} عزیز، این هشدار نهایی نیاز به تأیید رمز امروز دارد. مرجع {ref}.",
            "کاربر {name} عزیز، قبل از مهلت اطلاعات ورود خود را تأیید کنید. مرجع {ref}.",
            "کاربر {name} عزیز، بررسی فوری رمز برای حساب شما لازم است. مرجع {ref}.",
        ),
        ("https://login.evil.test/login/{path}", "https://account.evil.test/verify/{path}"),
    ),
)


# Legitimate scenarios include urgent messages, password/OTP education, trusted
# cross-domain links and harmless PDF attachments.  They are deliberate hard
# cases for both rule and ML layers.
LEGITIMATE_TEMPLATES: tuple[MessageTemplate, ...] = (
    _template(
        "en_urgent_legitimate", "en_urgent_family", LEGITIMATE, "en",
        ("library@university.example", "news@university.example"),
        (
            "Urgent: library books are due today",
            "Final reminder: return your books before closing",
            "Immediate action: library deadline",
            "Your reading list needs attention today",
            "Urgent newsletter deadline",
        ),
        (
            "Dear {name}, please return your library books today. No password or personal code is needed. Reference {ref}.",
            "Dear {name}, this is a friendly reminder about the library return deadline. Visit the official library page. Reference {ref}.",
            "Dear {name}, your reading list is due today. Please review it before the library closes. Reference {ref}.",
            "Dear {name}, the newsletter sign-up deadline is today. You can use the official news page. Reference {ref}.",
            "Dear {name}, please reply with your reference number if you need help returning a book. Reference {ref}.",
        ),
        ("https://library.example/return/{path}", "https://news.example/archive/{path}"),
        hard_case=True,
    ),
    _template(
        "en_password_guidance", "en_password_family", LEGITIMATE, "en",
        ("it@university.example", "security@university.example"),
        (
            "How to reset your password safely",
            "Password guidance: never share your code",
            "Official account recovery guide",
            "Keep your login credentials safe",
            "A safer way to verify your account",
        ),
        (
            "Dear {name}, never share your password with anyone. Use the official account page to reset it. Reference {ref}.",
            "Dear {name}, university staff will never ask for your password. Follow the official recovery guide. Reference {ref}.",
            "Dear {name}, use a unique password and do not send your OTP to anyone. Reference {ref}.",
            "Dear {name}, please review these account security tips. You do not need to provide a password by email. Reference {ref}.",
            "Dear {name}, if you suspect a problem, use the official account page instead of replying. Reference {ref}.",
        ),
        ("https://account.university.example/reset/{path}", "https://support.university.example/security/{path}"),
        hard_case=True,
    ),
    _template(
        "en_otp_legitimate", "en_otp_family", LEGITIMATE, "en",
        ("security@university.example",),
        (
            "Your login verification code",
            "A new sign-in code was issued",
            "Your official OTP is ready",
            "Account sign-in code inside",
            "Security code for your recent request",
        ),
        (
            "Dear {name}, use code {code} for your recent sign-in. Never share this one-time password with anyone. Reference {ref}.",
            "Dear {name}, a new verification code {code} was issued. Do not send it to anyone. Reference {ref}.",
            "Dear {name}, your official OTP is {code}. University staff will not ask you to share it. Reference {ref}.",
            "Dear {name}, use code {code} only on the official sign-in page. Keep it private. Reference {ref}.",
            "Dear {name}, your security code {code} expires soon. Do not reply with it to anyone. Reference {ref}.",
        ),
        ("https://account.university.example/login/{path}",),
        hard_case=True,
    ),
    _template(
        "en_legitimate_attachment", "en_attachment_legit_family", LEGITIMATE, "en",
        ("library@university.example",),
        (
            "Weekly reading list attached",
            "New library guide",
            "Your requested document is attached",
            "This week's reading recommendations",
            "A harmless PDF for your studies",
        ),
        (
            "Dear {name}, please review the attached PDF {attachment} for this week's reading list. Reference {ref}.",
            "Dear {name}, our new library guide {attachment} is attached. It contains only reading recommendations. Reference {ref}.",
            "Dear {name}, the document you requested, {attachment}, is attached as a PDF. Reference {ref}.",
            "Dear {name}, please open {attachment} to see this week's recommendations. Reference {ref}.",
            "Dear {name}, a harmless PDF {attachment} is attached for your studies. Reference {ref}.",
        ),
        ("https://library.example/reading/{path}",),
        ("reading-list-{ref}.pdf", "library-guide.pdf", "week-plan.pdf"),
    ),
    _template(
        "en_trusted_link_legitimate", "en_trusted_family", LEGITIMATE, "en",
        ("library@university.example", "news@university.example"),
        (
            "Visit our official news page",
            "Library news and events",
            "A trusted link from the library",
            "New events this week",
            "Official university news",
        ),
        (
            "Dear {name}, please visit the official news page for this week's events. Reference {ref}.",
            "Dear {name}, the library and news teams share updates on their official pages. Reference {ref}.",
            "Dear {name}, no login is needed to read the public news page. Reference {ref}.",
            "Dear {name}, check the official events page for new activities. Reference {ref}.",
            "Dear {name}, this message is from the university news team. Reference {ref}.",
        ),
        ("https://news.example/events/{path}", "https://library.example/news/{path}"),
        hard_case=True,
    ),
    _template(
        "en_urgent_support_legitimate", "en_urgent_family", LEGITIMATE, "en",
        ("support@university.example",),
        (
            "Urgent: your support request needs a reply",
            "Final reminder: reference number needed",
            "Immediate help with your ticket",
            "Your request is waiting for you",
            "Urgent library support follow-up",
        ),
        (
            "Dear {name}, please reply with your reference number. Do not send a password or OTP. Reference {ref}.",
            "Dear {name}, our support team needs your ticket reference today. Never send login credentials. Reference {ref}.",
            "Dear {name}, please use the official ticket page if you need help. Do not share a password. Reference {ref}.",
            "Dear {name}, your support request is waiting. Reply with the reference number only. Reference {ref}.",
            "Dear {name}, please contact support through the official page; we will never ask for your OTP. Reference {ref}.",
        ),
        ("https://support.university.example/tickets/{path}",),
        hard_case=True,
    ),
)


LEGITIMATE_TEMPLATES += (
    _template(
        "fa_urgent_legitimate", "fa_urgent_family", LEGITIMATE, "fa",
        ("کتابخانه@university.example", "خبر@university.example"),
        (
            "فوری: مهلت بازگشت کتاب امروز است",
            "یادآوری نهایی: کتاب‌ها را قبل از پایان روز برگردانید",
            "اقدام فوری: مهلت کتابخانه",
            "فهرست مطالعه شما امروز نیاز به بررسی دارد",
            "فوری: مهلت ثبت‌نام خبرنامه",
        ),
        (
            "کاربر {name} عزیز، لطفاً کتاب‌های کتابخانه را امروز برگردانید. نیازی به رمز عبور یا کد شخصی نیست. مرجع {ref}.",
            "کاربر {name} عزیز، این یک یادآوری دوستانه درباره مهلت بازگشت کتاب است. از صفحه رسمی کتابخانه استفاده کنید. مرجع {ref}.",
            "کاربر {name} عزیز، فهرست مطالعه شما امروز مهلت دارد. قبل از پایان روز کتابخانه آن را بررسی کنید. مرجع {ref}.",
            "کاربر {name} عزیز، مهلت ثبت‌نام خبرنامه امروز است. از صفحه رسمی خبر استفاده کنید. مرجع {ref}.",
            "کاربر {name} عزیز، اگر برای بازگشت کتاب کمک لازم دارید، فقط شماره مرجع را پاسخ دهید. مرجع {ref}.",
        ),
        ("https://library.example/return/{path}", "https://news.example/archive/{path}"),
        hard_case=True,
    ),
    _template(
        "fa_password_guidance", "fa_password_family", LEGITIMATE, "fa",
        ("it@university.example", "security@university.example"),
        (
            "راهنمای امن بازنشانی رمز عبور",
            "راهنمای رمز: هرگز کد خود را به اشتراک نگذارید",
            "راهنمای رسمی بازیابی حساب",
            "اطلاعات ورود خود را امن نگه دارید",
            "روش امن‌تر برای تأیید حساب",
        ),
        (
            "کاربر {name} عزیز، هرگز رمز عبور خود را با کسی به اشتراک نگذارید. برای بازنشانی از صفحه رسمی حساب استفاده کنید. مرجع {ref}.",
            "کاربر {name} عزیز، کارکنان دانشگاه هرگز رمز عبور شما را درخواست نمی‌کنند. از راهنمای رسمی بازیابی استفاده کنید. مرجع {ref}.",
            "کاربر {name} عزیز، از رمز منحصر به فرد استفاده کنید و OTP خود را به هیچ‌کس ارسال نکنید. مرجع {ref}.",
            "کاربر {name} عزیز، لطفاً نکات امنیتی حساب را بررسی کنید. برای ارسال رمز از طریق ایمیل نیازی نیست آن را ارائه دهید. مرجع {ref}.",
            "کاربر {name} عزیز، اگر مشکلی دیدید، به جای پاسخ به ایمیل از صفحه رسمی حساب استفاده کنید. مرجع {ref}.",
        ),
        ("https://account.university.example/reset/{path}", "https://support.university.example/security/{path}"),
        hard_case=True,
    ),
    _template(
        "fa_otp_legitimate", "fa_otp_family", LEGITIMATE, "fa",
        ("security@university.example",),
        (
            "کد تأیید ورود شما",
            "کد ورود جدید صادر شد",
            "OTP رسمی شما آماده است",
            "کد ورود حساب داخل پیام است",
            "کد امنیتی درخواست اخیر شما",
        ),
        (
            "کاربر {name} عزیز، برای ورود اخیر از کد {code} استفاده کنید. هرگز این رمز یکبارمصرف را با کسی به اشتراک نگذارید. مرجع {ref}.",
            "کاربر {name} عزیز، کد تأیید جدید {code} صادر شد. آن را به هیچ‌کس ارسال نکنید. مرجع {ref}.",
            "کاربر {name} عزیز، OTP رسمی شما {code} است. کارکنان دانشگاه هرگز از شما نمی‌خواهند آن را به اشتراک بگذارید. مرجع {ref}.",
            "کاربر {name} عزیز، کد {code} را فقط در صفحه رسمی ورود استفاده کنید و آن را خصوصی نگه دارید. مرجع {ref}.",
            "کاربر {name} عزیز، کد امنیتی {code} به‌زودی منقضی می‌شود. آن را برای کسی پاسخ ندهید. مرجع {ref}.",
        ),
        ("https://account.university.example/login/{path}",),
        hard_case=True,
    ),
    _template(
        "fa_legitimate_attachment", "fa_attachment_legit_family", LEGITIMATE, "fa",
        ("کتابخانه@university.example",),
        (
            "فهرست هفتگی مطالعه پیوست شد",
            "راهنمای جدید کتابخانه",
            "سند درخواستی شما پیوست شد",
            "پیشنهادهای مطالعه این هفته",
            "یک فایل PDF بی‌خطر برای مطالعه",
        ),
        (
            "کاربر {name} عزیز، لطفاً فایل PDF {attachment} را برای فهرست هفتگی مطالعه بررسی کنید. مرجع {ref}.",
            "کاربر {name} عزیز، راهنمای جدید کتابخانه {attachment} پیوست شده است و فقط پیشنهاد مطالعه دارد. مرجع {ref}.",
            "کاربر {name} عزیز، سند درخواستی شما {attachment} به صورت PDF پیوست شد. مرجع {ref}.",
            "کاربر {name} عزیز، برای دیدن پیشنهادهای این هفته {attachment} را باز کنید. مرجع {ref}.",
            "کاربر {name} عزیز، فایل PDF بی‌خطر {attachment} برای مطالعه شما پیوست شد. مرجع {ref}.",
        ),
        ("https://library.example/reading/{path}",),
        ("فهرست-مطالعه-{ref}.pdf", "راهنمای-کتابخانه.pdf", "برنامه-هفته.pdf"),
    ),
    _template(
        "fa_trusted_link_legitimate", "fa_trusted_family", LEGITIMATE, "fa",
        ("کتابخانه@university.example", "خبر@university.example"),
        (
            "از صفحه رسمی خبر دیدن کنید",
            "خبرها و رویدادهای کتابخانه",
            "لینک مورد اعتماد از کتابخانه",
            "رویدادهای جدید این هفته",
            "خبر رسمی دانشگاه",
        ),
        (
            "کاربر {name} عزیز، برای رویدادهای این هفته از صفحه رسمی خبر دیدن کنید. مرجع {ref}.",
            "کاربر {name} عزیز، تیم‌های کتابخانه و خبر به‌روزرسانی‌ها را در صفحات رسمی به اشتراک می‌گذارند. مرجع {ref}.",
            "کاربر {name} عزیز، برای خواندن صفحه عمومی خبر نیازی به ورود نیست. مرجع {ref}.",
            "کاربر {name} عزیز، برای فعالیت‌های جدید صفحه رسمی رویدادها را بررسی کنید. مرجع {ref}.",
            "کاربر {name} عزیز، این پیام از تیم خبر دانشگاه است. مرجع {ref}.",
        ),
        ("https://news.example/events/{path}", "https://library.example/news/{path}"),
        hard_case=True,
    ),
    _template(
        "fa_urgent_support_legitimate", "fa_urgent_family", LEGITIMATE, "fa",
        ("support@university.example",),
        (
            "فوری: درخواست پشتیبانی شما نیاز به پاسخ دارد",
            "یادآوری نهایی: شماره مرجع لازم است",
            "کمک فوری برای تیکت شما",
            "درخواست شما منتظر پاسخ است",
            "پیگیری فوری پشتیبانی کتابخانه",
        ),
        (
            "کاربر {name} عزیز، لطفاً فقط شماره مرجع خود را پاسخ دهید. رمز عبور یا OTP را برای کسی ارسال نکنید. مرجع {ref}.",
            "کاربر {name} عزیز، تیم پشتیبانی امروز به شماره تیکت شما نیاز دارد. هرگز اطلاعات ورود را ارسال نکنید. مرجع {ref}.",
            "کاربر {name} عزیز، اگر کمک لازم دارید از صفحه رسمی تیکت استفاده کنید. رمز عبور را به اشتراک نگذارید. مرجع {ref}.",
            "کاربر {name} عزیز، درخواست پشتیبانی شما منتظر است. فقط شماره مرجع را پاسخ دهید. مرجع {ref}.",
            "کاربر {name} عزیز، از طریق صفحه رسمی با پشتیبانی تماس بگیرید؛ هرگز OTP شما را درخواست نمی‌کنیم. مرجع {ref}.",
        ),
        ("https://support.university.example/tickets/{path}",),
        hard_case=True,
    ),
)


ALL_TEMPLATES = PHISHING_TEMPLATES + LEGITIMATE_TEMPLATES

_NAMES = {
    "en": ("Alex", "Sam", "Taylor", "Morgan", "Casey"),
    "fa": ("سارا", "علی", "مریم", "رضا", "نگار"),
}
_DATES = ("2026-01-05", "2026-01-12", "2026-02-03", "2026-02-18", "2026-03-01")


def generate_dataset(samples_per_template: int = 25) -> list[dict]:
    """Return at least 600 deterministic, labeled messages by default.

    Each template has five subject and five body wordings.  The index arithmetic
    combines them differently, while references, paths, names and attachment
    names make every sample distinguishable without changing its scenario group.
    """

    if samples_per_template < 1:
        raise ValueError("samples_per_template must be positive")
    samples: list[dict] = []
    for spec in ALL_TEMPLATES:
        for index in range(samples_per_template):
            name = _NAMES[spec.language][index % len(_NAMES[spec.language])]
            ref = f"PG-{len(samples) + 1:04d}"
            path = f"session-{index + 1}"
            code = f"{100000 + index * 137 % 900000:06d}"
            date = _DATES[index % len(_DATES)]
            sender = spec.senders[index % len(spec.senders)]
            link_url = spec.links[(index // len(spec.senders)) % len(spec.links)]
            attachment = ""
            if spec.attachments:
                attachment = spec.attachments[index % len(spec.attachments)]
            values = {
                "name": name,
                "ref": ref,
                "path": path,
                "code": code,
                "date": date,
                "attachment": attachment,
            }
            subject_index = index % len(spec.subjects)
            body_index = (index // len(spec.subjects) + index) % len(spec.bodies)
            sample = {
                "sample_id": f"{spec.template_id}-{index + 1:03d}",
                "template_id": spec.template_id,
                "group_id": spec.group_id,
                "label": spec.label,
                "language": spec.language,
                "sender": sender.format(**values),
                "subject": spec.subjects[subject_index].format(**values),
                "body": spec.bodies[body_index].format(**values),
                "link_url": link_url.format(**values),
                "attachment_name": attachment.format(**values),
                "hard_case": spec.hard_case,
                "source": "synthetic",
                "date": date,
            }
            samples.append(sample)
    return samples


# A descriptive alias for callers that prefer an explicit name.
generate_labeled_messages = generate_dataset


@lru_cache(maxsize=1)
def _cached_dataset() -> tuple[dict, ...]:
    return tuple(generate_dataset())


def get_dataset() -> list[dict]:
    """Return independent copies so callers cannot mutate the cached dataset."""

    return deepcopy(list(_cached_dataset()))


def random_sample(label: str | None = None, language: str | None = None,
                  rng: random.Random | None = None) -> dict:
    """Choose a sample without performing any network or delivery operation."""

    candidates = [
        sample for sample in _cached_dataset()
        if (label is None or sample["label"] == label)
        and (language is None or sample["language"] == language)
    ]
    if not candidates:
        raise ValueError("No sample matches the requested label/language")
    chooser = rng or random
    return deepcopy(chooser.choice(candidates))


def make_attack(language: str | None = None, rng: random.Random | None = None) -> dict:
    """Create one inbound simulated phishing message for the launch button."""

    return random_sample(label=PHISHING, language=language, rng=rng)


def detect_language(text: str) -> str:
    """A lightweight language hint used only for display and evaluation metadata."""

    persian_characters = len(re.findall(r"[\u0600-\u06FF]", text))
    english_characters = len(re.findall(r"[A-Za-z]", text))
    return "fa" if persian_characters > english_characters else "en"


def parse_pasted_message(text: str) -> dict:
    """Parse a pasted message for analysis without fetching any extracted URL.

    The original pasted text is returned only to the caller for in-memory
    analysis.  The web application deliberately does not persist it.
    """

    text = str(text or "")
    sender_match = re.search(r"(?im)^\s*from\s*:\s*([^\n\r]+)", text)
    sender = ""
    if sender_match:
        email_match = re.search(r"[A-Za-z0-9._%+\-\u0600-\u06FF]+@[A-Za-z0-9._\-\u0600-\u06FF]+", sender_match.group(1))
        sender = email_match.group(0) if email_match else sender_match.group(1).strip()
    subject_match = re.search(r"(?im)^\s*subject\s*:\s*([^\n\r]+)", text)
    subject = subject_match.group(1).strip() if subject_match else ""
    urls = re.findall(r"https?://[^\s<>\"']+", text, flags=re.IGNORECASE)
    attachment_match = re.search(
        r"[A-Za-z0-9_\-. \u0600-\u06FF]+\.(?:exe|scr|js|jar|bat|cmd|msi|iso|img|apk|vbs|ps1|hta|pdf|docx?)\b",
        text,
        flags=re.IGNORECASE,
    )
    return {
        "sample_id": "pasted-message",
        "template_id": "pasted",
        "group_id": "pasted",
        "label": "unknown",
        "language": detect_language(text),
        "sender": sender,
        "subject": subject,
        "body": text,
        "link_url": urls[0].rstrip(".,;)]}>") if urls else "",
        "attachment_name": attachment_match.group(0).strip() if attachment_match else "",
        "hard_case": False,
        "source": "pasted",
    }


def assert_reserved_domains(samples: Iterable[Mapping]) -> None:
    """Fail fast if a future template accidentally introduces a real domain."""

    for sample in samples:
        addresses = [sample.get("link_url", "")]
        sender = sample.get("sender", "")
        if "@" in sender:
            addresses.append("https://" + sender.rsplit("@", 1)[1])
        for address in addresses:
            if not address:
                continue
            host = (urlparse(address).hostname or "").lower().rstrip(".")
            if not host:
                continue
            # Documentation IP ranges are reserved too; all other hosts must be
            # under a reserved suffix.  This is a generator invariant, not a
            # network check.
            if is_documentation_ip(host):
                continue
            if not (host == "example" or host.endswith(".example")
                    or host == "test" or host.endswith(".test")):
                raise ValueError(f"Non-reserved domain in synthetic sample: {host}")


if __name__ == "__main__":  # pragma: no cover - convenient manual inspection
    data = generate_dataset()
    assert_reserved_domains(data)
    print(f"Generated {len(data)} synthetic messages")
    output = Path("instance/synthetic_messages.json")
    output.parent.mkdir(parents=True, exist_ok=True)
    import json
    output.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Wrote {output}")
