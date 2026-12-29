"""Flask application factory for the local PhishGuard dashboard."""

from __future__ import annotations

from functools import lru_cache
import os
from pathlib import Path
import random

from flask import (
    Flask,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from .blocker import Blocker, message_hosts
from .constants import (
    PHISHING,
    SAFE,
    STATUS_LABELS_FA,
    SUSPICIOUS,
    VERDICT_LABELS_FA,
    is_documentation_ip,
)
from .database import Database
from .detector import (
    CombinedDetector,
    MLDetector,
    RuleBasedDetector,
    domain_from_email,
    domain_from_url,
)
from .simulator import get_dataset, make_attack, parse_pasted_message


@lru_cache(maxsize=1)
def get_default_detector() -> CombinedDetector:
    """Train once on the training partition, just like the evaluation pipeline."""

    # Imported lazily to keep the app/detector module dependency direction clear.
    from .evaluation import split_dataset

    samples = get_dataset()
    train, _test = split_dataset(samples, test_size=0.25, random_state=42)
    ml = MLDetector().fit(train)
    return CombinedDetector(RuleBasedDetector(), ml)


def _chart_rows(counts: dict, labels: dict[str, str]) -> list[dict]:
    maximum = max((int(value) for value in counts.values()), default=0)
    rows = []
    for key, label in labels.items():
        count = int(counts.get(key, 0))
        rows.append(
            {
                "key": key,
                "label": label,
                "count": count,
                "width": round(count / maximum * 100, 1) if maximum else 0,
            }
        )
    return rows


def _seed_demo(database: Database, blocker: Blocker, detector: CombinedDetector) -> None:
    """Populate an empty demo database with a small, varied set of messages."""

    samples = get_dataset()
    wanted = (
        "en_credential_lookalike",
        "en_risky_attachment",
        "en_domain_mismatch",
        "en_urgent_legitimate",
        "en_password_guidance",
        "fa_credential_lookalike",
        "fa_risky_attachment",
        "fa_domain_mismatch",
        "fa_urgent_legitimate",
        "fa_otp_legitimate",
    )
    selected = []
    for template_id in wanted:
        sample = next((item for item in samples if item["template_id"] == template_id), None)
        if sample is not None:
            selected.append(sample)

    # Include a genuine suspicious example when the detector produces one, so
    # the dashboard demonstrates the warning state rather than only two outcomes.
    if not any(
        detector.analyze(sample, blocked_domains=blocker.active_domains())["verdict"] == SUSPICIOUS
        for sample in selected
    ):
        for sample in samples:
            if sample["label"] != PHISHING or sample in selected:
                continue
            if detector.analyze(sample, blocked_domains=blocker.active_domains())["verdict"] == SUSPICIOUS:
                selected.append(sample)
                break

    for sample in selected:
        analysis = detector.analyze(sample, blocked_domains=blocker.active_domains())
        blocker.process(sample, analysis, detection_source="seed")


def _reserved_host(host: str) -> bool:
    """Keep manually entered blocklist values inside the safe demo domain space."""

    host = host.strip().lower().rstrip(".")
    if not host or any(character.isspace() for character in host):
        return False
    if is_documentation_ip(host):
        return True
    return host == "example" or host.endswith(".example") or host == "test" or host.endswith(".test")


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__, template_folder="../templates", static_folder="../static")
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("PHISHGUARD_SECRET_KEY", "phishguard-local-demo-only"),
        DATABASE=os.path.join(app.instance_path, "phishguard.db"),
        SEED_DEMO=True,
        MAX_CONTENT_LENGTH=200_000,
    )
    if test_config:
        app.config.update(test_config)
    Path(app.instance_path).mkdir(parents=True, exist_ok=True)

    database = Database(app.config["DATABASE"])
    database.init_db()
    blocker = Blocker(database)
    detector = app.config.get("DETECTOR")
    if detector is None:
        detector = get_default_detector()
    app.extensions["phishguard_database"] = database
    app.extensions["phishguard_blocker"] = blocker
    app.extensions["phishguard_detector"] = detector

    if app.config.get("SEED_DEMO") and database.count_messages() == 0:
        _seed_demo(database, blocker, detector)

    @app.after_request
    def security_headers(response):
        # All assets are local.  In particular, message URLs are never made into
        # anchors and no CDN, font service, analytics or external API is used.
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; form-action 'self'; "
            "base-uri 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    def context_values() -> dict:
        return {
            "verdict_labels": VERDICT_LABELS_FA,
            "status_labels": STATUS_LABELS_FA,
        }

    @app.get("/")
    def dashboard():
        stats = database.stats()
        latest_id = session.get("last_message_id")
        latest_message = database.get_message(latest_id) if latest_id else None
        if latest_message is None:
            latest_messages = database.list_messages(limit=1)
            latest_message = latest_messages[0] if latest_messages else None
        daily = stats["daily"]
        daily_max = max((day["count"] for day in daily), default=0)
        for day in daily:
            day["width"] = round(day["count"] / daily_max * 100, 1) if daily_max else 0
        return render_template(
            "dashboard.html",
            stats=stats,
            inbox=database.list_messages("inbox", limit=6),
            quarantine=database.list_messages("quarantine", limit=6),
            blocklist=database.list_blocklist(),
            latest_message=latest_message,
            verdict_chart=_chart_rows(
                stats["by_verdict"], {SAFE: "ایمن", SUSPICIOUS: "مشکوک", PHISHING: "فیشینگ"}
            ),
            language_chart=_chart_rows(
                stats["by_language"], {"en": "انگلیسی", "fa": "فارسی"}
            ),
            daily_chart=daily,
            **context_values(),
        )

    @app.get("/guide")
    def guide():
        """Presenter-friendly 5-minute walkthrough page (static content)."""

        return render_template("guide.html", **context_values())

    @app.post("/launch")
    def launch_attack():
        language = request.form.get("language", "").strip() or None
        if language not in {None, "en", "fa"}:
            language = None
        # A fresh local PRNG is sufficient for a teaching demo; no delivery or
        # URL retrieval occurs anywhere in this route.
        message = make_attack(language=language, rng=random.Random())
        analysis = detector.analyze(message, blocked_domains=blocker.active_domains())
        message_id = blocker.process(message, analysis, detection_source="launch")
        session["last_message_id"] = message_id
        flash(
            f"پیام شبیه‌سازی تحویل و تحلیل شد: {VERDICT_LABELS_FA.get(analysis['verdict'], analysis['verdict'])} "
            f"(امتیاز خطر {analysis['risk_score']}).",
            "success",
        )
        return redirect(url_for("message_detail", message_id=message_id))

    @app.get("/test")
    def test_form():
        return redirect(url_for("dashboard") + "#test")

    @app.post("/test")
    def test_message():
        pasted = request.form.get("message", "")
        if not pasted.strip():
            flash("لطفاً یک پیام برای آزمایش وارد کنید.", "error")
            return redirect(url_for("dashboard") + "#test")
        message = parse_pasted_message(pasted)
        analysis = detector.analyze(message, blocked_domains=blocker.active_domains())
        # Only aggregate metadata is persisted.  The pasted body and any typed
        # values are not written to SQLite or included in Flask's request logs.
        database.record_detection(
            source="test", language=message["language"], ground_truth="unknown", analysis=analysis
        )
        safe_message = {
            key: message.get(key, "")
            for key in ("sender", "subject", "link_url", "attachment_name", "language")
        }
        return render_template(
            "test_result.html",
            analysis=analysis,
            message=safe_message,
            **context_values(),
        )

    @app.get("/inbox")
    def inbox():
        return render_template(
            "messages.html",
            mode="inbox",
            messages=database.list_messages("inbox", limit=None),
            **context_values(),
        )

    @app.get("/quarantine")
    def quarantine():
        return render_template(
            "messages.html",
            mode="quarantine",
            messages=database.list_messages("quarantine", limit=None),
            **context_values(),
        )

    @app.get("/messages/<int:message_id>")
    def message_detail(message_id: int):
        message = database.get_message(message_id)
        if message is None:
            return render_template("error.html", code=404, message="پیام پیدا نشد."), 404
        return render_template(
            "message.html",
            message=message,
            hosts=message_hosts(message),
            **context_values(),
        )

    @app.post("/messages/<int:message_id>/release")
    def release_message(message_id: int):
        if not blocker.release(message_id):
            return render_template("error.html", code=404, message="پیام پیدا نشد."), 404
        flash("پیام به صندوق ورودی بازگردانده شد. مسدودی دامنه در صورت وجود جداگانه قابل حذف است.", "success")
        return redirect(url_for("message_detail", message_id=message_id))

    @app.post("/messages/<int:message_id>/quarantine")
    def quarantine_message(message_id: int):
        if not blocker.quarantine(message_id):
            return render_template("error.html", code=404, message="پیام پیدا نشد."), 404
        flash("پیام به قرنطینه منتقل و لینک‌های آن غیرفعال شد.", "success")
        return redirect(url_for("message_detail", message_id=message_id))

    @app.post("/domains/block")
    def block_domain():
        raw = request.form.get("domain", "").strip()
        if "://" in raw:
            domain = domain_from_url(raw)
        elif "@" in raw:
            domain = domain_from_email(raw)
        else:
            domain = raw.lower().rstrip(".")
        if not _reserved_host(domain):
            flash("فقط دامنه‌های رزرو شده .example/.test یا IPهای مستند برای این شبیه‌ساز مجاز است.", "error")
        else:
            blocker.block_domain(domain, reason="manual dashboard")
            flash(f"دامنه {domain} به فهرست مسدودی افزوده شد.", "success")
        return redirect(url_for("dashboard") + "#blocklist")

    @app.post("/domains/<int:domain_id>/unblock")
    def unblock_domain(domain_id: int):
        if not blocker.unblock_domain(domain_id):
            return render_template("error.html", code=404, message="دامنه پیدا نشد."), 404
        flash("دامنه از فهرست مسدودی فعال خارج شد.", "success")
        return redirect(url_for("dashboard") + "#blocklist")

    @app.get("/simulation/login")
    @app.get("/simulation/login/<int:message_id>")
    def simulation_login(message_id: int | None = None):
        message = database.get_message(message_id) if message_id is not None else None
        if message_id is not None and message is None:
            return render_template("error.html", code=404, message="پیام پیدا نشد."), 404
        return render_template(
            "simulation_login.html",
            message=message,
            submit_endpoint=url_for("simulation_submit"),
            **context_values(),
        )

    @app.post("/simulation/submit")
    def simulation_submit():
        # Deliberately do not read request.form, request.data or any input field.
        # The browser sends an empty POST; SQLite receives only an event marker.
        database.record_simulation_submit()
        return jsonify({"recorded": True, "message": "ثبت شبیه‌سازی انجام شد؛ هیچ مقداری ارسال یا ذخیره نشد."})

    @app.errorhandler(404)
    def not_found(_error):
        return render_template("error.html", code=404, message="صفحه مورد نظر پیدا نشد."), 404

    return app


# Flask's --app phishguard.app and `python -m phishguard.app` both have a
# conventional application object available.
app = create_app()


if __name__ == "__main__":  # pragma: no cover - manual local entry point
    app.run(host="127.0.0.1", port=5000, debug=False)
