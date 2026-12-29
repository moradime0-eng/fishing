from pathlib import Path
import re

import pytest

from phishguard.app import create_app


@pytest.fixture()
def app(tmp_path, detector):
    return create_app(
        {
            "TESTING": True,
            "SEED_DEMO": False,
            "DATABASE": str(tmp_path / "web.db"),
            "DETECTOR": detector,
        }
    )


def test_dashboard_is_persian_rtl_and_local(app):
    response = app.test_client().get("/")
    html = response.get_data(as_text=True)
    assert response.status_code == 200
    assert 'dir="rtl"' in html
    assert "PhishGuard" in html
    assert "https://" not in html


def test_guide_page_is_available_and_local(app):
    response = app.test_client().get("/guide")
    html = response.get_data(as_text=True)
    assert response.status_code == 200
    assert "راهنمای ارائه" in html
    assert "https://" not in html


def test_launch_and_pasted_test_routes(app):
    client = app.test_client()
    launched = client.post("/launch", data={"language": "en"}, follow_redirects=True)
    assert launched.status_code == 200
    database = app.extensions["phishguard_database"]
    assert database.count_messages() == 1
    message = database.list_messages()[0]
    assert str(message["id"]) in launched.request.path

    pasted = "From: security@university.example.evil.test\nDO_NOT_PERSIST\nEnter your password at https://login.evil.test/verify"
    tested = client.post("/test", data={"message": pasted}, follow_redirects=True)
    assert tested.status_code == 200
    assert "امتیاز خطر" in tested.get_data(as_text=True)
    assert database.count_messages() == 1  # pasted text is not added to inbox
    assert database.stats()["total_detections"] == 2
    assert b"DO_NOT_PERSIST" not in Path(database.path).read_bytes()


def test_simulation_form_has_no_named_inputs_and_server_ignores_fields(app):
    client = app.test_client()
    html = client.get("/simulation/login").get_data(as_text=True)
    inputs = re.findall(r"<input\b[^>]*>", html)
    assert len(inputs) == 2
    assert all("name=" not in input_tag for input_tag in inputs)
    assert "<form method=\"post\"" in html
    # The inputs are outside the form; the form itself has no fields.
    form_html = html.split("<form", 1)[1].split("</form>", 1)[0]
    assert "<input" not in form_html
    response = client.post(
        "/simulation/submit",
        data={"username": "DO_NOT_STORE", "password": "DO_NOT_STORE"},
    )
    assert response.status_code == 200
    assert response.get_json()["recorded"] is True
    database = app.extensions["phishguard_database"]
    assert database.simulation_submit_count() == 1
    assert b"DO_NOT_STORE" not in Path(database.path).read_bytes()


def test_message_urls_are_rendered_as_inert_text(app):
    database = app.extensions["phishguard_database"]
    message_id = database.insert_message(
        {
            "sender": "library@university.example",
            "subject": "Inert link test",
            "body": "A local simulation",
            "link_url": "https://library.example/notice",
            "language": "en",
            "label": "legitimate",
        },
        {"risk_score": 0, "verdict": "safe", "reasons": ["ایمن"]},
    )
    html = app.test_client().get(f"/messages/{message_id}").get_data(as_text=True)
    assert "https://library.example/notice" in html
    assert 'href="https://library.example/notice"' not in html
    assert "غیرقابل کلیک" in html
