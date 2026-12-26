"""Convenience entry point: ``python app.py`` starts the localhost dashboard."""

from phishguard.app import app


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
