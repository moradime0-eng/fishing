"""Command-line helpers for dataset generation, evaluation and the local server."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .evaluation import run_evaluation
from .simulator import assert_reserved_domains, generate_dataset


def main() -> None:
    parser = argparse.ArgumentParser(prog="phishguard", description="Local PhishGuard demo")
    subparsers = parser.add_subparsers(dest="command", required=True)

    generate_parser = subparsers.add_parser("generate", help="write synthetic labeled JSON")
    generate_parser.add_argument("--output", default="instance/synthetic_messages.json")
    generate_parser.add_argument("--samples-per-template", type=int, default=25)

    evaluate_parser = subparsers.add_parser("evaluate", help="run grouped train/test evaluation")
    evaluate_parser.add_argument("--output", default="instance/evaluation_report.json")
    evaluate_parser.add_argument("--test-size", type=float, default=0.25)
    evaluate_parser.add_argument("--seed", type=int, default=42)

    serve_parser = subparsers.add_parser("serve", help="run the Flask dashboard")
    serve_parser.add_argument("--host", default="127.0.0.1", help="default is localhost only")
    serve_parser.add_argument("--port", type=int, default=5000)
    serve_parser.add_argument("--debug", action="store_true")

    args = parser.parse_args()
    if args.command == "generate":
        samples = generate_dataset(args.samples_per_template)
        assert_reserved_domains(samples)
        destination = Path(args.output)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(samples, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"Wrote {len(samples)} reserved-domain samples to {destination}")
    elif args.command == "evaluate":
        report = run_evaluation(args.test_size, args.seed, args.output)
        print(f"Report written to {args.output}")
        for layer, metrics in report["layers"].items():
            print(
                f"{layer:8s} accuracy={metrics['accuracy']:.4f} "
                f"precision={metrics['precision']:.4f} recall={metrics['recall']:.4f} "
                f"f1={metrics['f1']:.4f} matrix={metrics['confusion_matrix']}"
            )
        print(report["disclaimer_fa"])
    elif args.command == "serve":
        # Import Flask only for the server command, not for generate/evaluate.
        from .app import app as flask_app

        # The CLI default is 127.0.0.1.  A caller can explicitly choose another
        # interface only when they intentionally need a remote/preview server.
        flask_app.run(host=args.host, port=args.port, debug=args.debug)


if __name__ == "__main__":  # pragma: no cover
    main()
