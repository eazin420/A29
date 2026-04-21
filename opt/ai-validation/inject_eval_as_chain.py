#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

AI_SERVICE_DIR = Path("/opt/ai-analysis-service")
if str(AI_SERVICE_DIR) not in sys.path:
    sys.path.insert(0, str(AI_SERVICE_DIR))

from eval_chain_injector import inject_evaluation_summary


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Inject one AI evaluation summary as a visible attack chain")
    parser.add_argument("summary", nargs="?", default="", help="path to evaluation summary json")
    parser.add_argument(
        "--results-dir",
        default="",
        help="directory containing the summary and stage payloads",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    result = inject_evaluation_summary(
        summary_path=args.summary or None,
        results_dir=args.results_dir or None,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
