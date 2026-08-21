#!/usr/bin/env python
import argparse
import contextlib
import io
import os
import sys
from pathlib import Path


PROJECT_ROOT = Path(
    os.getenv("STRUCT_GRACE_DIR", str(Path(__file__).resolve().parents[3] / "Struct_GRACE"))
)
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
if str(Path(__file__).resolve().parents[2]) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from rcc4llm.constants import DEFAULT_MODEL, SUPPORTED_MODELS  # noqa: E402
from detect import detect_vulnerability  # noqa: E402


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="COEVA adapter for Struct_GRACE.")
    parser.add_argument("--model", default=DEFAULT_MODEL, choices=SUPPORTED_MODELS, help="Detector model name.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    code = sys.stdin.read()
    if not code.strip():
        return 0

    debug_stdout = io.StringIO()
    try:
        with contextlib.redirect_stdout(debug_stdout):
            result = detect_vulnerability(code, model=args.model)
    except Exception as exc:
        debug_text = debug_stdout.getvalue()
        if debug_text:
            print(debug_text, file=sys.stderr, end="")
        print(f"Exception during detection: {exc}", file=sys.stderr)
        return 1

    debug_text = debug_stdout.getvalue()
    if debug_text:
        print(debug_text, file=sys.stderr, end="")

    raw_output = result.get("raw")
    if raw_output is None or not str(raw_output).strip():
        print("Detector returned empty raw output", file=sys.stderr)
        return 1

    print(raw_output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
