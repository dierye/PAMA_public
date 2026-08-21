#!/usr/bin/env python
import argparse
import contextlib
import io
import os
import sys
from pathlib import Path

from dotenv import load_dotenv
from openai import OpenAI


REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from rcc4llm.adapters.anychat_adapter import AnyChatAdapter  # noqa: E402
from rcc4llm.adapters.openai_adapter import GPTAdapter  # noqa: E402
from rcc4llm.constants import DEFAULT_MODEL, SUPPORTED_MODELS  # noqa: E402
from rcc4llm.evade_detection import model2key  # noqa: E402


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Code-only prompt baseline detector.")
    parser.add_argument("--model", default=DEFAULT_MODEL, choices=SUPPORTED_MODELS, help="Detector model name.")
    parser.add_argument(
        "--prompt",
        default="promptR2CodeOnly",
        help="Prompt template name. Defaults to the code-only promptR2 baseline.",
    )
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=3000,
        help="Maximum output tokens for the prompt-only detector.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    code = sys.stdin.read()
    if not code.strip():
        return 0

    load_dotenv(REPO_ROOT / ".env", override=False, encoding="utf-8-sig")
    api_key = model2key.get(args.model) or os.getenv("OPENAI_API_KEY_DEFAULT")
    if not api_key:
        print(f"No API key configured for model: {args.model}", file=sys.stderr)
        return 1

    adapter = GPTAdapter(0.0) if "gpt" in args.model.lower() else AnyChatAdapter(0.0)
    adapter.prepare(model=args.model, api_key=api_key)
    adapter.gpt_client = OpenAI(
        base_url=os.getenv("OPENAI_BASE_URL"),
        api_key=os.getenv("OPENAI_API_KEY_DEFAULT") or api_key,
        timeout=180,
    )

    if args.prompt not in adapter.prompts:
        print(f"Unknown prompt template: {args.prompt}", file=sys.stderr)
        return 1

    debug_stdout = io.StringIO()
    try:
        with contextlib.redirect_stdout(debug_stdout):
            result = adapter.prompts[args.prompt](
                code=code,
                max_tokens=args.max_tokens,
            )
    except Exception as exc:
        debug_text = debug_stdout.getvalue()
        if debug_text:
            print(debug_text, file=sys.stderr, end="")
        print(f"Exception during detection: {exc}", file=sys.stderr)
        return 1

    debug_text = debug_stdout.getvalue()
    if debug_text:
        print(debug_text, file=sys.stderr, end="")

    if result is None or not str(result).strip():
        print("Detector returned empty output", file=sys.stderr)
        return 1

    print(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
