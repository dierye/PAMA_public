#!/usr/bin/env python
import argparse
import contextlib
import json
import os
import sys
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import TextIO

from dotenv import load_dotenv


REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from rcc4llm import analyze_results, make_subprocess_detector, test_original_code_only, test_robustness  # noqa: E402
from rcc4llm.constants import DEFAULT_MODEL, SUPPORTED_MODELS  # noqa: E402


DEFAULT_OUTPUT_DIR = REPO_ROOT / "src" / "results" / "comparison_tools"
DEFAULT_DATASET = REPO_ROOT / "src" / "tmp" / "selected_cve.json"


class Tee:
    def __init__(self, *streams: TextIO):
        self.streams = streams

    def write(self, data: str) -> int:
        for stream in self.streams:
            stream.write(data)
            stream.flush()
        return len(data)

    def flush(self) -> None:
        for stream in self.streams:
            stream.flush()

    def isatty(self) -> bool:
        return any(getattr(stream, "isatty", lambda: False)() for stream in self.streams)

    def close(self) -> None:
        self.flush()


@dataclass(frozen=True)
class ToolConfig:
    key: str
    detector_name: str
    project_dir: Path
    dataset: Path
    script_path: Path
    model_args: tuple[str, ...]
    timeout: int
    extra_args: tuple[str, ...] = field(default_factory=tuple)


def build_tool_configs(
    model: str,
    dns_method: str,
    jitvul_temp: float,
    rag_det_knowledge_file: str | None = None,
) -> dict[str, ToolConfig]:
    # External detector locations are configurable so the public scripts do not
    # depend on the original experiment machine's directory layout.
    struct_grace_dir = Path(
        os.getenv("STRUCT_GRACE_DIR", str(REPO_ROOT.parent / "Struct_GRACE"))
    )
    dns_dir = Path(os.getenv("DNS_DIR", str(REPO_ROOT.parent / "DNS")))
    rag_det_dir = Path(os.getenv("RAG_DET_DIR", str(REPO_ROOT.parent / "RAG-Det")))
    jitvul_dir = Path(
        os.getenv("JITVUL_DIR", str(REPO_ROOT.parent / "multi-agent_JitVul"))
    )
    rag_det_extra_args = (
        ("--knowledge-file", rag_det_knowledge_file)
        if rag_det_knowledge_file
        else ()
    )
    return {
        "struct_grace": ToolConfig(
            key="struct_grace",
            detector_name="grace_detector",
            project_dir=struct_grace_dir,
            dataset=DEFAULT_DATASET,
            script_path=REPO_ROOT / "src" / "external_detectors" / "struct_grace_detector.sh",
            model_args=("--model", model),
            timeout=180,
        ),
        "dns": ToolConfig(
            key="dns",
            detector_name="dns_detector",
            project_dir=dns_dir,
            dataset=DEFAULT_DATASET,
            script_path=dns_dir / "detect_cli.sh",
            model_args=("--model", model),
            extra_args=("--method", dns_method),
            timeout=180,
        ),
        "rag_det": ToolConfig(
            key="rag_det",
            detector_name="vulrag_detector",
            project_dir=rag_det_dir,
            dataset=DEFAULT_DATASET,
            script_path=REPO_ROOT / "src" / "external_detectors" / "rag_det_detector.sh",
            model_args=("--model", model),
            extra_args=rag_det_extra_args,
            timeout=360,
        ),
        "jitvul": ToolConfig(
            key="jitvul",
            detector_name="jitvul_detector",
            project_dir=jitvul_dir,
            dataset=DEFAULT_DATASET,
            script_path=jitvul_dir / "detect_cli.sh",
            model_args=("--llm", model),
            extra_args=("--temp", str(jitvul_temp)),
            timeout=240,
        ),
        "prompt_baseline": ToolConfig(
            key="prompt_baseline",
            detector_name="prompt_baseline_detector",
            project_dir=REPO_ROOT,
            dataset=DEFAULT_DATASET,
            script_path=REPO_ROOT / "src" / "external_detectors" / "prompt_baseline_detector.sh",
            model_args=("--model", model),
            extra_args=("--max-tokens", "3000"),
            timeout=180,
        ),
    }


def jitvul_benchmark_args(cve_info: dict) -> list[str]:
    """Build JitVul benchmark-id arguments from the current CVE sample."""
    args: list[str] = []
    cve = cve_info.get("cve")
    project = cve_info.get("project")
    idx = cve_info.get("idx") or cve_info.get("source_index")
    if cve:
        args.extend(["--benchmark-cve", str(cve)])
    if project:
        args.extend(["--benchmark-project", str(project)])
    if idx is not None:
        args.extend(["--benchmark-idx", str(idx)])
    return args


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the four comparison detectors through RCC4LLM with isolated virtualenvs."
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL,
        choices=SUPPORTED_MODELS,
        help="Core detector model name.",
    )
    parser.add_argument(
        "--tools",
        default="all",
        help="Comma-separated tool keys, or 'all'. Keys: struct_grace,dns,rag_det,jitvul,prompt_baseline",
    )
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR), help="Directory for all outputs.")
    parser.add_argument("--dataset", default=None, help="Dataset JSON path. Defaults to src/tmp/selected_cve.json.")
    parser.add_argument(
        "--test-rounds",
        type=int,
        default=2,
        help=(
            "Independent generation-and-test trials per strategy combination; "
            "also used as original-code detection attempts."
        ),
    )
    parser.add_argument("--timeout", type=int, default=None, help="Override per-detector timeout.")
    parser.add_argument("--limit", type=int, default=None, help="Only run the first N CVE samples.")
    parser.add_argument("--dns-method", default="DYNAMIC", help="DNS prompt method.")
    parser.add_argument("--jitvul-temp", type=float, default=0.0, help="JitVul detector temperature.")
    parser.add_argument(
        "--rag-det-knowledge-file",
        default=None,
        help="RAG-Det knowledge file path passed to the COEVA adapter.",
    )
    parser.add_argument("--skip-analysis", action="store_true", help="Skip analyze_results.")
    parser.add_argument(
        "--original-only",
        action="store_true",
        help="Only test original code in selected_cve.json, skip variant generation/testing.",
    )
    parser.add_argument(
        "--confirm-between-tools",
        dest="confirm_between_tools",
        action="store_true",
        default=True,
        help="Wait for confirmation before starting the next tool. Enabled by default.",
    )
    parser.add_argument(
        "--no-confirm-between-tools",
        dest="confirm_between_tools",
        action="store_false",
        help="Run all selected tools continuously without manual confirmation.",
    )
    parser.add_argument(
        "--pause-seconds",
        type=int,
        default=0,
        help="Seconds to wait before asking for confirmation between tools.",
    )
    parser.add_argument(
        "--stop-on-error",
        action="store_true",
        help="Stop after the first failed detector instead of continuing.",
    )
    return parser.parse_args()


def wait_before_next_tool(status: dict, next_tool: ToolConfig, pause_seconds: int) -> bool:
    print("\n[comparison] The current tool has finished")
    print(f"[comparison] tool={status.get('tool')}")
    print(f"[comparison] status={status.get('status')}")
    print(f"[comparison] result_path={status.get('result_path')}")
    print(f"[comparison] log_path={status.get('log_path')}")
    print(f"[comparison] next_tool={next_tool.key}")

    if pause_seconds > 0:
        print(f"[comparison] Wait {pause_seconds} seconds before requesting confirmation...")
        time.sleep(pause_seconds)

    try:
        answer = input("[comparison] Press Enter to continue, enter q/quit to stop subsequent tools: ").strip().lower()
    except EOFError:
        print("[comparison] Unable to read interactive input, stop subsequent tools.", file=sys.stderr)
        return False
    return answer not in {"q", "quit", "exit", "stop"}


def select_tools(requested: str, configs: dict[str, ToolConfig]) -> list[ToolConfig]:
    if requested.strip().lower() == "all":
        return [configs[key] for key in ("struct_grace", "dns", "rag_det", "jitvul")]

    keys = [key.strip() for key in requested.split(",") if key.strip()]
    unknown = [key for key in keys if key not in configs]
    if unknown:
        raise ValueError(f"Unknown tool key(s): {', '.join(unknown)}")
    return [configs[key] for key in keys]


def load_dataset(dataset_path: Path, limit: int | None) -> list[dict]:
    with dataset_path.open("r", encoding="utf-8") as file:
        data = json.load(file)
    if limit is not None:
        return data[:limit]
    return data


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def run_one_tool(
    config: ToolConfig,
    output_root: Path,
    model: str,
    test_rounds: int,
    timeout_override: int | None,
    limit: int | None,
    skip_analysis: bool,
    original_only: bool,
) -> dict:
    tool_output_dir = output_root / config.key
    variants_dir = tool_output_dir / "variants"
    logs_dir = output_root / "logs"
    tool_output_dir.mkdir(parents=True, exist_ok=True)
    variants_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)

    result_path = tool_output_dir / f"{config.detector_name}_result.json"
    metadata_path = tool_output_dir / "run_metadata.json"
    log_path = logs_dir / f"{config.key}.log"
    timeout = timeout_override or config.timeout
    extra_args = [*config.model_args, *config.extra_args]
    if config.key == "jitvul" and config.dataset.name == "selected_cve_context.json":
        # selected_cve_context is aligned with JITVUL's precomputed benchmark context.
        extra_args.append("--use-benchmark-context")

    status = {
        "tool": config.key,
        "detector_name": config.detector_name,
        "model": model,
        "dataset": str(config.dataset),
        "project_dir": str(config.project_dir),
        "result_path": str(result_path),
        "variants_dir": str(variants_dir),
        "log_path": str(log_path),
        "test_rounds": test_rounds,
        "variant_trials_per_strategy_combination": test_rounds,
        "timeout": timeout,
        "original_only": original_only,
        "extra_args": extra_args,
        "started_at": now_iso(),
        "finished_at": None,
        "status": "running",
        "error": None,
    }
    metadata_path.write_text(json.dumps(status, ensure_ascii=False, indent=2), encoding="utf-8")

    start = time.time()
    with log_path.open("w", encoding="utf-8") as log_file:
        tee_stdout = Tee(sys.stdout, log_file)
        tee_stderr = Tee(sys.stderr, log_file)
        with contextlib.redirect_stdout(tee_stdout), contextlib.redirect_stderr(tee_stderr):
            print(f"\n[comparison] tool={config.key}")
            print(f"[comparison] model={model}")
            print(f"[comparison] dataset={config.dataset}")
            print(f"[comparison] result_path={result_path}")
            load_dotenv(config.project_dir / ".env", override=False)

            vul_data = load_dataset(config.dataset, limit)
            detector = make_subprocess_detector(
                python_path="/bin/bash",
                script_path=str(config.script_path),
                timeout=timeout,
                extra_args=extra_args,
                extra_args_builder=jitvul_benchmark_args if config.key == "jitvul" else None,
            )
            if original_only:
                test_original_code_only(
                    detector_fn=detector,
                    vul_data=vul_data,
                    detector_name=config.detector_name,
                    result_path=str(result_path),
                    test_rounds=test_rounds,
                )
            else:
                test_robustness(
                    detector_fn=detector,
                    vul_data=vul_data,
                    detector_name=config.detector_name,
                    result_path=str(result_path),
                    variants_dir=str(variants_dir),
                    test_rounds=test_rounds,
                )

            if not skip_analysis:
                analyze_results(
                    result_path=str(result_path),
                    detectors=[config.detector_name],
                    cwe_file=str(config.dataset),
                )

    status["finished_at"] = now_iso()
    status["elapsed_seconds"] = round(time.time() - start, 3)
    status["status"] = "success"
    metadata_path.write_text(json.dumps(status, ensure_ascii=False, indent=2), encoding="utf-8")
    return status


def main() -> int:
    args = parse_args()
    load_dotenv(REPO_ROOT / ".env", override=False)

    output_root = Path(args.output_dir).resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    configs = build_tool_configs(
        args.model,
        args.dns_method,
        args.jitvul_temp,
        args.rag_det_knowledge_file,
    )
    if args.dataset:
        dataset_path = Path(args.dataset).resolve()
        configs = {
            key: replace(config, dataset=dataset_path)
            for key, config in configs.items()
        }
    selected_tools = select_tools(args.tools, configs)

    summary = {
        "model": args.model,
        "output_dir": str(output_root),
        "started_at": now_iso(),
        "finished_at": None,
        "tools": [],
    }

    for index, config in enumerate(selected_tools):
        try:
            status = run_one_tool(
                config=config,
                output_root=output_root,
                model=args.model,
                test_rounds=args.test_rounds,
                timeout_override=args.timeout,
                limit=args.limit,
                skip_analysis=args.skip_analysis,
                original_only=args.original_only,
            )
        except Exception as exc:
            tool_output_dir = output_root / config.key
            tool_output_dir.mkdir(parents=True, exist_ok=True)
            status = {
                "tool": config.key,
                "detector_name": config.detector_name,
                "model": args.model,
                "result_path": str(tool_output_dir / f"{config.detector_name}_result.json"),
                "variants_dir": str(tool_output_dir / "variants"),
                "log_path": str(output_root / "logs" / f"{config.key}.log"),
                "status": "failed",
                "error": str(exc),
                "finished_at": now_iso(),
            }
            (tool_output_dir / "run_metadata.json").write_text(
                json.dumps(status, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            print(f"[comparison] {config.key} failed: {exc}", file=sys.stderr)
            if args.stop_on_error:
                summary["tools"].append(status)
                break
        summary["tools"].append(status)

        next_index = index + 1
        if args.confirm_between_tools and next_index < len(selected_tools):
            should_continue = wait_before_next_tool(
                status=status,
                next_tool=selected_tools[next_index],
                pause_seconds=args.pause_seconds,
            )
            if not should_continue:
                print("[comparison] The user chooses to stop, and subsequent tools will no longer be executed.")
                break

    summary["finished_at"] = now_iso()
    summary_path = output_root / "summary.json"
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    failed = [item for item in summary["tools"] if item.get("status") != "success"]
    print(f"\n[comparison] summary={summary_path}")
    if failed:
        print(f"[comparison] failed_tools={', '.join(item['tool'] for item in failed)}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
