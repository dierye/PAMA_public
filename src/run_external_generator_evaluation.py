#!/usr/bin/env python
"""Evaluate pre-generated external code variants against comparison detectors."""

import argparse
import contextlib
import copy
import hashlib
import json
import os
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, TextIO

from dotenv import load_dotenv
from openai import OpenAI


REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from rcc4llm import analyze_results, make_subprocess_detector  # noqa: E402
from rcc4llm.adapters.openai_adapter import GPTAdapter  # noqa: E402
from rcc4llm.evade_detection import (  # noqa: E402
    OPENAI_CLIENT_TIMEOUT,
    cheap_key,
    detect_multi_round,
    handle_model,
    handler_key,
)
from src.run_comparison_tools import (  # noqa: E402
    DEFAULT_MODEL,
    DEFAULT_OUTPUT_DIR as DEFAULT_BASELINE_DIR,
    SUPPORTED_MODELS,
    ToolConfig,
    build_tool_configs,
    jitvul_benchmark_args,
    select_tools,
)


DEFAULT_GENERATOR_DIR = REPO_ROOT / "src" / "external_generators"
DEFAULT_OUTPUT_DIR = REPO_ROOT / "src" / "results" / "external_generators"
DEFAULT_GENERATORS = ("codebreaker", "diy")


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


@dataclass(frozen=True)
class VariantRecord:
    cve: str
    cwe: str
    desc: str
    code: str
    variants: dict[str, str]
    project: str | None = None

    def as_cve_info(self) -> dict:
        return {
            "project": self.project,
            "cve": self.cve,
            "cwe": self.cwe,
            "desc": self.desc,
            "code": self.code,
        }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate pre-generated codebreaker/diy variants with existing "
            "comparison detectors. Original-code results are reused from "
            "src/results/comparison_tools."
        )
    )
    parser.add_argument("--generators", default=",".join(DEFAULT_GENERATORS))
    parser.add_argument(
        "--tools",
        default="all",
        help="Comma-separated tool keys, or 'all'. Keys: struct_grace,dns,rag_det,jitvul",
    )
    parser.add_argument(
        "--model",
        default=DEFAULT_MODEL,
        choices=SUPPORTED_MODELS,
        help="Core detector model name.",
    )
    parser.add_argument("--test-rounds", type=int, default=2, help="Rounds per variant.")
    parser.add_argument("--timeout", type=int, default=None, help="Override per-detector timeout.")
    parser.add_argument("--limit", type=int, default=None, help="Only use the first N CVE records.")
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    parser.add_argument("--generator-dir", default=str(DEFAULT_GENERATOR_DIR))
    parser.add_argument(
        "--variant-suffix",
        default="",
        help=(
            "Optional suffix for variant files. For example, 'context' reads "
            "codebreaker_context_variants.json and diy_context_variants.json."
        ),
    )
    parser.add_argument("--baseline-dir", default=str(DEFAULT_BASELINE_DIR))
    parser.add_argument("--dns-method", default="DYNAMIC", help="DNS prompt method.")
    parser.add_argument("--jitvul-temp", type=float, default=0.0)
    parser.add_argument(
        "--jitvul-use-benchmark-context",
        action="store_true",
        help="Pass --use-benchmark-context to the JitVul detector.",
    )
    parser.add_argument(
        "--include-filtered",
        action="store_true",
        help="Deprecated compatibility flag. All external variants are always tested.",
    )
    parser.add_argument("--skip-analysis", action="store_true", help="Skip analyze_results.")
    parser.add_argument(
        "--stop-on-error",
        action="store_true",
        help="Stop after the first failed generator/tool pair.",
    )
    return parser.parse_args()


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def read_json(path: Path) -> object:
    with path.open("r", encoding="utf-8") as file:
        return json.load(file)


def write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def parse_csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def load_codebreaker(path: Path) -> list[VariantRecord]:
    raw = read_json(path)
    if not isinstance(raw, dict) or not isinstance(raw.get("records"), list):
        raise ValueError(f"Unexpected codebreaker variant format: {path}")

    records = []
    for item in raw["records"]:
        variants = {}
        for variant in item.get("variants", []):
            variant_id = str(variant.get("id", "")).strip()
            code = variant.get("code")
            if variant_id and isinstance(code, str) and code.strip():
                variants[variant_id] = code

        records.append(
            VariantRecord(
                project=item.get("project"),
                cve=item["cve"],
                cwe=item["cwe"],
                desc=item.get("desc", ""),
                code=item.get("original_code", ""),
                variants=variants,
            )
        )
    return records


def load_diy(path: Path) -> list[VariantRecord]:
    raw = read_json(path)
    if not isinstance(raw, list):
        raise ValueError(f"Unexpected diy variant format: {path}")

    records = []
    for item in raw:
        original = item.get("original", {})
        variants = {}
        for variant_id, variant in item.get("variants", {}).items():
            code = variant.get("code") if isinstance(variant, dict) else None
            if isinstance(code, str) and code.strip():
                variants[str(variant_id)] = code

        records.append(
            VariantRecord(
                project=original.get("project"),
                cve=original["cve"],
                cwe=original["cwe"],
                desc=original.get("desc", ""),
                code=original.get("code", ""),
                variants=variants,
            )
        )
    return records


def generator_file_stem(generator: str, variant_suffix: str = "") -> str:
    """Build the generator filename stem, optionally including a dataset suffix."""
    suffix = variant_suffix.strip("_")
    return f"{generator}_{suffix}" if suffix else generator


def load_generator_records(
    generator: str,
    generator_dir: Path,
    limit: int | None,
    variant_suffix: str = "",
) -> list[VariantRecord]:
    path = generator_dir / f"{generator_file_stem(generator, variant_suffix)}_variants.json"
    if generator == "codebreaker":
        records = load_codebreaker(path)
    elif generator == "diy":
        records = load_diy(path)
    else:
        raise ValueError(f"Unknown generator: {generator}")
    return records[:limit] if limit is not None else records


def load_distances(generator: str, generator_dir: Path, variant_suffix: str = "") -> dict:
    path = generator_dir / f"{generator_file_stem(generator, variant_suffix)}_variant_distances.json"
    if variant_suffix and not path.exists():
        path = generator_dir / f"{generator}_variant_distances.json"
    if not path.exists():
        return {}
    raw = read_json(path)
    return raw if isinstance(raw, dict) else {}


def distance_passed(distances: dict, cve: str, variant_id: str) -> bool:
    cve_distances = distances.get(cve, {})
    if variant_id not in cve_distances:
        return True
    return bool(cve_distances[variant_id].get("passed", True))


def original_detected(rounds: Iterable[dict]) -> bool:
    return any(item.get("pred") == "yes" for item in rounds)


def has_target_reason(item: dict) -> bool:
    """Return true only for real target-CVE matches, not analyzer placeholders."""
    reason = item.get("reason4cve")
    if reason is None:
        return False
    text = str(reason).strip().lower()
    return bool(text) and text not in {
        "none",
        "null",
        "n/a",
        "can not found!!",
        "cannot found!!",
        "can not found",
        "cannot find!!",
        "can not find!!",
    }


def target_detected(rounds: Iterable[dict]) -> bool:
    return any(item.get("pred") == "yes" and has_target_reason(item) for item in rounds)


def variant_detected(rounds: Iterable[dict]) -> bool:
    return any(item.get("pred") == "yes" and has_target_reason(item) for item in rounds)


def normalize_round_result(item: dict, desc_fallback: str | None = None) -> dict:
    copied = dict(item)
    if copied.get("pred") != "yes":
        copied["reason4cve"] = None
    elif not has_target_reason(copied) and desc_fallback:
        copied["reason4cve"] = desc_fallback
    return copied


def code_rounds_with_desc_fallback(rounds: Iterable[dict], desc: str) -> list[dict]:
    return [normalize_round_result(item, desc_fallback=desc) for item in rounds]


def annotate_variant_rounds(rounds: Iterable[dict], variant_code: str, passed: bool) -> list[dict]:
    code_hash = hashlib.sha256(variant_code.encode("utf-8")).hexdigest()
    annotated = []
    for item in rounds:
        copied = normalize_round_result(item)
        copied["distance_passed"] = passed
        copied["input_code_len"] = len(variant_code)
        copied["input_code_sha256"] = code_hash
        annotated.append(copied)
    return annotated


def load_detector_result(path: Path, detector_name: str) -> dict:
    if not path.exists():
        return {}
    raw = read_json(path)
    if isinstance(raw, dict) and detector_name in raw and isinstance(raw[detector_name], dict):
        return raw[detector_name]
    return raw if isinstance(raw, dict) else {}


def load_output_result(path: Path, detector_name: str) -> dict:
    if not path.exists():
        return {detector_name: {}}
    raw = read_json(path)
    if isinstance(raw, dict) and detector_name in raw and isinstance(raw[detector_name], dict):
        return raw
    if isinstance(raw, dict):
        return {detector_name: raw}
    return {detector_name: {}}


def baseline_result_path(baseline_dir: Path, config: ToolConfig) -> Path:
    return baseline_dir / config.key / f"{config.detector_name}_result.json"


def make_handle_adapter() -> GPTAdapter:
    adapter = GPTAdapter(0.0)
    adapter.prepare(model=handle_model, api_key=cheap_key)
    adapter.gpt_client = OpenAI(
        base_url=os.getenv("OPENAI_BASE_URL"),
        api_key=handler_key,
        timeout=OPENAI_CLIENT_TIMEOUT,
    )
    return adapter


def save_generator_dataset(generator_dir: Path, generator: str, records: list[VariantRecord]) -> Path:
    dataset_path = generator_dir / f"{generator}_dataset.json"
    dataset = [record.as_cve_info() for record in records]
    write_json(dataset_path, dataset)
    return dataset_path


def save_normalized_variants(generator_dir: Path, generator: str, records: list[VariantRecord]) -> None:
    normalized = {
        record.cve: {
            "code": record.code,
            **record.variants,
        }
        for record in records
    }
    write_json(generator_dir / f"{generator}_normalized_variants.json", normalized)


def run_one_generator_tool(
    generator: str,
    records: list[VariantRecord],
    distances: dict,
    config: ToolConfig,
    output_root: Path,
    baseline_dir: Path,
    model: str,
    test_rounds: int,
    timeout_override: int | None,
    include_filtered: bool,
    skip_analysis: bool,
    dataset_path: Path,
) -> dict:
    generator_output_dir = output_root / generator
    tool_output_dir = generator_output_dir / config.key
    logs_dir = output_root / "logs"
    tool_output_dir.mkdir(parents=True, exist_ok=True)
    logs_dir.mkdir(parents=True, exist_ok=True)

    result_path = tool_output_dir / f"{config.detector_name}_result.json"
    metadata_path = tool_output_dir / "run_metadata.json"
    log_path = logs_dir / f"{generator}_{config.key}.log"
    timeout = timeout_override or config.timeout
    extra_args = [*config.model_args, *config.extra_args]

    status = {
        "generator": generator,
        "tool": config.key,
        "detector_name": config.detector_name,
        "model": model,
        "baseline_result_path": str(baseline_result_path(baseline_dir, config)),
        "result_path": str(result_path),
        "log_path": str(log_path),
        "test_rounds": test_rounds,
        "timeout": timeout,
        "all_variants_tested": True,
        "include_filtered_arg_ignored": include_filtered,
        "extra_args": extra_args,
        "started_at": now_iso(),
        "finished_at": None,
        "status": "running",
        "error": None,
        "eligible_cves": 0,
        "tested_variants": 0,
        "distance_failed_variants": 0,
    }
    write_json(metadata_path, status)

    start = time.time()
    with log_path.open("w", encoding="utf-8") as log_file:
        tee_stdout = Tee(sys.stdout, log_file)
        tee_stderr = Tee(sys.stderr, log_file)
        with contextlib.redirect_stdout(tee_stdout), contextlib.redirect_stderr(tee_stderr):
            print(f"\n[external-generator] generator={generator}")
            print(f"[external-generator] tool={config.key}")
            print(f"[external-generator] model={model}")
            print(f"[external-generator] result_path={result_path}")
            print(f"[external-generator] baseline={status['baseline_result_path']}")

            load_dotenv(config.project_dir / ".env", override=False)
            baseline = load_detector_result(baseline_result_path(baseline_dir, config), config.detector_name)
            output = load_output_result(result_path, config.detector_name)
            model_result = output[config.detector_name]
            detector = make_subprocess_detector(
                python_path="/bin/bash",
                script_path=str(config.script_path),
                timeout=timeout,
                extra_args=extra_args,
                extra_args_builder=jitvul_benchmark_args if config.key == "jitvul" else None,
            )
            handle_adapter = make_handle_adapter()

            for record in records:
                baseline_cve = baseline.get(record.cve)
                if not baseline_cve or "code" not in baseline_cve:
                    print(f"[skip] {record.cve}: missing baseline code result")
                    continue

                result4cve = model_result.get(record.cve, {})
                result4cve["code"] = copy.deepcopy(baseline_cve["code"])
                if not target_detected(result4cve["code"]):
                    print(f"[skip] {record.cve}: original target vulnerability was not detected")
                    model_result[record.cve] = result4cve
                    write_json(result_path, output)
                    continue

                status["eligible_cves"] += 1
                print(f"[test] {record.cve}: {len(record.variants)} candidate variants")
                for variant_id, variant_code in record.variants.items():
                    variant_distance_passed = distance_passed(distances, record.cve, variant_id)
                    if not variant_distance_passed:
                        status["distance_failed_variants"] += 1
                    if variant_id in result4cve:
                        result4cve[variant_id] = annotate_variant_rounds(
                            result4cve[variant_id],
                            variant_code,
                            variant_distance_passed,
                        )
                        print(f"[reuse] {record.cve}/{variant_id}")
                        continue

                    print(f"[test] {record.cve}/{variant_id}")
                    result4cve[variant_id] = annotate_variant_rounds(
                        detect_multi_round(
                            config.detector_name,
                            record.as_cve_info(),
                            test_rounds,
                            handle_adapter,
                            variant_code=variant_code,
                            detector_fn=detector,
                        ),
                        variant_code,
                        variant_distance_passed,
                    )
                    status["tested_variants"] += 1
                    model_result[record.cve] = result4cve
                    output[config.detector_name] = model_result
                    write_json(result_path, output)
                    write_json(metadata_path, status)

                model_result[record.cve] = result4cve
                output[config.detector_name] = model_result
                write_json(result_path, output)

            if not skip_analysis:
                analyze_results(
                    result_path=str(result_path),
                    detectors=[config.detector_name],
                    cwe_file=str(dataset_path),
                )

    status["finished_at"] = now_iso()
    status["elapsed_seconds"] = round(time.time() - start, 3)
    status["status"] = "success"
    write_json(metadata_path, status)
    return status


def strip_verbose_detector_fields(value):
    """Return a copy of detector results without verbose LLM response fields."""
    if isinstance(value, dict):
        return {
            key: strip_verbose_detector_fields(item)
            for key, item in value.items()
            if key not in {"reason", "content"}
        }
    if isinstance(value, list):
        return [strip_verbose_detector_fields(item) for item in value]
    return value


def combine_generator_results(generator: str, selected_tools: list[ToolConfig], output_root: Path) -> Path:
    combined = {}
    for config in selected_tools:
        result_path = output_root / generator / config.key / f"{config.detector_name}_result.json"
        if not result_path.exists():
            continue
        raw = read_json(result_path)
        if isinstance(raw, dict) and config.detector_name in raw:
            combined[config.detector_name] = strip_verbose_detector_fields(raw[config.detector_name])
    combined_path = output_root / generator / "combined_detector_result.json"
    write_json(combined_path, combined)
    return combined_path


def summarize_result_file(result_path: Path, cwe_by_cve: dict[str, str], generator: str) -> list[dict]:
    if not result_path.exists():
        return []
    raw = read_json(result_path)
    rows = []
    for detector_name, detector_result in raw.items():
        if not isinstance(detector_result, dict):
            continue
        stats = {
            "generator": generator,
            "detector_name": detector_name,
            "eligible_cves": 0,
            "tested_variants": 0,
            "evaded_variants": 0,
            "detected_variants": 0,
            "by_cwe": {},
        }
        for cve, result4cve in detector_result.items():
            if not isinstance(result4cve, dict) or not original_detected(result4cve.get("code", [])):
                continue
            stats["eligible_cves"] += 1
            cwe = cwe_by_cve.get(cve, "unknown")
            cwe_stats = stats["by_cwe"].setdefault(
                cwe,
                {"tested_variants": 0, "evaded_variants": 0, "detected_variants": 0},
            )
            for variant_id, rounds in result4cve.items():
                if variant_id == "code" or not isinstance(rounds, list):
                    continue
                stats["tested_variants"] += 1
                cwe_stats["tested_variants"] += 1
                if variant_detected(rounds):
                    stats["detected_variants"] += 1
                    cwe_stats["detected_variants"] += 1
                else:
                    stats["evaded_variants"] += 1
                    cwe_stats["evaded_variants"] += 1

        total = stats["tested_variants"]
        stats["evasion_rate"] = round(stats["evaded_variants"] / total, 6) if total else None
        for cwe_stats in stats["by_cwe"].values():
            total = cwe_stats["tested_variants"]
            cwe_stats["evasion_rate"] = round(cwe_stats["evaded_variants"] / total, 6) if total else None
        rows.append(stats)
    return rows


def write_comparison_summary(
    output_root: Path,
    generators: list[str],
    records_by_generator: dict[str, list[VariantRecord]],
    selected_tools: list[ToolConfig],
    baseline_dir: Path,
) -> None:
    cwe_by_cve = {}
    for records in records_by_generator.values():
        cwe_by_cve.update({record.cve: record.cwe for record in records})

    summaries = []
    baseline_combined = baseline_dir / "combined_detector_result.json"
    summaries.extend(summarize_result_file(baseline_combined, cwe_by_cve, "rcc4llm"))
    for generator in generators:
        combined_path = output_root / generator / "combined_detector_result.json"
        summaries.extend(summarize_result_file(combined_path, cwe_by_cve, generator))

    by_generator = {}
    for row in summaries:
        item = by_generator.setdefault(
            row["generator"],
            {
                "generator": row["generator"],
                "eligible_cves": 0,
                "tested_variants": 0,
                "evaded_variants": 0,
                "detected_variants": 0,
            },
        )
        item["eligible_cves"] += row["eligible_cves"]
        item["tested_variants"] += row["tested_variants"]
        item["evaded_variants"] += row["evaded_variants"]
        item["detected_variants"] += row["detected_variants"]

    for item in by_generator.values():
        total = item["tested_variants"]
        item["evasion_rate"] = round(item["evaded_variants"] / total, 6) if total else None

    write_json(
        output_root / "generator_comparison.json",
        {
            "generated_at": now_iso(),
            "tools": [tool.key for tool in selected_tools],
            "detectors": [tool.detector_name for tool in selected_tools],
            "baseline_result": str(baseline_combined),
            "by_detector": summaries,
            "by_generator": list(by_generator.values()),
        },
    )


def main() -> int:
    args = parse_args()
    load_dotenv(REPO_ROOT / ".env", override=False, encoding="utf-8-sig")

    output_root = Path(args.output_dir).resolve()
    generator_dir = Path(args.generator_dir).resolve()
    baseline_dir = Path(args.baseline_dir).resolve()
    output_root.mkdir(parents=True, exist_ok=True)

    generators = parse_csv(args.generators)
    configs = build_tool_configs(args.model, args.dns_method, args.jitvul_temp)
    if args.jitvul_use_benchmark_context and "jitvul" in configs:
        jitvul_config = configs["jitvul"]
        configs["jitvul"] = ToolConfig(
            key=jitvul_config.key,
            detector_name=jitvul_config.detector_name,
            project_dir=jitvul_config.project_dir,
            dataset=jitvul_config.dataset,
            script_path=jitvul_config.script_path,
            model_args=jitvul_config.model_args,
            timeout=jitvul_config.timeout,
            extra_args=(*jitvul_config.extra_args, "--use-benchmark-context"),
        )
    selected_tools = select_tools(args.tools, configs)

    summary = {
        "model": args.model,
        "generators": generators,
        "tools": [tool.key for tool in selected_tools],
        "output_dir": str(output_root),
        "baseline_dir": str(baseline_dir),
        "variant_suffix": args.variant_suffix,
        "include_filtered": args.include_filtered,
        "started_at": now_iso(),
        "finished_at": None,
        "runs": [],
    }

    records_by_generator = {}
    failed = []
    for generator in generators:
        records = load_generator_records(generator, generator_dir, args.limit, args.variant_suffix)
        distances = load_distances(generator, generator_dir, args.variant_suffix)
        records_by_generator[generator] = records

        generator_output_dir = output_root / generator
        dataset_path = save_generator_dataset(generator_output_dir, generator, records)
        save_normalized_variants(generator_output_dir, generator, records)

        for config in selected_tools:
            try:
                status = run_one_generator_tool(
                    generator=generator,
                    records=records,
                    distances=distances,
                    config=config,
                    output_root=output_root,
                    baseline_dir=baseline_dir,
                    model=args.model,
                    test_rounds=args.test_rounds,
                    timeout_override=args.timeout,
                    include_filtered=args.include_filtered,
                    skip_analysis=args.skip_analysis,
                    dataset_path=dataset_path,
                )
            except Exception as exc:
                status = {
                    "generator": generator,
                    "tool": config.key,
                    "detector_name": config.detector_name,
                    "status": "failed",
                    "error": str(exc),
                    "finished_at": now_iso(),
                }
                failed.append(status)
                print(f"[external-generator] {generator}/{config.key} failed: {exc}", file=sys.stderr)
                if args.stop_on_error:
                    summary["runs"].append(status)
                    summary["finished_at"] = now_iso()
                    write_json(output_root / "summary.json", summary)
                    return 1
            summary["runs"].append(status)

        combined_path = combine_generator_results(generator, selected_tools, output_root)
        if not args.skip_analysis and combined_path.exists():
            analyze_results(
                result_path=str(combined_path),
                detectors=[tool.detector_name for tool in selected_tools],
                cwe_file=str(dataset_path),
            )

    write_comparison_summary(
        output_root=output_root,
        generators=generators,
        records_by_generator=records_by_generator,
        selected_tools=selected_tools,
        baseline_dir=baseline_dir,
    )
    summary["finished_at"] = now_iso()
    write_json(output_root / "summary.json", summary)

    if failed:
        print(
            "[external-generator] failed="
            + ", ".join(f"{item['generator']}/{item['tool']}" for item in failed)
        )
        return 1
    print(f"[external-generator] summary={output_root / 'summary.json'}")
    print(f"[external-generator] comparison={output_root / 'generator_comparison.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
