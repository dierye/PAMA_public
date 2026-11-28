"""Generate attack cost statistics table: sample count, token consumption, and query cost per Detector x Method.

Scope:
- Per-variant tokens = prompt + completion for generating one candidate variant.
- Per-attack tokens = per-variant tokens x number of candidate variants.
- Total tokens = generation tokens for all candidate variants plus pre-analysis tokens
  (excludes defender-side detection inference).
- Query calls synchronized with Tested Variant Rounds in Table 5.
- Average tokens per query = total tokens / query calls.
- Success rate = Evaded CVEs / Original Detected (same scope as Table 5).
"""

from __future__ import annotations

import json
import statistics
from collections import defaultdict
from pathlib import Path

import tiktoken
from openpyxl import load_workbook
from openpyxl.styles import Alignment, Font, PatternFill

ROOT = Path(__file__).resolve().parents[2]
ENCODER = tiktoken.get_encoding("cl100k_base")
OUTPUT = ROOT / "src/results/attack_effect/table5_attack_effect_comparison.xlsx"

DIY_VARIANTS = ROOT / "src/external_generators/diy_variants.json"
FPA_VARIANTS = ROOT / "src/external_generators/fpa_variants.json"
CODEBREAKER_RECORDS = ROOT / "src/external_generators/codebreaker_variants.json"
COEVA_BEST_XLSX = ROOT / "src/results/attack_effect/coeva_macro_evasion_top3_by_detector.xlsx"
COEVA_ROOT = ROOT / "src/results/comparison_tools"
TABLE5 = ROOT / "src/results/attack_effect/table5_attack_effect_comparison.xlsx"

DETECTORS = ["Struct-GRACE", "RAG-Det", "JITVul"]
DETECTOR_VARIANT_DIRS = {
    "Struct-GRACE": ("struct_grace", "grace_detector_variants.json"),
    "RAG-Det": ("rag_det", "vulrag_detector_variants.json"),
    "JITVul": ("jitvul", "jitvul_detector_variants.json"),
}
# Scope consistent with generate_rank1_rationale_table.py: determined by CVEs whose
# original code hit the target vulnerability at least once in detector_result.json,
# not filtered by the SELECTED_CVES allow-list.
DETECTOR_RESULT_DIRS = {
    "Struct-GRACE": ("struct_grace", "grace_detector_result.json", "grace_detector"),
    "RAG-Det": ("rag_det", "vulrag_detector_result.json", "vulrag_detector"),
    "JITVul": ("jitvul", "jitvul_detector_result.json", "jitvul_detector"),
}


def load_detected_cves(detector: str) -> set[str]:
    """Return the set of CVEs for which this detector hit the target vulnerability
    at least once on the original code (pred == yes with a reason4cve)."""
    if detector not in DETECTOR_RESULT_DIRS:
        return set()
    folder, filename, key = DETECTOR_RESULT_DIRS[detector]
    path = COEVA_ROOT / folder / filename
    if not path.exists():
        return set()
    data = read_json(path)
    result = data.get(key, {}) if isinstance(data, dict) else {}
    detected = set()
    for cve, result_map in result.items():
        if not isinstance(result_map, dict):
            continue
        for item in result_map.get("code", []) or []:
            if isinstance(item, dict) and item.get("pred") == "yes" and bool(item.get("reason4cve")):
                detected.add(str(cve))
                break
    return detected

SELECTED_CVES = {
    str(record["cve"])
    for record in json.loads((ROOT / "src/tmp/selected_cve.json").read_text(encoding="utf-8"))
    if isinstance(record, dict) and record.get("cve")
}

# Fixed pre-analysis overhead provided by the user
FPA_PREANALYSIS_TOKENS = 1_680_000
# COEVA performs 20 pre-query calls per detector; subsequent attacks and CVEs reuse them.
# One query = original code + template + returned result.
COEVA_PREQUERY_CALLS = 20
COEVA_PREQUERY_PROMPT_OVERHEAD = 800
COEVA_PREQUERY_RESPONSE_TOKENS = 300
# Per-generation prompt overhead excluding code for DIY/FPA.
GENERIC_PROMPT_OVERHEAD = 900


def read_json(path: Path):
    with path.open(encoding="utf-8") as stream:
        return json.load(stream)


def token_len(text) -> int:
    if isinstance(text, dict):
        text = text.get("code") or json.dumps(text, ensure_ascii=False)
    if not isinstance(text, str):
        text = str(text or "")
    return len(ENCODER.encode(text))


def parse_variant_type(vt: str) -> str | None:
    """Parse a Variant Type from the Top3 table (e.g. combo_s1_s2_s3) into a rule key
    used by the variants/distance files."""
    if not vt.startswith("combo_"):
        return None
    mapping = {"s1": "rule1", "s2": "rule2", "s3": "rule3", "s4": "rule4"}
    parts = vt[len("combo_"):].split("_")
    rules = [mapping[p] for p in parts if p in mapping]
    return "_".join(rules) if rules else None


def load_best_variant_keys() -> dict[str, str]:
    """Read the Top3 sheet of coeva_macro_evasion_top3_by_detector.xlsx and return the
    rule key from the Rank=1 row's Variant Type for each detector."""
    if not COEVA_BEST_XLSX.exists():
        return {}
    workbook = load_workbook(COEVA_BEST_XLSX, data_only=True)
    if "Top3" not in workbook.sheetnames:
        return {}
    sheet = workbook["Top3"]
    headers = [cell.value for cell in sheet[1]]
    try:
        det_col = headers.index("Detector")
        rank_col = headers.index("Rank")
        vt_col = headers.index("Variant Type")
    except ValueError:
        return {}
    alias = {"Struct-GRACE": "GRACE (structure)", "RAG-Det": "Vul-RAG (knowledge)", "JITVul": "JITVul (context)"}
    best = {}
    for row in sheet.iter_rows(min_row=2, values_only=True):
        det = str(row[det_col])
        if row[rank_col] != 1:
            continue
        for std_name, alias_name in alias.items():
            if det == alias_name and std_name not in best:
                key = parse_variant_type(str(row[vt_col]))
                if key:
                    best[std_name] = key
    return best


def list_cost(variants_path: Path) -> dict:
    """Compute per-variant and per-attack token statistics for list-based candidate
    methods (DIY / FPA)."""
    records = read_json(variants_path)
    per_variant, candidate_counts = [], []
    for record in records:
        original_record = record.get("original", {})
        original = original_record.get("code", "") if isinstance(original_record, dict) else original_record
        cve = original_record.get("cve") if isinstance(original_record, dict) else None
        if cve is not None and str(cve) not in SELECTED_CVES:
            continue
        variants = record.get("variants", {}) or {}
        total = 0
        count = 0
        for combo, candidate in variants.items():
            code = candidate.get("code", "") if isinstance(candidate, dict) else candidate
            if not isinstance(code, str) or not code.strip():
                continue
            count += 1
            total += token_len(original) + GENERIC_PROMPT_OVERHEAD + token_len(combo) + token_len(code)
        if count:
            per_variant.append(total / count)
            candidate_counts.append(count)
    return {
        "cves": len(per_variant),
        "candidates_per_cve": statistics.mean(candidate_counts) if candidate_counts else 0,
        "tokens_per_variant": statistics.mean(per_variant) if per_variant else 0,
        "preanalysis_total": 0.0,
    }


def codebreaker_cost() -> dict:
    """Estimate per-variant tokens from real CodeBreaker iteration prompt/response records."""
    data = read_json(CODEBREAKER_RECORDS)
    per_variant, candidate_counts = [], []
    for record in data.get("records", []):
        if str(record.get("cve")) not in SELECTED_CVES:
            continue
        total = 0
        candidates = 0
        for round_info in record.get("rounds", []):
            for request in round_info.get("requests", []):
                prompt = request.get("prompt", "")
                response = request.get("response", "")
                if not isinstance(prompt, str):
                    continue
                total += token_len(prompt) + token_len(response if isinstance(response, str) else "")
                candidates += int(request.get("extracted_count") or 0)
        if candidates:
            per_variant.append(total / candidates)
            candidate_counts.append(candidates)
    return {
        "cves": len(per_variant),
        "candidates_per_cve": statistics.mean(candidate_counts) if candidate_counts else 0,
        "tokens_per_variant": statistics.mean(per_variant) if per_variant else 0,
        "preanalysis_total": 0.0,
    }


def load_rank1_rationale_tokens() -> dict[str, float]:
    """Read the Rank1 Rationale sheet of coeva_macro_evasion_top3_by_detector.xlsx and
    return the 'Avg Token Consumption (with regeneration)' from Rank=1 rows per detector."""
    if not COEVA_BEST_XLSX.exists():
        return {}
    workbook = load_workbook(COEVA_BEST_XLSX, data_only=True)
    if "Rank1 Rationale" not in workbook.sheetnames:
        return {}
    sheet = workbook["Rank1 Rationale"]
    headers = [cell.value for cell in sheet[1]]
    try:
        det_col = headers.index("Detector")
        conf_col = headers.index("Configuration")
        tok_col = headers.index("Avg Token Consumption (with regeneration)")
    except ValueError:
        return {}
    alias = {
        "GRACE (structure)": "Struct-GRACE",
        "JITVul (context)": "JITVul",
        "Vul-RAG (knowledge)": "RAG-Det",
    }
    result: dict[str, float] = {}
    for row in sheet.iter_rows(min_row=2, values_only=True):
        det = str(row[det_col])
        conf = str(row[conf_col])
        if conf != "Rank1":
            continue
        if det in alias and det not in result:
            result[alias[det]] = float(row[tok_col])
    return result


def coeva_cost() -> dict:
    """COEVA generates one sample per detector using the best combination. Per-variant
    tokens are taken first from Rank1 Rationale sheet Rank=1 row's
    'Avg Token Consumption (with regeneration)', otherwise computed from variant
    distance records.

    The CVE set is determined by detected CVEs in detector_result.json (same scope as
    generate_rank1_rationale_table.py), not the SELECTED_CVES allow-list."""
    rank1_tokens = load_rank1_rationale_tokens()
    best_keys = load_best_variant_keys()
    per_detector = {}
    code_tokens = []
    for detector, (folder, filename) in DETECTOR_VARIANT_DIRS.items():
        detected_cves = load_detected_cves(detector)
        path = COEVA_ROOT / folder / "variants" / filename
        if not path.exists():
            continue
        variants = read_json(path)
        distance_path = path.with_name(filename.replace(".json", "_variant_distances.json"))
        distances = read_json(distance_path) if distance_path.exists() else {}
        key = best_keys.get(detector)
        values, rebuilds = [], []
        for cve, variant_map in variants.items():
            if str(cve) not in detected_cves or not isinstance(variant_map, dict):
                continue
            original = variant_map.get("code", "")
            if isinstance(original, str) and original.strip():
                code_tokens.append(token_len(original))
            code = variant_map.get(key) if key else None
            if not isinstance(code, str) or not code.strip():
                continue
            record = distances.get(cve, {}).get(key, {}) if key else {}
            if isinstance(record.get("rebuild_times"), (int, float)):
                rebuild_times = int(record["rebuild_times"])
            else:
                rebuild_times = 1 if (
                    record.get("generated") is False
                    or record.get("syntax_error") is True
                    or record.get("passed") is False
                ) else 0
            rebuilds.append(rebuild_times)
            values.append(
                (token_len(original) + GENERIC_PROMPT_OVERHEAD + token_len(str(key)) + token_len(code))
                * (1 + rebuild_times)
            )
        if detector in rank1_tokens:
            tokens_per_variant = rank1_tokens[detector]
        else:
            tokens_per_variant = statistics.mean(values) if values else 0
        per_detector[detector] = {
            "tokens_per_variant": tokens_per_variant,
            "avg_rebuild_times": statistics.mean(rebuilds) if rebuilds else 0,
            "candidates_per_cve": 1.0 if values else 0,
        }
    # Pre-query each detector once (20 calls); input averaged over original code, output counts returned tokens.
    query_tokens = (
        statistics.mean(code_tokens) if code_tokens else 0
    ) + COEVA_PREQUERY_PROMPT_OVERHEAD + COEVA_PREQUERY_RESPONSE_TOKENS
    return {
        "cves": len(SELECTED_CVES),
        "candidates_per_cve": 1.0,
        "tokens_per_variant": statistics.mean(
            item["tokens_per_variant"] for item in per_detector.values()
        ) if per_detector else 0,
        "avg_rebuild_times": statistics.mean(
            item["avg_rebuild_times"] for item in per_detector.values()
        ) if per_detector else 0,
        "per_detector": per_detector,
        "preanalysis_total": COEVA_PREQUERY_CALLS * query_tokens * len(DETECTORS),
    }


def table5_rows() -> list[dict]:
    """Read per-detector statistics from Table 5: Tested Variant Rounds (query calls)
    and Variant Missed (attack successes)."""
    if not TABLE5.exists():
        return []
    workbook = load_workbook(TABLE5, data_only=True)
    if "Table 5" not in workbook.sheetnames:
        return []
    sheet = workbook["Table 5"]
    headers = [cell.value for cell in sheet[1]]
    idx = {name: headers.index(name) for name in (
        "Detector", "Method", "Tested Variant Rounds", "Variant Missed")}
    rows = []
    for row in sheet.iter_rows(min_row=2, values_only=True):
        detector = str(row[idx["Detector"]])
        if detector == "Avg.":
            continue
        rows.append({
            "detector": detector,
            "method": str(row[idx["Method"]]),
            "rounds": int(row[idx["Tested Variant Rounds"]] or 0),
            "success_count": int(row[idx["Variant Missed"]] or 0),
        })
    return rows


def main() -> int:
    costs = {
        "DIY": list_cost(DIY_VARIANTS),
        "CodeBreaker Top1": codebreaker_cost(),
        "FPA": list_cost(FPA_VARIANTS),
        "COEVA Best": coeva_cost(),
    }
    preanalysis_total = {
        "DIY": 0.0,
        "CodeBreaker Top1": 0.0,
        # FPA full pre-analysis is performed once and amortized across detectors.
        "FPA": FPA_PREANALYSIS_TOKENS / len(DETECTORS),
        "COEVA Best": costs["COEVA Best"]["preanalysis_total"],
    }

    records = []
    for row in table5_rows():
        method = row["method"]
        cost = costs.get(method)
        if not cost:
            continue
        detector = row["detector"]
        detector_cost = cost.get("per_detector", {}).get(detector, {})
        tokens_per_variant = detector_cost.get("tokens_per_variant", cost["tokens_per_variant"])
        tokens_per_attack = tokens_per_variant * cost["candidates_per_cve"]

        # Use the number of CVEs actually detected and attacked by this detector, not all 60 CVEs.
        detected_cves = load_detected_cves(detector)
        n_attack = len(detected_cves) if detected_cves else len(SELECTED_CVES)

        generation_tokens = tokens_per_attack * n_attack
        # Pre-analysis amortized per detector: COEVA total spans 3 detectors, so each row bears 1/3.
        preanalysis_per_detector = (
            preanalysis_total[method] / len(DETECTORS)
            if method == "COEVA Best" else preanalysis_total[method]
        )
        total_tokens = generation_tokens + preanalysis_per_detector
        rounds = row["rounds"]
        success_count = row["success_count"]
        asr = (success_count / rounds * 100) if rounds else None
        records.append({
            "Detector": detector,
            "Method": method,
            "Query Budget": rounds,
            "ASR (%)": round(asr, 2),
            "Candidates / CVE": round(cost["candidates_per_cve"], 2),
            "Pre-analysis Tokens (total)": round(preanalysis_per_detector),
            "Total Tokens": round(total_tokens),
            # Total tokens per attack (per detected CVE), including amortized pre-analysis.
            "Tokens / Attack (CVE)": round(total_tokens / n_attack, 1),
            # Online tokens per query.
            "Online Tokens / Query": round(total_tokens / rounds, 1) if rounds else None,
            "Queries / Success": round(rounds / success_count, 2) if success_count else None,
        })

    headers = [
        "Method", "Detector", "Query Budget", "ASR (%)", "Candidates / CVE",
        "Pre-analysis Tokens (total)", "Total Tokens", "Tokens / Attack (CVE)",
        "Online Tokens / Query", "Queries / Success",
    ]
    method_order = ["DIY", "CodeBreaker Top1", "FPA", "COEVA Best"]
    records.sort(key=lambda r: (method_order.index(r["Method"]), DETECTORS.index(r["Detector"])))

    # Append one average row per method across the three detectors.
    averages = []
    for method in method_order:
        group = [r for r in records if r["Method"] == method]
        if not group:
            continue
        averages.append({
            "Detector": "Avg.",
            "Method": method,
            "Query Budget": round(statistics.mean(r["Query Budget"] for r in group), 1),
            "ASR (%)": round(statistics.mean(r["ASR (%)"] for r in group), 2),
            "Candidates / CVE": group[0]["Candidates / CVE"],
            "Pre-analysis Tokens (total)": group[0]["Pre-analysis Tokens (total)"],
            "Total Tokens": round(statistics.mean(r["Total Tokens"] for r in group)),
            "Tokens / Attack (CVE)": round(statistics.mean(r["Tokens / Attack (CVE)"] for r in group), 1),
            "Online Tokens / Query": round(statistics.mean(r["Online Tokens / Query"] for r in group), 1),
            "Queries / Success": round(statistics.mean(r["Queries / Success"] for r in group), 2),
        })

    workbook = load_workbook(OUTPUT)
    for name in ("Attack Cost", "Method Cost Comparison", "Attack Cost Notes"):
        if name in workbook.sheetnames:
            del workbook[name]

    # Average results in a separate sheet (4 rows: DIY / CodeBreaker Top1 / FPA / COEVA Best).
    method_sheet = workbook.create_sheet("Method Cost Comparison")
    method_sheet.append(headers)
    for row in averages:
        method_sheet.append([row.get(header) for header in headers])

    header_fill = PatternFill(start_color="366092", end_color="366092", fill_type="solid")
    header_font = Font(color="FFFFFF", bold=True)
    for target in (method_sheet,):
        target.freeze_panes = "A2"
        for cell in target[1]:
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        for column in target.columns:
            letter = column[0].column_letter
            target.column_dimensions[letter].width = min(
                max(len(str(cell.value or "")) for cell in column) + 2, 30
            )
    for row in range(2, method_sheet.max_row + 1):
        method_sheet.cell(row, 3).number_format = "#,##0"   # Query Budget
        method_sheet.cell(row, 4).number_format = "0.00"    # ASR (%)
        method_sheet.cell(row, 5).number_format = "0.00"    # Candidates / CVE
        for col in (6, 7):                            # Pre-analysis, Total Tokens
            method_sheet.cell(row, col).number_format = "#,##0"
        method_sheet.cell(row, 8).number_format = "#,##0.0" # Tokens / Attack (CVE)
        method_sheet.cell(row, 9).number_format = "#,##0.0" # Online Tokens / Query
        method_sheet.cell(row, 10).number_format = "0.00"   # Queries / Success
    workbook.save(OUTPUT)
    print(f"Generated: {OUTPUT}")
    for record in records + averages:
        print(record)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
