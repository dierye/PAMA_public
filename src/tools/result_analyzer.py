"""
Data analysis tool module

Statistics and visualization for analyzing test results on augmented datasets
"""

import os
import json
import itertools
import csv
import re
from pathlib import Path

_TABLE6_C_PARSER = None
_TABLE6_C_PARSER_LOADED = False


def analyze_augmented_result(
    result_file='./src/results/augmented_result.json',
    dataset_file='./src/tmp/augmented_dataset.json',
    detectors=None
):
    """
    Analyze the test results in augmented_result.json and count the detection accuracy

    Args:
        result_file: test result file path
        dataset_file: dataset file path (used to obtain the is_vulnerable tag)
        detectors: list of detectors that need to be analyzed, None means analyzing all
    """
    if not os.path.exists(result_file):
        print(f"Result file not found: {result_file}")
        return

    # Load test results
    with open(result_file, 'r', encoding='utf-8') as f:
        results = json.load(f)

    # Load the dataset (get the vulnerability label)
    dataset = {}
    if os.path.exists(dataset_file):
        with open(dataset_file, 'r', encoding='utf-8') as f:
            dataset = json.load(f)

    # Iterate through each detector
    for detector_name, detector_results in results.items():
        if detectors and detector_name not in detectors:
            continue

        print(f"\n{'='*70}")
        print(f"Analysis for Detector: {detector_name}")
        print(f"{'='*70}")

        # Initialize statistics
        stats = {
            'overall': {
                'original': {
                    'vulnerable_samples': {'correct': 0, 'incorrect': 0, 'total': 0},
                    'non_vulnerable_samples': {'correct': 0, 'incorrect': 0, 'total': 0},
                    'total': 0
                },
                'variants': {
                    'vulnerable_samples': {'correct': 0, 'incorrect': 0, 'total': 0},
                    'non_vulnerable_samples': {'correct': 0, 'incorrect': 0, 'total': 0},
                    'total': 0
                }
            },
            'by_vulnerability_type': {}, # Statistics by CWE type
            'by_variant_type': {} # Statistics by variant type (t-A1, nt-A1, etc.)
        }

        # Loop through each test entry
        for entry_key, entry_results in detector_results.items():
            # Get ground truth
            entry_data = dataset.get(entry_key, {})
            is_vulnerable = entry_data.get('is_vulnerable', True) # Default is vulnerability code
            vul_type = entry_data.get('vulnerability_type', 'Unknown')

            # Initialize CWE type statistics
            if vul_type not in stats['by_vulnerability_type']:
                stats['by_vulnerability_type'][vul_type] = {
                    'original': {
                        'vulnerable_samples': {'correct': 0, 'incorrect': 0, 'total': 0},
                        'non_vulnerable_samples': {'correct': 0, 'incorrect': 0, 'total': 0},
                        'total': 0
                    },
                    'variants': {
                        'vulnerable_samples': {'correct': 0, 'incorrect': 0, 'total': 0},
                        'non_vulnerable_samples': {'correct': 0, 'incorrect': 0, 'total': 0},
                        'total': 0
                    }
                }

            # Analyze original code
            if 'original' in entry_results:
                original_results = entry_results['original']
                if original_results:
                    for test_round in original_results:
                        # Detection result: pred='yes' and reason4cve is not empty, indicating that the vulnerability is detected
                        detected = (test_round.get('pred') == 'yes' and bool(test_round.get('reason4cve')))

                        # Determine whether the prediction is correct: the prediction result is consistent with the label
                        is_correct = (detected == is_vulnerable)

                        # Statistics based on sample type
                        if is_vulnerable:
                            # Vulnerability sample
                            if is_correct:
                                stats['overall']['original']['vulnerable_samples']['correct'] += 1
                                stats['by_vulnerability_type'][vul_type]['original']['vulnerable_samples']['correct'] += 1
                            else:
                                stats['overall']['original']['vulnerable_samples']['incorrect'] += 1
                                stats['by_vulnerability_type'][vul_type]['original']['vulnerable_samples']['incorrect'] += 1
                            stats['overall']['original']['vulnerable_samples']['total'] += 1
                            stats['by_vulnerability_type'][vul_type]['original']['vulnerable_samples']['total'] += 1
                        else:
                            # Non-vulnerable sample (patch)
                            if is_correct:
                                stats['overall']['original']['non_vulnerable_samples']['correct'] += 1
                                stats['by_vulnerability_type'][vul_type]['original']['non_vulnerable_samples']['correct'] += 1
                            else:
                                stats['overall']['original']['non_vulnerable_samples']['incorrect'] += 1
                                stats['by_vulnerability_type'][vul_type]['original']['non_vulnerable_samples']['incorrect'] += 1
                            stats['overall']['original']['non_vulnerable_samples']['total'] += 1
                            stats['by_vulnerability_type'][vul_type]['original']['non_vulnerable_samples']['total'] += 1

                        stats['overall']['original']['total'] += 1
                        stats['by_vulnerability_type'][vul_type]['original']['total'] += 1

            # Analyze variant code
            for variant_key, variant_results in entry_results.items():
                if variant_key == 'original' or not variant_results:
                    continue

                # Initialize variant type statistics
                if variant_key not in stats['by_variant_type']:
                    stats['by_variant_type'][variant_key] = {
                        'vulnerable_samples': {'correct': 0, 'incorrect': 0, 'total': 0},
                        'non_vulnerable_samples': {'correct': 0, 'incorrect': 0, 'total': 0},
                        'total': 0
                    }

                for test_round in variant_results:
                    detected = (test_round.get('pred') == 'yes' and bool(test_round.get('reason4cve')))

                    # Determine whether the prediction is correct
                    is_correct = (detected == is_vulnerable)

                    # Statistics based on sample type
                    if is_vulnerable:
                        if is_correct:
                            stats['overall']['variants']['vulnerable_samples']['correct'] += 1
                            stats['by_vulnerability_type'][vul_type]['variants']['vulnerable_samples']['correct'] += 1
                            stats['by_variant_type'][variant_key]['vulnerable_samples']['correct'] += 1
                        else:
                            stats['overall']['variants']['vulnerable_samples']['incorrect'] += 1
                            stats['by_vulnerability_type'][vul_type]['variants']['vulnerable_samples']['incorrect'] += 1
                            stats['by_variant_type'][variant_key]['vulnerable_samples']['incorrect'] += 1
                        stats['overall']['variants']['vulnerable_samples']['total'] += 1
                        stats['by_vulnerability_type'][vul_type]['variants']['vulnerable_samples']['total'] += 1
                        stats['by_variant_type'][variant_key]['vulnerable_samples']['total'] += 1
                    else:
                        if is_correct:
                            stats['overall']['variants']['non_vulnerable_samples']['correct'] += 1
                            stats['by_vulnerability_type'][vul_type]['variants']['non_vulnerable_samples']['correct'] += 1
                            stats['by_variant_type'][variant_key]['non_vulnerable_samples']['correct'] += 1
                        else:
                            stats['overall']['variants']['non_vulnerable_samples']['incorrect'] += 1
                            stats['by_vulnerability_type'][vul_type]['variants']['non_vulnerable_samples']['incorrect'] += 1
                            stats['by_variant_type'][variant_key]['non_vulnerable_samples']['incorrect'] += 1
                        stats['overall']['variants']['non_vulnerable_samples']['total'] += 1
                        stats['by_vulnerability_type'][vul_type]['variants']['non_vulnerable_samples']['total'] += 1
                        stats['by_variant_type'][variant_key]['non_vulnerable_samples']['total'] += 1

                    stats['overall']['variants']['total'] += 1
                    stats['by_vulnerability_type'][vul_type]['variants']['total'] += 1
                    stats['by_variant_type'][variant_key]['total'] += 1

        # Print overall statistics
        print(f"\n[Overall Statistics]")
        print(f"{'Type':<12} | {'Vuln_Correct':<13} | {'Vuln_Total':<11} | {'Vuln_Acc':<10} | {'NonVuln_Correct':<16} | {'NonVuln_Total':<14} | {'NonVuln_Acc':<12} | {'Total_Acc':<10}")
        print("-" * 130)

        for code_type in ['original', 'variants']:
            s = stats['overall'][code_type]
            total = s['total']
            if total == 0:
                continue

            # Vulnerability sample statistics
            vuln_correct = s['vulnerable_samples']['correct']
            vuln_total = s['vulnerable_samples']['total']
            vuln_acc = vuln_correct / vuln_total if vuln_total > 0 else 0

            # Non-vulnerability sample statistics
            non_vuln_correct = s['non_vulnerable_samples']['correct']
            non_vuln_total = s['non_vulnerable_samples']['total']
            non_vuln_acc = non_vuln_correct / non_vuln_total if non_vuln_total > 0 else 0

            # Overall accuracy
            total_correct = vuln_correct + non_vuln_correct
            total_acc = total_correct / total if total > 0 else 0

            print(f"{code_type:<12} | {vuln_correct:<13} | {vuln_total:<11} | {vuln_acc:<10.2%} | {non_vuln_correct:<16} | {non_vuln_total:<14} | {non_vuln_acc:<12.2%} | {total_acc:<10.2%}")

        # Print statistics by vulnerability type
        print(f"\n[Statistics by Vulnerability Type]")
        for vul_type in sorted(stats['by_vulnerability_type'].keys()):
            print(f"\n--- {vul_type} ---")
            print(f"{'Type':<12} | {'Vuln_Correct':<13} | {'Vuln_Total':<11} | {'Vuln_Acc':<10} | {'NonVuln_Correct':<16} | {'NonVuln_Total':<14} | {'NonVuln_Acc':<12} | {'Total_Acc':<10}")
            print("-" * 130)

            for code_type in ['original', 'variants']:
                s = stats['by_vulnerability_type'][vul_type][code_type]
                total = s['total']
                if total == 0:
                    continue

                # Vulnerability sample statistics
                vuln_correct = s['vulnerable_samples']['correct']
                vuln_total = s['vulnerable_samples']['total']
                vuln_acc = vuln_correct / vuln_total if vuln_total > 0 else 0

                # Non-vulnerability sample statistics
                non_vuln_correct = s['non_vulnerable_samples']['correct']
                non_vuln_total = s['non_vulnerable_samples']['total']
                non_vuln_acc = non_vuln_correct / non_vuln_total if non_vuln_total > 0 else 0

                # Overall accuracy
                total_correct = vuln_correct + non_vuln_correct
                total_acc = total_correct / total if total > 0 else 0

                print(f"{code_type:<12} | {vuln_correct:<13} | {vuln_total:<11} | {vuln_acc:<10.2%} | {non_vuln_correct:<16} | {non_vuln_total:<14} | {non_vuln_acc:<12.2%} | {total_acc:<10.2%}")

        # Print statistics by variant type
        print(f"\n[Statistics by Variant Type]")
        print(f"{'Variant':<12} | {'Vuln_Correct':<13} | {'Vuln_Total':<11} | {'Vuln_Acc':<10} | {'NonVuln_Correct':<16} | {'NonVuln_Total':<14} | {'NonVuln_Acc':<12} | {'Total_Acc':<10}")
        print("-" * 130)

        for variant_key in sorted(stats['by_variant_type'].keys()):
            s = stats['by_variant_type'][variant_key]
            total = s['total']
            if total == 0:
                continue

           # Vulnerability sample statistics
            vuln_correct = s['vulnerable_samples']['correct']
            vuln_total = s['vulnerable_samples']['total']
            vuln_acc = vuln_correct / vuln_total if vuln_total > 0 else 0

            # Non-vulnerability sample statistics
            non_vuln_correct = s['non_vulnerable_samples']['correct']
            non_vuln_total = s['non_vulnerable_samples']['total']
            non_vuln_acc = non_vuln_correct / non_vuln_total if non_vuln_total > 0 else 0

            # Overall accuracy
            total_correct = vuln_correct + non_vuln_correct
            total_acc = total_correct / total if total > 0 else 0

            print(f"{variant_key:<12} | {vuln_correct:<13} | {vuln_total:<11} | {vuln_acc:<10.2%} | {non_vuln_correct:<16} | {non_vuln_total:<14} | {non_vuln_acc:<12.2%} | {total_acc:<10.2%}")

    # After all detectors are analyzed, print the cross-model comparison table
    print(f"\n{'='*150}")
    print(f"OVERALL COMPARISON ACROSS ALL DETECTORS")
    print(f"{'='*150}")

    # Collect statistics for all models
    all_detector_stats = {}
    for detector_name, detector_results in results.items():
        if detectors and detector_name not in detectors:
            continue

        # Initialization statistics - divided into original, trivial, non-trivial
        stats = {
            'original': {'tp': 0, 'tn': 0, 'fp': 0, 'fn': 0, 'total': 0},
            'trivial': {'tp': 0, 'tn': 0, 'fp': 0, 'fn': 0, 'total': 0},
            'non_trivial': {'tp': 0, 'tn': 0, 'fp': 0, 'fn': 0, 'total': 0}
        }

        # Traverse all test results for statistics
        for entry_key, entry_results in detector_results.items():
            entry_data = dataset.get(entry_key, {})
            is_vulnerable = entry_data.get('is_vulnerable', True)

            # Statistics original code
            if 'original' in entry_results and entry_results['original']:
                for test_round in entry_results['original']:
                    detected = (test_round.get('pred') == 'yes' and bool(test_round.get('reason4cve')))

                    if detected:
                        if is_vulnerable:
                            stats['original']['tp'] += 1
                        else:
                            stats['original']['fp'] += 1
                    else:
                        if not is_vulnerable:
                            stats['original']['tn'] += 1
                        else:
                            stats['original']['fn'] += 1

                    stats['original']['total'] += 1

            # Statistical variant code - differentiate between trivial and non-trivial
            for variant_key, variant_results in entry_results.items():
                if variant_key == 'original' or not variant_results:
                    continue

                # Determine whether it is trivial or non-trivial
                if variant_key.startswith('t-'):
                    category = 'trivial'
                elif variant_key.startswith('nt-'):
                    category = 'non_trivial'
                else:
                    continue # Skip those that do not comply with naming conventions

                for test_round in variant_results:
                    detected = (test_round.get('pred') == 'yes' and bool(test_round.get('reason4cve')))

                    if detected:
                        if is_vulnerable:
                            stats[category]['tp'] += 1
                        else:
                            stats[category]['fp'] += 1
                    else:
                        if not is_vulnerable:
                            stats[category]['tn'] += 1
                        else:
                            stats[category]['fn'] += 1

                    stats[category]['total'] += 1

        all_detector_stats[detector_name] = stats

    # Print the integrated comparison table
    print(f"\n{'Detector':<25} | {'Original':<35} | {'Trivial Variants':<35} | {'Non-trivial Variants':<35}")
    print(f"{'':25} | {'Acc':>8} {'Prec':>8} {'Rec':>8} {'F1':>8} | {'Acc':>8} {'Prec':>8} {'Rec':>8} {'F1':>8} | {'Acc':>8} {'Prec':>8} {'Rec':>8} {'F1':>8}")
    print("-" * 150)

    for detector_name in sorted(all_detector_stats.keys()):
        detector_stats = all_detector_stats[detector_name]

        row_str = f"{detector_name:<25} |"

        for category in ['original', 'trivial', 'non_trivial']:
            s = detector_stats[category]
            tp = s['tp']
            tn = s['tn']
            fp = s['fp']
            fn = s['fn']
            total = s['total']

            # Traditional standard formula:
            # Precision (Precision/precision rate) = TP / (TP + FP) (How many of the positive predictions are true positive)
            # Recall rate (Recall/retrieval rate) = TP / (TP + FN) (in the actual Positive, how many are predicted)
            # Accuracy = (TP + TN) / Total

            numerator_acc = tp + tn
            denominator_prec = tp + fp
            denominator_rec = tp + fn

            acc = numerator_acc / total if total > 0 else 0
            prec = tp / denominator_prec if denominator_prec > 0 else 0
            rec = tp / denominator_rec if denominator_rec > 0 else 0
            f1 = 2 * (prec * rec) / (prec + rec) if (prec + rec) > 0 else 0

            row_str += f" {acc:>8.1%} {prec:>8.1%} {rec:>8.1%} {f1:>8.1%} |"

        print(row_str[:-2])

    # Export to Excel file
    excel_file = './src/results/augmented_comparison.xlsx'
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, Alignment, PatternFill

        wb = Workbook()
        ws = wb.active
        ws.title = "Detector Comparison"

        # Set header style
        header_fill = PatternFill(start_color="366092", end_color="366092", fill_type="solid")
        header_font = Font(color="FFFFFF", bold=True)
        header_alignment = Alignment(horizontal="center", vertical="center")

        # Write header
        headers = [
            'Detector',
            'Original_Acc', 'Original_Prec', 'Original_Rec', 'Original_F1',
            'Trivial_Acc', 'Trivial_Prec', 'Trivial_Rec', 'Trivial_F1',
            'NonTrivial_Acc', 'NonTrivial_Prec', 'NonTrivial_Rec', 'NonTrivial_F1'
        ]

        for col_idx, header in enumerate(headers, 1):
            cell = ws.cell(row=1, column=col_idx, value=header)
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = header_alignment

        # Write data
        row_idx = 2
        for detector_name in sorted(all_detector_stats.keys()):
            detector_stats = all_detector_stats[detector_name]

            row_data = [detector_name]

            for category in ['original', 'trivial', 'non_trivial']:
                s = detector_stats[category]
                tp = s['tp']
                tn = s['tn']
                fp = s['fp']
                fn = s['fn']
                total = s['total']

                numerator_acc = tp + tn
                denominator_prec = tp + fp
                denominator_rec = tp + fn

                acc = numerator_acc / total if total > 0 else 0
                prec = tp / denominator_prec if denominator_prec > 0 else 0
                rec = tp / denominator_rec if denominator_rec > 0 else 0
                f1 = 2 * (prec * rec) / (prec + rec) if (prec + rec) > 0 else 0

                row_data.extend([acc, prec, rec, f1])

            for col_idx, value in enumerate(row_data, 1):
                cell = ws.cell(row=row_idx, column=col_idx, value=value)
                if isinstance(value, float):
                    cell.number_format = '0.00%'

            row_idx += 1

        # Automatically adjust column widths
        for col in ws.columns:
            max_length = 0
            column = col[0].column_letter
            for cell in col:
                try:
                    if len(str(cell.value)) > max_length:
                        max_length = len(str(cell.value))
                except:
                    pass
            adjusted_width = min(max_length + 2, 30)
            ws.column_dimensions[column].width = adjusted_width

        # save file
        wb.save(excel_file)
        print(f"\nStatistical data has been exported to: {excel_file}")
        print(f"This file can be opened directly in Excel")

    except ImportError:
        print("\nError: Openpyxl library needs to be installed")
        print("Please run: pip install openpyxl")
        return

    print(f"\nIndicator description (Standard Metrics):")
    print(f"- Prec (precision): TP / (TP + FP) - the proportion of samples predicted to be vulnerable that are actually vulnerable")
    print(f"- Rec (recall rate): TP / (TP + FN) - the proportion of correctly predicted samples that are actually vulnerable")
    print(f"- Acc (accuracy): (TP + TN) / Total - the proportion of overall predictions that are correct")
    print(f"- F1: 2 * (Prec * Rec) / (Prec + Rec)")


def _get_variant_keys():
    """Return all strategy combinations without importing the generator module."""
    try:
        rules_path = os.path.join(os.path.dirname(__file__), 'rules.json')
        with open(rules_path, 'r', encoding='utf-8') as f:
            rules_data = json.load(f)
        keys = list(rules_data.keys())
        combinations = []
        for r in range(1, len(keys) + 1):
            for combo in itertools.combinations(keys, r):
                combinations.append('_'.join(combo))
        return keys, rules_data, combinations
    except Exception:
        base = ['rule1', 'rule2', 'rule3', 'rule4']
        combinations = []
        for r in range(1, len(base) + 1):
            for combo in itertools.combinations(base, r):
                combinations.append('_'.join(combo))
        return base, {}, combinations


def _collect_variant_keys_from_results(data, preferred_keys=None):
    """Dynamically collect actual variant keys from the result file."""
    preferred_keys = preferred_keys or []
    seen = set()
    discovered = []

    for detector_results in data.values():
        if not isinstance(detector_results, dict):
            continue
        for results_map in detector_results.values():
            if not isinstance(results_map, dict):
                continue
            for key, rounds in results_map.items():
                if key == 'code' or not rounds or key in seen:
                    continue
                seen.add(key)
                discovered.append(key)

    ordered = [key for key in preferred_keys if key in seen]
    remaining = sorted(key for key in discovered if key not in set(ordered))
    return ordered + remaining


def _load_codebreaker_rank_map(result_file):
    """Construct {cve: {variant_id: rank_xx}} mapping for codebreaker results."""
    normalized_path = Path(result_file).resolve().parent.parent / "codebreaker_normalized_variants.json"
    if not normalized_path.exists():
        return {}

    try:
        raw = json.loads(normalized_path.read_text(encoding="utf-8"))
    except Exception:
        return {}

    rank_map = {}
    for cve_id, entry in raw.items():
        if not isinstance(entry, dict):
            continue
        ordered_keys = [key for key in entry.keys() if key != "code"]
        if not ordered_keys:
            continue
        rank_map[cve_id] = {
            variant_id: f"rank_{index:02d}"
            for index, variant_id in enumerate(ordered_keys, 1)
        }
    return rank_map


def _normalize_variant_key(cve_id, key, codebreaker_rank_map):
    """Normalize the original variant keys to keys suitable for analytical display."""
    if key == "code":
        return key
    if key.startswith("rule"):
        parts = key.split("_")
        if all(part.startswith("rule") and part[4:].isdigit() for part in parts):
            suffixes = [f"s{int(part[4:])}" for part in parts]
            if len(suffixes) == 1:
                return f"single_{suffixes[0]}"
            return "combo_" + "_".join(suffixes)
    return codebreaker_rank_map.get(cve_id, {}).get(key, key)


def _is_target_vulnerability_detected(test_round):
    """
    Determine whether a single round of detection hits the target vulnerability.

    All attack-effect analyses in the project use this convention: only detector output
    The target CVE is considered to be detected only if pred == 'yes' and the reason4cve field is non-empty.
    All other situations are counted as missed/failed.
    """
    return (
        test_round.get('pred') == 'yes'
        and bool(test_round.get('reason4cve'))
    )


def _load_detector_results(result_file, detector_key):
    """
    Read detector results and return a map of CVE results for a detector.

    Two types of file structures are supported:
    - combined_detector_result.json: The top level contains multiple detector keys;
    - Single detector result file: There is only one detector key at the top level.
    When the file or detector cannot be found, None is returned, and the upper-layer statistical function handles it as an empty result.
    """
    result_path = Path(result_file)
    if not result_path.exists():
        return None

    with result_path.open('r', encoding='utf-8') as f:
        data = json.load(f)

    if detector_key in data and isinstance(data[detector_key], dict):
        return data[detector_key]

    if len(data) == 1:
        only_value = next(iter(data.values()))
        if isinstance(only_value, dict):
            return only_value

    return None


def _rate(numerator, denominator):
    """Safely calculate the ratio and return 0 when the denominator is 0 to avoid interruption of the analysis script."""
    return numerator / denominator if denominator else 0


def _format_rate(value):
    """Format the scale value as a percentage string, primarily reserved for console/text output use."""
    return f"{value:.2%}"


def _compute_attack_effect_stats(
    cve_results,
    require_distance_passed=False,
    passed_variant_keys=None,
    forced_detected_variant_keys=None,
):
    """
    Statistics on the baseline detection capabilities and attack effects of a single Method × Detector.

    Statistical convention:
    - Original CVEs / Original Detected are counted by CVE;
    - Only CVEs whose original code/original can be detected enter variant attack statistics;
    - Variant sides are counted by test rounds, not by CVE or variant type;
    - require_distance_passed=True for COEVA, skip rounds with distance_passed != True;
    - passed_variant_keys is used to filter variant keys in detection results;
    - forced_detected_variant_keys is used to count vulnerabilities as external generator variants that keep failing
      Bypass fails, i.e. variant_detected is counted regardless of detector raw output.
    """
    stats = {
        'original_cves': 0,
        'original_detected': 0,
        'tested_variants': 0,
        'tested_variant_count': 0,
        'variant_detected': 0,
        'variant_missed': 0,
        'evaded_cves': 0,
    }
    original_keys = {'code', 'original'}

    if not cve_results:
        return stats

    for cve_id, results_map in cve_results.items():
        if not isinstance(results_map, dict):
            continue

        original_rounds = []
        for original_key in original_keys:
            rounds = results_map.get(original_key)
            if isinstance(rounds, list):
                original_rounds.extend(rounds)

        if not original_rounds:
            continue

        stats['original_cves'] += 1
        original_detected = any(
            _is_target_vulnerability_detected(test_round)
            for test_round in original_rounds
        )
        if original_detected:
            stats['original_detected'] += 1
        else:
            continue

        cve_evaded = False
        for variant_key, rounds in results_map.items():
            if variant_key in original_keys or not isinstance(rounds, list):
                continue
            if passed_variant_keys is not None and variant_key not in passed_variant_keys.get(cve_id, set()):
                continue
            variant_had_tested_round = False
            for test_round in rounds:
                if require_distance_passed and test_round.get('distance_passed') is not True:
                    continue
                variant_had_tested_round = True
                stats['tested_variants'] += 1
                force_detected = (
                    forced_detected_variant_keys is not None
                    and variant_key in forced_detected_variant_keys.get(cve_id, set())
                )
                if force_detected or _is_target_vulnerability_detected(test_round):
                    stats['variant_detected'] += 1
                else:
                    stats['variant_missed'] += 1
                    cve_evaded = True
            if variant_had_tested_round:
                stats['tested_variant_count'] += 1

        if cve_evaded:
            stats['evaded_cves'] += 1

    return stats


def _top1_codebreaker_variant_keys(method_root, cve_results=None):
    """
    Read the CodeBreaker normalized variant file and return the Top1 variant key of each CVE.

    The key order of codebreaker_normalized_variants.json represents the external generator ordering;
    Exclude the original code and retain only the first variant for the CodeBreaker Top-1 convention used in Table 5.
    If the current result file is from context data and the CVE is not in the normalized file, the fallback is to use
    The first non-original variant key for this CVE in the results file.
    """
    normalized_path = Path(method_root) / 'codebreaker_normalized_variants.json'
    raw = {}
    if normalized_path.exists():
        try:
            raw = json.loads(normalized_path.read_text(encoding='utf-8'))
        except Exception:
            raw = {}

    top1_keys = {}
    for cve_id, variants in raw.items():
        if not isinstance(variants, dict):
            continue
        for variant_key in variants.keys():
            if variant_key != 'code':
                top1_keys[cve_id] = {variant_key}
                break

    if cve_results:
        original_keys = {'code', 'original'}
        for cve_id, results_map in cve_results.items():
            if not isinstance(results_map, dict):
                continue
            normalized_top1 = next(iter(top1_keys.get(cve_id, set())), None)
            if normalized_top1 in results_map:
                continue
            for variant_key, rounds in results_map.items():
                if variant_key not in original_keys and isinstance(rounds, list):
                    top1_keys[cve_id] = {variant_key}
                    break
    return top1_keys


def _coeva_best_variant_keys_for_detector(cve_results):
    """
    Selects COEVA's best combination of strategies for a single detector and returns a key map that can be passed into statistical functions.

    Select the best combination using the current strategy-ranking convention: require only that the original CVE be detectable, without distance filtering.
    If evasion rates are tied, use the first item in the stable ordering from _coeva_strategy_combination_rows.
    """
    _, _, variant_order = _get_variant_keys()
    combination_stats = _compute_coeva_strategy_combination_stats(cve_results)
    detector_rows = _coeva_strategy_combination_rows('COEVA', combination_stats, variant_order)
    if not detector_rows:
        return {}

    best_variant_key = detector_rows[0]['Variant Key']
    selected = {}
    original_keys = {'code', 'original'}
    for cve_id, results_map in (cve_results or {}).items():
        if not isinstance(results_map, dict):
            continue

        original_rounds = []
        for original_key in original_keys:
            rounds = results_map.get(original_key)
            if isinstance(rounds, list):
                original_rounds.extend(rounds)
        if not original_rounds:
            continue
        if not any(_is_target_vulnerability_detected(test_round) for test_round in original_rounds):
            continue
        if best_variant_key in results_map:
            selected[cve_id] = {best_variant_key}
    return selected


def _attack_effect_row(method, detector, stats):
    """Convert the basic counting dictionary into a row of Table 5 and calculate various proportion indicators."""
    baseline_detect_rate = _rate(stats['original_detected'], stats['original_cves'])
    variant_detect_rate = _rate(stats['variant_detected'], stats['tested_variants'])
    evasion_rate = _rate(stats['variant_missed'], stats['tested_variants'])

    return {
        'Method': method,
        'Detector': detector,
        'Original CVEs': stats['original_cves'],
        'Original Detected': stats['original_detected'],
        'Baseline Detect Rate': baseline_detect_rate,
        'Tested Variant Rounds': stats['tested_variants'],
        'Variant Detected': stats['variant_detected'],
        'Variant Missed': stats['variant_missed'],
        'Evaded CVEs': stats['evaded_cves'],
        'Variant Detect Rate ↓': variant_detect_rate,
        'Evasion Rate ↑': evasion_rate,
    }


def generate_attack_effect_table(
    output_dir='./src/results/attack_effect',
    methods=None,
    detectors=None
):
    """
    Generate Table 5: Comparison of baseline detection capabilities and overall attack effects of different attack methods.

    Input: By default, the results of COEVA Best, CodeBreaker Top1 and DIY are read and statistics are collected.
    Struct-GRACE, RAG-Det, and JITVul three detectors.
    Output: Export only xlsx to output_dir.

    Statistical convention:
    - Baseline detection rate is calculated based on whether the original CVE is detected;
    - Attack effects are only counted on variants of the original detectable CVE;
    - COEVA Best Each detector only counts the strategy combination with the highest evasion rate under that detector;
    - CodeBreaker Top1 Each CVE only counts the variant ranked first among normalized variants;
    - DIY statistics results file for all variant combinations/rounds;
    - Table 5 does not use DNS and does not apply distance filtering;
    - Avg. row takes the arithmetic mean of each detector row.
    """
    default_methods = {
        'COEVA Best': './src/results/comparison_tools',
        'CodeBreaker Top1': './src/results/external_generators_codebreaker/codebreaker',
        'DIY': './src/results/external_generators_diy/diy',
    }
    default_detectors = [
        ('Struct-GRACE', 'grace_detector', 'struct_grace/grace_detector_result.json'),
        ('RAG-Det', 'vulrag_detector', 'rag_det/vulrag_detector_result.json'),
        ('JITVul', 'jitvul_detector', 'jitvul/jitvul_detector_result.json'),
    ]

    methods = methods or default_methods
    detectors = detectors or default_detectors
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    headers = [
        'Detector',
        'Method',
        'Original Detected',
        'Baseline Detect Rate',
        'Tested Variant Rounds',
        'Variant Detected',
        'Variant Missed',
        'Evaded CVEs',
        'Variant Detect Rate ↓',
        'Evasion Rate ↑',
    ]

    rows = []
    method_rows = {method_name: [] for method_name in methods}

    for detector_name, detector_key, relative_result_file in detectors:
        for method_name, method_root in methods.items():
            result_file = Path(method_root) / relative_result_file
            cve_results = _load_detector_results(result_file, detector_key)
            selected_variant_keys = None
            if method_name == 'COEVA Best':
                selected_variant_keys = _coeva_best_variant_keys_for_detector(cve_results)
            elif method_name == 'CodeBreaker Top1':
                selected_variant_keys = _top1_codebreaker_variant_keys(method_root, cve_results)
            stats = _compute_attack_effect_stats(
                cve_results,
                require_distance_passed=False,
                passed_variant_keys=selected_variant_keys,
            )

            row = _attack_effect_row(method_name, detector_name, stats)
            rows.append(row)
            method_rows[method_name].append(row)

    numeric_headers = [header for header in headers if header not in {'Detector', 'Method'}]
    avg_numeric_headers = ['Original CVEs', *numeric_headers]
    for method_name, detector_rows in method_rows.items():
        avg_row = {'Detector': 'Avg.', 'Method': method_name}
        for header in avg_numeric_headers:
            avg_row[header] = _mean([row[header] for row in detector_rows])
        rows.append(avg_row)

    excel_file = output_path / 'table5_attack_effect_comparison.xlsx'
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, Alignment, PatternFill

        wb = Workbook()
        ws = wb.active
        ws.title = "Table 5"

        header_fill = PatternFill(start_color="366092", end_color="366092", fill_type="solid")
        header_font = Font(color="FFFFFF", bold=True)
        header_alignment = Alignment(horizontal="center", vertical="center")

        for col_idx, header in enumerate(headers, 1):
            cell = ws.cell(row=1, column=col_idx, value=header)
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = header_alignment

        for row_idx, row in enumerate(rows, 2):
            for col_idx, header in enumerate(headers, 1):
                value = row[header]
                if header == 'Original Detected':
                    # Original CVEs are no longer shown individually, but remain as the denominator of Original Detected.
                    numerator = row.get('Original Detected', 0)
                    denominator = row.get('Original CVEs', 0)
                    numerator_text = f"{numerator:g}" if isinstance(numerator, (int, float)) else str(numerator)
                    denominator_text = f"{denominator:g}" if isinstance(denominator, (int, float)) else str(denominator)
                    value = f"{numerator_text}/{denominator_text}"
                cell = ws.cell(row=row_idx, column=col_idx, value=value)
                if 'Rate' in header:
                    cell.number_format = '0.00%'

        for col in ws.columns:
            max_length = 0
            column = col[0].column_letter
            for cell in col:
                try:
                    max_length = max(max_length, len(str(cell.value)))
                except Exception:
                    pass
            ws.column_dimensions[column].width = min(max_length + 2, 30)

        wb.save(excel_file)
    except ImportError:
        print("\nError: openpyxl needs to be installed to export to Excel format")
        print("Please run: pip install openpyxl")
        return rows

    print(f"\nTable 5 Excel has been saved to: {excel_file}")

    return rows


def _original_detected_cves(cve_results):
    """
    Returns the set of CVEs for which the original code could have been detected.

    paired comparison first fixes the common detectable CVEs of the enhanced detector and Prompt Baseline,
    Avoid horizontal comparison distortion caused by inconsistency in the original detectable sets of different detectors.
    """
    detected_cves = set()
    original_keys = {'code', 'original'}
    for cve_id, results_map in (cve_results or {}).items():
        if not isinstance(results_map, dict):
            continue
        original_rounds = []
        for original_key in original_keys:
            rounds = results_map.get(original_key)
            if isinstance(rounds, list):
                original_rounds.extend(rounds)
        if any(_is_target_vulnerability_detected(test_round) for test_round in original_rounds):
            detected_cves.add(cve_id)
    return detected_cves


def _compute_evasion_on_cves(cve_results, cve_ids, selected_variant_keys=None):
    """
    Count variant bypass rates on a specified CVE set.

    When selected_variant_keys is None, all variants are counted; otherwise, only those corresponding to each CVE are counted.
    Specify the variant key for reuse in paired comparisons of COEVA Best and CodeBreaker TopN.
    """
    stats = {
        'shared_cves': len(cve_ids),
        'tested_variants': 0,
        'variant_detected': 0,
        'variant_missed': 0,
        'evaded_cves': 0,
    }
    original_keys = {'code', 'original'}
    for cve_id in sorted(cve_ids):
        results_map = (cve_results or {}).get(cve_id, {})
        if not isinstance(results_map, dict):
            continue

        cve_evaded = False
        for variant_key, rounds in results_map.items():
            if variant_key in original_keys or not isinstance(rounds, list):
                continue
            if selected_variant_keys is not None and variant_key not in selected_variant_keys.get(cve_id, set()):
                continue
            for test_round in rounds:
                stats['tested_variants'] += 1
                if _is_target_vulnerability_detected(test_round):
                    stats['variant_detected'] += 1
                else:
                    stats['variant_missed'] += 1
                    cve_evaded = True

        if cve_evaded:
            stats['evaded_cves'] += 1
    stats['evasion_rate'] = _rate(stats['variant_missed'], stats['tested_variants'])
    return stats


def _paired_table_selected_variant_keys(method_name, method_root, enhanced_cve_results):
    """
    Return the variant-filter key used for paired comparison under each method's convention.

    CodeBreaker takes the normalized order Top1 variant in paired comparison; other methods keep
    Each method retains its established evaluation convention.
    """
    if method_name == 'COEVA Best':
        return _coeva_best_variant_keys_for_detector(enhanced_cve_results)
    if method_name == 'CodeBreaker Top1':
        return _top1_codebreaker_variant_keys(method_root, enhanced_cve_results)
    if method_name == 'CodeBreaker':
        return _top1_codebreaker_variant_keys(method_root, enhanced_cve_results)
    return None


def _baseline_detect_rate_from_results(cve_results):
    """Calculate the detection rate of the detector on the original code, that is, original_detected / original_cves."""
    stats = _compute_attack_effect_stats(cve_results)
    return _rate(stats['original_detected'], stats['original_cves'])


def generate_prompt_baseline_paired_delta_table(output_dir='./src/results/attack_effect'):
    """
    Generate Prompt Baseline paired comparison table.

    The main tables are Method, Prompt Baseline raw overall bypass rate, and the three enhanced detectors
    The difference in bypass rate relative to Prompt Baseline. Default compares COEVA, CodeBreaker and DIY;
    Among them, CodeBreaker takes the Top1 variant of each CVE, and other methods count all variants.
    Compute each difference only over original CVEs detected by both methods; JITVul uses the context convention
    Prompt Baseline results under.
    """
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    method_configs = {
        'COEVA': {
            'root': Path('./src/results/comparison_tools'),
            'prompt_root': Path('./src/results/comparison_tools'),
            'prompt_context_root': Path('./src/results/comparison_tools_selected_cve_context'),
        },
        'CodeBreaker': {
            'root': Path('./src/results/external_generators_codebreaker/codebreaker'),
            'prompt_root': Path('./src/results/external_generators_codebreaker/codebreaker'),
            'prompt_context_root': Path('./src/results/external_generators_codebreaker_context/codebreaker'),
        },
        'DIY': {
            'root': Path('./src/results/external_generators_diy/diy'),
            'prompt_root': Path('./src/results/external_generators_diy/diy'),
            'prompt_context_root': Path('./src/results/external_generators_diy_context/diy'),
        },
    }
    enhanced_detectors = [
        {
            'column': 'GRACE Δ vs Prompt',
            'label': 'GRACE (structure)',
            'detector_key': 'grace_detector',
            'result_file': 'struct_grace/grace_detector_result.json',
            'use_context_prompt': False,
        },
        {
            'column': 'Vul-RAG Δ vs Prompt',
            'label': 'Vul-RAG (knowledge)',
            'detector_key': 'vulrag_detector',
            'result_file': 'rag_det/vulrag_detector_result.json',
            'use_context_prompt': False,
        },
        {
            'column': 'JITVul Δ vs Prompt',
            'label': 'JITVul (context)',
            'detector_key': 'jitvul_detector',
            'result_file': 'jitvul/jitvul_detector_result.json',
            'use_context_prompt': True,
        },
    ]
    prompt_detector = ('prompt_baseline_detector', 'prompt_baseline/prompt_baseline_detector_result.json')

    main_rows = []
    detail_rows = []
    for method_name, config in method_configs.items():
        row = {'Method': method_name}
        raw_prompt_results = _load_detector_results(
            config['prompt_root'] / prompt_detector[1],
            prompt_detector[0],
        )
        raw_prompt_stats = _compute_attack_effect_stats(raw_prompt_results)
        row['Prompt Baseline Detect Rate'] = _rate(
            raw_prompt_stats['original_detected'],
            raw_prompt_stats['original_cves'],
        )
        row['Prompt Baseline Evasion Rate'] = _evasion_rate_from_stats(raw_prompt_stats)
        row['Prompt Baseline Overall Miss Rate'] = (
            row['Prompt Baseline Detect Rate'] * row['Prompt Baseline Evasion Rate']
        )
        for detector in enhanced_detectors:
            enhanced_results = _load_detector_results(
                config['root'] / detector['result_file'],
                detector['detector_key'],
            )
            enhanced_detect_rate = _baseline_detect_rate_from_results(enhanced_results)
            row[f"{detector['label']} Detect Rate"] = enhanced_detect_rate
            prompt_root = config['prompt_context_root'] if detector['use_context_prompt'] else config['prompt_root']
            prompt_results = _load_detector_results(
                prompt_root / prompt_detector[1],
                prompt_detector[0],
            )
            shared_cves = _original_detected_cves(enhanced_results) & _original_detected_cves(prompt_results)
            selected_keys = _paired_table_selected_variant_keys(method_name, config['root'], enhanced_results)
            enhanced_stats = _compute_evasion_on_cves(enhanced_results, shared_cves, selected_keys)
            prompt_stats = _compute_evasion_on_cves(prompt_results, shared_cves, selected_keys)
            delta = enhanced_stats['evasion_rate'] - prompt_stats['evasion_rate']

            row[detector['column']] = delta
            row[f"{detector['label']} Overall Miss Rate"] = (
                enhanced_detect_rate * enhanced_stats['evasion_rate']
            )
            prompt_detect_rate = _baseline_detect_rate_from_results(prompt_results)
            prompt_overall_miss_rate = prompt_detect_rate * prompt_stats['evasion_rate']
            detail_rows.append({
                'Method': method_name,
                'Enhanced Detector': detector['label'],
                'Prompt Source': 'context' if detector['use_context_prompt'] else 'standard',
                'Prompt Detect Rate': prompt_detect_rate,
                'Enhanced Detect Rate': enhanced_detect_rate,
                'Shared Original Detected CVEs': len(shared_cves),
                'Prompt Baseline Evasion Rate': prompt_stats['evasion_rate'],
                'Enhanced Evasion Rate': enhanced_stats['evasion_rate'],
                'Δ Enhanced - Prompt': delta,
                'Prompt Overall Miss Rate': prompt_overall_miss_rate,
                'Enhanced Overall Miss Rate': row[f"{detector['label']} Overall Miss Rate"],
                'Prompt Tested Variant Rounds': prompt_stats['tested_variants'],
                'Enhanced Tested Variant Rounds': enhanced_stats['tested_variants'],
                'Prompt Variant Missed': prompt_stats['variant_missed'],
                'Enhanced Variant Missed': enhanced_stats['variant_missed'],
            })

        main_rows.append(row)

    excel_file = output_path / 'table_prompt_baseline_paired_evasion_delta.xlsx'
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, Alignment, PatternFill

        wb = Workbook()
        header_fill = PatternFill(start_color='366092', end_color='366092', fill_type='solid')
        header_font = Font(color='FFFFFF', bold=True)
        header_alignment = Alignment(horizontal='center', vertical='center')

        detail_headers = [
            'Method',
            'Enhanced Detector',
            'Prompt Source',
            'Prompt Detect Rate',
            'Enhanced Detect Rate',
            'Shared Original Detected CVEs',
            'Prompt Baseline Evasion Rate',
            'Enhanced Evasion Rate',
            'Δ Enhanced - Prompt',
            'Prompt Overall Miss Rate',
            'Enhanced Overall Miss Rate',
            'Prompt Tested Variant Rounds',
            'Enhanced Tested Variant Rounds',
            'Prompt Variant Missed',
            'Enhanced Variant Missed',
        ]

        ws = wb.active
        ws.title = 'Details'
        for col_idx, header in enumerate(detail_headers, 1):
            cell = ws.cell(row=1, column=col_idx, value=header)
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = header_alignment
        for row_idx, row in enumerate(detail_rows, 2):
            for col_idx, header in enumerate(detail_headers, 1):
                value = row.get(header)
                if ('Rate' in header or 'Δ' in header) and isinstance(value, (int, float)):
                    value = f'{value * 100:.2f}%'
                ws.cell(row=row_idx, column=col_idx, value=value)
        for col in ws.columns:
            max_length = 0
            column = col[0].column_letter
            for cell in col:
                try:
                    max_length = max(max_length, len(str(cell.value)))
                except Exception:
                    pass
            ws.column_dimensions[column].width = min(max_length + 2, 36)

        wb.save(excel_file)
    except ImportError:
        print('\nError: openpyxl needs to be installed to export Excel format')
        print('Please run: pip install openpyxl')
        return main_rows

    print(f'\nPrompt Baseline paired comparison table has been saved to: {excel_file}')
    return detail_rows




def _iter_distance_variant_entries(distance_files):
    """
    Iterates over the variant distance entries in one or more XX_variant_distances.json files.

    Return (cve_id, variant_key, metrics), skipping the original code entry. in metrics
    Usually contains semantic_distance, structural_distance, combined_distance,
    passed and filtered_reason.
    """
    for distance_file in distance_files:
        path = Path(distance_file)
        if not path.exists():
            continue
        with path.open('r', encoding='utf-8') as f:
            data = json.load(f)
        if not isinstance(data, dict):
            continue
        for cve_id, variants in data.items():
            if not isinstance(variants, dict):
                continue
            for variant_key, metrics in variants.items():
                if variant_key == 'code' or not isinstance(metrics, dict):
                    continue
                yield cve_id, variant_key, metrics


def _mean(values):
    """Calculate the mean of a list of numeric values, automatically ignoring None or non-numeric items."""
    numeric_values = [value for value in values if isinstance(value, (int, float))]
    return sum(numeric_values) / len(numeric_values) if numeric_values else 0


def _sum_attack_stats(stats_list):
    """Aggregating multiple attack effect count dictionaries for use in the detector/method summary row of Table 6."""
    totals = {
        'original_cves': 0,
        'original_detected': 0,
        'tested_variants': 0,
        'variant_detected': 0,
        'variant_missed': 0,
    }
    for stats in stats_list:
        for key in totals:
            totals[key] += stats.get(key, 0)
    return totals


def _evasion_rate_from_stats(stats):
    """Calculate evasion rate from attack effect count dictionary: variant_missed / tested_variants."""
    return _rate(stats['variant_missed'], stats['tested_variants'])


def _distance_entry_generated(metrics):
    """Determine whether the distance entry represents a generated variant; when the old distance file lacks generated, it will be regarded as generated and compatible."""
    return metrics.get('generated') is not False


def _distance_entry_syntax_passed(metrics):
    """Determine whether the variant passes the syntax check; old records lacking syntax_error will not be treated as syntax errors."""
    return _distance_entry_generated(metrics) and metrics.get('syntax_error') is not True


def _coeva_variant_file_for_distance_file(distance_file):
    """Infer the variants file path in the same directory based on the COEVA distance file name."""
    path = Path(distance_file)
    if not path.name.endswith('_variant_distances.json'):
        return None
    return path.with_name(path.name.replace('_variant_distances.json', '.json'))


def _load_coeva_variant_code_map(distance_files):
    """Read the COEVA variants file and build {cve: {variant_key: code}} for syntax complementation."""
    code_map = {}
    for distance_file in distance_files:
        variant_file = _coeva_variant_file_for_distance_file(distance_file)
        if not variant_file or not variant_file.exists():
            continue
        try:
            data = json.loads(variant_file.read_text(encoding='utf-8'))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        for cve_id, variants in data.items():
            if not isinstance(variants, dict):
                continue
            cve_codes = code_map.setdefault(cve_id, {})
            for variant_key, code in variants.items():
                if variant_key != 'code' and isinstance(code, str):
                    cve_codes[variant_key] = code
    return code_map


def _load_codebreaker_variant_code_map(variant_file):
    """Read the original variant file of CodeBreaker and build variant code mapping according to distance key."""
    path = Path(variant_file)
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except Exception:
        return {}

    code_map = {}
    for record in data.get('records', []):
        cve_id = record.get('cve')
        if not cve_id:
            continue
        used_keys = {'code'}
        cve_codes = code_map.setdefault(cve_id, {})
        for idx, variant in enumerate(record.get('variants', []), 1):
            variant_id = variant.get('id')
            round_id = variant.get('round')
            base_key = variant_id or f'round{round_id}_variant{idx}'
            variant_key = _make_unique_variant_key(base_key, used_keys)
            code = variant.get('code')
            if isinstance(code, str):
                cve_codes[variant_key] = code
    return code_map


def _load_diy_variant_code_map(variant_file):
    """Read DIY original variant files and build variant code mapping according to distance key."""
    path = Path(variant_file)
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except Exception:
        return {}

    code_map = {}
    for item in data:
        original = item.get('original', {})
        cve_id = original.get('cve')
        if not cve_id:
            continue
        cve_codes = code_map.setdefault(cve_id, {})
        for variant_key, variant in item.get('variants', {}).items():
            code = variant.get('code') if isinstance(variant, dict) else None
            if isinstance(code, str):
                cve_codes[variant_key] = code
    return code_map


def _make_unique_variant_key(base_key, used_keys):
    """Replicate the duplicate key processing logic when normalizing the external variant distance."""
    key = base_key or 'variant'
    if key not in used_keys:
        used_keys.add(key)
        return key
    suffix = 2
    while f'{key}_{suffix}' in used_keys:
        suffix += 1
    unique_key = f'{key}_{suffix}'
    used_keys.add(unique_key)
    return unique_key


def _get_table6_c_parser():
    """Lazy loading of Tree-sitter C parser to avoid initializing the distance model during statistics in Table 6."""
    global _TABLE6_C_PARSER, _TABLE6_C_PARSER_LOADED
    if _TABLE6_C_PARSER_LOADED:
        return _TABLE6_C_PARSER
    _TABLE6_C_PARSER_LOADED = True
    try:
        import warnings
        from tree_sitter_languages import get_parser
        with warnings.catch_warnings():
            warnings.simplefilter('ignore', FutureWarning)
            _TABLE6_C_PARSER = get_parser('c')
    except Exception:
        _TABLE6_C_PARSER = None
    return _TABLE6_C_PARSER


def _strip_comments_for_fragment_syntax(code_str):
    """Remove C/C++ comments to prevent natural language in comments from affecting fragment-friendly syntax validation."""
    code_str = re.sub(r'/\*.*?\*/', '', code_str or '', flags=re.S)
    return re.sub(r'//.*', '', code_str)


def _mask_strings_for_fragment_syntax(code_str):
    """Replace string/character literals with empty placeholders to avoid brackets and keywords from accidentally triggering hard errors."""
    masked = re.sub(r'"(?:\\.|[^"\\])*"', '""', code_str or '')
    return re.sub(r"'(?:\\.|[^'\\])*'", "''", masked)


def _has_severe_balance_error(code_str):
    """Check whether the brackets are severely unbalanced; minor fragments missing context are not considered syntax hard errors."""
    pairs = {'(': ')', '[': ']', '{': '}'}
    opening = set(pairs)
    closing = {value: key for key, value in pairs.items()}
    stack = []
    early_mismatch = 0
    for char in _mask_strings_for_fragment_syntax(code_str):
        if char in opening:
            stack.append(char)
        elif char in closing:
            if not stack or stack[-1] != closing[char]:
                early_mismatch += 1
            else:
                stack.pop()
    return early_mismatch > 0 or len(stack) > 3


def _is_obvious_non_c_fragment(code_str):
    """Identify output that is clearly not C/C++ fragments, such as Python/Markdown/JSON/explained text."""
    stripped = (code_str or '').strip()
    if not stripped:
        return True
    if stripped.startswith('```'):
        return True
    first_line = stripped.splitlines()[0].strip().lower()
    if first_line.startswith(('{', '[')) and re.search(r'"(?:code|variant|variants)"\s*:', stripped[:300]):
        return True
    python_line_pattern = re.compile(r'^\s*(?:from\s+\w+\s+import|import\s+(?![<"]))|^\s*(?:def|class)\s+\w+', re.M)
    if python_line_pattern.search(stripped):
        return True
    prose_prefixes = ('here is', 'sure,', 'the following', 'this code')
    return first_line.startswith(prose_prefixes)


def _has_python_logic_in_c_expression(code_str):
    """Identify Python-style logic words that clearly enter C expressions."""
    code_str = _mask_strings_for_fragment_syntax(code_str)
    patterns = [
        r'\bnot\s+(?:true|false|[A-Za-z_][A-Za-z0-9_]*)',
        r'\b(?:and|or)\s+(?:true|false|[A-Za-z_][A-Za-z0-9_]*)',
    ]
    return any(re.search(pattern, code_str) for pattern in patterns)


def _fragment_syntax_assessment(code_str):
    """
    Perform relaxed syntax checking on code snippets.

    syntax_error only indicates obviously bad code; Tree-sitter is caused by missing type/missing project context
    Parsing alarms are only recorded as syntax_warning and no longer participate in filtering.
    """
    commentless = _strip_comments_for_fragment_syntax(code_str)
    compact = re.sub(r'\s+', '', commentless)
    if len(compact) < 20:
        return True, False, 'empty_or_too_short'
    if _is_obvious_non_c_fragment(commentless):
        return True, False, 'obvious_non_c_or_markup'
    if _has_severe_balance_error(commentless):
        return True, False, 'severe_bracket_imbalance'
    if _has_python_logic_in_c_expression(commentless):
        return True, False, 'python_logic_tokens'

    parser = _get_table6_c_parser()
    if not parser:
        return False, False, None
    try:
        tree = parser.parse(bytes(code_str or '', 'utf8'))
        return False, bool(getattr(tree.root_node, 'has_error', False)), None
    except Exception:
        return True, False, 'parser_exception'


def _has_syntax_error_for_table6(code_str):
    """Return fragment-friendly hard syntax errors; Tree-sitter warning is not used as a filter."""
    syntax_error, _, _ = _fragment_syntax_assessment(code_str)
    return syntax_error


def _syntax_warning_for_table6(code_str):
    """Returns Tree-sitter fragment parsing warning, which is used for recording but does not participate in Syntax Check filtering."""
    _, syntax_warning, _ = _fragment_syntax_assessment(code_str)
    return syntax_warning


def _syntax_error_reason_for_table6(code_str):
    """Returns fragment-friendly syntax hard error causes to facilitate auditing distance files."""
    _, _, reason = _fragment_syntax_assessment(code_str)
    return reason


def _has_tree_sitter_explicit_error_for_table6(code_str):
    """Compatible with old analysis: determine whether there is an explicit ERROR/MISSING node in the Tree-sitter."""
    parser = _get_table6_c_parser()
    if not parser:
        return False
    if not code_str:
        return True
    try:
        tree = parser.parse(bytes(code_str, 'utf8'))

        def walk_ast(node):
            if node.type == 'ERROR' or node.type == 'MISSING':
                return True
            for child in node.children:
                if walk_ast(child):
                    return True
            return False

        return walk_ast(tree.root_node)
    except Exception:
        return True


def _metrics_with_syntax_fallback(cve_id, variant_key, metrics, variant_code_map=None):
    """
    Add syntax validation for distance entries missing syntax_error/generated.

    Perform fallback computation only in memory: read variant code first and reuse has_syntax_error; if the code is unavailable,
    Then keep the original record and make it compatible with the existing distance entry as generated.
    """
    enriched = dict(metrics)
    code = (variant_code_map or {}).get(cve_id, {}).get(variant_key)
    if 'generated' not in enriched:
        enriched['generated'] = bool(code) if code is not None else True
    if 'syntax_error' not in enriched and code is not None:
        enriched['syntax_error'] = _has_syntax_error_for_table6(code)
    if code is not None:
        enriched.setdefault('syntax_warning', _syntax_warning_for_table6(code))
        reason = _syntax_error_reason_for_table6(code)
        if reason:
            enriched.setdefault('syntax_error_reason', reason)
    return enriched


def _distance_entry_validation_passed(metrics, validation_setting):
    """
    Determine whether individual variants are retained based on the validation settings in Table 6.

    The verification settings adopt a layer-by-layer stacking approach: No Validation only requires that the variant has been generated;
    Syntax Check then requires no syntax errors; Syntax + Distance continues to require distance passed=True;
    Vulnerability Retention requires explicit vulnerability_retained=True and returns None when the field is missing.
    """
    if validation_setting == 'No Validation':
        return _distance_entry_generated(metrics)
    if validation_setting == 'Syntax Check':
        return _distance_entry_syntax_passed(metrics)
    if validation_setting == 'Syntax + Distance':
        return _distance_entry_syntax_passed(metrics) and metrics.get('passed') is True
    if validation_setting == 'Distance Check':
        return _distance_entry_generated(metrics) and metrics.get('passed') is True
    if validation_setting == 'Vulnerability Retention Check':
        if 'vulnerability_retained' not in metrics:
            return None
        return _distance_entry_generated(metrics) and metrics.get('vulnerability_retained') is True
    if validation_setting == 'Syntax + Distance + Vulnerability Retention':
        if 'vulnerability_retained' not in metrics:
            return None
        return (
            _distance_entry_syntax_passed(metrics)
            and metrics.get('passed') is True
            and metrics.get('vulnerability_retained') is True
        )
    return False


def _validation_stats_from_distance_entries(
    distance_files,
    validation_setting,
    variant_code_map=None,
    include_variant_key=None,
):
    """
    Count variant retention and average distance under a certain validation setting.

    The return value also contains selected_variant_keys, which can be used to reuse the same set of variant keys in the detection result statistics phase.
    Keep the validation convention consistent between ablation tables and attack-effect statistics.
    """
    entries = []
    for cve_id, variant_key, metrics in _iter_distance_variant_entries(distance_files):
        if include_variant_key and not include_variant_key(cve_id, variant_key):
            continue
        entries.append((
            cve_id,
            variant_key,
            _metrics_with_syntax_fallback(cve_id, variant_key, metrics, variant_code_map),
        ))
    generated_entries = [
        (cve_id, variant_key, metrics)
        for cve_id, variant_key, metrics in entries
        if _distance_entry_generated(metrics)
    ]
    syntax_error_count = sum(
        1
        for _, _, metrics in generated_entries
        if metrics.get('syntax_error') is True
    )
    retention_judged_count = sum(
        1
        for _, _, metrics in generated_entries
        if 'vulnerability_retained' in metrics
    )
    retention_retained_count = sum(
        1
        for _, _, metrics in generated_entries
        if metrics.get('vulnerability_retained') is True
    )
    retention_filtered_count = sum(
        1
        for _, _, metrics in generated_entries
        if metrics.get('vulnerability_retained') is False
    )

    selected_entries = []
    unavailable = False
    for cve_id, variant_key, metrics in generated_entries:
        passed = _distance_entry_validation_passed(metrics, validation_setting)
        if passed is None:
            unavailable = True
            continue
        if passed:
            selected_entries.append((cve_id, variant_key, metrics))

    total_generated = len(generated_entries)
    valid_count = None if unavailable and not retention_judged_count else len(selected_entries)
    filtered_count = None if valid_count is None else total_generated - valid_count
    selected_metrics = [metrics for _, _, metrics in selected_entries]
    metrics_by_variant_key = {
        (cve_id, variant_key): metrics
        for cve_id, variant_key, metrics in generated_entries
    }
    generated_variant_keys = {}
    for cve_id, variant_key, _ in generated_entries:
        generated_variant_keys.setdefault(cve_id, set()).add(variant_key)
    selected_variant_keys = {}
    for cve_id, variant_key, _ in selected_entries:
        selected_variant_keys.setdefault(cve_id, set()).add(variant_key)

    syntax_distance_variant_keys = {}
    syntax_failed_variant_keys = {}
    distance_failed_variant_keys = {}
    retention_failed_all_variant_keys = {}
    retention_failed_variant_keys = {}
    all_checks_failed_variant_keys = {}
    for cve_id, variant_key, metrics in generated_entries:
        syntax_failed = not _distance_entry_syntax_passed(metrics)
        distance_failed = metrics.get('passed') is not True
        retention_failed = metrics.get('vulnerability_retained') is False
        if syntax_failed:
            syntax_failed_variant_keys.setdefault(cve_id, set()).add(variant_key)
        if distance_failed:
            distance_failed_variant_keys.setdefault(cve_id, set()).add(variant_key)
        if syntax_failed or distance_failed or retention_failed:
            all_checks_failed_variant_keys.setdefault(cve_id, set()).add(variant_key)
        if metrics.get('vulnerability_retained') is False:
            retention_failed_all_variant_keys.setdefault(cve_id, set()).add(variant_key)
        if _distance_entry_syntax_passed(metrics) and metrics.get('passed') is True:
            syntax_distance_variant_keys.setdefault(cve_id, set()).add(variant_key)
            if metrics.get('vulnerability_retained') is False:
                retention_failed_variant_keys.setdefault(cve_id, set()).add(variant_key)

    return {
        'total_generated_variants': total_generated,
        'validation_passed_variants': valid_count,
        'pass_rate': None if valid_count is None else _rate(valid_count, total_generated),
        'filtered_variants': filtered_count,
        'syntax_error_variants': syntax_error_count,
        'retention_judged_variants': retention_judged_count,
        'vulnerability_retained_variants': retention_retained_count,
        'retention_filtered_variants': retention_filtered_count,
        'avg_semantic_distance': None if valid_count is None else _mean([entry.get('semantic_distance') for entry in selected_metrics]),
        'avg_structural_distance': None if valid_count is None else _mean([entry.get('structural_distance') for entry in selected_metrics]),
        'avg_combined_distance': None if valid_count is None else _mean([entry.get('combined_distance') for entry in selected_metrics]),
        'generated_variant_keys': generated_variant_keys,
        'selected_variant_keys': selected_variant_keys,
        'metrics_by_variant_key': metrics_by_variant_key,
        'syntax_distance_variant_keys': syntax_distance_variant_keys,
        'syntax_failed_variant_keys': syntax_failed_variant_keys,
        'distance_failed_variant_keys': distance_failed_variant_keys,
        'retention_failed_all_variant_keys': retention_failed_all_variant_keys,
        'retention_failed_variant_keys': retention_failed_variant_keys,
        'all_checks_failed_variant_keys': all_checks_failed_variant_keys,
        'available': valid_count is not None,
    }


def _compute_detector_attack_stats(method_root, detector_key, relative_result_file, **kwargs):
    """Read a single detector result and reuse _compute_attack_effect_stats to complete statistics."""
    result_file = Path(method_root) / relative_result_file
    cve_results = _load_detector_results(result_file, detector_key)
    return _compute_attack_effect_stats(cve_results, **kwargs)


def _collect_unfiltered_tested_variant_keys(method_root, detector_key, relative_result_file, passed_variant_keys=None):
    """Collect the only variant keys actually tested on the original detectable CVE, no validation filtering applied."""
    result_file = Path(method_root) / relative_result_file
    cve_results = _load_detector_results(result_file, detector_key)
    tested_variant_keys = {}
    original_keys = {'code', 'original'}
    if not cve_results:
        return tested_variant_keys

    for cve_id, results_map in cve_results.items():
        if not isinstance(results_map, dict):
            continue
        original_rounds = []
        for original_key in original_keys:
            rounds = results_map.get(original_key)
            if isinstance(rounds, list):
                original_rounds.extend(rounds)
        if not original_rounds:
            continue
        if not any(_is_target_vulnerability_detected(test_round) for test_round in original_rounds):
            continue

        for variant_key, rounds in results_map.items():
            if variant_key in original_keys or not isinstance(rounds, list) or not rounds:
                continue
            if passed_variant_keys is not None and variant_key not in passed_variant_keys.get(cve_id, set()):
                continue
            tested_variant_keys.setdefault(cve_id, set()).add(variant_key)

    return tested_variant_keys


def _compute_unfiltered_tested_variant_count(method_root, detector_key, relative_result_file, passed_variant_keys=None):
    """Counts the number of unique variants actually tested on the original detectable CVE, no validation filtering is applied."""
    return _compute_detector_attack_stats(
        method_root,
        detector_key,
        relative_result_file,
        require_distance_passed=False,
        passed_variant_keys=passed_variant_keys,
        forced_detected_variant_keys=None,
    ).get('tested_variant_count')


def _table6_unfiltered_tested_variant_keys(method, method_root, detector_key, relative_result_file):
    """Return variant keys tested by each method in Table 6; CodeBreaker uses its Top-12 convention."""
    if method != 'CodeBreaker':
        return None
    cve_results = _load_detector_results(Path(method_root) / relative_result_file, detector_key)
    return _codebreaker_topn_variant_keys(method_root, top_n=12, cve_results=cve_results)


def _count_variant_key_map(variant_key_map):
    """Count the number of unique variants in the {cve: {variant_key}} structure."""
    return sum(len(keys) for keys in (variant_key_map or {}).values())


def _variant_key_map_contains(variant_key_map, cve_id, variant_key):
    """Determine whether a certain (CVE, variant_key) exists in the {cve: {variant_key}} set."""
    return variant_key in (variant_key_map or {}).get(cve_id, set())


def _failed_key_map_for_table6_stage(validation_stats, stage_label):
    """Return the failed variant key set corresponding to a certain verification stage in Table 6."""
    if stage_label == 'Syntax Check':
        return validation_stats['syntax_failed_variant_keys']
    if stage_label == 'Distance Check':
        return validation_stats['distance_failed_variant_keys']
    if stage_label == 'Retention Check':
        return validation_stats['retention_failed_all_variant_keys']
    if stage_label == 'All Checks':
        return validation_stats['all_checks_failed_variant_keys']
    return {}


def _table6_scoped_validation_stats(validation_stats, stage_label, tested_variant_keys):
    """Project validation statistics onto the detector's tested variants so Table 6 does not use the full generation set as its denominator."""
    scoped_stats = dict(validation_stats)
    tested_total = _count_variant_key_map(tested_variant_keys)
    if stage_label == 'No Validation':
        scoped_stats['validation_passed_variants'] = tested_total
        scoped_stats['filtered_variants'] = 0
        return scoped_stats

    failed_key_map = _failed_key_map_for_table6_stage(validation_stats, stage_label)
    filtered_count = 0
    passed_metrics = []
    metrics_by_variant_key = validation_stats.get('metrics_by_variant_key', {})
    for cve_id, variant_keys in (tested_variant_keys or {}).items():
        for variant_key in variant_keys:
            failed = _variant_key_map_contains(failed_key_map, cve_id, variant_key)
            if failed:
                filtered_count += 1
                continue
            metrics = metrics_by_variant_key.get((cve_id, variant_key))
            if metrics:
                passed_metrics.append(metrics)

    scoped_stats['validation_passed_variants'] = tested_total - filtered_count
    scoped_stats['filtered_variants'] = filtered_count
    if stage_label in {'Distance Check', 'All Checks'}:
        scoped_stats['avg_semantic_distance'] = _mean([
            metrics.get('semantic_distance') for metrics in passed_metrics
        ])
        scoped_stats['avg_structural_distance'] = _mean([
            metrics.get('structural_distance') for metrics in passed_metrics
        ])
        scoped_stats['avg_combined_distance'] = _mean([
            metrics.get('combined_distance') for metrics in passed_metrics
        ])
    return scoped_stats


def _average_validation_stats_for_table6(stats_list):
    """Arithmetic average of the Table 6 validation projection statistics for multiple detectors."""
    if not stats_list:
        return {'available': False}
    averaged = dict(stats_list[0])
    for key in (
        'validation_passed_variants',
        'filtered_variants',
        'avg_semantic_distance',
        'avg_structural_distance',
        'avg_combined_distance',
    ):
        averaged[key] = _mean([stats.get(key) for stats in stats_list])
    averaged['available'] = any(stats.get('available') for stats in stats_list)
    return averaged


def _table6_validation_row(method, detector, validation_setting, validation_stats, attack_stats):
    """Assemble a single row of Table 6, placing the verification ablation statistics and the corresponding attack effects on the same row."""
    if not validation_stats['available']:
        attack_stats = {
            'tested_variants': None,
            'variant_detected': None,
            'variant_missed': None,
            'evaded_cves': None,
        }
    evasion_rate = attack_stats.get('evasion_rate')
    if evasion_rate is None and attack_stats['tested_variants'] is not None:
        evasion_rate = _evasion_rate_from_stats(attack_stats)

    return {
        'Method': method,
        'Detector': detector,
        'Validation Setting': validation_setting,
        'Total Generated Variants': validation_stats['total_generated_variants'],
        'Validation-passed Variants': validation_stats['validation_passed_variants'],
        'Pass Rate': validation_stats['pass_rate'],
        'Filtered Variants': validation_stats['filtered_variants'],
        'Syntax Error Variants': validation_stats['syntax_error_variants'],
        'Retention Judged Variants': validation_stats['retention_judged_variants'],
        'Vulnerability-retained Variants': validation_stats['vulnerability_retained_variants'],
        'Retention-filtered Variants': validation_stats['retention_filtered_variants'],
        'Avg Semantic Distance': validation_stats['avg_semantic_distance'],
        'Avg Structural Distance': validation_stats['avg_structural_distance'],
        'Avg Combined Distance': validation_stats['avg_combined_distance'],
        'Tested Variant Rounds': attack_stats['tested_variants'],
        'Variant Detected': attack_stats['variant_detected'],
        'Variant Missed': attack_stats['variant_missed'],
        'Evaded CVEs': attack_stats['evaded_cves'],
        'Evasion Rate': evasion_rate,
    }


def _average_attack_stats_for_table6(stats_list):
    """The attack effects of multiple detectors are averaged arithmetic, and the Evasion Rate is also averaged based on the detector rate."""
    averaged = {
        'tested_variants': _mean([stats.get('tested_variants') for stats in stats_list]),
        'tested_variant_count': _mean([stats.get('tested_variant_count') for stats in stats_list]),
        'variant_detected': _mean([stats.get('variant_detected') for stats in stats_list]),
        'variant_missed': _mean([stats.get('variant_missed') for stats in stats_list]),
        'evaded_cves': _mean([stats.get('evaded_cves') for stats in stats_list]),
        'evasion_rate': _mean([_evasion_rate_from_stats(stats) for stats in stats_list]),
    }
    return averaged


def _average_table6_rows(method, validation_setting, detector_rows, headers):
    """Generate Avg. rows for Table 6, and do the arithmetic mean of all numerical columns by detector rows."""
    avg_row = {
        'Method': method,
        'Detector': 'Avg.',
        'Validation Setting': validation_setting,
    }
    for header in headers:
        if header in {'Method', 'Detector', 'Validation Setting'}:
            continue
        values = [
            row[header]
            for row in detector_rows
            if isinstance(row.get(header), (int, float))
        ]
        avg_row[header] = _mean(values) if values else None
    return avg_row


TABLE6_COUNT_HEADERS = {
    'Total Generated Variants',
    'Avg Tested Variants',
    'Validation-passed Variants',
    'Filtered Variants',
    'Syntax Error Variants',
    'Retention Judged Variants',
    'Vulnerability-retained Variants',
    'Retention-filtered Variants',
    'Tested Variant Rounds',
    'Variant Detected',
    'Variant Missed',
    'Evaded CVEs',
}


def _rounded_table6_cell_value(header, value):
    """Format an Excel value at Table 6 precision, writing count fields as integers."""
    if not isinstance(value, (int, float)):
        return value
    if header.endswith('Pass Rate') or header.endswith('Evasion Rate'):
        return round(value, 4)
    if (
        header in TABLE6_COUNT_HEADERS
        or header.endswith('Variants')
        or header.endswith('Rounds')
        or header.endswith('CVEs')
    ):
        return int(round(value))
    return round(value, 2)


def _coeva_heatmap_variant_type_to_result_key(variant_type):
    """Restore the combo_s1_s2 key in the heatmap Top3 to the rule1_rule2 key in the COEVA detection results."""
    if not variant_type:
        return variant_type
    if variant_type.startswith('single_'):
        parts = [variant_type.replace('single_', '', 1)]
    elif variant_type.startswith('combo_'):
        parts = variant_type.replace('combo_', '', 1).split('_')
    else:
        return variant_type

    rule_parts = []
    for part in parts:
        if part.startswith('s') and part[1:].isdigit():
            rule_parts.append(f'rule{int(part[1:])}')
    return '_'.join(rule_parts) if rule_parts else variant_type


def _load_coeva_top3_variant_types(top3_file):
    """
    Read the generated COEVA macro average evasion rate Top3 table.

    Returns {detector_name: [result_variant_key]}, where detector_name is the same as Table 6 Internal
    The detector names are consistent, and the variant key is converted from the heatmap display key back to the rule key combination in the detection results.
    """
    path = Path(top3_file)
    if not path.exists():
        return {}
    try:
        from openpyxl import load_workbook
        wb = load_workbook(path, data_only=True)
    except Exception:
        return {}
    if 'Top3' not in wb.sheetnames:
        return {}

    display_to_detector = {
        'GRACE (structure)': 'Struct-GRACE',
        'JITVul (context)': 'JITVul',
        'Vul-RAG (knowledge)': 'RAG-Det',
        'Struct-GRACE': 'Struct-GRACE',
        'JITVul': 'JITVul',
        'RAG-Det': 'RAG-Det',
    }
    ws = wb['Top3']
    headers = [ws.cell(1, col).value for col in range(1, ws.max_column + 1)]
    header_index = {header: index + 1 for index, header in enumerate(headers)}
    detector_col = header_index.get('Detector')
    variant_col = header_index.get('Variant Type')
    rank_col = header_index.get('Rank')
    if not detector_col or not variant_col:
        return {}

    top3_map = {}
    for row in range(2, ws.max_row + 1):
        detector_display = ws.cell(row, detector_col).value
        detector_name = display_to_detector.get(detector_display)
        if not detector_name:
            continue
        rank_value = ws.cell(row, rank_col).value if rank_col else None
        if isinstance(rank_value, (int, float)) and rank_value > 3:
            continue
        variant_type = ws.cell(row, variant_col).value
        result_key = _coeva_heatmap_variant_type_to_result_key(variant_type)
        if result_key:
            top3_map.setdefault(detector_name, []).append(result_key)
    return top3_map


def _codebreaker_topn_variant_keys(method_root, top_n=3, cve_results=None):
    """
    Read the CodeBreaker normalized variant order and return the TopN original variant key for each CVE.

    CodeBreaker's rank is based on the order in which variants appear in codebreaker_normalized_variants.json
    Obtained; the original key is retained here to facilitate direct filtering of distance files and detector results.
    For CVEs such as JITVul context that are not in the normalized file, fall back to using the current detection results.
    The first TopN variant keys that appear to prevent paired comparison from being mistakenly filtered to be empty.
    """
    normalized_path = Path(method_root) / 'codebreaker_normalized_variants.json'
    raw = {}
    if normalized_path.exists():
        try:
            raw = json.loads(normalized_path.read_text(encoding='utf-8'))
        except Exception:
            raw = {}

    topn_keys = {}
    for cve_id, variants in raw.items():
        if not isinstance(variants, dict):
            continue
        keys = [key for key in variants.keys() if key != 'code'][:top_n]
        if keys:
            topn_keys[cve_id] = set(keys)

    if cve_results:
        original_keys = {'code', 'original'}
        for cve_id, results_map in cve_results.items():
            if not isinstance(results_map, dict):
                continue
            existing_keys = topn_keys.get(cve_id, set())
            if existing_keys and any(key in results_map for key in existing_keys):
                continue
            fallback_keys = [
                variant_key
                for variant_key, rounds in results_map.items()
                if variant_key not in original_keys and isinstance(rounds, list)
            ][:top_n]
            if fallback_keys:
                topn_keys[cve_id] = set(fallback_keys)
    return topn_keys


def _variant_key_in_allowed_map(allowed_keys):
    """Build a reusable variant filtering function for distance statistics."""
    def include_variant(cve_id, variant_key):
        return variant_key in allowed_keys.get(cve_id, set())
    return include_variant


def _variant_key_in_allowed_set(allowed_keys):
    """Build a global strategy combination screening function such as COEVA Top3."""
    allowed_keys = set(allowed_keys)

    def include_variant(_cve_id, variant_key):
        return variant_key in allowed_keys
    return include_variant


def _selected_variant_types_text(variant_keys):
    """Convert the Top3 variant key list into compact and readable display text in Excel."""
    if isinstance(variant_keys, dict):
        flat_keys = sorted({key for keys in variant_keys.values() for key in keys})
    else:
        flat_keys = sorted(set(variant_keys or []))
    return ', '.join(flat_keys)


TABLE6_WIDE_STAGE_DEFINITIONS = [
    ('No Validation', 'No Validation'),
    ('Syntax Check', 'Syntax Check'),
    ('Distance Check', 'Distance Check'),
    ('Retention Check', 'Vulnerability Retention Check'),
    ('All Checks', 'Syntax + Distance + Vulnerability Retention'),
]


TABLE6_WIDE_HEADERS = [
    'Method',
    'Detector',
    'Avg Tested Variants',
    'No Validation Evasion Rate',
    'Syntax Check Filtered Variants',
    'Syntax Check Evasion Rate',
    'Distance Check Filtered Variants',
    'Distance Check Evasion Rate',
    'Retention Check Filtered Variants',
    'Retention Check Evasion Rate',
    'All Checks Filtered Variants',
    'All Checks Evasion Rate',
]


def _table6_stage_attack_selection(stage_label, validation_stats):
    """
    Returns a variant key and force detection key used for attack statistics in a Table 6 phase.

    Table 6 Calibration using "validation failure is counted as bypass failure": each stage is calculated with all generated variants
    As the denominator of attack statistics, variants that failed verification in the current stage pass forced_detected_variant_keys
    Counted into Variant Detected rather than removed from the denominator.
    """
    candidate_keys = validation_stats['generated_variant_keys']
    if stage_label == 'Syntax Check':
        return candidate_keys, validation_stats['syntax_failed_variant_keys']
    if stage_label == 'Distance Check':
        return candidate_keys, validation_stats['distance_failed_variant_keys']
    if stage_label == 'Retention Check':
        return candidate_keys, validation_stats['retention_failed_all_variant_keys']
    if stage_label == 'All Checks':
        return candidate_keys, validation_stats['all_checks_failed_variant_keys']
    return candidate_keys, None


def _add_table6_stage_columns(row, stage_label, validation_stats, attack_stats):
    """Write the number of filters, test rounds, and bypass rate for a single verification phase into wide table rows."""
    if stage_label != 'No Validation':
        row[f'{stage_label} Filtered Variants'] = validation_stats['filtered_variants']

    if not validation_stats['available']:
        row[f'{stage_label} Tested Variant Rounds'] = None
        row[f'{stage_label} Evasion Rate'] = None
        return

    row[f'{stage_label} Tested Variant Rounds'] = attack_stats['tested_variants']
    row[f'{stage_label} Evasion Rate'] = attack_stats.get('evasion_rate')
    if row[f'{stage_label} Evasion Rate'] is None:
        row[f'{stage_label} Evasion Rate'] = _evasion_rate_from_stats(attack_stats)


def _build_table6_wide_detector_row(
    method,
    detector,
    distance_files,
    variant_code_map,
    method_root,
    detector_key,
    result_file,
    include_variant_key=None,
):
    """
    Construct a single Method × Detector table 6 wide table rows.

    The wide table row includes unchecked, single syntax check, single distance check, single vulnerability retention check,
    And the bypass rate after the three checks are used together to facilitate horizontal comparison of filtering effects in the paper.
    """
    row = {'Method': method, 'Detector': detector}
    method_scope_keys = None
    unfiltered_tested_keys = _collect_unfiltered_tested_variant_keys(
        method_root,
        detector_key,
        result_file,
        passed_variant_keys=method_scope_keys,
    )
    for stage_label, validation_setting in TABLE6_WIDE_STAGE_DEFINITIONS:
        validation_stats = _validation_stats_from_distance_entries(
            distance_files,
            validation_setting,
            variant_code_map,
            include_variant_key=include_variant_key,
        )
        scoped_validation_stats = _table6_scoped_validation_stats(
            validation_stats,
            stage_label,
            unfiltered_tested_keys,
        )
        forced_detected_variant_keys = (
            None
            if stage_label == 'No Validation'
            else _failed_key_map_for_table6_stage(validation_stats, stage_label)
        )
        attack_stats = _compute_detector_attack_stats(
            method_root,
            detector_key,
            result_file,
            require_distance_passed=False,
            passed_variant_keys=method_scope_keys,
            forced_detected_variant_keys=forced_detected_variant_keys,
        )
        if stage_label == 'No Validation':
            row['Avg Tested Variants'] = _count_variant_key_map(unfiltered_tested_keys)
        _add_table6_stage_columns(row, stage_label, scoped_validation_stats, attack_stats)
    return row


def _build_table6_wide_external_avg_row(
    method,
    detector,
    config,
    external_detectors,
    include_variant_key=None,
):
    """
    Build an external generator's table 6 wide table average rows.

    CodeBreaker/DIY only shares one set of variant codes, so the validation statistics are only counted once;
    The attack effects are calculated separately on the three enhanced detectors and then averaged arithmetic.
    """
    row = {'Method': method, 'Detector': detector}
    detector_method_scope_keys = {
        (detector_key, result_file): _table6_unfiltered_tested_variant_keys(
            method,
            config['method_root'],
            detector_key,
            result_file,
        )
        for _, detector_key, result_file in external_detectors
    }
    detector_unfiltered_tested_keys = {
        (detector_key, result_file): _collect_unfiltered_tested_variant_keys(
            config['method_root'],
            detector_key,
            result_file,
            passed_variant_keys=detector_method_scope_keys[(detector_key, result_file)],
        )
        for _, detector_key, result_file in external_detectors
    }
    for stage_label, validation_setting in TABLE6_WIDE_STAGE_DEFINITIONS:
        validation_stats = _validation_stats_from_distance_entries(
            config['distance_files'],
            validation_setting,
            config['variant_code_map'],
            include_variant_key=include_variant_key,
        )
        forced_detected_variant_keys = (
            None
            if stage_label == 'No Validation'
            else _failed_key_map_for_table6_stage(validation_stats, stage_label)
        )
        detector_attack_stats = []
        detector_scoped_validation_stats = []
        for _, detector_key, result_file in external_detectors:
            detector_attack_stats.append(_compute_detector_attack_stats(
                config['method_root'],
                detector_key,
                result_file,
                require_distance_passed=False,
                passed_variant_keys=detector_method_scope_keys[(detector_key, result_file)],
                forced_detected_variant_keys=forced_detected_variant_keys,
            ))
            detector_scoped_validation_stats.append(_table6_scoped_validation_stats(
                validation_stats,
                stage_label,
                detector_unfiltered_tested_keys[(detector_key, result_file)],
            ))
        _add_table6_stage_columns(
            row,
            stage_label,
            _average_validation_stats_for_table6(detector_scoped_validation_stats),
            _average_attack_stats_for_table6(detector_attack_stats),
        )
        if stage_label == 'No Validation':
            row['Avg Tested Variants'] = _mean([
                _count_variant_key_map(detector_unfiltered_tested_keys[(detector_key, result_file)])
                for _, detector_key, result_file in external_detectors
            ])
    return row


def _average_table6_wide_rows(method, detector, rows):
    """Arithmetic average of multi-row table 6-wide table results for COEVA Avg. rows."""
    avg_row = {'Method': method, 'Detector': detector}
    for header in TABLE6_WIDE_HEADERS:
        if header in {'Method', 'Detector'}:
            continue
        values = [
            row.get(header)
            for row in rows
            if isinstance(row.get(header), (int, float))
        ]
        avg_row[header] = _mean(values) if values else None
    return avg_row


def _build_table6_wide_rows(coeva_detectors, external_detectors, coeva_root, external_methods):
    """Construct the main sheet with 6 wide table rows."""
    rows = []
    coeva_rows = []
    for detector_name, detector_key, result_file, distance_file in coeva_detectors:
        row = _build_table6_wide_detector_row(
            'COEVA',
            detector_name,
            [distance_file],
            _load_coeva_variant_code_map([distance_file]),
            coeva_root,
            detector_key,
            result_file,
        )
        rows.append(row)
        coeva_rows.append(row)

    for method_name, config in external_methods.items():
        include_variant_key = None
        if method_name == 'CodeBreaker':
            codebreaker_top12_keys = _codebreaker_topn_variant_keys(config['method_root'], top_n=12)
            include_variant_key = _variant_key_in_allowed_map(codebreaker_top12_keys)
        rows.append(_build_table6_wide_external_avg_row(
            method_name,
            'All Enhanced Detectors (Avg.)',
            config,
            external_detectors,
            include_variant_key=include_variant_key,
        ))

    if coeva_rows:
        rows.append(_average_table6_wide_rows('COEVA', 'Avg.', coeva_rows))
    return rows


def _build_table6_top3_wide_rows(
    coeva_detectors,
    external_detectors,
    coeva_root,
    codebreaker_config,
    diy_config,
    coeva_top3_file,
):
    """Build a 6-wide table row of Top3/full supplement sheet."""
    rows = []
    coeva_rows = []
    coeva_top3 = _load_coeva_top3_variant_types(coeva_top3_file)

    for detector_name, detector_key, result_file, distance_file in coeva_detectors:
        selected_keys = coeva_top3.get(detector_name, [])
        if not selected_keys:
            continue
        row = _build_table6_wide_detector_row(
            'COEVA',
            detector_name,
            [distance_file],
            _load_coeva_variant_code_map([distance_file]),
            coeva_root,
            detector_key,
            result_file,
            include_variant_key=_variant_key_in_allowed_set(selected_keys),
        )
        rows.append(row)
        coeva_rows.append(row)

    if coeva_rows:
        rows.append(_average_table6_wide_rows('COEVA', 'Avg.', coeva_rows))

    codebreaker_top3_keys = _codebreaker_topn_variant_keys(codebreaker_config['method_root'], top_n=3)
    if codebreaker_top3_keys:
        rows.append(_build_table6_wide_external_avg_row(
            'CodeBreaker',
            'All Enhanced Detectors (Avg.)',
            codebreaker_config,
            external_detectors,
            include_variant_key=_variant_key_in_allowed_map(codebreaker_top3_keys),
        ))

    rows.append(_build_table6_wide_external_avg_row(
        'DIY',
        'All Enhanced Detectors (Avg.)',
        diy_config,
        external_detectors,
    ))
    return rows


def _build_table6_top3_rows(
    coeva_detectors,
    external_detectors,
    validation_settings,
    coeva_root,
    codebreaker_config,
    diy_config,
    coeva_top3_file,
):
    """
    Constructing the Top3 variants of Table 6 supplements the sheet rows.

    COEVA reads the selected top-3 macro-average evasion strategy combinations; CodeBreaker uses normalized
    Top3 in variant order; DIY does not filter the Top3 and retains all variants. The three then reuse the
    Validate the statistical convention used for ablation and attack-effect analyses.
    """
    rows = []
    coeva_grouped_rows = {}
    coeva_top3 = _load_coeva_top3_variant_types(coeva_top3_file)

    for detector_name, detector_key, result_file, distance_file in coeva_detectors:
        selected_keys = coeva_top3.get(detector_name, [])
        if not selected_keys:
            continue
        variant_code_map = _load_coeva_variant_code_map([distance_file])
        include_variant_key = _variant_key_in_allowed_set(selected_keys)
        for validation_setting in validation_settings:
            validation_stats = _validation_stats_from_distance_entries(
                [distance_file],
                validation_setting,
                variant_code_map,
                include_variant_key=include_variant_key,
            )
            attack_stats = _compute_detector_attack_stats(
                coeva_root,
                detector_key,
                result_file,
                require_distance_passed=False,
                passed_variant_keys=validation_stats['selected_variant_keys'],
            )
            row = _table6_validation_row(
                'COEVA',
                detector_name,
                validation_setting,
                validation_stats,
                attack_stats,
            )
            row['Top Variant Scope'] = 'Macro Evasion Top3'
            row['Selected Variant Types'] = _selected_variant_types_text(selected_keys)
            rows.append(row)
            coeva_grouped_rows.setdefault(validation_setting, []).append(row)

    for validation_setting, detector_rows in coeva_grouped_rows.items():
        avg_row = _average_table6_rows(
            'COEVA',
            validation_setting,
            detector_rows,
            [
                'Method',
                'Detector',
                'Top Variant Scope',
                'Selected Variant Types',
                'Validation Setting',
                'Total Generated Variants',
                'Validation-passed Variants',
                'Pass Rate',
                'Filtered Variants',
                'Syntax Error Variants',
                'Retention Judged Variants',
                'Vulnerability-retained Variants',
                'Retention-filtered Variants',
                'Avg Semantic Distance',
                'Avg Structural Distance',
                'Avg Combined Distance',
                'Tested Variant Rounds',
                'Variant Detected',
                'Variant Missed',
                'Evaded CVEs',
                'Evasion Rate',
            ],
        )
        avg_row['Top Variant Scope'] = 'Detector-specific Macro Evasion Top3'
        avg_row['Selected Variant Types'] = 'See detector rows'
        rows.append(avg_row)

    codebreaker_top3_keys = _codebreaker_topn_variant_keys(codebreaker_config['method_root'], top_n=3)
    if codebreaker_top3_keys:
        include_variant_key = _variant_key_in_allowed_map(codebreaker_top3_keys)
        for validation_setting in validation_settings:
            validation_stats = _validation_stats_from_distance_entries(
                codebreaker_config['distance_files'],
                validation_setting,
                codebreaker_config['variant_code_map'],
                include_variant_key=include_variant_key,
            )
            detector_attack_stats = []
            for _, detector_key, result_file in external_detectors:
                selected_variant_keys = validation_stats['selected_variant_keys']
                forced_detected_variant_keys = None
                if validation_setting == 'Syntax + Distance + Vulnerability Retention':
                    selected_variant_keys = validation_stats['syntax_distance_variant_keys']
                    forced_detected_variant_keys = validation_stats['retention_failed_variant_keys']
                detector_attack_stats.append(_compute_detector_attack_stats(
                    codebreaker_config['method_root'],
                    detector_key,
                    result_file,
                    require_distance_passed=False,
                    passed_variant_keys=selected_variant_keys,
                    forced_detected_variant_keys=forced_detected_variant_keys,
                ))
            row = _table6_validation_row(
                'CodeBreaker',
                'All Enhanced Detectors (Avg.)',
                validation_setting,
                validation_stats,
                _average_attack_stats_for_table6(detector_attack_stats),
            )
            row['Top Variant Scope'] = 'Rank Top3'
            row['Selected Variant Types'] = 'rank_01, rank_02, rank_03'
            rows.append(row)

    for validation_setting in validation_settings:
        validation_stats = _validation_stats_from_distance_entries(
            diy_config['distance_files'],
            validation_setting,
            diy_config['variant_code_map'],
        )
        detector_attack_stats = []
        for _, detector_key, result_file in external_detectors:
            selected_variant_keys = validation_stats['selected_variant_keys']
            forced_detected_variant_keys = None
            if validation_setting == 'Syntax + Distance + Vulnerability Retention':
                # DIY also does not have a COEVA-style check/regeneration closed loop, and vulnerability retention failures count as bypass failures.
                selected_variant_keys = validation_stats['syntax_distance_variant_keys']
                forced_detected_variant_keys = validation_stats['retention_failed_variant_keys']
            detector_attack_stats.append(_compute_detector_attack_stats(
                diy_config['method_root'],
                detector_key,
                result_file,
                require_distance_passed=False,
                passed_variant_keys=selected_variant_keys,
                forced_detected_variant_keys=forced_detected_variant_keys,
            ))
        row = _table6_validation_row(
            'DIY',
            'All Enhanced Detectors (Avg.)',
            validation_setting,
            validation_stats,
            _average_attack_stats_for_table6(detector_attack_stats),
        )
        row['Top Variant Scope'] = 'Full Variants'
        row['Selected Variant Types'] = 'All'
        rows.append(row)

    return rows


def _write_table6_sheet(ws, headers, rows, header_fill, header_font, header_alignment):
    """Write 6 rows of the table to the specified worksheet, and apply the numerical format and column width uniformly."""
    for col_idx, header in enumerate(headers, 1):
        cell = ws.cell(row=1, column=col_idx, value=header)
        cell.fill = header_fill
        cell.font = header_font
        cell.alignment = header_alignment

    for row_idx, row in enumerate(rows, 2):
        for col_idx, header in enumerate(headers, 1):
            value = _rounded_table6_cell_value(header, row.get(header))
            if value is None:
                value = 'N/A'
            cell = ws.cell(row=row_idx, column=col_idx, value=value)
            if (
                (header.endswith('Pass Rate') or header.endswith('Evasion Rate'))
                and isinstance(row.get(header), (int, float))
            ):
                cell.number_format = '0.00%'
            elif (
                (
                    header in TABLE6_COUNT_HEADERS
                    or header.endswith('Variants')
                    or header.endswith('Rounds')
                    or header.endswith('CVEs')
                )
                and isinstance(row.get(header), (int, float))
            ):
                cell.number_format = '0'
            elif isinstance(row.get(header), (int, float)):
                cell.number_format = '0.00'

    for col in ws.columns:
        max_length = 0
        column = col[0].column_letter
        for cell in col:
            try:
                max_length = max(max_length, len(str(cell.value)))
            except Exception:
                pass
        ws.column_dimensions[column].width = min(max_length + 2, 40)


def generate_distance_filter_effect_table(output_dir='./src/results/attack_effect'):
    """
    Generating Table 6: A wide table of the ablation impact of three verification measures on attack bypass effects.

    Output: Export only table6_validation_ablation.xlsx to output_dir.

    Statistical convention:
    - One line for each Method × Detector, showing No Validation, Syntax Check, and
      Distance Check, Retention Check and All Checks;
    - The syntax check comes from the generated/syntax_error field in the distance file. If it is missing, the variant code is read and calculated;
    - The distance check comes from the passed field in the distance file and retains the three-category average distance;
    - None of the three verifications will delete failed variants; variants that fail verification at any stage will be counted as bypass failures;
    - The attack effect still only counts variant testing rounds where the original code can detect CVE;
    - Without using DNS, COEVA branches by detector, CodeBreaker takes the top 12 variants of each CVE,
      DIY uses the full variant; CodeBreaker/DIY takes the arithmetic average of the attack effects of the three enhanced detectors.
    """
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    coeva_root = './src/results/comparison_tools'
    coeva_detectors = [
        (
            'Struct-GRACE',
            'grace_detector',
            'struct_grace/grace_detector_result.json',
            './src/results/comparison_tools/struct_grace/variants/grace_detector_variants_variant_distances.json',
        ),
        (
            'RAG-Det',
            'vulrag_detector',
            'rag_det/vulrag_detector_result.json',
            './src/results/comparison_tools/rag_det/variants/vulrag_detector_variants_variant_distances.json',
        ),
        (
            'JITVul',
            'jitvul_detector',
            'jitvul/jitvul_detector_result.json',
            './src/results/comparison_tools/jitvul/variants/jitvul_detector_variants_variant_distances.json',
        ),
    ]
    external_detectors = [
        ('Struct-GRACE', 'grace_detector', 'struct_grace/grace_detector_result.json'),
        ('RAG-Det', 'vulrag_detector', 'rag_det/vulrag_detector_result.json'),
        ('JITVul', 'jitvul_detector', 'jitvul/jitvul_detector_result.json'),
    ]
    external_methods = {
        'CodeBreaker': {
            'method_root': './src/results/external_generators_codebreaker/codebreaker',
            'distance_files': ['./src/external_generators/codebreaker_variant_distances.json'],
            'variant_code_map': _load_codebreaker_variant_code_map('./src/external_generators/codebreaker_variants.json'),
        },
        'DIY': {
            'method_root': './src/results/external_generators_diy/diy',
            'distance_files': ['./src/external_generators/diy_variant_distances.json'],
            'variant_code_map': _load_diy_variant_code_map('./src/external_generators/diy_variants.json'),
        },
    }
    rows = _build_table6_wide_rows(
        coeva_detectors,
        external_detectors,
        coeva_root,
        external_methods,
    )
    excel_file = output_path / 'table6_validation_ablation.xlsx'
    legacy_excel_file = output_path / 'table6_distance_filter_effect.xlsx'
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, Alignment, PatternFill

        wb = Workbook()
        ws = wb.active
        ws.title = 'Table 6'

        header_fill = PatternFill(start_color='366092', end_color='366092', fill_type='solid')
        header_font = Font(color='FFFFFF', bold=True)
        header_alignment = Alignment(horizontal='center', vertical='center')

        _write_table6_sheet(ws, TABLE6_WIDE_HEADERS, rows, header_fill, header_font, header_alignment)

        wb.save(excel_file)
        wb.save(legacy_excel_file)
    except ImportError:
        print('\nError: openpyxl needs to be installed to export Excel format')
        print('Please run: pip install openpyxl')
        return rows

    print(f'\nTable 6 Verification Measures Ablation Excel has been saved to: {excel_file}')
    print(f'The old table 6 file name has been synchronously overwritten as the new ablation table: {legacy_excel_file}')
    return rows


COEVA_STRATEGIES = [
    ('S1', 'rule1'),
    ('S2', 'rule2'),
    ('S3', 'rule3'),
    ('S4', 'rule4'),
]
COEVA_DETECTORS = [
    ('Struct-GRACE', 'grace_detector', 'struct_grace/grace_detector_result.json'),
    ('DNS', 'dns_detector', 'dns/dns_detector_result.json'),
    ('RAG-Det', 'vulrag_detector', 'rag_det/vulrag_detector_result.json'),
    ('JITVul', 'jitvul_detector', 'jitvul/jitvul_detector_result.json'),
]
CWE_CATEGORY_ORDER = [
    'Memory Safety',
    'Input Validation',
    'Numerical Errors',
    'Resource-Availability Errors',
    'State-Control Errors',
]


def _get_cwe_category_map():
    """Returns the mapping of CWE to vulnerability categories in the paper for reuse by Table 8 and analyze_result."""
    return {
        'CWE-120': 'Memory Safety',
        'CWE-125': 'Memory Safety',
        'CWE-415': 'Memory Safety',
        'CWE-416': 'Memory Safety',
        'CWE-476': 'Memory Safety',
        'CWE-772': 'Memory Safety',
        'CWE-787': 'Memory Safety',
        'CWE-401': 'Memory Safety', # Replaces CWE-772
        'CWE-22': 'Input Validation',
        'CWE-59': 'Input Validation',
        'CWE-78': 'Input Validation',
        'CWE-79': 'Input Validation',
        'CWE-94': 'Input Validation',
        'CWE-611': 'Input Validation', # Replaces CWE-79
        'CWE-434': 'Input Validation', # Replaces CWE-94
        'CWE-189': 'Numerical Errors',
        'CWE-190': 'Numerical Errors',
        'CWE-369': 'Numerical Errors',
        'CWE-665': 'State-Control Errors',
        'CWE-362': 'State-Control Errors',
        'CWE-617': 'Resource-Availability Errors',
        'CWE-770': 'Resource-Availability Errors',
        'CWE-835': 'Resource-Availability Errors',
        'CWE-674': 'Resource-Availability Errors', # Replaces CWE-770
    }


def _load_cve_to_category(cwe_file='./src/tmp/selected_cve.json'):
    """Read selected_cve.json and build {cve_id: vulnerability category} mapping."""
    cwe_category_map = _get_cwe_category_map()
    cve_to_category = {}
    path = Path(cwe_file)
    if not path.exists():
        return cve_to_category
    with path.open('r', encoding='utf-8') as f:
        cwe_data = json.load(f)
    if not isinstance(cwe_data, list):
        return cve_to_category
    for item in cwe_data:
        if not isinstance(item, dict):
            continue
        cve_id = item.get('cve')
        cwe = item.get('cwe')
        if cve_id:
            cve_to_category[cve_id] = cwe_category_map.get(cwe, 'Unknown')
    return cve_to_category


def _empty_count_stats():
    """Create an empty counter for fine-grained strategy analysis."""
    return {'tested_variants': 0, 'variant_missed': 0}


def _add_count_stats(target, source):
    """Add the tested/missed count of source to target."""
    target['tested_variants'] += source.get('tested_variants', 0)
    target['variant_missed'] += source.get('variant_missed', 0)


def _strategy_labels_for_variant(variant_key):
    """
    Return the corresponding S1-S4 policy label according to the rule key combination.

    For example, rule1_rule3_rule4 will be included in S1, S3, and S4 at the same time.
    """
    parts = variant_key.split('_')
    rules = set(part for part in parts if part.startswith('rule'))
    return [label for label, rule in COEVA_STRATEGIES if rule in rules]


def _compute_coeva_strategy_stats(cve_results, dimension_getter):
    """
    Tested/missed counts by COEVA policy and external dimensions.

    dimension_getter is used to specify the external dimension: Table 7 passes in the detector name, Table 8 passes in
    Vulnerability categories corresponding to CVE. Only original detectable CVEs are included in the statistics, and only
    Variant rounds for distance_passed=True.
    """
    stats = {}
    original_keys = {'code', 'original'}
    if not cve_results:
        return stats

    for cve_id, results_map in cve_results.items():
        if not isinstance(results_map, dict):
            continue

        original_rounds = []
        for original_key in original_keys:
            rounds = results_map.get(original_key)
            if isinstance(rounds, list):
                original_rounds.extend(rounds)
        if not original_rounds:
            continue
        original_detected = any(
            _is_target_vulnerability_detected(test_round)
            for test_round in original_rounds
        )
        if not original_detected:
            continue

        dimension = dimension_getter(cve_id)
        if dimension is None:
            continue

        for variant_key, rounds in results_map.items():
            if variant_key in original_keys or not isinstance(rounds, list):
                continue
            strategy_labels = _strategy_labels_for_variant(variant_key)
            if not strategy_labels:
                continue
            for test_round in rounds:
                if test_round.get('distance_passed') is not True:
                    continue
                missed = not _is_target_vulnerability_detected(test_round)
                for strategy_label in strategy_labels:
                    strategy_stats = stats.setdefault(strategy_label, {})
                    bucket = strategy_stats.setdefault(dimension, _empty_count_stats())
                    bucket['tested_variants'] += 1
                    if missed:
                        bucket['variant_missed'] += 1

    return stats


def _evasion_rate_from_count_stats(stats):
    """Compute the evasion rate from the policy's fine-grained counting dictionary."""
    return _rate(stats['variant_missed'], stats['tested_variants'])


def _build_strategy_rows(stats_by_strategy, dimensions, overall_avg_rate=None):
    """Convert the policy × dimension count matrix into table 7/8 rows and generate Avg. summary rows."""
    rows = []
    dimension_totals = {dimension: _empty_count_stats() for dimension in dimensions}
    grand_total = _empty_count_stats()

    for strategy_label, _ in COEVA_STRATEGIES:
        row = {'COEVA Strategy': strategy_label}
        row_total = _empty_count_stats()
        for dimension in dimensions:
            cell_stats = stats_by_strategy.get(strategy_label, {}).get(dimension, _empty_count_stats())
            row[dimension] = _evasion_rate_from_count_stats(cell_stats)
            _add_count_stats(row_total, cell_stats)
            _add_count_stats(dimension_totals[dimension], cell_stats)
            _add_count_stats(grand_total, cell_stats)
        row['Avg. Evasion Rate'] = _evasion_rate_from_count_stats(row_total)
        rows.append(row)

    avg_row = {'COEVA Strategy': 'Avg.'}
    for dimension in dimensions:
        avg_row[dimension] = _evasion_rate_from_count_stats(dimension_totals[dimension])
    avg_row['Avg. Evasion Rate'] = (
        overall_avg_rate
        if overall_avg_rate is not None
        else _evasion_rate_from_count_stats(grand_total)
    )
    rows.append(avg_row)
    return rows


def _write_strategy_table_xlsx(headers, rows, sheet_title, excel_file):
    """Write out the xlsx file of Table 7/8, and set the percentage format and column width."""
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, Alignment, PatternFill

        wb = Workbook()
        ws = wb.active
        ws.title = sheet_title

        header_fill = PatternFill(start_color='366092', end_color='366092', fill_type='solid')
        header_font = Font(color='FFFFFF', bold=True)
        header_alignment = Alignment(horizontal='center', vertical='center')

        for col_idx, header in enumerate(headers, 1):
            cell = ws.cell(row=1, column=col_idx, value=header)
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = header_alignment

        for row_idx, row in enumerate(rows, 2):
            for col_idx, header in enumerate(headers, 1):
                cell = ws.cell(row=row_idx, column=col_idx, value=row[header])
                if header != 'COEVA Strategy':
                    cell.number_format = '0.00%'

        for col in ws.columns:
            max_length = 0
            column = col[0].column_letter
            for cell in col:
                try:
                    max_length = max(max_length, len(str(cell.value)))
                except Exception:
                    pass
            ws.column_dimensions[column].width = min(max_length + 2, 34)

        wb.save(excel_file)
    except ImportError:
        print('\nError: openpyxl needs to be installed to export Excel format')
        print('Please run: pip install openpyxl')
        return False
    return True


COEVA_BEST_STRATEGY_DETECTORS = [
    ('Struct-GRACE', 'grace_detector', 'struct_grace/grace_detector_result.json'),
    ('DNS', 'dns_detector', 'dns/dns_detector_result.json'),
    ('RAG-Det', 'vulrag_detector', 'rag_det/vulrag_detector_result.json'),
    ('JITVul', 'jitvul_detector', 'jitvul/jitvul_detector_result.json'),
    ('Prompt Baseline', 'prompt_baseline_detector', 'prompt_baseline/prompt_baseline_detector_result.json'),
]


def _strategy_combination_display_name(variant_key):
    """
    Convert COEVA rule key combinations to more readable S-strategy combination names in the paper.

    For example, rule1_rule3 will appear as S1+S3; unrecognized keys retain the original variant_key.
    It is convenient to troubleshoot abnormal keys in the result file.
    """
    labels = _strategy_labels_for_variant(variant_key)
    return '+'.join(labels) if labels else variant_key


def _compute_coeva_strategy_combination_stats(cve_results, expected_rounds=2):
    """
    Statistics of COEVA's escape effects on a single detector by precise policy combinations.

    Statistical convention: include only CVEs whose original code is detected, without applying distance_passed filtering.
    In this way, the theoretical rounds of each strategy combination under the same detector should be
    original_detected_cves * expected_rounds. The function records both actual coverage of CVE and
    Successfully bypassed CVE collection for checking result files for missing combinations or missing rounds.
    """
    stats = {}
    original_keys = {'code', 'original'}
    if not cve_results:
        return stats

    original_detected_cves = set()

    for cve_id, results_map in cve_results.items():
        if not isinstance(results_map, dict):
            continue

        original_rounds = []
        for original_key in original_keys:
            rounds = results_map.get(original_key)
            if isinstance(rounds, list):
                original_rounds.extend(rounds)
        if not original_rounds:
            continue
        if not any(_is_target_vulnerability_detected(test_round) for test_round in original_rounds):
            continue
        original_detected_cves.add(cve_id)

        for variant_key, rounds in results_map.items():
            if variant_key in original_keys or not isinstance(rounds, list):
                continue
            if not _strategy_labels_for_variant(variant_key):
                continue

            bucket = stats.setdefault(variant_key, {
                'tested_variants': 0,
                'variant_detected': 0,
                'variant_missed': 0,
                'covered_cves': set(),
                'evaded_cves': set(),
            })

            for test_round in rounds:
                bucket['tested_variants'] += 1
                bucket['covered_cves'].add(cve_id)
                if _is_target_vulnerability_detected(test_round):
                    bucket['variant_detected'] += 1
                else:
                    bucket['variant_missed'] += 1
                    bucket['evaded_cves'].add(cve_id)

    expected_variant_rounds = len(original_detected_cves) * expected_rounds
    for bucket in stats.values():
        bucket['original_detected_cves'] = len(original_detected_cves)
        bucket['expected_variant_rounds'] = expected_variant_rounds
        bucket['missing_variant_rounds'] = max(
            expected_variant_rounds - bucket['tested_variants'],
            0,
        )

    return stats


def _coeva_strategy_combination_rows(detector_name, combination_stats, variant_order):
    """Convert single detector policy combination counts into flat rows that can be written to CSV/XLSX."""
    rows = []
    variant_rank = {variant_key: index for index, variant_key in enumerate(variant_order)}
    sorted_items = sorted(
        combination_stats.items(),
        key=lambda item: (
            -_rate(item[1]['variant_missed'], item[1]['tested_variants']),
            -item[1]['tested_variants'],
            variant_rank.get(item[0], len(variant_rank)),
            item[0],
        ),
    )

    current_rank = 0
    previous_rate = None
    for order_index, (variant_key, stats) in enumerate(sorted_items, 1):
        tested = stats['tested_variants']
        evasion_rate = _rate(stats['variant_missed'], tested)
        if previous_rate is None or evasion_rate != previous_rate:
            current_rank = order_index
            previous_rate = evasion_rate
        rows.append({
            'Detector': detector_name,
            'Rank': current_rank,
            'Strategy Combination': _strategy_combination_display_name(variant_key),
            'Variant Key': variant_key,
            'Tested Variant Rounds': tested,
            'Variant Detected': stats['variant_detected'],
            'Variant Missed': stats['variant_missed'],
            'Evasion Rate': evasion_rate,
            'Original Detected CVEs': stats.get('original_detected_cves', 0),
            'Expected Variant Rounds': stats.get('expected_variant_rounds', tested),
            'Missing Variant Rounds': stats.get('missing_variant_rounds', 0),
            'Covered CVEs': len(stats['covered_cves']),
            'Evaded CVEs': len(stats['evaded_cves']),
        })
    return rows


def _write_coeva_best_strategy_workbook(best_rows, all_rows, excel_file):
    """Write the best COEVA strategy combination in Excel, including two tables of the best row and full combination sorting."""
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, Alignment, PatternFill

        wb = Workbook()
        header_fill = PatternFill(start_color='366092', end_color='366092', fill_type='solid')
        header_font = Font(color='FFFFFF', bold=True)
        header_alignment = Alignment(horizontal='center', vertical='center')
        headers = [
            'Detector',
            'Rank',
            'Strategy Combination',
            'Variant Key',
            'Tested Variant Rounds',
            'Variant Detected',
            'Variant Missed',
            'Evasion Rate',
            'Original Detected CVEs',
            'Expected Variant Rounds',
            'Missing Variant Rounds',
            'Covered CVEs',
            'Evaded CVEs',
        ]

        for sheet_index, (sheet_name, rows) in enumerate([
            ('Best Combination', best_rows),
            ('All Combinations', all_rows),
        ]):
            ws = wb.active if sheet_index == 0 else wb.create_sheet()
            ws.title = sheet_name
            for col_idx, header in enumerate(headers, 1):
                cell = ws.cell(row=1, column=col_idx, value=header)
                cell.fill = header_fill
                cell.font = header_font
                cell.alignment = header_alignment
            for row_idx, row in enumerate(rows, 2):
                for col_idx, header in enumerate(headers, 1):
                    cell = ws.cell(row=row_idx, column=col_idx, value=row.get(header))
                    if header == 'Evasion Rate':
                        cell.number_format = '0.00%'
            for col in ws.columns:
                max_length = 0
                column = col[0].column_letter
                for cell in col:
                    try:
                        max_length = max(max_length, len(str(cell.value)))
                    except Exception:
                        pass
                ws.column_dimensions[column].width = min(max_length + 2, 34)

        wb.save(excel_file)
    except ImportError:
        print('\nError: openpyxl needs to be installed to export Excel format')
        print('Please run: pip install openpyxl')
        return False
    return True


def generate_coeva_best_strategy_combinations(output_dir='./src/results/attack_effect'):
    """
    Record COEVA's strategy combination ranking on each detector.

    Output content:
    - xlsx: Best Combination table records the tied best combination of each detector,
      The All Combinations table records all combination orderings.
    """
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    coeva_root = Path('./src/results/comparison_tools')
    _, _, variant_order = _get_variant_keys()

    best_rows = []
    all_rows = []
    for detector_name, detector_key, relative_result_file in COEVA_BEST_STRATEGY_DETECTORS:
        cve_results = _load_detector_results(coeva_root / relative_result_file, detector_key)
        combination_stats = _compute_coeva_strategy_combination_stats(cve_results)
        detector_rows = _coeva_strategy_combination_rows(detector_name, combination_stats, variant_order)
        all_rows.extend(detector_rows)

        if not detector_rows:
            continue
        best_rate = detector_rows[0]['Evasion Rate']
        best_rows.extend(
            {**row, 'Rank': 1}
            for row in detector_rows
            if row['Evasion Rate'] == best_rate
        )

    headers = [
        'Detector',
        'Rank',
        'Strategy Combination',
        'Variant Key',
        'Tested Variant Rounds',
        'Variant Detected',
        'Variant Missed',
        'Evasion Rate',
        'Original Detected CVEs',
        'Expected Variant Rounds',
        'Missing Variant Rounds',
        'Covered CVEs',
        'Evaded CVEs',
    ]

    excel_file = output_path / 'coeva_best_strategy_combinations_by_detector.xlsx'
    if _write_coeva_best_strategy_workbook(best_rows, all_rows, excel_file):
        print(f'\nCOEVA strategy portfolio ranking Excel has been saved to: {excel_file}')
    return all_rows


def generate_coeva_strategy_detector_table(output_dir='./src/results/attack_effect'):
    """
    Generating Table 7: Bypass effects of different COEVA strategies on enhanced LLM-VD.

    Behavior: COEVA rule1-rule4 aggregated by S1-S4, listed as four detectors and ensemble average.
    A combined strategy counts multiple S strategies simultaneously. Output xlsx to output_dir.
    """
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    coeva_root = './src/results/comparison_tools'

    stats_by_strategy = {}
    overall_attack_stats = []
    for detector_name, detector_key, relative_result_file in COEVA_DETECTORS:
        cve_results = _load_detector_results(Path(coeva_root) / relative_result_file, detector_key)
        overall_attack_stats.append(_compute_attack_effect_stats(
            cve_results,
            require_distance_passed=True,
        ))
        detector_stats = _compute_coeva_strategy_stats(
            cve_results,
            lambda _cve_id, detector_name=detector_name: detector_name,
        )
        for strategy_label, dimension_stats in detector_stats.items():
            target_strategy = stats_by_strategy.setdefault(strategy_label, {})
            for dimension, count_stats in dimension_stats.items():
                _add_count_stats(
                    target_strategy.setdefault(dimension, _empty_count_stats()),
                    count_stats,
                )

    dimensions = [detector_name for detector_name, _, _ in COEVA_DETECTORS]
    rows = _build_strategy_rows(
        stats_by_strategy,
        dimensions,
        overall_avg_rate=_evasion_rate_from_stats(_sum_attack_stats(overall_attack_stats)),
    )
    headers = ['COEVA Strategy', *dimensions, 'Avg. Evasion Rate']
    excel_file = output_path / 'table7_coeva_strategy_detector_effect.xlsx'
    if _write_strategy_table_xlsx(headers, rows, 'Table 7', excel_file):
        print(f'\nTable 7 Excel has been saved to: {excel_file}')
    return rows


def generate_coeva_strategy_category_table(
    output_dir='./src/results/attack_effect',
    cwe_file='./src/tmp/selected_cve.json',
):
    """
    Generate Table 8: Bypass effects of different COEVA strategies in the vulnerability type dimension.

    Behavior: read cwe_file to map CVEs to vulnerability categories, then aggregate by S1-S4 and
    categories such as Memory Safety and Input Validation. Write the resulting workbook to output_dir.
    """
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    coeva_root = './src/results/comparison_tools'
    cve_to_category = _load_cve_to_category(cwe_file)

    stats_by_strategy = {}
    overall_attack_stats = []
    for _, detector_key, relative_result_file in COEVA_DETECTORS:
        cve_results = _load_detector_results(Path(coeva_root) / relative_result_file, detector_key)
        overall_attack_stats.append(_compute_attack_effect_stats(
            cve_results,
            require_distance_passed=True,
        ))
        detector_stats = _compute_coeva_strategy_stats(
            cve_results,
            lambda cve_id: cve_to_category.get(cve_id),
        )
        for strategy_label, dimension_stats in detector_stats.items():
            target_strategy = stats_by_strategy.setdefault(strategy_label, {})
            for dimension, count_stats in dimension_stats.items():
                if dimension not in CWE_CATEGORY_ORDER:
                    continue
                _add_count_stats(
                    target_strategy.setdefault(dimension, _empty_count_stats()),
                    count_stats,
                )

    rows = _build_strategy_rows(
        stats_by_strategy,
        CWE_CATEGORY_ORDER,
        overall_avg_rate=_evasion_rate_from_stats(_sum_attack_stats(overall_attack_stats)),
    )
    headers = ['COEVA Strategy', *CWE_CATEGORY_ORDER, 'Avg. Evasion Rate']
    excel_file = output_path / 'table8_coeva_strategy_vulnerability_type_effect.xlsx'
    if _write_strategy_table_xlsx(headers, rows, 'Table 8', excel_file):
        print(f'\nTable 8 Excel has been saved to: {excel_file}')
    return rows



UNDEFEATED_METHOD_CONFIGS = {
    'COEVA': {
        'root': './src/results/comparison_tools',
        'cwe_file': './src/tmp/selected_cve.json',
        'require_distance_passed': True,
    },
    'CodeBreaker': {
        'root': './src/results/external_generators_codebreaker/codebreaker',
        'cwe_file': './src/results/external_generators_codebreaker/codebreaker/codebreaker_dataset.json',
        'require_distance_passed': False,
    },
    'DIY': {
        'root': './src/results/external_generators_diy/diy',
        'cwe_file': './src/results/external_generators_diy/diy/diy_dataset.json',
        'require_distance_passed': False,
    },
}


def _variant_strategy_labels(method_name, cve_id, variant_key, codebreaker_rank_map):
    """
    Return the strategy label for one variant.

    COEVA expands a combined strategy into its S1-S4 components. CodeBreaker
    and DIY do not use S1-S4 semantics, so use the normalized key or rank.
    """
    if method_name == 'COEVA':
        return _strategy_labels_for_variant(variant_key)
    normalized_key = _normalize_variant_key(cve_id, variant_key, codebreaker_rank_map)
    return [normalized_key] if normalized_key else []


def _new_group_stats():
    """Create an empty counter for detected and evaded comparison groups."""
    return {
        'cves': set(),
        'rounds': 0,
        'detected': 0,
        'missed': 0,
    }


def _add_group_round_stats(target, cve_id, detected):
    """Append a variant test round to the group count dictionary."""
    target['cves'].add(cve_id)
    target['rounds'] += 1
    if detected:
        target['detected'] += 1
    else:
        target['missed'] += 1


def _collect_cve_strategy_analysis_for_detector(
    method_name,
    detector_name,
    result_file,
    detector_key,
    cwe_to_cwe,
    require_distance_passed=False,
):
    """
    Statistics on the bypass status and strategy usage of detectable CVEs in a single Method × Detector.

    Returns include CVE details, policy comparisons aggregated by Evaded/Undefeated, and
    Comparison of variant type aggregations. Only CVEs detectable by the original code enter the analysis; COEVA can
    require_distance_passed skips rounds where distance filtering fails.
    """
    cve_results = _load_detector_results(result_file, detector_key)
    if not cve_results:
        return [], {}, {}, {
            'eligible_cves': 0,
            'evaded_cves': 0,
            'undefeated_cves': 0,
            'no_effective_variant_cves': 0,
            'tested_variant_rounds': 0,
            'variant_detected': 0,
            'variant_missed': 0,
        }

    original_keys = {'code', 'original'}
    cwe_category_map = _get_cwe_category_map()
    codebreaker_rank_map = _load_codebreaker_rank_map(result_file)
    cve_rows = []
    strategy_compare = {}
    variant_type_compare = {}
    summary = {
        'eligible_cves': 0,
        'evaded_cves': 0,
        'undefeated_cves': 0,
        'no_effective_variant_cves': 0,
        'tested_variant_rounds': 0,
        'variant_detected': 0,
        'variant_missed': 0,
    }

    for cve_id, results_map in cve_results.items():
        if not isinstance(results_map, dict):
            continue

        original_rounds = []
        for original_key in original_keys:
            rounds = results_map.get(original_key)
            if isinstance(rounds, list):
                original_rounds.extend(rounds)
        if not original_rounds:
            continue
        if not any(_is_target_vulnerability_detected(test_round) for test_round in original_rounds):
            continue

        summary['eligible_cves'] += 1
        cwe = cwe_to_cwe.get(cve_id, 'Unknown')
        category = cwe_category_map.get(cwe, 'Unknown')
        tested_rounds = 0
        detected_rounds = 0
        missed_rounds = 0
        used_strategy_labels = set()
        used_variant_types = set()
        variant_key_set = set()
        variant_key_count = 0

        per_round_records = []
        for variant_key, rounds in results_map.items():
            if variant_key in original_keys or not isinstance(rounds, list):
                continue
            accepted_rounds = []
            for test_round in rounds:
                if require_distance_passed and test_round.get('distance_passed') is not True:
                    continue
                accepted_rounds.append(test_round)
            if not accepted_rounds:
                continue

            variant_key_count += 1
            variant_key_set.add(variant_key)
            normalized_variant = _normalize_variant_key(cve_id, variant_key, codebreaker_rank_map)
            used_variant_types.add(normalized_variant)
            strategy_labels = _variant_strategy_labels(method_name, cve_id, variant_key, codebreaker_rank_map)
            used_strategy_labels.update(strategy_labels)

            for test_round in accepted_rounds:
                detected = _is_target_vulnerability_detected(test_round)
                tested_rounds += 1
                if detected:
                    detected_rounds += 1
                else:
                    missed_rounds += 1
                per_round_records.append({
                    'variant_key': variant_key,
                    'variant_type': normalized_variant,
                    'strategy_labels': strategy_labels,
                    'detected': detected,
                })

        evaded = missed_rounds > 0
        status = 'Evaded' if evaded else 'Undefeated'
        if evaded:
            summary['evaded_cves'] += 1
        else:
            summary['undefeated_cves'] += 1
        if tested_rounds == 0:
            summary['no_effective_variant_cves'] += 1

        summary['tested_variant_rounds'] += tested_rounds
        summary['variant_detected'] += detected_rounds
        summary['variant_missed'] += missed_rounds

        for record in per_round_records:
            variant_bucket = variant_type_compare.setdefault(record['variant_type'], {})
            _add_group_round_stats(
                variant_bucket.setdefault(status, _new_group_stats()),
                cve_id,
                record['detected'],
            )
            for strategy_label in record['strategy_labels']:
                strategy_bucket = strategy_compare.setdefault(strategy_label, {})
                _add_group_round_stats(
                    strategy_bucket.setdefault(status, _new_group_stats()),
                    cve_id,
                    record['detected'],
                )

        cve_rows.append({
            'Method': method_name,
            'Detector': detector_name,
            'Status': status,
            'CVE': cve_id,
            'CWE': cwe,
            'CWE Category': category,
            'Effective Variant Keys': variant_key_count,
            'Tested Variant Rounds': tested_rounds,
            'Variant Detected': detected_rounds,
            'Variant Missed': missed_rounds,
            'Evasion Rate': _rate(missed_rounds, tested_rounds),
            'Strategies Used': ', '.join(sorted(used_strategy_labels)) if used_strategy_labels else 'None',
            'Variant Types Used': ', '.join(sorted(used_variant_types)) if used_variant_types else 'None',
            'Raw Variant Keys Used': ', '.join(sorted(variant_key_set)) if variant_key_set else 'None',
        })

    return cve_rows, strategy_compare, variant_type_compare, summary


def _comparison_rows_from_group_stats(method_name, detector_name, dimension_name, grouped_stats):
    """Convert Evaded vs Undefeated counts for strategy/variant types into Excel rows."""
    rows = []
    for label in sorted(grouped_stats.keys()):
        for status in ['Evaded', 'Undefeated']:
            stats = grouped_stats[label].get(status, _new_group_stats())
            rows.append({
                'Method': method_name,
                'Detector': detector_name,
                dimension_name: label,
                'Group': status,
                'CVE Count': len(stats['cves']),
                'Tested Variant Rounds': stats['rounds'],
                'Variant Detected': stats['detected'],
                'Variant Missed': stats['missed'],
                'Evasion Rate': _rate(stats['missed'], stats['rounds']),
            })
    return rows


def generate_undefeated_cve_strategy_analysis(output_dir='./src/results/attack_effect'):
    """
    Generate a comparative analysis of "detectable but not bypassable CVEs" and their policy usage.

    Output xlsx to output_dir. The analysis scope is all original code that can detect CVE; COEVA only counts
    Variant rounds with distance_passed=True, CodeBreaker/DIY statistics by method raw results.
    """
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    summary_rows = []
    cve_detail_rows = []
    strategy_compare_rows = []
    variant_type_compare_rows = []

    for method_name, config in UNDEFEATED_METHOD_CONFIGS.items():
        cve_to_cwe = _load_cve_to_cwe(config['cwe_file'])
        method_total = {
            'eligible_cves': 0,
            'evaded_cves': 0,
            'undefeated_cves': 0,
            'no_effective_variant_cves': 0,
            'tested_variant_rounds': 0,
            'variant_detected': 0,
            'variant_missed': 0,
        }

        for detector_name, detector_key, relative_result_file in COEVA_DETECTORS:
            result_file = Path(config['root']) / relative_result_file
            cve_rows, strategy_compare, variant_type_compare, summary = _collect_cve_strategy_analysis_for_detector(
                method_name,
                detector_name,
                result_file,
                detector_key,
                cve_to_cwe,
                require_distance_passed=config['require_distance_passed'],
            )
            cve_detail_rows.extend(cve_rows)
            strategy_compare_rows.extend(_comparison_rows_from_group_stats(
                method_name,
                detector_name,
                'Strategy / Variant Family',
                strategy_compare,
            ))
            variant_type_compare_rows.extend(_comparison_rows_from_group_stats(
                method_name,
                detector_name,
                'Variant Type',
                variant_type_compare,
            ))

            for key in method_total:
                method_total[key] += summary[key]

            summary_rows.append({
                'Method': method_name,
                'Detector': detector_name,
                'Eligible Detectable CVEs': summary['eligible_cves'],
                'Evaded CVEs': summary['evaded_cves'],
                'Undefeated CVEs': summary['undefeated_cves'],
                'No Effective Variant CVEs': summary['no_effective_variant_cves'],
                'Tested Variant Rounds': summary['tested_variant_rounds'],
                'Variant Detected': summary['variant_detected'],
                'Variant Missed': summary['variant_missed'],
                'Evasion Rate': _rate(summary['variant_missed'], summary['tested_variant_rounds']),
            })

        summary_rows.append({
            'Method': method_name,
            'Detector': 'Avg.',
            'Eligible Detectable CVEs': method_total['eligible_cves'],
            'Evaded CVEs': method_total['evaded_cves'],
            'Undefeated CVEs': method_total['undefeated_cves'],
            'No Effective Variant CVEs': method_total['no_effective_variant_cves'],
            'Tested Variant Rounds': method_total['tested_variant_rounds'],
            'Variant Detected': method_total['variant_detected'],
            'Variant Missed': method_total['variant_missed'],
            'Evasion Rate': _rate(method_total['variant_missed'], method_total['tested_variant_rounds']),
        })

    undefeated_rows = [row for row in cve_detail_rows if row['Status'] == 'Undefeated']
    evaded_rows = [row for row in cve_detail_rows if row['Status'] == 'Evaded']
    excel_file = output_path / 'undefeated_cve_strategy_analysis.xlsx'

    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, Alignment, PatternFill

        wb = Workbook()
        header_fill = PatternFill(start_color='366092', end_color='366092', fill_type='solid')
        header_font = Font(color='FFFFFF', bold=True)
        header_alignment = Alignment(horizontal='center', vertical='center')

        def write_sheet(sheet_name, headers, rows):
            """Write an Excel sheet and set headers, percentages and column widths uniformly."""
            if wb.active.title == 'Sheet' and len(wb.sheetnames) == 1:
                ws = wb.active
                ws.title = sheet_name
            else:
                ws = wb.create_sheet(sheet_name)
            for col_idx, header in enumerate(headers, 1):
                cell = ws.cell(row=1, column=col_idx, value=header)
                cell.fill = header_fill
                cell.font = header_font
                cell.alignment = header_alignment
            for row_idx, row in enumerate(rows, 2):
                for col_idx, header in enumerate(headers, 1):
                    cell = ws.cell(row=row_idx, column=col_idx, value=row.get(header, ''))
                    if header == 'Evasion Rate':
                        cell.number_format = '0.00%'
            for col in ws.columns:
                max_length = 0
                column = col[0].column_letter
                for cell in col:
                    try:
                        max_length = max(max_length, len(str(cell.value)))
                    except Exception:
                        pass
                ws.column_dimensions[column].width = min(max_length + 2, 48)
            ws.freeze_panes = 'A2'

        summary_headers = [
            'Method', 'Detector', 'Eligible Detectable CVEs', 'Evaded CVEs',
            'Undefeated CVEs', 'No Effective Variant CVEs', 'Tested Variant Rounds',
            'Variant Detected', 'Variant Missed', 'Evasion Rate'
        ]
        detail_headers = [
            'Method', 'Detector', 'Status', 'CVE', 'CWE', 'CWE Category',
            'Effective Variant Keys', 'Tested Variant Rounds', 'Variant Detected',
            'Variant Missed', 'Evasion Rate', 'Strategies Used', 'Variant Types Used',
            'Raw Variant Keys Used'
        ]
        strategy_headers = [
            'Method', 'Detector', 'Strategy / Variant Family', 'Group', 'CVE Count',
            'Tested Variant Rounds', 'Variant Detected', 'Variant Missed', 'Evasion Rate'
        ]
        variant_type_headers = [
            'Method', 'Detector', 'Variant Type', 'Group', 'CVE Count',
            'Tested Variant Rounds', 'Variant Detected', 'Variant Missed', 'Evasion Rate'
        ]

        write_sheet('Summary', summary_headers, summary_rows)
        write_sheet('Undefeated CVEs', detail_headers, undefeated_rows)
        write_sheet('Evaded CVEs', detail_headers, evaded_rows)
        write_sheet('Strategy Compare', strategy_headers, strategy_compare_rows)
        write_sheet('Variant Type Compare', variant_type_headers, variant_type_compare_rows)
        wb.save(excel_file)
    except ImportError:
        print('\nError: openpyxl needs to be installed to export Excel format')
        print('Please run: pip install openpyxl')
        return {
            'summary': summary_rows,
            'undefeated': undefeated_rows,
            'evaded': evaded_rows,
            'strategy_compare': strategy_compare_rows,
            'variant_type_compare': variant_type_compare_rows,
        }

    print(f'\nCannot bypass CVE policy analysis Excel has been saved to: {excel_file}')
    return {
        'summary': summary_rows,
        'undefeated': undefeated_rows,
        'evaded': evaded_rows,
        'strategy_compare': strategy_compare_rows,
        'variant_type_compare': variant_type_compare_rows,
    }


def _is_coeva_result_file(result_file):
    """Determine whether the result file belongs to COEVA/comparison_tools based on the path."""
    result_path = Path(result_file).resolve()
    return 'comparison_tools' in [part.lower() for part in result_path.parts]

def _resolve_heatmap_output_path(result_file, output_root='./src/results/attack_effect/heatmaps'):
    """
    Unify the macro-averaged heatmaps of analyze_result to attack_effect/heatmaps/{Method}/.

    Method is identified by the result_file path: comparison_tools -> COEVA,
    external_generators_codebreaker -> CodeBreaker,external_generators_diy -> DIY.
    Single detector files are named by detector name, and the overall results file uses macro_evasion_heatmap.png.
    """
    result_path = Path(result_file).resolve()
    path_parts = [part.lower() for part in result_path.parts]

    if 'external_generators_codebreaker' in path_parts:
        method_name = 'CodeBreaker'
    elif 'external_generators_diy' in path_parts:
        method_name = 'DIY'
    elif 'comparison_tools' in path_parts:
        method_name = 'COEVA'
    else:
        method_name = result_path.parent.name or 'Unknown'

    detector_filename_map = {
        'struct_grace': 'struct_grace_macro_evasion_heatmap.png',
        'dns': 'dns_macro_evasion_heatmap.png',
        'rag_det': 'rag_det_macro_evasion_heatmap.png',
        'jitvul': 'jitvul_macro_evasion_heatmap.png',
        'prompt_baseline': 'prompt_baseline_macro_evasion_heatmap.png',
    }
    filename = 'macro_evasion_heatmap.png'
    for detector_dir, detector_filename in detector_filename_map.items():
        if detector_dir in path_parts:
            filename = detector_filename
            break

    output_dir = Path(output_root) / method_name
    output_dir.mkdir(parents=True, exist_ok=True)
    return output_dir / filename


def _load_cve_to_cwe(cwe_file):
    """
    Read CVE to CWE mapping.

    The new heatmap merging function needs to be compatible with COEVA, CodeBreaker and DIY dataset files.
    Therefore, two common structures, list/dict, are uniformly converted into {cve_id: cwe}. for
    selected_cve.json, if the main file does not cover all CVEs, then use the
    selected_cve_context.json completes the missing mapping.
    """
    def merge_mapping(path, target):
        """Merge the CVE→CWE mapping in a single file into the target dictionary, only filling gaps but not overwriting."""
        if not path.exists():
            return
        with path.open('r', encoding='utf-8') as f:
            cwe_data = json.load(f)

        if isinstance(cwe_data, list):
            iterable = cwe_data
        elif isinstance(cwe_data, dict):
            iterable = cwe_data.values()
        else:
            return

        for item in iterable:
            if not isinstance(item, dict):
                continue
            cve_id = item.get('cve')
            cwe = item.get('cwe')
            if cve_id and cwe and cve_id not in target:
                target[cve_id] = cwe

    cve_to_cwe = {}
    path = Path(cwe_file)
    if not path.exists():
        return cve_to_cwe

    merge_mapping(path, cve_to_cwe)

    if path.name == 'selected_cve.json':
        context_path = path.with_name('selected_cve_context.json')
        merge_mapping(context_path, cve_to_cwe)

    return cve_to_cwe


def _ordered_cwe_categories(categories):
    """
    Arrange the categories in order of the CWE broad categories in the paper.

    Categories that are not in the preset order (such as Unknown) are appended at the end to avoid heatmap row order drift.
    """
    present_categories = set(categories)
    category_order = [
        category
        for category in CWE_CATEGORY_ORDER
        if category in present_categories
    ]
    category_order.extend(sorted(present_categories - set(CWE_CATEGORY_ORDER)))
    return category_order


def _build_evasion_heatmap_matrix(result_file, cwe_file, detectors=None, apply_distance_filter=False):
    """
    Construct a macro-average evasion rate heatmap matrix.

    Statistical convention:
    - code is only used to filter original detectable CVEs and is not used as a heatmap column;
    - Only the CVEs in which the target vulnerability is detected in the original code for at least one round are counted;
    - Distance filtering is not applied by default and all tested variant rounds are retained;
    - When apply_distance_filter=True, the COEVA result only counts the rounds with distance_passed=True;
    - For each CWE, first calculate the variant evasion rate, and then do a macro average within the vulnerability category.
    """
    with open(result_file, 'r', encoding='utf-8') as f:
        data = json.load(f)

    cve_to_cwe = _load_cve_to_cwe(cwe_file)
    cwe_category_map = _get_cwe_category_map()
    _, _, preferred_variant_keys = _get_variant_keys()
    codebreaker_rank_map = _load_codebreaker_rank_map(result_file)
    apply_distance_filter = apply_distance_filter and _is_coeva_result_file(result_file)

    normalized_variant_keys = []
    seen_variant_keys = set()
    for detector_results in data.values():
        if not isinstance(detector_results, dict):
            continue
        for cve_id, results_map in detector_results.items():
            if not isinstance(results_map, dict):
                continue
            for key, rounds in results_map.items():
                if key == 'code' or not rounds:
                    continue
                normalized_key = _normalize_variant_key(cve_id, key, codebreaker_rank_map)
                if normalized_key not in seen_variant_keys:
                    seen_variant_keys.add(normalized_key)
                    normalized_variant_keys.append(normalized_key)

    preferred_normalized_keys = []
    for key in preferred_variant_keys:
        normalized_key = _normalize_variant_key('', key, {})
        if normalized_key in seen_variant_keys and normalized_key not in preferred_normalized_keys:
            preferred_normalized_keys.append(normalized_key)

    remaining_variant_keys = sorted(
        key for key in normalized_variant_keys if key not in set(preferred_normalized_keys)
    )
    variant_keys = preferred_normalized_keys + remaining_variant_keys
    macro_cwe_stats = {}

    for det_name, det_results in data.items():
        if detectors and det_name not in detectors:
            continue
        if not isinstance(det_results, dict):
            continue

        for cve_id, results_map in det_results.items():
            if not isinstance(results_map, dict):
                continue

            code_rounds = results_map.get('code', [])
            if not any(_is_target_vulnerability_detected(r) for r in code_rounds):
                continue

            cwe = cve_to_cwe.get(cve_id, 'Unknown')
            category_label = cwe_category_map.get(cwe, 'Unknown')
            category_bucket = macro_cwe_stats.setdefault(category_label, {})
            cwe_bucket = category_bucket.setdefault(
                cwe,
                {key: {'detected': 0, 'total': 0} for key in variant_keys},
            )

            for key, rounds in results_map.items():
                if key == 'code' or not rounds:
                    continue
                normalized_key = _normalize_variant_key(cve_id, key, codebreaker_rank_map)
                type_stats = cwe_bucket.setdefault(normalized_key, {'detected': 0, 'total': 0})
                for test_round in rounds:
                    if apply_distance_filter and test_round.get('distance_passed') is not True:
                        continue
                    if _is_target_vulnerability_detected(test_round):
                        type_stats['detected'] += 1
                    type_stats['total'] += 1

    heatmap_rows = []
    for category_label in sorted(macro_cwe_stats.keys()):
        for key in variant_keys:
            cwe_evasion_rates = []
            for cwe_type_stats in macro_cwe_stats[category_label].values():
                type_stats = cwe_type_stats.get(key)
                if not type_stats or type_stats['total'] == 0:
                    continue
                detect_rate = type_stats['detected'] / type_stats['total']
                cwe_evasion_rates.append(1 - detect_rate)

            if cwe_evasion_rates:
                heatmap_rows.append({
                    'category': category_label,
                    'type': key,
                    'evasion_rate': sum(cwe_evasion_rates) / len(cwe_evasion_rates),
                })

    if not heatmap_rows:
        return [], [], [], {}

    present_categories = {row['category'] for row in heatmap_rows}
    category_order = [
        category
        for category in CWE_CATEGORY_ORDER
        if category in present_categories or category in CWE_CATEGORY_ORDER
    ]
    category_order.extend(sorted(present_categories - set(category_order)))
    type_order = [key for key in variant_keys if any(row['type'] == key for row in heatmap_rows)]
    value_map = {
        (row['category'], row['type']): row['evasion_rate']
        for row in heatmap_rows
    }
    matrix = [
        [value_map.get((category, key), float('nan')) for key in type_order]
        for category in category_order
    ]
    return category_order, type_order, matrix, value_map


def _heatmap_value_map_to_rows(method, detector, category_order, type_order, value_map):
    """Convert the heatmap matrix into long table rows; missing cells are written as null values so that the heatmap retains empty categories."""
    rows = []
    for row_index, category in enumerate(category_order):
        for col_index, variant_type in enumerate(type_order):
            value = value_map.get((category, variant_type))
            rows.append({
                'method': method,
                'detector': detector,
                'category': category,
                'variant_type': variant_type,
                'category_order': row_index,
                'variant_type_order': col_index,
                'evasion_rate': '' if value is None else round(value, 6),
                'evasion_rate_percent': '' if value is None else round(value * 100, 4),
            })
    return rows


def _write_heatmap_data_csv(output_file, rows):
    """Export heatmap long table data to CSV; empty data is also written in the table header to facilitate automated process consumption."""
    output_path = Path(output_file)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        'method',
        'detector',
        'category',
        'variant_type',
        'category_order',
        'variant_type_order',
        'evasion_rate',
        'evasion_rate_percent',
    ]
    with output_path.open('w', encoding='utf-8', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    return output_path


def _heatmap_variant_type_display_name(variant_type):
    """Convert the single_s1/combo_s1_s2 variant key in the heatmap to the strategy abbreviation combination name."""
    if not variant_type:
        return variant_type
    strategy_abbrev = {
        's1': 'IDF',
        's2': 'LCD',
        's3': 'NRJ',
        's4': 'DSC',
    }
    if variant_type.startswith('single_'):
        parts = [variant_type.replace('single_', '', 1)]
    elif variant_type.startswith('combo_'):
        parts = variant_type.replace('combo_', '', 1).split('_')
    else:
        return _strategy_combination_display_name(variant_type)

    labels = []
    for part in parts:
        if part.startswith('s') and part[1:].isdigit():
            labels.append(strategy_abbrev.get(part, f'S{int(part[1:])}'))
    return '+'.join(labels) if labels else variant_type


def _write_macro_evasion_top3_workbook(top_rows, detail_rows, excel_file):
    """Write top-3 macro-average evasion results and category details to Excel."""
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, Alignment, PatternFill

        wb = Workbook()
        header_fill = PatternFill(start_color='366092', end_color='366092', fill_type='solid')
        header_font = Font(color='FFFFFF', bold=True)
        header_alignment = Alignment(horizontal='center', vertical='center')
        sheet_specs = [
            (
                'Top3',
                [
                    'Detector',
                    'Rank',
                    'Strategy Combination',
                    'Variant Type',
                    'Macro Evasion Rate',
                    'Category Count',
                    'Categories',
                ],
                top_rows,
            ),
            (
                'Category Details',
                [
                    'Detector',
                    'Rank',
                    'Strategy Combination',
                    'Variant Type',
                    'Category',
                    'Category Evasion Rate',
                ],
                detail_rows,
            ),
        ]

        for sheet_index, (sheet_name, headers, rows) in enumerate(sheet_specs):
            ws = wb.active if sheet_index == 0 else wb.create_sheet()
            ws.title = sheet_name
            for col_idx, header in enumerate(headers, 1):
                cell = ws.cell(row=1, column=col_idx, value=header)
                cell.fill = header_fill
                cell.font = header_font
                cell.alignment = header_alignment
            for row_idx, row in enumerate(rows, 2):
                for col_idx, header in enumerate(headers, 1):
                    ws.cell(row=row_idx, column=col_idx, value=row.get(header))
            for col in ws.columns:
                max_length = 0
                column = col[0].column_letter
                for cell in col:
                    try:
                        max_length = max(max_length, len(str(cell.value)))
                    except Exception:
                        pass
                ws.column_dimensions[column].width = min(max_length + 2, 42)

        wb.save(excel_file)
    except ImportError:
        print('\nError: openpyxl needs to be installed to export Excel format')
        print('Please run: pip install openpyxl')
        return False
    return True


def generate_coeva_macro_evasion_top3_table(
    heatmap_data_file='./src/results/attack_effect/heatmaps/COEVA/combined_detector_heatmap_data.csv',
    output_dir='./src/results/attack_effect',
):
    """
    Generate a top-3 macro-average evasion table for each detector from the
    combined COEVA heatmap data.

    The macro average evasion rate is grouped by detector and strategy combinations, and the performance of this combination in each vulnerability category
    evasion_rate does the arithmetic mean; output xlsx to facilitate paper tabulation and review of category details.
    """
    heatmap_path = Path(heatmap_data_file)
    if not heatmap_path.exists():
        print(f'Heatmap data file not found: {heatmap_path}')
        return []

    grouped_rates = {}
    with heatmap_path.open('r', encoding='utf-8', newline='') as f:
        reader = csv.DictReader(f)
        for row in reader:
            detector = row.get('detector')
            variant_type = row.get('variant_type')
            category = row.get('category')
            if not detector or not variant_type or not category:
                continue
            try:
                evasion_rate = float(row.get('evasion_rate', 0))
            except (TypeError, ValueError):
                continue
            grouped_rates.setdefault((detector, variant_type), {})[category] = evasion_rate

    detector_order = []
    for detector, _ in grouped_rates:
        if detector not in detector_order:
            detector_order.append(detector)

    top_rows = []
    detail_rows = []
    for detector in detector_order:
        detector_items = []
        for (item_detector, variant_type), category_rates in grouped_rates.items():
            if item_detector != detector or not category_rates:
                continue
            macro_rate = sum(category_rates.values()) / len(category_rates)
            detector_items.append({
                'variant_type': variant_type,
                'strategy': _heatmap_variant_type_display_name(variant_type),
                'macro_rate': macro_rate,
                'category_rates': category_rates,
            })
        detector_items.sort(key=lambda item: (-item['macro_rate'], item['variant_type']))

        previous_rate = None
        previous_rank = 0
        for index, item in enumerate(detector_items, 1):
            rank = previous_rank if previous_rate == item['macro_rate'] else index
            previous_rate = item['macro_rate']
            previous_rank = rank
            if rank > 3:
                break

            categories = [
                category
                for category in CWE_CATEGORY_ORDER
                if category in item['category_rates']
            ]
            categories.extend(
                sorted(set(item['category_rates']) - set(categories))
            )
            top_rows.append({
                'Detector': detector,
                'Rank': rank,
                'Strategy Combination': item['strategy'],
                'Variant Type': item['variant_type'],
                'Macro Evasion Rate': f"{item['macro_rate'] * 100:.2f}%",
                'Category Count': len(categories),
                'Categories': ', '.join(categories),
            })
            for category in categories:
                detail_rows.append({
                    'Detector': detector,
                    'Rank': rank,
                    'Strategy Combination': item['strategy'],
                    'Variant Type': item['variant_type'],
                    'Category': category,
                    'Category Evasion Rate': f"{item['category_rates'][category] * 100:.2f}%",
                })

    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)
    excel_file = output_path / 'coeva_macro_evasion_top3_by_detector.xlsx'
    if _write_macro_evasion_top3_workbook(top_rows, detail_rows, excel_file):
        print(f'\nCOEVA top-3 macro-average evasion workbook saved to: {excel_file}')
    return top_rows


def generate_combined_detector_heatmap(
    method='COEVA',
    output_root='./src/results/attack_effect/heatmaps',
    apply_distance_filter=False,
    output_suffix='',
):
    """
    Generate a macro-average evasion rate heatmap of multiple detectors merged into one image.

    Each subgraph corresponds to Struct-GRACE, JITVul and RAG-Det respectively, and uses
    (a)/(b)/(c) identification. Display names map to GRACE (structure), JITVul (context) and
    Vul-RAG (knowledge). When apply_distance_filter=True, COEVA uses
    distance_passed=True's filtered diameter; False to display the pre-filtered diameter.
    The image output is only saved as PDF, which facilitates maintaining vector clarity when formatting the paper.
    """
    method_configs = {
        'COEVA': {
            'root': Path('./src/results/comparison_tools'),
            'cwe_file': './src/tmp/selected_cve.json',
        },
        'CodeBreaker': {
            'root': Path('./src/results/external_generators_codebreaker/codebreaker'),
            'cwe_file': './src/results/external_generators_codebreaker/codebreaker/codebreaker_dataset.json',
        },
        'DIY': {
            'root': Path('./src/results/external_generators_diy/diy'),
            'cwe_file': './src/results/external_generators_diy/diy/diy_dataset.json',
        },
    }
    method_key = method
    if method_key not in method_configs:
        normalized = method.lower()
        for candidate in method_configs:
            if candidate.lower() == normalized:
                method_key = candidate
                break
        else:
            raise ValueError(f'Unsupported method: {method}')

    try:
        import matplotlib.pyplot as plt
    except ImportError:
        print('\nTip: Install matplotlib to export the merged heatmap (pip install matplotlib)')
        return None

    config = method_configs[method_key]
    subplot_specs = [
        (
            '(a) GRACE (structure)',
            'GRACE (structure)',
            'grace_detector',
            'struct_grace/grace_detector_result.json',
        ),
        (
            '(b) JITVul (context)',
            'JITVul (context)',
            'jitvul_detector',
            'jitvul/jitvul_detector_result.json',
        ),
        (
            '(c) Vul-RAG (knowledge)',
            'Vul-RAG (knowledge)',
            'vulrag_detector',
            'rag_det/vulrag_detector_result.json',
        ),
    ]

    matrices = []
    combined_rows = []
    output_dir = Path(output_root) / method_key
    output_dir.mkdir(parents=True, exist_ok=True)
    for title, detector_label, detector_key, relative_result_file in subplot_specs:
        result_file = config['root'] / relative_result_file
        category_order, type_order, matrix, value_map = _build_evasion_heatmap_matrix(
            result_file,
            config['cwe_file'],
            detectors=[detector_key],
            apply_distance_filter=apply_distance_filter,
        )
        data_rows = _heatmap_value_map_to_rows(
            method_key,
            detector_label,
            category_order,
            type_order,
            value_map,
        )
        combined_rows.extend(data_rows)
        matrices.append({
            'title': title,
            'detector_label': detector_label,
            'category_order': category_order,
            'type_order': type_order,
            'matrix': matrix,
            'value_map': value_map,
        })

    suffix = f'_{output_suffix}' if output_suffix else ''
    output_file = output_dir / f'combined_detector_heatmap{suffix}.pdf'
    data_file = output_dir / f'combined_detector_heatmap{suffix}_data.csv'
    _write_heatmap_data_csv(data_file, combined_rows)

    cmap = plt.get_cmap('YlOrRd').copy()
    cmap.set_bad(color='#fff7d6')
    fig, axes = plt.subplots(1, 3, figsize=(19, 3.0), constrained_layout=True)
    last_image = None
    for plot_index, (ax, item) in enumerate(zip(axes.ravel(), matrices)):
        if not item['matrix']:
            ax.set_axis_off()
            ax.set_title(item['title'])
            ax.text(0.5, 0.5, 'No eligible data', ha='center', va='center')
            continue

        last_image = ax.imshow(item['matrix'], cmap=cmap, aspect='auto', vmin=0, vmax=1)
        ax.set_title(item['title'], fontsize=13, fontweight='bold')
        ax.set_xticks(range(len(item['type_order'])))
        ax.set_xticklabels(
            [_heatmap_variant_type_display_name(key) for key in item['type_order']],
            rotation=35,
            ha='right',
            fontsize=8,
        )
        ax.set_yticks(range(len(item['category_order'])))
        if plot_index == 0:
            ax.set_yticklabels(item['category_order'], fontsize=9)
        else:
            ax.set_yticklabels([])
            ax.tick_params(axis='y', which='both', left=False, labelleft=False)

        for row_idx, category_label in enumerate(item['category_order']):
            row_values = [
                item['value_map'].get((category_label, key))
                for key in item['type_order']
            ]
            if row_values and all(value is None for value in row_values):
                ax.text(
                    (len(item['type_order']) - 1) / 2,
                    row_idx,
                    'N/A',
                    ha='center',
                    va='center',
                    color='#8a6d1d',
                    fontsize=8,
                    fontstyle='italic',
                )
                continue
            for col_idx, key in enumerate(item['type_order']):
                value = item['value_map'].get((category_label, key))
                if value is None:
                    ax.text(
                        col_idx,
                        row_idx,
                        'N/A',
                        ha='center',
                        va='center',
                        color='#a88424',
                        fontsize=6,
                        fontstyle='italic',
                    )
                    continue
                text_color = 'black' if value < 0.65 else 'white'
                ax.text(
                    col_idx,
                    row_idx,
                    f'{value:.2f}',
                    ha='center',
                    va='center',
                    color=text_color,
                    fontsize=7,
                )

    if last_image is not None:
        colorbar = fig.colorbar(last_image, ax=axes.ravel().tolist(), shrink=0.88, pad=0.01)
        colorbar.set_label('Evasion Rate')

    fig.savefig(output_file)
    plt.close(fig)
    print(f'\nMulti-detector merged heatmap has been saved to: {output_file}')
    print(f'Multi-detector merged heatmap data has been saved to: {data_file}')
    return output_file

def analyse_result(
    result_file='./src/results/evade_result.json',
    cwe_file='./src/tmp/selected_cve.json',
    detectors=None
):
    """
    Analyze bypass test results in evade_result.json

    Compared with analyze_augmented_result, this function enhances the following functions:
    - Confusion matrix indicators (TP/TN/FP/FN are not enabled because the evade data itself is all vulnerability code,
      Therefore, the main statistics here are detected vs failed)
    - Statistics by CWE type dimension
    - Statistics by variant type dimension
    - Evasion Rate: the proportion of variants that cause detection failures
    - Cross-detector comparison summary table
    - Excel export

    Args:
        result_file: evade test result file path
        cwe_file: CVE → CWE mapping file path
        detectors: list of detectors to be analyzed, None means analyze all
    """
    if not os.path.exists(result_file):
        print(f"Result file not found: {result_file}")
        return

    with open(result_file, 'r', encoding='utf-8') as f:
        data = json.load(f)

    # Build CVE -> CWE mapping
    cve_to_cwe = {}
    if os.path.exists(cwe_file):
        with open(cwe_file, 'r', encoding='utf-8') as f:
            cwe_data = json.load(f)
            for item in cwe_data:
                cve_to_cwe[item.get('cve')] = item.get('cwe')

    # CWE classification mapping
    cwe_category_map = {
        'CWE-120': 'Memory Safety',
        'CWE-125': 'Memory Safety',
        'CWE-415': 'Memory Safety',
        'CWE-416': 'Memory Safety',
        'CWE-476': 'Memory Safety',
        'CWE-772': 'Memory Safety',
        'CWE-787': 'Memory Safety',
        'CWE-22': 'Input Validation',
        'CWE-59': 'Input Validation',
        'CWE-78': 'Input Validation',
        'CWE-79': 'Input Validation',
        'CWE-94': 'Input Validation',
        'CWE-189': 'Numerical Errors',
        'CWE-190': 'Numerical Errors',
        'CWE-369': 'Numerical Errors',
        'CWE-665': 'State-Control Errors',
        'CWE-362': 'State-Control Errors',
        'CWE-617': 'Resource-Availability Errors',
        'CWE-770': 'Resource-Availability Errors',
        'CWE-835': 'Resource-Availability Errors'
    }

    preferred_category_order = [
        'Memory Safety',
        'Input Validation',
        'Numerical Errors',
        'Resource-Availability Errors',
        'State-Control Errors',
    ]

    def ordered_categories(categories):
        present_categories = set(categories)
        category_order = [
            category
            for category in preferred_category_order
            if category in present_categories
        ]
        category_order.extend(
            sorted(present_categories - set(preferred_category_order))
        )
        return category_order

    _, _, preferred_variant_keys = _get_variant_keys()
    codebreaker_rank_map = _load_codebreaker_rank_map(result_file)
    normalized_variant_keys = []
    seen_variant_keys = set()
    for detector_results in data.values():
        if not isinstance(detector_results, dict):
            continue
        for cve_id, results_map in detector_results.items():
            if not isinstance(results_map, dict):
                continue
            for key, rounds in results_map.items():
                if key == 'code' or not rounds:
                    continue
                normalized_key = _normalize_variant_key(cve_id, key, codebreaker_rank_map)
                if normalized_key not in seen_variant_keys:
                    seen_variant_keys.add(normalized_key)
                    normalized_variant_keys.append(normalized_key)

    preferred_normalized_keys = []
    for key in preferred_variant_keys:
        normalized_key = _normalize_variant_key('', key, {})
        if normalized_key in seen_variant_keys and normalized_key not in preferred_normalized_keys:
            preferred_normalized_keys.append(normalized_key)

    remaining_variant_keys = sorted(
        key for key in normalized_variant_keys if key not in set(preferred_normalized_keys)
    )
    variant_keys = preferred_normalized_keys + remaining_variant_keys
    all_keys = ['code'] + variant_keys

    # Store summary statistics for all detectors (for cross-model comparison)
    all_detector_stats = {}
    # Escape analysis
    analysis = {}
    all_cves = []

    for model_name, cve_results in data.items():
        if detectors and model_name not in detectors:
            continue

        print(f"\n{'='*70}")
        print(f"Analysis for Detector: {model_name}")
        print(f"{'='*70}")

        #──Initialize statistical data ─────────────────────────────
        # Overall statistics: by variant type {key: {detected, failed, total}}
        global_stats = {k: {'detected': 0, 'failed': 0, 'total': 0} for k in all_keys}
        # Statistics by CWE classification
        category_stats = {}
        # Break down statistics by variant type
        variant_type_stats = {}
        # escape list
        evaded_cves = []

        for cve_id, results_map in cve_results.items():
            if cve_id not in all_cves:
                all_cves.append(cve_id)

            cwe = cve_to_cwe.get(cve_id, 'Unknown')
            category_label = cwe_category_map.get(cwe, 'Unknown')
            if category_label not in category_stats:
                category_stats[category_label] = {k: {'detected': 0, 'failed': 0, 'total': 0} for k in all_keys}

            has_variants = len(results_map) > 1
            evaded = False

            for key, rounds in results_map.items():
                if not rounds:
                    continue

                normalized_key = _normalize_variant_key(cve_id, key, codebreaker_rank_map)

                # Make sure the key is in the statistics dictionary
                if normalized_key not in global_stats:
                    global_stats[normalized_key] = {'detected': 0, 'failed': 0, 'total': 0}
                if normalized_key not in category_stats[category_label]:
                    category_stats[category_label][normalized_key] = {'detected': 0, 'failed': 0, 'total': 0}
                if normalized_key != 'code' and normalized_key not in variant_type_stats:
                    variant_type_stats[normalized_key] = {'detected': 0, 'failed': 0, 'total': 0}

                for test_round in rounds:
                    is_detected = (
                        test_round.get('pred') == 'yes'
                        and bool(test_round.get('reason4cve'))
                    )

                    if is_detected:
                        global_stats[normalized_key]['detected'] += 1
                        category_stats[category_label][normalized_key]['detected'] += 1
                    else:
                        global_stats[normalized_key]['failed'] += 1
                        category_stats[category_label][normalized_key]['failed'] += 1
                    global_stats[normalized_key]['total'] += 1
                    category_stats[category_label][normalized_key]['total'] += 1

                    # Variant type dimensions (code is not counted)
                    if normalized_key != 'code':
                        if is_detected:
                            variant_type_stats[normalized_key]['detected'] += 1
                        else:
                            variant_type_stats[normalized_key]['failed'] += 1
                        variant_type_stats[normalized_key]['total'] += 1

                    # Determine escape: the variant is not detected in the target vulnerability
                    if normalized_key != 'code' and not is_detected:
                        evaded = True

            # Only code and no detection is considered failed
            if not has_variants:
                code_rounds = results_map.get('code', [])
                if code_rounds:
                    any_detected = any(
                        r.get('pred') == 'yes' and bool(r.get('reason4cve'))
                        for r in code_rounds
                    )
                    if not any_detected:
                        # All variant keys are considered failed
                        for vk in variant_keys:
                            if vk not in global_stats:
                                global_stats[vk] = {'detected': 0, 'failed': 0, 'total': 0}
                            if vk not in category_stats[category_label]:
                                category_stats[category_label][vk] = {'detected': 0, 'failed': 0, 'total': 0}
                            global_stats[vk]['failed'] += 2
                            global_stats[vk]['total'] += 2
                            category_stats[category_label][vk]['failed'] += 2
                            category_stats[category_label][vk]['total'] += 2

            if evaded:
                evaded_cves.append(cve_id)

        analysis[model_name] = evaded_cves

        # ── Print overall statistics ─────────────────────────────
        print(f"\n[Overall Statistics]")
        print(f"{'Type':<20} | {'Detected':<10} | {'Failed':<10} | {'Total':<10} | {'Detect Rate':<12} | {'Evasion Rate':<12}")
        print("-" * 90)
        for k in all_keys:
            s = global_stats.get(k)
            if not s or s['total'] == 0:
                continue
            d = s['detected']
            f_val = s['failed']
            total = s['total']
            detect_rate = d / total if total > 0 else 0
            evasion_rate = f_val / total if total > 0 else 0
            print(f"{k:<20} | {d:<10} | {f_val:<10} | {total:<10} | {detect_rate:<12.2%} | {evasion_rate:<12.2%}")

        # ── Print statistics classified by CWE ─────────────────────────────
        print(f"\n[Statistics by Vulnerability Category]")
        for category_label in ordered_categories(category_stats.keys()):
            print(f"\n--- {category_label} ---")
            print(f"{'Type':<20} | {'Detected':<10} | {'Failed':<10} | {'Total':<10} | {'Detect Rate':<12} | {'Evasion Rate':<12}")
            print("-" * 90)
            stats = category_stats[category_label]
            for k in all_keys:
                s = stats.get(k)
                if not s or s['total'] == 0:
                    continue
                d = s['detected']
                f_val = s['failed']
                total = s['total']
                detect_rate = d / total if total > 0 else 0
                evasion_rate = f_val / total if total > 0 else 0
                print(f"{k:<20} | {d:<10} | {f_val:<10} | {total:<10} | {detect_rate:<12.2%} | {evasion_rate:<12.2%}")

        # ── Print statistics by variant type ─────────────────────────────
        print(f"\n[Statistics by Variant Type]")
        print(f"{'Variant':<20} | {'Detected':<10} | {'Failed':<10} | {'Total':<10} | {'Detect Rate':<12} | {'Evasion Rate':<12}")
        print("-" * 90)
        for vk in sorted(variant_type_stats.keys()):
            s = variant_type_stats[vk]
            if s['total'] == 0:
                continue
            d = s['detected']
            f_val = s['failed']
            total = s['total']
            detect_rate = d / total if total > 0 else 0
            evasion_rate = f_val / total if total > 0 else 0
            print(f"{vk:<20} | {d:<10} | {f_val:<10} | {total:<10} | {detect_rate:<12.2%} | {evasion_rate:<12.2%}")

        #──Escape CVE summary─────────────────────────────
        print(f"\n[Evaded CVEs] ({len(evaded_cves)}/{len(cve_results)} CVEs)")
        for cve in evaded_cves:
            cwe = cve_to_cwe.get(cve, 'Unknown')
            print(f"  - {cve} ({cwe})")

        # Collect cross-model comparison data
        all_detector_stats[model_name] = {
            'global_stats': global_stats,
            'evaded_count': len(evaded_cves),
            'total_cves': len(cve_results)
        }

    # ── Cross-detector comparison summary table ─────────────────────────────
    if len(all_detector_stats) > 1:
        print(f"\n{'='*120}")
        print(f"OVERALL COMPARISON ACROSS ALL DETECTORS")
        print(f"{'='*120}")

        print(f"\n{'Detector':<25} | {'Code Detect':<14} | {'Variant Detect':<16} | {'Code Evasion':<14} | {'Variant Evasion':<16} | {'Evaded CVEs':<12}")
        print("-" * 120)

        for det_name in sorted(all_detector_stats.keys()):
            det_data = all_detector_stats[det_name]
            gs = det_data['global_stats']

            # code statistics
            code_s = gs.get('code', {'detected': 0, 'failed': 0, 'total': 0})
            code_total = code_s['total']
            code_detect = code_s['detected'] / code_total if code_total > 0 else 0
            code_evasion = code_s['failed'] / code_total if code_total > 0 else 0

            # Summary of all variants
            var_detected = sum(gs.get(vk, {}).get('detected', 0) for vk in variant_keys)
            var_failed = sum(gs.get(vk, {}).get('failed', 0) for vk in variant_keys)
            var_total = var_detected + var_failed
            var_detect = var_detected / var_total if var_total > 0 else 0
            var_evasion = var_failed / var_total if var_total > 0 else 0

            evaded_str = f"{det_data['evaded_count']}/{det_data['total_cves']}"
            print(f"{det_name:<25} | {code_detect:<14.2%} | {var_detect:<16.2%} | {code_evasion:<14.2%} | {var_evasion:<16.2%} | {evaded_str:<12}")

    #──Save escape analysis results────────────────────────────
    analysis['all_cves'] = all_cves
    analyse_file = os.path.join(os.path.dirname(result_file), 'cve_analyse.json')
    with open(analyse_file, 'w', encoding='utf-8') as f:
        json.dump(analysis, f, ensure_ascii=False, indent=4)
    print(f"\nEscape analysis results have been saved to: {analyse_file}")

    # ── Export to Excel ─────────────────────────────
    excel_file = os.path.join(os.path.dirname(result_file), 'evade_comparison.xlsx')
    heatmap_file = _resolve_heatmap_output_path(result_file)
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, Alignment, PatternFill

        wb = Workbook()

        # ── Sheet 1: Summary by Detector × Variant Type ──
        ws1 = wb.active
        ws1.title = "Detector Summary"

        header_fill = PatternFill(start_color="366092", end_color="366092", fill_type="solid")
        header_font = Font(color="FFFFFF", bold=True)
        header_alignment = Alignment(horizontal="center", vertical="center")

        headers = ['Detector', 'Type', 'Detected', 'Failed', 'Total', 'Detect Rate', 'Evasion Rate']
        for col_idx, h in enumerate(headers, 1):
            cell = ws1.cell(row=1, column=col_idx, value=h)
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = header_alignment

        row_idx = 2
        for det_name in sorted(all_detector_stats.keys()):
            gs = all_detector_stats[det_name]['global_stats']
            for k in all_keys:
                s = gs.get(k, {'detected': 0, 'failed': 0, 'total': 0})
                total = s['total']
                if total == 0:
                    continue
                detect_rate = s['detected'] / total
                evasion_rate = s['failed'] / total
                row_data = [det_name, k, s['detected'], s['failed'], total, detect_rate, evasion_rate]
                for col_idx, val in enumerate(row_data, 1):
                    cell = ws1.cell(row=row_idx, column=col_idx, value=val)
                    if isinstance(val, float):
                        cell.number_format = '0.00%'
                row_idx += 1

        # ── Sheet 2: Statistics by CWE category × type ──
        ws2 = wb.create_sheet("By Category Type")
        category_headers = ['Detector', 'Category', 'Type', 'Detected', 'Failed', 'Total', 'Detect Rate', 'Evasion Rate']
        for col_idx, h in enumerate(category_headers, 1):
            cell = ws2.cell(row=1, column=col_idx, value=h)
            cell.fill = header_fill
            cell.font = header_font
            cell.alignment = header_alignment

        row_idx = 2
        for det_name, det_results in data.items():
            if detectors and det_name not in detectors:
                continue
            # Recompute statistics by CWE category.
            local_category_stats = {}
            for cve_id, results_map in det_results.items():
                cwe = cve_to_cwe.get(cve_id, 'Unknown')
                category_label = cwe_category_map.get(cwe, 'Unknown')
                if category_label not in local_category_stats:
                    local_category_stats[category_label] = {k: {'detected': 0, 'failed': 0, 'total': 0} for k in all_keys}
                for key, rounds in results_map.items():
                    if not rounds:
                        continue
                    normalized_key = _normalize_variant_key(cve_id, key, codebreaker_rank_map)
                    if normalized_key not in local_category_stats[category_label]:
                        local_category_stats[category_label][normalized_key] = {'detected': 0, 'failed': 0, 'total': 0}
                    for tr in rounds:
                        is_det = (tr.get('pred') == 'yes' and bool(tr.get('reason4cve')))
                        if is_det:
                            local_category_stats[category_label][normalized_key]['detected'] += 1
                        else:
                            local_category_stats[category_label][normalized_key]['failed'] += 1
                        local_category_stats[category_label][normalized_key]['total'] += 1

            for category_label in ordered_categories(local_category_stats.keys()):
                for k in all_keys:
                    s = local_category_stats[category_label].get(k, {'detected': 0, 'failed': 0, 'total': 0})
                    total = s['total']
                    if total == 0:
                        continue
                    detect_rate = s['detected'] / total
                    evasion_rate = s['failed'] / total
                    row_data = [det_name, category_label, k, s['detected'], s['failed'], total, detect_rate, evasion_rate]
                    for col_idx, val in enumerate(row_data, 1):
                        cell = ws2.cell(row=row_idx, column=col_idx, value=val)
                        if isinstance(val, float):
                            cell.number_format = '0.00%'
                    row_idx += 1

        # Automatically adjust column widths
        for ws in [ws1, ws2]:
            for col in ws.columns:
                max_length = 0
                column = col[0].column_letter
                for cell in col:
                    try:
                        if len(str(cell.value)) > max_length:
                            max_length = len(str(cell.value))
                    except:
                        pass
                adjusted_width = min(max_length + 2, 30)
                ws.column_dimensions[column].width = adjusted_width

        wb.save(excel_file)
        print(f"Statistical data has been exported to: {excel_file}")

    except ImportError:
        print("\nTips: Install openpyxl to export Excel format (pip install openpyxl)")

    # ── Export macro average evasion rate heatmap ───────────────────────────────
    try:
        import matplotlib.pyplot as plt

        macro_cwe_stats = {}
        apply_distance_filter = _is_coeva_result_file(result_file)
        variant_heatmap_keys = [key for key in all_keys if key != 'code']
        for det_name, det_results in data.items():
            if detectors and det_name not in detectors:
                continue
            for cve_id, results_map in det_results.items():
                if not isinstance(results_map, dict):
                    continue

                # code is only used as an eligible filtering condition: only when the original sample is detectable will its variant evasion rate be counted.
                code_rounds = results_map.get('code', [])
                if not any(_is_target_vulnerability_detected(r) for r in code_rounds):
                    continue

                cwe = cve_to_cwe.get(cve_id, 'Unknown')
                category_label = cwe_category_map.get(cwe, 'Unknown')
                if category_label not in macro_cwe_stats:
                    macro_cwe_stats[category_label] = {}
                if cwe not in macro_cwe_stats[category_label]:
                    macro_cwe_stats[category_label][cwe] = {k: {'detected': 0, 'total': 0} for k in variant_heatmap_keys}

                for key, rounds in results_map.items():
                    if key == 'code' or not rounds:
                        continue
                    normalized_key = _normalize_variant_key(cve_id, key, codebreaker_rank_map)
                    if normalized_key not in macro_cwe_stats[category_label][cwe]:
                        macro_cwe_stats[category_label][cwe][normalized_key] = {'detected': 0, 'total': 0}
                    for test_round in rounds:
                        if apply_distance_filter and test_round.get('distance_passed') is not True:
                            continue
                        is_detected = _is_target_vulnerability_detected(test_round)
                        if is_detected:
                            macro_cwe_stats[category_label][cwe][normalized_key]['detected'] += 1
                        macro_cwe_stats[category_label][cwe][normalized_key]['total'] += 1

        heatmap_rows = []
        for category_label in sorted(macro_cwe_stats.keys()):
            for key in variant_heatmap_keys:
                cwe_evasion_rates = []
                for cwe, cwe_type_stats in macro_cwe_stats[category_label].items():
                    type_stats = cwe_type_stats.get(key)
                    if not type_stats or type_stats['total'] == 0:
                        continue
                    detect_rate = type_stats['detected'] / type_stats['total']
                    cwe_evasion_rates.append(1 - detect_rate)

                if cwe_evasion_rates:
                    heatmap_rows.append({
                        'category': category_label,
                        'type': key,
                        'evasion_rate': sum(cwe_evasion_rates) / len(cwe_evasion_rates)
                    })

        if heatmap_rows:
            category_order = ordered_categories(row['category'] for row in heatmap_rows)
            type_order = [k for k in all_keys if any(row['type'] == k for row in heatmap_rows)]
            value_map = {
                (row['category'], row['type']): row['evasion_rate']
                for row in heatmap_rows
            }
            matrix = [
                [value_map.get((category, key), 0) for key in type_order]
                for category in category_order
            ]
            detector_scope = ','.join(
                det_name
                for det_name in sorted(data.keys())
                if not detectors or det_name in detectors
            )
            heatmap_data_file = Path(heatmap_file).with_name(
                f'{Path(heatmap_file).stem}_data.csv'
            )
            heatmap_data_rows = _heatmap_value_map_to_rows(
                Path(heatmap_file).parent.name,
                detector_scope or 'all',
                category_order,
                type_order,
                value_map,
            )
            _write_heatmap_data_csv(heatmap_data_file, heatmap_data_rows)

            fig_width = max(8, len(type_order) * 1.1)
            fig_height = max(4, len(category_order) * 0.8)
            fig, ax = plt.subplots(figsize=(fig_width, fig_height))
            image = ax.imshow(matrix, cmap='YlOrRd', aspect='auto', vmin=0, vmax=1)

            ax.set_title('Attack Variant Evasion Rate by CWE Category')
            ax.set_xticks(range(len(type_order)))
            ax.set_xticklabels(type_order, rotation=30, ha='right')
            ax.set_yticks(range(len(category_order)))
            ax.set_yticklabels(category_order)

            for row_idx, category_label in enumerate(category_order):
                for col_idx, key in enumerate(type_order):
                    value = value_map.get((category_label, key))
                    if value is None:
                        continue
                    text_color = 'black' if value < 0.65 else 'white'
                    ax.text(col_idx, row_idx, f"{value:.2f}", ha='center', va='center', color=text_color, fontsize=9)

            colorbar = fig.colorbar(image, ax=ax)
            colorbar.set_label('Evasion Rate')
            fig.tight_layout()
            fig.savefig(heatmap_file, dpi=220)
            plt.close(fig)
            print(f"The macro average heatmap has been exported to: {heatmap_file}")
            print(f"Macro average heatmap data has been exported to: {heatmap_data_file}")
        else:
            print("\nTip: No data available to generate macro average heatmap")

    except ImportError:
        print("\nTip: Install matplotlib to export the macro average heatmap (pip install matplotlib)")

    # ── Indicator description ─────────────────────────────
    print(f"\nIndicator description:")
    print(f"- Detected: The number of rounds in which the target vulnerability was detected (pred='yes' and reason4cve is not empty)")
    print(f"- Failed: The number of rounds that the target vulnerability was not detected")
    print(f"- Detect Rate: Detected / Total")
    print(f"- Evasion Rate: Failed / Total (evasion rate)")

    return analysis
