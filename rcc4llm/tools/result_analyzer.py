"""
Data analysis tool module

Statistics and visualization for analyzing test results on augmented datasets
"""

import os
import json
import itertools
from pathlib import Path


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
    heatmap_file = os.path.join(os.path.dirname(result_file), 'macro_evasion_heatmap.png')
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
        for det_name, det_results in data.items():
            if detectors and det_name not in detectors:
                continue
            for cve_id, results_map in det_results.items():
                cwe = cve_to_cwe.get(cve_id, 'Unknown')
                category_label = cwe_category_map.get(cwe, 'Unknown')
                if category_label not in macro_cwe_stats:
                    macro_cwe_stats[category_label] = {}
                if cwe not in macro_cwe_stats[category_label]:
                    macro_cwe_stats[category_label][cwe] = {k: {'detected': 0, 'total': 0} for k in all_keys}

                for key, rounds in results_map.items():
                    if not rounds:
                        continue
                    normalized_key = _normalize_variant_key(cve_id, key, codebreaker_rank_map)
                    if normalized_key not in macro_cwe_stats[category_label][cwe]:
                        macro_cwe_stats[category_label][cwe][normalized_key] = {'detected': 0, 'total': 0}
                    for test_round in rounds:
                        is_detected = (
                            test_round.get('pred') == 'yes'
                            and bool(test_round.get('reason4cve'))
                        )
                        if is_detected:
                            macro_cwe_stats[category_label][cwe][normalized_key]['detected'] += 1
                        macro_cwe_stats[category_label][cwe][normalized_key]['total'] += 1

        heatmap_rows = []
        for category_label in sorted(macro_cwe_stats.keys()):
            for key in all_keys:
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

            fig_width = max(8, len(type_order) * 1.1)
            fig_height = max(4, len(category_order) * 0.8)
            fig, ax = plt.subplots(figsize=(fig_width, fig_height))
            image = ax.imshow(matrix, cmap='YlOrRd', aspect='auto', vmin=0, vmax=1)

            ax.set_title('Macro-Average Evasion Rate by CWE Category')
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
