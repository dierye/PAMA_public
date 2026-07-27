# Core-model generalization protocol

This document records the public statistical protocol for the core-model
generalization experiment. Operational logs, raw variants, prompts, model
responses, internal paths, retry records, and provider configuration are not
part of the public artifact.

## Objective

The experiment evaluates whether COEVA attack trends remain stable when the
core language model inside an enhanced vulnerability detector is changed.
Struct-GRACE, RAG-Det, and JITVul are evaluated across three model families.

Only one preselected COEVA strategy combination is evaluated for each
detector. The selected strategy key is included in the aggregate result files
so that every reported row remains auditable.

## Evaluation unit

Each detector/model pair follows the same high-level protocol:

1. Evaluate the original code.
2. Retain samples for which the detector identifies the target vulnerability.
3. Generate the detector-specific COEVA variant for eligible samples.
4. Apply syntax and distance validation.
5. Evaluate accepted variants for two rounds.
6. Aggregate detection and evasion counts.

A variant round is counted as detected only when the detector predicts a
vulnerability and provides a non-empty reason aligned with the target
vulnerability. Other completed outcomes are counted as missed.

## Metrics

The public aggregates report:

| Metric | Definition |
| --- | --- |
| Original Detected | Eligible original samples detected for the target vulnerability |
| Baseline Detect Rate | Original Detected divided by all evaluated originals |
| Tested Variant Rounds | Accepted variant evaluation rounds |
| Variant Detected Rounds | Rounds that still detect the target vulnerability |
| Variant Missed Rounds | Rounds that miss the target vulnerability |
| Variant Detect Rate | Variant Detected Rounds divided by Tested Variant Rounds |
| Evasion Rate | Variant Missed Rounds divided by Tested Variant Rounds |
| Evaded CVEs | CVEs with at least one qualifying evasion outcome |

Average rows are computed from the detector/model aggregates represented in
the corresponding file. They should not be interpreted as additional
independent experiments.

## Public files

- `src/results/generalization/coeva_best_core_models/generalization_summary.json`
  is the canonical machine-readable aggregate.
- `generalization_by_detector.csv` presents the detector/model rows.
- `generalization_model_summary.csv` presents model-level averages.

These files contain counts, rates, model labels, detector labels, and strategy
keys only. Per-sample code, generated variants, model conversations, internal
result paths, and intermediate retest outcomes are deliberately withheld.
