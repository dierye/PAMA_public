# Public result-analysis protocol

This document describes the minimum statistical information needed to
interpret the public PAMA tables and COEVA heatmaps. Raw detector responses,
generated variants, private datasets, intermediate repairs, and execution logs
are intentionally excluded.

## Target-vulnerability detection

A detector round counts as a target-vulnerability detection only when:

```text
prediction == "yes" and target-vulnerability reason is non-empty
```

Attack-effect statistics first restrict evaluation to CVEs whose original
code is detected under this rule.

For COEVA, each non-empty transformation-rule combination produces a separate
candidate variant and a separate result key. A "variant round" in the public
tables means one detector attempt on one such independently generated
strategy-combination variant.

## Table 5: overall attack effect

`src/results/attack_effect/table5_attack_effect_comparison__table_5.csv` reports:

- the number and rate of detected original CVEs;
- the number of evaluated variant rounds;
- detected and missed variant rounds;
- variant detection and evasion rates.

The evasion rate is:

```text
Variant Missed / Tested Variants
```

The average rows aggregate counts before calculating rates.

## Table 6: validation and distance filtering

The public Table 6 CSV table reports the number of generated and accepted
variants, pass rates, aggregate distance measurements, and attack-effect
statistics before and after validation.

Only accepted COEVA variants enter the filtered attack-effect denominator.
The detailed per-variant distance records are not included in the public
artifact.

## Table 7: COEVA strategy effect

`src/results/attack_effect/table7_coeva_strategy_detector_effect.csv`
aggregates the four COEVA rule families by detector. A combined strategy
contributes to every rule family it contains. Only eligible originals and
accepted variants are counted.

## COEVA heatmaps

Only COEVA heatmaps are published. They display variant evasion rates grouped
by CWE category and strategy type. Original-code outcomes are used for
eligibility but are not shown as heatmap strategy columns.

Heatmap values are CWE-level macro averages within each broader category.
They therefore need not equal the micro-averaged rates in Tables 5–7.
Machine-readable CSV data is included where available.

## Per-CVE summary

`src/results/comparison_tools/cve_analyse.json` is the only public per-CVE
summary. It contains aggregate CVE identifiers grouped by detector outcome and
does not contain source code, generated variants, prompts, or model responses.

## Public-data boundary

The public result directory contains only:

- the CSV tables corresponding to Tables 5–7;
- rendered COEVA heatmaps and their available CSV data;
- one aggregate COEVA per-CVE summary;
- generalized core-model aggregate JSON and CSV files.

Intermediate `summary.json` files, detailed distance records, external-method
heatmaps, backup files, and per-run outputs are outside the public release.
