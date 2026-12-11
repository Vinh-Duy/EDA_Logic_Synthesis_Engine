# Reproduce the experimental analysis

This package covers the completed 38-circuit evaluation. It contains the exact input AAGs, frozen schedule, sanitized observation export, paired results and reproducible figures. The complete host-bound qualification and proof archive is retained privately. This workflow reanalyzes recorded observations and requires only Python 3.10 or newer. It launches no optimization or solver jobs.

- [Benchmark protocol](PROTOCOL.md) describes the arms, families, eligibility policy, comparisons and timing boundaries.
- [Dataset manifest](dataset.json), [scheduled configurations](schedule.json) and [checksums](SHA256SUMS) identify the 38 original [AAG inputs](inputs/). The [generator](scripts/generators.py) includes the frozen family parameters and DAG seed allocation.
- [Observations](results/observations.csv) contains all 342 scored rows. [Circuit pairs](results/paired-circuits.csv) contains 380 rows. [Comparison strata](results/comparison-strata.csv) contains 534 rows for 178 groups with three endpoints each. See the [data dictionary](results/DATA_DICTIONARY.md).
- [Verification](VERIFICATION.md) describes the primary and secondary checks. [Threats to validity](LIMITATIONS.md) describes claim boundaries.

Run from the repository root using a fresh output directory.

```sh
(cd experiments && shasum -a 256 -c SHA256SUMS)
(cd experiments/results && shasum -a 256 -c SHA256SUMS)

out=$(mktemp -d)
python3 -B experiments/scripts/reproduce_tables.py --output "$out/tables"
python3 -B experiments/scripts/render_figures.py --tables "$out/tables" --output "$out/figures"
python3 -B -m unittest discover -s experiments/scripts
```

The analysis resolves `dataset.json`, `schedule.json` and `inputs/` under `experiments/` by default, or under `--dataset DIRECTORY`. Use `--observations CSV` to select the input table. The script checks input digests and generator byte parity, schedule coverage, positional dimensions and depths, equivalence verdicts, work counters, and compact B2 consistency before producing tables. A malformed, duplicate or incomplete export fails validation.

`arm-totals.csv` gives the nine protocol/arm totals. `arm-coverage.csv` gives counts and timing summaries over 144 protocol/arm strata. `paired-circuits.csv` and `comparison-strata.csv` regenerate the shipped paired views. `summary.json` records coverage, output slots, verification counts, work and timing totals. Use the table keys in the [data dictionary](results/DATA_DICTIONARY.md) when comparing generated and shipped CSVs.

The [structural totals](figures/structural-results.svg), [reachable AND and depth trade-off](figures/structural-tradeoffs.svg) and [B5 paired outcomes](figures/b5-paired-outcomes.svg) regenerate as SVGs. The trade-off figure uses the common compact B2 reference for both protocols. Paired win, tie and loss comparisons stay within a protocol.

The original sequential campaign spanned 4,677.52 seconds from first ledger admission to last terminal commit. The export reproduces 2,946.39 seconds of primary verification out of 3,194.76 seconds of worker flow, or 92.23%. The campaign span includes time beyond worker flow and comes from the private ledger audit. These are descriptive timings on one host with one measurement per circuit and configuration.
