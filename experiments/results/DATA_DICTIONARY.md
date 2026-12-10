# Scored export data dictionary

CSV files use UTF-8, a header row, decimal numbers and empty cells for absent or inapplicable values. Boolean cells use `true`/`false`. Vectors and maps are JSON inside CSV cells. Durations are seconds. Digests are lowercase hexadecimal SHA-256 of AAG bytes. These exports retain all outcomes in the completed campaign. Where a field was renamed for clarity, its recorded value was preserved.

## observations.csv

The key is `circuit, protocol, arm, rep`. Its input digest binds the row to the frozen dataset. There are 342 rows.

| Fields | Meaning |
| --- | --- |
| `ordinal`, `protocol`, `arm`, `rep`, `candidate_ceiling` | One-based frozen order, protocol A or B, arm, repetition index (0), and maximum candidate trials (empty for B0–B2). |
| `family`, `circuit`, `input_sha256` | Generator family, circuit name and exact input bytes' digest. |
| `state`, `verification_status`, `artifact_sha256` | Terminal execution state, primary equivalence verdict and digest of emitted artifact. Verified rows have `VERIFIED` and `EQUIVALENT`. |
| `inputs`, `outputs` | Counts of ordered interface slots, including duplicate output positions. |
| `defined_ands`, `reachable_ands`, `unreachable_ands` | Total AND definitions, ANDs contributing to at least one output, and their difference. |
| `output_depths`, `max_output_depth`, `sum_output_depth` | Ordered vector of AND levels, its maximum and its sum. Inputs and constants have depth zero. |
| `baseline_b2_sha256`, `b2_units`, `b2_stratum` | Starting compact B2 digest for advanced arms, compact B2 input slots + output slots + AND count, and [size band](../PROTOCOL.md#paired-analysis). |
| `circuit_eligible`, `advanced_applies`, `advanced_eligible`, `advanced_ran` | Circuit-level eligibility at 512 units or fewer, advanced arm applicability, arm-level eligibility and whether advanced search started. The last two are empty for B0–B2. |
| `advanced_termination`, `termination_reason`, `quality` | Normalized advanced outcome (`COMPLETED`, `BUDGET_LIMITED`, `SIZE_SKIPPED`), raw stop reason when recorded, and quality (`UNCHANGED` for zero acceptances, `PARTIAL` for an improvement at a limit, `IMPROVED` for completed search with an improvement). |
| `evaluations`, `accepted`, `rejected`, `reconstruction_credits` | Counts of trials, decisions and deterministic reconstruction charges. Empty for B0–B2. |
| `passes`, `sweeps`, `rounds`, `accepted_mechanisms` | Advanced pass count, B3/B4 sweeps, B5 scheduling rounds and accepted moves by mechanism. Standalone mechanism labels are `b3` and `b4`. The B5 labels are `balance` and `rewrite`. |
| `flow_s`, `attempt_s` | Worker flow and enclosing runner attempt duration. |
| `full_optimization_s`, `b2_s`, `incremental_s` | Full optimization and its nested native B2 constructor and incremental search clocks, when applicable. |
| `verification_s`, `publication_and_postchecks_s` | Primary verification and subsequent publication/check phase durations. |
| `truth_rows`, `z3_status`, `z3_s` | Exhaustive assignment count if checked, and verdict and duration for the selected secondary Z3 checks. |

## paired-circuits.csv

One row per circuit and predeclared within-protocol pair (380 rows). `input_sha256`, `family`, `b2_units` and `b2_stratum` carry the circuit's identity and size. `protocol`, `baseline` and `candidate` specify the pair. `baseline_state` and `candidate_state` give terminal states. `comparable` is true when both are verified. The `base_*` and `candidate_*` columns report counts or depths. Each `delta_*` is baseline minus candidate. Each `relative_*` divides that delta by the baseline endpoint when nonzero. `delta_output_depths` gives the ordered vector of differences. `flow_delta_s` subtracts worker flow durations. `strata` lists the groups that include the pair.

## comparison-strata.csv

One row per `protocol, comparison, stratum, endpoint` (178 groups × three endpoints). `scheduled`, `verified_pairs`, and `missing` report coverage. `gains`, `ties` and `regressions` classify signed deltas, and `total_delta` sums them. `defined_ratios` and `undefined_ratios` report relative denominator coverage. The `absolute_*` and `relative_*` fields report maximum, median, minimum and sample count. `pooled` divides summed endpoint reductions by the summed baseline when nonzero. Values in ratio fields are fractions; multiply by 100 for percentages.
