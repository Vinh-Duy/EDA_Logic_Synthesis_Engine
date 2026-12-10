# Benchmark protocol

The experimental unit is one frozen circuit with a fixed, ordered input and output interface. The evaluation used 38 generated circuits in seven families and one observation per circuit and configuration. A separate development set and pilot used distinct parameters. Evaluation widths and DAG seeds were fixed before scoring. The holdout shares the generator designs with development.

| Protocol | Arms per circuit | Candidate ceiling for B3–B5 | Observations |
| --- | --- | ---: | ---: |
| A, default | B0, B1, B2, B3, B4, B5 | 64 | 228 |
| B, matched candidate ceiling | B3, B4, B5 | 8 | 114 |

B0 preserves raw input bytes, B1 applies structural hashing, and B2 adds Boolean simplification and compaction. Each B3–B5 observation independently constructs the same compact B2 starting artifact. B3 balances, B4 rewrites cuts, and B5 alternates balancing and rewriting with a shared budget. Each advanced arm has a ceiling of four accepted moves and 100,000 reconstruction credits. Single-strategy arms can use up to four sweeps, and B5 can use up to four rounds and reserve up to 131,072 cut pairs. One trial charges six times the sum of one, the incumbent graph units and the number of replacement plan steps. A common candidate ceiling allows a comparison at a common maximum trial count. Actual trial counts, CPU time and credits can differ.

Compact B2 size is the number of primary inputs plus the number of output slots plus the number of ANDs after compaction. Advanced search is eligible at 512 units or fewer. The two above-ceiling circuits, `bank-513` and `bank-601`, returned verified compact B2 in every advanced configuration. Full-dataset summaries retain both circuits. Eligible-only summaries use 36 circuits.

The scored execution followed the frozen order, sequentially with a native optimized build, with zero retries. EXT was excluded because the external comparison flow did not qualify.

## Paired analysis

The predeclared comparisons use the same original input digest and repetition within each protocol. Protocol A compares B0→B1, B1→B2, B2→B3/B4/B5 and B3/B4→B5. Protocol B compares B3→B4 and B3/B4→B5. These answer questions about the whole hashing and simplification passes, balancing, bounded rewriting, the combined scheduler and coverage. The external comparison question remained unevaluated.

Lower values are favorable for reachable AND count, maximum output depth and the sum of ordered output depths. A reduction is baseline minus candidate. Report wins, ties and losses over scheduled pairs, together with family, compact-size, eligible and budget-limited subsets. Size bands are 1–64, 65–256, 257–510, 511–512 and above 512, with separate 511/512/513 groups. A budget-limited pair has either arm marked `BUDGET_LIMITED`.

Pooled percentage reduction divides the summed changes by the summed baseline, so larger baseline values carry more weight. An average of per-circuit percentages weights each defined ratio equally. A zero baseline leaves the per-circuit ratio undefined, and a zero summed baseline leaves the pooled ratio undefined. Both still contribute to absolute outcomes. Summed maximum depth adds each circuit's maximum output depth. A circuit's sum of ordered output depths is a separate endpoint that can capture changes outside the deepest output.

## Generated circuits

| Family | Width parameter and construction |
| --- | --- |
| `adder` | Operand width for a ripple adder with ordered sum bits and carry-out. |
| `parity` | Number of inputs to an XOR chain. |
| `skew` | Number of leaves in a left-associated conjunction. |
| `tree` | Number of leaves in a pairwise-balanced conjunction. |
| `redundant` | Number of input triples computing `x AND (y OR z)` through deliberately repeated and distributed products. |
| `bank` | Target units in a shared-control product bank with alternating input polarities and ordered output aliases. |
| `dag` | Number of ANDs in a seeded reconvergent DAG. Each gate uses the previous node and a sampled earlier node. The outputs are the final gate and two interior taps. |

The width and, where applicable, the seed reproduce the bytes with the recorded Python 3.10 interpreter. The distributed AAG inputs are the original scored bytes. The generator is supplied for inspection and byte comparisons.

## Timing boundaries

Durations are seconds. The worker flow covers the scored arm from worker startup through completion, including optimization, primary verification and publication checks. Native B2 construction and incremental search are nested inside full optimization. Attempt duration also includes runner-side checks and selected secondary verification. The full sequential campaign span includes gaps between attempts. Timing is descriptive for a single host and one observation per configuration.
