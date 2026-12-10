# EDA Logic Synthesis Engine

Technology-independent Boolean network optimization with SAT-based equivalence verification.

The engine reads combinational circuits in a restricted ASCII AIGER format and applies deterministic passes to reduce reachable AND count or output depth while preserving the Boolean function. Logic synthesis uses such transformations to simplify digital circuits before mapping them to a technology library. An And-Inverter Graph (AIG) represents logic with two-input AND nodes and complemented edges. Its compact representation makes sharing explicit and provides a uniform target for rewriting. The verified drivers compare the exact input and output artifacts before releasing an optimized circuit.

- **342/342** scored observations verified on **38 circuits across seven families**.
- **4,900** audited candidate evaluations and **149** accepted transformations across both protocols.
- **256** three-input Boolean functions covered by **900** retained replacement programs in separate library qualification.

## Architecture

The native C++17 tools parse and serialize AIGs, evaluate assignments, collect graph metrics and construct candidate graphs. Python drivers orchestrate bounded search, independent verification and artifact publication.

```mermaid
flowchart TD
    A["Original ASCII AIGER artifact"] --> R["Parse into raw circuit (B0)"]
    R --> H["Structural hashing (B1)"]
    R -->|"B0: original bytes"| C
    H -->|"B1"| C
    H --> F["Boolean simplification and reachability cleanup (B2)"]
    F -->|"B2"| C["Artifact for selected arm"]
    F --> B["Balancing (B3)"]
    F --> W["Cut rewriting (B4)"]
    F --> S["Combined scheduler (B5)"]
    S --> T["Alternate balancing and rewriting under shared limits"]
    B --> C
    W --> C
    T --> C
    A --> V["Independent equivalence check"]
    C --> V
    V -->|Equivalent| P["Publish verified optimized artifact"]
    V -->|Other outcome| X["Reject publication"]
```

## Optimization strategies

| Arm | Strategy | Behavior |
| --- | --- | --- |
| B0 | Raw baseline | Retains the original circuit and its ordered interface. |
| B1 | Structural hashing | Interns ANDs by their canonically ordered, polarity-aware fanins. |
| B2 | Fundamental optimization | Applies constant, identity, idempotence and complement rules, then removes unreachable ANDs. |
| B3 | Algebraic balancing | Reassociates eligible AND cones, joining earlier-arriving leaves first. |
| B4 | Bounded cut rewriting | Matches truth tables for cuts of up to three leaves to a locally generated replacement library. |
| B5 | Combined search | Alternates balancing and rewriting on one incumbent under shared limits. |

B3–B5 independently construct the same compact B2 starting point. A trial is priced on the reachable circuit across all outputs, so existing shared logic can change its cost. No accepted move increases any output depth. A balance move strictly reduces total output depth with no increase in reachable AND count. A rewrite strictly reduces reachable AND count. The bounded search can return the unchanged incumbent.

## Experimental evaluation

The evaluation ran six default arms per circuit (228 observations) and three advanced arms per circuit with an eight-trial matched candidate ceiling (114 observations). The default advanced arms could evaluate up to 64 candidates. Both protocols include the two circuits above 512 compact B2 units, where the advanced arms returned verified B2. See the [benchmark protocol](experiments/PROTOCOL.md) and [scored export](experiments/results/observations.csv).

| Arm | Default reachable ANDs | Default summed max depth | Matched reachable ANDs | Matched summed max depth |
| --- | ---: | ---: | ---: | ---: |
| B0 | 4,030 | 1,716 | — | — |
| B1 | 3,954 | 1,716 | — | — |
| B2 | 3,929 | 1,706 | — | — |
| B3 | 3,927 | 1,484 | 3,929 | 1,503 |
| B4 | 3,858 | 1,698 | 3,910 | 1,702 |
| B5 | 3,860 | 1,513 | 3,911 | 1,516 |

Summed maximum depth adds the maximum output depth of each circuit. Against default B2, B3 reduced this sum by **13.01%**, and B5 reduced it by **11.31%**. B5 also removed **69 reachable ANDs** (**1.76% pooled**) across 12 circuits and improved maximum depth on 11. The full-dataset median change was zero for both endpoints. These pooled percentages divide total reductions by total baseline counts. Averaging each circuit's percentage would give the circuits equal weight.

![Default and matched-ceiling structural results](experiments/figures/structural-results.svg)

B4 had the lowest reachable AND total under both protocols. B5 never beat B4 on reachable ANDs, and its depth losses against B3 included five reconvergent DAGs in each protocol. B5 versus B4 gave the following paired outcomes over 38 circuits per row.

| Protocol | Endpoint | Wins | Ties | Losses |
| --- | --- | ---: | ---: | ---: |
| Default | Reachable ANDs | 0 | 36 | 2 |
| Default | Maximum depth | 9 | 28 | 1 |
| Matched ceiling | Reachable ANDs | 0 | 37 | 1 |
| Matched ceiling | Maximum depth | 10 | 28 | 0 |

See the [structural trade-off](experiments/figures/structural-tradeoffs.svg), [paired outcomes](experiments/figures/b5-paired-outcomes.svg) and [eligible-only comparisons](experiments/results/comparison-strata.csv). Reachable AND count and output depth measure graph structure before technology mapping.

## Formal verification

The verifier snapshots the original and candidate, checks the supported interface and builds a Yosys SAT miter over all ordered outputs. SAT produces an input assignment for independent replay with the native evaluator. UNSAT establishes equivalence under the qualified Yosys/MiniSAT encoding and toolchain assumptions. The optimizer publishes only the exact verified bytes to a fresh path.

The primary workflow verified all 342 scored artifacts. Seven predeclared Z3 cross-checks and 45 exhaustive comparisons agreed with their primary verdicts. Equivalence applies to the specific operand pairs. The public evidence includes no independently checked UNSAT certificates. See the [verification methodology](experiments/VERIFICATION.md) and [result schema](docs/stage3/result-v1.schema.json).

## Getting started

The native build requires Make and a C++17 compiler. The drivers and focused tests use Python 3.10 or newer and the standard library. The public workflow was tested on macOS 13.7.8 (x86-64) with Apple Clang 14.0.3, GNU Make 3.81 and Python 3.10.11.

Build the three native executables, inspect and evaluate a fixture, then generate B1 and B2 diagnostic artifacts.

```sh
make -f Makefile.stage6 stage6
run_dir=$(mktemp -d)
fixture=tests/fixtures/baseline.aag

build/aigtool inspect-hash "$fixture"
build/aigtool eval "$fixture" 1010
build/aigtool hash "$fixture" "$run_dir/b1.aag"
build/aig-candidate "$fixture" "$run_dir/b2.aag"
make test test-stage2
```

The fixture evaluates to `1011101`. The native candidate tool labels its output `UNVERIFIED`. To check the B2 example exhaustively across this fixture’s four input bits, compare all 16 output vectors.

```sh
python3 - "$fixture" "$run_dir/b2.aag" <<'PY'
from subprocess import check_output
import sys

for value in range(16):
    bits = f"{value:04b}"
    original, candidate = [
        check_output(["build/aigtool", "eval", path, bits])
        for path in sys.argv[1:]
    ]
    if original != candidate:
        raise SystemExit(f"Output mismatch for assignment {bits}")
print("All 16 output vectors agree.")
PY
```

### Verified workflows from a checkout

The public verification profile uses an existing YoWASP Yosys 0.71 installation (revision `b4c586fd3`) with its WASM module and compatible warm cache. Put `yowasp-yosys` on `PATH`, set `YOSYS` to its launcher, or pass `--yosys` before the subcommand. This profile was tested with YoWASP runtime 1.96 and Wasmtime 47.0.1. Native Yosys and other solver versions are outside this profile. For an optional Z3 cross-check, set `Z3` to an existing executable before running `qualify`, or pass `qualify --z3 PATH`. The cross-check was tested with Z3 5.4.2.

Each invocation runs real SAT and UNSAT controls on four-output fixtures, audits positional mapping and checks the SAT witness through native replay and exhaustive evaluation. It fingerprints the selected launcher, interpreter, runtime components, WASM and cache alongside the native reader. `qualify` records the local tool identities and test evidence. Use the public entry point for the commands below. The historical entry points and acceptance targets continue to use the frozen research configuration and local evidence.

```sh
python3 -B -m equivalence.portable qualify
feasibility=docs/stage0/feasibility
python3 -B -m equivalence.portable verify "$feasibility/original.aag" "$feasibility/equivalent.aag"
```

```sh
# The deliberately faulty pair returns 1 after replaying the witness.
python3 -B -m equivalence.portable verify "$feasibility/original.aag" "$feasibility/fault.aag"
```

The next commands use the baseline fixture for B2 and B5 and the qualification fixtures for B3 and B4. Use a fresh `run_dir` for each run because publication requires a new output path.

```sh
python3 -B - "$run_dir" <<'PY'
from pathlib import Path
import sys
from equivalence.qualification.fixtures import aag

folder = Path(sys.argv[1])
(folder / "chain4.aag").write_bytes(aag(4, [(2, 4), (10, 6), (12, 8)], [14]))
(folder / "factor.aag").write_bytes(aag(3, [(2, 4), (2, 6), (9, 11)], [13]))
PY

python3 -B -m equivalence.portable optimize b2 "$fixture" "$run_dir/b2-verified.aag"
python3 -B -m equivalence.portable optimize b3 "$run_dir/chain4.aag" "$run_dir/b3-verified.aag"
python3 -B -m equivalence.portable optimize b4 "$run_dir/factor.aag" "$run_dir/b4-verified.aag"
python3 -B -m equivalence.portable optimize b5 "$fixture" "$run_dir/b5-verified.aag"
```

The verifier exits with 0 for equivalent artifacts, 1 for a replayed difference and 2 for incompatible, inconclusive or operational outcomes. Each optimization command publishes only after verification of the exact candidate. Qualification and solver evidence goes to `build/portable-verification/` by default and can include local paths.

## Reproduce experimental analysis

From the repository root, regenerate the experimental tables and figures from the published data using Python 3.10 or newer.

```sh
out=$(mktemp -d)
python3 -B experiments/reproduce_tables.py --output "$out/tables"
python3 -B experiments/render_figures.py --tables "$out/tables" --output "$out/figures"
```

The package contains the exact evaluated input circuits and sanitized scored observations. The original host-bound execution and raw proof archive are retained privately. This workflow reads recorded observations. See the [reproduction guide and checksums](experiments/README.md).

## Repository structure

```text
Makefile*       Native build and qualification entry points
src/            AIGER parsing, evaluation, serialization and structural hashing
stage4/         B2 simplification, compaction and verified driver
stage5/         B3/B4 search, cut library and native trial kernel
stage6/         B5 scheduler and verified driver
equivalence/    Yosys miter, result classification and witness replay
tests/          Native tests, small AAG fixtures and Verilog references
verification/   Core qualification code and independent reference checks
experiments/    Evaluation inputs, scored data, figures and analysis
docs/stage0/    Feasibility examples and their drivers
docs/stage3/    Equivalence result schema
```

## Project status and limitations

Implementation, experimental evaluation and model-assisted final technical review are complete within the documented scope. Public workflow qualification used one macOS x86-64 host with the YoWASP profile above. EXT remains `NOT_QUALIFIED`, so the study includes no external optimization baseline.

The engine accepts dense, topologically numbered combinational ASCII AIGER with up to 4,096 inputs, 4,096 outputs and 65,536 AND definitions within an 8 MiB file limit. Latches, symbols, comments and binary AIGER are outside the parser profile. Advanced search is capped at 512 units, counting inputs, outputs and compact B2 ANDs. The [threats to validity](experiments/LIMITATIONS.md) cover workload selection, bounded search, timing and verification assumptions.

## References

- Armin Biere, AIGER format and tools. [AIGER project](https://fmv.jku.at/aiger/)
- Alan Mishchenko, Satrajit Chatterjee and Robert Brayton, *DAG-aware AIG rewriting*, DAC 2006. [Author copy](https://people.eecs.berkeley.edu/~alanmi/courses/2007_290N/papers/synthesis_berkeley_dac06.pdf)
- Berkeley Logic Synthesis and Verification Group, ABC. [Project repository](https://github.com/berkeley-abc/abc)
- YosysHQ, miter and SAT command reference. [Yosys formal verification commands](https://yosyshq.readthedocs.io/projects/yosys/en/stable/cmd/index_formal.html)
- Microsoft Research, Z3. [Online Z3 Guide](https://microsoft.github.io/z3guide/)
