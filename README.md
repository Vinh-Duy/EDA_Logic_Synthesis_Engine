# EDA Logic Synthesis Engine

A C++17 and Python engine for technology-independent optimization of combinational logic. It reads a restricted ASCII AIGER profile and represents circuits as And-Inverter Graphs (AIGs), with two-input AND nodes and complemented edges. The engine combines structural hashing, Boolean simplification, algebraic balancing, and bounded cut rewriting with SAT-based equivalence verification on the exact emitted artifacts.

- **342/342 scored observations verified** across **38 circuits in seven generated benchmark families**. Every observation completed on its first attempt, with zero failures, retries, interruptions, or incidents.
- **B3 produced the lowest summed maximum depth**, and **B4 produced the lowest reachable AND count** under both protocols.
- **900 retained three-input replacement programs** cover all **256** three-input Boolean functions in independent library qualification.

[Experimental results](#experimental-results) · [Architecture](#architecture) · [Getting started](#getting-started) · [Reproduce the analysis](#reproduce-the-analysis) · [Repository structure](#repository-structure)

## Experimental results

### Benchmark design

The evaluation used fixed circuits from seven generated families with separate development and evaluation instances. Each circuit ran six default configurations (**228 observations**) and three advanced configurations with a matched eight-candidate ceiling (**114 observations**). The default ceiling was 64 for B3–B5. A common ceiling caps the number of candidate evaluations. Actual evaluations, reconstruction credits, and CPU time can differ.

Advanced search starts from compact B2 and admits up to **512 graph units**, counting primary inputs, output slots, and compact ANDs. The two above-ceiling circuits, `bank-513` and `bank-601`, returned their verified B2 result in every advanced configuration and remain in all full-dataset totals. [Benchmark protocol](experiments/PROTOCOL.md) · [Scored observations](experiments/results/observations.csv)

### Structural results across all 38 circuits

| Strategy | Default reachable ANDs | Default summed max depth | Matched reachable ANDs | Matched summed max depth |
| --- | ---: | ---: | ---: | ---: |
| B0 · Raw baseline | 4,030 | 1,716 | — | — |
| B1 · Structural hashing | 3,954 | 1,716 | — | — |
| B2 · Simplification and compaction | 3,929 | 1,706 | — | — |
| B3 · Balancing | 3,927 | **1,484** | 3,929 | **1,503** |
| B4 · Cut rewriting | **3,858** | 1,698 | **3,910** | 1,702 |
| B5 · Combined search | 3,860 | 1,513 | 3,911 | 1,516 |

Summed maximum depth adds each circuit's maximum output depth. Pooled reductions divide the total change by the total baseline, weighting circuits by their baseline values. Reachable ANDs and depth measure AIG structure before mapping. Physical chip area, timing, power, and PPA require technology mapping and implementation.

```mermaid
xychart-beta
    title "Default protocol across 38 circuits"
    x-axis ["B0", "B1", "B2", "B3", "B4", "B5"]
    y-axis "Summed maximum output depth (AND levels)" 0 --> 1800
    bar [1716, 1716, 1706, 1484, 1698, 1513]
```

### Strategy trade-offs

- **B3** reduced summed maximum depth by **13.01%** relative to compact B2 in the default protocol. The depth gains came from skew trees and reconvergent DAGs.
- **B4** removed **71 reachable ANDs** relative to default B2, a **1.81% pooled reduction**.
- **B5** removed **69 reachable ANDs** across **12 circuits** (**1.76% pooled**) and improved maximum depth on **11 circuits** (**11.31% lower summed maximum depth**) relative to default B2. The median per-circuit change was zero for both endpoints.

B5 never used fewer reachable ANDs than B4 and had worse maximum depth than B3 on five reconvergent DAGs in each protocol. Balancing changes which cuts rewriting can see, and the two search mechanisms compete for one budget.

| B5 versus B4 | Endpoint | Wins | Ties | Losses |
| --- | --- | ---: | ---: | ---: |
| Default | Reachable ANDs | 0 | 36 | 2 |
| Default | Maximum depth | 9 | 28 | 1 |
| Matched eight-candidate ceiling | Reachable ANDs | 0 | 37 | 1 |
| Matched eight-candidate ceiling | Maximum depth | 10 | 28 | 0 |

Each comparison pairs the same 38 circuits. A win means B5 achieved a lower value on that endpoint. [Per-circuit comparisons](experiments/results/paired-circuits.csv) · [Comparison strata](experiments/results/comparison-strata.csv)

### Search work and runtime

The advanced configurations recorded **4,900 candidate evaluations**, **4,885,434 reconstruction credits**, and **149 accepted transformations**. Credits account for reconstruction work under the qualified search budget. The sequential campaign took approximately **77 minutes and 58 seconds** from admission of the first observation to the final ledger commit. Primary verification consumed **2,946.39 of 3,194.76 seconds** of worker flow time (**92.23%**). The campaign span includes runner work outside the worker flow. Timing is descriptive, with one observation per circuit and configuration on a single host. [Measurement boundaries](experiments/PROTOCOL.md#timing-boundaries)

## Architecture

Native C++17 executables in `src/` parse and serialize AIGs, evaluate assignments, collect graph metrics, simplify circuits, and evaluate whole-graph replacement trials. Python packages in `optimizer/` orchestrate bounded balancing, cut rewriting, and combined scheduling, while `equivalence/` performs local solver qualification, exact-artifact SAT miter verification, witness replay, and fail-closed publication.

```mermaid
flowchart TD
    A["Original ASCII AIGER artifact"] --> R["src/raw_circuit · Parse raw circuit (B0)"]
    R --> H["src/hashed_aig · Structural hashing (B1)"]
    R -->|"B0: original bytes"| C["Artifact for selected arm"]
    H -->|"B1"| C
    H --> F["src/simplifier & optimizer/simplification · Simplify and compact (B2)"]
    F -->|"B2"| C
    F --> B["optimizer/balancing & pipeline/search · Balancing (B3)"]
    F --> W["optimizer/rewriting & pipeline/search · Cut rewriting (B4)"]
    F --> S["optimizer/pipeline/scheduler · Combined search (B5)"]
    S --> T["Alternate balancing and rewriting via src/trial"]
    B --> C
    W --> C
    T --> C
    A --> V["equivalence/verify & yosys · Exact-artifact SAT miter"]
    C --> V
    V -->|"UNSAT (EQUIVALENT)"| P["Atomically publish verified artifact"]
    V -->|"SAT / ERROR / TIMEOUT"| X["Reject publication (replay witness on SAT)"]
```

## Optimization strategies

| Arm | Strategy | Module | Behavior |
| --- | --- | --- | --- |
| B0 | Raw baseline | `src/raw_circuit.{hpp,cpp}` | Retains the original circuit and its ordered interface. |
| B1 | Structural hashing | `src/hashed_aig.{hpp,cpp}` | Interns ANDs by their canonically ordered, polarity-aware fanins. |
| B2 | Fundamental simplification | `src/simplifier.{hpp,cpp}`, `optimizer/simplification.py` | Applies constant, identity, idempotence, and complement rules, then removes unreachable ANDs. |
| B3 | Algebraic balancing | `optimizer/balancing.py`, `optimizer/pipeline/search.py` | Reassociates eligible AND cones, joining earlier-arriving leaves first. |
| B4 | Bounded cut rewriting | `optimizer/rewriting/{library,rewriter}.py`, `optimizer/pipeline/search.py` | Matches truth tables for cuts of up to three leaves to a bounded Shannon-derived replacement library. |
| B5 | Combined search | `optimizer/pipeline/{scheduler,combined}.py` | Alternates balancing and rewriting on one incumbent under shared limits. |

B3–B5 independently construct the same compact B2 starting point. A trial is evaluated on the reachable graph across all outputs via `aig-trial`, so sharing affects the cost of a replacement. No accepted move increases any output depth. A balance move strictly reduces total output depth with no increase in reachable AND count. A rewrite strictly reduces reachable AND count. The bounded search can return the unchanged incumbent.

## Formal verification and audit

The verifier snapshots the original and candidate AAG bytes and binds their identities by SHA-256. It checks the interface and audits a Yosys SAT miter that shares inputs by position and asserts a mismatch over all ordered outputs. On SAT, the native evaluator independently replays the witness on both snapshots. UNSAT establishes equivalence for that pair under the qualified Yosys/MiniSAT encoding and toolchain assumptions. The verified drivers publish only the checked bytes to a fresh path and block publication on an inconclusive result or error.

- **Primary verification** covered all **342** scored artifacts and **10,098** audited output slots.
- **Secondary checks** agreed with the primary verdicts on **seven** predeclared default B5 Z3 Boolean miters and **45** exhaustive comparisons covering **12,672** evaluated assignments.
- **Final technical review (Stage 9)** audited **21,322 sealed evidence files** and reported **zero critical, high, or medium findings**. The review was model-assisted. [Verification methodology](experiments/VERIFICATION.md) · [Result schema](docs/equivalence-result-v1.schema.json)

## Getting started

The native build requires Make and a C++17 compiler. The Python drivers and functional test suites use Python 3.10 or newer and the standard library. The public workflow was qualified on one macOS 13.7.8 (x86-64) host with Apple Clang 14.0.3, GNU Make 3.81, and Python 3.10.11.

Build the three native executables (`aigtool`, `aig-candidate`, `aig-trial`), run the self-contained test suite, and inspect and optimize a fixture:

```sh
make
make test
make help
```

Optional sanitizer checks compile all native executables and C++ unit tests with AddressSanitizer and UndefinedBehaviorSanitizer:

```sh
make test-sanitizers
```

Inspect, evaluate, hash (B1), and simplify (B2) a fixture directly with the native tools:

```sh
run_dir=$(mktemp -d)
fixture=tests/fixtures/baseline.aag

build/aigtool inspect-hash "$fixture"
build/aigtool eval "$fixture" 1010
build/aigtool hash "$fixture" "$run_dir/b1.aag"
build/aig-candidate "$fixture" "$run_dir/b2.aag"
```

The fixture evaluates to `1011101`. The native candidate tool labels its output `UNVERIFIED`. To check the B2 example exhaustively across this fixture's four input bits, compare all 16 output vectors:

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

Each invocation runs real SAT and UNSAT controls on four-output fixtures in `examples/`, audits positional mapping, and checks the SAT witness through native replay and exhaustive evaluation. It fingerprints the selected launcher, interpreter, runtime components, WASM, and cache alongside the native reader. `qualify` records the local tool identities and test evidence.

```sh
python3 -B -m equivalence.portable qualify
python3 -B -m equivalence.portable verify examples/original.aag examples/equivalent.aag
```

```sh
# The deliberately faulty pair returns 1 after replaying the witness (assignment 111, output 2).
python3 -B -m equivalence.portable verify examples/original.aag examples/fault.aag
```

Run verified B2–B5 optimization workflows into a fresh directory (publication requires a new output path):

```sh
run_dir=$(mktemp -d)
python3 -B -m equivalence.portable optimize b2 tests/fixtures/baseline.aag "$run_dir/b2-verified.aag"
python3 -B -m equivalence.portable optimize b3 examples/chain4.aag "$run_dir/b3-verified.aag"
python3 -B -m equivalence.portable optimize b4 examples/factor.aag "$run_dir/b4-verified.aag"
python3 -B -m equivalence.portable optimize b5 tests/fixtures/baseline.aag "$run_dir/b5-verified.aag"
```

You can also run the full portable equivalence and fail-closed publication test suite:

```sh
make test-equivalence
```

The verifier exits with 0 for equivalent artifacts, 1 for a replayed difference, and 2 for incompatible, inconclusive, or operational outcomes. Each optimization command publishes only after verification of the exact candidate. Qualification and solver evidence goes to `build/portable-verification/` by default and can include local paths.

## Reproduce the analysis

Run from the repository root with Python 3.10 or newer. The public package contains the exact evaluated input bytes and sanitized scored observations. These commands verify the published checksums, rebuild the numerical tables, regenerate the SVG figures, and run the analysis validation tests. [Reproduction guide and checksums](experiments/README.md)

```sh
(cd experiments && shasum -a 256 -c SHA256SUMS)
(cd experiments/results && shasum -a 256 -c SHA256SUMS)

out=$(mktemp -d)
python3 -B experiments/scripts/reproduce_tables.py --output "$out/tables"
python3 -B experiments/scripts/render_figures.py --tables "$out/tables" --output "$out/figures"
python3 -B -m unittest discover -s experiments/scripts
```

## Repository structure

```text
EDA_Logic_Synthesis_Engine/
├── src/                        C++17 AIG core, structural hashing, simplification, and trial kernel
│   ├── raw_circuit.{hpp,cpp}   ASCII AIGER parser, evaluator, reachability counter, atomic serializer (B0)
│   ├── hashed_aig.{hpp,cpp}    Structural hashing and graph metrics analysis (B1)
│   ├── simplifier.{hpp,cpp}    Boolean simplification rules (R1–R4) and compaction (B2)
│   ├── main.cpp                Native CLI tool (aigtool)
│   ├── candidate.cpp           Native B2 constructor (aig-candidate)
│   └── trial.cpp               Native whole-graph trial evaluation kernel (aig-trial)
├── optimizer/                  Python optimization passes and bounded pipelines
│   ├── graph.py                Compact AIG model, proposal encoding, and B3/B4 acceptance policy
│   ├── simplification.py       Verified B2 driver and verification result auditor
│   ├── balancing.py            Algebraic AND-cone balancing proposals (B3)
│   ├── rewriting/
│   │   ├── library.py          Bounded three-input Shannon replacement library (900 programs)
│   │   └── rewriter.py         Three-leaf cut enumeration, truth tables, and instantiation (B4)
│   └── pipeline/
│       ├── search.py           Single-strategy bounded search driver (B3/B4)
│       ├── advanced.py         Verified B3/B4 publication driver
│       ├── scheduler.py        Alternating balance/rewrite scheduler under shared limits (B5)
│       ├── combined.py         Verified B5 publication driver
│       └── probe.py            Diagnostic search timing and peak-RSS probe
├── equivalence/                Exact-artifact SAT equivalence verification and qualification
│   ├── common.py               Shared paths, SHA-256, JSON, and manifest helpers
│   ├── process.py              Bounded POSIX subprocess runner with timeout and stream caps
│   ├── yosys.py                Yosys miter builder, JSON netlist auditor, classifier, witness parser
│   ├── verify.py               Exact-artifact SAT verifier with native counterexample replay
│   ├── oracles.py              Independent exhaustive truth-table and Z3 SMT-LIB2 cross-check oracles
│   └── portable.py             Public CLI and local YoWASP qualification session
├── examples/                   Runnable combinational AIG and Verilog examples
├── tests/                      C++17 unit tests, fixtures, and functional Python test suites
├── experiments/                Published 38-circuit benchmark inputs, scored results, figures, and scripts
│   ├── inputs/                 38 frozen evaluation AAG circuits
│   ├── results/                342 scored observations, paired comparisons, data dictionary, checksums
│   ├── figures/                Reproducible SVG figures
│   └── scripts/                Dataset generator, table reproduction, figure rendering, and unit tests
├── docs/
│   └── equivalence-result-v1.schema.json
├── Makefile                    Unified native build, test, sanitizer, and equivalence targets
└── README.md
```

## Scope and limitations

- **Workload.** The experimental unit is one of 38 generated circuits. Related families and deliberately favorable design cases limit generalization.
- **Input and search scope.** The engine supports dense, topologically numbered combinational ASCII AIGER, with up to 4,096 inputs, 4,096 outputs, 65,536 AND definitions, and an 8 MiB file limit. Latches, symbols, comments, and binary AIGER are outside this profile. Bounded three-leaf rewriting and the 512-unit search ceiling limit the available moves.
- **Equivalence scope.** The guarantee applies to each checked artifact pair. The public package includes verdicts and structural results. Raw proof evidence stays private, and independently checked UNSAT certificates are unavailable.
- **External comparison.** EXT remains `NOT_QUALIFIED` and was excluded. The study has no scored ABC or Yosys optimization baseline. The portable verification profile was tested on the single host and toolchain described above. [Threats to validity](experiments/LIMITATIONS.md)

## References

- Armin Biere, AIGER format and tools. [AIGER project](https://fmv.jku.at/aiger/)
- Alan Mishchenko, Satrajit Chatterjee, and Robert Brayton, *DAG-aware AIG rewriting*, DAC 2006. [Author copy](https://people.eecs.berkeley.edu/~alanmi/courses/2007_290N/papers/synthesis_berkeley_dac06.pdf)
- Berkeley Logic Synthesis and Verification Group, ABC. [Project repository](https://github.com/berkeley-abc/abc)
- YosysHQ, miter and SAT command reference. [Yosys formal verification commands](https://yosyshq.readthedocs.io/projects/yosys/en/stable/cmd/index_formal.html)
- Microsoft Research, Z3. [Online Z3 Guide](https://microsoft.github.io/z3guide/)
