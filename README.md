# EDA Logic Synthesis Engine

Technology-independent Boolean network optimization with SAT-based equivalence verification.

The engine reads combinational circuits in a restricted ASCII AIGER format and applies deterministic passes to reduce reachable AND count or output depth while preserving the Boolean function. Logic synthesis uses such transformations to simplify digital circuits before mapping them to a technology library. An And-Inverter Graph (AIG) represents logic with two-input AND nodes and complemented edges. Its compact representation makes sharing explicit and provides a uniform target for rewriting. The verified drivers compare the exact input and output artifacts before releasing an optimized circuit.

## Architecture

The native C++17 tools parse and serialize AIGs, evaluate assignments, collect graph metrics and construct candidate graphs. Python drivers orchestrate bounded search, independent verification and artifact publication.

```mermaid
flowchart TD
    A["Original ASCII AIGER artifact"] --> R["Parse into raw circuit (B0)"]
    R --> H["Structural hashing (B1)"]
    H --> F["Boolean simplification and reachability cleanup (B2)"]
    F --> C["Serialize candidate for selected arm"]
    F --> B["Balancing (B3)"]
    F --> W["Cut rewriting (B4)"]
    F --> S["Combined scheduler (B5)"]
    S --> T["Alternate balancing and rewriting"]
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

## Formal verification

Two circuits are equivalent if, for every assignment to their ordered inputs, every corresponding output bit agrees. The verifier snapshots both AAG operands, checks their supported profile and interface sizes, then audits the positional port mapping and all-output mismatch trigger in the Yosys miter. SAT at the mismatch trigger gives a candidate counterexample, which the independent native evaluator replays on both snapshots. UNSAT establishes equivalence under the qualified Yosys/MiniSAT encoding and toolchain trust assumptions. The flow produces no independently checked UNSAT certificate.

A mismatch, unsupported input, timeout, operational error or changed artifact prevents verified publication. The production verifier uses the qualified YoWASP Yosys configuration. Z3 uses a separate encoding for qualification and selected cross-checks. The [result schema](docs/stage3/result-v1.schema.json) describes classification and evidence fields.

## Qualification highlights

- Independent evaluation covered the 900 retained three-input replacement programs and all 256 three-input Boolean functions. Packed truth-table checks exercised all six three-leaf permutations.
- The native parser and graph tests exercised a 65,536-level chain. The optimization qualification compared native and ASan/UBSan runs and exercised structural and semantic mutations.
- Qualification checked exact emitted artifacts and replayed witnesses for deliberately inequivalent pairs. The Stage 7R campaign runner also qualified a persistent dispatch halt after integrity or semantic incidents, including across restarts.

### Engineering demonstrations

| Fixture | Observed outcome |
| --- | --- |
| Four-input AND chain | B3 reduced depth from 3 to 2 with 3 reachable ANDs. |
| Factoring | B4 reduced reachable ANDs from 3 to 2 at depth 2. |
| Reuse of existing logic | B4 reduced reachable ANDs from 4 to 2. |
| Factor with shared products | B4 retained 3 reachable ANDs because the factored candidate would have required 4. |

These observations come from deterministic qualification fixtures. The [balance cases](stage5/accept_a.py) and [rewrite cases](stage5/accept_b.py) define their inputs. Reachable AND count and output depth are structural proxies. Physical power, performance and area require technology mapping and implementation.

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
docs/stage0/    Feasibility examples and their drivers
docs/stage3/    Equivalence result schema
```

## Project status and limitations

The core optimizer and formal verification have completed local engineering qualification within their documented scope. The Stage 7/7R benchmark infrastructure was qualified locally. The replacement campaign has 38 evaluation circuits in seven families, with 342 scheduled observations, all pending. There are zero scored attempts and zero scored results. The external baseline arm (EXT) did not qualify and is excluded. The frozen benchmark packages, host records and raw evidence are retained locally. This source subset cannot satisfy the full historical package manifests on its own.

The engine accepts dense, topologically numbered combinational ASCII AIGER with up to 4,096 inputs, 4,096 outputs and 65,536 AND definitions within an 8 MiB file limit. Latches, symbols, comments and binary AIGER are outside the parser profile. Advanced search is limited to 512 units, the sum of input count, output count and compact B2 AND count. It uses deterministic work limits and separate process deadlines. Three-leaf rewriting and conservative acceptance bound the moves the engine explores. Technology mapping, physical PPA and industrial-scale performance are outside the qualification scope.

## References

- Armin Biere, AIGER format and tools. [AIGER project](https://fmv.jku.at/aiger/)
- Alan Mishchenko, Satrajit Chatterjee and Robert Brayton, *DAG-aware AIG rewriting*, DAC 2006. [Author copy](https://people.eecs.berkeley.edu/~alanmi/courses/2007_290N/papers/synthesis_berkeley_dac06.pdf)
- Berkeley Logic Synthesis and Verification Group, ABC. [Project repository](https://github.com/berkeley-abc/abc)
- YosysHQ, miter and SAT command reference. [Yosys formal verification commands](https://yosyshq.readthedocs.io/projects/yosys/en/stable/cmd/index_formal.html)
- Microsoft Research, Z3. [Online Z3 Guide](https://microsoft.github.io/z3guide/)
