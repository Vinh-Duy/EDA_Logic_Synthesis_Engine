"""Run only the fixed Stage 0 controls. Writes a new transcript and retains scratch.
Use an existing qualified YoWASP cache. Set YOSYS and Z3 to existing executables.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

FIX = Path(__file__).resolve().parent
ROWS = ["0101", "0101", "0001", "0001", "0101", "1101", "1001", "1001"]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("transcript", type=Path)
    args = parser.parse_args()
    log = open(args.transcript, "x", encoding="utf-8", buffering=1)
    work = Path(tempfile.mkdtemp(prefix="eda-stage0-")).resolve()
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", LC_ALL="C")
    yosys = env.get("YOSYS") or shutil.which("yosys") or shutil.which("yowasp-yosys")
    z3 = env.get("Z3") or shutil.which("z3")
    cxx = env.get("CXX") or shutil.which("c++")
    py = sys.executable
    wasm = bool(yosys and "yowasp" in Path(yosys).resolve().name)
    if wasm:
        env["YOWASP_MOUNT"] = f"/probe={work}"
    guest = "/probe/" if wasm else str(work) + "/"

    def record(**data):
        print(json.dumps(data, sort_keys=True), file=log, flush=True)

    record(kind="setup", scratch=str(work), fixture_directory=str(FIX),
           overrides={k: env.get(k) for k in ("YOSYS", "Z3", "CXX", "LC_ALL",
                                               "PYTHONDONTWRITEBYTECODE", "YOWASP_MOUNT", "YOWASP_CACHE_DIR")},
           discovered={k: shutil.which(k) for k in ("c++", "clang++", "g++", "make", "git", "python3",
                       "yosys", "yowasp-yosys", "abc", "yosys-abc", "yowasp-abc", "z3", "iverilog", "vvp", "verilator")})

    def run(label, argv, timeout=15, cwd=work):
        start = time.monotonic()
        out, err, status, state = "", "", None, "ERROR"
        try:
            proc = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True,
                                  errors="replace", timeout=timeout)
            out, err, status = proc.stdout, proc.stderr, proc.returncode
            state = "EXITED"
        except subprocess.TimeoutExpired as exc:
            out = (exc.stdout or b"").decode(errors="replace")
            err = (exc.stderr or b"").decode(errors="replace")
            state = "TIMEOUT"
        except OSError as exc:
            err = str(exc)
        record(kind="process", label=label, argv=[str(a) for a in argv], cwd=str(cwd),
               elapsed_s=round(time.monotonic()-start, 4), timeout_s=timeout, state=state,
               exit=status, stdout=out, stderr=err)
        return status, out, err, state

    checks = {}
    def check(label, result):
        checks[label] = bool(result)
        record(kind="check", label=label, passed=bool(result))

    for label, argv in [("kernel", ["uname", "-smr"]), ("system", ["sw_vers"]),
                        ("capacity", ["df", "-k", str(FIX)]), ("memory", ["sysctl", "-n", "hw.memsize"]),
                        ("compiler", [cxx, "--version"]), ("python", [py, "--version"]),
                        ("make", ["make", "--version"]), ("git", ["git", "--version"]),
                        ("iverilog", ["iverilog", "-V"]), ("vvp", ["vvp", "-V"])]:
        if argv[0]:
            argv[0] = shutil.which(argv[0]) or argv[0]
            run(label, argv)
    if cxx:
        status, out, _, _ = run("make-cxx17", [shutil.which("make") or "make", "probe", f"CXX={cxx}", f"BUILD={work}"], cwd=FIX)
        check("cxx17", status == 0 and "__cplusplus=201703 sum=10" in out)
        for label, flags in [("cxx20", ["-std=c++20"]),
                             ("sanitizers", ["-std=c++17", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"])]:
            status, _, _, _ = run(label+"-build", [cxx, *flags, str(FIX/"native.cpp"), "-o", str(work/label)])
            if status == 0:
                status, out, _, _ = run(label+"-execute", [str(work/label)])
                check(label, status == 0 and "sum=10" in out)
    check("python-truth-table", run("python-rows", [py, "-I", "-B", str(FIX/"truth_rows.py")])[0] == 0)
    check("deadline", run("forced-deadline", [py, "-I", "-c", "import time; time.sleep(3)"], 0.2)[3] == "TIMEOUT")
    check("missing-process", run("missing-process", [str(work/"absent-executable")])[3] == "ERROR")
    if shutil.which("iverilog") and shutil.which("vvp"):
        if run("simulate-build", [shutil.which("iverilog"), "-g2012", "-s", "tb", "-o", "sim",
                                  str(FIX/"candidate.v"), str(FIX/"tb.sv")])[0] == 0:
            status, out, _, _ = run("simulate-rows", [shutil.which("vvp"), "sim"])
            check("simulator", status == 0 and out.strip().splitlines() == [f"{i:03b} {row}" for i,row in enumerate(ROWS)])
    if z3:
        run("z3-version", [z3, "-version"])
        for label in ("positive", "negative", "invalid"):
            status, out, err, _ = run("z3-"+label, [z3, "-T:5", "-smt2", str(FIX/(label+".smt2"))])
            if label == "positive":
                check("z3-unsat", status == 0 and out.strip() == "unsat" and not err)
            elif label == "negative":
                model = re.fullmatch(r"sat\s+\(\(a (true|false)\)\s+\(b (true|false)\)\s+\(c (true|false)\)\)", out.strip())
                if status == 0 and model and not err:
                    bits = "".join("1" if x == "true" else "0" for x in model.groups())
                    check("z3-replay", run("z3-replay", [py, "-I", "-B", str(FIX/"truth_rows.py"), bits])[0] == 0)
                else:
                    check("z3-replay", False)
            else:
                check("z3-invalid-is-error", status not in (None, 0) and "error" in (out+err).lower())
    if yosys:
        run("yosys-version", [yosys, "-V"], 20)
        suffix = b"i0 p0\ni1 p1\ni2 p2\no0 q0\no1 q1\no2 q2\no3 q3\n"
        for name in ("original", "equivalent", "fault"):
            raw = (FIX/(name+".aag")).read_bytes()
            annotated = raw + suffix
            (work/(name+".aag")).write_bytes(annotated)
            record(kind="annotation", name=name, original_sha256=hashlib.sha256(raw).hexdigest(),
                   annotated_sha256=hashlib.sha256(annotated).hexdigest(), suffix_ascii=suffix.decode())
        shutil.copyfile(FIX/"candidate.v", work/"candidate.v")
        for label in ("equivalent", "fault", "cross-format"):
            cmd = f"read_aiger -module_name gold {guest}original.aag; "
            if label == "cross-format":
                cmd += f"read_verilog {guest}candidate.v; "
            else:
                cmd += f"read_aiger -module_name candidate {guest}{label}.aag; "
            cmd += "miter -equiv -flatten gold candidate comparison; hierarchy -top comparison; check -assert; "
            cmd += f"sat -timeout 5 -set trigger 1 -show-inputs -show trigger -dump_json {guest}{label}.json comparison"
            status, out, err, _ = run("yosys-"+label, [yosys, "-Q", "-T", "-p", cmd], 25)
            unsat = out.splitlines().count("SAT solving finished - no model found.") == 1
            sat = out.splitlines().count("SAT solving finished - model found:") == 1
            clean = status == 0 and not err and "ERROR:" not in out and "Warning:" not in out
            trace = work/(label+".json")
            if label != "fault":
                check("yosys-"+label, clean and unsat and not sat and not trace.exists())
                continue
            okay = False
            if trace.exists():
                raw = trace.read_text()
                record(kind="witness", label=label, raw=raw)
                signals = json.loads(raw)["signal"]
                fields = {s["name"]: s["wave"][0] for s in signals}
                bits = "".join(fields.get(f"in_p{i}", "?") for i in range(3))
                if clean and sat and not unsat and len(signals) == len(fields) == 4 and fields.get("trigger") == "1" and re.fullmatch("[01]{3}", bits):
                    okay = run("yosys-replay", [py, "-I", "-B", str(FIX/"truth_rows.py"), bits])[0] == 0
            check("yosys-fault", okay)
    required = ("cxx17", "python-truth-table", "deadline", "missing-process", "z3-unsat", "z3-replay",
                "z3-invalid-is-error", "yosys-equivalent", "yosys-fault", "yosys-cross-format")
    record(kind="summary", checks=checks, required=required)
    print(f"transcript={args.transcript} scratch={work}")
    print(json.dumps(checks, sort_keys=True))
    return 0 if all(checks.get(key) for key in required) else 1


if __name__ == "__main__":
    raise SystemExit(main())
