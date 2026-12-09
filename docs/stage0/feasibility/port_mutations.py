"""Two fixed AAG-to-Verilog interface mutants. Replay Yosys inputs against written rows."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

log = Path(sys.argv[1]).open("x", encoding="utf-8", buffering=1)
work = Path(tempfile.mkdtemp(prefix="eda-stage0-mutants-")).resolve()
yosys = os.environ.get("YOSYS") or shutil.which("yosys") or shutil.which("yowasp-yosys")
env = dict(os.environ, LC_ALL="C", PYTHONDONTWRITEBYTECODE="1")
guest = str(work) + "/"
if "yowasp" in Path(yosys).resolve().name:
    env["YOWASP_MOUNT"] = f"/probe={work}"
    guest = "/probe/"

def record(**fields):
    print(json.dumps(fields, sort_keys=True), file=log)

def write(name, content):
    (work/name).write_text(content, encoding="ascii")
    record(file=name, content=content)

record(scratch=str(work), mount=env.get("YOWASP_MOUNT"))
# Gold outputs (p0 AND NOT p1, p1) in declaration order.
write("gold.aag", "aag 3 2 0 2 1\n2\n4\n6\n4\n6 5 2\ni0 p0\ni1 p1\no0 q0\no1 q1\n")
gold_rows = ["00", "01", "10", "01"]
mutants = [
    ("swap-inputs", "q0=p1 & ~p0; assign q1=p0;", ["00","10","01","01"]),
    ("swap-outputs", "q0=p1; assign q1=p0 & ~p1;", ["00","10","01","10"]),
]
results = []
for name, assignments, mutant_rows in mutants:
    write(name+".v", "module candidate(input p0,p1,output q0,q1); assign "+assignments+" endmodule\n")
    cmd = f"read_aiger -module_name gold {guest}gold.aag; read_verilog {guest}{name}.v; "
    cmd += "miter -equiv -flatten gold candidate cmp; hierarchy -top cmp; check -assert; "
    cmd += f"sat -timeout 5 -set trigger 1 -show-inputs -show trigger -dump_json {guest}{name}.json cmp"
    argv = [yosys, "-Q", "-T", "-p", cmd]
    try:
        proc = subprocess.run(argv, cwd=work, env=env, capture_output=True, text=True, timeout=25)
        record(label=name, cwd=str(work), argv=argv, timeout_s=25, exit=proc.returncode,
               stdout=proc.stdout, stderr=proc.stderr)
    except subprocess.TimeoutExpired as exc:
        record(label=name, cwd=str(work), argv=argv, timeout_s=25, state="TIMEOUT",
               stdout=(exc.stdout or b"").decode(errors="replace"), stderr=(exc.stderr or b"").decode(errors="replace"))
        results.append(False)
        continue
    valid = (proc.returncode == 0 and not proc.stderr and "Warning:" not in proc.stdout
             and proc.stdout.splitlines().count("SAT solving finished - model found:") == 1
             and "SAT solving finished - no model found." not in proc.stdout)
    witness = work/(name+".json")
    if not valid or not witness.exists():
        results.append(False)
        continue
    raw = witness.read_text()
    record(label=name+"-witness", raw=raw)
    signals = json.loads(raw)["signal"]
    fields = {s["name"]:s["wave"][0] for s in signals}
    if (set(fields) != {"trigger","in_p0","in_p1"} or len(signals) != 3 or fields["trigger"] != "1"
            or any(fields[k] not in ("0","1") for k in ("in_p0","in_p1"))):
        results.append(False)
        continue
    bits = fields["in_p0"]+fields["in_p1"]
    index = int(bits, 2)
    differing = [j for j in range(2) if gold_rows[index][j] != mutant_rows[index][j]]
    results.append(bool(differing))
    record(label=name+"-replay", inputs=bits, gold=gold_rows[index], mutant=mutant_rows[index],
           differing_outputs=differing, classification="NON_EQUIVALENT" if differing else "ERROR")
record(all_expected_mutants_replayed=all(results))
print(f"transcript={sys.argv[1]} scratch={work} replayed={results}")
raise SystemExit(0 if all(results) else 1)
