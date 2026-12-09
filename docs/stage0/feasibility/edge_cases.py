"""Additional fixed port controls and an unscored optional ABC transport probe."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

log_path = Path(sys.argv[1])
yosys = os.environ.get("YOSYS") or shutil.which("yosys") or shutil.which("yowasp-yosys")
scratch = Path(tempfile.mkdtemp(prefix="eda-stage0-ports-")).resolve()
fixture = Path(__file__).resolve().parent
env = dict(os.environ, LC_ALL="C", PYTHONDONTWRITEBYTECODE="1")
guest = str(scratch) + "/"
if "yowasp" in Path(yosys).resolve().name:
    env["YOWASP_MOUNT"] = f"/probe={scratch}"
    guest = "/probe/"
log = log_path.open("x", encoding="utf-8", buffering=1)


def save(**fields):
    print(json.dumps(fields, sort_keys=True), file=log)


def write(name, content):
    (scratch/name).write_text(content, encoding="ascii")
    save(file=name, content=content)


def probe(label, commands, keep_tool_log=False):
    argv = [yosys, "-Q", "-T"]
    if keep_tool_log:
        argv.extend(["-l", guest+"abc.log"])
    argv.extend(["-p", commands])
    try:
        proc = subprocess.run(argv, cwd=scratch, env=env, capture_output=True, text=True, timeout=25)
        save(label=label, argv=argv, cwd=str(scratch), timeout_s=25, exit=proc.returncode,
             stdout=proc.stdout, stderr=proc.stderr)
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        save(label=label, argv=argv, cwd=str(scratch), timeout_s=25, state="TIMEOUT",
             stdout=(exc.stdout or b"").decode(errors="replace"), stderr=(exc.stderr or b"").decode(errors="replace"))
        return None, "", "TIMEOUT"


save(scratch=str(scratch), mount=env.get("YOWASP_MOUNT"), physical_pages=os.sysconf("SC_PHYS_PAGES"),
     page_bytes=os.sysconf("SC_PAGE_SIZE"))
cases = [
    ("aliases", "aag 3 3 0 5 0\n2\n4\n6\n2\n2\n5\n0\n1\n",
     "i0 p0\ni1 p1\ni2 p2\no0 q0\no1 q1\no2 q2\no3 q3\no4 q4\n",
     "module candidate(input p0,p1,p2,output q0,q1,q2,q3,q4); assign {q0,q1,q2,q3,q4}={p0,p0,~p1,1'b0,1'b1}; endmodule\n"),
    ("constants", "aag 0 0 0 2 0\n0\n1\n", "o0 q0\no1 q1\n",
     "module candidate(output q0,q1); assign q0=1'b0; assign q1=1'b1; endmodule\n"),
]
for name, aig, names, reference in cases:
    write(name+".aag", aig+names)
    write(name+".v", reference)
    cmd = f"read_aiger -module_name gold {guest}{name}.aag; read_verilog {guest}{name}.v; "
    cmd += "miter -equiv -flatten gold candidate cmp; hierarchy -top cmp; check -assert; sat -timeout 5 -set trigger 1 cmp"
    status, out, err = probe(name, cmd)
    save(label=name+"-result", qualified=(status == 0 and "SAT solving finished - no model found." in out.splitlines()
                                         and not err and "Warning:" not in out))

write("candidate.v", (fixture/"candidate.v").read_text())
cmd = f"read_verilog {guest}candidate.v; hierarchy -top candidate; techmap; opt; abc -g AND; aigmap; write_aiger -ascii -symbols {guest}external.aag"
probe("optional-abc-export", cmd, keep_tool_log=True)
if (scratch/"abc.log").exists():
    save(file="abc.log", content=(scratch/"abc.log").read_text())
if (scratch/"external.aag").exists():
    save(file="external.aag", content=(scratch/"external.aag").read_text())
    cmd = f"read_aiger -module_name external {guest}external.aag; read_verilog {guest}candidate.v; "
    cmd += "miter -equiv -flatten external candidate cmp; hierarchy -top cmp; check -assert; sat -timeout 5 -set trigger 1 cmp"
    probe("optional-export-readback", cmd)
print(f"transcript={log_path} scratch={scratch}")
