"""Validate the public scored export and regenerate the experimental tables."""
import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
from math import fsum, isfinite
from pathlib import Path
import re
from statistics import median

from generators import VERSION, generate, parameters


ROOT = Path(__file__).resolve().parents[1]
CAPS = {
    "A": {"b0": None, "b1": None, "b2": None, "b3": 64, "b4": 64, "b5": 64},
    "B": {"b3": 8, "b4": 8, "b5": 8},
}
PAIRS = {
    "A": ["01", "12", "23", "24", "25", "35", "45"],
    "B": ["34", "35", "45"],
}
METRICS = ("reachable_ands", "max_output_depth", "sum_output_depth")
INTEGERS = ("ordinal", "rep", "b2_units", "inputs", "outputs", "defined_ands",
            "unreachable_ands", *METRICS)
COUNTERS = ("evaluations", "accepted", "rejected", "reconstruction_credits", "passes")
SECONDS = ("flow_s", "attempt_s", "b2_s", "full_optimization_s", "incremental_s",
           "verification_s", "publication_and_postchecks_s", "z3_s")
IDENTITY = ("protocol", "family", "circuit", "input_sha256", "arm", "state",
            "verification_status", "artifact_sha256", "baseline_b2_sha256")
SEARCH = ("b2_stratum", "circuit_eligible", "advanced_applies", "advanced_eligible",
          "advanced_ran", "advanced_termination", "termination_reason", "quality")
COLUMNS = {*IDENTITY, *SEARCH, *INTEGERS, *COUNTERS, *SECONDS, "candidate_ceiling",
           "output_depths", "sweeps", "rounds", "accepted_mechanisms", "truth_rows", "z3_status"}
Z3_CIRCUITS = {"adder-4", "parity-8", "skew-12", "tree-13", "redundant-5", "bank-64", "dag-21"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def integer(value, nullable=False):
    if nullable and value == "":
        return None
    require(re.fullmatch(r"0|[1-9][0-9]*", value), f"expected nonnegative integer, got {value!r}")
    return int(value)


def seconds(value):
    if value == "":
        return None
    result = float(value)
    require(isfinite(result) and result >= 0, f"invalid duration in seconds: {value!r}")
    return result


def load_design(folder):
    records = json.loads((folder / "dataset.json").read_text())
    expected = {f"{p['family']}-{p['width']}": p for p in parameters("evaluation")}
    dataset = {}
    for item in records:
        name, params = item["name"], item["parameters"]
        require(name not in dataset and expected.get(name) == params, f"unexpected dataset entry: {name}")
        data = (folder / "inputs" / f"{name}.aag").read_bytes()
        require(hashlib.sha256(data).hexdigest() == item["sha256"], f"input digest mismatch: {name}")
        require(item["generator"] == VERSION and data == generate(**params), f"generator mismatch: {name}")
        header = data.splitlines()[0].split()
        ninputs, noutputs, nands = (int(header[i]) for i in (2, 4, 5))
        raw = item["raw"]
        require((raw["inputs"], raw["outputs"], raw["defined_ands"]) == (ninputs, noutputs, nands),
                f"input dimensions disagree: {name}")
        dataset[name] = item
    require(dataset.keys() == expected.keys(), "evaluation dataset is incomplete")

    jobs = json.loads((folder / "schedule.json").read_text())
    expected_jobs = {(name, protocol, arm) for name in dataset for protocol, arms in CAPS.items()
                     for arm in arms}
    require(len(jobs) == len(expected_jobs), "wrong schedule length")
    for job in jobs:
        name, protocol, arm = key = (job["circuit"], job["protocol"], job["arm"])
        require(key in expected_jobs, f"unexpected or duplicate scheduled job: {key}")
        require(job == dict(circuit=name, input=dataset[name]["sha256"], protocol=protocol,
                            arm=arm, cap=CAPS[protocol][arm], rep=0), f"wrong scheduled fields: {key}")
        expected_jobs.remove(key)
    return dataset, jobs


def band(units):
    for ceiling, label in ((64, "small"), (256, "medium"), (510, "large"), (512, "boundary")):
        if units <= ceiling:
            return label
    return "above"


def validate_observation(raw, job, item):
    row = raw.copy()
    for field in INTEGERS:
        row[field] = integer(raw[field])
    for field in (*COUNTERS, "candidate_ceiling", "sweeps", "rounds", "truth_rows"):
        row[field] = integer(raw[field], nullable=True)
    for field in SECONDS:
        row[field] = seconds(raw[field])
    row["output_depths"] = depths = json.loads(raw["output_depths"])
    row["accepted_mechanisms"] = mechanisms = json.loads(raw["accepted_mechanisms"])
    require((row["protocol"], row["arm"], row["circuit"], row["candidate_ceiling"], row["rep"],
             row["input_sha256"]) == tuple(job[k] for k in ("protocol", "arm", "circuit", "cap", "rep", "input")),
            "observation does not match its scheduled job")
    require(row["family"] == item["parameters"]["family"], "family differs from manifest")
    require(row["state"] == "VERIFIED" and row["verification_status"] == "EQUIVALENT",
            "observation lacks verified equivalence")
    require(re.fullmatch(r"[a-f0-9]{64}", row["artifact_sha256"]), "invalid artifact digest")
    require(all(row[k] == item["raw"][k] for k in ("inputs", "outputs")), "interface changed")
    require(row["defined_ands"] == row["reachable_ands"] + row["unreachable_ands"], "inconsistent AND counts")
    require(isinstance(depths, list) and len(depths) == row["outputs"] and depths
            and all(type(d) is int and 0 <= d <= row["reachable_ands"] for d in depths)
            and max(depths) == row["max_output_depth"] and sum(depths) == row["sum_output_depth"],
            "inconsistent ordered output depths")
    require(row["truth_rows"] == (2 ** row["inputs"] if row["inputs"] <= 10 else None),
            "inconsistent exhaustive check coverage")
    z3_required = row["protocol"] == "A" and row["arm"] == "b5" and row["circuit"] in Z3_CIRCUITS
    require(row["z3_status"] == ("EQUIVALENT" if z3_required else "")
            and (row["z3_s"] is not None) == z3_required, "inconsistent Z3 check coverage")
    required_phases = ("full_optimization_s", "verification_s", "publication_and_postchecks_s")
    require(all(row[k] is not None for k in (*required_phases, "flow_s", "attempt_s"))
            and fsum(row[k] for k in required_phases) <= row["flow_s"] + 1e-6
            and row["flow_s"] <= row["attempt_s"], "inconsistent timing boundaries")
    require((row["b2_s"] is not None) == (row["arm"] >= "b2"), "incorrect B2 phase coverage")

    applies = row["candidate_ceiling"] is not None
    eligible = row["b2_units"] <= 512
    flag = {True: "true", False: "false"}
    require((row["b2_stratum"], row["circuit_eligible"], row["advanced_applies"],
             row["advanced_eligible"], row["advanced_ran"]) ==
            (band(row["b2_units"]), flag[eligible], flag[applies],
             flag[eligible] if applies else "", flag[eligible] if applies else ""),
            "inconsistent eligibility")
    require(isinstance(mechanisms, dict) and all(type(v) is int and v > 0 for v in mechanisms.values()),
            "invalid mechanism counts")
    if applies:
        require(all(row[k] is not None for k in COUNTERS) and row["incremental_s"] is not None,
                "advanced work record is incomplete")
        require(row["b2_s"] + row["incremental_s"] <= row["full_optimization_s"] + 1e-6,
                "nested optimization phases exceed full optimization")
        require(row["evaluations"] == row["accepted"] + row["rejected"] <= row["candidate_ceiling"]
                and row["accepted"] == sum(mechanisms.values()) <= 4
                and row["reconstruction_credits"] <= 100_000
                and bool(row["reconstruction_credits"]) == bool(row["evaluations"]),
                "search counters disagree or exceed limits")
        require(row["advanced_termination"] in
                ({"COMPLETED", "BUDGET_LIMITED"} if eligible else {"SIZE_SKIPPED"}),
                "inconsistent search termination")
        require(row["quality"] in {"UNCHANGED", "PARTIAL", "IMPROVED"}
                and row["termination_reason"] in {"", "evaluations", "work", "graph_units",
                                                  "accepted_or_sweeps", "accepted", "region_leaves",
                                                  "no_progress_round"}, "invalid search metadata")
        require(((row["rounds"] is not None and row["rounds"] <= 4 and row["sweeps"] is None)
                 if row["arm"] == "b5" else
                 (row["sweeps"] is not None and row["sweeps"] <= 4 and row["rounds"] is None)),
                "invalid sweep or round count")
        if not eligible:
            require(not any(row[k] for k in COUNTERS) and row["termination_reason"] == "graph_units",
                    "size-skipped arm recorded search work")
    else:
        require(not mechanisms and all(row[k] is None for k in (*COUNTERS, "incremental_s", "rounds", "sweeps"))
                and all(not row[k] for k in ("advanced_termination", "termination_reason",
                                             "baseline_b2_sha256", "quality")),
                "baseline row contains advanced-search data")
    return row


def load_observations(source, dataset, jobs):
    rows = {}
    with source.open(newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        require(reader.fieldnames is not None and len(reader.fieldnames) == len(COLUMNS)
                and set(reader.fieldnames) == COLUMNS, "invalid observation CSV columns")
        ordinals = set()
        for raw in reader:
            try:
                require(None not in raw and None not in raw.values(), "CSV row has the wrong field count")
                ordinal = integer(raw["ordinal"])
                require(1 <= ordinal <= len(jobs) and ordinal not in ordinals, "unexpected or duplicate ordinal")
                job = jobs[ordinal - 1]
                key = (job["circuit"], job["protocol"], job["arm"])
                rows[key] = validate_observation(raw, job, dataset[job["circuit"]])
                ordinals.add(ordinal)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"observation CSV line {reader.line_num}: {exc}") from exc
    require(len(rows) == len(jobs), "observation export is incomplete")

    for (name, _, arm), row in rows.items():
        b2 = rows[name, "A", "b2"]
        require(b2["defined_ands"] == b2["reachable_ands"] and row["b2_units"] ==
                b2["inputs"] + b2["outputs"] + b2["defined_ands"], f"{name}: wrong compact B2 size")
        if arm == "b0":
            require(row["artifact_sha256"] == row["input_sha256"]
                    and all(row[k] == v for k, v in dataset[name]["raw"].items()), f"{name}: B0 changed")
        if row["advanced_applies"] == "true":
            require(row["baseline_b2_sha256"] == b2["artifact_sha256"]
                    and row["reachable_ands"] <= b2["reachable_ands"]
                    and all(d <= b for d, b in zip(row["output_depths"], b2["output_depths"])),
                    f"{name}: advanced arm disagrees with B2")
            if not row["accepted"]:
                require(row["artifact_sha256"] == b2["artifact_sha256"]
                        and all(row[k] == b2[k] for k in (*METRICS, "output_depths")),
                        f"{name}: artifact changed without an accepted move")
    return rows


def strata(row):
    units = row["b2_units"]
    labels = ["all", "family/" + row["family"], "size/" + row["b2_stratum"]]
    if units in (511, 512, 513):
        labels.append(f"size-exact/{units}")
    return labels


def paired_rows(dataset, rows):
    for name in sorted(dataset):
        for protocol, comparisons in PAIRS.items():
            for base_id, candidate_id in comparisons:
                base, candidate = "b" + base_id, "b" + candidate_id
                left, right = rows[name, protocol, base], rows[name, protocol, candidate]
                labels = strata(left)
                if left["circuit_eligible"] == "true":
                    labels.append("eligible")
                if any(row["advanced_termination"] == "BUDGET_LIMITED" for row in (left, right)):
                    labels.append("budget-limited")
                item = {k: left[k] for k in ("circuit", "input_sha256", "family", "b2_units", "b2_stratum")}
                item.update(protocol=protocol, baseline=base, candidate=candidate,
                            baseline_state=left["state"], candidate_state=right["state"], comparable=True)
                for metric in METRICS:
                    a, b = left[metric], right[metric]
                    item.update({f"base_{metric}": a, f"candidate_{metric}": b, f"delta_{metric}": a - b,
                                 f"relative_{metric}": (a - b) / a if a else None})
                item.update(delta_output_depths=[a - b for a, b in zip(left["output_depths"], right["output_depths"])],
                            flow_delta_s=left["flow_s"] - right["flow_s"], strata=labels)
                yield item


def describe(values, prefix):
    return {prefix + "_maximum": max(values) if values else None,
            prefix + "_median": median(values) if values else None,
            prefix + "_minimum": min(values) if values else None, prefix + "_n": len(values)}


def comparison_rows(pairs):
    groups = defaultdict(list)
    for pair in pairs:
        for label in pair["strata"]:
            groups[pair["protocol"], pair["baseline"] + "-" + pair["candidate"], label].append(pair)
    for (protocol, comparison, stratum), group in sorted(groups.items()):
        for metric in METRICS:
            deltas = [pair[f"delta_{metric}"] for pair in group]
            base = sum(pair[f"base_{metric}"] for pair in group)
            ratios = [pair[f"relative_{metric}"] for pair in group if pair[f"relative_{metric}"] is not None]
            yield dict(protocol=protocol, comparison=comparison, stratum=stratum, endpoint=metric,
                       scheduled=len(group), verified_pairs=len(group), missing=0,
                       gains=sum(d > 0 for d in deltas), ties=deltas.count(0), regressions=sum(d < 0 for d in deltas),
                       total_delta=sum(deltas), defined_ratios=len(ratios), undefined_ratios=len(group) - len(ratios),
                       **describe(deltas, "absolute"), **describe(ratios, "relative"),
                       pooled=sum(deltas) / base if base else None)


def totals(rows):
    fields = (*METRICS, "defined_ands", "unreachable_ands", "outputs", *COUNTERS)
    return {**{field: sum(row[field] or 0 for row in rows) for field in fields},
            **{field: fsum(row[field] or 0 for row in rows) for field in SECONDS},
            **describe([row["flow_s"] for row in rows], "flow_s")}


def cell(value):
    if isinstance(value, (list, dict, bool)):
        return json.dumps(value, separators=(",", ":"), sort_keys=True)
    return value


def write_csv(path, rows):
    first = rows[0]
    with path.open("w", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(first)
        for row in rows:
            writer.writerow([cell(row[k]) for k in first])


def reproduce(dataset, rows, output):
    pairs = list(paired_rows(dataset, rows))
    comparisons = list(comparison_rows(pairs))
    groups = defaultdict(list)
    for (_, protocol, arm), row in rows.items():
        for label in strata(row):
            groups[protocol, arm, label].append(row)
    coverage = [
        dict(protocol=p, arm=a, stratum=s, scheduled=len(group), verified=len(group),
             search=dict(Counter(row["advanced_termination"] for row in group if row["advanced_termination"])),
             **totals(group))
        for (p, a, s), group in sorted(groups.items())
    ]
    arms = [{k: v for k, v in group.items() if k != "stratum"} for group in coverage if group["stratum"] == "all"]
    all_rows = list(rows.values())
    combined = totals(all_rows)
    summary = dict(circuits=len(dataset), families=len({r["family"] for r in all_rows}),
                   eligible_circuits=sum(r["circuit_eligible"] == "true" for r in all_rows if r["arm"] == "b2"),
                   observations=len(all_rows), paired_circuits=len(pairs),
                   comparison_strata=len(comparisons) // len(METRICS), arm_coverage_groups=len(coverage),
                   z3_checks=sum(bool(r["z3_status"]) for r in all_rows),
                   exhaustive_checks=sum(r["truth_rows"] is not None for r in all_rows),
                   exhaustive_assignments=sum(r["truth_rows"] or 0 for r in all_rows),
                   verification_share_of_worker_flow=combined["verification_s"] / combined["flow_s"],
                   **combined)
    output.mkdir(parents=True, exist_ok=True)
    for filename, content in (("arm-totals", arms), ("arm-coverage", coverage),
                              ("paired-circuits", pairs), ("comparison-strata", comparisons)):
        write_csv(output / f"{filename}.csv", content)
    (output / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=ROOT, help="directory containing dataset, inputs and schedule")
    parser.add_argument("--observations", type=Path, default=ROOT / "results/observations.csv")
    parser.add_argument("--output", type=Path, required=True, help="directory for regenerated tables")
    args = parser.parse_args()
    # Avoid overwriting the shipped exhibits when checking reproducibility.
    if any((args.output / name).resolve() == (ROOT / "results" / name).resolve()
           for name in ("paired-circuits.csv", "comparison-strata.csv")):
        parser.error("choose a separate output directory")
    try:
        dataset, jobs = load_design(args.dataset)
        rows = load_observations(args.observations, dataset, jobs)
        summary = reproduce(dataset, rows, args.output)
    except (OSError, ValueError, TypeError, KeyError, csv.Error) as exc:
        parser.exit(1, f"Reproduction failed: {exc}\n")
    print(f"Validated {summary['observations']} observations for {summary['circuits']} circuits.")


if __name__ == "__main__":
    main()
