#!/usr/bin/env python3
"""Print the recent results of one end-to-end scenario across CI runs, newest first.

Reads the results.jsonl that each end-to-end job of ci.yml uploads, through the gh command.
"""
# Python 3.8 is the oldest version in use.

import argparse
import io
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import zipfile

DIR = Path(__file__).resolve().parent
JOB = re.compile(r"End-to-end \((\d+)/\d+\)$")
ARTIFACT = re.compile(r"e2e-results-(\d+)-(\d+)")
FAILURES = ("fail", "setup_failed")
OUTCOMES = ("pass", *FAILURES, "not_run")


def die(message):
    sys.exit(f"history.py: {message}")


def gh(path, **fields):
    command = [shutil.which("gh") or "gh", "api", "-X", "GET", "repos/{owner}/{repo}/" + path]
    for key, value in fields.items():
        command += ["-f", f"{key}={value}"]
    try:
        # gh fills {owner}/{repo} from the checkout it runs in.
        result = subprocess.run(command, cwd=DIR, capture_output=True)
    except OSError as error:
        die(f"cannot run gh: {error}")
    if result.returncode:
        die(f"gh api {path} failed: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout


def pages(path, key, **fields):
    number = 1
    while True:
        items = json.loads(gh(path, per_page=100, page=number, **fields))[key]
        yield items
        if len(items) < 100:
            return
        number += 1


def resolve(argument):
    names = sorted(path.stem for path in (DIR / "scenarios").glob("*.sh"))
    wanted = re.sub(r"\.sh$", "", Path(argument).name)
    if wanted in names:
        return wanted
    matches = [name for name in names if name.split("-", 1)[0] == wanted]
    if len(matches) == 1:
        return matches[0]
    near = matches or [name for name in names if name.startswith(wanted)]
    if near:
        die(f"{argument} is ambiguous or incomplete: {', '.join(near)}")
    die(f"no scenario named {argument} in {DIR / 'scenarios'}")


def recent_runs(branch, limit):
    runs = []
    for page in pages("actions/workflows/ci.yml/runs", "workflow_runs", branch=branch):
        # A fork's pull request from its branch of the same name is not a run of this branch.
        runs += [run for run in page
                 if (run["head_repository"] or {}).get("full_name") == run["repository"]["full_name"]]
        if len(runs) >= limit:
            break
    return runs[:limit]


def result_artifacts(runs):
    """The result artifacts of runs, as {(run, attempt, part): artifact}."""
    wanted = {run["id"] for run in runs}
    oldest = min(run["created_at"] for run in runs)
    found = {}
    for page in pages("actions/artifacts", "artifacts"):
        for artifact in page:
            name = ARTIFACT.fullmatch(artifact["name"])
            if name and artifact["workflow_run"]["id"] in wanted:
                found[artifact["workflow_run"]["id"], int(name[2]), int(name[1])] = artifact
        # The listing is newest first, so no later page holds an artifact of these runs.
        if all(artifact["created_at"] < oldest for artifact in page):
            break
    return found


def end_to_end_jobs(run):
    """The end-to-end jobs of a run, as {attempt: {part: job}}."""
    attempts = {}
    for page in pages(f"actions/runs/{run}/jobs", "jobs", filter="all"):
        for job in page:
            name = JOB.search(job["name"])
            if name and job["conclusion"] != "skipped":
                job["label"] = name[0].partition("(")[2].rstrip(")")
                attempts.setdefault(job["run_attempt"], {})[int(name[1])] = job
    return attempts


def recorded(artifact, scenario):
    """The (outcome, seconds) that an artifact holds for scenario, or None when it has no line for it."""
    data = gh(f"actions/artifacts/{artifact['id']}/zip")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            lines = archive.read("results.jsonl").decode().splitlines()
        for line in map(json.loads, lines):
            if line["scenario"] == scenario:
                outcome, seconds = line["outcome"], line.get("seconds")
                if outcome not in OUTCOMES or not isinstance(seconds, (int, type(None))):
                    raise ValueError(f"unexpected line {line}")
                return outcome, seconds
    except (zipfile.BadZipFile, KeyError, TypeError, ValueError) as error:
        die(f"cannot read the results in artifact {artifact['id']}: {error}")
    return None


def run_results(run, artifacts, scenario, last_part):
    """One row for each attempt of run that could have run scenario, oldest first, and the part that last held it."""
    rows = []
    jobs = end_to_end_jobs(run["id"])
    uploaded = {(attempt, part): artifact for (of, attempt, part), artifact in artifacts.items() if of == run["id"]}
    parts = {part for of_attempt in jobs.values() for part in of_attempt} | {part for _, part in uploaded}
    times = set()
    holder = None  # the part whose file has a line for scenario
    ruled_out = set()  # the parts whose readable file has none
    for attempt in sorted(set(jobs) | {attempt for attempt, _ in uploaded}):
        ran = {}
        of_attempt = jobs.get(attempt, {})
        for part in sorted(set(of_attempt) | {part for number, part in uploaded if number == attempt}):
            job = of_attempt.get(part)
            artifact = uploaded.get((attempt, part))
            if job:
                when = (part, job["started_at"], job["completed_at"])
                # "Re-run failed jobs" lists the jobs it did not rerun again, with their old times.
                carried = not artifact and when in times
                times.add(when)
                if carried or not artifact and job["status"] != "completed":
                    continue
            if part == holder or holder is None and part not in ruled_out:
                ran[part] = (job["label"] if job else str(part), artifact)
        if not ran:
            continue
        for part in sorted(ran, key=lambda part: (part != last_part, part)):
            label, artifact = ran[part]
            found = artifact and not artifact["expired"] and recorded(artifact, scenario)
            if found:
                holder = last_part = part
                outcome, seconds = found
                break
        else:
            missing = {part for part, (_, artifact) in ran.items() if not artifact}
            expired = {part for part, (_, artifact) in ran.items() if artifact and artifact["expired"]}
            ruled_out |= set(ran) - missing - expired
            unknown = missing or expired
            if not unknown and ruled_out != parts:
                continue  # a part that nobody has read may hold it
            outcome, seconds = "missing" if missing else "expired" if expired else "not_selected", None
            label = ",".join(ran[part][0] for part in sorted(unknown)) or "-"
        rows.append({
            "date": run["created_at"], "commit": run["head_sha"], "event": run["event"], "attempt": attempt,
            "part": label, "outcome": outcome, "seconds": seconds, "url": f"{run['html_url']}/attempts/{attempt}",
        })
    return rows, last_part


def history(scenario, branch, limit):
    """The rows of the last limit runs, newest first."""
    runs = recent_runs(branch, limit)
    if not runs:
        return []
    artifacts = result_artifacts(runs)
    rows, last_part = [], None
    for run in runs:
        of_run, last_part = run_results(run, artifacts, scenario, last_part)
        rows += reversed(of_run)
    return rows


def streak(rows):
    """The first failure of the current streak and the last pass in rows, newest first. Gaps end neither."""
    first_failure = None
    for row in rows:
        if row["outcome"] == "pass":
            return first_failure, row
        if row["outcome"] in FAILURES:
            first_failure = row
    return first_failure, None


def text(row):
    seconds = "-" if row["seconds"] is None else f"{row['seconds']}s"
    return (f"{row['date']}  {row['commit'][:8]}  {row['event']:<17}  attempt {row['attempt']}  "
            f"part {row['part']:<5}  {row['outcome']:<12}  {seconds:>5}  {row['url']}")


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def main():
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    parser.add_argument("scenario", help="full name, or its number when only one scenario has it")
    parser.add_argument("--limit", type=positive, default=50, metavar="RUNS", help="runs to read (default: 50)")
    parser.add_argument("--branch", default="main", help="branch whose runs to read (default: main)")
    parser.add_argument("--json", action="store_true", help="print JSON")
    arguments = parser.parse_args()

    scenario = resolve(arguments.scenario)
    rows = history(scenario, arguments.branch, arguments.limit)
    first_failure, last_pass = streak(rows)
    if arguments.json:
        print(json.dumps({"scenario": scenario, "branch": arguments.branch, "results": rows,
                          "first_failure": first_failure, "last_pass": last_pass}, indent=2))
        return
    if not rows:
        print(f"no end-to-end results for {scenario} in the last {arguments.limit} runs of {arguments.branch}")
        return
    print(f"{scenario} on {arguments.branch}, newest first")
    for row in rows:
        print(text(row))
    if first_failure:
        older = "" if last_pass else " (no earlier pass in these runs)"
        print(f"first failure of the current streak{older}: {text(first_failure)}")
    if last_pass:
        print(f"last pass: {text(last_pass)}")


if __name__ == "__main__":
    main()
