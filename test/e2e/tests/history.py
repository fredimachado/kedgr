#!/usr/bin/env python3
"""history.py reads a scenario's results across runs and attempts, and never turns a gap into a pass."""
# Python 3.8 is the oldest version in use.

import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

E2E = Path(__file__).resolve().parents[1]
RUN_LIST = "actions/workflows/ci.yml/runs"
SCENARIO = "92-resend-lost-answer"

# The stub answers `gh api -X GET PATH [-f KEY=VALUE]...` from answers.json and records each request.
STUB = r'''import json, os, pathlib, sys
home = pathlib.Path(os.environ["STUB_GH"])
args = sys.argv[1:]
assert args[:3] == ["api", "-X", "GET"] and args[4::2] == ["-f"] * len(args[4::2]), args
fields = dict(field.split("=", 1) for field in args[5::2])
assert args[3].startswith("repos/{owner}/{repo}/"), args
path = args[3].split("/", 3)[3]
with (home / "calls").open("a", encoding="utf-8") as calls:
    calls.write(json.dumps([path, fields]) + "\n")
answers = json.loads((home / "answers.json").read_text(encoding="utf-8"))
if path in answers["fail"]:
    sys.stderr.write("gh: Server Error (HTTP 502)\n")
    sys.exit(1)
if path.endswith("/zip"):
    sys.stdout.buffer.write((home / path.split("/")[-2]).read_bytes())
    sys.exit(0)
key = path + (" " + fields["branch"] if "branch" in fields else "")
items = answers["lists"].get(key, [])
size, page = int(fields["per_page"]), int(fields["page"])
name = "workflow_runs" if path.endswith("/runs") else path.rsplit("/", 1)[-1]
print(json.dumps({"total_count": len(items), name: items[(page - 1) * size:page * size]}))
'''


class History(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)
        (self.home / "scenarios").mkdir()
        for name in (SCENARIO, "08a-compose-exec", "08b-run", "27-app-down", "27b-setup-token"):
            (self.home / "scenarios" / f"{name}.sh").touch()
        shutil.copy(E2E / "history.py", self.home)
        stub = self.home / "stub.py"
        stub.write_text(STUB, encoding="utf-8")
        if os.name == "nt":
            (self.home / "gh.cmd").write_text(f'@"{sys.executable}" "{stub}" %*\n', encoding="utf-8")
        else:
            (self.home / "gh").write_text(f"#!/bin/sh\nexec '{sys.executable}' '{stub}' \"$@\"\n", encoding="utf-8")
            (self.home / "gh").chmod(0o755)
        self.lists = {"actions/artifacts": []}
        self.fail_paths = []
        self.next_artifact = 100

    def add_run(self, run, branch="main", event="push", repository="o/kedgr"):
        """Adds a run of the workflow. A higher number is a newer run, and runs are added newest first."""
        self.lists.setdefault(f"{RUN_LIST} {branch}", []).append({
            "id": run, "event": event, "head_sha": f"{run:08x}" + "0" * 32,
            "created_at": f"2026-12-{run:02d}T08:00:00Z",
            "html_url": f"https://github.com/o/kedgr/actions/runs/{run}",
            "repository": {"full_name": "o/kedgr"}, "head_repository": {"full_name": repository},
        })
        self.lists[f"actions/runs/{run}/jobs"] = []

    def add_part(self, run, part, outcome=None, attempt=1, seconds=41, parts=2, expired=False, upload=True,
                 copied_from=None, status="completed", other="00-smoke"):
        """Adds one end-to-end job and its results. outcome is SCENARIO's line, or none when the part lacks it."""
        ran = copied_from or attempt
        self.lists[f"actions/runs/{run}/jobs"].append({
            "name": f"e2e / End-to-end ({part}/{parts})", "run_attempt": attempt, "status": status,
            "conclusion": "success" if status == "completed" else None,
            "started_at": f"2026-12-{run:02d}T08:0{ran}:00Z", "completed_at": f"2026-12-{run:02d}T08:0{ran}:59Z",
        })
        if not upload or copied_from:
            return
        records = [{"scenario": other, "outcome": "pass", "seconds": 1}]
        if outcome:
            record = {"scenario": SCENARIO, "outcome": outcome}
            if outcome != "not_run":
                record["seconds"] = seconds
            records.append(record)
        self.next_artifact += 1
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as archive:
            archive.writestr("results.jsonl", "".join(json.dumps(record) + "\n" for record in records))
        (self.home / str(self.next_artifact)).write_bytes(data.getvalue())
        self.lists["actions/artifacts"].insert(0, {
            "id": self.next_artifact, "name": f"e2e-results-{part}-{attempt}", "expired": expired,
            "created_at": f"2026-12-{run:02d}T08:30:00Z", "workflow_run": {"id": run},
        })

    def history(self, *args):
        answers = {"lists": self.lists, "fail": self.fail_paths}
        (self.home / "answers.json").write_text(json.dumps(answers), encoding="utf-8")
        (self.home / "calls").write_text("", encoding="utf-8")
        environment = dict(os.environ, STUB_GH=str(self.home),
                           PATH=str(self.home) + os.pathsep + os.environ["PATH"])
        return subprocess.run([sys.executable, str(self.home / "history.py"), *args],
                              env=environment, capture_output=True, text=True, encoding="utf-8")

    def calls(self):
        return [json.loads(line) for line in (self.home / "calls").read_text(encoding="utf-8").splitlines()]

    def downloads(self):
        return [path for path, _ in self.calls() if path.endswith("/zip")]

    def results(self, *args):
        result = self.history(SCENARIO, "--json", *args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def rows(self, report):
        return [(int(row["url"].split("/")[-3]), row["attempt"], row["part"], row["outcome"], row["seconds"])
                for row in report["results"]]

    def test_failure_streak(self):
        for run, outcome in ((5, "setup_failed"), (4, None), (3, "fail"), (2, "pass"), (1, "fail")):
            self.add_run(run, event="schedule" if run == 5 else "push")
            self.add_part(run, 1)
            self.add_part(run, 2, outcome, upload=run != 4)
        result = self.history(SCENARIO)
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        self.assertEqual(lines[1].split(), [
            "2026-12-05T08:00:00Z", "00000005", "schedule", "attempt", "1", "part", "2/2", "setup_failed", "41s",
            "https://github.com/o/kedgr/actions/runs/5/attempts/1"])
        self.assertEqual([line.split()[0][:10] for line in lines[1:6]],
                         [f"2026-12-0{run}" for run in (5, 4, 3, 2, 1)])
        self.assertIn("missing", lines[2].split())
        self.assertTrue(lines[6].startswith("first failure of the current streak: 2026-12-03T"), lines[6])
        self.assertTrue(lines[7].startswith("last pass: 2026-12-02T"), lines[7])
        self.assertEqual(len(lines), 8)

    def test_streak_without_a_pass_and_pass_without_a_streak(self):
        self.add_run(2)
        self.add_part(2, 1, "fail")
        result = self.history(SCENARIO)
        self.assertIn("first failure of the current streak (no earlier pass in these runs): 2026-12-02T", result.stdout)
        self.assertNotIn("last pass", result.stdout)

        self.lists[f"{RUN_LIST} main"] = []
        self.add_run(3)
        self.add_part(3, 1, "pass")
        report = self.results()
        self.assertIsNone(report["first_failure"])
        self.assertEqual(report["last_pass"], report["results"][0])

    def test_rerun_keeps_the_first_attempt(self):
        self.add_run(3)
        self.add_part(3, 1, "fail")
        self.add_part(3, 2)
        self.add_part(3, 1, "pass", attempt=2, seconds=39)
        self.add_part(3, 2, attempt=2, copied_from=1)
        report = self.results()
        self.assertEqual(self.rows(report), [(3, 2, "1/2", "pass", 39), (3, 1, "1/2", "fail", 41)])
        self.assertIsNone(report["first_failure"])
        self.assertEqual(report["last_pass"]["attempt"], 2)

    def test_rerun_of_another_part_is_not_a_result(self):
        self.add_run(3)
        self.add_part(3, 1, "pass")
        self.add_part(3, 2)
        self.add_part(3, 1, attempt=2, copied_from=1)
        self.add_part(3, 2, attempt=2)
        self.assertEqual(self.rows(self.results()), [(3, 1, "1/2", "pass", 41)])

    def test_rerun_rules_out_only_the_parts_it_read(self):
        self.add_run(3)
        self.add_part(3, 1, upload=False)
        self.add_part(3, 2, upload=False)
        self.add_part(3, 1, attempt=2)
        self.add_part(3, 2, attempt=2, copied_from=1)
        self.add_part(3, 1, attempt=3)
        self.add_part(3, 2, "fail", attempt=3)
        # Every part of this run is read in the end, over two attempts.
        self.add_run(2)
        self.add_part(2, 1)
        self.add_part(2, 2, upload=False)
        self.add_part(2, 1, attempt=2, copied_from=1)
        self.add_part(2, 2, attempt=2)
        self.assertEqual(self.rows(self.results()), [
            (3, 3, "2/2", "fail", 41), (3, 1, "1/2,2/2", "missing", None),
            (2, 2, "-", "not_selected", None), (2, 1, "2/2", "missing", None)])

    def test_gaps_are_never_passes(self):
        self.add_run(9)  # still running: nothing to say yet
        self.add_part(9, 1)
        self.add_part(9, 2, status="in_progress", upload=False)
        self.add_run(8)  # one part uploaded nothing
        self.add_part(8, 1)
        self.add_part(8, 2, upload=False)
        self.add_run(7)  # every part uploaded, none planned the scenario
        self.add_part(7, 1)
        self.add_part(7, 2)
        self.add_run(6)
        self.add_part(6, 1, expired=True)
        self.add_run(5)
        self.add_part(5, 1, "not_run")
        self.add_run(4)  # no end-to-end jobs at all
        report = self.results()
        self.assertEqual(self.rows(report), [
            (8, 1, "2/2", "missing", None), (7, 1, "-", "not_selected", None), (6, 1, "1/2", "expired", None),
            (5, 1, "1/2", "not_run", None)])
        self.assertIsNone(report["first_failure"])
        self.assertIsNone(report["last_pass"])
        self.assertEqual(len(self.downloads()), 5, "an expired artifact must not be downloaded")

    def test_requests_only_what_it_needs(self):
        for run in (3, 2):
            self.add_run(run)
            for part in (1, 2, 3):
                self.add_part(run, part, "pass" if part == 3 else None, parts=3)
        self.add_run(1)
        self.add_part(1, 1, "pass")
        older = [{"id": n, "name": "test-events-Windows", "expired": False, "created_at": "2026-12-01T00:00:00Z",
                  "workflow_run": {"id": 1}} for n in range(250)]
        self.lists["actions/artifacts"] += older
        report = self.results("--limit", "2")
        self.assertEqual([row[0] for row in self.rows(report)], [3, 2])
        # The part that held the scenario last is tried first.
        self.assertEqual(len(self.downloads()), 4)
        paths = [path for path, _ in self.calls()]
        self.assertEqual(paths.count("actions/artifacts"), 2, "the listing goes on past every run's artifacts")
        self.assertNotIn("actions/runs/1/jobs", paths)

    def test_branch_and_forks(self):
        self.add_run(3, event="pull_request", repository="someone/kedgr")
        self.add_part(3, 1, "fail")
        self.add_run(2)
        self.add_part(2, 1, "pass")
        self.add_run(1, branch="feat/x", event="pull_request")
        self.add_part(1, 1, "fail")
        self.assertEqual(self.rows(self.results()), [(2, 1, "1/2", "pass", 41)])
        self.assertEqual(self.rows(self.results("--branch", "feat/x")), [(1, 1, "1/2", "fail", 41)])

    def test_scenario_names(self):
        self.add_run(1)
        self.add_part(1, 1, "pass")
        for name in (SCENARIO, f"{SCENARIO}.sh", "92"):
            result = self.history(name, "--json")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["scenario"], SCENARIO)
        self.assertEqual(json.loads(self.history("27", "--json").stdout)["scenario"], "27-app-down")
        for name, message in (("08", "08a-compose-exec, 08b-run"), ("9", SCENARIO), ("404", "no scenario")):
            result = self.history(name)
            self.assertNotEqual(result.returncode, 0, name)
            self.assertIn(message, result.stderr)
            self.assertEqual(self.calls(), [])

    def test_failing_call_is_an_error(self):
        self.add_run(1)
        self.add_part(1, 1, "pass")
        artifact = f"actions/artifacts/{self.next_artifact}/zip"
        for path in (RUN_LIST, "actions/artifacts", "actions/runs/1/jobs", artifact):
            self.fail_paths = [path]
            result = self.history(SCENARIO)
            self.assertEqual(result.returncode, 1, path)
            self.assertIn("gh: Server Error (HTTP 502)", result.stderr)
            self.assertEqual(result.stdout, "", path)

    def test_no_runs(self):
        result = self.history(SCENARIO, "--branch", "typo")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, f"no end-to-end results for {SCENARIO} in the last 50 runs of typo\n")


if __name__ == "__main__":
    unittest.main()
