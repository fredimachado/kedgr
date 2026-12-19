#!/usr/bin/env python3
"""Check scenario identifiers, durations, sleeps, fixture volumes, and pipefail safety."""

from collections import defaultdict
from pathlib import Path
import json
import re
import shlex
import sys
from textwrap import dedent


def early_readers(source):
    pending = ""
    start = 1
    heredocs = []
    for number, line in enumerate(source.splitlines(), 1):
        if heredocs:
            delimiter, strip_tabs = heredocs[0]
            if (line.lstrip("\t") if strip_tabs else line) == delimiter:
                heredocs.pop(0)
            continue
        if not pending:
            start = number
        pending += line
        # Preserve quoted words and operators; comments must go before continuation checks.
        lexer = shlex.shlex(pending.replace("\\\n", " "), posix=False, punctuation_chars="|&;()<>")
        lexer.whitespace_split = True
        try:
            words = list(lexer)
        except ValueError:
            pending += "\n"
            continue
        if words and words[-1] in ("|", "|&", "||", "&&", "\\"):
            pending += "\n"
            continue
        pending = ""
        for index, word in enumerate(words[:-1]):
            if word == "<<":
                delimiter = words[index + 1]
                strip_tabs = delimiter.startswith("-")
                heredocs.append((delimiter.lstrip("-").strip("'\""), strip_tabs))
            if word not in ("|", "|&"):
                continue
            command = words[index + 1]
            if command == "head":
                yield start
            elif command == "grep":
                skip_argument = False
                for argument in words[index + 2:]:
                    if argument in ("|", "|&", ";", "&", "&&", "||") or not argument.strip("()"):
                        break
                    if skip_argument:
                        skip_argument = False
                        continue
                    if argument == "--":
                        break
                    if argument in ("-e", "-f", "--regexp", "--file"):
                        skip_argument = True
                    elif re.match(r"-(?:[A-Za-z]*[qm]|-(?:quiet|silent|max-count)(?:=|$))", argument):
                        yield start
                        break


assert list(early_readers("printf x | grep -Fxq x\nprintf x | grep -m 1 x\nprintf x | head -1")) == [1, 2, 3]
assert not list(early_readers("# printf x | grep -q x\nprintf x # | head\nprintf x | grep -F x >/dev/null"))
assert list(early_readers("printf x |\n  # reader\n  grep -qx x")) == [1]
assert list(early_readers("seq 1000000 |& grep -q 1")) == [1]
assert list(early_readers("seq 1000000 | # reader\n  head -1")) == [1]
assert list(early_readers("seq 1000000 | grep -e running -q")) == [1]
assert not list(early_readers('grep -E "error|head" file'))
assert not list(early_readers("cat <<'TEXT'\nexample | head -1\nTEXT"))
assert list(early_readers("printf x | \\\n  grep -Eq x\nprintf x | grep --max-count=1 x")) == [1, 3]


def has_named_volume(source):
    heredocs = re.finditer(
        r"(?m)^[ \t]*[^#\s][^\n]*?(?<!<)<<(?P<strip_tabs>-?)[ \t]*"
        r"(?P<quote>['\"]?)(?P<end>\w+)(?P=quote)[^\n]*\n"
        r"(?P<body>[\s\S]*?)^\t*(?P=end)$",
        source,
    )
    for doc in heredocs:
        body = doc["body"]
        if doc["strip_tabs"]:
            body = re.sub(r"(?m)^\t+", "", body)
        # Comments and document markers can sit outside the YAML root indentation.
        body = re.sub(r"(?m)^[ \t]*(?:#[^\n]*|---|\.\.\.)$", "", body)
        if re.search(
            r"(?m)^volumes:[ \t]*(?:\{[^}\n]*:|(?:#[^\n]*)?\n(?:[ \t]*\n)*[ \t]+[^\s#:][^:\n]*:)",
            dedent(body),
        ):
            return True
    return re.search(r"(?m)^[ \t]*printf[ \t]+['\"]volumes:\\n[ \t]+[\w.-]+:", source) is not None


def correction_problems(source):
    lines = source.splitlines()
    headings = [i for i, line in enumerate(lines) if line.startswith("##")]
    seen = set()
    for index, start in enumerate(headings):
        heading = lines[start]
        if not re.fullmatch(r"## [0-9]{4}-[0-9]{2}-[0-9]{2}: \S.*", heading):
            yield heading, "invalid heading", start + 1
        if heading in seen:
            yield heading, "duplicate heading", start + 1
        seen.add(heading)
        if start and lines[start - 1].strip():
            yield heading, "missing separator", start + 1
        end = headings[index + 1] if index + 1 < len(headings) else len(lines)
        body = lines[start + 1:end]
        for label in ("Rule", "Level", "Proven", "Existing violations"):
            matches = [i for i, line in enumerate(body, start + 2)
                       if re.match(r"^- " + label + r":[ \t]*\S", line)]
            if not matches:
                yield heading, f"missing {label}", start + 1
            elif len(matches) > 1:
                yield heading, f"duplicate {label}", matches[1]
    if not headings or any(line.strip() for line in lines[:headings[0]]):
        yield "", "content before first entry", 1


_entry = "## 2026-12-20: Example\n\n" + "\n".join(
    f"- {label}: example" for label in ("Rule", "Level", "Proven", "Existing violations")) + "\n"
assert not list(correction_problems(_entry + "\n" + _entry.replace("Example", "Another")))
assert ("## 2026-12-20: Another", "missing separator", 7) in list(
    correction_problems(_entry + _entry.replace("Example", "Another")))
assert any(kind == "missing Rule" for _, kind, _ in correction_problems(_entry.replace("- Rule:", "- Other:")))
assert any(kind == "invalid heading" for _, kind, _ in correction_problems(_entry.replace("2026-12-20", "2026-12")))
assert any(kind == "duplicate Rule" for _, kind, _ in correction_problems(_entry + "- Rule: interleaved\n"))


root = Path(__file__).resolve().parents[3]
directory = root / "test/e2e"
scenarios = sorted((directory / "scenarios").glob("*.sh"))
errors = []
corrections = root / ".agent/corrections.md"
observed_corrections = {(heading, kind): number for heading, kind, number
                        in correction_problems(corrections.read_text(encoding="utf-8"))}
correction_exceptions = {}
for number, row in enumerate((directory / "tests/correction-shape.tsv").read_text(encoding="utf-8").splitlines(), 1):
    fields = row.split("\t")
    if len(fields) != 3 or not all(field.strip() for field in fields):
        errors.append(f"test/e2e/tests/correction-shape.tsv:{number}: invalid correction exception")
        continue
    heading, kind, _ = fields
    key = (heading, kind)
    if key in correction_exceptions:
        errors.append(f"test/e2e/tests/correction-shape.tsv:{number}: duplicate correction exception")
    correction_exceptions[key] = number
for key, number in observed_corrections.items():
    if key not in correction_exceptions:
        errors.append(f".agent/corrections.md:{number}: {key[1]}")
for key, number in correction_exceptions.items():
    if key not in observed_corrections:
        errors.append(f"test/e2e/tests/correction-shape.tsv:{number}: stale correction exception: {key[0]}: {key[1]}")
overlay_path = directory / "tests/scenario-overlays.json"
overlay_source = overlay_path.read_text(encoding="utf-8")
try:
    overlays = json.loads(overlay_source)
except json.JSONDecodeError as error:
    errors.append(f"test/e2e/tests/scenario-overlays.json:{error.lineno}: {error.msg}")
    overlays = {}
offset = 0
for scenario, sources in overlays.items():
    for name, changes in sources.items():
        try:
            source = (root / name).read_text(encoding="utf-8")
        except OSError as error:
            errors.append(f"test/e2e/tests/scenario-overlays.json:1: {scenario}: cannot read {name}: {error}")
            source = ""
        for change in changes:
            before = change["before"]
            offset = overlay_source.index('"before":', offset)
            number = overlay_source.count("\n", 0, offset) + 1
            offset += len('"before":')
            count = source.count(before)
            if count != 1:
                errors.append(f"test/e2e/tests/scenario-overlays.json:{number}: {scenario}: {name} overlay anchor occurs {count} times, expected 1: {before!r}")
for path in sorted(directory.glob("*.sh")) + sorted((directory / "tests").glob("*.sh")) + scenarios:
    for number in early_readers(path.read_text(encoding="utf-8")):
        errors.append(f"{path.relative_to(root).as_posix()}:{number}: pipe into early-exiting reader under pipefail; capture output or consume the full input")
ids = defaultdict(list)
for path in scenarios:
    match = re.match(r"^(\d+)([a-z]?)-", path.stem)
    if not match:
        errors.append(f"invalid scenario ID: {path.relative_to(root)}")
        continue
    ids[(int(match.group(1)), match.group(2))].append(str(path.relative_to(root)))
    source = path.read_text(encoding="utf-8")
    if re.search(r"(?m)^[ \t]*(?:expect_code|expect_eq|expect_contains|expect_not_contains|fail|pass)[ \t]+", source) and not re.search(r"(?m)^finish[ \t]*\s*\Z", source):
        errors.append(f"scenario with shell assertions must end with finish: {path.relative_to(root)}")
    if has_named_volume(source) and not re.search(r"(?m)^[ \t]*refuse_existing_volume[ \t]+", source):
        errors.append(f"scenario with a named Compose volume must call refuse_existing_volume: {path.relative_to(root)}")
for paths in ids.values():
    if len(paths) > 1:
        errors.append(f"duplicate scenario ID: {', '.join(paths)}")

durations = {}
for number, line in enumerate((directory / "durations.txt").read_text(encoding="utf-8").splitlines(), 1):
    fields = line.split()
    if len(fields) != 2 or not re.fullmatch(r"[0-9]+", fields[1]) or int(fields[1]) <= 0:
        errors.append(f"invalid duration at test/e2e/durations.txt:{number}: {line}")
        continue
    name = fields[0]
    if name in durations:
        errors.append(f"duplicate duration: {name}")
    durations[name] = int(fields[1])
stems = {path.stem for path in scenarios}
for name in sorted(stems - durations.keys()):
    errors.append(f"missing duration: {name}")
for name in sorted(durations.keys() - stems):
    errors.append(f"stale duration: {name}")

observed = {}
for path in scenarios:
    name = str(path.relative_to(root)).replace("\\", "/")
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.strip() and not line.lstrip().startswith("#") and re.search(r"\bsleep\b", line):
            observed[(name, number)] = line

exceptions = {}
for number, row in enumerate((directory / "tests/scenario-sleeps.tsv").read_text(encoding="utf-8").splitlines(), 1):
    fields = row.split("\t", 2)
    if len(fields) == 3:
        fields = fields[:2] + fields[2].rsplit("\t", 1)
    if len(fields) != 4 or not fields[1].isdigit() or not fields[3].strip():
        errors.append(f"invalid sleep exception at test/e2e/tests/scenario-sleeps.tsv:{number}")
        continue
    name, line_number, source, _ = fields
    key = (name, int(line_number))
    if key in exceptions:
        errors.append(f"duplicate sleep exception: {name}:{line_number}")
    exceptions[key] = source
for key in sorted(observed.keys() | exceptions.keys()):
    location = f"{key[0]}:{key[1]}"
    if key not in exceptions:
        errors.append(f"unlisted sleep at {location}: {observed[key]}")
    elif key not in observed:
        errors.append(f"stale sleep exception at {location}: {exceptions[key]}")
    elif observed[key] != exceptions[key]:
        errors.append(f"changed sleep at {location}: {observed[key]}")

if errors:
    print("\n".join(errors), file=sys.stderr)
    sys.exit(1)
print("Scenario IDs, durations, reviewed sleeps, fixture volumes, pipefail, overlay anchors, and corrections match.")
