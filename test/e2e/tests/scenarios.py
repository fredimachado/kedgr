#!/usr/bin/env python3
"""Check scenario identifiers, duration coverage, reviewed sleeps, and fixture volumes."""

from collections import defaultdict
from pathlib import Path
import re
import sys
from textwrap import dedent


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


root = Path(__file__).resolve().parents[3]
directory = root / "test/e2e"
scenarios = sorted((directory / "scenarios").glob("*.sh"))
errors = []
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
print("Scenario IDs, durations, reviewed sleeps, and fixture volume checks match.")
