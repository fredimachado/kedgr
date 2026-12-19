#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
export ATTEMPTS="$tmp/attempts" FAILURES=0
mkdir "$tmp/bin"
cat > "$tmp/bin/download" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
echo attempt >> "$ATTEMPTS"
count=$(wc -l < "$ATTEMPTS")
if [ "$count" -le "$FAILURES" ]; then exit 23; fi
test "$1" = 'argument with spaces'
EOF
cat > "$tmp/bin/sleep" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$tmp/bin/"*
export PATH="$tmp/bin:$PATH"

for failures in 0 1 2 3; do
  export FAILURES=$failures
  : > "$ATTEMPTS"
  status=0
  bash "$root/scripts/ci/retry-download.sh" download 'argument with spaces' || status=$?
  expected=$((failures + 1))
  if [ "$failures" -eq 3 ]; then
    expected=3
    test "$status" -eq 23
  else
    test "$status" -eq 0
  fi
  test "$(wc -l < "$ATTEMPTS")" -eq "$expected"
done
echo 'PASS: immediate success, recovery after one/two failures, three-attempt limit and exit status'
