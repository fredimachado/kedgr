# Documentation

## Manifest keys

- Each manifest key is defined once, in `internal/manifest/keys.go`. The guide
  reference, `kedgr docs` and the JSON Schema are generated from it with
  `go generate`, and a test fails if they drift.
- Mark new manifest keys `Since: "unreleased"` in `internal/manifest/keys.go`.
  Stamp only unreleased keys with the first release that accepts them, using
  the full rc version for a candidate, and regenerate the reference; keep
  that stamp at the final release because `Since` means first acceptance.
- Released CLIs and agents refuse unknown manifest keys. A new key can't
  appear in kedgr-examples or in instructions for released versions until a
  release ships it.

## Guide output and links

- `docs/user-guide.md` repeats exact CLI output, such as the next steps that
  `kedgr setup` prints. When a message changes, search `docs/` for its old
  text. A marked guide fence quotes its named golden, including any selected
  lines. Change the fixture input, run `go test ./internal/cli -run
  'TestCLIOutput/NAME' -args -update`, review the golden diff, and update the
  guide fence to match.
- berthy-web builds its Docs pages from `docs/user-guide.md` and
  `docs/spec-v1.md` on `main` every day, one page per heading. Renaming or
  renumbering a `##` or `###` heading, or an anchor a link points to, breaks
  the site build until berthy-web's split map is updated.
- Check each documented guarantee, flag and refusal against all implementing
  code paths, including adoption, handoff and approvals; name exceptions to
  ordering guarantees, such as Compose services without a health check.
  Describe what flags do rather than what they are meant to prevent, and
  quote prompts from format strings with placeholders, so documentation
  follows the code instead of a plan or help text.
- Replace real server names from pasted alerts with `vps-12345` before
  copying them into plans, guides, specs or goldens, so examples do not expose
  the operator's infrastructure.

## Real services

- A run against real services goes in `docs/real-service-verification.md`,
  with its date and version. In the guide, "Not verified against real
  services" stays a short list of what has not run. Update that list, and
  add no dated run there.
