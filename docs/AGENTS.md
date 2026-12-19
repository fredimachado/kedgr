# Documentation

## Manifest keys

- Each manifest key is defined once, in `internal/manifest/keys.go`. The guide
  reference, `kedgr docs` and the JSON Schema are generated from it with
  `go generate`, and a test fails if they drift.
- Mark new manifest keys `Since: "unreleased"` in `internal/manifest/keys.go`.
  Before release, stamp them with its version and regenerate the reference.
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
- Check each documented guarantee, flag and refusal against the code path
  that implements it, not against the plan or the help text. Say what a flag
  does rather than what it is meant to prevent, and quote a prompt from its
  format string with placeholders for the values.

## Real services

- A run against real services goes in `docs/real-service-verification.md`,
  with its date and version. In the guide, "Not verified against real
  services" stays a short list of what has not run. Update that list, and
  add no dated run there.
