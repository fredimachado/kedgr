# Agent routes and approvals

- A plan must come out byte-identical when it is re-planned at approval time.
  Name services and image digests, never container IDs.
- The gate asks a route for its plan out of band (`asPlan`), never by rewriting
  the body, and `decodeBody` turns that into the body's `dry_run`.
- Read bodies only through `decodeBody` or `decodeOptionalBody`. Use
  `internal/strictjson` to require one JSON object,
  keys matched to fields only by their exact name, no key twice at any depth.
- Preserve decision fields when redacting metadata so approval comparison
  can detect a changed outcome.
- A number from a request that sizes a loop, such as `per_server`, is bounded
  by the accessor that reads it, so no caller depends on validation having run
  first. Name checks run before `validateManifest`, and an `agent` token can
  send any body, because the approval gate plans it before anyone approves.

## Public errors

- The API shows an operation's error only when it is a fixed text or
  `deploy.PublicMessage` accepts it. Anything else becomes "operation failed".
  A refusal with variable text, such as an app name or digest, needs a strict
  pattern there.
- For synchronous agent errors, use `api.Error` with a fixed public message
  or values checked against their domain grammar. Keep diagnostics in the
  wrapped cause. Match the typed error before matching wrapped causes such as
  `sql.ErrNoRows`.
