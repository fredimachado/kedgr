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

- Operation errors and reasons project through one helper, `operationMessages`
  (delegating to `deploy.OperationMessages`). Typed records project directly
  from `o.Public` (`OperationCategoryText()` for stored operation `error` and
  `Reason().Text()` for `reason`) without consulting the frozen legacy
  vocabulary; legacy rows with zero `Public` fall back to
  `deploy.LegacyOperationError` and `deploy.LegacyOperationReason`. HTTP GET,
  `/requests/{id}`, terminal SSE snapshots, history, diagnostics, and alerts
  (via `OperationEvent.Messages()`) all use this single projection.
- Stored-operation category visibility is distinct from synchronous refusal
  visibility: private internal fixed categories mask in both `PublicText()` and
  `OperationCategoryText()`, while shared or synchronous-only refusals stay
  verbatim in `PublicText()` and mask to `"operation failed"` in
  `OperationCategoryText()`.
- For synchronous agent errors, use typed `reason.Reason` values (returned via
  `PublicText()`) or `api.Error` with a fixed public message or values checked
  against their domain grammar. Keep diagnostics in the wrapped cause. Match
  the typed error before matching wrapped causes such as `sql.ErrNoRows`.
