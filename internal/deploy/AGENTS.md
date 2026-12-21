# Deployments

## Planning and Swarm timing

- Prefer Compose or Docker's own output when predicting what it will do.
  When a prediction is unsure, treat it as unchanged so an unchanged deploy
  can proceed. Put this rule in the design before the first review.
- Measure a claim about Swarm timing, such as when an update stops an old
  task, with Kedgr's own update and restart settings, a health interval and
  retry count that real apps use, and both an image that exits 0 on its stop
  signal and one that is killed. A 1 s check with one retry made a failed
  start-first release look as if it kept the old task (#563).

## Admission and completion

- Code that holds the deploy lock, or that a deploy waits on, fails at once
  with a fixed reason if it would wait without bound on a process Kedgr
  cannot stop, such as a Docker exec.
- A new field on `deploy.Request` needs a public visibility decision. The
  admission field tests check the request hash, public projection and state
  allowlist. The successful admission test checks persisted app and version.
- Every return path in `runDeploy` leaves an outcome that `state.Store.Finish`
  accepts. Never return `Settings` or `Protected` without a `Release`. Build
  a fresh failure outcome. Otherwise `Finish` rejects the mix, the error is
  dropped and the operation stays `running` with the lock held.
  Failure-outcome tests set `Protected` and every other sticky field and
  assert the stored result, so silently clearing one cannot pass unnoticed.
- Construct every failed outcome through `failedAt` or `failedOutcomeAt` in
  `failure.go`, using concrete `reason.Reason` values (`deploy.Refusal`
  aliases `reason.Reason` and is never convertible from `string`). Construct
  `recovery_required` outcomes through `recoveryOutcome` and `interrupted`
  outcomes through `interruptedOutcome`. Use `withEvidence` to attach a
  verified, bounded evidence reason to an outcome without changing its state.
  Successful (`State: "succeeded"`) and `rolled_back` outcomes are constructed
  directly, preserving the `rolled_back` transition. `state.Outcome` and
  `deploy.OperationEvent` carry `reason.Record` as their sole failure payload;
  never copy raw error text into public reasons (#527, #741).
- Evidence construction has single reviewed owners: `reason.NewRedactor` is
  referenced only by `Controller.inventoryRedactors` (which reads the complete
  managed secret inventory once and builds both the unbounded `reason.Redactor`
  whose `Redact` method is the only constructor of `reason.Redacted` and the
  64 KiB diagnostic redactor), `reason.CaptureTaskExcerpt` only by
  `taskExcerptCapturer.capture`, `reason.CaptureCommandExcerpt` only by
  `Controller.captureCommandTail` (called through `Controller.lastLines`),
  and `reason.CommandRefusal` only by `commandReason` with `jobs.Outcome.Refusal`
  (rejecting zero, evidence, and private reasons). `jobs.Outcome.Refusal` is
  written only by `commandRefusal`, and sealed backup/restore paths clear both
  `Output` and `Excerpt`.
- Historical string recognition (`PublicMessage`, `LegacyOperationError`,
  `LegacyOperationReason` in `legacy_reason.go`) is frozen for pre-migration
  rows whose `Public` record is zero and is reached only through
  `OperationMessages`; `reason.Restore` is called only by
  `state.decodeOperationReason`. `TestControllerFailuresUseFailureConstructor`
  and `public_reason_guard_test.go` enforce these boundaries via `go/types`.
- Record protection intents only after storing the object they refer to and
  before any publishing write, so a failed creation leaves no orphaned intent
  for later runs.
