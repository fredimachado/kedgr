# Issue 527: failed operations without a readable reason

Investigated against `a00f8bde41ef3442be8df172f665366070ff5801`. Production code is unchanged. Source locations below are at that base.

## Findings

The controller can finish an operation with a nonempty `Err`, an empty `Reason`, and no diagnostics. That is sufficient to reproduce both reported symptoms. An empty stored error is not necessary.

The regression matrix has 113 scenarios that fail on an empty `Reason`. It drives the real controller workers with the existing deployment rigs, then reads the operation back from the real store after `Finish`. It checks the expected failure category before asserting that both `Err` and `Reason` are nonempty. The matrix includes every admitted operation kind. A failed rollout with an existing reason is a passing control.

The tests enter the worker after store admission, following `preflight_diagnostics_test.go`. They deliberately bypass request-time refusals: an admission refusal does not finish a failed operation and cannot explain this history entry. SQL faults affect temporary databases only. Timeouts use `testing/synctest`.

No exercised failure has an empty `Err`. `runDeploy` initializes it to `deployment preflight failed` at `internal/deploy/execute.go:140`; its early exits retain that category unless they select another one. The common failure constructors in Compose, removal and ingress also set `Err`. There is no general mechanism that fills `Reason` at the worker or store boundary.

## Reproduced paths and proposed fixes

Each row below reaches a stored failed operation with an empty reason. Related variants share a row. The proposed text is fixed text, separate from the existing public error category. None of these fixes is applied.

Use one controller failure constructor, such as `failedAt(step, category)`, to set both fields. A small fixed step vocabulary should own the reason text. Preserve an existing richer reason. Callers choose the step, and the constructor decides its public wording; do not copy Docker, SQLite or arbitrary error strings into the reason. The last column supplies that vocabulary and the proposed wording. Existing diagnostics should remain independent evidence, rather than a prerequisite for a reason.

After a release barrier, annotate the existing outcome so its verified release, settings, protection and schema state survive. Before a release exists, use a fresh failure outcome without settings or protection. The shared reason decision must not change which deployment changes `Finish` records.

| Source of the failed outcome | Kind | Failing step exercised | Proposed fixed reason, set through the shared constructor at this source |
| --- | --- | --- | --- |
| `internal/deploy/execute.go:88` | deploy | Resolve keep-version request | `deploy failed before the rollout: version selection` |
| `internal/deploy/execute.go:70` | rollback, handoff_start | Resolve a retained release | `rollback failed before the rollout: release selection` |
| `internal/deploy/execute.go:147` | deploy | Preserve stateful designation | `deploy failed before the rollout: stateful designation` |
| `internal/deploy/execute.go:163` | deploy, rollback, adoption | Plan, including bound-service inspection, identity and adoption refusals | `deploy failed before the rollout: deployment plan`; prefer the existing fixed preflight check name when available |
| `internal/deploy/execute.go:173` | deploy | Reserve names | `deploy failed before the rollout: name reservation` |
| `internal/deploy/execute_phases.go:79` | deploy | Prepare execution: second overlay read or daemon log-driver read | `deploy failed before the rollout: execution preparation` |
| `internal/deploy/execute_phases.go:86` | deploy | Inspect image, pull image, inspect after pull, record acquired-image provenance | `deploy failed before the rollout: image inspection`, `image pull`, or `image provenance recording`, selected by the existing fixed failure category |
| `internal/deploy/execute_phases.go:90` | deploy | Read bindings after planning | `deploy failed before the rollout: binding lookup` |
| `internal/deploy/execute_phases.go:100` | deploy | A managed role has been removed from the submitted manifest | `deploy failed before the rollout: managed role reconciliation` |
| `internal/deploy/execute_phases.go:174` | deploy | Build a role spec without a usable health check | `deploy failed before the rollout: role specification` |
| `internal/deploy/execute_phases.go:203` | deploy | Bound service becomes unreadable after planning | `deploy failed before the rollout: bound service inspection` |
| `internal/deploy/execute_phases.go:223` | deploy | Bound spec becomes invalid after planning | `deploy failed before the rollout: bound service specification` |
| `internal/deploy/execute_phases.go:229` | deploy, rollback | Bound service carries another owner's labels | `deploy failed before the rollout: bound service ownership` |
| `internal/deploy/execute_phases.go:245` | deploy, rollback | Previous service has no verifiable desired replica count | `deploy failed before the rollout: previous service health configuration` |
| `internal/deploy/execute_phases.go:252` | deploy | Applied manifest cannot be decoded while preparing compensation | `deploy failed before the rollout: previous release lookup` |
| `internal/deploy/execute_phases.go:263` | deploy | Previous release has an invalid startup budget | `deploy failed before the rollout: previous release startup budget` |
| `internal/deploy/execute_phases.go:274` | deploy | Previous unlabelled generation has an invalid image reference | `deploy failed before the rollout: previous image identity` |
| `internal/deploy/execute_phases.go:278` | deploy | Previous unlabelled generation uses an unpinned image | `deploy failed before the rollout: previous image pin` |
| `internal/deploy/execute_phases.go:282` | deploy | Previous unlabelled generation is unhealthy | `deploy failed before the rollout: previous service health` |
| `internal/deploy/execute_phases.go:287` | deploy | Previous image's registry credential cannot be read from its applied manifest | `deploy failed before the rollout: previous image credentials` |
| `internal/deploy/execute_phases.go:298` | deploy | Unbound service name cannot be inspected | `deploy failed before the rollout: service name availability` |
| `internal/deploy/execute_phases.go:335` | deploy | Create a volume on the role's server | `deploy failed before the rollout: remote volume preparation` |
| `internal/deploy/execute_phases.go:357` | deploy | Journal the migration source | `deploy failed before the rollout: migration source recording` |
| `internal/deploy/execute_phases.go:371` | deploy | Prepare a pre-deploy command on a host without one-off support; no typed one-off diagnostic is returned | `deploy failed before the rollout: pre-deploy command preparation` |
| `internal/deploy/execute_phases.go:398` | ingress connector | Journal connector replacement before service mutation | `deploy failed before the rollout: connector replacement` |
| `internal/deploy/execute_phases.go:587` | deploy | Prepare a post-deploy command without one-off support | `deploy failed after the rollout: post-deploy command preparation` |
| `internal/deploy/execute_phases.go:592` | deploy | Publish ingress after applying the release | `deploy failed after the rollout: ingress publishing` |
| `internal/deploy/execute_phases.go:597` | deploy | Remove surplus per-server services after applying the release | `deploy failed after the rollout: surplus service removal` |
| `internal/deploy/execute_phases.go:43` | adoption | Adoption recheck fails after the first plan | `adoption failed: service recheck` |
| `internal/deploy/execute_phases.go:52` | adoption | Check ingress publication | `adoption failed: ingress preflight` |
| `internal/deploy/execute_phases.go:67` | adoption | Record publication barrier | `adoption failed: verification barrier recording` |
| `internal/deploy/execute_phases.go:70` | adoption | Publish after binding | `adoption failed: ingress publishing` |
| `internal/deploy/compose.go:1167` | Compose deploy/adoption | Manifest, availability, file, staging, missing environment secret, registry credentials, config, hashes, reservation, plan blockers, adoption differences | `deploy failed before the rollout: compose <step>`; pass the fixed preflight check to the constructor rather than discarding it |
| `internal/deploy/compose.go:1278` | Compose deploy | Check planned ingress targets/publication | `deploy failed before the rollout: compose ingress preflight` |
| `internal/deploy/compose.go:1304` | Compose deploy | Journal source and point of no return | `deploy failed before the rollout: compose source recording` |
| `internal/deploy/compose.go:1308` | Compose deploy | Replace the staged project directory | `deploy failed before the rollout: compose project installation` |
| `internal/deploy/compose.go:1341` | Compose deploy | Record the Compose run intent | `deploy failed before the rollout: compose run recording` |
| `internal/deploy/compose.go:1344` | Compose deploy | Mark the run issued | `deploy failed before the rollout: compose run receipt` |
| `internal/deploy/compose.go:1398`, `internal/deploy/compose.go:1407` | Compose deploy | Record failure/success receipt | `deploy failed: compose result recording` |
| `internal/deploy/compose.go:1402` | Compose deploy | `up` fails, or readiness observes an exited service | `deploy failed: compose up` or `deploy failed: compose readiness` |
| `internal/deploy/compose_ingress.go:194` | Compose deploy | Publish after applying the release | `deploy failed after the rollout: compose ingress publishing` |
| `internal/deploy/compose.go:1115` | Compose restart | Resolve deployed project files | `restart failed: compose project lookup` |
| `internal/deploy/compose.go:1121` | Compose restart | Run Compose restart | `restart failed: compose restart` |
| `internal/deploy/operations.go:400` | scale | Refuse scaling Compose | `scale failed: application kind check` |
| `internal/deploy/operations.go:420` | restart, scale | Resolve operation bindings | `restart failed: binding lookup` or `scale failed: binding lookup` |
| `internal/deploy/operations.go:427` | restart, scale | Inspect/validate bound unit, including identity, ownership and replica mode | `restart failed: service preparation` or `scale failed: service preparation` |
| `internal/deploy/operations.go:536` | scale | Previous native update does not settle | `scale failed: previous service update completion` |
| `internal/deploy/operations.go:539`, `internal/deploy/operations.go:542` | scale | Native update or rollback is paused | `scale failed: previous service update state` |
| `internal/deploy/schema_revert.go:111` | schema rollback | Find a recorded migration | `rollback failed: migration lookup` |
| `internal/deploy/schema_revert.go:191` | schema rollback | Revert succeeds but reports a different schema version | `rollback failed: schema target verification` |
| `internal/deploy/schema_revert.go:193` | schema rollback | Prepare a revert command without one-off support | `rollback failed: schema revert command preparation` |
| `internal/deploy/run.go:157`, `internal/deploy/operations.go:1169`, `internal/deploy/operations.go:380` | run, exec, prune | Worker authorization | `<kind> failed: authorization` |
| `internal/deploy/run.go:161` | run | Command preparation | `run failed: command preparation` |
| `internal/deploy/run.go:174` | run | Missing one-off host capability | `run failed: container capability check` |
| `internal/deploy/run.go:185`, `internal/deploy/run.go:209` | run | Nonzero exit or timeout after the container is stopped | `run failed: command execution` or `run failed: command timeout` |
| `internal/deploy/operations.go:1175` | exec | No running target container | `exec failed: container lookup` |
| `internal/deploy/operations.go:1192`, `internal/deploy/operations.go:1195` | exec | Intent or start receipt | `exec failed: command recording` |
| `internal/deploy/operations.go:1218` | exec | Nonzero exit | `exec failed: command execution` |
| `internal/deploy/restore.go:206` | restore | Restore authorization/preflight | `restore failed: backup preflight` |
| `internal/deploy/restore.go:238`, `internal/deploy/restore.go:241`, `internal/deploy/restore.go:256` | restore | Intent, issued receipt, finished receipt | `restore failed: restore recording` |
| `internal/deploy/restore.go:253` | restore | Restore volume from backup | `restore failed: volume restoration` |
| `internal/deploy/remove.go:741` via `internal/deploy/remove.go:723` | remove | Authorization or undeployed app | `remove failed: application preflight` |
| `internal/deploy/remove.go:845` | remove | Publish ingress removal | `remove failed: ingress publishing` |
| `internal/deploy/remove.go:723`, `internal/deploy/remove.go:725` | Compose remove | Compose down or unwritten down receipt | `remove failed: compose down` or `remove failed: removal recording` |
| `internal/deploy/destroy.go:413` via `internal/deploy/remove.go:723` | destroy | Authorization or confirmation | `destroy failed: authorization` or `destroy failed: confirmation` |
| `internal/deploy/operations.go:387` | prune | Image inventory | `prune failed: image inventory` |
| `internal/deploy/ingress_ops.go:748` | ingress | Remove ingress when managed ingress is not configured | `ingress failed: managed ingress lookup` |
| `internal/deploy/handoff.go:448` | handoff_pull | Check parked-target state | `handoff pull failed: handoff state check` |
| `internal/deploy/handoff.go:775` | park | Check source handoff state | `park failed: handoff state check` |

`failedWith` at `internal/deploy/compose.go:1130` and `internal/deploy/compose.go:1132` is the shared empty-reason owner for Compose exits, and is also reused by schema revert and restore reservation failures. It needs a step argument if retained. Filling `Reason` there with only a generic category would still lose the step.

## History and diagnostics

The CLI characterization test uses the real agent HTTP handler and a real temporary store, with fixed errors, private errors and an invalid public reason. It checks text and JSON history, the operation endpoint, and the diagnostics command.

* `internal/agent/mutation.go:801` constructs history rows with `safeReason(op.Reason)` and does not project `op.Err`. `api.HistoryEntry` has no error field. Thus even the allowlisted `image inspection failed` disappears from history when the stored reason is empty. The CLI is faithfully rendering the response; this is an API projection gap, not a CLI text-formatting bug.
* `internal/agent/mutation.go:1044` projects the operation error separately. `safeOperationError` at `internal/agent/mutation.go:1061` preserves approved fixed categories and maps other nonempty errors to `operation failed`. The test confirms that private error details do not escape.
* `safeReason` at `internal/agent/mutation.go:1049` rejects reasons over 300 bytes or containing non-printable/non-ASCII characters. The test includes a stored newline and confirms the reason is omitted.
* `internal/agent/mutation.go:651` returns HTTP 404 if the diagnostic list is empty, before considering either `Err` or `Reason`. `internal/cli/diagnostics.go:29` can only display a reason supplied by a successful response. This prevents diagnostics from reporting even an otherwise usable stored error or reason without evidence records.
* `state.Store.Finish` stores the supplied fields; it does not synthesize a reason. Preflight diagnostics from `recordPreflight` do not fill `Outcome.Reason` either.

Observed text for both the fixed-error and private-error fixtures:

```text
app: web
commit:
created: <timestamp>
kind: deploy
operation_id: <id>
state: failed

agent returned HTTP 404: no diagnostics for this operation
```

The operation endpoint still returns `error: image inspection failed` for the fixed-error fixture, and `error: operation failed` for the private-error fixture. Both history responses omit `reason` and `error` entirely.

The follow-up API fix should use the controller's safe stored reason for history. Diagnostics should return a reason-only report for a failed operation without evidence records. A common public failure projection can provide a safe fallback for historical rows, without exposing private `Err` values or inventing an unknown historical step. A fallback of `operation failed` is appropriate only when the old record cannot identify its step.

## Most plausible match to the incident

Existing-service preparation is the strongest fit to an upgrade with copied state: the database supplies bindings and a previous manifest, while the actual Docker service must satisfy the new agent's ownership, image identity, health and credential checks. The post-plan checks at `execute_phases.go:252`, `:274`, `:278`, `:282` and `:287` fail synchronously and create no diagnostics. The tests reproduce that shape without any `state_backup` block.

If the legacy service had no `kedgr.operation` container label and used an image tag, `prior image is not pinned` at `internal/deploy/execute_phases.go:278` is the most specific candidate. Its prerequisites have not been established for the incident. A missing prior credential or a failed execution-time network/image read also fits. The present-base planning checks often record a preflight diagnostic, making those particular exits a weaker fit to the reported 404.

This is a ranking, not a reproduction of the original event. The original operation ID, stored error, live service spec and agent build are unavailable. Timing and copied state do not select one branch uniquely. A copied historical row is another possibility: the schema-8 migration at `internal/state/schema.go:252` adds `reason` with an empty default and does not reconstruct old reasons. It does not erase the `Err` of a newly finished operation.

## Rare cases found: deferred

The matrix covers the ordinary failure families above, not every defensive branch or every internal failure in ancillary operations. These remaining locations were audited by reading their outcome assignments; they are not claimed as separately reproduced tests. They should be included when applying the shared failure constructor. No production correction or migration is included in this commit.

| Locations | Case and proposed fixed step |
| --- | --- |
| `execute_phases.go:47`, `:56`, `:60`, `:353`; `compose.go:1296`, `:1312`, `:1323`; `restore.go:231`; `operations.go:1188` | Defensive JSON/settings encoding guards. The admitted manifest and string-only payloads used here have no ordinary encoding failure fixture. Use `manifest recording`, `settings recording`, `migration source recording`, or `command recording` at the corresponding call. |
| `execute_phases.go:105`, `:109`, `:153`, `:158`, `:166`, `:181`, `:187`, `:196` | Invalid current timeout/health/readiness, duration overflow, invalid generated spec or rename. Earlier manifest/planning checks or typed spec construction normally prevent these paths. Use `startup budget`, `drain configuration`, `role health configuration`, `role readiness configuration`, `recovery budget`, `role specification`, or `service naming`. |
| `execute_phases.go:210`, `:267`; `units.go:39`, `:44`, `:48` | Identity changes after the plan, recovery-budget overflow, and surplus-unit inspection/identity/ownership variants. Use `bound service identity`, `recovery budget`, or `surplus service preflight`. Ordinary bound-service identity and surplus removal are covered, but these individual return sites are not. |
| `execute_phases.go:131` | Route-want lookup failure before `publishCheck`. Use `ingress target lookup`; publish preflight failures at the adjacent call are covered. |
| `compose.go:1183`, `:1225`, `:1229`, `:1232`, `:1236`, `:1242`, `:1247`, `:1285`, `:1288`, `:1330` | Invalid stored Compose timeout, handoff pin/config/override/image/tag failures, and remote adoption file installation. All return through the same tested `failPreflight`/`failedWith` owners, but their individual handoff/remote fixtures are deferred. Pass `compose startup budget`, `compose handoff configuration`, `compose handoff pins`, `compose handoff images`, `compose handoff tagging`, or `compose adoption installation`. |
| `compose.go:1302` | Cancellation before Compose source journaling. Normal worker `conclude` supplies the cancel reason, so this is not an ordinary missing-reason path. Preserve it. |
| `operations.go:384`, `:392`, `:396`, `:406`, `:1177`, `:1181`; `run.go:170`, `:178`, `:212` | Worker ownership loss, unsupported internal kind, malformed applied manifest, every-server scale refusal, generic exec target/read-redaction failures, run host/redaction/early-container failure variants. Use `operation ownership`, `operation dispatch`, `applied manifest lookup`, `scale placement check`, `container lookup`, `secret redaction`, `command placement`, or `command preparation`. Authorization, binding/unit preparation and nonzero/timeout completion are covered separately. |
| `schema_revert.go:113`, `:123`, `:130`, `:132`, `:139`, `:141`, `:146`, `:148`, `:155`, `:157`, `:162`, `:173` | Generic migration lookup failure and schema-revert rollback/stateful/placement/mode/reservation/image preflights. Use `migration lookup`, `rollback release selection`, `stateful designation`, `placement`, `role mode`, `command placement`, `name reservation`, or `revert image preparation`. The same runDeploy failures are covered on normal rollback; schema-revert-specific setup is deferred. |
| `restore.go:213`, `:251`, `:272`, `:278`, `:282`, `:290` | Restore reservation, failed-result receipt, and command-restore preflight/result/receipt variants. Use `name reservation`, `restore result recording`, `restore command preparation`, or `restore command execution`. `restore.go:287` already sets `commandReason`; preserve that richer reason. |
| `remove.go:776`, `:895`, `:978`, `:993`, `:1015`, `:1018`, `:1080` | Compose-removal target bookkeeping and retained-data/app-forgetting state failures. Use `compose removal bookkeeping`, `retained data recording`, or `application removal recording`, at the corresponding call. The common `removeFailure` constructor and ordinary down/publish failures are covered. |
| `remove.go:747`, `:838`, `:861`, `:868`, `:891`, `:935`, `:944`, `:957`, `:1005`, `:1038`, `:1042`, `:1062`, `:1083`; `destroy.go:419`, `:498` | Further calls to the same tested `removeFailure` constructor: blockers, image service/volume removal, remaining Compose-volume reads and retained-volume refusal/removal, and destroy blockers/container enumeration. Use `removal blockers`, `service removal`, `volume removal`, `compose volume inventory`, `retained volume ownership`, or `container inventory`, according to the call. These share the missing-reason constructor but have no individual new fault case. |
| `destroy.go:424`, `:453`, `:457`, `:504`, `:509`, `:519`, `:531` | Kept-tunnel recording, connector/ingress bookkeeping, container enumeration/removal, final prune. Use `tunnel retention recording`, `connector removal recording`, `ingress removal recording`, `container inventory`, `container removal`, or `image pruning`. Destroy's authorization/confirmation failures and delegated removal's common failure constructor are covered. |
| `ingress_ops.go:622`, `:673`, `:675`, `:736`, `:748` | Remaining ingress apply/removal variants: configuration, conflicts, connector preflight, Cloudflare writes, final publish and token cleanup. The shared constructors omit Reason in each case. Use a fixed local step passed to the common constructor; do not infer the step from arbitrary error text. App/adoption/Compose publishing and ingress removal's unconfigured-state exit are covered. |
| `handoff.go:452`, `:460`, `:469`, `:473`, `:477`, `:481`; `handoff.go:782`, `:786`, `:793`, `:797`, `:801`, `:804` | Handoff app/manifest/pin/credential/image/progress writes; park app lookup/helper removal/stop/drain/volume inspection/final recording. Use `handoff app lookup`, `recorded manifest lookup`, `image pin validation`, `registry credentials`, `image preparation`, `handoff progress recording`, `probe helper removal`, `service stop`, `container drain`, `volume inventory`, or `park recording`. State-check failures for both operation kinds are covered. |

Rollout unwinding at `execute_phases.go:453` already gets a reason through `recordRolloutFailure`, with a fixed rollout fallback. Its control test passes. Verification/barrier failures that select `recovery_required` are outside the requested `failed` set. Accepted cancellation gets both fields through `conclude` at `internal/deploy/cancel.go:192`. Recovery resolution writes directly through the store's recovery method rather than this worker's `Finish` path.

## Verification and action log

1. Read the issue as data and the requested project/standards/testing/public-error guidance.
2. Traced worker dispatch, failure outcomes, store completion, history projection and diagnostics handling.
3. Added controller fault matrices using existing image, Compose, adoption, runtime, ingress, schema, command, restore and removal rigs. Added the CLI characterization test using the actual agent handler.
4. Observed failures on unchanged production code. The failing assertion is `finished <kind> has empty Reason: Err=<nonempty category> diagnostics=<count>`, rather than an admission error or a wrong failure path.
5. The final Windows focused run reports 113 empty-reason failures and no wrong-path or empty-Err failures. The final WSL race run confirms all 113, with no race report; its deploy package takes 10.284 seconds and its passing CLI package takes 1.933 seconds. The rollout control and the CLI characterization's three cases pass. Both Linux full-suite runs fail only in the new deploy regression tests; the latter reports the deploy package in 51.189 seconds. The final additional Compose reservation case is also checked by both focused runs.
6. The initial Windows `go test ./...` also reports an unrelated `TestPrepareDeployFilesCheckedRejectsWorktreeReplacement` failure after 73 seconds, with `git status:` and no stderr. That code shares a 20-second Git context, and its error wrapper omits the underlying process error. The isolated test passes in 1.36 seconds; contention is a possible cause, not proven. The CLI package hits its aggregate ten-minute limit while `TestMigrateHostServer/no_normalization` has been running for only two seconds. That existing four-case test passes alone in 20.19 seconds, about five seconds per case. An optional Windows repeat with package concurrency limited to two made no further package progress beyond the cached agent result and was stopped. There is no claim of a passing full Windows suite.

Representative expected failures:

```text
TestFailedImageOperationHasReason/execution_network
    finished deploy has empty Reason: Err="deployment preflight failed" diagnostics=0
TestFailedDeployPhaseHasReason/prior_image_tag
    finished deploy has empty Reason: Err="prior image is not pinned" diagnostics=0
TestFailedDeployPhaseHasReason/prior_credential
    finished deploy has empty Reason: Err="prior image credential unavailable" diagnostics=0
TestFailedBoundOperationHasReason/restart/inspection
    finished restart has empty Reason: Err="operation preflight failed" diagnostics=0
TestFailedComposeOperationHasReason/up
    finished deploy has empty Reason: Err="compose up failed" diagnostics=0
```

Reproduce the regression matrix with:

```sh
go test ./internal/deploy -run '^TestFailed.*HasReason$' -count=1
go test ./internal/cli -run '^TestHistoryAndDiagnosticsOfFailureWithoutPublicReason$' -v -count=1
```

The first command is intentionally red in this investigation commit. The second is a passing characterization of the current loss of information. No production fix, external-service e2e run, push or pull-request action was performed.
