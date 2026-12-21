## 2026-11-29: Preserve UTF-8 wire text

- Rule: In wire-format tests, spell expected text independently of the producer constant so an encoding change fails the test.
- Level: 2. The runtime bytes can still change, so the record comparison detects drift.
- Enforced by: TestLongLineKeepsPrefixAndNextRecord checks the original ellipsis in the emitted record.
- Proven: The test failed with the mojibake in 52dfb87 and passes with the restored suffix.
- Existing violations: One fixed. None baselined.
- Source edits on Windows must read and write UTF-8 explicitly. The sweep read Go source using Python's default Windows encoding and wrote it as UTF-8, turning the ellipsis into three unintended characters.

## 2026-11-29: Track local JSON member names in the ownership guard

- Rule: In agent JSON readers and request planning, derive member names from the shared API contract so a producer tag change reaches every reader.
- Level: 2. The AST guard checks member uses, including single-write local bindings. Each local-format exception belongs to one declaration and has a bounded count.
- Enforced by: TestAgentJSONMemberOwnership, TestMemberOwnershipDetectsLocalSpellings and TestMemberOwnershipLimitsExceptions.
- Proven: The production guard reported history and dry-run literals. The in-memory tests reproduced the missed references and exception scope before the fix.
- Existing violations: Two reader sites fixed. None baselined.

## 2026-11-30: Resolve cross-file map keys in the ownership guard

- Rule: In the JSON member ownership guard, resolve local literal keys even when their map type is declared in a sibling file, because partial type checking can skip those identifiers.
- Level: 2. A regression test detects missed keys and checks shadowing; package declarations can still change.
- Enforced by: TestMemberOwnershipDetectsKeyWithSiblingMapType.
- Proven: The fixture reported no violation on cbda3ee and passes after lexical scope lookup.
- Existing violations: One guard regression fixed. None baselined.
- Follow-up: none.

## 2026-11-30: Keep context diagnostics terminal safe

- Rule: In `context current`, sanitize resolution diagnostics before display because configuration and manifest paths can contain terminal controls.
- Level: 2 for this command. A general structural rule cannot distinguish fixed errors from errors carrying external text without data-flow analysis.
- Enforced by: TestContextCurrentMakesResolutionErrorsTerminalSafe.
- Proven: The test failed in both output modes with a raw newline and escape, then passed with sanitized output.
- Existing violations: One resolution diagnostic fixed; none baselined in this command.
- Follow-up: none.

## 2026-11-30: Reuse checked context credential lookups

- Rule: In checked context listing, reuse each entry's credential-store result for its probe because repeating the lookup can prompt twice and return a different token.
- Level: 2. A counting fake checks the lookup count and the actual bearer; the API still permits callers to make separate lookups.
- Enforced by: TestContextListCheckReadsEachStoredTokenOnce.
- Proven: The test observed four reads for two stored entries and three with an environment override before the fix; both cases use two after it, with the environment token taking precedence.
- Existing violations: One duplicate lookup fixed; none baselined in checked listing.
- Follow-up: none.

## 2026-11-30: Report cancellation audit failures

- Rule: In cancellation, report a failed audit write without changing the cancellation decision, because accepted and refused decisions require an audit record.
- Level: 2. A regression test exercises the store failure; deciding which errors must preserve the result requires semantic judgment.
- Enforced by: TestCancelReportsAuditWriteFailure.
- Proven: The test failed with the original discarded audit write and passes with the fixed warning.
- Existing violations: One fixed; broader audit outside this review was not performed.

## 2026-11-30: Classify Compose removal receipt failures

- Rule: In Compose removal, report a failed completion receipt as a journal failure, because a successful down must not be reported as a failed down.
- Level: 2. A regression test checks the persisted operation; a general lint rule cannot infer this distinction.
- Enforced by: TestSuccessfulComposeDownReportsUnwrittenReceipt.
- Proven: The test failed with the original raw store error and passes with the journal refusal.
- Existing violations: One fixed; broader receipt audit outside this review was not performed.

## 2026-11-30: Skip permission fixtures for root

- Rule: In the Compose cleanup permission fixture, skip under root because root can remove a directory despite its parent mode.
- Level: 2. The root and non-root runs exercise the fixture; filesystem privilege cannot be made uniform by a type.
- Enforced by: TestComposeCleanupFailureIsLogged and the effective-user check in refuseComposeCleanup.
- Proven: The original fixture failed under root; the fixed fixture skips there and remains exercised as a non-root user.
- Existing violations: One fixed; broader fixture audit outside this review was not performed.

## 2026-11-30: Order timestamp comparison fixtures
- Rule: In tests that compare persisted timestamps, set distinct fixture times because millisecond clock resolution can make sequential records equal.
- Level: 2; the affected behavior tests enforce the required ordering, while a general pattern check cannot identify which timestamps a test compares.
- Enforced by: TestSchemaRevertToTargetsRecordedRelease, TestSchemaRevertRefusesNewerReleaseWithoutTarget, and TestSchemaRevertOperationRecordsRefusal.
- Proven: all three failed when their fixture timestamps were made equal.
- Existing violations: 3 fixed; no other comparisons of release creation with migration start were found.
- Follow-up: none.

## 2026-11-30: Cancel a blocked drain
- Rule: In tests of cancellation during a wait, establish that the call is blocked before cancelling because an already cancelled context exercises only entry handling.
- Level: 2; the behavioral test detects the regression, while a general pattern check cannot establish when a concurrent call blocks.
- Enforced by: TestDrainReturnsWhenTheOperationsHaveEnded.
- Proven: the test failed when Drain checked cancellation only at entry.
- Existing violations: 1 fixed; no baseline added.
- Follow-up: none.

## 2026-11-30: Share job cancellation setup
- Rule: In the two job cancellation tests, share the run-and-cancel fixture because duplicate synchronization can drift.
- Level: 1; both tests use runCancelledJob; a broader rule would require judgment about unrelated tests.
- Enforced by: runCancelledJob.
- Proven: both tests failed when the fake stopped signalling container-wait entry.
- Existing violations: 2 duplicated sequences consolidated.
- Follow-up: none.

## 2026-11-30: Observe rollout boundaries exactly
- Rule: In rollout hold tests, assert the exact virtual completion time and a fresh poll because a late confirmation can otherwise pass.
- Level: 2; the behavior tests detect the timing regression, which a generic lint rule cannot identify.
- Enforced by: TestComposeRequiresFullReadyHold, TestComposeReadyHoldRestartsAfterGap, TestRolloutRequiresAFullHealthyMonitor, TestRolloutRestartsTheHealthyMonitor and TestRolloutPollMustStartAfterHoldBoundary.
- Proven: each affected hold failed with a six-second completion for a five-second hold.
- Existing violations: five affected tests fixed; no baseline added.
- Follow-up: none.

## 2026-11-30: Bound poll notifications and cancellation races
- Rule: In test fakes, signal only events the test consumes and make race outcomes deterministic where they are required, because blocked notification sends can hang teardown and scheduling cannot guarantee an accepted cancellation.
- Level: 2; the behavior tests check bounded notification and both guaranteed cancellation outcomes.
- Enforced by: TestHealthWaitSurvivesTheFeedDroppingMidWait, TestRolloutPollMustStartAfterHoldBoundary and TestCancelRacesThePointOfNoReturn.
- Proven: continuous-poll mutations failed without hanging; forced refusal and a missing refusal error failed their guaranteed rounds.
- Existing violations: three affected tests fixed; no baseline added.
- Follow-up: none.

## 2026-11-30: Check the caller return at a cutoff
- Rule: In cutoff tests, assert when the worker returns as well as when its blocked read ends, because it can return late after the read expires.
- Level: 2; TestStartupReadCannotOutliveTheCutoff checks both times.
- Enforced by: TestStartupReadCannotOutliveTheCutoff.
- Proven: a one-second delay after the read made all four cases fail.
- Existing violations: one fixed; no baseline added.
- Follow-up: none.

## 2026-11-30: Check Compose event subscriptions
- Rule: In a Compose health-event test, check the subscription matcher before sending the event because direct channel delivery can hide a rejected event.
- Level: 2; the test checks the matcher through sendComposeHealth. A generic channel-send guard cannot distinguish events already checked by their tests.
- Enforced by: TestComposeRequiresFullReadyHold/event_before_boundary and sendComposeHealth.
- Proven: rejecting project health events made the test fail at the matcher assertion.
- Existing violations: one fixed; two other timed direct health sends remain outside this requested test.
- Follow-up: inspect the remaining timed sends when their tests are next changed.

## 2026-11-30: Observe rollout waits before their deadlines
- Rule: In rollout deadline tests, assert the fake state was read and the wait returned at its virtual deadline, because any early error can otherwise pass without exercising the wait.
- Level: 2; the affected behavior tests detect the regression, which depends on the semantics of each wait.
- Enforced by: TestHealthWaitHonorsDeadline, TestDrainWaitsForRetiringTask, TestUpdateWaitsForNativeCompletion, TestWaitHealthyIgnoresFailuresOfOtherGenerationsAndBelowTheLimit and TestWaitHealthyWithoutALimitNeverGivesUp.
- Proven: deadline errors after the first read made all five tests fail their elapsed-time assertions; errors before the first read made the three observation tests fail their read assertions.
- Existing violations: five tests fixed; no baseline added.
- Follow-up: none.

## 2026-11-30: Preserve observations when removing test sleeps

- Rule: In event-driven test rewrites, retain the original observable behavior and bound failure waits, because an earlier or unrelated notification can let a regression pass or hang.
- Level: 2 for these cases. The contract depends on the fixture and cannot be identified reliably by a general syntax guard.
- Enforced by: The telemetry live-processing, provider-shutdown and final-flush tests, and the jobs restart scheduling test.
- Proven: Scratch regressions for shutdown-only processing, outgoing requests without configuration, missing provider shutdown, missing startup, duplicate scheduling and a stopped scheduler loop each failed their matching test.
- Existing violations: Five fixed. None baselined; other tests were not exhaustively audited.
- Follow-up: None.

## 2026-11-30: Keep picker selection visible
- Rule: In the startup picker, reserve space for the selected context while notices scroll, because notices can otherwise hide the selection on an 80x24 terminal.
- Level: 2; visible terminal layout needs a behavioral test.
- Enforced by: `TestStartupPickerKeepsSelectionVisibleWithManyNotices`.
- Proven: Putting notices back in the select description made the test fail.
- Existing violations: 1 fixed, 0 baselined.
- Follow-up: none.

## 2026-11-30: Preserve picker filtering
- Rule: The startup picker owns the filter query and handles its edit keys and Escape. It gives Huh only the matching rows, rebuilds Huh's cached view after changing options, and blocks submission when nothing matches.
- Level: 2; the active filter is runtime state.
- Enforced by: `TestStartupPickerFilterDoesNotDismiss` and `TestStartupPickerShowsNoMatchAndRecovers`.
- Proven: Passing all rows through refresh exposed a nonmatching row. Forwarding Enter on an empty match submitted a hidden row.
- Existing violations: 1 fixed, 0 baselined.
- Follow-up: none.

## 2026-11-30: Describe remote-only contexts safely
- Rule: In remote-only picker notices, show fixed guidance instead of a shell command, and name any other configured URL, because quoting is shell-specific and `context add` can replace an existing entry.
- Level: 2; behavioral tests check both fixed notices and the two-agent configuration.
- Enforced by: `TestStartupPickerNoticeForUnconfiguredPair` and `TestStartupPickerNoticeForPairConfiguredOnAnotherAgent`.
- Proven: Swapping the two notices made both tests fail.
- Existing violations: 1 generated command replaced, 0 baselined.
- Follow-up: none.

## 2026-11-30: Keep remote names unselectable
- Rule: In the startup picker, offer only entries configured for the reporting agent, because a name discovered on another agent carries no credential.
- Level: 2; selectability depends on the pair and URL together.
- Enforced by: `TestUIPickerKeepsDiscoveredNamesBoundToTheirAgent`.
- Proven: Making remote-only entries selectable while keeping their notices made the keyboard selection assertion fail.
- Existing violations: 1 fixed, 0 baselined.
- Follow-up: none.

## 2026-12-01: Observe hand-update completion before writing

- Rule: In the Swarm service pre-write wait, subscribe before inspecting so the completion event can wake the wait. If a restart or scale reaches its deadline here, finish as failed and release the lock because it made no service write.
- Level: 2. Behavioral tests check the lock and distinguish an event wake from a timer tick.
- Enforced by: `TestRuntimeFailsWithoutRecoveryWhenHandUpdateDoesNotSettle`, `TestDeployCatchesHandUpdateCompletionAfterFirstInspect`, and `TestDeployWaitsForHandUpdate`.
- Proven: Restoring recovery on timeout, subscribing after inspection, and ignoring the completion event each failed its test.
- Existing violations: Three fixed, none baselined.

## 2026-12-01: Retry confirmed Swarm version refusals

- Rule: In a Swarm service write, retry only a confirmed stale-version refusal after rechecking the original service and spec. A transport failure or an unclassified server error can leave the write outcome unknown.
- Level: 2. The Docker boundary test checks the refusal envelope, and the deploy tests check the write attempts and event delivery.
- Enforced by: `TestUpdateServiceClassifiesSwarmVersionConflict`, `TestDeployRetriesOnlyConfirmedStaleWrite`, and `TestDeployWaitsForHandUpdate`.
- Proven: Retrying ambiguous errors, dropping the retry, broadly matching Docker's error message, and subscribing by service name each failed a test.
- Existing violations: Two fixed, none baselined.

## 2026-12-01: Capture raw expectation output

- Rule: In e2e expectations, capture diagnostics from raw command output before formatting the failure, because added quotes can corrupt a command argument and consume its one capture attempt.
- Level: 2. The argument values are runtime data, so a behavioral test checks the invocation.
- Enforced by: test/e2e/tests/diagnostics.sh, run in CI.
- Proven: Reordering expect_eq to capture after the formatted failure passed a trailing quote in the project and failed the test.
- Existing violations: One fixed; the other three expectation helpers now capture before formatting as a precaution. None baselined.
- Follow-up: none.

## 2026-12-01: Bound adoption failure evidence

- Rule: In scenario 58, bound each Docker evidence call because a stalled capture must not prevent the original failure from being reported.
- Level: 2. The harness test checks saved evidence and confirms each stalled external call was entered.
- Enforced by: test/e2e/tests/diagnostics.sh, run in CI.
- Proven: Removing a capture lost its saved evidence; skipping a call under a stall failed its entry assertion. Removing the timeout from the container listing made the failure-reporting watchdog expire.
- Existing violations: Three fixed; none baselined.
- Follow-up: none.

## 2026-12-01: Preserve Compose planning diagnostics

- Rule: In Compose execution, record a fixed check and category when planning fails because the admitted operation exposes a diagnostics endpoint.
- Level: 2. Planning and diagnostic retrieval cross an execution boundary, so an HTTP behavior test checks both.
- Enforced by: TestComposePreflightDiagnosticsAreAvailableOverHTTP.
- Proven: Removing the recording call returned HTTP 404 in the test.
- Existing violations: One execution path fixed; none baselined.
- Follow-up: none.

## 2026-12-01: Distinguish adoption checks

- Rule: In adoption preflight diagnostics, label each service inspection, binding, image and health configuration check separately because they require different follow-up evidence.
- Level: 2. The check depends on runtime service data, so a behavior test compares failure diagnostics.
- Enforced by: TestAdoptionPreflightDistinguishesServiceAndImageChecks.
- Proven: Reusing the service inspection label for the running image check failed the image mismatch assertion.
- Existing violations: One shared label split across four check categories; none baselined.
- Follow-up: none.

## 2026-12-01: Record all Compose preflight failures

- Rule: In Compose execution, route staging and planning failures through one diagnostic recording path because registry credentials can fail before the Compose plan starts.
- Level: 2. The execution path and HTTP response require a behavioral regression test.
- Enforced by: TestComposePreflightDiagnosticsAreAvailableOverHTTP.
- Proven: Restricting recording to composePlanIn returned HTTP 404 for the missing registry credential.
- Existing violations: One incomplete recording path fixed; none baselined.
- Follow-up: none.

## 2026-12-01: Distinguish deploy preparation checks

- Rule: In image deploy preflight, identify the failing preparation check because network and registry failures need different follow-up.
- Level: 2. Runtime failures need a behavioral check.
- Enforced by: TestDeployPreflightDistinguishesNetworkAndImageResolution.
- Proven: Reusing the overlay label for image resolution failed the image-resolution assertion.
- Existing violations: One shared label split by preparation check; none baselined.
- Follow-up: none.

## 2026-12-01: Preserve cancelled run output
- Rule: In startup cancellation, force-remove only pre-deploy hooks, because a cancelled run may still need its container for output capture and recovery.
- Level: 2. The shared settlement uses the journaled role and Docker status.
- Enforced by: `TestCancelRunBeforeStartReplyPreservesContainerOutput`.
- Proven: Force-removing every `start_pending` one-off made the test observe container removal and a 404 when reading its output.
- Existing violations: 1 fixed, 0 baselined.
- Follow-up: none.

## 2026-12-01: Cover test-only stores and bound fixture waits

- Production store calls go through blocking forbidigo even in generated files. A generated `state.OpenForTest` call is the regression probe.
- Approval fixture cleanup releases held work before `drainApprovalController` gives the join its own deadline. A stalled worker must produce both the terminal watchdog and drain errors.
- The session timeout test bounds its wait on virtual time. Skipping the timeout stop must surface an elapsed-time or refusal assertion.
- Lock and recovery fixtures explicitly use the durable opener. The issue #286 inventory records their callers.

## 2026-12-01: Audit the store behind state assertions

- Resolve fixture calls through to the opener for lock, recovery, retry and journal assertions. The issue #286 inventory includes shared fixture callers and reports the store each test opened.
- Give a blocking fake a test-owned release when the worker's context is under test. Register the release after admission so cleanup runs it before joining the worker.
- Passing the parent context into the run wait produced an ordinary watchdog failure in the run-timeout test. The package exited immediately after cleanup.

## 2026-12-01: Preserve admission across lock waits

- Rule: In CLI deploy lock waits, retry once when status is free and receive an admitted request on the command context after checking the wait budget, because the lock and the response can change across the deadline. Validate explicitly supplied durations before contacting the agent.
- Level: 2. Behavior depends on response timing and flag presence, so targeted regression tests enforce it.
- Enforced by: `TestLockWaitAlreadyFree`, `TestLockWaitAdmissionResponseAfterDeadline`, and `TestLockWaitRejectsExplicitInvalidDuration`.
- Proven: Each test failed when its corresponding stale-conflict, deadline-context, or empty-duration behavior was restored.
- Existing violations: 3 fixed, 0 baselined; the shared CLI wait path is the only caller.
- Follow-up: none.

## 2026-12-01: Make lock-wait fixtures observable and owned

- Rule: In e2e scenarios, finish shell assertions, record all names when deploy flags take values, and release held operations through a signal owned by the run; otherwise CI can pass failures or leave fixtures behind.
- Level: 2. The scenario checker requires `finish` for shell assertions, and `lock-wait-names.sh` checks the real fixture-name recorder. The lock-wait scenario checks the waiting event before releasing its request-owned FIFO.
- Proven: Removing `finish` fails the scenario checker; removing the flag from the recorder produces a missing-names diff. A scratch run with the second deploy forced to fail exits 1.
- Existing violations: 3 fixed, 0 baselined.
- Follow-up: none.

## 2026-12-02: Validate lock status and preserve JSON errors

- Rule: In CLI lock waits, retry a free lock only when the status explicitly says `locked: false`, and use the shared connection diagnostic for transport errors, because incomplete responses cannot prove the lock is free and batch JSON needs the error result.
- Level: 2. `TestLockWaitAlreadyFree/incomplete`, `TestLockWaitJSONConnectionFailure`, and `TestLockWaitBatchJSONPreservesConnectionFailure` exercise the response boundary; a general structural rule cannot determine response completeness or output behavior.
- Proven: Restoring zero-value lock decoding made incomplete-status tests resend; restoring raw stderr made the transport and batch JSON tests fail.
- Existing violations: 2 fixed, 0 baselined. The shared wait path is the only affected caller.
- Follow-up: none.

## 2026-12-02: Classify invalid operation events

- Rule: In operation event streams, classify malformed and oversized frames as invalid responses, because callers must distinguish unusable agent data from a retryable connection failure. Preserve transport and interrupted-stream errors.
- Level: 2. `TestLockWaitJSONMalformedEvent` checks the CLI result and `TestReadOperationEventsRejectsInvalidFrames` checks the error classification across malformed and oversized frames.
- Proven: Removing the validation error's `Unwrap` makes the malformed HTTP 200 event produce `agent_connection_failed` and fail the CLI test.
- Existing violations: 1 parser fixed, 0 baselined.
- Follow-up: none.

## 2026-12-02: Use shared lock status member names

- Rule: In CLI readers, obtain agent JSON member names from the shared API declaration, because literal names drift from the wire contract.
- Level: 2. `TestAgentJSONMemberOwnership` enforces the existing shared-member rule, and the lock-wait tests preserve incomplete-status behavior.
- Proven: The ownership test failed on all three literal lookups before the fix.
- Existing violations: 3 fixed, 0 baselined.
- Follow-up: none.

## 2026-12-02: Check MCP identity and child output at their boundaries

- Reject case aliases of the caller identity fields. An exact field alongside an alias is ambiguous and can enable writes. The client and MCP startup tests reject those replies.
- Interrupt both driver output pipes on timeout. A wrapper's subprocess can keep either write end open after the wrapper exits. The inherited-pipe test checks each close through the same shutdown path.
- Validate the whole stdout line before decoding with the JSON-RPC SDK. Require exactly one payload key on a response and count a null result as present. Tests cover trailing text, a diagnostic with an ID, both payload keys, and a null result.
- Level: 2. The regression tests exercise wire data and real process pipes. Removing each check or close reproduces the corresponding test failure.
- Existing violations: Three fixed. No baselines or follow-up required.

## 2026-12-02: Drain picker reads before exit
- Rule: In the startup picker, cancel and join the row readers. A reader gives up its saved-token lookup on cancellation or timeout, because the native keyring call may never return.
- Level: 2. The tests hold reader cleanup and the native lookup behind separate events.
- Enforced by: `TestStartupPickerDrainsReadsBeforeClosing` and `TestStartupPickerAbandonsBlockedSavedTokenLookup`.
- Proven: Removing the picker join let a reader outlive the picker. Restoring the keyring drain made both the close and timeout tests hit their watchdogs.
- Existing violations: 1 fixed in the second review round, 0 baselined.
- Follow-up: none.

## 2026-12-02: Redact fleet operation labels
- Rule: In fleet reads, redact the row's bearer from both operation labels before building the row, because even a successful response can echo the credential.
- Level: 2.
- Enforced by: `TestFleetRowHandlesOperationReplies/echoes_the_bearer`.
- Proven: Skipping redaction on either field exposed the test bearer.
- Existing violations: 1 fixed, 0 baselined.
- Follow-up: none.

## 2026-12-02: Match the operation to the audit entry
- Rule: In the fleet status client, accept an operation only when its ID matches the audit entry, because a successful request can return another operation's outcome.
- Level: 2.
- Enforced by: `TestFleetRowHandlesOperationReplies/mismatched_operation_ID`.
- Proven: Dropping the ID check displayed the wrong outcome on a healthy row.
- Existing violations: 1 fixed, 0 baselined.
- Follow-up: none.

## 2026-12-02: Fit the picker filter to the terminal
- Rule: In the startup picker, render a cell-limited query window around the cursor, because pasted input can be wider than the terminal.
- Level: 2.
- Enforced by: `TestStartupPickerScrollsLongFilterWithinWidth`.
- Proven: Rendering the full query overflowed, and pinning the window to the start hid the cursor end.
- Existing violations: 1 fixed, 0 baselined.
- Follow-up: none.

## 2026-12-03: Give service recovery its own outcome write budget
- Rule: In startup recovery that mutates a Swarm service, write the outcome through `finishRecovery` because Docker can consume the full recovery deadline.
- Level: 2. `TestStartupRecordsRecoveryRequiredAfterRestoreDeadline` and `TestStartupRecordsInterruptedAfterServiceDeleteDeadline` cover a stalled rollback update and a stalled deletion during removal or destruction.
- Proven: Reusing the expired context failed startup and left the operation running.
- Existing violations: 2 fixed, 0 baselined.
- Follow-up: none.

## 2026-12-03: Preserve compensation inspection failures
- Rule: In rollout compensation, keep the cause and deadline of a failed Docker inspection because the journal needs the same fixed category and status it records for a failed mutation.
- Level: 2. `TestFailedCompensationInspectionRecordsCategory` covers the initial and confirming inspections for restore and removal.
- Proven: Dropping the inspection wrapper removed the failure fields from all four journal records.
- Existing violations: 4 fixed, 0 baselined.
- Follow-up: none.

## 2026-12-03: Retain deadlines after Docker sends headers
- Rule: In Docker JSON reads, retain the body-read cause and request budget beneath the fixed error text because a response can stall after headers arrive.
- Level: 2. `TestServiceJSONReadPreservesDeadline` exercises both the client and the caller deadline.
- Proven: Dropping the request error wrapper lost the typed deadline in both cases.
- Existing violations: 1 fixed, 0 baselined.
- Follow-up: none.

## 2026-12-04: Keep direct commits in release notes
- Rule: In release notes, list direct first-parent commits by subject and commit link, so they appear alongside squash-merged PRs.
- Level: 2. `TestRunIncludesDirectCommits` checks one entry for each.
- Proven: Dropping the direct-commit branch removed the commit from Other changes.
- Existing violations: 1 fixed, 0 baselined.
- Follow-up: none.

## 2026-12-04: Base stable release notes on the previous stable tag
- Rule: In release notes, use a stable base for stable tags and HEAD previews, so changes shipped in RCs still reach stable users.
- Level: 2. `TestRunUsesStableBaseForStableNotes` checks a stable tag, a later RC, a first stable tag, and HEAD.
- Proven: Allowing RC bases for stable tags hid the upgrade action and produced the wrong compare link.
- Existing violations: 1 fixed, 0 baselined.
- Follow-up: none.

## 2026-12-04: Write release notes only after all PRs load
- Rule: In the release-notes command, gather and decode every PR before writing to stdout, so a failed lookup cannot leave partial notes.
- Level: 2. `TestRunDoesNotWritePartialNotes` checks the exit status, stdout, and diagnostic when the second lookup fails or returns malformed JSON.
- Proven: Printing each PR as it was read leaked the first PR's title in both cases.
- Existing violations: 0 fixed, 0 baselined. The tests cover existing behavior.
- Follow-up: none.

## 2026-12-04: Keep missing Compose files distinct from path escapes
- Rule: In the shared Compose file reader, report a missing path inside the manifest directory as missing so validate and deploy point to the missing file.
- Level: 2. `TestConfigValidateComposeFile` checks both missing files and symlinks that resolve outside the directory.
- Proven: Returning the path escape error for `fs.ErrNotExist` failed the missing-file case.
- Existing violations: 1 fixed, 0 baselined.
- Follow-up: none.

## 2026-12-07: Keep action feedback visible in the TUI

- Rule: In the TUI status line, let an active action note replace retry text when space runs out. Keep request errors visible and retain the note until it can fit or expires, so operators can see why a keypress had no effect and why a poll failed.
- Level: 2. `TestUnmanagedActionRefusalStaysVisibleAt80Columns` covers both action keys during an outage, and `TestRequestErrorStaysVisibleWithActionNoteAt80Columns` covers a pending poll refusal and recovery.
- Proven: The original drop order hid the action note during an outage. Letting the note replace any connection segment hid the pending poll's 403.
- Existing violations: 2 status priority cases fixed, 0 baselined.
- Follow-up: none.

## 2026-12-07: Name the selector field in workload docs

- Rule: In logs, describe and MCP lookup docs, call the fallback the workload's reference name (`ref.name`), because a displayed Docker name can be a bound service name such as `connector-svc` for the app `ingress`.
- Level: 3. The guide and spec carry matching wording and examples. Checking whether prose promises the right selector requires judgment.
- Proven: A selector probe confirmed 404 for `connector-svc` and 200 for `ingress`. The prose rule is reviewed.
- Existing violations: 4 passages fixed across the guide and spec, 0 baselined.
- Follow-up: none.

## 2026-12-09: Keep one timer for migrate connect

- Rule: In the migrate setup probe, keep the connect start across runner construction and the SSH login so the result reports both and the spinner stays visible.
- Level: 2. `TestMigrateConnectTimesRunnerConstruction` checks the spinner and elapsed time through the CLI and the setup session, including a runner construction failure.
- Proven: Restoring the unconditional setup start displayed two initial frames and reported 0.4s for 0.8s of work.
- Existing violations: 1 fixed, 0 baselined.
- Follow-up: none.

## 2026-12-10: Exercise shard rejection and propagate selection failures
- Rule: In e2e shard callers, check selection status and non-empty output before running scenarios, because no arguments runs the full suite.
- Level: 2, behavioral fixture checks exercise the CLI boundary.
- Enforced by: test/e2e/tests/shard.sh rejects empty, duplicate and unknown smoke fixtures; callers use checked assignments and non-empty guards.
- Proven: Removing production validation made shard tests fail; restoring it passed. Both workflow selection blocks and README were exercised with failed, partial and empty output and never reached the runner.
- Existing violations: 1 duplicated validation test replaced; 3 callers hardened; 1 trailing blank line removed.
- Follow-up: none

## 2026-12-11: Reconcile live connector placement drift

- Rule: In connectorCurrent, compare live placement constraints with the requested role's constraints regardless of order, because an unchanged stored manifest does not prove the live service still has that placement.
- Level: 2. Live Docker state needs a runtime comparison; a type cannot establish equality. TestConnectorCurrentChecksLiveConstraints checks the ingress plan and repeat apply.
- Enforced by: internal/deploy/connector_placement_test.go, TestConnectorCurrentChecksLiveConstraints.
- Proven: The original code and a mutation skipping the constraint comparison report ConnectorUnchanged=true after live constraint drift; both fail the test.
- Existing violations: 1 fixed, 0 baselined. Both ingress plan and apply use connectorCurrent.
- Follow-up: none.

## 2026-12-11: Replace connectors across Swarm service modes

- Rule: In connector deploy and rollback, replace the bound service when its live replicated/global mode differs from the requested placement, because Swarm refuses mode changes through UpdateService.
- Level: 2. The mode comes from live Docker state, so runtime comparison and operation tests enforce it rather than a type.
- Enforced by: TestConnectorModeChangeReplacesService, TestConnectorReplacementCreateFailureRecoversOnApply, and TestConnectorReplacementRemovalRecovery in internal/deploy/connector_replace_test.go.
- Proven: The original code and a mutation retaining update instead of replacement fail both apply directions, rollback coverage, create retry, and removal recovery. The fake rejects mode updates, retains old tasks after deletion, and checks the durable removal journal and cleared binding before create.
- Existing violations: 1 shared deploy/rollback path fixed, 0 baselined.
- Follow-up: none.

## 2026-12-11: Observe global completion in one poll

- Rule: In every global rollout and final verification, require a positive fresh desired count, exact healthy candidate coverage by node, and no active older task in the same poll; zero or missing counts remain unready until the rollout deadline.
- Level: 2. globalComplete is shared by global health observations; bounded waits, restart and final verification use it. Runtime state cannot be established by a type.
- Enforced by: TestGlobalCompletionUsesOnePoll and TestGlobalRestartWaitsForInitialCount in internal/deploy/global_completion_test.go.
- Proven: The pre-change tests and mutations that make zero terminal, check health before drain, or restore initial-count refusal fail. The matrix covers create, update and final verification; the entry test covers restart with zero or missing initial counts.
- Existing violations: separate global health/drain completion in rollout, restart and final verification replaced; replicated waits unchanged, no baseline.
- Follow-up: none.

## 2026-12-11: List remaining tasks without resolving a deleted service

- Rule: In the manager's RemovedServiceTasks request after deletion, stream tasks without a service filter and select the exact ServiceID locally, because Docker cannot resolve that filter after deletion while assigned tasks can remain.
- Level: 2. The real manager client is exercised against a Docker socket fake that returns 404 for service-filtered queries after deletion.
- Enforced by: TestConnectorRemovalRecoversThroughUnfilteredTasks in internal/deploy/connector_removal_test.go and the existing engine task-list contract fixtures.
- Proven: Original code and the service-filter mutation leave recovery stuck with two filtered 404 responses. Successful unfiltered observations keep the binding after failed, null, or missing-service-ID lists, wait through assigned/desired-remove, ignore an active task with a prefixed but different service ID, and let recovery and a fresh apply complete.
- Existing violations: 1 shared production request site fixed, 0 baselined. Post-delete waits use that exact-ID selection; live reads use Docker's service filter.
- Follow-up: none.

## 2026-12-11: Seal connector replacement before deletion

- Rule: In a connector mode change, journal removal through c.cross before issuing DeleteService, because a rollback cannot restore the deleted service after accepting a cancel.
- Level: 2. c.cross serializes cancellation with the durable NoReturn intent; the operation-entry test checks both sides of that boundary.
- Enforced by: TestConnectorRollbackCancellationAroundRemoval in internal/deploy/connector_removal_test.go.
- Proven: Original code and the cross-after-delete mutation accept cancellation at the delete boundary. The fixed test preserves the old connector after an earlier accepted cancel and refuses the later cancel with a fixed public reason.
- Existing violations: 1 shared replacement removal site fixed, 0 baselined.
- Follow-up: none.

## 2026-12-11: Bound live task reads and stream removed-task inventories

- Rule: Filter live task reads by service. After deletion, stream the unfiltered JSON array, retain exact ServiceID matches, and require the complete array and EOF before proving absence.
- Level: 2. Runtime manager inventory size and stream completeness cannot be established by a type.
- Enforced by: TestRemovedServiceTasksStreamsCompleteArray and TestConnectorRemovalRecoversThroughUnfilteredTasks, plus the live task-list contract fixtures.
- Proven: The original bounded unfiltered reader fails with more than 8 MiB of unrelated task history. Mutations restoring bounded buffering or accepting an incomplete array fail the regression tests.
- Existing violations: 1 shared manager read split into live and post-delete paths; no baseline.
- Follow-up: none.

## 2026-12-11: Keep global status bound to the rollout service

- Rule: Read global status by the expected service ID on each poll, reject changed identity, and compare the fresh spec with the requested spec (the receipt at final verification).
- Level: 2. Service-name reuse and concurrent spec changes are runtime facts; exact-ID inspection and comparisons enforce the invariant.
- Enforced by: TestGlobalVerificationKeepsReceiptIdentity through final rollout verification.
- Proven: Original name-based reads and an inspect-by-name mutation accept or query a replacement service while the old service's healthy tasks remain visible. Skipping the fresh spec comparison also fails.
- Existing violations: All targetForSpec callers now supply the expected ID; no baseline.
- Follow-up: Creation resumption after replacement removal remains deferred to issue #512.

## 2026-12-13: Preserve Docker build JSON in the probe

- Rule: In the Docker build probe, emit JSON through fixed-format printf because sh echo can interpret JSON backslashes and change the decoded bytes.
- Level: 2. The shell command remains editable; tests detect a change to its emission format and bytes.
- Enforced by: TestProbeScript, TestProbePreservesDockerBuildJSON and TestParseFactsDockerBuild/platform_backslash.
- Proven: The original echo and an echo-restoration mutation fail the script assertion and the real sh byte comparison; the parser refuses the decoded literal backslash as required by the platform grammar.
- Existing violations: 1 fixed, 0 baselined in the Docker build probe.
- Follow-up: none.

## 2026-12-13: Observe setup refusal side effects

- Rule: In setup refusal tests, assert the absence of changing calls instead of the count or spelling of read-only calls, because harmless probe rewrites must not fail the test.
- Level: 2. Shell side effects need fixture observations; a type cannot distinguish arbitrary runner scripts.
- Enforced by: agentFake.changes and TestResolveListen/refuses_an_agent_on_address_when_kedgr_address_is_set, using the existing agentChange classifier.
- Proven: An extra read-only call failed the old assertion and passes the replacement. Swarm init and agent config write mutations before the exact M-A4 refusal each fail the replacement assertion.
- Existing violations: 1 fixed, 0 baselined. Other setup refusal tests already inspect changing scripts.
- Follow-up: none.

## 2026-12-13: Share setup address assignment decisions

- Rule: In agent and node setup, decide address assignment order and diagnostics in one function, because duplicated decisions can name different manifest keys after a later edit.
- Level: 1. Both setup paths delegate the assignment decision to one function; existing tests check its observable messages.
- Enforced by: checkAssignedAddresses, called with the effective API IP, optional Swarm IP and diagnostic source by checkStep and nodeCheckStep.
- Proven: The existing agent and node tests pass unchanged before and after extraction. Treating manifest addresses as explicit listen addresses fails both paths; treating an explicit listen address as a manifest address fails its diagnostic test.
- Existing violations: 2 decision copies consolidated into 1, 0 baselined.
- Follow-up: none.

## 2026-12-13: Validate a second bridge after losing creation

- Rule: In second-address, re-inspect after a failed shared bridge create and use the existing-network validation, because another fixture run may have created the bridge first. Refuse non-/24 FS_SUBNET2 values before any Docker call, because the address mapping preserves the first address's host number.
- Level: 2. A deterministic Docker fake covers creation races and side-effect-free subnet refusal; both checks run in CI.
- Enforced by: check_second_network and test/e2e/tests/fakeserver-address.sh.
- Proven: Before the fix, the valid create-race loser failed and a /16 reached network creation. The corrected suite passes fresh, existing, valid race, invalid driver/label/subnet, missing winner, and invalid prefix cases.
- Existing violations: 2 fixed, 0 baselined.
- Follow-up: The same first-network ensure_network creation race is outside this fix's scope and remains unchanged.

## 2026-12-13: Pin successful plain-network preflight details

- Rule: In join preflight tests, cover a plain network at exact MTU equality and compare the complete success detail, because refusal-only tests miss a lost network note, reordered Docker-build note, or an equality refusal.
- Level: 2. Runtime results and message order need a behavioral assertion; types cannot guarantee them.
- Enforced by: `TestJoinPassesAPlainNetworkAtTheUnderlayBoundary` in `internal/cli/setup_join_test.go`.
- Proven: Dropping the network note, moving it after the Docker-build note, and changing the plain MTU comparison to refuse equality each fail the test.
- Existing violations: 1 test coverage gap fixed, 0 baselined; production behavior already met the contract.
- Follow-up: none.

## 2026-12-13: Require complete packet captures before proving absence

- Rule: In scenario 115, require final tcpdump statistics with zero kernel drops and equal captured/received counts before asserting packet absence or size, because lost packets cannot prove either.
- Level: 1. The shared cap_stop refuses an incomplete capture before returning it to any of the three assertion blocks.
- Enforced by: cap_stop in test/e2e/scenarios/115-encrypted-network.sh; the committed scenario runs through the real capture path.
- Proven: A fixture accepted unequal counts before the guard and was rejected after it. Drop, missing-summary, missing-field and duplicate-summary fixtures were rejected; complete and singular-packet summaries passed.
- Existing violations: 1 shared helper fixed, covering all 3 capture sites; 0 baselined. No other pcap capture helper was found in test/e2e.
- Follow-up: none.

## 2026-12-14: Require evidence for node setup diagnostics

- Rule: In node-step diagnosis, require the reach helper's exact failure output before naming an unreachable address, and a successful last server listing before naming a registration failure, because sudo and listing failures do not prove either condition.
- Level: 2. Runtime command output and listing outcomes need behavioral checks; typed confirmation outcomes and an explicit diagnosis flag keep unknown results separate from message wording.
- Enforced by: TestNodeStepDiagnosesMissingRegistration in internal/cli/setup_node_diagnosis_test.go, covering exact stderr, sudo refusals, failed reads, absent servers and last-read evidence.
- Proven: The sudo, malformed-output and failed-listing cases failed on 3c95c071. Bare-exit, unknown-listing, stale-evidence, discarded-evidence, ignored-local-failure and message-comparison mutations each fail the tests.
- Existing violations: 2 shared evidence decisions fixed in the node step, both confirmation callers updated, 0 baselined.
- Follow-up: none in the node step.

## 2026-12-14: Pin node confirmation timing and recovery contexts

- Rule: In node diagnosis tests, measure the virtual time from the first confirmation read after start to the first diagnostic probe, and cancel setup during diagnosis, because event order alone does not prove the full wait or independent recovery contexts.
- Level: 2. Virtual timing and cancellation are runtime behavior rather than properties a type can establish.
- Enforced by: TestNodeStepDiagnosesMissingRegistration, including cancel_during_diagnosis and cancel_during_upgrade_diagnosis; every diagnostic and recovery event checks its live bounded context.
- Proven: A 59-second confirmation mutation fails with "confirmation wait = 59s, want 1m0s". Mutations deriving diagnosis, recovery or both contexts from setup fail the live-context and recovery assertions.
- Existing violations: 2 test coverage gaps fixed, 0 baselined; production timeout and cancellation behavior preserved.
- Follow-up: none.

## 2026-12-14: Probe the installed address when aborting a move

- Rule: In migrate abort, resolve the manifest selector and ambiguity first, but probe the installed listen address because the move may have overridden the manifest defaults with --listen.
- Level: 2. The installed address and parked attempt are runtime facts, so command-level tests enforce the contract rather than a type.
- Enforced by: TestMigrateHostAbortUsesInstalledAddress in internal/cli/host_server_review_test.go. TestMigrateHostThenSetupKeepsNodeName also checks the installed name against the next setup label request.
- Proven: On d835a716, abort exited 0 while skipping discard after an address mismatch. Restoring abort defaults fails the test; dropping migrate's name makes the sequence test fail at label with the hostname fallback.
- Existing violations: 1 abort option-construction site fixed, 0 baselined; command sequence coverage added.
- Follow-up: none.

## 2026-12-14: Resolve host selectors before checking leave eligibility

- Rule: In setup leave, require a host or server selector before loading the manifest, then match an explicit host before checking server eligibility, because malformed configuration must not hide a usage error and a unique worker host must use the same leave path as --server.
- Level: 2. Command tests cover selector presence before manifest loading and host eligibility after matching; types alone cannot enforce command-line validation order.
- Enforced by: TestLeaveDryRunListsStepsWithoutMutating and TestLeaveUsageValidation in internal/cli/setup_leave_test.go, plus TestSetupHostServer/multi-server_agent.
- Proven: The worker-host, own-agent diagnostic and duplicate-host diagnostic cases failed on d835a716. Restoring the early named-server check fails the worker case; skipping setup matching fails the multi-server agent case. The two malformed-manifest selector cases fail on 12512ce2 with exit 1 and a YAML diagnostic instead of usage and exit 2.
- Existing violations: 1 eligibility check moved after matching and 1 missing selector-presence check restored before manifest loading, 0 baselined. The spec's first-install listen guidance and leave usage were updated with their tests.
- Follow-up: none.

## 2026-12-15: Validate Trivy wire evidence before normalization
- Rule: In Trivy wire formats, preserve the binding failure reason, reject impossible timestamp offsets before time parsing, and test invalid UTF-8 in finding text, because normalization or unrelated name validation can hide malformed evidence.
- Level: 2. The public contract retains string and time.Time fields, so wire checks and behavioral tests enforce these runtime constraints without changing its shape.
- Enforced by: TestFailedReportOwnershipUnavailableRoundTrip, TestScannerWireRejectsImpossibleTimestampOffsets and TestReportRejectsInvalidUTF8Finding in internal/trivy/types_test.go.
- Proven: Restoring missing ownership rejects the ownership unavailable round trip; bypassing timestamp syntax accepts impossible offsets; removing the report wire UTF-8 check accepts invalid finding package and advisory bytes. All three mutations fail their tests.
- Existing violations: 1 reason, 5 timestamp fields and 1 masked fixture fixed; 0 baselined. The declined allocation finding remains unchanged.
- Follow-up: none.

## 2026-12-15: Isolate Trivy image ID grammar from equality
- Rule: In Trivy image ID validity tests, supply the same malformed value in the report and expected ID, because an identity mismatch can hide a missing grammar check.
- Level: 2. Runtime input needs validation; the behavioral regression test detects removal of the existing grammar guard without changing the public contract.
- Enforced by: TestParseImageRequiresMatchingImmutableID/matching_malformed in internal/trivy/parse_test.go.
- Proven: Without imageDigest.MatchString(expectedID), existing cases pass but the new case fails with accepted unproven identity: [], <nil>. Restoring the guard passes.
- Existing violations: 1 masked test case fixed; 0 baselined. Production validation was already correct and remains unchanged.
- Follow-up: none.

## 2026-12-15: Preserve Trivy coverage evidence during rescans and truncation
- Rule: In Trivy workload checks, preserve a complete assessment backed by a current successful contribution during a running scan, and reserve space for the incomplete-coverage note before truncating persisted detail, because scan activity does not invalidate fresh evidence and truncation must not hide missing coverage.
- Level: 2. Runtime contribution freshness and UTF-8 byte bounds require behavioral checks within the existing checkpoint types.
- Enforced by: TestVulnerabilityChecksKeepFreshSuccessDuringRescan and TestVulnerabilityRestartKeepsCoverageNoteAtDetailLimit in internal/agent/trivy_checks_test.go.
- Proven: Before the fixes, the rescan test changed OK to unknown and added incomplete coverage to failing details; the restart test lost the coverage note at the detail limit. Both pass after the fixes.
- Existing violations: 2 fixed, 0 baselined; both coverage-predicate callers use the shared fix.
- Follow-up: none for these two corrections.

## 2026-12-15: Keep Trivy verification independent and owned
- Rule: Trivy scenarios preserve the resolved harness root across HOME changes, count Telegram independently of webhook delivery, and declare two-server prerequisites; smoke fixtures own their images and require positive absent-ID inspection evidence.
- Level: 2. These are runtime harness and Docker facts, checked through real scenarios, self-checks and focused regression cases.
- Enforced by: default-root runs of 116/117, trivyfixture/delivery-self-check.sh, tests/ci-prepare.sh, TestRealTrivySmoke image ownership/inventory checks and TestRealTrivyMissingImageEvidence.
- Proven: Before the fixes both default-root scenarios lost digests.env/src; a Telegram-only recovery counted zero; both isolated prerequisite selections omitted the build; the smoke selected an unowned image; ping-only Docker evidence was accepted. Each regression was observed before its corresponding fix.
- Existing violations: 5 findings fixed, including both scenario callers; 0 baselined.
- Follow-up: none.

## 2026-12-16: Validate persisted Trivy claims before normalization

- Rule: In persisted Trivy records, validate the raw outer claimed timestamp with the scanner timestamp grammar before parsing or UTC conversion, because an impossible offset can normalize into a future scheduling exclusion.
- Level: 2. The version-1 record retains time.Time; runtime grammar validation and regression tests protect its wire boundary without changing the persisted shape.
- Enforced by: TestRecordRejectsImpossibleClaimOffsets and TestWorkerRejectsImpossibleClaimOffsetsAtAdmission in internal/trivyscan.
- Proven: All four impossible-offset cases were accepted and suppressed the next legitimate slot before the fix. The skip-raw-claim-grammar-check mutation restores both failures; valid offsets and legitimate future claims remain accepted and excluded appropriately.
- Existing violations: 1 record claim boundary fixed; 0 baselined. Report, inventory and checkpoint timestamps already use the checker.

## 2026-12-16: Compare database content without WAL read marks

- Rule: In live SQLite read-only tests, compare the database and WAL content and ownership evidence while excluding state.db-shm, because readers update the WAL index's read marks by design and SHM holds no database content.
- Level: 2. SQLite's live file behavior needs a runtime assertion; the shared snapshot helper defines the compared evidence.
- Enforced by: registrationStateContents and TestRegisteredNodeIDsWhileOwned.
- Proven: The original full-directory assertion failed on state.db-shm. The corrected preflight passes while checking database, WAL and ownership bytes and the held owning lock.
- Existing violations: 1 fixed, 0 baselined. Other all-file comparisons inspected use stopped/killed-writer fixtures and remain unchanged.
- Follow-up: none.

## 2026-12-16: Fail before waiting on a held mutex in synctest
- Rule: In a synctest fixture that deliberately overlaps operations, check a potentially held mutex with TryLock before entering a path that waits on it, because a mutex wait is not durably blocked and prevents the virtual watchdog from advancing.
- Level: 2 for the ownership regression, through its nonblocking precheck; a general static rule would need to distinguish ordinary short state locks from intentionally held gates.
- Enforced by: TestCollectorOwnershipRecheckDoesNotBlockDeploy in internal/agent/trivy_test.go.
- Proven: Holding claimsMu across remote collection fails the precheck with "collector held ownership lock during remote exchange" instead of hanging the bubble. Slice 9 uses loaded scanner records and synchronous decoder requests rather than new worker gates.
- Existing violations: The overlapping ownership fixture already contains the precheck; 0 new deliberately held mutex waits added. Other fixture locks only protect short state copies.
- Follow-up: none within slices 9 and 10.

## 2026-12-16: Accept unpadded octal stat modes

- Rule: In setup metadata, accept one to four octal mode digits because GNU stat omits leading zeroes.
- Level: 2. The observation format needs behavioral regression cases, not a new type.
- Enforced by: TestTrivyRepairsMatchingInstallation restrictive file and directory cases for 0, 77 and 700, on agent/node and live/dry runs.
- Proven: The new cases failed with unverifiable metadata; restoring the three-digit minimum reproduces those failures.
- Existing violations: 1 fixed, 0 baselined; no other three-digit octal matchers in internal/setup.
- Follow-up: none.

## 2026-12-16: Exercise the production registration reader

- Rule: Registration-reader invariants call RegisteredNodeIDs because a duplicate query can stay green when production stops reading.
- Level: 1. Delete the duplicate implementation and colocate its shared snapshot helper with the production-reader test.
- Enforced by: TestRegisteredNodeIDsWhileOwned database/WAL/ownership bytes and held-lock assertions.
- Proven: An empty-result production mutation passed the duplicate preflight and failed the production-reader test; it still fails after removing the duplicate.
- Existing violations: 1 duplicate query removed, 0 baselined; other read-only reader tests call their production readers.
- Follow-up: none.

## 2026-12-16: Verify scanner setup metadata through real SSH

- Rule: Scanner setup repair scenarios check numeric metadata, unchanged bytes and download counts, convergence and symlink refusal because matching hashes alone hide unusable installations.
- Level: 2. Real setup behavior needs runtime scenarios rather than a structural guard.
- Enforced by: 116-trivy agent repair and symlink phases; 117-trivy-cluster worker node-only repair phase.
- Proven: The skip-metadata-repair mutation fails the new agent and worker phases on lane c; the link-following probe mutation passes real repair, then fails the symlink refusal on lane c.
- Existing violations: 2 scenario coverage gaps fixed, 0 baselined.
- Follow-up: none.

## 2026-12-16: Exercise complete Trivy setup target coverage

- Rule: Cluster setup scenarios prove repeated ELF selection and authoritative registration coverage because agent-only success can leave an omitted worker unchanged.
- Level: 2. The installed-binary and remote-state contracts need real setup runs.
- Enforced by: 117-trivy-cluster repeated native/foreign ELF setup and live/dry incomplete-manifest checks with configuration hashes and download counters.
- Proven: Restoring scalar --binary selection fails the foreign-last setup on lane c. Skipping registration coverage passes native ELF selection, then fails the agent-only enable refusal on lane c.
- Existing violations: 2 scenario coverage gaps fixed, 0 baselined.
- Follow-up: none.

## 2026-12-16: Run Linux probe commands only on Linux

- Rule: Tests executing Linux server probe fragments run only on Linux because BSD stat does not accept GNU stat's -c formatting option.
- Level: 2. The runtime platform guard keeps the Linux assertions intact and avoids unsupported host-tool execution on macOS.
- Enforced by: TestProbeCopiesBoundedLocaltime, matching the metadata probe test's platform boundary.
- Proven: A BSD-compatible stat rejection reproduces the empty-rules failure; Linux runs every original assertion, and an emulated Darwin guard skips before executing the fragment.
- Existing violations: 1 Linux-only probe execution test fixed, 0 baselined. Portable shell-fragment tests keep their existing host coverage.
- Follow-up: macOS CI confirms the platform skip.

## 2026-12-16: Read timezone fixtures without launching Go

- Rule: TZif fixtures read the running toolchain's archive directly because go env can leave a telemetry sidecar writing into a test's isolated HOME after the parent command exits.
- Level: 1. Remove both unnecessary Go command launches; no subprocess or descendant remains for these helpers to join.
- Enforced by: TestNewYorkTZifDoesNotRunGo and TestGoZoneTZifDoesNotRunGo, with Go absent from PATH.
- Proven: Both tests failed with the original launcher, pass with build.Default.GOROOT, and fail when the launcher is restored. A Linux strace records the parent exiting before the sidecar creates telemetry/upload under the isolated config directory.
- Existing violations: 2 fixture launches removed, 0 baselined; these were the only go env GOROOT test-helper commands found under internal.
- Follow-up: macOS CI confirms the cleanup failure is resolved.

## 2026-12-16: Show Trivy collection failures before expired schedules
- Rule: In Trivy scanner health, preserve an established collection failure reason ahead of an expired next occurrence, because a failed startup refresh must show the actual failure to the operator.
- Level: 2. Coverage status and schedule are runtime facts; changing their public shape is unnecessary, and the persisted monitor and notifier regression detects incorrect precedence.
- Enforced by: TestCollectorRestartDoesNotAlertBeforeScheduleRefresh in internal/agent/trivy_cluster_checks_test.go.
- Proven: The failed-refresh case showed overdue in both the stored monitor detail and notification before the fix. Restoring deadline-first ordering fails both assertions; failure-first ordering shows disconnected and passes.
- Existing violations: 1 shared health decision fixed, 0 baselined. All Trivy cluster checks use that decision.
- Follow-up: none.

## 2026-12-16: Exercise schedule changes through real setup
- Rule: In Trivy schedule integration coverage, change saved hours through setup on both servers and cross the old deadline with active alert receivers, because worker-only tests do not prove setup, restart and exchange propagation.
- Level: 2. Setup, timers and notifications are runtime behavior, enforced by an end-to-end phase rather than a type or text-only source guard.
- Enforced by: The hour-11-to-23 phase in test/e2e/scenarios/117-trivy-cluster.sh, including both persisted configs, worker subscriptions, reports, scan counts and independent receiver counts.
- Proven: On lane d, bypassing saved-report rescheduling reaches the new old-deadline assertion and fails with both hosts warning, retaining next run 11:00 despite saved hour 23 (run.sh exit 1). The production branch passes scenario 117, including no extra scans or health notifications and both new 23:00 reports (run.sh exit 0).
- Existing violations: 1 missing scenario phase added, 0 baselined. Existing deterministic earlier-hour, timezone and overdue restart controls remain in the worker tests.
- Follow-up: none. The phase completes an authenticated ownership exchange after setup restarts the node before crossing the first scan boundary.


## 2026-12-16: Verify adopted task labels on a real Swarm
- Rule: In Trivy adoption integration coverage, prove the service/task/container identity, scan a matching environment-only task, then exclude a conflicting task while an independently bound image still scans, because ordinary fully labelled services do not exercise partial-label admission.
- Level: 2. Docker identity, labels, ownership collection and scan evidence are runtime facts; the end-to-end phase checks them directly without changing production types or adding a source-text guard.
- Enforced by: The adopted-service phase in test/e2e/scenarios/116-trivy.sh, using distinct adopted and control image IDs and advisories, exact task labels, successful running-container listings, report ownership and scanner invocation evidence.
- Proven: On lane d, restoring paired project/environment admission passes the real identity and independently scanned control checks, then fails with "matching environment-only adopted task was omitted despite a scanned control" (run.sh exit 1). The captured report contains the control advisory and omits the adopted image.
- Existing violations: 1 missing scenario phase added, 0 baselined. The existing list/inspect tests retain matching and conflicting label-subset coverage.
- Follow-up: none.


## 2026-12-17: Wait for completed Trivy health evaluations
- Rule: In the old-deadline schedule scenario, require completed monitor runs for both servers that started after the boundary before asserting health and receiver counts, because unchanged coverage need not kick the monitor and persisted OK rows can be stale.
- Level: 2. This is a runtime ordering contract; a fixture-only completion overlay supplies event evidence without changing production APIs or health decisions.
- Enforced by: trivy_health_evaluated_after and the completed-result assertions in test/e2e/scenarios/117-trivy-cluster.sh. Events are emitted after applying the result and completing notification delivery, with the scanner-clock time captured before execution.
- Proven: On lane d, an overlay-only health regression leaves valid hour-23 reports and coverage unchanged but returns overdue only for post-old-deadline monitor runs. Both captured completion records show warning/overdue at 2090-01-07T12:03:00Z with next run 23:00. The new completed-result assertion fails with "post-deadline scanner health evaluation failed" and run.sh exit 1.
- Existing violations: 1 old-deadline assertion site fixed, 0 baselined. Other scenario waits assert changed findings or states rather than treating unchanged persisted rows as a new evaluation.
- Follow-up: none; the production-logic positive run is part of final verification.


## 2026-12-17: Share scanner-hour assertions across schedule phases
- Rule: In the cluster schedule scenario, use assert_cluster_hour for every added hour assertion because duplicating the two-host configuration reader lets setup and schedule coverage drift.
- Level: 1. Delete saved_trivy_hour and route its two call sites through the existing helper; there is only one implementation to maintain.
- Enforced by: assert_cluster_hour 11 and assert_cluster_hour 23 in test/e2e/scenarios/117-trivy-cluster.sh, alongside the existing disabled/hour-4/hour-2 calls.
- Proven: The duplicate definition and all code references are removed. Windows go test ./... and WSL scenario metadata/Bash syntax checks pass; final lane d verification exercises the shared calls.
- Existing violations: 1 duplicate helper removed and 2 call sites switched, 0 baselined.
- Follow-up: none.


## 2026-12-17: Apply fixture overlays before the shared build
- Rule: In Trivy fixture setup, pass an optional overlay callback to the shared builder before its single native Kedgr build, because rebuilding in a scenario duplicates build selection and overwrites an unnecessary first binary.
- Level: 1 with level-2 regression coverage. Delete 117's duplicate build/home lookup and keep the build decision in build_trivy_fixture; its optional callback is forwarded by trivy_begin.
- Enforced by: TestFixtureBuildAppliesOptionalOverlayOnce in test/e2e/trivyfixture/fixture_test.go and the existing 116/117 scenarios. The test runs the actual shared shell builder with recorded compiler inputs, checks one native build in both modes, and requires the base-only overlay unless explicitly opted in.
- Proven: Before the hook, extra-false passed and extra-true failed because the overlay callback never ran. Both modes now pass, including one callback before the opted-in build, preservation of pin/clock mappings, and no callback or extra mapping in the default build.
- Existing violations: 1 duplicate native build removed, 0 baselined. G4's intentional foreign-architecture build remains separate.
- Follow-up: none.


## 2026-12-17: Retry a fake server address another run took
- Rule: In fakeserver `start`, retry with the next free address when Docker reports the chosen one in use, because two runs sharing a network can list it as free before either claims it. A caller's address is never replaced, other errors stay fatal, and the retries stop after five addresses.
- Level: 2. Docker's IPAM would allocate atomically, but on Docker 29.7.2 an address it picks is not kept across a stop and start, and fake servers must keep theirs; the harness test checks the retry, its bound and the fatal paths.
- Enforced by: test/e2e/tests/fakeserver-start.sh (taken-first, explicit-taken, other-error, all-taken), run and shellchecked by CI's harness job.
- Proven: On main, taken-first exited 125 with "Address already in use" and all-taken made one docker run instead of five. Two real `fakeserver.sh start` calls launched together in WSL with separate FS_HOME and owners failed the same way with main's script, and came up at .10 and .11 in four runs with the fix.
- Existing violations: 1 check-then-act address choice fixed, 0 baselined. The second network's address reuses the first one's host part, which Docker keeps unique, so it needs no retry.
- Follow-up: none.

## 2026-12-17: Read port acceptance before bounded Docker evidence

- Rule: In public_ports evaluations, read the accepted bindings before querying Docker within the same deadline, because Docker can consume the deadline and an expired acceptance read would discard valid listener evidence.
- Level: 2. Deadline-dependent evidence ordering needs a behavioral regression rather than a new API shape or a syntax rule.
- Enforced by: TestPublicPortsPreservesListenerEvidenceAfterDockerTimeout in internal/agent/cluster_public_ports_test.go, through the host check and hosted doctor with a real cluster-store reader.
- Proven: The Docker-first order returns unknown with accepted public ports unavailable for both accepted and unaccepted listeners; swapping that order back reproduces the failure. The corrected order preserves the accepted marker, unaccepted warning and missing container-source diagnostic.
- Existing violations: 1 shared evaluation path fixed, 0 baselined; the acceptance endpoint reads a fresh inventory without subsequently reading acceptance.
- Follow-up: none.

## 2026-12-21: Verify registry reasons at the public boundary

- Rule: In image resolution, verify fixed reasons through the HTTP planning path and classify only registry protocol evidence, because safe internal text alone does not prove the operator receives the right cause.
- Level: 2. Behavioral tests enforce the public carrier, Docker message distinctions and timeout handling; a generic type restriction cannot distinguish a manifest refusal from a proxy failure.
- Enforced by: TestImageResolutionPlanningReturnsPublicReasonWithoutAdmission, TestResolveImageClassifiesRegistryFailures, TestRegistryFlightNormalizesTimeouts, and scenario 46's anonymous private-registry deploy.
- Proven: Before the fixes, HTTP dry runs and approval planning hid all four reasons; anonymous Basic auth stayed generic; proxy not-found messages became missing tags; transport and stalled-body timeouts lost their category. The focused regressions pass with typed public errors, narrow protocol matching and shared timeout detection.
- Existing violations: 5 review findings fixed, including the guide's credential and admission guidance; 0 baselined. Other preflight failures still use their existing public paths.
- Follow-up: none.
