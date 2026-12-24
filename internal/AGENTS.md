# Shared implementation rules

## Secrets and diagnostics

- Read a key leaving the server with `state.ReadSettledKey`. While
  `<key>.next` exists the key file may be stale.
- Write secrets on the operator's machine through `internal/keycopy`. Pin
  directories, check the opened handle and never replace an existing file.
- A repair copies a secret file aside with `O_EXCL` and syncs the copy before
  replacing the original atomically. The original stays in place until replacement.
- Connection diagnostics use fixed text for transport and parser failures,
  in the agent and in CLI requests to a release site or mirror. Never show
  any part of an HTTP client error except the context's own, because
  `*url.Error` holds the URL with its query and its cause can quote the
  server's answer. Validate a URL segment against its domain grammar before
  including it in a public message. Malformed input gets a fixed message.
- At a deadline, name a cause only when a completed attempt supports it;
  otherwise report that the check could not run, because preparation can
  consume the budget before any probe finishes.
- The agent journal, OTLP records and public API errors use fixed categories
  for external failures. Keep the action, scope and available numeric status.
  SQLite and Docker errors, helper stderr, collector responses and SDK logs can
  carry data. Configure both `otel.SetLogger` and `otel.SetErrorHandler`.
- A helper container whose output holds backup data or secrets sets its log
  driver to `none`, so Docker does not keep a copy of that output on disk.
  The archive and restore tests check volume helper specs. The two streamed
  image command tests check backup and restore helper specs.
- A token the CLI finds in the OS credential store is the person's admin
  token. It is filed under the configuration entry's own `token_env`, and
  `kedgr mcp` never reads it. The agent's approval gate holds only tokens
  marked `agent`, so an MCP server or a script's entry that fell back to it
  would bypass approvals.
  Blocking depguard restricts direct keyring imports to `internal/credstore`.
- Every secret-redaction filter removes the whole secret token, including
  escaped bytes, whether it handles CLI diagnostics or Docker journal URLs.
  Test plain, JSON-escaped and quoted canaries with surrounding text unchanged.
- Before displaying agent or registry diagnostics, including preflight
  errors, redact the active bearer token and entered secrets. Exercise CLI
  version preflight with a release-stamped CLI because dev builds skip it.
- When a secret value is stored or installed together with identifiers that
  an operator or a provider supplied, such as an attempt ID or token
  metadata, refuse a value that equals, contains or is contained in any of
  them. Also refuse a secret name that equals or contains the value. Those
  identifiers appear in state, status and diagnostics.
  `TestCloudflareInstallRejectsSecretInMetadataFields` checks the Cloudflare
  credential install.
- Do not edit a finished message. Keep its parts apart, then join and shorten
  them once, at the end. Finding or removing a note inside finished text also
  matches the same words in outside data (#771).

## Input and output

- Before discarding resources on another agent's answer, parse it once as a
  whole against the writer and the state's CHECK constraints, requiring and
  forbidding fields for each row shape. Every acting path takes that parsed
  result, so an impossible answer is refused with a fixed reason.
- When a later step deletes a removal record, confirm the earlier destructive
  request only on the exact success status the agent sends. Any other 2xx
  stops the run with a fixed reason and keeps the record, because it does not
  prove the resources were removed.
- A dry run or a check goes as far as the real run can without changing
  anything, including its questions to the remote side. One that stops
  earlier reports success for a run that must fail.
- Give a check's parameter no value that turns the check off: an expected
  length of 0 fails or is refused, so a caller that forgets the value gets an
  error instead of no protection (#921). `stdinLengthCheck` in
  `internal/setup` emits its test for every value.
- Give fixed UI guidance. Avoid generated shell commands because shells
  quote differently, trailing text breaks a copy, and a generated command can
  replace a working entry.
- Classify SSH exit 255 as a transport failure in one place. Decode exit codes
  as `*int` to distinguish absence from success. Merge redaction spans on the
  original bytes before truncation or UTF-8 repair.
- A reader never returns `(0, nil)` at the end of its input, which makes its
  caller loop forever. A stream cut inside a frame ends with
  `io.ErrUnexpectedEOF`.
  `TestAttachEndsCleanlyBetweenFrames` and
  `TestAttachReportsAStreamCutInsideAPayload` check those two endings.

## Paths

- To decide whether a file is inside a folder, resolve its links, then compare
  each parent with the folder by `os.SameFile`, as `below` in
  `internal/agentclient` does. Comparing the path text fails through a
  directory junction or a link (#898).

## Streams

- When rejecting a peer's stream mid-transfer, keep reading or draining
  its remaining input and half-close the write side before closing, as
  `importStream.failAndDrain` and `runImport` do, because closing TCP with
  unread data can reset the connection and drop the final failure frame (#591).
  Bound every drain and final-frame wait, as `runImport` does with `importIdle`.
- After a stream write error, still read the peer's final frame before
  closing, with a bounded wait such as `agentclient.StreamIdle` in
  `streamVolume`, so the operator gets the reason instead of "ended without
  an answer" without hanging on a silent peer.

## Docker and Compose

- Collapse repeated identical Docker inspect entries before judging the
  result. Docker 28 can report the same published binding twice.
- A guard that decodes a Docker request uses the types Docker uses, pointers
  included. Go merges repeated JSON objects, and a `null` between them resets a
  pointer but leaves a struct unchanged, so a struct guard can read as
  read-only a mount that Docker mounts writable (#919).
- Resolve a Compose app's host from its placement for both discovery and
  use. Test local and remote placement. If the remote host cannot be read,
  report the lookup failure instead of consulting the agent's daemon.
- For a live Compose target, reuse the host's `ComposeContainers` for the
  project's canonical names, replica numbers and states. `Names[0]` can be a
  link alias. Exclude one-offs and stopped containers, and select among
  running replicas deterministically even when Docker changes list order.
- A Docker call that waits on the server, such as a stop with a grace period,
  needs a deadline longer than that wait. Override the client's short default.
- Use one shared completeness check before treating a resource or secret as
  absent: reject Docker volume lists with warnings and, when the response
  requires a list, missing or null lists even after HTTP 200. The secret guide
  needs one decision per declared secret and a valid inventory before it
  prompts, because an incomplete answer cannot establish absence.
- Read a mode or state from Docker only with positive evidence. Each answer
  needs the field that proves it. A successful inspect that proves neither,
  such as `"Mode":{}`, is refused with a fixed reason before any reservation
  or pull.
- Count healthy replicas. After manual scaling a single Swarm replica can
  keep slot 2, so slots need not be numbered 1..N.
- Check Swarm availability before starting a helper or Compose container on
  an attachable overlay, because Docker cannot attach a standalone container
  on a drained or paused node.
- A container counts as healthy only when one inspect shows
  `State.Running` and `State.Health.Status` "healthy". Docker keeps the last
  probe status on a stopped container.
- Check a rule about what Swarm reports on a real daemon before it goes into
  a plan or a test, because tests written from the same reading agree with a
  wrong rule. State names mislead: on Engine 29.7.2 a `shutdown` task can have
  no node, a `rejected` task can still have a running container, and an
  `orphaned` task can stay listed beside its healthy replacement through
  several deploys (#771).
- When one unclear row makes a whole answer unknown, ask how long an ordinary
  operation can leave that row there. Unknown is safe for a cleanup decision,
  but it also hides everything else in the answer. Judge a row that can stay
  for days by itself (#771).
