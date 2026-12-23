# Setup and activation

- During automatic `cli_key` download, the encryption key crosses SSH and sudo
  only wrapped for a key pair that lives in one setup run (`internal/keywrap`).
  No script reads, hashes or prints it for transport. Pass setup input as the
  runner's `stdin`, which it stages for sudo; never give a nested sudo command
  input of its own because `log_input` can record it. A credential
  transferred over stdin ends with a completion marker, and the writer commits
  only after receiving the complete value. What the `cli_key` hand-over prints
  never reaches `failureText` or a step detail.
- `failureText` shows a failed script's stderr or its exit code, never its
  stdout, because a read that breaks off leaves a part of the file there. Only
  a script that reports its failure on stdout and prints no file, key, token
  or configuration may use `failureOutput` or `changeMerged`. Add its caller,
  with the reason, to `stdoutReporters` in `failure_text_test.go`.
- `stat -c %a` prints mode 0000 as `0` and 0077 as `77`, so a parser of octal
  modes accepts one to four digits.
- When changing the agent restart policy, keep the activation guard in
  charge of candidate health over its observation window.
  With `Restart=always` and no start limit,
  systemd may never reach a terminal state.
- Setup step results go to the operator running setup over their own SSH
  session. A failed `docker network inspect` may show Docker's diagnostic
  there so the operator can see why setup stopped. Secret-bearing output never
  reaches `failureText` or a step detail.
- A record used to resume an operation identifies the command that wrote it,
  so one command cannot finish another command's work.
