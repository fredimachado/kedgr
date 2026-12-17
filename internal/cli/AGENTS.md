# CLI arguments and input

- PowerShell ends a string it pipes to a native program with CRLF. Input read
  from standard input, such as a token or a secret, accepts one trailing LF or
  CRLF and refuses any other line break.
- A CLI command that does not run a command refuses arguments after `--` with
  its usage line and exit 2, before any request. A flag the operator typed is
  never silently dropped.
- Validate positional arguments and usage before resolving the target, config
  or credentials, so a usage mistake always gets the usage line and exit 2.
