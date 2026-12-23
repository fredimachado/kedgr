# Contributing to Kedgr

Agents and people changing the code follow [AGENTS.md](AGENTS.md): how to test, commit and push.

For test fixtures and timing, see [Testing Kedgr](docs/testing.md).
Maintainers follow the [release procedure](docs/releasing.md).

Use an absolute destination for `git worktree add`, so running it from
another checkout cannot create a nested worktree by mistake.

## Blocking lint

Before pushing, run the same targets as the "Check blocking lint rules" step
in [CI](.github/workflows/ci.yml). From Bash with `golangci-lint` on `PATH`, run

```bash
(
  set -e
  for target in linux/amd64 linux/arm64 windows/amd64 darwin/arm64; do
    GOOS=${target%/*} GOARCH=${target#*/} golangci-lint run --config .golangci.yml ./...
  done
)
```

Check that all four targets pass. `go test` misses ST1008 and the 580-line
`funlen` limit. CI also blocks `errcheck` and `staticcheck` findings. Explain
intentional error discards at the call. An `errcheck` suppression must name
the step or earlier error that determines the result the caller sees.

The Verification harness and GitHub Actions audit install ShellCheck 0.12.0
with `scripts/ci/install-shellcheck.sh`, checking the release archive's SHA-256
before using it. Use the same version locally. The Actions audit runs
actionlint 1.7.12 with this ShellCheck, including its guard against early-exit
grep pipelines under `pipefail`. Capture producer output before matching it.

## Release notes

Use the `release-note` fence in the pull request template to describe what changes for operators. Cover CLI, API, manifest, or automation behavior as applicable. Use `NONE` as the entire block for internal-only changes.

The separate **Release note block** check requires a closed, nonempty
`release-note` block on every pull request. It runs on opening, body edits,
new commits and reopening, using the release renderer's parser. Body edits
rerun this workflow without rerunning CI. It does not join **CI result**.
To check a body locally, pipe it to
`go run ./internal/relnotes/cmd/relnotes -check`.

Use `upgrade-action` for steps operators must take. Include any required order, such as upgrading the agent before applying a manifest that requires a newer version. Both blocks accept Markdown. Close each fence and use a longer outer fence if the text contains a fenced code example.

Release notes show upgrade actions first. A PR with no completed, nonempty blocks and a direct commit both appear under **Other changes**.

## Release signing key (maintainers)

`kedgr setup` installs a downloaded agent only when the release's `checksums.txt.sig` signs its `checksums.txt` for that
version with a public key built into the CLI (`internal/releasesig`). The release workflow's publish job signs with the
Ed25519 seed in `RELEASE_SIGNING_KEY`, a secret of the `release` environment. A tag push fails before publishing when the
secret is missing, or when the keys the tagged code embeds do not verify the signature.

The seed is written `seed:<base64>` and a public key `pub:<base64>`. The signing tool and the CLI each accept only their own
label, so a value pasted in the wrong place is refused instead of being used.

Setting it up once:

1. On a machine you trust, generate an Ed25519 key pair. `go run ./internal/releasesig/cmd/releasesign keygen` prints a new
   `seed:` line and its `pub:` line, and writes no file. Do not save its output in the repository or in a log.
2. In the repository settings, under Environments, create the environment `release`:
   - Required reviewers: the release maintainers. A publish job then waits for one of them to approve it.
   - Deployment branches and tags: selected tags only, matching `v*`.
   - Environment secret `RELEASE_SIGNING_KEY`: the whole `seed:` line. Do not add it as a repository secret: any workflow
     that a person with write access can run reads repository secrets, while only jobs that name this environment, and pass
     its rules, read its secrets.
3. Under Rules, add a tag ruleset for `v*` that lets only the release maintainers create, update or delete those tags.
4. Add the `pub:` line to the `parseKeys` call in `internal/releasesig/releasesig.go`, as one string argument, and merge
   that change before tagging. A CLI accepts only the keys compiled into it. The same change updates e2e scenario
   67-setup-preflight: its release CLI then gets past the key check, so it expects `cannot fetch release v9.0.0 asset`
   instead of the no-key refusal.
5. Run the release workflow by hand first. The dry run signs with a key of its own and runs outside the `release`
   environment, so it never reads the secret. Then push the tag. That release is the first signed one. Earlier releases have
   no `checksums.txt.sig`, and only CLIs of their own versions download them.

Rotating the release key: `kedgr update` on a released CLI accepts a release only when one of the keys that CLI embeds
signed it. The publish job checks each release against the previous stable release's keys. To change the key, first ship
a release that embeds both the old and the new public key and is still signed with the old one. Switch
`RELEASE_SIGNING_KEY` to the new seed only for the release after it. A CLI older than that bridging release updates to it
first with `kedgr update --version <the bridging release>`.

A leaked seed cannot be bridged, because a signature made with it proves nothing. The release that replaces it embeds
only the new public key and is signed with the new seed. The previous release's CLIs cannot verify it, so `kedgr update`
refuses it and operators install that release by hand, as its release notes must say. The publish step that checks the
previous release's keys fails for that release by design. The commit that replaces the key also removes that step for
that one release, in the same reviewed change. The next release restores it.

A key pair whose seed was ever pasted into a file, a commit, an issue or a log is discarded: generate a new pair and replace
both the secret and the embedded key using the procedure above. Never move a leaked or swapped seed back into the secret.

Before every release tag: the tag points only at a reviewed commit on `main` that contains the signing workflow and the
embedded public key. GitHub runs the workflow file of the tagged commit, so a tag on an older commit would publish through
that commit's unsigned workflow. The tag ruleset decides who can create the tag; the person creating it checks the commit.

## Website token (maintainers)

After publishing a stable release, the release workflow's website job starts the Site workflow of fredimachado/kedgr-web, which
deploys kedgr.com with that release's version and docs. A prerelease skips it.

Setting it up once:

1. Create a fine-grained personal access token with access to only the `fredimachado/kedgr-web` repository and one
   repository permission, Actions: Read and write.
2. In the kedgr repository settings, under Environments, create the environment `website`: no required reviewers;
   deployment branches and tags: selected tags only, matching `v*`; environment secret `KEDGR_WEB_TOKEN`: the token.

When the token expired or is missing, the website job fails and the release stays published. Replace the secret and re-run that
job, or run the Site workflow in kedgr-web by hand.
