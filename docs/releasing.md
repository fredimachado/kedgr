# Releasing Kedgr

The owner chooses the version. A stable release becomes Latest. A version
containing `-` is a prerelease. Complete each step successfully before
starting the next. Run commands from the repository root.

## Prepare

1. Check that squash merge subjects end in ` (#N)`. `internal/relnotes`
   uses N to fetch the [release blocks](../CONTRIBUTING.md#release-notes)
   from that PR. Missing suffixes or incomplete blocks leave commits under
   **Other changes**.
2. Before the prepare commit, update `main`, fetch tags and preview the notes
   with `GITHUB_REPOSITORY=fredimachado/kedgr go run ./internal/relnotes/cmd/relnotes`.
   Every user-facing PR should appear under **Changes** and **Other changes**
   should be empty.
3. Prepare one PR titled `Prepare Kedgr vX.Y.Z` on `chore/prepare-vX.Y.Z`
   with release note `NONE`.
   - [Stamp manifest keys and regenerate the reference](AGENTS.md#manifest-keys).
   - For a stable release, update the release link, `VERSION=` and
     `gh release download` in [the installation guide](installation.md).
     Prerelease prepares leave those stable installation references unchanged
     so they still point to the latest stable release.
   - Check that the release notes cover upgrade steps and keep versions on
     dated records. A prerelease's upgrade action gives
     `kedgr update --version vX.Y.Z-rc.N`, because an unpinned update selects
     the latest stable release.
   - Run `KEDGR_RELEASE_VERSION=vX.Y.Z go test ./internal/manifest -run '^TestReleaseKeyVersions$'`.

## Verify and tag

1. Record the full merge SHA after the PR merges. Wait for `ci.yml` to
   succeed on that commit. The release gate requires it and `gh run list
   --commit` needs the full SHA.
2. Run `gh workflow run release.yml --ref main -f version=vX.Y.Z`.
   Check that the run's `headSha` matches the recorded SHA and the run
   succeeded. This dry run builds the tip of `main`, signs with a temporary
   key, previews notes in the summary and publishes nothing. It skips full
   e2e. The tag run executes the full suite before Publish.
3. Perform the [pre-tag signing check](../CONTRIBUTING.md#release-signing-key-maintainers).
   Create a lightweight tag with `git tag vX.Y.Z <SHA>` on the recorded
   commit. Push only that tag with `git push origin refs/tags/vX.Y.Z`.

## Publish and verify

1. The tag starts the release workflow. Publish waits for a reviewer of
   the `release` environment. An agent may approve only with the owner's
   explicit permission for this release. Get the environment ID with
   `gh api repos/fredimachado/kedgr/actions/runs/RUN/pending_deployments`.
   To approve, use
   `gh api -X POST repos/fredimachado/kedgr/actions/runs/RUN/pending_deployments -F 'environment_ids[]=ID' -f state=approved -f comment=TEXT`.
2. Check the release status (Latest for stable releases) and all five
   binaries, `checksums.txt` and `checksums.txt.sig`.
3. In a temporary folder in WSL, run the [manual installation
   commands](installation.md#manual-installation), substituting the tag being
   verified for `VERSION` and any other pinned release version; skip the move
   to `/usr/local/bin`. Check the checksum and confirm that
   `./kedgr-linux-amd64 version --json` reports that exact tag as `version`
   and `release: true`.
4. Verify a downloaded binary with
   `gh attestation verify FILE -R fredimachado/kedgr --signer-workflow fredimachado/kedgr/.github/workflows/release.yml --source-ref refs/tags/vX.Y.Z`.
5. For a stable release, check that the Publish the website job passed and that kedgr.com shows the new version once the Site
   run in kedgr-web finishes. If the job failed, the release is still good: see the [Website token (maintainers)](../CONTRIBUTING.md#website-token-maintainers)
   section of CONTRIBUTING.md.

Never replace published files or delete a failed release tag; ship fixes
under a new version. After a failed tag, compare generated notes with the
last published release because the failed tag can become the automatic base.
Use `gh release edit` to correct notes.

## Cloudflare OAuth client identity

Release builds and release candidates (`internal/version.Release()`) select
Kedgr's embedded public production Cloudflare OAuth client ID and the
`kedgr-cloudflare-prod-<id>` credential namespace. Development builds select
the embedded public development client ID and `kedgr-cloudflare-dev-<id>`.
Both client IDs are public constants in `internal/cfoauth/identity.go`, so no
ldflags stamp, repository variable or workflow step is needed. The owner
controls the production client's visibility in Cloudflare.
