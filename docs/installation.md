# Installing Kedgr

Each [installer](../README.md#installation) downloads the release binary, checks it against `checksums.txt`, and installs it (on Windows, into `%LOCALAPPDATA%\Programs\kedgr`, added to the user `PATH`). Set `KEDGR_VERSION` to install a specific release instead of the latest.

## Manual installation

Download the binary for your platform from the [release](https://github.com/fredimachado/kedgr/releases/tag/v3.3.1). The files are named `kedgr-<os>-<arch>` for linux and darwin on amd64 and arm64, plus `kedgr-windows-amd64.exe`, `checksums.txt` and `checksums.txt.sig`:

```bash
VERSION=v3.3.1 OS=linux ARCH=amd64     # OS: linux or darwin. ARCH: amd64 or arm64.
curl -fsSLO https://github.com/fredimachado/kedgr/releases/download/$VERSION/kedgr-$OS-$ARCH
curl -fsSLO https://github.com/fredimachado/kedgr/releases/download/$VERSION/checksums.txt
sha256sum --ignore-missing -c checksums.txt    # on macOS, compare the hash with shasum -a 256
chmod +x kedgr-$OS-$ARCH && sudo mv kedgr-$OS-$ARCH /usr/local/bin/kedgr
kedgr version
```

On Windows, download `kedgr-windows-amd64.exe` and `checksums.txt`, check the hash with `Get-FileHash kedgr-windows-amd64.exe -Algorithm SHA256`, and put the renamed `kedgr.exe` on your `PATH`.

With the GitHub CLI, run `gh release download v3.3.1 -R fredimachado/kedgr -p 'kedgr-linux-amd64' -p checksums.txt`.

See [Verifying a release](user-guide.md#verifying-a-release) for how setup checks the signature and how to verify a download yourself.

## Development builds

To try a development build instead, clone this repository and run `go build -o kedgr ./cmd/kedgr`. Pass `--binary` to setup when that CLI is not a Linux build of the server's architecture.

## Upgrading

Read the [release notes](https://github.com/fredimachado/kedgr/releases) for each version you cross. Follow its upgrade instructions before applying a new manifest.

Run [`kedgr update`](user-guide.md#updating-the-cli) to upgrade the CLI, then run `kedgr setup -e ENV` with the new CLI for each environment to upgrade the agent and nodes. If you use v2.1.0 or earlier, install the CLI manually once.

- Before enabling [daily vulnerability scans](user-guide.md#daily-vulnerability-scans), upgrade every node in the cluster.
- When upgrading from before [v3.0.0](https://github.com/fredimachado/kedgr/releases/tag/v3.0.0), review the changes to multi-server manifests, firewall rules and volume mounts. Existing shared networks stay unencrypted until you [encrypt them](user-guide.md#encrypt-an-existing-shared-network).
- If you have a manifest alias named `update`, rename it before upgrading. The built-in command uses that name.
- Kedgr was called Berthy through v1.0.1. Follow the [v2.0.0 upgrade instructions](https://github.com/fredimachado/kedgr/releases/tag/v2.0.0) or [move without a state snapshot](user-guide.md#move-a-berthy-server-to-kedgr-without-a-state-snapshot). On v0.9.1, first run `berthy state-backup` for every environment with that version's CLI and read the [v1.0.0 upgrade instructions](https://github.com/fredimachado/kedgr/releases/tag/v1.0.0).
