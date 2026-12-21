# Real-service verification record

See the [user guide](user-guide.md#not-verified-against-real-services) for remaining verification gaps.

The TUI was tested in Windows Terminal.

The runs below up to 2026-12-05 predate the rename to Kedgr and name commands and files as they were then.

Berthy's own tests and the phase verification records (`docs/phase-*-verification.md`) ran against a real Docker Swarm, a real registry and fixtures. On 2026-11-17 the owner also ran Berthy by hand against real services:

- `berthy setup` over SSH on a real Ubuntu x86_64 server that already had Docker 28.3.2: 13 of 13 steps, and `doctor` 9 of 9. The server had a broken Swarm left by another tool, which had to be cleared with `docker swarm leave --force` first.
- Managed ingress against the real Cloudflare API: the tunnel was created, the cloudflared connector was deployed, and a route and a proxied DNS record for one hostname were created at the end of the API deploy. The app was served over HTTPS through the tunnel.
- A private image pulled from GHCR with a `read:packages` token.
- Compose deploys of PostgreSQL and Redis.
- Image deploys by tag, an update to a newer tag, and a rollback.

On 2026-12-04 the owner ran v1.0.0-rc.1 (main at `79f12488`) on two Ubuntu VMs on a LAN with Cloudflare R2 as the S3 destination:

- Only the first server ran the encrypted `pg_dump` backup (`encrypt: true`) to R2 with `berthy backup run`. It restored the backup into a scratch database with `berthy restore --exec`. The rebuilt second server used `berthy restore --exec` to restore the first server's backup from R2 into its real database, confirming that the backup key came over in the state snapshot.
- The owner ran `berthy state-backup` by hand on the first server to write a state snapshot to the `state_backup` destination in R2. On the fresh second server, `berthy state-restore` followed by `berthy setup --key-file` completed the step 15 rebuild and recovered the same key ID, secrets, tokens and history.
- Managed ingress was reapplied on the rebuilt server and reused the existing Cloudflare tunnel.
- Telegram and webhooks delivered test alerts and alerts for drift, a tunnel going down, an unreachable probe, a failed deploy and a missed job run. The rebuilt agent also delivered alerts through both channels.

On 2026-12-05 the owner ran the released v1.0.0 on the first of those VMs. Its DHCP address had changed while it was off, so it was set up again from scratch:

- `berthy setup` from the Windows v1.0.0 CLI fetched `checksums.txt` and `checksums.txt.sig` from the GitHub release, verified the signature with the release key built into the CLI, then downloaded `berthy-linux-amd64` and checked it against the signed checksum. A second run changed only `cli_key`.
- Compose deploys of PostgreSQL and Redis whose Compose files set json-file log limits, and an image deploy of the API that ran its migrations on an empty database. `doctor` reported no `compose_log_limit` warning, and `docker inspect` showed `max-size` and `max-file` on both containers.

On 2026-12-07 the owner ran the released v2.0.0 on an arm64 server, a Raspberry Pi 4 B with Raspberry Pi OS Lite (Debian 13), for the todo example's dev environment:

- `kedgr setup -e dev` from the Windows v2.0.0 CLI, as a non-root account with key login and passwordless `sudo`. Setup installed Docker 29.10.1 with the official script and installed the signed `kedgr-linux-arm64` release. `verify` passed 10 of 11 checks; the one that failed was `cluster_alerts`, because no alert channel was configured.
- Raspberry Pi OS starts the kernel with `cgroup_disable=memory`, so Docker cannot enforce memory limits there. Before setup, the owner turned the memory cgroup on by adding `cgroup_enable=memory cgroup_memory=1` to the end of the line in `/boot/firmware/cmdline.txt` and rebooting.
- Compose deploys of PostgreSQL and Redis, and an image deploy of the API from a multi-architecture image (`v1.0.21`). The API answered its health check.

On 2026-12-09 the owner ran v2.2.0-rc.1 on that Raspberry Pi and on two amd64 Ubuntu VMs on the same LAN:

- `kedgr setup -e dev` upgraded the Pi's v2.0.0 agent in place, and the API was deployed at a newer version.
- `kedgr migrate` moved the dev environment from the arm64 Pi to one of the VMs and back, with `--cleanup` after each move. The PostgreSQL data came along both ways.
- A move to the other VM, which held volumes with the same names from another install, was refused.
- The run found five problems in `kedgr migrate`, all fixed before v3.0.0.

On 2026-12-12 and 2026-12-13 the owner ran a cluster of two VPS servers at one provider: Ubuntu 26.04 with one vCPU each, joined by the provider's private network (MTU 9000) and by a Tailscale tailnet. Swarm used the private network addresses.

- With v3.0.0-rc.1, `kedgr setup` made the first server the Swarm manager and joined the second as a worker. PostgreSQL and Redis ran on the first server, with an API replica on each server. From the second server's API container, a round trip to PostgreSQL over the overlay took 0.54 ms, against 0.41 ms for a ping over the private network.
- Managed ingress ran one connector on each server. Requests through the tunnel reached one replica at a time: they follow the connector's open connection and move to another replica when that one stops.
- With `replicas: 2` and the default `start-first` order, deploys could put both API replicas on one server. Builds of `placement.every_server` and `placement.per_server` from before their merge kept one, then two, replicas on each server through deploys, restarts and a change of `per_server`. All 787 requests made through the tunnel during those runs returned 200.
- An encrypted overlay made by hand moved 200 MB between containers on the two servers at about 107 MB/s, against 190 to 260 MB/s unencrypted. It needed ESP (IP protocol 50) allowed between the servers. With Ubuntu's `docker.io` 29.1.3 on one server and Docker CE 29.10.2 on the other, the encrypted overlay passed no traffic and Docker logged nothing; the same build on both servers fixed it. That is why `preflight` refuses a server whose Docker build differs from the agent server's.
- With v3.0.0-rc.2, set up from scratch on both servers, the agent API and `kedgr node` listened only on the servers' Tailscale addresses (`kedgr_address`), while Swarm stayed on the private network. Setup created the shared network encrypted, and its `network` check passed when the second server joined. `doctor` reported the same Docker build on both servers. The API ran one replica on each server, and its migrations ran. A capture on the first server's private interface, while the second server's replica answered requests, held 215 ESP packets and no plain VXLAN packet. Managed ingress created a new tunnel with a connector on each server, and the app answered over HTTPS.
- The second server's first rc.2 setup run stopped at the `node` step, because its firewall dropped port 7711 on the tailnet interface, and setup said that `kedgr-node` did not come up. v3.0.0 names the address and port to allow instead; that message has not been seen on a real server.

On 2026-12-13 and 2026-12-14 `kedgr setup` upgraded two running installs in place to v3.0.0-rc.2: a single server whose agent serves two projects, and the Pi, from v2.2.0-rc.1. On the Pi the API was then deployed at a newer version; its migrations kept the existing rows, and a `kedgr dump` job ran.

On 2026-12-14 the owner ran v3.0.0-rc.3, then the released v3.0.0:

- `kedgr migrate` with `--host` moved the Pi's dev environment to an amd64 VM and back, with `--cleanup` after each move. After each move `doctor` reported no drift, the next plan kept the PostgreSQL container, and every row was still there.
- `kedgr setup -e dev` from the released v3.0.0 CLI upgraded the Pi's agent in place. It downloaded the release and verified its checksum, kept the key and tokens, and `doctor` reported no drift.

On 2026-12-15 the pinned Trivy v0.77.0 Linux amd64 binary was smoke-tested in WSL with Kedgr revision `2e0e474a`:

- The database update took 16 seconds. The persistent private cache occupied about 2.0 GB afterwards.
- A scan by full immutable local image ID took 7.5 seconds and accepted 12 findings for that exact ID.
- Temporary space peaked at about 300 MB, with 0 bytes left afterwards.

On 2026-12-15 the extended smoke test ran with the same pinned Trivy binary at Kedgr revision `063631f4`:

- The cold database update took 10.001 seconds and the initial scan took 2.486 seconds, returning 12 findings: 4 critical and 8 high.
- Moving the source tag kept the result for the same immutable ID, and scanning an absent image ID failed without an external request. A warm rescan took 342 ms. A failed database refresh kept the previous database and findings.
- Effective scanner priorities were nice 19 and idle I/O class 3. The private cache occupied 2,007,699,588 bytes. Peak temporary space was 310 MB during database preparation and 79 MB during a scan, with zero residual temporary space.

These observations describe these smoke runs, not a resource limit or a guarantee for other images or hosts. The runs do not establish production-server or arm64 behavior. Cache size and temporary export space are separate costs. Priority settings reduce contention but cannot guarantee zero service impact; Docker daemon work can run outside the scanner's priority settings, and Linux I/O scheduler support varies.

A separate paired measurement on 2026-12-15 used Trivy v0.77.0 with a fully warmed database and image-analysis cache. Environment: WSL kernel `6.18.58.1-microsoft-standard-WSL2`, scheduler `none`, Intel i9-12900K with 6 guest CPUs and 16,773,111,808 bytes RAM, Docker 29.7.2 `overlayfs` on ext4 `/dev/sdd`, image size 35,481,721 bytes from Docker's Size field.

The HTTP container had 2 CPUs and 256 MiB RAM, serving 4 KiB file-backed responses to 16 persistent clients. A foreground worker read and overwrote 64 KiB then fsynced a fixed 256 MiB dataset on the same device as Docker, cache and scanner temp; the scanner container had 4 CPUs and 4 GiB RAM. Each baseline window matched its scan window. B means baseline, S means scan; timings below are milliseconds. Differences are median(S) minus median(B), with percentages relative to median(B).

| Pair/order | Window ms | HTTP p50 B → S | HTTP p95 B → S | HTTP p99 B → S | Write/fsync p95 B → S | Errors B → S |
| --- | --- | --- | --- | --- | --- | --- |
| 1 B/S | 221.958 | 0.343022 → 0.290857 | 0.835242 → 0.832118 | 1.324636 → 1.374808 | 112.410587 → 21.846397 | 0 → 0 |
| 2 S/B | 239.762 | 0.287644 → 0.338750 | 0.776075 → 1.030751 | 1.233610 → 2.054027 | 14.966745 → 14.955986 | 0 → 0 |
| 3 B/S | 220.226 | 0.318694 → 0.271196 | 0.782378 → 0.735727 | 1.238242 → 1.440620 | 12.692419 → 21.483356 | 0 → 0 |
| Medians | 221.958 | 0.318694 → 0.290857 | 0.782378 → 0.832118 | 1.238242 → 1.440620 | 14.966745 → 21.483356 | 0 → 0 |
| Absolute difference | 0 | -0.027837 | +0.049740 | +0.202378 | +6.516611 | 0 |
| Percentage difference | 0% | -8.735% | +6.358% | +16.344% | +43.541% | n/a: zero baseline |

Cold database preparation took 9.533 s and first image analysis 1.144 s. All three warm daily database-update-plus-scan runs succeeded in 0.220 to 0.240 s, median 0.222 s, with 24 high findings on this measurement image. Observed priorities were nice 19 and idle I/O class 3. Sampled private-temp allocation peaked at 310,018,048 bytes during cold database preparation and 36,024,320 bytes during first analysis; warm runs had zero observed export, peak temp, residual temp and cache growth. No matching open-but-unlinked scanner file was observed.

Warm windows were only about 0.2 s, with 13 to 28 completed fsync writes each, so write p95 is sensitive to individual writes; guest-wide I/O pressure and disk counters do not isolate scanner work or expose the Windows host queue, and counter endpoints lagged by up to 9.7 ms. These warmed, sampled observations include instrumentation overhead and establish neither a service-impact bound nor zero impact; no pass/fail threshold is claimed.

On 2026-12-16 the owner ran a development build of `main` at `474b697f` on two servers on a LAN:

- The Raspberry Pi 4 B from earlier runs (arm64, Debian 13, 4 cores, 8 GB, Brisbane time zone). Its v3.0.0 agent was upgraded in place with `kedgr setup --binary`. It hosted the todo example's dev environment and a throwaway environment that ran `nginx:1.21.0`, an old image with known advisories.
- `kedgr setup --enable-trivy` installed and verified Trivy v0.77.0 for Linux arm64.
- The first daily run updated the advisory database and scanned every running managed image on the Pi, including the dev environment's Compose services, in about 2 minutes. `trivy:<server>` became OK with coverage complete. The nginx workload went critical with 27 critical and 107 high findings. The same run rated the dev environment's PostgreSQL image critical (7 critical, 106 high), its API image a warning (22 high) and its Redis image a warning (7 high).
- The throwaway environment's webhook received one alert for the nginx finding within one second of the run ending. The dev environment has no alert channels and sent none.
- Sampled every 5 seconds, Trivy ran at nice 19 in the idle I/O class. It peaked at about 94% of one core and 122 MB resident memory. The 1-minute load average peaked at 2.1. This kernel has no pressure stall information, so I/O pressure was not measured. The private cache occupied 3.4 GB afterwards and the temporary folder was empty.
- An amd64 Ubuntu 24.04 machine on the same LAN, the server from the 2026-11-17 run, then joined as a worker. It first needed `docker swarm leave --force` for a Swarm left from before its address changed, and the Pi's exact Docker build (29.10.1). Setup's encrypted network check passed and it installed Trivy for Linux amd64. Its first run, on its own UTC clock, took about one minute and also left a 3.4 GB cache and an empty temporary folder.
- With one nginx replica on each server, the workload listed findings from both servers, and coverage was complete. Server alerts went to a webhook configured with `--cluster-alerts`.
- The run found four problems, filed as issues #612 to #615: moving the scan hour later makes the check warn `overdue` until the new slot (found in the code after the run showed a stale `next run`), joining a node sends a `disconnected` warning before its first scan, findings are counted once per architecture on a mixed cluster, and one `--binary` cannot serve a mixed-architecture cluster.
- Telegram was not used in this run.

On 2026-12-17 the owner used the released v3.1.0-rc.2 CLI on Windows to upgrade and check the two-server cluster from the 2026-12-16 run, with the Raspberry Pi 4 B from earlier runs and the amd64 Ubuntu 24.04 machine on the same LAN:

- `kedgr setup` upgraded the cluster in place to v3.1.0-rc.2. It downloaded and verified the release binary for each architecture, restarted the agent on the Pi and upgraded `kedgr-node` on the amd64 machine. Setup exited 0. The agent check reported 15 of 17 OK; the other two were the unencrypted dev network and missing server alert destinations, both as before. Check rows kept their earlier start times after the schema 33 upgrade.
- The Pi's Swarm listened on its LAN address, so setup's `swarm` step reported only `manager`, without a wildcard notice.
- Server alerts went to a webhook receiver on the amd64 machine, configured with `--cluster-secret` and `--cluster-alerts`.
- A test listener on `0.0.0.0:18081` turned `public_ports` to warning and sent one incident alert listing 18081 and SSH.
- A second listener on 18082, opened while the check was warning, sent `🟠 new finding: server <server> (<project>/<env>, …) public_ports: 18082 on 0.0.0.0` at once, naming only the new port. An agent restart with nothing changed sent nothing more.
- `kedgr checks accept public_ports -e dev` with the person's admin token printed the three bindings. The check became OK with each marked ` (accepted)`, and a recovery alert arrived.
- A third listener on 18083 after acceptance turned the check to warning again. Its line came first and the accepted bindings last.
- Afterwards the test listeners were stopped, a fresh acceptance left only SSH accepted, and the server alert destinations were set back to `none`.

On 2026-12-18 the owner ran v3.2.0-rc.1 from the Windows CLI against the Pi, which hosts the todo example's dev environment and a second project on the same agent:

- `kedgr setup -e dev` upgraded the Pi's agent in place to v3.2.0-rc.1; it downloaded the signed arm64 release and verified its checksum. The second project's services kept running.
- Contexts (#655): `kedgr context link` saved two checkouts with Windows paths in `config.links.json` beside `config.json`, which did not change. From an empty directory, `context current`, `config validate`, `ps`, `server list` and `logs` with `--context` reached the right agent. A real `deploy` and an `apply --dry-run` with `--context` printed the banner with the agent URL, the linked directory and the checkout revision. `--manifest-dir` pointing at another project's checkout was refused, and so was `--context` combined with `-e` or `--project`. `context list --tree --check` reported each linked context answering.
- Compose hostnames (#653) with the real Cloudflare API: a `traefik/whoami` Compose app with one hostname was deployed before managed ingress was applied. The deploy succeeded and warned that publication was held. `kedgr ingress apply -e dev` created a new tunnel and connector and published the route `http://todo-dev-whoami-web-1:80` with a proxied DNS record. HTTPS requests to a hostname on the owner's Cloudflare zone returned 200 from that container. A redeploy republished it, and its outside check reported 200. A port change previewed as an ingress change only, with no recreate. `kedgr remove` deleted the route and the DNS record before bringing the project down; the name then no longer resolved.

On 2026-12-18 the owner authorized a private Cloudflare OAuth client from Windows. A standalone Go 1.25.8 feasibility probe tested account API token provisioning alongside Kedgr main at `37b86129`. The released Kedgr CLI and agents did not participate.

- Browser authorization with PKCE and a loopback callback worked without a client secret. The probe found the selected zone and its owning account.
- Cloudflare issued three temporary account tokens in separate checks. The first had Zone Read for one zone. The second added DNS Write on that zone and Cloudflare Tunnel Write on the account. The third also had account permissions to manage Access apps, policies, organizations, identity providers and groups. The probe checked each returned policy and expiry, verified the token, read the zone with it and confirmed deletion.
- Cloudflare refused the first request for the account Access permissions with HTTP 400 and code 1001. The retry succeeded after the client enabled and requested `access.write` in place of `zone-access.write`, keeping `access-acct.write`. The consent screen used the same Apps and Policies label for both scopes.
- After the owner enabled the Refresh Token grant, a separate browser login requested `offline_access` and read access to accounts and zones. Two successive Windows processes each obtained a new access token without another browser prompt and verified the same account and active zone. Cloudflare replaced the refresh token both times. The second process used the replacement from the first. Reported access token lifetimes were about one hour.
- The probe passed Windows-encrypted session data through memory and discarded it after the run. It refreshed immediately. Storage across restarts, renewal after expiry, cross-account authorization and unattended deployments remain untested. The probe made no Tunnel, DNS or Access changes.

On 2026-12-18 the owner repeated the check with the production Cloudflare OAuth client while its visibility was still private. The standalone Go 1.25.8 probe on Windows used a single browser login with PKCE, all seven requested permissions and `offline_access`.

- Cloudflare rotated the refresh token on both immediate renewals. Each new access token could read the same account and zone.
- Using the second renewed session, the probe created the three account tokens in sequence for zone reads, managed ingress and protected ingress. For each token it checked the exact permissions, resource scopes and expiry, verified the token, read the test zone and confirmed deletion before proceeding. No tunnel, DNS record or Access configuration changed.

On 2026-12-19 the owner ran Cloudflare Access protection (#644) against the real Cloudflare API in a throwaway environment on the Pi, with a CLI and an agent built from main at `d69c742c`:

- `kedgr setup -e dev --binary` upgraded the Pi's agent in place to that arm64 build; the other projects on the agent kept running. The environment had one image app whose web role had one hostname on the owner's zone and `access` naming a policy with one email address, with `session: 1h`.
- `kedgr secret set CF_API_TOKEN -e dev` printed a token-form link that filled in Cloudflare Tunnel, DNS and both Access permission groups. Cloudflare's form labels them Write where Kedgr says Edit. The link puts the account and zone permissions in one policy, so limiting the token to one zone also narrowed the account permissions; the owner split them into an account policy and a zone policy (#694). The secret check then read the tunnels, the zone and Access.
- `kedgr ingress apply -e dev` created a new tunnel and connector. The deploy's dry run said the hostname "becomes protected by access policy owner (session 1h)". The deploy created the Access application, and its outside check reported the redirect to the team's login. Requests without a session, and with a forged `Cf-Access-Jwt-Assertion` header, were redirected to the login.
- The owner signed in with the allowed address through the one-time PIN email. The origin received `Cf-Access-Jwt-Assertion` and `Cf-Access-Authenticated-User-Email` on each request.
- After the owner deleted the Access application in the dashboard, requests returned 403 and never reached the origin; cloudflared logged `request filtered by middleware handler (AccessJWTValidator) due to: no access token in request`. `kedgr doctor` reported `ingress_access` critical with "no Access application" and exited 1. About one doctor run in three, with or without the application, reported "Cloudflare Access unavailable" instead and exited 0 (#692). `kedgr ingress apply` created a new application, and requests were redirected to the login again.
- Removing `access` from the role and deploying made the hostname public. The dry run said Kedgr removes the route's guard and then deletes the application, and the deploy's outside check reported 200.
- `kedgr ingress status` showed the application session but always reported the global session as unavailable (#693).
- `kedgr destroy --tunnel` deleted the route, the DNS record and the tunnel, and `kedgr setup --remove --purge` removed the environment.

Later on 2026-12-19 the owner repeated the run on the same Pi with a CLI and agent built from the #692 fix branch. The environment had two hostnames on the owner's zone: one whose role had `access` naming a one-address policy with `session: 5m`, and one public. A new token kept the account and zone permissions in separate policies.

- The public hostname answered without a login. For the protected hostname, the login page asked an unlisted address for its one-time PIN, and no PIN arrived. The allowed address signed in. The `CF_Authorization` cookie expired five minutes later, and a reload asked for a new login.
- With the diagnostics from #692, the agent logged why `ingress_access` was unavailable: `step=inventory read=apps failure=timeout` after 9996 ms. The check had read every Access application and policy in the account, one request each, within the doctor's 10 s budget. Six doctor runs took 7.7 to 9.4 s.
- With the check reading only the Zero Trust organization, the recorded application and policy by ID and the tunnel configuration, ten doctor runs took 2.0 to 2.6 s. Every run reported the hostname protected and exited 0.
- After the owner deleted the Access application and then its policy in the dashboard, Cloudflare answered 404 for both IDs. All eight doctor runs reported `ingress_access` critical with "no Access application, Access policy missing" and exited 1. `kedgr ingress apply` recreated both, and `kedgr doctor` exited 0 again.
- `kedgr ingress status` still reported the global session as unavailable. Cloudflare's organization answer has no `session_duration` while the global session is at its default (#693).

On 2026-12-19 the owner tried Cloudflare sign-in from the Kedgr CLI (#664) with the production OAuth client, using CLIs built from `main` on Windows. The Pi's agent ran a build of `main` at `732cad2e`. The todo example's dev environment used managed ingress with a token the owner had created by hand and stored in `CF_API_TOKEN`.

- With the CLI at `732cad2e`, `kedgr cloudflare login` opened the browser, and Cloudflare granted account and zone discovery, token provisioning, Cloudflare Tunnel, DNS and offline access. The CLI saved the session in Windows Credential Manager. `kedgr cloudflare status` reported the access token valid for 60 minutes, `kedgr cloudflare accounts` listed the one account and `kedgr cloudflare zones` listed its 13 active zones.
- `kedgr cloudflare connect -e dev --dry-run` failed with `Cloudflare permission-group discovery failed: invalid or incomplete cloudflare discovery response`. Kedgr expected the permission-group list to be paginated, but that Cloudflare endpoint takes no paging parameters and its documented paging fields do not match the rows. #702 reads the list in one request.
- With the CLI at `649e2575`, which includes #702, the dry run named the account, the one hostname, its zone and the secret. It listed the added permissions, Cloudflare Tunnel Write on the account and DNS Write and Zone Read on that zone, and no scheduled expiry. This and the following runs came more than two hours after the login, each in a new process, and none opened the browser, so the CLI renewed the expired access token from the saved session.
- `kedgr cloudflare connect -e dev` asked before migrating the manual secret. It created the managed token, and the agent stored it in `CF_API_TOKEN` and verified its access. The run took 52 seconds, left the manual token at Cloudflare in place and changed no ingress.
- Afterwards `kedgr cloudflare status -e dev` reported the credential as managed, the provider check as verified and the agent's token, tunnel and zone reads as OK. `kedgr doctor` reported `cloudflare_token` and `ingress_tunnel` OK, and `kedgr ingress status` reported the tunnel healthy with 4 connections. After the owner deleted the manual token at Cloudflare, `status` and `doctor` reported the same.

On 2026-12-20 the owner ran the remaining Cloudflare sign-in checks with the v3.2.0 and v3.2.1 release CLIs on Windows. The Pi's agent ran v3.2.0.

- With the v3.2.0 CLI, `kedgr cloudflare status -e dev` for the todo example's dev environment reported the managed credential verified, and renewed the expired OAuth access token without opening the browser. `kedgr cloudflare rotate -e dev` took 12 seconds: it created and installed a replacement token and deleted the previous one. Kedgr deletes it only when Cloudflare's `provisioner_id` for that token matches the OAuth client, so Cloudflare returns it for OAuth-issued tokens. The tokens Kedgr fetched had no `expires_on`. Afterwards `kedgr doctor` reported `cloudflare_token` and `ingress_tunnel` OK.
- A new environment on the Pi had one Compose app with one temporary hostname on the owner's test zone, a tunnel of its own, and `access` naming a policy that allows one unused address, with `session: 1h`. `kedgr setup -e dev` offered Cloudflare sign-in. Choosing it failed with `Cloudflare policy calculation failed: cloudflare permission group "Access: Apps and Policies Write" not found for scope com.cloudflare.api.account (catalog had 14 usable groups)`. Cloudflare lists only the permission groups the OAuth grant can confer, and the login had not asked for the Access scopes. #712, released in v3.2.1, asks for the missing scopes before it reads the list.
- With the v3.2.1 CLI, `kedgr secret set CF_API_TOKEN -e dev` offered the same sign-in. Its preview said the Access sign-in permissions were still needed, and it asked before opening the browser for them. After consent it showed the whole policy: both Access Edit groups on the account, Cloudflare Tunnel Write, DNS Write and Zone Read on the zone, and no scheduled expiry. The agent stored the new token and verified its access. `kedgr cloudflare status` reported all nine permissions verified, including both Access writes.
- `kedgr ingress apply` created the tunnel. The deploy's dry run said the hostname "becomes protected by access policy nobody (session 1h)", and requests without a session were redirected to the team's login. `kedgr cloudflare disconnect` refused while the Access state, the connector, the ingress, the routes and the tunnel token remained. `kedgr doctor` reported `ingress_access` and `cloudflare_token` OK.
- `kedgr destroy --tunnel` deleted the route, the DNS record, the Access application and its policy, and the connector. It kept the tunnel: the managed token reads only the configured zone, so Kedgr cannot check the account's other 12 zones for records that point at it. After the owner deleted the tunnel in the dashboard, `kedgr destroy --tunnel` cleared Kedgr's record of it. `kedgr cloudflare disconnect` then retired the managed token, and `kedgr setup --remove` removed the environment. Removal left the environment's admin token in Windows Credential Manager, as documented.

On 2026-12-20 the owner ran v3.3.0-rc.1 on the Pi and on a second amd64 server on the LAN, with the release CLI on Windows. Before the moves the second server was taken out of the Pi's Swarm. Afterwards it joined again as a worker with its labels, and `kedgr setup --server` registered its node again.

- `kedgr setup -e dev` upgraded the Pi's agent to the signed v3.3.0-rc.1 arm64 release.
- `kedgr migrate` with `--host` moved the todo example's dev environment from the Pi to the amd64 server. The move stopped at `start`, after the retire: the dev overlay pins PostgreSQL and Redis to the Pi with `placement.server`, and the new agent named its server after its own host name (#730). With `"server"` set to the Pi's name in the new server's `agent.json`, a second `kedgr migrate` started the apps and finished the move.
- `kedgr migrate --cleanup` on the Pi removed four stopped one-off containers, the copied volumes and the environment's state, and kept the other environment the Pi hosts. `kedgr migrate --server` moved the environment back, and `--cleanup` on the amd64 server retired its agent. After each move `doctor` reported no drift and the tunnel healthy, and the todo list was unchanged byte for byte.
- A deploy of an image tag that does not exist failed before the rollout. `kedgr history` recorded `deploy failed before the rollout: deployment plan`, and `kedgr diagnostics` printed that reason and the failed image resolution step with exit 0.
- A new environment with one image app on a temporary hostname got a managed credential from Cloudflare sign-in in `kedgr setup`: Cloudflare Tunnel Write, and DNS Write and Zone Read on the one zone. `kedgr ingress apply` created its tunnel and the app answered from outside. `kedgr destroy --tunnel --dry-run` proposed renaming the kept tunnel to `<tunnel>-<first 8 hex of its ID>-kept-by-kedgr`, and `kedgr destroy --tunnel` removed the route, the DNS record and the connector and renamed the tunnel. The dashboard showed the new name. A second dry run proposed no further rename. After the owner deleted the tunnel in the dashboard, `kedgr destroy --tunnel` reported that it no longer exists and cleared Kedgr's record. `kedgr cloudflare disconnect` retired the managed token, and `kedgr setup --remove --purge` removed the environment.

On 2026-12-21 the owner ran v3.3.1-rc.2 on the Pi, with the release CLI on Windows, after purging Kedgr from the Pi and from a second amd64 server on the LAN. Neither server had Kedgr's folders or an active Swarm left.

- `kedgr update --version v3.3.1-rc.2` updated the CLI. `kedgr setup -e dev` installed the signed v3.3.1-rc.2 arm64 agent on the Pi from scratch, created a managed Cloudflare credential through sign-in, and checked the GHCR pull credential. `kedgr ingress apply` and `kedgr deploy` brought up PostgreSQL, Redis, the API and a Compose app with a hostname, which answered from outside.
- With a temporary container publishing a port on `0.0.0.0` and `::`, the `public_ports` check of `kedgr doctor` named the container and its image repository for each binding.
- A deploy of an image tag that does not exist on GHCR failed with `image resolution failed: image tag not found`, and its `--dry-run` was refused with the same reason.
- A `kedgr migrate --dry-run` to the amd64 server stopped at `decide` and changed nothing there. It named each app the dev overlay pins to the Pi with `placement.server`. After the API was deployed with `placement.labels` matching a label on the Pi's node only, the same dry run also named the API's web role and the label the new server's node lacks.
