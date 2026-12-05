# Identity acceptance gate (Phase 1, Phase 2, Phase 3 and the Phase 4 slices)

This is the executable gate for the Keycloak-first programme. It answers, per
acceptance criterion of the owner's handover, which test proves it, how that
test is run, and what the last run produced. The gate is a script,
`scripts/gate-identity.sh`; its receipt is the evidence, and the owner signs
off on the receipt, not on prose. Phase 2 is accepted only together with
Phase 1, and Phase 3 (PingFederate brokering, proven against a stand-in IdP)
only together with both: they run against one candidate commit, in one receipt.
Phase 4 applies the same contract to the other browser UIs, in separately gated
slices in a fixed order — 4a Grafana, then 4b Perses, then 4c backing services.
A slice runs `REQUIRED_P1` plus its own inventory under a non-loopback public
host (`--public-host NAME`, required for 4a/4b/4c and refused for 1-3), on the
Mac and on both VMs; 4a and 4b each need one `--session-max-hours 1` companion
receipt per host (the 4a companion also runs K37, Kafbat's absolute session
lifetime), and 4b additionally one Mac run at the shipped 8 h. A slice is
complete only with both receipts per host. Phase 4 rows are encoded from a live
hand-walk of each slice (`harness/phase4/live4a|4b|4c/`, owner rule 11); a row
whose walk has not landed is a NOT_RUN scaffold, so a slice receipt is
INCOMPLETE until its rows are encoded and run.

## How to run it

```bash
# a disposable checkout, or a fixture installation made for the gate (the run creates and destroys
# .env, auth/keycloak, certs, the journal, monitoring/.env and the monitoring volumes of that edition)
git -C /path/to/Krate worktree add --detach harness/worktrees/gate HEAD
scripts/gate-identity.sh --edition-dir harness/worktrees/gate/kraft --wipe            # Phase 1 + screenshots + Phase 2 + Phase 3 (--phase all)
scripts/gate-identity.sh --edition-dir harness/worktrees/gate/kraft --wipe --phase 2  # Phases 1 and 2 only
scripts/gate-identity.sh --edition-dir harness/worktrees/gate/kraft --wipe --phase 3 --stub-port 18444   # all three; the stand-in IdP on another port
scripts/gate-identity.sh --edition-dir harness/worktrees/gate/kraft --wipe --phase 4a --public-host krate-gate.test   # Phase 1 + the Grafana slice
scripts/gate-identity.sh --edition-dir harness/worktrees/gate/kraft --wipe --phase 4a --public-host krate-gate.test --session-max-hours 1   # companion run: REQUIRED_P1 + U27 + K37
scripts/gate-identity.sh --edition-dir harness/worktrees/gate/kraft --wipe --phase 4b --public-host krate-gate.test --session-max-hours 1   # companion run: REQUIRED_P1 + U27 + V23
scripts/gate-identity.sh --edition-dir harness/worktrees/gate/kraft --wipe --phase 5                               # Phase 1 + the Kafka authentication slice (KA0-KA15, Z5; localhost, no --public-host)
# --phase 5 also runs KA16 between KA11 and KA12 (the long row: about 15 minutes, 11 of them the timed producer/consumer run).
# EPC requires a dedicated disposable mounted data disk. Set EPC_UUID from
# the independently verified filesystem UUID of that disk, not the system disk.
scripts/gate-identity.sh --edition-dir /opt/krate/epc --wipe --no-static --no-screenshots --candidate <sha> \
  --epc-data-dir /data --epc-data-fs-uuid "$EPC_UUID" # reduced, unbound RHEL/Rocky bundle smoke
scripts/gate-identity.sh --edition-dir /opt/krate/epc --wipe --candidate <sha> --repo ~/gate/repo \
  --epc-data-dir /data --epc-data-fs-uuid "$EPC_UUID" # full inventory; add --phase 5 for Kafka authentication
# on a vzNAT VM fixture, the Mac vantage (drives the guest runner through the rendezvous;
# W5/W6/W7 enter the inventory only under this vantage; the Mac side needs the installed
# Google Chrome and a PW_MODULES playwright 1.60.0 checkout, see scripts/gate/mac/package.json):
scripts/gate/mac/run-vm-gate.sh --vm krate-p4-topo1 --phase 4c --public-host krate-oi.test \
  --guest-root /home/<guest-user>/gate --candidate <sha> \
  --epc-data-dir /data --epc-data-fs-uuid "$EPC_UUID" # the launcher starts the agent and detached guest run
scripts/gate-identity.sh --edition-dir /opt/krate/epc --wipe --phase 4c --public-host krate-oi.test \
  --browser agent --rendezvous /home/<guest-user>/gate/rdv --rendezvous-nonce <the launcher's token> \
  --candidate <sha> --repo /home/<guest-user>/gate/repo \
  --epc-data-dir /data --epc-data-fs-uuid "$EPC_UUID" # the bound guest command it runs
```

Two invocations exist for a bundle host. The reduced one, `--no-static
--no-screenshots --candidate <sha>`, leaves S1–S4 and X1 out of the inventory
(NOT_RUN: not validated on that host, only on the host whose receipt has them
PASS); run it when the prerequisites below are not on the host, because
without the two skip flags the rows stay inside the inventory and the verdict
can never be PASS: S1 is NOT_RUN without a Makefile and S3 without the
shellcheck image (INCOMPLETE), S2 (no git metadata), S4 (no `scripts/`) and X1
(no browser image) FAIL. Without `--repo` nothing compares the installed product with the
candidate, so the reduced run is `bound: false`: a smoke run, never a sign-off receipt. The
full one adds `--repo DIR`:
the static block (S1–S4) runs against a checkout whose HEAD is the
`--candidate` commit. The bundle's edition directory itself carries no git
metadata; the runner binds it by comparing every installed product file with the
candidate in that checkout ("product byte binding" below). The full inventory needs, in
addition, a `git` executable and that separate checkout (a `git clone -b
<branch>` of a `git bundle` carried into the air gap), `gmake`, `shellcheck`
(the `koalaman/shellcheck:v0.9.0` image behind a `shellcheck` wrapper on
`PATH`), `docker compose`, and an nginx image for `check-identity`'s render
check: the pinned `nginx:1.27-alpine@sha256:…` reference does not resolve after
`docker load` (the registry digest is not preserved), so set
`KRATE_CHECK_NGINX_IMAGE` to the image the bundle loaded (the `NGINX_IMAGE`
value of the installed `.env.template`); the runner derives that reference itself
from the loaded template for the rows that need it (the S1 `gmake check` chain
and the S4 checker row), and
the check names the image it rendered with in the
run log, and the S4 evidence reads `check-identity rc=…; py_compile of N gate helpers rc=…`. X1 needs the
`krate-harness/playwright:1.60.0` image loaded from a saved archive (3.8 GB on
disk, 0.94 GB gzipped, arm64), and J7 needs root. On a `--phase 4c --browser agent` run
on a vzNAT VM fixture its W5–W7 rows need neither image: W5 and W6 run from the Mac
(`scripts/gate/mac/`: the installed Chrome and its Playwright module live there)
and W7 reads the guest's firewall, so that archive is not loaded into the guest
for it; its S4 row still renders with the nginx image unless `--no-static` is given. The 4a/4b stories (U15, X3, X4) still run in the guest's container
vantage and need the archive; their Mac vantage is the story started on the Mac
with `GATE_BROWSER_MAC=1`, as the X1 row describes. The AG rows (below) need the air gap of the host's provisioning: the `krate-airgap` unit (`airgap.sh install`, v2.2 or later), its install record (`phase4_airgap.py install-record`), the bundle's python image and root or passwordless `sudo` for `iptables` and `journalctl`; without them they FAIL.

The runner refuses to start when another Krate installation runs on the host or
when monitoring volumes of the edition's project already exist, because it would
destroy them. On a bundle host there is no git: `--candidate <sha>` states the
commit, and only `--repo` lets the runner compare the installed product bytes with
it. A stated candidate without `--repo` is `bound: false`, so the reduced run's
verdict is at best INCOMPLETE; with `--repo`, a product byte mismatch refuses the
run before anything starts, and the comparison is repeated at the end.

Prerequisites: Docker with Compose ≥ 2.20.2, python3, openssl, curl; the
candidate's images on the host (`krate/kafka-ui:1.5.0-sso.9` built with `make
kafbat-ui`); nothing else from Krate running on the host (the product allows
one Keycloak deployment per Docker host: a second `keycloak_db_data` volume or
the fixed `krate-proxy` name makes `identity up` refuse). The screenshot story
builds a small harness image once (`krate-harness/playwright:1.60.0`, network
needed that one time). Phase 3 (`--phase 3` or `all`) adds a stand-in enterprise
IdP, `scripts/gate/stub_idp.sh`: a second Keycloak started from the edition's own
`KEYCLOAK_IMAGE` (on a bundle host the loaded offline tag; nothing is pulled),
realm `pingstub`, published on `127.0.0.1:18443` only (`--stub-port N` when that
port is taken) and joined to the fixture's `identity-egress` network under the alias
`pingstub`; its certificate and secrets are generated per run under the receipt's
state directory (0600) and removed with it when the run does not keep the fixture;
a run with `--keep` preserves that directory (mode 0700) for the kept fixture's
post-run consumers, and the operator's release of the fixture removes it. A missing
image, a taken port or a
missing network fails every Phase 3 row with that reason (the rows stay in the
inventory; they are never silently NOT_RUN).

The run takes about 35 minutes for Phase 1 (eleven Keycloak start cycles),
about 15 minutes for Phase 2 and about 10 minutes for Phase 3 (the stand-in's
start and three Keycloak recreations). Output: `harness/gate-receipts/<edition>-<sha>-<time>/`
with `receipt.md` (the table below, generated), `receipt.tsv`, `run.log`
(every command output, secret values replaced by `<redacted>`) and
`screenshots/*.png` with `manifest.json` captions. A run with `--keep` leaves its
state directory (`.state`, mode 0700: the stand-in's material and the enrolled
users' state including `secrets.txt`, mode 600) inside the receipt folder for the
kept fixture's post-run consumers.

The runner's fixture reset removes the run's own state (`.env`,
`auth/keycloak`, `auth/ui/runtime.yml`, the journal, the identity lock,
`certs/`, the monitoring `.env`); a path left root-owned by an earlier run is
then removed with `sudo -n rm -rf` too, and when even that fails the run
refuses with the path in its log instead of continuing on an unclean fixture.
The reason such leftovers can exist at all is the docker daemon creating an
absent bind-mount source root-owned at container create, so the editions'
Compose files mount the `auth/` and `certs` sources with
`create_host_path: false` — a start without the CLI's own prep refuses, and no
daemon-created directories appear. One run at a time: a second runner refuses
while the fixture's identity lock is still held for a live run, and the Mac
launcher checks for a still-live runner on the guest before spawning another.
The runner itself also takes a per-fixture run lock (the edition dir's
`.gate-run.lock` plus a `${TMPDIR:-/tmp}/krate-gate-run/<project>.lock`),
covering the gap between those two layers: the identity lock exists only while
an identity command runs, and the guest-side live-runner scan needs `/proc`
(a Mac local run has none), so without the run lock a second runner on the same
fixture or Compose project could interleave and tear down the first run's
fixture mid-row. A stale lock (its holder pid gone) is taken over — but not for
its first 60 seconds: a lock younger than that reads as live even with a dead
pid, so an operator who kills a run and restarts at once is refused with the
dead pid for that minute (the write window between the pid write and the atomic
rename) instead of the restart silently stealing the lock. A live one makes the
second runner refuse with the holder's pid and exit 2. The locks are held through
teardown and receipt finalization — a runner keeps them while it stops children,
runs `compose down -v`, removes the volumes, auth state and certificates, and
writes its receipt — and releases them in `finish()` after the receipt is on disk,
so a second runner cannot start its fixture while the first is still deleting those
resources (the Mac local mode has no `/proc` scan to see a tearing runner).

## What a receipt binds the results to

| field | meaning |
|---|---|
| candidate commit | `git rev-parse HEAD` of the fixture checkout, or, on a bundle host without git, the `--candidate` sha resolved in `--repo` with the installed product bytes compared (product byte binding row); a stated sha without `--repo`, or neither, → `bound: false` and the verdict is INCOMPLETE. With `--repo`, the row also names the checkout's HEAD the static block ran on (it must start with the candidate sha) |
| edition file digests | sha256 (16 hex) of `krate`, `docker-compose.yml`, `.env.template`, `nginx.conf`, `nginx-stream.conf`, `sso/identity.py`, `sso/preflight.py`, `sso/activate.sh`, `sso/probe.py`, `sso/configure-dual.py` of the fixture: what was tested, for reference; the comparison with the candidate is the next row |
| product byte binding | Bundle host with `--repo`: `scripts/gate/candidate_binding.py` compares the source files `make bundle` copies (including the edition CLI, Compose, proxy and local auth config, EPC storage files, SSO helpers and guides, licenses, monitoring, Studio launchers and UI, and authored OAuth client files) byte for byte with the candidate commit in `--repo`. The two `.env.template` files are compared after replaying the bundle's `*_IMAGE` rewrite from the installed `images.lock.tsv`, whose source references must be exactly the images the candidate pins, each mapped to a `krate-offline` runtime tag. A mismatch refuses the run before anything starts; the comparison runs again at the end, and a difference then makes the verdict INCOMPLETE and `bound: false`. The helper also requires `krate` to be executable, each runtime tag's image in Docker to carry the lock's image id, and no file the candidate does not ship in the directories the product loads wholesale (`monitoring/` trees and top level, `sso/`) or in the bundled `docs/`, `ui/`, and OAuth client source directories; a scanned directory the helper cannot list (other than `__pycache__`) makes the comparison fail. Run it as root (the runner on a VM does): a `__pycache__` it cannot list is skipped, and the bytecode in `__pycache__` is not compared, while Python can load an unchecked hash-based `.pyc` without comparing it with its source. The image id comparison assumes the build host and this host use the same Docker image store. Not compared: other file modes, `.bundle-arch`, `images/*.tar`, `docker-offline/`, the generated OAuth client JAR and its image-derived libraries, notices and JRE, the lock columns after `image_id`, operator site files (`.env`, `monitoring/.env` and its `monitoring/.env.*` temporaries, `auth/` beyond `auth/ui/local.yml`, `monitoring/auth/` beyond `local.ini`, `sso/site*.json` directly in `sso/`), `*.pyc` in `__pycache__`, and files outside the scanned directories (such as the edition's top level beyond the files listed). On a git checkout (the edition's `krate`, `docker-compose.yml`, `.env.template`, `nginx.conf` and `nginx-stream.conf` tracked): the tracked files of the commit (dirty tracked files must be empty). Without `--repo` on a bundle host: not compared, `bound: false` |
| dirty tracked files | `git status --porcelain --untracked-files=no` of the whole fixture repository at run time, unfiltered (must be empty for a sign-off receipt; `unknown` without git; with `--repo`, the checkout's dirty state is listed after `--repo:`) |
| images | every `*_IMAGE` value of the installed edition template: digests on a git checkout, the offline runtime tags on a bundle host (compared through the product byte binding row) |
| runner | gate version, sha256 of `scripts/gate-identity.sh` and one digest over `scripts/gate/*.py`, `*.mjs` and `*.sh` (file list, sorted; `stub_idp.sh` is bound by this digest and linted by S3 with the runner), plus the commit (and dirty state) of the repository the runner was executed from |
| host | OS, Docker, Compose, python, openssl versions |
| browser vantage | the `--browser` mode of the run (`container` unless `--browser agent` was given); under an agent run it also names the directory holding the rendezvous, `vm_ip`, `mac_src_ip`, the hello age and the clock skew (never the nonce). The row is written in every receipt, agent run or not |
| verdict | PASS only when no test failed, every id of the selected inventory passed, and the candidate is bound. The inventory is `REQUIRED_P1`; `REQUIRED_P2` is added unless `--phase 1`; `REQUIRED_P3` with `--phase 3` or `all`; `X1` unless `--no-screenshots`; `S1`–`S4` leave it under `--no-static`. For a Phase 4 slice (`--phase 4a\|4b\|4c`) the inventory is `REQUIRED_P1` plus the slice's own list (`REQUIRED_P4A`/`REQUIRED_P4B`/`REQUIRED_P4C` — no Phase 2/3 ids, and `X1` is not part of it); with `--session-max-hours N` it is `REQUIRED_P1` plus U27 and K37 (4a) or U27 and V23 (4b) only, and the receipt names N; `X3`/`X4` leave it under `--no-screenshots` like `X1`; `W3` leaves it on a Linux host without root (or sudo) or without iproute2, and `W5`/`W6`/`W7` leave it without the Mac vantage (`--browser agent` on a vzNAT VM fixture; both are the J7 pattern — the Mac always runs its `W3` variant, and `W5`–`W7` are decided by the VM receipt). On a bundle host (an installed bundle on Linux) `AG1`–`AG5` join every inventory; on the Mac and on a git checkout they are NOT_RUN rows outside it. Ids outside the selected inventory, and J7 on a host without root or sudo or without a `logrotate` binary (the runner computes this up front), are NOT_RUN rows that carry information but do not decide. A selected id that is FAIL gives FAIL; NOT_RUN or absent gives INCOMPLETE. Only an agent run adds a `vmip` row at the end (the fixture's NIC address must still be the hello's — a change voids the binding); the `browser vantage` receipt row is written in every receipt |

The required inventory is declared in the runner before anything runs
(`REQUIRED_P1`, `REQUIRED_P2`, `REQUIRED_P3`, `REQUIRED_X`, and for the Phase 4
slices `REQUIRED_P4A`, `REQUIRED_P4B`, `REQUIRED_P4C` with the session-maximum
lists `SESSION_P4A`/`SESSION_P4B`): a test that never reports cannot
pass by absence. Secret values never travel on a command line (the runner reads
`.env` in the shell, passes secrets through the environment or 0600 files, runs
every helper with `python3 -I`, and works under `umask 077`); the receipt files
and `run.log` are redacted from the list of every secret value seen.

## Criteria and their tests

The letters are the criteria; the handover sentence each comes from is quoted.
Every id is one row of the receipt.

### S: the candidate is statically sound

| id | test | pass condition |
|---|---|---|
| S1 | `gmake check` (syntax, shellcheck, digest pinning, Compose rendering of every stack, offline policy, and `identity-check`: `scripts/check-epc-storage.sh`, `scripts/check-identity.py` and the regression guards of `scripts/check-wave1-regression.py`, whose failure fails `identity-check` and with it `gmake check`) | exit 0 |
| S2 | `git diff --check` | clean |
| S3 | shellcheck 0.9.0 (the CI version) on both CLIs, `sso/activate.sh`, the runner and `scripts/gate/stub_idp.sh` | exit 0 |
| S4 | `scripts/check-identity.py` (templates, realm plan, runtime plan, names, Compose, networks, monitoring binds, logrotate, CLI wiring, parity, zk frozen, writers, renewal incl. CA path and rollback, backup seal tamper, preflight refusals, exposure), and `py_compile` of every `scripts/gate/*.py` under the host's `python3` | exit 0, and every helper compiles |

### H: "Bootstrap only proven-pristine state using securely generated independent credentials. Missing environment text is not evidence that a stored credential is unused."

| id | test | pass condition |
|---|---|---|
| H1 | `gen-cert` on the fixture | exit 0 |
| H2 | master realm users right after the first `identity up` | exactly `KEYCLOAK_ADMIN_USER` (the temporary bootstrap admin is gone) |
| H3 | a fresh `.env` (template copy) over the existing database, then `identity up` | refused naming the missing keys; the stored database password still works afterwards (nothing was regenerated or rotated) |

### F: "identity health works without brokers. Use distinct startup, readiness, liveness and authentication probes. Readiness failure must not drive restart loops."

| id | test | pass condition |
|---|---|---|
| F1 | `identity up` from pristine state with no broker container | exit 0; running services are exactly `keycloak`, `keycloak-db` |
| F2 | `identity status` | exit 0 and one line per probe |
| F3 | `/health/started`, `/health/ready`, `/health/live` on management port 9000 and the realm on 8080, each queried separately from inside the identity network | four distinct 200s |
| F4 | authentication probe: `client_credentials` of `krate-cli` through the proxy | 200 (health and authentication are different probes) |
| F5 | `docker stop keycloak-db`: readiness vs liveness, `identity status`, Keycloak's restart count after 60 s, recovery when the database returns | `ready=503 live=200`; status exit 1; `RestartCount` 0 and state `running`; ready again and staying ready afterwards: three consecutive `identity status` successes at least 3 s apart within 240 s (Keycloak's readiness is its connection pool, which recovers connection by connection; a single UP probe followed by a DOWN one was seen once on the EPC VM), the seconds until the first success in the evidence |
| F6 | `identity status` after recovery | exit 0 (the command's own status, with its lines as evidence) |

### G: "Protect every relevant link: trusted browser-facing HTTPS and issuer URLs; explicitly trusted proxy headers; private management endpoints; database TLS with certificate and hostname verification. … audit and close reachable unauthenticated backing-service paths, including published monitoring endpoints."

| id | test | pass condition |
|---|---|---|
| G1 | `docker port` of keycloak and keycloak-db | nothing published |
| G2 | proxy paths sent as-is (`curl --path-as-is`): realm discovery and account console; admin console, master realm, metrics, health, bare `/identity`; a dot segment that lands on the master realm; a dot segment that lands on an allowed path; a path parameter (`;x=1`) | 200, 200; the blocked paths 404; `../master` 404 (the normalised target is blocked); `../krate/account` 400 and `;x=1` 400 (refused before any target) |
| G3 | network membership and addresses: keycloak-db on `identity` only; keycloak on `identity` + `identity-egress`; `identity` internal with the configured subnet and `ip_range`; proxy at `KRATE_IDENTITY_PROXY_IP` = `KC_PROXY_TRUSTED_ADDRESSES` | all equal to the configuration |
| G4 | a dynamically addressed container on `identity` | its address is inside `KRATE_IDENTITY_IP_RANGE` and is not the proxy address |
| G5 | name resolution of `keycloak` from the brokers' network | no such name |
| G6 | forged `X-Forwarded-For: 9.9.9.9` sent straight to keycloak:8080 by a non-proxy peer | the Keycloak event records the peer's own address, not 9.9.9.9 |
| G7 | the same header sent through the proxy | the event records neither 9.9.9.9 nor the peer: nginx replaces the header with the real client address |
| G8 | database TLS from a client container: plaintext, `verify-full` against the generated CA, wrong password | plaintext rejected by `pg_hba`; `t\|TLSv1.3`; wrong password rejected |
| K27/K28 (Phase 2) | Kafbat's `/metrics`, `/actuator/*`, `/logout/connect/*` through the proxy; anonymous API call | 404; redirect to the Keycloak login |
| M1/M2 (Phase 2) | `monitor up`: Prometheus and Loki bind addresses; kafka-exporter's networks | 127.0.0.1 only; Grafana unchanged; exporter on the brokers' network, not on `identity` |

### A and B: "local account lifecycle and MFA work; unauthorized users are denied"

| id | test | pass condition |
|---|---|---|
| A1 | `users add` (viewer, admin with email, no group, viewer) then `users list` | all four listed, enabled |
| A2 | `users groups`; `users add 'bad name'`; duplicate `users add` | admin group shown; both refusals |
| A3 | first login through the proxy with the temporary password (headless browser flow, `scripts/gate/keycloak_login_flow.py`): TOTP enrolment, forced password change, second login asks for the OTP, wrong OTP refused, old password refused | all steps observed; ID token `aud=krate-ui`, `groups=[viewer group]`, `expires_in` 300 or 299 (the 300 s lifespan less the second that may pass between issue and read) |
| A4 | `reset-password` then login with the previous password | refused |
| A5 | `users list` at the end of the ladder | exit 0 |
| B1 | claims contract: admin user → `groups=[admin group]`; user without group → no `groups` claim | as stated (nothing to map a role from) |
| B2 | correct password + OTP accepted; wrong password refused | accepted; the refusal is the login form again carrying `Invalid username or password.` (an OTP prompt, a required-action page or a 5xx is not a refusal) |
| B3 | `users disable`, login, `users enable` | disable exit 0; the login form carries `Account is disabled`; enable exit 0 |
| B4 | direct password grant on `krate-ui` | 400/401 (standard flow only) |
| B5 | five rapid wrong passwords | brute-force detection reports the account temporarily `disabled: true` (Keycloak's quick-login check locks after two rapid failures; later attempts are not counted) |
| B6 | `reset-password` | a new temporary password is issued (shown once) |
| B7 | login with the one-time code of the previous 30-second step | accepted: the realm's look-ahead window is 1 (Keycloak's documented default; the plan now sets it, the import otherwise leaves 0) |

### C: "restart/reapply preserve identity and secrets"

| id | test | pass condition |
|---|---|---|
| C1 | identical `identity up` rerun | `No changes`; `.env` digest unchanged |
| C2 | `docker compose restart keycloak`, then `users list` and `identity up` | users present; `No changes` |
| C3 | `identity down` + `identity up` | users present; an enrolled user logs in with password + OTP |
| C4 | `identity renew-db-tls` | new expiry, chains to the CA, `.prev` discarded, journal `renew-db-tls ok`, Keycloak ready |
| C5 | `renew-db-tls` with an injected restart failure (a `docker` wrapper on `PATH` fails `compose restart`) | exit 1; `server.crt` byte-identical to before; `.prev` consumed; journal `renew-db-tls rolled back`; `keycloak-db` reports `healthy` on the old certificate |
| C6 | `otpPolicyLookAheadWindow` set to 0 in Keycloak behind the CLI's back, then `identity up` | window back to 1 from the realm plan; journal `up reconciled realm policy` |

### I: "Implement credential-specific changes through the authoritative store and verify the consumer. Editing .env or regenerating realm JSON is insufficient evidence."

| id | test | pass condition |
|---|---|---|
| I1 | `rotate KEYCLOAK_DB_PASSWORD` | old password rejected by PostgreSQL, new accepted, Keycloak ready |
| I2 | `rotate KEYCLOAK_ADMIN_PASSWORD` | old refused by kcadm, new lists the master users |
| I3 | `rotate KEYCLOAK_CLI_CLIENT_SECRET` | `users list` works, new secret authenticates, `identity up` → `No changes` |
| I4 | `config set KEYCLOAK_DB_PASSWORD=…` on a live database | refused with the `rotate` hint |
| I5 | `rotate KEYCLOAK_ADMIN_PASSWORD --value` fed the database password's value | refused naming `KEYCLOAK_DB_PASSWORD`; `.env` unchanged; the admin still logs in |

### D: "a database/configuration restore is demonstrated"

| id | test | pass condition |
|---|---|---|
| D1 | `identity backup` | file mode 600, magic `krate-identity-backup/1` |
| D2 | `identity restore` while Keycloak runs | refused |
| D3 | a tampered archive (one bit flipped); a wrong passphrase | both refused before decryption (`integrity check failed`) |
| D4 | after a secret rotation and a marker user: `identity down`, `identity restore` | marker gone, earlier users present, Keycloak verified |
| D5 | the restored `.env` | `KEYCLOAK_CLI_CLIENT_SECRET` back to the backup's value, `KEYCLOAK_DB_PASSWORD` untouched (a database role, not part of the dump); journal `restore reconciled` |
| D6 | restore on a host with another `KEYCLOAK_PUBLIC_URL` (`https://recovery.example.test/identity`), then the original URL and `identity up` | the `krate-ui` redirect URI follows the new host; journal `restore reconciled krate-ui urls`; `identity up` reconciles it back |
| D7 | `identity backup` with a 5-character `KRATE_BACKUP_PASSPHRASE` | refused (`at least 8 characters`); no archive written |

### E: "failure injection reveals no false success, secret leakage or silent replacement"

| id | test | pass condition |
|---|---|---|
| E1 | wrong `KEYCLOAK_DB_PASSWORD` in `.env` on an existing database | `identity up` exit 1; `.env` still holds the wrong value (not regenerated); the value appears in neither the output nor the journal |
| E2 | `server.key` removed | refused as incomplete; no new key written |
| E3 | wrong `KEYCLOAK_ADMIN_PASSWORD` in `.env` | `identity up` exit 1 with the `recover-admin` hint; `recover-admin` refused while running; after `identity down` it recreates the admin; master users = the admin only |
| E4 | the master admin deleted in Keycloak (lost admin) | `identity up` exit 1; `recover-admin` after `down` recreates it |
| E5 | database volume present but no master realm (a failed first run) | `identity up` detects it and bootstraps; the temporary admin is removed |
| E6 | the identity lock held by a live process; then that process dies | the command is refused naming the pid; afterwards the stale lock is removed and the command proceeds |
| E7 | two mutating commands started at the same instant | refusals + created = 2 with at least one created: one refused and one created, or both serialised; never two half-made users (the deterministic lock proof is E6) |
| E8 | `krate stop` while an identity command holds the lock and `KEYCLOAK_ENABLED=false` | refused naming the pid; keycloak and keycloak-db untouched |
| Z1/Z2 | every secret value seen during the run (each `.env` and `monitoring/.env` password, secret, passphrase and key before and after rotations, the backup passphrase, every temporary password, every enrolled password and TOTP seed) searched in the raw log (temporary passwords: outside their one-time display line), the journal, the plan files, the receipt rows, the screenshot captions and the keycloak, keycloak-db, kafka-ui, proxy and monitoring logs | 0 hits. The row fails, whatever the scan found in the files it could read, when the Docker listing fails, when `keycloak` or `keycloak-db` has no container (`kafka-ui` and `proxy` are searched when they exist), when a container's logs cannot be read, when a scan input that exists cannot be opened (the raw log, its copy without the display lines, the journal, the receipt, the screenshot manifest, a saved monitoring or stand-in log, a file or directory under `auth/keycloak`; a missing raw log counts), when a monitoring or stand-in log could not be captured (run_phase2 and run_phase3 name each such log in `logs-not-captured.txt`, and the row lists it) and when there are no secret values to search; the evidence names the logs and inputs that were not read. |

### J: "Make configuration planning pure and application explicit: validate prerequisites before mutation, lock concurrent applies, stage a complete generation, redact diffs and journal transitions."

| id | test | pass condition |
|---|---|---|
| J1 | a Docker network already covering the identity subnet (named `<project>-gate-clash`, removed by the gate), then `identity up` | refused naming the network, `KRATE_IDENTITY_SUBNET` and `KRATE_IDENTITY_PROXY_IP`; no container created |
| J2 | the same with `start` | refused the same way; no container created |
| J3 | journal after the first `identity up` | `up bootstrapped` |
| J4 | `krate-realm.json` | placeholders only, none of the secret values |
| J5 | journal lines of `users add` / `reset-password` | user names only |
| J6 | `identity logrotate` | renders the drop-in for this journal |
| J7 | `identity logrotate --install` and `logrotate -d`; the gate removes the installed drop-in again | accepted (root; informational on a host without root, proven on the Linux VM) |

### X: the end user's view (owner rule 10)

| id | test | pass condition |
|---|---|---|
| X1 | a real browser (Playwright; two vantages, `scripts/gate/browser-launch.mjs`): the walked container vantage (Chromium in the harness container reaching the published proxy port through the Docker host gateway) or, with `GATE_BROWSER_MAC=1`, the Mac vantage — the installed, signed, headed Google Chrome with a fresh profile, the fixture certificate pinned through Node with the name check on, and Chrome's own certificate interstitial (Advanced + Proceed; the recorded code proves only that the chain has no trusted root — name and date validity come from the pin and the served-certificate assertions): account console asks to sign in → [Mac vantage: the certificate interstitial] → login form → TOTP enrolment (QR code and secret masked before the capture) → forced password change → signed-in console → second login asks the OTP → wrong OTP → wrong password → disabled user → admin console, master realm and metrics blocked | every step's outcome asserted (OTP prompt without a password field, `Invalid authenticator code`, `Invalid username or password`, `Account is disabled`, HTTP 404 on the three blocked paths; Mac vantage: the interstitial carries `net::ERR_CERT_AUTHORITY_INVALID`, one Advanced+Proceed covers the host, no external-host attempt appears in `external_attempts`); the story needs both users; 11 PNGs in the container vantage, 12 with the interstitial shot in the Mac vantage; captions and the assertions in `manifest.json`, the browser/certificate facts in `browser.json` |

### K: Phase 2, "the first UI uses the Keycloak issuer in local mode and enforces approved roles at its backend"

| id | test | pass condition |
|---|---|---|
| K1 | `auth configure --local`, `config set KAFKA_UI_AUTH_CONFIG=runtime.yml`, `start`, `auth apply` | all exit 0 (preflight inside apply); broker containers untouched; `runtime.yml` has no shared login |
| K30 | a second `auth apply` | kafka-ui container unchanged; prints `unchanged … sessions kept` |
| K2–K26, K31, K32 | the Kafbat authorization ladder, `scripts/gate/phase2_kafbat.py` (viewer reads; every RBAC-checked mutation refused by the backend with 403, the Schema Registry and Kafka Connect requests failing earlier with 400 or 500 because Krate deploys neither and being counted apart; admin mutates; no-group user refused at login; disabled user refused; shared login absent; ID-token issuer/audience checks; identity = `sub`; CSRF; POST-only logout ending the Keycloak session; back-channel logout measured; disabled user's session lifetime measured; open-redirect and proxy-header spoofing; both-groups user = administrator; group rename in `.env` leaves the realm alone; K31: XSRF cookie `Secure`, not HttpOnly, rotated at login; K32: error bodies carry no stack trace; the viewer's `GET /api/config` 403 is part of K2) | each case PASS with the observed status codes and measured seconds in the evidence |
| K27 | public proxy paths as-is: `/metrics`, `/actuator`, `/actuator/`, `/actuator/health`, `/actuator/prometheus`, `/actuator;x/prometheus`, `/logout/connect`, `/logout/connect/back-channel/keycloak`, `/api/clusters;x`, `/api/clusters` | 404 for the seven blocked paths (the base paths and the paths below them), 400 for the two path parameters, 302 for the API |
| K28 | anonymous `/api/clusters` | redirects to `/oauth2/authorization/keycloak` on the public origin |
| K33 | `Host: evil.example.test` on the public port (Keycloak sign-in mode sets `KRATE_PROXY_PUBLIC_HOST` to the public authority, port included; the raw header is compared); the public authority as Host; plain HTTP on the HTTP port with `Host: localhost` | 444: connection closed without a response (curl exit 52); the public authority answers 302; plain HTTP answers 301 to the public origin (the HTTPS port carried by the public authority, not by the plain-HTTP Host) |
| K34 | `gen-cert` then `auth apply`, then a second `auth apply` | `KRATE_PROXY_CONF_SHA` changed and the proxy container was recreated; the second apply keeps the container; the proxy serves |
| K35 | helper (`scripts/gate/phase2_kafbat.py`, `k35_support_reach`): what a signed-in viewer reaches beyond reading Kafbat — `POST /api/config/relatedfiles` (with an administrator's call as the control) and `GET /api/config`; nine expression payloads through `PUT /api/smartfilters/testexecutions` and the control payload `true`; the viewer's own access token against the Keycloak admin API through the public proxy and from inside the `identity` network, with the `krate-cli` token as the control; nine further non-GET operations of the Kafbat v1.5.0 contract; and a census of every container that carries the fixture's Compose project label | the viewer's upload answers 403 and `ls /etc/kafkaui/uploads` in the kafka-ui container answers the same way before it, after it and after the administrator's call (the directory listed, or absent all three times); the administrator's call answers 400 `Dynamic config change is not allowed`, so the viewer's 403 is the role check and not a refusal of every caller, and with dynamic config off nobody uploads; `GET /api/config` answers 403; each of the nine payloads answers HTTP 200 with a non-empty `error` and never `result: true`, and `true` evaluates to `true`; the viewer token gets 404 on `/identity/admin/realms/krate/users` and on the master realm's token endpoint through the proxy, 403 on GET and on POST of the admin users path inside the identity network while the `krate-cli` token reads the same path with 200, and the probe user does not exist afterwards; none of the nine further operations answers 2xx; the census has no `docker.sock` mount, no privileged container, no `pid: host` and no `cap_add`, and contains `kafka-ui`, `keycloak`, `keycloak-db`, `proxy` and a broker. The census covers this Compose project only: the monitoring project (node-exporter runs `pid: host`, monitoring-init carries `cap_add`) and the other containers of the host are outside it, and no container count is asserted. Hand walk (no candidate-bound gate receipt yet): `ls` exited 2 with "No such file or directory" all three times; of the nine further operations the stream-application ACL answered 403 and the others 400, 404 or 500 (no Schema Registry, Kafka Connect or graph store is deployed); the census counted 8 containers in the Phase 2 state and 10 once idp-watch and the Phase 3 stand-in existed |
| K36 | helper (`scripts/gate/phase2_kafbat.py`, `k36_open_session_revocation`): a role removal and a disable behind open Kafbat sessions — two users of the run sign in (one in the admin group, one in the viewer group); the first is taken out of the admin group in the realm and the second is disabled with `krate identity users disable`; both open sessions are probed at once and then every 20 s until 330 s have passed (`K36_EVERY`, `K36_WINDOW`), the former administrator also creating and deleting a topic at the first poll from 5 s on and at the last poll; then `krate identity users logout` for each user and a new sign-in of each; the group, the user and the topic are put back afterwards | the premise line reads the Kafbat idle limit (`server.reactive.session.timeout`) and `auth.oauth2.max-session-lifetime` out of `runtime.yml`; every poll answers 200 for both open sessions through the whole window, the former administrator's permission entries equal the set read before the change at every poll, and both topic create/delete rounds answer 200/200: nothing ends an open session early (what bounds it is the idle limit, which K22 waits out, and the session maximum, row K37); each `users logout` exits 0 and the old `SESSION` stops answering 200 within 5 s of its return (`K36_LOGOUT_BOUND`); the next sign-ins are refused, the user without a group at Kafbat's `/login?error` and the disabled user by the realm with "Account is disabled"; a restore step that fails fails the row. Hand walk (no candidate-bound gate receipt yet): 18 polls from 3 s to 345 s, all 200 for both sessions, the 11 permission entries unchanged at each; `users logout` returned in 2.39 s and 2.13 s and each old `SESSION` answered 302 0.01 s later |
| K37 | helper (4a `--session-max-hours N` companion only: `scripts/gate/phase4_kafbat.py`, one `--prepare-only` pass after the Grafana helper's, then `--prepared --only K37 --session-max-minutes 60·N`) | M = 60·N min, counted from the first request of the sign-in; the viewer `p4kmax` signs in to Kafbat (the TOTP codes come from the per-user ledger) and requests `/api/clusters` every 30 s, so the idle limit never applies. `cadence_60s`: the first request is within 60 s of the sign-in and none are more than 60 s apart; `early_200`: every request before M−1 min answers 200; `refused_M10_M60`: the first request at or after M+10 s, no later than M+1 min, is a 302 to `/oauth2/authorization/keycloak`, every refusal on the way (the one that ended the session included) is such a redirect, and no 200 follows the first refusal; `ended_logged`: the Kafbat log gained `Ended a session that reached its maximum lifetime of PT<N>H` (so the refusal is the maximum's, not a restart or a logout); `stays_refused`: the dead `SESSION` cookie, sent alone 30 s later, is refused again; `new_login_ok`: a new sign-in of the same user in a new browser (password and TOTP) works and its first request answers 200. The preparation proves `auth.oauth2.max-session-lifetime` in `runtime.yml` is Nh, the realm's `ssoSessionMaxLifespan` is 3600·N and the running Kafbat's last start logged `Absolute session lifetime: PT<N>H`. Runs in parallel with U27, about M + 3 min |
| M1/M2 | see G above | |
| K17 | EPC | informational row (`owned by runner`): the EPC Compose rendering and CLI parity are S1/S4; the EPC runtime is the Phase 1 gate run inside the Rocky 9 VM (`--no-static --no-screenshots`, receipt under `harness/gate-receipts/epc-vm-<sha>/`) |

### P: Phase 3, "PingFederate brokering applied to the realm" (owner decisions D1–D4 of the Phase 3 contract)

The stand-in IdP (`scripts/gate/stub_idp.sh`, above) plays PingFederate: users
`ping-viewer` (AD group APP-KAFKA-VIEWERS), `ping-admin` (APP-KAFKA-ADMINS),
`ping-both` (both), `ping-none` (none), a `groups` claim, client `krate-keycloak`
whose redirect is the realm's broker endpoint. The rows run on the Phase 2 stack
(brokers, Kafbat in `runtime.yml` mode, proxy, identity). P1–P4, P14, P15 and P18 are
the runner's (CLI, `.env`, journal, container state and `scripts/gate/phase3_realm.py`,
which reads the realm's brokering state through kcadm as the master admin and
compares it with the plan file; P18's sign-in attempts run through
`phase3_broker.py --login-probe`, the same pinned-TLS browser as P5–P13's rows); P5–P13, P17 and P19–P27 are
`scripts/gate/phase3_broker.py`, a
headless browser that starts every sign-in at Kafbat's `/oauth2/authorization/keycloak`,
follows the hops through the realm to the stand-in's login form, posts the
credentials there and follows the way back, recording each hop; its TLS is pinned on
`certs/server.crt` and the stand-in's certificate, and a certificate that does not
verify fails every row (no unverified fallback). Secret values
(the stand-in's passwords and client secret, the local users' temporary
passwords) travel through 0600 files and the environment and are redacted
from every published line.

The MFA stance of the brokered site is a decided contract (enforce-if-asserted):
the site file states exactly one of the two stances — `mfa_claim_name`/
`mfa_claim_value` (Keycloak's IdP-side "Verify essential claim" then refuses a
PingFederate sign-in whose ID token lacks the claim or whose value does not match,
before any user is created, OIDCIdentityProvider.java 26.8.0:490-512, the claim
read from the ID token only) or `mfa_not_asserted: true` ("MFA enforced at Ping
only"). `krate auth configure` refuses a site file that states neither, and the
preflight refuses a plan file that does, so nothing continues over an unstated
choice. The three claim-filter keys are managed by the plan: when the plan carries
no claim pair (the site switched to the opt-out), `auth apply` updates the live
provider, and that update replaces the provider's configuration, which clears
them. The stand-in's site file opts out (`mfa_not_asserted`); P18 asserts the
refusal mechanism at the stand-in with a negative control through the real flow
and no forge (no forge sidecar, which would sign ID tokens with and without the
claim, exists at this commit; the row uses the applied plan instead). P18 has
been walked by hand on a live fixture — the base IdP-MFA probes and the stance
sequence. A gate receipt bound to a candidate commit does not exist for it yet. The realm
token's `acr` claim is picked up in the Phase 2 login helper at
`scripts/gate/keycloak_login_flow.py:132` (`:128` is that file's
`code exchange failed` assertion); the P18 row cites the `:132` line.

| id | test | pass condition |
|---|---|---|
| P1 | `auth configure <site.json>` with the stand-in's site file (after removing the Phase 2 `runtime.yml`, which configure refuses to replace) | exit 0; `auth/keycloak/pingfederate-idp.json` has the D2/D3 shape (`phase3_realm.py --shape`): provider `pingfederate` with `firstBrokerLoginFlowAlias` `krate first broker login`, `syncMode FORCE`, `enabled`/`trustEmail`/`storeToken` = true/true/false (Keycloak carries the e-mail verification PingFederate asserts; an unverified brokered user is refused by the Phase 4 UIs); flow `krate browser` = `auth-cookie` ALTERNATIVE 10, `identity-provider-redirector` ALTERNATIVE 20 with config `PingFederate redirect` → `defaultProvider pingfederate`, sub-flow `krate forms` ALTERNATIVE 30 = `auth-username-password-form` REQUIRED 10 + sub-flow `krate otp` CONDITIONAL 20 = `conditional-user-configured` REQUIRED 10 + `auth-otp-form` REQUIRED 20; flow `krate first broker login` = `idp-create-user-if-unique` REQUIRED 10 (every requirement and priority is asserted); `browserFlow` `krate browser`; two `oidc-advanced-group-idp-mapper` mappers with `syncMode FORCE`; the file carries the `${PING_KEYCLOAK_CLIENT_SECRET}` placeholder and none of the run's secret values |
| P2 | preflight `--mode runtime.yml` in ping mode (the stand-in's PEM in `auth/keycloak/truststores`, 644): without `PING_KEYCLOAK_CLIENT_SECRET`; with the PEM at 600; with the plan's `tokenUrl` rewritten to `http://`; then restored | the three runs exit non-zero naming `PING_KEYCLOAK_CLIENT_SECRET is not set`, `must be world-readable and writable by its owner only (chmod 644)` and `tokenUrl must be an https URL`; the restored run exits 0 (positive control). The secret is written into `.env` through the environment, never on a command line |
| P3 | `auth apply` with the plan, then a second `auth apply` | first apply exit 0; `phase3_realm.py --expect <plan>`: the provider (every non-secret config key), its two mappers (type, claims, group, syncMode), the four flows with each execution's authenticator or sub-flow, requirement and priority, the redirector's config and the realm `browserFlow` equal the plan (a top-level plan key outside these, such as `truststore`, is not compared); journal `apply reconciled identity provider`; the second apply exits 0, prints the line `Identity provider pingfederate: No changes` and adds no reconciliation line |
| P4 | the PEM added before P3; a second PEM added after P3; container ids and `KRATE_TRUSTSTORE_SHA` around each apply | the first apply recreated Keycloak (new container id) and set `KRATE_TRUSTSTORE_SHA` in `.env` and in the container's environment; the second apply (nothing changed) kept the container; a second PEM → recreated again with a new digest; journal `apply recreated keycloak: truststores changed`; the Keycloak log's truststore line is quoted |
| P5 | `ping-viewer` through the stand-in | lands in Kafbat with a session; permissions `TOPIC:VIEW,ANALYSIS_VIEW` only (no CREATE); `POST …/topics` 403; `GET …/topics` 200; hops recorded |
| P6 | `ping-admin` | topic create 200 (the topic is deleted again) |
| P7 | `ping-both` | topic create 200; its permission entries include every entry of `ping-admin`'s set (union of viewer and administrator = administrator) |
| P8 | `ping-none` | refused at Kafbat's callback: `/login?error` (no mapped role) |
| P9 | `ping-both` removed from APP-KAFKA-ADMINS and `ping-admin` removed from it in the stand-in (`stub_idp.sh remove-group`), then new sign-ins | `ping-both`: viewer only (create 403, list 200, realm groups = the viewer group); `ping-admin`: `/login?error`; syncMode FORCE re-evaluated the mappers at sign-in |
| P10 | the hop trails of P5–P7 and the brokered users' `requiredActions` | no realm hop answered 200 (every realm step is a redirect), no hop names `required-action`, `update-profile` or `review-profile`; `requiredActions` empty for the three users (D1: no Keycloak TOTP or profile page for SSO users) |
| P11 | break-glass (D3): Kafbat's authorization request to the realm as is; the same with `&kc_idp_hint=` (empty); the local user `gate3local` (made by `identity users add --admin`) posted on that form; the hint-less path again afterwards | default path 303 to `…/broker/pingfederate/login`; with the empty hint 200 with the login form; the local user's temporary password is accepted and the next step is its required action (`CONFIGURE_TOTP` or `UPDATE_PASSWORD`); the hint-less path still answers 303 to the broker login |
| P12 | local user `gate3clash` (`identity users add --viewer`) and a stand-in user of the same name signing in through the broker (D2) | the first-broker-login flow answers HTTP 409 at `…/login-actions/first-broker-login` with "User with username gate3clash already exists. Please login to account management to link the account." (seen live on the development fixture); the local user has no federated identity; the realm still holds exactly one `gate3clash` |
| P13 | `ping-viewer` signed in, Kafbat `POST /logout` (XSRF token), the realm end-session, then a new sign-in in the same browser | the logout redirects to Keycloak's end-session; exactly the session this browser made is gone from the user's realm sessions; the next sign-in's hops include `…/broker/pingfederate/login` and the stand-in (the realm asked the IdP; no cookie login) |
| P16 | the stand-in's client secret rotated (`stub_idp.sh rotate-secret`, new value in its 0600 file); a brokered sign-in; `identity rotate PING_KEYCLOAK_CLIENT_SECRET --value` with the value on stdin (the Phase 1 convention); a brokered sign-in | before the rotate the realm presents the old secret and `ping-viewer`'s sign-in fails at the realm (status and hop recorded); the rotate exits 0, prints the line `Identity provider pingfederate: secret updated`, journals `rotate PING_KEYCLOAK_CLIENT_SECRET applied to identity provider pingfederate` and `.env` carries the new value; afterwards `ping-viewer` signs in again with its federated identity kept (1 link, no clash page) |
| P17 | helper (`scripts/gate/phase3_broker.py`, `p17_token_negatives`; needs `--nginx-image`, the fixture's pinned `NGINX_IMAGE`, for a token-endpoint sidecar): token-validation refusals produced by settings alone, one resource changed at a time and put back with a proof after each — the live `pingfederate` provider's `issuer` set to another issuer (control: a comma list holding both); a hardcoded `aud` mapper added to the stand-in's client; the signature pinned to another realm's key, after a control with the signer's own key pinned; the token URL pointed at an nginx sidecar that answers 500; the stand-in client's `access.token.lifespan` set to 3 s with the token endpoint throttled through the sidecar (`/token-slow`); and a signing-key rollover in two shapes (a second key added: a sign-in inside the key-refetch window fails and one after it succeeds; a third key that signs from then on while the old key stays pinned). Every refused attempt is a stand-in user that has never signed in; the plan files are never touched | precondition: the live provider has `validateSignature` and `useJwksUrl` both `true` and the watcher is `HEALTHY`; every variant's sign-in ends `error` 502 at `/identity/realms/krate/broker/pingfederate/endpoint`, stores exactly one more `IDENTITY_PROVIDER_LOGIN_ERROR` event and creates no realm user; the Keycloak log of that attempt carries the variant's own line and none of the others': `Wrong issuer from token` / `Wrong audience from token` / `token signature validation failed` (and no `PublicKey wasn't found`) / `Unexpected response from token endpoint … status=500` / `Token is no longer valid`; the first rollover shape also logs `Won't load the keys for model` and `PublicKey wasn't found in the storage`; the sidecar logged exactly one request for `/token-500` with status 500, and `/token-slow` answered 200 after at least 4 s; every control signs in; after each variant the live provider, the stand-in's clients, mappers and keys and the sidecar are back at the snapshot taken first; the watcher's last transition time is the same before and after the row. Hand walk (no candidate-bound gate receipt yet): every variant answered 502 with the page "Unexpected error when authenticating with identity provider" and the event count rose by one each time |
| P14 | the plan file removed, `auth apply`, then Kafbat's default path | exit 0; `phase3_realm.py --expect-absent`: no `pingfederate` provider, no `krate …` flow, `browserFlow` `browser`; the journal gains a new `apply removed identity provider` line (its count is taken before this apply); the realm's authorization endpoint answers 200 with the login form (local login on the default path) |
| P15 | the plan file restored, `CONFIGURE_TOTP` `defaultAction` set to true behind the CLI's back (full representation PUT), `identity up` | drift confirmed before; `identity up` exit 0; afterwards `defaultAction` false and the realm matches the plan again (the provider re-applied after P14's removal); journal `up reconciled required action CONFIGURE_TOTP` and `up reconciled identity provider` |
| P18 | the MFA stance row (runner, after P16; walked by hand on a live fixture; no candidate-bound gate receipt yet): first the base IdP-MFA probes, run through `phase3_broker.py --p18-base ping-otp` and folded into this row's one verdict: two stand-in users of the run that must give a one-time code, the first posting the right code (control) and the second a wrong one; a bogus authorization code at the realm's broker endpoint; and the two IdP error callbacks (`error=access_denied`, `error=server_error`); then the stance sequence: a brokered sign-in with the opted-out plan (positive control); the preflight (`--mode runtime.yml`) against the plan whose `mfa_not_asserted` top-level key was removed; the claim filter applied to the realm through the plan (`filteredByClaim` "true", `claimFilterName` `amr` — a claim no stand-in token is expected to carry — and `claimFilterValue` `otp`) and `auth apply`, then a fresh stand-in user `ping-mfa` (`stub_idp.sh add-user`, the viewer group) whose sign-in is driven through `phase3_broker.py --login-probe`; then the filter withdrawn the operator's way: the plan switched back to the opt-out (P2's saved copy), `auth apply`, and the same user's sign-in again; its realm user removed afterwards | base probes: the control signs in (`ok`); the wrong code brings the one-time-code form back with `Invalid authenticator code`, `/api/clusters` answers 302 (no session), no realm user is created and the stand-in's log carries a `LOGIN_ERROR` with `invalid_user_credentials`; the bogus code answers 502 at the broker endpoint and Keycloak logs `Unexpected response from token endpoint` with `status=400`; after each error callback Kafbat's callback is not reached, `/api/clusters` answers 302, no `KEYCLOAK_IDENTITY` cookie is set, the realm's user count is unchanged and no sign-in success event is stored (on the hand walk the realm answered each error callback with HTTP 200 and its local sign-in form, `kc-form-login` with the banner `#kc-idp-fallback-warning`, while the provider was enabled and the watcher healthy); stance sequence: positive control: the probe answers `ok` (the probe's `ok` needs a Kafbat `SESSION` cookie); the stance-less plan is refused naming both options (`states no MFA stance … mfa_claim_name … mfa_not_asserted: true`); with the filter the probe ends `error` with status `502` and a landing path under `/identity/realms/krate/`, `ping-mfa` has no realm user (kcadm) before or after, and exactly one more IDENTITY_PROVIDER_LOGIN_ERROR event with error `identity_provider_login_failure` is stored than before (both counts below the 200-event read cap); the withdrawing `auth apply` exits 0, prints `provider updated` and not `Identity provider pingfederate: No changes` (the three claim-filter keys are managed: the live filter is a difference the opt-out plan must reconcile), the realm then matches the plan, the live provider read by kcadm names `pingfederate` and carries none of `filteredByClaim`/`claimFilterName`/`claimFilterValue`, and the same user's probe answers `ok`; the row also fails when a one-time-code seed issued for a stand-in user cannot be registered for the leak scan (`p3_register_otp_seeds`); every "absent" reading (no realm user, no filter key, the event count) fails closed on a kcadm failure. The row asserts the mechanism at the stand-in (the tenant's assertion policy is site work — the site file carries `mfa_not_asserted`, "MFA enforced at Ping only"); the provider update is the whole representation (kcadm `update -f -` does not merge: merge mode needs `--merge`/`-m`, or attributes without `--file`, `AbstractRequestCmd.java` 26.8.0:171 and :244; the server stores the rebuilt configuration, `IdentityProviderResource.java` `updateIdpFromRep`) — read from the 26.8.0 source and not yet observed on a running Keycloak by this row; a hand walk saw it (with the filter a fresh user's sign-in ended 502 with "The ID token issued by the identity provider does not match the configured essential claim" and one more error event; the withdrawing apply printed `provider updated` and the live provider then carried no claim-filter key); the row does not measure the users' federated-identity links: the provider is updated in place, never removed, as in the client secret rotation whose P16 row keeps `ping-viewer`'s link. A forged-token variant pair (an ID token with and without the claim) is not encoded here (the forge sidecar does not exist at this commit); the `acr` claim the Phase 2 login helper reads is picked up at `scripts/gate/keycloak_login_flow.py:132` |
| P19 | helper (`scripts/gate/phase3_broker.py`, `p19_outage`; a dedicated local administrator, `--recovery-user`): the stand-in IdP is stopped and started around a live fixture. A stand-in user of the run signs in; in a second browser its password is posted at the stand-in and the callback is held back; the stand-in is stopped (`docker stop -t 2`). Straight after the stop: the held callback is requested, the realm's default authorize path is read and the stand-in's login page is requested from the browser side. The authorize path is then polled every second until it answers 200 with the local form; the recovery administrator signs in on the break-glass path (first pass: enrolment and password update; second: its one-time code) and once more without `kc_idp_hint`; 60 s after the stop Keycloak's container facts and `krate identity status` are read; then the stand-in is started, the default path is polled until it redirects to the broker again, and brokered users sign in | before the fallback: the callback answers HTTP 500 at the broker endpoint while the default path still redirects (303) to `/broker/pingfederate/login`, the Keycloak log holds `Failed to make identity provider oauth callback`, and an `IDENTITY_PROVIDER_LOGIN_ERROR` event with error `identity_provider_login_failure` is stored; the browser-side request to the stopped stand-in fails to connect; within 25.0 s of the stop returning the default path answers 200 with `kc-form-login` and the banner `#kc-idp-fallback-warning`, and the live provider reads `enabled=false`; the session opened before the outage still answers 200; Kafbat's own login form gives no session (`/api/clusters` 302); the recovery administrator's session has the same permission entries as `ping-admin`'s, the administrator group only and no `realm-management` client role, and its sign-in without the hint is `ok`; 60 s into the outage Keycloak's `StartedAt` and `RestartCount` are unchanged and `identity status` exits 0; within 45.0 s of the start returning the default path redirects to the broker again and the provider reads `enabled=true`; the outage user's brokered sign-in is `ok` within 120.0 s and `ping-viewer` signs in (the stand-in's realm, users and secrets survived the stop); the watcher journal gained exactly one fallback and one recovery line, neither the Keycloak nor the idp-watch container was restarted, and `PING_KEYCLOAK_CLIENT_SECRET` in `.env` has the same SHA-256 before and after. Hand walk (no candidate-bound gate receipt yet): the callback answered 500 0.1 s after the stop with `java.net.UnknownHostException` in the Keycloak log; watcher fallback 19.7 s (the watcher's clock) and 20.6 s (the authorize path) after the stop returned; recovery 16.6 s (watcher), 17.3 s (authorize path) and 17.8 s (provider flag) after the start command was issued, which is 12.2 s, 12.9 s and 13.4 s after the stand-in answered again; the `PING_KEYCLOAK_CLIENT_SECRET` hash was unchanged |
| P20 | helper (`scripts/gate/phase3_broker.py`, `p20_deprovision`; window `--p20-window`, set through `P20_WINDOW`, default 330 s, minimum 30 s): deprovisioning at the IdP while sessions are open. Three stand-in users of the run sign in to Kafbat; then, at the stand-in only, the first is disabled, the second deleted and the third disabled. The first two open sessions are polled 5 s after the change and then every 30 s until a poll falls at or after the window; meanwhile a new sign-in of the disabled and of the deleted user is tried, the first user's realm cookies start a new Kafbat login, the deleted user's realm user is read and its name is provisioned again at the stand-in; the third user is enabled again at the stand-in and then cut off on the Krate side: `krate identity users disable`, a sign-in attempt, `krate identity users logout`, then `users enable` and a control sign-in | the upstream change alone ends nothing inside the window: every poll of both open sessions answers 200 (at least two polls, the last at or after the window; any other status fails the row); the new sign-ins of the disabled and the deleted user are refused by the stand-in itself and give no session; the realm-cookie login is `ok` with no hop to the stand-in; the deleted user's realm user is still there (one user, enabled, in the viewer group, one federated link) and the re-provisioned name ends at HTTP 409 on `/login-actions/first-broker-login` ("already exists") with that user unchanged; after `users disable` the brokered sign-in answers HTTP 400 "Account is disabled" and an `IDENTITY_PROVIDER_LOGIN_ERROR` event with error `user_disabled` is stored; `users logout` exits 0 and the old `SESSION` stops answering 200 within 30.0 s; the control sign-in after `users enable` is `ok`; the watcher is `HEALTHY` at both ends of the window with no new fallback or recovery line in its journal. This row is the upstream-change window only: the watcher's fallback and recovery times and the unchanged client secret belong to P19. Hand walk (no candidate-bound gate receipt yet): 12 of 12 polls answered 200 for both sessions, from 5 s to 330 s after the upstream disable and delete; `identity users logout` returned in 2.31 s and the old `SESSION` answered 302 0.01 s after it returned |
| P21 | helper (`scripts/gate/phase3_broker.py`, `p21_email_clash`; `--mail-user`/`--mail-user-email`, the local administrator `gate3mail` with `gate3mail@example.test`): an e-mail-only collision at the first broker login — a new stand-in user is created with that local user's e-mail and signs in through the realm; the local user's federated links, groups and enabled flag are read before and after; then the stand-in user's e-mail is changed to a free address and it signs in again as the control | precondition: the realm's `duplicateEmailsAllowed` is false; the first sign-in ends `error` 409 at `/identity/realms/krate/login-actions/first-broker-login` on a page saying the address "already exists"; the local user's links, groups and enabled flag are unchanged, no realm user named after the stand-in user exists, exactly one realm user holds the address, and an `IDENTITY_PROVIDER_FIRST_LOGIN_ERROR` event with error `federated_identity_account_exists` and detail `existing_email` is stored; the control signs in (`ok`): one realm user in the viewer group with one federated link. Hand walk (no candidate-bound gate receipt yet): HTTP 409 with "User with email gate3mail@example.test already exists. Please login to account management", the local user's links 0 before and after |
| P22 | IdP outage fallback: stop stub IdP container, poll authorization endpoint until status transitions from 303 to 200 `kc-form-login`; inspect DOM and verify warning banner `#kc-idp-fallback-warning`; check Keycloak provider `enabled=false`; sign in local admin user | fallback activates within bound (<= (failures * interval) + timeout); provider `enabled=false` in Keycloak; warning banner `#kc-idp-fallback-warning` present with notice that corporate SSO is unavailable; local emergency account accepted on form |
| P23 | IdP restored recovery: start stub IdP container, poll authorization endpoint until path returns to 303 redirect to broker; check Keycloak provider `enabled=true`; perform complete brokered sign-in of `ping-admin` to Kafbat | recovery within bound (<= max((successes * interval) + timeout, dwell)); provider `enabled=true` in Keycloak; default authorization path returns to 303 `…/broker/pingfederate/login`; complete brokered sign-in to Kafbat succeeds |
| P24 | flapping suppression: stop stub IdP for brief duration (< failure threshold, e.g. 4s) then restart | provider remains `enabled=true` in Keycloak throughout; authorization path never drops to local form (stays 303 to broker) |
| P25 | watcher fault & degraded mode: stop `idp-watch` container, verify `identity status` reports offline watcher; restart container, verify state persisted in volume; run `identity idp-watch reset` | stopped watcher detected and warned; state preserved across restart; `identity idp-watch reset` exits 0 with provider enabled=true |
| P26 | reconciliation idempotence: while provider is disabled by watcher, run `krate auth apply` and `krate identity up` | both exit 0; provider remains `enabled=false` in Keycloak (no clobber by reconcile) |
| P27 | break-glass parity: request `/oauth2/authorization/keycloak` with `&kc_idp_hint=` when provider is disabled by watcher | answers 200 with `kc-form-login` in disabled state (parity with P11 enabled state) |
| Z3 | the leak scan of Z1/Z2 after Phase 3, with the stand-in's log and its admin password, client secrets (both) and user password in the searched set | 0 hits. The fail conditions are those of Z1/Z2: the same function decides the three rows. |

`REQUIRED_P3` is P1–P27 and Z3 (28 ids); with screenshots and the static block the
full inventory of `--phase 3`/`all` is 133 ids (132 where J7 leaves the inventory, as on the Mac; with
`--no-static --no-screenshots` 128, 127 without J7); on a bundle host AG1–AG5 add five (138, 137, 133, 132).
The rows run in the order P1, P2, P3, P4, then one run of `scripts/gate/phase3_broker.py` (its own order:
P5–P8, P10–P13, P21, P17, P20, P19, P24, P22, P26, P27, P23, P25, P9), then P16, P18, P14, P15, Z3.
On an EPC edition directory the Phase 3 rows are NOT_RUN for the same reason as
Phase 2 (the Kafbat runtime fixture is KRaft on this runner). Phase 4 is different:
its slices run on **both** editions (the slice acceptance includes the EPC receipt
from the Rocky VM), and the shared bring-up (`start_cluster`) on EPC is the first
item of each slice's VM live walk.

### Phase 4: how the slices run (4a Grafana, 4b Perses, 4c backing services)

Slices are gated separately and in the fixed order 4a, then 4b, then 4c. A slice
runs `REQUIRED_P1` (with its Z1 scan; X1's story does not run and is not in the
inventory) plus its own rows: `REQUIRED_P4A` (U1–U20, U21a, U21b, U22–U26, U28,
U29, X3, Z4a), `REQUIRED_P4B` (V1–V22, V24, X4, Z4b), `REQUIRED_P4C` (W1–W7,
where W5/W6/W7 leave the inventory without the Mac vantage, see below).
No Phase 4 inventory holds a Phase 2/3 id. The session-maximum rows U27+K37 (4a) and
U27+V23 (4b) run only in the `--session-max-hours N` companion receipts and are
not part of the default inventories; a slice is complete with both receipts per
host (default and `--session-max-hours 1`), and 4b also with the Mac's
`--session-max-hours 8` receipt at the shipped value.

Public host: the realm-mode monitoring UIs refuse a loopback `KEYCLOAK_PUBLIC_URL`,
so a slice runs under `--public-host NAME` (required for 4a/4b/4c, refused for
1–3 — the Phase 1–3 inventory and receipts are localhost runs: X1's browser story
maps the name `localhost` in Chromium, and K33 probes plain HTTP with
`Host: localhost` against `$BASE`; a K33-style probe would itself still pass under
NAME, the binding constraint is X1 plus receipt comparability, and X1 stays a
Mac-fixture row — `--browser agent` is refused for Phases 1–3, F9). `/etc/hosts` is
never touched: the runner's `curl()` wrapper adds `--resolve NAME:<port>:127.0.0.1`
for the HTTPS, HTTP and Perses ports, the Python helpers map the same one name
through `scripts/gate/netmap.py` (`$GATE_PUBLIC_HOST`, exported by the runner;
TLS keeps the real name). `auth apply` starts a separate `sso/probe.py` process;
the runner passes `KRATE_PROBE_CONNECT_IP=127.0.0.1` to it so the public
discovery request reaches the same fixture proxy while still checking NAME in
the certificate and the issuer document. Containers resolve NAME through their
`extra_hosts` host-gateway entry. On the Mac vantage (`GATE_BROWSER_MAC=1`, the story
started on the Mac) the same
name is mapped inside Chrome itself with `--host-resolver-rules=MAP NAME vm-ip,
MAP * ~NOTFOUND, EXCLUDE vm-ip`: the name is resolved to the guest's NIC address,
every other name is forced to fail so the browser stays offline, and nothing is
written to `/etc/hosts` or `/etc/resolver` (TOPOFIX 1b/F3). `gen-cert` derives the
certificate's SAN from
`KEYCLOAK_PUBLIC_URL`, so the fixture certificate covers NAME. The receipt's
edition/fixture row records the host actually used (`$BASE`).

Bring-up: `start_cluster()` (one implementation, shared with the K1 prelude) runs
`auth configure`, `config set KAFKA_UI_AUTH_CONFIG=runtime.yml`, `start`,
`auth apply`, `monitor up`. Slice 4b runs it in broker mode (lead decision
2026-10-13): the runner owns the stand-in IdP — `stub_idp.sh up` (the Phase 3
project/port convention) first, any stale `pingfederate-idp.json`/`runtime.yml`
removed (since the e-mail-trust change `broker_plan` refuses a stale plan naming
the differing field), then `auth configure <site.json>` so `auth apply` applies
the broker plan of commit 0, with the stand-in's PEM (644) and
`PING_KEYCLOAK_CLIENT_SECRET` (through the environment, never argv) set as
Phase 3's P2 requires. `--session-max-hours N` sets
`KEYCLOAK_SESSION_MAX_HOURS=N` in the fixture `.env` **before** `start_cluster`
(the realm plan applies it at realm creation only), and the receipt names N.

Rows: the slice helpers `scripts/gate/phase4_grafana.py` (U rows) and
`scripts/gate/phase4_perses.py` (V rows), and `scripts/gate/phase4_kafbat.py` (K37,
in the 4a companion run only), print TSV rows
`<id>\tPASS|FAIL|NOT_RUN\t<evidence>` with `phase2_kafbat.py`'s exit codes; the
runner-owned rows are X3/X4 (screenshot stories `screenshots-grafana.mjs` /
`screenshots-perses.mjs`, own directories and `manifest.tsv` with sha256; X1's
script stays unchanged), Z4a/Z4b (the extended leak scans) and W1–W7. A row that
lists several probes passes only when every probe passes: the evidence carries
one `probe=PASS|FAIL|NOT_RUN` token per probe in the row's listed order (U15:
`flow`, `cookie`, `origin`, `ws`, `ui`) and the row takes the worst token —
one implementation, `scripts/gate/probes.py`. The slice preconditions (seeding
through the local login, the state hashes, the realm switch) run in the helper
after `start_cluster` and are reported as a leading `setup` line; a setup FAIL
makes every row NOT_RUN and the runner records a failing setup row. The
long rows run in background threads where they do not disrupt each other:
V15's Keycloak outage runs before V10's 36-minute uninterrupted activity walk;
V7/V8 run alongside V10 on separate users, and V24 follows their joins and
V20's final snapshot. U29 takes 17 minutes; U10/U11 and V7/V8 are bounded by
330/420 seconds; U27/V23/K37 run in the session companions. Runtime secrets (JWTs,
cookies, tokens, enrolled passwords and TOTP seeds) go to
`$STATE/phase4-secrets.txt`, which the runner adds to its leak set. W3 follows
the J7 pattern: on the Mac it always runs, variant (a)+(b) from the Mac's LAN
address; on Linux it needs root (or sudo) and iproute2 for the `p4probe`
namespace and leaves the inventory without them (decided by the VM receipt);
the row's evidence states which variant ran and why. In the Mac vantage an
outside fetch attempt by a page would appear as a failed request of a non-gate
host carrying the `net::ERR_NAME_NOT_RESOLVED` fingerprint of the
`MAP * ~NOTFOUND` rule (M5's at-rest observation); the stories collect such
attempts into `external_attempts` and the row fails on any that is not
Chrome-internal.

The Mac vantage (TOPOFIX): a Phase 4 slice on a vzNAT VM fixture accepts
`--browser agent --rendezvous DIR --rendezvous-nonce TOKEN`, driven by
`scripts/gate/mac/run-vm-gate.sh` (battery/caffeinate/proxy preflights, the
candidate worktree, the agent `scripts/gate/mac/agent.mjs`, the guest runner
detached; the launcher returns success only for a candidate-bound PASS: the
guest runner's own exit status is 0, the harvested receipt's verdict row says
PASS and its candidate commit is the launcher's candidate, and the guest
checkout is at that candidate before anything starts). Only the rows W5 and W6 of slice 4c go through the agent: under 4a/4b
the stories (U15, X3, X4) keep the guest's container vantage, and X rows through
the agent are a later batch. The guest may ask the Mac agent for a planned row with nothing but a
`{schema, id, row, nonce}` request; the agent owns the row table, the fixed
arguments, the pinned certificate (`certs/server.crt`), the wall-clock budget,
one `limactl shell` command per guest read, one `limactl copy --backend=scp -r`
delivery, and a Mac-held `agent-manifest.tsv` it compares at harvest; the
rendezvous directory itself lives in the guest (the VM has no mount): the agent
lists, claims (`mv` to `<name>.claimed-<pid>`), reads and removes through one
`limactl shell` command each and puts its hello and every response with a
`limactl copy --backend=scp` into a dot-temp plus one guest `mv -f`, and only
validated guest paths (`^/[A-Za-z0-9._/-]+$`, normalized, the rendezvous under
`--guest-root`) and request ids from 1 to 9999 reach those commands; the
runner's preflight requires a fresh hello (≤ 60 s, nonce-bound, skew ≤ 10 s, a
`mac_src_ip` inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16, and gate-file digests equal to its own copies). The launcher
empties the guest's `agent-out` folder before every run (`scp -r` into a folder that already exists nests the new folder inside it,
which would leave an earlier run's `w5-result.json` where the runner reads it), and W5 evaluates its result file only when that
file's sha256 equals the `w5-result.json` entry in the `files[]` of the agent's response; a different file, a missing entry or a
duplicate entry fails the row before any value is read. W5–W7 run
only under this vantage and leave the inventory otherwise (the J7/W3 pattern;
decided by the VM receipt). The container vantage keeps the walked behaviour
unchanged. X1 is never driven through the agent: `--browser agent` is refused
for Phases 1–3, because X1's story maps the name `localhost`, which no user
points at a remote machine (TOPOFIX-REVIEW F9) — X1 stays a Mac-fixture row.

**Status at candidate `77e2333`**: The 4a, 4b and 4c row bodies are encoded, but
there is no passing Phase 4 receipt on this candidate. Its V24 row always
reported the authenticated-Viewer outage probe as NOT_RUN and the Linux
Docker-daemon restart probe as NOT_RUN. The repaired row and timing order need
live validation; the session-maximum companions and the remaining Mac and VM
slices also need candidate-bound runs. The earlier Mac 4a receipt at `7ccb503` failed during
`auth apply` and does not accept the current candidate.
The canonical pass-condition text of every row is
`harness/phase4/PHASE4-INSTRUCTIONS-v3.md` section 2; the tables below name the
owner and the test per id.

### U: Phase 4a, "the Kafbat contract applied to Grafana"

| id | owner | test |
|---|---|---|
| U1–U6 | helper | the login page offers only "Krate sign-in"; the built-in admin password and Basic are refused while the seed token works; realm groups map to Viewer/Admin (both → Admin, `isGrafanaAdmin` false); no group → refused, no user row; no e-mail → refused until `identity users set-email`; Viewer writes 403, Admin datasource 200 |
| U7–U8 | helper | Viewer through the Loki datasource proxy: the write/admin paths 403 at `loki-gateway`, no forged line, fluent-bit alive, Explore/Live 101 control; Viewer through the Prometheus datasource resources: lifecycle 403, delete_series/remote-write non-2xx, `up` unchanged |
| U9–U13 | helper | logout ends the Keycloak session with no confirmation page; `disable`+`users logout` revokes ≤ 330 s (timed); group removal + logout ≤ 300 s and the next sign-in is Viewer; Keycloak outage: sign-in fails closed, live session 401 ≤ 300 s, no restart loop, recovery ≤ 60 s; `monitor up` run while Keycloak is stopped for the whole of `idp-wait`'s 120 s budget exits non-zero naming `idp-wait` with Grafana created-not-started (the outage-tolerant refresh's warning lines are captured in the evidence) |
| U14 | helper | `monitor realm`/`monitor up` refuse a loopback `KEYCLOAK_PUBLIC_URL` (localhost, 127.0.0.1, `[::1]`) changing nothing |
| U15–U16 | helper | through `https://<host>/grafana/`: the five probes `flow`, `cookie`, `origin`, `ws`, `ui` (worst token rules); no x509 error in the Grafana log, with the CA-removal negative control |
| U17–U20 | helper | the local-mode preflight reads and their refusal with seeded state; the state/volume preservation hashes; the collide/retire sequence; the seed-token lifecycle (90-day, meta 0600, the 29-day renewal, the missing-meta refusal) |
| U21a–U21b | helper | Grafana published on 127.0.0.1 only, the anonymous surfaces answered without data and listed in table 2; foreign-source refusal on the Grafana port over IPv4 and IPv6 |
| U22–U24 | helper | rollback to `local.ini` (login, state, recreation list, the six `/grafana…` paths 302 to Kafbat's `/login`); the across-slice container ledger of the brokers, `kafka-ui`, `keycloak` and `keycloak-db`: a new container id or restart count fails for every service; a start time that moved on an unchanged id and restart count fails for every service except `keycloak`, which U12 and U13 stop and start on purpose, and is reported as `restarted in place`; `gen-cert` recreates Grafana and sign-in works |
| U25–U26 | helper | `identity users logout` ends a live Kafbat session ≤ 5 s; the static session defaults (realm 28800, `realm.ini` 8h/15m equal to the `.env` keys) |
| U27 | helper (companion runs only) | at `--session-max-hours N` (M = 60·N min): 200 before M−1 min, refused in [M+10 s, M+1 min], then the Keycloak password form |
| U28–U29 | helper | the Admin-datasource residual measured against table 2 of `monitoring/README.md`; the 16-min idle expiry with the once-a-minute control (timed) |
| X3 | runner | `screenshots-grafana.mjs` (two vantages, `scripts/gate/browser-launch.mjs`): exactly 5 PNGs in the walked container vantage, 6 with the certificate interstitial shot in the Mac vantage (installed headed Chrome, fresh profile, the fixture certificate pinned through Node, Chrome's own interstitial, every shot bound to the VM address and the served certificate, `MAP * ~NOTFOUND` keeping the browser offline, external attempts collected and failing the story); own directory, `manifest.tsv` with sha256, none empty, each shot taken after its DOM assertion passed (login page, realm form, Viewer without Edit/New, Admin with Edit, after logout) |
| Z4a | runner | the extended leak scan: no `GRAFANA_OAUTH_CLIENT_SECRET`, seed token, enrolled password, TOTP seed or session cookie in any searched file (both projects' container logs, the raw gate log, the receipt, the screenshot manifests, `ps -eo args` samples every 0.2 s during `monitor realm`/`monitor up`/`grafana-user retire`). The row fails, whatever the scan found in the files it could read, when the Docker listing fails, when no container is listed, when a container's logs cannot be read, when a scan input cannot be opened (the raw log, its copy without the display lines, the receipt, the journal, the screenshot manifests, a file or directory under `auth/keycloak`; a missing receipt, journal, raw log or auth tree counts, and so does an unsearchable parent of the receipt, the auth tree or a manifest) and when there are no secret values to search; the evidence names the containers whose logs were not read and the unreadable inputs. |

### V: Phase 4b, "the Kafbat contract applied to Perses (native mode on the realm)"

| id | owner | test |
|---|---|---|
| V1–V2 | helper | `PERSES_IDP=krate` with gateway/local mode refused before any container change; `enable_auth: true` rendered, unauthenticated 401s from the `perses` network, the former local admin refused, no `jwtPayload` cookie |
| V3–V6 | helper | realm groups → `/krate/role` and Perses permissions; no group → refused at `/oauth2/callback`; Viewer writes 403 through the gateway and, guard bypassed, 403 from Perses itself at `perses:8080`; Admin controls pass |
| V7–V8 | helper | admin-group removal ≤ 420 s (timed); `disable`+`users logout` ≤ 420 s, next sign-in "Account is disabled" (timed) |
| V9–V10 | helper | one UI logout ends the Perses, oauth2-proxy and Keycloak sessions with no confirmation page; the 36-min activity/idle walk at realm defaults with the derived proof window (timed) |
| V11–V14 | helper | first sign-in of an `identity users add` user passes enrolment; `--email` required and unverified e-mail refused; equal e-mail local parts refused; the issuer migration (`perses-migrate`) removes the stale users and rotates the cookie secret |
| V15–V16 | helper | Keycloak outage: refusal at the next refresh ≤ 420 s, guard 403, no restart, recovery ≤ 60 s (timed); `monitor up` while Keycloak is stopped for the whole 120 s budget, both idp-wait cases |
| V17–V18 | helper | Perses state preserved across switch/rollback/return with only Perses-side containers recreated; `gen-cert` recreates oauth2-proxy and Perses and sign-in works |
| V19 | helper | a user brokered from the PingFederate stand-in signs in to Perses as viewer (`phase3_broker.Gate.brokered_login`); the evidence records that this exercises commit 0 (`trustEmail: true` — the brokered user arrives e-mail-verified) |
| V20–V22 | helper | the across-slice container ledger; the loopback `KEYCLOAK_PUBLIC_URL` refusals before any container change; the static session defaults (rendered `cookie_expire 8h`, `cookie_refresh 5m` = derived proof, realm 28800) |
| V23 | helper (companion runs only) | at `--session-max-hours N` (M = 60·N min): API 401 and page 302 → `/oauth2/start` → password form by M+6 min |
| V24 | helper | restart during the outage: Docker's back-off recorded, nobody let in, recovery without a `krate` command ≤ 90 s; on the VMs additionally `systemctl restart docker` as the slice's last row |
| X4 | runner | `screenshots-perses.mjs` (two vantages, `scripts/gate/browser-launch.mjs`): exactly 6 PNGs in the walked container vantage, 7 with the certificate interstitial shot in the Mac vantage (installed headed Chrome on the Perses gateway origin, fresh profile, the fixture certificate pinned through Node on the HTTPS and Perses ports, Chrome's own interstitial, served certificate/address assertions per shot, external attempts collected); own directory, `manifest.tsv` with sha256, none empty, each shot after its DOM assertion (realm form from the Perses URL, Viewer project, Admin controls, after logout, disabled user, no-group refusal at `/oauth2/callback`) |
| Z4b | runner | the extended leak scan: no Perses/guard/cookie secret, JWT, refresh token or oauth2-proxy cookie in any searched file, and no line matching `id_token_hint=`, `jwtPayload=`, `jwtSignature=`, `jwtRefreshToken=`, `_oauth2_proxy=`, `/oauth2/callback?code=` (both projects' container logs incl. `perses-migrate`, the raw gate log, the receipt, the manifests, `ps -eo args` samples every 0.2 s during `monitor up`). The row fails, whatever the scan found in the files it could read, when the Docker listing fails, when no container is listed, when a container's logs cannot be read, when a scan input cannot be opened (the raw log, its copy without the display lines, the receipt, the journal, the screenshot manifests, a file or directory under `auth/keycloak`; a missing receipt, journal, raw log or auth tree counts, and so does an unsearchable parent of the receipt, the auth tree or a manifest) and when there are no secret values to search; the evidence names the containers whose logs were not read and the unreadable inputs. |

Recorded limits of 4b (measured by the gate, not failures): cookies copied
before a logout stay valid until oauth2-proxy's next refresh (≤ 420 s); a logout
without an oauth2-proxy session reaches Keycloak with the literal placeholder
(400) and the Keycloak session stays; brokered users keep their PingFederate
session (no `logoutUrl`), so their next sign-in passes the stand-in without a
password while that session lives.

### W: Phase 4c, "the backing services stay unreachable"

| id | owner | test |
|---|---|---|
| W1 | runner | the published-port census: exactly perses-gateway on all addresses, prometheus/loki on loopback, grafana per U21a, no host port for anything else of the monitoring project |
| W2 | runner | Prometheus lifecycle 403 from the `monitoring` network; `krate monitor reload` (SIGHUP) succeeds on a valid edit with the same container and increased reload timestamp, and fails on an invalid edit with `prometheus_config_last_reload_successful 0` and Prometheus still answering |
| W3 | runner | the foreign-source probe: on a VM as root the `p4probe` netns checks (a)–(e) of `harness/phase4/lab8/w1x-row.sh` (firewalld zone mirrored when active); on the Mac (a)+(b) from the LAN address; without root/iproute2 on Linux it leaves the inventory (J7 pattern) and the evidence names the variant that ran |
| W4 | runner | the reachability census (`scripts/gate/phase4_w4.py`) over every running container of both projects, label-less ones included, on the union of its TCP listeners (read in its own network namespace, loopback excluded), its `ExposedPorts` and its exact table 2 ports, from five sources: a host process as root and as uid 65534 (VM only; not run on the Mac), probe containers on `monitoring`, `perses` and `kafka-network`, and the Grafana container; equal to table 2 of `monitoring/README.md`. A reachable pair table 2 does not allow fails; an exact table 2 pair of a running service that is not reachable fails (stricter than the plan's "reported": the table is the complete list); a probe without its own result line (a failed `docker exec`, a crashed worker) is inconclusive and fails. Probes use `nc -z` (the plan's Grafana `wget` reports reachable HTTP 403/404 and Kafka listeners as failures). The one-row-per-service rule of the README's table 1 is asserted statically by `scripts/check-identity.py` (S4) |
| W5 | runner (Mac vantage only; J7 pattern) | the published-port surface measured from the Mac against the fixture's NIC address (`scripts/gate/mac/probe.mjs sweep`): a full TCP connect sweep of 1–65535 over IPv4, every probe classified into open / refused / rejected-or-unreachable / timeout; the expected set is derived at run time from the fixture's own runtime state (the any-address published ports of the running Compose projects plus sshd's 22), never copied from README line numbers; the row passes only when the observed open set equals that derived set, the control port 111 is refused or rejected while firewalld runs (`111` is the free negative control: rpcbind listens on every address and Docker publishes nothing there), every other undocumented spot port (Grafana, Prometheus, Loki, Loki gRPC 9096, Keycloak 8080/9000, Postgres 5432, the stand-in IdP 18443 and the loopback-published monitoring ports) is refused/rejected/timeout, port 443 is TLS-authorised against the pinned certificate with the name check on, the guest's IPv6 pass (against the guest's lima0 GLOBAL address carried in the hello's `vm_g6`, probed without a zone — the class M1 observed, `fd61:…/64`; M4 probed the link-local, so the global's refusal behaviour itself is a still-needed observation) leaves no Docker-published port open (the derived set without sshd's 22, built from `docker inspect` of every container of both Compose projects; a failed inspect fails the row; the `[::]` docker-proxy path is filtered by the zone: lab8 N11a, M4) and returns only conclusive outcomes (a probe that found no route or scope proves nothing and fails) and keeps sshd's 22 as its positive control — when the hello carries `vm_g6` and 22 is not open over IPv6 the row FAILs with `IPv6 positive control: sshd's 22 did not answer over IPv6`, and the evidence records `22 answers over IPv6 (sshd; M4)` on a pass; without a global address the IPv6 leg is `not-run` and does not decide, the agent's Mac-side leak scan (read from the saved agent response, where the scan lives, and required to be present and valid) reports 0 hits, and the guest's `ss -ltnH`/`ss -lunH` tables are printed beside it (TCP only: no published product port is UDP) |
| W6 | runner (Mac vantage only; J7 pattern) | the client address: the Mac requests the realm discovery document with `X-Forwarded-For: 203.0.113.9` and a row User-Agent, TLS verified against the pinned certificate (never `-k`); the runner reads the proxy's log line for that User-Agent and passes only when the logged `$remote_addr` equals the hello's `mac_src_ip` (a real vmnet client address, M4's observed shape) and the answer was HTTP 200. IPv4 path only: over IPv6 the docker-proxy host socket is the lab8 N11a asymmetry and the row states it instead of asserting it |
| W7 | runner (Mac vantage only; J7 pattern) | the firewall state as an operator sees it (guest side); the branch follows the fixture's OS (`/etc/os-release` `ID`/`ID_LIKE`: RHEL-family fixtures must run firewalld and fail without it, Debian/Ubuntu take the ufw branch, any other OS fails as unsupported): firewalld running, `lima0` in the default zone (M3), one Docker bridge in zone `docker` whose target is `ACCEPT` as `firewall-cmd --info-zone=docker` reports it (M4; a docker zone changed to DROP or REJECT fails), runtime and permanent lists equal for services/ports/protocols/icmp-blocks (no runtime-only harness edit; Docker's interface membership is runtime-managed by design), no rich rules and no forward ports, `--get-policies` naming `docker-forwarding`, and the `krate doctor` firewall line printed (every firewall command the row reads runs under `LC_ALL=C`, so a translated ufw or firewalld catalogue cannot change what it parses); on Ubuntu/ufw fixtures: `ufw` inactive (the standard state) as the first line of `ufw status` says it (`Status: inactive` passes, `Status: active` fails, and anything else — the status cannot be read without root or passwordless `sudo` — fails with `ufw status unreadable (needs root or passwordless sudo)`; the `ufw.service` state is evidence text only, because that oneshot unit reads `active (exited)` while ufw is inactive), `iptables -S INPUT` printed beside it, and the row states that W5 has no firewall-effectiveness control there |

Firewall facts an operator must know (recorded from the M3/M4 hand-walk of the
vzNAT fixture, 2026-10-17; the row evidence carries the same):

1. With firewalld running, traffic from other hosts to a port that Docker
   publishes is translated and forwarded by Docker's own rules and is not
   filtered by the zone's service and port lists (Docker documents the `docker`
   zone and the `docker-forwarding` policy). On this platform the
   Docker-published ports 80, 443, 3443, 9092 and 9093 answered from another
   host over IPv4 while `firewall-cmd --list-all` listed only the OS-default
   services `cockpit dhcpv6-client ssh`.
2. Over IPv6 only sshd's own port 22 answered; the probed Docker-published ports
   (80, 443, 3443, 9092) were refused — those listeners are docker-proxy's `[::]`
   host sockets on the INPUT path, so an IPv6-only client needs the ports opened
   in the zone of the interface (`firewall-cmd --add-port=443/tcp …`).
3. To restrict by source, add rules to Docker's `DOCKER-USER` chain (Docker
   docs, firewall-iptables.md) or edit the `ports:` entries to name a host
   address; the packages offer no setting for it (searched: only `PROM_BIND`
   and `LOKI_BIND` exist, covering Prometheus and Loki, not the UI or broker
   ports).

### KA: Phase 5, "Kafka authentication in oauth_ssl mode"

`--phase 5` runs REQUIRED_P1 (with its Z1 scan) and then this inventory. Phase 5 is a localhost run (no `--public-host`;
the runner refuses it as for Phases 1–3): the brokers' expected issuer is the fixture's `KEYCLOAK_PUBLIC_URL`, and the
client rows run the pinned `apache/kafka` image's own tools inside the proxy container's network namespace
(`docker run --network container:<proxy>`), where `localhost:<port>` is the nginx stream listener and
`https://localhost/identity` the public token endpoint — the advertised metadata (`localhost:<published port>`)
resolves exactly as for an off-box user, on the Mac and in a Linux guest alike, without a JVM on the host. The
broker ids and ports come from the fixture `.env` (`KAFKA_BROKER_<id>_PORT`: 92–95 on KRaft, 92–93 on EPC); the
replication factor is the broker count capped at 3. Every row was encoded from the recorded live run
`harness/kafka-keycloak-oauth/live-mac-run-6e856e6/` (owner rule 11): the log named per row is the observation
the assertion quotes (KA16 is the exception: it encodes a hand walk of its steps and has no candidate-bound
gate receipt yet). The slice ends with the fixture back in `local` mode and the monitoring stack down; the
client configurations (they carry the `krate-ui-kafka` secret) and the `ps` pattern files are removed before the
receipt is closed.

| id | owner | test |
|---|---|---|
| KA0 | runner | REQUIRED_P1 leaves the brokers down (F1): `krate start` then `krate health` — PASS when health prints `All services healthy` (12-start.log, 13-health.log) |
| KA1 | runner | `krate kafka auth enable` exit 0 printing `Created the krate-ui-kafka client in realm krate`, `Brokers are ready` and `Kafka OAuth/TLS enabled successfully`; `.env` then carries `KAFKA_AUTH_MODE=oauth_ssl` and `KAFKA_LISTENER_SECURITY_PROTOCOL_MAP=INTERNAL:SASL_PLAINTEXT,EXTERNAL:SASL_SSL,CONTROLLER:SASL_PLAINTEXT`; the generated broker secrets join the redaction set and the Z5 scan (21-kafka-auth-enable-3.log) |
| KA2 | runner | a second `krate kafka auth enable` exit 0 printing `krate-ui-kafka client unchanged` and `Kafka OAuth/TLS enabled successfully` (29-kafka-auth-enable-4.log) |
| KA3 | runner | `krate kafka auth status` exit 0 printing `Kafka Authentication Mode: oauth_ssl`, the leaf subject `CN=kafka-broker` (also accepts OpenSSL's `CN = kafka-broker` spacing) with SANs `DNS:kafka-<first broker>`, `DNS:proxy`, `DNS:localhost`, `Broker is authenticated and responsive` and `krate-exporter user is configured` (17-kafka-auth-status.log) |
| KA4 | runner | `openssl s_client -connect 127.0.0.1:<port> -servername localhost -CAfile certs/kafka/ca.crt` on every published broker port: `Verify return code: 0 (ok)`, `subject=CN=kafka-broker`, `issuer=CN=Krate Kafka CA`; the first port's serial is kept for KA11 (32-external-tls-s_client.txt) |
| KA15 | runner | Kafbat UI, whose broker connection is OAUTHBEARER as `krate-ui-kafka`: the local sign-in form (password through a 0600 file, `--data-urlencode`), then `/api/clusters` polled up to 2 minutes while Kafbat reconnects after the broker recreation — PASS when the cluster is `ONLINE` with the edition's broker count; NOT_RUN when Kafbat is not on its local sign-in (28-/31-kafbat-api-clusters*.txt) |
| KA5 | runner (proxy namespace) | `kafka-broker-api-versions.sh` with TLS and no SASL on the first published port: exit ≠ 0 and `disconnected` or `Request METADATA failed` — the listener is SASL_SSL (33-host-client-auth-matrix.txt) |
| KA6 | runner (proxy namespace) | the same with OAUTHBEARER and a wrong client secret: exit ≠ 0 and `HTTP response code: 401` from the token endpoint — no SASL exchange happens (34-host-client-auth-matrix-2.txt) |
| KA7 | runner (proxy namespace) | the same with the realm's `krate-ui-kafka` client (client_credentials, scope `kafka`, the Krate Kafka CA and the proxy certificate as PEM truststores in the ssl.* properties and the JAAS options): exit 0 listing every broker (`localhost:<port> (id: 9x rack: null)`), no `SaslAuthenticationException`; up to 3 attempts, because a broker that has not seen the token's `kid` refreshes its JWKS and refuses that first connection (36-host-client-retry.txt) |
| KA8 | runner (proxy namespace) | `kafka-topics.sh --create gate5-orders` (3 partitions, replication = brokers capped at 3), `kafka-console-producer.sh` with three records on stdin, `kafka-console-consumer.sh --group gate5-payments --from-beginning --max-messages 3`: all exit 0 and `Processed a total of 3 messages` (37-host-client-produce-consume.txt) |
| KA9 | runner | `krate lag` exit 0 listing `gate5-payments` as `caught up`; `krate lag gate5-payments` exit 0 with `Total lag: 0` — the CLI carries the admin command-config in oauth_ssl mode (38-krate-lag.log) |
| KA10 | runner | `krate monitor up` exit 0; the kafka-exporter's PID 1 argv carries `@/tmp/krate-exporter.flags` and no `--sasl.password`; the 0600 response file carries `--sasl.mechanism=scram-sha512` and `--sasl.username=krate-exporter`; Prometheus (`PROM_PORT` of the fixture) shows the kafka-exporter target `up` within 90 s, `kafka_brokers` equal to the broker count and three `kafka_consumergroup_lag{consumergroup="gate5-payments"}` rows; the exporter password has 0 hits in `ps -eo args=` on the host (41-/43-kafka-exporter-scram*.txt) |
| KA11 | runner | `krate kafka renew-tls` exit 0 printing `Keystores reloaded on all brokers` and `TLS certificates renewed successfully`; the on-disk serial differs from KA4's and every published port presents it; every broker's `StartedAt` is unchanged (a live keystore reload, no restart); a KA7-style client call still succeeds (45-renew-tls-2.txt) |
| KA16 | runner | a least-privilege client across token expiry and secret rotation on `EXTERNAL:SASL_SSL` (the long row, about 15 minutes; after KA11, before KA12). The secret-rotation policy is shortened in `.env` (`KAFKA_CLIENT_SECRET_EXPIRATION_SECONDS=660`, `KAFKA_CLIENT_SECRET_ROTATED_EXPIRATION_SECONDS=300`, `KAFKA_CLIENT_SECRET_REMAINING_ROTATION_SECONDS=330`) and reconciled with `krate kafka auth enable`; a topic is created and a client is registered with `krate kafka client register --access read-write --rotation-window-seconds 300 --overlap-seconds 300`; a console consumer and a console producer of the pinned Kafka image then run through the published port with `RotatingSecretLoginCallbackHandler` and the client's state file (330 records, one every 2 s) while `krate kafka client status` is sampled every 10 s and no `rotate` command is run. PASS when: `auth enable` prints `secret-rotation policy reconciled` and no broker's `StartedAt` changes; the registration status is a fresh client (`rotation_due` and `pending` false, the due window opening 300 s before the expiry) and the state file and its lock are mode 600; both clients exit 0; `last_rotation_error` is empty in every sample and exactly one secret rotation is seen, inside the due window, not pending, with the previous secret kept until its own expiry; every one of the 330 keys is consumed and no other key appears; each JVM re-logged in at least twice (two of its access tokens expired while it ran) and its log names no `SaslAuthenticationException`, `LoginException`, token-endpoint, expired-secret or other `ERROR` line besides the consumer's idle end; the brokers' logs of the run window hold no line naming `Failed authentication with`, `Failed re-authentication with`, `SaslAuthenticationException` or `invalid_token` (the row's authentication-failure pattern); a fresh producer and a fresh consumer started after the rotation are accepted and read the new record; the status afterwards is not due and without error; a TLS-without-SASL call made afterwards (the KA5 shape) is refused and leaves at least one line that pattern matches, so the zero above is not an empty search. The row always puts back what it changed (its client containers, the ACLs, the realm client, the topic, the three policy keys with a second `kafka auth enable`, its state directory), and a failed restore step fails it. On a checkout without the bundled client jar the row builds it with `kafka-oauth-client/build.sh` and is NOT_RUN when the host lacks a JDK 17 or newer to do so. The client's secret, its previous secret and its registration token join the leak scan (Z5). Hand walk (no candidate-bound gate receipt yet): 330 produced = 330 consumed, 0 missing, 0 duplicates; one automatic rotation, 139 s after the due window opened and 161 s before the old secret expired; consumer re-logins after 242 s and 241 s, producer after 252 s and 245 s; 0 authentication-failure lines in the four brokers' logs of the window |
| KA12 | runner | `krate kafka auth disable` exit 0 printing `Kafka OAuth/TLS disabled`; `.env` back to `KAFKA_AUTH_MODE=local` and the PLAINTEXT map; `krate health` all healthy; a consumer with no configuration at all reads the same three records (`gate5-plain`) — the data survives both flips (46-auth-disable.txt) |
| KA13 | runner | `krate stop`, then `krate kafka auth disable` with no broker running exit 0 (`Kafka OAuth/TLS disabled`: only `.env` is rewritten), then `krate start` and `krate health` all healthy (47-auth-disable-no-broker.txt) |
| KA14 | runner | a third `krate kafka auth enable` while `ps -eo args=` is sampled every 0.25 s for the master admin password and the Kafbat client secret: exit 0, at least one sample, 0 hits (the kcadm helper passes the password in the exec environment); then the final `krate kafka auth disable` exit 0 leaves `KAFKA_AUTH_MODE=local` (49-admin-password-argv-scan.txt, 50-auth-disable-final.txt) |
| Z5 | runner | the leak scan after the slice: none of the secrets collected from `.env` and `monitoring/.env` — now including the broker passwords `KAFKA_INTERBROKER_PASSWORD`, `KAFKA_ADMIN_PASSWORD`, `KAFKA_EXPORTER_SCRAM_PASSWORD`, `KAFKA_TLS_KEYSTORE_PASSWORD`, `KEYCLOAK_KAFBAT_KAFKA_CLIENT_SECRET` and the KA16 client's secret, previous secret and registration access token (read from its state file while the row runs) — in the raw log, the journal, the receipt, the keycloak, keycloak-db, kafka-ui and proxy logs and the monitoring logs copied before `monitor down` (prometheus, grafana, loki, kafka-exporter); the same refusals as Z2/Z3 when an input cannot be read |

### AG: the air gap of a bundle host, "Installation/start in the offline test must not fetch missing components"

The owner handover requires that installation and start in the offline test fetch nothing, and plan R2b asks for an empty image-pull record.
A receipt of a run on an installed bundle (the edition directory has no tracked git: `--repo`, or `--candidate` alone) therefore proves the air
gap itself, before the first row and after the last, instead of stating it in prose. `scripts/gate/phase4_airgap.py` runs the probes and decides
every row; the runner's `airgap_*` functions record them: AG1 and AG4 before the first row; AG2, AG3 and AG5 after the last slice row and before
the teardown, and on the exit path of a run that ended early (`finish()` also fills any row an interrupted step left unrecorded). On the Mac and
on a git checkout the five rows are NOT_RUN with the reason and outside the inventory (the air gap is a property of the VM provisioning,
`airgap.sh` v2.2 or later with its boot unit). On a bundle host they are in the inventory, and a missing air gap, a probe that could not run (tool
missing, Docker down, image missing, journal unreadable) or a missing install record is a FAIL with the reason: never PASS, never a skip.

| id | test | pass condition |
|---|---|---|
| AG1 | before the first row: the `krate-airgap` unit is enabled and active; `KRATE-AIRGAP-OUT` and `KRATE-AIRGAP-FWD` end in REJECT; `OUTPUT` ends in the catch-all jump to the first, `DOCKER-USER` in the catch-all jump to the second, and `FORWARD` jumps to `DOCKER-USER` before it jumps to `DOCKER-FORWARD` (Docker processes `DOCKER-USER` first); every non-loopback IPv4 resolver of `/etc/resolv.conf` and `/run/systemd/resolve/resolv.conf` is rejected on port 53 (udp and tcp) in `OUTPUT` and `DOCKER-USER`; then six probes | every check ok and every probe blocked: host HTTP to 1.1.1.1 (curl rc 7 or 28), host DNS of `download.docker.com` (getent rc 2), host IPv6 HTTP to `2606:4700:4700::1111` (curl rc 7 or 28; without an IPv6 route nothing is sent, and the row names the installed v6 side of the gap instead of asserting what it lacks: air gap v2.4 and later reject guest output to `2000::/3` whenever the host has `ip6tables`, and the evidence says whether that rule is present, absent or unusable — a refusal on a host without it is not attributed to the gap) and, with the bundle's python image (`LOG_DISCOVERY_IMAGE`, `--pull never`), container HTTP (a connect to 1.1.1.1:80), container DNS on the default bridge and container DNS on a throw-away user-defined bridge, which is Docker's embedded resolver, the path the product's containers use. The last probe's own lookup must show in dockerd's journal (a control: without it the AG5 count would be blind) |
| AG2 | after the last row: the AG1 checks and probes again, and the air gap was not rebuilt in between | AG1's condition, and the same boot id, the same unit start time (`ActiveEnterTimestamp`), the same rule text of `OUTPUT`, `DOCKER-USER` and the two chains, reject counters of both chains not lower than at AG1, and the packet counters of the rules that jump to the reject chains not lower either (a rule deleted and added again with the same text starts at 0). The host's and the containers' rejected-packet deltas are in the evidence; counters that cannot be read fail. A bare `systemctl restart krate-airgap` changes the unit start time: AG2 fails, conservatively |
| AG3 | no image was pulled in the run | a `docker events --filter type=image --filter type=volume --since <window start>` subscription, opened before AG1's probes and stopped after AG2's, saw no `pull` event, with a control event (a throw-away volume create) seen at the start and at the end. The window start is in `--since` on purpose: the daemon keeps its last 256 events, of all types, in memory and replays that ring whenever `--since` or `--until` is given, so a pull before the window would otherwise be read (moby `daemon/events/events.go:121-124` at docker-v29.9.0). A pull is logged only after it succeeded (`daemon/internal/distribution/pull.go`), so a failed attempt leaves no event and AG5 does not count it either: AG5 counts container lookups and forwarded packets. A supervisor (`phase4_airgap.py watch-loop`) keeps the subscription across a daemon restart: every stream end writes a detach marker (a stream end whose marker did not reach the file fails the row), then it waits for the daemon, records how many events (all types) the daemon's ring holds since the window start, and subscribes again with the same `--since`, which replays the ring; a ring at its limit (256) at the re-attach cannot prove 0 pulls and fails the row. The segment line is labelled a bridged daemon restart only when `docker.service` really restarted; a re-attach after the CLI died on a daemon that stayed up is named as such. The evidence fails a restart without a re-attach. One instant stays unprovable and is not claimed: a pull the ending daemon logged between the stream's last delivered event and its close is lost with that daemon's memory — the row states exactly the events its segments saw. Of the gate's rows only V24 restarts the daemon (`phase4_perses.py`: `systemctl restart docker`, root or `sudo -n`, live-restore off) |
| AG4 | the offline install of this host was proven offline when it was made | the install record `/var/lib/krate-airgap/install-record.json` is complete; was written with the air-gap script now installed (`/usr/local/sbin/krate-airgap`, sha256) and for this product (the sha256 of the installed `krate`, `docker-compose.yml`, `.env.template`, `nginx.conf`, `nginx-stream.conf`, `kafbat.yml` where shipped and `images.lock.tsv` equal those recorded: a reinstalled or edited bundle is not covered by an old record); says the air gap was up before `krate docker-install` (host probes) and after the install (all probes); its pull watcher ran to the end with both controls and saw 0 pulls; and containers asked for no public-looking name during the install. Every field must be present with its type: a missing `pulls` is not "0 pulls" |
| AG5 | the product's containers made no outbound attempt between AG1 and AG2 | the `KRATE-AIRGAP-FWD` reject counter did not move, and `journalctl -u docker --since @<end of AG1> --until @<start of AG2>` holds no `failed to query external DNS server` for a name of two or more labels (the window is the first row to the last row; the teardown is outside it, the containers ask for stopped services' names then). Single-label names (a compose service asked for after it stopped, for example `loki.`, or such a name with one of the host's `search` domains appended) do not fail; the evidence lists the most frequent names of each kind (six, then "(+N more)"). Docker's embedded resolver forwards a container's lookup from the host side, so the lookup appears in `OUTPUT` (sender root, or systemd-resolve behind a stub), not in `KRATE-AIRGAP-FWD`; that is why the journal is counted |

What the probes send: nothing on a side whose reject rule or reject chain is missing (the `OUTPUT` jump and its chain gate the host probes and the embedded-resolver probe, which forwards from the
host side; the `DOCKER-USER` jump, `FORWARD` order and chain gate the container probes; a gated side is a FAIL and is not probed); otherwise on the host one `curl -q -m 5` request to `http://1.1.1.1/`
(a TCP connection and `GET /`), one `getent hosts download.docker.com` (a lookup through the host's resolver) and, only when `ip -6 route get` shows a route, one `curl -q -6 -m 5` request to
`http://[2606:4700:4700::1111]/`; in containers one TCP connect to 1.1.1.1:80 and one `getaddrinfo` of `download.docker.com`, the latter twice (default bridge, user-defined bridge). Bounds: curl 5 s,
getent 6 s, the container probes 6 s inside the container and 15 s outside. curl runs without proxy variables and without a curlrc (`-q`): it reads `http_proxy` and its siblings, and an unreachable
proxy would answer rc 7 for a request that never left the host.

The install record is written while the bundle is installed, by `phase4_airgap.py install-record begin` (after `airgap.sh install`, before
`krate docker-install`: the unit, the rules and the host probes), `watch` (after `docker-install`: starts the pull subscription and proves it
attached with a control event) and `end --edition-dir DIR --mon-dir DIR` (after `krate install` and the image loads: all probes, the subscription
stopped with its end control, the journal window of the install, the script and product digests). Format: JSON `{format: 1, status: complete,
begin, watch, end}`; the path is `/var/lib/krate-airgap/install-record.json`, mode 0644, written atomically. A host provisioned before the record
existed has none, and its AG4 is a FAIL until it is provisioned again.

### Not covered by this runner, proven elsewhere

| what | where | result |
|---|---|---|
| EPC runtime, offline bundle install on a RHEL-9 class host (SELinux enforcing), `logrotate --install` | Rocky Linux 9 Lima VM, `harness/linux-vm/RUNBOOK.md` (clean-room run 2 at 0b32a40: all steps passed offline) and the Phase 1 gate run inside the VM (`harness/gate-receipts/epc-vm-<sha>/receipt.md`) | runbook run 2: PASS; gate receipt: see its verdict |
| Ubuntu deb install | not run (no Ubuntu host in this programme yet) | open |
| amd64 image builds | CI `broker-ci.yml` matrix; the Kafbat image is built per arch with `make kafbat-ui ARCH=amd64` on the bundling host | CI |

## Last run

Bundle-host receipts recorded before the product byte binding (audit D6) print edition file digests that were never compared with the candidate; their `bound: true` means only that a commit was named. Git-checkout receipts were bound by their clean checkout.

The first two receipts below belong to the Phase 3 candidate 3983d74
(2026-10-11, gate runner v6, each run alone on its host, the VM run first): the
Mac run of phases 1–3 with the screenshot story and the full Phase 1 inventory
inside the air-gapped Rocky Linux 9 VM. Both verdicts read PASS. The pairs of
the earlier candidates 503eddb (Mac run 16 PASS 119/0/2, VM run 8 PASS 68/0/0;
superseded by the review-round-3 fixes in 3983d74) and dfa5d05 (Mac run 15
PASS 119/0/2, VM run 7 PASS 68/0/0; superseded by the review-round-2 fixes in
503eddb) and the earlier runs of the same candidate line stay under
`harness/gate-receipts/` as evidence only: Mac runs 12 (9ed280c) and 13
(ad3232e) were stopped and voided when findings arrived during the run (folders
suffixed `-VOID`); Mac run 14 (8d5275f) passed 119/0/2 but its candidate was
superseded; VM run 5 (8d5275f) failed S1/S4 on a Python 3.9 syntax error in
check-identity (fixed in 6f14ea1, with a parse sweep in `make syntax` and
Python 3.9 in CI); VM run 6 (6f14ea1) failed F6 on a one-second readiness flap
after the database returned (F5 and C4 wait for stable readiness since dfa5d05).

The receipt tables after them are pasted verbatim from the two receipts of
candidate cda07a0 (2026-10-10, gate runner v4, each run alone on its host). Both
verdicts read PASS. The owner's acceptance is recorded in the Serena tracker and in PR
#39, not here. Earlier receipts of 2026-10-10 (c88de6a with runner v1; the void
runs 7–10 and the two failed EPC runs at 5b803c6, which found the umask-077
directory defect fixed in d119da4) stay under `harness/gate-receipts/` as
evidence only.

### KRaft, full gate on the development Mac (Phases 1–3 + screenshots), candidate 3983d74

Receipt folder: `harness/gate-receipts/kraft-3983d74-20261011T144337Z/` (receipt.md, receipt.tsv,
run.log, screenshots/01–11 + manifest.json; console `run17-console.log`). The stand-in identity
provider ran as `krate-gate1-gate3-pingstub` on 127.0.0.1:18443; the fixture left 0 containers,
0 volumes and 0 networks. NOT_RUN rows: J7 (needs root and a logrotate binary; decided by the VM
receipt below) and K17 (owned by the runner) are outside the inventory on this host.

| field | value |
|---|---|
| verdict | **PASS** (PASS 119, FAIL 0, NOT_RUN 2, required missing 0: none; required not run: 0; bound: true) |
| candidate commit | 3983d74862ee6b62c3dfd96e88a47072c0f44a10 |
| dirty tracked files at run time | none |
| edition file digests (sha256, 16 hex) | kraft/krate=03892add16913b07 kraft/docker-compose.yml=138c63bd004b94be kraft/.env.template=0c5596d34e961541 kraft/nginx.conf=5476aee8ca36324b sso/identity.py=179ee72a8d8f49ad sso/preflight.py=53392d57fb09c3cb sso/activate.sh=4d46914763446862 sso/configure-dual.py=0d2f8a0627fbb4d6 |
| edition / fixture | kraft in /Users/shamirkhannabil/Development/Krate/harness/worktrees/gate/kraft, Compose project krate-gate1, https://localhost, identity 172.29.250.0/24 (pool 172.29.250.128/25, proxy 172.29.250.10) |
| phases | all; screenshots: true; static: true |
| host | Darwin 27.0.0 arm64; Docker 29.8.2; Compose 5.5.1; Python 3.14.8; OpenSSL 3.6.5 29 Sep 2026 (Library: OpenSSL 3.6.5 29 Sep 2026) |
| images | apache/kafka:3.9.1@sha256:4ceccc577f03f51f6af8dbfda55194d0d892f4fa7913ffbded567ce3895622ed krate/kafka-ui:1.5.0-sso.7@sha256:3aa5e5919571b74c0b83ffa68287f06481ea7318c4a001c58d418534f50da28b nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10 quay.io/keycloak/keycloak:26.8.0@sha256:b0f60d489d51c5d113390bdf5461d4c06e6051be026c05549f2e1e10ec352bcc postgres:17.6-alpine@sha256:ef257d85f76e48da1c64832459b59fcaba1a4dac97bf5d7450c77753542eee94  |
| runner | gate-identity.sh v6 sha256 ac9ea7dc0b0b3f4e; gate/ 38e84f47317ebe0b; runner repository commit 3983d74862ee6b62c3dfd96e88a47072c0f44a10 |
| started / finished (UTC) | 20261011T144337Z / 20261011T152149Z |

| id | phase | criterion | result | evidence |
|---|---|---|---|---|
| S1 | static | S | PASS | gmake check (syntax, lint, compose-check, offline-check, identity-check): Identity foundation verified: templates, realm plan, Kafbat runtime plan, names, Compose services and identity network,  |
| S2 | static | S | PASS | git diff --check clean |
| S3 | static | S | PASS | shellcheck 0.9.0 (CI version) on kraft/krate epc/krate sso/activate.sh, this runner and scripts/gate/stub_idp.sh |
| S4 | static | S | PASS | check-identity: Identity foundation verified: templates, realm plan, Kafbat runtime plan, names, Compose services and identity network, monitoring binds, logrotate drop-in, CLI |
| H1 | 1 | H | PASS | gen-cert:   ✓ Certificate written to certs/server.crt (replace with an org-CA cert anytime) |
| J1 | 1 | J | PASS | identity up exit=1; overlaps the identity subnet 172; both keys named; no container created |
| J2 | 1 | J | PASS | start exit=1 with the clash named; no container created |
| F1 | 1 | F | PASS | identity up exit=0 in pristine state; running services: [keycloak keycloak-db ] (no broker) |
| F2 | 1 | F | PASS | identity status exit=0: keycloak started yes, ready yes, live yes |
| H2 | 1 | H | PASS | master realm users after bootstrap: [admin ] (temp-admin removed) |
| J3 | 1 | J | PASS | journal: 2026-10-11T14:46:38Z up bootstrapped database initialised; permanent admin admin created; temp-admin removed |
| J4 | 1 | J | PASS | krate-realm.json holds placeholders, none of the 4 secret values |
| C1 | 1 | C | PASS | second identity up: 'No changes', .env sha 5c2d65acbd797a4f unchanged |
| F3 | 1 | F | PASS | management port 9000 probes: started=200 ready=200 live=200 realm=200 |
| G1 | 1 | G | PASS | no host ports published: keycloak:[] keycloak-db:[] |
| F4 | 1 | F | PASS | authentication probe (krate-cli client_credentials via proxy) HTTP 200; health probes are separate (F3) |
| G2 | 1 | G | PASS | proxy paths sent as-is (realm discovery and account 200; admin, master realm, metrics, health, bare /identity 404; a dot segment onto the master realm 404; a dot segment onto an allowed path 400; a path parameter 400): /identity/realms/krate/.well-known/openid-configuration=200 /identity/realms/krate/account=200 /identity/admin/=404 /identity/admin/master/console/=404 /identity/realms/master=404 /identity/realms/master/account=404 /identity/metrics=404 /identity/health=404 /identity/health/ready=404 /identity=404 /identity/realms/krate/../master=404 /identity/realms/krate/../krate/account=400 /identity/realms/krate;x=1/account=400 |
| G3 | 1 | G | PASS | db=[krate-gate1_identity ] kc=[krate-gate1_identity krate-gate1_identity-egress ] identity.internal=true subnet=172.29.250.0/24 range=172.29.250.128/25 proxy=172.29.250.10 trusted=172.29.250.10 |
| G4 | 1 | G | PASS | probe container address 172.29.250.131 is inside 172.29.250.128/25 and not 172.29.250.10 |
| G5 | 1 | G | PASS | no route: keycloak is not a name on kafka-network |
| G6 | 1 | G | PASS | forged X-Forwarded-For 9.9.9.9 from peer 172.29.250.131: Keycloak event ipAddress=[172.29.250.131,CLIENT_LOGIN_ERROR ] (peer address recorded, header ignored) |
| G7 | 1 | G | PASS | same request through the proxy with a client-supplied X-Forwarded-For: event ipAddress=192.168.65.1 (nginx replaces the header with the real client address) |
| G8 | 1 | G | PASS | plain:[psql: error: connection to server at "keycloak-db" (172.29.250.129), port 5432 failed: FATAL:  pg_hba.conf rejects connection for host "172.29.250.131", user "keycloak", database "keycloak", no encryption] tls:[t\|TLSv1.3] wrongpw:[psql: error: connection to server at "keycloak-db" (172.29.250.129), port 5432 failed: FATAL:  password authentication failed for user "keycloak"] |
| A1 | 1 | A | PASS | users add (viewer, admin+email, no group, viewer) then list: [gatea:true gated:true gaten:true gatev:true ] |
| A2 | 1 | A | PASS | gatea groups=[KRATE_ADMINS]; 'bad name' refused (exit 1); duplicate gatev refused (exit 1) |
| A3 | 1 | A | PASS | first login: TOTP enrolment + forced password change, OTP required on the 2nd login, wrong OTP refused, old password refused: ENROLLED ['CONFIGURE_TOTP', 'UPDATE_PASSWORD'] aud=krate-ui groups=['KRATE_VIEWERS'] exp=300 iss=https://localhost/identity/realms/krate |
| B1 | 1 | B | PASS | claims contract: gatea → ENROLLED groups=['KRATE_ADMINS']; gaten (no group) → ENROLLED groups=None (no groups claim: nothing to map a role from) |
| B2 | 1 | B | PASS | gatev: correct password+OTP accepted; wrong password refused on the login form with: REFUSED Invalid username or password. |
| B3 | 1 | B | PASS | users disable (exit 0); login refused with: REFUSED Account is disabled, contact your administrator.; users enable (exit 0) |
| B4 | 1 | B | PASS | direct password grant on krate-ui refused: HTTP 400 (standard flow only) |
| B5 | 1 | B | PASS | after 5 rapid wrong passwords the account is temporarily locked (Keycloak's quick-login check locks after two rapid failures, later attempts are not counted): {"failedLoginNotBefore":1791730178,"numFailures":2,"numTemporaryLockouts":0,"disabled":true,"numSecondaryAuthFailures":0,"lastIPFailure":"192.168.65.1","lastFailure":1791730118817} |
| B7 | 1 | B | PASS | a one-time code from the previous 30-second step is accepted (realm look-ahead window 1): {"result": "OK", "claims": {"iss": "https://localhost/identi |
| B6 | 1 | B | PASS | reset-password sets a new temporary password (exit 0; shown once) |
| A4 | 1 | A | PASS | old password refused after reset-password (REFUSED Invalid username or password.) |
| J5 | 1 | J | PASS | journal lines of users add/reset-password carry no secret value: 2026-10-11T14:47:08Z users add ok gatev group=KRATE_VIEWERS |
| C2 | 1 | C | PASS | after 'compose restart keycloak': 5 gate users still listed; identity up → No changes |
| C3 | 1 | C | PASS | identity down + up: 5 users kept; gatea logs in with password+OTP (credentials preserved) |
| H3 | 1 | H | PASS | fresh .env over an existing database: identity up exit=1 (identity database exists but .env lacks KEYCLOAK_ADMIN_PASSWORD KEYCLOAK_DB_PASSWORD KEYCLOAK_KAFBAT_CLIENT_SECRET KEYCLOAK_CLI_CLIENT_SECRET); the stored DB password still works (nothing rotated) |
| I1 | 1 | I | PASS | rotate KEYCLOAK_DB_PASSWORD: old rejected (psql: error: connection to server at "keycloak-db" (172.29.250.129), port 5432 failed: FATAL:  password authentication failed for user "keycloak"), new accepted, Keycloak ready again |
| I2 | 1 | I | PASS | rotate KEYCLOAK_ADMIN_PASSWORD: old password refused by kcadm (exit 1), new one lists master users [admin ] |
| I3 | 1 | I | PASS | rotate KEYCLOAK_CLI_CLIENT_SECRET: users list works, new secret authenticates (HTTP 200), identity up → No changes |
| I5 | 1 | I | PASS | rotate --value with the database password's value: refused (exit 1) naming KEYCLOAK_DB_PASSWORD; .env and Keycloak unchanged (admin login still works) |
| I4 | 1 | I | PASS | config set of a live identity secret refused with the rotate hint (exit 1) |
| D7 | 1 | D | PASS | KRATE_BACKUP_PASSPHRASE of 5 characters refused (exit 1), no archive written |
| D1 | 1 | D | PASS | identity backup: exit 0; mode=600 magic=krate-identity-backup/1; 276568 bytes |
| D2 | 1 | D | PASS | restore while Keycloak runs refused (exit 1):   ✗ Keycloak is running; stop it first: krate identity down |
| D3 | 1 | D | PASS | tampered archive (one bit flipped) refused before decryption: 'integrity check failed: the backup was modified or the passphrase is wrong' (exit 1); wrong passphrase refused the same way (exit 1) |
| D4 | 1 | D | PASS | restore: exit 0; marker user gatem gone; the 5 users of the backup present (now 5); Keycloak verified |
| D5 | 1 | D | PASS | restore reconciled .env: KEYCLOAK_CLI_CLIENT_SECRET back to the backup's value, KEYCLOAK_DB_PASSWORD (a database role) untouched; journal:  restore reconciled .env: KEYCLOAK_CLI_CLIENT_SECRET |
| E1 | 1 | E | PASS | wrong DB password in .env: identity up exit=1; .env not regenerated (still the wrong value); the value appears in neither output nor journal; journal:  start failed keycloak not healthy within 180s |
| E2 | 1 | E | PASS | server.key removed: identity up exit=1 (db-tls is incomplete; missing server); no new key generated |
| E3 | 1 | E | PASS | wrong admin password: up exit=1 with recover-admin hint; recover-admin refused while running (exit 1); after down it recreates the admin (exit 0); master users [admin ] |
| E4 | 1 | E | PASS | admin deleted in Keycloak (lost admin): up exit=1; recover-admin after down recreates it (exit 0); master users [admin ] |
| E5 | 1 | E | PASS | volume exists but no master realm (failed first run): identity up detects it, bootstraps (temp-admin created and removed); master users [admin ] |
| E6 | 1 | E | PASS | lock held by a live process: 'Another krate identity command is running (pid 75617)' (exit 1); after that process died: 'Removing the stale identity lock left by process 75617' and the command proceeds (exit 0) |
| E8 | 1 | E | PASS | 'krate stop' while an identity command holds the lock and KEYCLOAK_ENABLED is still false: 'Another krate identity command is running (pid 75861)' (exit 1); identity services untouched [keycloak keycloak-db proxy ] |
| E7 | 1 | E | PASS | two simultaneous mutating commands: refusals=1 created=1 (one refused and one created, or both serialised; never two half-made users) |
| F5 | 1 | F | PASS | database stopped: ready=503 live=200 (readiness down, liveness up); identity status exit=1; after 60 s restarts=0 state=running health=healthy (no restart loop); database back → ready again and staying ready (3 consecutive status probes at least 3 s apart, first success after 18 s; exit 0) |
| F6 | 1 | F | PASS | identity status after recovery exit=0: keycloak started yes, ready yes, live yes realm krate present KEYCLOAK_ENABLED true 2026-10-11T14:55:09Z down ok keycloak and keycloak-db stopped; volume kept |
| C4 | 1 | C | PASS | renew-db-tls: notAfter=Nov 13 14:45:55 2027 GMT → notAfter=Nov 13 14:57:39 2027 GMT, chains to the CA, .prev discarded, journal ok, Keycloak ready |
| C5 | 1 | C | PASS | injected restart failure: renew-db-tls exit=1, server.crt byte-identical to before (3e3bbcf89a73adcf), .prev consumed, journal 'rolled back'; database healthy on the old certificate (healthy) |
| C6 | 1 | C | PASS | otpPolicyLookAheadWindow set to 0 in Keycloak; identity up (exit 0) reconciled it to 1; journal 'up reconciled realm policy' |
| J6 | 1 | J | PASS | logrotate render names this journal: /Users/shamirkhannabil/Development/Krate/harness/worktrees/gate/kraft/auth/identity-journal.log { rotate 12 maxage 400 copytruncate |
| J7 | 1 | J | NOT_RUN | needs root (or sudo) and a logrotate binary: outside the inventory on this host; decided by the Linux VM receipt |
| A5 | 1 | A | PASS | users list after the whole ladder: 2 gate users |
| D6 | 1 | D | PASS | restore with KEYCLOAK_PUBLIC_URL=https://recovery.example.test/identity: exit 0; krate-ui redirect now [https://recovery.example.test/login/oauth2/code/keycloak]; journal 'restore reconciled krate-ui urls'; set back and identity up (exit 0) reconciles again |
| X1 | 1 | X | PASS | 11 screenshots in /Users/shamirkhannabil/Development/Krate/harness/gate-receipts/kraft-3983d74-20261011T144337Z/screenshots (manifest.json has the captions and the asserted outcomes): STORY OK: 7 assertions over 11 screenshots |
| Z1 | 1 | Z | PASS | 27 distinct secret values (.env and monitoring/.env passwords/secrets/keys, the backup passphrase, 17 temporary passwords, enrolled passwords and TOTP seeds) searched in the raw log (temporary passwords: outside their one-time display line), journal, plan files, receipt rows, screenshot captions and the keycloak, keycloak-db, kafka-ui, proxy and monitoring logs: 0 hits |
| K1 | 2 | K | PASS | auth configure --local (exit 0; Kafbat plan: Keycloak login only (no shared form login), roles from the groups claim /Users/shamirkhannabil/Development/); start (exit 0); auth apply (exit 0, preflight inside); broker container untouched by apply; runtime.yml has no shared login |
| K30 | 2 | K | PASS | second auth apply: exit 0, kafka-ui container unchanged (1e52ab4f4ac2 == 1e52ab4f4ac2), prints 'unchanged ... sessions kept' |
| K27 | 2 | K | PASS | public proxy, paths as-is: /metrics=404 /actuator=404 /actuator/=404 /actuator/health=404 /actuator/prometheus=404 /actuator;x/prometheus=400 /logout/connect=404 /logout/connect/back-channel/keycloak=404 /api/clusters;x=400 /api/clusters=302 (metrics/actuator/back-channel 404; path parameters 400; API redirects anonymous callers to login) |
| K33 | 2 | K | PASS | Host: evil.example.test → HTTP 000, curl exit 52 (444: empty reply); Host: localhost → 302; plain HTTP with Host: localhost → 301 https://localhost/api/clusters (redirect to the public authority); KRATE_PROXY_PUBLIC_HOST=localhost |
| K34 | 2 | K | PASS | gen-cert changed KRATE_PROXY_CONF_SHA (8fb7c4897369ad441ccde1184738d71b → d7c20b91e8c8da92738eefd62560ff1d); auth apply recreated the proxy (b4c811494690 → a8caac86b317, exit 0); second apply kept it (exit 0); proxy serves |
| K28 | 2 | K | PASS | anonymous API call redirects to https://localhost/oauth2/authorization/keycloak |
| M1 | 2 | M | PASS | monitor up exit=0; Prometheus and Loki bound to 127.0.0.1 only, Grafana on all interfaces: prom=[9090/tcp -> 127.0.0.1:19090 ] loki=[3100/tcp -> 127.0.0.1:13100 ] grafana=[3000/tcp -> 0.0.0.0:13000 3000/tcp -> [::]:13000 ] |
| M2 | 2 | M | PASS | kafka-exporter networks: [krate-gate1_kafka-network krate-kraft-monitoring_monitoring ] (brokers' network, not identity) |
| K2 | 2 | K | PASS | 12/12 core reads 200; cluster listed=True lag field=True; other: broker-metrics=200 acls=500 activeproducers=200 config=403 |
| K3 | 2 | K | PASS | 26/26 RBAC-checked mutations 403 (valid CSRF token, body Access Denied); feature absent, refused before RBAC: connector*=500 x4 schema*=400 x2; new topic GET=404, fixture topic 200 |
| K4 | 2 | K | PASS | messages/v2=403 smartfilter-register=403; runtime.yml viewer messages_read=False (KAFKA_UI_VIEWER_MESSAGES=unset) |
| K5 | 2 | K | PASS | admin1 core 11/11 2xx (create,config,partitions,produce,read,msg-delete,offsets-reset,offsets-delete,group-delete,broker-config,delete); not 403: acl-create=500 ksql=200 connector=500 schema=400; d... |
| K6 | 2 | K | PASS | Keycloak login completed (TOTP enrolled); Kafbat callback 302 Location=/login?error; /api/clusters with jar=302 |
| K7 | 2 | K | PASS | after krate identity users disable: new login refused at Keycloak (Account is disabled, contact your administrator.), no code issued; credentials: same password and TOTP signed in twice just before... |
| K8 | 2 | K | PASS | GET /login=200; POST /login=405 ; POST /api/config/authentication=405; then /api/clusters=302; authType=OAUTH2 |
| K9 | 2 | K | PASS | deployed image 3aa5e5919571 vs stub IdP: control=accepted wrong-iss=refused wrong-aud=refused expired=refused bad-signature=refused; no session after each refusal=True |
| K10 | 2 | K | PASS | Kafbat username = Keycloak sub before; after e-mail/first/last name change (username read-only in the user profile): username = same sub True, same permissions True |
| K11 | 2 | K | PASS | admin group removed: open session kept admin (create topic 200); kcadm logout (3 KC sessions) 0.46s, old SESSION 302 after 0.01s; re-login without group: kafbat-refused /login?error |
| K12 | 2 | K | PASS | cross-site POST create-topic with SESSION, no token: 403 (Access Denied); topic GET=404; cross-site POST /logout=403; session still 200 |
| K13 | 2 | K | PASS | GET /logout=200 , session then 200; POST /logout without token=403, session then 200 |
| K14 | 2 | K | PASS | SESSION before login present=True, after login changed=True; old id -> 302, new id -> 200 |
| K15 | 2 | K | PASS | authz redirect_uri=callback; KC auth evil redirect_uri=400; KC logout evil target=400; GET //evil.example/ 302->/oauth2/authorization/keycloak; post-login Location /evil.example/ |
| K16 | 2 | K | PASS | via proxy: Location /oauth2/authorization/keyclo (unspoofed /oauth2/authorization/keyclo); non-proxy peer on kafka-network -> kafka-ui:8080: 302 /gate-spoof/oauth2/authoriza; honoured from non-prox... |
| K17 | 2 | K | NOT_RUN | owned by runner |
| K18 | 2 | K | PASS | ID token aud/azp=krate-cli: callback /login?error, /api/clusters=302; wrong iss: callback /login?error, /api/clusters=302 |
| K19 | 2 | K | PASS | krate-ui user token: /api/clusters=302 userInfo=False; krate-ui ID token: /api/clusters=302 userInfo=False; krate-cli token: /api/clusters=302 userInfo=False |
| K20 | 2 | K | PASS | viewer PUT /api/smartfilters/testexecutions=200 ({"result":true,"error":null}); POST /api/clusters/cluster-1-kraft/cache=200; guide: reachable by every signed-in user |
| K21 | 2 | K | PASS | kcadm users/{id}/logout (2 KC sessions) returned in 0.44s; old SESSION -> 302 /oauth2/authorization/keycloak after 0.01s |
| K22 | 2 | K | PASS | sessions survived the disable (200/200, new login refused: K7); idle limit 900s: after 840s idle 200, after 960s idle 302 /oauth2/authorization/keycloak |
| K23 | 2 | K | PASS | admin no header=403 (Access Denied); wrong token=403; valid token=200; viewer valid token=403 (Access Denied) |
| K24 | 2 | K | PASS | POST /logout+token 302 -> KC end_session; old SESSION 302; id_token_hint yes, post_logout_redirect_uri=https://localhost; KC end-session 302 https://localhost; Keycloak SSO session ended=True |
| K25 | 2 | K | PASS | both1 groups KRATE_ADMINS,KRATE_VIEWERS; permissions include administrator-only ksql=True (20 entries); topic create=200 delete=200 |
| K26 | 2 | K | PASS | identity up rc 0: realm krate present; realm groups before KRATE_ADMINS,KRATE_VIEWERS after KRATE_ADMINS,KRATE_VIEWERS; .env restored rc 0, identity up rc 0; guide documents admin-side rename=True |
| K31 | 2 | K | PASS | Secure=True HttpOnly=False; token before login set, cleared at login=True, new token after=True; session=200 |
| K32 | 2 | K | PASS | missing topic=404 invalid body=400 viewer denied=403; bodies without stackTrace=True |
| Z2 | 2 | Z | PASS | 28 distinct secret values (.env and monitoring/.env passwords/secrets/keys, the backup passphrase, 17 temporary passwords, enrolled passwords and TOTP seeds) searched in the raw log (temporary passwords: outside their one-time display line), journal, plan files, receipt rows, screenshot captions and the keycloak, keycloak-db, kafka-ui, proxy and monitoring logs: 0 hits |
| P1 | 3 | P | PASS | auth configure site.json exit 0; plan auth/keycloak/pingfederate-idp.json shape (provider → krate first broker login; krate browser = cookie ALT 10, redirector ALT 20 → pingfederate, krate forms ALT 30 = password REQ 10 + krate otp CONDITIONAL 20; create-user-if-unique REQUIRED; browserFlow; 2 FORCE mappers): as planned; placeholder only, none of the 31 secret values |
| P2 | 3 | P | PASS | secret missing: exit 1 (PING_KEYCLOAK_CLIENT_SECRET is not set in .env); PEM 600: exit 1 (must be world-readable and writable by its owner only (chmod 644)); http tokenUrl: exit 1 (tokenUrl must be an https URL); restored: exit 0 (positive control) |
| P3 | 3 | P | PASS | auth apply exit 0: realm vs plan (provider, 2 mappers, flows with requirement/priority, redirector config, browserFlow): identical; journal 'apply reconciled identity provider'; second apply exit 0 prints the line 'Identity provider pingfederate: No changes' and journals nothing more |
| P4 | 3 | P | PASS | PEM added: apply recreated Keycloak (86216d8a9b19 → 810d4380b61a), KRATE_TRUSTSTORE_SHA unset → e343b626eccfe3cdaa1e410652089652 in .env and the container; unchanged PEMs: second apply kept 810d4380b61a; a second PEM: recreated again (→ fbfad3f454e6, sha 42cf62c8a30e0a4847d31555841f158b, exit 0); journal 'apply recreated keycloak: truststores changed'; Keycloak log: truststore files in the truststore paths [/opt/keycloak/conf/truststores/gate3-stand-in.crt, /opt/keycloak/conf/truststo |
| P5 | 3 | P | PASS | TLS pinned; ping-viewer signed in through the stand-in; Kafbat permissions ['TOPIC:ANALYSIS_VIEW,VIEW']; topic create 403; topic list 200; hops: 302 /oauth2/authorization/keycloak > 303 realm:proto... |
| P6 | 3 | P | PASS | TLS pinned; ping-admin signed in; topic create 200, cleanup DELETE 200 (removed again); 11 permission entries; hops: 302 /oauth2/authorization/keycloak > 303 realm:protocol/openid-connect/auth > 30... |
| P7 | 3 | P | PASS | TLS pinned; ping-both (both AD groups) signed in; topic create 200, cleanup DELETE 200 (removed again); 19 permission entries (viewer and administrator roles together), administrator entries of P6 ... |
| P8 | 3 | P | PASS | TLS pinned; ping-none (no AD group): kafbat-refused at /login; hops: 302 /oauth2/authorization/keycloak > 303 realm:protocol/openid-connect/auth > 303 realm:broker/pingfederate/login > 200 stand-in... |
| P9 | 3 | P | PASS | TLS pinned; ping-both without APP-KAFKA-ADMINS in the stand-in: next sign-in ok, topic create 403, list 200, realm groups ['KRATE_VIEWERS']; ping-admin without it: kafbat-refused at /login |
| P10 | 3 | P | PASS | TLS pinned; no Keycloak page between the stand-in and Kafbat: ping-viewer: 10 hops, realm pages none, action hops none, requiredActions []; ping-admin: 10 hops, realm pages none, action hops none, ... |
| P11 | 3 | P | PASS | TLS pinned; default path 303 -> /identity/realms/krate/broker/pingfederate/login; kc_idp_hint= 200 login form; local user gate3local: 302 -> /identity/realms/krate/login-actions/required-action (CO... |
| P12 | 3 | P | PASS | TLS pinned; stand-in user gate3clash (same username as the local user): error 409 at /identity/realms/krate/login-actions/first-broker-login (User with username gate3clash already exists. Please lo... |
| P13 | 3 | P | PASS | TLS pinned; POST /logout 302 -> KC end_session; end-session 302 -> /; realm sessions of ping-viewer 2 -> 1 (1 ended); next sign-in hops: 302 /oauth2/authorization/keycloak > 303 realm:protocol/open... |
| P16 | 3 | P | PASS | stand-in secret rotated (exit 0); before identity rotate the brokered sign-in fails at the realm: error ping-viewer: error 502 at /identity/realms/krate/broker/pingfederate/endpoint (Unexpected error when authenticating with identity provider); federated identities 1; identity rotate PING_KEYCLOAK_CLIENT_SECRET --value (stdin) exit 0, line 'Identity provider pingfederate: secret updated', journal 'rotate … applied to identity provider pingfederate', .env carries the new value; afterwards ping-viewer signs in again with its link kept: ok ping-viewer: ok 200 at / (Kafbat UI); federated identities 1 |
| P14 | 3 | P | PASS | plan file removed; auth apply exit 0; realm: provider gone, no krate flow, browserFlow browser; journal 'apply removed identity provider'; Kafbat's default path → realm auth answers HTTP 200 with the login form (1 form) instead of the broker redirect |
| P15 | 3 | P | PASS | CONFIGURE_TOTP defaultAction set to true behind the CLI's back (drift confirmed: 0); identity up exit 0; afterwards defaultAction false and the realm matches the plan again (provider re-applied after P14's removal): identical; journal 'up reconciled required action CONFIGURE_TOTP' and 'up reconciled identity provider' |
| Z3 | 3 | Z | PASS | 34 distinct secret values (.env and monitoring/.env passwords/secrets/keys, the backup passphrase, 19 temporary passwords, enrolled passwords and TOTP seeds) searched in the raw log (temporary passwords: outside their one-time display line), journal, plan files, receipt rows, screenshot captions and the keycloak, keycloak-db, kafka-ui, proxy and monitoring logs: 0 hits |

### EPC, full Phase 1 inventory inside the air-gapped Rocky Linux 9 VM (bundle v105 = product files of 3983d74, runner 3983d74)

Receipt folder: `harness/gate-receipts/epc-vm-3983d74-full/` (receipt.md, receipt.tsv, run.log, the
redacted console log, .exit = 0, screenshots/01–11 + manifest.json; run scripts and logs
`harness/linux-vm/run7/`). The Lima VM is the one created for run 5 (Rocky Linux 9.8 aarch64, SELinux
enforcing, Python 3.9.25), started again before run 8 with the air gap applied again at that time
(it does not survive a stop) and left running with the gap on since; the gap was proven before and
after the install and before and after the gate (`dnf makecache` rc 1, `curl 1.1.1.1` rc 28).
`./krate install` ran offline over the previous installation from the v105 package (sha256
18bfa3b5…, from the bundle's `.sha256` file, checked with `sha256sum -c` in the VM; built from
`git archive 3983d74`) under the default umask; the installed `krate`, `nginx.conf`,
`docker-compose.yml`, `kafbat.yml` and `auth/ui/local.yml` match `git show 3983d74:epc/<file>` by
sha256 and `.env.template` differs only in the five bundle-rewritten `*_IMAGE` lines
(`harness/linux-vm/run7/step5.log`); the static block ran on a clone of the branch at 3983d74
(`--repo`) with the loaded shellcheck image and the bundle's nginx image for the render check; X1
from the loaded Playwright image; J7 as root. As in runs 4–8 the runner's redaction pass stops on
the root-owned `screenshots/manifest.json`, so the raw log stays in the VM (mode 600) and the
`run.log` here is the redacted copy (10 temporary-password lines, all redacted, 0 clear values).

| field | value |
|---|---|
| verdict | **PASS** (PASS 68, FAIL 0, NOT_RUN 0, required missing 0: none; required not run: 0; bound: true) |
| candidate commit | 3983d74862ee6b62c3dfd96e88a47072c0f44a10 (stated as 3983d74862ee6b62c3dfd96e88a47072c0f44a10 and resolved in --repo; edition files bound by digest; static block on that checkout) |
| dirty tracked files at run time | edition: unknown (no git); --repo:  |
| edition file digests (sha256, 16 hex) | epc/krate=a0136a5cddcc68bc epc/docker-compose.yml=21d665d69cbf8468 epc/.env.template=5fe81d22fc59960f epc/nginx.conf=5476aee8ca36324b epc/sso/identity.py=179ee72a8d8f49ad epc/sso/preflight.py=53392d57fb09c3cb epc/sso/activate.sh=4d46914763446862 epc/sso/configure-dual.py=0d2f8a0627fbb4d6 |
| edition / fixture | epc in /opt/krate/epc, Compose project krate-epc, https://localhost, identity 172.29.250.0/24 (pool 172.29.250.128/25, proxy 172.29.250.10) |
| phases | 1; screenshots: true; static: true |
| host | Linux 5.14.0-687.10.1.el9_8.0.1.aarch64 aarch64; Docker 29.9.0; Compose 5.6.0; Python 3.9.25; OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026) |
| images | krate-offline/image:sha256-39bc3b30084ad6ab33ad2c9a525f15c942bf097b18cb2a1825afa6df3411f8b5 krate-offline/image:sha256-e701673a1643cc8a4f196ea98b40b43c629e38f1dc0d57ffb7207dd2c7d9e3fb krate-offline/image:sha256-63ffc0d1f14e4082b832c6a42e606e9a0384a526f16ddd720af7c1f018f2f7c4 krate-offline/image:sha256-6741e706bd2cc2fcc2c97a74f227589c7283e44cdb210e47ea99258f243f6f74 krate-offline/image:sha256-9b9fb55f7e3b2149854def33c728b781dc44d1c5e86492ad62912a527ae234b3  |
| runner | gate-identity.sh v6 sha256 ac9ea7dc0b0b3f4e; gate/ 38e84f47317ebe0b; runner repository commit no git |
| started / finished (UTC) | 20261011T142819Z / 20261011T144317Z |

| id | phase | criterion | result | evidence |
|---|---|---|---|---|
| S1 | static | S | PASS | gmake check (syntax, lint, compose-check, offline-check, identity-check): [nginx render image: krate-offline/image:sha256-63ffc0d1f14e4082b832c6a42e606e9a0384a526f16ddd720af7c1f018f2f7c4 (KRATE_ |
| S2 | static | S | PASS | git diff --check clean |
| S3 | static | S | PASS | shellcheck 0.9.0 (CI version) on kraft/krate epc/krate sso/activate.sh, this runner and scripts/gate/stub_idp.sh |
| S4 | static | S | PASS | check-identity: [nginx render image: krate-offline/image:sha256-63ffc0d1f14e4082b832c6a42e606e9a0384a526f16ddd720af7c1f018f2f7c4 (KRATE_CHECK_NGINX_IMAGE, in place of the pinne |
| H1 | 1 | H | PASS | gen-cert:   ✓ Certificate written to certs/server.crt (replace with an org-CA cert anytime) |
| J1 | 1 | J | PASS | identity up exit=1; overlaps the identity subnet 172; both keys named; no container created |
| J2 | 1 | J | PASS | start exit=1 with the clash named; no container created |
| F1 | 1 | F | PASS | identity up exit=0 in pristine state; running services: [keycloak keycloak-db ] (no broker) |
| F2 | 1 | F | PASS | identity status exit=0: keycloak started yes, ready yes, live yes |
| H2 | 1 | H | PASS | master realm users after bootstrap: [admin ] (temp-admin removed) |
| J3 | 1 | J | PASS | journal: 2026-10-11T14:30:16Z up bootstrapped database initialised; permanent admin admin created; temp-admin removed |
| J4 | 1 | J | PASS | krate-realm.json holds placeholders, none of the 4 secret values |
| C1 | 1 | C | PASS | second identity up: 'No changes', .env sha d9427d1aeb8022bc unchanged |
| F3 | 1 | F | PASS | management port 9000 probes: started=200 ready=200 live=200 realm=200 |
| G1 | 1 | G | PASS | no host ports published: keycloak:[] keycloak-db:[] |
| F4 | 1 | F | PASS | authentication probe (krate-cli client_credentials via proxy) HTTP 200; health probes are separate (F3) |
| G2 | 1 | G | PASS | proxy paths sent as-is (realm discovery and account 200; admin, master realm, metrics, health, bare /identity 404; a dot segment onto the master realm 404; a dot segment onto an allowed path 400; a path parameter 400): /identity/realms/krate/.well-known/openid-configuration=200 /identity/realms/krate/account=200 /identity/admin/=404 /identity/admin/master/console/=404 /identity/realms/master=404 /identity/realms/master/account=404 /identity/metrics=404 /identity/health=404 /identity/health/ready=404 /identity=404 /identity/realms/krate/../master=404 /identity/realms/krate/../krate/account=400 /identity/realms/krate;x=1/account=400 |
| G3 | 1 | G | PASS | db=[krate-epc_identity ] kc=[krate-epc_identity krate-epc_identity-egress ] identity.internal=true subnet=172.29.250.0/24 range=172.29.250.128/25 proxy=172.29.250.10 trusted=172.29.250.10 |
| G4 | 1 | G | PASS | probe container address 172.29.250.131 is inside 172.29.250.128/25 and not 172.29.250.10 |
| G5 | 1 | G | PASS | no route: keycloak is not a name on kafka-network |
| G6 | 1 | G | PASS | forged X-Forwarded-For 9.9.9.9 from peer 172.29.250.131: Keycloak event ipAddress=[172.29.250.131,CLIENT_LOGIN_ERROR ] (peer address recorded, header ignored) |
| G7 | 1 | G | PASS | same request through the proxy with a client-supplied X-Forwarded-For: event ipAddress=172.19.0.1 (nginx replaces the header with the real client address) |
| G8 | 1 | G | PASS | plain:[psql: error: connection to server at "keycloak-db" (172.29.250.129), port 5432 failed: FATAL:  pg_hba.conf rejects connection for host "172.29.250.131", user "keycloak", database "keycloak", no encryption] tls:[t\|TLSv1.3] wrongpw:[psql: error: connection to server at "keycloak-db" (172.29.250.129), port 5432 failed: FATAL:  password authentication failed for user "keycloak"] |
| A1 | 1 | A | PASS | users add (viewer, admin+email, no group, viewer) then list: [gatea:true gated:true gaten:true gatev:true ] |
| A2 | 1 | A | PASS | gatea groups=[KRATE_ADMINS]; 'bad name' refused (exit 1); duplicate gatev refused (exit 1) |
| A3 | 1 | A | PASS | first login: TOTP enrolment + forced password change, OTP required on the 2nd login, wrong OTP refused, old password refused: ENROLLED ['CONFIGURE_TOTP', 'UPDATE_PASSWORD'] aud=krate-ui groups=['KRATE_VIEWERS'] exp=300 iss=https://localhost/identity/realms/krate |
| B1 | 1 | B | PASS | claims contract: gatea → ENROLLED groups=['KRATE_ADMINS']; gaten (no group) → ENROLLED groups=None (no groups claim: nothing to map a role from) |
| B2 | 1 | B | PASS | gatev: correct password+OTP accepted; wrong password refused on the login form with: REFUSED Invalid username or password. |
| B3 | 1 | B | PASS | users disable (exit 0); login refused with: REFUSED Account is disabled, contact your administrator.; users enable (exit 0) |
| B4 | 1 | B | PASS | direct password grant on krate-ui refused: HTTP 400 (standard flow only) |
| B5 | 1 | B | PASS | after 5 rapid wrong passwords the account is temporarily locked (Keycloak's quick-login check locks after two rapid failures, later attempts are not counted): {"failedLoginNotBefore":1791729216,"numFailures":2,"numTemporaryLockouts":0,"disabled":true,"numSecondaryAuthFailures":0,"lastIPFailure":"172.19.0.1","lastFailure":1791729156836} |
| B7 | 1 | B | PASS | a one-time code from the previous 30-second step is accepted (realm look-ahead window 1): {"result": "OK", "claims": {"iss": "https://localhost/identi |
| B6 | 1 | B | PASS | reset-password sets a new temporary password (exit 0; shown once) |
| A4 | 1 | A | PASS | old password refused after reset-password (REFUSED Invalid username or password.) |
| J5 | 1 | J | PASS | journal lines of users add/reset-password carry no secret value: 2026-10-11T14:30:53Z users add ok gatev group=KRATE_VIEWERS |
| C2 | 1 | C | PASS | after 'compose restart keycloak': 5 gate users still listed; identity up → No changes |
| C3 | 1 | C | PASS | identity down + up: 5 users kept; gatea logs in with password+OTP (credentials preserved) |
| H3 | 1 | H | PASS | fresh .env over an existing database: identity up exit=1 (identity database exists but .env lacks KEYCLOAK_ADMIN_PASSWORD KEYCLOAK_DB_PASSWORD KEYCLOAK_KAFBAT_CLIENT_SECRET KEYCLOAK_CLI_CLIENT_SECRET); the stored DB password still works (nothing rotated) |
| I1 | 1 | I | PASS | rotate KEYCLOAK_DB_PASSWORD: old rejected (psql: error: connection to server at "keycloak-db" (172.29.250.129), port 5432 failed: FATAL:  password authentication failed for user "keycloak"), new accepted, Keycloak ready again |
| I2 | 1 | I | PASS | rotate KEYCLOAK_ADMIN_PASSWORD: old password refused by kcadm (exit 1), new one lists master users [admin ] |
| I3 | 1 | I | PASS | rotate KEYCLOAK_CLI_CLIENT_SECRET: users list works, new secret authenticates (HTTP 200), identity up → No changes |
| I5 | 1 | I | PASS | rotate --value with the database password's value: refused (exit 1) naming KEYCLOAK_DB_PASSWORD; .env and Keycloak unchanged (admin login still works) |
| I4 | 1 | I | PASS | config set of a live identity secret refused with the rotate hint (exit 1) |
| D7 | 1 | D | PASS | KRATE_BACKUP_PASSPHRASE of 5 characters refused (exit 1), no archive written |
| D1 | 1 | D | PASS | identity backup: exit 0; mode=600 magic=krate-identity-backup/1; 276568 bytes |
| D2 | 1 | D | PASS | restore while Keycloak runs refused (exit 1):   ✗ Keycloak is running; stop it first: krate identity down |
| D3 | 1 | D | PASS | tampered archive (one bit flipped) refused before decryption: 'integrity check failed: the backup was modified or the passphrase is wrong' (exit 1); wrong passphrase refused the same way (exit 1) |
| D4 | 1 | D | PASS | restore: exit 0; marker user gatem gone; the 5 users of the backup present (now 5); Keycloak verified |
| D5 | 1 | D | PASS | restore reconciled .env: KEYCLOAK_CLI_CLIENT_SECRET back to the backup's value, KEYCLOAK_DB_PASSWORD (a database role) untouched; journal:  restore reconciled .env: KEYCLOAK_CLI_CLIENT_SECRET |
| E1 | 1 | E | PASS | wrong DB password in .env: identity up exit=1; .env not regenerated (still the wrong value); the value appears in neither output nor journal; journal:  start failed keycloak not healthy within 180s |
| E2 | 1 | E | PASS | server.key removed: identity up exit=1 (db-tls is incomplete; missing server); no new key generated |
| E3 | 1 | E | PASS | wrong admin password: up exit=1 with recover-admin hint; recover-admin refused while running (exit 1); after down it recreates the admin (exit 0); master users [admin ] |
| E4 | 1 | E | PASS | admin deleted in Keycloak (lost admin): up exit=1; recover-admin after down recreates it (exit 0); master users [admin ] |
| E5 | 1 | E | PASS | volume exists but no master realm (failed first run): identity up detects it, bootstraps (temp-admin created and removed); master users [admin ] |
| E6 | 1 | E | PASS | lock held by a live process: 'Another krate identity command is running (pid 251864)' (exit 1); after that process died: 'Removing the stale identity lock left by process 251864' and the command proceeds (exit 0) |
| E8 | 1 | E | PASS | 'krate stop' while an identity command holds the lock and KEYCLOAK_ENABLED is still false: 'Another krate identity command is running (pid 252608)' (exit 1); identity services untouched [keycloak keycloak-db proxy ] |
| E7 | 1 | E | PASS | two simultaneous mutating commands: refusals=1 created=1 (one refused and one created, or both serialised; never two half-made users) |
| F5 | 1 | F | PASS | database stopped: ready=503 live=200 (readiness down, liveness up); identity status exit=1; after 60 s restarts=0 state=running health=healthy (no restart loop); database back → ready again and staying ready (3 consecutive status probes at least 3 s apart, first success after 18 s; exit 0) |
| F6 | 1 | F | PASS | identity status after recovery exit=0: keycloak started yes, ready yes, live yes realm krate present KEYCLOAK_ENABLED true 2026-10-11T14:38:40Z down ok keycloak and keycloak-db stopped; volume kept |
| C4 | 1 | C | PASS | renew-db-tls: notAfter=Nov 13 14:29:37 2027 GMT → notAfter=Nov 13 14:41:04 2027 GMT, chains to the CA, .prev discarded, journal ok, Keycloak ready |
| C5 | 1 | C | PASS | injected restart failure: renew-db-tls exit=1, server.crt byte-identical to before (f8cd21413b318179), .prev consumed, journal 'rolled back'; database healthy on the old certificate (healthy) |
| C6 | 1 | C | PASS | otpPolicyLookAheadWindow set to 0 in Keycloak; identity up (exit 0) reconciled it to 1; journal 'up reconciled realm policy' |
| J6 | 1 | J | PASS | logrotate render names this journal: /opt/krate/epc/auth/identity-journal.log { rotate 12 maxage 400 copytruncate |
| J7 | 1 | J | PASS | logrotate --install (exit 0) and 'logrotate -d' dry run accepted; the installed drop-in is removed again by the gate |
| A5 | 1 | A | PASS | users list after the whole ladder: 2 gate users |
| D6 | 1 | D | PASS | restore with KEYCLOAK_PUBLIC_URL=https://recovery.example.test/identity: exit 0; krate-ui redirect now [https://recovery.example.test/login/oauth2/code/keycloak]; journal 'restore reconciled krate-ui urls'; set back and identity up (exit 0) reconciles again |
| X1 | 1 | X | PASS | 11 screenshots in /home/shamirkhannabil.guest/gate/receipt-epc-3983d74862ee6b62c3dfd96e88a47072c0f44a10/screenshots (manifest.json has the captions and the asserted outcomes): STORY OK: 7 assertions over 11 screenshots |
| Z1 | 1 | Z | PASS | 27 distinct secret values (.env and monitoring/.env passwords/secrets/keys, the backup passphrase, 17 temporary passwords, enrolled passwords and TOTP seeds) searched in the raw log (temporary passwords: outside their one-time display line), journal, plan files, receipt rows, screenshot captions and the keycloak, keycloak-db, kafka-ui, proxy and monitoring logs: 0 hits |

### KRaft, full gate on the development Mac (Phase 1 + screenshots + Phase 2)

Receipt folder: `harness/gate-receipts/kraft-cda07a0-20261010T173432Z/` (receipt.md, receipt.tsv,
run.log with every secret value replaced, `screenshots/01…11-*.png` with
`manifest.json`: captions and the asserted outcomes per step). The two NOT_RUN
rows are outside the inventory on this host: J7 (no root, decided by the VM
receipt) and K17 (owned by the runner, the EPC runtime is the VM receipt).

| field | value |
|---|---|
| verdict | **PASS** (PASS 102, FAIL 0, NOT_RUN 2, required missing 0: none; required not run: 0; bound: true) |
| candidate commit | cda07a0b59c4d096714350fee3f884abde94b235 |
| dirty tracked files at run time | none |
| edition file digests (sha256, 16 hex) | kraft/krate=208317cd22aa20c9 kraft/docker-compose.yml=c7c1a38fa72e0e6a kraft/.env.template=e6eac0c698061b47 kraft/nginx.conf=5476aee8ca36324b sso/identity.py=aabfa1262853ad16 sso/preflight.py=84722aa52447faed sso/activate.sh=b231d9332395f18e |
| edition / fixture | kraft in /Users/shamirkhannabil/Development/Krate/harness/worktrees/gate-phase1/kraft, Compose project krate-gate1, https://localhost:8443, identity 172.29.250.0/24 (pool 172.29.250.128/25, proxy 172.29.250.10) |
| phases | all; screenshots: true; static: true |
| host | Darwin 27.0.0 arm64; Docker 29.8.0; Compose 5.5.1; Python 3.14.8; OpenSSL 3.6.5 29 Sep 2026 (Library: OpenSSL 3.6.5 29 Sep 2026) |
| images | apache/kafka:3.9.1@sha256:4ceccc577f03f51f6af8dbfda55194d0d892f4fa7913ffbded567ce3895622ed krate/kafka-ui:1.5.0-sso.7@sha256:3aa5e5919571b74c0b83ffa68287f06481ea7318c4a001c58d418534f50da28b nginx:1.27-alpine@sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10 quay.io/keycloak/keycloak:26.8.0@sha256:b0f60d489d51c5d113390bdf5461d4c06e6051be026c05549f2e1e10ec352bcc postgres:17.6-alpine@sha256:ef257d85f76e48da1c64832459b59fcaba1a4dac97bf5d7450c77753542eee94  |
| runner | gate-identity.sh v4 sha256 dce78cac31e9e4bb; gate/ 26f52d1fbaedd0a8; runner repository commit cda07a0b59c4d096714350fee3f884abde94b235 |
| started / finished (UTC) | 20261010T173432Z / 20261010T181054Z |

| id | phase | criterion | result | evidence |
|---|---|---|---|---|
| S1 | static | S | PASS | gmake check (syntax, lint, compose-check, offline-check, identity-check): Identity foundation verified: templates, realm plan, Kafbat runtime plan, names, Compose services and identity network,  |
| S2 | static | S | PASS | git diff --check clean |
| S3 | static | S | PASS | shellcheck 0.9.0 (CI version) on kraft/krate epc/krate sso/activate.sh and this runner |
| S4 | static | S | PASS | check-identity: Identity foundation verified: templates, realm plan, Kafbat runtime plan, names, Compose services and identity network, monitoring binds, logrotate drop-in, CLI |
| H1 | 1 | H | PASS | gen-cert:   ✓ Certificate written to certs/server.crt (replace with an org-CA cert anytime) |
| J1 | 1 | J | PASS | identity up exit=1; overlaps the identity subnet 172; both keys named; no container created |
| J2 | 1 | J | PASS | start exit=1 with the clash named; no container created |
| F1 | 1 | F | PASS | identity up exit=0 in pristine state; running services: [keycloak keycloak-db ] (no broker) |
| F2 | 1 | F | PASS | identity status exit=0: keycloak started yes, ready yes, live yes |
| H2 | 1 | H | PASS | master realm users after bootstrap: [admin ] (temp-admin removed) |
| J3 | 1 | J | PASS | journal: 2026-10-10T17:37:00Z up bootstrapped database initialised; permanent admin admin created; temp-admin removed |
| J4 | 1 | J | PASS | krate-realm.json holds placeholders, none of the 4 secret values |
| C1 | 1 | C | PASS | second identity up: 'No changes', .env sha d573d036d94716a0 unchanged |
| F3 | 1 | F | PASS | management port 9000 probes: started=200 ready=200 live=200 realm=200 |
| G1 | 1 | G | PASS | no host ports published: keycloak:[] keycloak-db:[] |
| F4 | 1 | F | PASS | authentication probe (krate-cli client_credentials via proxy) HTTP 200; health probes are separate (F3) |
| G2 | 1 | G | PASS | proxy paths sent as-is (realm discovery and account 200; admin, master realm, metrics, health, bare /identity 404; a dot segment onto the master realm 404; a dot segment onto an allowed path 400; a path parameter 400): /identity/realms/krate/.well-known/openid-configuration=200 /identity/realms/krate/account=200 /identity/admin/=404 /identity/admin/master/console/=404 /identity/realms/master=404 /identity/realms/master/account=404 /identity/metrics=404 /identity/health=404 /identity/health/ready=404 /identity=404 /identity/realms/krate/../master=404 /identity/realms/krate/../krate/account=400 /identity/realms/krate;x=1/account=400 |
| G3 | 1 | G | PASS | db=[krate-gate1_identity ] kc=[krate-gate1_identity krate-gate1_identity-egress ] identity.internal=true subnet=172.29.250.0/24 range=172.29.250.128/25 proxy=172.29.250.10 trusted=172.29.250.10 |
| G4 | 1 | G | PASS | probe container address 172.29.250.131 is inside 172.29.250.128/25 and not 172.29.250.10 |
| G5 | 1 | G | PASS | no route: keycloak is not a name on kafka-network |
| G6 | 1 | G | PASS | forged X-Forwarded-For 9.9.9.9 from peer 172.29.250.131: Keycloak event ipAddress=[172.29.250.131,CLIENT_LOGIN_ERROR ] (peer address recorded, header ignored) |
| G7 | 1 | G | PASS | same request through the proxy with a client-supplied X-Forwarded-For: event ipAddress=192.168.65.1 (nginx replaces the header with the real client address) |
| G8 | 1 | G | PASS | plain:[psql: error: connection to server at "keycloak-db" (172.29.250.129), port 5432 failed: FATAL:  pg_hba.conf rejects connection for host "172.29.250.131", user "keycloak", database "keycloak", no encryption] tls:[t\|TLSv1.3] wrongpw:[psql: error: connection to server at "keycloak-db" (172.29.250.129), port 5432 failed: FATAL:  password authentication failed for user "keycloak"] |
| A1 | 1 | A | PASS | users add (viewer, admin+email, no group, viewer) then list: [gatea:true gated:true gaten:true gatev:true ] |
| A2 | 1 | A | PASS | gatea groups=[KRATE_ADMINS]; 'bad name' refused (exit 1); duplicate gatev refused (exit 1) |
| A3 | 1 | A | PASS | first login: TOTP enrolment + forced password change, OTP required on the 2nd login, wrong OTP refused, old password refused: ENROLLED ['CONFIGURE_TOTP', 'UPDATE_PASSWORD'] aud=krate-ui groups=['KRATE_VIEWERS'] exp=300 iss=https://localhost:8443/identity/realms/krate |
| B1 | 1 | B | PASS | claims contract: gatea → ENROLLED groups=['KRATE_ADMINS']; gaten (no group) → ENROLLED groups=None (no groups claim: nothing to map a role from) |
| B2 | 1 | B | PASS | gatev: correct password+OTP accepted; wrong password refused on the login form with: REFUSED Invalid username or password. |
| B3 | 1 | B | PASS | users disable (exit 0); login refused with: REFUSED Account is disabled, contact your administrator.; users enable (exit 0) |
| B4 | 1 | B | PASS | direct password grant on krate-ui refused: HTTP 400 (standard flow only) |
| B5 | 1 | B | PASS | after 5 rapid wrong passwords the account is temporarily locked (Keycloak's quick-login check locks after two rapid failures, later attempts are not counted): {"failedLoginNotBefore":1791654010,"numFailures":2,"numTemporaryLockouts":0,"disabled":true,"numSecondaryAuthFailures":0,"lastIPFailure":"192.168.65.1","lastFailure":1791653950676} |
| B7 | 1 | B | PASS | a one-time code from the previous 30-second step is accepted (realm look-ahead window 1): {"result": "OK", "claims": {"iss": "https://localhost:8443/i |
| B6 | 1 | B | PASS | reset-password sets a new temporary password (exit 0; shown once) |
| A4 | 1 | A | PASS | old password refused after reset-password (REFUSED Invalid username or password.) |
| J5 | 1 | J | PASS | journal lines of users add/reset-password carry no secret value: 2026-10-10T17:37:33Z users add ok gatev group=KRATE_VIEWERS |
| C2 | 1 | C | PASS | after 'compose restart keycloak': 5 gate users still listed; identity up → No changes |
| C3 | 1 | C | PASS | identity down + up: 5 users kept; gatea logs in with password+OTP (credentials preserved) |
| H3 | 1 | H | PASS | fresh .env over an existing database: identity up exit=1 (identity database exists but .env lacks KEYCLOAK_ADMIN_PASSWORD KEYCLOAK_DB_PASSWORD KEYCLOAK_KAFBAT_CLIENT_SECRET KEYCLOAK_CLI_CLIENT_SECRET); the stored DB password still works (nothing rotated) |
| I1 | 1 | I | PASS | rotate KEYCLOAK_DB_PASSWORD: old rejected (psql: error: connection to server at "keycloak-db" (172.29.250.129), port 5432 failed: FATAL:  password authentication failed for user "keycloak"), new accepted, Keycloak ready again |
| I2 | 1 | I | PASS | rotate KEYCLOAK_ADMIN_PASSWORD: old password refused by kcadm (exit 1), new one lists master users [admin ] |
| I3 | 1 | I | PASS | rotate KEYCLOAK_CLI_CLIENT_SECRET: users list works, new secret authenticates (HTTP 200), identity up → No changes |
| I5 | 1 | I | PASS | rotate --value with the database password's value: refused (exit 1) naming KEYCLOAK_DB_PASSWORD; .env and Keycloak unchanged (admin login still works) |
| I4 | 1 | I | PASS | config set of a live identity secret refused with the rotate hint (exit 1) |
| D7 | 1 | D | PASS | KRATE_BACKUP_PASSPHRASE of 5 characters refused (exit 1), no archive written |
| D1 | 1 | D | PASS | identity backup: exit 0; mode=600 magic=krate-identity-backup/1; 276568 bytes |
| D2 | 1 | D | PASS | restore while Keycloak runs refused (exit 1):   ✗ Keycloak is running; stop it first: krate identity down |
| D3 | 1 | D | PASS | tampered archive (one bit flipped) refused before decryption: 'integrity check failed: the backup was modified or the passphrase is wrong' (exit 1); wrong passphrase refused the same way (exit 1) |
| D4 | 1 | D | PASS | restore: exit 0; marker user gatem gone; the 5 users of the backup present (now 5); Keycloak verified |
| D5 | 1 | D | PASS | restore reconciled .env: KEYCLOAK_CLI_CLIENT_SECRET back to the backup's value, KEYCLOAK_DB_PASSWORD (a database role) untouched; journal:  restore reconciled .env: KEYCLOAK_CLI_CLIENT_SECRET |
| E1 | 1 | E | PASS | wrong DB password in .env: identity up exit=1; .env not regenerated (still the wrong value); the value appears in neither output nor journal; journal:  start failed keycloak not healthy within 180s |
| E2 | 1 | E | PASS | server.key removed: identity up exit=1 (db-tls is incomplete; missing server); no new key generated |
| E3 | 1 | E | PASS | wrong admin password: up exit=1 with recover-admin hint; recover-admin refused while running (exit 1); after down it recreates the admin (exit 0); master users [admin ] |
| E4 | 1 | E | PASS | admin deleted in Keycloak (lost admin): up exit=1; recover-admin after down recreates it (exit 0); master users [admin ] |
| E5 | 1 | E | PASS | volume exists but no master realm (failed first run): identity up detects it, bootstraps (temp-admin created and removed); master users [admin ] |
| E6 | 1 | E | PASS | lock held by a live process: 'Another krate identity command is running (pid 54781)' (exit 1); after that process died: 'Removing the stale identity lock left by process 54781' and the command proceeds (exit 0) |
| E8 | 1 | E | PASS | 'krate stop' while an identity command holds the lock and KEYCLOAK_ENABLED is still false: 'Another krate identity command is running (pid 54977)' (exit 1); identity services untouched [keycloak keycloak-db proxy ] |
| E7 | 1 | E | PASS | two simultaneous mutating commands: refusals=1 created=1 (one refused and one created, or both serialised; never two half-made users) |
| F5 | 1 | F | PASS | database stopped: ready=503 live=200 (readiness down, liveness up); identity status exit=1; after 60 s restarts=0 state=running health=healthy (no restart loop); database back → ready again (status exit 0) |
| F6 | 1 | F | PASS | identity status after recovery exit=0: keycloak started yes, ready yes, live yes realm krate present KEYCLOAK_ENABLED true 2026-10-10T17:46:27Z down ok keycloak and keycloak-db stopped; volume kept |
| C4 | 1 | C | PASS | renew-db-tls: notAfter=Nov 12 17:36:02 2027 GMT → notAfter=Nov 12 17:49:18 2027 GMT, chains to the CA, .prev discarded, journal ok, Keycloak ready |
| C5 | 1 | C | PASS | injected restart failure: renew-db-tls exit=1, server.crt byte-identical to before (e0acc8374bb22db6), .prev consumed, journal 'rolled back'; database healthy on the old certificate (healthy) |
| C6 | 1 | C | PASS | otpPolicyLookAheadWindow set to 0 in Keycloak; identity up (exit 0) reconciled it to 1; journal 'up reconciled realm policy' |
| J6 | 1 | J | PASS | logrotate render names this journal: /Users/shamirkhannabil/Development/Krate/harness/worktrees/gate-phase1/kraft/auth/identity-journal.log { rotate 12 maxage 400 copytruncate |
| J7 | 1 | J | NOT_RUN | needs root (or sudo) and a logrotate binary: outside the inventory on this host; decided by the Linux VM receipt |
| A5 | 1 | A | PASS | users list after the whole ladder: 2 gate users |
| D6 | 1 | D | PASS | restore with KEYCLOAK_PUBLIC_URL=https://recovery.example.test/identity: exit 0; krate-ui redirect now [https://recovery.example.test/login/oauth2/code/keycloak]; journal 'restore reconciled krate-ui urls'; set back and identity up (exit 0) reconciles again |
| X1 | 1 | X | PASS | 11 screenshots in /Users/shamirkhannabil/Development/Krate/harness/gate-receipts/kraft-cda07a0-20261010T173432Z/screenshots (manifest.json has the captions and the asserted outcomes): STORY OK: 7 assertions over 11 screenshots |
| Z1 | 1 | Z | PASS | 27 distinct secret values (.env and monitoring/.env passwords/secrets/keys, the backup passphrase, 17 temporary passwords, enrolled passwords and TOTP seeds) searched in the raw log (temporary passwords: outside their one-time display line), journal, plan files, receipt rows, screenshot captions and the keycloak, keycloak-db, kafka-ui, proxy and monitoring logs: 0 hits |
| K1 | 2 | K | PASS | auth configure --local (exit 0; Kafbat plan: Keycloak login only (no shared form login), roles from the groups claim /Users/shamirkhannabil/Development/); start (exit 0); auth apply (exit 0, preflight inside); broker container untouched by apply; runtime.yml has no shared login |
| K30 | 2 | K | PASS | second auth apply: exit 0, kafka-ui container unchanged (f879e3ad9082 == f879e3ad9082), prints 'unchanged ... sessions kept' |
| K27 | 2 | K | PASS | public proxy, paths as-is: /metrics=404 /actuator=404 /actuator/=404 /actuator/health=404 /actuator/prometheus=404 /actuator;x/prometheus=400 /logout/connect=404 /logout/connect/back-channel/keycloak=404 /api/clusters;x=400 /api/clusters=302 (metrics/actuator/back-channel 404; path parameters 400; API redirects anonymous callers to login) |
| K33 | 2 | K | PASS | Host: evil.example.test → HTTP 000, curl exit 52 (444: empty reply); Host: localhost:8443 → 302; plain HTTP with Host: localhost → 301 https://localhost:8443/api/clusters (redirect to the public authority); KRATE_PROXY_PUBLIC_HOST=localhost:8443 |
| K34 | 2 | K | PASS | gen-cert changed KRATE_PROXY_CONF_SHA (b4f254b4379396ca081d69652cc4be9d → e1156e81137328043fcbaee752b9c04e); auth apply recreated the proxy (269d27fb4749 → 10b874930bcb, exit 0); second apply kept it (exit 0); proxy serves |
| K28 | 2 | K | PASS | anonymous API call redirects to https://localhost:8443/oauth2/authorization/keycloak |
| M1 | 2 | M | PASS | monitor up exit=0; Prometheus and Loki bound to 127.0.0.1 only, Grafana on all interfaces: prom=[9090/tcp -> 127.0.0.1:19090 ] loki=[3100/tcp -> 127.0.0.1:13100 ] grafana=[3000/tcp -> 0.0.0.0:13000 3000/tcp -> [::]:13000 ] |
| M2 | 2 | M | PASS | kafka-exporter networks: [krate-gate1_kafka-network krate-kraft-monitoring_monitoring ] (brokers' network, not identity) |
| K2 | 2 | K | PASS | 12/12 core reads 200; cluster listed=True lag field=True; other: broker-metrics=200 acls=500 activeproducers=200 config=403 |
| K3 | 2 | K | PASS | 26/26 RBAC-checked mutations 403 (valid CSRF token, body Access Denied); feature absent, refused before RBAC: connector*=500 x4 schema*=400 x2; new topic GET=404, fixture topic 200 |
| K4 | 2 | K | PASS | messages/v2=403 smartfilter-register=403; runtime.yml viewer messages_read=False (KAFKA_UI_VIEWER_MESSAGES=unset) |
| K5 | 2 | K | PASS | admin1 core 11/11 2xx (create,config,partitions,produce,read,msg-delete,offsets-reset,offsets-delete,group-delete,broker-config,delete); not 403: acl-create=500 ksql=200 connector=500 schema=400; d... |
| K6 | 2 | K | PASS | Keycloak login completed (TOTP enrolled); Kafbat callback 302 Location=/login?error; /api/clusters with jar=302 |
| K7 | 2 | K | PASS | after krate identity users disable: new login refused at Keycloak (Account is disabled, contact your administrator.), no code issued; credentials: same password and TOTP signed in twice just before... |
| K8 | 2 | K | PASS | GET /login=200; POST /login=405 ; POST /api/config/authentication=405; then /api/clusters=302; authType=OAUTH2 |
| K9 | 2 | K | PASS | deployed image 3aa5e5919571 vs stub IdP: control=accepted wrong-iss=refused wrong-aud=refused expired=refused bad-signature=refused; no session after each refusal=True |
| K10 | 2 | K | PASS | Kafbat username = Keycloak sub before; after e-mail/first/last name change (username read-only in the user profile): username = same sub True, same permissions True |
| K11 | 2 | K | PASS | admin group removed: open session kept admin (create topic 200); kcadm logout (3 KC sessions) 0.58s, old SESSION 302 after 0.01s; re-login without group: kafbat-refused /login?error |
| K12 | 2 | K | PASS | cross-site POST create-topic with SESSION, no token: 403 (Access Denied); topic GET=404; cross-site POST /logout=403; session still 200 |
| K13 | 2 | K | PASS | GET /logout=200 , session then 200; POST /logout without token=403, session then 200 |
| K14 | 2 | K | PASS | SESSION before login present=True, after login changed=True; old id -> 302, new id -> 200 |
| K15 | 2 | K | PASS | authz redirect_uri=callback; KC auth evil redirect_uri=400; KC logout evil target=400; GET //evil.example/ 302->/oauth2/authorization/keycloak; post-login Location /evil.example/ |
| K16 | 2 | K | PASS | via proxy: Location /oauth2/authorization/keyclo (unspoofed /oauth2/authorization/keyclo); non-proxy peer on kafka-network -> kafka-ui:8080: 302 /gate-spoof/oauth2/authoriza; honoured from non-prox... |
| K17 | 2 | K | NOT_RUN | owned by runner |
| K18 | 2 | K | PASS | ID token aud/azp=krate-cli: callback /login?error, /api/clusters=302; wrong iss: callback /login?error, /api/clusters=302 |
| K19 | 2 | K | PASS | krate-ui user token: /api/clusters=302 userInfo=False; krate-ui ID token: /api/clusters=302 userInfo=False; krate-cli token: /api/clusters=302 userInfo=False |
| K20 | 2 | K | PASS | viewer PUT /api/smartfilters/testexecutions=200 ({"result":true,"error":null}); POST /api/clusters/cluster-1-kraft/cache=200; guide: reachable by every signed-in user |
| K21 | 2 | K | PASS | kcadm users/{id}/logout (2 KC sessions) returned in 0.54s; old SESSION -> 302 /oauth2/authorization/keycloak after 0.01s |
| K22 | 2 | K | PASS | sessions survived the disable (200/200, new login refused: K7); idle limit 900s: after 840s idle 200, after 960s idle 302 /oauth2/authorization/keycloak |
| K23 | 2 | K | PASS | admin no header=403 (Access Denied); wrong token=403; valid token=200; viewer valid token=403 (Access Denied) |
| K24 | 2 | K | PASS | POST /logout+token 302 -> KC end_session; old SESSION 302; id_token_hint yes, post_logout_redirect_uri=https://localhost:8443; KC end-session 302 https://localhost:8443; Keycloak SSO session ended=... |
| K25 | 2 | K | PASS | both1 groups KRATE_ADMINS,KRATE_VIEWERS; permissions include administrator-only ksql=True (20 entries); topic create=200 delete=200 |
| K26 | 2 | K | PASS | identity up rc 0: realm krate present; realm groups before KRATE_ADMINS,KRATE_VIEWERS after KRATE_ADMINS,KRATE_VIEWERS; .env restored rc 0, identity up rc 0; guide documents admin-side rename=True |
| K31 | 2 | K | PASS | Secure=True HttpOnly=False; token before login set, cleared at login=True, new token after=True; session=200 |
| K32 | 2 | K | PASS | missing topic=404 invalid body=400 viewer denied=403; bodies without stackTrace=True |
| Z2 | 2 | Z | PASS | 28 distinct secret values (.env and monitoring/.env passwords/secrets/keys, the backup passphrase, 17 temporary passwords, enrolled passwords and TOTP seeds) searched in the raw log (temporary passwords: outside their one-time display line), journal, plan files, receipt rows, screenshot captions and the keycloak, keycloak-db, kafka-ui, proxy and monitoring logs: 0 hits |

### EPC, Phase 1 inside the air-gapped Rocky Linux 9 VM (bundle v101, product files of cda07a0)

Receipt folder: `harness/gate-receipts/epc-vm-cda07a0/` (receipt.md, receipt.tsv, run.log, the redacted
console log and the exit code). The bundle was built from a clean `git archive`
of c5a527a, whose edition files are byte-identical to cda07a0's (the later
commits touch the gate only); the runner is cda07a0's, invoked with
`--candidate cda07a0 --project krate-epc --phase 1 --wipe --no-static
--no-screenshots`, so S1–S4 and X1 are NOT_RUN by invocation and outside the
inventory. The air gap was on throughout (`dnf makecache` rc 1, `curl 1.1.1.1`
rc 28 before the run), the Mac ran nothing else, and the fixture left 0
containers. Six of the seven edition digests match `git show cda07a0:epc/…`;
`.env.template` differs by its five rewritten `*_IMAGE` lines only.

| field | value |
|---|---|
| verdict | **PASS** (PASS 63, FAIL 0, NOT_RUN 5, required missing 0: none; required not run: 0; bound: true) |
| candidate commit | cda07a0 (stated; no git here, bound by the edition file digests) |
| dirty tracked files at run time | unknown (no git); the file digests bind the candidate |
| edition file digests (sha256, 16 hex) | epc/krate=bcae176b14d33fbc epc/docker-compose.yml=44dca2e521e90e56 epc/.env.template=57048975b5dfbf65 epc/nginx.conf=5476aee8ca36324b epc/sso/identity.py=aabfa1262853ad16 epc/sso/preflight.py=84722aa52447faed epc/sso/activate.sh=b231d9332395f18e |
| edition / fixture | epc in /opt/krate/epc, Compose project krate-epc, https://localhost, identity 172.29.250.0/24 (pool 172.29.250.128/25, proxy 172.29.250.10) |
| phases | 1; screenshots: false; static: false |
| host | Linux 5.14.0-687.10.1.el9_8.0.1.aarch64 aarch64; Docker 29.9.0; Compose 5.6.0; Python 3.9.25; OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026) |
| images | krate-offline/image:sha256-39bc3b30084ad6ab33ad2c9a525f15c942bf097b18cb2a1825afa6df3411f8b5 krate-offline/image:sha256-e701673a1643cc8a4f196ea98b40b43c629e38f1dc0d57ffb7207dd2c7d9e3fb krate-offline/image:sha256-63ffc0d1f14e4082b832c6a42e606e9a0384a526f16ddd720af7c1f018f2f7c4 krate-offline/image:sha256-6741e706bd2cc2fcc2c97a74f227589c7283e44cdb210e47ea99258f243f6f74 krate-offline/image:sha256-9b9fb55f7e3b2149854def33c728b781dc44d1c5e86492ad62912a527ae234b3  |
| runner | gate-identity.sh v4 sha256 dce78cac31e9e4bb; gate/ 26f52d1fbaedd0a8; runner repository commit no git |
| started / finished (UTC) | 20261010T171803Z / 20261010T173413Z |

| id | phase | criterion | result | evidence |
|---|---|---|---|---|
| S1 | static | S | NOT_RUN | --no-static (outside the inventory) |
| S2 | static | S | NOT_RUN | --no-static (outside the inventory) |
| S3 | static | S | NOT_RUN | --no-static (outside the inventory) |
| S4 | static | S | NOT_RUN | --no-static (outside the inventory) |
| H1 | 1 | H | PASS | gen-cert:   ✓ Certificate written to certs/server.crt (replace with an org-CA cert anytime) |
| J1 | 1 | J | PASS | identity up exit=1; overlaps the identity subnet 172; both keys named; no container created |
| J2 | 1 | J | PASS | start exit=1 with the clash named; no container created |
| F1 | 1 | F | PASS | identity up exit=0 in pristine state; running services: [keycloak keycloak-db ] (no broker) |
| F2 | 1 | F | PASS | identity status exit=0: keycloak started yes, ready yes, live yes |
| H2 | 1 | H | PASS | master realm users after bootstrap: [admin ] (temp-admin removed) |
| J3 | 1 | J | PASS | journal: 2026-10-10T17:18:55Z up bootstrapped database initialised; permanent admin admin created; temp-admin removed |
| J4 | 1 | J | PASS | krate-realm.json holds placeholders, none of the 4 secret values |
| C1 | 1 | C | PASS | second identity up: 'No changes', .env sha 93deecd677cf0352 unchanged |
| F3 | 1 | F | PASS | management port 9000 probes: started=200 ready=200 live=200 realm=200 |
| G1 | 1 | G | PASS | no host ports published: keycloak:[] keycloak-db:[] |
| F4 | 1 | F | PASS | authentication probe (krate-cli client_credentials via proxy) HTTP 200; health probes are separate (F3) |
| G2 | 1 | G | PASS | proxy paths sent as-is (realm discovery and account 200; admin, master realm, metrics, health, bare /identity 404; a dot segment onto the master realm 404; a dot segment onto an allowed path 400; a path parameter 400): /identity/realms/krate/.well-known/openid-configuration=200 /identity/realms/krate/account=200 /identity/admin/=404 /identity/admin/master/console/=404 /identity/realms/master=404 /identity/realms/master/account=404 /identity/metrics=404 /identity/health=404 /identity/health/ready=404 /identity=404 /identity/realms/krate/../master=404 /identity/realms/krate/../krate/account=400 /identity/realms/krate;x=1/account=400 |
| G3 | 1 | G | PASS | db=[krate-epc_identity ] kc=[krate-epc_identity krate-epc_identity-egress ] identity.internal=true subnet=172.29.250.0/24 range=172.29.250.128/25 proxy=172.29.250.10 trusted=172.29.250.10 |
| G4 | 1 | G | PASS | probe container address 172.29.250.131 is inside 172.29.250.128/25 and not 172.29.250.10 |
| G5 | 1 | G | PASS | no route: keycloak is not a name on kafka-network |
| G6 | 1 | G | PASS | forged X-Forwarded-For 9.9.9.9 from peer 172.29.250.131: Keycloak event ipAddress=[172.29.250.131,CLIENT_LOGIN_ERROR ] (peer address recorded, header ignored) |
| G7 | 1 | G | PASS | same request through the proxy with a client-supplied X-Forwarded-For: event ipAddress=172.19.0.1 (nginx replaces the header with the real client address) |
| G8 | 1 | G | PASS | plain:[psql: error: connection to server at "keycloak-db" (172.29.250.129), port 5432 failed: FATAL:  pg_hba.conf rejects connection for host "172.29.250.131", user "keycloak", database "keycloak", no encryption] tls:[t\|TLSv1.3] wrongpw:[psql: error: connection to server at "keycloak-db" (172.29.250.129), port 5432 failed: FATAL:  password authentication failed for user "keycloak"] |
| A1 | 1 | A | PASS | users add (viewer, admin+email, no group, viewer) then list: [gatea:true gated:true gaten:true gatev:true ] |
| A2 | 1 | A | PASS | gatea groups=[KRATE_ADMINS]; 'bad name' refused (exit 1); duplicate gatev refused (exit 1) |
| A3 | 1 | A | PASS | first login: TOTP enrolment + forced password change, OTP required on the 2nd login, wrong OTP refused, old password refused: ENROLLED ['CONFIGURE_TOTP', 'UPDATE_PASSWORD'] aud=krate-ui groups=['KRATE_VIEWERS'] exp=300 iss=https://localhost/identity/realms/krate |
| B1 | 1 | B | PASS | claims contract: gatea → ENROLLED groups=['KRATE_ADMINS']; gaten (no group) → ENROLLED groups=None (no groups claim: nothing to map a role from) |
| B2 | 1 | B | PASS | gatev: correct password+OTP accepted; wrong password refused on the login form with: REFUSED Invalid username or password. |
| B3 | 1 | B | PASS | users disable (exit 0); login refused with: REFUSED Account is disabled, contact your administrator.; users enable (exit 0) |
| B4 | 1 | B | PASS | direct password grant on krate-ui refused: HTTP 400 (standard flow only) |
| B5 | 1 | B | PASS | after 5 rapid wrong passwords the account is temporarily locked (Keycloak's quick-login check locks after two rapid failures, later attempts are not counted): {"failedLoginNotBefore":1791652929,"numFailures":2,"numTemporaryLockouts":0,"disabled":true,"numSecondaryAuthFailures":0,"lastIPFailure":"172.19.0.1","lastFailure":1791652869189} |
| B7 | 1 | B | PASS | a one-time code from the previous 30-second step is accepted (realm look-ahead window 1): {"result": "OK", "claims": {"iss": "https://localhost/identi |
| B6 | 1 | B | PASS | reset-password sets a new temporary password (exit 0; shown once) |
| A4 | 1 | A | PASS | old password refused after reset-password (REFUSED Invalid username or password.) |
| J5 | 1 | J | PASS | journal lines of users add/reset-password carry no secret value: 2026-10-10T17:19:33Z users add ok gatev group=KRATE_VIEWERS |
| C2 | 1 | C | PASS | after 'compose restart keycloak': 5 gate users still listed; identity up → No changes |
| C3 | 1 | C | PASS | identity down + up: 5 users kept; gatea logs in with password+OTP (credentials preserved) |
| H3 | 1 | H | PASS | fresh .env over an existing database: identity up exit=1 (identity database exists but .env lacks KEYCLOAK_ADMIN_PASSWORD KEYCLOAK_DB_PASSWORD KEYCLOAK_KAFBAT_CLIENT_SECRET KEYCLOAK_CLI_CLIENT_SECRET); the stored DB password still works (nothing rotated) |
| I1 | 1 | I | PASS | rotate KEYCLOAK_DB_PASSWORD: old rejected (psql: error: connection to server at "keycloak-db" (172.29.250.129), port 5432 failed: FATAL:  password authentication failed for user "keycloak"), new accepted, Keycloak ready again |
| I2 | 1 | I | PASS | rotate KEYCLOAK_ADMIN_PASSWORD: old password refused by kcadm (exit 1), new one lists master users [admin ] |
| I3 | 1 | I | PASS | rotate KEYCLOAK_CLI_CLIENT_SECRET: users list works, new secret authenticates (HTTP 200), identity up → No changes |
| I5 | 1 | I | PASS | rotate --value with the database password's value: refused (exit 1) naming KEYCLOAK_DB_PASSWORD; .env and Keycloak unchanged (admin login still works) |
| I4 | 1 | I | PASS | config set of a live identity secret refused with the rotate hint (exit 1) |
| D7 | 1 | D | PASS | KRATE_BACKUP_PASSPHRASE of 5 characters refused (exit 1), no archive written |
| D1 | 1 | D | PASS | identity backup: exit 0; mode=600 magic=krate-identity-backup/1; 276568 bytes |
| D2 | 1 | D | PASS | restore while Keycloak runs refused (exit 1):   ✗ Keycloak is running; stop it first: krate identity down |
| D3 | 1 | D | PASS | tampered archive (one bit flipped) refused before decryption: 'integrity check failed: the backup was modified or the passphrase is wrong' (exit 1); wrong passphrase refused the same way (exit 1) |
| D4 | 1 | D | PASS | restore: exit 0; marker user gatem gone; the 5 users of the backup present (now 5); Keycloak verified |
| D5 | 1 | D | PASS | restore reconciled .env: KEYCLOAK_CLI_CLIENT_SECRET back to the backup's value, KEYCLOAK_DB_PASSWORD (a database role) untouched; journal:  restore reconciled .env: KEYCLOAK_CLI_CLIENT_SECRET |
| E1 | 1 | E | PASS | wrong DB password in .env: identity up exit=1; .env not regenerated (still the wrong value); the value appears in neither output nor journal; journal:  start failed keycloak not healthy within 180s |
| E2 | 1 | E | PASS | server.key removed: identity up exit=1 (db-tls is incomplete; missing server); no new key generated |
| E3 | 1 | E | PASS | wrong admin password: up exit=1 with recover-admin hint; recover-admin refused while running (exit 1); after down it recreates the admin (exit 0); master users [admin ] |
| E4 | 1 | E | PASS | admin deleted in Keycloak (lost admin): up exit=1; recover-admin after down recreates it (exit 0); master users [admin ] |
| E5 | 1 | E | PASS | volume exists but no master realm (failed first run): identity up detects it, bootstraps (temp-admin created and removed); master users [admin ] |
| E6 | 1 | E | PASS | lock held by a live process: 'Another krate identity command is running (pid 268276)' (exit 1); after that process died: 'Removing the stale identity lock left by process 268276' and the command proceeds (exit 0) |
| E8 | 1 | E | PASS | 'krate stop' while an identity command holds the lock and KEYCLOAK_ENABLED is still false: 'Another krate identity command is running (pid 269054)' (exit 1); identity services untouched [keycloak keycloak-db proxy ] |
| E7 | 1 | E | PASS | two simultaneous mutating commands: refusals=1 created=1 (one refused and one created, or both serialised; never two half-made users) |
| F5 | 1 | F | PASS | database stopped: ready=503 live=200 (readiness down, liveness up); identity status exit=1; after 60 s restarts=0 state=running health=healthy (no restart loop); database back → ready again (status exit 0) |
| F6 | 1 | F | PASS | identity status after recovery exit=0: keycloak started yes, ready yes, live yes realm krate present KEYCLOAK_ENABLED true 2026-10-10T17:28:42Z down ok keycloak and keycloak-db stopped; volume kept |
| C4 | 1 | C | PASS | renew-db-tls: notAfter=Nov 12 17:18:04 2027 GMT → notAfter=Nov 12 17:32:01 2027 GMT, chains to the CA, .prev discarded, journal ok, Keycloak ready |
| C5 | 1 | C | PASS | injected restart failure: renew-db-tls exit=1, server.crt byte-identical to before (a0489c94f20b233f), .prev consumed, journal 'rolled back'; database healthy on the old certificate (healthy) |
| C6 | 1 | C | PASS | otpPolicyLookAheadWindow set to 0 in Keycloak; identity up (exit 0) reconciled it to 1; journal 'up reconciled realm policy' |
| J6 | 1 | J | PASS | logrotate render names this journal: /opt/krate/epc/auth/identity-journal.log { rotate 12 maxage 400 copytruncate |
| J7 | 1 | J | PASS | logrotate --install (exit 0) and 'logrotate -d' dry run accepted; the installed drop-in is removed again by the gate |
| A5 | 1 | A | PASS | users list after the whole ladder: 2 gate users |
| D6 | 1 | D | PASS | restore with KEYCLOAK_PUBLIC_URL=https://recovery.example.test/identity: exit 0; krate-ui redirect now [https://recovery.example.test/login/oauth2/code/keycloak]; journal 'restore reconciled krate-ui urls'; set back and identity up (exit 0) reconciles again |
| X1 | 1 | X | NOT_RUN | --no-screenshots (outside the inventory) |
| Z1 | 1 | Z | PASS | 25 distinct secret values (.env and monitoring/.env passwords/secrets/keys, the backup passphrase, 15 temporary passwords, enrolled passwords and TOTP seeds) searched in the raw log (temporary passwords: outside their one-time display line), journal, plan files, receipt rows, screenshot captions and the keycloak, keycloak-db, kafka-ui, proxy and monitoring logs: 0 hits |

### EPC, full Phase 1 inventory inside the air-gapped Rocky Linux 9 VM (bundle v102 = product files of cda07a0, runner 315eff9)

The reduced EPC invocation above left S1–S4 and X1 NOT_RUN on that host; the
owner read that as "not validated there". This run validates every Phase 1 id on
the target OS inside the air gap: `--repo ~/gate/repo` (a `git clone -b
feat/gate-repo-option` of a git bundle at 315eff9, whose product files are
byte-identical to cda07a0 and to the installed v102), `gmake` 4.3 and `git`
2.52 installed from Rocky's repositories before the gap was applied (test
toolchain, not the product), `shellcheck` 0.9.0 from the loaded image behind a
`PATH` wrapper, `KRATE_CHECK_NGINX_IMAGE` set to the bundle's own nginx image,
the Playwright harness image loaded from a 939 MB archive, and root for J7.
Receipt folder: `harness/gate-receipts/epc-vm-315eff9-full/` (receipt.md, receipt.tsv, run.log, redacted console
log, exit code, `screenshots/01…11-*.png` with `manifest.json`). VERDICT PASS
68 / 0 / 0, 0 containers left; air gap on before, during and after (`dnf
makecache` rc 1, `curl 1.1.1.1` rc 28).

| field | value |
|---|---|
| verdict | **PASS** (PASS 68, FAIL 0, NOT_RUN 0, required missing 0: none; required not run: 0; bound: true) |
| candidate commit | 315eff9364a363d114ba3839e86c8738ab0b4e54 (stated as 315eff9364a363d114ba3839e86c8738ab0b4e54 and resolved in --repo; edition files bound by digest; static block on that checkout) |
| dirty tracked files at run time | edition: unknown (no git); --repo:  |
| edition file digests (sha256, 16 hex) | epc/krate=bcae176b14d33fbc epc/docker-compose.yml=44dca2e521e90e56 epc/.env.template=57048975b5dfbf65 epc/nginx.conf=5476aee8ca36324b epc/sso/identity.py=aabfa1262853ad16 epc/sso/preflight.py=84722aa52447faed epc/sso/activate.sh=b231d9332395f18e |
| edition / fixture | epc in /opt/krate/epc, Compose project krate-epc, https://localhost, identity 172.29.250.0/24 (pool 172.29.250.128/25, proxy 172.29.250.10) |
| phases | 1; screenshots: true; static: true |
| host | Linux 5.14.0-687.10.1.el9_8.0.1.aarch64 aarch64; Docker 29.9.0; Compose 5.6.0; Python 3.9.25; OpenSSL 3.5.5 27 Jan 2026 (Library: OpenSSL 3.5.5 27 Jan 2026) |
| images | krate-offline/image:sha256-39bc3b30084ad6ab33ad2c9a525f15c942bf097b18cb2a1825afa6df3411f8b5 krate-offline/image:sha256-e701673a1643cc8a4f196ea98b40b43c629e38f1dc0d57ffb7207dd2c7d9e3fb krate-offline/image:sha256-63ffc0d1f14e4082b832c6a42e606e9a0384a526f16ddd720af7c1f018f2f7c4 krate-offline/image:sha256-6741e706bd2cc2fcc2c97a74f227589c7283e44cdb210e47ea99258f243f6f74 krate-offline/image:sha256-9b9fb55f7e3b2149854def33c728b781dc44d1c5e86492ad62912a527ae234b3  |
| runner | gate-identity.sh v5 sha256 e9b8c9988e11c17c; gate/ 26f52d1fbaedd0a8; runner repository commit no git |
| started / finished (UTC) | 20261010T185649Z / 20261010T191050Z |

| id | phase | criterion | result | evidence |
|---|---|---|---|---|
| S1 | static | S | PASS | gmake check (syntax, lint, compose-check, offline-check, identity-check): [nginx render image: krate-offline/image:sha256-63ffc0d1f14e4082b832c6a42e606e9a0384a526f16ddd720af7c1f018f2f7c4 (KRATE_ |
| S2 | static | S | PASS | git diff --check clean |
| S3 | static | S | PASS | shellcheck 0.9.0 (CI version) on kraft/krate epc/krate sso/activate.sh and this runner |
| S4 | static | S | PASS | check-identity: [nginx render image: krate-offline/image:sha256-63ffc0d1f14e4082b832c6a42e606e9a0384a526f16ddd720af7c1f018f2f7c4 (KRATE_CHECK_NGINX_IMAGE, in place of the pinne |
| H1 | 1 | H | PASS | gen-cert:   ✓ Certificate written to certs/server.crt (replace with an org-CA cert anytime) |
| J1 | 1 | J | PASS | identity up exit=1; overlaps the identity subnet 172; both keys named; no container created |
| J2 | 1 | J | PASS | start exit=1 with the clash named; no container created |
| F1 | 1 | F | PASS | identity up exit=0 in pristine state; running services: [keycloak keycloak-db ] (no broker) |
| F2 | 1 | F | PASS | identity status exit=0: keycloak started yes, ready yes, live yes |
| H2 | 1 | H | PASS | master realm users after bootstrap: [admin ] (temp-admin removed) |
| J3 | 1 | J | PASS | journal: 2026-10-10T18:58:24Z up bootstrapped database initialised; permanent admin admin created; temp-admin removed |
| J4 | 1 | J | PASS | krate-realm.json holds placeholders, none of the 4 secret values |
| C1 | 1 | C | PASS | second identity up: 'No changes', .env sha 687571a2cf4fc75c unchanged |
| F3 | 1 | F | PASS | management port 9000 probes: started=200 ready=200 live=200 realm=200 |
| G1 | 1 | G | PASS | no host ports published: keycloak:[] keycloak-db:[] |
| F4 | 1 | F | PASS | authentication probe (krate-cli client_credentials via proxy) HTTP 200; health probes are separate (F3) |
| G2 | 1 | G | PASS | proxy paths sent as-is (realm discovery and account 200; admin, master realm, metrics, health, bare /identity 404; a dot segment onto the master realm 404; a dot segment onto an allowed path 400; a path parameter 400): /identity/realms/krate/.well-known/openid-configuration=200 /identity/realms/krate/account=200 /identity/admin/=404 /identity/admin/master/console/=404 /identity/realms/master=404 /identity/realms/master/account=404 /identity/metrics=404 /identity/health=404 /identity/health/ready=404 /identity=404 /identity/realms/krate/../master=404 /identity/realms/krate/../krate/account=400 /identity/realms/krate;x=1/account=400 |
| G3 | 1 | G | PASS | db=[krate-epc_identity ] kc=[krate-epc_identity krate-epc_identity-egress ] identity.internal=true subnet=172.29.250.0/24 range=172.29.250.128/25 proxy=172.29.250.10 trusted=172.29.250.10 |
| G4 | 1 | G | PASS | probe container address 172.29.250.131 is inside 172.29.250.128/25 and not 172.29.250.10 |
| G5 | 1 | G | PASS | no route: keycloak is not a name on kafka-network |
| G6 | 1 | G | PASS | forged X-Forwarded-For 9.9.9.9 from peer 172.29.250.131: Keycloak event ipAddress=[172.29.250.131,CLIENT_LOGIN_ERROR ] (peer address recorded, header ignored) |
| G7 | 1 | G | PASS | same request through the proxy with a client-supplied X-Forwarded-For: event ipAddress=172.19.0.1 (nginx replaces the header with the real client address) |
| G8 | 1 | G | PASS | plain:[psql: error: connection to server at "keycloak-db" (172.29.250.129), port 5432 failed: FATAL:  pg_hba.conf rejects connection for host "172.29.250.131", user "keycloak", database "keycloak", no encryption] tls:[t\|TLSv1.3] wrongpw:[psql: error: connection to server at "keycloak-db" (172.29.250.129), port 5432 failed: FATAL:  password authentication failed for user "keycloak"] |
| A1 | 1 | A | PASS | users add (viewer, admin+email, no group, viewer) then list: [gatea:true gated:true gaten:true gatev:true ] |
| A2 | 1 | A | PASS | gatea groups=[KRATE_ADMINS]; 'bad name' refused (exit 1); duplicate gatev refused (exit 1) |
| A3 | 1 | A | PASS | first login: TOTP enrolment + forced password change, OTP required on the 2nd login, wrong OTP refused, old password refused: ENROLLED ['CONFIGURE_TOTP', 'UPDATE_PASSWORD'] aud=krate-ui groups=['KRATE_VIEWERS'] exp=300 iss=https://localhost/identity/realms/krate |
| B1 | 1 | B | PASS | claims contract: gatea → ENROLLED groups=['KRATE_ADMINS']; gaten (no group) → ENROLLED groups=None (no groups claim: nothing to map a role from) |
| B2 | 1 | B | PASS | gatev: correct password+OTP accepted; wrong password refused on the login form with: REFUSED Invalid username or password. |
| B3 | 1 | B | PASS | users disable (exit 0); login refused with: REFUSED Account is disabled, contact your administrator.; users enable (exit 0) |
| B4 | 1 | B | PASS | direct password grant on krate-ui refused: HTTP 400 (standard flow only) |
| B5 | 1 | B | PASS | after 5 rapid wrong passwords the account is temporarily locked (Keycloak's quick-login check locks after two rapid failures, later attempts are not counted): {"failedLoginNotBefore":1791658898,"numFailures":2,"numTemporaryLockouts":0,"disabled":true,"numSecondaryAuthFailures":0,"lastIPFailure":"172.19.0.1","lastFailure":1791658838828} |
| B7 | 1 | B | PASS | a one-time code from the previous 30-second step is accepted (realm look-ahead window 1): {"result": "OK", "claims": {"iss": "https://localhost/identi |
| B6 | 1 | B | PASS | reset-password sets a new temporary password (exit 0; shown once) |
| A4 | 1 | A | PASS | old password refused after reset-password (REFUSED Invalid username or password.) |
| J5 | 1 | J | PASS | journal lines of users add/reset-password carry no secret value: 2026-10-10T18:58:58Z users add ok gatev group=KRATE_VIEWERS |
| C2 | 1 | C | PASS | after 'compose restart keycloak': 5 gate users still listed; identity up → No changes |
| C3 | 1 | C | PASS | identity down + up: 5 users kept; gatea logs in with password+OTP (credentials preserved) |
| H3 | 1 | H | PASS | fresh .env over an existing database: identity up exit=1 (identity database exists but .env lacks KEYCLOAK_ADMIN_PASSWORD KEYCLOAK_DB_PASSWORD KEYCLOAK_KAFBAT_CLIENT_SECRET KEYCLOAK_CLI_CLIENT_SECRET); the stored DB password still works (nothing rotated) |
| I1 | 1 | I | PASS | rotate KEYCLOAK_DB_PASSWORD: old rejected (psql: error: connection to server at "keycloak-db" (172.29.250.129), port 5432 failed: FATAL:  password authentication failed for user "keycloak"), new accepted, Keycloak ready again |
| I2 | 1 | I | PASS | rotate KEYCLOAK_ADMIN_PASSWORD: old password refused by kcadm (exit 1), new one lists master users [admin ] |
| I3 | 1 | I | PASS | rotate KEYCLOAK_CLI_CLIENT_SECRET: users list works, new secret authenticates (HTTP 200), identity up → No changes |
| I5 | 1 | I | PASS | rotate --value with the database password's value: refused (exit 1) naming KEYCLOAK_DB_PASSWORD; .env and Keycloak unchanged (admin login still works) |
| I4 | 1 | I | PASS | config set of a live identity secret refused with the rotate hint (exit 1) |
| D7 | 1 | D | PASS | KRATE_BACKUP_PASSPHRASE of 5 characters refused (exit 1), no archive written |
| D1 | 1 | D | PASS | identity backup: exit 0; mode=600 magic=krate-identity-backup/1; 276568 bytes |
| D2 | 1 | D | PASS | restore while Keycloak runs refused (exit 1):   ✗ Keycloak is running; stop it first: krate identity down |
| D3 | 1 | D | PASS | tampered archive (one bit flipped) refused before decryption: 'integrity check failed: the backup was modified or the passphrase is wrong' (exit 1); wrong passphrase refused the same way (exit 1) |
| D4 | 1 | D | PASS | restore: exit 0; marker user gatem gone; the 5 users of the backup present (now 5); Keycloak verified |
| D5 | 1 | D | PASS | restore reconciled .env: KEYCLOAK_CLI_CLIENT_SECRET back to the backup's value, KEYCLOAK_DB_PASSWORD (a database role) untouched; journal:  restore reconciled .env: KEYCLOAK_CLI_CLIENT_SECRET |
| E1 | 1 | E | PASS | wrong DB password in .env: identity up exit=1; .env not regenerated (still the wrong value); the value appears in neither output nor journal; journal:  start failed keycloak not healthy within 180s |
| E2 | 1 | E | PASS | server.key removed: identity up exit=1 (db-tls is incomplete; missing server); no new key generated |
| E3 | 1 | E | PASS | wrong admin password: up exit=1 with recover-admin hint; recover-admin refused while running (exit 1); after down it recreates the admin (exit 0); master users [admin ] |
| E4 | 1 | E | PASS | admin deleted in Keycloak (lost admin): up exit=1; recover-admin after down recreates it (exit 0); master users [admin ] |
| E5 | 1 | E | PASS | volume exists but no master realm (failed first run): identity up detects it, bootstraps (temp-admin created and removed); master users [admin ] |
| E6 | 1 | E | PASS | lock held by a live process: 'Another krate identity command is running (pid 92802)' (exit 1); after that process died: 'Removing the stale identity lock left by process 92802' and the command proceeds (exit 0) |
| E8 | 1 | E | PASS | 'krate stop' while an identity command holds the lock and KEYCLOAK_ENABLED is still false: 'Another krate identity command is running (pid 93519)' (exit 1); identity services untouched [keycloak keycloak-db proxy ] |
| E7 | 1 | E | PASS | two simultaneous mutating commands: refusals=1 created=1 (one refused and one created, or both serialised; never two half-made users) |
| F5 | 1 | F | PASS | database stopped: ready=503 live=200 (readiness down, liveness up); identity status exit=1; after 60 s restarts=0 state=running health=healthy (no restart loop); database back → ready again (status exit 0) |
| F6 | 1 | F | PASS | identity status after recovery exit=0: keycloak started yes, ready yes, live yes realm krate present KEYCLOAK_ENABLED true 2026-10-10T19:06:42Z down ok keycloak and keycloak-db stopped; volume kept |
| C4 | 1 | C | PASS | renew-db-tls: notAfter=Nov 12 18:57:43 2027 GMT → notAfter=Nov 12 19:08:57 2027 GMT, chains to the CA, .prev discarded, journal ok, Keycloak ready |
| C5 | 1 | C | PASS | injected restart failure: renew-db-tls exit=1, server.crt byte-identical to before (573f10d58abdcf3c), .prev consumed, journal 'rolled back'; database healthy on the old certificate (healthy) |
| C6 | 1 | C | PASS | otpPolicyLookAheadWindow set to 0 in Keycloak; identity up (exit 0) reconciled it to 1; journal 'up reconciled realm policy' |
| J6 | 1 | J | PASS | logrotate render names this journal: /opt/krate/epc/auth/identity-journal.log { rotate 12 maxage 400 copytruncate |
| J7 | 1 | J | PASS | logrotate --install (exit 0) and 'logrotate -d' dry run accepted; the installed drop-in is removed again by the gate |
| A5 | 1 | A | PASS | users list after the whole ladder: 2 gate users |
| D6 | 1 | D | PASS | restore with KEYCLOAK_PUBLIC_URL=https://recovery.example.test/identity: exit 0; krate-ui redirect now [https://recovery.example.test/login/oauth2/code/keycloak]; journal 'restore reconciled krate-ui urls'; set back and identity up (exit 0) reconciles again |
| X1 | 1 | X | PASS | 11 screenshots in /home/shamirkhannabil.guest/gate/receipt-epc-315eff9364a363d114ba3839e86c8738ab0b4e54/screenshots (manifest.json has the captions and the asserted outcomes): STORY OK: 7 assertions over 11 screenshots |
| Z1 | 1 | Z | PASS | 27 distinct secret values (.env and monitoring/.env passwords/secrets/keys, the backup passphrase, 17 temporary passwords, enrolled passwords and TOTP seeds) searched in the raw log (temporary passwords: outside their one-time display line), journal, plan files, receipt rows, screenshot captions and the keycloak, keycloak-db, kafka-ui, proxy and monitoring logs: 0 hits |

## Sign-off

The owner accepts a phase by recording the receipt folder, the candidate
commit and the verdict in the Serena memory `project/keycloak-first-tracker`
(phase table) and in the pull request. A receipt with dirty tracked files, an
unbound candidate, a FAIL, or a NOT_RUN or missing id inside the selected
inventory is not acceptable.
