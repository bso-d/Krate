# Contributing to Krate

Read the [Code of Conduct](CODE_OF_CONDUCT.md) before participating.

## Report issues and propose changes

Use [GitHub issues](https://github.com/bso-d/Krate/issues) for reproducible bugs
and feature proposals using the provided issue templates. Include the affected
variant (`zk`, `kraft`, or `epc`), CPU architecture, host OS, Docker and Compose
versions, reproduction steps, and expected versus actual behavior. Redact
credentials, private hostnames, and sensitive data from logs. For security
vulnerabilities, do not open a public issue; follow the [Security Policy](.github/SECURITY.md)
to report them privately. Follow the Code of Conduct's reporting process for
conduct concerns.

Discuss substantial changes before implementation. Keep pull requests focused
on one problem and explain any compatibility or operational impact.

## Set up a development branch

Create a branch from the latest `main`. You need Bash, GNU Make 4.0 or newer,
ShellCheck, and Docker with the Compose plugin to run the source checks. On
macOS, use `gmake` wherever these instructions say `make`.

The main areas are:

- `kraft/`: four-broker KRaft cluster configuration, Nginx stream/HTTPS proxies, and CLI.
- `epc/`: two-broker RHEL 9 deployment, fail-closed `storage-guard.sh`, and CLI.
- `zk/`: frozen ZooKeeper edition; preserve its documented compatibility.
- `monitoring/`: shared observability configuration (Prometheus, Alertmanager, Grafana, Perses, VictoriaLogs, Loki, Fluent Bit, and render/seed helpers).
- `docker/`: broker image definitions (`release` and `debug` targets).
- `sso/`: identity foundation (`identity.py`), dual-login (`configure-dual.py`), preflight/probes, automatic IdP fallback (`idp_watch.py`), Kafka broker OAuth/TLS (`kafka_broker_auth.py`), shared operations boundary (`operations.sh`, `operations.py`), and operator guides.
- `kafka-oauth-client/`: Java 17 SASL/OAUTHBEARER callback and DCR secret auto-rotation client jar (`build.sh`).
- `kafbat-ui/`: customized Kafbat UI v1.5.0 build (`krate/kafka-ui:1.5.0-sso.9`): shared login without SSO, or Keycloak SSO.
- `ui/`: Krate Studio desktop/server control plane daemon (`ui/krate_ui.py`) and SPA (`ui/static/`).
- `scripts/`: static validators (`check-offline.py`, `check-bundle.py`, `check-identity.py`, `check-epc-storage.sh`, `check-studio-operator.py`, `check-source-rpm.py`), source collector (`collect-sources.py`), and executable identity acceptance gate (`gate-identity.sh`, `scripts/gate/`).

Use the [README](README.md) for local startup and bundle commands. Copy the
appropriate `.env.template` to `.env` for local configuration; never commit
credentials, private keys, or local environment files. Use disposable clusters
and data for runtime testing. Commands such as `uninstall --purge` delete data.

## Validate your changes

Run these before submitting:

```bash
make check
git diff --check
```

`make check` validates Bash syntax and Python 3.9 AST compatibility (`syntax`),
runs ShellCheck (`lint`), verifies digest pinning and Compose configurations
(`compose-check`), checks offline telemetry defaults (`offline-check`), and runs
the EPC storage-guard, identity/SSO contract, Krate Studio operator, and Red Hat
source-RPM verification suites (`identity-check`, `studio-operator-check`,
`source-rpm-check`). `make test` and `make validate` are aliases for the
same static checks; they do not prove that a cluster runs correctly.

For behavior changes, also exercise the affected workflow on a disposable
cluster. Record the commands, environment, and outcomes, including checks for
restart and data preservation when relevant.
For image changes, review the broker CI build and startup results. Describe any
validation you could not perform; do not present an untested path as verified.
Keep integration test artifacts and generated bundles local, as described in
the README.

## License of contributions

Krate is licensed under [AGPL-3.0](LICENSE). By submitting a contribution you agree that it is licensed under the same terms.

## Open a pull request

Target `main` with a descriptive title and focused commits following the
[pull request template](.github/pull_request_template.md). Explain the problem,
what changes for users, why the change is needed, and the validation performed.
Keep the description structured: overview with candidate commit and honest state,
changes grouped by product area, split verification (automated CI vs formal
acceptance gates), and pointers for reviewers on highest-risk areas. Call out
breaking changes, deployment steps, and data-loss risks when applicable. Update
relevant documentation alongside behavior changes. Resolve review feedback and
check the CI results before requesting a merge.
