# jci-audit

A context-aware Rust security and license gate that orchestrates
[`cargo-audit`](https://crates.io/crates/cargo-audit),
[`cargo-deny`](https://crates.io/crates/cargo-deny) and
[`cargo-about`](https://crates.io/crates/cargo-about): live advisories, policy, and
third-party license attribution checked together, and validated **reproducibly at release
time**. One file, `deny.toml`, is the source of truth for all three.

[![Crates.io](https://img.shields.io/crates/v/jci-audit.svg)](https://crates.io/crates/jci-audit)
[![License](https://img.shields.io/crates/l/jci-audit.svg)](https://github.com/jerus-org/jci-audit#license)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/14065/badge)](https://www.bestpractices.dev/projects/14065)
[![CircleCI](https://dl.circleci.com/status-badge/img/gh/jerus-org/jci-audit/tree/main.svg?style=svg)](https://dl.circleci.com/status-badge/redirect/gh/jerus-org/jci-audit/tree/main)
[![Rust 1.95+](https://img.shields.io/badge/rust-1.95+-orange.svg)](https://www.rust-lang.org)

## Why

`cargo audit` and `cargo deny` have complementary strengths, and jci-audit uses each for
what it does best rather than reimplementing either:

- **`cargo audit`** — fresh, *live* advisories from the RustSec database.
- **`cargo deny`** — policy enforcement (advisories, bans, licenses, sources)
  with **file-based** ignores that carry written justifications.

jci-audit allows `deny.toml` to be the single source of truth for both advisory ignores and
license policy; `.cargo/audit.toml` and every crate's `about.toml` are derived from it.
Release validation locks `cargo deny` to a **pinned advisory-db commit** and runs it offline
for reproducibility; `cargo audit` keeps running live, as a non-blocking currency check.

> **Status:** early development (0.1.x). The CLI surface is in place; subcommand
> behaviour is landing incrementally (see the phased roadmap).

## Runtime prerequisites

`jci-audit` **orchestrates the `cargo audit`, `cargo deny`, and `cargo about`
binaries as subprocesses**, plus bare `cargo` for the license-policy
derivation (`cargo metadata`) — it does not bundle any of them. All must be
on `PATH`:

```bash
cargo binstall cargo-audit cargo-deny cargo-about
```

In CI they're provided by the `jci-audit` orb's executor image
(`jerusdp/jci-audit`), which is built `FROM rust:*-slim` and ships all three
tool binaries alongside the full Rust toolchain that image already carries —
`cargo` itself is always present, not just the three tools. Every subcommand
that shells out runs a **preflight** check first and reports, with
actionable guidance, if any tool is missing — rather than failing opaquely.

## Installation

```bash
cargo binstall jci-audit
# or
cargo install jci-audit
```

## Usage

```bash
# PR / dev gate: cargo-deny policy checks AND a live cargo-audit scan (both blocking)
jci-audit check

# Release gate: reproducible validation against a pinned advisory-db + live audit
jci-audit release-prep 1.2.0

# Derive .cargo/audit.toml and every crate's about.toml from the canonical
# deny.toml (CI: --check fails on drift)
jci-audit sync [--check]

# Report advisory ignores that no longer fire (stale-ignore detector)
jci-audit prune [--check]

# Re-verify a past release against the advisory snapshot it was locked to;
# run from a checkout of the released tag
jci-audit verify 1.2.0

# Scaffold a standard deny.toml (or add its missing keys to yours) + derived .cargo/audit.toml
jci-audit init

# Scaffold jci-audit.toml's [ci] wiring spec: example [[ci.jobs]] entries (check + check_ci_wiring)
# to review and adapt by hand. Prompts for the workflow, check's flags and the wiring check on
# a terminal; refuses if the spec already has entries. Local/human only.
jci-audit init-ci [--config jci-audit.toml]

# Wire the jerus-org/jci-audit orb's job(s) into an existing workflow in
# .circleci/config.yml. jci-audit.toml's [ci] table is the required spec,
# not CLI flags; every run applies whatever the file currently says, and
# errs (pointing at init-ci) if it has no [[ci.jobs]] entries yet.
# Local/human only — run it and commit the result.
jci-audit wire-ci [--config jci-audit.toml]

# The CI-facing counterpart: fails (non-zero) on drift, or if [[ci.jobs]]
# isn't configured yet, and never writes either file — there is no flag to
# make it write, so a workflow wiring this job in can't regress to write
# mode by mistake.
jci-audit check-ci-wiring [--config jci-audit.toml]
```

## Contributing

Contributions are welcome. See the
[Contributing Guide](https://github.com/jerus-org/jci-audit/blob/main/CONTRIBUTING.md)
and [Code of Conduct](https://github.com/jerus-org/jci-audit/blob/main/CODE_OF_CONDUCT.md).
Changes follow Conventional Commits with DCO sign-off (`git commit -s`) and
RED/GREEN TDD.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option. Third-party dependency notices are in
[THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md).
