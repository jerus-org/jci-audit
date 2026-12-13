# jci-audit

A context-aware Rust security and license gate that orchestrates
[`cargo-audit`](https://crates.io/crates/cargo-audit),
[`cargo-deny`](https://crates.io/crates/cargo-deny) and
[`cargo-about`](https://crates.io/crates/cargo-about) — live advisories, policy, and
third-party license attribution checked together, and validated **reproducibly at release
time**. One file, `deny.toml`, is the source of truth for all three.

[![Crates.io](https://img.shields.io/crates/v/jci-audit.svg)](https://crates.io/crates/jci-audit)
[![License](https://img.shields.io/crates/l/jci-audit.svg)](#license)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/14065/badge)](https://www.bestpractices.dev/projects/14065)
[![CircleCI](https://dl.circleci.com/status-badge/img/gh/jerus-org/jci-audit/tree/main.svg?style=svg)](https://dl.circleci.com/status-badge/redirect/gh/jerus-org/jci-audit/tree/main)
[![Rust 1.95+](https://img.shields.io/badge/rust-1.95+-orange.svg)](https://www.rust-lang.org)

This is a Cargo workspace. The published crate lives in
[`crates/jci-audit`](crates/jci-audit) — see its
[README](crates/jci-audit/README.md) for installation, usage, and the runtime
prerequisites.

## Quick start

```bash
cargo binstall jci-audit                          # or: cargo install jci-audit
cargo binstall cargo-audit cargo-deny cargo-about # jci-audit orchestrates these; all three on PATH

jci-audit init                        # scaffold, or complete an existing, deny.toml + derived .cargo/audit.toml
jci-audit init-ci                     # scaffold jci-audit.toml's [[ci.jobs]] spec; review and adapt it
jci-audit wire-ci                     # apply that spec to your CircleCI config
jci-audit check                       # PR/dev gate: cargo-deny policy + a live cargo-audit scan
jci-audit release-prep 1.2.0          # release gate: reproducible, pinned-advisory-db validation
```

See the [crate README](crates/jci-audit/README.md) for the full usage guide, and the
[Documentation](#documentation) table below for architecture, design, and release-signing guides.

## Why

- `cargo audit` gives **fresh, live** advisories; `cargo deny` gives **policy**
  (advisories, bans, licenses, sources) with **file-based, justified** ignores.
- `deny.toml` is the single source of truth; `.cargo/audit.toml` and every crate's
  `about.toml` are derived from it.
- **License notices stay trustworthy.** `cargo-about` attributes every dependency's license;
  `check` verifies that it still can, against the policy in `deny.toml`, and
  `--deny-stale-notices` flags a licensing change against your committed notices.
- **Release** validation is reproducible: `cargo deny` locks to a **pinned advisory-db
  commit** and runs offline; `cargo audit` keeps running live, as a non-blocking check.

## Development

```bash
just test        # clippy + check + doc + tests
just audit       # cargo deny (advisories, bans, licenses, sources)
just msrv        # verify the declared MSRV builds
just fmt         # nightly rustfmt (+ stable check)
just licenses    # regenerate THIRD-PARTY-LICENSES.md (cargo-about)
```

## Documentation

| Document | Purpose |
|----------|---------|
| [crate README](crates/jci-audit/README.md) | Full usage guide, CLI reference, runtime prerequisites |
| [docs/getting-started.md](docs/getting-started.md) | First-run walkthrough |
| [docs/user-guide.md](docs/user-guide.md) | Every subcommand in depth |
| [docs/configuration-guide.md](docs/configuration-guide.md) / [docs/advanced-configuration.md](docs/advanced-configuration.md) | The `deny.toml`/`about.toml` fields jci-audit interacts with; release record storage, advisory-db overrides, troubleshooting |
| [docs/architecture.md](docs/architecture.md) | High-level architecture |
| [docs/design.md](docs/design.md) | Detailed design document |
| [docs/assurance-case.md](docs/assurance-case.md) | Security assurance case & threat model |
| [docs/RELEASING.md](docs/RELEASING.md) | Release signing & how to verify a release |
| [docs/openssf-badge.md](docs/openssf-badge.md) | OpenSSF Best Practices criterion → evidence mapping |
| [ROADMAP.md](ROADMAP.md) | Planned direction |
| [PRLOG.md](PRLOG.md) / [crate CHANGELOG](crates/jci-audit/CHANGELOG.md) | Release history |

## Contributing & project information

- [Contributing guide](CONTRIBUTING.md)
- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Governance](GOVERNANCE.md)
- [Security policy](SECURITY.md)

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
