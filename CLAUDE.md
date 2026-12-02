# CLAUDE.md

Rules for Claude Code working in this repository. They supplement the
organisation's shared agent rules, which the session's environment attaches as
a private repository. If that repository is not attached, say so before the
first commit and stop until the user confirms.

## Non-negotiable rules

These hold whether or not the shared rules are loaded.

- Never commit to `main`. Branch from a freshly fetched `origin/main`.
- Never merge, approve or close a pull request: open it, return the URL, and
  recommend closure.
- Stop and report before any commit, amend or push, and wait for "go",
  "commit and push" or "commit and pr".
- Commits are signed as the agent's GitHub account, never as
  `noreply@anthropic.com`. Check `git var GIT_AUTHOR_IDENT` before the first
  commit.
- Report a security finding privately, never in a public issue, PR, comment, doc
  or commit message. Say nothing public about it, not even that one exists.
- Never print a token or key.

## Overview

**jci-audit** is a context-aware Rust security and license gate that orchestrates the
`cargo audit`, `cargo deny` and `cargo about` **binaries** (as subprocesses — it does not link
them as libraries) and validates security reproducibly at release time. It ships
a crate to crates.io and a generated CircleCI orb `jerus-org/jci-audit` in
tag-lockstep, produced by `gen-circleci-orb`.

## Architecture

```
crates/jci-audit/
├── src/
│   ├── main.rs             # crate doc + mod declarations, tracing setup
│   ├── cli.rs              # Cli + Commands, dispatch
│   ├── check.rs            # PR/dev gate: cargo-deny, cargo-audit, license drift/resolution/notices
│   ├── release.rs          # reproducible release gate (pinned advisory-db)
│   ├── verify.rs           # re-verify a past release against its recorded snapshot
│   ├── remote.rs           # verify's no-checkout fetch path (published release assets)
│   ├── publish_record.rs   # uploads the release record + signature as release assets
│   ├── sync.rs             # derive .cargo/audit.toml + about.toml from deny.toml
│   ├── license_scope.rs    # per-crate license-acceptance scope from cargo metadata
│   ├── exceptions.rs       # visibility for cargo-deny's [[bans.skip]] exceptions
│   ├── prune.rs            # stale-ignore detector
│   ├── init.rs             # scaffold or complete deny.toml + derived .cargo/audit.toml
│   ├── wire_ci.rs          # wire the published orb job(s) into a consumer's CI config
│   ├── preflight.rs        # tool-presence detection for cargo-audit/-deny/-about/rsign
│   ├── runtime.rs          # shared single-thread tokio runtime idiom
│   ├── diagnostics.rs      # summarises the warnings the underlying tools emit
│   └── fs_atomic.rs        # replace a file without leaving a partial one on disk
└── tests/cmd/*.trycmd      # CLI snapshot tests (trycmd)
orb/                        # the generated orb source and Dockerfile
```

Bin-only crate, deliberately — no `[lib]` target (`autolib = false`; no `src/lib.rs`).
Nothing depends on `jci_audit` as a library, and publishing to crates.io shouldn't make it
importable ([#90](https://github.com/jerus-org/jci-audit/issues/90)). Internal items use
`pub(crate)`, never bare `pub`.

- **`deny.toml`** (workspace root) is the **single source of truth** for both
  advisory ignores and license policy. **`.cargo/audit.toml`** and every
  **`crates/*/about.toml`**'s `accepted` lists are DERIVED from it by `jci-audit
  sync` — never edit either by hand. `about.toml`'s license lists are scoped to
  each crate's own dependency graph (not a copy of the workspace-wide policy);
  everything else in `about.toml` (comments, `.clarify` attribution pins) is
  hand-authored and untouched by `sync`.
- `jci-audit` shells out to the tools; every shelling subcommand runs
  `preflight::ensure_available` first so a missing `cargo audit` / `cargo deny`
  fails loudly and actionably rather than silently no-opping.
- `pcu.toml` holds the `verify-signatures` policy. It is read from `main`, never
  from the branch under review. Only GitHub App bot addresses go in its allow
  list; people are trusted by being collaborators with write access.
- `PRLOG.md` and the crate's `CHANGELOG.md` are generated from the Conventional
  Commit titles: do not edit them.

## Development commands

```bash
just test            # clippy + check + doc + unit/CLI tests
just clippy          # cargo clippy --all --tests --all-features -- -D warnings
just audit           # cargo deny check advisories bans licenses sources
just msrv            # cargo msrv verify (workstation tool; verifies declared floor)
just fmt             # nightly rustfmt + stable check
just cov             # coverage via cargo-llvm-cov
just licenses        # regenerate THIRD-PARTY-LICENSES.md (cargo-about)
just licenses-check  # fail if notices are stale
```

Regenerate CLI snapshots after intentional CLI changes:
`TRYCMD=overwrite cargo test --test cli_tests`.

## Repository-specific rules

- **Edition 2024**, MSRV **1.91** — set by `pcu-release-assets`'s own floor, not
  by edition 2024 (whose floor is 1.85). Verify with `just msrv` before every PR
  that changes deps or `Cargo.lock`; keep `rust-version`, `min_rust_version` in
  `.circleci/config.yml`, and the `Rust 1.91+` README badges (both `README.md`
  and `crates/jci-audit/README.md`) in lockstep. `toolkit/msrv_verify` also
  gates this in CI (jerus-org/jci-audit#222) — `toolkit/common_tests`'s rolling
  toolchain alone can't catch a floor bump.
- Before a PR, run `just fmt` first (nightly rustfmt via `rustfmt-nightly.toml`,
  then the stable check) and revert drift onto unrelated files, then
  `just clippy`, `just test` and `just audit`.
- Workspace `release.toml` uses `consolidate-commits = false` — crates release
  individually in a chosen dependency order.
- Tag prefixes: crate `jci-audit-v<VERSION>`, workspace `v<VERSION>`.
- `THIRD-PARTY-LICENSES.md` is refreshed at release time; drift between
  releases is expected and not a PR concern.

## CI/CD

CircleCI, 3-file model (`.circleci/{config.yml,release.yml,update_prlog.yml}`)
on `jerus-org/circleci-toolkit` (version pinned in those files, bumped by
Renovate). The `gen-circleci-orb`-managed regions and the `orb-release` workflow
are edited via the generator, never by hand. Release calculates versions before
an approval gate, then `toolkit/release_crate` + `toolkit/release_prlog`. A pull
request runs `verify_commit_signatures`, which reads `pcu.toml` from `main`.
