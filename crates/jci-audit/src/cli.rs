//! The CLI surface: argument parsing (`Cli`, `Commands`) and the dispatch
//! that wires each subcommand to its module.

use anyhow::{Context, Result, bail};
use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};

use crate::preflight::{self, Tool};
use crate::{
    check, diagnostics, init, prune, publish_record, release, remote, sync, verify, wire_ci,
};

/// Context-aware Rust security and license gate over cargo-audit, cargo-deny and cargo-about.
#[derive(Debug, Parser)]
#[command(name = "jci-audit")]
#[command(
    author,
    version,
    about,
    long_about = "Rust security and license gate: runs cargo-audit (live advisories), \
        cargo-deny (policy) and cargo-about (license attribution) per pipeline \
        context, all driven by one deny.toml, with reproducible release-time \
        validation."
)]
pub(crate) struct Cli {
    #[command(flatten)]
    pub(crate) logging: clap_verbosity_flag::Verbosity<clap_verbosity_flag::InfoLevel>,

    #[command(subcommand)]
    command: Commands,
}

impl Cli {
    /// Parse the process arguments with the grouped help of
    /// [`crate::command_map`] attached (jerus-org/jci-audit#351).
    pub(crate) fn parse_grouped() -> Self {
        let matches = crate::command_map::apply(Self::command()).get_matches();
        Self::from_arg_matches(&matches).unwrap_or_else(|e| e.exit())
    }
}

/// Flags shared by the subcommands that run cargo-deny / cargo-audit.
#[derive(Debug, clap::Args)]
#[command(next_help_heading = "Output")]
struct ToolOutput {
    /// Fail if the tools report any warning.
    #[arg(long)]
    deny_warnings: bool,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// PR/dev gate: cargo-deny policy, a live cargo-audit scan, and license policy.
    ///
    /// cargo-deny, cargo-audit, the about.toml/deny.toml drift check, and the
    /// cargo-about resolution check always run; the third-party notices
    /// staleness check runs when --deny-stale-notices is set. Aggregates
    /// exit codes and surfaces stderr.
    Check {
        /// Path to the Cargo.toml (or its directory) to check.
        #[arg(long, default_value = ".", help_heading = "Input")]
        manifest_path: std::path::PathBuf,

        /// Fail if a configured [[bans.skip]] exception no longer fires.
        ///
        /// cargo-deny already reports this as `warning[unmatched-skip]` or
        /// `warning[unnecessary-skip]` (surfaced via --deny-warnings too,
        /// along with every other warning) — this is the same check
        /// narrowed to just stale exceptions, so a repo can require
        /// deny.toml cleanup without also failing on unrelated warnings.
        /// Mirrors `prune --check`.
        #[arg(long, help_heading = "Output")]
        deny_stale_exceptions: bool,

        /// Fail if deny.toml allows a license that no dependency in the graph uses.
        ///
        /// cargo-deny already reports this as `warning[license-not-encountered]`
        /// (surfaced via --deny-warnings too, along with every other warning) —
        /// this is the same check narrowed to just unused allowances, so a repo
        /// can require deny.toml cleanup without also failing on unrelated
        /// warnings. Unlike a duplicate crate, an unused allowance is never a
        /// legitimately-unfixable condition worth accepting — it's always just
        /// stale config, so there is no exception mechanism to pair this with.
        #[arg(long, help_heading = "Output")]
        deny_unused_licenses: bool,

        /// Fail if the license set changed since the committed notices.
        ///
        /// Regenerates each crate's notices (that carries both an
        /// about.hbs template and a committed THIRD-PARTY-LICENSES.md) via
        /// `cargo about generate` and compares the license names against
        /// what's committed — a real render, unlike the always-on
        /// resolution check above, which discards its own render. Only
        /// fails when that set of names grows (a license substituted or
        /// added); a version bump or a new dependency under an
        /// already-accepted license warns instead, since the notices file
        /// only needs to be current at release time — this flag is early
        /// warning of an actual licensing change, not a currency check.
        /// Costs one cargo-about invocation per crate that renders
        /// notices, so it's opt-in rather than always-on.
        #[arg(long, help_heading = "Output")]
        deny_stale_notices: bool,

        #[command(flatten)]
        output: ToolOutput,
    },
    /// Release gate: reproducible, pinned-advisory-db validation.
    ///
    /// Locks `cargo-deny` to the pinned commit and runs it offline;
    /// `cargo-audit` runs live as a non-blocking currency check. Writes the
    /// record locally to `.security/release-<VERSION>.json`; `publish-record`
    /// signs it and attaches it to the release.
    #[command(name = "release-prep")]
    Release {
        /// The release version being validated (e.g. "1.2.0").
        #[arg(value_name = "VERSION")]
        release_version: String,

        /// Advisory-db root; cargo-deny's checkout lives beneath it.
        ///
        /// Its commit becomes the pin. Defaults to ~/.cargo/advisory-db.
        #[arg(long, help_heading = "Security")]
        advisory_db: Option<std::path::PathBuf>,

        /// The crate's package name (its `[package].name` in Cargo.toml,
        /// e.g. "jci-audit") — cargo's own `-p`/`--package` convention.
        /// Resolved from the workspace's own `cargo metadata`, not a raw
        /// path.
        ///
        /// Scopes the dependency digest and the record's own path
        /// (`.security/<package>-release-<VERSION>.json`) to just this
        /// crate's reachable dependency graph, for this org's per-crate
        /// multi-crate release sequence (garden-level CLAUDE.md). The
        /// advisory policy gate (deny.toml, cargo-deny) stays
        /// workspace-wide either way. Omit for a single-crate workspace's
        /// whole-graph record (unchanged behaviour).
        #[arg(short, long, help_heading = "Input")]
        package: Option<String>,

        #[command(flatten)]
        output: ToolOutput,
    },
    /// Derive `.cargo/audit.toml` and each crate's `about.toml` from `deny.toml`.
    ///
    /// Reads `[advisories].ignore` into `.cargo/audit.toml` and `[licenses]`
    /// into every crate's `about.toml` accepted list, keeping deny.toml the
    /// single source of truth.
    Sync {
        /// Fail (non-zero) on drift instead of rewriting the file. For CI.
        #[arg(long)]
        check: bool,
    },
    /// Stale-ignore detector for advisory ignores that no longer fire.
    ///
    /// Runs audit/deny against the naked advisory-db (no local ignores
    /// applied) to find configured ignores that no longer fire.
    Prune {
        /// Fail (non-zero) when a stale ignore is found. For CI.
        #[arg(long)]
        check: bool,
    },
    /// Re-verify a past release against its recorded advisory snapshot.
    ///
    /// Uses the policy (deny.toml) that was in force at the time. Run it
    /// from a checkout of the released tag.
    Verify {
        /// The released version to verify (e.g. "1.2.0").
        #[arg(value_name = "VERSION")]
        release_version: String,

        /// Advisory-db root; the checkout is moved to the recorded commit.
        ///
        /// Defaults to ~/.cargo/advisory-db.
        #[arg(long, help_heading = "Security")]
        advisory_db: Option<std::path::PathBuf>,

        /// GitHub repository owner that published the release (e.g. "jerus-org").
        ///
        /// Needed to fetch the release when no local record is found.
        #[arg(long, help_heading = "Remote release")]
        owner: Option<String>,

        /// GitHub repository name that published the release (e.g. "jci-audit").
        ///
        /// Needed to fetch the release when no local record is found.
        #[arg(long, help_heading = "Remote release")]
        repo: Option<String>,

        /// Release tag prefix (e.g. "jci-audit-v"); combined with the
        /// version to form the tag to fetch when no local record is found.
        #[arg(long, help_heading = "Remote release")]
        tag_prefix: Option<String>,

        /// The crate's package name (its `[package].name` in Cargo.toml,
        /// e.g. "jci-audit") — cargo's own `-p`/`--package` convention.
        /// Resolved from the workspace's own `cargo metadata`, not a raw
        /// path. Must match whatever `release-prep --package` (if any) the
        /// record was written under.
        ///
        /// When a local record is found: re-scopes the dependency digest to
        /// just this crate's reachable graph and looks for the record at
        /// `.security/<package>-release-<VERSION>.json`, matching
        /// `release-prep`'s own per-crate release sequence. Omit for a
        /// single-crate workspace's whole-graph record — unchanged
        /// behaviour.
        ///
        /// On the remote-fetch fallback (no local record): resolved against
        /// the release repo's workspace instead, for the stronger Cargo.toml
        /// pubkey source. Optional there too — without it, only the
        /// release's own `.pub` asset is checked.
        #[arg(short, long, help_heading = "Input")]
        package: Option<String>,

        #[command(flatten)]
        output: ToolOutput,
    },
    /// Scaffold a standard `deny.toml` and its derived `.cargo/audit.toml`.
    ///
    /// Given an existing `deny.toml`, adds the standard keys it lacks and
    /// reports each one; nothing already in the file is changed or removed.
    /// Every added key is a default to edit, and none is required to run
    /// jci-audit. `.cargo/audit.toml` is then derived from the result,
    /// replacing any existing copy (and reporting that it did); edit
    /// `deny.toml`, not `audit.toml`.
    Init {
        /// Replace an existing `deny.toml` with the standard template instead
        /// of adding to it.
        #[arg(long)]
        force: bool,
    },
    /// Self-contained: sign and upload the release record.
    ///
    /// For a consumer with no circleci-toolkit-style signing facility of its
    /// own. Generates a one-use minisign keypair, signs the local record
    /// `release-prep` already wrote, uploads the record/.sig/.pub to the
    /// named release, and (with --publish) un-drafts it. The private key
    /// never leaves this one process.
    #[command(name = "publish-record")]
    PublishRecord {
        /// The release version whose record to publish (e.g. "1.2.0").
        #[arg(value_name = "VERSION")]
        release_version: String,

        /// The exact release tag to attach assets to (e.g. "myapp-v1.2.0").
        #[arg(long, help_heading = "Remote release")]
        tag: String,

        /// GitHub repository owner that owns the release.
        #[arg(long, help_heading = "Remote release")]
        owner: String,

        /// GitHub repository name that owns the release.
        #[arg(long, help_heading = "Remote release")]
        repo: String,

        /// Un-draft the release once the assets are attached.
        #[arg(long, help_heading = "Record")]
        publish: bool,

        /// Where to find the record to sign and upload.
        ///
        /// Defaults to `.security/release-<VERSION>.json` relative to the
        /// nearest deny.toml above the current directory — the same
        /// discovery `verify` uses. Override when release-prep and this
        /// command run in different jobs and the record arrives via an
        /// attached workspace instead, e.g.
        /// `${WORKSPACE_ROOT}/.security/release-<VERSION>.json`.
        #[arg(long, value_name = "PATH", help_heading = "Record")]
        record_path: Option<std::path::PathBuf>,
    },
    /// Wire the generated jerus-org/jci-audit orb job(s) into a consumer's
    /// `CircleCI` config.
    ///
    /// `jci-audit.toml`'s own `[ci]` table is the required, authoritative
    /// spec — not CLI flags: `[ci].file` names the `CircleCI` config to patch
    /// (default `.circleci/config.yml`), and each `[[ci.jobs]]` entry
    /// describes one job to wire into one workflow (`workflow`, `orb_job`,
    /// `orb_version`, `job_name`, `requires`, `required_by`, `params` for
    /// any of the orb job's own custom parameters). On a repo with no
    /// `[[ci.jobs]]` entries yet it stops before changing anything and
    /// points at `init-ci`, which scaffolds an example for you to review
    /// and adapt.
    ///
    /// For a human to run locally and commit the result — it refuses to run
    /// when `$CI` is set, since a CI job would only rewrite its own
    /// throwaway checkout and pass regardless of drift (there is no
    /// `--check`; see `check-ci-wiring` for the CI-facing counterpart).
    #[command(name = "wire-ci")]
    WireCi {
        /// Path to the jci-audit.toml-shaped wiring spec to read.
        ///
        /// Defaults to `jci-audit.toml` relative to the nearest deny.toml
        /// above the current directory. An explicit value is used as
        /// given — `[ci].file` (the `CircleCI` config to patch) then
        /// resolves relative to ITS OWN parent directory, not the
        /// workspace root.
        #[arg(long, help_heading = "Input")]
        config: Option<std::path::PathBuf>,
    },
    /// Scaffold the `[[ci.jobs]]` wiring spec that `wire-ci` applies.
    ///
    /// Writes one example `jci-audit/check` job into `jci-audit.toml` for
    /// you to review and adapt, then run `wire-ci` to apply it — mirroring
    /// `init`'s role for `deny.toml`. The `CircleCI` config is only read,
    /// never written. With no flags and a terminal attached it prompts for
    /// anything still unset instead of silently assuming a default; unset
    /// off a terminal, it falls back to this repo's own dogfooded example.
    ///
    /// Refuses, writing nothing, when `jci-audit.toml` already has
    /// `[[ci.jobs]]` entries, or when the `CircleCI` config already has a
    /// jci-audit job that `wire-ci` can capture itself.
    ///
    /// For a human to run locally and commit the result — it refuses to run
    /// when `$CI` is set.
    #[command(name = "init-ci")]
    InitCi {
        /// Path to the jci-audit.toml-shaped wiring spec to write.
        ///
        /// Defaults to `jci-audit.toml` relative to the nearest deny.toml
        /// above the current directory. An explicit value is used as
        /// given — `[ci].file` (the `CircleCI` config to read) then
        /// resolves relative to ITS OWN parent directory, not the
        /// workspace root.
        #[arg(long, help_heading = "Input")]
        config: Option<std::path::PathBuf>,

        /// Which workflow the example `check` job joins. Unset and
        /// non-interactive: `validation`. Unset and interactive: offered as
        /// a choice, alongside any workflow names already declared in the
        /// target `CircleCI` config.
        #[arg(long, help_heading = "Scaffold")]
        workflow: Option<String>,

        /// Whether the example `check` job sets `--deny-unused-licenses`.
        /// Unset and non-interactive: on (matching this repo's own
        /// dogfooded example). Unset and interactive: prompted.
        #[arg(long, help_heading = "Scaffold")]
        deny_unused_licenses: Option<bool>,

        /// Whether the example `check` job sets `--deny-stale-exceptions`.
        /// Unset and non-interactive: on. Unset and interactive: prompted.
        #[arg(long, help_heading = "Scaffold")]
        deny_stale_exceptions: Option<bool>,

        /// Whether the example `check` job sets `--deny-stale-notices`.
        /// Unset and non-interactive: off. Unset and interactive: prompted.
        #[arg(long, help_heading = "Scaffold")]
        deny_stale_notices: Option<bool>,

        /// Whether to also scaffold a `check_ci_wiring` job that fails when
        /// the CI config drifts from `jci-audit.toml`. Unset and
        /// non-interactive: on. Unset and interactive: prompted.
        #[arg(long, help_heading = "Scaffold")]
        wiring_check: Option<bool>,
    },
    /// Check that the `CircleCI` config matches `jci-audit.toml`'s `[ci]`
    /// wiring spec, without writing.
    ///
    /// The CI-facing counterpart to `wire-ci`: fails (non-zero) on drift, or
    /// if `[[ci.jobs]]` isn't configured yet, and never writes either file.
    /// This is a separate subcommand rather than a `--check` flag on
    /// `wire-ci` because a CI job must never be able to rewrite the
    /// `CircleCI` config that is currently running it — holds by
    /// construction: `check-ci-wiring`'s CLI surface has no flag that could
    /// make it write, so the orb job the generator produces for it can't be
    /// wired into a workflow in a way that regresses to write mode.
    #[command(name = "check-ci-wiring")]
    CheckCiWiring {
        /// Path to the jci-audit.toml-shaped wiring spec to read. Same
        /// resolution rules as `wire-ci --config`.
        #[arg(long, help_heading = "Input")]
        config: Option<std::path::PathBuf>,
    },
}

impl Cli {
    /// How much of the tools' output to show, from the logging level.
    fn detail(&self) -> diagnostics::Detail {
        diagnostics::Detail::from_level(self.logging.tracing_level_filter())
    }

    /// Execute the selected subcommand.
    pub(crate) fn run(&self) -> Result<()> {
        let detail = self.detail();
        match &self.command {
            Commands::Check {
                manifest_path,
                deny_stale_exceptions,
                deny_unused_licenses,
                deny_stale_notices,
                output,
            } => run_check(
                manifest_path,
                *deny_stale_exceptions,
                *deny_unused_licenses,
                *deny_stale_notices,
                output,
                detail,
            ),
            Commands::Release {
                release_version,
                advisory_db,
                package,
                output,
            } => run_release(
                release_version,
                advisory_db.as_deref(),
                package.as_deref(),
                output,
                detail,
            ),
            Commands::Sync { check } => run_sync(*check),
            Commands::Prune { check } => run_prune(*check),
            Commands::Verify {
                release_version,
                advisory_db,
                owner,
                repo,
                tag_prefix,
                package,
                output,
            } => run_verify(
                release_version,
                advisory_db.as_deref(),
                owner.as_deref(),
                repo.as_deref(),
                tag_prefix.as_deref(),
                package.as_deref(),
                output,
                detail,
            ),
            Commands::Init { force } => run_init(*force),
            Commands::PublishRecord {
                release_version,
                tag,
                owner,
                repo,
                publish,
                record_path,
            } => run_publish_record(
                release_version,
                tag,
                owner,
                repo,
                *publish,
                record_path.as_deref(),
            ),
            Commands::WireCi { config } => run_wire_ci(config.as_deref(), false),
            Commands::InitCi {
                config,
                workflow,
                deny_unused_licenses,
                deny_stale_exceptions,
                deny_stale_notices,
                wiring_check,
            } => run_init_ci(
                config.as_deref(),
                &wire_ci::ScaffoldFlags {
                    workflow: workflow.clone(),
                    deny_unused_licenses: *deny_unused_licenses,
                    deny_stale_exceptions: *deny_stale_exceptions,
                    deny_stale_notices: *deny_stale_notices,
                    wiring_check: *wiring_check,
                },
            ),
            Commands::CheckCiWiring { config } => run_wire_ci(config.as_deref(), true),
        }
    }
}

/// Every reason `check` should fail, collected rather than short-circuited —
/// mirrors `check_with`'s own "aggregated, not short-circuited" step model
/// (see `check.rs`'s module doc) at this layer too, so `--deny-stale-exceptions`
/// and `--deny-unused-licenses` findings are never hidden behind an earlier
/// bail. A pure function of the already-computed report so it's unit-testable
/// without a real cargo-deny invocation.
fn check_failures(
    report: &check::CheckReport,
    deny_warnings: bool,
    deny_stale_exceptions: bool,
    deny_unused_licenses: bool,
) -> Vec<String> {
    let mut failures = Vec::new();
    if let Err(e) = diagnostics::enforce(&report.warnings, deny_warnings) {
        failures.push(e.to_string());
    }
    if !report.success() {
        failures.push(format!(
            "security check failed: {}",
            report.failures().join(", ")
        ));
    }
    if deny_stale_exceptions && !report.accepted_warnings.stale.is_empty() {
        failures.push(format!(
            "{} stale accepted duplicate exception(s) — remove from deny.toml: {}",
            report.accepted_warnings.stale.len(),
            report
                .accepted_warnings
                .stale
                .iter()
                .map(|e| e.name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    // Gated on `report.warnings`' own count, not `unused_licenses.len()`:
    // the parsed names are best-effort (see `unused_license_names`) and must
    // never let a name-extraction miss turn into a silent pass — a consumer
    // asking for this to be fail-safe must actually get that.
    let unused_license_count = report
        .warnings
        .iter()
        .find(|(_, code, _)| code == "license-not-encountered")
        .map(|(_, _, n)| *n);
    if deny_unused_licenses && let Some(count) = unused_license_count {
        failures.push(if report.unused_licenses.is_empty() {
            format!(
                "{count} license(s) allowed in deny.toml but not used — trim the \
                 [licenses] allow list (run with -vv to see which)"
            )
        } else {
            format!(
                "{} license(s) allowed in deny.toml but not used — trim the [licenses] allow list: {}",
                report.unused_licenses.len(),
                report.unused_licenses.join(", ")
            )
        });
    }
    failures
}

fn run_check(
    manifest_path: &std::path::Path,
    deny_stale_exceptions: bool,
    deny_unused_licenses: bool,
    deny_stale_notices: bool,
    output: &ToolOutput,
    detail: diagnostics::Detail,
) -> Result<()> {
    // Tool::Cargo: the about.toml drift step shells out to `cargo metadata`
    // per crate. Tool::CargoAbout: the resolution step. All four are always
    // present in the orb's executor image (a full Rust toolchain alongside
    // the tool binaries); preflighting each still fails loudly and
    // actionably on a workstation missing one, rather than mid-run.
    preflight::ensure_available(&[
        Tool::CargoDeny,
        Tool::CargoAudit,
        Tool::CargoAbout,
        Tool::Cargo,
    ])?;
    tracing::info!(?manifest_path, "check");
    let report = check::check_with(
        &check::SystemRunner,
        manifest_path,
        detail,
        deny_stale_notices,
    )?;
    let failures = check_failures(
        &report,
        output.deny_warnings,
        deny_stale_exceptions,
        deny_unused_licenses,
    );
    if !failures.is_empty() {
        bail!("{}", failures.join("\n"));
    }
    println!("security check passed (cargo deny + cargo audit + license policy)");
    Ok(())
}

fn run_release(
    version: &str,
    advisory_db: Option<&std::path::Path>,
    package: Option<&str>,
    output: &ToolOutput,
    detail: diagnostics::Detail,
) -> Result<()> {
    // cargo-about and (bare) cargo are only needed for the license-policy
    // checks, but release_with always runs them unconditionally alongside
    // deny/audit — so a missing one fails loudly here rather than as a raw
    // subprocess-spawn error partway through the gate.
    preflight::ensure_available(&[
        Tool::CargoDeny,
        Tool::CargoAudit,
        Tool::CargoAbout,
        Tool::Cargo,
    ])?;
    let cwd = std::env::current_dir()?;
    let db_root = advisory_db.map_or_else(release::default_db_root, std::path::Path::to_path_buf);
    // The derived cargo-deny config is ephemeral: deny.toml stays the single
    // source of truth, so nothing derived persists beyond this run except the
    // record itself, written locally only (see jerus-org/jci-audit#75 for how
    // it's distributed from there).
    let work = release::work_dir();
    tracing::info!(version, db = %db_root.display(), "release-prep");

    let outcome = release::release_with(
        &check::SystemRunner,
        &cwd,
        version,
        &db_root,
        &work,
        detail,
        package,
    );
    let _ = std::fs::remove_dir_all(&work);
    let outcome = outcome?;

    println!("release gate passed (cargo-deny against the local advisory-db copy)");
    println!("  advisory-db commit: {}", outcome.db_commit);
    println!(
        "  record: {}",
        wire_ci::display_path(&outcome.record_path, &cwd)
    );
    if outcome.live_findings.is_empty() {
        println!("  live audit (currency, non-blocking): no findings");
    } else {
        println!(
            "  {}",
            diagnostics::warn_tag(format!(
                "live audit (currency, non-blocking) reported {} advisory(ies):",
                outcome.live_findings.len()
            ))
        );
        for id in &outcome.live_findings {
            println!("    - {id}");
        }
    }
    crate::exceptions::print_notice(&outcome.accepted_warnings);

    diagnostics::enforce(&outcome.warnings, output.deny_warnings)
}

/// Print one derived file's sync outcome and report whether it drifted.
/// `.cargo/audit.toml` and each crate's `about.toml` differ only in their
/// path and what a `Wrote` count means (`noun`), so `run_sync` shares this
/// rather than repeating the match per file.
fn report_sync_outcome(path: &str, outcome: &sync::SyncOutcome, noun: &str) -> bool {
    match outcome {
        sync::SyncOutcome::InSync => {
            println!("{path} is in sync with deny.toml");
            false
        }
        sync::SyncOutcome::Wrote(n) => {
            println!("wrote {path} ({n} {noun}) derived from deny.toml");
            false
        }
        sync::SyncOutcome::Drift => {
            eprintln!(
                "{}",
                diagnostics::action_tag(format!("{path} is out of sync with deny.toml"))
            );
            true
        }
    }
}

fn run_sync(check: bool) -> Result<()> {
    // The about.toml half shells out to `cargo metadata` per crate.
    preflight::ensure_available(&[Tool::Cargo])?;
    let cwd = std::env::current_dir()?;
    tracing::info!(check, dir = %cwd.display(), "sync");

    let mut drifted = report_sync_outcome(
        ".cargo/audit.toml",
        &sync::sync_at(&cwd, check)?,
        "ignore(s)",
    );

    let about_results = sync::sync_about_toml_at(&check::SystemRunner, &cwd, check)?;
    for result in &about_results {
        // cargo metadata returns absolute manifest paths — relativized here
        // for the same reason wire_ci::display_path exists (jerus-org/jci-audit#174):
        // an absolute, container-internal path in a CI log is meaningless
        // to the person reading it.
        let path = wire_ci::display_path(&result.about_toml_path, &cwd);
        drifted |= report_sync_outcome(&path, &result.outcome, "accepted licence(s)");
    }

    if drifted {
        bail!(
            "one or more files are out of sync with deny.toml — run `jci-audit sync` to regenerate"
        );
    }
    Ok(())
}

/// Print one wired file's outcome and report whether it drifted. Mirrors
/// `report_sync_outcome`'s shape. `with` names what `path` is being compared
/// against — `wire_ci_at` computes two independent, opposite-direction
/// diffs (jci-audit.toml against jobs discovered in the CI file; the CI
/// file against jci-audit.toml's params), and a bare "is in sync" reads as
/// if both were checked against the same thing (jerus-org/jci-audit#207).
fn report_wire_ci_outcome(path: &str, with: &str, outcome: wire_ci::WriteOutcome) -> bool {
    match outcome {
        wire_ci::WriteOutcome::InSync => {
            println!("{path} is in sync with {with}");
            false
        }
        wire_ci::WriteOutcome::Wrote => {
            println!("wrote {path}");
            false
        }
        wire_ci::WriteOutcome::Drift => {
            eprintln!(
                "{}",
                diagnostics::action_tag(format!("{path} is out of sync with {with}"))
            );
            true
        }
    }
}

/// Write-mode `wire-ci` is for a human to run locally; `check-ci-wiring`
/// (`check = true`) is the CI-facing subcommand. A CI job that ran `wire-ci`
/// would rewrite its own ephemeral checkout and exit 0 on drift, so
/// validation would pass no matter what — refuse instead. Takes `in_ci`
/// rather than reading `$CI` itself so it is testable without touching the
/// process environment. Deliberately at the CLI layer, not inside
/// `wire_ci::wire_ci_at`: CI sets `$CI` for this crate's own tests too, and
/// they call `wire_ci_at` in write mode.
fn refuse_write_in_ci(check: bool, in_ci: bool) -> Result<()> {
    if !check && in_ci {
        bail!(
            "wire-ci writes files and is for local use, but $CI is set. In CI use \
             `jci-audit check-ci-wiring`, which reports drift without writing"
        );
    }
    Ok(())
}

fn refuse_init_ci_in_ci(in_ci: bool) -> Result<()> {
    if in_ci {
        bail!(
            "init-ci writes files and prompts, so it is for local use, but $CI is set. Run it \
             locally and commit jci-audit.toml; in CI use `jci-audit check-ci-wiring`"
        );
    }
    Ok(())
}

/// Shells out to nothing, like `wire-ci`; reads the `CircleCI` config only to
/// offer its workflow names and to refuse when there is nothing to scaffold.
fn run_init_ci(config: Option<&std::path::Path>, flags: &wire_ci::ScaffoldFlags) -> Result<()> {
    refuse_init_ci_in_ci(wire_ci::ci_env_set())?;
    let cwd = std::env::current_dir()?;
    tracing::info!("init-ci");

    let outcome = wire_ci::init_ci_at(&cwd, config, flags)?;
    for note in &outcome.notes {
        println!("{note}");
    }
    println!(
        "scaffolded an example into {} — review and adapt it, then run `jci-audit wire-ci` to \
         apply it",
        wire_ci::display_path(&outcome.toml_path, &cwd)
    );
    Ok(())
}

/// Shells out to nothing — no `preflight::ensure_available` call, unlike
/// every other subcommand here. Path resolution (the spec file itself, and
/// `[ci].file` relative to it) is a single path, resolved entirely inside
/// `wire_ci::wire_ci_at` (jerus-org/jci-audit#163).
fn run_wire_ci(config: Option<&std::path::Path>, check: bool) -> Result<()> {
    refuse_write_in_ci(check, wire_ci::ci_env_set())?;
    let cwd = std::env::current_dir()?;
    tracing::info!(check, "wire-ci");

    // Never prompts: scaffolding is `init-ci`'s job, so a missing spec is an
    // error here, before anything is asked or written.
    let wire_ci::WireCiOutcome {
        toml_path,
        toml,
        ci_files,
        notes,
    } = wire_ci::wire_ci_at(&cwd, config, check)?;
    // Printed before the outcome lines, in both check and write
    // mode: under --check this is the "effect of alignment" a
    // customer needs before deciding whether to amend jci-audit.toml
    // first (jerus-org/jci-audit#171); under write mode it's the
    // audit trail for what just happened.
    for note in &notes {
        println!("{note}");
    }
    let toml_display = wire_ci::display_path(&toml_path, &cwd);
    let ci_file_displays: Vec<String> = ci_files
        .iter()
        .map(|(path, _)| wire_ci::display_path(path, &cwd))
        .collect();
    // Joined even for the single-file case, so the display format is
    // the same whether one or several CI files are wired
    // (jerus-org/jci-audit#211).
    let ci_files_display = ci_file_displays.join(", ");
    let toml_out_of_sync = report_wire_ci_outcome(&toml_display, &ci_files_display, toml);
    let mut ci_out_of_sync = false;
    for ((_, outcome), display) in ci_files.into_iter().zip(ci_file_displays) {
        ci_out_of_sync |= report_wire_ci_outcome(&display, &toml_display, outcome);
    }
    if toml_out_of_sync || ci_out_of_sync {
        bail!("out of sync — run `jci-audit wire-ci` to apply");
    }
    Ok(())
}

fn run_prune(check: bool) -> Result<()> {
    // Only cargo-audit is shelled out to: the naked probe reads the advisory
    // database directly, and cargo-deny would apply deny.toml's own ignores.
    preflight::ensure_available(&[Tool::CargoAudit])?;
    let cwd = std::env::current_dir()?;
    tracing::info!(check, dir = %cwd.display(), "prune");

    // The naked run needs a working directory outside the repository, or cargo
    // discovers the repo's .cargo/audit.toml and applies the very suppressions
    // being tested.
    let naked_cwd = prune::naked_run_dir();
    std::fs::create_dir_all(&naked_cwd)?;
    let report = prune::prune_with(&check::SystemRunner, &cwd, &naked_cwd)?;
    let _ = std::fs::remove_dir_all(&naked_cwd);

    println!(
        "{} configured ignore(s); {} advisory(ies) firing against the naked database",
        report.configured.len(),
        report.firing.len()
    );
    if report.is_clean() {
        println!("no stale ignores — every configured ignore still fires");
        return Ok(());
    }
    println!(
        "{}",
        diagnostics::action_tag("stale ignore(s) — no longer fire, remove from deny.toml:")
    );
    for id in &report.stale {
        println!("  - {id}");
    }
    if check {
        bail!("{} stale ignore(s) found", report.stale.len())
    }
    Ok(())
}

/// Resolve the project root (deny.toml's directory) by walking up from
/// `start`. Resolved once by `run_verify` and shared, rather than re-walked
/// separately by [`discover_local_record`] and the checkout check.
fn project_root(start: &std::path::Path) -> Option<std::path::PathBuf> {
    let (deny_path, _) = sync::locate_paths(start).ok()?;
    deny_path.parent().map(std::path::Path::to_path_buf)
}

/// Where `verify` should look for a local record, if anywhere, given an
/// already-resolved project `root` (see [`project_root`]). `package` must
/// match whatever `release-prep --package` (if any) wrote the record under.
fn discover_local_record(
    root: &std::path::Path,
    version: &str,
    package: Option<&str>,
) -> Option<std::path::PathBuf> {
    let record_path = release::record_path(root, version, package);
    record_path.exists().then_some(record_path)
}

// Same rationale as run_verify_remote below: 8 independently meaningful
// params, one call site, not worth an artificial bundling struct.
#[allow(clippy::too_many_arguments)]
fn run_verify(
    version: &str,
    advisory_db: Option<&std::path::Path>,
    owner: Option<&str>,
    repo: Option<&str>,
    tag_prefix: Option<&str>,
    package: Option<&str>,
    output: &ToolOutput,
    detail: diagnostics::Detail,
) -> Result<()> {
    let cwd = std::env::current_dir()?;
    let root = project_root(&cwd);
    let local_record = root
        .as_deref()
        .and_then(|r| discover_local_record(r, version, package));
    if local_record.is_some() {
        // Tool::Cargo: verify_with's about.toml digest recomputation shells
        // out to `cargo metadata`, same as check/release-prep.
        preflight::ensure_available(&[Tool::CargoDeny, Tool::Cargo])?;
        let db_root =
            advisory_db.map_or_else(release::default_db_root, std::path::Path::to_path_buf);
        let work = release::work_dir();
        tracing::info!(version, db = %db_root.display(), "verify");

        let outcome = verify::verify_with(
            &check::SystemRunner,
            &cwd,
            version,
            &db_root,
            &work,
            detail,
            package,
        );
        let _ = std::fs::remove_dir_all(&work);
        let outcome = outcome?;

        println!(
            "verifying release {} against advisory-db {}",
            outcome.version, outcome.db_commit
        );
        for note in &outcome.unverified {
            println!(
                "  {}",
                diagnostics::warn_tag(format!("not verified: {note}"))
            );
        }
        for m in &outcome.mismatches {
            println!("  {}", diagnostics::action_tag(format!("MISMATCH: {m}")));
        }
        if !outcome.stale_exceptions.is_empty() {
            println!(
                "  {}",
                diagnostics::warn_tag(format!(
                    "{} stale accepted exception(s) — no longer needed, safe to remove from \
                     deny.toml:",
                    outcome.stale_exceptions.len()
                ))
            );
            for name in &outcome.stale_exceptions {
                println!("    - {name}");
            }
        }
        if outcome.is_ok() {
            println!("reproduced: the release passes the gate against its recorded snapshot");
            diagnostics::enforce(&outcome.warnings, output.deny_warnings)
        } else if !outcome.mismatches.is_empty() {
            bail!("verification failed: inputs do not match the record")
        } else {
            bail!("verification failed: the gate did not reproduce the recorded verdict")
        }
    } else {
        let local_checkout = remote::LocalCheckoutState {
            deny_toml: root.is_some(),
            cargo_lock: root
                .as_deref()
                .is_some_and(|r| r.join("Cargo.lock").is_file()),
        };
        run_verify_remote(
            version,
            advisory_db,
            owner,
            repo,
            tag_prefix,
            package,
            output,
            local_checkout,
        )
    }
}

/// Requires all three of owner/repo/tag-prefix, or none — the remote-fetch
/// fallback needs to know exactly which release to check. Pulled out of
/// [`run_verify_remote`] so the validation is a plain, unit-testable fact.
fn resolve_remote_target<'a>(
    owner: Option<&'a str>,
    repo: Option<&'a str>,
    tag_prefix: Option<&'a str>,
) -> Result<(&'a str, &'a str, &'a str)> {
    match (owner, repo, tag_prefix) {
        (Some(o), Some(r), Some(t)) => Ok((o, r, t)),
        _ => bail!(
            "no local record for this version — the remote-fetch fallback needs --owner, \
             --repo, and --tag-prefix to know which release to check (e.g. --owner jerus-org \
             --repo jci-audit --tag-prefix jci-audit-v)"
        ),
    }
}

/// No local `.security/release-<VERSION>.json` — fetch the record, its
/// signature, and its pubkey from the published GitHub release instead. See
/// [`remote`].
///
/// The token is read from `GITHUB_TOKEN` only, never a CLI flag — a secret
/// passed as a command-line argument is visible to anyone on the same
/// machine who can read `/proc/<pid>/cmdline` or run `ps`. It's **optional**
/// (jerus-org/jci-audit#103): an unset token falls back to an unauthenticated
/// request, which works for a public release and simply fails for a private
/// one.
///
/// Pulled out of [`run_verify_remote`] so the asset-first ordering is a
/// plain, unit-testable fact rather than only an inline array literal.
/// `manifest_source` is `None` when the caller gave no `--package` —
/// there is no general convention for a crate's manifest location, so that
/// source is opt-in, not a default (jerus-org/jci-audit#124).
fn ordered_pubkey_sources<'a>(
    asset_source: &'a remote::AssetPubkeySource<'a, remote::PcuAssetSource>,
    manifest_source: Option<&'a remote::ManifestPubkeySource>,
) -> Vec<&'a dyn remote::PubkeySource> {
    let mut sources: Vec<&dyn remote::PubkeySource> = vec![asset_source];
    if let Some(m) = manifest_source {
        sources.push(m);
    }
    sources
}

// 8 independently meaningful params on a private, single-call-site function
// — not worth an artificial bundling struct just to satisfy the lint.
#[allow(clippy::too_many_arguments)]
fn run_verify_remote(
    version: &str,
    advisory_db: Option<&std::path::Path>,
    owner: Option<&str>,
    repo: Option<&str>,
    tag_prefix: Option<&str>,
    package: Option<&str>,
    output: &ToolOutput,
    local_checkout: remote::LocalCheckoutState,
) -> Result<()> {
    let (owner, repo, tag_prefix) = resolve_remote_target(owner, repo, tag_prefix)?;
    preflight::ensure_available(&[Tool::Rsign])?;
    // An empty-but-set value (e.g. an unset pipeline parameter interpolated
    // to "") is `Ok("")` from `env::var`, not `Err` — `.filter(...)` treats
    // it the same as absent rather than sending an empty bearer token and
    // getting an opaque 401 from GitHub.
    let token = std::env::var("GITHUB_TOKEN").ok().filter(|t| !t.is_empty());
    let tag = format!("{tag_prefix}{version}");
    let source = remote::PcuAssetSource::new(owner, repo, token.clone())?;
    // Asset first: the release's own `.pub` asset (jerus-org/jci-audit#75
    // phase 2) depends on nothing about how the release was published, so
    // it's tried before the manifest source, which depends on the
    // crates.io/cargo-binstall signing convention (see remote.rs's module
    // docs for the full reasoning). Empty-but-set is treated as absent, same
    // rationale as GITHUB_TOKEN above.
    let manifest_source = package
        .filter(|p| !p.is_empty())
        .map(|name| remote::ManifestPubkeySource::new(owner, repo, name, token))
        .transpose()?;
    let asset_source = remote::AssetPubkeySource::new(&source);
    let pubkey_sources = ordered_pubkey_sources(&asset_source, manifest_source.as_ref());
    let work = release::work_dir();
    tracing::info!(version, tag, "verify (remote fetch, no local record)");

    let outcome = remote::verify_remote_with(
        &check::SystemRunner,
        &source,
        &pubkey_sources,
        version,
        &tag,
        &work,
        local_checkout,
    );
    let _ = std::fs::remove_dir_all(&work);
    let outcome = outcome?;

    println!("no local record — fetched and verified the signed record for release '{tag}'");
    println!("  advisory-db commit: {}", outcome.db_commit);
    println!(
        "  recorded verdict: {}",
        if outcome.recorded_pass {
            "passed"
        } else {
            "failed"
        }
    );
    for note in &outcome.unchecked {
        println!(
            "  {}",
            diagnostics::warn_tag(format!("not checked: {note}"))
        );
    }
    // Neither flag has anything to act on here: this mode never re-runs the
    // gate, so there is no local advisory-db checkout to point --advisory-db
    // at, and no live tool output to scan for warnings. Say so rather than
    // silently accepting a flag that does nothing.
    if advisory_db.is_some() {
        println!(
            "  {}",
            diagnostics::warn_tag(
                "note: --advisory-db has no effect on this fetch-only path — nothing is \
                 re-run against it"
            )
        );
    }
    if output.deny_warnings {
        println!(
            "  {}",
            diagnostics::warn_tag(
                "note: --deny-warnings has no effect on this fetch-only path — there is no \
                 live tool output to scan for warnings"
            )
        );
    }
    if !outcome.recorded_pass {
        bail!("the signed record attests that release '{tag}' failed the gate");
    }
    Ok(())
}

fn run_init(force: bool) -> Result<()> {
    let cwd = std::env::current_dir()?;
    tracing::info!(force, dir = %cwd.display(), "init");
    let outcome = init::init_at(&cwd, force)?;
    match outcome.deny {
        init::DenyOutcome::Created => println!("wrote deny.toml"),
        init::DenyOutcome::Replaced => println!("replaced deny.toml with the standard template"),
        init::DenyOutcome::Unchanged => {
            println!("deny.toml already has every standard key; unchanged");
        }
        init::DenyOutcome::Merged { added } => {
            println!("added {} standard key(s) to deny.toml:", added.len());
            for key in added {
                println!("  {key}");
            }
        }
    }
    match outcome.audit {
        init::AuditOutcome::Created => println!("wrote .cargo/audit.toml, derived from deny.toml"),
        init::AuditOutcome::Unchanged => {
            println!(".cargo/audit.toml already matches deny.toml; unchanged");
        }
        init::AuditOutcome::Overwritten => {
            tracing::warn!(
                "overwrote the existing .cargo/audit.toml: it is derived from deny.toml and \
                 kept in sync by `jci-audit sync`, so make changes in deny.toml, not here"
            );
            println!("overwrote .cargo/audit.toml, derived from deny.toml");
        }
    }
    Ok(())
}

/// The explicit override wins; otherwise fall back to the same
/// deny.toml-relative discovery `verify`'s local path uses
/// ([`discover_local_record`]'s sibling, without the "does it exist"
/// short-circuit — `publish_record_with` already reports a missing record
/// clearly on its own). Takes `start` rather than reading `cwd` itself, so
/// it's testable without touching the process's actual working directory —
/// same reason [`discover_local_record`] does.
fn resolve_publish_record_path(
    start: &std::path::Path,
    version: &str,
    record_path_override: Option<&std::path::Path>,
) -> Result<std::path::PathBuf> {
    if let Some(p) = record_path_override {
        return Ok(p.to_path_buf());
    }
    let (deny_path, _) = sync::locate_paths(start)?;
    let root = deny_path
        .parent()
        .context("deny.toml has no parent directory")?;
    // `publish-record` has no `--package` of its own yet (jerus-org/jci-audit#62
    // scoped that to release-prep/verify only) — always the unscoped path.
    // An explicit --record-path override is how a per-crate record reaches
    // this command today.
    Ok(release::record_path(root, version, None))
}

/// The token is read from `GITHUB_TOKEN` only, never a CLI flag — same
/// rationale as [`run_verify_remote`]. Uploading genuinely needs write
/// access, unlike `verify`'s read-only fetch, so no unauthenticated fallback
/// applies here.
///
/// `record_path_override` matters because `release-prep` and this command
/// commonly run in different CI jobs: a fresh `checkout` has deny.toml but
/// not the uncommitted `.security/` record, which only exists in the prior
/// job's working directory unless it travels via an attached workspace —
/// landing at whatever `workspace_root` names, not inside this job's
/// checkout. See [`resolve_publish_record_path`].
fn run_publish_record(
    version: &str,
    tag: &str,
    owner: &str,
    repo: &str,
    publish: bool,
    record_path_override: Option<&std::path::Path>,
) -> Result<()> {
    preflight::ensure_available(&[Tool::Rsign])?;
    let token = std::env::var("GITHUB_TOKEN")
        .ok()
        .filter(|t| !t.is_empty())
        .context("GITHUB_TOKEN must be set to upload release assets")?;
    let cwd = std::env::current_dir()?;
    let record_path = resolve_publish_record_path(&cwd, version, record_path_override)?;
    let publisher = publish_record::PcuAssetWriter::new(owner, repo, token)?;
    let work = publish_record::work_dir();
    tracing::info!(version, tag, owner, repo, publish, "publish-record");

    let outcome = publish_record::publish_record_with(
        &check::SystemRunner,
        &publisher,
        &record_path,
        version,
        tag,
        &work,
        publish,
    );
    let _ = std::fs::remove_dir_all(&work);
    let outcome = outcome?;

    println!("signed and uploaded the release record for '{tag}'");
    for name in &outcome.uploaded {
        println!("  - {name}");
    }
    if outcome.published {
        println!("  release published (un-drafted)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(path: &std::path::Path, contents: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, contents).unwrap();
    }

    #[test]
    fn report_sync_outcome_flags_drift_and_only_drift() {
        assert!(
            !report_sync_outcome("p", &sync::SyncOutcome::InSync, "ignore(s)"),
            "in-sync must not be reported as drift"
        );
        assert!(
            !report_sync_outcome("p", &sync::SyncOutcome::Wrote(3), "ignore(s)"),
            "a freshly-written file is not drift"
        );
        assert!(
            report_sync_outcome("p", &sync::SyncOutcome::Drift, "ignore(s)"),
            "drift must be reported as drift"
        );
    }

    #[test]
    fn project_root_finds_it_from_a_subdirectory() {
        // A run from e.g. `crates/jci-audit/` must still find the root above it.
        let repo = tempfile::tempdir().unwrap();
        write(&repo.path().join("deny.toml"), "");
        let subdir = repo.path().join("crates/jci-audit");
        std::fs::create_dir_all(&subdir).unwrap();

        assert_eq!(project_root(&subdir), Some(repo.path().to_path_buf()));
    }

    #[test]
    fn project_root_is_none_with_no_deny_toml_anywhere_up() {
        let bare = tempfile::tempdir().unwrap();
        assert_eq!(project_root(bare.path()), None);
    }

    #[test]
    fn discover_local_record_finds_it_given_the_root() {
        let repo = tempfile::tempdir().unwrap();
        write(&repo.path().join("deny.toml"), "");
        write(&repo.path().join(".security/release-1.2.0.json"), "{}");

        let found = discover_local_record(repo.path(), "1.2.0", None);
        assert_eq!(
            found,
            Some(repo.path().join(".security/release-1.2.0.json"))
        );
    }

    #[test]
    fn discover_local_record_is_none_when_record_is_missing() {
        let repo = tempfile::tempdir().unwrap();
        write(&repo.path().join("deny.toml"), "");
        assert_eq!(discover_local_record(repo.path(), "9.9.9", None), None);
    }

    #[test]
    fn discover_local_record_finds_a_package_scoped_record() {
        let repo = tempfile::tempdir().unwrap();
        write(&repo.path().join("deny.toml"), "");
        write(
            &repo.path().join(".security/crate-a-release-1.2.0.json"),
            "{}",
        );
        // The unscoped path must not be found — package-scoping is exact.
        assert_eq!(discover_local_record(repo.path(), "1.2.0", None), None);
        assert_eq!(
            discover_local_record(repo.path(), "1.2.0", Some("crate-a")),
            Some(repo.path().join(".security/crate-a-release-1.2.0.json"))
        );
    }

    #[test]
    fn resolve_publish_record_path_prefers_the_explicit_override() {
        // Must not even need a deny.toml when an override is given — the
        // workspace-attach case has one (a fresh checkout always has it) but
        // this proves the override short-circuits before that lookup.
        let bare = tempfile::tempdir().unwrap();
        let override_path = std::path::Path::new("/tmp/workspace/.security/release-1.2.0.json");
        let resolved =
            resolve_publish_record_path(bare.path(), "1.2.0", Some(override_path)).unwrap();
        assert_eq!(resolved, override_path);
    }

    #[test]
    fn resolve_publish_record_path_falls_back_to_deny_toml_relative_discovery() {
        let repo = tempfile::tempdir().unwrap();
        write(&repo.path().join("deny.toml"), "");
        let subdir = repo.path().join("crates/jci-audit");
        std::fs::create_dir_all(&subdir).unwrap();

        let resolved = resolve_publish_record_path(&subdir, "1.2.0", None).unwrap();
        assert_eq!(resolved, repo.path().join(".security/release-1.2.0.json"));
    }

    #[test]
    fn resolve_publish_record_path_errors_with_no_override_and_no_deny_toml() {
        let bare = tempfile::tempdir().unwrap();
        assert!(resolve_publish_record_path(bare.path(), "1.2.0", None).is_err());
    }

    #[test]
    fn parse_check_defaults_manifest_to_cwd() {
        let cli = Cli::try_parse_from(["jci-audit", "check"]).expect("check parses");
        assert!(
            cli.detail() == diagnostics::Detail::Summary,
            "the tools' full output is opt-in"
        );
        match cli.command {
            Commands::Check {
                manifest_path,
                deny_stale_exceptions,
                deny_unused_licenses,
                deny_stale_notices,
                output,
            } => {
                assert_eq!(manifest_path, std::path::PathBuf::from("."));
                assert!(!output.deny_warnings, "warnings are reported, not fatal");
                assert!(
                    !deny_stale_exceptions,
                    "stale exceptions are reported, not fatal, by default"
                );
                assert!(
                    !deny_unused_licenses,
                    "unused license allowances are reported, not fatal, by default"
                );
                assert!(
                    !deny_stale_notices,
                    "stale notices check doesn't run at all by default (it costs a real render)"
                );
            }
            other => panic!("expected Check, got {other:?}"),
        }
    }

    #[test]
    fn parse_check_accepts_deny_stale_exceptions() {
        let cli = Cli::try_parse_from(["jci-audit", "check", "--deny-stale-exceptions"])
            .expect("check parses");
        match cli.command {
            Commands::Check {
                deny_stale_exceptions,
                ..
            } => assert!(deny_stale_exceptions),
            other => panic!("expected Check, got {other:?}"),
        }
    }

    #[test]
    fn parse_check_accepts_deny_unused_licenses() {
        let cli = Cli::try_parse_from(["jci-audit", "check", "--deny-unused-licenses"])
            .expect("check parses");
        match cli.command {
            Commands::Check {
                deny_unused_licenses,
                ..
            } => assert!(deny_unused_licenses),
            other => panic!("expected Check, got {other:?}"),
        }
    }

    #[test]
    fn parse_check_accepts_deny_stale_notices() {
        let cli = Cli::try_parse_from(["jci-audit", "check", "--deny-stale-notices"])
            .expect("check parses");
        match cli.command {
            Commands::Check {
                deny_stale_notices, ..
            } => assert!(deny_stale_notices),
            other => panic!("expected Check, got {other:?}"),
        }
    }

    #[test]
    fn verbosity_flags_control_the_tools_detail() {
        // -v reaches the tools' output; the default and -q stay above it. Uses the
        // organisation's clap-verbosity-flag, so -q/-vv behave as in the sibling
        // CLIs rather than being a local invention.
        let quiet = Cli::try_parse_from(["jci-audit", "-q", "check"]).expect("parses");
        let default = Cli::try_parse_from(["jci-audit", "check"]).expect("parses");
        let verbose = Cli::try_parse_from(["jci-audit", "-v", "check"]).expect("parses");
        assert_eq!(quiet.detail(), diagnostics::Detail::Summary);
        assert_eq!(default.detail(), diagnostics::Detail::Summary);
        assert_eq!(verbose.detail(), diagnostics::Detail::List);
    }

    #[test]
    fn release_version_is_required_at_parse_time() {
        // The caller (a human, or the generated orb script) is responsible
        // for supplying it — as a literal or via shell variable expansion —
        // so there is no separate env-var-lookup fallback to fall back to.
        assert!(Cli::try_parse_from(["jci-audit", "release-prep"]).is_err());
        let cli = Cli::try_parse_from(["jci-audit", "release-prep", "1.2.0"]).expect("parses");
        match cli.command {
            Commands::Release {
                release_version, ..
            } => assert_eq!(release_version, "1.2.0"),
            other => panic!("expected Release, got {other:?}"),
        }

        // --version is the tool's own version flag; not available on
        // subcommands, so it must not be confused with the positional.
        let err =
            Cli::try_parse_from(["jci-audit", "release-prep", "--version", "1.2.0"]).unwrap_err();
        assert!(
            !err.to_string().contains("1.2.0"),
            "--version must not be taken as a release version: {err}"
        );
    }

    /// cargo's own `-p`/`--package` convention (jerus-org/jci-audit#62).
    #[test]
    fn release_package_accepts_the_short_flag() {
        let cli = Cli::try_parse_from(["jci-audit", "release-prep", "1.2.0", "-p", "crate-a"])
            .expect("parses");
        match cli.command {
            Commands::Release { package, .. } => assert_eq!(package.as_deref(), Some("crate-a")),
            other => panic!("expected Release, got {other:?}"),
        }
    }

    #[test]
    fn release_package_defaults_to_none() {
        let cli = Cli::try_parse_from(["jci-audit", "release-prep", "1.2.0"]).expect("parses");
        match cli.command {
            Commands::Release { package, .. } => assert_eq!(package, None),
            other => panic!("expected Release, got {other:?}"),
        }
    }

    #[test]
    fn commit_and_push_flags_are_gone() {
        // The record is written locally only, never committed to git
        // (jerus-org/jci-audit#75); these flags must stay rejected, not
        // silently resurrect as unused no-ops.
        for args in [
            vec!["jci-audit", "release-prep", "--commit"],
            vec!["jci-audit", "release-prep", "--push"],
            vec!["jci-audit", "release-prep", "--gpg-key-env", "X"],
            vec!["jci-audit", "release-prep", "--gpg-trust-env", "X"],
            vec!["jci-audit", "release-prep", "--user-name-env", "X"],
            vec!["jci-audit", "release-prep", "--user-email-env", "X"],
            vec!["jci-audit", "release-prep", "--sign-key-env", "X"],
        ] {
            assert!(
                Cli::try_parse_from(&args).is_err(),
                "{args:?} must be rejected"
            );
        }
    }

    #[test]
    fn parse_sync_check_flag() {
        let cli = Cli::try_parse_from(["jci-audit", "sync", "--check"]).expect("parses");
        match cli.command {
            Commands::Sync { check } => assert!(check),
            other => panic!("expected Sync, got {other:?}"),
        }
    }

    #[test]
    fn parse_prune_and_init() {
        assert!(Cli::try_parse_from(["jci-audit", "prune"]).is_ok());
        assert!(Cli::try_parse_from(["jci-audit", "init", "--force"]).is_ok());
    }

    /// `wire-ci` has no `--check` — it can only ever apply. Keeping it a
    /// safe-only *write* command (and excluding it from orb generation via
    /// `[subcommand.wire-ci] interactive = true`) means the CI-facing verb is
    /// `check-ci-wiring`, whose own CLI surface has no way to write at all —
    /// jerus-org/jci-audit#163's review feedback wanted this guaranteed by
    /// construction, not by a consumer remembering to pass a flag.
    #[test]
    fn wire_ci_has_no_check_flag() {
        assert!(Cli::try_parse_from(["jci-audit", "wire-ci", "--check"]).is_err());
    }

    /// The scaffold flags moved to `init-ci`: `wire-ci` only ever applies a
    /// spec that already exists, so it no longer takes them.
    #[test]
    fn wire_ci_no_longer_takes_scaffold_flags() {
        for flag in [
            "--workflow",
            "--deny-unused-licenses",
            "--deny-stale-exceptions",
            "--deny-stale-notices",
        ] {
            assert!(
                Cli::try_parse_from(["jci-audit", "wire-ci", flag, "x"]).is_err(),
                "wire-ci must reject {flag}"
            );
        }
    }

    #[test]
    fn parse_init_ci_scaffold_flags() {
        let cli = Cli::try_parse_from([
            "jci-audit",
            "init-ci",
            "--workflow",
            "build",
            "--deny-stale-notices",
            "true",
        ])
        .expect("parses");
        match cli.command {
            Commands::InitCi {
                workflow,
                deny_stale_notices,
                deny_unused_licenses,
                ..
            } => {
                assert_eq!(workflow.as_deref(), Some("build"));
                assert_eq!(deny_stale_notices, Some(true));
                assert_eq!(deny_unused_licenses, None);
            }
            other => panic!("expected InitCi, got {other:?}"),
        }
    }

    #[test]
    fn init_ci_refuses_to_run_in_ci() {
        let err = refuse_init_ci_in_ci(true).unwrap_err().to_string();
        assert!(err.contains("init-ci"), "got: {err}");
        assert!(err.contains("check-ci-wiring"), "got: {err}");
        assert!(refuse_init_ci_in_ci(false).is_ok());
    }

    #[test]
    fn write_mode_wire_ci_is_refused_in_ci() {
        let err = refuse_write_in_ci(false, true).unwrap_err().to_string();
        assert!(err.contains("check-ci-wiring"), "got: {err}");
    }

    #[test]
    fn check_mode_is_allowed_in_ci() {
        // check-ci-wiring is the CI-facing subcommand; the guard must never
        // get in its way.
        assert!(refuse_write_in_ci(true, true).is_ok());
    }

    #[test]
    fn write_mode_wire_ci_is_allowed_outside_ci() {
        assert!(refuse_write_in_ci(false, false).is_ok());
    }

    #[test]
    fn parse_wire_ci_config_override() {
        let cli = Cli::try_parse_from(["jci-audit", "wire-ci", "--config", "other.toml"])
            .expect("parses");
        match cli.command {
            Commands::WireCi { config, .. } => {
                assert_eq!(config, Some(std::path::PathBuf::from("other.toml")));
            }
            other => panic!("expected WireCi, got {other:?}"),
        }
    }

    /// `check-ci-wiring` is the CI-facing counterpart — it can only ever
    /// check (no flag toggles that), so the orb job the generator produces
    /// for it has no parameter that could regress it into a write.
    #[test]
    fn check_ci_wiring_has_no_check_flag() {
        assert!(Cli::try_parse_from(["jci-audit", "check-ci-wiring", "--check"]).is_err());
    }

    #[test]
    fn parse_check_ci_wiring_config_override() {
        let cli = Cli::try_parse_from(["jci-audit", "check-ci-wiring", "--config", "other.toml"])
            .expect("parses");
        match cli.command {
            Commands::CheckCiWiring { config } => {
                assert_eq!(config, Some(std::path::PathBuf::from("other.toml")));
            }
            other => panic!("expected CheckCiWiring, got {other:?}"),
        }
    }

    #[test]
    fn parse_publish_record_requires_tag_owner_and_repo() {
        for missing in [
            vec!["jci-audit", "publish-record", "--owner", "o", "--repo", "r"],
            vec!["jci-audit", "publish-record", "--tag", "t", "--repo", "r"],
            vec!["jci-audit", "publish-record", "--tag", "t", "--owner", "o"],
        ] {
            assert!(
                Cli::try_parse_from(&missing).is_err(),
                "{missing:?} must be rejected"
            );
        }

        let cli = Cli::try_parse_from([
            "jci-audit",
            "publish-record",
            "1.2.0",
            "--tag",
            "myapp-v1.2.0",
            "--owner",
            "jerus-org",
            "--repo",
            "myapp",
        ])
        .expect("parses");
        match cli.command {
            Commands::PublishRecord {
                tag,
                owner,
                repo,
                publish,
                release_version,
                record_path,
                ..
            } => {
                assert_eq!(tag, "myapp-v1.2.0");
                assert_eq!(owner, "jerus-org");
                assert_eq!(repo, "myapp");
                assert!(!publish, "--publish defaults to false");
                assert_eq!(release_version, "1.2.0");
                assert!(record_path.is_none(), "--record-path defaults to discovery");
            }
            other => panic!("expected PublishRecord, got {other:?}"),
        }
    }

    #[test]
    fn publish_record_release_version_is_required_at_parse_time() {
        assert!(
            Cli::try_parse_from([
                "jci-audit",
                "publish-record",
                "--tag",
                "t",
                "--owner",
                "o",
                "--repo",
                "r",
            ])
            .is_err()
        );
    }

    #[test]
    fn parse_publish_record_accepts_a_record_path_override() {
        let cli = Cli::try_parse_from([
            "jci-audit",
            "publish-record",
            "1.2.0",
            "--tag",
            "t",
            "--owner",
            "o",
            "--repo",
            "r",
            "--record-path",
            "/tmp/workspace/.security/release-1.2.0.json",
        ])
        .expect("parses");
        match cli.command {
            Commands::PublishRecord { record_path, .. } => assert_eq!(
                record_path,
                Some(std::path::PathBuf::from(
                    "/tmp/workspace/.security/release-1.2.0.json"
                ))
            ),
            other => panic!("expected PublishRecord, got {other:?}"),
        }
    }

    #[test]
    fn parse_publish_record_publish_flag() {
        let cli = Cli::try_parse_from([
            "jci-audit",
            "publish-record",
            "1.2.0",
            "--tag",
            "t",
            "--owner",
            "o",
            "--repo",
            "r",
            "--publish",
        ])
        .expect("parses");
        match cli.command {
            Commands::PublishRecord { publish, .. } => assert!(publish),
            other => panic!("expected PublishRecord, got {other:?}"),
        }
    }

    #[test]
    fn every_subcommand_has_a_long_about_distinct_from_its_about() {
        // A doc comment without a blank-line split leaves long_about unset,
        // so clap falls back to `about` for --help too, matching -h exactly.
        // Checking rendered `-h`/`--help` byte length is not a reliable
        // proxy: clap's argument-table wrapping alone can make --help
        // render longer even when about == long_about, letting this pass
        // for a subcommand whose split is missing (caught in review on #74).
        use clap::CommandFactory;
        let cmd = Cli::command();
        for name in [
            "check",
            "release-prep",
            "sync",
            "prune",
            "verify",
            "init",
            "publish-record",
        ] {
            let sub = cmd
                .find_subcommand(name)
                .unwrap_or_else(|| panic!("no '{name}' subcommand"));
            let about = sub.get_about().map(ToString::to_string);
            let long_about = sub.get_long_about().map(ToString::to_string);
            assert!(
                long_about.is_some() && long_about != about,
                "'{name}': long_about must be set and differ from about (about: {about:?})"
            );
        }
    }

    #[test]
    fn unknown_subcommand_is_error() {
        assert!(Cli::try_parse_from(["jci-audit", "bogus"]).is_err());
    }

    #[test]
    fn verify_remote_orders_the_asset_pubkey_source_before_the_manifest_source() {
        // Guards the production ordering `run_verify_remote` relies on:
        // asset tried first, since it depends on nothing about how the
        // release was published, then manifest. A future refactor that
        // silently swaps the order should fail this, not just drift the
        // docs' stated behaviour.
        let manifest_source = remote::ManifestPubkeySource::new(
            "jerus-org",
            "jci-audit",
            "jci-audit",
            Some("unused-token".to_string()),
        )
        .unwrap();
        let asset =
            remote::PcuAssetSource::new("jerus-org", "jci-audit", Some("unused-token".to_string()))
                .unwrap();
        let asset_source = remote::AssetPubkeySource::new(&asset);

        let sources = ordered_pubkey_sources(&asset_source, Some(&manifest_source));

        assert!(sources[0].name().starts_with("release asset"));
        assert_eq!(sources[1].name(), "Cargo.toml at the release tag");
    }

    /// #124: the manifest source is opt-in — omitted entirely when the
    /// caller gives no `--package`.
    #[test]
    fn ordered_pubkey_sources_is_asset_only_without_a_manifest_path() {
        let asset =
            remote::PcuAssetSource::new("jerus-org", "jci-audit", Some("unused-token".to_string()))
                .unwrap();
        let asset_source = remote::AssetPubkeySource::new(&asset);

        let sources = ordered_pubkey_sources(&asset_source, None);

        assert_eq!(sources.len(), 1);
        assert!(sources[0].name().starts_with("release asset"));
    }

    #[test]
    fn verify_owner_repo_tag_prefix_are_optional_at_parse_time() {
        // Only the remote-fetch fallback needs these; a local-checkout
        // invocation never touches them, so they must not be required on
        // every `verify` call (jerus-org/jci-audit#121).
        let cli = Cli::try_parse_from(["jci-audit", "verify", "1.2.0"]).expect("parses");
        match cli.command {
            Commands::Verify {
                owner,
                repo,
                tag_prefix,
                ..
            } => {
                assert_eq!(owner, None);
                assert_eq!(repo, None);
                assert_eq!(tag_prefix, None);
            }
            other => panic!("expected Verify, got {other:?}"),
        }
    }

    #[test]
    fn verify_owner_repo_tag_prefix_parse_when_given() {
        let cli = Cli::try_parse_from([
            "jci-audit",
            "verify",
            "1.2.0",
            "--owner",
            "some-org",
            "--repo",
            "some-repo",
            "--tag-prefix",
            "some-repo-v",
        ])
        .expect("parses");
        match cli.command {
            Commands::Verify {
                owner,
                repo,
                tag_prefix,
                ..
            } => {
                assert_eq!(owner.as_deref(), Some("some-org"));
                assert_eq!(repo.as_deref(), Some("some-repo"));
                assert_eq!(tag_prefix.as_deref(), Some("some-repo-v"));
            }
            other => panic!("expected Verify, got {other:?}"),
        }
    }

    /// cargo's own `-p`/`--package` convention (jerus-org/jci-audit#124).
    #[test]
    fn verify_package_accepts_the_short_flag() {
        let cli = Cli::try_parse_from(["jci-audit", "verify", "1.2.0", "-p", "jci-audit"])
            .expect("parses");
        match cli.command {
            Commands::Verify { package, .. } => assert_eq!(package.as_deref(), Some("jci-audit")),
            other => panic!("expected Verify, got {other:?}"),
        }
    }

    #[test]
    fn resolve_remote_target_errors_when_any_flag_is_missing() {
        assert!(resolve_remote_target(None, Some("r"), Some("p")).is_err());
        assert!(resolve_remote_target(Some("o"), None, Some("p")).is_err());
        assert!(resolve_remote_target(Some("o"), Some("r"), None).is_err());
        assert!(resolve_remote_target(None, None, None).is_err());
    }

    #[test]
    fn resolve_remote_target_error_names_the_missing_flags() {
        // The error message must point at how to actually fix it, not just
        // that something is missing.
        let err = resolve_remote_target(None, None, None).unwrap_err();
        assert!(err.to_string().contains("--owner"));
        assert!(err.to_string().contains("--repo"));
        assert!(err.to_string().contains("--tag-prefix"));
    }

    #[test]
    fn resolve_remote_target_succeeds_when_all_present() {
        let (owner, repo, tag_prefix) =
            resolve_remote_target(Some("some-org"), Some("some-repo"), Some("some-repo-v"))
                .unwrap();
        assert_eq!(owner, "some-org");
        assert_eq!(repo, "some-repo");
        assert_eq!(tag_prefix, "some-repo-v");
    }

    fn passing_report() -> check::CheckReport {
        check::CheckReport {
            steps: vec![
                check::CheckStep {
                    label: "cargo deny".to_string(),
                    success: true,
                },
                check::CheckStep {
                    label: "cargo audit".to_string(),
                    success: true,
                },
            ],
            warnings: vec![],
            accepted_warnings: crate::exceptions::AcceptedWarnings::default(),
            unused_licenses: vec![],
            duplicate_crates: vec![],
        }
    }

    #[test]
    fn check_failures_is_empty_for_a_clean_report() {
        assert_eq!(
            check_failures(&passing_report(), false, false, false),
            [] as [std::string::String; 0]
        );
    }

    #[test]
    fn check_failures_collects_every_applicable_reason_in_one_pass() {
        // Every gate that CAN fail here does fail here, at once — the bug
        // being fixed is that a consumer previously only ever saw the first
        // one and had to fix-and-rerun repeatedly to discover the rest.
        let mut report = passing_report();
        report.steps[0].success = false;
        report.accepted_warnings.stale = vec![crate::exceptions::SkipEntry {
            name: "widget".to_string(),
            version: None,
            reason: None,
        }];
        report.warnings = vec![(
            diagnostics::Severity::Warning,
            "license-not-encountered".to_string(),
            2,
        )];
        report.unused_licenses = vec!["BSD-2-Clause".to_string(), "Zlib".to_string()];

        let failures = check_failures(&report, false, true, true);

        assert_eq!(failures.len(), 3, "got {failures:?}");
        assert!(failures.iter().any(|f| f.contains("cargo deny")));
        assert!(failures.iter().any(|f| f.contains("widget")));
        let license_failure = failures
            .iter()
            .find(|f| f.contains("license"))
            .expect("a license failure: {failures:?}");
        assert!(
            license_failure.contains("BSD-2-Clause") && license_failure.contains("Zlib"),
            "must name every offending license, not just report that one exists: {license_failure}"
        );
    }

    #[test]
    fn check_failures_ignores_stale_exceptions_and_unused_licenses_when_not_opted_in() {
        let mut report = passing_report();
        report.accepted_warnings.stale = vec![crate::exceptions::SkipEntry {
            name: "widget".to_string(),
            version: None,
            reason: None,
        }];
        report.unused_licenses = vec!["Zlib".to_string()];

        assert!(
            check_failures(&report, false, false, false).is_empty(),
            "both flags default to reporting only, per the existing --deny-stale-exceptions convention"
        );
    }

    #[test]
    fn check_failures_reports_deny_warnings_alongside_the_others() {
        let mut report = passing_report();
        report.warnings = vec![
            (diagnostics::Severity::Warning, "duplicate".to_string(), 2),
            (
                diagnostics::Severity::Warning,
                "license-not-encountered".to_string(),
                1,
            ),
        ];
        report.unused_licenses = vec!["Zlib".to_string()];

        let failures = check_failures(&report, true, false, true);
        assert_eq!(failures.len(), 2, "got {failures:?}");
    }

    #[test]
    fn check_failures_stays_fail_safe_when_the_license_name_cannot_be_parsed() {
        // `unused_license_names` is best-effort (see its own doc comment) —
        // a name-extraction miss must never turn `--deny-unused-licenses`
        // into a silent pass just because the parsed list came back empty.
        let mut report = passing_report();
        report.warnings = vec![(
            diagnostics::Severity::Warning,
            "license-not-encountered".to_string(),
            1,
        )];
        report.unused_licenses = vec![];

        let failures = check_failures(&report, false, false, true);
        assert_eq!(failures.len(), 1, "got {failures:?}");
        assert!(
            failures[0].contains('1'),
            "still names the count: {failures:?}"
        );
    }
}
