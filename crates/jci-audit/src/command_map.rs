//! The workflow a user follows through the tool, and where each subcommand
//! sits in it (jerus-org/jci-audit#351).
//!
//! A flat, alphabetical-ish command list leaves the user to guess what to run
//! and when. This table is the single source for the guided "Typical
//! workflow" that leads `--help`, for the order the `Commands:` index follows,
//! and for each subcommand's own "Runs in:" line. Tests keep it in step with
//! the real subcommand list and with `gen-circleci-orb.toml`.
//!
//! The `Commands:` index is kept (flow-ordered, after `Options:`) because
//! `gen-circleci-orb` discovers the orb's commands from that block of the
//! binary's help, so it cannot be dropped while the orb is generated from this
//! binary.

use std::fmt::Write as _;

use clap::Command;

/// A step in the user's journey through the tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    /// First-run configuration: `deny.toml` and the CI wiring spec.
    Setup,
    /// What the pipeline runs, in order, and what to re-run locally when it fails.
    Pipeline,
    /// Producing release evidence.
    Release,
    /// Checking a past release against its recorded snapshot.
    Audit,
}

/// Where a subcommand runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Runs {
    /// Only in a terminal; never part of the generated orb.
    Terminal,
    /// In a terminal, and typically in CI as the pipeline gate.
    TerminalAndCi,
    /// Only inside a release pipeline, never from a terminal.
    CiOnly,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Placement {
    pub(crate) name: &'static str,
    pub(crate) phase: Phase,
    pub(crate) runs: Runs,
    /// One line, in the user's terms: what this does for them.
    pub(crate) blurb: &'static str,
}

const fn place(name: &'static str, phase: Phase, runs: Runs, blurb: &'static str) -> Placement {
    Placement {
        name,
        phase,
        runs,
        blurb,
    }
}

/// Display order is table order: the order a user meets the commands.
pub(crate) const PLACEMENTS: &[Placement] = &[
    place(
        "init",
        Phase::Setup,
        Runs::Terminal,
        "create deny.toml, the one source of policy",
    ),
    place(
        "init-ci",
        Phase::Setup,
        Runs::Terminal,
        "scaffold the CI wiring spec (jci-audit.toml)",
    ),
    place(
        "wire-ci",
        Phase::Setup,
        Runs::Terminal,
        "write that spec into your CircleCI config",
    ),
    place(
        "check-ci-wiring",
        Phase::Pipeline,
        Runs::TerminalAndCi,
        "confirm the CI config still matches the spec",
    ),
    place(
        "check",
        Phase::Pipeline,
        Runs::TerminalAndCi,
        "the PR gate: policy, live advisories, licenses",
    ),
    place(
        "sync",
        Phase::Pipeline,
        Runs::TerminalAndCi,
        "regenerate audit.toml and about.toml from deny.toml",
    ),
    place(
        "prune",
        Phase::Pipeline,
        Runs::TerminalAndCi,
        "find advisory ignores that no longer fire",
    ),
    place(
        "release-prep",
        Phase::Release,
        Runs::TerminalAndCi,
        "the release gate, pinned to one advisory snapshot",
    ),
    place(
        "publish-record",
        Phase::Release,
        Runs::CiOnly,
        "sign and upload the release record",
    ),
    place(
        "verify",
        Phase::Audit,
        Runs::Terminal,
        "re-check a past release against its snapshot",
    ),
];

const PHASES: &[(Phase, &str)] = &[
    (Phase::Setup, "Set up a project (once, in a terminal)"),
    (
        Phase::Pipeline,
        "Keep CI green (run in this order; re-run locally to troubleshoot)",
    ),
    (Phase::Release, "Release (the release pipeline runs these)"),
    (Phase::Audit, "Audit a past release"),
];

/// The guided workflow that leads the top-level help.
pub(crate) fn guide() -> String {
    let mut out = String::from("Typical workflow:\n");
    for (n, (phase, title)) in PHASES.iter().enumerate() {
        let _ = writeln!(out, "\n  {}. {title}", n + 1);
        for p in PLACEMENTS.iter().filter(|p| p.phase == *phase) {
            let marker = if p.runs == Runs::CiOnly {
                " [CI only]"
            } else {
                ""
            };
            let _ = writeln!(out, "       {:<17}{}{marker}", p.name, p.blurb);
        }
    }
    out.truncate(out.trim_end().len());
    out
}

/// The one-line "where does this run" note for a subcommand's own help.
pub(crate) fn runs_note(runs: Runs) -> &'static str {
    match runs {
        Runs::Terminal => "Runs in: a terminal only; never part of the CI orb.",
        Runs::TerminalAndCi => "Runs in: a terminal, and typically in CI via the orb.",
        Runs::CiOnly => {
            "Runs in: CI only, as part of a release (it signs with a key generated \
             for that release); not for use from a terminal."
        }
    }
}

/// Lead the top-level help with the guide, keep the flow-ordered `Commands:`
/// index after `Options:`, and add the run-context note to each subcommand.
pub(crate) fn apply(cmd: Command) -> Command {
    let template = format!(
        "{{before-help}}{{about-with-newline}}\n{{usage-heading}} {{usage}}\n\n{}\n\n\
         Options:\n{{options}}\n\nCommands:\n{{subcommands}}{{after-help}}",
        guide()
    );
    // The note sits between the usage line and the options, not in
    // `after_help`: `gen-circleci-orb` reads text trailing the last option as
    // that option's description, so a trailing note leaks into an orb parameter.
    PLACEMENTS
        .iter()
        .enumerate()
        .fold(cmd.help_template(template), |cmd, (order, p)| {
            let sub_template = format!(
                "{{before-help}}{{about-with-newline}}\n{{usage-heading}} {{usage}}\n\n{}\n\n\
                 {{all-args}}{{after-help}}",
                runs_note(p.runs)
            );
            // The `Commands:` index follows table order too: one source of truth.
            cmd.mut_subcommand(p.name, |sub| {
                sub.help_template(sub_template).display_order(order)
            })
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Cli;
    use clap::CommandFactory;
    use std::collections::BTreeSet;

    fn real_subcommands() -> BTreeSet<String> {
        Cli::command()
            .get_subcommands()
            .map(|s| s.get_name().to_string())
            .filter(|n| n != "help")
            .collect()
    }

    #[test]
    fn every_subcommand_has_exactly_one_placement() {
        let placed: Vec<&str> = PLACEMENTS.iter().map(|p| p.name).collect();
        let unique: BTreeSet<&str> = placed.iter().copied().collect();
        assert_eq!(placed.len(), unique.len(), "a command is placed twice");
        let placed: BTreeSet<String> = placed.iter().map(|s| (*s).to_string()).collect();
        assert_eq!(
            placed,
            real_subcommands(),
            "PLACEMENTS must name every subcommand, and only real ones"
        );
    }

    /// `gen-circleci-orb.toml` excludes `interactive = true` subcommands from
    /// the orb; those must be exactly the terminal-only ones, so the help text
    /// and the orb can't disagree about what CI can run.
    #[test]
    fn terminal_only_commands_match_the_orb_generators_exclusions() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../gen-circleci-orb.toml");
        // A packaged crate has no workspace around it, so there is nothing to
        // compare against. Inside the workspace the file must exist: a missing
        // one is a failure, not a silent pass.
        if !std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../Cargo.toml")
            .exists()
        {
            return;
        }
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let doc: toml_edit::DocumentMut = text.parse().unwrap();
        let excluded: BTreeSet<String> = doc["subcommand"]
            .as_table()
            .unwrap()
            .iter()
            .filter(|(_, v)| v.get("interactive").and_then(toml_edit::Item::as_bool) == Some(true))
            .map(|(k, _)| k.to_string())
            .collect();
        let terminal_only: BTreeSet<String> = PLACEMENTS
            .iter()
            .filter(|p| p.runs == Runs::Terminal)
            .map(|p| p.name.to_string())
            .collect();
        assert_eq!(terminal_only, excluded);
    }

    #[test]
    fn the_guide_walks_the_user_through_the_workflow_in_order() {
        let text = guide();
        let at = |needle: &str| {
            text.find(needle)
                .unwrap_or_else(|| panic!("{needle}\n{text}"))
        };
        // Steps, in the order a user meets them.
        assert!(at("1. Set up") < at("2. Keep CI green"));
        assert!(at("2. Keep CI green") < at("3. Release"));
        assert!(at("3. Release") < at("4. Audit"));
        // Within CI, in the order a pipeline runs them.
        let order = [
            "check-ci-wiring",
            "check ",
            "sync",
            "prune",
            "release-prep",
            "publish-record",
        ];
        let positions: Vec<usize> = order.iter().map(|n| at(&format!("       {n}"))).collect();
        assert!(positions.windows(2).all(|w| w[0] < w[1]), "{text}");
        assert!(text.contains("[CI only]"), "{text}");
    }

    #[test]
    fn every_command_appears_in_the_guide_and_every_line_fits_80_columns() {
        let text = guide();
        for p in PLACEMENTS {
            assert!(
                text.contains(&format!("       {:<17}{}", p.name, p.blurb)),
                "{} is missing from the guide:\n{text}",
                p.name
            );
        }
        for line in text.lines() {
            assert!(line.len() <= 80, "{} columns: {line}", line.len());
        }
    }

    #[test]
    fn the_guide_leads_the_help_before_options_and_the_commands_index() {
        let help = apply(Cli::command()).render_long_help().to_string();
        let at = |needle: &str| {
            help.find(needle)
                .unwrap_or_else(|| panic!("{needle}\n{help}"))
        };
        assert!(at("Usage:") < at("Typical workflow:"), "{help}");
        assert!(at("Typical workflow:") < at("Options:"), "{help}");
        assert!(at("Options:") < at("Commands:"), "{help}");
    }

    /// `gen-circleci-orb` finds the orb's commands from the `Commands:` block
    /// of `--help`: the lines under that heading, at the indent of the first.
    /// Mirror that rule so a layout change can't silently empty the orb.
    #[test]
    fn the_commands_index_stays_readable_by_the_orb_generator_in_flow_order() {
        let help = apply(Cli::command()).render_long_help().to_string();
        let names: Vec<&str> = help
            .lines()
            .skip_while(|l| l.trim() != "Commands:")
            .skip(1)
            .filter(|l| !l.trim().is_empty())
            .take_while(|l| l.starts_with(' '))
            .filter_map(|l| l.split_whitespace().next())
            .filter(|n| *n != "help")
            .collect();
        let flow: Vec<&str> = PLACEMENTS.iter().map(|p| p.name).collect();
        assert_eq!(names, flow, "{help}");
    }

    #[test]
    fn the_template_does_not_trip_on_braces_in_the_guide() {
        assert!(!guide().contains(['{', '}']));
    }

    #[test]
    fn each_subcommand_says_where_it_runs() {
        let mut cmd = apply(Cli::command());
        cmd.build();
        for p in PLACEMENTS {
            let sub = cmd.find_subcommand_mut(p.name).unwrap();
            let help = sub.render_long_help().to_string();
            assert!(help.contains(runs_note(p.runs)), "{}: {help}", p.name);
            // Before the options, never trailing them (see `apply`).
            let note = help.find(runs_note(p.runs)).unwrap();
            let options = help.find("Options:").unwrap_or(usize::MAX);
            assert!(note < options, "{}: {help}", p.name);
        }
    }
}
