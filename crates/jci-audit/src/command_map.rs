//! Where each subcommand belongs: its phase of engagement and where it runs
//! (jerus-org/jci-audit#351).
//!
//! `--help` lists the subcommands flat, in the order they were added, which
//! says nothing about which are for setting a project up, which keep it
//! healthy, and which only make sense inside a release pipeline. This table
//! is the single source of truth for that; [`apply`] renders it into the
//! top-level help and into each subcommand's own help. Tests keep it in step
//! with the real subcommand list and with `gen-circleci-orb.toml`.

use std::fmt::Write as _;

use clap::Command;

/// The phase of engagement a subcommand serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    /// First-run configuration: `deny.toml` and the CI wiring spec.
    Setup,
    /// Keeping a configured project healthy, and reproducing CI's findings.
    Maintenance,
    /// Checking a past release against its recorded snapshot.
    Verify,
    /// Producing release evidence inside a release pipeline.
    Release,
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
}

const fn place(name: &'static str, phase: Phase, runs: Runs) -> Placement {
    Placement { name, phase, runs }
}

/// Display order is table order: phases as listed, then commands within each.
pub(crate) const PLACEMENTS: &[Placement] = &[
    place("init", Phase::Setup, Runs::Terminal),
    place("init-ci", Phase::Setup, Runs::Terminal),
    place("wire-ci", Phase::Setup, Runs::Terminal),
    place("check", Phase::Maintenance, Runs::TerminalAndCi),
    place("release-prep", Phase::Maintenance, Runs::TerminalAndCi),
    place("sync", Phase::Maintenance, Runs::TerminalAndCi),
    place("prune", Phase::Maintenance, Runs::TerminalAndCi),
    place("check-ci-wiring", Phase::Maintenance, Runs::TerminalAndCi),
    place("verify", Phase::Verify, Runs::Terminal),
    place("publish-record", Phase::Release, Runs::CiOnly),
];

const PHASES: &[(Phase, &str)] = &[
    (Phase::Setup, "Setup"),
    (Phase::Maintenance, "Maintenance"),
    (Phase::Verify, "Verify"),
    (Phase::Release, "Release"),
];

/// The grouped overview appended to the top-level help.
pub(crate) fn overview() -> String {
    let mut out = String::from("Commands by phase:\n");
    for (phase, label) in PHASES {
        let names: Vec<String> = PLACEMENTS
            .iter()
            .filter(|p| p.phase == *phase)
            .map(|p| match p.runs {
                Runs::Terminal => p.name.to_string(),
                Runs::TerminalAndCi => format!("{}*", p.name),
                Runs::CiOnly => format!("{} [CI only]", p.name),
            })
            .collect();
        if !names.is_empty() {
            let _ = writeln!(out, "  {label:<11}  {}", names.join(", "));
        }
    }
    out.push_str(
        "\n  *         runs in a terminal, and typically in CI as the pipeline gate\n  \
         [CI only] runs only inside a release pipeline, never from a terminal\n  \
         unmarked  terminal only; never part of the CI orb",
    );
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

/// Add the overview to `cmd`, and the run-context note to each subcommand.
pub(crate) fn apply(cmd: Command) -> Command {
    PLACEMENTS
        .iter()
        .fold(cmd.after_help(overview()), |cmd, p| {
            cmd.mut_subcommand(p.name, |sub| sub.after_help(runs_note(p.runs)))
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
        let Ok(text) = std::fs::read_to_string(&path) else {
            return; // packaged crate: the workspace file isn't shipped
        };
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
    fn the_overview_groups_commands_by_phase_and_marks_where_they_run() {
        let text = overview();
        assert!(
            text.contains("Setup        init, init-ci, wire-ci"),
            "{text}"
        );
        assert!(
            text.contains("Maintenance  check*, release-prep*, sync*, prune*, check-ci-wiring*"),
            "{text}"
        );
        assert!(text.contains("Verify       verify"), "{text}");
        assert!(
            text.contains("Release      publish-record [CI only]"),
            "{text}"
        );
        assert!(text.contains("terminal only"), "{text}");
    }

    #[test]
    fn the_top_level_help_carries_the_overview() {
        let help = apply(Cli::command()).render_long_help().to_string();
        assert!(help.contains("Commands by phase"), "{help}");
        // The flat list stays: tooling that reads it keeps working.
        assert!(help.contains("Commands:"), "{help}");
    }

    #[test]
    fn each_subcommand_says_where_it_runs() {
        let mut cmd = apply(Cli::command());
        cmd.build();
        for p in PLACEMENTS {
            let sub = cmd.find_subcommand_mut(p.name).unwrap();
            let help = sub.render_long_help().to_string();
            assert!(help.contains(runs_note(p.runs)), "{}: {help}", p.name);
        }
    }
}
