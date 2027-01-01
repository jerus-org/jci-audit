# Pull Request Log

All notable pull requests merged into this workspace are recorded here. This log
tracks workspace-level changes (`v<VERSION>` tags); per-crate code changes are
tracked in each crate's `CHANGELOG.md` (`<crate>-v<VERSION>` tags).

## [Unreleased]

### Added

- add init-ci and fail fast in wire-ci(pr [#348])
- scaffold the wiring check in init-ci(pr [#349])
- group the help by phase and where it runs(pr [#353])

### Changed

- docs-name cargo-about in the tool description(pr [#293])
- docs-adopt pcu agent rules and signing hook(pr [#324])
- chore-bump toolkit to 8.1.1(pr [#326])
- docs-replace CLAUDE.md with the thin version(pr [#327])
- chore-add verify-signatures policy(pr [#328])
- chore-update msrv for spdx(pr [#335])
- chore-turn on the verify-signatures hard stop(pr [#336])
- docs-clarify the unused-licenses wording(pr [#346])
- chore-drop unused workspace dependencies(pr [#350])

### Fixed

- deps: update rust crate uuid to 1.28.0(pr [#300])
- deps: update rust:1-slim-trixie docker digest to 2752b33(pr [#294])
- deps: update dependency gen-circleci-orb to v0.2.5(pr [#295])
- deps: update dependency jci-audit to v0.1.25(pr [#296])
- deps: update rust crate serde_json to 1.0.154(pr [#297])
- deps: update rust crate tokio to 1.53.2(pr [#298])
- deps: update rust crate toml_edit to 0.25.17(pr [#299])
- deps: update rustls to 0.23.46(pr [#305])
- deps: lock file maintenance(pr [#301])
- deps: update rust crate pcu-release-assets to 0.1.6(pr [#302])
- deps: update rust crate sha2 to 0.11.1(pr [#303])
- deps: update rust crate tokio to 1.53.3(pr [#304])
- deps: lock file maintenance(pr [#311])
- deps: update rust:1-slim-trixie docker digest to aab4239(pr [#306])
- deps: update dependency gen-circleci-orb to v0.2.6(pr [#307])
- deps: update rust crate pcu-release-assets to 0.1.7(pr [#308])
- deps: update rust crate tokio to 1.54.1(pr [#309])
- deps: update rust crate uuid to 1.29.0(pr [#310])
- deps: lock file maintenance(pr [#312])
- deps: lock file maintenance(pr [#313])
- audit: clear new advisories failing check(pr [#323])
- deps: update dependency toolkit to v8.1.0(pr [#322])
- deps: update rust:1-slim-trixie docker digest to 6f14b2b(pr [#314])
- deps: update dependency gen-circleci-orb to v0.2.7(pr [#315])
- deps: update rust crate clap to 4.6.9(pr [#316])
- deps: update rust crate pcu-release-assets to 0.1.9(pr [#317])
- deps: update rust crate toml_edit to 0.25.20(pr [#318])
- deps: update rust crate uuid to 1.29.3(pr [#319])
- deps: update rust crate anyhow to 1.0.105(pr [#325])
- deps: update rust crate serde_json to v1.0.157 [security](pr [#337])
- deps: update rust:1-slim-trixie docker digest to 391b75c(pr [#329])
- deps: update rust crate clap to 4.6.10(pr [#330])
- deps: update rust crate pcu-release-assets to 0.1.10(pr [#331])
- deps: update rust crate sha2 to 0.11.3(pr [#332])
- deps: update rust crate spdx to 0.13.8(pr [#333])
- deps: update rust crate toml_edit to 0.25.21(pr [#334])
- deps: lock file maintenance(pr [#338])
- deps: lock file maintenance(pr [#343])
- deps: update rust crate console to 0.16.8(pr [#339])
- deps: update rust crate dialoguer to 0.12.1(pr [#340])
- deps: update rust crate serde_json to 1.0.157(pr [#341])
- deps: update rust crate tokio to 1.54.2(pr [#342])
- ci: align min_rust_version default to 1.95(pr [#344])
- deps: lock file maintenance(pr [#352])
- deps: lock file maintenance(pr [#358])
- deps: update dependency gen-circleci-orb to v0.2.8(pr [#355])
- deps: update rust crate toml_edit to 0.25.22(pr [#356])
- deps: update tracing packages(pr [#357])
- deps: update rust:1-slim-trixie docker digest to bdf548b(pr [#360])
- deps: update dependency toolkit to v8.1.3(pr [#361])
- deps: update rust crate tokio to 1.55.0(pr [#362])
- deps: update rust crate uuid to 1.30.0(pr [#363])
- deps: update rust crate pcu-release-assets to 0.1.11(pr [#368])
- deps: update rust:1-slim-trixie docker digest to 80ef3a3(pr [#365])
- deps: update dependency gen-circleci-orb to v0.2.9(pr [#366])
- deps: update rust crate anyhow to 1.0.106(pr [#367])
- deps: update rust crate reqwest to 0.13.6(pr [#369])
- deps: update rust crate serde_json to 1.0.158(pr [#370])
- deps: update rust crate tokio to 1.55.1(pr [#371])
- deps: update rust crate uuid to 1.30.1(pr [#372])

## [0.1.25] - 2026-10-04

### Changed

- ci-adopt the post-merge check and release gate(pr [#285])

### Fixed

- deps: lock file maintenance(pr [#290])
- deps: update rust:1-slim-trixie docker digest to 70d3b1a(pr [#286])
- deps: update dependency gen-circleci-orb to v0.2.4(pr [#291])
- deps: update dependency jci-audit to v0.1.24(pr [#287])
- deps: update rust crate spdx to 0.13.6(pr [#288])
- deps: update rust crate uuid to 1.27.0(pr [#289])
- deps: update dependency toolkit to v8.0.3(pr [#292])

## [0.1.24] - 2026-10-02

### Added

- make wire-ci's scaffold configurable(pr [#276])
- init completes an existing deny.toml(pr [#278])

### Changed

- docs-correct stale-notices claims post-#266(pr [#269])
- docs-bring design docs up to current code state(pr [#270])
- chore-regenerate orb source missed post-merge(pr [#272])
- docs-document wire-ci onboarding, fix stale claims(pr [#273])

### Fixed

- deps: update dependency jci-audit to v0.1.23(pr [#268])
- deps: update dependency gen-circleci-orb to v0.1.28(pr [#271])
- refuse write-mode wire-ci when CI is set(pr [#277])
- deps: update dependency toolkit to v8.0.2(pr [#279])
- deps: update rust crate config to 0.15.27(pr [#280])
- deps: update rust crate pcu-release-assets to 0.1.5(pr [#281])
- deps: update dependency gen-circleci-orb to v0.2.0(pr [#282])
- deps: lock file maintenance(pr [#283])

## [0.1.23] - 2026-09-28

### Added

- diff license set in stale-notices, not text(pr [#267])

### Fixed

- deps: update dependency jci-audit to v0.1.22(pr [#264])
- deps: update rust crate pcu-release-assets to 0.1.4(pr [#265])

## [0.1.22] - 2026-09-28

### Changed

- docs-current-tense comments in check.rs(pr [#260])
- docs-current-tense comments in wire_ci.rs(pr [#261])
- docs-current-tense docs in cli/release/verify(pr [#262])
- docs-current-tense docs in remaining files(pr [#263])

## [0.1.21] - 2026-09-28

### Changed

- docs-add CircleCI and MSRV badges to READMEs(pr [#234])
- refactor-dedupe single-thread-runtime idiom(pr [#242])
- refactor-split wire_ci_at into named phases(pr [#243])
- refactor-dedupe cargo-metadata --no-deps call(pr [#244])
- refactor-dedupe cargo-metadata graph extraction(pr [#245])
- refactor-dedupe JSON-path-walk logic(pr [#246])
- refactor-split verify_with into named phases(pr [#247])
- refactor-split release_with into named phases(pr [#248])

### Fixed

- deps: update dependency jci-audit to v0.1.20(pr [#232])
- deps: update rust:1-slim-trixie docker digest to 4cd8294(pr [#233])

## [0.1.20] - 2026-09-26

### Changed

- revert-drop store_artifacts on record-release(pr [#228])
- chore-remove stale pre-0.1.0 security records(pr [#229])

### Fixed

- deps: update dependency jci-audit to v0.1.19(pr [#227])
- bump MSRV to 1.91, wire msrv_verify gate(pr [#230])

## [0.1.19] - 2026-09-26

### Added

- store_artifacts the release record in CI(pr [#226])

### Fixed

- deps: update dependency jci-audit to v0.1.18(pr [#225])

## [0.1.18] - 2026-09-25

### Added

- add store_artifacts post-step capability to wire-ci(pr [#224])

### Fixed

- deps: update dependency jci-audit to v0.1.17(pr [#223])

## [0.1.17] - 2026-09-25

### Added

- cut release.yml to jci-audit/release_prep(pr [#221])

### Fixed

- deps: update dependency jci-audit to v0.1.16(pr [#219])

## [0.1.16] - 2026-09-25

### Added

- adopt workspace-sourced version params(pr [#218])

### Fixed

- deps: update dependency jci-audit to v0.1.15(pr [#215])
- deps: update dependency gen-circleci-orb to v0.1.26(pr [#216])
- deps: update dependency gen-circleci-orb to v0.1.27(pr [#217])

## [0.1.15] - 2026-09-24

### Added

- per-job file override for wire-ci(pr [#213])

### Fixed

- deps: update dependency jci-audit to v0.1.14(pr [#210])
- deps: update rust crate thiserror to 2.0.21(pr [#214])
- deps: update rust crate pcu-release-assets to 0.1.3(pr [#212])

## [0.1.14] - 2026-09-23

### Added

- wire-ci support for the release workflow(pr [#209])

### Changed

- ci-wire deny-stale-notices into check job (#36 phase 2)(pr [#207])
- docs-refresh 0.2.0 roadmap status(pr [#208])

### Fixed

- deps: update dependency jci-audit to v0.1.13(pr [#206])

## [0.1.13] - 2026-09-22

### Added

- add jci-audit check --deny-stale-notices(pr [#205])

### Fixed

- remove dead [ci].rust_image key(pr [#204])

## [0.1.12] - 2026-09-22

### Added

- severity prefix on CLI messages(pr [#177])
- cut over to post-merge regen (#328)(pr [#189])

### Changed

- docs-correct v0.2.0 roadmap state, add #164(pr [#181])
- chore-add ci-skip marker to release commit(pr [#186])

### Fixed

- deps: update dependency jci-audit to v0.1.11(pr [#173])
- relative paths in CLI messages(pr [#175])
- relativize check's about.toml drift path(pr [#179])
- honour about.toml's dependency-scope flags(pr [#182])
- deps: update rust crate reqwest to 0.13.5(pr [#183])
- deps: update rust:1-slim-trixie docker digest to bce1476(pr [#184])
- deps: lock file maintenance(pr [#187])
- deps: update dependency gen-circleci-orb to v0.1.18(pr [#188])
- deps: update dependency orb-tools to v12.5.0(pr [#193])
- deps: update rust crate clap to 4.6.7(pr [#190])
- deps: update rust crate toml_edit to 0.25.15(pr [#191])
- deps: update rust crate uuid to 1.26.1(pr [#192])
- deps: update dependency gen-circleci-orb to v0.1.19(pr [#194])
- deps: lock file maintenance(pr [#198])
- deps: update pinned containers(pr [#195])
- deps: update dependency gen-circleci-orb to v0.1.22(pr [#196])
- deps: update dependency toolkit to v8(pr [#197])
- pin orb tool versions via cargo_tools(pr [#199])
- deps: update rust crate config to 0.15.26(pr [#201])
- deps: update dependency gen-circleci-orb to v0.1.25(pr [#200])
- deps: lock file maintenance(pr [#203])

## [0.1.11] - 2026-09-08

### Added

- self-referencing jci-audit orb version(pr [#169])
- arbitrary per-job orb parameters(pr [#170])
- adopt and resync existing orb jobs(pr [#172])

### Changed

- ci-dogfood check-ci-wiring on jci-audit itself(pr [#166])

### Fixed

- deps: update dependency jci-audit to v0.1.10(pr [#165])
- deps: lock file maintenance(pr [#168])

## [0.1.10] - 2026-09-07

### Added

- invoke tools via cargo <sub> dispatch(pr [#158])
- per-crate --package for release/verify(pr [#162])
- wire-ci command to wire the orb into a consumer's CI (#101)(pr [#163])

### Changed

- ci-deny duplicates, gate on stale bans.skip(pr [#151])
- docs-schedule #101/#63/#36/#138/#136 for v0.2.0(pr [#156])
- chore-adopt clippy::pedantic (group-warn)(pr [#157])
- test-cover version divergence + dispatch parity(pr [#159])
- test-cover prune dedupe + trim minor test waste(pr [#160])

### Fixed

- deps: update dependency jci-audit to v0.1.9(pr [#154])
- diagnostics.rs recognizes error-severity lints(pr [#155])
- pin tool versions in orb/Dockerfile(pr [#161])

## [0.1.9] - 2026-09-05

### Fixed

- deps: update dependency jci-audit to v0.1.8(pr [#150])
- name duplicates under deny severity(pr [#153])

## [0.1.8] - 2026-09-05

### Changed

- ci-enable deny_unused_licenses gate (closes #31)(pr [#148])

### Fixed

- deps: update dependency jci-audit to v0.1.7(pr [#147])
- recognize unnecessary-skip as stale too(pr [#149])

## [0.1.7] - 2026-09-05

### Fixed

- deps: update dependency jci-audit to v0.1.6(pr [#145])
- check aggregates failures, names licenses(pr [#146])

## [0.1.6] - 2026-09-04

### Added

- report accepted bans.skip exceptions (#49)(pr [#143])
- add --deny-unused-licenses flag(pr [#144])

### Changed

- docs-schedule #62 for v0.2.0(pr [#141])

## [0.1.5] - 2026-09-03

### Fixed

- deps: update dependency jci-audit to v0.1.4(pr [#139])
- reuse one tokio runtime per block_on client(pr [#140])

## [0.1.4] - 2026-09-03

### Changed

- chore-replace redundant method-call closures(pr [#137])

### Fixed

- deps: update dependency jci-audit to v0.1.3(pr [#132])
- accurate reason on the remote verify path(pr [#133])
- make manifest pubkey source opt-in(pr [#134])
- derive about.toml paths from cargo metadata(pr [#135])

## [0.1.3] - 2026-09-02

### Changed

- chore-group subcommand flags under headings(pr [#131])

### Fixed

- deps: update dependency jci-audit to v0.1.2(pr [#128])
- deps: lock file maintenance(pr [#129])
- deps: update dependency gen-circleci-orb to v0.1.10(pr [#130])

## [0.1.2] - 2026-09-01

### Added

- check runs cargo-about resolution too(pr [#122])

### Changed

- docs-confirm #75 phase 2 proven on v0.1.1(pr [#119])
- ci-dogfood jci-audit/check, drop licenses_policy(pr [#123])

### Fixed

- deps: update dependency jci-audit to v0.1.1(pr [#118])
- verify takes owner/repo/tag-prefix(pr [#125])

## [0.1.1] - 2026-08-29

### Added

- self-contained publish-record subcommand(pr [#112])

### Changed

- docs-mark #90 and OpenSSF Silver done in roadmap(pr [#99])
- docs-note 0.1.0 yank, add missing backlog issues(pr [#102])
- refactor-rename release subcommand to release-prep(pr [#104])
- refactor-verify fetches pubkey as a release asset(pr [#105])
- ci-sign and upload the release record (path A)(pr [#117])

### Fixed

- deps: lock file maintenance(pr [#106])
- deps: lock file maintenance(pr [#110])
- deps: update rust:1-slim-trixie docker digest to 17d1ba8(pr [#107])
- deps: update rust crate pcu-release-assets to 0.1.1(pr [#108])
- deps: update dependency jci-audit to v0.1.0(pr [#109])
- RUST_LOG="" no longer silences logging(pr [#113])
- verify's remote fetch works unauthenticated(pr [#114])
- deps: update jerusdp/ci-rust:rolling-6mo docker digest to a0be475(pr [#115])
- deps: update dependency toolkit to v7.4.0(pr [#116])

## [0.1.0] - 2026-08-25

### Added

- BREAKING: stop committing the release record to git(pr [#77])
- verify's no-checkout remote fetch path(pr [#87])

### Changed

- docs-add GOVERNANCE.md and issue/PR templates(pr [#65])
- docs-add SECURITY.md and assurance case(pr [#66])
- docs-add ROADMAP.md, architecture and design docs(pr [#67])
- docs-add RELEASING.md release verification guide(pr [#71])
- docs-add OpenSSF Best Practices evidence sheet(pr [#72])
- ci-enable draft-first GitHub releases(pr [#84])
- docs-add user guides; fix release --version flag bug(pr [#73])
- docs-track bin-only publish refactor in roadmap(pr [#91])
- refactor-publish jci-audit as bin-only(pr [#92])

### Fixed

- deps: update rust:1-slim-trixie docker digest to 8e8cf8f(pr [#68])
- deps: update dependency jci-audit to v0.0.7(pr [#69])
- deps: lock file maintenance(pr [#70])
- give -h a terse summary distinct from --help(pr [#79])
- deps: update jerusdp/ci-rust:rolling-6mo docker digest to 1fd59ba(pr [#81])
- deps: update dependency toolkit to v7.2.0(pr [#82])
- deps: update dependency gen-circleci-orb to v0.1.7(pr [#83])
- wire rsign into orb executor container(pr [#89])
- deps: lock file maintenance(pr [#85])
- deps: update dependency toolkit to v7.3.0(pr [#96])
- deps: update pinned containers(pr [#93])
- deps: update dependency gen-circleci-orb to v0.1.9(pr [#94])
- deps: update rust crate tokio to 1.53.1(pr [#95])
- deps: lock file maintenance(pr [#97])

## [0.0.6] - 2026-08-13

### Added

- derive about.toml license policy from deny.toml(pr [#64])

### Fixed

- schedule sonarcloud scan on main(pr [#61])

## [0.0.5] - 2026-08-12

### Added

- take pcu without its attestation features(pr [#47])
- summarise the tools' warnings in our own output(pr [#48])

### Fixed

- deps: lock file maintenance(pr [#50])
- deps: update dependency toolkit to v7.1.0(pr [#52])
- deps: lock file maintenance(pr [#51])
- deps: update pinned containers(pr [#53])
- deps: update dependency gen-circleci-orb to v0.1.6(pr [#54])
- deps: update dependency jci-audit to v0.0.5(pr [#55])
- deps: update rust crate clap to 4.6.6(pr [#56])
- deps: update rust crate thiserror to 2.0.20(pr [#57])
- deps: update dependency orb-tools to v12.5.0(pr [#58])
- deps: update rust crate pcu to 0.6.31(pr [#60])

## [0.0.4] - 2026-07-31

### Changed

- ci-gate on the licence policy, not on notice text(pr [#46])

### Fixed

- deps: update dependency jci-audit to v0.0.4(pr [#42])
- deps: update rust crate pcu to 0.6.30(pr [#43])
- deps: update rust crate tokio to 1.53.1(pr [#44])
- deps: update rust crate sha2 to 0.11.0(pr [#45])
- let verify reach commits it has not seen yet(pr [#41])

## [0.0.3] - 2026-07-31

### Changed

- docs-record the 0.0.3 attestation gap(pr [#38])

### Fixed

- stage the record relative to the repository(pr [#37])
- make the record commit idempotent(pr [#39])
- pin the attribution for the two vendored-source crates(pr [#40])

## [0.0.2] - 2026-07-30

### Added

- add verify command and record the policy digest(pr [#21])
- digest the dependency set, not the raw lockfile(pr [#23])
- commit and push the release record from the orb(pr [#24])
- record the release before the crate release(pr [#25])
- use the pcu library to commit and push the record(pr [#32])

### Fixed

- record the release with the binary being released(pr [#26])
- hand-roll the record job to escape the orb bootstrap(pr [#27])
- read the calculated version under its real name(pr [#28])
- give the executor a cargo toolchain(pr [#29])
- decode the signing key the way CI stores it(pr [#30])
- give the pcu client the prlog setting it requires(pr [#33])
- accept the pcu stack's licenses in cargo-about(pr [#34])

## [0.0.1] - 2026-07-28

### Added

- scaffold jci-audit workspace (P0)(pr [#1])
- implement sync and init commands (P1)(pr [#3])
- implement check command (P1)(pr [#4])
- generate jci-audit orb with executor tools(pr [#12])
- implement prune stale-ignore detector (P2)(pr [#16])
- implement release gate with locked advisory snapshot (P3)(pr [#17])

### Changed

- docs-add missing PR #1 to PRLOG(pr [#5])
- refactor-invoke tools as standalone binaries(pr [#11])

### Fixed

- deps: lock file maintenance(pr [#9])
- deps: update rust crate clap to 4.6.4(pr [#6])
- deps: update rust crate trycmd to 1.2.1(pr [#7])
- deps: update rust crate toml_edit to 0.25.13(pr [#8])
- deps: update dependency toolkit to v7(pr [#10])
- deps: lock file maintenance(pr [#13])
- deps: update dependency gen-circleci-orb to v0.1.4(pr [#14])
- deps: update dependency orb-tools to v12.4.0(pr [#15])
- set initial version baseline to 0.0.0(pr [#18])
- add binstall signing scaffold for pubkey injection(pr [#19])
- seed the crate CHANGELOG.md(pr [#20])

[#1]: https://github.com/jerus-org/jci-audit/pull/1
[#3]: https://github.com/jerus-org/jci-audit/pull/3
[#4]: https://github.com/jerus-org/jci-audit/pull/4
[#5]: https://github.com/jerus-org/jci-audit/pull/5
[#9]: https://github.com/jerus-org/jci-audit/pull/9
[#6]: https://github.com/jerus-org/jci-audit/pull/6
[#7]: https://github.com/jerus-org/jci-audit/pull/7
[#8]: https://github.com/jerus-org/jci-audit/pull/8
[#10]: https://github.com/jerus-org/jci-audit/pull/10
[#11]: https://github.com/jerus-org/jci-audit/pull/11
[#12]: https://github.com/jerus-org/jci-audit/pull/12
[#13]: https://github.com/jerus-org/jci-audit/pull/13
[#14]: https://github.com/jerus-org/jci-audit/pull/14
[#15]: https://github.com/jerus-org/jci-audit/pull/15
[#16]: https://github.com/jerus-org/jci-audit/pull/16
[#17]: https://github.com/jerus-org/jci-audit/pull/17
[#18]: https://github.com/jerus-org/jci-audit/pull/18
[#19]: https://github.com/jerus-org/jci-audit/pull/19
[#20]: https://github.com/jerus-org/jci-audit/pull/20
[#21]: https://github.com/jerus-org/jci-audit/pull/21
[#23]: https://github.com/jerus-org/jci-audit/pull/23
[#24]: https://github.com/jerus-org/jci-audit/pull/24
[#25]: https://github.com/jerus-org/jci-audit/pull/25
[#26]: https://github.com/jerus-org/jci-audit/pull/26
[#27]: https://github.com/jerus-org/jci-audit/pull/27
[#28]: https://github.com/jerus-org/jci-audit/pull/28
[#29]: https://github.com/jerus-org/jci-audit/pull/29
[#30]: https://github.com/jerus-org/jci-audit/pull/30
[#32]: https://github.com/jerus-org/jci-audit/pull/32
[#33]: https://github.com/jerus-org/jci-audit/pull/33
[#34]: https://github.com/jerus-org/jci-audit/pull/34
[#37]: https://github.com/jerus-org/jci-audit/pull/37
[#38]: https://github.com/jerus-org/jci-audit/pull/38
[#39]: https://github.com/jerus-org/jci-audit/pull/39
[#40]: https://github.com/jerus-org/jci-audit/pull/40
[#42]: https://github.com/jerus-org/jci-audit/pull/42
[#43]: https://github.com/jerus-org/jci-audit/pull/43
[#44]: https://github.com/jerus-org/jci-audit/pull/44
[#45]: https://github.com/jerus-org/jci-audit/pull/45
[#41]: https://github.com/jerus-org/jci-audit/pull/41
[#46]: https://github.com/jerus-org/jci-audit/pull/46
[#47]: https://github.com/jerus-org/jci-audit/pull/47
[#50]: https://github.com/jerus-org/jci-audit/pull/50
[#52]: https://github.com/jerus-org/jci-audit/pull/52
[#51]: https://github.com/jerus-org/jci-audit/pull/51
[#53]: https://github.com/jerus-org/jci-audit/pull/53
[#54]: https://github.com/jerus-org/jci-audit/pull/54
[#55]: https://github.com/jerus-org/jci-audit/pull/55
[#56]: https://github.com/jerus-org/jci-audit/pull/56
[#57]: https://github.com/jerus-org/jci-audit/pull/57
[#58]: https://github.com/jerus-org/jci-audit/pull/58
[#60]: https://github.com/jerus-org/jci-audit/pull/60
[#48]: https://github.com/jerus-org/jci-audit/pull/48
[#61]: https://github.com/jerus-org/jci-audit/pull/61
[#64]: https://github.com/jerus-org/jci-audit/pull/64
[#65]: https://github.com/jerus-org/jci-audit/pull/65
[#66]: https://github.com/jerus-org/jci-audit/pull/66
[#67]: https://github.com/jerus-org/jci-audit/pull/67
[#68]: https://github.com/jerus-org/jci-audit/pull/68
[#69]: https://github.com/jerus-org/jci-audit/pull/69
[#70]: https://github.com/jerus-org/jci-audit/pull/70
[#71]: https://github.com/jerus-org/jci-audit/pull/71
[#72]: https://github.com/jerus-org/jci-audit/pull/72
[#77]: https://github.com/jerus-org/jci-audit/pull/77
[#79]: https://github.com/jerus-org/jci-audit/pull/79
[#81]: https://github.com/jerus-org/jci-audit/pull/81
[#82]: https://github.com/jerus-org/jci-audit/pull/82
[#83]: https://github.com/jerus-org/jci-audit/pull/83
[#84]: https://github.com/jerus-org/jci-audit/pull/84
[#89]: https://github.com/jerus-org/jci-audit/pull/89
[#87]: https://github.com/jerus-org/jci-audit/pull/87
[#85]: https://github.com/jerus-org/jci-audit/pull/85
[#73]: https://github.com/jerus-org/jci-audit/pull/73
[#91]: https://github.com/jerus-org/jci-audit/pull/91
[#96]: https://github.com/jerus-org/jci-audit/pull/96
[#93]: https://github.com/jerus-org/jci-audit/pull/93
[#94]: https://github.com/jerus-org/jci-audit/pull/94
[#95]: https://github.com/jerus-org/jci-audit/pull/95
[#97]: https://github.com/jerus-org/jci-audit/pull/97
[#92]: https://github.com/jerus-org/jci-audit/pull/92
[#99]: https://github.com/jerus-org/jci-audit/pull/99
[#102]: https://github.com/jerus-org/jci-audit/pull/102
[#104]: https://github.com/jerus-org/jci-audit/pull/104
[#106]: https://github.com/jerus-org/jci-audit/pull/106
[#110]: https://github.com/jerus-org/jci-audit/pull/110
[#107]: https://github.com/jerus-org/jci-audit/pull/107
[#108]: https://github.com/jerus-org/jci-audit/pull/108
[#109]: https://github.com/jerus-org/jci-audit/pull/109
[#105]: https://github.com/jerus-org/jci-audit/pull/105
[#112]: https://github.com/jerus-org/jci-audit/pull/112
[#113]: https://github.com/jerus-org/jci-audit/pull/113
[#114]: https://github.com/jerus-org/jci-audit/pull/114
[#115]: https://github.com/jerus-org/jci-audit/pull/115
[#116]: https://github.com/jerus-org/jci-audit/pull/116
[#117]: https://github.com/jerus-org/jci-audit/pull/117
[#118]: https://github.com/jerus-org/jci-audit/pull/118
[#119]: https://github.com/jerus-org/jci-audit/pull/119
[#122]: https://github.com/jerus-org/jci-audit/pull/122
[#123]: https://github.com/jerus-org/jci-audit/pull/123
[#125]: https://github.com/jerus-org/jci-audit/pull/125
[#128]: https://github.com/jerus-org/jci-audit/pull/128
[#129]: https://github.com/jerus-org/jci-audit/pull/129
[#130]: https://github.com/jerus-org/jci-audit/pull/130
[#131]: https://github.com/jerus-org/jci-audit/pull/131
[#132]: https://github.com/jerus-org/jci-audit/pull/132
[#133]: https://github.com/jerus-org/jci-audit/pull/133
[#134]: https://github.com/jerus-org/jci-audit/pull/134
[#135]: https://github.com/jerus-org/jci-audit/pull/135
[#137]: https://github.com/jerus-org/jci-audit/pull/137
[#139]: https://github.com/jerus-org/jci-audit/pull/139
[#140]: https://github.com/jerus-org/jci-audit/pull/140
[#141]: https://github.com/jerus-org/jci-audit/pull/141
[#143]: https://github.com/jerus-org/jci-audit/pull/143
[#144]: https://github.com/jerus-org/jci-audit/pull/144
[#145]: https://github.com/jerus-org/jci-audit/pull/145
[#146]: https://github.com/jerus-org/jci-audit/pull/146
[#147]: https://github.com/jerus-org/jci-audit/pull/147
[#148]: https://github.com/jerus-org/jci-audit/pull/148
[#149]: https://github.com/jerus-org/jci-audit/pull/149
[#150]: https://github.com/jerus-org/jci-audit/pull/150
[#153]: https://github.com/jerus-org/jci-audit/pull/153
[#154]: https://github.com/jerus-org/jci-audit/pull/154
[#151]: https://github.com/jerus-org/jci-audit/pull/151
[#155]: https://github.com/jerus-org/jci-audit/pull/155
[#156]: https://github.com/jerus-org/jci-audit/pull/156
[#157]: https://github.com/jerus-org/jci-audit/pull/157
[#158]: https://github.com/jerus-org/jci-audit/pull/158
[#159]: https://github.com/jerus-org/jci-audit/pull/159
[#160]: https://github.com/jerus-org/jci-audit/pull/160
[#161]: https://github.com/jerus-org/jci-audit/pull/161
[#162]: https://github.com/jerus-org/jci-audit/pull/162
[#163]: https://github.com/jerus-org/jci-audit/pull/163
[#165]: https://github.com/jerus-org/jci-audit/pull/165
[#166]: https://github.com/jerus-org/jci-audit/pull/166
[#169]: https://github.com/jerus-org/jci-audit/pull/169
[#170]: https://github.com/jerus-org/jci-audit/pull/170
[#172]: https://github.com/jerus-org/jci-audit/pull/172
[#168]: https://github.com/jerus-org/jci-audit/pull/168
[#173]: https://github.com/jerus-org/jci-audit/pull/173
[#175]: https://github.com/jerus-org/jci-audit/pull/175
[#177]: https://github.com/jerus-org/jci-audit/pull/177
[#179]: https://github.com/jerus-org/jci-audit/pull/179
[#181]: https://github.com/jerus-org/jci-audit/pull/181
[#182]: https://github.com/jerus-org/jci-audit/pull/182
[#183]: https://github.com/jerus-org/jci-audit/pull/183
[#184]: https://github.com/jerus-org/jci-audit/pull/184
[#186]: https://github.com/jerus-org/jci-audit/pull/186
[#187]: https://github.com/jerus-org/jci-audit/pull/187
[#188]: https://github.com/jerus-org/jci-audit/pull/188
[#189]: https://github.com/jerus-org/jci-audit/pull/189
[#193]: https://github.com/jerus-org/jci-audit/pull/193
[#190]: https://github.com/jerus-org/jci-audit/pull/190
[#191]: https://github.com/jerus-org/jci-audit/pull/191
[#192]: https://github.com/jerus-org/jci-audit/pull/192
[#194]: https://github.com/jerus-org/jci-audit/pull/194
[#198]: https://github.com/jerus-org/jci-audit/pull/198
[#195]: https://github.com/jerus-org/jci-audit/pull/195
[#196]: https://github.com/jerus-org/jci-audit/pull/196
[#197]: https://github.com/jerus-org/jci-audit/pull/197
[#199]: https://github.com/jerus-org/jci-audit/pull/199
[#201]: https://github.com/jerus-org/jci-audit/pull/201
[#200]: https://github.com/jerus-org/jci-audit/pull/200
[#203]: https://github.com/jerus-org/jci-audit/pull/203
[#204]: https://github.com/jerus-org/jci-audit/pull/204
[#205]: https://github.com/jerus-org/jci-audit/pull/205
[#206]: https://github.com/jerus-org/jci-audit/pull/206
[#207]: https://github.com/jerus-org/jci-audit/pull/207
[#209]: https://github.com/jerus-org/jci-audit/pull/209
[#208]: https://github.com/jerus-org/jci-audit/pull/208
[#210]: https://github.com/jerus-org/jci-audit/pull/210
[#213]: https://github.com/jerus-org/jci-audit/pull/213
[#214]: https://github.com/jerus-org/jci-audit/pull/214
[#212]: https://github.com/jerus-org/jci-audit/pull/212
[#215]: https://github.com/jerus-org/jci-audit/pull/215
[#216]: https://github.com/jerus-org/jci-audit/pull/216
[#217]: https://github.com/jerus-org/jci-audit/pull/217
[#218]: https://github.com/jerus-org/jci-audit/pull/218
[#219]: https://github.com/jerus-org/jci-audit/pull/219
[#221]: https://github.com/jerus-org/jci-audit/pull/221
[#223]: https://github.com/jerus-org/jci-audit/pull/223
[#224]: https://github.com/jerus-org/jci-audit/pull/224
[#225]: https://github.com/jerus-org/jci-audit/pull/225
[#226]: https://github.com/jerus-org/jci-audit/pull/226
[#227]: https://github.com/jerus-org/jci-audit/pull/227
[#228]: https://github.com/jerus-org/jci-audit/pull/228
[#229]: https://github.com/jerus-org/jci-audit/pull/229
[#230]: https://github.com/jerus-org/jci-audit/pull/230
[#232]: https://github.com/jerus-org/jci-audit/pull/232
[#233]: https://github.com/jerus-org/jci-audit/pull/233
[#234]: https://github.com/jerus-org/jci-audit/pull/234
[#242]: https://github.com/jerus-org/jci-audit/pull/242
[#243]: https://github.com/jerus-org/jci-audit/pull/243
[#244]: https://github.com/jerus-org/jci-audit/pull/244
[#245]: https://github.com/jerus-org/jci-audit/pull/245
[#246]: https://github.com/jerus-org/jci-audit/pull/246
[#247]: https://github.com/jerus-org/jci-audit/pull/247
[#248]: https://github.com/jerus-org/jci-audit/pull/248
[#260]: https://github.com/jerus-org/jci-audit/pull/260
[#261]: https://github.com/jerus-org/jci-audit/pull/261
[#262]: https://github.com/jerus-org/jci-audit/pull/262
[#263]: https://github.com/jerus-org/jci-audit/pull/263
[#264]: https://github.com/jerus-org/jci-audit/pull/264
[#265]: https://github.com/jerus-org/jci-audit/pull/265
[#267]: https://github.com/jerus-org/jci-audit/pull/267
[#268]: https://github.com/jerus-org/jci-audit/pull/268
[#269]: https://github.com/jerus-org/jci-audit/pull/269
[#270]: https://github.com/jerus-org/jci-audit/pull/270
[#271]: https://github.com/jerus-org/jci-audit/pull/271
[#272]: https://github.com/jerus-org/jci-audit/pull/272
[#273]: https://github.com/jerus-org/jci-audit/pull/273
[#276]: https://github.com/jerus-org/jci-audit/pull/276
[#277]: https://github.com/jerus-org/jci-audit/pull/277
[#278]: https://github.com/jerus-org/jci-audit/pull/278
[#279]: https://github.com/jerus-org/jci-audit/pull/279
[#280]: https://github.com/jerus-org/jci-audit/pull/280
[#281]: https://github.com/jerus-org/jci-audit/pull/281
[#282]: https://github.com/jerus-org/jci-audit/pull/282
[#283]: https://github.com/jerus-org/jci-audit/pull/283
[#285]: https://github.com/jerus-org/jci-audit/pull/285
[#290]: https://github.com/jerus-org/jci-audit/pull/290
[#286]: https://github.com/jerus-org/jci-audit/pull/286
[#291]: https://github.com/jerus-org/jci-audit/pull/291
[#287]: https://github.com/jerus-org/jci-audit/pull/287
[#288]: https://github.com/jerus-org/jci-audit/pull/288
[#289]: https://github.com/jerus-org/jci-audit/pull/289
[#292]: https://github.com/jerus-org/jci-audit/pull/292
[#293]: https://github.com/jerus-org/jci-audit/pull/293
[#300]: https://github.com/jerus-org/jci-audit/pull/300
[#294]: https://github.com/jerus-org/jci-audit/pull/294
[#295]: https://github.com/jerus-org/jci-audit/pull/295
[#296]: https://github.com/jerus-org/jci-audit/pull/296
[#297]: https://github.com/jerus-org/jci-audit/pull/297
[#298]: https://github.com/jerus-org/jci-audit/pull/298
[#299]: https://github.com/jerus-org/jci-audit/pull/299
[#305]: https://github.com/jerus-org/jci-audit/pull/305
[#301]: https://github.com/jerus-org/jci-audit/pull/301
[#302]: https://github.com/jerus-org/jci-audit/pull/302
[#303]: https://github.com/jerus-org/jci-audit/pull/303
[#304]: https://github.com/jerus-org/jci-audit/pull/304
[#311]: https://github.com/jerus-org/jci-audit/pull/311
[#306]: https://github.com/jerus-org/jci-audit/pull/306
[#307]: https://github.com/jerus-org/jci-audit/pull/307
[#308]: https://github.com/jerus-org/jci-audit/pull/308
[#309]: https://github.com/jerus-org/jci-audit/pull/309
[#310]: https://github.com/jerus-org/jci-audit/pull/310
[#312]: https://github.com/jerus-org/jci-audit/pull/312
[#313]: https://github.com/jerus-org/jci-audit/pull/313
[#323]: https://github.com/jerus-org/jci-audit/pull/323
[#324]: https://github.com/jerus-org/jci-audit/pull/324
[#322]: https://github.com/jerus-org/jci-audit/pull/322
[#314]: https://github.com/jerus-org/jci-audit/pull/314
[#315]: https://github.com/jerus-org/jci-audit/pull/315
[#316]: https://github.com/jerus-org/jci-audit/pull/316
[#317]: https://github.com/jerus-org/jci-audit/pull/317
[#318]: https://github.com/jerus-org/jci-audit/pull/318
[#326]: https://github.com/jerus-org/jci-audit/pull/326
[#327]: https://github.com/jerus-org/jci-audit/pull/327
[#328]: https://github.com/jerus-org/jci-audit/pull/328
[#335]: https://github.com/jerus-org/jci-audit/pull/335
[#336]: https://github.com/jerus-org/jci-audit/pull/336
[#319]: https://github.com/jerus-org/jci-audit/pull/319
[#325]: https://github.com/jerus-org/jci-audit/pull/325
[#337]: https://github.com/jerus-org/jci-audit/pull/337
[#329]: https://github.com/jerus-org/jci-audit/pull/329
[#330]: https://github.com/jerus-org/jci-audit/pull/330
[#331]: https://github.com/jerus-org/jci-audit/pull/331
[#332]: https://github.com/jerus-org/jci-audit/pull/332
[#333]: https://github.com/jerus-org/jci-audit/pull/333
[#334]: https://github.com/jerus-org/jci-audit/pull/334
[#338]: https://github.com/jerus-org/jci-audit/pull/338
[#343]: https://github.com/jerus-org/jci-audit/pull/343
[#339]: https://github.com/jerus-org/jci-audit/pull/339
[#340]: https://github.com/jerus-org/jci-audit/pull/340
[#341]: https://github.com/jerus-org/jci-audit/pull/341
[#342]: https://github.com/jerus-org/jci-audit/pull/342
[#344]: https://github.com/jerus-org/jci-audit/pull/344
[#346]: https://github.com/jerus-org/jci-audit/pull/346
[#348]: https://github.com/jerus-org/jci-audit/pull/348
[#349]: https://github.com/jerus-org/jci-audit/pull/349
[#350]: https://github.com/jerus-org/jci-audit/pull/350
[#353]: https://github.com/jerus-org/jci-audit/pull/353
[#352]: https://github.com/jerus-org/jci-audit/pull/352
[#358]: https://github.com/jerus-org/jci-audit/pull/358
[#355]: https://github.com/jerus-org/jci-audit/pull/355
[#356]: https://github.com/jerus-org/jci-audit/pull/356
[#357]: https://github.com/jerus-org/jci-audit/pull/357
[#360]: https://github.com/jerus-org/jci-audit/pull/360
[#361]: https://github.com/jerus-org/jci-audit/pull/361
[#362]: https://github.com/jerus-org/jci-audit/pull/362
[#363]: https://github.com/jerus-org/jci-audit/pull/363
[#368]: https://github.com/jerus-org/jci-audit/pull/368
[#365]: https://github.com/jerus-org/jci-audit/pull/365
[#366]: https://github.com/jerus-org/jci-audit/pull/366
[#367]: https://github.com/jerus-org/jci-audit/pull/367
[#369]: https://github.com/jerus-org/jci-audit/pull/369
[#370]: https://github.com/jerus-org/jci-audit/pull/370
[#371]: https://github.com/jerus-org/jci-audit/pull/371
[#372]: https://github.com/jerus-org/jci-audit/pull/372
[Unreleased]: https://github.com/jerus-org/jci-audit/compare/v0.1.25...HEAD
[0.1.25]: https://github.com/jerus-org/jci-audit/compare/v0.1.24...v0.1.25
[0.1.24]: https://github.com/jerus-org/jci-audit/compare/v0.1.23...v0.1.24
[0.1.23]: https://github.com/jerus-org/jci-audit/compare/v0.1.22...v0.1.23
[0.1.22]: https://github.com/jerus-org/jci-audit/compare/v0.1.21...v0.1.22
[0.1.21]: https://github.com/jerus-org/jci-audit/compare/v0.1.20...v0.1.21
[0.1.20]: https://github.com/jerus-org/jci-audit/compare/v0.1.19...v0.1.20
[0.1.19]: https://github.com/jerus-org/jci-audit/compare/v0.1.18...v0.1.19
[0.1.18]: https://github.com/jerus-org/jci-audit/compare/v0.1.17...v0.1.18
[0.1.17]: https://github.com/jerus-org/jci-audit/compare/v0.1.16...v0.1.17
[0.1.16]: https://github.com/jerus-org/jci-audit/compare/v0.1.15...v0.1.16
[0.1.15]: https://github.com/jerus-org/jci-audit/compare/v0.1.14...v0.1.15
[0.1.14]: https://github.com/jerus-org/jci-audit/compare/v0.1.13...v0.1.14
[0.1.13]: https://github.com/jerus-org/jci-audit/compare/v0.1.12...v0.1.13
[0.1.12]: https://github.com/jerus-org/jci-audit/compare/v0.1.11...v0.1.12
[0.1.11]: https://github.com/jerus-org/jci-audit/compare/v0.1.10...v0.1.11
[0.1.10]: https://github.com/jerus-org/jci-audit/compare/v0.1.9...v0.1.10
[0.1.9]: https://github.com/jerus-org/jci-audit/compare/v0.1.8...v0.1.9
[0.1.8]: https://github.com/jerus-org/jci-audit/compare/v0.1.7...v0.1.8
[0.1.7]: https://github.com/jerus-org/jci-audit/compare/v0.1.6...v0.1.7
[0.1.6]: https://github.com/jerus-org/jci-audit/compare/v0.1.5...v0.1.6
[0.1.5]: https://github.com/jerus-org/jci-audit/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/jerus-org/jci-audit/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/jerus-org/jci-audit/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/jerus-org/jci-audit/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/jerus-org/jci-audit/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/jerus-org/jci-audit/compare/v0.0.6...v0.1.0
[0.0.6]: https://github.com/jerus-org/jci-audit/compare/v0.0.5...v0.0.6
[0.0.5]: https://github.com/jerus-org/jci-audit/compare/v0.0.4...v0.0.5
[0.0.4]: https://github.com/jerus-org/jci-audit/compare/v0.0.3...v0.0.4
[0.0.3]: https://github.com/jerus-org/jci-audit/compare/v0.0.2...v0.0.3
[0.0.2]: https://github.com/jerus-org/jci-audit/compare/v0.0.1...v0.0.2
[0.0.1]: https://github.com/jerus-org/jci-audit/releases/tag/v0.0.1
