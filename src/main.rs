use std::path::{Path, PathBuf};
use std::process;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
use colored::Colorize;

use driftwatch::checks::{self, DoctorOptions};
use driftwatch::db::overlay::ExternalDb;
use driftwatch::reporter::{FailOn, OutputFormat};
use driftwatch::scanner::ScanOptions;
use driftwatch::{db, fixer, reporter, scanner};

// ── CLI definition ────────────────────────────────────────────────────────────

/// Driftwatch — Stellar/Soroban SDK drift scanner.
///
/// Scans Cargo.toml files for outdated or vulnerable Stellar SDK versions,
/// surfaces CVEs, and optionally applies patch-level fixes in place.
#[derive(Parser)]
#[command(
    name = "driftwatch",
    version,
    about = "Stellar/Soroban SDK drift scanner",
    long_about = "Scans a Rust workspace for outdated or vulnerable Stellar/Soroban SDK \
                  versions. Surfaces CVEs, end-of-life crates, and security-only support \
                  status. Optionally applies safe patch-level upgrades in place.",
    propagate_version = true
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Copy, Clone, ValueEnum)]
enum FormatArg {
    Text,
    Json,
    Sarif,
}

impl From<FormatArg> for OutputFormat {
    fn from(value: FormatArg) -> Self {
        match value {
            FormatArg::Text => Self::Text,
            FormatArg::Json => Self::Json,
            FormatArg::Sarif => Self::Sarif,
        }
    }
}

#[derive(Copy, Clone, ValueEnum)]
enum FailOnArg {
    Any,
    Eol,
    Cve,
}

impl From<FailOnArg> for FailOn {
    fn from(value: FailOnArg) -> Self {
        match value {
            FailOnArg::Any => Self::Any,
            FailOnArg::Eol => Self::Eol,
            FailOnArg::Cve => Self::Cve,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a workspace for SDK drift and known vulnerabilities.
    ///
    /// Exits with code 0 if clean, 1 if CVEs found, 2 if EOL/security-only found.
    /// Use --format json or --format sarif for CI integration.
    Scan {
        /// Path to scan (defaults to current directory).
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Output format: text, json, or sarif.
        #[arg(long, value_enum, default_value_t = FormatArg::Text)]
        format: FormatArg,

        /// Output findings as JSON (shorthand for --format json).
        #[arg(long, short)]
        json: bool,

        /// Minimum severity that causes a non-zero exit code.
        #[arg(long, value_enum, default_value_t = FailOnArg::Any)]
        fail_on: FailOnArg,

        /// Directory names to exclude from scanning (repeatable).
        #[arg(long)]
        exclude: Vec<String>,

        /// Ignore Cargo.lock and evaluate raw Cargo.toml version requirements.
        #[arg(long)]
        no_lockfile: bool,

        /// Exit 0 even if issues are found (useful when scan is informational only).
        #[arg(long)]
        no_exit_code: bool,

        /// Path to an external JSON database overlay (or set DRIFTWATCH_DB).
        #[arg(long)]
        db: Option<PathBuf>,
    },

    /// Run full Stellar-native diagnostics: SDK drift, workspace skew,
    /// CLI/toolchain alignment, release profile hygiene, and JS/TS SDKs.
    Doctor {
        /// Path to scan (defaults to current directory).
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Output format: text, json, or sarif.
        #[arg(long, value_enum, default_value_t = FormatArg::Text)]
        format: FormatArg,

        /// Output findings as JSON (shorthand for --format json).
        #[arg(long, short)]
        json: bool,

        /// Minimum severity that causes a non-zero exit code.
        #[arg(long, value_enum, default_value_t = FailOnArg::Any)]
        fail_on: FailOnArg,

        /// Directory names to exclude from scanning (repeatable).
        #[arg(long)]
        exclude: Vec<String>,

        /// Ignore Cargo.lock and evaluate raw Cargo.toml version requirements.
        #[arg(long)]
        no_lockfile: bool,

        /// Skip checking the locally installed `stellar` / `soroban` CLI version.
        #[arg(long)]
        no_cli_check: bool,

        /// Path to an external JSON database overlay (or set DRIFTWATCH_DB).
        #[arg(long)]
        db: Option<PathBuf>,

        /// Exit 0 even if issues are found.
        #[arg(long)]
        no_exit_code: bool,
    },

    /// Apply patch-level fixes for known CVEs and/or `[profile.release]` hygiene.
    ///
    /// By default applies patch-level CVE upgrades within the same major version.
    /// Pass `--hygiene` to fix `[profile.release]` Soroban settings, or `--all` for both.
    Fix {
        /// Path to fix (defaults to current directory).
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Show what would be changed without writing files.
        #[arg(long, short = 'n')]
        dry_run: bool,

        /// Apply `[profile.release]` Soroban security & WASM hygiene fixes.
        #[arg(long)]
        hygiene: bool,

        /// Apply both SDK patch upgrades and `[profile.release]` hygiene fixes.
        #[arg(long)]
        all: bool,
    },

    /// Manage or export the Driftwatch SDK/CVE database.
    Db {
        #[command(subcommand)]
        action: DbCommands,
    },

    /// Start a Model Context Protocol (MCP) JSON-RPC 2.0 server over stdio.
    Mcp,

    /// Show the built-in version matrix and known CVEs.
    Matrix,

    /// Show all CVEs tracked by this version of Driftwatch.
    Cves,
}

#[derive(Subcommand)]
enum DbCommands {
    /// Export the built-in version matrix and CVE database as JSON.
    Export,
}

// ── Entry point ───────────────────────────────────────────────────────────────

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            path,
            format,
            json,
            fail_on,
            exclude,
            no_lockfile,
            no_exit_code,
            db,
        } => {
            let effective_format = if json {
                OutputFormat::Json
            } else {
                format.into()
            };
            let options = ScanOptions {
                exclude,
                ignore_lockfile: no_lockfile,
                db_path: db,
            };
            cmd_scan(
                &path,
                effective_format,
                fail_on.into(),
                &options,
                no_exit_code,
            )?;
        }
        Commands::Doctor {
            path,
            format,
            json,
            fail_on,
            exclude,
            no_lockfile,
            no_cli_check,
            db,
            no_exit_code,
        } => {
            let effective_format = if json {
                OutputFormat::Json
            } else {
                format.into()
            };
            let options = DoctorOptions {
                exclude,
                ignore_lockfile: no_lockfile,
                check_local_cli: !no_cli_check,
                cli_version_override: None,
                db_path: db,
            };
            cmd_doctor(
                &path,
                effective_format,
                fail_on.into(),
                &options,
                no_exit_code,
            )?;
        }
        Commands::Fix {
            path,
            dry_run,
            hygiene,
            all,
        } => {
            cmd_fix(&path, dry_run, hygiene, all)?;
        }
        Commands::Db { action } => match action {
            DbCommands::Export => {
                let db = ExternalDb::builtin();
                println!("{}", serde_json::to_string_pretty(&db)?);
            }
        },
        Commands::Mcp => {
            driftwatch::mcp::run_stdio_server()?;
        }
        Commands::Matrix => {
            cmd_matrix();
        }
        Commands::Cves => {
            cmd_cves();
        }
    }

    Ok(())
}

// ── Command implementations ───────────────────────────────────────────────────

fn cmd_scan(
    path: &Path,
    format: OutputFormat,
    fail_on: FailOn,
    options: &ScanOptions,
    no_exit_code: bool,
) -> Result<()> {
    if format == OutputFormat::Text {
        println!("{}", format!("Scanning {}…", path.display()).dimmed());
    }

    let findings = scanner::scan_with_options(path, options)?;
    reporter::print_report_with_format(&findings, format);

    if !no_exit_code {
        let code = reporter::exit_code_for_policy(&findings, fail_on);
        if code != 0 {
            process::exit(code);
        }
    }

    Ok(())
}

fn cmd_doctor(
    path: &Path,
    format: OutputFormat,
    fail_on: FailOn,
    options: &DoctorOptions,
    no_exit_code: bool,
) -> Result<()> {
    if format == OutputFormat::Text {
        println!(
            "{}",
            format!("Running Stellar doctor on {}…", path.display()).dimmed()
        );
    }

    let report = checks::run_doctor(path, options)?;
    reporter::print_doctor_report(&report, format);

    if !no_exit_code {
        let code = reporter::doctor_exit_code(&report, fail_on);
        if code != 0 {
            process::exit(code);
        }
    }

    Ok(())
}

fn cmd_fix(path: &Path, dry_run: bool, hygiene: bool, all: bool) -> Result<()> {
    let apply_sdk = !hygiene || all;
    let apply_hygiene = hygiene || all;

    println!("{}", format!("Scanning {}…", path.display()).dimmed());
    if dry_run {
        println!(
            "{}",
            "  Running in dry-run mode — no files will be modified.\n".dimmed()
        );
    }

    let mut did_anything = false;

    if apply_sdk {
        let findings = scanner::scan(path)?;
        let actionable: Vec<_> = findings
            .iter()
            .filter(|f| f.recommended_version.is_some())
            .collect();

        if !actionable.is_empty() {
            did_anything = true;
            println!(
                "  {} SDK finding(s) with available fixes.",
                actionable.len().to_string().yellow().bold()
            );
            let summary = fixer::apply_fixes_detailed(&findings, dry_run)?;
            if !dry_run {
                if summary.files_modified > 0 {
                    println!(
                        "{}",
                        format!(
                            "✓ Fixed {} dependency(s) across {} file(s). Run `cargo build` to verify.",
                            summary.deps_fixed, summary.files_modified
                        )
                        .green()
                    );
                }
                if summary.deps_skipped_major > 0 {
                    println!(
                        "{}",
                        format!(
                            "  {} major-version upgrade(s) skipped — apply manually.",
                            summary.deps_skipped_major
                        )
                        .dimmed()
                    );
                }
                for crate_name in &summary.lockfile_crates_to_update {
                    println!(
                        "  {} Run `{}` to refresh Cargo.lock.",
                        "→".cyan(),
                        format!("cargo update -p {crate_name}").cyan().bold()
                    );
                }
            }
        }
    }

    if apply_hygiene {
        let profile_diags = checks::profile::check_workspace_profiles(path, &[])?;
        let hygiene_summary = fixer::apply_profile_hygiene_fixes(&profile_diags, dry_run)?;
        if hygiene_summary.files_modified > 0 {
            did_anything = true;
            if !dry_run {
                println!(
                    "{}",
                    format!(
                        "✓ Updated `[profile.release]` ({} key(s)) across {} file(s).",
                        hygiene_summary.keys_added, hygiene_summary.files_modified
                    )
                    .green()
                );
            }
        }
    }

    if !did_anything {
        println!("{}", "✓ Nothing to fix.".green());
    }

    Ok(())
}

fn cmd_matrix() {
    use db::versions::{SupportStatus, SDK_MATRIX};

    println!();
    println!("{}", "Driftwatch — Stellar SDK Version Matrix".bold());
    println!("{}", "─".repeat(70));
    println!(
        "  {:20} {:6} {:10} {:12} {:8}  {}",
        "crate".dimmed(),
        "major".dimmed(),
        "status".dimmed(),
        "protocol".dimmed(),
        "cli".dimmed(),
        "min safe patch".dimmed()
    );
    println!("{}", "─".repeat(70));

    for entry in SDK_MATRIX {
        let status_colored = match entry.status {
            SupportStatus::Current => format!("{:10}", "current").green().bold(),
            SupportStatus::SecurityOnly => format!("{:10}", "sec-only").yellow().bold(),
            SupportStatus::EndOfLife => format!("{:10}", "eol").red().bold(),
        };

        let cli = entry
            .paired_cli_major
            .map(|v| format!("v{v}"))
            .unwrap_or_else(|| "—".into());

        let min_safe = entry.min_safe_patch.unwrap_or("—");
        let proto_label = match db::versions::protocol_codename(entry.protocol) {
            Some(name) => format!("proto-{} ({name})", entry.protocol),
            None => format!("proto-{}", entry.protocol),
        };

        println!(
            "  {:20} {:6} {} {:<18} {:8}  {}",
            entry.crate_name,
            format!("v{}", entry.major),
            status_colored,
            proto_label,
            cli,
            min_safe
        );
    }

    println!();
    println!("{}", "Driftwatch — JS/TS SDK Matrix".bold());
    println!("{}", "─".repeat(70));
    println!(
        "  {:24} {:6} {:10} {}",
        "package".dimmed(),
        "major".dimmed(),
        "status".dimmed(),
        "protocol".dimmed()
    );
    println!("{}", "─".repeat(70));
    for entry in db::versions::JS_SDK_MATRIX {
        let status_colored = match entry.status {
            SupportStatus::Current => format!("{:10}", "current").green().bold(),
            SupportStatus::SecurityOnly => format!("{:10}", "sec-only").yellow().bold(),
            SupportStatus::EndOfLife => format!("{:10}", "eol").red().bold(),
        };
        println!(
            "  {:24} {:6} {} proto-{}",
            entry.package_name,
            format!("v{}", entry.major),
            status_colored,
            entry.protocol
        );
    }

    println!();
    println!(
        "  Source: {}",
        "https://github.com/stellar/rs-soroban-sdk/releases".dimmed()
    );
    println!();
}

fn cmd_cves() {
    use db::cves::CVE_DATABASE;

    println!();
    println!("{}", "Driftwatch — Tracked CVEs".bold());
    println!("{}", "─".repeat(70));

    if CVE_DATABASE.is_empty() {
        println!("  No CVEs tracked in this version.");
        return;
    }

    for cve in CVE_DATABASE {
        println!();
        println!(
            "  {} [{}]",
            cve.id.red().bold(),
            cve.severity.label().yellow()
        );
        println!("  crate:    {}", cve.crate_name.bold());
        let ranges = cve
            .affected_ranges
            .iter()
            .map(|r| r.range)
            .collect::<Vec<_>>()
            .join(", ");
        println!("  affected: {}", ranges);
        println!("  fixed in: {}", cve.fixed_in.green());
        println!("  {}", cve.description);
        println!("  {}", cve.advisory_url.dimmed());
    }
    println!();
}
