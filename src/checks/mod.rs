//! Stellar-native checks engine (`driftwatch doctor`).
//!
//! Goes beyond generic Rust CVE scanning to detect Soroban-specific security
//! hygiene issues, workspace SDK skew, local/CI `stellar-cli` and
//! `rust-toolchain.toml` drift, and JS/TS frontend SDK issues.

pub mod frontend;
pub mod profile;
pub mod skew;
pub mod toolchain;

use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::Serialize;

use crate::config::DriftwatchConfig;
use crate::scanner::{self, Finding, ScanOptions};

/// Severity of a `CheckDiagnostic`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckSeverity {
    Error,
    Warning,
    Note,
}

impl CheckSeverity {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Error => "ERROR",
            Self::Warning => "WARN",
            Self::Note => "NOTE",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
            Self::Note => "note",
        }
    }
}

/// High-level category of a Stellar-native diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckCategory {
    SecurityHygiene,
    WorkspaceSkew,
    ToolchainAlignment,
    FrontendSdk,
}

impl CheckCategory {
    pub fn label(&self) -> &'static str {
        match self {
            Self::SecurityHygiene => "security-hygiene",
            Self::WorkspaceSkew => "workspace-skew",
            Self::ToolchainAlignment => "toolchain-alignment",
            Self::FrontendSdk => "frontend-sdk",
        }
    }
}

/// A single diagnostic emitted by `driftwatch doctor`.
#[derive(Debug, Clone, Serialize)]
pub struct CheckDiagnostic {
    pub rule_id: String,
    pub category: CheckCategory,
    pub severity: CheckSeverity,
    pub path: PathBuf,
    pub title: String,
    pub message: String,
    pub remediation: String,
    pub fixable: bool,
}

/// Options controlling `driftwatch doctor`.
#[derive(Debug, Clone)]
pub struct DoctorOptions {
    pub exclude: Vec<String>,
    pub ignore_lockfile: bool,
    pub check_local_cli: bool,
    /// Optional override for `stellar --version` output (used in tests).
    pub cli_version_override: Option<String>,
    /// Optional path to an external JSON database overlay.
    pub db_path: Option<PathBuf>,
}

impl Default for DoctorOptions {
    fn default() -> Self {
        Self {
            exclude: Vec::new(),
            ignore_lockfile: false,
            check_local_cli: true,
            cli_version_override: None,
            db_path: None,
        }
    }
}

/// Combined output of `driftwatch doctor`: SDK version findings + Stellar-native diagnostics.
#[derive(Debug)]
pub struct DoctorReport {
    pub sdk_findings: Vec<Finding>,
    pub diagnostics: Vec<CheckDiagnostic>,
}

impl DoctorReport {
    pub fn is_clean(&self) -> bool {
        self.sdk_findings.is_empty() && self.diagnostics.is_empty()
    }
}

/// Run the full Stellar-native doctor suite on `root`.
pub fn run_doctor(root: &Path, options: &DoctorOptions) -> Result<DoctorReport> {
    let config = DriftwatchConfig::load_from_root(root)?;
    let mut effective_options = options.clone();
    effective_options
        .exclude
        .extend(config.exclude.iter().cloned());

    let scan_opts = ScanOptions {
        exclude: effective_options.exclude.clone(),
        ignore_lockfile: effective_options.ignore_lockfile,
        db_path: effective_options.db_path.clone(),
    };

    let sdk_findings = scanner::scan_with_options(root, &scan_opts)?;

    let mut diagnostics = Vec::new();
    diagnostics.extend(profile::check_workspace_profiles(
        root,
        &effective_options.exclude,
    )?);
    diagnostics.extend(skew::check_workspace_skew(
        root,
        &effective_options.exclude,
        effective_options.ignore_lockfile,
    )?);
    diagnostics.extend(toolchain::check_toolchain_alignment(
        root,
        &effective_options,
    )?);
    diagnostics.extend(frontend::check_frontend_sdks(
        root,
        &effective_options.exclude,
    )?);

    if !config.ignore_rules.is_empty() {
        diagnostics.retain(|d| !config.ignore_rules.iter().any(|r| r == &d.rule_id));
    }

    diagnostics.sort_by(|a, b| {
        a.severity
            .cmp(&b.severity)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.path.cmp(&b.path))
    });

    Ok(DoctorReport {
        sdk_findings,
        diagnostics,
    })
}
