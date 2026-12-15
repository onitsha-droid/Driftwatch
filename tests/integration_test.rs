//! Integration tests — run the full scan pipeline against realistic fixture workspaces.
//!
//! Each fixture lives under tests/fixtures/ and represents a realistic
//! Stellar multi-contract workspace layout.

use std::path::Path;
use driftwatch::scanner;
use driftwatch::db::versions::VersionIssue;

fn fixtures() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures"))
}

// ── clean-workspace ───────────────────────────────────────────────────────────
//
// A workspace with a single vault contract using soroban-sdk 30.0.0.
// Expected: zero findings.

#[test]
fn clean_workspace_produces_no_findings() {
    let path = fixtures().join("clean-workspace");
    let findings = scanner::scan(&path).expect("scan must succeed");
    assert!(
        findings.is_empty(),
        "clean workspace (soroban-sdk 30.0.0) should have no findings; got: {:?}",
        findings.iter().map(|f| (&f.crate_name, &f.current_version)).collect::<Vec<_>>()
    );
}

// ── vulnerable-workspace ──────────────────────────────────────────────────────
//
// A workspace with two contracts:
//   - token: inherits soroban-sdk 22.0.5 from [workspace.dependencies] — CVE affected
//   - swap:  pins soroban-sdk 20.0.0 directly — EOL
//
// The workspace root also pins 22.0.5 in [workspace.dependencies].
//
// Expected findings:
//   - soroban-sdk 22.0.5 — KnownVulnerable (CVE-2026-32322)
//   - soroban-sdk 20.0.0 — EndOfLife

#[test]
fn vulnerable_workspace_finds_cve_and_eol() {
    let path = fixtures().join("vulnerable-workspace");
    let findings = scanner::scan(&path).expect("scan must succeed");

    assert!(
        !findings.is_empty(),
        "vulnerable workspace must have findings"
    );

    // At least one CVE finding
    let cve_findings: Vec<_> = findings
        .iter()
        .filter(|f| matches!(f.issue, VersionIssue::KnownVulnerable { .. }))
        .collect();
    assert!(
        !cve_findings.is_empty(),
        "must detect CVE-affected soroban-sdk 22.0.5"
    );
    assert_eq!(
        cve_findings[0].crate_name, "soroban-sdk",
        "CVE finding must be for soroban-sdk"
    );
    assert!(
        cve_findings[0].cves.iter().any(|c| c.id == "CVE-2026-32322"),
        "CVE-2026-32322 must be in the CVE list"
    );

    // At least one EOL finding
    let eol_findings: Vec<_> = findings
        .iter()
        .filter(|f| matches!(f.issue, VersionIssue::EndOfLife))
        .collect();
    assert!(
        !eol_findings.is_empty(),
        "must detect EOL soroban-sdk 20.0.0"
    );

    // CVE findings come before EOL in sorted output
    let first_cve_pos = findings.iter().position(|f| {
        matches!(f.issue, VersionIssue::KnownVulnerable { .. })
    });
    let first_eol_pos = findings.iter().position(|f| {
        matches!(f.issue, VersionIssue::EndOfLife)
    });
    assert!(
        first_cve_pos < first_eol_pos,
        "CVE findings must be sorted before EOL findings"
    );
}

#[test]
fn vulnerable_workspace_cve_has_recommended_version() {
    let path = fixtures().join("vulnerable-workspace");
    let findings = scanner::scan(&path).expect("scan must succeed");

    let cve_finding = findings
        .iter()
        .find(|f| matches!(f.issue, VersionIssue::KnownVulnerable { .. }))
        .expect("must find at least one CVE finding");

    assert!(
        cve_finding.recommended_version.is_some(),
        "CVE finding must have a recommended version"
    );
    assert_eq!(
        cve_finding.recommended_version.as_deref(),
        Some("22.0.11"),
        "recommended version for CVE-2026-32322 must be 22.0.11"
    );
}

// ── workspace-ref ─────────────────────────────────────────────────────────────
//
// Root workspace.dependencies pins soroban-sdk 22.0.11 (min safe patch).
// Member contract uses { workspace = true } — no version at the member level.
//
// Expected: one finding — security-only (22.x is on the security track),
// but NOT KnownVulnerable because 22.0.11 is the fix.

#[test]
fn workspace_ref_at_min_safe_patch_is_security_only_not_cve() {
    let path = fixtures().join("workspace-ref");
    let findings = scanner::scan(&path).expect("scan must succeed");

    // Should have exactly one finding (the workspace root's 22.0.11 dep)
    // and it must be SecurityOnly, not KnownVulnerable
    let cve_findings: Vec<_> = findings
        .iter()
        .filter(|f| matches!(f.issue, VersionIssue::KnownVulnerable { .. }))
        .collect();
    assert!(
        cve_findings.is_empty(),
        "22.0.11 is the fix — no CVE findings expected"
    );

    let sec_findings: Vec<_> = findings
        .iter()
        .filter(|f| matches!(f.issue, VersionIssue::SecurityOnly))
        .collect();
    assert!(
        !sec_findings.is_empty(),
        "22.0.11 is security-only track — should report SecurityOnly"
    );
}

// ── Fixer integration ─────────────────────────────────────────────────────────

#[test]
fn fixer_upgrades_cve_dep_in_vulnerable_workspace() {
    use std::fs;
    use tempfile::TempDir;

    // Copy the vulnerable workspace into a temp dir so we can mutate it
    let tmp = TempDir::new().expect("temp dir");
    let src = fixtures().join("vulnerable-workspace");

    // Copy Cargo.toml files
    for entry in walkdir::WalkDir::new(&src)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name() == "Cargo.toml")
    {
        let rel = entry.path().strip_prefix(&src).unwrap();
        let dest = tmp.path().join(rel);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();
        fs::copy(entry.path(), &dest).unwrap();
    }

    // Scan the copy
    let findings = scanner::scan(tmp.path()).expect("scan must succeed");
    let cve_count_before = findings
        .iter()
        .filter(|f| matches!(f.issue, VersionIssue::KnownVulnerable { .. }))
        .count();
    assert!(cve_count_before > 0, "must have CVE findings before fix");

    // Apply fixes (not dry-run)
    driftwatch::fixer::apply_fixes(&findings, false).expect("fix must succeed");

    // Re-scan — CVE findings must be gone (upgraded to 22.0.11)
    let findings_after = scanner::scan(tmp.path()).expect("re-scan must succeed");
    let cve_count_after = findings_after
        .iter()
        .filter(|f| matches!(f.issue, VersionIssue::KnownVulnerable { .. }))
        .count();
    assert_eq!(
        cve_count_after, 0,
        "after fix, no CVE findings should remain for the patched manifest"
    );
}
