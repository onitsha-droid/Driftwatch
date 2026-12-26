//! Integration tests — run the full scan pipeline against realistic fixture workspaces.
//!
//! Each fixture lives under tests/fixtures/ and represents a realistic
//! Stellar multi-contract workspace layout.

use driftwatch::db::versions::VersionIssue;
use driftwatch::scanner;
use std::path::Path;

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
        findings
            .iter()
            .map(|f| (&f.crate_name, &f.current_version))
            .collect::<Vec<_>>()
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
        cve_findings[0]
            .cves
            .iter()
            .any(|c| c.id == "CVE-2026-32322"),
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
    let first_cve_pos = findings
        .iter()
        .position(|f| matches!(f.issue, VersionIssue::KnownVulnerable { .. }));
    let first_eol_pos = findings
        .iter()
        .position(|f| matches!(f.issue, VersionIssue::EndOfLife));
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

#[test]
fn renamed_and_target_dep_scanned_and_fixed_preserving_prefix() {
    use std::fs;
    use tempfile::TempDir;

    let tmp = TempDir::new().expect("temp dir");
    let cargo = tmp.path().join("Cargo.toml");
    fs::write(
        &cargo,
        r#"[package]
name = "custom-contract"
version = "0.1.0"
edition = "2021"

[target.'cfg(not(target_family = "wasm"))'.dependencies]
# Keep this comment
sdk = { package = "soroban-sdk", version = "^22.0.5", features = ["testutils"] }
"#,
    )
    .unwrap();

    let findings = scanner::scan(tmp.path()).expect("scan must succeed");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].crate_name, "soroban-sdk");
    assert!(matches!(
        findings[0].issue,
        VersionIssue::KnownVulnerable {
            min_safe: "22.0.11"
        }
    ));

    let summary = driftwatch::fixer::apply_fixes_detailed(&findings, false).unwrap();
    assert_eq!(summary.files_modified, 1);
    assert_eq!(summary.deps_fixed, 1);

    let updated = fs::read_to_string(&cargo).unwrap();
    assert!(updated.contains("version = \"^22.0.11\""));
    assert!(updated.contains("# Keep this comment"));
}

#[test]
fn lockfile_resolution_distinguishes_patched_from_vulnerable() {
    use std::fs;
    use tempfile::TempDir;

    let tmp_patched = TempDir::new().unwrap();
    fs::write(
        tmp_patched.path().join("Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsoroban-sdk = \"22\"\n",
    )
    .unwrap();
    fs::write(
        tmp_patched.path().join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"soroban-sdk\"\nversion = \"22.0.11\"\n",
    )
    .unwrap();

    let findings_patched = scanner::scan(tmp_patched.path()).unwrap();
    assert_eq!(findings_patched.len(), 1);
    assert_eq!(findings_patched[0].issue, VersionIssue::SecurityOnly);
    assert_eq!(
        findings_patched[0].resolved_version.as_deref(),
        Some("22.0.11")
    );

    let tmp_vuln = TempDir::new().unwrap();
    fs::write(
        tmp_vuln.path().join("Cargo.toml"),
        "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsoroban-sdk = \"22\"\n",
    )
    .unwrap();
    fs::write(
        tmp_vuln.path().join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"soroban-sdk\"\nversion = \"22.0.5\"\n",
    )
    .unwrap();

    let findings_vuln = scanner::scan(tmp_vuln.path()).unwrap();
    assert_eq!(findings_vuln.len(), 1);
    assert!(matches!(
        findings_vuln[0].issue,
        VersionIssue::KnownVulnerable { .. }
    ));
    assert_eq!(findings_vuln[0].resolved_version.as_deref(), Some("22.0.5"));
}

#[test]
fn cli_sarif_fail_on_exclude_matrix_and_cves() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_driftwatch");

    // 1. SARIF output on vulnerable-workspace
    let sarif_out = Command::new(bin)
        .args([
            "scan",
            fixtures().join("vulnerable-workspace").to_str().unwrap(),
            "--format",
            "sarif",
            "--no-exit-code",
        ])
        .output()
        .expect("run driftwatch sarif");
    assert!(sarif_out.status.success());
    let sarif_json: serde_json::Value =
        serde_json::from_slice(&sarif_out.stdout).expect("valid SARIF JSON");
    assert_eq!(sarif_json["version"], "2.1.0");
    let results = sarif_json["runs"][0]["results"].as_array().unwrap();
    assert!(results.iter().any(|r| r["ruleId"] == "CVE-2026-32322"));

    // 2. --fail-on cve vs default --fail-on any on workspace-ref (SecurityOnly)
    let ws_ref = fixtures().join("workspace-ref");
    let default_status = Command::new(bin)
        .args(["scan", ws_ref.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(default_status.status.code(), Some(2));

    let fail_on_cve = Command::new(bin)
        .args(["scan", ws_ref.to_str().unwrap(), "--fail-on", "cve"])
        .output()
        .unwrap();
    assert_eq!(fail_on_cve.status.code(), Some(0));

    // 3. --exclude contracts skips contracts/swap (EOL)
    let excluded_out = Command::new(bin)
        .args([
            "scan",
            fixtures().join("vulnerable-workspace").to_str().unwrap(),
            "--exclude",
            "contracts",
            "--json",
            "--no-exit-code",
        ])
        .output()
        .unwrap();
    assert!(excluded_out.status.success());
    let json_findings: serde_json::Value = serde_json::from_slice(&excluded_out.stdout).unwrap();
    assert_eq!(json_findings.as_array().unwrap().len(), 1);

    // 4. matrix and cves subcommands exit 0
    assert!(Command::new(bin).arg("matrix").status().unwrap().success());
    assert!(Command::new(bin).arg("cves").status().unwrap().success());
}

#[test]
fn doctor_end_to_end_hygiene_fix_and_db_overlay() {
    use std::fs;
    use std::process::Command;
    use tempfile::TempDir;

    let bin = env!("CARGO_BIN_EXE_driftwatch");
    let tmp = TempDir::new().unwrap();

    // Build a realistic full-stack Stellar repo with multiple issues
    fs::create_dir_all(tmp.path().join("contracts/vault")).unwrap();
    fs::create_dir_all(tmp.path().join(".github/workflows")).unwrap();
    fs::create_dir_all(tmp.path().join("web")).unwrap();

    fs::write(
        tmp.path().join("Cargo.toml"),
        r#"# Root workspace
[workspace]
resolver = "2"
members = ["contracts/vault"]

[workspace.dependencies]
soroban-sdk = { version = "30.0.0", features = ["testutils"] }
"#,
    )
    .unwrap();

    fs::write(
        tmp.path().join("contracts/vault/Cargo.toml"),
        r#"[package]
name = "vault"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib"]

[dependencies]
soroban-sdk = { workspace = true }
soroban-spec = "22.0.0"
"#,
    )
    .unwrap();

    fs::write(
        tmp.path().join(".github/workflows/ci.yml"),
        "steps:\n  - run: cargo install --locked stellar-cli --version 22.0.1\n",
    )
    .unwrap();

    fs::write(
        tmp.path().join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.85.0\"\ntargets = [\"wasm32-unknown-unknown\"]\n",
    )
    .unwrap();

    fs::write(
        tmp.path().join("web/package.json"),
        r#"{"name":"web","dependencies":{"soroban-client":"^1.0.0","@stellar/stellar-sdk":"^11.0.0"}}"#,
    )
    .unwrap();

    // 1. Run `driftwatch doctor --json --no-cli-check --no-exit-code`
    let doctor_json_out = Command::new(bin)
        .args([
            "doctor",
            tmp.path().to_str().unwrap(),
            "--json",
            "--no-cli-check",
            "--no-exit-code",
        ])
        .output()
        .unwrap();
    assert!(doctor_json_out.status.success());
    let doctor_val: serde_json::Value = serde_json::from_slice(&doctor_json_out.stdout).unwrap();
    let diags = doctor_val["diagnostics"].as_array().unwrap();
    let rule_ids: Vec<&str> = diags.iter().filter_map(|d| d["rule_id"].as_str()).collect();
    for expected in [
        "SOROBAN-001",
        "SOROBAN-002",
        "SOROBAN-003",
        "SOROBAN-004",
        "SOROBAN-006",
        "SOROBAN-007",
        "SOROBAN-008",
        "SOROBAN-009",
    ] {
        assert!(
            rule_ids.contains(&expected),
            "expected {expected} in doctor diagnostics; got {rule_ids:?}"
        );
    }

    // 2. Run `driftwatch doctor --format sarif --no-cli-check --no-exit-code`
    let doctor_sarif_out = Command::new(bin)
        .args([
            "doctor",
            tmp.path().to_str().unwrap(),
            "--format",
            "sarif",
            "--no-cli-check",
            "--no-exit-code",
        ])
        .output()
        .unwrap();
    assert!(doctor_sarif_out.status.success());
    let sarif_val: serde_json::Value = serde_json::from_slice(&doctor_sarif_out.stdout).unwrap();
    assert_eq!(sarif_val["version"], "2.1.0");
    assert!(sarif_val["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .any(|r| r["ruleId"] == "SOROBAN-001"));

    // 3. Run `driftwatch fix --hygiene` and verify SOROBAN-001 & SOROBAN-002 are resolved
    let fix_out = Command::new(bin)
        .args(["fix", tmp.path().to_str().unwrap(), "--hygiene"])
        .output()
        .unwrap();
    assert!(fix_out.status.success());

    let root_toml = fs::read_to_string(tmp.path().join("Cargo.toml")).unwrap();
    assert!(root_toml.contains("# Root workspace"));
    assert!(root_toml.contains("overflow-checks = true"));
    assert!(root_toml.contains("opt-level = \"z\""));

    let doctor_after_fix = Command::new(bin)
        .args([
            "doctor",
            tmp.path().to_str().unwrap(),
            "--json",
            "--no-cli-check",
            "--no-exit-code",
        ])
        .output()
        .unwrap();
    let after_val: serde_json::Value = serde_json::from_slice(&doctor_after_fix.stdout).unwrap();
    let after_ids: Vec<&str> = after_val["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|d| d["rule_id"].as_str())
        .collect();
    assert!(!after_ids.contains(&"SOROBAN-001"));
    assert!(!after_ids.contains(&"SOROBAN-002"));

    // 4. Export built-in DB, add custom CVE for soroban-sdk 30.0.0, and scan with --db
    let export_out = Command::new(bin).args(["db", "export"]).output().unwrap();
    assert!(export_out.status.success());
    let mut db_val: serde_json::Value = serde_json::from_slice(&export_out.stdout).unwrap();
    db_val["cves"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "id": "CVE-2026-99999",
            "crate_name": "soroban-sdk",
            "affected_ranges": [{"range": ">=30.0.0, <30.0.2", "fixed_in": "30.0.2"}],
            "fixed_in": "30.0.2",
            "severity": "HIGH",
            "description": "Custom CI overlay test advisory",
            "advisory_url": "https://example.com/advisory"
        }));
    let db_file = tmp.path().join("custom-db.json");
    fs::write(&db_file, serde_json::to_string_pretty(&db_val).unwrap()).unwrap();

    let scan_db_out = Command::new(bin)
        .args([
            "scan",
            tmp.path().to_str().unwrap(),
            "--db",
            db_file.to_str().unwrap(),
            "--json",
            "--no-exit-code",
        ])
        .output()
        .unwrap();
    assert!(scan_db_out.status.success());
    let scan_db_val: serde_json::Value = serde_json::from_slice(&scan_db_out.stdout).unwrap();
    assert!(scan_db_val
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["cves"][0]["id"] == "CVE-2026-99999"));
}

#[test]
fn doctor_detects_lockfile_duplicate_sdk_culprit_and_oz_drift() {
    use std::fs;
    use std::process::Command;
    use tempfile::TempDir;

    let bin = env!("CARGO_BIN_EXE_driftwatch");
    let tmp = TempDir::new().unwrap();

    fs::write(
        tmp.path().join("Cargo.toml"),
        r#"[package]
name = "vault"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib"]

[dependencies]
soroban-sdk = "30.0.0"
stellar-tokens = "0.6.0"

[profile.release]
opt-level = "z"
overflow-checks = true
debug = 0
strip = "symbols"
debug-assertions = false
panic = "abort"
codegen-units = 1
lto = true
"#,
    )
    .unwrap();

    fs::write(
        tmp.path().join("Cargo.lock"),
        r#"
version = 4

[[package]]
name = "vault"
version = "0.1.0"
dependencies = ["soroban-sdk 30.0.0", "stellar-tokens"]

[[package]]
name = "stellar-tokens"
version = "0.6.0"
dependencies = ["soroban-sdk 25.3.0"]

[[package]]
name = "soroban-sdk"
version = "30.0.0"

[[package]]
name = "soroban-sdk"
version = "25.3.0"
"#,
    )
    .unwrap();

    let out = Command::new(bin)
        .args([
            "doctor",
            tmp.path().to_str().unwrap(),
            "--json",
            "--no-cli-check",
            "--no-exit-code",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());

    let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let diags = val["diagnostics"].as_array().unwrap();
    let dup = diags
        .iter()
        .find(|d| d["rule_id"] == "SOROBAN-004")
        .expect("expected SOROBAN-004 duplicate Cargo.lock diagnostic");
    assert!(dup["message"]
        .as_str()
        .unwrap()
        .contains("stellar-tokens 0.6.0"));
    assert!(diags.iter().any(|d| d["rule_id"] == "SOROBAN-010"));
}

#[test]
fn driftwatch_toml_suppresses_rules_and_excludes_dirs() {
    use std::fs;
    use std::process::Command;
    use tempfile::TempDir;

    let bin = env!("CARGO_BIN_EXE_driftwatch");
    let tmp = TempDir::new().unwrap();

    fs::create_dir_all(tmp.path().join("examples/old")).unwrap();
    fs::write(
        tmp.path().join(".driftwatch.toml"),
        "exclude = [\"examples\"]\nignore_rules = [\"SOROBAN-003\"]\n",
    )
    .unwrap();
    fs::write(
        tmp.path().join("Cargo.toml"),
        r#"[package]
name = "vault"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = ["cdylib"]

[dependencies]
soroban-sdk = { version = "30.0.0", features = ["testutils"] }

[profile.release]
opt-level = "z"
overflow-checks = true
debug = 0
strip = "symbols"
debug-assertions = false
panic = "abort"
codegen-units = 1
lto = true
"#,
    )
    .unwrap();
    fs::write(
        tmp.path().join("examples/old/Cargo.toml"),
        "[package]\nname = \"ex\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nsoroban-sdk = \"20.0.0\"\n",
    )
    .unwrap();

    let out = Command::new(bin)
        .args([
            "doctor",
            tmp.path().to_str().unwrap(),
            "--json",
            "--no-cli-check",
            "--no-exit-code",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(val["sdk_findings"].as_array().unwrap().is_empty());
    assert!(val["diagnostics"].as_array().unwrap().is_empty());
}
