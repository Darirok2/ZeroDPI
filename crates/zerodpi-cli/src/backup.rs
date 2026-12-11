//! Backup & one-command Rollback of zapret `.bat`/`.cmd`/`lists/` and Windows service Registry.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use zerodpi_core::{AuditLogger, atomic_write};
use zerodpi_engine::windivert::sha256_file_hex;

pub const DEFAULT_BACKUP_RETENTION: usize = 20;

use crate::win::process::is_elevated_admin;
use crate::win::scm::{
    START_TYPE_MANUAL, ZERODPI_SERVICE_NAME, ZapretServiceSnapshot, delete_service,
    is_zapret_hijacked_by_zerodpi, read_service_registry_snapshot, service_exists,
    set_service_start_type, start_service, stop_service, update_service_config,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
    pub timestamp: String,
    pub created_at_utc: String,
    pub zapret_dir: String,
    pub service_snapshot: ZapretServiceSnapshot,
    pub bat_files: Vec<String>,
    pub list_files: Vec<String>,
}

pub fn validate_backup_timestamp(ts: &str) -> Result<()> {
    let trimmed = ts.trim();
    if trimmed != ts || trimmed.is_empty() || trimmed.len() > 32 {
        bail!("invalid backup timestamp '{ts}'");
    }
    if trimmed.contains(['/', '\\', ':', '.']) {
        bail!("disallowed path characters in backup timestamp '{ts}'");
    }
    let (base, suffix_opt) = match trimmed.split_once('_') {
        Some((date_part, rest)) => match rest.split_once('_') {
            Some((time_part, suffix)) => ((date_part, time_part), Some(suffix)),
            None => ((date_part, rest), None),
        },
        None => bail!("backup timestamp '{ts}' must match YYYYMMDD_HHMMSS[_N]"),
    };
    if base.0.len() != 8
        || !base.0.bytes().all(|b| b.is_ascii_digit())
        || base.1.len() != 6
        || !base.1.bytes().all(|b| b.is_ascii_digit())
    {
        bail!("backup timestamp '{ts}' must match YYYYMMDD_HHMMSS[_N]");
    }
    if let Some(sfx) = suffix_opt
        && (sfx.is_empty() || !sfx.bytes().all(|b| b.is_ascii_digit()))
    {
        bail!("invalid backup timestamp suffix in '{ts}'");
    }
    Ok(())
}

pub fn resolve_backup_dir(backups_root: &Path, ts: &str) -> Result<PathBuf> {
    validate_backup_timestamp(ts)?;
    let canon_root = fs::canonicalize(backups_root)
        .with_context(|| format!("backups root not found: {}", backups_root.display()))?;
    let candidate = canon_root.join(ts);
    let meta = fs::symlink_metadata(&candidate)
        .with_context(|| format!("backup {ts} not found in {}", backups_root.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        bail!(
            "refusing invalid/symlink backup directory {}",
            candidate.display()
        );
    }
    let canon_dir = fs::canonicalize(&candidate)?;
    if !canon_dir.starts_with(&canon_root) || canon_dir.parent() != Some(canon_root.as_path()) {
        bail!("backup path escaped root: {ts}");
    }
    if !canon_dir.join("manifest.json").is_file() {
        bail!(
            "backup {ts} missing manifest.json in {}",
            backups_root.display()
        );
    }
    Ok(canon_dir)
}

pub fn validate_restorable_image_path(image_path: &str, zapret_dir: &Path) -> Result<()> {
    let trimmed = image_path.trim();
    if trimmed.is_empty() {
        bail!("manifest image_path must not be empty");
    }
    if trimmed.contains(['&', '|', '>', '<', ';', '`', '\r', '\n', '\0']) {
        bail!("refusing restorable image_path with shell metacharacters");
    }
    let exe_str = if let Some(after_q) = trimmed.strip_prefix('"') {
        let end_q = after_q
            .find('"')
            .context("unterminated quote in manifest image_path")?;
        &after_q[..end_q]
    } else {
        trimmed
            .split_whitespace()
            .next()
            .context("missing executable in manifest image_path")?
    };

    let exe_clean = exe_str.strip_prefix(r"\\?\").unwrap_or(exe_str);
    if exe_clean.contains("..") || exe_clean.starts_with(r"\\") {
        bail!("refusing traversal or UNC executable path in manifest: '{exe_str}'");
    }
    let exe_path = Path::new(exe_clean);
    let file_name = exe_path
        .file_name()
        .and_then(|n| n.to_str())
        .map(|s| s.to_ascii_lowercase())
        .context("manifest executable has no filename")?;
    let allowed_exe = file_name.ends_with(".exe")
        && (file_name.starts_with("winws") || file_name.starts_with("zapret"));
    if !allowed_exe {
        bail!("refusing non-zapret executable in manifest: '{file_name}'");
    }

    if zapret_dir.is_dir() {
        let canon_zapret = fs::canonicalize(zapret_dir)?;
        let canon_exe = fs::canonicalize(exe_path).with_context(|| {
            format!(
                "manifest executable does not exist on disk: {}",
                exe_path.display()
            )
        })?;
        if !canon_exe.starts_with(&canon_zapret) {
            bail!(
                "refusing manifest executable outside zapret_dir ({}): {}",
                canon_zapret.display(),
                canon_exe.display()
            );
        }
    } else {
        let norm_z = zapret_dir
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        let norm_e = exe_clean.replace('/', "\\").to_ascii_lowercase();
        if !norm_z.is_empty() && !norm_e.starts_with(&(norm_z + "\\")) {
            bail!(
                "refusing manifest executable outside zapret_dir ({}): {}",
                zapret_dir.display(),
                exe_clean
            );
        }
    }

    Ok(())
}

pub fn create_backup(
    zapret_dir: &Path,
    backups_root: &Path,
    service_name: &str,
    audit: Option<&AuditLogger>,
) -> Result<PathBuf> {
    fs::create_dir_all(backups_root)?;
    let base_ts = Utc::now().format("%Y%m%d_%H%M%S").to_string();
    let mut ts = base_ts.clone();
    let mut seq = 1usize;
    while backups_root.join(&ts).exists() {
        ts = format!("{base_ts}_{seq}");
        seq += 1;
    }
    let backup_dir = backups_root.join(&ts);
    let bat_dest = backup_dir.join("bat");
    let lists_dest = backup_dir.join("lists");
    fs::create_dir_all(&bat_dest)?;
    fs::create_dir_all(&lists_dest)?;

    let mut bat_files = Vec::new();
    if zapret_dir.is_dir() {
        for entry in fs::read_dir(zapret_dir)
            .with_context(|| format!("failed to read {}", zapret_dir.display()))?
        {
            let entry = entry?;
            let path = entry.path();
            if path.is_file()
                && let Some(ext) = path.extension().and_then(|e| e.to_str())
                && (ext.eq_ignore_ascii_case("bat") || ext.eq_ignore_ascii_case("cmd"))
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
            {
                fs::copy(&path, bat_dest.join(name))?;
                bat_files.push(name.to_string());
            }
        }
    }
    bat_files.sort();

    let mut list_files = Vec::new();
    let src_lists = zapret_dir.join("lists");
    if src_lists.is_dir() {
        for entry in fs::read_dir(&src_lists)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file()
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
            {
                fs::copy(&path, lists_dest.join(name))?;
                list_files.push(name.to_string());
            }
        }
    }
    list_files.sort();

    let service_snapshot =
        read_service_registry_snapshot(service_name).unwrap_or_else(|_| ZapretServiceSnapshot {
            service_name: service_name.to_string(),
            display_name: service_name.to_string(),
            image_path: String::new(),
            start_type: 2,
            strategy_tag: None,
            was_running: false,
        });

    let manifest = BackupManifest {
        timestamp: ts,
        created_at_utc: Utc::now().to_rfc3339(),
        zapret_dir: zapret_dir.display().to_string(),
        service_snapshot: service_snapshot.clone(),
        bat_files,
        list_files,
    };

    let manifest_path = backup_dir.join("manifest.json");
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    atomic_write(&manifest_path, &manifest_bytes)?;
    let manifest_sha = sha256_file_hex(&manifest_path)?;
    atomic_write(&backup_dir.join("manifest.sha256"), manifest_sha.as_bytes())?;
    atomic_write(
        &backup_dir.join("service_snapshot.json"),
        &serde_json::to_vec_pretty(&service_snapshot)?,
    )?;

    let _ = prune_backups(backups_root, DEFAULT_BACKUP_RETENTION);

    if let Some(log) = audit {
        log.info(
            "backup",
            &format!(
                "created dir={} bat_count={} list_count={} service={} strategy={:?}",
                backup_dir.display(),
                manifest.bat_files.len(),
                manifest.list_files.len(),
                manifest.service_snapshot.service_name,
                manifest.service_snapshot.strategy_tag
            ),
        );
    }

    Ok(backup_dir)
}

pub fn list_backups(backups_root: &Path) -> Result<Vec<PathBuf>> {
    if !backups_root.is_dir() {
        return Ok(Vec::new());
    }
    let mut dirs = Vec::new();
    for entry in fs::read_dir(backups_root)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() && p.join("manifest.json").exists() {
            dirs.push(p);
        }
    }
    dirs.sort();
    dirs.reverse();
    Ok(dirs)
}

pub fn load_backup_manifest(backup_dir: &Path) -> Result<BackupManifest> {
    let manifest_path = backup_dir.join("manifest.json");
    let sha_path = backup_dir.join("manifest.sha256");
    if sha_path.is_file() {
        let expected = fs::read_to_string(&sha_path)
            .with_context(|| format!("failed to read {}", sha_path.display()))?
            .trim()
            .to_ascii_lowercase();
        let actual = sha256_file_hex(&manifest_path)?;
        if actual != expected {
            bail!(
                "backup manifest integrity check failed in {} (expected {expected}, got {actual})",
                backup_dir.display()
            );
        }
    }
    let raw = fs::read_to_string(&manifest_path)
        .with_context(|| format!("missing manifest in {}", backup_dir.display()))?;
    let m: BackupManifest = serde_json::from_str(&raw)?;
    Ok(m)
}

pub fn prune_backups(backups_root: &Path, keep: usize) -> Result<usize> {
    let dirs = list_backups(backups_root)?;
    if dirs.len() <= keep {
        return Ok(0);
    }
    let latest_orig = find_latest_original_zapret_backup(backups_root)?;
    let mut removed = 0usize;
    for dir in dirs.into_iter().skip(keep) {
        if dir.join("pinned").exists() {
            continue;
        }
        if latest_orig.as_ref().is_some_and(|orig| orig == &dir) {
            continue;
        }
        if fs::remove_dir_all(&dir).is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

pub fn find_latest_original_zapret_backup(backups_root: &Path) -> Result<Option<PathBuf>> {
    for dir in list_backups(backups_root)? {
        if let Ok(m) = load_backup_manifest(&dir) {
            let img = m.service_snapshot.image_path.trim();
            if !img.is_empty() && !img.to_ascii_lowercase().contains("zerodpi.exe") {
                return Ok(Some(dir));
            }
        }
    }
    Ok(None)
}

pub fn restore_original_zapret_config_only(
    backups_root: &Path,
    start_type: Option<u32>,
    audit: Option<&AuditLogger>,
) -> Result<Option<BackupManifest>> {
    if !is_zapret_hijacked_by_zerodpi() {
        return Ok(None);
    }
    let Some(orig_dir) = find_latest_original_zapret_backup(backups_root)? else {
        return Ok(None);
    };
    let manifest = load_backup_manifest(&orig_dir)?;
    validate_restorable_image_path(
        &manifest.service_snapshot.image_path,
        Path::new(&manifest.zapret_dir),
    )?;
    let svc = &manifest.service_snapshot.service_name;
    let _ = stop_service(svc, Duration::from_secs(15));
    update_service_config(
        svc,
        &manifest.service_snapshot.image_path,
        manifest.service_snapshot.strategy_tag.as_deref(),
        start_type.or(Some(manifest.service_snapshot.start_type)),
    )?;
    if let Some(log) = audit {
        log.info(
            "backup",
            &format!(
                "healed_original_zapret_config backup={} strategy={:?} start_type={:?}",
                manifest.timestamp,
                manifest.service_snapshot.strategy_tag,
                start_type.unwrap_or(manifest.service_snapshot.start_type)
            ),
        );
    }
    Ok(Some(manifest))
}

pub fn execute_rollback(
    backups_root: &Path,
    timestamp: Option<&str>,
    dry_run: bool,
    remove_zerodpi: bool,
    audit: Option<&AuditLogger>,
) -> Result<BackupManifest> {
    let backup_dir = match timestamp {
        Some(ts) => resolve_backup_dir(backups_root, ts)?,
        None => {
            if let Some(orig) = find_latest_original_zapret_backup(backups_root)? {
                orig
            } else {
                list_backups(backups_root)?
                    .into_iter()
                    .next()
                    .context("no backups available to rollback")?
            }
        }
    };

    let manifest = load_backup_manifest(&backup_dir)?;
    if dry_run {
        if let Some(log) = audit {
            log.info(
                "rollback",
                &format!(
                    "dry_run_ok timestamp={} service={} strategy={:?} remove_zerodpi={} bats={} lists={}",
                    manifest.timestamp,
                    manifest.service_snapshot.service_name,
                    manifest.service_snapshot.strategy_tag,
                    remove_zerodpi,
                    manifest.bat_files.len(),
                    manifest.list_files.len()
                ),
            );
        }
        return Ok(manifest);
    }

    if !is_elevated_admin() {
        bail!("rollback requires Administrator privileges");
    }

    if service_exists(ZERODPI_SERVICE_NAME) {
        let _ = stop_service(ZERODPI_SERVICE_NAME, Duration::from_secs(15));
        if remove_zerodpi {
            delete_service(ZERODPI_SERVICE_NAME)?;
        } else {
            let _ = set_service_start_type(ZERODPI_SERVICE_NAME, START_TYPE_MANUAL);
        }
    }

    let svc = &manifest.service_snapshot.service_name;
    let _ = stop_service(svc, Duration::from_secs(15));

    if !manifest.service_snapshot.image_path.is_empty() {
        validate_restorable_image_path(
            &manifest.service_snapshot.image_path,
            Path::new(&manifest.zapret_dir),
        )?;
        update_service_config(
            svc,
            &manifest.service_snapshot.image_path,
            manifest.service_snapshot.strategy_tag.as_deref(),
            Some(manifest.service_snapshot.start_type),
        )?;
    }

    if manifest.service_snapshot.was_running {
        start_service(svc, Duration::from_secs(15))?;
    }

    if let Some(log) = audit {
        log.info(
            "rollback",
            &format!(
                "applied timestamp={} service={} strategy={:?} remove_zerodpi={}",
                manifest.timestamp, svc, manifest.service_snapshot.strategy_tag, remove_zerodpi
            ),
        );
    }

    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_backup_snapshot_and_dryrun_rollback_roundtrip() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let fake_zapret = tmp.path().join("zapret");
        let fake_lists = fake_zapret.join("lists");
        let backups_root = tmp.path().join("backups");
        fs::create_dir_all(&fake_lists).unwrap();

        fs::write(fake_zapret.join("general (ALT13).bat"), "@echo off\n").unwrap();
        fs::write(fake_lists.join("list-general.txt"), "discord.com\n").unwrap();

        let bdir = create_backup(&fake_zapret, &backups_root, "__nonexistent_svc__", None)
            .expect("create backup");
        assert!(bdir.join("bat").join("general (ALT13).bat").exists());
        assert!(bdir.join("lists").join("list-general.txt").exists());

        let m = execute_rollback(&backups_root, None, true, false, None).expect("dry-run rollback");
        assert_eq!(m.bat_files, vec!["general (ALT13).bat".to_string()]);
        assert_eq!(m.list_files, vec!["list-general.txt".to_string()]);
    }

    #[test]
    fn test_find_latest_original_zapret_backup_skips_zerodpi_hijack() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("backups");

        let make_snap = |ts: &str, img: &str, tag: &str| {
            let d = root.join(ts);
            fs::create_dir_all(&d).unwrap();
            let m = BackupManifest {
                timestamp: ts.to_string(),
                created_at_utc: "2026-12-10T00:00:00Z".into(),
                zapret_dir: r"C:\zapret".into(),
                service_snapshot: ZapretServiceSnapshot {
                    service_name: "zapret".into(),
                    display_name: "zapret".into(),
                    image_path: img.to_string(),
                    start_type: 2,
                    strategy_tag: Some(tag.to_string()),
                    was_running: true,
                },
                bat_files: vec![],
                list_files: vec![],
            };
            fs::write(d.join("manifest.json"), serde_json::to_string(&m).unwrap()).unwrap();
        };

        make_snap(
            "20261210_010000",
            r#""C:\zapret\bin\winws.exe" --wf-tcp=443"#,
            "general (ALT13)",
        );
        make_snap(
            "20261210_020000",
            r#""C:\proj\zerodpi.exe" run-policy"#,
            "zerodpi:abc",
        );

        let picked = find_latest_original_zapret_backup(&root)
            .unwrap()
            .expect("expected original zapret backup");
        assert_eq!(
            picked.file_name().unwrap().to_str().unwrap(),
            "20261210_010000"
        );
    }

    #[test]
    fn test_backup_traversal_manifest_integrity_and_image_path_guard() {
        let tmp = tempfile::tempdir().unwrap();
        let fake_zapret = tmp.path().join("zapret");
        let fake_bin = fake_zapret.join("bin");
        let backups_root = tmp.path().join("backups");
        fs::create_dir_all(&fake_bin).unwrap();
        fs::write(fake_bin.join("winws.exe"), b"MZ").unwrap();

        assert!(validate_backup_timestamp("20261210_010000").is_ok());
        assert!(validate_backup_timestamp("20261210_010000_1").is_ok());
        for bad in [
            "..",
            r"..\evil",
            "../../etc",
            "20261210_010000/sub",
            "abc",
            "",
        ] {
            assert!(
                validate_backup_timestamp(bad).is_err(),
                "expected '{bad}' rejected"
            );
        }
        assert!(
            execute_rollback(&backups_root, Some(r"..\..\Windows"), true, false, None).is_err()
        );

        assert!(
            validate_restorable_image_path(
                &format!(
                    r#""{}" --wf-tcp=443 --new"#,
                    fake_bin.join("winws.exe").display()
                ),
                &fake_zapret
            )
            .is_ok()
        );
        for evil in [
            r"C:\Windows\System32\cmd.exe /c calc",
            &format!(r#""{}" & calc.exe"#, fake_bin.join("winws.exe").display()),
            r"C:\Elsewhere\bin\winws.exe --wf-tcp=443",
        ] {
            assert!(
                validate_restorable_image_path(evil, &fake_zapret).is_err(),
                "expected '{evil}' rejected"
            );
        }

        // Collision suffix + manifest.sha256 tamper detection
        let b1 = create_backup(&fake_zapret, &backups_root, "__nonexistent__", None).unwrap();
        let b2 = create_backup(&fake_zapret, &backups_root, "__nonexistent__", None).unwrap();
        assert_ne!(b1, b2);
        assert!(b1.join("manifest.sha256").is_file());
        fs::write(b1.join("manifest.json"), "{}").unwrap();
        assert!(load_backup_manifest(&b1).is_err());

        // Pruning retention preserves pinned backups
        fs::write(b2.join("pinned"), b"keep").unwrap();
        for i in 0..25 {
            let d = backups_root.join(format!("20261201_0000{i:02}"));
            fs::create_dir_all(&d).unwrap();
            let raw = fs::read_to_string(b2.join("manifest.json")).unwrap();
            fs::write(d.join("manifest.json"), raw).unwrap();
        }
        let removed = prune_backups(&backups_root, 20).unwrap();
        assert!(removed > 0);
        assert!(b2.exists(), "pinned backup must not be pruned");
    }
}
