//! Backup & one-command Rollback of zapret `.bat`/`.cmd`/`lists/` and Windows service Registry.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use zerodpi_core::AuditLogger;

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

pub fn create_backup(
    zapret_dir: &Path,
    backups_root: &Path,
    service_name: &str,
    audit: Option<&AuditLogger>,
) -> Result<PathBuf> {
    let ts = Utc::now().format("%Y%m%d_%H%M%S").to_string();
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

    let service_snapshot = read_service_registry_snapshot(service_name).unwrap_or_else(|_| {
        ZapretServiceSnapshot {
            service_name: service_name.to_string(),
            display_name: service_name.to_string(),
            image_path: String::new(),
            start_type: 2,
            strategy_tag: None,
            was_running: false,
        }
    });

    let manifest = BackupManifest {
        timestamp: ts,
        created_at_utc: Utc::now().to_rfc3339(),
        zapret_dir: zapret_dir.display().to_string(),
        service_snapshot: service_snapshot.clone(),
        bat_files,
        list_files,
    };

    fs::write(
        backup_dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest)?,
    )?;
    fs::write(
        backup_dir.join("service_snapshot.json"),
        serde_json::to_string_pretty(&service_snapshot)?,
    )?;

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
    let raw = fs::read_to_string(backup_dir.join("manifest.json"))
        .with_context(|| format!("missing manifest in {}", backup_dir.display()))?;
    let m: BackupManifest = serde_json::from_str(&raw)?;
    Ok(m)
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
        Some(ts) => {
            let p = backups_root.join(ts);
            if !p.join("manifest.json").exists() {
                bail!("backup {ts} not found in {}", backups_root.display());
            }
            p
        }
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

        make_snap("20261210_010000", r#""C:\zapret\bin\winws.exe" --wf-tcp=443"#, "general (ALT13)");
        make_snap("20261210_020000", r#""C:\proj\zerodpi.exe" run-policy"#, "zerodpi:abc");

        let picked = find_latest_original_zapret_backup(&root)
            .unwrap()
            .expect("expected original zapret backup");
        assert_eq!(picked.file_name().unwrap().to_str().unwrap(), "20261210_010000");
    }
}
