use flate2::Compression;
use flate2::bufread::GzDecoder;
use flate2::write::GzEncoder;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const MAGIC: &[u8; 8] = b"ZDPAK1\0\0";
pub const MAX_FILE_COUNT: u32 = 512;
pub const MAX_SINGLE_FILE_BYTES: u64 = 128 * 1024 * 1024;
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct UnpackedFileInfo {
    pub name: String,
    pub size_bytes: u64,
}

/// Validates a POSIX relative path (`bin/WinDivert.dll`, `zerodpi.exe`) inside a ZDPAK1 archive.
pub fn validate_relative_path(rel: &str) -> Result<(), String> {
    if rel.is_empty()
        || rel.len() > 240
        || rel.starts_with('/')
        || rel.ends_with('/')
        || rel.contains('\\')
        || rel.contains(':')
        || rel.chars().any(char::is_control)
    {
        return Err(format!("Недопустимый относительный путь в пакете: {rel}"));
    }

    for seg in rel.split('/') {
        let stem = seg
            .split('.')
            .next()
            .unwrap_or_default()
            .trim_end()
            .to_ascii_uppercase();
        let device = matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || stem
            .strip_prefix("COM")
            .or_else(|| stem.strip_prefix("LPT"))
            .is_some_and(|n| n.chars().count() == 1 && "123456789¹²³".contains(n));
        if seg.is_empty()
            || seg.ends_with(['.', ' '])
            || seg.contains(['<', '>', '"', '|', '?', '*'])
            || device
        {
            return Err(format!("Небезопасный сегмент пути в пакете: {rel}"));
        }
    }
    Ok(())
}

/// Returns true for transient OS sharing/lock errors (e.g. ERROR_SHARING_VIOLATION / ERROR_LOCK_VIOLATION).
pub fn is_transient_lock_error(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        return true;
    }
    #[cfg(windows)]
    {
        matches!(err.raw_os_error(), Some(5 | 32 | 33))
    }
    #[cfg(not(windows))]
    {
        false
    }
}

fn file_sha256(path: &Path) -> Option<[u8; 32]> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buf).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Some(hasher.finalize().into())
}

/// Returns true if `path` is a non-symlink regular file whose SHA-256 matches `expected_sha`.
pub fn file_matches_sha256(path: &Path, expected_sha: &[u8]) -> bool {
    expected_sha.len() == 32 && file_sha256(path).is_some_and(|h| h.as_slice() == expected_sha)
}

/// Returns true if `a` and `b` are both regular non-symlink files with equal lengths and SHA-256 hashes.
pub fn files_have_same_sha256(a: &Path, b: &Path) -> bool {
    let Ok(meta_a) = fs::symlink_metadata(a) else {
        return false;
    };
    let Ok(meta_b) = fs::symlink_metadata(b) else {
        return false;
    };
    if !meta_a.file_type().is_file()
        || !meta_b.file_type().is_file()
        || meta_a.len() != meta_b.len()
    {
        return false;
    }
    matches!((file_sha256(a), file_sha256(b)), (Some(ha), Some(hb)) if ha == hb)
}

pub fn path_is_contained(path: &Path, root: &Path) -> bool {
    path_starts_with_platform(path, root)
}

fn path_starts_with_platform(path: &Path, root: &Path) -> bool {
    #[cfg(windows)]
    {
        let p_norm = path
            .to_string_lossy()
            .replace('/', "\\")
            .to_ascii_lowercase();
        let r_norm = root
            .to_string_lossy()
            .replace('/', "\\")
            .trim_end_matches('\\')
            .to_ascii_lowercase();
        if p_norm == r_norm {
            return true;
        }
        p_norm
            .strip_prefix(&r_norm)
            .is_some_and(|rest| rest.starts_with('\\'))
    }
    #[cfg(not(windows))]
    {
        path.starts_with(root)
    }
}

/// Atomically writes `bytes` into `dest_dir / rel_path` creating validated subdirectories if needed.
pub fn atomic_write_relative(dest_dir: &Path, rel_path: &str, bytes: &[u8]) -> Result<(), String> {
    validate_relative_path(rel_path)?;
    fs::create_dir_all(dest_dir).map_err(|e| e.to_string())?;
    let root = fs::canonicalize(dest_dir).map_err(|e| e.to_string())?;
    let mut canonical_parent = root.clone();
    let mut parts = rel_path.split('/').peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            break;
        }
        let next = canonical_parent.join(part);
        if let Err(e) = fs::create_dir(&next)
            && e.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(e.to_string());
        }
        let meta = fs::symlink_metadata(&next).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!("Недопустимая ссылка в пути {rel_path}"));
        }
        let resolved = fs::canonicalize(&next).map_err(|e| e.to_string())?;
        if !path_starts_with_platform(&resolved, &root) {
            return Err(format!("Недопустимая ссылка в пути {rel_path}"));
        }
        canonical_parent = resolved;
    }
    let target = Path::new(rel_path);
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("Некорректное имя файла: {rel_path}"))?;
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!("{file_name}.tmp.{}.{seq}", std::process::id());
    let tmp_path = canonical_parent.join(tmp_name);
    let canonical_target = canonical_parent.join(file_name);

    {
        let mut f = File::create_new(&tmp_path).map_err(|e| {
            format!(
                "Не удалось создать временный файл {}: {e}",
                tmp_path.display()
            )
        })?;
        f.write_all(bytes)
            .map_err(|e| format!("Ошибка записи {}: {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("Ошибка sync_all {}: {e}", tmp_path.display()))?;
    }

    let mut attempt = 0;
    loop {
        match fs::rename(&tmp_path, &canonical_target) {
            Ok(()) => return Ok(()),
            Err(e) if is_transient_lock_error(&e) && attempt < 20 => {
                attempt += 1;
                std::thread::sleep(std::time::Duration::from_millis(150));
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "Ошибка сохранения {} (закройте ZeroDPI и повторите): {e}",
                    canonical_target.display()
                ));
            }
        }
    }
}

fn collect_files_recursive(
    root: &Path,
    dir: &Path,
    prefix: &str,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| format!("Ошибка чтения {}: {e}", dir.display()))?
    {
        let entry = entry.map_err(|e| format!("Ошибка обхода папки: {e}"))?;
        let ft = entry
            .file_type()
            .map_err(|e| format!("Ошибка чтения типа файла: {e}"))?;
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if name.contains(".tmp.") {
            continue;
        }
        let rel = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if ft.is_dir() {
            collect_files_recursive(root, &entry.path(), &rel, out)?;
        } else if ft.is_file() {
            validate_relative_path(&rel)?;
            out.push((rel, entry.path()));
        }
    }
    let _ = root;
    Ok(())
}

/// Packs all files under `input_dir` recursively into a compressed SHA-256-verified `ZDPAK1` archive.
pub fn pack_directory(input_dir: &Path, output_file: &Path) -> Result<usize, String> {
    if !input_dir.is_dir() {
        return Err(format!(
            "Папка с релизом не найдена: {}",
            input_dir.display()
        ));
    }

    let mut files: Vec<(String, PathBuf)> = Vec::new();
    collect_files_recursive(input_dir, input_dir, "", &mut files)?;

    files.sort_by_key(|a| a.0.to_ascii_lowercase());
    if files.is_empty() {
        return Err("В исходной папке нет файлов для упаковки".to_string());
    }
    if files.len() > MAX_FILE_COUNT as usize {
        return Err("Превышен лимит числа файлов в пакете".to_string());
    }

    let mut archive = Vec::new();
    archive.extend_from_slice(MAGIC);
    archive.extend_from_slice(&(files.len() as u32).to_le_bytes());

    for (rel, path) in &files {
        let raw = fs::read(path).map_err(|e| format!("Ошибка чтения {}: {e}", path.display()))?;
        if raw.len() as u64 > MAX_SINGLE_FILE_BYTES {
            return Err(format!("Файл {rel} превышает лимит 128 MiB"));
        }
        let mut hasher = Sha256::new();
        hasher.update(&raw);
        let sha: [u8; 32] = hasher.finalize().into();

        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder
            .write_all(&raw)
            .map_err(|e| format!("Ошибка сжатия {rel}: {e}"))?;
        let gz = encoder
            .finish()
            .map_err(|e| format!("Ошибка финализации сжатия {rel}: {e}"))?;

        let name_bytes = rel.as_bytes();
        archive.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        archive.extend_from_slice(name_bytes);
        archive.extend_from_slice(&sha);
        archive.extend_from_slice(&(raw.len() as u64).to_le_bytes());
        archive.extend_from_slice(&(gz.len() as u64).to_le_bytes());
        archive.extend_from_slice(&gz);
    }

    if let Some(parent) = output_file.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Не удалось создать папку {}: {e}", parent.display()))?;
        let out_name = output_file
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| "Некорректное имя выходного файла".to_string())?;
        atomic_write_relative(parent, out_name, &archive)?;
    } else {
        fs::write(output_file, &archive)
            .map_err(|e| format!("Ошибка записи {}: {e}", output_file.display()))?;
    }

    Ok(files.len())
}

pub fn peek_file_count(payload: &[u8]) -> Result<u32, String> {
    if payload.len() < 12 || &payload[0..8] != MAGIC {
        return Err(
            "Пакет установки повреждён или имеет неверный формат (ожидается ZDPAK1)".to_string(),
        );
    }
    let count = u32::from_le_bytes(payload[8..12].try_into().unwrap());
    if count == 0 || count > MAX_FILE_COUNT {
        return Err("Некорректное количество файлов в пакете установки".to_string());
    }
    Ok(count)
}

pub struct VerifiedPayloadEntry {
    pub name: String,
    pub bytes: Vec<u8>,
    pub sha256: [u8; 32],
}

/// Iterates and SHA-256 verifies all entries in a `ZDPAK1` payload, invoking `on_entry`
/// for each verified entry without duplicating decompression or validation logic.
fn visit_verified_entries<F>(payload: &[u8], mut on_entry: F) -> Result<usize, String>
where
    F: FnMut(usize, usize, String, &[u8], Vec<u8>) -> Result<(), String>,
{
    let count = peek_file_count(payload)? as usize;
    let mut cursor = 12usize;

    for idx in 0..count {
        let name_len = read_u16(payload, &mut cursor)? as usize;
        let name_bytes = read_slice(payload, &mut cursor, name_len)?;
        let rel = std::str::from_utf8(name_bytes)
            .map_err(|_| "Некорректная UTF-8 кодировка пути в пакете".to_string())?
            .to_string();
        validate_relative_path(&rel)?;

        let expected_sha = read_slice(payload, &mut cursor, 32)?;
        let raw_size = read_u64(payload, &mut cursor)?;
        let gz_size = read_u64(payload, &mut cursor)?;
        if raw_size > MAX_SINGLE_FILE_BYTES || gz_size > MAX_SINGLE_FILE_BYTES {
            return Err(format!("Файл {rel} превышает безопасный лимит размера"));
        }

        let gz_bytes = read_slice(payload, &mut cursor, gz_size as usize)?;
        if idx + 1 == count && cursor != payload.len() {
            return Err("Лишние данные в конце пакета".into());
        }

        let mut decoder = GzDecoder::new(gz_bytes);
        let mut raw = Vec::new();
        let mut limited = decoder.by_ref().take(raw_size + 1);
        limited
            .read_to_end(&mut raw)
            .map_err(|e| format!("Ошибка распаковки {rel}: {e}"))?;

        if raw.len() as u64 != raw_size || !decoder.into_inner().is_empty() {
            return Err(format!(
                "Размер распакованного файла {rel} не совпадает с заголовком"
            ));
        }

        let mut hasher = Sha256::new();
        hasher.update(&raw);
        let actual_sha = hasher.finalize();
        if actual_sha.as_slice() != expected_sha {
            return Err(format!("Нарушена целостность SHA-256 для файла {rel}"));
        }

        on_entry(idx, count, rel, expected_sha, raw)?;
    }

    Ok(count)
}

/// Extracts and SHA-256 verifies only entries matching `wanted` (case-insensitive) in memory.
pub fn extract_verified_entries(
    payload: &[u8],
    wanted: &[&str],
) -> Result<Vec<VerifiedPayloadEntry>, String> {
    let mut out = Vec::new();
    visit_verified_entries(payload, |_, _, rel, expected_sha, raw| {
        if wanted.iter().any(|w| w.eq_ignore_ascii_case(&rel)) {
            let sha256: [u8; 32] = expected_sha
                .try_into()
                .map_err(|_| "Некорректная длина SHA-256".to_string())?;
            out.push(VerifiedPayloadEntry {
                name: rel,
                bytes: raw,
                sha256,
            });
        }
        Ok(())
    })?;
    Ok(out)
}

/// Unpacks and verifies all files from a `ZDPAK1` payload into `dest_dir`, skipping overwrite
/// for any existing path listed in `preserve_if_exists` (e.g. `config.yaml`).
pub fn unpack_and_verify<F>(
    payload: &[u8],
    dest_dir: &Path,
    preserve_if_exists: &[&str],
    mut on_progress: F,
) -> Result<Vec<UnpackedFileInfo>, String>
where
    F: FnMut(usize, usize, &str),
{
    let count = peek_file_count(payload)? as usize;
    fs::create_dir_all(dest_dir).map_err(|e| {
        format!(
            "Не удалось создать папку установки {}: {e}",
            dest_dir.display()
        )
    })?;
    let canonical_dest = fs::canonicalize(dest_dir)
        .map_err(|e| format!("Ошибка доступа к папке {}: {e}", dest_dir.display()))?;

    let mut unpacked = Vec::with_capacity(count);
    visit_verified_entries(payload, |idx, total, rel, expected_sha, raw| {
        on_progress(idx, total, &rel);
        let raw_size = raw.len() as u64;

        let target_path = rel
            .split('/')
            .fold(canonical_dest.clone(), |acc, seg| acc.join(seg));
        let should_preserve = preserve_if_exists
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&rel))
            && target_path.exists();
        let already_identical = !should_preserve
            && target_path
                .parent()
                .and_then(|p| fs::canonicalize(p).ok())
                .is_some_and(|cp| path_is_contained(&cp, &canonical_dest))
            && file_matches_sha256(&target_path, expected_sha);

        if !should_preserve && !already_identical {
            atomic_write_relative(&canonical_dest, &rel, &raw)?;
        }

        unpacked.push(UnpackedFileInfo {
            name: rel,
            size_bytes: raw_size,
        });
        Ok(())
    })?;

    Ok(unpacked)
}

fn read_u16(buf: &[u8], cursor: &mut usize) -> Result<u16, String> {
    let slice = read_slice(buf, cursor, 2)?;
    Ok(u16::from_le_bytes(slice.try_into().unwrap()))
}

fn read_u64(buf: &[u8], cursor: &mut usize) -> Result<u64, String> {
    let slice = read_slice(buf, cursor, 8)?;
    Ok(u64::from_le_bytes(slice.try_into().unwrap()))
}

fn read_slice<'a>(buf: &'a [u8], cursor: &mut usize, len: usize) -> Result<&'a [u8], String> {
    let end = cursor
        .checked_add(len)
        .ok_or_else(|| "Переполнение смещения в пакете установки".to_string())?;
    let slice = buf
        .get(*cursor..end)
        .ok_or_else(|| "Неожиданный конец пакета установки".to_string())?;
    *cursor = end;
    Ok(slice)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("zerodpi_payload_{label}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn roundtrip_nested_pack_unpack_preserve_and_tamper_detection() {
        let root = temp_dir("roundtrip");
        let src = root.join("src");
        let dst = root.join("dst");
        fs::create_dir_all(src.join("bin")).unwrap();
        fs::create_dir_all(src.join("extensions").join("browser")).unwrap();

        fs::write(src.join("zerodpi.exe"), b"MZ-cli-bytes").unwrap();
        fs::write(src.join("config.yaml"), b"default-config").unwrap();
        fs::write(src.join("bin").join("WinDivert.dll"), b"MZ-windivert").unwrap();
        fs::write(
            src.join("extensions").join("browser").join("manifest.json"),
            br#"{"manifest_version":3}"#,
        )
        .unwrap();

        let pak_path = root.join("payload.zdpak");
        let count = pack_directory(&src, &pak_path).unwrap();
        assert_eq!(count, 4);

        let bytes = fs::read(&pak_path).unwrap();
        fs::create_dir_all(&dst).unwrap();
        fs::write(dst.join("config.yaml"), b"user-custom-config").unwrap();

        let mut seen = Vec::new();
        let unpacked = unpack_and_verify(&bytes, &dst, &["config.yaml"], |_, _, name| {
            seen.push(name.to_string())
        })
        .unwrap();
        assert_eq!(unpacked.len(), 4);
        assert_eq!(fs::read(dst.join("zerodpi.exe")).unwrap(), b"MZ-cli-bytes");
        assert_eq!(
            fs::read(dst.join("bin").join("WinDivert.dll")).unwrap(),
            b"MZ-windivert"
        );
        assert_eq!(
            fs::read(dst.join("extensions").join("browser").join("manifest.json")).unwrap(),
            br#"{"manifest_version":3}"#
        );
        // Existing config.yaml must be preserved on upgrade
        assert_eq!(
            fs::read(dst.join("config.yaml")).unwrap(),
            b"user-custom-config"
        );

        let mut extra = bytes.clone();
        extra.push(0);
        assert!(unpack_and_verify(&extra, &dst, &[], |_, _, _| {}).is_err());
        let mut corrupted = bytes.clone();
        let last = corrupted.len() - 3;
        corrupted[last] ^= 0xFF;
        assert!(unpack_and_verify(&corrupted, &root.join("dst2"), &[], |_, _, _| {}).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_path_traversal_and_unsafe_paths() {
        for path in [
            "bin/NUL.txt",
            "aux",
            "Com1.exe",
            "LPT²",
            "file.",
            "dir /x",
            "bad?",
        ] {
            assert!(validate_relative_path(path).is_err(), "{path}");
        }
        assert!(validate_relative_path("").is_err());
        assert!(validate_relative_path("../evil.exe").is_err());
        assert!(validate_relative_path("bin/../evil.exe").is_err());
        assert!(validate_relative_path("/abs/evil.exe").is_err());
        assert!(validate_relative_path(r"sub\evil.exe").is_err());
        assert!(validate_relative_path("C:evil.exe").is_err());
        assert!(validate_relative_path("bin//WinDivert.dll").is_err());
        assert!(validate_relative_path("bin/WinDivert.dll").is_ok());
        assert!(validate_relative_path("extensions/browser/manifest.json").is_ok());
    }

    #[cfg(windows)]
    #[test]
    fn unpack_skips_locked_file_when_sha256_already_matches() {
        use std::os::windows::fs::OpenOptionsExt;

        let root = temp_dir("locked_same_sha");
        let src = root.join("src");
        let dst = root.join("dst");
        fs::create_dir_all(src.join("bin")).unwrap();
        fs::create_dir_all(dst.join("bin")).unwrap();

        let driver_bytes = b"SYS_WINDIVERT_IDENTICAL_BYTES";
        fs::write(src.join("bin").join("WinDivert64.sys"), driver_bytes).unwrap();
        let locked_dst = dst.join("bin").join("WinDivert64.sys");
        fs::write(&locked_dst, driver_bytes).unwrap();

        let pak_path = root.join("payload.zdpak");
        pack_directory(&src, &pak_path).unwrap();
        let bytes = fs::read(&pak_path).unwrap();

        // Hold FILE_SHARE_READ only so overwriting/renaming triggers Windows os error 32.
        let lock_handle = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&locked_dst)
            .unwrap();

        let unpacked = unpack_and_verify(&bytes, &dst, &[], |_, _, _| {}).unwrap();
        assert_eq!(unpacked.len(), 1);
        assert_eq!(unpacked[0].name, "bin/WinDivert64.sys");

        drop(lock_handle);
        let _ = fs::remove_dir_all(&root);
    }
}
