//! Pure-Rust ZIP archive creation, listing, reading, and hardened extraction
//! (Deflate, Stored, Zstd, Bzip2, and AES-256 encryption).

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use zip::result::ZipError;
use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipArchive, ZipWriter};

use crate::error::{ArchiveError, Result};
use crate::security::{
    BombGuard, CountingSeekReader, ResolvedLimits, SymlinkAction, ensure_safe_parent_dir,
    normalize_display_path, safe_join_under_root, validate_entry_path, validate_symlink_target,
    verify_created_symlink_within_root,
};
use crate::types::{
    ArchiveEntry, ArchiveFormat, ArchiveProgress, CreateOptions, CreateSummary, EntryContent, EntryKind,
    ExtractSummary, SymlinkPolicy, ZipCompression,
};
use crate::util::{StagedOutputFile, build_entry_content, collect_sources, create_symlink_on_disk};

/// Maximum UTF-8 byte length permitted for a ZIP symbolic link target.
const MAX_ZIP_SYMLINK_TARGET_BYTES: usize = 4096;

/// Lists metadata for all entries in a ZIP archive without extracting to disk.
pub fn list_zip_entries(path: &Path, max_entries: Option<u64>) -> Result<Vec<ArchiveEntry>> {
    let limit = max_entries.unwrap_or(crate::security::DEFAULT_MAX_ENTRIES);
    if limit == 0 {
        return Err(ArchiveError::InvalidArgument(
            "max_entries must be greater than zero".to_owned(),
        ));
    }

    let file = File::open(path)?;
    let archive = ZipArchive::new(file).map_err(map_zip_error)?;
    if (archive.len() as u64) > limit {
        return Err(ArchiveError::LimitExceeded(format!(
            "ZIP archive has {} entries, exceeding max_entries ({limit})",
            archive.len()
        )));
    }

    let mut entries = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        let entry = archive.by_index_data(i).map_err(map_zip_error)?;
        let raw_name = entry.name().map_err(map_zip_error)?;
        let path_str = normalize_display_path(&raw_name);
        let kind = if entry.is_symlink() {
            EntryKind::Symlink
        } else if entry.is_dir() {
            EntryKind::Directory
        } else {
            EntryKind::File
        };
        let modified_epoch_secs = entry.last_modified().and_then(zip_datetime_to_epoch);

        entries.push(ArchiveEntry {
            path: path_str,
            kind,
            size: entry.size(),
            compressed_size: entry.compressed_size(),
            encrypted: entry.encrypted(),
            modified_epoch_secs,
            unix_mode: entry.unix_mode(),
            crc32: Some(entry.crc32()),
            link_target: None,
        });
    }
    Ok(entries)
}

/// Reads a single entry from a ZIP archive into memory with decompression bomb enforcement.
pub fn read_zip_entry(
    archive_path: &Path,
    entry_path: &str,
    password: Option<&str>,
    limits: ResolvedLimits,
) -> Result<EntryContent> {
    let target_norm = normalize_display_path(entry_path);
    let file = File::open(archive_path)?;
    let archive_file_len = file.metadata()?.len();
    let (counting, compressed_counter) = CountingSeekReader::new(file);
    let mut archive = ZipArchive::new(counting).map_err(map_zip_error)?;

    let mut found_idx = None;
    for i in 0..archive.len() {
        let meta = archive.by_index_data(i).map_err(map_zip_error)?;
        let raw = meta.name().map_err(map_zip_error)?;
        if raw.as_ref() == entry_path || normalize_display_path(&raw) == target_norm {
            found_idx = Some((i, meta.is_dir(), meta.encrypted(), meta.size(), meta.compressed_size()));
            break;
        }
    }

    let Some((idx, is_dir, encrypted, declared_size, compressed_size)) = found_idx else {
        return Err(ArchiveError::NotFound(format!("entry `{entry_path}` not found in ZIP archive")));
    };
    if is_dir {
        return Err(ArchiveError::InvalidArgument(format!(
            "entry `{entry_path}` is a directory, not a file"
        )));
    }

    let mut guard = BombGuard::new(limits, None).with_archive_compressed_bytes(archive_file_len);
    guard.begin_entry(&target_norm, Some(declared_size), Some(compressed_size))?;

    let mut zip_file = open_zip_entry(&mut archive, idx, encrypted, password)?;
    compressed_counter.store(0, Ordering::Relaxed);
    let (bytes, crc) = guard.read_to_vec_bounded_with_counter(
        &target_norm,
        &mut zip_file,
        Some(compressed_size),
        Some(&compressed_counter),
    )?;
    Ok(build_entry_content(target_norm, &bytes, crc))
}

/// Extracts a single entry from a ZIP archive to `dest_path` with bomb and size checks.
pub fn extract_zip_entry(
    archive_path: &Path,
    entry_path: &str,
    dest_path: &Path,
    password: Option<&str>,
    limits: ResolvedLimits,
) -> Result<u64> {
    let target_norm = normalize_display_path(entry_path);
    let file = File::open(archive_path)?;
    let archive_file_len = file.metadata()?.len();
    let (counting, compressed_counter) = CountingSeekReader::new(file);
    let mut archive = ZipArchive::new(counting).map_err(map_zip_error)?;

    let mut found = None;
    for i in 0..archive.len() {
        let meta = archive.by_index_data(i).map_err(map_zip_error)?;
        let raw = meta.name().map_err(map_zip_error)?;
        if raw.as_ref() == entry_path || normalize_display_path(&raw) == target_norm {
            found = Some((
                i,
                meta.is_dir(),
                meta.is_symlink(),
                meta.encrypted(),
                meta.size(),
                meta.compressed_size(),
                meta.unix_mode(),
            ));
            break;
        }
    }

    let Some((idx, is_dir, is_symlink, encrypted, declared_size, compressed_size, unix_mode)) = found else {
        return Err(ArchiveError::NotFound(format!("entry `{entry_path}` not found in ZIP archive")));
    };
    if is_dir || is_symlink {
        return Err(ArchiveError::InvalidArgument(format!(
            "entry `{entry_path}` is not a regular file"
        )));
    }

    let mut guard = BombGuard::new(limits, None).with_archive_compressed_bytes(archive_file_len);
    guard.begin_entry(&target_norm, Some(declared_size), Some(compressed_size))?;
    let mut zip_file = open_zip_entry(&mut archive, idx, encrypted, password)?;
    compressed_counter.store(0, Ordering::Relaxed);

    let mut staged = StagedOutputFile::create(dest_path, limits.overwrite, false)?;
    let (written, _) = guard.copy_bounded_with_counter(
        &target_norm,
        &mut zip_file,
        &mut staged,
        Some(compressed_size),
        Some(&compressed_counter),
    )?;
    staged.commit(unix_mode)?;
    Ok(written)
}

/// Extracts an entire ZIP archive to `dest_dir` with full Zip Slip, symlink, and bomb protection.
pub fn extract_zip_archive<F>(
    archive_path: &Path,
    dest_dir: &Path,
    password: Option<&str>,
    limits: ResolvedLimits,
    mut on_progress: F,
) -> Result<ExtractSummary>
where
    F: FnMut(ArchiveProgress),
{
    std::fs::create_dir_all(dest_dir)?;
    let file = File::open(archive_path)?;
    let archive_file_len = file.metadata()?.len();
    let (counting, compressed_counter) = CountingSeekReader::new(file);
    let mut archive = ZipArchive::new(counting).map_err(map_zip_error)?;

    let total_entries = archive.len() as u64;
    let mut guard = BombGuard::new(limits, None).with_archive_compressed_bytes(archive_file_len);
    let mut created_symlinks: Vec<PathBuf> = Vec::new();
    let mut summary = ExtractSummary {
        format: ArchiveFormat::Zip,
        entries_processed: 0,
        files_extracted: 0,
        directories_created: 0,
        symlinks_created: 0,
        entries_skipped: 0,
        bytes_written: 0,
        last_entry: None,
    };

    for i in 0..archive.len() {
        let meta = archive.by_index_data(i).map_err(map_zip_error)?;
        let raw_name = meta.name().map_err(map_zip_error)?.into_owned();
        let is_dir = meta.is_dir();
        let is_symlink = meta.is_symlink();
        let encrypted = meta.encrypted();
        let declared_size = meta.size();
        let compressed_size = meta.compressed_size();
        let unix_mode = meta.unix_mode();

        let clean_rel = validate_entry_path(&raw_name)?;
        let display_path = normalize_display_path(&raw_name);
        guard.begin_entry(
            &display_path,
            if is_dir { None } else { Some(declared_size) },
            if is_dir { None } else { Some(compressed_size) },
        )?;

        let out_path = safe_join_under_root(dest_dir, &clean_rel)?;

        if is_symlink {
            match limits.symlink_policy {
                SymlinkPolicy::Deny => {
                    return Err(ArchiveError::SymlinkDenied(format!(
                        "symlink `{display_path}` denied by symlink policy"
                    )));
                },
                SymlinkPolicy::Skip => {
                    summary.entries_skipped += 1;
                },
                SymlinkPolicy::WithinRoot => {
                    if declared_size > MAX_ZIP_SYMLINK_TARGET_BYTES as u64 {
                        return Err(ArchiveError::PathTraversal(format!(
                            "symlink `{display_path}` target length exceeds {MAX_ZIP_SYMLINK_TARGET_BYTES} bytes"
                        )));
                    }
                    let mut zip_file = open_zip_entry(&mut archive, i, encrypted, password)?;
                    compressed_counter.store(0, Ordering::Relaxed);
                    let (target_bytes, _) = guard.read_to_vec_bounded_with_counter(
                        &display_path,
                        &mut zip_file,
                        Some(compressed_size),
                        Some(&compressed_counter),
                    )?;
                    if target_bytes.len() > MAX_ZIP_SYMLINK_TARGET_BYTES {
                        return Err(ArchiveError::PathTraversal(format!(
                            "symlink `{display_path}` target length exceeds {MAX_ZIP_SYMLINK_TARGET_BYTES} bytes"
                        )));
                    }
                    let target_str = String::from_utf8(target_bytes).map_err(|_| {
                        ArchiveError::PathTraversal(format!(
                            "symlink `{display_path}` target is not valid UTF-8"
                        ))
                    })?;

                    match validate_symlink_target(
                        dest_dir,
                        &clean_rel,
                        &target_str,
                        false,
                        limits.symlink_policy,
                    )? {
                        SymlinkAction::Skip => {
                            summary.entries_skipped += 1;
                        },
                        SymlinkAction::Allow(clean_target) => {
                            ensure_safe_parent_dir(dest_dir, &out_path)?;
                            create_symlink_on_disk(&out_path, &clean_target, limits.overwrite)?;
                            created_symlinks.push(out_path.clone());
                            summary.symlinks_created += 1;
                        },
                    }
                },
            }
        } else if is_dir {
            ensure_safe_parent_dir(dest_dir, &out_path)?;
            if let Ok(meta) = std::fs::symlink_metadata(&out_path)
                && meta.file_type().is_symlink()
            {
                return Err(ArchiveError::PathTraversal(format!(
                    "directory entry `{display_path}` collides with existing symbolic link"
                )));
            }
            std::fs::create_dir_all(&out_path)?;
            summary.directories_created += 1;
        } else {
            ensure_safe_parent_dir(dest_dir, &out_path)?;
            let mut zip_file = open_zip_entry(&mut archive, i, encrypted, password)?;
            compressed_counter.store(0, Ordering::Relaxed);
            let mut staged = StagedOutputFile::create(&out_path, limits.overwrite, false)?;
            let (written, _) = guard.copy_bounded_with_counter(
                &display_path,
                &mut zip_file,
                &mut staged,
                Some(compressed_size),
                Some(&compressed_counter),
            )?;
            staged.commit(unix_mode)?;
            summary.files_extracted += 1;
            summary.bytes_written = summary.bytes_written.saturating_add(written);
        }

        summary.entries_processed += 1;
        summary.last_entry = Some(display_path.clone());
        on_progress(ArchiveProgress {
            entries_processed: summary.entries_processed,
            total_entries: Some(total_entries),
            bytes_written: summary.bytes_written,
            current_entry: display_path,
        });
    }

    for link_path in &created_symlinks {
        if let Err(err) = verify_created_symlink_within_root(dest_dir, link_path) {
            for created in &created_symlinks {
                let _ = std::fs::remove_file(created);
            }
            return Err(err);
        }
    }

    Ok(summary)
}

/// Creates a ZIP archive from one or more source files or directories, supporting
/// Deflate, Stored, Zstd, Bzip2, and optional AES-256 encryption.
pub fn create_zip_archive(
    sources: &[PathBuf],
    output_path: &Path,
    options: &CreateOptions,
) -> Result<CreateSummary> {
    let items = collect_sources(sources, options.follow_symlinks.unwrap_or(false))?;
    let mut staged = StagedOutputFile::create(output_path, true, false)?;

    let compression = match options.zip_compression.unwrap_or_default() {
        ZipCompression::Deflate => CompressionMethod::Deflated,
        ZipCompression::Stored => CompressionMethod::Stored,
        ZipCompression::Zstd => CompressionMethod::Zstd,
        ZipCompression::Bzip2 => CompressionMethod::Bzip2,
    };

    let mut base_opts = SimpleFileOptions::default().compression_method(compression);
    if let Some(level) = options.compression_level {
        base_opts = base_opts.compression_level(Some(i64::from(level)));
    }
    if let Some(password) = options.password.as_deref() {
        if password.is_empty() {
            return Err(ArchiveError::InvalidArgument(
                "ZIP encryption password must not be empty".to_owned(),
            ));
        }
        base_opts = base_opts.with_aes_encryption(AesMode::Aes256, password);
    }

    let mut entries_written = 0u64;
    let mut uncompressed_bytes = 0u64;

    {
        let mut writer = ZipWriter::new(staged.file_mut()?);
        for item in items {
            if item.is_dir {
                let dir_name = if item.archive_path.ends_with('/') {
                    item.archive_path
                } else {
                    format!("{}/", item.archive_path)
                };
                let dir_opts = SimpleFileOptions::default()
                    .compression_method(CompressionMethod::Stored)
                    .unix_permissions(0o755);
                writer.add_directory(dir_name, dir_opts).map_err(map_zip_error)?;
                entries_written += 1;
            } else {
                #[cfg(unix)]
                let file_opts = {
                    use std::os::unix::fs::PermissionsExt;
                    if let Ok(meta) = std::fs::metadata(&item.disk_path) {
                        base_opts.unix_permissions(meta.permissions().mode() & 0o0777)
                    } else {
                        base_opts
                    }
                };
                #[cfg(not(unix))]
                let file_opts = base_opts;
                writer
                    .start_file(&item.archive_path, file_opts)
                    .map_err(map_zip_error)?;
                let mut src = File::open(&item.disk_path)?;
                let copied = io::copy(&mut src, &mut writer)?;
                uncompressed_bytes = uncompressed_bytes.saturating_add(copied);
                entries_written += 1;
            }
        }
        writer.finish().map_err(map_zip_error)?;
    }

    staged.commit(None)?;
    let archive_bytes = std::fs::metadata(output_path)?.len();

    Ok(CreateSummary {
        format: ArchiveFormat::Zip,
        output_path: output_path.to_string_lossy().into_owned(),
        entries_written,
        uncompressed_bytes,
        archive_bytes,
        encrypted: options.password.is_some(),
    })
}

fn open_zip_entry<'a, R: Read + Seek>(
    archive: &'a mut ZipArchive<R>,
    index: usize,
    encrypted: bool,
    password: Option<&str>,
) -> Result<zip::read::ZipFile<'a, R>> {
    if encrypted {
        let Some(pw) = password else {
            return Err(ArchiveError::PasswordRequired(
                "ZIP entry is encrypted and requires a password".to_owned(),
            ));
        };
        archive
            .by_index_decrypt(index, pw.as_bytes())
            .map_err(map_zip_error)
    } else {
        archive.by_index(index).map_err(map_zip_error)
    }
}

fn map_zip_error(err: ZipError) -> ArchiveError {
    match err {
        ZipError::Io(io_err) => ArchiveError::from(io_err),
        ZipError::InvalidPassword => ArchiveError::InvalidPassword("invalid ZIP password".to_owned()),
        ZipError::UnsupportedArchive(msg) => {
            if msg.to_ascii_lowercase().contains("password") || msg.to_ascii_lowercase().contains("encrypt") {
                ArchiveError::PasswordRequired(msg.to_string())
            } else {
                ArchiveError::UnsupportedFormat(msg.to_string())
            }
        },
        ZipError::FileNotFound => ArchiveError::NotFound("ZIP entry not found".to_owned()),
        other => ArchiveError::CorruptArchive(other.to_string()),
    }
}

fn zip_datetime_to_epoch(dt: zip::DateTime) -> Option<i64> {
    let year = i64::from(dt.year());
    let month = i64::from(dt.month());
    let day = i64::from(dt.day());
    let hour = i64::from(dt.hour());
    let minute = i64::from(dt.minute());
    let second = i64::from(dt.second());
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Howard Hinnant's civil-to-days algorithm (UTC, proleptic Gregorian calendar).
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}
