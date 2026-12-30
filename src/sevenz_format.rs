//! Pure-Rust 7-Zip (`.7z`) archive creation, listing, single-entry reading, and hardened
//! extraction with AES-256 encryption support (`sevenz-rust2`).

#![forbid(unsafe_code)]

use std::cell::RefCell;
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use sevenz_rust2::encoder_options::{AesEncoderOptions, Lzma2Options};
use sevenz_rust2::{
    Archive as SevenZArchive, ArchiveEntry as SevenZEntry, ArchiveWriter, BlockDecoder, EncoderConfiguration,
    Password,
};

use crate::error::{ArchiveError, Result};
use crate::security::{
    BombGuard, CountingSeekReader, ResolvedLimits, ensure_safe_parent_dir, normalize_display_path,
    safe_join_under_root, validate_entry_path,
};
use crate::types::{
    ArchiveEntry, ArchiveFormat, ArchiveProgress, CreateOptions, CreateSummary, EntryContent, EntryKind,
    ExtractSummary,
};
use crate::util::{StagedOutputFile, build_entry_content, collect_sources};

/// Lists metadata for all entries in a 7z archive without extracting to disk.
pub fn list_sevenz_entries(
    path: &Path,
    password: Option<&str>,
    max_entries: Option<u64>,
) -> Result<Vec<ArchiveEntry>> {
    let limit = max_entries.unwrap_or(crate::security::DEFAULT_MAX_ENTRIES);
    if limit == 0 {
        return Err(ArchiveError::InvalidArgument(
            "max_entries must be greater than zero".to_owned(),
        ));
    }

    let pw = password_from_opt(password);
    let mut file = File::open(path)?;
    let archive = SevenZArchive::read_with_memory_limit(
        &mut file,
        &pw,
        sevenz_memory_limit_kb(crate::security::DEFAULT_MAX_TOTAL_BYTES),
    )
    .map_err(|err| map_7z_error(err, password.is_some()))?;
    if (archive.files.len() as u64) > limit {
        return Err(ArchiveError::LimitExceeded(format!(
            "7z archive has {} entries, exceeding max_entries ({limit})",
            archive.files.len()
        )));
    }

    let mut entries = Vec::with_capacity(archive.files.len());
    for (idx, file) in archive.files.iter().enumerate() {
        if file.is_anti_item() {
            continue;
        }
        let kind = if file.is_directory() {
            EntryKind::Directory
        } else {
            EntryKind::File
        };
        let modified_epoch_secs = nt_time_to_epoch(file.last_modified_date());
        let crc32 = if file.has_stream() {
            u32::try_from(file.crc).ok()
        } else {
            None
        };

        entries.push(ArchiveEntry {
            path: normalize_display_path(file.name()),
            kind,
            size: file.size(),
            compressed_size: 0,
            encrypted: archive.is_file_encrypted(idx),
            modified_epoch_secs,
            unix_mode: None,
            crc32,
            link_target: None,
        });
    }

    Ok(entries)
}

/// Reads a single regular file entry from a 7z archive into memory with bomb protection.
///
/// Only decodes the compression block containing the target entry; preceding entries within
/// a solid block are metered through [`BombGuard`] while being skipped.
pub fn read_sevenz_entry(
    archive_path: &Path,
    entry_path: &str,
    password: Option<&str>,
    limits: ResolvedLimits,
) -> Result<EntryContent> {
    let target_norm = normalize_display_path(entry_path);
    let pw = password_from_opt(password);
    let file = File::open(archive_path)?;
    let archive_file_len = file.metadata()?.len();
    let (mut counting, compressed_counter) = CountingSeekReader::new(file);
    let archive = SevenZArchive::read_with_memory_limit(
        &mut counting,
        &pw,
        sevenz_memory_limit_kb(limits.max_total_bytes),
    )
    .map_err(|err| map_7z_error(err, password.is_some()))?;

    if (archive.files.len() as u64) > limits.max_entries {
        return Err(ArchiveError::LimitExceeded(format!(
            "7z archive has {} entries, exceeding max_entries ({})",
            archive.files.len(),
            limits.max_entries
        )));
    }

    let (target_idx, display_path, is_dir, has_stream) =
        find_sevenz_target(&archive, entry_path, &target_norm)?;
    if is_dir {
        return Err(ArchiveError::InvalidArgument(format!(
            "entry `{entry_path}` is a directory, not a file"
        )));
    }
    if !has_stream {
        return Ok(build_entry_content(display_path, &[], crc32fast::hash(&[])));
    }

    let block_index = archive.stream_map.file_block_index[target_idx]
        .ok_or_else(|| ArchiveError::CorruptArchive(format!("7z entry `{entry_path}` has no data block")))?;

    compressed_counter.store(0, Ordering::Relaxed);
    let guard = RefCell::new(
        BombGuard::new(limits, Some(compressed_counter.clone()))
            .with_archive_compressed_bytes(archive_file_len),
    );
    let target_ptr = &archive.files[target_idx] as *const SevenZEntry;
    let outcome: RefCell<Option<Result<EntryContent>>> = RefCell::new(None);

    let decoder = BlockDecoder::new(1, block_index, &archive, &pw, &mut counting);
    let iter_res = decoder.for_each_entries(&mut |entry, data_reader| {
        let is_target = std::ptr::eq(entry as *const SevenZEntry, target_ptr);
        let entry_display = normalize_display_path(entry.name());
        let step: Result<bool> = (|| {
            let mut g = guard.borrow_mut();
            g.begin_entry(&entry_display, Some(entry.size()), None)?;
            if is_target {
                let (bytes, crc) = g.read_to_vec_bounded(&entry_display, &mut &mut *data_reader, None)?;
                *outcome.borrow_mut() = Some(Ok(build_entry_content(display_path.clone(), &bytes, crc)));
                Ok(false)
            } else {
                // Solid block: preceding entries must be decompressed; meter them strictly under BombGuard.
                let mut sink = io::sink();
                g.copy_bounded(&entry_display, &mut &mut *data_reader, &mut sink, None)?;
                Ok(true)
            }
        })();

        match step {
            Ok(cont) => Ok(cont),
            Err(err) => {
                *outcome.borrow_mut() = Some(Err(err));
                Ok(false)
            },
        }
    });

    if let Some(res) = outcome.into_inner() {
        return res;
    }

    iter_res.map_err(|err| map_7z_error(err, password.is_some()))?;
    Err(ArchiveError::NotFound(format!("entry `{entry_path}` not found in 7z archive")))
}

/// Extracts a single regular file entry from a 7z archive to `dest_path`.
pub fn extract_sevenz_entry(
    archive_path: &Path,
    entry_path: &str,
    dest_path: &Path,
    password: Option<&str>,
    limits: ResolvedLimits,
) -> Result<u64> {
    let target_norm = normalize_display_path(entry_path);
    let pw = password_from_opt(password);
    let file = File::open(archive_path)?;
    let archive_file_len = file.metadata()?.len();
    let (mut counting, compressed_counter) = CountingSeekReader::new(file);
    let archive = SevenZArchive::read_with_memory_limit(
        &mut counting,
        &pw,
        sevenz_memory_limit_kb(limits.max_total_bytes),
    )
    .map_err(|err| map_7z_error(err, password.is_some()))?;

    if (archive.files.len() as u64) > limits.max_entries {
        return Err(ArchiveError::LimitExceeded(format!(
            "7z archive has {} entries, exceeding max_entries ({})",
            archive.files.len(),
            limits.max_entries
        )));
    }

    let (target_idx, _display_path, is_dir, has_stream) =
        find_sevenz_target(&archive, entry_path, &target_norm)?;
    if is_dir {
        return Err(ArchiveError::InvalidArgument(format!(
            "entry `{entry_path}` is a directory, not a file"
        )));
    }
    if !has_stream {
        let staged = StagedOutputFile::create(dest_path, limits.overwrite, false)?;
        staged.commit(None)?;
        return Ok(0);
    }

    let block_index = archive.stream_map.file_block_index[target_idx]
        .ok_or_else(|| ArchiveError::CorruptArchive(format!("7z entry `{entry_path}` has no data block")))?;

    compressed_counter.store(0, Ordering::Relaxed);
    let guard = RefCell::new(
        BombGuard::new(limits, Some(compressed_counter.clone()))
            .with_archive_compressed_bytes(archive_file_len),
    );
    let target_ptr = &archive.files[target_idx] as *const SevenZEntry;
    let outcome: RefCell<Option<Result<u64>>> = RefCell::new(None);

    let decoder = BlockDecoder::new(1, block_index, &archive, &pw, &mut counting);
    let iter_res = decoder.for_each_entries(&mut |entry, data_reader| {
        let is_target = std::ptr::eq(entry as *const SevenZEntry, target_ptr);
        let entry_display = normalize_display_path(entry.name());
        let step: Result<bool> = (|| {
            let mut g = guard.borrow_mut();
            g.begin_entry(&entry_display, Some(entry.size()), None)?;
            if is_target {
                let mut staged = StagedOutputFile::create(dest_path, limits.overwrite, false)?;
                let (written, _) =
                    g.copy_bounded(&entry_display, &mut &mut *data_reader, &mut staged, None)?;
                staged.commit(None)?;
                *outcome.borrow_mut() = Some(Ok(written));
                Ok(false)
            } else {
                let mut sink = io::sink();
                g.copy_bounded(&entry_display, &mut &mut *data_reader, &mut sink, None)?;
                Ok(true)
            }
        })();

        match step {
            Ok(cont) => Ok(cont),
            Err(err) => {
                *outcome.borrow_mut() = Some(Err(err));
                Ok(false)
            },
        }
    });

    if let Some(res) = outcome.into_inner() {
        return res;
    }

    iter_res.map_err(|err| map_7z_error(err, password.is_some()))?;
    Err(ArchiveError::NotFound(format!("entry `{entry_path}` not found in 7z archive")))
}

/// Extracts an entire 7z archive into `dest_dir` with full Zip Slip and decompression bomb defense.
pub fn extract_sevenz_archive<F>(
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
    let pw = password_from_opt(password);
    let file = File::open(archive_path)?;
    let archive_file_len = file.metadata()?.len();
    let (mut counting, compressed_counter) = CountingSeekReader::new(file);
    let archive = SevenZArchive::read_with_memory_limit(
        &mut counting,
        &pw,
        sevenz_memory_limit_kb(limits.max_total_bytes),
    )
    .map_err(|err| map_7z_error(err, password.is_some()))?;

    let total_entries = archive.files.len() as u64;
    if total_entries > limits.max_entries {
        return Err(ArchiveError::LimitExceeded(format!(
            "7z archive has {total_entries} entries, exceeding max_entries ({})",
            limits.max_entries
        )));
    }

    compressed_counter.store(0, Ordering::Relaxed);
    let mut guard = BombGuard::new(limits, Some(compressed_counter.clone()))
        .with_archive_compressed_bytes(archive_file_len);
    let mut summary = ExtractSummary {
        format: ArchiveFormat::SevenZ,
        entries_processed: 0,
        files_extracted: 0,
        directories_created: 0,
        symlinks_created: 0,
        entries_skipped: 0,
        bytes_written: 0,
        last_entry: None,
    };

    for block_index in 0..archive.blocks.len() {
        // Reset per-block stream ratio window so every 16 KiB chunk inside `copy_bounded` enforces
        // per-block compression ratio mid-stream, while preserving cumulative `total_bytes` limits.
        compressed_counter.store(0, Ordering::Relaxed);
        guard.reset_stream_window();
        let mut captured_err: Option<ArchiveError> = None;

        let decoder = BlockDecoder::new(1, block_index, &archive, &pw, &mut counting);
        let iter_res = decoder.for_each_entries(&mut |entry, data_reader| {
            if entry.is_anti_item() {
                summary.entries_skipped += 1;
                return Ok(true);
            }

            let raw_name = entry.name();
            let display_path = normalize_display_path(raw_name);
            let step_res: Result<()> = (|| {
                let clean_rel = validate_entry_path(raw_name)?;
                guard.begin_entry(
                    &display_path,
                    if entry.is_directory() {
                        None
                    } else {
                        Some(entry.size())
                    },
                    None,
                )?;
                let out_path = safe_join_under_root(dest_dir, &clean_rel)?;

                if entry.is_directory() {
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
                    let mut staged = StagedOutputFile::create(&out_path, limits.overwrite, false)?;
                    let (written, _) =
                        guard.copy_bounded(&display_path, &mut &mut *data_reader, &mut staged, None)?;
                    staged.commit(None)?;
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
                Ok(())
            })();

            if let Err(err) = step_res {
                captured_err = Some(err);
                return Ok(false);
            }

            Ok(true)
        });

        if let Some(err) = captured_err {
            return Err(err);
        }
        iter_res.map_err(|err| map_7z_error(err, password.is_some()))?;
    }

    // Streamless entries (directories and empty 0-byte files not attached to a compression block).
    for (file_index, entry) in archive.files.iter().enumerate() {
        if archive.stream_map.file_block_index[file_index].is_some() {
            continue;
        }
        if entry.is_anti_item() {
            summary.entries_skipped += 1;
            continue;
        }

        let raw_name = entry.name();
        let display_path = normalize_display_path(raw_name);
        let clean_rel = validate_entry_path(raw_name)?;
        guard.begin_entry(&display_path, if entry.is_directory() { None } else { Some(0) }, None)?;
        let out_path = safe_join_under_root(dest_dir, &clean_rel)?;

        if entry.is_directory() {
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
            let staged = StagedOutputFile::create(&out_path, limits.overwrite, false)?;
            staged.commit(None)?;
            summary.files_extracted += 1;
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

    Ok(summary)
}

/// Creates a 7-Zip (`.7z`) archive with LZMA2 compression and optional AES-256 encryption.
pub fn create_sevenz_archive(
    sources: &[PathBuf],
    output_path: &Path,
    options: &CreateOptions,
) -> Result<CreateSummary> {
    let items = collect_sources(sources, options.follow_symlinks.unwrap_or(false))?;
    let mut staged = StagedOutputFile::create(output_path, true, false)?;

    let lzma_level = options.compression_level.unwrap_or(5).clamp(0, 9) as u32;
    let lzma2 = EncoderConfiguration::from(Lzma2Options::from_level(lzma_level));

    let encrypted = if let Some(password) = options.password.as_deref() {
        if password.is_empty() {
            return Err(ArchiveError::InvalidArgument(
                "7z encryption password must not be empty".to_owned(),
            ));
        }
        true
    } else {
        false
    };

    let mut entries_written = 0u64;
    let mut uncompressed_bytes = 0u64;

    {
        let mut writer = ArchiveWriter::new(staged.file_mut()?).map_err(|err| map_7z_error(err, false))?;
        if let Some(password) = options.password.as_deref() {
            let aes = EncoderConfiguration::from(AesEncoderOptions::new(Password::from(password)));
            writer.set_content_methods(vec![aes, lzma2]);
            writer.set_encrypt_header(true);
        } else {
            writer.set_content_methods(vec![lzma2]);
        }

        for item in items {
            if item.is_dir {
                let entry = SevenZEntry::new_directory(&item.archive_path);
                writer
                    .push_archive_entry::<File>(entry, None)
                    .map_err(|err| map_7z_error(err, encrypted))?;
                entries_written += 1;
            } else {
                let entry = SevenZEntry::from_path(&item.disk_path, item.archive_path);
                let src = File::open(&item.disk_path)?;
                writer
                    .push_archive_entry(entry, Some(src))
                    .map_err(|err| map_7z_error(err, encrypted))?;
                uncompressed_bytes = uncompressed_bytes.saturating_add(item.size);
                entries_written += 1;
            }
        }

        writer.finish()?;
    }

    staged.commit(None)?;
    let archive_bytes = std::fs::metadata(output_path)?.len();

    Ok(CreateSummary {
        format: ArchiveFormat::SevenZ,
        output_path: output_path.to_string_lossy().into_owned(),
        entries_written,
        uncompressed_bytes,
        archive_bytes,
        encrypted,
    })
}

fn find_sevenz_target(
    archive: &SevenZArchive,
    entry_path: &str,
    target_norm: &str,
) -> Result<(usize, String, bool, bool)> {
    for (idx, file) in archive.files.iter().enumerate() {
        if file.is_anti_item() {
            continue;
        }
        let raw_name = file.name();
        let display_path = normalize_display_path(raw_name);
        if raw_name == entry_path || display_path == target_norm {
            return Ok((idx, display_path, file.is_directory(), file.has_stream()));
        }
    }
    Err(ArchiveError::NotFound(format!("entry `{entry_path}` not found in 7z archive")))
}

fn password_from_opt(password: Option<&str>) -> Password {
    match password {
        Some(pw) => Password::from(pw),
        None => Password::empty(),
    }
}

fn nt_time_to_epoch(nt: sevenz_rust2::NtTime) -> Option<i64> {
    let raw = u64::from(nt);
    let unix_epoch_raw = u64::from(sevenz_rust2::NtTime::UNIX_EPOCH);
    if raw < unix_epoch_raw {
        return None;
    }
    i64::try_from((raw - unix_epoch_raw) / 10_000_000).ok()
}

fn sevenz_memory_limit_kb(max_total_bytes: u64) -> usize {
    // Allow at least 64 MiB for standard LZMA2 dictionaries (presets 0..=9), capped at 256 MiB.
    const MIN_KB: usize = 64 * 1024;
    const MAX_KB: usize = 256 * 1024;
    usize::try_from(max_total_bytes / 1024)
        .unwrap_or(MAX_KB)
        .clamp(MIN_KB, MAX_KB)
}

fn map_7z_error(err: sevenz_rust2::Error, had_password: bool) -> ArchiveError {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("password") || lower.contains("decrypt") || lower.contains("maybe wrong password") {
        if had_password {
            ArchiveError::InvalidPassword(msg)
        } else {
            ArchiveError::PasswordRequired(msg)
        }
    } else if lower.contains("memory limit") || lower.contains("entry limit") {
        ArchiveError::LimitExceeded(msg)
    } else if lower.contains("unsupported") {
        ArchiveError::UnsupportedFormat(msg)
    } else {
        ArchiveError::CorruptArchive(msg)
    }
}
