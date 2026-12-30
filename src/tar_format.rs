//! Pure-Rust TAR archive support across uncompressed `.tar`, `.tar.gz`/`.tgz`,
//! `.tar.zst`, `.tar.bz2`, and `.tar.xz` with streaming bomb and Zip Slip protection.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use bzip2::Compression as BzCompression;
use bzip2::read::BzDecoder;
use bzip2::write::BzEncoder;
use flate2::Compression as GzCompression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use lzma_rust2::{XzOptions, XzReader, XzWriter};
use tar::{Archive as TarArchive, Builder as TarBuilder, EntryType};

use crate::error::{ArchiveError, Result};
use crate::security::{
    BombGuard, BoundedDecompressReader, CountingReader, ResolvedLimits, SymlinkAction,
    ensure_safe_parent_dir, has_windows_drive_prefix, map_reader_io_error, normalize_display_path,
    safe_join_under_root, validate_entry_path, validate_symlink_target, verify_created_symlink_within_root,
};
use crate::types::{
    ArchiveEntry, ArchiveFormat, ArchiveProgress, CreateOptions, CreateSummary, EntryContent, EntryKind,
    ExtractLimits, ExtractSummary,
};
use crate::util::{
    CollectedSource, StagedOutputFile, build_entry_content, collect_sources, create_hardlink_on_disk,
    create_symlink_on_disk,
};

/// Lists metadata for all entries in a TAR (or compressed TAR) archive without extracting.
pub fn list_tar_entries(
    path: &Path,
    format: ArchiveFormat,
    max_entries: Option<u64>,
) -> Result<Vec<ArchiveEntry>> {
    let limits = ResolvedLimits::resolve(Some(ExtractLimits {
        max_entries,
        ..Default::default()
    }))?;
    let file = File::open(path)?;
    let (reader, counter) = open_tar_decoder(BufReader::new(file), format)?;
    let bounded = BoundedDecompressReader::new(reader, counter, limits);
    list_tar_entries_from_reader(bounded, Some(limits.max_entries))
}

/// Lists TAR entries from an arbitrary uncompressed TAR byte stream.
pub fn list_tar_entries_from_reader<R: Read>(
    reader: R,
    max_entries: Option<u64>,
) -> Result<Vec<ArchiveEntry>> {
    let limit = max_entries.unwrap_or(crate::security::DEFAULT_MAX_ENTRIES);
    if limit == 0 {
        return Err(ArchiveError::InvalidArgument(
            "max_entries must be greater than zero".to_owned(),
        ));
    }

    let mut archive = TarArchive::new(reader);
    let mut out = Vec::new();

    for entry_res in archive.entries().map_err(map_reader_io_error)? {
        let entry = entry_res.map_err(map_reader_io_error)?;
        let header = entry.header();
        let entry_type = header.entry_type();
        if is_tar_metadata_entry(entry_type) {
            continue;
        }
        if (out.len() as u64) >= limit {
            return Err(ArchiveError::LimitExceeded(format!(
                "TAR archive exceeds max_entries ({limit})"
            )));
        }

        let raw_path = entry
            .path()
            .map_err(map_reader_io_error)?
            .to_string_lossy()
            .into_owned();
        let kind = map_tar_entry_kind(entry_type);
        let link_target = entry
            .link_name()
            .map_err(map_reader_io_error)?
            .map(|p| p.to_string_lossy().into_owned());
        // `entry.size()` reflects PAX extended size overrides rather than the legacy 12-byte header.
        let size = entry.size();
        let modified_epoch_secs = header.mtime().ok().and_then(|v| i64::try_from(v).ok());
        let unix_mode = header.mode().ok();

        out.push(ArchiveEntry {
            path: normalize_display_path(&raw_path),
            kind,
            size,
            compressed_size: 0,
            encrypted: false,
            modified_epoch_secs,
            unix_mode,
            crc32: None,
            link_target,
        });
    }

    Ok(out)
}

/// Reads a single regular file entry from a TAR (or compressed TAR) archive into memory.
pub fn read_tar_entry(
    archive_path: &Path,
    format: ArchiveFormat,
    entry_path: &str,
    limits: ResolvedLimits,
) -> Result<EntryContent> {
    let file = File::open(archive_path)?;
    let (reader, counter) = open_tar_decoder(BufReader::new(file), format)?;
    read_tar_entry_from_reader(reader, counter, entry_path, limits)
}

/// Reads a single regular file entry from a TAR stream with bomb protection.
pub fn read_tar_entry_from_reader<R: Read>(
    reader: R,
    compressed_counter: Option<Arc<AtomicU64>>,
    entry_path: &str,
    limits: ResolvedLimits,
) -> Result<EntryContent> {
    let target_norm = normalize_display_path(entry_path);
    let bounded = BoundedDecompressReader::new(reader, compressed_counter.clone(), limits);
    let mut archive = TarArchive::new(bounded);
    let mut guard = BombGuard::new(limits, compressed_counter);
    let mut scanned_entries: u64 = 0;

    for entry_res in archive.entries().map_err(map_reader_io_error)? {
        let mut entry = entry_res.map_err(map_reader_io_error)?;
        let entry_type = entry.header().entry_type();
        if is_tar_metadata_entry(entry_type) {
            continue;
        }
        scanned_entries = scanned_entries.saturating_add(1);
        if scanned_entries > limits.max_entries {
            return Err(ArchiveError::LimitExceeded(format!(
                "TAR archive exceeds max_entries ({})",
                limits.max_entries
            )));
        }

        let raw_path = entry
            .path()
            .map_err(map_reader_io_error)?
            .to_string_lossy()
            .into_owned();
        let display_path = normalize_display_path(&raw_path);
        let declared_size = entry.size();

        if raw_path == entry_path || display_path == target_norm {
            if !entry_type.is_file() {
                return Err(ArchiveError::InvalidArgument(format!(
                    "entry `{entry_path}` is not a regular file"
                )));
            }
            guard.begin_entry(&display_path, Some(declared_size), None)?;
            let (bytes, crc) = guard.read_to_vec_bounded(&display_path, &mut entry, None)?;
            if (bytes.len() as u64) != declared_size {
                return Err(ArchiveError::CorruptArchive(format!(
                    "TAR entry `{display_path}` truncated: expected {declared_size} bytes, got {}",
                    bytes.len()
                )));
            }
            return Ok(build_entry_content(display_path, &bytes, crc));
        }
    }

    Err(ArchiveError::NotFound(format!("entry `{entry_path}` not found in TAR archive")))
}

/// Extracts a single regular file entry from a TAR (or compressed TAR) archive to `dest_path`.
pub fn extract_tar_entry(
    archive_path: &Path,
    format: ArchiveFormat,
    entry_path: &str,
    dest_path: &Path,
    limits: ResolvedLimits,
) -> Result<u64> {
    let file = File::open(archive_path)?;
    let (reader, counter) = open_tar_decoder(BufReader::new(file), format)?;
    let target_norm = normalize_display_path(entry_path);
    let bounded = BoundedDecompressReader::new(reader, counter.clone(), limits);
    let mut archive = TarArchive::new(bounded);
    let mut guard = BombGuard::new(limits, counter);
    let mut scanned_entries: u64 = 0;

    for entry_res in archive.entries().map_err(map_reader_io_error)? {
        let mut entry = entry_res.map_err(map_reader_io_error)?;
        let entry_type = entry.header().entry_type();
        if is_tar_metadata_entry(entry_type) {
            continue;
        }
        scanned_entries = scanned_entries.saturating_add(1);
        if scanned_entries > limits.max_entries {
            return Err(ArchiveError::LimitExceeded(format!(
                "TAR archive exceeds max_entries ({})",
                limits.max_entries
            )));
        }

        let raw_path = entry
            .path()
            .map_err(map_reader_io_error)?
            .to_string_lossy()
            .into_owned();
        let display_path = normalize_display_path(&raw_path);
        let declared_size = entry.size();
        let unix_mode = entry.header().mode().ok();

        if raw_path == entry_path || display_path == target_norm {
            if !entry_type.is_file() {
                return Err(ArchiveError::InvalidArgument(format!(
                    "entry `{entry_path}` is not a regular file"
                )));
            }
            guard.begin_entry(&display_path, Some(declared_size), None)?;
            let mut staged = StagedOutputFile::create(dest_path, limits.overwrite, false)?;
            let (written, _) = guard.copy_bounded(&display_path, &mut entry, &mut staged, None)?;
            if written != declared_size {
                return Err(ArchiveError::CorruptArchive(format!(
                    "TAR entry `{display_path}` truncated: expected {declared_size} bytes, got {written}"
                )));
            }
            staged.commit(unix_mode)?;
            return Ok(written);
        }
    }

    Err(ArchiveError::NotFound(format!("entry `{entry_path}` not found in TAR archive")))
}

/// Extracts a TAR (or compressed TAR) archive to `dest_dir` with full Zip Slip, symlink/hardlink,
/// and streaming decompression bomb protection.
pub fn extract_tar_archive<F>(
    archive_path: &Path,
    format: ArchiveFormat,
    dest_dir: &Path,
    limits: ResolvedLimits,
    on_progress: F,
) -> Result<ExtractSummary>
where
    F: FnMut(ArchiveProgress),
{
    let file = File::open(archive_path)?;
    let (reader, counter) = open_tar_decoder(BufReader::new(file), format)?;
    extract_tar_from_reader(reader, format, counter, dest_dir, limits, on_progress)
}

/// Extracts an uncompressed TAR stream into `dest_dir` with full security guards.
///
/// Used both by direct TAR extraction and by streaming `age`-encrypted TAR+Zstd extraction.
pub fn extract_tar_from_reader<R, F>(
    reader: R,
    reported_format: ArchiveFormat,
    compressed_counter: Option<Arc<AtomicU64>>,
    dest_dir: &Path,
    limits: ResolvedLimits,
    on_progress: F,
) -> Result<ExtractSummary>
where
    R: Read,
    F: FnMut(ArchiveProgress),
{
    let (summary, _bounded) = extract_tar_from_reader_returning(
        reader,
        reported_format,
        compressed_counter,
        dest_dir,
        limits,
        on_progress,
    )?;
    Ok(summary)
}

/// Extracts a TAR stream into `dest_dir` and returns the remaining bounded reader so callers
/// (such as `extract_encrypted_archive`) can authenticate trailing codec/AEAD frames to EOF.
pub(crate) fn extract_tar_from_reader_returning<R, F>(
    reader: R,
    reported_format: ArchiveFormat,
    compressed_counter: Option<Arc<AtomicU64>>,
    dest_dir: &Path,
    limits: ResolvedLimits,
    mut on_progress: F,
) -> Result<(ExtractSummary, BoundedDecompressReader<R>)>
where
    R: Read,
    F: FnMut(ArchiveProgress),
{
    std::fs::create_dir_all(dest_dir)?;
    let bounded = BoundedDecompressReader::new(reader, compressed_counter.clone(), limits);
    let mut archive = TarArchive::new(bounded);
    let mut guard = BombGuard::new(limits, compressed_counter);
    let mut extracted_files: HashSet<PathBuf> = HashSet::new();
    let mut created_symlinks: Vec<PathBuf> = Vec::new();

    let mut summary = ExtractSummary {
        format: reported_format,
        entries_processed: 0,
        files_extracted: 0,
        directories_created: 0,
        symlinks_created: 0,
        entries_skipped: 0,
        bytes_written: 0,
        last_entry: None,
    };

    {
        for entry_res in archive.entries().map_err(map_reader_io_error)? {
            let mut entry = entry_res.map_err(map_reader_io_error)?;
            let entry_type = entry.header().entry_type();

            if is_tar_metadata_entry(entry_type) {
                continue;
            }

            let raw_path = entry
                .path()
                .map_err(map_reader_io_error)?
                .to_string_lossy()
                .into_owned();
            let display_path = normalize_display_path(&raw_path);
            let declared_size = entry.size();
            let unix_mode = entry.header().mode().ok();
            let link_target = entry
                .link_name()
                .map_err(map_reader_io_error)?
                .map(|p| p.to_string_lossy().into_owned());

            // Benign root directory entry (e.g. `.` or `./` emitted by `tar -cf out.tar .`).
            if entry_type.is_dir() && is_benign_root_dir(&raw_path) {
                guard.begin_entry(&display_path, None, None)?;
                summary.entries_processed += 1;
                continue;
            }

            let clean_rel = validate_entry_path(&raw_path)?;
            guard.begin_entry(
                &display_path,
                if entry_type.is_file() {
                    Some(declared_size)
                } else {
                    None
                },
                None,
            )?;

            let out_path = safe_join_under_root(dest_dir, &clean_rel)?;

            if entry_type.is_symlink() || entry_type.is_hard_link() {
                let is_hardlink = entry_type.is_hard_link();
                let raw_target = link_target.unwrap_or_default();
                match validate_symlink_target(
                    dest_dir,
                    &clean_rel,
                    &raw_target,
                    is_hardlink,
                    limits.symlink_policy,
                )? {
                    SymlinkAction::Skip => {
                        summary.entries_skipped += 1;
                    },
                    SymlinkAction::Allow(clean_target) => {
                        ensure_safe_parent_dir(dest_dir, &out_path)?;
                        if is_hardlink {
                            if !extracted_files.contains(&clean_target) {
                                return Err(ArchiveError::PathTraversal(format!(
                                    "hardlink `{display_path}` -> `{raw_target}` must target a regular file extracted by this archive"
                                )));
                            }
                            let target_abs = safe_join_under_root(dest_dir, &clean_target)?;
                            let target_meta = std::fs::symlink_metadata(&target_abs)?;
                            if !target_meta.file_type().is_file() {
                                return Err(ArchiveError::PathTraversal(format!(
                                    "hardlink `{display_path}` -> `{raw_target}` target is not a regular file"
                                )));
                            }
                            create_hardlink_on_disk(&target_abs, &out_path, limits.overwrite)?;
                        } else {
                            create_symlink_on_disk(&out_path, &clean_target, limits.overwrite)?;
                            created_symlinks.push(out_path.clone());
                        }
                        summary.symlinks_created += 1;
                    },
                }
            } else if entry_type.is_dir() {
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
            } else if entry_type.is_file() {
                ensure_safe_parent_dir(dest_dir, &out_path)?;
                let mut staged = StagedOutputFile::create(&out_path, limits.overwrite, false)?;
                let (written, _) = guard.copy_bounded(&display_path, &mut entry, &mut staged, None)?;
                if written != declared_size {
                    return Err(ArchiveError::CorruptArchive(format!(
                        "TAR entry `{display_path}` truncated: expected {declared_size} bytes, got {written}"
                    )));
                }
                staged.commit(unix_mode)?;
                extracted_files.insert(clean_rel);
                summary.files_extracted += 1;
                summary.bytes_written = summary.bytes_written.saturating_add(written);
            } else {
                // Skip character/block devices and FIFOs for safety.
                summary.entries_skipped += 1;
            }

            summary.entries_processed += 1;
            summary.last_entry = Some(display_path.clone());
            on_progress(ArchiveProgress {
                entries_processed: summary.entries_processed,
                total_entries: None,
                bytes_written: summary.bytes_written,
                current_entry: display_path,
            });
        }
    }

    for link_path in &created_symlinks {
        if let Err(err) = verify_created_symlink_within_root(dest_dir, link_path) {
            for created in &created_symlinks {
                let _ = std::fs::remove_file(created);
            }
            return Err(err);
        }
    }

    Ok((summary, archive.into_inner()))
}

/// Creates a `.tar`, `.tar.gz`, `.tar.zst`, `.tar.bz2`, or `.tar.xz` archive from source paths.
pub fn create_tar_archive(
    sources: &[PathBuf],
    output_path: &Path,
    format: ArchiveFormat,
    options: &CreateOptions,
) -> Result<CreateSummary> {
    if options.password.is_some() {
        return Err(ArchiveError::InvalidArgument(
            "TAR formats do not support password encryption directly; use create_encrypted_archive (TAR+Zstd+age), ZIP, or 7z".to_owned(),
        ));
    }

    let follow = options.follow_symlinks.unwrap_or(false);
    let items = collect_sources(sources, follow)?;
    let mut staged = StagedOutputFile::create(output_path, true, false)?;
    let level = options.compression_level;

    let (entries_written, uncompressed_bytes) = {
        let writer = BufWriter::new(staged.file_mut()?);
        match format {
            ArchiveFormat::Tar => {
                let (entries, bytes, mut inner) = write_tar_items_returning(writer, &items)?;
                inner.flush()?;
                (entries, bytes)
            },
            ArchiveFormat::TarGz => {
                let gz_level =
                    level.map_or_else(GzCompression::default, |l| GzCompression::new(l.clamp(0, 9) as u32));
                let mut encoder = GzEncoder::new(writer, gz_level);
                let stats = write_tar_items(&mut encoder, &items)?;
                let mut inner = encoder.finish()?;
                inner.flush()?;
                stats
            },
            ArchiveFormat::TarZst => {
                let zstd_level = level.unwrap_or(3).clamp(1, 19);
                let mut encoder = zstd::stream::write::Encoder::new(writer, zstd_level)?;
                let stats = write_tar_items(&mut encoder, &items)?;
                let mut inner = encoder.finish()?;
                inner.flush()?;
                stats
            },
            ArchiveFormat::TarBz2 => {
                let bz_level =
                    level.map_or_else(BzCompression::default, |l| BzCompression::new(l.clamp(1, 9) as u32));
                let mut encoder = BzEncoder::new(writer, bz_level);
                let stats = write_tar_items(&mut encoder, &items)?;
                let mut inner = encoder.finish()?;
                inner.flush()?;
                stats
            },
            ArchiveFormat::TarXz => {
                let preset = level.unwrap_or(6).clamp(0, 9) as u32;
                let xz_opts = XzOptions::with_preset(preset);
                let mut encoder =
                    XzWriter::new(writer, xz_opts).map_err(|err| ArchiveError::Io(err.to_string()))?;
                let stats = write_tar_items(&mut encoder, &items)?;
                let mut inner = encoder
                    .finish()
                    .map_err(|err| ArchiveError::Io(err.to_string()))?;
                inner.flush()?;
                stats
            },
            other => {
                return Err(ArchiveError::UnsupportedFormat(format!(
                    "format `{}` is not a TAR archive format",
                    other.as_str()
                )));
            },
        }
    };

    staged.commit(None)?;
    let archive_bytes = std::fs::metadata(output_path)?.len();
    Ok(CreateSummary {
        format,
        output_path: output_path.to_string_lossy().into_owned(),
        entries_written,
        uncompressed_bytes,
        archive_bytes,
        encrypted: false,
    })
}

/// Writes source files and directories into any TAR writer, returning `(entries_written, uncompressed_bytes)`.
pub fn write_tar_stream<W: Write>(
    writer: W,
    sources: &[PathBuf],
    follow_symlinks: bool,
) -> Result<(u64, u64)> {
    let items = collect_sources(sources, follow_symlinks)?;
    write_tar_items(writer, &items)
}

pub(crate) fn write_tar_items<W: Write>(writer: W, items: &[CollectedSource]) -> Result<(u64, u64)> {
    let (entries, bytes, _) = write_tar_items_returning(writer, items)?;
    Ok((entries, bytes))
}

fn write_tar_items_returning<W: Write>(writer: W, items: &[CollectedSource]) -> Result<(u64, u64, W)> {
    let mut builder = TarBuilder::new(writer);
    let mut entries_written = 0u64;
    let mut uncompressed_bytes = 0u64;

    for item in items {
        if item.is_dir {
            builder.append_dir(&item.archive_path, &item.disk_path)?;
            entries_written += 1;
        } else {
            let mut file = File::open(&item.disk_path)?;
            builder.append_file(&item.archive_path, &mut file)?;
            uncompressed_bytes = uncompressed_bytes.saturating_add(item.size);
            entries_written += 1;
        }
    }

    let inner = builder.into_inner()?;
    Ok((entries_written, uncompressed_bytes, inner))
}

fn open_tar_decoder<R: Read + 'static>(
    reader: R,
    format: ArchiveFormat,
) -> Result<(Box<dyn Read>, Option<Arc<AtomicU64>>)> {
    match format {
        ArchiveFormat::Tar => Ok((Box::new(reader), None)),
        ArchiveFormat::TarGz => {
            let (counting, counter) = CountingReader::new(reader);
            Ok((Box::new(GzDecoder::new(counting)), Some(counter)))
        },
        ArchiveFormat::TarZst => {
            let (counting, counter) = CountingReader::new(reader);
            let dec = zstd::stream::read::Decoder::new(counting)?;
            Ok((Box::new(dec), Some(counter)))
        },
        ArchiveFormat::TarBz2 => {
            let (counting, counter) = CountingReader::new(reader);
            Ok((Box::new(BzDecoder::new(counting)), Some(counter)))
        },
        ArchiveFormat::TarXz => {
            let (counting, counter) = CountingReader::new(reader);
            Ok((Box::new(XzReader::new(counting, true)), Some(counter)))
        },
        other => Err(ArchiveError::UnsupportedFormat(format!(
            "format `{}` is not a TAR archive format",
            other.as_str()
        ))),
    }
}

fn is_tar_metadata_entry(entry_type: EntryType) -> bool {
    matches!(
        entry_type,
        EntryType::XHeader | EntryType::XGlobalHeader | EntryType::GNULongName | EntryType::GNULongLink
    )
}

fn is_benign_root_dir(raw: &str) -> bool {
    if raw.is_empty()
        || raw.contains('\0')
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || has_windows_drive_prefix(raw)
    {
        return false;
    }
    raw.split(['/', '\\']).all(|seg| seg.is_empty() || seg == ".")
}

fn map_tar_entry_kind(entry_type: EntryType) -> EntryKind {
    if entry_type.is_file() {
        EntryKind::File
    } else if entry_type.is_dir() {
        EntryKind::Directory
    } else if entry_type.is_symlink() {
        EntryKind::Symlink
    } else if entry_type.is_hard_link() {
        EntryKind::Hardlink
    } else {
        EntryKind::Other
    }
}
