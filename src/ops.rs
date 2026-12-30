//! Unified high-level multi-format archive operations dispatching across ZIP, TAR(+gz/zst/bz2/xz), and 7z.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};

use crate::detect::{detect_format, detect_from_extension};
use crate::error::{ArchiveError, Result};
use crate::security::ResolvedLimits;
use crate::sevenz_format::{
    create_sevenz_archive, extract_sevenz_archive, extract_sevenz_entry, list_sevenz_entries,
    read_sevenz_entry,
};
use crate::tar_format::{
    create_tar_archive, extract_tar_archive, extract_tar_entry, list_tar_entries, read_tar_entry,
};
use crate::tree::try_build_virtual_tree;
use crate::types::{
    ArchiveEntry, ArchiveFormat, ArchiveProgress, BrowseTreeOptions, CreateOptions, CreateSummary,
    EngineInfo, EntryContent, ExtractOptions, ExtractSummary, ListOptions, ReadEntryOptions, TreeNode,
};
use crate::zip_format::{
    create_zip_archive, extract_zip_archive, extract_zip_entry, list_zip_entries, read_zip_entry,
};

/// Returns metadata describing the embedded pure-Rust `libarchiver` engine.
pub fn engine_info() -> EngineInfo {
    EngineInfo {
        name: "libarchiver".to_owned(),
        version: env!("CARGO_PKG_VERSION").to_owned(),
        pure_rust: true,
        supported_formats: vec![
            "zip".to_owned(),
            "tar".to_owned(),
            "tar.gz".to_owned(),
            "tar.zst".to_owned(),
            "tar.bz2".to_owned(),
            "tar.xz".to_owned(),
            "7z".to_owned(),
            "age".to_owned(),
        ],
        encryption_schemes: vec![
            "zip-aes256".to_owned(),
            "7z-aes256".to_owned(),
            "age-scrypt".to_owned(),
            "age-x25519".to_owned(),
        ],
    }
}

/// Lists flat entry metadata from any supported archive without extracting to disk.
pub fn list_entries(path: &Path, options: &ListOptions) -> Result<Vec<ArchiveEntry>> {
    let format = resolve_read_format(path, options.format)?;
    match format {
        ArchiveFormat::Zip => list_zip_entries(path, options.max_entries),
        ArchiveFormat::Tar
        | ArchiveFormat::TarGz
        | ArchiveFormat::TarZst
        | ArchiveFormat::TarBz2
        | ArchiveFormat::TarXz => list_tar_entries(path, format, options.max_entries),
        ArchiveFormat::SevenZ => list_sevenz_entries(path, options.password.as_deref(), options.max_entries),
        ArchiveFormat::Age => Err(ArchiveError::UnsupportedFormat(
            "file is an `age` encrypted container; decrypt it or use extract_encrypted_archive".to_owned(),
        )),
    }
}

/// Builds a sorted hierarchical virtual directory tree from an archive without extracting to disk.
pub fn browse_tree(path: &Path, options: &BrowseTreeOptions) -> Result<TreeNode> {
    let list_opts = ListOptions {
        password: options.password.clone(),
        format: options.format,
        max_entries: options.max_entries,
    };
    let entries = list_entries(path, &list_opts)?;
    try_build_virtual_tree(&entries, options.prefix.as_deref())
}

/// Reads a single regular file entry into memory with bomb and size limit enforcement.
pub fn read_entry(archive_path: &Path, entry_path: &str, options: &ReadEntryOptions) -> Result<EntryContent> {
    let format = resolve_read_format(archive_path, options.format)?;
    let limits = ResolvedLimits::resolve(options.limits.clone())?;
    match format {
        ArchiveFormat::Zip => read_zip_entry(archive_path, entry_path, options.password.as_deref(), limits),
        ArchiveFormat::Tar
        | ArchiveFormat::TarGz
        | ArchiveFormat::TarZst
        | ArchiveFormat::TarBz2
        | ArchiveFormat::TarXz => read_tar_entry(archive_path, format, entry_path, limits),
        ArchiveFormat::SevenZ => {
            read_sevenz_entry(archive_path, entry_path, options.password.as_deref(), limits)
        },
        ArchiveFormat::Age => Err(ArchiveError::UnsupportedFormat(
            "file is an `age` encrypted container; decrypt it first".to_owned(),
        )),
    }
}

/// Extracts a single regular file entry from an archive to `dest_path` with bomb and size protection.
pub fn extract_entry(
    archive_path: &Path,
    entry_path: &str,
    dest_path: &Path,
    options: &ExtractOptions,
) -> Result<u64> {
    let format = resolve_read_format(archive_path, options.format)?;
    let limits = ResolvedLimits::resolve(options.limits.clone())?;
    match format {
        ArchiveFormat::Zip => {
            extract_zip_entry(archive_path, entry_path, dest_path, options.password.as_deref(), limits)
        },
        ArchiveFormat::Tar
        | ArchiveFormat::TarGz
        | ArchiveFormat::TarZst
        | ArchiveFormat::TarBz2
        | ArchiveFormat::TarXz => extract_tar_entry(archive_path, format, entry_path, dest_path, limits),
        ArchiveFormat::SevenZ => {
            extract_sevenz_entry(archive_path, entry_path, dest_path, options.password.as_deref(), limits)
        },
        ArchiveFormat::Age => Err(ArchiveError::UnsupportedFormat(
            "file is an `age` encrypted container; decrypt it first".to_owned(),
        )),
    }
}

/// Extracts an entire archive into `dest_dir` with hardened Zip Slip, symlink, and bomb protection.
pub fn extract_archive(
    archive_path: &Path,
    dest_dir: &Path,
    options: &ExtractOptions,
) -> Result<ExtractSummary> {
    extract_archive_with_progress(archive_path, dest_dir, options, |_| {})
}

/// Extracts an entire archive into `dest_dir`, invoking `on_progress` after each entry.
pub fn extract_archive_with_progress<F>(
    archive_path: &Path,
    dest_dir: &Path,
    options: &ExtractOptions,
    on_progress: F,
) -> Result<ExtractSummary>
where
    F: FnMut(ArchiveProgress),
{
    let format = resolve_read_format(archive_path, options.format)?;
    let limits = ResolvedLimits::resolve(options.limits.clone())?;
    match format {
        ArchiveFormat::Zip => {
            extract_zip_archive(archive_path, dest_dir, options.password.as_deref(), limits, on_progress)
        },
        ArchiveFormat::Tar
        | ArchiveFormat::TarGz
        | ArchiveFormat::TarZst
        | ArchiveFormat::TarBz2
        | ArchiveFormat::TarXz => extract_tar_archive(archive_path, format, dest_dir, limits, on_progress),
        ArchiveFormat::SevenZ => {
            extract_sevenz_archive(archive_path, dest_dir, options.password.as_deref(), limits, on_progress)
        },
        ArchiveFormat::Age => Err(ArchiveError::UnsupportedFormat(
            "file is an `age` encrypted container; use extract_encrypted_archive".to_owned(),
        )),
    }
}

/// Creates a new archive in any supported format (ZIP, TAR, TAR.GZ, TAR.ZST, TAR.BZ2, TAR.XZ, 7z).
pub fn create_archive(
    sources: &[PathBuf],
    output_path: &Path,
    options: &CreateOptions,
) -> Result<CreateSummary> {
    let format = match options.format {
        Some(fmt) => fmt,
        None => {
            let name = output_path.file_name().and_then(|s| s.to_str()).ok_or_else(|| {
                ArchiveError::UnsupportedFormat(format!(
                    "cannot infer archive format from output path `{}`",
                    output_path.display()
                ))
            })?;
            detect_from_extension(name).ok_or_else(|| {
                ArchiveError::UnsupportedFormat(format!(
                    "unrecognized archive extension for output path `{}`",
                    output_path.display()
                ))
            })?
        },
    };

    match format {
        ArchiveFormat::Zip => create_zip_archive(sources, output_path, options),
        ArchiveFormat::Tar
        | ArchiveFormat::TarGz
        | ArchiveFormat::TarZst
        | ArchiveFormat::TarBz2
        | ArchiveFormat::TarXz => create_tar_archive(sources, output_path, format, options),
        ArchiveFormat::SevenZ => create_sevenz_archive(sources, output_path, options),
        ArchiveFormat::Age => Err(ArchiveError::UnsupportedFormat(
            "use create_encrypted_archive for `.age` encrypted archives".to_owned(),
        )),
    }
}

fn resolve_read_format(path: &Path, explicit: Option<ArchiveFormat>) -> Result<ArchiveFormat> {
    if let Some(fmt) = explicit {
        return Ok(fmt);
    }
    let detected = detect_format(path)?;
    detected.format.ok_or_else(|| {
        ArchiveError::UnsupportedFormat(format!(
            "unable to detect supported archive format for `{}`",
            path.display()
        ))
    })
}
