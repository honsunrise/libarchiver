//! Archive format auto-detection using magic bytes with filename extension fallback.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::error::Result;
use crate::types::{ArchiveFormat, FormatDetectionResult};

const ZIP_LOCAL_HEADER: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];
const ZIP_EMPTY_ARCHIVE: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
const ZIP_SPANNED_ARCHIVE: [u8; 4] = [0x50, 0x4B, 0x07, 0x08];
const SEVENZ_MAGIC: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
const GZIP_MAGIC: [u8; 2] = [0x1F, 0x8B];
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const BZIP2_MAGIC: [u8; 3] = [0x42, 0x5A, 0x68];
const XZ_MAGIC: [u8; 6] = [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
const AGE_BINARY_PREFIX: &[u8] = b"age-encryption.org/v1\n";
const AGE_ARMOR_PREFIX: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----";
const TAR_USTAR_MAGIC: &[u8] = b"ustar";

/// Detects the archive format of the file at `path` by inspecting magic bytes first,
/// then falling back to filename extensions.
pub fn detect_format(path: &Path) -> Result<FormatDetectionResult> {
    let mut file = File::open(path)?;
    let mut buf = [0u8; 512];
    let n = read_up_to(&mut file, &mut buf)?;
    let hint = path.file_name().and_then(|s| s.to_str());
    Ok(detect_format_from_bytes(&buf[..n], hint))
}

/// Detects an archive format from leading file bytes and an optional filename hint.
pub fn detect_format_from_bytes(magic: &[u8], filename_hint: Option<&str>) -> FormatDetectionResult {
    if let Some(fmt) = detect_from_magic(magic) {
        let is_encrypted = fmt == ArchiveFormat::Age;
        let inner = if is_encrypted {
            filename_hint.and_then(detect_inner_age_format)
        } else {
            None
        };
        return FormatDetectionResult {
            format: Some(fmt),
            detected_by: "magic".to_owned(),
            is_encrypted_container: is_encrypted,
            inner_format: inner,
        };
    }

    if let Some(name) = filename_hint
        && let Some(fmt) = detect_from_extension(name)
    {
        let is_encrypted = fmt == ArchiveFormat::Age;
        let inner = if is_encrypted {
            detect_inner_age_format(name)
        } else {
            None
        };
        return FormatDetectionResult {
            format: Some(fmt),
            detected_by: "extension".to_owned(),
            is_encrypted_container: is_encrypted,
            inner_format: inner,
        };
    }

    FormatDetectionResult {
        format: None,
        detected_by: "none".to_owned(),
        is_encrypted_container: false,
        inner_format: None,
    }
}

/// Infers an archive format purely from a file path's extension (used for archive creation).
pub fn detect_from_extension(filename: &str) -> Option<ArchiveFormat> {
    let lower = filename.to_ascii_lowercase();
    if lower.ends_with(".age") {
        return Some(ArchiveFormat::Age);
    }
    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        return Some(ArchiveFormat::TarGz);
    }
    if lower.ends_with(".tar.zst") || lower.ends_with(".tzst") || lower.ends_with(".tar.zstd") {
        return Some(ArchiveFormat::TarZst);
    }
    if lower.ends_with(".tar.bz2") || lower.ends_with(".tbz2") || lower.ends_with(".tbz") {
        return Some(ArchiveFormat::TarBz2);
    }
    if lower.ends_with(".tar.xz") || lower.ends_with(".txz") {
        return Some(ArchiveFormat::TarXz);
    }
    if lower.ends_with(".tar") {
        return Some(ArchiveFormat::Tar);
    }
    if lower.ends_with(".zip") {
        return Some(ArchiveFormat::Zip);
    }
    if lower.ends_with(".7z") {
        return Some(ArchiveFormat::SevenZ);
    }
    None
}

fn detect_inner_age_format(filename: &str) -> Option<ArchiveFormat> {
    let stripped = filename
        .strip_suffix(".age")
        .or_else(|| filename.strip_suffix(".AGE"))?;
    detect_from_extension(stripped)
}

fn detect_from_magic(magic: &[u8]) -> Option<ArchiveFormat> {
    if magic.len() >= 4
        && (magic[..4] == ZIP_LOCAL_HEADER
            || magic[..4] == ZIP_EMPTY_ARCHIVE
            || magic[..4] == ZIP_SPANNED_ARCHIVE)
    {
        return Some(ArchiveFormat::Zip);
    }
    if magic.len() >= 6 && magic[..6] == SEVENZ_MAGIC {
        return Some(ArchiveFormat::SevenZ);
    }
    if magic.len() >= 6 && magic[..6] == XZ_MAGIC {
        return Some(ArchiveFormat::TarXz);
    }
    if magic.len() >= 4 && magic[..4] == ZSTD_MAGIC {
        return Some(ArchiveFormat::TarZst);
    }
    if magic.len() >= 3 && magic[..3] == BZIP2_MAGIC {
        return Some(ArchiveFormat::TarBz2);
    }
    if magic.len() >= 2 && magic[..2] == GZIP_MAGIC {
        return Some(ArchiveFormat::TarGz);
    }
    if magic.starts_with(AGE_BINARY_PREFIX) || magic.starts_with(AGE_ARMOR_PREFIX) {
        return Some(ArchiveFormat::Age);
    }
    if magic.len() >= 262 && &magic[257..262] == TAR_USTAR_MAGIC {
        return Some(ArchiveFormat::Tar);
    }
    None
}

fn read_up_to(reader: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(total)
}
