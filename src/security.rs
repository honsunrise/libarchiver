//! Hardened extraction security guards: Zip Slip defense, symlink/hardlink policy,
//! canonical root containment, and streaming decompression bomb protection.

#![forbid(unsafe_code)]

use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{ArchiveError, Result};
use crate::types::{ExtractLimits, SymlinkPolicy};

/// Default maximum entry count per archive (`100_000`).
pub const DEFAULT_MAX_ENTRIES: u64 = 100_000;
/// Default maximum uncompressed size for a single entry (`512 MiB`).
pub const DEFAULT_MAX_ENTRY_BYTES: u64 = 512 * 1024 * 1024;
/// Default maximum total uncompressed bytes across an archive (`2 GiB`).
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Default maximum decompression ratio (`100.0`).
pub const DEFAULT_MAX_COMPRESSION_RATIO: f64 = 100.0;
/// Minimum uncompressed byte threshold before enforcing compression ratio checks,
/// preventing false positives on tiny legitimate files with small headers.
const RATIO_CHECK_MIN_BYTES: u64 = 16 * 1024;
/// Minimum decompressed stream bytes before enforcing whole-stream TAR ratio checks,
/// avoiding false positives on tiny legitimate archives dominated by 512-byte TAR headers.
const STREAM_RATIO_CHECK_MIN_BYTES: u64 = 64 * 1024;

/// Fully resolved security limits with defaults applied.
#[derive(Debug, Clone, Copy)]
pub struct ResolvedLimits {
    /// Maximum entry count.
    pub max_entries: u64,
    /// Maximum uncompressed bytes per entry.
    pub max_entry_bytes: u64,
    /// Maximum total uncompressed bytes across the archive.
    pub max_total_bytes: u64,
    /// Maximum decompression ratio (`uncompressed / compressed`).
    pub max_compression_ratio: f64,
    /// Symlink and hardlink handling policy.
    pub symlink_policy: SymlinkPolicy,
    /// Whether existing files at the destination may be overwritten.
    pub overwrite: bool,
}

impl ResolvedLimits {
    /// Resolves optional user-supplied [`ExtractLimits`] into concrete, validated bounds.
    pub fn resolve(limits: Option<ExtractLimits>) -> Result<Self> {
        let raw = limits.unwrap_or_default();
        let max_entries = raw.max_entries.unwrap_or(DEFAULT_MAX_ENTRIES);
        let max_entry_bytes = raw.max_entry_bytes.unwrap_or(DEFAULT_MAX_ENTRY_BYTES);
        let max_total_bytes = raw.max_total_bytes.unwrap_or(DEFAULT_MAX_TOTAL_BYTES);
        let max_compression_ratio = raw.max_compression_ratio.unwrap_or(DEFAULT_MAX_COMPRESSION_RATIO);

        if max_entries == 0 {
            return Err(ArchiveError::InvalidArgument(
                "max_entries must be greater than zero".to_owned(),
            ));
        }
        if !max_compression_ratio.is_finite() || max_compression_ratio < 1.0 {
            return Err(ArchiveError::InvalidArgument(
                "max_compression_ratio must be a finite number >= 1.0".to_owned(),
            ));
        }

        Ok(Self {
            max_entries,
            max_entry_bytes,
            max_total_bytes,
            max_compression_ratio,
            symlink_policy: raw.symlink_policy.unwrap_or(SymlinkPolicy::Deny),
            overwrite: raw.overwrite.unwrap_or(true),
        })
    }
}

/// Action determined by [`validate_symlink_target`] for a symlink or hardlink entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SymlinkAction {
    /// Skip creating this entry.
    Skip,
    /// Allow creating the link pointing to the validated relative path.
    Allow(PathBuf),
}

/// Validates and normalizes an archive entry path against Zip Slip and path traversal attacks.
///
/// Rejects:
/// - NUL bytes (`\0`)
/// - Leading `/` or `\` (absolute or UNC paths)
/// - Windows drive prefixes (`C:\...`, `C:/...`, `C:foo`)
/// - Any `..` parent traversal segment (under both `/` and `\` separators)
/// - Empty paths or paths containing only `.`
pub fn validate_entry_path(raw: &str) -> Result<PathBuf> {
    if raw.contains('\0') {
        return Err(ArchiveError::PathTraversal(format!(
            "archive entry path contains NUL byte: {raw:?}"
        )));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(ArchiveError::PathTraversal(format!("archive entry path is absolute: `{raw}`")));
    }
    if has_windows_drive_prefix(raw) {
        return Err(ArchiveError::PathTraversal(format!(
            "archive entry path contains Windows drive prefix: `{raw}`"
        )));
    }

    let mut clean = PathBuf::new();
    for segment in raw.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(ArchiveError::PathTraversal(format!(
                "archive entry path escapes root via `..`: `{raw}`"
            )));
        }
        if segment.contains(':') && has_windows_drive_prefix(segment) {
            return Err(ArchiveError::PathTraversal(format!(
                "archive entry path contains drive prefix segment: `{raw}`"
            )));
        }
        clean.push(segment);
    }

    if clean.as_os_str().is_empty() {
        return Err(ArchiveError::PathTraversal(format!(
            "archive entry path resolves to empty root path: `{raw}`"
        )));
    }

    // Secondary check using std::path::Path components.
    for comp in clean.components() {
        match comp {
            Component::Normal(_) => {},
            _ => {
                return Err(ArchiveError::PathTraversal(format!(
                    "archive entry path contains forbidden component: `{raw}`"
                )));
            },
        }
    }

    Ok(clean)
}

/// Normalizes an entry path into canonical forward-slash display form without modifying root-escape checks.
///
/// Used when listing entries; preserves raw suspicious paths rather than silently hiding them.
pub fn normalize_display_path(raw: &str) -> String {
    let trimmed = raw.trim_end_matches(['/', '\\']);
    let trimmed = trimmed.strip_prefix("./").unwrap_or(trimmed);
    trimmed.replace('\\', "/")
}

/// Validates and joins a clean relative entry path under `dest_root`, verifying that
/// no intermediate component is a symbolic link and every existing ancestor stays strictly
/// inside the canonicalized `dest_root`.
pub fn safe_join_under_root(dest_root: &Path, clean_rel: &Path) -> Result<PathBuf> {
    std::fs::create_dir_all(dest_root)?;
    let canonical_root = std::fs::canonicalize(dest_root)?;

    let mut cursor = canonical_root.clone();
    let mut comps = clean_rel.components().peekable();
    while let Some(comp) = comps.next() {
        let is_intermediate = comps.peek().is_some();
        let Component::Normal(part) = comp else {
            return Err(ArchiveError::PathTraversal(format!(
                "invalid path component in `{}`",
                clean_rel.display()
            )));
        };

        let next = cursor.join(part);
        if let Ok(meta) = std::fs::symlink_metadata(&next) {
            if meta.file_type().is_symlink() {
                if is_intermediate {
                    return Err(ArchiveError::PathTraversal(format!(
                        "destination path `{}` traverses through symbolic link `{}`",
                        clean_rel.display(),
                        next.display()
                    )));
                }
                let resolved = std::fs::canonicalize(&next).map_err(|_| {
                    ArchiveError::PathTraversal(format!(
                        "existing symlink `{}` in destination cannot be safely resolved",
                        next.display()
                    ))
                })?;
                if !resolved.starts_with(&canonical_root) {
                    return Err(ArchiveError::PathTraversal(format!(
                        "destination path `{}` traverses symlink escaping root `{}`",
                        next.display(),
                        canonical_root.display()
                    )));
                }
            } else {
                let resolved = std::fs::canonicalize(&next)?;
                if !resolved.starts_with(&canonical_root) {
                    return Err(ArchiveError::PathTraversal(format!(
                        "destination path `{}` escapes root `{}`",
                        next.display(),
                        canonical_root.display()
                    )));
                }
            }
        }
        cursor = next;
    }

    if !cursor.starts_with(&canonical_root) {
        return Err(ArchiveError::PathTraversal(format!(
            "resolved destination `{}` escapes root `{}`",
            cursor.display(),
            canonical_root.display()
        )));
    }

    Ok(cursor)
}

/// Verifies parent directories exist safely inside `dest_root` without traversing through symlinks
/// or escaping outside root.
pub fn ensure_safe_parent_dir(dest_root: &Path, target_path: &Path) -> Result<()> {
    let canonical_root = std::fs::canonicalize(dest_root)?;
    if let Some(parent) = target_path.parent() {
        if !parent.starts_with(&canonical_root) {
            return Err(ArchiveError::PathTraversal(format!(
                "parent directory `{}` escapes root `{}`",
                parent.display(),
                canonical_root.display()
            )));
        }
        let rel_parent = parent.strip_prefix(&canonical_root).map_err(|_| {
            ArchiveError::PathTraversal(format!(
                "parent directory `{}` escapes root `{}`",
                parent.display(),
                canonical_root.display()
            ))
        })?;
        let mut cursor = canonical_root.clone();
        for comp in rel_parent.components() {
            let Component::Normal(part) = comp else {
                return Err(ArchiveError::PathTraversal(format!(
                    "parent directory `{}` contains forbidden component",
                    parent.display()
                )));
            };
            cursor.push(part);
            if let Ok(meta) = std::fs::symlink_metadata(&cursor) {
                if meta.file_type().is_symlink() {
                    return Err(ArchiveError::PathTraversal(format!(
                        "parent directory `{}` traverses symbolic link `{}`",
                        parent.display(),
                        cursor.display()
                    )));
                }
            } else {
                std::fs::create_dir(&cursor)?;
            }
        }
        let canonical_parent = std::fs::canonicalize(parent)?;
        if !canonical_parent.starts_with(&canonical_root) {
            return Err(ArchiveError::PathTraversal(format!(
                "canonicalized parent directory `{}` escapes root `{}`",
                canonical_parent.display(),
                canonical_root.display()
            )));
        }
    }
    Ok(())
}

/// Enforces [`SymlinkPolicy`] for a symlink or hardlink entry located at `link_rel` pointing to `raw_target`.
pub fn validate_symlink_target(
    dest_root: &Path,
    link_rel: &Path,
    raw_target: &str,
    is_hardlink: bool,
    policy: SymlinkPolicy,
) -> Result<SymlinkAction> {
    match policy {
        SymlinkPolicy::Deny => Err(ArchiveError::SymlinkDenied(format!(
            "{} `{}` -> `{raw_target}` denied by symlink policy",
            if is_hardlink { "hardlink" } else { "symlink" },
            link_rel.display()
        ))),
        SymlinkPolicy::Skip => Ok(SymlinkAction::Skip),
        SymlinkPolicy::WithinRoot => {
            if raw_target.is_empty() || raw_target.contains('\0') {
                return Err(ArchiveError::PathTraversal(format!(
                    "link target is empty or contains NUL byte: {raw_target:?}"
                )));
            }
            if raw_target.starts_with('/')
                || raw_target.starts_with('\\')
                || has_windows_drive_prefix(raw_target)
            {
                return Err(ArchiveError::PathTraversal(format!(
                    "link `{}` points to absolute target `{raw_target}` outside extraction root",
                    link_rel.display()
                )));
            }

            // Hardlinks in TAR are archive-root-relative; symlinks are relative to the link's parent directory.
            let mut stack: Vec<String> = Vec::new();
            if !is_hardlink && let Some(parent) = link_rel.parent() {
                for comp in parent.components() {
                    if let Component::Normal(seg) = comp {
                        stack.push(seg.to_string_lossy().into_owned());
                    }
                }
            }

            // Reject any `..` appearing after a normal segment (e.g. `d/up/../secret`).
            // Even if lexically collapsible to `d/secret`, if `d/up` is (or later becomes) a
            // symlink pointing to `..`, the OS resolves `d/up` first and `..` then escapes root.
            let mut seen_normal = false;
            let mut clean_target = PathBuf::new();

            for seg in raw_target.split(['/', '\\']) {
                if seg.is_empty() || seg == "." {
                    continue;
                }
                if seg.contains(':') && has_windows_drive_prefix(seg) {
                    return Err(ArchiveError::PathTraversal(format!(
                        "link `{}` target `{raw_target}` contains Windows drive prefix",
                        link_rel.display()
                    )));
                }
                if seg == ".." {
                    if is_hardlink || seen_normal || stack.pop().is_none() {
                        return Err(ArchiveError::PathTraversal(format!(
                            "link `{}` -> `{raw_target}` escapes extraction root",
                            link_rel.display()
                        )));
                    }
                    clean_target.push("..");
                } else {
                    seen_normal = true;
                    stack.push(seg.to_owned());
                    clean_target.push(seg);
                }
            }

            if clean_target.as_os_str().is_empty() {
                return Err(ArchiveError::PathTraversal(format!(
                    "link `{}` target `{raw_target}` resolves to empty path",
                    link_rel.display()
                )));
            }

            let mut resolved_rel = PathBuf::new();
            for seg in &stack {
                resolved_rel.push(seg);
            }
            if !resolved_rel.as_os_str().is_empty() {
                let _ = safe_join_under_root(dest_root, &resolved_rel)?;
            }

            Ok(SymlinkAction::Allow(clean_target))
        },
    }
}

/// Verifies after extraction that a symlink created inside `dest_root` still resolves strictly
/// inside `dest_root` (preventing multi-step forward-reference symlink chains from linking into
/// pre-existing external symlinks).
pub fn verify_created_symlink_within_root(dest_root: &Path, link_path: &Path) -> Result<()> {
    let canonical_root = std::fs::canonicalize(dest_root)?;
    match std::fs::canonicalize(link_path) {
        Ok(resolved) => {
            if !resolved.starts_with(&canonical_root) {
                return Err(ArchiveError::PathTraversal(format!(
                    "created symlink `{}` resolves outside extraction root `{}`",
                    link_path.display(),
                    canonical_root.display()
                )));
            }
            Ok(())
        },
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            // Dangling symlink: resolve step-by-step from its parent directory so any existing
            // symlink prefix pointing outside `canonical_root` is still caught.
            let target = std::fs::read_link(link_path)?;
            let parent = link_path.parent().unwrap_or(&canonical_root);
            let mut cursor = std::fs::canonicalize(parent)?;
            if !cursor.starts_with(&canonical_root) {
                return Err(ArchiveError::PathTraversal(format!(
                    "symlink parent `{}` escapes extraction root `{}`",
                    parent.display(),
                    canonical_root.display()
                )));
            }
            for comp in target.components() {
                match comp {
                    Component::CurDir => {},
                    Component::ParentDir => {
                        if cursor == canonical_root || !cursor.pop() || !cursor.starts_with(&canonical_root) {
                            return Err(ArchiveError::PathTraversal(format!(
                                "created symlink `{}` escapes extraction root `{}`",
                                link_path.display(),
                                canonical_root.display()
                            )));
                        }
                    },
                    Component::Normal(seg) => {
                        cursor.push(seg);
                        if std::fs::symlink_metadata(&cursor).is_ok() {
                            match std::fs::canonicalize(&cursor) {
                                Ok(resolved) => {
                                    if !resolved.starts_with(&canonical_root) {
                                        return Err(ArchiveError::PathTraversal(format!(
                                            "created symlink `{}` traverses escaping symlink `{}`",
                                            link_path.display(),
                                            cursor.display()
                                        )));
                                    }
                                    cursor = resolved;
                                },
                                Err(_) => {
                                    return Err(ArchiveError::PathTraversal(format!(
                                        "created symlink `{}` traverses unresolvable symlink `{}`",
                                        link_path.display(),
                                        cursor.display()
                                    )));
                                },
                            }
                        }
                    },
                    _ => {
                        return Err(ArchiveError::PathTraversal(format!(
                            "created symlink `{}` has forbidden target component",
                            link_path.display()
                        )));
                    },
                }
            }
            Ok(())
        },
        Err(_) => Err(ArchiveError::PathTraversal(format!(
            "created symlink `{}` cannot be safely resolved within `{}`",
            link_path.display(),
            canonical_root.display()
        ))),
    }
}

/// Checks whether a string starts with a Windows drive prefix such as `C:` or `C:\`.
pub fn has_windows_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Reader wrapper that atomically counts raw compressed bytes consumed from an underlying stream.
pub struct CountingReader<R> {
    inner: R,
    bytes_read: Arc<AtomicU64>,
}

impl<R> CountingReader<R> {
    /// Creates a new counting reader paired with a shared byte counter.
    pub fn new(inner: R) -> (Self, Arc<AtomicU64>) {
        let counter = Arc::new(AtomicU64::new(0));
        (
            Self {
                inner,
                bytes_read: Arc::clone(&counter),
            },
            counter,
        )
    }

    /// Consumes the wrapper and returns the inner reader.
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

/// Seekable reader wrapper that atomically counts raw compressed bytes read from an underlying file.
///
/// Used by container formats (ZIP, 7z) to meter actual compressed input bytes consumed by decoders,
/// defeating central-directory header spoofing and solid-block ratio bypasses.
pub struct CountingSeekReader<R> {
    inner: R,
    bytes_read: Arc<AtomicU64>,
}

impl<R> CountingSeekReader<R> {
    /// Creates a new seekable counting reader paired with a shared byte counter.
    pub fn new(inner: R) -> (Self, Arc<AtomicU64>) {
        let counter = Arc::new(AtomicU64::new(0));
        (
            Self {
                inner,
                bytes_read: Arc::clone(&counter),
            },
            counter,
        )
    }
}

impl<R: Read> Read for CountingSeekReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bytes_read.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

impl<R: Seek> Seek for CountingSeekReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

/// Reader wrapper placed between a streaming decompressor and a parser (such as `tar::Archive`)
/// to enforce cumulative decompressed byte and compression-ratio limits on ALL reads—including
/// headers, PAX/GNU metadata extensions, and skipped entry payloads.
pub struct BoundedDecompressReader<R> {
    inner: R,
    compressed_counter: Option<Arc<AtomicU64>>,
    decompressed_bytes: u64,
    max_stream_bytes: u64,
    max_compression_ratio: f64,
}

impl<R> BoundedDecompressReader<R> {
    /// Wraps a decompressed stream with incremental byte-cap and compression-ratio enforcement.
    pub fn new(inner: R, compressed_counter: Option<Arc<AtomicU64>>, limits: ResolvedLimits) -> Self {
        // Allow reasonable TAR framing overhead (up to 2 KiB per entry + 64 KiB base) on top of
        // `max_total_bytes` while still capping giant PAX/GNU headers or skipped payloads.
        let header_allowance = limits
            .max_entries
            .saturating_mul(2048)
            .min(64 * 1024 * 1024)
            .saturating_add(64 * 1024);
        let max_stream_bytes = limits.max_total_bytes.saturating_add(header_allowance);
        Self {
            inner,
            compressed_counter,
            decompressed_bytes: 0,
            max_stream_bytes,
            max_compression_ratio: limits.max_compression_ratio,
        }
    }

    /// Consumes this wrapper and returns the underlying decompressor reader.
    pub fn into_inner(self) -> R {
        self.inner
    }
}

impl<R: Read> Read for BoundedDecompressReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n == 0 {
            return Ok(0);
        }
        self.decompressed_bytes = self.decompressed_bytes.saturating_add(n as u64);

        if self.decompressed_bytes > self.max_stream_bytes {
            return Err(io::Error::other(ArchiveError::LimitExceeded(format!(
                "decompressed archive stream exceeded byte limit ({})",
                self.max_stream_bytes
            ))));
        }

        if let Some(counter) = &self.compressed_counter
            && self.decompressed_bytes >= STREAM_RATIO_CHECK_MIN_BYTES
        {
            let compressed_read = counter.load(Ordering::Relaxed).max(1);
            let ratio = (self.decompressed_bytes as f64) / (compressed_read as f64);
            if ratio > self.max_compression_ratio {
                return Err(io::Error::other(ArchiveError::BombDetected(format!(
                    "decompressed stream compression ratio {ratio:.1}x exceeded max_compression_ratio ({:.1}x)",
                    self.max_compression_ratio
                ))));
            }
        }

        Ok(n)
    }
}

/// Extracts an embedded [`ArchiveError`] from an [`io::Error`], falling back to `CorruptArchive`
/// for malformed/truncated streams or `Io`/`NotFound` for filesystem errors.
pub fn map_reader_io_error(err: io::Error) -> ArchiveError {
    if let Some(embedded) = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<ArchiveError>())
    {
        return embedded.clone();
    }
    match err.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof => {
            ArchiveError::CorruptArchive(err.to_string())
        },
        _ => ArchiveError::from(err),
    }
}

/// Stateful streaming guard enforcing entry counts, per-entry bytes, total bytes,
/// and compression ratio bomb protection across an entire archive operation.
pub struct BombGuard {
    limits: ResolvedLimits,
    entries_seen: u64,
    total_bytes: u64,
    stream_window_start_bytes: u64,
    compressed_stream_counter: Option<Arc<AtomicU64>>,
    archive_compressed_bytes: Option<u64>,
}

impl BombGuard {
    /// Creates a new bomb guard with optional shared compressed-byte counter (for streaming codecs).
    pub fn new(limits: ResolvedLimits, compressed_stream_counter: Option<Arc<AtomicU64>>) -> Self {
        Self {
            limits,
            entries_seen: 0,
            total_bytes: 0,
            stream_window_start_bytes: 0,
            compressed_stream_counter,
            archive_compressed_bytes: None,
        }
    }

    /// Resets the per-stream/per-block uncompressed byte baseline used with
    /// `compressed_stream_counter`, enabling mid-stream per-block ratio enforcement in multi-block
    /// archives (such as 7z) while preserving cumulative `total_bytes` limits.
    pub fn reset_stream_window(&mut self) {
        self.stream_window_start_bytes = self.total_bytes;
    }

    /// Configures the total compressed archive file size on disk as an aggregate ratio denominator
    /// cap, defeating overlapping-entry ZIP bombs and multi-entry solid-block bombs.
    pub fn with_archive_compressed_bytes(mut self, archive_bytes: u64) -> Self {
        self.archive_compressed_bytes = Some(archive_bytes);
        self
    }

    /// Returns the resolved limits enforced by this guard.
    pub fn limits(&self) -> ResolvedLimits {
        self.limits
    }

    /// Returns total uncompressed bytes verified so far.
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Registers a new entry and validates entry count plus declared header size bounds.
    pub fn begin_entry(
        &mut self,
        entry_path: &str,
        declared_size: Option<u64>,
        declared_compressed_size: Option<u64>,
    ) -> Result<()> {
        self.entries_seen = self.entries_seen.saturating_add(1);
        if self.entries_seen > self.limits.max_entries {
            return Err(ArchiveError::LimitExceeded(format!(
                "archive exceeds max_entries limit ({})",
                self.limits.max_entries
            )));
        }
        if let Some(size) = declared_size {
            if size > self.limits.max_entry_bytes {
                return Err(ArchiveError::LimitExceeded(format!(
                    "entry `{entry_path}` declared size {size} exceeds max_entry_bytes ({})",
                    self.limits.max_entry_bytes
                )));
            }
            if self.total_bytes.saturating_add(size) > self.limits.max_total_bytes {
                return Err(ArchiveError::LimitExceeded(format!(
                    "archive cumulative size would exceed max_total_bytes ({})",
                    self.limits.max_total_bytes
                )));
            }
            if let Some(comp) = declared_compressed_size
                && size >= RATIO_CHECK_MIN_BYTES
            {
                let effective_comp = self.archive_compressed_bytes.map_or(comp, |arch| comp.min(arch));
                let denom = effective_comp.max(1) as f64;
                let ratio = (size as f64) / denom;
                if ratio > self.limits.max_compression_ratio {
                    return Err(ArchiveError::BombDetected(format!(
                        "entry `{entry_path}` declared compression ratio {ratio:.1}x exceeds max_compression_ratio ({:.1}x)",
                        self.limits.max_compression_ratio
                    )));
                }
            }
        }
        Ok(())
    }

    /// Streams bytes from `reader` into `writer` in fixed chunks while incrementally enforcing
    /// `max_entry_bytes`, `max_total_bytes`, and `max_compression_ratio`.
    ///
    /// Returns `(bytes_copied, crc32)`.
    pub fn copy_bounded<R: Read, W: Write>(
        &mut self,
        entry_path: &str,
        reader: &mut R,
        writer: &mut W,
        known_compressed_size: Option<u64>,
    ) -> Result<(u64, u32)> {
        self.copy_bounded_with_counter(entry_path, reader, writer, known_compressed_size, None)
    }

    /// Streams bytes from `reader` into `writer` while also enforcing ratio bounds against an
    /// optional per-entry live compressed-byte counter (measuring actual bytes read from disk).
    pub fn copy_bounded_with_counter<R: Read, W: Write>(
        &mut self,
        entry_path: &str,
        reader: &mut R,
        writer: &mut W,
        known_compressed_size: Option<u64>,
        entry_compressed_counter: Option<&Arc<AtomicU64>>,
    ) -> Result<(u64, u32)> {
        let mut buf = [0u8; 16 * 1024];
        let mut entry_bytes: u64 = 0;
        let mut hasher = crc32fast::Hasher::new();

        loop {
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(map_reader_io_error(err)),
            };

            let chunk = &buf[..n];
            entry_bytes = entry_bytes.saturating_add(n as u64);
            self.total_bytes = self.total_bytes.saturating_add(n as u64);

            if entry_bytes > self.limits.max_entry_bytes {
                return Err(ArchiveError::LimitExceeded(format!(
                    "entry `{entry_path}` exceeded max_entry_bytes ({})",
                    self.limits.max_entry_bytes
                )));
            }
            if self.total_bytes > self.limits.max_total_bytes {
                return Err(ArchiveError::LimitExceeded(format!(
                    "archive exceeded max_total_bytes ({})",
                    self.limits.max_total_bytes
                )));
            }

            self.check_ratios(entry_path, entry_bytes, known_compressed_size, entry_compressed_counter)?;

            hasher.update(chunk);
            writer.write_all(chunk)?;
        }

        Ok((entry_bytes, hasher.finalize()))
    }

    /// Reads an entry completely into memory using [`Self::copy_bounded`], guaranteeing
    /// unbounded memory is never allocated.
    pub fn read_to_vec_bounded<R: Read>(
        &mut self,
        entry_path: &str,
        reader: &mut R,
        known_compressed_size: Option<u64>,
    ) -> Result<(Vec<u8>, u32)> {
        let mut out = Vec::new();
        let (_, crc) = self.copy_bounded(entry_path, reader, &mut out, known_compressed_size)?;
        Ok((out, crc))
    }

    /// Reads an entry completely into memory while metering actual compressed input bytes via
    /// `entry_compressed_counter`.
    pub fn read_to_vec_bounded_with_counter<R: Read>(
        &mut self,
        entry_path: &str,
        reader: &mut R,
        known_compressed_size: Option<u64>,
        entry_compressed_counter: Option<&Arc<AtomicU64>>,
    ) -> Result<(Vec<u8>, u32)> {
        let mut out = Vec::new();
        let (_, crc) = self.copy_bounded_with_counter(
            entry_path,
            reader,
            &mut out,
            known_compressed_size,
            entry_compressed_counter,
        )?;
        Ok((out, crc))
    }

    fn check_ratios(
        &self,
        entry_path: &str,
        entry_bytes: u64,
        known_compressed_size: Option<u64>,
        entry_compressed_counter: Option<&Arc<AtomicU64>>,
    ) -> Result<()> {
        if entry_bytes >= RATIO_CHECK_MIN_BYTES {
            if let Some(comp) = known_compressed_size {
                let effective_comp = self.archive_compressed_bytes.map_or(comp, |arch| comp.min(arch));
                let ratio = (entry_bytes as f64) / (effective_comp.max(1) as f64);
                if ratio > self.limits.max_compression_ratio {
                    return Err(ArchiveError::BombDetected(format!(
                        "entry `{entry_path}` compression ratio {ratio:.1}x exceeded max_compression_ratio ({:.1}x)",
                        self.limits.max_compression_ratio
                    )));
                }
            }

            if let Some(counter) = entry_compressed_counter {
                let actual_comp = counter.load(Ordering::Relaxed).max(1);
                let ratio = (entry_bytes as f64) / (actual_comp as f64);
                if ratio > self.limits.max_compression_ratio {
                    return Err(ArchiveError::BombDetected(format!(
                        "entry `{entry_path}` actual compression ratio {ratio:.1}x exceeded max_compression_ratio ({:.1}x)",
                        self.limits.max_compression_ratio
                    )));
                }
            }
        }

        if let Some(counter) = &self.compressed_stream_counter {
            let window_bytes = self.total_bytes.saturating_sub(self.stream_window_start_bytes);
            if window_bytes >= RATIO_CHECK_MIN_BYTES {
                let compressed_read = counter.load(Ordering::Relaxed).max(1);
                let ratio = (window_bytes as f64) / (compressed_read as f64);
                if ratio > self.limits.max_compression_ratio {
                    return Err(ArchiveError::BombDetected(format!(
                        "stream compression ratio {ratio:.1}x exceeded max_compression_ratio ({:.1}x) while reading `{entry_path}`",
                        self.limits.max_compression_ratio
                    )));
                }
            }
        }

        if let Some(arch_bytes) = self.archive_compressed_bytes
            && self.total_bytes >= RATIO_CHECK_MIN_BYTES
        {
            let ratio = (self.total_bytes as f64) / (arch_bytes.max(1) as f64);
            if ratio > self.limits.max_compression_ratio {
                return Err(ArchiveError::BombDetected(format!(
                    "archive cumulative compression ratio {ratio:.1}x exceeded max_compression_ratio ({:.1}x) while reading `{entry_path}`",
                    self.limits.max_compression_ratio
                )));
            }
        }

        Ok(())
    }
}
