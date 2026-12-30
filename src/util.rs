//! Shared internal helpers for walking sources, atomic staged output files,
//! creating symlinks, and encoding byte payloads.

#![forbid(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use walkdir::WalkDir;

use crate::error::{ArchiveError, Result};
use crate::types::{AgeBytesResult, EntryContent};

static STAGED_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A temporary sibling output file that atomically replaces the destination only upon
/// explicit [`Self::commit`], and automatically deletes itself on drop if an operation fails.
///
/// Using a staged sibling file prevents:
/// - truncating pre-existing external files via hardlinks when overwriting
/// - following an existing symlink at the destination path
/// - leaving partial or unauthenticated plaintext on disk after mid-stream errors
/// - truncating the input file when input and output refer to the same file
pub struct StagedOutputFile {
    temp_path: PathBuf,
    dest_path: PathBuf,
    overwrite: bool,
    file: Option<File>,
    committed: bool,
}

impl StagedOutputFile {
    /// Creates a new uniquely-named temporary file in the destination's parent directory.
    ///
    /// When `overwrite` is `false`, fails immediately if `dest_path` already exists (including
    /// dangling symlinks). When `restrict_mode` is `true`, creates the file with owner-only
    /// permissions (`0o600`) on Unix.
    pub fn create(dest_path: &Path, overwrite: bool, restrict_mode: bool) -> Result<Self> {
        if !overwrite && std::fs::symlink_metadata(dest_path).is_ok() {
            return Err(ArchiveError::Io(format!(
                "destination path `{}` already exists and overwrite is disabled",
                dest_path.display()
            )));
        }

        let parent = dest_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)?;

        let pid = std::process::id();
        for _ in 0..64 {
            let seq = STAGED_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = parent.join(format!(".libarchiver-tmp-{pid}-{seq}"));
            if candidate == dest_path || candidate.file_name() == dest_path.file_name() {
                continue;
            }
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            if restrict_mode {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            #[cfg(not(unix))]
            let _ = restrict_mode;

            match opts.open(&candidate) {
                Ok(file) => {
                    return Ok(Self {
                        temp_path: candidate,
                        dest_path: dest_path.to_path_buf(),
                        overwrite,
                        file: Some(file),
                        committed: false,
                    });
                },
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err.into()),
            }
        }

        Err(ArchiveError::Io(format!(
            "failed to allocate temporary output file in `{}`",
            parent.display()
        )))
    }

    /// Returns a mutable reference to the underlying temporary file for writing.
    pub fn file_mut(&mut self) -> Result<&mut File> {
        self.file
            .as_mut()
            .ok_or_else(|| ArchiveError::Io("staged output file handle already closed".to_owned()))
    }

    /// Flushes, closes, and publishes the staged file at `dest_path`, applying optional Unix
    /// permissions before making the file visible at the destination.
    pub fn commit(mut self, unix_mode: Option<u32>) -> Result<()> {
        if let Some(mut file) = self.file.take() {
            file.flush()?;
        }

        if unix_mode.is_some() {
            apply_safe_unix_mode(&self.temp_path, unix_mode);
        }

        if !self.overwrite {
            if std::fs::symlink_metadata(&self.dest_path).is_ok() {
                return Err(ArchiveError::Io(format!(
                    "destination path `{}` already exists and overwrite is disabled",
                    self.dest_path.display()
                )));
            }
            #[cfg(unix)]
            {
                match std::fs::hard_link(&self.temp_path, &self.dest_path) {
                    Ok(()) => {
                        let _ = std::fs::remove_file(&self.temp_path);
                        self.committed = true;
                        return Ok(());
                    },
                    Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                        return Err(ArchiveError::Io(format!(
                            "destination path `{}` already exists and overwrite is disabled",
                            self.dest_path.display()
                        )));
                    },
                    Err(_) => {
                        // Fall through to rename on filesystems that do not support hard links.
                    },
                }
            }
        } else {
            #[cfg(windows)]
            if std::fs::symlink_metadata(&self.dest_path).is_ok() {
                let _ = std::fs::remove_file(&self.dest_path);
            }
        }

        std::fs::rename(&self.temp_path, &self.dest_path)?;
        self.committed = true;
        Ok(())
    }
}

impl Write for StagedOutputFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.file.as_mut() {
            Some(file) => file.write(buf),
            None => Err(io::Error::other("staged output file handle already closed")),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.file.as_mut() {
            Some(file) => file.flush(),
            None => Ok(()),
        }
    }
}

impl Drop for StagedOutputFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.file.take();
            let _ = std::fs::remove_file(&self.temp_path);
        }
    }
}

/// A resolved input item to be added to a newly created archive.
#[derive(Debug, Clone)]
pub struct CollectedSource {
    /// Source path on the host filesystem.
    pub disk_path: PathBuf,
    /// Normalized forward-slash path inside the target archive.
    pub archive_path: String,
    /// `true` if this entry is a directory.
    pub is_dir: bool,
    /// File size in bytes (`0` for directories).
    pub size: u64,
}

/// Walks one or more source files or directories and collects archive-relative entries.
///
/// For a single directory source, files are rooted cleanly under the directory's basename
/// (matching standard `zip -r` / `tar -cf` conventions). For files, the file's basename is used.
pub fn collect_sources(sources: &[PathBuf], follow_symlinks: bool) -> Result<Vec<CollectedSource>> {
    if sources.is_empty() {
        return Err(ArchiveError::InvalidArgument(
            "at least one source path is required to create an archive".to_owned(),
        ));
    }

    let mut out = Vec::new();
    for src in sources {
        if !src.exists() && std::fs::symlink_metadata(src).is_err() {
            return Err(ArchiveError::NotFound(format!(
                "source path does not exist: `{}`",
                src.display()
            )));
        }

        let meta = if follow_symlinks {
            std::fs::metadata(src)?
        } else {
            std::fs::symlink_metadata(src)?
        };

        let root_name = src
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| {
                ArchiveError::InvalidArgument(format!(
                    "source path has no valid UTF-8 basename: `{}`",
                    src.display()
                ))
            })?
            .to_owned();

        if meta.is_file() {
            out.push(CollectedSource {
                disk_path: src.clone(),
                archive_path: root_name,
                is_dir: false,
                size: meta.len(),
            });
            continue;
        }

        if meta.is_dir() {
            let walker = WalkDir::new(src)
                .follow_links(follow_symlinks)
                .sort_by_file_name();
            for entry_res in walker {
                let entry = entry_res.map_err(|err| ArchiveError::Io(err.to_string()))?;
                let disk_path = entry.path().to_path_buf();
                let rel = disk_path
                    .strip_prefix(src)
                    .map_err(|err| ArchiveError::Io(err.to_string()))?;
                let ft = entry.file_type();

                if ft.is_symlink() && !follow_symlinks {
                    continue;
                }

                let archive_path = if rel.as_os_str().is_empty() {
                    root_name.clone()
                } else {
                    let rel_str = rel
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy())
                        .collect::<Vec<_>>()
                        .join("/");
                    format!("{root_name}/{rel_str}")
                };

                if ft.is_dir() {
                    out.push(CollectedSource {
                        disk_path,
                        archive_path,
                        is_dir: true,
                        size: 0,
                    });
                } else if ft.is_file() {
                    let size = entry
                        .metadata()
                        .map_err(|err| ArchiveError::Io(err.to_string()))?
                        .len();
                    out.push(CollectedSource {
                        disk_path,
                        archive_path,
                        is_dir: false,
                        size,
                    });
                }
            }
            continue;
        }

        return Err(ArchiveError::InvalidArgument(format!(
            "unsupported source file type: `{}`",
            src.display()
        )));
    }

    Ok(out)
}

/// Encodes raw entry bytes into an [`EntryContent`] with UTF-8 detection and CRC-32 checksum.
pub fn build_entry_content(path: String, bytes: &[u8], crc32: u32) -> EntryContent {
    let is_utf8_text = !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok();
    let (encoding, text) = if is_utf8_text {
        ("utf8".to_owned(), Some(String::from_utf8_lossy(bytes).into_owned()))
    } else {
        ("base64".to_owned(), None)
    };
    EntryContent {
        path,
        size: bytes.len() as u64,
        encoding,
        text,
        data_base64: STANDARD.encode(bytes),
        crc32,
    }
}

/// Encodes raw output bytes from `age` operations into an [`AgeBytesResult`].
pub fn build_age_bytes_result(bytes: &[u8]) -> AgeBytesResult {
    let is_utf8_text = !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok();
    let (encoding, text) = if is_utf8_text {
        ("utf8".to_owned(), Some(String::from_utf8_lossy(bytes).into_owned()))
    } else {
        ("base64".to_owned(), None)
    };
    AgeBytesResult {
        encoding,
        data_base64: STANDARD.encode(bytes),
        text,
        size: bytes.len() as u64,
    }
}

/// Decodes a standard base64 string into bytes.
pub fn decode_base64(input: &str) -> Result<Vec<u8>> {
    STANDARD
        .decode(input.trim())
        .map_err(|err| ArchiveError::InvalidArgument(format!("invalid base64 payload: {err}")))
}

/// Creates a symbolic link on disk (best-effort cross-platform helper used only when
/// `SymlinkPolicy::WithinRoot` has already validated target containment).
///
/// When `overwrite` is `true` and `link_path` already exists, stages the link at a unique sibling
/// path first and renames it into place so a symlink-creation failure never deletes an existing file.
pub fn create_symlink_on_disk(link_path: &Path, target: &Path, overwrite: bool) -> Result<()> {
    let exists = std::fs::symlink_metadata(link_path).is_ok();
    if exists && !overwrite {
        return Err(ArchiveError::Io(format!(
            "destination path `{}` already exists and overwrite is disabled",
            link_path.display()
        )));
    }

    if !exists {
        return create_raw_symlink(link_path, target);
    }

    let parent = link_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = STAGED_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_link = parent.join(format!(".libarchiver-sym-{pid}-{seq}"));
        if temp_link == link_path || std::fs::symlink_metadata(&temp_link).is_ok() {
            continue;
        }
        create_raw_symlink(&temp_link, target)?;
        #[cfg(windows)]
        let _ = std::fs::remove_file(link_path);
        match std::fs::rename(&temp_link, link_path) {
            Ok(()) => return Ok(()),
            Err(err) => {
                let _ = std::fs::remove_file(&temp_link);
                return Err(err.into());
            },
        }
    }

    Err(ArchiveError::Io(format!(
        "failed to allocate temporary symlink in `{}`",
        parent.display()
    )))
}

/// Atomically creates or replaces a hard link at `link_path` pointing to `target_abs`, staging
/// through a sibling temporary link when overwriting so failure never deletes an existing file.
pub fn create_hardlink_on_disk(target_abs: &Path, link_path: &Path, overwrite: bool) -> Result<()> {
    if target_abs == link_path {
        return Err(ArchiveError::PathTraversal(format!(
            "hardlink `{}` cannot target itself",
            link_path.display()
        )));
    }
    let exists = std::fs::symlink_metadata(link_path).is_ok();
    if exists && !overwrite {
        return Err(ArchiveError::Io(format!(
            "destination path `{}` already exists and overwrite is disabled",
            link_path.display()
        )));
    }

    if !exists {
        std::fs::hard_link(target_abs, link_path)?;
        return Ok(());
    }

    let parent = link_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = STAGED_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_link = parent.join(format!(".libarchiver-hln-{pid}-{seq}"));
        if temp_link == link_path || std::fs::symlink_metadata(&temp_link).is_ok() {
            continue;
        }
        std::fs::hard_link(target_abs, &temp_link)?;
        #[cfg(windows)]
        let _ = std::fs::remove_file(link_path);
        match std::fs::rename(&temp_link, link_path) {
            Ok(()) => return Ok(()),
            Err(err) => {
                let _ = std::fs::remove_file(&temp_link);
                return Err(err.into());
            },
        }
    }

    Err(ArchiveError::Io(format!(
        "failed to allocate temporary hardlink in `{}`",
        parent.display()
    )))
}

fn create_raw_symlink(link_path: &Path, target: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link_path)?;
        Ok(())
    }
    #[cfg(windows)]
    {
        if target.is_dir() {
            std::os::windows::fs::symlink_dir(target, link_path)?;
        } else {
            std::os::windows::fs::symlink_file(target, link_path)?;
        }
        Ok(())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (link_path, target);
        Err(ArchiveError::Unsupported(
            "creating symbolic links is not supported on this platform".to_owned(),
        ))
    }
}

/// Applies POSIX permission bits on Unix platforms (clamped to standard rwx bits without setuid/setgid).
pub fn apply_safe_unix_mode(path: &Path, unix_mode: Option<u32>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Some(mode) = unix_mode {
            // Strip setuid/setgid/sticky bits for defense in depth.
            let safe_bits = mode & 0o0777;
            if safe_bits != 0 {
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(safe_bits));
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, unix_mode);
    }
}
