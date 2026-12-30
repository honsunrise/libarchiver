//! Native Shell (`nshm`) bindings exposing `Archive` and `AgeCrypto` to TSX, enforced by NSH's
//! `Access` capability sandbox (`capabilities.fs.read` / `capabilities.fs.write`).

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use libarchiver::{
    AgeBytesResult, AgeDecryptResult, AgeEncryptOptions, AgeEncryptResult, AgeKeypair, ArchiveEntry,
    ArchiveError, BrowseTreeOptions, CreateOptions, CreateSummary, EncryptedArchiveCreateOptions,
    EncryptedArchiveExtractOptions, EngineInfo, EntryContent, ExtractLimits, ExtractOptions, ExtractSummary,
    FormatDetectionResult, ListOptions, ReadEntryOptions, SymlinkPolicy, TreeNode,
};
use nsh_core::access::FileRefusal;
use nsh_core::element::{JsError, System, module};

/// Authorizes and resolves a filesystem path against `capabilities.fs.read` (when `write == false`)
/// or `capabilities.fs.write` (when `write == true`), blocking relative escapes, `..` traversal,
/// dangling symlinks, and symlinks resolving outside granted roots.
pub fn authorize_archive_path(sys: &System, path: &str, write: bool) -> Result<PathBuf, ArchiveError> {
    if path.is_empty() || path.contains('\0') {
        return Err(ArchiveError::InvalidArgument("invalid filesystem path".to_owned()));
    }
    if !nsh_core::access::native_files(sys.os) {
        return Err(ArchiveError::Unsupported(
            "native filesystem access is unavailable on this platform".to_owned(),
        ));
    }

    let data_dir = sys.data_dir.clone().unwrap_or_default();
    let capability = if write { "fs.write" } else { "fs.read" };

    // Expand `${...}` without canonicalizing so we can inspect dangling symlinks before `Access`
    // canonicalization or OS file-creation follows them.
    let expanded_raw = expand_without_canonicalize(sys, &data_dir, path, capability)?;

    let resolved = sys
        .access
        .authorize_file_with_paths(Path::new(path), &data_dir, &sys.paths, write)
        .map_err(|refusal| map_file_refusal(refusal, capability, path))?;

    // Check both the expanded logical path and the authorized path for symlinks (including
    // dangling symlinks whose target does not exist yet).
    verify_canonical_containment(sys, &data_dir, &expanded_raw, capability, path, write)?;
    verify_canonical_containment(sys, &data_dir, &resolved, capability, path, write)?;

    Ok(resolved)
}

fn expand_without_canonicalize(
    sys: &System,
    data_dir: &Path,
    path: &str,
    capability: &str,
) -> Result<PathBuf, ArchiveError> {
    if path.starts_with("${") {
        sys.paths
            .resolve_root(path, data_dir)
            .map_err(|msg| ArchiveError::AccessDenied {
                message: format!("nsh-archive rejected path `{path}`: {msg}"),
                capability: capability.to_owned(),
                target: path.to_owned(),
            })
    } else {
        Ok(PathBuf::from(path))
    }
}

fn verify_canonical_containment(
    sys: &System,
    data_dir: &Path,
    candidate: &Path,
    capability: &str,
    raw_target: &str,
    write: bool,
) -> Result<(), ArchiveError> {
    if let Some(existing) = deepest_existing_ancestor(candidate) {
        let canon = std::fs::canonicalize(&existing).map_err(|_| ArchiveError::AccessDenied {
            message: format!(
                "nsh-archive {capability} access to `{raw_target}` denied: symlink or ancestor `{}` cannot be safely resolved",
                existing.display()
            ),
            capability: capability.to_owned(),
            target: raw_target.to_owned(),
        })?;

        let suffix = candidate.strip_prefix(&existing).unwrap_or(Path::new(""));
        let full_canon = if suffix.as_os_str().is_empty() {
            canon
        } else {
            canon.join(suffix)
        };
        sys.access
            .authorize_file_with_paths(&full_canon, data_dir, &sys.paths, write)
            .map_err(|refusal| map_file_refusal(refusal, capability, raw_target))?;
    }
    Ok(())
}

/// Authorizes archive creation sources, enforcing `follow_symlinks: false` on explicit source
/// symlinks and verifying every walked symlink target stays within `capabilities.fs.read` when
/// `follow_symlinks: true`.
fn authorize_source_paths(
    sys: &System,
    sources: &[String],
    follow_symlinks: bool,
) -> Result<Vec<PathBuf>, ArchiveError> {
    let data_dir = sys.data_dir.clone().unwrap_or_default();
    let mut resolved_sources = Vec::with_capacity(sources.len());

    for src in sources {
        let expanded_raw = expand_without_canonicalize(sys, &data_dir, src, "fs.read")?;
        if !follow_symlinks
            && let Ok(meta) = std::fs::symlink_metadata(&expanded_raw)
            && meta.file_type().is_symlink()
        {
            return Err(ArchiveError::InvalidArgument(format!(
                "source path `{src}` is a symbolic link and follow_symlinks is false"
            )));
        }

        let resolved = authorize_archive_path(sys, src, false)?;

        if follow_symlinks {
            let mut visited = HashSet::new();
            authorize_followed_tree(sys, &resolved, &mut visited)?;
        }

        resolved_sources.push(resolved);
    }

    Ok(resolved_sources)
}

fn authorize_followed_tree(
    sys: &System,
    path: &Path,
    visited: &mut HashSet<PathBuf>,
) -> Result<(), ArchiveError> {
    let data_dir = sys.data_dir.clone().unwrap_or_default();
    let canon = std::fs::canonicalize(path).map_err(|_| ArchiveError::AccessDenied {
        message: format!(
            "nsh-archive fs.read access denied: symlink `{}` cannot be resolved",
            path.display()
        ),
        capability: "fs.read".to_owned(),
        target: path.display().to_string(),
    })?;
    sys.access
        .authorize_file_with_paths(&canon, &data_dir, &sys.paths, false)
        .map_err(|refusal| map_file_refusal(refusal, "fs.read", &path.display().to_string()))?;

    let meta = std::fs::metadata(&canon)?;
    if !meta.is_dir() {
        return Ok(());
    }
    if !visited.insert(canon.clone()) {
        return Err(ArchiveError::InvalidArgument(format!(
            "symbolic link cycle detected at `{}`",
            path.display()
        )));
    }

    for entry_res in std::fs::read_dir(&canon)? {
        let entry = entry_res?;
        let child = entry.path();
        let child_meta = std::fs::symlink_metadata(&child)?;
        if child_meta.file_type().is_symlink() || child_meta.file_type().is_dir() {
            authorize_followed_tree(sys, &child, visited)?;
        }
    }

    Ok(())
}

fn deepest_existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p.exists() || std::fs::symlink_metadata(p).is_ok() {
            return Some(p.to_path_buf());
        }
        cur = p.parent();
    }
    None
}

fn map_file_refusal(refusal: FileRefusal, capability: &str, target: &str) -> ArchiveError {
    let message = match refusal {
        FileRefusal::NotGranted(msg) => {
            format!("nsh-archive {capability} access to `{target}` denied: {msg}")
        },
        FileRefusal::Invalid(msg) => format!("nsh-archive rejected path `{target}`: {msg}"),
        other => format!("nsh-archive {capability} access to `{target}` denied: {other}"),
    };
    ArchiveError::AccessDenied {
        message,
        capability: capability.to_owned(),
        target: target.to_owned(),
    }
}

fn enforce_nsh_extract_policy(limits: Option<&ExtractLimits>) -> Result<(), ArchiveError> {
    if matches!(limits.and_then(|l| l.symlink_policy), Some(SymlinkPolicy::WithinRoot)) {
        return Err(ArchiveError::SymlinkDenied(
            "nsh-archive sandboxed extraction does not permit SymlinkPolicy::WithinRoot; use `deny` or `skip`"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Top-level `Archive` module namespace exported from `"nsh-archive"`.
#[module]
#[derive(Default)]
#[non_exhaustive]
pub struct Archive;

#[module]
impl Archive {
    /// Returns metadata describing the embedded pure-Rust archive and `age` encryption engine.
    pub fn engine_info() -> EngineInfo {
        libarchiver::engine_info()
    }

    /// Detects the archive format of `path` using magic bytes with extension fallback
    /// (requires `capabilities.fs.read`).
    pub fn detect_format(path: String, sys: System) -> Result<FormatDetectionResult, JsError> {
        let resolved = authorize_archive_path(&sys, &path, false)?;
        libarchiver::detect_format(&resolved).map_err(Into::into)
    }

    /// Lists flat entry metadata from any supported archive without extracting to disk
    /// (requires `capabilities.fs.read`).
    pub fn list_entries(
        path: String,
        options: Option<ListOptions>,
        sys: System,
    ) -> Result<Vec<ArchiveEntry>, JsError> {
        let resolved = authorize_archive_path(&sys, &path, false)?;
        libarchiver::list_entries(&resolved, &options.unwrap_or_default()).map_err(Into::into)
    }

    /// Builds a sorted hierarchical virtual directory tree without extracting to disk
    /// (requires `capabilities.fs.read`).
    pub fn browse_tree(
        path: String,
        options: Option<BrowseTreeOptions>,
        sys: System,
    ) -> Result<TreeNode, JsError> {
        let resolved = authorize_archive_path(&sys, &path, false)?;
        libarchiver::browse_tree(&resolved, &options.unwrap_or_default()).map_err(Into::into)
    }

    /// Reads a single regular file entry from an archive into memory under hardened limits
    /// (requires `capabilities.fs.read`).
    pub fn read_entry(
        archive_path: String,
        entry_path: String,
        options: Option<ReadEntryOptions>,
        sys: System,
    ) -> Result<EntryContent, JsError> {
        let resolved = authorize_archive_path(&sys, &archive_path, false)?;
        libarchiver::read_entry(&resolved, &entry_path, &options.unwrap_or_default()).map_err(Into::into)
    }

    /// Extracts a single regular file entry from `archivePath` to `destPath`
    /// (requires `capabilities.fs.read` on `archivePath` and `capabilities.fs.write` on `destPath`).
    pub fn extract_entry(
        archive_path: String,
        entry_path: String,
        dest_path: String,
        options: Option<ExtractOptions>,
        sys: System,
    ) -> Result<u64, JsError> {
        let resolved_archive = authorize_archive_path(&sys, &archive_path, false)?;
        let resolved_dest = authorize_archive_path(&sys, &dest_path, true)?;
        libarchiver::extract_entry(
            &resolved_archive,
            &entry_path,
            &resolved_dest,
            &options.unwrap_or_default(),
        )
        .map_err(Into::into)
    }

    /// Extracts an entire archive into `destDir` under hardened Zip Slip, symlink, and bomb limits
    /// (requires `capabilities.fs.read` on `archivePath` and `capabilities.fs.write` on `destDir`).
    pub fn extract(
        archive_path: String,
        dest_dir: String,
        options: Option<ExtractOptions>,
        sys: System,
    ) -> Result<ExtractSummary, JsError> {
        let opts = options.unwrap_or_default();
        enforce_nsh_extract_policy(opts.limits.as_ref())?;
        let resolved_archive = authorize_archive_path(&sys, &archive_path, false)?;
        let resolved_dest = authorize_archive_path(&sys, &dest_dir, true)?;
        libarchiver::extract_archive(&resolved_archive, &resolved_dest, &opts).map_err(Into::into)
    }

    /// Creates a new archive at `outputPath` from one or more source files or directories
    /// (requires `capabilities.fs.read` on every source and `capabilities.fs.write` on `outputPath`).
    pub fn create(
        sources: Vec<String>,
        output_path: String,
        options: Option<CreateOptions>,
        sys: System,
    ) -> Result<CreateSummary, JsError> {
        let opts = options.unwrap_or_default();
        let follow = opts.follow_symlinks.unwrap_or(false);
        let resolved_sources = authorize_source_paths(&sys, &sources, follow)?;
        let resolved_out = authorize_archive_path(&sys, &output_path, true)?;
        libarchiver::create_archive(&resolved_sources, &resolved_out, &opts).map_err(Into::into)
    }

    /// Creates a streaming TAR + Zstd + `age` encrypted archive at `outputPath`
    /// (requires `capabilities.fs.read` on every source and `capabilities.fs.write` on `outputPath`).
    pub fn create_encrypted_archive(
        sources: Vec<String>,
        output_path: String,
        options: EncryptedArchiveCreateOptions,
        sys: System,
    ) -> Result<CreateSummary, JsError> {
        let follow = options.follow_symlinks.unwrap_or(false);
        let resolved_sources = authorize_source_paths(&sys, &sources, follow)?;
        let resolved_out = authorize_archive_path(&sys, &output_path, true)?;
        libarchiver::create_encrypted_archive(&resolved_sources, &resolved_out, &options).map_err(Into::into)
    }

    /// Decrypts and extracts a streaming TAR + Zstd + `age` archive into `destDir`
    /// (requires `capabilities.fs.read` on `archivePath` and `capabilities.fs.write` on `destDir`).
    pub fn extract_encrypted_archive(
        archive_path: String,
        dest_dir: String,
        options: EncryptedArchiveExtractOptions,
        sys: System,
    ) -> Result<ExtractSummary, JsError> {
        enforce_nsh_extract_policy(options.limits.as_ref())?;
        let resolved_archive = authorize_archive_path(&sys, &archive_path, false)?;
        let resolved_dest = authorize_archive_path(&sys, &dest_dir, true)?;
        libarchiver::extract_encrypted_archive(&resolved_archive, &resolved_dest, &options, |_| {})
            .map_err(Into::into)
    }
}

/// Modern `age` encryption module namespace exported from `"nsh-archive"`.
#[module]
#[derive(Default)]
#[non_exhaustive]
pub struct AgeCrypto;

#[module]
impl AgeCrypto {
    /// Generates a fresh X25519 `age` keypair (`age1...` public recipient and `AGE-SECRET-KEY-1...` identity).
    pub fn generate_age_keypair() -> AgeKeypair {
        libarchiver::generate_age_keypair()
    }

    /// Encrypts base64-encoded plaintext bytes with a scrypt passphrase.
    pub fn age_encrypt_passphrase(
        data_base64: String,
        passphrase: String,
        options: Option<AgeEncryptOptions>,
    ) -> Result<AgeBytesResult, JsError> {
        let plaintext = libarchiver::decode_base64(&data_base64)?;
        let ciphertext =
            libarchiver::age_encrypt_passphrase_bytes(&plaintext, &passphrase, &options.unwrap_or_default())?;
        Ok(libarchiver::build_age_bytes_result(&ciphertext))
    }

    /// Decrypts base64-encoded `age` ciphertext bytes with a scrypt passphrase.
    pub fn age_decrypt_passphrase(
        ciphertext_base64: String,
        passphrase: String,
    ) -> Result<AgeBytesResult, JsError> {
        let ciphertext = libarchiver::decode_base64(&ciphertext_base64)?;
        let plaintext = libarchiver::age_decrypt_passphrase_bytes(&ciphertext, &passphrase)?;
        Ok(libarchiver::build_age_bytes_result(&plaintext))
    }

    /// Encrypts base64-encoded plaintext bytes to one or more `age1...` X25519 recipient public keys.
    pub fn age_encrypt_recipients(
        data_base64: String,
        recipients: Vec<String>,
        options: Option<AgeEncryptOptions>,
    ) -> Result<AgeBytesResult, JsError> {
        let plaintext = libarchiver::decode_base64(&data_base64)?;
        let ciphertext =
            libarchiver::age_encrypt_recipients_bytes(&plaintext, &recipients, &options.unwrap_or_default())?;
        Ok(libarchiver::build_age_bytes_result(&ciphertext))
    }

    /// Decrypts base64-encoded `age` ciphertext bytes with an `AGE-SECRET-KEY-1...` X25519 identity.
    pub fn age_decrypt_identity(
        ciphertext_base64: String,
        identity: String,
    ) -> Result<AgeBytesResult, JsError> {
        let ciphertext = libarchiver::decode_base64(&ciphertext_base64)?;
        let plaintext = libarchiver::age_decrypt_identity_bytes(&ciphertext, &identity)?;
        Ok(libarchiver::build_age_bytes_result(&plaintext))
    }

    /// Encrypts a file at `inputPath` into `outputPath` using a scrypt passphrase
    /// (requires `capabilities.fs.read` on `inputPath` and `capabilities.fs.write` on `outputPath`).
    pub fn age_encrypt_passphrase_file(
        input_path: String,
        output_path: String,
        passphrase: String,
        options: Option<AgeEncryptOptions>,
        sys: System,
    ) -> Result<AgeEncryptResult, JsError> {
        let resolved_in = authorize_archive_path(&sys, &input_path, false)?;
        let resolved_out = authorize_archive_path(&sys, &output_path, true)?;
        libarchiver::age_encrypt_passphrase_file(
            &resolved_in,
            &resolved_out,
            &passphrase,
            &options.unwrap_or_default(),
        )
        .map_err(Into::into)
    }

    /// Decrypts an `age` file at `inputPath` into `outputPath` using a scrypt passphrase
    /// (requires `capabilities.fs.read` on `inputPath` and `capabilities.fs.write` on `outputPath`).
    pub fn age_decrypt_passphrase_file(
        input_path: String,
        output_path: String,
        passphrase: String,
        sys: System,
    ) -> Result<AgeDecryptResult, JsError> {
        let resolved_in = authorize_archive_path(&sys, &input_path, false)?;
        let resolved_out = authorize_archive_path(&sys, &output_path, true)?;
        libarchiver::age_decrypt_passphrase_file(&resolved_in, &resolved_out, &passphrase).map_err(Into::into)
    }

    /// Encrypts a file at `inputPath` into `outputPath` to one or more `age1...` X25519 recipients
    /// (requires `capabilities.fs.read` on `inputPath` and `capabilities.fs.write` on `outputPath`).
    pub fn age_encrypt_recipients_file(
        input_path: String,
        output_path: String,
        recipients: Vec<String>,
        options: Option<AgeEncryptOptions>,
        sys: System,
    ) -> Result<AgeEncryptResult, JsError> {
        let resolved_in = authorize_archive_path(&sys, &input_path, false)?;
        let resolved_out = authorize_archive_path(&sys, &output_path, true)?;
        libarchiver::age_encrypt_recipients_file(
            &resolved_in,
            &resolved_out,
            &recipients,
            &options.unwrap_or_default(),
        )
        .map_err(Into::into)
    }

    /// Decrypts an `age` file at `inputPath` into `outputPath` using an `AGE-SECRET-KEY-1...` identity
    /// (requires `capabilities.fs.read` on `inputPath` and `capabilities.fs.write` on `outputPath`).
    pub fn age_decrypt_identity_file(
        input_path: String,
        output_path: String,
        identity: String,
        sys: System,
    ) -> Result<AgeDecryptResult, JsError> {
        let resolved_in = authorize_archive_path(&sys, &input_path, false)?;
        let resolved_out = authorize_archive_path(&sys, &output_path, true)?;
        libarchiver::age_decrypt_identity_file(&resolved_in, &resolved_out, &identity).map_err(Into::into)
    }
}
