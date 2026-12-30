//! Native Shell (`nshm`) hardened pure-Rust multi-format archive and `age` encryption module
//! backed by [`libarchiver`].
//!
//! `nsh-archive` re-exports the pure-Rust [`libarchiver`] engine and wraps it with Native Shell
//! capability enforcement (`capabilities.fs.read` and `capabilities.fs.write`) plus JS/TSX
//! bindings exported under `"nsh-archive"` (`Archive` and `AgeCrypto`).

#![deny(missing_docs)]
#![forbid(unsafe_code)]

#[cfg(feature = "nsh")]
pub mod nsh_api;

pub use libarchiver::{
    AgeBytesResult, AgeDecryptResult, AgeEncryptOptions, AgeEncryptResult, AgeKeypair, ArchiveEntry,
    ArchiveError, ArchiveFormat, ArchiveProgress, BombGuard, BrowseTreeOptions, CountingReader,
    CreateOptions, CreateSummary, DEFAULT_MAX_COMPRESSION_RATIO, DEFAULT_MAX_ENTRIES,
    DEFAULT_MAX_ENTRY_BYTES, DEFAULT_MAX_TOTAL_BYTES, EncryptedArchiveCreateOptions,
    EncryptedArchiveExtractOptions, EngineInfo, EntryContent, EntryKind, ExtractLimits, ExtractOptions,
    ExtractSummary, FormatDetectionResult, ListOptions, ReadEntryOptions, ResolvedLimits, Result,
    SymlinkAction, SymlinkPolicy, TreeNode, ZipCompression, age_decrypt_identities_bytes,
    age_decrypt_identity_bytes, age_decrypt_identity_file, age_decrypt_passphrase_bytes,
    age_decrypt_passphrase_file, age_encrypt_passphrase_bytes, age_encrypt_passphrase_file,
    age_encrypt_recipients_bytes, age_encrypt_recipients_file, browse_tree, build_age_bytes_result,
    build_virtual_tree, create_archive, create_encrypted_archive, decode_base64, detect_format,
    detect_format_from_bytes, detect_from_extension, engine_info, extract_archive,
    extract_archive_with_progress, extract_encrypted_archive, extract_entry, generate_age_keypair,
    list_entries, read_entry,
};
#[cfg(feature = "nsh")]
pub use nsh_api::{AgeCrypto, Archive, authorize_archive_path};

/// Native Shell (`nshm`) entry point exporting `Archive` and `AgeCrypto` under `"nsh-archive"`.
#[cfg(feature = "nsh")]
#[nsh_core::element::native_module("nsh-archive")]
fn native(registry: &mut nsh_core::element::Registry) {
    registry
        .module::<nsh_api::Archive>()
        .module::<nsh_api::AgeCrypto>();
}
