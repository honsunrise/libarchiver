//! Hardened pure-Rust multi-format archive and `age` encryption engine.
//!
//! `libarchiver` provides pure-Rust support for:
//! - **ZIP** (Deflate, Stored, Zstd, Bzip2, and AES-256 encryption/decryption)
//! - **TAR** (`.tar`, `.tar.gz`/`.tgz`, `.tar.zst`, `.tar.bz2`, `.tar.xz`)
//! - **7-Zip** (`.7z` with LZMA2 and AES-256 encryption/decryption)
//! - **`age` encryption** (scrypt passphrase, X25519 keypair, ASCII armor, and streaming TAR+Zstd+`age`)
//! - **Virtual tree browsing** without extracting to disk
//! - **Security guards**: Zip Slip & path traversal defense, symlink/hardlink policies, canonical root
//!   containment, and incremental streaming decompression bomb protection.

#![deny(missing_docs)]
#![forbid(unsafe_code)]

pub mod age_crypto;
pub mod detect;
pub mod error;
pub mod ops;
pub mod security;
pub mod sevenz_format;
pub mod tar_format;
pub mod tree;
pub mod types;
pub mod util;
pub mod zip_format;

pub use age_crypto::{
    age_decrypt_identities_bytes, age_decrypt_identity_bytes, age_decrypt_identity_file,
    age_decrypt_passphrase_bytes, age_decrypt_passphrase_file, age_encrypt_passphrase_bytes,
    age_encrypt_passphrase_file, age_encrypt_recipients_bytes, age_encrypt_recipients_file,
    create_encrypted_archive, extract_encrypted_archive, generate_age_keypair,
};
pub use detect::{detect_format, detect_format_from_bytes, detect_from_extension};
pub use error::{ArchiveError, Result};
pub use ops::{
    browse_tree, create_archive, engine_info, extract_archive, extract_archive_with_progress, extract_entry,
    list_entries, read_entry,
};
pub use security::{
    BombGuard, BoundedDecompressReader, CountingReader, CountingSeekReader, DEFAULT_MAX_COMPRESSION_RATIO,
    DEFAULT_MAX_ENTRIES, DEFAULT_MAX_ENTRY_BYTES, DEFAULT_MAX_TOTAL_BYTES, ResolvedLimits, SymlinkAction,
    ensure_safe_parent_dir, has_windows_drive_prefix, map_reader_io_error, normalize_display_path,
    safe_join_under_root, validate_entry_path, validate_symlink_target,
};
pub use tree::{MAX_TREE_DEPTH, MAX_TREE_PATH_BYTES, build_virtual_tree, try_build_virtual_tree};
pub use types::{
    AgeBytesResult, AgeDecryptResult, AgeEncryptOptions, AgeEncryptResult, AgeKeypair, ArchiveEntry,
    ArchiveFormat, ArchiveProgress, BrowseTreeOptions, CreateOptions, CreateSummary,
    EncryptedArchiveCreateOptions, EncryptedArchiveExtractOptions, EngineInfo, EntryContent, EntryKind,
    ExtractLimits, ExtractOptions, ExtractSummary, FormatDetectionResult, ListOptions, ReadEntryOptions,
    SymlinkPolicy, TreeNode, ZipCompression,
};
pub use util::{build_age_bytes_result, decode_base64};
