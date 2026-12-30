//! Public serializable data structures for `libarchiver` and optional NSH JS/TSX bindings.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Metadata describing the embedded pure-Rust archive and encryption engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct EngineInfo {
    /// Engine crate name (`"libarchiver"`).
    pub name: String,
    /// Engine crate version.
    pub version: String,
    /// Always `true`: pure-Rust codecs and cryptography with zero C/system archive dependencies.
    pub pure_rust: bool,
    /// Supported archive container formats.
    pub supported_formats: Vec<String>,
    /// Supported encryption schemes.
    pub encryption_schemes: Vec<String>,
}

/// Supported archive and encrypted container formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::PropEnum))]
#[serde(rename_all = "camelCase")]
pub enum ArchiveFormat {
    /// ZIP archive (`.zip`).
    Zip,
    /// Uncompressed TAR archive (`.tar`).
    Tar,
    /// Gzip-compressed TAR archive (`.tar.gz`, `.tgz`).
    TarGz,
    /// Zstandard-compressed TAR archive (`.tar.zst`, `.tzst`).
    TarZst,
    /// Bzip2-compressed TAR archive (`.tar.bz2`, `.tbz2`, `.tbz`).
    TarBz2,
    /// XZ/LZMA2-compressed TAR archive (`.tar.xz`, `.txz`).
    TarXz,
    /// 7-Zip archive (`.7z`).
    SevenZ,
    /// `age`-encrypted container (`.age`, e.g. `.tar.zst.age`).
    Age,
}

impl ArchiveFormat {
    /// Returns a canonical short identifier string for this format.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Zip => "zip",
            Self::Tar => "tar",
            Self::TarGz => "tarGz",
            Self::TarZst => "tarZst",
            Self::TarBz2 => "tarBz2",
            Self::TarXz => "tarXz",
            Self::SevenZ => "sevenZ",
            Self::Age => "age",
        }
    }
}

/// Result of detecting an archive format from magic bytes and/or filename extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct FormatDetectionResult {
    /// Detected outer archive or container format, if recognized.
    pub format: Option<ArchiveFormat>,
    /// Detection source: `"magic"`, `"extension"`, or `"none"`.
    pub detected_by: String,
    /// `true` when the outer container is an `age` encrypted stream.
    pub is_encrypted_container: bool,
    /// For `.age` containers with a known inner extension (e.g. `.tar.zst.age`), the inferred inner format.
    pub inner_format: Option<ArchiveFormat>,
}

/// Kind of entry stored inside an archive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::PropEnum))]
#[serde(rename_all = "camelCase")]
pub enum EntryKind {
    /// Regular file.
    File,
    /// Directory.
    Directory,
    /// Symbolic link.
    Symlink,
    /// Hard link (TAR).
    Hardlink,
    /// Other special archive entry type.
    Other,
}

/// Security policy controlling how symbolic links and hard links are handled during extraction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::PropEnum))]
#[serde(rename_all = "camelCase")]
pub enum SymlinkPolicy {
    /// Reject any symlink or hardlink entry with `ERR_SYMLINK_DENIED` (safest default).
    #[default]
    Deny,
    /// Silently skip symlink and hardlink entries without writing them to disk.
    Skip,
    /// Allow relative symlinks only when their resolved target stays strictly inside the destination root.
    WithinRoot,
}

/// Compression method used when creating ZIP archives.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::PropEnum))]
#[serde(rename_all = "camelCase")]
pub enum ZipCompression {
    /// Standard Deflate compression (best interoperability).
    #[default]
    Deflate,
    /// No compression (store raw bytes).
    Stored,
    /// Zstandard compression inside ZIP.
    Zstd,
    /// Bzip2 compression inside ZIP.
    Bzip2,
}

/// Flat metadata for a single archive entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct ArchiveEntry {
    /// Normalized forward-slash path of the entry inside the archive.
    pub path: String,
    /// Entry kind (file, directory, symlink, hardlink, or other).
    pub kind: EntryKind,
    /// Uncompressed size in bytes.
    pub size: u64,
    /// Compressed size in bytes (equals `size` or `0` for streaming formats without per-entry sizes).
    pub compressed_size: u64,
    /// Whether this entry is encrypted.
    pub encrypted: bool,
    /// Last modification time as seconds since Unix epoch, if recorded.
    pub modified_epoch_secs: Option<i64>,
    /// POSIX permission bits (e.g. `0o644`), if recorded.
    pub unix_mode: Option<u32>,
    /// CRC-32 checksum, if recorded in the archive header.
    pub crc32: Option<u32>,
    /// Symlink or hardlink target path, if applicable.
    pub link_target: Option<String>,
}

/// Hierarchical node in a virtual archive directory tree built without extracting to disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct TreeNode {
    /// Base segment name of this node (empty string for root).
    pub name: String,
    /// Full archive-relative path of this node (empty string for root).
    pub path: String,
    /// Entry kind (`Directory` for folders, `File` / `Symlink` / etc. for leaf entries).
    pub kind: EntryKind,
    /// Uncompressed byte size (aggregated recursively for directories).
    pub size: u64,
    /// Compressed byte size (aggregated recursively for directories).
    pub compressed_size: u64,
    /// `true` if this entry (or any descendant for directories) is encrypted.
    pub encrypted: bool,
    /// Last modification time as seconds since Unix epoch, if known.
    pub modified_epoch_secs: Option<i64>,
    /// Number of non-directory entries contained within this subtree (`1` for files).
    pub file_count: u64,
    /// Child nodes sorted with directories first, then lexicographically by `name`.
    pub children: Vec<TreeNode>,
}

/// Options for listing archive entries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct ListOptions {
    /// Optional password for encrypted archives (e.g. header-encrypted 7z or AES ZIP).
    pub password: Option<String>,
    /// Optional explicit archive format override (auto-detected if omitted).
    pub format: Option<ArchiveFormat>,
    /// Maximum number of entries to enumerate before failing with `ERR_LIMIT_EXCEEDED`.
    pub max_entries: Option<u64>,
}

/// Options for building a virtual directory tree from an archive.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct BrowseTreeOptions {
    /// Optional password for encrypted archives.
    pub password: Option<String>,
    /// Optional explicit archive format override (auto-detected if omitted).
    pub format: Option<ArchiveFormat>,
    /// Maximum number of entries to enumerate.
    pub max_entries: Option<u64>,
    /// Optional directory prefix to scope the returned subtree (e.g. `"src/components"`).
    pub prefix: Option<String>,
}

/// Hardened security guard limits enforced during archive reading and extraction.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct ExtractLimits {
    /// Maximum number of entries allowed in an archive (default: `100_000`).
    pub max_entries: Option<u64>,
    /// Maximum uncompressed bytes allowed for a single entry (default: `536_870_912` = 512 MiB).
    pub max_entry_bytes: Option<u64>,
    /// Maximum cumulative uncompressed bytes allowed across the archive (default: `2_147_483_648` = 2 GiB).
    pub max_total_bytes: Option<u64>,
    /// Maximum allowed decompression ratio (`uncompressed / compressed`, default: `100.0`).
    pub max_compression_ratio: Option<f64>,
    /// Symlink and hardlink handling policy (default: [`SymlinkPolicy::Deny`]).
    pub symlink_policy: Option<SymlinkPolicy>,
    /// Whether existing files at the destination may be overwritten (default: `true`).
    pub overwrite: Option<bool>,
}

/// Options for extracting an entire archive or a single entry.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct ExtractOptions {
    /// Optional password for encrypted ZIP or 7z archives.
    pub password: Option<String>,
    /// Optional explicit archive format override (auto-detected if omitted).
    pub format: Option<ArchiveFormat>,
    /// Hardened security guard limits (Zip Slip, symlinks, decompression bomb protection).
    pub limits: Option<ExtractLimits>,
}

/// Options for reading a single entry into memory.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct ReadEntryOptions {
    /// Optional password for encrypted ZIP or 7z archives.
    pub password: Option<String>,
    /// Optional explicit archive format override (auto-detected if omitted).
    pub format: Option<ArchiveFormat>,
    /// Security guard limits (defaults to hardened limits, with `max_entry_bytes` enforced strictly).
    pub limits: Option<ExtractLimits>,
}

/// Content of a single archive entry read in memory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct EntryContent {
    /// Normalized path of the entry within the archive.
    pub path: String,
    /// Uncompressed size in bytes.
    pub size: u64,
    /// `"utf8"` when valid UTF-8 text without NUL bytes, otherwise `"base64"`.
    pub encoding: String,
    /// UTF-8 decoded text when `encoding == "utf8"`, else `None`.
    pub text: Option<String>,
    /// Standard base64 representation of the raw entry bytes.
    pub data_base64: String,
    /// CRC-32 checksum computed over the decompressed entry bytes.
    pub crc32: u32,
}

/// Options for creating a new archive from one or more files or directories.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct CreateOptions {
    /// Target archive format (inferred from output path extension when omitted).
    pub format: Option<ArchiveFormat>,
    /// Optional password to encrypt ZIP (AES-256) or 7z (AES-256) entries.
    pub password: Option<String>,
    /// Compression algorithm when creating ZIP archives (defaults to `Deflate`).
    pub zip_compression: Option<ZipCompression>,
    /// Optional codec-specific compression level.
    pub compression_level: Option<i32>,
    /// Whether to follow symbolic links while walking source directories (default: `false`).
    pub follow_symlinks: Option<bool>,
}

/// Progress snapshot emitted while extracting or creating an archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct ArchiveProgress {
    /// Number of entries processed so far.
    pub entries_processed: u64,
    /// Total entries when known up front (e.g. ZIP / 7z), or `None` for streaming TAR.
    pub total_entries: Option<u64>,
    /// Cumulative uncompressed bytes written so far.
    pub bytes_written: u64,
    /// Path of the entry currently being processed.
    pub current_entry: String,
}

/// Summary statistics returned after extracting an archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct ExtractSummary {
    /// Detected or configured format that was extracted.
    pub format: ArchiveFormat,
    /// Total archive entries inspected.
    pub entries_processed: u64,
    /// Number of regular files written to disk.
    pub files_extracted: u64,
    /// Number of directories created.
    pub directories_created: u64,
    /// Number of symlinks created (only non-zero under `SymlinkPolicy::WithinRoot`).
    pub symlinks_created: u64,
    /// Number of entries skipped (e.g. symlinks under `SymlinkPolicy::Skip`).
    pub entries_skipped: u64,
    /// Total uncompressed bytes written to disk.
    pub bytes_written: u64,
    /// Path of the last entry processed, if any.
    pub last_entry: Option<String>,
}

/// Summary statistics returned after creating an archive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct CreateSummary {
    /// Format of the archive that was created.
    pub format: ArchiveFormat,
    /// Path to the created archive file.
    pub output_path: String,
    /// Total number of entries written into the archive.
    pub entries_written: u64,
    /// Total uncompressed file bytes archived.
    pub uncompressed_bytes: u64,
    /// Final size of the output archive file on disk in bytes.
    pub archive_bytes: u64,
    /// Whether the created archive is encrypted.
    pub encrypted: bool,
}

/// Generated X25519 `age` keypair (`age1...` recipient and `AGE-SECRET-KEY-1...` identity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct AgeKeypair {
    /// Bech32-encoded X25519 recipient public key (`age1...`).
    pub public_key: String,
    /// Bech32-encoded X25519 identity secret key (`AGE-SECRET-KEY-1...`).
    pub secret_key: String,
}

/// Options for `age` encryption operations.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct AgeEncryptOptions {
    /// Emit ASCII-armored PEM-style `age` output (`-----BEGIN AGE ENCRYPTED FILE-----`) when `true`.
    pub armor: Option<bool>,
}

/// Result of encrypting a file with `age`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct AgeEncryptResult {
    /// Output ciphertext file path, if written to disk.
    pub output_path: Option<String>,
    /// Input plaintext byte count.
    pub plaintext_bytes: u64,
    /// Output ciphertext byte count.
    pub ciphertext_bytes: u64,
    /// Whether ASCII armor encoding was applied.
    pub armor: bool,
}

/// Result of decrypting a file with `age`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct AgeDecryptResult {
    /// Output plaintext file path, if written to disk.
    pub output_path: Option<String>,
    /// Input ciphertext byte count.
    pub ciphertext_bytes: u64,
    /// Output plaintext byte count.
    pub plaintext_bytes: u64,
}

/// Result of in-memory `age` encryption or decryption.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct AgeBytesResult {
    /// `"utf8"` when valid UTF-8 text without NUL bytes, otherwise `"base64"`.
    pub encoding: String,
    /// Standard base64 representation of the output bytes.
    pub data_base64: String,
    /// UTF-8 decoded string when `encoding == "utf8"`, else `None`.
    pub text: Option<String>,
    /// Byte length of the output buffer.
    pub size: u64,
}

/// Options for creating a TAR+Zstd+`age` encrypted archive (`create_encrypted_archive`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct EncryptedArchiveCreateOptions {
    /// Optional scrypt passphrase (mutually exclusive with `recipients`).
    pub passphrase: Option<String>,
    /// Optional list of `age1...` X25519 recipient public keys (mutually exclusive with `passphrase`).
    pub recipients: Option<Vec<String>>,
    /// Emit ASCII-armored `age` output when `true` (default: `false`).
    pub armor: Option<bool>,
    /// Zstandard compression level (default: `3`).
    pub compression_level: Option<i32>,
    /// Whether to follow symbolic links while walking source directories (default: `false`).
    pub follow_symlinks: Option<bool>,
}

/// Options for extracting a TAR+Zstd+`age` encrypted archive (`extract_encrypted_archive`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "nsh", derive(nsh_core::element::JsObject))]
pub struct EncryptedArchiveExtractOptions {
    /// Optional scrypt passphrase (mutually exclusive with `identities`).
    pub passphrase: Option<String>,
    /// Optional list of `AGE-SECRET-KEY-1...` X25519 identity secret keys.
    pub identities: Option<Vec<String>>,
    /// Hardened security guard limits enforced during TAR extraction.
    pub limits: Option<ExtractLimits>,
}
