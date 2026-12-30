# libarchiver & nsh-archive

Hardened, pure-Rust multi-format archive and `age` encryption engine (`libarchiver`) plus its Native Shell (`nshm`) capability-sandboxed module wrapper ([`nsh-archive`](crates/nsh-archive)).

## Workspace Crates

| Crate | Path | Description |
| --- | --- | --- |
| `libarchiver` | `.` | Pure-Rust multi-format archive (ZIP, TAR+gz/zst/bz2/xz, 7z) and `age` encryption engine. Zero `nsh-core` dependency by default (`default = []`; optional `nsh` feature for `JsObject`/`PropEnum` derives). |
| `nsh-archive` | `crates/nsh-archive` | Native Shell (`nshm`) module exporting `Archive` and `AgeCrypto` under `"nsh-archive"`, enforcing `capabilities.fs.read` and `capabilities.fs.write` with symlink canonicalization. |

## Capabilities

- **ZIP**: Create, list, browse virtual tree, read single entry, and extract with Deflate, Stored, Zstd, Bzip2, and **AES-256** encryption/decryption.
- **TAR + Compressors**: `.tar`, `.tar.gz`/`.tgz` (`flate2` / `zlib-rs`), `.tar.zst` (`zstd` pure-Rust backend), `.tar.bz2` (`bzip2` / `libbz2-rs-sys`), and `.tar.xz` (`lzma-rust2`).
- **7-Zip (`.7z`)**: Create, list, read single entry, and extract with LZMA2 and **AES-256** encryption/decryption (`sevenz-rust2`).
- **Format Auto-Detection**: `detectFormat(path)` inspects magic bytes first and falls back to filename extensions, including `.tar.zst.age` inner-format inference.
- **Virtual Tree Browsing & Selective Extraction**: `listEntries`, `browseTree`, `readEntry`, and `extractEntry` inspect and extract individual files without unpacking the entire archive.
- **Hardened Extraction Security (`ExtractLimits`)**:
  - **Zip Slip & Path Traversal Defense**: Rejects absolute paths, `..`, Windows drive prefixes (`C:\`), UNC prefixes, and NUL bytes, and verifies canonicalized parent directories stay strictly inside the destination root.
  - **Symlink / Hardlink Policy**: `Deny` (default), `Skip`, or `WithinRoot` (verified relative target containment).
  - **Decompression Bomb Defense**: Enforces `maxEntries`, `maxEntryBytes`, `maxTotalBytes`, and `maxCompressionRatio` incrementally while streaming without unbounded buffering.
- **Modern `age` Encryption**: X25519 keypair generation (`generateAgeKeypair`), scrypt passphrase and X25519 recipient/identity encryption and decryption for files and byte buffers (binary or ASCII armor), plus streaming TAR+Zstd+`age` (`createEncryptedArchive` / `extractEncryptedArchive`).

## Usage (Rust — Standalone `libarchiver`)

```rust
use std::path::PathBuf;
use libarchiver::{
    BrowseTreeOptions, CreateOptions, ExtractLimits, ExtractOptions, SymlinkPolicy,
    browse_tree, create_archive, extract_archive,
};

let summary = create_archive(
    &[PathBuf::from("./assets")],
    std::path::Path::new("./bundle.tar.zst"),
    &CreateOptions::default(),
)?;

let tree = browse_tree(std::path::Path::new("./bundle.tar.zst"), &BrowseTreeOptions::default())?;
assert!(tree.file_count > 0);

let extracted = extract_archive(
    std::path::Path::new("./bundle.tar.zst"),
    std::path::Path::new("./out"),
    &ExtractOptions {
        limits: Some(ExtractLimits {
            max_entries: Some(1_000),
            max_entry_bytes: Some(16 * 1024 * 1024),
            max_total_bytes: Some(64 * 1024 * 1024),
            max_compression_ratio: Some(50.0),
            symlink_policy: Some(SymlinkPolicy::Deny),
            overwrite: Some(true),
        }),
        ..Default::default()
    },
)?;
println!("Extracted {} files ({} bytes)", extracted.files_extracted, extracted.bytes_written);
```

## Usage (Native Shell TSX — `nsh-archive`)

Declare filesystem capabilities in `nsh.json`:

```json
{
  "capabilities": {
    "fs": {
      "read": ["${dataDir}"],
      "write": ["${dataDir}"]
    }
  }
}
```

Then import `Archive` and `AgeCrypto` from `"nsh-archive"`:

```tsx
import { AgeCrypto, Archive } from "nsh-archive";

const kp = AgeCrypto.generateAgeKeypair();
Archive.createEncryptedArchive(["${dataDir}/docs"], "${dataDir}/backup.tar.zst.age", {
  recipients: [kp.publicKey],
});

const summary = Archive.extractEncryptedArchive(
  "${dataDir}/backup.tar.zst.age",
  "${dataDir}/restored",
  {
    identities: [kp.secretKey],
    limits: { symlinkPolicy: "deny", maxCompressionRatio: 50 },
  },
);
```

## Development Checks

```bash
devenv shell -- rust-check
```

Or individually:

```bash
taplo format --check
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p libarchiver --no-default-features --all-targets -- -D warnings
cargo clippy -p nsh-archive --no-default-features --all-targets -- -D warnings
cargo test --workspace
cargo test -p libarchiver --no-default-features
cargo test -p nsh-archive --no-default-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

## License

Apache-2.0. See [LICENSE-APACHE](LICENSE-APACHE).
