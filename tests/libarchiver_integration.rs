//! Zero-mock integration and adversarial security tests for the pure-Rust `libarchiver` engine.

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use libarchiver::{
    AgeEncryptOptions, ArchiveError, ArchiveFormat, BrowseTreeOptions, CreateOptions,
    EncryptedArchiveCreateOptions, EncryptedArchiveExtractOptions, EntryKind, ExtractLimits, ExtractOptions,
    ListOptions, ReadEntryOptions, SymlinkPolicy, ZipCompression, age_decrypt_identity_bytes,
    age_decrypt_identity_file, age_decrypt_passphrase_bytes, age_decrypt_passphrase_file,
    age_encrypt_passphrase_bytes, age_encrypt_passphrase_file, age_encrypt_recipients_bytes,
    age_encrypt_recipients_file, browse_tree, create_archive, create_encrypted_archive, detect_format,
    engine_info, extract_archive, extract_archive_with_progress, extract_encrypted_archive, extract_entry,
    generate_age_keypair, list_entries, read_entry,
};

fn seed_sample_tree(root: &Path) -> PathBuf {
    let payload = root.join("sample");
    std::fs::create_dir_all(payload.join("docs/nested")).expect("mkdir docs/nested");
    std::fs::create_dir_all(payload.join("bin")).expect("mkdir bin");
    std::fs::write(
        payload.join("README.md"),
        "# libarchiver Sample\nPure-Rust multi-format testing.\n",
    )
    .expect("write README.md");
    std::fs::write(
        payload.join("docs/nested/notes.txt"),
        "Line 1: deterministic\nLine 2: verified\n",
    )
    .expect("write notes.txt");
    std::fs::write(payload.join("bin/blob.dat"), [0u8, 1, 2, 255, 42, 0, 99]).expect("write blob.dat");
    payload
}

fn assert_extracted_sample_matches(dest: &Path) {
    assert_eq!(
        std::fs::read_to_string(dest.join("sample/README.md")).expect("read README.md"),
        "# libarchiver Sample\nPure-Rust multi-format testing.\n"
    );
    assert_eq!(
        std::fs::read_to_string(dest.join("sample/docs/nested/notes.txt")).expect("read notes.txt"),
        "Line 1: deterministic\nLine 2: verified\n"
    );
    assert_eq!(
        std::fs::read(dest.join("sample/bin/blob.dat")).expect("read blob.dat"),
        vec![0u8, 1, 2, 255, 42, 0, 99]
    );
}

#[test]
fn engine_metadata_reports_pure_rust_capabilities() {
    let info = engine_info();
    assert_eq!(info.name, "libarchiver");
    assert!(info.pure_rust);
    for fmt in [
        "zip", "tar", "tar.gz", "tar.zst", "tar.bz2", "tar.xz", "7z", "age",
    ] {
        assert!(info.supported_formats.iter().any(|f| f == fmt), "missing format `{fmt}`");
    }
    for scheme in ["zip-aes256", "7z-aes256", "age-scrypt", "age-x25519"] {
        assert!(
            info.encryption_schemes.iter().any(|s| s == scheme),
            "missing encryption scheme `{scheme}`"
        );
    }
}

#[test]
fn roundtrip_all_archive_formats_virtual_tree_and_selective_read() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = seed_sample_tree(tmp.path());

    let cases: &[(&str, ArchiveFormat, Option<ZipCompression>)] = &[
        ("out-deflate.zip", ArchiveFormat::Zip, Some(ZipCompression::Deflate)),
        ("out-stored.zip", ArchiveFormat::Zip, Some(ZipCompression::Stored)),
        ("out-zstd.zip", ArchiveFormat::Zip, Some(ZipCompression::Zstd)),
        ("out-bzip2.zip", ArchiveFormat::Zip, Some(ZipCompression::Bzip2)),
        ("out.tar", ArchiveFormat::Tar, None),
        ("out.tar.gz", ArchiveFormat::TarGz, None),
        ("out.tar.zst", ArchiveFormat::TarZst, None),
        ("out.tar.bz2", ArchiveFormat::TarBz2, None),
        ("out.tar.xz", ArchiveFormat::TarXz, None),
        ("out.7z", ArchiveFormat::SevenZ, None),
    ];

    for (filename, expected_fmt, zip_comp) in cases {
        let archive_path = tmp.path().join(filename);
        let created = create_archive(
            std::slice::from_ref(&src),
            &archive_path,
            &CreateOptions {
                format: None,
                password: None,
                zip_compression: *zip_comp,
                compression_level: None,
                follow_symlinks: Some(false),
            },
        )
        .unwrap_or_else(|err| panic!("create {filename}: {err}"));

        assert_eq!(created.format, *expected_fmt, "format for {filename}");
        assert!(created.archive_bytes > 0);
        assert!(!created.encrypted);

        // Magic-byte format detection even when renamed without extension.
        let det = detect_format(&archive_path).expect("detect format");
        assert_eq!(det.format, Some(*expected_fmt), "detect {filename}");
        assert_eq!(det.detected_by, "magic", "magic detection for {filename}");
        assert!(!det.is_encrypted_container);

        // Flat entry listing.
        let entries = list_entries(&archive_path, &ListOptions::default())
            .unwrap_or_else(|err| panic!("list {filename}: {err}"));
        assert!(
            entries
                .iter()
                .any(|e| e.path == "sample/README.md" && e.kind == EntryKind::File),
            "{filename} entries missing README.md: {entries:?}"
        );

        // Hierarchical virtual tree without extraction.
        let tree = browse_tree(&archive_path, &BrowseTreeOptions::default()).expect("browse tree");
        assert_eq!(tree.file_count, 3, "file_count for {filename}");
        assert_eq!(tree.children.len(), 1);
        assert_eq!(tree.children[0].name, "sample");
        assert_eq!(tree.children[0].kind, EntryKind::Directory);

        let sub = browse_tree(
            &archive_path,
            &BrowseTreeOptions {
                prefix: Some("sample/docs".to_owned()),
                ..Default::default()
            },
        )
        .expect("browse subtree");
        assert_eq!(sub.path, "sample/docs");
        assert_eq!(sub.file_count, 1);

        // Single-entry in-memory read (UTF-8 text + binary blob).
        let text_entry =
            read_entry(&archive_path, "sample/docs/nested/notes.txt", &ReadEntryOptions::default())
                .unwrap_or_else(|err| panic!("read text from {filename}: {err}"));
        assert_eq!(text_entry.encoding, "utf8");
        assert_eq!(text_entry.text.as_deref(), Some("Line 1: deterministic\nLine 2: verified\n"));

        let bin_entry = read_entry(&archive_path, "sample/bin/blob.dat", &ReadEntryOptions::default())
            .unwrap_or_else(|err| panic!("read bin from {filename}: {err}"));
        assert_eq!(bin_entry.encoding, "base64");
        assert!(bin_entry.text.is_none());
        assert_eq!(bin_entry.size, 7);

        // Selective single-entry extraction.
        let single_out = tmp.path().join(format!("single-{filename}.txt"));
        let single_bytes =
            extract_entry(&archive_path, "sample/README.md", &single_out, &ExtractOptions::default())
                .unwrap_or_else(|err| panic!("extract single entry from {filename}: {err}"));
        assert!(single_bytes > 0);
        assert_eq!(
            std::fs::read_to_string(&single_out).expect("read single extracted"),
            "# libarchiver Sample\nPure-Rust multi-format testing.\n"
        );

        // Full extraction with progress reporting.
        let out_dir = tmp.path().join(format!("extracted-{filename}"));
        let mut progress_events = Vec::new();
        let summary =
            extract_archive_with_progress(&archive_path, &out_dir, &ExtractOptions::default(), |p| {
                progress_events.push(p)
            })
            .unwrap_or_else(|err| panic!("extract {filename}: {err}"));

        assert_eq!(summary.format, *expected_fmt);
        assert_eq!(summary.files_extracted, 3);
        assert!(!progress_events.is_empty());
        assert_eq!(
            progress_events.last().expect("last progress").entries_processed,
            summary.entries_processed
        );
        assert_extracted_sample_matches(&out_dir);
    }
}

#[test]
fn roundtrip_aes256_encrypted_zip_and_7z() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = seed_sample_tree(tmp.path());

    // 1. AES-256 ZIP
    let zip_path = tmp.path().join("secret.zip");
    let created_zip = create_archive(
        std::slice::from_ref(&src),
        &zip_path,
        &CreateOptions {
            format: Some(ArchiveFormat::Zip),
            password: Some("correct-horse-battery-staple".to_owned()),
            zip_compression: Some(ZipCompression::Deflate),
            compression_level: None,
            follow_symlinks: Some(false),
        },
    )
    .expect("create encrypted zip");
    assert!(created_zip.encrypted);

    let zip_entries = list_entries(&zip_path, &ListOptions::default()).expect("list encrypted zip");
    assert!(
        zip_entries
            .iter()
            .any(|e| e.path == "sample/README.md" && e.encrypted)
    );

    let no_pw_err = read_entry(&zip_path, "sample/README.md", &ReadEntryOptions::default())
        .expect_err("reading encrypted zip without password must fail");
    assert_eq!(no_pw_err.code(), "ERR_PASSWORD_REQUIRED");

    let wrong_pw_err = read_entry(
        &zip_path,
        "sample/README.md",
        &ReadEntryOptions {
            password: Some("wrong-password".to_owned()),
            ..Default::default()
        },
    )
    .expect_err("reading encrypted zip with wrong password must fail");
    assert_eq!(wrong_pw_err.code(), "ERR_INVALID_PASSWORD");

    let ok_zip = read_entry(
        &zip_path,
        "sample/README.md",
        &ReadEntryOptions {
            password: Some("correct-horse-battery-staple".to_owned()),
            ..Default::default()
        },
    )
    .expect("read encrypted zip with right password");
    assert!(
        ok_zip
            .text
            .as_deref()
            .unwrap_or_default()
            .contains("libarchiver Sample")
    );

    let zip_out = tmp.path().join("zip-out");
    extract_archive(
        &zip_path,
        &zip_out,
        &ExtractOptions {
            password: Some("correct-horse-battery-staple".to_owned()),
            ..Default::default()
        },
    )
    .expect("extract encrypted zip");
    assert_extracted_sample_matches(&zip_out);

    // 2. AES-256 7z (with encrypted header)
    let sz_path = tmp.path().join("secret.7z");
    let created_7z = create_archive(
        std::slice::from_ref(&src),
        &sz_path,
        &CreateOptions {
            format: Some(ArchiveFormat::SevenZ),
            password: Some("sevenz-secret-key".to_owned()),
            zip_compression: None,
            compression_level: Some(3),
            follow_symlinks: Some(false),
        },
    )
    .expect("create encrypted 7z");
    assert!(created_7z.encrypted);

    assert!(
        list_entries(&sz_path, &ListOptions::default()).is_err(),
        "listing header-encrypted 7z without password must fail"
    );
    assert!(
        extract_archive(
            &sz_path,
            &tmp.path().join("sz-wrong"),
            &ExtractOptions {
                password: Some("not-the-right-key".to_owned()),
                ..Default::default()
            }
        )
        .is_err(),
        "extracting encrypted 7z with wrong password must fail"
    );

    let sz_entries = list_entries(
        &sz_path,
        &ListOptions {
            password: Some("sevenz-secret-key".to_owned()),
            ..Default::default()
        },
    )
    .expect("list encrypted 7z with password");
    assert!(
        sz_entries
            .iter()
            .any(|e| e.path == "sample/README.md" && e.encrypted)
    );

    let sz_out = tmp.path().join("sz-out");
    extract_archive(
        &sz_path,
        &sz_out,
        &ExtractOptions {
            password: Some("sevenz-secret-key".to_owned()),
            ..Default::default()
        },
    )
    .expect("extract encrypted 7z");
    assert_extracted_sample_matches(&sz_out);
}

#[test]
fn roundtrip_age_passphrase_x25519_and_encrypted_tar_zst_archives() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let src = seed_sample_tree(tmp.path());

    // 1. Keypair generation
    let kp = generate_age_keypair();
    assert!(kp.public_key.starts_with("age1"), "public key: {}", kp.public_key);
    assert!(kp.secret_key.starts_with("AGE-SECRET-KEY-1"), "secret key prefix check");

    // 2. Passphrase bytes (binary + armored)
    let message = b"confidential release notes 2026";
    for armor in [false, true] {
        let ct = age_encrypt_passphrase_bytes(
            message,
            "my-strong-passphrase",
            &AgeEncryptOptions { armor: Some(armor) },
        )
        .expect("encrypt passphrase bytes");
        if armor {
            assert!(
                std::str::from_utf8(&ct)
                    .expect("armor is utf8")
                    .starts_with("-----BEGIN AGE ENCRYPTED FILE-----")
            );
        }
        let pt = age_decrypt_passphrase_bytes(&ct, "my-strong-passphrase").expect("decrypt passphrase bytes");
        assert_eq!(pt, message);

        let bad = age_decrypt_passphrase_bytes(&ct, "wrong-passphrase").expect_err("wrong passphrase");
        assert_eq!(bad.code(), "ERR_INVALID_PASSWORD");
    }

    // 3. X25519 recipient/identity bytes (binary + armored)
    let kp2 = generate_age_keypair();
    for armor in [false, true] {
        let ct = age_encrypt_recipients_bytes(
            message,
            std::slice::from_ref(&kp.public_key),
            &AgeEncryptOptions { armor: Some(armor) },
        )
        .expect("encrypt recipient bytes");
        let pt = age_decrypt_identity_bytes(&ct, &kp.secret_key).expect("decrypt identity bytes");
        assert_eq!(pt, message);

        let wrong_id = age_decrypt_identity_bytes(&ct, &kp2.secret_key).expect_err("wrong identity");
        assert_eq!(wrong_id.code(), "ERR_INVALID_PASSWORD");
    }

    // 4. File encrypt/decrypt (passphrase + X25519)
    let plain_file = tmp.path().join("secret.txt");
    std::fs::write(&plain_file, "top secret payload\n").expect("write plain");

    let enc_pw = tmp.path().join("secret.txt.age");
    let dec_pw = tmp.path().join("secret-dec-pw.txt");
    let enc_res = age_encrypt_passphrase_file(
        &plain_file,
        &enc_pw,
        "file-passphrase",
        &AgeEncryptOptions { armor: Some(true) },
    )
    .expect("encrypt file passphrase");
    assert!(enc_res.armor);
    let dec_res =
        age_decrypt_passphrase_file(&enc_pw, &dec_pw, "file-passphrase").expect("decrypt file passphrase");
    assert_eq!(dec_res.plaintext_bytes, 19);
    assert_eq!(std::fs::read_to_string(&dec_pw).expect("read dec"), "top secret payload\n");

    let enc_key = tmp.path().join("secret-key.age");
    let dec_key = tmp.path().join("secret-dec-key.txt");
    age_encrypt_recipients_file(
        &plain_file,
        &enc_key,
        std::slice::from_ref(&kp.public_key),
        &AgeEncryptOptions { armor: Some(false) },
    )
    .expect("encrypt file recipients");
    age_decrypt_identity_file(&enc_key, &dec_key, &kp.secret_key).expect("decrypt file identity");
    assert_eq!(std::fs::read_to_string(&dec_key).expect("read dec key"), "top secret payload\n");

    // 5. Streaming TAR+Zstd+age encrypted archive (passphrase & X25519)
    let age_archive_pw = tmp.path().join("backup-pw.tar.zst.age");
    let sum_pw = create_encrypted_archive(
        std::slice::from_ref(&src),
        &age_archive_pw,
        &EncryptedArchiveCreateOptions {
            passphrase: Some("archive-passphrase".to_owned()),
            recipients: None,
            armor: Some(false),
            compression_level: Some(3),
            follow_symlinks: Some(false),
        },
    )
    .expect("create passphrase encrypted archive");
    assert_eq!(sum_pw.format, ArchiveFormat::Age);
    assert!(sum_pw.encrypted);

    let det = detect_format(&age_archive_pw).expect("detect age archive");
    assert_eq!(det.format, Some(ArchiveFormat::Age));
    assert_eq!(det.detected_by, "magic");
    assert!(det.is_encrypted_container);
    assert_eq!(det.inner_format, Some(ArchiveFormat::TarZst));

    let out_pw = tmp.path().join("restored-pw");
    let ext_pw = extract_encrypted_archive(
        &age_archive_pw,
        &out_pw,
        &EncryptedArchiveExtractOptions {
            passphrase: Some("archive-passphrase".to_owned()),
            identities: None,
            limits: None,
        },
        |_| {},
    )
    .expect("extract passphrase encrypted archive");
    assert_eq!(ext_pw.files_extracted, 3);
    assert_extracted_sample_matches(&out_pw);

    let age_archive_key = tmp.path().join("backup-key.tar.zst.age");
    create_encrypted_archive(
        std::slice::from_ref(&src),
        &age_archive_key,
        &EncryptedArchiveCreateOptions {
            passphrase: None,
            recipients: Some(vec![kp.public_key.clone()]),
            armor: Some(true),
            compression_level: Some(3),
            follow_symlinks: Some(false),
        },
    )
    .expect("create x25519 encrypted archive");

    let out_key = tmp.path().join("restored-key");
    let ext_key = extract_encrypted_archive(
        &age_archive_key,
        &out_key,
        &EncryptedArchiveExtractOptions {
            passphrase: None,
            identities: Some(vec![kp.secret_key.clone()]),
            limits: None,
        },
        |_| {},
    )
    .expect("extract x25519 encrypted archive");
    assert_eq!(ext_key.files_extracted, 3);
    assert_extracted_sample_matches(&out_key);
}

/// Crafts a genuine raw POSIX ustar TAR file containing arbitrary raw entry names and link targets,
/// bypassing `tar::Builder`'s path sanitization so we can test adversarial archives.
fn write_raw_tar(path: &Path, entries: &[(&str, u8, Option<&str>, &[u8])]) {
    let mut file = File::create(path).expect("create raw tar");
    for (name, typeflag, linkname, data) in entries {
        let mut header = [0u8; 512];
        let name_bytes = name.as_bytes();
        header[..name_bytes.len()].copy_from_slice(name_bytes);
        header[100..108].copy_from_slice(b"0000644\0");
        header[108..116].copy_from_slice(b"0000000\0");
        header[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", data.len());
        header[124..136].copy_from_slice(size_oct.as_bytes());
        header[136..148].copy_from_slice(b"14526300000\0");
        header[148..156].copy_from_slice(b"        ");
        header[156] = *typeflag;
        if let Some(link) = linkname {
            let lb = link.as_bytes();
            header[157..157 + lb.len()].copy_from_slice(lb);
        }
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");

        let checksum: u32 = header.iter().map(|b| u32::from(*b)).sum();
        let chk_oct = format!("{checksum:06o}\0 ");
        header[148..156].copy_from_slice(chk_oct.as_bytes());

        file.write_all(&header).expect("write tar header");
        if !data.is_empty() {
            file.write_all(data).expect("write tar data");
            let rem = data.len() % 512;
            if rem != 0 {
                let pad = vec![0u8; 512 - rem];
                file.write_all(&pad).expect("write tar padding");
            }
        }
    }
    file.write_all(&[0u8; 1024]).expect("write tar trailer");
}

#[test]
fn adversarial_zip_slip_and_absolute_paths_are_rejected_with_zero_escaped_writes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dest = tmp.path().join("sandbox/dest");
    std::fs::create_dir_all(&dest).expect("mkdir dest");

    // 1. Malicious ZIP with `../escape.txt`
    let evil_zip_rel = tmp.path().join("evil-rel.zip");
    {
        let mut zw = zip::ZipWriter::new(File::create(&evil_zip_rel).expect("create zip"));
        let opts = zip::write::SimpleFileOptions::default();
        zw.start_file("../escape.txt", opts).expect("start evil file");
        zw.write_all(b"pwned").expect("write evil payload");
        zw.finish().expect("finish zip");
    }
    let err = extract_archive(&evil_zip_rel, &dest, &ExtractOptions::default())
        .expect_err("ZIP with ../escape.txt must be rejected");
    assert_eq!(err.code(), "ERR_PATH_TRAVERSAL");
    assert!(!tmp.path().join("sandbox/escape.txt").exists());

    // 2. Malicious ZIP with `/tmp/abs.txt`
    let evil_zip_abs = tmp.path().join("evil-abs.zip");
    {
        let mut zw = zip::ZipWriter::new(File::create(&evil_zip_abs).expect("create zip"));
        let opts = zip::write::SimpleFileOptions::default();
        zw.start_file("/tmp/abs.txt", opts).expect("start abs file");
        zw.write_all(b"pwned").expect("write abs payload");
        zw.finish().expect("finish zip");
    }
    let err_abs = extract_archive(&evil_zip_abs, &dest, &ExtractOptions::default())
        .expect_err("ZIP with /tmp/abs.txt must be rejected");
    assert_eq!(err_abs.code(), "ERR_PATH_TRAVERSAL");
    assert!(!Path::new("/tmp/abs.txt").exists());

    // 3. Malicious ZIP with Windows drive prefix `C:\evil.txt`
    let evil_zip_drive = tmp.path().join("evil-drive.zip");
    {
        let mut zw = zip::ZipWriter::new(File::create(&evil_zip_drive).expect("create zip"));
        let opts = zip::write::SimpleFileOptions::default();
        zw.start_file(r"C:\evil.txt", opts).expect("start drive file");
        zw.write_all(b"pwned").expect("write drive payload");
        zw.finish().expect("finish zip");
    }
    let err_drive = extract_archive(&evil_zip_drive, &dest, &ExtractOptions::default())
        .expect_err("ZIP with Windows drive prefix must be rejected");
    assert_eq!(err_drive.code(), "ERR_PATH_TRAVERSAL");

    // 4. Malicious raw TAR with `../tar-escape.txt`
    let evil_tar = tmp.path().join("evil-rel.tar");
    write_raw_tar(&evil_tar, &[("../tar-escape.txt", b'0', None, b"tar pwned")]);
    let err_tar = extract_archive(&evil_tar, &dest, &ExtractOptions::default())
        .expect_err("TAR with ../tar-escape.txt must be rejected");
    assert_eq!(err_tar.code(), "ERR_PATH_TRAVERSAL");
    assert!(!tmp.path().join("sandbox/tar-escape.txt").exists());

    // 5. Malicious raw TAR with `/tmp/tar-abs.txt`
    let evil_tar_abs = tmp.path().join("evil-abs.tar");
    write_raw_tar(&evil_tar_abs, &[("/tmp/tar-abs.txt", b'0', None, b"tar abs")]);
    let err_tar_abs = extract_archive(&evil_tar_abs, &dest, &ExtractOptions::default())
        .expect_err("TAR with /tmp/tar-abs.txt must be rejected");
    assert_eq!(err_tar_abs.code(), "ERR_PATH_TRAVERSAL");
}

#[test]
fn adversarial_symlink_policies_block_root_escape() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let evil_symlink_tar = tmp.path().join("symlink-escape.tar");
    write_raw_tar(
        &evil_symlink_tar,
        &[
            ("good.txt", b'0', None, b"ok"),
            ("evil-link", b'2', Some("../../outside.txt"), b""),
        ],
    );

    // 1. Default Deny policy must reject symlink with ERR_SYMLINK_DENIED
    let dest_deny = tmp.path().join("dest-deny");
    let err_deny = extract_archive(&evil_symlink_tar, &dest_deny, &ExtractOptions::default())
        .expect_err("default SymlinkPolicy::Deny must reject symlink");
    assert_eq!(err_deny.code(), "ERR_SYMLINK_DENIED");
    assert!(!dest_deny.join("evil-link").exists());

    // 2. Skip policy skips symlink and extracts safe file
    let dest_skip = tmp.path().join("dest-skip");
    let sum_skip = extract_archive(
        &evil_symlink_tar,
        &dest_skip,
        &ExtractOptions {
            limits: Some(ExtractLimits {
                symlink_policy: Some(SymlinkPolicy::Skip),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .expect("SymlinkPolicy::Skip should skip symlink");
    assert_eq!(sum_skip.files_extracted, 1);
    assert_eq!(sum_skip.entries_skipped, 1);
    assert!(std::fs::symlink_metadata(dest_skip.join("evil-link")).is_err());

    // 3. WithinRoot policy rejects escaping symlink with ERR_PATH_TRAVERSAL
    let dest_within = tmp.path().join("dest-within-bad");
    let err_within = extract_archive(
        &evil_symlink_tar,
        &dest_within,
        &ExtractOptions {
            limits: Some(ExtractLimits {
                symlink_policy: Some(SymlinkPolicy::WithinRoot),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .expect_err("SymlinkPolicy::WithinRoot must reject escaping target");
    assert_eq!(err_within.code(), "ERR_PATH_TRAVERSAL");

    // 4. WithinRoot policy allows verified internal relative symlink
    #[cfg(unix)]
    {
        let safe_symlink_tar = tmp.path().join("symlink-safe.tar");
        write_raw_tar(
            &safe_symlink_tar,
            &[
                ("docs/readme.txt", b'0', None, b"safe target"),
                ("docs/link.txt", b'2', Some("readme.txt"), b""),
            ],
        );
        let dest_safe = tmp.path().join("dest-within-ok");
        let sum_safe = extract_archive(
            &safe_symlink_tar,
            &dest_safe,
            &ExtractOptions {
                limits: Some(ExtractLimits {
                    symlink_policy: Some(SymlinkPolicy::WithinRoot),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .expect("safe internal symlink allowed under WithinRoot");
        assert_eq!(sum_safe.symlinks_created, 1);
        assert_eq!(
            std::fs::read_to_string(dest_safe.join("docs/link.txt")).expect("read via safe symlink"),
            "safe target"
        );
    }
}

#[test]
fn adversarial_decompression_bomb_and_size_limits_trigger_mid_stream() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // Real 4 MiB all-zero payload compresses to ~4 KiB (~1000x ratio!) in ZIP and TAR.GZ.
    let bomb_payload = vec![0u8; 4 * 1024 * 1024];

    // 1. Real ZIP compression bomb
    let zip_bomb = tmp.path().join("bomb.zip");
    {
        let mut zw = zip::ZipWriter::new(File::create(&zip_bomb).expect("create bomb zip"));
        let opts =
            zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        zw.start_file("zeros.bin", opts).expect("start bomb entry");
        zw.write_all(&bomb_payload).expect("write bomb payload");
        zw.finish().expect("finish bomb zip");
    }

    let bomb_dest = tmp.path().join("bomb-zip-out");
    let zip_bomb_err = extract_archive(
        &zip_bomb,
        &bomb_dest,
        &ExtractOptions {
            limits: Some(ExtractLimits {
                max_compression_ratio: Some(25.0),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .expect_err("ZIP bomb must be rejected by compression ratio guard");
    assert_eq!(zip_bomb_err.code(), "ERR_BOMB_DETECTED");
    assert!(!bomb_dest.join("zeros.bin").exists());

    // 2. Real TAR.GZ streaming compression bomb
    let targz_bomb = tmp.path().join("bomb.tar.gz");
    {
        let raw_tar = tmp.path().join("bomb-raw.tar");
        write_raw_tar(&raw_tar, &[("zeros.bin", b'0', None, &bomb_payload)]);
        let mut gz = flate2::write::GzEncoder::new(
            File::create(&targz_bomb).expect("create bomb.tar.gz"),
            flate2::Compression::best(),
        );
        let mut src = File::open(&raw_tar).expect("open raw tar");
        std::io::copy(&mut src, &mut gz).expect("compress bomb tar");
        gz.finish().expect("finish gz");
    }

    let targz_dest = tmp.path().join("bomb-targz-out");
    let targz_bomb_err = extract_archive(
        &targz_bomb,
        &targz_dest,
        &ExtractOptions {
            limits: Some(ExtractLimits {
                max_compression_ratio: Some(25.0),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .expect_err("TAR.GZ bomb must be rejected mid-stream by compression ratio guard");
    assert_eq!(targz_bomb_err.code(), "ERR_BOMB_DETECTED");
    assert!(!targz_dest.join("zeros.bin").exists(), "partial bomb output must be cleaned up");

    // 3. max_entry_bytes and max_entries enforcement
    let size_err = read_entry(
        &zip_bomb,
        "zeros.bin",
        &ReadEntryOptions {
            limits: Some(ExtractLimits {
                max_entry_bytes: Some(1024),
                max_compression_ratio: Some(10_000.0),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .expect_err("max_entry_bytes must reject oversized entry");
    assert_eq!(size_err.code(), "ERR_LIMIT_EXCEEDED");

    let count_err = extract_archive(
        &zip_bomb,
        &tmp.path().join("count-out"),
        &ExtractOptions {
            limits: Some(ExtractLimits {
                max_entries: Some(0),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .expect_err("max_entries == 0 must be rejected as EINVAL");
    assert_eq!(
        count_err,
        ArchiveError::InvalidArgument("max_entries must be greater than zero".to_owned())
    );
}

#[cfg(unix)]
#[test]
fn regression_symlink_chain_hardlink_escapes_and_inode_truncation_are_blocked() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Symlink chain `d/up -> ..` + `out -> d/up/../secret` under WithinRoot must be rejected
    let chain_tar = tmp.path().join("chain.tar");
    write_raw_tar(
        &chain_tar,
        &[
            ("d", b'5', None, b""),
            ("d/up", b'2', Some(".."), b""),
            ("out", b'2', Some("d/up/../secret"), b""),
        ],
    );
    let err_chain = extract_archive(
        &chain_tar,
        &tmp.path().join("dest-chain"),
        &ExtractOptions {
            limits: Some(ExtractLimits {
                symlink_policy: Some(SymlinkPolicy::WithinRoot),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .expect_err("symlink target with `..` after normal segment must be rejected");
    assert_eq!(err_chain.code(), "ERR_PATH_TRAVERSAL");

    // 2. Writing a regular file through an earlier internal symlink `d/up -> ..` must be rejected
    let traverse_tar = tmp.path().join("traverse.tar");
    write_raw_tar(
        &traverse_tar,
        &[
            ("d", b'5', None, b""),
            ("d/up", b'2', Some(".."), b""),
            ("d/up/escape.txt", b'0', None, b"through symlink"),
        ],
    );
    let err_trav = extract_archive(
        &traverse_tar,
        &tmp.path().join("dest-trav"),
        &ExtractOptions {
            limits: Some(ExtractLimits {
                symlink_policy: Some(SymlinkPolicy::WithinRoot),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .expect_err("traversing intermediate symlink must be rejected");
    assert_eq!(err_trav.code(), "ERR_PATH_TRAVERSAL");

    // 3. Hardlink to a relative symlink (`out -> d/s` where `d/s -> ../secret`) must be rejected
    let hl_symlink_tar = tmp.path().join("hl-symlink.tar");
    write_raw_tar(
        &hl_symlink_tar,
        &[
            ("secret", b'0', None, b"inside"),
            ("d", b'5', None, b""),
            ("d/s", b'2', Some("../secret"), b""),
            ("out", b'1', Some("d/s"), b""),
        ],
    );
    let err_hl = extract_archive(
        &hl_symlink_tar,
        &tmp.path().join("dest-hl-sym"),
        &ExtractOptions {
            limits: Some(ExtractLimits {
                symlink_policy: Some(SymlinkPolicy::WithinRoot),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .expect_err("hardlink to symlink must be rejected");
    assert_eq!(err_hl.code(), "ERR_PATH_TRAVERSAL");

    // 4. Hardlink to a pre-existing file in dest_dir (not extracted by archive) must be rejected
    let dest_pre = tmp.path().join("dest-preexisting");
    std::fs::create_dir_all(&dest_pre).expect("mkdir dest-preexisting");
    std::fs::write(dest_pre.join("private.txt"), "top-secret").expect("write private");
    let hl_pre_tar = tmp.path().join("hl-pre.tar");
    write_raw_tar(&hl_pre_tar, &[("stolen.txt", b'1', Some("private.txt"), b"")]);
    let err_pre = extract_archive(
        &hl_pre_tar,
        &dest_pre,
        &ExtractOptions {
            limits: Some(ExtractLimits {
                symlink_policy: Some(SymlinkPolicy::WithinRoot),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .expect_err("hardlink to pre-existing file must be rejected");
    assert_eq!(err_pre.code(), "ERR_PATH_TRAVERSAL");

    // Legitimate control: hardlink to a regular file extracted in the same archive succeeds
    let hl_ok_tar = tmp.path().join("hl-ok.tar");
    write_raw_tar(
        &hl_ok_tar,
        &[
            ("orig.txt", b'0', None, b"shared data"),
            ("alias.txt", b'1', Some("orig.txt"), b""),
        ],
    );
    let dest_ok = tmp.path().join("dest-hl-ok");
    let sum_ok = extract_archive(
        &hl_ok_tar,
        &dest_ok,
        &ExtractOptions {
            limits: Some(ExtractLimits {
                symlink_policy: Some(SymlinkPolicy::WithinRoot),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .expect("legitimate intra-archive hardlink succeeds");
    assert_eq!(sum_ok.files_extracted, 1);
    assert_eq!(sum_ok.symlinks_created, 1);
    assert_eq!(
        std::fs::read_to_string(dest_ok.join("alias.txt")).expect("read alias"),
        "shared data"
    );

    // 5. Overwriting an existing hardlink in dest_dir must NOT truncate the external shared inode
    let outside = tmp.path().join("outside-precious.txt");
    std::fs::write(&outside, "must-not-be-truncated").expect("write outside");
    let dest_ov = tmp.path().join("dest-overwrite");
    std::fs::create_dir_all(&dest_ov).expect("mkdir dest-overwrite");
    std::fs::hard_link(&outside, dest_ov.join("target.txt")).expect("create hardlink");

    let ov_tar = tmp.path().join("overwrite.tar");
    write_raw_tar(&ov_tar, &[("target.txt", b'0', None, b"replaced")]);
    extract_archive(&ov_tar, &dest_ov, &ExtractOptions::default()).expect("extract overwrite");
    assert_eq!(
        std::fs::read_to_string(dest_ov.join("target.txt")).expect("read target"),
        "replaced"
    );
    assert_eq!(
        std::fs::read_to_string(&outside).expect("read outside"),
        "must-not-be-truncated",
        "external file sharing inode must remain intact"
    );
}

#[test]
fn regression_deep_tree_tar_skipped_bomb_benign_dot_and_age_integrity() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Deeply nested path in ZIP is rejected by browse_tree with ERR_LIMIT_EXCEEDED
    let deep_zip = tmp.path().join("deep.zip");
    {
        let mut zw = zip::ZipWriter::new(File::create(&deep_zip).expect("create deep zip"));
        let opts = zip::write::SimpleFileOptions::default();
        let deep_name = vec!["a"; 400].join("/");
        zw.start_file(deep_name, opts).expect("start deep entry");
        zw.write_all(b"x").expect("write");
        zw.finish().expect("finish");
    }
    let tree_err = browse_tree(&deep_zip, &BrowseTreeOptions::default())
        .expect_err("deep path must fail with ERR_LIMIT_EXCEEDED");
    assert_eq!(tree_err.code(), "ERR_LIMIT_EXCEEDED");

    // 2. Selective read_entry in compressed TAR must NOT decompress a preceding bomb entry
    let skipped_bomb_targz = tmp.path().join("skipped-bomb.tar.gz");
    {
        let raw_tar = tmp.path().join("skipped-bomb.tar");
        let zeros = vec![0u8; 4 * 1024 * 1024];
        write_raw_tar(
            &raw_tar,
            &[
                ("big-zeros.bin", b'0', None, &zeros),
                ("small.txt", b'0', None, b"hello"),
            ],
        );
        let mut gz = flate2::write::GzEncoder::new(
            File::create(&skipped_bomb_targz).expect("create targz"),
            flate2::Compression::best(),
        );
        std::io::copy(&mut File::open(&raw_tar).expect("open"), &mut gz).expect("copy");
        gz.finish().expect("finish gz");
    }
    let skipped_err = read_entry(
        &skipped_bomb_targz,
        "small.txt",
        &ReadEntryOptions {
            limits: Some(ExtractLimits {
                max_compression_ratio: Some(25.0),
                ..Default::default()
            }),
            ..Default::default()
        },
    )
    .expect_err("scanning past a bomb entry in tar.gz must fail with ERR_BOMB_DETECTED");
    assert_eq!(skipped_err.code(), "ERR_BOMB_DETECTED");

    // 3. Benign root `./` directory entry in TAR extracts cleanly
    let dot_tar = tmp.path().join("dot-root.tar");
    write_raw_tar(&dot_tar, &[("./", b'5', None, b""), ("./hello.txt", b'0', None, b"hi")]);
    let dot_out = tmp.path().join("dot-out");
    let dot_sum = extract_archive(&dot_tar, &dot_out, &ExtractOptions::default()).expect("extract ./ tar");
    assert_eq!(dot_sum.files_extracted, 1);
    assert_eq!(std::fs::read_to_string(dot_out.join("hello.txt")).expect("read hello"), "hi");

    // 4. In-place age file encryption preserves plaintext instead of truncating to 0 bytes
    let inplace = tmp.path().join("inplace.txt");
    std::fs::write(&inplace, "important-in-place-data").expect("write inplace");
    let enc_res = age_encrypt_passphrase_file(
        &inplace,
        &inplace,
        "inplace-pw",
        &AgeEncryptOptions { armor: Some(false) },
    )
    .expect("in-place encrypt");
    assert_eq!(enc_res.plaintext_bytes, 23);
    let dec_out = tmp.path().join("inplace-dec.txt");
    age_decrypt_passphrase_file(&inplace, &dec_out, "inplace-pw").expect("decrypt in-place");
    assert_eq!(std::fs::read_to_string(&dec_out).expect("read dec"), "important-in-place-data");

    // 5. Tampered multi-chunk age file decryption does NOT leave partial plaintext or clobber output
    let multi_plain = tmp.path().join("multi.bin");
    let payload: Vec<u8> = (0..(150 * 1024)).map(|i| (i % 251) as u8).collect();
    std::fs::write(&multi_plain, &payload).expect("write multi");
    let multi_age = tmp.path().join("multi.bin.age");
    age_encrypt_passphrase_file(
        &multi_plain,
        &multi_age,
        "multi-pw",
        &AgeEncryptOptions { armor: Some(false) },
    )
    .expect("encrypt multi");
    let mut ct = std::fs::read(&multi_age).expect("read multi ct");
    let last = ct.len() - 1;
    ct[last] ^= 0xFF;
    std::fs::write(&multi_age, &ct).expect("write tampered multi ct");

    let target_existing = tmp.path().join("keep-existing.txt");
    std::fs::write(&target_existing, "original-good-content").expect("write existing");
    assert!(age_decrypt_passphrase_file(&multi_age, &target_existing, "multi-pw").is_err());
    assert_eq!(
        std::fs::read_to_string(&target_existing).expect("existing preserved"),
        "original-good-content"
    );

    let target_new = tmp.path().join("no-partial.bin");
    assert!(age_decrypt_passphrase_file(&multi_age, &target_new, "multi-pw").is_err());
    assert!(!target_new.exists(), "failed decryption must not leave partial plaintext");

    // 6. Tampered trailing chunk in `.tar.zst.age` is rejected instead of returning Ok at TAR EOF
    let src_dir = tmp.path().join("age-tar-src");
    std::fs::create_dir_all(&src_dir).expect("mkdir");
    std::fs::write(src_dir.join("data.bin"), &payload).expect("write data");
    let enc_arc = tmp.path().join("tampered.tar.zst.age");
    create_encrypted_archive(
        &[src_dir],
        &enc_arc,
        &EncryptedArchiveCreateOptions {
            passphrase: Some("stream-pw".to_owned()),
            compression_level: Some(1),
            ..Default::default()
        },
    )
    .expect("create enc archive");
    let mut arc_bytes = std::fs::read(&enc_arc).expect("read enc arc");
    let end = arc_bytes.len() - 1;
    arc_bytes[end] ^= 0xAA;
    std::fs::write(&enc_arc, &arc_bytes).expect("write tampered enc arc");

    assert!(
        extract_encrypted_archive(
            &enc_arc,
            &tmp.path().join("tampered-out"),
            &EncryptedArchiveExtractOptions {
                passphrase: Some("stream-pw".to_owned()),
                ..Default::default()
            },
            |_| {},
        )
        .is_err(),
        "tampered trailing age chunk must fail extraction"
    );

    // 7. Truncated TAR entry must fail with ERR_CORRUPT_ARCHIVE and preserve existing output
    let trunc_tar = tmp.path().join("truncated.tar");
    write_raw_tar(&trunc_tar, &[("file.txt", b'0', None, b"0123456789abcdef")]);
    let mut raw_bytes = std::fs::read(&trunc_tar).expect("read tar");
    // Truncate inside the 16-byte payload (512-byte header + only 5 bytes of payload).
    raw_bytes.truncate(512 + 5);
    std::fs::write(&trunc_tar, &raw_bytes).expect("write truncated tar");

    let keep_single = tmp.path().join("keep-single.txt");
    std::fs::write(&keep_single, "complete-original").expect("write keep-single");
    let trunc_err = extract_entry(&trunc_tar, "file.txt", &keep_single, &ExtractOptions::default())
        .expect_err("truncated TAR entry must fail");
    assert_eq!(trunc_err.code(), "ERR_CORRUPT_ARCHIVE");
    assert_eq!(
        std::fs::read_to_string(&keep_single).expect("original preserved"),
        "complete-original"
    );

    // 8. Forward-referenced symlink chaining into a pre-existing outside symlink is rejected
    #[cfg(unix)]
    {
        let dest_fwd = tmp.path().join("dest-fwd-chain");
        let existing_sub = dest_fwd.join("existing");
        std::fs::create_dir_all(&existing_sub).expect("mkdir existing");
        let outside_secret = tmp.path().join("outside-fwd-secret.txt");
        std::fs::write(&outside_secret, "secret").expect("write secret");
        std::os::unix::fs::symlink(&outside_secret, existing_sub.join("esc"))
            .expect("create pre-existing outside symlink");

        let fwd_tar = tmp.path().join("fwd-chain.tar");
        write_raw_tar(
            &fwd_tar,
            &[
                ("a", b'2', Some("missing/esc"), b""),
                ("missing", b'2', Some("existing"), b""),
            ],
        );
        let fwd_err = extract_archive(
            &fwd_tar,
            &dest_fwd,
            &ExtractOptions {
                limits: Some(ExtractLimits {
                    symlink_policy: Some(SymlinkPolicy::WithinRoot),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .expect_err("forward-ref symlink chain into pre-existing outside symlink must be rejected");
        assert_eq!(fwd_err.code(), "ERR_PATH_TRAVERSAL");
        assert!(std::fs::symlink_metadata(dest_fwd.join("a")).is_err());
    }
}
