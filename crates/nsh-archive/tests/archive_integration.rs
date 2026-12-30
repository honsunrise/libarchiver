//! Zero-mock integration tests for the `nsh-archive` NSH module wrapper.
//!
//! Verifies re-exported pure-Rust `libarchiver` APIs, NSH capability sandboxing
//! (`capabilities.fs.read`, `capabilities.fs.write`, path traversal & symlink escape blocking),
//! and generated TypeScript declarations.

use nsh_archive::{
    AgeEncryptOptions, age_decrypt_passphrase_bytes, age_encrypt_passphrase_bytes, engine_info,
    generate_age_keypair,
};

#[test]
fn reexported_libarchiver_engine_works_standalone() {
    let info = engine_info();
    assert_eq!(info.name, "libarchiver");
    assert!(info.pure_rust);

    let kp = generate_age_keypair();
    assert!(kp.public_key.starts_with("age1"));
    assert!(kp.secret_key.starts_with("AGE-SECRET-KEY-1"));

    let ct = age_encrypt_passphrase_bytes(b"hello nsh-archive", "pw123", &AgeEncryptOptions::default())
        .expect("encrypt");
    let pt = age_decrypt_passphrase_bytes(&ct, "pw123").expect("decrypt");
    assert_eq!(pt, b"hello nsh-archive");
}

#[cfg(feature = "nsh")]
mod nsh_sandbox_tests {
    use std::path::Path;
    use std::sync::Arc;

    use nsh_archive::{
        AgeCrypto, AgeEncryptOptions, Archive, ArchiveFormat, BrowseTreeOptions, CreateOptions,
        EncryptedArchiveCreateOptions, EncryptedArchiveExtractOptions, ExtractLimits, ExtractOptions,
        ListOptions, ReadEntryOptions, SymlinkPolicy, authorize_archive_path,
    };
    use nsh_core::access::{Access, Capabilities, FileGrants, TrustedPaths};
    use nsh_core::element::{Quotas, System, codes, declarations};

    fn make_restricted_system(root: &Path, read: Vec<&str>, write: Vec<&str>) -> System {
        let mut declared = Capabilities::default();
        declared.fs = FileGrants::default();
        declared.fs.read = read.into_iter().map(str::to_owned).collect();
        declared.fs.write = write.into_iter().map(str::to_owned).collect();

        let mut paths = TrustedPaths::default();
        paths.plugin_dir = Some(root.to_path_buf());
        paths.home_dir = Some(root.to_path_buf());
        paths.cache_dir = Some(root.join("cache"));

        System::new(
            Arc::new(Access {
                declared,
                granted: None,
            }),
            Some(root.join("data")),
            paths,
            Quotas::default(),
        )
    }

    #[test]
    fn capability_enforcement_guards_read_write_traversal_and_symlinks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let data_dir = tmp.path().join("data");
        let outside_dir = tmp.path().join("outside");
        std::fs::create_dir_all(data_dir.join("src")).expect("mkdir data/src");
        std::fs::create_dir_all(&outside_dir).expect("mkdir outside");
        std::fs::write(data_dir.join("src/hello.txt"), "sandboxed content\n").expect("write hello");
        std::fs::write(outside_dir.join("secret.txt"), "outside secret\n").expect("write outside");

        let sys_ro = make_restricted_system(tmp.path(), vec!["${dataDir}"], vec![]);
        let sys_rw = make_restricted_system(tmp.path(), vec!["${dataDir}"], vec!["${dataDir}"]);

        // 1. Creating an archive requires fs.write
        let denied_create = Archive::create(
            vec!["${dataDir}/src".to_owned()],
            "${dataDir}/bundle.zip".to_owned(),
            None,
            sys_ro.clone(),
        );
        assert!(denied_create.is_err(), "create must be denied without fs.write");

        let err =
            authorize_archive_path(&sys_ro, "${dataDir}/bundle.zip", true).expect_err("must deny write");
        assert_eq!(err.code(), codes::ACCESS_DENIED);

        // 2. Creating, detecting, browsing, reading, and extracting succeed with fs.read + fs.write
        let created = Archive::create(
            vec!["${dataDir}/src".to_owned()],
            "${dataDir}/bundle.zip".to_owned(),
            Some(CreateOptions {
                format: Some(ArchiveFormat::Zip),
                password: Some("nsh-zip-pw".to_owned()),
                ..Default::default()
            }),
            sys_rw.clone(),
        )
        .expect("create zip inside dataDir");
        assert!(created.encrypted);

        let det = Archive::detect_format("${dataDir}/bundle.zip".to_owned(), sys_ro.clone())
            .expect("detect with read-only");
        assert_eq!(det.format, Some(ArchiveFormat::Zip));

        let entries = Archive::list_entries(
            "${dataDir}/bundle.zip".to_owned(),
            Some(ListOptions::default()),
            sys_ro.clone(),
        )
        .expect("list with read-only");
        assert!(entries.iter().any(|e| e.path == "src/hello.txt"));

        let tree = Archive::browse_tree(
            "${dataDir}/bundle.zip".to_owned(),
            Some(BrowseTreeOptions::default()),
            sys_ro.clone(),
        )
        .expect("browse tree with read-only");
        assert_eq!(tree.file_count, 1);

        let content = Archive::read_entry(
            "${dataDir}/bundle.zip".to_owned(),
            "src/hello.txt".to_owned(),
            Some(ReadEntryOptions {
                password: Some("nsh-zip-pw".to_owned()),
                ..Default::default()
            }),
            sys_ro.clone(),
        )
        .expect("read entry with read-only");
        assert_eq!(content.text.as_deref(), Some("sandboxed content\n"));

        // Extracting requires fs.write
        assert!(
            Archive::extract(
                "${dataDir}/bundle.zip".to_owned(),
                "${dataDir}/out".to_owned(),
                Some(ExtractOptions {
                    password: Some("nsh-zip-pw".to_owned()),
                    ..Default::default()
                }),
                sys_ro.clone(),
            )
            .is_err(),
            "extract must fail with read-only grants"
        );

        let extracted = Archive::extract(
            "${dataDir}/bundle.zip".to_owned(),
            "${dataDir}/out".to_owned(),
            Some(ExtractOptions {
                password: Some("nsh-zip-pw".to_owned()),
                limits: Some(ExtractLimits {
                    symlink_policy: Some(SymlinkPolicy::Deny),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            sys_rw.clone(),
        )
        .expect("extract with write grants");
        assert_eq!(extracted.files_extracted, 1);

        // 3. Encrypted archive + AgeCrypto file operations honor fs.read / fs.write
        let kp = AgeCrypto::generate_age_keypair();
        Archive::create_encrypted_archive(
            vec!["${dataDir}/src".to_owned()],
            "${dataDir}/vault.tar.zst.age".to_owned(),
            EncryptedArchiveCreateOptions {
                recipients: Some(vec![kp.public_key.clone()]),
                ..Default::default()
            },
            sys_rw.clone(),
        )
        .expect("create encrypted archive");

        let restored = Archive::extract_encrypted_archive(
            "${dataDir}/vault.tar.zst.age".to_owned(),
            "${dataDir}/vault-out".to_owned(),
            EncryptedArchiveExtractOptions {
                identities: Some(vec![kp.secret_key.clone()]),
                ..Default::default()
            },
            sys_rw.clone(),
        )
        .expect("extract encrypted archive");
        assert_eq!(restored.files_extracted, 1);

        // AgeCrypto file write denied without fs.write
        assert!(
            AgeCrypto::age_encrypt_passphrase_file(
                "${dataDir}/src/hello.txt".to_owned(),
                "${dataDir}/hello.age".to_owned(),
                "pass".to_owned(),
                Some(AgeEncryptOptions { armor: Some(true) }),
                sys_ro.clone(),
            )
            .is_err()
        );

        AgeCrypto::age_encrypt_passphrase_file(
            "${dataDir}/src/hello.txt".to_owned(),
            "${dataDir}/hello.age".to_owned(),
            "pass".to_owned(),
            Some(AgeEncryptOptions { armor: Some(true) }),
            sys_rw.clone(),
        )
        .expect("encrypt file with rw");

        // 4. Path traversal and escaping symlink checks
        assert!(authorize_archive_path(&sys_rw, "${dataDir}/../outside/secret.txt", false).is_err());
        assert!(authorize_archive_path(&sys_rw, "../outside/secret.txt", false).is_err());
        assert!(
            Archive::detect_format(outside_dir.join("secret.txt").display().to_string(), sys_rw.clone())
                .is_err()
        );

        #[cfg(unix)]
        {
            let link_path = data_dir.join("escape-link");
            std::os::unix::fs::symlink(&outside_dir, &link_path).expect("create symlink");
            assert!(
                authorize_archive_path(&sys_rw, "${dataDir}/escape-link", false).is_err(),
                "symlink escaping granted root must be denied"
            );
            assert!(
                authorize_archive_path(&sys_rw, "${dataDir}/escape-link/secret.txt", false).is_err(),
                "nested read under escaping symlink must be denied"
            );
            assert!(
                authorize_archive_path(&sys_rw, "${dataDir}/escape-link/out.zip", true).is_err(),
                "nested write under escaping symlink must be denied"
            );

            // Dangling symlink pointing to a non-existent file outside granted root must be denied
            let dangling = data_dir.join("dangling-escape.zip");
            let outside_new = outside_dir.join("created-outside.zip");
            std::os::unix::fs::symlink(&outside_new, &dangling).expect("create dangling symlink");
            assert!(
                authorize_archive_path(&sys_rw, "${dataDir}/dangling-escape.zip", true).is_err(),
                "dangling symlink escaping granted root must be denied"
            );
            assert!(
                Archive::create(
                    vec!["${dataDir}/src".to_owned()],
                    "${dataDir}/dangling-escape.zip".to_owned(),
                    None,
                    sys_rw.clone(),
                )
                .is_err(),
                "Archive::create must not create files through dangling outside symlink"
            );
            assert!(!outside_new.exists(), "outside file must not be created");

            // Nested symlink inside granted dir must be blocked even when follow_symlinks == true
            let leak_link = data_dir.join("src/leak-secret.txt");
            std::os::unix::fs::symlink(outside_dir.join("secret.txt"), &leak_link)
                .expect("create nested leak symlink");
            assert!(
                Archive::create(
                    vec!["${dataDir}/src".to_owned()],
                    "${dataDir}/leak.zip".to_owned(),
                    Some(CreateOptions {
                        follow_symlinks: Some(true),
                        ..Default::default()
                    }),
                    sys_rw.clone(),
                )
                .is_err(),
                "follow_symlinks=true must not read outside fs.read via nested symlink"
            );
            std::fs::remove_file(&leak_link).expect("cleanup leak link");

            // Explicit source symlink must be rejected when follow_symlinks == false
            let dir_link = data_dir.join("src-link");
            std::os::unix::fs::symlink(data_dir.join("src"), &dir_link).expect("create internal dir link");
            assert!(
                Archive::create(
                    vec!["${dataDir}/src-link".to_owned()],
                    "${dataDir}/from-link.zip".to_owned(),
                    Some(CreateOptions {
                        follow_symlinks: Some(false),
                        ..Default::default()
                    }),
                    sys_rw.clone(),
                )
                .is_err(),
                "explicit source symlink must be rejected when follow_symlinks is false"
            );
            std::fs::remove_file(&dir_link).expect("cleanup dir link");
        }

        // Legitimate control: uncreated subdirectory under granted subdir root is allowed
        let sys_subdir =
            make_restricted_system(tmp.path(), vec!["${dataDir}/exports"], vec!["${dataDir}/exports"]);
        assert!(
            authorize_archive_path(&sys_subdir, "${dataDir}/exports/new-archive.zip", true).is_ok(),
            "writing inside an uncreated granted subdirectory must be permitted"
        );

        // NSH sandboxed extraction rejects SymlinkPolicy::WithinRoot to prevent fs.read root redirection
        assert!(
            Archive::extract(
                "${dataDir}/bundle.zip".to_owned(),
                "${dataDir}/out-within".to_owned(),
                Some(ExtractOptions {
                    password: Some("nsh-zip-pw".to_owned()),
                    limits: Some(ExtractLimits {
                        symlink_policy: Some(SymlinkPolicy::WithinRoot),
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
                sys_rw.clone(),
            )
            .is_err(),
            "NSH sandboxed extraction must reject SymlinkPolicy::WithinRoot"
        );
    }

    #[test]
    fn typescript_declarations_export_archive_and_agecrypto_api() {
        let ui_set = nsh_archive::registry();
        let dts = declarations(&ui_set, &[]);
        for symbol in [
            "Archive",
            "AgeCrypto",
            "engineInfo",
            "detectFormat",
            "listEntries",
            "browseTree",
            "readEntry",
            "extractEntry",
            "extract",
            "create",
            "createEncryptedArchive",
            "extractEncryptedArchive",
            "generateAgeKeypair",
            "ageEncryptPassphrase",
            "ageDecryptPassphrase",
            "ageEncryptRecipients",
            "ageDecryptIdentity",
            "ageEncryptPassphraseFile",
            "ageDecryptPassphraseFile",
            "ageEncryptRecipientsFile",
            "ageDecryptIdentityFile",
            "ArchiveEntry",
            "TreeNode",
            "ExtractLimits",
            "ExtractSummary",
            "CreateSummary",
            "AgeKeypair",
        ] {
            assert!(dts.contains(symbol), "declarations must export `{symbol}`:\n{dts}");
        }
    }
}
