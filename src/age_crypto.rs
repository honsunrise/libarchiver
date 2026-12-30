//! Modern `age` file, byte-buffer, and encrypted TAR+Zstd archive encryption/decryption.

#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::iter;
use std::path::{Path, PathBuf};

use age::armor::{ArmoredReader, ArmoredWriter, Format as ArmorFormat};
use age::secrecy::{ExposeSecret, SecretString};
use age::{DecryptError, Decryptor, Encryptor, Identity, Recipient};

use crate::error::{ArchiveError, Result};
use crate::security::{CountingReader, ResolvedLimits, map_reader_io_error};
use crate::tar_format::{extract_tar_from_reader_returning, write_tar_items};
use crate::types::{
    AgeDecryptResult, AgeEncryptOptions, AgeEncryptResult, AgeKeypair, ArchiveFormat, ArchiveProgress,
    CreateSummary, EncryptedArchiveCreateOptions, EncryptedArchiveExtractOptions, ExtractSummary,
};
use crate::util::{StagedOutputFile, collect_sources};

/// Maximum trailing ciphertext/frame bytes allowed after the Zstd TAR stream finishes while
/// authenticating the remainder of an `age` STREAM file to EOF.
const MAX_TRAILING_AGE_BYTES: u64 = 1024 * 1024;

/// Generates a fresh X25519 `age` keypair (`age1...` public recipient and `AGE-SECRET-KEY-1...` secret identity).
#[allow(deprecated)]
pub fn generate_age_keypair() -> AgeKeypair {
    let identity = age::x25519::Identity::generate();
    let public_key = identity.to_public().to_string();
    let secret_key = identity.to_string().expose_secret().to_owned();
    AgeKeypair {
        public_key,
        secret_key,
    }
}

/// Encrypts raw plaintext bytes using a scrypt passphrase (`age` format).
pub fn age_encrypt_passphrase_bytes(
    plaintext: &[u8],
    passphrase: &str,
    options: &AgeEncryptOptions,
) -> Result<Vec<u8>> {
    validate_passphrase(passphrase)?;
    let encryptor = Encryptor::with_user_passphrase(SecretString::from(passphrase.to_owned()));
    encrypt_bytes_with(encryptor, plaintext, options.armor.unwrap_or(false))
}

/// Decrypts `age` ciphertext bytes (binary or ASCII-armored) using a scrypt passphrase.
pub fn age_decrypt_passphrase_bytes(ciphertext: &[u8], passphrase: &str) -> Result<Vec<u8>> {
    validate_passphrase(passphrase)?;
    let identity = age::scrypt::Identity::new(SecretString::from(passphrase.to_owned()));
    decrypt_bytes_with(ciphertext, iter::once(&identity as &dyn Identity))
}

/// Encrypts raw plaintext bytes to one or more `age1...` X25519 recipient public keys.
pub fn age_encrypt_recipients_bytes(
    plaintext: &[u8],
    recipients: &[String],
    options: &AgeEncryptOptions,
) -> Result<Vec<u8>> {
    let parsed = parse_recipients(recipients)?;
    let refs: Vec<&dyn Recipient> = parsed.iter().map(|r| r as &dyn Recipient).collect();
    let encryptor = Encryptor::with_recipients(refs.into_iter())
        .map_err(|err| ArchiveError::Crypto(format!("failed to initialize age encryptor: {err}")))?;
    encrypt_bytes_with(encryptor, plaintext, options.armor.unwrap_or(false))
}

/// Decrypts `age` ciphertext bytes (binary or ASCII-armored) using one or more `AGE-SECRET-KEY-1...` identities.
pub fn age_decrypt_identities_bytes(ciphertext: &[u8], identities: &[String]) -> Result<Vec<u8>> {
    let parsed = parse_identities(identities)?;
    let refs: Vec<&dyn Identity> = parsed.iter().map(|id| id as &dyn Identity).collect();
    decrypt_bytes_with(ciphertext, refs.into_iter())
}

/// Decrypts `age` ciphertext bytes using a single `AGE-SECRET-KEY-1...` identity secret key.
pub fn age_decrypt_identity_bytes(ciphertext: &[u8], identity: &str) -> Result<Vec<u8>> {
    age_decrypt_identities_bytes(ciphertext, &[identity.to_owned()])
}

/// Streams a file through `age` passphrase encryption into `output_path`.
pub fn age_encrypt_passphrase_file(
    input_path: &Path,
    output_path: &Path,
    passphrase: &str,
    options: &AgeEncryptOptions,
) -> Result<AgeEncryptResult> {
    validate_passphrase(passphrase)?;
    let encryptor = Encryptor::with_user_passphrase(SecretString::from(passphrase.to_owned()));
    encrypt_file_with(encryptor, input_path, output_path, options.armor.unwrap_or(false))
}

/// Streams an `age` ciphertext file (binary or ASCII-armored) through passphrase decryption into `output_path`.
pub fn age_decrypt_passphrase_file(
    input_path: &Path,
    output_path: &Path,
    passphrase: &str,
) -> Result<AgeDecryptResult> {
    validate_passphrase(passphrase)?;
    let identity = age::scrypt::Identity::new(SecretString::from(passphrase.to_owned()));
    decrypt_file_with(input_path, output_path, iter::once(&identity as &dyn Identity))
}

/// Streams a file through `age` encryption to one or more `age1...` X25519 recipients into `output_path`.
pub fn age_encrypt_recipients_file(
    input_path: &Path,
    output_path: &Path,
    recipients: &[String],
    options: &AgeEncryptOptions,
) -> Result<AgeEncryptResult> {
    let parsed = parse_recipients(recipients)?;
    let refs: Vec<&dyn Recipient> = parsed.iter().map(|r| r as &dyn Recipient).collect();
    let encryptor = Encryptor::with_recipients(refs.into_iter())
        .map_err(|err| ArchiveError::Crypto(format!("failed to initialize age encryptor: {err}")))?;
    encrypt_file_with(encryptor, input_path, output_path, options.armor.unwrap_or(false))
}

/// Streams an `age` ciphertext file (binary or ASCII-armored) through X25519 identity decryption into `output_path`.
pub fn age_decrypt_identity_file(
    input_path: &Path,
    output_path: &Path,
    identity: &str,
) -> Result<AgeDecryptResult> {
    let parsed = parse_identities(&[identity.to_owned()])?;
    let refs: Vec<&dyn Identity> = parsed.iter().map(|id| id as &dyn Identity).collect();
    decrypt_file_with(input_path, output_path, refs.into_iter())
}

/// Creates a streaming TAR + Zstd + `age` encrypted archive directly to `output_path`
/// without writing any unencrypted intermediate archive to disk.
pub fn create_encrypted_archive(
    sources: &[PathBuf],
    output_path: &Path,
    options: &EncryptedArchiveCreateOptions,
) -> Result<CreateSummary> {
    let encryptor = match (options.passphrase.as_deref(), options.recipients.as_deref()) {
        (Some(_), Some(_)) => {
            return Err(ArchiveError::InvalidArgument(
                "specify either `passphrase` or `recipients` for encrypted archives, not both".to_owned(),
            ));
        },
        (None, None) => {
            return Err(ArchiveError::InvalidArgument(
                "either `passphrase` or `recipients` must be provided to create an encrypted archive"
                    .to_owned(),
            ));
        },
        (Some(passphrase), None) => {
            validate_passphrase(passphrase)?;
            Encryptor::with_user_passphrase(SecretString::from(passphrase.to_owned()))
        },
        (None, Some(recipients)) => {
            let parsed = parse_recipients(recipients)?;
            let refs: Vec<&dyn Recipient> = parsed.iter().map(|r| r as &dyn Recipient).collect();
            Encryptor::with_recipients(refs.into_iter())
                .map_err(|err| ArchiveError::Crypto(format!("failed to initialize age encryptor: {err}")))?
        },
    };

    let follow = options.follow_symlinks.unwrap_or(false);
    let items = collect_sources(sources, follow)?;
    let mut staged = StagedOutputFile::create(output_path, true, false)?;
    let armor = options.armor.unwrap_or(false);
    let zstd_level = options.compression_level.unwrap_or(3).clamp(1, 19);

    let (entries_written, uncompressed_bytes) = {
        let out_file = BufWriter::new(staged.file_mut()?);
        if armor {
            let armored = ArmoredWriter::wrap_output(out_file, ArmorFormat::AsciiArmor)?;
            let age_writer = encryptor
                .wrap_output(armored)
                .map_err(|err| ArchiveError::Crypto(err.to_string()))?;
            let mut zstd_encoder = zstd::stream::write::Encoder::new(age_writer, zstd_level)?;
            let stats = write_tar_items(&mut zstd_encoder, &items)?;
            let age_writer = zstd_encoder.finish()?;
            let armored = age_writer.finish()?;
            let mut inner = armored.finish()?;
            inner.flush()?;
            stats
        } else {
            let age_writer = encryptor
                .wrap_output(out_file)
                .map_err(|err| ArchiveError::Crypto(err.to_string()))?;
            let mut zstd_encoder = zstd::stream::write::Encoder::new(age_writer, zstd_level)?;
            let stats = write_tar_items(&mut zstd_encoder, &items)?;
            let age_writer = zstd_encoder.finish()?;
            let mut inner = age_writer.finish()?;
            inner.flush()?;
            stats
        }
    };

    staged.commit(None)?;
    let archive_bytes = std::fs::metadata(output_path)?.len();
    Ok(CreateSummary {
        format: ArchiveFormat::Age,
        output_path: output_path.to_string_lossy().into_owned(),
        entries_written,
        uncompressed_bytes,
        archive_bytes,
        encrypted: true,
    })
}

/// Decrypts a streaming TAR + Zstd + `age` archive and extracts it to `dest_dir` under
/// full [`crate::ExtractLimits`] Zip Slip, symlink, and decompression bomb defense.
///
/// Authenticates the entire Zstd and `age` AEAD stream through EOF before returning success.
pub fn extract_encrypted_archive<F>(
    archive_path: &Path,
    dest_dir: &Path,
    options: &EncryptedArchiveExtractOptions,
    on_progress: F,
) -> Result<ExtractSummary>
where
    F: FnMut(ArchiveProgress),
{
    let limits = ResolvedLimits::resolve(options.limits.clone())?;
    let file = File::open(archive_path)?;
    let armored = ArmoredReader::new(BufReader::new(file));
    let decryptor = Decryptor::new_buffered(armored).map_err(map_decrypt_error)?;

    match (options.passphrase.as_deref(), options.identities.as_deref()) {
        (Some(_), Some(_)) => Err(ArchiveError::InvalidArgument(
            "specify either `passphrase` or `identities` to decrypt an archive, not both".to_owned(),
        )),
        (None, None) => Err(ArchiveError::PasswordRequired(
            "either `passphrase` or `identities` must be provided to decrypt an age archive".to_owned(),
        )),
        (Some(passphrase), None) => {
            validate_passphrase(passphrase)?;
            let identity = age::scrypt::Identity::new(SecretString::from(passphrase.to_owned()));
            let age_reader = decryptor
                .decrypt(iter::once(&identity as &dyn Identity))
                .map_err(map_decrypt_error)?;
            extract_verified_age_tar_zst(age_reader, dest_dir, limits, on_progress)
        },
        (None, Some(identities)) => {
            let parsed = parse_identities(identities)?;
            let refs: Vec<&dyn Identity> = parsed.iter().map(|id| id as &dyn Identity).collect();
            let age_reader = decryptor.decrypt(refs.into_iter()).map_err(map_decrypt_error)?;
            extract_verified_age_tar_zst(age_reader, dest_dir, limits, on_progress)
        },
    }
}

fn extract_verified_age_tar_zst<R, F>(
    age_reader: R,
    dest_dir: &Path,
    limits: ResolvedLimits,
    on_progress: F,
) -> Result<ExtractSummary>
where
    R: Read,
    F: FnMut(ArchiveProgress),
{
    let (counting, counter) = CountingReader::new(age_reader);
    let zstd_decoder = zstd::stream::read::Decoder::new(counting)?;
    let (summary, mut bounded) = extract_tar_from_reader_returning(
        zstd_decoder,
        ArchiveFormat::Age,
        Some(counter),
        dest_dir,
        limits,
        on_progress,
    )?;

    // Drain remaining TAR zero-trailer / Zstd frame under the same bounded reader so truncated
    // or tampered Zstd/age frames cannot pass undetected after TAR hits its first EOF block.
    drain_to_eof_bounded(&mut bounded, limits.max_total_bytes.min(MAX_TRAILING_AGE_BYTES), true)?;

    // Also drain any bytes left in the underlying `age` STREAM reader to force verification of
    // the final AEAD chunk tag (e.g. if skippable frames or trailing ciphertext chunks exist).
    let zstd_inner = bounded.into_inner();
    let mut age_tail = zstd_inner.finish().into_inner().into_inner();
    drain_to_eof_bounded(&mut age_tail, MAX_TRAILING_AGE_BYTES, false)?;

    Ok(summary)
}

fn drain_to_eof_bounded<R: Read>(reader: &mut R, max_bytes: u64, map_as_tar: bool) -> Result<()> {
    let mut buf = [0u8; 8 * 1024];
    let mut drained: u64 = 0;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => {
                drained = drained.saturating_add(n as u64);
                if drained > max_bytes {
                    return Err(ArchiveError::LimitExceeded(format!(
                        "trailing encrypted stream data exceeded {max_bytes} bytes"
                    )));
                }
            },
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                return Err(if map_as_tar {
                    map_reader_io_error(err)
                } else {
                    ArchiveError::Crypto(format!("age stream authentication failed at EOF: {err}"))
                });
            },
        }
    }
}

fn encrypt_bytes_with(encryptor: Encryptor, plaintext: &[u8], armor: bool) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if armor {
        let armored = ArmoredWriter::wrap_output(&mut out, ArmorFormat::AsciiArmor)?;
        let mut writer = encryptor
            .wrap_output(armored)
            .map_err(|err| ArchiveError::Crypto(err.to_string()))?;
        writer.write_all(plaintext)?;
        let armored = writer.finish()?;
        armored.finish()?;
    } else {
        let mut writer = encryptor
            .wrap_output(&mut out)
            .map_err(|err| ArchiveError::Crypto(err.to_string()))?;
        writer.write_all(plaintext)?;
        writer.finish()?;
    }
    Ok(out)
}

fn decrypt_bytes_with<'a>(
    ciphertext: &[u8],
    identities: impl Iterator<Item = &'a dyn Identity>,
) -> Result<Vec<u8>> {
    let armored = ArmoredReader::new(ciphertext);
    let decryptor = Decryptor::new_buffered(armored).map_err(map_decrypt_error)?;
    let mut reader = decryptor.decrypt(identities).map_err(map_decrypt_error)?;
    let mut plaintext = Vec::new();
    reader
        .read_to_end(&mut plaintext)
        .map_err(|err| ArchiveError::Crypto(format!("age stream decryption failed: {err}")))?;
    Ok(plaintext)
}

fn encrypt_file_with(
    encryptor: Encryptor,
    input_path: &Path,
    output_path: &Path,
    armor: bool,
) -> Result<AgeEncryptResult> {
    let mut in_file = BufReader::new(File::open(input_path)?);
    // Stage ciphertext in a sibling temporary file so encrypting in-place (`input_path == output_path`
    // or hardlinked aliases) never truncates the plaintext before reading completes.
    let mut staged = StagedOutputFile::create(output_path, true, true)?;

    let plaintext_bytes = {
        let out_file = BufWriter::new(staged.file_mut()?);
        if armor {
            let armored = ArmoredWriter::wrap_output(out_file, ArmorFormat::AsciiArmor)?;
            let mut writer = encryptor
                .wrap_output(armored)
                .map_err(|err| ArchiveError::Crypto(err.to_string()))?;
            let copied = io::copy(&mut in_file, &mut writer)?;
            let armored = writer.finish()?;
            let mut inner = armored.finish()?;
            inner.flush()?;
            copied
        } else {
            let mut writer = encryptor
                .wrap_output(out_file)
                .map_err(|err| ArchiveError::Crypto(err.to_string()))?;
            let copied = io::copy(&mut in_file, &mut writer)?;
            let mut inner = writer.finish()?;
            inner.flush()?;
            copied
        }
    };

    drop(in_file);
    staged.commit(None)?;
    let ciphertext_bytes = std::fs::metadata(output_path)?.len();
    Ok(AgeEncryptResult {
        output_path: Some(output_path.to_string_lossy().into_owned()),
        plaintext_bytes,
        ciphertext_bytes,
        armor,
    })
}

fn decrypt_file_with<'a>(
    input_path: &Path,
    output_path: &Path,
    identities: impl Iterator<Item = &'a dyn Identity>,
) -> Result<AgeDecryptResult> {
    let ciphertext_bytes = std::fs::metadata(input_path)?.len();
    let in_file = BufReader::new(File::open(input_path)?);
    let armored = ArmoredReader::new(in_file);
    let decryptor = Decryptor::new_buffered(armored).map_err(map_decrypt_error)?;
    let mut reader = decryptor.decrypt(identities).map_err(map_decrypt_error)?;

    // Write decrypted plaintext to a mode-0600 sibling temporary file and replace `output_path`
    // only after authenticating the entire `age` stream through EOF.
    let mut staged = StagedOutputFile::create(output_path, true, true)?;
    let plaintext_bytes = {
        let mut out_file = BufWriter::new(staged.file_mut()?);
        let copied = io::copy(&mut reader, &mut out_file)
            .map_err(|err| ArchiveError::Crypto(format!("age stream decryption failed: {err}")))?;
        out_file.flush()?;
        copied
    };

    drop(reader);
    staged.commit(None)?;

    Ok(AgeDecryptResult {
        output_path: Some(output_path.to_string_lossy().into_owned()),
        ciphertext_bytes,
        plaintext_bytes,
    })
}

fn validate_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.is_empty() {
        return Err(ArchiveError::InvalidArgument("passphrase must not be empty".to_owned()));
    }
    Ok(())
}

#[allow(deprecated)]
fn parse_recipients(recipients: &[String]) -> Result<Vec<age::x25519::Recipient>> {
    if recipients.is_empty() {
        return Err(ArchiveError::InvalidArgument(
            "at least one age recipient public key is required".to_owned(),
        ));
    }
    let mut parsed = Vec::with_capacity(recipients.len());
    for raw in recipients {
        let trimmed = raw.trim();
        let recipient = trimmed.parse::<age::x25519::Recipient>().map_err(|err| {
            ArchiveError::InvalidArgument(format!("invalid age X25519 recipient `{trimmed}`: {err}"))
        })?;
        parsed.push(recipient);
    }
    Ok(parsed)
}

fn parse_identities(identities: &[String]) -> Result<Vec<age::x25519::Identity>> {
    if identities.is_empty() {
        return Err(ArchiveError::InvalidArgument(
            "at least one age identity secret key is required".to_owned(),
        ));
    }
    let mut parsed = Vec::with_capacity(identities.len());
    for raw in identities {
        let trimmed = raw.trim();
        let identity = trimmed.parse::<age::x25519::Identity>().map_err(|err| {
            ArchiveError::InvalidArgument(format!("invalid age X25519 identity key: {err}"))
        })?;
        parsed.push(identity);
    }
    Ok(parsed)
}

fn map_decrypt_error(err: DecryptError) -> ArchiveError {
    match err {
        DecryptError::NoMatchingKeys | DecryptError::DecryptionFailed => {
            ArchiveError::InvalidPassword(err.to_string())
        },
        DecryptError::InvalidHeader | DecryptError::InvalidMac | DecryptError::UnknownFormat => {
            ArchiveError::CorruptArchive(err.to_string())
        },
        DecryptError::Io(io_err) => ArchiveError::from(io_err),
        other => ArchiveError::Crypto(other.to_string()),
    }
}
