//! `private.key` artefact (`FORMAT.md` §8).
//!
//! On-disk layout:
//!
//! ```text
//! [fixed_header (90 bytes)]
//!   magic(4)              = "FCR\0"
//!   version(1)            = 0x01 (private-key encoding version)
//!   kind(1)               = 0x4B 'K'
//!   key_flags(2)          = 0
//!   type_name_len(2)
//!   public_len(4)
//!   ext_len(4)
//!   wrapped_secret_len(4)
//!   argon2_salt(32)
//!   kdf_params(12)
//!   wrap_nonce(24)
//!
//! [type_name (type_name_len)]
//! [public_material (public_len)]
//! [ext_bytes (ext_len)]
//! [wrapped_secret (wrapped_secret_len)]
//! ```
//!
//! `wrapped_secret` is `XChaCha20-Poly1305(secret_material)` keyed by
//! `HKDF-SHA3-256(salt = argon2_salt, ikm = Argon2id(...), info =
//! "ferrocrypt/v1/private-key/wrap")`, with `nonce = wrap_nonce` and
//! AAD covering every byte before `wrapped_secret`. Changes that pass the
//! structural and resource checks fail AEAD authentication with
//! [`CryptoError::KeyFileUnlockFailed`]; at that stage a wrong passphrase and
//! modified cleartext are indistinguishable.

use crate::passphrase::Passphrase;
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::crypto::aead::{TAG_SIZE, WRAP_NONCE_SIZE, open_with_aad, seal_with_aad};
use crate::crypto::kdf::{
    ARGON2_SALT_SIZE, KDF_PARAMS_SIZE, KdfLimit, KdfParams, check_passphrase_len,
};
use crate::crypto::keys::{derive_passphrase_wrap_key, random_bytes};
use crate::error::{FormatDefect, UnsupportedVersion};
use crate::format::{
    KIND_PRIVATE_KEY, KeypairSuite, KeypairVersionRejection, MAGIC, MAGIC_SIZE,
    RECIPIENT_STRING_PREFIX, WRITER_KEYPAIR_SUITE, keypair_suite_from_private_key_version,
    keypair_suite_is_supported, read_u16_be, read_u32_be, write_u16_be, write_u32_be,
};
use crate::recipient::{TYPE_NAME_MAX_LEN, validate_type_name_grammar};

/// Private-key encoding version byte (`0x01`) for key-pair suite KPS-1.
/// Pinned to KPS-1 even when the current writer moves to another suite.
pub const PRIVATE_KEY_V1_VERSION: u8 = KeypairSuite::V1.private_key_version();

/// Wire-version byte the current writer emits in `private.key` headers.
/// Derived from `WRITER_KEYPAIR_SUITE` (crate-internal); not an
/// independent support list.
pub const PRIVATE_KEY_VERSION: u8 = WRITER_KEYPAIR_SUITE.private_key_version();

/// HKDF info for deriving the `private.key` wrap key from Argon2id.
pub(crate) const HKDF_INFO_PRIVATE_KEY_WRAP: &[u8] = b"ferrocrypt/v1/private-key/wrap";

/// Size of the cleartext fixed-header section, in bytes.
pub(crate) const PRIVATE_KEY_HEADER_FIXED_SIZE: usize = 90;

/// Structural maximum for `public_len` (`FORMAT.md` §8).
pub(crate) const PRIVATE_KEY_PUBLIC_LEN_MAX: u32 = 12_288;

/// Structural maximum for `ext_len` in `private.key` (`FORMAT.md` §8).
pub(crate) const PRIVATE_KEY_EXT_LEN_MAX: u32 = 65_536;

/// Structural minimum for `wrapped_secret_len` — the Poly1305 tag is 16
/// bytes, so a zero-length plaintext still produces 16 ciphertext bytes.
pub(crate) const PRIVATE_KEY_WRAPPED_SECRET_LEN_MIN: u32 = TAG_SIZE as u32;

/// Structural maximum for `wrapped_secret_len` (`FORMAT.md` §8).
pub(crate) const PRIVATE_KEY_WRAPPED_SECRET_LEN_MAX: u32 = 16_777_216;

/// Recommended local cap on `wrapped_secret_len` for untrusted input,
/// surfaced to callers as
/// [`KeyReadLimits::PRIVATE_KEY_WRAPPED_SECRET_LEN_DEFAULT`](crate::KeyReadLimits::PRIVATE_KEY_WRAPPED_SECRET_LEN_DEFAULT)
/// and also enforced by `seal_private_key` so a sealed file always
/// opens back under default configuration. X25519 needs only 48 bytes
/// (32-byte secret + 16-byte tag); 4 KiB leaves headroom for future
/// native key types without forcing every caller to raise the cap.
pub(crate) const PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT: u32 = 4_096;

/// File-read cap for `private.key`: header plus every field at its
/// structural maximum. No valid file is longer, so
/// [`read_private_key_bytes`](crate::key::files::read_private_key_bytes)
/// reads at most one byte past it, whatever a header declares, rather than
/// allocating multiple gigabytes for adversarial input. `TYPE_NAME_MAX_LEN` is
/// the widest possible `type_name`; the rest are the spec's `*_MAX`
/// constants.
///
/// The reader normally reads far less: only what the file's own header
/// declares, with the wrapped secret clamped at the caller's cap.
pub(crate) const PRIVATE_KEY_FILE_READ_CAP_BYTES: usize = PRIVATE_KEY_HEADER_FIXED_SIZE
    + crate::recipient::name::TYPE_NAME_MAX_LEN
    + PRIVATE_KEY_PUBLIC_LEN_MAX as usize
    + PRIVATE_KEY_EXT_LEN_MAX as usize
    + PRIVATE_KEY_WRAPPED_SECRET_LEN_MAX as usize;

pub(crate) const VERSION_OFFSET: usize = MAGIC_SIZE;
pub(crate) const KIND_OFFSET: usize = VERSION_OFFSET + 1;
pub(crate) const KEY_FLAGS_OFFSET: usize = KIND_OFFSET + 1;
pub(crate) const TYPE_NAME_LEN_OFFSET: usize = KEY_FLAGS_OFFSET + size_of::<u16>();
pub(crate) const PUBLIC_LEN_OFFSET: usize = TYPE_NAME_LEN_OFFSET + size_of::<u16>();
pub(crate) const EXT_LEN_OFFSET: usize = PUBLIC_LEN_OFFSET + size_of::<u32>();
pub(crate) const WRAPPED_SECRET_LEN_OFFSET: usize = EXT_LEN_OFFSET + size_of::<u32>();
pub(crate) const ARGON2_SALT_OFFSET: usize = WRAPPED_SECRET_LEN_OFFSET + size_of::<u32>();
pub(crate) const KDF_PARAMS_OFFSET: usize = ARGON2_SALT_OFFSET + ARGON2_SALT_SIZE;
pub(crate) const WRAP_NONCE_OFFSET: usize = KDF_PARAMS_OFFSET + KDF_PARAMS_SIZE;
const _: () = assert!(WRAP_NONCE_OFFSET + WRAP_NONCE_SIZE == PRIVATE_KEY_HEADER_FIXED_SIZE);

/// Whether `data` opens with the `private.key` signature: magic `FCR\0`
/// and kind `K`, whatever byte sits between them, so that a `private.key`
/// of a newer encoding version is still recognized (`FORMAT.md` §7.1). The
/// `public.key` reader uses it to report [`FormatDefect::WrongKeyFileType`].
pub(crate) fn has_private_key_signature(data: &[u8]) -> bool {
    data.get(..MAGIC_SIZE) == Some(&MAGIC[..]) && data.get(KIND_OFFSET) == Some(&KIND_PRIVATE_KEY)
}

/// Cleartext fixed-header section of a `private.key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PrivateKeyHeader {
    /// Reserved bit-flags field (`FORMAT.md` §8). Must be `0` in
    /// private-key encoding version `0x01`.
    pub(crate) key_flags: u16,
    /// Byte length of the recipient `type_name` that follows the header.
    pub(crate) type_name_len: u16,
    /// Byte length of the cleartext `public_material` that follows the
    /// `type_name`.
    pub(crate) public_len: u32,
    /// Byte length of the cleartext `ext` TLV region.
    pub(crate) ext_len: u32,
    /// Byte length of the AEAD-wrapped `secret_material` (plaintext +
    /// 16-byte Poly1305 tag).
    pub(crate) wrapped_secret_len: u32,
    /// Argon2id salt used to derive the wrap key from the passphrase.
    pub(crate) argon2_salt: [u8; ARGON2_SALT_SIZE],
    /// Argon2id parameters (mem / time / lanes) used to derive the wrap key.
    pub(crate) kdf_params: KdfParams,
    /// XChaCha20-Poly1305 nonce used to seal `secret_material`.
    pub(crate) wrap_nonce: [u8; WRAP_NONCE_SIZE],
}

impl PrivateKeyHeader {
    /// Serialises the 90-byte cleartext fixed-header section.
    pub(crate) fn to_bytes(&self) -> [u8; PRIVATE_KEY_HEADER_FIXED_SIZE] {
        let mut out = [0u8; PRIVATE_KEY_HEADER_FIXED_SIZE];
        out[..MAGIC_SIZE].copy_from_slice(&MAGIC);
        out[VERSION_OFFSET] = PRIVATE_KEY_VERSION;
        out[KIND_OFFSET] = KIND_PRIVATE_KEY;
        write_u16_be(&mut out, KEY_FLAGS_OFFSET, self.key_flags);
        write_u16_be(&mut out, TYPE_NAME_LEN_OFFSET, self.type_name_len);
        write_u32_be(&mut out, PUBLIC_LEN_OFFSET, self.public_len);
        write_u32_be(&mut out, EXT_LEN_OFFSET, self.ext_len);
        write_u32_be(&mut out, WRAPPED_SECRET_LEN_OFFSET, self.wrapped_secret_len);
        out[ARGON2_SALT_OFFSET..ARGON2_SALT_OFFSET + ARGON2_SALT_SIZE]
            .copy_from_slice(&self.argon2_salt);
        out[KDF_PARAMS_OFFSET..KDF_PARAMS_OFFSET + KDF_PARAMS_SIZE]
            .copy_from_slice(&self.kdf_params.to_bytes());
        out[WRAP_NONCE_OFFSET..WRAP_NONCE_OFFSET + WRAP_NONCE_SIZE]
            .copy_from_slice(&self.wrap_nonce);
        out
    }

    /// The number of bytes this header declares after itself: its type-name,
    /// public-material, and extension lengths, plus `wrapped_secret_len`.
    /// Callers pass the header's own `wrapped_secret_len`, or that value
    /// clamped at a cap when they read no further than the cap. The sum of a
    /// `u16` and three `u32` values cannot overflow a `u64`.
    pub(crate) fn declared_len_after_fixed_header(&self, wrapped_secret_len: u32) -> u64 {
        u64::from(self.type_name_len)
            + u64::from(self.public_len)
            + u64::from(self.ext_len)
            + u64::from(wrapped_secret_len)
    }

    /// Parses the fixed header at the start of a `private.key` file (the whole
    /// file, or at least its first 90 bytes). A file that starts with `fcr1`
    /// is a `public.key` given by mistake and is refused as
    /// [`FormatDefect::WrongKeyFileType`] before any other check, however short
    /// it is (`FORMAT.md` §8). A file shorter than the fixed header is then
    /// [`FormatDefect::MalformedPrivateKey`].
    ///
    /// Nothing past the fixed header is read, so a file's head gets the same
    /// result as the whole file. Both private-key readers start here, and the
    /// staged read uses it to size itself.
    pub(crate) fn from_file_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.starts_with(RECIPIENT_STRING_PREFIX) {
            return Err(CryptoError::InvalidFormat(FormatDefect::WrongKeyFileType));
        }
        let header_bytes = bytes
            .first_chunk::<PRIVATE_KEY_HEADER_FIXED_SIZE>()
            .ok_or_else(malformed_private_key)?;
        Self::parse(header_bytes)
    }

    /// Parses and structurally validates the 90-byte cleartext header. Kept
    /// private so that every reader goes through [`Self::from_file_bytes`],
    /// which refuses a `public.key` first (`FORMAT.md` §8). Validates magic →
    /// kind → version → key_flags → length-field structural caps → kdf_params
    /// structural ranges. The file length is checked later, by
    /// [`check_total_file_size`].
    ///
    /// The kind byte is read before the version byte because
    /// `FORMAT.md` §11.1 makes it the selector for the version byte's
    /// domain: a file declaring another kind is the wrong kind whatever
    /// its version byte says.
    fn parse(bytes: &[u8; PRIVATE_KEY_HEADER_FIXED_SIZE]) -> Result<Self, CryptoError> {
        if bytes[..MAGIC_SIZE] != MAGIC {
            return Err(CryptoError::InvalidFormat(FormatDefect::NotAKeyFile));
        }
        let kind_byte = bytes[KIND_OFFSET];
        if kind_byte != KIND_PRIVATE_KEY {
            return Err(CryptoError::InvalidFormat(FormatDefect::WrongKind {
                kind: kind_byte,
            }));
        }
        let wire_version = bytes[VERSION_OFFSET];
        let suite = private_key_wire_version_to_suite(wire_version)?;
        ensure_private_key_suite_supported(suite)?;
        let key_flags = read_u16_be(bytes, KEY_FLAGS_OFFSET)?;
        check_key_flags(key_flags)?;
        let type_name_len = read_u16_be(bytes, TYPE_NAME_LEN_OFFSET)?;
        check_type_name_len(type_name_len)?;
        let public_len = read_u32_be(bytes, PUBLIC_LEN_OFFSET)?;
        check_public_len(public_len)?;
        let ext_len = read_u32_be(bytes, EXT_LEN_OFFSET)?;
        check_ext_len(ext_len)?;
        let wrapped_secret_len = read_u32_be(bytes, WRAPPED_SECRET_LEN_OFFSET)?;
        check_wrapped_secret_len(wrapped_secret_len)?;
        let mut argon2_salt = [0u8; ARGON2_SALT_SIZE];
        argon2_salt
            .copy_from_slice(&bytes[ARGON2_SALT_OFFSET..ARGON2_SALT_OFFSET + ARGON2_SALT_SIZE]);
        let mut kdf_params_bytes = [0u8; KDF_PARAMS_SIZE];
        kdf_params_bytes
            .copy_from_slice(&bytes[KDF_PARAMS_OFFSET..KDF_PARAMS_OFFSET + KDF_PARAMS_SIZE]);
        // Structural KDF-parameter validation only (lanes, time_cost,
        // mem_cost against the absolute bounds). Caller-supplied resource
        // policy is applied separately in `open_private_key` so a
        // caller's explicit higher `KdfLimit` is not silently overridden
        // by the library's default ceiling at parse time.
        let kdf_params = KdfParams::from_bytes_structural(&kdf_params_bytes)?;
        let mut wrap_nonce = [0u8; WRAP_NONCE_SIZE];
        wrap_nonce.copy_from_slice(&bytes[WRAP_NONCE_OFFSET..WRAP_NONCE_OFFSET + WRAP_NONCE_SIZE]);
        Ok(Self {
            key_flags,
            type_name_len,
            public_len,
            ext_len,
            wrapped_secret_len,
            argon2_salt,
            kdf_params,
            wrap_nonce,
        })
    }
}

// Per-field structural checks. Shared by `PrivateKeyHeader::parse` (reader)
// and `seal_private_key` (writer) for the cap rules so the two paths cannot
// drift. `key_flags` and `type_name_len` are reader-only because the writer
// builds them from validated inputs (`key_flags = 0` literally; type_name
// length is bounded by the prior `validate_type_name_grammar` call).

fn check_key_flags(flags: u16) -> Result<(), CryptoError> {
    if flags != 0 {
        return Err(malformed_private_key());
    }
    Ok(())
}

fn check_type_name_len(len: u16) -> Result<(), CryptoError> {
    if len == 0 || len as usize > TYPE_NAME_MAX_LEN {
        return Err(malformed_private_key());
    }
    Ok(())
}

fn check_public_len(len: u32) -> Result<(), CryptoError> {
    if len > PRIVATE_KEY_PUBLIC_LEN_MAX {
        return Err(malformed_private_key());
    }
    Ok(())
}

fn check_ext_len(len: u32) -> Result<(), CryptoError> {
    if len > PRIVATE_KEY_EXT_LEN_MAX {
        return Err(malformed_private_key());
    }
    Ok(())
}

fn check_wrapped_secret_len(len: u32) -> Result<(), CryptoError> {
    if !(PRIVATE_KEY_WRAPPED_SECRET_LEN_MIN..=PRIVATE_KEY_WRAPPED_SECRET_LEN_MAX).contains(&len) {
        return Err(malformed_private_key());
    }
    Ok(())
}

fn malformed_private_key() -> CryptoError {
    CryptoError::InvalidFormat(FormatDefect::MalformedPrivateKey)
}

/// Checks that a `private.key` of `file_len` bytes is exactly as long as
/// `header` declares: `90 + type_name_len + public_len + ext_len +
/// wrapped_secret_len` (`FORMAT.md` §8).
///
/// The one comparison both readers make, [`open_private_key`] and the
/// structural validator
/// [`validate_private_key_shape`](crate::recipient::native::validate_private_key_shape),
/// so both refuse a file of the wrong length before either reads the type
/// name. The unlock applies its local caps first, which the validator does
/// not apply.
pub(crate) fn check_total_file_size(
    file_len: usize,
    header: &PrivateKeyHeader,
) -> Result<(), CryptoError> {
    let total = PRIVATE_KEY_HEADER_FIXED_SIZE as u64
        + header.declared_len_after_fixed_header(header.wrapped_secret_len);
    if file_len as u64 != total {
        return Err(malformed_private_key());
    }
    Ok(())
}

/// Validates a `private.key` `ext_bytes` region under the shared
/// `FORMAT.md` §6 TLV grammar, capped by [`PRIVATE_KEY_EXT_LEN_MAX`].
///
/// Single source of truth for this region's cap pair, matching the
/// wrappers the FCA regions already have. §6 gives each containing
/// format its own caps and §11.5 lets the stored versions move
/// independently, so this region must not read the `.fcr` header's
/// constant even while the two numbers agree.
fn validate_private_key_ext_tlv(bytes: &[u8]) -> Result<(), CryptoError> {
    crate::crypto::tlv::validate_no_known_critical(
        bytes,
        PRIVATE_KEY_EXT_LEN_MAX,
        PRIVATE_KEY_EXT_LEN_MAX,
    )
}

/// Translates an on-disk `private.key` wire-version byte into a logical
/// [`KeypairSuite`]. Thin domain-specific translation layer over
/// [`keypair_suite_from_private_key_version`] — the centralised reverse
/// mapper in `format.rs` decides "which suite is this byte / why is it
/// rejected", and this function wraps the rejection in the
/// private-key-flavoured diagnostics:
/// [`FormatDefect::MalformedPrivateKey`] for the reserved `0x00` byte,
/// [`UnsupportedVersion::OlderKey`] / [`UnsupportedVersion::NewerKey`]
/// for the older / newer arms.
///
/// Symmetric counterpart of
/// `key::public::public_key_wire_version_to_suite`; both route
/// through the same centralised mapper. Adding a future suite only
/// requires updating the mapper's literal-byte arm in `format.rs`, not
/// this translation layer.
pub(crate) fn private_key_wire_version_to_suite(version: u8) -> Result<KeypairSuite, CryptoError> {
    keypair_suite_from_private_key_version(version).map_err(|r| match r {
        KeypairVersionRejection::Reserved => malformed_private_key(),
        KeypairVersionRejection::Older { version: v } => {
            CryptoError::UnsupportedVersion(UnsupportedVersion::OlderKey { version: v })
        }
        KeypairVersionRejection::Newer { version: v } => {
            CryptoError::UnsupportedVersion(UnsupportedVersion::NewerKey { version: v })
        }
    })
}

/// Asserts the suite is in this build's support list. The wire version
/// byte is derived from `suite` for the diagnostic so callers cannot
/// drift the on-disk byte and the reported number out of sync.
pub(crate) fn ensure_private_key_suite_supported(suite: KeypairSuite) -> Result<(), CryptoError> {
    if keypair_suite_is_supported(suite) {
        Ok(())
    } else {
        Err(CryptoError::UnsupportedVersion(
            UnsupportedVersion::OlderKey {
                version: suite.private_key_version(),
            },
        ))
    }
}

/// Decrypted contents of a `private.key`. The unwrapped
/// `secret_material` is held in a [`Zeroizing`] buffer so it clears on
/// drop. `Debug` is implemented manually to redact the secret; a derived
/// implementation would forward through `Zeroizing`'s `Deref` and print the
/// raw bytes.
pub(crate) struct OpenedPrivateKey {
    pub type_name: String,
    pub public_material: Vec<u8>,
    pub ext_bytes: Vec<u8>,
    pub secret_material: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for OpenedPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenedPrivateKey")
            .field("type_name", &self.type_name)
            .field("public_material", &self.public_material)
            .field("ext_bytes", &self.ext_bytes)
            .field("secret_material", &"<redacted>")
            .finish()
    }
}

/// Seals `secret_material` for the given recipient type into a
/// `private.key` byte sequence. Generates fresh `argon2_salt` and
/// `wrap_nonce`, derives the wrap key via Argon2id + HKDF-SHA3-256,
/// and AEAD-encrypts with the cleartext (header + type_name +
/// public_material + ext_bytes) as AAD. Returns the full on-disk file
/// ready for atomic write.
///
/// Validates `ext_bytes` against the TLV grammar after the
/// structural length caps so an oversized region still surfaces as
/// `MalformedPrivateKey`. Rejects a wrapped secret above
/// [`PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT`] so every sealed
/// file opens under the default reader configuration.
pub(crate) fn seal_private_key(
    secret_material: &[u8],
    type_name: &str,
    public_material: &[u8],
    ext_bytes: &[u8],
    passphrase: &Passphrase,
    kdf_params: &KdfParams,
) -> Result<Vec<u8>, CryptoError> {
    seal_private_key_inner(
        secret_material,
        type_name,
        public_material,
        ext_bytes,
        passphrase,
        kdf_params,
        ExtBytesValidation::Validate,
    )
}

/// Test-only: seals a `private.key` skipping the writer-side
/// `validate_private_key_ext_tlv` gate, so reader-rejection tests can build
/// authenticated files with intentionally malformed `ext_bytes`. Never
/// reachable from production code.
#[cfg(test)]
pub(crate) fn seal_private_key_unchecked_tlv(
    secret_material: &[u8],
    type_name: &str,
    public_material: &[u8],
    ext_bytes: &[u8],
    passphrase: &Passphrase,
    kdf_params: &KdfParams,
) -> Result<Vec<u8>, CryptoError> {
    seal_private_key_inner(
        secret_material,
        type_name,
        public_material,
        ext_bytes,
        passphrase,
        kdf_params,
        ExtBytesValidation::Skip,
    )
}

/// Whether `seal_private_key_inner` runs the `ext_bytes` TLV gate.
/// Production paths use [`Self::Validate`]; the test-only
/// `seal_private_key_unchecked_tlv` uses `Self::Skip`.
#[derive(Clone, Copy)]
enum ExtBytesValidation {
    Validate,
    #[cfg(test)]
    Skip,
}

/// Shared body of [`seal_private_key`] and its test-only unchecked
/// counterpart.
fn seal_private_key_inner(
    secret_material: &[u8],
    type_name: &str,
    public_material: &[u8],
    ext_bytes: &[u8],
    passphrase: &Passphrase,
    kdf_params: &KdfParams,
    validation: ExtBytesValidation,
) -> Result<Vec<u8>, CryptoError> {
    // Structural validation only. The caller has already applied the
    // `KdfLimit` policy; applying it again here would re-impose the
    // 1 GiB default and reject a caller-raised `kdf_limit`.
    kdf_params.validate_structural()?;
    validate_type_name_grammar(type_name)?;

    let type_name_bytes = type_name.as_bytes();
    let type_name_len = u16::try_from(type_name_bytes.len())
        .map_err(|_| CryptoError::InvalidFormat(FormatDefect::MalformedTypeName))?;
    let public_len = u32::try_from(public_material.len()).map_err(|_| malformed_private_key())?;
    check_public_len(public_len)?;
    let ext_len = u32::try_from(ext_bytes.len()).map_err(|_| malformed_private_key())?;
    check_ext_len(ext_len)?;
    if matches!(validation, ExtBytesValidation::Validate) {
        // After the length cap so an oversize region still surfaces
        // as `MalformedPrivateKey` rather than a TLV-layer error.
        validate_private_key_ext_tlv(ext_bytes)?;
    }
    let wrapped_secret_len_usize = secret_material
        .len()
        .checked_add(TAG_SIZE)
        .ok_or_else(malformed_private_key)?;
    let wrapped_secret_len =
        u32::try_from(wrapped_secret_len_usize).map_err(|_| malformed_private_key())?;
    check_wrapped_secret_len(wrapped_secret_len)?;
    // Mirror of the reader's default cap in `open_private_key`: never
    // seal a file the default configuration would refuse to open.
    if wrapped_secret_len > PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT {
        return Err(CryptoError::PrivateKeyWrappedSecretCapExceeded {
            wrapped_secret_len,
            local_cap: PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT,
        });
    }

    let argon2_salt = random_bytes::<ARGON2_SALT_SIZE>()?;
    let wrap_nonce = random_bytes::<WRAP_NONCE_SIZE>()?;

    let header = PrivateKeyHeader {
        key_flags: 0,
        type_name_len,
        public_len,
        ext_len,
        wrapped_secret_len,
        argon2_salt,
        kdf_params: *kdf_params,
        wrap_nonce,
    };

    let header_bytes = header.to_bytes();
    let cleartext_len = PRIVATE_KEY_HEADER_FIXED_SIZE
        + type_name_bytes.len()
        + public_material.len()
        + ext_bytes.len();
    let mut cleartext = Vec::with_capacity(cleartext_len);
    cleartext.extend_from_slice(&header_bytes);
    cleartext.extend_from_slice(type_name_bytes);
    cleartext.extend_from_slice(public_material);
    cleartext.extend_from_slice(ext_bytes);

    let wrap_key = derive_passphrase_wrap_key(
        passphrase,
        &argon2_salt,
        kdf_params,
        HKDF_INFO_PRIVATE_KEY_WRAP,
    )?;
    let ciphertext = seal_with_aad(&wrap_key, &wrap_nonce, secret_material, &cleartext, || {
        crate::error::internal_crypto_failure!("private key seal failed")
    })?;

    let mut out = cleartext;
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Parses and unlocks a `private.key` byte sequence. Validates the
/// cleartext header structurally, applies `local_wrapped_secret_cap` as
/// resource policy, slices the variable-length sections, and
/// AEAD-decrypts the wrapped secret using AAD covering all cleartext
/// bytes.
///
/// On AEAD failure surfaces [`CryptoError::KeyFileUnlockFailed`] —
/// wrong passphrase and tampered cleartext fields are
/// indistinguishable at the AEAD layer.
///
/// Emits [`crate::ProgressEvent::UnlockingPrivateKey`] just before the Argon2id
/// call, after these checks: the header parse of
/// [`PrivateKeyHeader::from_file_bytes`], the `KdfLimit` and
/// `local_wrapped_secret_cap` caps, the file length, the type-name grammar, and
/// the passphrase length. A structurally malformed key file, one that exceeds
/// either cap, or a passphrase outside the bound is rejected with no event
/// emitted.
pub(crate) fn open_private_key(
    bytes: &[u8],
    passphrase: &Passphrase,
    kdf_limit: Option<&KdfLimit>,
    local_wrapped_secret_cap: u32,
    on_event: &dyn Fn(&crate::ProgressEvent),
) -> Result<OpenedPrivateKey, CryptoError> {
    let header = PrivateKeyHeader::from_file_bytes(bytes)?;

    // Apply the caller's resource policy. The header parse only enforces the
    // absolute structural bounds; this check applies the local KDF caps
    // (or `KdfLimit::default` when the caller passed `None`) before any
    // Argon2id work runs. Keeping structural parsing separate lets a
    // caller opt into a higher memory cap, while still rejecting any
    // parameter above the effective memory, time-cost, or lane policy.
    header.kdf_params.enforce_limit(kdf_limit)?;

    if header.wrapped_secret_len > local_wrapped_secret_cap {
        return Err(CryptoError::PrivateKeyWrappedSecretCapExceeded {
            wrapped_secret_len: header.wrapped_secret_len,
            local_cap: local_wrapped_secret_cap,
        });
    }

    check_total_file_size(bytes.len(), &header)?;

    let type_name_start = PRIVATE_KEY_HEADER_FIXED_SIZE;
    let type_name_end = type_name_start + header.type_name_len as usize;
    let public_end = type_name_end + header.public_len as usize;
    let ext_end = public_end + header.ext_len as usize;
    let wrapped_secret_end = ext_end + header.wrapped_secret_len as usize;

    let type_name_bytes = &bytes[type_name_start..type_name_end];
    let type_name = std::str::from_utf8(type_name_bytes)
        .map_err(|_| CryptoError::InvalidFormat(FormatDefect::MalformedTypeName))?;
    validate_type_name_grammar(type_name)?;

    let public_material = bytes[type_name_end..public_end].to_vec();
    let ext_bytes_slice = bytes[public_end..ext_end].to_vec();
    let wrapped_secret = &bytes[ext_end..wrapped_secret_end];
    let cleartext = &bytes[..ext_end];

    check_passphrase_len(passphrase.expose())?;
    on_event(&crate::ProgressEvent::UnlockingPrivateKey);
    let wrap_key = derive_passphrase_wrap_key(
        passphrase,
        &header.argon2_salt,
        &header.kdf_params,
        HKDF_INFO_PRIVATE_KEY_WRAP,
    )?;
    // `open_with_aad` wraps the plaintext in `Zeroizing` *inside* the
    // decrypt expression so the unwrapped secret never lives as a
    // bare `Vec<u8>` on the stack — see the helper's docstring.
    let secret_material = open_with_aad(
        &wrap_key,
        &header.wrap_nonce,
        wrapped_secret,
        cleartext,
        || CryptoError::KeyFileUnlockFailed,
    )?;

    // Authenticated bytes only: runs after `open_with_aad` so callers
    // never see authenticated but invalid `ext_bytes`.
    validate_private_key_ext_tlv(&ext_bytes_slice)?;

    Ok(OpenedPrivateKey {
        type_name: type_name.to_owned(),
        public_material,
        ext_bytes: ext_bytes_slice,
        secret_material,
    })
}

// ─── Private-key wrapper ───────────────────────────────────────────────────

/// Private key for public-key-recipient decryption.
///
/// Today, the only supported source is a passphrase-protected FerroCrypt
/// `private.key` file holding the secret of a supported
/// [`KeyType`](crate::KeyType). The value carries the passphrase that
/// unlocks its source, so
/// [`crate::PrivateKeyDecryptor::decrypt`] takes no separate credential and
/// a future source that unlocks differently fits the same signature.
///
/// Because the value holds a [`Passphrase`], it does not implement `Clone`;
/// build a fresh `PrivateKey` for each decrypt.
///
/// Construct with [`PrivateKey::from_key_file`].
#[derive(Debug)]
#[non_exhaustive]
pub struct PrivateKey {
    source: PrivateKeySource,
}

#[derive(Debug)]
enum PrivateKeySource {
    KeyFile {
        path: std::path::PathBuf,
        passphrase: Passphrase,
    },
}

impl PrivateKey {
    /// References a passphrase-protected FerroCrypt `private.key` file and
    /// binds the passphrase that unlocks it.
    ///
    /// The file is not opened and the passphrase is not checked until the
    /// value is consumed by an operation that needs the key —
    /// [`crate::PrivateKeyDecryptor::decrypt`] or
    /// [`crate::PrivateKey::into_public_key`].
    pub fn from_key_file(path: impl AsRef<std::path::Path>, passphrase: Passphrase) -> Self {
        Self {
            source: PrivateKeySource::KeyFile {
                path: path.as_ref().to_path_buf(),
                passphrase,
            },
        }
    }

    /// Internal: consumes the value and returns the owned key-file path and
    /// unlock passphrase for source variants built from a key file — today,
    /// all of them. A future non-file source would extend this enum and the
    /// decrypt path with a different resolution strategy.
    ///
    /// Consuming rather than borrowing lets the caller drop the passphrase as
    /// soon as the unlock is over, instead of holding it for as long as the
    /// `PrivateKey` stays in scope.
    pub(crate) fn into_key_file_parts(self) -> (std::path::PathBuf, Passphrase) {
        match self.source {
            PrivateKeySource::KeyFile { path, passphrase } => (path, passphrase),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::UnsupportedVersion;
    use crate::format::KIND_ENCRYPTED;

    /// Pins the private-key wrap HKDF info string against silent typos.
    /// Recipient and payload/header info strings are pinned alongside
    /// their owning module's tests.
    #[test]
    fn hkdf_info_string_is_canonical() {
        assert_eq!(
            HKDF_INFO_PRIVATE_KEY_WRAP,
            b"ferrocrypt/v1/private-key/wrap"
        );
    }

    /// Regression for the `format::VERSION` shared-constant bug:
    /// [`PRIVATE_KEY_VERSION`] must derive from [`WRITER_KEYPAIR_SUITE`],
    /// never from [`crate::format::FCR_FILE_VERSION`]. Today both
    /// constants happen to equal `0x01`; bumping `FCR_FILE_VERSION`
    /// must not change the private-key wire byte.
    #[test]
    fn private_key_version_derives_from_keypair_suite_not_fcr_file_version() {
        assert_eq!(
            PRIVATE_KEY_VERSION,
            WRITER_KEYPAIR_SUITE.private_key_version(),
        );
        assert_eq!(
            PRIVATE_KEY_V1_VERSION,
            KeypairSuite::V1.private_key_version()
        );
    }

    /// Boundary test for the wire-version-to-suite classifier. Pins
    /// `MalformedPrivateKey` at `0x00` (reserved, symmetric with the
    /// public-key parser), `Ok(V1)` at the canonical byte, and `Newer`
    /// for bytes above. The `Older` arm is unreachable today (`V1` is
    /// the lowest defined suite) and only becomes testable once a future
    /// suite advances `PRIVATE_KEY_VERSION`.
    #[test]
    fn private_key_wire_version_to_suite_classifies_v1_and_neighbours() {
        assert_eq!(
            private_key_wire_version_to_suite(PRIVATE_KEY_V1_VERSION).unwrap(),
            KeypairSuite::V1,
        );
        match private_key_wire_version_to_suite(0x00) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPrivateKey)) => {}
            other => panic!("expected MalformedPrivateKey for 0x00, got {other:?}"),
        }
        match private_key_wire_version_to_suite(PRIVATE_KEY_V1_VERSION + 1) {
            Err(CryptoError::UnsupportedVersion(UnsupportedVersion::NewerKey { version }))
                if version == PRIVATE_KEY_V1_VERSION + 1 => {}
            other => panic!("expected NewerKey, got {other:?}"),
        }
        match private_key_wire_version_to_suite(0xFF) {
            Err(CryptoError::UnsupportedVersion(UnsupportedVersion::NewerKey {
                version: 0xFF,
            })) => {}
            other => panic!("expected NewerKey(0xFF), got {other:?}"),
        }
    }

    /// Pins the support gate: today every defined `KeypairSuite` variant
    /// is supported. A future variant added to the enum must update
    /// `keypair_suite_is_supported` (its `matches!` arm) before this
    /// test starts evaluating it; an unsupported V2 would surface as
    /// `OlderKey { version: 2 }` here.
    #[test]
    fn ensure_private_key_suite_supported_accepts_v1() {
        ensure_private_key_suite_supported(KeypairSuite::V1).unwrap();
    }

    /// Round-trip regression for the original asymmetry: a `private.key`
    /// must still open under the current build, regardless
    /// of where `FCR_FILE_VERSION` happens to sit. The two constants are
    /// independent domains; bumping the outer file version must not
    /// break private-key unlock.
    #[test]
    fn v1_private_key_opens_independently_of_fcr_file_version() {
        let (secret, public) = x25519_shaped();
        let pass = test_passphrase("pw");
        let kdf = KdfParams::test_fast_default();
        let bytes = seal_private_key(&secret, "x25519", &public, &[], &pass, &kdf).unwrap();
        // The seal/open round-trip is the structural assertion; the
        // separate constant-derivation test above pins the *why*.
        let opened = open_private_key(
            &bytes,
            &pass,
            None,
            PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT,
            &|_| {},
        )
        .unwrap();
        assert_eq!(opened.type_name, "x25519");
    }

    /// Pins the work-boundary contract for an over-length passphrase:
    /// the bound is checked before `UnlockingPrivateKey` fires, so the
    /// unlock rejects as `InvalidInput` with zero events and no Argon2id
    /// work.
    #[test]
    fn open_emits_no_event_when_passphrase_exceeds_bound() {
        use crate::crypto::kdf::MAX_PASSPHRASE_LEN_BYTES;
        let (secret, public) = x25519_shaped();
        let pass = test_passphrase("pw");
        let kdf = KdfParams::test_fast_default();
        let bytes = seal_private_key(&secret, "x25519", &public, &[], &pass, &kdf).unwrap();
        let long = test_passphrase(&"a".repeat(MAX_PASSPHRASE_LEN_BYTES + 1));
        let events = std::cell::RefCell::new(Vec::new());
        let sink = |e: &crate::ProgressEvent| events.borrow_mut().push(e.clone());
        match open_private_key(
            &bytes,
            &long,
            None,
            PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT,
            &sink,
        ) {
            Err(CryptoError::InvalidInput(_)) => {}
            other => panic!("expected InvalidInput, got {other:?}"),
        }
        assert!(
            events.borrow().is_empty(),
            "no event should fire for an over-length passphrase; got {:?}",
            events.borrow()
        );
    }

    fn test_passphrase(s: &str) -> Passphrase {
        Passphrase::new(s)
    }

    /// Returns (secret_material, public_material) for a fixed-byte
    /// X25519-shaped pair. The contents are arbitrary — `private_key`'s
    /// AEAD primitives do not interpret them.
    fn x25519_shaped() -> ([u8; 32], [u8; 32]) {
        ([0x11u8; 32], [0x22u8; 32])
    }

    /// Of the two key files this build writes, the private-key parse refuses
    /// the `public.key` as one, and only the `private.key` carries the
    /// `private.key` signature and parses.
    #[test]
    fn the_key_files_this_build_writes_tell_each_other_apart() -> Result<(), CryptoError> {
        let tmp = tempfile::TempDir::new().unwrap();
        let (private_key_path, public_key_path, _recipient, _fingerprint) =
            crate::protocol::generate_key_pair(
                Passphrase::new("kp"),
                crate::KeyType::X25519,
                &KdfParams::test_fast_default(),
                None,
                tmp.path(),
                &|_| {},
            )?;
        let public_key = std::fs::read(&public_key_path)?;
        assert!(!has_private_key_signature(&public_key));
        assert!(matches!(
            PrivateKeyHeader::from_file_bytes(&public_key),
            Err(CryptoError::InvalidFormat(FormatDefect::WrongKeyFileType))
        ));
        let private_key = std::fs::read(&private_key_path)?;
        assert!(has_private_key_signature(&private_key));
        PrivateKeyHeader::from_file_bytes(&private_key)?;
        Ok(())
    }

    /// The `private.key` signature is the magic and kind `K`, whatever the
    /// version byte between them says (`FORMAT.md` §7.1). An encrypted file's
    /// kind, a file too short for the kind byte, and a recipient string do not
    /// carry it.
    #[test]
    fn the_private_key_signature_ignores_the_version_byte() {
        let (secret, public) = x25519_shaped();
        let kdf = KdfParams::test_fast_default();
        let key = seal_private_key(
            &secret,
            "x25519",
            &public,
            &[],
            &test_passphrase("pw"),
            &kdf,
        )
        .unwrap();
        assert!(has_private_key_signature(&key));
        let mut newer = key.clone();
        newer[VERSION_OFFSET] = PRIVATE_KEY_VERSION + 1;
        assert!(has_private_key_signature(&newer));
        for data in [&b"FCR\0\x01E"[..], b"FCR\0\x01", b"FCR\0", b"fcr1", b""] {
            assert!(!has_private_key_signature(data), "{data:?}");
        }
    }

    /// Only the first four bytes decide whether a file is refused as a
    /// `public.key`, and before the size check (`FORMAT.md` §8). Any other file
    /// gets the next check's error: malformed when shorter than the fixed
    /// header, and not a key file when longer and without the magic, even with
    /// the prefix after a space.
    #[test]
    fn a_file_is_refused_as_a_public_key_by_its_first_four_bytes() {
        let defect = |bytes: &[u8]| match PrivateKeyHeader::from_file_bytes(bytes) {
            Err(CryptoError::InvalidFormat(defect)) => Some(defect),
            _ => None,
        };
        let long = [
            RECIPIENT_STRING_PREFIX,
            &[0xFF; PRIVATE_KEY_HEADER_FIXED_SIZE * 2],
        ]
        .concat();
        for bytes in [RECIPIENT_STRING_PREFIX, b"fcr1foobar", &long] {
            assert_eq!(
                defect(bytes),
                Some(FormatDefect::WrongKeyFileType),
                "{:?}",
                &bytes[..4]
            );
        }
        for bytes in [&b""[..], b"fcr", b"fcr2", b"FCR1", b" fcr1"] {
            assert_eq!(
                defect(bytes),
                Some(FormatDefect::MalformedPrivateKey),
                "{bytes:?}"
            );
        }
        let padded_space = [
            b" ",
            RECIPIENT_STRING_PREFIX,
            &[b'q'; PRIVATE_KEY_HEADER_FIXED_SIZE],
        ]
        .concat();
        assert_eq!(defect(&padded_space), Some(FormatDefect::NotAKeyFile));
    }

    #[test]
    fn round_trip_x25519_shaped() {
        let (secret, public) = x25519_shaped();
        let pass = test_passphrase("correct horse battery staple");
        let kdf = KdfParams::test_fast_default();
        let bytes = seal_private_key(&secret, "x25519", &public, &[], &pass, &kdf).unwrap();
        // Total: 90 + 6 (type_name) + 32 (public) + 0 (ext) + 48 (wrap) = 176.
        assert_eq!(bytes.len(), 176);
        let opened = open_private_key(
            &bytes,
            &pass,
            None,
            PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT,
            &|_| {},
        )
        .unwrap();
        assert_eq!(opened.type_name, "x25519");
        assert_eq!(opened.public_material, public);
        assert!(opened.ext_bytes.is_empty());
        assert_eq!(*opened.secret_material, secret);
    }

    #[test]
    fn round_trip_with_ext_bytes() {
        let (secret, public) = x25519_shaped();
        let pass = test_passphrase("pw");
        let kdf = KdfParams::test_fast_default();
        // Ignorable TLV entry (tag 0x0001).
        let ext = crate::crypto::tlv::tlv_bytes(0x0001, &[0xDE, 0xAD, 0xBE, 0xEF]);
        let bytes = seal_private_key(&secret, "x25519", &public, &ext, &pass, &kdf).unwrap();
        let opened = open_private_key(
            &bytes,
            &pass,
            None,
            PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT,
            &|_| {},
        )
        .unwrap();
        assert_eq!(opened.ext_bytes, ext);
    }

    /// Writer-side: a `private.key` with a critical-tag TLV in
    /// `ext_bytes` (no known criticals defined) must reject before AEAD.
    /// Pairs with [`open_rejects_unknown_critical_ext_after_unlock`].
    #[test]
    fn seal_rejects_unknown_critical_ext_bytes() {
        let (secret, public) = x25519_shaped();
        let pass = test_passphrase("pw");
        let kdf = KdfParams::test_fast_default();
        let ext = crate::crypto::tlv::tlv_bytes(0x8001, b"future");
        match seal_private_key(&secret, "x25519", &public, &ext, &pass, &kdf) {
            Err(CryptoError::InvalidFormat(FormatDefect::UnknownCriticalTag { tag: 0x8001 })) => {}
            other => panic!("expected UnknownCriticalTag for critical ext_bytes, got {other:?}"),
        }
    }

    /// Reader-side: an authenticated `ext_bytes` carrying a critical
    /// tag must reject after AEAD success. Built via the test-only
    /// bypass so AEAD authenticates the same bytes the TLV validator
    /// rejects.
    #[test]
    fn open_rejects_unknown_critical_ext_after_unlock() {
        let (secret, public) = x25519_shaped();
        let pass = test_passphrase("pw");
        let kdf = KdfParams::test_fast_default();
        let critical_ext = crate::crypto::tlv::tlv_bytes(0x8001, b"x");
        let attacker_bytes =
            seal_private_key_unchecked_tlv(&secret, "x25519", &public, &critical_ext, &pass, &kdf)
                .unwrap();

        match open_private_key(
            &attacker_bytes,
            &pass,
            None,
            PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT,
            &|_| {},
        ) {
            Err(CryptoError::InvalidFormat(FormatDefect::UnknownCriticalTag { tag: 0x8001 })) => {}
            other => panic!("expected UnknownCriticalTag after AEAD, got {other:?}"),
        }
    }

    /// `seal_private_key` must reject `public_material` whose length
    /// would push `public_len` past the structural cap, with the same
    /// `MalformedPrivateKey` diagnostic that `PrivateKeyHeader::parse`
    /// uses on the read side. Locks in the writer/reader cap symmetry
    /// enforced by `check_public_len`. Cap fires before any Argon2id
    /// work, so the test runs cheaply.
    #[test]
    fn seal_rejects_public_material_above_max() {
        let secret = [0x11u8; 32];
        let oversize = vec![0u8; (PRIVATE_KEY_PUBLIC_LEN_MAX as usize) + 1];
        let pass = test_passphrase("pw");
        let kdf = KdfParams::test_fast_default();
        match seal_private_key(&secret, "x25519", &oversize, &[], &pass, &kdf) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPrivateKey)) => {}
            other => panic!("expected MalformedPrivateKey for oversize public, got {other:?}"),
        }
    }

    /// Companion of [`seal_rejects_public_material_above_max`] for the
    /// `ext_bytes` cap. Pins the shared `check_ext_len` contract.
    #[test]
    fn seal_rejects_ext_bytes_above_max() {
        let (secret, public) = x25519_shaped();
        let oversize_ext = vec![0u8; (PRIVATE_KEY_EXT_LEN_MAX as usize) + 1];
        let pass = test_passphrase("pw");
        let kdf = KdfParams::test_fast_default();
        match seal_private_key(&secret, "x25519", &public, &oversize_ext, &pass, &kdf) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPrivateKey)) => {}
            other => panic!("expected MalformedPrivateKey for oversize ext, got {other:?}"),
        }
    }

    /// Companion of the caps above for the wrapped secret: the writer
    /// enforces the reader's default wrapped-secret length cap. KDF policy
    /// and native key-material validation are separate checks.
    #[test]
    fn seal_rejects_wrapped_secret_above_default_local_cap() {
        let public = [0x22u8; 32];
        let pass = test_passphrase("pw");
        let kdf = KdfParams::test_fast_default();
        let at_cap_len = PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT as usize - TAG_SIZE;
        let over = vec![0x11u8; at_cap_len + 1];
        match seal_private_key(&over, "x25519", &public, &[], &pass, &kdf) {
            Err(CryptoError::PrivateKeyWrappedSecretCapExceeded {
                wrapped_secret_len,
                local_cap,
            }) => {
                assert_eq!(
                    wrapped_secret_len,
                    PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT + 1
                );
                assert_eq!(local_cap, PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT);
            }
            other => panic!("expected the typed wrapped-secret cap rejection, got {other:?}"),
        }
        let at_cap = vec![0x11u8; at_cap_len];
        seal_private_key(&at_cap, "x25519", &public, &[], &pass, &kdf)
            .expect("wrapped secret exactly at the cap must seal");
    }

    #[test]
    fn wrong_passphrase_fails_with_keyfile_unlock_failed() {
        let (secret, public) = x25519_shaped();
        let right = test_passphrase("right");
        let wrong = test_passphrase("wrong");
        let kdf = KdfParams::test_fast_default();
        let bytes = seal_private_key(&secret, "x25519", &public, &[], &right, &kdf).unwrap();
        match open_private_key(
            &bytes,
            &wrong,
            None,
            PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT,
            &|_| {},
        ) {
            Err(CryptoError::KeyFileUnlockFailed) => {}
            other => panic!("expected KeyFileUnlockFailed, got {other:?}"),
        }
    }

    /// AAD-bound regions: every byte in argon2_salt, wrap_nonce, the
    /// variable cleartext sections (type_name, public_material,
    /// ext_bytes), and the wrapped_secret AEAD ciphertext+tag must fail
    /// open with [`CryptoError::KeyFileUnlockFailed`] specifically. A
    /// regression that, for instance, dropped public_material from the
    /// AAD would still pass a "fails to open" assertion; pinning the
    /// exact variant per region is what catches that.
    #[test]
    fn tampering_aad_bound_region_specifically_fails_keyfile_unlock() {
        let (secret, public) = x25519_shaped();
        let pass = test_passphrase("pw");
        let kdf = KdfParams::test_fast_default();
        // Ignorable TLV — AEAD-AAD is the probe target here.
        let ext = crate::crypto::tlv::tlv_bytes(0x0001, b"ad");
        let original = seal_private_key(&secret, "x25519", &public, &ext, &pass, &kdf).unwrap();
        let cleartext_end =
            PRIVATE_KEY_HEADER_FIXED_SIZE + "x25519".len() + public.len() + ext.len();
        let probes: &[(&str, usize)] = &[
            ("argon2_salt[0]", ARGON2_SALT_OFFSET),
            (
                "argon2_salt[last]",
                ARGON2_SALT_OFFSET + ARGON2_SALT_SIZE - 1,
            ),
            ("wrap_nonce[0]", WRAP_NONCE_OFFSET),
            ("wrap_nonce[last]", WRAP_NONCE_OFFSET + WRAP_NONCE_SIZE - 1),
            ("type_name[0]", PRIVATE_KEY_HEADER_FIXED_SIZE),
            (
                "public_material[0]",
                PRIVATE_KEY_HEADER_FIXED_SIZE + "x25519".len(),
            ),
            (
                "ext_bytes[0]",
                PRIVATE_KEY_HEADER_FIXED_SIZE + "x25519".len() + public.len(),
            ),
            ("wrapped_secret[ciphertext]", cleartext_end),
            ("wrapped_secret[tag]", original.len() - 1),
        ];
        for (label, offset) in probes {
            let mut tampered = original.clone();
            // Flip a single low bit so that for each region the only
            // way to fail is AEAD authentication: argon2_salt /
            // wrap_nonce / public_material / ext_bytes / wrapped_secret
            // have no structural ranges, and a single-bit flip in
            // type_name leaves it within the lowercase-ASCII grammar
            // (the "x" → "y" substitution for the leading byte at
            // offset PRIVATE_KEY_HEADER_FIXED_SIZE).
            tampered[*offset] ^= 0x01;
            match open_private_key(
                &tampered,
                &pass,
                None,
                PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT,
                &|_| {},
            ) {
                Err(CryptoError::KeyFileUnlockFailed) => {}
                other => panic!(
                    "expected KeyFileUnlockFailed at `{label}` (offset {offset}), got {other:?}"
                ),
            }
        }
    }

    /// Structural-region tamper: each fixed-header field has its own
    /// pre-AEAD validation path. Asserting the exact variant per region
    /// catches a regression where, for example, the kind check is
    /// silently dropped and the file flows into AEAD-decrypt.
    #[test]
    fn tampering_structural_region_fails_with_specific_error() {
        let (secret, public) = x25519_shaped();
        let pass = test_passphrase("pw");
        let kdf = KdfParams::test_fast_default();
        let original = seal_private_key(&secret, "x25519", &public, &[], &pass, &kdf).unwrap();
        let cap = PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT;

        let mut bad_magic = original.clone();
        bad_magic[0] ^= 0x01;
        match open_private_key(&bad_magic, &pass, None, cap, &|_| {}) {
            Err(CryptoError::InvalidFormat(FormatDefect::NotAKeyFile)) => {}
            other => panic!("expected NotAKeyFile for magic tamper, got {other:?}"),
        }

        let mut bad_version = original.clone();
        bad_version[VERSION_OFFSET] = 3;
        match open_private_key(&bad_version, &pass, None, cap, &|_| {}) {
            Err(CryptoError::UnsupportedVersion(UnsupportedVersion::NewerKey { version: 3 })) => {}
            other => panic!("expected NewerKey(3) for version tamper, got {other:?}"),
        }

        let mut bad_kind = original.clone();
        bad_kind[KIND_OFFSET] = 0x99;
        match open_private_key(&bad_kind, &pass, None, cap, &|_| {}) {
            Err(CryptoError::InvalidFormat(FormatDefect::WrongKind { kind: 0x99 })) => {}
            other => panic!("expected WrongKind(0x99) for kind tamper, got {other:?}"),
        }

        let mut bad_flags = original.clone();
        bad_flags[KEY_FLAGS_OFFSET + 1] = 0x01;
        match open_private_key(&bad_flags, &pass, None, cap, &|_| {}) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPrivateKey)) => {}
            other => panic!("expected MalformedPrivateKey for key_flags tamper, got {other:?}"),
        }
    }

    #[test]
    fn parse_rejects_bad_magic_with_not_a_key_file() {
        let mut bytes = [0u8; PRIVATE_KEY_HEADER_FIXED_SIZE];
        bytes[VERSION_OFFSET] = PRIVATE_KEY_V1_VERSION;
        bytes[KIND_OFFSET] = KIND_PRIVATE_KEY;
        // Magic remains [0,0,0,0].
        match PrivateKeyHeader::parse(&bytes) {
            Err(CryptoError::InvalidFormat(FormatDefect::NotAKeyFile)) => {}
            other => panic!("expected NotAKeyFile, got {other:?}"),
        }
    }

    #[test]
    fn parse_rejects_wrong_version() {
        let mut bytes = sample_header_bytes();
        bytes[VERSION_OFFSET] = 3;
        match PrivateKeyHeader::parse(&bytes) {
            Err(CryptoError::UnsupportedVersion(UnsupportedVersion::NewerKey { version: 3 })) => {}
            other => panic!("expected NewerKey(3), got {other:?}"),
        }
    }

    #[test]
    fn parse_rejects_wrong_kind() {
        let mut bytes = sample_header_bytes();
        bytes[KIND_OFFSET] = 0x99;
        match PrivateKeyHeader::parse(&bytes) {
            Err(CryptoError::InvalidFormat(FormatDefect::WrongKind { kind: 0x99 })) => {}
            other => panic!("expected WrongKind(0x99), got {other:?}"),
        }
    }

    /// `FORMAT.md` §11.1: the kind byte selects the domain the version
    /// byte belongs to, so an `.fcr` handed to the private-key reader is
    /// the wrong kind rather than an unsupported private-key version.
    #[test]
    fn parse_prefers_wrong_kind_over_wrong_version() {
        let mut bytes = sample_header_bytes();
        bytes[VERSION_OFFSET] = 3;
        bytes[KIND_OFFSET] = KIND_ENCRYPTED;
        match PrivateKeyHeader::parse(&bytes) {
            Err(CryptoError::InvalidFormat(FormatDefect::WrongKind {
                kind: KIND_ENCRYPTED,
            })) => {}
            other => panic!("expected WrongKind before NewerKey, got {other:?}"),
        }
    }

    #[test]
    fn parse_rejects_non_zero_key_flags() {
        let mut bytes = sample_header_bytes();
        bytes[KEY_FLAGS_OFFSET] = 0x00;
        bytes[KEY_FLAGS_OFFSET + 1] = 0x01;
        match PrivateKeyHeader::parse(&bytes) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPrivateKey)) => {}
            other => panic!("expected MalformedPrivateKey, got {other:?}"),
        }
    }

    #[test]
    fn parse_rejects_zero_type_name_len() {
        let mut bytes = sample_header_bytes();
        bytes[TYPE_NAME_LEN_OFFSET] = 0;
        bytes[TYPE_NAME_LEN_OFFSET + 1] = 0;
        match PrivateKeyHeader::parse(&bytes) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPrivateKey)) => {}
            other => panic!("expected MalformedPrivateKey, got {other:?}"),
        }
    }

    #[test]
    fn parse_rejects_overlong_type_name_len() {
        // type_name_len = 256 must be rejected at parse time, not
        // deferred to validate_type_name_grammar. Earlier rejection is
        // the structural contract for every length field in this header.
        let mut bytes = sample_header_bytes();
        bytes[TYPE_NAME_LEN_OFFSET..TYPE_NAME_LEN_OFFSET + 2]
            .copy_from_slice(&((TYPE_NAME_MAX_LEN as u16) + 1).to_be_bytes());
        match PrivateKeyHeader::parse(&bytes) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPrivateKey)) => {}
            other => panic!("expected MalformedPrivateKey for type_name_len=256, got {other:?}"),
        }
    }

    #[test]
    fn parse_rejects_kdf_params_above_structural_max() {
        use crate::error::InvalidKdfParams;
        // Set mem_cost above MAX_MEM_COST (2 GiB).
        // KdfParams::from_bytes_structural surfaces
        // InvalidKdfParams::MemoryCost rather than the generic
        // MalformedPrivateKey, preserving the precise diagnostic.
        let mut bytes = sample_header_bytes();
        let huge_mem = (3u32 * 1024 * 1024).to_be_bytes(); // 3 GiB KiB
        bytes[KDF_PARAMS_OFFSET..KDF_PARAMS_OFFSET + 4].copy_from_slice(&huge_mem);
        match PrivateKeyHeader::parse(&bytes) {
            Err(CryptoError::InvalidKdfParams(InvalidKdfParams::MemoryCost(_))) => {}
            other => panic!("expected InvalidKdfParams::MemoryCost, got {other:?}"),
        }
    }

    /// `parse` performs structural validation only: a `mem_cost` above
    /// the library's default policy ceiling (1 GiB) but within the
    /// structural maximum (2 GiB) must parse cleanly. The caller-
    /// supplied resource policy is applied separately in
    /// `open_private_key` so a caller that opts into a higher
    /// `KdfLimit` is not silently overridden by the library default at
    /// parse time. This test never runs Argon2id; it only exercises the
    /// structural-vs-policy split.
    #[test]
    fn parse_accepts_structural_kdf_above_default_policy_cap() {
        let high_but_structural = KdfParams {
            mem_cost: KdfParams::MAX_MEM_COST,
            time_cost: 1,
            lanes: 1,
        };
        let mut bytes = sample_header_bytes();
        bytes[KDF_PARAMS_OFFSET..KDF_PARAMS_OFFSET + KDF_PARAMS_SIZE]
            .copy_from_slice(&high_but_structural.to_bytes());
        let parsed = PrivateKeyHeader::parse(&bytes).expect("structural parse must accept");
        assert_eq!(parsed.kdf_params.mem_cost, KdfParams::MAX_MEM_COST);
    }

    #[test]
    fn parse_rejects_public_len_above_max() {
        let mut bytes = sample_header_bytes();
        let oversized = (PRIVATE_KEY_PUBLIC_LEN_MAX + 1).to_be_bytes();
        bytes[PUBLIC_LEN_OFFSET..PUBLIC_LEN_OFFSET + 4].copy_from_slice(&oversized);
        match PrivateKeyHeader::parse(&bytes) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPrivateKey)) => {}
            other => panic!("expected MalformedPrivateKey, got {other:?}"),
        }
    }

    #[test]
    fn parse_rejects_ext_len_above_max() {
        let mut bytes = sample_header_bytes();
        let oversized = (PRIVATE_KEY_EXT_LEN_MAX + 1).to_be_bytes();
        bytes[EXT_LEN_OFFSET..EXT_LEN_OFFSET + 4].copy_from_slice(&oversized);
        match PrivateKeyHeader::parse(&bytes) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPrivateKey)) => {}
            other => panic!("expected MalformedPrivateKey, got {other:?}"),
        }
    }

    #[test]
    fn parse_rejects_wrapped_secret_len_below_min() {
        let mut bytes = sample_header_bytes();
        let too_small = (PRIVATE_KEY_WRAPPED_SECRET_LEN_MIN - 1).to_be_bytes();
        bytes[WRAPPED_SECRET_LEN_OFFSET..WRAPPED_SECRET_LEN_OFFSET + 4].copy_from_slice(&too_small);
        match PrivateKeyHeader::parse(&bytes) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPrivateKey)) => {}
            other => panic!("expected MalformedPrivateKey, got {other:?}"),
        }
    }

    #[test]
    fn parse_rejects_wrapped_secret_len_above_max() {
        let mut bytes = sample_header_bytes();
        let too_large = (PRIVATE_KEY_WRAPPED_SECRET_LEN_MAX + 1).to_be_bytes();
        bytes[WRAPPED_SECRET_LEN_OFFSET..WRAPPED_SECRET_LEN_OFFSET + 4].copy_from_slice(&too_large);
        match PrivateKeyHeader::parse(&bytes) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPrivateKey)) => {}
            other => panic!("expected MalformedPrivateKey, got {other:?}"),
        }
    }

    #[test]
    fn open_rejects_truncated_below_fixed_header() {
        let too_short = vec![0u8; PRIVATE_KEY_HEADER_FIXED_SIZE - 1];
        match open_private_key(
            &too_short,
            &test_passphrase("pw"),
            None,
            PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT,
            &|_| {},
        ) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPrivateKey)) => {}
            other => panic!("expected MalformedPrivateKey, got {other:?}"),
        }
    }

    /// A file one byte longer or one byte shorter than its header declares
    /// is malformed. The short file matters as much as the long one: the
    /// unlock slices the declared regions out of the buffer, and without
    /// this check a truncated file would make that slice panic.
    #[test]
    fn open_rejects_total_size_mismatch() {
        let (secret, public) = x25519_shaped();
        let pass = test_passphrase("pw");
        let kdf = KdfParams::test_fast_default();
        let sealed = seal_private_key(&secret, "x25519", &public, &[], &pass, &kdf).unwrap();
        let mut trailing = sealed.clone();
        trailing.push(0);
        let short = &sealed[..sealed.len() - 1];
        for bytes in [trailing.as_slice(), short] {
            match open_private_key(
                bytes,
                &pass,
                None,
                PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT,
                &|_| {},
            ) {
                Err(CryptoError::InvalidFormat(FormatDefect::MalformedPrivateKey)) => {}
                other => panic!(
                    "expected MalformedPrivateKey for {} bytes where {} are declared, got {other:?}",
                    bytes.len(),
                    sealed.len()
                ),
            }
        }
    }

    #[test]
    fn open_rejects_wrapped_secret_above_local_cap() {
        let (secret, public) = x25519_shaped();
        let pass = test_passphrase("pw");
        let kdf = KdfParams::test_fast_default();
        let bytes = seal_private_key(&secret, "x25519", &public, &[], &pass, &kdf).unwrap();
        // Local cap below the actual 48-byte wrapped secret.
        match open_private_key(&bytes, &pass, None, 32, &|_| {}) {
            Err(CryptoError::PrivateKeyWrappedSecretCapExceeded {
                wrapped_secret_len: 48,
                local_cap: 32,
            }) => {}
            other => panic!("expected the typed wrapped-secret cap rejection, got {other:?}"),
        }
    }

    #[test]
    fn open_rejects_malformed_type_name_grammar() {
        // Hand-build a minimally-valid file with an uppercase
        // type_name. The header is structurally valid; grammar
        // validation fires after slicing.
        let bytes = file_with_type_name_payload(b"X25519");
        match open_private_key(
            &bytes,
            &test_passphrase("pw"),
            None,
            PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT,
            &|_| {},
        ) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedTypeName)) => {}
            other => panic!("expected MalformedTypeName for uppercase, got {other:?}"),
        }
    }

    #[test]
    fn open_rejects_non_utf8_type_name() {
        // Non-UTF-8 bytes in the type_name slot must surface as
        // `MalformedTypeName` via `std::str::from_utf8`, not silently
        // pass to `validate_type_name_grammar` (which expects `&str`) or be
        // collapsed into a generic structural error.
        let bytes = file_with_type_name_payload(&[0xFF; 6]);
        match open_private_key(
            &bytes,
            &test_passphrase("pw"),
            None,
            PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT,
            &|_| {},
        ) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedTypeName)) => {}
            other => panic!("expected MalformedTypeName for non-UTF8, got {other:?}"),
        }
    }

    /// Pins the work-boundary contract for `open_private_key`: on a
    /// successful unlock the progress event fires exactly once, AFTER
    /// every structural / cap / grammar check has passed. Without
    /// this, a regression that moved the `on_event` call earlier
    /// would emit a misleading "unlocking…" UI string for files that
    /// will fail without ever running Argon2id.
    #[test]
    fn open_emits_unlocking_private_key_exactly_once_on_success() {
        use std::cell::RefCell;

        let (secret, public) = x25519_shaped();
        let pass = test_passphrase("pw");
        let kdf = KdfParams::test_fast_default();
        let bytes = seal_private_key(&secret, "x25519", &public, &[], &pass, &kdf).unwrap();

        let events = RefCell::new(Vec::<crate::ProgressEvent>::new());
        let sink = |e: &crate::ProgressEvent| {
            events.borrow_mut().push(e.clone());
        };
        open_private_key(
            &bytes,
            &pass,
            None,
            PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT,
            &sink,
        )
        .unwrap();
        assert_eq!(
            events.borrow().clone(),
            vec![crate::ProgressEvent::UnlockingPrivateKey]
        );
    }

    /// Pins the work-boundary contract for `open_private_key` when the
    /// stored `kdf_params` exceed the caller's `KdfLimit`: NO event
    /// fires, because the resource-cap check runs before Argon2id. The
    /// emission point is inside the function and gated on cap success,
    /// not at the orchestrator entry where the cap is not yet known.
    #[test]
    fn open_emits_no_event_when_kdf_params_exceed_resource_cap() {
        use std::cell::RefCell;

        let (secret, public) = x25519_shaped();
        let pass = test_passphrase("pw");
        // Build a key file with mem_cost = 2 GiB (the structural max),
        // then unlock with a `KdfLimit` of 64 KiB. The cap rejects
        // before Argon2id; we cannot actually seal at 2 GiB in a
        // unit test, so we splice the bytes after sealing.
        let kdf_low = KdfParams::test_fast_default();
        let mut bytes = seal_private_key(&secret, "x25519", &public, &[], &pass, &kdf_low).unwrap();
        let high_mem_kdf = KdfParams {
            mem_cost: KdfParams::MAX_MEM_COST,
            time_cost: 1,
            lanes: 1,
        };
        bytes[KDF_PARAMS_OFFSET..KDF_PARAMS_OFFSET + KDF_PARAMS_SIZE]
            .copy_from_slice(&high_mem_kdf.to_bytes());
        let limit = KdfLimit::new(64);

        let events = RefCell::new(Vec::<crate::ProgressEvent>::new());
        let sink = |e: &crate::ProgressEvent| {
            events.borrow_mut().push(e.clone());
        };
        let _ = open_private_key(
            &bytes,
            &pass,
            Some(&limit),
            PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT,
            &sink,
        );
        assert!(
            events.borrow().is_empty(),
            "no event should fire before resource-cap check passes; got {:?}",
            events.borrow()
        );
    }

    /// Companion of the above: a structurally malformed key file
    /// (truncated below the fixed header) must be rejected before any
    /// event fires.
    #[test]
    fn open_emits_no_event_when_truncated_below_header() {
        use std::cell::RefCell;

        let too_short = vec![0u8; PRIVATE_KEY_HEADER_FIXED_SIZE - 1];
        let events = RefCell::new(Vec::<crate::ProgressEvent>::new());
        let sink = |e: &crate::ProgressEvent| {
            events.borrow_mut().push(e.clone());
        };
        let _ = open_private_key(
            &too_short,
            &test_passphrase("pw"),
            None,
            PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT,
            &sink,
        );
        assert!(
            events.borrow().is_empty(),
            "no event should fire before header parse passes; got {:?}",
            events.borrow()
        );
    }

    /// Builds a structurally-consistent private.key with the given
    /// 6-byte `type_name_payload`, zero-length public/ext sections, and
    /// a minimal-size wrapped-secret region (just `TAG_SIZE` zeros).
    /// Used to exercise type_name-validation paths without colliding
    /// with structural pre-checks.
    fn file_with_type_name_payload(type_name_payload: &[u8]) -> Vec<u8> {
        assert_eq!(type_name_payload.len(), 6, "helper expects 6-byte payload");
        let header = PrivateKeyHeader {
            key_flags: 0,
            type_name_len: 6,
            public_len: 0,
            ext_len: 0,
            wrapped_secret_len: PRIVATE_KEY_WRAPPED_SECRET_LEN_MIN,
            argon2_salt: [0u8; ARGON2_SALT_SIZE],
            kdf_params: KdfParams::test_fast_default(),
            wrap_nonce: [0u8; WRAP_NONCE_SIZE],
        };
        let mut bytes = header.to_bytes().to_vec();
        bytes.extend_from_slice(type_name_payload);
        bytes.extend(std::iter::repeat_n(0u8, TAG_SIZE));
        bytes
    }

    #[test]
    fn header_layout_offsets_sum_to_fixed_size() {
        assert_eq!(VERSION_OFFSET, 4);
        assert_eq!(KIND_OFFSET, 5);
        assert_eq!(KEY_FLAGS_OFFSET, 6);
        assert_eq!(TYPE_NAME_LEN_OFFSET, 8);
        assert_eq!(PUBLIC_LEN_OFFSET, 10);
        assert_eq!(EXT_LEN_OFFSET, 14);
        assert_eq!(WRAPPED_SECRET_LEN_OFFSET, 18);
        assert_eq!(ARGON2_SALT_OFFSET, 22);
        assert_eq!(KDF_PARAMS_OFFSET, 54);
        assert_eq!(WRAP_NONCE_OFFSET, 66);
        assert_eq!(
            WRAP_NONCE_OFFSET + WRAP_NONCE_SIZE,
            PRIVATE_KEY_HEADER_FIXED_SIZE
        );
    }

    #[test]
    fn header_round_trips_through_serialise_parse() {
        let header = PrivateKeyHeader {
            key_flags: 0,
            type_name_len: 6,
            public_len: 32,
            ext_len: 0,
            wrapped_secret_len: 48,
            argon2_salt: [0xAB; ARGON2_SALT_SIZE],
            kdf_params: KdfParams::test_fast_default(),
            wrap_nonce: [0xCD; WRAP_NONCE_SIZE],
        };
        let bytes = header.to_bytes();
        let parsed = PrivateKeyHeader::parse(&bytes).unwrap();
        assert_eq!(parsed, header);
    }

    /// A header declaring the structural maximum must not pull that
    /// many bytes into memory when the caller's cap is far lower. The
    /// short buffer is deliberate: `open_private_key` reports the cap
    /// from the fixed header, before it compares the buffer length.
    #[test]
    fn reading_a_key_is_bounded_by_the_local_wrapped_secret_cap() {
        let mut bytes = sample_header_bytes().to_vec();
        write_u32_be(
            &mut bytes,
            WRAPPED_SECRET_LEN_OFFSET,
            PRIVATE_KEY_WRAPPED_SECRET_LEN_MAX,
        );
        bytes.extend(std::iter::repeat_n(0u8, 256 * 1024));
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), &bytes).unwrap();

        let local_cap = PRIVATE_KEY_WRAPPED_SECRET_LOCAL_CAP_DEFAULT;
        let read = crate::key::files::read_private_key_bytes(tmp.path(), local_cap).unwrap();
        // header + type_name + public + ext + the capped wrapped secret,
        // plus the one byte that detects a file that is too long.
        let expected = PRIVATE_KEY_HEADER_FIXED_SIZE + 6 + 32 + local_cap as usize + 1;
        assert_eq!(read.len(), expected);

        match open_private_key(&read, &Passphrase::new("pw"), None, local_cap, &|_| {}) {
            Err(CryptoError::PrivateKeyWrappedSecretCapExceeded {
                wrapped_secret_len,
                local_cap: reported,
            }) => {
                assert_eq!(wrapped_secret_len, PRIVATE_KEY_WRAPPED_SECRET_LEN_MAX);
                assert_eq!(reported, local_cap);
            }
            other => panic!("expected PrivateKeyWrappedSecretCapExceeded, got {other:?}"),
        }
    }

    /// Builds a structurally-valid 90-byte header for tampering tests.
    fn sample_header_bytes() -> [u8; PRIVATE_KEY_HEADER_FIXED_SIZE] {
        PrivateKeyHeader {
            key_flags: 0,
            type_name_len: 6,
            public_len: 32,
            ext_len: 0,
            wrapped_secret_len: 48,
            argon2_salt: [0xAB; ARGON2_SALT_SIZE],
            kdf_params: KdfParams::test_fast_default(),
            wrap_nonce: [0xCD; WRAP_NONCE_SIZE],
        }
        .to_bytes()
    }
}
