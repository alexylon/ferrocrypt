//! Native recipient schemes.
//!
//! - [`argon2id`] — passphrase recipient (`FORMAT.md` §4.1). Exclusive
//!   mixing policy: must appear alone.
//! - [`x25519`] — X25519 public-key recipient (`FORMAT.md` §4.2).
//!   Public-key-mixable: multiple `x25519` slots allowed in one file.
//! - [`x25519_mlkem768`] — hybrid post-quantum public-key recipient
//!   (`FORMAT.md` §4.3). Post-quantum class: multiple `x25519-mlkem768`
//!   slots allowed in one file, `x25519` slots not.
//!
//! Each scheme owns its body layout, body length, KDF/ECDH wrap-key
//! derivation, file-key seal/open, and scheme-specific validation.
//! Generic recipient framing (the `type_name_len || flags || body_len ||
//! type_name || body` envelope) lives in [`crate::recipient::entry`];
//! mixing-policy enforcement and classification live in
//! [`crate::recipient::policy`].
//!
//! This module dispatches the public-key types by [`KeyType`]: key-pair
//! generation, the `private.key` unlock, and the `private.key` structural
//! validator, so a key type both readers support is wired through each.

pub mod argon2id;
pub mod x25519;
pub mod x25519_mlkem768;

use zeroize::Zeroizing;

use crate::CryptoError;
use crate::crypto::kdf::KdfLimit;
use crate::error::FormatDefect;
use crate::key::KeyType;
use crate::key::limits::KeyReadLimits;
use crate::key::private::OpenedPrivateKey;
use crate::key::public::PublicKeyMaterial;
use crate::passphrase::Passphrase;

/// The error both public-key schemes' `wrap` return for a recipient public
/// key they cannot encrypt to: one that breaks the `FORMAT.md` §2.4 or §2.5
/// rules, or whose X25519 value gives an all-zero shared secret. Every
/// `PublicKey` ingress already refuses the first kind, so this reaches a
/// caller only for the second.
pub(crate) fn invalid_recipient_public_key() -> CryptoError {
    CryptoError::InvalidInput("Invalid recipient public key".to_string())
}

/// `body` as the fixed-length body of a native recipient type. The
/// `FORMAT.md` §3.7 classification has already checked the length, so a
/// wrong one here is a backstop and reports a malformed entry.
pub(crate) fn fixed_body<const BODY_LENGTH: usize>(
    body: &[u8],
) -> Result<&[u8; BODY_LENGTH], CryptoError> {
    body.try_into()
        .map_err(|_| CryptoError::InvalidFormat(FormatDefect::MalformedRecipientEntry))
}

/// Secret and public material of a freshly generated key pair.
pub(crate) struct GeneratedKeyPair {
    pub secret: Zeroizing<Vec<u8>>,
    pub public: Vec<u8>,
}

/// Generates a fresh key pair of `key_type` via the OS CSPRNG. Returns
/// [`CryptoError::InternalCryptoFailure`] on the rare event the read fails.
pub(crate) fn generate_keypair(key_type: KeyType) -> Result<GeneratedKeyPair, CryptoError> {
    let (secret, public) = match key_type {
        KeyType::X25519 => {
            let (secret, public) = x25519::generate_keypair()?;
            (Zeroizing::new(secret.to_vec()), public.to_vec())
        }
        KeyType::X25519MlKem768 => {
            let (secret, public) = x25519_mlkem768::generate_keypair()?;
            (Zeroizing::new(secret.to_vec()), public.to_vec())
        }
    };
    Ok(GeneratedKeyPair { secret, public })
}

/// Both halves of an unlocked `private.key`, by key type.
pub(crate) enum OpenedKeyFile {
    X25519(x25519::OpenedX25519KeyFile),
    X25519MlKem768(x25519_mlkem768::OpenedX25519MlKem768KeyFile),
}

impl OpenedKeyFile {
    /// The file's authenticated public half, which the unlock has checked
    /// against the secret (`FORMAT.md` §8).
    pub(crate) fn into_public_material(self) -> PublicKeyMaterial {
        match self {
            Self::X25519(opened) => PublicKeyMaterial::X25519(*opened.public),
            Self::X25519MlKem768(opened) => PublicKeyMaterial::X25519MlKem768(opened.public),
        }
    }
}

/// Reads a `private.key` file and unlocks it: the steps every key type
/// shares, before the checks of its own type.
///
/// Errors:
/// - [`CryptoError::InputPath`] if the file does not exist
/// - [`CryptoError::Io`] for other read errors
/// - [`CryptoError::KeyFileUnlockFailed`] for wrong passphrase or
///   tampered cleartext (AEAD cannot distinguish)
/// - [`CryptoError::InvalidInput`] for a passphrase outside the
///   `FORMAT.md` §2.2 byte-length bound
/// - [`CryptoError::InvalidKdfParams`] for header KDF fields outside
///   the structural bounds
/// - [`CryptoError::KdfResourceCapExceeded`],
///   [`CryptoError::KdfTimeCostCapExceeded`],
///   [`CryptoError::KdfLanesCapExceeded`], or [`CryptoError::KdfWorkCapExceeded`]
///   when stored costs exceed `kdf_limit` (or the library defaults)
/// - [`CryptoError::PrivateKeyWrappedSecretCapExceeded`] when the
///   header's `wrapped_secret_len` exceeds `key_read_limits`
/// - [`CryptoError::UnsupportedVersion`] for a key file from an
///   unsupported keypair suite
/// - [`FormatDefect::NotAKeyFile`] when the magic bytes do not identify a
///   FerroCrypt key file
/// - [`FormatDefect::WrongKind`] when a binary FerroCrypt artifact's `kind`
///   byte is not the private-key kind
/// - [`FormatDefect::MalformedTypeName`] when the stored `type_name`
///   violates the `FORMAT.md` §3.3 grammar
/// - [`FormatDefect::WrongKeyFileType`] when the file opens with `fcr1`,
///   the start of every recipient string (`FORMAT.md` §8)
/// - [`FormatDefect::MalformedPrivateKey`] for a structurally malformed file
/// - [`FormatDefect::MalformedTlv`] / [`FormatDefect::UnknownCriticalTag`]
///   for malformed or unknown-critical entries in `ext_bytes`
pub(crate) fn unlock_key_file(
    path: &std::path::Path,
    passphrase: &Passphrase,
    kdf_limit: Option<&KdfLimit>,
    key_read_limits: KeyReadLimits,
    on_event: &dyn Fn(&crate::ProgressEvent),
) -> Result<OpenedPrivateKey, CryptoError> {
    use crate::key::files::read_private_key_bytes;
    use crate::key::private::open_private_key;

    let wrapped_secret_cap = key_read_limits.private_key_wrapped_secret_len();
    let bytes = read_private_key_bytes(path, wrapped_secret_cap)?;

    // The unlock runs before the type check, so the type verdict rests on
    // authenticated bytes. Checking the cleartext type first would save one
    // Argon2id run for a key of the wrong type, but a tampered type name could
    // then turn an unlock failure into a different error.
    open_private_key(&bytes, passphrase, kdf_limit, wrapped_secret_cap, on_event)
}

/// Reads and unlocks a `private.key` file of any supported key type, then
/// applies the `FORMAT.md` §8 rules of its type: the lengths of both halves
/// and a stored public key equal to the one the secret yields.
///
/// # Errors
///
/// Those of [`unlock_key_file`], plus [`CryptoError::UnsupportedKeyType`]
/// for a key type this build does not support and
/// [`FormatDefect::MalformedPrivateKey`] for halves that break the rules of
/// their type.
pub(crate) fn open_key_file(
    path: &std::path::Path,
    passphrase: &Passphrase,
    kdf_limit: Option<&KdfLimit>,
    key_read_limits: KeyReadLimits,
    on_event: &dyn Fn(&crate::ProgressEvent),
) -> Result<OpenedKeyFile, CryptoError> {
    let opened = unlock_key_file(path, passphrase, kdf_limit, key_read_limits, on_event)?;
    match KeyType::from_type_name(&opened.type_name) {
        Some(KeyType::X25519) => {
            x25519::check_opened_private_key(opened).map(OpenedKeyFile::X25519)
        }
        Some(KeyType::X25519MlKem768) => {
            x25519_mlkem768::check_opened_private_key(opened).map(OpenedKeyFile::X25519MlKem768)
        }
        None => Err(CryptoError::UnsupportedKeyType {
            type_name: opened.type_name,
        }),
    }
}

/// Both halves of an unlocked `private.key` that [`check_opened_key_pair`]
/// has checked against each other.
pub(crate) struct CheckedKeyPair<const SECRET_SIZE: usize, const PUBLIC_SIZE: usize> {
    pub secret: Zeroizing<[u8; SECRET_SIZE]>,
    pub public: Box<[u8; PUBLIC_SIZE]>,
}

/// Applies the `FORMAT.md` §8 rules every native key type shares to an
/// unlocked `private.key`: it names `key_type`, its `public_material` is
/// `PUBLIC_SIZE` bytes and its `secret_material` `SECRET_SIZE` bytes, and
/// the stored public key is the one `public_key_from_secret` computes. AEAD
/// authentication cannot catch a writer that sealed a secret with a public
/// key it does not yield; this check does, before the secret is ever used.
///
/// # Errors
///
/// - [`CryptoError::UnsupportedKeyType`] when the key is of another type.
/// - [`FormatDefect::MalformedPrivateKey`] for a wrong length of either
///   half, or a stored public key the secret does not yield.
pub(crate) fn check_opened_key_pair<const SECRET_SIZE: usize, const PUBLIC_SIZE: usize>(
    opened: OpenedPrivateKey,
    key_type: KeyType,
    public_key_from_secret: impl FnOnce(&[u8; SECRET_SIZE]) -> [u8; PUBLIC_SIZE],
) -> Result<CheckedKeyPair<SECRET_SIZE, PUBLIC_SIZE>, CryptoError> {
    if opened.type_name != key_type.type_name() {
        return Err(CryptoError::UnsupportedKeyType {
            type_name: opened.type_name,
        });
    }

    let malformed = || CryptoError::InvalidFormat(FormatDefect::MalformedPrivateKey);
    let public: Box<[u8; PUBLIC_SIZE]> = opened
        .public_material
        .into_boxed_slice()
        .try_into()
        .map_err(|_| malformed())?;
    if opened.secret_material.len() != SECRET_SIZE {
        return Err(malformed());
    }

    let mut secret = Zeroizing::new([0u8; SECRET_SIZE]);
    secret.copy_from_slice(&opened.secret_material);
    if public_key_from_secret(&secret) != *public {
        return Err(malformed());
    }

    Ok(CheckedKeyPair { secret, public })
}

/// Validates the structural shape of a `private.key` file and returns the key
/// type it names. Does not attempt to decrypt or derive any keys. Used by
/// [`crate::validate_private_key_file`] and [`crate::probe_private_key_type`],
/// and re-exported via `fuzz_exports` for the fuzz harness.
///
/// Checks, in order (the first three are made by
/// `PrivateKeyHeader::from_file_bytes`, which the unlock also starts with):
/// - the file does not open with `fcr1`, the start of every recipient
///   string; one that does is a `public.key`, refused as
///   [`FormatDefect::WrongKeyFileType`] (`FORMAT.md` §8);
/// - file is large enough to hold the 90-byte cleartext fixed header;
/// - the fixed header parses: magic, kind, version, `key_flags == 0`, and the
///   structural ranges of the length fields and of the KDF parameters;
/// - the file's total length matches
///   `90 + type_name_len + public_len + ext_len + wrapped_secret_len`,
///   the check the unlock also makes before it reads the type name, after
///   the local caps it applies and this validator does not;
/// - `type_name` satisfies the `FORMAT.md` §3.3 grammar and names a
///   [`KeyType`]; another valid name rejects as
///   [`CryptoError::UnsupportedKeyType`];
/// - `public_len` equals the public-key size of that type (32 for
///   `x25519`, 1,216 for `x25519-mlkem768`);
/// - `wrapped_secret_len` equals the wrapped-secret size of that type
///   (a 32-byte secret + 16-byte AEAD tag = 48 for both, `FORMAT.md` §8).
///
/// Does NOT validate `ext_bytes` TLV canonicity. TLV canonicity runs
/// only after AEAD-AAD authentication, which structural validation by
/// definition does not perform.
pub fn validate_private_key_shape(data: &[u8]) -> Result<KeyType, CryptoError> {
    use crate::key::private::{
        PRIVATE_KEY_HEADER_FIXED_SIZE, PrivateKeyHeader, check_total_file_size,
    };

    let header = PrivateKeyHeader::from_file_bytes(data)?;
    check_total_file_size(data.len(), &header)?;

    let type_name_start = PRIVATE_KEY_HEADER_FIXED_SIZE;
    let type_name_end = type_name_start + header.type_name_len as usize;
    let type_name = std::str::from_utf8(&data[type_name_start..type_name_end])
        .map_err(|_| CryptoError::InvalidFormat(FormatDefect::MalformedTypeName))?;
    // Same order as `open_private_key`: grammar first, so a name that
    // violates the §3.3 grammar is malformed, not merely unsupported.
    crate::recipient::name::validate_type_name_grammar(type_name)?;
    let Some(key_type) = KeyType::from_type_name(type_name) else {
        return Err(CryptoError::UnsupportedKeyType {
            type_name: type_name.to_owned(),
        });
    };

    if header.public_len as usize != key_type.public_key_size() {
        return Err(CryptoError::InvalidFormat(
            FormatDefect::MalformedPrivateKey,
        ));
    }

    // The unlock also refuses any other length, after decryption; checking it
    // here keeps this validator's verdict aligned with what can unlock.
    if header.wrapped_secret_len as usize != key_type.wrapped_secret_len() {
        return Err(CryptoError::InvalidFormat(
            FormatDefect::MalformedPrivateKey,
        ));
    }

    Ok(key_type)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::kdf::KdfParams;
    use crate::key::private::seal_private_key;

    fn sealed(type_name: &str, public_len: usize) -> Vec<u8> {
        seal_private_key(
            &[7u8; 32],
            type_name,
            &vec![9u8; public_len],
            &[],
            &Passphrase::new("passphrase"),
            &KdfParams::test_fast_default(),
        )
        .unwrap()
    }

    /// The shape check returns the key type the file names and takes the
    /// public-key size from it, so each type's size under the other type's
    /// name is malformed.
    #[test]
    fn shape_check_uses_the_sizes_of_the_named_key_type() {
        let types = [KeyType::X25519, KeyType::X25519MlKem768];
        for key_type in types {
            let named = validate_private_key_shape(&sealed(
                key_type.type_name(),
                key_type.public_key_size(),
            ))
            .unwrap();
            assert_eq!(named, key_type);
        }

        for (named, sized) in [(types[0], types[1]), (types[1], types[0])] {
            match validate_private_key_shape(&sealed(named.type_name(), sized.public_key_size())) {
                Err(CryptoError::InvalidFormat(FormatDefect::MalformedPrivateKey)) => {}
                other => panic!("{named:?} with {sized:?} public size: got {other:?}"),
            }
        }
    }
}
