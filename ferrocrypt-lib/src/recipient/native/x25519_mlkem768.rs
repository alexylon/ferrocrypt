//! `x25519-mlkem768` hybrid post-quantum public-key recipient
//! (`FORMAT.md` §4.3).
//!
//! The key encapsulation is X-Wing (`FORMAT.md` §2.5): ML-KEM-768 and X25519
//! combined through SHA3-256. A wrapped `file_key` stays secret while either
//! of the two algorithms holds, so an attacker who records the file today and
//! has a quantum computer later still cannot read it.
//!
//! Wrapping pipeline:
//!
//! ```text
//! randomness          = 64 random bytes
//! (ciphertext, shared) = X-Wing.EncapsulateDerand(recipient_public_key_bytes, randomness)
//! wrap_key            = HKDF-SHA3-256(salt = ciphertext || recipient_public_key_bytes,
//!                                     ikm  = shared,
//!                                     info = "ferrocrypt/v1/recipient/x25519-mlkem768/wrap")
//! body                = ciphertext(1120) || wrap_nonce(24) || wrapped_file_key(48)
//! ```
//!
//! `wrapped_file_key` is XChaCha20-Poly1305 with empty AAD; the recipient
//! body and its containing recipient entry are authenticated by the outer
//! header MAC (`FORMAT.md` §3.6).
//!
//! ## Mixing rule
//!
//! `x25519-mlkem768` belongs to the post-quantum compatibility class: several
//! `x25519-mlkem768` entries may share a file, but no `x25519` entry may join
//! them, because the classical slot would hand the `file_key` to an attacker
//! who can break X25519.
//!
//! ## X25519 half
//!
//! The last 32 bytes of the ciphertext and of the public key are X25519
//! public values, held to the `FORMAT.md` §2.4 rules of the `x25519`
//! recipient: an all-zero or non-canonical value is refused, and so is an
//! all-zero X25519 shared secret. On the decrypt side the refusal is
//! **file-fatal**, as for `x25519`: every decryptor computes the same all-zero
//! value, so [`unwrap`] reports `InvalidFormat(MalformedRecipientEntry)` and
//! the [`X25519MlKem768Credential`] adapter propagates it rather than
//! collapsing it to the slot-skip channel reserved for AEAD failures.

use x_wing::{
    DecapsulationKey, DecapsulationKeyRejectNonContrib, Decapsulator, EncapsulationKey, KeyExport,
    KeyInit, TryDecapsulate,
};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::crypto::aead::{
    TAG_SIZE, WRAP_NONCE_SIZE, WRAPPED_FILE_KEY_SIZE, open_file_key, seal_file_key,
};
use crate::crypto::hkdf::hkdf_expand_sha3_256;
use crate::crypto::keys::{FileKey, random_bytes, random_secret};
use crate::crypto::mac::ct_eq_32;
use crate::error::FormatDefect;
use crate::recipient::native::x25519;

/// Wire-format `type_name` for this recipient.
pub(crate) const TYPE_NAME: &str = "x25519-mlkem768";

/// X-Wing public-key (encapsulation key) length in bytes: the ML-KEM-768
/// encapsulation key (1,184) followed by an X25519 public value (32).
pub(crate) const PUBLIC_KEY_SIZE: usize = x_wing::ENCAPSULATION_KEY_SIZE;

/// X-Wing private-key length in bytes: the 32-byte seed both halves of the
/// key pair are expanded from.
pub(crate) const PRIVATE_KEY_SIZE: usize = x_wing::DECAPSULATION_KEY_SIZE;

/// X-Wing ciphertext length in bytes: the ML-KEM-768 ciphertext (1,088)
/// followed by an ephemeral X25519 public value (32).
pub(crate) const CIPHERTEXT_SIZE: usize = x_wing::CIPHERTEXT_SIZE;

/// Random bytes one X-Wing encapsulation consumes: 32 for ML-KEM-768, then
/// 32 for the ephemeral X25519 scalar.
const ENCAPSULATION_RANDOMNESS_SIZE: usize = x_wing::ENCAPSULATION_RANDOMNESS_SIZE;

/// Length in bytes of a native X-Wing `wrapped_secret` in a `private.key`:
/// the 32-byte seed and its 16-byte AEAD tag (`FORMAT.md` §8).
pub(crate) const WRAPPED_SECRET_LEN: usize = PRIVATE_KEY_SIZE + TAG_SIZE;

/// Recipient body length in bytes (`FORMAT.md` §4.3).
pub(crate) const BODY_LENGTH: usize = CIPHERTEXT_SIZE + WRAP_NONCE_SIZE + WRAPPED_FILE_KEY_SIZE;

/// HKDF-SHA3-256 `info` for the X-Wing-derived wrap key.
pub(crate) const HKDF_INFO_WRAP: &[u8] = b"ferrocrypt/v1/recipient/x25519-mlkem768/wrap";

pub(crate) const CIPHERTEXT_OFFSET: usize = 0;
const WRAP_NONCE_OFFSET: usize = CIPHERTEXT_OFFSET + CIPHERTEXT_SIZE;
const WRAPPED_FILE_KEY_OFFSET: usize = WRAP_NONCE_OFFSET + WRAP_NONCE_SIZE;

/// Returns the X25519 public value that ends an X-Wing public key or
/// ciphertext, or `None` for an input shorter than one.
fn x25519_part(bytes: &[u8]) -> Option<&[u8; x25519::PUBLIC_KEY_SIZE]> {
    bytes.last_chunk()
}

/// `true` when `value` breaks the `FORMAT.md` §2.4 rules for an X25519
/// public value: all zero, or not canonically encoded.
fn is_rejected_x25519_value(value: &[u8; x25519::PUBLIC_KEY_SIZE]) -> bool {
    x25519::is_zero_public_key(value) || !x25519::is_canonical_public_key_encoding(value)
}

/// Parses an X-Wing public key under the `FORMAT.md` §2.5 rules: the
/// ML-KEM-768 half passes the FIPS 203 §7.2 encapsulation-key check, and the
/// X25519 half is neither all zero nor non-canonical (`FORMAT.md` §2.4).
/// Returns `None` for a key that breaks either rule.
fn parse_public_key(bytes: &[u8; PUBLIC_KEY_SIZE]) -> Option<EncapsulationKey> {
    if is_rejected_x25519_value(x25519_part(bytes)?) {
        return None;
    }

    EncapsulationKey::try_from(bytes.as_slice()).ok()
}

/// `true` when `bytes` is an X-Wing public key every reader accepts (see
/// [`parse_public_key`]). Every public-key ingress and the recipient-string
/// writer call this, so a key that breaks these rules cannot become a
/// `PublicKey` value, a recipient string, or a fingerprint. A small-order
/// X25519 half passes them, as an `x25519` key does; [`wrap`] refuses it.
pub(crate) fn is_valid_public_key(bytes: &[u8; PUBLIC_KEY_SIZE]) -> bool {
    parse_public_key(bytes).is_some()
}

/// `FORMAT.md` §4.3 pre-cryptographic checks for a parsed `x25519-mlkem768`
/// body: an all-zero or non-canonical X25519 value at the end of the
/// ciphertext rejects the entry with no credential, KDF, or key
/// encapsulation. The exact 1,192-byte length is enforced by the caller via
/// the native registry. The ML-KEM-768 ciphertext has no invalid values, and
/// small-order X25519 values are not screened here; [`unwrap`] rejects them
/// through its all-zero shared-secret check.
///
/// Called from the §3.7 step 8 preflight and again from [`unwrap`], so the
/// rule holds even for a body that did not come through the preflight.
pub(crate) fn validate_body_preflight(body: &[u8]) -> Result<(), CryptoError> {
    let ephemeral = body
        .get(CIPHERTEXT_OFFSET..CIPHERTEXT_OFFSET + CIPHERTEXT_SIZE)
        .and_then(x25519_part)
        .ok_or(CryptoError::InvalidFormat(
            FormatDefect::MalformedRecipientEntry,
        ))?;
    if is_rejected_x25519_value(ephemeral) {
        return Err(CryptoError::InvalidFormat(
            FormatDefect::MalformedRecipientEntry,
        ));
    }

    Ok(())
}

/// Wraps `file_key` for an `x25519-mlkem768` recipient.
///
/// Rejects a recipient public key that breaks the `FORMAT.md` §2.5 rules
/// first (every `PublicKey` ingress already enforces them, so the check here
/// is the writer-side backstop for crate-internal callers). Then draws the
/// 64 bytes of X-Wing encapsulation randomness, rejects a recipient X25519
/// value that gives an all-zero X25519 shared secret with that randomness,
/// and encapsulates. Derives the wrap key via HKDF-SHA3-256 with a salt
/// binding the ciphertext and the recipient public key, then seals
/// `file_key` via XChaCha20-Poly1305 with empty AAD. Returns the canonical
/// 1,192-byte recipient body.
///
/// Both rejections surface as [`CryptoError::InvalidInput`] with the
/// "Invalid recipient public key" message, since either way this is an
/// encrypt-time user error (the caller-supplied recipient public key is
/// unusable).
pub(crate) fn wrap(
    file_key: &FileKey,
    recipient_public_key_bytes: &[u8; PUBLIC_KEY_SIZE],
) -> Result<[u8; BODY_LENGTH], CryptoError> {
    let invalid_key = || CryptoError::InvalidInput("Invalid recipient public key".to_string());
    let encapsulation_key = parse_public_key(recipient_public_key_bytes).ok_or_else(invalid_key)?;
    let recipient_x25519 = x25519_part(recipient_public_key_bytes).ok_or_else(invalid_key)?;

    // X-Wing takes the ephemeral X25519 scalar from the last 32 bytes of
    // its randomness. A small-order recipient value gives an all-zero
    // shared secret for every scalar, and X-Wing does not refuse one.
    let randomness = random_secret::<ENCAPSULATION_RANDOMNESS_SIZE>()?;
    let ephemeral_scalar = x25519_part(randomness.as_slice()).ok_or(
        crate::error::internal_invariant!("encapsulation randomness too short"),
    )?;
    let x25519_shared = StaticSecret::from(*ephemeral_scalar)
        .diffie_hellman(&X25519PublicKey::from(*recipient_x25519));
    if ct_eq_32(x25519_shared.as_bytes(), &[0u8; x25519::PUBLIC_KEY_SIZE]) {
        return Err(invalid_key());
    }

    let (ciphertext, shared) = encapsulation_key.encapsulate_deterministic((&*randomness).into());
    let shared = Zeroizing::new(shared);
    let ciphertext: &[u8; CIPHERTEXT_SIZE] = ciphertext.as_ref();
    let wrap_key = derive_wrap_key(ciphertext, recipient_public_key_bytes, &shared)?;
    let wrap_nonce = random_bytes::<WRAP_NONCE_SIZE>()?;
    let wrapped_file_key = seal_file_key(&wrap_key, &wrap_nonce, file_key)?;

    let mut body = [0u8; BODY_LENGTH];
    body[CIPHERTEXT_OFFSET..CIPHERTEXT_OFFSET + CIPHERTEXT_SIZE].copy_from_slice(ciphertext);
    body[WRAP_NONCE_OFFSET..WRAP_NONCE_OFFSET + WRAP_NONCE_SIZE].copy_from_slice(&wrap_nonce);
    body[WRAPPED_FILE_KEY_OFFSET..].copy_from_slice(&wrapped_file_key);

    Ok(body)
}

/// An `x25519-mlkem768` private key ready for the slot loop: the X-Wing
/// decapsulation key, which wipes the seed it holds on drop, and the public
/// key the seed yields, computed once rather than once per recipient slot.
/// The `x-wing` crate keeps only the seed, so each decapsulation expands it
/// again into the ML-KEM-768 and X25519 secret keys.
pub(crate) struct UnlockedPrivateKey {
    decapsulation_key: DecapsulationKeyRejectNonContrib,
    public_key: [u8; PUBLIC_KEY_SIZE],
}

impl UnlockedPrivateKey {
    /// Expands `seed`, which is wiped when this call drops it.
    pub(crate) fn from_seed(seed: Zeroizing<[u8; PRIVATE_KEY_SIZE]>) -> Self {
        let decapsulation_key = DecapsulationKeyRejectNonContrib::new((&*seed).into());
        let public_key = decapsulation_key.encapsulation_key().to_bytes().into();

        Self {
            decapsulation_key,
            public_key,
        }
    }
}

/// Opens an `x25519-mlkem768` recipient body and recovers a candidate
/// `file_key` using the recipient's unlocked private key.
///
/// Two failure classes, deliberately distinguished:
///
/// - **Structural malformation:** an all-zero or non-canonical X25519 value
///   in the ciphertext, or an all-zero X25519 shared secret, per
///   `FORMAT.md` §2.4 / §4.3 — surfaces as
///   `CryptoError::InvalidFormat(FormatDefect::MalformedRecipientEntry)`.
///   Credential-independent: any decryptor would observe the same all-zero
///   value, so the spec mandates file-fatal rejection. The
///   [`X25519MlKem768Credential`] adapter propagates this error rather than
///   collapsing it to `Ok(None)`.
/// - **AEAD authentication failure:** wrong recipient private key or
///   tampered body — both surface as [`CryptoError::RecipientUnwrapFailed`]
///   with `type_name = "x25519-mlkem768"`. ML-KEM decapsulation never fails:
///   a wrong key or a modified ciphertext yields an unrelated shared secret,
///   which the AEAD then refuses. Credential-dependent (a different key
///   holder might still unwrap a sibling slot), so the adapter collapses
///   these into the slot-skip channel.
///
/// Per `FORMAT.md` §3.7 the candidate `file_key` is not considered final
/// until the header MAC also verifies.
pub(crate) fn unwrap(
    body: &[u8; BODY_LENGTH],
    private_key: &UnlockedPrivateKey,
) -> Result<FileKey, CryptoError> {
    // Repeated here so the X25519 rule holds for any caller, not only for
    // bodies that reached this function through the §3.7 preflight.
    validate_body_preflight(body)?;

    let mut ciphertext = [0u8; CIPHERTEXT_SIZE];
    ciphertext.copy_from_slice(&body[CIPHERTEXT_OFFSET..CIPHERTEXT_OFFSET + CIPHERTEXT_SIZE]);

    let mut wrap_nonce = [0u8; WRAP_NONCE_SIZE];
    wrap_nonce.copy_from_slice(&body[WRAP_NONCE_OFFSET..WRAP_NONCE_OFFSET + WRAP_NONCE_SIZE]);

    let mut wrapped_file_key = [0u8; WRAPPED_FILE_KEY_SIZE];
    wrapped_file_key.copy_from_slice(&body[WRAPPED_FILE_KEY_OFFSET..]);

    // The only refusal is an all-zero X25519 shared secret.
    let shared = private_key
        .decapsulation_key
        .try_decapsulate((&ciphertext).into())
        .map_err(|_| CryptoError::InvalidFormat(FormatDefect::MalformedRecipientEntry))?;
    let shared = Zeroizing::new(shared);
    let wrap_key = derive_wrap_key(&ciphertext, &private_key.public_key, &shared)?;
    open_file_key(&wrap_key, &wrap_nonce, &wrapped_file_key, || {
        CryptoError::RecipientUnwrapFailed {
            type_name: TYPE_NAME.to_string(),
        }
    })
}

/// Derives the X-Wing wrap key. Salt binds the ciphertext and the recipient
/// public key, as the `x25519` salt binds both public values.
fn derive_wrap_key(
    ciphertext: &[u8; CIPHERTEXT_SIZE],
    recipient_public_key_bytes: &[u8; PUBLIC_KEY_SIZE],
    shared_secret: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut salt = [0u8; CIPHERTEXT_SIZE + PUBLIC_KEY_SIZE];
    salt[..CIPHERTEXT_SIZE].copy_from_slice(ciphertext);
    salt[CIPHERTEXT_SIZE..].copy_from_slice(recipient_public_key_bytes);
    hkdf_expand_sha3_256(Some(&salt), shared_secret, HKDF_INFO_WRAP)
}

// ─── Protocol-trait impls ──────────────────────────────────────────────────

/// Encrypt-side handle for the `x25519-mlkem768` recipient: borrows a
/// 1,216-byte recipient public key.
pub(crate) struct X25519MlKem768Recipient<'a> {
    pub recipient_public_key_bytes: &'a [u8; PUBLIC_KEY_SIZE],
}

impl<'a> crate::protocol::RecipientScheme for X25519MlKem768Recipient<'a> {
    const TYPE_NAME: &'static str = TYPE_NAME;
    // Read from the native registry, as `X25519Recipient` does.
    const MIXING_RULE: crate::recipient::policy::NativeMixingRule =
        crate::recipient::policy::NativeRecipientType::X25519MlKem768.mixing_rule();

    fn validate_for_write(&self) -> Result<(), CryptoError> {
        // No caller-supplied KDF parameters; the recipient key's §2.5
        // rules are enforced by every `PublicKey` constructor and
        // re-checked inside `wrap`.
        Ok(())
    }

    fn wrap_file_key(
        &self,
        file_key: &FileKey,
        // One X-Wing encapsulation + one HKDF + one AEAD: well under a
        // millisecond, so no progress event (per the
        // `RecipientScheme::wrap_file_key` contract).
        _on_event: &dyn Fn(&crate::ProgressEvent),
    ) -> Result<crate::recipient::entry::RecipientBody, CryptoError> {
        let bytes = wrap(file_key, self.recipient_public_key_bytes)?;
        Ok(crate::recipient::entry::RecipientBody {
            type_name: TYPE_NAME,
            bytes: bytes.to_vec(),
        })
    }
}

/// Decrypt-side handle for the `x25519-mlkem768` recipient. Owns the
/// unlocked private key, whose seed is wiped on drop.
pub(crate) struct X25519MlKem768Credential {
    pub private_key: UnlockedPrivateKey,
}

impl crate::protocol::DecryptionCredential for X25519MlKem768Credential {
    const TYPE_NAME: &'static str = TYPE_NAME;
    const EXPECTED_MODE: crate::UnauthenticatedRecipientMode =
        crate::UnauthenticatedRecipientMode::PublicKey;

    fn unwrap_file_key(
        &self,
        body: &[u8],
        // One X-Wing decapsulation + one HKDF + one AEAD: well under a
        // millisecond. The expensive `private.key` Argon2id step ran before
        // the slot loop.
        _on_event: &dyn Fn(&crate::ProgressEvent),
    ) -> Result<Option<FileKey>, CryptoError> {
        let body_array: &[u8; BODY_LENGTH] = body
            .try_into()
            .map_err(|_| CryptoError::InvalidFormat(FormatDefect::MalformedRecipientEntry))?;
        // Same split as `X25519Credential`: an AEAD failure is
        // credential-dependent and skips the slot; a structural defect
        // rejects the file.
        match unwrap(body_array, &self.private_key) {
            Ok(file_key) => Ok(Some(file_key)),
            Err(CryptoError::RecipientUnwrapFailed { .. }) => Ok(None),
            Err(other) => Err(other),
        }
    }
}

// ─── Key-pair generation ───────────────────────────────────────────────────

/// Computes the X-Wing public key a 32-byte seed expands to.
pub(crate) fn public_key_from_seed(seed: &[u8; PRIVATE_KEY_SIZE]) -> [u8; PUBLIC_KEY_SIZE] {
    DecapsulationKey::new(seed.into())
        .encapsulation_key()
        .to_bytes()
        .into()
}

/// Generates a fresh X-Wing key pair from a 32-byte seed drawn from the OS
/// CSPRNG. Returns `(secret_material, public_material)`: the seed, held in
/// `Zeroizing` so it's wiped when the caller drops it, and the 1,216-byte
/// public key. Returns [`CryptoError::InternalCryptoFailure`] on the rare
/// event the OS CSPRNG read fails.
pub(crate) fn generate_keypair()
-> Result<(Zeroizing<[u8; PRIVATE_KEY_SIZE]>, [u8; PUBLIC_KEY_SIZE]), CryptoError> {
    let seed = random_secret::<PRIVATE_KEY_SIZE>()?;
    let public = public_key_from_seed(&seed);
    Ok((seed, public))
}

// ─── private.key reader (X-Wing-specific checks) ───────────────────────────

/// Both halves of an unlocked `x25519-mlkem768` `private.key`.
///
/// `public` is the file's own authenticated `public_material`, which the
/// unlock has already checked against the public key the seed expands to
/// (`FORMAT.md` §8).
pub(crate) struct OpenedX25519MlKem768KeyFile {
    pub secret: Zeroizing<[u8; PRIVATE_KEY_SIZE]>,
    pub public: Box<[u8; PUBLIC_KEY_SIZE]>,
}

/// Applies the `FORMAT.md` §8 native `x25519-mlkem768` rules to an unlocked
/// `private.key`: the type name, a 1,216-byte `public_material`, a 32-byte
/// `secret_material`, and a stored public key equal to the one the seed
/// expands to.
///
/// # Errors
///
/// - [`CryptoError::UnsupportedKeyType`] when the key is of another type.
/// - [`FormatDefect::MalformedPrivateKey`] for a wrong length of either
///   half, or a stored public key the seed does not expand to.
pub(crate) fn check_opened_private_key(
    opened: crate::key::private::OpenedPrivateKey,
) -> Result<OpenedX25519MlKem768KeyFile, CryptoError> {
    if opened.type_name != TYPE_NAME {
        return Err(CryptoError::UnsupportedKeyType {
            type_name: opened.type_name,
        });
    }

    let public_material: Box<[u8; PUBLIC_KEY_SIZE]> = opened
        .public_material
        .into_boxed_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidFormat(FormatDefect::MalformedPrivateKey))?;

    if opened.secret_material.len() != PRIVATE_KEY_SIZE {
        return Err(CryptoError::InvalidFormat(
            FormatDefect::MalformedPrivateKey,
        ));
    }

    let mut secret = Zeroizing::new([0u8; PRIVATE_KEY_SIZE]);
    secret.copy_from_slice(&opened.secret_material);

    // A buggy or malicious writer can seal a seed with a public key it does
    // not expand to; AEAD authentication cannot tell.
    if public_key_from_seed(&secret) != *public_material {
        return Err(CryptoError::InvalidFormat(
            FormatDefect::MalformedPrivateKey,
        ));
    }

    Ok(OpenedX25519MlKem768KeyFile {
        secret,
        public: public_material,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::keys::FILE_KEY_SIZE;

    fn keypair() -> (Zeroizing<[u8; PRIVATE_KEY_SIZE]>, [u8; PUBLIC_KEY_SIZE]) {
        generate_keypair().unwrap()
    }

    fn malformed_entry(result: Result<impl std::fmt::Debug, CryptoError>, what: &str) {
        match result {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedRecipientEntry)) => {}
            other => panic!("expected MalformedRecipientEntry for {what}, got {other:?}"),
        }
    }

    /// An X25519 value of order 8 on Curve25519 (RFC 7748 §6.1 lists the
    /// small-order points; this one is canonical and not all zero).
    const SMALL_ORDER_X25519: [u8; 32] = [
        0xE0, 0xEB, 0x7A, 0x7C, 0x3B, 0x41, 0xB8, 0xAE, 0x16, 0x56, 0xE3, 0xFA, 0xF1, 0x9F, 0xC4,
        0x6A, 0xDA, 0x09, 0x8D, 0xEB, 0x9C, 0x32, 0xB1, 0xFD, 0x86, 0x62, 0x05, 0x16, 0x5F, 0x49,
        0xB8, 0x00,
    ];

    fn with_x25519_part<const N: usize>(mut bytes: [u8; N], value: &[u8; 32]) -> [u8; N] {
        bytes[N - 32..].copy_from_slice(value);
        bytes
    }

    #[test]
    fn round_trip() {
        let (secret, public) = keypair();
        let file_key = FileKey::from_bytes_for_tests([0x42u8; FILE_KEY_SIZE]);
        let body = wrap(&file_key, &public).unwrap();
        let recovered = unwrap(&body, &UnlockedPrivateKey::from_seed(secret)).unwrap();
        assert_eq!(recovered.expose(), file_key.expose());
    }

    #[test]
    fn wrong_private_key_fails_with_typed_error() {
        let (_, public) = keypair();
        let (other_secret, _) = keypair();
        let file_key = FileKey::from_bytes_for_tests([0x42u8; FILE_KEY_SIZE]);
        let body = wrap(&file_key, &public).unwrap();
        match unwrap(&body, &UnlockedPrivateKey::from_seed(other_secret)) {
            Err(CryptoError::RecipientUnwrapFailed { type_name }) => {
                assert_eq!(type_name, TYPE_NAME)
            }
            other => panic!("expected RecipientUnwrapFailed, got {other:?}"),
        }
    }

    /// A change to any byte of the body, in either half of the ciphertext,
    /// the nonce, or the wrapped key, fails the unwrap: ML-KEM yields an
    /// unrelated secret for a modified ciphertext, and the AEAD refuses it.
    #[test]
    fn tampering_with_any_field_fails_authentication() {
        let (secret, public) = keypair();
        let private_key = UnlockedPrivateKey::from_seed(secret);
        let file_key = FileKey::from_bytes_for_tests([0x24u8; FILE_KEY_SIZE]);
        let body = wrap(&file_key, &public).unwrap();
        for offset in [
            CIPHERTEXT_OFFSET,
            CIPHERTEXT_SIZE - x25519::PUBLIC_KEY_SIZE - 1,
            CIPHERTEXT_SIZE - x25519::PUBLIC_KEY_SIZE,
            WRAP_NONCE_OFFSET,
            WRAPPED_FILE_KEY_OFFSET,
            BODY_LENGTH - 1,
        ] {
            let mut tampered = body;
            tampered[offset] ^= 0x01;
            match unwrap(&tampered, &private_key) {
                Err(CryptoError::RecipientUnwrapFailed { .. }) => {}
                other => panic!("byte {offset}: expected RecipientUnwrapFailed, got {other:?}"),
            }
        }
    }

    #[test]
    fn credential_skips_a_slot_it_cannot_open() {
        use crate::protocol::DecryptionCredential;

        let (_, public) = keypair();
        let (other_secret, _) = keypair();
        let file_key = FileKey::from_bytes_for_tests([0x42u8; FILE_KEY_SIZE]);
        let body = wrap(&file_key, &public).unwrap();
        let credential = X25519MlKem768Credential {
            private_key: UnlockedPrivateKey::from_seed(other_secret),
        };
        assert!(
            credential
                .unwrap_file_key(&body, &|_| {})
                .unwrap()
                .is_none()
        );
    }

    /// The structural defects are file-fatal: the credential adapter
    /// propagates them instead of skipping the slot.
    #[test]
    fn credential_propagates_structural_defects() {
        use crate::protocol::DecryptionCredential;

        let (secret, public) = keypair();
        let file_key = FileKey::from_bytes_for_tests([0x42u8; FILE_KEY_SIZE]);
        let body = wrap(&file_key, &public).unwrap();
        let credential = X25519MlKem768Credential {
            private_key: UnlockedPrivateKey::from_seed(secret),
        };
        let mut small_order = body;
        small_order[CIPHERTEXT_SIZE - x25519::PUBLIC_KEY_SIZE..CIPHERTEXT_SIZE]
            .copy_from_slice(&SMALL_ORDER_X25519);
        malformed_entry(
            credential.unwrap_file_key(&small_order, &|_| {}),
            "a small-order ciphertext value",
        );
        malformed_entry(
            credential.unwrap_file_key(&body[1..], &|_| {}),
            "a short body",
        );
    }

    #[test]
    fn preflight_rejects_zero_and_non_canonical_ciphertext_values() {
        let (_, public) = keypair();
        let file_key = FileKey::from_bytes_for_tests([0x22u8; FILE_KEY_SIZE]);
        let valid = wrap(&file_key, &public).unwrap();
        validate_body_preflight(&valid).expect("a wrapped body must pass the preflight");

        let mut zero = valid;
        zero[CIPHERTEXT_SIZE - x25519::PUBLIC_KEY_SIZE..CIPHERTEXT_SIZE].fill(0);
        malformed_entry(validate_body_preflight(&zero), "an all-zero value");

        let mut alias = valid;
        alias[CIPHERTEXT_SIZE - 1] |= 0x80;
        malformed_entry(validate_body_preflight(&alias), "a non-canonical value");

        malformed_entry(
            validate_body_preflight(&valid[..CIPHERTEXT_SIZE - 1]),
            "a short body",
        );
    }

    /// A small-order value passes the preflight, which screens only the
    /// all-zero and non-canonical encodings; the unwrap then refuses its
    /// all-zero X25519 shared secret.
    #[test]
    fn unwrap_rejects_a_small_order_ciphertext_value() {
        let (secret, public) = keypair();
        let file_key = FileKey::from_bytes_for_tests([0x22u8; FILE_KEY_SIZE]);
        let mut body = wrap(&file_key, &public).unwrap();
        body[CIPHERTEXT_SIZE - x25519::PUBLIC_KEY_SIZE..CIPHERTEXT_SIZE]
            .copy_from_slice(&SMALL_ORDER_X25519);
        validate_body_preflight(&body).expect("the preflight does not screen small order");
        malformed_entry(
            unwrap(&body, &UnlockedPrivateKey::from_seed(secret)),
            "a small-order value",
        );
    }

    #[test]
    fn wrap_rejects_invalid_recipient_keys() {
        let (_, public) = keypair();
        let file_key = FileKey::from_bytes_for_tests([0x22u8; FILE_KEY_SIZE]);
        let zero_x25519 = with_x25519_part(public, &[0u8; 32]);
        let alias_x25519 = {
            let mut key = public;
            key[PUBLIC_KEY_SIZE - 1] |= 0x80;
            key
        };
        let small_order_x25519 = with_x25519_part(public, &SMALL_ORDER_X25519);
        // Coefficient 0xFFF is above the ML-KEM modulus 3329.
        let bad_mlkem = {
            let mut key = public;
            key[0] = 0xFF;
            key[1] |= 0x0F;
            key
        };
        for (what, key) in [
            ("all-zero X25519 half", zero_x25519),
            ("non-canonical X25519 half", alias_x25519),
            ("small-order X25519 half", small_order_x25519),
            ("ML-KEM coefficient above the modulus", bad_mlkem),
        ] {
            match wrap(&file_key, &key) {
                Err(CryptoError::InvalidInput(msg)) => {
                    assert_eq!(msg, "Invalid recipient public key", "{what}")
                }
                other => panic!("{what}: expected InvalidInput, got {other:?}"),
            }
        }
        // Small order is caught at the key agreement, not by the ingress
        // rules, which match the `x25519` recipient's.
        assert!(is_valid_public_key(&small_order_x25519));
        assert!(!is_valid_public_key(&zero_x25519));
        assert!(!is_valid_public_key(&alias_x25519));
        assert!(!is_valid_public_key(&bad_mlkem));
    }

    #[test]
    fn each_wrap_uses_fresh_randomness() {
        let (_, public) = keypair();
        let file_key = FileKey::from_bytes_for_tests([0x42u8; FILE_KEY_SIZE]);
        let first = wrap(&file_key, &public).unwrap();
        let second = wrap(&file_key, &public).unwrap();
        assert_ne!(first[..CIPHERTEXT_SIZE], second[..CIPHERTEXT_SIZE]);
        assert_ne!(
            first[WRAP_NONCE_OFFSET..WRAPPED_FILE_KEY_OFFSET],
            second[WRAP_NONCE_OFFSET..WRAPPED_FILE_KEY_OFFSET]
        );
    }

    #[test]
    fn body_field_offsets_are_correct() {
        // Wire-format regression: ciphertext(1120) || wrap_nonce(24) ||
        // wrapped_file_key(48), and the X-Wing sizes of `FORMAT.md` §2.5.
        assert_eq!(PUBLIC_KEY_SIZE, 1216);
        assert_eq!(PRIVATE_KEY_SIZE, 32);
        assert_eq!(CIPHERTEXT_SIZE, 1120);
        assert_eq!(CIPHERTEXT_OFFSET, 0);
        assert_eq!(WRAP_NONCE_OFFSET, 1120);
        assert_eq!(WRAPPED_FILE_KEY_OFFSET, 1144);
        assert_eq!(BODY_LENGTH, 1192);
        assert_eq!(WRAPPED_SECRET_LEN, 48);
        assert_eq!(TYPE_NAME, "x25519-mlkem768");
        assert_eq!(
            HKDF_INFO_WRAP,
            b"ferrocrypt/v1/recipient/x25519-mlkem768/wrap"
        );
    }

    /// The first draft-06 test vector (`draft-connolly-cfrg-xwing-kem-06`
    /// Appendix C, also the `x-wing` crate's): the seed expands to the
    /// published public key, and encapsulating with the published randomness
    /// gives the published ciphertext and shared secret, which decapsulation
    /// recovers. Long values are pinned by their SHA3-256 digests.
    #[test]
    fn x_wing_draft_06_test_vector() {
        use sha3::{Digest, Sha3_256};

        let hex = |text: &str| -> Vec<u8> {
            (0..text.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
                .collect()
        };
        let digest = |bytes: &[u8]| -> Vec<u8> { Sha3_256::digest(bytes).to_vec() };
        let seed: [u8; PRIVATE_KEY_SIZE] =
            hex("7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
                .try_into()
                .unwrap();
        let eseed: [u8; ENCAPSULATION_RANDOMNESS_SIZE] = hex(concat!(
            "3cb1eea988004b93103cfb0aeefd2a686e01fa4a58e8a3639ca8a1e3f9ae57e2",
            "35b8cc873c23dc62b8d260169afa2f75ab916a58d974918835d25e6a435085b2",
        ))
        .try_into()
        .unwrap();

        let public = public_key_from_seed(&seed);
        assert_eq!(
            digest(&public),
            hex("5121745904643ad9dfacca7869292c19a8a69533b53e60666b7db910b4ad6367")
        );
        assert!(is_valid_public_key(&public));

        let encapsulation_key = parse_public_key(&public).unwrap();
        let (ciphertext, shared) = encapsulation_key.encapsulate_deterministic((&eseed).into());
        assert_eq!(
            digest(ciphertext.as_ref()),
            hex("c0abd149f83f45324ac3a7ddc7606c71f257e5ea86113522834a0ee1bcb34e3e")
        );
        let expected_shared =
            hex("d2df0522128f09dd8e2c92b1e905c793d8f57a54c3da25861f10bf4ca613e384");
        assert_eq!(shared.as_slice(), expected_shared.as_slice());

        let decapsulated = DecapsulationKeyRejectNonContrib::from(seed)
            .try_decapsulate(&ciphertext)
            .unwrap();
        assert_eq!(decapsulated.as_slice(), expected_shared.as_slice());
    }

    fn opened(
        type_name: &str,
        secret: &[u8],
        public: &[u8],
    ) -> crate::key::private::OpenedPrivateKey {
        crate::key::private::OpenedPrivateKey {
            type_name: type_name.to_owned(),
            public_material: public.to_vec(),
            ext_bytes: Vec::new(),
            secret_material: Zeroizing::new(secret.to_vec()),
        }
    }

    #[test]
    fn check_opened_private_key_accepts_a_matching_pair() {
        let (secret, public) = keypair();
        let checked = check_opened_private_key(opened(TYPE_NAME, &*secret, &public)).unwrap();
        assert_eq!(*checked.secret, *secret);
        assert_eq!(*checked.public, public);
    }

    #[test]
    fn check_opened_private_key_rejects_a_mismatched_pair() {
        let (secret, _) = keypair();
        let (_, other_public) = keypair();
        let malformed =
            |result: Result<OpenedX25519MlKem768KeyFile, CryptoError>, what: &str| match result {
                Err(CryptoError::InvalidFormat(FormatDefect::MalformedPrivateKey)) => {}
                Err(other) => panic!("{what}: expected MalformedPrivateKey, got {other:?}"),
                Ok(_) => panic!("{what}: expected MalformedPrivateKey, got a key"),
            };
        malformed(
            check_opened_private_key(opened(TYPE_NAME, &*secret, &other_public)),
            "a public key the seed does not expand to",
        );
        malformed(
            check_opened_private_key(opened(TYPE_NAME, &*secret, &other_public[1..])),
            "a short public key",
        );
        malformed(
            check_opened_private_key(opened(TYPE_NAME, &secret[1..], &other_public)),
            "a short seed",
        );
        match check_opened_private_key(opened(x25519::TYPE_NAME, &*secret, &other_public)) {
            Err(CryptoError::UnsupportedKeyType { type_name }) => {
                assert_eq!(type_name, x25519::TYPE_NAME)
            }
            Err(other) => panic!("expected UnsupportedKeyType, got {other:?}"),
            Ok(_) => panic!("expected UnsupportedKeyType, got a key"),
        }
    }
}
