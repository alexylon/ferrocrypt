//! XChaCha20-Poly1305 single-shot seal/open helpers.
//!
//! Used to wrap the per-file `file_key` inside every native recipient body and
//! to seal secret key material in `private.key`. AEAD
//! nonce sizes for the wrap step live here too so the nonce shape and
//! the AEAD primitive share a single source of truth.

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit as AeadKeyInit, Payload},
};
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::crypto::keys::{ENCRYPTION_KEY_SIZE, FILE_KEY_SIZE, FileKey, random_bytes};

/// XChaCha20-Poly1305 nonce size for recipient bodies and `private.key`.
pub const WRAP_NONCE_SIZE: usize = 24;

/// Poly1305 authentication tag size in bytes.
pub const TAG_SIZE: usize = 16;

/// Size of an AEAD-wrapped 32-byte file key: 32-byte ciphertext +
/// 16-byte Poly1305 tag.
pub const WRAPPED_FILE_KEY_SIZE: usize = FILE_KEY_SIZE + TAG_SIZE;

/// Size of a file-key envelope, `wrap_nonce || wrapped_file_key`: the two
/// fields every native recipient body ends with (`FORMAT.md` §4).
pub const FILE_KEY_ENVELOPE_SIZE: usize = WRAP_NONCE_SIZE + WRAPPED_FILE_KEY_SIZE;

/// Seals a [`FileKey`] with XChaCha20-Poly1305 under a fresh random
/// `wrap_nonce`. Returns the envelope `wrap_nonce || wrapped_file_key`,
/// where `wrapped_file_key` is the ciphertext and its tag. AAD is empty;
/// the containing header MAC authenticates the recipient fields.
///
/// The nonce is drawn here, so every recipient entry gets its own, as
/// `FORMAT.md` §2.1 requires.
pub(crate) fn seal_file_key(
    wrap_key: &[u8; ENCRYPTION_KEY_SIZE],
    file_key: &FileKey,
) -> Result<[u8; FILE_KEY_ENVELOPE_SIZE], CryptoError> {
    let wrap_nonce = random_bytes::<WRAP_NONCE_SIZE>()?;
    let cipher = XChaCha20Poly1305::new(wrap_key.into());
    let nonce = XNonce::from(wrap_nonce);
    let wrapped_file_key = cipher
        .encrypt(&nonce, file_key.expose().as_ref())
        .map_err(|_| crate::error::internal_crypto_failure!("envelope seal failed"))?;
    if wrapped_file_key.len() != WRAPPED_FILE_KEY_SIZE {
        return Err(crate::error::internal_invariant!(
            "envelope ciphertext size mismatch"
        ));
    }

    let mut envelope = [0u8; FILE_KEY_ENVELOPE_SIZE];
    envelope[..WRAP_NONCE_SIZE].copy_from_slice(&wrap_nonce);
    envelope[WRAP_NONCE_SIZE..].copy_from_slice(&wrapped_file_key);

    Ok(envelope)
}

/// Opens a file-key envelope that [`seal_file_key`] produced. `on_fail` is
/// called on AEAD-tag mismatch so callers can route the failure to a
/// recipient-specific variant — typically
/// [`CryptoError::RecipientUnwrapFailed`] with the recipient's `type_name`,
/// per `FORMAT.md` §3.7.
pub(crate) fn open_file_key(
    wrap_key: &[u8; ENCRYPTION_KEY_SIZE],
    envelope: &[u8; FILE_KEY_ENVELOPE_SIZE],
    on_fail: impl FnOnce() -> CryptoError,
) -> Result<FileKey, CryptoError> {
    let mut wrap_nonce = [0u8; WRAP_NONCE_SIZE];
    wrap_nonce.copy_from_slice(&envelope[..WRAP_NONCE_SIZE]);

    let cipher = XChaCha20Poly1305::new(wrap_key.into());
    let nonce = XNonce::from(wrap_nonce);
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(&nonce, &envelope[WRAP_NONCE_SIZE..])
            .map_err(|_| on_fail())?,
    );
    let mut out = Zeroizing::new([0u8; FILE_KEY_SIZE]);
    if plaintext.len() != FILE_KEY_SIZE {
        return Err(crate::error::internal_invariant!(
            "unwrapped file key size mismatch"
        ));
    }
    out.copy_from_slice(&plaintext);
    Ok(FileKey::from_zeroizing(out))
}

/// XChaCha20-Poly1305 AEAD seal with caller-supplied AAD. Returns
/// `ciphertext || Poly1305_tag` as an owned `Vec<u8>`.
///
/// `aad` is bound by the AEAD construction — any tamper to either the
/// ciphertext or the AAD surfaces as a decrypt failure indistinguishable
/// from a wrong key, which is the right semantics for cleartext-bound
/// headers (e.g. `private.key` per `FORMAT.md` §8). Callers that do not
/// need AAD use [`seal_file_key`] instead.
pub(crate) fn seal_with_aad(
    wrap_key: &[u8; ENCRYPTION_KEY_SIZE],
    wrap_nonce: &[u8; WRAP_NONCE_SIZE],
    plaintext: &[u8],
    aad: &[u8],
    on_fail: impl FnOnce() -> CryptoError,
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(wrap_key.into());
    let nonce = XNonce::from(*wrap_nonce);
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| on_fail())
}

/// XChaCha20-Poly1305 AEAD open with caller-supplied AAD. `on_fail` is
/// invoked on tag mismatch so the caller can route to the appropriate
/// typed error (wrong-passphrase, tampered-AAD, wrong-recipient, …).
///
/// Wraps the returned plaintext in [`Zeroizing`] immediately after successful
/// decryption so the owned allocation is wiped on drop.
pub(crate) fn open_with_aad(
    wrap_key: &[u8; ENCRYPTION_KEY_SIZE],
    wrap_nonce: &[u8; WRAP_NONCE_SIZE],
    ciphertext: &[u8],
    aad: &[u8],
    on_fail: impl FnOnce() -> CryptoError,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(wrap_key.into());
    let nonce = XNonce::from(*wrap_nonce);
    Ok(Zeroizing::new(
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| on_fail())?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const WRAP_KEY: [u8; ENCRYPTION_KEY_SIZE] = [0x42u8; ENCRYPTION_KEY_SIZE];

    fn file_key() -> FileKey {
        FileKey::from_bytes_for_tests([0x11u8; FILE_KEY_SIZE])
    }

    /// Pins the on-wire widths (`FORMAT.md` §4): a 48-byte wrapped file key
    /// (32-byte ciphertext plus 16-byte Poly1305 tag) after a 24-byte nonce.
    #[test]
    fn envelope_sizes_are_pinned() {
        assert_eq!(WRAPPED_FILE_KEY_SIZE, 48);
        assert_eq!(FILE_KEY_ENVELOPE_SIZE, 72);
    }

    #[test]
    fn seal_open_round_trip() {
        let envelope = seal_file_key(&WRAP_KEY, &file_key()).unwrap();
        let opened =
            open_file_key(&WRAP_KEY, &envelope, || CryptoError::KeyFileUnlockFailed).unwrap();
        assert_eq!(opened.expose(), file_key().expose());
    }

    /// Every seal draws its own nonce (`FORMAT.md` §2.1), so sealing one
    /// key twice under one wrap key gives two different envelopes.
    #[test]
    fn every_seal_draws_a_fresh_nonce() {
        let first = seal_file_key(&WRAP_KEY, &file_key()).unwrap();
        let second = seal_file_key(&WRAP_KEY, &file_key()).unwrap();
        assert_ne!(first[..WRAP_NONCE_SIZE], second[..WRAP_NONCE_SIZE]);
    }

    /// A flipped nonce, ciphertext, or tag byte must surface the
    /// caller-supplied `on_fail` error, never a successful unwrap.
    #[test]
    fn open_rejects_tampered_inputs() {
        let envelope = seal_file_key(&WRAP_KEY, &file_key()).unwrap();

        for index in [0, WRAP_NONCE_SIZE, FILE_KEY_ENVELOPE_SIZE - 1] {
            let mut tampered = envelope;
            tampered[index] ^= 0x01;
            match open_file_key(&WRAP_KEY, &tampered, || CryptoError::KeyFileUnlockFailed) {
                Err(CryptoError::KeyFileUnlockFailed) => {}
                other => panic!("expected KeyFileUnlockFailed for byte {index}, got {other:?}"),
            }
        }
    }

    /// AAD is bound by the construction: the sealed bytes open only
    /// under the identical AAD.
    #[test]
    fn aad_round_trip_and_tamper() {
        let wrap_key = WRAP_KEY;
        let wrap_nonce = [0x24u8; WRAP_NONCE_SIZE];
        let sealed = seal_with_aad(&wrap_key, &wrap_nonce, b"secret", b"aad-bytes", || {
            CryptoError::KeyFileUnlockFailed
        })
        .unwrap();
        let opened = open_with_aad(&wrap_key, &wrap_nonce, &sealed, b"aad-bytes", || {
            CryptoError::KeyFileUnlockFailed
        })
        .unwrap();
        assert_eq!(opened.as_slice(), b"secret");

        match open_with_aad(&wrap_key, &wrap_nonce, &sealed, b"AAD-bytes", || {
            CryptoError::KeyFileUnlockFailed
        }) {
            Err(CryptoError::KeyFileUnlockFailed) => {}
            other => panic!("expected KeyFileUnlockFailed on AAD tamper, got {other:?}"),
        }
    }
}
