//! The `FORMAT.md` §8 checks every native key type shares on an unlocked
//! `private.key` ([`check_opened_key_pair`]), and the value they produce
//! ([`CheckedKeyPair`]). Its fields are private to this module, so the
//! checks are the only code that can create one.

use zeroize::Zeroizing;

use crate::CryptoError;
use crate::error::FormatDefect;
use crate::key::KeyType;
use crate::key::private::OpenedPrivateKey;

/// Both halves of an unlocked `private.key` that [`check_opened_key_pair`]
/// has checked against each other. Only that function creates one, so a
/// holder can rely on `public` being the key `secret` yields. `public` is
/// boxed so that [`OpenedKeyFile`](super::OpenedKeyFile) stays small for
/// every key type.
pub(crate) struct CheckedKeyPair<const SECRET_SIZE: usize, const PUBLIC_SIZE: usize> {
    secret: Zeroizing<[u8; SECRET_SIZE]>,
    public: Box<[u8; PUBLIC_SIZE]>,
}

impl<const SECRET_SIZE: usize, const PUBLIC_SIZE: usize> CheckedKeyPair<SECRET_SIZE, PUBLIC_SIZE> {
    /// Both halves, to build the unlocked key of the pair's type from.
    pub(crate) fn into_parts(self) -> (Zeroizing<[u8; SECRET_SIZE]>, Box<[u8; PUBLIC_SIZE]>) {
        (self.secret, self.public)
    }

    /// The public half alone; the secret is wiped as it drops here.
    pub(crate) fn into_public(self) -> Box<[u8; PUBLIC_SIZE]> {
        self.public
    }

    /// The secret half, for the test-corpus generators, which seal the
    /// halves again in other shapes.
    #[cfg(test)]
    pub(crate) fn secret(&self) -> &[u8; SECRET_SIZE] {
        &self.secret
    }

    /// The public half, for the same test code.
    #[cfg(test)]
    pub(crate) fn public(&self) -> &[u8; PUBLIC_SIZE] {
        &self.public
    }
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
