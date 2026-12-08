//! Public and private key file formats.
//!
//! Owns:
//!
//! - [`public`] — Bech32 recipient string encoding/decoding, HRP
//!   validation, internal SHA3-256 checksum, canonical lowercase
//!   enforcement, public recipient fingerprinting, `public.key` text
//!   validation, and the [`PublicKey`] wrapper that abstracts over the
//!   source of public-key material.
//! - [`private`] — `private.key` binary layout, header parsing (the
//!   `public.key` check of `FORMAT.md` §8 included), the `private.key`
//!   signature check, passphrase-wrapped secret encryption/decryption,
//!   private-key TLV validation after authentication, and the
//!   [`PrivateKey`] wrapper for the public-key decrypt path.
//! - [`files`] — filesystem-level key helpers: the canonical
//!   `public.key` / `private.key` default filenames and the read both
//!   private-key readers start with.
//! - [`limits`] — [`KeyReadLimits`], the caller-facing local caps on
//!   recipient-string length and `private.key` wrapped-secret length.
//!
//! It also defines [`KeyType`], the kind of a key pair, which both key-file
//! parsers dispatch through.
//!
//! [`PublicKey`]: crate::PublicKey
//! [`PrivateKey`]: crate::PrivateKey
//! [`KeyReadLimits`]: crate::KeyReadLimits

pub(crate) mod files;
pub(crate) mod limits;
pub(crate) mod private;
pub(crate) mod public;

use crate::recipient::native::{x25519, x25519_mlkem768};
use crate::recipient::policy::NativeRecipientType;

/// Kind of a key pair: the public-key recipient type its public key
/// encrypts to.
///
/// [`crate::KeyPairGenerator::key_type`] chooses the kind a new key pair
/// has, and [`crate::PublicKey::key_type`] reports the kind of an existing
/// public key. All recipients of one encrypted file must be of the same kind
/// (`FORMAT.md` §4.3, mixing policy).
///
/// This enum remains `Copy`: its variants are categorical and carry no data,
/// including any added in future releases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[non_exhaustive]
pub enum KeyType {
    /// Classical X25519 key pair, recipient type `x25519`
    /// (`FORMAT.md` §4.2). The default.
    #[default]
    X25519,
    /// Hybrid post-quantum key pair, recipient type `x25519-mlkem768`
    /// (`FORMAT.md` §4.3): X-Wing, which combines ML-KEM-768 with X25519.
    /// A file encrypted to it stays confidential while either algorithm
    /// holds, including against a future quantum computer. Its public key
    /// is 1,216 bytes, so its recipient string is about 2,000 characters
    /// long.
    X25519MlKem768,
}

impl KeyType {
    /// Looks up a recipient `type_name` among the key types. Both key-file
    /// parsers dispatch through this one table, so a key type is supported
    /// by both or by neither (`FORMAT.md` §11).
    pub(crate) fn from_type_name(name: &str) -> Option<Self> {
        match name {
            x25519::TYPE_NAME => Some(Self::X25519),
            x25519_mlkem768::TYPE_NAME => Some(Self::X25519MlKem768),
            _ => None,
        }
    }

    /// Key type whose public key encrypts to `native`, or `None` for a
    /// recipient type no key pair opens. The match names every native type,
    /// so a new one cannot be left out.
    pub(crate) const fn from_recipient_type(native: NativeRecipientType) -> Option<Self> {
        match native {
            NativeRecipientType::Argon2id => None,
            NativeRecipientType::X25519 => Some(Self::X25519),
            NativeRecipientType::X25519MlKem768 => Some(Self::X25519MlKem768),
        }
    }

    /// Native recipient type the public key encrypts to.
    pub(crate) const fn recipient_type(self) -> NativeRecipientType {
        match self {
            Self::X25519 => NativeRecipientType::X25519,
            Self::X25519MlKem768 => NativeRecipientType::X25519MlKem768,
        }
    }

    /// Wire-format `type_name` of the key pair.
    pub(crate) const fn type_name(self) -> &'static str {
        self.recipient_type().type_name()
    }

    /// Length of `public_material` in bytes (`FORMAT.md` §7, §8).
    pub(crate) const fn public_key_size(self) -> usize {
        match self {
            Self::X25519 => x25519::PUBLIC_KEY_SIZE,
            Self::X25519MlKem768 => x25519_mlkem768::PUBLIC_KEY_SIZE,
        }
    }

    /// Length of a `private.key` `wrapped_secret` in bytes (`FORMAT.md` §8).
    pub(crate) const fn wrapped_secret_len(self) -> usize {
        match self {
            Self::X25519 => x25519::WRAPPED_SECRET_LEN,
            Self::X25519MlKem768 => x25519_mlkem768::WRAPPED_SECRET_LEN,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every key type round-trips through its type name and its recipient
    /// type, names a public-key recipient, and the default stays the
    /// classical one.
    #[test]
    fn key_types_round_trip_through_their_type_names() {
        for key_type in [KeyType::X25519, KeyType::X25519MlKem768] {
            assert_eq!(
                KeyType::from_type_name(key_type.type_name()),
                Some(key_type)
            );
            assert_eq!(
                KeyType::from_recipient_type(key_type.recipient_type()),
                Some(key_type)
            );
            assert_eq!(
                key_type.recipient_type().recipient_mode(),
                crate::UnauthenticatedRecipientMode::PublicKey
            );
        }
        assert_eq!(KeyType::from_type_name("argon2id"), None);
        assert_eq!(
            KeyType::from_recipient_type(NativeRecipientType::Argon2id),
            None
        );
        assert_eq!(KeyType::default(), KeyType::X25519);
    }
}
