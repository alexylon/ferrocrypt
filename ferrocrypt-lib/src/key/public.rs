//! Public-key encoding (`FORMAT.md` §7).
//!
//! Recipient string Bech32 typed payload:
//!
//! ```text
//! data = public_key_version:u8 || type_name_len:u16 || key_material_len:u32
//!     || type_name:N           || key_material:M
//!     || checksum:16
//! ```
//!
//! `checksum = first 16 bytes of SHA3-256(`
//! `"ferrocrypt/v1/public-key/checksum" || public_key_version || type_name || 0x00 || key_material)`.
//!
//! Every recipient payload carries an explicit `public_key_version` byte at
//! offset 0. The current public-key encoding version is `0x01`; `0x00` is
//! reserved (a writer that forgets to set the version byte fails closed at
//! the reader).
//!
//! The recipient string itself is **strict Bech32 (BIP 173, not
//! Bech32m)** with HRP `"fcr"` and the lowercase data part. Mixed-case
//! input, Bech32m strings, and non-canonical 5-to-8 padding are
//! rejected by the decoder.
//!
//! ## Fingerprints
//!
//! `fingerprint = SHA3-256(type_name || 0x00 || key_material)`. The
//! domain separator `"ferrocrypt/v1/public-key/checksum"` is *not*
//! included in the fingerprint hash so the user-displayed identity is
//! independent of the checksum-domain string. This module renders only
//! the canonical form, 64 lowercase hex characters; the short and
//! `:`-grouped forms `FORMAT.md` §7.2 permits are a presentation-layer
//! choice this module does not implement.

use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32, Checksum, Hrp};
use sha3::{Digest, Sha3_256};

use crate::CryptoError;
use crate::error::{FormatDefect, UnsupportedVersion};
use crate::format::{
    KeypairSuite, KeypairVersionRejection, RECIPIENT_STRING_PREFIX, WRITER_KEYPAIR_SUITE,
    keypair_suite_from_public_key_version, keypair_suite_is_supported, read_u16_be, read_u32_be,
};
use crate::key::KeyType;
use crate::key::limits::KeyReadLimits;
use crate::recipient::native::{x25519, x25519_mlkem768};
use crate::recipient::{TYPE_NAME_MAX_LEN, validate_type_name_grammar};

/// Wire-version byte the current writer emits at offset 0 of every
/// `public.key` recipient payload. Derived from `WRITER_KEYPAIR_SUITE`
/// (crate-internal); mirrors [`crate::key::private::PRIVATE_KEY_VERSION`]
/// so a future suite bump flows through both writers in lockstep.
pub const PUBLIC_KEY_VERSION: u8 = WRITER_KEYPAIR_SUITE.public_key_version();

/// Public-key encoding version byte (`0x01`) for key-pair suite KPS-1.
/// Pinned to KPS-1 even when the current writer moves to another suite.
pub const PUBLIC_KEY_V1_VERSION: u8 = KeypairSuite::V1.public_key_version();

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Bech32 HRP for FerroCrypt recipient strings: [`RECIPIENT_STRING_PREFIX`]
/// without the separator that ends it.
pub(crate) const RECIPIENT_HRP: Hrp = Hrp::parse_unchecked(recipient_hrp_text());

/// The separator BIP 173 places between the human-readable part and the data
/// part of a Bech32 string.
const BECH32_SEPARATOR: u8 = b'1';

/// The text of [`RECIPIENT_HRP`], taken from [`RECIPIENT_STRING_PREFIX`] at
/// compile time so the two cannot drift apart: the build fails unless the
/// prefix ends with the Bech32 separator.
const fn recipient_hrp_text() -> &'static str {
    let Some((&separator, hrp)) = RECIPIENT_STRING_PREFIX.split_last() else {
        panic!("the recipient-string prefix is empty");
    };
    if separator != BECH32_SEPARATOR {
        panic!("the recipient-string prefix does not end with the Bech32 separator");
    }
    match core::str::from_utf8(hrp) {
        Ok(text) => text,
        Err(_) => panic!("the recipient-string prefix is not UTF-8"),
    }
}

/// Domain separator for the internal SHA3-256 recipient-payload
/// checksum. This prefix separates checksum inputs from other hash uses in
/// the format; it does not eliminate cryptographic collision probability.
pub(crate) const PUBLIC_KEY_CHECKSUM_DOMAIN: &[u8] = b"ferrocrypt/v1/public-key/checksum";

/// Truncated SHA3-256 checksum size in the typed payload, in bytes.
pub(crate) const PUBLIC_KEY_CHECKSUM_SIZE: usize = 16;

/// Total size of the typed-payload header (`public_key_version(1) ||
/// type_name_len(2) || key_material_len(4)`), in bytes.
pub(crate) const PAYLOAD_HEADER_SIZE: usize = 1 + size_of::<u16>() + size_of::<u32>();

pub(crate) const PAYLOAD_VERSION_OFFSET: usize = 0;
pub(crate) const PAYLOAD_TYPE_NAME_LEN_OFFSET: usize = PAYLOAD_VERSION_OFFSET + 1;
pub(crate) const PAYLOAD_KEY_MATERIAL_LEN_OFFSET: usize =
    PAYLOAD_TYPE_NAME_LEN_OFFSET + size_of::<u16>();
const _: () = assert!(PAYLOAD_KEY_MATERIAL_LEN_OFFSET + size_of::<u32>() == PAYLOAD_HEADER_SIZE);

/// Spec maximum for the recipient string length in ASCII characters
/// (`FORMAT.md` §7.1). [`KEY_MATERIAL_LEN_MAX`] derives from this
/// ceiling so the worst-case payload still encodes within it.
pub(crate) const RECIPIENT_STRING_LEN_MAX: usize = 20_000;

/// File-read cap for `public.key`: [`RECIPIENT_STRING_LEN_MAX`] ASCII
/// chars plus one optional trailing `LF`. Anything larger cannot
/// be a valid `public.key` file, so the reader rejects before allocating
/// a multi-gigabyte buffer for adversarial input.
pub(crate) const PUBLIC_KEY_FILE_READ_CAP_BYTES: usize = RECIPIENT_STRING_LEN_MAX + 1;

/// Recommended local cap on recipient-string length for untrusted
/// input, surfaced to callers as
/// [`KeyReadLimits::RECIPIENT_STRING_CHARS_DEFAULT`]. X25519 produces
/// 108 ASCII chars and `x25519-mlkem768` 2,017; 4 KiB leaves headroom for
/// future native key types without forcing every caller to raise the cap.
pub const RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT: usize = 4_096;

/// Characters of the Bech32 checksum that ends every recipient string
/// (BIP 173).
const BECH32_CHECKSUM_CHARS: usize = 6;

/// Characters of a recipient string outside its data: the `fcr1` prefix and
/// the checksum.
const RECIPIENT_STRING_OVERHEAD_CHARS: usize =
    RECIPIENT_STRING_PREFIX.len() + BECH32_CHECKSUM_CHARS;

/// Structural maximum for `key_material_len` in the typed payload.
/// Derived from [`RECIPIENT_STRING_LEN_MAX`] so a max-length type_name
/// (255 bytes) plus the largest legal `key_material` still encodes
/// within the spec's 20,000-char ceiling. Shorter type_names leave
/// proportionally more headroom; the decoder accepts any
/// `key_material_len` up to this structural cap regardless of the
/// particular type_name length in the payload.
pub(crate) const KEY_MATERIAL_LEN_MAX: u32 = max_key_material_len();

const fn max_key_material_len() -> u32 {
    // Each Bech32 data char encodes 5 bits.
    let data_chars = RECIPIENT_STRING_LEN_MAX - RECIPIENT_STRING_OVERHEAD_CHARS;
    let max_data_bytes = data_chars * 5 / 8;
    let max_payload =
        max_data_bytes - PAYLOAD_HEADER_SIZE - PUBLIC_KEY_CHECKSUM_SIZE - TYPE_NAME_MAX_LEN;
    max_payload as u32
}

/// BIP 173 Bech32 with the spec's lifted code-length cap. The crate's
/// built-in [`bech32::Bech32`] type fixes `CODE_LENGTH = 1023`, below
/// the spec's 20,000-char ceiling and below the largest payload that
/// [`KEY_MATERIAL_LEN_MAX`] permits. All other [`Checksum`] constants are
/// forwarded from `bech32::Bech32`, so the on-wire checksum polynomial is
/// byte-identical to BIP 173; only the length tolerance differs.
#[derive(Copy, Clone, PartialEq, Eq)]
enum Bech32V1 {}

impl Checksum for Bech32V1 {
    type MidstateRepr = <Bech32 as Checksum>::MidstateRepr;
    const CHECKSUM_LENGTH: usize = <Bech32 as Checksum>::CHECKSUM_LENGTH;
    const CODE_LENGTH: usize = RECIPIENT_STRING_LEN_MAX;
    const GENERATOR_SH: [Self::MidstateRepr; 5] = <Bech32 as Checksum>::GENERATOR_SH;
    const TARGET_RESIDUE: Self::MidstateRepr = <Bech32 as Checksum>::TARGET_RESIDUE;
}

/// Decoded payload of a recipient string. Owned values so the caller
/// can route them independently of the input string's lifetime.
///
/// The `keypair_suite` field carries the **logical compatibility class**
/// recovered from the wire-version byte. Both `public.key` and
/// `private.key` parsers translate their on-disk version byte into a
/// [`KeypairSuite`] before any support decision; a release must reject a
/// public recipient whenever the same suite would be rejected for
/// private-key decryption (`FORMAT.md` §7, §11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedRecipient {
    pub keypair_suite: KeypairSuite,
    pub type_name: String,
    pub key_material: Vec<u8>,
}

/// Encodes a public-key recipient string in canonical lowercase
/// Bech32 (BIP 173) for the current writer's keypair suite. Thin
/// wrapper over [`encode_recipient_string_for_suite`] that pins the
/// suite to `WRITER_KEYPAIR_SUITE` (crate-internal); use this when
/// emitting a recipient string for a freshly generated keypair (which
/// is, by definition, in the writer suite). When re-encoding a
/// `PublicKey` whose suite was recovered from an existing recipient
/// string or key file, route through
/// [`encode_recipient_string_for_suite`] with the resolved suite so
/// the original wire-version byte is preserved.
pub(crate) fn encode_recipient_string(
    type_name: &str,
    key_material: &[u8],
) -> Result<String, CryptoError> {
    encode_recipient_string_for_suite(WRITER_KEYPAIR_SUITE, type_name, key_material)
}

/// Suite-explicit variant of [`encode_recipient_string`]. Emits the
/// supplied `suite`'s wire-version byte at offset 0 of the typed
/// payload, validates `type_name` against the §3.3 grammar, and
/// computes the internal SHA3-256 checksum (with the version byte
/// mixed into the hash input) so a corrupt copy fails closed at the
/// decoder. Crate-internal because the suite type is itself
/// crate-internal — external callers go through the writer-suite
/// wrapper.
pub(crate) fn encode_recipient_string_for_suite(
    suite: KeypairSuite,
    type_name: &str,
    key_material: &[u8],
) -> Result<String, CryptoError> {
    check_native_material(type_name, key_material)?;
    encode_recipient_string_inner(suite.public_key_version(), type_name, key_material)
}

/// Test-only: encodes a recipient string skipping the `FORMAT.md` §7
/// native key-material rules, so reader-rejection tests and the must-reject
/// corpus can build strings carrying all-zero or aliased material.
/// Never reachable from production code.
#[cfg(test)]
pub(crate) fn encode_recipient_string_unchecked(
    type_name: &str,
    key_material: &[u8],
) -> Result<String, CryptoError> {
    encode_recipient_string_inner(
        WRITER_KEYPAIR_SUITE.public_key_version(),
        type_name,
        key_material,
    )
}

/// Test-only: encodes a recipient string carrying an arbitrary
/// `public_key_version` byte, so the conformance corpus can commit the
/// reserved `0x00` encoding and one from a suite this release does not
/// define. Never reachable from production code, which always writes
/// [`WRITER_KEYPAIR_SUITE`].
#[cfg(test)]
pub(crate) fn encode_recipient_string_with_version(
    version: u8,
    type_name: &str,
    key_material: &[u8],
) -> Result<String, CryptoError> {
    encode_recipient_string_inner(version, type_name, key_material)
}

/// Shared body of the encoders. Applies the generic grammar, length,
/// and checksum rules; the X25519 material rules and the choice of
/// `public_key_version` are the caller's, so the test-only encoders can
/// skip exactly those and write a version this release never emits.
fn encode_recipient_string_inner(
    version: u8,
    type_name: &str,
    key_material: &[u8],
) -> Result<String, CryptoError> {
    check_payload_limits(type_name, key_material)?;
    let data = typed_payload(version, type_name, key_material)?;
    bech32::encode::<Bech32V1>(RECIPIENT_HRP, &data)
        .map_err(|_| crate::error::internal_invariant!("Bech32 encode failed"))
}

/// The `FORMAT.md` §7 limits on a typed payload's type name and key material:
/// the §3.3 type-name grammar, which bounds the name's length, and the
/// key-material maximum.
fn check_payload_limits(type_name: &str, key_material: &[u8]) -> Result<(), CryptoError> {
    validate_type_name_grammar(type_name)?;
    check_key_material_len(key_material.len())
}

/// The typed payload of `FORMAT.md` §7 for `type_name` and `key_material`,
/// ending in its internal checksum. It checks only that each length fits its
/// field; the encoder applies [`check_payload_limits`] first.
fn typed_payload(
    version: u8,
    type_name: &str,
    key_material: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let type_name_bytes = type_name.as_bytes();
    let type_name_len = u16::try_from(type_name_bytes.len())
        .map_err(|_| CryptoError::InvalidFormat(FormatDefect::MalformedTypeName))?;
    let key_material_len = u32::try_from(key_material.len()).map_err(|_| malformed_public_key())?;

    let cs = compute_checksum(version, type_name_bytes, key_material);

    let total_data =
        PAYLOAD_HEADER_SIZE + type_name_bytes.len() + key_material.len() + PUBLIC_KEY_CHECKSUM_SIZE;
    let mut data = Vec::with_capacity(total_data);
    data.push(version);
    data.extend_from_slice(&type_name_len.to_be_bytes());
    data.extend_from_slice(&key_material_len.to_be_bytes());
    data.extend_from_slice(type_name_bytes);
    data.extend_from_slice(key_material);
    data.extend_from_slice(&cs);
    Ok(data)
}

/// Test-only: the typed payload an `fcr1…` string carries, before Bech32
/// encoding. Paired with [`encode_recipient_payload_with_hrp`] so the
/// conformance corpus can commit a string whose Bech32 grammar and checksum
/// are valid and which fails only on a later rule. Never reachable from
/// production code.
#[cfg(test)]
pub(crate) fn recipient_payload_for_tests(
    version: u8,
    type_name: &str,
    key_material: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    check_payload_limits(type_name, key_material)?;
    typed_payload(version, type_name, key_material)
}

/// Test-only: the typed payload an `fcr1…` string carries, built without the
/// `FORMAT.md` §7 limits on its type name and key material, so the
/// conformance corpus can commit a payload that breaks them under a valid
/// internal checksum. Never reachable from production code.
#[cfg(test)]
pub(crate) fn recipient_payload_unchecked_for_tests(
    version: u8,
    type_name: &str,
    key_material: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    typed_payload(version, type_name, key_material)
}

/// Test-only: Bech32-encodes a recipient payload under a caller-chosen
/// human-readable part. The checksum is computed over that part, so a string
/// built with a part other than `fcr` reaches the prefix rule instead of
/// failing the checksum first. Never reachable from production code.
#[cfg(test)]
pub(crate) fn encode_recipient_payload_with_hrp(
    hrp: &str,
    data: &[u8],
) -> Result<String, CryptoError> {
    let hrp = Hrp::parse(hrp).map_err(|_| malformed_public_key())?;
    bech32::encode::<Bech32V1>(hrp, data).map_err(|_| malformed_public_key())
}

/// Test-only: the 5-bit Bech32 data groups that canonically encode
/// `payload`, the last one padded with zero bits.
/// [`non_canonical_padding_groups_for_tests`] alters that padding and
/// [`encode_recipient_groups_for_tests`] encodes the result, so a test can
/// build a string that only the canonical-padding rule of `FORMAT.md` §7
/// rejects. Never reachable from production code.
#[cfg(test)]
pub(crate) fn recipient_groups_for_tests(payload: &[u8]) -> Vec<u8> {
    use bech32::primitives::iter::ByteIterExt;

    payload
        .iter()
        .copied()
        .bytes_to_fes()
        .map(bech32::Fe32::to_u8)
        .collect()
}

/// Test-only: the two non-canonical forms of the 5-bit groups that encode
/// `payload`, which `FORMAT.md` §7 requires decoders to reject: a padding bit
/// set in the last group, and a surplus zero group. The encoder recomputes the
/// Bech32 checksum; the internal checksum covers decoded payload bytes only.
/// The canonical-padding rule therefore rejects these fixtures — but only
/// while the padding is one or two bits. With none there is no bit to set,
/// and with three or more the surplus group completes another byte, which a
/// decoder reads as payload. Panics otherwise. Never reachable from
/// production code.
#[cfg(test)]
pub(crate) fn non_canonical_padding_groups_for_tests(payload: &[u8]) -> [Vec<u8>; 2] {
    const GROUP_BITS: usize = 5;
    const BYTE_BITS: usize = u8::BITS as usize;

    let data_bits = payload.len() * BYTE_BITS;
    let padding_bits = data_bits.div_ceil(GROUP_BITS) * GROUP_BITS - data_bits;
    assert!(
        padding_bits > 0 && padding_bits + GROUP_BITS < BYTE_BITS,
        "{} payload bytes leave {padding_bits} padding bits; both forms need one or two",
        payload.len()
    );
    let groups = recipient_groups_for_tests(payload);
    let mut nonzero_padding = groups.clone();
    *nonzero_padding
        .last_mut()
        .expect("padding bits imply a nonempty payload") |= 0x01;
    let mut surplus_group = groups;
    surplus_group.push(0);
    [nonzero_padding, surplus_group]
}

/// Test-only: Bech32-encodes 5-bit data groups unchanged, under the recipient
/// human-readable part and with a valid BIP 173 checksum. Unlike
/// [`encode_recipient_payload_with_hrp`], it can encode groups that no byte
/// payload converts to: nonzero padding bits, or a surplus group. Never
/// reachable from production code.
#[cfg(test)]
pub(crate) fn encode_recipient_groups_for_tests(groups: &[u8]) -> Result<String, CryptoError> {
    use bech32::Fe32;
    use bech32::primitives::iter::Fe32IterExt;

    let groups = groups
        .iter()
        .map(|&group| Fe32::try_from(group).map_err(|_| malformed_public_key()))
        .collect::<Result<Vec<Fe32>, _>>()?;
    Ok(groups
        .into_iter()
        .with_checksum::<Bech32V1>(&RECIPIENT_HRP)
        .chars()
        .collect())
}

/// Decodes a canonical lowercase Bech32 recipient string into the
/// typed payload.
///
/// Validates, in order: ASCII input, the structural length ceiling, the
/// local input-length cap, lowercase, strict Bech32 (BIP 173, rejecting
/// Bech32m), HRP `"fcr"`, a payload long enough for its fixed fields and
/// checksum, canonical padding, the public-key encoding version and its
/// keypair suite, the structural length fields, `type_name` UTF-8 and
/// grammar, and the internal SHA3-256 checksum.
///
/// String grammar, payload structure, and checksum failures all
/// surface as [`FormatDefect::MalformedPublicKey`], the
/// `malformed_public_key` diagnostic class of `FORMAT.md` §12.1, so a
/// caller can classify a rejected recipient string from the error type
/// alone. The only other rejections this function raises are
/// [`CryptoError::RecipientStringCapExceeded`] for the resource cap,
/// [`CryptoError::UnsupportedVersion`] for a string from an unsupported
/// keypair suite, and [`FormatDefect::MalformedTypeName`] for a payload
/// type name that is not valid UTF-8 or breaks the type-name grammar.
///
/// `local_max_chars` is a local policy cap checked before decode work runs.
/// The structural ceiling is `RECIPIENT_STRING_LEN_MAX` (20,000 ASCII
/// characters) and is checked before the cap, so a string longer than the
/// format permits is malformed whatever the caller's cap is; callers should
/// normally pass the smaller [`RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT`]
/// for untrusted input unless they intentionally accept larger future
/// recipient strings.
pub fn decode_recipient_string(
    s: &str,
    local_max_chars: usize,
) -> Result<DecodedRecipient, CryptoError> {
    // Bech32 (BIP 173) is an ASCII-only grammar, so reject non-ASCII
    // input up front. This also makes the cap check below honest:
    // `RecipientStringCapExceeded` advertises `input_chars`, but
    // `str::len()` returns bytes — only after the ASCII check are the
    // two equal. Without this, a 600-character non-ASCII string whose
    // UTF-8 byte length exceeds the cap would misclassify as a cap
    // exceedance instead of a malformed-key rejection.
    if !s.is_ascii() {
        return Err(malformed_public_key());
    }
    let char_count = s.len(); // bytes == chars after the ASCII check
    // `FORMAT.md` §7 makes the 20,000-character ceiling structural, so it
    // outranks the caller's resource cap.
    if char_count > RECIPIENT_STRING_LEN_MAX {
        return Err(malformed_public_key());
    }
    if char_count > local_max_chars {
        // Saturating cast: pathological gigabyte-plus inputs report
        // `u32::MAX` for `input_chars`, but the cap rejection itself
        // is correct (the bare comparison ran on usize).
        return Err(CryptoError::RecipientStringCapExceeded {
            input_chars: u32::try_from(char_count).unwrap_or(u32::MAX),
            local_cap: u32::try_from(local_max_chars).unwrap_or(u32::MAX),
        });
    }
    if s.chars().any(|c| c.is_ascii_uppercase()) {
        return Err(malformed_public_key());
    }

    // Strict Bech32 (BIP 173 polynomial via `Bech32V1`, which also
    // accepts strings up to the spec's 20,000-character ceiling rather than
    // the crate's default 1023). `CheckedHrpstring` rejects Bech32m
    // strings and mixed case, but NOT non-canonical 5-to-8 padding:
    // in `bech32` that check runs only on the segwit decode path, and
    // `byte_iter` silently drops the trailing bits. Enforced below.
    let checked = CheckedHrpstring::new::<Bech32V1>(s).map_err(|_| malformed_public_key())?;
    if checked.hrp() != RECIPIENT_HRP {
        return Err(malformed_public_key());
    }
    let data: Vec<u8> = checked.byte_iter().collect();

    check_payload_data_len(data.len())?;

    // `FORMAT.md` §7: reject non-canonical 5-to-8 padding. The dropped
    // padding bits are covered by neither checksum, so two distinct
    // strings could otherwise decode to the same accepted payload. A
    // canonical re-encode must reproduce the input byte-for-byte
    // (lowercase was already enforced above, so no legal input fails).
    let canonical =
        bech32::encode::<Bech32V1>(RECIPIENT_HRP, &data).map_err(|_| malformed_public_key())?;
    if canonical != s {
        return Err(malformed_public_key());
    }

    let wire_version = data[PAYLOAD_VERSION_OFFSET];
    let suite = public_key_wire_version_to_suite(wire_version)?;
    ensure_public_key_suite_supported(suite)?;

    let type_name_len = read_u16_be(&data, PAYLOAD_TYPE_NAME_LEN_OFFSET)?;
    check_type_name_len(type_name_len)?;
    let key_material_len = read_u32_be(&data, PAYLOAD_KEY_MATERIAL_LEN_OFFSET)?;
    check_key_material_len(key_material_len as usize)?;
    check_total_payload_size(data.len(), type_name_len, key_material_len)?;

    let type_name_start = PAYLOAD_HEADER_SIZE;
    let type_name_end = type_name_start + type_name_len as usize;
    let key_material_end = type_name_end + key_material_len as usize;
    let checksum_end = key_material_end + PUBLIC_KEY_CHECKSUM_SIZE;

    let type_name_bytes = &data[type_name_start..type_name_end];
    let type_name = std::str::from_utf8(type_name_bytes)
        .map_err(|_| CryptoError::InvalidFormat(FormatDefect::MalformedTypeName))?;
    validate_type_name_grammar(type_name)?;

    let key_material = data[type_name_end..key_material_end].to_vec();
    let stored_checksum = &data[key_material_end..checksum_end];

    let computed_checksum = compute_checksum(wire_version, type_name_bytes, &key_material);
    // The recipient string is public, the checksum is for typo
    // detection rather than secret-comparison; ordinary `!=` is fine
    // and timing-safety is not required here.
    if stored_checksum != computed_checksum {
        return Err(malformed_public_key());
    }

    Ok(DecodedRecipient {
        keypair_suite: suite,
        type_name: type_name.to_owned(),
        key_material,
    })
}

/// Translates a `public.key` wire-version byte into a logical
/// [`KeypairSuite`]. Thin domain-specific translation layer over
/// [`keypair_suite_from_public_key_version`] — the centralised reverse
/// mapper in `format.rs` decides "which suite is this byte / why is it
/// rejected", and this function wraps the rejection in the
/// public-key-flavoured diagnostics:
/// [`FormatDefect::MalformedPublicKey`] for the reserved `0x00` byte,
/// [`UnsupportedVersion::OlderPublicKey`] / [`UnsupportedVersion::NewerPublicKey`]
/// for the older / newer arms.
///
/// Symmetric counterpart of
/// [`crate::key::private::private_key_wire_version_to_suite`]; both
/// route through the same centralised mapper. Adding a future suite
/// only requires updating the mapper's literal-byte arm in `format.rs`,
/// not this translation layer.
fn public_key_wire_version_to_suite(version: u8) -> Result<KeypairSuite, CryptoError> {
    keypair_suite_from_public_key_version(version).map_err(|r| match r {
        KeypairVersionRejection::Reserved => malformed_public_key(),
        KeypairVersionRejection::Older { version: v } => {
            CryptoError::UnsupportedVersion(UnsupportedVersion::OlderPublicKey { version: v })
        }
        KeypairVersionRejection::Newer { version: v } => {
            CryptoError::UnsupportedVersion(UnsupportedVersion::NewerPublicKey { version: v })
        }
    })
}

/// Asserts the suite is in this build's support list. The wire-version
/// byte for the diagnostic is derived from `suite` so the on-disk byte
/// and the reported number cannot drift apart. Used at encryption-time
/// recipient acceptance — the same gate the private-key parser uses for
/// decryption-time private-key acceptance.
fn ensure_public_key_suite_supported(suite: KeypairSuite) -> Result<(), CryptoError> {
    if keypair_suite_is_supported(suite) {
        Ok(())
    } else {
        Err(CryptoError::UnsupportedVersion(
            UnsupportedVersion::OlderPublicKey {
                version: suite.public_key_version(),
            },
        ))
    }
}

/// Canonical X25519-typed Bech32 decoder: given a `fcr1…` recipient
/// string, returns raw 32-byte X25519 key material.
/// [`crate::decode_x25519_recipient_string`] (the public free function)
/// routes through here, and this through [`decode_public_key`], so a
/// future cap-policy or type-name change cannot drift between the public
/// entry points.
///
/// Validates HRP, BIP 173 checksum, internal SHA3-256 checksum, the
/// recipient `type_name == "x25519"` constraint, and the X25519 key-material
/// rules; a recipient string of any other key type rejects as
/// [`CryptoError::UnsupportedKeyType`]. Applies [`KeyReadLimits::default`]
/// as the local resource policy.
pub(crate) fn decode_x25519_recipient(recipient: &str) -> Result<[u8; 32], CryptoError> {
    match decode_public_key(recipient, KeyReadLimits::default())?.material {
        PublicKeyMaterial::X25519(bytes) => Ok(bytes),
        other => Err(CryptoError::UnsupportedKeyType {
            type_name: other.key_type().type_name().to_owned(),
        }),
    }
}

/// Decodes a `fcr1…` recipient string into a [`ResolvedPublicKey`], so
/// [`PublicKey::from_recipient_string`] can store the recovered keypair
/// suite on the value rather than discard it and re-tag it with the
/// current writer suite.
pub(crate) fn decode_public_key(
    recipient: &str,
    limits: KeyReadLimits,
) -> Result<ResolvedPublicKey, CryptoError> {
    let decoded = decode_recipient_string(recipient, limits.recipient_string_chars())?;
    ResolvedPublicKey::from_decoded(decoded)
}

// Per-field structural checks. `check_key_material_len` is shared by
// `encode_recipient_string` (writer) and `decode_recipient_string` (reader)
// so the key-material maximum cannot drift between the two paths. The
// remaining checks are reader-only because the writer constructs validated
// lengths directly from caller-supplied byte slices.

fn check_payload_data_len(data_len: usize) -> Result<(), CryptoError> {
    if data_len < PAYLOAD_HEADER_SIZE + PUBLIC_KEY_CHECKSUM_SIZE {
        return Err(malformed_public_key());
    }
    Ok(())
}

fn check_type_name_len(len: u16) -> Result<(), CryptoError> {
    if len == 0 || (len as usize) > TYPE_NAME_MAX_LEN {
        return Err(malformed_public_key());
    }
    Ok(())
}

fn check_key_material_len(len: usize) -> Result<(), CryptoError> {
    if len > KEY_MATERIAL_LEN_MAX as usize {
        return Err(malformed_public_key());
    }
    Ok(())
}

// Overflow-safe arithmetic: every length comes from untrusted bytes, so
// the four-term sum is widened/checked before comparison. Mirrors the
// `format::HeaderFixed::check_header_section_lengths` pattern.
fn check_total_payload_size(
    data_len: usize,
    type_name_len: u16,
    key_material_len: u32,
) -> Result<(), CryptoError> {
    let total_expected = PAYLOAD_HEADER_SIZE
        .checked_add(type_name_len as usize)
        .and_then(|v| v.checked_add(key_material_len as usize))
        .and_then(|v| v.checked_add(PUBLIC_KEY_CHECKSUM_SIZE))
        .ok_or_else(malformed_public_key)?;
    if data_len != total_expected {
        return Err(malformed_public_key());
    }
    Ok(())
}

/// SHA3-256 over a `prefix || type_name || 0x00 || key_material`
/// pre-image. Single source of truth for the recipient-payload tail
/// shape shared by [`compute_checksum`] (with the
/// [`PUBLIC_KEY_CHECKSUM_DOMAIN`] domain + version byte as prefix) and
/// [`fingerprint_bytes`] (with an empty prefix). If the tail shape ever
/// extends, both hashes pick up the change automatically.
///
/// `0x00` between `type_name` and `key_material` is unambiguous as a
/// separator because the §3.3 `type_name` grammar disallows the null
/// byte.
fn public_key_hash(prefix: &[&[u8]], type_name: &[u8], key_material: &[u8]) -> [u8; 32] {
    let mut hasher = Sha3_256::new();
    for chunk in prefix {
        hasher.update(chunk);
    }
    hasher.update(type_name);
    hasher.update([0x00]);
    hasher.update(key_material);
    hasher.finalize().into()
}

/// SHA3-256-based internal checksum, truncated to
/// [`PUBLIC_KEY_CHECKSUM_SIZE`] bytes (`FORMAT.md` §7).
///
/// Pre-image: `PUBLIC_KEY_CHECKSUM_DOMAIN || version || type_name ||
/// 0x00 || key_material`. Mixing the version byte into the hash binds
/// the typed payload to its declared version and rules out
/// cross-version transplant accidents — a payload with the right inner
/// fields but a different version byte fails this check. Detects typed-payload
/// corruption that the outer Bech32 checksum cannot catch (for example, a
/// hand-edited recipient string with a valid Bech32 checksum but mismatched
/// inner data). Defined over the raw bytes of `type_name`.
pub(crate) fn compute_checksum(
    version: u8,
    type_name: &[u8],
    key_material: &[u8],
) -> [u8; PUBLIC_KEY_CHECKSUM_SIZE] {
    let full = public_key_hash(
        &[PUBLIC_KEY_CHECKSUM_DOMAIN, &[version]],
        type_name,
        key_material,
    );
    let mut truncated = [0u8; PUBLIC_KEY_CHECKSUM_SIZE];
    truncated.copy_from_slice(&full[..PUBLIC_KEY_CHECKSUM_SIZE]);
    truncated
}

fn malformed_public_key() -> CryptoError {
    CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)
}

/// Applies the `FORMAT.md` §7 native key-material rules: for `x25519`,
/// exactly 32 bytes, not all zero, canonical §2.4 encoding; for
/// `x25519-mlkem768`, exactly 1,216 bytes forming a valid X-Wing public key
/// (§2.5). The single enforcement site for every ingress: the
/// decoded-payload readers, the raw-byte constructor, the encoder, and the
/// fingerprint helpers all call this (§7 requires writers to run the same
/// checks readers run), so one key cannot acquire a second recipient string
/// or fingerprint through an RFC 7748 alias.
///
/// Other type names carry no material rules this layer can enforce, so
/// they pass through; the generic grammar and length caps still apply.
fn check_native_material(type_name: &str, key_material: &[u8]) -> Result<(), CryptoError> {
    let valid = match KeyType::from_type_name(type_name) {
        None => return Ok(()),
        Some(KeyType::X25519) => <&[u8; x25519::PUBLIC_KEY_SIZE]>::try_from(key_material)
            .is_ok_and(|bytes| {
                !x25519::is_zero_public_key(bytes)
                    && x25519::is_canonical_public_key_encoding(bytes)
            }),
        Some(KeyType::X25519MlKem768) => {
            <&[u8; x25519_mlkem768::PUBLIC_KEY_SIZE]>::try_from(key_material)
                .is_ok_and(x25519_mlkem768::is_valid_public_key)
        }
    };
    if !valid {
        return Err(malformed_public_key());
    }

    Ok(())
}

// ─── Fingerprint ───────────────────────────────────────────────────────────

/// Canonical fingerprint hash of `type_name || 0x00 || key_material`
/// as a 32-byte SHA3-256 digest. The domain separator used in
/// [`PUBLIC_KEY_CHECKSUM_DOMAIN`] is intentionally absent — the
/// fingerprint is a stable identity over the `(type_name, key_material)`
/// pair, not over the encoding-checksum domain. The version byte is
/// also absent: bumping the wire version of an existing key pair must
/// not change its user-visible identity.
///
/// Rejects material that fails the `FORMAT.md` §7 native key-material
/// rules with [`FormatDefect::MalformedPublicKey`], because §7.2 forbids
/// fingerprinting an RFC 7748 alias as a separate key.
pub(crate) fn fingerprint_bytes(
    type_name: &str,
    key_material: &[u8],
) -> Result<[u8; 32], CryptoError> {
    check_native_material(type_name, key_material)?;
    Ok(public_key_hash(&[], type_name.as_bytes(), key_material))
}

/// 64-character lowercase hex of [`fingerprint_bytes`].
pub(crate) fn fingerprint_hex(type_name: &str, key_material: &[u8]) -> Result<String, CryptoError> {
    Ok(hex_encode(&fingerprint_bytes(type_name, key_material)?))
}

// ─── public.key file grammar and reader ────────────────────────────────────

/// Parses the bytes of a `public.key` file into a resolved public key. [`read_public_key`] owns the bounded filesystem read;
/// this function is the single implementation of the content grammar
/// and provides the arbitrary-byte entry point used by fuzzing.
///
/// The content must be the canonical lowercase `fcr1…` recipient
/// string, optionally followed by exactly one trailing `\n`
/// (`FORMAT.md` §7.1). One final LF is removed and nothing else is
/// trimmed, so leading whitespace, CRLF line endings, extra blank lines,
/// trailing spaces or tabs, and internal whitespace all reach the
/// recipient-string decoder. It refuses them in the order of `FORMAT.md` §7:
/// as [`CryptoError::RecipientStringCapExceeded`] when the text is ASCII,
/// within the 20,000-character ceiling, and longer than the cap, and
/// otherwise as [`FormatDefect::MalformedPublicKey`].
///
/// A binary `private.key` signature is classified before UTF-8
/// decoding and returns [`FormatDefect::WrongKeyFileType`]. A valid
/// recipient string of a key type this build does not support returns
/// [`CryptoError::UnsupportedKeyType`] naming the type.
///
/// Decoding delegates to [`decode_recipient_string`], the single
/// source of truth for the Bech32 grammar, internal SHA3-256
/// checksum, and resource caps, with the recipient-string cap taken
/// from `limits`. The keypair suite recovered from the
/// recipient-string wire-version byte is preserved in the returned
/// [`ResolvedPublicKey`].
pub(crate) fn parse_public_key_file_bytes(
    bytes: &[u8],
    limits: KeyReadLimits,
) -> Result<ResolvedPublicKey, CryptoError> {
    if crate::key::private::has_private_key_signature(bytes) {
        return Err(CryptoError::InvalidFormat(FormatDefect::WrongKeyFileType));
    }
    let contents = std::str::from_utf8(bytes)
        .map_err(|_| CryptoError::InvalidFormat(FormatDefect::NotAKeyFile))?;
    let recipient = contents.strip_suffix('\n').unwrap_or(contents);
    let decoded = decode_recipient_string(recipient, limits.recipient_string_chars())?;
    ResolvedPublicKey::from_decoded(decoded)
}

/// Reads and parses a `public.key` file.
///
/// Refuses a file longer than [`PUBLIC_KEY_FILE_READ_CAP_BYTES`] as
/// malformed, reading at most one byte past it, then delegates all content
/// validation to [`parse_public_key_file_bytes`] under `limits`.
pub(crate) fn read_public_key(
    path: &std::path::Path,
    limits: KeyReadLimits,
) -> Result<ResolvedPublicKey, CryptoError> {
    let bytes = crate::fs::paths::read_file_capped(
        path,
        PUBLIC_KEY_FILE_READ_CAP_BYTES,
        malformed_public_key,
    )?;
    parse_public_key_file_bytes(&bytes, limits)
}

// ─── Public-recipient wrapper ──────────────────────────────────────────────

/// Public recipient key for FerroCrypt public-key encryption.
///
/// A public recipient key is of one of the native key types ([`KeyType`]):
/// classical `x25519` or hybrid post-quantum `x25519-mlkem768`. A
/// `PublicKey` can be read from a `public.key` file, wrap raw 32-byte X25519
/// public material, or be decoded from a Bech32 `fcr1…` recipient string. Every
/// constructor resolves its source immediately, so the value holds key
/// material and never re-reads where that material came from.
///
/// That single resolution point is what makes an identity check meaningful:
/// a fingerprint taken from a `PublicKey` describes the key that same value
/// will encrypt to. Verify the fingerprint out of band, then keep the value
/// itself through the encryption call — passing the path again instead would
/// re-read a file that may have changed in between.
///
/// Once constructed, a `PublicKey` can be:
///
/// - passed to [`crate::Encryptor::with_public_key`] or
///   [`crate::Encryptor::with_public_keys`];
/// - rendered as a Bech32 `fcr1…` recipient string with
///   [`PublicKey::to_recipient_string`];
/// - fingerprinted with [`PublicKey::fingerprint`].
///
/// Cloning retains the resolved key material and suite; it does not read the
/// source again. Checksums validate the encoding, not the key owner's identity.
///
/// This type implements `Clone` but deliberately not `Copy`: an
/// `x25519-mlkem768` key holds its 1,216 bytes of key material on the heap.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PublicKey {
    resolved: ResolvedPublicKey,
}

/// Key material of a resolved public key, one variant per [`KeyType`].
/// Every value has passed the `FORMAT.md` §7 rules for its type.
#[derive(Debug, Clone)]
pub(crate) enum PublicKeyMaterial {
    X25519([u8; x25519::PUBLIC_KEY_SIZE]),
    X25519MlKem768(Box<[u8; x25519_mlkem768::PUBLIC_KEY_SIZE]>),
}

impl PublicKeyMaterial {
    /// Validates `key_material` under the `FORMAT.md` §7 rules for
    /// `key_type`, rejecting a violation as
    /// [`FormatDefect::MalformedPublicKey`].
    pub(crate) fn new(key_type: KeyType, key_material: Vec<u8>) -> Result<Self, CryptoError> {
        check_native_material(key_type.type_name(), &key_material)?;
        match key_type {
            KeyType::X25519 => key_material
                .as_slice()
                .try_into()
                .map(Self::X25519)
                .map_err(|_| malformed_public_key()),
            KeyType::X25519MlKem768 => key_material
                .into_boxed_slice()
                .try_into()
                .map(Self::X25519MlKem768)
                .map_err(|_| malformed_public_key()),
        }
    }

    pub(crate) const fn key_type(&self) -> KeyType {
        match self {
            Self::X25519(_) => KeyType::X25519,
            Self::X25519MlKem768(_) => KeyType::X25519MlKem768,
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        match self {
            Self::X25519(bytes) => bytes,
            Self::X25519MlKem768(bytes) => bytes.as_slice(),
        }
    }
}

/// Internal resolved public-key form: key material plus the
/// [`KeypairSuite`] (crate-internal) it belongs to. All three
/// `PublicKey` construction paths (`from_x25519_bytes`, `from_recipient_string`,
/// `from_key_file` via `read_public_key`) materialise this shape at
/// construction, so every [`PublicKey`] carries the suite alongside the
/// key material. Every byte that reaches the encryption pipeline or the
/// recipient-string encoder is paired with the suite it belongs to,
/// not silently re-tagged with the current writer suite.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedPublicKey {
    pub suite: KeypairSuite,
    pub material: PublicKeyMaterial,
}

impl ResolvedPublicKey {
    /// Resolves a decoded recipient payload. Shared by the recipient-string
    /// and key-file parsers. A decoded type that is not a [`KeyType`] has
    /// passed the grammar, checksum, and suite gates, so it rejects as
    /// [`CryptoError::UnsupportedKeyType`], not as a malformed input. The
    /// material itself must pass [`check_native_material`]: an RFC 7748
    /// alias of a valid key is rejected, never normalized, so one key cannot
    /// carry two recipient strings or fingerprints.
    fn from_decoded(decoded: DecodedRecipient) -> Result<Self, CryptoError> {
        let Some(key_type) = KeyType::from_type_name(&decoded.type_name) else {
            return Err(CryptoError::UnsupportedKeyType {
                type_name: decoded.type_name,
            });
        };
        Ok(Self {
            suite: decoded.keypair_suite,
            material: PublicKeyMaterial::new(key_type, decoded.key_material)?,
        })
    }
}

impl PublicKey {
    /// Reads and parses a FerroCrypt `public.key` file under
    /// [`KeyReadLimits::default`].
    ///
    /// The file is read exactly once, by this call. Every later method uses
    /// the key material resolved here, so a change to the file afterwards
    /// cannot alter what this value fingerprints as or encrypts to.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InputPath`] if the file does not exist, and
    /// [`CryptoError::Io`] for other read failures. Returns
    /// [`CryptoError::InvalidFormat`] or
    /// [`CryptoError::RecipientStringCapExceeded`] if the file is not a valid
    /// `public.key` file, [`CryptoError::UnsupportedVersion`] for a public
    /// key from an unsupported keypair suite, and
    /// [`CryptoError::UnsupportedKeyType`] for a valid public key of a key
    /// type this build does not support.
    pub fn from_key_file(path: impl AsRef<std::path::Path>) -> Result<Self, CryptoError> {
        Self::from_key_file_with_limits(path, KeyReadLimits::default())
    }

    /// Reads a FerroCrypt `public.key` file under caller-supplied limits.
    ///
    /// Same single read as [`PublicKey::from_key_file`], with `limits`
    /// applied to the parse.
    ///
    /// # Errors
    ///
    /// Same as [`PublicKey::from_key_file`].
    pub fn from_key_file_with_limits(
        path: impl AsRef<std::path::Path>,
        limits: KeyReadLimits,
    ) -> Result<Self, CryptoError> {
        let resolved = read_public_key(path.as_ref(), limits)?;
        Ok(Self { resolved })
    }

    /// Wraps raw 32-byte X25519 public-key material directly.
    ///
    /// Assigns the current writer's key-pair suite. Raw bytes carry no suite
    /// marker; use [`PublicKey::from_recipient_string`] or
    /// [`PublicKey::from_key_file`] when loading an existing encoded key so its
    /// suite is preserved. This constructor cannot verify that a separately
    /// stored private key belongs to a supported suite.
    ///
    /// Rejects the all-zero point and any non-canonical encoding
    /// structurally. Per `FORMAT.md` §2.4 the accepted material is a
    /// 32-byte little-endian integer strictly below the Curve25519
    /// field prime; the X25519 math would accept an alias of a valid
    /// key (for example with the top bit set), but the raw bytes are
    /// bound into fingerprints, recipient strings, and the wrap-key
    /// derivation, so an alias is rejected rather than normalized.
    /// Other degenerate inputs are caught at the ECDH site by `wrap` /
    /// `unwrap`'s shared-secret check.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidFormat`] with
    /// [`FormatDefect::MalformedPublicKey`]
    /// if `bytes` is the all-zero X25519 public key or a non-canonical
    /// encoding.
    pub fn from_x25519_bytes(bytes: [u8; 32]) -> Result<Self, CryptoError> {
        Ok(Self::from_material(PublicKeyMaterial::new(
            KeyType::X25519,
            bytes.to_vec(),
        )?))
    }

    /// Wraps validated key material, tagged with the current writer's
    /// key-pair suite as [`PublicKey::from_x25519_bytes`] tags it.
    pub(crate) fn from_material(material: PublicKeyMaterial) -> Self {
        Self {
            resolved: ResolvedPublicKey {
                suite: WRITER_KEYPAIR_SUITE,
                material,
            },
        }
    }

    /// Decodes a canonical lowercase Bech32 `fcr1…` recipient string
    /// into a `PublicKey`. The accepted grammar is the string produced by
    /// [`PublicKey::to_recipient_string`], which is also the content of a
    /// `public.key` file without the optional trailing newline. Validates
    /// HRP, BIP 173 checksum, internal SHA3-256 checksum, payload structural
    /// fields, type-name grammar, and the key-material rules of the key
    /// type: for `x25519`, exactly 32 bytes of non-zero, canonically encoded
    /// key material (`FORMAT.md` §2.4 / §7); for `x25519-mlkem768`, a valid
    /// 1,216-byte X-Wing public key (`FORMAT.md` §2.5).
    ///
    /// The keypair suite recovered from the wire-version byte is
    /// preserved on the resulting `PublicKey`. Re-encoding via
    /// [`PublicKey::to_recipient_string`] uses the parsed suite, not
    /// the current writer suite, so a recipient string round-trips
    /// byte-identically as long as the original suite is still
    /// supported by this build.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidFormat`] with
    /// [`FormatDefect::MalformedPublicKey`] for text that is not a
    /// canonical recipient string and for a malformed payload (an
    /// invalid payload type name reports
    /// [`FormatDefect::MalformedTypeName`] instead),
    /// [`CryptoError::UnsupportedVersion`] for a recipient string from
    /// an unsupported keypair suite,
    /// [`CryptoError::UnsupportedKeyType`] for a valid recipient string
    /// of a key type this build does not support, and
    /// [`CryptoError::RecipientStringCapExceeded`] when the input
    /// exceeds the [`KeyReadLimits::default`] recipient-string cap.
    pub fn from_recipient_string(recipient: &str) -> Result<Self, CryptoError> {
        Self::from_recipient_string_with_limits(recipient, KeyReadLimits::default())
    }

    /// Decodes a recipient string under caller-supplied length limits.
    ///
    /// Same validation as [`PublicKey::from_recipient_string`], with the
    /// recipient-string cap taken from `limits`.
    ///
    /// # Errors
    ///
    /// Same as [`PublicKey::from_recipient_string`].
    pub fn from_recipient_string_with_limits(
        recipient: &str,
        limits: KeyReadLimits,
    ) -> Result<Self, CryptoError> {
        let resolved = decode_public_key(recipient, limits)?;
        Ok(Self { resolved })
    }

    /// Computes the public-key fingerprint.
    ///
    /// Returns 64 lowercase hexadecimal characters: SHA3-256 over
    /// `type_name || 0x00 || key_material`, using the key's type name
    /// (`"x25519"` or `"x25519-mlkem768"`). The type name and zero-byte
    /// delimiter distinguish hash inputs for different recipient types. Matches the `ferrocrypt fingerprint`
    /// subcommand. Verify this fingerprint through a trusted channel to
    /// establish the recipient's identity.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidFormat`] only if the key material no
    /// longer passes the rules every constructor applied, which cannot
    /// happen for a value this build constructed.
    pub fn fingerprint(&self) -> Result<String, CryptoError> {
        let material = &self.resolved.material;
        fingerprint_hex(material.key_type().type_name(), material.as_bytes())
    }

    /// Encodes the key as the canonical lowercase Bech32 `fcr1…`
    /// recipient string.
    ///
    /// Re-encodes using the keypair suite the key was originally
    /// constructed with (preserved on every `PublicKey` ingress path),
    /// not the current writer suite. A `PublicKey` parsed from a
    /// `fcr1…` string round-trips byte-identically; a `PublicKey`
    /// built from raw bytes via [`PublicKey::from_x25519_bytes`] re-encodes
    /// using the writer suite (the suite `from_x25519_bytes` pins).
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`PublicKey::fingerprint`], plus
    /// [`CryptoError::InternalInvariant`] if canonical Bech32 encoding fails
    /// for already-validated key material.
    pub fn to_recipient_string(&self) -> Result<String, CryptoError> {
        let material = &self.resolved.material;
        encode_recipient_string_for_suite(
            self.resolved.suite,
            material.key_type().type_name(),
            material.as_bytes(),
        )
    }

    /// Returns the kind of key pair this public key belongs to.
    pub fn key_type(&self) -> KeyType {
        self.resolved.material.key_type()
    }

    /// Returns the raw 32-byte X25519 public-key material as an owned
    /// array.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidInput`] for a key of another
    /// [`KeyType`], which holds no 32-byte X25519 public key: an
    /// `x25519-mlkem768` key carries an X25519 value only as part of its
    /// X-Wing public key.
    pub fn to_x25519_bytes(&self) -> Result<[u8; 32], CryptoError> {
        match &self.resolved.material {
            PublicKeyMaterial::X25519(bytes) => Ok(*bytes),
            PublicKeyMaterial::X25519MlKem768(_) => Err(CryptoError::InvalidInput(
                "Public key is not an X25519 key".to_string(),
            )),
        }
    }

    /// Validated key material, for the encryption pipeline.
    pub(crate) fn material(&self) -> &PublicKeyMaterial {
        &self.resolved.material
    }
}

impl std::str::FromStr for PublicKey {
    type Err = CryptoError;

    /// Parses a Bech32 `fcr1…` recipient string into a `PublicKey`.
    /// Equivalent to [`PublicKey::from_recipient_string`], enabling
    /// `"fcr1…".parse::<PublicKey>()`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_recipient_string(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recipient::native::x25519::TYPE_NAME as X25519_TYPE_NAME;

    /// 32-byte X25519-shaped fixture key for tests. Contents arbitrary;
    /// public_key encoding is type_name-agnostic.
    fn x25519_key() -> [u8; 32] {
        [0x33u8; 32]
    }

    /// Every recipient string this module encodes begins with the prefix the
    /// private-key readers check (`FORMAT.md` §8), so the byte the prefix ends
    /// with is the separator Bech32 writes after the human-readable part.
    #[test]
    fn every_recipient_string_begins_with_the_recipient_string_prefix() {
        let recipient = encode_recipient_string(X25519_TYPE_NAME, &x25519_key()).unwrap();
        assert!(recipient.as_bytes().starts_with(RECIPIENT_STRING_PREFIX));
    }

    /// A rejected recipient string is never echoed, so a malicious
    /// value cannot carry terminal escape sequences into the message.
    #[test]
    fn rejected_recipient_string_is_not_echoed() {
        let input = "fcr1\u{1b}]0;spoof\u{7}";
        let err =
            decode_recipient_string(input, RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT).unwrap_err();
        match &err {
            CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey) => {}
            other => panic!("expected MalformedPublicKey, got {other:?}"),
        }
        let msg = err.to_string();
        assert!(!msg.contains('\u{1b}'), "raw ESC must not appear: {msg:?}");
        assert!(!msg.contains("spoof"), "input must not be echoed: {msg}");
    }

    /// Pins the wire-version-to-suite mapping. Boundary cases:
    /// - `0x00`: reserved — rejected as malformed (not a real version).
    /// - `0x01` (= [`PUBLIC_KEY_V1_VERSION`]): maps to V1 (the only
    ///   supported suite today).
    /// - `0x02..=0xFF`: "newer" today; the `Older` arm is only reachable
    ///   once `PUBLIC_KEY_VERSION` advances past `0x01`.
    ///
    /// Mirrors `private.rs::private_key_wire_version_to_suite_classifies_v1_and_neighbours`:
    /// the two helpers must classify analogously so the encrypt/decrypt
    /// symmetry rule (`FORMAT.md` §11) cannot drift.
    #[test]
    fn public_key_wire_version_to_suite_classifies_v1_and_neighbours() {
        assert_eq!(
            public_key_wire_version_to_suite(PUBLIC_KEY_V1_VERSION).unwrap(),
            KeypairSuite::V1,
        );
        match public_key_wire_version_to_suite(0x00) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => panic!("expected MalformedPublicKey for 0x00, got {other:?}"),
        }
        match public_key_wire_version_to_suite(0x02) {
            Err(CryptoError::UnsupportedVersion(UnsupportedVersion::NewerPublicKey {
                version: 0x02,
            })) => {}
            other => panic!("expected NewerPublicKey(0x02), got {other:?}"),
        }
        match public_key_wire_version_to_suite(0x7F) {
            Err(CryptoError::UnsupportedVersion(UnsupportedVersion::NewerPublicKey {
                version: 0x7F,
            })) => {}
            other => panic!("expected NewerPublicKey(0x7F), got {other:?}"),
        }
    }

    /// `DecodedRecipient` carries the logical [`KeypairSuite`] alongside
    /// the typed payload fields. Recipient strings with public-key
    /// encoding version `0x01` must decode to `KeypairSuite::V1`
    /// (key-pair suite KPS-1) — symmetric with private-key parsing's
    /// mapping of the `0x01` wire byte to `KeypairSuite::V1`.
    #[test]
    fn v1_recipient_string_decodes_with_keypair_suite_v1() {
        let s = encode_recipient_string("x25519", &x25519_key()).unwrap();
        let decoded = decode_recipient_string(&s, RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT).unwrap();
        assert_eq!(decoded.keypair_suite, KeypairSuite::V1);
    }

    /// Cross-domain symmetry pin: both `public.key` and `private.key`
    /// parsers translate their wire-level encoding into the same
    /// [`KeypairSuite`] gate. For key-pair suite KPS-1 (wire byte `0x01`
    /// on both sides) both paths converge on `KeypairSuite::V1`. Without
    /// this, a future refactor that picked up a private-only or
    /// public-only suite-mapping helper could reintroduce the original
    /// asymmetry bug.
    #[test]
    fn public_and_private_v1_wire_encodings_share_keypair_suite() {
        use crate::key::private::{PRIVATE_KEY_V1_VERSION, private_key_wire_version_to_suite};
        let public_suite = public_key_wire_version_to_suite(PUBLIC_KEY_V1_VERSION).unwrap();
        let private_suite = private_key_wire_version_to_suite(PRIVATE_KEY_V1_VERSION).unwrap();
        assert_eq!(public_suite, private_suite);
        assert_eq!(public_suite, KeypairSuite::V1);
    }

    /// Mirror of `private_key_version_derives_from_keypair_suite_not_fcr_file_version`
    /// for the public-key side. [`PUBLIC_KEY_VERSION`] must flow through
    /// [`WRITER_KEYPAIR_SUITE`], not through any independent constant.
    #[test]
    fn public_key_version_derives_from_keypair_suite() {
        assert_eq!(
            PUBLIC_KEY_VERSION,
            WRITER_KEYPAIR_SUITE.public_key_version()
        );
    }

    #[test]
    fn round_trip_x25519() {
        let key = x25519_key();
        let s = encode_recipient_string("x25519", &key).unwrap();
        assert!(s.starts_with("fcr1"));
        let decoded = decode_recipient_string(&s, RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT).unwrap();
        assert_eq!(decoded.type_name, "x25519");
        assert_eq!(decoded.key_material, key);
    }

    /// `FORMAT.md` §7 requires decoders to reject non-canonical 5-to-8
    /// padding, in both its forms: a padding bit set in the final data
    /// group, and a surplus group beyond the ones the payload needs. Each
    /// string keeps both checksums valid, because neither covers the
    /// padding, so without the canonical re-encode check each would be
    /// accepted as a second string for the same key.
    #[test]
    fn decode_rejects_non_canonical_bech32_padding() {
        let canonical = encode_recipient_string("x25519", &x25519_key()).unwrap();
        decode_recipient_string(&canonical, RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT)
            .expect("canonical string must decode");

        let payload: Vec<u8> = CheckedHrpstring::new::<Bech32V1>(&canonical)
            .unwrap()
            .byte_iter()
            .collect();
        assert_eq!(
            encode_recipient_groups_for_tests(&recipient_groups_for_tests(&payload)).unwrap(),
            canonical,
            "the canonical groups must reproduce the canonical string"
        );

        for groups in non_canonical_padding_groups_for_tests(&payload) {
            let non_canonical = encode_recipient_groups_for_tests(&groups).unwrap();
            assert_ne!(non_canonical, canonical);
            match decode_recipient_string(&non_canonical, RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT) {
                Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
                other => panic!("expected MalformedPublicKey, got {other:?}"),
            }
        }
    }

    #[test]
    fn round_trip_lifts_default_bech32_code_length_cap() {
        // The bech32 crate's built-in `Bech32` type fixes
        // `CODE_LENGTH = 1023`. A recipient string for a future
        // ~1 KiB key would exceed that cap; the spec explicitly lifts
        // it to 20,000 (`FORMAT.md` §7.1). This test locks in that
        // our `Bech32V1` Checksum impl actually applies the lifted
        // cap on both the encode and the strict-variant decode paths.
        let large_key = vec![0xA5u8; 1024];
        let s = encode_recipient_string("future", &large_key).unwrap();
        assert!(
            s.len() > 1023,
            "expected encoded length > 1023, got {}",
            s.len()
        );
        // Caller raises the local cap to accept the larger string.
        let decoded = decode_recipient_string(&s, RECIPIENT_STRING_LEN_MAX).unwrap();
        assert_eq!(decoded.type_name, "future");
        assert_eq!(decoded.key_material, large_key);
    }

    #[test]
    fn encoded_string_is_lowercase() {
        let s = encode_recipient_string("x25519", &x25519_key()).unwrap();
        assert!(s.chars().all(|c| !c.is_ascii_uppercase()));
    }

    #[test]
    fn encode_rejects_malformed_type_name() {
        match encode_recipient_string("X25519", &x25519_key()) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedTypeName)) => {}
            other => panic!("expected MalformedTypeName for uppercase, got {other:?}"),
        }
    }

    #[test]
    fn encode_rejects_oversized_key_material() {
        let oversize = vec![0u8; (KEY_MATERIAL_LEN_MAX as usize) + 1];
        match encode_recipient_string("x25519", &oversize) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => panic!("expected MalformedPublicKey, got {other:?}"),
        }
    }

    #[test]
    fn decode_rejects_uppercase_input() {
        let s = encode_recipient_string("x25519", &x25519_key()).unwrap();
        let upper = s.to_uppercase();
        match decode_recipient_string(&upper, RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => panic!("expected MalformedPublicKey for uppercase, got {other:?}"),
        }
    }

    #[test]
    fn decode_rejects_local_cap_with_typed_variant() {
        // Per `FORMAT.md` §3.2, a local-cap exceedance must surface
        // as a distinct resource-cap error rather than a generic
        // malformed-file error or a string-tagged generic.
        // `RecipientStringCapExceeded` is the typed counterpart of
        // `RecipientBodyCapExceeded` for recipient strings: callers
        // can match on the variant and read both `input_chars` and
        // `local_cap` programmatically.
        let s = encode_recipient_string("x25519", &x25519_key()).unwrap();
        match decode_recipient_string(&s, 10) {
            Err(CryptoError::RecipientStringCapExceeded {
                input_chars,
                local_cap,
            }) => {
                assert_eq!(input_chars as usize, s.len());
                assert_eq!(local_cap, 10);
            }
            other => panic!("expected RecipientStringCapExceeded, got {other:?}"),
        }
    }

    /// `FORMAT.md` §7 caps a recipient string at 20,000 characters, so
    /// a longer string is malformed rather than over a resource cap,
    /// even when the caller raised its cap to the structural ceiling.
    #[test]
    fn decode_rejects_above_structural_ceiling_as_malformed() {
        let s = format!("fcr1{}", "q".repeat(RECIPIENT_STRING_LEN_MAX));
        assert!(s.len() > RECIPIENT_STRING_LEN_MAX);
        match decode_recipient_string(&s, RECIPIENT_STRING_LEN_MAX) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => panic!("expected MalformedPublicKey above the ceiling, got {other:?}"),
        }
    }

    /// Bech32 is ASCII-only, so non-ASCII text is not a recipient
    /// string at all and rejects as a malformed public key. The
    /// companion test below covers why that check runs before the
    /// length cap.
    #[test]
    fn decode_rejects_non_ascii_before_cap_check() {
        let s = "fcr1日本語";
        match decode_recipient_string(s, RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => panic!("expected MalformedPublicKey for non-ASCII, got {other:?}"),
        }
    }

    /// `decode_recipient_string` advertises `input_chars` in its cap
    /// diagnostic, but `str::len()` is bytes. A non-ASCII string whose
    /// byte length exceeds the cap while its char count does not would
    /// therefore be reported as `RecipientStringCapExceeded`; the ASCII
    /// check runs first, so the cap variant never fires here.
    #[test]
    fn decode_rejects_non_ascii_with_byte_length_above_cap_as_malformed() {
        // 8 chars × 3 bytes each = 24 bytes. Cap of 10 chars would let
        // 8 chars through if we counted chars, but the byte length is
        // 24 > 10. Either way the answer must be `MalformedPublicKey`,
        // never `RecipientStringCapExceeded`, because the input is not
        // ASCII.
        let s = "日本語日本語日本";
        assert_eq!(s.chars().count(), 8);
        assert_eq!(s.len(), 24);
        match decode_recipient_string(s, 10) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => panic!("expected MalformedPublicKey for non-ASCII, got {other:?}"),
        }
    }

    #[test]
    fn decode_rejects_wrong_hrp() {
        // Build a syntactically valid Bech32 string with a different HRP.
        let other_hrp = Hrp::parse_unchecked("foo");
        let data = b"abcdefghijklmnopqrstuvwxyz0123";
        let s = bech32::encode::<Bech32>(other_hrp, data).unwrap();
        match decode_recipient_string(&s, RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => panic!("expected MalformedPublicKey for a wrong HRP, got {other:?}"),
        }
    }

    #[test]
    fn decode_rejects_invalid_bech32() {
        match decode_recipient_string(
            "fcr1notavalidbech32",
            RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT,
        ) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => panic!("expected MalformedPublicKey for invalid Bech32, got {other:?}"),
        }
    }

    #[test]
    fn decode_rejects_bech32m_strings() {
        // FORMAT.md §7 mandates strict Bech32 (BIP 173) and rejects
        // Bech32m. Without this test, a regression that swapped
        // `CheckedHrpstring::new::<Bech32V1>` for the variant-permissive
        // `bech32::decode` would silently accept Bech32m strings —
        // Bech32 (TARGET_RESIDUE = 1) and Bech32m (TARGET_RESIDUE =
        // 0x2bc830a3) are mutually distinguishable, and confusing them
        // downstream is exactly the variant-confusion bug `Bech32V1` is
        // here to prevent.
        let key = x25519_key();
        let cs = compute_checksum(PUBLIC_KEY_VERSION, b"x25519", &key);
        let mut data = Vec::new();
        data.push(PUBLIC_KEY_VERSION);
        data.extend_from_slice(&6u16.to_be_bytes());
        data.extend_from_slice(&32u32.to_be_bytes());
        data.extend_from_slice(b"x25519");
        data.extend_from_slice(&key);
        data.extend_from_slice(&cs);
        let bech32m = bech32::encode::<bech32::Bech32m>(RECIPIENT_HRP, &data).unwrap();
        match decode_recipient_string(&bech32m, RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => panic!("expected MalformedPublicKey for Bech32m, got {other:?}"),
        }
    }

    #[test]
    fn decode_rejects_non_utf8_type_name_bytes() {
        // The Bech32 alphabet is ASCII, but data bytes inside the typed
        // payload (after the 5-to-8 expansion) can be arbitrary.
        // Non-UTF-8 type_name bytes must surface as `MalformedTypeName`
        // via `std::str::from_utf8`, not silently flow into
        // `validate_type_name_grammar` (which expects `&str`).
        let mut data = Vec::new();
        data.push(PUBLIC_KEY_VERSION);
        data.extend_from_slice(&6u16.to_be_bytes());
        data.extend_from_slice(&0u32.to_be_bytes());
        data.extend_from_slice(&[0xFFu8; 6]); // non-UTF-8 type_name region
        data.extend_from_slice(&[0u8; PUBLIC_KEY_CHECKSUM_SIZE]);
        let s = bech32::encode::<Bech32V1>(RECIPIENT_HRP, &data).unwrap();
        match decode_recipient_string(&s, RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedTypeName)) => {}
            other => panic!("expected MalformedTypeName for non-UTF-8, got {other:?}"),
        }
    }

    #[test]
    fn decode_rejects_internal_checksum_mismatch() {
        // Encode a valid string, decode at the Bech32 layer, flip a
        // bit inside the type_name region (within the lowercase ASCII
        // grammar so validate_type_name_grammar still passes), re-encode at
        // the Bech32 layer with a fresh outer checksum. The inner
        // SHA3-256 checksum, computed from the *original* type_name,
        // will not match the modified type_name → MalformedPublicKey.
        let key = x25519_key();
        let original = encode_recipient_string("x25519", &key).unwrap();
        let checked = CheckedHrpstring::new::<Bech32>(&original).unwrap();
        let mut data: Vec<u8> = checked.byte_iter().collect();
        // type_name starts at offset PAYLOAD_HEADER_SIZE (= 7 = version
        // byte + type_name_len + key_material_len). Original byte is 'x'
        // (0x78). Flip bit 0 to get 'y' (0x79).
        data[PAYLOAD_HEADER_SIZE] ^= 0x01;
        let tampered = bech32::encode::<Bech32>(RECIPIENT_HRP, &data).unwrap();
        match decode_recipient_string(&tampered, RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => {
                panic!("expected MalformedPublicKey for inner-checksum mismatch, got {other:?}")
            }
        }
    }

    #[test]
    fn decode_rejects_truncated_payload() {
        // Build a payload that's too short to contain the typed
        // header + checksum. This exercises the early structural
        // length check in `decode_recipient_string`.
        let too_short = vec![0u8; PAYLOAD_HEADER_SIZE + PUBLIC_KEY_CHECKSUM_SIZE - 1];
        let s = bech32::encode::<Bech32>(RECIPIENT_HRP, &too_short).unwrap();
        match decode_recipient_string(&s, RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => panic!("expected MalformedPublicKey for truncated, got {other:?}"),
        }
    }

    #[test]
    fn decode_rejects_zero_type_name_len() {
        let mut data = Vec::new();
        data.push(PUBLIC_KEY_VERSION);
        data.extend_from_slice(&0u16.to_be_bytes()); // type_name_len = 0
        data.extend_from_slice(&0u32.to_be_bytes()); // key_material_len = 0
        data.extend_from_slice(&[0u8; PUBLIC_KEY_CHECKSUM_SIZE]);
        let s = bech32::encode::<Bech32>(RECIPIENT_HRP, &data).unwrap();
        match decode_recipient_string(&s, RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => panic!("expected MalformedPublicKey for zero type_name_len, got {other:?}"),
        }
    }

    /// `type_name_len > TYPE_NAME_MAX_LEN` is rejected by the structural
    /// length check before any UTF-8 / grammar work.
    #[test]
    fn decode_rejects_overlong_type_name_len() {
        let mut data = Vec::new();
        data.push(PUBLIC_KEY_VERSION);
        data.extend_from_slice(&((TYPE_NAME_MAX_LEN as u16) + 1).to_be_bytes());
        data.extend_from_slice(&0u32.to_be_bytes());
        data.extend_from_slice(&[0u8; PUBLIC_KEY_CHECKSUM_SIZE]);
        let s = bech32::encode::<Bech32>(RECIPIENT_HRP, &data).unwrap();
        match decode_recipient_string(&s, RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => panic!("expected MalformedPublicKey, got {other:?}"),
        }
    }

    #[test]
    fn decode_rejects_oversized_key_material_len() {
        let mut data = Vec::new();
        data.push(PUBLIC_KEY_VERSION);
        data.extend_from_slice(&6u16.to_be_bytes());
        data.extend_from_slice(&(KEY_MATERIAL_LEN_MAX + 1).to_be_bytes());
        data.extend_from_slice(b"x25519");
        data.extend_from_slice(&[0u8; PUBLIC_KEY_CHECKSUM_SIZE]);
        let s = bech32::encode::<Bech32>(RECIPIENT_HRP, &data).unwrap();
        match decode_recipient_string(&s, RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => panic!("expected MalformedPublicKey, got {other:?}"),
        }
    }

    #[test]
    fn decode_rejects_total_size_mismatch() {
        // Header claims type_name_len=6, key_material_len=32 →
        // expected total = 7 + 6 + 32 + 16 = 61. Provide 61 + 1 bytes.
        let mut data = Vec::new();
        data.push(PUBLIC_KEY_VERSION);
        data.extend_from_slice(&6u16.to_be_bytes());
        data.extend_from_slice(&32u32.to_be_bytes());
        data.extend_from_slice(b"x25519");
        data.extend(std::iter::repeat_n(0u8, 32));
        data.extend(std::iter::repeat_n(0u8, PUBLIC_KEY_CHECKSUM_SIZE));
        data.push(0); // extra trailing byte
        let s = bech32::encode::<Bech32>(RECIPIENT_HRP, &data).unwrap();
        match decode_recipient_string(&s, RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => panic!("expected MalformedPublicKey for total mismatch, got {other:?}"),
        }
    }

    #[test]
    fn decode_rejects_malformed_type_name_grammar() {
        // type_name "X25519" passes the structural lengths but fails
        // validate_type_name_grammar (uppercase). Compute the inner checksum
        // for "X25519" first so the only thing left to fail is grammar.
        let key = x25519_key();
        let cs = compute_checksum(PUBLIC_KEY_VERSION, b"X25519", &key);
        let mut data = Vec::new();
        data.push(PUBLIC_KEY_VERSION);
        data.extend_from_slice(&6u16.to_be_bytes());
        data.extend_from_slice(&32u32.to_be_bytes());
        data.extend_from_slice(b"X25519");
        data.extend_from_slice(&key);
        data.extend_from_slice(&cs);
        let s = bech32::encode::<Bech32>(RECIPIENT_HRP, &data).unwrap();
        // Bech32 itself round-trips "fcr1..." in lowercase regardless
        // of input data, so the lowercase check at decode passes.
        match decode_recipient_string(&s, RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedTypeName)) => {}
            other => panic!("expected MalformedTypeName for uppercase, got {other:?}"),
        }
    }

    /// `FORMAT.md` §7 requires writers to apply the same X25519 checks
    /// readers apply, so the writer cannot mint a recipient string or a
    /// fingerprint for material a reader would refuse.
    #[test]
    fn writer_applies_x25519_ingress_rules() {
        let mut alias = x25519_key();
        alias[31] |= 0x80;
        for material in [[0u8; 32], alias] {
            match encode_recipient_string(X25519_TYPE_NAME, &material) {
                Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
                other => panic!("expected the encoder to reject the material, got {other:?}"),
            }
            match fingerprint_hex(X25519_TYPE_NAME, &material) {
                Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
                other => panic!("expected the fingerprint to reject the material, got {other:?}"),
            }
        }
        // Wrong length is refused too: §7 fixes X25519 material at 32 bytes.
        match encode_recipient_string(X25519_TYPE_NAME, &[0x33u8; 31]) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => panic!("expected the encoder to reject 31-byte material, got {other:?}"),
        }
    }

    #[test]
    fn fingerprint_is_deterministic() {
        let key = x25519_key();
        let a = fingerprint_bytes("x25519", &key).unwrap();
        let b = fingerprint_bytes("x25519", &key).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn fingerprint_separates_type_name_namespace() {
        // Same key bytes under different type_names must produce
        // different fingerprints. Catches a regression where the
        // type_name input is silently ignored.
        let key = x25519_key();
        let a = fingerprint_bytes("x25519", &key).unwrap();
        let b = fingerprint_bytes("y25519", &key).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn fingerprint_is_independent_of_checksum_domain() {
        // The fingerprint hash must not include the checksum domain
        // string (fingerprint identity vs internal checksum are
        // distinct concerns). Asserting the exact bytes here guards
        // against an accidental drift where the fingerprint helper
        // routes through `compute_checksum`'s domain.
        let key = x25519_key();
        let mut hasher = Sha3_256::new();
        hasher.update(b"x25519");
        hasher.update([0x00]);
        hasher.update(key);
        let expected: [u8; 32] = hasher.finalize().into();
        assert_eq!(fingerprint_bytes("x25519", &key).unwrap(), expected);
    }

    #[test]
    fn fingerprint_hex_is_64_lowercase_chars() {
        let hex = fingerprint_hex("x25519", &x25519_key()).unwrap();
        assert_eq!(hex.len(), 64);
        assert!(
            hex.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        );
    }

    #[test]
    fn checksum_domain_is_canonical() {
        // Pin the wire bytes — the domain is part of every encoded
        // recipient string's inner checksum. A typo here invalidates
        // every existing fixture.
        assert_eq!(
            PUBLIC_KEY_CHECKSUM_DOMAIN,
            b"ferrocrypt/v1/public-key/checksum"
        );
    }

    #[test]
    fn recipient_hrp_is_canonical() {
        assert_eq!(RECIPIENT_HRP.as_str(), "fcr");
    }

    #[test]
    fn key_material_len_max_fits_within_spec_ceiling() {
        // The derived `KEY_MATERIAL_LEN_MAX` must be such that a
        // worst-case payload (max-length type_name + max-length
        // key_material) encodes within the 20,000-char spec ceiling.
        // Locks in the const-fn derivation so a future bump of
        // `RECIPIENT_STRING_LEN_MAX` or `TYPE_NAME_MAX_LEN` doesn't
        // silently let us emit out-of-spec strings.
        let big_type_name = "a".repeat(TYPE_NAME_MAX_LEN);
        let big_key = vec![0xA5u8; KEY_MATERIAL_LEN_MAX as usize];
        let s = encode_recipient_string(&big_type_name, &big_key).unwrap();
        assert!(
            s.len() <= RECIPIENT_STRING_LEN_MAX,
            "encoded length {} exceeds spec ceiling {}",
            s.len(),
            RECIPIENT_STRING_LEN_MAX
        );
        // And one byte more on the key must be rejected at our
        // structural layer (before bech32 ever runs).
        let one_too_big = vec![0u8; (KEY_MATERIAL_LEN_MAX as usize) + 1];
        match encode_recipient_string(&big_type_name, &one_too_big) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => panic!("expected MalformedPublicKey for key_material > cap, got {other:?}"),
        }
    }

    /// Spec/code agreement pin: `FORMAT.md` §7 specifies the structural
    /// `key_material_len` cap as `12,215`, derived from the 20,000-char
    /// recipient-string ceiling, the 7-byte typed-payload header, the
    /// 16-byte internal checksum, and the 255-byte max `type_name`. If
    /// any upstream constant moves and the const-fn derivation changes,
    /// either FORMAT.md §7 must be updated alongside it or this test
    /// fails — preventing silent drift between the spec text and the
    /// implementation's enforced cap.
    #[test]
    fn key_material_len_max_matches_spec_text() {
        assert_eq!(KEY_MATERIAL_LEN_MAX, 12_215);
    }

    /// Pin the structural ingress reject for the all-zero X25519 public
    /// key. Three paths exist for materialising a `PublicKey` (raw
    /// bytes, Bech32 string, on-disk file); each must reject the
    /// degenerate value at construction so a downstream consumer
    /// cannot inherit it. The ECDH-time check inside
    /// [`crate::recipient::x25519::wrap`] / `unwrap` remains as
    /// defense-in-depth for other small-order points.
    #[test]
    fn public_key_from_bytes_rejects_all_zero() {
        match PublicKey::from_x25519_bytes([0u8; 32]) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => panic!("expected MalformedPublicKey for all-zero public_key, got {other:?}"),
        }
    }

    #[test]
    fn public_key_from_recipient_string_rejects_all_zero() {
        let s = encode_recipient_string_unchecked(X25519_TYPE_NAME, &[0u8; 32]).unwrap();
        match PublicKey::from_recipient_string(&s) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => {
                panic!("expected MalformedPublicKey for all-zero recipient string, got {other:?}")
            }
        }
    }

    /// Key material long enough to put a recipient string above
    /// [`KeyReadLimits::RECIPIENT_STRING_CHARS_DEFAULT`].
    const OVER_DEFAULT_CAP_MATERIAL_LEN: usize =
        KeyReadLimits::RECIPIENT_STRING_CHARS_DEFAULT as usize;

    /// A key type with larger material than the native ones produces a
    /// recipient string above the default local cap. [`KeyReadLimits`] lets a
    /// caller read such a key: under the default cap the length check
    /// rejects it, and under a raised cap decoding reaches the
    /// key-type check. Both `PublicKey` ingress paths honour the cap.
    #[test]
    fn key_read_limits_raise_the_recipient_string_cap() {
        let long =
            encode_recipient_string("future", &[0x11u8; OVER_DEFAULT_CAP_MATERIAL_LEN]).unwrap();
        assert!(long.len() > KeyReadLimits::RECIPIENT_STRING_CHARS_DEFAULT as usize);
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("public.key");
        std::fs::write(&path, format!("{long}\n")).unwrap();
        let raised =
            KeyReadLimits::default().max_recipient_string_chars(u32::try_from(long.len()).unwrap());

        for capped in [
            PublicKey::from_key_file(&path).map(|_| ()),
            PublicKey::from_recipient_string(&long).map(|_| ()),
        ] {
            match capped {
                Err(CryptoError::RecipientStringCapExceeded { input_chars, .. }) => {
                    assert_eq!(input_chars as usize, long.len());
                }
                other => panic!("expected the default cap to reject, got {other:?}"),
            }
        }

        for reached in [
            PublicKey::from_key_file_with_limits(&path, raised).map(|_| ()),
            PublicKey::from_recipient_string_with_limits(&long, raised).map(|_| ()),
        ] {
            match reached {
                Err(CryptoError::UnsupportedKeyType { type_name }) => {
                    assert_eq!(type_name, "future");
                }
                other => {
                    panic!("expected the raised cap to reach the key-type check, got {other:?}")
                }
            }
        }
    }

    /// [`crate::validate_public_key_file`] validates against the
    /// structural maxima, like its private-key companion: a recipient
    /// string above the default reader cap reaches the key-type check
    /// instead of stopping at the cap.
    #[test]
    fn validate_public_key_file_runs_at_the_structural_maxima() {
        let long =
            encode_recipient_string("future", &[0x11u8; OVER_DEFAULT_CAP_MATERIAL_LEN]).unwrap();
        assert!(long.len() > KeyReadLimits::RECIPIENT_STRING_CHARS_DEFAULT as usize);
        let tmp = tempfile::TempDir::new().unwrap();
        let path = tmp.path().join("public.key");
        std::fs::write(&path, format!("{long}\n")).unwrap();
        match crate::validate_public_key_file(&path) {
            Err(CryptoError::UnsupportedKeyType { type_name }) => {
                assert_eq!(type_name, "future");
            }
            other => panic!("expected UnsupportedKeyType(future), got {other:?}"),
        }
    }

    #[test]
    fn read_public_key_rejects_all_zero_on_disk() {
        let s = encode_recipient_string_unchecked(X25519_TYPE_NAME, &[0u8; 32]).unwrap();
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), s.as_bytes()).unwrap();
        match read_public_key(tmp.path(), KeyReadLimits::default()) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => {
                panic!("expected MalformedPublicKey for all-zero on-disk public key, got {other:?}")
            }
        }
    }

    /// A `public.key` past the file-read cap is refused as
    /// `malformed_public_key` before its content is parsed, as `FORMAT.md`
    /// §7.1 requires. Pins the over-cap branch of `read_file_capped` at a
    /// real call site.
    #[test]
    fn read_public_key_rejects_a_file_above_the_read_cap() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), vec![b'q'; PUBLIC_KEY_FILE_READ_CAP_BYTES + 1]).unwrap();
        match read_public_key(tmp.path(), KeyReadLimits::default()) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => panic!("expected MalformedPublicKey above the read cap, got {other:?}"),
        }
    }

    /// A high-bit alias is a non-canonical RFC 7748 encoding of a valid
    /// key. Every ingress must reject it (`FORMAT.md` §2.4 / §7) so one
    /// curve point cannot acquire a second recipient string or
    /// fingerprint, and so encryption cannot bind bytes the matching
    /// private key would never reproduce.
    #[test]
    fn public_key_ingress_rejects_non_canonical_alias() {
        let mut alias = x25519_key();
        alias[31] |= 0x80;

        match PublicKey::from_x25519_bytes(alias) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => panic!("from_x25519_bytes must reject a non-canonical alias, got {other:?}"),
        }

        let s = encode_recipient_string_unchecked(X25519_TYPE_NAME, &alias).unwrap();
        match PublicKey::from_recipient_string(&s) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => {
                panic!("from_recipient_string must reject a non-canonical alias, got {other:?}")
            }
        }

        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), s.as_bytes()).unwrap();
        match read_public_key(tmp.path(), KeyReadLimits::default()) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => panic!("read_public_key must reject a non-canonical alias, got {other:?}"),
        }
    }

    /// `PublicKey::from_x25519_bytes` carries no suite marker on the input, so
    /// it must tag the resulting value with the current writer suite
    /// (`WRITER_KEYPAIR_SUITE`, crate-internal). This pins audit finding 2:
    /// a future build that drops an older suite cannot use raw bytes to create
    /// a `PublicKey` for the dropped suite; every `from_x25519_bytes` value tags as
    /// the writer.
    #[test]
    fn from_bytes_pins_writer_keypair_suite() {
        let pk = PublicKey::from_x25519_bytes(x25519_key()).unwrap();
        let resolved = &pk.resolved;
        assert_eq!(resolved.suite, WRITER_KEYPAIR_SUITE);
        assert_eq!(resolved.material.as_bytes(), x25519_key());
    }

    /// `PublicKey::from_recipient_string` recovers the keypair suite
    /// from the wire-version byte of the input string and stores it on
    /// the resulting value. Re-encoding via
    /// `PublicKey::to_recipient_string` emits the original suite's
    /// wire-version byte — today V1 == writer so the round-trip is
    /// byte-identical, but the structural pin guarantees a future V2
    /// build that still supports V1 will not silently reserialize V1
    /// strings as V2. Closes audit finding 3.
    ///
    /// Sources the input via `encode_recipient_string_for_suite` with
    /// an explicit `KeypairSuite::V1` so the test pins V1-round-trips-V1
    /// regardless of which suite is `WRITER_KEYPAIR_SUITE` in a future
    /// build. Sourcing from the writer-default `encode_recipient_string`
    /// would collapse to "writer-round-trips-writer" today and fail
    /// with a misleading assertion in a V2 build that still supports V1.
    #[test]
    fn from_recipient_string_preserves_suite_in_round_trip() {
        let key = x25519_key();
        let original =
            encode_recipient_string_for_suite(KeypairSuite::V1, X25519_TYPE_NAME, &key).unwrap();
        let pk = PublicKey::from_recipient_string(&original).unwrap();
        let resolved = &pk.resolved;
        assert_eq!(resolved.suite, KeypairSuite::V1);
        assert_eq!(resolved.material.as_bytes(), key);
        let re_encoded = pk.to_recipient_string().unwrap();
        assert_eq!(re_encoded, original);
    }

    /// Accepts canonical content with or without the optional trailing
    /// `LF`, and resolves both forms identically. Key generation writes
    /// the `LF` form, so losing either arm would make the reader reject
    /// the writer's own output.
    #[test]
    fn parse_public_key_file_accepts_optional_trailing_newline() {
        let key = x25519_key();
        let recipient = encode_recipient_string(X25519_TYPE_NAME, &key).unwrap();
        let bare =
            parse_public_key_file_bytes(recipient.as_bytes(), KeyReadLimits::default()).unwrap();
        let with_newline = parse_public_key_file_bytes(
            format!("{recipient}\n").as_bytes(),
            KeyReadLimits::default(),
        )
        .unwrap();
        assert_eq!(bare.material.as_bytes(), key);
        assert_eq!(with_newline.material.as_bytes(), key);
        assert_eq!(bare.suite, with_newline.suite);
    }

    /// Rejects ASCII whitespace other than the single optional trailing
    /// `LF`, including CRLF line endings.
    #[test]
    fn parse_public_key_file_rejects_non_canonical_whitespace() {
        let recipient = encode_recipient_string(X25519_TYPE_NAME, &x25519_key()).unwrap();
        let cases = [
            format!(" {recipient}"),
            format!("{recipient} "),
            format!("{recipient}\t"),
            format!("{recipient}\r\n"),
            format!("{recipient}\n\n"),
            format!("\n{recipient}\n"),
            format!("{}\n", recipient.replace("fcr1", "fcr1 ")),
        ];
        for content in cases {
            match parse_public_key_file_bytes(content.as_bytes(), KeyReadLimits::default()) {
                Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
                other => panic!("expected MalformedPublicKey for {content:?}, got {other:?}"),
            }
        }
    }

    /// Text over the recipient-string cap is refused for its length, whatever
    /// ASCII whitespace it holds, by the file reader as by the string reader:
    /// ASCII whitespace is a character the Bech32 grammar refuses, and
    /// `FORMAT.md` §7 applies the cap before any Bech32 rule. Only one final
    /// LF is removed from a file, so every other LF and CR counts as text.
    #[test]
    fn over_cap_text_with_whitespace_is_refused_for_its_length_by_both_readers() {
        let over_cap =
            encode_recipient_string("future", &[0x11u8; OVER_DEFAULT_CAP_MATERIAL_LEN]).unwrap();
        let limits = KeyReadLimits::default();
        assert!(over_cap.len() > limits.recipient_string_chars());
        let mut tab_inside = over_cap.clone();
        tab_inside.insert(over_cap.len() / 2, '\t');
        for text in [
            format!(" {over_cap}"),
            format!("{over_cap} "),
            format!("{over_cap}\r"),
            format!("{over_cap}\r\n"),
            format!("{over_cap}\n\n"),
            tab_inside,
        ] {
            match parse_public_key_file_bytes(text.as_bytes(), limits) {
                Err(CryptoError::RecipientStringCapExceeded { .. }) => {}
                other => panic!("file reader, {text:?}: expected the cap error, got {other:?}"),
            }
            match PublicKey::from_recipient_string_with_limits(&text, limits) {
                Err(CryptoError::RecipientStringCapExceeded { .. }) => {}
                other => panic!("string reader, {text:?}: expected the cap error, got {other:?}"),
            }
        }
    }

    /// Rejects empty content as a malformed public key.
    #[test]
    fn parse_public_key_file_rejects_empty_content() {
        match parse_public_key_file_bytes(b"", KeyReadLimits::default()) {
            Err(CryptoError::InvalidFormat(FormatDefect::MalformedPublicKey)) => {}
            other => panic!("expected MalformedPublicKey for empty content, got {other:?}"),
        }
    }

    /// Routes a binary `private.key` to the wrong-kind diagnostic
    /// instead of the UTF-8 decode error its bytes would otherwise
    /// produce.
    #[test]
    fn parse_public_key_file_rejects_private_key_bytes() {
        let private_key = b"FCR\0\x01K\x00\x00\x00\x06";
        match parse_public_key_file_bytes(private_key, KeyReadLimits::default()) {
            Err(CryptoError::InvalidFormat(FormatDefect::WrongKeyFileType)) => {}
            other => panic!("expected WrongKeyFileType for private.key bytes, got {other:?}"),
        }
    }

    /// Classifies unrelated non-UTF-8 bytes as not a key file.
    #[test]
    fn parse_public_key_file_rejects_non_utf8_content() {
        match parse_public_key_file_bytes(&[0xFF, 0xFE, 0x00, 0x80], KeyReadLimits::default()) {
            Err(CryptoError::InvalidFormat(FormatDefect::NotAKeyFile)) => {}
            other => panic!("expected NotAKeyFile for non-UTF-8 content, got {other:?}"),
        }
    }

    /// A valid recipient of an unknown key type is the planned
    /// forward-compatibility case from `FORMAT.md` §11, so the file and
    /// string surfaces both report `UnsupportedKeyType` naming the
    /// type, never a malformed-input class.
    #[test]
    fn parse_public_key_file_rejects_non_x25519_recipient() {
        let recipient = encode_recipient_string("future", &[0x11u8; 32]).unwrap();
        match parse_public_key_file_bytes(recipient.as_bytes(), KeyReadLimits::default()) {
            Err(CryptoError::UnsupportedKeyType { type_name }) => {
                assert_eq!(type_name, "future");
            }
            other => panic!("expected UnsupportedKeyType for non-X25519 type, got {other:?}"),
        }
        match decode_x25519_recipient(&recipient) {
            Err(CryptoError::UnsupportedKeyType { type_name }) => {
                assert_eq!(type_name, "future");
            }
            other => panic!("expected UnsupportedKeyType on the string surface, got {other:?}"),
        }
    }

    /// `read_public_key` (the on-disk reader behind
    /// `PublicKey::from_key_file`) preserves the recovered keypair
    /// suite alongside the 32 bytes, mirroring
    /// `from_recipient_string`'s suite-preservation rule for the file
    /// surface. Closes audit finding 3 for the on-disk path. Sources
    /// the on-disk string via the suite-explicit encoder for the same
    /// future-build robustness as
    /// `from_recipient_string_preserves_suite_in_round_trip`.
    #[test]
    fn read_public_key_preserves_keypair_suite() {
        let key = x25519_key();
        let s =
            encode_recipient_string_for_suite(KeypairSuite::V1, X25519_TYPE_NAME, &key).unwrap();
        let tmp = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(tmp.path(), s.as_bytes()).unwrap();
        let resolved = read_public_key(tmp.path(), KeyReadLimits::default()).unwrap();
        assert_eq!(resolved.suite, KeypairSuite::V1);
        assert_eq!(resolved.material.as_bytes(), key);
    }

    /// `to_recipient_string` for a `from_x25519_bytes`-built `PublicKey`
    /// emits the writer suite's wire-version byte at offset 0. Pairs
    /// with `from_bytes_pins_writer_keypair_suite` to lock in the rule
    /// that raw-bytes ingress always re-emits as the current writer.
    #[test]
    fn from_bytes_to_recipient_string_uses_writer_suite_wire_byte() {
        let pk = PublicKey::from_x25519_bytes(x25519_key()).unwrap();
        let s = pk.to_recipient_string().unwrap();
        let decoded = decode_recipient_string(&s, RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT).unwrap();
        assert_eq!(decoded.keypair_suite, WRITER_KEYPAIR_SUITE);
    }

    /// Cross-suite encode pin: `encode_recipient_string_for_suite`
    /// emits the supplied suite's wire-version byte at offset 0, not
    /// the current writer's. Today both arms collapse to V1, but the
    /// structural pin guards against a future regression that quietly
    /// hard-codes `WRITER_KEYPAIR_SUITE` inside the suite-explicit
    /// helper.
    #[test]
    fn encode_recipient_string_for_suite_emits_supplied_suite() {
        let key = x25519_key();
        let s =
            encode_recipient_string_for_suite(KeypairSuite::V1, X25519_TYPE_NAME, &key).unwrap();
        let decoded = decode_recipient_string(&s, RECIPIENT_STRING_LEN_LOCAL_CAP_DEFAULT).unwrap();
        assert_eq!(decoded.keypair_suite, KeypairSuite::V1);
    }
}
