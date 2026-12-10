//! Public façade for encryption, decryption, and key generation.
//!
//! This module translates public types ([`Encryptor`], [`Decryptor`],
//! [`PublicKey`], [`PrivateKey`]) into internal protocol-level calls. It
//! does not derive keys, build headers, compute MACs, or emit progress
//! events directly; that work lives in [`crate::protocol`] and the
//! supporting modules.
//!
//! ## Recipient model
//!
//! - `Encryptor::with_passphrase` — exactly one `argon2id` recipient
//!   (`MixingPolicy::Exclusive`).
//! - `Encryptor::with_public_key` / `with_public_keys` — one or more
//!   public-key recipients of one [`KeyType`]: `x25519`
//!   (`MixingPolicy::PublicKeyMixable`) or `x25519-mlkem768` (the
//!   post-quantum class). Empty lists reject as
//!   [`CryptoError::EmptyRecipientList`]; lists that mix the two key types
//!   reject as [`CryptoError::IncompatibleRecipients`].
//!
//! ## Decryptor type-safety
//!
//! [`Decryptor::open`] inspects the file's recipient list without
//! cryptographic work and returns a typed variant: [`Decryptor::Passphrase`]
//! for files sealed with a passphrase, [`Decryptor::PrivateKey`] for files
//! sealed to public keys. Each variant's `decrypt` method accepts only the
//! credentials that variant can use, so a mismatched-credential call — for
//! example, passing a [`PrivateKey`] to a passphrase-sealed file — is a compile
//! error rather than a runtime "no supported recipient" failure.

use std::path::{Path, PathBuf};

use crate::passphrase::Passphrase;

use crate::archive::{self, ArchiveLimits, IncompleteOutputPolicy};
use crate::container::HeaderReadLimits;
use crate::crypto::kdf::{KdfLimit, KdfParams};
use crate::error::{sanitize_path_for_display, sanitize_readable_path_for_display};
use crate::format;
use crate::fs::paths;
use crate::key::KeyType;
use crate::key::limits::KeyReadLimits;
use crate::key::private::PrivateKey;
use crate::key::public::{PublicKey, PublicKeyMaterial};
use crate::protocol;
use crate::recipient;
use crate::recipient::native::OpenedKeyFile;
use crate::recipient::policy::{NativeRecipientType, enforce_native_mixing_policy};
use crate::recipient::{x25519, x25519_mlkem768};
use crate::{
    AuthenticatedRecipientMode, CryptoError, DecryptOutcome, ENCRYPTED_EXTENSION, EncryptOutcome,
    KeyGenOutcome, ProgressEvent, UnauthenticatedRecipientMode,
};

// ─── Encryptor ─────────────────────────────────────────────────────────────

/// Builder-style entry point for encryption.
///
/// Pick the recipient kind via the constructor — passphrase
/// ([`Encryptor::with_passphrase`]) or one or more public keys
/// ([`Encryptor::with_public_key`], [`Encryptor::with_public_keys`]).
/// Then optionally set an explicit output path
/// ([`Encryptor::save_as`]) or override archive resource caps
/// ([`Encryptor::archive_limits`]). Finalize with
/// [`Encryptor::write`], which streams plaintext through the FCA
/// archive layer and XChaCha20-Poly1305 STREAM-BE32 directly to disk.
///
/// # Examples
///
/// These examples assume the input paths and `./out` directory exist and
/// the output names are unused.
///
/// Passphrase:
///
/// ```no_run
/// use ferrocrypt::{Encryptor, Passphrase};
/// let pass = Passphrase::new("correct horse battery staple");
/// let outcome = Encryptor::with_passphrase(pass)
///     .write("./payload", "./out", |ev| eprintln!("{ev}"))?;
/// println!("Encrypted to {}", outcome.output_path.display());
/// # Ok::<(), ferrocrypt::CryptoError>(())
/// ```
///
/// Single public-key recipient:
///
/// ```no_run
/// use ferrocrypt::{Encryptor, PublicKey};
/// let pk = PublicKey::from_key_file("./keys/public.key")?;
/// let outcome = Encryptor::with_public_key(pk)
///     .write("./payload", "./out", |ev| eprintln!("{ev}"))?;
/// # Ok::<(), ferrocrypt::CryptoError>(())
/// ```
///
/// Multiple public-key recipients:
///
/// ```no_run
/// use ferrocrypt::{Encryptor, PublicKey};
/// let alice = PublicKey::from_key_file("./alice/public.key")?;
/// let bob = PublicKey::from_key_file("./bob/public.key")?;
/// let outcome = Encryptor::with_public_keys([alice, bob])?
///     .write("./payload", "./out", |ev| eprintln!("{ev}"))?;
/// # Ok::<(), ferrocrypt::CryptoError>(())
/// ```
#[derive(Debug)]
#[non_exhaustive]
pub struct Encryptor {
    state: EncryptorState,
    save_as: Option<PathBuf>,
    archive_limits: Option<ArchiveLimits>,
    kdf_params: Option<KdfParams>,
    header_read_limits: Option<HeaderReadLimits>,
    kdf_limit: Option<KdfLimit>,
}

#[derive(Debug)]
enum EncryptorState {
    Passphrase(Passphrase),
    Recipients(Vec<PublicKey>),
}

/// Collects recipients up to the format's structural count limit.
///
/// Reads at most one item beyond the limit, so even an infinite iterator is
/// rejected without unbounded collection. The error reports the count at
/// rejection, not the iterator's total length. Caller-configured limits are
/// checked later by [`Encryptor::write`], after builder options are set.
fn collect_recipients_within_structural_max(
    public_keys: impl IntoIterator<Item = PublicKey>,
) -> Result<Vec<PublicKey>, CryptoError> {
    let ceiling = HeaderReadLimits::RECIPIENT_COUNT_STRUCTURAL_MAX;
    let iter = public_keys.into_iter();
    // The lower size hint comes from the caller's iterator and is not
    // trustworthy, so it only ever shrinks the reservation.
    let mut collected = Vec::with_capacity(iter.size_hint().0.min(usize::from(ceiling)));
    for public_key in iter {
        if collected.len() == usize::from(ceiling) {
            return Err(CryptoError::RecipientCountCapExceeded {
                count: ceiling.saturating_add(1),
                local_cap: ceiling,
            });
        }
        collected.push(public_key);
    }
    Ok(collected)
}

impl Encryptor {
    /// Configures passphrase encryption.
    ///
    /// The resulting `.fcr` contains exactly one native `argon2id`
    /// recipient. The passphrase is checked against the fixed bound
    /// of 1 to 4,096 bytes when [`Encryptor::write`] runs;
    /// constructing this builder is infallible.
    pub fn with_passphrase(passphrase: Passphrase) -> Self {
        Self {
            state: EncryptorState::Passphrase(passphrase),
            save_as: None,
            archive_limits: None,
            kdf_params: None,
            header_read_limits: None,
            kdf_limit: None,
        }
    }

    /// Configures encryption to one public-key recipient.
    ///
    /// This is a convenience wrapper around [`Encryptor::with_public_keys`]
    /// for the common single-recipient case. As with that constructor,
    /// public-key encryption does not authenticate the sender.
    pub fn with_public_key(public_key: PublicKey) -> Self {
        Self {
            state: EncryptorState::Recipients(vec![public_key]),
            save_as: None,
            archive_limits: None,
            kdf_params: None,
            header_read_limits: None,
            kdf_limit: None,
        }
    }

    /// Configures encryption to one or more public-key recipients.
    ///
    /// Each recipient entry wraps the same per-file `file_key`
    /// independently, so any listed recipient can decrypt the resulting
    /// `.fcr` with their matching private key.
    ///
    /// # Security
    ///
    /// Public-key encryption controls who can decrypt the file, not who
    /// created it. Anyone with a recipient's public key can produce a file
    /// for that recipient. Use a separate signing layer if recipients must
    /// verify sender identity.
    ///
    /// # Default-decrypt round-trip
    ///
    /// By default the writer caps `public_keys.len()` at the same
    /// [`HeaderReadLimits::RECIPIENT_COUNT_DEFAULT`] (64) the reader
    /// applies via [`HeaderReadLimits::default`], so a default-configured
    /// [`Decryptor::open`] can read every file the default
    /// `Encryptor` produces. Lists above the default reject with
    /// [`CryptoError::RecipientCountCapExceeded`] at
    /// [`Encryptor::write`] time. To produce a file with more
    /// recipients, the caller must opt in via
    /// [`Encryptor::header_read_limits`] with a raised
    /// recipient-count limit; the receiving decryptor must be opened
    /// via [`Decryptor::open_with_limits`] with matching limits. Past
    /// roughly 750 `x25519` or 230 `x25519-mlkem768` recipients the
    /// aggregate header-MAC budget binds before the count does: the same [`HeaderReadLimits`] must
    /// then also raise
    /// [`HeaderReadLimits::max_header_mac_work_bytes`], on both sides,
    /// or [`Encryptor::write`] refuses with
    /// [`CryptoError::HeaderMacWorkCapExceeded`].
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::EmptyRecipientList`] if the iterator is empty,
    /// and [`CryptoError::RecipientCountCapExceeded`] if it yields more than
    /// [`HeaderReadLimits::RECIPIENT_COUNT_STRUCTURAL_MAX`] recipients — the
    /// ceiling `FORMAT.md` §3.2 imposes, which no configuration can raise.
    /// Collection stops one item past that ceiling, so an iterator far longer
    /// than it — or one with no end at all — is rejected having held no more
    /// recipients than the ceiling allows. The reported count is where
    /// collection stopped rather than the iterator's length, which is never
    /// established. The default recipient-count cap is a separate,
    /// caller-configurable check that runs at [`Encryptor::write`].
    ///
    /// Returns [`CryptoError::IncompatibleRecipients`] if the keys are not
    /// all of one [`KeyType`], naming `x25519-mlkem768` with
    /// [`MixingPolicy::Custom`](crate::MixingPolicy::Custom) as a reader of
    /// such a file would: an `x25519` recipient beside an `x25519-mlkem768`
    /// one would let an attacker who can break X25519 read the file.
    pub fn with_public_keys(
        public_keys: impl IntoIterator<Item = PublicKey>,
    ) -> Result<Self, CryptoError> {
        let public_keys = collect_recipients_within_structural_max(public_keys)?;
        if public_keys.is_empty() {
            return Err(CryptoError::EmptyRecipientList);
        }
        // The reader's mixing rules, applied to the key types before any
        // other work.
        let recipient_types: Vec<NativeRecipientType> = public_keys
            .iter()
            .map(|key| key.key_type().recipient_type())
            .collect();
        enforce_native_mixing_policy(&recipient_types)?;

        Ok(Self {
            state: EncryptorState::Recipients(public_keys),
            save_as: None,
            archive_limits: None,
            kdf_params: None,
            header_read_limits: None,
            kdf_limit: None,
        })
    }

    /// Sets the encrypted output file path.
    ///
    /// When set, this path is used instead of the default
    /// destination chosen by [`Encryptor::write`]. Relative paths are resolved
    /// against the current working directory, not `output_dir`. The parent
    /// directory must exist, and an occupied destination is rejected.
    pub fn save_as(mut self, path: impl AsRef<Path>) -> Self {
        self.save_as = Some(path.as_ref().to_path_buf());
        self
    }

    /// Overrides the default archive resource caps applied during
    /// the writer-side preflight. Useful for callers operating on
    /// trusted trees that legitimately exceed the defaults.
    ///
    /// # Default-decrypt round-trip
    ///
    /// Raising `archive_limits` above [`ArchiveLimits::default`] can
    /// produce a `.fcr` whose archive payload exceeds what a
    /// default-configured [`PassphraseDecryptor`] /
    /// [`PrivateKeyDecryptor`] will extract. The receiving decryptor
    /// must be configured via
    /// [`PassphraseDecryptor::archive_limits`] /
    /// [`PrivateKeyDecryptor::archive_limits`] with limits that match
    /// (or exceed) the file's actual content. Lowering
    /// `archive_limits` only tightens what the encrypt-side preflight
    /// accepts and never breaks default round-trip.
    pub fn archive_limits(mut self, limits: ArchiveLimits) -> Self {
        self.archive_limits = Some(limits);
        self
    }

    /// Overrides the Argon2id parameters used by the passphrase recipient
    /// (`Encryptor::with_passphrase`). Has no effect on public-key
    /// (`Encryptor::with_public_key` / `with_public_keys`) flows, which use
    /// X25519 or X-Wing key agreement and never run Argon2id during
    /// encryption.
    ///
    /// If unset, the writer uses [`KdfParams::default`] (1 GiB memory,
    /// time_cost 4, parallelism 4). A `params.mem_cost` below the 19 MiB
    /// production memory floor rejects at [`Encryptor::write`] time with
    /// [`CryptoError::KdfBelowWriteFloor`], so a caller cannot seal a `.fcr`
    /// below this memory floor. The production API provides no override.
    ///
    /// # Default-decrypt round-trip
    ///
    /// `kdf_params` is also checked at [`Encryptor::write`] time against
    /// the writer's [`KdfLimit`] policy. By default, memory is capped at
    /// 1 GiB and combined work at the writer's own budget, while time cost
    /// and lanes are capped at the format maximum, so [`KdfParams::default`]
    /// is accepted. A value above the effective policy rejects with the
    /// matching typed cap error. To write a `.fcr` with memory above 1 GiB or
    /// more total work than [`KdfParams::default`], or to use a deliberately
    /// tightened policy, configure [`Encryptor::kdf_limit`] and set a
    /// compatible [`PassphraseDecryptor::kdf_limit`] on the receiving decryptor
    /// before calling [`PassphraseDecryptor::decrypt`].
    pub fn kdf_params(mut self, params: KdfParams) -> Self {
        self.kdf_params = Some(params);
        self
    }

    /// Sets the writer-side header limits.
    ///
    /// By default the writer caps the header shape at the same
    /// [`HeaderReadLimits`] values the default reader uses, so a default
    /// [`Decryptor::open`] can read every file the default `Encryptor`
    /// produces. This builder raises or tightens those writer-side caps;
    /// the receiving decryptor must be opened via
    /// [`Decryptor::open_with_limits`] if the resulting header exceeds the
    /// reader's defaults. Its limits must admit the actual header, not
    /// necessarily match the writer's configuration. Past roughly 750 `x25519`
    /// or 230 `x25519-mlkem768` recipients the aggregate header-MAC budget
    /// binds before the count; see [`Encryptor::with_public_keys`].
    ///
    /// All four axes are checked before encryption work begins:
    /// `recipient_count`, canonical native recipient `body_len`, the exact
    /// `header_len` that the writer will emit (`ext_len = 0` for current
    /// writers), and the aggregate header-MAC work those two imply.
    /// Tightening any axis below the emitted header shape rejects at
    /// [`Encryptor::write`] time with the same typed cap error the reader
    /// would later return.
    pub fn header_read_limits(mut self, limits: HeaderReadLimits) -> Self {
        self.header_read_limits = Some(limits);
        self
    }

    /// Sets the writer-side KDF resource policy for passphrase encryption.
    ///
    /// The policy caps Argon2id memory cost, time cost, lane count, and
    /// combined work before any encryption work begins. The default policy
    /// accepts [`KdfParams::default`], which sits exactly at the default work
    /// budget, and rejects memory above 1 GiB unless the caller opts into a
    /// higher memory cap. Time cost and lanes default to the format maximum,
    /// so they only reject when the caller tightens them.
    ///
    /// Use this builder together with [`Encryptor::kdf_params`] to raise the
    /// memory or work ceiling, or to tighten any dimension. Raising memory does
    /// not raise the work budget, so parameters above
    /// [`KdfParams::default`]'s work need [`KdfLimit::max_work`] as well. The
    /// receiving passphrase decryptor must be configured via
    /// [`PassphraseDecryptor::kdf_limit`] with a policy that accepts the same
    /// parameters.
    ///
    /// Has no effect on public-key (`Encryptor::with_public_key` /
    /// `with_public_keys`) flows, which never run Argon2id during
    /// encryption.
    pub fn kdf_limit(mut self, limit: KdfLimit) -> Self {
        self.kdf_limit = Some(limit);
        self
    }

    /// Encrypts `input` and writes the resulting `.fcr` file.
    ///
    /// `input` may be a regular file or a directory; both are encoded as a
    /// FerroCrypt Archive (FCA) before encryption. Symlinks, reparse points,
    /// and special files are rejected. Archive paths must satisfy the portable
    /// FCA naming rules, including UTF-8 names and collision checks.
    ///
    /// The default destination is `output_dir` joined with
    /// [`default_encrypted_filename`]; [`Encryptor::save_as`] overrides it.
    /// The destination's parent directory must exist. Existing output entries
    /// are rejected. The source is read in a metadata pass followed by a
    /// content pass, not as a point-in-time snapshot; prevent concurrent
    /// changes if snapshot consistency is required.
    ///
    /// The callback runs synchronously; see [`ProgressEvent`].
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InputPath`] if `input` does not exist, and
    /// [`CryptoError::InvalidInput`] for an unusable input path, an output
    /// conflict, an unsupported archive entry, an empty or too-long
    /// passphrase, or a detected source replacement or size change during
    /// reading. It is also returned when, after the commit,
    /// the output path no longer leads to the file just written. A source
    /// name the FCA path grammar refuses returns
    /// [`CryptoError::UnsafeArchivePath`]. Caps and key-derivation settings
    /// each report their own variant, never `InvalidInput`: an
    /// [`ArchiveLimits`] cap returns the matching `Archive*CapExceeded`, a
    /// [`HeaderReadLimits`] cap returns the `*CapExceeded` variant for the axis
    /// it bounds, and Argon2id parameters return
    /// [`CryptoError::InvalidKdfParams`] outside the `FORMAT.md` §2.2 bounds,
    /// [`CryptoError::KdfBelowWriteFloor`] below the writer's memory floor, or
    /// the matching `Kdf*CapExceeded` above a [`KdfLimit`]. Returns
    /// [`CryptoError::Io`] for filesystem failures, including a committed
    /// output whose path could not be confirmed or that carries more than one
    /// filesystem name. These post-commit conditions can leave the complete
    /// encrypted file under its final, temporary, or moved name, and an error
    /// returned after the commit says in its message that the output is
    /// complete. Returns authentication or internal crypto errors if key
    /// wrapping or payload streaming fails.
    pub fn write(
        self,
        input: impl AsRef<Path>,
        output_dir: impl AsRef<Path>,
        on_event: impl Fn(&ProgressEvent),
    ) -> Result<EncryptOutcome, CryptoError> {
        let input = input.as_ref();
        let output_dir = output_dir.as_ref();
        let archive_limits = self.archive_limits.unwrap_or_default();
        let header_read_limits = self.header_read_limits.unwrap_or_default();
        let kdf_limit = self.kdf_limit.unwrap_or_default();
        // Resolved once: the value the preflight validates below is by
        // construction the value serialized into the recipient body.
        let kdf_params = self.kdf_params.unwrap_or_default();
        let save_as = self.save_as.as_deref();

        // Check the fixed passphrase byte-length bound before filesystem
        // work. A value outside the bound is a caller error, and reporting it
        // first avoids unnecessary syscalls.
        if let EncryptorState::Passphrase(p) = &self.state {
            validate_passphrase(p)?;
        }

        // Writer caps mirror reader defaults via the same `enforce_*`
        // helpers the reader uses, so default-encrypt and default-
        // decrypt cannot drift. Checked here so a misconfiguration
        // fails before recipient key files are read;
        // `protocol::encrypt` re-enforces the same gates for any
        // other caller.
        match &self.state {
            EncryptorState::Recipients(rs) => {
                protocol::preflight_header_write_limits(
                    header_read_limits,
                    rs.len(),
                    recipient_key_type(rs)?.recipient_type(),
                    protocol::WRITE_EXT_BYTES,
                )?;
            }
            EncryptorState::Passphrase(_) => {
                protocol::preflight_header_write_limits(
                    header_read_limits,
                    1,
                    NativeRecipientType::Argon2id,
                    protocol::WRITE_EXT_BYTES,
                )?;
                kdf_params.validate_for_write(Some(&kdf_limit))?;
            }
        }

        archive::validate_encrypt_input(input)?;

        let output_path = match self.state {
            EncryptorState::Passphrase(passphrase) => {
                // The passphrase moves into the recipient, which
                // `protocol::encrypt` drops once the body is wrapped, so it
                // is gone before the payload is streamed.
                let recipient = recipient::argon2id::PassphraseRecipient {
                    passphrase,
                    kdf_params,
                    kdf_limit,
                };
                protocol::encrypt(
                    vec![recipient],
                    archive_limits,
                    header_read_limits,
                    input,
                    output_dir,
                    save_as,
                    &on_event,
                )?
            }
            EncryptorState::Recipients(public_keys) => match recipient_key_type(&public_keys)? {
                // Each recipient borrows its key material from `public_keys`
                // for the lifetime of this match arm.
                KeyType::X25519 => protocol::encrypt(
                    recipients_of(&public_keys, |material| match material {
                        PublicKeyMaterial::X25519(bytes) => Some(x25519::X25519Recipient {
                            recipient_public_key_bytes: bytes,
                        }),
                        _ => None,
                    })?,
                    archive_limits,
                    header_read_limits,
                    input,
                    output_dir,
                    save_as,
                    &on_event,
                )?,
                KeyType::X25519MlKem768 => protocol::encrypt(
                    recipients_of(&public_keys, |material| match material {
                        PublicKeyMaterial::X25519MlKem768(bytes) => {
                            Some(x25519_mlkem768::X25519MlKem768Recipient {
                                recipient_public_key_bytes: bytes,
                            })
                        }
                        _ => None,
                    })?,
                    archive_limits,
                    header_read_limits,
                    input,
                    output_dir,
                    save_as,
                    &on_event,
                )?,
            },
        };

        Ok(EncryptOutcome { output_path })
    }
}

/// The one key type of a recipient list [`Encryptor::with_public_keys`]
/// accepted: its mixing check refuses a list of two types.
fn recipient_key_type(public_keys: &[PublicKey]) -> Result<KeyType, CryptoError> {
    public_keys
        .first()
        .map(PublicKey::key_type)
        .ok_or(CryptoError::EmptyRecipientList)
}

/// Builds the recipient handle `scheme` makes from each key's material.
/// `scheme` returns `None` for material of another key type, which the
/// mixing check in [`Encryptor::with_public_keys`] has already refused.
fn recipients_of<'a, R>(
    public_keys: &'a [PublicKey],
    scheme: impl Fn(&'a PublicKeyMaterial) -> Option<R>,
) -> Result<Vec<R>, CryptoError> {
    public_keys
        .iter()
        .map(|key| {
            scheme(key.material())
                .ok_or(crate::error::internal_invariant!("mixed public key types"))
        })
        .collect()
}

// ─── Decryptor ─────────────────────────────────────────────────────────────

/// Type-safe entry point for decryption.
///
/// [`Decryptor::open`] reads the `.fcr` header without cryptographic work and
/// returns the variant that matches the file's recipient kind. Each variant
/// takes only the credentials it can use:
///
/// - [`Decryptor::Passphrase`] takes a passphrase.
/// - [`Decryptor::PrivateKey`] takes a [`PrivateKey`], which carries its
///   own unlock passphrase.
///
/// A mismatched-credential call — e.g. trying to decrypt a passphrase-sealed
/// file with a [`PrivateKey`] — is therefore a compile error. The runtime
/// [`CryptoError::DecryptorModeMismatch`] is left for the one case types
/// cannot cover: the file at the path changed recipient mode after
/// [`Decryptor::open`] classified it.
#[derive(Debug)]
#[non_exhaustive]
pub enum Decryptor {
    /// File is sealed with a passphrase. Decrypt via
    /// [`PassphraseDecryptor::decrypt`].
    Passphrase(PassphraseDecryptor),
    /// File is sealed to one or more public-key recipients. Decrypt
    /// via [`PrivateKeyDecryptor::decrypt`].
    PrivateKey(PrivateKeyDecryptor),
}

impl Decryptor {
    /// Probes the `.fcr` header (cheap structural read; no recipient
    /// unwrap, no MAC, no payload bytes touched) and returns the
    /// matching variant.
    ///
    /// The returned value holds the path, not the opened file: each `decrypt`
    /// reads the header again from that path. The classification is therefore
    /// a routing hint about a path, not a verdict about a file — if the path
    /// stops naming the file probed here, `decrypt` refuses a changed
    /// recipient mode with [`CryptoError::DecryptorModeMismatch`] and
    /// otherwise processes whatever is there now, under the same acceptance
    /// order. Within one `decrypt` call the file is opened once and kept open.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InputPath`] if `input` does not exist and
    /// [`CryptoError::InvalidInput`] if `input` is a directory. An input
    /// shorter than the 12-byte `.fcr` prefix returns
    /// [`CryptoError::InvalidFormat`] with
    /// [`FormatDefect::Truncated`](crate::FormatDefect::Truncated) whatever its
    /// bytes, because `FORMAT.md` §3.1 checks the length of the prefix before
    /// its magic. An input of at least 12 bytes that does not open with the
    /// FerroCrypt magic returns
    /// [`FormatDefect::BadMagic`](crate::FormatDefect::BadMagic). Malformed
    /// headers, unsupported versions, unknown critical recipients, and illegal
    /// recipient mixes return their corresponding `CryptoError` or
    /// [`FormatDefect`](crate::FormatDefect) variants. A passphrase recipient
    /// whose stored Argon2id parameters are outside the bounds `FORMAT.md` §2.2
    /// permits returns [`CryptoError::InvalidKdfParams`]. A header shape, or an
    /// aggregate header-MAC work total, above [`HeaderReadLimits::default`]
    /// returns the matching `*CapExceeded` variant; use
    /// [`Decryptor::open_with_limits`] to raise the caps.
    pub fn open(input: impl AsRef<Path>) -> Result<Self, CryptoError> {
        Self::open_inner(input.as_ref(), None)
    }

    /// Same as [`Decryptor::open`] but uses the supplied
    /// [`HeaderReadLimits`] for the structural header read instead of
    /// the conservative defaults.
    ///
    /// Callers handling files whose recipient bodies, recipient
    /// counts, or header lengths legitimately exceed the defaults
    /// (for example, forward-compatible files with larger future recipient
    /// bodies) should construct a `HeaderReadLimits` via the builder
    /// methods and pass it here. The same limits are stored on the
    /// returned variant so the second header read inside
    /// [`PassphraseDecryptor::decrypt`] / [`PrivateKeyDecryptor::decrypt`]
    /// uses them too — callers do not need to set them twice.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Decryptor::open`], but applies the supplied
    /// [`HeaderReadLimits`] during structural header parsing.
    pub fn open_with_limits(
        input: impl AsRef<Path>,
        header_read_limits: HeaderReadLimits,
    ) -> Result<Self, CryptoError> {
        Self::open_inner(input.as_ref(), Some(header_read_limits))
    }

    fn open_inner(
        input: &Path,
        header_read_limits: Option<HeaderReadLimits>,
    ) -> Result<Self, CryptoError> {
        let Some(file) = open_header_input(input)? else {
            return Err(CryptoError::InvalidInput(format!(
                "Cannot decrypt a directory: {}",
                sanitize_path_for_display(input)
            )));
        };
        // Read the header as decryption does, with no magic shortcut, so a
        // file that is not a FerroCrypt file is reported in the `FORMAT.md`
        // §3.1 order: the length of the prefix before its magic.
        let session =
            protocol::DecryptSession::from_file(file, header_read_limits.unwrap_or_default())?;
        let input = input.to_path_buf();
        match session.mode() {
            UnauthenticatedRecipientMode::Passphrase => Ok(Self::Passphrase(PassphraseDecryptor {
                input,
                kdf_limit: None,
                archive_limits: None,
                header_read_limits,
                incomplete_output_policy: None,
            })),
            UnauthenticatedRecipientMode::PublicKey => Ok(Self::PrivateKey(PrivateKeyDecryptor {
                input,
                key_type: session.key_type().ok_or(crate::error::internal_invariant!(
                    "public-key file without a key type"
                ))?,
                kdf_limit: None,
                key_read_limits: None,
                archive_limits: None,
                header_read_limits,
                incomplete_output_policy: None,
            })),
        }
    }
}

/// Decryptor for passphrase-sealed `.fcr` files. Returned from
/// [`Decryptor::open`] when the file's recipient list classifies as
/// [`UnauthenticatedRecipientMode::Passphrase`].
#[derive(Debug)]
#[non_exhaustive]
pub struct PassphraseDecryptor {
    input: PathBuf,
    kdf_limit: Option<KdfLimit>,
    archive_limits: Option<ArchiveLimits>,
    header_read_limits: Option<HeaderReadLimits>,
    incomplete_output_policy: Option<IncompleteOutputPolicy>,
}

impl PassphraseDecryptor {
    /// Sets the reader-side KDF resource policy for this decrypt.
    ///
    /// The policy caps Argon2id memory cost, time cost, lane count, and
    /// combined work accepted from the file header, before any derivation work
    /// begins. If unset, the decrypt path applies [`KdfLimit::default`], a
    /// desktop-sized budget of 1 GiB and the writer's own work budget,
    /// matching what this library writes.
    ///
    /// A service that decrypts untrusted files unattended should set a
    /// smaller limit and bound how many decrypts run at once: the header
    /// chooses the Argon2id cost, and the derivation runs before the file
    /// is authenticated, so every concurrent call can hold the full budget.
    pub fn kdf_limit(mut self, limit: KdfLimit) -> Self {
        self.kdf_limit = Some(limit);
        self
    }

    /// Sets archive resource caps for extraction.
    ///
    /// Limits must admit the archive's actual contents. Raising
    /// [`Encryptor::archive_limits`] does not itself require higher reader
    /// limits; only archives that exceed the defaults need them here.
    pub fn archive_limits(mut self, limits: ArchiveLimits) -> Self {
        self.archive_limits = Some(limits);
        self
    }

    /// Overrides the header-read caps applied while parsing the
    /// `.fcr` header during decrypt. The same limits used at
    /// [`Decryptor::open`] / [`Decryptor::open_with_limits`] are
    /// carried into the variant; this builder lets callers tighten or
    /// loosen them between open and decrypt for advanced flows.
    pub fn header_read_limits(mut self, limits: HeaderReadLimits) -> Self {
        self.header_read_limits = Some(limits);
        self
    }

    /// Sets the policy that governs the `.incomplete` working tree
    /// when this decrypt fails.
    ///
    /// Defaults to [`IncompleteOutputPolicy::DeleteOnError`], which
    /// removes this run's `.incomplete` plaintext while the output is
    /// still treated as staged, and reports in the returned error a
    /// removal that failed or could not be confirmed. It does not remove
    /// a complete output confirmed before a later filesystem namespace
    /// error. Pass
    /// [`IncompleteOutputPolicy::RetainOnError`] for backup-recovery or
    /// forensic flows where partial output is more useful than no output. See
    /// that variant for the truncation-prefix caveat callers must understand
    /// before acting on a retained partial.
    pub fn incomplete_output_policy(mut self, policy: IncompleteOutputPolicy) -> Self {
        self.incomplete_output_policy = Some(policy);
        self
    }

    /// Decrypts this passphrase-sealed `.fcr` into `output_dir`.
    ///
    /// The passphrase is checked against the fixed bound of 1 to
    /// 4,096 bytes, then used to unwrap the file's `argon2id` recipient. The
    /// recovered candidate file key is accepted only after the header MAC
    /// verifies. On success, the decrypted file or directory is promoted
    /// into `output_dir` and returned in [`DecryptOutcome::output_path`].
    /// The output directory must already exist and have trusted path ancestry.
    /// The archived root name determines the destination; existing final or
    /// `.incomplete` entries are rejected. See [`IncompleteOutputPolicy`] for
    /// cleanup behavior and [`ProgressEvent`] for callback behavior.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidInput`] for an empty or too-long
    /// passphrase or an output conflict. Caps report their own variants, never
    /// `InvalidInput`: an [`ArchiveLimits`] cap returns the matching
    /// `Archive*CapExceeded`, and stored Argon2id costs above a [`KdfLimit`]
    /// return [`CryptoError::KdfResourceCapExceeded`],
    /// [`CryptoError::KdfTimeCostCapExceeded`],
    /// [`CryptoError::KdfLanesCapExceeded`], or
    /// [`CryptoError::KdfWorkCapExceeded`]. An archived path the FCA grammar
    /// refuses returns [`CryptoError::UnsafeArchivePath`], and a manifest whose
    /// tree shape is illegal returns [`CryptoError::InvalidArchiveTree`].
    /// Returns [`CryptoError::DecryptorModeMismatch`] if the file at the path
    /// is no longer passphrase-sealed: the header is read again here, so a
    /// change to a different recipient mode is refused. A replacement file
    /// with the same mode is processed normally.
    /// Returns [`CryptoError::InvalidFormat`] if the encrypted container or
    /// authenticated payload stream is structurally malformed. Returns
    /// authentication errors such as [`CryptoError::RecipientUnwrapFailed`],
    /// [`CryptoError::HeaderTampered`], [`CryptoError::PayloadTampered`], or
    /// [`CryptoError::PayloadTruncated`] when credentials are wrong or the file
    /// is modified. Returns [`CryptoError::InputPath`] if the encrypted file
    /// no longer exists, and [`CryptoError::Io`] for other filesystem
    /// failures. Checks that run after the complete plaintext output is
    /// committed can still fail the call, with [`CryptoError::InvalidInput`]
    /// or [`CryptoError::Io`]. In that case [`IncompleteOutputPolicy`] does
    /// not remove the confirmed output, and the error message says that the
    /// output is complete, unless the check found the output's final name
    /// missing or holding another entry, which is reported as a replacement.
    pub fn decrypt(
        self,
        passphrase: Passphrase,
        output_dir: impl AsRef<Path>,
        on_event: impl Fn(&ProgressEvent),
    ) -> Result<DecryptOutcome, CryptoError> {
        validate_passphrase(&passphrase)?;
        // Hand the passphrase to the credential so the protocol layer can
        // scrub it once the recipient slot loop is done, rather than holding
        // it here for the whole payload extraction.
        let credential = recipient::argon2id::PassphraseCredential {
            passphrase,
            kdf_limit: self.kdf_limit.as_ref(),
        };
        let archive_limits = self.archive_limits.unwrap_or_default();
        let header_read_limits = self.header_read_limits.unwrap_or_default();
        let incomplete_output_policy = self.incomplete_output_policy.unwrap_or_default();
        // No early progress event here. `protocol::decrypt` parses the
        // header structurally before any KDF runs; if the file is
        // malformed or mode-mismatched, no event should fire. The
        // `DerivingPassphraseWrapKey` event fires from inside
        // `argon2id::unwrap` once the slot loop reaches a structurally
        // valid `argon2id` body whose `kdf_params` are within the
        // resource cap — i.e. immediately before Argon2id actually runs.
        let output_path = protocol::decrypt(
            credential,
            &self.input,
            output_dir.as_ref(),
            archive_limits,
            header_read_limits,
            incomplete_output_policy,
            &on_event,
        )?;
        Ok(DecryptOutcome {
            output_path,
            recipient_mode: AuthenticatedRecipientMode::passphrase(),
        })
    }
}

/// Decryptor for public-key-sealed `.fcr` files. Returned from
/// [`Decryptor::open`] when the file's recipient list classifies as
/// [`UnauthenticatedRecipientMode::PublicKey`].
#[derive(Debug)]
#[non_exhaustive]
pub struct PrivateKeyDecryptor {
    input: PathBuf,
    key_type: KeyType,
    kdf_limit: Option<KdfLimit>,
    key_read_limits: Option<KeyReadLimits>,
    archive_limits: Option<ArchiveLimits>,
    header_read_limits: Option<HeaderReadLimits>,
    incomplete_output_policy: Option<IncompleteOutputPolicy>,
}

impl PrivateKeyDecryptor {
    /// Key type of the file's recipients, as [`Decryptor::open`] read it from
    /// the header: [`KeyType::X25519MlKem768`] for a post-quantum file. Only a
    /// private key of this type can decrypt the file, because one file never
    /// holds recipients of two key types.
    ///
    /// Like the variant itself, this is a structural reading of the header,
    /// not a security claim: nothing is authenticated before
    /// [`PrivateKeyDecryptor::decrypt`].
    pub fn key_type(&self) -> KeyType {
        self.key_type
    }

    /// Sets the reader-side KDF resource policy for unlocking `private.key`.
    ///
    /// The policy caps Argon2id memory cost, time cost, lane count, and
    /// combined work accepted from the key file's cleartext header, before any
    /// derivation work begins. If unset, the decrypt path applies
    /// [`KdfLimit::default`], a desktop-sized budget of 1 GiB and the writer's
    /// own work budget, matching what this library writes.
    ///
    /// A service that unlocks untrusted key files unattended should set a
    /// smaller limit and bound how many unlocks run at once: the key file's
    /// cleartext header chooses the Argon2id cost, and the derivation runs
    /// before the wrapped secret is authenticated.
    pub fn kdf_limit(mut self, limit: KdfLimit) -> Self {
        self.kdf_limit = Some(limit);
        self
    }

    /// Overrides the key-file caps applied while reading the supplied
    /// `private.key`.
    ///
    /// If unset, the decrypt path applies [`KeyReadLimits::default`].
    /// Raise [`KeyReadLimits::max_private_key_wrapped_secret_len`] for a
    /// key file whose wrapped secret legitimately exceeds the default. It is
    /// the only [`KeyReadLimits`] cap a `private.key` uses.
    pub fn key_read_limits(mut self, limits: KeyReadLimits) -> Self {
        self.key_read_limits = Some(limits);
        self
    }

    /// Sets archive resource caps for extraction.
    ///
    /// Limits must admit the archive's actual contents. Raising
    /// [`Encryptor::archive_limits`] does not itself require higher reader
    /// limits; only archives that exceed the defaults need them here.
    pub fn archive_limits(mut self, limits: ArchiveLimits) -> Self {
        self.archive_limits = Some(limits);
        self
    }

    /// Overrides the header-read caps applied while parsing the
    /// `.fcr` header during decrypt. The same limits used at
    /// [`Decryptor::open`] / [`Decryptor::open_with_limits`] are
    /// carried into the variant; this builder lets callers tighten or
    /// loosen them between open and decrypt for advanced flows.
    pub fn header_read_limits(mut self, limits: HeaderReadLimits) -> Self {
        self.header_read_limits = Some(limits);
        self
    }

    /// Sets the policy that governs the `.incomplete` working tree
    /// when this decrypt fails.
    ///
    /// Defaults to [`IncompleteOutputPolicy::DeleteOnError`], which
    /// removes this run's `.incomplete` plaintext while the output is
    /// still treated as staged, and reports in the returned error a
    /// removal that failed or could not be confirmed. It does not remove
    /// a complete output confirmed before a later filesystem namespace
    /// error. Pass
    /// [`IncompleteOutputPolicy::RetainOnError`] for backup-recovery or
    /// forensic flows where partial output is more useful than no output. See
    /// that variant for the truncation-prefix caveat callers must understand
    /// before acting on a retained partial.
    pub fn incomplete_output_policy(mut self, policy: IncompleteOutputPolicy) -> Self {
        self.incomplete_output_policy = Some(policy);
        self
    }

    /// Decrypts this public-key-recipient `.fcr` into `output_dir`.
    ///
    /// `private_key` must reference a FerroCrypt `private.key` file. The
    /// private key is unlocked with the passphrase bound by
    /// [`PrivateKey::from_key_file`], then the decryptor tries the recipient
    /// slots of the private key's [`KeyType`]. The first candidate file key that verifies the
    /// header MAC is selected, but all supported slots are still attempted to
    /// reduce disclosure of the matching slot's position through timing.
    /// On success, the decrypted file or directory
    /// is promoted into `output_dir` and returned in
    /// [`DecryptOutcome::output_path`]. The output directory must already exist
    /// and have trusted path ancestry. The archived root name determines the
    /// destination; existing final or `.incomplete` entries are rejected. See
    /// [`IncompleteOutputPolicy`] for cleanup behavior and [`ProgressEvent`]
    /// for callback behavior.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidInput`] for an empty or too-long
    /// private-key passphrase or an output conflict. An [`ArchiveLimits`] cap
    /// reports its own `Archive*CapExceeded` variant, never `InvalidInput`.
    /// An archived path the FCA grammar
    /// refuses returns [`CryptoError::UnsafeArchivePath`], and a manifest whose
    /// tree shape is illegal returns [`CryptoError::InvalidArchiveTree`].
    /// Returns [`CryptoError::DecryptorModeMismatch`] if the file at the path
    /// is no longer public-key-sealed: the header is read again here, so a
    /// change to a different recipient mode is refused. A replacement file
    /// with the same mode is processed normally.
    /// Returns [`CryptoError::InvalidFormat`] if the private key, encrypted
    /// container, or authenticated payload stream is structurally malformed;
    /// returns [`CryptoError::KeyFileUnlockFailed`] if the private key is
    /// tampered or protected by a different passphrase.
    /// Returns [`CryptoError::KdfResourceCapExceeded`],
    /// [`CryptoError::KdfTimeCostCapExceeded`],
    /// [`CryptoError::KdfLanesCapExceeded`], or
    /// [`CryptoError::KdfWorkCapExceeded`] for `private.key` KDF costs above
    /// the [`KdfLimit`]. Returns [`CryptoError::UnsupportedKeyType`]
    /// if the private key wraps a key type this build does not support.
    /// Returns authentication errors such as
    /// [`CryptoError::RecipientUnwrapFailed`],
    /// [`CryptoError::HeaderMacFailedAfterUnwrap`],
    /// [`CryptoError::NoSupportedRecipient`], [`CryptoError::PayloadTampered`],
    /// or [`CryptoError::PayloadTruncated`]. `RecipientUnwrapFailed` means the
    /// private key matched no supported recipient slot, which includes a key
    /// of another type than [`PrivateKeyDecryptor::key_type`], or a recipient
    /// body was modified; `NoSupportedRecipient` means the file contains no
    /// recipient type this build can process. Returns [`CryptoError::InputPath`]
    /// if the encrypted file or the private key file does not exist, and
    /// [`CryptoError::Io`] for other filesystem failures. Checks that run
    /// after the complete plaintext output is committed can still fail the
    /// call, with [`CryptoError::InvalidInput`] or [`CryptoError::Io`]. In
    /// that case [`IncompleteOutputPolicy`] does not remove the confirmed
    /// output, and the error message says that the output is complete, unless
    /// the check found the output's final name missing or holding another
    /// entry, which is reported as a replacement.
    pub fn decrypt(
        self,
        private_key: PrivateKey,
        output_dir: impl AsRef<Path>,
        on_event: impl Fn(&ProgressEvent),
    ) -> Result<DecryptOutcome, CryptoError> {
        let (key_file_path, private_key_passphrase) = private_key.into_key_file_parts();
        validate_passphrase(&private_key_passphrase)?;
        let archive_limits = self.archive_limits.unwrap_or_default();
        let header_read_limits = self.header_read_limits.unwrap_or_default();
        let incomplete_output_policy = self.incomplete_output_policy.unwrap_or_default();

        // Open and classify the encrypted file before unlocking the
        // private key, then retain that open file for decryption.
        // Structural errors must be reported before Argon2id starts.
        // Keeping one file open also prevents a path replacement during
        // the unlock from changing which bytes are decrypted.
        let session = protocol::DecryptSession::open(&self.input, header_read_limits)?;
        if session.mode() != UnauthenticatedRecipientMode::PublicKey {
            return Err(CryptoError::DecryptorModeMismatch {
                expected: UnauthenticatedRecipientMode::PublicKey,
                found: session.mode(),
            });
        }

        // No early progress event here. `open_key_file` first applies the
        // generic binary-shape, resource-cap, type-name grammar, and
        // passphrase-length gates. Only immediately before Argon2id does
        // `key::private::open_private_key` emit `UnlockingPrivateKey`. Those
        // pre-KDF failures and a concrete public/private key-file mix-up
        // therefore emit no event. Verdicts that require authenticated
        // bytes, including `UnsupportedKeyType`, occur after the event.
        let opened = recipient::native::open_key_file(
            &key_file_path,
            &private_key_passphrase,
            self.kdf_limit.as_ref(),
            self.key_read_limits.unwrap_or_default(),
            &on_event,
        )?;
        // The passphrase unlocks `private.key` and nothing else. Scrub it now
        // rather than carrying it through the payload phase below.
        drop(private_key_passphrase);

        // Each credential tries the slots of its own key type only.
        let output_dir = output_dir.as_ref();
        let output_path = match opened {
            OpenedKeyFile::X25519(opened) => protocol::decrypt_session(
                x25519::X25519Credential {
                    private_key: x25519::UnlockedPrivateKey::from_checked(opened),
                },
                session,
                output_dir,
                archive_limits,
                incomplete_output_policy,
                &on_event,
            )?,
            OpenedKeyFile::X25519MlKem768(opened) => protocol::decrypt_session(
                x25519_mlkem768::X25519MlKem768Credential {
                    private_key: x25519_mlkem768::UnlockedPrivateKey::from_checked(opened),
                },
                session,
                output_dir,
                archive_limits,
                incomplete_output_policy,
                &on_event,
            )?,
        };
        Ok(DecryptOutcome {
            output_path,
            recipient_mode: AuthenticatedRecipientMode::public_key(),
        })
    }
}

// ─── Private-key inspection ─────────────────────────────────────────────────

/// Operations on a [`PrivateKey`] that need the key-file unlock.
///
/// The unlock lives here rather than beside the type: `PrivateKey` is defined
/// in `key/private.rs`, which sits *below* `recipient/native` in the
/// STRUCTURE.md §11 dependency graph, so reaching the key-type readers from
/// there would make the modules mutually dependent.
impl PrivateKey {
    /// Unlocks the private key and returns the public key that belongs to it.
    ///
    /// Consumes the value, because the unlock is the passphrase's only use and
    /// a `PrivateKey` is not reusable: build a fresh one for each operation, as
    /// with [`PrivateKeyDecryptor::decrypt`].
    ///
    /// The returned key is the `public_material` the file itself stores.
    /// `FORMAT.md` §8 requires a reader to reject a `private.key` whose stored
    /// public material is not the public key its secret yields, so the value
    /// is evidence about the pair rather than about one half of it. It
    /// carries this build's writer keypair suite, which every readable
    /// `private.key` belongs to (`FORMAT.md` §11.2).
    ///
    /// Use this to confirm which recipient a `private.key` decrypts for —
    /// comparing [`PublicKey::fingerprint`] against a fingerprint published out
    /// of band, or recovering the `fcr1…` recipient string from a key pair
    /// whose `public.key` was lost.
    ///
    /// Emits [`ProgressEvent::UnlockingPrivateKey`] at the Argon2id boundary,
    /// because the unlock runs the same key derivation a decrypt runs and takes
    /// the same time.
    ///
    /// Applies the library's default [`KdfLimit`] and [`KeyReadLimits`]. Use
    /// [`PrivateKey::into_public_key_with_limits`] when the stored KDF costs
    /// or wrapped-secret length exceed these defaults. Raising the generator's
    /// limits alone does not require higher reader limits.
    ///
    /// # Errors
    ///
    /// A key file whose stored parameters exceed either default surfaces the
    /// matching resource-cap error. Returns
    /// [`CryptoError::KeyFileUnlockFailed`] for a wrong passphrase or modified
    /// cleartext, which the AEAD cannot tell apart,
    /// [`CryptoError::UnsupportedKeyType`] for a key file of a key type this
    /// build does not support, [`CryptoError::InvalidInput`] for a passphrase
    /// outside the `FORMAT.md` §2.2 bound of 1 to 4,096 bytes,
    /// [`CryptoError::InputPath`] when the file does not exist and
    /// [`CryptoError::Io`] for any other filesystem failure, and the same
    /// structural and version errors as a decrypt that opens the same file.
    pub fn into_public_key(
        self,
        on_event: impl Fn(&ProgressEvent),
    ) -> Result<PublicKey, CryptoError> {
        self.into_public_key_with_limits(KdfLimit::default(), KeyReadLimits::default(), on_event)
    }

    /// Unlocks the private key under caller-chosen resource policy and returns
    /// the public key that belongs to it.
    ///
    /// Same operation and guarantees as [`PrivateKey::into_public_key`], with
    /// the two limits in place of its defaults. Pass the `kdf_limit` the key
    /// pair was generated under ([`KeyPairGenerator::kdf_limit`]), and a
    /// `key_read_limits` that admits the wrapped secret when it is larger than
    /// the default cap; that is the only [`KeyReadLimits`] cap a `private.key`
    /// uses. Limits that let [`PrivateKeyDecryptor`] open a key file also let
    /// this method open it.
    ///
    /// # Errors
    ///
    /// The same errors as [`PrivateKey::into_public_key`], measured against the
    /// supplied limits rather than the defaults.
    pub fn into_public_key_with_limits(
        self,
        kdf_limit: KdfLimit,
        key_read_limits: KeyReadLimits,
        on_event: impl Fn(&ProgressEvent),
    ) -> Result<PublicKey, CryptoError> {
        // The result is built with `PublicKey::from_material`, which tags the
        // value with this build's writer keypair suite, because raw key
        // material carries no suite marker. That is only correct while every readable
        // `private.key` belongs to that suite: otherwise this method would
        // return an older-suite key tagged as the writer's, and
        // `to_recipient_string` would re-encode it under the wrong version
        // byte — the opposite of what a caller recovering a lost `public.key`
        // needs. Adding a `KeypairSuite` variant makes this match
        // non-exhaustive, which is the signal to thread the file's own suite
        // through the unlock instead of relying on there being one.
        const _: () = match crate::format::WRITER_KEYPAIR_SUITE {
            crate::format::KeypairSuite::V1 => (),
        };
        let (key_file_path, passphrase) = self.into_key_file_parts();
        // Same order as `PrivateKeyDecryptor::decrypt`: a passphrase outside
        // the fixed bound is a caller error, reported before the key file is
        // read, so both unlock routes answer it the same way.
        validate_passphrase(&passphrase)?;
        let opened = recipient::native::open_key_file(
            &key_file_path,
            &passphrase,
            Some(&kdf_limit),
            key_read_limits,
            &on_event,
        )?;
        // Both secrets have had their last use by this point: the unlock is the
        // passphrase's, and this operation never needs the key file's own
        // secret, which `into_public_material` drops.
        drop(passphrase);
        Ok(PublicKey::from_material(opened.into_public_material()))
    }
}

// ─── Key generation ─────────────────────────────────────────────────────────

/// Builder for key-pair generation.
///
/// Mirrors the [`Encryptor`] builder pattern: pick the passphrase at
/// construction, optionally choose the [`KeyType`] and override the Argon2id
/// parameters used to seal the resulting `private.key`, then call
/// [`KeyPairGenerator::write`] with the destination directory.
///
/// The free function [`generate_key_pair`] is a thin convenience wrapper
/// around this builder for callers that want the default X25519 key pair and
/// KDF parameters.
#[derive(Debug)]
#[non_exhaustive]
pub struct KeyPairGenerator {
    passphrase: Passphrase,
    key_type: KeyType,
    kdf_params: Option<KdfParams>,
    kdf_limit: Option<KdfLimit>,
}

impl KeyPairGenerator {
    /// Constructs a key-pair generator with the passphrase that will be
    /// used to seal the resulting `private.key`. The passphrase is
    /// checked against the fixed bound of 1 to 4,096 bytes when
    /// [`KeyPairGenerator::write`] runs; constructing this builder is
    /// infallible.
    pub fn with_passphrase(passphrase: Passphrase) -> Self {
        Self {
            passphrase,
            key_type: KeyType::default(),
            kdf_params: None,
            kdf_limit: None,
        }
    }

    /// Sets the kind of key pair to generate. If unset, the generator makes a
    /// [`KeyType::X25519`] key pair.
    ///
    /// [`KeyType::X25519MlKem768`] makes a hybrid post-quantum key pair. Its
    /// `public.key` holds a recipient string of 2,017 characters, which the
    /// default [`KeyReadLimits`] admit.
    pub fn key_type(mut self, key_type: KeyType) -> Self {
        self.key_type = key_type;
        self
    }

    /// Overrides the Argon2id parameters used to seal `private.key`.
    /// If unset, the generator uses [`KdfParams::default`] (1 GiB memory,
    /// time_cost 4, parallelism 4).
    ///
    /// Same production memory floor as [`Encryptor::kdf_params`]: a
    /// `params.mem_cost` below the 19 MiB production memory floor rejects
    /// at [`KeyPairGenerator::write`] time with
    /// [`CryptoError::KdfBelowWriteFloor`], so a caller cannot seal a
    /// `private.key` with weak Argon2id memory; the floor is hard and has
    /// no override.
    ///
    /// # Default-decrypt round-trip
    ///
    /// `kdf_params` is also checked at [`KeyPairGenerator::write`] time
    /// against the writer's [`KdfLimit`] policy. By default, memory is capped
    /// at 1 GiB and combined work at the writer's own budget, while time cost
    /// and lanes are capped at the format maximum, so [`KdfParams::default`]
    /// is accepted. A value above the effective policy rejects with the
    /// matching typed cap error. To write a `private.key` with memory above
    /// 1 GiB or more total work than [`KdfParams::default`], or to use a
    /// deliberately tightened policy, configure
    /// [`KeyPairGenerator::kdf_limit`] and configure the unlocking
    /// [`PrivateKeyDecryptor`] with a compatible
    /// [`PrivateKeyDecryptor::kdf_limit`].
    pub fn kdf_params(mut self, params: KdfParams) -> Self {
        self.kdf_params = Some(params);
        self
    }

    /// Sets the writer-side KDF resource policy for sealing `private.key`.
    ///
    /// The policy caps Argon2id memory cost, time cost, lane count, and
    /// combined work before key generation begins. The default policy accepts
    /// [`KdfParams::default`], which sits exactly at the default work budget,
    /// and rejects memory above 1 GiB unless the caller opts into a higher
    /// memory cap. Time cost and lanes default to the format maximum, so
    /// they only reject when the caller tightens them.
    ///
    /// Use this builder together with [`KeyPairGenerator::kdf_params`] to raise
    /// the memory or work ceiling, or to tighten any dimension. Raising memory
    /// does not raise the work budget, so parameters above
    /// [`KdfParams::default`]'s work need [`KdfLimit::max_work`] as well. The
    /// receiving [`PrivateKeyDecryptor`] must be configured via
    /// [`PrivateKeyDecryptor::kdf_limit`] with a policy that accepts the same
    /// parameters.
    pub fn kdf_limit(mut self, limit: KdfLimit) -> Self {
        self.kdf_limit = Some(limit);
        self
    }

    /// Generates a key pair of the chosen [`KeyType`] and writes `private.key`
    /// and `public.key` into `output_dir`, creating the directory and missing parents if needed.
    /// Choose a private directory whose path ancestry untrusted processes
    /// cannot modify. Existing key files are rejected.
    ///
    /// Both files are written and synced before either receives its final
    /// name. `private.key` is committed first, and the output directory is
    /// flushed after each commit. This order prevents process interruption
    /// from leaving a usable `public.key` without its matching `private.key`.
    ///
    /// A successful return means the supported durability barriers completed.
    /// Power-loss durability depends on the filesystem and storage device
    /// honoring those barriers. Filesystems without directory flushing provide
    /// no such ordering guarantee across power loss.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidInput`] if the passphrase is empty or too
    /// long or either key file already exists. It is also returned when a
    /// committed key file's path no longer names the file just written.
    /// Complete key files may remain; the error describes the resulting state.
    /// Invalid KDF parameters return [`CryptoError::InvalidKdfParams`],
    /// memory below the writer floor returns [`CryptoError::KdfBelowWriteFloor`],
    /// and costs above [`KdfLimit`] return the matching `Kdf*CapExceeded` variant.
    ///
    /// Returns [`CryptoError::Io`] for filesystem failures, including a
    /// directory flush failure or a committed key file that carries more than
    /// one filesystem name. If the flush after committing
    /// `public.key` fails, the method makes a best-effort attempt to remove
    /// `public.key` but keeps `private.key`. Removing both without a successful
    /// directory flush could leave only the public key after power loss. A
    /// remaining `private.key` is safe to delete. An error returned after a
    /// commit can leave one or both complete key files for the caller to
    /// inspect; its message names each key file that is complete. If a
    /// removal cannot be confirmed — the key file was replaced during the
    /// operation, or it still had another name — the error message says so,
    /// and for a key file that had already been committed it first says that
    /// a complete key file was committed.
    pub fn write(
        self,
        output_dir: impl AsRef<Path>,
        on_event: impl Fn(&ProgressEvent),
    ) -> Result<KeyGenOutcome, CryptoError> {
        validate_passphrase(&self.passphrase)?;
        let kdf_params = self.kdf_params.unwrap_or_default();
        let kdf_limit = self.kdf_limit.unwrap_or_default();
        // Moved in, not borrowed: `protocol::generate_key_pair` scrubs it as
        // soon as `private.key` is sealed, before the files reach disk.
        let (private_key_path, public_key_path, recipient_string, fingerprint) =
            protocol::generate_key_pair(
                self.passphrase,
                self.key_type,
                &kdf_params,
                Some(&kdf_limit),
                output_dir.as_ref(),
                &on_event,
            )?;
        Ok(KeyGenOutcome {
            private_key_path,
            public_key_path,
            recipient_string,
            fingerprint,
        })
    }
}

/// Generates and stores an X25519 key pair for public-key
/// (recipient) encryption.
///
/// Writes `private.key` (passphrase-wrapped at rest) and `public.key`
/// (UTF-8 `fcr1…` recipient string) into `output_dir`. Returns the
/// final paths, recipient string, and SHA3-256 fingerprint of the public key.
///
/// Thin convenience wrapper around [`KeyPairGenerator`]. Callers that
/// need a post-quantum key pair or to override Argon2id parameters should use
/// the builder directly:
/// `KeyPairGenerator::with_passphrase(pass).key_type(t).kdf_params(p).write(dir, ev)`.
///
/// # Errors
///
/// Returns the same errors as [`KeyPairGenerator::write`].
///
/// # Examples
///
/// ```no_run
/// use ferrocrypt::{generate_key_pair, Passphrase};
/// let pass = Passphrase::new("protect-my-key");
/// let outcome = generate_key_pair("./keys", pass, |ev| eprintln!("{ev}"))?;
/// println!("Fingerprint: {}", outcome.fingerprint);
/// # Ok::<(), ferrocrypt::CryptoError>(())
/// ```
pub fn generate_key_pair(
    output_dir: impl AsRef<Path>,
    passphrase: Passphrase,
    on_event: impl Fn(&ProgressEvent),
) -> Result<KeyGenOutcome, CryptoError> {
    KeyPairGenerator::with_passphrase(passphrase).write(output_dir, on_event)
}

// ─── Recipient-mode probe ───────────────────────────────────────────────────

/// Cheap structural probe of an `.fcr` file's recipient list. **Not a
/// security claim.**
///
/// Performs a single bounded header parse on one file handle (no path reopen
/// between magic check and header read). It does not run a KDF, perform a
/// private-key operation, prompt for credentials, verify the header MAC, or
/// decrypt payload bytes. Allocations are bounded by [`HeaderReadLimits`].
///
/// A positive result is **not** evidence that the file is authentic,
/// decryptable, untampered, or well-formed beyond the structural shape
/// required to classify it. A canonical header that would later fail
/// recipient unwrap or MAC verify still returns `Ok(Some(_))` here — those
/// checks require running the full decrypt. Use only for UI / routing hints;
/// for an authenticated mode value see [`AuthenticatedRecipientMode`] on
/// [`DecryptOutcome`].
///
/// Returns `Ok(None)` if the path is a directory or the file does not open with
/// the 4-byte FerroCrypt magic, an empty file or one shorter than the magic
/// included. Callers may use `None` to select encryption; it does not establish
/// whether the input is plaintext or uses another encryption format. [`Decryptor::open`] refuses a file without the
/// magic: with [`FormatDefect::Truncated`](crate::FormatDefect::Truncated) when
/// it is shorter than the 12-byte `.fcr` prefix, and with
/// [`FormatDefect::BadMagic`](crate::FormatDefect::BadMagic) otherwise. It
/// refuses a directory with [`CryptoError::InvalidInput`].
///
/// Returns `Ok(Some(UnauthenticatedRecipientMode))` when the prefix matches
/// and the header parses and classifies cleanly. The mode is derived from
/// the recipient list: exactly one native `argon2id` recipient maps to
/// [`UnauthenticatedRecipientMode::Passphrase`], and one or more supported
/// public-key recipients (`x25519` or `x25519-mlkem768`) with no `argon2id`
/// recipient map to [`UnauthenticatedRecipientMode::PublicKey`].
///
/// # Errors
///
/// Returns [`CryptoError::InputPath`] if the file does not exist, and
/// [`CryptoError::Io`] for other open or read failures. Returns
/// [`CryptoError::InvalidInput`] if the path is not a regular file (for
/// example a FIFO or device node) — such inputs are refused without
/// blocking. Returns [`CryptoError::InvalidFormat`] when the magic matches
/// but the prefix, header, or recipient entries are malformed,
/// [`CryptoError::UnsupportedVersion`] for an outer-container version this
/// release does not read, [`CryptoError::UnknownCriticalRecipient`],
/// [`CryptoError::IncompatibleRecipients`], or
/// [`CryptoError::NoSupportedRecipient`] when the recipient list cannot be
/// classified, and [`CryptoError::InvalidKdfParams`] when a passphrase
/// recipient's stored Argon2id parameters are outside the bounds `FORMAT.md`
/// §2.2 permits. Returns cap-exceeded variants when the declared
/// header shape, or the aggregate header-MAC work its recipient list implies,
/// exceeds [`HeaderReadLimits::default`].
pub fn probe_recipient_mode(
    file_path: impl AsRef<Path>,
) -> Result<Option<UnauthenticatedRecipientMode>, CryptoError> {
    probe_recipient_mode_with_limits(file_path, HeaderReadLimits::default())
}

/// Same as [`probe_recipient_mode`] but uses the supplied
/// [`HeaderReadLimits`] for the structural header read instead of the
/// conservative defaults.
///
/// Use this when probing files whose recipient bodies, recipient counts,
/// or header lengths legitimately exceed the default local caps (for example,
/// forward-compatible files with larger future recipient bodies). All other
/// behavior — directory short-circuit, magic-byte fast path, typed-error
/// surface, and "not a security claim" semantics — is identical.
///
/// # Errors
///
/// Returns the same errors as [`probe_recipient_mode`], but applies the
/// supplied [`HeaderReadLimits`] instead of the default caps.
pub fn probe_recipient_mode_with_limits(
    file_path: impl AsRef<Path>,
    limits: HeaderReadLimits,
) -> Result<Option<UnauthenticatedRecipientMode>, CryptoError> {
    use std::io::Read;
    let path = file_path.as_ref();

    let Some(mut file) = open_header_input(path)? else {
        return Ok(None);
    };

    // Peek the 4-byte magic. Anything that doesn't claim to be a
    // FerroCrypt file (empty, too short, wrong magic) routes to
    // plaintext-encrypt as `Ok(None)`. Once magic matches, `Ok(None)`
    // is no longer reachable: a magic-claiming file must surface as
    // a valid header or a typed structural error.
    let mut magic_buf = [0u8; format::MAGIC_SIZE];
    let mut filled = 0;
    while filled < magic_buf.len() {
        match file.read(&mut magic_buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(CryptoError::Io(e)),
        }
    }
    if filled < magic_buf.len() || magic_buf != format::MAGIC {
        return Ok(None);
    }

    // Magic matched. Run the structural reader on the same handle, which
    // `from_file` rewinds: re-opening the path would leave a window for it to
    // be swapped between the checks. Structural classification and resource
    // policy only — the same preflight the decrypt path runs, so this probe
    // cannot report a file the reader would then refuse under these limits.
    // No header MAC and no recipient unwrap happen here.
    let session = protocol::DecryptSession::from_file(file, limits)?;
    Ok(Some(session.mode()))
}

/// Opens `path` for a header read, or returns `None` when it names a
/// directory, so the probe and [`Decryptor::open`] treat directories alike on
/// every platform. Where a directory opens, as on Unix, the opened handle
/// decides, which leaves no window for the path to change. Where the open
/// refuses a directory with a permission error, as on Windows, a look at the
/// path tells that error apart from a real one.
///
/// [`paths::open_input_file`] refuses FIFOs, sockets, and device nodes
/// without blocking, so an attacker-placed FIFO cannot hold the caller inside
/// `open(2)`.
fn open_header_input(path: &Path) -> Result<Option<std::fs::File>, CryptoError> {
    let file = match paths::open_input_file(path) {
        Ok(file) => file,
        Err(CryptoError::Io(error))
            if error.kind() == std::io::ErrorKind::PermissionDenied && path.is_dir() =>
        {
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    if file.metadata().map_err(CryptoError::Io)?.is_dir() {
        return Ok(None);
    }
    Ok(Some(file))
}

// ─── Filename + key-file helpers ────────────────────────────────────────────

/// Returns the default encrypted filename for a given input path.
///
/// The filesystem is inspected because the rule differs by input kind:
/// a directory keeps its whole name, so `my.photos` maps to `my.photos.fcr`,
/// while anything else — a regular file, or a path that does not exist — is
/// reduced to its stem, so `secrets.txt` maps to `secrets.fcr`. An input of
/// `.` or `..` takes the name of the directory it points at. The answer
/// therefore describes the path as it is now. [`Encryptor::write`] derives its
/// own default name and rejects an occupied destination.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidInput`] if the path has no usable file name or
/// contains a non-UTF-8 file name, and [`CryptoError::Io`] if the path cannot
/// be inspected.
pub fn default_encrypted_filename(input_path: impl AsRef<Path>) -> Result<String, CryptoError> {
    let base_name = paths::encryption_base_name(input_path)?;
    Ok(format!("{}.{}", base_name, ENCRYPTED_EXTENSION))
}

/// Renders a path for showing to a person, in a terminal or in a window.
///
/// Characters that could change or hide what the text shows are replaced by
/// Rust-style escapes such as `\u{202e}`: control characters, which can carry
/// terminal escape sequences; the twelve Unicode bidirectional-formatting
/// characters, including the three direction marks an archived name may
/// contain; the line and paragraph separators U+2028 and U+2029; and the
/// characters a display draws as nothing, such as the zero-width space
/// U+200B, which could make one name look like another.
///
/// Every other character is kept, so names in accented Latin, Cyrillic, or
/// CJK stay readable, and the result is not shortened. Visible look-alike
/// letters, such as a Cyrillic `а` in a Latin name, are kept too: telling
/// them apart would mean escaping every non-ASCII letter. A path that is not
/// valid UTF-8 is rendered lossily, as by [`Path::display`].
///
/// Once a character is escaped, the result no longer names the same file,
/// so use it only for display, never to open or create a file.
///
/// # Examples
///
/// ```
/// let shown = ferrocrypt::escape_path_for_display("caf\u{e9}/report\u{202e}fdp.exe");
/// assert_eq!(shown, "caf\u{e9}/report\\u{202e}fdp.exe");
/// ```
pub fn escape_path_for_display(path: impl AsRef<Path>) -> String {
    sanitize_readable_path_for_display(path.as_ref())
}

/// Checks the cleartext structure of a FerroCrypt `private.key` file.
///
/// Success does not establish that the secret can be unlocked, that the stored
/// public key matches it, or that authenticated extensions are valid. Use
/// [`PrivateKey::into_public_key`] to unlock the key and verify the pair.
///
/// A file that starts with `fcr1`, the start of every recipient string, is
/// refused first, as a `public.key`, with
/// [`FormatDefect::WrongKeyFileType`](crate::FormatDefect::WrongKeyFileType),
/// even when it is shorter than the fixed header. The cleartext structure is
/// then checked in this order: the size of the 90-byte fixed header, magic
/// bytes, key-file kind, version, flags, length fields, KDF parameters, total
/// file size, type name, and the public-material and wrapped-secret lengths
/// of its key type. A file whose size differs from what its header declares is
/// therefore malformed whatever its type name. This does **not** attempt to
/// decrypt the key and does not require a passphrase.
///
/// Companion to [`validate_public_key_file`]. Applies no resource caps of
/// its own: the verdict follows what `FORMAT.md` §8 allows, not what a
/// default reader would accept.
///
/// # Errors
///
/// Returns [`CryptoError::InputPath`] if the file does not exist, and
/// [`CryptoError::Io`] for other read failures. Returns
/// [`CryptoError::InvalidFormat`] or [`CryptoError::UnsupportedVersion`] if the
/// file is not a supported private key, is malformed, or is a public key, and
/// [`CryptoError::InvalidKdfParams`] if its stored KDF parameters are outside
/// the `FORMAT.md` §2.2 bounds. Returns [`CryptoError::UnsupportedKeyType`] for
/// a well-formed private key of a key type this build does not support.
pub fn validate_private_key_file(key_file: impl AsRef<Path>) -> Result<(), CryptoError> {
    probe_private_key_type(key_file).map(|_| ())
}

/// Returns the key type a FerroCrypt `private.key` file names, after the
/// checks [`validate_private_key_file`] makes. Does not require a passphrase.
///
/// **Not a security claim.** The type name is authenticated only when the key
/// is unlocked, so a modified file can name a type it was not sealed with; its
/// unlock then fails. Use it for hints, such as telling before a passphrase is
/// asked for that the key cannot open a file whose
/// [`PrivateKeyDecryptor::key_type`] differs.
///
/// # Errors
///
/// The same as [`validate_private_key_file`].
pub fn probe_private_key_type(key_file: impl AsRef<Path>) -> Result<KeyType, CryptoError> {
    // Validation applies no resource policy, so the read admits the largest
    // wrapped secret the format allows.
    let data = crate::key::files::read_private_key_bytes(
        key_file.as_ref(),
        KeyReadLimits::PRIVATE_KEY_WRAPPED_SECRET_LEN_STRUCTURAL_MAX,
    )?;
    recipient::native::validate_private_key_shape(&data)
}

/// Validates that a file is a well-formed FerroCrypt `public.key`
/// text file.
///
/// Checks the canonical `fcr1…` recipient string grammar, including Bech32
/// checksum, HRP, typed payload lengths, type name, key-material length, and
/// internal SHA3-256 checksum. Does **not** require a passphrase. If the caller
/// accidentally points this at a binary `private.key`,
/// [`FormatDefect::WrongKeyFileType`](crate::FormatDefect::WrongKeyFileType) is
/// returned instead of a UTF-8 decode error, unless the file is longer than
/// 20,001 bytes, the most a `public.key` can hold: `FORMAT.md` §7.1 checks the
/// size first, so such a file is reported as
/// [`FormatDefect::MalformedPublicKey`](crate::FormatDefect::MalformedPublicKey).
///
/// Companion to [`validate_private_key_file`]. Applies no resource caps
/// of its own: the verdict follows what `FORMAT.md` §7 allows, not what
/// a default reader would accept.
///
/// # Errors
///
/// Returns [`CryptoError::InputPath`] if the file does not exist, and
/// [`CryptoError::Io`] for other read failures. Returns
/// [`CryptoError::InvalidFormat`] if the text file or recipient string is
/// malformed, beyond the structural ceiling, or is a private key. Returns
/// [`CryptoError::UnsupportedVersion`] for a public key from an
/// unsupported keypair suite. Returns
/// [`CryptoError::UnsupportedKeyType`] for a valid public key of a
/// key type this build does not support.
pub fn validate_public_key_file(key_file: impl AsRef<Path>) -> Result<(), CryptoError> {
    // No resource policy of its own: this validates structure only, so the
    // recipient-string cap runs at its structural maximum.
    PublicKey::from_key_file_with_limits(key_file, KeyReadLimits::structural_max()).map(|_| ())
}

// ─── Internal validators ────────────────────────────────────────────────────

/// Enforces the `FORMAT.md` §2.2 passphrase byte-length bound (1 to
/// [`MAX_PASSPHRASE_LEN_BYTES`](crate::crypto::kdf::MAX_PASSPHRASE_LEN_BYTES),
/// inclusive) at the public boundary, so an out-of-bound passphrase is
/// rejected before any input or archive work. Shares
/// [`crate::crypto::kdf::check_passphrase_len`] with the pre-Argon2id
/// gates, so the boundary and the key-derivation paths cannot drift.
pub(crate) fn validate_passphrase(passphrase: &Passphrase) -> Result<(), CryptoError> {
    crate::crypto::kdf::check_passphrase_len(passphrase.expose())
}
