//! Direct coverage of the public `Encryptor` / `Decryptor` API.
//!
//! Tests builder methods, mode classification, multiple recipients, resource
//! limits, and error behavior without the automatic direction-selection
//! helpers used by `integration_tests.rs`.

use std::fs;
use std::path::{Path, PathBuf};

use ferrocrypt::Passphrase;
use ferrocrypt::{
    AuthenticatedRecipientModeKind, CryptoError, Decryptor, Encryptor, FormatDefect,
    HeaderReadLimits, InvalidKdfParams, KdfLimit, KdfParams, KeyPairGenerator, KeyReadLimits,
    KeyType, MAGIC, MixingPolicy, PrivateKey, ProgressEvent, PublicKey, probe_private_key_type,
    probe_recipient_mode, probe_recipient_mode_with_limits,
};
use ferrocrypt_test_support::{
    TEST_FAST_KDF_MEM_COST, fast_keypair_generator, fast_passphrase_encryptor,
};

/// Test-side keygen helper that mirrors the lib's free `generate_key_pair`
/// signature but routes through the workspace-internal fast-Argon2id
/// builder so each call returns in milliseconds rather than seconds.
fn generate_key_pair(
    output_dir: impl AsRef<Path>,
    passphrase: Passphrase,
    on_event: impl Fn(&ferrocrypt::ProgressEvent),
) -> Result<ferrocrypt::KeyGenOutcome, CryptoError> {
    fast_keypair_generator(passphrase).write(output_dir, on_event)
}

const PASSPHRASE: &str = "api-test-passphrase";
const TEST_WORKSPACE: &str = "tests/workspace_api";

/// A structurally valid Argon2id memory cost below the writer's 19 MiB
/// production floor, used by the floor-rejection tests. Kept separate
/// from `TEST_FAST_KDF_MEM_COST` (which sits at the floor) so the fast
/// test params and the below-floor sentinel cannot drift together.
const BELOW_FLOOR_KDF_MEM: u32 = 8 * 1024;

#[ctor::dtor]
fn cleanup() {
    ferrocrypt_test_support::remove_per_process_workspace(TEST_WORKSPACE);
}

fn fresh_workspace(name: &str) -> PathBuf {
    // Per-process subtree, so a concurrent `cargo test` invocation of
    // this binary cannot delete files this run is using.
    let dir = ferrocrypt_test_support::per_process_workspace(TEST_WORKSPACE).join(name);
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("clean api workspace");
    }
    fs::create_dir_all(&dir).expect("create api workspace");
    dir
}

fn pass() -> Passphrase {
    Passphrase::new(PASSPHRASE)
}

/// Returns sorted, `/`-separated paths for every entry beneath `root`.
/// Output-inside-input tests use this to compare the restored tree with the
/// source tree recorded before encryption.
fn tree_names(root: &Path) -> Vec<String> {
    fn walk(dir: &Path, root: &Path, out: &mut Vec<String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            out.push(rel);
            if path.is_dir() {
                walk(&path, root, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

#[test]
fn encryptor_passphrase_round_trip() {
    let work = fresh_workspace("passphrase_round_trip");
    let input = work.join("data.txt");
    fs::write(&input, b"hello passphrase api").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let outcome = fast_passphrase_encryptor(pass())
        .write(&input, &out_dir, |_| {})
        .expect("encrypt");

    let restore = work.join("restored");
    fs::create_dir_all(&restore).unwrap();
    let decrypted = match Decryptor::open(&outcome.output_path).expect("open") {
        Decryptor::Passphrase(d) => d.decrypt(pass(), &restore, |_| {}).expect("decrypt"),
        Decryptor::PrivateKey(_) => panic!("expected passphrase decryptor"),
        _ => {
            unreachable!("Decryptor is non_exhaustive; only Passphrase and PrivateKey exist today")
        }
    };
    let restored_bytes = fs::read(decrypted.output_path).unwrap();
    assert_eq!(restored_bytes, b"hello passphrase api");
}

/// Encrypting a directory to its default destination inside that directory
/// must not include the ciphertext staging file or final `.fcr` file in the
/// restored tree. Source preparation completes before either output exists.
#[test]
fn encrypt_directory_to_output_inside_input_tree() {
    let work = fresh_workspace("output_inside_input_default");
    let input = work.join("input");
    fs::create_dir_all(&input).unwrap();
    fs::write(input.join("a.txt"), b"hello inside-output").unwrap();

    let outcome = fast_passphrase_encryptor(pass())
        .write(&input, &input, |_| {})
        .expect("encrypt with output inside the input directory");
    assert_eq!(outcome.output_path, input.join("input.fcr"));

    let restore = work.join("restored");
    fs::create_dir_all(&restore).unwrap();
    let decrypted = match Decryptor::open(&outcome.output_path).expect("open") {
        Decryptor::Passphrase(d) => d.decrypt(pass(), &restore, |_| {}).expect("decrypt"),
        Decryptor::PrivateKey(_) => panic!("expected passphrase decryptor"),
        _ => {
            unreachable!("Decryptor is non_exhaustive; only Passphrase and PrivateKey exist today")
        }
    };

    let names = tree_names(&decrypted.output_path);
    assert_eq!(
        names,
        vec!["a.txt".to_string()],
        "restored tree must match the pre-encryption input exactly"
    );
    assert_eq!(
        fs::read(decrypted.output_path.join("a.txt")).unwrap(),
        b"hello inside-output"
    );
}

/// Verifies the same rule for an explicit `save_as` path in a nested source
/// directory. The payload spans several stream chunks so the staging file is
/// written while source file contents are still being read.
#[test]
fn encrypt_directory_to_save_as_inside_nested_subdirectory() {
    let work = fresh_workspace("output_inside_input_save_as");
    let input = work.join("input");
    let nested = input.join("sub");
    fs::create_dir_all(&nested).unwrap();
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    fs::write(input.join("a.txt"), b"small").unwrap();
    fs::write(nested.join("big.bin"), &big).unwrap();

    let save_as = nested.join("out.fcr");
    let outcome = fast_passphrase_encryptor(pass())
        .save_as(&save_as)
        .write(&input, &work, |_| {})
        .expect("encrypt with save_as inside a nested input subdirectory");
    assert_eq!(outcome.output_path, save_as);

    let restore = work.join("restored");
    fs::create_dir_all(&restore).unwrap();
    let decrypted = match Decryptor::open(&outcome.output_path).expect("open") {
        Decryptor::Passphrase(d) => d.decrypt(pass(), &restore, |_| {}).expect("decrypt"),
        Decryptor::PrivateKey(_) => panic!("expected passphrase decryptor"),
        _ => {
            unreachable!("Decryptor is non_exhaustive; only Passphrase and PrivateKey exist today")
        }
    };

    let names = tree_names(&decrypted.output_path);
    assert_eq!(
        names,
        vec![
            "a.txt".to_string(),
            "sub".to_string(),
            "sub/big.bin".to_string(),
        ],
        "restored tree must match the pre-encryption input exactly"
    );
    assert_eq!(
        fs::read(decrypted.output_path.join("sub/big.bin")).unwrap(),
        big
    );
}

/// `PrivateKey::into_public_key` must return the same key the generated
/// `public.key` holds — the promise a caller relies on when recovering a
/// recipient string from a key pair whose public half was lost. Compares the
/// key material, the fingerprint, and the canonical recipient string, so a
/// value that decoded but carried the wrong suite would still fail.
#[test]
fn private_key_into_public_key_matches_the_generated_public_key() {
    let work = fresh_workspace("into_public_key");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let kg = generate_key_pair(&keys, pass(), |_| {}).expect("keygen");

    let from_file = PublicKey::from_key_file(&kg.public_key_path).expect("read public key");
    let recovered = PrivateKey::from_key_file(&kg.private_key_path, pass())
        .into_public_key(|_| {})
        .expect("unlock private key");

    assert_eq!(
        recovered.to_x25519_bytes().unwrap(),
        from_file.to_x25519_bytes().unwrap()
    );
    assert_eq!(
        recovered.fingerprint().unwrap(),
        from_file.fingerprint().unwrap()
    );
    assert_eq!(
        recovered.to_recipient_string().unwrap(),
        from_file.to_recipient_string().unwrap()
    );
}

/// A wrong unlock passphrase must fail the same way a decrypt does, and must
/// not reveal whether the file or the passphrase was at fault.
#[test]
fn private_key_into_public_key_rejects_a_wrong_passphrase() {
    let work = fresh_workspace("into_public_key_wrong_passphrase");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let kg = generate_key_pair(&keys, pass(), |_| {}).expect("keygen");

    match PrivateKey::from_key_file(&kg.private_key_path, Passphrase::new("not-the-passphrase"))
        .into_public_key(|_| {})
    {
        Err(CryptoError::KeyFileUnlockFailed) => {}
        other => panic!("expected KeyFileUnlockFailed, got {other:?}"),
    }
}

/// Both `private.key` unlock routes apply the passphrase-length bound before
/// they read the file, so a passphrase outside it reports the same caller
/// error either way. A key file that is not there is what proves the order:
/// a route reaching the filesystem first would report the missing path.
#[test]
fn private_key_unlock_routes_agree_on_a_too_long_passphrase() {
    let work = fresh_workspace("unlock_passphrase_precedence");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let kg = generate_key_pair(&keys, pass(), |_| {}).expect("keygen");
    let input = work.join("data.txt");
    fs::write(&input, b"payload").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();
    let outcome = Encryptor::with_public_key(
        PublicKey::from_key_file(&kg.public_key_path).expect("read public key"),
    )
    .write(&input, &out_dir, |_| {})
    .expect("encrypt");

    // One byte past the 4,096-byte bound, against a key file that is absent.
    let too_long = || Passphrase::new("a".repeat(4097));
    let missing = work.join("absent-private.key");

    let via_inspect = PrivateKey::from_key_file(&missing, too_long())
        .into_public_key(|_| {})
        .expect_err("into_public_key accepted an over-long passphrase");

    let decryptor = match Decryptor::open(&outcome.output_path).expect("open") {
        Decryptor::PrivateKey(d) => d,
        other => panic!("expected private-key decryptor, got {other:?}"),
    };
    let restore = work.join("restored");
    fs::create_dir_all(&restore).unwrap();
    let via_decrypt = decryptor
        .decrypt(
            PrivateKey::from_key_file(&missing, too_long()),
            &restore,
            |_| {},
        )
        .expect_err("decrypt accepted an over-long passphrase");

    for (route, err) in [("into_public_key", &via_inspect), ("decrypt", &via_decrypt)] {
        match err {
            CryptoError::InvalidInput(_) => {}
            other => panic!("{route} read the key file before the length bound: {other:?}"),
        }
    }
    assert_eq!(
        via_inspect.to_string(),
        via_decrypt.to_string(),
        "the two unlock routes disagree about an over-long passphrase",
    );
}

/// The resource policy a caller passes must reach both gates the unlock
/// applies. Without an override the method used the library defaults, so a key
/// pair generated under a raised [`KdfLimit`] decrypted but could not be
/// named — the library could decrypt with a key it could not inspect.
#[test]
fn private_key_into_public_key_applies_the_supplied_limits() {
    let work = fresh_workspace("into_public_key_limits");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let kg = generate_key_pair(&keys, pass(), |_| {}).expect("keygen");
    let expected = PublicKey::from_key_file(&kg.public_key_path)
        .and_then(|key| key.to_recipient_string())
        .expect("read public key");

    // A memory cap below the parameters the key file stores: the unlock must
    // refuse before it derives anything.
    match PrivateKey::from_key_file(&kg.private_key_path, pass()).into_public_key_with_limits(
        KdfLimit::new(TEST_FAST_KDF_MEM_COST - 1),
        KeyReadLimits::default(),
        |_| {},
    ) {
        Err(CryptoError::KdfResourceCapExceeded { .. }) => {}
        other => panic!("a lowered memory cap must refuse this key file, got {other:?}"),
    }

    // A wrapped-secret cap below the file's own: the key-file reader must
    // refuse before the header is even parsed.
    match PrivateKey::from_key_file(&kg.private_key_path, pass()).into_public_key_with_limits(
        KdfLimit::default(),
        KeyReadLimits::default().max_private_key_wrapped_secret_len(1),
        |_| {},
    ) {
        Err(CryptoError::PrivateKeyWrappedSecretCapExceeded { .. }) => {}
        other => panic!("a lowered key-file cap must refuse this key file, got {other:?}"),
    }

    // Both at their defaults reproduces `into_public_key` exactly.
    let recovered = PrivateKey::from_key_file(&kg.private_key_path, pass())
        .into_public_key_with_limits(KdfLimit::default(), KeyReadLimits::default(), |_| {})
        .expect("unlock under the default policy");
    assert_eq!(recovered.to_recipient_string().unwrap(), expected);
}

#[test]
fn encryptor_recipient_round_trip() {
    let work = fresh_workspace("recipient_round_trip");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let kg = generate_key_pair(&keys, pass(), |_| {}).expect("keygen");
    let input = work.join("data.txt");
    fs::write(&input, b"hello recipient api").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let outcome = Encryptor::with_public_key(
        PublicKey::from_key_file(&kg.public_key_path).expect("read public key"),
    )
    .write(&input, &out_dir, |_| {})
    .expect("encrypt");

    let restore = work.join("restored");
    fs::create_dir_all(&restore).unwrap();
    let decrypted = match Decryptor::open(&outcome.output_path).expect("open") {
        Decryptor::PrivateKey(d) => d
            .decrypt(
                PrivateKey::from_key_file(&kg.private_key_path, pass()),
                &restore,
                |_| {},
            )
            .expect("decrypt"),
        Decryptor::Passphrase(_) => panic!("expected private-key decryptor"),
        _ => {
            unreachable!("Decryptor is non_exhaustive; only Passphrase and PrivateKey exist today")
        }
    };
    let restored_bytes = fs::read(decrypted.output_path).unwrap();
    assert_eq!(restored_bytes, b"hello recipient api");
}

#[test]
fn encryptor_with_recipients_each_can_decrypt() {
    let work = fresh_workspace("multi_recipients");
    let keys_a = work.join("keys_a");
    let keys_b = work.join("keys_b");
    fs::create_dir_all(&keys_a).unwrap();
    fs::create_dir_all(&keys_b).unwrap();
    let kg_a = generate_key_pair(&keys_a, pass(), |_| {}).expect("keygen alice");
    let kg_b = generate_key_pair(&keys_b, pass(), |_| {}).expect("keygen bob");
    let input = work.join("data.txt");
    fs::write(&input, b"multi recipient payload").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let outcome = Encryptor::with_public_keys([
        PublicKey::from_key_file(&kg_a.public_key_path).expect("read public key"),
        PublicKey::from_key_file(&kg_b.public_key_path).expect("read public key"),
    ])
    .expect("with_public_keys")
    .write(&input, &out_dir, |_| {})
    .expect("encrypt");

    for (label, kg) in [("alice", &kg_a), ("bob", &kg_b)] {
        let restore = work.join(format!("restored-{label}"));
        fs::create_dir_all(&restore).unwrap();
        let decrypted = match Decryptor::open(&outcome.output_path).expect("open") {
            Decryptor::PrivateKey(d) => d
                .decrypt(
                    PrivateKey::from_key_file(&kg.private_key_path, pass()),
                    &restore,
                    |_| {},
                )
                .expect("decrypt"),
            Decryptor::Passphrase(_) => panic!("expected private-key decryptor"),
            _ => unreachable!("Decryptor is non_exhaustive"),
        };
        let restored_bytes = fs::read(decrypted.output_path).unwrap();
        assert_eq!(
            restored_bytes, b"multi recipient payload",
            "{label} restored bytes drifted"
        );
    }
}

#[test]
fn encryptor_with_recipients_rejects_empty() {
    let err = Encryptor::with_public_keys(std::iter::empty::<PublicKey>()).unwrap_err();
    assert!(
        matches!(err, CryptoError::EmptyRecipientList),
        "expected EmptyRecipientList, got {err:?}"
    );
}

/// Generates a post-quantum key pair into `dir` with the test-fast Argon2id
/// parameters.
fn generate_post_quantum_key_pair(dir: &Path) -> ferrocrypt::KeyGenOutcome {
    fs::create_dir_all(dir).unwrap();
    fast_keypair_generator(pass())
        .key_type(KeyType::X25519MlKem768)
        .write(dir, |_| {})
        .expect("post-quantum keygen")
}

/// Decrypts `fcr` into a fresh `restore` directory with the private key of
/// `kg`.
fn decrypt_with(
    fcr: &Path,
    kg: &ferrocrypt::KeyGenOutcome,
    restore: &Path,
) -> Result<ferrocrypt::DecryptOutcome, CryptoError> {
    fs::create_dir_all(restore).unwrap();
    match Decryptor::open(fcr)? {
        Decryptor::PrivateKey(d) => d.decrypt(
            PrivateKey::from_key_file(&kg.private_key_path, pass()),
            restore,
            |_| {},
        ),
        Decryptor::Passphrase(_) => panic!("expected private-key decryptor"),
        _ => unreachable!("Decryptor is non_exhaustive"),
    }
}

/// A post-quantum key pair loads under the default limits, encrypts to
/// several recipients, and each private key decrypts the file.
#[test]
fn post_quantum_key_pairs_round_trip() {
    let work = fresh_workspace("post_quantum_round_trip");
    let kg_a = generate_post_quantum_key_pair(&work.join("keys_a"));
    let kg_b = generate_post_quantum_key_pair(&work.join("keys_b"));
    let input = work.join("data.txt");
    fs::write(&input, b"post-quantum payload").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let public_a = PublicKey::from_key_file(&kg_a.public_key_path).expect("read public key");
    assert_eq!(public_a.key_type(), KeyType::X25519MlKem768);
    assert_eq!(
        public_a.to_recipient_string().unwrap(),
        kg_a.recipient_string
    );
    assert_eq!(public_a.fingerprint().unwrap(), kg_a.fingerprint);
    assert!(
        kg_a.recipient_string.len() > 1_024,
        "the default cap admits a long string"
    );

    let outcome = Encryptor::with_public_keys([
        public_a,
        PublicKey::from_key_file(&kg_b.public_key_path).expect("read public key"),
    ])
    .expect("with_public_keys")
    .write(&input, &out_dir, |_| {})
    .expect("encrypt");

    for (label, kg) in [("a", &kg_a), ("b", &kg_b)] {
        let decrypted = decrypt_with(
            &outcome.output_path,
            kg,
            &work.join(format!("restored-{label}")),
        )
        .expect("decrypt");
        assert_eq!(
            decrypted.recipient_mode.kind(),
            AuthenticatedRecipientModeKind::PublicKey
        );
        assert_eq!(
            fs::read(decrypted.output_path).unwrap(),
            b"post-quantum payload"
        );
    }
}

/// `Decryptor::open` reports the key type of a public-key file's recipients,
/// and `probe_private_key_type` the same type for the private key that opens
/// it.
#[test]
fn decryptor_and_private_key_report_the_same_key_type() {
    let work = fresh_workspace("decryptor_key_type");
    let input = work.join("data.txt");
    fs::write(&input, b"key type payload").unwrap();

    for (label, key_type) in [
        ("x25519", KeyType::X25519),
        ("post_quantum", KeyType::X25519MlKem768),
    ] {
        let keys = work.join(format!("keys-{label}"));
        fs::create_dir_all(&keys).unwrap();
        let kg = fast_keypair_generator(pass())
            .key_type(key_type)
            .write(&keys, |_| {})
            .expect("keygen");
        assert_eq!(
            probe_private_key_type(&kg.private_key_path).expect("probe private key"),
            key_type,
            "{label}"
        );

        let out_dir = work.join(format!("out-{label}"));
        fs::create_dir_all(&out_dir).unwrap();
        let public_key = PublicKey::from_key_file(&kg.public_key_path).expect("read public key");
        let fcr = Encryptor::with_public_key(public_key)
            .write(&input, &out_dir, |_| {})
            .expect("encrypt")
            .output_path;

        match Decryptor::open(&fcr).expect("open") {
            Decryptor::PrivateKey(d) => assert_eq!(d.key_type(), key_type, "{label}"),
            other => panic!("{label}: expected a private-key decryptor, got {other:?}"),
        }
    }
}

/// The public key unlocked from a post-quantum `private.key` is the one
/// stored beside it, and it has no X25519 form.
#[test]
fn post_quantum_private_key_into_public_key_matches_the_generated_public_key() {
    let work = fresh_workspace("post_quantum_into_public_key");
    let kg = generate_post_quantum_key_pair(&work.join("keys"));

    let recovered = PrivateKey::from_key_file(&kg.private_key_path, pass())
        .into_public_key(|_| {})
        .expect("unlock private key");

    assert_eq!(recovered.key_type(), KeyType::X25519MlKem768);
    assert_eq!(
        recovered.to_recipient_string().unwrap(),
        kg.recipient_string
    );
    assert_eq!(recovered.fingerprint().unwrap(), kg.fingerprint);
    assert!(matches!(
        recovered.to_x25519_bytes(),
        Err(CryptoError::InvalidInput(_))
    ));
    ferrocrypt::validate_private_key_file(&kg.private_key_path).expect("validate private key");
    ferrocrypt::validate_public_key_file(&kg.public_key_path).expect("validate public key");
}

/// One file takes recipients of one key type: an `x25519` recipient beside an
/// `x25519-mlkem768` one is refused before any work, in either order, with
/// the report a reader of such a file gives.
#[test]
fn encryptor_with_recipients_rejects_mixed_key_types() {
    let work = fresh_workspace("mixed_key_types");
    let classic = generate_key_pair(work.join("classic"), pass(), |_| {}).expect("keygen");
    let post_quantum = generate_post_quantum_key_pair(&work.join("post_quantum"));
    let read = |kg: &ferrocrypt::KeyGenOutcome| {
        PublicKey::from_key_file(&kg.public_key_path).expect("read public key")
    };

    for keys in [
        [read(&classic), read(&post_quantum)],
        [read(&post_quantum), read(&classic)],
    ] {
        match Encryptor::with_public_keys(keys) {
            Err(CryptoError::IncompatibleRecipients { type_name, policy }) => {
                assert_eq!(type_name, "x25519-mlkem768");
                assert!(matches!(policy, MixingPolicy::Custom { .. }));
            }
            other => panic!("expected IncompatibleRecipients, got {other:?}"),
        }
    }
}

/// A key of the other type opens no slot: each key type tries the slots of
/// its own type only.
#[test]
fn a_key_of_the_other_type_opens_no_slot() {
    let work = fresh_workspace("other_key_type");
    let classic = generate_key_pair(work.join("classic"), pass(), |_| {}).expect("keygen");
    let post_quantum = generate_post_quantum_key_pair(&work.join("post_quantum"));
    let input = work.join("data.txt");
    fs::write(&input, b"one key type").unwrap();

    for (index, (encrypt_to, decrypt_with_kg, key_type_name)) in [
        (&classic, &post_quantum, "x25519-mlkem768"),
        (&post_quantum, &classic, "x25519"),
    ]
    .into_iter()
    .enumerate()
    {
        let out_dir = work.join(format!("out-{index}"));
        fs::create_dir_all(&out_dir).unwrap();
        let outcome = Encryptor::with_public_key(
            PublicKey::from_key_file(&encrypt_to.public_key_path).expect("read public key"),
        )
        .write(&input, &out_dir, |_| {})
        .expect("encrypt");
        let restore = work.join(format!("restored-{index}"));

        match decrypt_with(&outcome.output_path, decrypt_with_kg, &restore) {
            Err(CryptoError::RecipientUnwrapFailed { type_name }) => {
                assert_eq!(type_name, key_type_name);
            }
            other => panic!("expected RecipientUnwrapFailed, got {other:?}"),
        }
        assert!(tree_names(&restore).is_empty(), "no output is written");
    }
}

#[test]
fn save_as_overrides_default_filename() {
    let work = fresh_workspace("save_as");
    let input = work.join("data.txt");
    fs::write(&input, b"x").unwrap();
    let custom = work.join("custom-name.fcr");

    let outcome = fast_passphrase_encryptor(pass())
        .save_as(&custom)
        .write(&input, &work, |_| {})
        .expect("encrypt");

    assert_eq!(outcome.output_path, custom, "save_as path not honored");
    assert!(custom.exists(), "custom path missing on disk");
}

#[test]
fn decryptor_open_rejects_directory() {
    let work = fresh_workspace("open_dir");
    let err = Decryptor::open(&work).unwrap_err();
    match err {
        CryptoError::InvalidInput(msg) => {
            assert!(msg.contains("directory"), "unexpected message: {msg:?}");
        }
        other => panic!("expected InvalidInput, got {other:?}"),
    }
}

#[test]
fn decryptor_open_rejects_non_fcr_file() {
    let work = fresh_workspace("open_bad_magic");
    let path = work.join("plain.txt");
    fs::write(&path, b"this is not a FerroCrypt file").unwrap();
    let err = Decryptor::open(&path).unwrap_err();
    match err {
        CryptoError::InvalidFormat(FormatDefect::BadMagic) => {}
        other => panic!("expected InvalidFormat(BadMagic), got {other:?}"),
    }
}

/// `FORMAT.md` §3.1 checks the length of the 12-byte prefix before its magic,
/// so `Decryptor::open` reports an input shorter than a prefix as truncated
/// whatever its bytes, and only one of at least 12 bytes without the magic as
/// `BadMagic`. The probe routes every input without the magic to encryption,
/// the first bytes of the magic alone included, and reports the magic alone as
/// a file cut short.
#[test]
fn decryptor_open_checks_the_prefix_length_before_the_magic() {
    const PREFIX_LEN: usize = 12;

    let work = fresh_workspace("open_prefix_length");
    for (contents, expected) in [
        (Vec::new(), FormatDefect::Truncated),
        (MAGIC[..MAGIC.len() - 1].to_vec(), FormatDefect::Truncated),
        (MAGIC.to_vec(), FormatDefect::Truncated),
        (vec![b'x'; PREFIX_LEN - 1], FormatDefect::Truncated),
        (vec![b'x'; PREFIX_LEN], FormatDefect::BadMagic),
    ] {
        let len = contents.len();
        let path = work.join(format!("input-{len}.bin"));
        fs::write(&path, &contents).unwrap();
        match Decryptor::open(&path).unwrap_err() {
            CryptoError::InvalidFormat(defect) if defect == expected => {}
            other => panic!("{len} bytes: expected InvalidFormat({expected:?}), got {other:?}"),
        }
        let probed = probe_recipient_mode(&path);
        if contents.starts_with(&MAGIC) {
            assert!(
                matches!(
                    probed,
                    Err(CryptoError::InvalidFormat(FormatDefect::Truncated))
                ),
                "{len} bytes: the magic alone is a FerroCrypt file cut short, got {probed:?}"
            );
        } else {
            assert!(
                matches!(probed, Ok(None)),
                "{len} bytes: an input without the magic routes to encryption, got {probed:?}"
            );
        }
    }
}

#[test]
fn decryptor_open_rejects_missing_input() {
    let err = Decryptor::open("/nonexistent/never/exists.fcr").unwrap_err();
    assert!(
        matches!(err, CryptoError::InputPath),
        "expected InputPath, got {err:?}"
    );
}

#[test]
fn probe_recipient_mode_reports_input_path_for_missing_file() {
    let err = probe_recipient_mode("/nonexistent/never/exists.fcr").unwrap_err();
    assert!(
        matches!(err, CryptoError::InputPath),
        "expected InputPath, got {err:?}"
    );
}

/// A `.fcr` that disappears between `Decryptor::open` and `decrypt` must
/// surface the same typed `InputPath` the open itself reports for a
/// missing input, not a raw I/O error.
#[test]
fn passphrase_decrypt_reports_input_path_when_file_vanishes() {
    let work = fresh_workspace("decrypt_vanished_input");
    let input = work.join("data.txt");
    fs::write(&input, b"x").unwrap();
    let outcome = fast_passphrase_encryptor(pass())
        .write(&input, &work, |_| {})
        .expect("encrypt");

    let decryptor = match Decryptor::open(&outcome.output_path).expect("open") {
        Decryptor::Passphrase(d) => d,
        other => panic!("expected passphrase decryptor, got {other:?}"),
    };
    fs::remove_file(&outcome.output_path).unwrap();

    let err = decryptor.decrypt(pass(), &work, |_| {}).unwrap_err();
    assert!(
        matches!(err, CryptoError::InputPath),
        "expected InputPath, got {err:?}"
    );
}

/// Private-key variant of the missing-input test. Opening the decryption
/// session occurs before `private.key` is unlocked, so the missing file must
/// return `InputPath` without starting Argon2id.
#[test]
fn private_key_decrypt_reports_input_path_when_file_vanishes() {
    let work = fresh_workspace("pk_decrypt_vanished_input");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let kg = generate_key_pair(&keys, pass(), |_| {}).expect("keygen");
    let input = work.join("data.txt");
    fs::write(&input, b"x").unwrap();
    let outcome = Encryptor::with_public_key(
        PublicKey::from_key_file(&kg.public_key_path).expect("read public key"),
    )
    .write(&input, &work, |_| {})
    .expect("encrypt");

    let decryptor = match Decryptor::open(&outcome.output_path).expect("open") {
        Decryptor::PrivateKey(d) => d,
        other => panic!("expected private-key decryptor, got {other:?}"),
    };
    fs::remove_file(&outcome.output_path).unwrap();

    let unlock_event_count = std::cell::Cell::new(0u32);
    let err = decryptor
        .decrypt(
            PrivateKey::from_key_file(&kg.private_key_path, pass()),
            &work,
            |evt| {
                if matches!(evt, ferrocrypt::ProgressEvent::UnlockingPrivateKey) {
                    unlock_event_count.set(unlock_event_count.get() + 1);
                }
            },
        )
        .unwrap_err();
    assert!(
        matches!(err, CryptoError::InputPath),
        "expected InputPath, got {err:?}"
    );
    assert_eq!(
        unlock_event_count.get(),
        0,
        "Argon2id unlock ran before the vanished-input rejection",
    );
}

/// Replacing the encrypted-file path after `PrivateKeyDecryptor::decrypt`
/// opens and validates it must not change the file being decrypted. The test
/// performs the replacement from the `UnlockingPrivateKey` progress callback.
/// Decryption must still restore the content from the originally opened file.
#[test]
fn private_key_decrypt_uses_the_validated_file_not_a_swapped_replacement() {
    let work = fresh_workspace("pk_decrypt_swap_after_open");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let kg = generate_key_pair(&keys, pass(), |_| {}).expect("keygen");

    let original = work.join("original.txt");
    fs::write(&original, b"original plaintext").unwrap();
    let substitute = work.join("substitute.txt");
    fs::write(&substitute, b"substitute plaintext").unwrap();

    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();
    let original_fcr = Encryptor::with_public_key(
        PublicKey::from_key_file(&kg.public_key_path).expect("read public key"),
    )
    .write(&original, &out_dir, |_| {})
    .expect("encrypt original")
    .output_path;
    let substitute_fcr = Encryptor::with_public_key(
        PublicKey::from_key_file(&kg.public_key_path).expect("read public key"),
    )
    .write(&substitute, &out_dir, |_| {})
    .expect("encrypt substitute")
    .output_path;

    let decryptor = match Decryptor::open(&original_fcr).expect("open") {
        Decryptor::PrivateKey(d) => d,
        other => panic!("expected private-key decryptor, got {other:?}"),
    };

    let restore = work.join("restored");
    fs::create_dir_all(&restore).unwrap();
    let swapped = std::cell::Cell::new(false);
    let outcome = decryptor
        .decrypt(
            PrivateKey::from_key_file(&kg.private_key_path, pass()),
            &restore,
            |evt| {
                if matches!(evt, ferrocrypt::ProgressEvent::UnlockingPrivateKey) && !swapped.get() {
                    swapped.set(true);
                    fs::rename(&substitute_fcr, &original_fcr)
                        .expect("swap the encrypted file during the unlock");
                }
            },
        )
        .expect("decrypt must succeed against the originally opened file");

    assert!(
        swapped.get(),
        "sanity: the swap really happened during the unlock"
    );
    assert_eq!(
        outcome.output_path,
        restore.join("original.txt"),
        "the restored name must come from the originally opened file"
    );
    assert_eq!(
        fs::read(&outcome.output_path).unwrap(),
        b"original plaintext",
        "the restored content must come from the originally opened file"
    );
}

/// A `PublicKey` must keep encrypting to the key it was built from, even
/// after the file it came from is replaced with a different key.
///
/// This is what makes an out-of-band fingerprint check meaningful: a caller
/// that shows a fingerprint and then encrypts with the same value must not
/// silently address the file to whoever replaced the key in between. The test
/// builds a key from A's file, overwrites that file with B's key, and then
/// checks both the fingerprint and the actual recipient of the output.
#[test]
fn public_key_encrypts_to_the_key_it_was_built_from_after_the_file_is_replaced() {
    let work = fresh_workspace("public_key_snapshot_survives_swap");
    let keys_a = work.join("keys_a");
    let keys_b = work.join("keys_b");
    fs::create_dir_all(&keys_a).unwrap();
    fs::create_dir_all(&keys_b).unwrap();
    let kg_a = generate_key_pair(&keys_a, pass(), |_| {}).expect("keygen A");
    let kg_b = generate_key_pair(&keys_b, pass(), |_| {}).expect("keygen B");

    let recipient = PublicKey::from_key_file(&kg_a.public_key_path).expect("read A's public key");
    let fingerprint_before = recipient.fingerprint().expect("fingerprint A");

    // The verified key file now holds B's key instead.
    fs::copy(&kg_b.public_key_path, &kg_a.public_key_path).expect("replace A's key file with B's");
    let fingerprint_of_replacement = PublicKey::from_key_file(&kg_a.public_key_path)
        .expect("read the replaced file")
        .fingerprint()
        .expect("fingerprint the replacement");
    assert_ne!(
        fingerprint_before, fingerprint_of_replacement,
        "sanity: the replacement really is a different key"
    );

    let input = work.join("secret.txt");
    fs::write(&input, b"bound to the verified key").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();
    let fcr = Encryptor::with_public_key(recipient.clone())
        .write(&input, &out_dir, |_| {})
        .expect("encrypt")
        .output_path;

    assert_eq!(
        recipient.fingerprint().expect("fingerprint after the swap"),
        fingerprint_before,
        "the fingerprint must still describe the key this value was built from"
    );

    // A's private key decrypts the output; B's, whose public key now sits at
    // the path that was used, does not.
    let restore = work.join("restored");
    fs::create_dir_all(&restore).unwrap();
    let decryptor = match Decryptor::open(&fcr).expect("open") {
        Decryptor::PrivateKey(d) => d,
        other => panic!("expected private-key decryptor, got {other:?}"),
    };
    let outcome = decryptor
        .decrypt(
            PrivateKey::from_key_file(&kg_a.private_key_path, pass()),
            &restore,
            |_| {},
        )
        .expect("A's private key must decrypt the output");
    assert_eq!(
        fs::read(&outcome.output_path).unwrap(),
        b"bound to the verified key"
    );

    let restore_b = work.join("restored_b");
    fs::create_dir_all(&restore_b).unwrap();
    let decryptor_b = match Decryptor::open(&fcr).expect("open") {
        Decryptor::PrivateKey(d) => d,
        other => panic!("expected private-key decryptor, got {other:?}"),
    };
    let err = decryptor_b
        .decrypt(
            PrivateKey::from_key_file(&kg_b.private_key_path, pass()),
            &restore_b,
            |_| {},
        )
        .expect_err("the substituted key must not be able to read the output");
    assert!(
        matches!(&err, CryptoError::RecipientUnwrapFailed { type_name } if type_name == "x25519"),
        "expected no matching recipient slot, got {err:?}"
    );
}

/// Key generation must return a recipient string and a fingerprint that
/// describe one key, so a caller can publish the string and have the
/// fingerprint it showed vouch for it. Both come from the material the
/// call generated, and the test pins that they agree with `public.key`
/// as written and with each other.
#[test]
fn key_generation_returns_a_recipient_string_matching_its_fingerprint() {
    let work = fresh_workspace("keygen_recipient_string");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let outcome = generate_key_pair(&keys, pass(), |_| {}).expect("keygen");

    let from_file = PublicKey::from_key_file(&outcome.public_key_path).expect("read public.key");
    assert_eq!(
        from_file.to_recipient_string().expect("recipient string"),
        outcome.recipient_string,
        "the returned string must be the one written to public.key"
    );
    assert_eq!(
        from_file.fingerprint().expect("fingerprint"),
        outcome.fingerprint,
        "the returned fingerprint must describe the same key"
    );

    let parsed: PublicKey = outcome
        .recipient_string
        .parse()
        .expect("the returned string must parse as a recipient");
    assert_eq!(
        parsed.fingerprint().expect("fingerprint of the parsed key"),
        outcome.fingerprint,
        "the string and the fingerprint must describe one key"
    );
}

/// An empty passphrase is rejected before input-path validation, so a missing
/// input does not hide the passphrase error.
#[test]
fn encryptor_passphrase_rejects_empty_before_input_check() {
    let work = fresh_workspace("empty_pass_before_input");
    let missing = work.join("does-not-exist.txt");
    let err = fast_passphrase_encryptor(Passphrase::new(String::new()))
        .write(&missing, &work, |_| {})
        .unwrap_err();
    match err {
        CryptoError::InvalidInput(msg) => assert!(
            msg.contains("Passphrase"),
            "expected Passphrase rejection, got {msg:?}"
        ),
        other => panic!("expected InvalidInput, got {other:?}"),
    }
}

/// `Encryptor` must redact its passphrase in `Debug` output.
#[test]
fn encryptor_debug_does_not_leak_passphrase() {
    const SECRET: &str = "totally-secret-passphrase-9F2";
    let encryptor = fast_passphrase_encryptor(Passphrase::new(SECRET));
    let rendered = format!("{encryptor:?}");
    assert!(
        !rendered.contains(SECRET),
        "Encryptor leaked passphrase into Debug output: {rendered}"
    );
}

/// Pins the same redaction invariant on `PrivateKey`, which embeds the
/// unlock passphrase bound by `PrivateKey::from_key_file`.
#[test]
fn private_key_debug_does_not_leak_passphrase() {
    const SECRET: &str = "totally-secret-key-passphrase-7C4";
    let key = PrivateKey::from_key_file("private.key", Passphrase::new(SECRET));
    let rendered = format!("{key:?}");
    assert!(
        !rendered.contains(SECRET),
        "PrivateKey leaked passphrase into Debug output: {rendered}"
    );
}

#[test]
fn probe_recipient_mode_round_trips_via_encryptor() {
    let work = fresh_workspace("probe_round_trip");
    let input = work.join("data.txt");
    fs::write(&input, b"x").unwrap();
    let outcome = fast_passphrase_encryptor(pass())
        .write(&input, &work, |_| {})
        .expect("encrypt");
    assert!(
        probe_recipient_mode(&outcome.output_path)
            .unwrap()
            .is_some(),
        "encrypt output must classify as a known FerroCrypt mode"
    );
}

/// Regression: verifies that `DecryptOutcome::recipient_mode` is populated
/// with the mode that actually authenticated the file, not the other one.
/// Without this test, swapping the two `AuthenticatedRecipientMode::*()`
/// constructors between `PassphraseDecryptor::decrypt` and
/// `PrivateKeyDecryptor::decrypt` would silently compile and pass every
/// other test — those check `output_path` but not which mode authenticated.
#[test]
fn decrypt_outcome_carries_authenticated_passphrase_mode() {
    let work = fresh_workspace("outcome_mode_passphrase");
    let input = work.join("data.txt");
    fs::write(&input, b"plaintext").unwrap();
    let encrypted = fast_passphrase_encryptor(pass())
        .write(&input, &work, |_| {})
        .expect("encrypt");

    let restore = work.join("restored");
    fs::create_dir_all(&restore).unwrap();
    let outcome = match Decryptor::open(&encrypted.output_path).expect("open") {
        Decryptor::Passphrase(d) => d.decrypt(pass(), &restore, |_| {}).expect("decrypt"),
        other => panic!("expected passphrase decryptor, got {other:?}"),
    };
    assert!(
        outcome.recipient_mode.is_passphrase(),
        "passphrase decrypt must report passphrase mode, got {}",
        outcome.recipient_mode
    );
    assert!(!outcome.recipient_mode.is_public_key());
}

/// Companion regression for the recipient (X25519) decrypt path.
#[test]
fn decrypt_outcome_carries_authenticated_public_key_mode() {
    let work = fresh_workspace("outcome_mode_public_key");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let kg = generate_key_pair(&keys, pass(), |_| {}).expect("keygen");
    let input = work.join("data.txt");
    fs::write(&input, b"plaintext").unwrap();
    let encrypted = Encryptor::with_public_key(
        PublicKey::from_key_file(&kg.public_key_path).expect("read public key"),
    )
    .write(&input, &work, |_| {})
    .expect("encrypt");

    let restore = work.join("restored");
    fs::create_dir_all(&restore).unwrap();
    let outcome = match Decryptor::open(&encrypted.output_path).expect("open") {
        Decryptor::PrivateKey(d) => d
            .decrypt(
                PrivateKey::from_key_file(&kg.private_key_path, pass()),
                &restore,
                |_| {},
            )
            .expect("decrypt"),
        other => panic!("expected private-key decryptor, got {other:?}"),
    };
    assert!(
        outcome.recipient_mode.is_public_key(),
        "public-key decrypt must report public-key mode, got {}",
        outcome.recipient_mode
    );
    assert!(!outcome.recipient_mode.is_passphrase());
}

/// Exercises the new `archive_limits()` builder on
/// [`PassphraseDecryptor`]. The bug being guarded is that callers who
/// raise the encrypt-side cap had no way to lift the decrypt-side cap,
/// so a legitimately-encrypted archive could be un-decryptable under
/// default decrypt limits. Setting a TIGHT decrypt cap proves the
/// value is plumbed through to `unarchive`.
#[test]
fn passphrase_decryptor_archive_limits_constrains_extraction() {
    use ferrocrypt::ArchiveLimits;

    let work = fresh_workspace("passphrase_archive_limits");
    let dir = work.join("input");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("a.txt"), b"a").unwrap();
    fs::write(dir.join("b.txt"), b"b").unwrap();
    fs::write(dir.join("c.txt"), b"c").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let outcome = fast_passphrase_encryptor(pass())
        .write(&dir, &out_dir, |_| {})
        .expect("encrypt");

    let restore = work.join("restored");
    fs::create_dir_all(&restore).unwrap();
    let tight = ArchiveLimits::default().max_entry_count(1);
    let result = match Decryptor::open(&outcome.output_path).expect("open") {
        Decryptor::Passphrase(d) => d.archive_limits(tight).decrypt(pass(), &restore, |_| {}),
        _ => panic!("expected passphrase decryptor"),
    };
    match result {
        Err(CryptoError::ArchiveEntryCountCapExceeded { local_cap: 1, .. }) => {}
        other => panic!("expected the typed entry-count cap error, got {other:?}"),
    }
}

/// Mirrors `passphrase_decryptor_archive_limits_constrains_extraction`
/// for [`PrivateKeyDecryptor`]: the `archive_limits()` builder must
/// reach `unarchive` on the public-key decrypt path too.
#[test]
fn recipient_decryptor_archive_limits_constrains_extraction() {
    use ferrocrypt::ArchiveLimits;

    let work = fresh_workspace("recipient_archive_limits");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let kg = generate_key_pair(&keys, pass(), |_| {}).expect("keygen");
    let dir = work.join("input");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("a.txt"), b"a").unwrap();
    fs::write(dir.join("b.txt"), b"b").unwrap();
    fs::write(dir.join("c.txt"), b"c").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let outcome = Encryptor::with_public_key(
        PublicKey::from_key_file(&kg.public_key_path).expect("read public key"),
    )
    .write(&dir, &out_dir, |_| {})
    .expect("encrypt");

    let restore = work.join("restored");
    fs::create_dir_all(&restore).unwrap();
    let tight = ArchiveLimits::default().max_entry_count(1);
    let result = match Decryptor::open(&outcome.output_path).expect("open") {
        Decryptor::PrivateKey(d) => d.archive_limits(tight).decrypt(
            PrivateKey::from_key_file(&kg.private_key_path, pass()),
            &restore,
            |_| {},
        ),
        _ => panic!("expected private-key decryptor"),
    };
    match result {
        Err(CryptoError::ArchiveEntryCountCapExceeded { local_cap: 1, .. }) => {}
        other => panic!("expected the typed entry-count cap error, got {other:?}"),
    }
}

/// A file whose path depth exceeds the reader's default cap is rejected
/// with `ArchivePathDepthCapExceeded`. Raising the reader's cap to cover the
/// actual depth allows decryption; this test uses the same raised limits on
/// both sides.
#[test]
fn archive_limits_writer_raised_default_reader_rejects_path_depth() {
    use ferrocrypt::ArchiveLimits;

    let work = fresh_workspace("archive_limits_asymmetric_path_depth");
    let input = work.join("input");
    // Archive paths are emitted as `<root>/<rel>`: the input directory
    // contributes one component (`input`), each nested `a` adds one,
    // and the leaf file adds one. 64 nested directories therefore
    // produce a leaf entry with 66 components — two over the default
    // reader cap of 64, so the rejection cannot be a fence-post mistake.
    let mut deepest = input.clone();
    for _ in 0..64 {
        deepest = deepest.join("a");
    }
    fs::create_dir_all(&deepest).unwrap();
    fs::write(deepest.join("leaf.txt"), b"deep payload").unwrap();

    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    // Writer raises `max_path_depth` so the encrypt-side preflight
    // accepts the deep tree. Without this raise the writer's own
    // preflight would reject before any payload bytes were written.
    let raised = ArchiveLimits::default().max_path_depth(80);
    let outcome = fast_passphrase_encryptor(pass())
        .archive_limits(raised)
        .write(&input, &out_dir, |_| {})
        .expect("encrypt");

    // Default reader: rejects on extract with the typed path-depth
    // cap error from `enforce_per_entry_caps`.
    let restore = work.join("restored");
    fs::create_dir_all(&restore).unwrap();
    let default_decrypt = match Decryptor::open(&outcome.output_path).expect("open") {
        Decryptor::Passphrase(d) => d.decrypt(pass(), &restore, |_| {}),
        _ => panic!("expected passphrase decryptor"),
    };
    match default_decrypt {
        Err(CryptoError::ArchivePathDepthCapExceeded { local_cap: 64, .. }) => {}
        other => panic!("expected default reader to reject deep file, got {other:?}"),
    }

    // Reader raises `archive_limits` to match the writer: succeeds.
    let restore2 = work.join("restored2");
    fs::create_dir_all(&restore2).unwrap();
    let raised_decrypt = match Decryptor::open(&outcome.output_path).expect("open") {
        Decryptor::Passphrase(d) => d
            .archive_limits(raised)
            .decrypt(pass(), &restore2, |_| {})
            .expect("raised reader must accept the file the default reader refused"),
        _ => panic!("expected passphrase decryptor"),
    };
    assert!(raised_decrypt.output_path.is_dir());
    let mut leaf = raised_decrypt.output_path.clone();
    for _ in 0..64 {
        leaf = leaf.join("a");
    }
    leaf = leaf.join("leaf.txt");
    assert_eq!(fs::read(&leaf).unwrap(), b"deep payload");
}

/// Round-trip with raised caps on both sides — the writer-and-reader-
/// aligned case the new builder enables. Without `Decryptor::archive_limits`, this
/// pattern was impossible: the encrypt side could exceed defaults but
/// the decrypt side was hardcoded to `ArchiveLimits::default()`.
#[test]
fn archive_limits_raised_on_both_sides_round_trips() {
    use ferrocrypt::ArchiveLimits;

    let work = fresh_workspace("archive_limits_raised");
    let dir = work.join("input");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("a.txt"), b"alpha").unwrap();
    fs::write(dir.join("b.txt"), b"beta").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let raised = ArchiveLimits::default()
        .max_entry_count(8)
        .max_path_depth(8);
    let outcome = fast_passphrase_encryptor(pass())
        .archive_limits(raised)
        .write(&dir, &out_dir, |_| {})
        .expect("encrypt");

    let restore = work.join("restored");
    fs::create_dir_all(&restore).unwrap();
    let outcome_decrypt = match Decryptor::open(&outcome.output_path).expect("open") {
        Decryptor::Passphrase(d) => d
            .archive_limits(raised)
            .decrypt(pass(), &restore, |_| {})
            .expect("decrypt"),
        _ => panic!("expected passphrase decryptor"),
    };
    let extracted = outcome_decrypt.output_path;
    assert!(extracted.is_dir());
    assert_eq!(fs::read(extracted.join("a.txt")).unwrap(), b"alpha");
    assert_eq!(fs::read(extracted.join("b.txt")).unwrap(), b"beta");
}

/// Encrypts to 80 of the same recipient — above the default
/// `RECIPIENT_COUNT_LOCAL_CAP_DEFAULT` (64) but well below the
/// structural ceiling (4096). [`Decryptor::open`] with default limits
/// MUST refuse the file with [`CryptoError::RecipientCountCapExceeded`];
/// the same file MUST decrypt successfully when the caller raises the
/// cap via [`Decryptor::open_with_limits`] /
/// [`HeaderReadLimits::max_recipient_count`].
#[test]
fn decryptor_open_with_limits_accepts_recipient_count_above_default() {
    let work = fresh_workspace("recipient_count_above_default");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let kg = generate_key_pair(&keys, pass(), |_| {}).expect("keygen");
    let input = work.join("data.txt");
    fs::write(&input, b"raised count payload").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    // 80 copies of the same recipient produce a file with 80 x25519
    // recipient entries. Each entry independently wraps the same
    // file_key, so the holder of `kg`'s private key can decrypt any
    // of them.
    const RECIPIENT_COUNT: usize = 80;
    let recipients: Vec<PublicKey> = (0..RECIPIENT_COUNT)
        .map(|_| PublicKey::from_key_file(&kg.public_key_path).expect("read public key"))
        .collect();
    // Writer-mirrors-reader contract: the writer refuses lists above the
    // default `RECIPIENT_COUNT_LOCAL_CAP_DEFAULT` (64) unless the caller
    // raises `Encryptor::header_read_limits` explicitly. The decryptor
    // must mirror the raise via `Decryptor::open_with_limits`.
    let writer_limits = HeaderReadLimits::default().max_recipient_count(128);
    let outcome = Encryptor::with_public_keys(recipients)
        .expect("with_public_keys")
        .header_read_limits(writer_limits)
        .write(&input, &out_dir, |_| {})
        .expect("encrypt");

    // Default open: rejected by recipient_count cap.
    match Decryptor::open(&outcome.output_path) {
        Err(CryptoError::RecipientCountCapExceeded { count, local_cap }) => {
            assert_eq!(count, RECIPIENT_COUNT as u16);
            assert!(
                local_cap < count,
                "default local_cap should be below file count"
            );
        }
        other => panic!("expected RecipientCountCapExceeded with default cap, got {other:?}"),
    }

    // Same file via open_with_limits: succeeds.
    let raised = HeaderReadLimits::default().max_recipient_count(128);
    let restore = work.join("restored");
    fs::create_dir_all(&restore).unwrap();
    let decrypted = match Decryptor::open_with_limits(&outcome.output_path, raised)
        .expect("open_with_limits")
    {
        Decryptor::PrivateKey(d) => d
            .decrypt(
                PrivateKey::from_key_file(&kg.private_key_path, pass()),
                &restore,
                |_| {},
            )
            .expect("decrypt"),
        _ => panic!("expected private-key decryptor"),
    };
    assert_eq!(
        fs::read(decrypted.output_path).unwrap(),
        b"raised count payload"
    );
}

/// `probe_recipient_mode_with_limits` honors the elevated cap when
/// classifying a file the default-limited variant refuses. Companion
/// to [`decryptor_open_with_limits_accepts_recipient_count_above_default`]
/// for the probe-only path used by callers that want to classify
/// without going through `Decryptor::open`.
#[test]
fn probe_recipient_mode_with_limits_accepts_above_default() {
    use ferrocrypt::UnauthenticatedRecipientMode;

    let work = fresh_workspace("probe_with_limits");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let kg = generate_key_pair(&keys, pass(), |_| {}).expect("keygen");
    let input = work.join("data.txt");
    fs::write(&input, b"x").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let recipients: Vec<PublicKey> = (0..80)
        .map(|_| PublicKey::from_key_file(&kg.public_key_path).expect("read public key"))
        .collect();
    // Writer must opt into the raised recipient-count cap; the
    // probe-only path below confirms the same opt-in is required
    // on the read side.
    let writer_limits = HeaderReadLimits::default().max_recipient_count(128);
    let outcome = Encryptor::with_public_keys(recipients)
        .expect("with_public_keys")
        .header_read_limits(writer_limits)
        .write(&input, &out_dir, |_| {})
        .expect("encrypt");

    // Default probe: rejected.
    match probe_recipient_mode(&outcome.output_path) {
        Err(CryptoError::RecipientCountCapExceeded { .. }) => {}
        other => panic!("expected RecipientCountCapExceeded with default probe, got {other:?}"),
    }

    // Raised probe: classifies cleanly.
    let raised = HeaderReadLimits::default().max_recipient_count(128);
    match probe_recipient_mode_with_limits(&outcome.output_path, raised) {
        Ok(Some(UnauthenticatedRecipientMode::PublicKey)) => {}
        other => panic!("expected Ok(Some(PublicKey)) under raised cap, got {other:?}"),
    }
}

// ─── Writer caps mirror reader defaults ────────────────────────────────────
//
// Pin the contract that a default-configured `Encryptor` /
// `KeyPairGenerator` produces files a default-configured `Decryptor`
// (or `PrivateKeyDecryptor` `private.key` unlock) can read. Going
// above default requires the caller to opt in on BOTH sides; the
// tests below pin both the rejection (no opt-in) and the acceptance
// (opt-in matches) directions.

/// Default `Encryptor::with_public_keys(N>64)` rejects at write time
/// with [`CryptoError::RecipientCountCapExceeded`] before any X25519
/// ECDH or key wrapping runs. Pins the writer-side half of the
/// recipient-count contract; the matching reader-side rejection /
/// acceptance is pinned by
/// [`decryptor_open_with_limits_accepts_recipient_count_above_default`].
#[test]
fn encryptor_with_recipients_above_default_rejects_without_opt_in() {
    let work = fresh_workspace("recipients_above_default_rejects");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let kg = generate_key_pair(&keys, pass(), |_| {}).expect("keygen");
    let input = work.join("data.txt");
    fs::write(&input, b"x").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let cap = HeaderReadLimits::RECIPIENT_COUNT_DEFAULT;

    // One above the default cap — boundary rejection, not "way over".
    let recipients: Vec<PublicKey> = (0..(cap as usize + 1))
        .map(|_| PublicKey::from_key_file(&kg.public_key_path).expect("read public key"))
        .collect();
    let result = Encryptor::with_public_keys(recipients)
        .expect("with_public_keys")
        .write(&input, &out_dir, |_| {});
    match result {
        Err(CryptoError::RecipientCountCapExceeded { count, local_cap }) => {
            assert_eq!(count, cap + 1);
            assert_eq!(local_cap, cap);
        }
        other => panic!("expected RecipientCountCapExceeded, got {other:?}"),
    }

    // Boundary: a list at exactly the default cap MUST succeed under
    // default settings. Pins the cap check uses `>`, not `>=`.
    let at_cap: Vec<PublicKey> = (0..cap)
        .map(|_| PublicKey::from_key_file(&kg.public_key_path).expect("read public key"))
        .collect();
    let at_cap_out = out_dir.join("at_cap");
    fs::create_dir_all(&at_cap_out).unwrap();
    let outcome = Encryptor::with_public_keys(at_cap)
        .expect("with_public_keys at cap")
        .write(&input, &at_cap_out, |_| {})
        .expect("encrypt at exactly the default cap must succeed");
    assert!(outcome.output_path.exists());
}

/// A recipient count whose implied verification work sits comfortably
/// above [`HeaderReadLimits::HEADER_MAC_WORK_BYTES_DEFAULT`], without
/// being so large that building the file is slow.
const WORK_CAP_RECIPIENT_COUNT: usize = 1024;

/// Builds `WORK_CAP_RECIPIENT_COUNT` copies of one recipient. Every
/// entry wraps the same file key, so every one of them unwraps under
/// the matching private key — the shape that turns recipient count into
/// repeated whole-header authentication.
fn work_cap_recipients(public_key_path: &Path) -> Vec<PublicKey> {
    (0..WORK_CAP_RECIPIENT_COUNT)
        .map(|_| PublicKey::from_key_file(public_key_path).expect("read public key"))
        .collect()
}

/// Limits that permit the recipient count but leave the work budget at
/// its default, so only the aggregate bound can reject.
fn count_raised_limits() -> HeaderReadLimits {
    HeaderReadLimits::default().max_recipient_count(WORK_CAP_RECIPIENT_COUNT as u16)
}

/// Limits that permit both the recipient count and the work it implies.
fn count_and_work_raised_limits() -> HeaderReadLimits {
    count_raised_limits()
        .max_header_mac_work_bytes(HeaderReadLimits::HEADER_MAC_WORK_BYTES_STRUCTURAL_MAX)
}

/// Raising `max_recipient_count` alone must not buy an unbounded
/// verification cost. Each recipient authenticates the whole header, so
/// the work is count times header size; the writer refuses the list
/// before sealing anything, and naming
/// [`HeaderReadLimits::max_header_mac_work_bytes`] is what unlocks it.
#[test]
fn encryptor_refuses_a_recipient_list_above_the_header_mac_work_cap() {
    let work = fresh_workspace("work_cap_writer_rejects");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let kg = generate_key_pair(&keys, pass(), |_| {}).expect("keygen");
    let input = work.join("data.txt");
    fs::write(&input, b"x").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let result = Encryptor::with_public_keys(work_cap_recipients(&kg.public_key_path))
        .expect("with_public_keys")
        .header_read_limits(count_raised_limits())
        .write(&input, &out_dir, |_| {});

    match result {
        Err(CryptoError::HeaderMacWorkCapExceeded {
            work_bytes,
            local_cap,
        }) => {
            assert_eq!(local_cap, HeaderReadLimits::HEADER_MAC_WORK_BYTES_DEFAULT);
            assert!(work_bytes > local_cap);
        }
        other => panic!("expected HeaderMacWorkCapExceeded, got {other:?}"),
    }
    assert!(
        fs::read_dir(&out_dir).unwrap().next().is_none(),
        "the rejected encrypt left output behind",
    );
}

/// The other half of the contract: a budget the file fits inside admits
/// it on both sides. Without this the cap could pass its rejection test
/// by rejecting everything.
///
/// The rejection reports exactly what the file needs, so feeding that
/// number back as the budget also pins the comparison as inclusive.
#[test]
fn raising_the_header_mac_work_cap_restores_the_round_trip() {
    let work = fresh_workspace("work_cap_round_trip");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let kg = generate_key_pair(&keys, pass(), |_| {}).expect("keygen");
    let input = work.join("data.txt");
    fs::write(&input, b"many recipients payload").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let recipients = || -> Vec<PublicKey> {
        (0..8)
            .map(|_| PublicKey::from_key_file(&kg.public_key_path).expect("read public key"))
            .collect()
    };

    // A budget one byte short of what this list needs. Every other cap
    // is left at its default and none of them is close, so only the
    // aggregate bound can be what rejects.
    let needed = {
        let starved = HeaderReadLimits::default().max_header_mac_work_bytes(1);
        match Encryptor::with_public_keys(recipients())
            .expect("with_public_keys")
            .header_read_limits(starved)
            .write(&input, &out_dir, |_| {})
        {
            Err(CryptoError::HeaderMacWorkCapExceeded { work_bytes, .. }) => work_bytes,
            other => panic!("expected HeaderMacWorkCapExceeded, got {other:?}"),
        }
    };
    let exact = HeaderReadLimits::default().max_header_mac_work_bytes(needed);
    match Encryptor::with_public_keys(recipients())
        .expect("with_public_keys")
        .header_read_limits(HeaderReadLimits::default().max_header_mac_work_bytes(needed - 1))
        .write(&input, &out_dir, |_| {})
    {
        Err(CryptoError::HeaderMacWorkCapExceeded { .. }) => {}
        other => panic!("expected one byte short of the budget to reject, got {other:?}"),
    }

    let outcome = Encryptor::with_public_keys(recipients())
        .expect("with_public_keys")
        .header_read_limits(exact)
        .write(&input, &out_dir, |_| {})
        .expect("encrypt at exactly the budget the file needs");

    let restore = work.join("restored");
    fs::create_dir_all(&restore).unwrap();
    let decrypted =
        match Decryptor::open_with_limits(&outcome.output_path, exact).expect("open_with_limits") {
            Decryptor::PrivateKey(d) => d
                .decrypt(
                    PrivateKey::from_key_file(&kg.private_key_path, pass()),
                    &restore,
                    |_| {},
                )
                .expect("decrypt"),
            other => panic!("expected private-key decryptor, got {other:?}"),
        };
    assert_eq!(
        fs::read(decrypted.output_path).unwrap(),
        b"many recipients payload"
    );
}

/// A reader holding the default work budget refuses such a file before
/// unlocking `private.key`. The unlock is the expensive step that
/// precedes the recipient loop, so rejecting after it would leave the
/// cost the cap exists to prevent.
#[test]
fn decrypt_refuses_work_above_the_cap_before_unlocking_the_private_key() {
    let work = fresh_workspace("work_cap_reader_rejects");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let kg = generate_key_pair(&keys, pass(), |_| {}).expect("keygen");
    let input = work.join("data.txt");
    fs::write(&input, b"payload").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let outcome = Encryptor::with_public_keys(work_cap_recipients(&kg.public_key_path))
        .expect("with_public_keys")
        .header_read_limits(count_and_work_raised_limits())
        .write(&input, &out_dir, |_| {})
        .expect("encrypt with the work cap raised");

    // The count cap is raised so it cannot be what rejects; only the
    // work budget is left at its default.
    match probe_recipient_mode_with_limits(&outcome.output_path, count_raised_limits()) {
        Err(CryptoError::HeaderMacWorkCapExceeded { .. }) => {}
        other => panic!("expected HeaderMacWorkCapExceeded from the probe, got {other:?}"),
    }

    let decryptor =
        match Decryptor::open_with_limits(&outcome.output_path, count_and_work_raised_limits())
            .expect("open_with_limits")
        {
            Decryptor::PrivateKey(d) => d,
            other => panic!("expected private-key decryptor, got {other:?}"),
        };

    let unlock_events = std::cell::Cell::new(0u32);
    let restore = work.join("restored");
    fs::create_dir_all(&restore).unwrap();
    let err = decryptor
        .header_read_limits(count_raised_limits())
        .decrypt(
            PrivateKey::from_key_file(&kg.private_key_path, pass()),
            &restore,
            |evt| {
                if matches!(evt, ferrocrypt::ProgressEvent::UnlockingPrivateKey) {
                    unlock_events.set(unlock_events.get() + 1);
                }
            },
        )
        .expect_err("expected the work cap to reject");

    match err {
        CryptoError::HeaderMacWorkCapExceeded { .. } => {}
        other => panic!("expected HeaderMacWorkCapExceeded, got {other:?}"),
    }
    assert_eq!(
        unlock_events.get(),
        0,
        "the private key was unlocked before the work cap rejected the file",
    );
}

/// Writer-side `HeaderReadLimits` preflight applies to passphrase files
/// too, not just public-key files. Tightening recipient_count
/// below the one canonical `argon2id` slot rejects before Argon2id runs,
/// preventing a file that the same limits would reject on decrypt.
#[test]
fn encryptor_passphrase_header_limits_reject_tight_recipient_count() {
    let work = fresh_workspace("passphrase_header_count_tight");
    let input = work.join("data.txt");
    fs::write(&input, b"x").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let tight = HeaderReadLimits::default().max_recipient_count(0);
    let result = fast_passphrase_encryptor(pass())
        .header_read_limits(tight)
        .write(&input, &out_dir, |_| {});
    match result {
        Err(CryptoError::RecipientCountCapExceeded {
            count: 1,
            local_cap: 0,
        }) => {}
        other => panic!("expected RecipientCountCapExceeded(1, 0), got {other:?}"),
    }
}

/// Writer-side `HeaderReadLimits::max_recipient_body_len` is enforced
/// against native body lengths. A caller who tightens below the
/// `argon2id` body length gets the same typed cap error during encrypt
/// that a reader would later return.
#[test]
fn encryptor_passphrase_header_limits_reject_tight_body_len() {
    let work = fresh_workspace("passphrase_header_body_tight");
    let input = work.join("data.txt");
    fs::write(&input, b"x").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let tight = HeaderReadLimits::default().max_recipient_body_len(1);
    let result = fast_passphrase_encryptor(pass())
        .header_read_limits(tight)
        .write(&input, &out_dir, |_| {});
    match result {
        Err(CryptoError::RecipientBodyCapExceeded {
            body_len,
            local_cap,
        }) => {
            assert!(body_len > local_cap);
            assert_eq!(local_cap, 1);
        }
        other => panic!("expected RecipientBodyCapExceeded, got {other:?}"),
    }
}

/// Writer-side `HeaderReadLimits::max_header_len` is enforced against
/// the exact header length the writer will emit. Tightening below
/// that shape rejects before any output is written.
#[test]
fn encryptor_recipient_header_limits_reject_tight_header_len() {
    let work = fresh_workspace("recipient_header_len_tight");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let kg = generate_key_pair(&keys, pass(), |_| {}).expect("keygen");
    let input = work.join("data.txt");
    fs::write(&input, b"x").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let tight = HeaderReadLimits::default().max_header_len(32);
    let result = Encryptor::with_public_key(
        PublicKey::from_key_file(&kg.public_key_path).expect("read public key"),
    )
    .header_read_limits(tight)
    .write(&input, &out_dir, |_| {});
    match result {
        Err(CryptoError::HeaderLenCapExceeded {
            header_len,
            local_cap: 32,
        }) => {
            assert!(header_len > 32);
        }
        other => panic!("expected HeaderLenCapExceeded, got {other:?}"),
    }
}

/// Writer-side KDF validation now mirrors reader-side structural rules,
/// not just the local memory cap. A `time_cost` accepted by upstream
/// Argon2 but outside FerroCrypt's structural range rejects at write
/// time instead of producing an undecryptable `.fcr`.
#[test]
fn encryptor_kdf_params_rejects_structural_time_cost() {
    let work = fresh_workspace("kdf_structural_time_rejects");
    let input = work.join("data.txt");
    fs::write(&input, b"x").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let invalid = KdfParams {
        mem_cost: TEST_FAST_KDF_MEM_COST,
        time_cost: 13,
        lanes: 4,
    };
    let result = Encryptor::with_passphrase(pass())
        .kdf_params(invalid)
        .write(&input, &out_dir, |_| {});
    match result {
        Err(CryptoError::InvalidKdfParams(InvalidKdfParams::TimeCost(13))) => {}
        other => panic!("expected InvalidKdfParams::TimeCost(13), got {other:?}"),
    }
}

/// The floored `Encryptor::kdf_params` rejects a structurally valid but
/// below-floor `mem_cost` at write time with `KdfBelowWriteFloor`, so a
/// downstream caller cannot accidentally seal a `.fcr` with weak Argon2id
/// memory. No `.fcr` is produced.
#[test]
fn encryptor_kdf_params_rejects_below_floor() {
    let work = fresh_workspace("kdf_below_floor_rejects");
    let input = work.join("data.txt");
    fs::write(&input, b"x").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let weak = KdfParams {
        mem_cost: BELOW_FLOOR_KDF_MEM, // 8 MiB, below the 19 MiB floor
        time_cost: 4,
        lanes: 4,
    };
    let result =
        Encryptor::with_passphrase(pass())
            .kdf_params(weak)
            .write(&input, &out_dir, |_| {});
    match result {
        Err(CryptoError::KdfBelowWriteFloor {
            mem_cost_kib,
            floor_kib,
        }) => {
            assert_eq!(mem_cost_kib, BELOW_FLOOR_KDF_MEM);
            assert!(floor_kib > BELOW_FLOOR_KDF_MEM);
        }
        other => panic!("expected KdfBelowWriteFloor, got {other:?}"),
    }
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0);
}

/// `KeyPairGenerator::kdf_params` applies the same floor as the
/// passphrase path, so a below-floor `mem_cost` cannot accidentally seal
/// a weak `private.key`.
#[test]
fn keypair_generator_kdf_params_rejects_below_floor() {
    let work = fresh_workspace("keypair_kdf_below_floor_rejects");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();

    let weak = KdfParams {
        mem_cost: BELOW_FLOOR_KDF_MEM,
        time_cost: 4,
        lanes: 4,
    };
    let result = KeyPairGenerator::with_passphrase(pass())
        .kdf_params(weak)
        .write(&keys, |_| {});
    match result {
        Err(CryptoError::KdfBelowWriteFloor { mem_cost_kib, .. }) => {
            assert_eq!(mem_cost_kib, BELOW_FLOOR_KDF_MEM);
        }
        other => panic!("expected KdfBelowWriteFloor, got {other:?}"),
    }
}

/// Even with an explicitly raised writer-side `KdfLimit`, structural
/// `mem_cost` above FerroCrypt's maximum must reject before Argon2id
/// runs. This prevents the resource-limit opt-in from bypassing the
/// file-format structural ceiling.
#[test]
fn encryptor_kdf_params_rejects_structural_mem_cost_even_with_raised_limit() {
    let work = fresh_workspace("kdf_structural_mem_rejects");
    let input = work.join("data.txt");
    fs::write(&input, b"x").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let invalid_mem = 3 * 1024 * 1024;
    let invalid = KdfParams {
        mem_cost: invalid_mem,
        time_cost: 4,
        lanes: 4,
    };
    let result = Encryptor::with_passphrase(pass())
        .kdf_params(invalid)
        .kdf_limit(KdfLimit::new(4 * 1024 * 1024))
        .write(&input, &out_dir, |_| {});
    match result {
        Err(CryptoError::InvalidKdfParams(InvalidKdfParams::MemoryCost(n))) => {
            assert_eq!(n, invalid_mem);
        }
        other => panic!("expected InvalidKdfParams::MemoryCost, got {other:?}"),
    }
}

/// Key-pair generation uses the same writer-side KDF validator as
/// passphrase `.fcr` encryption. Invalid `lanes` rejects before a
/// `private.key` containing reader-rejected KDF params can be written.
#[test]
fn keypair_generator_kdf_params_rejects_structural_lanes() {
    let work = fresh_workspace("keypair_kdf_structural_lanes_rejects");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();

    let invalid = KdfParams {
        mem_cost: TEST_FAST_KDF_MEM_COST,
        time_cost: 1,
        lanes: 9,
    };
    let result = KeyPairGenerator::with_passphrase(pass())
        .kdf_params(invalid)
        .write(&keys, |_| {});
    match result {
        Err(CryptoError::InvalidKdfParams(InvalidKdfParams::Parallelism(9))) => {}
        other => panic!("expected InvalidKdfParams::Parallelism(9), got {other:?}"),
    }
}

/// Public API: a tightened `KdfLimit::max_time_cost` on `Encryptor`
/// rejects a structurally valid `kdf_params` value before Argon2id runs or any
/// `.fcr` is produced. Pins the public builder path, not only the internal
/// `KdfParams` gate.
#[test]
fn encryptor_kdf_limit_rejects_time_cost_above_tightened_cap() {
    let work = fresh_workspace("kdf_tightened_time_cost_rejects");
    let input = work.join("data.txt");
    fs::write(&input, b"x").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    // `time_cost` is structurally valid (<= 12) and `mem_cost` sits at the
    // write floor, so the value reaches the resource-policy check and is
    // rejected by the tightened time-cost cap.
    let params = KdfParams {
        mem_cost: TEST_FAST_KDF_MEM_COST,
        time_cost: 8,
        lanes: 4,
    };
    let result = Encryptor::with_passphrase(pass())
        .kdf_params(params)
        .kdf_limit(KdfLimit::default().max_time_cost(6))
        .write(&input, &out_dir, |_| {});
    match result {
        Err(CryptoError::KdfTimeCostCapExceeded {
            time_cost,
            local_cap,
        }) => {
            assert_eq!(time_cost, 8);
            assert_eq!(local_cap, 6);
        }
        other => panic!("expected KdfTimeCostCapExceeded, got {other:?}"),
    }
    assert_eq!(
        fs::read_dir(&out_dir).unwrap().count(),
        0,
        "no .fcr should be produced when the writer rejects the params"
    );
}

/// Public API: a tightened `KdfLimit::max_lanes` on `KeyPairGenerator`
/// rejects a structurally valid `kdf_params` value before `private.key` is
/// written. Pins the lane-count cap through the public builder path.
#[test]
fn keypair_generator_kdf_limit_rejects_lanes_above_tightened_cap() {
    let work = fresh_workspace("keypair_kdf_tightened_lanes_rejects");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();

    let params = KdfParams {
        mem_cost: TEST_FAST_KDF_MEM_COST,
        time_cost: 4,
        lanes: 4,
    };
    let result = KeyPairGenerator::with_passphrase(pass())
        .kdf_params(params)
        .kdf_limit(KdfLimit::default().max_lanes(2))
        .write(&keys, |_| {});
    match result {
        Err(CryptoError::KdfLanesCapExceeded { lanes, local_cap }) => {
            assert_eq!(lanes, 4);
            assert_eq!(local_cap, 2);
        }
        other => panic!("expected KdfLanesCapExceeded, got {other:?}"),
    }
    assert_eq!(
        fs::read_dir(&keys).unwrap().count(),
        0,
        "no private.key should be produced when the generator rejects the params"
    );
}

/// Default `Encryptor::kdf_params(P)` with `P.mem_cost > KdfLimit::default()`
/// rejects at write time before Argon2id runs. The matching opt-in
/// path is pinned by [`encryptor_kdf_params_at_kdf_limit_succeeds`].
#[test]
fn encryptor_kdf_params_above_default_rejects_with_default_kdf_limit() {
    let work = fresh_workspace("kdf_above_default_rejects");
    let input = work.join("data.txt");
    fs::write(&input, b"x").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    // mem_cost = default + 1 KiB — minimal overflow, still well
    // within `KdfParams::MAX_MEM_COST`, so this exercises the
    // writer-side resource cap after structural validation succeeds.
    let oversized_params = KdfParams {
        mem_cost: KdfLimit::MEM_COST_KIB_DEFAULT + 1,
        time_cost: 4,
        lanes: 4,
    };
    let result = Encryptor::with_passphrase(pass())
        .kdf_params(oversized_params)
        .write(&input, &out_dir, |_| {});
    match result {
        Err(CryptoError::KdfResourceCapExceeded {
            mem_cost_kib,
            local_cap_kib,
        }) => {
            assert_eq!(mem_cost_kib, oversized_params.mem_cost);
            assert_eq!(local_cap_kib, KdfLimit::MEM_COST_KIB_DEFAULT);
        }
        other => panic!("expected KdfResourceCapExceeded, got {other:?}"),
    }
}

/// `Encryptor::kdf_params(P).kdf_limit(L)` with `P.mem_cost <= L` is
/// accepted by the writer, the resulting `.fcr` round-trips under a
/// matching reader-side `kdf_limit`, and the cap check uses `>`
/// (boundary inclusive) — `mem_cost == max_mem_cost_kib` succeeds.
///
/// The test deliberately uses `TEST_FAST_KDF_MEM_COST` (19 MiB, the
/// writer floor) so the real Argon2id run inside the assertion stays
/// fast; the same boundary semantics apply at any `mem_cost` the writer
/// might configure.
#[test]
fn encryptor_kdf_params_at_kdf_limit_succeeds() {
    let work = fresh_workspace("kdf_at_limit_succeeds");
    let input = work.join("data.txt");
    fs::write(&input, b"hello").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    // Boundary: kdf_limit at exactly fast-KDF mem_cost. Cap check
    // (`mem_cost > max_mem_cost_kib`) is `false`, so the encrypt
    // proceeds into a real (fast) Argon2id run.
    let exact = KdfLimit::new(TEST_FAST_KDF_MEM_COST);
    let outcome = fast_passphrase_encryptor(pass())
        .kdf_limit(exact)
        .write(&input, &out_dir, |_| {})
        .expect("encrypt with kdf_limit at boundary");

    // Round-trip under matching reader settings.
    let restore = work.join("restored");
    fs::create_dir_all(&restore).unwrap();
    let decrypted = match Decryptor::open(&outcome.output_path).expect("open") {
        Decryptor::Passphrase(d) => d
            .kdf_limit(exact)
            .decrypt(pass(), &restore, |_| {})
            .expect("decrypt"),
        _ => panic!("expected passphrase decryptor"),
    };
    assert_eq!(fs::read(decrypted.output_path).unwrap(), b"hello");
}

/// Default `KeyPairGenerator::kdf_params(P)` with
/// `P.mem_cost > KdfLimit::default()` rejects at write time before
/// Argon2id runs.
#[test]
fn keypair_generator_kdf_params_above_default_rejects_with_default_kdf_limit() {
    let work = fresh_workspace("keypair_kdf_above_default_rejects");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();

    let oversized_params = KdfParams {
        mem_cost: KdfLimit::MEM_COST_KIB_DEFAULT + 1,
        time_cost: 4,
        lanes: 4,
    };
    let result = KeyPairGenerator::with_passphrase(pass())
        .kdf_params(oversized_params)
        .write(&keys, |_| {});
    match result {
        Err(CryptoError::KdfResourceCapExceeded {
            mem_cost_kib,
            local_cap_kib,
        }) => {
            assert_eq!(mem_cost_kib, oversized_params.mem_cost);
            assert_eq!(local_cap_kib, KdfLimit::MEM_COST_KIB_DEFAULT);
        }
        other => panic!("expected KdfResourceCapExceeded, got {other:?}"),
    }
}

/// `KeyPairGenerator::kdf_params(P).kdf_limit(L)` with
/// `P.mem_cost <= L` produces a `private.key` whose unlock under a
/// matching `PrivateKeyDecryptor::kdf_limit(L)` succeeds.
#[test]
fn keypair_generator_kdf_params_at_kdf_limit_succeeds() {
    let work = fresh_workspace("keypair_kdf_at_limit_succeeds");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();

    let exact = KdfLimit::new(TEST_FAST_KDF_MEM_COST);
    let kg = fast_keypair_generator(pass())
        .kdf_limit(exact)
        .write(&keys, |_| {})
        .expect("keygen with kdf_limit at boundary");

    // Encrypt to that key with default Encryptor (X25519 path
    // doesn't run Argon2id), then decrypt with the matching
    // PrivateKeyDecryptor::kdf_limit so the private.key unlock
    // accepts the elevated mem_cost authenticated in the cleartext.
    let input = work.join("data.txt");
    fs::write(&input, b"x25519 round-trip via raised kdf").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();
    let outcome = Encryptor::with_public_key(
        PublicKey::from_key_file(&kg.public_key_path).expect("read public key"),
    )
    .write(&input, &out_dir, |_| {})
    .expect("encrypt");

    let restore = work.join("restored");
    fs::create_dir_all(&restore).unwrap();
    let decrypted = match Decryptor::open(&outcome.output_path).expect("open") {
        Decryptor::PrivateKey(d) => d
            .kdf_limit(exact)
            .decrypt(
                PrivateKey::from_key_file(&kg.private_key_path, pass()),
                &restore,
                |_| {},
            )
            .expect("decrypt"),
        _ => panic!("expected private-key decryptor"),
    };
    assert_eq!(
        fs::read(decrypted.output_path).unwrap(),
        b"x25519 round-trip via raised kdf"
    );
}

/// An existing output is rejected before passphrase derivation. The failing
/// run must emit no `DerivingPassphraseWrapKey` event.
#[test]
fn encryptor_passphrase_rejects_existing_output_before_kdf() {
    let work = fresh_workspace("rejects_existing_output_before_kdf");
    let input = work.join("data.txt");
    fs::write(&input, b"output-conflict preflight").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    fast_passphrase_encryptor(pass())
        .write(&input, &out_dir, |_| {})
        .expect("first encrypt");

    let kdf_event_count = std::cell::Cell::new(0u32);
    let result = fast_passphrase_encryptor(pass()).write(&input, &out_dir, |evt| {
        if matches!(evt, ferrocrypt::ProgressEvent::DerivingPassphraseWrapKey) {
            kdf_event_count.set(kdf_event_count.get() + 1);
        }
    });

    match result {
        Err(CryptoError::InvalidInput(msg)) => {
            assert!(
                msg.starts_with("Output already exists:"),
                "unexpected message: {msg}"
            );
        }
        other => panic!("expected InvalidInput(Output already exists), got {other:?}"),
    }
    assert_eq!(
        kdf_event_count.get(),
        0,
        "Argon2id ran before the output-conflict preflight"
    );
}

/// A dangling symlink at the output path is rejected before passphrase
/// derivation. `symlink_metadata` detects the entry even though `Path::exists`
/// reports that its target is missing.
#[cfg(unix)]
#[test]
fn encryptor_passphrase_rejects_dangling_symlink_at_output_before_kdf() {
    use std::os::unix::fs::symlink;

    let work = fresh_workspace("rejects_dangling_symlink_before_kdf");
    let input = work.join("data.txt");
    fs::write(&input, b"dangling-symlink preflight").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let dangling = out_dir.join("data.fcr");
    symlink(out_dir.join("absent-target"), &dangling).unwrap();
    assert!(!dangling.exists(), "sanity: target really is missing");

    let kdf_event_count = std::cell::Cell::new(0u32);
    let result = fast_passphrase_encryptor(pass()).write(&input, &out_dir, |evt| {
        if matches!(evt, ferrocrypt::ProgressEvent::DerivingPassphraseWrapKey) {
            kdf_event_count.set(kdf_event_count.get() + 1);
        }
    });

    match result {
        Err(CryptoError::InvalidInput(msg)) => {
            assert!(
                msg.starts_with("Output already exists:"),
                "unexpected message: {msg}"
            );
        }
        other => panic!("expected InvalidInput(Output already exists), got {other:?}"),
    }
    assert_eq!(
        kdf_event_count.get(),
        0,
        "Argon2id ran before the dangling-symlink preflight"
    );
}

/// `PrivateKeyDecryptor::decrypt` opens and validates the input before
/// unlocking `private.key`. A malformed replacement installed between
/// `Decryptor::open` and `.decrypt` must be rejected without starting
/// Argon2id or emitting `UnlockingPrivateKey`.
#[test]
fn private_key_decrypt_revalidates_input_before_unlock() {
    let work = fresh_workspace("private_key_decrypt_revalidate");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let kg = generate_key_pair(&keys, pass(), |_| {}).expect("keygen");
    let input = work.join("data.txt");
    fs::write(&input, b"payload").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let outcome = Encryptor::with_public_key(
        PublicKey::from_key_file(&kg.public_key_path).expect("read public key"),
    )
    .write(&input, &out_dir, |_| {})
    .expect("encrypt");

    let decryptor = match Decryptor::open(&outcome.output_path).expect("open") {
        Decryptor::PrivateKey(d) => d,
        other => panic!("expected private-key decryptor, got {other:?}"),
    };

    // Simulate a hostile path swap between `open` and `decrypt`:
    // replace the .fcr bytes with something that fails the magic check.
    fs::write(&outcome.output_path, b"NOT-AN-FCR-FILE").unwrap();

    let unlock_event_count = std::cell::Cell::new(0u32);
    let restore = work.join("restored");
    fs::create_dir_all(&restore).unwrap();
    let err = decryptor
        .decrypt(
            PrivateKey::from_key_file(&kg.private_key_path, pass()),
            &restore,
            |evt| {
                if matches!(evt, ferrocrypt::ProgressEvent::UnlockingPrivateKey) {
                    unlock_event_count.set(unlock_event_count.get() + 1);
                }
            },
        )
        .expect_err("expected rejection of swapped .fcr");

    match err {
        CryptoError::InvalidFormat(FormatDefect::BadMagic) => {}
        other => panic!("expected BadMagic from the pre-unlock validation, got {other:?}"),
    }
    assert_eq!(
        unlock_event_count.get(),
        0,
        "Argon2id unlock ran before the swapped-input rejection",
    );
}

/// An input under an unreadable directory is a permission problem, not
/// a missing file: `Decryptor::open` must surface `Io(PermissionDenied)`
/// rather than collapsing the failure into `InputPath`.
#[cfg(unix)]
#[test]
fn decryptor_open_reports_permission_error_not_missing_input() {
    use std::os::unix::fs::PermissionsExt;

    let work = fresh_workspace("open_permission_error");
    let blocked_dir = work.join("blocked");
    fs::create_dir_all(&blocked_dir).unwrap();
    let input = blocked_dir.join("file.fcr");
    fs::write(&input, b"irrelevant").unwrap();

    fs::set_permissions(&blocked_dir, fs::Permissions::from_mode(0o000)).unwrap();
    // Root bypasses directory permissions; the scenario cannot be
    // produced there, so the assertion would be meaningless.
    if fs::symlink_metadata(&input).is_ok() {
        fs::set_permissions(&blocked_dir, fs::Permissions::from_mode(0o700)).unwrap();
        return;
    }

    let result = Decryptor::open(&input);
    fs::set_permissions(&blocked_dir, fs::Permissions::from_mode(0o700)).unwrap();

    match result {
        Err(CryptoError::Io(e)) => {
            assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "got: {e}");
        }
        other => panic!("expected Io(PermissionDenied), got {other:?}"),
    }
}

/// A directory its user cannot read fails to open with a permission error,
/// as every directory does on Windows. `Decryptor::open` must still report it
/// as a directory rather than as an I/O failure, and the probe routes it like
/// any other directory. Root opens such a directory, so there the opened
/// handle decides instead, with the same outcome.
#[cfg(unix)]
#[test]
fn decryptor_open_reports_an_unreadable_directory_as_a_directory() {
    use std::os::unix::fs::PermissionsExt;

    let work = fresh_workspace("open_unreadable_dir");
    let unreadable = work.join("unreadable");
    fs::create_dir_all(&unreadable).unwrap();
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
    let opened = Decryptor::open(&unreadable);
    let probed = probe_recipient_mode(&unreadable);
    fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o700)).unwrap();

    match opened {
        Err(CryptoError::InvalidInput(msg)) => {
            assert!(msg.contains("directory"), "unexpected message: {msg:?}");
        }
        other => panic!("expected InvalidInput, got {other:?}"),
    }
    assert!(
        matches!(probed, Ok(None)),
        "the probe routes a directory to encryption, got {probed:?}"
    );
}

/// `PrivateKeyDecryptor::key_read_limits` must reach the `private.key`
/// reader. The crafted key file declares a wrapped secret above the
/// default cap, so the default builder rejects it before Argon2id runs,
/// while a raised cap gets as far as the AEAD unlock and fails there.
/// Without the builder forwarding its value, both attempts would report
/// the cap error.
#[test]
fn private_key_decryptor_forwards_key_read_limits() {
    // `private.key` layout for X25519 (`FORMAT.md` §8): a 90-byte
    // cleartext header carrying `wrapped_secret_len` at offset 18, then
    // the 6-byte type name, 32 bytes of public material, and the
    // 48-byte wrapped secret.
    const WRAPPED_SECRET_LEN_OFFSET: usize = 18;
    const CLEARTEXT_LEN: usize = 90 + 6 + 32;
    const X25519_WRAPPED_SECRET_LEN: usize = 48;

    let work = fresh_workspace("key_read_limits_forwarded");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let kg = generate_key_pair(&keys, pass(), |_| {}).expect("keygen");
    let input = work.join("data.txt");
    fs::write(&input, b"key read limits").unwrap();
    let out_dir = work.join("out");
    fs::create_dir_all(&out_dir).unwrap();

    let outcome = Encryptor::with_public_key(
        PublicKey::from_key_file(&kg.public_key_path).expect("read public key"),
    )
    .write(&input, &out_dir, |_| {})
    .expect("encrypt");

    // Rewrite the generated key file with a wrapped secret one byte
    // above the default cap, keeping the declared length and the real
    // file length consistent so every structural check still passes.
    let genuine = fs::read(&kg.private_key_path).expect("read generated private key");
    assert_eq!(genuine.len(), CLEARTEXT_LEN + X25519_WRAPPED_SECRET_LEN);
    let oversized_len = KeyReadLimits::PRIVATE_KEY_WRAPPED_SECRET_LEN_DEFAULT + 1;
    let mut crafted = genuine[..CLEARTEXT_LEN].to_vec();
    crafted[WRAPPED_SECRET_LEN_OFFSET..WRAPPED_SECRET_LEN_OFFSET + 4]
        .copy_from_slice(&oversized_len.to_be_bytes());
    crafted.extend(std::iter::repeat_n(0u8, oversized_len as usize));
    let crafted_path = keys.join("oversized.private.key");
    fs::write(&crafted_path, &crafted).expect("write crafted private key");

    let restore = work.join("restored");
    fs::create_dir_all(&restore).unwrap();

    let capped = match Decryptor::open(&outcome.output_path).expect("open") {
        Decryptor::PrivateKey(d) => d.decrypt(
            PrivateKey::from_key_file(&crafted_path, pass()),
            &restore,
            |_| {},
        ),
        _ => panic!("expected private-key decryptor"),
    };
    match capped {
        Err(CryptoError::PrivateKeyWrappedSecretCapExceeded {
            wrapped_secret_len,
            local_cap,
        }) => {
            assert_eq!(wrapped_secret_len, oversized_len);
            assert_eq!(
                local_cap,
                KeyReadLimits::PRIVATE_KEY_WRAPPED_SECRET_LEN_DEFAULT
            );
        }
        other => panic!("expected the default cap to reject, got {other:?}"),
    }

    let raised = KeyReadLimits::default().max_private_key_wrapped_secret_len(oversized_len);
    let reached = match Decryptor::open(&outcome.output_path).expect("open") {
        Decryptor::PrivateKey(d) => d.key_read_limits(raised).decrypt(
            PrivateKey::from_key_file(&crafted_path, pass()),
            &restore,
            |_| {},
        ),
        _ => panic!("expected private-key decryptor"),
    };
    match reached {
        Err(CryptoError::KeyFileUnlockFailed) => {}
        other => panic!("expected the raised cap to reach the unlock, got {other:?}"),
    }
}

/// The two public builders that hold a passphrase derive `Debug`, so their
/// output can reach a caller's log or error report. The passphrase itself
/// must never appear there.
#[test]
fn passphrase_builders_keep_the_passphrase_out_of_debug_output() {
    let encryptor = format!("{:?}", Encryptor::with_passphrase(pass()));
    assert!(
        !encryptor.contains(PASSPHRASE),
        "Encryptor debug output revealed the passphrase: {encryptor}"
    );

    let generator = format!("{:?}", KeyPairGenerator::with_passphrase(pass()));
    assert!(
        !generator.contains(PASSPHRASE),
        "KeyPairGenerator debug output revealed the passphrase: {generator}"
    );
}

/// `Encryptor::with_public_keys` stops collecting one item past the ceiling
/// `FORMAT.md` §3.2 imposes, so a list that could never produce a writable
/// file is refused at construction instead of being materialized in full.
///
/// Reaching `write` is impossible for any list above that ceiling, so
/// collecting one serves no purpose. Three shapes make the behaviour
/// observable: a finite list one item past it, one that never ends, and one
/// whose declared length is enormous while its real length is tiny. The whole
/// test must finish in ordinary test time — a constructor that drained its
/// input would hang on the second, and one that trusted the declared length
/// would panic on the third.
#[test]
fn encryptor_with_public_keys_stops_at_the_structural_recipient_ceiling() {
    let work = fresh_workspace("recipients_structural_ceiling");
    let keys = work.join("keys");
    fs::create_dir_all(&keys).unwrap();
    let kg = generate_key_pair(&keys, pass(), |_| {}).expect("keygen");
    let key = PublicKey::from_key_file(&kg.public_key_path).expect("read public key");

    let ceiling = HeaderReadLimits::RECIPIENT_COUNT_STRUCTURAL_MAX;

    /// Yields the same key forever. A constructor that drained its input, or
    /// that stopped only on a count it never reaches, would never return.
    struct Endless(PublicKey);
    impl Iterator for Endless {
        type Item = PublicKey;
        fn next(&mut self) -> Option<PublicKey> {
            Some(self.0.clone())
        }
    }

    /// Two keys, but claims `usize::MAX` of them. Reserving that many exceeds
    /// what a `Vec` can address at all, so the constructor must clamp the
    /// claim before it reserves anything.
    struct OverstatedLength(std::vec::IntoIter<PublicKey>);
    impl Iterator for OverstatedLength {
        type Item = PublicKey;
        fn next(&mut self) -> Option<PublicKey> {
            self.0.next()
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            (usize::MAX, None)
        }
    }

    let over_by_one: Vec<PublicKey> = (0..=usize::from(ceiling)).map(|_| key.clone()).collect();
    let refused: Vec<(&str, Box<dyn Iterator<Item = PublicKey>>)> = vec![
        ("one past the ceiling", Box::new(over_by_one.into_iter())),
        ("never ends", Box::new(Endless(key.clone()))),
    ];
    for (label, iter) in refused {
        match Encryptor::with_public_keys(iter) {
            Err(CryptoError::RecipientCountCapExceeded { count, local_cap }) => {
                assert_eq!(local_cap, ceiling, "{label}: cap must be the ceiling");
                assert_eq!(
                    count,
                    ceiling + 1,
                    "{label}: count must be where collection stopped"
                );
            }
            Err(other) => panic!("{label}: expected RecipientCountCapExceeded, got {other:?}"),
            // Not `{:?}` on the builder: it holds every collected recipient,
            // so printing it would bury the failure under thousands of keys.
            Ok(_) => panic!("{label}: expected RecipientCountCapExceeded, got Ok"),
        }
    }

    // An overstated length must not be believed, and must not turn a
    // perfectly ordinary two-recipient list into a failure either.
    let overstated = OverstatedLength(vec![key.clone(), key.clone()].into_iter());
    Encryptor::with_public_keys(overstated)
        .expect("a short list must construct whatever length it claims");

    // Boundary: a list at exactly the ceiling is still constructible, so the
    // check uses `>`, not `>=`. It needs a matching `header_read_limits` to
    // reach `write`, which is a separate, caller-configurable cap.
    let at_ceiling: Vec<PublicKey> = (0..usize::from(ceiling)).map(|_| key.clone()).collect();
    Encryptor::with_public_keys(at_ceiling).expect("a list at the ceiling must construct");
}

/// Checks the byte progress an operation reported against what
/// `ProgressEvent::BytesProcessed` documents: it follows `phase` and ends the
/// events, stays within 101 events, counts the bytes of a `.fcr` file of
/// `file_len` bytes, reports a further whole percent each time, and ends at
/// the total. Returns the first `done`.
fn check_byte_progress(events: &[ProgressEvent], phase: &ProgressEvent, file_len: u64) -> u64 {
    let phase_at = events
        .iter()
        .position(|event| event == phase)
        .unwrap_or_else(|| panic!("no {phase:?} in {events:?}"));
    let (before, after) = events.split_at(phase_at + 1);
    assert!(
        !before
            .iter()
            .any(|event| matches!(event, ProgressEvent::BytesProcessed { .. })),
        "byte progress before {phase:?}: {events:?}"
    );

    let counts: Vec<(u64, u64)> = after
        .iter()
        .map(|event| match event {
            ProgressEvent::BytesProcessed { done, total, .. } => (*done, *total),
            other => panic!("{other:?} after the byte progress began"),
        })
        .collect();
    assert!(!counts.is_empty() && counts.len() <= 101, "{counts:?}");

    let percent = |done: u64| u128::from(done) * 100 / u128::from(file_len);
    for pair in counts.windows(2) {
        assert!(percent(pair[0].0) < percent(pair[1].0), "{counts:?}");
    }
    for (_, total) in &counts {
        assert_eq!(*total, file_len);
    }
    assert_eq!(counts.last().map(|(done, _)| *done), Some(file_len));

    counts[0].0
}

#[test]
fn byte_progress_counts_the_fcr_file_from_first_byte_to_last() {
    let work = fresh_workspace("byte_progress");
    let file = work.join("several-chunks.bin");
    fs::write(&file, vec![0x3c; 5 * 65_536 + 123]).unwrap();
    let tree = work.join("tree");
    fs::create_dir_all(tree.join("nested")).unwrap();
    fs::write(tree.join("a.bin"), vec![0x11; 200_000]).unwrap();
    fs::write(tree.join("nested").join("b.txt"), b"bravo").unwrap();
    fs::write(tree.join("nested").join("empty"), b"").unwrap();

    for (name, input) in [("file", &file), ("tree", &tree)] {
        let out_dir = work.join(format!("{name}-encrypted"));
        fs::create_dir_all(&out_dir).unwrap();
        let events = std::cell::RefCell::new(Vec::new());
        let outcome = fast_passphrase_encryptor(pass())
            .write(input, &out_dir, |event| {
                events.borrow_mut().push(event.clone())
            })
            .expect("encrypt");
        let file_len = fs::metadata(&outcome.output_path).unwrap().len();
        let first = check_byte_progress(&events.take(), &ProgressEvent::Encrypting, file_len);
        assert_eq!(first, 0, "{name}: encryption counts from the first byte");

        let restore = work.join(format!("{name}-restored"));
        fs::create_dir_all(&restore).unwrap();
        let Decryptor::Passphrase(decryptor) = Decryptor::open(&outcome.output_path).unwrap()
        else {
            panic!("expected a passphrase decryptor");
        };
        decryptor
            .decrypt(pass(), &restore, |event| {
                events.borrow_mut().push(event.clone())
            })
            .expect("decrypt");
        let first = check_byte_progress(&events.take(), &ProgressEvent::Decrypting, file_len);
        assert!(
            0 < first && first < file_len,
            "{name}: decryption starts after the header it already read, at {first}"
        );
    }
}

#[test]
fn escape_path_for_display_escapes_only_what_changes_how_text_is_shown() {
    let readable =
        "caf\u{e9}/\u{41f}\u{440}\u{438}\u{432}\u{435}\u{442}/\u{65e5}\u{672c}/a file.txt";
    assert_eq!(ferrocrypt::escape_path_for_display(readable), readable);

    let long = "a".repeat(1000);
    assert_eq!(ferrocrypt::escape_path_for_display(&long), long);

    // Visible neighbours of the escaped ranges stay as they are.
    let neighbours = "\u{ac}\u{ae}\u{34e}\u{350}\u{2027}\u{2070}\u{3165}\u{fe10}\u{ffa1}\u{fff9}";
    assert_eq!(ferrocrypt::escape_path_for_display(neighbours), neighbours);

    // Controls, the twelve bidirectional characters, the line and paragraph
    // separators, and a sample of every invisible range.
    let escaped = concat!(
        "\u{1b}\n\r\t\u{7f}\u{85}\u{9b}",
        "\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2066}\u{2067}\u{2068}\u{2069}",
        "\u{200e}\u{200f}\u{61c}\u{2028}\u{2029}",
        "\u{ad}\u{34f}\u{115f}\u{17b4}\u{180e}\u{200b}\u{200c}\u{200d}\u{2060}\u{2064}",
        "\u{2065}\u{206f}\u{3164}\u{fe00}\u{fe0f}\u{feff}\u{ffa0}\u{fff0}\u{1bca0}",
        "\u{1d173}\u{e0001}\u{e0041}\u{e0100}\u{e0fff}",
    );
    for c in escaped.chars() {
        let shown = ferrocrypt::escape_path_for_display(format!("dir/a{c}b"));
        assert_eq!(shown, format!("dir/a{}b", c.escape_default()), "{c:?}");
    }
}

#[cfg(unix)]
#[test]
fn escape_path_for_display_renders_a_non_utf8_name_lossily() {
    use std::os::unix::ffi::OsStrExt;

    let path = Path::new(std::ffi::OsStr::from_bytes(b"dir/a\xffb"));
    assert_eq!(ferrocrypt::escape_path_for_display(path), "dir/a\u{fffd}b");
}
