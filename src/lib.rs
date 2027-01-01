//! Secrets for ikigai (`urn:secret:*`): resolve and store secrets through the OS
//! keystore, capability-gated.
//!
//! - A named-secret **store** — the macOS **Keychain** (`Security.framework`) on a Mac,
//!   a dev **file backend** everywhere else — behind a [`Backend`] trait, plus a
//!   capability-gated **read face** `urn:secret:{name}` (`Source`). Secrets are never
//!   cached. The trait exposes get/set/delete for a host (e.g. a relying party's
//!   credential store); the resource adds `Sink`, `Exists` and `Delete` (below).
//! - A **presence gate**: the [`PresenceGate`] trait, injected through [`space_with_gate`];
//!   [`space`] uses [`BiometricGate`], which is [`require_biometric`] (macOS Touch ID via
//!   `LAContext`, a no-op elsewhere). The resource `urn:secret:unlock` proves presence, so a
//!   host can require a person at the machine for a sensitive operation (e.g. enrolling a
//!   passkey), and `urn:secret:generate` and a `Delete` of a stored secret ask it too; a test
//!   injects a stub, so every gated operation runs headless on every platform.
//! - **Key generation**: the reserved operation `urn:secret:generate` (`into=<keyname>`,
//!   `type=ed25519`|`age`) mints a keypair — an **Ed25519** signing key (PKCS8/SPKI PEM,
//!   read by `ikigai-sign`) or an **`age`** post-quantum hybrid encryption key (identity/recipient, read
//!   by `ikigai-encrypt`) — storing the private half under `<name>` and the public half
//!   under `<name>.pub`, and returning the public half. Cap-gated (`urn:cap:secret:generate`
//!   AND the write scope of both names it writes) and biometric-gated; it never replaces a
//!   stored secret (each half is written through [`Backend::create`], which stores only into
//!   a free name) nor mints into a reserved name, and never leaves half a pair. The private
//!   key never leaves through this op (retrieved separately through the cap-gated read face).
//!   One identity, two keys: sign *and* encrypt.
//!
//! A **write face** `urn:secret:{name}` (`Sink`) stores an externally-supplied secret (a Zoom
//! credential, an API token) from the piped `content` — REPLACING any existing item through
//! [`Backend::replace`]. On the Keychain the new item is owned by this process: a keystore item
//! the `security` CLI created re-prompts a code-signed reader on every access; one this face
//! writes does not, because the ACL is this process's. On the file store the replace is atomic.
//! `Exists` answers `true` or `false` under the read scope (a reader learns that much from a
//! `Source` anyway), and `Delete` removes the secret under its own scope,
//! `urn:cap:secret:delete:<name>`: a write grant does not delete, so no grant issued before
//! `Delete` existed gains it. A `Delete` then asks the presence gate, after every capability and
//! argument check, and deletes nothing when presence is refused.
//!
//! Scopes (default-deny): `urn:cap:secret:read:<name>` (Source, Exists),
//! `urn:cap:secret:write:<name>` (Sink), `urn:cap:secret:delete:<name>` (Delete),
//! `urn:cap:secret:unlock`, `urn:cap:secret:generate` (with the write scopes of what it
//! writes). Each is DECLARED on its action (the per-name scopes as the wildcards
//! `urn:cap:secret:read:*`, `urn:cap:secret:write:*` and `urn:cap:secret:delete:*`),
//! so the kernel enforces the floor before an endpoint runs and the manifold offers each
//! operation only to a holder of its scope. The reserved operations are bound as their own
//! endpoints ahead of the `{name}` template (see [`space`]). A refused call never reaches
//! the keystore, so an ungranted caller cannot learn whether a name exists; a secret read
//! is never cacheable. `tests/conformance.rs` holds all of that to `ikigai-conformance`.
//!
//! **Stores and routes** (ledger #4486, `docs/storage-backends.md`): a host's `[secret]` section
//! names several stores and routes secret names to them by glob. The host deserializes the
//! section into a [`SecretSection`]; [`SecretConfig::from_section`] checks it, refusing a wrong
//! one whole with a sentence per problem; [`SecretConfig::build`] makes the [`RoutingBackend`];
//! [`routed_space`] mounts it with four inspection resources under `urn:cap:secret:inspect`
//! (where a name lives under the name's own read scope). With no section the configuration is
//! exactly [`default_backend`]'s one store. Every capability check still happens before any store
//! is consulted, and a route never widens a scope. A `fnox` store (ledger #4489) is checked here
//! and built by the host through the `ikigai-secret-fnox` connector in this repository, which
//! passes its backends to [`SecretConfig::build_with_backends`]; this crate never depends on it.
//!
//! A secret's name never begins with `-`: there it would put the `-` where a capability scope
//! marks an exclusion, which no grant can cover (`ikigai_core::is_deny_scope`, core 0.1.86).
//! Every face, the file store included, refuses such a name before any capability check.

use std::sync::Arc;

use async_trait::async_trait;
use ikigai_core::{
    ActionSpec, ArgSpec, Description, Endpoint, EndpointSpace, Error, Exact, Invocation, ReprType,
    Representation, Result, UriTemplate, Verb,
};

mod age_file;
mod file;
mod inspect;
mod log;
mod ops;
mod store;
pub use age_file::{
    is_hybrid_sealed, AgeError, AgeFileBackend, AgeKeys, Reencrypted, X25519Keys, AGE_HEADER,
    HOST_DEFAULT_IDENTITY,
};
pub use file::FileBackend;
pub use inspect::{
    INSPECT_SCOPE, ROUTE_IRI, ROUTE_SECRET_TEMPLATE, STORE_IRI, STORE_NAME_TEMPLATE,
};
pub use log::{ACCESS_CLASS, CAP_LOG_WRITE, LOG_WRITE};
pub use ops::{COPY_TEMPLATE, REENCRYPT_TEMPLATE};
pub use store::{
    fnox_escape, fnox_read_only, is_fnox_key, FnoxNames, Found, RouteSpec, RouteTable, Routed,
    RoutingBackend, SecretConfig, SecretConfigError, SecretSection, StoreKind, StoreSpec,
    StoreTable, CONFIG_THREAD, DEFAULT_SERVICE, STORE_KINDS,
};

/// A secret store: get / set / delete a named secret's bytes. Implemented by the OS
/// keystore (macOS Keychain) or a dev file store; a host uses it directly (a relying
/// party's credential store) or through the `urn:secret:*` resource face.
pub trait Backend: Send + Sync {
    /// The secret's bytes, or `None` if absent.
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>>;
    /// Store (or replace) the secret's bytes.
    fn set(&self, name: &str, value: &[u8]) -> Result<()>;
    /// Remove the secret; `Ok` even if it was absent.
    fn delete(&self, name: &str) -> Result<()>;

    /// Whether a secret named `name` is stored. The default reads it through [`get`]; a
    /// backend that can answer without reading the bytes overrides it.
    ///
    /// [`get`]: Backend::get
    fn exists(&self, name: &str) -> Result<bool> {
        Ok(self.get(name)?.is_some())
    }

    /// Replace the secret's bytes: what the write face's `Sink` calls.
    ///
    /// The default DELETES, then SETS, which is what the Keychain needs (see the macOS-only
    /// `KeychainBackend`'s note) and is **not atomic**: a `set` that fails after the
    /// `delete` loses the previous secret. A backend that can replace atomically overrides it
    /// — [`FileBackend`] writes a temporary file and renames it over the old one — and a
    /// backend that cannot be `set` at all refuses before deleting anything.
    fn replace(&self, name: &str, value: &[u8]) -> Result<()> {
        self.delete(name)?;
        self.set(name, value)
    }

    /// Store `value` under `name` only if `name` holds nothing: `Ok(true)` when stored,
    /// `Ok(false)` when a secret is already there (nothing is changed). What
    /// `urn:secret:generate` writes each half with, so it never replaces a stored secret.
    ///
    /// The default asks [`exists`](Backend::exists), then [`set`](Backend::set), which is
    /// **not atomic**: a write that lands between the two is replaced, and two callers racing
    /// for one name can both store. A backend that can create exclusively overrides it —
    /// [`FileBackend`] writes a temporary file and hard-links it to the name, which the
    /// filesystem refuses when the name is taken.
    fn create(&self, name: &str, value: &[u8]) -> Result<bool> {
        if self.exists(name)? {
            return Ok(false);
        }
        self.set(name, value)?;
        Ok(true)
    }

    /// **Sign-through**: sign `message` with the key named `name` WITHOUT extracting the private
    /// half — for a key that can never leave the store (the Secure Enclave, and later a
    /// TPM/YubiKey via PKCS#11). This is how `get`→bytes gives way to sign-through: an
    /// Enclave-resident key has no bytes to `get`, so the store signs on the caller's behalf.
    ///
    /// Returns `None` when this backend can't sign-through the named key, so the caller falls
    /// back to `get`-the-bytes-and-sign-in-process (the software path). The default is
    /// "not a sign-through signer."
    fn sign(&self, name: &str, message: &[u8]) -> Result<Option<Signed>> {
        let _ = (name, message);
        Ok(None)
    }

    /// Generate a NON-EXTRACTABLE signing key named `name`, returning `(algorithm-id, SPKI
    /// public key)`. The private half never leaves the backend — the whole point. `None` if
    /// this backend cannot hold non-extractable keys (e.g. the file store). Default: unsupported.
    fn generate_signing_key(&self, name: &str) -> Result<Option<(String, Vec<u8>)>> {
        let _ = name;
        Ok(None)
    }

    /// Whether a write to `name` (a Sink, a Delete, a generate) can go ahead here: `Ok(())`, or
    /// the refusal the write would meet. The resource faces ask it after every capability check
    /// and BEFORE the presence gate, so nobody is asked to prove presence for a write that is
    /// refused anyway. The default accepts; [`RoutingBackend`] refuses a name routed to a
    /// read-only store. ⚠ A backend that WRAPS another must forward it, or it gets the default.
    fn accepts_writes(&self, name: &str) -> Result<()> {
        let _ = name;
        Ok(())
    }

    /// One line on whether the store can be reached now, for `urn:secret:store:name:{store}`:
    /// never a path, an account, a token or a value, and never read from a secret. The default
    /// probes nothing. [`FileBackend`] judges its directory.
    fn health(&self) -> String {
        "not probed: this store is asked only when a request reaches it".to_string()
    }

    /// Encrypt this store's plaintext items in place: what
    /// `urn:secret:store:name:{store}:reencrypt` runs, after every capability check and the
    /// presence gate. Only an [`AgeFileBackend`] does anything; the default refuses as Conflict.
    /// `may_write` says whether the caller holds the write scope of a secret name, and an item it
    /// does not allow is neither read nor named. ⚠ A backend that WRAPS another must forward it.
    fn reencrypt(&self, may_write: &dyn Fn(&str) -> bool) -> Result<Reencrypted> {
        let _ = may_write;
        Err(Error::Conflict(
            "this store does not encrypt its items, so there is nothing to reencrypt; only an \
             age-file store does"
                .into(),
        ))
    }
}

/// A completed sign-through signature. Everything a verifier or an `ikigai-sign` signature-graph
/// needs, and nothing the private half would reveal: the algorithm id (as `sig:algorithm`), the
/// raw signature in that algorithm's wire form (ES256 → 64-byte r‖s), and the SPKI public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// The algorithm id, matching `ikigai-sign`'s `sig:algorithm` (e.g. `"ES256"`).
    pub algorithm: String,
    /// The signature in the algorithm's wire encoding — for ES256, a 64-byte `r‖s`.
    pub signature: Vec<u8>,
    /// The signer's SPKI (DER) public key, for verification and for publishing (`decide.pub`).
    pub public_key_spki: Vec<u8>,
}

// =====================================================================================
// Wire-form conversions for the Enclave (ES256 / P-256). Pure byte-shuffling, and the
// error-prone part of the Enclave path, so they live here — testable WITHOUT the hardware.
// The Enclave (SecKeyCreateSignature) speaks DER + X9.63; `ikigai-sign`, `decide.pub` and every
// standard verifier want fixed r‖s + SPKI. These bridge the two, so nothing downstream is
// Enclave-shaped.
// =====================================================================================

/// The `sig:algorithm` id a Secure-Enclave signature carries — P-256 / ECDSA-SHA256. Matches
/// `ikigai-sign`'s id, so `Signed` drops straight into its crypto-agile graph.
pub const ALG_ES256: &str = "ES256";

/// The fixed SPKI-DER prefix for an uncompressed NIST P-256 public point: `SEQUENCE {
/// AlgorithmIdentifier { id-ecPublicKey, prime256v1 }, BIT STRING }`. Append the 65-byte X9.63
/// point (`0x04‖x‖y`) and you have a standard SPKI public key.
const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Wrap a raw uncompressed P-256 public point (X9.63, `0x04‖x‖y`, 65 bytes — what the Enclave's
/// `public_key().external_representation()` returns) into standard SPKI DER.
pub fn p256_point_to_spki(point: &[u8]) -> Result<Vec<u8>> {
    if point.len() != 65 || point[0] != 0x04 {
        return Err(Error::Endpoint(format!(
            "expected a 65-byte uncompressed P-256 point (0x04‖x‖y), got {} bytes",
            point.len()
        )));
    }
    let mut spki = Vec::with_capacity(P256_SPKI_PREFIX.len() + point.len());
    spki.extend_from_slice(&P256_SPKI_PREFIX);
    spki.extend_from_slice(point);
    Ok(spki)
}

/// The order n of the P-256 group, big-endian: the modulus ECDSA's s lives under, and what
/// [`der_ecdsa_to_fixed_rs`] reflects a high s through (s → n − s).
const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// Read one DER `INTEGER` at `*i` in `der` into a 32-byte big-endian P-256 scalar, advancing
/// `*i`. Strips DER's positive-sign leading zero and left-pads a short scalar.
fn read_der_scalar(der: &[u8], i: &mut usize) -> Result<[u8; 32]> {
    let bad = |m: &str| Error::Endpoint(format!("malformed ECDSA DER signature: {m}"));
    if der.get(*i) != Some(&0x02) {
        return Err(bad("expected INTEGER"));
    }
    *i += 1;
    let len = *der.get(*i).ok_or_else(|| bad("truncated length"))? as usize;
    *i += 1;
    let end = i.checked_add(len).ok_or_else(|| bad("length overflow"))?;
    let bytes = der.get(*i..end).ok_or_else(|| bad("INTEGER overruns"))?;
    *i = end;
    let mut b = bytes;
    while b.len() > 1 && b[0] == 0 {
        b = &b[1..];
    }
    if b.len() > 32 {
        return Err(bad("scalar too long for P-256"));
    }
    let mut out = [0u8; 32];
    out[32 - b.len()..].copy_from_slice(b);
    Ok(out)
}

/// The low-S form of a P-256 ECDSA `s`: the smaller of s and n − s. Because n is odd,
/// s ≤ ⌊n/2⌋ exactly when s < n − s, so no half-order constant is needed. Big-endian byte
/// arrays of equal length compare as the integers they encode. Refuses s ≥ n.
fn low_s(s: [u8; 32]) -> Result<[u8; 32]> {
    if s >= P256_ORDER {
        return Err(Error::Endpoint(
            "malformed ECDSA DER signature: s is not below the P-256 group order".into(),
        ));
    }
    // n − s, schoolbook from the least significant byte; s < n, so no borrow survives.
    let mut reflected = [0u8; 32];
    let mut borrow = 0u16;
    for k in (0..32).rev() {
        let diff = 0x100 + u16::from(P256_ORDER[k]) - u16::from(s[k]) - borrow;
        reflected[k] = diff as u8; // keep the low byte: the digit in base 256
        borrow = 1 - (diff >> 8);
    }
    Ok(if reflected < s { reflected } else { s })
}

/// Convert a DER-encoded ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`, as the Enclave /
/// `SecKeyCreateSignature` emits) into the fixed 64-byte `r‖s` form ES256 uses on the wire and
/// `ikigai-sign` verifies. P-256, so each scalar is 32 bytes big-endian.
///
/// The result is always **low-S** (s ≤ n/2). ECDSA accepts both s and n − s, the Enclave's
/// randomized signer emits either, and `ikigai-sign`'s verifier accepts only the low half (so a
/// signature has one encoding), so a high s is reflected to n − s here. An s ≥ n is not a
/// P-256 scalar and is refused.
pub fn der_ecdsa_to_fixed_rs(der: &[u8]) -> Result<[u8; 64]> {
    let bad = |m: &str| Error::Endpoint(format!("malformed ECDSA DER signature: {m}"));
    let mut i = 0;
    if der.first() != Some(&0x30) {
        return Err(bad("no SEQUENCE"));
    }
    i += 1;
    // Single-byte length: a P-256 signature is always < 128 bytes, so no long-form length.
    let _seq_len = *der.get(i).ok_or_else(|| bad("truncated"))?;
    i += 1;
    let r = read_der_scalar(der, &mut i)?;
    let s = low_s(read_der_scalar(der, &mut i)?)?;
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r);
    sig[32..].copy_from_slice(&s);
    Ok(sig)
}

/// The default backend for this platform: the macOS Keychain, else a dev file store
/// (which is **not** hardware-backed — a Mac deployment gets the Keychain).
///
/// It is the one store a host with no `[secret]` section gets:
/// [`SecretConfig::from_section`]`(None, …)` names the same store, built by the same function.
pub fn default_backend() -> Arc<dyn Backend> {
    store::build_kind(store::platform_store().kind())
}

/// What a host with no `[secret]` section finds already on this machine, for
/// [`SecretConfig::for_host`]: whether it is an install from before, which keeps its store, or a
/// new one, which gets an `age-file` store (`docs/storage-backends.md`, section 9 decision 5).
///
/// Judged without reading any secret, in this order:
///
/// - `IKIGAI_SECRETS` set (it names the file store's directory): [`Found::Existing`]. An operator
///   who chose a file store's place keeps a file store there.
/// - The data home's `secrets` directory under `home` holds the age-file store's marker:
///   [`Found::AgeFile`], the store an earlier start of a new install made.
/// - It holds a secret and no marker: [`Found::Existing`], a file store from before.
/// - On a Mac, any Keychain item under [`DEFAULT_SERVICE`] (attributes only, never a value):
///   [`Found::Existing`].
/// - Otherwise [`Found::Nothing`]: a new install.
///
/// `home` is the home directory the host resolved, as for [`SecretConfig::from_section`]. This
/// reads the directory and (on a Mac) the Keychain, the stores this crate is the connector for;
/// the configuration functions themselves read nothing.
pub fn found_install(home: Option<&std::path::Path>) -> Result<Found> {
    found_install_from(std::env::var_os("IKIGAI_SECRETS"), home, keychain_has_items)
}

/// [`found_install`] with the environment value and the Keychain probe passed in, so every
/// branch is testable on every platform.
pub(crate) fn found_install_from(
    secrets_env: Option<std::ffi::OsString>,
    home: Option<&std::path::Path>,
    keychain: impl Fn(&str) -> Result<bool>,
) -> Result<Found> {
    if secrets_env.is_some_and(|value| !value.is_empty()) {
        return Ok(Found::Existing);
    }
    if let Some(dir) = store::data_home_secrets(home) {
        match file::dir_state(&dir)? {
            file::DirState::AgeFile => return Ok(Found::AgeFile),
            file::DirState::Plain => return Ok(Found::Existing),
            file::DirState::Empty => {}
        }
    }
    if keychain(DEFAULT_SERVICE)? {
        return Ok(Found::Existing);
    }
    Ok(Found::Nothing)
}

/// Whether the Keychain holds any generic password under `service`: its attributes are asked
/// for, never its data, so no item's access list is consulted. Off macOS there is no Keychain.
fn keychain_has_items(service: &str) -> Result<bool> {
    #[cfg(target_os = "macos")]
    {
        use security_framework::item::{ItemClass, ItemSearchOptions};
        match ItemSearchOptions::new()
            .class(ItemClass::generic_password())
            .service(service)
            .load_attributes(true)
            .limit(1i64)
            .search()
        {
            Ok(found) => Ok(!found.is_empty()),
            // errSecItemNotFound: nothing under the service.
            Err(e) if e.code() == -25300 => Ok(false),
            Err(e) => Err(Error::Endpoint(format!(
                "the Keychain could not be asked whether it holds ikigai secrets: {e}"
            ))),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = service;
        Ok(false)
    }
}

/// The `urn:secret:*` space over `backend`, gated by the platform's [`BiometricGate`]. Mount
/// it in a host kernel. [`space_with_gate`] is the same space with the gate injected.
pub fn space(backend: Arc<dyn Backend>) -> EndpointSpace {
    space_with_gate(backend, Arc::new(BiometricGate))
}

/// The `urn:secret:*` space over `backend`, proving presence through `gate`.
///
/// Three entries, in this order: the reserved operations [`UNLOCK_IRI`] and
/// [`GENERATE_IRI`] bound EXACTLY, then the stored-secret template `urn:secret:{name}`.
/// A space resolves first match, so the exact bindings shadow the template: a secret can
/// never be stored under either reserved name, and each operation is offered in the
/// manifold under its own capability (`urn:cap:secret:unlock`, `urn:cap:secret:generate`)
/// rather than hidden inside the template's. Both consult `gate`, and so does a `Delete` on
/// the template, each only once every capability and argument check has passed.
///
/// A host picks the gate; a test stubs it, so the operations past it run headless (on macOS
/// the platform gate is a real Touch ID prompt):
///
/// ```
/// use std::sync::Arc;
/// use ikigai_core::{Capability, Error, Iri, Kernel, Request, Verb};
/// use ikigai_secret::{space_with_gate, FileBackend, UNLOCK_IRI};
///
/// let dir = tempfile::tempdir().unwrap();
/// let unlock = |kernel: &Kernel| {
///     let request = Request::new(Verb::Source, Iri::parse(UNLOCK_IRI).unwrap());
///     futures::executor::block_on(kernel.issue(request, &Capability::root()))
/// };
///
/// // A gate that finds nobody at the machine: unlock is refused with its answer.
/// let nobody = |_reason: &str| Err(Error::Denied("nobody at the machine".into()));
/// let kernel = Kernel::new(Arc::new(space_with_gate(
///     Arc::new(FileBackend::new(dir.path())),
///     Arc::new(nobody),
/// )));
/// assert!(matches!(unlock(&kernel), Err(Error::Denied(why)) if why.message() == "nobody at the machine"));
///
/// // A gate that finds someone: unlocked.
/// let present = |_reason: &str| Ok(());
/// let kernel = Kernel::new(Arc::new(space_with_gate(
///     Arc::new(FileBackend::new(dir.path())),
///     Arc::new(present),
/// )));
/// assert_eq!(unlock(&kernel).unwrap().bytes, b"unlocked");
/// ```
pub fn space_with_gate(backend: Arc<dyn Backend>, gate: Arc<dyn PresenceGate>) -> EndpointSpace {
    secret_space(backend, gate, None, false)
}

/// The `urn:secret:*` space over a [`RoutingBackend`], gated by the platform's
/// [`BiometricGate`]: [`routed_space_with_gate`] with that gate.
pub fn routed_space(routing: Arc<RoutingBackend>) -> EndpointSpace {
    routed_space_with_gate(routing, Arc::new(BiometricGate))
}

/// The `urn:secret:*` space over a [`RoutingBackend`], proving presence through `gate`: every
/// face of [`space_with_gate`], each name answered by the store it routes to, plus the four
/// inspection resources (`docs/storage-backends.md`, section 4), bound EXACTLY or by their own
/// templates ahead of `urn:secret:{name}`:
///
/// - [`STORE_IRI`] (`urn:secret:store`): every configured store's name, kind, whether it can be
///   written, and a sentence on what it is. Under [`INSPECT_SCOPE`].
/// - [`STORE_NAME_TEMPLATE`] (`urn:secret:store:name:{store}`): the same for one store, plus a
///   health line. Under [`INSPECT_SCOPE`].
/// - [`ROUTE_IRI`] (`urn:secret:route`): the ordered routes and the default. Under
///   [`INSPECT_SCOPE`].
/// - [`ROUTE_SECRET_TEMPLATE`] (`urn:secret:route:secret:{name}`): the store one name routes to,
///   from the route table alone, never by asking a store. Under the name's own read scope,
///   `urn:cap:secret:read:<name>`.
///
/// And two operations, bound ahead of them:
///
/// - [`REENCRYPT_TEMPLATE`] (`urn:secret:store:name:{store}:reencrypt`, Sink): encrypt one
///   `age-file` store's plaintext items in place, after a backup copy of its directory. Under the
///   write scope of each item it rewrites (an item the caller may not write is neither read nor
///   named), then the presence gate. One line per item, never a value.
/// - [`COPY_TEMPLATE`] (`urn:secret:store:name:{to}:copy from={store} name={name}`, Sink): copy
///   one secret from the store `from` into the store `{to}`, never deleting the source. Under
///   the name's read scope AND its write scope, then the presence gate. Refused into a read-only
///   store, from a store that does not hold the name (NotFound), and into a store holding a
///   different value unless `replace=true`. One sentence, never a value.
///
/// None of them ever names a path, an account, a token or a value (the reencrypt answer names
/// the backup it made, for the operator who ran it). The names they are bound at
/// (`store`, `route`, and every name beginning `store:name:` or `route:secret:`) are never a
/// secret's in this space, and generate refuses to mint into them.
///
/// ```
/// use std::sync::Arc;
/// use ikigai_core::{Capability, Iri, Kernel, Request, Verb};
/// use ikigai_secret::{routed_space_with_gate, SecretConfig, INSPECT_SCOPE, ROUTE_IRI};
///
/// // No `[secret]` section: today's one platform store, inspectable.
/// let routing = Arc::new(SecretConfig::from_section(None, None).unwrap().build());
/// let kernel = Kernel::new(Arc::new(routed_space_with_gate(routing, Arc::new(|_: &str| Ok(())))));
/// let read = |cap: &Capability| {
///     let request = Request::new(Verb::Source, Iri::parse(ROUTE_IRI).unwrap());
///     futures::executor::block_on(kernel.issue(request, cap))
/// };
/// let inspect = Capability::scoped([INSPECT_SCOPE.to_string()]);
/// let routes = String::from_utf8(read(&inspect).unwrap().bytes).unwrap();
/// assert!(routes.starts_with("No routes are configured."));
/// assert!(read(&Capability::scoped(Vec::<String>::new())).is_err());
/// ```
pub fn routed_space_with_gate(
    routing: Arc<RoutingBackend>,
    gate: Arc<dyn PresenceGate>,
) -> EndpointSpace {
    secret_space(routing.clone(), gate, Some(routing), false)
}

/// [`routed_space_with_gate`], writing one ikigai-log line per secret read, write and delete
/// (ledger #4493, `docs/storage-backends.md` section 10, task 8).
///
/// Every `Source`, `Sink` and `Delete` on `urn:secret:{name}` that passes its capability check
/// writes one entry through ikigai-log's [`LOG_WRITE`]: class [`ACCESS_CLASS`], about
/// `urn:secret:<name>`, with `verb=` (`source`, `sink`, `delete`), `store=` (the store the name
/// routes to) and `outcome=` (`ok`, `not-found`, `refused`, `failed`); ikigai-log adds the
/// caller's principal. Never the value, its length or a hash of it.
///
/// Every other way to store or read a secret here writes the same lines, each with
/// `operation=` (a direct call's line has none): `urn:secret:generate` one `verb=sink` line per
/// name it stores, `operation=generate`; a store's `copy` one `verb=source` line for the store
/// it read from and one `verb=sink` line for the store it wrote to, `operation=copy`; a store's
/// `reencrypt` one `verb=sink` line per item it rewrites, `operation=reencrypt`. `Exists` and
/// the inspection resources write nothing: they answer no value and store nothing.
///
/// `Source`, `Sink`, `Delete`, generate, copy and reencrypt then require ikigai-log's
/// [`CAP_LOG_WRITE`] beside their own scopes, and declare it. It is checked with those scopes,
/// before any store is consulted, so a caller without it learns nothing and nothing is logged;
/// the sub-request runs under that scope and the caller's principal alone. So a host that
/// mounts this space mounts ikigai-log's space too, and grants `urn:cap:log:write` to every
/// holder of a `urn:cap:secret:read:`, `write:`, `delete:` or `generate` scope.
///
/// When the entry cannot be written, a read answers that error and never the value (no read
/// goes unlogged); a write or delete that already happened says so in its error; generate, copy
/// and reencrypt stop and name every secret they have already stored, or say they stored none.
///
/// ⚠ Only requests through the kernel are logged: a host that reads its own secrets through the
/// [`Backend`] in Rust writes no line.
pub fn logged_routed_space_with_gate(
    routing: Arc<RoutingBackend>,
    gate: Arc<dyn PresenceGate>,
) -> EndpointSpace {
    secret_space(routing.clone(), gate, Some(routing), true)
}

/// The faces over `backend`, with the inspection resources ahead of the template when `routing`
/// is given (the routed space; it is the same backend).
fn secret_space(
    backend: Arc<dyn Backend>,
    gate: Arc<dyn PresenceGate>,
    routing: Option<Arc<RoutingBackend>>,
    logged: bool,
) -> EndpointSpace {
    // The log line names the store a name routes to, so only the routed space logs.
    let log = if logged { routing.clone() } else { None };
    let mut space = EndpointSpace::new()
        .bind(
            Exact::new(UNLOCK_IRI),
            UnlockEndpoint {
                gate: Arc::clone(&gate),
            },
        )
        .bind(
            Exact::new(GENERATE_IRI),
            GenerateEndpoint {
                backend: Arc::clone(&backend),
                gate: Arc::clone(&gate),
                inspect: routing.is_some(),
                log: log.clone(),
            },
        );
    if let Some(routing) = routing {
        // The store operations first: `urn:secret:store:name:{store}` would take their names.
        space = ops::bind(space, Arc::clone(&routing), Arc::clone(&gate), logged);
        space = inspect::bind(space, routing);
    }
    space.bind(
        UriTemplate::parse("urn:secret:{name}").expect("valid template"),
        SecretEndpoint { backend, gate, log },
    )
}

/// [`space`] over [`default_backend`].
pub fn default_space() -> EndpointSpace {
    space(default_backend())
}

/// Proves a person is at the machine before a sensitive operation: what `urn:secret:unlock`,
/// `urn:secret:generate` and a `Delete` on `urn:secret:{name}` consult, injected through
/// [`space_with_gate`].
///
/// [`require`](PresenceGate::require) blocks until the person responds: `Ok(())` when presence
/// is proven, an error (a [`Error::Denied`] by convention) when it is not, which the operation
/// returns unchanged. The operations ask only after every capability and argument check has
/// passed, so a refused caller never reaches the gate. Any `Fn(&str) -> Result<()>` closure
/// is a gate, so a test's stub is one line.
pub trait PresenceGate: Send + Sync {
    /// Require presence, showing `reason` to the person asked.
    fn require(&self, reason: &str) -> Result<()>;
}

impl<F> PresenceGate for F
where
    F: Fn(&str) -> Result<()> + Send + Sync,
{
    fn require(&self, reason: &str) -> Result<()> {
        self(reason)
    }
}

/// The platform's presence gate, [`require_biometric`]: Touch ID on macOS, a no-op elsewhere.
/// What [`space`] and [`default_space`] use.
#[derive(Clone, Copy, Debug, Default)]
pub struct BiometricGate;

impl PresenceGate for BiometricGate {
    fn require(&self, reason: &str) -> Result<()> {
        require_biometric(reason)
    }
}

/// Require biometric presence (Touch ID) for a sensitive operation, showing `reason` in
/// the prompt. **macOS only** — a no-op on other platforms (the gate is a Mac-deployment
/// property). Blocks until the user responds. `Err(Denied)` if the check fails.
pub fn require_biometric(reason: &str) -> Result<()> {
    #[cfg(target_os = "macos")]
    {
        use robius_authentication::{
            AndroidText, BiometricStrength, Context, PolicyBuilder, Text, WindowsText,
        };
        let policy = PolicyBuilder::new()
            .biometrics(Some(BiometricStrength::Strong))
            .build()
            .ok_or_else(|| Error::Endpoint("no biometric policy available".into()))?;
        let text = Text {
            android: AndroidText {
                title: reason,
                subtitle: None,
                description: None,
            },
            apple: reason,
            windows: WindowsText::new_truncated(reason, reason),
        };
        Context::new(())
            .blocking_authenticate(text, &policy)
            .map_err(|e| Error::Denied(format!("biometric check failed: {e:?}").into()))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = reason;
        Ok(())
    }
}

/// Mint a fresh Ed25519 keypair from the OS CSPRNG, returning `(pkcs8_pem, spki_pem)` —
/// the private key as PKCS8-PEM and the public key as SPKI-PEM. These are the standard
/// encodings `ikigai-sign` parses (and what `openssl genpkey -algorithm ed25519` emits).
fn generate_ed25519() -> Result<(String, String)> {
    use ed25519_dalek::pkcs8::spki::der::pem::LineEnding;
    use ed25519_dalek::pkcs8::spki::EncodePublicKey;
    use ed25519_dalek::pkcs8::EncodePrivateKey;
    use ed25519_dalek::SigningKey;
    use rand_core::OsRng;

    let signing = SigningKey::generate(&mut OsRng);
    let pkcs8 = signing
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| Error::Endpoint(format!("PKCS8 encode: {e}")))?;
    let spki = signing
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| Error::Endpoint(format!("SPKI encode: {e}")))?;
    Ok((pkcs8.to_string(), spki))
}

/// Mint a fresh `age` X25519 keypair, returning `(identity, recipient)` — the private
/// identity as `AGE-SECRET-KEY-1…` and the public recipient as `age1…`, the exact strings
/// `ikigai-encrypt`'s `key=`/`to=` resources consume. The encryption dual of the ed25519
/// signing key; one identity, two keys (sign + encrypt), both custodied here.
fn generate_age() -> (String, String) {
    use ikigai_encrypt::age::{ExposeSecret, Identity};
    // Post-quantum hybrid (ML-KEM-768 + X25519): `AGE-SECRET-KEY-PQ-1…` / `age1pq1…`.
    let identity = Identity::generate_pq();
    let recipient = identity.to_public().to_string();
    let secret = identity.to_string().expose_secret().to_string();
    (secret, recipient)
}

/// The XSD `string` datatype IRI — every input of this module is a scalar name or value.
const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";

/// `urn:secret:unlock` — the biometric-presence operation, bound EXACTLY ahead of the
/// `{name}` template (see [`space`]).
pub const UNLOCK_IRI: &str = "urn:secret:unlock";

/// `urn:secret:generate` — the key-minting operation, bound EXACTLY ahead of the
/// `{name}` template (see [`space`]).
pub const GENERATE_IRI: &str = "urn:secret:generate";

/// The names the reserved operations take from the `{name}` template: never a secret's name.
const RESERVED: [&str; 2] = ["unlock", "generate"];

/// Whether `name` is taken from the `{name}` template by an inspection resource of the routed
/// space ([`routed_space_with_gate`]): `store`, `route`, or a name under either's template.
fn is_inspection_name(name: &str) -> bool {
    name == "store"
        || name == "route"
        || name.starts_with("store:name:")
        || name.starts_with("route:secret:")
}

/// Refuse a secret name that begins with `-`, naming `arg` (the input it arrived in).
///
/// A secret's name is the last segment of its scopes, `urn:cap:secret:read:<name>` and
/// `urn:cap:secret:write:<name>`, and that is the position `ikigai_core::is_deny_scope`
/// (core 0.1.86) reserves across `urn:cap:` for an EXCLUSION: with a leading `-` the token is
/// deny-shaped, kept through every narrowing and never granted by `Capability::allows`. So a
/// grant for such a name could never be honored, and the caller would see a bare `Denied` for
/// the very scope they hold. Refused as an invalid name instead, before any capability check
/// and whatever core is linked, so the answer is the same on every version.
fn refuse_deny_shaped(name: &str, arg: &str) -> Result<()> {
    if name.starts_with('-') {
        return Err(Error::InvalidArgument {
            name: arg.into(),
            detail: format!(
                "`{name}` begins with `-`, which no secret name may: its scopes \
                 (`urn:cap:secret:read:{name}`, `urn:cap:secret:write:{name}`) would put the \
                 `-` where a capability scope marks an exclusion, and an exclusion is never \
                 granted, so no capability could ever allow it; choose a name that does not \
                 begin with `-`"
            ),
        });
    }
    Ok(())
}

/// The stored-secret endpoint: `urn:secret:{name}`, `Source` and `Exists` under
/// `urn:cap:secret:read:<name>`, `Sink` under `urn:cap:secret:write:<name>`, `Delete` under
/// `urn:cap:secret:delete:<name>` and then the presence gate. The capability is checked BEFORE
/// the keystore is consulted (and before the gate), so an ungranted caller learns nothing — not
/// even whether the name exists — and the backend is never touched.
struct SecretEndpoint {
    backend: Arc<dyn Backend>,
    /// Asked by `Delete` alone, last: removing a secret needs a person at the machine.
    gate: Arc<dyn PresenceGate>,
    /// Set in the logged space ([`logged_routed_space_with_gate`]): the routes, which say the
    /// store each line names. `Source`, `Sink` and `Delete` then also require
    /// [`CAP_LOG_WRITE`] and write one ikigai-log line each.
    log: Option<Arc<RoutingBackend>>,
}

impl SecretEndpoint {
    /// The exact-name check, plus [`CAP_LOG_WRITE`] in the logged space: both before any store
    /// is consulted, so a refused call is never logged and learns nothing.
    fn check(&self, inv: &Invocation<'_>, scope: &str, doing: String) -> Result<()> {
        if !inv.capability.allows(scope) {
            return Err(Error::Denied(format!("{doing} requires `{scope}`").into()));
        }
        if self.log.is_some() {
            log::require_grant(inv, &doing)?;
        }
        Ok(())
    }

    /// In the logged space, write the line for `verb` on `name` with `result`'s outcome. When
    /// the line cannot be written, its error replaces `result`, so a value is never answered
    /// unlogged. Outside it, `result` unchanged.
    async fn logged<T>(
        &self,
        inv: &Invocation<'_>,
        name: &str,
        verb: Verb,
        result: Result<T>,
    ) -> Result<T> {
        let Some(routing) = &self.log else {
            return result;
        };
        let store = routing.config().route_for(name).store.to_owned();
        let outcome = log::outcome(&result);
        log::write(inv, name, verb, &store, outcome).await?;
        result
    }
}

#[async_trait]
impl Endpoint for SecretEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        let name = inv
            .bindings
            .get("name")
            .map(|s| s.to_string())
            .ok_or_else(|| Error::MissingArgument("name".into()))?;
        // Before the capability check: no grant could cover such a name (see the function).
        refuse_deny_shaped(&name, "name")?;
        match inv.request.verb {
            Verb::Source => {
                // The kernel already enforced the declared `urn:cap:secret:read:*` floor
                // (some grant under the prefix); this is the exact-name rule behind it.
                let scope = format!("urn:cap:secret:read:{name}");
                self.check(inv, &scope, format!("reading `{name}`"))?;
                let read = self
                    .backend
                    .get(&name)
                    .and_then(|v| v.ok_or_else(|| Error::NotFound(format!("no secret `{name}`"))));
                let bytes = self.logged(inv, &name, Verb::Source, read).await?;
                // Never cacheable — a secret must not linger in a shared cache. The
                // default expiry is `Always`; nothing here opts into caching.
                Ok(Representation::new(
                    ReprType::new("application/octet-stream"),
                    bytes,
                ))
            }
            // Store an externally-supplied secret (a Zoom credential, an API token) so it lands
            // in the keystore OWNED BY THIS PROCESS. The value is the piped `content`.
            Verb::Sink => {
                let scope = format!("urn:cap:secret:write:{name}");
                self.check(inv, &scope, format!("writing `{name}`"))?;
                // Any bytes: the read face serves `application/octet-stream`, so the write face
                // takes exactly what it may hand back (a binary key, not only text).
                let value = inv.inline_arg("content")?;
                // A store that takes no writes (a read-only route) refuses here, after the
                // capability check, so an ungranted caller never learns where the name lives.
                // `replace`, never a delete here followed by a set: how a store replaces is
                // the store's to say. The file store renames a fully written file over the old
                // one, so a failed write keeps the previous secret; the Keychain deletes and
                // re-adds to re-home the item's access control (see `KeychainBackend`).
                let written = self
                    .backend
                    .accepts_writes(&name)
                    .and_then(|()| self.backend.replace(&name, value));
                self.logged(inv, &name, Verb::Sink, written).await?;
                // Not cacheable, and the reply carries no secret material.
                Ok(Representation::new(
                    ReprType::new("text/plain"),
                    b"stored".to_vec(),
                ))
            }
            // Whether the secret is stored. The read scope, not a scope of its own: a reader
            // learns as much from a `Source` (bytes or `NotFound`), so nothing new is
            // disclosed, and nothing is read that the answer does not need.
            Verb::Exists => {
                let scope = format!("urn:cap:secret:read:{name}");
                if !inv.capability.allows(&scope) {
                    return Err(Error::Denied(
                        format!("asking whether `{name}` exists requires `{scope}`").into(),
                    ));
                }
                let present = self.backend.exists(&name)?;
                // Never cacheable, like the read: whether a secret exists is live.
                Ok(Representation::new(
                    ReprType::new("text/plain"),
                    if present { "true" } else { "false" }.as_bytes().to_vec(),
                ))
            }
            // Remove the secret. Its own scope, not the write scope: a host that granted
            // `write` before `Delete` existed did not grant deletion, and still has not.
            // Idempotent, as the store's `delete` is: an absent secret answers the same.
            Verb::Delete => {
                let scope = format!("urn:cap:secret:delete:{name}");
                self.check(inv, &scope, format!("deleting `{name}`"))?;
                // A store that takes no writes refuses before the gate, so nobody proves
                // presence for a delete that cannot happen.
                // Then presence, after every capability and argument check (a refused caller
                // never reaches the gate) and before the keystore: the gate's refusal is the
                // answer, and nothing is deleted. Asked whether or not the name holds a
                // secret, so the prompt says nothing about the store.
                let deleted = self
                    .backend
                    .accepts_writes(&name)
                    .and_then(|()| self.gate.require(&format!("Delete secret {name}")))
                    .and_then(|()| self.backend.delete(&name));
                self.logged(inv, &name, Verb::Delete, deleted).await?;
                Ok(Representation::new(
                    ReprType::new("text/plain"),
                    b"deleted".to_vec(),
                ))
            }
            other => Err(Error::Endpoint(format!(
                "urn:secret does not support {other:?}"
            ))),
        }
    }

    fn name(&self) -> &str {
        "secret"
    }

    fn describe(&self) -> Description {
        // The id is the resource name, `secret`: the same as `name()`, so the catalog, the
        // MCP tool name and a conformance fixture all key on one name (ledger #11).
        let name = || {
            ArgSpec::new("name")
                .summary("the secret's name (the `{name}` URI slot)")
                .class(XSD_STRING)
                .binding()
        };
        // In the logged space, the three verbs that write a log line also need ikigai-log's grant.
        let logged = |action: ActionSpec| {
            if self.log.is_some() {
                action.requires(CAP_LOG_WRITE)
            } else {
                action
            }
        };
        Description::new("secret")
            .summary(
                "Read (Source), store (Sink), test for (Exists) or remove (Delete) a named secret \
                 in the store its name routes to (by default the macOS Keychain on a Mac and a file \
                 store elsewhere), capability-gated PER \
                 NAME: `urn:cap:secret:read:<name>` (Source, Exists) / \
                 `urn:cap:secret:write:<name>` (Sink) / `urn:cap:secret:delete:<name>` (Delete), \
                 default-deny, refused before the keystore is consulted. A Sink stores the piped \
                 `content`, REPLACING any existing item so the new one is owned by this process (a \
                 keystore item the `security` CLI created re-prompts a code-signed reader; one \
                 this writes does not). Exists answers `true` or `false`; Delete is idempotent \
                 and, once its capability passes, biometric-gated (macOS Touch ID). \
                 Never cached: every read hits the keystore. The reserved operations `urn:secret:unlock` and \
                 `urn:secret:generate` are bound ahead of this template as their own endpoints.",
            )
            .input(name())
            .output("application/octet-stream")
            .output("text/plain")
            // Per-verb contracts: the capability is parameterized by name, so each action
            // declares the wildcard form — "holds SOME grant under this prefix" — and the
            // exact name is checked at invoke time.
            .action(
                logged(ActionSpec::new(Verb::Source)
                    .summary("read a secret's bytes")
                    .requires("urn:cap:secret:read:*")
                    .input(name())
                    .output("application/octet-stream"),)
            )
            .action(
                logged(ActionSpec::new(Verb::Sink)
                    .summary("store a secret, replacing any existing item")
                    .requires("urn:cap:secret:write:*")
                    .input(name())
                    .input(
                        ArgSpec::new("content")
                            .summary("the secret value to store, any bytes (piped in)")
                            .class(XSD_STRING),
                    )
                    .output("text/plain"),)
            )
            .action(
                ActionSpec::new(Verb::Exists)
                    .summary("whether a secret is stored: `true` or `false` (a read)")
                    .requires("urn:cap:secret:read:*")
                    .input(name())
                    .output("text/plain"),
            )
            .action(
                logged(ActionSpec::new(Verb::Delete)
                    .summary(
                        "remove a secret (idempotent: an absent one answers the same); asks for \
                         presence (macOS Touch ID) after the capability check",
                    )
                    .requires("urn:cap:secret:delete:*")
                    .input(name())
                    .output("text/plain"),)
            )
    }
}

/// `urn:secret:unlock` — prove presence through the [`PresenceGate`] (Touch ID by default),
/// capability-gated by `urn:cap:secret:unlock`. A reserved operation, not a stored secret.
struct UnlockEndpoint {
    gate: Arc<dyn PresenceGate>,
}

#[async_trait]
impl Endpoint for UnlockEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        if inv.request.verb != Verb::Source {
            return Err(Error::Endpoint("urn:secret:unlock is a Source".into()));
        }
        if !inv.capability.allows("urn:cap:secret:unlock") {
            return Err(Error::Denied(
                "unlock requires `urn:cap:secret:unlock`".into(),
            ));
        }
        self.gate.require("Unlock ikigai secrets")?;
        Ok(Representation::new(
            ReprType::new("text/plain"),
            b"unlocked".to_vec(),
        ))
    }

    fn name(&self) -> &str {
        "secret-unlock"
    }

    fn describe(&self) -> Description {
        Description::new("secret-unlock")
            .summary(
                "Prove biometric presence (macOS Touch ID; a no-op elsewhere) for an operation \
                 that needs a person at the machine. Capability-gated by `urn:cap:secret:unlock`, \
                 checked BEFORE any prompt. Never cached.",
            )
            .verb(Verb::Source)
            .requires("urn:cap:secret:unlock")
            .output("text/plain")
    }
}

/// `urn:secret:generate` — mint a keypair into the keystore, capability-gated by
/// `urn:cap:secret:generate` and then presence-gated (the [`PresenceGate`]). A reserved
/// operation, not a stored secret: the key name arrives as the by-value argument
/// `into=<keyname>`.
struct GenerateEndpoint {
    backend: Arc<dyn Backend>,
    gate: Arc<dyn PresenceGate>,
    /// Whether the inspection resources share the space, so their names are reserved too.
    inspect: bool,
    /// Set in the logged space ([`logged_routed_space_with_gate`]): the routes, which say the
    /// store each line names. Generate then also requires [`CAP_LOG_WRITE`] and writes one
    /// `verb=sink operation=generate` line for each name it stores.
    log: Option<Arc<RoutingBackend>>,
}

impl GenerateEndpoint {
    /// Store a freshly minted pair under two names that hold nothing, each through
    /// [`Backend::create`], so a secret stored since the up-front check is never replaced and
    /// two generates racing for one name cannot both mint (each would otherwise hand its caller
    /// a public half whose private half the other had overwritten). A failure can never leave
    /// half of it: if the public half cannot be created, the private half is removed again (it
    /// was created here, so removing it loses nothing).
    ///
    /// `stored` is set to the names left holding a secret: both, none, or the private half
    /// alone when it could not be removed again (what the log lines are written for).
    fn store_pair(
        &self,
        key: &str,
        public: &str,
        private: &[u8],
        public_half: &[u8],
        stored: &mut Vec<String>,
    ) -> Result<()> {
        if !self.backend.create(key, private)? {
            return Err(already_holds(key));
        }
        stored.push(key.to_owned());
        let failure = match self.backend.create(public, public_half) {
            Ok(true) => {
                stored.push(public.to_owned());
                return Ok(());
            }
            Ok(false) => already_holds(public),
            Err(e) => e,
        };
        let undone = self.backend.delete(key);
        if undone.is_ok() {
            stored.clear();
        }
        Err(match undone {
            // Taken meanwhile: the same answer the up-front check gives.
            Ok(()) if matches!(failure, Error::InvalidArgument { .. }) => failure,
            Ok(()) => Error::Endpoint(format!(
                "generate stored nothing: writing `{public}` failed ({failure}), so the private \
                 half `{key}` was removed again"
            )),
            Err(undo) => Error::Endpoint(format!(
                "generate failed writing `{public}` ({failure}) and could not remove the private \
                 half `{key}` ({undo}): `{key}` holds a private key with no public half; \
                 delete it at the box"
            )),
        })
    }
}

/// Each of `names` with the store it routes to, for an error that says what is stored where.
fn stored_in(routing: &RoutingBackend, names: &[String]) -> Vec<(String, String)> {
    names
        .iter()
        .map(|name| {
            (
                name.clone(),
                routing.config().route_for(name).store.to_owned(),
            )
        })
        .collect()
}

/// Generate's refusal of a name that already holds a secret.
fn already_holds(name: &str) -> Error {
    Error::InvalidArgument {
        name: "into".into(),
        detail: format!(
            "`{name}` already holds a secret, and generate never replaces one; mint into a new \
             name"
        ),
    }
}

#[async_trait]
impl Endpoint for GenerateEndpoint {
    async fn invoke(&self, inv: &Invocation<'_>) -> Result<Representation> {
        if inv.request.verb != Verb::Source {
            return Err(Error::Endpoint("urn:secret:generate is a Source".into()));
        }
        // A key name no grant could cover is refused before any capability check (see
        // `refuse_deny_shaped`). Only a readable `into` is judged here; a missing or unreadable
        // one is reported where it always was, after the gate.
        if let Ok(key) = inv.inline_str("into") {
            refuse_deny_shaped(key, "into")?;
        }
        // Cap-gate FIRST (default-deny), then prove biometric, then store.
        if !inv.capability.allows("urn:cap:secret:generate") {
            return Err(Error::Denied(
                "generate requires `urn:cap:secret:generate`".into(),
            ));
        }
        let key = inv.inline_str("into")?.to_string();
        let public = format!("{key}.pub");
        let kind = if inv.request.args.contains_key("type") {
            inv.inline_str("type")?
        } else {
            "ed25519"
        };
        if !matches!(kind, "ed25519" | "age") {
            return Err(Error::InvalidArgument {
                name: "type".into(),
                detail: format!("unsupported key type `{kind}` (use ed25519 or age)"),
            });
        }
        // A reserved operation's name is never a secret's: the exact binding shadows the
        // template, so a key stored there could never be read back.
        if RESERVED.contains(&key.as_str()) {
            return Err(Error::InvalidArgument {
                name: "into".into(),
                detail: format!(
                    "`{key}` names the reserved operation `urn:secret:{key}`, never a secret"
                ),
            });
        }
        if self.inspect {
            if let Some(taken) = [&key, &public]
                .into_iter()
                .find(|name| is_inspection_name(name))
            {
                return Err(Error::InvalidArgument {
                    name: "into".into(),
                    detail: format!(
                        "`{taken}` names the inspection resource `urn:secret:{taken}`, never a \
                         secret"
                    ),
                });
            }
        }
        // Generate WRITES two secrets, so it needs the write authority over both that a Sink
        // of each would. The kernel enforced the declared `urn:cap:secret:write:*` floor;
        // these are the exact names behind it.
        for name in [&key, &public] {
            let scope = format!("urn:cap:secret:write:{name}");
            if !inv.capability.allows(&scope) {
                return Err(Error::Denied(
                    format!(
                        "generate into `{key}` writes `{key}` and `{public}`, so it requires \
                     `urn:cap:secret:write:{key}` and `urn:cap:secret:write:{public}`; \
                     missing `{scope}`"
                    )
                    .into(),
                ));
            }
        }
        // In the logged space, the log grant with the others, before any store is asked.
        if self.log.is_some() {
            log::require_grant(inv, &format!("generate into `{key}`"))?;
        }
        // A store that takes no writes refuses either name before the prompt.
        for name in [&key, &public] {
            self.backend.accepts_writes(name)?;
        }
        // And it never replaces: a name already holding either half is refused, before the
        // biometric prompt. Rotating a key is minting a new name.
        // (The check that settles it is the exclusive create in `store_pair`; this one only
        // spares the person a prompt for a name that is already taken.)
        for name in [&key, &public] {
            if self.backend.exists(name)? {
                return Err(already_holds(name));
            }
        }
        // Private key → `<name>`; public key → `<name>.pub`; the endpoint returns the
        // PUBLIC half (private is retrieved separately through the cap-gated read face).
        // Not cacheable (mutating + fresh randomness): the default, nothing to opt into.
        let (private, public_half, media_type) = if kind == "ed25519" {
            // `ed25519` — the SIGNING keypair (PKCS8/SPKI PEM), read by ikigai-sign.
            self.gate.require(&format!("Generate signing key {key}"))?;
            let (pkcs8_pem, spki_pem) = generate_ed25519()?;
            (pkcs8_pem, spki_pem, "application/x-pem-file")
        } else {
            // `age` — the ENCRYPTION keypair (X25519 identity/recipient), read by
            // ikigai-encrypt. The dual of the signing key: one identity, two keys.
            self.gate
                .require(&format!("Generate encryption key {key}"))?;
            let (identity, recipient) = generate_age();
            (identity, recipient, "text/plain")
        };
        let mut stored = Vec::new();
        let result = self.store_pair(
            &key,
            &public,
            private.as_bytes(),
            public_half.as_bytes(),
            &mut stored,
        );
        // One line for each name it stored, with the store it went to; a generate that stored
        // nothing writes none. A line that cannot be written answers an error naming what is
        // stored, never the public half.
        if let Some(routing) = &self.log {
            let already = stored_in(routing, &stored);
            for (name, store) in &already {
                log::write_for(inv, "generate", name, Verb::Sink, store, "ok", &already).await?;
            }
        }
        result?;
        Ok(Representation::new(
            ReprType::new(media_type),
            public_half.into_bytes(),
        ))
    }

    fn name(&self) -> &str {
        "secret-generate"
    }

    fn describe(&self) -> Description {
        let description = Description::new("secret-generate")
            .summary(
                "Mint a keypair into the keystore: an Ed25519 signing key (`type=ed25519`, the \
                 default; PKCS8-PEM private, SPKI-PEM public, read by ikigai-sign) or an `age` \
                 post-quantum hybrid encryption key (`type=age`; identity/recipient, read by ikigai-encrypt). \
                 The private half is stored under `<into>`, the public half under `<into>.pub`, \
                 and only the public half is returned. Requires `urn:cap:secret:generate` AND \
                 the write scope for both names it writes (`urn:cap:secret:write:<into>` and \
                 `urn:cap:secret:write:<into>.pub`); never replaces a stored secret (a name \
                 holding either half is refused) and never mints into a reserved name. Then \
                 biometric-gated (macOS Touch ID). Never cached.",
            )
            .verb(Verb::Source)
            .requires("urn:cap:secret:generate")
            // Parameterized by name, so declared as the wildcard floor; the exact
            // `<into>` and `<into>.pub` scopes are checked at invoke time.
            .requires("urn:cap:secret:write:*");
        // In the logged space, generate writes a log line for each name it stores.
        let description = if self.log.is_some() {
            description.requires(CAP_LOG_WRITE)
        } else {
            description
        };
        description
            .input(
                ArgSpec::new("into")
                    .summary(
                        "the NEW key name to mint into (private at `<into>`, public at \
                         `<into>.pub`); neither may hold a secret already",
                    )
                    .class(XSD_STRING),
            )
            .input(
                ArgSpec::new("type")
                    .summary("`ed25519` (signing, default) or `age` (encryption)")
                    .class(XSD_STRING)
                    .one_of(["ed25519", "age"])
                    .default_value("ed25519")
                    .optional(),
            )
            .output("application/x-pem-file")
            .output("text/plain")
    }
}

/// The macOS Keychain backend — a generic-password item per secret, under one service.
#[cfg(target_os = "macos")]
pub struct KeychainBackend {
    service: String,
}

#[cfg(target_os = "macos")]
impl KeychainBackend {
    /// A backend storing items under the Keychain `service`.
    pub fn new(service: &str) -> Self {
        KeychainBackend {
            service: service.to_string(),
        }
    }
}

#[cfg(target_os = "macos")]
impl Backend for KeychainBackend {
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>> {
        use security_framework::passwords::get_generic_password;
        match get_generic_password(&self.service, name) {
            Ok(bytes) => Ok(Some(bytes)),
            // errSecItemNotFound — the secret simply isn't there.
            Err(e) if e.code() == -25300 => Ok(None),
            Err(e) => Err(Error::Endpoint(format!("keychain read: {e}"))),
        }
    }

    fn set(&self, name: &str, value: &[u8]) -> Result<()> {
        use security_framework::passwords::set_generic_password;
        set_generic_password(&self.service, name, value)
            .map_err(|e| Error::Endpoint(format!("keychain write: {e}")))
    }

    fn delete(&self, name: &str) -> Result<()> {
        use security_framework::passwords::delete_generic_password;
        match delete_generic_password(&self.service, name) {
            Ok(()) => Ok(()),
            Err(e) if e.code() == -25300 => Ok(()),
            Err(e) => Err(Error::Endpoint(format!("keychain delete: {e}"))),
        }
    }

    /// DELETE then SET, deliberately: a plain update would keep an existing item's access
    /// control (e.g. one the `security` CLI created, which re-prompts a code-signed reader).
    /// Re-adding the item re-homes its ACL to whoever writes it — this process — so the
    /// owner's daemon then reads it without a Keychain prompt.
    ///
    /// ⚠ Not atomic: a `set` that fails after the `delete` loses the previous secret. The
    /// atomic form (add the new item under a temporary account, delete the old one, then
    /// rename the new one with `SecItemUpdate`) needs the Keychain to test, so it waits for an
    /// arc run on the machine.
    fn replace(&self, name: &str, value: &[u8]) -> Result<()> {
        self.delete(name)?;
        self.set(name, value)
    }
}

/// The macOS **Secure Enclave** backend — a NON-EXTRACTABLE P-256 signing key per name, born and
/// kept inside the Enclave. There is no `get`: the private half never leaves the hardware, so
/// callers `sign` through it instead. The access control is `PrivateKeyUsage` with an
/// after-first-unlock protection class and NO biometric gate — so the daemon signs unattended,
/// which is the whole point (it retires the Keychain-prompt / "Allow all applications" dance).
///
/// The Enclave is per-device: a key made here can only sign here. The booking daemon's decide
/// key must therefore be generated on the machine that signs (bug), and only its PUBLIC half
/// (SPKI) travels — to `decide.pub` on both the Mac and the edge.
#[cfg(target_os = "macos")]
pub struct SecureEnclaveBackend {
    /// Namespaces the Enclave keys' Keychain labels, so several names don't collide.
    label_prefix: String,
}

#[cfg(target_os = "macos")]
impl SecureEnclaveBackend {
    /// A backend whose keys are labelled `<prefix>.<name>` in the Keychain.
    pub fn new(label_prefix: &str) -> Self {
        SecureEnclaveBackend {
            label_prefix: label_prefix.to_string(),
        }
    }

    fn label(&self, name: &str) -> String {
        format!("{}.{name}", self.label_prefix)
    }

    /// The signer's public key as SPKI DER, via the Enclave's raw X9.63 point.
    fn public_spki(key: &security_framework::key::SecKey) -> Result<Vec<u8>> {
        let public = key
            .public_key()
            .ok_or_else(|| Error::Endpoint("enclave key has no public half".into()))?;
        let point = public
            .external_representation()
            .ok_or_else(|| Error::Endpoint("cannot export the enclave public point".into()))?;
        p256_point_to_spki(point.bytes())
    }

    /// Find the private SecKey for `name`, or `None` if there is no Enclave key by that label.
    fn find_private_key(&self, name: &str) -> Result<Option<security_framework::key::SecKey>> {
        use security_framework::item::{
            ItemClass, ItemSearchOptions, KeyClass, Reference, SearchResult,
        };
        let found = ItemSearchOptions::new()
            .class(ItemClass::key())
            .key_class(KeyClass::private())
            // Look in the same (data-protection) keychain the Enclave key was generated into.
            .ignore_legacy_keychains()
            .label(&self.label(name))
            .load_refs(true)
            .search();
        let results = match found {
            Ok(results) => results,
            // errSecItemNotFound — no such key.
            Err(e) if e.code() == -25300 => return Ok(None),
            Err(e) => return Err(Error::Endpoint(format!("enclave key lookup: {e}"))),
        };
        for result in results {
            if let SearchResult::Ref(Reference::Key(key)) = result {
                return Ok(Some(key));
            }
        }
        Ok(None)
    }
}

#[cfg(target_os = "macos")]
impl Backend for SecureEnclaveBackend {
    /// Non-extractable: there are no bytes to hand back. Callers `sign` instead.
    fn get(&self, _name: &str) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }

    /// An Enclave key is generated in place, never injected.
    fn set(&self, _name: &str, _value: &[u8]) -> Result<()> {
        Err(Error::Endpoint(
            "a Secure-Enclave key cannot be set from bytes — use generate_signing_key".into(),
        ))
    }

    /// Refused BEFORE anything is deleted: [`set`](Backend::set) can never succeed here, so
    /// the default delete-then-set would destroy a non-extractable key for good and store
    /// nothing in its place.
    fn replace(&self, _name: &str, _value: &[u8]) -> Result<()> {
        Err(Error::Endpoint(
            "a Secure-Enclave key cannot be replaced from bytes (it would be deleted and \
             nothing stored) — generate a new key with generate_signing_key"
                .into(),
        ))
    }

    /// Delete the private key by label. (A signing key is normally rotated by regenerating.)
    fn delete(&self, name: &str) -> Result<()> {
        match self.find_private_key(name)? {
            Some(key) => key
                .delete()
                .map_err(|e| Error::Endpoint(format!("enclave key delete: {e}"))),
            None => Ok(()),
        }
    }

    fn sign(&self, name: &str, message: &[u8]) -> Result<Option<Signed>> {
        use security_framework::key::Algorithm;
        let key = match self.find_private_key(name)? {
            Some(key) => key,
            // No Enclave key by this name — let the caller fall back to a software key.
            None => return Ok(None),
        };
        // ECDSASignatureMessageX962SHA256 = ES256: the Enclave hashes with SHA-256 and signs,
        // emitting an X9.62 DER signature, high-S about half the time. The converter turns it
        // into the fixed, LOW-S r‖s that ikigai-sign's verifier accepts (ledger #860).
        let der = key
            .create_signature(Algorithm::ECDSASignatureMessageX962SHA256, message)
            .map_err(|e| Error::Endpoint(format!("enclave sign: {e}")))?;
        let rs = der_ecdsa_to_fixed_rs(&der)?;
        Ok(Some(Signed {
            algorithm: ALG_ES256.to_string(),
            signature: rs.to_vec(),
            public_key_spki: Self::public_spki(&key)?,
        }))
    }

    fn generate_signing_key(&self, name: &str) -> Result<Option<(String, Vec<u8>)>> {
        use security_framework::access_control::{ProtectionMode, SecAccessControl};
        use security_framework::item::Location;
        use security_framework::key::{GenerateKeyOptions, KeyType, SecKey, Token};
        // PrivateKeyUsage (1<<30 = kSecAccessControlPrivateKeyUsage), after-first-unlock,
        // device-bound, NO biometric — the key signs unattended once the Mac is unlocked.
        let access = SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleAfterFirstUnlockThisDeviceOnly),
            1 << 30,
        )
        .map_err(|e| Error::Endpoint(format!("enclave access control: {e}")))?;
        let mut options = GenerateKeyOptions::default();
        options
            .set_key_type(KeyType::ec())
            .set_size_in_bits(256)
            .set_token(Token::SecureEnclave)
            .set_access_control(access)
            // The data-protection keychain makes the key PERMANENT (else it is transient and
            // gone before the next `sign`) and is where Enclave-backed keys must live.
            .set_location(Location::DataProtectionKeychain)
            .set_label(self.label(name));
        let key = SecKey::new(&options)
            .map_err(|e| Error::Endpoint(format!("enclave key generation: {e}")))?;
        Ok(Some((ALG_ES256.to_string(), Self::public_spki(&key)?)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::file::{file_name, modes, store_dir_from};
    use ikigai_core::{Capability, Kernel, Request, Verb};
    use std::path::PathBuf;

    /// `ikigai_resolve::Resolver::issue_as` for an in-process kernel, which is `Kernel::issue` under the
    /// caller's capability, blocked on. Rewritten through the kernel in the core 0.5 cascade (ledger
    /// #4638): ikigai-resolve's release on ikigai-core 0.5 is not published yet, and an older resolve
    /// would put a second core in the test build. The cache status it also answered was never read here.
    fn issue_as(
        kernel: &Kernel,
        request: Request,
        cap: &Capability,
    ) -> ikigai_core::Result<Representation> {
        futures::executor::block_on(kernel.issue(request, cap))
    }

    /// The new-install probe, every branch, with the Keychain injected (it cannot run here).
    #[test]
    fn found_install_tells_a_new_install_from_an_old_one() {
        let root = tempfile::tempdir().unwrap();
        let home = root.path();
        let dir = home.join(".ikigai/secrets");
        let no_keychain = |_: &str| -> Result<bool> { Ok(false) };
        let keychain = |service: &str| -> Result<bool> { Ok(service == DEFAULT_SERVICE) };
        let found = |env: Option<&str>, chain: &dyn Fn(&str) -> Result<bool>| {
            found_install_from(env.map(Into::into), Some(home), chain).unwrap()
        };
        // Nothing anywhere: new.
        assert_eq!(found(None, &no_keychain), Found::Nothing);
        // An empty directory, or one with only hidden files (a leftover temporary file): new.
        std::fs::create_dir_all(&dir).unwrap();
        modes::set(&dir, modes::DIR).unwrap();
        std::fs::write(dir.join(".tmp-0000000000000000"), b"x").unwrap();
        assert_eq!(found(None, &no_keychain), Found::Nothing);
        // Keychain items under the service: existing.
        assert_eq!(found(None, &keychain), Found::Existing);
        // `IKIGAI_SECRETS` set: existing; set but empty counts as unset.
        assert_eq!(found(Some("/srv/secrets"), &no_keychain), Found::Existing);
        assert_eq!(found(Some(""), &no_keychain), Found::Nothing);
        // A plaintext secret and no marker: a file store from before.
        FileBackend::new(&dir).set("api.token", b"t").unwrap();
        assert_eq!(found(None, &no_keychain), Found::Existing);
        // The marker: the age-file store a new install made, even beside a plaintext item.
        file::mark_age_file(&dir).unwrap();
        assert_eq!(found(None, &keychain), Found::AgeFile);
        // A Keychain probe that fails is the host's refusal to start, not a guess.
        std::fs::remove_dir_all(&dir).unwrap();
        let broken = |_: &str| -> Result<bool> { Err(Error::Endpoint("locked".into())) };
        assert!(found_install_from(None, Some(home), broken).is_err());
    }

    /// The inverse of the file-name escape, and what it answers for a name it did not make.
    #[test]
    fn a_file_name_spells_back_its_secret_name() {
        for name in [
            "api.token",
            "team:db",
            "API-KEY",
            "owner:id:acme:name:x",
            "ünï",
            "a%b",
        ] {
            assert_eq!(file::name_of(&file_name(name).unwrap()), name);
        }
        // Not the escape of any name: itself.
        for file in ["LEGACY", "50%", "%zz", "%4", "%2E"] {
            assert_eq!(file::name_of(file), file);
        }
    }

    /// Ledger #11: each endpoint has ONE name. The `Description` id (what the catalog and the
    /// MCP tool name carry) equals `Endpoint::name()` (what a conformance fixture keys on), so
    /// a fixture keyed by either reaches the same endpoint. `urn:secret` once diverged from
    /// `secret` here, and a fixture keyed by the wrong one was silently ignored.
    #[test]
    fn each_endpoint_has_one_name() {
        let backend: Arc<dyn Backend> = Arc::new(FileBackend::new("/nonexistent"));
        let gate: Arc<dyn PresenceGate> = Arc::new(|_: &str| Ok(()));
        let endpoints: [Box<dyn Endpoint>; 3] = [
            Box::new(SecretEndpoint {
                backend: backend.clone(),
                gate: gate.clone(),
                log: None,
            }),
            Box::new(UnlockEndpoint { gate: gate.clone() }),
            Box::new(GenerateEndpoint {
                backend,
                gate,
                inspect: false,
                log: None,
            }),
        ];
        let names: Vec<(String, String)> = endpoints
            .iter()
            .map(|e| (e.name().to_owned(), e.describe().id))
            .collect();
        for (name, id) in &names {
            assert_eq!(name, id, "describe().id agrees with name()");
        }
        assert_eq!(
            names.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            ["secret", "secret-unlock", "secret-generate"]
        );
    }

    // ---- the Enclave wire-form converters, validated against p256's canonical encodings ----
    // (The Enclave itself only runs on real hardware; these are the fiddly bits that don't.)

    #[test]
    fn a_p256_point_wraps_into_spki_that_parses_back_to_the_same_key() {
        use p256::ecdsa::{SigningKey, VerifyingKey};
        use p256::pkcs8::DecodePublicKey;

        let sk = SigningKey::from_bytes((&[9u8; 32]).into()).unwrap();
        let vk = sk.verifying_key();
        let point = vk.to_encoded_point(false); // 0x04‖x‖y, the Enclave's export form
        let spki = p256_point_to_spki(point.as_bytes()).unwrap();
        // The wrapped SPKI is a standard public key: p256 parses it back to the same point.
        assert_eq!(&VerifyingKey::from_public_key_der(&spki).unwrap(), vk);
    }

    #[test]
    fn a_der_ecdsa_signature_converts_to_the_canonical_fixed_rs() {
        use p256::ecdsa::signature::Signer;
        use p256::ecdsa::{Signature, SigningKey};

        let sk = SigningKey::from_bytes((&[11u8; 32]).into()).unwrap();
        let sig: Signature = sk.sign(b"the Enclave signs this one day");
        // Convert the DER form (what SecKeyCreateSignature emits) → our fixed r‖s, and it must
        // match p256's own canonical 64-byte encoding of the same signature, in its low-S form
        // (p256 0.13 does not normalize when it signs; the converter always does, ledger #860).
        let der = sig.to_der();
        let fixed = der_ecdsa_to_fixed_rs(der.as_bytes()).unwrap();
        let canonical = sig.normalize_s().unwrap_or(sig);
        assert_eq!(&fixed[..], &canonical.to_bytes()[..]);
    }

    /// Ledger #860: the Enclave's ECDSA is randomized and emits whichever s it computed, so about
    /// half its signatures are HIGH-S, and ikigai-sign's `verify_es256` refuses those (it accepts
    /// only the canonical low-S form). The converter must hand back the low-S twin.
    #[test]
    fn a_high_s_der_signature_converts_to_the_low_s_fixed_rs() {
        use p256::ecdsa::signature::{Signer, Verifier};
        use p256::ecdsa::{Signature, SigningKey};
        use p256::elliptic_curve::scalar::IsHigh;

        let sk = SigningKey::from_bytes((&[13u8; 32]).into()).unwrap();
        let message = b"half of the Enclave's signatures look like this";
        // p256 0.13 does NOT normalize when it signs (P-256's `NORMALIZE_S` is off), so take
        // the low-S twin explicitly.
        let signed: Signature = sk.sign(message);
        let low = signed.normalize_s().unwrap_or(signed);
        assert!(low.normalize_s().is_none(), "the low twin is low-S");
        // The same signature with s replaced by n − s: equally valid ECDSA, but high-S.
        let (r, s) = low.split_scalars();
        let high = Signature::from_scalars(r, -*s).unwrap();
        assert!(bool::from(high.s().is_high()), "the twin is high-S");

        let rs = der_ecdsa_to_fixed_rs(high.to_der().as_bytes()).unwrap();
        let out = Signature::from_slice(&rs).unwrap();
        assert!(out.normalize_s().is_none(), "the converter returns low-S");
        assert_eq!(out, low, "and it is exactly the low-S twin");
        sk.verifying_key().verify(message, &out).unwrap();
    }

    /// The normalization agrees with p256's own `normalize_s` across many signatures, both halves.
    #[test]
    fn low_s_normalization_matches_p256_across_many_signatures() {
        use p256::ecdsa::signature::Signer;
        use p256::ecdsa::{Signature, SigningKey};

        for k in 1u8..=64 {
            let sk = SigningKey::from_bytes((&[k; 32]).into()).unwrap();
            let low: Signature = sk.sign(&[k; 7]);
            let (r, s) = low.split_scalars();
            let high = Signature::from_scalars(r, -*s).unwrap();
            for sig in [low, high] {
                let want = sig.normalize_s().unwrap_or(sig);
                let rs = der_ecdsa_to_fixed_rs(sig.to_der().as_bytes()).unwrap();
                assert_eq!(&rs[..], &want.to_bytes()[..], "key byte {k}");
            }
        }
    }

    /// s ≥ n is not a P-256 scalar, so there is no low-S twin to return: refuse it.
    #[test]
    fn an_s_at_or_above_the_group_order_is_refused() {
        let mut der = vec![0x30, 0x26, 0x02, 0x01, 0x01, 0x02, 0x21, 0x00];
        der.extend_from_slice(&P256_ORDER);
        assert!(der_ecdsa_to_fixed_rs(&der).is_err(), "s = n");
        let mut der = vec![0x30, 0x26, 0x02, 0x01, 0x01, 0x02, 0x21, 0x00];
        der.extend_from_slice(&[0xff; 32]);
        assert!(der_ecdsa_to_fixed_rs(&der).is_err(), "s > n");
    }

    #[test]
    fn short_scalars_are_left_padded_not_misaligned() {
        // A DER INTEGER shorter than 32 bytes (a small r or s) must land right-aligned in the
        // 32-byte slot — the classic ECDSA-fixed-encoding bug. SEQUENCE{ INT 0x01, INT 0x02 }.
        let der = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02];
        let rs = der_ecdsa_to_fixed_rs(&der).unwrap();
        assert_eq!(rs[31], 1, "r is right-aligned");
        assert_eq!(rs[63], 2, "s is right-aligned");
        assert!(rs[..31].iter().all(|&b| b == 0) && rs[32..63].iter().all(|&b| b == 0));
    }

    #[test]
    fn malformed_inputs_error_rather_than_panic() {
        assert!(p256_point_to_spki(&[0u8; 10]).is_err());
        assert!(p256_point_to_spki(&[0x03; 65]).is_err()); // compressed point, wrong tag
        assert!(der_ecdsa_to_fixed_rs(&[]).is_err());
        assert!(der_ecdsa_to_fixed_rs(&[0x30, 0x02, 0x02]).is_err()); // truncated INTEGER
        assert!(der_ecdsa_to_fixed_rs(&[0x30, 0x02, 0x99, 0x01]).is_err()); // not an INTEGER
    }

    /// The end-to-end Enclave path, on REAL hardware. Ignored by default (CI has no usable
    /// Enclave); run it on the signing Mac (`bug`) to validate S0:
    ///
    ///     cargo test enclave_generate_sign_verify -- --ignored
    ///
    /// It generates a throwaway Enclave key, signs, and verifies the r‖s signature against the
    /// exported SPKI with an INDEPENDENT verifier (p256) — proving generate + sign + both wire
    /// converters work against the actual Secure Enclave, then deletes the key.
    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "needs a real Secure Enclave; run on the signing Mac"]
    fn enclave_generate_sign_verify() {
        use p256::ecdsa::signature::Verifier;
        use p256::ecdsa::{Signature, VerifyingKey};
        use p256::pkcs8::DecodePublicKey;

        let backend = SecureEnclaveBackend::new("ikigai-secret-test");
        let name = "s0-selftest";
        let _ = backend.delete(name); // start clean

        let (alg, spki) = backend
            .generate_signing_key(name)
            .expect("enclave generate")
            .expect("enclave backend generates");
        assert_eq!(alg, ALG_ES256);

        let message = b"the Enclave really signs this";
        let signed = backend
            .sign(name, message)
            .expect("enclave sign")
            .expect("there is a key to sign with");
        assert_eq!(signed.algorithm, ALG_ES256);
        assert_eq!(
            signed.public_key_spki, spki,
            "sign reports the generated key"
        );

        // The whole point: a standard verifier accepts the Enclave's signature via our converters.
        let key = VerifyingKey::from_public_key_der(&spki).expect("spki parses");
        let sig = Signature::from_slice(&signed.signature).expect("r‖s parses");
        key.verify(message, &sig)
            .expect("the enclave signature verifies");
        // ikigai-sign refuses high-S (ledger #860), and the Enclave emits it about half the time:
        // every signature leaving `sign` must be the low-S form. Sign a few, so a missing
        // normalization cannot pass on a lucky draw (each draw is ~1/2).
        assert!(
            sig.normalize_s().is_none(),
            "the enclave signature is low-S"
        );
        for n in 0..16u8 {
            let more = backend
                .sign(name, &[n; 9])
                .expect("enclave sign")
                .expect("there is a key to sign with");
            let more = Signature::from_slice(&more.signature).expect("r‖s parses");
            assert!(
                more.normalize_s().is_none(),
                "enclave signature {n} is low-S"
            );
            key.verify(&[n; 9], &more).expect("and it verifies");
        }

        backend.delete(name).expect("cleanup");
    }

    #[test]
    fn a_secret_round_trips_through_the_file_backend() {
        let dir = tempfile::tempdir().unwrap();
        let backend = FileBackend::new(dir.path());
        assert!(backend.get("k").unwrap().is_none(), "absent before set");
        backend.set("k", b"hunter2").unwrap();
        assert_eq!(backend.get("k").unwrap().as_deref(), Some(&b"hunter2"[..]));
        backend.delete("k").unwrap();
        assert!(backend.get("k").unwrap().is_none(), "gone after delete");
        backend.delete("k").unwrap(); // delete of an absent secret is Ok
    }

    #[test]
    fn the_read_face_is_capability_gated() {
        let dir = tempfile::tempdir().unwrap();
        let backend = Arc::new(FileBackend::new(dir.path()));
        backend.set("api-key", b"sk-123").unwrap();
        let kernel = ikigai_core::Kernel::new(Arc::new(space(backend)));

        let req = || {
            Request::new(
                Verb::Source,
                ikigai_core::Iri::parse("urn:secret:api-key").unwrap(),
            )
        };
        // Without the read scope: denied.
        assert!(
            issue_as(
                &kernel,
                req(),
                &Capability::scoped(["urn:cap:secret:read:other"])
            )
            .is_err(),
            "a cap for another secret can't read this one"
        );
        // With the scope: the bytes come back.
        let repr = issue_as(
            &kernel,
            req(),
            &Capability::scoped(["urn:cap:secret:read:api-key"]),
        )
        .expect("granted read resolves");
        assert_eq!(repr.bytes, b"sk-123");
    }

    #[test]
    fn the_write_face_stores_replacing_and_is_capability_gated() {
        use ikigai_core::ArgRef;
        let dir = tempfile::tempdir().unwrap();
        let backend = Arc::new(FileBackend::new(dir.path()));
        // A pre-existing value, to prove the write REPLACES it (on macOS this is a fresh,
        // process-owned Keychain item — here, over the file backend, just the new bytes).
        backend.set("zoom-client-secret", b"old").unwrap();
        let kernel = ikigai_core::Kernel::new(Arc::new(space(backend.clone())));

        let req = |val: &str| {
            Request::new(
                Verb::Sink,
                ikigai_core::Iri::parse("urn:secret:zoom-client-secret").unwrap(),
            )
            .with_arg("content", ArgRef::Inline(val.as_bytes().to_vec()))
        };
        // A read cap (or a cap for another name) can't write — and nothing is stored.
        assert!(
            issue_as(
                &kernel,
                req("new"),
                &Capability::scoped(["urn:cap:secret:read:zoom-client-secret"])
            )
            .is_err(),
            "a read cap must not write"
        );
        assert_eq!(
            backend.get("zoom-client-secret").unwrap().as_deref(),
            Some(&b"old"[..]),
            "a denied write changes nothing"
        );
        // With the write scope: stored, replacing the old value.
        issue_as(
            &kernel,
            req("csec-xyz"),
            &Capability::scoped(["urn:cap:secret:write:zoom-client-secret"]),
        )
        .expect("granted write resolves");
        assert_eq!(
            backend.get("zoom-client-secret").unwrap().as_deref(),
            Some(&b"csec-xyz"[..])
        );
    }

    /// A presence gate that is never to be reached: a refused caller must not get as far as
    /// asking for presence.
    fn unreachable_gate() -> Arc<dyn PresenceGate> {
        Arc::new(|reason: &str| -> Result<()> { panic!("the presence gate was asked: {reason}") })
    }

    /// A presence gate that always finds someone at the machine.
    fn present() -> Arc<dyn PresenceGate> {
        Arc::new(|_: &str| Ok(()))
    }

    #[test]
    fn unlock_is_capability_gated_before_the_presence_gate() {
        // The cap check runs before the gate, so this is denied without asking it.
        let dir = tempfile::tempdir().unwrap();
        let kernel = ikigai_core::Kernel::new(Arc::new(space_with_gate(
            Arc::new(FileBackend::new(dir.path())),
            unreachable_gate(),
        )));
        let req = Request::new(
            Verb::Source,
            ikigai_core::Iri::parse("urn:secret:unlock").unwrap(),
        );
        let err = issue_as(&kernel, req, &Capability::scoped(Vec::<String>::new()))
            .expect_err("unlock without `urn:cap:secret:unlock` is denied");
        assert!(matches!(err, Error::Denied(_)), "typed: {err:?}");
    }

    #[test]
    fn delete_is_capability_gated_before_the_presence_gate() {
        // Every capability check runs before the gate, so each of these is denied without
        // asking it (the gate panics if asked), and the secret survives.
        let dir = tempfile::tempdir().unwrap();
        let backend = Arc::new(FileBackend::new(dir.path()));
        backend.set("api-key", b"sk-123").unwrap();
        let kernel = ikigai_core::Kernel::new(Arc::new(space_with_gate(
            backend.clone(),
            unreachable_gate(),
        )));
        let req = || {
            Request::new(
                Verb::Delete,
                ikigai_core::Iri::parse("urn:secret:api-key").unwrap(),
            )
        };
        for scopes in [
            vec![],
            vec!["urn:cap:secret:delete:other"],
            vec![
                "urn:cap:secret:read:api-key",
                "urn:cap:secret:write:api-key",
            ],
        ] {
            let err = issue_as(&kernel, req(), &Capability::scoped(scopes.clone()))
                .expect_err("delete without `urn:cap:secret:delete:api-key` is denied");
            assert!(
                matches!(err, Error::Denied(_)),
                "{scopes:?}: typed: {err:?}"
            );
        }
        assert_eq!(
            backend.get("api-key").unwrap().as_deref(),
            Some(&b"sk-123"[..]),
            "a refused delete deletes nothing"
        );
    }

    fn generate_req(key: &str) -> Request {
        Request::new(
            Verb::Source,
            ikigai_core::Iri::parse("urn:secret:generate").unwrap(),
        )
        .with_arg("into", ikigai_core::ArgRef::Inline(key.as_bytes().to_vec()))
    }

    // Keygen itself is cross-platform and gate-free — unit-test it directly, so the
    // "the pair matches" guarantee holds headless everywhere. The endpoint's path past its
    // presence gate is exercised below with the gate stubbed, on every platform.
    #[test]
    fn generate_age_produces_a_matching_hybrid_pair() {
        let (identity, recipient) = generate_age();
        // The exact age formats `ikigai-encrypt` consumes as `key=`/`to=`.
        assert!(
            identity.starts_with("AGE-SECRET-KEY-PQ-1"),
            "identity: {identity}"
        );
        assert!(recipient.starts_with("age1pq1"), "recipient: {recipient}");
        // The identity's public half IS the stored recipient (a real keypair).
        let ids = ikigai_encrypt::age::parse_identities(&identity).expect("valid age identity");
        assert_eq!(ids[0].to_public().to_string(), recipient);
        // Fresh randomness: a second keygen differs.
        let (other, _) = generate_age();
        assert_ne!(identity, other);
    }

    #[test]
    fn generate_ed25519_produces_a_matching_encoded_pair() {
        use ed25519_dalek::pkcs8::spki::DecodePublicKey;
        use ed25519_dalek::pkcs8::DecodePrivateKey;
        use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};

        let (pkcs8_pem, spki_pem) = generate_ed25519().expect("keygen succeeds");
        // Correct PEM armors, and the public encoding never carries private material.
        assert!(
            pkcs8_pem.contains("BEGIN PRIVATE KEY"),
            "private key is PKCS8-PEM"
        );
        assert!(
            spki_pem.contains("BEGIN PUBLIC KEY"),
            "public key is SPKI-PEM"
        );
        assert!(
            !spki_pem.contains("PRIVATE KEY"),
            "the public encoding must not leak private material"
        );
        // Both parse as Ed25519 keys…
        let signing = SigningKey::from_pkcs8_pem(&pkcs8_pem).expect("valid PKCS8 Ed25519 private");
        let verifying = VerifyingKey::from_public_key_pem(&spki_pem).expect("valid SPKI Ed25519");
        // …and the pair matches: a signature by the private key verifies under the public.
        let msg = b"portable code, signed";
        let sig = signing.sign(msg);
        verifying
            .verify(msg, &sig)
            .expect("private/public keypair matches");
    }

    #[test]
    fn generate_without_the_cap_is_denied_and_stores_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let backend = Arc::new(FileBackend::new(dir.path()));
        let kernel = ikigai_core::Kernel::new(Arc::new(space_with_gate(
            backend.clone(),
            unreachable_gate(),
        )));

        // No cap → denied. The cap check runs before keygen and the presence gate, so this
        // is denied WITHOUT asking the gate.
        let err = issue_as(
            &kernel,
            generate_req("nope"),
            &Capability::scoped(Vec::<String>::new()),
        )
        .expect_err("generate without `urn:cap:secret:generate` is denied");
        assert!(matches!(err, Error::Denied(_)), "typed: {err:?}");
        // Nothing was stored — neither the private key nor its `.pub`.
        assert!(
            backend.get("nope").unwrap().is_none(),
            "no private key stored"
        );
        assert!(
            backend.get("nope.pub").unwrap().is_none(),
            "no public key stored"
        );
    }

    #[test]
    fn a_stored_generated_key_round_trips_through_the_read_face() {
        // A generated key, stored exactly as the endpoint stores it, comes back through
        // the cap-gated read face as PKCS8-PEM — precisely what `ikigai-sign` reads via
        // `key=urn:secret:app-signer`. (Storing via the backend keeps this headless; the
        // endpoint's own store happens past the biometric gate, checked on Brian's Mac.)
        let dir = tempfile::tempdir().unwrap();
        let backend = Arc::new(FileBackend::new(dir.path()));
        let (pkcs8_pem, spki_pem) = generate_ed25519().expect("keygen succeeds");
        backend.set("app-signer", pkcs8_pem.as_bytes()).unwrap();
        backend.set("app-signer.pub", spki_pem.as_bytes()).unwrap();
        let kernel = ikigai_core::Kernel::new(Arc::new(space(backend.clone())));

        let repr = issue_as(
            &kernel,
            Request::new(
                Verb::Source,
                ikigai_core::Iri::parse("urn:secret:app-signer").unwrap(),
            ),
            &Capability::scoped(["urn:cap:secret:read:app-signer"]),
        )
        .expect("granted read resolves");
        let pkcs8 = std::str::from_utf8(&repr.bytes).unwrap();
        assert_eq!(pkcs8, pkcs8_pem, "read face returns the stored PKCS8-PEM");
        assert!(
            pkcs8.contains("BEGIN PRIVATE KEY"),
            "read face returns the PKCS8-PEM private key"
        );
    }

    // The full granted endpoint path — cap → presence gate (stubbed) → store both keys →
    // return the SPKI-PEM public key. On every platform: the gate is injected, so the real
    // Touch ID prompt is never reached.
    #[test]
    fn generate_endpoint_stores_the_pair_and_returns_the_public_key() {
        use ed25519_dalek::pkcs8::spki::DecodePublicKey;
        use ed25519_dalek::pkcs8::DecodePrivateKey;
        use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};

        let dir = tempfile::tempdir().unwrap();
        let backend = Arc::new(FileBackend::new(dir.path()));
        let kernel =
            ikigai_core::Kernel::new(Arc::new(space_with_gate(backend.clone(), present())));

        let repr = issue_as(
            &kernel,
            generate_req("signing-key"),
            &Capability::scoped([
                "urn:cap:secret:generate",
                "urn:cap:secret:write:signing-key",
                "urn:cap:secret:write:signing-key.pub",
            ]),
        )
        .expect("granted generate resolves");

        // Output is the SPKI-PEM public key — never the private key.
        let returned_pub = std::str::from_utf8(&repr.bytes).expect("PEM is UTF-8");
        assert!(
            returned_pub.contains("BEGIN PUBLIC KEY") && !returned_pub.contains("PRIVATE KEY"),
            "output is the public key only"
        );
        // Private → `<name>` (PKCS8), public → `<name>.pub` (SPKI); returned == stored .pub.
        let priv_pem =
            String::from_utf8(backend.get("signing-key").unwrap().expect("private stored"))
                .unwrap();
        let pub_pem = String::from_utf8(
            backend
                .get("signing-key.pub")
                .unwrap()
                .expect("public stored"),
        )
        .unwrap();
        assert_eq!(pub_pem, returned_pub, "returned pubkey == stored .pub");
        // The stored pair matches.
        let signing = SigningKey::from_pkcs8_pem(&priv_pem).expect("stored key is valid PKCS8");
        let verifying =
            VerifyingKey::from_public_key_pem(&pub_pem).expect("stored .pub is valid SPKI");
        let msg = b"portable code, signed";
        let sig = signing.sign(msg);
        verifying
            .verify(msg, &sig)
            .expect("stored private/public keypair matches");
    }

    // ---- the file store's name mapping (ledger #854, B1) ----

    /// The inverse of [`file_name`]: proof by construction that the mapping is injective.
    fn decode(file: &str) -> Vec<u8> {
        let bytes = file.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap();
                out.push(u8::from_str_radix(hex, 16).unwrap());
                i += 3;
            } else {
                out.push(bytes[i]);
                i += 1;
            }
        }
        out
    }

    #[test]
    fn the_file_name_mapping_is_reversible_lowercase_and_never_hidden() {
        let names = [
            "a",
            "A",
            "api-key",
            "API-KEY",
            "Api-Key",
            "team:db",
            "team_db",
            "team%3adb",
            "%",
            ".",
            "..",
            "...",
            ".hidden",
            "a.b.pub",
            "a/b",
            "../x",
            "шифр",
            "ключ",
            "e\u{301}",
            "\u{e9}",
            "sp ace",
            "x\0y",
        ];
        let mut seen = std::collections::HashMap::new();
        for name in names {
            let file = file_name(name).unwrap();
            assert_eq!(
                decode(&file),
                name.as_bytes(),
                "{name} → {file} decodes back"
            );
            assert!(
                file.bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'%')),
                "{name} → {file}: only lowercase-safe bytes"
            );
            assert!(
                !file.starts_with('.'),
                "{name} → {file}: never hidden, never . or .."
            );
            // Distinct names, distinct files, even folded: the outputs carry no uppercase, so
            // folding is the identity on them.
            if let Some(other) = seen.insert(file.to_lowercase(), name) {
                panic!("{name} and {other} share the file {file}");
            }
        }
        assert!(file_name("").is_err(), "an empty name names nothing");
    }

    #[test]
    fn names_of_the_safe_set_keep_the_file_name_earlier_versions_gave_them() {
        for name in [
            "cms-passkeys",
            "zotero-api-key",
            "brian.sign",
            "brian.enc.pub",
            "team_db",
            "k1",
        ] {
            assert_eq!(file_name(name).unwrap(), name);
        }
        assert_eq!(file_name("team:db").unwrap(), "team%3adb");
        assert_eq!(file_name("API-KEY").unwrap(), "%41%50%49-%4b%45%59");
    }

    // ---- the file store's modes (B2) ----

    #[test]
    fn modes_are_judged_owner_first_then_writable_then_readable() {
        use modes::{judge, Exposure};
        assert_eq!(judge(0o600, 501, 501), Exposure::Private);
        assert_eq!(judge(0o700, 501, 501), Exposure::Private);
        assert_eq!(judge(0o644, 501, 501), Exposure::Tighten);
        assert_eq!(judge(0o755, 501, 501), Exposure::Tighten);
        assert_eq!(judge(0o710, 501, 501), Exposure::Tighten);
        assert!(matches!(judge(0o620, 501, 501), Exposure::Refuse(w) if w.contains("writable")));
        assert!(matches!(judge(0o602, 501, 501), Exposure::Refuse(w) if w.contains("writable")));
        assert!(matches!(judge(0o777, 501, 501), Exposure::Refuse(_)));
        assert!(matches!(judge(0o600, 0, 501), Exposure::Refuse(w) if w.contains("uid 0")));
    }

    // ---- the store's location (ledger #203) ----

    #[test]
    fn the_store_is_in_the_data_home_or_refused_never_relative() {
        use std::ffi::OsString;
        let os = |s: &str| Some(OsString::from(s));
        assert_eq!(
            store_dir_from(None, os("/home/u")).unwrap(),
            PathBuf::from("/home/u/.ikigai/secrets")
        );
        assert_eq!(
            store_dir_from(os("/srv/keys"), os("/home/u")).unwrap(),
            PathBuf::from("/srv/keys"),
            "IKIGAI_SECRETS wins"
        );
        assert_eq!(
            store_dir_from(os(""), os("/home/u")).unwrap(),
            PathBuf::from("/home/u/.ikigai/secrets"),
            "an empty IKIGAI_SECRETS is unset"
        );
        for (secrets, home) in [
            (None, None),
            (None, os("")),
            (os(""), None),
            (None, os("rel")),
        ] {
            let why = store_dir_from(secrets.clone(), home.clone()).unwrap_err();
            assert!(
                why.contains("HOME") && why.contains("IKIGAI_SECRETS"),
                "{secrets:?}/{home:?}: names how to configure it: {why}"
            );
        }
        let why = store_dir_from(os("keys"), os("/home/u")).unwrap_err();
        assert!(
            why.contains("relative"),
            "a relative IKIGAI_SECRETS is refused: {why}"
        );
    }

    #[test]
    fn a_backend_with_no_store_refuses_every_operation() {
        let backend = FileBackend {
            dir: store_dir_from(None, None),
        };
        for result in [
            backend.get("k").map(|_| ()),
            backend.set("k", b"v"),
            backend.delete("k"),
            backend.exists("k").map(|_| ()),
            backend.replace("k", b"v"),
        ] {
            let err = result.expect_err("no store, no operation");
            assert!(err.to_string().contains("IKIGAI_SECRETS"), "{err}");
        }
    }

    // ---- replacing (B3) ----

    /// Sink over the Enclave refuses before deleting: `set` can never succeed there, so a
    /// delete-then-set would destroy the key. No Security call is made on this path.
    #[cfg(target_os = "macos")]
    #[test]
    fn replacing_an_enclave_key_from_bytes_is_refused_before_anything_is_deleted() {
        let backend = SecureEnclaveBackend::new("ikigai-secret-test-never-created");
        let err = backend
            .replace("k", b"v")
            .expect_err("an Enclave key is never replaced from bytes");
        assert!(err.to_string().contains("cannot be replaced"), "{err}");
    }

    /// A store whose `.pub` writes fail: the private half must not be left behind.
    struct PublicHalfFails(FileBackend);

    impl Backend for PublicHalfFails {
        fn get(&self, name: &str) -> Result<Option<Vec<u8>>> {
            self.0.get(name)
        }
        fn set(&self, name: &str, value: &[u8]) -> Result<()> {
            if name.ends_with(".pub") {
                return Err(Error::Endpoint("disk full".into()));
            }
            self.0.set(name, value)
        }
        fn delete(&self, name: &str) -> Result<()> {
            self.0.delete(name)
        }
    }

    #[test]
    fn generate_never_leaves_half_a_pair() {
        let dir = tempfile::tempdir().unwrap();
        let backend = Arc::new(PublicHalfFails(FileBackend::new(dir.path())));
        let kernel =
            ikigai_core::Kernel::new(Arc::new(space_with_gate(backend.clone(), present())));
        let err = issue_as(&kernel, generate_req("half"), &Capability::root())
            .expect_err("the public half cannot be written");
        assert!(err.to_string().contains("stored nothing"), "{err}");
        assert!(
            backend.get("half").unwrap().is_none(),
            "the private half was removed"
        );
        assert!(backend.get("half.pub").unwrap().is_none());
    }
}
