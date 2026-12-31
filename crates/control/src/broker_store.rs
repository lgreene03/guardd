//! The credential broker's own store, [`crate::paths::BROKER_STORE`], as
//! read: its shape, its parse and its checks. `guard` writes it (`guard
//! broker`); `guard-broker` reads it. Nothing here writes a file.
//!
//! R-008 lets only these two read or move the store and its key, each known
//! by the code directory hash `guardd`'s configuration names: `guard-broker`
//! at its own path, and `guard` as root outside every session. Every other
//! process is refused, root included (`policy::tamper::decide_store`).
//!
//! A real credential's own shape (a provider's account, scope and secret) is
//! not yet decided, so a credential here is kept as a label, its raw text, the
//! account that owns it and the scope it was moved in with: never a real
//! provider's format. The store keeps at most one credential per provider. An
//! entry written before owners and scopes were recorded still reads, with both
//! absent, and is served to nobody ([`Credential::move_in_for`]) until it is
//! added again.
//!
//! The file is sealed ([`seal`], [`open`]) with XChaCha20-Poly1305 under a
//! random key kept apart from it, [`crate::paths::BROKER_KEY`], so a copy of
//! Guard's folder alone, a backup of it or a diagnostic bundle, yields no
//! secret. On the running Mac, what keeps root and every session from both
//! files is R-008's refusal.

use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305, XNonce};
use policy::broker::{Provider, Scope};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::trust::acl_or_refuse;

/// The store's format: 2 records each owner's GeneratedUID beside its user
/// ID. A store of [`VERSION_WITHOUT_GUID`] records none, and is still read.
pub const VERSION: u32 = 2;
/// The format from before owners' GeneratedUIDs were recorded.
pub const VERSION_WITHOUT_GUID: u32 = 1;
/// A store larger than this is refused unread, as the guards file is
/// (`control::guardfile::MAX_BYTES`).
pub const MAX_BYTES: u64 = 1 << 20;
/// The most credentials the store keeps, so a decision never walks an
/// unbounded list (`control::guardfile::MAX_EXCEPTIONS`'s own bound).
pub const MAX_CREDENTIALS: usize = 1000;
/// The longest a label may be: generous for any name a developer would
/// actually choose, far short of this store's own overall byte cap so
/// one label alone could never approach it.
pub const MAX_LABEL_BYTES: usize = 256;
/// The longest a secret may be: well above a real cloud provider's own
/// service-account key (about 2.3 KB), yet small enough that even a secret
/// built entirely of control characters, JSON's own worst case at six bytes
/// each once escaped, could never by itself approach this store's own overall
/// byte cap (`MAX_BYTES`): the actual bound such a credential would
/// otherwise defeat (a 200,000-byte secret of control characters would write a
/// 1.2 MB file nothing could read again). A real terminal's own canonical-mode
/// line limit (macOS's `MAX_CANON`, 1023 bytes) means this cap is effectively
/// never reached by a secret actually typed or pasted at one: a piped file
/// (`guard`'s own `read_secret_to_eof`) is the only way to reach anywhere near
/// it, which is also this store's own documented way to enter anything longer
/// than one short, typed line.
pub const MAX_SECRET_BYTES: usize = 64 * 1024;

/// One credential: its label and text, the user ID of the account that
/// moved it in and that account's GeneratedUID, and the scope it was moved
/// in with (`policy::broker`'s `move_in`). All but the first two are absent
/// only in an entry kept from before they were recorded, and are then left
/// out of the JSON too, so such an entry is written back in exactly the
/// shape an older `guard` reads.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub label: String,
    pub secret: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_guid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub move_in: Option<Scope>,
}

/// The account a credential is added for: its user ID, and its GeneratedUID
/// where that is recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owner {
    pub uid: u32,
    pub guid: Option<String>,
}

impl From<u32> for Owner {
    fn from(uid: u32) -> Owner {
        Owner { uid, guid: None }
    }
}

impl Credential {
    /// The provider this credential is for, from its move-in scope's own
    /// tag; none for an entry with no scope recorded.
    pub fn provider(&self) -> Option<Provider> {
        self.move_in.as_ref().map(Scope::provider)
    }

    /// The move-in scope to decide a request from `euid` against: only
    /// when this credential records both an owner and a scope, and the
    /// owner is `euid`. An entry missing either is served to nobody.
    pub fn move_in_for(&self, euid: u32) -> Option<&Scope> {
        match (self.owner_uid, &self.move_in) {
            (Some(owner), Some(scope)) if owner == euid => Some(scope),
            _ => None,
        }
    }

    /// Whether `guid`, the GeneratedUID the user database gives the owner's
    /// user ID now, is the one recorded: always, for an entry from before
    /// GeneratedUIDs were recorded, and never where one is recorded but
    /// none can be read now.
    pub fn same_owner(&self, guid: Option<&str>) -> bool {
        self.owner_guid.as_deref().is_none_or(|recorded| guid == Some(recorded))
    }
}

/// The prefix the user database gives a user ID with no GeneratedUID of its
/// own: `membership.h`'s `mbr_uid_to_uuid` makes one up from the user ID.
const SYNTHESIZED_GUID: &str = "FFFFEEEE-DDDD-CCCC-BBBB-AAAA";

/// What a read of a user ID's GeneratedUID from the user database gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Generated {
    /// The GeneratedUID the user database gives it.
    Read(String),
    /// None of its own: the answer was one made up from the user ID.
    NoneOfItsOwn,
    /// The read failed, and why.
    Failed(String),
}

impl Generated {
    /// The GeneratedUID where one was read, and none for either other
    /// answer.
    pub fn read(self) -> Option<String> {
        match self {
            Generated::Read(guid) => Some(guid),
            Generated::NoneOfItsOwn | Generated::Failed(_) => None,
        }
    }
}

/// The GeneratedUID the user database gives user ID `uid`, never one made up
/// for a user ID with no record of its own.
#[cfg(target_os = "macos")]
pub fn generated_uid(uid: u32) -> Generated {
    unsafe extern "C" {
        fn mbr_uid_to_uuid(uid: libc::uid_t, uu: *mut u8) -> libc::c_int;
    }
    let mut uu = [0u8; 16];
    // SAFETY: `uu` is writable for the 16 bytes a `uuid_t` is.
    let rc = unsafe { mbr_uid_to_uuid(uid, uu.as_mut_ptr()) };
    if rc != 0 {
        return Generated::Failed(format!("user ID {uid}'s GeneratedUID cannot be read from the user database: {}", std::io::Error::from_raw_os_error(rc)));
    }
    guid_of(uu)
}

/// Off macOS there is no user database GeneratedUID to read.
#[cfg(not(target_os = "macos"))]
pub fn generated_uid(uid: u32) -> Generated {
    Generated::Failed(format!("user ID {uid}'s GeneratedUID cannot be read off macOS"))
}

/// `uu` as the user database writes a GeneratedUID, or none of its own where
/// it is one made up from a user ID.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn guid_of(uu: [u8; 16]) -> Generated {
    let hex: String = uu.iter().map(|b| format!("{b:02X}")).collect();
    let text = format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..]);
    match text.starts_with(SYNTHESIZED_GUID) {
        true => Generated::NoneOfItsOwn,
        false => Generated::Read(text),
    }
}

/// Whether `s` is written as the user database writes a GeneratedUID.
fn is_guid(s: &str) -> bool {
    s.len() == 36
        && s.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_digit() || ('A'..='F').contains(&c),
        })
}

/// A hand-rolled `Debug` that never prints the secret: the derived one prints
/// it in full, and so would a failed `assert_eq!` in any test (`assert_eq!`
/// prints both sides with `Debug` on failure). Matches the pattern
/// `crates/broker-wire`'s own `Issued`/`Answer` types already use for
/// exactly this reason.
impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credential")
            .field("label", &self.label)
            .field("secret", &"[redacted]")
            .field("owner_uid", &self.owner_uid)
            .field("owner_guid", &self.owner_guid)
            .field("move_in", &self.move_in)
            .finish()
    }
}

/// A character a label may never contain, mirroring
/// `crates/broker-wire/src/socket.rs`'s own `is_forbidden_char` exactly,
/// byte for byte: every control character, plus the wider Unicode
/// forging and invisible-character set that module's own doc comment
/// explains one range at a time (bidi controls, zero-width and other
/// invisible characters, confusable fillers, the Unicode tag block, and
/// the line and paragraph separators). A label reaches a future `guard
/// broker list`, and, once uninstall hands credentials back, a receipt
/// and `/Library/Logs`: the same kind of boundary that module already
/// guards, so the same set is used here rather than a narrower one of
/// this file's own invention (a label with an embedded newline could forge a
/// second, fake `broker: ...` line in that same receipt once uninstall writes
/// real output).
fn is_forbidden_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}'
                | '\u{061c}'
                | '\u{115f}'..='\u{1160}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206f}'
                | '\u{3164}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

fn has_forbidden_char(s: &str) -> bool {
    s.chars().any(is_forbidden_char)
}

/// Checks shared by [`Store::add`] and [`parse`], so the two can never
/// disagree about what a credential may be: neither field may be empty, a
/// label may not carry a forbidden character ([`is_forbidden_char`]),
/// neither field may be longer than its own bound above, chosen so
/// one credential alone can never approach this store's own overall
/// byte cap, and root may not be an owner. The forbidden-character check
/// runs before the label is ever echoed in a later message here, so
/// nothing this function itself says can carry one back out.
fn validate_credential(c: &Credential) -> Result<(), String> {
    let (label, secret) = (&c.label, &c.secret);
    if label.is_empty() {
        return Err("a credential's label may not be empty".to_owned());
    }
    if secret.is_empty() {
        return Err("a credential's secret may not be empty".to_owned());
    }
    if has_forbidden_char(label) {
        return Err("a credential's label contains a character that is refused: a control character, or a Unicode character that can forge or hide text".to_owned());
    }
    if label.len() > MAX_LABEL_BYTES {
        return Err(format!("a credential's label is longer than {MAX_LABEL_BYTES} bytes"));
    }
    if secret.len() > MAX_SECRET_BYTES {
        return Err(format!("{label}'s secret is longer than {MAX_SECRET_BYTES} bytes"));
    }
    if c.owner_uid == Some(0) {
        return Err(format!("{label}'s owner may not be root (user ID 0)"));
    }
    match &c.owner_guid {
        Some(_) if c.owner_uid.is_none() => Err(format!("{label} records an owner's GeneratedUID but no user ID")),
        Some(guid) if !is_guid(guid) || guid.starts_with(SYNTHESIZED_GUID) => Err(format!("{label}'s owner's GeneratedUID is not one the user database gives")),
        _ => Ok(()),
    }
}

/// A provider as a scope's own JSON tag names it.
fn provider_name(p: Provider) -> &'static str {
    match p {
        Provider::Aws => "aws",
        Provider::GitHub => "github",
        Provider::Ssh => "ssh",
    }
}

/// The store, as the file holds it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Store {
    pub version: u32,
    #[serde(default)]
    pub credentials: Vec<Credential>,
}

impl Default for Store {
    fn default() -> Self {
        Store { version: VERSION, credentials: Vec::new() }
    }
}

impl Store {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// Add a credential named `label`, owned by `owner` and moved in with
    /// `move_in`, refusing an empty or malformed label or secret, a root
    /// owner ([`validate_credential`]), a label already in the store, a
    /// second credential for `move_in`'s provider, or the store already at
    /// its bound. A store of an older format is written in this one after.
    pub fn add(&mut self, label: &str, secret: &str, owner: impl Into<Owner>, move_in: Scope) -> Result<(), String> {
        let provider = move_in.provider();
        let owner = owner.into();
        let c = Credential { label: label.to_owned(), secret: secret.to_owned(), owner_uid: Some(owner.uid), owner_guid: owner.guid, move_in: Some(move_in) };
        validate_credential(&c)?;
        if self.credentials.iter().any(|c| c.label == label) {
            return Err(format!("{label} is already in the store; remove it first"));
        }
        if let Some(other) = self.credentials.iter().find(|o| o.provider() == Some(provider)) {
            return Err(format!("{} is already the store's one {} credential; remove it first", other.label, provider_name(provider)));
        }
        if self.credentials.len() >= MAX_CREDENTIALS {
            return Err(format!("{MAX_CREDENTIALS} credentials are already in the store"));
        }
        self.credentials.push(c);
        self.version = VERSION;
        Ok(())
    }

    /// Remove and return the credential named `label`.
    pub fn remove(&mut self, label: &str) -> Result<Credential, String> {
        let i = self.credentials.iter().position(|c| c.label == label).ok_or_else(|| format!("no credential named {label} is in the store"))?;
        Ok(self.credentials.remove(i))
    }
}

/// Why `serde_json::from_str::<Store>` refused `text`, in fixed words of
/// this module's own choosing rather than serde's own: a type mismatch
/// (`Category::Data`) embeds the actual rejected value verbatim in its
/// own message (a corrupted store would echo a stored secret straight back out
/// of this function), which must never happen once this reaches stderr
/// or, through the uninstall receipt, `/Library/Logs`. Mirrors
/// `crates/broker-wire`'s own `classify`, the same two-way split.
fn why_not_a_store(e: &serde_json::Error) -> &'static str {
    match e.classify() {
        serde_json::error::Category::Data => "it is valid JSON, but not a broker store's own shape",
        _ => "it is not valid JSON",
    }
}

/// Parse and check a store's text.
pub fn parse(text: &str) -> Result<Store, String> {
    let s: Store = serde_json::from_str(text).map_err(|e| format!("not a broker store: {}", why_not_a_store(&e)))?;
    if s.version != VERSION && s.version != VERSION_WITHOUT_GUID {
        return Err(format!("version {} is neither {VERSION} nor {VERSION_WITHOUT_GUID}", s.version));
    }
    if s.version == VERSION_WITHOUT_GUID && s.credentials.iter().any(|c| c.owner_guid.is_some()) {
        return Err(format!("a store of version {VERSION_WITHOUT_GUID} records no owner's GeneratedUID"));
    }
    if s.credentials.len() > MAX_CREDENTIALS {
        return Err(format!("{} credentials, more than {MAX_CREDENTIALS}", s.credentials.len()));
    }
    let mut seen = std::collections::HashSet::new();
    let mut providers = std::collections::HashMap::new();
    for c in &s.credentials {
        validate_credential(c)?;
        if !seen.insert(c.label.as_str()) {
            return Err(format!("{} is in the store twice", c.label));
        }
        if let Some(p) = c.provider()
            && let Some(other) = providers.insert(p, c.label.as_str())
        {
            return Err(format!("{other} and {} are both {} credentials; the store keeps one per provider", c.label, provider_name(p)));
        }
    }
    Ok(s)
}

/// The key's length: 256 bits.
pub const KEY_BYTES: usize = 32;
const MAGIC: [u8; 8] = *b"GUARDBRK";
const SEAL_VERSION: u8 = 1;
const KEY_ID_BYTES: usize = 8;
const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;
/// A sealed store's header, which is also the seal's associated data, so
/// that every byte of it is bound to the seal: [`MAGIC`] (bytes 0 to 7),
/// [`SEAL_VERSION`] (byte 8), the key's id, the first 8 bytes of its
/// SHA-256 (bytes 9 to 16), and the nonce, 24 random bytes (bytes 17 to
/// 40). The store's JSON follows, encrypted, then the 16-byte tag.
pub const HEADER_BYTES: usize = MAGIC.len() + 1 + KEY_ID_BYTES + NONCE_BYTES;
/// The longest sealed store read: [`MAX_BYTES`] of JSON, sealed.
pub const MAX_SEALED_BYTES: u64 = MAX_BYTES + (HEADER_BYTES + TAG_BYTES) as u64;
const NOT_SEALED: &str = "the broker store is not sealed";

/// The key the store is sealed with. Its bytes never reach a `Debug`, an
/// error or a log line.
pub struct StoreKey([u8; KEY_BYTES]);

impl StoreKey {
    /// A new key, from the system's random source.
    pub fn generate() -> Result<StoreKey, String> {
        random().map(StoreKey)
    }

    /// A key as its file holds it, refused unless exactly [`KEY_BYTES`] long.
    pub fn from_bytes(bytes: &[u8]) -> Result<StoreKey, String> {
        bytes.try_into().map(StoreKey).map_err(|_| format!("the broker key is not {KEY_BYTES} bytes long"))
    }

    /// The bytes to write to the key's file.
    pub fn as_bytes(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }

    fn id(&self) -> [u8; KEY_ID_BYTES] {
        let mut id = [0; KEY_ID_BYTES];
        id.copy_from_slice(&Sha256::digest(self.0)[..KEY_ID_BYTES]);
        id
    }

    fn cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(&self.0.into())
    }
}

impl std::fmt::Debug for StoreKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoreKey([redacted])")
    }
}

/// `N` bytes from the system's random source; `N` is at most 256,
/// getentropy's own bound.
fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut buf = [0u8; N];
    // SAFETY: `buf` is writable for the `N` bytes given.
    if unsafe { libc::getentropy(buf.as_mut_ptr().cast(), N) } != 0 {
        return Err(format!("the system gave no random bytes: {}", std::io::Error::last_os_error()));
    }
    Ok(buf)
}

/// Whether `bytes` begin as a sealed store does.
pub fn is_sealed(bytes: &[u8]) -> bool {
    bytes.starts_with(&MAGIC)
}

/// `json` sealed under `key` with a fresh random nonce, as the file holds it.
pub fn seal(json: &str, key: &StoreKey) -> Result<Vec<u8>, String> {
    let nonce: [u8; NONCE_BYTES] = random()?;
    let mut out = Vec::with_capacity(HEADER_BYTES + json.len() + TAG_BYTES);
    out.extend_from_slice(&MAGIC);
    out.push(SEAL_VERSION);
    out.extend_from_slice(&key.id());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(json.as_bytes());
    let (header, body) = out.split_at_mut(HEADER_BYTES);
    let tag = key
        .cipher()
        .encrypt_inout_detached(&XNonce::from(nonce), header, body.into())
        .map_err(|_| "the broker store could not be sealed".to_owned())?;
    out.extend_from_slice(&tag);
    Ok(out)
}

/// The JSON `sealed` holds, only if `key` sealed it and not a byte has
/// changed since. Every refusal is in fixed words.
pub fn open(sealed: &[u8], key: &StoreKey) -> Result<String, String> {
    if !is_sealed(sealed) {
        return Err(NOT_SEALED.to_owned());
    }
    if sealed.len() < HEADER_BYTES + TAG_BYTES {
        return Err("the broker store is too short to be sealed".to_owned());
    }
    let (header, rest) = sealed.split_at(HEADER_BYTES);
    let version = header[MAGIC.len()];
    if version != SEAL_VERSION {
        return Err(format!("the broker store is sealed in format {version}, which this Guard does not read"));
    }
    let (id, nonce) = header[MAGIC.len() + 1..].split_at(KEY_ID_BYTES);
    if id != key.id().as_slice() {
        return Err("the broker store was sealed with another key".to_owned());
    }
    let (body, tag) = rest.split_at(rest.len() - TAG_BYTES);
    let damaged = || "the broker store's seal does not hold: it was changed or damaged since it was sealed".to_owned();
    let nonce = XNonce::try_from(nonce).map_err(|_| damaged())?;
    let tag = Tag::try_from(tag).map_err(|_| damaged())?;
    let mut plain = body.to_vec();
    key.cipher().decrypt_inout_detached(&nonce, header, plain.as_mut_slice().into(), &tag).map_err(|_| damaged())?;
    String::from_utf8(plain).map_err(|_| "the broker store's sealed text is not UTF-8".to_owned())
}

/// The store sealed in `bytes`, opened with `key`, the key file's own (none
/// when there is no key file). A store not sealed is refused.
pub fn open_store(bytes: &[u8], key: Option<&StoreKey>) -> Result<Store, String> {
    if !is_sealed(bytes) {
        return Err(NOT_SEALED.to_owned());
    }
    let key = key.ok_or("the broker store is sealed, but its key is missing")?;
    parse(&open(bytes, key)?)
}

fn absent(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// What is wrong with the key file at `path`, owned and moded as `file`,
/// with an access control list or not, in a folder with one or not, and the
/// commands that put it right; none if it may be used. Only root's, at mode
/// 600 exactly, with no list on it or its folder: stricter than
/// `trust::trusted`, which lets others read a file of root's, since a key
/// anyone else can read opens the store, and one anyone else can replace
/// seals the next.
pub fn key_refusal(path: &Path, file: crate::trust::Owner, acl: bool, folder_acl: bool) -> Option<String> {
    let (p, mode) = (path.display(), file.mode & 0o7777);
    let mut wrong = Vec::new();
    let mut fix = Vec::new();
    if file.uid != 0 {
        wrong.push(format!("it is owned by user ID {}, not root", file.uid));
        fix.push(format!("`sudo chown root:wheel {p}`"));
    }
    if mode != 0o600 {
        wrong.push(format!("its mode is {mode:o}, not 600"));
        fix.push(format!("`sudo chmod 600 {p}`"));
    }
    if acl {
        wrong.push("it has an access control list".to_owned());
        fix.push(format!("`sudo chmod -N {p}`"));
    }
    if folder_acl {
        wrong.push("its folder has an access control list".to_owned());
        fix.push(format!("`sudo chmod -N {}`", path.parent().unwrap_or(path).display()));
    }
    if wrong.is_empty() {
        return None;
    }
    Some(format!(
        "{}. The key must be root's, at mode 600 exactly, with no access control list on it or its folder. To put it right, run {}",
        wrong.join(", and "),
        fix.join(", then ")
    ))
}

/// Whether the real folder holding `path`, as `trust` judges it, has an
/// access control list ([`crate::trust::acl_or_refuse`]), a folder or list
/// that cannot be read refused with `refused`.
pub fn folder_has_acl(path: &Path, refused: impl Fn(String) -> String) -> Result<bool, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let named = path.parent().ok_or_else(|| refused("the key has no folder".to_owned()))?;
    let failed = |e: String| refused(format!("its folder {}: {e}", named.display()));
    let dir = fs::canonicalize(named).map_err(|e| failed(e.to_string()))?;
    let d = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
        .map_err(|e| failed(e.to_string()))?;
    acl_or_refuse(&d, failed)
}

/// The key at `path`, or none only when nothing is there at all. One that
/// is there but cannot be used is refused, never replaced: not root's, not
/// mode 600 exactly, or with an access control list on it or its folder,
/// or one that cannot be read ([`key_refusal`], which says how to put it
/// right), a link, in a folder others can write
/// ([`crate::trust::open_trusted`]), unreadable, or not [`KEY_BYTES`] long.
pub fn read_key_at(path: &Path) -> Result<Option<StoreKey>, String> {
    read_key_owned(path, MetadataExt::uid)
}

/// [`read_key_at`], each file's owner as `uid_of` says: apart so that a host
/// test, whose files are never root's, can reach the checks after the
/// owner's.
fn read_key_owned(path: &Path, uid_of: impl Fn(&fs::Metadata) -> u32) -> Result<Option<StoreKey>, String> {
    let refused = |e: String| format!("the broker key {} cannot be used: {e}", path.display());
    let named = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(refused(e.to_string())),
        Ok(m) => m,
    };
    // Judged before trust's own, more general refusal of the file, so that
    // what is wrong with it is said with how to put it right: by the file
    // opened, or by its name where it cannot be opened.
    let (file, folders) = match crate::trust::open_regular(path) {
        Ok(opened) => opened,
        Err(e) => {
            return Err(refused(match named.is_file() {
                true => key_refusal(path, crate::trust::Owner { uid: uid_of(&named), mode: named.mode() }, false, false).unwrap_or(e),
                false => e,
            }));
        }
    };
    let m = file.metadata().map_err(|e| refused(e.to_string()))?;
    let owner = crate::trust::Owner { uid: uid_of(&m), mode: m.mode() };
    let (acl, folder_acl) = (acl_or_refuse(&file, refused)?, folder_has_acl(path, refused)?);
    if let Some(why) = key_refusal(path, owner, acl, folder_acl) {
        return Err(refused(why));
    }
    crate::trust::trusted(owner, &folders).map_err(refused)?;
    let mut bytes = Vec::with_capacity(KEY_BYTES + 1);
    file.take(KEY_BYTES as u64 + 1).read_to_end(&mut bytes).map_err(|e| refused(e.to_string()))?;
    StoreKey::from_bytes(&bytes).map(Some).map_err(refused)
}

/// The store's bytes at `path`, or none if there is none yet, read only if
/// only root can have written it.
pub fn read_store_bytes_at(path: &Path) -> Result<Option<Vec<u8>>, String> {
    if absent(path) {
        return Ok(None);
    }
    let untrusted = |e: String| format!("the broker store {} cannot be trusted: {e}", path.display());
    let file = crate::trust::open_trusted(path).map_err(untrusted)?;
    let mut bytes = Vec::new();
    file.take(MAX_SEALED_BYTES + 1).read_to_end(&mut bytes).map_err(|e| untrusted(e.to_string()))?;
    if bytes.len() as u64 > MAX_SEALED_BYTES {
        return Err(format!("the broker store {} is more than {MAX_SEALED_BYTES} bytes", path.display()));
    }
    Ok(Some(bytes))
}

/// Read the sealed store at `path` with the key at `key`, or an empty store
/// if there is none yet. A key that cannot be used fails every read, store
/// or none. A store from before stores were sealed is refused here.
pub fn read_store_at(path: &Path, key: &Path) -> Result<Store, String> {
    let key = read_key_at(key)?;
    match read_store_bytes_at(path)? {
        None => Ok(Store::default()),
        Some(bytes) => open_store(&bytes, key.as_ref()),
    }
}

#[cfg(test)]
mod tests {
    use policy::broker::{AwsScope, GitHubScope, SshScope};

    use super::*;

    const OWNER: u32 = 501;

    fn aws() -> Scope {
        Scope::Aws(AwsScope { role: "decoy-role".into(), session_policy: None })
    }

    fn github() -> Scope {
        Scope::GitHub(GitHubScope { repositories: vec!["acme/widgets".into()], permissions: vec!["contents:read".into()] })
    }

    fn ssh() -> Scope {
        Scope::Ssh(SshScope { principals: vec!["deploy".into()] })
    }

    fn legacy(label: &str, secret: &str) -> Credential {
        Credential { label: label.into(), secret: secret.into(), owner_uid: None, owner_guid: None, move_in: None }
    }

    #[test]
    fn a_credential_is_added_once_and_never_twice() {
        let mut s = Store::default();
        s.add("aws-prod", "secret one", OWNER, aws()).unwrap();
        assert_eq!(s.credentials, vec![Credential { label: "aws-prod".into(), secret: "secret one".into(), owner_uid: Some(OWNER), owner_guid: None, move_in: Some(aws()) }]);
        let e = s.add("aws-prod", "different", OWNER, ssh()).unwrap_err();
        assert!(e.contains("already in the store"), "{e}");
        // An empty label is refused outright.
        assert!(Store::default().add("", "x", OWNER, aws()).is_err());
    }

    /// One credential per provider keeps `add` far below this bound, so
    /// it is filled with entries that record no scope, which still read.
    #[test]
    fn the_store_never_grows_past_its_bound() {
        let mut s = Store { version: VERSION, credentials: (0..MAX_CREDENTIALS).map(|i| legacy(&format!("c{i}"), "x")).collect() };
        let e = s.add("one-too-many", "x", OWNER, aws()).unwrap_err();
        assert!(e.contains(&MAX_CREDENTIALS.to_string()), "{e}");
    }

    #[test]
    fn removing_gives_back_the_exact_credential_and_only_once() {
        let mut s = Store::default();
        s.add("git-decoy", "token", OWNER, github()).unwrap();
        s.add("ssh-decoy", "key material", OWNER, ssh()).unwrap();
        let removed = s.remove("git-decoy").unwrap();
        assert_eq!(removed, Credential { label: "git-decoy".into(), secret: "token".into(), owner_uid: Some(OWNER), owner_guid: None, move_in: Some(github()) });
        assert_eq!(s.credentials.iter().map(|c| c.label.as_str()).collect::<Vec<_>>(), ["ssh-decoy"]);
        let e = s.remove("git-decoy").unwrap_err();
        assert!(e.contains("no credential named git-decoy"), "{e}");
    }

    #[test]
    fn a_new_entry_has_a_fixed_json_shape_that_round_trips() {
        let mut s = Store::default();
        s.add("aws-prod", "x", Owner { uid: OWNER, guid: Some(GUID.into()) }, aws()).unwrap();
        let json = s.to_json();
        let want = r#"{"version":2,"credentials":[{"label":"aws-prod","secret":"x","owner_uid":501,"owner_guid":"0A1B2C3D-4E5F-4061-8728-394A5B6C7D8E","move_in":{"provider":"aws","role":"decoy-role","session_policy":null}}]}"#;
        assert_eq!(json, want);
        assert_eq!(parse(&json).unwrap(), s);
    }

    const GUID: &str = "0A1B2C3D-4E5F-4061-8728-394A5B6C7D8E";

    /// A store of the format before GeneratedUIDs
    /// were recorded still opens and serves its owner as before; adding to
    /// it writes it in the new format, the old entries as they were; one of
    /// the old format that records a GeneratedUID is refused.
    #[test]
    fn a_store_from_before_generated_uids_still_opens_and_works() {
        let old = r#"{"version":1,"credentials":[{"label":"aws-prod","secret":"DECOY-SECRET","owner_uid":501,"move_in":{"provider":"aws","role":"decoy-role","session_policy":null}}]}"#;
        let mut s = parse(old).unwrap();
        assert_eq!((s.version, s.credentials[0].owner_guid.as_deref()), (VERSION_WITHOUT_GUID, None));
        assert_eq!(s.to_json(), old, "written back as it was");
        let c = &s.credentials[0];
        assert_eq!(c.move_in_for(OWNER), Some(&aws()));
        assert!(c.same_owner(None) && c.same_owner(Some(GUID)), "no GeneratedUID recorded, so the user ID alone, as before");
        s.add("gh", "DECOY-SECRET-TWO", Owner { uid: OWNER, guid: Some(GUID.into()) }, github()).unwrap();
        let back = parse(&s.to_json()).unwrap();
        assert_eq!(back.version, VERSION);
        assert_eq!(back.credentials[0], parse(old).unwrap().credentials[0], "the old entry as it was");
        assert_eq!(back.credentials[1].owner_guid.as_deref(), Some(GUID));
        let mixed = old.replace(r#""owner_uid":501,"#, &format!(r#""owner_uid":501,"owner_guid":"{GUID}","#));
        assert!(parse(&mixed).unwrap_err().contains("records no owner's GeneratedUID"));
        assert!(parse(&mixed.replacen(r#""version":1"#, r#""version":2"#, 1)).is_ok());
    }

    /// A credential that records its owner's GeneratedUID is that
    /// owner's only while the user database gives the owner's user ID that
    /// same GeneratedUID; a GeneratedUID that is malformed, made up, or
    /// recorded with no user ID is refused.
    #[test]
    fn a_recorded_generated_uid_must_match_and_be_one_the_user_database_gives() {
        let mut s = Store::default();
        s.add("aws-prod", "x", Owner { uid: OWNER, guid: Some(GUID.into()) }, aws()).unwrap();
        let c = &s.credentials[0];
        assert!(c.same_owner(Some(GUID)));
        assert!(!c.same_owner(Some("0A1B2C3D-4E5F-4061-8728-394A5B6C7D8F")), "the user ID given to another account");
        assert!(!c.same_owner(None), "none can be read now");
        for bad in ["0a1b2c3d-4e5f-4061-8728-394a5b6c7d8e", "0A1B2C3D4E5F40618728394A5B6C7D8E", "FFFFEEEE-DDDD-CCCC-BBBB-AAAA000001F5", "x"] {
            let e = Store::default().add("aws-prod", "x", Owner { uid: OWNER, guid: Some(bad.into()) }, aws()).unwrap_err();
            assert!(e.contains("is not one the user database gives"), "{bad}: {e}");
        }
        let no_uid = r#"{"version":2,"credentials":[{"label":"a","secret":"x","owner_guid":"0A1B2C3D-4E5F-4061-8728-394A5B6C7D8E"}]}"#;
        assert!(parse(no_uid).unwrap_err().contains("but no user ID"));
        assert_eq!(guid_of([0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f, 0x40, 0x61, 0x87, 0x28, 0x39, 0x4a, 0x5b, 0x6c, 0x7d, 0x8e]), Generated::Read(GUID.to_owned()));
        let made_up = [0xff, 0xff, 0xee, 0xee, 0xdd, 0xdd, 0xcc, 0xcc, 0xbb, 0xbb, 0xaa, 0xaa, 0, 0, 1, 0xf5];
        assert_eq!(guid_of(made_up), Generated::NoneOfItsOwn);
    }

    /// R-1: a read gives one of three answers, and only the first names a
    /// GeneratedUID.
    #[test]
    fn a_generated_uid_read_is_one_of_three_answers() {
        assert_eq!(Generated::Read(GUID.into()).read(), Some(GUID.to_owned()));
        assert_eq!(Generated::NoneOfItsOwn.read(), None);
        assert_eq!(Generated::Failed("timed out".into()).read(), None);
    }

    /// On macOS the GeneratedUID is read from the user database, as
    /// `dscl` reads it, and a user ID with no account gets none.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_generated_uid_is_the_user_databases_own() {
        // SAFETY: getuid has no preconditions.
        let me = unsafe { libc::getuid() };
        let name = std::process::Command::new("/usr/bin/id").arg("-un").output().unwrap();
        let name = String::from_utf8(name.stdout).unwrap();
        let dscl = std::process::Command::new("/usr/bin/dscl").args([".", "-read", &format!("/Users/{}", name.trim()), "GeneratedUID"]).output().unwrap();
        let dscl = String::from_utf8(dscl.stdout).unwrap();
        let Generated::Read(guid) = generated_uid(me) else { panic!("this account's GeneratedUID was not read") };
        assert_eq!(dscl.trim(), format!("GeneratedUID: {guid}"));
        assert!(is_guid(&guid));
        assert_eq!(generated_uid(4_000_000), Generated::NoneOfItsOwn);
    }

    #[test]
    fn a_second_credential_for_one_provider_is_refused_at_add_and_in_a_file() {
        let mut s = Store::default();
        s.add("aws-prod", "DECOY-SECRET-ONE", OWNER, aws()).unwrap();
        let other_role = Scope::Aws(AwsScope { role: "another-role".into(), session_policy: None });
        let e = s.add("aws-other", "DECOY-SECRET-TWO", OWNER + 1, other_role).unwrap_err();
        assert!(e.contains("aws-prod") && e.contains("aws "), "{e}");
        assert!(!e.contains("DECOY-SECRET"), "{e}");
        assert_eq!(s.credentials.len(), 1, "nothing was added");
        s.add("gh", "x", OWNER, github()).unwrap();
        s.add("ssh", "x", OWNER, ssh()).unwrap();
        // Entries that record no scope name no provider, so never clash.
        s.credentials.push(legacy("old-one", "x"));
        s.credentials.push(legacy("old-two", "x"));
        assert!(parse(&s.to_json()).is_ok());

        let twice = r#"{"version":1,"credentials":[
            {"label":"a","secret":"DECOY-SECRET-ONE","owner_uid":501,"move_in":{"provider":"ssh","principals":["x"]}},
            {"label":"b","secret":"DECOY-SECRET-TWO","owner_uid":502,"move_in":{"provider":"ssh","principals":["y"]}}]}"#;
        let e = parse(twice).unwrap_err();
        assert!(e.contains("one per provider"), "{e}");
        assert!(!e.contains("DECOY-SECRET"), "{e}");
    }

    #[test]
    fn an_owner_of_root_is_refused_at_add_and_in_a_file() {
        let e = Store::default().add("aws-prod", "DECOY-SECRET", 0, aws()).unwrap_err();
        assert!(e.contains("owner"), "{e}");
        assert!(!e.contains("DECOY-SECRET"), "{e}");
        let e = parse(r#"{"version":1,"credentials":[{"label":"a","secret":"DECOY-SECRET","owner_uid":0,"move_in":{"provider":"ssh","principals":["x"]}}]}"#).unwrap_err();
        assert!(e.contains("owner"), "{e}");
        assert!(!e.contains("DECOY-SECRET"), "{e}");
    }

    #[test]
    fn an_old_entry_reads_with_no_owner_or_scope_and_is_served_to_nobody() {
        let old = r#"{"version":1,"credentials":[
            {"label":"old","secret":"x"},
            {"label":"owner-only","secret":"y","owner_uid":501},
            {"label":"scope-only","secret":"z","move_in":{"provider":"ssh","principals":["deploy"]}}]}"#;
        let s = parse(old).unwrap();
        assert_eq!(s.credentials[0], legacy("old", "x"));
        for c in &s.credentials {
            for euid in [0, OWNER, OWNER + 1] {
                assert_eq!(c.move_in_for(euid), None, "{c:?} for {euid}");
            }
        }
        // Written back, it keeps exactly the shape an older `guard` reads.
        let back = Store { version: VERSION_WITHOUT_GUID, credentials: vec![legacy("old", "x")] }.to_json();
        assert_eq!(back, r#"{"version":1,"credentials":[{"label":"old","secret":"x"}]}"#);
    }

    #[test]
    fn a_full_entry_is_served_only_to_its_own_owner() {
        let mut s = Store::default();
        s.add("aws-prod", "x", OWNER, aws()).unwrap();
        let c = &s.credentials[0];
        assert_eq!(c.provider(), Some(Provider::Aws));
        assert_eq!(c.move_in_for(OWNER), Some(&aws()));
        assert_eq!(c.move_in_for(OWNER + 1), None);
        assert_eq!(c.move_in_for(0), None, "not root either");
    }

    #[test]
    fn a_store_with_the_wrong_version_or_a_duplicate_or_empty_label_is_refused() {
        assert!(parse(r#"{"version":3,"credentials":[]}"#).is_err());
        assert!(parse(r#"{"version":0,"credentials":[]}"#).is_err());
        assert!(parse(r#"{"version":2,"credentials":[]}"#).is_ok());
        assert!(parse(r#"{"version":1,"credentials":[{"label":"a","secret":"x"},{"label":"a","secret":"y"}]}"#).is_err());
        assert!(parse(r#"{"version":1,"credentials":[{"label":"","secret":"x"}]}"#).is_err());
        // Unknown fields are refused, as every other file Guard parses does.
        assert!(parse(r#"{"version":1,"credentials":[],"extra":true}"#).is_err());
        assert!(parse(r#"{"version":1,"credentials":[]}"#).is_ok());
    }

    /// The two caps must never disagree with one another. Two things hold that:
    /// a per-field cap small enough that one credential alone can never
    /// approach the store's own overall byte cap, and the overall cap itself,
    /// measured directly in `guard`'s `write_store_at`, not only left to
    /// `parse`.
    #[test]
    fn a_label_or_secret_over_its_own_cap_is_refused_before_it_reaches_the_store() {
        let mut s = Store::default();
        let e = s.add(&"l".repeat(MAX_LABEL_BYTES + 1), "x", OWNER, aws()).unwrap_err();
        assert!(e.contains("label"), "{e}");
        assert!(s.credentials.is_empty(), "nothing was added");
        let e = s.add("ok", &"s".repeat(MAX_SECRET_BYTES + 1), OWNER, aws()).unwrap_err();
        assert!(e.contains("secret"), "{e}");
        assert!(s.credentials.is_empty());
    }

    /// A label with an embedded newline (which could forge a second, fake
    /// `broker: ...` line once uninstall writes real output), an ESC sequence,
    /// and a zero-width twin of an ordinary label are all refused, as is an
    /// empty secret. Checked through both entry points, `Store::add` and
    /// `parse`.
    #[test]
    fn a_label_with_a_forbidden_character_or_an_empty_field_is_refused() {
        assert!(Store::default().add("has\na newline", "x", OWNER, aws()).is_err());
        assert!(Store::default().add("has\u{1b}an escape", "x", OWNER, aws()).is_err());
        assert!(Store::default().add("zero\u{200b}width", "x", OWNER, aws()).is_err());
        assert!(Store::default().add("a label", "", OWNER, aws()).is_err(), "an empty secret is refused");
        assert!(parse(r#"{"version":1,"credentials":[{"label":"ok","secret":""}]}"#).is_err());
        assert!(parse(r#"{"version":1,"credentials":[{"label":"has\nnewline","secret":"x"}]}"#).is_err());
    }

    /// A corrupted store's own type mismatch must not echo a stored secret back
    /// out of `parse`'s own error message, as `serde_json`'s own `Display` for
    /// the error it raises would.
    #[test]
    fn a_parse_error_never_echoes_a_value_decoded_from_the_file() {
        let e = parse(r#"{"version":"AKIAPROBESECRET","credentials":[]}"#).unwrap_err();
        assert!(!e.contains("AKIAPROBESECRET"), "{e}");
        for text in [
            r#"{"version":1,"credentials":[{"label":"a","secret":"DECOY-SECRET","owner_uid":"AKIAPROBESECRET"}]}"#,
            r#"{"version":1,"credentials":[{"label":"a","secret":"DECOY-SECRET","owner_uid":-1}]}"#,
            r#"{"version":1,"credentials":[{"label":"a","secret":"DECOY-SECRET","owner_uid":501,"move_in":{"provider":"AKIAPROBESECRET"}}]}"#,
            r#"{"version":1,"credentials":[{"label":"a","secret":"DECOY-SECRET","owner_uid":501,"move_in":{"role":"AKIAPROBESECRET"}}]}"#,
            r#"{"version":1,"credentials":[{"label":"a","secret":"DECOY-SECRET","owner_uid":501,"move_in":{"provider":"ssh","principals":["x"],"AKIAPROBESECRET":1}}]}"#,
            r#"{"version":1,"credentials":[{"label":"a","secret":"DECOY-SECRET","owner_uid":501,"move_in":{"provider":"aws","role":1,"session_policy":"AKIAPROBESECRET"}}]}"#,
            r#"{"version":1,"credentials":[{"label":"a","secret":"DECOY-SECRET","owner_uid":501,"move_in":"AKIAPROBESECRET"}]}"#,
        ] {
            let e = parse(text).unwrap_err();
            assert!(!e.contains("AKIAPROBESECRET") && !e.contains("DECOY-SECRET"), "{e}");
        }
    }

    /// A key of 32 `A`s, so that any of its bytes in a message would show.
    const KEY_TEXT: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn key() -> StoreKey {
        StoreKey::from_bytes(KEY_TEXT.as_bytes()).unwrap()
    }

    fn decoy_store() -> Store {
        let mut s = Store::default();
        s.add("aws-prod", "DECOY-SECRET with \"quotes\", a \\ and \u{00e9}", OWNER, aws()).unwrap();
        s.add("gh", "DECOY-SECRET-TWO", OWNER, github()).unwrap();
        s
    }

    /// No message may carry a secret or a byte of the key.
    fn assert_clean(e: &str) {
        assert!(!e.contains("DECOY-SECRET") && !e.contains("AAAA") && !e.contains("65, 65"), "{e}");
    }

    #[test]
    fn a_sealed_store_opens_to_exactly_the_json_it_sealed() {
        let s = decoy_store();
        let json = s.to_json();
        let sealed = seal(&json, &key()).unwrap();
        assert_eq!(open(&sealed, &key()).unwrap(), json);
        assert_eq!(open_store(&sealed, Some(&key())).unwrap(), s);
        // The header, as documented, and nothing but ciphertext and tag after.
        assert_eq!(sealed.len(), HEADER_BYTES + json.len() + 16);
        assert_eq!(HEADER_BYTES, 41);
        assert_eq!(&sealed[..8], b"GUARDBRK");
        assert_eq!(sealed[8], 1);
        assert_eq!(sealed[9..17], Sha256::digest(KEY_TEXT.as_bytes())[..8]);
        assert!(is_sealed(&sealed));
        // A fresh nonce every time, so the same store never seals the same.
        let again = seal(&json, &key()).unwrap();
        assert_ne!(sealed[17..41], again[17..41]);
        assert_ne!(sealed, again);
        assert_eq!(open(&again, &key()).unwrap(), json);
    }

    #[test]
    fn the_sealed_file_holds_neither_a_secret_nor_the_key() {
        let sealed = seal(&decoy_store().to_json(), &key()).unwrap();
        for needle in [&b"DECOY-SECRET"[..], b"aws-prod", KEY_TEXT.as_bytes()] {
            assert!(!sealed.windows(needle.len()).any(|w| w == needle), "{}", String::from_utf8_lossy(needle));
        }
    }

    #[test]
    fn a_flipped_byte_anywhere_in_header_or_body_fails_closed() {
        let sealed = seal(&decoy_store().to_json(), &key()).unwrap();
        for i in 0..sealed.len() {
            for bit in [0x01, 0x80] {
                let mut bad = sealed.clone();
                bad[i] ^= bit;
                let e = open(&bad, &key()).unwrap_err();
                assert_clean(&e);
                assert!(open_store(&bad, Some(&key())).is_err(), "byte {i}");
            }
        }
        for bad in [&sealed[..sealed.len() - 1], &sealed[..HEADER_BYTES + 15], &sealed[..HEADER_BYTES], &sealed[..3], &[][..]] {
            assert_clean(&open(bad, &key()).unwrap_err());
        }
        let mut longer = sealed.clone();
        longer.push(0);
        assert_clean(&open(&longer, &key()).unwrap_err());
    }

    #[test]
    fn a_wrong_key_fails_closed() {
        let sealed = seal(&decoy_store().to_json(), &key()).unwrap();
        let other = StoreKey::from_bytes(&[0x42; KEY_BYTES]).unwrap();
        let e = open(&sealed, &other).unwrap_err();
        assert!(e.contains("another key"), "{e}");
        assert_clean(&e);
        // The other key's id in the header still opens nothing: the seal
        // itself refuses it.
        let mut relabelled = sealed.clone();
        relabelled[9..17].copy_from_slice(&Sha256::digest([0x42; KEY_BYTES])[..8]);
        let e = open(&relabelled, &other).unwrap_err();
        assert!(e.contains("changed or damaged"), "{e}");
        assert_clean(&e);
    }

    #[test]
    fn a_store_not_sealed_is_refused_and_a_sealed_one_needs_its_key() {
        let json = decoy_store().to_json();
        let e = open(json.as_bytes(), &key()).unwrap_err();
        assert!(e.contains("not sealed"), "{e}");
        assert_clean(&e);
        let e = open_store(json.as_bytes(), Some(&key())).unwrap_err();
        assert!(e.contains("not sealed"), "{e}");
        assert_clean(&e);
        let e = open_store(&seal(&json, &key()).unwrap(), None).unwrap_err();
        assert!(e.contains("key is missing"), "{e}");
        // A sealed format from a later Guard is not guessed at.
        let mut later = seal(&json, &key()).unwrap();
        later[8] = 2;
        let e = open(&later, &key()).unwrap_err();
        assert!(e.contains("format 2"), "{e}");
    }

    /// `/etc/hosts` is root's, in folders only root can write, and not a
    /// broker file: the one way a host test reaches the checks after the
    /// trust check, through the real readers. Others may read it, so the
    /// key reader refuses it on its mode before its length.
    #[test]
    fn a_trusted_file_that_is_not_a_store_or_a_key_is_refused_by_the_real_readers() {
        let hosts = Path::new("/etc/hosts");
        if fs::metadata(hosts).map(|m| m.uid() != 0 || m.len() == KEY_BYTES as u64).unwrap_or(true) {
            return;
        }
        let e = read_key_at(hosts).unwrap_err();
        assert!(e.contains("mode 600 exactly"), "{e}");
        let missing = Path::new("/var/empty/no-broker-key");
        let e = read_store_at(hosts, missing).unwrap_err();
        assert!(e.contains("not sealed"), "{e}");
    }

    #[test]
    fn a_key_must_be_exactly_32_bytes() {
        for len in [0, 1, 31, 33, 64] {
            let e = StoreKey::from_bytes(&vec![b'A'; len]).unwrap_err();
            assert!(e.contains("not 32 bytes long"), "{e}");
            assert_clean(&e);
        }
        assert_eq!(StoreKey::from_bytes(KEY_TEXT.as_bytes()).unwrap().as_bytes(), KEY_TEXT.as_bytes());
        let a = StoreKey::generate().unwrap();
        let b = StoreKey::generate().unwrap();
        assert_ne!(a.as_bytes(), b.as_bytes(), "from the system's random source");
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("broker-key-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The key is read only as root's alone: a link, a file of anyone
    /// else's, or one group or others may write is refused. A host test's
    /// files are its own account's, so ownership refuses each here; the
    /// writable modes are refused on their own by the check itself.
    #[test]
    fn a_key_file_that_is_a_link_not_roots_or_writable_by_others_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("trust");
        let path = dir.join("broker-key");
        assert!(read_key_at(&path).unwrap().is_none(), "no key yet");
        assert!(read_key_at(&dir.join("no-folder/broker-key")).unwrap().is_none());
        fs::write(&path, KEY_TEXT).unwrap();
        for mode in [0o600, 0o620, 0o602, 0o666] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let e = read_key_at(&path).unwrap_err();
            assert!(e.contains("must be root's"), "{mode:o}: {e}");
            assert_clean(&e);
        }
        let link = dir.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let e = read_key_at(&link).unwrap_err();
        assert!(e.contains("symbolic link"), "{e}");
        let dangling = dir.join("dangling");
        std::os::unix::fs::symlink(dir.join("nothing"), &dangling).unwrap();
        assert!(read_key_at(&dangling).is_err(), "a link to nothing is not taken for no key");
        let root_dir = crate::trust::Owner { uid: 0, mode: 0o40700 };
        assert!(crate::trust::trusted(crate::trust::Owner { uid: 0, mode: 0o100600 }, &[root_dir]).is_ok());
        for mode in [0o100620, 0o100602, 0o100666] {
            assert!(crate::trust::trusted(crate::trust::Owner { uid: 0, mode }, &[root_dir]).is_err(), "{mode:o}");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// A key others may read opens the store, so only root's at mode 600
    /// exactly is used: a host test's own key is never root's, so the
    /// judgement is checked directly, as `read_key_at` applies it.
    #[test]
    fn a_key_whose_mode_is_not_exactly_600_is_refused() {
        use crate::trust::Owner;
        let key = Path::new("/var/db/guard/broker-key");
        assert_eq!(key_refusal(key, Owner { uid: 0, mode: 0o100600 }, false, false), None);
        for mode in [0o100644, 0o100640, 0o100604, 0o100400, 0o100000, 0o100700, 0o104600, 0o100620, 0o100666] {
            let e = key_refusal(key, Owner { uid: 0, mode }, false, false).unwrap();
            assert!(e.contains(&format!("its mode is {:o}, not 600", mode & 0o7777)), "{mode:o}: {e}");
            assert!(e.ends_with("run `sudo chmod 600 /var/db/guard/broker-key`"), "{mode:o}: {e}");
        }
        let e = key_refusal(key, Owner { uid: 501, mode: 0o100600 }, false, false).unwrap();
        assert!(e.contains("owned by user ID 501, not root") && e.ends_with("run `sudo chown root:wheel /var/db/guard/broker-key`"), "{e}");
    }

    /// An access control list can let another account read a key whatever its
    /// mode, so a key with one is refused like a key others may read, and each
    /// thing wrong is said with its own fix, in order.
    #[test]
    fn a_key_with_an_access_control_list_is_refused_and_each_fix_is_said() {
        use crate::trust::Owner;
        let key = Path::new("/var/db/guard/broker-key");
        let e = key_refusal(key, Owner { uid: 0, mode: 0o100600 }, true, false).unwrap();
        assert!(e.starts_with("it has an access control list.") && e.ends_with("run `sudo chmod -N /var/db/guard/broker-key`"), "{e}");
        let e = key_refusal(key, Owner { uid: 0, mode: 0o100600 }, false, true).unwrap();
        assert!(e.starts_with("its folder has an access control list.") && e.ends_with("run `sudo chmod -N /var/db/guard`"), "{e}");
        let e = key_refusal(key, Owner { uid: 501, mode: 0o100644 }, true, true).unwrap();
        assert!(
            e.starts_with("it is owned by user ID 501, not root, and its mode is 644, not 600, and it has an access control list, and its folder has an access control list."),
            "{e}"
        );
        let fixes = "run `sudo chown root:wheel /var/db/guard/broker-key`, then `sudo chmod 600 /var/db/guard/broker-key`, then `sudo chmod -N /var/db/guard/broker-key`, then `sudo chmod -N /var/db/guard`";
        assert!(e.ends_with(fixes), "{e}");
    }

    /// For each call of the function `name` in `code`, not its definition, the
    /// first character after its closing parenthesis, blanks skipped.
    fn after_calls(code: &str, name: &str) -> Vec<char> {
        let mut out = Vec::new();
        let mut from = 0;
        while let Some(at) = code[from..].find(name).map(|i| from + i) {
            let open = at + name.len();
            from = open;
            let joined = code[..at].chars().next_back().is_some_and(|c| c.is_alphanumeric() || c == '_');
            if joined || !code[open..].starts_with('(') || code[..at].trim_end().ends_with("fn") {
                continue;
            }
            let mut depth = 0usize;
            let close = code[open..].char_indices().find_map(|(i, c)| {
                match c {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(open + i + 1);
                        }
                    }
                    _ => {}
                }
                None
            });
            out.push(close.and_then(|c| code[c..].trim_start().chars().next()).unwrap_or('!'));
        }
        out
    }

    /// Every list read here is `acl_or_refuse`'s,
    /// tested by behaviour in `trust`, and its answer, and the folder's, is
    /// taken whole: `?` straight after the call, or the function's own
    /// answer, never anything that could take an error for none.
    #[test]
    fn every_access_control_list_read_here_fails_closed() {
        let src = include_str!("broker_store.rs");
        let code = src.split("\n#[cfg(test)]\nmod tests {").next().unwrap();
        assert_eq!(after_calls(code, "has_acl"), Vec::<char>::new(), "no list is read another way");
        assert_eq!(after_calls(code, "acl_or_refuse"), ['}', '?']);
        assert_eq!(after_calls(code, "folder_has_acl"), ['?']);
        assert_eq!(after_calls("x(acl_or_refuse(&d, f).or_else(|_| Ok(false)))", "acl_or_refuse"), ['.']);
        assert_eq!(after_calls("acl_or_refuse(&d, f)\n    .unwrap_or(false)", "acl_or_refuse"), ['.']);
    }

    /// A key that is root's at 600, with no list, in a folder that
    /// is not root's alone, is refused for that folder: here a host test's
    /// own folder, its key taken for root's.
    #[test]
    fn the_real_key_read_refuses_a_key_in_a_folder_not_roots_alone() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("folder-not-roots");
        let path = dir.join("broker-key");
        fs::write(&path, KEY_TEXT).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let e = read_key_owned(&path, |_| 0).unwrap_err();
        let _ = fs::remove_dir_all(&dir);
        assert!(e.contains("cannot be used: folder 0 above it is owned by uid"), "{e}");
        assert_clean(&e);
    }

    /// The read uninstall and `guard-broker` make judges the access control
    /// list of the key it opened. A host test's key is its own account's, so
    /// the refusal names that too.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_real_key_read_refuses_a_key_with_an_access_control_list() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("acl-read");
        let path = dir.join("broker-key");
        fs::write(&path, KEY_TEXT).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let plain = read_key_at(&path).unwrap_err();
        assert!(!plain.contains("it has an access control list"), "{plain}");
        let made = std::process::Command::new("/bin/chmod").args(["+a", "everyone allow read"]).arg(&path).status();
        if !made.map(|s| s.success()).unwrap_or(false) {
            eprintln!("skipped: this host's chmod could not grant an access control list");
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        let e = read_key_at(&path).unwrap_err();
        let _ = fs::remove_dir_all(&dir);
        assert!(e.contains("it has an access control list") && e.contains(&format!("`sudo chmod -N {}`", path.display())), "{e}");
        assert_clean(&e);
    }

    /// A list on the key's folder can let another account add or remove a file
    /// in it whatever its mode, so the real read refuses a key whose folder has
    /// one, and says how to take it off.
    #[cfg(target_os = "macos")]
    #[test]
    fn the_real_key_read_refuses_a_key_whose_folder_has_an_access_control_list() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("folder-acl");
        let path = dir.join("broker-key");
        fs::write(&path, KEY_TEXT).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let plain = read_key_at(&path).unwrap_err();
        assert!(!plain.contains("its folder has"), "{plain}");
        let made = std::process::Command::new("/bin/chmod").args(["+a", "everyone allow add_file,delete_child"]).arg(&dir).status();
        if !made.map(|s| s.success()).unwrap_or(false) {
            eprintln!("skipped: this host's chmod could not grant an access control list");
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        let e = read_key_at(&path).unwrap_err();
        let _ = fs::remove_dir_all(&dir);
        assert!(e.contains("its folder has an access control list") && e.contains(&format!("`sudo chmod -N {}`", dir.display())), "{e}");
        assert!(!e.contains("and it has an access control list"), "the key itself has none: {e}");
        assert_clean(&e);
    }

    /// A key that is there, whatever is wrong with it, is refused,
    /// never taken for no key, which would let uninstall delete it.
    #[test]
    fn a_key_that_is_there_is_never_taken_for_none() {
        use std::os::unix::fs::PermissionsExt;
        let dir = scratch("there");
        let path = dir.join("broker-key");
        fs::write(&path, KEY_TEXT).unwrap();
        for mode in [0o000, 0o400, 0o644, 0o600] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            let e = read_key_at(&path).unwrap_err();
            assert!(e.contains("cannot be used") && e.contains("To put it right, run `sudo "), "{mode:o}: {e}");
            assert_clean(&e);
        }
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(read_key_at(&path).is_err(), "a folder where the key should be");
        // Only "not found" is no key: a file where its folder should be, or
        // a folder that cannot be searched, may hide one.
        let file = dir.join("a-file");
        fs::write(&file, "x").unwrap();
        assert!(read_key_at(&file.join("broker-key")).is_err(), "a file where the folder should be");
        let shut = dir.join("shut");
        fs::create_dir(&shut).unwrap();
        fs::write(shut.join("broker-key"), KEY_TEXT).unwrap();
        fs::set_permissions(&shut, fs::Permissions::from_mode(0o000)).unwrap();
        let behind = read_key_at(&shut.join("broker-key"));
        fs::set_permissions(&shut, fs::Permissions::from_mode(0o700)).unwrap();
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            assert!(behind.is_err(), "a folder that cannot be searched");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_store_key_never_shows_its_bytes() {
        let text = format!("{:?}", key());
        assert!(text.contains("redacted"), "{text}");
        assert_clean(&text);
        assert!(!text.contains("41"), "{text}");
    }

    /// The derived `Debug` would print a credential's secret in full, from any
    /// test's own failed `assert_eq!` too.
    #[test]
    fn credential_debug_never_prints_the_secret() {
        let c = Credential { label: "aws-prod".into(), secret: "AKIAPROBESECRET".into(), owner_uid: Some(OWNER), owner_guid: None, move_in: Some(aws()) };
        let text = format!("{c:?}");
        assert!(!text.contains("AKIAPROBESECRET"), "{text}");
        assert!(text.contains("redacted"), "{text}");
        assert!(text.contains("501") && text.contains("decoy-role"), "the owner and scope are shown: {text}");
    }
}
