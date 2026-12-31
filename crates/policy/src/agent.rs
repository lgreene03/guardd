//! The SSH agent protocol, as far as Guard's proxies read it: each message
//! is a length of four bytes, most significant first, then that many bytes,
//! the first of which is the message's number (the SSH agent protocol
//! draft, datatracker.ietf.org/doc/draft-ietf-sshm-ssh-agent/). From a
//! session's `ssh` only what signing in needs is passed on, and only for a
//! sign-in to the host the connection is bound to, never this machine.
//! One engine for both platforms: Linux's proxy and macOS's judge each
//! message here.

use std::io::{self, Read, Write};

/// The longest message read, as OpenSSH's agent caps its own
/// (`AGENT_MAX_LEN` in ssh-agent.c is 256 KiB).
pub const MAX_MESSAGE: usize = 256 * 1024;

pub const FAILURE: u8 = 5;
pub const SUCCESS: u8 = 6;
pub const REQUEST_IDENTITIES: u8 = 11;
pub const SIGN_REQUEST: u8 = 13;
pub const ADD_IDENTITY: u8 = 17;
pub const REMOVE_IDENTITY: u8 = 18;
pub const REMOVE_ALL_IDENTITIES: u8 = 19;
pub const ADD_SMARTCARD_KEY: u8 = 20;
pub const REMOVE_SMARTCARD_KEY: u8 = 21;
pub const LOCK: u8 = 22;
pub const UNLOCK: u8 = 23;
pub const ADD_ID_CONSTRAINED: u8 = 25;
pub const ADD_SMARTCARD_KEY_CONSTRAINED: u8 = 26;
pub const EXTENSION: u8 = 27;

/// `SSH2_MSG_USERAUTH_REQUEST`, the first byte of what `ssh` asks the agent
/// to sign for a sign-in, after the session's identifier (RFC 4252).
pub const USERAUTH_REQUEST: u8 = 50;

/// OpenSSH's extension binding a connection to the host signed in to,
/// with whether it is for forwarding (`PROTOCOL.agent`).
pub const SESSION_BIND: &[u8] = b"session-bind@openssh.com";

/// The agent's failure, the whole message.
pub const FAILURE_MESSAGE: [u8; 5] = [0, 0, 0, 1, FAILURE];

/// What a message asks, in words, for the proxy's lines.
pub fn named(body: &[u8]) -> &'static str {
    match body.first() {
        Some(&REQUEST_IDENTITIES) => "a list of the keys",
        Some(&SIGN_REQUEST) => "a signature",
        Some(&ADD_IDENTITY | &ADD_ID_CONSTRAINED) => "a key added",
        Some(&REMOVE_IDENTITY) => "a key removed",
        Some(&REMOVE_ALL_IDENTITIES) => "every key removed",
        Some(&ADD_SMARTCARD_KEY | &ADD_SMARTCARD_KEY_CONSTRAINED) => "a smart card's keys added",
        Some(&REMOVE_SMARTCARD_KEY) => "a smart card's keys removed",
        Some(&LOCK) => "the agent locked",
        Some(&UNLOCK) => "the agent unlocked",
        Some(&EXTENSION) => "an extension",
        _ => "a request the agent protocol does not name",
    }
}

/// Read one message's body. None at the end of the stream before a
/// message begins; an error for one cut short, empty, or past
/// [`MAX_MESSAGE`], which nothing past it is read of.
pub fn read_message(r: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match r.read(&mut len[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "a message's length was cut short")),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let n = u32::from_be_bytes(len) as usize;
    if n == 0 || n > MAX_MESSAGE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("a message of {n} bytes, not between 1 and {MAX_MESSAGE}")));
    }
    let mut body = vec![0u8; n];
    r.read_exact(&mut body)?;
    Ok(Some(body))
}

/// Write one message's body, with its length.
pub fn write_message(w: &mut impl Write, body: &[u8]) -> io::Result<()> {
    let n = u32::try_from(body.len()).map_err(|_| io::Error::other("a message too long to send"))?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(body);
    w.write_all(&out)
}

/// An SSH string at the front of `b`: a length of four bytes and that many
/// bytes. The string and what follows it, or None if `b` is too short.
fn string(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let n = u32::from_be_bytes(b.get(..4)?.try_into().ok()?) as usize;
    let rest = b.get(4..)?;
    Some((rest.get(..n)?, rest.get(n..)?))
}

/// A session bind, by its fields: the server's host key, as the blob the
/// key's `.pub` file holds in base64; the session's identifier; and whether
/// it binds for forwarding (`PROTOCOL.agent`; `ssh_agent_bind_hostkey` in
/// authfd.c, the signature between the two last).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bind {
    pub hostkey: Vec<u8>,
    pub session_id: Vec<u8>,
    pub forwarding: bool,
}

/// What an extension's body, after its number, is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Extension {
    Bind(Bind),
    /// Named a session bind, but not exactly one: cut short, with more
    /// after its flag, or a flag that is not 0 or 1.
    BadBind,
    Other,
}

pub fn extension(after_number: &[u8]) -> Extension {
    let Some((name, rest)) = string(after_number) else {
        return Extension::Other;
    };
    if name != SESSION_BIND {
        return Extension::Other;
    }
    let bind = || -> Option<Bind> {
        let (hostkey, rest) = string(rest)?;
        let (session_id, rest) = string(rest)?;
        let (_signature, rest) = string(rest)?;
        let forwarding = match rest {
            [0] => false,
            [1] => true,
            _ => return None,
        };
        (!hostkey.is_empty() && !session_id.is_empty()).then(|| Bind { hostkey: hostkey.to_vec(), session_id: session_id.to_vec(), forwarding })
    };
    bind().map_or(Extension::BadBind, Extension::Bind)
}

/// A sign request's key blob and data, after its number: two strings and
/// four bytes of flags, and nothing more.
fn sign_request(after_number: &[u8]) -> Option<(&[u8], &[u8])> {
    let (key, rest) = string(after_number)?;
    let (data, rest) = string(rest)?;
    (rest.len() == 4).then_some((key, data))
}

/// What a sign-in asks the agent to sign, as `ssh` builds it and OpenSSH's
/// agent reads it (`parse_userauth_request` in ssh-agent.c): the session's
/// identifier; `SSH2_MSG_USERAUTH_REQUEST`; the user; the service
/// `ssh-connection`; the method `publickey` or
/// `publickey-hostbound-v00@openssh.com`; a 1, for a signature follows; the
/// algorithm; the key, which must be the one asked to sign; for the second
/// method the server's host key; and nothing after. Gives the identifier
/// and that host key, or None for anything else, such as an `SSHSIG`
/// signature of a file or a commit.
pub fn userauth(data: &[u8], key: &[u8]) -> Option<(Vec<u8>, Option<Vec<u8>>)> {
    let (session_id, rest) = string(data)?;
    let (&kind, rest) = rest.split_first()?;
    let (_user, rest) = string(rest)?;
    let (service, rest) = string(rest)?;
    let (method, rest) = string(rest)?;
    let (&sig_follows, rest) = rest.split_first()?;
    let (_algorithm, rest) = string(rest)?;
    let (blob, rest) = string(rest)?;
    if session_id.is_empty() || kind != USERAUTH_REQUEST || service != b"ssh-connection" || sig_follows != 1 || blob != key {
        return None;
    }
    let hostkey = match method {
        b"publickey" if rest.is_empty() => None,
        b"publickey-hostbound-v00@openssh.com" => match string(rest)? {
            (h, []) => Some(h.to_vec()),
            _ => return None,
        },
        _ => return None,
    };
    Some((session_id.to_vec(), hostkey))
}

/// What the proxy does with one message from a session's `ssh`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Pass it on to the agent, and its answer back.
    Pass,
    /// A bind for signing in: pass it on, and once the agent answers it
    /// with success, take the connection as bound to this host key and
    /// session.
    Bind { hostkey: Vec<u8>, session_id: Vec<u8> },
    /// Answer failure, pass nothing on, and say why.
    Refuse(&'static str),
    /// Answer failure and end the connection, saying why.
    End(Ended),
}

/// Why a connection was ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// A bind for forwarding the agent to another host.
    Forwarding,
    /// A bind naming one of this machine's own host keys: a sign-in here
    /// starts a shell outside any session.
    ThisMachine,
    /// A bind that is not exactly one, or a second one.
    BadBind,
}

/// One connection of a session's `ssh`: whether, and to what, it is bound.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Binding {
    /// The host key and session the agent accepted a bind for.
    bound: Option<(Vec<u8>, Vec<u8>)>,
    /// A bind has been passed on, whatever the agent answered.
    tried: bool,
}

impl Binding {
    /// What to do with one message: the list of keys is passed on; a
    /// bind for signing in is passed on once, unless it names one of
    /// this machine's own host keys, `own`, when it ends the connection,
    /// as does a bind for forwarding, one that is not whole, or a
    /// second; a signature only once the agent has accepted a bind, and
    /// only of a sign-in to that very session; anything else, a key
    /// added or removed, the agent locked or unlocked, another
    /// extension, is refused.
    pub fn judge(&self, body: &[u8], own: &[Vec<u8>]) -> Step {
        match body.split_first() {
            Some((&REQUEST_IDENTITIES, [])) => Step::Pass,
            Some((&SIGN_REQUEST, rest)) => {
                let Some((hostkey, session_id)) = &self.bound else {
                    return Step::Refuse("a signature before the connection was bound to the host signed in to");
                };
                match sign_request(rest).and_then(|(key, data)| userauth(data, key)) {
                    Some((sid, host)) if sid == *session_id && host.as_ref().is_none_or(|h| h == hostkey) => Step::Pass,
                    _ => Step::Refuse("a signature of anything but a sign-in to the host the connection is bound to"),
                }
            }
            Some((&EXTENSION, rest)) => match extension(rest) {
                Extension::Bind(b) if b.forwarding => Step::End(Ended::Forwarding),
                Extension::Bind(b) if own.contains(&b.hostkey) => Step::End(Ended::ThisMachine),
                Extension::Bind(_) if self.tried || self.bound.is_some() => Step::End(Ended::BadBind),
                Extension::Bind(b) => Step::Bind { hostkey: b.hostkey, session_id: b.session_id },
                Extension::BadBind => Step::End(Ended::BadBind),
                Extension::Other => Step::Refuse("an extension other than a session bind"),
            },
            _ => Step::Refuse(named(body)),
        }
    }

    /// The host key the connection is bound to, once the agent has accepted
    /// its bind.
    pub fn host_key(&self) -> Option<&[u8]> {
        self.bound.as_ref().map(|(hostkey, _)| hostkey.as_slice())
    }

    /// The agent's answer to a bind passed on: success binds the
    /// connection.
    pub fn answered(&mut self, hostkey: Vec<u8>, session_id: Vec<u8>, answer: &[u8]) {
        self.tried = true;
        if answer == [SUCCESS] {
            self.bound = Some((hostkey, session_id));
        }
    }
}

/// Messages as OpenSSH's `ssh` builds them, with stand-in keys, for the
/// proxies' tests and their stand-in agents. Nothing in Guard's programs
/// sends them, and they are built only into tests: this crate's, and the
/// proxies', whose dev-dependencies turn on `test-builders`.
#[cfg(any(test, feature = "test-builders"))]
pub mod build {
    use super::*;

    /// An SSH string: its length in four bytes, then its bytes.
    pub fn s(b: &[u8]) -> Vec<u8> {
        let mut v = (b.len() as u32).to_be_bytes().to_vec();
        v.extend_from_slice(b);
        v
    }

    /// A host key's blob, as its `.pub` file holds it in base64.
    pub fn hostkey(n: u8) -> Vec<u8> {
        let mut v = s(b"ssh-ed25519");
        v.extend(s(&[n; 32]));
        v
    }

    pub fn user_key() -> Vec<u8> {
        let mut v = s(b"ssh-ed25519");
        v.extend(s(&[0x55; 32]));
        v
    }

    /// A session bind as OpenSSH's ssh builds it (authfd.c,
    /// `ssh_agent_bind_hostkey`), for the host key `host` and session `sid`.
    pub fn bind_for(host: &[u8], sid: &[u8], flag: u8) -> Vec<u8> {
        let mut v = vec![EXTENSION];
        v.extend(s(SESSION_BIND));
        v.extend(s(host));
        v.extend(s(sid));
        v.extend(s(b"signature-stand-in"));
        v.push(flag);
        v
    }

    pub fn bind(flag: u8) -> Vec<u8> {
        bind_for(&hostkey(1), &[7u8; 32], flag)
    }

    /// What `ssh` asks the agent to sign for a sign-in to session `sid`,
    /// with `method`, and the host key for the hostbound method.
    pub fn userauth_data(sid: &[u8], method: &[u8], host: Option<&[u8]>) -> Vec<u8> {
        let mut v = s(sid);
        v.push(USERAUTH_REQUEST);
        v.extend(s(b"dev"));
        v.extend(s(b"ssh-connection"));
        v.extend(s(method));
        v.push(1);
        v.extend(s(b"ssh-ed25519"));
        v.extend(s(&user_key()));
        if let Some(h) = host {
            v.extend(s(h));
        }
        v
    }

    /// A sign request for `data` by the user's key.
    pub fn sign(data: &[u8]) -> Vec<u8> {
        let mut v = vec![SIGN_REQUEST];
        v.extend(s(&user_key()));
        v.extend(s(data));
        v.extend_from_slice(&0u32.to_be_bytes());
        v
    }

}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;

    fn bound() -> Binding {
        let mut b = Binding::default();
        b.answered(hostkey(1), vec![7u8; 32], &[SUCCESS]);
        b
    }

    /// The list of keys passes; nothing that changes the agent does; a sign
    /// request before a bind the agent accepted is refused.
    #[test]
    fn the_list_passes_and_nothing_that_changes_the_agent() {
        let fresh = Binding::default();
        assert_eq!(fresh.judge(&[REQUEST_IDENTITIES], &[]), Step::Pass);
        for refused in [ADD_IDENTITY, REMOVE_IDENTITY, REMOVE_ALL_IDENTITIES, ADD_SMARTCARD_KEY, REMOVE_SMARTCARD_KEY, LOCK, UNLOCK, ADD_ID_CONSTRAINED, ADD_SMARTCARD_KEY_CONSTRAINED, FAILURE, 0, 200] {
            assert!(matches!(fresh.judge(&[refused, 1, 2, 3], &[]), Step::Refuse(_)), "{refused}");
            assert!(matches!(bound().judge(&[refused, 1, 2, 3], &[]), Step::Refuse(_)), "{refused}, bound");
        }
        assert!(matches!(fresh.judge(&[], &[]), Step::Refuse(_)));
        let data = userauth_data(&[7u8; 32], b"publickey", None);
        assert!(matches!(fresh.judge(&sign(&data), &[]), Step::Refuse(_)), "a signature before any bind");
        let mut failed = Binding::default();
        failed.answered(hostkey(1), vec![7u8; 32], &[FAILURE]);
        assert!(matches!(failed.judge(&sign(&data), &[]), Step::Refuse(_)), "a bind the agent refused binds nothing");
    }

    /// A bind naming one of this machine's own host keys ends the connection,
    /// so a session cannot sign in here; another host's is passed on, once.
    #[test]
    fn a_bind_to_this_machine_ends_the_connection() {
        let own = vec![hostkey(9), hostkey(8)];
        let fresh = Binding::default();
        assert_eq!(fresh.judge(&bind_for(&hostkey(9), &[7u8; 32], 0), &own), Step::End(Ended::ThisMachine));
        assert_eq!(fresh.judge(&bind_for(&hostkey(8), &[7u8; 32], 0), &own), Step::End(Ended::ThisMachine));
        assert_eq!(fresh.judge(&bind(0), &own), Step::Bind { hostkey: hostkey(1), session_id: vec![7u8; 32] });
        assert_eq!(bound().judge(&bind(0), &own), Step::End(Ended::BadBind), "a second bind");
        let mut tried = Binding::default();
        tried.answered(hostkey(1), vec![7u8; 32], &[FAILURE]);
        assert_eq!(tried.judge(&bind(0), &own), Step::End(Ended::BadBind), "a second try");
    }

    /// A bind for forwarding ends the connection; so does one named a bind that
    /// is not exactly one; another extension is refused.
    #[test]
    fn a_bind_for_forwarding_or_not_whole_ends_the_connection() {
        let fresh = Binding::default();
        assert_eq!(fresh.judge(&bind(1), &[]), Step::End(Ended::Forwarding));
        assert_eq!(fresh.judge(&bind(2), &[]), Step::End(Ended::BadBind));
        let mut query = vec![EXTENSION];
        query.extend(s(b"query"));
        assert!(matches!(fresh.judge(&query, &[]), Step::Refuse(_)));
        let whole = bind(0);
        let name_end = 1 + 4 + SESSION_BIND.len();
        for cut in name_end..whole.len() {
            assert_eq!(fresh.judge(&whole[..cut], &[]), Step::End(Ended::BadBind), "cut at {cut}");
        }
        let mut longer = bind(1);
        longer.push(0);
        assert_eq!(fresh.judge(&longer, &[]), Step::End(Ended::BadBind), "a forwarding bind one byte longer");
        let mut huge = vec![EXTENSION];
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(fresh.judge(&huge, &[]), Step::Refuse(_)));
    }

    /// Once bound, only a sign-in to that very session, by the key asked to
    /// sign, is signed; an `SSHSIG` blob, arbitrary bytes, another session,
    /// another key, another service, a hostbound sign-in naming another host,
    /// or more after the request, are refused.
    #[test]
    fn only_a_sign_in_to_the_bound_session_is_signed() {
        let b = bound();
        let sid = [7u8; 32];
        assert_eq!(b.judge(&sign(&userauth_data(&sid, b"publickey", None)), &[]), Step::Pass);
        assert_eq!(b.judge(&sign(&userauth_data(&sid, b"publickey-hostbound-v00@openssh.com", Some(&hostkey(1)))), &[]), Step::Pass);
        let mut sshsig = b"SSHSIG".to_vec();
        sshsig.extend(s(b"git"));
        let wrong_service = {
            let mut v = s(&sid);
            v.push(USERAUTH_REQUEST);
            v.extend(s(b"dev"));
            v.extend(s(b"ssh-userauth"));
            v.extend(s(b"publickey"));
            v.push(1);
            v.extend(s(b"ssh-ed25519"));
            v.extend(s(&user_key()));
            v
        };
        let mut trailing = userauth_data(&sid, b"publickey", None);
        trailing.push(0);
        let mut other_key = vec![SIGN_REQUEST];
        other_key.extend(s(&hostkey(3)));
        other_key.extend(s(&userauth_data(&sid, b"publickey", None)));
        other_key.extend_from_slice(&0u32.to_be_bytes());
        for (data, what) in [
            (sshsig, "an SSHSIG blob"),
            (vec![1, 2, 3], "three bytes"),
            (userauth_data(&[8u8; 32], b"publickey", None), "another session"),
            (userauth_data(&sid, b"password", None), "another method"),
            (userauth_data(&sid, b"publickey-hostbound-v00@openssh.com", Some(&hostkey(2))), "a hostbound sign-in to another host"),
            (wrong_service, "another service"),
            (trailing, "more after the request"),
        ] {
            assert!(matches!(b.judge(&sign(&data), &[]), Step::Refuse(_)), "{what}");
        }
        assert!(matches!(b.judge(&other_key, &[]), Step::Refuse(_)), "data naming a key other than the one asked to sign");
        let mut cut = sign(&userauth_data(&sid, b"publickey", None));
        cut.pop();
        assert!(matches!(b.judge(&cut, &[]), Step::Refuse(_)), "a sign request cut short");
    }

    #[test]
    fn messages_are_read_whole_within_their_cap() {
        let mut wire = Vec::new();
        write_message(&mut wire, &[REQUEST_IDENTITIES]).unwrap();
        write_message(&mut wire, &[SIGN_REQUEST, 9, 9]).unwrap();
        let mut r = wire.as_slice();
        assert_eq!(read_message(&mut r).unwrap(), Some(vec![REQUEST_IDENTITIES]));
        assert_eq!(read_message(&mut r).unwrap(), Some(vec![SIGN_REQUEST, 9, 9]));
        assert_eq!(read_message(&mut r).unwrap(), None, "the end, between messages");
        let mut cut: &[u8] = &[0, 0];
        assert!(read_message(&mut cut).is_err());
        let mut short: &[u8] = &[0, 0, 0, 5, 1, 2];
        assert!(read_message(&mut short).is_err());
        let mut empty: &[u8] = &[0, 0, 0, 0];
        assert!(read_message(&mut empty).is_err());
        let over = ((MAX_MESSAGE + 1) as u32).to_be_bytes();
        assert!(read_message(&mut &over[..]).is_err());
        assert_eq!(FAILURE_MESSAGE, [0, 0, 0, 1, FAILURE]);
        assert_eq!(named(&[ADD_IDENTITY]), "a key added");
    }
}
