//! What a Windows program is, by what the machine says of its file and its
//! process, for the allowances that hang on identity: a credential's own tool,
//! an agent's own process, a system tool that is the tool wherever it sits.
//!
//! Sources, from Microsoft Learn: `WinVerifyTrust` (`windows/win32/api/wintrust/`),
//! which returns zero only where the subject is trusted and which the service
//! calls; the `StringFileInfo` block (`windows/win32/menurc/`), whose
//! `OriginalFilename` names a file as it was made and so lets a program tell
//! whether it was renamed; and `CheckRemoteDebuggerPresent`
//! (`windows/win32/api/debugapi/`), for a debugger in another process. That the
//! sensor can read each fact on every build is for the probes: which signer
//! name a catalog-signed Microsoft file gives, and whether a file's folders can
//! all be read for who may write them, are unverified.
//!
//! Policy only compares the facts the sensor gives. It never reads a file.
//! Every identity needs the same of the process: no debugger in another process
//! and nothing of the account's loaded into it, since either can change the code
//! that runs, which the signature and the digest do not cover.

use super::names;
use super::path::{self, Facts};

/// What `WinVerifyTrust` said of the file's signature, embedded or by catalog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signature {
    /// It returned zero: the file is as it was signed, and the signer is trusted.
    Valid,
    /// There is a signature and it was not verified, or it is verified but not
    /// trusted.
    Invalid,
    /// There is none.
    Unsigned,
}

/// What the file is on disk, where an identity names its file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileFacts {
    /// The SHA-256 of its contents, as the service computed it; None where it
    /// computed none.
    pub sha256: Option<[u8; 32]>,
    /// Whether the file and every folder above it can be written by none but
    /// administrators, SYSTEM and TrustedInstaller, so that only they could have
    /// put it there or changed it. False where any of that could not be read.
    pub admin_only: bool,
}

/// A running program, by what the sensor and the service read of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WinCode<'a> {
    /// The image's path, as the sensor gave it.
    pub path: &'a str,
    /// The `OriginalFilename` of its version resource, if it has one.
    pub original_name: Option<&'a str>,
    pub signature: Signature,
    /// The signer's name, read only where the signature is valid.
    pub signer: Option<&'a str>,
    /// Whether the file is Microsoft's own: the signature is valid and its chain
    /// ends at a Microsoft production root, with Microsoft Windows or Microsoft
    /// Corporation as the signer, as the service reads the certificate chain. A
    /// vendor's file that Microsoft signs for it, a driver's catalogue, is not it:
    /// the vendor chose its original file name. Unverified: how the service tells
    /// the two apart on every build.
    pub microsoft: bool,
    /// Whether another process is debugging it.
    pub debugged: bool,
    /// Whether code that an account could have written is loaded in it: a
    /// module from a folder the account can write, or one signed by neither the
    /// program's own signer nor Microsoft's, since every program loads the
    /// system's own libraries. Without that last clause no program of another
    /// publisher could ever be known by it. Unverified how the service reads it.
    pub foreign_code: bool,
    pub file: Option<FileFacts>,
}

impl WinCode<'_> {
    /// Code nothing is known about: it is no identity.
    pub const UNKNOWN: WinCode<'static> =
        WinCode { path: "", original_name: None, signature: Signature::Unsigned, signer: None, microsoft: false, debugged: false, foreign_code: false, file: None };

    /// Whether the running code can be taken for what its file and signature
    /// say: nothing is debugging it and nothing foreign is loaded in it.
    fn trustworthy(&self) -> bool {
        !self.debugged && !self.foreign_code
    }

    fn valid(&self) -> bool {
        self.signature == Signature::Valid
    }
}

/// How a program is recognised.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WinIdentity {
    /// A program Microsoft signs, named by the file name it was made with, so
    /// that a copy anywhere is the program and an unsigned file of the same
    /// name is not.
    MicrosoftOs { original_name: String },
    /// A program signed, and verified, by this signer, by the name exactly as
    /// the certificate gives it. A name is no more than the certificate says:
    /// another holder of that name is another program here.
    Publisher(String),
    /// The program in exactly this file, whose contents have this SHA-256. It
    /// matches only while the file and every folder above it can be written by
    /// none but administrators, SYSTEM and TrustedInstaller, so a copy where an
    /// account can write is not it. Where no signature names the program.
    File { path: String, sha256: [u8; 32] },
}

impl WinIdentity {
    /// Whether `code` is this identity, with code that can be trusted for this
    /// process right now. A debugger, or foreign code, means no identity at all;
    /// an invalid or missing signature means neither of the signed ones.
    pub fn matches(&self, code: &WinCode<'_>) -> bool {
        if !code.trustworthy() {
            return false;
        }
        match self {
            WinIdentity::MicrosoftOs { original_name } => {
                code.valid() && code.microsoft && code.original_name.is_some_and(|n| names::fold(n) == names::fold(original_name))
            }
            WinIdentity::Publisher(name) => code.valid() && code.signer == Some(name.as_str()),
            WinIdentity::File { path: want, sha256 } => code.file.is_some_and(|f| {
                f.admin_only && f.sha256 == Some(*sha256) && path::same_place(code.path, want, &Facts::default())
            }),
        }
    }
}
