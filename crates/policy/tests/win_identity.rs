//! What a Windows program is: the matching table, and the conditions no identity
//! is given without. A program with a debugger on it, foreign code in it or a
//! signature that does not verify is none of the signed identities.

use policy::win::identity::{FileFacts, Signature, WinCode, WinIdentity};

const SHA: [u8; 32] = [7; 32];

fn microsoft_tool<'a>(path: &'a str, name: &'a str) -> WinCode<'a> {
    WinCode {
        path,
        original_name: Some(name),
        signature: Signature::Valid,
        signer: Some("Microsoft Windows"),
        microsoft: true,
        debugged: false,
        foreign_code: false,
        file: Some(FileFacts { sha256: Some(SHA), admin_only: false }),
    }
}

fn certutil() -> WinIdentity {
    WinIdentity::MicrosoftOs { original_name: "CertUtil.exe".into() }
}

fn claude() -> WinIdentity {
    WinIdentity::Publisher("Anthropic, PBC".into())
}

fn file(path: &str) -> WinIdentity {
    WinIdentity::File { path: path.into(), sha256: SHA }
}

fn signed_by<'a>(signer: &'a str, path: &'a str) -> WinCode<'a> {
    WinCode { signer: Some(signer), microsoft: false, original_name: None, ..microsoft_tool(path, "") }
}

fn on_disk<'a>(path: &'a str, admin_only: bool, sha: Option<[u8; 32]>) -> WinCode<'a> {
    WinCode { signature: Signature::Unsigned, signer: None, microsoft: false, original_name: None, file: Some(FileFacts { sha256: sha, admin_only }), ..microsoft_tool(path, "") }
}

/// The table: an identity, the program, and whether it is that identity.
#[test]
fn the_matching_table() {
    let sys = r"C:\Windows\System32\certutil.exe";
    let temp = r"C:\Users\dev\AppData\Local\Temp\cu.exe";
    let unsigned_namesake = WinCode { signature: Signature::Unsigned, signer: None, microsoft: false, ..microsoft_tool(temp, "CertUtil.exe") };
    let rows: Vec<(&str, WinIdentity, WinCode, bool)> = vec![
        ("a system tool", certutil(), microsoft_tool(sys, "CertUtil.exe"), true),
        ("a Microsoft-signed copy in Temp, renamed", certutil(), microsoft_tool(temp, "CertUtil.exe"), true),
        ("the name in any case", certutil(), microsoft_tool(temp, "CERTUTIL.EXE"), true),
        ("an unsigned file that says it is certutil", certutil(), unsigned_namesake, false),
        ("a signature that does not verify", certutil(), WinCode { signature: Signature::Invalid, ..microsoft_tool(sys, "CertUtil.exe") }, false),
        ("signed, not by Microsoft, saying it is certutil", certutil(), WinCode { microsoft: false, signer: Some("Contoso Ltd"), ..microsoft_tool(temp, "CertUtil.exe") }, false),
        ("Microsoft's, another tool", certutil(), microsoft_tool(sys, "bitsadmin.exe"), false),
        ("Microsoft's, no original name", certutil(), WinCode { original_name: None, ..microsoft_tool(sys, "") }, false),
        ("a publisher, the same", claude(), signed_by("Anthropic, PBC", r"C:\Users\dev\.local\bin\claude.exe"), true),
        ("a publisher, another signer", claude(), signed_by("Anthropic Labs", r"C:\Users\dev\.local\bin\claude.exe"), false),
        ("a publisher, another case", claude(), signed_by("anthropic, pbc", r"C:\x\claude.exe"), false),
        ("a publisher, a longer name", claude(), signed_by("Anthropic, PBC and Co", r"C:\x\claude.exe"), false),
        ("a publisher, unsigned", claude(), WinCode { signature: Signature::Unsigned, signer: None, ..signed_by("Anthropic, PBC", r"C:\x\claude.exe") }, false),
        ("a publisher, an invalid signature that names it", claude(), WinCode { signature: Signature::Invalid, ..signed_by("Anthropic, PBC", r"C:\x\claude.exe") }, false),
        ("a publisher, no signer read", claude(), WinCode { signer: None, ..signed_by("Anthropic, PBC", r"C:\x\claude.exe") }, false),
        ("a file, in a place only administrators write", file(r"C:\Program Files\Git\cmd\git.exe"), on_disk(r"C:\Program Files\Git\cmd\git.exe", true, Some(SHA)), true),
        ("a file, spelled another way", file(r"C:\Program Files\Git\cmd\git.exe"), on_disk("c:/program files/git/cmd/GIT.EXE", true, Some(SHA)), true),
        ("a file, in a place an account can write", file(r"C:\Program Files\Git\cmd\git.exe"), on_disk(r"C:\Program Files\Git\cmd\git.exe", false, Some(SHA)), false),
        ("a copy of the same bytes elsewhere", file(r"C:\Program Files\Git\cmd\git.exe"), on_disk(r"C:\Users\dev\git.exe", true, Some(SHA)), false),
        ("the same place, other contents", file(r"C:\Program Files\Git\cmd\git.exe"), on_disk(r"C:\Program Files\Git\cmd\git.exe", true, Some([8; 32])), false),
        ("a file, no digest taken", file(r"C:\Program Files\Git\cmd\git.exe"), on_disk(r"C:\Program Files\Git\cmd\git.exe", true, None), false),
        ("a file, nothing read of it", file(r"C:\Program Files\Git\cmd\git.exe"), WinCode { file: None, ..on_disk(r"C:\Program Files\Git\cmd\git.exe", true, Some(SHA)) }, false),
        ("nothing known", certutil(), WinCode::UNKNOWN, false),
    ];
    for (what, id, code, want) in &rows {
        assert_eq!(id.matches(code), *want, "{what}");
    }
    assert!(rows.iter().filter(|r| r.3).count() >= 5 && rows.iter().filter(|r| !r.3).count() >= 10, "both ways are shown");
}

/// A copy in a folder an account can write is not the file, whatever else holds.
#[test]
fn a_copy_where_an_account_can_write_is_not_the_file() {
    let id = file(r"C:\Users\Public\tools\git.exe");
    let there = on_disk(r"C:\Users\Public\tools\git.exe", false, Some(SHA));
    assert!(!id.matches(&there));
    assert!(id.matches(&WinCode { file: Some(FileFacts { admin_only: true, sha256: Some(SHA) }), ..there }), "the same, once only administrators write it");
}

/// Every combination of what is read, for each identity: a debugger or foreign
/// code means none matches, and a signature that is not valid means neither
/// signed identity does, however the rest stands.
#[test]
fn a_debugger_or_an_invalid_signature_never_matches() {
    let ids = [certutil(), claude(), file(r"C:\Program Files\Git\cmd\git.exe")];
    let mut total = 0u32;
    let mut matched = 0u32;
    for bits in 0u32..1 << 9 {
        let on = |i: u32| bits & (1 << i) != 0;
        let code = WinCode {
            path: if on(0) { r"C:\Program Files\Git\cmd\git.exe" } else { r"C:\Users\dev\git.exe" },
            original_name: on(1).then_some("CertUtil.exe"),
            signature: match (on(2), on(3)) {
                (true, _) => Signature::Valid,
                (false, true) => Signature::Invalid,
                (false, false) => Signature::Unsigned,
            },
            signer: on(4).then_some("Anthropic, PBC"),
            microsoft: on(5),
            debugged: on(6),
            foreign_code: on(7),
            file: on(8).then_some(FileFacts { sha256: Some(SHA), admin_only: on(0) }),
        };
        for id in &ids {
            total += 1;
            let m = id.matches(&code);
            matched += u32::from(m);
            if code.debugged || code.foreign_code {
                assert!(!m, "{id:?} matched code with a debugger or foreign code in it: {code:?}");
            }
            if code.signature != Signature::Valid && !matches!(id, WinIdentity::File { .. }) {
                assert!(!m, "{id:?} matched a signature that is not valid: {code:?}");
            }
        }
    }
    assert_eq!(total, 3 * 512);
    assert!(matched > 0 && matched < total, "the table is not all one way: {matched} of {total}");
}

/// Taking away any one thing a match rests on takes the match away.
#[test]
fn each_condition_of_a_match_is_needed() {
    let sys = r"C:\Windows\System32\certutil.exe";
    let ms = microsoft_tool(sys, "CertUtil.exe");
    assert!(certutil().matches(&ms));
    for (what, broken) in [
        ("signature", WinCode { signature: Signature::Invalid, ..ms }),
        ("signer is Microsoft", WinCode { microsoft: false, ..ms }),
        ("original name", WinCode { original_name: Some("other.exe"), ..ms }),
        ("no debugger", WinCode { debugged: true, ..ms }),
        ("nothing foreign loaded", WinCode { foreign_code: true, ..ms }),
    ] {
        assert!(!certutil().matches(&broken), "{what}");
    }
    let id = file(r"C:\Program Files\Git\cmd\git.exe");
    let on = on_disk(r"C:\Program Files\Git\cmd\git.exe", true, Some(SHA));
    assert!(id.matches(&on));
    for (what, broken) in [
        ("administrators alone write it", WinCode { file: Some(FileFacts { admin_only: false, sha256: Some(SHA) }), ..on }),
        ("its digest", WinCode { file: Some(FileFacts { admin_only: true, sha256: Some([1; 32]) }), ..on }),
        ("its place", WinCode { path: r"C:\Program Files\Git\cmd\git2.exe", ..on }),
        ("no debugger", WinCode { debugged: true, ..on }),
        ("nothing foreign loaded", WinCode { foreign_code: true, ..on }),
    ] {
        assert!(!id.matches(&broken), "{what}");
    }
}

/// A program of another publisher loads the system's own libraries, so that is no
/// foreign code: the sensor says none, and the publisher is known by it; and a file
/// that Microsoft signed for a vendor is not Microsoft's own, whatever name the vendor
/// gave it.
#[test]
fn a_publishers_program_and_a_vendors_file_that_microsoft_signed() {
    let publisher = signed_by("Anthropic, PBC", r"C:\Users\dev\.local\bin\claude.exe");
    assert!(!publisher.foreign_code && claude().matches(&publisher), "only the system's own libraries loaded");
    assert!(!claude().matches(&WinCode { foreign_code: true, ..publisher }), "a module the account wrote");
    let vendors = WinCode { microsoft: false, signer: Some("Microsoft Windows Hardware Compatibility Publisher"), ..microsoft_tool(r"C:\Temp\x.exe", "CertUtil.exe") };
    assert!(!certutil().matches(&vendors), "signed by Microsoft for a vendor, and named by the vendor");
}
