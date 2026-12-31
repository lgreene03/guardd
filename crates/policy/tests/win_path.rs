//! The Windows path model: each spelling traced to a rule in Microsoft's
//! naming documentation, and the property that no spelling reads as fewer
//! places than the file system would take it for.

#[path = "../../model/src/fuzz.rs"]
mod fuzz;

use policy::win::names;
use policy::win::path::{Facts, MAX_DEPTH, Parsed, Why, EXPANDED_DEPTH, MAX_READINGS, parse, parse_with, same_place};

/// The pages the rules come from, under learn.microsoft.com/en-us/.
const NAMING: &str = "windows/win32/fileio/naming-a-file";
const MAXPATH: &str = "windows/win32/fileio/maximum-file-path-limitation";
const STREAMS: &str = "windows/win32/fileio/file-streams";
const FORMATS: &str = "dotnet/standard/io/file-path-formats";
const WSL: &str = "windows/wsl/filesystems";
const SHORT: &str = "windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlgenerate8dot3name";
const GLOBAL_NAMES: &str = "windows-hardware/drivers/kernel/local-and-global-ms-dos-device-names";
const NT_PATH: &str = "archive/blogs/jeremykuhne/dos-to-nt-a-paths-journey";
const SHARES: &str = "previous-versions/windows/it-pro/windows-server-2003/cc775533(v=ws.10)";
const INET_ADDR: &str = "windows/win32/api/winsock2/nf-winsock2-inet_addr";
const IPV6_UNC: &str = "devblogs.microsoft.com/oldnewthing/20100915-00";
/// A spelling no page opened shows: kept, and said so.
const UNVERIFIED: &str = "unverified";

fn facts() -> Facts {
    Facts {
        volumes: vec![("harddiskvolume3".into(), 'c'), ("volume{b75e2c83-0000-0000-0000-602f00000000}".into(), 'c')],
        machine: vec!["devbox".into()],
    }
}

enum Want {
    Same(&'static str),
    Different(&'static str),
    Wsl(&'static str, &'static str),
    Device(&'static str),
    Pipe(&'static str),
    Unplaced(Why),
}

struct Row {
    input: &'static str,
    want: Want,
    source: String,
}

const B: &str = r"C:\Users\dev\.aws\credentials";
const U: &str = r"\\server\share\a\b";
const W: &str = r"C:\Windows\System32\config\SAM";

fn same_w() -> Want {
    Want::Same(W)
}

fn rows() -> Vec<Row> {
    let mut rows = Vec::new();
    let mut add = |input: &'static str, want: Want, page: &str, rule: &str| rows.push(Row { input, want, source: format!("{page}: {rule}") });
    let same = |p: &'static str| Want::Same(p);
    // A drive path, and the spellings of it.
    add(B, same(B), NAMING, "Fully Qualified vs. Relative Paths, a disk designator with a backslash");
    add(r"c:\Users\dev\.aws\credentials", same(B), NAMING, "Naming Conventions, drive letters are case-insensitive");
    add("C:/Users/dev/.aws/credentials", same(B), MAXPATH, r#"file I/O functions convert / to \"#);
    add(r"C:\Users/dev\.aws/credentials", same(B), FORMATS, "Canonicalize separators");
    add(r"C:\\Users\\dev\\.aws\\credentials", same(B), FORMATS, "Canonicalize separators, a series is collapsed");
    add(r"C:\Users\\\dev\.aws\credentials", same(B), FORMATS, "Canonicalize separators, a series is collapsed");
    add(r"C:\Users\dev\.aws\credentials\", same(B), FORMATS, "Trim characters, a path that ends in a separator");
    add(r"C:\Users\dev\.aws\credentials\\\", same(B), FORMATS, "Canonicalize separators");
    add(r"C:\USERS\DEV\.AWS\CREDENTIALS", same(B), NAMING, "Naming Conventions, do not assume case sensitivity");
    add(r"c:\users\dev\.aws\credentials", same(B), NAMING, "Naming Conventions, do not assume case sensitivity");
    add(r"C:\uSeRs\DeV\.AwS\CrEdEnTiAlS", same(B), FORMATS, "Case and the Windows file system");
    add(r"C:\Users\dev\.aws\CREDENTIALS", same(B), FORMATS, "Case and the Windows file system");
    // Relative components.
    add(r"C:\Users\dev\.\.aws\credentials", same(B), FORMATS, "Evaluate relative components, a single period");
    add(r"C:\Users\.\dev\.aws\.\credentials", same(B), FORMATS, "Evaluate relative components, a single period");
    add(r"C:\.\Users\dev\.aws\credentials", same(B), FORMATS, "Evaluate relative components, a single period");
    add(r"C:\Users\dev\x\..\.aws\credentials", same(B), FORMATS, "Evaluate relative components, a double period");
    add(r"C:\Users\dev\.aws\..\.aws\credentials", same(B), FORMATS, "Evaluate relative components, a double period");
    add(r"C:\Users\x\..\dev\.aws\credentials", same(B), FORMATS, "Evaluate relative components, a double period");
    add(r"C:\..\Users\dev\.aws\credentials", same(B), FORMATS, "Evaluate relative components, parents are not removed past the root");
    add(r"C:\..\..\Users\dev\.aws\credentials", same(B), FORMATS, "Evaluate relative components, parents are not removed past the root");
    add(r"C:\Users\dev\.aws\credentials\.", same(B), FORMATS, "Evaluate relative components, a single period");
    add(r"C:\Users\dev\.aws\credentials\x\..", same(B), FORMATS, "Evaluate relative components, a double period");
    add(r"C:\Users\dev\.aws\credentials\x\..\.", same(B), FORMATS, "Evaluate relative components");
    // Trailing periods and spaces.
    add(r"C:\Users\dev\.aws\credentials.", same(B), FORMATS, "Trim characters, all trailing periods and spaces are removed");
    add(r"C:\Users\dev\.aws\credentials ", same(B), FORMATS, "Trim characters, all trailing periods and spaces are removed");
    add(r"C:\Users\dev\.aws\credentials. .", same(B), FORMATS, "Trim characters, all trailing periods and spaces are removed");
    add(r"C:\Users\dev\.aws\credentials...", same(B), FORMATS, "Trim characters, all trailing periods and spaces are removed");
    add(r"C:\Users\dev\.aws.\credentials", same(B), FORMATS, "Trim characters, a segment that ends in a single period");
    add(r"C:\Users\dev\.aws \credentials", same(B), UNVERIFIED, "the model's superset: Win32 trims a trailing space of a component at the end of the path only, so one before a separator may be kept, and the name is read both ways");
    add(r"C:\Users.\dev.\.aws.\credentials.", same(B), FORMATS, "Trim characters");
    add(r"C:\Users\dev\.aws\credentials\. .", same(B), FORMATS, "Trim characters, a last segment of periods and spaces is removed whole");
    add(r"C:\Users\dev\.aws\credentials\...", same(B), FORMATS, "Trim characters, all trailing periods are removed");
    add(r"C:\Users\dev\.aws\credentials\. \x\..", same(B), FORMATS, "Evaluate relative components, then trim characters");
    // Streams.
    add(r"C:\Users\dev\.aws\credentials::$DATA", same(B), STREAMS, "Naming Conventions for Streams, filename::$DATA is the file");
    add(r"C:\Users\dev\.aws\credentials:s", same(B), STREAMS, "Naming Conventions for Streams, filename:stream name");
    add(r"C:\Users\dev\.aws\credentials:s:$DATA", same(B), STREAMS, "Naming Conventions for Streams, filename:stream name:stream type");
    add(r"C:\Users\dev\.aws\credentials:$DATA", same(B), STREAMS, "Naming Conventions for Streams, $DATA is a legal stream name");
    add(r"C:\Users\dev\.aws\credentials:$DATA:$DATA", same(B), STREAMS, "Naming Conventions for Streams, sample:$DATA:$DATA");
    add(r"C:\Users\dev\.aws::$INDEX_ALLOCATION\credentials", same(B), STREAMS, "Stream Types, DirName::$INDEX_ALLOCATION is the directory");
    add(r"C:\Users\dev\.aws:$I30:$INDEX_ALLOCATION\credentials", same(B), STREAMS, "Stream Types, DirName:$I30:$INDEX_ALLOCATION is the directory");
    add(r"C:\Users\dev::$INDEX_ALLOCATION\.aws::$INDEX_ALLOCATION\credentials", same(B), STREAMS, "Stream Types, DirName::$INDEX_ALLOCATION");
    add(r"C:\Users\dev\.aws\credentials:a stream:$DATA", same(B), STREAMS, "Naming Conventions for Streams, spaces are legal in a stream name");
    // 8.3 aliases.
    add(r"C:\Users\dev\AWS~1\CREDEN~1", same(B), NAMING, "Short vs. Long Names, a tilde in each component too long for 8.3");
    add(r"C:\USERS\DEV\AWS~1\CREDEN~1", same(B), SHORT, "an alias is in upper case, leading periods skipped");
    add(r"C:\Users\dev\aws~1\creden~1", same(B), NAMING, "Short vs. Long Names, the case of an alias");
    add(r"C:\Users\dev\.aws\CREDEN~1", same(B), NAMING, "Short vs. Long Names, one component an alias");
    add(r"C:\Users\dev\AWS~1\credentials", same(B), NAMING, "Short vs. Long Names, one component an alias");
    add(r"C:\Users\dev\AWS~2\CREDEN~3", same(B), SHORT, "the mapping of a long name to a short one is nondeterministic");
    add(r"C:\Users\dev\AWS~1\CREDEN~1:s:$DATA", same(B), NAMING, "Short vs. Long Names, with a stream");
    add(r"C:\Users\dev\AWS~1.\CREDEN~1.", same(B), FORMATS, "Trim characters, with an alias");
    // The prefixes that turn normalisation off or name the device.
    add(r"\\?\C:\Users\dev\.aws\credentials", same(B), NAMING, r#"Win32 File Namespaces, the \\?\ prefix"#);
    add(r"\\?\c:\users\dev\.aws\credentials", same(B), NAMING, r#"Win32 File Namespaces, the \\?\ prefix and case"#);
    add(r"\\.\C:\Users\dev\.aws\credentials", same(B), FORMATS, r#"DOS device paths, \\.\C:\Test\Foo.txt"#);
    add("//?/C:/Users/dev/.aws/credentials", same(B), FORMATS, "DOS device paths, either separator is read");
    add(r"\\?\C:\Users\dev\x\..\.aws\credentials", same(B), NAMING, r#"Win32 File Namespaces, \\?\ allows .. in the name: read as both"#);
    add(r"\\?\C:\Users\dev\.\.aws\credentials", same(B), NAMING, r#"Win32 File Namespaces, \\?\ allows . in the name: read as both"#);
    add(r"\\?\C:\Users\dev\.aws\credentials.", same(B), FORMATS, "Skip normalization, hidden. is only reachable so: read as both");
    add(r"\\?\C:\Users\dev\.aws\credentials ", same(B), FORMATS, "Skip normalization: read as both");
    add(r"\\?\C:\Users\dev\AWS~1\CREDEN~1", same(B), NAMING, r#"Short vs. Long Names, behind the \\?\ prefix"#);
    add(r"\\.\C:\Users\dev\.aws\credentials::$DATA", same(B), STREAMS, "DOS device paths, with a stream");
    add(r"\\?\C:\\Users\\dev\\.aws\\credentials", same(B), FORMATS, "Canonicalize separators: read as both");
    add(r"\??\C:\Users\dev\.aws\credentials", same(B), UNVERIFIED, "the NT form of the DOS device path");
    add(r"\GLOBAL??\C:\Users\dev\.aws\credentials", same(B), UNVERIFIED, "NT Namespaces names Global?? as the Win32 directory; this spelling is not shown");
    add(r"\DosDevices\C:\Users\dev\.aws\credentials", same(B), UNVERIFIED, "the NT name of the DOS device directory");
    add(r"\Device\HarddiskVolume3\Users\dev\.aws\credentials", same(B), NAMING, r#"NT Namespaces, \Device\HarddiskVolume1 is a volume's device object"#);
    add(r"\DEVICE\HARDDISKVOLUME3\USERS\DEV\.AWS\CREDENTIALS", same(B), NAMING, "NT Namespaces and case");
    add(r"\Device\HarddiskVolume7\Users\dev\.aws\credentials", same(B), NAMING, "NT Namespaces: a volume the machine does not map could be any drive");
    add(r"\\?\GLOBALROOT\Device\HarddiskVolume3\Users\dev\.aws\credentials", same(B), NAMING, r#"NT Namespaces, the \\?\GLOBALROOT prefix"#);
    add(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy2\Users\dev\.aws\credentials", same(B), UNVERIFIED, "a shadow copy is judged as the live file; the form of its name is not shown");
    add(r"\\?\Volume{b75e2c83-0000-0000-0000-602f00000000}\Users\dev\.aws\credentials", same(B), FORMATS, "DOS device paths, a volume by its GUID");
    add(r"\\.\Volume{b75e2c83-0000-0000-0000-602f00000000}\Users\dev\.aws\credentials", same(B), FORMATS, "DOS device paths, a volume by its GUID");
    add(r"\\?\Volume{00000000-1111-2222-3333-444444444444}\Users\dev\.aws\credentials", same(B), FORMATS, "DOS device paths: a volume the machine does not map could be any drive");
    add(r"\Users\dev\.aws\credentials", same(B), FORMATS, "Traditional DOS paths, relative from the root of the current drive");
    // This machine's own drive through a UNC path.
    add(r"\\localhost\c$\Users\dev\.aws\credentials", same(B), FORMATS, r#"Example: Ways to refer to the same file, \\LOCALHOST\c$\"#);
    add(r"\\127.0.0.1\C$\Users\dev\.aws\credentials", same(B), FORMATS, r#"Example: Ways to refer to the same file, \\127.0.0.1\c$\"#);
    add(r"\\LOCALHOST\c$\Users\dev\.aws\credentials", same(B), FORMATS, "Example: Ways to refer to the same file");
    add(r"\\?\UNC\localhost\c$\Users\dev\.aws\credentials", same(B), FORMATS, r#"DOS device paths, a UNC path behind \\?\UNC\"#);
    add(r"\\.\UNC\LOCALHOST\c$\Users\dev\.aws\credentials", same(B), FORMATS, r#"Example: Ways to refer to the same file, \\.\UNC\LOCALHOST\c$\"#);
    add(r"\\devbox\C$\Users\dev\.aws\credentials", same(B), FORMATS, r#"UNC paths, \\system07\C$\ is the root of C: on system07 (this machine's name from the sensor)"#);
    add(r"\\DEVBOX\c$\Users\dev\.aws\credentials", same(B), FORMATS, "UNC paths and case");
    add(r"\\::1\c$\Users\dev\.aws\credentials", same(B), UNVERIFIED, "the IPv6 loopback as a server name");
    // The object manager's own spellings: links in front of the letter, a volume by another name, a device
    // this model does not know, and the Windows folder by its link.
    add(r"\DosDevices\Global\C:\Users\dev\.aws\credentials", same(B), GLOBAL_NAMES, r"the global DOS devices directory is available as \DosDevices\Global");
    add(r"\\.\Global\C:\Users\dev\.aws\credentials", same(B), UNVERIFIED, r"the Global link in front of a drive letter");
    add(r"\\?\Global\C:\Users\dev\.aws\credentials", same(B), UNVERIFIED, r"the Global link in front of a drive letter");
    add(r"\??\Global\C:\Users\dev\.aws\credentials", same(B), UNVERIFIED, r"the Global link in front of a drive letter");
    add(r"\\?\GLOBALROOT\??\C:\Users\dev\.aws\credentials", same(B), UNVERIFIED, r"GLOBALROOT is the root of the object manager's namespace, and \?? the directory of letters");
    add(r"\\?\GLOBALROOT\GLOBAL??\C:\Users\dev\.aws\credentials", same(B), UNVERIFIED, "GLOBALROOT, then the global directory of letters");
    add(r"\\?\GLOBALROOT\DosDevices\C:\Users\dev\.aws\credentials", same(B), UNVERIFIED, "GLOBALROOT, then the DosDevices directory");
    add(r"\\.\GLOBALROOT\Global\Global\C:\Users\dev\.aws\credentials", same(B), UNVERIFIED, "a chain of links");
    add(r"\GLOBAL??\Global\c:\users\dev\.aws\credentials", same(B), UNVERIFIED, "a link and case");
    add(r"\\?\HarddiskVolume4\Users\dev\.aws\credentials", same(B), NT_PATH, r"\\?\HarddiskVolume4\ is a form of the same file as C:\ (a volume this machine does not map could be any drive)");
    add(r"\\?\Harddisk0Partition2\Users\dev\.aws\credentials", same(B), NT_PATH, r"\\?\Harddisk0Partition2\ is a form of the same file");
    add(r"\\?\GLOBALROOT\Device\Harddisk0\Partition2\Users\dev\.aws\credentials", same(B), NT_PATH, r"\\?\GLOBALROOT\Device\Harddisk0\Partition2\ is a form of the same file");
    add(r"\Device\Harddisk0\Partition2\Users\dev\.aws\credentials", same(B), NT_PATH, "the device of a partition, by the same page");
    add(r"\Device\Volume3\Users\dev\.aws\credentials", same(B), UNVERIFIED, "the device of a volume of another kind: any device with a path after it is every volume's");
    add(r"\\.\BootPartition\Users\dev\.aws\credentials", same(B), UNVERIFIED, "a link to a volume by a name this model does not know");
    add(r"\Device\Mup\localhost\c$\Users\dev\.aws\credentials", same(B), NT_PATH, r"\\?\GLOBALROOT\Device\Mup\C$\ is a form of the same file");
    add(r"\Device\LanmanRedirector\;Z:0000000000012345\localhost\c$\Users\dev\.aws\credentials", same(B), UNVERIFIED, "the redirector's own components before the server");
    add(r"\Device\Mup\;LanmanRedirector\;Z:0000000000012345\127.0.0.1\c$\Users\dev\.aws\credentials", same(B), UNVERIFIED, "the provider's and the redirector's own components before the server");
    // This machine by any address, and its administrative shares.
    add(r"\\127.1\c$\Users\dev\.aws\credentials", same(B), INET_ADDR, "an address of two parts: 127.1 is 127.0.0.1");
    add(r"\\2130706433\c$\Users\dev\.aws\credentials", same(B), INET_ADDR, "an address of one part fills all four bytes");
    add(r"\\0x7f000001\C$\Users\dev\.aws\credentials", same(B), INET_ADDR, "an address in hexadecimal");
    add(r"\\017700000001\C$\Users\dev\.aws\credentials", same(B), INET_ADDR, "an address in octal");
    add(r"\\127.0.0.2\C$\Users\dev\.aws\credentials", same(B), INET_ADDR, "the loopback range is 127.0.0.0/8: unverified as the range");
    add(r"\\0--1.ipv6-literal.net\c$\Users\dev\.aws\credentials", same(B), IPV6_UNC, "colons as hyphens: ::1 is 0--1");
    add(r"\\[::1]\c$\Users\dev\.aws\credentials", same(B), UNVERIFIED, "the IPv6 loopback in brackets");
    add(r"\\devbox.corp.example\c$\Users\dev\.aws\credentials", same(B), UNVERIFIED, "this machine's host name in its domain");
    add(r"\\localhost\c$\Users\dev\.aws\credentials\", same(B), FORMATS, "Trim characters");
    add(r"\\localhost\C$\Windows\System32\config\SAM", same_w(), SHARES, "drive letter$ connects to the root of the drive");
    add(r"\\localhost\ADMIN$\System32\config\SAM", same_w(), SHARES, "ADMIN$ is the system root, the directory the operating system is installed in");
    add(r"\\127.1\admin$\System32\config\SAM", same_w(), SHARES, "ADMIN$ is the system root");
    add(r"\\?\UNC\localhost\ADMIN$\System32\config\SAM", same_w(), SHARES, "ADMIN$ is the system root");
    add(r"\SystemRoot\System32\config\SAM", same_w(), UNVERIFIED, r"\SystemRoot is the Windows folder in the object manager");
    add(r"\\?\GLOBALROOT\SystemRoot\System32\config\SAM", same_w(), UNVERIFIED, r"\SystemRoot is the Windows folder in the object manager");
    add(r"\\devbox\admin$\system32\config\sam", same_w(), SHARES, "ADMIN$ and case");
    // What is not that place.
    for (input, rule) in [
        (r"C:\Users\dev\.awsx\credentials", "a name is compared whole"),
        (r"C:\Users\dev\.aws\credentials2", "a name is compared whole"),
        (r"C:\Users\dev2\.aws\credentials", "a name is compared whole"),
        (r"D:\Users\dev\.aws\credentials", "Naming Conventions, D:\\ and C:\\ are different volumes"),
        (r"C:\Users\dev\.aws", "a path is its components"),
        (r"C:\Users\dev\.aws\credentials\x", "a path is its components"),
        (r"C:\Users\dev\x\.aws\credentials", "a path is its components"),
        (r"C:\Users\dev\...\.aws\credentials", "Trim characters, a segment of three or more periods is a name"),
        (r"C:\Users\dev\.aws\credentials\..\config", "Evaluate relative components"),
        (r"C:\Users\dev\.aws\credentials\..\..\credentials", "Evaluate relative components"),
        (r"C:\Users\dev\AWSX~1\CREDEN~1", "an alias is a prefix of the long name, never more"),
        (r"C:\Users\dev\AWS~1\OTHER~1", "an alias is a prefix of the long name"),
        (r"\\otherbox\c$\Users\dev\.aws\credentials", "UNC paths, another machine's drive is not this one's"),
        (r"\\server\share\Users\dev\.aws\credentials", "UNC paths, a share is not a drive"),
        (r"\\otherbox\admin$\System32\config\SAM", "ADMIN$ of another machine is not this one's Windows folder"),
        (r"\\127.0.0.1\c$\Users\dev\.aws\config", "a name is compared whole"),
        (r"\\128.0.0.1\c$\Users\dev\.aws\credentials", "an address outside the loopback range is not this machine"),
        (r"\\0--2.ipv6-literal.net\c$\Users\dev\.aws\credentials", "::2 is not this machine"),
        (r"\\other.corp.example\c$\Users\dev\.aws\credentials", "a name that does not begin with this machine's"),
        (r"C:\Users\dev\.aws\.credentials", "a name is compared whole"),
        (r"\\?\C:\Users\dev\.aws\credentials\..\x", "Evaluate relative components"),
    ] {
        add(input, Want::Different(B), FORMATS, rule);
    }
    // A UNC path.
    let same_u = || Want::Same(U);
    add(r"\\server\share\a\b", same_u(), FORMATS, r#"UNC paths, \\Server2\Share\Test\Foo.txt"#);
    add(r"\\SERVER\SHARE\A\B", same_u(), NAMING, "Naming Conventions, do not assume case sensitivity");
    add("//server/share/a/b", same_u(), MAXPATH, r#"file I/O functions convert / to \"#);
    add(r"\\server\share\a\.\b", same_u(), FORMATS, "Evaluate relative components");
    add(r"\\server\share\x\..\a\b", same_u(), FORMATS, "UNC paths may include relative segments");
    add(r"\\server\share\..\..\a\b", same_u(), FORMATS, "Evaluate relative components, never past the server and share");
    add(r"\\?\UNC\server\share\a\b", same_u(), MAXPATH, r#"the \\?\UNC\ prefix"#);
    add(r"\\.\UNC\server\share\a\b", same_u(), FORMATS, r#"DOS device paths, \\.\UNC\Server\Share"#);
    add(r"\\?\unc\Server\Share\a\b", same_u(), FORMATS, "DOS device paths and case");
    add(r"\??\UNC\server\share\a\b", same_u(), UNVERIFIED, "the NT form of the UNC prefix");
    add(r"\Device\Mup\server\share\a\b", same_u(), UNVERIFIED, "the device of the UNC provider");
    add(r"\\server\share\a\b.", same_u(), FORMATS, "Trim characters");
    add(r"\\server\share\a\b\", same_u(), FORMATS, "Trim characters");
    add(r"\\server\share\a\b::$DATA", same_u(), STREAMS, "Naming Conventions for Streams");
    add(r"\\?\UNC\server\share\a\b:s", same_u(), STREAMS, "Naming Conventions for Streams");
    add(r"\\server\share2\a\b", Want::Different(U), FORMATS, "UNC paths, the share is part of the volume");
    add(r"\\server2\share\a\b", Want::Different(U), FORMATS, "UNC paths, the server is part of the volume");
    add(r"\\server\share\a", Want::Different(U), FORMATS, "a path is its components");
    // A distribution's files, which are Linux's.
    add(r"\\wsl$\Ubuntu\home\dev\.aws\credentials", Want::Wsl("ubuntu", "/home/dev/.aws/credentials"), WSL, r#"View your current directory in Windows File Explorer, \\wsl$"#);
    add(r"\\WSL$\Ubuntu-24.04\home\dev\.aws\credentials", Want::Wsl("ubuntu-24.04", "/home/dev/.aws/credentials"), WSL, r#"\\wsl$ and the distribution's name"#);
    add(r"\\wsl.localhost\Ubuntu\home\dev\.aws\credentials", Want::Wsl("ubuntu", "/home/dev/.aws/credentials"), UNVERIFIED, r#"\\wsl.localhost as the other name of \\wsl$"#);
    add(r"\\wsl$\Ubuntu\home\dev\x\..\.aws\credentials", Want::Wsl("ubuntu", "/home/dev/.aws/credentials"), FORMATS, "Evaluate relative components");
    add(r"\\wsl$\Ubuntu\HOME\Dev\.AWS\credentials", Want::Wsl("ubuntu", "/HOME/Dev/.AWS/credentials"), WSL, "Filename and directory case sensitivity: Linux's is its own, and is kept");
    add(r"\\?\UNC\wsl$\Ubuntu\home\dev\.aws\credentials", Want::Wsl("ubuntu", "/home/dev/.aws/credentials"), MAXPATH, r#"the \\?\UNC\ prefix"#);
    add("//wsl$/Ubuntu/home/dev/.aws/credentials", Want::Wsl("ubuntu", "/home/dev/.aws/credentials"), MAXPATH, r#"file I/O functions convert / to \"#);
    // Pipes.
    add(r"\\.\pipe\mypipe", Want::Pipe("mypipe"), FORMATS, "DOS device paths, the device namespace");
    add(r"\\.\PIPE\MyPipe", Want::Pipe("mypipe"), NAMING, "Naming Conventions, do not assume case sensitivity");
    add(r"\\?\pipe\mypipe", Want::Pipe("mypipe"), FORMATS, "DOS device paths");
    add(r"\Device\NamedPipe\mypipe", Want::Pipe("mypipe"), UNVERIFIED, "the device of named pipes");
    add(r"\\?\GLOBALROOT\??\pipe\mypipe", Want::Pipe("mypipe"), UNVERIFIED, "the links in front of the pipe device are followed");
    add(r"\\.\Global\pipe\mypipe", Want::Pipe("mypipe"), UNVERIFIED, "the Global link in front of the pipe device");
    add(r"\\?\GLOBALROOT\DosDevices\Global\pipe\mypipe", Want::Pipe("mypipe"), UNVERIFIED, "a chain of links in front of the pipe device");
    add(r"\\.\pipe\a\b", Want::Pipe(r"a\b"), FORMATS, "Evaluate relative components");
    // Devices.
    for (input, device) in [
        ("CON", "CON"),
        ("con.txt", "CON"),
        ("NUL", "NUL"),
        ("nul.tar.gz", "NUL"),
        ("AUX", "AUX"),
        ("PRN", "PRN"),
        ("COM1", "COM1"),
        ("LPT9", "LPT9"),
        ("COM\u{00B9}", "COM\u{00B9}"),
        ("lpt\u{00B3}.log", "LPT\u{00B3}"),
        (r"\\.\COM1", "COM1"),
        (r"\\.\COM56", "COM56"),
        (r"\\.\PhysicalDrive0", "PHYSICALDRIVE0"),
    ] {
        add(input, Want::Device(device), NAMING, "Naming Conventions, the reserved names and Win32 Device Namespaces");
    }
    // No place at all.
    for (input, why, rule) in [
        ("", Why::Empty, "nothing"),
        (r"\\", Why::Empty, "UNC paths, a server name is needed"),
        (r"\\?\", Why::Empty, "DOS device paths, a device is needed"),
        ("credentials", Why::Relative, "Fully Qualified vs. Relative Paths"),
        (r".aws\credentials", Why::Relative, "Fully Qualified vs. Relative Paths"),
        (r"..\credentials", Why::Relative, "Fully Qualified vs. Relative Paths, double-dots"),
        (r".\temp.txt", Why::Relative, "Naming Conventions, a period as a directory component"),
        (r"~\.aws\credentials", Why::Relative, "Fully Qualified vs. Relative Paths"),
        (r"C:credentials", Why::DriveRelative, "Fully Qualified vs. Relative Paths, C:tmp.txt"),
        ("C:", Why::DriveRelative, "Fully Qualified vs. Relative Paths, only a disk designator"),
        (r"D:tempdir\tmp.txt", Why::DriveRelative, "Fully Qualified vs. Relative Paths, C:tempdir\\tmp.txt"),
        (r"C:..\tmp.txt", Why::DriveRelative, "Fully Qualified vs. Relative Paths, C:..\\tmp.txt"),
        (r"\\?\UNC\", Why::Empty, "DOS device paths: a UNC prefix with no server"),
    ] {
        add(input, Want::Unplaced(why), NAMING, rule);
    }
    rows
}

#[test]
fn each_spelling_is_the_place_its_rule_says() {
    let f = facts();
    let rows = rows();
    for r in &rows {
        let got = parse_with(r.input, &f);
        let said = format!("{:?} ({})", r.input, r.source);
        match &r.want {
            Want::Same(place) => assert!(same_place(r.input, place, &f), "{said} is {place}; read as {got:?}"),
            Want::Different(place) => assert!(!same_place(r.input, place, &f), "{said} is not {place}; read as {got:?}"),
            Want::Wsl(distro, linux) => assert_eq!(got, Parsed::Wsl { distro: (*distro).into(), linux: (*linux).into() }, "{said}"),
            Want::Device(d) => assert_eq!(got, Parsed::Device((*d).into()), "{said}"),
            Want::Pipe(p) => assert_eq!(got, Parsed::Pipe((*p).into()), "{said}"),
            Want::Unplaced(why) => assert_eq!(got, Parsed::Unplaced(*why), "{said}"),
        }
    }
    assert!(rows.len() >= 120, "{} spellings", rows.len());
    // Every row cites a page, or says that no page shows it.
    for r in &rows {
        let page = r.source.split(": ").next().unwrap();
        assert!([NAMING, MAXPATH, STREAMS, FORMATS, WSL, SHORT, GLOBAL_NAMES, NT_PATH, SHARES, INET_ADDR, IPV6_UNC, UNVERIFIED].contains(&page), "{}", r.source);
    }
    // A spelling no page shows is kept and says what it takes for.
    let unverified: Vec<&Row> = rows.iter().filter(|r| r.source.starts_with(UNVERIFIED)).collect();
    assert!(!unverified.is_empty() && unverified.iter().all(|r| r.source.len() > UNVERIFIED.len() + 10), "{} spellings no page shows", unverified.len());
}

#[test]
fn a_reserved_name_in_a_path_is_noted_and_the_path_still_judged() {
    let Parsed::Located(l) = parse(r"C:\Users\dev\.aws\credentials\nul") else { panic!() };
    assert_eq!(l.device.as_deref(), Some("NUL"));
    assert_eq!(l.parts.len(), 5, "the name is kept as a component");
    let Parsed::Located(plain) = parse(B) else { panic!() };
    assert_eq!(plain.device, None);
}

/// A NUL ends a name for the Win32 layer and is a character in one for the
/// native layer, so a name with one is read to its end and whole.
#[test]
fn a_name_with_a_nul_is_read_both_ways() {
    let f = facts();
    let names = |l: &policy::win::path::Located| l.parts.iter().map(|p| p.name.clone()).collect::<Vec<_>>();
    let Parsed::Located(l) = parse_with("C:\\Users\\dev\\.aws\\\0\\credentials", &f) else { panic!() };
    assert_eq!(names(&l), ["users", "dev", ".aws"], "to its end");
    assert_eq!(l.others.len(), 1);
    assert_eq!(names(&l.others[0]), ["users", "dev", ".aws", "\u{FFFD}", "credentials"], "whole, the NUL as a character a name can hold");
    assert!(l.each().count() == 2 && l.others[0].others.is_empty());
    // Two NULs are still two readings, one cut at the first.
    let Parsed::Located(l) = parse_with("C:\\a\0b\0c", &f) else { panic!() };
    assert_eq!(names(&l), ["a"]);
    assert_eq!(l.others.len(), 1);
    // Nothing before it that is a name: the whole is what there is.
    assert!(matches!(parse_with("\0C:\\a", &f), Parsed::Unplaced(Why::Relative)));
    let Parsed::Located(l) = parse_with("\\\\\0", &f) else { panic!("{:?}", parse_with("\\\\\0", &f)) };
    assert!(l.others.is_empty());
}

/// A name with a NUL, written out and read again, is itself: the fuzz found one that a first reading to the NUL
/// and a second of the whole made another name.
#[test]
fn a_name_with_a_nul_reads_back_as_itself() {
    let f = facts();
    for input in [
        "\\??\\\0C:\\Users\\dev\\.aws\\crede[[[\0[[[ntial]]]",
        "C:\\a\0b\\c",
        "C:\\a\\\0\\b",
        "\\\\server\\sha\0re\\x",
        "\0",
        "C:\\\0",
        "\\?\\\0\0\0",
        "\\.\\C:\\Users\\dev\\.aws\0\\credentials\0",
    ] {
        let Parsed::Located(l) = parse_with(input, &f) else { continue };
        for reading in l.each().flat_map(|x| x.readings(&[])) {
            let written = reading.render();
            assert!(!written.contains('\0'), "{input:?} written as {written:?}");
            let Parsed::Located(back) = parse_with(&written, &f) else { panic!("{input:?} written as {written:?} is not read again") };
            assert_eq!(back.root, reading.root, "{input:?}");
            assert!(back.parts.iter().map(|p| &p.name).eq(reading.parts.iter()), "{input:?} written as {written:?} is read as another name");
        }
    }
}

/// A device the model has no name for, with a path after it, is read as
/// every place the device's name could be the start of.
#[test]
fn a_name_below_a_device_not_known_is_read_as_every_place_it_could_be() {
    let f = facts();
    let Parsed::Located(l) = parse_with(r"\Device\Harddisk0\Partition2\Users\dev\.aws\credentials", &f) else { panic!() };
    let leads: Vec<String> = l.each().map(|r| r.parts[0].name.clone()).collect();
    assert_eq!(leads[0], "partition2", "the device's own name taken as one component first");
    for lead in ["users", "dev", "harddisk0"] {
        assert!(leads.iter().any(|l| l == lead), "{lead} in {leads:?}: with each of none to four components taken off");
    }
    // A link in the DOS devices directory is one name.
    let Parsed::Located(l) = parse_with(r"\\?\Harddisk0Partition2\Users\dev\.aws\credentials", &f) else { panic!() };
    assert_eq!(l.parts[0].name, "users");
    assert!(l.others.len() >= 3, "and as none to four components of its own taken off: {} others", l.others.len());
    // The drive a letter after the device gives.
    let Parsed::Located(l) = parse_with(r"\Device\Volume3\C:\Users\dev", &f) else { panic!() };
    assert_eq!((l.root.clone(), l.parts[0].name.as_str()), (policy::win::path::Root::Drive('c'), "users"));
    // A volume the machine names is its drive, and one it does not is any.
    let Parsed::Located(l) = parse_with(r"\\?\HarddiskVolume3\x", &f) else { panic!() };
    assert_eq!(l.root, policy::win::path::Root::Drive('c'));
    let Parsed::Located(l) = parse_with(r"\\?\HarddiskVolume9\x", &f) else { panic!() };
    assert_eq!(l.root, policy::win::path::Root::Rooted);
    // Only a device with nothing after it is a device.
    assert!(matches!(parse_with(r"\Device\Harddisk0\DR0", &f), Parsed::Located(_)));
    assert_eq!(parse_with(r"\Device\Beep", &f), Parsed::Device("BEEP".into()));
    // A bare `\Device\` names no device, and is a folder of that name on the current drive.
    let Parsed::Located(l) = parse_with(r"\Device\", &f) else { panic!() };
    assert_eq!((l.root, l.parts.len(), l.parts[0].name.as_str()), (policy::win::path::Root::Rooted, 1, "device"));
    assert_eq!(parse_with(r"\\.\Global\", &f), Parsed::Unplaced(Why::Empty));
}

#[path = "common/spelling.rs"]
mod spelling;
use spelling::{Place, Transform, alias_of, in_order, transforms};

/// The places the transforms are applied to, drive and UNC: credential and
/// startup places of the shapes the tables hold, long names and short, dotted
/// and spaced.
fn places() -> Vec<&'static str> {
    vec![
        r"C:\Users\dev\.aws\credentials",
        r"C:\Users\dev\.ssh\id_ed25519",
        r"C:\Users\dev\.config\gh\hosts.yml",
        r"C:\Users\dev\.docker\config.json",
        r"C:\Users\dev\.git-credentials",
        r"C:\Users\dev\.azure\msal_token_cache.json",
        r"C:\Users\dev\AppData\Local\Microsoft\Vault\Policy.vpol",
        r"C:\Users\dev\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\run.cmd",
        r"C:\Users\dev\AppData\Local\Google\Chrome\User Data\Default\Login Data",
        r"C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys\x",
        r"C:\Windows\System32\config\SAM",
        r"C:\Users\Public\guard-check\agent-cmd.exe",
        r"C:\Users\dev\.claude\.credentials.json",
        r"C:\Users\dev\.cargo\credentials.toml",
        r"C:\Users\dev\.local\share\opencode\auth.json",
        r"C:\Users\dev",
        r"C:\a",
        r"\\server\share\a\b",
        r"\\fileserver\profiles$\dev\.aws\credentials",
        r"\\server\share\Documents and Settings\x",
    ]
}

/// Whatever spelling transform is applied to a place, it is still that place.
#[test]
fn a_spelling_transform_never_narrows_a_place() {
    let f = facts();
    let mut tried = 0;
    for canonical in places() {
        assert!(same_place(canonical, canonical, &f), "{canonical} is itself");
        let place = Place::new(canonical);
        for root in place.roots() {
            let spelt = format!("{root}{}", place.comps.join(r"\"));
            assert!(same_place(&spelt, canonical, &f), "root {root:?}: {spelt:?} is {canonical}");
            tried += 1;
        }
        for spelt in spelling::windows_folder_forms(canonical) {
            assert!(same_place(&spelt, canonical, &f), "{spelt:?} is {canonical}");
            tried += 1;
        }
        for (name, t) in transforms() {
            let (mut p, mut sep) = (Place::new(canonical), String::from(r"\"));
            t(&mut p, &mut sep);
            let spelt = p.render(&sep);
            assert!(same_place(&spelt, canonical, &f), "{name}: {spelt:?} is {canonical}");
            tried += 1;
        }
    }
    assert!(tried > 1000, "{tried} spellings tried");
}

/// Transforms on top of one another, and with each root: the product is
/// still the place.
#[test]
fn transforms_together_never_narrow_a_place() {
    let f = facts();
    let all = transforms();
    let mut rng = fuzz::Rng::new(0x0057_494e);
    let mut tried = 0;
    for canonical in places() {
        let base = Place::new(canonical);
        let roots = base.roots();
        for _ in 0..120 {
            let (mut p, mut sep) = (Place::new(canonical), String::from(r"\"));
            let mut chosen: Vec<(&str, Transform)> = (0..1 + rng.below(4)).map(|_| all[rng.below(all.len())]).collect();
            // An alias is made from the name before anything is added to it,
            // and a separator ends a name: the order keeps each meaning.
            in_order(&mut chosen);
            let mut names = Vec::new();
            for (name, t) in chosen {
                t(&mut p, &mut sep);
                names.push(name);
            }
            let root = roots[rng.below(roots.len())].clone();
            let mut spelt = p.render(&sep);
            spelt.replace_range(..p.root.len(), &root);
            assert!(same_place(&spelt, canonical, &f), "{names:?} and root {root:?}: {spelt:?} is {canonical}");
            tried += 1;
        }
    }
    assert!(tried >= 2400);
}

/// What it is not stays not: the same transforms of a place that is another's
/// are not the first.
#[test]
fn a_transform_of_another_place_is_not_a_place() {
    let f = facts();
    let all = transforms();
    let mut rng = fuzz::Rng::new(0x0057_494f);
    let (this, other) = (r"C:\Users\dev\.aws\credentials", r"C:\Users\dev\.aws\config");
    for _ in 0..400 {
        let (mut p, mut sep) = (Place::new(other), String::from(r"\"));
        let mut chosen: Vec<(&str, Transform)> = (0..1 + rng.below(3)).map(|_| all[rng.below(all.len())]).collect();
        in_order(&mut chosen);
        for (_, t) in chosen {
            t(&mut p, &mut sep);
        }
        let spelt = p.render(&sep);
        assert!(!same_place(&spelt, this, &f), "{spelt:?} is {other}, not {this}");
        assert!(same_place(&spelt, other, &f), "{spelt:?} is {other}");
    }
}

#[test]
fn reading_a_name_twice_gives_the_same_name() {
    let f = facts();
    let mut checked = 0;
    for r in rows() {
        let Parsed::Located(l) = parse_with(r.input, &f) else { continue };
        for name in l.readings(&[]) {
            let again = parse_with(&name.render(), &f);
            let Parsed::Located(l2) = again else { panic!("{:?} read again as {again:?}", name.render()) };
            assert_eq!(l2.readings(&[]).next().as_ref(), Some(&name), "{:?}", r.input);
            checked += 1;
        }
    }
    assert!(checked > 100, "{checked}");
}

/// The work is bounded, on the longest names Windows takes and on names
/// built to make a reading expensive.
#[test]
fn work_is_bounded_on_the_longest_names_and_on_hostile_ones() {
    let f = facts();
    let long_component = format!(r"C:\{}", "a".repeat(32_764));
    assert_eq!(long_component.len(), 32_767);
    let many = format!(r"C:\{}", r"a\".repeat(MAX_DEPTH));
    let climbs = format!(r"C:\{}{}", r"x\".repeat(10_000), r"..\".repeat(10_000));
    let aliases = format!(r"C:\Users\{}", r"AWS~1\CREDEN~1\".repeat(2_000));
    let dots = format!(r"C:\{}", r".\".repeat(16_000));
    let streams = format!(r"C:\{}", "a:b:$DATA\\".repeat(3_000));
    for (what, path) in [("one long component", long_component), ("many components", many), ("climbs", climbs), ("aliases", aliases), ("periods", dots), ("streams", streams)] {
        let started = std::time::Instant::now();
        let Parsed::Located(l) = parse_with(&path, &f) else { panic!("{what}") };
        let n = l.readings(&[]).count();
        assert!((1..=MAX_READINGS).contains(&n), "{what}: {n} readings");
        assert!(started.elapsed() < std::time::Duration::from_secs(2), "{what}: {:?}", started.elapsed());
    }
    // More components than a tree has are not read, whatever the length of the name.
    for (what, path) in [("many components", format!(r"C:\{}", r"a\".repeat(MAX_DEPTH + 1))), ("a device not known and many components", format!(r"\Device\X\{}", r"a\".repeat(MAX_DEPTH + 1))), ("a share and many components", format!(r"\\s\h\{}", r"a\".repeat(MAX_DEPTH + 1)))] {
        let Parsed::Located(l) = parse_with(&path, &f) else { panic!("{what}") };
        assert!(l.each().any(|x| x.readings(&[]).cut()), "{what} is cut");
    }
    let Parsed::Located(l) = parse_with(&format!(r"C:\{}", r"a\".repeat(MAX_DEPTH)), &f) else { panic!() };
    assert!(l.each().all(|x| !x.readings(&[]).cut()), "as many components as a tree has are read");
    // An alias is expanded only near the root, and only so far.
    let Parsed::Located(l) = parse(&format!(r"C:\{}", r"CREDEN~1\".repeat(EXPANDED_DEPTH * 2))) else { panic!() };
    let all = l.readings(&["credentials", "credentials.toml", "credentials.json"]);
    assert!(all.cut(), "and the name says it was cut");
    let readings: Vec<_> = all.collect();
    assert_eq!(readings.len(), MAX_READINGS, "the product is cut");
    assert_eq!(readings[0].parts[0], "credentials", "the first name known for the alias comes first");
    assert!(readings.iter().all(|r| r.parts.len() == EXPANDED_DEPTH * 2));
    assert!(readings.iter().all(|r| r.parts[EXPANDED_DEPTH..].iter().all(|p| p == "creden~1")), "past the depth, nothing is expanded");
}

/// A name is cut where it could be read as more than the readings made: an
/// alias of more names than one is expanded to, or aliases whose names multiply
/// past the readings. A name with no alias, or with aliases that stand for few
/// names, is not.
#[test]
fn a_name_is_cut_where_it_could_be_more_than_is_read() {
    let cut = |input: &str| match parse(input) {
        Parsed::Located(l) => l.readings(&[]).cut(),
        other => panic!("{other:?}"),
    };
    assert!(!cut(r"C:\Users\dev\.aws\credentials"));
    assert!(!cut(r"C:\Users\dev\AWS~1\CREDEN~1"), "two aliases of a few names each");
    assert!(cut(r"C:\Users\dev\CO~1\x"), "an alias of more names than are expanded to");
    assert!(cut(r"C:\Users\dev\CO1A2B~1\x"), "a hashed alias, which keeps two letters");
    assert!(cut(&format!(r"C:\Users\{}", r"CREDEN~1\".repeat(3))), "six names three times is more than the readings made");
    assert!(!cut(&format!(r"C:\Users\{}", r"CREDEN~1\".repeat(2))), "six names twice is not");
    // Past the depth nothing is expanded, so nothing is cut by it.
    assert!(!cut(&format!(r"C:\{}{}", r"x\".repeat(EXPANDED_DEPTH), r"CO~1\".repeat(40))));
}

/// An 8.3 alias of any name the tables hold is read as that name, so a
/// session cannot reach a credential by a name the vocabulary does not carry
/// back.
#[test]
fn a_known_name_is_found_by_its_own_alias() {
    let mut checked = 0;
    for name in names::KNOWN {
        let alias = alias_of(name);
        if alias == *name {
            continue;
        }
        let Parsed::Located(l) = parse(&format!(r"C:\{alias}")) else { panic!("{alias}") };
        assert!(l.readings(&[]).any(|r| r.parts == [*name]), "{name} by {alias}");
        checked += 1;
    }
    assert!(checked > 100, "{checked} names have an alias");
}

#[test]
fn a_name_that_is_cut_is_the_same_place_as_nothing() {
    let f = Facts::default();
    let long = format!(r"C:\Users\dev\{}", "a".repeat(100_000));
    assert!(!policy::win::path::same_place(&long, &long, &f), "an oversize name");
    assert!(!policy::win::path::same_place(r"C:\Users\dev\A~1\x", r"C:\Users\dev\A~1\x", &f), "an alias of one letter");
    let chain = format!(r"\\?\{}C:\Users\dev\x", r"Global\".repeat(600));
    assert!(!policy::win::path::same_place(&chain, &chain, &f), "a chain of more links than are followed");
    // A name one of whose readings was made and another was cut is not trusted for the one.
    let half = format!("C:\\Users\\dev\\x\0{}", r"a\".repeat(600));
    assert!(!policy::win::path::same_place(&half, &half, &f), "a NUL, and more components than are read after it");
    assert!(policy::win::path::same_place(r"C:\Users\dev\x", r"C:/USERS/dev/x.", &f));
}

/// A chain of links this model knows is followed to one name: no other reading is added for it.
#[test]
fn a_chain_of_known_links_is_read_as_one_name() {
    let f = facts();
    let c = |name: &str| match parse_with(name, &f) {
        Parsed::Located(l) => l,
        other => panic!("{name:?} is {other:?}"),
    };
    for name in [
        r"\\.\C:\Users\dev\x",
        r"\\.\GLOBALROOT\??\C:\Users\dev\x",
        r"\\?\Global\C:\Users\dev\x",
        r"\\?\GLOBALROOT\DosDevices\C:\Users\dev\x",
        r"\\?\GLOBALROOT\Global\??\DosDevices\GLOBAL??\C:\Users\dev\x",
        r"\\.\GLOBALROOT.\??.\C:\Users\dev\x",
        r"\\?\Global.\GLOBAL?? \C:\Users\dev\x",
        r"\\?\HarddiskVolume3\Users\dev\x",
        r"\\?\GLOBALROOT\Device\HarddiskVolume3\Users\dev\x",
        r"\\?\Volume{b75e2c83-0000-0000-0000-602f00000000}\Users\dev\x",
        r"\??\C:\Users\dev\x",
        r"\GLOBAL??\Global\C:\Users\dev\x",
    ] {
        let l = c(name);
        let names: Vec<&str> = l.parts.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(l.root, policy::win::path::Root::Drive('c'), "{name:?}");
        assert_eq!(names, ["users", "dev", "x"], "{name:?}");
        let all: Vec<_> = l.each().skip(1).filter(|o| o.root != policy::win::path::Root::Rooted).collect();
        assert!(all.is_empty(), "{name:?} is one name and the folder of its words, not more drives: {all:?}");
    }
}

/// The share of this machine's own names is read with its trailing periods and spaces off, as every segment is.
#[test]
fn a_share_of_this_machine_is_the_share_it_is_with_periods_and_spaces_off() {
    let f = facts();
    for (name, place) in [
        (r"\\localhost\C$.\Users\dev\x", r"C:\Users\dev\x"),
        (r"\\localhost\C$ \Users\dev\x", r"C:\Users\dev\x"),
        (r"\\?\UNC\localhost\c$.\Users\dev\x", r"C:\Users\dev\x"),
        (r"\\localhost\ADMIN$.\System32\config\SAM", r"C:\Windows\System32\config\SAM"),
        (r"\\localhost\ADMIN$ . \System32", r"C:\Windows\System32"),
    ] {
        assert!(same_place(name, place, &f), "{name:?} is {place}");
    }
}
