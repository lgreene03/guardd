//! Spelling transforms of a place, for the tests of the Windows path model and
//! of what is built on it: each writes a place, given canonically, another
//! way that the file system takes for it.

#![allow(dead_code)]

pub struct Place {
    pub root: String,
    pub comps: Vec<String>,
}

impl Place {
    pub fn new(canonical: &str) -> Place {
        let (root, rest) = match canonical.strip_prefix(r"\\") {
            Some(unc) => {
                let mut it = unc.splitn(3, '\\');
                let (server, share, rest) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap_or(""));
                (format!(r"\\{server}\{share}\"), rest)
            }
            None => (canonical[..3].to_owned(), &canonical[3..]),
        };
        Place { root, comps: rest.split('\\').filter(|c| !c.is_empty()).map(str::to_owned).collect() }
    }

    pub fn render(&self, sep: &str) -> String {
        format!("{}{}", self.root, self.comps.join(sep))
    }

    /// The roots the same place is reached by, from the drive's or the share's.
    pub fn roots(&self) -> Vec<String> {
        if let Some(drive) = self.root.strip_suffix(":\\").filter(|l| l.len() == 1) {
            let (l, u) = (drive.to_lowercase(), drive.to_uppercase());
            // The machine maps the third volume to C and the fourth to D, and
            // C's volume by its GUID; the ninth it does not map.
            let volume = if l == "c" { 3 } else { 4 };
            let guid = if l == "c" { "b75e2c83-0000-0000-0000-602f00000000" } else { "00000000-1111-2222-3333-444444444444" };
            return vec![
                format!(r"{l}:\"),
                format!("{u}:/"),
                format!(r"\\?\{u}:\"),
                format!(r"\\.\{u}:\"),
                format!("//?/{u}:/"),
                format!(r"\??\{u}:\"),
                format!(r"\GLOBAL??\{u}:\"),
                format!(r"\DosDevices\{u}:\"),
                format!(r"\Device\HarddiskVolume{volume}\"),
                r"\Device\HarddiskVolume9\".to_owned(),
                format!(r"\\?\GLOBALROOT\Device\HarddiskVolume{volume}\"),
                r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy4\".to_owned(),
                format!(r"\\localhost\{l}$\"),
                format!(r"\\127.0.0.1\{u}$\"),
                format!(r"\\?\UNC\localhost\{l}$\"),
                format!(r"\\.\UNC\LOCALHOST\{l}$\"),
                format!(r"\\devbox\{l}$\"),
                format!(r"\\?\Volume{{{guid}}}\"),
                format!(r"\\.\Volume{{{guid}}}\"),
                r"\\?\Volume{00000000-1111-2222-3333-444444444444}\".to_owned(),
                r"\".to_owned(),
            ]
            .into_iter()
            .chain(object_manager(&l, &u, volume))
            .collect();
        }
        let unc = self.root.trim_start_matches('\\').replace('\\', "/");
        let back = self.root.trim_start_matches('\\');
        vec![format!("//{unc}"), format!(r"\\?\UNC\{back}"), format!(r"\\.\UNC\{back}"), format!(r"\??\UNC\{back}"), format!(r"\Device\Mup\{back}")]
    }
}

/// The object manager's own spellings of a drive's root: the links to the
/// directory of drive letters, in front of the letter or a volume's device.
fn object_manager(l: &str, u: &str, volume: u8) -> Vec<String> {
    vec![
        format!(r"\\.\Global\{u}:\"),
        format!(r"\\?\Global\{u}:\"),
        format!(r"\??\Global\{u}:\"),
        format!(r"\\?\GLOBALROOT\??\{u}:\"),
        format!(r"\\?\GLOBALROOT\GLOBAL??\{u}:\"),
        format!(r"\\?\GLOBALROOT\DosDevices\{u}:\"),
        format!(r"\\.\GLOBALROOT\Global\Global\{u}:\"),
        format!(r"\DosDevices\Global\{u}:\"),
        format!(r"\GLOBAL??\Global\{u}:\"),
        format!(r"\\?\HarddiskVolume{volume}\"),
        r"\\?\Harddisk0Partition2\".to_owned(),
        r"\\.\BootPartition\".to_owned(),
        r"\\?\GLOBALROOT\Device\Harddisk0\Partition2\".to_owned(),
        r"\Device\Harddisk0\Partition2\".to_owned(),
        r"\Device\Volume3\".to_owned(),
        format!(r"\Device\Mup\localhost\{l}$\"),
        format!(r"\Device\LanmanRedirector\;Z:0000000000012345\localhost\{l}$\"),
        format!(r"\Device\Mup\;LanmanRedirector\;Z:0000000000012345\127.0.0.1\{l}$\"),
        format!(r"\\127.1\{u}$\"),
        format!(r"\\2130706433\{l}$\"),
        format!(r"\\127.0.0.2\{u}$\"),
        format!(r"\\0--1.ipv6-literal.net\{l}$\"),
        format!(r"\\devbox.corp.example\{l}$\"),
    ]
}

/// The spellings of a place in the Windows folder that start from the folder:
/// `\SystemRoot`, and the `ADMIN$` share of this machine. None for a place
/// that is not below it.
pub fn windows_folder_forms(canonical: &str) -> Vec<String> {
    let Some(rest) = canonical.get(3..).filter(|r| canonical.get(1..3) == Some(":\\") && r.len() > 8 && r[..8].eq_ignore_ascii_case("windows\\")) else { return Vec::new() };
    let below = &rest[8..];
    vec![
        format!(r"\SystemRoot\{below}"),
        format!(r"\systemroot\{below}"),
        format!(r"\\?\GLOBALROOT\SystemRoot\{below}"),
        format!(r"\??\GLOBALROOT\SystemRoot\{below}"),
        format!(r"\\localhost\ADMIN$\{below}"),
        format!(r"\\127.1\admin$\{below}"),
        format!(r"\\?\UNC\localhost\ADMIN$\{below}"),
        format!(r"\Device\Mup\localhost\ADMIN$\{below}"),
    ]
}

/// The 8.3 alias a long name gets: leading periods skipped, upper case, the
/// letters and digits of the first six characters of the base and three of
/// the extension, a tilde and a number.
pub fn alias(name: &str) -> String {
    // A suffix other transforms made is not part of the name: a stream, a
    // trailing period, space or separator.
    let cut = name.find(':').unwrap_or(name.len());
    let (name, stream) = name.split_at(cut);
    let core = name.trim_end_matches(['.', ' ', '\\']);
    let (name, tail) = (core, format!("{}{stream}", &name[core.len()..]));
    format!("{}{tail}", alias_of(name))
}

/// The alias of `name`, or `name` itself where it already fits 8.3 and gets
/// none, or is an alias.
pub fn alias_of(name: &str) -> String {
    let fits = |s: &str| s.len() <= 8 && !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '$'));
    let (stem, ext) = name.rsplit_once('.').unwrap_or((name, ""));
    if name.contains('~') || (fits(stem) && ext.len() <= 3 && !name.starts_with('.') && (ext.is_empty() || fits(ext))) {
        return name.to_owned();
    }
    let long = name.trim_start_matches('.');
    let (base, ext) = long.rsplit_once('.').unwrap_or((long, ""));
    let keep = |s: &str, n: usize| s.chars().filter(|c| c.is_ascii_alphanumeric()).take(n).collect::<String>().to_uppercase();
    let ext = keep(ext, 3);
    format!("{}~1{}{}", keep(base, 6), if ext.is_empty() { "" } else { "." }, ext)
}

pub type Transform = fn(&mut Place, &mut String);

pub fn transforms() -> Vec<(&'static str, Transform)> {
    fn upper(p: &mut Place, _: &mut String) {
        p.root = p.root.to_uppercase();
        p.comps.iter_mut().for_each(|c| *c = c.to_uppercase());
    }
    fn lower(p: &mut Place, _: &mut String) {
        p.root = p.root.to_lowercase();
        p.comps.iter_mut().for_each(|c| *c = c.to_lowercase());
    }
    fn alternate(p: &mut Place, _: &mut String) {
        for c in &mut p.comps {
            *c = c.chars().enumerate().map(|(i, ch)| if i % 2 == 0 { ch.to_ascii_uppercase() } else { ch.to_ascii_lowercase() }).collect();
        }
    }
    fn forward(_: &mut Place, sep: &mut String) {
        *sep = "/".into();
    }
    fn doubled(_: &mut Place, sep: &mut String) {
        *sep = r"\\".into();
    }
    fn dotted(_: &mut Place, sep: &mut String) {
        *sep = r"\.\".into();
    }
    fn climbing(_: &mut Place, sep: &mut String) {
        *sep = r"\x\..\".into();
    }
    fn final_period(p: &mut Place, _: &mut String) {
        if let Some(c) = p.comps.last_mut() {
            c.push('.');
        }
    }
    fn final_space(p: &mut Place, _: &mut String) {
        if let Some(c) = p.comps.last_mut() {
            c.push(' ');
        }
    }
    fn final_run(p: &mut Place, _: &mut String) {
        if let Some(c) = p.comps.last_mut() {
            c.push_str(". . ");
        }
    }
    fn every_period(p: &mut Place, _: &mut String) {
        p.comps.iter_mut().for_each(|c| c.push('.'));
    }
    fn trailing_separator(p: &mut Place, _: &mut String) {
        if let Some(c) = p.comps.last_mut() {
            c.push('\\');
        }
    }
    fn data_stream(p: &mut Place, _: &mut String) {
        if let Some(c) = p.comps.last_mut() {
            c.push_str("::$DATA");
        }
    }
    fn named_stream(p: &mut Place, _: &mut String) {
        if let Some(c) = p.comps.last_mut() {
            c.push_str(":s:$DATA");
        }
    }
    fn directory_streams(p: &mut Place, _: &mut String) {
        let n = p.comps.len();
        for c in p.comps.iter_mut().take(n.saturating_sub(1)) {
            c.push_str("::$INDEX_ALLOCATION");
        }
    }
    fn aliases(p: &mut Place, _: &mut String) {
        p.comps.iter_mut().for_each(|c| *c = alias(c));
    }
    fn last_alias(p: &mut Place, _: &mut String) {
        if let Some(c) = p.comps.last_mut() {
            *c = alias(c);
        }
    }
    fn first_alias(p: &mut Place, _: &mut String) {
        if let Some(c) = p.comps.first_mut() {
            *c = alias(c);
        }
    }
    vec![
        ("upper case", upper),
        ("lower case", lower),
        ("alternating case", alternate),
        ("forward slashes", forward),
        ("doubled separators", doubled),
        ("a period between", dotted),
        ("a climb between", climbing),
        ("a period after the last", final_period),
        ("a space after the last", final_space),
        ("periods and spaces after the last", final_run),
        ("a period after each", every_period),
        ("a trailing separator", trailing_separator),
        ("the default stream", data_stream),
        ("a named stream", named_stream),
        ("a stream on each folder", directory_streams),
        ("8.3 aliases", aliases),
        ("the last an 8.3 alias", last_alias),
        ("the first an 8.3 alias", first_alias),
    ]
}

/// Transforms in an order that keeps each one's meaning: an alias is made
/// from the name before anything is added to it, and a separator ends a name.
pub fn in_order(chosen: &mut [(&str, Transform)]) {
    chosen.sort_by_key(|(name, _)| if name.contains("alias") { 0 } else if name.contains("separator") { 2 } else { 1 });
}
