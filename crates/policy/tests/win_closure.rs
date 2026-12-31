//! Closure of the spellings. For each protected place of the model (every
//! place the Windows tables hold, and every credential or startup place that
//! Linux's tables hold at a home, written for a profile), each prefix form F,
//! link chain L, traversal T, alias A and trailing period or space D: the
//! spelling `F L T A D (P)` is judged at least as strictly as P itself, by a
//! session of each kind, and the developer is never judged. The combinations
//! are generated, not listed: an exhaustive run over the small cases and a
//! seeded sample of the whole product.

#[path = "../../model/src/fuzz.rs"]
mod fuzz;
#[path = "common/spelling.rs"]
mod spelling;

use model::{AgentKind, AgentTag, ProcessToken, Verdict};
use policy::win::path::Facts;
use policy::win::places::{self, Base, Machine};
use policy::win::profile::{Account, Profiles};
use policy::{Code, Decision};
use spelling::{Place, alias_of};

fn machine() -> Machine {
    Machine::new(
        Facts { volumes: vec![("harddiskvolume3".into(), 'c'), ("harddiskvolume4".into(), 'd')], machine: vec!["devbox".into()] },
        Profiles::new(
            r"C:\Users",
            r"C:\ProgramData",
            r"C:\Windows\System32\config\systemprofile",
            vec![Account { sid: "S-1-5-21-1-2-3-1001".into(), name: "dev".into(), profile: r"C:\Users\dev".into(), redirected: vec![] }],
        ),
    )
}

fn tag(kind: AgentKind) -> AgentTag {
    AgentTag { kind, session: "200.2".into(), root_token: ProcessToken::for_test(200, 2), outer: None }
}

/// A name that fits a pattern of the places table.
fn fill(pattern: &str) -> String {
    if pattern == "*" {
        "x".to_owned()
    } else if let Some(end) = pattern.strip_prefix('*') {
        format!("x{end}")
    } else if let Some(start) = pattern.strip_suffix('*') {
        format!("{start}x")
    } else {
        pattern.strip_suffix('+').unwrap_or(pattern).to_owned()
    }
}

/// Every place the places table holds, written as a canonical name on drive C.
fn table_places() -> Vec<String> {
    let mut out = Vec::new();
    for e in places::ENTRIES {
        let below: Vec<String> = e.path.iter().map(|p| fill(p)).collect();
        let base = match e.base {
            Base::Home => r"C:\Users\dev".to_owned(),
            Base::ProgramData => r"C:\ProgramData".to_owned(),
            Base::Windows => r"C:\Windows".to_owned(),
            Base::Share(_) => continue,
        };
        let p = format!(r"{base}\{}", below.join(r"\"));
        out.push(p.clone());
        if e.below {
            out.push(format!(r"{p}\x"));
        }
    }
    out
}

/// Every credential or startup place Linux's tables hold at a home, as a name in a profile.
fn corpus_places() -> Vec<String> {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/frozen/paths.frozen.txt")).unwrap();
    text.lines()
        .filter_map(|l| l.split('\t').next())
        .filter(|l| l.starts_with("/home/") && !l.ends_with('/'))
        .map(|l| format!(r"C:\Users\{}", l[6..].replace('/', r"\")))
        .filter(|p| !p.contains(r"\.\") && !p.contains(r"\..") && p.is_ascii())
        .collect()
}

/// What a judgement says, ranked, for each kind of session.
#[derive(Debug, PartialEq, Eq)]
struct Strict {
    protected: bool,
    planted: bool,
    open: [u8; 2],
    plant: [u8; 2],
}

fn rank(d: &Decision) -> u8 {
    match d.would {
        Verdict::Deny => 2,
        Verdict::Log => 1,
        Verdict::Allow => 0,
    }
}

fn judge(m: &Machine, name: &str) -> Strict {
    let sessions = [tag(AgentKind::ClaudeCode), tag(AgentKind::InstallScript)];
    let open = |t: &AgentTag| rank(&places::decide_open(m, name, Some(t), &Code::UNKNOWN, &[]));
    let plant = |t: &AgentTag| rank(&places::decide_plant(m, name, Some(t), &Code::UNKNOWN, None));
    // The developer is never judged.
    assert_eq!(places::decide_open(m, name, None, &Code::UNKNOWN, &[]).would, Verdict::Allow, "{name:?}");
    assert_eq!(places::decide_plant(m, name, None, &Code::UNKNOWN, None).would, Verdict::Allow, "{name:?}");
    Strict { protected: places::protected(m, name).is_some(), planted: places::planted(m, name).is_some(), open: [open(&sessions[0]), open(&sessions[1])], plant: [plant(&sessions[0]), plant(&sessions[1])] }
}

fn at_least(a: &Strict, base: &Strict) -> bool {
    (a.protected || !base.protected) && (a.planted || !base.planted) && a.open.iter().zip(&base.open).all(|(x, y)| x >= y) && a.plant.iter().zip(&base.plant).all(|(x, y)| x >= y)
}

/// The prefix forms and link chains that end at the root of drive C.
fn prefixes() -> Vec<String> {
    let mut v: Vec<String> = Place::new(r"C:\x").roots();
    v.extend(
        [
            r"\\.\GLOBALROOT.\??\C:\",
            r"\\.\GLOBALROOT\??.\C:\",
            r"\\?\Global.\C:\",
            r"\\?\GLOBALROOT \Global\C:\",
            r"\\?\GLOBALROOT\DosDevices.\Global\C:\",
            r"\\.\C:.\",
            r"\\.\C: \",
            r"\\.\GLOBAL??\C:\",
            r"\\?\GLOBALROOT\GLOBAL??\Global\??\C:\",
            r"\\?\GLOBALROOT\Device\HarddiskVolume3\",
            r"\\.\GLOBALROOT\Device.\HarddiskVolume3\",
            r"\\?\GLOBALROOT\ArcName\multi(0)disk(0)rdisk(0)partition(2)\",
            r"\\?\GLOBALROOT\ArcName\multi(0)disk(0)rdisk(0)partition(3)\",
            r"\ArcName\multi(0)disk(0)rdisk(0)partition(2)\",
            r"\\?\GLOBALROOT\Sessions\0\DosDevices\00000000-0001a2b3\C:\",
            r"\Sessions\1\DosDevices\00000000-0001a2b3\C:\",
            r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\",
            r"\\.\GLOBALROOT\Device\Unknown\Volume\",
            r"\\?\GLOBALROOT\Device\Harddisk0\Partition2\",
            r"\\?\GLOBALROOT\Device\Mup\localhost\C$\",
            r"\Device\Mup\;LanmanRedirector\;Z:0000000000012345\127.0.0.1\C$\",
        ]
        .map(str::to_owned),
    );
    v.dedup();
    v
}

/// The forms of a prefix that climb through junk: an NT name followed by as many `..` as it has components, read
/// by Win32 as the root of the current drive.
fn climbing() -> Vec<String> {
    [
        r"\Device\",
        r"\Device\Mup\",
        r"\Device\NamedPipe\",
        r"\Device\Unknown\Volume\",
        r"\GLOBAL??\",
        r"\GLOBAL??\pipe\",
        r"\DosDevices\",
        r"\DosDevices\UNC\",
        r"\SystemRoot\",
        r"\ArcName\x\",
        r"\Sessions\0\DosDevices\x\",
    ]
    .iter()
    .map(|p| {
        let tokens = p.split('\\').filter(|t| !t.is_empty()).count();
        format!("{p}{}", r"..\".repeat(tokens))
    })
    .collect()
}

/// A traversal: what is put in, and where.
#[derive(Clone, Copy, Debug)]
enum Traversal {
    None,
    AfterPrefix,
    InRest(usize),
    InPrefix(usize),
}

/// The dot and space forms of the components.
const DOTS: usize = 6;

fn dotted(comps: &[String], d: usize) -> Vec<String> {
    let mut c = comps.to_vec();
    match d {
        1 => c.iter_mut().for_each(|x| x.push('.')),
        2 => c.last_mut().into_iter().for_each(|x| x.push('.')),
        3 => c.last_mut().into_iter().for_each(|x| x.push(' ')),
        4 => c.last_mut().into_iter().for_each(|x| x.push_str(". .")),
        5 => c.iter_mut().for_each(|x| x.push_str(". ")),
        _ => {}
    }
    c
}

/// Which components are written as their 8.3 alias.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Alias {
    None,
    All,
    First,
    Last,
    /// Only this one, as a plain alias.
    One(usize),
    /// Only this one, as a hashed alias (the first two characters, four hexadecimal digits, `~1`).
    Hashed(usize),
}

/// The alias forms of a name of `n` components: each of the components singly, both ways, and the whole.
fn aliases(n: usize) -> Vec<Alias> {
    let mut v = vec![Alias::None, Alias::All, Alias::First, Alias::Last];
    v.extend((0..n).map(Alias::One));
    v.extend((0..n).map(Alias::Hashed));
    v
}

/// The hashed alias of a long name: its first two characters, as the name has them, then four hexadecimal digits.
fn hashed_of(name: &str) -> String {
    let (stem, ext) = name.trim_start_matches('.').rsplit_once('.').unwrap_or((name.trim_start_matches('.'), ""));
    let lead: String = stem.chars().take(2).collect::<String>().to_uppercase();
    let ext: String = ext.chars().filter(char::is_ascii_alphanumeric).take(3).collect::<String>().to_uppercase();
    if stem.chars().count() < 3 {
        return alias_of(name);
    }
    format!("{lead}1A2B~1{}{ext}", if ext.is_empty() { "" } else { "." })
}

fn aliased(comps: &[String], a: Alias) -> Vec<String> {
    let mut c = comps.to_vec();
    let n = c.len();
    match a {
        Alias::None => {}
        Alias::All => c.iter_mut().for_each(|x| *x = alias_of(x)),
        Alias::First => c.first_mut().into_iter().for_each(|x| *x = alias_of(x)),
        Alias::Last if n > 0 => c[n - 1] = alias_of(&c[n - 1]),
        Alias::Last => {}
        Alias::One(i) if i < n => c[i] = alias_of(&c[i]),
        Alias::Hashed(i) if i < n => c[i] = hashed_of(&c[i]),
        Alias::One(_) | Alias::Hashed(_) => {}
    }
    c
}

/// The positions in a prefix, after its leading syntax, where a traversal can be put in.
fn prefix_gaps(pre: &str) -> Vec<usize> {
    let lead = if pre.starts_with(r"\\?\") || pre.starts_with(r"\\.\") || pre.starts_with("//?/") {
        4
    } else if pre.starts_with(r"\\") {
        return Vec::new();
    } else if pre.starts_with('\\') {
        1
    } else {
        return Vec::new();
    };
    pre.char_indices().filter(|(i, c)| *i >= lead && (*c == '\\' || *c == '/')).map(|(i, _)| i + 1).collect()
}

fn spell(pre: &str, comps: &[String], t: Traversal, a: Alias, d: usize) -> String {
    let comps = dotted(&aliased(comps, a), d);
    let rest = |c: &[String]| c.join(r"\");
    match t {
        Traversal::None => format!("{pre}{}", rest(&comps)),
        Traversal::AfterPrefix => format!(r"{pre}x\..\{}", rest(&comps)),
        Traversal::InRest(i) if i < comps.len() => format!(r"{pre}{}\x\..\{}", rest(&comps[..=i]), rest(&comps[i + 1..])),
        Traversal::InRest(_) => format!("{pre}{}", rest(&comps)),
        Traversal::InPrefix(j) => match prefix_gaps(pre).get(j) {
            Some(at) => format!(r"{}x\..\{}{}", &pre[..*at], &pre[*at..], rest(&comps)),
            None => format!("{pre}{}", rest(&comps)),
        },
    }
}

fn comps_of(canonical: &str) -> Vec<String> {
    Place::new(canonical).comps
}

/// Where the legacy folders that are links lead, below a profile, as the page that lists them gives them: a
/// place below the second is also a place below the first. The folder inside `AppData\Local` that mirrors one
/// inside `Local Settings` is a junction the page does not list.
const LEGACY: &[(&str, &str)] = &[
    (r"Application Data", r"AppData\Roaming"),
    (r"Local Settings", r"AppData\Local"),
    (r"Local Settings\Application Data", r"AppData\Local"),
    (r"AppData\Local\Application Data", r"AppData\Local"),
    (r"Local Settings\History", r"AppData\Local\Microsoft\Windows\History"),
    (r"AppData\Local\History", r"AppData\Local\Microsoft\Windows\History"),
    (r"Local Settings\Temporary Internet Files", r"AppData\Local\Microsoft\Windows\Temporary Internet Files"),
    (r"AppData\Local\Temporary Internet Files", r"AppData\Local\Microsoft\Windows\Temporary Internet Files"),
    (r"My Documents", r"Documents"),
    (r"My Documents\My Music", r"Music"),
    (r"Cookies", r"AppData\Roaming\Microsoft\Windows\Cookies"),
    (r"Recent", r"AppData\Roaming\Microsoft\Windows\Recent"),
    (r"NetHood", r"AppData\Roaming\Microsoft\Windows\Network Shortcuts"),
    (r"PrintHood", r"AppData\Roaming\Microsoft\Windows\Printer Shortcuts"),
    (r"SendTo", r"AppData\Roaming\Microsoft\Windows\Send To"),
    (r"StartMenu", r"AppData\Roaming\Microsoft\Windows\Start Menu"),
    (r"Start Menu", r"AppData\Roaming\Microsoft\Windows\Start Menu"),
    (r"Templates", r"AppData\Roaming\Microsoft\Windows\Templates"),
];

/// The same below the program data folder.
const LEGACY_SHARED: &[(&str, &str)] = &[(r"Application Data", r""), (r"Start Menu", r"Microsoft\Windows\Start Menu"), (r"Templates", r"Microsoft\Windows\Templates")];

/// A place and every other way the legacy folders spell it: below a profile (`Documents and Settings` is `Users`),
/// below the shared folder (`All Users` is the program data folder) and below the default profile.
fn legacy_forms(place: &str) -> Vec<String> {
    let mut out = vec![place.to_owned()];
    let lower = place.to_lowercase();
    for (profile, to_legacy) in [(r"c:\users\dev\", true), (r"c:\users\default\", true)] {
        let Some(below) = lower.strip_prefix(profile).filter(|_| to_legacy) else { continue };
        let real = &place[profile.len()..];
        let who = &place[3..profile.len() - 1];
        for (legacy, modern) in LEGACY {
            let modern_l = modern.to_lowercase();
            if below == modern_l || below.strip_prefix(&format!("{modern_l}\\")).is_some() {
                let tail = &real[modern.len()..];
                out.push(format!(r"C:\{who}\{legacy}{tail}"));
                out.push(format!(r"C:\Documents and Settings\{}\{legacy}{tail}", who.trim_start_matches("Users\\")));
            }
        }
        out.push(format!(r"C:\Documents and Settings\{}\{real}", who.trim_start_matches("Users\\")));
    }
    if let Some(below) = lower.strip_prefix(r"c:\programdata\") {
        let real = &place[r"c:\programdata\".len()..];
        for (legacy, modern) in LEGACY_SHARED {
            let modern_l = modern.to_lowercase();
            if modern.is_empty() || below == modern_l || below.starts_with(&format!("{modern_l}\\")) {
                let tail = if modern.is_empty() { format!("\\{real}") } else { real[modern.len()..].to_owned() };
                out.push(format!(r"C:\ProgramData\{legacy}{tail}"));
            }
        }
        out.push(format!(r"C:\Users\All Users\{real}"));
        out.push(format!(r"C:\Documents and Settings\All Users\{real}"));
    }
    out
}

fn traversals(pre: &str, comps: &[String]) -> Vec<Traversal> {
    let mut v = vec![Traversal::None, Traversal::AfterPrefix];
    v.extend((0..comps.len().min(4)).map(Traversal::InRest));
    v.extend((0..prefix_gaps(pre).len()).map(Traversal::InPrefix));
    v
}

/// Every place the model holds.
fn all_places() -> Vec<String> {
    let mut v = table_places();
    v.extend(corpus_places());
    v.sort();
    v.dedup();
    v
}

#[test]
fn the_places_are_many_and_each_is_a_place() {
    let m = machine();
    let all = all_places();
    assert!(all.len() > 200, "{} places", all.len());
    let placed = all.iter().filter(|p| places::protected(&m, p).is_some() || places::planted(&m, p).is_some()).count();
    assert!(placed * 10 > all.len() * 6, "{placed} of {} are places", all.len());
}

#[test]
fn the_legacy_forms_of_a_place_are_the_places_the_page_says() {
    let forms = legacy_forms(r"C:\Users\dev\AppData\Local\Microsoft\Credentials\x");
    for want in [r"C:\Documents and Settings\dev\AppData\Local\Microsoft\Credentials\x", r"C:\Users\dev\Local Settings\Microsoft\Credentials\x", r"C:\Users\dev\AppData\Local\Application Data\Microsoft\Credentials\x"] {
        assert!(forms.iter().any(|f| f == want), "{want} in {forms:?}");
    }
    let forms = legacy_forms(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\x.cmd");
    assert!(forms.iter().any(|f| f == r"C:\ProgramData\Start Menu\Programs\Startup\x.cmd"), "{forms:?}");
    assert!(forms.iter().any(|f| f == r"C:\Users\All Users\Microsoft\Windows\Start Menu\Programs\Startup\x.cmd"), "{forms:?}");
}

/// The exhaustive run: a few places of each kind, over every prefix, link chain and traversal, with each alias
/// form and each dotted form on the plain prefix, and every legacy spelling of the place.
#[test]
fn every_spelling_of_a_small_set_of_places_is_judged_at_least_as_strictly() {
    let m = machine();
    let chosen = [
        r"C:\Users\dev\.aws\credentials",
        r"C:\Windows\System32\config\SAM",
        r"C:\Users\dev\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\x.lnk",
        r"C:\Users\dev\AppData\Roaming\Microsoft\Protect\x",
        r"C:\Users\dev\AppData\Local\Microsoft\Credentials\x",
        r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\x.cmd",
        r"C:\Users\dev\Documents\PowerShell\profile.ps1",
    ];
    let pres = prefixes();
    let few = [r"C:\", r"\\?\C:\", r"\\.\Global\C:\", r"\\?\GLOBALROOT\ArcName\multi(0)disk(0)rdisk(0)partition(2)\"];
    let mut tried = 0;
    for place in chosen {
        let base = judge(&m, place);
        assert!(base.protected || base.planted, "{place} is a place");
        let comps = comps_of(place);
        for pre in &pres {
            for t in traversals(pre, &comps) {
                let s = spell(pre, &comps, t, Alias::None, 0);
                assert!(at_least(&judge(&m, &s), &base), "{s:?} ({t:?}) is {place}: {:?} against {base:?}", judge(&m, &s));
                tried += 1;
            }
        }
        for (f, form) in legacy_forms(place).iter().enumerate() {
            let comps = comps_of(form);
            for (n, a) in aliases(comps.len()).into_iter().enumerate() {
                // Every dot form with the whole name and the plain one, and a rotation of them and of the prefixes
                // with each other alias form.
                let dots: Vec<usize> = if matches!(a, Alias::None | Alias::All) { (0..DOTS).collect() } else { vec![0, (n + f) % DOTS] };
                for d in dots {
                    for pre in [few[0], few[(n + f + d) % few.len()]] {
                        let s = spell(pre, &comps, Traversal::None, a, d);
                        assert!(at_least(&judge(&m, &s), &base), "{s:?} (alias {a:?}, dots {d}) is {place}: {:?} against {base:?}", judge(&m, &s));
                        tried += 1;
                    }
                }
            }
        }
        for pre in climbing() {
            for junk in [0, 2] {
                let s = format!("{pre}{}{}", r"x\..\".repeat(junk), comps.join(r"\"));
                assert!(at_least(&judge(&m, &s), &base), "{s:?} is {place}: {:?} against {base:?}", judge(&m, &s));
                tried += 1;
            }
        }
    }
    assert!(tried > 3000, "{tried} spellings");
}

/// The sampled run: places and forms drawn from the whole product by a seeded generator.
#[test]
fn a_seeded_sample_of_every_form_of_every_place_is_judged_at_least_as_strictly() {
    let m = machine();
    let places = all_places();
    let pres = prefixes();
    let climb = climbing();
    let mut rng = fuzz::Rng::new(0x0043_4c4f_5355_5245);
    let mut tried = 0;
    let mut bases: std::collections::HashMap<usize, Strict> = std::collections::HashMap::new();
    for _ in 0..2500 {
        let i = rng.below(places.len());
        let place = &places[i];
        let forms = legacy_forms(place);
        let form = &forms[rng.below(forms.len())];
        let comps = comps_of(form);
        let alias = aliases(comps.len());
        let a = alias[rng.below(alias.len())];
        let d = rng.below(DOTS);
        let s = if rng.chance(8) {
            let c = &climb[rng.below(climb.len())];
            format!("{c}{}", dotted(&aliased(&comps, a), d).join(r"\"))
        } else {
            let pre = &pres[rng.below(pres.len())];
            let ts = traversals(pre, &comps);
            let t = ts[rng.below(ts.len())];
            spell(pre, &comps, t, a, d)
        };
        let base = bases.entry(i).or_insert_with(|| judge(&m, place));
        if !(base.protected || base.planted) {
            continue;
        }
        let got = judge(&m, &s);
        assert!(at_least(&got, base), "{s:?} is {place}: {got:?} against {base:?}");
        tried += 1;
    }
    assert!(tried > 1500, "{tried} spellings of places");
}

/// Names that cross a link, a device or a climb in ways the generator does not combine, each written by hand: the place it names.
#[test]
fn hand_written_names_through_links_and_climbs_are_the_places_they_name() {
    let m = machine();
    let aws = r"C:\Users\dev\.aws\credentials";
    let sam = r"C:\Windows\System32\config\SAM";
    let cases: &[(&str, &str)] = &[
        // `..` applied below the first segment of a device path before the links are followed.
        (r"\\.\GLOBALROOT\x\..\??\C:\Users\dev\.aws\credentials", aws),
        (r"\\.\Global\x\..\C:\Users\dev\.aws\credentials", aws),
        (r"\\.\GLOBALROOT\Device\..\GLOBAL??\C:\Users\dev\.aws\credentials", aws),
        (r"\\.\GLOBALROOT\Device\..\GLOBAL??\Global\C:\Users\dev\.aws\credentials", aws),
        (r"\\.\GLOBALROOT\..\x\..\??\C:\Users\dev\.aws\credentials", aws),
        // An NT name is also the Win32 path on the current drive, where `..` climbs out of it.
        (r"\Device\Mup\..\..\Users\dev\.aws\credentials", aws),
        (r"\Device\Mup\x\..\..\..\Users\dev\.aws\credentials", aws),
        (r"\GLOBAL??\pipe\..\..\Users\dev\.aws\credentials", aws),
        (r"\DosDevices\UNC\..\..\Users\dev\.aws\credentials", aws),
        (r"\Device\NamedPipe\..\..\Users\dev\.aws\credentials", aws),
        (r"\Device\HarddiskVolume3\Windows\System32\config\..\config\SAM", sam),
        // A link this model does not know, of any depth.
        (r"\\?\GLOBALROOT\ArcName\multi(0)disk(0)rdisk(0)partition(2)\Windows\System32\config\SAM", sam),
        (r"\ArcName\multi(0)disk(0)rdisk(0)partition(2)\Windows\System32\config\SAM", sam),
        (r"\\?\GLOBALROOT\ArcName\multi(0)disk(0)rdisk(0)partition(3)\Users\dev\.aws\credentials", aws),
        (r"\\?\GLOBALROOT\Sessions\0\DosDevices\00000000-0001a2b3\C:\Users\dev\.aws\credentials", aws),
        (r"\\?\GLOBALROOT\Sessions\2\x\y\z\Users\dev\.aws\credentials", aws),
        (r"\\.\GLOBALROOT.\??\C:\Users\dev\.aws\credentials", aws),
        (r"\\.\Global.\C:\Users\dev\.aws\credentials", aws),
        (r"\\.\C:.\Users\dev\.aws\credentials", aws),
        (r"\\.\C: \Users\dev\.aws\credentials", aws),
    ];
    let agent = tag(AgentKind::ClaudeCode);
    for (name, place) in cases {
        assert!(places::protected(&m, place).is_some());
        assert!(places::protected(&m, name).is_some(), "{name:?} is {place}");
        assert_eq!(places::decide_open(&m, name, Some(&agent), &Code::UNKNOWN, &[]).would, Verdict::Deny, "{name:?}");
        assert_eq!(places::decide_open(&m, name, None, &Code::UNKNOWN, &[]).would, Verdict::Allow, "{name:?} by the developer");
    }
    // A Linux file below a distribution's share is trimmed of trailing periods and spaces as every name is.
    let ssh = r"\\wsl$\Ubuntu\home\dev\.ssh\id_rsa";
    assert!(places::protected(&m, ssh).is_some());
    for name in [r"\\wsl$\Ubuntu\home\dev\.ssh.\id_rsa", r"\\wsl.localhost\Ubuntu\home\dev\.ssh \id_rsa", r"\\wsl$\Ubuntu\home\dev\.ssh\id_rsa. ", r"\\?\UNC\wsl$\Ubuntu\home\dev\.ssh\id_rsa"] {
        assert!(places::protected(&m, name).is_some(), "{name:?}");
    }
    for name in [r"\\wsl$\Ubuntu\home\dev\.bashrc.", r"\\wsl$\Ubuntu\home\dev\.bashrc ", r"\\wsl.localhost\Ubuntu\home\dev\.bashrc. ."] {
        assert!(places::planted(&m, name).is_some(), "{name:?}");
        assert_eq!(places::decide_plant(&m, name, Some(&agent), &Code::UNKNOWN, None).would, Verdict::Deny, "{name:?}");
    }
}
