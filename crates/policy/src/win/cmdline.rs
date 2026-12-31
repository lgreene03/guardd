//! A Windows command line as the program that gets it reads it.
//!
//! Sources, from Microsoft Learn: "Parsing C command-line arguments"
//! (`cpp/c-language/`), `CommandLineToArgvW` (`windows/win32/api/shellapi/`),
//! `CreateProcessW` (`windows/win32/api/processthreadsapi/`), `cmd`
//! (`windows-server/administration/windows-commands/`), `about_PowerShell_exe`
//! and `about_Pwsh` (`powershell/module/microsoft.powershell.core/about/`) and
//! "MSBuild Response Files" (`visualstudio/msbuild/`). What those pages do not
//! say is marked unverified.
//!
//! A process gets one string and each program splits it as it likes. So a line
//! is read three ways, the C runtime's, `CommandLineToArgvW`'s and plain
//! white space, and a question is answered yes if any reading says yes. That is
//! also what keeps a refusal from weakening: each question here is asked of
//! words that only grow when arguments are added after them, and a line the
//! sensor could not read whole is never taken for one that was, and a line with
//! an `@file` is told apart, for the programs that read one.

/// The longest command line there is, in UTF-16 units, without its
/// terminating null: `CreateProcessW` takes 32,767 including it.
pub const MAX_CHARS: usize = 32_766;

/// Why the arguments of a line are not all known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotWhole {
    /// The sensor says it did not read all of it.
    Cut,
    /// It is longer than any command line can be, so it was cut or made up.
    TooLong,
    /// It holds a null, where programs disagree about where the line ends.
    Null,
}

/// A command line, read the ways programs read one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// The text read, up to [`MAX_CHARS`].
    pub raw: String,
    /// The arguments by the C runtime's rules, the program name first.
    pub args: Vec<String>,
    /// The arguments by `CommandLineToArgvW`'s documented rules.
    pub shell_args: Vec<String>,
    /// The text split at white space with its quotes taken out, the program first: a third
    /// reading, for a program that splits its line as neither of the two above do.
    pub plain_args: Vec<String>,
    /// Why some argument may be unknown, or none.
    pub not_whole: Option<NotWhole>,
    /// Every word after the program name in every reading, folded: the
    /// arguments of both, and the text between white space with and without
    /// its quotes.
    words: Vec<String>,
    /// The words a program could take whole, folded: the arguments of both
    /// readings, and the text between white space with its quotes taken out.
    plain: Vec<String>,
    /// The whole text, folded.
    lower: String,
    /// Whether a word is an `@` and a name, which a program that reads
    /// response files takes as one.
    response: bool,
}

fn is_blank(c: char) -> bool {
    c == ' ' || c == '\t'
}

/// The C runtime's reading of `text`: the program name by its own rule, the
/// rest by the rules of the page, the backslash runs before a quote and a
/// doubled quote inside quotes included. With `shell`, `CommandLineToArgvW`'s
/// documented rules instead: no doubled quote, and a first argument of nothing
/// where the line starts with white space.
fn split(text: &str, shell: bool) -> Vec<String> {
    let c: Vec<char> = text.chars().collect();
    let n = c.len();
    let mut out = Vec::new();
    let mut i = 0;
    if shell && c.first().is_some_and(|&x| is_blank(x)) {
        out.push(String::new());
    } else {
        while i < n && is_blank(c[i]) {
            i += 1;
        }
        if i < n {
            // The program name: quotes may surround parts of it, and nothing
            // else is special.
            let mut name = String::new();
            let mut quoted = false;
            while i < n && (quoted || !is_blank(c[i])) {
                if c[i] == '"' {
                    quoted = !quoted;
                } else {
                    name.push(c[i]);
                }
                i += 1;
            }
            out.push(name);
        }
    }
    loop {
        while i < n && is_blank(c[i]) {
            i += 1;
        }
        if i >= n {
            break;
        }
        let mut arg = String::new();
        let mut quoted = false;
        loop {
            let mut slashes = 0;
            while i < n && c[i] == '\\' {
                slashes += 1;
                i += 1;
            }
            if i < n && c[i] == '"' {
                arg.extend(std::iter::repeat_n('\\', slashes / 2));
                if slashes % 2 == 1 {
                    arg.push('"');
                    i += 1;
                } else if !shell && quoted && i + 1 < n && c[i + 1] == '"' {
                    arg.push('"');
                    i += 2;
                } else {
                    quoted = !quoted;
                    i += 1;
                }
                continue;
            }
            arg.extend(std::iter::repeat_n('\\', slashes));
            if i >= n || (!quoted && is_blank(c[i])) {
                break;
            }
            arg.push(c[i]);
            i += 1;
        }
        out.push(arg);
    }
    out
}

/// `raw` cut to [`MAX_CHARS`] units, and whether anything was cut.
fn cut(raw: &str) -> (&str, bool) {
    let mut units = 0;
    for (i, c) in raw.char_indices() {
        units += c.len_utf16();
        if units > MAX_CHARS {
            return (&raw[..i], true);
        }
    }
    (raw, false)
}

impl Line {
    /// Reads `raw`, which the sensor `read_whole` or did not. Work is linear
    /// in the text, which is cut at the longest a line can be.
    pub fn parse(raw: &str, read_whole: bool) -> Line {
        let (text, too_long) = cut(raw);
        let args = split(text, false);
        let shell_args = split(text, true);
        let tokens = || text.split(is_blank).filter(|w| !w.is_empty());
        let stripped: Vec<String> = tokens().skip(1).map(|t| t.chars().filter(|&c| c != '"').collect::<String>().to_lowercase()).filter(|t| !t.is_empty()).collect();
        let plain: Vec<String> = args.iter().skip(1).chain(shell_args.iter().skip(1)).map(|w| w.to_lowercase()).chain(stripped).collect();
        let words: Vec<String> = plain.iter().cloned().chain(tokens().skip(1).map(str::to_lowercase)).collect();
        let response = words.iter().any(|w| w.starts_with('@') && w.len() > 1);
        let not_whole = if !read_whole {
            Some(NotWhole::Cut)
        } else if too_long {
            Some(NotWhole::TooLong)
        } else if text.contains('\0') {
            Some(NotWhole::Null)
        } else {
            None
        };
        let plain_args: Vec<String> = tokens().map(|t| t.chars().filter(|&c| c != '"').collect::<String>()).filter(|t| !t.is_empty()).collect();
        Line { raw: text.to_owned(), args, shell_args, plain_args, not_whole, words, plain, lower: text.to_lowercase(), response }
    }

    /// Whether every argument is known.
    pub fn whole(&self) -> bool {
        self.not_whole.is_none()
    }

    /// Whether a word is an `@` and a name. Only a program that reads response
    /// files makes it the arguments in a file: PowerShell and most others use
    /// `@` for other things, so what a line comes to is the caller's to say
    /// ([`super::tools::reads_response_files`]).
    pub fn names_response_file(&self) -> bool {
        self.response
    }

    /// The program name the line gives, by the C runtime's rule.
    pub fn program(&self) -> &str {
        self.args.first().map_or("", String::as_str)
    }

    /// Whether a word after the program name starts as `token` does, in any
    /// reading, folded: a verb or a switch. The prefix is the point: adding to
    /// the end of a word, or arguments after it, leaves it true.
    pub fn mentions(&self, token: &str) -> bool {
        let t = token.to_lowercase();
        self.words.iter().any(|w| w.starts_with(&t))
    }

    /// Whether a switch called `name` is given, as `/name`, `-name` or
    /// `--name`, whatever follows it ([`Line::mentions`]).
    pub fn has_switch(&self, name: &str) -> bool {
        ["/", "-", "--"].iter().any(|p| self.mentions(&format!("{p}{name}")))
    }

    /// Whether a word after the program name is `word`, whole and folded, in any
    /// reading.
    pub fn has_word(&self, word: &str) -> bool {
        let w = word.to_lowercase();
        self.plain.contains(&w)
    }

    /// Whether every word after the program name, in every reading, is one of
    /// `allowed`, folded: true of a line with none. A word added after the
    /// line that is not one of them makes it false, and so does a word made
    /// of more than one by a quote that never closes.
    pub fn only_words(&self, allowed: &[&str]) -> bool {
        self.plain.iter().all(|w| allowed.iter().any(|a| a.to_lowercase() == *w))
    }

    /// The whole text, folded.
    pub fn folded(&self) -> &str {
        &self.lower
    }

    /// The words a program could take whole, folded: the arguments of both
    /// readings after the program name, and the text between white space with its
    /// quotes taken out.
    pub fn plain_words(&self) -> &[String] {
        &self.plain
    }

    /// Whether the line, folded, holds `text` anywhere, a command's name inside a
    /// string a program is given to run.
    pub fn text_has(&self, text: &str) -> bool {
        self.lower.contains(&text.to_lowercase())
    }

    /// Whether the line carries a URL or a place on another machine ([`remote`]).
    pub fn remote(&self) -> bool {
        remote(&self.raw)
    }
}

/// Whether `text` holds a URL or a path on another machine: `scheme://` with a
/// scheme of two letters or more, a share, `\\server\share`, with any two
/// separators in front of it, where a word starts, or follows a quote, `=`, a
/// switch's colon or a switch itself (`/i\\server\share`, `/package\\server\share`), but
/// not a drive's colon (`C:\\src\\x` is a local path with doubled backslashes); and the
/// object manager's names that reach a share ([`reaches_share`]). Asked of the text
/// as written, with its quotes taken out, and with its carets taken out too, so that a name
/// split by quotes or by `cmd`'s escape is read whole, and with the value of an MSBuild
/// property that is a URL or starts with two slashes taken out ([`without_property_urls`]).
/// Each is a pattern in the text, so text added after one leaves it true.
pub fn remote(text: &str) -> bool {
    let text = without_property_urls(text);
    let unquoted: String = text.chars().filter(|&c| c != '"').collect();
    let plain: String = unquoted.chars().filter(|&c| c != '^').collect();
    [text.as_str(), unquoted.as_str(), plain.as_str()].iter().any(|t| url(t) || unc(t))
}

/// Whether `v`, folded, starts with `scheme://` with a scheme of two letters or more.
fn starts_with_scheme(v: &str) -> bool {
    v.find("://").is_some_and(|i| i >= 2 && v[..i].chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')) && v.starts_with(|c: char| c.is_ascii_alphabetic()))
}

/// `text` with the value of each MSBuild property that is a URL or starts with two slashes
/// replaced by `x`: `/p:RepositoryUrl=https://github.com/x/y` and `/p:Comment=//a/b` give the
/// build a string, not a place to read from. The switches are `/p`, `/prop`, `/property`,
/// `/rp` and `/restoreproperty` with `-` for `/`, at a word's start (that these are the names
/// MSBuild takes is not confirmed). A value
/// with a backslash, `\\host\share`, is a path and stays.
fn without_property_urls(text: &str) -> String {
    let c: Vec<char> = text.chars().collect();
    let mut out = c.clone();
    let blank = |x: char| matches!(x, ' ' | '\t' | '"' | '\'');
    let mut i = 0;
    while i < c.len() {
        if matches!(c[i], '/' | '-') && (i == 0 || blank(c[i - 1])) {
            let letters = c[i + 1..].iter().take(16).take_while(|x| x.is_ascii_alphabetic()).count();
            let name: String = c[i + 1..i + 1 + letters].iter().collect::<String>().to_lowercase();
            if matches!(name.as_str(), "p" | "prop" | "property" | "rp" | "restoreproperty") && c.get(i + 1 + letters) == Some(&':') {
                let begin = i + 2 + letters;
                let end = (begin..c.len()).find(|&k| blank(c[k])).unwrap_or(c.len());
                let mut s = begin;
                while s < end {
                    let e = (s..end).find(|&p| matches!(c[p], ';' | ',')).unwrap_or(end);
                    if let Some(eq) = (s..e).find(|&p| c[p] == '=') {
                        let value: String = c[eq + 1..e].iter().collect::<String>().to_lowercase();
                        if value.starts_with("//") || starts_with_scheme(&value) {
                            out[eq + 1..e].fill('x');
                        }
                    }
                    s = e + 1;
                }
                i = end.max(i + 1);
                continue;
            }
        }
        i += 1;
    }
    out.into_iter().collect()
}

fn url(t: &str) -> bool {
    t.match_indices("://").any(|(i, _)| {
        let scheme: Vec<char> = t[..i].chars().rev().take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')).collect();
        scheme.len() >= 2 && scheme.last().is_some_and(char::is_ascii_alphabetic)
    })
}

/// The components that follow the separators at `i`, folded, each with whether a
/// separator follows it: six at most, and the first twenty-four characters of each.
fn components(c: &[char], i: usize) -> Vec<(String, bool)> {
    let sep = |x: char| x == '\\' || x == '/';
    let mut out = Vec::new();
    let mut j = i;
    while out.len() < 6 {
        while j < c.len() && sep(c[j]) {
            j += 1;
        }
        if j >= c.len() {
            break;
        }
        let start = j;
        while j < c.len() && !sep(c[j]) && !c[j].is_whitespace() && c[j] != '"' && j - start < 24 {
            j += 1;
        }
        out.push((c[start..j].iter().collect::<String>().to_lowercase(), c.get(j).is_some_and(|&x| sep(x))));
        if j - start >= 24 {
            break;
        }
    }
    out
}

/// Whether the components are a name of the object manager that reaches a share, which Windows
/// reads as `\\server\share`: `UNC` after a marker, `?`, `.` or `??`, and up to four links in any
/// order, `GLOBALROOT`, `??`, `GLOBAL??` and `Global` (`\\?\UNC\`, `\\.\UNC\`, `\??\UNC\`,
/// `\\?\GLOBALROOT\??\UNC\`, `\\?\GLOBALROOT\GLOBAL??\UNC\`, `\\.\Global\UNC\`,
/// `\\?\Global\GLOBAL??\UNC\`, `\??\Global\UNC\`); and the redirector's devices, `Device\Mup\` and
/// `Device\LanmanRedirector\`, behind those or alone. That each is the link it is named as is
/// the path model's, which follows the same chains, and from knowledge of the object manager,
/// not from a page: unverified. A `UNC` folder with nothing before it is a folder.
fn reaches_share(parts: &[(String, bool)]) -> bool {
    let name = |k: usize| parts.get(k).map(|p| p.0.as_str());
    let mut k = 0;
    let mut marked = false;
    // The marker, then the links the model follows: up to four in any order and repeated.
    while k < 5 && matches!(name(k), Some("?" | "." | "??" | "globalroot" | "global??" | "global")) {
        k += 1;
        marked = true;
    }
    match name(k) {
        Some("unc") => marked && parts[k].1,
        Some("device") => matches!(name(k + 1), Some("mup" | "lanmanredirector")) && parts[k + 1].1,
        _ => false,
    }
}

fn unc(t: &str) -> bool {
    let c: Vec<char> = t.chars().collect();
    let sep = |x: char| x == '\\' || x == '/';
    let word_start = |x: char| matches!(x, ' ' | '\t' | '"' | '\'' | '=' | ',' | ';' | '(');
    // A place's name begins after a word starts or after a switch's colon that is not a
    // drive's (`C:` is a letter that begins a word or follows `=` or `:`; `/i:` is a
    // switch), or directly after a switch (`/i` or `/package` joined to the path).
    let starts = |i: usize| -> bool {
        if i == 0 || word_start(c[i - 1]) {
            return true;
        }
        if c[i - 1] == ':' {
            let drive = i >= 2 && c[i - 2].is_ascii_alphabetic() && (i < 3 || !(matches!(c[i - 3], '/' | '-') || c[i - 3].is_ascii_alphanumeric()));
            return !drive;
        }
        let letters = c[..i].iter().rev().take(17).take_while(|x| x.is_ascii_alphabetic()).count();
        (1..=16).contains(&letters) && i > letters && matches!(c[i - letters - 1], '/' | '-') && (i - letters < 2 || word_start(c[i - letters - 2]))
    };
    for i in 0..c.len().saturating_sub(2) {
        if !sep(c[i]) || !starts(i) {
            continue;
        }
        if reaches_share(&components(&c, i)) {
            return true;
        }
        if !(sep(c[i]) && sep(c[i + 1])) {
            continue;
        }
        let name = c[i + 2..].iter().take_while(|&&x| !sep(x) && !x.is_whitespace() && x != '"').count();
        if name > 0 && !matches!(c[i + 2], '?' | '.') && c.get(i + 2 + name).is_some_and(|&x| sep(x)) {
            return true;
        }
    }
    false
}

/// The characters `cmd` gives a meaning to outside quotes: the operators `&`
/// and `|` (so `&&` and `||`) and the redirections `<` and `>`, the escape `^`,
/// and the expansions `%` and `!`.
pub const CMD_SPECIAL: [char; 7] = ['&', '|', '<', '>', '^', '%', '!'];

/// Whether `text` has a character `cmd` reads as more than itself, wherever it
/// stands: quotes are not taken into account, so a quoted one counts.
pub fn cmd_special(text: &str) -> bool {
    text.contains(CMD_SPECIAL)
}

/// What `cmd` runs, from a line that gives it `/c` or `/k`: the text after the
/// first such switch that follows the program name, found whatever its case and
/// wherever it stands among the arguments, so that `/d/s/c` and `/c"..."` are
/// both read (the second unverified). `cmd` keeps the quotes round the string
/// only when all five of these hold: no `/s`, exactly one pair of quotes, none
/// of `& < > ( ) @ ^ |` within them, a space within them, and the string within
/// them an executable's name, which text cannot show. Otherwise it takes off
/// the first quote and the last. So both readings are given, the second only
/// where the string starts with a quote. None where the line has neither switch.
pub fn cmd_commands(raw: &str) -> Option<Vec<String>> {
    let (text, _) = cut(raw);
    let c: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < c.len() && is_blank(c[i]) {
        i += 1;
    }
    let mut quoted = false;
    while i < c.len() && (quoted || !is_blank(c[i])) {
        quoted ^= c[i] == '"';
        i += 1;
    }
    let at = (i..c.len().saturating_sub(1)).find(|&j| c[j] == '/' && matches!(c[j + 1], 'c' | 'C' | 'k' | 'K'))? + 2;
    let tail: String = c[at..].iter().collect::<String>().trim_start_matches(is_blank).to_owned();
    let mut out = vec![tail.clone()];
    if let Some(inner) = tail.strip_prefix('"') {
        let mut inner = inner.to_owned();
        if let Some(k) = inner.rfind('"') {
            inner.remove(k);
        }
        out.push(inner);
    }
    Some(out)
}

/// What a PowerShell host does with the word after a parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Takes {
    /// Nothing: a switch.
    Nothing,
    /// The next word, or the text after a colon in the same word.
    Value,
    /// Windows PowerShell's `-Version` takes a value and `pwsh`'s displays the version
    /// and takes none, so the next word is read both ways.
    Either,
    /// Everything after it is the command: `-Command` and `-CommandWithArgs`.
    Command,
    /// Everything after it is a script's path and its arguments: `-File`.
    Script,
}

/// A parameter of `powershell.exe` or `pwsh`.
#[derive(Clone, Copy, Debug)]
pub struct Param {
    /// The full name, folded.
    pub name: &'static str,
    /// The short forms the pages name that are not starts of the name.
    pub short: &'static [&'static str],
    pub takes: Takes,
    /// Its value is a command that Guard cannot read here.
    pub encoded: bool,
}

const fn param(name: &'static str, short: &'static [&'static str], takes: Takes) -> Param {
    Param { name, short, takes, encoded: false }
}

/// Every parameter of Windows PowerShell 5.1 and of PowerShell 7, with what it takes. Source: the
/// pages `about_PowerShell_exe` (`learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_powershell_exe`,
/// 5.1) and `about_Pwsh` (`.../about_pwsh`, 7.5), whose syntax lines and parameter lists
/// this is. Neither page says that a name may be shortened to any start of it, which
/// `pwsh` does for the names it lists short forms for; that every other start is read as the
/// name is unverified, and is the stricter reading. Which parameters take a word is the pages'. The
/// short `i` is listed under `-InputFormat` as well as `-Interactive`, which is the page's: Windows
/// PowerShell has no `-Interactive`, so by the start of its names `-i` is `-InputFormat` there (unverified).
pub const PS_PARAMS: &[Param] = &[
    param("command", &["c"], Takes::Command),
    param("commandwithargs", &["cwa"], Takes::Command),
    param("configurationfile", &[], Takes::Value),
    param("configurationname", &["config"], Takes::Value),
    param("custompipename", &[], Takes::Value),
    param("encodedarguments", &[], Takes::Value),
    Param { name: "encodedcommand", short: &["e", "ec"], takes: Takes::Value, encoded: true },
    param("executionpolicy", &["ex", "ep"], Takes::Value),
    param("file", &["f"], Takes::Script),
    param("help", &["h", "?"], Takes::Nothing),
    param("inputformat", &["inp", "if", "i"], Takes::Value),
    param("interactive", &["i"], Takes::Nothing),
    param("login", &["l"], Takes::Nothing),
    param("mta", &[], Takes::Nothing),
    param("noexit", &["noe"], Takes::Nothing),
    param("nologo", &["nol"], Takes::Nothing),
    param("noninteractive", &["noni"], Takes::Nothing),
    param("noprofile", &["nop"], Takes::Nothing),
    param("noprofileloadtime", &[], Takes::Nothing),
    param("outputformat", &["o", "of"], Takes::Value),
    param("psconsolefile", &[], Takes::Value),
    param("settingsfile", &["settings"], Takes::Value),
    param("sshservermode", &["sshs"], Takes::Nothing),
    param("sta", &[], Takes::Nothing),
    param("version", &["v"], Takes::Either),
    param("windowstyle", &["w"], Takes::Value),
    param("workingdirectory", &["wd", "wo"], Takes::Value),
];

/// What may start a parameter: `-`; `/`, which the 5.1 page says `cmd.exe` accepts; and the
/// en dash, em dash and horizontal bar that PowerShell's own language reads as a dash
/// (unverified for the command line, and the stricter reading).
pub const PS_DASHES: [char; 5] = ['-', '/', '\u{2013}', '\u{2014}', '\u{2015}'];

/// The parameters a word could be, folded and without its dash: its full name if it is
/// one; else the parameters it is a short form of, where the pages name it as one (`-c` is
/// `-Command`, though `-ConfigurationName` starts with `c` too), and `-i`, which is
/// `-Interactive` in `pwsh` and, by its start, `-InputFormat` in Windows PowerShell; else every
/// parameter whose name starts with it. More than one means the host would call it ambiguous or
/// take the first it knows, which is not known here, so every one is read.
pub fn resolve(word: &str) -> Vec<&'static Param> {
    let w = word.to_lowercase();
    if w.is_empty() {
        return Vec::new();
    }
    if let Some(p) = PS_PARAMS.iter().find(|p| p.name == w) {
        return vec![p];
    }
    let short: Vec<&'static Param> = PS_PARAMS.iter().filter(|p| p.short.contains(&w.as_str())).collect();
    if !short.is_empty() {
        return short;
    }
    PS_PARAMS.iter().filter(|p| p.name.starts_with(&w)).collect()
}

/// A word of a line as a parameter: its folded name, and what is attached to it after a colon
/// or after white space that quotes kept in the same word. None where it is no parameter.
fn param_word(arg: &str) -> Option<(String, Option<&str>)> {
    let rest = arg.strip_prefix(PS_DASHES)?;
    let end = rest.find(|c: char| c == ':' || is_blank(c)).unwrap_or(rest.len());
    let (name, tail) = rest.split_at(end);
    if name.is_empty() {
        return None;
    }
    Some((name.to_lowercase(), tail.get(1..).filter(|t| !t.is_empty())))
}

/// Whether `word` is `-`, which names standard input, or starts as a word that held `-` and
/// more inside quotes would.
fn is_stdin(word: &str) -> bool {
    word == "-" || word.starts_with("- ") || word.starts_with("-\t")
}

/// Whether a word names a script file: it ends in `.ps1`, `.psm1` or `.psd1`, with
/// quotes, and periods and spaces after it, taken off, in any case.
pub fn names_script(word: &str) -> bool {
    let w = word.trim_matches(|c: char| c == '"' || c == '\'' || c.is_whitespace()).trim_end_matches(['.', ' ']).to_lowercase();
    [".ps1", ".psm1", ".psd1"].iter().any(|e| w.ends_with(e))
}

/// The most places a reading of one line may start the command text at, each read in full: a
/// parameter that may or may not take a value, or a name that is more than one parameter,
/// makes another place. A line that makes more is judged as unread ([`Powershell::over`]).
pub const MAX_STARTS: usize = 16;

/// What a command line gives PowerShell, by its parameters, each as whether any reading of
/// the line gives it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Powershell {
    /// Code is given on the line: `-Command` or `-CommandWithArgs`, or a word that is no
    /// parameter, which Windows PowerShell reads as a command.
    pub command: bool,
    /// Code is given encoded, `-EncodedCommand`: not read here.
    pub encoded: bool,
    /// A script file is run: `-File`, or a first word that names one.
    pub file: bool,
    /// Commands are read from standard input: `-` as the value.
    pub stdin: bool,
    /// The command text: what follows `-Command`, or the first word that is no parameter and
    /// all after it, joined by spaces, from the earliest place any reading starts it.
    pub text: Option<String>,
    /// The texts of the other places a reading starts it, each distinct from the first: a word that
    /// is the value of a parameter in one reading is the command in another, and a text that
    /// starts there is read as one that starts there, not as part of the first.
    pub more: Vec<String>,
    /// More places than [`MAX_STARTS`] start the text, and the rest were not made.
    pub over: bool,
}

/// What the arguments, the program name first, give PowerShell. The host reads its
/// parameters left to right: a word that is no parameter ends them and starts the command
/// (`powershell Get-Date` runs `Get-Date`), `-Command` and `-File` take all that follows, and
/// a parameter that takes a value takes the next word. A word that could be more than one
/// parameter, a name that does not say which it is, or a parameter that may or may not take a
/// value, is read every way at once: the places the reading can be at are a set, so the
/// work is one step for each word, and each place a text starts at is a text of its own.
pub fn powershell(args: &[String]) -> Powershell {
    let a = &args[args.len().min(1)..];
    let n = a.len();
    let mut live = vec![false; n + 2];
    live[0] = true;
    let mut out = Powershell::default();
    // Where a command text starts: the word, and how far into it (after `-c:`).
    let mut starts: std::collections::BTreeSet<(usize, usize)> = std::collections::BTreeSet::new();
    for i in 0..n {
        if !live[i] {
            continue;
        }
        let arg = a[i].as_str();
        if is_stdin(arg) {
            out.stdin = true;
            continue;
        }
        let Some((name, attached)) = param_word(arg) else {
            out.command = true;
            out.file |= names_script(arg);
            starts.insert((i, 0));
            continue;
        };
        let found = resolve(&name);
        if found.is_empty() {
            // A host would refuse it. Read as a switch, and as the start of a command.
            out.command = true;
            out.file |= names_script(arg);
            starts.insert((i, 0));
            live[i + 1] = true;
            continue;
        }
        for p in found {
            out.encoded |= p.encoded;
            match p.takes {
                Takes::Command => {
                    out.command = true;
                    out.stdin |= attached.is_some_and(is_stdin) || (attached.is_none() && a.get(i + 1).is_some_and(|v| is_stdin(v)));
                    match attached {
                        Some(front) => starts.insert((i, arg.len() - front.len())),
                        None => starts.insert((i + 1, 0)),
                    };
                }
                Takes::Script => {
                    out.file = true;
                    out.stdin |= attached.is_some_and(is_stdin) || (attached.is_none() && a.get(i + 1).is_some_and(|v| is_stdin(v)));
                }
                Takes::Nothing => live[i + 1] = true,
                Takes::Value => live[if attached.is_some() { i + 1 } else { i + 2 }] = true,
                Takes::Either => {
                    live[i + 1] = true;
                    live[if attached.is_some() { i + 1 } else { i + 2 }] = true;
                }
            }
        }
    }
    out.over = starts.len() > MAX_STARTS;
    let mut texts: Vec<String> = Vec::new();
    for (at, within) in starts.into_iter().filter(|(at, _)| *at < n).take(MAX_STARTS) {
        let mut t = a[at].get(within..).unwrap_or("").to_owned();
        for w in &a[at + 1..] {
            if !t.is_empty() {
                t.push(' ');
            }
            t.push_str(w);
        }
        if !texts.contains(&t) {
            texts.push(t);
        }
    }
    let mut texts = texts.into_iter();
    out.text = texts.next();
    out.more = texts.collect();
    out
}
