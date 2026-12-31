//! What a PowerShell line names, read as the host reads it, and when it cannot be read.
//!
//! PowerShell is the shell an agent works in on Windows, and a line of it names cmdlets
//! that are tools as `schtasks` is. A line is read in two stages, as PowerShell reads it.
//! The first is the host's own command line ([`super::cmdline::powershell`]): its
//! parameters, in any spelling and any unique start of a name, end at the first word
//! that is no parameter, which starts the command text. The second reads that text as
//! the language does: statements end at a new line, `;`, a pipe, `&&` and `||`; `(`, `{`
//! and `$(` open a place where a command stands; `&` and `.` call the next word or
//! string; an assignment, `return`, `in` and the keywords that take a pipeline are
//! followed by a command; a name may be qualified by its module, shortened to a pattern
//! that `Get-Command` would match, or spelt with a backtick, an adjacent quote or a
//! `+` between strings.
//!
//! A word is a command where it stands in command position, and also anywhere else
//! outside a string where it is a cmdlet or alias the tables judge, since a line cannot
//! be told from its arguments by position with certainty. A quoted string is data and is
//! not read, except where it is run: a statement that is a string, the word after `&` or
//! `.`, the argument of `Invoke-Expression`, of `[scriptblock]::Create` and of
//! `Start-Process` when it starts a PowerShell or `cmd`, a `$(...)` inside a double-quoted
//! string, and a string that is a cmdlet's name and nothing else, which a variable may carry
//! to a call. A commit message or a line of output that starts with a cmdlet's name is
//! no command.
//!
//! A line that is an encoded command, a script file or standard input, that runs a
//! script by any route, that runs a string it builds with `Invoke-Expression`, or that is
//! over the bound of the reading, cannot be read here and is judged as a line that was cut,
//! the worst reading.
//!
//! What this still cannot see: a name built by a variable, `-f` or `-join`, a call
//! through `.NET`, COM or `Get-Command -Verb -Noun`, a function the line defines, and an
//! alias the profile defines. Sources, from Microsoft Learn: `about_PowerShell_exe` and
//! `about_Pwsh` for the parameters, and each cmdlet's page for its aliases. How the language
//! lexes a line is from knowledge of the language, not from a page: unverified.

use std::collections::HashSet;

use super::cmdline::{Line, names_script, powershell};
use super::tools;

/// An alias of a cmdlet the table judges, and the cmdlet. `curl` and `wget` are
/// aliases of `Invoke-WebRequest` in Windows PowerShell 5.1 only (its page for
/// PowerShell 7 lists `iwr` alone), and they are read so in both, the stricter. An
/// `sc` in PowerShell is `Set-Content`, which the table does not judge, and not the
/// service tool; a line that wants that one names `sc.exe`. The aliases of the
/// LocalAccounts and CIM cmdlets (`nlu`, `algm`, `slu`, `iwmi`, `rwmi`, `ncim`, `rcim`,
/// `scim`, `icim`) are from knowledge, not a page: unverified.
pub const ALIASES: &[(&str, &str)] = &[
    ("iwr", "invoke-webrequest"),
    ("irm", "invoke-restmethod"),
    ("curl", "invoke-webrequest"),
    ("wget", "invoke-webrequest"),
    ("iex", "invoke-expression"),
    ("saps", "start-process"),
    ("start", "start-process"),
    ("swmi", "set-wmiinstance"),
    ("iwmi", "invoke-wmimethod"),
    ("rwmi", "remove-wmiobject"),
    ("icim", "invoke-cimmethod"),
    ("ncim", "new-ciminstance"),
    ("rcim", "remove-ciminstance"),
    ("scim", "set-ciminstance"),
    ("spsv", "stop-service"),
    ("sasv", "start-service"),
    ("slu", "set-localuser"),
    ("nlu", "new-localuser"),
    ("algm", "add-localgroupmember"),
    ("icm", "invoke-command"),
    ("ipmo", "import-module"),
    ("gcm", "get-command"),
    ("sp", "set-itemproperty"),
    ("si", "set-item"),
    ("cpp", "copy-itemproperty"),
    ("rp", "remove-itemproperty"),
    ("rnp", "rename-itemproperty"),
    ("clp", "clear-itemproperty"),
];

/// The most characters of one text read, and of all the texts one line holds together: a
/// line is at most 32,766 units, so this is room for every nesting there is.
pub const MAX_TEXT: usize = 1 << 16;
const MAX_WORK: usize = 1 << 19;
/// The deepest a string is read inside a string.
pub const MAX_DEPTH: usize = 6;
/// The most patterns matched against the names of the tables in one line.
const MAX_GLOBS: usize = 64;
/// The most commands one line is read to name.
const MAX_NAMES: usize = 8192;
/// The most prefixes of a name made of joined strings that are each read.
const CHAIN: usize = 8;

/// Keywords that a pipeline follows.
const KEYWORDS: &[&str] = &["return", "if", "elseif", "else", "while", "until", "do", "try", "catch", "finally", "begin", "process", "end", "in", "foreach", "for", "switch", "throw", "trap", "exit"];

/// Programs that `Start-Process` can run PowerShell code through.
const HOSTS: &[&str] = &["powershell", "pwsh", "powershell_ise", "cmd"];

/// What a line is read to name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reading {
    /// The commands named, folded, aliases read as their cmdlets, module names taken off, once each in the order found.
    pub commands: Vec<String>,
    /// The parameters given to a command, as its name and the parameter's, folded, without
    /// its dash or what follows a colon: a name may be given by any start of it, so what
    /// is kept is what was written.
    pub params: Vec<(String, String)>,
    /// The line cannot be read: its command is encoded, a script's or standard input's, a
    /// string it builds and runs, or it is over the bound.
    pub unread: bool,
}

impl Reading {
    /// Whether the command was given a parameter that `name` starts with: `-Cred` is
    /// `-Credential` where no other parameter of the command starts so.
    pub fn has_param(&self, command: &str, name: &str) -> bool {
        self.params.iter().any(|(c, p)| c == command && !p.is_empty() && name.starts_with(p.as_str()))
    }
}

/// An alias read as its cmdlet; any other name as it is.
pub fn resolve_alias(name: &str) -> &str {
    ALIASES.iter().find(|(a, _)| *a == name).map_or(name, |(_, c)| c)
}

/// A name with its module's taken off: `ScheduledTasks\Register-ScheduledTask` is
/// `Register-ScheduledTask`. Only where the qualifier looks like a module's name, one word
/// with no drive and no path.
fn unqualified(name: &str) -> &str {
    match name.split_once('\\') {
        Some((q, rest)) if !q.is_empty() && !rest.is_empty() && !rest.contains(['\\', '/']) && q.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.') => rest,
        _ => name,
    }
}

fn is_quote(c: char) -> bool {
    matches!(c, '"' | '\'' | '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}' | '\u{201c}' | '\u{201d}' | '\u{201e}')
}

fn is_double(c: char) -> bool {
    matches!(c, '"' | '\u{201c}' | '\u{201d}' | '\u{201e}')
}

fn is_blank(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\u{a0}' | '\u{c}')
}

fn is_delimiter(c: char) -> bool {
    is_blank(c) || matches!(c, '\n' | '\r' | ';' | '|' | '&' | '(' | ')' | '{' | '}' | ',' | '=' | '<' | '>') || is_quote(c)
}

/// Whether `pattern` matches `name`: `*` any run, `?` any one, `[a-z]` a class.
fn glob(pattern: &[char], name: &[char]) -> bool {
    let (mut p, mut s) = (0, 0);
    let mut back: Option<(usize, usize)> = None;
    while s < name.len() {
        if p < pattern.len() && pattern[p] == '*' {
            back = Some((p, s));
            p += 1;
            continue;
        }
        let hit = match pattern.get(p) {
            Some('?') => Some(p + 1),
            Some('[') => pattern[p..].iter().position(|&x| x == ']').filter(|&e| e > 1).and_then(|e| {
                let class = &pattern[p + 1..p + e];
                let mut k = 0;
                let mut ok = false;
                while k < class.len() {
                    if k + 2 < class.len() && class[k + 1] == '-' {
                        ok |= (class[k]..=class[k + 2]).contains(&name[s]);
                        k += 3;
                    } else {
                        ok |= class[k] == name[s];
                        k += 1;
                    }
                }
                ok.then_some(p + e + 1)
            }),
            Some(&x) if x == name[s] => Some(p + 1),
            _ => None,
        };
        match (hit, back) {
            (Some(next), _) => {
                p = next;
                s += 1;
            }
            (None, Some((bp, bs))) => {
                p = bp + 1;
                s = bs + 1;
                back = Some((bp, bs + 1));
            }
            (None, None) => return false,
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

/// A double-quoted string's text, `$(` expressions and variables left out: the text, whether it
/// holds a variable or an expression that is not empty (each is a `\u{1}`), and the
/// expressions. `raw` is what lies between the quotes, escapes not yet read.
fn expand(raw: &[char], quoted_by: Option<char>) -> (String, bool, Vec<String>) {
    let mut out = String::new();
    let mut unknown = false;
    let mut subs = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            '`' => {
                if let Some(&x) = raw.get(i + 1) {
                    out.push(x);
                }
                i += 2;
            }
            q if quoted_by.is_some() && is_double(q) && raw.get(i + 1).is_some_and(|&x| is_double(x)) => {
                out.push(q);
                i += 2;
            }
            '$' if raw.get(i + 1) == Some(&'(') => {
                let end = skip_balanced(raw, i + 2).min(raw.len());
                let close = if end > i + 2 && raw.get(end - 1) == Some(&')') { end - 1 } else { end };
                let inner: String = raw[i + 2..close].iter().collect();
                if !inner.trim().is_empty() {
                    out.push('\u{1}');
                    unknown = true;
                }
                subs.push(inner);
                i = end;
            }
            '$' if raw.get(i + 1).is_some_and(|&x| x.is_alphanumeric() || matches!(x, '_' | '{' | '?' | ':')) => {
                out.push('\u{1}');
                unknown = true;
                i += 1;
                if raw[i] == '{' {
                    while i < raw.len() && raw[i] != '}' {
                        i += 1;
                    }
                    i += 1;
                } else {
                    while i < raw.len() && (raw[i].is_alphanumeric() || matches!(raw[i], '_' | ':')) {
                        i += 1;
                    }
                }
            }
            x => {
                out.push(x);
                i += 1;
            }
        }
    }
    (out, unknown, subs)
}

/// The index after the `)` that closes the one opened before `from`, or the end of `c`.
fn skip_balanced(c: &[char], from: usize) -> usize {
    let mut depth = 1usize;
    let mut i = from;
    while i < c.len() {
        match c[i] {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            '`' => i += 1,
            q if is_quote(q) => {
                i += 1;
                while i < c.len() && !(is_quote(c[i]) && is_double(c[i]) == is_double(q)) {
                    if c[i] == '`' && is_double(q) {
                        i += 1;
                    }
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    c.len()
}

/// One piece of text a name is made of.
struct Cand {
    text: String,
    quoted: bool,
    unknown: bool,
}

/// Where the reading is in a statement.
struct St {
    /// A command may stand next.
    cmd: bool,
    /// A statement starts here.
    stmt: bool,
    /// The next word or string is called: `&` or `.` came before it.
    call: bool,
    /// The command of this statement.
    cur: Option<String>,
    /// A string here is code: after `Invoke-Expression` or `[scriptblock]::Create`.
    run: bool,
    /// `Start-Process` has named a program that runs PowerShell: its strings are a command line.
    host: bool,
}

impl St {
    fn start() -> St {
        St { cmd: true, stmt: true, call: false, cur: None, run: false, host: false }
    }
}

struct Cx {
    commands: Vec<String>,
    params: Vec<(String, String)>,
    seen: HashSet<String>,
    unread: bool,
    work: usize,
    globs: usize,
}

impl Cx {
    fn push(&mut self, name: &str) {
        if self.seen.contains(name) {
            return;
        }
        if self.commands.len() >= MAX_NAMES {
            self.unread = true;
            return;
        }
        self.seen.insert(name.to_owned());
        self.commands.push(name.to_owned());
    }

    /// Every command of the tables that `pattern` could name, each pushed. A pattern that
    /// names too little or too many to read is no more than the bound.
    fn push_matching(&mut self, pattern: &str) {
        let literal = pattern.chars().filter(|c| !matches!(c, '*' | '?' | '[' | ']' | '\u{1}')).count();
        if literal < 3 || self.globs >= MAX_GLOBS {
            self.unread = true;
            return;
        }
        self.globs += 1;
        let pat: Vec<char> = pattern.chars().map(|c| if c == '\u{1}' { '*' } else { c }).collect();
        for name in tools::ps_all_names() {
            let n: Vec<char> = name.chars().collect();
            if glob(&pat, &n) {
                self.push(resolve_alias(name));
            }
        }
    }

    /// Reads the host's command line: its parameters in each reading of the line, and
    /// the command text that starts the earliest.
    fn line(&mut self, line: &Line, depth: usize) {
        if depth > MAX_DEPTH {
            self.unread = true;
            return;
        }
        let mut done: Vec<Vec<String>> = Vec::new();
        for args in [&line.args, &line.shell_args, &line.plain_args] {
            let p = powershell(args);
            self.unread |= p.encoded || p.stdin || p.file || p.over;
            let texts: Vec<String> = p.text.into_iter().chain(p.more).collect();
            if !done.contains(&texts) {
                for t in &texts {
                    self.text(t, depth);
                }
                done.push(texts);
            }
        }
    }

    /// Reads command text as the language does.
    fn text(&mut self, text: &str, depth: usize) {
        if depth > MAX_DEPTH || text.len() > 4 * MAX_TEXT {
            self.unread = true;
            return;
        }
        let c: Vec<char> = text.chars().collect();
        if c.len() > MAX_TEXT {
            self.unread = true;
            return;
        }
        self.work += c.len();
        if self.work > MAX_WORK {
            self.unread = true;
            return;
        }
        let n = c.len();
        let mut st = St::start();
        let mut i = 0;
        while i < n {
            match c[i] {
                x if is_blank(x) => i += 1,
                '\n' | '\r' | ';' => {
                    st = St::start();
                    i += 1;
                }
                '|' => {
                    st = St::start();
                    i += if c.get(i + 1) == Some(&'|') { 2 } else { 1 };
                }
                '&' => {
                    let both = c.get(i + 1) == Some(&'&');
                    st = St::start();
                    st.call = !both;
                    i += if both { 2 } else { 1 };
                }
                '(' => {
                    st.cmd = true;
                    st.stmt = false;
                    i += 1;
                }
                ')' => {
                    st.cmd = false;
                    st.call = false;
                    i += 1;
                }
                '{' => {
                    st.cmd = true;
                    st.stmt = true;
                    i += 1;
                }
                '}' => {
                    st.cmd = true;
                    st.stmt = false;
                    i += 1;
                }
                '=' => {
                    st.cmd = true;
                    st.stmt = false;
                    st.call = false;
                    i += 1;
                }
                ',' | '>' => {
                    st.cmd = false;
                    i += 1;
                }
                '<' if c.get(i + 1) == Some(&'#') => {
                    i += 2;
                    while i < n && !(c[i] == '#' && c.get(i + 1) == Some(&'>')) {
                        i += 1;
                    }
                    i += 2;
                }
                '<' => {
                    st.cmd = false;
                    i += 1;
                }
                '#' => {
                    while i < n && c[i] != '\n' {
                        i += 1;
                    }
                }
                _ => {
                    let (cands, next) = self.glued(&c, i, depth);
                    i = next.max(i + 1);
                    let (in_cmd, call, stmt) = (st.cmd, st.call, st.stmt);
                    for (k, cand) in cands.iter().enumerate() {
                        self.token(cand, (in_cmd, call, stmt, k + 1 == cands.len()), &mut st, depth);
                    }
                    let last = cands.last();
                    let folded = last.map(|l| l.text.to_lowercase()).unwrap_or_default();
                    let word = last.is_some_and(|l| !l.quoted);
                    st.stmt = false;
                    if word && folded == "." && in_cmd {
                        st.call = true;
                        st.cmd = true;
                    } else {
                        st.call = false;
                        st.cmd = word && KEYWORDS.contains(&folded.as_str());
                    }
                }
            }
        }
    }

    /// The token that starts at `i`: a bare word, a string, a here-string, or any of them
    /// joined by being next to each other or by `+` between strings, as each prefix of
    /// the join: a name that text was added after is still found. Gives the candidates
    /// and where the token ends.
    fn glued(&mut self, c: &[char], mut i: usize, depth: usize) -> (Vec<Cand>, usize) {
        let n = c.len();
        let mut acc = String::new();
        let mut cands: Vec<Cand> = Vec::new();
        let (mut quoted, mut unknown) = (false, false);
        let mut pieces = 0usize;
        loop {
            let before = i;
            if let Some(body) = here_start(c, i) {
                // A here-string runs to a line that starts with its closing quote and `@`.
                let q = c[i + 1];
                let close = q_close(q);
                let mut end = n;
                let mut after = n;
                let mut k = body;
                while k + 1 < n {
                    if c[k] == close && c[k + 1] == '@' && (k == body || c[k - 1] == '\n') {
                        end = k;
                        after = k + 2;
                        break;
                    }
                    k += 1;
                }
                let raw = &c[body.min(end)..end];
                if is_double(q) {
                    let (t, u, subs) = expand(raw, None);
                    for s in subs {
                        self.text(&s, depth + 1);
                    }
                    acc.push_str(&t);
                    unknown |= u;
                } else {
                    acc.extend(raw.iter());
                }
                quoted = true;
                i = after;
            } else if i < n && is_quote(c[i]) {
                let dbl = is_double(c[i]);
                let mut j = i + 1;
                let mut raw: Vec<char> = Vec::new();
                while j < n {
                    let x = c[j];
                    if dbl && x == '`' {
                        raw.push(x);
                        if let Some(&y) = c.get(j + 1) {
                            raw.push(y);
                        }
                        j += 2;
                    } else if dbl && x == '$' && c.get(j + 1) == Some(&'(') {
                        let end = skip_balanced(c, j + 2).min(n);
                        raw.extend(&c[j..end]);
                        j = end;
                    } else if is_quote(x) && is_double(x) == dbl {
                        if c.get(j + 1).is_some_and(|&y| is_quote(y) && is_double(y) == dbl) {
                            // A doubled quote is one inside the string.
                            raw.push(x);
                            raw.push(c[j + 1]);
                            j += 2;
                        } else {
                            j += 1;
                            break;
                        }
                    } else {
                        raw.push(x);
                        j += 1;
                    }
                }
                if dbl {
                    let (t, u, subs) = expand(&raw, Some(c[i]));
                    for s in subs {
                        self.text(&s, depth + 1);
                    }
                    acc.push_str(&t);
                    unknown |= u;
                } else {
                    let mut k = 0;
                    while k < raw.len() {
                        acc.push(raw[k]);
                        k += if is_quote(raw[k]) && raw.get(k + 1).is_some_and(|&y| is_quote(y) && !is_double(y)) { 2 } else { 1 };
                    }
                }
                quoted = true;
                i = j.min(n);
            } else {
                let mut word = String::new();
                while i < n && !is_delimiter(c[i]) {
                    if c[i] == '`' {
                        match c.get(i + 1) {
                            Some('\n' | '\r') | None => {
                                i += 1;
                                break;
                            }
                            Some(&x) => {
                                word.push(x);
                                i += 2;
                            }
                        }
                    } else {
                        word.push(c[i]);
                        i += 1;
                    }
                }
                acc.push_str(&word);
            }
            if i == before {
                i += 1;
            }
            pieces += 1;
            self.work += i - before;
            if pieces <= CHAIN {
                cands.push(Cand { text: acc.clone(), quoted, unknown });
            }
            // Next to another piece, or joined to a string by `+`.
            let adjacent = i < n && (is_quote(c[i]) || (!is_delimiter(c[i]) && c[i] != '#' && !(quoted && c[i] == '+')));
            if adjacent {
                continue;
            }
            if quoted {
                let mut j = i;
                while j < n && is_blank(c[j]) {
                    j += 1;
                }
                if j < n && c[j] == '+' {
                    j += 1;
                    while j < n && is_blank(c[j]) {
                        j += 1;
                    }
                    if j < n && (is_quote(c[j]) || c[j] == '@') {
                        i = j;
                        continue;
                    }
                }
            }
            break;
        }
        if pieces > CHAIN {
            cands.push(Cand { text: acc, quoted, unknown });
        }
        (cands, i)
    }

    /// What one token comes to, where `in_cmd` says a command may stand here, `call` that
    /// `&` or `.` is before it and `stmt` that a statement starts here.
    fn token(&mut self, cand: &Cand, at: (bool, bool, bool, bool), st: &mut St, depth: usize) {
        let (in_cmd, call, stmt, last) = at;
        let f = cand.text.to_lowercase();
        let target = in_cmd || call;
        if cand.quoted {
            let t = f.trim();
            // A program that runs PowerShell, named by a string: the strings after it are its command line.
            let names_host = st.cur.as_deref() == Some("start-process") && !target && HOSTS.contains(&t.trim_matches('"').rsplit(['\\', '/']).next().unwrap_or("").trim_end_matches(".exe"));
            if target && names_script(t) {
                self.unread = true;
            }
            if st.run {
                self.text(&cand.text, depth + 1);
            } else if st.host {
                let line = Line::parse(&format!("powershell {}", cand.text), true);
                self.line(&line, depth + 1);
            } else if call || (stmt && in_cmd) {
                if call && cand.unknown && !t.is_empty() {
                    self.push_matching(t);
                }
                self.text(&cand.text, depth + 1);
            } else if st.cur.as_deref() == Some("get-command") && t.contains(['*', '?', '[']) && !t.is_empty() {
                self.push_matching(t);
            } else if last {
                let name = resolve_alias(unqualified(t));
                if tools::ps_known(name) {
                    self.push(name);
                }
            }
            st.host |= names_host;
            return;
        }
        if f.starts_with('$') || f.is_empty() || f == "." && in_cmd {
            return;
        }
        let name = resolve_alias(if target { unqualified(&f) } else { &f }).to_owned();
        let glob = f.contains(['*', '?', '[']);
        if target {
            if names_script(&f) {
                self.unread = true;
            }
            if glob {
                self.push_matching(&f);
            } else {
                self.push(&name);
            }
            st.cur = Some(name.clone());
        } else {
            if st.cur.as_deref() == Some("import-module") && names_script(&f) {
                self.unread = true;
            }
            if let (Some(cur), Some(p)) = (&st.cur, f.strip_prefix('-')) {
                let p = p.split(':').next().unwrap_or("");
                if !p.is_empty() && self.params.len() < MAX_NAMES {
                    self.params.push((cur.clone(), p.to_owned()));
                    if cur == "invoke-command" && "filepath".starts_with(p) {
                        self.unread = true;
                    }
                }
            }
            if st.cur.as_deref() == Some("get-command") && glob {
                self.push_matching(&f);
            } else if tools::ps_known(&name) {
                self.push(&name);
            }
        }
        if name == "invoke-expression" || f.ends_with("]::create") || f.ends_with(".invokescript") || f.ends_with(".newscriptblock") {
            st.run = true;
        }
        if st.cur.as_deref() == Some("start-process") && !target {
            let base = f.trim_matches(|x| x == '"' || x == '\'').rsplit(['\\', '/']).next().unwrap_or("").trim_end_matches(".exe");
            st.host |= HOSTS.contains(&base);
        }
    }
}

/// Where the body of a here-string starts, if one starts at `i`: `@`, a quote, white space,
/// and a new line.
fn here_start(c: &[char], i: usize) -> Option<usize> {
    if c.get(i) != Some(&'@') || !c.get(i + 1).is_some_and(|&q| is_quote(q)) {
        return None;
    }
    let mut j = i + 2;
    while j < c.len() && is_blank(c[j]) {
        j += 1;
    }
    match c.get(j) {
        Some('\r') if c.get(j + 1) == Some(&'\n') => Some(j + 2),
        Some('\n' | '\r') => Some(j + 1),
        _ => None,
    }
}

fn q_close(q: char) -> char {
    match q {
        '\u{2018}' | '\u{2019}' | '\u{201a}' | '\u{201b}' => '\'',
        '\u{201c}' | '\u{201d}' | '\u{201e}' => '"',
        x => x,
    }
}

impl Cx {
    fn new() -> Cx {
        Cx { commands: Vec::new(), params: Vec::new(), seen: HashSet::new(), unread: false, work: 0, globs: 0 }
    }

    fn done(self) -> Reading {
        let unread = self.unread || self.seen.contains("invoke-expression");
        Reading { commands: self.commands, params: self.params, unread }
    }
}

/// Reads a line: the host's parameters, then the command text. Work is linear in the
/// line, which is cut at the longest a line can be, and a reading that would take more than
/// its bound is [`Reading::unread`].
pub fn read(line: &Line) -> Reading {
    let mut cx = Cx::new();
    cx.line(line, 0);
    cx.done()
}

/// Reads command text alone, as the language does ([`read`] without the host's parameters).
pub fn read_text(text: &str) -> Reading {
    let mut cx = Cx::new();
    cx.text(text, 0);
    cx.done()
}

/// The commands a line names, folded and with aliases read as their cmdlets, in the order
/// found, in every reading of the line.
pub fn commands(line: &Line) -> Vec<String> {
    read(line).commands
}

/// Whether the line names the cmdlet.
pub fn names(line: &Line, cmdlet: &str) -> bool {
    commands(line).iter().any(|c| c == cmdlet)
}

/// Whether the line cannot be read: its command is encoded, a script's or standard input's,
/// a script is run by any route, a string it builds is run, or it is over the bound.
pub fn unread(line: &Line) -> bool {
    read(line).unread
}
