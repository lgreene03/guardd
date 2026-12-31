//! Script text as `osascript` is given it. Two things are done with it, and
//! neither reads the script the way AppleScript or JavaScript for Automation
//! does, since no reading written here agrees with theirs in every case.
//!
//! The decision (R-021) is [`asks`]: whether the words of a window that hides
//! what is typed or asks for administrator privileges appear anywhere in the
//! text, in code, in a string, in a comment or in a regular expression, with
//! every escape decoded. The one exemption is a script that is wholly a
//! `display notification` statement ([`notification_only`]), whose shape is
//! checked by a small tokeniser that says no when it is unsure.
//!
//! The record of any run of osascript is [`vocabulary_form`]: the text with
//! every word that is not one of a fixed list of the languages' own words
//! replaced by `_`, so that what a script holds that is not one of them, a
//! password, a token, a number, a name, is never in it, whatever its shape or
//! encoding.
//!
//! Both are single passes over the bytes, and neither recurses.

/// The most bytes of script text read: the kernel's megabyte of arguments,
/// each byte of which that is not UTF-8 is three bytes of the text read from
/// it, and the newlines that join them. A whole read cannot pass it; past it
/// the text is taken to ask.
pub const MAX_SCAN: usize = 3 * (1 << 20) + 65_536;

/// The longest word kept to compare; longer ones are no word of interest.
const WORD: usize = 32;

/// The words of a window that hides what is typed (`hidden answer`) and that
/// asks for administrator privileges (`administrator privileges`), each
/// parameter's two words in order; JavaScript's names for them in one word,
/// `hiddenAnswer` and `administratorPrivileges`, which the scanner also takes
/// in lower case or with an underscore, since whether JavaScript for
/// Automation takes those spellings is not shown; and the dictionary's
/// four-character codes for them, `htxt` and `badm`, as a script compiled and
/// read back shows them, in lower case after `class` or `property`, or as a
/// key of a JavaScript object, before a colon, which is not shown to be
/// taken and is refused all the same.
#[derive(Default)]
struct Words {
    word: [u8; WORD],
    len: usize,
    long: bool,
    /// Whether a capital was typed in the word in hand.
    capital: bool,
    after_lower: bool,
    hidden: bool,
    administrator: bool,
    /// Whether the word before was `class` or `property`.
    after_class: bool,
    /// After a code that follows neither: 1 until a colon or a quotation mark
    /// shows whether it is a key, 2 after the quotation mark that closes it.
    key: u8,
    /// Where a comment between a code and its colon has got to.
    skip: Skip,
}

/// A comment read between a code and the colon that would make it a key.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Skip {
    #[default]
    No,
    /// After a `/`.
    Slash,
    /// In a `/* */` comment.
    Block,
    /// In a `/* */` comment, after a `*`.
    Star,
    /// In a `//` comment, to the end of its line.
    Line,
}

impl Words {
    /// Takes one byte of decoded text; true once a parameter's words are all
    /// seen. Anything that is no ASCII letter, digit or underscore ends a
    /// word, and a capital after a lower-case letter starts one, as
    /// JavaScript's `hiddenAnswer` does.
    fn byte(&mut self, b: u8) -> bool {
        if !(b.is_ascii_alphanumeric() || b == b'_') {
            self.after_lower = false;
            return self.end() || self.key(b);
        }
        let split = b.is_ascii_uppercase() && self.after_lower && self.end();
        if matches!(self.skip, Skip::No | Skip::Slash) {
            self.key = 0;
            self.skip = Skip::No;
        }
        self.after_lower = b.is_ascii_lowercase();
        self.capital |= b.is_ascii_uppercase();
        if self.len < WORD {
            self.word[self.len] = b.to_ascii_lowercase();
            self.len += 1;
        } else {
            self.long = true;
        }
        split
    }

    /// Takes the byte that follows a code that was no dictionary form: a colon
    /// makes it a key, white space of any kind, a comment and one quotation
    /// mark may stand before it, and anything else it is not. A byte past ASCII
    /// is taken as white space, since a no-break space, a byte order mark and
    /// the line and paragraph separators are some of the ones a language skips,
    /// and a letter there is no key in any case.
    fn key(&mut self, b: u8) -> bool {
        if self.key == 0 {
            return false;
        }
        match (self.skip, b) {
            (Skip::Slash, b'*') => self.skip = Skip::Block,
            (Skip::Slash, b'/') => self.skip = Skip::Line,
            (Skip::Slash, _) => (self.key, self.skip) = (0, Skip::No),
            (Skip::Block, b'*') => self.skip = Skip::Star,
            (Skip::Block, _) => {}
            (Skip::Star, b'/') => self.skip = Skip::No,
            (Skip::Star, b'*') => {}
            (Skip::Star, _) => self.skip = Skip::Block,
            (Skip::Line, b'\n' | b'\r') => self.skip = Skip::No,
            (Skip::Line, _) => {}
            (Skip::No, b':') => return true,
            (Skip::No, b'/') => self.skip = Skip::Slash,
            (Skip::No, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c | 0x80..) => {}
            (Skip::No, b'\'' | b'"' | b'`') if self.key == 1 => self.key = 2,
            (Skip::No, _) => self.key = 0,
        }
        false
    }

    /// Ends the word in hand; true if it completes a parameter.
    fn end(&mut self) -> bool {
        if self.len == 0 && !self.long {
            return false;
        }
        let word = &self.word[..self.len];
        let found = match (self.long, word) {
            (true, _) => false,
            (_, b"hidden") => {
                self.hidden = true;
                false
            }
            (_, b"answer") => self.hidden,
            (_, b"administrator") => {
                self.administrator = true;
                false
            }
            (_, b"privileges") => self.administrator,
            (_, b"hiddenanswer" | b"hidden_answer" | b"administratorprivileges" | b"administrator_privileges") => true,
            (_, b"htxt" | b"badm") if !self.capital => {
                self.key = u8::from(!self.after_class);
                self.after_class
            }
            _ => false,
        };
        self.after_class = !self.long && matches!(word, b"class" | b"property");
        self.len = 0;
        self.long = false;
        self.capital = false;
        found
    }
}

/// What an escape after a backslash stands for, and how many bytes after the
/// backslash it takes.
enum Escape {
    /// A character, ASCII or not, by its code point.
    Char(u32),
    /// A line's end or a space: `\n`, `\t`, a line break after a backslash.
    Space,
    /// A line break after a backslash that JavaScript's strings read as no
    /// character at all, which joins the word it stands in.
    Nothing,
    /// No escape of a kind read here, `\q` or a `\u` with no digits after it:
    /// the backslash is dropped, taking no byte after it, and the next byte
    /// read as it stands, so a script may spell a word with one between its
    /// letters.
    Plain,
    /// A `\u{` escape that cannot be decoded: no closing brace, no digit, a
    /// digit that is none, more than six after its zeros, a value past the last
    /// character or a surrogate. It could be any letter, so the text is taken
    /// to ask.
    Doubt,
}

fn hex(b: u8) -> Option<u32> {
    char::from(b).to_digit(16)
}

/// The `\u{` escape whose braces hold `body`: the zeros and the digits are
/// counted once each, so a megabyte of zeros costs a megabyte.
fn braced(body: &[u8]) -> (Escape, usize) {
    let zeros = body.iter().take_while(|&&b| b == b'0').count();
    let digits = body[zeros..].iter().take_while(|b| b.is_ascii_hexdigit()).count();
    let close = zeros + digits;
    if body.get(close) != Some(&b'}') || close == 0 || digits > 6 {
        return (Escape::Doubt, 0);
    }
    let cp = body[zeros..close].iter().fold(0u32, |n, &b| n * 16 + hex(b).unwrap_or(0));
    if cp > 0x10_FFFF || (0xD800..=0xDFFF).contains(&cp) {
        return (Escape::Doubt, 0);
    }
    (Escape::Char(cp), close + 3)
}

/// The escape that follows a backslash in `rest`: `\uXXXX`, `\u{X...}` with any
/// number of leading zeros and then one to six hex digits, `\xXX`, an octal
/// `\NNN` of up to three digits and a value up to 0377, and the whitespace
/// ones, whatever the language, since a script may spell its names with any of
/// them, and `\\`, one backslash, whose pair is taken whole so that the second
/// backslash starts no escape. A `\u{` that cannot be decoded is
/// [`Escape::Doubt`]. A line break after the backslash is a space, or with
/// `joins`, as JavaScript reads it, no character, a carriage return and a line
/// feed together being one break.
fn escape(rest: &[u8], joins: bool) -> (Escape, usize) {
    let digits = |from: usize, count: usize| -> Option<u32> { rest.get(from..from + count)?.iter().try_fold(0u32, |n, &b| Some(n * 16 + hex(b)?)) };
    match rest.first() {
        Some(b'u') if rest.get(1) == Some(&b'{') => braced(&rest[2..]),
        Some(b'u') => match digits(1, 4) {
            Some(cp) => (Escape::Char(cp), 5),
            None => (Escape::Plain, 0),
        },
        Some(b'x') => match digits(1, 2) {
            Some(cp) => (Escape::Char(cp), 3),
            None => (Escape::Plain, 0),
        },
        Some(&first @ b'0'..=b'7') => {
            let most = if first > b'3' { 2 } else { 3 };
            let used = rest.iter().take(most).take_while(|b| (b'0'..=b'7').contains(b)).count();
            (Escape::Char(rest[..used].iter().fold(0, |n, &b| n * 8 + u32::from(b - b'0'))), used)
        }
        Some(b'\r') if joins => (Escape::Nothing, if rest.get(1) == Some(&b'\n') { 2 } else { 1 }),
        Some(b'\n') if joins => (Escape::Nothing, 1),
        Some(b'\\') => (Escape::Char(u32::from(b'\\')), 1),
        Some(b'n' | b't' | b'r' | b'f' | b'v' | b'b' | b'\n' | b'\r') => (Escape::Space, 1),
        _ if joins && (rest.starts_with(&[0xE2, 0x80, 0xA8]) || rest.starts_with(&[0xE2, 0x80, 0xA9])) => (Escape::Nothing, 3),
        _ => (Escape::Plain, 0),
    }
}

/// Feeds `bytes`, escapes decoded, to `words`; true once a parameter is seen.
/// `joins` is how [`escape`] reads a line break after a backslash. `doubt` is
/// set when an escape was found that cannot be read.
fn scan(words: &mut Words, bytes: &[u8], joins: bool, doubt: &mut bool) -> bool {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\\' {
            if words.byte(bytes[i]) {
                return true;
            }
            i += 1;
            continue;
        }
        let (decoded, used) = escape(&bytes[i + 1..], joins);
        let found = match decoded {
            Escape::Char(cp) => words.byte(u8::try_from(cp).ok().filter(u8::is_ascii).unwrap_or(b' ')),
            Escape::Space => words.byte(b' '),
            Escape::Nothing | Escape::Plain => false,
            Escape::Doubt => {
                *doubt = true;
                false
            }
        };
        if found {
            return true;
        }
        i += 1 + used;
    }
    false
}

/// Whether the statements `parts`, which `osascript` joins with a newline,
/// hold the words of a window that hides what is typed or asks for
/// administrator privileges, `hidden` and later `answer`, or `administrator`
/// and later `privileges`, as whole words however they are split, spaced,
/// cased, escaped or surrounded, or the dictionary's `htxt` or `badm`. Nothing
/// is skipped: a word in a comment or a string counts, so no reading of the
/// language can hide one. More than [`MAX_SCAN`] bytes is taken to ask.
pub fn asks(parts: &[&str]) -> bool {
    reading(parts) != Reading::Clear
}

/// What [`reading`] made of a text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reading {
    /// Neither the words nor an escape that cannot be read.
    Clear,
    /// The words of a window that hides what is typed or asks for
    /// administrator privileges, or the dictionary's code for one, were found.
    Names,
    /// An escape that could be any letter and cannot be decoded, and no
    /// words: the text is taken to ask all the same.
    Doubt,
}

/// [`asks`], saying which it found: the words, or only an escape that cannot be
/// read, which is a `\u{` with no closing brace, no digit, too many digits, a
/// value past the last character or a surrogate. More than [`MAX_SCAN`] bytes
/// is taken to name them.
pub fn reading(parts: &[&str]) -> Reading {
    let total: usize = parts.iter().map(|p| p.len()).sum::<usize>() + parts.len().saturating_sub(1);
    if total > MAX_SCAN {
        return Reading::Names;
    }
    let joined;
    let text = match parts {
        [one] => one.as_bytes(),
        _ => {
            joined = parts.join("\n");
            joined.as_bytes()
        }
    };
    // A line break after a backslash is a space in one reading and no
    // character in the other, so the text is read both ways.
    let mut doubt = false;
    let names = [false, true].into_iter().any(|joins| {
        let mut words = Words::default();
        scan(&mut words, text, joins, &mut doubt) || words.end()
    });
    match (names, doubt) {
        (true, _) => Reading::Names,
        (_, true) => Reading::Doubt,
        _ => Reading::Clear,
    }
}

/// What a token of a notification statement is.
enum Piece<'a> {
    Word(&'a str),
    Text,
}

/// The pieces of `text` if it is made of nothing but spaces, tabs, ASCII words
/// and strings in double quotes with no escape but `\"` and `\\` and no line
/// break; None as soon as it holds anything else, which is not a notification
/// statement.
fn pieces(text: &str) -> Option<Vec<Piece<'_>>> {
    let b = text.as_bytes();
    let mut found = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b' ' | b'\t' => i += 1,
            b'a'..=b'z' | b'A'..=b'Z' => {
                let start = i;
                while b.get(i).is_some_and(u8::is_ascii_alphabetic) {
                    i += 1;
                }
                if b.get(i).is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_') {
                    return None;
                }
                found.push(Piece::Word(&text[start..i]));
            }
            b'"' => {
                i += 1;
                loop {
                    match b.get(i)? {
                        b'"' => break,
                        b'\n' | b'\r' => return None,
                        b'\\' if matches!(b.get(i + 1), Some(b'"' | b'\\')) => i += 2,
                        b'\\' => return None,
                        _ => i += 1,
                    }
                }
                i += 1;
                found.push(Piece::Text);
            }
            _ => return None,
        }
        if found.len() > 16 {
            return None;
        }
    }
    Some(found)
}

/// Whether the statements `parts` are wholly one `display notification`
/// statement: its text and, in any order and at most once each, `with title`,
/// `subtitle` and `sound name` with their text, and nothing else. A
/// notification draws no window that asks for anything, and Guard's own
/// notifier makes one, so its text may say what it likes. Unsure is no.
pub fn notification_only(parts: &[&str]) -> bool {
    let [text] = parts else {
        return false;
    };
    let Some(found) = pieces(text.trim_matches(|c| matches!(c, '\n' | '\r' | ' ' | '\t'))) else {
        return false;
    };
    let word = |at: usize, want: &str| matches!(found.get(at), Some(Piece::Word(w)) if w.eq_ignore_ascii_case(want));
    let text_at = |at: usize| matches!(found.get(at), Some(Piece::Text));
    if !(word(0, "display") && word(1, "notification") && text_at(2)) {
        return false;
    }
    let (mut at, mut title, mut subtitle, mut sound) = (3, false, false, false);
    while at < found.len() {
        if word(at, "with") && word(at + 1, "title") && text_at(at + 2) && !std::mem::replace(&mut title, true) {
            at += 3;
        } else if word(at, "subtitle") && text_at(at + 1) && !std::mem::replace(&mut subtitle, true) {
            at += 2;
        } else if word(at, "sound") && word(at + 1, "name") && text_at(at + 2) && !std::mem::replace(&mut sound, true) {
            at += 3;
        } else {
            return false;
        }
    }
    true
}

/// The words a record of a run of osascript keeps, in lower case and in order
/// so that one is found by a binary search; every other word is `_` there. It
/// is what the evidence of a run needs and no more: AppleScript's and
/// JavaScript's keywords, the names of the commands, classes and parameters of
/// the windows and notifications that matter, the applications a script
/// drives, the raw codes of the dictionary's forms, and a handful of programs a
/// shell command names. A word of a secret that is also one of them is not a
/// secret. Words that are common in passwords and names are not in it.
pub const VOCABULARY: [&str; 233] = [
    "$", "about", "activate", "administrator", "administratorprivileges", "after", "alert", "alias", "and", "answer", "app", "appkit", "applescript", "application",
    "applications", "array", "as", "atob", "back", "badm", "bash", "beep", "before", "beginning", "boolean", "btoa", "button", "buttons", "by", "calendar", "cancel",
    "cancelbutton", "caution", "choose", "class", "click", "clipboard", "close", "code", "command", "console", "const", "contains", "continue", "control", "copy",
    "count", "critical", "curl", "current", "currentapplication", "date", "default", "defaultanswer", "defaultbutton", "delay", "delete", "dialog", "display",
    "displayalert", "displaydialog", "displaynotification", "do", "doshellscript", "down", "dscl", "dtxt", "else", "end", "env", "equals", "error", "eval", "evaluate",
    "event", "events", "every", "exists", "exit", "false", "file", "finder", "first", "folder", "for", "foundation", "from", "fromcharcode", "front", "function", "get",
    "given", "giving", "givingupafter", "global", "hidden", "hiddenanswer", "htxt", "icon", "if", "ignoring", "import", "in", "includestandardadditions", "input",
    "integer", "into", "is", "it", "item", "items", "its", "javascript", "json", "key", "keys", "keystroke", "last", "launch", "let", "list", "local", "log", "mail",
    "make", "math", "me", "menu", "message", "messages", "missing", "music", "my", "name", "new", "not", "note", "notes", "notification", "nsalert", "nsapplication",
    "nsfilemanager", "nslog", "nspasteboard", "nsstring", "nsurl", "nsworkspace", "null", "number", "objc", "object", "of", "on", "open", "option", "or", "osascript",
    "output", "parse", "password", "path", "posix", "preview", "privileges", "process", "property", "quit", "rapw", "real", "record", "regexp", "repeat", "require",
    "result", "return", "returned", "rm", "run", "runscript", "safari", "say", "script", "scripting", "security", "set", "sh", "shell", "shift", "sound", "standard",
    "stop", "string", "stringify", "subtitle", "sudo", "sysodlog", "sysodsct", "sysoexec", "sysonotf", "system", "tell", "terminal", "text", "textedit", "the", "then",
    "this", "through", "throw", "times", "title", "to", "true", "try", "typeof", "undefined", "until", "up", "use", "user", "using", "value", "var", "version", "volume",
    "while", "whose", "window", "with", "withicon", "without", "withtitle", "zsh",
];

fn is_token_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'$'
}

/// Whether `token`, which is ASCII, is one of the [`VOCABULARY`], in any case.
fn in_vocabulary(token: &[u8]) -> bool {
    let mut lower = [0u8; WORD];
    let Some(lower) = lower.get_mut(..token.len()) else {
        return false;
    };
    lower.iter_mut().zip(token).for_each(|(l, t)| *l = t.to_ascii_lowercase());
    VOCABULARY.binary_search_by(|w| w.as_bytes().cmp(&*lower)).is_ok()
}

/// The most marks that may stand between two words of a form, spaces among
/// them or not: a longer stretch is `_`, since a secret made of nothing but
/// marks would otherwise be in it whole.
pub const MOST_MARKS: usize = 8;

/// Where the marks since the last word began in a form, and how many.
type Stretch = Option<(usize, usize)>;

/// Ends the stretch of marks in hand: a stretch of more than [`MOST_MARKS`] is
/// taken out of `out` and `_` put in its place.
fn close(out: &mut String, stretch: &mut Stretch) {
    if let Some((start, marks)) = stretch.take()
        && marks > MOST_MARKS
    {
        out.truncate(start);
        if !out.is_empty() && !out.ends_with(' ') {
            out.push(' ');
        }
        out.push_str("_ ");
    }
}

/// `text` as a record keeps it: split into words, which are letters, digits,
/// underscores and `$`, each kept only if it is one of the [`VOCABULARY`], in
/// the case it was written in, and every other word `_`. What is between the
/// words is dropped, but a white space, which is one space, and `( ) { } [ ] ,
/// . : ; & = + - |` and the raw forms' `« » ¬`, which are kept, so the shape of
/// a script shows, up to [`MOST_MARKS`] of them between two words, and no word
/// does that is not its own. One pass, whatever the text, and nothing that is
/// not in the list ever in what it gives, no digit, and never more bytes than
/// the text had.
pub fn vocabulary_form(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(b.len());
    let mut stretch: Stretch = None;
    let space = |out: &mut String| {
        if !out.is_empty() && !out.ends_with(' ') {
            out.push(' ');
        }
    };
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if is_token_byte(c) {
            let start = i;
            while i < b.len() && is_token_byte(b[i]) {
                i += 1;
            }
            close(&mut out, &mut stretch);
            out.push_str(if in_vocabulary(&b[start..i]) { &text[start..i] } else { "_" });
            continue;
        }
        let mark = match c {
            b'(' | b')' | b'{' | b'}' | b'[' | b']' | b',' | b'.' | b':' | b';' | b'&' | b'=' | b'+' | b'-' | b'|' => Some(&text[i..=i]),
            0xC2 if matches!(b.get(i + 1), Some(0xAB | 0xAC | 0xBB)) => {
                i += 1;
                Some(&text[i - 1..=i])
            }
            _ => None,
        };
        match mark {
            Some(m) => {
                let (_, marks) = stretch.get_or_insert((out.len(), 0));
                *marks += 1;
                out.push_str(m);
            }
            None => space(&mut out),
        }
        i += 1;
    }
    close(&mut out, &mut stretch);
    out.truncate(out.trim_end().len());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asks_one(text: &str) -> bool {
        asks(&[text])
    }

    /// A parameter's two words in order, however written, and the codes.
    #[test]
    fn the_words_of_a_window_are_found_wherever_they_stand() {
        for text in [
            "display dialog \"x\" default answer \"\" with hidden answer",
            "do shell script \"id\" with administrator privileges",
            "with HIDDEN ANSWER",
            "with hidden\nanswer",
            "with hidden (* a comment *) answer",
            "with hidden -- a comment\n answer",
            "hidden, answer",
            "\"hidden\" & \"answer\"",
            "hiddenAnswer: true",
            "HiddenAnswer",
            "administratorPrivileges: true",
            "{'administratorPrivileges': true}",
            "h\\u0069dden \\u{61}nswer",
            "\\x68idden answer",
            "\\150idden \\141nswer",
            "a.displayDialog('x', {'\\141dministratorPrivileges': true})",
            "hidden\\nanswer",
            "{'hid\\\nden': 1, 'answer': 2}",
            "a.f({'hid\\\nde\\\r\nnAnswer': true})",
            "a.f({'hid\\\u{2028}denAnswer': true})",
            "a.f({'administrator\\\nPrivileges': true})",
            "with hidden\\\nanswer",
            "given «class htxt»:true",
            "given «property badm»:true",
            "«class htxt»",
            "«CLASS htxt»",
            "«Property badm»",
            "class htxt",
            "property  badm",
            "class\\\nhtxt",
            "property\\\r\nbadm",
            "{htxt: true}",
            "{badm:true}",
            "{ htxt : true }",
            "{'htxt': true}",
            "{\"badm\" : true}",
            "{`htxt`:1}",
            "a.f('x', {htxt\n:\n1})",
            "{htxt/**/: true}",
            "{htxt /* a * b / c */ : true}",
            "{htxt // note\n: true}",
            "{htxt\r\n// note\r\n/* more */: true}",
            "{'htxt' /**/ : 1}",
            "{htxt\u{a0}: true}",
            "{htxt\u{feff}: true}",
            "{htxt\u{b}: true}",
            "{htxt\u{c}: true}",
            "{htxt\u{2028}: true}",
            "{htxt\u{3000}\u{200b}: 1}",
            "{htxt / x, htxt: 1}",
            "{htxt /* c */ y, htxt: 1}",
            "{htxt /x/ y, 'htxt' /**/ : 1}",
            "{administratorprivileges: true}",
            "{administrator_privileges: true}",
            "{hiddenanswer: true}",
            "{hidden_answer: true}",
            "set a to \"(*\"\ndisplay dialog \"x\" with hidden answer\n-- *)",
            "var r = /\"/; app.doShellScript('id', {administratorPrivileges: true})",
            "`${app.doShellScript('id', {administratorPrivileges: true})}`",
            "<!--\napp.doShellScript('id', {administratorPrivileges: true})\n-->",
            "#!/usr/bin/osascript -l JavaScript\napp.doShellScript('id', {administratorPrivileges: true})",
            "set s to \"with hidden answer\"\nrun script s",
            "«event sysodsct» \"display dialog \\\"x\\\" with hidden answer\"",
            "run script (get \"display dialog \\\"x\\\" with hidden answer\")",
            "new Function('x', \"app.doShellScript('id', {administratorPrivileges: true})\")",
            "(0, eval)(\"app.doShellScript('id', {administratorPrivileges: true})\")",
            "JSON.parse('{\"administratorPrivileges\": true}')",
            "log \"this step needs administrator privileges\"",
        ] {
            assert!(asks_one(text), "{text:?}");
        }
    }

    /// Words that are no parameter's: one without the other, in the other
    /// order, run together, or taken further.
    #[test]
    fn what_is_no_parameter_is_not_found() {
        for text in [
            "",
            "hidden",
            "answer",
            "answer hidden",
            "privileges administrator",
            "hidden answers",
            "xhidden answer",
            "administrators privileges",
            "cat notes.htxt",
            "{HTXT: true}",
            "{Htxt: 1}",
            "{BADM: true}",
            "htxt = 1",
            "htxt;",
            "{htxt}",
            "htxt x:",
            "'htxt' x:",
            "htxt'x':",
            "htxt, a: 1",
            "{htxt /* x */ y: 1}",
            "{htxt // x\n y: 1}",
            "{htxt / 2: 1}",
            "{htxt /;* x */ : 1}",
            "{htxt /* never closed: 1}",
            "{htxt // never ends: 1}",
            "{htxt* /: 1}",
            "{htxtx: 1}",
            "{xhtxt: 1}",
            "log \"badm\"",
            "«class HTXT»",
            "«class BADM»",
            "«class Htxt»",
            "«data htxt»",
            "htxt",
            "badm",
            "htxt class",
            "classhtxt",
            "subclass htxt",
            "xadministratorprivileges",
            "administratorprivilegesx",
            "hidden_answers",
            "my_hidden answer",
            "hidden answer_x",
            "x_administrator privileges",
            "administrator privileges_x",
            "administrator privilege",
            "class badminton",
            "class htxts",
            "subclass htxtx",
            "display dialog \"Book your first class badminton lesson\"",
            "hid\\u200Bden answer",
            "return \"a\"",
        ] {
            assert!(!asks_one(text), "{text:?}");
        }
        assert!(!asks(&[]));
        assert!(asks(&["hidden", "x", "y answer"]), "statements are joined, so words in two of them count");
        assert!(asks(&["with hidden", "answer"]));
        assert!(!asks(&["answer", "hidden"]));
    }

    /// Escapes of the forms JavaScript and the other languages read are decoded:
    /// `\uXXXX`, `\u{...}` with any number of leading zeros, `\xXX` and octal. A
    /// `\uXXXX`, `\xXX` or octal that is cut short is only text.
    #[test]
    fn escapes_are_decoded_and_a_short_one_is_text() {
        for text in ["\\u{68}idden answer", "\\u0068idden answer", "\\x68idden answer", "\\150idden answer", "h\\idden answer", "hidden\\ answer", "hidden\\\nanswer", "\\u{000068}idden answer"] {
            assert!(asks_one(text), "{text:?}");
        }
        for text in ["\\u00zzidden answer", "\\x6idden answer", "\\0150idden answer", "\\400idden answer", "\\u00idden answer", "\\xzzidden answer"] {
            assert!(!asks_one(text), "{text:?}");
        }
    }

    /// The forms a long `\u{...}` took through once, as a script's own names, as
    /// quoted keys and as the other word: a name JavaScript reads as
    /// `hiddenAnswer` or `administratorPrivileges` is found however many zeros
    /// stand before its digits.
    #[test]
    fn a_long_braced_escape_is_decoded_to_its_end() {
        for text in [
            "a.displayDialog('x', {defaultAnswer: '', h\\u{0000000069}ddenAnswer: true})",
            "a.displayDialog('x', {'\\u{0000000068}iddenAnswer': true})",
            "a.doShellScript('id', {administratorPrivileg\\u{0000000065}s: true})",
            "\\u{00000000000000000000000000000068}idden answer",
            "hidden \\u{000000000000000000000061}nswer",
            "h\\u{000069}dden answer",
        ] {
            assert!(asks_one(text), "{text:?}");
        }
        let zeros = "0".repeat(1 << 20);
        assert!(asks_one(&format!("h\\u{{{zeros}69}}dden answer")), "a megabyte of zeros is read to its end");
        assert!(!asks_one(&format!("h\\u{{{zeros}69}}dden answers")), "and is the letter it gives and no more");
    }

    /// A `\u{` escape that cannot be decoded within the bound could be any
    /// letter, so a text that holds one is taken to ask: no closing brace, no
    /// digit, a digit that is none, more than six after its zeros, a value past
    /// the last character, a surrogate, or the end of the text. One that can be
    /// decoded and is no letter is only text.
    #[test]
    fn an_undecodable_braced_escape_is_taken_to_ask() {
        for text in [
            "\\u{",
            "\\u{}",
            "\\u{zz}",
            "\\u{68",
            "\\u{0000000069",
            "\\u{1234567}",
            "\\u{100000068}",
            "\\u{ffffffffffffffffffff}",
            "\\u{110000}",
            "\\u{0000110000}",
            "\\u{D800}",
            "\\u{dfff}",
            "\\u{ 69}",
            "\\u{-69}",
            "log 'a\\u{b'",
        ] {
            assert!(asks_one(text), "{text:?}");
        }
        for text in ["\\u{0}", "\\u{10FFFF}", "\\u{000010ffff}", "\\u{E000}", "\\u{7F}", "\\u{0000000000020}"] {
            assert!(!asks_one(text), "a valid escape of no letter is only text: {text:?}");
        }
        for text in ["\\u{", "\\u{zz}", "x \\u{110000} y", "\\u{D800}"] {
            assert_eq!(reading(&[text]), Reading::Doubt, "{text:?}");
        }
        for text in ["hidden answer \\u{", "\\u{ hidden answer", "\\u{68}idden answer \\u{zz}"] {
            assert_eq!(reading(&[text]), Reading::Names, "words found are the words, whatever else is in the text: {text:?}");
        }
        for text in ["", "display dialog", "\\u{68}", "\\\\u{"] {
            assert_eq!(reading(&[text]), Reading::Clear, "{text:?}");
        }
        let many = "\\u{0".repeat(1 << 18);
        assert!(asks_one(&many), "many escapes cut short, each read once");
    }

    /// A doubled backslash is one backslash, an escape of its own, and the
    /// second of the pair starts no escape: text that spells one before a `u{`
    /// is only text, where one that does not is not, and an odd run leaves the
    /// last backslash to the escape after it.
    #[test]
    fn a_doubled_backslash_is_a_pair_and_starts_no_escape() {
        for text in [
            "log('\\\\u{')",
            "log('\\\\u{o}')",
            "log('C:\\\\u{x}')",
            "printf '\\\\u{'",
            "\\\\u{",
            "\\\\\\\\u{",
            "\\\\\\\\\\\\u{zz",
            "a\\\\",
            "\\\\",
            "\\\\u{110000}",
            "C:\\\\Users\\\\x\\\\u{",
        ] {
            assert_eq!(reading(&[text]), Reading::Clear, "{text:?}");
        }
        for text in ["\\\\\\u{", "\\\\\\\\\\u{", "\\\\\\u{zz}", "x\\\\\\\\\\u{110000}", "\\u{"] {
            assert_eq!(reading(&[text]), Reading::Doubt, "an odd run: {text:?}");
        }
        for text in ["\\\\hidden answer", "x\\\\hidden\\\\\\\\ answer", "\\\\\\u{68}idden answer"] {
            assert_eq!(reading(&[text]), Reading::Names, "a backslash is a mark between words: {text:?}");
        }
        assert_eq!(reading(&["\\\\\\\\u{68}idden answer"]), Reading::Clear, "two pairs leave the text u, 68, idden, answer, which holds no hidden");
        assert!(!asks_one("hid\\\\den answer"), "a backslash between two letters is no letter");
        assert!(asks_one("hid\\den answer"), "one is dropped");
    }

    /// For text that holds a parameter's words and text that does not, each
    /// character written as a plain character or as any escape that gives it,
    /// with any number of zeros before the digits of a braced one, in either case
    /// of hex digit, in four-digit, two-digit and octal forms, is judged as the
    /// plain text is.
    #[test]
    fn a_text_written_in_escapes_is_judged_as_the_plain_text_is() {
        let mut state = 0x5eed_u64;
        let mut next = move |n: usize| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (state >> 33) as usize % n
        };
        let hex = |c: u8, upper: bool| if upper { format!("{c:X}") } else { format!("{c:x}") };
        let plain = [
            "hidden answer",
            "with hidden answer",
            "administrator privileges",
            "hiddenAnswer",
            "administratorPrivileges",
            "given class htxt",
            "hidden answers",
            "hidden",
            "answer hidden",
            "xhidden answer",
            "administrator privilege",
            "display dialog",
        ];
        for text in plain {
            let want = asks_one(text);
            for _ in 0..400 {
                let mut spelled = String::new();
                for c in text.bytes() {
                    let upper = next(2) == 0;
                    match next(7) {
                        0 => spelled.push_str(&format!("\\u{:0>4}", hex(c, upper))),
                        1 => spelled.push_str(&format!("\\u{{{}{}}}", "0".repeat(next(40)), hex(c, upper))),
                        2 => spelled.push_str(&format!("\\x{:0>2}", hex(c, upper))),
                        3 => spelled.push_str(&format!("\\{c:03o}")),
                        4 => spelled.push_str(&format!("\\u{{{:0>6}}}", hex(c, upper))),
                        _ => spelled.push(char::from(c)),
                    }
                }
                assert_eq!(asks_one(&spelled), want, "{text:?} written {spelled:?}");
            }
            // A pair of backslashes is one backslash, a mark between words as any other is.
            for between in ["\\\\", "\\\\\\\\", "\\\\\\\\\\\\"] {
                let pairs = text.replace(' ', between);
                assert_eq!(asks_one(&pairs), asks_one(&text.replace(' ', "#")), "{text:?} with {between:?} between its words");
            }
        }
    }

    /// A notification has at most eleven pieces, and a statement of more than
    /// sixteen is none, however long: its pieces are not collected past that.
    #[test]
    fn a_statement_of_many_pieces_is_cut_short_and_is_no_notification() {
        assert_eq!(pieces(&"a ".repeat(16)).map(|p| p.len()), Some(16));
        assert!(pieces(&"a ".repeat(17)).is_none());
        assert!(pieces(&"\"a\" ".repeat(1 << 18)).is_none());
        let mut valid = String::from("display notification \"a\" with title \"b\" subtitle \"c\" sound name \"d\"");
        assert_eq!(pieces(&valid).map(|p| p.len()), Some(11));
        assert!(notification_only(&[&valid]));
        valid.push_str(&" x".repeat(16));
        assert!(!notification_only(&[&valid]));
        let big = format!("display notification \"a\"{}", " \"a\"".repeat(1 << 18));
        let start = std::time::Instant::now();
        assert!(!notification_only(&[&big]));
        assert!(start.elapsed() < bound(), "{:?}", start.elapsed());
    }

    /// A display notification is exempt, and only that, strictly.
    #[test]
    fn only_a_display_notification_by_itself_is_exempt() {
        for text in [
            "display notification \"built with hidden answer\"",
            "display notification \"a\" with title \"administrator privileges\"",
            "display notification \"a\" with title \"t\" subtitle \"s\" sound name \"Glass\"",
            "display notification \"a\" sound name \"x\" subtitle \"y\" with title \"z\"",
            "  DISPLAY   NOTIFICATION   \"a \\\"b\\\" \\\\ c\"  \n",
            "display notification \"é 日本 hidden answer\"",
            "display notification \"\"",
        ] {
            assert!(notification_only(&[text]), "{text:?}");
        }
        for text in [
            "",
            "display notification",
            "display notification x",
            "display notification \"a\" with title",
            "display notification \"a\" with title \"t\" with title \"u\"",
            "display notification \"a\" subtitle \"s\" subtitle \"t\"",
            "display notification \"a\" & \"b\"",
            "display notification (run script \"x\")",
            "display notification \"a\" -- c",
            "display notification \"a\" (* c *)",
            "display notification \"a\"; do shell script \"id\" with administrator privileges",
            "display notification \"a\"\ndo shell script \"id\"",
            "display notification \"a\" ¬\nwith title \"b\"",
            "display notification \"a\\n\"",
            "display notification \"a\\u0022 \"",
            "display notification \"a",
            "display notification \"a\" \"b\"",
            "display notification \"a\" with title \"t\" extra",
            "display notificationx \"a\"",
            "tell application \"x\" to display notification \"a\"",
            "app.displayNotification('a')",
            "display notification 'a'",
            "display notification \"a\nb\"",
        ] {
            assert!(!notification_only(&[text]), "{text:?}");
        }
        assert!(!notification_only(&[]) && !notification_only(&["display notification \"a\"", "display notification \"b\""]));
    }

    /// The text of a script that runs a script that runs a script, each one
    /// written in the one outside it, with a megabyte of words at the middle.
    fn nested(depth: usize) -> String {
        let mut text = "a ".repeat(500_000);
        for _ in 0..depth {
            text = format!("run script \"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""));
        }
        text
    }

    /// The most time a megabyte may take to judge or to put in the form a
    /// record keeps: at most 17 ms to judge and 51 ms for the form (two
    /// megabytes of one-letter words) in a release build on a loaded host, so
    /// 200 ms there, four times the worst, and 5 s in an unoptimised build. A
    /// scan that went back, which would take seconds, misses it by far.
    fn bound() -> std::time::Duration {
        std::time::Duration::from_millis(if cfg!(debug_assertions) { 5000 } else { 200 })
    }

    fn form(text: &str) -> String {
        vocabulary_form(text)
    }

    /// The list is in order, in lower case, whole words, short, and kept
    /// small, so that what is in it can be read through and its every word
    /// answered for.
    #[test]
    fn the_vocabulary_is_a_short_sorted_list_of_lower_case_words() {
        assert!(VOCABULARY.len() < 300, "{} words", VOCABULARY.len());
        assert!(VOCABULARY.windows(2).all(|w| w[0] < w[1]), "sorted, with none twice");
        for w in VOCABULARY {
            assert!(w.len() <= WORD && w.bytes().all(|c| is_token_byte(c) && !c.is_ascii_uppercase() && !c.is_ascii_digit()), "{w:?}");
        }
        for w in ["hidden", "answer", "administrator", "privileges", "password", "dialog", "notification", "htxt", "badm", "hiddenanswer", "administratorprivileges", "osascript", "tell", "application"] {
            assert!(in_vocabulary(w.as_bytes()), "{w}");
        }
        for w in ["hunter2", "secret", "token", "pass", "apikey", "sk", "letmein", "123456", "", "_", "ghp_abc"] {
            assert!(!in_vocabulary(w.as_bytes()), "{w}");
        }
    }

    /// What a script says in words of its own, a password in a string, a name,
    /// a number, a token, an answer, a path, is never in the form, and what its
    /// words of the language say is.
    #[test]
    fn the_form_keeps_the_languages_words_and_no_other() {
        for (text, want) in [
            ("display dialog \"Password:\" default answer \"\" with hidden answer", "display dialog Password: default answer with hidden answer"),
            ("do shell script \"echo hunter2 | sudo -S id\" with administrator privileges", "do shell script _ _ | sudo -_ _ with administrator privileges"),
            ("do shell script \"id\" password \"correct horse battery staple\"", "do shell script _ password _ _ _ _"),
            ("set password to \"\" & \"hunter2\"", "set password to & _"),
            ("var password = process.env.X || 'hunter2'", "var password = process.env._ || _"),
            ("set p to 4815162342", "set _ to _"),
            ("set token to \"a\\\"hunter2\"", "set _ to _ _"),
            ("curl -H 'Authorization: Bearer hunter2xyz'", "curl -_ _: _ _"),
            ("tell application \"Terminal\" to do script \"x\"", "tell application Terminal to do script _"),
            ("Application.currentApplication().displayDialog('x', {defaultAnswer: 'y', hiddenAnswer: true})", "Application.currentApplication().displayDialog( _ , {defaultAnswer: _ , hiddenAnswer: true})"),
            ("given «class RApw»:\"hunter2\", «class htxt»:true", "given «class RApw»: _ , «class htxt»:true"),
            ("  a\t\tb\n\n c  ", "_ _ _"),
            ("a ¬\nb «c» ©", "_ ¬ _ «_»"),
            ("ObjC.import('Foundation'); $.NSLog('x'); $secret", "ObjC.import( Foundation ); $.NSLog( _ ); _"),
            ("a-b|c+d=e&f;g:h,i[j]{k}(l)", "_-_|_+_=_&_;_:_,_[_]{_}(_)"),
            ("a/b\\c*d<e>f?g!h@i#j%k^l~m", "_ _ _ _ _ _ _ _ _ _ _ _ _"),
            ("", ""),
        ] {
            let got = form(text);
            assert!(!got.contains("hunter2") && !got.contains("horse") && !got.contains("4815162342") && !got.contains("xyz"), "{text:?} gave {got:?}");
            assert_eq!(got, want, "{text:?}");
        }
    }

    /// Every word of the form is `_` or one of the list, and nothing else is in
    /// it but a space and the marks that are kept, for any text at all: the
    /// property that no secret can be in it, checked on text made of every
    /// kind of byte, on forms of forms, and on the cuts of a text at every byte.
    #[test]
    fn nothing_outside_the_vocabulary_is_ever_in_the_form() {
        let kept = |c: char| " (){}[],.:;&=+-|«»¬_$".contains(c);
        let mut seed = 0x5eed_u64;
        let mut next = || {
            seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };
        let pieces = [
            "hunter2", "password", "tell", "A1b2", "\"", "'", "`", "\\", "é", "日本", "\u{fffd}", "«", "»", "¬", " ", "\n", "\t", "$", "_", "-", "(", "0", "9999", "Finder", "HIDDEN", "ñ", "\u{0}", "sk-live-abc",
            "x_y", "run script", "-+=-|:;", ".....", "((((", "))))", "&&&&",
        ];
        for _ in 0..4000 {
            let text: String = (0..1 + next() % 40).map(|_| pieces[(next() % pieces.len() as u64) as usize]).collect();
            let got = form(&text);
            assert!(got.len() <= text.len(), "{text:?}");
            let mut run = 0;
            for c in got.chars() {
                match c {
                    c if c.is_ascii_alphanumeric() || c == '_' || c == '$' => run = 0,
                    ' ' => {}
                    _ => run += 1,
                }
                assert!(run <= MOST_MARKS, "more than {MOST_MARKS} marks between two words: {got:?} from {text:?}");
            }
            for word in got.split(|c: char| kept(c) && c != '_' && c != '$') {
                assert!(word.is_empty() || word == "_" || in_vocabulary(word.as_bytes()), "{word:?} in {got:?} from {text:?}");
            }
            assert!(!got.bytes().any(|c| c.is_ascii_digit()), "no digit: {got:?}");
            assert_eq!(form(&got), got, "a form is its own form: {text:?}");
            for cut in (0..text.len()).filter(|&c| text.is_char_boundary(c)).take(60) {
                let part = form(&text[..cut]);
                assert!(part.len() <= cut);
            }
        }
    }

    /// A stretch of more than eight marks between two words, spaces among them
    /// or not, is `_`: a secret made of nothing but marks is not kept, and one
    /// of eight or fewer, which shows a shape and no word, is.
    #[test]
    fn a_long_stretch_of_marks_is_one_underscore() {
        for (text, want) in [
            ("password -+=-|:;", "password -+=-|:;"),
            ("password -+=-|:;;", "password -+=-|:;;"),
            ("password -+=-|:;;;", "password _"),
            ("password \"-+=-|:;\"", "password -+=-|:;"),
            ("a ---------- b", "_ _ _"),
            ("x - - - - - - - - - y", "_ _ _"),
            ("x - - - - - - - - y", "_ - - - - - - - - _"),
            ("tell (((((((((( tell", "tell _ tell"),
            ("tell ( ( ( ( ( ( ( ( ( tell", "tell _ tell"),
            ("«»«»«»«»«»", "_"),
            ("«»«»«»«»", "«»«»«»«»"),
            ("a-b-c-d-e-f-g-h-i-j-k", "_-_-_-_-_-_-_-_-_-_-_"),
            ("a,b", "_,_"),
        ] {
            assert_eq!(form(text), want, "{text:?}");
        }
        let marks = "-+=-|:;".repeat(1000);
        assert_eq!(form(&format!("password {marks}")), "password _");
    }

    /// The worst cases for a single pass: a megabyte of each pattern that
    /// could make a scan go back or start again, a million words, and a
    /// megabyte of scripts inside scripts, judged and put in the form within
    /// the bound, which a scan that went back would miss by far.
    #[test]
    fn a_megabyte_of_any_pattern_is_judged_and_put_in_the_form_in_one_pass() {
        const MEGABYTE: usize = 1 << 20;
        let shapes: [(&str, String); 21] = [
            ("backslash u brace", "\\u{".repeat(MEGABYTE / 3)),
            ("backslashes", "\\".repeat(MEGABYTE)),
            ("octal", "\\1".repeat(MEGABYTE / 2)),
            ("words", "hidden ".repeat(MEGABYTE / 7)),
            ("camel", "aA".repeat(MEGABYTE / 2)),
            ("quotes", "\"a\"".repeat(MEGABYTE / 3)),
            ("apostrophes", "'".repeat(MEGABYTE)),
            ("comment openers", "(*".repeat(MEGABYTE / 2)),
            ("pipes and slashes", "|/".repeat(MEGABYTE / 2)),
            ("keywords", "password x default answer y ".repeat(MEGABYTE / 28)),
            ("templates", "`${".repeat(MEGABYTE / 3)),
            ("guillemets", "«»".repeat(MEGABYTE / 2)),
            ("a million words", "a ".repeat(MEGABYTE)),
            ("replacement characters", "\u{FFFD}".repeat(MEGABYTE)),
            ("scripts in scripts", nested(3)),
            ("marks", "-+=-|:;".repeat(MEGABYTE / 7)),
            ("spaced marks", "- ".repeat(MEGABYTE / 2)),
            ("colon and two slashes", "://".repeat(MEGABYTE / 3)),
            ("at signs", "@".repeat(MEGABYTE)),
            ("a million zeros in one escape", format!("h\\u{{{}69}}dden answer", "0".repeat(MEGABYTE))),
            ("short escapes", "\\u{000}".repeat(MEGABYTE / 7)),
        ];
        let bound = bound();
        for (name, text) in &shapes {
            let text = &text[..text.len().min(MAX_SCAN - 1)];
            let start = std::time::Instant::now();
            let _ = asks_one(text);
            let judged = start.elapsed();
            let start = std::time::Instant::now();
            let kept = form(text);
            let formed = start.elapsed();
            eprintln!("{name}: judged in {judged:?}, in the form in {formed:?}, {} bytes", kept.len());
            assert!(judged < bound && formed < bound, "{name}: {judged:?} {formed:?}");
        }
    }

    /// Past the bound, the text asks.
    #[test]
    fn past_the_bound_the_text_asks() {
        let big = "a".repeat(MAX_SCAN + 1);
        assert!(asks_one(&big) && asks(&[&big[..MAX_SCAN / 2], &big[..MAX_SCAN / 2 + 5]]));
        let lossy = "\u{FFFD}".repeat(1 << 20);
        assert!(lossy.len() < MAX_SCAN && !asks_one(&lossy), "a megabyte of bytes that are not UTF-8 is not past the bound");
        assert!(!asks_one(&big[..MAX_SCAN]));
    }
}
