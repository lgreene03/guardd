//! Whether a shell's text asks `ps` for the state of itself or of what started
//! it, and looks in the answer for the mark of a debugger. The text is read once
//! into its commands, so that only what is given the answer is looked at: the
//! rest of its pipe, the test it stands in, and a test of the variable it is
//! kept in. A quoted word and a comment run nothing. A here document is passed
//! over, though a shell that is given one runs it.

use super::acts::{BLANK, ENDS, EVALS, PLACES, Text, finish_of, start_of};
use super::{KEPT, assigned, last, words};

/// Commands that stand together, in the text itself or in a substitution or a
/// subshell of the command `within`, from `from` to `to`.
struct Group {
    within: Option<usize>,
    from: usize,
    to: usize,
    /// It is a sum, whose `&` and `|` are its own.
    sum: bool,
}

struct Command {
    group: usize,
    from: usize,
    to: usize,
    /// Where the first `|` of it is.
    pipe: Option<usize>,
}

/// A text's commands, in the order they begin.
struct Read {
    /// The text with its comments blank.
    text: String,
    groups: Vec<Group>,
    commands: Vec<Command>,
    /// What each `eval` is given.
    evals: Vec<String>,
}

fn read(text: &str) -> Option<Read> {
    let whole = text.len();
    let mut clean = text.as_bytes().to_vec();
    let mut groups = vec![Group { within: None, from: 0, to: whole, sum: false }];
    let mut commands = vec![Command { group: 0, from: 0, to: whole, pipe: None }];
    let (mut evals, mut documents) = (Vec::new(), Vec::new());
    // The groups that are open, whether by a backtick, with the command and the
    // quotes each stands in.
    let mut open: Vec<(usize, bool, usize, bool)> = Vec::new();
    let (mut group, mut now, mut quoted) = (0, 0, false);
    // Whether a `|` was the last thing read, whose pipe goes on over a newline.
    let mut piped = false;
    let mut t = Text { b: text.as_bytes(), at: 0 };
    while let Some(c) = t.next() {
        let here = t.at;
        t.at += 1;
        let sum = groups[group].sum;
        let mut opens = None;
        let mut closes = false;
        let mut ends = false;
        let after_pipe = std::mem::take(&mut piped);
        match c {
            b'\\' => t.at += 1,
            b'"' => quoted = !quoted,
            b'`' if open.last().is_some_and(|o| o.1) => closes = true,
            b'`' => opens = Some(true),
            b'$' if t.next() == Some(b'(') => {
                t.at += 1;
                opens = Some(false);
            }
            _ if quoted => {}
            b'$' if t.next() == Some(b'\'') => {
                t.at += 1;
                while let Some(c) = t.next() {
                    t.at += if c == b'\\' { 2 } else { 1 };
                    if c == b'\'' {
                        break;
                    }
                }
            }
            b'\'' => {
                t.past(b'\'');
            }
            b'(' => opens = Some(false),
            b')' => closes = open.last().is_some_and(|o| !o.1),
            _ if sum => {}
            b'#' if t.is(2, ENDS) => {
                t.past(b'\n');
                t.at -= 1;
                clean[here..t.at.min(whole)].fill(b' ');
                piped = after_pipe;
            }
            b'\n' => {
                for end in std::mem::take(&mut documents) {
                    while t.at < whole {
                        let line = t.past(b'\n');
                        if line.iter().position(|c| *c != b'\t').map_or(&[][..], |at| &line[at..]) == end {
                            break;
                        }
                    }
                }
                ends = !after_pipe;
                piped = after_pipe;
            }
            b';' => ends = true,
            b'&' if t.is(2, b"<>|") && here > 0 || t.next() == Some(b'>') => piped = after_pipe,
            b'&' | b'|' if t.next() == Some(c) => {
                t.at += 1;
                ends = true;
            }
            b'&' => ends = true,
            b'|' => {
                commands[now].pipe.get_or_insert(here);
                piped = true;
            }
            // A function's name and brackets are over at its body.
            b'{' if text[..here].trim_end().strip_suffix(')').is_some_and(|b| b.trim_end().ends_with('(')) => ends = true,
            b'<' if t.b[t.at..].starts_with(b"<<") => t.at += 2,
            b'<' if t.next() == Some(b'<') => {
                t.at += 1 + usize::from(t.b.get(t.at + 1) == Some(&b'-'));
                documents.push(t.word());
            }
            b'e' if t.is(2, ENDS) && t.b[t.at..].starts_with(b"val") && t.b.get(t.at + 3).is_some_and(|c| BLANK.contains(c)) => {
                t.at += 3;
                let mut line = Vec::new();
                loop {
                    let from = t.at;
                    line.extend(t.word());
                    line.push(b' ');
                    if t.at == from || t.next().is_none_or(|c| !BLANK.contains(&c)) {
                        break;
                    }
                }
                evals.push(String::from_utf8_lossy(&line).into_owned());
            }
            _ => piped = after_pipe && BLANK.contains(&c),
        }
        if let Some(tick) = opens {
            open.push((group, tick, now, std::mem::take(&mut quoted)));
            let sum = !tick && (t.next() == Some(b'(') || here > 0 && t.b[here] == b'(' && t.b[here - 1] == b'(');
            groups.push(Group { within: Some(now), from: here, to: whole, sum });
            group = groups.len() - 1;
        } else if closes {
            commands[now].to = here;
            groups[group].to = t.at;
            (group, _, now, quoted) = open.pop()?;
            continue;
        } else if ends {
            commands[now].to = here;
        } else {
            continue;
        }
        now = commands.len();
        commands.push(Command { group, from: t.at.min(whole), to: whole, pipe: None });
    }
    Some(Read { text: String::from_utf8(clean).ok()?, groups, commands, evals })
}

/// Whether a text looks for what `ps` shows of a program that is debugged: an
/// `X` in its state, or 0x800 in its flags.
fn marked(text: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')).any(|w| matches!(w, "X" | "0x800"))
}

/// The program a command runs, past the variables set for it.
fn head(command: &str) -> &str {
    words(start_of(command)).find(|w| !w.contains('=')).map_or("", last)
}

impl Read {
    fn part(&self, from: usize, to: usize) -> &str {
        self.text.get(from..to).unwrap_or_default()
    }

    /// Whether the command `at` tests what stands from `from` to `to` in it for
    /// the mark.
    fn tests(&self, at: usize, from: usize, to: usize) -> bool {
        let c = &self.commands[at];
        let (before, after) = (finish_of(self.part(c.from, from)), start_of(self.part(to, c.to)));
        let either = || marked(before) || marked(after);
        match head(self.part(c.from, c.to)) {
            "case" => {
                // To its end, past the marks between its choices, each of which
                // is a pattern up to its bracket.
                let choices = start_of(self.part(to, self.text.len())).split("esac").next().unwrap_or_default();
                choices.split_once(" in").is_some_and(|(_, c)| c.split(";;").any(|one| one.split_once(')').is_some_and(|(pattern, _)| marked(pattern))))
            }
            "[" | "[[" | "test" | "expr" => either(),
            _ if self.groups[c.group].sum => either(),
            _ if before.contains("<<<") => either(),
            _ => c.pipe.is_some_and(|p| p >= to && marked(start_of(self.part(p, c.to)))),
        }
    }

    /// The command a place in the text is in.
    fn command_at(&self, place: usize) -> Option<usize> {
        let mut at = self.commands.partition_point(|c| c.from <= place).checked_sub(1)?;
        for _ in 0..KEPT {
            if self.commands[at].to > place {
                return Some(at);
            }
            // One that is over, and so the command it stands in.
            at = self.groups[self.commands[at].group].within?;
        }
        None
    }

    /// Whether a test of the variable `name` looks for the mark.
    fn tests_variable(&self, name: &str) -> bool {
        self.text.match_indices(name).take(PLACES).any(|(at, _)| {
            let named = self.text[..at].ends_with(['$', '{']) && !self.text[at + name.len()..].starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_');
            named && self.command_at(at).is_some_and(|c| self.tests(c, at, at + name.len()))
        })
    }
}

/// Whether a command is `ps` asked for the state or flags of the shell that runs
/// it, or of what started that.
fn asks_of_itself(command: &str) -> bool {
    let command = start_of(command);
    head(command) == "ps"
        && ["$$", "$PPID", "${PPID}", "$BASHPID"].iter().any(|p| command.contains(p))
        && command.split(|c: char| !c.is_ascii_alphabetic()).any(|w| matches!(w.strip_prefix('o').unwrap_or(w), "stat" | "state" | "flags"))
}

pub(super) fn asks_ps_of_itself(text: &str) -> bool {
    looks(text, EVALS)
}

fn looks(text: &str, evals: usize) -> bool {
    if !text.contains("ps ") {
        return false;
    }
    let Some(r) = read(text) else { return false };
    let mut kept: Vec<&str> = Vec::new();
    let asked = r.commands.iter().filter(|c| asks_of_itself(r.part(c.from, c.pipe.unwrap_or(c.to)))).take(PLACES);
    for c in asked {
        if c.pipe.is_some_and(|p| marked(start_of(r.part(p, c.to)))) {
            return true;
        }
        let g = &r.groups[c.group];
        let Some(within) = g.within else { continue };
        match assigned(r.part(r.commands[within].from, g.from)) {
            Some(name) if kept.len() < KEPT && !kept.contains(&name) => kept.push(name),
            Some(_) => {}
            None if r.tests(within, g.from, g.to) => return true,
            None => {}
        }
    }
    kept.iter().any(|name| r.tests_variable(name)) || evals > 0 && r.evals.iter().any(|line| looks(line, evals - 1))
}
