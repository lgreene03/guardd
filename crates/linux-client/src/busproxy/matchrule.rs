//! Match rules as the D-Bus Specification writes them ("Match Rules"): a
//! string of comma-separated `key='value'` pairs. The proxy reads them for
//! three things: that the rules it adds for itself, to follow who owns the
//! names it lets through, are not taken away by its client, the form of
//! those rules, and whether a client's rule eavesdrops, by its `eavesdrop`
//! key (`filter.rs`); a rule this reader cannot read is not passed on.

/// The keys a rule may hold, as the specification lists them, besides the
/// `argN`, `argNpath` and `arg0namespace` forms.
const KEYS: [&str; 8] = ["type", "sender", "interface", "member", "path", "path_namespace", "destination", "eavesdrop"];

// ---- implementation ----

/// Whether `k` is `argN` or `argNpath`, N from 0 to 63 with no leading
/// zero, or `arg0namespace`.
fn arg_key(k: &str) -> bool {
    if k == "arg0namespace" {
        return true;
    }
    let Some(rest) = k.strip_prefix("arg") else {
        return false;
    };
    let n = rest.strip_suffix("path").unwrap_or(rest);
    !n.is_empty() && n.len() <= 2 && n.bytes().all(|b| b.is_ascii_digit()) && (n.len() == 1 || !n.starts_with('0')) && n.parse::<u32>().is_ok_and(|n| n < 64)
}

/// A rule's keys and values, sorted by key: each key once, each known.
/// Within quotes a backslash stands for itself and an apostrophe ends the
/// quoting; outside them `\'` is an apostrophe and any other backslash
/// stands for itself, as the specification says.
pub fn parse(rule: &str) -> Result<Vec<(String, String)>, &'static str> {
    let b = rule.as_bytes();
    let mut i = 0;
    let mut out: Vec<(String, String)> = Vec::new();
    while i < b.len() {
        let start = i;
        while i < b.len() && b[i] != b'=' {
            if b[i] == b',' || b[i] == b'\'' {
                return Err("a match rule's key with no value");
            }
            i += 1;
        }
        if i == b.len() {
            return Err("a match rule's key with no value");
        }
        let key = &rule[start..i];
        if !(KEYS.contains(&key) || arg_key(key)) {
            return Err("a match rule's key that is not one");
        }
        i += 1;
        let mut value = Vec::new();
        let mut quoted = false;
        while i < b.len() {
            let c = b[i];
            if quoted {
                if c == b'\'' {
                    quoted = false;
                } else {
                    value.push(c);
                }
                i += 1;
                continue;
            }
            match c {
                b',' => break,
                b'\'' => {
                    quoted = true;
                    i += 1;
                }
                b'\\' if b.get(i + 1) == Some(&b'\'') => {
                    value.push(b'\'');
                    i += 2;
                }
                _ => {
                    value.push(c);
                    i += 1;
                }
            }
        }
        if quoted {
            return Err("a match rule's quote not closed");
        }
        // The comma that ended the value.
        i += 1;
        if out.iter().any(|(k, _)| k == key) {
            return Err("a match rule's key twice");
        }
        out.push((key.to_owned(), String::from_utf8(value).map_err(|_| "a match rule that is not UTF-8")?));
    }
    out.sort();
    Ok(out)
}

/// Whether two rules are the same rule, whatever their keys' order or
/// quoting: false if either cannot be read.
pub fn same(a: &str, b: &str) -> bool {
    matches!((parse(a), parse(b)), (Ok(x), Ok(y)) if x == y)
}

// ---- end of implementation ----

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(p: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = p.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect();
        v.sort();
        v
    }

    /// The specification's own example of quoting: both of its spellings
    /// give an apostrophe, a backslash, a comma and two backslashes.
    #[test]
    fn the_specifications_quoting_examples_read_alike() {
        let want = pairs(&[("arg0", "'"), ("arg1", "\\"), ("arg2", ","), ("arg3", "\\\\")]);
        assert_eq!(parse(r"arg0=''\''',arg1='\',arg2=',',arg3='\\'"), Ok(want.clone()));
        assert_eq!(parse(r"arg0=\',arg1=\,arg2=',',arg3=\\"), Ok(want));
        assert_eq!(
            parse("type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='Foo',path='/bar/foo',destination=':452345.34',arg2='bar'").map(|v| v.len()),
            Ok(7)
        );
        assert_eq!(parse(""), Ok(Vec::new()));
        assert_eq!(parse("arg0namespace='com.example',arg3path='/a/'").map(|v| v.len()), Ok(2));
    }

    #[test]
    fn a_rule_with_an_unknown_or_repeated_key_or_no_value_is_none() {
        for bad in ["colour='red'", "type='signal',type='signal'", "type", "type='signal", "arg64='x'", "argx='x'", "=x", "arg0pathx='a'"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    /// Two rules are the same rule whatever the order of their keys or the
    /// spelling of their quotes, as the bus compares them.
    #[test]
    fn two_rules_are_the_same_whatever_their_order_or_quoting() {
        assert!(same("type='signal',member='NameOwnerChanged',arg0='a.b'", "arg0=a.b,member='NameOwnerChanged',type=signal"));
        assert!(!same("type='signal',arg0='a.b'", "type='signal',arg0='a.c'"));
        assert!(!same("type='signal'", "type='signal',arg0='a.b'"));
        assert!(!same("nonsense", "nonsense"), "a rule that cannot be read is the same as none");
    }
}
