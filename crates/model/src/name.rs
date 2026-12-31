//! File names compared as the default APFS volume compares them.
//!
//! A case-insensitive APFS volume, the macOS default, folds case and ignores
//! canonical normal form when it looks a name up. So a name spelt with a
//! letter that folds to ASCII finds the file of the ASCII name: `.zſhenv`,
//! with the long s, is `.zshenv` to it, `claßes` is `classes`, and `taﬆ`
//! is `tast`. Lower-casing alone misses these, as each is its own lower
//! case. Every code point in [`TO_ASCII`], and the Kelvin sign, was shown to
//! find the file of its ASCII form on a macOS 26.5 host's data volume.

/// The code points whose APFS-equivalent form is ASCII and differs from
/// their own lower case, with that form, in code point order.
///
/// Made from Unicode 16.0.0, the version of Python 3.14.5's `unicodedata`,
/// by taking `unicodedata.normalize('NFD', c.casefold())` for every code
/// point c and keeping c where that is all ASCII and differs from
/// `c.lower()`:
///
/// ```text
/// python3 -I -c "import unicodedata as u
/// for c in map(chr, range(0x110000)):
///     f = u.normalize('NFD', c.casefold())
///     if f.isascii() and f != c.lower(): print(hex(ord(c)), f)"
/// ```
///
/// The one other code point whose form is ASCII, the Kelvin sign, lower-cases
/// to `k` already, so [`fold`] needs no entry for it.
pub const TO_ASCII: [(char, &str); 12] = [
    ('\u{00DF}', "ss"),  // sharp s
    ('\u{017F}', "s"),   // long s
    ('\u{037E}', ";"),   // Greek question mark
    ('\u{1E9E}', "ss"),  // capital sharp s
    ('\u{1FEF}', "`"),   // Greek varia
    ('\u{FB00}', "ff"),  // the Latin ligatures
    ('\u{FB01}', "fi"),
    ('\u{FB02}', "fl"),
    ('\u{FB03}', "ffi"),
    ('\u{FB04}', "ffl"),
    ('\u{FB05}', "st"),
    ('\u{FB06}', "st"),
];

/// `name` folded for comparison as APFS compares names: each code point in
/// [`TO_ASCII`] as its ASCII form, and every other lower-cased.
///
/// Normal form is not unified: APFS also takes a precomposed letter (NFC)
/// and the same letter as a base and a combining mark (NFD) as one name.
/// That matters only where a name compared against holds a non-ASCII
/// letter, and no name Guard protects or matches does today. Nor can it
/// hide an ASCII name: a name APFS takes as an ASCII one has every code
/// point fold to ASCII on its own, which this does.
pub fn fold(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        if c.is_ascii() {
            out.push(c.to_ascii_lowercase());
        } else if let Ok(i) = TO_ASCII.binary_search_by_key(&c, |&(k, _)| k) {
            out.push_str(TO_ASCII[i].1);
        } else {
            out.extend(c.to_lowercase());
        }
    }
    out
}

/// The folder of the installed Ruby gem that the folder `path` is or lies in,
/// the innermost: RubyGems unpacks each at `gems/NAME-VERSION`, and Bundler
/// one it takes from git at `bundler/gems/NAME-REVISION`.
pub fn gem_folder(path: &str) -> Option<&str> {
    let (mut end, mut above, mut found) = (0, ("", ""), None);
    for c in path.split('/') {
        end += c.len();
        let named = match above {
            ("bundler", "gems") => c.contains('-'),
            (_, "gems") => c.as_bytes().windows(2).any(|w| w[0] == b'-' && w[1].is_ascii_digit()),
            _ => false,
        };
        if named {
            found = Some(&path[..end]);
        }
        end += 1;
        above = (above.1, c);
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_installed_gems_folder_is_known_by_where_rubygems_and_bundler_put_it() {
        for (path, folder) in [
            ("/opt/homebrew/lib/ruby/gems/3.4.0/gems/pg-1.5.9/ext", "/opt/homebrew/lib/ruby/gems/3.4.0/gems/pg-1.5.9"),
            ("/Users/e2/app/vendor/bundle/ruby/3.4.0/gems/ffi-1.17.0-arm64-darwin", "/Users/e2/app/vendor/bundle/ruby/3.4.0/gems/ffi-1.17.0-arm64-darwin"),
            ("/var/lib/gems/3.2.0/gems/a-1.0/vendor/gems/b-c-2.0/ext/b", "/var/lib/gems/3.2.0/gems/a-1.0/vendor/gems/b-c-2.0"),
            ("/home/dev/.rbenv/versions/3.4.1/lib/ruby/gems/3.4.0/bundler/gems/my-gem-a0b1c2d3e4f5/ext", "/home/dev/.rbenv/versions/3.4.1/lib/ruby/gems/3.4.0/bundler/gems/my-gem-a0b1c2d3e4f5"),
        ] {
            assert_eq!(gem_folder(path), Some(folder), "{path}");
        }
        for path in ["/home/dev/work/pg/ext", "/home/dev/gems/pg/ext", "/home/dev/gems/my-gem/ext", "/var/lib/gems/3.2.0/gems", "/home/dev/pg-1.5.9/ext", ""] {
            assert_eq!(gem_folder(path), None, "{path}");
        }
    }

    #[test]
    fn names_fold_as_apfs_folds_them() {
        for (spelt, folded) in [
            (".zſhenv", ".zshenv"),
            ("LaunchAgentſ", "launchagents"),
            ("claßes", "classes"),
            ("CLAẞES", "classes"),
            ("taﬆ", "tast"),
            ("ﬁle", "file"),
            ("aﬀﬃﬄﬂﬅ", "affffifflflst"),
            ("authorized_\u{212A}eys", "authorized_keys"),
            ("x\u{037E}y\u{1FEF}", "x;y`"),
            ("ÉTÉ", "été"),
        ] {
            assert_eq!(fold(spelt), folded, "{spelt}");
        }
        // Not folded by APFS on the host, so not here: the dotless i, the
        // capital I with a dot, fullwidth letters and a joiner.
        for spelt in ["confıg", "conf\u{0130}g", ".zｓhenv", ".zsh\u{200D}env"] {
            assert!(!fold(spelt).is_ascii(), "{spelt}");
        }
    }

    /// The table is sorted, for the binary search, and holds only what
    /// lower-casing misses.
    #[test]
    fn the_table_is_sorted_and_needed() {
        assert!(TO_ASCII.windows(2).all(|w| w[0].0 < w[1].0));
        for (c, ascii) in TO_ASCII {
            assert!(ascii.is_ascii() && !ascii.is_empty(), "{c}");
            assert_ne!(c.to_lowercase().collect::<String>(), ascii, "{c}");
        }
        assert_eq!('\u{212A}'.to_lowercase().collect::<String>(), "k");
    }
}
