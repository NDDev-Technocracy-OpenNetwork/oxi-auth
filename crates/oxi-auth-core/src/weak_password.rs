//! Own short list of guessable passwords, checked next to the file of breached ones.
//!
//! A password is cut into the smallest number of guessable pieces: a listed word, a keyboard row,
//! a sequence, a repeated character, or up to four digits. Every other character is a piece of its
//! own. Fewer than [`MIN_DISTINCT_PIECES`] different pieces means that the password is too simple.
//! Four random words pass, `word + digits` does not.

use std::collections::{BTreeSet, HashSet};

use unicode_normalization::UnicodeNormalization;

use crate::error::{AuthError, AuthResult};
use crate::password::{MAX_PASSWORD_BYTES, PasswordEnrollmentContext};
use crate::secret::SecretString;
use zeroize::Zeroizing;

/// Upper bound on NFKC-folded characters inspected by the weak-password heuristic (guards against
/// compatibility expansion bombs such as repeated `U+FDFA` while never truncating hashed bytes).
const MAX_FOLDED_CHARS: usize = MAX_PASSWORD_BYTES;

/// How many different guessable pieces a password needs at least.
pub const MIN_DISTINCT_PIECES: usize = 4;
/// A block of fewer characters repeated through the whole password adds no strength.
const MIN_REPEATED_BLOCK_CHARS: usize = 8;
/// Shorter words match inside ordinary words too often.
const MIN_WORD_CHARS: usize = 3;
/// Whole account and service names of this length may not appear in a password at all.
const MIN_IDENTIFIER_CHARS: usize = 4;
/// Words of this length are found with another short ending too: `компания`, `компании`.
const MIN_INFLECTED_CHARS: usize = 5;
const MAX_ENDING_CHARS: usize = 2;
const MIN_RUN_CHARS: usize = 3;
const MAX_DIGIT_GROUP_CHARS: usize = 4;
/// The longest word that is looked up. Longer names are still found as a whole and in parts.
const MAX_WORD_CHARS: usize = 32;
/// Bounds the work on the longest accepted password.
const MAX_PIECE_CHARS: usize = 64;

const BUILTIN_WORDS: &str = include_str!("weak_words.txt");

/// Rows, columns, and zigzags of the keyboard in the Latin, Russian, and Kazakh layouts.
/// In the Kazakh layout `ә і ң ғ ү ұ қ ө һ` are typed with the digit row.
const KEYBOARD_ROWS: &[&str] = &[
    "1234567890",
    "qwertyuiop[]",
    "asdfghjkl;'",
    "zxcvbnm",
    "йцукенгшщзхъ",
    "фывапролджэ",
    "ячсмитьбю",
    "әіңғүұқөһ",
    "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p",
    "1йфя2цыч3увс4кам5епи6нрт7гоь8шлб9щдю0зж",
    "әцычіувсңкамғепи",
    "1q2w3e4r5t6y7u8i9o0p",
    "1й2ц3у4к5е6н7г8ш9щ0з",
];

/// The same physical keys in the Russian or Kazakh layout and in the Latin one.
const CYRILLIC_KEYS: &str = "йцукенгшщзхъфывапролджэячсмитьбюәіңғүұқөһ";
const LATIN_KEYS: &str = "qwertyuiop[]asdfghjkl;'zxcvbnm,.2345890-=";

/// What makes a password too simple. Never carries the password or a part of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SimplePasswordReason {
    CommonWord,
    KeyboardRow,
    Sequence,
    Repetition,
    Digits,
    AccountOrService,
}

impl SimplePasswordReason {
    /// Stable machine-readable error code, one per reason, so a screen can explain it.
    pub const fn code(self) -> &'static str {
        match self {
            Self::CommonWord => "password_too_simple_word",
            Self::KeyboardRow => "password_too_simple_keyboard",
            Self::Sequence => "password_too_simple_sequence",
            Self::Repetition => "password_too_simple_repetition",
            Self::Digits => "password_too_simple_digits",
            Self::AccountOrService => "password_too_simple_identifier",
        }
    }

    pub const fn explanation(self) -> &'static str {
        match self {
            Self::CommonWord => "it is built from common words",
            Self::KeyboardRow => "it follows a row of keys on the keyboard",
            Self::Sequence => "it is a sequence of neighbouring letters or digits",
            Self::Repetition => "it repeats the same characters",
            Self::Digits => "it consists mostly of digits",
            Self::AccountOrService => "it contains the name of the account or the service",
        }
    }
}

/// Built-in guessable words extended with the words of a project.
#[derive(Debug, Clone)]
pub struct WeakPasswordList {
    words: WordSet,
    /// Names of the project itself: matching one is reported as an identifier, not as a word.
    project_words: WordSet,
}

impl Default for WeakPasswordList {
    fn default() -> Self {
        Self::builtin()
    }
}

impl WeakPasswordList {
    pub fn builtin() -> Self {
        let mut words = WordSet::default();
        for line in BUILTIN_WORDS.lines() {
            let word = line.trim();
            if !word.is_empty() && !word.starts_with('#') {
                words.insert_word(word);
            }
        }
        Self {
            words,
            project_words: WordSet::default(),
        }
    }

    /// Add words of the project: its name, its brands, names its people would think of first.
    pub fn with_project_words<I, S>(mut self, words: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for word in words {
            self.project_words.insert_name(word.as_ref());
        }
        self
    }

    /// Reject a password that is too simple. `password` is already in its NFC form.
    pub(crate) fn check(
        &self,
        password: &SecretString,
        ctx: &PasswordEnrollmentContext<'_>,
    ) -> AuthResult<()> {
        let folded = Zeroizing::new(fold(password.expose_secret()));
        let starts = part_starts(password.expose_secret());
        match self.find_reason(&folded, &starts, &ctx.contextual_terms) {
            Some(reason) => Err(AuthError::PasswordTooSimple(reason)),
            None => Ok(()),
        }
    }

    fn find_reason(
        &self,
        folded: &[char],
        starts: &[bool],
        terms: &[&str],
    ) -> Option<SimplePasswordReason> {
        let mut names = WordSet::default();
        for term in terms {
            let bounded = bounded_term(term);
            let whole = fold(bounded);
            if whole.len() >= MIN_IDENTIFIER_CHARS && contains(folded, &whole) {
                return Some(SimplePasswordReason::AccountOrService);
            }
            names.insert_name(bounded);
        }

        let block = repeated_block(folded);
        if block.len() < folded.len() && block.len() < MIN_REPEATED_BLOCK_CHARS {
            return Some(SimplePasswordReason::Repetition);
        }

        let pieces = self.cut(block, starts, &names);
        let distinct: BTreeSet<&[char]> = pieces.iter().map(|piece| piece.chars).collect();
        if distinct.len() >= MIN_DISTINCT_PIECES {
            return None;
        }
        // Explain with the piece that takes most of the password.
        let reason = pieces
            .iter()
            .filter_map(|piece| piece.reason.map(|reason| (piece.chars.len(), reason)))
            .max_by_key(|(len, _)| *len)
            .map_or(SimplePasswordReason::Repetition, |(_, reason)| reason);
        Some(reason)
    }

    /// Cut into the smallest number of pieces, shortest path from the end to the start.
    fn cut<'p>(&self, chars: &'p [char], starts: &[bool], names: &WordSet) -> Vec<Piece<'p>> {
        let mut best: Vec<(usize, Piece<'p>)> = Vec::with_capacity(chars.len());
        // `best` is filled from the end: `best[k]` describes the tail that starts at `len - 1 - k`.
        for start in (0..chars.len()).rev() {
            let tail = &chars[start..];
            let cost_after = |len: usize| {
                let next = start + len;
                if next == chars.len() {
                    0
                } else {
                    best[chars.len() - 1 - next].0
                }
            };
            let single = Piece {
                chars: &tail[..1],
                reason: None,
            };
            let mut choice = (1 + cost_after(1), single);
            self.for_each_piece(tail, &starts[start..], names, |piece| {
                let cost = 1 + cost_after(piece.chars.len());
                if cost < choice.0 || (cost == choice.0 && choice.1.reason.is_none()) {
                    choice = (cost, piece);
                }
            });
            best.push(choice);
        }

        let mut pieces = Vec::new();
        let mut start = 0;
        while start < chars.len() {
            let piece = best[chars.len() - 1 - start].1;
            start += piece.chars.len();
            pieces.push(piece);
        }
        pieces
    }

    fn for_each_piece<'p>(
        &self,
        tail: &'p [char],
        starts: &[bool],
        names: &WordSet,
        mut visit: impl FnMut(Piece<'p>),
    ) {
        let longest = tail.len().min(MAX_PIECE_CHARS);
        let named = names.lengths(tail).chain(self.project_words.lengths(tail));
        let words = named
            .map(|len| (len, SimplePasswordReason::AccountOrService))
            .chain(
                self.words
                    .lengths(tail)
                    .map(|len| (len, SimplePasswordReason::CommonWord)),
            );
        for (len, reason) in words {
            let ending = if len < MIN_INFLECTED_CHARS {
                0
            } else {
                // A short word after a space is a word, not an ending.
                tail[len..]
                    .iter()
                    .zip(&starts[len..])
                    .take(MAX_ENDING_CHARS)
                    .take_while(|(c, starts_part)| c.is_alphabetic() && !**starts_part)
                    .count()
            };
            for end in len..=len + ending {
                visit(Piece::new(&tail[..end], reason));
            }
        }
        for (min, longest_run, reason) in [
            (
                2,
                run_len(tail, |a, b| a == b),
                SimplePasswordReason::Repetition,
            ),
            (
                MIN_RUN_CHARS,
                keyboard_run_len(tail),
                SimplePasswordReason::KeyboardRow,
            ),
            (
                MIN_RUN_CHARS,
                sequence_len(tail),
                SimplePasswordReason::Sequence,
            ),
            (
                2,
                tail.iter()
                    .take(MAX_DIGIT_GROUP_CHARS)
                    .take_while(|c| c.is_ascii_digit())
                    .count(),
                SimplePasswordReason::Digits,
            ),
        ] {
            for len in min..=longest_run.min(longest) {
                visit(Piece::new(&tail[..len], reason));
            }
        }
    }
}

/// Folded words, looked up at the start of a text.
#[derive(Debug, Clone, Default)]
struct WordSet {
    words: HashSet<Box<[char]>>,
    /// First characters of all words: most places in a password start none of them.
    beginnings: HashSet<[char; MIN_WORD_CHARS]>,
}

impl WordSet {
    /// Add a word as written and as typed with the other keyboard layout on.
    fn insert_word(&mut self, word: &str) {
        for form in [
            fold(word),
            fold(&retype(word, CYRILLIC_KEYS, LATIN_KEYS)),
            fold(&retype(word, LATIN_KEYS, CYRILLIC_KEYS)),
        ] {
            if let Some(beginning) = form.first_chunk() {
                self.beginnings.insert(*beginning);
                self.words.insert(form.into_boxed_slice());
            }
        }
    }

    /// A name counts as a whole and in parts: `alice@example.test` also gives `alice` and `oxi`.
    fn insert_name(&mut self, name: &str) {
        let name = bounded_term(name);
        self.insert_word(name);
        for part in name.split(|c: char| !c.is_alphanumeric()) {
            self.insert_word(part);
        }
    }

    /// Lengths of all words that `text` starts with.
    fn lengths(&self, text: &[char]) -> impl Iterator<Item = usize> {
        let known = text
            .first_chunk()
            .is_some_and(|beginning| self.beginnings.contains(beginning));
        let longest = if known {
            text.len().min(MAX_WORD_CHARS)
        } else {
            0
        };
        (MIN_WORD_CHARS..=longest).filter(|len| self.words.contains(&text[..*len]))
    }
}

#[derive(Clone, Copy)]
struct Piece<'p> {
    chars: &'p [char],
    /// `None` for a character that belongs to nothing guessable.
    reason: Option<SimplePasswordReason>,
}

impl<'p> Piece<'p> {
    const fn new(chars: &'p [char], reason: SimplePasswordReason) -> Self {
        Self {
            chars,
            reason: Some(reason),
        }
    }
}

/// Compare form: compatibility-normalized, lowercase, `ё` as `е`, without spaces and separators.
/// Only this list uses it; the hash and the breached file see the password exactly as typed in NFC.
fn fold(text: &str) -> Vec<char> {
    comparable(text)
        .filter(|c| !is_separator(*c))
        .take(MAX_FOLDED_CHARS)
        .collect()
}

fn bounded_term(term: &str) -> &str {
    if term.len() <= MAX_PASSWORD_BYTES {
        term
    } else {
        &term[..term.floor_char_boundary(MAX_PASSWORD_BYTES)]
    }
}

fn comparable(text: &str) -> impl Iterator<Item = char> {
    text.nfkc()
        .flat_map(char::to_lowercase)
        .nfc()
        .map(|c| if c == 'ё' { 'е' } else { c })
}

fn is_separator(c: char) -> bool {
    c.is_whitespace() || matches!(c, '-' | '_' | '.' | ',' | '/' | '\\')
}

/// For every character of the folded text, whether a separator stood right before it.
fn part_starts(text: &str) -> Vec<bool> {
    let mut starts = Vec::new();
    let mut separated = false;
    for c in comparable(text) {
        if is_separator(c) {
            separated = true;
        } else {
            starts.push(separated);
            separated = false;
            if starts.len() >= MAX_FOLDED_CHARS {
                break;
            }
        }
    }
    starts
}

/// Type the same keys in another layout: `пароль` becomes `gfhjkm`.
fn retype(word: &str, from: &str, to: &str) -> String {
    word.chars()
        .flat_map(char::to_lowercase)
        .map(|c| {
            from.chars()
                .zip(to.chars())
                .find_map(|(key, typed)| (key == c).then_some(typed))
                .unwrap_or(c)
        })
        .collect()
}

fn contains(haystack: &[char], needle: &[char]) -> bool {
    if needle.is_empty() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// The shortest block that, repeated at least twice, gives the whole text; otherwise the text.
/// The last repetition may be cut short.
fn repeated_block(chars: &[char]) -> &[char] {
    if chars.is_empty() {
        return chars;
    }
    let mut prefix = vec![0_usize; chars.len()];
    for i in 1..chars.len() {
        let mut matched = prefix[i - 1];
        while matched > 0 && chars[i] != chars[matched] {
            matched = prefix[matched - 1];
        }
        prefix[i] = matched + usize::from(chars[i] == chars[matched]);
    }
    let period = chars.len() - prefix.last().copied().unwrap_or(0);
    if period.saturating_mul(2) <= chars.len() {
        &chars[..period]
    } else {
        chars
    }
}

fn run_len(chars: &[char], same_run: impl Fn(char, char) -> bool) -> usize {
    if chars.is_empty() {
        return 0;
    }
    1 + chars
        .windows(2)
        .take(MAX_PIECE_CHARS)
        .take_while(|pair| same_run(pair[0], pair[1]))
        .count()
}

/// `abc`, `321`, `вгд`: neighbouring code points in one direction.
fn sequence_len(chars: &[char]) -> usize {
    let step = |from: char, to: char| {
        from.is_alphanumeric() && to.is_alphanumeric() && u32::from(from) + 1 == u32::from(to)
    };
    run_len(chars, step).max(run_len(chars, |a, b| step(b, a)))
}

fn keyboard_run_len(chars: &[char]) -> usize {
    let neighbours = |row: &str, from: char, to: char| {
        row.chars()
            .zip(row.chars().skip(1))
            .any(|(a, b)| a == from && b == to)
    };
    KEYBOARD_ROWS
        .iter()
        .map(|row| {
            run_len(chars, |a, b| neighbours(row, a, b))
                .max(run_len(chars, |a, b| neighbours(row, b, a)))
        })
        .max()
        .unwrap_or(0)
}
