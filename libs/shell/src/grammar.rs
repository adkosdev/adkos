//! The grammar of a shell line ([docs/shell/grammar.md](../../../docs/shell/grammar.md#grammar)):
//!
//! ```text
//! verb object [word] [field=value ...] [--option ...] [with object, ...] [| filter ...] [> file]
//! ```
//!
//! [`Line::parse`] splits a line into its parts without allocating and keeps
//! every part as a slice of the line. It knows the closed lists of the
//! contract (verbs, actions, kinds, options, filters) but not the objects:
//! which words of a system object name children and which one a field is
//! left to the object's description. [`Line`]'s `Display` writes the line
//! back in its one canonical form, which parses to the same [`Line`].
//!
//! Attack: `fuzz shell_line`

use core::fmt::{self, Display, Formatter};
use core::iter::Peekable;

/// The most words a system object, a program's arguments or a filter holds.
pub const MAX_WORDS: usize = 8;
/// The most `field=value` arguments of a line.
pub const MAX_FIELDS: usize = 16;
/// The most objects lent with `with`.
pub const MAX_LENT: usize = 8;
/// The most filters of a pipeline.
pub const MAX_FILTERS: usize = 8;

/// The ten common verbs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verb {
    Ls,
    Get,
    Set,
    New,
    Rm,
    Mv,
    Cp,
    Cd,
    Run,
    Watch,
}

const VERBS: &[(&str, Verb)] = &[
    ("ls", Verb::Ls),
    ("get", Verb::Get),
    ("set", Verb::Set),
    ("new", Verb::New),
    ("rm", Verb::Rm),
    ("mv", Verb::Mv),
    ("cp", Verb::Cp),
    ("cd", Verb::Cd),
    ("run", Verb::Run),
    ("watch", Verb::Watch),
];

/// The closed list of actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Start,
    Stop,
    Restart,
    Install,
    Update,
    Rollback,
    Search,
    Lock,
    Unlock,
    Erase,
    Ping,
    Check,
}

const ACTIONS: &[(&str, Action)] = &[
    ("start", Action::Start),
    ("stop", Action::Stop),
    ("restart", Action::Restart),
    ("install", Action::Install),
    ("update", Action::Update),
    ("rollback", Action::Rollback),
    ("search", Action::Search),
    ("lock", Action::Lock),
    ("unlock", Action::Unlock),
    ("erase", Action::Erase),
    ("ping", Action::Ping),
    ("check", Action::Check),
];

impl Action {
    /// The kind an action of a single kind acts on when the line leaves it
    /// out: `ping 9.9.9.9` is `ping net 9.9.9.9`.
    #[must_use]
    pub fn only_kind(self) -> Option<Kind> {
        match self {
            Self::Ping => Some(Kind::Net),
            Self::Search => Some(Kind::Pkg),
            _ => None,
        }
    }

    /// A kind the action acts on, which an error shows as an example.
    fn example_kind(self) -> Kind {
        match self {
            Self::Start | Self::Stop | Self::Restart => Kind::Svc,
            Self::Install | Self::Update | Self::Rollback | Self::Search => Kind::Pkg,
            Self::Lock | Self::Unlock => Kind::User,
            Self::Erase | Self::Check => Kind::Disk,
            Self::Ping => Kind::Net,
        }
    }
}

/// The ten kinds of system object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Proc,
    Svc,
    Net,
    Disk,
    Dev,
    User,
    Cap,
    Pkg,
    Log,
    Sys,
}

/// Each kind's short word and long word.
const KINDS: &[(&str, &str, Kind)] = &[
    ("proc", "process", Kind::Proc),
    ("svc", "service", Kind::Svc),
    ("net", "network", Kind::Net),
    ("disk", "disk", Kind::Disk),
    ("dev", "device", Kind::Dev),
    ("user", "user", Kind::User),
    ("cap", "capability", Kind::Cap),
    ("pkg", "package", Kind::Pkg),
    ("log", "log", Kind::Log),
    ("sys", "system", Kind::Sys),
];

impl Kind {
    /// The kind's short word, as `help` and the canonical form write it.
    #[must_use]
    pub fn word(self) -> &'static str {
        kind_word(self)
    }

    /// The kind that `word`, short or long, names.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        kind(word)
    }
}

/// The shell's own commands, which keep fixed forms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Own {
    /// `help [object]`
    Help,
    /// `grep <text> [path]`
    Grep,
    /// `edit <path>`
    Edit,
}

const OWN: &[(&str, Own)] = &[
    ("help", Own::Help),
    ("grep", Own::Grep),
    ("edit", Own::Edit),
];

/// Words other shells use for something adkos spells differently, with the
/// line to type here.
const HABITS: &[(&str, &str)] = &[
    ("find", "ls <dir> --deep | where name like <pattern>"),
    ("kill", "stop proc <id>"),
    ("df", "ls disk"),
    ("ps", "ls proc"),
    ("top", "watch proc | sort cpu desc | first 10"),
    (
        "sudo",
        "the command itself; an owner step asks on the trusted path",
    ),
    ("reboot", "restart sys"),
    ("poweroff", "stop sys"),
];

/// Words of the shell that start no command and name no program: the
/// filters, the script keywords, `with` and the optional alias `cat`.
const RESERVED: &[&str] = &[
    "where", "sort", "pick", "count", "first", "last", "params", "try", "else", "exit", "with",
    "cat",
];

/// What a line starts with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Head<'a> {
    Verb(Verb),
    Action(Action),
    Own(Own),
    /// A kind written alone, which shows its actions.
    Kind(Kind),
    /// An installed program started by its name.
    Program(&'a str),
}

/// What a verb or action acts on, or what `with` lends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Object<'a> {
    /// A path; `pattern` when it holds a `*` written outside quotes.
    File { path: &'a str, pattern: bool },
    /// A kind and the words below it, as written.
    System { kind: Kind, words: Words<'a> },
}

/// Up to `N` items, in order, kept without allocating.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Few<T, const N: usize> {
    items: [Option<T>; N],
}

/// Up to [`MAX_WORDS`] words of a line.
pub type Words<'a> = Few<&'a str, MAX_WORDS>;

impl<T: Copy, const N: usize> Few<T, N> {
    #[must_use]
    pub const fn new() -> Self {
        Self { items: [None; N] }
    }

    /// Adds `item` after the others, or gives it back when full.
    ///
    /// # Errors
    ///
    /// Gives `item` back when all `N` places are taken.
    pub fn push(&mut self, item: T) -> Result<(), T> {
        match self.items.iter_mut().find(|slot| slot.is_none()) {
            Some(slot) => {
                *slot = Some(item);
                Ok(())
            }
            None => Err(item),
        }
    }

    pub fn iter(&self) -> impl Iterator<Item = T> + '_ {
        self.items.iter().map_while(|item| *item)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.first().is_none_or(Option::is_none)
    }

    #[must_use]
    pub fn last(&self) -> Option<T> {
        self.iter().last()
    }

    fn last_mut(&mut self) -> Option<&mut T> {
        self.items.iter_mut().map_while(Option::as_mut).last()
    }
}

impl<T: Copy, const N: usize> Default for Few<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

/// The common options, each one bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Options(u8);

/// Every option, by its word, in the order a line is written back.
const OPTIONS: &[(&str, u8)] = &[
    ("json", 1),
    ("all", 1 << 1),
    ("deep", 1 << 2),
    ("force", 1 << 3),
    ("dry", 1 << 4),
    ("help", 1 << 5),
    ("keep", 1 << 6),
    ("append", 1 << 7),
];

impl Options {
    /// Whether the option written `--word` is set.
    #[must_use]
    pub fn has(self, word: &str) -> bool {
        lookup(OPTIONS, word).is_some_and(|bit| self.0 & bit != 0)
    }

    /// Whether any option outside `words` is set.
    #[must_use]
    pub fn has_other_than(self, words: &[&str]) -> bool {
        let bits = words
            .iter()
            .filter_map(|word| lookup(OPTIONS, word))
            .fold(0, |bits, bit| bits | bit);
        self.0 & !bits != 0
    }

    /// Sets the option written `--word`, unless no option has that word.
    fn add(&mut self, word: &str) -> bool {
        let bit = lookup(OPTIONS, word);
        if let Some(bit) = bit {
            self.0 |= bit;
        }
        bit.is_some()
    }

    fn words(self) -> impl Iterator<Item = &'static str> {
        OPTIONS
            .iter()
            .filter(move |&&(_, bit)| self.0 & bit != 0)
            .map(|&(word, _)| word)
    }
}

/// The comparison of a `where`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compare {
    Equal,
    NotEqual,
    Less,
    Greater,
    AtMost,
    AtLeast,
    /// A pattern with `*`.
    Like,
    /// Contains the text.
    Has,
}

const COMPARISONS: &[(&str, Compare)] = &[
    ("=", Compare::Equal),
    ("!=", Compare::NotEqual),
    ("<", Compare::Less),
    (">", Compare::Greater),
    ("<=", Compare::AtMost),
    (">=", Compare::AtLeast),
    ("like", Compare::Like),
    ("has", Compare::Has),
];

/// One step of a pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filter<'a> {
    Where {
        field: &'a str,
        compare: Compare,
        value: &'a str,
    },
    Sort {
        field: &'a str,
        descending: bool,
    },
    Pick(Words<'a>),
    Count,
    First(u32),
    Last(u32),
    /// A verb or action at the end, acting on every record's object.
    Act {
        head: Head<'a>,
        options: Options,
    },
}

/// Where `>` saves the output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Save<'a> {
    pub path: &'a str,
    /// `--append` adds to the file instead of replacing it.
    pub append: bool,
}

/// A parsed line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Line<'a> {
    pub head: Head<'a>,
    pub object: Option<Object<'a>>,
    /// The one bare word after a file object, or `grep`'s text.
    pub word: Option<&'a str>,
    /// A program's own arguments.
    pub arguments: Words<'a>,
    pub fields: Few<(&'a str, &'a str), MAX_FIELDS>,
    pub options: Options,
    pub lent: Few<Object<'a>, MAX_LENT>,
    pub filters: Few<Filter<'a>, MAX_FILTERS>,
    pub save: Option<Save<'a>>,
}

/// Why a line does not parse. Its text says what to type instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error<'a> {
    Empty,
    /// A first word that is no command and no installed program's name.
    Unknown(&'a str),
    /// A `"` that is never closed.
    OpenQuote,
    /// A `"` anywhere but around a whole word or a whole value.
    StrayQuote(&'a str),
    /// `""` where a name or a path goes.
    EmptyQuotes,
    /// `|` or `>` written inside a word.
    Glued(&'a str),
    /// A command from another shell, with the line to type here.
    Habit {
        typed: &'a str,
        instead: &'static str,
    },
    /// A word of the shell that cannot start a line.
    Reserved(&'a str),
    UnknownOption(&'a str),
    /// An option or `with` that does not belong to this command.
    NotHere(&'a str),
    BadField(&'a str),
    /// A text for `grep` that reads as a field.
    Unquoted(&'a str),
    /// A part written after one that must follow it.
    OutOfOrder(&'a str),
    /// More words, fields, objects or filters than a line holds.
    TooMany(&'a str),
    /// An action that needs its kind written.
    NoKind(&'a str),
    /// A verb, action or command that needs an object.
    NoObject(&'a str),
    /// A word the command does not take.
    Extra(&'a str),
    /// A `*` outside a file name.
    Pattern(&'a str),
    BadFilter(&'a str),
    BadNumber(&'a str),
    /// A filter or `> file` where nothing can follow it.
    NotLast(&'a str),
    /// `with` or a comma with nothing after it.
    EmptyWith,
    /// `>` without a file.
    NoFile,
}

impl Display for Error<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("nothing to do; type help to see the verbs"),
            Self::Unknown(word) => {
                write!(
                    f,
                    "{word} is not a command; type help, or run <path> for a program file"
                )
            }
            Self::OpenQuote => {
                f.write_str("a \" is never closed; close it at the end of the value")
            }
            Self::StrayQuote(word) => {
                write!(
                    f,
                    "{word}: quote a whole word or a whole value, as \"a b\" or text=\"a b\""
                )
            }
            Self::EmptyQuotes => {
                f.write_str("\"\" names nothing; write the name inside the quotes")
            }
            Self::Glued(word) => write!(f, "{word}: put spaces around | and >"),
            Self::Habit { typed, instead } => {
                write!(f, "{typed} is not an adkos command; here: {instead}")
            }
            Self::Reserved(word) => write!(
                f,
                "{word} is a word of the shell and cannot start a line; type help"
            ),
            Self::UnknownOption(word) => write!(
                f,
                "--{word} is not an option; the options are --json --all --deep --force --dry --help, --keep on set and --append with >"
            ),
            Self::NotHere(word) => write!(f, "{word} does not go with this command; type help"),
            Self::BadField(word) => write!(
                f,
                "{word}: a field is written name=value, the name in lowercase"
            ),
            Self::Unquoted(word) => write!(
                f,
                "{word}: quote a text to search that holds an =, as in grep \"a=b\""
            ),
            Self::OutOfOrder(word) => write!(
                f,
                "{word} is out of place; write: verb object [word] [field=value] [--option] [with ...] [| filter] [> file]"
            ),
            Self::TooMany(word) => write!(f, "too many parts at {word}"),
            Self::NoKind(word) => {
                let kind =
                    lookup(ACTIONS, word).map_or("svc", |action| kind_word(action.example_kind()));
                write!(
                    f,
                    "{word} needs its kind, as {word} {kind} <name>; type help {word}"
                )
            }
            Self::NoObject(word) => write!(f, "{word} needs an object; type help {word}"),
            Self::Extra(word) => write!(f, "{word} is one word too many; type help"),
            Self::Pattern(word) => write!(f, "{word}: a * is a pattern only in a file name"),
            Self::BadFilter(word) => write!(
                f,
                "{word}: the filters are where, sort, pick, count, first, last, or a verb at the end"
            ),
            Self::BadNumber(word) => write!(f, "{word} is not a number above zero"),
            Self::NotLast(word) => write!(f, "{word} must come last"),
            Self::EmptyWith => f.write_str("with names nothing; write with <object>, <object>"),
            Self::NoFile => f.write_str("> needs a file to write to"),
        }
    }
}

/// One word of a line, or one of its two symbols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token<'a> {
    Word(&'a str),
    Pipe,
    Save,
}

/// The tokens of a line: words split by spaces, where text between double
/// quotes stays in one word with its quotes.
struct Tokens<'a> {
    rest: &'a str,
}

impl<'a> Iterator for Tokens<'a> {
    type Item = Result<Token<'a>, Error<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        self.rest = self.rest.trim_start();
        if self.rest.is_empty() {
            return None;
        }
        let mut quoted = false;
        let end = self
            .rest
            .char_indices()
            .find(|&(_, c)| {
                if c == '"' {
                    quoted = !quoted;
                }
                !quoted && c.is_whitespace()
            })
            .map_or(self.rest.len(), |(at, _)| at);
        let (word, rest) = self.rest.split_at(end);
        self.rest = rest;
        Some(token(word, quoted))
    }
}

fn token(word: &str, open: bool) -> Result<Token<'_>, Error<'_>> {
    if open {
        return Err(Error::OpenQuote);
    }
    match word {
        "|" => return Ok(Token::Pipe),
        ">" => return Ok(Token::Save),
        _ => {}
    }
    let outside_quotes = word
        .split('"')
        .step_by(2)
        .any(|part| part.contains(['|', '>']));
    if outside_quotes && lookup(COMPARISONS, word).is_none() {
        return Err(Error::Glued(word));
    }
    if word.contains('"') && !quotes_whole(word) {
        return Err(Error::StrayQuote(word));
    }
    Ok(Token::Word(word))
}

/// Whether the quotes in `word` wrap the whole word or the whole value of
/// `field=value`, either one perhaps followed by the comma of a `with` list.
fn quotes_whole(word: &str) -> bool {
    let word = word.strip_suffix(',').unwrap_or(word);
    let value = word
        .split_once('=')
        .filter(|(name, _)| !name.contains('"'))
        .map_or(word, |(_, value)| value);
    value.len() >= 2
        && value.starts_with('"')
        && value.ends_with('"')
        && value.matches('"').count() == 2
}

/// The text of `word`: the word itself, or what its quotes wrap. Only a
/// field's value may be quoted after the start of a word.
fn text(word: &str) -> Result<&str, Error<'_>> {
    if !word.starts_with('"') {
        return if word.contains('"') {
            Err(Error::StrayQuote(word))
        } else {
            Ok(word)
        };
    }
    word.strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .ok_or(Error::StrayQuote(word))
}

/// The text of a word that names something, which cannot be empty.
fn name_text(word: &str) -> Result<&str, Error<'_>> {
    let text = text(word)?;
    if text.is_empty() {
        return Err(Error::EmptyQuotes);
    }
    Ok(text)
}

fn lookup<T: Copy>(table: &[(&str, T)], word: &str) -> Option<T> {
    table
        .iter()
        .find(|&&(each, _)| each == word)
        .map(|&(_, value)| value)
}

fn word_of<T: Copy + PartialEq>(table: &[(&'static str, T)], value: T) -> &'static str {
    table
        .iter()
        .find(|&&(_, each)| each == value)
        .map_or("", |&(word, _)| word)
}

fn kind(word: &str) -> Option<Kind> {
    KINDS
        .iter()
        .find(|&&(short, long, _)| word == short || word == long)
        .map(|&(_, _, kind)| kind)
}

fn kind_word(kind: Kind) -> &'static str {
    KINDS
        .iter()
        .find(|&&(_, _, each)| each == kind)
        .map_or("", |&(short, _, _)| short)
}

/// Whether `word` is a field's name: a lowercase letter, then lowercase
/// letters, digits and `_`.
fn is_name(word: &str) -> bool {
    let mut letters = word.chars();
    letters.next().is_some_and(|c| c.is_ascii_lowercase())
        && letters.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Whether `word` can be an installed program's short name: a lowercase
/// letter, then lowercase letters, digits, `-` and `_`.
fn is_program(word: &str) -> bool {
    let mut letters = word.chars();
    letters.next().is_some_and(|c| c.is_ascii_lowercase())
        && letters.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_')
}

fn head(word: &str) -> Result<Head<'_>, Error<'_>> {
    if let Some(verb) = lookup(VERBS, word) {
        return Ok(Head::Verb(verb));
    }
    if let Some(action) = lookup(ACTIONS, word) {
        return Ok(Head::Action(action));
    }
    if let Some(own) = lookup(OWN, word) {
        return Ok(Head::Own(own));
    }
    if let Some(kind) = kind(word) {
        return Ok(Head::Kind(kind));
    }
    if let Some(instead) = lookup(HABITS, word) {
        return Err(Error::Habit {
            typed: word,
            instead,
        });
    }
    if RESERVED.contains(&word) {
        return Err(Error::Reserved(word));
    }
    if is_program(word) {
        return Ok(Head::Program(word));
    }
    Err(Error::Unknown(word))
}

/// The parts between the head and the first `|` or `>`, in their order.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Stage {
    Object,
    Word,
    Fields,
    Options,
    /// Right after `with` or a comma: an object must come.
    With,
    /// A lent system object that more words may continue.
    WithItem,
    /// A lent file: only a comma may follow.
    WithDone,
}

impl<'a> Line<'a> {
    /// The value of `name`, when that field is all that follows the object.
    pub(crate) fn only_field(&self, name: &str) -> Option<&'a str> {
        let mut fields = self.fields.iter();
        let field = fields.next().filter(|_| fields.next().is_none());
        let bare = !self.options.has_other_than(&[])
            && self.lent.is_empty()
            && self.filters.is_empty()
            && self.save.is_none();
        field
            .filter(|&(found, _)| bare && found == name)
            .map(|(_, value)| value)
    }

    /// Parses one line.
    ///
    /// # Errors
    ///
    /// Returns what is wrong with the line, with what to type instead.
    pub fn parse(line: &'a str) -> Result<Self, Error<'a>> {
        let mut tokens = Tokens { rest: line }.peekable();
        let first = match tokens.next().transpose()? {
            None => return Err(Error::Empty),
            Some(Token::Word(word)) => word,
            Some(symbol) => return Err(Error::Unknown(symbol_word(symbol))),
        };
        let mut parsed = Self {
            head: head(first)?,
            object: None,
            word: None,
            arguments: Few::new(),
            fields: Few::new(),
            options: Options::default(),
            lent: Few::new(),
            filters: Few::new(),
            save: None,
        };
        let mut stage = Stage::Object;
        while let Some(Token::Word(word)) = tokens.peek().copied().transpose()? {
            tokens.next();
            stage = parsed.argument(word, stage)?;
        }
        parsed.finish_arguments(stage)?;
        parsed.pipeline(&mut tokens)?;
        if parsed.options.has("append") && parsed.save.is_none() {
            return Err(Error::NotHere("--append"));
        }
        Ok(parsed)
    }

    /// Takes one word before the first `|` or `>`, given the part reached.
    fn argument(&mut self, word: &'a str, stage: Stage) -> Result<Stage, Error<'a>> {
        if let Some(option) = word.strip_prefix("--") {
            if stage > Stage::Options {
                return Err(Error::OutOfOrder(word));
            }
            if !self.options.add(option) {
                return Err(Error::UnknownOption(option));
            }
            if option == "keep" && self.head != Head::Verb(Verb::Set) {
                return Err(Error::NotHere(word));
            }
            return Ok(Stage::Options);
        }
        if let Head::Kind(_) = self.head {
            return Err(Error::Extra(word));
        }
        if stage >= Stage::With {
            return self.lend(word, stage);
        }
        if word == "with" {
            return self.start_with();
        }
        if word.contains('=') && !word.starts_with('"') {
            if self.head == Head::Own(Own::Grep) && self.word.is_none() {
                return Err(Error::Unquoted(word));
            }
            if stage > Stage::Fields {
                return Err(Error::OutOfOrder(word));
            }
            self.fields
                .push(field(word)?)
                .map_err(|_| Error::TooMany(word))?;
            return Ok(Stage::Fields);
        }
        if stage > Stage::Word {
            return Err(Error::OutOfOrder(word));
        }
        self.bare(word, stage)
    }

    /// Takes a bare word: the object, a word below a system object, the one
    /// word after a file, `grep`'s text, or a program's argument.
    fn bare(&mut self, word: &'a str, stage: Stage) -> Result<Stage, Error<'a>> {
        let text = name_text(word)?;
        let program = matches!(self.head, Head::Program(_));
        let run_argument = self.head == Head::Verb(Verb::Run) && self.object.is_some();
        if program || run_argument {
            self.arguments
                .push(text)
                .map_err(|_| Error::TooMany(word))?;
            return Ok(Stage::Object);
        }
        if self.head == Head::Own(Own::Grep) && self.word.is_none() {
            self.word = Some(text);
            return Ok(Stage::Object);
        }
        match (&mut self.object, stage) {
            (None, _) => {
                self.object = Some(self.first_object(word, text)?);
                Ok(Stage::Object)
            }
            (Some(Object::System { words, .. }), Stage::Object) => {
                push_system_word(words, word, text)?;
                Ok(Stage::Object)
            }
            (Some(Object::File { .. }), _) if self.word.is_none() => {
                self.word = Some(text);
                Ok(Stage::Word)
            }
            _ => Err(Error::Extra(word)),
        }
    }

    /// The object that `word` starts: a kind, an action's implied kind, or
    /// a file.
    fn first_object(&self, word: &'a str, text: &'a str) -> Result<Object<'a>, Error<'a>> {
        let only_files = matches!(
            self.head,
            Head::Own(Own::Grep | Own::Edit) | Head::Verb(Verb::Run)
        );
        if only_files {
            return Ok(file(word, text));
        }
        if !word.starts_with('"')
            && let Some(kind) = kind(word)
        {
            return Ok(Object::System {
                kind,
                words: Few::new(),
            });
        }
        if let Head::Action(action) = self.head {
            let Some(kind) = action.only_kind() else {
                return Err(Error::NoKind(word_of(ACTIONS, action)));
            };
            let mut words = Words::new();
            push_system_word(&mut words, word, text)?;
            return Ok(Object::System { kind, words });
        }
        Ok(file(word, text))
    }

    /// Starts the `with` list of a program, `run` or `new svc`, which
    /// creates a scheduled script.
    fn start_with(&self) -> Result<Stage, Error<'a>> {
        let lends = match self.head {
            Head::Program(_) | Head::Verb(Verb::Run) => true,
            Head::Verb(Verb::New) => matches!(
                self.object,
                Some(Object::System {
                    kind: Kind::Svc,
                    ..
                })
            ),
            _ => false,
        };
        if lends {
            Ok(Stage::With)
        } else {
            Err(Error::NotHere("with"))
        }
    }

    /// Takes one word of `with`'s list, where a comma at the end of a word
    /// closes the object it belongs to.
    fn lend(&mut self, word: &'a str, stage: Stage) -> Result<Stage, Error<'a>> {
        let (item, comma) = word
            .strip_suffix(',')
            .map_or((word, false), |item| (item, true));
        if item.is_empty() {
            return match (comma, stage) {
                (true, Stage::WithItem | Stage::WithDone) => Ok(Stage::With),
                _ => Err(Error::EmptyWith),
            };
        }
        if stage == Stage::WithDone {
            return Err(Error::Extra(word));
        }
        let text = name_text(item)?;
        if !item.starts_with('"') {
            if text.contains('=') {
                return Err(Error::OutOfOrder(word));
            }
            if text.contains(',') || text == "with" {
                return Err(Error::Extra(word));
            }
        }
        if stage == Stage::WithItem
            && let Some(Object::System { words, .. }) = self.lent.last_mut()
        {
            push_system_word(words, word, text)?;
        } else {
            let object = match kind(item) {
                Some(kind) => Object::System {
                    kind,
                    words: Few::new(),
                },
                None => file(item, text),
            };
            self.lent.push(object).map_err(|_| Error::TooMany(word))?;
        }
        Ok(match (comma, self.lent.last()) {
            (true, _) => Stage::With,
            (false, Some(Object::System { .. })) => Stage::WithItem,
            (false, _) => Stage::WithDone,
        })
    }

    /// Checks that the command got what it needs before any `|` or `>`.
    fn finish_arguments(&self, stage: Stage) -> Result<(), Error<'a>> {
        if stage == Stage::With {
            return Err(Error::EmptyWith);
        }
        let missing = match self.head {
            Head::Verb(Verb::Ls | Verb::Cd)
            | Head::Own(Own::Help)
            | Head::Kind(_)
            | Head::Program(_) => None,
            Head::Verb(verb) => self
                .object
                .is_none()
                .then_some(Error::NoObject(word_of(VERBS, verb))),
            Head::Action(action) => self.object.is_none().then(|| {
                let word = word_of(ACTIONS, action);
                match action.only_kind() {
                    Some(_) => Error::NoObject(word),
                    None => Error::NoKind(word),
                }
            }),
            Head::Own(Own::Grep) => self.word.is_none().then_some(Error::NoObject("grep")),
            Head::Own(Own::Edit) => self.object.is_none().then_some(Error::NoObject("edit")),
        };
        missing.map_or(Ok(()), Err)
    }

    /// Reads the filters and the `> file` after the arguments.
    fn pipeline(&mut self, tokens: &mut Peekable<Tokens<'a>>) -> Result<(), Error<'a>> {
        while let Some(token) = tokens.next().transpose()? {
            match token {
                Token::Pipe => {
                    if let Some(Filter::Act { head, .. }) = self.filters.last() {
                        return Err(Error::NotLast(head_word(head)));
                    }
                    let filter = filter(tokens)?;
                    self.filters.push(filter).map_err(|_| Error::TooMany("|"))?;
                }
                Token::Save => {
                    let Some(Token::Word(path)) = tokens.next().transpose()? else {
                        return Err(Error::NoFile);
                    };
                    if let Some(extra) = tokens.next().transpose()? {
                        return Err(Error::NotLast(symbol_word(extra)));
                    }
                    let path = text(path)?;
                    if path.is_empty() {
                        return Err(Error::NoFile);
                    }
                    self.save = Some(Save {
                        path,
                        append: self.options.has("append"),
                    });
                }
                Token::Word(word) => return Err(Error::Extra(word)),
            }
        }
        Ok(())
    }
}

fn push_system_word<'a>(
    words: &mut Words<'a>,
    word: &'a str,
    text: &'a str,
) -> Result<(), Error<'a>> {
    if text.contains('*') {
        return Err(Error::Pattern(word));
    }
    words.push(text).map_err(|_| Error::TooMany(word))
}

fn symbol_word(token: Token<'_>) -> &str {
    match token {
        Token::Word(word) => word,
        Token::Pipe => "|",
        Token::Save => ">",
    }
}

fn head_word(head: Head<'_>) -> &str {
    match head {
        Head::Verb(verb) => word_of(VERBS, verb),
        Head::Action(action) => word_of(ACTIONS, action),
        Head::Own(own) => word_of(OWN, own),
        Head::Kind(kind) => kind_word(kind),
        Head::Program(name) => name,
    }
}

/// A file object: `word` as written, `text` without its quotes.
fn file<'a>(word: &str, text: &'a str) -> Object<'a> {
    let pattern = !word.starts_with('"') && text.contains('*');
    Object::File {
        path: text,
        pattern,
    }
}

/// A `field=value` word, split; the value without its quotes.
fn field(word: &str) -> Result<(&str, &str), Error<'_>> {
    let (name, value) = word.split_once('=').ok_or(Error::BadField(word))?;
    if !is_name(name) || value.is_empty() {
        return Err(Error::BadField(word));
    }
    Ok((name, text(value)?))
}

/// Reads one filter, up to the next `|` or `>`. A `>` right after
/// `where <field>` is the comparison, not a redirection.
fn filter<'a>(tokens: &mut Peekable<Tokens<'a>>) -> Result<Filter<'a>, Error<'a>> {
    let mut words = Words::new();
    loop {
        let word = match tokens.peek().copied() {
            Some(Ok(Token::Word(word))) => word,
            Some(Ok(Token::Save)) if words.len() == 2 && words.iter().next() == Some("where") => {
                ">"
            }
            Some(Err(error)) => return Err(error),
            Some(Ok(Token::Pipe | Token::Save)) | None => break,
        };
        tokens.next();
        words.push(word).map_err(|_| Error::TooMany(word))?;
    }
    read_filter(words)
}

fn read_filter(words: Words<'_>) -> Result<Filter<'_>, Error<'_>> {
    let mut rest = words.iter();
    let Some(first) = rest.next() else {
        return Err(Error::BadFilter("|"));
    };
    let filter = match first {
        "where" => {
            let (Some(field), Some(compare), Some(value)) = (rest.next(), rest.next(), rest.next())
            else {
                return Err(Error::BadFilter(first));
            };
            Filter::Where {
                field: filter_name(field)?,
                compare: lookup(COMPARISONS, compare).ok_or(Error::BadFilter(compare))?,
                value: text(value)?,
            }
        }
        "sort" => {
            let field = filter_name(rest.next().ok_or(Error::BadFilter(first))?)?;
            let descending = match rest.next() {
                Some("desc") => true,
                Some(extra) => return Err(Error::Extra(extra)),
                None => false,
            };
            Filter::Sort { field, descending }
        }
        "pick" => {
            let mut fields = Words::new();
            for field in rest.by_ref() {
                fields
                    .push(filter_name(field)?)
                    .map_err(|_| Error::TooMany(field))?;
            }
            if fields.is_empty() {
                return Err(Error::BadFilter(first));
            }
            Filter::Pick(fields)
        }
        "count" => Filter::Count,
        "first" => Filter::First(number(rest.next().ok_or(Error::BadFilter(first))?)?),
        "last" => Filter::Last(number(rest.next().ok_or(Error::BadFilter(first))?)?),
        _ => return act(first, rest),
    };
    match rest.next() {
        Some(extra) => Err(Error::Extra(extra)),
        None => Ok(filter),
    }
}

/// A verb or action at the end of a pipeline, with its options.
fn act<'a>(first: &'a str, rest: impl Iterator<Item = &'a str>) -> Result<Filter<'a>, Error<'a>> {
    let head @ (Head::Verb(_) | Head::Action(_)) = head(first)? else {
        return Err(Error::BadFilter(first));
    };
    let mut options = Options::default();
    for word in rest {
        let option = word.strip_prefix("--").ok_or(Error::Extra(word))?;
        if !options.add(option) {
            return Err(Error::UnknownOption(option));
        }
        let fits = match option {
            "keep" => head == Head::Verb(Verb::Set),
            "append" => false,
            _ => true,
        };
        if !fits {
            return Err(Error::NotHere(word));
        }
    }
    Ok(Filter::Act { head, options })
}

fn filter_name(word: &str) -> Result<&str, Error<'_>> {
    if is_name(word) {
        Ok(word)
    } else {
        Err(Error::BadFilter(word))
    }
}

/// A count above zero, written in digits.
fn number(word: &str) -> Result<u32, Error<'_>> {
    let digits = !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_digit());
    match word.parse() {
        Ok(count) if digits && count > 0 => Ok(count),
        _ => Err(Error::BadNumber(word)),
    }
}

/// Writes `text` as one word that reads back as `text`, in quotes when
/// `quote` is set or the text would otherwise read as something else.
fn write_word(f: &mut Formatter<'_>, text: &str, quote: bool) -> fmt::Result {
    let special = text.is_empty()
        || text.starts_with("--")
        || text == "with"
        || text.contains(|c: char| c.is_whitespace() || matches!(c, '=' | ',' | '|' | '>' | '"'));
    if quote || special {
        write!(f, "\"{text}\"")
    } else {
        f.write_str(text)
    }
}

impl Display for Head<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(head_word(*self))
    }
}

impl Display for Object<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match *self {
            Self::File {
                path,
                pattern: true,
            } => f.write_str(path),
            Self::File {
                path,
                pattern: false,
            } => write_word(f, path, kind(path).is_some() || path.contains('*')),
            Self::System { kind, words } => {
                f.write_str(kind_word(kind))?;
                words.iter().try_for_each(|word| {
                    f.write_str(" ")?;
                    write_word(f, word, false)
                })
            }
        }
    }
}

impl Display for Filter<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Where {
                field,
                compare,
                value,
            } => {
                write!(f, "where {field} {} ", word_of(COMPARISONS, compare))?;
                write_word(f, value, false)
            }
            Self::Sort { field, descending } => {
                write!(f, "sort {field}")?;
                if descending {
                    f.write_str(" desc")
                } else {
                    Ok(())
                }
            }
            Self::Pick(fields) => {
                f.write_str("pick")?;
                fields.iter().try_for_each(|field| write!(f, " {field}"))
            }
            Self::Count => f.write_str("count"),
            Self::First(count) => write!(f, "first {count}"),
            Self::Last(count) => write!(f, "last {count}"),
            Self::Act { head, options } => {
                head.fmt(f)?;
                options
                    .words()
                    .try_for_each(|option| write!(f, " --{option}"))
            }
        }
    }
}

impl Display for Line<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.head.fmt(f)?;
        let grep = self.head == Head::Own(Own::Grep);
        if let Some(word) = self.word.filter(|_| grep) {
            f.write_str(" ")?;
            write_word(f, word, false)?;
        }
        if let Some(object) = self.object {
            write!(f, " {object}")?;
        }
        if let Some(word) = self.word.filter(|_| !grep) {
            f.write_str(" ")?;
            write_word(f, word, false)?;
        }
        for argument in self.arguments.iter() {
            f.write_str(" ")?;
            write_word(f, argument, false)?;
        }
        for (name, value) in self.fields.iter() {
            write!(f, " {name}=")?;
            write_word(f, value, false)?;
        }
        for option in self.options.words() {
            write!(f, " --{option}")?;
        }
        for (at, object) in self.lent.iter().enumerate() {
            f.write_str(if at == 0 { " with " } else { ", " })?;
            object.fmt(f)?;
        }
        for filter in self.filters.iter() {
            write!(f, " | {filter}")?;
        }
        if let Some(save) = self.save {
            f.write_str(" > ")?;
            write_word(f, save.path, false)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
