//! The rules a protocol or a format must follow before any code is
//! generated.

use std::collections::{BTreeMap, BTreeSet};

use super::parse::{
    Decl, Deprecation, Field, Member, Method, Position, Protocol, Scalar, Size, Type, Variant,
};
use super::rust::camel;
use super::{Error, MAX_BODY, MAX_HANDLES, MAX_PROTOCOL_NAME, NAMED, REF_SIZE, TEST_IDS};

/// The most members of a `bits`, as many as a WIT `flags` holds, so that
/// every protocol stays translatable to WIT for WebAssembly.
const MAX_FLAGS: usize = 32;

/// The longest list a generated Kani proof decodes.
pub const PROOF_LIST: u64 = 4;

/// What a declared type is, as the generator needs to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Shape {
    /// Holds text or bytes borrowed from the message, so it takes `'a`.
    pub borrows: bool,
    /// The most bytes it encodes to.
    pub max: u64,
    /// The most handles it holds.
    pub handles: u64,
    /// Too large for a Kani proof: holds text, whose UTF-8 check alone
    /// exhausts CBMC, or a list of more than [`PROOF_LIST`] items.
    pub heavy: bool,
}

/// Constants and declared types of one protocol, in declaration order.
#[derive(Debug, Default)]
pub struct Context {
    pub consts: BTreeMap<String, u64>,
    pub types: BTreeMap<String, Shape>,
    /// The protocols a `handle<p>` may name: those generated with this one,
    /// and itself.
    pub protocols: BTreeSet<String>,
    /// The structs among `types`: what a `ref<T>` may name.
    pub structs: BTreeSet<String>,
    /// Whether these are the records of a format, the only place for a
    /// `ref<T>`.
    pub format: bool,
}

impl Context {
    pub fn size(&self, size: &Size) -> u64 {
        match size {
            Size::Number(number) => *number,
            Size::Const(name) => self.consts.get(name).copied().unwrap_or(0),
        }
    }

    pub fn shape(&self, ty: &Type) -> Shape {
        match ty {
            Type::Scalar(scalar) => Shape {
                borrows: false,
                max: scalar.size(),
                handles: 0,
                heavy: false,
            },
            Type::Ref(_) => Shape {
                borrows: false,
                max: REF_SIZE,
                handles: 0,
                heavy: false,
            },
            Type::Handle(_) => Shape {
                borrows: false,
                max: 4,
                handles: 1,
                heavy: false,
            },
            Type::Text(size) | Type::Bytes(size) => Shape {
                borrows: true,
                max: self.size(size).saturating_add(4),
                handles: 0,
                heavy: matches!(ty, Type::Text(_)),
            },
            Type::List(item, size) => {
                let item = self.shape(item);
                Shape {
                    borrows: item.borrows,
                    max: item.max.saturating_mul(self.size(size)).saturating_add(4),
                    handles: item.handles.saturating_mul(self.size(size)),
                    heavy: item.heavy || self.size(size) > PROOF_LIST,
                }
            }
            Type::Optional(inner) => {
                let inner = self.shape(inner);
                Shape {
                    max: inner.max.saturating_add(1),
                    ..inner
                }
            }
            Type::Named(name) => self.types.get(name).copied().unwrap_or(Shape {
                borrows: false,
                max: 0,
                handles: 0,
                heavy: false,
            }),
        }
    }

    pub fn fields(&self, fields: &[Field]) -> Shape {
        fields.iter().fold(
            Shape {
                borrows: false,
                max: 0,
                handles: 0,
                heavy: false,
            },
            |shape, field| {
                let field = self.shape(&field.ty);
                Shape {
                    borrows: shape.borrows || field.borrows,
                    max: shape.max.saturating_add(field.max),
                    handles: shape.handles.saturating_add(field.handles),
                    heavy: shape.heavy || field.heavy,
                }
            },
        )
    }
}

const KEYWORDS: &[&str] = &[
    "abstract", "as", "async", "await", "become", "box", "break", "const", "continue", "crate",
    "do", "dyn", "else", "enum", "extern", "false", "final", "fn", "for", "gen", "if", "impl",
    "in", "let", "loop", "macro", "match", "mod", "move", "mut", "override", "priv", "pub", "ref",
    "return", "self", "static", "struct", "super", "trait", "true", "try", "type", "typeof",
    "unsafe", "unsized", "use", "virtual", "where", "while", "yield", "union",
];

fn is_snake(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_lowercase())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        && !name.contains("__")
        && !name.ends_with('_')
        && !KEYWORDS.contains(&name)
}

fn is_camel(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_uppercase())
        && name.chars().all(|c| c.is_ascii_alphanumeric())
}

fn is_upper(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_uppercase())
        && name
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

fn name(at: Position, name: &str, ok: bool, kind: &str) -> Result<(), Error> {
    if ok {
        Ok(())
    } else {
        Err(Error::at(at, format!("{name} is not a valid {kind} name")))
    }
}

/// Checks the identifier: a system protocol takes a number below `NAMED`, a
/// test protocol one kept for tests or a name, and a name is a reverse
/// domain, written as a capsule identifier is (`docs/naming.md`).
fn identity(protocol: &Protocol, testing: bool) -> Result<(), Error> {
    let at = protocol.at;
    let Some(id) = protocol.id else {
        return Ok(());
    };
    if let Some(named) = &protocol.named {
        if !testing {
            return Err(Error::at(
                at,
                format!(
                    "{} takes its number from idl/registry, not a name",
                    protocol.name
                ),
            ));
        }
        let parts: Vec<&str> = named.split('.').collect();
        let part = |part: &&str| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
        };
        if named.len() > MAX_PROTOCOL_NAME
            || parts[0] == "adkos"
            || !(3..=5).contains(&parts.len())
            || !parts.iter().all(part)
        {
            return Err(Error::at(
                at,
                format!(
                    "{named:?} must be a reverse domain like a capsule's: 3 to 5 parts of \
                     lowercase letters, digits and `_`, not under the reserved `adkos`, at most \
                     {MAX_PROTOCOL_NAME} bytes"
                ),
            ));
        }
        return Ok(());
    }
    let id = u32::try_from(id).map_err(|_| Error::at(at, "the identifier is past u32".into()))?;
    let allowed = if testing { id >= TEST_IDS } else { id < NAMED };
    if !allowed {
        let range = if testing {
            format!("at or above {TEST_IDS:#x}")
        } else {
            format!("below {NAMED:#x}")
        };
        return Err(Error::at(at, format!("{} must be {range}", protocol.name)));
    }
    Ok(())
}

/// The protocol's name: snake case, and not the name of a kind of handle.
fn naming(protocol: &Protocol) -> Result<(), Error> {
    let at = protocol.at;
    let kind = if protocol.id.is_some() {
        "protocol"
    } else {
        "format"
    };
    name(at, &protocol.name, is_snake(&protocol.name), kind)?;
    if KINDS.contains(&protocol.name.as_str()) {
        return Err(Error::at(
            at,
            format!("{} is kept for a kind of handle", protocol.name),
        ));
    }
    Ok(())
}

/// Checks a protocol or a format; `testing` allows only the identifiers kept
/// for tests, and `protocols` are the others a `handle<...>` may name.
pub fn check(protocol: &Protocol, testing: bool, protocols: &[&str]) -> Result<Context, Error> {
    let mut context = start(protocol, testing, protocols)?;
    let mut names = generated_names();
    if protocol.named.is_some() {
        names.insert("NAME".to_owned());
    }
    let mut ordinals = BTreeSet::new();
    let mut variants = BTreeSet::new();
    let mut unique = |at: Position, name: &str| {
        if names.insert(name.to_owned()) {
            Ok(())
        } else {
            Err(Error::at(at, format!("{name} is declared twice")))
        }
    };
    for decl in &protocol.decls {
        match decl {
            Decl::Const {
                name: n, value, at, ..
            } => {
                name(*at, n, is_upper(n), "constant")?;
                unique(*at, n)?;
                if *value == 0 || *value > MAX_BODY {
                    return Err(Error::at(
                        *at,
                        format!("{n} must be between 1 and {MAX_BODY}"),
                    ));
                }
                context.consts.insert(n.clone(), *value);
            }
            Decl::Enum {
                name: n,
                base,
                members,
                bits,
                at,
                ..
            } => {
                type_name(*at, n)?;
                unique(*at, n)?;
                enumeration(protocol, n, *base, members, *bits, *at)?;
                context.types.insert(
                    n.clone(),
                    Shape {
                        borrows: false,
                        max: base.size(),
                        handles: 0,
                        heavy: false,
                    },
                );
            }
            Decl::Struct {
                name: n,
                fields,
                at,
                ..
            } => {
                type_name(*at, n)?;
                unique(*at, n)?;
                self::fields(protocol, &context, fields)?;
                let shape = context.fields(fields);
                context.types.insert(n.clone(), shape);
                context.structs.insert(n.clone());
            }
            Decl::Union {
                name: n,
                variants,
                at,
                ..
            } => {
                type_name(*at, n)?;
                unique(*at, n)?;
                let shape = union(protocol, &context, n, variants, *at)?;
                context.types.insert(n.clone(), shape);
            }
            Decl::Method(method) => {
                self::method(protocol, &context, method)?;
                unique(method.at, &method.name)?;
                unique(method.at, &method.name.to_uppercase())?;
                let n = &method.name;
                once(&mut variants, camel(n), method.at, || {
                    format!("{n} has the same Rust name as another method")
                })?;
                once(&mut ordinals, method.ordinal, method.at, || {
                    format!("{n} repeats ordinal {}", method.ordinal)
                })?;
            }
            Decl::Lane { methods, at, .. } => {
                unique(*at, "LANE").and_then(|()| lane(protocol, methods, *at))?;
            }
        }
    }
    if context.format {
        no_handles(protocol, &context)?;
    }
    Ok(context)
}

/// Adds `value` to `set`, or fails with `message` if it was there.
fn once<T: Ord>(
    set: &mut BTreeSet<T>,
    value: T,
    at: Position,
    message: impl FnOnce() -> String,
) -> Result<(), Error> {
    if set.insert(value) {
        Ok(())
    } else {
        Err(Error::at(at, message()))
    }
}

/// Every method of a lane is a call declared before it whose messages carry
/// no handle, since a ring moves bytes only.
fn lane(protocol: &Protocol, methods: &[(String, Position)], at: Position) -> Result<(), Error> {
    if methods.is_empty() {
        return Err(Error::at(at, "a lane needs at least one method".into()));
    }
    let mut seen = BTreeSet::new();
    for (n, at) in methods {
        let declared = protocol
            .decls
            .iter()
            .take_while(|decl| !matches!(decl, Decl::Lane { .. }));
        let found = declared.filter_map(|decl| match decl {
            Decl::Method(method) => Some(method),
            _ => None,
        });
        let Some(method) = found.into_iter().find(|method| method.name == *n) else {
            return Err(Error::at(
                *at,
                format!("{n} is not a method declared before the lane"),
            ));
        };
        if method.event || method.reply.is_none() {
            return Err(Error::at(*at, format!("{n} must be a call with a reply")));
        }
        let mut fields = method.params.iter().chain(method.reply.iter().flatten());
        if fields.any(|field| handles(protocol, &field.ty)) {
            return Err(Error::at(*at, format!("{n} carries a handle")));
        }
        if !seen.insert(n) {
            return Err(Error::at(*at, format!("{n} is on the lane twice")));
        }
    }
    Ok(())
}

/// Whether a value of `ty` can hold a handle.
fn handles(protocol: &Protocol, ty: &Type) -> bool {
    match ty {
        Type::Handle(_) => true,
        Type::Scalar(_) | Type::Text(_) | Type::Bytes(_) | Type::Ref(_) => false,
        Type::List(item, _) | Type::Optional(item) => handles(protocol, item),
        Type::Named(n) => protocol.decls.iter().any(|decl| match decl {
            Decl::Struct { name, fields, .. } if name == n => {
                fields.iter().any(|field| handles(protocol, &field.ty))
            }
            Decl::Union { name, variants, .. } if name == n => variants
                .iter()
                .any(|variant| handles(protocol, &variant.ty)),
            _ => false,
        }),
    }
}

/// Checks the name, the identifier and, for a format, what its records may
/// hold, and gives the context to fill.
fn start(protocol: &Protocol, testing: bool, protocols: &[&str]) -> Result<Context, Error> {
    naming(protocol)?;
    identity(protocol, testing)?;
    let format = protocol.id.is_none();
    if format {
        records(protocol)?;
    }
    let mut context = Context {
        protocols: protocols.iter().map(|&name| name.to_owned()).collect(),
        format,
        ..Context::default()
    };
    context.protocols.insert(protocol.name.clone());
    Ok(context)
}

/// A format has no methods, so no lane either.
fn records(protocol: &Protocol) -> Result<(), Error> {
    for decl in &protocol.decls {
        let (at, problem) = match decl {
            Decl::Method(method) => (method.at, "a format has no methods"),
            Decl::Lane { at, .. } => (*at, "a format has no lane"),
            _ => continue,
        };
        return Err(Error::at(at, problem.into()));
    }
    Ok(())
}

/// A record travels without handles: no type of a format can hold one.
fn no_handles(protocol: &Protocol, context: &Context) -> Result<(), Error> {
    for decl in &protocol.decls {
        if let Decl::Struct { name, at, .. } | Decl::Union { name, at, .. } = decl
            && context
                .types
                .get(name)
                .is_some_and(|shape| shape.handles > 0)
        {
            return Err(Error::at(*at, "a record cannot carry a handle".into()));
        }
    }
    Ok(())
}

/// The kinds of handle that are not a protocol.
const KINDS: &[&str] = &["memory", "channel"];

/// Names every generated module already declares.
const GENERATED_NAMES: &[&str] = &["PROTOCOL", "SINCE", "Endpoint"];

/// The names the generated code takes for itself, which no item may reuse.
fn generated_names() -> BTreeSet<String> {
    GENERATED_NAMES.iter().map(|&name| name.into()).collect()
}

/// Prelude names the generated code relies on, and `Self`.
const RESERVED_NAMES: &[&str] = &[
    "Option", "Result", "Default", "Some", "None", "Ok", "Err", "Self",
];

/// Endings of the types the generated code adds.
const GENERATED_SUFFIXES: &[&str] = &["Request", "Response", "Event"];

fn type_name(at: Position, n: &str) -> Result<(), Error> {
    name(at, n, is_camel(n), "type")?;
    if RESERVED_NAMES.contains(&n) || GENERATED_SUFFIXES.iter().any(|end| n.ends_with(end)) {
        return Err(Error::at(
            at,
            format!("{n} would clash with a generated type"),
        ));
    }
    Ok(())
}

fn since(protocol: &Protocol, at: Position, level: Option<u64>) -> Result<(), Error> {
    match level {
        Some(level) if level < protocol.since => Err(Error::at(
            at,
            format!("level {level} is before the protocol's {}", protocol.since),
        )),
        Some(level) if u32::try_from(level).is_err() => {
            Err(Error::at(at, "the level is past u32".into()))
        }
        _ => Ok(()),
    }
}

/// An item beside a deprecated one, of the same kind and in the same list,
/// that may be named as its replacement.
struct Sibling<'p> {
    name: &'p str,
    since: Option<u64>,
    deprecated: Option<u64>,
}

impl<'p> Sibling<'p> {
    fn new(name: &'p str, since: Option<u64>, deprecated: Option<&Deprecation>) -> Self {
        Self {
            name,
            since,
            deprecated: deprecated.map(|deprecated| deprecated.level),
        }
    }
}

/// A deprecation starts no earlier than its item, at a level that fits in
/// a `u32`, and names as the item to use instead a sibling that exists by
/// then and is not deprecated itself at that level.
fn deprecation<'p>(
    protocol: &Protocol,
    item: (&str, Option<u64>),
    deprecated: Option<&Deprecation>,
    mut siblings: impl Iterator<Item = Sibling<'p>>,
) -> Result<(), Error> {
    let Some(deprecated) = deprecated else {
        return Ok(());
    };
    let (at, level) = (deprecated.at, deprecated.level);
    since(protocol, at, Some(level))?;
    let start = item.1.unwrap_or(protocol.since);
    if level < start {
        return Err(Error::at(
            at,
            format!("{} cannot be deprecated before level {start}", item.0),
        ));
    }
    let Some(instead) = &deprecated.instead else {
        return Ok(());
    };
    let usable = siblings.any(|other| {
        other.name == instead
            && other.since.unwrap_or(protocol.since) <= level
            && other.deprecated.is_none_or(|gone| gone > level)
    });
    if usable {
        return Ok(());
    }
    Err(Error::at(
        at,
        format!(
            "{instead} must be another entry beside {}, present and not deprecated at level {level}",
            item.0
        ),
    ))
}

/// The first member or variant is the default: it exists at every level
/// and is never deprecated.
fn undeprecated_default(n: &str, deprecated: Option<&Deprecation>) -> Result<(), Error> {
    match deprecated {
        Some(deprecated) => Err(Error::at(
            deprecated.at,
            format!("the first entry of {n} is its default and cannot be deprecated"),
        )),
        None => Ok(()),
    }
}

fn ty(context: &Context, at: Position, ty: &Type) -> Result<(), Error> {
    let size = |size: &Size| match size {
        Size::Number(0) => Err(Error::at(at, "a maximum must be at least 1".into())),
        Size::Number(_) => Ok(()),
        Size::Const(name) if context.consts.contains_key(name) => Ok(()),
        Size::Const(name) => Err(Error::at(
            at,
            format!("{name} is not a constant declared above"),
        )),
    };
    match ty {
        Type::Scalar(_) | Type::Handle(None) => Ok(()),
        Type::Handle(Some(target))
            if KINDS.contains(&target.as_str()) || context.protocols.contains(target) =>
        {
            Ok(())
        }
        Type::Handle(Some(target)) => Err(Error::at(
            at,
            format!(
                "handle<{target}> must name `memory`, `channel` or a protocol generated with this one"
            ),
        )),
        Type::Ref(_) if !context.format => Err(Error::at(
            at,
            "only the records of a format hold a ref".into(),
        )),
        Type::Ref(name) if context.structs.contains(name) => Ok(()),
        Type::Ref(name) => Err(Error::at(
            at,
            format!("{name} is not a struct declared above"),
        )),
        Type::Text(max) | Type::Bytes(max) => size(max),
        Type::List(item, max) => {
            size(max)?;
            self::ty(context, at, item)
        }
        Type::Optional(inner) => {
            if matches!(**inner, Type::Optional(_)) {
                return Err(Error::at(at, "an optional cannot be optional again".into()));
            }
            self::ty(context, at, inner)
        }
        Type::Named(name) if context.types.contains_key(name) => Ok(()),
        Type::Named(name) => Err(Error::at(
            at,
            format!("{name} is not a type declared above"),
        )),
    }
}

/// Field names, types and levels: a field added later goes after the others.
fn fields(protocol: &Protocol, context: &Context, fields: &[Field]) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    let mut level = protocol.since;
    for field in fields {
        name(field.at, &field.name, is_snake(&field.name), "field")?;
        since(protocol, field.at, field.since)?;
        let siblings = fields
            .iter()
            .map(|other| Sibling::new(&other.name, other.since, other.deprecated.as_ref()));
        let this = (&field.name[..], field.since);
        deprecation(protocol, this, field.deprecated.as_ref(), siblings)?;
        ty(context, field.at, &field.ty)?;
        if !seen.insert(&field.name) {
            return Err(Error::at(
                field.at,
                format!("{} is declared twice", field.name),
            ));
        }
        let field_level = field.since.unwrap_or(protocol.since);
        if field_level < level {
            return Err(Error::at(
                field.at,
                format!(
                    "{} must come before the fields added at level {level}",
                    field.name
                ),
            ));
        }
        level = field_level;
    }
    let shape = context.fields(fields);
    let at = fields.first().map_or(protocol.at, |field| field.at);
    if shape.max > MAX_BODY {
        return Err(Error::at(
            at,
            format!("these fields can take more than {MAX_BODY} bytes"),
        ));
    }
    if shape.handles > MAX_HANDLES {
        return Err(Error::at(
            at,
            format!("these fields can hold more than {MAX_HANDLES} handles"),
        ));
    }
    Ok(())
}

fn method(protocol: &Protocol, context: &Context, method: &Method) -> Result<(), Error> {
    name(method.at, &method.name, is_snake(&method.name), "method")?;
    since(protocol, method.at, method.since)?;
    let siblings = protocol.decls.iter().filter_map(|decl| match decl {
        Decl::Method(other) if other.event == method.event => Some(Sibling::new(
            &other.name,
            other.since,
            other.deprecated.as_ref(),
        )),
        _ => None,
    });
    let this = (&method.name[..], method.since);
    deprecation(protocol, this, method.deprecated.as_ref(), siblings)?;
    if method.ordinal >= u64::from(super::CONTROL) {
        return Err(Error::at(
            method.at,
            format!(
                "ordinals from {:#x} up are kept for control methods",
                super::CONTROL
            ),
        ));
    }
    fields(protocol, context, &method.params)?;
    if let Some(reply) = &method.reply {
        fields(protocol, context, reply)?;
    }
    if let Some(error) = &method.error {
        let fits = protocol.decls.iter().any(|decl| {
            matches!(decl, Decl::Enum { name, base, bits: false, members, .. }
                if name == error
                    && base.unsigned_max() == Some(0xFFFF_FFFF)
                    && members.iter().all(|member| member.value < u64::from(super::CONTROL)))
        });
        if !fits || !context.types.contains_key(error) {
            return Err(Error::at(
                method.at,
                format!(
                    "{error} must be a u32 enum declared above, with values below {:#x}",
                    super::CONTROL
                ),
            ));
        }
    }
    Ok(())
}

fn enumeration(
    protocol: &Protocol,
    n: &str,
    base: Scalar,
    members: &[Member],
    bits: bool,
    at: Position,
) -> Result<(), Error> {
    let max = base.unsigned_max().unwrap_or(0);
    let mut seen = BTreeSet::new();
    let mut values = BTreeSet::new();
    let mut mask = 0_u64;
    if members.is_empty() {
        return Err(Error::at(at, format!("{n} has no members")));
    }
    if bits && members.len() > MAX_FLAGS {
        return Err(Error::at(
            at,
            format!("{n} has more than {MAX_FLAGS} members, more than a WIT `flags` holds"),
        ));
    }
    default(protocol, n, members[0].since, at)?;
    undeprecated_default(n, members[0].deprecated.as_ref())?;
    for member in members {
        name(member.at, &member.name, is_snake(&member.name), "member")?;
        since(protocol, member.at, member.since)?;
        let siblings = members
            .iter()
            .map(|other| Sibling::new(&other.name, other.since, other.deprecated.as_ref()));
        let this = (&member.name[..], member.since);
        deprecation(protocol, this, member.deprecated.as_ref(), siblings)?;
        if !seen.insert(camel(&member.name)) {
            return Err(Error::at(
                member.at,
                format!("{} is declared twice", member.name),
            ));
        }
        if member.value > max {
            return Err(Error::at(
                member.at,
                format!("{} does not fit in {}", member.name, base.rust()),
            ));
        }
        if bits {
            if member.value == 0 || member.value & mask != 0 {
                return Err(Error::at(
                    member.at,
                    format!("{} must be nonzero and share no bit", member.name),
                ));
            }
            if member.name == "all" {
                return Err(Error::at(member.at, "`all` is kept for every bit".into()));
            }
            mask |= member.value;
        } else if !values.insert(member.value) {
            return Err(Error::at(
                member.at,
                format!("{} repeats a value", member.name),
            ));
        }
    }
    Ok(())
}

fn union(
    protocol: &Protocol,
    context: &Context,
    n: &str,
    variants: &[Variant],
    at: Position,
) -> Result<Shape, Error> {
    if variants.is_empty() {
        return Err(Error::at(at, format!("{n} has no variants")));
    }
    default(protocol, n, variants[0].since, at)?;
    undeprecated_default(n, variants[0].deprecated.as_ref())?;
    let mut seen = BTreeSet::new();
    let mut tags = BTreeSet::new();
    let mut shape = Shape {
        borrows: false,
        max: 0,
        handles: 0,
        heavy: false,
    };
    for variant in variants {
        name(
            variant.at,
            &variant.name,
            is_snake(&variant.name),
            "variant",
        )?;
        since(protocol, variant.at, variant.since)?;
        let siblings = variants
            .iter()
            .map(|other| Sibling::new(&other.name, other.since, other.deprecated.as_ref()));
        let this = (&variant.name[..], variant.since);
        deprecation(protocol, this, variant.deprecated.as_ref(), siblings)?;
        ty(context, variant.at, &variant.ty)?;
        if u32::try_from(variant.ordinal).is_err() || !tags.insert(variant.ordinal) {
            return Err(Error::at(
                variant.at,
                format!("{} needs its own u32 ordinal", variant.name),
            ));
        }
        if !seen.insert(camel(&variant.name)) {
            return Err(Error::at(
                variant.at,
                format!("{} is declared twice", variant.name),
            ));
        }
        let inner = context.shape(&variant.ty);
        shape.borrows |= inner.borrows;
        shape.heavy |= inner.heavy;
        shape.max = shape.max.max(inner.max);
        shape.handles = shape.handles.max(inner.handles);
    }
    shape.max = shape.max.saturating_add(4);
    Ok(shape)
}

/// The first member or variant is the default, so every level must have it.
fn default(protocol: &Protocol, n: &str, since: Option<u64>, at: Position) -> Result<(), Error> {
    if since.is_some_and(|since| since > protocol.since) {
        return Err(Error::at(
            at,
            format!(
                "the first entry of {n} is its default and must exist from level {}",
                protocol.since
            ),
        ));
    }
    Ok(())
}
