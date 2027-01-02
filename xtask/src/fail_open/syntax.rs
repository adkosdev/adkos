//! Finds, in the syntax tree of a file, the places that turn a missing value
//! into `true`. They are:
//!
//! - `is_none_or(..)`, `!x.is_some_and(..)` and `!x.is_ok_and(..)`;
//! - `map_or`, `map_or_else`, `unwrap_or` and `unwrap_or_else` whose default
//!   is `true`;
//! - a `match` arm that gives `true` and takes `None` or `Err(..)`, by name
//!   or as what the arms before it left;
//! - an `else` that gives `true` after an `if let` or `let` of `Some(..)` or
//!   `Ok(..)`, and an `if let` of `None` or `Err(..)` that gives `true`.
//!
//! An expression gives `true` when any of its branches or operands ends in
//! `true`, `Ok(true)` or `Some(true)`, or returns or breaks with one of them.

use proc_macro2::{TokenStream, TokenTree};
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Arm, Attribute, BinOp, Block, Expr, ExprBreak, ExprClosure, ExprIf, ExprMatch, ExprMethodCall,
    ExprReturn, ExprUnary, Ident, ImplItem, Item, Lit, Local, Macro, Pat, Stmt, Token, UnOp,
};

/// The first and last lines, counted from 1, of what names each place of
/// `source` that turns a missing value into `true`: the method, the pattern
/// of the arm, the condition, or the whole `let` with its `else`. Functions,
/// implementations and modules built only for tests are left out.
pub fn fail_open_lines(source: &str) -> syn::Result<Vec<(usize, usize)>> {
    let mut sites = Sites::default();
    sites.visit_file(&syn::parse_file(source)?);
    Ok(sites.lines)
}

#[derive(Default)]
struct Sites {
    lines: Vec<(usize, usize)>,
}

impl Sites {
    fn add(&mut self, place: &impl Spanned) {
        let span = place.span();
        self.lines.push((span.start().line, span.end().line));
    }

    fn visit_tokens(&mut self, tokens: TokenStream) {
        for token in tokens {
            match token {
                TokenTree::Ident(name) => self.visit_ident(&name),
                TokenTree::Group(group) => self.visit_tokens(group.stream()),
                TokenTree::Punct(_) | TokenTree::Literal(_) => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for Sites {
    fn visit_item(&mut self, item: &'ast Item) {
        let attributes = match item {
            Item::Fn(item) => &item.attrs,
            Item::Impl(item) => &item.attrs,
            Item::Mod(item) => &item.attrs,
            _ => return visit::visit_item(self, item),
        };
        if !only_for_tests(attributes) {
            visit::visit_item(self, item);
        }
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        if !matches!(item, ImplItem::Fn(function) if only_for_tests(&function.attrs)) {
            visit::visit_impl_item(self, item);
        }
    }

    fn visit_expr_method_call(&mut self, call: &'ast ExprMethodCall) {
        let default = call.args.first();
        let fails_open = match call.method.to_string().as_str() {
            "map_or" | "map_or_else" | "unwrap_or" | "unwrap_or_else" => {
                default.is_some_and(gives_true)
            }
            _ => false,
        };
        if fails_open {
            self.add(&call.method);
        }
        visit::visit_expr_method_call(self, call);
    }

    /// `is_none_or`, called as a method or by its path.
    fn visit_ident(&mut self, name: &'ast Ident) {
        if name == "is_none_or" {
            self.add(name);
        }
    }

    fn visit_expr_unary(&mut self, negation: &'ast ExprUnary) {
        if matches!(negation.op, UnOp::Not(_))
            && let Expr::MethodCall(call) = bare(&negation.expr)
            && (call.method == "is_some_and" || call.method == "is_ok_and")
        {
            self.add(&call.method);
        }
        visit::visit_expr_unary(self, negation);
    }

    fn visit_expr_match(&mut self, choice: &'ast ExprMatch) {
        for (index, arm) in choice.arms.iter().enumerate() {
            let takes_missing = names(&arm.pat, MISSING)
                || (takes_the_rest(&arm.pat) && leaves_missing(&choice.arms[..index]));
            if takes_missing && gives_true(&arm.body) {
                self.add(&arm.pat);
            }
        }
        visit::visit_expr_match(self, choice);
    }

    fn visit_expr_if(&mut self, branch: &'ast ExprIf) {
        let otherwise = branch.else_branch.as_ref();
        let fails_open = binds(&branch.cond, PRESENT)
            && otherwise.is_some_and(|(_, otherwise)| gives_true(otherwise))
            || binds(&branch.cond, MISSING) && block_gives_true(&branch.then_branch);
        if fails_open {
            self.add(&branch.cond);
        }
        visit::visit_expr_if(self, branch);
    }

    fn visit_local(&mut self, local: &'ast Local) {
        if names(&local.pat, PRESENT)
            && let Some((_, otherwise)) = local.init.as_ref().and_then(|init| init.diverge.as_ref())
            && gives_true(otherwise)
        {
            self.add(local);
        }
        visit::visit_local(self, local);
    }

    /// Looks inside a macro whose arguments are expressions or statements, as
    /// those of `assert!` and `writeln!` are, and for `is_none_or` in others.
    fn visit_macro(&mut self, call: &'ast Macro) {
        let arguments = Punctuated::<Expr, Token![,]>::parse_terminated;
        let mut inside = Self::default();
        if let Ok(arguments) = arguments.parse2(call.tokens.clone()) {
            for argument in &arguments {
                inside.visit_expr(argument);
            }
        } else if let Ok(statements) = Block::parse_within.parse2(call.tokens.clone()) {
            for statement in &statements {
                inside.visit_stmt(statement);
            }
        } else {
            inside.visit_tokens(call.tokens.clone());
        }
        self.lines.append(&mut inside.lines);
    }
}

const MISSING: &[&str] = &["None", "Err"];
const PRESENT: &[&str] = &["Some", "Ok"];

/// Whether `#[test]` or a `#[cfg(..)]` that names `test` or `kani`, and not
/// their absence, is among `attributes`.
pub fn only_for_tests(attributes: &[Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        let path = attribute.path();
        path.is_ident("test")
            || path.is_ident("cfg")
                && attribute.meta.require_list().is_ok_and(|list| {
                    let condition = list.tokens.to_string();
                    ["test", "kani", "any (test , kani)"].contains(&condition.as_str())
                })
    })
}

/// Whether one of the names in `pattern` is one of `wanted`.
fn names(pattern: &Pat, wanted: &'static [&'static str]) -> bool {
    struct Names {
        wanted: &'static [&'static str],
        found: bool,
    }
    impl Visit<'_> for Names {
        fn visit_ident(&mut self, name: &Ident) {
            self.found |= self.wanted.iter().any(|wanted| name == wanted);
        }
    }
    let mut names = Names {
        wanted,
        found: false,
    };
    names.visit_pat(pattern);
    names.found
}

/// Whether `pattern` takes any value: `_` or a name.
fn takes_the_rest(pattern: &Pat) -> bool {
    match pattern {
        Pat::Wild(_) => true,
        Pat::Ident(name) => name.subpat.is_none() && !names(pattern, MISSING),
        Pat::Paren(inner) => takes_the_rest(&inner.pat),
        Pat::Guard(guarded) => takes_the_rest(&guarded.pat),
        Pat::Tuple(parts) => parts.elems.iter().all(takes_the_rest),
        _ => false,
    }
}

/// Whether the arms `before` one that takes the rest name a present value
/// and leave it a missing one: only an arm for `None`, whole and without a
/// guard, is sure to take them all.
fn leaves_missing(before: &[Arm]) -> bool {
    let any = |wanted: &'static [&'static str]| before.iter().any(|arm| names(&arm.pat, wanted));
    any(&["Ok", "Err"]) || (any(&["Some"]) && !before.iter().any(|arm| takes_every_none(&arm.pat)))
}

fn takes_every_none(pattern: &Pat) -> bool {
    match pattern {
        Pat::Ident(name) => name.ident == "None",
        Pat::Or(choice) => choice.cases.iter().any(takes_every_none),
        Pat::Paren(inner) => takes_every_none(&inner.pat),
        _ => false,
    }
}

/// Whether the condition of an `if` is, or joins with `&&`, a `let` whose
/// pattern has one of the names `wanted`.
fn binds(condition: &Expr, wanted: &'static [&'static str]) -> bool {
    match condition {
        Expr::Let(binding) => names(&binding.pat, wanted),
        Expr::Binary(joined) => binds(&joined.left, wanted) || binds(&joined.right, wanted),
        _ => false,
    }
}

/// `expression` without the parentheses around it.
fn bare(expression: &Expr) -> &Expr {
    match expression {
        Expr::Paren(inner) => bare(&inner.expr),
        _ => expression,
    }
}

fn gives_true(expression: &Expr) -> bool {
    let mut returns = Returns::default();
    returns.visit_expr(expression);
    returns.found || ends_in_true(expression)
}

fn block_gives_true(block: &Block) -> bool {
    let mut returns = Returns::default();
    returns.visit_block(block);
    returns.found || block_ends_in_true(block)
}

fn ends_in_true(expression: &Expr) -> bool {
    match bare(expression) {
        Expr::Lit(literal) => matches!(&literal.lit, Lit::Bool(value) if value.value),
        Expr::Call(call) => {
            matches!(&*call.func, Expr::Path(path) if PRESENT.iter().any(|name| path.path.is_ident(name)))
                && call.args.first().is_some_and(ends_in_true)
        }
        Expr::Binary(joined) => {
            matches!(joined.op, BinOp::And(_) | BinOp::Or(_))
                && (ends_in_true(&joined.left) || ends_in_true(&joined.right))
        }
        Expr::Closure(closure) => gives_true(&closure.body),
        Expr::Block(inner) => block_ends_in_true(&inner.block),
        Expr::Unsafe(inner) => block_ends_in_true(&inner.block),
        Expr::If(branch) => {
            block_ends_in_true(&branch.then_branch)
                || matches!(&branch.else_branch, Some((_, otherwise)) if ends_in_true(otherwise))
        }
        Expr::Match(choice) => choice.arms.iter().any(|arm| ends_in_true(&arm.body)),
        _ => false,
    }
}

fn block_ends_in_true(block: &Block) -> bool {
    matches!(block.stmts.last(), Some(Stmt::Expr(last, None)) if ends_in_true(last))
}

/// Whether a `return` or `break` outside closures and items gives `true`.
#[derive(Default)]
struct Returns {
    found: bool,
}

impl<'ast> Visit<'ast> for Returns {
    fn visit_expr_return(&mut self, returned: &'ast ExprReturn) {
        self.found |= returned.expr.as_deref().is_some_and(ends_in_true);
    }

    fn visit_expr_break(&mut self, broken: &'ast ExprBreak) {
        self.found |= broken.expr.as_deref().is_some_and(ends_in_true);
    }

    fn visit_expr_closure(&mut self, _: &'ast ExprClosure) {}

    fn visit_item(&mut self, _: &'ast Item) {}
}
