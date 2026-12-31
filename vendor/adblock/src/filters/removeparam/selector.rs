//! A small shared filter-list regex grammar. Validate the syntax tree before
//! simplification, since Rust accepts e.g. a second star on an existing star.
use super::NetworkFilterError::{self, InvalidRemoveparamRegex as Invalid};
use regex_automata::dfa::{Automaton, StartKind, dense};
use regex_automata::{Input, nfa::thompson, util::syntax};
use regex_syntax::ast::{
    self, Ast, ClassSet, ClassSetItem, LiteralKind, RepetitionKind, RepetitionRange,
};

pub(super) struct Selector(dense::DFA<Vec<u32>>);

fn literal(lit: &ast::Literal) -> bool {
    match lit.kind {
        LiteralKind::Verbatim => !matches!(lit.c, ']' | '}'),
        LiteralKind::Meta | LiteralKind::Superfluous => true,
        LiteralKind::Special(ref kind) => !matches!(kind, ast::SpecialLiteralKind::Bell),
        _ => false,
    }
}

fn class(item: &ClassSetItem) -> bool {
    match item {
        ClassSetItem::Literal(lit) => literal(lit),
        ClassSetItem::Range(range) => literal(&range.start) && literal(&range.end),
        ClassSetItem::Perl(_) => true,
        ClassSetItem::Union(items) => items.items.iter().all(class),
        _ => false,
    }
}

// Count expanded atoms independently of the target pointer width. Reject
// nested repetitions, empty alternatives, inline flags and set operations.
fn cost(ast: &Ast, repeated: bool, pattern: &str) -> Result<usize, NetworkFilterError> {
    use ast::AssertionKind::*;
    let total = |parts: &[Ast]| {
        parts
            .iter()
            .try_fold(0, |n, part| Ok(n + cost(part, repeated, pattern)?))
    };
    let count = match ast {
        Ast::Literal(lit) if literal(lit) => 1,
        Ast::Dot(_) | Ast::ClassPerl(_) => 1,
        Ast::ClassBracketed(c) if matches!(&c.kind, ClassSet::Item(item) if class(item)) => 1,
        Ast::Assertion(a)
            if matches!(a.kind, StartLine | EndLine | WordBoundary | NotWordBoundary) =>
        {
            0
        }
        Ast::Concat(c) => total(&c.asts)?,
        Ast::Alternation(a) => total(&a.asts)?,
        Ast::Group(g) => {
            match &g.kind {
                ast::GroupKind::CaptureIndex(_) => {}
                ast::GroupKind::NonCapturing(flags) if flags.items.is_empty() => {}
                _ => return Err(Invalid),
            }
            cost(&g.ast, repeated, pattern)?
        }
        Ast::Repetition(r) if !repeated => {
            // Rust accepts whitespace in a count that JavaScript would
            // treat as literal text.
            if pattern[r.op.span.start.offset..r.op.span.end.offset].contains(char::is_whitespace) {
                return Err(Invalid);
            }
            let copies = match r.op.kind {
                RepetitionKind::Range(
                    RepetitionRange::Exactly(n)
                    | RepetitionRange::AtLeast(n)
                    | RepetitionRange::Bounded(_, n),
                ) => n,
                _ => 1,
            };
            let atoms = cost(&r.ast, true, pattern)?;
            if atoms == 0 || !(1..=32).contains(&copies) {
                return Err(Invalid);
            }
            atoms * copies as usize
        }
        _ => return Err(Invalid),
    };
    if count > 256 {
        return Err(Invalid);
    }
    Ok(count)
}

impl Selector {
    pub(super) fn compile(selector: &str) -> Result<Self, NetworkFilterError> {
        #[cfg(test)]
        super::super::removeparam_tests::SELECTOR_COMPILES.with(|n| n.set(n.get() + 1));
        let ignore_case = selector.ends_with('i');
        let source = selector
            .strip_prefix('/')
            .and_then(|s| s.strip_suffix(if ignore_case { "/i" } else { "/" }))
            .ok_or(Invalid)?;
        if source.is_empty() || !source.is_ascii() || source.len() > super::MAX_PATTERN_BYTES {
            return Err(Invalid);
        }

        // Consume filter escapes exactly once, preserving regex escapes.
        let mut pattern = String::with_capacity(source.len());
        let mut chars = source.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => match chars.next().ok_or(Invalid)? {
                    c @ ('/' | ',') => pattern.push(c),
                    c => {
                        pattern.push('\\');
                        pattern.push(c);
                    }
                },
                '/' => return Err(Invalid),
                c => pattern.push(c),
            }
        }
        let ast = ast::parse::ParserBuilder::new()
            .nest_limit(32)
            .build()
            .parse(&pattern)
            .map_err(|_| Invalid)?;
        cost(&ast, false, &pattern)?;

        // Only one forward search is needed. A complete DFA has no lazy
        // recompilation, backtracking, or fallback to a slower engine.
        let dfa = dense::Builder::new()
            .configure(
                dense::Config::new()
                    .start_kind(StartKind::Unanchored)
                    .dfa_size_limit(Some(64 * 1024))
                    .determinize_size_limit(Some(256 * 1024)),
            )
            .thompson(thompson::Config::new().nfa_size_limit(Some(64 * 1024)))
            .syntax(
                syntax::Config::new()
                    .nest_limit(32)
                    .unicode(false)
                    .utf8(false)
                    .case_insensitive(ignore_case),
            )
            .build(&pattern)
            .map_err(|_| Invalid)?;
        let compiled = Self(dfa);
        if compiled.is_match("") {
            return Err(Invalid);
        }
        Ok(compiled)
    }

    pub(super) fn is_match(&self, pair: &str) -> bool {
        self.0
            .try_search_fwd(&Input::new(pair).earliest(true))
            .is_ok_and(|m| m.is_some())
    }
}
