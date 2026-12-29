//! Compiled response modifiers. The embedding proxy handles MIME types, HTTP
//! decoding, execution limits and delivery. No response bytes enter the engine.
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;

use super::fb_network_builder::NetworkFilterListId;
use super::flat::fb;
use super::network::{NetworkFilterError, NetworkFilterMask};
use crate::resources::PermissionMask;

/// Required permissions for each operation. An empty mask permits any source.
/// An exception can only remove an operation and does not require permission.
#[derive(Debug, Default, Clone, Copy, Deserialize)]
pub struct ResponsePermissions {
    pub replace: PermissionMask,
    pub jsonprune: PermissionMask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResponseKind {
    Replace,
    JsonPrune,
}

impl ResponseKind {
    pub(crate) const ALL: [Self; 2] = [Self::Replace, Self::JsonPrune];

    pub(crate) fn list(self) -> NetworkFilterListId {
        match self {
            Self::Replace => NetworkFilterListId::Replace,
            Self::JsonPrune => NetworkFilterListId::JsonPrune,
        }
    }

    pub(crate) fn required(self, permissions: ResponsePermissions) -> PermissionMask {
        match self {
            Self::Replace => permissions.replace,
            Self::JsonPrune => permissions.jsonprune,
        }
    }

    pub(crate) fn compile(
        self,
        input: &mut &str,
    ) -> Result<Arc<ResponseAction>, NetworkFilterError> {
        let action = match self {
            Self::Replace => ReplaceRule::parse(input).map(ResponseAction::Replace),
            Self::JsonPrune => JsonPrune::parse(input).map(ResponseAction::JsonPrune),
        };
        action.map(Arc::new).map_err(NetworkFilterError::Response)
    }
}

/// Limit each kind separately. Losing a single exception could widen a rule.
pub const MAX_RESPONSE_RULES: usize = 256;

#[derive(Default)]
pub(crate) struct ResponseIndex {
    pub actions: HashMap<String, Arc<ResponseAction>>,
    pub overflow: bool,
}

impl ResponseIndex {
    /// The flatbuffer stores raw modifier values. Recompile them once when
    /// restoring an engine, just as for a normal filter list load.
    pub(crate) fn restore(kind: ResponseKind, list: fb::NetworkFilterList<'_>) -> Self {
        let mut index = Self::default();
        for filter in list
            .filter_map_values()
            .iter()
            .chain(list.opt_domains_map_values())
            .chain(list.opt_to_domains_map_values())
        {
            if filter.mask() & NetworkFilterMask::IS_EXCEPTION.bits() != 0 {
                continue;
            }
            if let Some(value) = filter.modifier_option()
                && !index.actions.contains_key(value)
            {
                let mut input = value;
                if let Ok(action) = kind.compile(&mut input)
                    && input.is_empty()
                {
                    index.actions.insert(value.to_owned(), action);
                }
            }
        }
        index
    }
}

/// A validated, precompiled action ready for an embedding application.
#[derive(Debug)]
pub enum ResponseAction {
    Replace(ReplaceRule),
    JsonPrune(JsonPrune),
}

#[derive(Debug)]
pub struct ReplaceRule {
    pub regex: Regex,
    pub replacement: Vec<ReplacementPart>,
    pub global: bool,
}

#[derive(Debug)]
pub enum ReplacementPart {
    Text(String),
    Capture(usize),
}

// Consume exactly one slash-delimited field. Escapes for the filter syntax
// are resolved before interpreting regex metacharacters or substitutions.
fn field(input: &mut &str, pattern: bool) -> Result<String, &'static str> {
    let mut chars = input.chars();
    let mut result = String::new();
    while let Some(ch) = chars.next() {
        match ch {
            '/' => {
                *input = chars.as_str();
                return Ok(result);
            }
            '\\' => match chars.next().ok_or("dangling $replace escape")? {
                c @ ('/' | ',' | '$') => result.push(c),
                c if pattern => {
                    result.push('\\');
                    result.push(c);
                }
                '\\' => result.push('\\'),
                'n' => result.push('\n'),
                'r' => result.push('\r'),
                't' => result.push('\t'),
                _ => return Err("unsupported $replace substitution escape"),
            },
            c => result.push(c),
        }
    }
    Err("missing $replace slash delimiter")
}

fn template(value: &str, captures: usize) -> Result<Vec<ReplacementPart>, &'static str> {
    let mut chars = value.chars().peekable();
    let mut parts = Vec::new();
    let mut text = String::new();
    while let Some(ch) = chars.next() {
        if ch != '$' {
            text.push(ch);
            continue;
        }
        let index = match chars.next() {
            Some('$') => {
                text.push('$');
                continue;
            }
            Some('&') => 0,
            Some(c @ '0'..='9') => {
                let mut index = (c as u8 - b'0') as usize;
                while let Some(c) = chars.next_if(char::is_ascii_digit) {
                    index = index * 10 + (c as u8 - b'0') as usize;
                    if index > 99 {
                        return Err("$replace capture number exceeds 99");
                    }
                }
                index
            }
            _ => return Err("unsupported $replace substitution"),
        };
        if index >= captures {
            return Err("unknown $replace capture");
        }
        if !text.is_empty() {
            parts.push(ReplacementPart::Text(std::mem::take(&mut text)));
        }
        parts.push(ReplacementPart::Capture(index));
    }
    if !text.is_empty() {
        parts.push(ReplacementPart::Text(text));
    }
    Ok(parts)
}

impl ReplaceRule {
    fn parse(input: &mut &str) -> Result<Self, &'static str> {
        *input = input
            .strip_prefix('/')
            .ok_or("expected $replace=/pattern/text/flags")?;
        let pattern = field(input, true)?;
        if pattern.is_empty() || pattern.len() > 1024 {
            return Err("$replace pattern must be 1–1024 bytes");
        }
        let replacement = field(input, false)?;
        let (flags, rest) = input.split_at(input.find(',').unwrap_or(input.len()));
        *input = rest;
        for (i, flag) in flags.char_indices() {
            if !"gims".contains(flag) || flags[..i].contains(flag) {
                return Err("unsupported or duplicate $replace flag");
            }
        }
        let regex = RegexBuilder::new(&pattern)
            .case_insensitive(flags.contains('i'))
            .multi_line(flags.contains('m'))
            .dot_matches_new_line(flags.contains('s'))
            .nest_limit(64)
            .size_limit(128 * 1024)
            .dfa_size_limit(128 * 1024)
            .build()
            .map_err(|_| "invalid or oversized $replace regex")?;
        Ok(Self {
            replacement: template(&replacement, regex.captures_len())?,
            regex,
            global: flags.contains('g'),
        })
    }
}

#[derive(Debug)]
pub struct JsonPrune {
    pub recursive: bool,
    pub steps: Vec<Step>,
}

#[derive(Debug)]
pub enum Step {
    Key(String),
    Index(usize),
}

const INVALID: &str = "unsupported $jsonprune path";

fn key(name: &str) -> Result<Step, &'static str> {
    if !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(INVALID);
    }
    Ok(Step::Key(name.into()))
}

impl JsonPrune {
    fn parse(input: &mut &str) -> Result<Self, &'static str> {
        let mut path = input
            .strip_prefix(r"\$")
            .or_else(|| input.strip_prefix('$'))
            .ok_or(INVALID)?;
        let recursive = path.starts_with("..");
        if recursive {
            path = &path[if path.starts_with("..[") { 2 } else { 1 }..];
        }
        let mut steps = Vec::new();
        // An option separator is only legal between complete steps. In
        // particular a comma in brackets belongs to an unsupported union.
        while !path.is_empty() && !path.starts_with(',') {
            if steps.len() == 32 || (recursive && !steps.is_empty()) {
                return Err(INVALID);
            }
            if let Some(rest) = path.strip_prefix('.') {
                let (name, tail) = rest.split_at(rest.find(['.', '[', ',']).unwrap_or(rest.len()));
                steps.push(key(name)?);
                path = tail;
            } else if let Some(rest) = path.strip_prefix('[') {
                let (name, tail) = rest.split_once(']').ok_or(INVALID)?;
                let step = if name.starts_with(|c: char| c.is_ascii_digit()) {
                    if recursive || (name.len() > 1 && name.starts_with('0')) {
                        return Err(INVALID);
                    }
                    Step::Index(name.parse().map_err(|_| INVALID)?)
                } else {
                    key(name)?
                };
                steps.push(step);
                path = tail;
            } else {
                return Err(INVALID);
            }
        }
        if steps.is_empty() {
            return Err(INVALID);
        }
        *input = path;
        Ok(Self { recursive, steps })
    }
}
