//! Apply engine-selected operations within one shared per-response budget.
mod jsonprune;
mod replace;

use adblock::filters::response::ResponseAction;
use std::sync::Arc;

pub(crate) const MAX_INPUT: usize = 1024 * 1024;
const MAX_OUTPUT: usize = 2 * MAX_INPUT;
const MAX_ACTIONS: usize = 16;

struct Budget {
    bytes: usize,
    matches: usize,
}

impl Budget {
    fn charge(&mut self, bytes: usize) -> Result<(), &'static str> {
        self.bytes = self.bytes.checked_sub(bytes).ok_or("response work limit")?;
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct Candidates {
    actions: Vec<Arc<ResponseAction>>,
    json: bool,
}

impl Candidates {
    pub(crate) fn new(actions: Vec<Arc<ResponseAction>>) -> Self {
        Self {
            actions,
            json: false,
        }
    }

    pub(crate) fn select_media(&mut self, json: bool) -> bool {
        self.json = json;
        if !json {
            self.actions
                .retain(|action| matches!(**action, ResponseAction::Replace(_)));
        }
        !self.actions.is_empty() && self.actions.len() <= MAX_ACTIONS
    }

    pub(crate) fn apply(&self, original: &[u8]) -> Result<Option<String>, &'static str> {
        if original.len() > MAX_INPUT || self.actions.len() > MAX_ACTIONS {
            return Err("response limit");
        }
        if original.is_empty() {
            return Ok(None);
        }
        let input = std::str::from_utf8(original).map_err(|_| "non-UTF-8 response")?;
        if input.contains('\0') {
            return Err("binary response");
        }
        let mut budget = Budget {
            bytes: 64 * MAX_INPUT,
            matches: 4096,
        };
        let mut output: Option<String> = None;
        // JSON pruning checks its own input. A text substitution on a JSON
        // response must also start and end with a valid document.
        if self.json
            && self
                .actions
                .iter()
                .any(|a| matches!(**a, ResponseAction::Replace(_)))
        {
            jsonprune::document(input, &mut budget)?;
        }
        for action in &self.actions {
            let current = output.as_deref().unwrap_or(input);
            let next = match &**action {
                ResponseAction::Replace(rule) => replace::apply(rule, current, &mut budget)?,
                ResponseAction::JsonPrune(rule) => jsonprune::apply(rule, current, &mut budget)?,
            };
            if let Some(next) = next {
                if next.len() > MAX_OUTPUT {
                    return Err("response output limit");
                }
                if self.json && matches!(**action, ResponseAction::Replace(_)) {
                    jsonprune::document(&next, &mut budget)?;
                }
                output = Some(next);
            }
        }
        Ok(output.filter(|value| value != input))
    }
}

#[cfg(test)]
mod tests;
