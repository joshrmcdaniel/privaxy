use super::Budget;
use adblock::filters::response::{JsonPrune, Step};
use serde_json::value::RawValue;

const BAD_JSON: &str = "invalid JSON";

pub(super) fn document<'a>(
    input: &'a str,
    budget: &mut Budget,
) -> Result<&'a RawValue, &'static str> {
    budget.charge(input.len())?;
    serde_json::from_str(input).map_err(|_| BAD_JSON)
}

pub(super) fn apply(
    rule: &JsonPrune,
    input: &str,
    budget: &mut Budget,
) -> Result<Option<String>, &'static str> {
    let root = document(input, budget)?;
    let mut output = String::with_capacity(input.len());
    let changed = visit(rule, root, &rule.steps, 0, budget, &mut output)?;
    Ok(changed.then_some(output))
}

// Borrow the exact JSON for values, including large numbers and duplicate
// keys. Only re-emit containers on the search path. Removing children and
// omitting whitespace cannot grow the document.
fn visit(
    rule: &JsonPrune,
    value: &RawValue,
    path: &[Step],
    depth: usize,
    budget: &mut Budget,
    output: &mut String,
) -> Result<bool, &'static str> {
    if depth > 64 {
        return Err("JSON traversal depth limit");
    }
    let text = value.get();
    let mut changed = false;
    let mut first = true;
    let mut separator = |output: &mut String| {
        if !first {
            output.push(',');
        }
        first = false;
    };
    match text.as_bytes()[0] {
        b'{' => {
            budget.charge(text.len())?;
            let mut de = serde_json::Deserializer::from_str(text);
            let entries: Vec<(String, &RawValue)> =
                tuple_vec_map::deserialize(&mut de).map_err(|_| BAD_JSON)?;
            output.push('{');
            for (name, child) in entries {
                let hit = matches!(&path[0], Step::Key(k) if *k == name);
                if hit && path.len() == 1 {
                    changed = true;
                    continue;
                }
                separator(output);
                output.push_str(&serde_json::to_string(&name).map_err(|_| BAD_JSON)?);
                output.push(':');
                if rule.recursive || hit {
                    let next = if rule.recursive { path } else { &path[1..] };
                    changed |= visit(rule, child, next, depth + 1, budget, output)?;
                } else {
                    output.push_str(child.get());
                }
            }
            output.push('}');
        }
        b'[' => {
            budget.charge(text.len())?;
            let children: Vec<&RawValue> = serde_json::from_str(text).map_err(|_| BAD_JSON)?;
            output.push('[');
            for (index, child) in children.into_iter().enumerate() {
                let hit = matches!(path[0], Step::Index(i) if i == index);
                if hit && path.len() == 1 {
                    changed = true;
                    continue;
                }
                separator(output);
                if rule.recursive || hit {
                    let next = if rule.recursive { path } else { &path[1..] };
                    changed |= visit(rule, child, next, depth + 1, budget, output)?;
                } else {
                    output.push_str(child.get());
                }
            }
            output.push(']');
        }
        _ => output.push_str(text),
    }
    Ok(changed)
}
