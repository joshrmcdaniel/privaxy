use super::{Budget, MAX_OUTPUT};
use adblock::filters::response::{ReplaceRule, ReplacementPart};

pub(super) fn apply(
    rule: &ReplaceRule,
    input: &str,
    budget: &mut Budget,
) -> Result<Option<String>, &'static str> {
    let mut output = String::new();
    let mut last = 0;
    let mut matches = rule.regex.captures_iter(input);
    // An iterator can search the entire remaining suffix on *each*
    // advance, even for a short match. Charge that worst case up front.
    loop {
        budget.charge(input.len() - last)?;
        let Some(captures) = matches.next() else {
            break;
        };
        budget.matches = budget
            .matches
            .checked_sub(1)
            .ok_or("too many replacements")?;
        let matched = captures.get(0).unwrap();
        append(&mut output, &input[last..matched.start()])?;
        for part in &rule.replacement {
            let value = match part {
                ReplacementPart::Text(text) => text.as_str(),
                ReplacementPart::Capture(i) => captures.get(*i).map_or("", |m| m.as_str()),
            };
            append(&mut output, value)?;
        }
        last = matched.end();
        if !rule.global {
            break;
        }
    }
    if last == 0 && output.is_empty() {
        return Ok(None);
    }
    append(&mut output, &input[last..])?;
    Ok(Some(output))
}

// In particular, never allocate the full expansion of repeated captures.
fn append(output: &mut String, value: &str) -> Result<(), &'static str> {
    if value.len() > MAX_OUTPUT - output.len() {
        return Err("response output limit");
    }
    output.push_str(value);
    Ok(())
}
