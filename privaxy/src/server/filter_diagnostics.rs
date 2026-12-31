//! Aggregate parser failures without retaining any rejected rule text.
use crate::filter_list::{for_each_active_line, parse_options};
use adblock::filters::{cosmetic::CosmeticFilterError, network::NetworkFilterError as Network};
use adblock::lists::{FilterParseError as ParseError, FilterParser, FilterRejection, ParsedLine};
use serde::Serialize;
use std::cmp::Reverse;
use std::collections::BTreeMap;

const LOG_REASONS: usize = 6;
const SAMPLE_LINES: usize = 3;

/// Never debug-format an error. Regex errors can carry the entire input.
pub(crate) fn reason(failure: &FilterRejection<'_>) -> String {
    match &failure.error {
        ParseError::Network(Network::RegexParsingError(_)) => {
            "network filter error: invalid regular expression".into()
        }
        // The legacy parser uses "unrecognised option" for invalid methods too.
        ParseError::Network(Network::UnrecognisedOption) if failure.option == Some("method") => {
            "network filter error: missing or unsupported method".into()
        }
        ParseError::Network(Network::UnrecognisedOption)
            if failure
                .option
                .is_some_and(|s| s.trim_start_matches('~') == "method") =>
        {
            "network filter error: negated method".into()
        }
        // All remaining Display messages in the pinned parser are static.
        error => error.to_string(),
    }
}

pub(crate) fn summarize(counts: BTreeMap<String, usize>) -> String {
    let mut ranked: Vec<_> = counts.into_iter().collect();
    ranked.sort_by_key(|(_, count)| Reverse(*count));
    let other: usize = ranked.iter().skip(LOG_REASONS).map(|(_, n)| n).sum();
    let mut parts: Vec<_> = ranked
        .into_iter()
        .take(LOG_REASONS)
        .map(|(reason, count)| format!("{count} {reason}"))
        .collect();
    if other != 0 {
        parts.push(format!("{other} other"));
    }
    parts.join("; ")
}

// Even a short, alphabetic unknown option can be a credential. Publish only
// fixed syntax names, including common extensions outside our parser's grammar.
fn public_option(name: &str) -> &'static str {
    const OPTIONS: &[&str] = &[
        "1p",
        "3p",
        "all",
        "app",
        "badfilter",
        "beacon",
        "cname",
        "cookie",
        "csp",
        "css",
        "denyallow",
        "doc",
        "document",
        "domain",
        "ehide",
        "elemhide",
        "empty",
        "first-party",
        "font",
        "frame",
        "from",
        "generichide",
        "ghide",
        "header",
        "image",
        "important",
        "inline-font",
        "inline-script",
        "ipaddress",
        "jsonprune",
        "match-case",
        "media",
        "method",
        "object",
        "object-subrequest",
        "other",
        "permissions",
        "ping",
        "popunder",
        "popup",
        "reason",
        "redirect",
        "redirect-rule",
        "removeparam",
        "replace",
        "requestheader",
        "responseheader",
        "rewrite",
        "script",
        "shide",
        "specifichide",
        "strict1p",
        "strict3p",
        "stylesheet",
        "subdocument",
        "third-party",
        "to",
        "top",
        "uritransform",
        "urlskip",
        "urltransform",
        "websocket",
        "xhr",
        "xmlhttprequest",
    ];
    let name = name.trim_start_matches('~');
    OPTIONS
        .iter()
        .copied()
        .find(|&public| public == name)
        .unwrap_or("redacted")
}

fn category(error: &ParseError, option: Option<&str>) -> &'static str {
    use Network::*;
    let ParseError::Network(error) = error else {
        return if matches!(error, ParseError::Cosmetic(_)) {
            "cosmetic"
        } else {
            "unsupported"
        };
    };
    match error {
        UnrecognisedOption if option == Some("method") => "invalid_value",
        UnrecognisedOption if option.is_some_and(|s| s.trim_start_matches('~') == "method") => {
            "unsupported_combination"
        }
        UnrecognisedOption => "unknown_option",
        Response("$replace requires a trusted source" | "$jsonprune requires a trusted source") => {
            "permission"
        }
        UnsupportedRemoveparam | RemoveparamRegexLimit | NoSupportedDomains => "unsupported_value",
        EmptyRemoveparam | InvalidRemoveparamRegex | EmptyRedirection | RedirectionUrlInvalid => {
            "invalid_value"
        }
        NegatedBadFilter
        | NegatedImportant
        | NegatedOptionMatchCase
        | NegatedExplicitCancel
        | NegatedRedirection
        | NegatedGenericHide
        | NegatedDocument
        | NegatedAll
        | NegatedRemoveparam
        | GenericHideWithoutException
        | MethodWithGenerichide
        | UnsupportedRemoveparamScope
        | UnindexableRemoveparamDestination
        | MultipleModifierOptions
        | CspWithContentType
        | MatchCaseWithoutFullRegex
        | Response(
            "negated response modifier"
            | "unsupported or duplicate response option"
            | "unsupported response option"
            | "mixed positive and negative response types"
            | "unsupported response URL pattern",
        ) => "unsupported_combination",
        Response("unsupported response domain" | "unsupported response method") => {
            "unsupported_value"
        }
        Response(_) if option.is_some() => "invalid_value",
        _ => "syntax",
    }
}

#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Issue {
    pub category: &'static str,
    pub option: Option<&'static str>,
    pub exception: bool,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub example: Option<&'static str>,
}

impl Issue {
    fn new(line: &str, failure: FilterRejection<'_>) -> Self {
        let FilterRejection { ref error, option } = failure;
        let exception = match error {
            ParseError::Cosmetic(_) => line
                .split_once('#')
                .is_some_and(|(_, tail)| tail.starts_with('@')),
            _ => line.starts_with("@@"),
        };
        // Only provide synthetic examples with the same first failure.
        let example = match (
            error,
            option.map(|name| name.trim_start_matches('~')),
            exception,
        ) {
            (ParseError::Network(Network::InvalidRemoveparamRegex), _, false) => {
                Some("||example.test^$removeparam=/key/g")
            }
            (ParseError::Network(Network::UnsupportedRemoveparam), _, false) => {
                Some("||example.test^$removeparam=~key")
            }
            (ParseError::Network(Network::EmptyRemoveparam), _, false) => {
                Some("||example.test^$removeparam=")
            }
            (ParseError::Network(Network::EmptyRedirection), Some("redirect-rule"), true) => {
                Some("@@||example.test^$redirect-rule")
            }
            (ParseError::Network(Network::UnrecognisedOption), Some("denyallow"), false) => {
                Some("||example.test^$denyallow=asset.test")
            }
            (ParseError::Network(Network::UnrecognisedOption), Some("urlskip"), false) => {
                Some("||example.test^$urlskip=?target")
            }
            (
                ParseError::Network(Network::Response("$replace requires a trusted source")),
                _,
                _,
            ) => Some("||example.test^$replace=/old/new/"),
            (ParseError::Cosmetic(CosmeticFilterError::HtmlFilteringUnsupported), _, false) => {
                Some("example.test##^script:has-text(ad)")
            }
            _ => None,
        };
        Self {
            category: category(error, option),
            option: option.map(public_option),
            exception,
            reason: reason(&failure),
            example,
        }
    }
}

#[derive(Serialize)]
pub struct Group {
    #[serde(flatten)]
    pub issue: Issue,
    pub count: usize,
    pub lines: Vec<usize>,
}

#[derive(Default, Serialize)]
pub struct Report {
    pub trusted: bool,
    pub unknown_conditions: usize,
    pub network: usize,
    pub cosmetic: usize,
    pub ignored: usize,
    pub rejected: usize,
    pub groups: Vec<Group>,
}

/// Analyze one expanded list offline. A parse success does not imply a rule
/// survives engine limits or matches a particular request.
pub fn diagnose(contents: &str, trusted: bool) -> Result<Report, String> {
    let options = parse_options(trusted);
    let mut report = Report {
        trusted,
        ..Default::default()
    };
    let mut counts = BTreeMap::<Issue, (usize, Vec<usize>)>::new();
    let mut parser = FilterParser::default();
    if contents.contains("badfilter") && contents.contains("removeparam=/") {
        for_each_active_line(contents, |_, line| {
            parser.note_disabled_query(line, options)
        })?;
    }
    let directives = for_each_active_line(contents, |number, line| {
        match parser.parse(line, false, options) {
            Ok(ParsedLine::Network(_)) => report.network += 1,
            Ok(ParsedLine::Cosmetic(_)) => report.cosmetic += 1,
            Err(FilterRejection {
                error: ParseError::Comment | ParseError::Empty,
                ..
            }) => report.ignored += 1,
            Err(failure) => {
                report.rejected += 1;
                let (count, lines) = counts.entry(Issue::new(line, failure)).or_default();
                *count += 1;
                if lines.len() < SAMPLE_LINES {
                    lines.push(number);
                }
            }
        }
    })?;
    report.unknown_conditions = directives.unknown_conditions;
    report.groups = counts
        .into_iter()
        .map(|(issue, (count, lines))| Group {
            issue,
            count,
            lines,
        })
        .collect();
    report.groups.sort_by_key(|group| Reverse(group.count));
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_only_active_lines_with_original_locations_and_bounded_samples() {
        let lines = [
            "\u{feff}!#if false",
            "*$denyallow=skip.test",
            "!#else",
            "! active",
            "",
            "*$urlskip=1",
            "!#endif",
            "!#if unknown",
            "*$urlskip=2",
            "!#else",
            "*$urlskip=3",
            "!#endif",
            "*$urlskip=4",
            "@@*$urlskip=5",
            "#@#.sponsor",
            "||allowed.test^",
        ];
        let report = diagnose(&lines.join("\r\n"), false).unwrap();
        assert_eq!(report.unknown_conditions, 1);
        assert_eq!((report.network, report.ignored, report.rejected), (1, 2, 6));
        assert_eq!(report.groups.len(), 3);
        let actions = &report.groups[0];
        assert_eq!(actions.count, 4);
        assert_eq!(actions.lines, [6, 9, 11]);
        assert_eq!(actions.issue.option, Some("urlskip"));
        assert!(!actions.issue.exception);
        assert!(report.groups[1..].iter().all(|g| g.issue.exception));
    }

    #[test]
    fn classifies_only_the_first_failure_until_it_is_fixed() {
        for (line, option, category) in [
            ("*$urlskip=1,removeparam", "urlskip", "unknown_option"),
            ("*$removeparam=", "removeparam", "invalid_value"),
            ("*$removeparam=~key", "removeparam", "unsupported_value"),
            ("||^$removeparam", "removeparam", "unsupported_combination"),
            (
                "@@||login.test:65536/callback?$removeparam",
                "removeparam",
                "unsupported_combination",
            ),
            (
                "||[::1]:*/$removeparam",
                "removeparam",
                "unsupported_combination",
            ),
            (
                "||*.$removeparam=track",
                "removeparam",
                "unsupported_combination",
            ),
            (
                "@@||\u{200b}$removeparam",
                "removeparam",
                "unsupported_combination",
            ),
            (
                "@@*$~removeparam=key",
                "removeparam",
                "unsupported_combination",
            ),
            ("*$method=put", "method", "invalid_value"),
            ("*$~method=get", "method", "unsupported_combination"),
            ("*$replace=/old/new/", "replace", "permission"),
            ("*$from=/unsupported/", "from", "unsupported_value"),
            ("*$csp,script", "csp", "unsupported_combination"),
        ] {
            let report = diagnose(line, false).unwrap();
            assert_eq!(report.rejected, 1, "{line}");
            let issue = &report.groups[0].issue;
            assert_eq!(issue.option, Some(option));
            assert_eq!(issue.category, category);
        }
    }

    #[test]
    fn synthetic_examples_reproduce_the_reported_failure() {
        let input = [
            "*$removeparam=/key/g",
            "*$removeparam=~key",
            "*$removeparam=",
            "@@*$redirect-rule",
            "*$denyallow=asset.test",
            "*$urlskip=1",
            "*$replace=/a/b/",
            "site.test##^script",
        ];
        let report = diagnose(&input.join("\n"), false).unwrap();
        assert_eq!(report.groups.len(), input.len());
        for group in report.groups {
            let example = group.issue.example.unwrap();
            let replay = diagnose(example, false).unwrap();
            assert_eq!(replay.rejected, 1);
            assert!(replay.groups[0].issue == group.issue, "{example}");
        }
    }

    #[test]
    fn unusable_destinations_are_reported_before_selector_reservation() {
        let mut rules = String::new();
        for n in 0..128 {
            rules.push_str(&format!("*$removeparam=/^p{n}=/,to=com\n"));
        }
        rules.push_str("*$removeparam=/^code=/");
        let report = diagnose(&rules, false).unwrap();
        assert_eq!((report.rejected, report.network), (128, 1));
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].issue.option, Some("to"));
        assert_eq!(report.groups[0].lines, [1, 2, 3]);
    }

    #[test]
    fn offline_and_runtime_distinguish_invalid_selectors_from_capacity() {
        use adblock::{Engine, FilterSet};

        for count in [127usize, 128, 129] {
            for position in [0, count] {
                let mut rules = (0..count)
                    .map(|n| format!("*$removeparam=/^key{n}=/"))
                    .collect::<Vec<_>>();
                rules.insert(position, "*$removeparam=/a**/".into());
                let contents = rules.join("\n");
                let report = diagnose(&contents, false).unwrap();
                assert_eq!(report.network, count.min(128));
                assert_eq!(report.rejected, 1 + count.saturating_sub(128));
                let invalid = report
                    .groups
                    .iter()
                    .find(|g| g.issue.category == "invalid_value")
                    .unwrap();
                assert_eq!(invalid.lines, [position + 1]);
                assert_eq!(invalid.issue.option, Some("removeparam"));

                let mut set = FilterSet::new(true);
                set.add_filter_list(contents, parse_options(false));
                let mut runtime = BTreeMap::new();
                let engine = Engine::new_with_filter_set_reporting(set, |_, failure| {
                    *runtime.entry(reason(failure)).or_insert(0) += 1;
                });
                let offline = report
                    .groups
                    .into_iter()
                    .map(|g| (g.issue.reason, g.count))
                    .collect();
                assert_eq!(runtime, offline, "{count} valid, invalid at {position}");
                assert_eq!(
                    engine.get_debug_info().source_info[0].network_filter_count as usize,
                    report.network
                );
            }
        }
    }

    #[test]
    fn query_budget_counts_only_live_actions_in_active_branches() {
        let mut rules = String::new();
        for n in 0..128 {
            rules.push_str(&format!("*$removeparam=/^key{n}=/\n"));
        }
        rules.push_str("@@*$removeparam=/^exception=/\n*$removeparam=/^live=/\n");
        rules.push_str("!#if false\n*$removeparam=/^key0=/,badfilter\n!#endif\n");
        let report = diagnose(&rules, false).unwrap();
        assert_eq!(report.rejected, 1);
        assert_eq!(report.groups[0].issue.option, Some("removeparam"));
        assert_eq!(report.groups[0].lines, [130]);
        rules.push_str("*$removeparam=/^key0=/,badfilter\n");
        let report = diagnose(&rules, false).unwrap();
        assert_eq!((report.rejected, report.network), (0, 131));
    }

    #[test]
    fn malformed_lists_produce_no_partial_report_or_include_path() {
        let failure = diagnose("*$urlskip=1\n!#include private.txt", false)
            .err()
            .unwrap();
        assert!(failure.starts_with("line 2: unresolved"));
        assert!(!failure.contains("private"));
        assert!(diagnose("||ads.test^\n!#if false", true).is_err());
    }

    #[test]
    fn warning_keeps_the_six_most_common_reasons_and_accounts_for_the_rest() {
        let counts = (1..=8).map(|i| (format!("error{i}"), i)).collect();
        assert_eq!(
            summarize(counts),
            "8 error8; 7 error7; 6 error6; 5 error5; 4 error4; 3 error3; 3 other"
        );
    }
}
