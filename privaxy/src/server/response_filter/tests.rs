use super::*;
use crate::filter_list::{parse_options, RESPONSE_PERMISSIONS};
use adblock::filters::response::MAX_RESPONSE_RULES;
use adblock::lists::parse_filter;
use adblock::{request::Request, Engine, FilterSet};

fn rules(lines: &str) -> Engine {
    let mut set = FilterSet::new(true);
    set.add_filter_list(lines.to_owned(), parse_options(true));
    let engine = Engine::new_with_filter_set(set);
    assert!(
        engine.get_debug_info().source_info[0]
            .invalid_lines
            .is_empty(),
        "{lines}"
    );
    engine
}

fn matching(engine: &Engine, request: &Request) -> Candidates {
    assert!(!engine.check_network_request(request).should_block());
    Candidates::new(engine.get_response_actions(request, RESPONSE_PERMISSIONS))
}

fn validate(line: &str, trusted: bool) -> Result<(), String> {
    parse_filter(line, false, parse_options(trusted))
        .map(|_| ())
        .map_err(|err| err.to_string())
}

fn matched(lines: &str) -> Candidates {
    let req = Request::new(
        "https://example.test/api?x",
        "https://site.test",
        "xhr",
        "GET",
    )
    .unwrap();
    let candidates = matching(&rules(lines), &req);
    assert!(!candidates.actions.is_empty(), "{lines}");
    candidates
}

#[test]
fn invalid_rules_have_specific_private_diagnostics() {
    for (options, reason) in [
        ("replace", "value"),
        ("replace=abc", "pattern"),
        ("replace=json:$.x", "pattern"),
        ("replace=jsonl:$.x", "pattern"),
        ("replace=/a/b/,important", "option"),
        ("replace=/a/b/,script,~xhr", "mixed"),
        ("replace=/a/b/,ping", "option"),
        ("replace=/a/b/,websocket", "option"),
        ("replace=/a/b/,rewrite=noop.js", "option"),
        ("replace=/a/b/,~method=GET", "method"),
        ("replace=/a/b/,method=POST|NO", "method"),
        ("replace=/a/b/,domain=site.test,domain=other.test", "option"),
        ("jsonprune=$..key,replace=/a/b/", "multiple"),
        ("replace=/a/b", "delimiter"),
        ("replace=//b/", "pattern"),
        ("replace=/(?=a)/b/", "regex"),
        ("replace=/a/b/x", "flag"),
        ("replace=/a/b/gg", "flag"),
        ("replace=/a/$1/", "capture"),
        ("replace=/a/$name/", "substitution"),
        ("replace=/a/b/,jsonprune=$..a", "multiple"),
        ("xhr,replace=/a/b/,redirect=noop.js", "option"),
        ("jsonprune=$..key,badfilter", "option"),
        ("jsonprune=$..key,domain=site.test|/test/", "domain"),
        ("jsonprune=$..key,method=GET|PATCH", "method"),
        ("~replace=/a/b/", "modifier"),
        ("jsonprune=$", "path"),
        ("jsonprune=$...x", "path"),
        ("jsonprune=$..[0]", "path"),
        ("jsonprune=$.[key]", "path"),
        ("jsonprune=$..x.y", "path"),
        ("jsonprune=$.a[?(@.x)]", "path"),
        ("jsonprune=$..['quoted']", "path"),
        ("jsonprune=$..[x,y]", "path"),
        ("jsonprune=$..[x\\,y]", "path"),
        ("jsonprune=$.items[*]", "path"),
        ("jsonprune=$.items[-1]", "path"),
        ("jsonprune=$.items[01]", "path"),
        ("jsonprune=$.items[0]x", "path"),
        ("jsonprune=$.items[1:2]", "path"),
    ] {
        let line = format!("||private.test/private?token=secret${options}");
        let err = validate(&line, true).unwrap_err();
        assert!(err.contains(reason), "{line} -> {err}");
        assert!(!err.contains("secret"));
    }
    assert!(matches!(
        parse_filter(
            "example.com##+js(foo, $replace=a)",
            false,
            parse_options(false)
        ),
        Ok(adblock::lists::ParsedLine::Cosmetic(_))
    ));
    assert!(validate("||example.test/replace=$script", false).is_ok());
    assert!(validate("*$replace=/a/b/", false)
        .unwrap_err()
        .contains("trusted"));
    assert!(validate("@@*$replace", false).is_ok());
    assert!(validate("*$jsonprune=$..ads", false).is_ok());
    assert!(validate("/url.*/$replace=/x/y/", true).is_err());
    assert!(validate(&format!("*$replace=/{}/x/", "a".repeat(1025)), true).is_err());
    assert!(validate(&format!("*$jsonprune=$..{}", "a".repeat(4096)), false).is_err());
}

#[test]
fn replacement_escapes_flags_captures_and_order() {
    for (lines, input, expected) in [
        (
            r#"||example.test/api?$replace=/"adSlots"/"no_ads"/"#,
            r#""adSlots" "adSlots""#,
            r#""no_ads" "adSlots""#,
        ),
        (
            r"*$xhr,replace=/(a{1,2})\/(b)\,c/\$2,\/$1\,$$$&/ig,method=get",
            "a/B,c AA/b,C",
            "B,/a,$a/B,c b,/AA,$AA/b,C",
        ),
        (
            r"*$replace=/^(A)(B)?\$/[$1$2][$0]\\\n/gim",
            "a\nab",
            "[a][a]\\\n\n[ab][ab]\\\n",
        ),
        (r"*$replace=/a.b//s", "a\nbc", "c"),
        (
            "*$replace=/b/c/g\n*$replace=/a/b/g\n*$replace=/a/b/g",
            "aba",
            "ccc",
        ),
        ("*$replace=/a/aa/\n*$replace=/a/aa/", "a", "aa"),
        (
            "*$replace=/a/aa/\n||example.test^$replace=/a/aa/",
            "a",
            "aa",
        ),
        (r"*$replace=/old$/##$$/g", "old", "##$"),
        ("||example.test^$replace=/a/b/\n*$replace=/b/c/", "a", "c"),
        (
            "*$replace=/a/b/\n*$replace=/b/c/\n@@||example.test^$replace=/b/c/",
            "a",
            "b",
        ),
    ] {
        assert_eq!(
            matched(lines).apply(input.as_bytes()).unwrap().as_deref(),
            Some(expected),
            "{lines}"
        );
    }
}

#[test]
fn pruning_retains_duplicate_keys_numbers_and_array_order() {
    for (lines, input, expected) in [
        (
            "||example.test/api?$jsonprune=$..[adSlots]",
            r#"{"adSlots":[1],"data":{"adSlots":[2],"keep":true}}"#,
            r#"{"data":{"keep":true}}"#,
        ),
        (
            r"*$jsonprune=\$..ads",
            r#"[{"ads":0,"id":123456789012345678901,"id":2},[{"a\u0064s":true}]]"#,
            r#"[{"id":123456789012345678901,"id":2},[{}]]"#,
        ),
        (
            "*$jsonprune=$.items[1],xhr",
            r#"{"items":["a","b","c"]}"#,
            r#"{"items":["a","c"]}"#,
        ),
        (
            "*$jsonprune=$[0][ads]",
            r#"[{"ads":1},{"ads":2}]"#,
            r#"[{},{"ads":2}]"#,
        ),
        ("*$jsonprune=$[0]\n*$jsonprune=$[1]", "[0,1,2,3]", "[1,3]"),
    ] {
        assert_eq!(
            matched(lines).apply(input.as_bytes()).unwrap().as_deref(),
            Some(expected),
            "{lines}"
        );
    }
    let prune = matched("*$jsonprune=$..ads");
    assert_eq!(prune.apply(br#" { "keep": 1 } "#).unwrap(), None);
    assert!(prune.apply(br#"{"ads":true} junk"#).is_err());
    let deep = format!("{}0{}", "[".repeat(65), "]".repeat(65));
    assert!(prune.apply(deep.as_bytes()).is_err());
}

#[test]
fn selector_anchors_domain_party_type_and_method() {
    let filters = rules(
        "||example.test/api?$domain=SITE.test|~bad.SITE.test,3p,xhr,replace=/a/b/,method=GET|POST",
    );
    for (url, from, ty, method, expected) in [
        (
            "https://sub.example.test/api?q",
            "site.test",
            "xhr",
            "GET",
            true,
        ),
        (
            "https://example.test/api?q",
            "sub.site.test",
            "xhr",
            "POST",
            true,
        ),
        (
            "https://example.test/api?q",
            "bad.site.test",
            "xhr",
            "GET",
            false,
        ),
        (
            "https://example.test/api?q",
            "other.test",
            "xhr",
            "GET",
            false,
        ),
        (
            "https://example.test/api?q",
            "site.test",
            "script",
            "GET",
            false,
        ),
        (
            "https://example.test/api?q",
            "site.test",
            "xhr",
            "PUT",
            false,
        ),
        ("https://example.test/api", "site.test", "xhr", "GET", false),
        (
            "https://fakeexample.test/api?",
            "site.test",
            "xhr",
            "GET",
            false,
        ),
    ] {
        let req = Request::new(url, &format!("https://{from}/"), ty, method).unwrap();
        assert_eq!(
            matching(&filters, &req).select_media(false),
            expected,
            "{req:?}"
        );
    }
    let req = Request::new(
        "https://example.test/api",
        "https://example.test",
        "document",
        "GET",
    )
    .unwrap();
    assert!(matching(&rules("|https://example.test/api|$replace=/x/y/"), &req).select_media(false));
    assert!(!matching(&rules("|https://example.test/ap|$replace=/x/y/"), &req).select_media(false));
    assert!(!matching(&rules("||example.test^$xhr,replace=/x/y/"), &req).select_media(false));
    assert!(
        !matching(&rules("*$replace=/x/y/\n@@||example.test^$replace"), &req).select_media(false)
    );
}

#[test]
fn limits_abort_entire_pipeline() {
    let input = vec![b'x'; MAX_INPUT];
    assert!(matched("*$replace=/x/y/\n*$replace=/y.*/$&$&$&/")
        .apply(&input)
        .is_err());
    assert!(matched("*$replace=/x/y/g").apply(&[b'x'; 4097]).is_err());
    assert!(matched("*$replace=/x/y/g").apply(&input).is_err());
    assert!(matched("*$replace=/x/y/")
        .apply(&vec![b'x'; MAX_INPUT + 1])
        .is_err());
    let many = (0..=MAX_ACTIONS)
        .map(|i| format!("*$replace=/x/{i}/\n"))
        .collect::<String>();
    assert!(!matched(&many).select_media(false));
}

#[test]
fn json_exceptions_validation_and_rollback() {
    let mut candidates = matched(
        "*$jsonprune=$..ads\n*$jsonprune=$..keep\n@@||example.test^$jsonprune=$..keep\n*$replace=/old/new/",
    );
    assert!(candidates.select_media(true));
    let valid = br#"{"ads":1,"keep":"old"}"#;
    assert_eq!(
        candidates.apply(valid).unwrap().as_deref(),
        Some(r#"{"keep":"new"}"#)
    );
    let mut candidates =
        matched("*$jsonprune=$..ads\n@@||example.test^$jsonprune\n*$replace=/old/new/");
    assert!(candidates.select_media(true));
    assert_eq!(
        candidates.apply(valid).unwrap().as_deref(),
        Some(r#"{"ads":1,"keep":"new"}"#)
    );
    assert!(candidates.apply(b"old").is_err());
    let mut invalid = matched("*$jsonprune=$..ads\n*$replace=/old/\"/");
    assert!(invalid.select_media(true));
    assert!(invalid.apply(valid).is_err());
}

#[test]
fn a_missing_exception_at_the_limit_disables_only_that_modifier() {
    let mut lines = String::from("*$replace=/old/new/\n");
    for i in 0..MAX_RESPONSE_RULES {
        lines.push_str(&format!("*$jsonprune=$..ads{i}\n"));
    }
    lines.push_str("@@*$jsonprune");
    let filters = rules(&lines);
    assert_eq!(
        filters.get_debug_info().disabled_response_modifiers,
        ["$jsonprune"]
    );
    let request = Request::new("https://example.test/", "", "xhr", "GET").unwrap();
    let mut candidates = matching(&filters, &request);
    assert!(candidates.select_media(true));
    assert_eq!(
        candidates.apply(br#"{"ads0":"old"}"#).unwrap().as_deref(),
        Some(r#"{"ads0":"new"}"#)
    );
}
