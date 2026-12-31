use crate::filters::response::ResponseAction;
use crate::lists::{ParseOptions, parse_filter};
use crate::request::Request;
use crate::resources::PermissionMask;
use crate::{Engine, FilterSet, ResponsePermissions};
use std::sync::Arc;

fn request(path: &str, ty: &str) -> Request {
    Request::new(
        &format!("https://example.test/{path}"),
        "https://site.test/",
        ty,
        "GET",
    )
    .unwrap()
}

fn masks(replace: u8, jsonprune: u8) -> ResponsePermissions {
    ResponsePermissions {
        replace: PermissionMask::from_bits(replace),
        jsonprune: PermissionMask::from_bits(jsonprune),
    }
}

#[test]
fn permissions_exceptions_and_compiled_actions_survive_serialization() {
    // Use the query-time policy independently of the optional load-time check.
    // Two identical rules can come from lists with different permissions.
    let mut set = FilterSet::new(false);
    for (bits, rules) in [
        (
            0,
            "||example.test^$replace=/none/0/\n||example.test^$replace=/one/1/\n*$jsonprune=$..ads",
        ),
        (
            1,
            "||example.test^$replace=/one/1/\n*$jsonprune=$..private,domain=site.test",
        ),
        (2, "||example.test^$replace=/two/2/"),
        (3, "||example.test^$replace=/both/3/"),
        (
            0,
            "@@/skip$replace=/one/1/\n@@/skip-all$replace\n@@/skip$jsonprune=$..ads\n@@/skip-all$jsonprune",
        ),
    ] {
        set.add_filter_list(
            rules.to_owned(),
            ParseOptions {
                permissions: PermissionMask::from_bits(bits),
                ..Default::default()
            },
        );
    }
    let engine = Engine::new_with_filter_set(set);
    let mut restored = Engine::new_with_list_text("*$replace=/previous/generation/");
    restored.deserialize(&engine.serialize()).unwrap();
    for engine in [&engine, &restored] {
        let req = request("data", "xhr");
        let patterns = |bits| {
            engine
                .get_response_actions(&req, masks(bits, 4))
                .iter()
                .map(|action| match &**action {
                    ResponseAction::Replace(rule) => rule.regex.as_str().to_owned(),
                    _ => panic!("no list has permission for pruning"),
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(patterns(0), ["both", "none", "one", "two"]);
        assert_eq!(patterns(1), ["both", "one"]);
        assert_eq!(patterns(2), ["both", "two"]);
        assert_eq!(patterns(3), ["both"]);
        assert!(patterns(4).is_empty());

        let actions = engine.get_response_actions(&req, masks(1, 1));
        assert_eq!(actions.len(), 3);
        assert!(matches!(*actions[2], ResponseAction::JsonPrune(_)));
        // Repeated queries share both compiled regexes and parsed paths.
        let again = engine.get_response_actions(&req, masks(1, 1));
        assert!(actions.iter().zip(&again).all(|(a, b)| Arc::ptr_eq(a, b)));
        let skip = engine.get_response_actions(&request("skip", "xhr"), masks(1, 0));
        assert_eq!(skip.len(), 2);
        assert!(Arc::ptr_eq(&skip[0], &actions[0]));
        assert!(Arc::ptr_eq(&skip[1], &actions[2]));
        assert!(
            engine
                .get_response_actions(&request("skip-all", "xhr"), masks(0, 0))
                .is_empty()
        );
    }
}

#[test]
fn exception_types_and_methods_do_not_leak_into_other_decisions() {
    let engine = Engine::new_with_list_text(
        "$replace=/input/output/,domain=site.test\n\
         $jsonprune=$..[adSlots]\n\
         @@*$xhr,method=GET,replace\n\
         @@*$script,jsonprune\n\
         ||example.test/block^$script\n\
         *$removeparam=tracking",
    );
    let script = request("block", "script");
    assert!(engine.check_network_request(&script).should_block());
    let actions = |r: &Request| engine.get_response_actions(r, Default::default());
    assert_eq!(actions(&script).len(), 1);
    assert!(matches!(*actions(&script)[0], ResponseAction::Replace(_)));
    let xhr = request("data", "xhr");
    assert_eq!(actions(&xhr).len(), 1);
    assert!(matches!(*actions(&xhr)[0], ResponseAction::JsonPrune(_)));
    let post = Request::new(
        "https://example.test/data",
        "https://site.test",
        "xhr",
        "POST",
    )
    .unwrap();
    assert_eq!(actions(&post).len(), 2);
    let doc = request("data?tracking=1", "document");
    assert_eq!(actions(&doc).len(), 2);
    assert!(!engine.check_network_request(&doc).should_block());
    assert_eq!(
        engine.check_network_request(&doc).rewritten_url.as_deref(),
        Some("https://example.test/data")
    );
    for ty in ["websocket", "ping", "image", "media", "font"] {
        assert!(actions(&request("data", ty)).is_empty(), "{ty}");
    }
}

#[test]
fn matching_multiple_tokens_and_domains_selects_one_action_per_value() {
    let mut filters = FilterSet::new(true);
    filters.add_filter_list(
        "/repeat/*$replace=/x/xx/\n\
         $jsonprune=$..ads,domain=test|site.test\n\
         $replace=/x/xx/,domain=SITE.TEST"
            .to_owned(),
        Default::default(),
    );
    let engine = Engine::new_with_filter_set(filters);
    let req = request(&"repeat/".repeat(250), "xhr");
    let actions = engine.get_response_actions(&req, Default::default());
    assert_eq!(actions.len(), 2);
    assert!(matches!(*actions[0], ResponseAction::Replace(_)));
    assert!(matches!(*actions[1], ResponseAction::JsonPrune(_)));
}

#[test]
fn replacement_brackets_cannot_close_a_literal_url_prefix() {
    let untrusted = ParseOptions {
        response_permissions: masks(1, 1),
        ..Default::default()
    };
    let trusted = ParseOptions {
        permissions: PermissionMask::from_bits(1),
        ..untrusted
    };
    for rule in ["/ads[$replace=/old/]/", "/ads[$xhr,replace=/old/]/"] {
        let exception = format!("@@{rule}");
        let denied = parse_filter(rule, false, untrusted).err().unwrap();
        assert!(denied.to_string().contains("trusted"), "{rule}");
        assert!(parse_filter(&exception, false, untrusted).is_ok());
        for exempt in [false, true] {
            let mut set = FilterSet::new(false);
            set.add_filter_list(rule.to_owned(), trusted);
            if exempt {
                set.add_filter_list(exception.clone(), untrusted);
            }
            let engine = Engine::new_with_filter_set(set);
            let mut restored = Engine::default();
            restored.deserialize(&engine.serialize()).unwrap();
            for engine in [&engine, &restored] {
                let req = request("ads[0]?track=1", "xhr");
                let actions = engine.get_response_actions(&req, masks(1, 1));
                assert_eq!(actions.len(), usize::from(!exempt), "{rule}");
                for req in [req, request("ads/app.js", "script")] {
                    let result = engine.check_network_request(&req);
                    assert!(!result.should_block(), "{rule}");
                    assert!(result.exception.is_none());
                    assert!(result.rewritten_url.is_none());
                }
            }
        }
    }
}

#[test]
fn rejected_modifiers_never_become_ordinary_network_rules() {
    let invalid = [
        "*$jsonprune=$script",
        "*$script,jsonprune=$..[ads,other]",
        "*$replace=/one/$script",
        "*$replace=/one/two/,redirect=noop.js",
        "*$replace=/one/two/,jsonprune=$..ads",
        "*$~replace=/a/b/",
        "*$~jsonprune=$.key",
        "*$REPLACE=/a/$script",
        "*$replace=/a/b/z",
        "*$replace=/a/b/,xhr,method=GET|PATCH",
        "*$replace=/a/b/,domain=~example.test|/foo/",
    ];
    for line in &invalid {
        assert!(
            parse_filter(line, false, Default::default()).is_err(),
            "{line}"
        );
    }
    let mut set = FilterSet::new(true);
    set.add_filter_list(invalid.join("\n"), Default::default());
    let engine = Engine::new_with_filter_set(set);
    let req = request("a", "script");
    assert!(!engine.check_network_request(&req).should_block());
    assert!(
        engine
            .get_response_actions(&req, Default::default())
            .is_empty()
    );
    #[cfg(feature = "debug-info")]
    assert_eq!(
        engine.get_debug_info().source_info[0].invalid_lines,
        invalid
    );
}
