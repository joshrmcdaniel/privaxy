use crate::Engine;
use crate::lists::{FilterSet, parse_filter};
use crate::request::Request;

// Check both list orders and the restored engine. No debug strings are needed
// for a modifier's scope or for identifying the exemption it targets.
fn check_lists(a: &str, b: &str, check: impl Fn(&Engine)) {
    for lists in [[a, b], [b, a]] {
        let mut set = FilterSet::new(false);
        for rules in lists {
            set.add_filter_list(rules.to_owned(), Default::default());
        }
        let engine = Engine::new_with_filter_set(set);
        check(&engine);
        let mut restored = Engine::default();
        restored.deserialize(&engine.serialize()).unwrap();
        check(&restored);
    }
}

fn rewrite(
    engine: &Engine,
    url: &str,
    source: &str,
    ty: &str,
    method: &str,
    expected: Option<&str>,
) {
    let request = Request::new(url, source, ty, method).unwrap();
    let result = engine.check_network_request(&request);
    assert!(!result.should_block(), "{url}");
    assert_eq!(
        result.rewritten_url.as_deref(),
        expected,
        "{method} {ty} {url} from {source}"
    );
}

fn get(engine: &Engine, url: &str, expected: Option<&str>) {
    rewrite(engine, url, "https://site.test/", "xhr", "GET", expected)
}

#[test]
fn scoped_exceptions_do_not_change_ordinary_blocking_or_other_removals() {
    let actions = "*$removeparam=key\n*$removeparam=other\n/deny?$xhr\n/allow?$xhr";
    let exceptions = "@@||dest.test/p?$removeparam=key,xhr,domain=SITE.test,method=GET,3p\n\
        @@||dest.test/all?$removeparam\n@@/deny?$removeparam\n@@/allow?$xhr";
    check_lists(actions, exceptions, |engine| {
        let url = "https://dest.test/p?key=1&other=2&key=3#end";
        get(engine, url, Some("https://dest.test/p?key=1&key=3#end"));
        for (source, ty, method) in [
            ("https://else.test/", "xhr", "GET"),
            ("https://site.test/", "document", "GET"),
            ("https://site.test/", "xhr", "POST"),
        ] {
            rewrite(
                engine,
                url,
                source,
                ty,
                method,
                Some("https://dest.test/p#end"),
            );
        }
        get(engine, "https://dest.test/all?key=1&other=2", None);
        get(
            engine,
            "https://dest.test/allow?key=1",
            Some("https://dest.test/allow"),
        );
        let denied = Request::new("https://dest.test/deny?key=1", "", "xhr", "GET").unwrap();
        assert!(engine.check_network_request(&denied).should_block());
    });
}

#[test]
fn exceptions_can_be_broad_and_important() {
    check_lists(
        "*$removeparam=a\n*$removeparam=b,important",
        "@@*$removeparam,to=~other.test\n@@/keep?$removeparam=b,important",
        |engine| {
            get(
                engine,
                "https://dest.test/?a=x&b=y",
                Some("https://dest.test/?a=x"),
            );
            get(
                engine,
                "https://other.test/?a=x&b=y",
                Some("https://other.test/"),
            );
            get(engine, "https://dest.test/keep?a=x&b=y", None);
        },
    );
}

#[test]
fn unsupported_modifiers_cannot_become_less_restricted_actions() {
    for line in [
        "*$removeparam=",
        "@@*$removeparam=",
        "*$~removeparam=x",
        "*$removeparam=~x",
        "*$removeparam=x,redirect=noop",
        "@@*$removeparam=x,ghide",
        "*$removeparam=x,removeparam=y",
        "*$removeparam=x,method=~PUT|~POST",
        "*$domain=~a.test|/b/,removeparam=x",
        "*$removeparam=x,domain=foo.test,from=site.test",
        "*$removeparam=x,method=GET|~GET",
        "*$removeparam=x,script=bad",
        "*$removeparam=x,to=shop.test|store.*",
        "*$domain=~site.*,removeparam",
    ] {
        assert!(
            parse_filter(line, false, Default::default()).is_err(),
            "{line}"
        );
    }
}

#[test]
fn regexes_match_one_normalized_pair_and_exceptions_cancel_identical_selectors() {
    let rules = r"*$removeparam=/^tag=red blue$/i,xhr
*$removeparam=/^utm_/
*$removeparam=literal
*$removeparam=/^flag=$/
*$removeparam=/^path=a\/b$/
*$removeparam=/^item=\d{2\,3}$/
*$removeparam=/^csv=a\\,b$/
*$removeparam=/^\$value=/";
    let exceptions = "@@||dest.test/keep?$xhr,removeparam=/^tag=red blue$/i\n@@/skip?$removeparam\n@@/keep?$removeparam=utm_source";
    check_lists(rules, exceptions, |engine| {
        get(
            engine,
            "https://dest.test/?tag=red%20blue&TAG=red%20blue&tag=RED+Blue&tag=other&%74ag=red%20blue#end",
            Some("https://dest.test/?tag=RED+Blue&tag=other&%74ag=red%20blue#end"),
        );
        get(
            engine,
            "https://dest.test/keep?tag=red%20blue&utm_source=x&literal=y",
            Some("https://dest.test/keep?tag=red%20blue"),
        );
        get(
            engine,
            "https://dest.test/skip?utm_source=x&flag&literal=y",
            None,
        );
        get(
            engine,
            "https://dest.test/?literal&flag&flag=&path=a%2fb&item=123&item=1&literal=&$value=4",
            Some("https://dest.test/?literal&item=1&literal="),
        );
        get(engine, "https://dest.test/#frag?utm_a=1", None);
        get(
            engine,
            "https://dest.test/?csv=a%5C,b&csv=a,b",
            Some("https://dest.test/?csv=a,b"),
        );
    });
}

#[test]
fn bare_removal_strips_the_query_only_when_in_scope() {
    check_lists(
        "||dest.test^$removeparam,xhr,method=GET,domain=site.test",
        "@@/skip?$removeparam\n@@/all?$removeparam=key",
        |engine| {
            let url = "https://dest.test/all?key=1&bare&empty=&key=2#end";
            get(engine, url, Some("https://dest.test/all#end"));
            get(engine, "https://dest.test/skip?x=y", None);
            get(engine, "https://dest.test/all", None);
            get(engine, "https://else.test/all?key=1", None);
            rewrite(engine, url, "https://site.test/", "xhr", "POST", None);
            rewrite(engine, url, "https://else.test/", "xhr", "GET", None);
            rewrite(engine, url, "https://site.test/", "image", "GET", None);
        },
    );
}

#[test]
fn malformed_patterns_never_turn_into_blocks_or_bare_removals() {
    for selector in [
        "//",
        "/abc",
        "/abc/iZ",
        "/abc/ii",
        "/x/g",
        "/a/b/",
        "/(?=x)/",
        "/(?i)x/",
        r"/\Afoo/",
        r"/\x{61}/",
        "/[x&&y]/",
        "/[a[b]]/",
        "/(a)\\1/",
        "/[a/",
        "/a{1000000}/",
        "/x$script",
        "~/^key/",
        "/x$/,$script",
        "/x/,removeparam",
        "/x/,redirect=noop",
        "/x/,replace=/a/b/",
    ] {
        for prefix in ["", "@@"] {
            let line = format!("{prefix}||dest.test^$removeparam={selector}");
            assert!(
                parse_filter(&line, false, Default::default()).is_err(),
                "{line}"
            );
        }
    }
    let long = format!("*$removeparam=/{}/", "a".repeat(513));
    assert!(parse_filter(&long, false, Default::default()).is_err());
}

#[test]
fn query_index_keeps_destinations_and_honors_disabled_rules() {
    check_lists(
        "*$to=~SKIP.test,removeparam=/^tag=/\n*$removeparam=key\n*$removeparam=gone",
        "@@*$removeparam=key,to=INVALID|KeEp.test\n*$removeparam=gone,badfilter",
        |engine| {
            for (host, after) in [
                ("skip.test", "tag=x&gone=z"),
                ("keep.test", "key=y&gone=z"),
                ("shop.invalid", "key=y&gone=z"),
                ("dest.test", "gone=z"),
            ] {
                get(
                    engine,
                    &format!("https://{host}/?tag=x&key=y&gone=z"),
                    Some(&format!("https://{host}/?{after}")),
                );
            }
        },
    );
}

#[test]
fn too_many_matching_rules_abort_the_whole_edit() {
    let mut rules = String::from("||dest.test^$removeparam=track");
    for n in 0..1024 {
        rules.push_str(&format!("\n||dest.test^$removeparam=key{n}"));
    }
    check_lists(&rules, "", |engine| {
        get(engine, "https://dest.test/?track=1", None);
    });
}

#[test]
fn malformed_or_repeated_encoding_never_decodes_into_a_match() {
    check_lists(
        r"*$removeparam=/^key=a(b|b%ZZ|b%FF)$/",
        "*$removeparam=/^key=x&next=y$/",
        |engine| {
            get(
                engine,
                "https://dest.test/?key=a%62&key=a%2562&key=a%62%ZZ&key=a%62%FF&key=x&next=y&key=x%26next%3Dy",
                Some("https://dest.test/?key=a%2562&key=a%62%ZZ&key=a%62%FF&key=x&next=y"),
            );
        },
    );
}

#[test]
fn exhausted_request_budget_preserves_even_the_literal_parameters() {
    check_lists(
        "||dest.test^$removeparam=track\n*$removeparam=/^tag=/",
        "@@*$removeparam=late",
        |engine| {
            for padding in ["&".repeat(4095), "x".repeat(128 * 1024), "aa=".repeat(4096)] {
                get(
                    engine,
                    &format!("https://dest.test/?track=1&tag={padding}"),
                    None,
                );
            }
            get(
                engine,
                "https://dest.test/?track=1&tag=y",
                Some("https://dest.test/"),
            );
        },
    );
}

#[test]
fn compiled_budget_counts_unique_selectors_and_keeps_their_exceptions() {
    use crate::filters::network::NetworkFilterError;
    use crate::lists::{FilterParseError, FilterParser};
    let mut parser = FilterParser::default();
    for n in 0..128 {
        let rule = format!("*$removeparam=/^key{n}=/");
        assert!(parser.parse(&rule, false, Default::default()).is_ok());
    }
    for rule in ["*$removeparam=/^key0=/", "@@*$removeparam=/^key127=/"] {
        assert!(parser.parse(rule, false, Default::default()).is_ok());
    }
    let failure = parser
        .parse("*$removeparam=/^more=/", false, Default::default())
        .err()
        .unwrap();
    assert_eq!(failure.option, Some("removeparam"));
    assert!(matches!(
        failure.error,
        FilterParseError::Network(NetworkFilterError::RemoveparamRegexLimit)
    ));
}

#[test]
fn mixed_case_hosts_preserve_callback_exceptions_and_original_authority() {
    let url = "https://LOGIN.TeST/callback?code=K&state=S";
    check_lists(
        "*$removeparam",
        "@@||login.test/callback?$removeparam",
        |engine| {
            rewrite(engine, url, "https://Login.TEST/", "xhr", "POST", None);
            get(engine, "https://LOGIN.TeST./callback?code=K&state=S", None);
            get(
                engine,
                "https://LOGIN.TeST:8443/other?code=K",
                Some("https://LOGIN.TeST:8443/other"),
            );
        },
    );
    for restriction in ["to=login.test", "domain=login.test", "1p"] {
        check_lists(
            "*$removeparam",
            &format!("@@*$removeparam,{restriction}"),
            |engine| {
                rewrite(engine, url, "https://Login.TEST/", "xhr", "POST", None);
            },
        );
    }
    for rule in [
        "*$removeparam=track,domain=~LOGIN.TEST",
        "*$removeparam=track,to=~login.test",
    ] {
        check_lists(rule, "", |engine| {
            rewrite(
                engine,
                "https://LOGIN.TeST/?track=1",
                "https://LOGIN.TEST/",
                "xhr",
                "POST",
                None,
            );
        });
    }
    let first_party = Request::new(
        "https://ONE.Example.CO.UK./pay?code=K",
        "https://two.example.co.uk/",
        "xhr",
        "GET",
    )
    .unwrap();
    assert!(!first_party.is_third_party);
    let other = Request::new(
        "https://EXAMPLE.CO.UK/pay?code=K",
        "https://OTHER.CO.UK/",
        "xhr",
        "GET",
    )
    .unwrap();
    assert!(other.is_third_party);
    let parsed = Request::new_preparsed(url, "LOGIN.TeST", "LOGIN.Test", "xhr", false, "POST");
    check_lists(
        "*$removeparam",
        "@@||login.test/callback?$removeparam,domain=login.test,to=login.test,1p",
        |engine| {
            assert!(
                engine
                    .check_network_request(&parsed)
                    .rewritten_url
                    .is_none()
            );
        },
    );
}

#[test]
fn repeated_separators_cannot_hide_ordinary_filters_at_the_end_of_a_url() {
    use crate::resources::{MimeType, Resource};
    let distinct = |count| (0..count).map(|i| format!("{i:02}*")).collect::<String>();
    for pad in [
        "aa*".repeat(252),
        "aa.".repeat(1000),
        "aa*bb*".repeat(160),
        distinct(251),
        distinct(252),
        distinct(260),
        distinct(4100),
        format!("{}{}{}", "aa*".repeat(200), distinct(300), "aa.".repeat(25)),
    ] {
        let url = format!("https://cdn.test/{pad}/adsensebase.js");
        let req = Request::new(&url, "https://site.test/", "script", "GET").unwrap();
        let rule = "/adsensebase.js$script";
        check_lists(rule, "", |engine| {
            assert!(engine.check_network_request(&req).should_block())
        });
        check_lists(&format!("{rule},important"), "@@*$script", |engine| {
            let matched = engine.check_network_request(&req);
            assert!(matched.should_block() && matched.important);
        });
        check_lists("*$script", &format!("@@{rule}"), |engine| {
            assert!(engine.check_network_request(&req).exception.is_some());
        });
        let mut engine = Engine::new_with_list_text(format!("{rule},redirect=nooptext"));
        let mut restored = Engine::default();
        restored.deserialize(&engine.serialize()).unwrap();
        for matcher in [&mut engine, &mut restored] {
            matcher.use_resources([Resource::simple("nooptext", MimeType::TextPlain, "")]);
            assert!(matcher.check_network_request(&req).redirect.is_some());
        }
    }
}

#[test]
fn query_authority_matches_the_effective_port_and_only_the_selected_host() {
    for (authority, matching, other) in [
        (
            "login.test:8443",
            "https://LOGIN.test.:8443",
            "https://login.test:8444",
        ),
        (
            "login.test:8443",
            "https://sub.login.test:8443",
            "https://login.test",
        ),
        (
            "login.test:8443",
            "https://login.test:8443",
            "https://login.test.evil.test:8443",
        ),
        ("login.test:443", "https://login.test", "http://login.test"),
        (
            "login.test:443",
            "https://login.test:443",
            "https://login.test:4430",
        ),
        ("login.test:80", "http://login.test", "https://login.test"),
        (
            "login.test:80",
            "http://login.test:80",
            "http://login.test:8080",
        ),
        ("[::1]:8443", "https://[::1]:8443", "https://[::1]:8444"),
        ("[::1]:443", "https://[0:0:0:0:0:0:0:1]", "https://[::2]"),
        ("[::1]", "https://[::1]:443", "https://[::1]:8443"),
        (
            "[2001:db8::1]:8443",
            "https://[2001:DB8::1]:8443",
            "https://[2001:db8::1]",
        ),
    ] {
        let pattern = format!("||{authority}/callback?$removeparam");
        let valid = format!("{matching}/callback?code=K&state=S");
        let invalid = format!("{other}/callback?code=K&state=S");
        check_lists("*$removeparam", &format!("@@{pattern}"), |engine| {
            rewrite(engine, &valid, "", "xhr", "POST", None);
            get(engine, &invalid, Some(&format!("{other}/callback")));
            get(
                engine,
                &format!("{matching}/other?code=K"),
                Some(&format!("{matching}/other")),
            );
        });
        check_lists(&pattern, "", |engine| {
            get(engine, &valid, Some(&format!("{matching}/callback")));
            get(engine, &invalid, None);
        });
    }
    for pattern in [
        "||login.test:8443",
        "||login.test:8443^",
        "||login.test:8443|",
        "||login.test:8443/call*ack?*|",
    ] {
        check_lists(&format!("{pattern}$removeparam=track"), "", |engine| {
            get(
                engine,
                "https://login.test:8443/callback?track=x&state=S",
                Some("https://login.test:8443/callback?state=S"),
            );
            get(
                engine,
                "https://login.test:8444/callback?track=x&state=S",
                None,
            );
        });
    }
}

#[test]
fn optional_ports_and_ipv6_spellings_are_never_required_lookup_keys() {
    // No other indexable words can mask an incorrect choice of lookup key.
    for (authority, dest) in [
        ("x:443", "x"),
        ("*.x:443", "a.x"),
        ("[2001:db8::1]:443", "[2001:0db8:0:0:0:0:0:1]"),
    ] {
        let rule = format!("||{authority}^$removeparam");
        let url = format!("https://{dest}/?code=K");
        check_lists(&rule, "", |engine| {
            get(engine, &url, Some(&format!("https://{dest}/")));
            get(engine, &format!("http://{dest}/?code=K"), None);
        });
        check_lists("*$removeparam", &format!("@@{rule}"), |engine| {
            get(engine, &url, None);
        });
    }
    check_lists(
        "||shop.test:443^$removeparam\n||shop.test:8443^$removeparam",
        "||SHOP.TEST.:0443^$removeparam,badfilter",
        |engine| {
            get(engine, "https://shop.test/?code=K", None);
            get(
                engine,
                "https://shop.test:8443/?code=K",
                Some("https://shop.test:8443/"),
            );
        },
    );
}

#[test]
fn invalid_query_authorities_never_become_unrestricted_actions_or_exceptions() {
    for host in [
        ":443",
        ".:443",
        "\u{200b}:443",
        "login.test..",
        "login.test:",
        "login.test:+80",
        "login.test:0",
        "login.test:65536",
        "login.test:abc",
        "login.test:80:90",
        "login.test:*",
        "login.test:80*",
        "login.*:443",
        "user@login.test:443",
        "::1",
        "[::1",
        "[abc]:80",
        "[::1]bad",
        "[::1]:",
        "[]:80",
        "*",
        "*.",
        "*..",
        "*.\u{200b}",
        "*.\u{200b}:8443",
        "*.*.test",
        "*shop.test",
    ] {
        for prefix in ["", "@@"] {
            let rule = format!("{prefix}||{host}/callback?$removeparam");
            assert!(
                parse_filter(&rule, false, Default::default()).is_err(),
                "{rule:?}"
            );
        }
    }
}

#[test]
fn leading_wildcard_query_hosts_require_a_real_subdomain() {
    for scope in [
        "||*.shop.test^",
        "||*.SHOP.TEST",
        "||*.shop.test./callback?",
        "||*.shop.test/call*ack?*|",
    ] {
        let rule = format!("{scope}$removeparam=track");
        check_lists(&rule, "", |engine| {
            for host in ["www.shop.test", "a.b.ShOp.test."] {
                let base = format!("https://{host}/callback");
                get(
                    engine,
                    &format!("{base}?track=1&state=S"),
                    Some(&format!("{base}?state=S")),
                );
            }
            for host in [
                "shop.test",
                "notshop.test",
                "www.shop.test.example",
                "other.test/path/.shop.test",
                "a.shop.test@other.test",
            ] {
                get(
                    engine,
                    &format!("https://{host}/callback?track=1&state=S"),
                    None,
                );
            }
        });
        check_lists("*$removeparam=track", &format!("@@{rule}"), |engine| {
            get(engine, "https://www.shop.test/callback?track=1", None);
            get(
                engine,
                "https://shop.test/callback?track=1",
                Some("https://shop.test/callback"),
            );
        });
    }
    check_lists(
        "*$removeparam",
        "@@||*.shop.test:8443/callback?$removeparam",
        |engine| {
            get(engine, "https://sub.shop.test:8443/callback?code=K", None);
            get(
                engine,
                "https://sub.shop.test/callback?code=K",
                Some("https://sub.shop.test/callback"),
            );
        },
    );
}

#[test]
fn hostname_offsets_ignore_the_scheme_and_userinfo() {
    for (host, authority) in [
        ("https", "https"),
        ("http", "http"),
        ("login.test", "login.test:pass@LOGIN.test."),
    ] {
        let url = format!("https://{authority}/callback?code=K");
        for pattern in ["/callback?", "/call*ack?", "/callback?code=K|"] {
            let rule = format!("@@||{host}{pattern}$removeparam");
            check_lists("*$removeparam", &rule, |engine| {
                get(engine, &url, None);
                let parsed = Request::new_preparsed(
                    &url,
                    authority.rsplit('@').next().unwrap(),
                    "",
                    "xhr",
                    true,
                    "GET",
                );
                assert!(
                    engine
                        .check_network_request(&parsed)
                        .rewritten_url
                        .is_none()
                );
                get(
                    engine,
                    &format!("https://{authority}/other?code=K"),
                    Some(&format!("https://{authority}/other")),
                );
            });
        }
    }
}

#[test]
fn empty_or_idna_erased_hostname_anchors_never_become_global_actions() {
    let url = "https://login.test/callback?code=K&state=S";
    for anchor in [
        "||",
        "||^",
        "|||",
        "||\u{200b}",
        "||\u{200b}^",
        "||\u{200b}/callback?",
        "||.",
        "||..^",
        "||\u{3002}^",
        "||\u{00ad}./callback?",
        "||/callback?",
    ] {
        for prefix in ["", "@@"] {
            for selector in ["", "=state", "=/^code=/"] {
                let rule = format!("{prefix}{anchor}$removeparam{selector}");
                assert!(
                    parse_filter(&rule, false, Default::default()).is_err(),
                    "{rule:?}"
                );
            }
        }
        check_lists(&format!("{anchor}$removeparam"), "", |engine| {
            get(engine, url, None)
        });
    }
    for pattern in ["", "*"] {
        let action = format!("{pattern}$removeparam");
        check_lists(&action, "", |engine| {
            get(engine, url, Some("https://login.test/callback"))
        });
        check_lists(&action, &format!("@@{action}"), |engine| {
            get(engine, url, None)
        });
    }
}

#[test]
fn restoring_an_empty_hostname_restriction_keeps_the_previous_rules() {
    use crate::data_format::{HEADER_PREFIX_LENGTH, serialize_dat_file};
    use crate::engine::DeserializationError;
    let mut engine = Engine::new_with_list_text("*$removeparam=track");
    // Simulate a previously accepted dot-only host in a valid flatbuffer.
    // Keep the string length and all offsets intact.
    let bytes = Engine::new_with_list_text("||scope.test^$removeparam").serialize();
    let mut payload = bytes[HEADER_PREFIX_LENGTH..].to_vec();
    let host = b"scope.test";
    let start = payload.windows(host.len()).position(|w| w == host).unwrap();
    payload[start..start + host.len()].fill(b'.');
    assert_eq!(
        engine.deserialize(&serialize_dat_file(&payload)),
        Err(DeserializationError::InvalidQuerySelector)
    );
    get(
        &engine,
        "https://shop.test/?code=K&track=1",
        Some("https://shop.test/?code=K"),
    );
}

#[test]
fn terminal_hostname_and_label_boundary_must_be_the_same_occurrence() {
    let rule = "||target.test^$removeparam";
    for host in ["target.test", "a.target.test.", "target.test.x.target.test"] {
        let base = format!("https://{host}/callback");
        check_lists(rule, "", |engine| {
            get(engine, &format!("{base}?code=K"), Some(&base));
        });
    }
    for host in [
        "target.test.nottarget.test",
        "target.test.nottarget.test.",
        "target.test.target.test.net",
    ] {
        let base = format!("https://{host}/callback");
        let url = format!("{base}?code=K&state=S");
        check_lists(rule, "", |engine| get(engine, &url, None));
        check_lists("*$removeparam", &format!("@@{rule}"), |engine| {
            get(engine, &url, Some(&base))
        });
        check_lists("||target.test^$script", "", |engine| {
            assert!(
                !engine
                    .check_network_request(&Request::new(&url, "", "script", "GET").unwrap())
                    .should_block()
            );
        });
    }
}

#[test]
fn right_anchored_trailing_wildcards_survive_parsing() {
    for pattern in [
        "||login.test/callback?*|",
        "/callback?*|",
        "|https://login.test/callback?*|",
    ] {
        let scope = format!("{pattern}$removeparam");
        let url = "https://login.test/callback?code=K&state=S";
        check_lists("*$removeparam", &format!("@@{scope}"), |engine| {
            rewrite(engine, url, "", "xhr", "POST", None);
            get(
                engine,
                "https://login.test/else?code=K",
                Some("https://login.test/else"),
            );
        });
        check_lists(&scope, "", |engine| {
            get(engine, url, Some("https://login.test/callback"));
            get(engine, "https://login.test/else?code=K", None);
        });
        check_lists(&format!("{pattern}$script"), "", |engine| {
            let script = Request::new(url, "", "script", "GET").unwrap();
            assert!(engine.check_network_request(&script).should_block());
        });
    }
    check_lists("||login.test/callback?code=K|$removeparam", "", |engine| {
        get(engine, "https://login.test/callback?code=K&state=S", None);
    });
}

#[test]
fn wildcard_work_and_query_index_selection_are_independent_of_list_order() {
    let pad = "a".repeat(3000);
    for suffix in ["login?code=", "code?login="] {
        let exception = format!("@@*{}b^{suffix}$removeparam", "a".repeat(1024));
        check_lists(
            "*$removeparam=track\n*$removeparam=login",
            &exception,
            |engine| {
                get(
                    engine,
                    &format!("https://shop.test/login?track=1&x={pad}"),
                    Some(&format!("https://shop.test/login?x={pad}")),
                );
            },
        );
    }
}

#[test]
fn separator_next_to_literal_star_is_independent_of_list_order() {
    for (action, exception) in [("state", ""), ("state,important", "=state,important")] {
        check_lists(
            &format!("*$removeparam={action}\n*$removeparam=login"),
            &format!("@@^login?code=$removeparam{exception}"),
            |engine| {
                for method in ["GET", "POST"] {
                    rewrite(
                        engine,
                        "https://shop.test/cb*login?code=K&state=S",
                        "",
                        "xhr",
                        method,
                        None,
                    );
                }
                // The byte-oriented separator also accepts non-ASCII bytes.
                get(engine, "https://shop.test/cbélogin?code=K&state=S", None);
                get(
                    engine,
                    "https://shop.test/cb.login?code=K&state=S",
                    Some("https://shop.test/cb.login?code=K"),
                );
            },
        );
    }
}

#[test]
fn destination_case_does_not_change_public_suffix_or_badfilter_decisions() {
    for action in ["", "=track"] {
        check_lists(
            &format!("*$removeparam{action},to=foo.test|CO.UK"),
            "",
            |engine| {
                get(
                    engine,
                    "https://store.co.uk/payment?code=K&state=S&track=1",
                    None,
                );
                get(
                    engine,
                    "https://foo.test/payment?track=1",
                    Some("https://foo.test/payment"),
                );
            },
        );
    }
    check_lists(
        "*$removeparam,to=Foo.TEST.|FOO.test|Co.Uk",
        "*$removeparam,to=foo.test,badfilter",
        |engine| {
            get(engine, "https://foo.test/?code=K", None);
        },
    );
}

#[test]
fn callback_exemptions_ignore_the_dns_root_label_only_at_the_end_of_the_host() {
    for pattern in [
        "||login.test/callback?",
        "||login.test./callback?",
        "||login.test\u{3002}/callback?",
        "||login.test./call*ack?",
        "||login.test/call*ack?",
        "||login.test/callback?code=K|",
    ] {
        check_lists(
            "*$removeparam",
            &format!("@@{pattern}$removeparam"),
            |engine| {
                for host in ["login.test", "login.test.", "sub.login.test."] {
                    get(engine, &format!("https://{host}/callback?code=K"), None);
                }
                for host in ["login.test.", "login.test.example"] {
                    let base = format!("https://{host}/other");
                    get(engine, &format!("{base}?code=K"), Some(&base));
                }
                get(
                    engine,
                    "https://login.test.example/callback?code=K",
                    Some("https://login.test.example/callback"),
                );
            },
        );
    }
    check_lists(
        "*$removeparam",
        "@@||login.test/callback?$removeparam",
        |engine| {
            get(
                engine,
                "https://login.test.:8443/callback?code=K",
                Some("https://login.test.:8443/callback"),
            );
        },
    );
}

#[test]
fn ordinary_script_rules_handle_dotted_source_and_destination_names() {
    for option in ["domain", "to"] {
        let req = Request::new(
            "https://shop.test./js",
            "https://shop.test./",
            "script",
            "GET",
        )
        .unwrap();
        let rule = format!("*$script,{option}=shop.test.");
        check_lists(&rule, "", |engine| {
            assert!(engine.check_network_request(&req).should_block())
        });
        check_lists(&format!("*$script,{option}=~shop.test."), "", |engine| {
            assert!(!engine.check_network_request(&req).should_block())
        });
        check_lists("*$script", &format!("@@{rule}"), |engine| {
            assert!(engine.check_network_request(&req).exception.is_some());
        });
    }
}

#[test]
fn literal_array_prefixes_keep_network_and_query_options() {
    let url = "https://shop.test/ads?ids[]=a&track=1&state=S";
    let xhr = Request::new(url, "", "xhr", "GET").unwrap();
    let script = Request::new(url, "", "script", "GET").unwrap();
    for prefix in ["/ads?ids[", "/ads?ids[]", "/ads?ids[]="] {
        let block = format!("{prefix}$xhr");
        check_lists(&block, "", |engine| {
            assert!(engine.check_network_request(&xhr).should_block(), "{block}");
            assert!(!engine.check_network_request(&script).should_block());
        });
        check_lists("*$xhr", &format!("@@{block}"), |engine| {
            assert!(engine.check_network_request(&xhr).exception.is_some());
        });
        for selector in ["track", "/^tr[ac]+k=1$/"] {
            let rule = format!("{prefix}$removeparam={selector}");
            check_lists(&rule, "", |engine| {
                get(engine, url, Some("https://shop.test/ads?ids[]=a&state=S"));
                get(engine, "https://shop.test/ads?ids=a&track=1", None);
            });
        }
        check_lists(
            "/ads?$removeparam",
            &format!("@@{prefix}$removeparam"),
            |engine| {
                get(engine, url, None);
                get(
                    engine,
                    "https://shop.test/ads?ids=a&track=1",
                    Some("https://shop.test/ads"),
                );
            },
        );
    }
}

#[test]
fn modifier_brackets_cannot_turn_invalid_selectors_into_blocks_or_exceptions() {
    for options in [
        "removeparam=/]/",
        "xhr,removeparam=/]/",
        "removeparam=/abc]$/",
    ] {
        for prefix in ["/bad[", "@@/allow["] {
            let rule = format!("{prefix}${options}");
            assert!(
                parse_filter(&rule, false, Default::default()).is_err(),
                "{rule}"
            );
        }
        let invalid = format!("/bad[${options}\n@@/allow[${options}");
        check_lists("/allow/app.js$script", &invalid, |engine| {
            for (path, block) in [("bad", false), ("allow", true)] {
                let url = format!("https://shop.test/{path}/app.js");
                let request = Request::new(&url, "", "script", "GET").unwrap();
                let result = engine.check_network_request(&request);
                assert_eq!(result.should_block(), block, "{url}");
                assert!(result.exception.is_none());
            }
        });
    }
}

#[test]
fn literal_query_names_before_options_keep_their_url_scope() {
    let url = "https://shop.test/api?$removeparam=id&track=1&state=S";
    let request = Request::new(url, "", "xhr", "GET").unwrap();
    for block in [
        "/api?$removeparam=id$xhr",
        r"/shop\.test/api\?\$removeparam=id/$xhr",
        r"/shop\.test/api\?\$removeparam=id.*$/$xhr",
        r"/shop\.test/api\?\$removeparam=id.*$/",
        r"/shop\.test/api\?[$]removeparam=id/$xhr",
    ] {
        check_lists(block, "", |engine| {
            assert!(
                engine.check_network_request(&request).should_block(),
                "{block}"
            );
            get(engine, "https://shop.test/api?other=id&track=1", None);
            if block.ends_with("$xhr") {
                rewrite(engine, url, "", "script", "GET", None);
            }
        });
        check_lists("*$xhr", &format!("@@{block}"), |engine| {
            assert!(
                engine.check_network_request(&request).exception.is_some(),
                "{block}"
            );
        });
    }
    check_lists(
        "/other?$removeparam=id$removeparam=track\n/data?$removeparam",
        "@@/data?$removeparam=id$removeparam",
        |engine| {
            get(
                engine,
                "https://shop.test/other?$removeparam=id&track=1&state=S",
                Some("https://shop.test/other?$removeparam=id&state=S"),
            );
            get(engine, "https://shop.test/other?x=id&track=1&state=S", None);
            get(
                engine,
                "https://shop.test/data?$removeparam=id&track=1&state=S",
                None,
            );
            get(
                engine,
                "https://shop.test/data?x=id&track=1&state=S",
                Some("https://shop.test/data"),
            );
        },
    );
    check_lists(
        "/extra?x=1&$removeparam=id$xhr,removeparam=/^track=1$/",
        "",
        |engine| {
            get(
                engine,
                "https://shop.test/extra?x=1&$removeparam=id&track=1&state=S",
                Some("https://shop.test/extra?x=1&$removeparam=id&state=S"),
            );
        },
    );
}

#[test]
fn malformed_modifiers_with_later_dollars_stay_rejected() {
    for rule in [
        "*$removeparam=track$script",
        "/api?$removeparam=$xhr",
        "/api?$removeparam=~id$xhr",
        "/api?$removeparam=/broken$xhr",
        "/api?$removeparam=/]/$xhr",
        "/api?$removeparam=id,script$xhr",
        "/api?$removeparam=id$removeparam=/]/",
        "/api?$removeparam=id$removeparam=/x$script",
        "/api[$xhr,replace=/a/]/$script",
        "/api[$jsonprune=$script",
        "/api[]$xhr,removeparam=/]/",
        "/api[^]$xhr,removeparam=/]/",
        // An unescaped assignment is ambiguous even in an apparent class.
        "/api[$removeparam=id]/$xhr",
        "/foo[$]price,removeparam=bar/$xhr,removeparam=/]/",
        "/foo[a$]price,removeparam,bar/$xhr,replace=/old/]/",
    ] {
        for prefix in ["", "@@"] {
            let line = format!("{prefix}{rule}");
            assert!(
                parse_filter(&line, false, Default::default()).is_err(),
                "{line}"
            );
        }
    }
}

#[test]
fn regex_end_anchors_do_not_introduce_modifier_options() {
    for literal in ["foo,removeparam=bar", "foo,removeparam,bar"] {
        for pattern in [
            format!("/(track$|{literal})/"),
            format!("/(track$)|{literal}/"),
        ] {
            for suffix in ["", "$script"] {
                let rule = format!("{pattern}{suffix}");
                for path in ["track", literal] {
                    let url = format!("https://shop.test/{path}");
                    let request = Request::new(&url, "", "script", "GET").unwrap();
                    check_lists(&rule, "", |engine| {
                        assert!(
                            engine.check_network_request(&request).should_block(),
                            "{rule}"
                        );
                        if !suffix.is_empty() {
                            get(engine, &url, None);
                        }
                    });
                    check_lists("*$script", &format!("@@{rule}"), |engine| {
                        let decision = engine.check_network_request(&request);
                        assert!(
                            !decision.should_block() && decision.exception.is_some(),
                            "{rule}"
                        );
                    });
                }
            }
        }
    }
    for line in [
        "/(track$|foo)/$xhr,removeparam=bar",
        "/(track$|foo)/$removeparam=/broken$script",
        "/bad[$removeparam=/a$|b]/",
        "/bad[$xhr,removeparam=/(a$)b]/",
    ] {
        for prefix in ["", "@@"] {
            let rule = format!("{prefix}{line}");
            assert!(
                parse_filter(&rule, false, Default::default()).is_err(),
                "{rule}"
            );
        }
    }
}

#[test]
fn completed_dollar_classes_before_modifier_text_keep_ordinary_rules() {
    for (class, included, excluded) in [
        ("[$]", "$", "a"),
        ("[a$]", "a$", "]"),
        ("[$a]", "a$", "]"),
        ("[0-9$]", "5$", "a"),
        (r"[\]$]", "]$", "a"),
        (r"[$\]]", "]$", "a"),
        (r"\$", "$", "]"),
        ("[]$]", "]$", "a"),
        ("[]a$]", "]a$", "x"),
        ("[^]$]", "a", "]$"),
        ("[^]a$]", "x", "]a$"),
        ("[[]$]]", "]$", "a"),
    ] {
        for text in [",removeparam=bar", ",removeparam,bar"] {
            for suffix in ["", "$script"] {
                let rule = format!("/(track|foo{class}price{text})/{suffix}");
                let mut cases = vec![
                    ("https://shop.test/track".to_owned(), true),
                    ("https://shop.test/other".to_owned(), false),
                ];
                for (chars, matched) in [(included, true), (excluded, false)] {
                    for c in chars.chars() {
                        cases.push((format!("https://shop.test/foo{c}price{text}"), matched));
                    }
                }
                check_lists(&rule, "", |engine| {
                    for (url, matched) in &cases {
                        let req = Request::new(url, "", "script", "GET").unwrap();
                        assert_eq!(
                            engine.check_network_request(&req).should_block(),
                            *matched,
                            "{rule} {url}"
                        );
                        if !suffix.is_empty() {
                            get(engine, url, None);
                        }
                    }
                });
                check_lists("*$script", &format!("@@{rule}"), |engine| {
                    for (url, matched) in &cases {
                        let req = Request::new(url, "", "script", "GET").unwrap();
                        let result = engine.check_network_request(&req);
                        assert_eq!(result.should_block(), !matched, "{rule} {url}");
                        assert_eq!(result.exception.is_some(), *matched, "{rule} {url}");
                    }
                });
            }
        }
    }
}

#[test]
fn consecutive_classes_and_escaped_dollars_keep_the_final_script_option() {
    let rule = r"/(foo[$]price,removeparam=bar|other\$price,removeparam,bar|end[0-9$]cost,removeparam=bar)/$script";
    check_lists(rule, "", |engine| {
        for path in [
            "foo$price,removeparam=bar",
            "other$price,removeparam,bar",
            "end$cost,removeparam=bar",
            "end5cost,removeparam=bar",
        ] {
            let url = format!("https://shop.test/{path}");
            let script = Request::new(&url, "", "script", "GET").unwrap();
            assert!(
                engine.check_network_request(&script).should_block(),
                "{url}"
            );
            get(engine, &url, None);
        }
    });
}

#[test]
fn complete_url_regexes_keep_character_classes_and_escaped_dollars() {
    for rule in [
        r"/[$]removeparam\.js$/$xhr",
        r"/[/$]removeparam\.js/$xhr",
        r"/\$removeparam\.js/$xhr",
        r"/[\$removeparam=id]removeparam\.js/$xhr",
    ] {
        let url = "https://shop.test/$removeparam.js";
        let request = Request::new(url, "", "xhr", "GET").unwrap();
        check_lists(rule, "", |engine| {
            assert!(
                engine.check_network_request(&request).should_block(),
                "{rule}"
            )
        });
        check_lists("*$xhr", &format!("@@{rule}"), |engine| {
            assert!(engine.check_network_request(&request).exception.is_some());
        });
    }
}

#[test]
fn query_domain_options_use_normalized_ip_and_underscore_keys() {
    let short = "[::1]";
    let long = "[0:0:0:0:0:0:0:1]";
    for (scope, host) in [
        (short, short),
        (short, long),
        (long, short),
        ("[2001:DB8::1]", "[2001:0db8:0:0:0:0:0:1]"),
        ("store_app.test", "STORE_APP.test."),
        ("STORE_App.test.", "sub.store_app.test"),
    ] {
        for option in ["domain", "from", "to"] {
            let (dest, source) = if option == "to" {
                (host, "source.test")
            } else {
                ("dest.test", host)
            };
            let base = format!("https://{dest}/");
            let source = format!("https://{source}/");
            let url = format!("{base}?track=1&state=S");
            let rule = format!("*$removeparam=track,{option}={scope}");
            assert!(
                parse_filter(&rule, false, Default::default()).is_ok(),
                "{rule}"
            );
            check_lists(&rule, "", |engine| {
                rewrite(
                    engine,
                    &url,
                    &source,
                    "xhr",
                    "GET",
                    Some(&format!("{base}?state=S")),
                );
                get(engine, "https://[::2]/?track=1", None);
            });
            check_lists("*$removeparam=track", &format!("@@{rule}"), |engine| {
                rewrite(engine, &url, &source, "xhr", "GET", None);
            });
            for restriction in [
                format!("*$removeparam,{option}=~{scope}"),
                format!("*$removeparam,{option}=other.test|{scope}"),
            ] {
                let expected = (!restriction.contains('~')).then_some(base.as_str());
                check_lists(&restriction, "", |engine| {
                    rewrite(engine, &url, &source, "xhr", "GET", expected);
                });
            }
        }
    }
    check_lists("*$removeparam,to=[::1]", "", |engine| {
        get(
            engine,
            "https://[0:0:0:0:0:0:0:1]/?track=1",
            Some("https://[0:0:0:0:0:0:0:1]/"),
        );
        let request = Request::new_preparsed(
            "https://[0:0:0:0:0:0:0:1]/?track=1",
            long,
            "",
            "xhr",
            true,
            "POST",
        );
        assert_eq!(
            engine
                .check_network_request(&request)
                .rewritten_url
                .as_deref(),
            Some("https://[0:0:0:0:0:0:0:1]/")
        );
    });
    check_lists(
        "*$removeparam,to=[::1]|[0:0:0:0:0:0:0:1]|other.test",
        "*$removeparam,badfilter,to=other.test|[::1]",
        |engine| {
            get(engine, "https://other.test/?code=K", None);
            get(engine, "https://[::1]/?code=K", None);
        },
    );
}

#[test]
fn malformed_ip_and_wildcard_domain_members_reject_the_whole_rule() {
    for bad in [
        "::1",
        "[::1",
        "[host]",
        "[::1]:80",
        "[::1].",
        "[]",
        "[::1::2]",
        "brand.*",
        "*.shop.test",
        "foo..test",
    ] {
        for option in ["domain", "from", "to"] {
            for marker in ["", "@@"] {
                let rule = format!("{marker}*$removeparam=track,{option}=store_app.test|~{bad}");
                assert!(
                    parse_filter(&rule, false, Default::default()).is_err(),
                    "{rule}"
                );
            }
        }
    }
}

#[test]
fn ip_party_checks_use_the_address_and_preserve_the_authority() {
    let short = "[::1]";
    let long = "[0:0:0:0:0:0:0:1]";
    for (dest, source, same) in [
        (short, short, true),
        (short, long, true),
        (long, short, true),
        (long, "[::2]", false),
        (short, "shop.test", false),
    ] {
        let base = format!("https://{dest}:8443/callback");
        let url = format!("{base}?code=K&state=S");
        let referer = format!("https://{source}:8443/");
        let expected = (!same).then_some(base.as_str());
        check_lists(
            "*$removeparam",
            "@@||[::1]:8443/callback?$removeparam,1p",
            |engine| {
                rewrite(engine, &url, &referer, "xhr", "POST", expected);
            },
        );
        check_lists("*$removeparam,3p", "", |engine| {
            rewrite(engine, &url, &referer, "xhr", "POST", expected);
        });
    }
    for (dest, source, same) in [
        ("[2001:db8::a]", "[2001:0DB8:0:0:0:0:0:000A]", true),
        ("[::ffff:192.0.2.1]", "[::ffff:c000:201]", true),
        ("192.0.2.1", "192.0.2.1", true),
        ("192.0.2.1.", "192.0.2.1", true),
        ("192.0.2.1", "192.0.2.2", false),
        ("192.0.2.1", "193.0.2.1", false),
        ("one.shop.test", "two.shop.test", true),
    ] {
        let request = Request::new(
            &format!("https://{dest}/"),
            &format!("https://{source}/"),
            "xhr",
            "GET",
        )
        .unwrap();
        assert_eq!(request.is_third_party, !same, "{dest} from {source}");
    }
}

#[test]
fn modifier_filenames_are_part_of_ordinary_patterns() {
    use crate::resources::{MimeType, Resource};
    let pattern = "||cdn.test/$removeparam.js";
    let req = Request::new("https://cdn.test/$removeparam.js", "", "script", "GET").unwrap();
    check_lists(&format!("{pattern}$script"), "", |engine| {
        assert!(engine.check_network_request(&req).should_block())
    });
    check_lists(
        "||cdn.test^$script",
        &format!("@@{pattern}$script"),
        |engine| assert!(engine.check_network_request(&req).exception.is_some()),
    );
    let mut engine = Engine::new_with_list_text(format!("{pattern}$script,redirect=nooptext"));
    engine.use_resources([Resource::simple("nooptext", MimeType::TextPlain, "")]);
    assert!(engine.check_network_request(&req).redirect.is_some());
    check_lists(&format!("{pattern}$removeparam=track"), "", |engine| {
        get(
            engine,
            "https://cdn.test/$removeparam.js?track=1&keep=2",
            Some("https://cdn.test/$removeparam.js?keep=2"),
        );
    });
}

#[test]
fn repeated_tokens_charge_the_same_bucket_only_once() {
    let rules = (0..60)
        .map(|n| format!("*$removeparam=repeat,image,domain=~d{n}.test\n"))
        .collect::<String>();
    check_lists(&rules, "*$removeparam=track", |engine| {
        for n in [18, 19, 250, 251] {
            let pad = "repeat.".repeat(n);
            get(
                engine,
                &format!("https://shop.test/?track=1&x={pad}"),
                Some(&format!("https://shop.test/?x={pad}")),
            );
        }
    });
}

#[test]
fn unusable_destination_buckets_cannot_reserve_regex_capacity() {
    let inactive = (0..128)
        .map(|n| format!("*$removeparam=/^p{n}=/,to=com\n"))
        .collect::<String>();
    check_lists(&inactive, "*$removeparam=/^code=/", |engine| {
        get(
            engine,
            "https://example.com/?code=K&p0=S",
            Some("https://example.com/?p0=S"),
        );
    });
    for line in ["*$removeparam=/^p0=/,to=com", "*$removeparam,to=CO.UK"] {
        assert!(
            parse_filter(line, false, Default::default()).is_err(),
            "{line}"
        );
    }
    check_lists("*$removeparam", "@@*$removeparam,to=CO.UK", |engine| {
        get(engine, "https://store.co.uk/?code=K", None);
    });
    // A host token or a literal key still makes this destination indexable.
    check_lists(
        "||example.com^$removeparam=/^p0=/,to=com",
        "*$removeparam=track,to=com",
        |engine| {
            get(
                engine,
                "https://example.com/?p0=1&track=2",
                Some("https://example.com/"),
            );
        },
    );
}

#[test]
fn backslashes_in_query_url_scopes_are_rejected_before_case_folding() {
    for prefix in ["", "@@"] {
        let line = format!(r"{prefix}||shop.test/\D*^$removeparam");
        assert!(
            parse_filter(&line, false, Default::default()).is_err(),
            "{line}"
        );
        check_lists(&line, "", |engine| {
            for path in ["123", "abc"] {
                get(
                    engine,
                    &format!("https://shop.test/{path}?code=K&state=S"),
                    None,
                );
            }
        });
    }
}

#[test]
fn partial_url_tokens_never_defeat_exceptions() {
    check_lists(
        "*$removeparam=state\n*$removeparam=login",
        "@@*login|$removeparam",
        |engine| {
            get(engine, "https://shop.test/?state=relogin", None);
        },
    );
    for (action, exception) in [("state", ""), ("state,important", "=state,important")] {
        check_lists(
            &format!("*$removeparam={action}\n*$removeparam=login"),
            &format!("@@*login?code=$removeparam{exception}"),
            |engine| {
                get(engine, "https://shop.test/relogin?code=K&state=S", None);
                get(
                    engine,
                    "https://shop.test/other?code=K&state=S",
                    Some("https://shop.test/other?code=K"),
                );
            },
        );
    }
    check_lists(
        "*login?code=$removeparam",
        "*$removeparam=login",
        |engine| {
            get(
                engine,
                "https://shop.test/relogin?code=K",
                Some("https://shop.test/relogin"),
            );
        },
    );
}

#[test]
fn ordinary_regexes_with_literal_modifier_names_still_block_and_allow() {
    for name in ["removeparam", "replace", "jsonprune"] {
        let pattern = format!(r"/\${name}\.js/$script");
        let url = format!("https://cdn.test/${name}.js");
        let req = Request::new(&url, "", "script", "GET").unwrap();
        check_lists(&pattern, "", |engine| {
            assert!(engine.check_network_request(&req).should_block(), "{name}");
        });
        check_lists("||cdn.test^$script", &format!("@@{pattern}"), |engine| {
            assert!(!engine.check_network_request(&req).should_block(), "{name}");
        });
    }
}

#[test]
fn unsafe_regexes_are_rejected_before_any_rewrite() {
    for rule in [
        "*$removeparam=/a**/",
        "*$removeparam=/^*/",
        "*$removeparam=/a+*/",
        "*$removeparam=/foo{1}{3}/",
        "*$removeparam=/a{ 2 }/",
        "*$removeparam=/(ab+)+/",
        "*$removeparam=/a*/",
        "*$removeparam=/a|/",
        r"*$removeparam=/\</",
        r"*$removeparam=/\>/",
        "*$removeparam=/[^]]/",
        "*$removeparam=/[]x]/",
        "*$removeparam=/[a-z]{1,300}0$/",
        "*$removeparam=/[a-z]{1,700}0$/",
        r"/\D+\?/$removeparam",
        r"/pay(?=\?)/$removeparam",
    ] {
        for prefix in ["", "@@"] {
            let line = format!("{prefix}{rule}");
            assert!(
                parse_filter(&line, false, Default::default()).is_err(),
                "{line}"
            );
            let engine = Engine::new_with_list_text(&line);
            get(&engine, "https://shop.test/123?code=K&state=S", None);
            get(&engine, "https://shop.test/pay?code=K&state=S", None);
        }
    }
}

#[test]
fn negative_method_scope_includes_every_other_method() {
    check_lists("*$removeparam", "@@*$removeparam,method=~GET", |engine| {
        let url = "https://shop.test/pay?state=S";
        get(engine, url, Some("https://shop.test/pay"));
        for method in [
            "POST", "HEAD", "PUT", "PATCH", "DELETE", "CONNECT", "OPTIONS", "PROPFIND",
        ] {
            rewrite(engine, url, "", "xhr", method, None);
        }
    });
}

#[test]
fn trailing_dns_dot_obeys_positive_and_negative_domains() {
    check_lists(
        "*$removeparam",
        "@@*$removeparam,to=SHOP.test.,1p",
        |engine| {
            for host in ["shop.test", "shop.test."] {
                rewrite(
                    engine,
                    &format!("https://{host}/?code=K"),
                    "https://shop.test/",
                    "xhr",
                    "GET",
                    None,
                );
            }
        },
    );
    check_lists(
        "*$removeparam,to=~shop.test",
        "@@*$removeparam,domain=site.test",
        |engine| {
            for url in [
                "https://shop.test/pay?code=K",
                "https://shop.test./pay?code=K",
            ] {
                rewrite(engine, url, "https://other.test/", "xhr", "GET", None);
            }
            rewrite(
                engine,
                "https://other.test/pay?code=K",
                "https://site.test./",
                "xhr",
                "GET",
                None,
            );
            rewrite(
                engine,
                "https://other.test/pay?code=K",
                "https://other.test/",
                "xhr",
                "GET",
                Some("https://other.test/pay"),
            );
        },
    );
}

#[test]
fn mixed_destinations_cannot_expand_an_action_to_a_public_suffix() {
    check_lists("*$removeparam=track,to=shop.test|com", "", |engine| {
        get(
            engine,
            "https://shop.test/?track=1",
            Some("https://shop.test/"),
        );
        get(engine, "https://unrelated.example.com/?track=1", None);
    });
}

#[test]
fn long_urls_still_apply_literal_actions_and_late_exceptions() {
    let padding = "aa.".repeat(300);
    check_lists(
        "*$removeparam=track",
        "@@*late=keep$removeparam",
        |engine| {
            get(
                engine,
                &format!("https://shop.test/?track=1&pad={padding}"),
                Some(&format!("https://shop.test/?pad={padding}")),
            );
            get(
                engine,
                &format!("https://shop.test/?track=1&pad={padding}&late=keep"),
                None,
            );
        },
    );
}

#[test]
fn compacting_repeated_url_tokens_preserves_the_scan_limit_and_late_exceptions() {
    check_lists(
        "*$removeparam=track",
        "@@&late=keep$removeparam",
        |engine| {
            // Four tokens precede the padding. The limit applies before deduplication.
            let pad = "aa.".repeat(crate::utils::MAX_URL_TOKENS - 4);
            let url = format!("https://shop.test/?track=1&x={pad}");
            get(engine, &url, Some(&format!("https://shop.test/?x={pad}")));
            get(engine, &format!("{url}aa"), None);
            get(engine, &format!("{url}*aa*"), None);

            // The extended scan must include the exception after 255 distinct words.
            let distinct = (0..300).map(|i| format!("word{i}.")).collect::<String>();
            let url = format!("https://shop.test/?track=1&x={distinct}");
            get(
                engine,
                &url,
                Some(&format!("https://shop.test/?x={distinct}")),
            );
            get(engine, &format!("{url}&late=keep"), None);
        },
    );
}

#[test]
fn nonmatching_candidates_count_toward_the_visit_limit() {
    let mut rules = String::from("||dest.test^$removeparam=track");
    for n in 0..1024 {
        rules.push_str(&format!("\n*$domain=site.test,removeparam=key{n},image"));
    }
    check_lists(&rules, "", |engine| {
        get(engine, "https://dest.test/?track=1", None);
    });
}

#[test]
fn incompatible_or_invalid_query_snapshots_leave_the_previous_engine_usable() {
    use crate::data_format::{HEADER_PREFIX_LENGTH, serialize_dat_file};
    use crate::engine::DeserializationError;
    let mut previous = Engine::new_with_list_text("*$removeparam=track");
    let data = Engine::new_with_list_text("*$removeparam=/abc/").serialize();
    // Exercise 32-bit big/little endian and the native-width opposite byte order.
    for (width, big) in [(32, 0), (32, 1), (64, 0), (64, 1)] {
        let mut incompatible = data.clone();
        incompatible[5..7].copy_from_slice(&[width, big]);
        if incompatible == data {
            continue;
        }
        assert_eq!(
            previous.deserialize(&incompatible),
            Err(DeserializationError::IncompatibleTarget)
        );
    }
    // Same-length replacement keeps the flatbuffer structure and the
    // recomputed checksum valid, but the selector must fail restoration.
    let mut payload = data[HEADER_PREFIX_LENGTH..].to_vec();
    let i = payload.windows(5).position(|w| w == b"/abc/").unwrap();
    payload[i..i + 5].copy_from_slice(b"/a**/");
    let invalid = serialize_dat_file(&payload);
    assert_eq!(
        previous.deserialize(&invalid),
        Err(DeserializationError::InvalidQuerySelector)
    );
    // SAFETY: the Vec owns stable, immutable bytes for the entire call.
    assert_eq!(
        unsafe { previous.deserialize_from_owner(invalid) },
        Err(DeserializationError::InvalidQuerySelector)
    );
    get(
        &previous,
        "https://dest.test/?track=1&abc=2",
        Some("https://dest.test/?abc=2"),
    );
}

#[test]
fn unused_or_disabled_expressions_do_not_consume_capacity() {
    let mut actions = String::from("*$removeparam=/^live=/\n");
    let mut disabled = String::new();
    for n in 0..128 {
        actions.push_str(&format!("*$removeparam=/^off{n}=/\n"));
        disabled.push_str(&format!(
            "*$removeparam=/^off{n}=/,badfilter\n@@*$removeparam=/^unused{n}=/\n"
        ));
    }
    check_lists(&actions, &disabled, |engine| {
        get(
            engine,
            "https://dest.test/?off0=x&live=y",
            Some("https://dest.test/?off0=x"),
        );
        #[cfg(feature = "debug-info")]
        assert!(
            engine
                .get_debug_info()
                .source_info
                .iter()
                .all(|s| s.parse_error == 0)
        );
    });
}

#[test]
fn operator_regexes_have_priority_across_subscriptions_and_restores() {
    let rules = |base| {
        (base..base + 64)
            .map(|n| format!("*$removeparam=/^remote{n}=/\n"))
            .collect::<String>()
    };
    let a = rules(0);
    let b = rules(64);
    for (first, last) in [(&a, &b), (&b, &a)] {
        let mut set = FilterSet::new(false);
        for source in [first, last] {
            set.add_filter_list(source.clone(), Default::default());
        }
        set.add_custom_filter_list("*$removeparam=/^z_operator=/".into(), Default::default());
        let engine = Engine::new_with_filter_set(set);
        #[cfg(feature = "debug-info")]
        assert_eq!(
            engine
                .get_debug_info()
                .source_info
                .iter()
                .map(|s| s.parse_error)
                .sum::<u32>(),
            1
        );
        let mut restored = Engine::default();
        restored.deserialize(&engine.serialize()).unwrap();
        for active in [&engine, &restored] {
            get(
                active,
                "https://dest.test/?remote0=1&z_operator=2&remote127=3",
                Some("https://dest.test/?remote127=3"),
            );
        }
    }
}

#[test]
fn unsupported_entity_scopes_never_run_on_the_remaining_literal_domains() {
    let rules = "*$removeparam=asc_source,to=store.test|brand.*\n*$removeparam=search_source,domain=site.test|search.*";
    check_lists(rules, "", |engine| {
        get(
            engine,
            "https://store.test/?asc_source=1&search_source=2",
            None,
        );
        #[cfg(feature = "debug-info")]
        assert_eq!(
            engine
                .get_debug_info()
                .source_info
                .iter()
                .map(|s| s.parse_error)
                .sum::<u32>(),
            2
        );
    });
}

thread_local! {
    pub(super) static SELECTOR_COMPILES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[test]
fn badfilter_collection_shares_validation_without_reserving_actions() {
    use crate::lists::FilterParser;
    for count in [128, 129] {
        for (word, directive) in [
            ("badfilter", false),
            ("a,badfilter,b", false),
            ("extraflag", true),
        ] {
            let rules = (0..count)
                .map(|i| {
                    let selector = format!("removeparam=/[a-z]{{1,32}}{word}=/");
                    let options = match (directive, i % 2) {
                        (false, _) => selector,
                        (true, 0) => format!("{selector},badfilter"),
                        (true, _) => format!("badfilter,{selector}"),
                    };
                    format!("||x{i}.test^${options}\n")
                })
                .collect::<String>();
            SELECTOR_COMPILES.set(0);
            let engine = Engine::new_with_list_text(rules.clone());
            assert_eq!(SELECTOR_COMPILES.take(), 1, "engine {count} {word}");
            let url = format!("https://x0.test/?a{word}=1&keep=2");
            get(
                &engine,
                &url,
                (!directive).then_some("https://x0.test/?keep=2"),
            );

            let mut parser = FilterParser::default();
            for line in rules.lines() {
                parser.note_disabled_query(line, Default::default());
            }
            assert!(SELECTOR_COMPILES.get() <= usize::from(directive));
            for line in rules.lines() {
                assert!(parser.parse(line, false, Default::default()).is_ok());
            }
            assert_eq!(SELECTOR_COMPILES.take(), 1, "offline {count} {word}");
        }
    }
}

#[test]
fn repeated_empty_matching_selectors_compile_once_before_a_usable_rule() {
    use crate::lists::FilterParser;
    let mut parser = FilterParser::default();
    SELECTOR_COMPILES.set(0);
    for _ in 0..64 {
        assert!(
            parser
                .parse(
                    "*$removeparam=/[a-z]{1,32}extraflag=|^$/",
                    false,
                    Default::default()
                )
                .is_err()
        );
    }
    assert!(
        parser
            .parse("/blocked.js", false, Default::default())
            .is_ok()
    );
    assert_eq!(SELECTOR_COMPILES.take(), 1);
}

#[test]
fn selector_errors_survive_reservation_and_capacity_checks() {
    use crate::filters::network::NetworkFilterError::{
        InvalidRemoveparamRegex, RemoveparamRegexLimit,
    };
    use crate::lists::FilterParseError;
    for (count, invalid_at) in [
        (127usize, 0),
        (128, 0),
        (129, 0),
        (129, 127),
        (129, 128),
        (129, 129),
    ] {
        let mut rules = (0..count)
            .map(|i| format!("*$removeparam=/^key{i}=/"))
            .collect::<Vec<_>>();
        rules.insert(invalid_at, "*$removeparam=/a**/".into());
        let mut set = FilterSet::new(false);
        set.add_filter_list(rules.join("\n"), Default::default());
        let mut invalid = 0;
        let mut capacity = 0;
        SELECTOR_COMPILES.set(0);
        let engine = Engine::new_with_filter_set_reporting(set, |_, failure| {
            assert_eq!(failure.option, Some("removeparam"));
            match failure.error {
                FilterParseError::Network(InvalidRemoveparamRegex) => invalid += 1,
                FilterParseError::Network(RemoveparamRegexLimit) => capacity += 1,
                _ => panic!("unexpected rejection"),
            }
        });
        assert_eq!(
            (invalid, capacity),
            (1, count.saturating_sub(128)),
            "{count} valid, invalid at {invalid_at}"
        );
        assert!(
            SELECTOR_COMPILES.take() <= count + 1,
            "recompiled a selector"
        );
        let last = count.min(128) - 1;
        get(
            &engine,
            &format!("https://shop.test/?key0=1&key{last}=2&key128=3"),
            Some("https://shop.test/?key128=3"),
        );
    }
}

#[test]
fn repeated_invalid_and_excess_selectors_do_not_recompile_when_the_cache_fills() {
    use crate::lists::FilterParser;

    let mut parser = FilterParser::default();
    for i in 0..128 {
        for line in [
            format!("*$removeparam=/^key{i}=/"),
            format!("@@*$removeparam=/^exempt{i}=/"),
        ] {
            assert!(parser.parse(&line, false, Default::default()).is_ok());
        }
    }
    SELECTOR_COMPILES.set(0);
    for _ in 0..20 {
        for rule in ["*$removeparam=/a**/", "*$removeparam=/^extra=/"] {
            assert!(parser.parse(rule, false, Default::default()).is_err());
        }
    }
    assert_eq!(SELECTOR_COMPILES.take(), 2);
}

#[test]
fn repeated_exception_selectors_compile_once_per_load() {
    let mut rules = String::new();
    for n in 0..6 {
        let domains = (0..40)
            .map(|i| format!("d{n}-{i}.test"))
            .collect::<Vec<_>>()
            .join("|");
        rules.push_str(&format!(
            "@@*$removeparam=/[a-z]{{1,32}}0$/,domain={domains}\n"
        ));
    }
    SELECTOR_COMPILES.set(0);
    let bytes = Engine::new_with_list_text(rules).serialize();
    let built = SELECTOR_COMPILES.replace(0);
    Engine::default().deserialize(&bytes).unwrap();
    assert_eq!((built, SELECTOR_COMPILES.take()), (1, 1));
}

#[test]
fn wildcard_scope_budget_preserves_the_entire_query_on_exhaustion() {
    let costly = format!("@@*{}b^$removeparam=code", "a".repeat(1024));
    check_lists("*$removeparam=code", &costly, |engine| {
        get(
            engine,
            &format!("https://shop.test/?code=K&x={}", "a".repeat(3000)),
            None,
        );
        get(
            engine,
            "https://shop.test/?code=K",
            Some("https://shop.test/"),
        );
    });
}

#[test]
fn cold_wildcard_scopes_do_not_compile_url_regexes() {
    let mut rules = String::from("*$removeparam=code\n");
    for i in 0..800 {
        rules.push_str(&format!("@@*abc{i}^*$removeparam=code\n"));
    }
    check_lists(&rules, "", |engine| {
        get(
            engine,
            "https://shop.test/?code=K",
            Some("https://shop.test/"),
        );
        get(engine, "https://shop.test/xabc799?code=K", None);
        #[cfg(feature = "debug-info")]
        assert_eq!(engine.borrow_regex_manager().get_compiled_regex_count(), 0);
    });
}

#[cfg(not(feature = "single-thread"))]
thread_local! {
    pub(super) static ON_SCOPE: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
    pub(super) static ON_SELECTOR: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
}

#[cfg(not(feature = "single-thread"))]
#[test]
fn a_paused_selector_does_not_stall_an_unrelated_blocking_check() {
    assert_query_does_not_stall("*$removeparam=/^key=/", &ON_SELECTOR);
}

#[cfg(not(feature = "single-thread"))]
#[test]
fn a_paused_wildcard_scope_does_not_stall_an_unrelated_blocking_check() {
    assert_query_does_not_stall("*dest*test^$removeparam=key", &ON_SCOPE);
}

#[cfg(not(feature = "single-thread"))]
type PauseHook = std::thread::LocalKey<std::cell::Cell<Option<Box<dyn FnOnce()>>>>;

#[cfg(not(feature = "single-thread"))]
fn assert_query_does_not_stall(rule: &str, hook: &'static PauseHook) {
    use std::sync::mpsc::channel;
    use std::time::Duration;
    let engine = Engine::new_with_list_text(format!("{rule}\n||cdn.test^$script"));
    let (entered, ready) = channel();
    let (resume, wait) = channel();
    std::thread::scope(|scope| {
        let engine = &engine;
        scope.spawn(move || {
            hook.set(Some(Box::new(move || {
                entered.send(()).unwrap();
                wait.recv_timeout(Duration::from_secs(5))
                    .expect("global manager still held while evaluating a query regex");
            })));
            get(
                engine,
                "https://dest.test/?key=abc",
                Some("https://dest.test/"),
            );
        });
        ready.recv_timeout(Duration::from_secs(5)).unwrap();
        let script = Request::new("https://cdn.test/script.js", "", "script", "GET").unwrap();
        assert!(engine.check_network_request(&script).should_block());
        resume.send(()).unwrap();
    });
}

// Run optimized with --ignored --nocapture. Keep wall-clock thresholds out
// of CI. The bounded grammar and the concurrency test above run on every build.
#[test]
#[ignore = "release timing probe"]
fn query_selector_latency() {
    use std::time::Instant;
    for (count, bytes, pattern) in [
        (128, 1001, "^tag"),
        (128, 1001, "[a-z]{1,32}"),
        (8, 7625, "[a-z]{1,32}"),
        (1, 7625, "[a-z]{1,32}"),
    ] {
        let mut rules = String::new();
        for n in 0..count {
            rules.push_str(&format!("*$removeparam=/{pattern}{n}$/\n"));
        }
        let engine = Engine::new_with_list_text(rules);
        #[cfg(feature = "debug-info")]
        assert_eq!(
            engine.get_debug_info().source_info[0].network_filter_count,
            count
        );
        let url = format!("https://shop.test/?x={}", "a".repeat(bytes - 2));
        let request = Request::new(&url, "", "xhr", "GET").unwrap();
        assert!(
            engine
                .check_network_request(&request)
                .rewritten_url
                .is_none()
        );
        let start = Instant::now();
        for _ in 0..500 {
            std::hint::black_box(engine.check_network_request(&request));
        }
        eprintln!(
            "{count} × /{pattern}N$/ on {bytes} bytes: {:?} per request",
            start.elapsed() / 500
        );
    }

    // Cold wildcard scopes with a simultaneous block. Use a fresh index,
    // then measure both requests from the same barrier on each trial.
    #[cfg(not(feature = "single-thread"))]
    {
        use std::sync::Barrier;
        let mut rules = String::from("||cdn.test^$script\n");
        for n in 0..800 {
            rules.push_str(&format!("*abc{n}^*$removeparam=code\n"));
        }
        let engine = Engine::new_with_list_text(rules);
        let bytes = engine.serialize();
        let query = Request::new("https://shop.test/?code=K", "", "xhr", "GET").unwrap();
        let script = Request::new("https://cdn.test/app.js", "", "script", "GET").unwrap();
        let mut queries = Vec::new();
        let mut blocks = Vec::new();
        for _ in 0..31 {
            let mut cold = Engine::default();
            cold.deserialize(&bytes).unwrap();
            let start = Barrier::new(2);
            std::thread::scope(|scope| {
                let job = scope.spawn(|| {
                    start.wait();
                    let now = Instant::now();
                    assert!(cold.check_network_request(&query).rewritten_url.is_none());
                    now.elapsed()
                });
                start.wait();
                let now = Instant::now();
                assert!(cold.check_network_request(&script).should_block());
                blocks.push(now.elapsed());
                queries.push(job.join().unwrap());
            });
        }
        queries.sort_unstable();
        blocks.sort_unstable();
        eprintln!(
            "800 cold wildcard scopes, median {:?}, concurrent block {:?} (max {:?})",
            queries[15], blocks[15], blocks[30]
        );
    }

    for prefix in ["", "@@"] {
        let mut rules = String::new();
        for n in 0..60 {
            let domains = (0..240)
                .map(|i| format!("d{n}-{i}.test"))
                .collect::<Vec<_>>()
                .join("|");
            rules.push_str(&format!(
                "{prefix}*$removeparam=/[a-z]{{1,32}}0$/,domain={domains}\n"
            ));
        }
        let bytes = Engine::new_with_list_text(rules).serialize();
        let mut engine = Engine::default();
        let start = Instant::now();
        for _ in 0..20 {
            engine.deserialize(&bytes).unwrap();
        }
        eprintln!(
            "restore 60 rules × 240 domains, prefix {prefix:?}: {:?}",
            start.elapsed() / 20
        );
    }
}
