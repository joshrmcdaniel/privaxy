//! Fixed JSON examples from the pre-split APIs. Check both directions so
//! coordinated changes to the server and browser cannot hide a wire change.
use privaxy_types::{auth::*, version::*, *};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{from_value, json, to_value, Value};

fn round_trip<T: Serialize + DeserializeOwned>(expected: Value) {
    let parsed: T = from_value(expected.clone()).unwrap();
    assert_eq!(to_value(parsed).unwrap(), expected);
}

#[test]
fn common_responses_and_credentials() {
    round_trip::<ApiError>(json!({"error": "invalid host"}));
    round_trip::<InclusionSettings>(json!({"include_only":true,"inclusions":["*.example.test"]}));
    round_trip::<AddExclusionResponse>(json!({"added":false}));
    round_trip::<AuthStatusResponse>(
        json!({"authenticated":false,"setup_required":true,"username":null}),
    );
    round_trip::<LoginRequest>(json!({"username":"admin","password":"example"}));
    round_trip::<ChangePasswordRequest>(json!({"current_password":"one","new_password":"two"}));
    round_trip::<ApiKeyResponse>(json!({"api_key":"example"}));
    round_trip::<VersionResponse>(json!({"version":"0.8.2","project_url":"https://example.test"}));
    round_trip::<UpdateCheckResponse>(json!({"current_version":"0.8.1","latest_release":{
        "version":"0.8.2","url":"https://example.test/release"},"update_available":true,"checked_at":1700000000}));
}

#[test]
fn streams_keep_rfc3339_precision() {
    let timestamp = "2026-12-30T12:45:40.333050319Z";
    round_trip::<RequestEvent>(
        json!({"now":timestamp,"method":"GET","url":"https://example.test/","is_request_blocked":true}),
    );
    round_trip::<LogEvent>(
        json!({"now":timestamp,"level":"WARN","target":"privaxy","message":"fixture"}),
    );
    round_trip::<TlsFailureResponse>(
        json!({"host":"example.test","last_seen":timestamp,"count":2,"likely_pinning":true,"last_error":"fixture"}),
    );
}

#[test]
fn filter_groups_urls_and_failures() {
    use privaxy_types::filters::*;
    for name in ["Default", "Regional", "Ads", "Privacy", "Malware", "Social"] {
        round_trip::<FilterGroup>(json!(name));
        let group = from_value::<FilterGroup>(json!(name)).unwrap();
        assert_eq!(group.as_str(), name);
        assert_eq!(group.to_string(), name.to_ascii_lowercase());
    }
    let mut request =
        json!({"enabled":true,"title":"test","group":"Privacy","url":"https://example.test/list"});
    round_trip::<FilterRequest>(request.clone());
    round_trip::<Vec<FilterResponse>>(json!([{
        "enabled":true, "title":"test", "group":"Privacy", "url":"https://example.test/list",
        "file_name":"list.txt", "is_default":true
    }]));
    request["url"] = json!("invalid");
    assert!(from_value::<FilterRequest>(request).is_err());
    round_trip::<UpdateFilterRequest>(json!({"old_file_name":"old.txt","title":"test",
        "group":"Ads","url":"https://example.test/list"}));
    round_trip::<UpdateFilterStatusRequest>(json!({"enabled":false,"file_name":"list.txt"}));
    round_trip::<RefreshFiltersResponse>(json!({"updated":2,"failed":1}));
    round_trip::<FilterFailureResponse>(
        json!({"file_name":"list.txt","title":"test","url":"https://example.test/list",
        "group":"Ads","last_error":"unavailable","last_seen":"2026-12-30T12:45:40Z","count":1,"is_default":false}),
    );
    round_trip::<FilterStatusResponse>(
        json!({"response_rule_limit":100,"disabled_response_modifiers":["$replace"]}),
    );
}

#[test]
fn invalid_filter_urls_do_not_expose_subscription_tokens_in_errors() {
    use privaxy_types::filters::{FilterRequest, UpdateFilterRequest};
    // Warp can log deserialization errors. A malformed URL can still contain
    // a subscription token or credentials.
    let url = "https://invalid host/list?token=fixture-marker";
    let add = json!({"enabled":true,"title":"test","group":"Privacy","url":url});
    let edit = json!({"old_file_name":"old.txt","title":"test","group":"Privacy","url":url});
    for error in [
        from_value::<FilterRequest>(add).unwrap_err(),
        from_value::<UpdateFilterRequest>(edit).unwrap_err(),
    ] {
        assert!(!error.to_string().contains("fixture-marker"), "{error}");
    }
}

#[test]
fn userscript_switches_and_refresh_outcomes() {
    use privaxy_types::userscripts::*;
    round_trip::<UpdateUserScriptEngineRequest>(json!({"enabled":false}));
    round_trip::<UpdateUserScriptEngineRequest>(json!({"allow_private_network_requests":true}));
    round_trip::<RefreshUserScriptRequest>(json!({}));
    round_trip::<UpdateUserScriptStatusRequest>(json!({"file_name":"script.js","enabled":false}));
    round_trip::<UpdateUserScriptRequest>(json!({"file_name":"script.js","body":"test"}));
    round_trip::<DeleteUserScriptRequest>(json!({"file_name":"script.js"}));
    let add: AddUserScriptRequest = from_value(json!({"body":"test"})).unwrap();
    assert_eq!(
        to_value(add).unwrap(),
        json!({"body":"test","enabled":true})
    );
    let legacy: UserScriptsResponse = from_value(json!({"enabled":true, "scripts":[{
        "enabled":true,"file_name":"script.js","title":"test","matches":[],"grants":[],"no_frames":false
    }]})).unwrap();
    assert!(!legacy.allow_private_network_requests);
    assert!(legacy.scripts[0].warnings.is_empty());
    round_trip::<Vec<RefreshUserScriptResponse>>(json!([
        {"file_name":"a","title":"a","outcome":"updated","version":null},
        {"file_name":"b","title":"b","outcome":"already_current"},
        {"file_name":"c","title":"c","outcome":"failed","error":"unavailable"}
    ]));
}

#[test]
fn network_updates_distinguish_missing_and_empty() {
    use privaxy_types::settings::*;
    let mut input = json!({"bind_addr":"127.0.0.1","proxy_port":8100,"web_port":8200,"tls":false});
    round_trip::<UpdateNetworkRequest>(input.clone());
    let old: UpdateNetworkRequest = from_value(input.clone()).unwrap();
    assert_eq!(old.gui_url, None);
    assert_eq!(old.doh, None);
    let response: NetworkResponse = from_value(input.clone()).unwrap();
    assert_eq!(response.doh.mode, DohMode::Block);
    assert_eq!(response.gui_url, None);
    input["gui_url"] = json!("");
    input["doh"] = json!({"mode":"off"});
    round_trip::<UpdateNetworkRequest>(input.clone());
    let clear: UpdateNetworkRequest = from_value(input).unwrap();
    assert_eq!(clear.gui_url.as_deref(), Some(""));
    assert_eq!(clear.doh.unwrap().mode, DohMode::Off);
    round_trip::<DohConfig>(
        json!({"mode":"redirect","upstream":"https://resolver.test/query","extra_hosts":["dns.test"]}),
    );
}

#[test]
fn settings_defaults_and_explicit_ca_upload() {
    use privaxy_types::settings::*;
    let debug: DebugSettings = from_value(json!({})).unwrap();
    assert_eq!(
        to_value(debug).unwrap(),
        json!({"scriptlet_console_logging":false,"log_level":"info",
        "log_excluded_domains":[],"log_excluded_messages":[]})
    );
    let pac: PacSettings = from_value(json!({"pac_enabled":false})).unwrap();
    assert_eq!(
        to_value(pac).unwrap(),
        json!({"pac_enabled":false,"pac_proxy_host":null,
        "pac_direct_ips":[],"pac_direct_cidrs":{},"pac_direct_fqdns":[]})
    );
    for level in ["off", "error", "warn", "info", "debug", "trace"] {
        round_trip::<LogLevel>(json!(level));
    }
    round_trip::<CaRequest>(json!({"ca_certificate":"fixture","ca_private_key":"fixture-key"}));
    round_trip::<CaRequest>(json!({"ca_certificate_path":"cert","ca_private_key_path":"key"}));
}

#[test]
fn statistics_settings_keep_privacy_names_and_defaults() {
    use privaxy_types::statistics::*;
    for level in [
        "full",
        "hide_domains",
        "hide_domains_and_clients",
        "anonymous",
    ] {
        round_trip::<StatisticsPrivacy>(json!(level));
    }
    let defaults: StatisticsSettings = from_value(json!({})).unwrap();
    assert_eq!(
        to_value(defaults).unwrap(),
        json!({
            "enabled": false, "privacy": "hide_domains_and_clients", "retention_days": 7,
            "max_entries": 100000, "excluded_domains": [], "excluded_clients": [], "client_names": {}
        })
    );
    round_trip::<StatisticsSettings>(json!({
        "enabled": true, "privacy": "full", "retention_days": 14, "max_entries": 500,
        "excluded_domains": ["*.example.test"], "excluded_clients": ["192.0.2.1"],
        "client_names": {"2001:db8::1":"laptop"}
    }));
    for invalid in [
        json!({"excluded_clients":["example.test"]}),
        json!({"unknown":true}),
    ] {
        assert!(from_value::<StatisticsSettings>(invalid).is_err());
    }
}

#[test]
fn statistics_responses_require_core_settings_and_allow_extensions() {
    use privaxy_types::statistics::{HistoryStatus, StatisticsSettingsResponse};
    let response = json!({
        "status": HistoryStatus::default(),
        "config": {"enabled":true, "privacy":"full", "retention_days":14, "max_entries":500}
    });
    for key in ["enabled", "privacy", "retention_days", "max_entries"] {
        let mut incomplete = response.clone();
        incomplete["config"].as_object_mut().unwrap().remove(key);
        assert!(
            from_value::<StatisticsSettingsResponse>(incomplete).is_err(),
            "missing {key}"
        );
    }

    let mut extended = response;
    extended["config"]["future_setting"] = json!(true);
    let settings = from_value::<StatisticsSettingsResponse>(extended).unwrap();
    assert!(settings.config.enabled);
    assert!(settings.config.excluded_domains.is_empty());
    assert!(settings.config.excluded_clients.is_empty());
    assert!(settings.config.client_names.is_empty());
}

#[test]
fn live_rankings_are_objects_and_history_preserves_pairs_and_milliseconds() {
    use privaxy_types::statistics::*;
    let counts = json!({"proxied_requests":3,"blocked_requests":2,"modified_responses":1});
    let mut live = counts.clone();
    live["top_blocked_paths"] = json!({"example.test/ad": 2});
    live["top_clients"] = json!({"192.0.2.1": 3});
    let legacy: StatisticsEvent = from_value(live.clone()).unwrap();
    assert!(legacy.client_names.is_empty());
    live["client_names"] = json!({"192.0.2.1":"desktop"});
    round_trip::<StatisticsEvent>(live);

    let mut snapshot = json!({
        "status":{"active":true,"error":null,"dropped_events":0,"stored_requests":3,"database_bytes":10000},
        "totals":counts, "hourly":[[1700002800000_u64, counts]],
        "top_domains":[], "top_blocked_domains":[], "top_clients":[["192.0.2.1",3]],
        "requests":[{"id":7,"timestamp":1700002800123_u64,"domain":null,"client":"192.0.2.1","blocked":true}],
        "next_before":7
    });
    let legacy: HistoryResponse = from_value(snapshot.clone()).unwrap();
    assert!(legacy.client_names.is_empty());
    assert!(legacy.requests[0].endpoint.is_none());
    snapshot["client_names"] = json!({"192.0.2.1":"desktop"});
    snapshot["requests"][0]["endpoint"] = Value::Null;
    round_trip::<HistoryEvent>(json!({"type":"snapshot", "snapshot":snapshot}));
    round_trip::<HistoryEvent>(json!({"type":"error", "error":"worker unavailable"}));
}

#[test]
fn history_query_omits_unset_parameters_and_checks_bounds() {
    use privaxy_types::statistics::HistoryQuery;
    round_trip::<HistoryQuery>(json!({}));
    round_trip::<HistoryQuery>(json!({"hours": 24, "blocked": false, "before": 17, "limit": 50}));
    assert!(from_value::<HistoryQuery>(json!({"after":1})).is_err());
    for (hours, limit, ok) in [
        (0, 1, false),
        (1, 1, true),
        (8760, 200, true),
        (8761, 1, false),
        (1, 0, false),
        (1, 201, false),
    ] {
        let query = HistoryQuery {
            hours: Some(hours),
            limit: Some(limit),
            ..Default::default()
        };
        assert_eq!(query.validate().is_ok(), ok);
    }
}
