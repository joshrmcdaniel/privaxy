//! One daemon, two callers. Use only a temporary configuration and loopback
//! origins. The background supervisor owns signals for the lifetime of this test.
#![cfg(all(unix, feature = "web"))]
#[allow(dead_code)]
mod support;

use futures::StreamExt;
use privaxy::{
    configuration::{Configuration, Filter, FilterGroup},
    ManagementError, PrivaxyHandle,
};
use privaxy_types::{
    auth::{ChangePasswordRequest, SetupRequest},
    filters::{FilterRequest, UpdateFilterRequest, UpdateFilterStatusRequest},
    settings::{DebugSettings, PacSettings, UpdateNetworkRequest},
    statistics::{HistoryEvent, HistoryQuery},
    userscripts::{
        AddUserScriptRequest, DeleteUserScriptRequest, RefreshUserScriptRequest,
        UpdateUserScriptEngineRequest, UpdateUserScriptRequest, UpdateUserScriptStatusRequest,
    },
    InclusionSettings,
};
use reqwest::{Client, Method};
use serde_json::{json, Value};
use std::{fs, os::unix::fs::PermissionsExt, time::Duration};
use support::{proxy_client, reply, wait_status, Fixture};
use tokio::{net::TcpListener, time::timeout};
use warp::Filter as _;

struct Admin {
    client: Client,
    web: String,
    key: String,
}

impl Admin {
    fn request(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        self.client
            .request(method, format!("{}/api/{path}", self.web))
            .header("X-Api-Key", &self.key)
    }

    async fn get(&self, path: &str) -> Value {
        self.request(Method::GET, path)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Value,
        status: u16,
    ) -> reqwest::Response {
        let response = self.request(method, path).json(&body).send().await.unwrap();
        assert_eq!(response.status(), status, "{path}");
        response
    }
}

#[tokio::test]
async fn direct_and_http_management_share_one_runtime() {
    // No external traffic. Reject outbound HTTPS CONNECTs locally while
    // exercising both release and catalog clients' offline behavior.
    let offline = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", offline.local_addr().unwrap());
    for name in ["HTTPS_PROXY", "https_proxy"] {
        std::env::set_var(name, &endpoint);
    }
    for name in ["NO_PROXY", "no_proxy"] {
        std::env::set_var(name, "127.0.0.1");
    }
    tokio::spawn(async move {
        while let Ok((stream, _)) = offline.accept().await {
            drop(stream);
        }
    });
    let (fixture, mut cfg) = Fixture::new().await;
    let other = fixture.second_ca().await;
    std::env::set_var("PRIVAXY_IP_ADDRESS", "127.0.0.1");
    std::env::set_var("PRIVAXY_FILTER_PATH", "filters");
    std::env::set_var("PRIVAXY_USERSCRIPT_PATH", "userscripts");
    cfg.auth.username = None;
    cfg.auth.password_hash = None;
    cfg.exclusions.clear();
    cfg.custom_filters = vec!["/blocked.js".into()];
    let cold = TcpListener::bind("127.0.0.1:0").await.unwrap();
    cfg.filters.push(Filter {
        enabled: true,
        title: "Cold".into(),
        group: FilterGroup::Ads,
        file_name: "cold.txt".into(),
        url: format!("http://{}/list", cold.local_addr().unwrap())
            .parse()
            .unwrap(),
    });
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
    cfg.network.proxy_port = proxy.local_addr().unwrap().port();
    cfg.network.web_port = web.local_addr().unwrap().port();
    cfg.save().await.unwrap();
    drop((proxy, web));
    let mut admin = Admin {
        client: Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap(),
        web: format!("http://127.0.0.1:{}", cfg.network.web_port),
        key: cfg.auth.api_key.clone(),
    };
    let handle = privaxy::start_with_handle().await.unwrap();
    wait_status(&admin.client, &admin.web, 200).await;
    let proxy = proxy_client(cfg.network.proxy_port);
    timeout(
        Duration::from_secs(10),
        cold_refresh(&handle, &cold, &proxy, &fixture),
    )
    .await
    .unwrap();
    wait_status(&proxy, "http://127.0.0.1:1/blocked.js", 403).await;

    accounts(&handle, &mut admin).await;
    assert_eq!(admin.get("version").await, json!(handle.version()));
    timeout(Duration::from_secs(10), offline_services(&handle, &admin))
        .await
        .unwrap();
    policy(&handle, &admin, &fixture, &cfg).await;
    settings_and_streams(&handle, &admin, &proxy).await;
    scripts(&handle, &admin).await;
    timeout(Duration::from_secs(15), remote_scripts(&handle, &admin))
        .await
        .unwrap();
    timeout(Duration::from_secs(15), filters(&handle, &admin, &proxy))
        .await
        .unwrap();

    let mut pac = handle.pac_settings().await.unwrap();
    pac.pac_enabled = !pac.pac_enabled;
    let expected = other.get_ca_certificate().await.unwrap().to_pem().unwrap();
    let (rotation, save, reload) = tokio::join!(
        handle.replace_ca(serde_json::from_value(json!(other)).unwrap()),
        handle.set_pac_settings(pac.clone()),
        handle.reload()
    );
    rotation.unwrap();
    save.unwrap();
    reload.unwrap().wait().await.unwrap();
    let saved = Configuration::read_from_home().await.unwrap();
    assert_eq!(saved.ca, other);
    assert_eq!(saved.network.pac_enabled, pac.pac_enabled);
    assert_eq!(handle.ca_certificate().await.unwrap(), expected);

    wait_status(&admin.client, &admin.web, 200).await;
    conditional_pac_saves(&handle, &admin).await;
    disabled_pac_allows_network_edits(&handle, &admin).await;
}

async fn conditional_pac_saves(h: &PrivaxyHandle, admin: &Admin) {
    let path = "settings/pac";
    admin
        .send(
            Method::PUT,
            path,
            json!({"pac_enabled":true, "pac_serve_mode":"web"}),
            204,
        )
        .await;
    let original = admin.get(path).await;
    let draft = json!({"expected":original, "pac_enabled":true, "pac_direct_fqdns":["draft.test"]});
    let mut current = h.pac_settings().await.unwrap();
    current.pac_enabled = false;
    h.set_pac_settings(current.clone()).await.unwrap();
    admin.send(Method::PUT, path, draft, 409).await;
    assert_eq!(h.pac_settings().await.unwrap(), current);
    assert!(h.pac_status().active_listener.is_none());

    // A concurrent change to a field hidden by the browser also conflicts.
    let mut draft =
        json!({"expected":current, "pac_enabled":false, "pac_direct_fqdns":["draft.test"]});
    current.pac_host_aliases = Some(vec!["new.test".into()]);
    h.set_pac_settings(current.clone()).await.unwrap();
    admin.send(Method::PUT, path, draft.clone(), 409).await;
    assert_eq!(h.pac_settings().await.unwrap(), current);

    // The comparison and publication must be serialized with other saves.
    draft["expected"] = admin.get(path).await;
    let mut second = draft.clone();
    second["pac_direct_fqdns"] = json!(["another.test"]);
    let (a, b) = tokio::join!(
        admin.request(Method::PUT, path).json(&draft).send(),
        admin.request(Method::PUT, path).json(&second).send(),
    );
    let winner = match (a.unwrap().status().as_u16(), b.unwrap().status().as_u16()) {
        (204, 409) => draft,
        (409, 204) => second,
        statuses => panic!("unexpected concurrent save results: {statuses:?}"),
    };
    let saved = admin.get(path).await;
    assert_eq!(saved["pac_direct_fqdns"], winner["pac_direct_fqdns"]);
    assert_eq!(saved["pac_host_aliases"], json!(["new.test"]));
    let script = h.export_pac().await.unwrap();
    assert!(script.contains(saved["pac_direct_fqdns"][0].as_str().unwrap()));
}

async fn disabled_pac_allows_network_edits(h: &PrivaxyHandle, admin: &Admin) {
    let valid = json!({"pac_enabled":true,"pac_serve_mode":"web",
        "pac_host_aliases":["local.test"],"pac_allowed_clients":["192.0.2.0/24"]});
    admin
        .send(Method::PUT, "settings/pac", valid.clone(), 204)
        .await;
    let url = format!("{}/proxy.pac", admin.web);
    wait_status(&admin.client, &url, 200).await;
    // Invalid edits must fail atomically even when combined with a disable.
    let saved = admin.get("settings/pac").await;
    let script = h.export_pac().await.unwrap();
    for (field, value) in [
        ("pac_direct_fqdns", json!(["invalid..test"])),
        ("pac_direct_cidrs", json!({"192.0.2.0": ""})),
        ("pac_host_aliases", json!(["bad..test"])),
    ] {
        let mut draft = saved.clone();
        draft["pac_enabled"] = json!(false);
        draft[field] = value;
        admin.send(Method::PUT, "settings/pac", draft, 422).await;
        assert_eq!(admin.get("settings/pac").await, saved);
        assert_eq!(h.export_pac().await.unwrap(), script);
        assert!(h.pac_status().error.is_none());
        assert_eq!(admin.client.get(&url).send().await.unwrap().status(), 200);
    }

    let mut cfg = Configuration::read_from_home().await.unwrap();
    cfg.network.pac_direct_fqdns = vec![" invalid..test ".into()];
    disable_rejected_pac(h, admin, &cfg).await;

    admin.send(Method::PUT, "settings/pac", valid, 204).await;
    cfg.network.pac_direct_fqdns.clear();
    cfg.network
        .pac_direct_cidrs
        .insert("192.0.2.0".into(), String::new());
    disable_rejected_pac(h, admin, &cfg).await;

    let mut network = admin.get("settings/network").await;
    network["gui_url"] = json!("http://ui.test");
    admin
        .send(Method::PUT, "settings/network", network, 204)
        .await;
    let saved = Configuration::read_from_home().await.unwrap().network;
    assert_eq!(saved.gui_url.as_deref(), Some("http://ui.test"));
    assert_eq!(saved.pac_direct_cidrs, cfg.network.pac_direct_cidrs);
    assert!(!saved.pac_enabled);
    assert!(h.pac_status().active_listener.is_none());
    assert!(h.pac_status().error.is_some());
    assert!(h.export_pac().await.is_err());
}

async fn disable_rejected_pac(h: &PrivaxyHandle, admin: &Admin, cfg: &Configuration) {
    let url = format!("{}/proxy.pac", admin.web);
    wait_status(&admin.client, &url, 200).await;
    cfg.save().await.unwrap();
    h.reload().await.unwrap().wait().await.unwrap();
    assert!(h.pac_status().error.is_some());
    wait_status(&admin.client, &url, 200).await;

    // The form round-trips the invalid rule. Disabling must withdraw both URLs.
    let mut form = admin.get("settings/pac").await;
    form["pac_enabled"] = json!(false);
    let expected = form.clone();
    // The browser omits listener policy, including on retries.
    for field in ["pac_serve_mode", "pac_host_aliases", "pac_allowed_clients"] {
        form.as_object_mut().unwrap().remove(field);
    }
    let mut changed = form.clone();
    changed["pac_proxy_host"] = json!("other.test:3128");
    admin.send(Method::PUT, "settings/pac", changed, 422).await;
    assert_eq!(admin.client.get(&url).send().await.unwrap().status(), 200);
    admin
        .send(Method::PUT, "settings/pac", form.clone(), 204)
        .await;
    assert_eq!(admin.get("settings/pac").await, expected);
    for path in ["proxy.pac", "wpad.dat"] {
        assert_eq!(
            admin
                .client
                .get(format!("{}/{path}", admin.web))
                .send()
                .await
                .unwrap()
                .status(),
            404
        );
    }
    assert!(h.export_pac().await.is_err());
    admin
        .send(Method::PUT, "settings/pac", form.clone(), 204)
        .await;
    assert_eq!(admin.get("settings/pac").await, expected);
    assert!(h.export_pac().await.is_err());
    form["pac_enabled"] = json!(true);
    admin
        .send(Method::PUT, "settings/pac", form.clone(), 422)
        .await;
    // Explicit edits while off must still reject new malformed rules.
    form["pac_enabled"] = json!(false);
    form["pac_direct_cidrs"] = json!({});
    form["pac_direct_fqdns"] = json!(["*..other.test"]);
    admin
        .send(Method::PUT, "settings/pac", form.clone(), 422)
        .await;
    form["pac_direct_fqdns"] = json!([]);
    form["pac_direct_cidrs"] = json!({"198.51.100.0":""});
    admin.send(Method::PUT, "settings/pac", form, 422).await;
    assert_eq!(admin.get("settings/pac").await, expected);
    assert_eq!(admin.client.get(url).send().await.unwrap().status(), 404);
}

async fn cold_refresh(h: &PrivaxyHandle, lists: &TcpListener, proxy: &Client, fixture: &Fixture) {
    // A cold cache miss returns *after* the manual download of the same URL.
    // The worker must publish and load the bytes that belong to the receipt.
    let (startup, _) = lists.accept().await.unwrap();
    let (result, _) = tokio::join!(h.refresh_filters(), async {
        reply(lists.accept().await.unwrap().0, "/fresh.js").await;
    });
    let refresh = result.unwrap();
    assert_eq!((refresh.summary.updated, refresh.summary.failed), (1, 0));
    reply(startup, "/stale.js").await;
    refresh.rebuild.wait().await.unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", origin.local_addr().unwrap());
    let site = tokio::spawn(warp::serve(warp::any().map(|| "ok")).incoming(origin).run());
    wait_status(proxy, &format!("{base}/fresh.js"), 403).await;
    assert_eq!(
        proxy
            .get(format!("{base}/stale.js"))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    let cache = fixture.home.join("filters/cold.txt");
    assert_eq!(fs::read_to_string(&cache).unwrap().trim(), "/fresh.js");

    // A concurrent disable wins. A stale refresh cannot replace the cache
    // or acknowledge rules that no longer belong in this engine.
    let (result, _) = tokio::join!(h.refresh_filters(), async {
        let (download, _) = lists.accept().await.unwrap();
        h.set_filter_status(vec![UpdateFilterStatusRequest {
            file_name: "cold.txt".into(),
            enabled: false,
        }])
        .await
        .unwrap()
        .wait()
        .await
        .unwrap();
        reply(download, "/ignored.js").await;
    });
    assert!(matches!(
        result.unwrap().rebuild.wait().await,
        Err(ManagementError::Apply(_))
    ));
    assert_eq!(fs::read_to_string(&cache).unwrap().trim(), "/fresh.js");
    assert_eq!(fs::read_dir(cache.parent().unwrap()).unwrap().count(), 1);
    h.delete_filter(FilterRequest::new(
        "Cold".into(),
        FilterGroup::Ads,
        format!("http://{}/list", lists.local_addr().unwrap())
            .parse()
            .unwrap(),
    ))
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
    site.abort();
}

async fn offline_services(h: &PrivaxyHandle, admin: &Admin) {
    let Err(ManagementError::Upstream(message)) = h.check_updates().await else {
        panic!("expected an offline release check");
    };
    let response = admin.send(Method::GET, "updates", Value::Null, 502).await;
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(
        response.json::<Value>().await.unwrap(),
        json!({"error":message})
    );

    assert!(h.catalog_filters().await.is_err());
    assert!(h.catalog_filter(1).await.is_err());
    assert!(h.catalog_tags().await.is_err());
    assert!(h.catalog_syntaxes().await.is_err());
    assert!(h.catalog_languages().await.is_err());
    assert!(h.catalog_licenses().await.is_err());
    for endpoint in [
        "list",
        "list/1",
        "tags",
        "syntaxes",
        "languages",
        "licenses",
    ] {
        let path = format!("filterlists/{endpoint}");
        let response = admin.send(Method::GET, &path, Value::Null, 500).await;
        assert!(response.json::<Value>().await.unwrap()["error"].is_string());
    }
}

async fn accounts(h: &PrivaxyHandle, admin: &mut Admin) {
    assert_eq!(admin.get("auth/status").await["setup_required"], true);
    assert_eq!(
        admin
            .request(Method::GET, "version")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let login = json!({"username":"fixture","password":"fixture password"});
    let setup = admin
        .send(Method::POST, "auth/setup", login.clone(), 201)
        .await;
    let session = setup.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    assert!(matches!(
        h.setup_account(SetupRequest {
            username: "other".into(),
            password: "different password".into()
        })
        .await,
        Err(ManagementError::Conflict(_))
    ));
    let status = admin
        .client
        .get(format!("{}/api/auth/status", admin.web))
        .header("cookie", session)
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(
        status,
        json!({"authenticated":true,"setup_required":false,"username":"fixture"})
    );
    let invalid = admin
        .client
        .get(format!("{}/api/auth/status", admin.web))
        .header("cookie", "privaxy_session=stale")
        .send()
        .await
        .unwrap();
    assert!(invalid.headers().contains_key("set-cookie"));
    let old = h.api_key().await.unwrap().api_key;
    assert!(old == admin.key);
    let rotated = h.rotate_api_key().await.unwrap();
    admin
        .send(Method::POST, "auth/rotate-api-key", json!({}), 401)
        .await;
    admin.key = rotated.api_key;
    assert!(admin.get("auth/api-key").await["api_key"] == admin.key);
    let next = admin
        .send(Method::POST, "auth/rotate-api-key", json!({}), 200)
        .await
        .json::<Value>()
        .await
        .unwrap();
    admin.key = next["api_key"].as_str().unwrap().to_owned();
    assert!(h.api_key().await.unwrap().api_key == admin.key);
    h.change_password(ChangePasswordRequest {
        current_password: "fixture password".into(),
        new_password: "new password".into(),
    })
    .await
    .unwrap();
    admin
        .send(Method::POST, "auth/login", login.clone(), 401)
        .await;
    admin
        .send(
            Method::POST,
            "auth/change-password",
            json!({"current_password":"new password","new_password":"fixture password"}),
            200,
        )
        .await;
    admin.send(Method::POST, "auth/login", login, 200).await;
    let logout = admin
        .send(Method::POST, "auth/logout", json!({}), 204)
        .await;
    assert!(logout.headers().contains_key("set-cookie"));
}

async fn policy(h: &PrivaxyHandle, admin: &Admin, fixture: &Fixture, cfg: &Configuration) {
    let blocked = "https://ca.example.test/blocked.js";
    let ca = h.ca_certificate().await.unwrap();
    h.validate_ca(serde_json::from_value(json!(cfg.ca)).unwrap())
        .await
        .unwrap();
    let https = Client::builder()
        .no_proxy()
        .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{}", cfg.network.proxy_port)).unwrap())
        .tls_certs_only([reqwest::Certificate::from_pem(&ca).unwrap()])
        .pool_max_idle_per_host(0)
        .timeout(Duration::from_secs(3))
        .build()
        .unwrap();
    wait_status(&https, blocked, 403).await;
    // Fail creation of the temporary file while leaving the existing config
    // readable. Privileged test runners can bypass Unix permissions.
    fs::set_permissions(&fixture.home, fs::Permissions::from_mode(0o500)).unwrap();
    if fs::write(fixture.home.join("probe"), "").is_err() {
        assert!(matches!(
            h.add_exclusion("ca.example.test".into()).await,
            Err(ManagementError::Save(_))
        ));
        admin
            .send(
                Method::PUT,
                "inclusions",
                json!({"include_only":true,"inclusions":[]}),
                500,
            )
            .await;
        assert_eq!(https.get(blocked).send().await.unwrap().status(), 403);
        assert!(h.exclusions().await.unwrap().is_empty());
        assert!(!h.inclusions().await.unwrap().include_only);
    }
    fs::set_permissions(&fixture.home, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        admin.get("exclusions/defaults").await,
        h.default_exclusions()
    );
    h.set_exclusions("  first.test \n".into()).await.unwrap();
    assert!(!h.add_exclusion("first.test".into()).await.unwrap().added);
    assert_eq!(admin.get("exclusions").await, "first.test");
    admin
        .send(Method::PUT, "exclusions", json!("second.test"), 202)
        .await;
    assert_eq!(h.exclusions().await.unwrap(), "second.test");
    h.set_inclusions(InclusionSettings {
        include_only: false,
        inclusions: vec![" *.EXAMPLE.test ".into()],
    })
    .await
    .unwrap();
    assert_eq!(
        admin.get("inclusions").await,
        json!({"include_only":false,"inclusions":["*.example.test"]})
    );
    h.ignore_tls_failure("ignored.test".into()).await.unwrap();
    admin
        .send(
            Method::POST,
            "tls-failures/ignore",
            json!("other.test"),
            202,
        )
        .await;
    assert_eq!(admin.get("tls-failures").await, json!(h.tls_failures()));
    assert_eq!(
        Configuration::read_from_home()
            .await
            .unwrap()
            .ignored_tls_failures
            .len(),
        2
    );
    let export = h.export_pac().await.unwrap();
    assert!(export.contains("PROXY 127.0.0.1:"));
    for path in ["proxy.pac", "wpad.dat"] {
        let url = format!("{}/{path}", admin.web);
        assert_eq!(admin.client.get(url).send().await.unwrap().status(), 404);
    }
    h.set_pac_settings(PacSettings {
        pac_enabled: true,
        pac_proxy_host: Some(" proxy.test:8181 ".into()),
        ..Default::default()
    })
    .await
    .unwrap();
    let expected = h.export_pac().await.unwrap();
    assert!(expected.contains("PROXY proxy.test:8181"));
    for path in ["proxy.pac", "wpad.dat"] {
        let response = admin
            .client
            .get(format!("{}/{path}", admin.web))
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.headers()["content-type"],
            "application/x-ns-proxy-autoconfig"
        );
        assert_eq!(response.text().await.unwrap(), expected);
    }
    assert_eq!(
        admin.get("settings/pac").await,
        json!(h.pac_settings().await.unwrap())
    );
    // A client using the old form must not switch listeners or clear the
    // proxy download policy when it saves a PAC edit.
    admin
        .send(
            Method::PUT,
            "settings/pac",
            json!({"pac_enabled":true, "pac_serve_mode":"proxy",
                "pac_allowed_clients":["127.0.0.1"], "pac_host_aliases":["router.test"]}),
            204,
        )
        .await;
    admin
        .send(
            Method::PUT,
            "settings/pac",
            json!({"pac_enabled":false}),
            204,
        )
        .await;
    assert!(!h.pac_settings().await.unwrap().pac_enabled);
    let saved = admin.get("settings/pac").await;
    assert_eq!(saved["pac_serve_mode"], "proxy");
    assert_eq!(saved["pac_allowed_clients"], json!(["127.0.0.1"]));
    assert_eq!(saved["pac_host_aliases"], json!(["router.test"]));
    let network = h.network_settings().await.unwrap();
    assert_eq!(admin.get("settings/network").await, json!(network));
    let invalid = UpdateNetworkRequest {
        bind_addr: network.bind_addr,
        proxy_port: 0,
        web_port: network.web_port,
        tls: false,
        gui_url: None,
        doh: None,
    };
    assert!(matches!(
        h.set_network_settings(invalid).await,
        Err(ManagementError::Invalid(_))
    ));
}

async fn settings_and_streams(h: &PrivaxyHandle, admin: &Admin, proxy: &Client) {
    let other = h.clone();
    other.set_blocking_enabled(false);
    assert!(!h.blocking_enabled());
    assert_eq!(admin.get("blocking-enabled").await, false);
    admin
        .send(Method::PUT, "blocking-enabled", json!(true), 204)
        .await;
    assert!(other.blocking_enabled());

    let mut debug = DebugSettings {
        log_excluded_messages: vec!["private fixture".into()],
        ..Default::default()
    };
    assert_eq!(
        h.set_debug_settings(debug.clone()).await.unwrap(),
        privaxy::SettingsChange::Applied
    );
    assert_eq!(
        admin.get("settings/debug").await,
        json!(h.debug_settings().await.unwrap())
    );
    log::info!(target:"privaxy", "private fixture");
    log::info!(target:"privaxy", "public fixture");
    assert!(!h
        .recent_logs()
        .iter()
        .any(|entry| entry.message == "private fixture"));
    let mut logs = Box::pin(h.watch_logs());
    timeout(Duration::from_secs(2), async {
        while let Some(entry) = logs.next().await {
            assert_ne!(entry.message, "private fixture");
            if entry.message == "public fixture" {
                return;
            }
        }
        panic!("log stream closed");
    })
    .await
    .unwrap();
    debug.log_excluded_messages.clear();
    h.set_debug_settings(debug).await.unwrap();

    let mut settings = h.statistics_settings().await.unwrap().config;
    settings.enabled = true;
    let saved = h.set_statistics_settings(settings.clone()).await.unwrap();
    assert!(saved.status.active);
    assert_eq!(
        admin.get("settings/statistics").await["config"],
        json!(saved.config)
    );
    let mut events = Box::pin(h.watch_requests());
    let mut stats = Box::pin(h.watch_statistics());
    assert_eq!(stats.next().await.unwrap(), h.statistics());
    let before = h.statistics().blocked_requests;
    let url = "http://127.0.0.1:1/blocked.js";
    wait_status(proxy, url, 403).await;
    let event = timeout(Duration::from_secs(1), events.next())
        .await
        .unwrap()
        .unwrap();
    assert!(event.is_request_blocked);
    assert_eq!(event.url, url);
    let changed = timeout(Duration::from_secs(2), stats.next())
        .await
        .unwrap()
        .unwrap();
    assert!(changed.blocked_requests > before);
    let snapshot = h.history(HistoryQuery::default()).await.unwrap();
    assert!(snapshot
        .requests
        .iter()
        .all(|row| row.domain.is_none() && row.client.is_none() && row.endpoint.is_none()));
    assert_eq!(
        admin.get("history").await["requests"],
        json!(snapshot.requests)
    );
    let mut history = Box::pin(h.watch_history(HistoryQuery::default()).unwrap());
    assert!(
        matches!(history.next().await,Some(HistoryEvent::Snapshot{snapshot}) if !snapshot.requests.is_empty())
    );
    settings.excluded_clients.push("127.0.0.1".parse().unwrap());
    admin
        .send(Method::PUT, "settings/statistics", json!(settings), 200)
        .await;
    wait_status(proxy, url, 403).await;
    assert!(timeout(Duration::from_millis(100), events.next())
        .await
        .is_err());
    h.clear_history().await.unwrap();
    assert_eq!(admin.get("history").await["requests"], json!([]));
    admin.send(Method::DELETE, "history", json!({}), 204).await;
    assert!(h
        .history(HistoryQuery::default())
        .await
        .unwrap()
        .requests
        .is_empty());
    admin
        .send(Method::GET, "history?limit=0", json!({}), 422)
        .await;
}

async fn scripts(h: &PrivaxyHandle, admin: &Admin) {
    let source =
        "// ==UserScript==\n// @name Original\n// @match <all_urls>\n// ==/UserScript==\nvoid 0;";
    let updated = source.replace("Original", "Edited");
    h.add_userscript(AddUserScriptRequest {
        body: Some(source.into()),
        url: None,
        enabled: true,
    })
    .await
    .unwrap();
    let scripts = h.userscripts().await.unwrap();
    assert_eq!(admin.get("userscripts").await, json!(scripts));
    let file = scripts.scripts[0].file_name.clone();
    admin
        .send(
            Method::PUT,
            "userscripts",
            json!([{"file_name":file,"enabled":false},{"file_name":"missing","enabled":true}]),
            422,
        )
        .await;
    assert!(h.userscripts().await.unwrap().scripts[0].enabled);
    h.set_userscript_status(vec![UpdateUserScriptStatusRequest {
        file_name: file.clone(),
        enabled: false,
    }])
    .await
    .unwrap();
    assert_eq!(
        admin.get("userscripts").await["scripts"][0]["enabled"],
        false
    );
    h.update_userscript(UpdateUserScriptRequest {
        file_name: file.clone(),
        body: updated.clone(),
    })
    .await
    .unwrap();
    assert_eq!(
        admin
            .request(Method::GET, &format!("userscripts/{file}/body"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        updated
    );
    admin
        .send(
            Method::PATCH,
            "userscripts",
            json!({"file_name":file,"body":source}),
            200,
        )
        .await;
    assert_eq!(h.userscript_body(&file).await.unwrap(), source);
    assert!(h
        .refresh_userscripts(RefreshUserScriptRequest { file_name: None })
        .await
        .unwrap()
        .is_empty());
    admin
        .send(
            Method::POST,
            "userscripts/update",
            json!({"file_name":file}),
            422,
        )
        .await;
    h.set_userscript_engine(UpdateUserScriptEngineRequest {
        enabled: Some(false),
        ..Default::default()
    })
    .await
    .unwrap();
    assert_eq!(admin.get("userscripts").await["enabled"], false);
    h.delete_userscript(DeleteUserScriptRequest { file_name: file })
        .await
        .unwrap();
    admin
        .send(Method::POST, "userscripts", json!({"body":source}), 201)
        .await;
    let file = h.userscripts().await.unwrap().scripts[0].file_name.clone();
    admin
        .send(
            Method::DELETE,
            "userscripts",
            json!({"file_name":file}),
            204,
        )
        .await;
    assert!(h.userscripts().await.unwrap().scripts.is_empty());
}

async fn remote_scripts(h: &PrivaxyHandle, admin: &Admin) {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/script.user.js", origin.local_addr().unwrap());
    let request = || AddUserScriptRequest {
        body: None,
        url: Some(url.clone()),
        enabled: true,
    };
    let body = "// ==UserScript==\n// @name Remote\n// @match <all_urls>\n// @version 1\n// ==/UserScript==\nvoid 0;";
    let newer = body.replace("@version 1", "@version 2");
    let (result, _) = tokio::join!(h.add_userscript(request()), async {
        reply(origin.accept().await.unwrap().0, body).await;
    });
    result.unwrap();
    let file = h.userscripts().await.unwrap().scripts[0].file_name.clone();
    let initial = h.userscript_body(&file).await.unwrap();
    let one = || RefreshUserScriptRequest {
        file_name: Some(file.clone()),
    };

    // A slow remote download must allow a listener restart to finish, and a
    // hand edit made while it runs must survive the rejected refresh.
    let (result, _) = tokio::join!(h.refresh_userscripts(one()), async {
        let (download, _) = origin.accept().await.unwrap();
        let mut config = Configuration::read_from_home().await.unwrap();
        config.userscripts.scripts[0].title = "Local".into();
        config.save().await.unwrap();
        let temporary = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = temporary.local_addr().unwrap().port();
        drop(temporary);
        let network = config.network;
        let original = network.proxy_port;
        for next in [port, original] {
            h.set_network_settings(UpdateNetworkRequest {
                bind_addr: network.bind_addr.clone(),
                proxy_port: next,
                web_port: network.web_port,
                tls: network.tls,
                gui_url: None,
                doh: None,
            })
            .await
            .unwrap();
            wait_status(&proxy_client(next), "http://127.0.0.1:1/blocked.js", 403).await;
        }
        reply(download, &newer).await;
    });
    assert!(matches!(result, Err(ManagementError::Conflict(_))));
    assert_eq!(h.userscript_body(&file).await.unwrap(), initial);
    assert_eq!(h.userscripts().await.unwrap().scripts[0].title, "Local");
    wait_status(&admin.client, &admin.web, 200).await;

    // A body-only edit keeps all TOML fields identical. A bulk update must
    // detect it as well, before writing any downloaded bodies.
    let edited = initial
        .replace("Remote", "Local")
        .replace("void 0", "void 1");
    let (response, _) = tokio::join!(
        admin.send(Method::POST, "userscripts/update", json!({}), 409),
        async {
            let (download, _) = origin.accept().await.unwrap();
            h.update_userscript(UpdateUserScriptRequest {
                file_name: file.clone(),
                body: edited.clone(),
            })
            .await
            .unwrap();
            reply(download, &newer).await;
        }
    );
    drop(response);
    assert_eq!(h.userscript_body(&file).await.unwrap(), edited);
    let (result, _) = tokio::join!(h.refresh_userscripts(one()), async {
        reply(origin.accept().await.unwrap().0, &newer).await;
    });
    assert!(matches!(
        result.unwrap()[0].outcome,
        privaxy_types::userscripts::RefreshOutcome::Updated { .. }
    ));
    assert_eq!(h.userscript_body(&file).await.unwrap().trim(), newer);
    h.delete_userscript(DeleteUserScriptRequest { file_name: file })
        .await
        .unwrap();
    drop(origin);
    assert!(matches!(
        h.add_userscript(request()).await,
        Err(ManagementError::Upstream(_))
    ));
    let failed = admin
        .send(Method::POST, "userscripts", json!(request()), 500)
        .await;
    assert!(failed.json::<Value>().await.unwrap()["error"]
        .as_str()
        .unwrap()
        .contains("download userscript"));
}

async fn filters(h: &PrivaxyHandle, admin: &Admin, proxy: &Client) {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = format!("http://{}/fresh.js", origin.local_addr().unwrap());
    let site = tokio::spawn(warp::serve(warp::any().map(|| "ok")).incoming(origin).run());
    let lists = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url: url::Url = format!("http://{}/primary", lists.local_addr().unwrap())
        .parse()
        .unwrap();
    let primary = FilterRequest::new("Primary".into(), FilterGroup::Ads, url.clone());
    let (added, _) = tokio::join!(h.add_filter(primary.clone()), async {
        reply(lists.accept().await.unwrap().0, "/previous.js").await;
    });
    added.unwrap().wait().await.unwrap();
    let current = h.filters().await.unwrap();
    assert_eq!(admin.get("filters").await, json!(current));
    assert_eq!(admin.get("filters/status").await, json!(h.filter_status()));
    admin
        .send(Method::POST, "filters", json!(primary), 409)
        .await;
    assert_eq!(
        admin.get("filters/failures").await,
        json!(h.filter_failures())
    );
    let file = current[0].file_name.clone();
    let patch = UpdateFilterRequest {
        old_file_name: file.clone(),
        title: "Renamed".into(),
        group: FilterGroup::Privacy,
        url: url.clone(),
    };
    let (edited, _) = tokio::join!(h.update_filter(patch), async {
        reply(lists.accept().await.unwrap().0, "/previous.js").await;
    });
    edited.unwrap().wait().await.unwrap();
    assert_eq!(admin.get("filters").await[0]["title"], "Renamed");
    let (response, _) = tokio::join!(
        admin.send(
            Method::PATCH,
            "filters",
            json!({"old_file_name":file,"title":"Primary","group":"Ads","url":url.as_str()}),
            200
        ),
        async {
            reply(lists.accept().await.unwrap().0, "/previous.js").await;
        }
    );
    drop(response);
    h.set_filter_status(vec![UpdateFilterStatusRequest {
        file_name: file,
        enabled: true,
    }])
    .await
    .unwrap()
    .wait()
    .await
    .unwrap();
    h.set_custom_filters(" /blocked.js \n".into())
        .await
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(
        h.custom_filters().await.unwrap(),
        admin.get("custom-filters").await
    );
    assert_eq!(proxy.get(&target).send().await.unwrap().status(), 200);

    // Add an uncached subscription on disk during the first download. The
    // updater must read that newer selection, so we control when it finishes.
    let (refresh, _) = tokio::join!(h.refresh_filters(), async {
        let (download, _) = lists.accept().await.unwrap();
        assert!(matches!(
            h.refresh_filters().await,
            Err(ManagementError::Conflict(_))
        ));
        admin
            .send(Method::POST, "filters/refresh", json!({}), 409)
            .await;
        let mut latest = Configuration::read_from_home().await.unwrap();
        latest.filters.push(Filter {
            enabled: true,
            title: "Slow".into(),
            group: FilterGroup::Privacy,
            file_name: "slow.txt".into(),
            url: url.join("/slow").unwrap(),
        });
        latest.save().await.unwrap();
        reply(download, "/fresh.js").await;
    });
    let refresh = refresh.unwrap();
    assert_eq!((refresh.summary.updated, refresh.summary.failed), (1, 0));
    let (delayed, _) = lists.accept().await.unwrap();
    let mut installed = Box::pin(refresh.rebuild.wait());
    assert!(futures::poll!(&mut installed).is_pending());
    // The original HTTP call could already have returned. A second download
    // must still be refused until the updater consumes this one.
    admin
        .send(Method::POST, "filters/refresh", json!({}), 409)
        .await;
    assert_eq!(proxy.get(&target).send().await.unwrap().status(), 200);
    reply(delayed, "/another.js").await;
    installed.await.unwrap();
    assert_eq!(proxy.get(&target).send().await.unwrap().status(), 403);

    // HTTP and legacy control clients identify a subscription by URL.
    // Reject ambiguous requests without removing either subscription.
    let mut saved = Configuration::read_from_home().await.unwrap();
    saved.filters.push(Filter {
        enabled: false,
        title: "Second".into(),
        group: FilterGroup::Ads,
        file_name: "second.txt".into(),
        url: url.clone(),
    });
    saved.save().await.unwrap();
    admin
        .send(Method::DELETE, "filters", json!(primary), 409)
        .await;
    assert_eq!(
        Configuration::read_from_home().await.unwrap().filters,
        saved.filters
    );
    // A unique URL still cannot relinquish its cache to a different source.
    let mut other = saved.filters.pop().unwrap();
    other.file_name = saved.filters[0].file_name.clone();
    other.url = url.join("/other").unwrap();
    other.enabled = true;
    saved.filters.push(other);
    saved.save().await.unwrap();
    admin
        .send(Method::DELETE, "filters", json!(primary), 409)
        .await;
    assert_eq!(
        Configuration::read_from_home().await.unwrap().filters,
        saved.filters
    );
    saved.filters.pop();
    saved.save().await.unwrap();

    h.delete_filter(primary)
        .await
        .unwrap()
        .wait()
        .await
        .unwrap();
    assert_eq!(proxy.get(&target).send().await.unwrap().status(), 200);
    let slow = FilterRequest::new(
        "Slow".into(),
        FilterGroup::Privacy,
        url.join("/slow").unwrap(),
    );
    admin
        .send(Method::DELETE, "filters", json!(slow), 204)
        .await;
    assert!(h.filters().await.unwrap().is_empty());
    // A subsequent reload must see the persisted edits.
    h.reload().await.unwrap().wait().await.unwrap();
    assert!(h.filters().await.unwrap().is_empty());
    site.abort();

    let mut debug = h.debug_settings().await.unwrap();
    debug.scriptlet_console_logging = true;
    assert_eq!(
        h.set_debug_settings(debug).await.unwrap(),
        privaxy::SettingsChange::ReloadRequested
    );
    let network = h.network_settings().await.unwrap();
    let next = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = next.local_addr().unwrap().port();
    let change = UpdateNetworkRequest {
        bind_addr: network.bind_addr,
        proxy_port: port,
        web_port: network.web_port,
        tls: network.tls,
        gui_url: None,
        doh: None,
    };
    drop(next);
    assert_eq!(
        h.set_network_settings(change).await.unwrap(),
        privaxy::SettingsChange::ReloadRequested
    );
    wait_status(&proxy_client(port), "http://127.0.0.1:1/blocked.js", 403).await;
}
