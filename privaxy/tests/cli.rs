//! Black-box CLI checks with real sockets, an isolated config and loopback origins.
#![cfg(unix)]
#[allow(dead_code)]
mod support;

use privaxy::configuration::{Configuration, DefaultFilters, Filter, FilterGroup};
use serde_json::{json, Value};
use std::{
    fs,
    os::unix::fs::{symlink, PermissionsExt},
    process::{Output, Stdio},
    time::Duration,
};
use support::{proxy_client, reply, wait_status, Fixture};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, UnixListener},
    process::Command,
    time::{sleep, timeout},
};

const WAIT: Duration = Duration::from_secs(15);

fn cli(f: &Fixture, args: &[&str]) -> Command {
    let mut cmd = Command::from(f.command());
    cmd.args(args).kill_on_drop(true);
    cmd
}

async fn run(mut cmd: Command, input: Option<&str>, code: i32) -> Output {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    if input.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(body) = input {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(body.as_bytes())
            .await
            .unwrap();
    }
    let result = timeout(WAIT, child.wait_with_output())
        .await
        .expect("CLI stalled")
        .unwrap();
    assert_eq!(
        result.status.code(),
        Some(code),
        "{cmd:?} stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(result.stderr.is_empty(), code == 0);
    if !matches!(code, 0 | 6) {
        assert!(result.stdout.is_empty());
    }
    result
}

async fn raw(f: &Fixture, args: &[&str]) -> Vec<u8> {
    run(cli(f, args), None, 0).await.stdout
}

async fn query(f: &Fixture, args: &[&str]) -> Value {
    let mut cmd = cli(f, args);
    cmd.arg("--json");
    let bytes = run(cmd, None, 0).await.stdout;
    assert_eq!(bytes.iter().filter(|&&c| c == b'\n').count(), 1);
    serde_json::from_slice(&bytes).unwrap()
}

async fn set(f: &Fixture, group: &str, settings: Value, code: i32) {
    run(
        cli(f, &[group, "set", "-"]),
        Some(&settings.to_string()),
        code,
    )
    .await;
}

async fn ready(f: &Fixture, port: u16, headless: bool) {
    timeout(WAIT, async {
        loop {
            if f.socket().exists() {
                let status = query(f, &["status"]).await;
                assert_eq!(status["headless"], headless);
                if status["proxy_address"] == format!("127.0.0.1:{port}") {
                    assert_eq!(status["proxy_ready"], true);
                    return;
                }
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("proxy not ready");
}

async fn offline_diagnostics(f: &Fixture) {
    let rules = concat!(
        "! https://user:secret@private.test/list\n",
        "||private.test/path?key=secret$privatetoken=secret\n",
        "@@||private.test^$removeparam=/secret/g\n",
        "||private.test^$replace=/secret/new/\n",
        "||private.test^$denyallow=secret.test,urlskip=1\n",
        "||private.test^$removeparam=/a**/\n",
    );
    let report = run(
        cli(f, &["filters", "diagnose", "-", "--json"]),
        Some(rules),
        0,
    )
    .await;
    let data: Value = serde_json::from_slice(&report.stdout).unwrap();
    assert_eq!(data["trusted"], false);
    assert_eq!(data["rejected"], 5);
    let groups = data["groups"].as_array().unwrap();
    assert!(groups.iter().any(|g| g["option"] == "redacted"));
    assert!(groups
        .iter()
        .any(|g| g["option"] == "denyallow" && g["lines"] == json!([5])));
    assert!(groups.iter().any(|g| g["category"] == "permission"));
    assert!(groups.iter().any(|g| g["category"] == "invalid_value"
        && g["option"] == "removeparam"
        && g["lines"] == json!([6])));
    assert!(groups
        .iter()
        .any(|g| g["exception"] == true && g["option"] == "removeparam"));

    let file = f.home.join("private-rules.txt");
    fs::write(&file, rules).unwrap();
    let text = raw(
        f,
        &["filters", "diagnose", file.to_str().unwrap(), "--trusted"],
    )
    .await;
    assert!(String::from_utf8_lossy(&text).contains("network=1  cosmetic=0  rejected=4"));
    let error = run(
        cli(f, &["filters", "diagnose", "-"]),
        Some("!#include https://private.test/secret"),
        1,
    )
    .await;
    for output in [report.stdout, text, error.stderr] {
        let output = String::from_utf8(output).unwrap();
        for marker in ["private", "secret", "urlskip", "https://"] {
            assert!(!output.contains(marker));
        }
    }
    assert_eq!(fs::read_to_string(file).unwrap(), rules);
}

async fn offline(f: &Fixture, cfg: &mut Configuration) {
    let blank = f.home.join("blank");
    fs::create_dir(&blank).unwrap();
    for (args, code) in [
        (&["status", "--json"][..], 3),
        (&["pac", "export"], 3),
        (&["ca", "export"], 3),
        (&["config", "check"], 1),
        (&["blocking", "off"], 3),
        (&["--"], 2),
        (&["--json"], 2),
        (&["--headless", "status"], 2),
        (&["--version", "--headless"], 2),
        (&["--help"], 0),
        (&["--version"], 0),
    ] {
        let mut cmd = cli(f, args);
        cmd.env("PRIVAXY_BASE_PATH", &blank)
            .env_remove("PRIVAXY_CONTROL_SOCKET");
        run(cmd, None, code).await;
    }
    assert_eq!(fs::read_dir(blank).unwrap().count(), 0);

    let path = f.home.join("config");
    let marker = "sensitive-invalid-value";
    let err = run(
        cli(f, &["account", "setup", "admin", "--password", marker]),
        None,
        2,
    )
    .await;
    assert!(!String::from_utf8_lossy(&err.stderr).contains(marker));
    fs::write(&path, format!("key = {marker}")).unwrap();
    offline_diagnostics(f).await;
    let err = run(cli(f, &["config", "check"]), None, 1).await;
    assert!(!String::from_utf8_lossy(&err.stderr).contains(marker));
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        format!("key = {marker}")
    );

    cfg.auth = Default::default();
    cfg.save().await.unwrap();
    let legacy = fs::read(&path).unwrap();
    assert_eq!(query(f, &["config", "check"]).await, json!({"valid":true}));
    assert_eq!(fs::read(&path).unwrap(), legacy);
    assert!(!f.socket().parent().unwrap().exists());
    assert!(!f.home.join("statistics.redb").exists());
    let mut invalid = cfg.clone();
    invalid.network.proxy_port = invalid.network.web_port;
    invalid.save().await.unwrap();
    run(cli(f, &["config", "check"]), None, 1).await;
    let mut invalid = cfg.clone();
    invalid.network.pac_direct_fqdns.push("bad..test".into());
    invalid.save().await.unwrap();
    run(cli(f, &["config", "check"]), None, 1).await;
    cfg.save().await.unwrap();

    // A second URL must never be concatenated into the first by the URL
    // parser. Invalid files fail locally, even with no daemon running.
    let source = f.home.join("invalid-url");
    fs::write(
        &source,
        "http://127.0.0.1:1/first?key=one\nhttp://127.0.0.1:1/second?key=two\n",
    )
    .unwrap();
    fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).unwrap();
    for args in [
        &["userscripts", "add"][..],
        &["filters", "add", "--title", "Private", "--group", "Ads"],
        &[
            "filters", "update", "a.txt", "--title", "Private", "--group", "Ads",
        ],
    ] {
        let mut cmd = cli(f, args);
        cmd.arg("--url-file").arg(&source);
        let err = run(cmd, None, 2).await;
        assert!(!String::from_utf8_lossy(&err.stderr).contains("key="));
    }

    let mock = f.home.join("mock.sock");
    let listener = UnixListener::bind(&mock).unwrap();
    for (response, code) in [
        ("{\"version\":99,\"kind\":\"future\"}\n", 4),
        ("{\"version\":1,\"kind\":\"ok\",\"data\":\"partial\"}", 4),
        ("{\"version\":1,\"kind\":\"error\",\"data\":{\"code\":\"unauthorized\",\"message\":\"denied\"}}\n", 1),
        ("", 5),
    ] {
        let cmd = cli(f, &["pac", "export", "--timeout", "1"]);
        mock_reply(&listener, cmd, response, code).await;
    }
    for (args, data) in [
        (&["status"][..], json!({})),
        (
            &["status"],
            json!({"headless":true, "proxy_ready":true, "proxy_address":null, "failed_lists":0, "blocking_enabled":true}),
        ),
        (
            &["status"],
            json!({"headless":true, "proxy_ready":false, "proxy_address":"127.0.0.1:1234", "failed_lists":0, "blocking_enabled":true}),
        ),
        (&["ca", "export"], json!(false)),
        (&["pac", "export"], Value::Null),
        (&["account", "api-key"], json!({"api_key":123})),
        (&["logs"], json!([{}])),
        (&["filters", "refresh"], json!({"failed":0})),
        (
            &["userscripts", "refresh"],
            json!([{"file_name":"a","title":"A","outcome":"unknown"}]),
        ),
        (&["stats", "settings"], json!({"config":{},"status":{}})),
        (&["blocking"], json!("false")),
        (&["history", "clear"], json!({"ok":true})),
    ] {
        let response = format!("{}\n", json!({"version":1,"kind":"ok","data":data}));
        for machine in [false, true] {
            let mut cmd = cli(f, args);
            if machine {
                cmd.arg("--json");
            }
            mock_reply(&listener, cmd, &response, 4).await;
        }
    }
    assert_eq!(fs::read(&path).unwrap(), legacy);
}

async fn mock_reply(listener: &UnixListener, mut cmd: Command, response: &str, code: i32) {
    let address = listener.local_addr().unwrap();
    cmd.env("PRIVAXY_CONTROL_SOCKET", address.as_pathname().unwrap());
    let (_, connection) = tokio::join!(run(cmd, None, code), async {
        let (stream, _) = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
        let mut stream = BufReader::new(stream);
        let mut request = String::new();
        stream.read_line(&mut request).await.unwrap();
        stream.write_all(response.as_bytes()).await.unwrap();
        if !response.is_empty() {
            stream.shutdown().await.unwrap();
        }
        stream
    });
    drop(connection);
}

async fn account(f: &Fixture) {
    let current = f.home.join("current");
    let next = f.home.join("next");
    fs::write(&current, "first fixture password\r\n").unwrap();
    fs::write(&next, "second fixture password\n").unwrap();
    let setup = [
        "account",
        "setup",
        "operator",
        "--password-file",
        current.to_str().unwrap(),
    ];
    fs::set_permissions(&current, fs::Permissions::from_mode(0o644)).unwrap();
    run(cli(f, &setup), None, 2).await;
    for path in [&current, &next] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let alias = f.home.join("alias");
    symlink(&current, &alias).unwrap();
    let mut via_link = setup;
    via_link[4] = alias.to_str().unwrap();
    run(cli(f, &via_link), None, 2).await;
    assert_eq!(query(f, &["account"]).await["setup_required"], true);
    assert_eq!(query(f, &setup).await, Value::Null);
    run(cli(f, &setup), None, 1).await;
    raw(
        f,
        &[
            "account",
            "password",
            "--current-password-file",
            current.to_str().unwrap(),
            "--new-password-file",
            next.to_str().unwrap(),
        ],
    )
    .await;
    let key = query(f, &["account", "api-key"]).await;
    let rotated = query(f, &["account", "rotate-api-key"]).await;
    assert!(key["api_key"].is_string() && key != rotated);
    assert!(rotated == query(f, &["account", "api-key"]).await);
    let saved = Configuration::read_from_home().await.unwrap();
    assert!(saved
        .auth
        .verify_credentials("operator", "second fixture password"));
    for args in [&["account"][..], &["status"], &["logs"]] {
        let text = query(f, args).await.to_string();
        assert!(!text.contains("fixture password"));
        assert!(!text.contains(&saved.auth.api_key));
        assert!(!text.contains(saved.auth.password_hash.as_ref().unwrap()));
    }
}

async fn pac(f: &Fixture, port: u16) {
    let first = raw(f, &["pac", "export"]).await;
    assert!(String::from_utf8_lossy(&first).contains("FindProxyForURL"));
    let original = query(f, &["pac", "settings"]).await;
    set(
        f,
        "pac",
        json!({"pac_serve_mode":"proxy","pac_enabled":true}),
        0,
    )
    .await;
    let active = query(f, &["pac", "status"]).await;
    assert_eq!(active["active_listener"], "proxy");
    assert_eq!(active["configured_mode"], "proxy");
    assert_eq!(active["advertised_proxy"], format!("127.0.0.1:{port}"));
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(WAIT)
        .build()
        .unwrap();
    for path in ["proxy.pac", "wpad.dat"] {
        let response = http
            .get(format!("http://127.0.0.1:{port}/{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.bytes().await.unwrap(), first);
    }
    assert_eq!(raw(f, &["pac", "export"]).await, first);
    set(
        f,
        "pac",
        json!({"pac_enabled":false,"expected": original}),
        1,
    )
    .await;
    assert_eq!(query(f, &["pac"]).await["pac_enabled"], true);
    set(f, "pac", json!({"pac_direct_fqdns":["bad..test"]}), 1).await;
    set(f, "pac", json!({"pac_enabled":false}), 0).await;
    assert_eq!(query(f, &["pac"]).await["pac_serve_mode"], "proxy");
    assert_eq!(raw(f, &["pac", "export"]).await, first);
    if cfg!(target_os = "linux") {
        // Make a real socket connection fail before any response can be printed.
        let path = f.socket();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        // SAFETY: geteuid has no preconditions. Root may bypass mode bits.
        if unsafe { libc::geteuid() } != 0 {
            run(cli(f, &["pac", "export"]), None, 3).await;
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[tokio::test]
async fn shell_administration() {
    let (mut f, mut cfg) = Fixture::new().await;
    offline(&f, &mut cfg).await;
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = proxy.local_addr().unwrap().port();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    cfg.filters.push(Filter {
        enabled: true,
        title: "Cold".into(),
        group: FilterGroup::Ads,
        file_name: "cold.txt".into(),
        url: format!(
            "http://{}/cold?key=private-list-marker",
            origin.local_addr().unwrap()
        )
        .parse()
        .unwrap(),
    });
    cfg.network.proxy_port = port;
    cfg.network.web_port = web.local_addr().unwrap().port();
    // A disappearing config mount should fail a cache read without panicking
    // or recreating the base directory. No server is running yet.
    let missing = f.home.join("missing-mount");
    std::env::set_var("PRIVAXY_BASE_PATH", &missing);
    let result = cfg.filters[0].get_contents(&reqwest::Client::new()).await;
    std::env::set_var("PRIVAXY_BASE_PATH", &f.home);
    assert!(matches!(
        result,
        Err(privaxy::configuration::ConfigurationError::DirectoryNotFound)
    ));
    assert!(!missing.exists());
    cfg.save().await.unwrap();
    drop(proxy);
    let mut server = f.command();
    let offline = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", offline.local_addr().unwrap());
    server
        .env("HTTPS_PROXY", &endpoint)
        .env("https_proxy", &endpoint)
        .env("RUST_LOG", "privaxy=info");
    tokio::spawn(async move {
        while let Ok((stream, _)) = offline.accept().await {
            drop(stream);
        }
    });
    if cfg!(feature = "web") {
        server.arg("--headless");
    }
    f.launch(&mut server);
    cold_start(&f, port, &origin).await;
    private_filter_title(&f, &origin).await;
    filter_identity(&f, &origin).await;
    filters_and_scripts(&f, &origin).await;
    account(&f).await;
    pac(&f, port).await;
    policies(&f, port).await;
    for args in [
        &["updates"][..],
        &["filterlists", "get", "2"],
        &["filterlists", "tags"],
    ] {
        run(cli(&f, args), None, 1).await;
    }
    let pem = ca(&f).await;
    let new_port = reload_and_move(&f, port).await;
    f.stop().await;
    drop(web);
    raw(&f, &["config", "check"]).await;
    f.launch(&mut f.command());
    ready(&f, new_port, !cfg!(feature = "web")).await;
    assert_eq!(raw(&f, &["ca", "export"]).await, pem);
    assert_eq!(query(&f, &["account"]).await["username"], "operator");
    assert_eq!(query(&f, &["custom-filters"]).await, "/reloaded-signal.js");
    assert_eq!(
        query(&f, &["stats", "settings"]).await["config"]["retention_days"],
        3
    );
    #[cfg(feature = "web")]
    compare_web(&f).await;
    f.stop().await;
}

async fn cold_start(f: &Fixture, port: u16, origin: &TcpListener) {
    let (initial, _) = timeout(WAIT, origin.accept()).await.unwrap().unwrap();
    let status = query(f, &["status"]).await;
    assert_eq!(status["proxy_ready"], false);
    assert_eq!(status["failed_lists"], 0);
    drop(initial);
    ready(f, port, true).await;
    assert_eq!(query(f, &["status"]).await["failed_lists"], 1);
    let failures = query(f, &["filters", "failures"]).await;
    assert_eq!(failures[0]["file_name"], "cold.txt");
    assert_eq!(failures[0]["url"], "[redacted]");
    assert!(!failures.to_string().contains("private-list-marker"));
    let text = String::from_utf8(raw(f, &["filters", "failures"]).await).unwrap();
    assert!(text.contains("cold.txt"));
    assert!(!text.contains("private-list-marker"));
    assert!(query(f, &["filters"]).await[0]["url"]
        .as_str()
        .unwrap()
        .contains("private-list-marker"));
    let refresh = ["filters", "refresh", "--json", "--timeout", "1"];
    let (_, stalled) = tokio::join!(run(cli(f, &refresh), None, 5), async {
        let (stream, _) = timeout(WAIT, origin.accept()).await.unwrap().unwrap();
        // A ready proxy using the previous engine cannot satisfy this refresh.
        assert_eq!(query(f, &["status"]).await["proxy_ready"], true);
        stream
    });
    reply(stalled, "/installed.js").await;
    wait_status(&proxy_client(port), "http://127.0.0.1:1/installed.js", 403).await;
    assert_eq!(query(f, &["status"]).await["failed_lists"], 0);
    let (failed, _) = tokio::join!(
        run(cli(f, &["filters", "refresh", "--json"]), None, 6),
        async {
            drop(timeout(WAIT, origin.accept()).await.unwrap().unwrap());
        }
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&failed.stdout).unwrap(),
        json!({"failed":1,"updated":0})
    );
    let (ok, _) = tokio::join!(query(f, &["filters", "refresh"]), async {
        let (stream, _) = timeout(WAIT, origin.accept()).await.unwrap().unwrap();
        reply(stream, "/changed.js").await;
    });
    assert_eq!(ok, json!({"failed":0,"updated":1}));
    // The CLI must return only once the newly downloaded rule is live.
    assert_eq!(
        proxy_client(port)
            .get("http://127.0.0.1:1/changed.js")
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    run(
        cli(f, &["filters", "disable", "cold.txt", "missing.txt"]),
        None,
        1,
    )
    .await;
    assert_eq!(query(f, &["filters"]).await[0]["enabled"], true);
    raw(f, &["filters", "delete", "cold.txt"]).await;
}

async fn private_filter_title(f: &Fixture, origin: &TcpListener) {
    // A blank web title uses the original spelling, while parsing the URL
    // inserts a slash before the query. Both forms contain the same secret.
    let marker = "private-title-marker";
    let title = format!("http://{}?key={marker}", origin.local_addr().unwrap());
    let url = url::Url::parse(&title).unwrap();
    assert_ne!(title, url.as_str());
    let args = [
        "filters",
        "add",
        "--title",
        &title,
        "--url",
        url.as_str(),
        "--group",
        "Ads",
    ];
    tokio::join!(raw(f, &args), async {
        let (stream, _) = timeout(WAIT, origin.accept()).await.unwrap().unwrap();
        reply(stream, "/local-list.js").await;
    });
    let (failure, _) = tokio::join!(run(cli(f, &["filters", "refresh"]), None, 6), async {
        let (stream, _) = timeout(WAIT, origin.accept()).await.unwrap().unwrap();
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        while line != "\r\n" {
            line.clear();
            assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
        }
        stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    });
    assert!(!String::from_utf8_lossy(&failure.stderr).contains(marker));
    for args in [
        &["filters", "failures"][..],
        &["filters", "failures", "--json"],
        &["logs"],
    ] {
        let output = String::from_utf8(raw(f, args).await).unwrap();
        assert!(
            !output.contains(marker),
            "{args:?} included a subscription token"
        );
        if args[0] == "filters" {
            assert!(output.contains("404"));
        }
    }
    let lists = query(f, &["filters"]).await;
    assert_eq!(lists[0]["title"], title);
    assert_eq!(lists[0]["url"], url.as_str());
    let name = lists[0]["file_name"].as_str().unwrap();
    // A cache hit cannot repair a failed refresh. A successful fallback
    // download after a cache miss can.
    raw(f, &["reload"]).await;
    assert_eq!(query(f, &["status"]).await["failed_lists"], 1);
    fs::rename(f.home.join("filters").join(name), f.home.join("old-list")).unwrap();
    tokio::join!(raw(f, &["reload"]), async {
        let (stream, _) = timeout(WAIT, origin.accept()).await.unwrap().unwrap();
        reply(stream, "/recovered.js").await;
    });
    assert_eq!(query(f, &["status"]).await["failed_lists"], 0);
    assert_eq!(query(f, &["filters", "failures"]).await, json!([]));
    raw(f, &["filters", "delete", name]).await;
}

async fn filter_identity(f: &Fixture, origin: &TcpListener) {
    // Legacy or manually edited configurations can have two names for one URL.
    let mut config = Configuration::read_from_home().await.unwrap();
    let url = format!("http://{}/shared", origin.local_addr().unwrap());
    for file in ["first.txt", "second.txt"] {
        config.filters.push(Filter {
            enabled: false,
            title: file.into(),
            group: FilterGroup::Privacy,
            file_name: file.into(),
            url: url.parse().unwrap(),
        });
    }
    config.save().await.unwrap();
    raw(f, &["filters", "delete", "first.txt"]).await;
    let saved = Configuration::read_from_home().await.unwrap();
    assert_eq!(saved.filters, config.filters[1..]);
    run(cli(f, &["filters", "delete", "first.txt"]), None, 1).await;
    raw(f, &["filters", "delete", "second.txt"]).await;

    config.filters[1].file_name = "first.txt".into();
    config.filters[1].url.set_path("/other");
    let mut distinct = config.filters[0].clone();
    distinct.file_name = "distinct.txt".into();
    distinct.url.set_path("/distinct");
    config.filters.push(distinct);
    config.save().await.unwrap();
    for args in [
        &["config", "check"][..],
        &["filters", "delete", "first.txt"],
        &["filters", "enable", "distinct.txt", "first.txt"],
        &["filters", "disable", "first.txt"],
        &[
            "filters",
            "update",
            "first.txt",
            "--title",
            "New",
            "--group",
            "Ads",
            "--url",
            &url,
        ],
    ] {
        let error = run(cli(f, args), None, 1).await;
        let message = String::from_utf8_lossy(&error.stderr);
        assert!(
            message.contains("conflict") || message.contains("Duplicate filter"),
            "{message}"
        );
    }
    assert_eq!(
        Configuration::read_from_home().await.unwrap().filters,
        config.filters
    );
    // A duplicate introduced during a download must not receive the staged
    // contents. The next refresh should skip this shared cache entirely.
    let cache = f.home.join("filters/first.txt");
    fs::write(&cache, "/cached.js").unwrap();
    config.filters[0].enabled = true;
    config.filters[1].file_name = "second.txt".into();
    config.save().await.unwrap();
    let refresh = ["filters", "refresh", "--json"];
    let (error, _) = tokio::join!(run(cli(f, &refresh), None, 1), async {
        let (stream, _) = timeout(WAIT, origin.accept()).await.unwrap().unwrap();
        config.filters[1].file_name = "first.txt".into();
        config.save().await.unwrap();
        reply(stream, "/must-not-be-installed.js").await;
    });
    assert!(String::from_utf8_lossy(&error.stderr).contains("changed during refresh"));
    let failed = run(cli(f, &refresh), None, 6).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&failed.stdout).unwrap(),
        json!({"failed":1,"updated":0})
    );
    assert_eq!(fs::read_to_string(&cache).unwrap(), "/cached.js");
    assert!(query(f, &["filters", "failures"]).await[0]["last_error"]
        .as_str()
        .unwrap()
        .contains("Duplicate filter filename"));
    config.filters[1].enabled = true;
    config.save().await.unwrap();
    let failed = run(cli(f, &refresh), None, 6).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&failed.stdout).unwrap(),
        json!({"failed":2,"updated":0})
    );
    assert_eq!(query(f, &["status"]).await["failed_lists"], 2);
    let failures = query(f, &["filters", "failures"]).await;
    assert_eq!(failures.as_array().unwrap().len(), 2);
    assert_ne!(failures[0]["title"], failures[1]["title"]);
    config.filters[1].enabled = false;
    config.filters[1].file_name = "second.txt".into();
    config.save().await.unwrap();
    raw(f, &["reload"]).await;
    assert_eq!(query(f, &["status"]).await["failed_lists"], 0);
    assert_eq!(query(f, &["filters", "failures"]).await, json!([]));
    config.filters[0].enabled = false;
    let builtin = DefaultFilters::new().file_names().pop_first().unwrap();
    config.filters[1].file_name = builtin.clone();
    config.save().await.unwrap();
    run(cli(f, &["filters", "delete", &builtin]), None, 1).await;
    assert_eq!(
        Configuration::read_from_home().await.unwrap().filters,
        config.filters
    );
    config.filters.clear();
    config.save().await.unwrap();
}

async fn filters_and_scripts(f: &Fixture, origin: &TcpListener) {
    let token = "private-subscription-marker";
    let url = format!("http://{}/local?key={token}", origin.local_addr().unwrap());
    let source = f.home.join("subscription");
    fs::write(&source, format!("{url}\r\n")).unwrap();
    fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).unwrap();
    let path = source.to_str().unwrap();
    let serve = |body| async move {
        let (stream, _) = timeout(WAIT, origin.accept()).await.unwrap().unwrap();
        reply(stream, body).await;
    };
    let add = [
        "filters",
        "add",
        "--title",
        "Local",
        "--group",
        "privacy",
        "--url-file",
        path,
    ];
    tokio::join!(raw(f, &add), serve("/first.js"));
    let duplicate = run(cli(f, &add), None, 1).await;
    assert!(!String::from_utf8_lossy(&duplicate.stderr).contains(token));
    // A manually changed URL can leave the original cache name occupied.
    let saved = Configuration::read_from_home().await.unwrap();
    let mut moved = saved.clone();
    moved.filters[0].url.set_path("/moved");
    moved.save().await.unwrap();
    let collision = run(cli(f, &add), None, 1).await;
    assert!(String::from_utf8_lossy(&collision.stderr).contains("conflict"));
    assert_eq!(
        Configuration::read_from_home().await.unwrap().filters,
        moved.filters
    );
    saved.save().await.unwrap();
    let lists = query(f, &["filters"]).await;
    let name = lists[0]["file_name"].as_str().unwrap();
    let edit = [
        "filters",
        "update",
        name,
        "--title",
        "Renamed",
        "--group",
        "Ads",
        "--url-file",
        path,
    ];
    tokio::join!(raw(f, &edit), serve("/second.js"));
    raw(f, &["filters", "disable", name]).await;
    let updated = query(f, &["filters"]).await;
    assert_eq!(updated[0]["enabled"], false);
    assert_eq!(updated[0]["title"], "Renamed");
    raw(f, &["filters", "enable", name]).await;
    assert!(query(f, &["filters", "status"]).await["response_rule_limit"].is_number());
    raw(f, &["filters", "delete", name]).await;
    assert_eq!(query(f, &["filters"]).await, json!([]));

    let source =
        "// ==UserScript==\n// @name Installed\n// @match <all_urls>\n// ==/UserScript==\nvoid 0;";
    run(
        cli(f, &["userscripts", "add", "--file", "-"]),
        Some(source),
        0,
    )
    .await;
    let scripts = query(f, &["userscripts"]).await;
    let name = scripts["scripts"][0]["file_name"].as_str().unwrap();
    assert_eq!(
        raw(f, &["userscripts", "source", name]).await,
        source.as_bytes()
    );
    raw(f, &["userscripts", "disable", name]).await;
    ambiguous_scripts(f, name, source).await;
    let edited = source.replace("Installed", "Edited");
    run(
        cli(f, &["userscripts", "update", name, "-"]),
        Some(&edited),
        0,
    )
    .await;
    raw(f, &["userscripts", "enable", name]).await;
    raw(
        f,
        &[
            "userscripts",
            "engine",
            "--allow-private-network-requests",
            "false",
        ],
    )
    .await;
    assert_eq!(
        query(f, &["userscripts"]).await["scripts"][0]["title"],
        "Edited"
    );
    raw(f, &["userscripts", "delete", name]).await;
    tokio::join!(
        async { raw(f, &["userscripts", "add", "--url-file", path]).await },
        serve(source)
    );
    let scripts = query(f, &["userscripts"]).await;
    let name = scripts["scripts"][0]["file_name"].as_str().unwrap();
    raw(f, &["userscripts", "disable", name]).await;
    assert_eq!(query(f, &["userscripts", "refresh"]).await, json!([]));
    tokio::join!(
        async { raw(f, &["userscripts", "refresh", name]).await },
        serve(source)
    );
    raw(f, &["userscripts", "enable", name]).await;
    let (failure, _) = tokio::join!(
        run(cli(f, &["userscripts", "refresh", "--json"]), None, 6),
        async {
            drop(timeout(WAIT, origin.accept()).await.unwrap().unwrap());
        }
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&failure.stdout).unwrap()[0]["outcome"],
        "failed"
    );
    assert!(!String::from_utf8_lossy(&failure.stdout).contains(token));
    assert!(!query(f, &["logs"]).await.to_string().contains(token));
    raw(f, &["userscripts", "delete", name]).await;
}

async fn ambiguous_scripts(f: &Fixture, name: &str, source: &str) {
    let mut config = Configuration::read_from_home().await.unwrap();
    let mut other = config.userscripts.scripts[0].clone();
    other.title = "Second".into();
    other.enabled = true;
    other.url = Some("http://127.0.0.1:1/duplicate.user.js".parse().unwrap());
    config.userscripts.scripts.push(other);
    config.save().await.unwrap();
    let edited = source.replace("Installed", "Replacement");
    for args in [
        &["config", "check"][..],
        &["userscripts", "enable", name],
        &["userscripts", "disable", name],
        &["userscripts", "source", name],
        &["userscripts", "refresh", name],
        &["userscripts", "update", name, "-"],
        &["userscripts", "delete", name],
    ] {
        let input = (args[1] == "update").then_some(edited.as_str());
        let error = run(cli(f, args), input, 1).await;
        let message = String::from_utf8_lossy(&error.stderr);
        assert!(
            message.contains("conflict") || message.contains("Duplicate userscript"),
            "{message}"
        );
    }
    let refresh = run(cli(f, &["userscripts", "refresh", "--json"]), None, 6).await;
    let rows: Value = serde_json::from_slice(&refresh.stdout).unwrap();
    assert_eq!(rows[0]["outcome"], "failed");
    assert!(rows[0]["error"]
        .as_str()
        .unwrap()
        .contains("Duplicate userscript filename"));
    assert_eq!(
        Configuration::read_from_home().await.unwrap().userscripts,
        config.userscripts
    );
    config.userscripts.scripts.pop();
    config.save().await.unwrap();
    assert_eq!(
        raw(f, &["userscripts", "source", name]).await,
        source.as_bytes()
    );
}

async fn policies(f: &Fixture, port: u16) {
    let rules = "! tab\tinside a comment\n127.0.0.1\tblocked.test";
    run(cli(f, &["custom-filters", "set", "-"]), Some(rules), 0).await;
    let exported = raw(f, &["custom-filters"]).await;
    assert_eq!(exported, rules.as_bytes());
    run(
        cli(f, &["custom-filters", "set", "-"]),
        Some(std::str::from_utf8(&exported).unwrap()),
        0,
    )
    .await;
    assert_eq!(query(f, &["custom-filters"]).await, rules);
    assert_eq!(query(f, &["blocking", "off"]).await, false);
    assert_eq!(query(f, &["blocking", "on"]).await, true);
    run(cli(f, &["exclusions", "set", "-"]), Some("skip.test\n"), 0).await;
    assert_eq!(
        query(f, &["exclusions", "add", "skip.test"]).await["added"],
        false
    );
    assert_eq!(
        query(f, &["tls-failures", "exclude", "pinned.test"]).await["added"],
        true
    );
    raw(f, &["tls-failures", "ignore", "other.test"]).await;
    assert!(query(f, &["exclusions", "defaults"]).await.is_string());
    set(
        f,
        "inclusions",
        json!({"include_only":true,"inclusions":["Only.test"]}),
        0,
    )
    .await;
    let inclusions = query(f, &["inclusions"]).await;
    assert_eq!(inclusions["inclusions"], json!(["only.test"]));
    set(
        f,
        "inclusions",
        json!({"include_only":false,"inclusions":[]}),
        0,
    )
    .await;
    let mut debug = query(f, &["debug"]).await;
    debug["log_level"] = json!("debug");
    debug["log_excluded_domains"] = json!(["redacted.test"]);
    set(f, "debug", debug.clone(), 0).await;
    set(f, "debug", json!({"log_level":"off"}), 2).await;
    assert_eq!(query(f, &["debug"]).await, debug);

    let mut stats = query(f, &["stats", "settings"]).await;
    stats["config"]["enabled"] = json!(true);
    stats["config"]["retention_days"] = json!(3);
    stats["config"]["client_names"] = json!({"127.0.0.1":"Local"});
    set(f, "stats", stats.clone(), 0).await;
    assert_eq!(
        query(f, &["stats", "settings"]).await["config"],
        stats["config"]
    );
    run(
        cli(f, &["custom-filters", "set", "-"]),
        Some("/from-cli.js\n"),
        0,
    )
    .await;
    for args in [
        &["requests", "--follow"][..],
        &["stats", "--watch"],
        &["history", "--watch"],
        &["logs", "--follow"],
    ] {
        let mut child = cli(f, args)
            .arg("--json")
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let ready = timeout(WAIT, lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&ready).unwrap(),
            json!({"kind":"ready"})
        );
        if args[0] == "requests" {
            wait_status(&proxy_client(port), "http://127.0.0.1:1/from-cli.js", 403).await;
        }
        let line = timeout(WAIT, lines.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let event: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(event["kind"], "event");
        if args[0] == "requests" {
            assert_eq!(event["data"]["is_request_blocked"], true);
        }
        child.kill().await.unwrap();
    }
    assert!(
        query(f, &["stats"]).await["blocked_requests"]
            .as_u64()
            .unwrap()
            > 0
    );
    raw(f, &["history", "clear"]).await;
    assert_eq!(
        query(f, &["history", "--hours", "24", "--limit", "1"]).await["requests"],
        json!([])
    );
}

async fn ca(f: &Fixture) -> Vec<u8> {
    let before = raw(f, &["ca", "export"]).await;
    let pair = f.second_ca().await;
    let certificate = pair.get_ca_certificate().await.unwrap().to_pem().unwrap();
    let cert = f.home.join("cert");
    fs::write(&cert, &certificate).unwrap();
    let key = f.home.join("key");
    let private = pair
        .get_ca_private_key()
        .await
        .unwrap()
        .private_key_to_pem_pkcs8()
        .unwrap();
    fs::write(&key, private).unwrap();
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    let mut args = [
        "ca",
        "validate",
        "--cert",
        cert.to_str().unwrap(),
        "--key",
        key.to_str().unwrap(),
    ];
    raw(f, &args).await;
    assert_eq!(raw(f, &["ca", "export"]).await, before);
    args[1] = "replace";
    raw(f, &args).await;
    assert_eq!(raw(f, &["ca", "export"]).await, certificate);
    certificate
}

async fn reload_and_move(f: &Fixture, port: u16) -> u16 {
    let proxy = proxy_client(port);
    for (cli_reload, rule) in [(true, "/reloaded-cli.js"), (false, "/reloaded-signal.js")] {
        let mut saved = Configuration::read_from_home().await.unwrap();
        saved.custom_filters = vec![rule.to_string()];
        saved.save().await.unwrap();
        if cli_reload {
            assert_eq!(query(f, &["reload"]).await, "reload_requested");
        } else {
            f.signal("-HUP");
        }
        wait_status(&proxy, &format!("http://127.0.0.1:1{rule}"), 403).await;
        ready(f, port, true).await;
    }
    let current = query(f, &["network"]).await;
    let new = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let next = json!({"bind_addr":"127.0.0.1","proxy_port":new,"web_port":current["web_port"],
        "tls":false,"gui_url":"http://console.test","doh":{"mode":"off"}});
    set(f, "network", next, 0).await;
    ready(f, new, true).await;
    let saved = query(f, &["network"]).await;
    assert_eq!(saved["gui_url"], "http://console.test");
    assert_eq!(saved["doh"]["mode"], "off");
    assert_eq!(saved["pac_serve_mode"], "proxy");
    new
}

#[cfg(feature = "web")]
async fn compare_web(f: &Fixture) {
    let cfg = Configuration::read_from_home().await.unwrap();
    let base = format!("http://127.0.0.1:{}", cfg.network.web_port);
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(WAIT)
        .build()
        .unwrap();
    wait_status(&client, &base, 200).await;
    let endpoint = |path: &str| format!("{base}/api/{path}");
    for (path, args) in [
        ("version", &["version"][..]),
        ("blocking-enabled", &["blocking"]),
        ("settings/network", &["network"]),
        ("settings/pac", &["pac", "settings"]),
        ("settings/debug", &["debug"]),
        ("filters", &["filters"]),
        ("filters/status", &["filters", "status"]),
        ("userscripts", &["userscripts"]),
        ("custom-filters", &["custom-filters"]),
        ("inclusions", &["inclusions"]),
        ("exclusions", &["exclusions"]),
        ("tls-failures", &["tls-failures"]),
    ] {
        let web: Value = client
            .get(endpoint(path))
            .header("X-Api-Key", &cfg.auth.api_key)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(query(f, args).await, web, "{path}");
    }
    let invalid = json!({"include_only":true,"inclusions":["bad host"]});
    let rejected = client
        .put(endpoint("inclusions"))
        .header("X-Api-Key", &cfg.auth.api_key)
        .json(&invalid)
        .send()
        .await
        .unwrap();
    assert_eq!(rejected.status(), 422);
    set(f, "inclusions", invalid, 1).await;
    assert_eq!(query(f, &["inclusions"]).await["include_only"], false);
    set(
        f,
        "pac",
        json!({"pac_enabled":true, "pac_serve_mode":"web"}),
        0,
    )
    .await;
    let script = raw(f, &["pac", "export"]).await;
    for path in ["proxy.pac", "wpad.dat"] {
        let response = client.get(format!("{base}/{path}")).send().await.unwrap();
        assert_eq!(response.bytes().await.unwrap(), script);
    }
}
