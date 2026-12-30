//! Wire compatibility with existing clients. Exercise real routes, including
//! authentication and WebSocket upgrades, with a temporary configuration.
#![cfg(all(unix, feature = "web"))]

mod support;

use futures::StreamExt;
use privaxy::configuration::{Configuration, DohMode, Filter, FilterGroup};
use privaxy::statistics::history::{HistorySnapshot, RequestRecord};
use privaxy_types::{
    filters::{FilterResponse, FilterStatusResponse},
    statistics::{HistoryEvent, StatisticsEvent, StatisticsSettingsResponse},
    version::VersionResponse,
    LogEvent, RequestEvent,
};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};
use std::time::Duration;
use support::{wait_status, Fixture};
use tokio::{net::TcpStream, time::timeout};
use tokio_tungstenite::{
    client_async,
    tungstenite::{client::IntoClientRequest, Error},
};

// Decode as the browser does. A round trip also catches unexpected fields
// that serde would otherwise silently discard.
fn decode<T: DeserializeOwned + Serialize>(wire: Value) -> T {
    let parsed: T = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(serde_json::to_value(&parsed).unwrap(), wire);
    parsed
}

async fn stream(port: u16, path: &str, key: &str) -> tokio_tungstenite::WebSocketStream<TcpStream> {
    let url = format!("ws://127.0.0.1:{port}/api/{path}");
    let anonymous = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let Err(Error::Http(response)) = client_async(url.as_str(), anonymous).await else {
        panic!("expected an unauthenticated upgrade to {path} to be rejected");
    };
    assert_eq!(response.status(), 401, "{path}");

    let mut request = url.into_client_request().unwrap();
    request
        .headers_mut()
        .insert("x-api-key", key.parse().unwrap());
    let connection = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client_async(request, connection).await.unwrap().0
}

async fn read_json(stream: &mut tokio_tungstenite::WebSocketStream<TcpStream>) -> Value {
    let frame = stream.next().await.unwrap().unwrap();
    serde_json::from_str(frame.to_text().unwrap()).unwrap()
}

async fn check_streams(port: u16, key: &str, proxy: &reqwest::Client) {
    timeout(Duration::from_secs(10), async {
        let logs: LogEvent = decode(read_json(&mut stream(port, "logs", key).await).await);
        chrono::DateTime::parse_from_rfc3339(&logs.now).unwrap();
        let stats = read_json(&mut stream(port, "statistics", key).await).await;
        assert!(stats["top_clients"].is_object());
        decode::<StatisticsEvent>(stats);
        let history = read_json(&mut stream(port, "history/live?hours=1", key).await).await;
        assert_eq!(history["type"], "snapshot");
        assert!(history["snapshot"]["requests"].is_array());
        decode::<HistoryEvent>(history);
        let mut events = stream(port, "events", key).await;
        let url = "http://127.0.0.1:1/blocked.js";
        // The subscription can start just after the upgrade response.
        let event = loop {
            wait_status(proxy, url, 403).await;
            if let Ok(event) = timeout(Duration::from_millis(200), read_json(&mut events)).await {
                break event;
            }
        };
        chrono::DateTime::parse_from_rfc3339(event["now"].as_str().unwrap()).unwrap();
        assert_eq!(
            event,
            json!({"now":event["now"], "method":"GET", "url":url, "is_request_blocked":true})
        );
        decode::<RequestEvent>(event);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn http_and_websocket_contracts() {
    let (mut fixture, mut config) = Fixture::new().await;
    config.network.gui_url = Some("https://admin.example.test".into());
    config.network.pac_direct_ips.push("192.0.2.1".into());
    config.network.doh.mode = DohMode::Off;
    config.statistics.enabled = true;
    config.filters.push(Filter {
        enabled: false,
        title: "Fixture".into(),
        group: FilterGroup::Privacy,
        file_name: "fixture.txt".into(),
        url: "http://127.0.0.1:1/local.txt".parse().unwrap(),
    });
    config.custom_filters = vec!["/blocked.js".into()];
    let proxy = fixture.start(&mut config).await;
    let port = config.network.web_port;
    let base = format!("http://127.0.0.1:{port}/api");
    let key = &config.auth.api_key;
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let get = async |path: &str| {
        client
            .get(format!("{base}/{path}"))
            .header("x-api-key", key)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()
    };
    assert_eq!(
        get("auth/status").await,
        json!({"authenticated": true, "setup_required": false, "username": "fixture"})
    );
    assert_eq!(
        get("inclusions").await,
        json!({"include_only":false,"inclusions":[]})
    );
    assert_eq!(
        get("settings/debug").await,
        serde_json::to_value(&config.debug).unwrap()
    );
    assert_eq!(
        get("settings/network").await,
        serde_json::to_value(&config.network).unwrap()
    );
    assert_eq!(
        get("settings/pac").await,
        json!({"pac_enabled":false, "pac_proxy_host":null,
        "pac_direct_ips":["192.0.2.1"], "pac_direct_cidrs":{}, "pac_direct_fqdns":[]})
    );
    let settings: StatisticsSettingsResponse = decode(get("settings/statistics").await);
    assert_eq!(
        serde_json::to_value(settings.config).unwrap(),
        serde_json::to_value(&config.statistics).unwrap()
    );
    assert!(settings.status.active);
    let filters: Vec<FilterResponse> = decode(get("filters").await);
    assert!(filters.iter().any(|f| f.file_name == "fixture.txt"
        && f.group == FilterGroup::Privacy
        && !f.is_default
        && !f.enabled));
    decode::<FilterStatusResponse>(get("filters/status").await);
    assert_eq!(
        get("userscripts").await,
        json!({"enabled":true,"allow_private_network_requests":false,"scripts":[]})
    );
    let version: VersionResponse = decode(get("version").await);
    assert_eq!(version.version, env!("CARGO_PKG_VERSION"));
    let put = async |path: &str, body: &Value| {
        client
            .put(format!("{base}/{path}"))
            .header("x-api-key", key)
            .json(body)
            .send()
            .await
            .unwrap()
    };
    let invalid = put(
        "inclusions",
        &json!({"include_only":true,"inclusions":["https://invalid.test"]}),
    )
    .await;
    assert_eq!(invalid.status(), 422);
    assert_eq!(
        invalid.json::<Value>().await.unwrap(),
        json!({"error":"Use one hostname or wildcard pattern per entry, without a URL or path"})
    );

    let response = put("userscripts/enabled", &json!({"enabled":false})).await;
    assert_eq!(response.status(), 202);
    assert_eq!(
        get("userscripts").await,
        json!({"enabled":false,"allow_private_network_requests":false,"scripts":[]})
    );
    let response = put("settings/debug", &json!({"log_level":"debug"})).await;
    assert_eq!(response.status(), 204);
    assert_eq!(
        get("settings/debug").await,
        json!({"log_level":"debug",
        "scriptlet_console_logging":false, "log_excluded_domains":[], "log_excluded_messages":[]})
    );

    // The existing CA format can be submitted for validation. Only the public
    // certificate is downloadable, even for the authenticated client.
    let ca_url = format!("{base}/settings/ca-certificate");
    let response = client
        .post(format!("{ca_url}/validate"))
        .header("x-api-key", key)
        .json(&config.ca)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 204);
    let certificate = client
        .get(ca_url)
        .header("x-api-key", key)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let expected = config
        .ca
        .get_ca_certificate()
        .await
        .unwrap()
        .to_pem()
        .unwrap();
    assert_eq!(certificate, expected);

    check_streams(port, key, &proxy).await;

    // The history endpoint flushes the queue. By default identifiers are
    // redacted even though the separate live event contains the full URL.
    let snapshot: HistorySnapshot = decode(get("history?blocked=true").await);
    // Native callers also use the public RequestRecord type for snapshot rows.
    let row: &RequestRecord = snapshot.requests.first().unwrap();
    assert!(row.blocked);
    assert!(row.client.is_none() && row.domain.is_none() && row.endpoint.is_none());

    // Older clients omit gui_url and doh. The browser sends "" to clear the URL.
    let mut update = json!({"bind_addr":"127.0.0.1", "proxy_port":config.network.proxy_port,
        "web_port":port, "tls":false});
    for expected in [Some("https://admin.example.test"), None] {
        if expected.is_none() {
            update["gui_url"] = json!("");
        }
        let response = put("settings/network", &update).await;
        assert_eq!(response.status(), 204);
        let saved = Configuration::read_from_home().await.unwrap();
        assert_eq!(saved.network.gui_url.as_deref(), expected);
        assert_eq!(saved.network.doh, config.network.doh);
        assert_eq!(saved.network.pac_direct_ips, config.network.pac_direct_ips);
        wait_status(&client, &format!("http://127.0.0.1:{port}/"), 200).await;
    }
    fixture.stop().await;
}
