//! Offline filtering decisions and the opt-in full-list baseline.
use super::*;
use crate::filter_diagnostics::diagnose;
use serde::Deserialize;

#[test]
fn compatibility_corpus_reconciles_diagnostics_with_engine_decisions() {
    #[derive(Deserialize)]
    struct Case {
        url: String,
        source: Option<String>,
        r#type: String,
        #[serde(default)]
        block: bool,
        #[serde(default)]
        exception: bool,
        rewrite: Option<String>,
        #[serde(default)]
        response_actions: usize,
    }
    #[derive(Deserialize)]
    struct Snapshot {
        dialect: String,
        trusted: bool,
        rules: Vec<String>,
        network: usize,
        cosmetic: usize,
        rejected_lines: Vec<usize>,
        requests: Vec<Case>,
    }
    let snapshots: Vec<Snapshot> = serde_json::from_str(include_str!(
        "../../../tests/fixtures/filter-compatibility-v1.json"
    ))
    .unwrap();
    for snapshot in snapshots {
        let contents = snapshot.rules.join("\n");
        let report = diagnose(&contents, snapshot.trusted).unwrap();
        let mut lines: Vec<_> = report
            .groups
            .iter()
            .flat_map(|g| g.lines.iter().copied())
            .collect();
        lines.sort_unstable();
        assert_eq!(lines, snapshot.rejected_lines);
        assert_eq!(report.rejected, lines.len());
        assert_eq!(
            (report.network, report.cosmetic),
            (snapshot.network, snapshot.cosmetic)
        );

        let engine = build_engine(vec![FilterList {
            custom: false,
            name: snapshot.dialect,
            contents,
            trusted: snapshot.trusted,
        }]);
        let debug = engine.get_debug_info();
        let source = &debug.source_info[0];
        assert_eq!(source.network_filter_count as usize, report.network);
        assert_eq!(source.cosmetic_filter_count as usize, report.cosmetic);
        assert_eq!(source.parse_error as usize, report.rejected);
        assert!(source.invalid_lines.is_empty());
        for case in snapshot.requests {
            let source = case.source.as_deref().unwrap_or("https://site.test/");
            let request = Request::new(&case.url, source, &case.r#type, "GET").unwrap();
            let result = engine.check_network_request(&request);
            assert_eq!(result.should_block(), case.block, "{}", case.url);
            assert_eq!(result.exception.is_some(), case.exception, "{}", case.url);
            assert_eq!(result.rewritten_url, case.rewrite, "{}", case.url);
            assert_eq!(
                engine
                    .get_response_actions(&request, RESPONSE_PERMISSIONS)
                    .len(),
                case.response_actions,
                "{}",
                case.url
            );
        }
    }
}

/// Compare fixed public snapshots without downloading them or printing request data.
/// See docs/filter-compatibility-baseline.md for revisions and reproduction.
#[tokio::test]
#[ignore = "requires the four local lists in PRIVAXY_FILTER_SNAPSHOT_DIR"]
async fn replay_filter_snapshots() {
    use async_compression::tokio::bufread::GzipDecoder;
    use sha2::{Digest, Sha256};
    use std::path::PathBuf;
    use tokio::io::AsyncReadExt;

    #[derive(Deserialize)]
    struct Snapshot {
        file: String,
        sha256: String,
        trusted: bool,
        loaded: usize,
        rejected: usize,
    }
    #[derive(Deserialize)]
    struct Case {
        #[serde(rename = "sourceUrl")]
        source: String,
        url: String,
        r#type: String,
    }

    let root = PathBuf::from(std::env::var_os("PRIVAXY_FILTER_SNAPSHOT_DIR").unwrap());
    let snapshots: Vec<Snapshot> = serde_json::from_str(include_str!(
        "../../../tests/fixtures/filter-snapshots-v1.json"
    ))
    .unwrap();
    let mut lists = Vec::new();
    for snapshot in &snapshots {
        let contents = std::fs::read_to_string(root.join(&snapshot.file)).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&contents)),
            snapshot.sha256,
            "{}",
            snapshot.file
        );
        let report = diagnose(&contents, snapshot.trusted).unwrap();
        assert_eq!(report.network + report.cosmetic, snapshot.loaded);
        assert_eq!(report.rejected, snapshot.rejected);
        assert_eq!(
            report.groups.iter().map(|g| g.count).sum::<usize>(),
            snapshot.rejected
        );
        lists.push(FilterList {
            custom: false,
            name: snapshot.file.clone(),
            trusted: snapshot.trusted,
            contents,
        });
    }
    let engine = build_engine(lists);
    let sources = engine.get_debug_info().source_info;
    assert_eq!(sources.len(), snapshots.len());
    for (source, snapshot) in sources.iter().zip(&snapshots) {
        assert_eq!(
            (source.network_filter_count + source.cosmetic_filter_count) as usize,
            snapshot.loaded
        );
        assert_eq!(source.parse_error as usize, snapshot.rejected);
    }

    let requests =
        include_bytes!("../../../../vendor/adblock/tests/matching-test-requests.json.gz");
    let mut json = Vec::new();
    GzipDecoder::new(&requests[..])
        .read_to_end(&mut json)
        .await
        .unwrap();
    let cases: Vec<Case> = serde_json::from_slice(&json).unwrap();
    let mut decisions = Sha256::new();
    let mut checked = 0;
    let (mut blocked, mut exceptions, mut redirects, mut rewrites) = (0, 0, 0, 0);
    for (index, case) in cases.iter().enumerate() {
        let Ok(request) = Request::new(&case.url, &case.source, &case.r#type, "GET") else {
            continue;
        };
        checked += 1;
        let result = engine.check_network_request(&request);
        blocked += usize::from(result.should_block());
        exceptions += usize::from(result.exception.is_some());
        redirects += usize::from(result.redirect.is_some());
        rewrites += usize::from(result.rewritten_url.is_some());
        let decision = (
            index,
            result.should_block(),
            result.exception.is_some(),
            result.important,
            result.rewritten_url,
            result.redirect,
            engine
                .get_response_actions(&request, RESPONSE_PERMISSIONS)
                .len(),
        );
        decisions.update(serde_json::to_vec(&decision).unwrap());
    }
    assert_eq!((checked, cases.len()), (8222, 8276));
    assert_eq!((blocked, exceptions, redirects, rewrites), (178, 8, 95, 0));
    assert_eq!(
        hex::encode(decisions.finalize()),
        "e329faaab06c02dc7196f01472f42288f841ec120a3b9993a7f8348acb631adb"
    );

    // The original traffic corpus has no query rewrites. Exercise a real
    // literal rule with repeated bucket keys on either side of the token cap.
    let mut restored = Engine::default();
    restored.deserialize(&engine.serialize()).unwrap();
    for matcher in [&engine, &restored] {
        // Real script and whole-query rules with adversarial URL prefixes.
        let distinct = |n| (0..n).map(|i| format!("{i:02}*")).collect::<String>();
        for padding in [
            "aa*".repeat(252),
            distinct(251),
            distinct(252),
            distinct(512),
            distinct(1600),
            distinct(4100),
        ] {
            let padded = format!("https://cdn.test/{padding}/adsensebase.js");
            let script = Request::new(&padded, "https://site.test/", "script", "GET").unwrap();
            assert!(matcher.check_network_request(&script).should_block());
            // Very long requests still block scripts, but an incomplete
            // query scan cannot safely rule out a late exemption.
            let url = format!("https://shop.test/?pjclid=1&x={padding}");
            let request = Request::new(&url, "https://site.test/", "xhr", "GET").unwrap();
            let result = matcher.check_network_request(&request);
            assert!(!result.should_block());
            let expected = (padding.matches('*').count() < 4096)
                .then(|| format!("https://shop.test/?x={padding}"));
            assert_eq!(result.rewritten_url, expected);
        }
        for (host, expected) in [
            ("uatracer.link.notuatracer.link", None),
            ("UaTracer.LiNk.NotUaTracer.LiNk.", None),
            ("uatracer.link", Some("https://uatracer.link/callback")),
            ("UAtracer.LINK.", Some("https://UAtracer.LINK./callback")),
        ] {
            let url = format!("https://{host}/callback?code=K&state=S");
            let request = Request::new(&url, "https://site.test/", "xhr", "POST").unwrap();
            let result = matcher.check_network_request(&request);
            assert_eq!(result.rewritten_url.as_deref(), expected, "{host}");
        }
        for repetitions in [18, 19, 250, 251] {
            let pad = "amazon.".repeat(repetitions);
            let url = format!("https://shop.test/?pjclid=1&x={pad}");
            let request = Request::new(&url, "https://site.test/", "xhr", "GET").unwrap();
            let result = matcher.check_network_request(&request);
            assert!(!result.should_block());
            assert_eq!(
                result.rewritten_url,
                Some(format!("https://shop.test/?x={pad}"))
            );
        }
    }
}
