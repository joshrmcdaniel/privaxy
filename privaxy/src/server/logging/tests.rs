use super::*;
use std::io::Write;

#[derive(Clone, Default)]
struct CapturedOutput(Arc<Mutex<Vec<u8>>>);

impl Write for CapturedOutput {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn logger() -> (BroadcastLogger, CapturedOutput) {
    let output = CapturedOutput::default();
    let writer = |level| {
        env_logger::Builder::new()
            .filter_level(level)
            .format(|buffer, record| writeln!(buffer, "{}", record.args()))
            .target(env_logger::Target::Pipe(Box::new(output.clone())))
            .build()
    };
    (
        BroadcastLogger {
            app_writer: writer(LevelFilter::Trace),
            dependency_logger: writer(LevelFilter::Warn),
            handle: LogHandle::new(LevelFilter::Info),
        },
        output,
    )
}

fn emit(logger: &BroadcastLogger, level: log::Level, target: &str, message: &str) {
    logger.log(
        &Record::builder()
            .level(level)
            .target(target)
            .args(format_args!("{message}"))
            .build(),
    );
}

#[test]
fn domain_patterns_match_complete_hostnames_in_diagnostics() {
    let rules = LogExclusions::from_config(&DebugConfig {
        log_excluded_domains: vec![
            " EXAMPLE.com. ".into(),
            "*.private.test".into(),
            "node?.lan".into(),
        ],
        ..Default::default()
    });
    for message in [
        "GET https://Example.com:8443/path?query=1",
        "CONNECT example.com.:443",
        "Unable to perform handshake for host: example.com.",
        "Tunnel for 'a.b.private.test:443' ended",
        "HTTP session inside CONNECT to node1.lan:80 ended",
    ] {
        assert!(rules.matches(message), "{message}");
    }
    for message in [
        "GET https://notexample.com/",
        "GET https://not-example.com/",
        "GET https://other_example.com/",
        "GET https://éexample.com/",
        "CONNECT www.example.com:443",
        "CONNECT example.com.evil.test:443",
        "CONNECT private.test:443",
        "CONNECT node12.lan:80",
        "Starting Privaxy proxy",
    ] {
        assert!(!rules.matches(message), "{message}");
    }
}

#[test]
fn message_exclusions_are_case_insensitive_literal_substrings() {
    let rules = LogExclusions::from_config(&DebugConfig {
        log_excluded_messages: vec![" Session inside CONNECT ".into(), "[retry.*]".into()],
        ..Default::default()
    });
    assert!(rules.matches("HTTP SESSION inside connect to example.test ended"));
    assert!(rules.matches("request [retry.*] failed"));
    assert!(!rules.matches("request retry failed"));
    assert!(!rules.matches("request [retry123] failed"));
}

#[test]
fn exclusions_gate_stderr_backlog_and_broadcast_at_every_level() {
    let (logger, output) = logger();
    logger
        .handle
        .configure(&DebugConfig {
            log_level: LogLevel::Trace,
            log_excluded_domains: vec!["example.test".into()],
            log_excluded_messages: vec!["connection reset".into()],
            ..Default::default()
        })
        .unwrap();
    let mut receiver = logger.handle.sender.subscribe();
    for level in [
        log::Level::Error,
        log::Level::Warn,
        log::Level::Info,
        log::Level::Debug,
        log::Level::Trace,
    ] {
        for target in ["privaxy::proxy", "dependency"] {
            emit(&logger, level, target, "GET https://example.test/");
            emit(&logger, level, target, "upstream: Connection Reset by peer");
        }
    }
    emit(
        &logger,
        log::Level::Debug,
        "privaxy::proxy",
        "kept app entry",
    );
    emit(
        &logger,
        log::Level::Warn,
        "dependency",
        "kept dependency entry",
    );
    emit(
        &logger,
        log::Level::Debug,
        "dependency",
        "below dependency level",
    );

    assert_eq!(
        String::from_utf8(output.0.lock().unwrap().clone()).unwrap(),
        "kept app entry\nkept dependency entry\n"
    );
    let backlog = logger.handle.backlog_snapshot();
    assert_eq!(backlog.len(), 2);
    for entry in backlog {
        assert_eq!(receiver.try_recv().unwrap().message, entry.message);
    }
    assert!(receiver.try_recv().is_err());
}

#[test]
fn concurrent_subscriptions_receive_each_record_once_in_order() {
    let handle = LogHandle::new(LevelFilter::Info);
    let record = |index: usize| {
        handle.record(LogEntry {
            now: Utc::now(),
            level: "INFO".into(),
            target: "fixture".into(),
            message: index.to_string(),
        })
    };
    // Stay within both ring capacities so any gap or duplicate is a bug.
    record(0);
    let start = std::sync::Barrier::new(2);
    let feeds = std::thread::scope(|scope| {
        scope.spawn(|| {
            start.wait();
            for i in 1..CHANNEL_CAPACITY {
                record(i);
            }
        });
        start.wait();
        (0..32)
            .map(|_| handle.subscribe_with_backlog())
            .collect::<Vec<_>>()
    });
    record(CHANNEL_CAPACITY);
    for (snapshot, mut receiver) in feeds {
        let live = std::iter::from_fn(|| receiver.try_recv().ok());
        let mut entries = snapshot.into_iter().chain(live);
        for index in 0..=CHANNEL_CAPACITY {
            assert_eq!(entries.next().unwrap().message, index.to_string());
        }
        assert!(entries.next().is_none());
    }
}

#[test]
fn live_updates_prune_backlog_and_recheck_queued_records() {
    let (logger, _) = logger();
    let mut receiver = logger.handle.sender.subscribe();
    emit(
        &logger,
        log::Level::Info,
        "privaxy",
        "CONNECT quiet.test:443",
    );
    emit(&logger, log::Level::Info, "privaxy", "keep this entry");

    let config = DebugConfig {
        log_excluded_domains: vec!["quiet.test".into()],
        ..Default::default()
    };
    logger.handle.configure(&config).unwrap();
    assert!(logger.handle.is_excluded(&receiver.try_recv().unwrap()));
    assert!(!logger.handle.is_excluded(&receiver.try_recv().unwrap()));
    assert_eq!(logger.handle.backlog_snapshot().len(), 1);
    emit(
        &logger,
        log::Level::Info,
        "privaxy",
        "CONNECT quiet.test:443",
    );
    assert!(receiver.try_recv().is_err());

    logger.handle.configure(&DebugConfig::default()).unwrap();
    emit(
        &logger,
        log::Level::Info,
        "privaxy",
        "CONNECT quiet.test:443",
    );
    assert_eq!(
        receiver.try_recv().unwrap().message,
        "CONNECT quiet.test:443"
    );
    assert_eq!(logger.handle.backlog_snapshot().len(), 2);
}

#[test]
fn persisted_preferences_restore_and_legacy_configs_default_to_no_exclusions() {
    let legacy: DebugConfig = toml::from_str("log_level = 'debug'").unwrap();
    assert!(legacy.log_excluded_domains.is_empty());
    assert!(legacy.log_excluded_messages.is_empty());
    let config = DebugConfig {
        log_level: LogLevel::Debug,
        log_excluded_domains: vec!["*.private.test".into()],
        log_excluded_messages: vec!["session ended".into()],
        ..Default::default()
    };
    let saved = toml::to_string_pretty(&config).unwrap();
    let restored: DebugConfig = toml::from_str(&saved).unwrap();
    assert_eq!(restored, config);
    let (logger, _) = logger();
    logger.handle.configure(&restored).unwrap();
    emit(
        &logger,
        log::Level::Debug,
        "privaxy",
        "CONNECT a.private.test:443",
    );
    emit(&logger, log::Level::Debug, "privaxy", "Session ended");
    emit(
        &logger,
        log::Level::Debug,
        "privaxy",
        "retained after restart",
    );
    assert_eq!(logger.handle.backlog_snapshot().len(), 1);
    assert_eq!(
        logger.handle.backlog_snapshot()[0].message,
        "retained after restart"
    );
}

#[test]
fn invalid_preferences_leave_the_previous_policy_in_place() {
    let (logger, _) = logger();
    let previous = DebugConfig {
        log_level: LogLevel::Debug,
        log_excluded_messages: vec!["quiet".into()],
        ..Default::default()
    };
    logger.handle.configure(&previous).unwrap();
    for config in [
        DebugConfig {
            log_excluded_domains: vec!["https://example.com/".into()],
            ..Default::default()
        },
        DebugConfig {
            log_excluded_domains: vec!["example.com:443".into()],
            ..Default::default()
        },
        DebugConfig {
            log_excluded_domains: vec!["...".into()],
            ..Default::default()
        },
        DebugConfig {
            log_excluded_domains: vec!["a".repeat(254)],
            ..Default::default()
        },
        DebugConfig {
            log_excluded_domains: vec!["example.com".into(); 1001],
            ..Default::default()
        },
        DebugConfig {
            log_excluded_messages: vec![" ".into()],
            ..Default::default()
        },
        DebugConfig {
            log_excluded_messages: vec!["a\nb".into()],
            ..Default::default()
        },
        DebugConfig {
            log_excluded_messages: vec!["a".repeat(1025)],
            ..Default::default()
        },
        DebugConfig {
            log_excluded_messages: vec!["message".into(); 1001],
            ..Default::default()
        },
    ] {
        assert!(logger.handle.configure(&config).is_err());
    }
    emit(&logger, log::Level::Debug, "privaxy", "quiet");
    emit(
        &logger,
        log::Level::Debug,
        "privaxy",
        "previous policy still active",
    );
    assert_eq!(logger.handle.backlog_snapshot().len(), 1);
    assert_eq!(logger.handle.app_level(), LevelFilter::Debug);
}
