//! Machine output is a single JSON value, or one tagged reply per stream line.
//! Raw exports bypass formatting so a redirected file matches the daemon bytes.
use super::{Error, Result};
use privaxy_types::control::{Operation, Reply, Status};
use serde_json::Value;
use std::io::{self, Write};

pub enum Format {
    Status,
    Raw,
    Key,
    Logs,
    RefreshFilters,
    FilterFailures,
    Scripts,
    Settings,
    Other,
}

fn invalid() -> Error {
    Error::new(4, "Unexpected result from daemon")
}

fn write(emit: impl FnOnce(&mut dyn Write) -> io::Result<()>) -> Result<()> {
    let mut out = io::stdout().lock();
    emit(&mut out)
        .and_then(|_| out.flush())
        .map_err(|err| Error::new(1, format!("Cannot write output: {err}")))
}

fn json(out: &mut dyn Write, value: &impl serde::Serialize) -> io::Result<()> {
    serde_json::to_writer(&mut *out, value)?;
    writeln!(out)
}

pub fn diagnostics(report: &privaxy::filter_diagnostics::Report, machine: bool) -> Result<()> {
    if machine {
        return write(|out| json(out, report));
    }
    write(|out| {
        let trust = if report.trusted {
            "trusted"
        } else {
            "untrusted"
        };
        writeln!(out, "Parsed as {trust}  network={}  cosmetic={}  rejected={}  ignored={}  unknown_conditions={}",
            report.network, report.cosmetic, report.rejected, report.ignored, report.unknown_conditions)?;
        for group in &report.groups {
            let issue = &group.issue;
            let kind = if issue.exception {
                "exception"
            } else {
                "action"
            };
            write!(
                out,
                "{}  {kind}  {}  {}  lines={:?}",
                group.count, issue.category, issue.reason, group.lines
            )?;
            if let Some(option) = issue.option {
                write!(out, "  option=${option}")?;
            }
            if let Some(example) = issue.example {
                write!(out, "  example={example}")?;
            }
            writeln!(out)?;
        }
        Ok(())
    })
}

// Untrusted log and request fields must not send terminal control sequences.
pub fn clean(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() {
            result.extend(c.escape_debug());
        } else {
            result.push(c);
        }
    }
    result
}

fn row<'a>(
    out: &mut dyn Write,
    fields: impl IntoIterator<Item = (&'a String, &'a Value)>,
) -> io::Result<()> {
    for (i, (key, value)) in fields.into_iter().enumerate() {
        if i > 0 {
            write!(out, "  ")?;
        }
        write!(out, "{}=", clean(key))?;
        match value {
            Value::String(s) => write!(out, "{}", clean(s))?,
            other => write!(out, "{other}")?,
        }
    }
    writeln!(out)
}

fn human(out: &mut dyn Write, data: &Value) -> io::Result<()> {
    match data {
        Value::Null => writeln!(out, "OK"),
        Value::String(text) => {
            for line in text.lines() {
                writeln!(out, "{}", clean(line))?;
            }
            Ok(())
        }
        Value::Array(rows) if rows.is_empty() => writeln!(out, "(none)"),
        Value::Array(rows) => {
            for row in rows {
                human(out, row)?;
            }
            Ok(())
        }
        Value::Object(fields) if fields.is_empty() => writeln!(out, "(none)"),
        Value::Object(fields)
            if fields.values().any(|v| {
                v.is_object()
                    || v.as_array()
                        .is_some_and(|a| a.first().is_some_and(Value::is_object))
            }) =>
        {
            for (key, value) in fields {
                write!(out, "{}", clean(key))?;
                match value {
                    Value::Object(counts)
                        if !counts.is_empty()
                            && matches!(key.as_str(), "top_clients" | "top_blocked_paths") =>
                    {
                        // Live rankings travel as JSON objects, which lose their
                        // insertion order when decoded into a Value.
                        let mut ranked: Vec<_> = counts.iter().collect();
                        ranked.sort_unstable_by_key(|(name, count)| {
                            (std::cmp::Reverse(count.as_u64()), *name)
                        });
                        writeln!(out)?;
                        row(out, ranked)?;
                    }
                    Value::Array(_) | Value::Object(_) => {
                        writeln!(out)?;
                        human(out, value)?;
                    }
                    Value::String(s) => writeln!(out, "={}", clean(s))?,
                    other => writeln!(out, "={other}")?,
                }
            }
            Ok(())
        }
        Value::Object(fields) => row(out, fields),
        scalar => writeln!(out, "{scalar}"),
    }
}

// Failure reports are often copied into support requests. Keep the v1
// response shape, but show source URLs only in the explicit subscription list.
fn redact_failure_urls(value: &mut Value) -> Result<()> {
    const REDACTED: &str = "[redacted]";
    for failure in value.as_array_mut().ok_or_else(invalid)? {
        let url = failure["url"].take();
        let url = url.as_str().ok_or_else(invalid)?;
        failure["url"] = Value::from(REDACTED);
        // Older daemons can repeat either spelling in the error. Replace the
        // longer first so a URL prefix cannot leave a private suffix behind.
        let title = failure["title"].take();
        let title = title.as_str().ok_or_else(invalid)?;
        let safe_title = privaxy::configuration::filter_diagnostic_title(title, url);
        let mut error = failure["last_error"]
            .as_str()
            .ok_or_else(invalid)?
            .to_owned();
        let mut sources = [url, if safe_title != title { title } else { "" }];
        sources.sort_by_key(|source| std::cmp::Reverse(source.len()));
        for source in sources.into_iter().filter(|source| !source.is_empty()) {
            error = error.replace(source, REDACTED);
        }
        failure["title"] = Value::from(safe_title);
        failure["last_error"] = Value::from(if error.contains("://") {
            REDACTED
        } else {
            &error
        });
    }
    Ok(())
}

fn log_line(out: &mut dyn Write, row: &Value) -> io::Result<()> {
    let field = |key: &str| clean(row[key].as_str().unwrap_or_default());
    writeln!(
        out,
        "{}\t{}\t{}\t{}",
        field("now"),
        field("level"),
        field("target"),
        field("message")
    )
}

impl Format {
    pub fn for_operation(op: &Operation) -> Self {
        match op {
            Operation::Status => Self::Status,
            Operation::CaCertificate
            | Operation::ExportPac
            | Operation::CustomFilters
            | Operation::UserscriptBody(_) => Self::Raw,
            Operation::ApiKey | Operation::RotateApiKey => Self::Key,
            Operation::RecentLogs => Self::Logs,
            Operation::RefreshFilters => Self::RefreshFilters,
            Operation::FilterFailures => Self::FilterFailures,
            Operation::RefreshUserscripts(_) => Self::Scripts,
            Operation::SetStatisticsSettings(_) => Self::Settings,
            _ => Self::Other,
        }
    }

    pub fn print(&self, mut value: Value, machine: bool) -> Result<()> {
        if matches!(self, Self::FilterFailures) {
            redact_failure_urls(&mut value)?;
        }
        let partial = match self {
            Self::RefreshFilters => value["failed"].as_u64().ok_or_else(invalid)? > 0,
            Self::Scripts => value
                .as_array()
                .ok_or_else(invalid)?
                .iter()
                .any(|row| row["outcome"] == "failed"),
            Self::Settings => !value["status"]["error"].is_null(),
            _ => false,
        };
        match self {
            _ if machine => write(|out| json(out, &value))?,
            Self::Raw => {
                let text = value.as_str().ok_or_else(invalid)?;
                write(|out| out.write_all(text.as_bytes()))?;
            }
            Self::Key => {
                let key = value["api_key"].as_str().ok_or_else(invalid)?;
                write(|out| writeln!(out, "{key}"))?;
            }
            Self::Status => {
                let status: Status = serde_json::from_value(value).map_err(|_| invalid())?;
                let mode = if status.headless { "headless" } else { "web" };
                let proxy = status
                    .proxy_address
                    .map(|addr| format!("ready at {addr}"))
                    .unwrap_or_else(|| "starting or rebinding".into());
                let blocking = if status.blocking_enabled { "on" } else { "off" };
                write(|out| {
                    writeln!(out, "Mode: {mode}\nProxy: {proxy}\nBlocking: {blocking}\nFailed filter lists: {}", status.failed_lists)
                })?;
            }
            Self::Logs => {
                let rows = value.as_array().ok_or_else(invalid)?;
                write(|out| rows.iter().try_for_each(|row| log_line(out, row)))?;
            }
            _ => write(|out| human(out, &value))?,
        }
        if partial {
            return Err(Error::new(
                6,
                match self {
                    Self::RefreshFilters => {
                        "Some lists failed to refresh. See 'privaxy filters failures'"
                    }
                    Self::Scripts => "Some userscripts failed to refresh",
                    _ => "Settings saved but the history database reported an error",
                },
            ));
        }
        Ok(())
    }
}

pub fn event(reply: &Reply<Value>, machine: bool) -> Result<()> {
    if machine {
        return write(|out| json(out, reply));
    }
    match reply {
        Reply::Ready => Ok(()),
        Reply::Event(row) if row.get("level").is_some() => write(|out| log_line(out, row)),
        Reply::Event(value) => write(|out| human(out, value)),
        Reply::Dropped { count } => {
            eprintln!("Privaxy: dropped {count} events");
            Ok(())
        }
        _ => Err(invalid()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_statistics_rank_by_count_then_name() {
        let mut text = Vec::new();
        human(
            &mut text,
            &serde_json::json!({
                "top_clients":{"a":1,"c":3,"b":3},
                "top_blocked_paths":{"a.test":2,"z.test":10}
            }),
        )
        .unwrap();
        let text = String::from_utf8(text).unwrap();
        assert!(text.contains("top_clients\nb=3  c=3  a=1\n"));
        assert!(text.contains("top_blocked_paths\nz.test=10  a.test=2\n"));
    }

    #[test]
    fn failure_reports_redact_urls_repeated_in_diagnostics() {
        let url = "https://lists.test/private-path?key=marker";
        let mut value = serde_json::json!([{"url":url, "title":url, "last_error":format!("fetch {url} failed")}]);
        redact_failure_urls(&mut value).unwrap();
        assert_eq!(value[0]["last_error"], "fetch [redacted] failed");
        assert!(!value.to_string().contains("private-path"));
    }

    #[test]
    fn failure_reports_handle_original_and_outdated_url_titles() {
        let url = "https://lists.test/?key=marker";
        for title in [
            "HTTPS://Lists.test?key=marker",
            "https://lists.test/",
            "https://old.test/list?key=previous",
            "http:lists.test?key=marker",
        ] {
            let mut value = serde_json::json!([{"url":url, "title":title,
                "last_error":format!("fetch {title} ({url}): 404")}]);
            redact_failure_urls(&mut value).unwrap();
            assert_eq!(value[0]["title"], "[redacted]");
            assert_eq!(value[0]["last_error"], "fetch [redacted] ([redacted]): 404");
        }
        let mut value = serde_json::json!([{"url":url, "title":"News", "last_error":"HTTP 404"}]);
        redact_failure_urls(&mut value).unwrap();
        assert_eq!(value[0]["title"], "News");
        assert_eq!(value[0]["last_error"], "HTTP 404");
    }

    #[test]
    fn logs_keep_unicode_and_escape_terminal_controls() {
        let mut line = Vec::new();
        log_line(
            &mut line,
            &serde_json::json!({
                "now":"now","level":"INFO","target":"test","message":"d'été\n\u{1b}[31m"
            }),
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(line).unwrap(),
            "now\tINFO\ttest\td'été\\n\\u{1b}[31m\n"
        );
    }
}
