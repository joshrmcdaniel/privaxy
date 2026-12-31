//! The shell is a client of the same administrative interface as the browser.
//! Only "config check" may read the service configuration directly.
mod args;
mod client;
mod input;
mod output;
mod reply;

use args::*;
use clap::{error::ErrorKind, Parser};
use client::Client;
use privaxy_types::{
    auth::{ChangePasswordRequest, SetupRequest},
    control::Operation as Op,
    filters::{UpdateFilterRequest, UpdateFilterStatusRequest},
    statistics::HistoryQuery,
    userscripts::{
        AddUserScriptRequest, DeleteUserScriptRequest, RefreshUserScriptRequest,
        UpdateUserScriptEngineRequest, UpdateUserScriptRequest, UpdateUserScriptStatusRequest,
    },
};
use std::time::Duration;

pub enum Invocation {
    Serve { headless: bool },
    Done,
}

#[derive(Debug)]
pub struct Error {
    pub code: u8,
    pub message: String,
}

type Result<T> = std::result::Result<T, Error>;

impl Error {
    fn new(code: u8, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn usage(message: impl Into<String>) -> Self {
        Self::new(2, message)
    }
}

const USAGE: &str = "Invalid arguments. See 'privaxy --help' or 'privaxy COMMAND --help'";
const DEBUG_FIELDS: &[&str] = &[
    "scriptlet_console_logging",
    "log_level",
    "log_excluded_domains",
    "log_excluded_messages",
];

pub fn run() -> Result<Invocation> {
    let argc = std::env::args_os().len();
    if argc == 1 {
        return Ok(Invocation::Serve {
            headless: !cfg!(feature = "web"),
        });
    }
    let args = match Cli::try_parse() {
        Ok(parsed) => parsed,
        Err(err) if err.kind() == ErrorKind::DisplayHelp => {
            err.print().map_err(|e| Error::new(1, e.to_string()))?;
            return Ok(Invocation::Done);
        }
        // A parser diagnostic could include a password supplied by mistake.
        Err(_) => return Err(Error::usage(USAGE)),
    };
    args.validate(argc)?;
    if args.version {
        println!("privaxy {} ({BUILD})", env!("CARGO_PKG_VERSION"));
        return Ok(Invocation::Done);
    }
    let Some(command) = args.command else {
        return Ok(Invocation::Serve { headless: true });
    };
    let client = Client {
        json: args.json,
        timeout: Duration::from_secs(args.timeout.unwrap_or(60)),
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|err| Error::new(1, err.to_string()))?
        .block_on(client.run(command))?;
    Ok(Invocation::Done)
}

impl Cli {
    fn validate(&self, argc: usize) -> Result<()> {
        // A bare option terminator or client option must never start a server.
        let valid = if self.command.is_some() {
            !self.headless && !self.version
        } else {
            argc == 2 && (self.headless || self.version)
        };
        if !valid {
            return Err(Error::usage(USAGE));
        }
        Ok(())
    }
}

impl Client {
    async fn run(&self, command: Command) -> Result<()> {
        if let Command::Config(Config::Check) = command {
            privaxy::configuration::Configuration::check()
                .await
                .map_err(|err| Error::new(1, err))?;
            return output::Format::Other.print(serde_json::json!({"valid": true}), self.json);
        }
        if let Command::Filters {
            action: Some(Filters::Diagnose { file, trusted }),
        } = command
        {
            let contents = input::filter_list(&file)?;
            let report = privaxy::filter_diagnostics::diagnose(&contents, trusted)
                .map_err(|error| Error::new(1, error))?;
            return output::diagnostics(&report, self.json);
        }
        let operation = self.operation(command).await?;
        self.execute(operation).await
    }

    async fn operation(&self, command: Command) -> Result<Op> {
        Ok(match command {
            Command::Config(_) => unreachable!("offline command"),
            Command::Status => Op::Status,
            Command::Version => Op::Version,
            Command::Updates => Op::CheckUpdates,
            Command::Reload => Op::Reload,
            Command::Blocking { state: None } => Op::BlockingEnabled,
            Command::Blocking { state: Some(state) } => {
                Op::SetBlockingEnabled(matches!(state, Switch::On))
            }
            Command::Requests { .. } => Op::WatchRequests,
            Command::Logs { follow: true } => Op::WatchLogs,
            Command::Logs { follow: false } => Op::RecentLogs,
            Command::Stats { watch, action } => match (watch, action) {
                (false, None) => Op::Statistics,
                (true, None) => Op::WatchStatistics,
                (false, Some(Stats::Settings)) => Op::StatisticsSettings,
                (false, Some(Stats::Set { file })) => {
                    Op::SetStatisticsSettings(input::statistics(&file)?)
                }
                _ => return Err(Error::usage("--watch only applies to live statistics")),
            },
            Command::History(args) => args.operation()?,
            Command::Filters { action } => action.unwrap_or(Filters::List).operation()?,
            Command::Filterlists { action } => match action.unwrap_or(Catalog::List) {
                Catalog::List => Op::CatalogFilters,
                Catalog::Get { id } => Op::CatalogFilter(id),
                Catalog::Languages => Op::CatalogLanguages,
                Catalog::Licenses => Op::CatalogLicenses,
                Catalog::Syntaxes => Op::CatalogSyntaxes,
                Catalog::Tags => Op::CatalogTags,
            },
            Command::CustomFilters(settings) => match settings.action {
                None => Op::CustomFilters,
                Some(Set::Set { file }) => Op::SetCustomFilters(input::text(&file)?),
            },
            Command::Exclusions { action } => match action {
                None => Op::Exclusions,
                Some(Exclusions::Defaults) => Op::DefaultExclusions,
                Some(Exclusions::Add { host }) => Op::AddExclusion(host),
                Some(Exclusions::Set { file }) => Op::SetExclusions(input::text(&file)?),
            },
            Command::Inclusions(settings) => match settings.action {
                None => Op::Inclusions,
                Some(Set::Set { file }) => {
                    Op::SetInclusions(input::settings(&file, &["include_only", "inclusions"])?)
                }
            },
            Command::TlsFailures { action } => match action {
                None => Op::TlsFailures,
                Some(TlsFailures::Ignore { host }) => Op::IgnoreTlsFailure(host),
                Some(TlsFailures::Exclude { host }) => Op::AddExclusion(host),
            },
            Command::Userscripts { action } => action.unwrap_or(Scripts::List).operation()?,
            Command::Network(settings) => match settings.action {
                None => Op::NetworkSettings,
                Some(Set::Set { file }) => Op::SetNetworkSettings(input::network(&file)?),
            },
            Command::Ca(action) => match action {
                Ca::Export => Op::CaCertificate,
                Ca::Validate(pair) => Op::ValidateCa(pair.load()?),
                Ca::Replace(pair) => Op::ReplaceCa(pair.load()?),
            },
            Command::Pac { action } => match action.unwrap_or(Pac::Settings) {
                Pac::Settings => Op::PacSettings,
                Pac::Status => Op::PacStatus,
                Pac::Export => Op::ExportPac,
                Pac::Set { file } => {
                    let patch = input::object(&file)?;
                    let current = self.once(Op::PacSettings).await?;
                    Op::SetPacSettings(input::pac(patch, current)?)
                }
            },
            Command::Debug(settings) => match settings.action {
                None => Op::DebugSettings,
                Some(Set::Set { file }) => {
                    Op::SetDebugSettings(input::settings(&file, DEBUG_FIELDS)?)
                }
            },
            Command::Account { action } => match action {
                None => Op::Account,
                Some(Account::ApiKey) => Op::ApiKey,
                Some(Account::RotateApiKey) => Op::RotateApiKey,
                Some(Account::Setup {
                    username,
                    password_file,
                }) => Op::SetupAccount(SetupRequest {
                    username,
                    password: input::password(&password_file)?,
                }),
                Some(Account::Password {
                    current_password_file,
                    new_password_file,
                }) => Op::ChangePassword(ChangePasswordRequest {
                    current_password: input::password(&current_password_file)?,
                    new_password: input::password(&new_password_file)?,
                }),
            },
        })
    }
}

impl Filters {
    fn operation(self) -> Result<Op> {
        let enabled = matches!(self, Filters::Enable { .. });
        Ok(match self {
            Filters::List => Op::Filters,
            Filters::Diagnose { .. } => unreachable!("offline command"),
            Filters::Status => Op::FilterStatus,
            Filters::Failures => Op::FilterFailures,
            Filters::Refresh => Op::RefreshFilters,
            Filters::Enable { names } | Filters::Disable { names } => Op::SetFilterStatus(
                names
                    .into_iter()
                    .map(|file_name| UpdateFilterStatusRequest { file_name, enabled })
                    .collect(),
            ),
            Filters::Add { filter, disabled } => {
                let mut request = filter.load()?;
                request.enabled = !disabled;
                Op::AddFilter(request)
            }
            Filters::Update { name, filter } => {
                let f = filter.load()?;
                Op::UpdateFilter(UpdateFilterRequest {
                    old_file_name: name,
                    title: f.title,
                    group: f.group,
                    url: f.url,
                })
            }
            Filters::Delete { name } => Op::DeleteFilterByName(name),
        })
    }
}

impl History {
    fn operation(self) -> Result<Op> {
        let query = HistoryQuery {
            hours: self.hours,
            before: self.before,
            blocked: self.blocked,
            limit: self.limit,
        };
        query.validate().map_err(Error::usage)?;
        match self.action {
            Some(_) if self.watch || query != HistoryQuery::default() => Err(Error::usage(
                "history clear cannot be restricted to a query",
            )),
            Some(HistoryAction::Clear) => Ok(Op::ClearHistory),
            None if self.watch => Ok(Op::WatchHistory(query)),
            None => Ok(Op::History(query)),
        }
    }
}

impl Scripts {
    fn operation(self) -> Result<Op> {
        let enabled = matches!(self, Scripts::Enable { .. });
        Ok(match self {
            Scripts::List => Op::Userscripts,
            Scripts::Source { name } => Op::UserscriptBody(name),
            Scripts::Engine {
                enabled,
                allow_private_network_requests,
            } => {
                if enabled.is_none() && allow_private_network_requests.is_none() {
                    return Err(Error::usage(
                        "Supply --enabled or --allow-private-network-requests",
                    ));
                }
                Op::SetUserscriptEngine(UpdateUserScriptEngineRequest {
                    enabled,
                    allow_private_network_requests,
                })
            }
            Scripts::Enable { names } | Scripts::Disable { names } => Op::SetUserscriptStatus(
                names
                    .into_iter()
                    .map(|file_name| UpdateUserScriptStatusRequest { file_name, enabled })
                    .collect(),
            ),
            Scripts::Add {
                file,
                source,
                disabled,
            } => {
                let (body, url) = match file {
                    Some(path) => (Some(input::text(&path)?), None),
                    None => (None, Some(source.load()?)),
                };
                Op::AddUserscript(AddUserScriptRequest {
                    body,
                    url,
                    enabled: !disabled,
                })
            }
            Scripts::Update { name, file } => Op::UpdateUserscript(UpdateUserScriptRequest {
                file_name: name,
                body: input::text(&file)?,
            }),
            Scripts::Delete { name } => {
                Op::DeleteUserscript(DeleteUserScriptRequest { file_name: name })
            }
            Scripts::Refresh { name } => {
                Op::RefreshUserscripts(RefreshUserScriptRequest { file_name: name })
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use serde_json::json;

    fn parse(input: &str) -> Result<Cli> {
        let args = ["privaxy"]
            .into_iter()
            .chain(input.split_whitespace())
            .collect::<Vec<_>>();
        let parsed = Cli::try_parse_from(&args).map_err(|_| Error::usage(USAGE))?;
        parsed.validate(args.len())?;
        Ok(parsed)
    }

    #[test]
    fn client_flags_cannot_start_a_daemon() {
        Cli::command().debug_assert();
        for invalid in [
            "--headles",
            "--",
            "--timeout 1",
            "--json",
            "--version --headless",
            "--headless status",
            "invalid",
            "status --timeout 0",
            "status --unknown",
            "userscripts add --file x --url y",
            "account setup user --password visible",
            "ca replace --key x",
            "history clear --hours 2",
        ] {
            assert!(parse(invalid).is_err(), "{invalid}");
        }
        assert!(parse("--headless").unwrap().headless);
        assert!(parse("--version").unwrap().version);
        let args = parse("filters refresh --json --timeout 42").unwrap();
        assert!(args.json);
        assert_eq!(args.timeout, Some(42));
    }

    #[tokio::test]
    async fn maps_options_to_the_shared_protocol_without_contacting_a_daemon() {
        let client = Client {
            json: true,
            timeout: Duration::from_secs(1),
        };
        for (args, op) in [
            ("--json status", "status"),
            ("version", "version"),
            ("updates", "check_updates"),
            ("reload", "reload"),
            ("logs --follow", "watch_logs"),
            ("logs", "recent_logs"),
            ("requests", "watch_requests"),
            ("stats --watch", "watch_statistics"),
            ("history --watch --limit 50", "watch_history"),
            ("history clear", "clear_history"),
            ("filters refresh", "refresh_filters"),
            ("filters failures", "filter_failures"),
            ("filters delete one.txt", "delete_filter_by_name"),
            ("filterlists", "catalog_filters"),
            ("filterlists languages", "catalog_languages"),
            ("filterlists tags", "catalog_tags"),
            ("filterlists licenses", "catalog_licenses"),
            ("filterlists syntaxes", "catalog_syntaxes"),
            ("filterlists get 42", "catalog_filter"),
            (
                "filters add --title List --group privacy --url https://rules.test/list",
                "add_filter",
            ),
            (
                "userscripts add --url https://scripts.test/file --disabled",
                "add_userscript",
            ),
            (
                "userscripts engine --enabled false",
                "set_userscript_engine",
            ),
            ("userscripts refresh file", "refresh_userscripts"),
            ("tls-failures exclude host.test", "add_exclusion"),
            ("account rotate-api-key", "rotate_api_key"),
            ("pac export", "export_pac"),
        ] {
            let op_data = client
                .operation(parse(args).unwrap().command.unwrap())
                .await
                .unwrap();
            assert_eq!(serde_json::to_value(op_data).unwrap()["op"], op, "{args}");
        }
        for args in [
            "history --hours 1 clear",
            "history --limit 0",
            "stats --watch settings",
            "userscripts engine",
        ] {
            let command = parse(args).unwrap().command.unwrap();
            assert_eq!(client.operation(command).await.err().unwrap().code, 2);
        }
        let history = parse("history --before 9 --hours 1 --limit 8 --blocked false").unwrap();
        let op = client.operation(history.command.unwrap()).await.unwrap();
        assert_eq!(
            serde_json::to_value(op).unwrap()["args"],
            json!({"before":9,"hours":1,"blocked":false,"limit":8})
        );
    }

    #[test]
    fn pac_patch_preserves_omitted_fields_and_compares_the_complete_previous_policy() {
        let saved = json!({"pac_enabled":true, "pac_proxy_host":"relay.test:8123",
            "pac_host_aliases":["relay.test"],"pac_direct_fqdns":[".internal.test"]});
        let request = input::pac(
            json!({"pac_enabled": false}).as_object().unwrap().clone(),
            saved.clone(),
        )
        .unwrap();
        assert!(!request.settings.pac_enabled);
        let expected = request.expected.unwrap();
        assert!(expected.pac_enabled);
        assert_eq!(request.settings.pac_host_aliases, expected.pac_host_aliases);
        assert_eq!(request.settings.pac_direct_fqdns, expected.pac_direct_fqdns);
        for bad in [
            json!({}),
            json!({"enabled":true}),
            json!({"pac_serve_mode": null}),
            json!({"pac_enabled":"true"}),
            json!({"pac_allowed_clients":1}),
        ] {
            assert!(input::pac(bad.as_object().unwrap().clone(), saved.clone()).is_err());
        }
    }
}
