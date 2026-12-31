use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[cfg(feature = "web")]
pub const BUILD: &str = "web + headless";
#[cfg(not(feature = "web"))]
pub const BUILD: &str = "headless only";

/// Start Privaxy, or administer a running instance over its private Unix socket.
#[derive(Parser)]
#[command(name = "privaxy", disable_help_subcommand = true, after_help = format!(
    "Build: {BUILD}\nWith no command, start the daemon. Use COMMAND --help for details.\nSet PRIVAXY_CONTROL_SOCKET to select a daemon. Use - for non-secret stdin."
))]
pub struct Cli {
    /// Start only the proxy and local control socket
    #[arg(long)]
    pub headless: bool,
    /// Show the local executable's version and build mode
    #[arg(short = 'V', long)]
    pub version: bool,
    /// Print a JSON result or newline-delimited stream frames
    #[arg(long, global = true)]
    pub json: bool,
    /// Seconds to wait for a reply or subscription (default 60)
    #[arg(long, global = true, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..=86400))]
    pub timeout: Option<u64>,
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Subcommand)]
pub enum Command {
    /// Show daemon mode, proxy readiness and filter list health
    Status,
    /// Show the running daemon's version
    Version,
    /// Check for a newer release
    Updates,
    /// Reload from disk and wait for this filter rebuild
    Reload,
    /// Inspect the saved configuration offline
    #[command(subcommand)]
    Config(Config),
    /// Show or change live blocking
    Blocking { state: Option<Switch> },
    /// Follow live requests until interrupted
    Requests {
        #[arg(long)]
        follow: bool,
    },
    /// Show recent logs and optionally follow new entries
    Logs {
        #[arg(long)]
        follow: bool,
    },
    /// Show live counters, follow snapshots or configure history
    Stats {
        #[arg(long)]
        watch: bool,
        #[command(subcommand)]
        action: Option<Stats>,
    },
    /// Query, follow or clear stored history
    History(History),
    /// Manage filter subscriptions
    Filters {
        #[command(subcommand)]
        action: Option<Filters>,
    },
    /// Browse the FilterLists catalog
    Filterlists {
        #[command(subcommand)]
        action: Option<Catalog>,
    },
    /// Show or replace custom rules, one rule per line
    CustomFilters(Settings),
    /// Show or change hosts excluded from interception
    Exclusions {
        #[command(subcommand)]
        action: Option<Exclusions>,
    },
    /// Show or set include_only and inclusions using JSON
    Inclusions(Settings),
    /// Inspect, ignore or exclude hosts with TLS failures
    TlsFailures {
        #[command(subcommand)]
        action: Option<TlsFailures>,
    },
    /// Manage installed userscripts and engine policy
    Userscripts {
        #[command(subcommand)]
        action: Option<Scripts>,
    },
    /// Show or set listener, web TLS, GUI URL and DoH settings using JSON
    Network(Settings),
    /// Export the public certificate or validate and install a CA pair
    #[command(subcommand)]
    Ca(Ca),
    /// Inspect, configure or export the proxy auto-configuration script
    Pac {
        #[command(subcommand)]
        action: Option<Pac>,
    },
    /// Show or set logging and scriptlet diagnostics using JSON
    Debug(Settings),
    /// Inspect or administer the local web account
    Account {
        #[command(subcommand)]
        action: Option<Account>,
    },
}

#[derive(Subcommand)]
pub enum Config {
    /// Validate the existing config without creating, migrating or saving files
    Check,
}

#[derive(ValueEnum, Clone, Copy)]
pub enum Switch {
    On,
    Off,
}

#[derive(Args)]
pub struct Settings {
    #[command(subcommand)]
    pub action: Option<Set>,
}

#[derive(Subcommand)]
pub enum Set {
    /// Apply settings from FILE or - for stdin
    Set { file: PathBuf },
}

#[derive(Subcommand)]
pub enum Stats {
    /// Show saved settings and history database status
    Settings,
    /// Apply history settings from JSON
    Set { file: PathBuf },
}

#[derive(Args)]
pub struct History {
    /// Follow changes
    #[arg(long)]
    pub watch: bool,
    /// Window in hours (1-8760)
    #[arg(long)]
    pub hours: Option<u16>,
    /// Page backwards using next_before
    #[arg(long)]
    pub before: Option<u64>,
    /// Restrict to blocked (true) or allowed (false) requests
    #[arg(long)]
    pub blocked: Option<bool>,
    /// Page size (1-200)
    #[arg(long)]
    pub limit: Option<usize>,
    #[command(subcommand)]
    pub action: Option<HistoryAction>,
}

#[derive(Subcommand)]
pub enum HistoryAction {
    /// Delete all stored history
    Clear,
}

#[derive(Args)]
pub struct Source {
    /// Public subscription URL
    #[arg(long, conflicts_with = "url_file")]
    pub url: Option<String>,
    /// Read a single URL from an owner-only file
    #[arg(long)]
    pub url_file: Option<PathBuf>,
}

#[derive(Args)]
pub struct Filter {
    #[arg(long)]
    pub title: String,
    /// Default, Regional, Ads, Privacy, Malware or Social
    #[arg(long)]
    pub group: String,
    #[command(flatten)]
    pub source: Source,
}

#[derive(Subcommand)]
pub enum Filters {
    List,
    /// Report rejected rules in a local, expanded list without contacting the daemon
    Diagnose {
        /// UTF-8 file or - for stdin
        file: PathBuf,
        /// Parse with the same permissions as custom filters and official uBO lists
        #[arg(long)]
        trusted: bool,
    },
    /// Show response rule limits and disabled modifiers
    Status,
    Failures,
    /// Wait for this refresh to finish downloading and installing rules
    Refresh,
    Enable {
        #[arg(required = true)]
        names: Vec<String>,
    },
    Disable {
        #[arg(required = true)]
        names: Vec<String>,
    },
    Add {
        #[command(flatten)]
        filter: Filter,
        #[arg(long)]
        disabled: bool,
    },
    Update {
        name: String,
        #[command(flatten)]
        filter: Filter,
    },
    Delete {
        name: String,
    },
}

#[derive(Subcommand)]
pub enum Catalog {
    List,
    Get { id: u32 },
    Languages,
    Licenses,
    Syntaxes,
    Tags,
}

#[derive(Subcommand)]
pub enum Exclusions {
    Defaults,
    Add {
        host: String,
    },
    /// Replace all exclusions, one entry per line
    Set {
        file: PathBuf,
    },
}

#[derive(Subcommand)]
pub enum TlsFailures {
    /// Hide this host from the failure report
    Ignore { host: String },
    /// Add this host to the interception exclusions
    Exclude { host: String },
}

#[derive(Subcommand)]
pub enum Scripts {
    List,
    /// Print the installed source
    Source {
        name: String,
    },
    /// Set one or both engine switches
    Engine {
        #[arg(long)]
        enabled: Option<bool>,
        #[arg(long)]
        allow_private_network_requests: Option<bool>,
    },
    Enable {
        #[arg(required = true)]
        names: Vec<String>,
    },
    Disable {
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// Install from exactly one of --file, --url or --url-file
    Add {
        #[arg(long, conflicts_with_all = ["url", "url_file"])]
        file: Option<PathBuf>,
        #[command(flatten)]
        source: Source,
        #[arg(long)]
        disabled: bool,
    },
    Update {
        name: String,
        file: PathBuf,
    },
    Delete {
        name: String,
    },
    /// Refresh enabled URL-installed scripts, or one named script even if disabled
    Refresh {
        name: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum Ca {
    /// Write only the active public certificate in PEM format
    Export,
    /// Validate a certificate and private key without installing them
    Validate(Pair),
    /// Replace the signing CA using the supplied PEM files
    Replace(Pair),
}

#[derive(Args)]
pub struct Pair {
    #[arg(long)]
    pub cert: PathBuf,
    /// Unencrypted PEM in an owner-only file
    #[arg(long)]
    pub key: PathBuf,
}

#[derive(Subcommand)]
pub enum Pac {
    /// Show configured mode, active listener, advertised proxy and last error
    Status,
    Settings,
    /// Merge JSON fields into the current policy, rejecting conflicting saves
    Set {
        file: PathBuf,
    },
    /// Write the script to stdout even when hosting is disabled
    Export,
}

#[derive(Subcommand)]
pub enum Account {
    /// Create the initial administrator
    Setup {
        username: String,
        #[arg(long)]
        password_file: PathBuf,
    },
    /// Change the password using two owner-only files
    Password {
        #[arg(long)]
        current_password_file: PathBuf,
        #[arg(long)]
        new_password_file: PathBuf,
    },
    /// Reveal the current API key
    ApiKey,
    /// Invalidate the current API key and reveal its replacement
    RotateApiKey,
}
