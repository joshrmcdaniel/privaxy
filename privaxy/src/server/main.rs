use std::{ffi::OsString, process::ExitCode};

const USAGE: &str = "Usage: privaxy [--headless | --help | --version]
  --headless   Run the proxy and private Unix control socket without the web UI or HTTP API
  --help       Show this help
  --version    Show the version and build mode";

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Start,
    Headless,
    Help,
    Version,
}

fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Command, ()> {
    let Some(first) = args.next() else {
        return Ok(Command::Start);
    };
    if args.next().is_some() {
        return Err(());
    }
    match first.to_str() {
        Some("--headless") => Ok(Command::Headless),
        Some("-h" | "--help") => Ok(Command::Help),
        Some("-V" | "--version") => Ok(Command::Version),
        _ => Err(()),
    }
}

fn main() -> ExitCode {
    // Parse before starting a runtime or touching the configuration. Avoid
    // echoing potential credential arguments on the error path.
    let build = if cfg!(feature = "web") {
        "web + headless"
    } else {
        "headless only"
    };
    let headless = match parse(std::env::args_os().skip(1)) {
        Ok(Command::Start) => !cfg!(feature = "web"),
        Ok(Command::Headless) => true,
        Ok(Command::Help) => {
            println!("{USAGE}\nBuild: {build}");
            return ExitCode::SUCCESS;
        }
        Ok(Command::Version) => {
            println!("privaxy {} ({build})", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        Err(()) => {
            eprintln!("Privaxy: invalid arguments\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if std::env::var_os("RUST_LOG").is_none() {
        std::env::set_var("RUST_LOG", "privaxy=info");
    }
    match serve(headless) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Privaxy: {error}");
            ExitCode::FAILURE
        }
    }
}

#[tokio::main]
async fn serve(headless: bool) -> Result<(), String> {
    if headless {
        privaxy::run_headless().await
    } else {
        privaxy::run().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_unknown_commands_and_extra_arguments() {
        assert_eq!(parse(std::iter::empty()), Ok(Command::Start));
        assert_eq!(
            parse(["--headless".into()].into_iter()),
            Ok(Command::Headless)
        );
        for input in [
            "--headles",
            "status",
            "--headless status",
            "--version --headless",
        ] {
            assert!(parse(input.split_whitespace().map(OsString::from)).is_err());
        }
    }
}
