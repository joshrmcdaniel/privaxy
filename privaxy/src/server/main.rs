mod cli;

use std::process::ExitCode;

fn main() -> ExitCode {
    // Parse before creating a daemon runtime, opening files or setting up logs.
    let headless = match cli::run() {
        Ok(cli::Invocation::Serve { headless }) => headless,
        Ok(cli::Invocation::Done) => return ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Privaxy: {}", err.message);
            return ExitCode::from(err.code);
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
