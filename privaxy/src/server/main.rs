const RUST_LOG_ENV_KEY: &str = "RUST_LOG";

#[tokio::main]
async fn main() -> std::process::ExitCode {
    if std::env::var(RUST_LOG_ENV_KEY).is_err() {
        std::env::set_var(RUST_LOG_ENV_KEY, "privaxy=info");
    }

    match privaxy::run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Privaxy: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
