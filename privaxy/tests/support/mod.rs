//! Each integration test binary has one test, so generating the initial
//! configuration under PRIVAXY_BASE_PATH cannot race another test.
use privaxy::configuration::{generate_random_hex, Configuration};
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::{Child, Command},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};

pub struct Fixture {
    pub home: PathBuf,
    server: Option<Child>,
}

impl Fixture {
    pub async fn new() -> (Self, Configuration) {
        let home = std::env::temp_dir().join(format!("privaxy-test-{}", generate_random_hex(16)));
        fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
        let fixture = Self { home, server: None };
        std::env::set_var("PRIVAXY_BASE_PATH", &fixture.home);
        std::env::set_var("PRIVAXY_CONTROL_SOCKET", fixture.socket());
        std::env::remove_var("PRIVAXY_CONTROL_GID");
        privaxy::install_tls_provider();
        let mut cfg = Configuration::read_from_home().await.unwrap();
        cfg.network.bind_addr = "127.0.0.1".into();
        cfg.auth.username = Some("fixture".into());
        cfg.auth.password_hash = Some(generate_random_hex(32));
        cfg.filters.clear();
        (fixture, cfg)
    }

    /// Call before starting any services that read PRIVAXY_BASE_PATH.
    #[allow(dead_code)]
    pub async fn second_ca(&self) -> privaxy::configuration::Ca {
        let alternate = self.home.join("second");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&alternate)
            .unwrap();
        std::env::set_var("PRIVAXY_BASE_PATH", alternate);
        let ca = Configuration::read_from_home().await.unwrap().ca;
        std::env::set_var("PRIVAXY_BASE_PATH", &self.home);
        ca
    }

    pub fn socket(&self) -> PathBuf {
        self.home.join("run/control.sock")
    }

    pub fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_privaxy"));
        command
            .env("PRIVAXY_IP_ADDRESS", "127.0.0.1")
            .env("PRIVAXY_BASE_PATH", &self.home)
            .env("PRIVAXY_CONTROL_SOCKET", self.socket())
            .env("PRIVAXY_FILTER_PATH", "filters")
            .env("PRIVAXY_USERSCRIPT_PATH", "userscripts")
            .env("NO_PROXY", "127.0.0.1")
            .env("no_proxy", "127.0.0.1");
        command
    }

    pub fn launch(&mut self, command: &mut Command) {
        assert!(self.server.is_none());
        self.server = Some(
            command
                .stderr(fs::File::create(self.home.join("server.log")).unwrap())
                .spawn()
                .unwrap(),
        );
    }

    pub async fn start(&mut self, cfg: &mut Configuration) -> reqwest::Client {
        assert!(self.server.is_none());
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let web = TcpListener::bind("127.0.0.1:0").await.unwrap();
        cfg.network.proxy_port = proxy.local_addr().unwrap().port();
        cfg.network.web_port = web.local_addr().unwrap().port();
        cfg.save().await.unwrap();
        drop((proxy, web));
        self.launch(&mut self.command());

        let web = reqwest::Client::builder().no_proxy().build().unwrap();
        wait_status(
            &web,
            &format!("http://127.0.0.1:{}/", cfg.network.web_port),
            200,
        )
        .await;
        proxy_client(cfg.network.proxy_port)
    }

    pub fn signal(&self, signal: &str) {
        let pid = self.server.as_ref().unwrap().id();
        assert!(Command::new("kill")
            .arg(signal)
            .arg(pid.to_string())
            .status()
            .unwrap()
            .success());
    }

    pub async fn stop(&mut self) {
        self.signal("-TERM");
        let child = self.server.as_mut().unwrap();
        timeout(Duration::from_secs(12), async {
            loop {
                if let Some(status) = child.try_wait().unwrap() {
                    assert!(status.success(), "server exited with {status}");
                    break;
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("server did not stop on SIGTERM");
        self.server = None;
        // A panic in a detached worker can leave the process exit code at zero.
        let log = fs::read_to_string(self.home.join("server.log")).unwrap();
        assert!(!log.contains("panicked at"), "server worker panicked");
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(child) = &mut self.server {
            let _ = child.kill();
            let _ = child.wait();
        }
        if std::thread::panicking() {
            if let Ok(log) = fs::read_to_string(self.home.join("server.log")) {
                eprintln!("{log}");
            }
        }
        let _ = fs::remove_dir_all(&self.home);
    }
}

pub fn proxy_client(port: u16) -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).unwrap())
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap()
}

pub async fn wait_status(client: &reqwest::Client, url: &str, expected: u16) {
    timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(response) = client.get(url).send().await {
                if response.status() == expected {
                    return;
                }
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{url} never returned {expected}"));
}

#[allow(dead_code)]
pub async fn reply(stream: TcpStream, rule: &str) {
    reply_with_type(stream, "text/plain", rule).await;
}

pub async fn reply_with_type(stream: TcpStream, content_type: &str, body: &str) {
    let mut stream = BufReader::new(stream);
    let mut line = String::new();
    while line != "\r\n" {
        line.clear();
        assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
    }
    stream
        .write_all(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nConnection: close\r\n\r\n{body}\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    stream.shutdown().await.unwrap();
}
