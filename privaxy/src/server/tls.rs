use rustls::{crypto::CryptoProvider, ClientConfig, ConfigBuilder, ServerConfig, WantsVerifier};
use std::sync::Arc;

/// Install the process default used by reqwest and Privaxy's TLS connections.
/// An existing provider chosen by the embedding application takes precedence.
pub fn install_tls_provider() {
    #[expect(
        deprecated,
        reason = "Privaxy uses ring to support MIPS and musl builds"
    )]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

fn provider() -> Arc<CryptoProvider> {
    CryptoProvider::get_default()
        .expect("TLS provider installed at startup")
        .clone()
}

pub(crate) fn client_builder() -> ConfigBuilder<ClientConfig, WantsVerifier> {
    ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("TLS provider supports the default protocol versions")
}

pub(crate) fn server_builder() -> ConfigBuilder<ServerConfig, WantsVerifier> {
    ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("TLS provider supports the default protocol versions")
}
