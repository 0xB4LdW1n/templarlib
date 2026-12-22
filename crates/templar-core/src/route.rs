//! Process-wide transport, switched under the host call barrier. Only the private loopback endpoint can
//! be selected. A failed tunnel never clears this setting or resolves locally.
use std::{sync::RwLock, time::Duration};

#[derive(Clone)]
pub(crate) struct Route {
    port: u16,
    token: String,
}
static TOR: RwLock<Option<Route>> = RwLock::new(None);

/// Only the host may switch modes, after draining all active calls.
pub fn install_tor(port: u16, token: &str) -> bool {
    if port == 0 || token.len() != 64 || !token.bytes().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    *TOR.write().unwrap_or_else(|e| e.into_inner()) = Some(Route {
        port,
        token: token.to_owned(),
    });
    true
}
pub fn clear_tor() {
    *TOR.write().unwrap_or_else(|e| e.into_inner()) = None;
}
pub fn tor_enabled() -> bool {
    TOR.read().unwrap_or_else(|e| e.into_inner()).is_some()
}

pub(crate) fn electrum(
    url: &str,
    timeout: Duration,
    retry: u8,
    validate: bool,
) -> Result<electrum_client::Client, String> {
    let mut config = electrum_client::ConfigBuilder::new()
        .retry(retry)
        .timeout(Some(timeout))
        .validate_domain(validate);
    if let Some(tor) = TOR.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
        if !url.starts_with("ssl://") || !validate {
            return Err("Tor requires verified Electrum TLS".into());
        }
        let proxy = electrum_client::Socks5Config::with_credentials(
            format!("127.0.0.1:{}", tor.port),
            "wallet".into(),
            tor.token.clone(),
        );
        config = config
            .socks5(Some(proxy))
            .timeout(Some(Duration::from_secs(30)))
            .retry(0);
    }
    electrum_client::Client::from_config(url, config.build()).map_err(|e| e.to_string())
}

pub(crate) fn http_proxy() -> Result<Option<reqwest::Proxy>, String> {
    TOR.read()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|tor| {
            reqwest::Proxy::all(format!("http://127.0.0.1:{}", tor.port))
                .map(|p| p.basic_auth("wallet", &tor.token))
                .map_err(|_| "Invalid Tor proxy".to_string())
        })
        .transpose()
}

#[cfg(feature = "block-filters")]
pub(crate) fn current() -> Option<Route> {
    TOR.read().unwrap_or_else(|e| e.into_inner()).clone()
}

#[cfg(feature = "block-filters")]
impl Route {
    pub(crate) fn endpoint(&self) -> std::net::SocketAddr {
        (std::net::Ipv4Addr::LOCALHOST, self.port).into()
    }
    pub(crate) async fn authenticated(&self, tag: u8) -> std::io::Result<tokio::net::TcpStream> {
        use tokio::io::AsyncWriteExt;
        let mut s = tokio::net::TcpStream::connect(self.endpoint()).await?;
        s.write_u8(tag).await?;
        s.write_all(self.token.as_bytes()).await?;
        Ok(s)
    }

    pub(crate) async fn tunnel(
        &self,
        host: &str,
        port: u16,
    ) -> std::io::Result<tokio::net::TcpStream> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = self.authenticated(b'T').await?;
        s.write_all(format!("CONNECT {host}:{port} HTTP/1.1\r\n\r\n").as_bytes())
            .await?;
        const OK: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";
        let mut response = [0; OK.len()];
        s.read_exact(&mut response).await?;
        if response != OK {
            return Err(std::io::Error::other("Tor tunnel failed"));
        }
        Ok(s)
    }
}
