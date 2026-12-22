//! Per-launch loopback bridge. Only CONNECT is supported, never BIND,
//! remote UDP or plaintext HTTP forwarding. No local DNS resolution.
use super::{Client, NetworkService, TorStatus};
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{io, net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    time::timeout,
};

fn invalid() -> io::Error {
    io::Error::other("Tor tunnel rejected")
}

impl NetworkService {
    pub fn serve_wallet(&self, token: String) -> io::Result<u16> {
        if token.len() != 64
            || !token.bytes().all(|c| c.is_ascii_hexdigit())
            || self.tor_status() != TorStatus::Ready
        {
            return Err(invalid());
        }
        let session = self.tor.as_ref().ok_or_else(invalid)?;
        let mut alive = session.client.clone();
        let client = alive.borrow_and_update().clone().ok_or_else(invalid)?;
        let listener = self
            .runtime
            .block_on(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))?;
        let port = listener.local_addr()?.port();
        self.runtime.spawn(async move {
            let limit = Arc::new(Semaphore::new(32));
            let mut active = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _=alive.changed()=>break,
                    _=active.join_next(), if !active.is_empty()=>{},
                    result=listener.accept()=>{
                        let Ok((socket,_))=result else {break};
                        let Ok(permit)=limit.clone().try_acquire_owned() else {continue};
                        let client=client.clone();
                        let token=token.clone();
                        active.spawn(async move {
                            let _permit=permit;
                            let _=forward(socket,client,&token).await;
                        });
                    }
                }
            }
        });
        Ok(port)
    }
}

async fn forward(mut socket: TcpStream, client: Client, token: &str) -> io::Result<()> {
    // Authenticated remote seed resolution for the compact filter client.
    // Arti asks an exit, never the operating system resolver.
    let mut tag = [0];
    if timeout(Duration::from_secs(4), socket.peek(&mut tag)).await?? == 1 && tag[0] == b'R' {
        let host = timeout(Duration::from_secs(4), async {
            let mut auth = [0; 65];
            socket.read_exact(&mut auth).await?;
            if &auth[1..] != token.as_bytes() {
                return Err(invalid());
            }
            let mut name = vec![0; socket.read_u8().await? as usize];
            socket.read_exact(&mut name).await?;
            String::from_utf8(name).map_err(|_| invalid())
        })
        .await??;
        let seed = host
            .strip_prefix("x49.")
            .or_else(|| host.strip_prefix("x849."))
            .unwrap_or(&host);
        if !matches!(
            seed,
            "seed.testnet4.bitcoin.sprovoost.nl" | "seed.testnet4.wiz.biz"
        ) {
            return Err(invalid());
        }
        let addresses = timeout(Duration::from_secs(10), client.resolve(&host))
            .await?
            .map_err(|_| invalid())?;
        for ip in addresses {
            if let std::net::IpAddr::V4(addr) = ip {
                socket.write_all(&addr.octets()).await?;
            }
        }
        return Ok(());
    }
    let (host, port, socks) =
        timeout(Duration::from_secs(4), handshake(&mut socket, token)).await??;
    if port == 0
        || host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-".contains(&c))
        || !client.bootstrap_status().ready_for_traffic()
    {
        return Err(invalid());
    }
    let mut remote = timeout(Duration::from_secs(24), async {
        // An exit may silently drop Testnet4 connections. Leave time for
        // an independent circuit before the outer deadline expires.
        let first = if port == 48333 { 10 } else { 24 };
        match timeout(
            Duration::from_secs(first),
            client.connect((host.as_str(), port)),
        )
        .await
        {
            Ok(Ok(s)) => Ok(s),
            _ => {
                client
                    .isolated_client()
                    .connect((host.as_str(), port))
                    .await
            }
        }
    })
    .await?
    .map_err(|_| invalid())?;
    if socks {
        socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    } else {
        socket
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await?;
    }
    tokio::io::copy_bidirectional(&mut socket, &mut remote).await?;
    Ok(())
}

async fn handshake(s: &mut TcpStream, token: &str) -> io::Result<(String, u16, bool)> {
    let first = s.read_u8().await?;
    if first == 5 {
        // electrum-client offers password authentication plus no-auth.
        let mut methods = [0; 3];
        s.read_exact(&mut methods).await?;
        if methods != [2, 2, 0] {
            return Err(invalid());
        }
        s.write_all(&[5, 2]).await?;
        let mut auth = [0; 73];
        s.read_exact(&mut auth).await?;
        if &auth[..9] != b"\x01\x06wallet\x40" || &auth[9..] != token.as_bytes() {
            return Err(invalid());
        }
        s.write_all(&[1, 0]).await?;
        let mut cmd = [0; 4];
        s.read_exact(&mut cmd).await?;
        if cmd != [5, 1, 0, 3] {
            return Err(invalid());
        }
        let mut host = vec![0; s.read_u8().await? as usize];
        s.read_exact(&mut host).await?;
        return Ok((
            String::from_utf8(host).map_err(|_| invalid())?,
            s.read_u16().await?,
            true,
        ));
    }
    // Flutter sends the token outside HTTP, before CONNECT. Dart can
    // otherwise attach proxy credentials to the tunneled request as well.
    let flutter = first == b'T';
    let first = if flutter {
        let mut secret = [0; 64];
        s.read_exact(&mut secret).await?;
        if secret != token.as_bytes() {
            return Err(invalid());
        }
        s.read_u8().await?
    } else {
        first
    };
    if first != b'C' {
        return Err(invalid());
    }
    let mut bytes = vec![first];
    while !bytes.ends_with(b"\r\n\r\n") {
        if bytes.len() >= 4096 {
            return Err(invalid());
        }
        bytes.push(s.read_u8().await?);
    }
    let mut lines = std::str::from_utf8(&bytes).map_err(|_| invalid())?.lines();
    let target = lines
        .next()
        .and_then(|v| v.strip_prefix("CONNECT "))
        .and_then(|v| v.strip_suffix(" HTTP/1.1"))
        .ok_or_else(invalid)?;
    let expected = format!("Basic {}", STANDARD.encode(format!("wallet:{token}")));
    if !flutter
        && !lines.any(|l| {
            l.split_once(':').is_some_and(|(k, v)| {
                k.eq_ignore_ascii_case("proxy-authorization") && v.trim() == expected
            })
        })
    {
        return Err(invalid());
    }
    let (host, port) = target.rsplit_once(':').ok_or_else(invalid)?;
    Ok((host.to_owned(), port.parse().map_err(|_| invalid())?, false))
}
