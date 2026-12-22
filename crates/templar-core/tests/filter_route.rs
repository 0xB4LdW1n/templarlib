//! Separate process: the route and the selected sync method are host-wide.
#![cfg(feature = "block-filters")]

use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::mpsc,
    thread,
    time::Duration,
};
use templar_core::{
    bitcoin::{filters, wallet::WalletManager},
    derivation::generate_mnemonic_phrase,
    http, route,
};

#[test]
fn filter_dns_and_payjoin_use_authenticated_tor_and_stop_without_it() {
    let dir = tempfile::tempdir().unwrap();
    let wallet = WalletManager::new(dir.path(), &generate_mnemonic_phrase(12).unwrap()).unwrap();
    let token = "b".repeat(64);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    assert!(route::install_tor(
        listener.local_addr().unwrap().port(),
        &token
    ));
    filters::select(true);
    let request = wallet.sync_request();
    let (send, recv) = mpsc::channel();
    let worker = thread::spawn(move || {
        let _ = send.send(request.fetch().is_err());
    });
    listener.set_nonblocking(true).unwrap();
    let accept = || {
        let start = std::time::Instant::now();
        loop {
            if let Ok((mut stream, _)) = listener.accept() {
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut prefix = [0; 65];
                // The helper liveness check closes before sending data.
                if stream.read_exact(&mut prefix).is_err() {
                    continue;
                }
                assert_eq!(&prefix[1..], token.as_bytes());
                break (prefix[0], stream);
            }
            assert!(start.elapsed() < Duration::from_secs(8));
            thread::sleep(Duration::from_millis(10));
        }
    };
    let mut peers = std::collections::BTreeSet::new();
    for _ in 0..5 {
        let (tag, mut bootstrap) = accept();
        assert_eq!(tag, b'T');
        let mut buf = Vec::new();
        while !buf.ends_with(b"\r\n\r\n") {
            assert!(buf.len() < 100);
            let mut byte = [0];
            bootstrap.read_exact(&mut byte).unwrap();
            buf.push(byte[0]);
        }
        assert!(buf.starts_with(b"CONNECT ") && buf.ends_with(b":48333 HTTP/1.1\r\n\r\n"));
        assert!(peers.insert(buf));
    }
    let (tag, mut dns) = accept();
    assert_eq!(tag, b'R');
    let mut len = [0];
    dns.read_exact(&mut len).unwrap();
    let mut name = vec![0; len[0] as usize];
    dns.read_exact(&mut name).unwrap();
    assert_eq!(name, b"x49.seed.testnet4.bitcoin.sprovoost.nl");
    dns.write_all(&[192, 0, 2, 1]).unwrap();
    let (tag, mut peer) = accept();
    assert_eq!(tag, b'T');
    let expected = b"CONNECT 192.0.2.1:48333 HTTP/1.1\r\n\r\n";
    let mut buf = vec![0; expected.len()];
    peer.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, expected);
    let drain = filters::drain();
    assert!(recv.recv_timeout(Duration::from_secs(3)).unwrap());
    assert!(wallet.sync_request().fetch().is_err());
    worker.join().unwrap();
    drop(drain);
    let keys = thread::spawn(|| {
        http::keys_via_tor(
            "https://relay.invalid",
            "https://directory.invalid/.well-known/ohttp-gateway",
            "application/ohttp-keys",
            1024,
        )
    });
    let (tag, mut relay) = accept();
    assert_eq!(tag, b'T');
    let expected = b"CONNECT relay.invalid:443 HTTP/1.1\r\n\r\n";
    let mut buf = vec![0; expected.len()];
    relay.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, expected);
    drop(relay);
    assert!(keys.join().unwrap().is_err());
    drop(listener);
    assert!(wallet.sync_request().fetch().is_err());
    filters::select(false);
    route::clear_tor();
}
