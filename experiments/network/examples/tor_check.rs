//! Isolated desktop connection test. The parent sends no wallet information.
//! A closed input pipe or a closed window ends the session and its tempdir.
use std::io::{self, Read, Write};
use std::sync::mpsc;
use std::time::Duration;
use templar_network_experiment::{NetworkService, TorStatus};

fn main() -> io::Result<()> {
    let mode = std::env::args().nth(1);
    let watch_peers = mode.as_deref() == Some("--session");
    let mut previous = Vec::new();
    let mut token = if watch_peers || mode.as_deref() == Some("--wallet") {
        let mut value = [0; 64];
        io::stdin().read_exact(&mut value)?;
        Some(String::from_utf8(value.to_vec()).map_err(io::Error::other)?)
    } else {
        None
    };
    let mut serving = false;
    let dir = tempfile::tempdir()?;
    let mut service = NetworkService::new()?;
    let (done, stop) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = io::stdin().read(&mut [0u8]);
        let _ = done.send(());
    });
    service.start_tor(dir.path());
    let mut last = None;
    loop {
        let progress = match service.tor_status() {
            TorStatus::Ready => 100,
            TorStatus::Starting { progress } => ((progress * 100.0) as u8).min(99),
            TorStatus::Off | TorStatus::Error => return Err(io::Error::other("Tor unavailable")),
        };
        if serving && progress != 100 {
            return Err(io::Error::other("Tor unavailable"));
        }
        if progress == 100 {
            if let Some(value) = token.take() {
                let port = service.serve_wallet(value)?;
                writeln!(io::stdout(), "PORT {port}")?;
                serving = true;
            }
        }
        if last != Some(progress) {
            writeln!(io::stdout(), "{progress}")?;
            io::stdout().flush()?;
            last = Some(progress);
        }
        if watch_peers && serving {
            let peers = service.tor_peers();
            if peers != previous {
                let addresses = peers
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                writeln!(io::stdout(), "PEERS {addresses}")?;
                io::stdout().flush()?;
                previous = peers;
            }
        }
        if !matches!(
            stop.recv_timeout(Duration::from_millis(250)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ) {
            break;
        }
    }
    service.stop_tor();
    Ok(())
}
