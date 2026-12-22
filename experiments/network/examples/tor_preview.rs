//! Test-only Flutter bridge. No wallet access, settings or permanent state.
//! Built explicitly as an example. Never linked by wallet-ffi.
use std::sync::Mutex;
use templar_network_experiment::{NetworkService, TorStatus};

struct Preview {
    service: NetworkService,
    data: tempfile::TempDir,
}

static PREVIEW: Mutex<Option<Preview>> = Mutex::new(None);

// -2 failed, -1 off, 0..=99 starting, 100 ready. Never round up to ready.
fn state(preview: &Preview) -> i32 {
    match preview.service.tor_status() {
        TorStatus::Error => -2,
        TorStatus::Off => -1,
        TorStatus::Starting { progress } => ((progress * 100.0) as i32).clamp(0, 99),
        TorStatus::Ready => 100,
    }
}

/// Commands from the preview: 0 reads, 1 starts, 2 stops.
#[no_mangle]
pub extern "C" fn templar_preview_tor(command: i32) -> i32 {
    std::panic::catch_unwind(|| {
        let Ok(mut slot) = PREVIEW.lock() else {
            return -2;
        };
        match command {
            0 => (),
            1 => {
                if slot.is_none() {
                    let Ok(dir) = tempfile::tempdir() else {
                        return -2;
                    };
                    let Ok(service) = NetworkService::new() else {
                        return -2;
                    };
                    *slot = Some(Preview { service, data: dir });
                }
                if let Some(preview) = slot.as_mut() {
                    preview.service.start_tor(preview.data.path());
                }
            }
            2 => {
                if let Some(mut preview) = slot.take() {
                    preview.service.stop_tor();
                }
            }
            _ => return -2,
        }
        slot.as_ref().map_or(-1, state)
    })
    .unwrap_or(-2)
}
