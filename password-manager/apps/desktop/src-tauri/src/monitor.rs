//! Background security monitor (runs once per second, independent of the UI).
//!
//! While the vault is unlocked it enforces, in Rust:
//! * **idle auto-lock** – based on a suspend-aware clock, so time asleep counts;
//! * **lock on suspend/hibernate** – detected as a jump between the boot-time
//!   clock (keeps running in suspend) and the awake clock (stops);
//! * **lock when the OS screen locks** (Linux: logind `LockedHint`; Windows:
//!   the input desktop is no longer `Default`), if enabled;
//! * **lock when minimised** (if enabled);
//! * the browser-bridge listener runs only while unlocked *and* enabled.
//!
//! Because this lives in the Rust core, a frozen, closed or tampered UI
//! cannot keep the vault unlocked.

use std::thread;
use std::time::{Duration, Instant};

use tauri::{AppHandle, Manager};

use crate::platform;
use crate::state::AppState;

const TICK: Duration = Duration::from_secs(1);
const SUSPEND_JUMP: Duration = Duration::from_secs(4);
const SCREEN_CHECK_EVERY: Duration = Duration::from_secs(3);

/// Starts the monitor thread.
pub fn spawn(app: AppHandle) {
    let _ = thread::Builder::new().name("aegis-monitor".into()).spawn(move || run(&app));
}

fn run(app: &AppHandle) {
    let mut last_boot = platform::boottime();
    let mut last_awake = platform::awake_time();
    let mut last_screen_check = Instant::now();
    loop {
        thread::sleep(TICK);
        let state = app.state::<AppState>();

        let boot = platform::boottime();
        let awake = platform::awake_time();
        let slept = boot.saturating_sub(last_boot).saturating_sub(awake.saturating_sub(last_awake));
        last_boot = boot;
        last_awake = awake;

        let Some(settings) = state.service.current_settings() else {
            state.bridge.stop();
            continue;
        };

        if slept > SUSPEND_JUMP {
            state.lock_vault(app, "suspend");
            continue;
        }
        if state.activity.idle() >= Duration::from_secs(u64::from(settings.auto_lock_secs)) {
            state.lock_vault(app, "idle");
            continue;
        }
        if settings.lock_on_screen_lock && last_screen_check.elapsed() >= SCREEN_CHECK_EVERY {
            last_screen_check = Instant::now();
            if platform::session_locked() {
                state.lock_vault(app, "screen_locked");
                continue;
            }
        }
        if settings.lock_on_minimize {
            let minimized = app.get_webview_window("main").and_then(|w| w.is_minimized().ok()).unwrap_or(false);
            if minimized {
                state.lock_vault(app, "minimized");
                continue;
            }
        }
        if settings.extension_bridge_enabled {
            state.bridge.ensure_running(app);
        } else {
            state.bridge.stop();
        }
    }
}
