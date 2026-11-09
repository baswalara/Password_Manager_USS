//! Background security monitor (runs once per second, independent of the UI).
//!
//! While the vault is unlocked it enforces, in Rust:
//! * **idle auto-lock** – based on a suspend-aware clock, so time asleep counts.
//!   Activity reported by the (untrusted) UI only counts while the OS also saw
//!   real keyboard/mouse input: a scripted UI cannot keep the vault unlocked
//!   while the user is away (BUG-023);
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
const SYSTEM_IDLE_CHECK_EVERY: Duration = Duration::from_secs(10);

/// Starts the monitor thread.
pub fn spawn(app: AppHandle) {
    let _ = thread::Builder::new().name("aegis-monitor".into()).spawn(move || run(&app));
}

fn run(app: &AppHandle) {
    let mut last_boot = platform::boottime();
    let mut last_awake = platform::awake_time();
    let mut last_screen_check = Instant::now();
    // Last known system-wide input idle time (None = the desktop cannot tell).
    let mut system_idle: Option<Duration> = None;
    let mut last_system_check: Option<Instant> = None;
    let use_system_idle = !crate::under_e2e_automation();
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
            system_idle = None;
            last_system_check = None;
            continue;
        };

        if slept > SUSPEND_JUMP {
            state.lock_vault(app, "suspend");
            continue;
        }
        if use_system_idle && last_system_check.is_none_or(|t| t.elapsed() >= SYSTEM_IDLE_CHECK_EVERY) {
            last_system_check = Some(Instant::now());
            system_idle = platform::system_idle();
        }
        if idle_expired(state.activity.idle(), system_idle, Duration::from_secs(u64::from(settings.auto_lock_secs))) {
            system_idle = None;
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

/// Idle auto-lock decision. Idle time is the longer of "no activity reported
/// by the UI" and "no keyboard/mouse input at all" (when the OS can tell), so
/// the vault never locks later than with UI activity alone, and scripted UI
/// activity cannot keep it unlocked while nobody touches the computer.
fn idle_expired(ui_idle: Duration, system_idle: Option<Duration>, timeout: Duration) -> bool {
    ui_idle.max(system_idle.unwrap_or_default()) >= timeout
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: Duration = Duration::from_secs(60);

    #[test]
    fn ui_inactivity_alone_locks_as_before() {
        assert!(idle_expired(5 * MIN, Some(Duration::ZERO), 5 * MIN));
        assert!(idle_expired(5 * MIN, None, 5 * MIN));
        assert!(!idle_expired(4 * MIN, None, 5 * MIN));
    }

    #[test]
    fn scripted_ui_activity_cannot_keep_the_vault_unlocked() {
        // The UI claims activity a second ago, but nobody touched the computer.
        assert!(idle_expired(Duration::from_secs(1), Some(6 * MIN), 5 * MIN));
    }

    #[test]
    fn working_in_another_app_does_not_keep_the_vault_unlocked() {
        // Input elsewhere resets the system idle time, but not the UI's.
        assert!(idle_expired(6 * MIN, Some(Duration::from_secs(2)), 5 * MIN));
    }
}
