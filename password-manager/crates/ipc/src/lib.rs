//! Typed, validated messages crossing trust boundaries:
//!
//! * [`dto`]    – UI ⇄ Rust security core (Tauri IPC).
//! * [`error`]  – structured, non-leaking error codes.
//! * [`origin`] – web-origin parsing and *exact* credential matching.
//! * [`bridge`] – browser extension ⇄ native host ⇄ desktop protocol.
//!
//! All inbound structures use `deny_unknown_fields`, closed enums and
//! explicit size limits.

#![forbid(unsafe_code)]

pub mod bridge;
pub mod dto;
pub mod error;
pub mod origin;

pub use error::{ErrorCode, ErrorDto};
