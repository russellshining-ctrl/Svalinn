#![forbid(unsafe_code)]
//! Local, one-request-per-connection IPC. No network listeners or action executor.
mod protocol;
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
mod wire;
pub use protocol::*;
#[cfg(unix)]
pub use unix::{Endpoint, Listener};
#[cfg(windows)]
pub use windows::{Endpoint, Listener};
pub use wire::{IO_TIMEOUT, MAX_MESSAGE_BYTES, call, serve_one};
