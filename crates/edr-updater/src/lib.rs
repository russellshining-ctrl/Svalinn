#![forbid(unsafe_code)]
mod install;
mod source;
pub use install::{Snapshot, install, snapshot};
pub use source::Feed;
