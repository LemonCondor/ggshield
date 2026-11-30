//! Scans content for secrets.

#![allow(dead_code)]

mod scan_cache;
mod scan_input;
mod scannable;
mod scanner;
mod secret;

pub use scannable::{Scannable, Skipped};
pub use scanner::ScanLimits;
pub use secret::Secret;
