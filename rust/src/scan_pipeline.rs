//! Scans content for secrets.

#![allow(dead_code)]

mod scan_input;
mod scannable;
mod secret;

pub use scannable::{Scannable, Skipped};
