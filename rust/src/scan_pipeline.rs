//! Scans content for secrets.

#![allow(dead_code)]

mod scan_input;
mod scannable;

pub use scannable::{Scannable, Skipped};
