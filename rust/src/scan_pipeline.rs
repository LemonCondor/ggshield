//! Scans content for secrets.

#![allow(dead_code)]

mod scan_cache;
mod scan_input;
mod scannable;
mod scanner;
mod secret;

pub use scan_cache::{CacheKey, ScanCache};
pub use scan_input::{InputItem, ScanInput};
pub use scannable::{Document, Origin, Scannable, SkipReason, Skipped};
pub use scanner::{ScanEvent, ScanLimits};
pub use secret::{ExtendedMatch, IgnoreKind, IgnoreReason, Secret};
