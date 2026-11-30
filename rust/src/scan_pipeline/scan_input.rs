use crate::scan_pipeline::{Scannable, Skipped};

/// The content a command scans.
///
/// An input yields scannables without reading them, so that the scanner can skip
/// content over its size limit before reading it.
pub trait ScanInput {
    /// Returns the scannables of the input, and the content it cannot provide.
    fn scannables(self) -> impl Iterator<Item = InputItem>;
}

/// An item of an input.
pub enum InputItem {
    /// Content to scan.
    Scannable(Scannable),
    /// Content the input cannot provide.
    Skipped(Skipped),
}
