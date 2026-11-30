use serde::{Deserialize, Serialize};

use crate::error::Error;
pub use crate::scan_pipeline::scanner::api_scanner::ApiScanner;
use crate::scan_pipeline::{CacheKey, Origin, ScanCache, ScanInput, Secret, Skipped};

mod api_scanner;

/// Scans content for secrets.
#[derive(Debug)]
pub enum Scanner {
    /// Scans with the GitGuardian API.
    Api(ApiScanner),
}

impl Scanner {
    /// Scans the content of `input`, reusing fresh results from `cache` when one is
    /// given.
    ///
    /// Each scannable yields one event, except a group the scanner could not scan,
    /// which yields one error event. Fails if the scan cannot start.
    pub fn scan<'scan, I: ScanInput>(
        &'scan self,
        input: I,
        cache: Option<&'scan ScanCache>,
    ) -> Result<impl Iterator<Item = ScanEvent> + use<'scan, I>, Error> {
        match self {
            Self::Api(scanner) => scanner.scan(input, cache),
        }
    }
}

/// The limits of an instance for scan requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanLimits {
    /// The size of the largest document, in bytes.
    pub maximum_document_size: usize,
    /// The largest number of documents in one request.
    pub maximum_documents_per_scan: usize,
    /// The size of the largest request body, in bytes.
    pub maximum_payload_size: usize,
}

/// What a scanner reports for a scannable or a group of scannables.
pub enum ScanEvent {
    /// A scannable was scanned, or its result came from the cache.
    Scanned {
        /// Where the scannable comes from.
        origin: Origin,
        /// The secrets found in the scannable.
        secrets: Vec<Secret>,
        /// The key under which the result may be cached. `None` for a result that
        /// came from the cache.
        cache_key: Option<CacheKey>,
    },
    /// A scannable was not scanned.
    Skipped(Skipped),
    /// A group of scannables could not be scanned.
    Error {
        /// Where the scannables of the group come from.
        files: Vec<Origin>,
        /// Why the group could not be scanned.
        error: Error,
    },
}
