use serde::{Deserialize, Serialize};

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
