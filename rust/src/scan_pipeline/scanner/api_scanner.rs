use std::iter::from_fn;
use std::mem::take;
use std::num::NonZeroUsize;
use std::thread::available_parallelism;

use gg_credential_store::{CredentialStore, ReadRequest};
use gg_url::ApiUrl;
use gitguardian_api::ApiConfig;
use gitguardian_api::api::v1::api_token::RetrieveCurrentApiToken;
use gitguardian_api::api::v1::metadata::RetrieveMetadata;
use gitguardian_api::api::v1::multiscan::MultiScan;
use gitguardian_api::api::v1::scan_create_incidents::ScanCreateIncidents;
use gitguardian_api::error::ApiError;
use gitguardian_api::http::StatusCode;
use gitguardian_api::models::api_token::scope::ApiTokenScope;
use gitguardian_api::models::diff_kind::DiffKind;
use gitguardian_api::models::scan_result::ScanResult;
use gitguardian_api::models::server_metadata::ServerMetadata;
use gitguardian_client::Error as ClientError;
use gitguardian_client::ureq::Client;
use pariter::IteratorExt;
use ureq::Agent;
use uuid::Uuid;

use crate::error::{Cause, Error};
use crate::scan_pipeline::{
    CacheKey, Document, ExtendedMatch, IgnoreKind, IgnoreReason, InputItem, Origin, ScanCache,
    ScanEvent, ScanInput, ScanLimits, Secret, SkipReason, Skipped,
};
use crate::subcommands::secret::scan::config::SecretScanConfig;

/// The limits used when the instance's limits cannot be fetched.
const DEFAULT_LIMITS: ScanLimits = ScanLimits {
    maximum_document_size: 1_048_576,
    maximum_documents_per_scan: 20,
    maximum_payload_size: 2_621_440,
};

/// The size in bytes reserved in a request for the data around the documents.
const SIZE_METADATA_OVERHEAD: usize = 10_240;

/// The longest file name the API accepts, in characters.
const API_PATH_MAX_LENGTH: usize = 256;

/// The size in bytes of the separator between two documents in a request.
const LIST_SEPARATOR_SIZE: usize = 2;

/// Scans content for secrets with the GitGuardian API, with one instance and one
/// token.
#[derive(Debug)]
pub struct ApiScanner {
    /// The client for the instance and token of the command.
    client: Client,
    /// The limits each scan applies.
    limits: ScanLimits,
    /// The number of requests sent in parallel.
    workers: NonZeroUsize,
    /// The part of every cache key that identifies the instance and the token.
    scope: CacheKey,
    /// Whether only the file name, without its directories, is sent to the API.
    filename_only: bool,
    /// The custom source to create incidents on, if any.
    source_uuid: Option<Uuid>,
}

impl ApiScanner {
    /// Returns a scanner for the instance of `secret_config`, with a token from
    /// `credential_store`.
    ///
    /// Checks the token's scopes and fetches the limits of the instance.
    /// Fails if no token is available or a scope is missing.
    pub fn new(
        agent: &Agent,
        credential_store: &CredentialStore,
        secret_config: &SecretScanConfig,
        cache: Option<&ScanCache>,
    ) -> Result<Self, Error> {
        let instance = secret_config.global.instance.value();
        let required_scopes = secret_config.required_token_scopes();
        let mut read_request = ReadRequest::default()
            .with_required_scopes(required_scopes.iter().map(ToString::to_string));
        if let Some(explicit_token) = secret_config.global.api_key.value() {
            read_request = read_request.with_explicit_token(explicit_token.expose());
        }
        let credential = credential_store.read(instance, &read_request)?;

        let api_url = ApiUrl::from(instance.clone());
        let config = ApiConfig::with_api_url(&credential.token, &api_url)
            .map_err(|error| Error::from(Cause::InvalidSetting(Box::new(error))))?;
        let client = Client::with_agent(config, agent.clone());

        let token = match client.send(&RetrieveCurrentApiToken) {
            Err(ClientError::Api(ApiError::Status {
                status: StatusCode::UNAUTHORIZED,
                ..
            })) => return Err(Cause::Unauthorized.into()),
            result => result?,
        };
        let missing_scopes: Vec<ApiTokenScope> = required_scopes
            .into_iter()
            .filter(|scope| !token.scopes.contains(scope))
            .collect();
        if !missing_scopes.is_empty() {
            return Err(Cause::MissingScopes(missing_scopes).into());
        }

        let key = CacheKey::new(&[&api_url.to_string(), &credential.token]);
        let mut limits = cache
            .and_then(|cache| cache.lookup_limits(&key))
            .or_else(|| {
                let limits = ScanLimits::from(&client.send(&RetrieveMetadata).ok()?);
                if let Some(cache) = cache {
                    cache.store_limits(&key, limits);
                }
                Some(limits)
            })
            .unwrap_or(DEFAULT_LIMITS);
        if let Some(size) = secret_config.maximum_document_size {
            limits.maximum_document_size = size.get();
        }
        if let Some(count) = secret_config.maximum_documents_per_scan {
            limits.maximum_documents_per_scan = count.get();
        }

        let processors = available_parallelism().unwrap_or(NonZeroUsize::MIN);
        let workers = processors.min(secret_config.maximum_workers);

        Ok(Self {
            client,
            limits,
            workers,
            scope: key,
            filename_only: secret_config.filename_only,
            source_uuid: secret_config.source_uuid,
        })
    }

    /// Returns the limits of the instance, with the overrides of the secret config.
    pub fn limits(&self) -> ScanLimits {
        self.limits
    }

    /// Scans the content of `input`, reusing fresh results from `cache` when one is
    /// given. Requests are sent as the iterator advances.
    ///
    /// Each scannable yields one event, except a group the instance does not scan,
    /// which yields one [`ScanEvent::Error`].
    pub fn scan<'scan, I: ScanInput>(
        &'scan self,
        input: I,
        cache: Option<&'scan ScanCache>,
    ) -> Result<impl Iterator<Item = ScanEvent> + use<'scan, I>, Error> {
        let client = self.client.clone();
        let source_uuid = self.source_uuid;
        let workers = self.workers.get();
        let items = input.scannables();
        let events = self
            .batch_scannables(items, cache)
            .parallel_map_custom(
                |options| options.threads(workers),
                move |batched| match batched {
                    Batched::Event(event) => vec![event],
                    Batched::Batch(documents) => Self::scan_batch(&client, source_uuid, documents),
                },
            )
            .flatten();
        Ok(events)
    }

    /// Turns `items` into events that need no request and batches of documents to send.
    fn batch_scannables<'scan, S: Iterator<Item = InputItem>>(
        &'scan self,
        items: S,
        cache: Option<&'scan ScanCache>,
    ) -> impl Iterator<Item = Batched> + use<'scan, S> {
        let cache = cache.filter(|_| self.source_uuid.is_none());
        let maximum_documents = self.limits.maximum_documents_per_scan.max(1);
        let maximum_payload_size = self.maximum_payload_size();
        let mut items = items;
        let mut batch: Vec<ApiDocument> = Vec::new();
        from_fn(move || 'batching: {
            for item in items.by_ref() {
                let document = match self.api_document_from_input(item, cache) {
                    Ok(document) => document,
                    Err(event) => break 'batching Some(Batched::Event(event)),
                };
                let payload_size: usize = batch.iter().map(|document| document.size).sum();
                let fits = batch.len() < maximum_documents
                    && payload_size + document.size <= maximum_payload_size;
                if !fits {
                    let full = take(&mut batch);
                    batch.push(document);
                    break 'batching Some(Batched::Batch(full));
                }
                batch.push(document);
            }
            if batch.is_empty() {
                None
            } else {
                Some(Batched::Batch(take(&mut batch)))
            }
        })
    }

    /// Returns the document to send for `item`, or its event if no request is needed.
    fn api_document_from_input(
        &self,
        item: InputItem,
        cache: Option<&ScanCache>,
    ) -> Result<ApiDocument, ScanEvent> {
        let scannable = match item {
            InputItem::Scannable(scannable) => scannable,
            InputItem::Skipped(skipped) => return Err(ScanEvent::Skipped(skipped)),
        };
        let Document { origin, content } = scannable
            .read(self.limits.maximum_document_size)
            .map_err(ScanEvent::Skipped)?;
        let filename = self.filename(&origin);

        let key = cache.map(|_| CacheKey::new(&[self.scope.as_str(), &filename, &content]));
        if let (Some(cache), Some(key)) = (cache, &key)
            && let Some(secrets) = cache.lookup(key)
        {
            return Err(ScanEvent::Scanned {
                origin,
                secrets,
                cache_key: None,
            });
        }

        let payload =
            gitguardian_api::models::document::Document::new(content).with_filename(filename);
        let size = serde_json::to_vec(&payload)
            .map_or(usize::MAX, |encoded| encoded.len() + LIST_SEPARATOR_SIZE);
        let limit = self.maximum_payload_size();
        if size > limit {
            return Err(ScanEvent::Skipped(Skipped {
                origin,
                reason: SkipReason::OverPayloadLimit { limit },
            }));
        }
        Ok(ApiDocument {
            origin,
            payload,
            key,
            size,
        })
    }

    /// Returns the largest size in bytes of the documents of one request.
    fn maximum_payload_size(&self) -> usize {
        self.limits
            .maximum_payload_size
            .saturating_sub(SIZE_METADATA_OVERHEAD)
    }

    /// Returns the name under which the API receives the document of `origin`.
    fn filename(&self, origin: &Origin) -> String {
        let name = match origin {
            Origin::File { path } => path.to_string_lossy().into_owned(),
            Origin::Document { id, .. } => id.clone(),
        };
        let name = match self.filename_only {
            true => name.rsplit(['/', '\\']).next().unwrap_or(&name).to_owned(),
            false => name,
        };
        let skip = name.chars().count().saturating_sub(API_PATH_MAX_LENGTH);
        name.chars().skip(skip).collect()
    }

    /// Scans `documents` in one request and returns their events.
    fn scan_batch(
        client: &Client,
        source_uuid: Option<Uuid>,
        documents: Vec<ApiDocument>,
    ) -> Vec<ScanEvent> {
        let mut entries = Vec::with_capacity(documents.len());
        let mut payloads = Vec::with_capacity(documents.len());
        for document in documents {
            entries.push((document.origin, document.key));
            payloads.push(document.payload);
        }
        let (response, payloads) = match source_uuid {
            Some(source_uuid) => {
                let call = ScanCreateIncidents::new(source_uuid, payloads);
                (client.send(&call), call.documents)
            }
            None => {
                let call = MultiScan {
                    all_secrets: Some(true),
                    ..MultiScan::new(payloads)
                };
                (client.send(&call), call.documents)
            }
        };
        Self::scan_events_from_response(response, entries, payloads)
    }

    /// Returns the secrets that `result` reports for `content`.
    fn secrets(content: &str, result: ScanResult) -> Vec<Secret> {
        let lines: Vec<&str> = content.split('\n').collect();
        result
            .policy_breaks
            .into_iter()
            .map(|policy_break| {
                let ignore_reason = match (&policy_break.diff_kind, policy_break.is_excluded) {
                    (Some(DiffKind::Deletion | DiffKind::Context), _) => Some(IgnoreReason {
                        kind: IgnoreKind::NotIntroduced,
                        detail: None,
                    }),
                    (_, true) => Some(IgnoreReason {
                        kind: IgnoreKind::BackendExcluded,
                        detail: policy_break.exclude_reason.clone(),
                    }),
                    _ => None,
                };
                Secret {
                    detector_display_name: policy_break.break_type,
                    matches: policy_break
                        .matches
                        .into_iter()
                        .map(|found| {
                            let indices = found
                                .index_start
                                .zip(found.index_end)
                                .map(|(start, end)| (start as usize, end as usize));
                            ExtendedMatch::new(found.match_type, found.r#match, &lines, indices)
                        })
                        .collect(),
                    ignore_reason,
                }
            })
            .collect()
    }

    /// Returns the events of the documents of one request, from its response.
    fn scan_events_from_response(
        response: Result<Vec<ScanResult>, ClientError>,
        entries: Vec<(Origin, Option<CacheKey>)>,
        payloads: Vec<gitguardian_api::models::document::Document>,
    ) -> Vec<ScanEvent> {
        match response {
            Ok(results) => entries
                .into_iter()
                .zip(payloads)
                .zip(results)
                .map(|(((origin, key), payload), result)| {
                    let secrets = Self::secrets(&payload.document, result);
                    ScanEvent::Scanned {
                        origin,
                        secrets,
                        cache_key: key,
                    }
                })
                .collect(),
            Err(ClientError::Api(
                error @ ApiError::Status {
                    status: StatusCode::BAD_REQUEST,
                    ..
                },
            )) => {
                let message = error.detail().unwrap_or_default().into_owned();
                entries
                    .into_iter()
                    .map(|(origin, _)| {
                        let reason = SkipReason::Rejected(message.clone());
                        ScanEvent::Skipped(Skipped { origin, reason })
                    })
                    .collect()
            }
            Err(error) => vec![ScanEvent::Error {
                files: entries.into_iter().map(|(origin, _)| origin).collect(),
                error: error.into(),
            }],
        }
    }
}

/// A document to send to the API, with its metadata.
struct ApiDocument {
    /// Where the document comes from.
    origin: Origin,
    /// The document sent to the API.
    payload: gitguardian_api::models::document::Document,
    /// The key under which a result without secrets is stored, if a cache is used.
    key: Option<CacheKey>,
    /// The size in bytes of the document in the request body.
    size: usize,
}

/// An item of the batched input of a scan.
enum Batched {
    /// An event that needs no request.
    Event(ScanEvent),
    /// Documents to send in one request.
    Batch(Vec<ApiDocument>),
}

impl From<&ServerMetadata> for ScanLimits {
    fn from(metadata: &ServerMetadata) -> Self {
        let preferences = metadata.secret_scan_preferences;
        Self {
            maximum_document_size: preferences.maximum_document_size as usize,
            maximum_documents_per_scan: preferences.maximum_documents_per_scan as usize,
            maximum_payload_size: metadata.maximum_payload_size() as usize,
        }
    }
}
