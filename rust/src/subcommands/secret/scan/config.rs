#![cfg_attr(not(test), expect(dead_code))]

use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::path::PathBuf;

use clap::{Args, ValueEnum};
use gitguardian_api::models::api_token::scope::ApiTokenScope;
use serde::Deserialize;
use uuid::Uuid;

use crate::config::ConfigParameterValue::CommandArg;
use crate::config::{Config, Setting, Sources};
use crate::error::Error;

#[derive(Debug, Default, Args)]
pub struct SecretScanArgs {
    /// Shorthand for `--format json`.
    #[arg(long, overrides_with = "format")]
    pub json: bool,
    /// Format to use for the output.
    #[arg(long, value_enum, overrides_with = "json")]
    pub format: Option<OutputFormat>,
    /// Redirect ggshield output to PATH.
    #[arg(long, short, value_name = "PATH")]
    pub output: Option<PathBuf>,
    /// Show secrets in plaintext instead of hiding them.
    #[arg(long)]
    pub show_secrets: bool,
    /// Do not scan paths that match the specified glob-like patterns.
    #[arg(long, value_name = "PATTERNS")]
    pub exclude: Vec<String>,
    /// Ignore secrets already known by GitGuardian dashboard.
    #[arg(long)]
    pub ignore_known_secrets: bool,
    /// Exclude results from a detector.
    #[arg(long, short = 'b', value_name = "DETECTOR")]
    pub banlist_detector: Vec<String>,
    /// Display full details about the dashboard incident if one is found (JSON and SARIF formats only). Requires the 'incidents:read' scope.
    #[arg(long)]
    pub with_incident_details: bool,
    /// Do not ignore any secret. Possible ignore-reason is shown as well.
    #[arg(long)]
    pub all_secrets: bool,
    /// Send only the file name (not the full path) to GitGuardian, so incidents record just the filename.
    #[arg(long)]
    pub filename_only: bool,
    /// Identifier of the custom source in GitGuardian. If used, incidents will be created and visible on the dashboard. Requires the 'scan:create-incidents' scope.
    #[arg(long)]
    pub source_uuid: Option<String>,
}

/// The format of a scan report.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    #[default]
    Text,
    Json,
    Sarif,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct IgnoredMatch {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(rename = "match")]
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretScanConfig {
    pub global: Config,
    pub output_format: OutputFormat,
    pub output: Option<PathBuf>,
    pub show_secrets: bool,
    pub ignored_detectors: BTreeSet<String>,
    pub ignored_matches: Vec<IgnoredMatch>,
    pub ignored_paths: BTreeSet<String>,
    pub ignore_known_secrets: bool,
    pub with_incident_details: bool,
    pub all_secrets: bool,
    pub prereceive_remediation_message: String,
    pub source_uuid: Option<Uuid>,
    pub fail_on_server_error: bool,
    pub filename_only: bool,
    pub maximum_document_size: Option<NonZeroUsize>,
    pub maximum_documents_per_scan: Option<NonZeroUsize>,
    pub maximum_workers: NonZeroUsize,
}

const DEFAULT_MAXIMUM_WORKERS: NonZeroUsize = NonZeroUsize::new(32).expect("32 is not zero");

impl SecretScanConfig {
    /// Returns the scopes that the GitGuardian API token must have to execute a command with this config
    pub fn required_token_scopes(&self) -> Vec<ApiTokenScope> {
        let mut scopes = vec![ApiTokenScope::Scan];
        if self.with_incident_details {
            scopes.push(ApiTokenScope::IncidentsRead);
        }
        if self.source_uuid.is_some() {
            scopes.push(ApiTokenScope::ScanCreateIncidents);
        }
        scopes
    }

    pub fn new(sources: &Sources, global: Config, args: SecretScanArgs) -> Result<Self, Error> {
        let flag = |option: &'static str, key: &'static str| {
            let setting = Setting::new().option(option).key(key).default_value(false);
            sources.flag(setting).value().copied().unwrap_or(false)
        };

        let mut ignored_detectors = sources.list::<String>("secret.ignored_detectors")?;
        ignored_detectors.push(CommandArg(args.banlist_detector));
        let mut ignored_paths = sources.list::<String>("secret.ignored_paths")?;
        ignored_paths.push(CommandArg(args.exclude));
        let ignored_matches = sources.list::<IgnoredMatch>("secret.ignored_matches")?;

        let fail_on_server_error = sources.flag(
            Setting::new()
                .option("fail_on_server_error")
                .variable("GITGUARDIAN_FAIL_ON_SERVER_ERROR")
                .key("secret.fail_on_server_error")
                .default_value(true),
        );
        let prereceive_remediation_message = sources
            .setting::<String>(Setting::new().key("secret.prereceive_remediation_message"))?;
        let source_uuid = sources.setting::<Uuid>(
            Setting::new()
                .option("source_uuid")
                .key("secret.source_uuid"),
        )?;
        let maximum_document_size = sources.setting(Setting::new().variable("GG_MAX_DOC_SIZE"))?;
        let maximum_documents_per_scan = sources.setting(Setting::new().variable("GG_MAX_DOCS"))?;
        let maximum_workers = sources.setting(
            Setting::new()
                .variable("GG_MAX_WORKERS")
                .default_value(DEFAULT_MAXIMUM_WORKERS),
        )?;

        let output_format = if args.json {
            OutputFormat::Json
        } else {
            args.format.unwrap_or_default()
        };

        Ok(Self {
            global,
            output_format,
            output: args.output,
            show_secrets: flag("show_secrets", "secret.show_secrets"),
            ignored_detectors: ignored_detectors.all().flatten().cloned().collect(),
            ignored_matches: ignored_matches.all().flatten().cloned().collect(),
            ignored_paths: ignored_paths.all().flatten().cloned().collect(),
            ignore_known_secrets: flag("ignore_known_secrets", "secret.ignore_known_secrets"),
            with_incident_details: flag("with_incident_details", "secret.with_incident_details"),
            all_secrets: flag("all_secrets", "secret.all_secrets"),
            prereceive_remediation_message: prereceive_remediation_message
                .value()
                .cloned()
                .unwrap_or_default(),
            source_uuid: source_uuid.value().copied(),
            fail_on_server_error: fail_on_server_error.value().copied().unwrap_or(true),
            filename_only: flag("filename_only", "secret.filename_only"),
            maximum_document_size: maximum_document_size.value().copied(),
            maximum_documents_per_scan: maximum_documents_per_scan.value().copied(),
            maximum_workers: maximum_workers
                .value()
                .copied()
                .unwrap_or(DEFAULT_MAXIMUM_WORKERS),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::fs::write;

    use clap::{Command, FromArgMatches};
    use tempfile::tempdir;
    use yare::parameterized;

    use super::*;
    use crate::cli::GlobalOptions;
    use crate::test_support::exclusive;

    fn secret_config(yaml: &str, arguments: &[&str]) -> SecretScanConfig {
        let _guard = exclusive();
        let directory = tempdir().expect("tempdir");
        let path = directory.path().join(".gitguardian.yaml");
        write(&path, yaml).expect("write");
        let command =
            SecretScanArgs::augment_args(GlobalOptions::augment_args(Command::new("ggshield")));
        let config_path = path.to_str().expect("utf-8 path");
        let matches = command
            .try_get_matches_from(
                ["ggshield", "--config-path", config_path]
                    .iter()
                    .chain(arguments),
            )
            .expect("arguments");
        let args = SecretScanArgs::from_arg_matches(&matches).expect("secret scan arguments");
        let sources = Sources::load(matches).expect("sources");
        let global = Config::try_from(&sources).expect("global config");
        SecretScanConfig::new(&sources, global, args).expect("secret config")
    }

    /// GIVEN ignore lists in the config file and on the command line
    /// WHEN the secret config is built
    /// THEN each list holds the values of both.
    #[test]
    fn ignore_lists_merge_the_file_and_the_command_line() {
        let config = secret_config(
            "version: 2\nsecret:\n  ignored_detectors: [AWS Keys]\n  ignored_paths: [vendor/**]\n  \
             ignored_matches:\n  - name: token\n    match: abcdef\n",
            &["-b", "Generic Password", "--exclude", "dist/**"],
        );

        assert_eq!(
            config.ignored_detectors,
            BTreeSet::from(["AWS Keys".to_string(), "Generic Password".to_string()])
        );
        assert_eq!(
            config.ignored_paths,
            BTreeSet::from(["dist/**".to_string(), "vendor/**".to_string()])
        );
        assert_eq!(
            config.ignored_matches,
            [IgnoredMatch {
                name: Some("token".to_string()),
                value: "abcdef".to_string(),
            }]
        );
    }

    /// GIVEN a flag set to false in the config file and given on the command line
    /// WHEN the secret config is built
    /// THEN the command line wins, and flags only in the file keep their value.
    #[test]
    fn a_command_line_flag_overrides_the_file() {
        let config = secret_config(
            "version: 2\nsecret:\n  show_secrets: false\n  ignore_known_secrets: true\n",
            &["--show-secrets"],
        );

        assert!(config.show_secrets);
        assert!(config.ignore_known_secrets);
        assert!(!config.all_secrets);
    }

    /// GIVEN secret scan settings that do or do not need extra token scopes
    /// WHEN the required token scopes are computed
    /// THEN `scan` is always required, and each extra scope only with its setting.
    #[parameterized(
        plain_scan = { &[], &[ApiTokenScope::Scan] },
        incident_details_and_source = {
            &["--with-incident-details", "--source-uuid", "8a8c5b0e-4c1f-4e2b-9a43-3f6f2f1d7c11"],
            &[ApiTokenScope::Scan, ApiTokenScope::IncidentsRead, ApiTokenScope::ScanCreateIncidents]
        },
    )]
    fn token_scopes_follow_the_settings(arguments: &[&str], expected: &[ApiTokenScope]) {
        let config = secret_config("version: 2\n", arguments);

        assert_eq!(config.required_token_scopes(), expected);
    }
}
