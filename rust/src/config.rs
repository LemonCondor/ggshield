//! The global configuration of ggshield.
//! Subcommands should define their own configurations
//! to define command-specific configuration settings
//! using the [crate::config::Setting] builder to build
//! from the collected configuration [crate::config::Sources].
use std::convert::Infallible;
use std::fmt;
use std::io::Error as IoError;
use std::path::PathBuf;
use std::str::FromStr;

use clap::CommandFactory;
use clap::error::ErrorKind;
use gg_url::{ApiUrl, DashboardUrl};
use log::LevelFilter;
use serde_yaml_ng::Error as YamlError;

use crate::cli::GGShield;
use crate::config::config_parameter::ConfigParameterValue::{CommandArg, DotEnv, ProcessEnv};
pub use crate::config::config_parameter::{ConfigParameter, ConfigParameterValue, HasDefault};
pub use crate::config::sources::{Setting, Sources};
use crate::error::Error;

mod config_parameter;
mod env;
mod file;
mod sources;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("could not locate the ggshield config directory")]
    DirectoryNotFound,
    #[error("{}", .path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: IoError,
    },
    #[error("{}", .path.display())]
    Parse {
        path: PathBuf,
        #[source]
        source: YamlError,
    },
    #[error("Don't know how to load config version {0}")]
    UnsupportedVersion(i64),
    #[error("{}: line {line}, column {column}: {reason}", .path.display())]
    DotEnvSyntax {
        path: PathBuf,
        line: usize,
        column: usize,
        reason: String,
    },
}

/// The configuration of ggshield, consolidated from various sources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub config_path: ConfigParameter<PathBuf>,
    pub instance: ConfigParameter<DashboardUrl, HasDefault>,
    pub verbosity: ConfigParameter<LevelFilter, HasDefault>,
    pub insecure: ConfigParameter<bool, HasDefault>,
    pub check_for_updates: ConfigParameter<bool, HasDefault>,
    pub api_key: ConfigParameter<ApiKey>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ApiKey(String);

impl ApiKey {
    /// Returns the key in clear text.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl FromStr for ApiKey {
    type Err = Infallible;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Ok(Self(text.to_owned()))
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApiKey(..)")
    }
}

impl TryFrom<&Sources> for Config {
    type Error = Error;

    fn try_from(sources: &Sources) -> Result<Self, Self::Error> {
        let config_path = sources.setting(Setting::new().option("config_path"))?;

        let mut instance = sources.setting(
            Setting::new()
                .option("instance")
                .variable("GITGUARDIAN_INSTANCE")
                .key("instance")
                .default_value(DashboardUrl::default()),
        )?;
        let api_url =
            sources.setting::<ApiUrl, _>(Setting::new().variable("GITGUARDIAN_API_URL"))?;
        let instance_in_environment = instance
            .values()
            .iter()
            .any(|value| matches!(value, ProcessEnv(_) | DotEnv(_)));
        if !instance_in_environment {
            for value in api_url.values() {
                instance.push(value.clone().map(DashboardUrl::from));
            }
        }

        let verbose = sources.setting::<u8, _>(Setting::new().option("verbose"))?;
        let debug = sources.flag(Setting::new().option("debug"));
        let mut verbosity = ConfigParameter::with_default(LevelFilter::Info);
        match (debug.value().copied(), verbose.value().copied()) {
            (Some(true), _) | (_, Some(2..)) => verbosity.push(CommandArg(LevelFilter::Trace)),
            (_, Some(1)) => verbosity.push(CommandArg(LevelFilter::Debug)),
            _ => {}
        }

        let mut insecure = sources.flag(
            Setting::new()
                .option("insecure")
                .key("insecure")
                .default_value(false),
        );
        let allow_self_signed = sources.flag(Setting::new().option("allow_self_signed"));
        if allow_self_signed.value() == Some(&true) {
            insecure.push(CommandArg(true));
        }

        let check = sources.flag(Setting::new().option("check_for_updates"));
        let no_check = sources.flag(Setting::new().option("no_check_for_updates"));
        let mut check_for_updates = ConfigParameter::with_default(true);
        match (check.value().copied(), no_check.value().copied()) {
            (Some(true), Some(true)) => {
                let conflict = GGShield::command().error(
                    ErrorKind::ArgumentConflict,
                    "the argument '--check-for-updates' cannot be used with '--no-check-for-updates'",
                );
                return Err(conflict.into());
            }
            (Some(true), _) => check_for_updates.push(CommandArg(true)),
            (_, Some(true)) => check_for_updates.push(CommandArg(false)),
            _ => {}
        }

        let api_key = sources.setting(Setting::new().variable("GITGUARDIAN_API_KEY"))?;

        Ok(Config {
            config_path,
            instance,
            verbosity,
            insecure,
            check_for_updates,
            api_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GIVEN an API key
    /// WHEN it is formatted for debugging
    /// THEN the key itself does not appear.
    #[test]
    fn an_api_key_is_hidden_from_debug_output() {
        let api_key = ApiKey::from_str("ggtt-v-12345").expect("api key");

        assert!(!format!("{api_key:?}").contains("12345"));
    }
}
