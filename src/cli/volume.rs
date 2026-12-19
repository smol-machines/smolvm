//! Named volume commands: what the store holds, and deleting a volume.
//!
//! A named volume (`-v NAME:/path`) is made on first use and outlives the
//! machines that mount it, so these are how a user sees what is kept and lets
//! one go. Both ask this host's volume engine, as the API's `/volumes` routes do.

use clap::{Args, Subcommand};
use smolvm::mighty_volume::{EngineReport, NamespaceUsage};
use smolvm::Result;

/// Named volume commands
#[derive(Subcommand, Debug)]
pub enum VolumeCmd {
    /// Show what each namespace keeps in the volume store
    Usage(UsageCmd),

    /// Delete a named volume
    ///
    /// Its name goes at once and the store's collector removes what no other
    /// volume needs. A volume a paused machine holds is refused; one that does
    /// not exist is not an error.
    #[command(visible_alias = "delete")]
    Rm(RmCmd),
}

impl VolumeCmd {
    pub fn run(self) -> Result<()> {
        match self {
            VolumeCmd::Usage(cmd) => cmd.run(),
            VolumeCmd::Rm(cmd) => cmd.run(),
        }
    }
}

/// Show what each namespace keeps in the volume store
#[derive(Args, Debug)]
pub struct UsageCmd {
    /// Output in JSON format, as `GET /api/v1/volumes/usage` answers
    #[arg(long)]
    pub json: bool,
}

impl UsageCmd {
    pub fn run(self) -> Result<()> {
        let namespaces = smolvm::mighty_volume::usage_by_namespace()?;
        let engine = smolvm::mighty_volume::engine_report();
        if self.json {
            let response = smolvm::api::handlers::volumes::NamedVolumeUsageResponse {
                namespaces,
                collector_age_seconds: engine.collector_age_seconds,
                engine_answered: engine.answered,
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&response)
                    .map_err(|e| smolvm::Error::config("volume usage", e.to_string()))?
            );
            return Ok(());
        }
        print!("{}", usage_table(&namespaces, engine));
        Ok(())
    }
}

/// The usage as a table, then what the engine says of the store's collector:
/// a store nobody collects keeps what deleted volumes left.
fn usage_table(namespaces: &[NamespaceUsage], engine: EngineReport) -> String {
    let mut out = String::new();
    if namespaces.is_empty() {
        out.push_str("No volumes.\n");
    } else {
        let label = |usage: &NamespaceUsage| {
            if usage.namespace.is_empty() {
                "-".to_string()
            } else {
                usage.namespace.clone()
            }
        };
        let width = namespaces
            .iter()
            .map(|usage| label(usage).len())
            .chain(["NAMESPACE".len()])
            .max()
            .unwrap_or_default();
        out.push_str(&format!(
            "{:<width$}  {:>7}  STORED\n",
            "NAMESPACE", "VOLUMES"
        ));
        for usage in namespaces {
            out.push_str(&format!(
                "{:<width$}  {:>7}  {}\n",
                label(usage),
                usage.volumes,
                super::format_bytes(usage.stored_bytes)
            ));
        }
    }
    match (engine.answered, engine.collector_age_seconds) {
        (false, _) => out.push_str(
            "\nThe volume engine on this host did not answer: no volume is served here.\n",
        ),
        (true, None) => out.push_str(
            "\nThe store has not been collected: what deleted volumes left is still kept.\n",
        ),
        (true, Some(age)) => {
            out.push_str(&format!("\nCollector last ran {} ago.\n", ago(age)));
        }
    }
    out
}

/// `age` seconds, in the largest whole unit.
fn ago(age: u64) -> String {
    match age {
        0..60 => format!("{age}s"),
        60..3600 => format!("{}m", age / 60),
        3600..86400 => format!("{}h", age / 3600),
        _ => format!("{}d", age / 86400),
    }
}

/// Delete a named volume
#[derive(Args, Debug)]
pub struct RmCmd {
    /// The volume's name, as given to `-v NAME:/path`
    #[arg(value_name = "NAME")]
    pub name: String,

    /// The namespace the volume is in, as given to `machine create
    /// --volume-namespace`
    #[arg(long, value_name = "NAMESPACE")]
    pub namespace: Option<String>,
}

impl RmCmd {
    pub fn run(self) -> Result<()> {
        smolvm::mighty_volume::delete_named(self.namespace.as_deref(), &self.name)?;
        println!("Deleted volume '{}'", self.name);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage(namespace: &str, volumes: u64, stored_bytes: u64) -> NamespaceUsage {
        NamespaceUsage {
            namespace: namespace.to_string(),
            volumes,
            stored_bytes,
        }
    }

    #[test]
    fn usage_is_a_table_with_the_collectors_age_under_it() {
        let table = usage_table(
            &[usage("", 2, 3 << 20), usage("acme", 12, 5 << 30)],
            EngineReport {
                answered: true,
                collector_age_seconds: Some(7200),
            },
        );
        assert_eq!(
            table,
            "NAMESPACE  VOLUMES  STORED\n\
             -                2  3.0 MB\n\
             acme            12  5.0 GB\n\
             \n\
             Collector last ran 2h ago.\n"
        );
    }

    #[test]
    fn usage_says_when_the_store_is_not_collected_or_the_engine_is_silent() {
        let never = usage_table(
            &[],
            EngineReport {
                answered: true,
                collector_age_seconds: None,
            },
        );
        assert!(never.starts_with("No volumes.\n"), "{never}");
        assert!(never.contains("has not been collected"), "{never}");
        let silent = usage_table(
            &[],
            EngineReport {
                answered: false,
                collector_age_seconds: None,
            },
        );
        assert!(silent.contains("did not answer"), "{silent}");
    }

    #[test]
    fn an_age_is_shown_in_its_largest_whole_unit() {
        assert_eq!(ago(59), "59s");
        assert_eq!(ago(60), "1m");
        assert_eq!(ago(3599), "59m");
        assert_eq!(ago(86_400 * 3), "3d");
    }
}
