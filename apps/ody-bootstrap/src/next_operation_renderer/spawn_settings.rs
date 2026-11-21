//! Resolve a user selection only for a new delegated launch.
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize, de};
use unicode_general_category::{GeneralCategory, get_general_category};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Groups {
    astra: String,
    sol: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Selection {
    model: String,
    reasoning_effort: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Models {
    astra: String,
    sol: String,
    #[serde(default = "legacy_efforts")]
    reasoning_effort: Groups,
    #[serde(default, deserialize_with = "read_stages")]
    stages: BTreeMap<String, Selection>,
}

// Struct fields already reject duplicate JSON keys. Apply the same rule to stage numbers.
fn read_stages<'de, D: Deserializer<'de>>(
    input: D,
) -> Result<BTreeMap<String, Selection>, D::Error> {
    struct Stages;
    impl<'de> de::Visitor<'de> for Stages {
        type Value = BTreeMap<String, Selection>;
        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a map of distinct delegated stages")
        }
        fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut stages = BTreeMap::new();
            while let Some((stage, selection)) = map.next_entry()? {
                if stages.insert(stage, selection).is_some() {
                    return Err(de::Error::custom("duplicate stage in model settings"));
                }
            }
            Ok(stages)
        }
    }
    input.deserialize_map(Stages)
}

fn legacy_efforts() -> Groups {
    Groups { astra: "high".into(), sol: "high".into() }
}

fn printable_id_char(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_graphic();
    }
    use GeneralCategory::*;
    !matches!(
        get_general_category(c),
        Control
            | Format
            | PrivateUse
            | Unassigned
            | Surrogate
            | SpaceSeparator
            | LineSeparator
            | ParagraphSeparator
    )
}

fn validate(model: &str, effort: &str) -> io::Result<()> {
    if model.is_empty() || !model.chars().all(printable_id_char) {
        return Err(io::Error::other("invalid model ID"));
    }
    if !matches!(effort, "low" | "medium" | "high" | "xhigh" | "max" | "ultra") {
        return Err(io::Error::other("invalid reasoning_effort"));
    }
    Ok(())
}

fn read(root: &Path, relative: &str) -> io::Result<Vec<u8>> {
    let path = root.join(relative);
    let mut parent = root.to_path_buf();
    for part in Path::new(relative).parent().unwrap().iter() {
        parent.push(part);
        if !fs::symlink_metadata(&parent)?.is_dir() {
            return Err(io::Error::other("model settings parent is not a plain directory"));
        }
    }
    let metadata = fs::symlink_metadata(&path)?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(io::Error::other("model settings are not a plain file"));
    }
    fs::read(path)
}

pub(super) fn resolve(root: &Path, stage: u8) -> io::Result<Selection> {
    let raw = match read(root, ".xavi/subagent-models.json") {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            read(root, "apps/ody-bootstrap/subagent-models.json")?
        }
        result => result?,
    };
    let mut settings: Models = serde_json::from_slice(&raw)?;
    validate(&settings.astra, &settings.reasoning_effort.astra)?;
    validate(&settings.sol, &settings.reasoning_effort.sol)?;
    for (stage, selection) in &settings.stages {
        if !matches!(stage.as_str(), "4" | "5" | "6" | "7" | "8" | "9") {
            return Err(io::Error::other("invalid delegated stage"));
        }
        validate(&selection.model, &selection.reasoning_effort)?;
    }
    if let Some(selected) = settings.stages.remove(&stage.to_string()) {
        return Ok(selected);
    }
    let (model, reasoning_effort) = match stage {
        4 | 6 | 8 => (settings.astra, settings.reasoning_effort.astra),
        5 | 7 | 9 => (settings.sol, settings.reasoning_effort.sol),
        _ => return Err(io::Error::other("stage has no delegated model")),
    };
    Ok(Selection { model, reasoning_effort })
}
