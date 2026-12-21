//! Machine-learning scanner running ONNX models.
//!
//! Inference uses `tract` (pure Rust), so no ONNX Runtime installation is needed.
//! A model is a pair of files in a models directory:
//!
//! * `<name>.onnx` — the model
//! * `<name>.json` — its manifest:
//!
//! ```json
//! {
//!   "name": "openav-ml",
//!   "version": "1",
//!   "input": { "kind": "features_v1", "feature_count": 552 },
//!   "threshold": 0.9,
//!   "file_kinds": ["pe"]
//! }
//! ```
//!
//! `input.kind` can be `features_v1` (vectors from [`crate::scanner::features`], used by
//! models trained with `training/train.py`) or `raw_bytes` (the first `length` bytes,
//! for byte-level models such as MalConv-style networks):
//! `{ "kind": "raw_bytes", "length": 1048576, "dtype": "i32", "pad_value": 256 }`.
//!
//! The model must output a probability of maliciousness: a single value (`[1,1]`,
//! sigmoid or logit) or two class probabilities (`[1,2]`, index 1 = malicious).

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use crate::core::file_analyzer::FileAnalysis;
use crate::scanner::features;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelManifest {
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub description: String,
    pub input: ModelInput,
    #[serde(default = "default_threshold")]
    pub threshold: f32,
    /// File kinds the model applies to (`pe`, `elf`, `script`, ... or `any`).
    #[serde(default = "default_file_kinds")]
    pub file_kinds: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ModelInput {
    FeaturesV1 {
        feature_count: usize,
    },
    RawBytes {
        length: usize,
        #[serde(default)]
        pad_value: i64,
        #[serde(default)]
        dtype: RawDtype,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RawDtype {
    #[default]
    F32,
    I32,
    I64,
}

fn default_threshold() -> f32 {
    0.9
}

fn default_file_kinds() -> Vec<String> {
    vec!["pe".to_string()]
}

/// Model input in the element type the model expects.
#[cfg_attr(not(feature = "ml"), allow(dead_code))]
pub(crate) enum InputData {
    F32(Vec<f32>),
    I32(Vec<i32>),
    I64(Vec<i64>),
}

pub struct MlScanner {
    manifest: ModelManifest,
    model_path: PathBuf,
    threshold: f32,
    #[cfg(feature = "ml")]
    predictor: backend::Predictor,
}

impl MlScanner {
    /// Loads `<model>.onnx` and its `<model>.json` manifest.
    pub fn load(model_path: &Path, threshold_override: Option<f32>) -> Result<Self> {
        let manifest = read_manifest(model_path)?;
        if let ModelInput::FeaturesV1 { feature_count } = manifest.input {
            if feature_count != features::FEATURE_COUNT {
                bail!(
                    "model expects {feature_count} features but this OpenAV produces {} ({}); retrain the model",
                    features::FEATURE_COUNT,
                    features::FEATURE_VERSION
                );
            }
        }
        let threshold = threshold_override
            .unwrap_or(manifest.threshold)
            .clamp(0.0, 1.0);

        #[cfg(feature = "ml")]
        {
            let predictor = backend::load(model_path, &manifest.input)
                .with_context(|| format!("failed to load ONNX model {}", model_path.display()))?;
            Ok(Self {
                manifest,
                model_path: model_path.to_path_buf(),
                threshold,
                predictor,
            })
        }
        #[cfg(not(feature = "ml"))]
        {
            let _ = threshold;
            bail!("this build of OpenAV was compiled without the `ml` feature")
        }
    }

    pub fn manifest(&self) -> &ModelManifest {
        &self.manifest
    }

    pub fn model_path(&self) -> &Path {
        &self.model_path
    }

    pub fn threshold(&self) -> f32 {
        self.threshold
    }

    pub fn display_name(&self) -> String {
        if self.manifest.version.is_empty() {
            self.manifest.name.clone()
        } else {
            format!("{} v{}", self.manifest.name, self.manifest.version)
        }
    }

    pub fn applies_to(&self, analysis: &FileAnalysis) -> bool {
        let kind = analysis.kind.as_str();
        self.manifest
            .file_kinds
            .iter()
            .any(|k| k == "any" || k.eq_ignore_ascii_case(kind))
    }

    /// Probability (0..1) that the file is malicious, or `None` if the model does not apply.
    pub fn predict(&self, analysis: &FileAnalysis, data: &[u8]) -> Result<Option<f32>> {
        if !self.applies_to(analysis) {
            return Ok(None);
        }
        let input = build_input(&self.manifest.input, analysis, data);
        #[cfg(feature = "ml")]
        {
            (self.predictor)(input).map(Some)
        }
        #[cfg(not(feature = "ml"))]
        {
            let _ = input;
            Ok(None)
        }
    }
}

fn build_input(input: &ModelInput, analysis: &FileAnalysis, data: &[u8]) -> InputData {
    match input {
        ModelInput::FeaturesV1 { .. } => InputData::F32(features::extract(analysis, data)),
        ModelInput::RawBytes {
            length,
            pad_value,
            dtype,
        } => {
            let values = (0..*length).map(|i| data.get(i).map_or(*pad_value, |&b| i64::from(b)));
            match dtype {
                RawDtype::F32 => InputData::F32(values.map(|v| v as f32).collect()),
                RawDtype::I32 => InputData::I32(values.map(|v| v as i32).collect()),
                RawDtype::I64 => InputData::I64(values.collect()),
            }
        }
    }
}

pub fn read_manifest(model_path: &Path) -> Result<ModelManifest> {
    let manifest_path = model_path.with_extension("json");
    let text = fs::read_to_string(&manifest_path)
        .with_context(|| format!("model manifest {} not found", manifest_path.display()))?;
    serde_json::from_str(&text)
        .with_context(|| format!("invalid model manifest {}", manifest_path.display()))
}

/// First `*.onnx` (with a `.json` manifest next to it) found in `dirs`, in order.
pub fn discover_model(dirs: &[PathBuf]) -> Option<PathBuf> {
    for dir in dirs {
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        let mut models: Vec<PathBuf> = entries
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|path| {
                path.extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("onnx"))
            })
            .filter(|path| path.with_extension("json").is_file())
            .collect();
        models.sort();
        if let Some(first) = models.into_iter().next() {
            return Some(first);
        }
    }
    None
}

#[cfg(feature = "ml")]
mod backend {
    use super::{InputData, ModelInput, RawDtype};
    use anyhow::Result;
    use std::path::Path;
    use tract_onnx::prelude::*;

    pub type Predictor = Box<dyn Fn(InputData) -> Result<f32> + Send + Sync>;

    pub fn load(model_path: &Path, input: &ModelInput) -> Result<Predictor> {
        let (length, dtype) = match input {
            ModelInput::FeaturesV1 { feature_count } => (*feature_count, RawDtype::F32),
            ModelInput::RawBytes { length, dtype, .. } => (*length, *dtype),
        };
        let fact: InferenceFact = match dtype {
            RawDtype::F32 => f32::fact([1, length]).into(),
            RawDtype::I32 => i32::fact([1, length]).into(),
            RawDtype::I64 => i64::fact([1, length]).into(),
        };
        let plan = tract_onnx::onnx()
            .model_for_path(model_path)?
            .with_input_fact(0, fact)?
            .into_optimized()?
            .into_runnable()?;

        Ok(Box::new(move |data: InputData| {
            let tensor: Tensor = match data {
                InputData::F32(values) => {
                    tract_ndarray::Array2::from_shape_vec((1, values.len()), values)?.into()
                }
                InputData::I32(values) => {
                    tract_ndarray::Array2::from_shape_vec((1, values.len()), values)?.into()
                }
                InputData::I64(values) => {
                    tract_ndarray::Array2::from_shape_vec((1, values.len()), values)?.into()
                }
            };
            let outputs = plan.run(tvec!(tensor.into()))?;
            probability_from_outputs(&outputs)
        }))
    }

    /// Finds the first float output shaped like a probability.
    fn probability_from_outputs(outputs: &[TValue]) -> Result<f32> {
        for output in outputs {
            let Ok(view) = output.to_array_view::<f32>() else {
                continue;
            };
            let values: Vec<f32> = view.iter().copied().collect();
            let raw = match values.len() {
                1 => values[0],
                2 => values[1],
                _ => continue,
            };
            // Values outside 0..1 are logits.
            let probability = if (0.0..=1.0).contains(&raw) {
                raw
            } else {
                1.0 / (1.0 + (-raw).exp())
            };
            return Ok(probability);
        }
        anyhow::bail!("model produced no probability output ([1,1] or [1,2] float tensor)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_manifests() {
        let features: ModelManifest = serde_json::from_str(
            r#"{"name":"m","input":{"kind":"features_v1","feature_count":552}}"#,
        )
        .unwrap();
        assert_eq!(features.threshold, 0.9);
        assert_eq!(features.file_kinds, vec!["pe"]);

        let raw: ModelManifest = serde_json::from_str(
            r#"{"name":"m","input":{"kind":"raw_bytes","length":16,"dtype":"i32","pad_value":256}}"#,
        )
        .unwrap();
        match raw.input {
            ModelInput::RawBytes {
                length,
                pad_value,
                dtype,
            } => {
                assert_eq!((length, pad_value, dtype), (16, 256, RawDtype::I32));
            }
            _ => panic!("wrong input kind"),
        }
    }

    #[test]
    fn raw_bytes_are_padded() {
        let analysis = crate::core::file_analyzer::analyze("x", b"AB");
        let input = ModelInput::RawBytes {
            length: 4,
            pad_value: 256,
            dtype: RawDtype::I64,
        };
        match build_input(&input, &analysis, b"AB") {
            InputData::I64(values) => assert_eq!(values, vec![65, 66, 256, 256]),
            _ => panic!("wrong dtype"),
        }
    }
}
