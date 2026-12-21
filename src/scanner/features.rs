//! Feature extraction for the ML scanner ("openav-features-v1").
//!
//! The *same* code produces features for training (`openav ml extract`) and for
//! inference, so models can never be trained on features computed differently from
//! the ones they see in production. Changing anything here requires bumping
//! [`FEATURE_VERSION`] and retraining models.
//!
//! Layout (552 floats):
//! * 256 — normalised byte histogram
//! * 256 — byte/entropy joint histogram
//! * 16  — general file properties
//! * 24  — PE structure and import indicators (zeros for non-PE files)

use memchr::memmem;

use crate::core::file_analyzer::{FileAnalysis, FileKind};
use crate::scanner::indicators::{
    count_present, is_packer_section, ANTI_DEBUG_APIS, CRYPTO_APIS, INJECTION_APIS,
    KEYBOARD_HOOK_APIS, KEY_STATE_APIS, NETWORK_APIS,
};
use crate::utils::native;

pub const FEATURE_VERSION: &str = "openav-features-v1";
pub const FEATURE_COUNT: usize = 256 + 256 + GENERAL_NAMES.len() + PE_NAMES.len();
/// Only the first 32 MiB of a file contribute to features.
pub const MAX_FEATURE_BYTES: usize = 32 * 1024 * 1024;

const GENERAL_NAMES: [&str; 16] = [
    "log_size",
    "entropy",
    "log_string_count",
    "log_avg_string_len",
    "printable_ratio",
    "log_url_count",
    "log_windows_path_count",
    "log_registry_count",
    "log_embedded_mz_count",
    "is_pe",
    "is_elf",
    "is_macho",
    "is_script",
    "is_office",
    "is_pdf",
    "is_archive",
];

const PE_NAMES: [&str; 24] = [
    "pe_is_64",
    "pe_is_dll",
    "pe_is_dotnet",
    "pe_section_count",
    "pe_mean_section_entropy",
    "pe_max_section_entropy",
    "pe_min_section_entropy",
    "pe_wx_sections",
    "pe_exec_sections",
    "pe_high_entropy_sections",
    "pe_log_import_count",
    "pe_log_dll_count",
    "pe_entry_in_exec_section",
    "pe_entry_in_last_section",
    "pe_timestamp_zero",
    "pe_has_signature",
    "pe_overlay_ratio",
    "pe_code_ratio",
    "pe_packer_section",
    "pe_injection_apis",
    "pe_anti_debug_apis",
    "pe_keylogger_apis",
    "pe_network_apis",
    "pe_crypto_apis",
];

/// Column names in feature order (used for CSV headers).
pub fn feature_names() -> Vec<String> {
    let mut names = Vec::with_capacity(FEATURE_COUNT);
    names.extend((0..256).map(|i| format!("byte_hist_{i}")));
    names.extend((0..256).map(|i| format!("byte_entropy_{i}")));
    names.extend(GENERAL_NAMES.iter().map(|s| s.to_string()));
    names.extend(PE_NAMES.iter().map(|s| s.to_string()));
    names
}

pub fn extract(analysis: &FileAnalysis, data: &[u8]) -> Vec<f32> {
    let data = &data[..data.len().min(MAX_FEATURE_BYTES)];
    let mut features = Vec::with_capacity(FEATURE_COUNT);
    push_byte_histogram(&mut features, data);
    features.extend(
        native::byte_entropy_histogram(data)
            .iter()
            .map(|&v| v as f32),
    );
    push_general(&mut features, analysis, data);
    push_pe(&mut features, analysis);
    debug_assert_eq!(features.len(), FEATURE_COUNT);
    features
}

fn push_byte_histogram(features: &mut Vec<f32>, data: &[u8]) {
    let total = data.len().max(1) as f64;
    let histogram = native::byte_histogram(data);
    features.extend(histogram.iter().map(|&count| (count as f64 / total) as f32));
}

fn log1p(value: f64) -> f32 {
    value.ln_1p() as f32
}

fn flag(value: bool) -> f32 {
    if value {
        1.0
    } else {
        0.0
    }
}

fn count(data: &[u8], needle: &[u8]) -> usize {
    memmem::find_iter(data, needle).count()
}

fn push_general(features: &mut Vec<f32>, analysis: &FileAnalysis, data: &[u8]) {
    let strings = native::printable_strings(data, 5);
    let average_len = if strings.count > 0 {
        strings.total_len as f64 / strings.count as f64
    } else {
        0.0
    };
    let urls = count(data, b"http://") + count(data, b"https://");
    let embedded_mz = memmem::find_iter(data, b"MZ")
        .filter(|&offset| offset > 0 && data[offset..].len() > 0x40)
        .filter(|&offset| {
            memmem::find(&data[offset..(offset + 0x400).min(data.len())], b"PE\0\0").is_some()
        })
        .count();

    features.push(log1p(data.len() as f64));
    features.push((analysis.entropy / 8.0) as f32);
    features.push(log1p(strings.count as f64));
    features.push(log1p(average_len));
    features.push((strings.total_len as f64 / data.len().max(1) as f64) as f32);
    features.push(log1p(urls as f64));
    features.push(log1p(count(data, b"C:\\") as f64));
    features.push(log1p(count(data, b"HKEY_") as f64));
    features.push(log1p(embedded_mz as f64));
    for kind in [
        FileKind::Pe,
        FileKind::Elf,
        FileKind::MachO,
        FileKind::Script,
        FileKind::OfficeOle,
        FileKind::Pdf,
        FileKind::Archive,
    ] {
        features.push(flag(analysis.kind == kind));
    }
}

fn push_pe(features: &mut Vec<f32>, analysis: &FileAnalysis) {
    let Some(pe) = &analysis.pe else {
        features.extend(std::iter::repeat_n(0.0, PE_NAMES.len()));
        return;
    };

    let entropies: Vec<f64> = pe.sections.iter().map(|s| s.entropy).collect();
    let mean_entropy = if entropies.is_empty() {
        0.0
    } else {
        entropies.iter().sum::<f64>() / entropies.len() as f64
    };
    let max_entropy = entropies.iter().copied().fold(0.0, f64::max);
    let min_entropy = entropies.iter().copied().fold(8.0, f64::min);
    let min_entropy = if entropies.is_empty() {
        0.0
    } else {
        min_entropy
    };
    let size = analysis.size.max(1) as f64;

    features.push(flag(pe.is_64));
    features.push(flag(pe.is_dll));
    features.push(flag(pe.is_dotnet));
    features.push(pe.sections.len() as f32);
    features.push((mean_entropy / 8.0) as f32);
    features.push((max_entropy / 8.0) as f32);
    features.push((min_entropy / 8.0) as f32);
    features.push(
        pe.sections
            .iter()
            .filter(|s| s.executable && s.writable)
            .count() as f32,
    );
    features.push(pe.sections.iter().filter(|s| s.executable).count() as f32);
    features.push(pe.sections.iter().filter(|s| s.entropy > 7.2).count() as f32);
    features.push(log1p(pe.imports.len() as f64));
    features.push(log1p(pe.libraries.len() as f64));
    features.push(flag(pe.entry_in_executable_section()));
    features.push(flag(pe.entry_in_last_section()));
    features.push(flag(pe.timestamp == 0));
    features.push(flag(pe.has_signature));
    features.push((pe.overlay_size as f64 / size) as f32);
    features.push((pe.size_of_code as f64 / size).min(4.0) as f32);
    features.push(flag(pe.sections.iter().any(|s| is_packer_section(&s.name))));
    features.push(count_present(&pe.imports, INJECTION_APIS) as f32);
    features.push(count_present(&pe.imports, ANTI_DEBUG_APIS) as f32);
    features.push(
        (count_present(&pe.imports, KEYBOARD_HOOK_APIS)
            + count_present(&pe.imports, KEY_STATE_APIS)) as f32,
    );
    features.push(count_present(&pe.imports, NETWORK_APIS) as f32);
    features.push(count_present(&pe.imports, CRYPTO_APIS) as f32);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::file_analyzer::analyze;

    #[test]
    fn feature_vector_has_fixed_length() {
        for data in [&b""[..], b"hello world", &[0u8; 5000][..]] {
            let analysis = analyze("x.bin", data);
            assert_eq!(extract(&analysis, data).len(), FEATURE_COUNT);
        }
        assert_eq!(feature_names().len(), FEATURE_COUNT);
        assert_eq!(FEATURE_COUNT, 552);
    }

    #[test]
    fn features_are_finite() {
        let data: Vec<u8> = (0..20_000u32).map(|i| (i * 7 % 251) as u8).collect();
        let analysis = analyze("x.bin", &data);
        assert!(extract(&analysis, &data).iter().all(|v| v.is_finite()));
    }
}
