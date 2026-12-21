//! Static file analysis shared by the heuristic and ML scanners:
//! file type detection, entropy and PE (Windows executable) structure.

use goblin::pe::section_table::{IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_WRITE};
use goblin::pe::PE;
use serde::Serialize;
use std::collections::HashSet;

use crate::utils::native;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FileKind {
    Pe,
    Elf,
    MachO,
    Script,
    OfficeOle,
    Pdf,
    Archive,
    Text,
    Unknown,
}

impl FileKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FileKind::Pe => "pe",
            FileKind::Elf => "elf",
            FileKind::MachO => "macho",
            FileKind::Script => "script",
            FileKind::OfficeOle => "office",
            FileKind::Pdf => "pdf",
            FileKind::Archive => "archive",
            FileKind::Text => "text",
            FileKind::Unknown => "unknown",
        }
    }
}

pub const SCRIPT_EXTENSIONS: &[&str] = &[
    "ps1", "psm1", "psd1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "bat", "cmd", "sh",
    "bash", "zsh", "py", "pl", "rb", "php", "phtml",
];

/// Extensions Windows will execute (or hand to an interpreter) on double-click.
/// Libraries and drivers (`.dll`, `.sys`) are deliberately absent: users cannot launch
/// them by double-clicking, and names like `Windows.Data.Pdf.dll` are normal.
pub const EXECUTABLE_EXTENSIONS: &[&str] = &[
    "exe", "scr", "com", "pif", "cpl", "msi", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse",
    "hta", "wsf", "lnk", "jar",
];

/// Extensions users trust as "just a document".
pub const DOCUMENT_EXTENSIONS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "odt", "jpg", "jpeg", "png",
    "gif", "bmp", "mp3", "mp4", "avi", "mov", "zip", "rar", "csv",
];

#[derive(Debug, Clone, Serialize)]
pub struct SectionSummary {
    pub name: String,
    pub entropy: f64,
    pub raw_size: u32,
    pub virtual_size: u32,
    pub executable: bool,
    pub writable: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PeSummary {
    pub is_64: bool,
    pub is_dll: bool,
    /// Imports mscoree.dll (a .NET assembly; imports live in metadata, not the IAT).
    pub is_dotnet: bool,
    pub sections: Vec<SectionSummary>,
    /// Lowercase imported function names.
    pub imports: HashSet<String>,
    /// Lowercase imported DLL names.
    pub libraries: Vec<String>,
    /// Index into `sections` of the section containing the entry point.
    pub entry_section: Option<usize>,
    pub timestamp: u32,
    /// Has an Authenticode certificate table (not validated).
    pub has_signature: bool,
    /// Bytes after the last section (installers and droppers carry payloads here).
    pub overlay_size: u64,
    pub size_of_code: u64,
}

impl PeSummary {
    pub fn entry_in_executable_section(&self) -> bool {
        self.entry_section
            .and_then(|i| self.sections.get(i))
            .is_some_and(|s| s.executable)
    }

    pub fn entry_in_last_section(&self) -> bool {
        self.sections.len() > 1 && self.entry_section == Some(self.sections.len() - 1)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FileAnalysis {
    pub kind: FileKind,
    pub size: u64,
    pub entropy: f64,
    pub file_name: String,
    /// Lowercase extension without the dot.
    pub extension: Option<String>,
    pub pe: Option<PeSummary>,
}

/// Analyses an in-memory file. `file_name` is used for extension-based checks only.
pub fn analyze(file_name: &str, data: &[u8]) -> FileAnalysis {
    let extension = extension_of(file_name);
    let pe = parse_pe(data);
    let kind = detect_kind(extension.as_deref(), data, pe.is_some());
    FileAnalysis {
        kind,
        size: data.len() as u64,
        entropy: native::shannon_entropy(data),
        file_name: file_name.to_string(),
        extension,
        pe,
    }
}

pub fn extension_of(file_name: &str) -> Option<String> {
    let (_, ext) = file_name.rsplit_once('.')?;
    let ext = ext.trim().to_ascii_lowercase();
    (!ext.is_empty() && ext.len() <= 10).then_some(ext)
}

pub fn detect_kind(extension: Option<&str>, data: &[u8], pe_parsed: bool) -> FileKind {
    if pe_parsed {
        return FileKind::Pe;
    }
    if data.starts_with(b"\x7fELF") {
        return FileKind::Elf;
    }
    if data.len() >= 4 {
        let magic = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        if matches!(magic, 0xFEEDFACE | 0xFEEDFACF | 0xCEFAEDFE | 0xCFFAEDFE) {
            return FileKind::MachO;
        }
    }
    if data.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return FileKind::OfficeOle;
    }
    if data.starts_with(b"%PDF") {
        return FileKind::Pdf;
    }
    if data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"Rar!")
        || data.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C])
        || data.starts_with(&[0x1F, 0x8B])
    {
        return FileKind::Archive;
    }
    if extension.is_some_and(|ext| SCRIPT_EXTENSIONS.contains(&ext)) || data.starts_with(b"#!") {
        return FileKind::Script;
    }
    if looks_like_text(data) {
        return FileKind::Text;
    }
    FileKind::Unknown
}

fn looks_like_text(data: &[u8]) -> bool {
    let sample = &data[..data.len().min(4096)];
    if sample.is_empty() {
        return false;
    }
    let printable = sample
        .iter()
        .filter(|&&b| {
            b == b'\n' || b == b'\r' || b == b'\t' || (0x20..0x7F).contains(&b) || b >= 0x80
        })
        .count();
    printable * 100 / sample.len() >= 95
}

/// Parses a PE file. Malware is adversarial input, so any parser panic is contained.
fn parse_pe(data: &[u8]) -> Option<PeSummary> {
    if data.len() < 64 || !data.starts_with(b"MZ") {
        return None;
    }
    std::panic::catch_unwind(|| parse_pe_unchecked(data))
        .ok()
        .flatten()
}

fn parse_pe_unchecked(data: &[u8]) -> Option<PeSummary> {
    let pe = PE::parse(data).ok()?;

    let sections: Vec<SectionSummary> = pe
        .sections
        .iter()
        .map(|section| {
            let start = section.pointer_to_raw_data as usize;
            let end = start
                .saturating_add(section.size_of_raw_data as usize)
                .min(data.len());
            let raw = data.get(start..end).unwrap_or(&[]);
            SectionSummary {
                name: section
                    .name()
                    .unwrap_or("")
                    .trim_end_matches('\0')
                    .to_string(),
                entropy: native::shannon_entropy(raw),
                raw_size: section.size_of_raw_data,
                virtual_size: section.virtual_size,
                executable: section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0,
                writable: section.characteristics & IMAGE_SCN_MEM_WRITE != 0,
            }
        })
        .collect();

    let entry = pe.entry as u64;
    let entry_section = pe.sections.iter().position(|section| {
        let start = u64::from(section.virtual_address);
        let size = u64::from(section.virtual_size.max(section.size_of_raw_data));
        entry >= start && entry < start + size
    });

    let imports: HashSet<String> = pe
        .imports
        .iter()
        .map(|import| import.name.to_ascii_lowercase())
        .collect();
    let libraries: Vec<String> = pe
        .libraries
        .iter()
        .map(|lib| lib.to_ascii_lowercase())
        .collect();
    let (has_signature, has_clr_header, size_of_code) = match &pe.header.optional_header {
        Some(optional) => {
            let directories = &optional.data_directories;
            let signed = matches!(directories.get_certificate_table(), Some(dir) if dir.size > 0);
            let clr = matches!(directories.get_clr_runtime_header(), Some(dir) if dir.size > 0);
            (signed, clr, optional.standard_fields.size_of_code)
        }
        None => (false, false, 0),
    };
    // The CLR header is the authoritative .NET marker: 64-bit IL-only assemblies have no
    // import table at all (and entry point 0), so the mscoree.dll import is not enough.
    let is_dotnet = has_clr_header || libraries.iter().any(|lib| lib == "mscoree.dll");

    let end_of_sections = pe
        .sections
        .iter()
        .map(|s| u64::from(s.pointer_to_raw_data) + u64::from(s.size_of_raw_data))
        .max()
        .unwrap_or(0);

    Some(PeSummary {
        is_64: pe.is_64,
        is_dll: pe.is_lib,
        is_dotnet,
        sections,
        imports,
        libraries,
        entry_section,
        timestamp: pe.header.coff_header.time_date_stamp,
        has_signature,
        overlay_size: (data.len() as u64).saturating_sub(end_of_sections),
        size_of_code,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_kinds_by_magic_and_extension() {
        assert_eq!(detect_kind(None, b"\x7fELF\x02\x01", false), FileKind::Elf);
        assert_eq!(detect_kind(None, b"%PDF-1.7", false), FileKind::Pdf);
        assert_eq!(
            detect_kind(Some("ps1"), b"Write-Host hi", false),
            FileKind::Script
        );
        assert_eq!(
            detect_kind(None, b"#!/bin/sh\necho", false),
            FileKind::Script
        );
        assert_eq!(
            detect_kind(Some("txt"), b"hello world\n", false),
            FileKind::Text
        );
        assert_eq!(
            detect_kind(None, &[0u8, 1, 2, 3, 0, 0], false),
            FileKind::Unknown
        );
    }

    #[test]
    fn extension_is_lowercased() {
        assert_eq!(extension_of("Invoice.PDF.exe").as_deref(), Some("exe"));
        assert_eq!(extension_of("README"), None);
    }

    #[test]
    fn garbage_with_mz_header_is_not_pe() {
        let mut data = b"MZ".to_vec();
        data.extend(std::iter::repeat_n(0xAB, 500));
        assert!(analyze("x.exe", &data).pe.is_none());
    }
}
