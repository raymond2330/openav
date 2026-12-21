//! Minimal GitHub access: raw file downloads, the latest-release check and
//! pre-filled issue URLs. Everything is unauthenticated (no tokens stored).

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::time::Duration;

/// HTTP client with timeouts and a generic User-Agent (GitHub requires one).
pub fn http_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(15))
        .timeout(Duration::from_secs(300))
        .user_agent(&format!("openav/{}", crate::VERSION))
        .build()
}

/// Downloads `url`, refusing bodies larger than `max_bytes`.
pub fn download(agent: &ureq::Agent, url: &str, max_bytes: u64) -> Result<Vec<u8>> {
    let response = agent.get(url).call().map_err(|err| match err {
        ureq::Error::Status(code, _) => anyhow!("{url} returned HTTP {code}"),
        other => anyhow!("request to {url} failed: {other}"),
    })?;
    let mut body = Vec::new();
    response
        .into_reader()
        .take(max_bytes + 1)
        .read_to_end(&mut body)
        .with_context(|| format!("failed to read response from {url}"))?;
    if body.len() as u64 > max_bytes {
        bail!("{url} is larger than the {max_bytes}-byte limit");
    }
    Ok(body)
}

/// `owner/name` with GitHub-legal characters only (settings are user-editable).
pub fn validate_repo(repo: &str) -> Result<()> {
    let valid_part = |part: &str| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    };
    match repo.split_once('/') {
        Some((owner, name)) if valid_part(owner) && valid_part(name) => Ok(()),
        _ => bail!("invalid GitHub repository '{repo}' (expected owner/name)"),
    }
}

pub fn validate_branch(branch: &str) -> Result<()> {
    let valid = !branch.is_empty()
        && !branch.contains("..")
        && branch
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/'));
    if !valid {
        bail!("invalid branch name '{branch}'");
    }
    Ok(())
}

pub fn raw_file_url(repo: &str, branch: &str, path: &str) -> String {
    format!("https://raw.githubusercontent.com/{repo}/{branch}/{path}")
}

pub fn repository_url(repo: &str) -> String {
    format!("https://github.com/{repo}")
}

pub fn discussions_url(repo: &str) -> String {
    format!("https://github.com/{repo}/discussions")
}

#[derive(Debug, Clone, Serialize)]
pub struct ReleaseInfo {
    pub tag: String,
    pub name: String,
    pub url: String,
    pub published_at: String,
    pub is_newer: bool,
}

#[derive(Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    name: Option<String>,
    html_url: String,
    #[serde(default)]
    published_at: Option<String>,
}

/// Latest published release of `repo` and whether it is newer than this build.
pub fn latest_release(repo: &str) -> Result<ReleaseInfo> {
    validate_repo(repo)?;
    let url = format!("https://api.github.com/repos/{repo}/releases/latest");
    let response = http_agent()
        .get(&url)
        .set("Accept", "application/vnd.github+json")
        .call()
        .map_err(|err| match err {
            ureq::Error::Status(404, _) => anyhow!("{repo} has no published releases yet"),
            ureq::Error::Status(code, _) => anyhow!("GitHub API returned HTTP {code}"),
            other => anyhow!("could not reach GitHub: {other}"),
        })?;
    let release: GithubRelease = serde_json::from_str(&response.into_string()?)
        .context("unexpected response from the GitHub releases API")?;
    Ok(ReleaseInfo {
        is_newer: is_newer_version(&release.tag_name, crate::VERSION),
        name: release.name.unwrap_or_else(|| release.tag_name.clone()),
        tag: release.tag_name,
        url: release.html_url,
        published_at: release.published_at.unwrap_or_default(),
    })
}

/// Compares `major.minor.patch` versions (a leading `v` and pre-release suffixes are ignored).
pub fn is_newer_version(candidate: &str, current: &str) -> bool {
    match (parse_version(candidate), parse_version(current)) {
        (Some(candidate), Some(current)) => candidate > current,
        _ => false,
    }
}

fn parse_version(version: &str) -> Option<(u64, u64, u64)> {
    let version = version.trim().trim_start_matches(['v', 'V']);
    let core = version.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

/// What a community report contains. Never includes file contents or full paths.
#[derive(Debug, Clone)]
pub struct ReportDetails {
    pub sha256: String,
    pub file_name: String,
    pub file_size: Option<u64>,
    pub detection: String,
    pub notes: String,
}

/// URL of the "Malware report" issue form, pre-filled with `details`.
pub fn malware_report_url(repo: &str, details: &ReportDetails) -> String {
    let title = format!(
        "[Malware] {} ({})",
        details.detection,
        short_hash(&details.sha256)
    );
    issue_form_url(repo, "malware-report.yml", &title, details)
}

/// URL of the "False positive" issue form, pre-filled with `details`.
pub fn false_positive_url(repo: &str, details: &ReportDetails) -> String {
    let title = format!(
        "[False positive] {} on {}",
        details.detection, details.file_name
    );
    issue_form_url(repo, "false-positive.yml", &title, details)
}

fn issue_form_url(repo: &str, template: &str, title: &str, details: &ReportDetails) -> String {
    // Query parameter names must match the `id`s in .github/ISSUE_TEMPLATE/*.yml.
    let size = details.file_size.map(|s| s.to_string()).unwrap_or_default();
    let fields = [
        ("sha256", details.sha256.as_str()),
        ("detection", details.detection.as_str()),
        ("file-name", details.file_name.as_str()),
        ("file-size", size.as_str()),
        ("engine-version", crate::VERSION),
        ("os", std::env::consts::OS),
        ("notes", details.notes.as_str()),
    ];
    let mut url = format!(
        "https://github.com/{repo}/issues/new?template={}&title={}",
        percent_encode(template),
        percent_encode(title)
    );
    for (key, value) in fields {
        if !value.is_empty() {
            url.push('&');
            url.push_str(key);
            url.push('=');
            url.push_str(&percent_encode(value));
        }
    }
    url
}

fn short_hash(sha256: &str) -> &str {
    &sha256[..sha256.len().min(12)]
}

/// RFC 3986 percent-encoding of everything except unreserved characters.
pub fn percent_encode(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                output.push(byte as char)
            }
            _ => output.push_str(&format!("%{byte:02X}")),
        }
    }
    output
}

pub fn open_in_browser(url: &str) -> Result<()> {
    open::that(url).with_context(|| format!("could not open a browser for {url}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_versions() {
        assert!(is_newer_version("v0.2.0", "0.1.9"));
        assert!(is_newer_version("1.0", "0.9.9"));
        assert!(!is_newer_version("v0.1.0", "0.1.0"));
        assert!(!is_newer_version("v0.1.0-beta", "0.1.0"));
        assert!(!is_newer_version("garbage", "0.1.0"));
    }

    #[test]
    fn validates_repository_names() {
        assert!(validate_repo("owner/repo.name").is_ok());
        assert!(validate_repo("owner").is_err());
        assert!(validate_repo("owner/repo?x=1").is_err());
        assert!(validate_branch("main").is_ok());
        assert!(validate_branch("../etc").is_err());
    }

    #[test]
    fn builds_prefilled_issue_url() {
        let details = ReportDetails {
            sha256: "ab".repeat(32),
            file_name: "bad file.exe".to_string(),
            file_size: Some(42),
            detection: "Trojan.Test".to_string(),
            notes: String::new(),
        };
        let url = malware_report_url("owner/repo", &details);
        assert!(
            url.starts_with("https://github.com/owner/repo/issues/new?template=malware-report.yml")
        );
        assert!(url.contains("&file-name=bad%20file.exe"));
        assert!(url.contains("&file-size=42"));
        assert!(!url.contains("&notes="));
    }
}
