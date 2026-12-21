//! Community threat intelligence over GitHub — no servers, no funding required.
//!
//! * **Download**: `openav update` fetches the signature manifest and files from the
//!   repository (raw.githubusercontent.com), verifies SHA-256 of every file, validates
//!   the rules, and atomically swaps them in.
//! * **Upload**: `openav report` opens a pre-filled GitHub issue form (hash, detection
//!   name, OS — never the file itself). Maintainers review and merge signatures through
//!   pull requests; the next `openav update` delivers them to everyone.
//!
//! See `docs/community-signatures.md` for the full workflow.

pub mod github_api;
pub mod threat_intelligence;
