//! Indicator lists shared by the heuristic scanner and ML feature extraction.
//! All names are lowercase; PE import names are compared lowercase.

use std::collections::HashSet;

/// Section names left behind by common packers/protectors.
pub const PACKER_SECTION_NAMES: &[&str] = &[
    "upx0", "upx1", "upx2", ".aspack", ".adata", ".petite", ".nsp0", ".nsp1", ".mpress1",
    ".mpress2", ".themida", ".vmp0", ".vmp1", ".enigma1", ".enigma2", "pec2", "pebundle",
    ".packed", ".perplex", "fsg!",
];

pub const REMOTE_ALLOC_APIS: &[&str] = &["virtualallocex", "ntallocatevirtualmemory"];
pub const REMOTE_WRITE_APIS: &[&str] = &["writeprocessmemory", "ntwritevirtualmemory"];
pub const REMOTE_EXEC_APIS: &[&str] = &[
    "createremotethread",
    "createremotethreadex",
    "ntcreatethreadex",
    "rtlcreateuserthread",
    "queueuserapc",
    "ntqueueapcthread",
];
pub const HOLLOWING_UNMAP_APIS: &[&str] = &["ntunmapviewofsection", "zwunmapviewofsection"];

/// Every API associated with process injection (used as an ML feature count).
pub const INJECTION_APIS: &[&str] = &[
    "virtualallocex",
    "ntallocatevirtualmemory",
    "writeprocessmemory",
    "ntwritevirtualmemory",
    "createremotethread",
    "createremotethreadex",
    "ntcreatethreadex",
    "rtlcreateuserthread",
    "queueuserapc",
    "ntqueueapcthread",
    "setthreadcontext",
    "ntunmapviewofsection",
    "zwunmapviewofsection",
];

pub const ANTI_DEBUG_APIS: &[&str] = &[
    "isdebuggerpresent",
    "checkremotedebuggerpresent",
    "ntqueryinformationprocess",
    "zwqueryinformationprocess",
    "outputdebugstringa",
];

pub const KEYBOARD_HOOK_APIS: &[&str] = &["setwindowshookexa", "setwindowshookexw"];
pub const KEY_STATE_APIS: &[&str] = &["getasynckeystate", "getkeystate", "getkeyboardstate"];

pub const NETWORK_APIS: &[&str] = &[
    "internetopena",
    "internetopenw",
    "internetopenurla",
    "internetopenurlw",
    "internetreadfile",
    "urldownloadtofilea",
    "urldownloadtofilew",
    "winhttpopen",
    "httpsendrequesta",
    "httpsendrequestw",
    "wsastartup",
];

pub const CRYPTO_APIS: &[&str] = &[
    "cryptencrypt",
    "cryptacquirecontexta",
    "cryptacquirecontextw",
    "cryptgenkey",
    "cryptimportkey",
    "bcryptencrypt",
];

pub const FILE_ENUMERATION_APIS: &[&str] = &[
    "findfirstfilea",
    "findfirstfilew",
    "findfirstfileexa",
    "findfirstfileexw",
];

pub fn count_present(imports: &HashSet<String>, apis: &[&str]) -> usize {
    apis.iter().filter(|api| imports.contains(**api)).count()
}

pub fn has_any(imports: &HashSet<String>, apis: &[&str]) -> bool {
    apis.iter().any(|api| imports.contains(*api))
}

pub fn is_packer_section(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    PACKER_SECTION_NAMES.contains(&name.as_str())
}
