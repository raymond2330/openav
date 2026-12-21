//! Optional Windows protection: stop programs from running directly from USB drives.
//!
//! This turns on Windows' own "Removable Disks: Deny execute access" policy, a registry
//! value under `HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\
//! {53f5630d-b6bf-11d0-94f2-00a0c91efb8b}` (the removable-disk device class). Windows
//! itself then refuses to start programs from removable drives, before any code runs,
//! which a user-mode antivirus cannot do on its own. It does not stop scripts (.vbs, .js,
//! .bat) because those are read by a script host instead of executed; OpenAV's USB scan and
//! behavior monitor cover those.
//!
//! Changing it needs administrator rights. When OpenAV is not running as administrator,
//! Windows asks the user for approval (UAC) and `reg.exe` makes the change. Reading the
//! current state needs no rights.
//!
//! Microsoft documents this policy for Pro, Enterprise and Education. Whether Windows Home
//! enforces it must be checked on a real device; see docs/usage.md.

use anyhow::Result;

/// Registry key of the removable-disk storage class policies.
pub const POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}";
pub const DENY_EXECUTE_VALUE: &str = "Deny_Execute";

/// Whether Windows currently blocks running programs from removable drives.
pub fn execute_block_enabled() -> Result<bool> {
    platform::read()
}

/// Turns the block on or off. May show a Windows administrator prompt; returns an error if
/// the user declines it or the change could not be confirmed afterwards.
pub fn set_execute_block(enabled: bool) -> Result<()> {
    platform::write(enabled)?;
    let now = execute_block_enabled()?;
    if now != enabled {
        anyhow::bail!("the policy did not change (was the administrator prompt declined?)");
    }
    Ok(())
}

#[cfg(windows)]
mod platform {
    use super::{DENY_EXECUTE_VALUE, POLICY_KEY};
    use anyhow::{bail, Context, Result};
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_SET_VALUE};
    use winreg::RegKey;

    pub fn read() -> Result<bool> {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let key = match hklm.open_subkey(POLICY_KEY) {
            Ok(key) => key,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err).context("cannot read the removable storage policy"),
        };
        match key.get_value::<u32, _>(DENY_EXECUTE_VALUE) {
            Ok(value) => Ok(value == 1),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(err) => Err(err).context("cannot read the removable storage policy"),
        }
    }

    pub fn write(enabled: bool) -> Result<()> {
        match write_directly(enabled) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                write_with_administrator_approval(enabled)
            }
            Err(err) => Err(err).context("cannot change the removable storage policy"),
        }
    }

    /// Works when OpenAV already runs as administrator.
    fn write_directly(enabled: bool) -> std::io::Result<()> {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        if enabled {
            let (key, _) = hklm.create_subkey(POLICY_KEY)?;
            key.set_value(DENY_EXECUTE_VALUE, &1u32)
        } else {
            let key = match hklm.open_subkey_with_flags(POLICY_KEY, KEY_SET_VALUE) {
                Ok(key) => key,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(err) => return Err(err),
            };
            match key.delete_value(DENY_EXECUTE_VALUE) {
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                other => other,
            }
        }
    }

    /// Runs `reg.exe` elevated: Windows shows its administrator prompt.
    fn write_with_administrator_approval(enabled: bool) -> Result<()> {
        let key = format!(r"HKLM\{POLICY_KEY}");
        let parameters = if enabled {
            format!("add \"{key}\" /v {DENY_EXECUTE_VALUE} /t REG_DWORD /d 1 /f")
        } else {
            format!("delete \"{key}\" /v {DENY_EXECUTE_VALUE} /f")
        };
        let exit_code = run_elevated(&system32("reg.exe"), &parameters)?;
        // `reg delete` exits with 1 when the value does not exist, which is the goal anyway.
        if exit_code != 0 && enabled {
            bail!("reg.exe failed with exit code {exit_code}");
        }
        Ok(())
    }

    fn system32(program: &str) -> String {
        let windows = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
        format!(r"{windows}\System32\{program}")
    }

    /// Starts `program` with administrator rights, waits for it and returns its exit code.
    fn run_elevated(program: &str, parameters: &str) -> Result<u32> {
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, WaitForSingleObject, INFINITE,
        };
        use windows_sys::Win32::UI::Shell::{
            ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

        let wide = |text: &str| -> Vec<u16> { text.encode_utf16().chain([0]).collect() };
        let verb = wide("runas");
        let file = wide(program);
        let params = wide(parameters);

        let mut info: SHELLEXECUTEINFOW = SHELLEXECUTEINFOW {
            cbSize: std::mem::size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
            lpVerb: verb.as_ptr(),
            lpFile: file.as_ptr(),
            lpParameters: params.as_ptr(),
            nShow: SW_HIDE,
            ..Default::default()
        };
        // SAFETY: `info` is fully initialised, its string pointers point into buffers that
        // live until the end of this function, and cbSize matches the structure.
        let started = unsafe { ShellExecuteExW(&mut info) };
        if started == 0 {
            // SAFETY: reads the calling thread's last error code; no arguments.
            let error = unsafe { GetLastError() };
            if error == ERROR_CANCELLED {
                bail!("administrator approval was declined");
            }
            bail!("could not start {program} as administrator (error {error})");
        }
        if info.hProcess.is_null() {
            bail!("could not track {program}");
        }
        let mut exit_code = 1u32;
        // SAFETY: hProcess is a valid process handle returned by ShellExecuteExW because
        // SEE_MASK_NOCLOSEPROCESS was set; it is closed exactly once below.
        unsafe {
            WaitForSingleObject(info.hProcess, INFINITE);
            GetExitCodeProcess(info.hProcess, &mut exit_code);
            CloseHandle(info.hProcess);
        }
        Ok(exit_code)
    }
}

#[cfg(not(windows))]
mod platform {
    use anyhow::{bail, Result};

    pub fn read() -> Result<bool> {
        Ok(false)
    }

    pub fn write(_enabled: bool) -> Result<()> {
        bail!("blocking programs on USB drives is only available on Windows")
    }
}

#[cfg(test)]
mod tests {
    /// Reading the policy works without administrator rights and never fails on a
    /// machine where the key does not exist.
    #[test]
    fn reading_the_policy_needs_no_administrator_rights() {
        super::execute_block_enabled().unwrap();
    }
}
