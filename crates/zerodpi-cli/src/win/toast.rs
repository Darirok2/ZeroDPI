//! Windows Toast notifications via hidden PowerShell WinRT ToastNotificationManager.

use std::path::PathBuf;
use std::process::Command;

use anyhow::Result;

const TOAST_PS_SCRIPT: &str = "\
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; \
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null; \
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument; \
$xml.LoadXml('<toast><visual><binding template=\"ToastGeneric\"><text id=\"1\"></text><text id=\"2\"></text></binding></visual></toast>'); \
$nodes = $xml.GetElementsByTagName('text'); \
$nodes.Item(0).AppendChild($xml.CreateTextNode([string]$env:ZDPI_TOAST_TITLE)) | Out-Null; \
$nodes.Item(1).AppendChild($xml.CreateTextNode([string]$env:ZDPI_TOAST_BODY)) | Out-Null; \
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml); \
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('ZeroDPI').Show($toast)";

fn powershell_exe_path() -> PathBuf {
    if let Ok(root) = std::env::var("SystemRoot") {
        let p = PathBuf::from(root.trim())
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        if p.is_file() {
            return p;
        }
    }
    PathBuf::from(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
}

pub fn send_windows_toast(title: &str, body: &str) -> Result<()> {
    let mut cmd = Command::new(powershell_exe_path());
    cmd.env("ZDPI_TOAST_TITLE", title)
        .env("ZDPI_TOAST_BODY", body)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            TOAST_PS_SCRIPT,
        ]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let status = cmd.status()?;

    if !status.success() {
        anyhow::bail!("PowerShell toast returned status {status}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toast_script_uses_env_text_nodes_without_interpolation() {
        assert!(TOAST_PS_SCRIPT.contains("$env:ZDPI_TOAST_TITLE"));
        assert!(TOAST_PS_SCRIPT.contains("$env:ZDPI_TOAST_BODY"));
        assert!(TOAST_PS_SCRIPT.contains("CreateTextNode"));
        assert!(!TOAST_PS_SCRIPT.contains('{'));
    }
}
