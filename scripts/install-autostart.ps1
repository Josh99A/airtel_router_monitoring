# Adds Airtel Wi-Fi Manager to your Windows Startup folder so it launches automatically on sign-in.
$ErrorActionPreference = "Stop"

$projectDir = Split-Path -Parent $PSScriptRoot
$exePath = Join-Path $projectDir "target\release\airtel-wifi-manager.exe"

if (-not (Test-Path $exePath)) {
    Write-Error "Release binary not found at $exePath. Run 'cargo build --release' first."
    exit 1
}

$startupDir = [Environment]::GetFolderPath("Startup")
$shortcutPath = Join-Path $startupDir "AirtelWiFiManager.lnk"

$wsh = New-Object -ComObject WScript.Shell
$shortcut = $wsh.CreateShortcut($shortcutPath)
$shortcut.TargetPath = $exePath
$shortcut.WorkingDirectory = $projectDir
$shortcut.WindowStyle = 7 # Minimized in taskbar
$shortcut.Description = "Airtel ZLT X17U Wi-Fi Manager"
$shortcut.Save()

Write-Host "Auto-start installed: $shortcutPath"
Write-Host "Airtel Wi-Fi Manager will now start automatically (minimized) whenever you sign into Windows."
