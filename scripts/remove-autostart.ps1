# Removes Airtel Wi-Fi Manager from your Windows Startup folder.
$startupDir = [Environment]::GetFolderPath("Startup")
$shortcutPath = Join-Path $startupDir "AirtelWiFiManager.lnk"

if (Test-Path $shortcutPath) {
    Remove-Item $shortcutPath -Force
    Write-Host "Auto-start removed: $shortcutPath"
} else {
    Write-Host "No auto-start shortcut found at $shortcutPath"
}
