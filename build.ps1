$ErrorActionPreference = 'Continue'
Set-Location $PSScriptRoot
if (-not $env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR = Join-Path $PSScriptRoot 'target' }
& cargo build --release 2>&1 | Select-Object -Last 25
Write-Host ("exit: " + $LASTEXITCODE)
if (Test-Path "$env:CARGO_TARGET_DIR\release\bombforge.exe") {
  Copy-Item "$env:CARGO_TARGET_DIR\release\bombforge.exe" '.\bombforge.exe' -Force
  Get-Item '.\bombforge.exe' | Select-Object Name, Length
}
