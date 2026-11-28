<#
.SYNOPSIS
  Build MaxSec.exe (PyInstaller, windowed) and the MaxSec-Setup-<version>.exe installer (Inno Setup).

.EXAMPLE
  cd maxsec-desktop
  powershell -ExecutionPolicy Bypass -File packaging\windows\build.ps1
#>
[CmdletBinding()]
param(
  [switch]$SkipInstaller,
  [switch]$SkipInstall   # skip "pip install" (CI installs dependencies itself)
)
$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Push-Location $root
try {
  if (-not $SkipInstall) {
    # Regular (non-editable) installs so PyInstaller sees plain site-packages modules.
    python -m pip install ..\maxsec-agent ".[build]"
  }
  $version = (python -c "import maxsec_desktop; print(maxsec_desktop.__version__)").Trim()
  Write-Host "Building MaxSec $version"

  Remove-Item -Recurse -Force build, dist\MaxSec -ErrorAction SilentlyContinue
  python -m PyInstaller --noconfirm --clean --windowed --name MaxSec `
    --icon "$root\assets\maxsec.ico" `
    --add-data "$root\src\maxsec_desktop\static;maxsec_desktop\static" `
    --collect-submodules maxsec --collect-submodules maxsec_desktop `
    --distpath dist --workpath build --specpath build `
    "$root\packaging\windows\launcher.py"
  if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed" }

  # Smoke test the frozen app (windowed exe: wait for it and read the JSON it writes).
  $smoke = Join-Path $env:TEMP "maxsec-smoke.json"
  $state = Join-Path $env:TEMP "maxsec-smoke-state"
  Remove-Item $smoke -ErrorAction SilentlyContinue
  $p = Start-Process -FilePath "dist\MaxSec\MaxSec.exe" -ArgumentList @("--state-dir", "`"$state`"", "--smoke-test", "`"$smoke`"") -Wait -PassThru
  if ($p.ExitCode -ne 0 -or -not (Test-Path $smoke)) { throw "frozen app smoke test failed (exit $($p.ExitCode))" }
  Get-Content $smoke

  if (-not $SkipInstaller) {
    $iscc = Join-Path ${env:ProgramFiles(x86)} "Inno Setup 6\ISCC.exe"
    if (-not (Test-Path $iscc)) {
      Write-Host "Inno Setup not found; installing it with Chocolatey"
      choco install innosetup --version=6.3.3 --no-progress -y | Out-Host
    }
    & $iscc "/DAppVersion=$version" packaging\windows\installer.iss
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed" }
    Get-ChildItem dist\installer\*.exe | ForEach-Object { Write-Host "Installer: $($_.FullName)" }
  }
}
finally {
  Pop-Location
}
