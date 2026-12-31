# Developer build/package utility only. End users receive the native setup
# engine (and eventually a conventional installer), never this script.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference='Stop'
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
$out=[IO.Path]::GetFullPath($OutputDirectory)
if(Test-Path -LiteralPath $out){throw 'Package output must be a new directory.'}
Push-Location -LiteralPath $root
try {
  & cargo build --workspace --release --locked
  if($LASTEXITCODE -ne 0){throw 'Release build failed.'}
  New-Item -ItemType Directory -Path $out | Out-Null
  $lines=@()
  foreach($f in 'fluorite-collector.exe','fluorite-ui.exe','fluorite-tray.exe','fluorite-install.exe'){
    $src=Join-Path $root "target\release\$f"
    Copy-Item -LiteralPath $src -Destination (Join-Path $out $f)
    if($f -ne 'fluorite-install.exe'){$lines+=("$f="+(Get-FileHash -LiteralPath (Join-Path $out $f) -Algorithm SHA256).Hash.ToLowerInvariant())}
  }
  $lines|Set-Content -LiteralPath (Join-Path $out 'package.sha256') -Encoding ascii
  Write-Output "Development package created: $out"
} finally {Pop-Location}

