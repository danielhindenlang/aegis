$ErrorActionPreference = "Stop"

$version = "1.18.31"
$expectedSha256 = "0ecd7ffc7f26390ce7799e7bcd409e4f11c410144308a6a5b0fcdce63d871006"
$url = "https://github.com/anomalyco/opencode/releases/download/v$version/opencode-windows-x64.zip"
$binaryDirectory = Join-Path $PSScriptRoot "../src-tauri/binaries"
$target = Join-Path $binaryDirectory "opencode-x86_64-pc-windows-msvc.exe"
$archive = Join-Path $env:RUNNER_TEMP "opencode-windows-x64-$version.zip"
$extract = Join-Path $env:RUNNER_TEMP "opencode-windows-x64-$version"

New-Item -ItemType Directory -Force -Path $binaryDirectory | Out-Null
Invoke-WebRequest -Uri $url -OutFile $archive
$actualSha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLowerInvariant()
if ($actualSha256 -ne $expectedSha256) {
  throw "OpenCode archive hash mismatch. Expected $expectedSha256, got $actualSha256."
}

if (Test-Path $extract) { Remove-Item -Recurse -Force $extract }
Expand-Archive -LiteralPath $archive -DestinationPath $extract
$candidates = @(Get-ChildItem -LiteralPath $extract -Recurse -File -Filter "opencode.exe")
if ($candidates.Count -ne 1) {
  throw "Expected exactly one opencode.exe in the verified archive, found $($candidates.Count)."
}
Copy-Item -LiteralPath $candidates[0].FullName -Destination $target -Force
Write-Host "Prepared verified OpenCode v$version sidecar at $target"
