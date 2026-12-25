# Only first-party application and installer outputs may be signed here.
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$Path,
  [switch]$VerifyOnly
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (-not $IsWindows) { throw 'Authenticode verification requires Windows PowerShell 7.' }
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../src-tauri/target/release'))
$file = Get-Item -LiteralPath $Path
if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
  throw 'Signing target must be a regular file.'
}
$fullPath = $file.FullName
$app = Join-Path $root 'daniels-ai-workshop.exe'
$installerRoot = Join-Path $root 'bundle/nsis'
$isApp = $fullPath.Equals($app, [StringComparison]::OrdinalIgnoreCase)
$isInstaller = $file.DirectoryName.Equals($installerRoot, [StringComparison]::OrdinalIgnoreCase) -and
  $file.Name.StartsWith('Daniels AI Workshop_', [StringComparison]::Ordinal) -and
  $file.Name.EndsWith('-setup.exe', [StringComparison]::OrdinalIgnoreCase)
if (-not ($isApp -or $isInstaller)) {
  throw 'Refusing to sign a path outside the first-party app/NSIS allowlist (including third-party sidecars).'
}
foreach ($name in @('DAW_SIGNTOOL', 'DAW_SIGNER_SUBJECT')) {
  if ([string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable($name))) {
    throw "Required configuration missing: $name"
  }
}
if (-not $VerifyOnly) {
  foreach ($name in @('DAW_SIGNING_DLIB', 'DAW_SIGNING_METADATA')) {
    if (-not (Test-Path -LiteralPath ([Environment]::GetEnvironmentVariable($name)) -PathType Leaf)) {
      throw "Required signing file missing: $name"
    }
  }
  & $env:DAW_SIGNTOOL sign /fd SHA256 /tr 'http://timestamp.acs.microsoft.com' /td SHA256 `
    /dlib $env:DAW_SIGNING_DLIB /dmdf $env:DAW_SIGNING_METADATA $fullPath
  if ($LASTEXITCODE -ne 0) { throw "SignTool signing failed ($LASTEXITCODE)." }
}
& $env:DAW_SIGNTOOL verify /pa /all /tw $fullPath
if ($LASTEXITCODE -ne 0) { throw "SignTool verification failed ($LASTEXITCODE)." }
$signature = Get-AuthenticodeSignature -LiteralPath $fullPath
if ($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate -or
    $null -eq $signature.TimeStamperCertificate) {
  throw 'A valid Authenticode signature and timestamp are required.'
}
if ($signature.SignerCertificate.Subject -cne $env:DAW_SIGNER_SUBJECT) {
  throw 'The signer subject does not match the approved publisher.'
}
Write-Host "Verified signed first-party artifact: $($file.Name)"
