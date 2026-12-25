# Holt die gebündelte, offline Ollama-Laufzeit (Binary + Runner-Bibliotheken)
# und ein kleines Modell für schwache Hardware in die Bundle-Resources.
# Ergebnis wird von tauri build als Resources mitgeliefert ("alles im Installer").
#
#   powershell -ExecutionPolicy Bypass -File scripts/fetch-ollama.ps1
#
# Gepinnt (Supply-Chain-Integrität): feste Version + verifizierter SHA256 des
# Windows-amd64-Archivs. Für ein Upgrade bewusst überschreiben, z. B.
#   scripts/fetch-ollama.ps1 -Version latest   (druckt den neuen Hash zum Pinnen)
# danach den neuen Wert hier als Standard eintragen.
param(
  [string]$Version = "v0.40.24",
  [string]$Model   = "gemma3:1b",
  [string]$Sha256  = "facd06d85ff7375a14e8f32a0b32295357a8325500090b7768ab3d3b05dbda7d",
  # Standard: CUDA-Runner (~2 GB) weglassen, damit das Bundle unter die ~2-GB-
  # Grenze von NSIS passt und als EIN Offline-Installer baubar ist (CPU + Vulkan
  # bleiben → GPU-Beschleunigung per Vulkan). Mit diesem Schalter bleibt die
  # native CUDA-Beschleunigung drin — dann ist das Bundle aber NICHT per NSIS
  # bündelbar (nur für andere Verteilwege/größere Modelle).
  [switch]$IncludeCudaRunners
)
$ErrorActionPreference = "Stop"

$root        = Join-Path $PSScriptRoot ".."
$ollamaDir   = Join-Path $root "src-tauri/resources/ollama"
$modelsDir   = Join-Path $root "src-tauri/resources/ollama-models"
$tempRoot    = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { $env:TEMP }
$archive     = Join-Path $tempRoot "ollama-windows-amd64-$Version.zip"

if ($Version -eq "latest") {
  $url = "https://github.com/ollama/ollama/releases/latest/download/ollama-windows-amd64.zip"
} else {
  $url = "https://github.com/ollama/ollama/releases/download/$Version/ollama-windows-amd64.zip"
}

Write-Host "==> Lade Ollama-Laufzeit ($Version) …"
Invoke-WebRequest -Uri $url -OutFile $archive

$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $archive).Hash.ToLowerInvariant()
if ($Sha256 -ne "") {
  if ($actual -ne $Sha256.ToLowerInvariant()) { throw "Ollama-Archiv-Hash passt nicht. Erwartet $Sha256, erhalten $actual." }
  Write-Host "    SHA256 geprüft: $actual"
} else {
  Write-Warning "Kein -Sha256 angegeben (ungepinnt). SHA256 des Downloads: $actual  → vor Release pinnen."
}

# Laufzeit entpacken (ollama.exe + lib/ollama/… liegen im Archiv-Wurzelverzeichnis).
if (Test-Path $ollamaDir) { Remove-Item -Recurse -Force $ollamaDir }
New-Item -ItemType Directory -Force -Path $ollamaDir | Out-Null
Expand-Archive -LiteralPath $archive -DestinationPath $ollamaDir -Force
$ollamaExe = Join-Path $ollamaDir "ollama.exe"
if (-not (Test-Path $ollamaExe)) { throw "ollama.exe nicht im Archiv gefunden unter $ollamaDir." }
Write-Host "    Laufzeit bereit: $ollamaExe"

# CUDA-Runner entfernen (Standard), damit das Gesamtpaket NSIS-bündelbar bleibt.
if (-not $IncludeCudaRunners) {
  $libDir = Join-Path $ollamaDir "lib/ollama"
  foreach ($cuda in @("cuda_v12", "cuda_v13")) {
    $cudaPath = Join-Path $libDir $cuda
    if (Test-Path $cudaPath) {
      Remove-Item -Recurse -Force $cudaPath
      Write-Host "    CUDA-Runner entfernt: $cuda (NSIS ~2-GB-Grenze)"
    }
  }
} else {
  Write-Warning "CUDA-Runner behalten (-IncludeCudaRunners): Bundle >2 GB -> NICHT per NSIS bündelbar."
}

# Modell offline in die Bundle-Resources ziehen (eigener Port, damit ein laufendes
# Ollama auf 11434 nicht stört). Blobs + Manifests landen in $modelsDir.
New-Item -ItemType Directory -Force -Path $modelsDir | Out-Null
$env:OLLAMA_MODELS = (Resolve-Path $modelsDir).Path
$env:OLLAMA_HOST   = "127.0.0.1:11435"
$env:OLLAMA_NOPRUNE = "1"

Write-Host "==> Starte temporären Ollama-Server und lade Modell '$Model' …"
$serve = Start-Process -FilePath $ollamaExe -ArgumentList "serve" -PassThru -WindowStyle Hidden
try {
  $ready = $false
  for ($i = 0; $i -lt 60; $i++) {
    try {
      $resp = Invoke-WebRequest -Uri "http://127.0.0.1:11435/api/version" -UseBasicParsing -TimeoutSec 2
      if ($resp.StatusCode -eq 200) { $ready = $true; break }
    } catch { Start-Sleep -Milliseconds 500 }
  }
  if (-not $ready) { throw "Temporärer Ollama-Server wurde nicht bereit." }
  & $ollamaExe pull $Model
  if ($LASTEXITCODE -ne 0) { throw "Modell-Download fehlgeschlagen ($Model)." }
} finally {
  if ($serve -and -not $serve.HasExited) { Stop-Process -Id $serve.Id -Force -ErrorAction SilentlyContinue }
}

# Platzhalter entfernen, falls vorhanden.
Remove-Item -Force (Join-Path $ollamaDir "PLACEHOLDER.txt") -ErrorAction SilentlyContinue
Remove-Item -Force (Join-Path $modelsDir "PLACEHOLDER.txt") -ErrorAction SilentlyContinue

$size = (Get-ChildItem -Recurse $ollamaDir, $modelsDir | Measure-Object -Property Length -Sum).Sum
Write-Host ("==> Fertig. Gebündelt: Laufzeit + Modell '{0}' (~{1:N0} MB)." -f $Model, ($size / 1MB))
