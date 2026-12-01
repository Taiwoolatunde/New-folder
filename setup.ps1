# PhishLab setup - installs dependencies and verifies the lab.
# Run this once on a new laptop. See setup.bat for a double-click launcher.

Set-Location $PSScriptRoot

Write-Host ""
Write-Host "==================== PhishLab setup ====================" -ForegroundColor Cyan
Write-Host ""

# --- 1. Find Python ---------------------------------------------------------
$py = $null
foreach ($cmd in @("python", "py")) {
    try {
        & $cmd --version *> $null
        if ($LASTEXITCODE -eq 0) { $py = $cmd; break }
    } catch { }
}

if (-not $py) {
    Write-Host "[X] Python was not found." -ForegroundColor Red
    Write-Host "    Install Python 3.9+ from https://www.python.org/downloads/"
    Write-Host "    IMPORTANT: tick 'Add python.exe to PATH' in the installer."
    Write-Host "    Then run this setup again."
    Read-Host "`nPress Enter to close"
    exit 1
}
$ver = (& $py --version) 2>&1
Write-Host "[OK] Found $ver (command: $py)" -ForegroundColor Green

# --- 2. Install Python packages --------------------------------------------
Write-Host ""
Write-Host "Installing Python packages (needs internet the first time)..."
& $py -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) {
    Write-Host "[X] Package install failed. Check your internet connection and try again." -ForegroundColor Red
    Read-Host "`nPress Enter to close"
    exit 1
}
Write-Host "[OK] Python packages installed." -ForegroundColor Green

# --- 3. Verify the lab runs -------------------------------------------------
Write-Host ""
Write-Host "Verifying the lab on the bundled phishing sample..."
& $py analyze.py samples\phishing_example.eml --no-ai --json-only
if ($LASTEXITCODE -eq 2) {
    Write-Host "[OK] Lab works - sample correctly flagged as MALICIOUS." -ForegroundColor Green
} else {
    Write-Host "[!] Verification run returned an unexpected result; check the output above." -ForegroundColor Yellow
}

# --- 4. Ollama (optional, for the AI pass) ---------------------------------
Write-Host ""
$ollamaCmd = Get-Command ollama -ErrorAction SilentlyContinue
$ollamaExe = Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama.exe"
$ollama = if ($ollamaCmd) { "ollama" } elseif (Test-Path $ollamaExe) { $ollamaExe } else { $null }

if ($ollama) {
    Write-Host "[OK] Ollama is installed. Pulling model 'llama3.2' (one-time ~2GB)..." -ForegroundColor Green
    & $ollama pull llama3.2
    if ($LASTEXITCODE -eq 0) {
        Write-Host "[OK] AI model ready - the AI pass will run automatically." -ForegroundColor Green
    } else {
        Write-Host "[!] Model pull did not finish. Run 'ollama pull llama3.2' yourself later." -ForegroundColor Yellow
    }
} else {
    Write-Host "[i] Ollama is not installed - the AI pass is OPTIONAL." -ForegroundColor Yellow
    Write-Host "    The rule-based engine works fully without it."
    Write-Host "    To enable AI later:"
    Write-Host "      1. Install Ollama from https://ollama.com/download"
    Write-Host "      2. Open a new terminal and run:  ollama pull llama3.2"
}

# --- Done -------------------------------------------------------------------
Write-Host ""
Write-Host "==================== Setup complete ====================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Try it now:"
Write-Host "    $py analyze.py samples\phishing_example.eml"
Write-Host "    $py analyze.py samples\benign_example.eml"
Write-Host ""
Write-Host "Analyze your own email: put a .eml file in this folder and run"
Write-Host "    $py analyze.py yourfile.eml"
Write-Host ""
Read-Host "Press Enter to close"
