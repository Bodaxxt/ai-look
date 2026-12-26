# Phase 18 full Docker E2E: authenticated + unauthenticated assessments.
# Requires: lab setup via setup.ps1 (+ -IncludeCrapi), cmdi-fixture profile,
# and synthetic sessions from lab/phase18_setup_accounts.py.
# Outputs (fresh scan IDs per run) go to artifacts/phase18/ - never overwrites
# the Phase 14 artifacts in artifacts/docker-e2e/.
param(
    [string]$OutputDir = "artifacts\phase18"
)

$ErrorActionPreference = "Continue"
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    Write-Error "Docker CLI is not installed."
    exit 1
}
& docker info *> $null
if ($LASTEXITCODE -ne 0) {
    Write-Error "Docker Engine daemon is not running."
    exit 1
}

$repoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$pythonExe = Join-Path $repoRoot ".venv\Scripts\python.exe"
$scopeFile = Join-Path $PSScriptRoot "lab-scope.json"
$outFull = Join-Path $repoRoot $OutputDir
$sessions = Join-Path $outFull "sessions"
New-Item -ItemType Directory -Force -Path $outFull | Out-Null

function SessionPath($name) {
    $p = Join-Path $sessions "$name.session.json"
    if (-not (Test-Path $p)) { throw "missing session file: $p (run lab/phase18_setup_accounts.py)" }
    return $p
}

$targets = @(
    @{ Name = "juice-direct-unauth"; Url = "http://127.0.0.1:13000/"; Flags = @("--check-exposures") },
    @{ Name = "juice-direct-auth"; Url = "http://127.0.0.1:13000/rest/products/search?q=test"; Flags = @("--check-exposures", "--seed-param", "q=test", "--session-file", (SessionPath "juice-a")) },
    @{ Name = "juice-waf-unauth"; Url = "http://127.0.0.1:19000/"; Flags = @("--check-exposures") },
    @{ Name = "webgoat-unauth"; Url = "http://127.0.0.1:18080/WebGoat/login"; Flags = @() },
    @{ Name = "webgoat-auth"; Url = "http://127.0.0.1:18080/WebGoat/start.mvc"; Flags = @("--session-file", (SessionPath "webgoat-a")) },
    @{ Name = "dvwa-unauth"; Url = "http://127.0.0.1:18081/login.php"; Flags = @() },
    @{ Name = "dvwa-auth"; Url = "http://127.0.0.1:18081/vulnerabilities/sqli/?id=1&Submit=Submit"; Flags = @("--seed-param", "id=1", "--session-file", (SessionPath "dvwa-a")) },
    @{ Name = "crapi-unauth"; Url = "http://127.0.0.1:18888/"; Flags = @("--check-exposures") },
    @{ Name = "crapi-auth"; Url = "http://127.0.0.1:18888/"; Flags = @("--check-exposures", "--session-file", (SessionPath "crapi-a")) },
    @{ Name = "cmdi-fixture-vuln"; Url = "http://127.0.0.1:19099/cmd?host=127.0.0.1"; Flags = @("--enable-lab-fixtures", "--seed-param", "host=127.0.0.1") },
    @{ Name = "cmdi-fixture-safe"; Url = "http://127.0.0.1:19099/safe?host=127.0.0.1"; Flags = @("--enable-lab-fixtures", "--seed-param", "host=127.0.0.1") }
)

foreach ($t in $targets) {
    $scanId = "scan-p18-" + [guid]::NewGuid().ToString("N").Substring(0, 8)
    Write-Host "=== Assessing $($t.Name) ($($t.Url)) scan=$scanId ==="
    $cliArgs = @(
        (Join-Path $repoRoot "main.py"),
        "assess",
        "--scope-file", $scopeFile,
        "--target", $t.Url,
        "--project-id", "phase18-$($t.Name)",
        "--scan-id", $scanId,
        "--db-path", (Join-Path $outFull "$($t.Name).sqlite"),
        "--output-json", (Join-Path $outFull "$($t.Name).json"),
        "--output-csv", (Join-Path $outFull "$($t.Name).csv"),
        "--output-sarif", (Join-Path $outFull "$($t.Name).sarif.json"),
        "--allow-private-ips"
    ) + $t.Flags
    & $pythonExe @cliArgs
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Assessment for $($t.Name) exited with code $LASTEXITCODE"
    }
}
Write-Host "Phase 18 E2E outputs written to $outFull"
