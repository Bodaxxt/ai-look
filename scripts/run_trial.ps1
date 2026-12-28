# Start AI Look backend API + frontend UI for a local trial (Windows).
Set-Location (Join-Path $PSScriptRoot "..")
$py = if (Test-Path ".venv\Scripts\python.exe") { ".venv\Scripts\python.exe" } else { "python" }
Write-Host "Backend:  http://127.0.0.1:8420/api/v1/health"
Write-Host "Frontend: http://127.0.0.1:5173"
$back = Start-Process $py -ArgumentList "-m","api.server","--port","8420" -PassThru -NoNewWindow
try {
  Start-Sleep 3
  try { Invoke-RestMethod http://127.0.0.1:8420/api/v1/health } catch { Write-Host "Backend health check pending..." }
  Set-Location website
  npm ci
  npm run dev
} finally {
  if ($back -and -not $back.HasExited) { Stop-Process $back.Id }
}
