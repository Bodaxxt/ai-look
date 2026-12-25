param(
    [string]$RepoRoot = "E:\ai-look-sprint1",
    [string]$TaskName = "AI Look Knowledge Update",
    [string]$Time = "03:30",
    [int]$Limit = 200
)

$python = Join-Path $RepoRoot ".venv\Scripts\python.exe"
$main = Join-Path $RepoRoot "main.py"
if (-not (Test-Path $python)) { throw "Python venv not found: $python" }
if (-not (Test-Path $main)) { throw "main.py not found: $main" }

$action = New-ScheduledTaskAction -Execute $python -Argument "`"$main`" knowledge-update --limit $Limit" -WorkingDirectory $RepoRoot
$trigger = New-ScheduledTaskTrigger -Daily -At $Time
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Description "Incrementally update AI Look local RAG knowledge from official feeds" -Force | Out-Null
Get-ScheduledTask -TaskName $TaskName | Select-Object TaskName, State
