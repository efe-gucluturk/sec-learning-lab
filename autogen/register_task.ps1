# Registers the daily 20:30 task (current user, hidden, no admin needed).
# Re-running replaces the task. Does not touch any other task.
$TaskName = "SecLab-Ollama-Daily"
$script = Join-Path $PSScriptRoot "run_daily.ps1"
$action = New-ScheduledTaskAction -Execute "powershell.exe" `
    -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$script`"" `
    -WorkingDirectory $PSScriptRoot
$trigger = New-ScheduledTaskTrigger -Daily -At "20:30"
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew `
    -ExecutionTimeLimit (New-TimeSpan -Hours 2) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings `
    -Description "30-day local Ollama micro-project generator (sec-learning-lab)" -Force | Out-Null
Get-ScheduledTask -TaskName $TaskName | Select TaskName, State
