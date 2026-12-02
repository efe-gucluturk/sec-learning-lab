# Wrapper for the scheduled task: single-instance lock, runs the generator,
# disables the task itself once the 30-day campaign is over.
param([switch]$DryRun)
$ErrorActionPreference = "Continue"
$TaskName = "SecLab-Ollama-Daily"
$here = $PSScriptRoot
$created = $false
$mtx = New-Object System.Threading.Mutex($false, "Global\SecLabOllamaDaily", [ref]$created)
$got = $false
try { $got = $mtx.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $got = $true }
if (-not $got) { Add-Content "$here\autogen.log" "[$(Get-Date -Format s)] another run holds the lock; exiting"; exit 0 }
try {
    # Wait for Ollama service (max ~60 s)
    $ok = $false
    for ($i = 0; $i -lt 12 -and -not $ok; $i++) {
        try { Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:11434/api/tags" -TimeoutSec 3 | Out-Null; $ok = $true }
        catch { if ($i -eq 0) { Start-Process ollama -ArgumentList "serve" -WindowStyle Hidden }; Start-Sleep 5 }
    }
    if (-not $ok) { Add-Content "$here\autogen.log" "[$(Get-Date -Format s)] Ollama unreachable; exiting"; exit 0 }

    $args2 = @("-I", "$here\daily_gen.py"); if ($DryRun) { $args2 += "--dry-run" }
    & python @args2
    $code = $LASTEXITCODE

    if (-not $DryRun -and (Test-Path "$here\state.json")) {
        $st = Get-Content "$here\state.json" -Raw | ConvertFrom-Json
        $age = ((Get-Date).Date - [datetime]::Parse($st.start_date)).Days
        $handled = @($st.done).Count + @($st.skipped).Count
        if ((($age -ge 29) -and ($st.last_run_date -eq (Get-Date -Format "yyyy-MM-dd"))) -or ($handled -ge 30) -or ($age -ge 30)) {
            Disable-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue | Out-Null
            Add-Content "$here\autogen.log" "[$(Get-Date -Format s)] 30-day campaign complete; task disabled"
        }
    }
    exit $code
} finally { if ($got) { $mtx.ReleaseMutex() } }
