# Starts the NEXORA collector (collector/) on THIS machine with REAL telemetry (psutil), in two windows:
#   1. collector.py  - allow-list -> contract -> secret scan -> egress audit -> outbox -> TLS to the SaaS
#   2. probes.py     - TELEMETRY_MODE=real host sampler (CPU, memory, disk, network, TCP latency/loss)
# Configuration: config\real-collector.env (gitignored; copy config\real-collector.env.example and fill it in).
#   powershell -ExecutionPolicy Bypass -File scripts\run_real_collector.ps1
$root = Split-Path -Parent $PSScriptRoot
$py = Join-Path $root ".venv\Scripts\python.exe"
$envFile = Join-Path $root "config\real-collector.env"
if (-not (Test-Path $envFile)) { Write-Error "Missing $envFile - copy config\real-collector.env.example and fill it in."; exit 1 }
$set = (Get-Content $envFile | Where-Object { $_ -match '^\s*[A-Z_]+=' -and $_ -notmatch '^\s*#' } |
        ForEach-Object { $k, $v = $_ -split '=', 2; "`$env:$k='$($v.Replace("'", "''"))'" }) -join '; '
$col = Join-Path $root "collector"
Start-Process powershell -WorkingDirectory $col -ArgumentList "-NoExit", "-Command", "`$host.UI.RawUI.WindowTitle='NEXORA collector (real)'; $set; & '$py' collector.py"
Start-Sleep -Seconds 3
Start-Process powershell -WorkingDirectory $col -ArgumentList "-NoExit", "-Command", "`$host.UI.RawUI.WindowTitle='NEXORA host sampler (TELEMETRY_MODE=real)'; $set; & '$py' probes.py"
Write-Host "Started. Local proof panel: cd collector; python egress_panel.py  ->  http://127.0.0.1:5000"
