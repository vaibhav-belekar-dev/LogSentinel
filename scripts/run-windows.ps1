param(
    [switch]$WithAgent,
    [string]$LogName = "System",
    [int]$Interval = 10
)

Write-Host "Starting LogSentinel SIEM for Windows..." -ForegroundColor Cyan
docker compose up -d --build
Write-Host "Waiting for SIEM backend on http://127.0.0.1:8080 ..."
while ($true) {
    try {
        $h = Invoke-RestMethod http://127.0.0.1:8080/api/v1/health -TimeoutSec 2
        if ($h.opensearch -in @("green", "yellow")) { break }
    } catch {}
    Start-Sleep -Seconds 3
}
Write-Host "LogSentinel SIEM is ready at http://127.0.0.1:8080" -ForegroundColor Green

if ($WithAgent) {
    Write-Host "Starting Windows Event Log collector ($LogName)..." -ForegroundColor Yellow
    .\.venv\Scripts\python.exe collectors\windows\agent.py --server http://127.0.0.1:8080 --log $LogName --interval $Interval
}