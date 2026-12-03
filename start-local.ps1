$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$PyExe = Join-Path $Root "ai-engine\.venv\Scripts\python.exe"
$JavaBin = "C:\Program Files\Java\jdk-20\bin"

if (-not (Test-Path $PyExe)) {
    throw "Virtual environment not found at $PyExe"
}

Write-Host "Compiling Java 17/20 Incident Gateway..." -ForegroundColor Cyan
Push-Location (Join-Path $Root "java-gateway")
New-Item -ItemType Directory -Force -Path out | Out-Null
& (Join-Path $JavaBin "javac.exe") -d out src\main\java\com\incidentcopilot\gateway\*.java
Pop-Location

Write-Host "Starting Java Gateway on http://localhost:8080 ..." -ForegroundColor Green
$javaProc = Start-Process -FilePath (Join-Path $JavaBin "java.exe") `
    -ArgumentList "-cp", "out", "com.incidentcopilot.gateway.GatewayServer" `
    -WorkingDirectory (Join-Path $Root "java-gateway") `
    -PassThru

Write-Host "Starting Python AI Engine & Dashboard on http://localhost:8000 ..." -ForegroundColor Green
Write-Host "Open http://localhost:8000 in your browser! Press Ctrl+C to stop." -ForegroundColor Yellow
Push-Location (Join-Path $Root "ai-engine")
try {
    & $PyExe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
} finally {
    Pop-Location
    if ($javaProc -and -not $javaProc.HasExited) {
        Stop-Process -Id $javaProc.Id -Force
    }
}
