# Launch KavachSurface Backend (FastAPI :8000) and Frontend (Vite :5173)
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

# Generate an ephemeral matching local-dev API key if none is set in the environment
if (-not $env:KAVACH_API_KEY -and -not $env:KAVACH_API_KEYS) {
    $ephemeralKey = [guid]::NewGuid().ToString("N")
    $env:KAVACH_API_KEY = $ephemeralKey
    $env:VITE_KAVACH_API_KEY = $ephemeralKey
    Write-Host "Generated ephemeral per-session local-dev API key for backend & frontend." -ForegroundColor Yellow
} elseif (-not $env:VITE_KAVACH_API_KEY) {
    $firstKey = if ($env:KAVACH_API_KEY) { $env:KAVACH_API_KEY } else { ($env:KAVACH_API_KEYS -split ",")[0].Trim() }
    $env:VITE_KAVACH_API_KEY = $firstKey
}

if (-not $env:KAVACH_ALLOWED_ORIGINS) {
    $env:KAVACH_ALLOWED_ORIGINS = "http://localhost:5173,http://127.0.0.1:5173"
}

Write-Host "Starting KavachSurface Backend on http://127.0.0.1:8000 ..." -ForegroundColor Cyan
Start-Process -FilePath "$root\backend\.venv\Scripts\uvicorn.exe" -ArgumentList "app.main:app", "--host", "127.0.0.1", "--port", "8000" -WorkingDirectory "$root\backend"

Write-Host "Starting KavachSurface Frontend on http://localhost:5173 ..." -ForegroundColor Cyan
Start-Process -FilePath "npm.cmd" -ArgumentList "run", "dev", "--", "--host", "127.0.0.1", "--port", "5173" -WorkingDirectory "$root\frontend"

Write-Host "Open http://localhost:5173 in your browser." -ForegroundColor Green
