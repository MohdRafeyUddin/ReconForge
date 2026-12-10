Set-Location -LiteralPath 'C:\Users\rafey\Desktop\RC_copy\ReconForge\backend'
Write-Host 'Starting ReconForge backend on http://127.0.0.1:8000 (auto-reload: backend/app) ...'
& '.\venv\Scripts\python.exe' -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload --reload-dir app
