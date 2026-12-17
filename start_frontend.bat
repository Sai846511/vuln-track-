@echo off
echo Starting VulnTrack SaaS React Frontend on port 3000...
cd /d "%~dp0"
if not exist "node_modules" (
    npm install
)
set VITE_API_BASE_URL=http://localhost:8000/api/v1
npx vite --port=3000 --host=0.0.0.0
