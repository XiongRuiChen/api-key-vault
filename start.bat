@echo off
chcp 65001 >nul
cd /d "%~dp0"
if exist "%~dp0APIKeyVault.exe" (
    start "" "%~dp0APIKeyVault.exe"
    exit /b 0
)
echo 正在启动 API Key Vault 本地服务...
start "" "http://127.0.0.1:3842"
node src/server.mjs
pause
