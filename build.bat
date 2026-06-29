@echo off
chcp 65001 >nul
go build -o packetcap.exe .
if %errorlevel% neq 0 (
    echo Build failed
    pause
    exit /b 1
)
echo OK - packetcap.exe built
pause
