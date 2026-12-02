@echo off
rem Demo: push real traffic through the VPN tunnel so the app's speed gauge moves.
rem Needs the VPN connected. The Pi runs the receiver (capstone-speedtest service).
cd /d "%~dp0"
title CapstoneVPN speed test
echo Sending traffic through the encrypted tunnel to the Pi (10.8.0.1) for 30 seconds...
echo Watch the speed gauge in the CapstoneVPN app.
echo.
".venv\Scripts\python.exe" bench.py send --target 10.8.0.1 --seconds 30 --repeat 1
echo.
pause
