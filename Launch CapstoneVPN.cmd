@echo off
rem Double-click launcher for the CapstoneVPN desktop client.
rem pythonw = no console window (a click in a console can freeze a Python app via QuickEdit).
rem The app asks for Administrator rights itself (UAC), because Wintun needs them.
cd /d "%~dp0"
start "" ".venv\Scripts\pythonw.exe" vpn_gui.py %*
