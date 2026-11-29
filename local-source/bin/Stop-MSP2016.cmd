@echo off
rem Stops the local server and the game client for this install tree.
powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0Stop-MSP2016.ps1"
