@echo off
title Secret Guard - Standalone Docker Live Monitor
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\Start-LiveMonitor.ps1"
pause
