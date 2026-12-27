@echo off
rem Launches PingWatch.ps1 (same folder) with no console window.
rem conhost.exe hosts the console itself, so -WindowStyle Hidden works even when
rem Windows Terminal is the default terminal (Windows 11).
rem Extra arguments pass through, e.g.:  PingWatch.cmd -Target "192.168.1.1,8.8.8.8" -AutoStart -Minimized
start "" /min "%SystemRoot%\System32\conhost.exe" "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File "%~dp0PingWatch.ps1" %*
