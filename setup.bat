@echo off
REM Double-click this file to set up PhishLab.
REM It just launches setup.ps1 with permission to run.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1"
