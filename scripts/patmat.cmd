@echo off
REM patmat-capability: zero-write-dry-run-v1
setlocal EnableExtensions
set "PATMAT_VERSION=0.1.0"
set "VERSION=0.1.0"

set "SCRIPT_DIR=%~dp0"
set "PATMAT_RS="

if defined PATMAT_BIN (
  if exist "%PATMAT_BIN%" set "PATMAT_RS=%PATMAT_BIN%"
)
if not defined PATMAT_RS (
  if exist "%SCRIPT_DIR%patmat-rs.exe" set "PATMAT_RS=%SCRIPT_DIR%patmat-rs.exe"
)
if not defined PATMAT_RS (
  if exist "%SCRIPT_DIR%..\bin\patmat-rs.exe" set "PATMAT_RS=%SCRIPT_DIR%..\bin\patmat-rs.exe"
)
if not defined PATMAT_RS (
  if exist "%SCRIPT_DIR%..\target\release\patmat-rs.exe" set "PATMAT_RS=%SCRIPT_DIR%..\target\release\patmat-rs.exe"
)
if not defined PATMAT_RS (
  if exist "%SCRIPT_DIR%..\target\debug\patmat-rs.exe" set "PATMAT_RS=%SCRIPT_DIR%..\target\debug\patmat-rs.exe"
)

if not defined PATMAT_RS (
  echo pat^&mat: patmat-rs.exe not found next to %~f0. Reinstall with install.ps1 or build with cargo build --release. 1>&2
  exit /b 1
)

"%PATMAT_RS%" %*
set "RC=%ERRORLEVEL%"
endlocal & exit /b %RC%
