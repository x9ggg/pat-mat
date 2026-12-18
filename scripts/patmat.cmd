@echo off
REM patmat-capability: zero-write-dry-run-v1
setlocal EnableExtensions
set "PATMAT_VERSION=0.1.0"
set "VERSION=0.1.0"

set "SCRIPT_DIR=%~dp0"
set "PATMAT_RS="

if defined PATMAT_BIN goto :check_patmat_bin

if exist "%SCRIPT_DIR%patmat-rs.exe" if not exist "%SCRIPT_DIR%patmat-rs.exe\" set "PATMAT_RS=%SCRIPT_DIR%patmat-rs.exe"
if not defined PATMAT_RS if exist "%SCRIPT_DIR%..\bin\patmat-rs.exe" if not exist "%SCRIPT_DIR%..\bin\patmat-rs.exe\" set "PATMAT_RS=%SCRIPT_DIR%..\bin\patmat-rs.exe"
if not defined PATMAT_RS if exist "%SCRIPT_DIR%..\target\release\patmat-rs.exe" if not exist "%SCRIPT_DIR%..\target\release\patmat-rs.exe\" set "PATMAT_RS=%SCRIPT_DIR%..\target\release\patmat-rs.exe"
goto :after_resolve

:check_patmat_bin
if not exist "%PATMAT_BIN%" goto :patmat_bin_missing
if exist "%PATMAT_BIN%\" goto :patmat_bin_missing
set "PATMAT_RS=%PATMAT_BIN%"
goto :after_resolve

:patmat_bin_missing
echo pat^&mat: binary_missing: PATMAT_BIN "%PATMAT_BIN%" does not exist or is not a file. 1>&2
endlocal & exit /b 4

:after_resolve
if not defined PATMAT_RS goto :binary_missing

"%PATMAT_RS%" %*
set "RC=%ERRORLEVEL%"
endlocal & exit /b %RC%

:binary_missing
echo pat^&mat: binary_missing: patmat-rs.exe not found next to "%~f0". Reinstall with install.ps1 or build with cargo build --release. 1>&2
endlocal & exit /b 4
