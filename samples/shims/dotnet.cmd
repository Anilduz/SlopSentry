@echo off
rem SlopSentry shim for `dotnet` on Windows. Put this directory first on the agent's PATH.
rem SLOPSENTRY_REAL_DOTNET overrides the real dotnet (default: %ProgramFiles%\dotnet\dotnet.exe).
setlocal
set "REAL=%SLOPSENTRY_REAL_DOTNET%"
if "%REAL%"=="" set "REAL=%ProgramFiles%\dotnet\dotnet.exe"

if /I "%~1"=="add" goto guard
if /I "%~1 %~2"=="package add" goto guard
if /I "%~1 %~2"=="tool install" goto guard
if /I "%~1 %~2"=="tool update" goto guard
if /I "%~1 %~2"=="tool exec" goto guard
goto run

:guard
slopsentry guard --check-only -- dotnet %*
if errorlevel 1 exit /b %errorlevel%

:run
"%REAL%" %*
exit /b %errorlevel%
