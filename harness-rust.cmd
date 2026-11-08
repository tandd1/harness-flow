@echo off
setlocal enabledelayedexpansion

REM ==============================================================================
REM Nautilus Rust Harness OS - Global CLI Router (Centralized at D:\harness-flow)
REM Authoritative Entrypoint for Central Binary Vault at D:\harness-flow
REM ==============================================================================

set "HARNESS_FLOW_ROOT=%~dp0"
if "%HARNESS_FLOW_ROOT:~-1%"=="\" set "HARNESS_FLOW_ROOT=%HARNESS_FLOW_ROOT:~0,-1%"

REM Master Vault SSOT
if "%HARNESS_VAULT_PATH%"=="" set "HARNESS_VAULT_PATH=D:\vault\vault.enc"

set "REGISTRY_PATH=%HARNESS_FLOW_ROOT%\harness\config\rust_runtime_registry.json"
set "ACTIVE_VERSION=NRH-1.2.1"

REM If active runtime registry exists, read latest active runtime
if exist "%REGISTRY_PATH%" (
    for /f "tokens=2 delims=:, " %%a in ('findstr /i "latest_active_runtime" "%REGISTRY_PATH%"') do (
        set "VAL=%%~a"
        set "VAL=!VAL:"=!"
        if not "!VAL!"=="" set "ACTIVE_VERSION=!VAL!"
    )
)

set "ACTIVE_BIN=%HARNESS_FLOW_ROOT%\bin\releases\%ACTIVE_VERSION%\nautilus-rust-harness.exe"

if not exist "%ACTIVE_BIN%" (
    echo [ERROR] Active Rust Harness binary not found at:
    echo         %ACTIVE_BIN%
    echo.
    echo Please build and package the release binary from D:\harness-flow first:
    echo   cargo run --manifest-path D:\harness-flow\Cargo.toml --bin nautilus-rust-harness -- --repo-root D:\harness-flow --build-release-binary
    exit /b 1
)

"%ACTIVE_BIN%" %*
exit /b %ERRORLEVEL%
