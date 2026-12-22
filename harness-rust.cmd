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
set "ACTIVE_VERSION="

REM Fail-closed: active runtime MUST be resolved from canonical rust_runtime_registry.json
if not exist "%REGISTRY_PATH%" (
    echo [ERROR] Canonical runtime registry not found at:
    echo         %REGISTRY_PATH%
    exit /b 1
)

for /f "tokens=2 delims=:, " %%a in ('findstr /i "latest_active_runtime" "%REGISTRY_PATH%"') do (
    set "VAL=%%~a"
    set "VAL=!VAL:"=!"
    if not "!VAL!"=="" set "ACTIVE_VERSION=!VAL!"
)

if "%ACTIVE_VERSION%"=="" (
    echo [ERROR] Failed to resolve latest_active_runtime from:
    echo         %REGISTRY_PATH%
    exit /b 1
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

set "HARNESS_BINARY_PATH=%ACTIVE_BIN%"
"%ACTIVE_BIN%" %*
exit /b %ERRORLEVEL%
