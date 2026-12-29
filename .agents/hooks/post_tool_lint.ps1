<#
.SYNOPSIS
    Deterministic Post-Tool Lint, Session Dirty-State Tracker & DO-178C Anti-Stub / @doct Guard
.DESCRIPTION
    Supports both direct CLI invocation (-FilePath) and Antigravity native PostToolUse
    stdin JSON (-AntigravityJson). Records dirty-unverified state into
    .harness/session_verify_state.json, uses brace-depth #[cfg(test)] filtering matching
    semantic_gates.rs, and emits {"overwriteResult": "..."} ONLY on real violations ({} on PASS).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$FilePath = "",

    [Parameter(Mandatory = $false)]
    [switch]$AntigravityJson
)

$ErrorActionPreference = "Stop"
$jsonMode = [bool]$AntigravityJson

function Sanitize-HookMessage {
    param(
        [string]$RawMessage,
        [int]$MaxChars = 1000
    )
    if ([string]::IsNullOrEmpty($RawMessage) -or $MaxChars -le 0) { return "" }
    $s = $RawMessage
    # 1. PEM private keys (PKCS#8, encrypted PKCS#8, RSA, EC, DSA, OPENSSH — closed or truncated)
    $s = [regex]::Replace($s, '(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)', '[REDACTED_PEM_KEY]')
    # 2. Inline credential DSNs (postgres, postgresql, redis, rediss, mysql, amqp, mongodb, https)
    $s = [regex]::Replace($s, '(?i)((?:postgresql|postgres|rediss?|mysql|amqps?|mongodb(?:\+srv)?|https?)://[^/\s:@]+):[^@\s/]+@', '$1:[REDACTED]@')
    # 3. Authorization Bearer / Basic tokens
    $s = [regex]::Replace($s, '(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._\-+/=]+', '$1 [REDACTED]')
    # 4. Telegram bot tokens
    $s = [regex]::Replace($s, '(?i)\bbot\d{5,}:[A-Za-z0-9._\-+/=]{8,}', 'bot[REDACTED]')
    # 5. Prefixed API keys (Google, OAuth, GitHub, GitLab, OpenAI, AWS, Slack)
    $s = [regex]::Replace($s, '\b(?:AIza|AQ\.|ya29\.|gh[pousr]_|glpat-|sk-|xoxb-)[A-Za-z0-9._\-+/=]{8,}', '[REDACTED]')
    $s = [regex]::Replace($s, '\bAKIA[A-Z0-9]{12,}', '[REDACTED]')
    # 6. Secret query / KV pairs
    $s = [regex]::Replace($s, '(?i)\b(client_secret|access_token|refresh_token|private_key|auth_token|signature|password|api_key|apikey|secret|token|key)=[^\s&"'',;)\]\}>]+', '$1=[REDACTED]')
    if ($MaxChars -gt 0 -and $s.Length -gt $MaxChars) {
        $suffix = " ...[TRUNCATED]"
        if ($MaxChars -le $suffix.Length) {
            return $s.Substring(0, $MaxChars)
        }
        return $s.Substring(0, $MaxChars - $suffix.Length) + $suffix
    }
    return $s
}

function Resolve-RepoRootForPath {
    param(
        [string]$TargetPath,
        [string]$FallbackDir
    )
    $probe = if (-not [string]::IsNullOrWhiteSpace($TargetPath)) {
        if (Test-Path -LiteralPath $TargetPath -PathType Container) { $TargetPath } else { Split-Path -Path $TargetPath -Parent }
    } elseif (-not [string]::IsNullOrWhiteSpace($FallbackDir)) {
        $FallbackDir
    } else {
        $PWD.Path
    }
    while (-not [string]::IsNullOrWhiteSpace($probe)) {
        if ((Test-Path -LiteralPath (Join-Path $probe ".git")) -or (Test-Path -LiteralPath (Join-Path $probe "task_contract.json"))) {
            return $probe
        }
        $parent = Split-Path -Path $probe -Parent
        if ($parent -eq $probe) { break }
        $probe = $parent
    }
    if (-not [string]::IsNullOrWhiteSpace($FallbackDir)) { return $FallbackDir }
    return ""
}

function Record-SessionDirtyState {
    param(
        [string]$RepoRoot,
        [string]$ConversationId,
        [string]$MutatedFullPath
    )
    if ([string]::IsNullOrWhiteSpace($RepoRoot) -or -not (Test-Path -LiteralPath $RepoRoot)) { return }
    try {
        $harnessDir = Join-Path $RepoRoot ".harness"
        if (-not (Test-Path -LiteralPath $harnessDir)) {
            $null = New-Item -ItemType Directory -Path $harnessDir -Force
        }
        $statePath = Join-Path $harnessDir "session_verify_state.json"
        $normRoot = $RepoRoot.Replace('\', '/').TrimEnd('/')
        $normTarget = $MutatedFullPath.Replace('\', '/')
        if (-not $normTarget.StartsWith("$normRoot/", [System.StringComparison]::OrdinalIgnoreCase)) {
            # Ignore out-of-repo files (e.g. Temp/, brain/scratch/) so they never poison repo Stop-Gate state
            return
        }
        $rel = $normTarget.Substring($normRoot.Length + 1)

        $dirtyList = New-Object System.Collections.Generic.List[string]
        if (Test-Path -LiteralPath $statePath) {
            try {
                $existing = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
                if ($existing -and $existing.conversationId -eq $ConversationId -and $existing.dirty_files) {
                    foreach ($f in $existing.dirty_files) {
                        $fs = [string]$f
                        if (-not [string]::IsNullOrWhiteSpace($fs) -and -not $dirtyList.Contains($fs)) {
                            $dirtyList.Add($fs)
                        }
                    }
                }
            } catch {
                # Start clean if prior state JSON is corrupt
            }
        }
        if (-not $dirtyList.Contains($rel)) {
            $dirtyList.Add($rel)
        }
        while ($dirtyList.Count -gt 64) {
            $dirtyList.RemoveAt(0)
        }

        $stateObj = [ordered]@{
            conversationId    = $ConversationId
            last_mutated_path = $rel
            mutated_at_utc    = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
            dirty_files       = @($dirtyList.ToArray())
        }
        $json = $stateObj | ConvertTo-Json -Depth 4
        $tmpPath = "$statePath.$PID.tmp"
        [System.IO.File]::WriteAllText($tmpPath, $json, [System.Text.UTF8Encoding]::new($false))
        Move-Item -LiteralPath $tmpPath -Destination $statePath -Force
    } catch {
        # Best-effort telemetry; never break PostToolUse hook execution
    }
}

function Get-RustProductionLines {
    param([string]$RustSource)
    $lines = $RustSource -split "\r?\n"
    $prod = New-Object System.Collections.Generic.List[object]
    $inTestBlock = $false
    $pendingCfgTest = $false
    $braceDepth = 0
    $testStartDepth = -1

    for ($i = 0; $i -lt $lines.Count; $i++) {
        $line = $lines[$i]
        $trimmed = $line.Trim()

        if (-not $inTestBlock) {
            if ($trimmed -match '^#\[cfg\(test\)\]' -or $trimmed -match '^#\[test\]') {
                $pendingCfgTest = $true
            }
        }

        $clean = [regex]::Replace($line, '"(?:\\.|[^"\\])*"', '""')
        $commentIdx = $clean.IndexOf("//")
        if ($commentIdx -ge 0) {
            $clean = $clean.Substring(0, $commentIdx)
        }

        $opens = ([regex]::Matches($clean, '\{')).Count
        $closes = ([regex]::Matches($clean, '\}')).Count

        $isTestLine = $false
        if ($pendingCfgTest -and -not $inTestBlock) {
            $isTestLine = $true
            if ($opens -gt 0) {
                $inTestBlock = $true
                $pendingCfgTest = $false
                $testStartDepth = $braceDepth
            } elseif ($trimmed -match ';$') {
                $pendingCfgTest = $false
            }
        } elseif ($inTestBlock) {
            $isTestLine = $true
        }

        if (-not $isTestLine) {
            $prod.Add([pscustomobject]@{ LineNo = ($i + 1); Raw = $line; Code = $clean })
        }

        $braceDepth += ($opens - $closes)
        if ($braceDepth -lt 0) { $braceDepth = 0 }

        if ($inTestBlock -and $braceDepth -le $testStartDepth) {
            $inTestBlock = $false
            $testStartDepth = -1
        }
    }

    return $prod
}

try {

$conversationId = "cli-direct"
$stdinCwd = ""

if ([string]::IsNullOrWhiteSpace($FilePath) -and [Console]::IsInputRedirected) {
    $stdinRaw = [Console]::In.ReadToEnd()
    if (-not [string]::IsNullOrWhiteSpace($stdinRaw)) {
        $jsonMode = $true
        try {
            $payload = $stdinRaw | ConvertFrom-Json
            if ($payload.PSObject.Properties.Match("conversationId").Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$payload.conversationId)) {
                $conversationId = [string]$payload.conversationId
            }
            if ($payload.PSObject.Properties.Match("cwd").Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$payload.cwd)) {
                $stdinCwd = [string]$payload.cwd
            } elseif ($payload.PSObject.Properties.Match("workspacePaths").Count -gt 0 -and $payload.workspacePaths -and $payload.workspacePaths.Count -gt 0) {
                $stdinCwd = [string]$payload.workspacePaths[0]
            }
            $toolName = ""
            if ($payload.toolCall -and $payload.toolCall.name) {
                $toolName = [string]$payload.toolCall.name
            } elseif ($payload.tool_name) {
                $toolName = [string]$payload.tool_name
            }
            $mutationTools = @("write_file", "write_to_file", "edit_file", "replace_file_content", "multi_replace_file_content")
            if ([string]::IsNullOrWhiteSpace($toolName) -or ($mutationTools -notcontains $toolName.ToLowerInvariant())) {
                [Console]::Out.WriteLine("{}")
                exit 0
            }
            $toolArgs = if ($payload.toolCall -and $payload.toolCall.args) { $payload.toolCall.args } else { $payload.tool_input }
            if ($toolArgs) {
                foreach ($propName in @("Path", "TargetFile", "FilePath", "file_path", "path")) {
                    if ($toolArgs.PSObject.Properties.Match($propName).Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$toolArgs.$propName)) {
                        $FilePath = [string]$toolArgs.$propName
                        break
                    }
                }
            }
        } catch {
            [Console]::Out.WriteLine("{}")
            exit 0
        }
    }
}

if (-not [string]::IsNullOrWhiteSpace($FilePath) -and -not [System.IO.Path]::IsPathRooted($FilePath) -and -not [string]::IsNullOrWhiteSpace($stdinCwd)) {
    $FilePath = Join-Path $stdinCwd $FilePath
}

if ([string]::IsNullOrWhiteSpace($FilePath) -or -not (Test-Path -LiteralPath $FilePath)) {
    if ($jsonMode) {
        [Console]::Out.WriteLine("{}")
    } else {
        Write-Host "[POST_LINT_SKIP] Target '$FilePath' does not exist or was not a file mutation."
    }
    exit 0
}

$fullPath = [System.IO.Path]::GetFullPath($FilePath)
$repoRoot = Resolve-RepoRootForPath -TargetPath $fullPath -FallbackDir $stdinCwd
Record-SessionDirtyState -RepoRoot $repoRoot -ConversationId $conversationId -MutatedFullPath $fullPath

$violations = New-Object System.Collections.Generic.List[string]
$cliExitCode = 0

# 1. Rust Source Anti-Stub, 8-Tag @doct Header & Brace-Depth Production Unwrap Check (.rs)
if ($fullPath.EndsWith(".rs", [System.StringComparison]::OrdinalIgnoreCase)) {
    $normRs = $fullPath.Replace("\", "/")
    $isSelfHarnessScanner = (
        $normRs.EndsWith("/crates/nautilus-rust-harness/src/main.rs", [System.StringComparison]::OrdinalIgnoreCase) -or
        $normRs.EndsWith("/crates/nautilus-rust-harness/src/doct_scanner.rs", [System.StringComparison]::OrdinalIgnoreCase) -or
        $normRs.EndsWith("/crates/nautilus-rust-harness/src/quality_audit.rs", [System.StringComparison]::OrdinalIgnoreCase) -or
        $normRs.EndsWith("/crates/nautilus-rust-harness/src/semantic_gates.rs", [System.StringComparison]::OrdinalIgnoreCase) -or
        $normRs.EndsWith("/crates/nautilus-rust-harness/src/universal_gates.rs", [System.StringComparison]::OrdinalIgnoreCase)
    )
    if ($normRs -match "/crates/[^/]+/src/" -and -not $isSelfHarnessScanner) {
        $rsContent = Get-Content -LiteralPath $fullPath -Raw -ErrorAction SilentlyContinue
        if ($rsContent) {
            $prodLines = Get-RustProductionLines -RustSource $rsContent
            foreach ($pl in $prodLines) {
                if ($pl.Raw -match 'todo!\(\)|unimplemented!\(\)|//\s*(TODO|FIXME|STUB|PLACEHOLDER)') {
                    $violations.Add("[RUST_STUB_SLOP] ${fullPath}:$($pl.LineNo) Forbidden stub/todo marker detected (DO-178C DAL-A).")
                    if ($cliExitCode -eq 0) { $cliExitCode = 2 }
                }
                if ($pl.Code -match '\.(unwrap\(\)|expect\()') {
                    $violations.Add("[NAKED_UNWRAP_OR_EXPECT] ${fullPath}:$($pl.LineNo) Production code calls .unwrap()/.expect(). Propagate Result with `?` or ok_or_else().")
                    if ($cliExitCode -eq 0) { $cliExitCode = 2 }
                }
                if ($pl.Code -match '(?i)(kill_switch|validate_operator_unlock_token|reconcil|live_stage|emergency_halt)[^\r\n]*\.unwrap_or(_default)?\s*\(\s*(false|true)?\s*\)' -or
                    $pl.Code -match '(?i)(try_get|row\.get|\.parse::<f64>\(\))[^\r\n]*\.unwrap_or\s*\(\s*0\.0\s*\)') {
                    $violations.Add("[FAIL_OPEN_UNWRAP_OR] ${fullPath}:$($pl.LineNo) Safety/SQL path uses fail-open .unwrap_or(...). Return Result::Err explicitly (L5_FAIL_CLOSED).")
                    if ($cliExitCode -eq 0) { $cliExitCode = 2 }
                }
            }
            foreach ($reqTag in @("@module:", "@pillar:", "@icd_layers:", "@python_origin:", "@q1_owner:", "@q2_coupling:", "@q3_bounds:", "@q4_test:")) {
                if ($rsContent -notmatch [regex]::Escape($reqTag)) {
                    $violations.Add("[MISSING_DOCT_TAG] ${fullPath}:1 Required header tag '$reqTag' missing.")
                    if ($cliExitCode -eq 0) { $cliExitCode = 3 }
                }
            }
        }
    }
}

# 2. PowerShell Syntax Parse Check (.ps1)
if ($fullPath.EndsWith(".ps1", [System.StringComparison]::OrdinalIgnoreCase)) {
    $parseErrors = $null
    $null = [System.Management.Automation.Language.Parser]::ParseFile($fullPath, [ref]$null, [ref]$parseErrors)
    if ($parseErrors -and $parseErrors.Count -gt 0) {
        $errMsg = ($parseErrors | ForEach-Object { "Line $($_.Extent.StartLineNumber): $($_.Message)" }) -join "; "
        $violations.Add("[PS1_SYNTAX_ERROR] ${fullPath}:1 $errMsg")
        if ($cliExitCode -eq 0) { $cliExitCode = 1 }
    }
}

# 3. JSON Syntax Check (.json)
if ($fullPath.EndsWith(".json", [System.StringComparison]::OrdinalIgnoreCase)) {
    try {
        $null = Get-Content -LiteralPath $fullPath -Raw | ConvertFrom-Json
    } catch {
        $violations.Add("[JSON_SYNTAX_ERROR] ${fullPath}:1 Invalid JSON: $($_.Exception.Message)")
        if ($cliExitCode -eq 0) { $cliExitCode = 1 }
    }
}

if ($jsonMode) {
    if ($violations.Count -gt 0) {
        $rawMsg = "POST_TOOL_LINT_BLOCKED ($($violations.Count) violation(s)):`n - " + ($violations -join "`n - ")
        $msg = Sanitize-HookMessage -RawMessage $rawMsg -MaxChars 1000
        $resp = @{ overwriteResult = $msg } | ConvertTo-Json -Compress
        [Console]::Out.WriteLine($resp)
    } else {
        # Emit empty JSON object on PASS so Antigravity preserves the original tool result untouched
        [Console]::Out.WriteLine("{}")
    }
    exit 0
}

if ($violations.Count -gt 0) {
    foreach ($v in $violations) {
        Write-Warning (Sanitize-HookMessage -RawMessage $v -MaxChars 1000)
    }
    exit $cliExitCode
}

Write-Host "[POST_LINT_PASS] Validation succeeded for '$fullPath'."
exit 0

} catch {
    $rawErr = if ($_.Exception -and -not [string]::IsNullOrWhiteSpace($_.Exception.Message)) {
        "POST_TOOL_LINT_INTERNAL_ERROR: $($_.Exception.Message)"
    } else {
        "POST_TOOL_LINT_INTERNAL_ERROR: Unhandled PowerShell exception in post_tool_lint.ps1"
    }
    $safeErr = Sanitize-HookMessage -RawMessage $rawErr -MaxChars 1000
    if ([bool]$AntigravityJson -or [bool]$jsonMode) {
        $resp = @{ overwriteResult = $safeErr } | ConvertTo-Json -Compress
        [Console]::Out.WriteLine($resp)
        exit 0
    }
    Write-Warning $safeErr
    exit 1
}
