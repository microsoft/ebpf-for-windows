# Copyright (c) eBPF for Windows contributors
# SPDX-License-Identifier: MIT

<#
.SYNOPSIS
Tests the argument handling of ebpf_tracing.ps1.
.DESCRIPTION
Runs the script in child PowerShell processes and checks exit codes and messages.
Only the paths that fail or print help before any system change are exercised, so the
tests do not need elevation, logman, or bpftool.exe. Exit code 0 means every test passed.
.EXAMPLE
.\test_ebpf_tracing.ps1
#>

$ErrorActionPreference = 'Stop'

$script = Join-Path $PSScriptRoot 'ebpf_tracing.ps1'
$failures = 0

function Invoke-TracingScript {
    param([string[]]$ScriptArguments)

    $stdout = [System.IO.Path]::GetTempFileName()
    $stderr = [System.IO.Path]::GetTempFileName()
    try {
        # Start-Process joins the list into one command line, so the path is quoted here in case it has spaces.
        $process = Start-Process -FilePath 'powershell.exe' -NoNewWindow -Wait -PassThru `
            -ArgumentList (@('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$script`"") + $ScriptArguments) `
            -RedirectStandardOutput $stdout -RedirectStandardError $stderr
        return [pscustomobject]@{
            ExitCode = $process.ExitCode
            Output   = (Get-Content -Raw -LiteralPath $stdout) + (Get-Content -Raw -LiteralPath $stderr)
        }
    } finally {
        Remove-Item -LiteralPath $stdout, $stderr -Force -ErrorAction SilentlyContinue
    }
}

function Assert-Result {
    param([string]$Name, [object]$Result, [int]$ExpectedExitCode, [string]$ExpectedText)

    if ($Result.ExitCode -eq $ExpectedExitCode -and $Result.Output -like "*$ExpectedText*") {
        Write-Output "PASS $Name"
    } else {
        $script:failures++
        Write-Output "FAIL $Name (exit $($Result.ExitCode), expected $ExpectedExitCode)"
        Write-Output $Result.Output
    }
}

Assert-Result 'help prints usage and exits 0' `
    (Invoke-TracingScript @('-help')) 0 'Usage: ebpf_tracing.ps1'

Assert-Result 'unknown parameter is rejected' `
    (Invoke-TracingScript @('start', '-trace_path', 'C:\Temp\ebpf', '-bogus', '1')) 1 "Unknown parameter: '-bogus'"

Assert-Result 'a missing command is rejected' `
    (Invoke-TracingScript @('-trace_path', 'C:\Temp\ebpf')) 1 'A command and trace_path are required'

Assert-Result 'a missing trace_path is rejected' `
    (Invoke-TracingScript @('start')) 1 'A command and trace_path are required'

Assert-Result 'an option without a value is rejected' `
    (Invoke-TracingScript @('start', '-trace_path')) 1 "Missing value for '-trace_path'"

Assert-Result 'a limit below 1 is rejected' `
    (Invoke-TracingScript @('periodic', '-trace_path', 'C:\Temp\ebpf', '-max_committed_etl_files', '0')) 1 'max_committed_etl_files must be a positive integer'

Assert-Result 'a non-numeric limit is rejected' `
    (Invoke-TracingScript @('periodic', '/trace_path', 'C:\Temp\ebpf', '/max_file_size_mb', 'big')) 1 'max_file_size_mb must be a positive integer'

if ($failures -gt 0) {
    Write-Output "$failures test(s) failed."
    exit 1
}
Write-Output 'All tests passed.'
exit 0
