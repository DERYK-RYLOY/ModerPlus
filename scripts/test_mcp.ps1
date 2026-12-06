param(
    [string]$Uri = "http://127.0.0.1:7788/mcp",
    [string]$Target = ""
)

# Smoke test for the embedded MCP bridge.
# Read-only checks run against -Target; mutation checks run against a temp copy.
# Checks marked optional report SKIP when the target does not carry the feature
# they inspect (for example a native binary without a CLR header).

if (-not $Target) {
    throw "Pass -Target <path-to-a-Windows-.exe-to-test>."
}
if (-not (Test-Path -LiteralPath $Target)) {
    throw "Target not found: $Target"
}

$script:id = 0
$script:passed = 0
$script:failed = 0
$script:skipped = 0

function Call-Tool {
    param([string]$Name, [hashtable]$Arguments)
    $script:id++
    $body = @{
        jsonrpc = "2.0"
        id      = $script:id
        method  = "tools/call"
        params  = @{ name = $Name; arguments = $Arguments }
    } | ConvertTo-Json -Compress -Depth 10
    try {
        $r = Invoke-RestMethod -Method Post -Uri $Uri -ContentType "application/json" -Body $body -TimeoutSec 30
        $text = $r.result.content[0].text
        $isError = [bool]$r.result.isError
        return [pscustomobject]@{ ok = (-not $isError); text = $text }
    } catch {
        return [pscustomobject]@{ ok = $false; text = "EXCEPTION: $_" }
    }
}

function Preview {
    param([string]$Text)
    $t = ($Text -replace "\r|\n", " ")
    if ($t.Length -gt 90) { return $t.Substring(0, 90) + "..." }
    return $t
}

function Resolve-Status {
    param([hashtable]$Check, [pscustomobject]$Result)
    if ($Result.ok) { return "PASS" }
    if ($Check.optional) {
        if (-not $Check.skip -or $Result.text -match $Check.skip) { return "SKIP" }
    }
    return "FAIL"
}

function Record {
    param([string]$Label, [string]$Status, [string]$Detail)
    switch ($Status) {
        "PASS" { $script:passed++ }
        "SKIP" { $script:skipped++ }
        default { $script:failed++ }
    }
    Write-Output ("[{0}] {1} :: {2}" -f $Status, $Label, (Preview $Detail))
}

$readOnly = @(
    @{ name = "app_info"; args = @{} },
    @{ name = "load_target"; args = @{ path = $Target } },
    @{ name = "list_sections"; args = @{ path = $Target } },
    @{ name = "rva_to_offset"; args = @{ path = $Target; rva = "0x1000" } },
    @{ name = "data_directories"; args = @{ path = $Target } },
    @{ name = "binary_info"; args = @{ path = $Target } },
    @{ name = "is_managed"; args = @{ path = $Target } },
    @{ name = "clr_header"; args = @{ path = $Target }; optional = $true; skip = "No CLR header|no CLR header|Invalid CLR header" },
    @{ name = "metadata_info"; args = @{ path = $Target }; optional = $true; skip = "No CLR header|no CLR header|Invalid CLR header|not managed" },
    @{ name = "list_dotnet_tables"; args = @{ path = $Target }; optional = $true; skip = "no CLR header|No CLR header|not a .NET" },
    @{ name = "get_section_data"; args = @{ path = $Target; section = ".text" } },
    @{ name = "strings_in_section"; args = @{ path = $Target; minLength = 6 } },
    @{ name = "find_string"; args = @{ path = $Target; query = "Microsoft" }; optional = $true; skip = "No matches|not found" },
    @{ name = "find_pattern"; args = @{ path = $Target; pattern = "4D 5A" } },
    @{ name = "find_string_in_section"; args = @{ path = $Target; query = "This program"; section = ".data" }; optional = $true; skip = "No matches|not found" },
    @{ name = "find_pattern_in_section"; args = @{ path = $Target; pattern = "4D 5A"; section = ".text" }; optional = $true; skip = "No matches|not found" },
    @{ name = "disassemble"; args = @{ path = $Target; offset = "0x1000"; count = 8 } },
    @{ name = "preview_patch"; args = @{ path = $Target; offset = "0x0"; bytes = "90 90" } },
    @{ name = "inspect_purchase_gates"; args = @{ path = $Target } },
    @{ name = "list_resources"; args = @{ path = $Target } },
    @{ name = "version_info"; args = @{ path = $Target } },
    @{ name = "get_manifest"; args = @{ path = $Target }; optional = $true; skip = "not found|Manifest" },
    @{ name = "list_string_table"; args = @{ path = $Target; block = 1 }; optional = $true; skip = "String table block not found" },
    @{ name = "apply_advanced_unlock"; args = @{ path = $Target; mode = "no-bloat"; apply = $false } },
    @{ name = "list_processes"; args = @{} },
    @{ name = "current_pid"; args = @{} },
    @{ name = "list_presets"; args = @{} },
    @{ name = "apply_preset"; args = @{ path = $Target; preset = "no-bloat"; apply = $false } },
    @{ name = "mcp_connection_info"; args = @{} }
)

Write-Output "== read-only checks =="
foreach ($check in $readOnly) {
    $result = Call-Tool -Name $check.name -Arguments $check.args
    Record -Label $check.name -Status (Resolve-Status -Check $check -Result $result) -Detail $result.text
}

Write-Output ""
Write-Output "== mutation checks on a copy =="
$tmp = Join-Path $env:TEMP ("moderplus_mcp_test_" + [Guid]::NewGuid().ToString("N") + ".exe")
Copy-Item -LiteralPath $Target -Destination $tmp -Force

try {
    $originalHead = (Call-Tool -Name "get_section_data" -Arguments @{ path = $tmp; section = ".text" }).text

    $patch = Call-Tool -Name "apply_patch" -Arguments @{ path = $tmp; offset = "0x0"; bytes = "90 90" }
    Record -Label "apply_patch" -Status (Resolve-Status -Check @{} -Result $patch) -Detail $patch.text

    $hist = Call-Tool -Name "patch_history" -Arguments @{ path = $tmp }
    Record -Label "patch_history" -Status (Resolve-Status -Check @{} -Result $hist) -Detail $hist.text

    $undo = Call-Tool -Name "undo_last" -Arguments @{ path = $tmp }
    Record -Label "undo_last" -Status (Resolve-Status -Check @{} -Result $undo) -Detail $undo.text

    $batch = Call-Tool -Name "apply_patch_batch" -Arguments @{ path = $tmp; ops = '[{"offset":"0x0","bytes":"5A 4D","expect":"4D 5A"}]' }
    Record -Label "apply_patch_batch" -Status (Resolve-Status -Check @{} -Result $batch) -Detail $batch.text

    $rollback = Call-Tool -Name "rollback" -Arguments @{ path = $tmp }
    Record -Label "rollback" -Status (Resolve-Status -Check @{} -Result $rollback) -Detail $rollback.text

    if ($originalHead) {
        Write-Output ("[INFO] original .text length: {0}" -f $originalHead.Length)
    }
} finally {
    Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
}

Write-Output ""
Write-Output ("== summary: {0} passed, {1} skipped, {2} failed ==" -f $script:passed, $script:skipped, $script:failed)
if ($script:failed -gt 0) { exit 1 }
