param(
    [string]$Uri = "http://127.0.0.1:7788/mcp",
    [string]$Target = ""
)

if (-not $Target) {
    throw "Pass -Target <path-to-a-Windows-.exe-to-test>. No personal/local defaults are stored in this script."
}

$script:id = 0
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
        $isError = $r.result.isError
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

$readOnly = @(
    @{ name = "app_info"; args = @{} },
    @{ name = "load_target"; args = @{ path = $Target } },
    @{ name = "list_sections"; args = @{ path = $Target } },
    @{ name = "rva_to_offset"; args = @{ path = $Target; rva = "0x1000" } },
    @{ name = "data_directories"; args = @{ path = $Target } },
    @{ name = "binary_info"; args = @{ path = $Target } },
    @{ name = "is_managed"; args = @{ path = $Target } },
    @{ name = "clr_header"; args = @{ path = $Target } },
    @{ name = "metadata_info"; args = @{ path = $Target } },
    @{ name = "list_dotnet_tables"; args = @{ path = $Target } },
    @{ name = "get_section_data"; args = @{ path = $Target; section = ".text" } },
    @{ name = "strings_in_section"; args = @{ path = $Target; minLength = 6 } },
    @{ name = "find_string"; args = @{ path = $Target; query = "Movavi" } },
    @{ name = "find_pattern"; args = @{ path = $Target; pattern = "4D 5A" } },
    @{ name = "find_string_in_section"; args = @{ path = $Target; query = "Movavi"; section = ".data" } },
    @{ name = "find_pattern_in_section"; args = @{ path = $Target; pattern = "4D 5A"; section = ".text" } },
    @{ name = "disassemble"; args = @{ path = $Target; offset = "0x1000"; count = 8 } },
    @{ name = "preview_patch"; args = @{ path = $Target; offset = "0x0"; bytes = "90 90" } },
    @{ name = "inspect_purchase_gates"; args = @{ path = $Target } },
    @{ name = "list_resources"; args = @{ path = $Target } },
    @{ name = "version_info"; args = @{ path = $Target } },
    @{ name = "get_manifest"; args = @{ path = $Target } },
    @{ name = "list_string_table"; args = @{ path = $Target; block = 1 } },
    @{ name = "apply_advanced_unlock"; args = @{ path = $Target; mode = "no-bloat"; apply = $false } },
    @{ name = "list_call_sites"; args = @{ path = $Target; api = "IsDebuggerPresent" } },
    @{ name = "list_processes"; args = @{} },
    @{ name = "current_pid"; args = @{} },
    @{ name = "list_presets"; args = @{} },
    @{ name = "apply_preset"; args = @{ path = $Target; preset = "no-bloat"; apply = $false } },
    @{ name = "mcp_connection_info"; args = @{} }
)

Write-Output "== read-only tests on peakclip/Movavi =="
foreach ($t in $readOnly) {
    $res = Call-Tool -Name $t.name -Arguments $t.args
    $status = if ($res.ok) { "PASS" } else { "FAIL" }
    Write-Output ("[{0}] {1} :: {2}" -f $status, $t.name, (Preview $res.text))
}

Write-Output ""
Write-Output "== mutation tests on a COPY =="
$tmp = Join-Path $env:TEMP "peakclip_test_copy.exe"
Copy-Item $Target $tmp -Force

$patch = Call-Tool -Name "apply_patch" -Arguments @{ path = $tmp; offset = "0x0"; bytes = "90 90" }
Write-Output ("[{0}] apply_patch :: {1}" -f (if ($patch.ok) { "PASS" } else { "FAIL" }), (Preview $patch.text))

$hist = Call-Tool -Name "patch_history" -Arguments @{ path = $tmp }
Write-Output ("[{0}] patch_history :: {1}" -f (if ($hist.ok) { "PASS" } else { "FAIL" }), (Preview $hist.text))

$undo = Call-Tool -Name "undo_last" -Arguments @{ path = $tmp }
Write-Output ("[{0}] undo_last :: {1}" -f (if ($undo.ok) { "PASS" } else { "FAIL" }), (Preview $undo.text))

$batch = Call-Tool -Name "apply_patch_batch" -Arguments @{ path = $tmp; ops = '[{"offset":"0x0","bytes":"90 90","expect":"4D 5A"}]' }
Write-Output ("[{0}] apply_patch_batch :: {1}" -f (if ($batch.ok) { "PASS" } else { "FAIL" }), (Preview $batch.text))

$rollback = Call-Tool -Name "rollback" -Arguments @{ path = $tmp }
Write-Output ("[{0}] rollback :: {1}" -f (if ($rollback.ok) { "PASS" } else { "FAIL" }), (Preview $rollback.text))

Remove-Item $tmp -Force -ErrorAction SilentlyContinue
Write-Output "done"
