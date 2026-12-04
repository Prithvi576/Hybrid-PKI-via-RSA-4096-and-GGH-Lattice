#Requires -Version 5.1
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$senderUrl = "http://127.0.0.1:18443"
$receiverUrl = "http://127.0.0.1:18444"
$initial = Invoke-RestMethod "$receiverUrl/api/scada/status" -TimeoutSec 10
if ($initial.data_source -ne "simulator") {
    throw "This test changes actuator state and is restricted to the local simulator."
}
$machines = Invoke-RestMethod "$senderUrl/api/machines" -TimeoutSec 10
$machine = $machines | Where-Object { $_.hostname -eq "127.0.0.1" -and $_.port -eq $initial.receiver.port } | Select-Object -First 1
if (-not $machine) { throw "Add a local receiver at 127.0.0.1:$($initial.receiver.port) in the sender first." }

function Send-TestCommand([string]$Command, [bool]$ExpectedSuccess = $true) {
    $body = @{ machine_id = $machine.id; command = $Command } | ConvertTo-Json
    $response = Invoke-RestMethod "$senderUrl/api/send" -Method Post -ContentType "application/json" -Body $body -TimeoutSec 20
    if ($response.success -ne $ExpectedSuccess -or -not $response.tls_active) {
        throw "Unexpected send result for ${Command}: $($response | ConvertTo-Json -Compress)"
    }
    $receipt = $response.receiver_response | ConvertFrom-Json
    if ($receipt.sequence -ne $response.sequence -or $receipt.command -ne $Command -or $receipt.data_source -ne "simulator") {
        throw "Receipt correlation failed for $Command"
    }
    Write-Host "PASS #$($receipt.sequence) ${Command}: $($receipt.message)" -ForegroundColor Green
    return $receipt
}

try {
    $connectionBody = @{ip="127.0.0.1";port="$($initial.receiver.port)";machine_id=$machine.id} | ConvertTo-Json
    $connection = Invoke-RestMethod "$senderUrl/api/connection/reconnect" -Method Post -ContentType "application/json" -Body $connectionBody -TimeoutSec 15
    if (-not $connection.success -or -not $connection.tls_protocol -or -not $connection.tls_cipher -or -not $connection.peer_subject) {
        throw "Negotiated TLS protocol, cipher and peer identity are missing."
    }
    Write-Host "PASS: $($connection.tls_protocol) / $($connection.tls_cipher) / $($connection.peer_subject)" -ForegroundColor Green
    $certificate = Invoke-RestMethod "$senderUrl/api/certificate?machine_id=$($machine.id)" -TimeoutSec 10
    if ($certificate.status -ne "AUTHENTIC_VALID" -or $certificate.subject -notmatch "Operator_A" -or -not $certificate.cert_fingerprint) {
        throw "Certificate metadata/verification is unavailable."
    }
    $opened = Send-TestCommand "OPEN_VALVE"
    if (-not $opened.state.valve_open) { throw "OPEN_VALVE receipt did not report an open valve." }
    $running = Send-TestCommand "START_PUMP"
    if (-not $running.state.pump_running) { throw "START_PUMP receipt did not report a running pump." }
    $status = Send-TestCommand "STATUS"
    if ($status.outcome -ne "status" -or -not $status.state.valve_open -or -not $status.state.pump_running) {
        throw "STATUS did not return the actual open/running state."
    }
    $live = Invoke-RestMethod "$receiverUrl/api/scada/status" -TimeoutSec 10
    if ($status.state.pressure_psi -ne $live.plc.pressure_psi) { throw "Sender receipt and live receiver pressure disagree immediately after STATUS." }
    $rejected = Send-TestCommand "SHUTDOWN_PLANT" $false
    if ($rejected.outcome -ne "rejected" -or $rejected.failure_stage -ne "RBAC_AUTHORIZATION" -or $null -ne $rejected.state) {
        throw "Unauthorized command did not produce a rejection receipt without telemetry."
    }
    $stopped = Send-TestCommand "STOP_PUMP"
    if ($stopped.state.pump_running) { throw "STOP_PUMP receipt did not report a stopped pump." }
    $closed = Send-TestCommand "CLOSE_VALVE"
    if ($closed.state.valve_open) { throw "CLOSE_VALVE receipt did not report a closed valve." }
    $status = Send-TestCommand "STATUS"
    if ($status.state.valve_open -or $status.state.pump_running) { throw "Final STATUS does not match the actual process state." }
    $live = Invoke-RestMethod "$receiverUrl/api/scada/status" -TimeoutSec 10
    if ($status.state.pressure_psi -ne $live.plc.pressure_psi) { throw "Closed-valve sender and receiver pressure disagree." }
    foreach ($scenario in @("valid","tamper_command","replay","unauthorized_role","untrusted_ca","revoked_cert","invalid_rsa","invalid_ggh","missing_key")) {
        $body = @{scenario=$scenario} | ConvertTo-Json
        $result = Invoke-RestMethod "$receiverUrl/api/scada/test_attack" -Method Post -ContentType "application/json" -Body $body -TimeoutSec 15
        if ($result.accepted -ne ($scenario -eq "valid")) { throw "Unexpected attack-lab verdict for $scenario" }
        Write-Host "PASS: attack-lab scenario $scenario" -ForegroundColor Green
        Send-TestCommand "STATUS" | Out-Null
    }
    $customBody = @{senderId="Operator_A";targetDevice="PLC_01";commandType="STOP_PUMP";parameters=""} | ConvertTo-Json
    $custom = Invoke-RestMethod "$receiverUrl/api/scada/validate" -Method Post -ContentType "application/json" -Body $customBody -TimeoutSec 15
    if (-not $custom.accepted -or $custom.command -ne "STOP_PUMP") { throw "Custom validation ignored the selected command." }
    $history = Invoke-RestMethod "$senderUrl/api/messages?machine_id=$($machine.id)" -TimeoutSec 10
    $saved = $history | Where-Object { $_.sequence -eq $rejected.sequence } | Select-Object -First 1
    if (-not $saved -or $saved.status -ne "RejectedByReceiver") { throw "Rejection outcome was lost in sender history." }
    $savedReceipt = $saved.receiver_response | ConvertFrom-Json
    if ($savedReceipt.failure_stage -ne "RBAC_AUTHORIZATION") { throw "Rejection details were not persisted." }
    Write-Host "PASS: Open, close, pump, status, rejection, correlation and saved history." -ForegroundColor Green
} finally {
    # Restore the simulator's original actuator state, including when an assertion fails.
    $pumpRestore = if ($initial.plc.pump_running) { "START_PUMP" } else { "STOP_PUMP" }
    $valveRestore = if ($initial.plc.valve_open) { "OPEN_VALVE" } else { "CLOSE_VALVE" }
    Send-TestCommand $pumpRestore | Out-Null
    Send-TestCommand $valveRestore | Out-Null
    Send-TestCommand "STATUS" | Out-Null
}
