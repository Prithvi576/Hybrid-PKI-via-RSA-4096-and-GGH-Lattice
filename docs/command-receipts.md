# Command receipts and operator consoles

Updated 31 October 2026.

The Windows app-mode sender and receiver remain the entry points. Their local HTML interfaces use bundled assets and system fonts; no website deployment or external font service is required. From the root, use `./runall.ps1` for both, `./run_s.ps1` for Sender, or `./run_r.ps1` for Receiver. The old root and nested `run.ps1` launchers have been removed. All three launchers use the root build and preserve local state files.

## What the operator sees

- The full dark receiver workstation provides Overview & Health, Validation & Testing, attack scenarios, the eight-stage pipeline and searchable Security Audit Logs. Status and rejection statistics come from the running receiver and security monitor.
- The full dark messenger includes machine management, the floating receiver IP/port reconnect bar, TCP/mTLS and negotiated cipher details, signing-key controls and a certificate/audit viewer. It also displays the actual receiver reply and telemetry beneath each command. A command is confirmed only when a response arrives. Transmission without a reply is labelled unconfirmed, and historical `SentToTcp` records are not presented as successful execution.
- `OPEN_VALVE`, `CLOSE_VALVE`, `START_PUMP` and `STOP_PUMP` return execution details and the state after execution. `STATUS` returns the current state without incrementing the actuator-operation counter. An unauthorized command returns its actual failure stage/reason and no PLC telemetry.
- Receiver receipts and distinct accepted/rejected/unconfirmed outcomes are saved with sender history, including after application reload. Legacy history remains readable.
- Every reading comes from the running application's **simulator**, not physical hardware. Receiver values are sampled every two seconds. Sender values are snapshots from the last confirmed receipt, clearly timestamped. Disconnection and paused updates are identified as stale rather than shown as live.

## Wire response

The existing response framing is retained: a four-byte big-endian payload length, then a four-byte status code, four-byte message length, and UTF-8 message bytes. Status 0 means accepted; status 1 means rejected. The message now contains versioned JSON, for example:

```json
{
  "version": 1,
  "sequence": 26,
  "command": "OPEN_VALVE",
  "device_id": "PLC_01",
  "timestamp": 1793383950,
  "outcome": "executed",
  "accepted": true,
  "message": "PLC: Valve #1 set to OPEN. Pressure adjusted to 45.0 PSI.",
  "failure_stage": "",
  "data_source": "simulator",
  "state": {
    "valve_open": true,
    "pump_running": false,
    "plant_online": true,
    "alarm_active": false,
    "pressure_psi": 45,
    "tank_level": 50,
    "commands_executed": 1
  }
}
```

`outcome` is `executed`, `status`, `rejected`, or `validated` (the latter is for configurations that explicitly disable execution). Rejections have `state: null`. The state is captured inside the serialized validation/execution operation so it describes that command's result rather than an unrelated later sample. Responses are protected by the existing mTLS connection; they are not separate signed artifacts.

The receiver exposes `GET /api/scada/commands` for its bounded session history and `GET /api/scada/status` for the current simulator/listener snapshot. The status response now has one canonical `receiver` object, one `plc` object, `data_source`, and `sampled_at`; duplicate aliases and double-counted totals were removed. The latest 100 receiver audit events and cumulative security counters are persisted locally; sender receipts are also persisted on disk. The transport command-receipt buffer remains per session.

## Verification

`./scripts/verify.ps1` runs the build, all 20 registered test suites, and PowerShell/JavaScript syntax checks. Network tests cover actual TCP/mTLS execution receipts and STATUS telemetry. HTTP tests cover nested/quoted receipt persistence. These checks do not require external packages in the application.

With both apps running, `./scripts/test-command-receipts.ps1` tests the entire HTTP sender → signed mTLS command → receiver execution → receipt → saved history path. It asserts the simulator source before changing state, verifies open/close, pump start/stop, STATUS and RBAC rejection, and restores the original actuator settings.

For browser-independent development smoke testing only, set `HAWK_SERVE_ONLY=1` in the launching process environment before starting the app executables. This keeps their backends running without launching Edge windows; terminate those test processes when finished. The variable is absent during normal app-mode launch.

The original workstation control set is restored. `scripts/test-ui-contract.cjs` protects the required TCP/TLS, key, certificate, attack-testing, pipeline and audit controls from being removed. The attack lab uses isolated identity bindings so simulations cannot break the live sender registration. Existing production/security limitations in `security-review.md` still apply, including educational GGH and in-memory replay state.

## Connection indicators and pressure units

Both sender TLS indicators are rendered together from the negotiated protocol and verified peer identity. A plain TCP connection is never labelled mTLS. Verification describes the last handshake; command sockets are opened on demand, not kept permanently connected. Disconnection clears the displayed negotiated parameters.

PSI is the primary unit on both apps. The receiver also shows the converted bar value in parentheses from the same `pressure_psi` field: 14.7 PSI is 1.01 bar; 45.0 PSI is 3.10 bar. Missing data is shown as unavailable, not a default pressure. Sender receipts are timestamped recorded snapshots; the receiver shows the current sampled state. A later command or test can change the receiver after a receipt was captured.

The overview keeps all operator controls, testing and audit tabs. Long security-policy explanations are collapsed by default. Regression checks in `scripts/test-ui-state.cjs` cover verified/disconnected/plain-TCP badges and pressure formatting, including zero and missing values.

## Plain display labels

The operator windows are titled Sender and Receiver, without product logos or branding rails. The sender shows a simple connection state, machine address, port and Connect button. Negotiated TLS, cipher, verification, certificate and signing-key controls remain available under expandable machine details. The command banner, orbital graphic, native-code note, repeated target footer and developer API/security-posture cards have been removed. The receiver overview shows its actual address, computer name, current simulator state, counts and recent activity; testing and audit tabs remain available. These are display changes and do not change network or cryptographic validation behavior.

## Receiver state across restarts

The receiver stores simulator state in `receiver_data/plc_state.dat` beside `receiver_app.exe` (normally `build/receiver_data/plc_state.dat`). Valve, pump, shutdown, alarm, pressure, tank level, configuration and executed-command count survive normal restarts. The path is independent of the launch working directory. This is a versioned local state file, not a SQL database or a reconstruction from sender history. Existing historical receipts remain snapshots; state already lost before this change cannot be reliably recovered from them.

Each state-changing command writes and flushes a temporary file, then atomically replaces the committed file before returning success. A save failure rejects the command and retains the previous state. Reset simulator persists defaults and clears the saved security counters and audit events. Missing state on first use starts with defaults; corrupt or incompatible saved state stops receiver startup with an explicit error and preserves the file. Security counters and the latest 100 audit events also survive restarts in `receiver_data/audit_state.dat`; replay state and low-level transport counters remain in memory. Tests without a persistence path stay isolated and never write to the live receiver state file.

`test_plc_persistence` covers restoration, configuration, shutdown/alarms, reset, device ownership, corrupt files and failed writes/replacements without sending commands to the operator's running apps.

`test_monitor_persistence` covers counters, rejection breakdown, audit details, event IDs, restart, reset, corruption and failed writes. Audit write failures appear in `audit_storage_error` and the receiver's online indicator, without misreporting an already executed PLC command as a failed actuator operation. Counters already lost before persistence was added cannot be reconstructed reliably from sender receipts. On a new install, totals start at zero; no sample or invented history is inserted.

TLS handshake failures are transport events, not decoded PLC commands. The audit category is `TRANSPORT`, with no inherited command or user from a previous request. New failures record OpenSSL diagnostics, certificate verification errors when available, and the peer socket address. An incomplete handshake alone does not establish that a client certificate was invalid. Console visibility does not control certificate verification; receiver verification messages also append to `scada_security.log` in its launch working directory.
