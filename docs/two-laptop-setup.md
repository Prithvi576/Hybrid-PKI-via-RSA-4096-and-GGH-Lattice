# Running Hawk on two laptops

Hawk is a Windows app-mode demonstration with a sender, an mTLS receiver and a local PLC simulator. GGH-16 is educational cryptography. This guide describes a local-network demo, not a production industrial deployment.

## Start on one computer first

From the project root:

```powershell
.\runall.ps1
```

Both app windows use the existing native C++ backends. The sender console runs at port 18443 and the receiver console at port 18444. The signed command connection uses port 5020. The dashboard HTTP servers bind only to loopback.

In the sender, choose **Local receiver**, use address `127.0.0.1` and port `5020`, then click **Connect / Reconnect**. Send `STATUS` to request a receiver-confirmed state snapshot.

## Receiver laptop

1. Build with `.\setup.ps1` if needed. Generate the local demo fixtures with `.\scripts\generate_test_certs.ps1` on a fresh setup.
2. Start `.\run_r.ps1`.
3. Find the receiver computer's active LAN IPv4 address using `ipconfig`. The app's **Connection details** show the receiver host, bind address, port and transport.
4. Permit inbound TCP 5020 on the intended private test network if Windows Firewall blocks the sender. Do not expose the dashboard ports on the network.

## Sender laptop

1. Use matching demo trust/identity material. Both laptops must trust the same CA; the registered operator's RSA certificate and GGH public identity must match the sender's signing keys. Independently generating unrelated fixtures on each laptop will fail validation.
2. The receiver's TLS certificate must contain its actual address or hostname in its Subject Alternative Name. Changing an IP input does not update the certificate. Provision matching credentials before testing a new network address.
3. Start `.\run_s.ps1`. Add a receiver with the receiver laptop's address and port 5020.
4. Select it and click **Connect / Reconnect**. A successful check verifies the peer; each command then opens its own authenticated connection.

The current demo fixture workflow includes private key material and is unsuitable for production provisioning. Keep private keys out of Git. Production provisioning needs protected sender private keys and public-only receiver identity bindings.

## Commands and receipts

Use the shortcut buttons to fill the composer, then click **Sign & send**:

| Command | Returned result |
| --- | --- |
| `OPEN_VALVE` | Valve opened and updated simulated pressure |
| `CLOSE_VALVE` | Valve closed and updated simulated pressure |
| `START_PUMP` | Pump running |
| `STOP_PUMP` | Pump stopped |
| `STATUS` | Current valve, pump, pressure, alarm and process state |

The sender displays each actual receiver reply under the command. A timeout is **unconfirmed**, not proof of execution. Before retrying an unconfirmed actuator command, request STATUS. Operator-forbidden commands such as SHUTDOWN_PLANT return a rejection reason.

The receiver's **Overview & Health** shows current simulator values and counters. **Validation & Testing** contains attack scenarios and the validation pipeline; **Security Audit Logs** provides filtered event history. Readings are explicitly simulated; no physical PLC or sensors are connected. The sender's message receipts carry confirmed state; the right-hand **Channel & Security** panel shows transport, keys and peer certificate details.

## Verification and troubleshooting

- Run `.\scripts\verify.ps1` with the app instances stopped to build and execute the registered tests; some tests reserve the same local ports as the apps.
- With both apps running on one machine, run `.\scripts\test-command-receipts.ps1` to verify the full command/response path. It is restricted to the simulator and restores the original actuator settings.
- **Connection refused:** confirm the receiver is running and the address/port are reachable.
- **TLS failure:** check matching CA trust, certificate validity and the receiver's Subject Alternative Name. Do not disable verification to get a connection.
- **GGH key binding failure:** match the operator GGH fixture to the receiver registration, then restart the apps.
- **Missing revocation list:** ensure `pki_test_certs/revoked_serials.txt` exists; the receiver fails closed when required trust material is missing.

See [command receipt format and verification](command-receipts.md) and [security limitations](security-review.md).
