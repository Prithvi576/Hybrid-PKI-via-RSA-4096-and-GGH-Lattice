# Application B: Receiver Laptop (SCADA Receiver & Security Monitor)

The **Receiver Application** represents the SCADA Plant Controller and Security Monitoring Station (integrating **Person 2** PKI and **Person 3** SCADA Security with the hybrid bridge).

---

## 1. Responsibilities

- **SCADA Command Receiver Daemon (`ScadaReceiver`):**
  - Listens on `0.0.0.0:5020` for incoming network commands.
  - Enforces **Mutual TLS (mTLS)** transport encryption with fail-closed client certificate verification (`SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT`).
  - Extracts authenticated client identity Common Name (`CN=Operator_A`) from the peer certificate.
- **7-Stage Security Pipeline:**
  1. Wire Framing Bounds & Length Validation
  2. X.509 Certificate Chain & Revocation Checking (Root CA `test_ca.pem`, CRL)
  3. Identity & Key Binding Verification (Cert fingerprint, registered RSA/GGH keys)
  4. RSA-4096 / RSA-PSS Digital Signature Verification
  5. GGH Lattice Signature Verification within Perturbation Bounds
  6. Timestamp Freshness (<60s) & Sequence Nonce Replay Defense
  7. Role-Based Access Control (RBAC) & PLC Command Authorization
- **Simulated PLC Execution (`PLCSimulator`):** Executes authorized commands on simulated physical hardware (e.g., valves, pumps, emergency shutdown, pressure/tank telemetry).
- **Web Security Dashboard & Attack Lab:** Served locally on `http://127.0.0.1:18444/dashboard.html` from [the receiver UI](ui/).

---

## 2. Directory Layout

```
receiver/
├── CMakeLists.txt
├── src/receiver_app.cpp
├── ui/
└── README.md
```

---

## 3. Network Ports

| Port | Protocol | Purpose | Access |
|---|---|---|---|
| **5020** | TCP / Mutual TLS | SCADA command receiver listener | Accessible from LAN / Laptop A |
| **18444** | HTTP | Security Monitor & Attack Lab Web Dashboard | Localhost (`127.0.0.1:18444`) |

---

## 4. Prerequisites

- **Windows 10 / 11** (64-bit)
- **MinGW-w64** GCC/G++ (`C:\mingw64\bin\g++.exe`)
- **CMake** 3.25+ (`C:\Program Files\CMake\bin\cmake.exe`)
- **OpenSSL 3.x / 4.x** (`C:\Program Files\OpenSSL-Win64`)

---

## 5. Setup

From the project root, run `.\setup.ps1` to build both apps. See the [project README](../README.md) for prerequisites and launcher options.

---

## 6. Launch Instructions

```powershell
# From the project root
.\run_r.ps1
```

The launcher only starts the built app. Run root `setup.ps1` explicitly to install dependencies, build or test.

Once started:
1. The SCADA receiver daemon begins listening on `0.0.0.0:5020`.
2. The dashboard displays your local machine address for the Sender.
3. The Receiver app window opens automatically; its console remains hidden.
4. The dashboard displays live system health, security verification metrics, PLC state, and real-time security alerts.
