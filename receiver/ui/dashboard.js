/**
 * SCADA Security Monitor & Attack Lab Frontend Logic
 * Interfaces directly with the C++ HttpBridge and HybridPKIBridge.
 */

(() => {
  "use strict";

  function formatPressure(pressurePsi) {
    if (pressurePsi === undefined || pressurePsi === null || pressurePsi === "")
      return "—";
    const pressure = Number(pressurePsi);
    return Number.isFinite(pressure)
      ? pressure.toFixed(1) +
          " PSI (" +
          (pressure / 14.503773773).toFixed(2) +
          " bar)"
      : "—";
  }

  // --- State ---
  let autoPollTimer = null;
  let allEvents = [];
  let isTestingInProgress = false;

  // --- DOM Elements ---
  const tabOverview = document.getElementById("tabOverview");
  const tabTesting = document.getElementById("tabTesting");
  const tabLogs = document.getElementById("tabLogs");
  const viewOverview = document.getElementById("view-overview");
  const viewTesting = document.getElementById("view-testing");
  const viewLogs = document.getElementById("view-logs");

  const backendPulse = document.getElementById("backendPulse");
  const backendStatusText = document.getElementById("backendStatusText");
  const lastSyncTime = document.getElementById("lastSyncTime");
  const autoPollCheck = document.getElementById("autoPollCheck");
  const btnManualRefresh = document.getElementById("btnManualRefresh");
  const btnResetPlc = document.getElementById("btnResetPlc");
  const btnGoToLogs = document.getElementById("btnGoToLogs");

  // Overview Elements
  const valReceiverEndpoint = document.getElementById("valReceiverEndpoint");
  const statTotalCommands = document.getElementById("statTotalCommands");
  const statAcceptedCommands = document.getElementById("statAcceptedCommands");
  const statRejectedCommands = document.getElementById("statRejectedCommands");
  const catSigViolations = document.getElementById("catSigViolations");
  const catCertFailures = document.getElementById("catCertFailures");
  const catReplayViolations = document.getElementById("catReplayViolations");
  const catRbacDenied = document.getElementById("catRbacDenied");
  const catMalformedFrames = document.getElementById("catMalformedFrames");
  const actuatorValveState = document.getElementById("actuatorValveState");
  const actuatorPumpState = document.getElementById("actuatorPumpState");
  const actuatorPressureState = document.getElementById(
    "actuatorPressureState",
  );
  const tbodyRecentEvents = document.getElementById("tbodyRecentEvents");

  // Testing & Pipeline Elements
  const verdictBanner = document.getElementById("verdictBanner");
  const verdictIcon = document.getElementById("verdictIcon");
  const verdictTitle = document.getElementById("verdictTitle");
  const verdictMessage = document.getElementById("verdictMessage");
  const resTimestamp = document.getElementById("resTimestamp");
  const actuatorDecisionText = document.getElementById("actuatorDecisionText");
  const formCustomCommand = document.getElementById("formCustomCommand");

  // Logs Elements
  const logCountBadge = document.getElementById("logCountBadge");
  const logSearchInput = document.getElementById("logSearchInput");
  const logOutcomeFilter = document.getElementById("logOutcomeFilter");
  const logCategoryFilter = document.getElementById("logCategoryFilter");
  const btnClearFilters = document.getElementById("btnClearFilters");
  const tbodyFullLogs = document.getElementById("tbodyFullLogs");

  // --- Navigation Tabs ---
  function switchTab(viewId) {
    document
      .querySelectorAll(".view-tab")
      .forEach((t) => t.classList.remove("active"));
    document
      .querySelectorAll(".view-pane")
      .forEach((p) => p.classList.remove("active"));

    if (viewId === "view-overview") {
      tabOverview.classList.add("active");
      viewOverview.classList.add("active");
    } else if (viewId === "view-testing") {
      tabTesting.classList.add("active");
      viewTesting.classList.add("active");
    } else if (viewId === "view-logs") {
      tabLogs.classList.add("active");
      viewLogs.classList.add("active");
    }
  }

  tabOverview.addEventListener("click", () => switchTab("view-overview"));
  tabTesting.addEventListener("click", () => switchTab("view-testing"));
  tabLogs.addEventListener("click", () => switchTab("view-logs"));
  if (btnGoToLogs) {
    btnGoToLogs.addEventListener("click", () => switchTab("view-logs"));
  }

  // --- Network / API Helpers ---
  async function apiGet(endpoint) {
    const res = await fetch(endpoint, {
      method: "GET",
      headers: { Accept: "application/json" },
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}: ${res.statusText}`);
    }
    return await res.json();
  }

  async function apiPost(endpoint, payload) {
    const res = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify(payload),
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}: ${res.statusText}`);
    }
    return await res.json();
  }

  // --- Status & Metrics Sync ---
  async function fetchStatus() {
    try {
      const data = await apiGet("/api/scada/status");
      const recPort =
        data.receiver && data.receiver.port ? data.receiver.port : 5020;
      const isListening =
        (data.receiver && data.receiver.running) || data.receiverRunning;

      const allIps = data.all_ips || [];
      const lanIps = allIps.filter((ip) => ip !== "127.0.0.1");

      backendStatusText.textContent = !isListening ? "Offline" : data.audit_storage_error ? "Online · History not saved" : "Online";
      backendStatusText.title = data.audit_storage_error || "";
      backendPulse.className =
        "pulse-indicator" + (isListening ? " online" : "");
      const hostname = document.getElementById("receiverHostname");
      if (hostname) hostname.textContent = data.receiver?.hostname || "—";
      lastSyncTime.textContent = `Sample: ${data.sampled_at ? new Date(data.sampled_at).toLocaleTimeString() : new Date().toLocaleTimeString()}`;

      // Endpoints
      if (valReceiverEndpoint) {
        valReceiverEndpoint.textContent = `${lanIps[0] || "127.0.0.1"}:${recPort}`;
        valReceiverEndpoint.title = allIps
          .map((ip) => ip + ":" + recPort)
          .join(" · ");
      }

      // PLC State
      if (data.plc) {
        const valve =
          data.plc.valve_open || data.plc.valveOpen ? "OPEN" : "CLOSED";
        const pump =
          data.plc.pump_running || data.plc.pumpRunning ? "RUNNING" : "STOPPED";
        const pressure = formatPressure(data.plc.pressure_psi);

        actuatorValveState.textContent = valve;
        actuatorValveState.style.color =
          valve === "OPEN" ? "var(--teal)" : "var(--ink-muted)";

        actuatorPumpState.textContent = pump;
        actuatorPumpState.style.color =
          pump === "RUNNING" ? "var(--teal)" : "var(--ink-muted)";

        actuatorPressureState.textContent = pressure;
        actuatorPressureState.style.color =
          Number(data.plc.pressure_psi) > 72.5 ? "var(--amber)" : "var(--teal)";
      }

      // Statistics
      const stats = data.security_stats || data.stats || {};
      const rec = data.receiver || {};
      const totRecv =
        stats.total_received ??
        stats.totalCommands ??
        (rec.frames_received || 0);
      const totAccepted =
        stats.total_executed ??
        stats.acceptedCommands ??
        (rec.commands_accepted || 0);
      const totRejected =
        stats.total_rejected ??
        stats.rejectedCommands ??
        (rec.commands_rejected || 0);

      statTotalCommands.textContent = totRecv;
      statAcceptedCommands.textContent = totAccepted;
      statRejectedCommands.textContent = totRejected;

      catSigViolations.textContent =
        stats.sigViolations !== undefined
          ? stats.sigViolations
          : (stats.rsa_failures || 0) + (stats.ggh_failures || 0);
      catCertFailures.textContent =
        stats.cert_failures ?? (stats.certFailures || 0);
      catReplayViolations.textContent =
        stats.replay_failures ?? (stats.replayViolations || 0);
      catRbacDenied.textContent =
        stats.rbac_failures ?? (stats.rbacDenied || 0);
      catMalformedFrames.textContent =
        rec.framing_errors ?? stats.malformedFrames ?? 0;
    } catch (err) {
      console.warn("Status fetch error:", err);
      backendPulse.className = "pulse-indicator";
      backendStatusText.textContent = "Offline";
      lastSyncTime.textContent =
        "Connection failed · displayed values may be stale";
      for (const id of ["receiverStatusChip", "plcStatusChip"]) {
        const chip = document.getElementById(id);
        if (chip) {
          chip.textContent = "Unavailable";
          chip.className = "status-chip err";
        }
      }
    }
  }

  // --- Events & Audit Logs Sync ---
  async function fetchEvents() {
    try {
      const data = await apiGet("/api/scada/events");
      allEvents = Array.isArray(data)
        ? data
        : Array.isArray(data.events)
          ? data.events
          : [];
      logCountBadge.textContent = allEvents.length;

      renderRecentEventsTable(allEvents.slice(0, 5));
      renderFullLogsTable();
    } catch (err) {
      console.warn("Events fetch error:", err);
    }
  }

  function formatTime(isoStr) {
    if (!isoStr) return "--:--:--";
    try {
      const d = new Date(isoStr);
      return isNaN(d.getTime()) ? isoStr : d.toLocaleTimeString();
    } catch (e) {
      return isoStr;
    }
  }

  function renderRecentEventsTable(events) {
    if (!tbodyRecentEvents) return;
    if (events.length === 0) {
      tbodyRecentEvents.innerHTML = `<tr><td colspan="5" class="table-empty">No security events recorded yet. Run a test attack to observe fail-closed detection.</td></tr>`;
      return;
    }

    tbodyRecentEvents.innerHTML = events
      .map((ev) => {
        const isAccepted = ev.outcome === "ACCEPTED";
        const chipClass = isAccepted
          ? "ok"
          : ev.outcome === "REJECTED"
            ? "err"
            : "warn";
        return `
        <tr>
          <td style="color:var(--ink-muted);font-family:'Space Grotesk'">${formatTime(ev.timestamp)}</td>
          <td><span class="status-chip ${chipClass}">${ev.outcome || "INFO"}</span></td>
          <td><b>${escapeHtml(ev.category || "GENERAL")}</b></td>
          <td>${escapeHtml(ev.userId || "System")}</td>
          <td>${escapeHtml(ev.details || "")}</td>
        </tr>
      `;
      })
      .join("");
  }

  function renderFullLogsTable() {
    if (!tbodyFullLogs) return;

    const query = (logSearchInput ? logSearchInput.value : "")
      .toLowerCase()
      .trim();
    const outcomeFilter = logOutcomeFilter ? logOutcomeFilter.value : "ALL";
    const categoryFilter = logCategoryFilter ? logCategoryFilter.value : "ALL";

    const filtered = allEvents.filter((ev) => {
      if (outcomeFilter !== "ALL" && ev.outcome !== outcomeFilter) return false;
      if (
        categoryFilter !== "ALL" &&
        !(ev.category || "").toUpperCase().includes(categoryFilter)
      )
        return false;

      if (query) {
        const text =
          `${ev.timestamp} ${ev.outcome} ${ev.category} ${ev.userId} ${ev.command} ${ev.details}`.toLowerCase();
        if (!text.includes(query)) return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      tbodyFullLogs.innerHTML = `<tr><td colspan="5" class="table-empty">No matching log records found.</td></tr>`;
      return;
    }

    tbodyFullLogs.innerHTML = filtered
      .map((ev) => {
        const isAccepted = ev.outcome === "ACCEPTED";
        const chipClass = isAccepted
          ? "ok"
          : ev.outcome === "REJECTED"
            ? "err"
            : "warn";
        return `
        <tr>
          <td style="color:var(--ink-muted);font-family:'Space Grotesk'">${formatTime(ev.timestamp)}</td>
          <td><span class="status-chip ${chipClass}">${ev.outcome || "INFO"}</span></td>
          <td><b>${escapeHtml(ev.category || "GENERAL")}</b></td>
          <td><code>${escapeHtml(ev.userId || "System")}</code></td>
          <td>
            <strong>${escapeHtml(ev.command || "")}</strong>
            <div style="color:var(--ink-muted);margin-top:2px;">${escapeHtml(ev.details || "")}</div>
          </td>
        </tr>
      `;
      })
      .join("");
  }

  // --- 8-Stage Pipeline Renderer ---
  function updatePipelineStage(stageNum, status, description) {
    const card = document.getElementById(`stage-${stageNum}`);
    const badge = document.getElementById(`stage-badge-${stageNum}`);
    const desc = document.getElementById(`stage-desc-${stageNum}`);

    if (!badge || !desc) return;

    badge.className = "stage-badge";
    if (status === "PASSED") {
      badge.classList.add("passed");
      badge.textContent = "PASSED";
    } else if (status === "FAILED") {
      badge.classList.add("failed");
      badge.textContent = "FAILED";
    } else if (status === "SKIPPED") {
      badge.classList.add("skipped");
      badge.textContent = "SKIPPED";
    } else {
      badge.classList.add("not-run");
      badge.textContent = "NOT RUN";
    }

    if (description) {
      desc.textContent = description;
    }
  }

  function displayValidationResult(res, scenarioTitle) {
    resTimestamp.textContent = `Executed at ${new Date().toLocaleTimeString()} · Scenario: ${scenarioTitle}`;

    const isAccepted = !!(res.accepted || res.decisionAccepted);

    // Verdict Banner
    verdictBanner.className = `verdict-banner ${isAccepted ? "accepted" : "rejected"}`;
    verdictIcon.textContent = isAccepted ? "✅" : "🚫";
    verdictTitle.textContent = isAccepted
      ? "COMMAND ACCEPTED & EXECUTED"
      : "COMMAND REJECTED · FAIL-CLOSED";
    verdictMessage.textContent = isAccepted
      ? "All 8 security verification gates passed successfully. Hardware executed."
      : res.failureReason ||
        res.reason ||
        "Security policy violation detected. Execution blocked.";

    // 8-Stage Breakdown: check res.stages first if available
    if (res.stages) {
      for (let i = 1; i <= 8; ++i) {
        const s = res.stages[`stage${i}`];
        if (s) {
          const rawStatus = (s.status || "NOT RUN").toUpperCase();
          const mappedStatus =
            rawStatus === "PASSED" || rawStatus === "EXECUTED"
              ? "PASSED"
              : rawStatus === "FAILED"
                ? "FAILED"
                : rawStatus === "SKIPPED" || rawStatus === "BLOCKED"
                  ? "SKIPPED"
                  : "NOT RUN";
          updatePipelineStage(i, mappedStatus, s.details || s.name);
        }
      }
    } else {
      // Fallback
      updatePipelineStage(
        1,
        res.payloadFormatValid ? "PASSED" : "FAILED",
        res.payloadFormatValid
          ? "Command frame parsed and canonicalized correctly."
          : "Malformed frame or length bounds violation.",
      );
      updatePipelineStage(
        2,
        res.certificateValid ? "PASSED" : "FAILED",
        res.certificateValid
          ? "X.509 certificate verified against trusted Root CA."
          : "Certificate verification or revocation check failed.",
      );
      updatePipelineStage(
        3,
        res.identityVerified ? "PASSED" : "FAILED",
        res.identityVerified
          ? `Identity "${res.userId || "Verified"}" bound to certificate CN and public keys.`
          : "Identity unverified or missing registered keys.",
      );
      updatePipelineStage(
        4,
        res.rsaSignatureValid ? "PASSED" : "FAILED",
        res.rsaSignatureValid
          ? "RSA-4096 PSS signature matched SHA-256 payload digest."
          : "RSA signature verification failed.",
      );
      updatePipelineStage(
        5,
        res.gghSignatureValid ? "PASSED" : "FAILED",
        res.gghSignatureValid
          ? "GGH lattice signature verified via Babai Rounding against public basis."
          : "GGH lattice signature failed.",
      );
      updatePipelineStage(
        6,
        res.replayCheckPassed ? "PASSED" : "FAILED",
        res.replayCheckPassed
          ? "Sequence counter strictly ordered and timestamp fresh."
          : "Replay or timestamp freshness violation.",
      );
      updatePipelineStage(
        7,
        res.rbacAuthorized ? "PASSED" : "FAILED",
        res.rbacAuthorized
          ? "Role authorized for requested SCADA action."
          : "RBAC privilege insufficient.",
      );
      updatePipelineStage(
        8,
        isAccepted ? "PASSED" : "SKIPPED",
        isAccepted
          ? "Command executed on PLC simulator."
          : "Execution blocked by security policy.",
      );
    }

    if (actuatorDecisionText) {
      if (isAccepted) {
        actuatorDecisionText.textContent = `PLC Actuator: State Changed! Command executed successfully on PLC simulator.`;
        actuatorDecisionText.style.color = "var(--teal)";
      } else {
        actuatorDecisionText.textContent = `PLC Actuator: EXECUTION BLOCKED. Fail-closed guarantee preserved (No actuator movement).`;
        actuatorDecisionText.style.color = "var(--danger)";
      }
    }
  }

  // --- Attack Button Handlers ---
  document.querySelectorAll(".btn-attack").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (isTestingInProgress) return;
      const scenario = btn.getAttribute("data-scenario");
      const title = btn.querySelector(".btn-attack-title").textContent;

      isTestingInProgress = true;
      btn.style.opacity = "0.5";

      try {
        switchTab("view-testing");
        const res = await apiPost("/api/scada/test_attack", { scenario });
        displayValidationResult(res, title);

        // Immediate refresh of status & audit log
        await fetchStatus();
        await fetchEvents();
      } catch (err) {
        alert(`Error executing scenario ${scenario}: ${err.message}`);
      } finally {
        isTestingInProgress = false;
        btn.style.opacity = "1.0";
      }
    });
  });

  // --- Custom Form Submission ---
  if (formCustomCommand) {
    formCustomCommand.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (isTestingInProgress) return;

      const senderId = document.getElementById("customSenderId").value;
      const targetDevice = document.getElementById("customTargetDevice").value;
      const commandType = document.getElementById("customCommandType").value;


      isTestingInProgress = true;
      const submitBtn = document.getElementById("btnSubmitCustom");
      submitBtn.disabled = true;

      try {
        const res = await apiPost("/api/scada/validate", {
          senderId,
          targetDevice,
          commandType,
        });

        displayValidationResult(res, `Custom (${senderId} -> ${commandType})`);
        await fetchStatus();
        await fetchEvents();
      } catch (err) {
        alert(`Failed to validate custom command: ${err.message}`);
      } finally {
        isTestingInProgress = false;
        submitBtn.disabled = false;
      }
    });
  }

  // --- Reset PLC Button ---
  if (btnResetPlc) {
    btnResetPlc.addEventListener("click", async () => {
      try {
        await apiPost("/api/scada/reset_plc", {});
        await fetchStatus();
        await fetchEvents();
        actuatorDecisionText.textContent =
          "Simulated industrial hardware reset to safe defaults (Valve: CLOSED, Pump: STOPPED, Pressure: 14.7 PSI (1.01 bar)).";
        actuatorDecisionText.style.color = "var(--teal)";
      } catch (err) {
        alert(`Failed to reset PLC: ${err.message}`);
      }
    });
  }

  // --- Manual Refresh Button ---
  if (btnManualRefresh) {
    btnManualRefresh.addEventListener("click", async () => {
      await fetchStatus();
      await fetchEvents();
    });
  }

  // --- Search & Filter Listeners ---
  if (logSearchInput)
    logSearchInput.addEventListener("input", renderFullLogsTable);
  if (logOutcomeFilter)
    logOutcomeFilter.addEventListener("change", renderFullLogsTable);
  if (logCategoryFilter)
    logCategoryFilter.addEventListener("change", renderFullLogsTable);
  if (btnClearFilters) {
    btnClearFilters.addEventListener("click", () => {
      if (logSearchInput) logSearchInput.value = "";
      if (logOutcomeFilter) logOutcomeFilter.value = "ALL";
      if (logCategoryFilter) logCategoryFilter.value = "ALL";
      renderFullLogsTable();
    });
  }

  // --- Auto-Polling ---
  function startAutoPoll() {
    stopAutoPoll();
    autoPollTimer = setInterval(async () => {
      if (autoPollCheck && autoPollCheck.checked) {
        await fetchStatus();
        await fetchEvents();
      }
    }, 3000);
  }

  function stopAutoPoll() {
    if (autoPollTimer) {
      clearInterval(autoPollTimer);
      autoPollTimer = null;
    }
  }

  if (autoPollCheck) {
    autoPollCheck.addEventListener("change", () => {
      if (autoPollCheck.checked) {
        startAutoPoll();
      } else {
        stopAutoPoll();
        lastSyncTime.textContent = "Paused · displayed readings are a snapshot";
      }
    });
  }

  function escapeHtml(str) {
    if (!str) return "";
    return str
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  // --- Initialization ---
  (async function init() {
    await fetchStatus();
    await fetchEvents();
    startAutoPoll();
  })();
})();
