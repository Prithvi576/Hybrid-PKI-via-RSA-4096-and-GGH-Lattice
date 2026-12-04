const $ = (s) => document.querySelector(s);
const $$ = (s) => [...document.querySelectorAll(s)];

const state = {
  machineId: "",
  machines: [],
  messages: [],
  keys: {
    rsa: { ready: false, fingerprint: "", size_bytes: 0 },
    ggh: { ready: false, fingerprint: "", size_bytes: 0 },
  },
  editingId: null,
  certificate: null,
  certAuditLogs: [],
  activeCertTab: "card",
};

function escapeHtml(s) {
  return String(s || "").replace(
    /[&<>"']/g,
    (c) =>
      ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
      })[c],
  );
}

function endpoint(m) {
  if (!m) return "";
  return `${m.host || m.hostname || "127.0.0.1"}:${m.port || 502}`;
}

function initials(name) {
  return (name || "SC")
    .split(/\s+/)
    .map((s) => s[0] || "")
    .join("")
    .slice(0, 2)
    .toUpperCase();
}

function toast(message, error = false) {
  const stack = $("#toastStack");
  if (!stack) return;
  const el = document.createElement("div");
  el.className = "toast" + (error ? " error" : "");
  el.innerHTML = `<span class="toast-mark">${error ? "!" : "i"}</span><span>${escapeHtml(message)}</span>`;
  stack.append(el);
  setTimeout(() => {
    el.style.opacity = "0";
    el.style.transform = "translateY(5px)";
    setTimeout(() => el.remove(), 220);
  }, 3500);
}

function selected() {
  return (
    state.machines.find((m) => m.id === state.machineId) ||
    state.machines[0] ||
    null
  );
}

async function api(path, method = "GET", data = null) {
  const opts = {
    method,
    headers: { "Content-Type": "application/json" },
  };
  if (data) opts.body = JSON.stringify(data);
  const res = await fetch(path, opts);
  if (!res.ok) {
    const text = await res.text();
    throw new Error(text || `HTTP ${res.status}`);
  }
  return res.json();
}

async function loadMachines() {
  try {
    const list = await api("/api/machines");
    state.machines = Array.isArray(list) ? list : [];
    if (
      !state.machineId ||
      !state.machines.some((m) => m.id === state.machineId)
    ) {
      state.machineId = state.machines[0] ? state.machines[0].id : "";
    }
    renderMachines($("#machineSearch") ? $("#machineSearch").value : "");
    if (state.machineId) {
      await selectMachine(state.machineId);
    } else {
      renderEmptyWorkspace();
    }
  } catch (e) {
    toast(`Failed to load machines: ${e.message}`, true);
  }
}

function renderMachines(filter = "") {
  const listEl = $("#machineList");
  if (!listEl) return;
  listEl.innerHTML = "";
  const q = (filter || "").toLowerCase();
  const filtered = state.machines.filter((m) =>
    ((m.name || m.display_name || "") + " " + endpoint(m))
      .toLowerCase()
      .includes(q),
  );
  if ($("#machineCount"))
    $("#machineCount").textContent = state.machines.length;
  if (!filtered.length) {
    listEl.innerHTML =
      '<div class="machine-empty">No machines found.<button id="clearSearch">Clear search</button></div>';
    const cs = $("#clearSearch");
    if (cs)
      cs.onclick = () => {
        $("#machineSearch").value = "";
        renderMachines();
      };
    return;
  }
  filtered.forEach((m) => {
    const name = m.name || m.display_name || "Machine";
    const b = document.createElement("button");
    b.className =
      "machine-item" + (m.id === state.machineId ? " selected" : "");
    b.innerHTML = `
            <span class="machine-icon ${name.toLowerCase().includes("gateway") ? "amber" : name.toLowerCase().includes("control") ? "violet" : ""}">
                ${escapeHtml(initials(name))}
            </span>
            <span class="machine-copy">
                <b>${escapeHtml(name)}</b>
                <small>${escapeHtml(endpoint(m))}</small>
            </span>
            <span class="online-dot" title="Ready"></span>
            <span class="machine-chevron">›</span>
        `;
    b.onclick = () => selectMachine(m.id);
    listEl.append(b);
  });
}

function renderEmptyWorkspace() {
  $("#currentMachineCrumb").textContent = "No machine selected";
  $("#recipientEndpoint").textContent = "Add a machine to begin";
  $("#messagesList").innerHTML = `
        <div class="empty-chat">

            <h3>No machines yet</h3>
            <p>Add a machine to start sending commands.</p>
            <button class="send-button" id="emptyAdd" style="margin: 15px auto 0;">Add machine</button>
        </div>`;
  const ea = $("#emptyAdd");
  if (ea) ea.onclick = () => openMachineModal();
}

async function selectMachine(id) {
  state.machineId = id;
  $(".machines-panel").classList.remove("machines-open");
  const m = selected();
  if (!m) {
    renderEmptyWorkspace();
    return;
  }
  const name = m.name || m.display_name || "Machine";
  const ep = endpoint(m);
  renderMachines($("#machineSearch") ? $("#machineSearch").value : "");
  $("#currentMachineCrumb").textContent = name;
  $("#recipientEndpoint").textContent = ep;
  if ($("#statusTcp")) $("#statusTcp").textContent = `Target ${ep}`;

  // Keep top floating connection bar 100% in sync with the selected machine
  const targetHost = m.host || m.hostname || "127.0.0.1";
  const targetPort = m.port || 5020;
  if ($("#floatReceiverIp")) $("#floatReceiverIp").value = targetHost;
  if ($("#floatReceiverPort")) $("#floatReceiverPort").value = targetPort;
  if ($("#statusEndpointDisplay"))
    $("#statusEndpointDisplay").textContent = `${targetHost}:${targetPort}`;

  // Configure backend active target to match this machine
  api("/api/connection/configure", "POST", {
    ip: targetHost,
    port: targetPort.toString(),
    machine_id: id,
  })
    .then(updateFloatingBar)
    .catch(() => {});

  await Promise.all([
    loadKeys(id),
    loadMessages(id),
    loadCertificate(id),
    loadCertAuditLogs(id),
  ]);
}

async function loadKeys(machineId) {
  try {
    const keys = await api(
      `/api/keys?machine_id=${encodeURIComponent(machineId)}`,
    );
    state.keys = keys || { rsa: {}, ggh: {} };

    let readyCount = 0;
    // RSA
    const rsaStatus = $("#rsaStatus");
    const rsaDetail = $("#rsaDetail");
    const genRsa = $("#generateRsa");
    if (keys.rsa && keys.rsa.ready) {
      readyCount++;
      rsaStatus.textContent = "Ready";
      rsaStatus.className = "key-state ready";
      rsaDetail.textContent = `Public SHA-256: ${keys.rsa.fingerprint.slice(0, 16)}… (512B)`;
      genRsa.innerHTML = "Reload key";
    } else {
      rsaStatus.textContent = "Not ready";
      rsaStatus.className = "key-state pending";
      rsaDetail.textContent = "Key pair not loaded";
      genRsa.innerHTML = "Load key";
    }

    // GGH
    const gghStatus = $("#gghStatus");
    const gghDetail = $("#gghDetail");
    const genGgh = $("#generateGgh");
    if (keys.ggh && keys.ggh.ready) {
      readyCount++;
      gghStatus.textContent = "Ready";
      gghStatus.className = "key-state ready";
      gghDetail.textContent = `Public SHA-256: ${keys.ggh.fingerprint.slice(0, 16)}… (128B, n=16)`;
      genGgh.innerHTML = "Reload key";
    } else {
      gghStatus.textContent = "Not ready";
      gghStatus.className = "key-state pending";
      gghDetail.textContent = "Key pair not loaded";
      genGgh.innerHTML = "Load key";
    }

    if ($("#keyCount")) $("#keyCount").textContent = `${readyCount} / 2`;
  } catch (e) {
    console.error("loadKeys failed", e);
  }
}

async function generateKey(type) {
  if (!state.machineId) {
    toast("Select a machine first.", true);
    return;
  }
  const label = type === "rsa" ? "RSA-4096" : "GGH Lattice";
  const btn = type === "rsa" ? $("#generateRsa") : $("#generateGgh");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Loading...";
  }
  toast(`Loading ${label} signing key...`);
  try {
    const res = await api("/api/keys/generate", "POST", {
      machine_id: state.machineId,
      type: type,
    });
    if (res.success) {
      toast(`${label} signing key ready.`);
      await loadKeys(state.machineId);
    } else {
      toast(`Failed: ${res.error || "Unknown error"}`, true);
    }
  } catch (e) {
    toast(`Key loading error: ${e.message}`, true);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function loadMessages(machineId) {
  try {
    const msgs = await api(
      `/api/messages?machine_id=${encodeURIComponent(machineId)}`,
    );
    state.messages = Array.isArray(msgs) ? msgs : [];
    renderMessages();
  } catch (e) {
    console.error("loadMessages failed", e);
  }
}

function receiverReply(message) {
  try {
    const value = JSON.parse(message.receiver_response || "");
    return value.version === 1 &&
      String(value.sequence) === String(message.sequence)
      ? value
      : null;
  } catch (_) {
    return null;
  }
}

function renderMessages() {
  const list = $("#messagesList");
  if (!list) return;
  const items = state.messages;
  if ($("#messageCount")) $("#messageCount").textContent = items.length;
  if (!items.length) {
    list.innerHTML = `
            <div class="empty-chat">

                <h3>No commands yet</h3>
                <p>Send STATUS to read the machine’s current values.</p>
                <div class="empty-suggestions">
                    <button data-suggestion="STATUS">STATUS</button>
                    <button data-suggestion="READ_STATUS">READ_STATUS</button>
                    <button data-suggestion="OPEN_VALVE">OPEN_VALVE</button>
                </div>
            </div>`;
    $$("[data-suggestion]").forEach(
      (b) =>
        (b.onclick = () => {
          const input = $("#commandInput");
          input.value = b.dataset.suggestion;
          input.dispatchEvent(new Event("input"));
          input.focus();
        }),
    );
    return;
  }

  list.innerHTML = items
    .map((m) => {
      const cmd = m.command || "";
      const time = m.timestamp_utc || m.time || "";
      const seq = m.sequence != null ? `Seq #${m.sequence}` : "";
      const reply = receiverReply(m);
      const isAccepted = m.status === "AcceptedByReceiver";
      const unconfirmed =
        m.status === "AwaitingReceipt" ||
        m.status === "SentToTcp" ||
        m.status === 2;
      const isRejected = m.status === "RejectedByReceiver";
      const isSending = m.status === "Sending" || m.status === 1;
      const statusClass = isAccepted
        ? "sent"
        : isRejected
          ? "failed"
          : isSending
            ? "sending"
            : "failed";
      const statusText = isAccepted
        ? reply?.outcome === "status"
          ? "Status received"
          : "Executed"
        : isRejected
          ? "Rejected"
          : unconfirmed
            ? "Unconfirmed"
            : isSending
              ? "Sending..."
              : "Connection failed";

      return `
            <article class="message-row outgoing">
                <div class="message-content">
                    <div class="message-meta">
                        <b>You ${seq ? "(" + escapeHtml(seq) + ")" : ""}</b>
                        <span>${escapeHtml(time)}</span>
                    </div>
                    <div class="message-bubble">${escapeHtml(cmd)}</div>
                    <div class="message-status">
                        <span class="status-chip ${statusClass}">${escapeHtml(statusText)}</span>
                    </div>
                    <div class="receiver-reply ${isRejected ? "rejected" : ""}">
                        <strong>Receiver response ${reply ? "· #" + escapeHtml(reply.sequence) : ""}</strong>
                        ${reply?.timestamp ? `<small class="reply-sample-time">Captured ${escapeHtml(new Date(reply.timestamp * 1000).toLocaleTimeString())} · recorded snapshot</small>` : ""}
                        <p>${escapeHtml(reply?.message || m.receiver_response || (unconfirmed ? "Execution is not confirmed. Request STATUS before retrying." : "No receiver receipt recorded."))}</p>
                        ${reply?.state ? `<div class="reply-telemetry"><span>Valve <b>${reply.state.valve_open ? "OPEN" : "CLOSED"}</b></span><span>Pump <b>${reply.state.pump_running ? "RUNNING" : "STOPPED"}</b></span><span>Pressure <b>${Number(reply.state.pressure_psi).toFixed(1)} PSI</b></span><span>Alarm <b>${reply.state.alarm_active ? "ACTIVE" : "CLEAR"}</b></span></div>` : ""}
                    </div>
                </div>
            </article>`;
    })
    .join("");

  // Smooth scroll message container to bottom
  list.scrollTop = list.scrollHeight;
}

async function sendMessage() {
  const input = $("#commandInput");
  const text = (input.value || "").trim();
  if (!text) {
    toast("Enter a SCADA command to send.", true);
    input.focus();
    return;
  }
  const m = selected();
  if (!m) {
    toast("Select a recipient machine first.", true);
    return;
  }
  if (!state.keys.rsa.ready || !state.keys.ggh.ready) {
    toast("Both RSA-4096 and GGH keys must be generated before signing.", true);
    return;
  }

  const btn = $("#signSend");
  btn.disabled = true;
  btn.textContent = "Sending…";

  try {
    const res = await api("/api/send", "POST", {
      machine_id: state.machineId,
      command: text,
    });

    input.value = "";
    input.dispatchEvent(new Event("input"));

    const reply = receiverReply(res);
    const responseText =
      reply?.message ||
      res.receiver_response ||
      res.error ||
      "No confirmed receipt";
    if (res.success && res.status === "AcceptedByReceiver") {
      toast(
        `Command accepted by Receiver: ${responseText} (Seq #${res.sequence})`,
      );
    } else if (res.status === "RejectedByReceiver") {
      toast(`Rejected by Receiver: ${responseText}`, true);
    } else if (res.status === "ConnectionFailed") {
      toast(
        `Command signed, but Receiver connection failed (${res.receiver_response || "unreachable"}).`,
        true,
      );
    } else {
      toast(
        `Send result: ${res.receiver_response || res.status || res.error || "Unknown"}`,
        !res.success,
      );
    }

    // Auto-refresh message log, certificate status, and security audit log
    await Promise.all([
      loadMessages(state.machineId),
      loadCertificate(state.machineId),
      loadCertAuditLogs(state.machineId),
      checkConnectionStatus(),
    ]);
  } catch (e) {
    toast(`Communication error: ${e.message}`, true);
  } finally {
    btn.disabled = false;
    btn.innerHTML = "Send <kbd>Ctrl ↵</kbd>";
  }
}

function openMachineModal(id = null) {
  state.editingId = id;
  const m = id ? state.machines.find((x) => x.id === id) : null;
  $("#modalTitle").textContent = m ? "Edit machine" : "Add a machine";
  $("#modalCopy").textContent = m
    ? "Update machine host and port."
    : "Enter a display name, receiver IP address, and port.";
  $("#modalSymbol").textContent = m ? "✎" : "＋";
  $("#machineNameInput").value = m ? m.name || m.display_name || "" : "";
  $("#machineHostInput").value = m ? m.host || m.hostname || "" : "127.0.0.1";
  $("#machinePortInput").value = m ? m.port || 5020 : 5020;
  $("#deleteMachine").classList.toggle("hidden", !m);
  $("#saveMachine").textContent = m ? "Save changes ↗" : "Save machine ↗";
  $("#modalBackdrop").classList.add("open");
  setTimeout(() => $("#machineNameInput").focus(), 100);
}

function closeMachineModal() {
  $("#modalBackdrop").classList.remove("open");
}

async function deleteSelected() {
  const m = selected();
  if (!m) return;
  if (!confirm(`Delete “${m.name || m.display_name}”?`)) return;
  try {
    await api("/api/machines", "POST", {
      action: "delete",
      id: m.id,
    });
    toast("Machine removed.");
    closeMachineModal();
    await loadMachines();
  } catch (e) {
    toast(`Failed to delete machine: ${e.message}`, true);
  }
}

// Event Listeners
$("#generateRsa").onclick = () => generateKey("rsa");
$("#generateGgh").onclick = () => generateKey("ggh");
$("#signSend").onclick = sendMessage;

$("#commandInput").addEventListener("input", () => {
  const n = $("#commandInput").value.length;
  $("#charCount").textContent = `${n} / 2048`;
  $("#draftState").textContent = n ? "Draft ready" : "No draft";
});

$("#commandInput").addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
    e.preventDefault();
    sendMessage();
  }
});

$("#clearCommand").onclick = () => {
  $("#commandInput").value = "";
  $("#commandInput").dispatchEvent(new Event("input"));
  toast("Draft cleared.");
};

$("#machineSearch").addEventListener("input", (e) =>
  renderMachines(e.target.value),
);
$("#addMachine").onclick = () => openMachineModal();
$("#machineOptions").onclick = () =>
  selected() ? openMachineModal(state.machineId) : openMachineModal();
$("#closeModal").onclick = closeMachineModal;
$("#cancelModal").onclick = closeMachineModal;

$("#modalBackdrop").addEventListener("click", (e) => {
  if (e.target === $("#modalBackdrop")) closeMachineModal();
});

$("#machineForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const name = $("#machineNameInput").value.trim();
  const host = $("#machineHostInput").value.trim() || "127.0.0.1";
  const port = Number($("#machinePortInput").value) || 5020;
  if (!name || !Number.isInteger(port) || port < 1 || port > 65535) {
    toast("Check the machine name and port.", true);
    return;
  }

  try {
    const res = await api("/api/machines", "POST", {
      action: state.editingId ? "update" : "add",
      id: state.editingId || "",
      name,
      host,
      port,
    });
    toast(
      state.editingId
        ? "Machine updated."
        : `Machine "${name}" added — connecting...`,
    );
    closeMachineModal();
    await loadMachines();
    // After adding, auto-select the new machine and open its conversation
    if (!state.editingId && res && res.id) {
      await selectMachine(res.id);
    }
  } catch (err) {
    toast(`Error saving machine: ${err.message}`, true);
  }
});

$("#deleteMachine").onclick = deleteSelected;

// --- Certificate Viewer & Activity Log Logic ---

function switchCertTab(tabName) {
  state.activeCertTab = tabName;
  const btnCard = $("#tabBtnCertCard");
  const btnLog = $("#tabBtnAuditLog");
  const tabCard = $("#tabContentCertCard");
  const tabLog = $("#tabContentAuditLog");

  if (btnCard) btnCard.classList.toggle("active", tabName === "card");
  if (btnLog) btnLog.classList.toggle("active", tabName === "audit");

  if (tabCard) tabCard.classList.toggle("hidden", tabName !== "card");
  if (tabLog) tabLog.classList.toggle("hidden", tabName !== "audit");
}

async function openCertModal() {
  const m = selected();
  if (!m) {
    toast("Please select or add a recipient machine first.", true);
    return;
  }
  const modal = $("#certModalBackdrop");
  if (modal) modal.classList.add("open");
  switchCertTab("card");

  await Promise.all([
    loadCertificate(state.machineId),
    loadCertAuditLogs(state.machineId),
  ]);
}

function closeCertModal() {
  const modal = $("#certModalBackdrop");
  if (modal) modal.classList.remove("open");
}

async function loadCertificate(machineId) {
  if (!machineId) return;
  try {
    const cert = await api(
      `/api/certificate?machine_id=${encodeURIComponent(machineId)}`,
    );
    state.certificate = cert;

    // Populate authentic certificate details
    if ($("#certSubject")) $("#certSubject").textContent = cert.subject || "—";
    if ($("#certIssuer")) $("#certIssuer").textContent = cert.issuer || "—";
    if ($("#certSerial")) $("#certSerial").textContent = cert.serial || "—";
    if ($("#certValidity"))
      $("#certValidity").textContent = `${cert.valid_from} to ${cert.valid_to}`;
    if ($("#certFingerprint"))
      $("#certFingerprint").textContent = cert.cert_fingerprint || "—";
    if ($("#certRsaFp"))
      $("#certRsaFp").textContent = cert.rsa_fingerprint || "Not generated yet";
    if ($("#certGghFp"))
      $("#certGghFp").textContent =
        cert.ggh_bound_fingerprint || "Not generated yet";
    if ($("#certCardSeq"))
      $("#certCardSeq").textContent =
        `#${cert.last_sequence != null ? cert.last_sequence : 0}`;

    const title = $("#certStatusTitle");
    const desc = $("#certStatusDesc");
    const pill = $("#certModePill");
    if (title)
      title.textContent =
        cert.status === "AUTHENTIC_VALID"
          ? "Certificate verified"
          : "Certificate not verified";
    if (desc)
      desc.textContent =
        cert.status_desc ||
        "Issued by Person 2 Root CA · RSA-4096 & GGH Lattice Key Bound";
    if (pill)
      pill.textContent =
        cert.status === "AUTHENTIC_VALID" ? "Verified" : "Check failed";
  } catch (e) {
    console.error("loadCertificate failed", e);
  }
}

async function loadCertAuditLogs(machineId) {
  if (!machineId) return;
  try {
    const logs = await api(
      `/api/certificate/audit-log?machine_id=${encodeURIComponent(machineId)}`,
    );
    state.certAuditLogs = Array.isArray(logs) ? logs : [];
    renderCertAuditLogs();
  } catch (e) {
    console.error("loadCertAuditLogs failed", e);
  }
}

function renderCertAuditLogs() {
  const list = $("#certAuditList");
  if (!list) return;
  const items = state.certAuditLogs;
  if (!items.length) {
    list.innerHTML =
      '<div class="logs-empty">No security events recorded yet.</div>';
    return;
  }

  list.innerHTML = [...items]
    .reverse()
    .map((e) => {
      const time = e.timestamp_utc || "";
      const ev = e.event || "EVENT";
      const st = (e.status || "INFO").toUpperCase();
      const desc = e.details || "";

      let chipClass = "valid";
      if (st.includes("FAIL") || st.includes("UNREACHABLE"))
        chipClass = "revoked";

      return `
            <div class="cert-log-item">
                <div class="cert-log-head">
                    <span class="cert-log-event">${escapeHtml(ev)}</span>
                    <span class="cert-log-chip ${chipClass}">${escapeHtml(st)}</span>
                    <span class="cert-log-time">${escapeHtml(time)}</span>
                </div>
                <div class="cert-log-desc">${escapeHtml(desc)}</div>
            </div>`;
    })
    .join("");
}

// Wire Certificate Viewer Listeners
if ($("#viewCertificateBtn")) $("#viewCertificateBtn").onclick = openCertModal;
if ($("#closeCertModal")) $("#closeCertModal").onclick = closeCertModal;
if ($("#closeCertModalBtn")) $("#closeCertModalBtn").onclick = closeCertModal;
if ($("#tabBtnCertCard"))
  $("#tabBtnCertCard").onclick = () => switchCertTab("card");
if ($("#tabBtnAuditLog"))
  $("#tabBtnAuditLog").onclick = () => switchCertTab("audit");
if ($("#refreshAuditLogBtn"))
  $("#refreshAuditLogBtn").onclick = () => loadCertAuditLogs(state.machineId);

const certModalBackdrop = $("#certModalBackdrop");
if (certModalBackdrop) {
  certModalBackdrop.addEventListener("click", (e) => {
    if (e.target === certModalBackdrop) closeCertModal();
  });
}

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    closeMachineModal();
    closeCertModal();
  }
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    $("#machineSearch").focus();
  }
});

// Floating Connection & IP Control Bar Logic
async function checkConnectionStatus() {
  try {
    const res = await api("/api/connection/status");
    updateFloatingBar(res);
  } catch (e) {
    updateFloatingBar({
      connected: false,
      status: "Disconnected",
      error: e.message,
    });
  }
}

async function reconnectReceiver() {
  const ipInput = $("#floatReceiverIp");
  const portInput = $("#floatReceiverPort");
  const btn = $("#floatReconnectBtn");
  const ip = (ipInput ? ipInput.value : "").trim() || "127.0.0.1";
  const port = parseInt(portInput ? portInput.value : "5020", 10) || 5020;

  // Update the currently selected machine's endpoint in the backend
  const m = selected();
  if (m) {
    try {
      await api("/api/machines", "POST", {
        action: "update",
        id: m.id,
        name: m.name || m.display_name,
        host: ip,
        port,
      });
      // Refresh local machine list
      const list = await api("/api/machines");
      state.machines = Array.isArray(list) ? list : [];
      renderMachines($("#machineSearch") ? $("#machineSearch").value : "");
    } catch (_) {}
  }

  if (btn) {
    btn.disabled = true;
    btn.textContent = "Connecting…";
  }
  const pulseDot = $("#floatPulseDot");
  if (pulseDot) pulseDot.className = "conn-pulse-dot connecting";
  const statusText = $("#floatStatusText");
  if (statusText) statusText.textContent = "CONNECTING...";

  try {
    const machId = m ? m.id : "";
    const res = await api("/api/connection/reconnect", "POST", {
      ip,
      port: port.toString(),
      machine_id: machId,
    });
    updateFloatingBar(res);
    if (res.connected || res.status === "Connected" || res.success) {
      toast(`Secure mTLS connection verified to ${ip}:${port}`);
    } else {
      toast(
        `Connection to ${ip}:${port} failed: ${res.error || "Handshake failed"}`,
        true,
      );
    }
  } catch (e) {
    updateFloatingBar({
      connected: false,
      status: "Disconnected",
      error: e.message,
    });
    toast(`Connection error: ${e.message}`, true);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "Connect";
    }
  }
}

function updateFloatingBar(conn) {
  if (!conn) return;
  const isConnected =
    conn.connected === true ||
    conn.status === "Connected" ||
    conn.success === true;
  const isVerified =
    isConnected &&
    /^TLS/.test(conn.tls_protocol || "") &&
    Boolean(conn.peer_subject);
  const ipInput = $("#floatReceiverIp");
  const ip = conn.receiver_ip || (ipInput ? ipInput.value : "127.0.0.1");
  const port = conn.receiver_port || 5020;
  const error = conn.error || conn.last_error || "";
  const setText = (selector, text) => {
    const element = $(selector);
    if (element) element.textContent = text;
  };
  setText(
    "#statusTlsVersion",
    isVerified ? conn.tls_protocol : "Not negotiated",
  );
  setText("#statusTlsCipher", isVerified ? conn.tls_cipher : "Not negotiated");
  setText("#statusSocketMode", "When sending commands");
  setText(
    "#floatStatusText",
    isVerified
      ? "Connected"
      : isConnected
        ? "Connected (unsecured)"
        : error
          ? "Connection failed"
          : "Not connected",
  );
  setText("#floatSubtext", ip + ":" + port);
  const status = $("#floatStatusText");
  if (status)
    status.style.color = isVerified
      ? "var(--teal)"
      : isConnected
        ? "var(--amber, #d7a454)"
        : "var(--muted)";
  const pulse = $("#floatPulseDot");
  if (pulse)
    pulse.className =
      "conn-pulse-dot " +
      (isVerified ? "connected" : isConnected ? "connecting" : "disconnected");
  const badge = $("#floatSecBadge");
  if (badge) {
    badge.textContent = isVerified
      ? "Verified"
      : isConnected
        ? "Not encrypted"
        : "Not verified";
    badge.className =
      "sec-badge " +
      (isVerified ? "verified" : error ? "failed" : "unverified");
    badge.title = isVerified
      ? conn.peer_subject +
        " · " +
        conn.tls_cipher +
        " · Last successful handshake; sockets are opened on demand."
      : error || "No verified TLS handshake for this receiver";
  }
  const lanIp =
    (conn.all_ips && conn.all_ips.find((address) => address !== "127.0.0.1")) ||
    conn.local_ip;
  if (lanIp) setText("#floatLocalIpBadge", lanIp);
  setText("#statusTcp", isConnected ? "Connected" : "Not connected");
  const tcp = $("#statusTcp");
  if (tcp) tcp.className = isVerified ? "active-value" : "muted-value";
  setText("#statusPeerCert", isVerified ? conn.peer_subject : "Not verified");
  setText("#statusEndpointDisplay", ip + ":" + port);
}

const floatReconnectBtn = $("#floatReconnectBtn");
if (floatReconnectBtn)
  floatReconnectBtn.addEventListener("click", reconnectReceiver);

const floatReceiverIp = $("#floatReceiverIp");
if (floatReceiverIp) {
  floatReceiverIp.addEventListener("change", () => {
    // Just update local display; actual reconnect on button click
    const ip = floatReceiverIp.value.trim() || "127.0.0.1";
    const port = parseInt($("#floatReceiverPort").value, 10) || 5020;
    if ($("#statusEndpointDisplay"))
      $("#statusEndpointDisplay").textContent = `${ip}:${port}`;
  });
}

const floatReceiverPort = $("#floatReceiverPort");
if (floatReceiverPort) {
  floatReceiverPort.addEventListener("change", () => {
    const ip = ($("#floatReceiverIp").value || "").trim() || "127.0.0.1";
    const port = parseInt(floatReceiverPort.value, 10) || 5020;
    if ($("#statusEndpointDisplay"))
      $("#statusEndpointDisplay").textContent = `${ip}:${port}`;
  });
}

// Bootstrap
window.addEventListener("DOMContentLoaded", () => {
  loadMachines();
  checkConnectionStatus();
  setInterval(checkConnectionStatus, 4000);
});

const securityToggle = $("#toggleSecurity");
if (securityToggle)
  securityToggle.onclick = () =>
    $(".security-panel").classList.add("security-open");
const securityClose = $("#closeSecurity");
if (securityClose)
  securityClose.onclick = () =>
    $(".security-panel").classList.remove("security-open");

const machinesToggle = $("#toggleMachines");
if (machinesToggle)
  machinesToggle.onclick = () =>
    $(".machines-panel").classList.add("machines-open");
const machinesClose = $("#closeMachines");
if (machinesClose)
  machinesClose.onclick = () =>
    $(".machines-panel").classList.remove("machines-open");
