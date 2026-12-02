"use strict";

const $ = id => document.getElementById(id);
let user = null;
let items = [];
let currentRequest = null;
let reviewed = null;
let eventTimer = null;

function status(message, error = false) {
  $("status").textContent = message;
  $("status").classList.toggle("error", error);
}

function show(id, value) {
  $(id).hidden = false;
  $(id).textContent = typeof value === "string" ? value : JSON.stringify(value, null, 2);
}

function jsonPost(value) {
  return {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify(value)
  };
}

async function api(path, options = {}) {
  const response = await fetch(path, options);
  if (response.ok) return response;

  const type = response.headers.get("content-type") || "";
  let message = response.statusText;
  if (type.includes("application/json")) {
    const result = await response.json();
    message = result.error || message;
  } else {
    const page = new DOMParser().parseFromString(await response.text(), "text/html");
    message = page.querySelector("p")?.textContent || message;
  }
  if (response.status === 401 && user) setUser(null);
  throw new Error(`${response.status} — ${message}`);
}

function action(id, event, fn) {
  $(id).addEventListener(event, async e => {
    e.preventDefault();
    const button = e.submitter || (e.currentTarget.tagName === "BUTTON" && e.currentTarget);
    if (button) button.disabled = true;
    try {
      await fn();
    } catch (error) {
      status(error.message, true);
    } finally {
      if (button) button.disabled = false;
    }
  });
}

function clearReview() {
  reviewed = null;
  $("approve").hidden = true;
  $("accept").hidden = true;
  $("previewResult").hidden = true;
  $("approvalOutput").value = "";
}

function clearRequest() {
  currentRequest = null;
  $("outgoing").value = "";
  $("approvals").value = "";
}

function setUser(next) {
  clearInterval(eventTimer);
  user = next;
  items = [];
  clearRequest();
  clearReview();
  $("requestError").hidden = true;
  $("requestError").textContent = "";
  $("incoming").removeAttribute("aria-invalid");

  for (const id of ["incoming", "receiver", "password"]) $(id).value = "";
  $("uploadForm").reset();
  $("items").replaceChildren();
  $("itemDetails").textContent = "";
  $("events").textContent = "";
  for (const id of ["itemResult", "verifyResult", "previewResult"]) {
    $(id).textContent = "";
    $(id).hidden = true;
  }

  const role = user?.role;
  const evidenceUser = Boolean(user && role !== "admin");
  $("loginPanel").hidden = Boolean(user);
  $("workspace").hidden = !user;
  $("logout").hidden = !user;
  $("identity").textContent = user ? `${user.username} · ${role}` : "";
  $("uploadPanel").hidden = role !== "investigator";
  $("itemsPanel").hidden = !evidenceUser;
  $("requestPanel").hidden = !evidenceUser;
  $("approvePanel").hidden = !evidenceUser;
  $("repair").hidden = role !== "supervisor";
  $("verifyPanel").hidden = role !== "supervisor";
  $("eventsPanel").hidden = !["supervisor", "admin"].includes(role);
}

function selected() {
  const item = items.find(x => x.evidence_id === $("items").value);
  if (!item) throw new Error("Select an evidence item first.");
  return item;
}

function selectionChanged() {
  clearRequest();
  $("itemResult").hidden = true;
  const item = items.find(x => x.evidence_id === $("items").value);
  $("itemDetails").textContent = item
    ? `ID ${item.evidence_id} · Custodian ${item.custodian} · Key sequence ${item.key_seq}`
    : "No evidence items available.";
  $("requestPanel").hidden = !item || item.custodian !== user?.username;
}

async function loadItems() {
  if (!user || user.role === "admin") return;

  const previous = items.find(item => item.evidence_id === $("items").value);
  items = await (await api("/dashboard/items")).json();

  $("items").replaceChildren(...items.map(item =>
    new Option(`${item.case_id} — ${item.original_name}`, item.evidence_id)
  ));

  const refreshed = previous &&
    items.find(item => item.evidence_id === previous.evidence_id);

  if (refreshed) $("items").value = refreshed.evidence_id;

  // Keep the ticket and approvals while the same custody record is selected.
  if (refreshed &&
      refreshed.key_seq === previous.key_seq &&
      refreshed.custodian === previous.custodian) {
    return;
  }

  selectionChanged();
}

async function loadEvents() {
  const rows = await (await api("/dashboard/events")).json();
  if (!user || $("eventsPanel").hidden) return;
  $("events").textContent = rows.map(row => {
    const time = new Date(row.ts * 1000).toLocaleTimeString();
    return `${time}  ${row.severity}  ${row.kind}  ${row.username || ""}\n${row.message}`;
  }).join("\n\n") || "No events recorded.";
}

async function enter(account) {
  setUser(account);
  await loadItems();
  if (!$("eventsPanel").hidden) {
    await loadEvents();
    eventTimer = setInterval(() => {
      if (!document.hidden) loadEvents().catch(error => status(error.message, true));
    }, 10000);
  }
}

action("loginForm", "submit", async () => {
  const response = await api("/login", jsonPost({
    username: $("username").value.trim(),
    password: $("password").value
  }));
  await enter(await response.json());
  status("Signed in.");
});

action("logout", "click", async () => {
  await api("/logout", jsonPost({}));
  setUser(null);
  status("Signed out.");
});

action("uploadForm", "submit", async () => {
  const response = await api("/evidence", {
    method: "POST",
    headers: {"X-Evidence-Request": "1"},
    body: new FormData($("uploadForm"))
  });
  const result = await response.json();
  $("uploadForm").reset();
  await loadItems();
  $("items").value = result.evidence_id;
  selectionChanged();
  status("Evidence uploaded.");
});

action("refresh", "click", loadItems);
$("items").addEventListener("change", selectionChanged);

action("timeline", "click", async () => {
  const item = selected();
  const rows = await (await api(`/evidence/${item.evidence_id}/timeline`)).json();
  show("itemResult", rows.map(row =>
    `${new Date(row.ts).toLocaleString()}  ${row.action}  ${row.actor}`
  ).join("\n") || "No entries.");
});

action("repair", "click", async () => {
  const item = selected();
  const response = await api(`/evidence/${item.evidence_id}/verify`, jsonPost({repair: true}));
  show("itemResult", await response.json());
});

async function startRequest(kind) {
  const item = selected();
  const data = {action: kind};
  if (kind === "handover") {
    data.to = $("receiver").value.trim();
    if (!data.to) throw new Error("Enter the new custodian’s username.");
  }
  const response = await api(`/evidence/${item.evidence_id}/requests`, jsonPost(data));
  const result = await response.json();
  currentRequest = {evidence_id: item.evidence_id, ticket: result.ticket};
  $("outgoing").value = JSON.stringify(currentRequest);
  $("approvals").value = "";
  status("Request ready. Approvals expire in five minutes.");
}

action("startDownload", "click", () => startRequest("download"));
action("startHandover", "click", () => startRequest("handover"));
$("incoming").addEventListener("input", () => {
  clearReview();
  $("requestError").hidden = true;
  $("requestError").textContent = "";
  $("incoming").removeAttribute("aria-invalid");
});

action("preview", "click", async () => {
  clearReview();

  const input = $("incoming");
  const error = $("requestError");

  function showRequestError(message) {
    error.hidden = false;
    error.textContent = message;
    input.setAttribute("aria-invalid", "true");
    input.focus();
  }

  const text = input.value.trim();
  if (!text) {
    showRequestError("Paste a request from the custodian first.");
    return;
  }

  let packet;
  try {
    packet = JSON.parse(text);
  } catch {
    showRequestError("Copy the entire “Request to share” text and paste it here.");
    return;
  }

  if (typeof packet?.evidence_id !== "string" || typeof packet?.ticket !== "string") {
    showRequestError("Paste the custodian’s request here. Approval tokens go in “Returned approvals”.");
    return;
  }

  try {
    const response = await api("/dashboard/request-preview", jsonPost(packet));
    const result = await response.json();

    error.hidden = true;
    error.textContent = "";
    input.removeAttribute("aria-invalid");
    reviewed = packet;

    show("previewResult", [
      `${result.action.toUpperCase()} · ${result.case_id} · ${result.filename}`,
      `Evidence ID: ${result.evidence_id}`,
      `Requested by: ${result.requested_by}`,
      ...(result.receiver ? [`Transfer to: ${result.receiver}`] : [])
    ].join("\n"));

    $("approve").hidden = !result.can_approve;
    $("accept").hidden = !result.can_accept;
  } catch (err) {
    if (user) showRequestError(err.message);
    else status("Your session expired. Sign in again.", true);
  }
});

async function approve(as) {
  if (!reviewed) throw new Error("Review the request first.");
  const response = await api(`/evidence/${reviewed.evidence_id}/approve`, jsonPost({
    ticket: reviewed.ticket, as
  }));
  $("approvalOutput").value = (await response.json()).approval;
  status("Copy the approval back to the custodian.");
}

action("approve", "click", () => approve("official"));
action("accept", "click", () => approve("receiver"));

action("complete", "click", async () => {
  if (!currentRequest) throw new Error("Start a request first.");
  const item = selected();
  const approvals = $("approvals").value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  const response = await api(`/evidence/${currentRequest.evidence_id}/complete`, jsonPost({
    ticket: currentRequest.ticket, approvals
  }));

  if (response.headers.get("content-disposition")?.includes("attachment")) {
    const url = URL.createObjectURL(await response.blob());
    const link = document.createElement("a");
    link.href = url;
    link.download = item.original_name;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
    clearRequest();
    status("Download approved.");
  } else {
    const result = await response.json();
    await loadItems();
    status(`Custody transferred to ${result.custodian}.`);
  }
});

action("verifyAll", "click", async () => {
  const result = await (await api("/dashboard/verify", jsonPost({}))).json();
  show("verifyResult", result);
  status(result.ok ? "Verification passed." : "Verification found a problem.", !result.ok);
});

(async () => {
  try {
    const response = await fetch("/me");
    if (response.ok) await enter(await response.json());
    else if (response.status === 401) setUser(null);
    else throw new Error(`Could not load session (${response.status}).`);
  } catch (error) {
    status(error.message, true);
  }
})();