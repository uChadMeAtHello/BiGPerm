/* Additive panel controller; intentionally does not touch the map renderer. */
(() => {
  "use strict";
  const byId = id => document.getElementById(id);
  const panel = byId("loadedIpsPanel"), toggle = byId("loadedIpsToggle"), table = byId("loadedIpsRows");
  const search = byId("loadedIpsSearch"), filter = byId("loadedIpsFilter");
  const prev = byId("loadedIpsPrev"), next = byId("loadedIpsNext"), summary = byId("loadedIpsSummary");
  const labels = {named:"Matched · named DAO", unknown_dao:"Matched · DAO unknown", no_match:"Not found in Xpanse" /* BiGPerm 8.5.6 verified Xpanse miss status */,
    partial:"Partial coverage", incomplete:"Lookup incomplete", unchecked:"Not checked"};
  const pageSize = 50, number = new Intl.NumberFormat();
  let offset = 0, revision = null, controller, timer, token, lastBody;
  const add = (parent, name, value) => {
    const el = document.createElement(name);
    el.textContent = value;
    parent.append(el);
    return el;
  };
  // BiGPerm 8.7.2 Shodan per-IP results.
  const exposure = document.createElement("section");
  exposure.className = "loaded-ips-shodan";
  exposure.setAttribute("aria-label", "Internet Exposure (Shodan)");
  exposure.hidden = true;
  const bp885Import = document.getElementById("inventory");
  const bp885ImportOpen = () => bp885Import.classList.contains("show");
  const bp885EitherOpen = () => bp885ImportOpen() || !panel.hidden;
  let bp885RowRequest;
  document.getElementById("bp885ShodanSession").append(exposure);
  const bp885RowStatus = document.createElement("p");
  bp885RowStatus.className = "loaded-ips-note bp885-row-status";
  bp885RowStatus.setAttribute("role", "status");
  summary.after(bp885RowStatus);
  add(exposure,"h3","Internet Exposure (Shodan)");
  const keyEntry = add(exposure,"div","");
  keyEntry.className = "loaded-ips-shodan-key";
  keyEntry.hidden = true;
  const keyLabel = add(keyEntry,"label","Shodan API key · session only");
  const keyInput = add(keyEntry,"input","");
  keyLabel.htmlFor = keyInput.id = "loadedIpsShodanKey";
  keyInput.setAttribute("aria-describedby", "loadedIpsShodanHelp");
  keyInput.type = "password";
  // Do not inherit the unrelated main-form text input positioning and sizing.
  keyInput.className = "loaded-ips-shodan-key-input";
  keyInput.autocomplete = "new-password";
  keyInput.spellcheck = false;
  keyInput.maxLength = 256;
  const actions = add(exposure,"div","");
  actions.className = "loaded-ips-shodan-actions";
  actions.hidden = true;
  const exposureToggle = add(actions,"button","Use key for this session");
  exposureToggle.className = "loaded-ips-shodan-primary";
  exposureToggle.type = "button";
  exposureToggle.disabled = true;
  const exposureNote = add(exposure,"p","");
  exposureNote.id = "loadedIpsShodanHelp";
  exposureNote.className = "loaded-ips-note loaded-ips-shodan-note";
  const direct = add(exposure,"div","");
  direct.className = "loaded-ips-shodan-key";
  direct.hidden = true;
  const hostLabel = add(direct,"label","Public IPv4 address");
  const hostInput = add(direct,"input","");
  hostLabel.htmlFor = hostInput.id = "loadedIpsShodanHost";
  hostInput.className = "loaded-ips-shodan-key-input";
  hostInput.autocomplete = "off";
  hostInput.spellcheck = false;
  hostInput.maxLength = 18;
  hostInput.placeholder = "Enter one IP address";
  const hostButton = add(direct,"button","Look up in Shodan");
  hostButton.type = "button";
  add(direct,"small","Lookup sends this address to Shodan. Use only addresses you are authorized to share.");
  const exposureResult = add(exposure,"div","");
  exposureResult.className = "loaded-ips-shodan-result";
  exposureResult.setAttribute("role","status");
  exposureResult.setAttribute("aria-live","polite");
  // Tab storage holds a random handle, never the API key. The local server
  // keeps the key in memory only and expires it independently of the page.
  const handleStore = "bigperm.shodan.session.v1";
  const isHandle = value => typeof value === "string" && /^[A-Za-z0-9_-]{43}$/.test(value);
  let handle, exposureRequest, credentialBusy = false, exposureOn = false, verifiedHandle;
  const directLocal = () => window.location.protocol === "http:" &&
    ["127.0.0.1","localhost"].includes(window.location.hostname);
  if (directLocal()) {
    try { const saved = sessionStorage.getItem(handleStore); if (isHandle(saved)) handle = saved; }
    catch (_) { /* Storage blocked: key works until this page is refreshed. */ }
  }
  const localSessionExpired = "Shodan session expired. Enter your Shodan API key again.";
  const exposureLabels = new Map([
    ["observed","Shodan service observations"],
    ["record_no_service_details","Shodan has a host record without service details."],
    ["no_record","No record returned by Shodan. This does not establish absence of exposure."],
    ["rate_limited","Shodan limited this request. No retry was sent."],
    ["credential_unavailable","Enter a Shodan API key without spaces."],
    ["access_denied","Shodan denied the request. Check the Shodan key and API plan."],
    ["lookup_failed","Shodan lookup did not complete."],
    ["local_only","Open BiGPerm directly on its local loopback address to use Shodan."],
    ["disabled","Shodan is disabled."], ["invalid_ip","Enter one public IPv4 address, not a range or hostname."],
    ["out_of_scope","This selection is not an exact public IPv4 row in the current inventory."],
    ["inventory_changed","Inventory changed; choose a host from the refreshed list."],
    ["busy","Another lookup is active or was just sent. No retry was sent."],
    ["session_expired",localSessionExpired],
    ["session_limit","Too many Shodan sessions. Disconnect an open session and try again."],
    ["batch_limit","This inventory exceeds the 1,024-host batch limit. No lookups were sent."]
  ]);
  function saveHandle(value) {
    handle = value;
    try {
      if (value) sessionStorage.setItem(handleStore,value);
      else sessionStorage.removeItem(handleStore);
    } catch (_) { return false; }
    return true;
  }
  async function shodanPost(body, signal, keepalive = false) {
    const response = await fetch("/api/inventory/loaded/shodan", {
      method:"POST", cache:"no-store", mode:"same-origin", redirect:"error", signal, keepalive,
      headers:{"Content-Type":"application/json", "X-BiGPerm-Local-Token":token},
      body:JSON.stringify(body)
    });
    return {response, data:await response.json()};
  }
  function clearExposure(keepRowResults = false) {
    if (!keepRowResults) clearShodanRows();
    cancelBatch(true);
    if (exposureRequest) exposureRequest.abort();
    exposureRequest = undefined;
    exposureResult.replaceChildren();
    syncBatch();
  }
  function setExposure(value) {
    const visibilityChanged = exposureOn !== value;
    exposureOn = value;
    if (visibilityChanged) {
      for (const slots of rowSlots.values()) {
        for (const slot of slots) if (slot.detail) slot.detail.hidden = !value;
      }
    }
    actions.hidden = exposureToggle.disabled;
    exposureToggle.setAttribute("aria-busy", String(credentialBusy));
    exposureToggle.textContent = handle ? "Disconnect / clear Shodan key" : "Use key for this session";
    keyEntry.hidden = value || exposureToggle.disabled || credentialBusy;
    direct.hidden = !value;
    exposureNote.textContent = !directLocal()
      ? "Open BiGPerm directly at its local loopback address to use Shodan."
      : exposureToggle.disabled
        ? "Disabled by server configuration. No Shodan queries are sent."
        : value
          ? "Look up one address or review a batch of loaded hosts. Observations are historical."
          : credentialBusy ? "Checking the local Shodan session…"
            : "Enter your Shodan API key once. It stays in BiGPerm memory across page refreshes; no address is sent until you request a lookup.";
    for (const button of table.querySelectorAll(".loaded-ips-shodan-action")) button.hidden = !value;
    syncBatch();
    maybeRevealShodanRow();
  }
  function expireShodan() {
    saveHandle(undefined);
    verifiedHandle = undefined;
    keyInput.value = "";
    clearExposure();
    setExposure(false);
    exposureResult.textContent = localSessionExpired;
  }
  function clearPanelOnly(keepRowResults = false) {
    // An ordinary panel close cancels requests but may retain completed rows
    // in this page. Reopening checks the local credential session again.
    clearExposure(keepRowResults);
    if (keepRowResults) verifiedHandle = undefined;
    pendingShodanRow = undefined;
    beginShodanRows(false);
    keyInput.value = "";
    hostInput.value = "";
  }
  function currentError(data) {
    if (data.error === "invalid_local_token") {
      token = undefined;
      expireShodan();
      return true;
    }
    if (data.status === "session_expired") { expireShodan(); return true; }
    if (data.status === "disabled") {
      clearExposure();
      exposureToggle.disabled = true;
      setExposure(false);
      return true;
    }
    return false;
  }
  async function credentialPost(body, keepalive = false) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 5000);
    try { return await shodanPost(body,controller.signal,keepalive); }
    finally { clearTimeout(timeout); }
  }
  async function restoreShodan() {
    if (!handle || verifiedHandle === handle || !token || credentialBusy || exposureToggle.disabled) return;
    const pending = handle;
    credentialBusy = true;
    setExposure(false);
    try {
      const {response,data} = await credentialPost({action:"status",handle:pending});
      if (handle !== pending || currentError(data)) return;
      if (response.ok && data.status === "connected") verifiedHandle = pending;
      else throw new Error("Local session check failed");
    } catch (_) {
      exposureResult.textContent = "Could not check the local Shodan session. Close and reopen Import & enrich topology to check again.";
    } finally {
      credentialBusy = false;
      setExposure(!exposureToggle.disabled && !!handle && verifiedHandle === handle);
    }
  }
  exposureToggle.addEventListener("click", async () => {
    if (exposureToggle.disabled || credentialBusy || !directLocal() || !token) return;
    clearExposure();
    if (handle) {
      const old = handle;
      saveHandle(undefined);
      verifiedHandle = undefined;
      keyInput.value = "";
      credentialBusy = true;
      setExposure(false);
      try {
        const {response} = await credentialPost({action:"disconnect",handle:old},true);
        if (!response.ok) throw new Error("Could not clear server session");
      } catch (_) {
        exposureResult.textContent = "Local handle cleared. Could not confirm server revocation; restart BiGPerm to clear server memory now.";
      } finally { credentialBusy = false; setExposure(false); keyInput.focus(); }
      return;
    }
    const value = keyInput.value;
    keyInput.value = "";
    // Local syntax check, not a provider request or a test of membership.
    if (!value || value.length > 256 || /[^\x21-\x7e]/.test(value)) {
      exposureResult.textContent = "Enter a Shodan API key without spaces.";
      keyInput.focus();
      return;
    }
    credentialBusy = true;
    setExposure(false);
    try {
      const {response,data} = await credentialPost({action:"connect",session_key:value});
      if (currentError(data)) return;
      if (response.ok && data.status === "connected" && isHandle(data.handle)) {
        const saved = saveHandle(data.handle);
        verifiedHandle = data.handle;
        if (!saved) exposureResult.textContent = "Browser session storage is unavailable. The key works until this page is refreshed.";
      } else exposureResult.textContent = exposureLabels.get(data.status) || "Could not start a local Shodan session.";
    } catch (_) {
      exposureResult.textContent = "Could not start a local Shodan session.";
    } finally {
      credentialBusy = false;
      setExposure(!exposureToggle.disabled && !!handle && verifiedHandle === handle);
    }
  });
  keyInput.addEventListener("keydown", event => {
    if (event.key === "Enter") { event.preventDefault(); exposureToggle.click(); }
  });
  hostInput.addEventListener("keydown", event => {
    if (event.key === "Enter") { event.preventDefault(); hostButton.click(); }
  });
  hostButton.addEventListener("click", () => {
    const ip = hostInput.value.trim().replace(/\/32$/, "");
    if (!/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(ip) || ip.split(".").some(n => Number(n) > 255)) {
      exposureResult.textContent = exposureLabels.get("invalid_ip");
      return;
    }
    void runExposure(ip,null,hostButton);
  });
  window.addEventListener("pagehide", () => clearPanelOnly());
  function renderExposure(target, ip, data, ok) {
    target.replaceChildren();
    add(target,"p",`${ip} · ${exposureLabels.get(data.status) || "Shodan lookup did not complete."}`);
    if (ok) renderShodanDetails(target, data, true);
  }
  function renderShodanDetails(target, data, nested) {
    if (data.checked_at) add(target,"p",`Checked (UTC): ${data.checked_at}`);
    if (Array.isArray(data.services) && data.services.length) {
      // The per-IP row is already a disclosure. Keep only the direct lookup's
      // service list behind a second disclosure.
      const details = nested ? add(target,"details","") : target;
      if (nested) add(details,"summary",`Service details (${data.services.length} shown)`);
      const list = add(details,"ul","");
      for (const service of data.services) {
        add(list,"li",`${service.port}/${service.transport}${service.product ? " · " + service.product : ""} · Observed (UTC): ${service.observed_at || "not reported"}`);
      }
      if (data.service_count > data.services.length) add(target,"p",`Showing ${data.services.length} of ${data.service_count} port/transport observations.`);
    }
    if (data.ignored_service_rows) add(target,"p",`${data.ignored_service_rows} unusable service rows omitted.`);
  }
  // Results belong to a canonical exact IPv4 and the current inventory
  // revision. The existing revision/credential lifecycle clears this cache;
  // there is no result persistence, extra API call, or range expansion.
  const rowResults = new Map(), rowSlots = new Map();
  const maxRowResults = 1024;
  let previouslyOpen = new Set();
  const rowLabels = new Map([
    ["observed", "Observations found"],
    ["record_no_service_details", "Host record · no service details"],
    ["no_record", "No Shodan record"],
    ["access_denied", "Access denied"],
    ["rate_limited", "Rate limited"],
    ["busy", "Not checked · provider request not sent"],
    ["lookup_failed", "Lookup failed"]
  ]);
  function beginShodanRows(rememberOpen = true) {
    previouslyOpen = new Set();
    if (rememberOpen) {
      for (const [ip, slots] of rowSlots) {
        if (slots.some(slot => slot.disclosure && slot.disclosure.open)) previouslyOpen.add(ip);
      }
    }
    rowSlots.clear();
  }
  function bindShodanRow(row, ip) {
    const slot = {row};
    if (!rowSlots.has(ip)) rowSlots.set(ip, []);
    rowSlots.get(ip).push(slot);
  }
  function paintVisibleShodanRows() {
    // Refresh builds the inventory cells first; only then can we span them.
    for (const [ip, slots] of rowSlots) {
      const result = rowResults.get(ip);
      if (!result) continue;
      for (const slot of slots) paintShodanRow(slot, ip, result, previouslyOpen.has(ip));
    }
  }
  function clearShodanRows() {
    shodanSnapshot = pendingShodanRow = undefined;
    rowResults.clear();
    bp882Notify();
    previouslyOpen.clear();
    for (const slots of rowSlots.values()) {
      for (const slot of slots) {
        if (slot.detail) slot.detail.remove();
        slot.detail = slot.disclosure = undefined;
      }
    }
  }
  function paintShodanRow(slot, ip, result, reopen = false) {
    const {data, ok, note} = result;
    if (!slot.detail) {
      // Place the disclosure directly below its parent and span all existing
      // columns so timestamps and service notes have room on a narrow panel.
      const detail = document.createElement("tr");
      detail.className = "loaded-ips-shodan-row";
      const cell = add(detail,"td","");
      cell.colSpan = slot.row.cells.length;
      slot.disclosure = add(cell,"details","");
      slot.detail = detail;
      slot.row.after(detail);
    }
    slot.detail.hidden = !exposureOn;
    const disclosure = slot.disclosure;
    const open = reopen || disclosure.open;
    disclosure.replaceChildren();
    const label = rowLabels.get(data.status) || "Lookup failed";
    const heading = add(disclosure,"summary",`Shodan · ${label}`);
    // Include the exact host in the accessible label without repeating it visually.
    heading.setAttribute("aria-label", `Shodan for ${ip}: ${label}`);
    const message = note || exposureLabels.get(data.status);
    if (message && (data.status !== "observed" || note)) add(disclosure,"p",message);
    if (ok) renderShodanDetails(disclosure, data, false);
    disclosure.open = open;
  }
  function rememberShodanRow(ip, checkedRevision, data, ok, note) {
    if (!exposureOn || !handle || revision !== checkedRevision || !bp885EitherOpen()) return;
    // A rejected inventory scope must never attach findings to a stale row.
    if (data.status === "inventory_changed") { clearShodanRows(); return; }
    if (data.status === "out_of_scope") return;
    const saved = {data, ok, note};
    rowResults.delete(ip);
    if (rowResults.size >= maxRowResults) {
      const oldest = rowResults.keys().next().value;
      rowResults.delete(oldest);
      for (const slot of rowSlots.get(oldest) || []) {
        if (slot.detail) slot.detail.remove();
        slot.detail = slot.disclosure = undefined;
      }
    }
    shodanSnapshot = undefined;
    rowResults.set(ip,saved);
    bp882Notify();
    for (const slot of rowSlots.get(ip) || []) paintShodanRow(slot,ip,saved);
  }

  // The preview uses the token-protected local route; it never queries Shodan.
  // Each confirmed host then goes through the existing single-host server guard.
  const batchButton = add(actions,"button","Check all loaded IPs in Shodan…");
  batchButton.type = "button";
  batchButton.hidden = true;
  const batchPanel = add(exposure,"div","");
  batchPanel.className = "loaded-ips-shodan-batch";
  batchPanel.hidden = true;
  const batchStatus = add(batchPanel,"p","");
  batchStatus.setAttribute("role","status");
  const batchActions = add(batchPanel,"div","");
  batchActions.className = "loaded-ips-shodan-actions";
  const batchStart = add(batchActions,"button","Start Shodan checks");
  const batchCancel = add(batchActions,"button","Cancel batch");
  batchStart.type = batchCancel.type = "button";
  const batchPreview = add(batchPanel,"div","");
  batchPreview.className = "loaded-ips-shodan-preview";
  const batchContinuable = new Set(["observed","record_no_service_details","no_record","lookup_failed"]);
  let batch;

  function syncBatch() {
    hostButton.disabled = !!batch || !!exposureRequest || credentialBusy;
    batchButton.hidden = !exposureOn;
    batchButton.disabled = !!batch || !!exposureRequest || exposureToggle.disabled;
    batchStart.hidden = !batch || batch.phase !== "ready";
    batchCancel.hidden = !batch;
  }
  function cancelBatch(clear) {
    const state = batch;
    batch = undefined; // Invalidate before abort so even a late response is ignored.
    if (state) state.controller.abort();
    if (clear) {
      batchPanel.hidden = true;
      batchStatus.textContent = "";
      batchPreview.replaceChildren();
    } else if (state) {
      if (state.phase !== "running") batchPreview.replaceChildren();
      batchStatus.textContent = state.phase === "running"
        ? `Cancelled. ${state.completed} of ${state.hosts.length} results received. No more requests will be sent. An in-flight request may already have reached Shodan.`
        : "Batch cancelled. No lookups were started.";
    }
    syncBatch();
  }
  const currentBatch = state => batch === state && exposureOn && !!handle && bp885ImportOpen() && revision === state.revision;
  async function batchPost(state, body) {
    if (!currentBatch(state) || !directLocal()) throw new Error("Shodan session ended");
    const request = new AbortController();
    const abort = () => request.abort();
    state.controller.signal.addEventListener("abort",abort,{once:true});
    const timer = setTimeout(abort,15000);
    try {
      const {response,data} = await shodanPost({...body,handle,revision:state.revision},request.signal);
      if (request.signal.aborted) throw new Error("Request did not complete");
      if (currentBatch(state) && currentError(data)) return {ok:false,data};
      return {ok:response.ok,data};
    } finally {
      clearTimeout(timer);
      state.controller.signal.removeEventListener("abort",abort);
    }
  }
  function batchLabel(status) {
    return status === "invalid_local_token"
      ? localSessionExpired
      : (exposureLabels.get(status) || "Shodan lookup did not complete.");
  }
  function finishBatch(state, text) {
    if (!currentBatch(state)) return;
    batch = undefined;
    batchStatus.textContent = text;
    syncBatch();
  }
  batchButton.addEventListener("click",async () => {
    if (!exposureOn || !handle || !directLocal() || !bp885ImportOpen() || !token || exposureRequest || batch || !Number.isSafeInteger(revision)) return;
    const state = {revision, controller:new AbortController(), phase:"preview", completed:0};
    batch = state;
    batchPanel.hidden = false;
    exposureResult.replaceChildren();
    batchPreview.replaceChildren();
    batchStatus.textContent = "Checking eligible loaded hosts locally…";
    syncBatch();
    try {
      const {ok,data} = await batchPost(state,{action:"preview"});
      if (!currentBatch(state)) return;
      if (!ok) return finishBatch(state,batchLabel(data.status));
      if (data.status !== "batch_plan" || data.revision !== state.revision || !Array.isArray(data.hosts) ||
          new Set(data.hosts).size !== data.hosts.length || data.hosts.length > 1024 ||
          !data.hosts.every(ip => typeof ip === "string" && /^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) ||
          !Number.isSafeInteger(data.skipped_rows) || data.skipped_rows < 0 ||
          !Number.isSafeInteger(data.duplicate_rows) || data.duplicate_rows < 0 ||
          !Number.isSafeInteger(data.min_interval_ms) || data.min_interval_ms < 3000 || data.min_interval_ms > 60000) {
        throw new Error("Invalid batch preview");
      }
      const skip = `${number.format(data.skipped_rows)} ineligible and ${number.format(data.duplicate_rows)} duplicate inventory rows skipped.`;
      if (!data.hosts.length) return finishBatch(state,`No eligible loaded hosts. ${skip} No requests were sent to Shodan.`);
      state.hosts = data.hosts;
      state.wait = data.min_interval_ms;
      state.phase = "ready";
      batchStatus.textContent = `${number.format(state.hosts.length)} unique public IPv4 hosts across all pages and filters. ${skip} Starting sends each listed address to Shodan. Start only if those disclosures are authorized.`;
      const details = add(batchPreview,"details","");
      details.open = true;
      add(details,"summary","Review addresses before sending");
      add(details,"p",state.hosts.join(", "));
      syncBatch();
    } catch (_) {
      finishBatch(state,"The local batch preview did not complete. No requests were sent to Shodan.");
    }
  });
  batchCancel.addEventListener("click",() => cancelBatch(false));

  function waitBetweenHosts(state) {
    // A cancellation wakes this wait immediately and never schedules another request.
    return new Promise(resolve => {
      const signal = state.controller.signal;
      const finish = () => { clearTimeout(timer); signal.removeEventListener("abort",finish); resolve(); };
      const timer = setTimeout(finish,state.wait);
      signal.addEventListener("abort",finish,{once:true});
    });
  }
  batchStart.addEventListener("click",async () => {
    const state = batch;
    if (!state || state.phase !== "ready" || !currentBatch(state) || !token) return;
    state.phase = "running";
    batchPreview.replaceChildren();
    syncBatch();
    batchStatus.textContent = "Starting confirmed Shodan checks…";
    // Allow for the existing server cooldown after a recent single-host click.
    await waitBetweenHosts(state);
    for (const ip of state.hosts) {
      if (!currentBatch(state)) return;
      batchStatus.textContent = `${state.completed} of ${state.hosts.length} results received. Looking up ${ip}…`;
      try {
        const {ok,data} = await batchPost(state,{action:"loaded",ip});
        if (!currentBatch(state)) return;
        if (ok && (data.ip !== ip || data.revision !== state.revision)) throw new Error("Stale result");
        state.completed++;
        rememberShodanRow(ip,state.revision,data,ok);
        if (!ok || !batchContinuable.has(data.status)) {
          return finishBatch(state,`Batch stopped after ${state.completed} of ${state.hosts.length} results: ${batchLabel(data.status)} No automatic retry.`);
        }
      } catch (_) {
        if (!currentBatch(state)) return;
        rememberShodanRow(ip,state.revision,{status:"lookup_failed"},false,
          "Lookup did not complete; the request may already have reached Shodan. No retry was sent.");
        return finishBatch(state,`Batch stopped after ${state.completed} of ${state.hosts.length} results. No automatic retry.`);
      }
      if (state.completed < state.hosts.length) {
        batchStatus.textContent = `${state.completed} of ${state.hosts.length} results received. Waiting before the next lookup…`;
        await waitBetweenHosts(state);
      }
    }
    finishBatch(state,`Batch complete. ${state.completed} of ${state.hosts.length} results received. Results are under their matching Loaded IPs rows.`);
  });

  async function runExposure(ip, pageRevision, button) {
    // A typed lookup belongs to the pop-out; a row lookup to Loaded IPs.
    const isRow = pageRevision !== null;
    const workspaceOpen = () => isRow ? !panel.hidden : bp885ImportOpen();
    const statusNode = isRow ? bp885RowStatus : exposureResult;
    if (!exposureOn || !handle || !directLocal() || !workspaceOpen() || !token || exposureRequest || batch || (pageRevision !== null && revision !== pageRevision)) return;
    const request = new AbortController();
    exposureRequest = request;
    if (isRow) bp885RowRequest = request;
    syncBatch();
    button.disabled = true;
    statusNode.textContent = `Looking up ${ip} in Shodan…`;
    const deadline = setTimeout(() => request.abort(),15000);
    try {
      const body = pageRevision === null ? {action:"direct",ip,handle}
        : {action:"loaded",ip,handle,revision:pageRevision};
      const {response,data} = await shodanPost(body,request.signal);
      if (exposureRequest !== request || !exposureOn || !workspaceOpen() ||
          (pageRevision !== null && revision !== pageRevision) || request.signal.aborted) return;
      if (currentError(data)) {
        if (isRow) statusNode.textContent = exposureToggle.disabled
          ? "Shodan is disabled." : localSessionExpired;
        return;
      }
      if (response.ok && (data.ip !== ip || data.revision !== pageRevision)) throw new Error("Stale result");
      if (pageRevision === null) renderExposure(exposureResult,ip,data,response.ok);
      else {
        rememberShodanRow(ip,pageRevision,data,response.ok);
        statusNode.textContent = data.status === "inventory_changed" || data.status === "out_of_scope"
          ? batchLabel(data.status) : "Shodan result is under the matching Loaded IPs row.";
      }
    } catch (_) {
      if (exposureRequest === request && workspaceOpen() && (pageRevision === null || revision === pageRevision)) {
        if (pageRevision !== null) rememberShodanRow(ip,pageRevision,{status:"lookup_failed"},false,
          "Lookup did not complete; the request may already have reached Shodan. No retry was sent.");
        statusNode.textContent = "Shodan lookup did not complete. No retry was sent.";
      }
    } finally {
      clearTimeout(deadline);
      if (exposureRequest === request) exposureRequest = undefined;
      if (bp885RowRequest === request) bp885RowRequest = undefined;
      button.disabled = false;
      syncBatch();
    }
  }

  // BiGPerm 8.8.0 map bridge: expose only positive, already-cached exact IPs.
  // No tokens, provider response payloads, query functions, or storage are shared.
  const emptyShodanSnapshot = Object.freeze([]);
  let shodanSnapshot;
  let pendingShodanRow;
  const hasShodanObservation = (ip, result) => result?.ok === true &&
    result.data.status === "observed" && result.data.ip === ip && result.data.revision === revision;

  function maybeRevealShodanRow() {
    const pending = pendingShodanRow;
    if (!pending?.ready || panel.hidden || !exposureOn) return;
    if (search.value !== pending.ip || filter.value !== "all") { pendingShodanRow = undefined; return; }
    const slot = rowSlots.get(pending.ip)?.[0];
    if (!slot?.disclosure || slot.detail.hidden) return;
    pendingShodanRow = undefined;
    slot.disclosure.open = true;
    slot.disclosure.querySelector("summary")?.focus({preventScroll:true});
    slot.disclosure.scrollIntoView({block:"nearest", inline:"nearest"});
  }

  // Map navigation is local and independent of Shodan availability. Only an
  // exact IPv4 (optionally /32), never a CIDR group, is a navigation target.
  function bp882PaintAddress(line, address, pageRevision) {
    const shown = typeof address === "string" ? address : "";
    const ip = shown.trim().replace(/\/32$/, "");
    if (!/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(ip) ||
        ip.split(".").some(part => Number(part) > 255)) {
      add(line,"span",shown);
      return;
    }
    const action = add(line,"button",shown);
    action.type = "button";
    action.className = "bp882-map-address";
    action.title = `Select ${ip} on the orbital map`;
    action.addEventListener("click", () => {
      if (!action.isConnected || panel.hidden || pageRevision !== revision) return;
      if (!window.bigpermMap882?.focusIp(ip)) return;
      // Ordinary navigation closes the overlapping panel. Do not cancel a
      // Shodan operation just because someone navigated to a device.
      if (!batch && !exposureRequest && !credentialBusy) {
        open(false);
        const title = document.getElementById("dtitle");
        if (title) { title.tabIndex = -1; title.focus({preventScroll:true}); }
      }
    });
  }

  function bp882Notify() {
    window.dispatchEvent(new Event("bigperm:shodan-cache-882"));
  }

  // Only the Loaded IPs panel can turn an existing saved result into a map count.
  // Recheck exact IP, status and revision even if this result was counted before.
  const bp886CachedCounts = new WeakMap();
  function bp886ObservedCounts(ip, result) {
    if (!hasShodanObservation(ip, result)) return null;
    if (bp886CachedCounts.has(result)) return bp886CachedCounts.get(result);
    const services = result.data.service_count;
    if (!Number.isSafeInteger(services) || services < 1) return null;
    const value = result.data.port_count;
    const ports = Number.isSafeInteger(value) && value > 0 && value <= services && value <= 65535
      ? value : null;
    const counts = Object.freeze({ports, services});
    bp886CachedCounts.set(result, counts);
    return counts;
  }

  function bp886MapCounts(ip) {
    if (!handle || exposureToggle.disabled || !directLocal()) return null;
    return bp886ObservedCounts(ip, rowResults.get(ip));
  }

  function bp886RenderCountSummary(target, ip, result) {
    const counts = bp886ObservedCounts(ip, result);
    if (!counts) return;
    const {ports, services} = counts;
    const portText = ports === null ? "Port count unavailable" :
      `${ports} distinct port ${ports === 1 ? "number" : "numbers"}`;
    add(target, "p", `${portText} · ${services} observed port/transport ${services === 1 ? "pair" : "pairs"}.`);
    add(target, "p", "Vulnerability counts and severity are not collected by this integration.");
  }

  function bp882RenderCached(target, ip) {
    target.replaceChildren();
    if (!handle || exposureToggle.disabled || !directLocal()) return false;
    const result = rowResults.get(ip);
    if (!result || (result.ok && (result.data.ip !== ip || result.data.revision !== revision))) return false;
    const {data, ok, note} = result;
    add(target,"p",rowLabels.get(data.status) || "Lookup failed");
    const message = note || (data.status !== "observed" ? exposureLabels.get(data.status) : "");
    if (message) add(target,"p",message);
    bp886RenderCountSummary(target, ip, result);
    if (ok) renderShodanDetails(target, data, false);
    if (data.status === "no_record") add(target,"p","No record does not establish absence of exposure.");
    if (hasShodanObservation(ip,result)) {
      const jump = add(target,"button","Open cached row in Loaded IPs");
      jump.type = "button";
      jump.className = "bp882-cached-row";
      // The existing bridge refreshes local inventory only; no new Shodan call.
      jump.addEventListener("click", () => {
        if (!jump.isConnected) return;
        if (batch || exposureRequest) {
          jump.textContent = "Lookup running · try again when complete";
          return;
        }
        window.bigpermShodanView88.reveal(ip);
      });
    }
    return true;
  }

  window.bigpermShodanView88 = Object.freeze({
    renderCached: bp882RenderCached,
    deviceCounts: bp886MapCounts,
    observations() {
      if (!handle || exposureToggle.disabled || !directLocal()) return emptyShodanSnapshot;
      if (shodanSnapshot === undefined) {
        shodanSnapshot = Object.freeze(Array.from(rowResults, ([ip, result]) =>
          hasShodanObservation(ip, result) ? ip : null).filter(ip => ip !== null));
      }
      return shodanSnapshot;
    },
    reveal(ip) {
      if (typeof ip !== "string" || !handle || exposureToggle.disabled || !directLocal() ||
          !hasShodanObservation(ip, rowResults.get(ip))) return false;
      // Reuse the existing local inventory refresh, including its revision and
      // session checks. Do not click the per-IP lookup control or call Shodan.
      clearTimeout(debounce);
      search.value = ip;
      filter.value = "all";
      offset = 0;
      lastBody = undefined;
      pendingShodanRow = {ip, ready:false};
      open(true);
      return true;
    },
    reset() {
      // A regenerated map has no shared inventory revision field. Discard its
      // old joins conservatively and ignore responses in flight on the old map.
      if (rowResults.size || batch || exposureRequest) clearExposure();
      bp885RowStatus.textContent = "";
      if (bp885ImportOpen() && panel.hidden) void refresh();
    }
  });

  queueMicrotask(() => {
    // The pop-out class is also changed by the Xpanse modal and its pull action.
    // Observe it directly so every opening initializes the same Shodan controller.
    let bp885WasOpen = false;
    function bp885SyncImport() {
      const shown = bp885ImportOpen();
      if (shown === bp885WasOpen) return;
      bp885WasOpen = shown;
      if (shown) {
        void refresh();  // Local inventory/availability only; no Shodan host request.
      } else {
        cancelBatch(true);
        if (exposureRequest && exposureRequest !== bp885RowRequest) {
          const pending = exposureRequest;
          exposureRequest = undefined;
          pending.abort();
          syncBatch();
        }
        keyInput.value = hostInput.value = "";
        exposureResult.replaceChildren();
      }
    }
    new MutationObserver(bp885SyncImport).observe(bp885Import, {attributes:true, attributeFilter:["class"]});
    bp885SyncImport();
  });

  async function refresh() {
    if (!bp885EitherOpen()) return;
    if (controller) controller.abort();
    const current = new AbortController();
    controller = current;
    let timedOut = false;
    const deadline = setTimeout(() => {timedOut = true; current.abort();}, 10000);
    try {
      if (!token) {
        const session = await fetch("/api/session", {signal:current.signal, cache:"no-store"});
        if (!session.ok) throw new Error("Session failed");
        token = (await session.json()).local_request_token;
        if (typeof token !== "string" || !token) throw new Error("Session token missing");
      }
      const params = new URLSearchParams({offset:String(offset), limit:String(pageSize), q:search.value, status:filter.value});
      const response = await fetch(`/api/inventory/loaded?${params}`, {
        signal:current.signal, cache:"no-store", headers:{"X-BiGPerm-Local-Token":token}
      });
      if (response.status === 403) token = undefined;
      if (!response.ok) throw new Error("Lookup failed");
      const body = await response.json();
      if (current !== controller || !bp885EitherOpen()) return;
      exposure.hidden = false;
      exposureToggle.disabled = body.shodan_available !== true || !directLocal();
      if (exposureToggle.disabled || revision !== body.revision) clearExposure();
      setExposure(!exposureToggle.disabled && !!handle && verifiedHandle === handle);
      if (!exposureToggle.disabled) void restoreShodan();
      if ((revision !== null && revision !== body.revision && offset > 0) || (offset && offset >= body.matches)) {
        revision = body.revision; offset = 0; return void refresh();
      }
      revision = body.revision;
      const signature = JSON.stringify([offset,body]);
      if (signature === lastBody) return;
      lastBody = signature;
      const totals = body.totals || {};
      const stats = [["Matched", (totals.named||0)+(totals.unknown_dao||0)], ["Partial", totals.partial||0],
        ["No match", totals.no_match||0],["Not found (limited check)",totals.owned_range_miss||0],["Incomplete",totals.incomplete||0],["Not checked",totals.unchecked||0]];
      summary.textContent = body.demo ? "Demo is not live inventory." : `${number.format(body.total)} loaded · ` +
        stats.map(([name,n]) => `${number.format(n)} ${name}`).join(" · ") + (body.job === "running" ? " · Enriching…" : body.job === "failed" ?
          " · Last enrichment failed; check timestamps on any prior results." : "") +
        (body.catalog === "incomplete" ? " · Xpanse range catalog incomplete" : "");
      beginShodanRows();
      const fragment = document.createDocumentFragment();
      for (const item of body.items) {
        const row = add(fragment,"tr","");
        const ipCell = add(row,"td",item.address);
        const addressLine = add(ipCell,"span","");
        addressLine.className = "bp88-ip-line";
        ipCell.replaceChildren(addressLine);
        bp882PaintAddress(addressLine,item.address,body.revision);
        if (directLocal() && body.shodan_available === true && typeof item.shodan_host === "string") {
          const button = add(addressLine,"button","");
          const icon = add(button,"span","");
          icon.className = "bp88-shodan-icon";
          icon.setAttribute("aria-hidden", "true");
          button.title = `Look up ${item.shodan_host} in Shodan`;
          button.type = "button";
          button.className = "loaded-ips-shodan-action bp88-lookup";
          button.hidden = !exposureOn;
          button.setAttribute("aria-label", `Look up ${item.shodan_host} in Shodan`);
          button.addEventListener("click",() => void runExposure(item.shodan_host,body.revision,button));
          bindShodanRow(row,item.shodan_host);
        }
        const unverified = item.status === "incomplete" && Boolean(item.lookup_time);
        if (item.status === "no_match" || unverified) row.dataset.state = unverified ? "unverified_dao" : "no_match";
        const xp = add(row,"td",item.status === "owned_range_miss" ? "Not found in Xpanse" : unverified ? "Xpanse lookup incomplete" : item.status === "unknown_dao" && !item.complete ?
          "Matched · DAO not returned" : (labels[item.status] || labels.incomplete));
        xp.dataset.state = item.status;
        if (item.status === "owned_range_miss") {
          row.dataset.state = "owned_range_miss";
          add(xp,"small","Asset lookup timed out; this is not a verified all-source miss.");
        }
        if (item.daos.length) add(xp,"small",`${item.daos.length > 1 ? "Multiple DAOs: " : "DAO: "}${item.daos.join(" · ")}`);
        if (item.lookup_time || item.evidence.length || item.detail) {
          const info = add(xp,"details","");
          add(info,"summary","Evidence");
          if (item.lookup_time) add(info,"small",`Enrichment finished: ${item.lookup_time}`);
          if (item.catalog_time) add(info,"small",`Range catalog retrieved: ${item.catalog_time}`);
          item.evidence.forEach(range => add(info,"small",`Matching range: ${range}`));
          if (item.detail) add(info,"small",item.detail);
        }
        const ripe = add(row,"td",item.origins.length ? item.origins.map(n => `AS${n}`).join(", ") :
          item.origin_checked ? "No origin reported" : "Not checked / unavailable");
        if (item.origin_checked) add(ripe,"small",`RIPE query: ${item.routing_query}`);
      }
      if (!body.items.length) {const cell=add(add(fragment,"tr",""),"td",body.total ? "No entries match these filters." : "No IPs loaded. Use the import panel to load a list.");cell.colSpan=3;}
      table.replaceChildren(fragment);
      paintVisibleShodanRows();
      if (pendingShodanRow) {
        pendingShodanRow.ready = true;
        maybeRevealShodanRow();
      }
      byId("loadedIpsPage").textContent = body.matches ? `${offset+1}–${offset+body.items.length} of ${number.format(body.matches)}` : "0 results";
      prev.disabled = offset === 0; next.disabled = offset + pageSize >= body.matches;
    } catch (error) {
      if (current === controller && (error.name !== "AbortError" || timedOut)) {
        summary.textContent="Loaded IPs could not be refreshed. Check that the updated local app is running.";
        clearPanelOnly(); exposure.hidden = false;
        exposureToggle.disabled = true; setExposure(false);
        exposureNote.textContent = "Could not check local Shodan availability. Reopen the pop-out to retry.";
        lastBody = undefined; table.replaceChildren(); prev.disabled = next.disabled = true;
      }
    } finally {
      clearTimeout(deadline);
      if (current === controller && bp885EitherOpen()) {clearTimeout(timer); timer=setTimeout(refresh,2200);}
    }
  }
  function open(value) {
    panel.hidden = !value; toggle.setAttribute("aria-expanded",String(value));
    if (value) {search.focus(); void refresh();}
    else {
      clearTimeout(timer); if (controller) controller.abort();
      bp885RowStatus.textContent = "";
      if (!bp885ImportOpen()) {
        clearPanelOnly(true);
      } else {
        // Closing the result list must not cancel a pop-out batch or typed lookup.
        if (bp885RowRequest && exposureRequest === bp885RowRequest) {
          exposureRequest = undefined;
          bp885RowRequest.abort();
          syncBatch();
        }
        if (exposure.hidden) void refresh();
      }
      lastBody = undefined; table.replaceChildren(); toggle.focus();
    }
  }
  toggle.addEventListener("click", () => open(panel.hidden));
  byId("loadedIpsClose").addEventListener("click",() => open(false));
  panel.addEventListener("keydown",e => {if(e.key === "Escape") open(false);});
  prev.addEventListener("click",() => {offset=Math.max(0,offset-pageSize);void refresh();});
  next.addEventListener("click",() => {offset+=pageSize;void refresh();});
  filter.addEventListener("change",() => {offset=0;void refresh();});
  let debounce;
  search.addEventListener("input",() => {clearTimeout(debounce); debounce=setTimeout(() => {offset=0;void refresh();},220);});
})();
