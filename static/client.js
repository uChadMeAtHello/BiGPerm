/* BiGPerm 8.8.6-shodan-xpanse */
/**
 * BiGPerm v8.5.6 — Complete Orbital Constellation & Multi-Hop Stepping-Stone Client.
 *
 * NEW IN v8.5.6:
 *   - Complete End-to-End Multi-Hop Stepping-Stone Projection (`drawTransitSteppingStonesLayer`):
 *     When hovering any Tier-2 Multi-Hop DAO row (or the `◆ Tier 2` header),
 *     any intermediate ASNs in the BGP `AS_PATH` that do not already have a
 *     bubble on the map (e.g. `AS721`) are dynamically projected into 3D
 *     stepping-stone bubbles along the route with their CAIDA organization name,
 *     connecting every consecutive hop (`HOP 1` -> `HOP 2` -> ...) seamlessly
 *     from start to finish with zero dead-end branches!
 */
(async () => {
  "use strict";

  const $ = (sel) => document.querySelector(sel);
  const canvas = $("#orrery");
  const ctx = canvas.getContext("2d");
  const layoutStorageKey = "bigperm-v820-layout";
  const zero = [0, 0, 0];
  const UNRESOLVED_BASE = 4290000000;

  let width = 0, height = 0, dpr = window.devicePixelRatio || 1;
  let requestToken = "";
  let data = {
    meta: { version: "8.8.6", mode: "Local observatory", snapshot: "Blank canvas", coverage: "No inventory loaded" },
    organizations: [], asns: [], environments: [], edges: [], devices: [],
  };
  let asnByNumber = new Map();
  let orgById = new Map();
  let envById = new Map();
  let envByAsn = new Map();
  let devById = new Map();
  let devicesByEnv = new Map();
  let organizationHitAreas = [];
  let deviceHitAreas = [];
  let satelliteHitAreas = [];
  let neighborsCache = [];
  let transitPeersCache = [];
  let bridgePeersCache = [];
  let fanoutSatellites = [];
  let rangeNextOffset = 0;

  const state = {
    level: "asn",
    peerMode: "fanout",
    yaw: -0.26,
    pitch: 0.22,
    zoom: 0.78,
    panx: 0,
    pany: 0,
    auto: false,
    edit: false,
    drag: null,
    selected: null,
    hoveredDeviceId: null,
    hoveredSatAsn: null,
    hoverHighlight: null,
    nbScope: "all",
    disabledProviders: new Set(),
    query: "",
    layout: { org: {}, asn: {}, env: {}, device: {} },
    toggles: {
      orgContours: true,
      asnCards: true,
      adjacencies: true,
      volumes: true,
      envLabels: true,
      envTotals: true,
      hostname: true,
      ip: true,
      iface: true,
      prefix: false,
      routers: true,
      firewalls: true,
      servers: true,
    },
  };

  const add = ([ax = 0, ay = 0, az = 0], [bx = 0, by = 0, bz = 0] = zero) => [ax + bx, ay + by, az + bz];
  const isUnresolvedAsn = (asn) => asn === 0 || asn >= UNRESOLVED_BASE;

  function hex(color, opacity) {
    const clean = (color && color.startsWith("#") && color.length === 7) ? color : "#7ebcb0";
    const n = Number.parseInt(clean.slice(1), 16);
    return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${opacity})`;
  }

  function envProviderColor(provider) {
    const p = (provider || "").toLowerCase();
    if (p === "aws") return "#e59f52";
    if (p === "azure") return "#5ea8e6";
    if (p === "gcp") return "#6cc48f";
    if (p === "oci") return "#d97a6c";
    if (p === "cdn") return "#b89ce2";
    return "#8fb8ac";
  }

  function toast(msg) {
    const node = $("#toast");
    node.textContent = msg;
    node.classList.add("show");
    clearTimeout(toast._t);
    toast._t = setTimeout(() => node.classList.remove("show"), 1850);
  }

  async function api(path, options = {}) {
    const resp = await fetch(path, { credentials: "same-origin", ...options });
    const body = await resp.json();
    if (!resp.ok) throw new Error(body.error || `http_${resp.status}`);
    return body;
  }

  async function postJson(path, payload = {}) {
    return api(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-BiGPerm-Local-Token": requestToken },
      body: JSON.stringify(payload),
    });
  }

  function applyVersion(ver) {
    if (!ver) return;
    const v = ver.startsWith("v") ? ver : `v${ver}`;
    $("#versionStamp").textContent = v;
    $("#bottomVersion").textContent = v;
    document.title = `BiGPerm ${v} — Orbital Topology`;
  }

  function aggregateMode() {
    return data?.meta?.provenance?.presentation_mode === "aggregate-first";
  }

  function isDaoAsn(record) {
    return Boolean(record && record.dao_recognized);
  }

  function isAsnHoveredInDrawer(asnNum) {
    if (!state.hoverHighlight) return false;
    return state.hoverHighlight.daoAsns.has(asnNum) || state.hoverHighlight.carrierAsns.has(asnNum);
  }

  function isAsnVisible(record) {
    if (!record) return false;
    if (state.peerMode === "dao_only" && !isDaoAsn(record) && record.role !== "root") {
      return Boolean(state.hoverHighlight && state.hoverHighlight.carrierAsns.has(record.asn));
    }
    return true;
  }

  function providerKey(provider) {
    return String(provider || "onprem").trim().toLowerCase() || "onprem";
  }

  function providerDisplayName(pKey) {
    if (pKey === "onprem") return "ONPREM";
    if (["aws", "azure", "gcp", "oci", "cdn"].includes(pKey)) return pKey.toUpperCase();
    return pKey.toUpperCase().replace(/-/g, " ");
  }

  function isEnvVisible(env) {
    if (!env) return false;
    const asnRec = asnByNumber.get(env.asn);
    if (!isAsnVisible(asnRec)) return false;
    return !state.disabledProviders.has(providerKey(env.provider));
  }

  function asnMatchesActiveEnvFilter(asnNum) {
    if (state.level === "asn" || state.disabledProviders.size === 0) return true;
    const envs = envByAsn.get(asnNum) || [];
    return envs.some((e) => !state.disabledProviders.has(providerKey(e.provider)));
  }

  function rebuildEnvFilterBar() {
    const bar = $("#env-filter-bar");
    if (!bar) return;
    bar.replaceChildren();

    const showBar = (state.level === "env" || state.level === "device") && data.environments.length > 0;
    bar.hidden = !showBar;
    if (!showBar) return;

    const counts = new Map();
    for (const env of data.environments) {
      if (!isAsnVisible(asnByNumber.get(env.asn))) continue;
      const pk = providerKey(env.provider);
      const devCnt = (devicesByEnv.get(env.id) || []).length;
      const prev = counts.get(pk) || { envs: 0, devs: 0 };
      counts.set(pk, { envs: prev.envs + 1, devs: prev.devs + devCnt });
    }

    const priorityOrder = ["aws", "azure", "gcp", "oci", "cdn", "onprem"];
    const providers = [...counts.keys()].sort((a, b) => {
      const ia = priorityOrder.indexOf(a), ib = priorityOrder.indexOf(b);
      if (ia !== -1 && ib !== -1) return ia - ib;
      if (ia !== -1) return -1;
      if (ib !== -1) return 1;
      return a.localeCompare(b);
    });

    if (!providers.length) {
      bar.hidden = true;
      return;
    }

    const allBtn = document.createElement("button");
    allBtn.type = "button";
    allBtn.className = "env-quick-btn";
    allBtn.textContent = "All";
    allBtn.onclick = () => {
      state.disabledProviders.clear();
      rebuildEnvFilterBar();
      renderStatus();
    };
    bar.appendChild(allBtn);

    const clrBtn = document.createElement("button");
    clrBtn.type = "button";
    clrBtn.className = "env-quick-btn";
    clrBtn.textContent = "Clear";
    clrBtn.onclick = () => {
      providers.forEach((p) => state.disabledProviders.add(p));
      if (state.selected?.kind === "env" || state.selected?.kind === "device") select(null);
      rebuildEnvFilterBar();
      renderStatus();
    };
    bar.appendChild(clrBtn);

    for (const pk of providers) {
      const info = counts.get(pk);
      const btn = document.createElement("button");
      btn.type = "button";
      if (!state.disabledProviders.has(pk)) btn.classList.add("active");
      btn.title = "Click to toggle · Alt+Click to solo only this environment";

      const dot = document.createElement("span");
      dot.className = "env-swatch-dot";
      dot.style.background = envProviderColor(pk);

      const lbl = document.createElement("span");
      const metric = info.devs > 0 ? info.devs : info.envs;
      lbl.textContent = `${providerDisplayName(pk)} (${metric})`;

      btn.append(dot, lbl);
      btn.onclick = (ev) => {
        if (ev.altKey) {
          providers.forEach((other) => {
            if (other === pk) state.disabledProviders.delete(other);
            else state.disabledProviders.add(other);
          });
        } else if (state.disabledProviders.has(pk)) {
          state.disabledProviders.delete(pk);
        } else {
          state.disabledProviders.add(pk);
        }
        if (state.selected?.kind === "env" && !isEnvVisible(envById.get(state.selected.id))) select(null);
        if (state.selected?.kind === "device") {
          const sd = devById.get(state.selected.id);
          if (!isEnvVisible(sd ? envById.get(sd.environment_id) : null)) select(null);
        }
        rebuildEnvFilterBar();
        renderStatus();
      };
      bar.appendChild(btn);
    }
  }

  function daoPeerTierWithSelected(asnNum) {
    if (state.selected?.kind !== "asn") return 0;
    const sel = state.selected.asn;
    if (asnNum === sel) return 0;
    for (const e of data.edges) {
      if ((e.a === sel && e.b === asnNum) || (e.b === sel && e.a === asnNum)) {
        if (e.tier === "dao-direct") return 1;
        if (e.tier === "dao-transit") return 2;
      }
    }
    if (bridgePeersCache.some((bp) => bp.asn === asnNum)) return 3;
    return 0;
  }

  function isSharedBridgeLegOfSelected(edge) {
    if (state.selected?.kind !== "asn" || !bridgePeersCache.length) return false;
    const sel = state.selected.asn;
    for (const bp of bridgePeersCache) {
      for (const cAsn of (bp.via_asns || [])) {
        if ((edge.a === bp.asn && edge.b === cAsn) || (edge.b === bp.asn && edge.a === cAsn)) return true;
        if ((edge.a === sel && edge.b === cAsn) || (edge.b === sel && edge.a === cAsn)) return true;
      }
    }
    return false;
  }

  function isLinkedToSelectedAsn(asnNum) {
    if (state.selected?.kind === "asn") {
      const sel = state.selected.asn;
      return data.edges.some((e) => (e.a === sel && e.b === asnNum) || (e.b === sel && e.a === asnNum));
    }
    if (state.selected?.kind === "org") {
      const members = orgById.get(state.selected.id)?.members || [];
      return data.edges.some((e) => (members.includes(e.a) && e.b === asnNum) || (members.includes(e.b) && e.a === asnNum));
    }
    return false;
  }

  function matchesQuery(record) {
    if (!state.query) return true;
    const q = state.query.toLowerCase();
    const asnText = isUnresolvedAsn(record.asn) ? "no asn unrouted unresolved" : `as${record.asn} ${record.asn}`;
    return (
      asnText.includes(q) ||
      (record.dao_organization || "").toLowerCase().includes(q) ||
      (record.caida_organization || "").toLowerCase().includes(q) ||
      (record.organization || "").toLowerCase().includes(q) ||
      (record.asn_name || "").toLowerCase().includes(q)
    );
  }

  function rebuildIndexes() {
    // Relabel legacy scoped misses in memory before indexing an accepted snapshot.
    const bp885LegacyMiss = "Not found in Owned IPv4 Ranges", bp885MissLabel = "Not found in Xpanse";
    for (const asn of data.asns) {
      if (asn.xpanse_state !== "xpanse_owned_range_miss") continue;
      if (asn.organization === bp885LegacyMiss) asn.organization = bp885MissLabel;
      if (asn.dao_organization === bp885LegacyMiss) asn.dao_organization = bp885MissLabel;
    }
    for (const org of data.organizations) {
      if (org.id === "xpanse-owned-range-miss" && org.name === bp885LegacyMiss) org.name = bp885MissLabel;
    }
    asnByNumber = new Map(data.asns.map((a) => [a.asn, a]));
    orgById = new Map(data.organizations.map((o) => [o.id, o]));
    envById = new Map(data.environments.map((e) => [e.id, e]));
    devById = new Map(data.devices.map((d) => [d.id, d]));
    envByAsn = new Map();
    for (const env of data.environments) {
      if (!envByAsn.has(env.asn)) envByAsn.set(env.asn, []);
      envByAsn.get(env.asn).push(env);
    }
    devicesByEnv = new Map();
    for (const dev of data.devices) {
      if (!devicesByEnv.has(dev.environment_id)) devicesByEnv.set(dev.environment_id, []);
      devicesByEnv.get(dev.environment_id).push(dev);
    }
  }

  function finiteVec(v) {
    return Array.isArray(v) && v.length === 3 && v.every((n) => Number.isFinite(n) && Math.abs(n) <= 8000);
  }

  function loadLayout() {
    try {
      const raw = JSON.parse(localStorage.getItem(layoutStorageKey));
      if (!raw || typeof raw !== "object") return;
      for (const bucket of ["org", "asn", "env", "device"]) {
        if (raw[bucket] && typeof raw[bucket] === "object") {
          for (const [k, vec] of Object.entries(raw[bucket])) {
            if (finiteVec(vec)) state.layout[bucket][k] = vec;
          }
        }
      }
    } catch { /* ignore */ }
  }

  function saveLayout() {
    try {
      localStorage.setItem(layoutStorageKey, JSON.stringify(state.layout));
    } catch { /* ignore */ }
  }

  // ---------------------------------------------------------------------------
  // 3D Projection & Geometry
  // ---------------------------------------------------------------------------
  function project([px = 0, py = 0, pz = 0]) {
    const cy = Math.cos(state.yaw), sy = Math.sin(state.yaw);
    const cp = Math.cos(state.pitch), sp = Math.sin(state.pitch);
    const x1 = px * cy + pz * sy;
    const z1 = -px * sy + pz * cy;
    const y2 = py * cp - z1 * sp;
    const z2 = py * sp + z1 * cp;
    const q = 1100 / Math.max(260, 1100 + z2);
    return {
      x: width * 0.53 + state.panx + x1 * q * state.zoom,
      y: height * 0.53 + state.pany + y2 * q * state.zoom,
      z: z2,
      q,
    };
  }

  function center(asn) {
    const rec = asnByNumber.get(asn);
    if (!rec) return zero;
    return add(add(rec.position, state.layout.org[rec.organization_id] || zero), state.layout.asn[String(asn)] || zero);
  }

  function environmentPoint(env) {
    const [ox, oy, oz] = center(env.asn);
    const r = env.orbit_radius || 84;
    const a = env.orbit_angle || 0;
    const orbit = [ox + Math.cos(a) * r, oy + Math.sin(a) * r, oz + Math.sin(a) * 26];
    return add(orbit, state.layout.env[env.id] || zero);
  }

  function envInnerRingRadius(count) {
    if (count <= 1) return 0;
    if (count <= 4) return 11;
    return Math.min(22, 10 + count * 1.4);
  }

  function devicePoint(dev, idx, total) {
    const env = envById.get(dev.environment_id);
    const [ox, oy, oz] = env ? environmentPoint(env) : center(dev.asn);
    const ringR = envInnerRingRadius(total);
    if (ringR === 0) return add([ox, oy, oz], state.layout.device[dev.id] || zero);
    const angle = -Math.PI / 2 + (idx / Math.max(1, total)) * Math.PI * 2;
    const pt = [ox + Math.cos(angle) * ringR, oy + Math.sin(angle) * ringR, oz + Math.sin(angle) * 3];
    return add(pt, state.layout.device[dev.id] || zero);
  }

  function asnGeometry(asn) {
    const rec = asnByNumber.get(asn);
    const pt = project(center(asn));
    const scale = pt.q * state.zoom;
    const isRootCard = Boolean(rec && rec.role === "root");
    if (isRootCard) {
      const baseR = state.level === "asn" ? 68 : 96;
      return { point: pt, rx: Math.max(16, baseR * scale), ry: Math.max(13, baseR * 0.78 * scale), scale };
    }
    const extBase = state.level === "asn" ? 58 : 76;
    return { point: pt, rx: Math.max(30, extBase * scale), ry: Math.max(25, extBase * 0.86 * scale), scale };
  }

  function ellipseBoundary(fromGeom, toGeom) {
    const dx = toGeom.point.x - fromGeom.point.x;
    const dy = toGeom.point.y - fromGeom.point.y;
    const angle = Math.atan2(dy, dx);
    return {
      x: fromGeom.point.x + Math.cos(angle) * fromGeom.rx,
      y: fromGeom.point.y + Math.sin(angle) * fromGeom.ry,
    };
  }

  function buildFanoutSatellitesForAnchor(anchorAsns, peerListsByAnchor) {
    fanoutSatellites = [];
    const validAnchors = anchorAsns.filter((a) => !isUnresolvedAsn(a));
    if (!validAnchors.length) return;

    const unmappedMap = new Map();
    for (const parentAsn of validAnchors) {
      const list = peerListsByAnchor.get(parentAsn) || [];
      for (const nb of list) {
        const nbAsn = Number(nb.asn);
        if (!nbAsn || asnByNumber.has(nbAsn)) continue;
        if (!unmappedMap.has(nbAsn)) {
          unmappedMap.set(nbAsn, {
            asn: nbAsn,
            type: nb.type || "peer",
            power: Number(nb.power || 1),
            caida_organization: nb.caida_organization || `AS${nbAsn}`,
            parents: [parentAsn],
          });
        } else {
          const existing = unmappedMap.get(nbAsn);
          existing.power = Math.max(existing.power, Number(nb.power || 1));
          if (!existing.parents.includes(parentAsn)) existing.parents.push(parentAsn);
        }
      }
    }

    const items = [...unmappedMap.values()].sort((a, b) => b.power - a.power);
    const total = items.length;
    if (!total) return;

    const anchorPts = validAnchors.map((a) => center(a));
    const ax = anchorPts.reduce((s, [px]) => s + px, 0) / anchorPts.length;
    const ay = anchorPts.reduce((s, [, py]) => s + py, 0) / anchorPts.length;
    const az = anchorPts.reduce((s, [, , pz]) => s + pz, 0) / anchorPts.length;

    const golden = Math.PI * (3 - Math.sqrt(5));
    const innerR = validAnchors.length > 1 ? 210 : 142;
    const outerSpread = Math.min(440, 26 * Math.sqrt(total));

    items.forEach((sat, idx) => {
      const frac = (idx + 0.5) / total;
      const r = innerR + Math.sqrt(frac) * outerSpread;
      const theta = idx * golden;
      const zWave = Math.sin(idx * 1.7) * 95 - 25;
      sat.pos3d = [ax + Math.cos(theta) * r, ay + Math.sin(theta) * r * 0.82, az + zWave];
      sat.rank = idx;
      sat.totalPeers = total;
      fanoutSatellites.push(sat);
    });
  }

  function fitOverview() {
    const vis = data.asns.filter(isAsnVisible);
    if (!vis.length) {
      Object.assign(state, { yaw: -0.26, pitch: 0.22, zoom: 0.78, panx: 0, pany: 0 });
      return;
    }
    state.panx = 0;
    state.pany = 0;
    state.zoom = 1;
    const pts = vis.map((a) => project(center(a.asn)));
    const minX = Math.min(...pts.map((p) => p.x)), maxX = Math.max(...pts.map((p) => p.x));
    const minY = Math.min(...pts.map((p) => p.y)), maxY = Math.max(...pts.map((p) => p.y));
    const spanX = Math.max(320, maxX - minX + 300);
    const spanY = Math.max(240, maxY - minY + 260);
    const availW = Math.max(360, width - 150);
    const availH = Math.max(280, height - 210);
    state.zoom = Math.max(0.12, Math.min(1.15, Math.min(availW / spanX, availH / spanY)));
    const pts2 = vis.map((a) => project(center(a.asn)));
    const cx = (Math.min(...pts2.map((p) => p.x)) + Math.max(...pts2.map((p) => p.x))) / 2;
    const cy = (Math.min(...pts2.map((p) => p.y)) + Math.max(...pts2.map((p) => p.y))) / 2;
    state.panx += width * 0.53 - cx;
    state.pany += height * 0.53 - cy;
  }

  // ---------------------------------------------------------------------------
  // Observatory Drawing & 3D Stepping-Stone Multi-Hop Chain Renderer
  // ---------------------------------------------------------------------------
  function selectedAlpha(kind, target) {
    if (kind === "asn" && !matchesQuery(target)) return 0.12;
    if (kind === "asn" && !asnMatchesActiveEnvFilter(target.asn)) return 0.12;
    if (state.hoverHighlight && state.selected?.kind === "asn") {
      if (kind === "asn") {
        if (target.asn === state.selected.asn || isAsnHoveredInDrawer(target.asn)) return 1.0;
        return 0.10;
      }
      if (kind === "org") {
        const hasHov = target.members.some((m) => m === state.selected.asn || isAsnHoveredInDrawer(m));
        return hasHov ? 0.90 : 0.08;
      }
    }

    const dao = kind === "asn" ? isDaoAsn(target) : true;
    if (!state.selected) return dao ? 1.0 : 0.74;

    if (state.selected.kind === "asn") {
      if (kind === "asn") {
        if (target.asn === state.selected.asn) return 1.0;
        const dTier = dao ? daoPeerTierWithSelected(target.asn) : 0;
        if (dTier === 1 || dTier === 2) return 1.0;
        if (dTier === 3) return 0.88;
        if (isLinkedToSelectedAsn(target.asn)) return dao ? 1.0 : 0.90;
        return dao ? 0.16 : 0.10;
      }
      if (kind === "org") return target.members.includes(state.selected.asn) ? 0.92 : 0.14;
    }
    if (state.selected.kind === "org") {
      if (kind === "org") return target.id === state.selected.id ? 1.0 : 0.14;
      if (kind === "asn") {
        if (target.organization_id === state.selected.id) return 1.0;
        if (isLinkedToSelectedAsn(target.asn)) return dao ? 0.95 : 0.85;
        return 0.14;
      }
    }
    if (state.selected.kind === "device") {
      if (kind === "asn") return target.asn === state.selected.asn ? 1.0 : 0.20;
      if (kind === "org") return target.members.includes(state.selected.asn) ? 0.85 : 0.14;
    }
    return dao ? 0.88 : 0.62;
  }

  function field() {
    ctx.fillStyle = "#080a0b";
    ctx.fillRect(0, 0, width, height);
    const grad = ctx.createRadialGradient(width * 0.54, height * 0.50, 4, width * 0.54, height * 0.50, Math.max(width, height) * 0.70);
    grad.addColorStop(0, "rgba(37,56,52,.28)");
    grad.addColorStop(0.54, "rgba(13,18,20,.45)");
    grad.addColorStop(1, "rgba(4,5,6,.99)");
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, width, height);

    ctx.strokeStyle = "rgba(205,221,211,.045)";
    ctx.lineWidth = 1;
    for (let r = 145; r < 980; r += 112) {
      ctx.beginPath();
      ctx.ellipse(width * 0.54, height * 0.53, r * 1.35, r * 0.60, 0, 0, Math.PI * 2);
      ctx.stroke();
    }
  }

  function truncate(txt, len) {
    if (!txt) return "";
    return txt.length > len ? txt.slice(0, len - 1) + "…" : txt;
  }

  function firstSegment(str, sep) {
    const [head] = (str || "").split(sep);
    return (head || "").trim();
  }

  function strokeHaloText(text, x, y, fillStyle, fontSpec) {
    ctx.font = fontSpec;
    ctx.strokeStyle = "rgba(7, 10, 12, 0.90)";
    ctx.lineWidth = 3.0;
    ctx.lineJoin = "round";
    ctx.strokeText(text, x, y);
    ctx.fillStyle = fillStyle;
    ctx.fillText(text, x, y);
  }

  /**
   * Project unmapped intermediate BGP transit hops (such as AS721) as live 3D
   * stepping-stone bubbles and draw every consecutive hop-to-hop segment when
   * hovering a Tier-2 Multi-Hop Path so 4-hop paths are 100% continuous!
   */
  function drawTransitSteppingStonesLayer() {
    const hh = state.hoverHighlight;
    if (!hh || hh.tier !== 2 || !Array.isArray(hh.chains) || !hh.chains.length) return;

    const virtualPos3d = new Map();
    const virtualMeta = new Map();

    // Step 1: Assign 3D world positions to every hop in each hovered chain
    for (const chain of hh.chains) {
      if (!Array.isArray(chain) || chain.length < 2) continue;
      const mappedFlags = chain.map((h) => asnByNumber.has(h.asn) && isAsnVisible(asnByNumber.get(h.asn)));

      let idx = 0;
      while (idx < chain.length) {
        if (mappedFlags.at(idx)) {
          idx += 1;
          continue;
        }
        // Find contiguous run [gapStart .. gapEnd] of unmapped transit hops
        const gapStart = idx;
        while (idx < chain.length && !mappedFlags.at(idx)) idx += 1;
        const leftAnchorIdx = Math.max(0, gapStart - 1);
        const rightAnchorIdx = Math.min(chain.length - 1, idx);

        const leftAsn = chain.at(leftAnchorIdx).asn;
        const rightAsn = chain.at(rightAnchorIdx).asn;
        const [ax, ay, az] = asnByNumber.has(leftAsn) ? center(leftAsn) : zero;
        const [bx, by, bz] = asnByNumber.has(rightAsn) ? center(rightAsn) : [ax + 240, ay, az];

        const dx = bx - ax, dy = by - ay;
        const dist = Math.hypot(dx, dy) || 1;
        const perpX = -dy / dist, perpY = dx / dist;
        const arcBow = Math.min(115, dist * 0.18);
        const totalSpan = Math.max(2, rightAnchorIdx - leftAnchorIdx);

        for (let g = gapStart; g < idx; g++) {
          const hopObj = chain.at(g);
          if (!virtualPos3d.has(hopObj.asn)) {
            const frac = (g - leftAnchorIdx) / totalSpan;
            const bow = 4 * frac * (1 - frac) * arcBow;
            virtualPos3d.set(hopObj.asn, [
              ax + dx * frac + perpX * bow,
              ay + dy * frac + perpY * bow,
              az + (bz - az) * frac + 24,
            ]);
            virtualMeta.set(hopObj.asn, hopObj);
          }
        }
      }
    }

    function hopGeom(asn) {
      if (asnByNumber.has(asn) && isAsnVisible(asnByNumber.get(asn))) {
        return asnGeometry(asn);
      }
      const v3 = virtualPos3d.get(asn) || zero;
      const pt = project(v3);
      const scale = pt.q * state.zoom;
      return {
        point: pt,
        rx: Math.max(30, 52 * scale),
        ry: Math.max(24, 42 * scale),
        scale,
      };
    }

    // Step 2: Draw every consecutive hop-to-hop segment (H_0 -> H_1 -> ... -> H_k)
    const drawnStepPairs = new Set();
    for (const chain of hh.chains) {
      if (!Array.isArray(chain) || chain.length < 2) continue;
      for (let m = 0; m < chain.length - 1; m++) {
        const curHop = chain.at(m);
        const nxtHop = chain.at(m + 1);
        const stepKey = `${curHop.asn}->${nxtHop.asn}`;
        if (drawnStepPairs.has(stepKey)) continue;
        drawnStepPairs.add(stepKey);

        const g1 = hopGeom(curHop.asn);
        const g2 = hopGeom(nxtHop.asn);
        const start = ellipseBoundary(g1, g2);
        const end = ellipseBoundary(g2, g1);
        const segDist = Math.hypot(end.x - start.x, end.y - start.y);
        if (segDist < 4) continue;

        const nx = -(end.y - start.y) / segDist;
        const ny = (end.x - start.x) / segDist;
        const ctrlX = (start.x + end.x) / 2 + nx * Math.min(22, segDist * 0.06);
        const ctrlY = (start.y + end.y) / 2 + ny * Math.min(22, segDist * 0.06);

        ctx.save();
        ctx.strokeStyle = "#ffd485";
        ctx.lineWidth = 2.6;
        ctx.setLineDash([7, 4]);
        ctx.beginPath();
        ctx.moveTo(start.x, start.y);
        ctx.quadraticCurveTo(ctrlX, ctrlY, end.x, end.y);
        ctx.stroke();
        ctx.setLineDash([]);

        // Draw hop step badge at segment midpoint (`HOP 1`, `HOP 2`, ...)
        const midX = 0.25 * start.x + 0.5 * ctrlX + 0.25 * end.x;
        const midY = 0.25 * start.y + 0.5 * ctrlY + 0.25 * end.y;
        strokeHaloText(`HOP ${m + 1}`, midX, midY, "#ffe8b8", '600 8px Consolas, "Cascadia Mono", monospace');
        ctx.restore();
      }
    }

    // Step 3: Draw translucent amber stepping-stone bubbles for all unmapped transit hops (e.g. AS721)
    for (const [vAsn, hopInfo] of virtualMeta.entries()) {
      const g = hopGeom(vAsn);
      const { point, rx, ry } = g;

      ctx.save();
      const glow = ctx.createRadialGradient(point.x, point.y, 2, point.x, point.y, rx);
      glow.addColorStop(0, "rgba(236, 192, 112, 0.34)");
      glow.addColorStop(0.72, "rgba(236, 192, 112, 0.12)");
      glow.addColorStop(1, "rgba(12, 16, 18, 0.28)");
      ctx.fillStyle = glow;
      ctx.beginPath();
      ctx.ellipse(point.x, point.y, rx, ry, 0, 0, Math.PI * 2);
      ctx.fill();

      ctx.strokeStyle = "#ffd485";
      ctx.lineWidth = 1.75;
      ctx.setLineDash([4, 3]);
      ctx.beginPath();
      ctx.ellipse(point.x, point.y, rx, ry, 0, 0, Math.PI * 2);
      ctx.stroke();
      ctx.setLineDash([]);

      ctx.textAlign = "center";
      strokeHaloText(`AS${vAsn}`, point.x, point.y - 6, "#fff4db", '600 9.5px Consolas, "Cascadia Mono", monospace');
      strokeHaloText("TRANSIT HOP", point.x, point.y + 4, "#f2c672", '600 7.5px Consolas, "Cascadia Mono", monospace');
      if (hopInfo.org) {
        strokeHaloText(truncate(hopInfo.org, 18), point.x, point.y + 15, "#e5d5b5", '500 8px "Segoe UI", sans-serif');
      }
      ctx.restore();
    }
  }

  function drawFanoutSatelliteLayer() {
    satelliteHitAreas = [];
    if (state.peerMode !== "fanout" || !fanoutSatellites.length || !state.toggles.adjacencies) return;
    // Dim fan-out cloud quietly while inspecting a DAO tier hover path
    const dimForDaoHover = Boolean(state.hoverHighlight);
    const hoveredLabels = [];

    for (const sat of fanoutSatellites) {
      if (state.query) {
        const q = state.query.toLowerCase();
        const match = `as${sat.asn}`.includes(q) || String(sat.asn).includes(q) || sat.caida_organization.toLowerCase().includes(q);
        if (!match) continue;
      }

      const pt = project(sat.pos3d);
      const scale = pt.q * state.zoom;
      const isHov = !dimForDaoHover && state.hoveredSatAsn === sat.asn;
      const pwrScale = Math.min(3.5, Math.log10(1 + sat.power) * 1.35);
      const rad = Math.max(3.8, Math.min(12.0, (4.8 + pwrScale) * Math.min(1.4, scale + 0.35)));

      satelliteHitAreas.push({ asn: sat.asn, x: pt.x, y: pt.y, r: Math.max(8, rad + 4), sat });

      for (const pAsn of sat.parents) {
        const pGeom = asnGeometry(pAsn);
        const dx = pt.x - pGeom.point.x;
        const dy = pt.y - pGeom.point.y;
        const dist = Math.hypot(dx, dy);
        if (dist < pGeom.rx + 4) continue;
        const ang = Math.atan2(dy, dx);
        const sx = pGeom.point.x + Math.cos(ang) * pGeom.rx;
        const sy = pGeom.point.y + Math.sin(ang) * pGeom.ry;
        const ex = pt.x - Math.cos(ang) * rad;
        const ey = pt.y - Math.sin(ang) * rad;
        const bend = Math.min(24, dist * 0.06) * (sat.asn % 2 ? 1 : -1);
        const cx = (sx + ex) / 2 - (dy / dist) * bend;
        const cy = (sy + ey) / 2 + (dx / dist) * bend;

        ctx.save();
        ctx.globalAlpha = dimForDaoHover ? 0.10 : 1.0;
        ctx.strokeStyle = isHov ? "rgba(180, 224, 232, 0.92)" : "rgba(104, 138, 152, 0.36)";
        ctx.lineWidth = isHov ? 1.6 : 0.85;
        ctx.beginPath();
        ctx.moveTo(sx, sy);
        ctx.quadraticCurveTo(cx, cy, ex, ey);
        ctx.stroke();
        ctx.restore();
      }

      ctx.save();
      ctx.globalAlpha = dimForDaoHover ? 0.12 : 1.0;
      ctx.fillStyle = isHov ? "rgba(126, 188, 204, 0.42)" : "rgba(96, 132, 148, 0.24)";
      ctx.strokeStyle = isHov ? "#ffffff" : "rgba(136, 178, 194, 0.78)";
      ctx.lineWidth = isHov ? 1.6 : 1.0;
      ctx.beginPath();
      ctx.arc(pt.x, pt.y, rad, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();

      const showInline = !dimForDaoHover && (isHov || sat.totalPeers <= 28 || (sat.rank < 14 && state.zoom >= 0.55) || state.zoom >= 1.35);
      if (showInline) {
        const cleanOrg = firstSegment(sat.caida_organization, "[");
        hoveredLabels.push({
          x: pt.x,
          y: pt.y - rad - 6,
          text: isHov ? `AS${sat.asn} · ${sat.type.toUpperCase()} · ${truncate(cleanOrg, 30)}` : `AS${sat.asn}`,
          isHov,
        });
      }
      ctx.restore();
    }

    hoveredLabels.sort((a, b) => (a.isHov ? 1 : 0) - (b.isHov ? 1 : 0));
    for (const lbl of hoveredLabels) {
      ctx.save();
      ctx.font = (lbl.isHov ? "600 9.5px " : "500 8px ") + 'Consolas, "Cascadia Mono", monospace';
      ctx.textAlign = "center";
      if (lbl.isHov) {
        const tw = ctx.measureText(lbl.text).width + 14;
        ctx.fillStyle = "rgba(10, 15, 17, 0.95)";
        ctx.strokeStyle = "rgba(155, 206, 218, 0.85)";
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.roundRect(lbl.x - tw / 2, lbl.y - 14, tw, 18, 4);
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = "#eef7f9";
        ctx.fillText(lbl.text, lbl.x, lbl.y - 2);
      } else {
        ctx.strokeStyle = "rgba(8, 10, 11, 0.85)";
        ctx.lineWidth = 2.4;
        ctx.strokeText(lbl.text, lbl.x, lbl.y);
        ctx.fillStyle = "rgba(182, 202, 210, 0.86)";
        ctx.fillText(lbl.text, lbl.x, lbl.y);
      }
      ctx.restore();
    }
  }

  function drawOrganization(org) {
    if (!state.toggles.orgContours || org.source !== "dao") return;
    const visMembers = org.members.filter((m) => isAsnVisible(asnByNumber.get(m)));
    if (visMembers.length < 2) return;

    const coords3d = visMembers.map((m) => center(m));
    const meanX = coords3d.reduce((s, [cx]) => s + cx, 0) / coords3d.length;
    const meanY = coords3d.reduce((s, [, cy]) => s + cy, 0) / coords3d.length - 58;
    const meanZ = coords3d.reduce((s, [, , cz]) => s + cz, 0) / coords3d.length;
    const hub = project([meanX, meanY, meanZ]);
    const isOrgSel = state.selected?.kind === "org" && state.selected.id === org.id;

    ctx.save();
    ctx.globalAlpha = selectedAlpha("org", org);

    ctx.strokeStyle = hex(org.color, isOrgSel ? 0.80 : 0.42);
    ctx.lineWidth = isOrgSel ? 1.4 : 1.0;
    ctx.setLineDash([3, 6]);
    for (const mAsn of visMembers) {
      const mGeom = asnGeometry(mAsn);
      const dx = hub.x - mGeom.point.x;
      const dy = hub.y - mGeom.point.y;
      const dist = Math.hypot(dx, dy);
      if (dist < mGeom.rx + 8) continue;
      const ang = Math.atan2(dy, dx);
      const rimX = mGeom.point.x + Math.cos(ang) * mGeom.rx;
      const rimY = mGeom.point.y + Math.sin(ang) * mGeom.ry;
      const hubRimX = hub.x - Math.cos(ang) * 9;
      const hubRimY = hub.y - Math.sin(ang) * 9;
      const midX = (rimX + hubRimX) / 2 - (dy / dist) * 12;
      const midY = (rimY + hubRimY) / 2 + (dx / dist) * 12;

      ctx.beginPath();
      ctx.moveTo(hubRimX, hubRimY);
      ctx.quadraticCurveTo(midX, midY, rimX, rimY);
      ctx.stroke();
    }
    ctx.setLineDash([]);

    ctx.fillStyle = "rgba(8, 11, 12, 0.92)";
    ctx.strokeStyle = isOrgSel ? "#ffffff" : hex(org.color, 0.90);
    ctx.lineWidth = isOrgSel ? 1.7 : 1.2;
    ctx.beginPath();
    ctx.arc(hub.x, hub.y, 7.5, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();

    ctx.fillStyle = org.color;
    ctx.beginPath();
    ctx.arc(hub.x, hub.y, 2.8, 0, Math.PI * 2);
    ctx.fill();

    if (state.zoom >= 0.22 || isOrgSel) {
      const label = `DAO · ${truncate(org.name.toUpperCase(), 24)} (${visMembers.length})`;
      ctx.font = '600 8.5px Consolas, "Cascadia Mono", monospace';
      const tw = ctx.measureText(label).width + 12;
      const pillY = hub.y - 23;
      ctx.fillStyle = "rgba(8, 11, 12, 0.88)";
      ctx.strokeStyle = hex(org.color, 0.58);
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.roundRect(hub.x - tw / 2, pillY, tw, 15, 7.5);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = "#e3eee7";
      ctx.textAlign = "center";
      ctx.fillText(label, hub.x, pillY + 10.5);
      organizationHitAreas.push({ id: org.id, x: hub.x, y: pillY + 7.5, halfW: tw / 2 + 4 });
    } else {
      organizationHitAreas.push({ id: org.id, x: hub.x, y: hub.y, halfW: 14 });
    }

    ctx.restore();
  }

  function isEdgeInHoverHighlight(edge) {
    const hh = state.hoverHighlight;
    if (!hh || state.selected?.kind !== "asn") return false;
    const sel = state.selected.asn;
    const { a, b, tier } = edge;
    if (hh.tier === 1 && tier === "dao-direct") {
      return (a === sel && hh.daoAsns.has(b)) || (b === sel && hh.daoAsns.has(a));
    }
    if (hh.tier === 2) {
      // When full stepping-stone `chains` are active, `drawTransitSteppingStonesLayer`
      // draws every exact consecutive hop segment cleanly—so suppress partial/jump arcs!
      if (Array.isArray(hh.chains) && hh.chains.length > 0) return false;
      return tier === "dao-transit" && ((a === sel && hh.daoAsns.has(b)) || (b === sel && hh.daoAsns.has(a)));
    }
    if (hh.tier === 3) {
      const touchesSelAndCarrier = (a === sel && hh.carrierAsns.has(b)) || (b === sel && hh.carrierAsns.has(a));
      const touchesTargetAndCarrier = (hh.daoAsns.has(a) && hh.carrierAsns.has(b)) || (hh.daoAsns.has(b) && hh.carrierAsns.has(a));
      return touchesSelAndCarrier || touchesTargetAndCarrier;
    }
    return false;
  }

  function drawLink(edge) {
    if (!state.toggles.adjacencies) return;
    const first = asnByNumber.get(edge.a), second = asnByNumber.get(edge.b);
    if (!isAsnVisible(first) || !isAsnVisible(second)) return;

    const isTransitDao = edge.tier === "dao-transit";
    const bothDao = edge.tier === "dao-direct" || (!edge.tier && isDaoAsn(first) && isDaoAsn(second));
    const g1 = asnGeometry(edge.a), g2 = asnGeometry(edge.b);
    const start = ellipseBoundary(g1, g2), end = ellipseBoundary(g2, g1);
    const dist = Math.hypot(end.x - start.x, end.y - start.y);
    if (dist < 4) return;

    const bend = Math.min(62, Math.max(10, dist * 0.07 + Math.log2(1 + edge.observations) * 2));
    const sign = (edge.a + edge.b) % 2 ? 1 : -1;
    const nx = -(end.y - start.y) / dist;
    const ny = (end.x - start.x) / dist;
    const ctrlX = (start.x + end.x) / 2 + nx * bend * sign;
    const ctrlY = (start.y + end.y) / 2 + ny * bend * sign;

    let touchesSelected = false;
    if (state.selected?.kind === "asn") {
      touchesSelected = edge.a === state.selected.asn || edge.b === state.selected.asn;
    } else if (state.selected?.kind === "org") {
      const mSet = orgById.get(state.selected.id)?.members || [];
      touchesSelected = mSet.includes(edge.a) || mSet.includes(edge.b);
    }

    const hovEdge = isEdgeInHoverHighlight(edge);
    const bridgeLeg = !bothDao && !isTransitDao && isSharedBridgeLegOfSelected(edge);
    let alpha = bothDao ? 0.88 : (isTransitDao ? 0.76 : 0.30);
    if (state.hoverHighlight && state.selected?.kind === "asn") {
      alpha = hovEdge ? 1.0 : 0.04;
    } else if (state.selected?.kind === "asn" || state.selected?.kind === "org") {
      alpha = (touchesSelected || bridgeLeg) ? ((bothDao || isTransitDao) ? 1.0 : 0.82) : 0.06;
    } else if (state.query && (!matchesQuery(first) || !matchesQuery(second))) {
      alpha = 0.06;
    }

    ctx.save();
    ctx.globalAlpha = alpha;

    let baseWidth = bothDao
      ? (state.toggles.volumes ? 1.9 + Math.min(2.8, Math.log10(1 + edge.observations) * 1.0) : 2.1)
      : isTransitDao
        ? 1.85
        : (state.toggles.volumes ? 0.95 + Math.min(1.3, Math.log10(1 + edge.observations) * 0.45) : 1.05);
    if (hovEdge) baseWidth = Math.max(2.8, baseWidth + 1.1);

    if (isTransitDao) ctx.setLineDash([8, 5]);
    ctx.beginPath();
    ctx.moveTo(start.x, start.y);
    ctx.quadraticCurveTo(ctrlX, ctrlY, end.x, end.y);

    if (bothDao) {
      const grad = ctx.createLinearGradient(start.x, start.y, end.x, end.y);
      grad.addColorStop(0, hex(first.color, 0.96));
      grad.addColorStop(0.5, "rgba(230, 248, 238, 0.92)");
      grad.addColorStop(1, hex(second.color, 0.96));
      ctx.strokeStyle = grad;
    } else if (isTransitDao) {
      ctx.strokeStyle = "rgba(236, 192, 112, 0.92)";
    } else {
      ctx.strokeStyle = hovEdge ? "#9be7ff" : ((touchesSelected || bridgeLeg) ? "rgba(152, 204, 224, 0.88)" : "rgba(108, 142, 156, 0.60)");
    }

    ctx.lineWidth = baseWidth;
    ctx.lineCap = "round";
    ctx.stroke();
    ctx.setLineDash([]);
    if (isTransitDao && touchesSelected && !state.hoverHighlight && edge.hop_count >= 2) {
      const mx = 0.25 * start.x + 0.5 * ctrlX + 0.25 * end.x;
      const my = 0.25 * start.y + 0.5 * ctrlY + 0.25 * end.y;
      strokeHaloText(`${edge.hop_count}-HOP DAO`, mx, my, "#fce2b1", '600 8px Consolas, "Cascadia Mono", monospace');
    }
    ctx.restore();
  }

  function drawOrbit(record) {
    const geom = asnGeometry(record.asn);
    const { point, rx, ry } = geom;
    const dao = isDaoAsn(record);
    const unres = isUnresolvedAsn(record.asn);
    const isSel = state.selected?.kind === "asn" && state.selected.asn === record.asn;
    const isLinked = !isSel && isLinkedToSelectedAsn(record.asn);
    const isConnectedDaoPeer = dao && isLinked;

    ctx.save();
    ctx.globalAlpha = selectedAlpha("asn", record);

    if (record.role === "root") {
      const glow = ctx.createRadialGradient(point.x, point.y, 2, point.x, point.y, rx);
      glow.addColorStop(0, hex(record.color, isSel ? 0.30 : isConnectedDaoPeer ? 0.24 : 0.14));
      glow.addColorStop(0.7, hex(record.color, 0.05));
      glow.addColorStop(1, hex(record.color, 0.0));
      ctx.fillStyle = glow;
      ctx.beginPath();
      ctx.ellipse(point.x, point.y, rx, ry, 0, 0, Math.PI * 2);
      ctx.fill();

      if (isConnectedDaoPeer) {
        ctx.strokeStyle = hex(record.color, 0.52);
        ctx.lineWidth = 1.0;
        ctx.beginPath();
        ctx.ellipse(point.x, point.y, rx + 5, ry + 5, 0, 0, Math.PI * 2);
        ctx.stroke();
      }

      ctx.strokeStyle = isSel ? "#ffffff" : hex(record.color, isConnectedDaoPeer ? 0.95 : 0.68);
      ctx.lineWidth = isSel ? 1.9 : isConnectedDaoPeer ? 1.6 : 1.15;
      if (unres) ctx.setLineDash([2, 4]);
      else if (["not_in_xpanse", "xpanse_incomplete", "xpanse_owned_range_miss"].includes(record.xpanse_state)) ctx.setLineDash([6, 4]);
      ctx.beginPath();
      ctx.ellipse(point.x, point.y, rx, ry, 0, 0, Math.PI * 2);
      ctx.stroke();
      ctx.setLineDash([]);
    } else {
      const extGlow = ctx.createRadialGradient(point.x, point.y, 2, point.x, point.y, rx);
      extGlow.addColorStop(0, hex(record.color, isSel ? 0.34 : isLinked ? 0.26 : 0.18));
      extGlow.addColorStop(0.72, hex(record.color, isLinked ? 0.11 : 0.07));
      extGlow.addColorStop(1, "rgba(12, 18, 22, 0.25)");
      ctx.fillStyle = extGlow;
      ctx.beginPath();
      ctx.ellipse(point.x, point.y, rx, ry, 0, 0, Math.PI * 2);
      ctx.fill();

      ctx.strokeStyle = isSel ? "#ffffff" : isLinked ? "rgba(168, 214, 230, 0.92)" : hex(record.color, 0.75);
      ctx.lineWidth = isSel ? 1.8 : isLinked ? 1.45 : 1.15;
      if (record.role === "bridge") ctx.setLineDash([4, 4]);
      ctx.beginPath();
      ctx.ellipse(point.x, point.y, rx, ry, 0, 0, Math.PI * 2);
      ctx.stroke();
      ctx.setLineDash([]);
    }

    if (isAsnHoveredInDrawer(record.asn)) {
      const hTier = state.hoverHighlight?.tier || 1;
      ctx.strokeStyle = hTier === 2 ? "#ffd485" : (hTier === 3 ? "#9be7ff" : "#ffffff");
      ctx.lineWidth = 2.2;
      ctx.beginPath();
      ctx.ellipse(point.x, point.y, rx + 8, ry + 8, 0, 0, Math.PI * 2);
      ctx.stroke();
    }

    ctx.restore();
  }

  function drawCard(record) {
    const geom = asnGeometry(record.asn);
    const { point, rx, scale } = geom;
    const dao = isDaoAsn(record);
    const unres = isUnresolvedAsn(record.asn);
    const isSel = state.selected?.kind === "asn" && state.selected.asn === record.asn;
    const isConnectedDaoPeer = dao && !isSel && isLinkedToSelectedAsn(record.asn);

    ctx.save();
    ctx.globalAlpha = selectedAlpha("asn", record) * (state.level === "device" ? 0.88 : 1.0);
    ctx.textAlign = "center";

    if (record.role !== "root") {
      const tag = record.role === "pinned" ? "PINNED PEER" : "EXT BRIDGE";
      if (!state.toggles.asnCards) {
        strokeHaloText(`AS${record.asn}`, point.x, point.y + 3, "#c8dde6", '600 8.5px Consolas, "Cascadia Mono", monospace');
      } else {
        strokeHaloText(`AS${record.asn}`, point.x, point.y - 6, "#d9ebf2", '600 9px Consolas, "Cascadia Mono", monospace');
        strokeHaloText(tag, point.x, point.y + 4, "#8fb2c2", '600 7.5px Consolas, "Cascadia Mono", monospace');
        const cleanCaida = firstSegment(record.caida_organization, "[");
        if (rx >= 40 && cleanCaida) {
          strokeHaloText(truncate(cleanCaida, 16), point.x, point.y + 15, "#a6c0cc", '500 8px "Segoe UI", sans-serif');
        }
      }
      ctx.restore();
      return;
    }

    if (!state.toggles.asnCards || scale < 0.56) {
      const r = Math.max(13, Math.min(25, 22 * scale));
      ctx.fillStyle = "rgba(8,11,12,.92)";
      ctx.strokeStyle = hex(record.color, 0.88);
      ctx.lineWidth = isConnectedDaoPeer ? 1.5 : 1.1;
      ctx.beginPath();
      ctx.arc(point.x, point.y, r, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
      if (r >= 11) {
        ctx.fillStyle = "#e6f2ec";
        ctx.font = '600 8px Consolas, "Cascadia Mono", monospace';
        const shortTxt = unres ? truncate(record.dao_organization || "NO ASN", 6) : `AS${record.asn}`;
        ctx.fillText(shortTxt, point.x, point.y + 3);
      }
      ctx.restore();
      return;
    }

    const cardW = 184;
    const cardH = 52;
    ctx.fillStyle = "rgba(8,11,12,.94)";
    ctx.strokeStyle = isSel ? "#ffffff" : hex(record.color, isConnectedDaoPeer ? 0.98 : 0.86);
    ctx.lineWidth = (isSel || isConnectedDaoPeer) ? 1.75 : 1.1;
    const xpState = record.xpanse_state || "dao";
    if (["not_in_xpanse", "xpanse_incomplete", "xpanse_owned_range_miss"].includes(xpState)) {
      ctx.strokeStyle = xpState === "xpanse_incomplete" ? "#909faa" : "#d96b66";
      ctx.lineWidth = Math.max(1.7, ctx.lineWidth);
      ctx.setLineDash([5, 3]);
    } else if (unres) ctx.setLineDash([5, 3]);
    ctx.beginPath();
    ctx.roundRect(point.x - cardW / 2, point.y - cardH / 2, cardW, cardH, 6);
    ctx.fill();
    ctx.stroke();
    ctx.setLineDash([]);

    const peerTier = dao && !isSel ? daoPeerTierWithSelected(record.asn) : 0;
    const hasDrift = Number(record.asn_drift_count || 0) > 0;
    if (xpState === "not_in_xpanse") {
      ctx.fillStyle = "#f4938d";
      ctx.font = '600 9.5px Consolas, "Cascadia Mono", monospace';
      ctx.fillText(unres ? "⚠ NOT IN XPANSE" : `⚠ AS${record.asn} · NO MATCH`, point.x, point.y - 12);
      ctx.fillStyle = "#ffd5d2";
      ctx.font = '600 9px "Segoe UI", sans-serif';
      ctx.fillText("NOT FOUND · CHECKED SCOPE", point.x, point.y + 2);
    } else if (xpState === "xpanse_owned_range_miss") {
      ctx.fillStyle = "#f4938d";
      ctx.font = '600 9.5px Consolas, monospace';
      ctx.fillText(unres ? "NO PUBLIC ORIGIN ASN" : `AS${record.asn} · LOADED IPs`, point.x, point.y - 12, cardW - 10);
      ctx.fillStyle = "#ffd5d2";
      ctx.font = '600 9px "Segoe UI", sans-serif';
      ctx.fillText("NOT FOUND IN XPANSE", point.x, point.y + 2, cardW - 10);
      ctx.fillText("ASSET CHECK TIMED OUT", point.x, point.y + 14, cardW - 10);
    } else if (xpState === "xpanse_incomplete") {
      ctx.fillStyle = "#a4b1bc";
      ctx.font = '600 9.5px Consolas, monospace';
      ctx.fillText(unres ? "NO PUBLIC ORIGIN ASN" : `AS${record.asn} · REVIEW`, point.x, point.y - 12);
      ctx.fillStyle = "#c8d2da";
      ctx.font = '600 9px "Segoe UI", sans-serif';
      ctx.fillText("XPANSE LOOKUP INCOMPLETE", point.x, point.y + 2);
    } else if (xpState === "xpanse_unknown") {
      ctx.fillStyle = "#f2c46d";
      ctx.font = '600 9.5px Consolas, "Cascadia Mono", monospace';
      ctx.fillText(unres ? "IN XPANSE · NO ASN" : `${peerTier === 1 ? "★ " : ""}AS${record.asn} · IN XPANSE`, point.x, point.y - 12);
      ctx.fillStyle = "#fae3b4";
      ctx.font = '600 9px "Segoe UI", sans-serif';
      ctx.fillText("DAO: Unknown (In Xpanse)", point.x, point.y + 2);
    } else {
      ctx.fillStyle = peerTier === 1 ? "#c8f7e9" : (peerTier === 2 ? "#fce2b1" : (peerTier === 3 ? "#cdebf7" : (hasDrift ? "#f3be6b" : record.color)));
      ctx.font = '600 9.5px Consolas, "Cascadia Mono", monospace';
      const peerPrefix = peerTier === 1 ? "★ DAO PEER · " : (peerTier === 2 ? "◆ TRANSIT DAO · " : (peerTier === 3 ? "◇ 2-HOP DAO · " : ""));
      const driftSuffix = hasDrift && !peerPrefix ? " · ⚡ DRIFT" : "";
      const topTitle = unres ? "NO ASN · UNROUTED" : `${peerPrefix}AS${record.asn}${driftSuffix}`;
      ctx.fillText(topTitle, point.x, point.y - 12);
      const daoLine = xpState === "unchecked" ? "Not checked" : `DAO: ${truncate(record.dao_organization || "Assigned", 22)}`;
      ctx.fillStyle = "#f0f5f1";
      ctx.font = '600 9.5px "Segoe UI", sans-serif';
      ctx.fillText(daoLine, point.x, point.y + 2);
    }

    const cleanCaida = unres
      ? "Unannounced / No BGP ASN"
      : `CAIDA: ${truncate(firstSegment(record.caida_organization, "["), 21)}`;
    ctx.fillStyle = "#9ab2a8";
    ctx.font = '500 9px Consolas, "Cascadia Mono", monospace';
    ctx.fillText(cleanCaida, point.x, point.y + 16);

    ctx.restore();
  }

  function drawEnvironment(env) {
    if (state.level === "asn" || !isEnvVisible(env)) return;
    const asnRec = asnByNumber.get(env.asn);
    const pt = project(environmentPoint(env));
    const devs = devicesByEnv.get(env.id) || [];
    const scale = pt.q * state.zoom;
    const innerWorld = state.level === "device" ? envInnerRingRadius(devs.length) : 0;
    const r = state.level === "device" ? Math.max(16, (innerWorld + 14) * scale + 6) : Math.max(12, 18 * scale);

    ctx.save();
    ctx.globalAlpha = selectedAlpha("asn", asnRec);
    const eCol = envProviderColor(env.provider);
    ctx.fillStyle = hex(eCol, 0.12);
    ctx.strokeStyle = hex(eCol, 0.78);
    ctx.lineWidth = 0.95;
    ctx.beginPath();
    ctx.arc(pt.x, pt.y, r + 7, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();

    if (state.toggles.envLabels) {
      ctx.fillStyle = "rgba(214, 226, 220, 0.88)";
      ctx.font = '8.5px Consolas, "Cascadia Mono", monospace';
      ctx.textAlign = "center";
      ctx.fillText(env.label, pt.x, pt.y + r + 18);
    }
    if (state.level === "env" && state.toggles.envTotals) {
      ctx.fillStyle = "rgba(149, 165, 159, 0.85)";
      ctx.font = '8px Consolas, "Cascadia Mono", monospace';
      ctx.textAlign = "center";
      ctx.fillText(`${devs.length} devices`, pt.x, pt.y + r + 29);
    }
    ctx.restore();
  }

  function drawDevicesLayer() {
    deviceHitAreas = [];
    if (state.level !== "device") return;
    const pendingLabels = [];

    for (const env of data.environments) {
      if (!isEnvVisible(env)) continue;
      const asnRec = asnByNumber.get(env.asn);

      const devs = (devicesByEnv.get(env.id) || []).filter(
        (d) => (d.device_type !== "router" || state.toggles.routers) &&
               (d.device_type !== "firewall" || state.toggles.firewalls) &&
               (d.device_type !== "server" || state.toggles.servers)
      );
      if (!devs.length) continue;

      const envCenter = project(environmentPoint(env));
      const baseAlpha = selectedAlpha("asn", asnRec);

      devs.forEach((dev, i) => {
        const pt = project(devicePoint(dev, i, devs.length));
        const scale = pt.q * state.zoom;
        const rad = Math.max(3.6, Math.min(8.5, 5.8 * scale));
        const isSel = state.selected?.kind === "device" && state.selected.id === dev.id;
        const isHov = state.hoveredDeviceId === dev.id;
        const active = isSel || isHov;

        deviceHitAreas.push({ id: dev.id, asn: dev.asn, x: pt.x, y: pt.y, r: Math.max(7, rad + 3) });

        ctx.save();
        ctx.globalAlpha = baseAlpha;
        ctx.strokeStyle = hex(dev.asn_color, 0.14);
        ctx.lineWidth = 0.75;
        ctx.beginPath();
        ctx.moveTo(envCenter.x, envCenter.y);
        ctx.lineTo(pt.x, pt.y);
        ctx.stroke();

        const halo = ctx.createRadialGradient(pt.x, pt.y, 0.5, pt.x, pt.y, rad * (active ? 2.4 : 1.7));
        halo.addColorStop(0, hex(dev.asn_color, active ? 0.28 : 0.11));
        halo.addColorStop(1, hex(dev.asn_color, 0.0));
        ctx.fillStyle = halo;
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, rad * (active ? 2.4 : 1.7), 0, Math.PI * 2);
        ctx.fill();

        ctx.fillStyle = hex(dev.asn_color, active ? 0.34 : 0.16);
        ctx.strokeStyle = isSel ? "#ffffff" : hex(dev.asn_color, active ? 0.95 : 0.62);
        ctx.lineWidth = active ? 1.45 : 1.05;

        if (dev.device_type === "router") {
          ctx.beginPath();
          ctx.arc(pt.x, pt.y, rad, 0, Math.PI * 2);
          ctx.fill();
          ctx.stroke();
        } else if (dev.device_type === "firewall") {
          ctx.beginPath();
          ctx.roundRect(pt.x - rad, pt.y - rad, rad * 2, rad * 2, Math.max(1.5, rad * 0.28));
          ctx.fill();
          ctx.stroke();
        } else {
          const dr = rad * 1.18;
          ctx.beginPath();
          ctx.moveTo(pt.x, pt.y - dr);
          ctx.lineTo(pt.x + dr, pt.y);
          ctx.lineTo(pt.x, pt.y + dr);
          ctx.lineTo(pt.x - dr, pt.y);
          ctx.closePath();
          ctx.fill();
          ctx.stroke();
        }

        ctx.fillStyle = hex(dev.asn_color, active ? 0.90 : 0.50);
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, active ? 1.5 : 1.0, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();

        bp88DrawDevice(dev, pt, rad, baseAlpha);

        if (active || state.zoom >= 0.35) {
          const lines = [];
          const distinctHost = Boolean(dev.hostname && dev.hostname.toLowerCase() !== dev.ip.toLowerCase());
          if (state.toggles.hostname && distinctHost) lines.push(dev.hostname);
          if (state.toggles.ip || (state.toggles.hostname && !distinctHost)) lines.push(dev.ip);
          if (state.toggles.iface) lines.push(dev.interface);
          if (state.toggles.prefix) lines.push(dev.prefix);
          if (lines.length) {
            pendingLabels.push({ x: pt.x + rad + 6, y: pt.y - 2, lines, alpha: baseAlpha, active, device: dev });
          }
        }
      });
    }

    for (const lbl of pendingLabels) {
      ctx.save();
      ctx.globalAlpha = lbl.alpha * (lbl.active ? 1.0 : 0.86);
      ctx.font = (lbl.active ? "600 " : "500 ") + '8.5px Consolas, "Cascadia Mono", monospace';
      ctx.textAlign = "left";
      ctx.lineJoin = "round";
      ctx.strokeStyle = "rgba(8, 10, 11, 0.82)";
      ctx.lineWidth = 2.6;
      ctx.fillStyle = lbl.active ? "#ffffff" : "#dce6e0";
      lbl.lines.forEach((ln, li) => {
        const ty = lbl.y + li * 10;
        ctx.strokeText(ln, lbl.x, ty);
        ctx.fillText(ln, lbl.x, ty);
        if (bp88On) bp886Block(lbl.x - 3, ty - 12, ctx.measureText(ln).width + 6, 17);
        if (ln === lbl.device.ip) {
          const hit = {id: lbl.device.id, asn: lbl.device.asn, x: lbl.x, y: ty, w: ctx.measureText(ln).width};
          bp882IpLabels.push(hit);
        }
      });
      ctx.restore();
    }
  }

  // BiGPerm 8.8.0: read-only paint layer. The Loaded IPs panel owns the cache
  // and all provider access. Draw only exact matches to existing device nodes.
  const bp88Toggle = $("#bp88ShodanLayer");
  const bp88Status = $("#bp88ShodanLayerStatus");
  const bp88Color = "#d7b2ff";
  const bp882PaintQueue = [], bp882IpLabels = [];
  let bp88On = false, bp88Snapshot, bp88Topology, bp88Matched = new Set();
  let bp88ByAsn = new Map(), bp88Hits = [], bp88FrameData, bp88FrameSnapshot;
  bp88Toggle.addEventListener("click", () => {
    bp88On = !bp88On;
    bp88Toggle.setAttribute("aria-pressed", String(bp88On));
    bp88Toggle.querySelector("[data-bp88-state]").textContent = bp88On ? "On" : "Off";
    bp88Status.hidden = !bp88On;
    bp88Hits = [];
  });

  // Device badges summarize existing Shodan results, never trigger lookups.
  const bp886Occupied = [];
  const bp886WidthCache = new Map();
  const bp886Contains = (b, x, y) => x >= b.x && x <= b.x + b.w && y >= b.y && y <= b.y + b.h;

  function bp886Block(x, y, w, h) {
    if (x + w >= 0 && x <= width && y + h >= 0 && y <= height) {
      bp886Occupied.push({x, y, w, h});
    }
  }

  function bp886DeviceLabel({ports, services}) {
    const p = ports === null ? "" : `${ports} ${ports === 1 ? "port" : "ports"} · `;
    return `Shodan · ${p}${services} ${services === 1 ? "service" : "services"}`;
  }

  function bp886PaintDeviceBadges() {
    if (!bp88On || state.level !== "device" || !bp88Hits.length) return;
    // Bucket occupied regions by screen position so crowded maps don't require
    // a scan of every plotted device and label for each placement attempt.
    const grid = new Map(), cell = 64;
    function cells(b, fn) {
      const x0 = Math.max(0, Math.floor(b.x / cell));
      const y0 = Math.max(0, Math.floor(b.y / cell));
      const x1 = Math.min(Math.floor(width / cell), Math.floor((b.x + b.w) / cell));
      const y1 = Math.min(Math.floor(height / cell), Math.floor((b.y + b.h) / cell));
      for (let y = y0; y <= y1; y++) for (let x = x0; x <= x1; x++) {
        if (fn(`${x}:${y}`)) return true;
      }
      return false;
    }
    function reserve(b) {
      cells(b, key => {
        if (!grid.has(key)) grid.set(key, []);
        grid.get(key).push(b);
      });
    }
    function fits(b) {
      if (b.x < 4 || b.y < 4 || b.x + b.w > width - 4 || b.y + b.h > height - 4) return false;
      return !cells(b, key => grid.get(key)?.some(o =>
        b.x < o.x + o.w && b.x + b.w > o.x && b.y < o.y + o.h && b.y + b.h > o.y));
    }
    bp886Occupied.forEach(reserve);
    // Assign space to the selected device first, otherwise use foreground order.
    const selected = state.selected?.kind === "device" ? state.selected.id : null;
    const shown = new Set();
    const queue = bp882PaintQueue.slice().reverse();
    const selectedItem = selected != null ? queue.find(item => item.device.id === selected) : null;
    const paint = ({device, point, radius, alpha}) => {
      if (shown.has(device.ip) || !bp886Contains({x: 0, y: 0, w: width, h: height}, point.x, point.y)) return;
      const counts = window.bigpermShodanView88?.deviceCounts?.(device.ip);
      if (!counts) return;
      const label = bp886DeviceLabel(counts);
      let w = bp886WidthCache.get(label);
      if (w === undefined) {
        if (bp886WidthCache.size >= 256) bp886WidthCache.clear();
        w = Math.ceil(ctx.measureText(label).width) + 16;
        bp886WidthCache.set(label, w);
      }
      const h = 19, gap = radius + 24;
      const choices = [
        {x: point.x - gap - w, y: point.y - h / 2},
        {x: point.x - w / 2, y: point.y - gap - h},
        {x: point.x - w / 2, y: point.y + gap},
        {x: point.x + gap, y: point.y - h / 2},
      ];
      const rect = choices.map(({x, y}) => ({x, y, w, h})).find(fits);
      if (!rect) return; // Keep the ring and diamond if there's no room for the count.
      const {x, y} = rect;
      ctx.globalAlpha = Math.max(.38, alpha);
      ctx.fillStyle = "#2c1d3b";
      ctx.strokeStyle = "#ba96dd";
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.roundRect(x, y, w, h, 5);
      ctx.fill();
      ctx.stroke();
      ctx.fillStyle = "#f3e6ff";
      ctx.fillText(label, x + 8, y + h / 2 + .5);
      reserve({x: x - 3, y: y - 3, w: w + 6, h: h + 6});
      shown.add(device.ip);
      // Honor the existing press/release and stale-snapshot checks for markers.
      bp88Hits.push({rect, ip: device.ip, id: device.id, asn: device.asn});
    };
    ctx.save();
    ctx.font = '600 11px "Segoe UI", sans-serif';
    ctx.textAlign = "left";
    ctx.textBaseline = "middle";
    if (selectedItem) paint(selectedItem);
    for (const item of queue) if (item !== selectedItem) paint(item);
    ctx.restore();
  }

  function bp88BeginFrame() {
    bp88Hits = [];
    bp886Occupied.length = 0;
    bp882PaintQueue.length = 0;
    bp882IpLabels.length = 0;
    if (!bp88On) return;
    const snapshot = window.bigpermShodanView88?.observations();
    bp88FrameData = data;
    bp88FrameSnapshot = snapshot;
    // Camera movement does not repeat the inventory join or use a network API.
    if (snapshot !== bp88Snapshot || data !== bp88Topology) {
      bp88Snapshot = snapshot;
      bp88Topology = data;
      bp88Matched = new Set();
      bp88ByAsn = new Map();
      if (snapshot?.length) {
        const positives = new Set(snapshot);
        for (const device of data.devices) {
          if (!positives.has(device.ip)) continue;
          bp88Matched.add(device.ip);
          if (!bp88ByAsn.has(device.asn)) bp88ByAsn.set(device.asn, new Set());
          // Multiple interfaces for one address must not inflate the ASN count.
          bp88ByAsn.get(device.asn).add(device.ip);
        }
      }
    }
    const note = !snapshot?.length ? "No historical observations cached for loaded IPs in this tab."
      : !bp88Matched.size ? "Cached observations do not match a device on this map. See Loaded IPs."
      : state.level === "env" ? "Switch to ASNs or Devices to see markers."
      : `Historical only · ${bp88Matched.size} matched ${bp88Matched.size === 1 ? "IP" : "IPs"}. Unmarked does not mean unexposed.`;
    if (bp88Status.textContent !== note) bp88Status.textContent = note;
  }

  function bp88DrawAsn(rec) {
    if (!bp88On || state.level !== "asn") return;
    const count = bp88ByAsn.get(rec.asn)?.size;
    if (!count) return;
    const { point, scale } = asnGeometry(rec.asn);
    const half = state.toggles.asnCards && scale >= 0.56 ? 26 : Math.max(13, Math.min(25, 22 * scale));
    const x = point.x, y = point.y - half - 15;
    if (x < 0 || x > width || y < 0 || y > height) return;
    ctx.save();
    ctx.globalAlpha = Math.max(.38, selectedAlpha("asn", rec));
    ctx.font = '700 11px Consolas, "Cascadia Mono", monospace';
    const label = `SHODAN ${count}`;
    const w = Math.max(70, ctx.measureText(label).width + 19);
    ctx.fillStyle = "#37214f";
    ctx.beginPath();
    ctx.roundRect(x - w / 2, y - 10, w, 20, 8);
    ctx.strokeStyle = "#120c1b";
    ctx.lineWidth = 5;
    ctx.stroke();
    ctx.fill();
    ctx.strokeStyle = bp88Color;
    ctx.lineWidth = 1.75;
    ctx.stroke();
    ctx.fillStyle = "#fff3ff";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(label, x, y + .5);
    ctx.restore();
  }

  function bp88DrawDevice(device, point, radius, alpha) {
    if (!bp88On) return;
    const extent = radius + (bp88Matched.has(device.ip) ? 19 : 4);
    bp886Block(point.x - extent, point.y - extent, 2 * extent, 2 * extent);
    if (!bp88Matched.has(device.ip)) return;
    bp882PaintQueue.push({device, point, radius, alpha});
  }

  function bp882PaintDeviceMarker({device, point, radius, alpha}) {
    if (point.x < -28 || point.x > width + 28 || point.y < -28 || point.y > height + 28) return;
    // A double-stroked ring plus a diamond remains legible against orbits and
    // does not replace the underlying router, firewall or server silhouette.
    const ring = radius + 6;
    const x = point.x - (ring + 5) * .72, y = point.y - (ring + 5) * .72;
    ctx.save();
    ctx.globalAlpha = Math.max(.38, alpha);
    ctx.beginPath();
    ctx.arc(point.x, point.y, ring, 0, Math.PI * 2);
    ctx.strokeStyle = "#160e22";
    ctx.lineWidth = 5;
    ctx.stroke();
    ctx.strokeStyle = bp88Color;
    ctx.lineWidth = 2.4;
    ctx.stroke();
    ctx.beginPath();
    ctx.moveTo(x, y - 5.5);
    ctx.lineTo(x + 5.5, y);
    ctx.lineTo(x, y + 5.5);
    ctx.lineTo(x - 5.5, y);
    ctx.closePath();
    ctx.strokeStyle = "#160e22";
    ctx.lineWidth = 3;
    ctx.stroke();
    ctx.fillStyle = "#eee0ff";
    ctx.fill();
    ctx.restore();
    bp88Hits.push({x, y, ip: device.ip, id: device.id, asn: device.asn});
  }

  function bp88MarkerAt(mx, my) {
    if (!bp88On || state.level !== "device" || !bp88Hits.length || bp88FrameData !== data ||
        bp88FrameSnapshot !== window.bigpermShodanView88?.observations()) return null;
    for (let i = bp88Hits.length - 1; i >= 0; i--) {
      const marker = bp88Hits[i];
      if (marker.rect ? bp886Contains(marker.rect, mx, my)
          : Math.hypot(mx - marker.x, my - marker.y) <= 9) return marker;
    }
    return null;
  }

  // The panel owns the cache and renders its own sanitized, display-only data.
  // The map holds no secret, provider payload, or independent result cache.
  function bp882UpdateDossier() {
    const target = $("#bp882ShodanDossierBody");
    if (!target || state.selected?.kind !== "device") return;
    const device = devById.get(state.selected.id);
    if (device && target.dataset.ip === device.ip &&
        window.bigpermShodanView88?.renderCached(target, device.ip)) return;
    target.textContent = "No result cached for this IP in this tab. Use its magnifying glass in Loaded IPs to check.";
  }
  window.addEventListener("bigperm:shodan-cache-882", bp882UpdateDossier);

  function bp882AddDossier(facts, dev) {
    const section = document.createElement("section");
    section.className = "full bp882-shodan-dossier";
    section.id = "bp882ShodanDossier";
    const label = document.createElement("h3");
    label.textContent = "Shodan · historical observations";
    const body = document.createElement("div");
    body.id = "bp882ShodanDossierBody";
    body.dataset.ip = dev.ip;
    section.append(label, body);
    facts.appendChild(section);
    bp882UpdateDossier();
  }

  window.bigpermMap882 = Object.freeze({
    focusIp(ip) {
      // Use a stable exact match; keep the current device when the same IP
      // belongs to multiple plotted records. Never fall back to a range or ASN.
      const current = state.selected?.kind === "device" ? devById.get(state.selected.id) : null;
      const dev = current?.ip === ip ? current : data.devices.find(d => d.ip === ip);
      const env = dev && envById.get(dev.environment_id);
      const asn = dev && asnByNumber.get(dev.asn);
      if (!dev || !env || !asn || aggregateMode()) {
        toast("No exact device node for this IP on the current map.");
        return false;
      }
      const option = {router:"routers", firewall:"firewalls", server:"servers"}[dev.device_type];
      if (option) state.toggles[option] = true;
      state.toggles.ip = true;
      if (!isAsnVisible(asn) && state.peerMode === "dao_only") state.peerMode = "fanout";
      if (state.query && !matchesQuery(asn)) {
        state.query = "";
        const find = $("#findInput");
        if (find) find.value = "";
      }
      // Pause rotation while centering the node. Use the existing Devices
      // focus path (camera, provider filter, synchronized controls, selection).
      state.auto = false;
      state.hoveredDeviceId = null;
      state.disabledProviders.delete(providerKey(env.provider));
      focusDeviceById(dev.id, ip);
      return true;
    }
  });

  let lastDraw = 0;
  function render(ts) {
    if (aggregateMode() && ts - lastDraw < 28) {
      requestAnimationFrame(render);
      return;
    }
    lastDraw = ts;
    if (state.auto && !state.drag) state.yaw += 0.0014;

    bp88BeginFrame();
    field();
    organizationHitAreas = [];

    const visAsns = data.asns.filter(isAsnVisible);
    if (!visAsns.length) {
      deviceHitAreas = [];
      satelliteHitAreas = [];
      ctx.fillStyle = "#dce8e1";
      ctx.font = '600 13px Consolas, "Cascadia Mono", monospace';
      ctx.textAlign = "center";
      ctx.fillText("NO INVENTORY LOADED", width * 0.53, height * 0.50);
      ctx.fillStyle = "#8fa19a";
      ctx.font = '10px Consolas, "Cascadia Mono", monospace';
      ctx.fillText("SELECT ⇧ ON THE RIGHT TO IMPORT A LOCAL CSV OR JSON INVENTORY", width * 0.53, height * 0.50 + 22);
      ctx.textAlign = "left";
      requestAnimationFrame(render);
      return;
    }

    data.edges.filter((e) => e.tier === "external").forEach(drawLink);
    drawFanoutSatelliteLayer();

    data.organizations.forEach(drawOrganization);
    data.edges.filter((e) => e.tier !== "external").forEach(drawLink);

    const sorted = visAsns
      .map((rec) => ({ rec, pt: project(center(rec.asn)) }))
      .sort((a, b) => {
        if (isDaoAsn(a.rec) !== isDaoAsn(b.rec)) return isDaoAsn(a.rec) ? 1 : -1;
        return b.pt.z - a.pt.z;
      });

    sorted.forEach(({ rec }) => drawOrbit(rec));
    if (state.level !== "asn") {
      data.environments.forEach(drawEnvironment);
    }
    sorted.forEach(({ rec }) => drawCard(rec));
    if (bp88On && state.level === "asn") sorted.forEach(({ rec }) => bp88DrawAsn(rec));
    // Draw live Tier-2 stepping-stone hop chain on top so every hop in the path is crystal clear!
    drawTransitSteppingStonesLayer();

    if (state.level === "device") {
      drawDevicesLayer();
      bp882PaintQueue.forEach(bp882PaintDeviceMarker);
      bp886PaintDeviceBadges();
    } else {
      deviceHitAreas = [];
    }

    requestAnimationFrame(render);
  }

  // ---------------------------------------------------------------------------
  // Hit Detection & Selection Dossier
  // ---------------------------------------------------------------------------
  function hit(mx, my) {
    if (state.level === "device") {
      for (let i = deviceHitAreas.length - 1; i >= 0; i--) {
        const d = deviceHitAreas.at(i);
        if (Math.hypot(mx - d.x, my - d.y) <= d.r) return { kind: "device", id: d.id, asn: d.asn };
      }
    }
    if (state.level === "device") {
      for (let i = bp882IpLabels.length - 1; i >= 0; i--) {
        const label = bp882IpLabels[i];
        if (mx >= label.x - 2 && mx <= label.x + label.w + 2 && my >= label.y - 8 && my <= label.y + 2) {
          return {kind:"device", id:label.id, asn:label.asn};
        }
      }
    }
    if (state.level !== "asn") {
      for (const env of data.environments) {
        if (!isEnvVisible(env)) continue;
        const pt = project(environmentPoint(env));
        if (Math.hypot(mx - pt.x, my - pt.y) <= 22) return { kind: "env", id: env.id, asn: env.asn };
      }
    }
    const vis = data.asns.filter(isAsnVisible);
    for (let i = vis.length - 1; i >= 0; i--) {
      const rec = vis.at(i);
      const g = asnGeometry(rec.asn);
      const isRootCard = rec.role === "root";
      const hitRx = isRootCard ? Math.max(g.rx * 0.72, 92 * Math.min(1, state.zoom + 0.3)) : g.rx;
      const hitRy = isRootCard ? Math.max(g.ry * 0.72, 30) : g.ry;
      const nx = (mx - g.point.x) / hitRx;
      const ny = (my - g.point.y) / hitRy;
      if (nx * nx + ny * ny <= 1.0) return { kind: "asn", asn: rec.asn };
    }
    if (state.peerMode === "fanout") {
      for (let i = satelliteHitAreas.length - 1; i >= 0; i--) {
        const s = satelliteHitAreas.at(i);
        if (Math.hypot(mx - s.x, my - s.y) <= s.r) return { kind: "satellite", asn: s.asn, sat: s.sat };
      }
    }
    for (const area of organizationHitAreas) {
      if (Math.abs(mx - area.x) <= (area.halfW || 85) && Math.abs(my - area.y) <= 13) {
        return { kind: "org", id: area.id };
      }
    }
    return null;
  }

  function addFact(container, label, value, fullWidth = false) {
    const div = document.createElement("div");
    if (fullWidth) div.className = "full";
    const sp = document.createElement("span");
    sp.textContent = label;
    const st = document.createElement("strong");
    st.textContent = value;
    div.append(sp, st);
    container.appendChild(div);
  }

  function activateDossierTab(which) {
    const isNb = which === "neighbors";
    $("#tabNeighborsBtn").classList.toggle("active", isNb);
    $("#tabRangesBtn").classList.toggle("active", !isNb);
    $("#neighborsSection").hidden = !isNb;
    $("#rangesSection").hidden = isNb;
  }

  async function select(target) {
    if (target?.kind === "satellite") {
      state.hoveredSatAsn = target.asn;
      activateDossierTab("neighbors");
      $("#nbFilterInput").value = String(target.asn);
      renderNeighborsList();
      const orgTxt = firstSegment(target.sat?.caida_organization, "[");
      toast(`AS${target.asn} · ${orgTxt || "Single-ASN peer"} (use + Pin in list to pin globally)`);
      return;
    }

    state.selected = target;
    state.hoverHighlight = null;
    fanoutSatellites = [];
    transitPeersCache = [];
    bridgePeersCache = [];
    const dossier = $("#dossier");
    if (!target) {
      dossier.classList.remove("show");
      $("#legend").classList.remove("shifted");
      renderStatus();
      return;
    }

    const facts = $("#facts");
    facts.replaceChildren();
    $("#legend").classList.add("shifted");

    if (target.kind === "env") {
      const env = envById.get(target.id);
      if (!env) return;
      const devs = devicesByEnv.get(env.id) || [];
      const fws = devs.filter((d) => d.device_type === "firewall").length;
      const rtrs = devs.filter((d) => d.device_type === "router").length;
      const srvs = devs.filter((d) => d.device_type === "server").length;
      $("#dkind").textContent = "Cloud / Hosting Environment";
      $("#dtitle").textContent = env.label;
      addFact(facts, "Provider", env.provider.toUpperCase());
      addFact(facts, "Region / Geo", env.region || "N/A");
      addFact(facts, "Parent ASN", isUnresolvedAsn(env.asn) ? "Unrouted Block" : `AS${env.asn}`);
      addFact(facts, "Hosts Breakdown", `${srvs} srv · ${fws} fw · ${rtrs} rtr`);
      $("#asnTabsWrap").hidden = true;
      dossier.classList.add("show");
      renderStatus();
      return;
    }

    if (target.kind === "device") {
      const dev = devById.get(target.id);
      if (!dev) return;
      const asnRec = asnByNumber.get(dev.asn);
      const envObj = envById.get(dev.environment_id);
      $("#dkind").textContent = dev.device_type === "firewall"
        ? "Xpanse Firewall / VPN"
        : (dev.device_type === "server" ? "Xpanse Server / Application Host" : "Xpanse Router / Network Device");
      $("#dtitle").textContent = dev.hostname;

      const backWrap = document.createElement("div");
      backWrap.className = "full";
      const backBtn = document.createElement("button");
      backBtn.type = "button";
      backBtn.className = "back-asn-btn";
      backBtn.textContent = isUnresolvedAsn(dev.asn)
        ? `← Back to ${asnRec?.dao_organization || "DAO"} ranges`
        : `← Back to AS${dev.asn} ranges`;
      backBtn.onclick = async () => {
        activateDossierTab("ranges");
        await select({ kind: "asn", asn: dev.asn });
      };
      backWrap.appendChild(backBtn);
      facts.appendChild(backWrap);

      addFact(facts, "IP / Subnet", `${dev.ip} (${dev.prefix})`, true);
      addFact(facts, "Parent ASN", isUnresolvedAsn(dev.asn) ? `No ASN · ${asnRec?.dao_organization || dev.organization}` : `AS${dev.asn} · ${asnRec?.dao_organization || dev.organization}`, true);
      addFact(facts, "Environment", envObj ? envObj.label : dev.provider.toUpperCase());
      addFact(facts, Object.hasOwn(dev.details || {}, "Observed Services") ? "Xpanse service summary" : "Services", dev.interface);
      bp882AddDossier(facts, dev);
      if (dev.details && typeof dev.details === "object") {
        for (const [dk, dv] of Object.entries(dev.details)) {
          addFact(facts, dk === "Observed Services" ? "Xpanse observed services" : dk, String(dv), true);
        }
      }
      $("#asnTabsWrap").hidden = true;
      dossier.classList.add("show");
      renderStatus();
      return;
    }

    if (target.kind === "org") {
      const org = orgById.get(target.id);
      if (!org) return;
      $("#dkind").textContent = org.source === "dao" ? "DAO constellation" : "External BGP group";
      $("#dtitle").textContent = org.name;
      addFact(facts, "Member nodes", String(org.members.length));
      addFact(facts, "Hierarchy", org.source.toUpperCase());
      $("#asnTabsWrap").hidden = true;
      dossier.classList.add("show");

      if (org.source === "dao" && org.members.length) {
        const peerMap = new Map();
        await Promise.all(org.members.filter((m) => !isUnresolvedAsn(m)).slice(0, 24).map(async (mAsn) => {
          try {
            const p = await api(`/api/neighbors?asn=${encodeURIComponent(mAsn)}`);
            peerMap.set(mAsn, p.neighbors || []);
          } catch { /* ignore */ }
        }));
        buildFanoutSatellitesForAnchor(org.members, peerMap);
        addFact(facts, "Orbital fan-out", `${fanoutSatellites.length} single-ASN satellites`, true);
      }
      renderStatus();
      return;
    }

    const rec = asnByNumber.get(target.asn);
    if (!rec) return;

    const dao = isDaoAsn(rec);
    const unres = isUnresolvedAsn(rec.asn);
    $("#dkind").textContent = rec.xpanse_state === "not_in_xpanse"
      ? "Not found in Xpanse (checked scope)" /* BiGPerm 8.5.6 cursor-scoped Xpanse verification */
      : rec.xpanse_state === "xpanse_unknown"
        ? "● IN XPANSE — DAO Tagged 'Unknown'"
        : rec.xpanse_state === "xpanse_owned_range_miss"
          ? "Not found in Xpanse · loaded IPs; asset check timed out"
        : rec.xpanse_state === "xpanse_incomplete"
          ? "Xpanse lookup incomplete"
        : rec.xpanse_state === "unchecked"
          ? "Uploaded ASN · Xpanse not checked"
          : unres
            ? "★ DAO Range (No Public BGP ASN)"
            : dao
              ? "★ DAO-recognized ASN"
              : rec.role === "pinned"
                ? "Pinned External BGP Peer"
                : "External BGP Shared Bridge";
    $("#dtitle").textContent = unres
      ? `No ASN · ${rec.dao_organization || "Unassigned"}`
      : `AS${rec.asn} · ${rec.asn_name}`;
    addFact(facts, "DAO", rec.dao_organization || "External BGP (outside DAO)", true);
    addFact(facts, "CAIDA", rec.caida_organization || "Not loaded", true);
    addFact(facts, "Local IPs", rec.inventory.ip_count.toLocaleString());
    addFact(facts, "DAO Peers (1h/Path/Br)", `${rec.dao_neighbor_count || 0} / ${rec.transit_dao_count || 0} / ${rec.bridge_dao_count || 0}`);
    if (rec.asn_drift_count > 0) {
      addFact(facts, `⚡ ASN Drift (${rec.asn_drift_count})`, rec.asn_drift_note || "Live RIPE RIS differs from Xpanse", true);
    }

    $("#nbFilterInput").value = "";
    $("#nbCount").textContent = String(rec.neighbor_count);
    $("#rngCount").textContent = String(rec.inventory.records);
    $("#asnTabsWrap").hidden = false;
    if (unres) activateDossierTab("ranges");
    dossier.classList.add("show");

    await Promise.all([loadNeighborsList(rec.asn), loadRangesList(rec.asn, 0)]);
    renderStatus();
  }

  async function loadNeighborsList(asn) {
    const box = $("#neighborsList");
    if (isUnresolvedAsn(asn)) {
      neighborsCache = [];
      transitPeersCache = [];
      bridgePeersCache = [];
      $("#nbCount").textContent = "0";
      $("#nbDaoCount").textContent = "0";
      $("#nbExtCount").textContent = "0";
      box.replaceChildren();
      const p = document.createElement("p");
      p.className = "detail-sub";
      p.textContent = "Range is not announced in public BGP (no ASN neighbors). Inspect the Local ranges tab.";
      box.appendChild(p);
      return;
    }

    box.textContent = "Loading cached RIPE RIS peers…";
    try {
      const payload = await api(`/api/neighbors?asn=${encodeURIComponent(asn)}`);
      neighborsCache = payload.neighbors || [];
      transitPeersCache = payload.transit_dao_peers || [];
      bridgePeersCache = payload.bridge_dao_peers || [];
      $("#nbCount").textContent = String(payload.total || 0);
      $("#nbDaoCount").textContent = String(payload.dao_count || 0);
      $("#nbExtCount").textContent = String(payload.external_count || 0);

      if (state.selected?.kind === "asn" && state.selected.asn === asn) {
        buildFanoutSatellitesForAnchor([asn], new Map([[asn, neighborsCache]]));
      }
      renderNeighborsList();
    } catch {
      neighborsCache = [];
      transitPeersCache = [];
      bridgePeersCache = [];
      fanoutSatellites = [];
      box.textContent = "No neighbor observations loaded.";
    }
  }

  function buildNeighborRow(nb) {
    const isDao = Boolean(nb.dao_recognized || nb.in_inventory);
    const row = document.createElement("div");
    row.className = isDao ? "detail-row dao-peer-row" : "detail-row ext-peer-row";

    row.onmouseenter = () => {
      if (isDao) {
        state.hoverHighlight = { daoAsns: new Set([nb.asn]), carrierAsns: new Set(), chains: [], tier: 1 };
      } else {
        state.hoveredSatAsn = nb.asn;
      }
    };
    row.onmouseleave = () => {
      state.hoverHighlight = null;
      if (state.hoveredSatAsn === nb.asn) state.hoveredSatAsn = null;
    };

    const head = document.createElement("div");
    head.className = "detail-head";

    const leftWrap = document.createElement("div");
    const title = document.createElement("span");
    title.className = "detail-asn";
    title.textContent = `AS${nb.asn} (${nb.type} · ${nb.power})`;
    title.onclick = async () => {
      if (state.peerMode === "dao_only" && !isDao) {
        state.peerMode = "fanout";
        syncControls();
      }
      if (nb.on_map) {
        focusTarget({ kind: "asn", asn: nb.asn });
      } else {
        state.hoveredSatAsn = nb.asn;
        toast(`Highlighted AS${nb.asn} in satellite halo (click + Pin to promote globally)`);
      }
    };
    leftWrap.appendChild(title);

    if (isDao) {
      const badge = document.createElement("span");
      badge.className = "dao-tag";
      badge.textContent = "★ DAO";
      leftWrap.appendChild(badge);
    }

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "row-pin-btn";
    if (isDao) {
      btn.textContent = "DAO Map";
      btn.disabled = true;
    } else if (nb.is_bridge) {
      btn.textContent = `Bridge (${nb.shared_root_count})`;
      btn.disabled = true;
    } else if (nb.pinned) {
      btn.textContent = "Unpin";
      btn.onclick = () => pinAction("unpin", nb.asn);
    } else {
      btn.textContent = "+ Pin";
      btn.onclick = () => pinAction("pin", nb.asn);
    }

    head.append(leftWrap, btn);
    row.appendChild(head);

    if (isDao && nb.dao_organization) {
      const dLine = document.createElement("div");
      dLine.className = "detail-dao-line";
      dLine.textContent = `DAO: ${nb.dao_organization}`;
      row.appendChild(dLine);
    }
    const cLine = document.createElement("div");
    cLine.className = "detail-sub";
    cLine.textContent = `${isDao ? "CAIDA" : "External BGP · CAIDA"}: ${nb.caida_organization}`;
    row.appendChild(cLine);

    return row;
  }

  function renderNeighborsList() {
    const box = $("#neighborsList");
    box.replaceChildren();
    const q = ($("#nbFilterInput").value || "").trim().toLowerCase();

    const matchText = (asnVal, daoStr, caidaStr, extraStr = "") => {
      if (!q) return true;
      return (
        `as${asnVal}`.includes(q) ||
        String(asnVal).includes(q) ||
        (daoStr || "").toLowerCase().includes(q) ||
        (caidaStr || "").toLowerCase().includes(q) ||
        (extraStr || "").toLowerCase().includes(q)
      );
    };

    const showDao = state.nbScope !== "ext";
    const showExt = state.nbScope !== "dao";

    const daoDirectRows = showDao
      ? neighborsCache.filter((n) => (n.dao_recognized || n.in_inventory) && matchText(n.asn, n.dao_organization, n.caida_organization))
      : [];
    const daoTransitRows = showDao
      ? transitPeersCache.filter((t) => matchText(t.asn, t.dao_organization, t.caida_organization, t.path_text))
      : [];
    const daoBridgeRows = showDao
      ? bridgePeersCache.filter((b) => matchText(b.asn, b.dao_organization, b.caida_organization, b.via_text))
      : [];
    const extRows = showExt
      ? neighborsCache.filter((n) => !(n.dao_recognized || n.in_inventory) && matchText(n.asn, n.dao_organization, n.caida_organization))
      : [];

    if (!daoDirectRows.length && !daoTransitRows.length && !daoBridgeRows.length && !extRows.length) {
      const p = document.createElement("p");
      p.className = "detail-sub";
      p.textContent = (neighborsCache.length || transitPeersCache.length || bridgePeersCache.length)
        ? "No neighbors match active filter."
        : "Click ⇧ -> 2a/2b to fetch & cache BGP peers.";
      box.appendChild(p);
      return;
    }

    if (daoDirectRows.length) {
      const h1 = document.createElement("div");
      h1.className = "peer-group-hdr dao-hdr interactive-hdr";
      h1.title = "Hover to highlight all Tier-1 Direct DAO Peers on map";
      h1.textContent = `★ Tier 1 · Direct DAO Peers (${daoDirectRows.length})`;
      h1.onmouseenter = () => {
        state.hoverHighlight = { daoAsns: new Set(daoDirectRows.map((r) => r.asn)), carrierAsns: new Set(), chains: [], tier: 1 };
      };
      h1.onmouseleave = () => { state.hoverHighlight = null; };
      box.appendChild(h1);
      daoDirectRows.forEach((nb) => box.appendChild(buildNeighborRow(nb)));
    }

    if (daoTransitRows.length) {
      const h2 = document.createElement("div");
      h2.className = "peer-group-hdr transit-hdr interactive-hdr";
      h2.title = "Hover to project & highlight all Tier-2 Multi-Hop Stepping-Stone Chains on map";
      h2.textContent = `◆ Tier 2 · Transit-Path DAO Peers (${daoTransitRows.length})`;
      h2.onmouseenter = () => {
        const cSet = new Set();
        const allChains = [];
        daoTransitRows.forEach((r) => {
          (r.via_asns || []).forEach((v) => cSet.add(v));
          if (Array.isArray(r.chain_hops) && r.chain_hops.length >= 2) allChains.push(r.chain_hops);
        });
        state.hoverHighlight = { daoAsns: new Set(daoTransitRows.map((r) => r.asn)), carrierAsns: cSet, chains: allChains, tier: 2 };
      };
      h2.onmouseleave = () => { state.hoverHighlight = null; };
      box.appendChild(h2);

      for (const tp of daoTransitRows) {
        const row = document.createElement("div");
        row.className = "detail-row transit-peer-row";
        row.onmouseenter = () => {
          const chains = Array.isArray(tp.chain_hops) && tp.chain_hops.length >= 2 ? [tp.chain_hops] : [];
          state.hoverHighlight = { daoAsns: new Set([tp.asn]), carrierAsns: new Set(tp.via_asns || []), chains, tier: 2 };
        };
        row.onmouseleave = () => { state.hoverHighlight = null; };
        row.onclick = () => focusTarget({ kind: "asn", asn: tp.asn });

        const head = document.createElement("div");
        head.className = "detail-head";
        const left = document.createElement("div");
        const title = document.createElement("span");
        title.className = "detail-asn";
        title.textContent = `AS${tp.asn}`;
        const tag = document.createElement("span");
        tag.className = "transit-tag";
        tag.textContent = `◆ ${tp.hop_count}-HOP PATH`;
        left.append(title, tag);
        head.appendChild(left);
        row.appendChild(head);

        const dLine = document.createElement("div");
        dLine.className = "detail-dao-line";
        dLine.textContent = `DAO: ${tp.dao_organization}`;
        const pLine = document.createElement("div");
        pLine.className = "detail-sub";
        pLine.textContent = `Route: ${tp.path_text}`;
        row.append(dLine, pLine);
        box.appendChild(row);
      }
    }

    if (daoBridgeRows.length) {
      const h3 = document.createElement("div");
      h3.className = "peer-group-hdr bridge-hdr interactive-hdr";
      h3.title = "Hover to highlight all Tier-3 Shared-Carrier DAO Peers & Bridges on map";
      h3.textContent = `◇ Tier 3 · Shared-Carrier DAO Peers (${daoBridgeRows.length})`;
      h3.onmouseenter = () => {
        const cSet = new Set();
        daoBridgeRows.forEach((r) => (r.via_asns || []).forEach((v) => cSet.add(v)));
        state.hoverHighlight = { daoAsns: new Set(daoBridgeRows.map((r) => r.asn)), carrierAsns: cSet, chains: [], tier: 3 };
      };
      h3.onmouseleave = () => { state.hoverHighlight = null; };
      box.appendChild(h3);

      for (const bp of daoBridgeRows) {
        const row = document.createElement("div");
        row.className = "detail-row bridge-peer-row";
        row.onmouseenter = () => {
          state.hoverHighlight = { daoAsns: new Set([bp.asn]), carrierAsns: new Set(bp.via_asns || []), chains: [], tier: 3 };
        };
        row.onmouseleave = () => { state.hoverHighlight = null; };
        row.onclick = () => focusTarget({ kind: "asn", asn: bp.asn });

        const head = document.createElement("div");
        head.className = "detail-head";
        const left = document.createElement("div");
        const title = document.createElement("span");
        title.className = "detail-asn";
        title.textContent = `AS${bp.asn}`;
        const tag = document.createElement("span");
        tag.className = "bridge-tag";
        tag.textContent = "◇ 2-HOP BRIDGE";
        left.append(title, tag);
        head.appendChild(left);
        row.appendChild(head);

        const dLine = document.createElement("div");
        dLine.className = "detail-dao-line";
        dLine.textContent = `DAO: ${bp.dao_organization}`;
        const vLine = document.createElement("div");
        vLine.className = "detail-sub";
        vLine.textContent = `Shared ISP: ${bp.via_text}`;
        row.append(dLine, vLine);
        box.appendChild(row);
      }
    }

    if (extRows.length) {
      const h4 = document.createElement("div");
      h4.className = "peer-group-hdr";
      h4.textContent = `External BGP Neighbors (${extRows.length})`;
      box.appendChild(h4);
      extRows.forEach((nb) => box.appendChild(buildNeighborRow(nb)));
    }
  }

  async function pinAction(action, targetAsn = 0, topN = 5) {
    const curAsn = state.selected?.kind === "asn" ? state.selected.asn : 0;
    await postJson("/api/neighbors/pin", { action, asn: curAsn, target_asn: targetAsn, top_n: topN });
    if (action !== "clear" && state.peerMode === "dao_only") {
      state.peerMode = "fanout";
    }
    await reloadTopology(false);
    if (curAsn && asnByNumber.has(curAsn)) await select({ kind: "asn", asn: curAsn });
  }

  async function loadRangesList(asn, offset = 0) {
    const box = $("#rangesList");
    if (offset === 0) box.replaceChildren();
    try {
      const page = await api(`/api/inventory/details?asn=${encodeURIComponent(asn)}&offset=${offset}&limit=25`);
      $("#rngCount").textContent = String(page.total || 0);
      if (offset === 0 && (!page.items || !page.items.length)) {
        const p = document.createElement("p");
        p.className = "detail-sub";
        p.textContent = "No uploaded local ranges assigned to this external ASN.";
        box.appendChild(p);
        $("#moreRangesBtn").hidden = true;
        return;
      }
      for (const item of page.items) {
        const row = document.createElement("div");
        row.className = ["not_found", "owned_range_miss"].includes(item.xpanse_status) ? "detail-row not-xp-row"
          : item.xpanse_status === "incomplete" ? "detail-row incomplete-xp-row"
          : item.asn_drift ? "detail-row drift-range-row"
          : item.xpanse_status === "unknown_dao" ? "detail-row unk-xp-row" : "detail-row";
        const daoAsns = item.dao_asns?.length ? item.dao_asns.map((a) => `AS${a}`).join(", ") : "None";
        const ripeAsns = item.ripe_announced === null
          ? "Pending RIPE RIS build"
          : item.ripe_origin_asns?.length
            ? item.ripe_origin_asns.map((a) => `AS${a}`).join(", ")
            : "Unannounced in public DFZ";

        const hosts = Array.isArray(item.hosts) ? item.hosts : [];
        const activeCnt = Math.max(Number(item.active_ips || 0), hosts.length);
        const h = document.createElement("div");
        h.className = "detail-head";
        const s1 = document.createElement("strong");
        s1.textContent = item.range;
        const s2 = document.createElement("span");
        if (item.xpanse_status === "not_found") {
          s2.className = "rng-badge-notxp";
          s2.textContent = "Not found in Xpanse (checked scope)";
        } else if (item.xpanse_status === "owned_range_miss") {
          s2.className = "rng-badge-notxp";
          s2.textContent = "Not found in Xpanse · asset check timed out";
        } else if (item.xpanse_status === "incomplete") {
          s2.className = "rng-badge-xp-incomplete";
          s2.textContent = "Xpanse lookup incomplete";
        } else if (item.xpanse_status === "unknown_dao") {
          s2.className = "rng-badge-unkxp";
          s2.textContent = `● In Xpanse (Unknown DAO) · ${activeCnt} active`;
        } else {
          s2.className = activeCnt > 0 ? "rng-badge-active" : "rng-badge-silent";
          s2.textContent = activeCnt > 0
            ? `● ${activeCnt} responsive · ${item.ip_count.toLocaleString()} IPs`
            : `○ 0 responsive · ${item.ip_count.toLocaleString()} IPs`;
        }
        h.append(s1, s2);

        const l1 = document.createElement("div");
        l1.className = "detail-sub";
        l1.textContent = item.xpanse_status === "not_found"
          ? "Xpanse Status: No match in checked ranges, assets, or services"
          : `DAO: ${item.dao_organization} · Claimed: ${daoAsns}`;

        const l2 = document.createElement("div");
        l2.className = "detail-sub";
        l2.textContent = `RIPE RIS Origin (${item.probe_prefix}): ${ripeAsns}`;

        row.append(h, l1, l2);
        const xpExtra = [item.business_unit, item.battle_station ? `BS: ${item.battle_station}` : ""].filter(Boolean).join(" · ");
        if (xpExtra) {
          const l3 = document.createElement("div");
          l3.className = "detail-dao-line";
          l3.style.fontSize = "8.5px";
          l3.textContent = `Xpanse: ${xpExtra}`;
          row.appendChild(l3);
        }
        if (item.asn_drift) {
          const dWarn = document.createElement("div");
          dWarn.className = "drift-alert-line";
          dWarn.textContent = `⚡ ASN DRIFT: Xpanse (${daoAsns}) ≠ Live RIPE (${ripeAsns})`;
          row.appendChild(dWarn);
        }
        if (hosts.length) {
          const hList = document.createElement("div");
          hList.className = "rng-hosts";
          for (const hObj of hosts) {
            const hBtn = document.createElement("button");
            hBtn.type = "button";
            const dtype = hObj.device_type;
            hBtn.className = dtype === "firewall" ? "rng-host-btn is-fw" : (dtype === "server" ? "rng-host-btn is-srv" : "rng-host-btn");
            const glyph = dtype === "firewall" ? "▢" : (dtype === "server" ? "◇" : "○");
            const nameBit = (hObj.hostname && hObj.hostname.toLowerCase() !== hObj.ip.toLowerCase()) ? ` (${truncate(hObj.hostname, 18)})` : "";
            const leftSp = document.createElement("span");
            leftSp.textContent = `${glyph} ${hObj.ip}${nameBit}`;
            const rightSp = document.createElement("span");
            rightSp.className = "rng-host-meta";
            rightSp.textContent = `${hObj.environment} · ${truncate(hObj.interface, 24)}`;
            hBtn.append(leftSp, rightSp);
            hBtn.onclick = () => focusDeviceById(hObj.id, hObj.ip);
            hList.appendChild(hBtn);
          }
          row.appendChild(hList);
        }
        box.appendChild(row);
      }
      rangeNextOffset = page.next_offset;
      $("#moreRangesBtn").hidden = page.next_offset === null;
    } catch {
      $("#moreRangesBtn").hidden = true;
    }
  }

  function focusDeviceById(devId, fallbackIp) {
    let dev = devById.get(devId);
    if (!dev && fallbackIp) {
      dev = data.devices.find((d) => d.ip === fallbackIp);
    }
    if (!dev) {
      toast("Run 2a. Enrich Xpanse + RIPE to plot responsive host icons");
      return;
    }
    state.disabledProviders.delete(providerKey(dev.provider));
    state.level = "device";
    syncControls();
    const sibs = (devicesByEnv.get(dev.environment_id) || []).filter(
      (d) => (d.device_type !== "router" || state.toggles.routers) &&
             (d.device_type !== "firewall" || state.toggles.firewalls) &&
             (d.device_type !== "server" || state.toggles.servers)
    );
    const idx = Math.max(0, sibs.findIndex((d) => d.id === dev.id));
    state.zoom = Math.max(state.zoom, 1.45);
    const pt = project(devicePoint(dev, idx, Math.max(1, sibs.length)));
    state.panx += width * 0.53 - pt.x;
    state.pany += height * 0.53 - pt.y;
    select({ kind: "device", id: dev.id, asn: dev.asn });
  }

  function focusTarget(target) {
    if (!target) return;
    select(target);
    let pt = null;
    if (target.kind === "asn") {
      pt = project(center(target.asn));
      state.zoom = Math.max(state.zoom, 0.92);
    } else if (target.kind === "org") {
      const org = orgById.get(target.id);
      if (org && org.members.length) {
        const [firstMember] = org.members;
        pt = project(center(firstMember));
      }
    }
    if (pt) {
      const ptAfter = target.kind === "asn" ? project(center(target.asn)) : pt;
      state.panx += width * 0.53 - ptAfter.x;
      state.pany += height * 0.53 - ptAfter.y;
    }
  }

  async function clearWorkspace() {
    await postJson("/api/inventory/clear");
    select(null);
    fanoutSatellites = [];
    state.hoveredDeviceId = null;
    state.hoveredSatAsn = null;
    state.hoverHighlight = null;
    state.disabledProviders.clear();
    state.level = "asn";
    $("#inventory").classList.remove("show");
    $("#jobStatus").hidden = true;
    $("#inventoryFile").value = "";
    if ($("#manualIpInput")) $("#manualIpInput").value = "";
    $("#inventoryName").textContent = "No file selected";
    await reloadTopology(false);
    toast("Reset to blank canvas");
  }

  function cyclePeerMode() {
    const order = ["fanout", "bridges", "dao_only"];
    state.peerMode = order.at((order.indexOf(state.peerMode) + 1) % order.length);
    if (state.peerMode === "dao_only" && state.selected?.kind === "asn") {
      const selRec = asnByNumber.get(state.selected.asn);
      if (selRec && !isDaoAsn(selRec)) select(null);
    }
    syncControls();
    renderStatus();
    const msg = state.peerMode === "fanout"
      ? "Peers: Auto fan-out (shows all peers on click)"
      : state.peerMode === "bridges"
        ? "Peers: Shared bridges only"
        : "DAO ASNs only (peers cached)";
    toast(msg);
  }

  function toggleDaoOnlyQuick() {
    state.peerMode = state.peerMode === "dao_only" ? "fanout" : "dao_only";
    if (state.peerMode === "dao_only" && state.selected?.kind === "asn") {
      const selRec = asnByNumber.get(state.selected.asn);
      if (selRec && !isDaoAsn(selRec)) select(null);
    }
    syncControls();
    renderStatus();
    toast(state.peerMode === "dao_only" ? "DAO ASNs only (peers cached)" : "Peers: Auto fan-out active");
  }

  function syncControls() {
    const agg = aggregateMode();
    document.querySelectorAll("[data-level]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.level === state.level);
      btn.disabled = agg && btn.dataset.level !== "asn";
    });
    $("#overview-tools").hidden = state.level !== "asn";
    $("#env-tools").hidden = state.level !== "env";
    $("#device-tools").hidden = state.level !== "device";
    rebuildEnvFilterBar();

    document.querySelectorAll("[data-toggle]").forEach((btn) => {
      btn.classList.toggle("active", Boolean(state.toggles[btn.dataset.toggle]));
    });
    document.querySelectorAll("[data-nbscope]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.nbscope === state.nbScope);
    });

    const pBtn = $("#peerModeBtn");
    pBtn.classList.toggle("active", state.peerMode !== "dao_only");
    pBtn.textContent = state.peerMode === "fanout"
      ? "Peers: Auto fan-out"
      : state.peerMode === "bridges"
        ? "Peers: Bridges only"
        : "Peers: DAO only";

    const daoOnly = state.peerMode === "dao_only";
    $("#togglePeersDossierBtn").textContent = daoOnly ? "+ Show peers" : "DAO only";
    $("#togglePeersPanelBtn").textContent = daoOnly ? "Show cached peers" : "DAO ASNs only";

    $("#autorotate").classList.toggle("active", state.auto);
    $("#editbtn").classList.toggle("active", state.edit);
    $("#editnote").classList.toggle("show", state.edit);
    canvas.classList.toggle("edit", state.edit);
    $("#controlHint").textContent = state.edit
      ? "layout drag active — drag any asn bubble, dao hub, or orbit ring"
      : "drag: rotate 3d orbit · click asn: fan out all peers · ctrl+drag: move bubble · wheel: zoom";
  }

  function renderStatus() {
    applyVersion(data.meta?.version);
    const visAsns = data.asns.filter(isAsnVisible);
    const visSet = new Set(visAsns.map((a) => a.asn));
    const visEdges = data.edges.filter((e) => visSet.has(e.a) && visSet.has(e.b));
    const stored = Number(data.meta?.provenance?.stored_inventory_records ?? data.devices.length);
    const extraSats = state.peerMode === "fanout" ? fanoutSatellites.length : 0;

    $("#snapshot").textContent = `${data.meta.mode} · ${data.meta.snapshot}`;
    $("#coverage").textContent = data.meta.coverage;
    if (stored > 0) {
      if (state.level !== "asn" && data.environments.length > 0) {
        const visEnvs = data.environments.filter(isEnvVisible);
        const visEnvIds = new Set(visEnvs.map((e) => e.id));
        const visDevs = data.devices.filter((d) => visEnvIds.has(d.environment_id));
        $("#metrics").textContent = `${visEnvs.length} visible environments · ${visDevs.length} visible devices · ${visAsns.length} ASNs`;
      } else {
        const satNote = extraSats > 0 ? ` + ${extraSats} single-ASN orbital peers` : "";
        $("#metrics").textContent = `${visAsns.length} core nodes${satNote} · ${visEdges.length + extraSats} visible links`;
      }
    } else {
      $("#metrics").textContent = "0 ASNs · 0 observed adjacencies";
    }
  }

  let newestTopologyResponse = 0, topologyRequests = 0;
  async function reloadTopology(autoFit = true) {
    const request = ++topologyRequests;
    const next = await api("/api/topology");
    // A slower previous poll cannot overwrite a newer snapshot already displayed.
    if (request < newestTopologyResponse) return;
    newestTopologyResponse = request;
    data = next;
    window.bigpermShodanView88?.reset();
    rebuildIndexes();
    if (aggregateMode() && state.level !== "asn") state.level = "asn";
    if (autoFit && data.asns.length) fitOverview();
    renderStatus();
    syncControls();
  }

  // Snapshot availability and live refresh are independent, so a failed
  // download never hides a still-usable manual or cached snapshot.
  let caidaPollTimer883;
  let caidaStatusEpoch883 = 0;
  let caidaUploadActive883 = false;

  function renderCaida883(st) {
    const marker = $("#caidaStatus");
    const live = $("#caidaLive883");
    const date = String(st.snapshot || "unknown").replace(/^(\d{4})(\d{2})(\d{2})$/, "$1-$2-$3");
    const origin = st.source === "manual_import" ? " · Manually imported" : "";
    marker.textContent = st.available
      ? `CAIDA: ${date} · ${Number(st.asn_records || 0).toLocaleString()} ASNs${origin}`
      : "CAIDA mapping: not loaded";
    const refresh = st.refresh || {};
    live.textContent = refresh.state === "running" ? "Live CAIDA refresh running…"
      : refresh.state === "failed" ? "Live CAIDA refresh failed" : "";
    live.title = refresh.state === "failed" ? String(refresh.error || "Check CAIDA source status.") : "";
    const busy = refresh.state === "running" || caidaUploadActive883;
    $("#refreshCaida").disabled = busy;
    $("#caidaImport883").disabled = busy;
  }

  async function pollCaida({applyLive = true} = {}) {
    const epoch = ++caidaStatusEpoch883;
    clearTimeout(caidaPollTimer883);
    try {
      const st = await api("/api/caida/status");
      if (epoch !== caidaStatusEpoch883) return;
      renderCaida883(st);
      if (st.refresh?.state === "running") caidaPollTimer883 = setTimeout(pollCaida, 1400);
      else if (applyLive && st.refresh?.state === "complete" && st.refresh.topology_rebuilt) {
        await reloadTopology(false);
      }
    } catch {
      if (epoch !== caidaStatusEpoch883) return;
      $("#caidaLive883").textContent = "CAIDA status unavailable";
      $("#refreshCaida").disabled = caidaUploadActive883;
      $("#caidaImport883").disabled = caidaUploadActive883;
    }
  }

  async function pollObservedJob() {
    const box = $("#jobStatus");
    box.hidden = false;
    try {
      const st = await api("/api/observed/status");
      $("#jobDetail").textContent = st.progress_text || st.state;
      if (st.state === "running") {
        setTimeout(pollObservedJob, 900);
        return;
      }
      $("#observedBuild").disabled = false;
      if (st.state === "complete") {
        if (state.peerMode === "dao_only") state.peerMode = "fanout";
        await reloadTopology(true);
        toast(st.code?.startsWith("cached") ? "Restored from cache" : "RIPE RIS peers cached");
      } else if (st.state === "failed") {
        toast(`Observation failed: ${st.code || "error"}`);
      }
    } catch {
      setTimeout(pollObservedJob, 1500);
    }
  }

  function savedLayoutKey(t) {
    if (t.kind === "org") return ["org", t.id];
    if (t.kind === "asn") return ["asn", String(t.asn)];
    if (t.kind === "env") return ["env", t.id];
    return ["device", t.id];
  }

  canvas.addEventListener("pointerdown", (ev) => {
    const box = canvas.getBoundingClientRect();
    const mx = ev.clientX - box.left, my = ev.clientY - box.top;
    const nodeDrag = state.edit || ev.ctrlKey || ev.metaKey;
    const rawHit = nodeDrag ? hit(mx, my) : null;
    const target = rawHit && rawHit.kind !== "satellite" ? rawHit : null;
    canvas.setPointerCapture(ev.pointerId);
    state.drag = {
      x: ev.clientX,
      y: ev.clientY,
      yaw: state.yaw,
      pitch: state.pitch,
      panx: state.panx,
      pany: state.pany,
      pan: ev.shiftKey || ev.button === 2,
      bp882DeviceId: !nodeDrag && !ev.shiftKey && ev.button === 0 ? bp88MarkerAt(mx, my)?.id : undefined,
      moved: false,
      target,
    };
  });

  canvas.addEventListener("pointermove", (ev) => {
    const box = canvas.getBoundingClientRect();
    const mx = ev.clientX - box.left, my = ev.clientY - box.top;

    if (!state.drag) {
      canvas.classList.toggle("bp88-marker-pointer", !state.edit && !!bp88MarkerAt(mx, my));
      if (state.level === "device") {
        let hId = null;
        for (let i = deviceHitAreas.length - 1; i >= 0; i--) {
          const d = deviceHitAreas.at(i);
          if (Math.hypot(mx - d.x, my - d.y) <= d.r) { hId = d.id; break; }
        }
        state.hoveredDeviceId = hId;
      } else {
        state.hoveredDeviceId = null;
      }

      let satAsn = null;
      if (state.peerMode === "fanout") {
        for (let i = satelliteHitAreas.length - 1; i >= 0; i--) {
          const s = satelliteHitAreas.at(i);
          if (Math.hypot(mx - s.x, my - s.y) <= s.r) { satAsn = s.asn; break; }
        }
      }
      state.hoveredSatAsn = satAsn;
      return;
    }

    const drag = state.drag;
    const dx = ev.clientX - drag.x, dy = ev.clientY - drag.y;
    drag.moved ||= Math.abs(dx) + Math.abs(dy) > 3;

    if (drag.target) {
      const [bucket, key] = savedLayoutKey(drag.target);
      const [oldX, oldY, oldZ] = state.layout[bucket][key] || zero;
      const scale = 1 / Math.max(0.12, state.zoom * 0.85);
      const cy = Math.cos(-state.yaw), sy = Math.sin(-state.yaw);
      const wx = (dx * scale) * cy;
      const wz = (dx * scale) * sy;
      state.layout[bucket][key] = [
        Math.max(-7500, Math.min(7500, oldX + wx)),
        Math.max(-7500, Math.min(7500, oldY + dy * scale)),
        Math.max(-7500, Math.min(7500, oldZ + wz)),
      ];
      drag.x = ev.clientX;
      drag.y = ev.clientY;
      if (drag.target.kind === "asn" && state.selected?.kind === "asn" && state.selected.asn === drag.target.asn) {
        buildFanoutSatellitesForAnchor([drag.target.asn], new Map([[drag.target.asn, neighborsCache]]));
      }
      return;
    }

    if (drag.pan) {
      state.panx = drag.panx + dx;
      state.pany = drag.pany + dy;
    } else {
      state.yaw = drag.yaw + dx * 0.0075;
      state.pitch = Math.max(-1.18, Math.min(1.18, drag.pitch + dy * 0.0068));
    }
  });

  canvas.addEventListener("pointerleave", () => canvas.classList.remove("bp88-marker-pointer"));
  canvas.addEventListener("pointerup", (ev) => {
    const drag = state.drag;
    state.drag = null;
    if (!drag) return;
    const box = canvas.getBoundingClientRect();
    if (!drag.moved && drag.bp882DeviceId && ev.button === 0) {
      const marker = bp88MarkerAt(ev.clientX - box.left, ev.clientY - box.top);
      if (marker?.id === drag.bp882DeviceId && devById.get(marker.id)?.ip === marker.ip) {
        select({kind:"device", id:marker.id, asn:marker.asn});
        return;
      }
    }
    const target = hit(ev.clientX - box.left, ev.clientY - box.top);
    if (drag.target && drag.moved) {
      saveLayout();
      toast("Position saved locally");
    } else if (!drag.moved) {
      select(target);
    }
  });

  canvas.addEventListener("dblclick", (ev) => {
    const box = canvas.getBoundingClientRect();
    if (!state.edit && bp88MarkerAt(ev.clientX - box.left, ev.clientY - box.top)) return;
    focusTarget(hit(ev.clientX - box.left, ev.clientY - box.top));
  });
  canvas.addEventListener("contextmenu", (ev) => ev.preventDefault());
  canvas.addEventListener("wheel", (ev) => {
    ev.preventDefault();
    state.zoom = Math.max(0.08, Math.min(12, state.zoom * (ev.deltaY > 0 ? 0.89 : 1.12)));
  }, { passive: false });

  document.querySelectorAll("[data-level]").forEach((btn) => {
    btn.onclick = () => {
      if (btn.disabled) return;
      state.level = btn.dataset.level;
      syncControls();
    };
  });

  document.querySelectorAll("[data-toggle]").forEach((btn) => {
    btn.onclick = () => {
      const k = btn.dataset.toggle;
      state.toggles[k] = !state.toggles[k];
      syncControls();
      renderStatus();
    };
  });

  $("#peerModeBtn").onclick = cyclePeerMode;

  document.querySelectorAll("[data-nbscope]").forEach((btn) => {
    btn.onclick = () => {
      state.nbScope = btn.dataset.nbscope;
      syncControls();
      renderNeighborsList();
    };
  });

  $("#findbtn").onclick = () => {
    $("#findbox").classList.toggle("show");
    if ($("#findbox").classList.contains("show")) $("#findInput").focus();
  };
  $("#findInput").oninput = (ev) => { state.query = ev.target.value.trim(); };

  $("#inventorybtn").onclick = () => {
    $("#xpanseModal")?.classList.remove("show");
    $("#inventory").classList.toggle("show");
  };
  $("#inventoryClose").onclick = () => $("#inventory").classList.remove("show");
  $("#closeDossier").onclick = () => select(null);
  $("#legendbtn").onclick = () => $("#legend").classList.toggle("show");
  $("#helpbtn").onclick = () => $("#help").classList.toggle("show");

  $("#editbtn").onclick = () => {
    state.edit = !state.edit;
    syncControls();
    toast(state.edit ? "Layout drag enabled" : "Layout drag disabled");
  };
  $("#autorotate").onclick = () => {
    state.auto = !state.auto;
    syncControls();
    toast(state.auto ? "Auto-rotate enabled" : "Auto-rotate paused");
  };
  $("#reset").onclick = () => {
    state.yaw = -0.26;
    state.pitch = 0.22;
    state.auto = false;
    fitOverview();
    syncControls();
    toast("Camera reset");
  };
  $("#clearLayout").onclick = () => {
    state.layout = { org: {}, asn: {}, env: {}, device: {} };
    localStorage.removeItem(layoutStorageKey);
    fitOverview();
    toast("Saved positions cleared");
  };
  $("#clearCanvasBtn").onclick = clearWorkspace;
  $("#clearWorkspacePanelBtn").onclick = clearWorkspace;
  $("#refreshCaida").onclick = async () => {
    if (caidaUploadActive883) return;
    $("#refreshCaida").disabled = true;
    $("#caidaImport883").disabled = true;
    try {
      await postJson("/api/caida/refresh");
      toast("Refreshing CAIDA dataset…");
    } catch (err) {
      toast(`CAIDA refresh: ${String(err.message)}`);
    }
    await pollCaida();
  };

  $("#caidaImport883").onclick = () => $("#caidaFile883").click();
  $("#caidaFile883").onchange = async () => {
    const input = $("#caidaFile883");
    const file = input.files?.[0];
    input.value = "";
    if (!file || caidaUploadActive883) return;
    const note = $("#caidaImportNote883");
    if (!/^[0-9]{8}\.as-org2info(?:\.v[0-9]{1,6})?\.(?:txt|jsonl)\.gz$/.test(file.name)) {
      note.textContent = "Choose a dated original CAIDA .txt.gz or .jsonl.gz file from the download page.";
      return;
    }
    if (file.size === 0 || file.size > 16 * 1024 * 1024) {
      note.textContent = "CAIDA archive must be nonempty and no larger than 16 MiB.";
      return;
    }
    if (!requestToken) {
      note.textContent = "The local session is not ready. Reload the page and try again.";
      return;
    }
    caidaUploadActive883 = true;
    $("#refreshCaida").disabled = true;
    $("#caidaImport883").disabled = true;
    note.textContent = "Validating CAIDA archive locally…";
    try {
      const result = await api("/api/caida/import", {
        method: "POST",
        headers: {"Content-Type": "application/octet-stream", "X-BiGPerm-Local-Token": requestToken,
                  "X-BiGPerm-CAIDA-Filename": file.name},
        body: file,
      });
      // Invalidate any status response collected before the import finished.
      ++caidaStatusEpoch883;
      renderCaida883(result.status);
      note.textContent = result.warning || "CAIDA snapshot imported and saved.";
      if (result.topology_rebuilt) {
        try {
          await reloadTopology(false);
          // Dossiers read the local topology / local neighbor records only.
          if (state.selected?.kind === "asn") await select(state.selected);
        } catch {
          note.textContent = "Snapshot saved. Reload the page to update the map.";
        }
      }
    } catch (err) {
      note.textContent = `CAIDA import: ${String(err.message).slice(0, 220)}`;
    } finally {
      caidaUploadActive883 = false;
      await pollCaida({applyLive: false});
    }
  };

  $("#tabNeighborsBtn").onclick = () => activateDossierTab("neighbors");
  $("#tabRangesBtn").onclick = () => activateDossierTab("ranges");
  $("#nbFilterInput").oninput = renderNeighborsList;
  $("#pinTop5Btn").onclick = () => pinAction("pin_top", 0, 5);
  $("#pinAllBtn").onclick = () => pinAction("pin_all");
  $("#clearPinsBtn").onclick = async () => {
    await pinAction("clear");
    toast("Cleared custom pinned peers");
  };
  $("#togglePeersDossierBtn").onclick = toggleDaoOnlyQuick;
  $("#togglePeersPanelBtn").onclick = toggleDaoOnlyQuick;
  $("#moreRangesBtn").onclick = () => {
    if (state.selected?.kind === "asn" && rangeNextOffset !== null) {
      loadRangesList(state.selected.asn, rangeNextOffset);
    }
  };

  let lastImportedManualText = "";

  async function importManualIpText(silentIfUnchanged = false) {
    const box = $("#manualIpInput");
    if (!box) return false;
    const raw = box.value.trim();
    if (!raw) return false;
    if (silentIfUnchanged && raw === lastImportedManualText && data.asns.length > 0) return true;
    const sum = await postJson("/api/inventory/import", { format: "txt", content: raw });
    lastImportedManualText = raw;
    select(null);
    state.peerMode = "fanout";
    await reloadTopology(true);
    toast(`Loaded ${sum.records.toLocaleString()} typed IP/CIDR entry(s)`);
    return true;
  }

  if ($("#manualIpImportBtn")) {
    $("#manualIpImportBtn").onclick = async () => {
      const raw = ($("#manualIpInput")?.value || "").trim();
      if (!raw) { toast("Type or paste at least one IP or CIDR first"); return; }
      try {
        $("#manualIpImportBtn").disabled = true;
        await importManualIpText(false);
      } catch (err) {
        toast(`IP parse error: ${String(err.message).replace(/_/g, " ")}`);
      } finally {
        $("#manualIpImportBtn").disabled = false;
      }
    };
  }

  $("#inventoryFile").onchange = (ev) => {
    const [f] = ev.target.files;
    $("#inventoryName").textContent = f ? `${f.name} (${(f.size / 1024).toFixed(1)} KiB)` : "No file selected";
  };

  $("#inventoryImport").onclick = async () => {
    const [f] = $("#inventoryFile").files;
    if (!f) { toast("Select a CSV, JSON, or TXT file first"); return; }
    const fn = f.name.toLowerCase();
    const fmt = fn.endsWith(".json") ? "json" : (fn.endsWith(".txt") ? "txt" : "csv");
    try {
      $("#inventoryImport").disabled = true;
      const text = await f.text();
      const sum = await postJson("/api/inventory/import", { format: fmt, content: text });
      select(null);
      state.peerMode = "fanout";
      await reloadTopology(true);
      toast(
        sum.cached_topology_restored
          ? `Imported ${sum.records.toLocaleString()} records (cached RIPE RIS restored)`
          : `Imported ${sum.records.toLocaleString()} records`
      );
    } catch (err) {
      toast(`Import error: ${String(err.message).replace(/_/g, " ")}`);
    } finally {
      $("#inventoryImport").disabled = false;
    }
  };

  $("#loadDemoBtn").onclick = async () => {
    await postJson("/api/inventory/load-demo");
    select(null);
    state.peerMode = "fanout";
    await reloadTopology(true);
    toast("Synthetic orbital fixture loaded");
  };

  $("#observedBuild").onclick = async () => {
    const forceRefresh = Boolean($("#forceRefreshCheck")?.checked);
    try {
      $("#observedBuild").disabled = true;
      await importManualIpText(true);
      await postJson("/api/observed/build", { verify_prefixes: true, force_refresh: forceRefresh });
      if ($("#forceRefreshCheck")) $("#forceRefreshCheck").checked = false;
      pollObservedJob();
    } catch (err) {
      $("#observedBuild").disabled = false;
      toast(`Observation error: ${String(err.message).replace(/_/g, " ")}`);
    }
  };

  // Cortex Xpanse BYOK Connection & Pipeline Controls
  async function refreshXpanseStatus() {
    if (!$("#xpansebtn")) return;
    try {
      const st = await api("/api/xpanse/status");
      const btn = $("#xpansebtn");
      if (st.configured) {
        btn.classList.add("connected");
        $("#xpConnTitle").textContent = `Connected · ${st.auth_mode.toUpperCase()} mode`;
        $("#xpConnDetail").textContent = `${st.host} (Key ID ${st.key_id})`;
        $("#xpanseFooter").textContent = `Xpanse API: ${st.host}`;
        if (!$("#xpUrlInput").value) $("#xpUrlInput").value = st.host;
        if (!$("#xpKeyIdInput").value) $("#xpKeyIdInput").value = st.key_id;
        $("#xpRememberCheck").checked = Boolean(st.remembered);
      } else {
        btn.classList.remove("connected");
        $("#xpConnTitle").textContent = "Status: Not connected";
        $("#xpConnDetail").textContent = "Enter your own API key above to enable live Cloud/On-Prem enrichment.";
        $("#xpanseFooter").textContent = "Xpanse API: disconnected";
      }
      if (st.job?.state === "running") {
        $("#jobStatus").hidden = false;
        $("#jobDetail").textContent = st.job.progress_text || "Syncing Xpanse…";
        setTimeout(pollXpansePipeline, 950);
      }
    } catch {
      if ($("#xpanseFooter")) $("#xpanseFooter").textContent = "Xpanse API: offline";
    }
  }

  async function pollXpansePipeline() {
    try {
      const st = await api("/api/xpanse/status");
      $("#jobStatus").hidden = false;
      $("#jobDetail").textContent = st.job?.progress_text || st.job?.state || "Working…";
      if (st.job?.state === "running") {
        setTimeout(pollXpansePipeline, 950);
        return;
      }
      $("#xpanseEnrichBtn").disabled = false;
      $("#xpPullDirectBtn").disabled = false;
      if (st.job?.state === "complete") {
        await reloadTopology(true);
        toast(st.job.progress_text || "Xpanse enrichment complete");
        pollObservedJob();
      } else if (st.job?.state === "failed") {
        toast(st.job.progress_text || "Xpanse sync failed");
      }
    } catch {
      setTimeout(pollXpansePipeline, 1500);
    }
  }

  if ($("#xpansebtn")) {
    $("#xpansebtn").onclick = () => {
      $("#inventory").classList.remove("show");
      $("#xpanseModal").classList.toggle("show");
    };
    $("#xpanseClose").onclick = () => $("#xpanseModal").classList.remove("show");

    $("#xpConnectBtn").onclick = async () => {
      try {
        $("#xpConnectBtn").disabled = true;
        $("#xpConnTitle").textContent = "Testing Xpanse connection…";
        const st = await postJson("/api/xpanse/connect", {
          url: $("#xpUrlInput").value.trim(),
          key_id: $("#xpKeyIdInput").value.trim(),
          api_key: $("#xpSecretInput").value,
          remember_local: $("#xpRememberCheck").checked,
        });
        $("#xpSecretInput").value = "";
        await refreshXpanseStatus();
        toast(`Connected to ${st.host} (${st.auth_mode})`);
      } catch (err) {
        $("#xpConnTitle").textContent = "Connection failed";
        $("#xpConnDetail").textContent = String(err.message).replace(/_/g, " ");
        toast(`Xpanse auth error: ${String(err.message).replace(/_/g, " ")}`);
      } finally {
        $("#xpConnectBtn").disabled = false;
      }
    };

    $("#xpDisconnectBtn").onclick = async () => {
      await postJson("/api/xpanse/disconnect");
      $("#xpSecretInput").value = "";
      await refreshXpanseStatus();
      toast("Xpanse key cleared");
    };

    $("#xpanseEnrichBtn").onclick = async () => {
      try {
        $("#xpanseEnrichBtn").disabled = true;
        await importManualIpText(true);
        await postJson("/api/xpanse/run", { mode: "enrich", chain_ripe: true });
        pollXpansePipeline();
      } catch (err) {
        $("#xpanseEnrichBtn").disabled = false;
        if (String(err.message).includes("not_connected")) {
          $("#xpanseModal").classList.add("show");
          toast("Connect your Xpanse API key first (🔑)");
        } else {
          toast(`Xpanse error: ${String(err.message).replace(/_/g, " ")}`);
        }
      }
    };

    $("#xpPullDirectBtn").onclick = async () => {
      try {
        $("#xpPullDirectBtn").disabled = true;
        await postJson("/api/xpanse/run", {
          mode: "pull",
          dao_filter: $("#xpDaoFilter").value.trim(),
          chain_ripe: true,
        });
        $("#xpanseModal").classList.remove("show");
        $("#inventory").classList.add("show");
        pollXpansePipeline();
      } catch (err) {
        $("#xpPullDirectBtn").disabled = false;
        toast(`Xpanse pull error: ${String(err.message).replace(/_/g, " ")}`);
      }
    };
  }

  function resize() {
    const box = canvas.getBoundingClientRect();
    width = box.width;
    height = box.height;
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }
  new ResizeObserver(resize).observe(canvas);
  resize();
  loadLayout();

  const sess = await api("/api/session");
  requestToken = sess.local_request_token;
  applyVersion(sess.version);
  await reloadTopology(false);
  activateDossierTab("neighbors");
  pollCaida();
  refreshXpanseStatus();
  requestAnimationFrame(render);
})();
