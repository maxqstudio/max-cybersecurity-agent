"use strict";
/* MaxSec Desktop UI. No framework, no CDN, no innerHTML with data: every value from the
   agent (file paths, rule titles, evidence) is untrusted and is inserted as text only. */
(() => {
  // ---------------------------------------------------------------- session token
  const TOKEN_KEY = "maxsec.token";
  let token = null;
  const m = location.hash.match(/t=([A-Za-z0-9_\-]+)/);
  if (m) {
    token = m[1];
    try { sessionStorage.setItem(TOKEN_KEY, token); } catch (_) { /* ignore */ }
    history.replaceState(null, "", location.pathname);
  } else {
    try { token = sessionStorage.getItem(TOKEN_KEY); } catch (_) { token = null; }
  }

  // ---------------------------------------------------------------- prefs + i18n
  const pref = (k, d) => { try { return localStorage.getItem("maxsec." + k) || d; } catch (_) { return d; } };
  const setPref = (k, v) => { try { localStorage.setItem("maxsec." + k, v); } catch (_) { /* ignore */ } };
  let lang = pref("lang", "id");
  document.documentElement.dataset.theme = pref("theme", "dark");
  const t = (key, vars) => {
    let s = (window.I18N[lang] && window.I18N[lang][key]) ?? window.I18N.id[key] ?? key;
    if (vars && typeof s === "string") for (const [k, v] of Object.entries(vars)) s = s.split("{" + k + "}").join(String(v));
    return s;
  };

  // ---------------------------------------------------------------- DOM helpers
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    if (attrs) for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") el.className = v;
      else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else if (k === "text") el.textContent = v;
      else if (k === "style") el.style.cssText = v; // CSSOM is allowed by the strict CSP; style attributes are not
      else el.setAttribute(k, v === true ? "" : v);
    }
    for (const kid of kids.flat()) {
      if (kid === null || kid === undefined || kid === false) continue;
      el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return el;
  }
  const NS = "http://www.w3.org/2000/svg";
  const ICONS = {
    chat: "M4 5h16v11H8l-4 4z",
    dash: "M4 13h6V4H4zM14 20h6V11h-6zM4 20h6v-4H4zM14 7h6V4h-6z",
    bug: "M12 3l8 3v6c0 4.4-3.4 8.3-8 9-4.6-.7-8-4.6-8-9V6zM12 8v5M12 16h.01",
    play: "M6 4l14 8-14 8z",
    pulse: "M3 12h4l3-8 4 16 3-8h4",
    file: "M6 3h8l4 4v14H6zM14 3v4h4M9 13h6M9 17h6",
    clock: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 3",
    list: "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01",
    gear: "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6zM19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z",
    monitor: "M3 4h18v12H3zM8 20h8M12 16v4",
    folder: "M3 6h6l2 2h10v11H3z",
    shield: "M12 3l8 3v6c0 4.4-3.4 8.3-8 9-4.6-.7-8-4.6-8-9V6z",
    cloud: "M7 18h10a4 4 0 0 0 .5-8A6 6 0 0 0 6 9.5 4.3 4.3 0 0 0 7 18z",
    lock: "M6 11h12v10H6zM8 11V8a4 4 0 0 1 8 0v3",
    stop: "M6 6h12v12H6z",
    send: "M4 12l16-8-6 16-2-7z",
    plus: "M12 5v14M5 12h14",
    x: "M6 6l12 12M18 6L6 18",
    search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4",
    alert: "M12 3l10 18H2zM12 10v4M12 17h.01",
    menu: "M4 6h16M4 12h16M4 18h16",
    sparkle: "M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8zM19 16l.8 2.2L22 19l-2.2.8L19 22l-.8-2.2L16 19l2.2-.8z",
    tune: "M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M20 18h0M14 4v4M8 10v4M16 16v4",
    key: "M14 10a4 4 0 1 0-3.9 4.9L12 17h2v2h2v2h4v-3l-6.1-6.1A4 4 0 0 0 14 10z",
  };
  function icon(name) {
    const s = document.createElementNS(NS, "svg");
    // Explicit size: an <svg> without width/height stretches to its container (the v0.1.0 Settings bug).
    s.setAttribute("width", "18"); s.setAttribute("height", "18"); s.setAttribute("aria-hidden", "true");
    s.setAttribute("viewBox", "0 0 24 24"); s.setAttribute("fill", "none"); s.setAttribute("stroke", "currentColor");
    s.setAttribute("stroke-width", "1.8"); s.setAttribute("stroke-linecap", "round"); s.setAttribute("stroke-linejoin", "round");
    const p = document.createElementNS(NS, "path"); p.setAttribute("d", ICONS[name] || ICONS.shield); s.append(p);
    return s;
  }
  const sev = (s) => h("span", { class: "sev " + s, text: s });
  const st = (s) => h("span", { class: "st " + s, text: s });
  const SEVS = ["critical", "high", "medium", "low", "info"];
  const SEV_COLORS = { critical: "var(--sev-critical)", high: "var(--sev-high)", medium: "var(--sev-medium)", low: "var(--sev-low)", info: "var(--sev-info)" };
  function ago(ts) {
    if (!ts) return "—";
    const ms = typeof ts === "number" ? ts * 1000 : Date.parse(ts);
    if (Number.isNaN(ms)) return String(ts);
    const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
    if (s < 60) return t("ago_s", { n: s });
    if (s < 3600) return t("ago_m", { n: Math.round(s / 60) });
    if (s < 86400) return t("ago_h", { n: Math.round(s / 3600) });
    return t("ago_d", { n: Math.round(s / 86400) });
  }
  function toast(msg, kind) {
    const el = h("div", { class: "toast " + (kind || ""), text: msg });
    document.getElementById("toasts").append(el);
    setTimeout(() => el.remove(), 4200);
  }

  // ---------------------------------------------------------------- API
  async function api(path, body) {
    const opts = { headers: { "X-MaxSec-Token": token || "" }, cache: "no-store" };
    if (body !== undefined) {
      opts.method = "POST"; opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body);
    }
    const r = await fetch(path, opts);
    if (r.status === 401) { document.getElementById("locked").classList.remove("hidden"); throw new Error("unauthorized"); }
    const data = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
    return data;
  }
  const taskName = (task) => t("t_" + task);

  // ---------------------------------------------------------------- state + shell
  const state = { view: pref("view", "chat"), status: null, targets: [], session: null, findingsFilter: { min: "info", resolved: false, q: "" },
    panel: pref("panel", window.innerWidth >= 1180 ? "1" : "0") === "1", navCollapsed: pref("nav", "0") === "1", ai: null };
  const appEl = document.getElementById("app");
  const VIEWS = [
    ["chat", "chat"], ["dashboard", "dash"], ["findings", "bug"], ["tasks", "play"], ["monitor", "pulse"],
    ["reports", "file"], ["history", "clock"], ["audit", "list"], ["settings", "gear"],
  ];
  const viewEl = document.getElementById("view");

  function renderNav() {
    const nav = document.getElementById("nav");
    nav.replaceChildren(...VIEWS.map(([id, ic]) => {
      const open = state.status ? state.status.open_findings : 0;
      return h("button", { class: state.view === id ? "active" : "", type: "button", title: t("nav_" + id), onclick: () => go(id) },
        icon(ic), h("span", { class: "label", text: t("nav_" + id) }), id === "findings" && open ? h("span", { class: "badge", text: open }) : null);
    }));
    document.getElementById("new-chat").replaceChildren(icon("plus"), h("span", { text: t("new_chat") }));
    document.getElementById("new-chat").title = t("new_chat");
    document.getElementById("nav-toggle").replaceChildren(icon("menu"));
    appEl.classList.toggle("nav-collapsed", state.navCollapsed);
    appEl.classList.toggle("panel-open", state.panel);
    document.querySelectorAll("[data-i18n]").forEach((el) => { el.textContent = t(el.dataset.i18n); });
    document.getElementById("lang-toggle").textContent = lang === "id" ? "EN" : "ID";
  }

  function renderChrome() {
    const s = state.status;
    const pill = document.getElementById("health-pill");
    const dot = pill.querySelector(".dot"); const txt = pill.querySelector(".txt");
    let cls = "ok", label = t("health_ok");
    if (!s) { cls = ""; label = "…"; }
    else if (s.emergency_stop) { cls = "bad"; label = t("health_stopped"); }
    else if (!s.heartbeats || !s.heartbeats.length) { cls = "warn"; label = t("health_never"); }
    else if (s.degraded && s.degraded.length) { cls = "warn"; label = t("health_degraded"); }
    dot.className = "dot " + cls; txt.textContent = label;
    const btn = document.getElementById("estop");
    btn.replaceChildren(icon(s && s.emergency_stop ? "play" : "stop"), s && s.emergency_stop ? t("resume") : t("estop"));
    btn.className = "danger" + (s && s.emergency_stop ? " resume" : "");
    const mon = document.getElementById("chip-monitor");
    mon.className = "chip" + (s && s.monitoring ? " on" : "");
    mon.replaceChildren(h("span", { class: "dot " + (s && s.monitoring ? "ok" : "") }), s && s.monitoring ? t("monitor_on") : t("monitor_off"));
    const job = document.getElementById("chip-job");
    if (s && s.running_job) { job.classList.remove("hidden"); job.className = "chip busy"; job.textContent = t("running", { task: taskName(s.running_job) }); }
    else job.classList.add("hidden");
    const pill2 = document.getElementById("model-pill");
    const ai = state.ai;
    const label2 = !ai ? "…" : ai.provider === "none" ? t("ai_off_short") : (ai.model || ai.provider);
    pill2.replaceChildren(icon("sparkle"), h("span", { class: "m", text: label2 }), icon("tune"));
    pill2.title = t("run_settings");
    renderNav();
  }

  async function refreshStatus() {
    try { state.status = await api("/api/status"); renderChrome(); } catch (_) { /* shown via lock screen */ }
  }

  function go(view) {
    state.view = view; setPref("view", view);
    document.getElementById("page-title").textContent = t("nav_" + view);
    document.getElementById("page-sub").textContent = t("sub_" + view);
    viewEl.className = "view" + (view === "chat" ? " flush" : "");
    renderNav();
    (RENDER[view] || RENDER.dashboard)();
  }

  function stoppedBanner() {
    return state.status && state.status.emergency_stop ? h("div", { class: "stopped-banner" }, icon("alert"), t("stopped_banner")) : document.createTextNode("");
  }

  // ---------------------------------------------------------------- jobs
  const jobWaiters = new Map();
  function waitJob(id, onDone) {
    jobWaiters.set(id, onDone);
  }
  setInterval(async () => {
    for (const [id, cb] of [...jobWaiters]) {
      try {
        const j = await api("/api/jobs/" + id);
        if (["done", "failed", "cancelled"].includes(j.state)) { jobWaiters.delete(id); cb(j); refreshStatus(); }
      } catch (_) { jobWaiters.delete(id); }
    }
  }, 1200);
  async function runTask(task, params, onDone) {
    try {
      const j = await api("/api/tasks", { task, params: params || {} });
      toast(t("r_queued", { task: taskName(task) }));
      refreshStatus();
      waitJob(j.id, (done) => {
        if (done.state === "done") toast(t("r_job_done", { task: taskName(task) }), "ok");
        else toast(t("r_job_failed", { task: taskName(task), error: done.error || done.state }), "bad");
        if (onDone) onDone(done);
      });
    } catch (e) { toast(t("err", { e: e.message }), "bad"); }
  }

  // ---------------------------------------------------------------- finding drawer
  async function openFinding(fp) {
    let f;
    try { f = await api("/api/findings/" + fp); } catch (e) { toast(t("err", { e: e.message }), "bad"); return; }
    const drawer = document.getElementById("drawer"); const back = document.getElementById("drawer-backdrop");
    const close = () => { drawer.classList.add("hidden"); back.classList.add("hidden"); };
    back.onclick = close;
    const loc = f.location ? f.location + (f.line ? ":" + f.line : "") : "—";
    const triage = (f.triage || []).filter((x) => x.summary);
    drawer.replaceChildren(
      h("div", { class: "dh" },
        h("div", { style: "flex:1;min-width:0" }, h("div", null, sev(f.severity), " ", h("span", { class: "badge", text: f.rule_id }), " ", st(f.status)),
          h("h2", { text: f.title })),
        h("button", { class: "ghost small", type: "button", onclick: close, "aria-label": t("close") }, icon("x"))),
      h("div", { class: "db" },
        h("div", { class: "kv" },
          h("div", { text: t("d_target") }), h("div", { class: "mono", text: f.target }),
          h("div", { text: t("d_loc") }), h("div", { class: "mono", text: loc }),
          h("div", { text: t("th_source") }), h("div", { text: f.source }),
          h("div", { text: t("d_first") }), h("div", { text: ago(f.first_seen) }),
          h("div", { text: t("d_last") }), h("div", { text: ago(f.last_seen) }),
          h("div", { text: t("d_occ") }), h("div", { text: f.occurrences }),
          h("div", { text: t("d_fp") }), h("div", { class: "mono", text: f.fingerprint })),
        f.description ? h("div", { class: "block" }, h("h4", { text: t("d_desc") }), h("div", { text: f.description })) : null,
        f.remediation ? h("div", { class: "block" }, h("h4", { text: t("d_fix") }), h("div", { class: "callout", text: f.remediation })) : null,
        aiButton(f.fingerprint),
        triage.length ? h("div", { class: "block" }, h("h4", { text: t("d_triage") }),
          ...triage.map((x) => h("div", { class: "callout warn" }, x.summary, h("div", { class: "muted small", text: `${x.provider} · ${ago(x.ts)}` })))) : null,
        f.evidence && Object.keys(f.evidence).length ? h("div", { class: "block" }, h("h4", { text: t("d_evidence") }),
          h("pre", { text: JSON.stringify(f.evidence, null, 2) })) : null));
    drawer.classList.remove("hidden"); back.classList.remove("hidden");
  }

  function findingRows(rows) {
    return h("div", { class: "list" }, rows.map((f) => h("div", { class: "row", style: "cursor:pointer", onclick: () => openFinding(f.fingerprint) },
      sev(f.severity), h("span", { class: "grow", text: f.title }),
      h("span", { class: "muted small mono", text: (f.location || f.target || "").split(/[\\/]/).slice(-2).join("/") }))));
  }

  // ---------------------------------------------------------------- chat
  const chat = { messages: [], busy: false };

  function agentMsg(...content) {
    return h("div", { class: "msg" }, h("div", { class: "avatar agent" }, h("img", { src: "logo.svg", alt: "" })), h("div", { class: "bubble" }, ...content));
  }
  function meMsg(text) {
    return h("div", { class: "msg me" }, h("div", { class: "bubble" }, h("p", { text })));
  }


  // ---------------------------------------------------------------- safe mini-markdown (text nodes only)
  function inline(text) {
    const out = []; const rx = /(\*\*[^*\n]+\*\*|`[^`\n]+`|\*[^*\n]+\*)/g; let last = 0; let mm;
    while ((mm = rx.exec(text))) {
      if (mm.index > last) out.push(document.createTextNode(text.slice(last, mm.index)));
      const tok = mm[0];
      if (tok.startsWith("**")) out.push(h("strong", { text: tok.slice(2, -2) }));
      else if (tok.startsWith("`")) out.push(h("code", { text: tok.slice(1, -1) }));
      else out.push(h("em", { text: tok.slice(1, -1) }));
      last = mm.index + tok.length;
    }
    if (last < text.length) out.push(document.createTextNode(text.slice(last)));
    return out;
  }
  function md(src) {
    const root = h("div", { class: "md" });
    // Small models sometimes emit HTML tags: map the harmless ones to markdown (still rendered as text).
    const norm = String(src || "").replace(/<\/?(code|kbd)>/gi, "`").replace(/<\/?(b|strong)>/gi, "**").replace(/<br\s*\/?>/gi, "\n");
    const lines = norm.replace(/\r/g, "").split("\n");
    let list = null; let para = [];
    const flush = () => { if (para.length) { root.append(h("p", null, inline(para.join(" ")))); para = []; } };
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (/^\s*```/.test(line)) {
        flush(); list = null; const code = [];
        for (i++; i < lines.length && !/^\s*```/.test(lines[i]); i++) code.push(lines[i]);
        root.append(h("pre", { class: "code" }, h("code", { text: code.join("\n") })));
        continue;
      }
      const hd = line.match(/^\s{0,3}(#{1,4})\s+(.*)$/);
      if (hd) { flush(); list = null; root.append(h(hd[1].length <= 2 ? "h3" : "h4", null, inline(hd[2]))); continue; }
      const li = line.match(/^\s*(?:[-*•]|(\d+)[.)])\s+(.*)$/);
      if (li) {
        flush();
        const tag = li[1] ? "ol" : "ul";
        if (!list || list.tagName.toLowerCase() !== tag) { list = h(tag); root.append(list); }
        list.append(h("li", null, inline(li[2])));
        continue;
      }
      if (!line.trim()) { flush(); list = null; continue; }
      if (list && /^\s{2,}\S/.test(line)) { list.lastChild.append(" ", ...inline(line.trim())); continue; }
      list = null; para.push(line.trim());
    }
    flush();
    return root;
  }

  // ---------------------------------------------------------------- agent tool steps
  const TOOL_ICONS = { run_host_audit: "monitor", scan_folder: "folder", list_findings: "bug", get_finding: "bug", agent_status: "pulse",
    create_report: "file", search_history: "search", list_targets: "folder", verify_audit_log: "shield" };
  function argText(name, args) {
    args = args || {};
    if (name === "scan_folder") { const tg = state.targets.find((x) => x.id === args.target_id); return `${tg ? tg.name : args.target_id || ""} · ${args.kind || ""}`; }
    return Object.entries(args).map(([k, v]) => `${k}: ${v}`).join(" · ");
  }
  function toolBody(name, r) {
    if (!r) return null;
    if (r.top_findings !== undefined) {
      const s = r.summary || {};
      return h("div", null, h("div", { class: "muted small", text: t("tool_found", { n: s.findings || 0 }) }), sevLegend(s.by_severity),
        r.top_findings.length ? h("div", { style: "margin-top:8px" }, findingRows(r.top_findings)) : null);
    }
    if (name === "list_findings") return r.findings.length ? findingRows(r.findings) : h("div", { class: "muted small", text: t("tool_none") });
    if (name === "get_finding") return h("div", null, h("div", null, sev(r.severity), " ", h("b", { text: r.title })),
      h("button", { class: "ghost small", type: "button", style: "margin-top:6px", onclick: () => openFinding(r.fingerprint) }, t("open_details")));
    if (name === "create_report") return h("div", { class: "mono small", text: r.path });
    if (name === "agent_status") return sevLegend(r.by_severity);
    return h("pre", { class: "code small" }, h("code", { text: JSON.stringify(r, null, 2).slice(0, 2500) }));
  }
  function toolStep(name, args) {
    const status = h("span", { class: "tool-status run" });
    const body = h("div", { class: "tool-body" });
    const el = h("details", { class: "tool" },
      h("summary", null, h("span", { class: "tool-ic" }, icon(TOOL_ICONS[name] || "sparkle")),
        h("span", { class: "tool-name", text: t("tool_" + name) === "tool_" + name ? name : t("tool_" + name) }),
        h("span", { class: "tool-args", text: argText(name, args) }), status),
      body);
    el.finish = (ev) => {
      status.className = "tool-status " + (ev.ok ? "ok" : "bad");
      status.textContent = ev.ok ? "" : t("tool_failed");
      body.replaceChildren(ev.ok ? (toolBody(name, ev.result) || h("span")) : h("div", { class: "callout bad small", text: ev.error }));
      if (ev.ok && (ev.result && (ev.result.top_findings || []).length)) el.open = true;
    };
    return el;
  }

  // ---------------------------------------------------------------- streaming agent turn
  async function sendAgent(text, box) {
    const answer = h("div", { class: "answer" });
    const steps = h("div", { class: "steps" });
    const thinking = h("div", { class: "thinking" }, h("span", { class: "spark" }, icon("sparkle")), h("span", { text: t("thinking") }));
    const meta = h("div", { class: "meta" });
    const msgEl = agentMsg(steps, thinking, answer, meta);
    box.append(msgEl); scrollChat();
    const ctl = new AbortController(); chat.abort = ctl;
    const byId = {}; let buf = ""; let raw = ""; let renderQueued = false;
    const paint = () => { renderQueued = false; answer.replaceChildren(md(raw)); answer.classList.add("streaming"); scrollChat(); };
    const handle = (ev) => {
      switch (ev.type) {
        case "session": if (ev.session_id) { state.session = ev.session_id; setPref("session", ev.session_id); } break;
        case "token": thinking.remove(); raw += ev.text; if (!renderQueued) { renderQueued = true; requestAnimationFrame(paint); } break;
        case "retract": raw = ""; answer.replaceChildren(); break;
        case "tool_call": {
          if (raw.trim()) { steps.append(h("div", { class: "pre-tool" }, md(raw))); }
          raw = ""; answer.replaceChildren();
          const st2 = toolStep(ev.name, ev.args); byId[ev.id] = st2; steps.append(st2);
          thinking.querySelector("span:last-child").textContent = t("working_on", { tool: t("tool_" + ev.name) });
          msgEl.querySelector(".bubble").insertBefore(thinking, answer);
          scrollChat(); break;
        }
        case "tool_result": if (byId[ev.id]) byId[ev.id].finish(ev); refreshStatus(); break;
        case "notice": steps.append(h("div", { class: "callout warn small", text: t("no_tools") })); break;
        case "refused": thinking.remove(); msgEl.replaceWith(refusal(t("r_refuse"), t("r_refuse_alt"))); break;
        case "error": thinking.remove(); answer.append(h("div", { class: "callout bad small", text: ev.code === "stopped" ? t("stopped_banner") : t("err", { e: ev.message }) })); break;
        case "final": raw = ev.text; paint(); answer.classList.remove("streaming");
          meta.textContent = `${ev.model} · ${(ev.ms / 1000).toFixed(1)} s` + (ev.steps.length ? ` · ${t("n_tools", { n: ev.steps.length })}` : ""); break;
        default: break;
      }
    };
    try {
      const r = await fetch("/api/agent/chat", { method: "POST", cache: "no-store", signal: ctl.signal,
        headers: { "X-MaxSec-Token": token || "", "Content-Type": "application/json" }, body: JSON.stringify({ text, session_id: state.session }) });
      if (r.status === 401) { document.getElementById("locked").classList.remove("hidden"); throw new Error("unauthorized"); }
      if (r.status === 409) { msgEl.remove(); return false; } // AI switched off meanwhile: deterministic mode
      if (!r.ok) { const d = await r.json().catch(() => ({})); throw new Error(d.error || "HTTP " + r.status); }
      const reader = r.body.getReader(); const dec = new TextDecoder();
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let nl;
        while ((nl = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, nl).trim(); buf = buf.slice(nl + 1);
          if (line) { try { handle(JSON.parse(line)); } catch (_) { /* ignore a bad line */ } }
        }
      }
    } catch (e) {
      thinking.remove();
      if (e.name === "AbortError") { answer.classList.remove("streaming"); meta.textContent = t("stopped_gen"); }
      else answer.append(h("div", { class: "callout bad small", text: t("err", { e: e.message }) }));
    } finally { chat.abort = null; thinking.remove(); answer.classList.remove("streaming"); }
    return true;
  }

  function jobCard(job) {
    const box = h("div", { class: "inner" }, h("div", null, st(job.state), " ", taskName(job.task)), h("div", { class: "progress" }, h("span")));
    const fill = (j) => {
      box.replaceChildren();
      if (j.state !== "done") { box.append(h("div", { class: "callout bad", text: t("r_job_failed", { task: taskName(j.task), error: j.error || j.state }) })); return; }
      const r = j.result || {};
      if (r.tick) {
        box.append(h("div", { text: t("r_job_done", { task: taskName(j.task) }) }),
          h("ul", null, (r.tick.ran || []).map((x) => h("li", { text: `${taskName(x.task) || x.task}: ${x.error ? x.error : `+${x.new} / ${x.seen} / -${x.resolved}`}` }))));
        return;
      }
      const s = r.summary || { by_severity: {}, coverage: {}, findings: 0 };
      box.append(h("div", null, h("b", { text: t("r_job_done", { task: taskName(j.task) }) }), r.target ? h("span", { class: "muted", text: " · " + r.target }) : null));
      box.append(sevLegend(s.by_severity));
      const cov = Object.entries(s.coverage || {}).filter(([, v]) => v).map(([k, v]) => `${k} ${v}`).join(" · ");
      if (cov) box.append(h("div", { class: "muted small", style: "margin-top:6px", text: "checks: " + cov }));
      if (r.top_findings && r.top_findings.length) box.append(h("div", { style: "margin-top:8px" }, findingRows(r.top_findings)));
    };
    if (["done", "failed", "cancelled"].includes(job.state)) fill(job);
    else waitJob(job.id, (j) => { fill(j); scrollChat(); });
    return box;
  }

  function sevLegend(by) {
    by = by || {};
    const total = SEVS.reduce((a, k) => a + (by[k] || 0), 0) || 1;
    return h("div", null,
      h("div", { class: "sevbar", style: "margin-top:8px" }, SEVS.map((k) => (by[k] ? h("span", { style: `width:${(by[k] / total) * 100}%;background:${SEV_COLORS[k]}` }) : null))),
      h("div", { class: "legend" }, SEVS.map((k) => h("span", null, h("i", { style: "background:" + SEV_COLORS[k] }), k + " ", h("b", { text: by[k] || 0 })))));
  }

  function renderReply(r) {
    const k = r.intent.kind; const p = r.intent.params || {};
    switch (k) {
      case "help":
        return agentMsg(h("p", { text: t("r_help") }), h("ul", null, t("r_help_items").map((x) => h("li", { text: x }))),
          (r.targets || []).length ? null : h("p", { class: "muted", text: t("r_targets_none") }));
      case "refuse_offensive":
        return refusal(t("r_refuse"), t("r_refuse_alt"));
      case "rejected":
        return refusal(t("r_rejected", { reason: p.reason }));
      case "unknown":
        return refusal(t("r_unknown"), t("r_refuse_alt"));
      case "run":
        return agentMsg(h("p", { text: t("r_queued", { task: taskName(r.job.task) }) }), jobCard(r.job));
      case "need_target": {
        if (!p.choices.length) return agentMsg(h("p", { text: t("r_need_target_none") }), h("button", { class: "secondary small", type: "button", onclick: () => go("settings") }, icon("folder"), t("nav_settings")));
        return agentMsg(h("p", { text: t("r_need_target") }), h("div", { class: "chips" }, p.choices.map((c) => h("button", { type: "button", onclick: () => send(`scan ${p.kind} ${c.name}`) }, c.name))));
      }
      case "status": {
        const s = r.status;
        return agentMsg(h("p", { text: t("r_status") }), h("div", { class: "inner" },
          h("div", null, st(s.emergency_stop ? "failed" : (s.degraded.length ? "unverified" : "ok")), " ",
            s.emergency_stop ? t("health_stopped") : (s.degraded.length ? t("health_degraded") : t("health_ok"))),
          sevLegend(s.by_severity),
          s.degraded.length ? h("ul", null, s.degraded.map((d) => h("li", { text: d }))) : null,
          h("div", { class: "muted small", style: "margin-top:6px", text: `${t("k_gaps")}: ${s.coverage_gaps} · ${t("k_chain")}: ${s.audit_chain.ok ? t("k_chain_ok") : t("k_chain_bad")}` })));
      }
      case "findings":
        return agentMsg(h("p", { text: r.total ? t("r_findings", { n: r.total, sev: p.min_severity }) : t("r_findings_none", { sev: p.min_severity }) }),
          r.findings.length ? h("div", { class: "inner" }, findingRows(r.findings)) : null,
          r.total > r.findings.length ? h("button", { class: "ghost small", type: "button", onclick: () => go("findings") }, t("view_all")) : null);
      case "finding_detail":
        if (!r.finding) return agentMsg(h("p", { text: r.matches ? t("r_detail_many", { n: r.matches }) : t("r_detail_none") }));
        return agentMsg(h("p", null, sev(r.finding.severity), " ", h("b", { text: r.finding.title })),
          r.finding.description ? h("p", { text: r.finding.description }) : null,
          r.finding.remediation ? h("div", { class: "callout", text: r.finding.remediation }) : null,
          h("button", { class: "ghost small", type: "button", style: "margin-top:8px", onclick: () => openFinding(r.finding.fingerprint) }, t("open_details")),
          aiButton(r.finding.fingerprint));
      case "report":
        return agentMsg(h("p", { text: t("r_report", { fmt: r.report.format.toUpperCase() }) }), h("div", { class: "inner mono", text: r.report.path }));
      case "stop":
        return agentMsg(h("div", { class: "callout bad", text: t("r_stop", { n: r.result.cancelled }) }));
      case "resume":
        return agentMsg(h("div", { class: "callout", text: t("r_resume") }));
      case "verify_audit":
        return agentMsg(h("div", { class: r.result.ok ? "callout" : "callout bad", text: r.result.ok ? t("r_verify_ok", { rows: r.result.rows }) : t("r_verify_bad", { id: r.result.first_bad_id }) }));
      case "audit_tail":
        return agentMsg(h("p", { text: t("r_audit") }), h("div", { class: "inner" }, h("div", { class: "list" }, r.audit.map((a) => h("div", { class: "row" }, st(a.decision), h("span", { class: "grow mono", text: `${a.actor} ${a.action} ${a.target}` }), h("span", { class: "muted small", text: ago(a.ts) }))))));
      case "targets":
        return agentMsg(h("p", { text: r.targets.length ? t("r_targets") : t("r_targets_none") }), h("ul", null, r.targets.map((x) => h("li", null, h("b", { text: x.name }), " ", h("span", { class: "muted mono", text: x.path })))));
      case "history_search":
        return agentMsg(h("p", { text: r.hits.length ? t("r_history") : t("r_history_none") }),
          r.hits.length ? h("div", { class: "inner" }, h("div", { class: "list" }, r.hits.map((x) => h("div", { class: "row", style: "cursor:pointer", onclick: () => openSession(x.session_id) },
            h("span", { class: "grow", text: x.snippet }), h("span", { class: "muted small", text: ago(x.ts) }))))) : null);
      default:
        return refusal(t("r_unknown"));
    }
  }
  function refusal(text, alt) {
    const m2 = agentMsg(h("p", null, h("b", { text })), alt ? h("p", { class: "muted", text: alt }) : null);
    m2.querySelector(".bubble").classList.add("refusal");
    return m2;
  }

  function scrollChat() { const box = document.getElementById("messages"); if (box) box.scrollTop = box.scrollHeight; }

  function setBusy(b) {
    chat.busy = b;
    const btn = document.querySelector(".send-btn");
    if (btn) { btn.replaceChildren(icon(b ? "stop" : "send")); btn.classList.toggle("busy", b); btn.title = b ? t("stop_gen") : t("send"); }
  }
  const aiOn = () => state.ai && state.ai.provider !== "none";
  async function send(text) {
    text = (text || "").trim();
    if (!text || chat.busy) return;
    const box = document.getElementById("messages");
    box.querySelector(".welcome")?.remove();
    document.getElementById("chat-chips")?.classList.add("hidden");
    box.append(meMsg(text));
    if (aiOn()) {
      setBusy(true);
      try { if (await sendAgent(text, box)) { loadSessions(); refreshStatus(); return; } } finally { setBusy(false); }
    }
    chat.busy = true;
    const typing = agentMsg(h("div", { class: "typing" }, h("span"), h("span"), h("span")));
    box.append(typing); scrollChat();
    try {
      const r = await api("/api/chat", { text, session_id: state.session });
      if (r.session_id && r.session_id !== state.session) { state.session = r.session_id; setPref("session", r.session_id); }
      typing.replaceWith(renderReply(r));
      loadSessions();
      refreshStatus();
    } catch (e) {
      typing.replaceWith(refusal(t("err", { e: e.message })));
    } finally { chat.busy = false; scrollChat(); }
  }

  function welcome() {
    const card = (ic, label, cmd) => h("div", { class: "card", onclick: () => send(cmd) }, h("div", { class: "task-card" }, h("div", { class: "ic" }, icon(ic)), h("div", { class: "title", text: label })));
    const on = aiOn();
    return h("div", { class: "welcome" }, h("img", { src: "logo.svg", alt: "" }), h("h2", { text: t("welcome_title") }),
      h("p", { class: "muted", text: on ? t("welcome_body_ai") : t("welcome_body") }),
      on ? null : h("div", { class: "connect-ai" }, icon("sparkle"), h("span", { text: t("connect_ai_hint") }),
        h("button", { class: "primary small", type: "button", onclick: () => togglePanel(true) }, t("connect_ai"))),
      h("div", { class: "grid two" },
        card("monitor", t("chip_host"), on ? t("ask_host") : t("s_host")),
        card("folder", t("chip_scan"), on ? t("ask_scan") : t("s_scan")),
        card("bug", t("chip_findings"), on ? t("ask_findings") : t("s_findings")),
        card("shield", t("chip_fix"), on ? t("ask_fix") : t("s_status"))));
  }

  async function loadSessions() {
    const list = document.getElementById("recents");
    let sessions = [];
    try { sessions = (await api("/api/history")).sessions.filter((x) => x.channel === "desktop" && x.message_count).slice(0, 15); } catch (_) { /* ignore */ }
    list.replaceChildren(...(sessions.length ? sessions.map((x) => h("button", { class: x.id === state.session ? "active" : "", type: "button", title: x.summary || x.title, onclick: () => openSession(x.id) }, x.title))
      : [h("div", { class: "muted small", style: "padding:4px 12px", text: t("no_sessions") })]));
  }
  async function newChat() {
    try { const r = await api("/api/history/new", {}); state.session = r.session_id; setPref("session", r.session_id); } catch (_) { state.session = null; }
    if (state.view !== "chat") go("chat"); else renderChat();
  }

  // Re-render a stored agent message from its structured data (history keeps no HTML).
  function replayed(msg) {
    const d = msg.data || {}; const k = d.intent && d.intent.kind;
    const meta = h("div", { class: "meta", text: ago(msg.ts) });
    if (k === "refuse_offensive") return refusal(t("r_refuse"), t("r_refuse_alt"));
    if (k === "unknown") return refusal(t("r_unknown"));
    if (k === "rejected") return refusal(t("r_rejected", { reason: (d.intent.params || {}).reason || "" }));
    if (k === "help") return renderReply({ intent: { kind: "help", params: {} }, targets: [true] });
    if (msg.kind === "job_result" && d.via === "agent") return null; // shown inside the agent's tool step
    if (msg.kind === "job_result" && d.task) {
      const ok = d.state === "done";
      return agentMsg(h("p", null, st(d.state || "done"), " ", h("b", { text: ok ? t("r_job_done", { task: taskName(d.task) }) : t("r_job_failed", { task: taskName(d.task), error: "" }) }),
        d.params && d.params.kind ? h("span", { class: "muted", text: " · " + d.params.kind }) : null),
        d.summary ? sevLegend(d.summary.by_severity) : h("p", { class: "muted", text: msg.text }), meta);
    }
    if (d.task && d.job_id) return agentMsg(h("p", { text: t("r_queued", { task: taskName(d.task) }) }), meta);
    if (msg.kind === "llm") {
      const steps = (d.steps || []).map((x) => {
        const el = toolStep(x.name, x.args); el.finish({ ok: x.ok, error: x.error, result: null });
        el.querySelector(".tool-body").replaceChildren(h("div", { class: "muted small", text: x.ok ? t("tool_replay") : (x.error || "") }));
        return el;
      });
      meta.textContent = `${ago(msg.ts)}${d.model ? " · " + d.model : ""}`;
      return agentMsg(h("div", { class: "steps" }, steps), h("div", { class: "answer" }, md(msg.text)), meta);
    }
    if (msg.kind === "error") return refusal(msg.text);
    return agentMsg(h("p", { text: msg.text }), meta);
  }

  async function openSession(id) {
    state.session = id; setPref("session", id);
    if (state.view !== "chat") { go("chat"); return; }
    const box = document.getElementById("messages");
    box.replaceChildren();
    try {
      const d = await api("/api/history/" + id);
      for (const msg of d.messages) {
        if (msg.role === "operator") box.append(meMsg(msg.text));
        else { const el = replayed(msg); if (el) box.append(el); }
      }
      if (!d.messages.length) box.append(welcome());
      else document.getElementById("chat-chips")?.classList.add("hidden");
    } catch (_) { state.session = null; box.append(welcome()); }
    loadSessions(); scrollChat();
  }

  function renderChat() {
    const ta = h("textarea", { id: "composer", rows: "1", placeholder: aiOn() ? t("placeholder_ai") : t("placeholder"), maxlength: aiOn() ? "2000" : "500" });
    const submit = () => { const v = ta.value; ta.value = ""; ta.style.height = "auto"; send(v); };
    ta.addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); submit(); } });
    ta.addEventListener("input", () => { ta.style.height = "auto"; ta.style.height = Math.min(180, ta.scrollHeight) + "px"; });
    const chipsDef = aiOn() ? [["chip_host", "ask_host"], ["chip_findings", "ask_findings"], ["chip_fix", "ask_fix"], ["chip_report", "ask_report"]]
      : [["chip_host", "s_host"], ["chip_scan", "s_scan"], ["chip_findings", "s_findings"], ["chip_status", "s_status"], ["chip_report", "s_report"], ["chip_help", "s_help"]];
    viewEl.replaceChildren(h("div", { class: "chat" },
      state.status && state.status.emergency_stop ? h("div", { style: "padding:0 24px" }, stoppedBanner()) : null,
      h("div", { class: "messages", id: "messages" }),
      h("div", { class: "composer" },
        h("div", { class: "chips", id: "chat-chips" }, chipsDef.map(([l, x]) => h("button", { type: "button", onclick: () => send(t(x)) }, t(l)))),
        h("div", { class: "prompt-box" }, ta, h("button", { class: "send-btn", type: "button", title: t("send"),
          onclick: () => (chat.busy && chat.abort ? chat.abort.abort() : submit()) }, icon("send"))),
        h("div", { class: "compose-note" }, icon("lock"),
          h("span", { text: aiOn() ? t("compose_note_ai", { m: state.ai.model }) : t("compose_note") })))));
    state.session = state.session || pref("session", null);
    if (state.session) openSession(state.session); else { document.getElementById("messages").append(welcome()); loadSessions(); }
    setTimeout(() => ta.focus(), 50);
  }

  // ---------------------------------------------------------------- run settings panel (AI model)
  async function loadAi() {
    try { state.ai = await api("/api/ai"); } catch (_) { /* ignore */ }
    renderChrome();
  }
  function togglePanel(open) {
    state.panel = open === undefined ? !state.panel : open; setPref("panel", state.panel ? "1" : "0");
    appEl.classList.toggle("panel-open", state.panel);
    if (state.panel) renderRunPanel();
  }
  function sw(checked, onchange) {
    const inp = h("input", { type: "checkbox" }); inp.checked = !!checked; inp.addEventListener("change", () => onchange(inp.checked));
    return h("label", { class: "switch" }, inp, h("span"));
  }
  function renderRunPanel() {
    const panel = document.getElementById("runpanel");
    const ai = state.ai;
    if (!ai) { panel.replaceChildren(h("div", { class: "rp-body", text: "…" })); return; }
    const draft = { provider: ai.provider, endpoint: ai.endpoint, model: ai.model, timeout_seconds: ai.timeout_seconds, allow_cloud: ai.allow_cloud,
      history: JSON.parse(JSON.stringify(ai.history)) };
    const presetOf = () => {
      if (draft.provider === "none") return "off";
      const p = ai.presets.find((x) => x.provider === draft.provider && x.endpoint === draft.endpoint);
      if (p) return p.id;
      return draft.provider === "ollama" ? "ollama" : (/^https:/.test(draft.endpoint) ? "cloud" : "llamacpp");
    };
    const endpoint = h("input", { type: "url", value: draft.endpoint, placeholder: "http://127.0.0.1:11434", spellcheck: "false" });
    const model = h("input", { type: "text", value: draft.model, placeholder: "llama3.1:8b", spellcheck: "false" });
    const key = h("input", { type: "password", placeholder: ai.api_key_set ? "••••••••  (" + t("key_saved") + ")" : t("key_ph"), autocomplete: "off" });
    const timeout = h("input", { type: "range", min: "5", max: "900", step: "5", value: String(draft.timeout_seconds) });
    const timeoutLbl = h("span", { class: "rp-hint", text: Math.round(draft.timeout_seconds) + " s" });
    timeout.addEventListener("input", () => { draft.timeout_seconds = Number(timeout.value); timeoutLbl.textContent = timeout.value + " s"; });
    const ctxChars = h("input", { type: "range", min: "0", max: "4000", step: "100", value: String(draft.history.ai_context_chars) });
    const ctxLbl = h("span", { class: "rp-hint", text: draft.history.ai_context_chars + " " + t("chars") });
    ctxChars.addEventListener("input", () => { draft.history.ai_context_chars = Number(ctxChars.value); ctxLbl.textContent = ctxChars.value + " " + t("chars"); });
    const embModel = h("input", { type: "text", value: draft.history.embeddings.model, spellcheck: "false" });
    const result = h("div");
    const cloudBox = h("div", { class: "rp-section" });
    const keyBox = h("div", { class: "rp-section" });
    const fieldsBox = h("div", { class: "rp-section" });
    const isLocal = () => /^https?:\/\/(127\.\d+\.\d+\.\d+|localhost|\[::1\])(:\d+)?(\/|$)/i.test(endpoint.value.trim());
    const presets = h("div", { class: "rp-presets" });
    const drawPresets = () => presets.replaceChildren(...ai.presets.map((p) => h("button", { type: "button", class: presetOf() === p.id ? "active" : "",
      onclick: () => {
        draft.provider = p.provider; if (p.endpoint) { draft.endpoint = p.endpoint; endpoint.value = p.endpoint; }
        if (p.model && (!model.value || ai.presets.some((q) => q.model === model.value))) { draft.model = p.model; model.value = p.model; }
        refresh();
      } }, t("preset_" + p.id), h("small", { text: t("preset_" + p.id + "_d") }))));
    const refresh = () => {
      drawPresets();
      fieldsBox.classList.toggle("hidden", draft.provider === "none");
      const cloud = draft.provider !== "none" && !isLocal();
      cloudBox.classList.toggle("hidden", !cloud);
      keyBox.classList.toggle("hidden", draft.provider !== "openai_compatible");
    };
    endpoint.addEventListener("input", () => { draft.endpoint = endpoint.value.trim(); refresh(); });
    model.addEventListener("input", () => { draft.model = model.value.trim(); });
    const consent = sw(draft.allow_cloud, (v) => { draft.allow_cloud = v; });
    cloudBox.append(h("div", { class: "callout warn small", text: t("cloud_warn") }), h("div", { class: "rp-row" }, h("span", { text: t("allow_cloud") }), consent));
    keyBox.append(h("label", { text: t("api_key") }), key,
      h("div", { class: "rp-row" }, h("span", { class: "key-state rp-hint", text: ai.api_key_set ? t("key_saved_where", { s: ai.key_storage === "dpapi" ? "Windows DPAPI" : ai.key_storage }) : t("key_none") }),
        ai.api_key_set ? h("button", { class: "ghost small", type: "button", onclick: () => save({ clear_key: true }) }, t("remove")) : null));
    fieldsBox.append(h("label", { text: t("endpoint") }), endpoint, h("label", { text: t("model") }), model,
      h("div", { class: "rp-row" }, h("span", { class: "rp-label", text: t("timeout") }), timeoutLbl), timeout);
    const save = async (extra) => {
      const body = { provider: draft.provider, endpoint: draft.endpoint, model: draft.model, timeout_seconds: draft.timeout_seconds,
        allow_cloud: draft.allow_cloud, history: draft.history, ...(extra || {}) };
      if (key.value) body.api_key = key.value;
      try { state.ai = await api("/api/ai", body); key.value = ""; toast(t("ok_saved"), "ok"); renderChrome(); renderRunPanel(); if (state.view === "chat" && !chat.busy) renderChat(); }
      catch (e) { result.replaceChildren(h("div", { class: "callout bad small", text: e.message })); }
    };
    const test = async () => {
      result.replaceChildren(h("div", { class: "rp-hint", text: t("testing") }));
      try {
        const r = await api("/api/ai/test", {});
        result.replaceChildren(h("div", { class: r.status === "ok" ? "callout small" : "callout bad small" },
          h("b", { text: r.status === "ok" ? t("test_ok", { ms: r.ms }) : t("test_fail", { s: r.status }) }), r.detail ? h("div", { class: "rp-hint", text: r.detail }) : null,
          r.summary ? h("div", { class: "rp-hint", text: r.summary }) : null));
      } catch (e) { result.replaceChildren(h("div", { class: "callout bad small", text: e.message })); }
    };
    panel.replaceChildren(
      h("div", { class: "rp-head" }, h("h2", { text: t("run_settings") }), h("button", { class: "icon-btn", type: "button", title: t("close"), onclick: () => togglePanel(false) }, icon("x"))),
      h("div", { class: "rp-body" },
        h("div", { class: "rp-section" }, h("span", { class: "rp-label", text: t("ai_model") }), presets, h("div", { class: "rp-hint", text: t("ai_role") })),
        fieldsBox, cloudBox, keyBox,
        h("div", { class: "rp-section" }, h("span", { class: "rp-label", text: t("hist_ctx") }),
          h("div", { class: "rp-row" }, h("span", { text: t("hist_ctx_on") }), sw(draft.history.ai_context, (v) => { draft.history.ai_context = v; })),
          h("div", { class: "rp-row" }, h("span", { class: "rp-hint", text: t("hist_ctx_budget") }), ctxLbl), ctxChars),
        h("div", { class: "rp-section" }, h("span", { class: "rp-label", text: t("semantic") }),
          h("div", { class: "rp-row" }, h("span", { text: t("semantic_on") }), sw(draft.history.embeddings.enabled, (v) => { draft.history.embeddings.enabled = v; })),
          embModel, h("div", { class: "rp-hint", text: t("semantic_d") })),
        h("div", { class: "rp-row" },
          h("button", { class: "primary", type: "button", onclick: () => { draft.history.embeddings.model = embModel.value.trim(); save(); } }, t("save")),
          h("button", { class: "secondary", type: "button", onclick: test }, icon("sparkle"), t("test_conn"))),
        result));
    refresh();
  }

  async function aiTriage(fp, box) {
    box.replaceChildren(h("div", { class: "ai-card" }, h("div", { class: "ai-head" }, icon("sparkle"), t("ai_thinking")), h("div", { class: "progress" }, h("span"))));
    try {
      const r = await api("/api/triage", { fingerprint: fp });
      const ok = r.status === "ok";
      box.replaceChildren(h("div", { class: "ai-card" },
        h("div", { class: "ai-head" }, icon("sparkle"), `${r.provider} · ${ok ? (r.priority || "") + (r.confidence != null ? " · " + Math.round(r.confidence * 100) + "%" : "") : r.status}`),
        h("div", { text: ok ? r.summary : (r.detail || r.status) }),
        ok ? h("div", { class: "rp-hint", style: "margin-top:4px", text: t("ai_advisory") }) : null));
    } catch (e) { box.replaceChildren(h("div", { class: "callout bad small", text: e.message })); }
  }
  function aiButton(fp) {
    const box = h("div");
    const off = state.ai && state.ai.provider === "none";
    const btn = h("button", { class: "secondary small", type: "button", onclick: () => (off ? togglePanel(true) : aiTriage(fp, box)) }, icon("sparkle"), off ? t("ai_setup") : t("ai_analyze"));
    return h("div", { style: "margin-top:8px" }, btn, box);
  }

  // ---------------------------------------------------------------- dashboard
  async function renderDashboard() {
    let ov;
    try { ov = await api("/api/overview"); } catch (e) { viewEl.replaceChildren(h("div", { class: "empty", text: t("err", { e: e.message }) })); return; }
    state.status = ov.status; renderChrome();
    const s = ov.status; const by = s.by_severity;
    const crit = (by.critical || 0) + (by.high || 0);
    let top = [];
    try { top = (await api("/api/findings?min=medium")).slice(0, 6); } catch (_) { /* ignore */ }
    const kpi = (label, value, hint, cls) => h("div", { class: "card kpi-card " + (cls || "") }, h("div", { class: "label", text: label }), h("div", { class: "value", text: value }), h("div", { class: "hint", text: hint || "" }));
    const quick = h("div", { class: "card" }, h("h3", { text: t("quick") }), h("div", { class: "controls", style: "display:flex;gap:8px;flex-wrap:wrap" },
      h("button", { class: "primary", type: "button", onclick: () => runTask("host_audit", {}, () => go("dashboard")) }, icon("monitor"), t("t_host_audit")),
      h("button", { class: "secondary", type: "button", onclick: () => go("tasks") }, icon("folder"), t("t_scan")),
      h("button", { class: "secondary", type: "button", onclick: () => runTask("scheduler_tick", {}, () => go("dashboard")) }, icon("pulse"), t("t_scheduler_tick")),
      h("button", { class: "secondary", type: "button", onclick: () => go("reports") }, icon("file"), t("nav_reports"))));
    const sources = Object.entries(s.by_source || {}).sort((a, b) => b[1] - a[1]);
    viewEl.replaceChildren(
      stoppedBanner(),
      h("div", { class: "grid kpi" },
        kpi(t("k_open"), s.open_findings, "", s.open_findings ? "" : "good"),
        kpi(t("k_crit"), crit, `critical ${by.critical || 0} · high ${by.high || 0}`, crit ? "alert" : "good"),
        kpi(t("k_gaps"), s.coverage_gaps, t("k_gaps_hint")),
        kpi(t("k_chain"), s.audit_chain.ok ? t("k_chain_ok") : t("k_chain_bad"), t("k_rows", { n: s.audit_chain.rows }), s.audit_chain.ok ? "good" : "alert")),
      h("div", { class: "section-gap" }),
      h("div", { class: "grid two" },
        h("div", { class: "card" }, h("h3", { text: t("sev_dist") }), sevLegend(by),
          h("div", { class: "section-gap" }),
          h("h3", null, t("top_findings"), h("button", { class: "ghost small right", type: "button", onclick: () => go("findings") }, t("view_all"))),
          top.length ? findingRows(top) : h("div", { class: "empty", text: s.heartbeats.length ? t("no_findings") : t("never_run") })),
        h("div", { class: "grid" },
          h("div", { class: "card" }, h("h3", { text: t("health") }),
            s.degraded.length ? h("div", { class: "list" }, s.degraded.map((d) => h("div", { class: "row" }, h("span", { class: "dot warn" }), h("span", { class: "grow", text: d })))) : h("div", { class: "callout", text: t("degraded_none") }),
            h("div", { class: "list", style: "margin-top:8px" }, s.heartbeats.map((hb) => h("div", { class: "row" }, st(hb.status), h("span", { class: "grow", text: hb.component }), h("span", { class: "muted small", text: ago(hb.ts) }))))),
          h("div", { class: "card" }, h("h3", { text: t("by_source") }),
            sources.length ? h("div", { class: "list" }, sources.map(([k, v]) => h("div", { class: "row" }, h("span", { class: "grow", text: k }), h("span", { class: "badge", text: v })))) : h("div", { class: "empty small", text: "—" })),
          quick)),
      h("div", { class: "section-gap" }),
      h("div", { class: "card" }, h("h3", { text: t("recent_jobs") }), jobsTable(ov.jobs)));
  }

  function jobsTable(jobs) {
    if (!jobs.length) return h("div", { class: "empty small", text: t("no_jobs") });
    return h("table", { class: "tbl" }, h("thead", null, h("tr", null, [t("th_task"), t("th_state"), t("th_started"), t("th_result")].map((x) => h("th", { text: x })))),
      h("tbody", null, jobs.map((j) => {
        const s = j.result && j.result.summary;
        const res = j.error ? j.error : s ? `${s.findings} findings` : (j.result && j.result.tick ? `${(j.result.tick.ran || []).length} task(s)` : "");
        return h("tr", null, h("td", null, taskName(j.task), j.params && j.params.kind ? h("span", { class: "muted", text: ` · ${j.params.kind}` }) : null),
          h("td", null, st(j.state)), h("td", { class: "muted", text: ago(j.started_at || j.created_at) }), h("td", { class: "trunc", text: res }));
      })));
  }

  // ---------------------------------------------------------------- findings
  async function renderFindings() {
    const f = state.findingsFilter;
    const sel = h("select", { onchange: (e) => { f.min = e.target.value; load(); } }, SEVS.slice().reverse().map((s) => h("option", { value: s, selected: f.min === s ? true : null, text: s })));
    const res = h("input", { type: "checkbox" }); res.checked = f.resolved; res.addEventListener("change", () => { f.resolved = res.checked; load(); });
    const q = h("input", { type: "search", placeholder: t("f_search"), value: f.q, style: "min-width:260px" });
    const body = h("div", { class: "card", style: "padding:0;overflow:auto" });
    let rows = [];
    const draw = () => {
      const needle = f.q.toLowerCase();
      const shown = rows.filter((r) => !needle || [r.title, r.rule_id, r.location, r.target, r.source].some((x) => (x || "").toLowerCase().includes(needle)));
      if (!shown.length) { body.replaceChildren(h("div", { class: "empty", text: t("no_findings") })); return; }
      body.replaceChildren(h("table", { class: "tbl" },
        h("thead", null, h("tr", null, [t("th_sev"), t("th_rule"), t("th_title"), t("th_where"), t("th_source"), t("th_status"), t("th_seen")].map((x) => h("th", { text: x })))),
        h("tbody", null, shown.map((r) => h("tr", { class: "click", onclick: () => openFinding(r.fingerprint) },
          h("td", null, sev(r.severity)), h("td", { class: "mono", text: r.rule_id }), h("td", { text: r.title }),
          h("td", { class: "mono trunc", text: r.location ? r.location + (r.line ? ":" + r.line : "") : r.target }),
          h("td", { text: r.source }), h("td", null, st(r.status)), h("td", { class: "muted", text: ago(r.last_seen) }))))));
    };
    q.addEventListener("input", () => { f.q = q.value; draw(); });
    async function load() {
      try { rows = await api(`/api/findings?min=${f.min}&resolved=${f.resolved ? 1 : 0}`); } catch (e) { toast(t("err", { e: e.message }), "bad"); rows = []; }
      draw();
    }
    viewEl.replaceChildren(h("div", { class: "toolbar" }, h("span", { class: "muted", text: t("f_min") }), sel, q, h("span", { class: "spacer" }), h("label", { class: "check" }, res, t("f_resolved"))), body);
    load();
  }

  // ---------------------------------------------------------------- tasks
  async function renderTasks() {
    let targets = [];
    try { targets = await api("/api/targets"); } catch (_) { /* ignore */ }
    const jobsBox = h("div");
    const loadJobs = async () => { try { jobsBox.replaceChildren(jobsTable(await api("/api/jobs"))); } catch (_) { /* ignore */ } };
    const card = (task, ic, controls) => h("div", { class: "card task-card" }, h("div", { class: "ic" }, icon(ic)),
      h("div", { class: "cat", text: { host_audit: "MONITOR", scan: "STATIC_AUDIT", fim: "MONITOR", cloudflare: "INVENTORY", scheduler_tick: "MONITOR" }[task] }),
      h("div", { class: "title", text: t("t_" + task) }), h("div", { class: "desc", text: t("t_" + task + "_d") }), h("div", { class: "controls" }, controls));
    const runBtn = (task, getParams) => h("button", { class: "primary", type: "button", onclick: () => { const p = getParams ? getParams() : {}; if (p) runTask(task, p, loadJobs); setTimeout(loadJobs, 300); } }, icon("play"), t("run_now"));
    const usable = targets.filter((x) => x.exists);
    const tsel = h("select", { style: "flex-basis:100%" }, h("option", { value: "", text: usable.length ? t("choose_target") : t("add_folder_first") }), usable.map((x) => h("option", { value: x.id, text: x.name })));
    if (usable.length === 1) tsel.value = usable[0].id;
    const ksel = h("select", null, ["all", "secrets", "workflows", "firebase", "deps"].map((k) => h("option", { value: k, text: t("kind_" + k) })));
    const scanParams = () => { if (!tsel.value) { toast(t("r_need_target"), "bad"); return null; } return { kind: ksel.value, target_id: tsel.value }; };
    viewEl.replaceChildren(stoppedBanner(),
      h("div", { class: "grid three" },
        card("host_audit", "monitor", [runBtn("host_audit")]),
        card("scan", "folder", [tsel, ksel, runBtn("scan", scanParams), usable.length ? null : h("button", { class: "ghost", type: "button", onclick: () => go("settings") }, icon("plus"), t("add"))]),
        card("scheduler_tick", "pulse", [runBtn("scheduler_tick")]),
        card("fim", "lock", [runBtn("fim")]),
        card("cloudflare", "cloud", [runBtn("cloudflare")])),
      h("div", { class: "section-gap" }),
      h("div", { class: "card" }, h("h3", { text: t("job_history") }), jobsBox));
    loadJobs();
  }

  // ---------------------------------------------------------------- monitor
  async function renderMonitor() {
    let s;
    try { s = await api("/api/status"); } catch (e) { return; }
    state.status = s; renderChrome();
    const tasks = Object.entries(s.schedule.tasks);
    viewEl.replaceChildren(stoppedBanner(),
      h("div", { class: "grid two" },
        h("div", { class: "card" }, h("h3", null, t("m_title"), h("span", { class: "right" }, st(s.monitoring ? "running" : "skipped"))),
          h("p", { class: "muted", text: t("m_desc", { s: s.schedule.tick_seconds }) }),
          h("button", { class: s.monitoring ? "secondary" : "primary", type: "button", disabled: s.emergency_stop ? true : null, onclick: async () => {
            try { await api("/api/monitor", { enabled: !s.monitoring }); } catch (e) { toast(t("err", { e: e.message }), "bad"); }
            renderMonitor();
          } }, icon(s.monitoring ? "stop" : "play"), s.monitoring ? t("m_off") : t("m_on"))),
        h("div", { class: "card" }, h("h3", { text: t("degraded") }),
          s.degraded.length ? h("div", { class: "list" }, s.degraded.map((d) => h("div", { class: "row" }, h("span", { class: "dot warn" }), h("span", { class: "grow", text: d })))) : h("div", { class: "callout", text: t("degraded_none") }))),
      h("div", { class: "section-gap" }),
      h("div", { class: "grid two" },
        h("div", { class: "card" }, h("h3", { text: t("schedule") }),
          h("table", { class: "tbl" }, h("thead", null, h("tr", null, [t("th_task"), t("th_every"), t("th_last"), t("th_status")].map((x) => h("th", { text: x })))),
            h("tbody", null, tasks.map(([name, mins]) => {
              const ts = s.tasks[name];
              return h("tr", null, h("td", { text: name }), h("td", { text: mins ? t("minutes", { n: mins }) : t("off") }),
                h("td", { class: "muted", text: ts ? ago(ts.last_run) : "—" }), h("td", null, ts ? st(ts.last_status === "ok" ? "ok" : "failed") : st("skipped")));
            })))),
        h("div", { class: "card" }, h("h3", { text: t("heartbeats") }),
          s.heartbeats.length ? h("table", { class: "tbl" }, h("thead", null, h("tr", null, [t("th_component"), t("th_status"), t("th_age")].map((x) => h("th", { text: x })))),
            h("tbody", null, s.heartbeats.map((hb) => h("tr", null, h("td", { text: hb.component }), h("td", null, st(hb.status)), h("td", { class: "muted", text: ago(hb.ts) }))))) : h("div", { class: "empty", text: t("never_run") }))));
  }

  // ---------------------------------------------------------------- reports
  function renderReports() {
    const out = h("div");
    const gen = async (fmt) => {
      try {
        const r = await api("/api/report", { format: fmt });
        const type = { html: "text/html", md: "text/markdown", json: "application/json", sarif: "application/sarif+json" }[fmt] || "text/plain";
        const url = URL.createObjectURL(new Blob([r.content], { type }));
        const a = h("a", { href: url, download: r.filename }); document.body.append(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 10000);
        out.prepend(h("div", { class: "card", style: "margin-top:12px" }, h("h3", null, icon("file"), t("generated"), h("span", { class: "right badge", text: fmt.toUpperCase() })),
          sevLegend(r.summary.by_severity), h("div", { class: "muted small", style: "margin-top:8px" }, t("saved_to") + ": ", h("span", { class: "mono", text: r.path }))));
        toast(t("generated"), "ok");
      } catch (e) { toast(t("err", { e: e.message }), "bad"); }
    };
    const card = (fmt, desc) => h("div", { class: "card task-card" }, h("div", { class: "ic" }, icon("file")), h("div", { class: "title", text: fmt.toUpperCase() }), h("div", { class: "desc", text: t(desc) }),
      h("div", { class: "controls" }, h("button", { class: "primary", type: "button", onclick: () => gen(fmt) }, t("generate"))));
    viewEl.replaceChildren(h("p", { class: "muted", text: t("rep_desc") }),
      h("div", { class: "grid kpi" }, card("html", "rep_html"), card("md", "rep_md"), card("sarif", "rep_sarif"), card("json", "rep_json")), out);
  }

  // ---------------------------------------------------------------- history
  async function renderHistory() {
    let d;
    try { d = await api("/api/history"); } catch (e) { return; }
    if (!d.stats.enabled) { viewEl.replaceChildren(h("div", { class: "empty", text: t("h_disabled") })); return; }
    const q = h("input", { type: "search", placeholder: t("search_history"), style: "min-width:320px" });
    const list = h("div", { class: "card", style: "padding:0" });
    const draw = (rows, isSearch) => {
      if (!rows.length) { list.replaceChildren(h("div", { class: "empty", text: t("no_sessions") })); return; }
      list.replaceChildren(h("table", { class: "tbl" }, h("tbody", null, rows.map((s) => h("tr", null,
        h("td", { style: "width:110px" }, h("span", { class: "badge", text: s.channel || s.role })),
        h("td", null, h("div", { text: isSearch ? s.snippet : s.title }), h("div", { class: "muted small", text: isSearch ? s.title : (s.summary || "") })),
        h("td", { class: "muted", style: "width:110px", text: ago(s.updated_at || s.ts) }),
        h("td", { style: "width:190px;text-align:right" },
          h("button", { class: "ghost small", type: "button", onclick: () => openSession(s.session_id || s.id) }, t("h_open")), " ",
          isSearch ? null : h("button", { class: "ghost small", type: "button", onclick: async () => {
            if (!confirm(t("confirm_delete"))) return;
            await api("/api/history/delete", { session_id: s.id }); if (state.session === s.id) state.session = null; renderHistory();
          } }, t("h_delete"))))))));
    };
    let timer = null;
    q.addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(async () => {
      const v = q.value.trim(); if (!v) { draw(d.sessions, false); return; }
      try { draw(await api("/api/history-search?q=" + encodeURIComponent(v)), true); } catch (_) { /* ignore */ }
    }, 250); });
    const s = d.stats;
    viewEl.replaceChildren(
      h("div", { class: "toolbar" }, q, h("span", { class: "spacer" }),
        h("span", { class: "chip", text: t("h_stats", { s: s.sessions, m: s.messages, kb: Math.round(s.bytes / 1024) }) }),
        h("span", { class: "chip" + (s.semantic ? " on" : ""), text: s.semantic ? t("h_semantic_on") : t("h_semantic_off") })),
      h("p", { class: "muted small", text: t("h_explain") }), list);
    draw(d.sessions, false);
  }

  // ---------------------------------------------------------------- audit
  async function renderAudit() {
    const res = h("span");
    const body = h("div", { class: "card", style: "padding:0;overflow:auto" });
    viewEl.replaceChildren(h("div", { class: "toolbar" }, h("button", { class: "secondary", type: "button", onclick: async () => {
      const v = await api("/api/audit/verify");
      res.replaceChildren(h("span", { class: v.ok ? "callout" : "callout bad", style: "padding:6px 10px", text: v.ok ? t("r_verify_ok", { rows: v.rows }) : t("r_verify_bad", { id: v.first_bad_id }) }));
    } }, icon("shield"), t("verify")), res), body);
    const rows = await api("/api/audit?n=200");
    body.replaceChildren(h("table", { class: "tbl" }, h("thead", null, h("tr", null, [t("th_time"), t("th_actor"), t("th_action"), t("th_decision"), t("th_target")].map((x) => h("th", { text: x })))),
      h("tbody", null, rows.map((r) => h("tr", null, h("td", { class: "muted", text: ago(r.ts), title: r.ts }), h("td", { text: r.actor }), h("td", { class: "mono", text: r.action }),
        h("td", null, st(r.decision)), h("td", { class: "mono trunc", text: r.target + (r.detail ? " · " + r.detail : "") }))))));
  }

  // ---------------------------------------------------------------- settings
  async function renderSettings() {
    let targets = [], sys = {};
    try { [targets, sys] = await Promise.all([api("/api/targets"), api("/api/system")]); } catch (_) { /* ignore */ }
    const path = h("input", { type: "text", placeholder: t("path_ph"), style: "flex:2;min-width:260px" });
    const name = h("input", { type: "text", placeholder: t("name_ph"), style: "flex:1;min-width:140px" });
    const add = async () => {
      try { await api("/api/targets", { path: path.value, name: name.value || null }); toast(t("ok_saved"), "ok"); renderSettings(); }
      catch (e) { toast(t("err", { e: e.message }), "bad"); }
    };
    const theme = document.documentElement.dataset.theme;
    viewEl.replaceChildren(
      h("div", { class: "card" }, h("h3", null, icon("folder"), t("targets")), h("p", { class: "muted", text: t("targets_desc") }),
        h("div", { class: "toolbar" }, path, name, h("button", { class: "primary", type: "button", onclick: add }, icon("plus"), t("add"))),
        targets.length ? h("div", { class: "list" }, targets.map((x) => h("div", { class: "row" }, h("b", { text: x.name }), h("span", { class: "grow mono muted", text: x.path }),
          x.exists ? null : h("span", { class: "st unverified", text: t("missing") }),
          x.source === "config" ? h("span", { class: "badge", text: t("from_config") }) :
            h("button", { class: "ghost small", type: "button", onclick: async () => { await api("/api/targets/remove", { id: x.id }); renderSettings(); } }, t("remove"))))) :
          h("div", { class: "empty", text: t("r_targets_none") })),
      h("div", { class: "section-gap" }),
      h("div", { class: "grid two" },
        h("div", { class: "card" }, h("h3", null, icon("monitor"), t("system")),
          h("div", { class: "list" }, [["Desktop", sys.desktop_version], ["Agent", sys.agent_version], ["OS", sys.os], ["Python", sys.python], ["State", sys.state_dir], ["Config", sys.config || "—"]]
            .map(([k, v]) => h("div", { class: "row" }, h("span", { class: "muted", style: "width:90px", text: k }), h("span", { class: "grow mono", text: v || "—" })))),
          h("p", { class: "muted small", text: t("ai_note", { p: sys.ai_provider === "none" ? t("ai_off_short") : `${sys.ai_provider} · ${sys.ai_model}`, c: sys.ai_cloud_allowed ? t("allowed") : t("blocked") }) }),
          h("button", { class: "primary small", type: "button", onclick: () => togglePanel(true) }, icon("sparkle"), t("ai_open_settings"))),
        h("div", { class: "card" }, h("h3", null, icon("gear"), t("appearance")),
          h("div", { class: "toolbar" }, h("span", { class: "muted", style: "width:90px", text: "Theme" }),
            h("button", { class: theme === "dark" ? "primary small" : "ghost small", type: "button", onclick: () => { document.documentElement.dataset.theme = "dark"; setPref("theme", "dark"); renderSettings(); } }, t("theme_dark")),
            h("button", { class: theme === "light" ? "primary small" : "ghost small", type: "button", onclick: () => { document.documentElement.dataset.theme = "light"; setPref("theme", "light"); renderSettings(); } }, t("theme_light"))),
          h("div", { class: "toolbar" }, h("span", { class: "muted", style: "width:90px", text: t("language") }),
            h("button", { class: lang === "id" ? "primary small" : "ghost small", type: "button", onclick: () => setLang("id") }, "Bahasa Indonesia"),
            h("button", { class: lang === "en" ? "primary small" : "ghost small", type: "button", onclick: () => setLang("en") }, "English")))));
  }

  const RENDER = { chat: renderChat, dashboard: renderDashboard, findings: renderFindings, tasks: renderTasks, monitor: renderMonitor,
    reports: renderReports, history: renderHistory, audit: renderAudit, settings: renderSettings };

  function setLang(l) { lang = l; setPref("lang", l); document.documentElement.lang = l; renderChrome(); go(state.view); if (state.panel) renderRunPanel(); }

  // ---------------------------------------------------------------- boot
  document.getElementById("lang-toggle").addEventListener("click", () => setLang(lang === "id" ? "en" : "id"));
  document.getElementById("nav-toggle").addEventListener("click", () => { state.navCollapsed = !state.navCollapsed; setPref("nav", state.navCollapsed ? "1" : "0"); renderNav(); });
  document.getElementById("new-chat").addEventListener("click", newChat);
  document.getElementById("model-pill").addEventListener("click", () => togglePanel());
  document.getElementById("estop").addEventListener("click", async () => {
    try {
      if (state.status && state.status.emergency_stop) { await api("/api/resume", {}); toast(t("r_resume"), "ok"); }
      else { if (!confirm(t("confirm_stop"))) return; const r = await api("/api/stop", { reason: "desktop button" }); toast(t("r_stop", { n: r.cancelled }), "bad"); }
    } catch (e) { toast(t("err", { e: e.message }), "bad"); }
    await refreshStatus(); go(state.view);
  });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") { document.getElementById("drawer").classList.add("hidden"); document.getElementById("drawer-backdrop").classList.add("hidden"); } });

  if (!token) { document.getElementById("locked").classList.remove("hidden"); renderNav(); return; }
  document.documentElement.lang = lang;
  api("/api/system").then((s) => { document.getElementById("version").textContent = "v" + s.desktop_version; }).catch(() => {});
  const ping = () => api("/api/ping").catch(() => {});
  ping(); setInterval(ping, 20000);
  setInterval(refreshStatus, 8000);
  loadAi().then(() => { if (state.panel) renderRunPanel(); });
  loadSessions();
  api("/api/targets").then((x) => { state.targets = x; }).catch(() => {});
  refreshStatus().then(() => go(VIEWS.some(([v]) => v === state.view) ? state.view : "chat"));
})();
