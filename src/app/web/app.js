// zigproxy console. Plain DOM, no build step: zigproxy embeds this file.
"use strict";

// ------------------------------------------------------------- helpers ---

const $ = (id) => document.getElementById(id);

/** h("td.m", {title: x}, child, ...): elements without innerHTML, so text
 *  from connections (host names, paths) is never parsed as markup. */
function h(spec, attrs, ...kids) {
  const [tag, ...classes] = spec.split(".");
  const el = document.createElement(tag || "div");
  if (classes.length) el.className = classes.join(" ");
  if (attrs) for (const [k, v] of Object.entries(attrs)) {
    if (v == null || v === false) continue;
    if (k === "on") for (const [ev, fn] of Object.entries(v)) el.addEventListener(ev, fn);
    else if (k === "class") el.className += " " + v;
    else if (k === "style") Object.assign(el.style, v);
    else if (k in el && typeof v !== "string") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid);
  return el;
}

const SVG = "http://www.w3.org/2000/svg";
function icon(d) {
  const s = document.createElementNS(SVG, "svg");
  s.setAttribute("viewBox", "0 0 16 16");
  s.setAttribute("aria-hidden", "true");
  for (const part of d.split("|")) {
    const p = document.createElementNS(SVG, "path");
    p.setAttribute("d", part);
    s.append(p);
  }
  return s;
}
const ICONS = {
  up: "M8 13V3|M4 7l4-4 4 4",
  down: "M8 3v10|M4 9l4 4 4-4",
  del: "M3 4.5h10|M6.5 4.5V3h3v1.5|M4.5 4.5l.7 8.5h5.6l.7-8.5",
  sun: "M8 5a3 3 0 1 0 0 6a3 3 0 1 0 0-6z|M8 1.5v1.5|M8 13v1.5|M1.5 8h1.5|M13 8h1.5|M3.4 3.4l1 1|M11.6 11.6l1 1|M3.4 12.6l1-1|M11.6 4.4l1-1",
  moon: "M12.5 10.2A5.5 5.5 0 0 1 5.8 3.5a5.5 5.5 0 1 0 6.7 6.7z",
  auto: "M8 2.5a5.5 5.5 0 1 0 0 11a5.5 5.5 0 1 0 0-11z|M8 2.5v11",
};

function bytes(n) {
  if (n < 1024) return n + " B";
  const units = ["KB", "MB", "GB", "TB"];
  let v = n, u = -1;
  do { v /= 1024; u++; } while (v >= 1024 && u < units.length - 1);
  return (v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)) + " " + units[u];
}
const rate = (n) => bytes(Math.max(0, Math.round(n))) + "/s";

function span(ms) {
  const s = Math.max(0, Math.floor(ms / 1000));
  if (s < 60) return s + "s";
  const m = Math.floor(s / 60);
  if (m < 60) return m + "m " + String(s % 60).padStart(2, "0") + "s";
  const hr = Math.floor(m / 60);
  return hr + "h " + String(m % 60).padStart(2, "0") + "m";
}
function clock(ms) {
  const s = Math.floor(ms / 1000);
  const p = (n) => String(n).padStart(2, "0");
  return Math.floor(s / 3600) + ":" + p(Math.floor(s / 60) % 60) + ":" + p(s % 60);
}
const count = (n) => n.toLocaleString("en-US");

// ----------------------------------------------------------------- api ---

const token = (() => {
  const fromHash = location.hash.match(/^#([0-9a-f]{32,})/);
  if (fromHash) {
    sessionStorage.setItem("zigproxy-token", fromHash[1]);
    history.replaceState(null, "", location.pathname + "#flows");
  }
  return sessionStorage.getItem("zigproxy-token");
})();

async function api(method, path, body) {
  const res = await fetch(path, {
    method,
    headers: { "Authorization": "Bearer " + token, ...(body != null ? { "Content-Type": "application/json" } : {}) },
    body: body ?? undefined,
    cache: "no-store",
  });
  if (res.status === 401) { lock(); throw new Error("unauthorized"); }
  const data = await res.json().catch(() => ({}));
  if (!res.ok && data.ok !== false) throw new Error(data.error || res.status + " " + res.statusText);
  return data;
}

function lock() {
  for (const el of document.querySelectorAll("body > :not(#locked):not(script)")) el.hidden = true;
  $("locked").hidden = false;
}

// --------------------------------------------------------------- state ---

const S = {
  state: null,        // last /api/state
  prev: null,         // the one before, for rates
  config: null,       // { generation, path, source, doc }
  history: [],        // [{t, up, down}] for the sparkline
  seen: new Set(),    // flow ids already shown
  filter: "",
  verdict: "",
  showClosed: true,
  live: true,
  page: "flows",
  edit: null,         // { kind: "rules"|"proxies", doc } while editing
};

// ---------------------------------------------------------------- theme ---

const THEMES = ["auto", "light", "dark"];
const THEME_NAMES = { auto: "跟随系统", light: "浅色", dark: "深色" };
function applyTheme(t) {
  if (t === "auto") document.documentElement.removeAttribute("data-theme");
  else document.documentElement.setAttribute("data-theme", t);
  const btn = $("theme");
  btn.replaceChildren(icon(ICONS[t === "auto" ? "auto" : t === "light" ? "sun" : "moon"]));
  btn.title = "主题：" + THEME_NAMES[t];
  btn.setAttribute("aria-label", "主题：" + THEME_NAMES[t] + "，点击切换");
}
let theme = localStorage.getItem("zigproxy-theme") || "auto";
applyTheme(theme);
$("theme").addEventListener("click", () => {
  theme = THEMES[(THEMES.indexOf(theme) + 1) % THEMES.length];
  localStorage.setItem("zigproxy-theme", theme);
  applyTheme(theme);
});

// ---------------------------------------------------------- the config ---

/** The rule and proxy lists as written in the configuration file. */
function doc() { return S.config ? S.config.doc : { proxies: [], rules: [] }; }

function proxyById(d, id) { return (d.proxies || []).find((p) => p.id === id); }
function defaultProxy(d) {
  if (d.default_proxy != null) return proxyById(d, d.default_proxy);
  return (d.proxies || [])[0];
}
function proxyLabel(p) { return p ? (p.name || "#" + p.id) : "?"; }
function carriesUdp(p) { return p && p.type === "socks5"; }

/** "→ office", "直连", "阻断" for a rule. */
function ruleTarget(d, r) {
  if (r.action === "block") return { text: "阻断", cls: "block" };
  if (r.action === "direct") return { text: "直连", cls: "direct" };
  const p = r.proxy != null ? proxyById(d, r.proxy) : defaultProxy(d);
  return { text: "→ " + proxyLabel(p), cls: "proxy", proxy: p };
}

function protoName(p) { return p === "tcp" ? "tcp" : p === "udp" ? "udp" : "tcp + udp"; }

function ruleWho(r) { return (r.processes && r.processes.length) ? r.processes.join(", ") : "任意程序"; }
function ruleWhere(r) {
  const parts = [];
  parts.push(r.hosts && r.hosts.length ? r.hosts.join(", ") : "任意主机");
  parts.push(r.ports && r.ports.length ? "端口 " + r.ports.join(", ") : "任意端口");
  parts.push(protoName(r.protocol || "both"));
  if (r.localhost) parts.push("含本机地址");
  return parts.join(" · ");
}

function proxyDetail(d, p) {
  if (p.type === "chain") return "链 · " + (p.hops || []).map((id) => proxyLabel(proxyById(d, id))).join(" → ");
  const kind = p.type === "socks5" ? "SOCKS5" : "HTTP";
  return kind + " · " + p.host + ":" + p.port + (p.username ? " · 认证" : "");
}

// --------------------------------------------------------------- header ---

const PLATFORM = { linux: "Linux", windows: "Windows", macos: "macOS" };

function renderHeader() {
  const st = S.state;
  const el = $("state");
  if (!st) return;
  el.dataset.s = st.down ? "down" : "running";
  el.querySelector("b").textContent = st.down ? "连接不上 zigproxy" : st.enabled === false ? "运行中（规则已关闭）" : "运行中";
  $("uptime").textContent = st.down ? "" : clock(st.now_ms - st.started_ms);
  $("where").textContent = [PLATFORM[st.platform] || st.platform, st.redirect, "relay :" + st.relay_port, st.scope ? "scope " + st.scope : null].filter(Boolean).join(" · ");
  $("config-path").textContent = st.config_path;
}

// --------------------------------------------------------------- figures ---

function renderFigures() {
  const st = S.state;
  if (!st || st.down) return;
  const open = st.flows.filter((f) => !f.end_ms);
  const by = (v) => open.filter((f) => f.verdict === v).length;
  const tcp = open.filter((f) => !f.udp).length;
  const last = S.history[S.history.length - 1] || { up: 0, down: 0 };
  const proxied = by("proxy");
  const figs = [
    { k: "活动连接", v: count(open.length), n: "tcp " + tcp + " · udp " + (open.length - tcp) },
    { k: "经代理", v: count(proxied), n: open.length ? Math.round(100 * proxied / open.length) + "%" : "—", cls: "proxy" },
    { k: "直连", v: count(by("direct")), n: "累计 " + count(st.totals.direct) },
    { k: "已阻断", v: count(st.totals.block), n: "本次运行" },
    { k: "吞吐", v: rate(last.down), n: "↑ " + rate(last.up), spark: true },
  ];
  $("figures").replaceChildren(...figs.map((f) => h("div.fig", null,
    h("div.k", null, f.k),
    h("div.v" + (f.cls ? "." + f.cls : ""), null, f.v),
    f.spark ? sparkline() : h("div.n", null, f.n),
  )));
}

function sparkline() {
  const pts = S.history.slice(-60);
  const s = document.createElementNS(SVG, "svg");
  s.setAttribute("class", "spark");
  s.setAttribute("viewBox", "0 0 60 22");
  s.setAttribute("preserveAspectRatio", "none");
  s.setAttribute("role", "img");
  s.setAttribute("aria-label", "最近一分钟的吞吐");
  const max = Math.max(1, ...pts.map((p) => Math.max(p.up, p.down)));
  const line = (key) => pts.map((p, i) => (i ? "L" : "M") + (60 - pts.length + i + 1) + " " + (21 - 20 * p[key] / max).toFixed(2)).join(" ");
  for (const [key, cls] of [["down", "down"], ["up", ""]]) {
    if (pts.length < 2) continue;
    const p = document.createElementNS(SVG, "path");
    p.setAttribute("d", line(key));
    if (cls) p.setAttribute("class", cls);
    s.append(p);
  }
  return s;
}

// ---------------------------------------------------------------- tabs ---

function showPage(page) {
  if (!["flows", "rules", "proxies", "config"].includes(page)) page = "flows";
  S.page = page;
  for (const a of document.querySelectorAll(".tabs a")) {
    if (a.dataset.page === page) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  }
  for (const p of ["flows", "rules", "proxies", "config"]) $("page-" + p).hidden = p !== page;
  render();
}
window.addEventListener("hashchange", () => showPage(location.hash.slice(1)));

function renderCounts() {
  const st = S.state, d = doc();
  $("n-flows").textContent = st && !st.down ? String(st.flows.filter((f) => !f.end_ms).length) : "";
  $("n-rules").textContent = String((d.rules || []).length);
  $("n-proxies").textContent = String((d.proxies || []).length);
}

// ---------------------------------------------------------- connections ---

$("filter").addEventListener("input", (e) => { S.filter = e.target.value.trim().toLowerCase(); renderFlows(); });
$("live").addEventListener("change", (e) => { S.live = e.target.checked; if (S.live) refresh(); });
$("closed").addEventListener("change", (e) => { S.showClosed = e.target.checked; renderFlows(); });
for (const b of $("verdicts").querySelectorAll("button")) b.addEventListener("click", () => {
  S.verdict = b.dataset.v;
  for (const o of $("verdicts").querySelectorAll("button")) o.setAttribute("aria-pressed", String(o === b));
  renderFlows();
});

function flowMatches(f) {
  if (S.verdict && f.verdict !== S.verdict) return false;
  if (!S.showClosed && f.end_ms) return false;
  if (!S.filter) return true;
  const hay = [f.exe, f.host, f.dst, String(f.port), f.via, f.udp ? "udp" : "tcp"].join(" ").toLowerCase();
  return S.filter.split(/\s+/).every((w) => hay.includes(w));
}

function routeCell(f) {
  const d = doc();
  let label;
  if (f.failed) label = (f.verdict === "proxy" ? f.via + "：" : "") + "连不上";
  else if (f.verdict === "block") label = f.fallback ? "阻断（代理不能走 UDP）" : "阻断";
  else if (f.verdict === "direct") label = f.rule < 0 ? "直连（未匹配）" : f.fallback ? "直连（代理不能走 UDP）" : "直连";
  else {
    const p = (d.proxies || []).find((x) => x.name === f.via);
    label = p && p.type === "chain" ? f.via + "  " + (p.hops || []).map((id) => proxyLabel(proxyById(d, id))).join(" → ") : f.via;
  }
  return h("span.route." + f.verdict, null, h("i"), h("span", null, label));
}

function renderFlows() {
  const st = S.state;
  const body = $("flow-rows");
  if (!st || st.down) { body.replaceChildren(); return; }
  const rows = st.flows.filter(flowMatches);
  // Open connections first, newest first; then those that ended, newest first.
  rows.sort((a, b) => (!a.end_ms - !b.end_ms) * -1 || b.start_ms - a.start_ms);
  const now = st.now_ms;
  const out = rows.slice(0, 400).map((f) => {
    const fresh = !S.seen.has(f.id) && S.seen.size > 0;
    const tr = h("tr", { class: [f.verdict === "block" ? "block" : "", f.end_ms ? "ended" : "", fresh ? "fresh" : ""].join(" ") },
      h("td.proc", { title: f.pid ? "pid " + f.pid : null }, f.exe || "?", f.pid ? h("small", null, String(f.pid)) : null),
      h("td.dest.m", { title: f.dst + ":" + f.port }, (f.host || f.dst) + ":" + f.port, f.host ? h("small", null, f.dst) : null),
      h("td.m", null, f.udp ? "udp" : "tcp"),
      h("td.m", null, f.rule < 0 ? "—" : "#" + (f.rule + 1)),
      h("td", null, routeCell(f)),
      h("td.m.num", null, f.verdict === "block" ? "—" : bytes(f.sent) + " / " + bytes(f.received)),
      h("td.m.num", null, f.verdict === "block" ? "—" : span((f.end_ms || now) - f.start_ms)),
    );
    return tr;
  });
  for (const f of st.flows) S.seen.add(f.id);
  if (!out.length) out.push(h("tr.empty", null, h("td", { colSpan: 7 }, st.flows.length ? "没有符合筛选的连接。" : "还没有被拦截的连接。")));
  body.replaceChildren(...out);
  const shown = Math.min(rows.length, 400);
  $("flow-foot").textContent = "显示 " + shown + " 条，共记录 " + st.flows.length + " 条。已结束的连接保留到被更新的连接挤出为止。";
}

function renderSide() {
  const d = doc(), st = S.state;
  const hits = st && !st.down && st.generation === (S.config && S.config.generation) ? st.hits : null;
  const rules = (d.rules || []).map((r, i) => {
    const t = ruleTarget(d, r);
    return h("li", { class: r.enabled === false ? "off" : "" },
      h("span.ix", null, String(i + 1)),
      h("span.what", { title: ruleWho(r) }, ruleWho(r)),
      h("span.act." + t.cls, null, t.text),
      h("span"),
      h("span.detail", { title: ruleWhere(r) }, ruleWhere(r)),
      h("span.hits", null, hits ? count(hits[i] || 0) : ""),
    );
  });
  rules.push(h("li", null,
    h("span.ix", null, "·"), h("span.what", null, "其余流量"), h("span.act.direct", null, "直连"),
    h("span"), h("span.detail", null, "没有规则命中"), h("span.hits", null, hits ? count(hits[hits.length - 1] || 0) : ""),
  ));
  $("mini-rules").replaceChildren(...rules);

  const open = st && !st.down ? st.flows.filter((f) => !f.end_ms) : [];
  $("mini-proxies").replaceChildren(...(d.proxies || []).map((p) => h("li", null,
    h("span.what", null, proxyLabel(p), " ", h("span.muted", null, p.type === "chain" ? "代理链" : p.type === "socks5" ? "SOCKS5" : "HTTP")),
    h("span.hits", null, open.filter((f) => f.via === proxyLabel(p)).length + " 条"),
    h("span.detail", { title: proxyDetail(d, p) }, p.type === "chain" ? (p.hops || []).map((id) => proxyLabel(proxyById(d, id))).join(" → ") : p.host + ":" + p.port),
    h("span.hits", null, carriesUdp(p) ? "可走 UDP" : "仅 TCP"),
  )));
  if (!(d.proxies || []).length) $("mini-proxies").replaceChildren(h("li", null, h("span.detail", null, "没有配置代理。")));
}

// ------------------------------------------------------------- rule chain ---

function startEdit(kind) {
  S.edit = { kind, doc: structuredClone(doc()), error: "" };
  render();
}
function stopEdit() { S.edit = null; render(); }

async function saveEdit() {
  const text = JSON.stringify(S.edit.doc, null, 2) + "\n";
  S.edit.busy = true; S.edit.error = ""; render();
  try {
    const r = await api("PUT", "/api/config", text);
    if (r.ok === false) { S.edit.error = r.error; S.edit.busy = false; render(); return; }
    S.edit = null;
    await loadConfig();
    flash("已保存并重新加载。已经建立的连接沿用旧规则。");
  } catch (e) {
    S.edit.error = e.message; S.edit.busy = false; render();
  }
}

function saveBar() {
  const e = S.edit;
  return h("div.save-bar", null,
    e.error ? h("span.err", null, e.error) : h("span.muted", null, "改动在保存前不会生效。保存时先校验，再写回配置文件并重新加载。"),
    h("div.grow"),
    h("button.btn.quiet", { type: "button", on: { click: stopEdit } }, "放弃改动"),
    h("button.btn.solid", { type: "button", disabled: !!e.busy, on: { click: saveEdit } }, e.busy ? "保存中…" : "保存并应用"),
  );
}

function iconButton(name, label, onClick, disabled) {
  return h("button.icon", { type: "button", "aria-label": label, title: label, disabled: !!disabled, on: { click: onClick } }, icon(ICONS[name]));
}

const csv = (s) => s.split(/[,，\n]/).map((x) => x.trim()).filter(Boolean);

function field(label, input, opts = {}) {
  return h("label.field" + (opts.mono ? ".mono" : "") + (opts.wide ? ".wide" : ""), null, h("span", null, label), input, opts.hint ? h("small", null, opts.hint) : null);
}

function textInput(value, onInput, extra = {}) {
  return h("input", { type: extra.type || "text", value: value ?? "", placeholder: extra.placeholder || "", autocomplete: "off", spellcheck: false, on: { input: (e) => onInput(e.target.value) } });
}

function select(options, value, onChange) {
  return h("select", { on: { change: (e) => onChange(e.target.value) } },
    ...options.map(([v, label]) => h("option", { value: v, selected: String(v) === String(value) }, label)));
}

function ruleForm(d, r, rerender) {
  const set = (k, v) => { if (v === "" || (Array.isArray(v) && !v.length)) delete r[k]; else r[k] = v; };
  const proxies = d.proxies || [];
  return h("div.form", null,
    field("程序", textInput((r.processes || []).join(", "), (v) => set("processes", csv(v)), { placeholder: "留空 = 任意程序" }), { mono: true, hint: "文件名或完整路径，可用 * 和 ?，逗号分隔" }),
    field("主机", textInput((r.hosts || []).join(", "), (v) => set("hosts", csv(v)), { placeholder: "留空 = 任意主机" }), { mono: true, hint: "*.example.com、10.0.0.0/8、10.0.0.1-10.0.0.9" }),
    field("端口", textInput((r.ports || []).join(", "), (v) => set("ports", csv(v)), { placeholder: "留空 = 任意端口" }), { mono: true, hint: "443、8000-8999" }),
    field("协议", select([["both", "tcp + udp"], ["tcp", "tcp"], ["udp", "udp"]], r.protocol || "both", (v) => { set("protocol", v === "both" ? "" : v); })),
    field("动作", select([["proxy", "走代理"], ["direct", "直连"], ["block", "阻断"]], r.action, (v) => { r.action = v; if (v !== "proxy") delete r.proxy; rerender(); })),
    r.action === "proxy" ? field("代理", select([["", "默认代理（" + proxyLabel(defaultProxy(d)) + "）"], ...proxies.map((p) => [p.id, proxyLabel(p)])], r.proxy ?? "", (v) => { set("proxy", v === "" ? "" : Number(v)); rerender(); })) : null,
    h("div.field.flags", null,
      h("label", null, h("input", { type: "checkbox", checked: r.enabled !== false, on: { change: (e) => { if (e.target.checked) delete r.enabled; else r.enabled = false; } } }), "启用"),
      h("label", null, h("input", { type: "checkbox", checked: !!r.localhost, on: { change: (e) => set("localhost", e.target.checked || "") } }), "也管本机地址"),
    ),
  );
}

function renderRules() {
  const editing = S.edit && S.edit.kind === "rules";
  const d = editing ? S.edit.doc : doc();
  const st = S.state;
  const live = st && !st.down && S.config && st.generation === S.config.generation;
  const hits = live ? st.hits : [];
  const total = Math.max(1, hits.reduce((a, b) => a + b, 0));
  const rerender = () => renderRules();
  const rules = d.rules || (d.rules = []);

  $("rule-actions").replaceChildren(editing
    ? h("button.btn", { type: "button", on: { click: () => { rules.push({ processes: [], action: "proxy" }); rerender(); } } }, "添加规则")
    : h("button.btn", { type: "button", disabled: !S.config, on: { click: () => startEdit("rules") } }, "编辑规则"));

  const items = rules.map((r, i) => {
    const t = ruleTarget(d, r);
    const n = hits[i] || 0;
    const udpNote = t.proxy && !carriesUdp(t.proxy) && (r.protocol || "both") !== "tcp"
      ? "这个代理不能走 UDP，命中的 UDP 会" + ((d.udp_fallback || "block") === "direct" ? "直连" : "被阻断") + "。" : null;
    return h("li", { class: r.enabled === false ? "off" : "" },
      h("div.rule-row", null,
        h("span.n", null, String(i + 1).padStart(2, "0")),
        h("div", null,
          h("div.who", null, ruleWho(r)),
          h("div.where", null, ruleWhere(r)),
          editing ? null : h("div.bar." + t.cls, null, h("i", { style: { width: (100 * n / total).toFixed(1) + "%" } })),
          udpNote ? h("div.note", null, udpNote) : null,
        ),
        h("div.right", null,
          h("div.verdict.act." + t.cls, null, t.text),
          editing ? h("div.tools", null,
            iconButton("up", "上移", () => { [rules[i - 1], rules[i]] = [rules[i], rules[i - 1]]; rerender(); }, i === 0),
            iconButton("down", "下移", () => { [rules[i + 1], rules[i]] = [rules[i], rules[i + 1]]; rerender(); }, i === rules.length - 1),
            iconButton("del", "删除", () => { rules.splice(i, 1); rerender(); }),
          ) : h("div.count", null, live ? count(n) + " 次" : ""),
        ),
      ),
      editing ? ruleForm(d, r, rerender) : null,
    );
  });
  const rest = hits.length ? hits[hits.length - 1] : 0;
  items.push(h("li.rest", null, h("div.rule-row", null,
    h("span.n", null, "··"),
    h("div", null, h("div.who", null, "其余流量"), h("div.where", null, "没有规则命中的连接"),
      editing ? null : h("div.bar.direct", null, h("i", { style: { width: (100 * rest / total).toFixed(1) + "%" } }))),
    h("div.right", null, h("div.verdict.act.direct", null, "直连"), editing ? null : h("div.count", null, live ? count(rest) + " 次" : "")),
  )));
  $("rules").replaceChildren(...items);
  const page = $("page-rules").querySelector(".chain");
  page.querySelector(".save-bar")?.remove();
  if (editing) page.append(saveBar());
}

// ---------------------------------------------------------------- proxies ---

function proxyForm(d, p, rerender) {
  const others = (d.proxies || []).filter((o) => o !== p && o.type !== "chain");
  const set = (k, v) => { if (v === "" || v == null) delete p[k]; else p[k] = v; };
  const kind = field("类型", select([["socks5", "SOCKS5"], ["http", "HTTP (CONNECT)"], ["chain", "代理链"]], p.type, (v) => {
    p.type = v;
    if (v === "chain") { for (const k of ["host", "port", "username", "password"]) delete p[k]; p.hops = p.hops || []; }
    else delete p.hops;
    rerender();
  }));
  const name = field("名称", textInput(p.name, (v) => set("name", v)));
  if (p.type === "chain") {
    const hops = p.hops || (p.hops = []);
    return h("div.form", null, name, kind,
      h("div.field.wide", null, h("span", null, "经过的代理（第一跳在前，2 到 6 个）"),
        h("div.hops", null,
          ...hops.flatMap((id, i) => [
            i ? h("span.arrow", null, "→") : null,
            select(others.map((o) => [o.id, proxyLabel(o)]), id, (v) => { hops[i] = Number(v); }),
            iconButton("del", "去掉这一跳", () => { hops.splice(i, 1); rerender(); }),
          ]),
          hops.length < 6 && others.length ? h("button.btn.quiet", { type: "button", on: { click: () => { hops.push(others[0].id); rerender(); } } }, "加一跳") : null,
        )),
    );
  }
  return h("div.form", null, name, kind,
    field("主机", textInput(p.host, (v) => set("host", v)), { mono: true }),
    field("端口", textInput(p.port, (v) => set("port", v === "" ? "" : Number(v)), { type: "number" }), { mono: true }),
    field("用户名", textInput(p.username, (v) => set("username", v), { placeholder: "可选" })),
    field("密码", textInput(p.password, (v) => set("password", v), { type: "password", placeholder: "可选" })),
    h("div.field.flags", null,
      h("label", null, h("input", { type: "checkbox", checked: p.send_domain !== false, on: { change: (e) => { if (e.target.checked) delete p.send_domain; else p.send_domain = false; } } }), "把域名交给代理解析")),
  );
}

function renderProxies() {
  const editing = S.edit && S.edit.kind === "proxies";
  const d = editing ? S.edit.doc : doc();
  const list = d.proxies || (d.proxies = []);
  const st = S.state;
  const open = st && !st.down ? st.flows.filter((f) => !f.end_ms) : [];
  const rerender = () => renderProxies();
  const def = defaultProxy(d);

  $("proxy-actions").replaceChildren(editing
    ? h("button.btn", { type: "button", on: { click: () => {
        const id = list.reduce((m, p) => Math.max(m, p.id), 0) + 1;
        list.push({ id, name: "proxy-" + id, type: "socks5", host: "127.0.0.1", port: 1080 }); rerender();
      } } }, "添加代理")
    : h("button.btn", { type: "button", disabled: !S.config, on: { click: () => startEdit("proxies") } }, "编辑代理"));

  const items = list.map((p, i) => {
    const used = (d.rules || []).filter((r) => r.action === "proxy" && (r.proxy != null ? r.proxy === p.id : def === p)).length;
    const inChains = list.filter((c) => c.type === "chain" && (c.hops || []).includes(p.id)).map(proxyLabel);
    const n = open.filter((f) => f.via === proxyLabel(p)).length;
    return h("li", null,
      h("div.rule-row", null,
        h("span.n", null, String(p.id)),
        h("div", null,
          h("div.who", null, proxyLabel(p), p === def ? h("span.muted", null, "  默认") : null),
          h("div.where", null, proxyDetail(d, p)),
          h("div.where", null, [used ? used + " 条规则在用" : "没有规则直接用它", inChains.length ? "在链 " + inChains.join("、") + " 里" : null, carriesUdp(p) ? "可走 UDP" : "仅 TCP"].filter(Boolean).join(" · ")),
        ),
        h("div.right", null,
          editing ? h("div.tools", null,
            p !== def ? h("button.btn.quiet", { type: "button", on: { click: () => { d.default_proxy = p.id; rerender(); } } }, "设为默认") : null,
            iconButton("del", "删除", () => { list.splice(i, 1); if (d.default_proxy === p.id) delete d.default_proxy; rerender(); }),
          ) : [h("div.verdict.act.proxy", null, n + " 条连接"), h("div.count", null, "当前")],
        ),
      ),
      editing ? proxyForm(d, p, rerender) : null,
    );
  });
  if (!items.length) items.push(h("li", null, h("div.rule-row", null, h("span.n"), h("div.where", null, "还没有代理。"))));
  $("proxies").replaceChildren(...items);
  const page = $("page-proxies").querySelector(".chain");
  page.querySelector(".save-bar")?.remove();
  if (editing) page.append(saveBar());
}

// ----------------------------------------------------------------- config ---

const src = $("source");
src.addEventListener("input", () => setSourceState(src.value === (S.config && S.config.source) ? "" : "有未保存的改动"));
src.addEventListener("keydown", (e) => {
  if (e.key === "Tab" && !e.shiftKey && !e.ctrlKey && !e.metaKey && !e.altKey) {
    e.preventDefault();
    src.setRangeText("  ", src.selectionStart, src.selectionEnd, "end");
    src.dispatchEvent(new Event("input"));
  }
});
function setSourceState(text, bad) {
  const el = $("source-state");
  el.textContent = text;
  el.className = bad ? "err" : "muted";
}
$("source-revert").addEventListener("click", () => { src.value = S.config ? S.config.source : ""; setSourceState(""); });
$("source-check").addEventListener("click", async () => {
  try {
    const r = await api("POST", "/api/check", src.value);
    setSourceState(r.ok ? "没有问题：" + r.summary + (r.warnings && r.warnings.length ? "。" + r.warnings.join(" ") : "") : r.error, !r.ok);
  } catch (e) { setSourceState(e.message, true); }
});
$("source-save").addEventListener("click", async () => {
  try {
    const r = await api("PUT", "/api/config", src.value);
    if (r.ok === false) return setSourceState(r.error, true);
    await loadConfig();
    setSourceState("已保存并重新加载。");
  } catch (e) { setSourceState(e.message, true); }
});

function renderConfig() {
  const d = doc(), r = d.relay || {};
  const items = [
    ["规则总开关", d.enabled === false ? "关（全部直连）" : "开"],
    ["UDP 无法走代理时", (d.udp_fallback || "block") === "direct" ? "直连" : "阻断"],
    ["TCP 中继端口", r.tcp_port ?? 24010],
    ["握手超时", (r.handshake_timeout_ms ?? 10000) + " ms"],
    ["TCP 空闲", (r.tcp_idle_timeout_s ?? 300) + " s"],
    ["UDP 空闲", (r.udp_idle_timeout_s ?? 60) + " s"],
    ["UDP 流上限", r.udp_max_sessions ?? 256],
  ];
  $("settings").replaceChildren(...items.map(([k, v]) => h("div", null, h("dt", null, k), h("dd", null, String(v)))));
  if (S.config && document.activeElement !== src && (src.value === "" || src.dataset.gen !== String(S.config.generation))) {
    src.value = S.config.source;
    src.dataset.gen = String(S.config.generation);
  }
}

// ---------------------------------------------------------------- banner ---

let flashTimer = 0;
function flash(text, tone) {
  const b = $("banner");
  b.textContent = text;
  b.dataset.tone = tone || "";
  b.hidden = false;
  clearTimeout(flashTimer);
  if (tone !== "bad") flashTimer = setTimeout(() => { b.hidden = true; }, 5000);
}

$("reload").addEventListener("click", async () => {
  try { await api("POST", "/api/reload"); flash("已请求重新加载配置文件。"); } catch (e) { flash(e.message, "bad"); }
});
$("stop").addEventListener("click", async () => {
  if (!confirm("停止 zigproxy？被拦截的程序会恢复直接联网。")) return;
  try { await api("POST", "/api/stop"); flash("zigproxy 正在停止。", "bad"); } catch (e) { flash(e.message, "bad"); }
});

// ------------------------------------------------------------------ loop ---

async function loadConfig() {
  const c = await api("GET", "/api/config");
  let parsed;
  try { parsed = JSON.parse(c.source); } catch { parsed = { proxies: [], rules: [] }; }
  S.config = { generation: c.generation, path: c.path, source: c.source, doc: parsed };
  render();
}

function render() {
  renderHeader();
  renderFigures();
  renderCounts();
  if (S.page === "flows") { renderFlows(); renderSide(); }
  if (S.page === "rules" && !(S.edit && S.edit.kind === "rules" && document.activeElement && $("rules").contains(document.activeElement))) renderRules();
  if (S.page === "proxies" && !(S.edit && S.edit.kind === "proxies")) renderProxies();
  if (S.page === "proxies" && S.edit && S.edit.kind === "proxies" && !$("proxies").contains(document.activeElement)) renderProxies();
  if (S.page === "config") renderConfig();
}

async function refresh() {
  try {
    const st = await api("GET", "/api/state");
    if (S.state && !S.state.down) {
      const dt = Math.max(0.001, (st.now_ms - S.state.now_ms) / 1000);
      S.history.push({ up: (st.totals.sent - S.state.totals.sent) / dt, down: (st.totals.received - S.state.totals.received) / dt });
      if (S.history.length > 120) S.history.shift();
    }
    S.state = st;
    if (!S.config || S.config.generation !== st.generation) await loadConfig();
    if (st.reload && !st.reload.ok && st.reload.message) flash("重新加载失败，仍在用之前的配置：" + st.reload.message, "bad");
  } catch (e) {
    if (e.message === "unauthorized") return;
    S.state = Object.assign({}, S.state || {}, { down: true });
  }
  render();
}

if (!token) lock();
else {
  showPage(location.hash.slice(1) || "flows");
  refresh();
  setInterval(() => { if (S.live && !document.hidden) refresh(); }, 1000);
}
