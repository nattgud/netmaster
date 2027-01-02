const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];

const STATE_LABEL = { up: 'OK', degraded: 'Degraded', down: 'Down', unknown: 'Unknown' };
const CAT_LABEL = { security: 'Security', disruption: 'Disruption', system: 'System', presence: 'Presence' };
const SERIES_COLORS = ['--s1', '--s2', '--s3', '--s4', '--s5', '--s6', '--s7'];
// Empty normally. Inside Home Assistant's own page NetMaster lives under a longer address.
const BASE = location.pathname.replace(/\/[^/]*$/, '');
const NOTIFY_SEVERITIES = new Set(['warning', 'critical']);

const state = {
  status: null,
  range: 60,
  evFilter: '',
  events: [],
  logs: [],
  logsLoaded: false,
  hidden: new Set(),
  chartData: null,
  devices: new Map(),
  devFilter: 'all',  // all, online, offline, new or noname; kept on this device
  editing: null,
  auth: {},
  push: { supported: !BASE && 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window, sub: null },
};

// ---------- helpers ----------
const LOCALE = window.i18n?.locale || 'en-GB';
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmtMs = (v) => (v == null ? '–' : v < 10 ? `${v.toFixed(1)} ms` : `${Math.round(v)} ms`);
function fmtTime(ts) {
  const d = new Date(ts * 1000);
  const sameDay = d.toDateString() === new Date().toDateString();
  return sameDay
    ? d.toLocaleTimeString(LOCALE, { hour: '2-digit', minute: '2-digit', second: '2-digit' })
    : d.toLocaleString(LOCALE, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}
function fmtAgo(ts) {
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return `${Math.round(s)} s`;
  if (s < 3600) return `${Math.round(s / 60)} min`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min`;
  return `${Math.floor(s / 86400)} d`;
}
const cssVar = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
async function api(path, method = 'GET', body) {
  const opts = { method, cache: 'no-store' };
  if (body !== undefined) { opts.body = JSON.stringify(body); opts.headers = { 'content-type': 'application/json' }; }
  const r = await fetch(BASE + path, opts);
  if (!r.ok) {
    let msg = `${path}: ${r.status}`;
    try { const j = await r.json(); if (typeof j.detail === 'string') msg = j.detail; } catch { /* not JSON */ }
    if (r.status === 401 && !path.startsWith('/api/auth')) showLogin();
    throw new Error(msg);
  }
  return r.json();
}
const worst = (states) => states.reduce((a, b) => (rank(b) > rank(a) ? b : a), 'up');
const rank = (s) => ({ up: 0, unknown: 1, degraded: 2, down: 3 }[s] ?? 1);

// ---------- pages and links ----------
// Five pages and the cog (Settings). A page may have parts, shown one at a time and picked in the bar at its top.
const store = {
  get(k, dflt = null) { try { return JSON.parse(localStorage.getItem(k)) ?? dflt; } catch { return dflt; } },
  set(k, v) { try { if (v == null) localStorage.removeItem(k); else localStorage.setItem(k, JSON.stringify(v)); } catch { /* storage blocked */ } },
};
const MOVED = { events: ['watch', 'events'], logs: ['watch', 'logs'], tools: ['network'] };  // older links and saved choices
const pageNow = () => $('[data-tab][aria-selected="true"]')?.dataset.tab;
function showTab(name, sub) {
  if (MOVED[name]) [name, sub] = [MOVED[name][0], sub || MOVED[name][1]];
  if (!$(`#tab-${CSS.escape(name)}`)) { state.wantTab = name; name = 'overview'; } else state.wantTab = null;
  closeDevice();
  $$('[data-tab]').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.tab === name)));
  $$('.tab').forEach((t) => (t.hidden = t.id !== `tab-${name}`));
  if (sub) state.sub[name] = sub;
  renderSubs(name);
  if (name === 'overview') { loadChart(); setTimeout(() => { state.map?.invalidateSize(); renderMap(); }, 50); }
  if (name === 'devices') loadDevices();
  if (name === 'watch') loadMods();
  if (name === 'settings') renderSettings();
  if (name === 'security') { renderSecurity(); renderAdgRules(); }
  if (name === 'network') { renderRouters(); if (!state.devices?.size) loadDevices().catch(() => {}); }
  try { if (!state.wantTab) localStorage.setItem('nm-tab', name); } catch {}
}
state.sub = store.get('nm-sub', {});
state.woken = {};  // device → when its wake-up signal was sent from here
// The app's own parts first, then the modules' by name, so that the order does not depend on which module answered first.
const subsOf = (page) => [...$$(`#tab-${page} > .sub`)].sort((a, b) => ('optional' in a.dataset) - ('optional' in b.dataset) || ('optional' in a.dataset ? a.dataset.label.localeCompare(b.dataset.label) : 0));
function renderSubs(page) {
  const bar = $(`#tab-${page} > .subtabs`);
  if (!bar) return;
  const subs = subsOf(page);
  if (!subs.length) return;
  const cur = subs.find((s) => s.dataset.sub === state.sub[page]) || subs[0];
  const html = subs.map((s) => `<button type="button" role="tab" data-subtab="${esc(s.dataset.sub)}" aria-selected="${s === cur}" aria-pressed="${s === cur}">${esc(s.dataset.label)}</button>`).join('');
  if (bar.nmHtml !== html) { bar.innerHTML = html; bar.nmHtml = html; }
  bar.hidden = subs.length < 2;
  const was = $$(`#tab-${page} > .sub`).find((s) => !s.hidden && s.dataset.on);
  $$(`#tab-${page} > .sub`).forEach((s) => { s.hidden = s !== cur; if (s === cur) s.dataset.on = '1'; else delete s.dataset.on; });
  if (cur !== was || page === 'watch') {
    if (cur.dataset.sub === 'logs' && !state.logsLoaded) loadLogs();
    if (cur.dataset.sub === 'watched') renderWatch();
    if (page === 'devices') renderDevices();
    if (page === 'network') renderRouters();
  }
}
const subShown = (page, sub) => !$(`#tab-${page}`).hidden && !$(`#tab-${page} > .sub[data-sub="${sub}"]`).hidden;
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-subtab]');
  if (!b) return;
  const page = b.closest('.tab').id.slice(4);
  state.sub[page] = b.dataset.subtab;
  store.set('nm-sub', state.sub);
  renderSubs(page);
  $(`#tab-${page} [data-subtab="${CSS.escape(b.dataset.subtab)}"]`)?.focus({ preventScroll: true });
});
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-tab]');
  if (!b) return;
  if (b.dataset.tab === 'settings' && narrow.matches) state.setPage = null;  // a phone starts with the list
  showTab(b.dataset.tab);
  window.scrollTo({ top: 0 });
});
$$('[data-goto]').forEach((b) => b.addEventListener('click', () => showTab(b.dataset.goto)));

// Everything that leads somewhere has data-go="place[:what]", handled in one place.
const devByIp = (ip) => [...state.devices.values()].find((d) => d.ip === ip);
function go(to) {
  const i = to.indexOf(':'), kind = i < 0 ? to : to.slice(0, i), id = i < 0 ? '' : to.slice(i + 1);
  const scroll = (sel, block = 'start') => setTimeout(() => $(sel)?.scrollIntoView({ behavior: 'smooth', block }), 80);
  if (kind === 'dev') { if (state.devices.has(id)) openDevice(id); else showTab('devices', 'network'); return; }
  if (kind === 'ip') { const d = devByIp(id); if (d) openDevice(d.mac); else showTab('network', 'wifi'); return; }
  if (kind === 'ov') {
    showTab('overview');
    if (id === 'targets') $('#targets-panel').open = true;
    scroll(`#ov-grid [data-ov="${id}"]`);
    return;
  }
  if (kind === 'watch') { state.wOpen = id || null; showTab('watch', 'watched'); if (id) scroll(`#watch-list [data-w="${CSS.escape(id)}"]`, 'center'); else window.scrollTo({ top: 0 }); return; }
  if (kind === 'modules') {  // modules:router = search for that kind, modules:=certs = that module's own page
    const one = id[0] === '=';
    state.modQuery = one ? '' : id;
    openSetting(one ? `mod:${id.slice(1)}` : 'modules');
    if (!one && id) setTimeout(() => scroll('#mod-panel .mod-market'), 300);
    return;
  }
  if (kind === 'settings') { openSetting(id || null); return; }
  if (kind === 'login') { routerLogin(id); return; }
  if (kind === 'sec') { showTab('security'); scroll(`#tab-security [data-sec="${id}"]`, 'center'); return; }
  if (kind === 'mod') {  // a module's box: mod:wifi_health/main
    if (mpRouters[id]) { rtOpen.add(mpRouters[id].p.router); showTab('network', 'wifi'); renderRouters(true); }
    const el = $(`.mod-panel[data-mp-key="${CSS.escape(id)}"]`) || $(`.mod-panel[data-mp="${CSS.escape(id.split('/')[0])}"]`);
    if (!el) { openSetting(`mod:${id.split('/')[0]}`); return; }
    showTab(el.closest('.tab').id.slice(4), el.closest('.sub')?.dataset.sub);
    setTimeout(() => el.scrollIntoView({ behavior: 'smooth', block: 'start' }), 80);
    return;
  }
  if (kind === 'update') { openSetting('updates'); return; }
  showTab(kind, id || (kind === 'devices' ? 'network' : undefined));
  window.scrollTo({ top: 0 });
}
document.addEventListener('click', (e) => {
  const el = e.target.closest('[data-go]');
  if (!el) return;
  const inner = e.target.closest('a, button, input, select, label, summary');
  if (inner && inner !== el && el.contains(inner)) return;  // a button inside a clickable row does its own thing
  if (el.matches('tr') && String(getSelection())) return;  // selecting text to copy is not a click
  go(el.dataset.go);
});
document.addEventListener('keydown', (e) => {
  if ((e.key === 'Enter' || e.key === ' ') && e.target.matches?.('[role="button"], #devices tr, tr[data-go]')) { e.preventDefault(); e.target.click(); }
});

// ---------- lists ----------
// Every list with columns works the same way: a click on a heading sorts (again: the other way, a third time: the
// usual order), Columns picks the columns and their order, and a wide list scrolls sideways. All of it is remembered
// in this browser. A column: {id, label, off (hidden from the start), fixed (always shown), first: -1 (the highest
// value comes first), plain (cannot be sorted)}.
const LISTS = {};           // id -> {columns, colsKey, sortKey, redraw}
const listOpen = new Set();  // lists whose Columns box is open
const listCols = (id) => {
  const L = LISTS[id], saved = store.get(L.colsKey, []), byId = new Map(L.columns.map((c) => [c.id, c]));
  const cols = (Array.isArray(saved) ? saved : []).filter((x) => byId.has(x?.id)).map((x) => ({ ...byId.get(x.id), on: !!(byId.get(x.id).fixed || x.on) }));
  // New columns (that did not exist when the choice was saved) land in their usual place, before the buttons.
  L.columns.forEach((c, i) => {
    if (cols.some((x) => x.id === c.id)) return;
    const end = cols.findIndex((x) => x.id === 'actions');
    cols.splice(Math.min(i, end < 0 ? cols.length : end), 0, { ...c, on: !(c.off || c.default === false) });
  });
  return cols;
};
const listSort = (id) => { const s = store.get(LISTS[id].sortKey); return s && (s.id === '' || LISTS[id].columns.some((c) => c.id === s.id)) ? s : null; };
const listTh = (id, c) => {
  const s = listSort(id), on = s?.id === c.id, label = esc(c.label || '');
  return `<th class="c-${esc(c.id || 'name')}"${c.tip ? ` title="${esc(c.tip)}"` : ''}${on ? ` aria-sort="${s.dir > 0 ? 'ascending' : 'descending'}"` : ''}>${c.plain || !label ? (c.id === 'actions' ? '' : label)
    : `<button type="button" class="th-sort" data-list-sort="${esc(id)}" data-col="${esc(c.id)}">${label}</button>`}</th>`;
};
const listBtn = (id) => `<button type="button" class="ghost" data-list-btn="${esc(id)}" aria-expanded="${listOpen.has(id)}">Columns</button>`;
const listPanelHtml = (id) => {
  const cols = listCols(id);
  return `<div class="small muted">Choose which columns to show, and their order.</div><ul>${cols.map((c, i) => `<li data-col="${esc(c.id)}">
      <label><input type="checkbox" ${c.on ? 'checked' : ''} ${c.fixed ? 'disabled' : ''}> <span>${esc(c.label)}</span></label>
      <span><button type="button" class="ghost small" data-move="-1" ${i === 0 ? 'disabled' : ''} aria-label="Move up">↑</button><button type="button" class="ghost small" data-move="1" ${i === cols.length - 1 ? 'disabled' : ''} aria-label="Move down">↓</button></span></li>`).join('')}</ul>
    <button type="button" class="link small" data-reset>Reset to default</button>`;
};
const listPanel = (id) => `<div class="dev-cols" data-list-panel="${esc(id)}"${listOpen.has(id) ? '' : ' hidden'}>${listOpen.has(id) ? listPanelHtml(id) : ''}</div>`;
// What a cell is sorted by when the list does not say: its number (times and sizes in the same unit), otherwise its text.
const UNITS = { ms: .001, s: 1, sec: 1, min: 60, h: 3600, d: 86400, days: 86400, day: 86400, B: 1, kB: 1e3, MB: 1e6, GB: 1e9, TB: 1e12, 'kbit/s': 1e3, 'Mbit/s': 1e6, 'Gbit/s': 1e9 };
function sortVal(v) {
  if (v && typeof v === 'object') v = v.text;
  if (v == null || v === '' || v === '–') return null;
  if (typeof v === 'number') return v;
  const m = String(v).match(/^([-−+]?\d+(?:[.,]\d+)?)\s*([a-zA-Z%/]*)(?=$|[\s·,)])/);
  return m ? Number(m[1].replace('−', '-').replace(',', '.')) * (UNITS[m[2]] || 1) : String(v);
}
function listSorted(id, rows, val) {
  const s = listSort(id);
  if (!s) return rows;
  return rows.map((r, i) => [val(r, s.id), r, i]).sort(([a, , i], [b, , j]) => {
    if (a == null || b == null) return (a == null) - (b == null) || i - j;  // the empty ones stay last both ways
    const x = typeof a === 'number' && typeof b === 'number' ? a - b : typeof a === 'number' ? -1 : typeof b === 'number' ? 1
      : a.localeCompare(b, LOCALE, { numeric: true, sensitivity: 'base' });
    return x * s.dir || i - j;
  }).map(([, r]) => r);
}
// A whole list as html. o: {columns, rows, name (heading of the first column, always shown; '' = none), label(row),
// cell(row, col) -> html, val(row, col id) -> what to sort by, attrs(row), acts(row) -> html, more(row) -> html of a line
// under the row ('' = none), tools: html, empty}
function listHtml(id, o) {
  const cols = listCols(id).filter((c) => c.on), name = { id: '', label: o.name ?? 'Name' }, acts = o.acts && o.rows.some((r) => o.acts(r));
  const rows = listSorted(id, o.rows, o.val);
  const btn = o.rows.length || listOpen.has(id) ? listBtn(id) : '';  // nothing to choose columns for in an empty list
  return `${o.tools || btn ? `<div class="list-tools">${o.tools || ''}${btn}</div>` : ''}${listPanel(id)}
    ${rows.length ? `<div class="table-wrap" data-keep="${esc(id)}"><table class="nm-list"><thead><tr>${o.label ? listTh(id, name) : ''}${cols.map((c) => listTh(id, c)).join('')}${acts ? '<th></th>' : ''}</tr></thead>
    <tbody>${rows.map((r) => `<tr ${o.attrs?.(r) || ''}>${o.label ? `<td class="name">${o.label(r)}</td>` : ''}${cols.map((c) => `<td class="c-${esc(c.id)}">${o.cell(r, c) || '<span class="muted">–</span>'}</td>`).join('')}${
      acts ? `<td class="act-cell">${o.acts(r) || ''}</td>` : ''}</tr>${o.more?.(r) ? `<tr class="row-more"><td colspan="${cols.length + (o.label ? 1 : 0) + (acts ? 1 : 0)}">${o.more(r)}</td></tr>` : ''}`).join('')}</tbody></table></div>` : `<p class="muted small">${o.empty || 'Nothing to show.'}</p>`}`;
}
function listDefine(id, columns, redraw, colsKey = `nm-cols:${id}`, sortKey = `nm-sort:${id}`) { LISTS[id] = { columns, redraw, colsKey, sortKey }; }
// Draws html into a box that is drawn again and again: lists stay where they are scrolled, and a search box keeps its cursor.
function redrawBox(el, html) {
  if (el.nmHtml === html) return;
  const at = {}, a = document.activeElement, inside = el.contains(a), find = inside && a.matches('input[type=search]') ? [...el.querySelectorAll('input[type=search]')].indexOf(a) : -1;
  const sel = find >= 0 ? [a.value, a.selectionStart, a.selectionEnd] : null, th = inside && a.matches('.th-sort') ? [a.dataset.listSort, a.dataset.col] : null;
  const btn = inside && a.matches('[data-list-btn]') ? a.dataset.listBtn : null;
  el.querySelectorAll('.table-wrap').forEach((w, i) => { if (w.scrollLeft || w.scrollTop) at[w.dataset.keep || i] = [w.scrollLeft, w.scrollTop]; });
  el.innerHTML = html;
  el.nmHtml = html;
  el.querySelectorAll('.table-wrap').forEach((w, i) => { const p = at[w.dataset.keep || i]; if (p) [w.scrollLeft, w.scrollTop] = p; });
  let f = null;
  if (sel) { f = el.querySelectorAll('input[type=search]')[find]; if (f) { f.value = sel[0]; f.setSelectionRange(sel[1], sel[2]); } }
  if (th) f = [...el.querySelectorAll('.th-sort')].find((x) => x.dataset.listSort === th[0] && x.dataset.col === th[1]);
  if (btn) f = [...el.querySelectorAll('[data-list-btn]')].find((x) => x.dataset.listBtn === btn);
  f?.focus({ preventScroll: true });
}
function listChanged(id) {
  for (const p of $$('[data-list-panel]')) if (p.dataset.listPanel === id && listOpen.has(id)) p.innerHTML = listPanelHtml(id);
  LISTS[id].redraw();
}
document.addEventListener('click', (e) => {
  const sort = e.target.closest('[data-list-sort]'), btn = e.target.closest('[data-list-btn]'), panel = e.target.closest('[data-list-panel]');
  if (sort) {
    const id = sort.dataset.listSort, col = sort.dataset.col, L = LISTS[id], s = listSort(id), first = L.columns.find((c) => c.id === col)?.first || 1;
    store.set(L.sortKey, s?.id !== col ? { id: col, dir: first } : s.dir === first ? { id: col, dir: -first } : null);
    L.redraw();
  } else if (btn) {
    const id = btn.dataset.listBtn, open = !listOpen.has(id);
    if (open) listOpen.add(id); else listOpen.delete(id);
    btn.setAttribute('aria-expanded', String(open));
    for (const p of $$('[data-list-panel]')) if (p.dataset.listPanel === id) { p.hidden = !open; p.innerHTML = open ? listPanelHtml(id) : ''; }
  } else if (panel) {
    const id = panel.dataset.listPanel, L = LISTS[id], mv = e.target.closest('[data-move]');
    if (e.target.closest('[data-reset]')) { store.set(L.colsKey, null); store.set(L.sortKey, null); } else {
      if (!mv) return;
      const cols = listCols(id), i = cols.findIndex((c) => c.id === mv.closest('[data-col]').dataset.col), j = i + Number(mv.dataset.move);
      [cols[i], cols[j]] = [cols[j], cols[i]];
      store.set(L.colsKey, cols.map((c) => ({ id: c.id, on: c.on })));
    }
    listChanged(id);
  }
});
document.addEventListener('change', (e) => {
  const panel = e.target.closest?.('[data-list-panel]'), li = e.target.closest?.('[data-col]');
  if (!panel || !li) return;
  const id = panel.dataset.listPanel, cols = listCols(id);
  cols.find((c) => c.id === li.dataset.col).on = e.target.checked;
  store.set(LISTS[id].colsKey, cols.map((c) => ({ id: c.id, on: c.on })));
  LISTS[id].redraw();
});

// What the user has chosen to watch, trust or protect. It is edited next to the thing it is about, not under Settings.
const lists = () => state.status?.lists || { services: {}, routers: {}, protect: {}, expected_public_ports: [], dhcp_servers: [] };
async function editList(key, change) {
  // Starts from what the server has right now: another phone may have changed it.
  const now = (await api('/api/settings')).fields.find((f) => f.key === key).value;
  const next = Array.isArray(now) ? [...now] : { ...now };
  const value = change(next) || next;
  await api('/api/settings', 'PUT', { [key]: value });
  if (state.status?.lists) state.status.lists[key] = value;
}
// Draws a box in parts and only touches the parts that changed, so live updates never
// wipe what somebody is typing, or replace a button while it is being pressed.
function renderParts(box, parts, force = false) {
  const keep = new Set(parts.map(([id]) => id));
  for (const el of [...box.children]) if (!keep.has(el.dataset.part)) el.remove();
  let prev = null;
  for (const [id, html] of parts) {
    let el = [...box.children].find((x) => x.dataset.part === id);
    if (!el) {
      el = document.createElement('div');
      el.dataset.part = id;
      if (prev) prev.after(el); else box.prepend(el);
    } else if (prev && prev.nextElementSibling !== el) prev.after(el);
    prev = el;
    if (el.nmHtml === html) continue;
    const a = document.activeElement;
    if (!force && el.contains(a) && a.matches('input:not([type=checkbox]), select, textarea')) continue;
    el.innerHTML = html;
    el.nmHtml = html;
  }
}
// A small window with a form. ok(form) may throw: the message is then shown and the window stays open.
function formDialog({ title, html, submit = 'Save', ok }) {
  const dlg = document.createElement('dialog');
  dlg.className = 'mute-dlg form-dlg';
  dlg.innerHTML = `<form><h3>${title}</h3><div class="dlg-body">${html}</div><div class="small danger-text" data-dlg-msg></div>
    <div class="row"><button type="button" class="ghost" data-dlg-close>Cancel</button>${submit ? `<button type="submit" class="primary">${submit}</button>` : ''}</div></form>`;
  document.body.append(dlg);
  const form = dlg.querySelector('form');
  dlg.addEventListener('close', () => dlg.remove());
  dlg.addEventListener('click', (e) => { if (e.target === dlg || e.target.closest('[data-dlg-close]')) dlg.close(); });
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const b = form.querySelector('[type=submit]'), msg = form.querySelector('[data-dlg-msg]');
    if (b) b.disabled = true;
    msg.textContent = '';
    try { await ok(form); dlg.close(); } catch (err) { msg.textContent = err.message; }
    if (b) b.disabled = false;
  });
  dlg.showModal();
  return dlg;
}

// ---------- the top of the overview: does everything work, and what is there to do ----------
state.secFound = [];
function renderOvState(bad = state.ovBad || []) {
  if (!state.status) return;
  state.ovBad = bad;
  const u = state.update, todo = [];  // [class, text, where it leads]
  // A restart NetMaster makes itself is said as one calm line, instead of everything it takes down for a moment
  const away = (state.status.planned || []).filter((p) => p.what === 'restart');
  const due = (c) => away.some((p) => p.wide || c.label === 'Access points');
  for (const p of away) todo.push(['', `<b>${esc(p.name)} is restarting</b> · <span>alerts wait until it is back</span>`, `ip:${p.host}`]);
  for (const c of bad) if (!c.sec && !due(c) && (c.state === 'down' || c.state === 'degraded')) todo.push([c.state, `<b>${c.label}</b>: <span>${c.value}</span>`, c.go]);
  for (const m of state.status.modules || []) for (const a of m.attention || []) todo.push([a.state === 'down' ? 'down' : 'degraded', `<b>${esc(a.label)}</b>${a.value ? `: ${mpParts(a.value)}` : ''}`, `mod:${m.id}/${a.panel || 'main'}`]);
  for (const [id, text] of state.secFound) todo.push(['degraded', `<span>${esc(text)}</span>`, `sec:${id}`]);
  if (u?.updating) todo.push(['', `<b>Updating to ${esc(u.updating)}…</b> <span class="muted small">This page reloads by itself.</span>`, 'update']);
  else {
    const n = u?.modules?.length || 0, what = [u?.available ? `<span>NetMaster ${esc(u.latest)}</span>` : '', n ? `<span>${n === 1 ? '1 module' : `${n} modules`}</span>` : ''].filter(Boolean).join(' · ');
    if (what) todo.push(['', `<b>Updates available:</b> ${what}`, 'update']);
  }
  const warn = todo.some(([c]) => c);
  renderParts($('#ov-state'), [['s', `<div class="sec-sum ${todo.some(([c]) => c === 'down') ? 'bad' : warn ? 'warn' : 'ok'}"><span class="sec-ic" aria-hidden="true">${warn ? '!' : '✓'}</span><div><h2>${
    warn ? (todo.filter(([c]) => c).length === 1 ? '1 thing to look at' : `${todo.filter(([c]) => c).length} things to look at`) : 'Everything works'}</h2>${
    todo.length ? `<div class="todo">${todo.map(([c, html, to]) => `<button type="button" class="chip ${c}" data-go="${esc(to)}"><span>${html}</span><span class="chev" aria-hidden="true">›</span></button>`).join('')}</div>` : ''}</div></div>`]]);
}
// ---------- statuskort ----------
function renderStatus(s) {
  state.status = s;
  moduleSideEffects(s);
  const gw = s.targets.find((t) => t.kind === 'gateway');
  const inet = s.targets.filter((t) => t.kind === 'internet');
  const devices = s.targets.filter((t) => t.kind === 'device');
  const dns = s.dns.targets;
  const bestInet = inet.filter((t) => t.median_ms != null).sort((a, b) => a.median_ms - b.median_ms)[0];
  const sl = s.syslog;
  const lastLog = sl.sources.reduce((m, x) => Math.max(m, x.last_seen || 0), 0);

  const up = s.uplink;
  const upT = up && s.targets.find((t) => t.host === up.host);
  const cards = [];
  if (up) {
    cards.push({
      label: 'Server uplink', state: up.state, go: `ip:${up.host}`,
      value: STATE_LABEL[up.state],
      sub: `${esc(up.name)} · ${fmtMs(upT?.median_ms)} · loss ${upT?.loss_pct ?? 0} %`,
    });
  }
  cards.push(
    {
      label: 'Main router', state: s.lan.state, go: gw ? `ip:${gw.host}` : 'settings:network',
      value: STATE_LABEL[s.lan.state],
      sub: gw ? `${esc(gw.name)} · ${fmtMs(gw.median_ms)} · loss ${gw.loss_pct} %` : 'No gateway found',
    },
    {
      label: 'Internet', state: s.wan.state, go: 'ov:response',
      value: STATE_LABEL[s.wan.state],
      sub: bestInet ? `${fmtMs(bestInet.median_ms)} to ${esc(bestInet.name)} · for ${fmtAgo(s.wan.since)}` : 'Waiting for measurements',
    },
    {
      label: 'DNS', go: 'ov:targets', state: dns.length ? worst(dns.map((d) => d.state)) : 'unknown',
      value: dns.length ? STATE_LABEL[worst(dns.map((d) => d.state))] : '–',
      sub: dns.map((d) => `${esc(d.name)} ${fmtMs(d.median_ms)}`).join(' · ') || 'No DNS targets',
    },
  );
  const aps = devices.filter((d) => !up || d.host !== up.host);
  if (aps.length) {
    const st = worst(aps.map((d) => d.state));
    const downN = aps.filter((d) => d.state === 'down').length;
    cards.push({
      label: 'Access points', state: st, go: aps.length === 1 ? `ip:${aps[0].host}` : 'network:wifi',
      value: downN ? `${downN} down` : `${aps.length} responding`,
      sub: aps.map((d) => esc(d.name)).join(' · '),
    });
  }
  const sec = s.security;
  if (sec) {
    const inv = sec.inventory;
    const alarms = [];
    if (!inv.arp_ok) alarms.push('ARP');
    if (sec.dhcp.rogue.length) alarms.push('DHCP');
    if (sec.dns.problems.length) alarms.push('DNS');
    const st = alarms.length ? 'down' : inv.untrusted ? 'degraded' : 'up';
    const checks = [`ARP ${inv.arp_ok ? '✓' : '✗'}`, sec.dhcp.enabled ? `DHCP ${sec.dhcp.rogue.length ? '✗' : '✓'}` : 'DHCP –',
      `DNS ${sec.dns.ok === false ? '✗' : sec.dns.ok ? '✓' : '…'}`];
    cards.push({
      label: 'Security', state: st,
      value: alarms.length ? `Alert: ${alarms.join(', ')}` : inv.untrusted ? `${inv.untrusted} new device${inv.untrusted > 1 ? 's' : ''}` : 'OK',
      sub: `${checks.join(' · ')} · ${inv.online} devices online`,
      go: !alarms.length && inv.untrusted ? 'devices' : 'security', sec: true,
    });
  }
  // Logs come mainly from modules that log in to the routers; syslog sources only appear once a line arrives.
  const ra = s.router;
  const raOk = ra?.enabled && ra.last_ok && Date.now() / 1000 - ra.last_ok < 300;
  cards.push({
    label: 'Router logs', go: 'logs',
    state: ra?.enabled ? (raOk ? 'up' : 'down') : sl.error ? 'down' : sl.sources.length ? 'up' : 'unknown',
    value: ra?.enabled ? (raOk ? 'Reading' : 'Not reachable') : sl.error ? 'Error' : sl.sources.length ? `${sl.sources.length} source${sl.sources.length > 1 ? 's' : ''}` : 'None yet',
    sub: ra?.enabled
      ? (raOk ? `${esc(ra.model || 'Router')} · checked ${fmtAgo(ra.last_ok)} ago` : esc(ra.last_error || 'No answer from the router'))
      : sl.error ? esc(sl.error) : sl.sources.length ? `Last ${fmtAgo(lastLog)} ago` : `Listening on udp/${sl.port}`,
  });

  for (const sv of s.services || []) {
    cards.push({
      label: esc(sv.name), state: sv.state, go: sv.own ? `watch:svc:${sv.name}` : 'watch',
      value: sv.value ? esc(sv.value) : sv.state === 'up' ? 'Up' : sv.state === 'down' ? 'Down' : sv.state === 'degraded' ? 'Problem' : 'Checking…',
      sub: sv.detail ? sv.detail.split(' · ').map((x) => `<span>${esc(x)}</span>`).join(' · ') : sv.state === 'down' ? `${esc(sv.error || '')} · since ${fmtTime(sv.since)}` : sv.ms != null ? `${Math.round(sv.ms)} ms` : '',
    });
  }
  // Devices watched with ping or a TCP port (chosen in the device list)
  for (const c of s.checks || []) {
    cards.push({
      label: esc(c.name), state: c.state === 'slow' ? 'degraded' : c.state, go: `dev:${c.mac}`,
      value: c.state === 'up' ? 'Up' : c.state === 'slow' ? 'Slow' : c.state === 'down' ? 'Not responding' : 'Checking…',
      sub: `${esc(c.service)}${c.port ? ` ${c.port}` : ''} · ${esc(c.ip || '')}${c.state === 'down' && c.since ? ` · since ${fmtTime(c.since)}` : c.median_ms != null ? ` · ${Math.round(c.median_ms)} ms` : ''}`,
    });
  }
  // Cards that only say OK become small chips; only problems get big cards.
  const ok = cards.filter((c) => c.state === 'up');
  const bad = cards.filter((c) => c.state !== 'up');
  $('#okbar').innerHTML = ok.map((c) => `<button type="button" class="chip" data-go="${esc(c.go)}" title="${c.sub.replace(/<[^>]+>/g, '').replace(/"/g, '&quot;')}">✓ ${c.label}</button>`).join('');
  $('#cards').innerHTML = bad.map((c) => `
    <div class="card ${c.state}" data-go="${esc(c.go)}" role="button" tabindex="0">
      <span class="label">${c.label}</span>
      <span class="value">${c.value}</span>
      <span class="sub">${c.sub}</span>
    </div>`).join('');
  updateNotifyBtn();
  renderSecurity();
  renderOvState(bad);
  if (!$('#tab-settings').hidden) renderPushPanel();
  renderDevices();
  renderRouters();

  const rows = [...s.targets, ...dns];
  const badN = rows.filter((t) => t.state !== 'up').length;
  $('#targets-sum').textContent = badN ? `· ${badN} with problems` : `· all ${rows.length} OK`;
  if (badN) $('#targets-panel').open = true;
  renderTop();
  renderUsage();
  renderHostFlows();
  renderMap();
  renderTargets();

  renderLogHelp();
}

// ---------- top devices (speed from the router) ----------
function renderTop() {
  const tr = state.status?.router?.traffic || {};
  const list = Object.entries(tr).map(([mac, t]) => ({ mac, t, sum: (t.down || 0) + (t.up || 0) }))
    .filter((x) => x.sum * 8 >= 200_000).sort((a, b) => b.sum - a.sum).slice(0, 8);
  const max = list[0]?.sum || 1;
  const total = Object.values(tr).reduce((a, t) => a + (t.down || 0) + (t.up || 0), 0);
  const upd = state.status?.router?.last_ok;
  $('#top-total').innerHTML = `<span class="live-dot"></span><span>Live</span>${upd ? ` · <span id="top-age"></span>` : ''}${total ? ` · <span>${fmtMbps(total)} total</span>` : ''}`;
  tickTopAge();
  $('#top-devs').innerHTML = list.length ? list.map(({ mac, t, sum }) => {
    const name = esc(devName(mac));
    return `<li class="clickable" data-go="dev:${esc(mac)}"><div class="td-row"><span>${name}</span><span><b>↓ ${fmtMbps(t.down || 0)}</b> <span class="muted">↑ ${fmtMbps(t.up || 0)}</span></span></div>
      <div class="bar"><i style="width:${Math.max(3, (sum / max) * 100)}%"></i></div></li>`;
  }).join('') : `<li class="muted">${state.status?.router?.enabled ? 'No device above 200 kbit/s right now.' : 'Shows which devices use the internet right now. It needs a module for your router. <button class="link" data-go="modules:router">Install a router module</button>'}</li>`;
}

// "x s ago" counts up every second between updates.
function tickTopAge() {
  const el = $('#top-age'), upd = state.status?.router?.last_ok;
  if (el && upd) el.textContent = `${Math.max(0, Math.round(Date.now() / 1000 - upd))} s ago`;
}
setInterval(tickTopAge, 1000);

// ---------- insikter ----------
const fmtMbit = (v) => (v == null ? '–' : v >= 100 ? String(Math.round(v)) : v.toFixed(1));
const fmtMbps = (bps) => `${fmtMbit((bps * 8) / 1e6)} Mbit/s`;
// Names for lists without an IP column. If several devices share a name, the end of the IP is added, e.g. "Google-Nest-Mini · .45".
const devName = (mac) => {
  const d = state.devices?.get(mac);
  if (!d) return mac;
  const label = deviceLabel(d);
  let n = 0;
  for (const x of state.devices.values()) if (deviceLabel(x) === label && ++n > 1) break;
  return n > 1 && d.ip ? `${label} · .${d.ip.split('.').pop()}` : label;
};

// Small line chart with y axis (unit), time axis, legend and values under the finger/pointer.
// series: [{ name, cls, pts: [[ts, value], ...] }], fmt: value -> text with unit.
const fmtRateBits = (bps) => (bps == null ? '–' : bps * 8 >= 1e6 ? `${fmtMbit((bps * 8) / 1e6)} Mbit/s` : `${Math.round((bps * 8) / 1e3)} kbit/s`);
const hhmm = (ts) => new Date(ts * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
const SPARK_FMT = {
  mbit: (v) => `${fmtMbit(v)} Mbit/s`,
  ms: (v) => (v == null ? '–' : `${Math.round(v)} ms`),
  dbm: (v) => (v == null ? '–' : `${Math.round(v - 100)} dBm`),
};
// Graphs of module measurements (ctx.record) use the key "u:<unit>".
const unitFmt = (unit) => (v) => (v == null ? '–' : `${Math.abs(v) >= 100 ? Math.round(v) : +v.toFixed(1)}${unit ? ` ${unit}` : ''}`);
const sparkFmt = (key) => SPARK_FMT[key] || (key?.startsWith('u:') ? unitFmt(key.slice(2)) : null);
function spark(series, fmt, note = '', fmtKey = '') {
  const pts = series.flatMap((s) => s.pts).filter((p) => p[1] != null);
  const xs = pts.map((p) => p[0]);
  if (new Set(xs).size < 2) return '<div class="muted small">Not enough data yet. The graph fills in minute by minute.</div>';
  const x0 = Math.min(...xs), dx = Math.max(...xs) - x0 || 1;
  const top = Math.max(...pts.map((p) => p[1]));
  const y1 = fmtKey === 'u:%' && top <= 100 && top > 50 ? 100 : niceMax(top * 1.05 || 1);  // percent: stop at 100 %
  const W = 300, H = 90;
  const X = (x) => ((x - x0) / dx) * W, Y = (y) => H - (y / y1) * (H - 2) - 1;
  const line = (s) => s.pts.filter((p) => p[1] != null).map(([x, y]) => `${X(x).toFixed(1)},${Y(y).toFixed(1)}`).join(' ');
  const grid = [0.25, 0.5, 0.75].map((f) => `<line x1="0" x2="${W}" y1="${Y(y1 * f).toFixed(1)}" y2="${Y(y1 * f).toFixed(1)}"/>`).join('');
  const data = esc(JSON.stringify({ x0, dx, s: series.map((s) => ({ n: s.name, c: s.cls, p: s.pts })) }));
  const legend = series.map((s) => {
    const vals = s.pts.map((p) => p[1]).filter((v) => v != null);
    return `<span class="lg ${s.cls}"><i></i>${esc(s.name)}: now <b>${fmt(vals[vals.length - 1])}</b> · max ${fmt(Math.max(...vals))}</span>`;
  }).join('');
  return `<div class="sparkbox" data-spark="${data}" data-fmt="${fmtKey}">
    <div class="sp-y"><span>${fmt(y1)}</span><span>${fmt(y1 / 2)}</span><span>${fmtKey === "dbm" ? fmt(0) : 0}</span></div>
    <div class="sp-plot"><svg class="spark" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none"><g class="sp-grid">${grid}</g>${
      series.map((s) => `<polyline class="${s.cls}" points="${line(s)}"/>`).join('')}</svg><div class="sp-tip" hidden></div><div class="sp-cursor" hidden></div></div>
    <div class="sp-x"><span>${hhmm(x0)}</span><span>${hhmm(x0 + dx / 2)}</span><span>${hhmm(x0 + dx)}</span></div>
    <div class="sp-legend">${legend}${note ? `<span class="muted">${esc(note)}</span>` : ''}</div>
  </div>`;
}
// Show exact values where you point/tap in the chart.
function sparkHover(e) {
  const plot = e.target.closest?.('.sp-plot');
  $$('.sp-tip, .sp-cursor').forEach((el) => { if (!plot || !plot.contains(el)) el.hidden = true; });
  if (!plot) return;
  const box = plot.closest('.sparkbox'), d = JSON.parse(box.dataset.spark), fmt = sparkFmt(box.dataset.fmt) || (box.closest('#speed') ? SPARK_FMT.mbit : fmtRateBits);
  const r = plot.getBoundingClientRect(), cx = (e.touches?.[0] || e).clientX;
  const f = Math.min(1, Math.max(0, (cx - r.left) / r.width)), ts = d.x0 + f * d.dx;
  const near = (p) => p.reduce((a, b) => (Math.abs(b[0] - ts) < Math.abs(a[0] - ts) ? b : a));
  const rows = d.s.map((s) => { const q = near(s.p); return `<div class="lg ${s.c}"><i></i>${esc(s.n)}: <b>${fmt(q[1])}</b></div>`; });
  const tip = plot.querySelector('.sp-tip'), cur = plot.querySelector('.sp-cursor');
  tip.innerHTML = `<div class="muted">${hhmm(near(d.s[0].p)[0])}</div>${rows.join('')}`;
  tip.hidden = cur.hidden = false;
  cur.style.left = `${f * 100}%`;
  tip.style.left = f > 0.6 ? '' : `${f * 100 + 2}%`;
  tip.style.right = f > 0.6 ? `${(1 - f) * 100 + 2}%` : '';
}
document.addEventListener('mousemove', sparkHover);
document.addEventListener('touchstart', sparkHover, { passive: true });

async function loadSpeed() {
  try { state.speedHist = await api('/api/speedtests?hours=24'); } catch { state.speedHist = []; }
  renderSpeed();
}
function renderSpeed() {
  const st = state.status?.speedtest, h = state.speedHist || [];
  const last = h[h.length - 1] || st?.last;
  $('#speed').innerHTML = `
    <div class="speed-nums">
      <div><b>${fmtMbit(last?.down_mbps)}</b><span>Mbit/s down</span></div>
      <div><b>${fmtMbit(last?.up_mbps)}</b><span>Mbit/s up</span></div>
      <div><b>${last?.ping_ms != null ? Math.round(last.ping_ms) : '–'}</b><span>ms ping</span></div>
    </div>
    ${spark([{ name: 'Download', cls: 's-down', pts: h.map((r) => [r.ts, r.down_mbps]) }, { name: 'Upload', cls: 's-up', pts: h.map((r) => [r.ts, r.up_mbps]) }],
      (v) => `${fmtMbit(v)} Mbit/s`, 'measured internet speed, last 24 h')}
    ${last?.others_down_mbps != null ? `<div class="muted small">Includes what other devices used during the test: ${fmtMbit(last.others_down_mbps)} down · ${fmtMbit(last.others_up_mbps)} up Mbit/s (the test itself got ${fmtMbit(last.test_down_mbps)} · ${fmtMbit(last.test_up_mbps)}).</div>` : ''}
    <div class="muted small">${st?.error ? `Last test failed: ${esc(st.error)}`
      : last ? `Quick test every ${st?.interval_min} min · last ${fmtAgo(last.ts)} ago · graph: 24 h` : 'First test runs shortly.'}</div>`;
}
$('#speed-now').addEventListener('click', (e) => buttonProgress(e.currentTarget, TOOL_STEPS.speed,
  async () => { const r = await api('/api/speedtest', 'POST'); await loadSpeed(); return r; },
  (r) => (r.last ? [`${r.last.down_mbps} Mbit/s down`, `${r.last.up_mbps} Mbit/s up`].map((t) => `<span>${t}</span>`).join(' · ') : '')));

// ---------- overview: choose, order and size the cards (saved in the browser) ----------
// The cards lie on 12 columns. A card has a width (12ths, or automatic) and a height (pixels, or as its content
// needs). They are packed so that a card moves up into a gap it fits in; what is still empty is filled by making
// the automatic cards next to it wider or taller. Where a card lies is only decided again when the window, the
// cards or their sizes change: new content just pushes what is below, so nothing jumps while you read.
const OV_KEY = 'netmaster.overview', OV_GAP = 10;
const OV_DEFAULT = $$('#ov-grid > .ov-item').map((el) => el.dataset.ov);
OV_DEFAULT.splice(OV_DEFAULT.indexOf('events'), 0, 'modpanels');  // where the modules' own cards (mp:…) go
const OV_W = { 0: 'Auto', 3: '1/4', 4: '1/3', 6: '1/2', 8: '2/3', 9: '3/4', 12: 'Full width' };
const OV_H = { 0: 'Auto', 240: 'Small', 400: 'Medium', 640: 'Large' };
const ovEl = (id) => $(`#ov-grid > [data-ov="${CSS.escape(id)}"]`);
function ovLayout() {
  let lay = [];
  try { lay = JSON.parse(localStorage.getItem(OV_KEY)) || []; } catch { /* no storage */ }
  lay = lay.filter((x) => x && typeof x.id === 'string');  // also cards that are not here right now: they keep their size
  const has = (id) => lay.findIndex((x) => x.id === id);
  OV_DEFAULT.forEach((id, i) => {
    if (has(id) >= 0) return;
    let at = 0;  // a new card lands after the one before it in the default order
    for (let j = i - 1; j >= 0 && !at; j--) at = has(OV_DEFAULT[j]) + 1;
    lay.splice(at, 0, { id, on: true });
  });
  const on = lay[has('modpanels')].on;
  for (const id of $$('#ov-grid > [data-ov^="mp:"]').map((el) => el.dataset.ov).sort()) {
    if (has(id) >= 0) continue;
    let at = has('modpanels');
    while (lay[at + 1]?.id.startsWith('mp:')) at++;
    lay.splice(at + 1, 0, { id, on });
  }
  return lay;
}
const ovHere = (lay) => lay.filter((x) => ovEl(x.id));

let ovPos = [], ovWidth = 0, ovQueued = 0, ovAgain = false;  // ovPos: [{id, x, s}] from the top down
let ovSettle = Date.now() + 8000;  // while the page fills up the first time, the best place is chosen again
for (const t of ['pointerdown', 'wheel', 'keydown', 'touchstart']) addEventListener(t, () => { ovSettle = 0; }, { passive: true, capture: true });
function ovSpan(el, w, W) {
  if (W < 640) return 12;
  const least = Math.ceil((300 + OV_GAP) / ((W + OV_GAP) / 12)), n = Math.min(4, Math.max(1, Math.floor((W + OV_GAP) / 350)));
  if (w) return Math.min(12, Math.max(w, least));
  const kind = el.dataset.size;
  if (kind === 'full') return 12;
  if (kind === 'big') return n < 3 ? 12 : n === 3 ? 8 : 6;
  if (kind === 'mod') return 12 / Math.min(3, Math.max(1, Math.floor((W + OV_GAP) / 470)));
  return 12 / n;
}
const ovCross = (a, b) => a.x < b.x + b.s && b.x < a.x + a.s;
function ovPlace(list) {  // each card as high up as it fits, then as far left
  const done = [];
  for (const c of list) {
    const ys = [0, ...done.map((d) => d.y + d.h + OV_GAP)].sort((a, b) => a - b);
    find: for (const y of ys) {
      for (let x = 0; x + c.s <= 12; x++) {
        const t = { x, s: c.s };
        if (!done.some((d) => ovCross(t, d) && y < d.y + d.h + OV_GAP && d.y < y + c.h + OV_GAP)) { c.x = x; c.y = y; break find; }
      }
    }
    done.push(c);
  }
}
function ovWiden(list) {  // an automatic card takes the empty space beside it
  for (const c of [...list].sort((a, b) => a.y - b.y || a.x - b.x)) {
    if (!c.auto) continue;
    // a neighbour from above that only reaches down a little does not count: this card starts below it instead
    const beside = list.filter((d) => d !== c && d.y < c.y + c.h && c.y + (d.y < c.y ? c.h * .3 : 0) < d.y + d.h);
    const left = Math.max(0, ...beside.filter((d) => d.x < c.x).map((d) => d.x + d.s));
    const right = Math.min(12, ...beside.filter((d) => d.x > c.x).map((d) => d.x));
    c.x = left; c.s = right - left;
  }
}
function ovPack(anew = false) {
  const g = $('#ov-grid'), W = g.clientWidth;
  if (!W) { ovWidth = 0; return; }  // another tab is open
  const lay = ovHere(ovLayout()), one = W < 640, u = (W + OV_GAP) / 12;
  for (const x of lay) ovEl(x.id).classList.toggle('ov-off', !x.on);  // also a module's card that just came
  const list = lay.filter((x) => x.on).map((x) => {
    const el = ovEl(x.id), fixed = one ? 0 : x.h || 0;
    return { id: x.id, el, fixed, auto: !x.w, s: ovSpan(el, x.w, W), x: 0, y: 0, h: 0 };
  });
  anew = anew || W !== ovWidth || Date.now() < ovSettle || list.length !== ovPos.length || list.some((c) => !ovPos.some((p) => p.id === c.id));
  ovWidth = W;
  if (!g.classList.contains('ov-packed')) g.classList.add('ov-packed');  // unchanged must not count as a change
  const measure = () => {
    for (const c of list) {
      const w = `${Math.floor(c.s * u - OV_GAP)}px`;
      if (c.el.style.width !== w) c.el.style.width = w;
      c.el.classList.toggle('ov-fixed', !!c.fixed);
      if (!c.fixed) c.el.style.height = '';
    }
    for (const c of list) c.h = c.fixed || c.el.offsetHeight;
  };
  if (anew) {
    measure(); ovPlace(list); ovWiden(list);
    list.sort((a, b) => a.y - b.y || a.x - b.x);
    ovPos = list.map(({ id, x, s }) => ({ id, x, s }));
  } else {
    for (const c of list) Object.assign(c, ovPos.find((p) => p.id === c.id));
    list.sort((a, b) => ovPos.findIndex((p) => p.id === a.id) - ovPos.findIndex((p) => p.id === b.id));
  }
  measure();
  list.forEach((c, i) => { c.y = Math.max(0, ...list.slice(0, i).filter((d) => ovCross(c, d)).map((d) => d.y + d.h + OV_GAP)); });
  const end = Math.max(0, ...list.map((c) => c.y + c.h));
  list.forEach((c, i) => {
    if (c.fixed) return;
    const below = list.slice(i + 1).filter((d) => ovCross(c, d)).map((d) => d.y - OV_GAP);
    const to = below.length ? Math.min(...below) : end - (c.y + c.h) <= 120 ? end : 0;  // even out the bottom edge
    c.h = Math.max(c.h, to - c.y);
  });
  for (const c of list) {
    c.el.style.left = `${Math.round(c.x * u)}px`; c.el.style.top = `${c.y}px`; c.el.style.height = `${c.h}px`;
    const grip = ovGrip(c.id);
    grip.hidden = one;
    grip.style.left = `${Math.round(c.x * u) + Math.floor(c.s * u - OV_GAP) - 20}px`; grip.style.top = `${c.y + c.h - 20}px`;
  }
  for (const b of $$('#ov-grid > .ov-grip')) if (!list.some((c) => c.id === b.dataset.for)) b.remove();
  g.style.height = `${end}px`;
}
function ovQueue(anew = false) {
  ovAgain = ovAgain || anew;
  if (!ovQueued) ovQueued = requestAnimationFrame(() => { ovQueued = 0; const a = ovAgain; ovAgain = false; ovPack(a); });
}
function ovApply() {
  for (const { id } of ovHere(ovLayout())) $('#ov-grid').append(ovEl(id));  // the same order for the keyboard and screen readers
  ovPack(true);
}
function ovSave(lay) {
  try { localStorage.setItem(OV_KEY, JSON.stringify(lay)); } catch { /* no storage */ }
  ovApply();
  if (!$('#ov-editor').hidden) ovEditor();
}
function ovSet(id, change) {
  const lay = ovLayout();
  Object.assign(lay.find((x) => x.id === id), change);
  ovSave(lay);
}

// The corner of a card: drag it to change the size, double-click for the automatic size.
function ovGrip(id) {
  let b = $(`#ov-grid > .ov-grip[data-for="${CSS.escape(id)}"]`);
  if (!b) {
    b = document.createElement('span');
    b.className = 'ov-grip'; b.dataset.for = id; b.title = 'Drag to change the size. Double-click for automatic size.';
    $('#ov-grid').append(b);
  }
  return b;
}
$('#ov-grid').addEventListener('dblclick', (e) => {
  const b = e.target.closest('.ov-grip');
  if (b) ovSet(b.dataset.for, { w: 0, h: 0 });
});
$('#ov-grid').addEventListener('pointerdown', (e) => {
  const b = e.target.closest('.ov-grip');
  if (!b || e.button) return;
  e.preventDefault();
  const g = $('#ov-grid'), id = b.dataset.for, el = ovEl(id), u = (g.clientWidth + OV_GAP) / 12;
  const x0 = e.clientX, y0 = e.clientY + scrollY, w0 = el.offsetWidth, h0 = el.offsetHeight, change = {};
  const least = ovSpan(el, 1, g.clientWidth);
  const box = document.createElement('div');
  box.className = 'ov-ghost';
  box.style.left = el.style.left; box.style.top = el.style.top;
  const draw = (dx, dy) => {
    if (Math.abs(dx) > 12) {
      const want = (w0 + dx + OV_GAP) / u, sizes = Object.keys(OV_W).map(Number).filter((s) => s >= least);
      change.w = sizes.reduce((a, s) => (Math.abs(s - want) < Math.abs(a - want) ? s : a), 12);
    } else delete change.w;
    if (Math.abs(dy) > 12) change.h = Math.max(120, Math.round((h0 + dy) / 10) * 10); else delete change.h;
    box.style.width = `${change.w ? change.w * u - OV_GAP : w0}px`; box.style.height = `${change.h || h0}px`;
    box.textContent = [change.w && OV_W[change.w], change.h && `${change.h} px`].filter(Boolean).join(' · ');
  };
  draw(0, 0);
  g.append(box);
  b.setPointerCapture(e.pointerId);
  const move = (ev) => draw(ev.clientX - x0, ev.clientY + scrollY - y0);
  const stop = (ev) => {
    b.removeEventListener('pointermove', move); b.removeEventListener('pointerup', stop); b.removeEventListener('pointercancel', stop);
    box.remove();
    if (ev.type === 'pointerup' && Object.keys(change).length) ovSet(id, change);
  };
  b.addEventListener('pointermove', move); b.addEventListener('pointerup', stop); b.addEventListener('pointercancel', stop);
});

function ovEditor() {
  const lay = ovHere(ovLayout());
  const pick = (what, label, opts, v) => `<label class="ov-size"><span class="muted small">${label}</span> <select data-ov-size="${what}">${
    Object.entries(v && !opts[v] ? { ...opts, [v]: `${v} px` } : opts).map(([k, t]) => `<option value="${k}"${+k === (v || 0) ? ' selected' : ''}>${t}</option>`).join('')}</select></label>`;
  $('#ov-editor').innerHTML = `<div class="panel-head"><h2>Customize overview</h2><button class="ghost small" id="ov-done">Done</button></div>
    <div class="muted small">Tick the cards you want to see. On a wider screen you can also choose their size here, or drag the corner of a card. Saved on this device.</div>
    <ul class="ov-list">${lay.map((x, i) => `<li data-id="${esc(x.id)}">
      <label><input type="checkbox" ${x.on ? 'checked' : ''}> <span>${esc(ovEl(x.id).dataset.label)}</span></label>
      <span class="ov-ctl">${pick('w', 'Width', OV_W, x.w)}${pick('h', 'Height', OV_H, x.h)}
      <button class="ghost small" data-mv="-1" ${i ? '' : 'disabled'} aria-label="Move up">↑</button><button class="ghost small" data-mv="1" ${i < lay.length - 1 ? '' : 'disabled'} aria-label="Move down">↓</button></span></li>`).join('')}</ul>
    <button class="link small" id="ov-reset">Reset to default</button>`;
}
function ovEdit(on) {
  $('#ov-editor').hidden = !on;
  $('#ov-grid').classList.toggle('ov-editing', on);
  if (on) ovEditor();
}
$('#ov-edit').addEventListener('click', () => ovEdit($('#ov-editor').hidden));
$('#ov-editor').addEventListener('click', (e) => {
  if (e.target.id === 'ov-done') { ovEdit(false); return; }
  if (e.target.id === 'ov-reset') { ovSave([]); return; }
  const b = e.target.closest('[data-mv]');
  if (!b) return;
  const lay = ovLayout(), here = ovHere(lay), i = here.findIndex((x) => x.id === b.closest('li').dataset.id);
  const a = lay.indexOf(here[i]), z = lay.indexOf(here[i + +b.dataset.mv]);
  [lay[a], lay[z]] = [lay[z], lay[a]];
  ovSave(lay);
});
$('#ov-editor').addEventListener('change', (e) => {
  const id = e.target.closest('li').dataset.id, what = e.target.dataset.ovSize;
  ovSet(id, what ? { [what]: +e.target.value } : { on: e.target.checked });
});
ovApply();
// Follow the content: new rows, folds that open, pictures that load, the window's width.
new MutationObserver(() => ovQueue()).observe($('#ov-grid'), { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ['open', 'hidden', 'class'] });
$('#ov-grid').addEventListener('load', () => ovQueue(), true);
new ResizeObserver(() => { if ($('#ov-grid').clientWidth !== ovWidth) ovQueue(true); }).observe($('#ov-grid'));

// ---------- samtalskvalitet ----------
const GRADE = { good: ['ok', 'Good'], fair: ['warn', 'Fair'], poor: ['bad', 'Poor'] };
async function loadCalls() {
  try { state.calls = await api('/api/calls?hours=24'); } catch { state.calls = []; }
  renderCalls();
}
function renderCalls() {
  const c = state.status?.calls, n = c?.now, h = state.calls || [];
  if (!c) return;
  const [cls, word] = GRADE[n?.grade] || ['', '–'];
  const bad = h.filter((m) => m.grade === 'poor'), busy = bad.filter((m) => (m.load || 0) >= 20).length;
  $('#calls-sub').textContent = n ? `last minute · ${fmtAgo(n.ts + 60)} ago` : 'measuring…';
  $('#calls').innerHTML = `
    <div class="speed-nums">
      <div><b class="${cls}-text">${word}</b><span>for video calls</span></div>
      <div><b>${n?.ms != null ? Math.round(n.ms) : '–'}</b><span>ms delay</span></div>
      <div><b>${n ? Math.round(n.jitter) : '–'}</b><span>ms jitter</span></div>
      <div><b>${n ? n.loss : '–'}</b><span>% lost</span></div>
    </div>
    ${spark([{ name: 'Delay', cls: 's-down', pts: h.map((m) => [m.ts, m.ms]) }, { name: 'Jitter', cls: 's-up', pts: h.map((m) => [m.ts, m.jitter]) }],
      SPARK_FMT.ms, '', 'ms').replace('class="sparkbox"', 'class="sparkbox short"')}
    <div class="muted small" title="Good: under 100 ms delay, 20 ms jitter and 1 % loss"><span>Last hour: ${c.hour.good} good</span> · <span>${c.hour.fair} fair</span> · <span>${c.hour.poor} poor min.</span>${
      bad.length ? ` <span>${busy} of ${bad.length} poor min today while the network was busy.</span>${busy ? ' <span>(QoS in the router helps)</span>' : ''}` : ''}</div>`;
}
setInterval(() => { if (!$('#tab-overview').hidden) loadCalls(); }, 60000);

async function loadUsage() {
  try {
    const [day, recent] = await Promise.all([api('/api/usage?hours=24'), api('/api/usage?hours=0.0834')]);
    state.usage24 = day.slice(0, 8);
    state.usage5 = new Map(recent.map((u) => [u.mac, u.down + u.up]));
  } catch { return; }
  renderUsage();
}
// Top list per day, with speed right now (from the router) and usage over the last 5 minutes.
function renderUsage() {
  const list = state.usage24;
  if (!list) return;
  const tr = state.status?.router?.traffic || {};
  const max = (list[0]?.down || 0) + (list[0]?.up || 0) || 1;
  $('#usage').innerHTML = list.length ? list.map((u) => {
    const sum = u.down + u.up, t = tr[u.mac], now = (t?.down || 0) + (t?.up || 0);
    const live = now * 8 >= 200_000 ? `<b>↓ ${fmtMbps(t.down || 0)}</b> ↑ ${fmtMbps(t.up || 0)}` : '<span class="muted">idle</span>';
    return `<li><div class="td-row"><span>${esc(devName(u.mac))}</span><span>${live}</span></div>
      <div class="bar"><i style="width:${Math.max(3, (sum / max) * 100)}%"></i></div>
      <div class="td-row small muted"><span>5 min: ${fmtBytes(state.usage5?.get(u.mac) || 0)}</span><span>24 h: ${fmtBytes(sum)} (↓${fmtBytes(u.down)} ↑${fmtBytes(u.up)})</span></div></li>`;
  }).join('') : '<li class="muted">Collecting data…</li>';
}
setInterval(loadUsage, 60 * 1000);

// Programs on the server that use the internet. A click shows where they talk to.
function renderHostFlows() {
  const hf = state.status?.host_flows;
  if (!hf) return;
  $('#hf-sub').textContent = hf.error ? hf.error : `${hf.ip || ''} · last hour${hf.learning ? ' · learning' : ''}`;
  const list = hf.procs.filter((p) => p.down + p.up > 100_000 || p.now[0] + p.now[1] > 1000);
  const max = Math.max(1, ...list.map((p) => p.down + p.up));
  $('#hostflows').innerHTML = list.length ? list.map((p) => {
    const open = state.openProc === p.name;
    const live = p.now[0] + p.now[1] > 1000 ? `↓${fmtBytes(p.now[0])}/s ↑${fmtBytes(p.now[1])}/s · ` : '';
    return `<li class="clickable" data-proc="${esc(p.name)}" title="${esc(p.exe || p.name)}">
      <div class="td-row"><span>${esc(p.name)}</span><span class="muted">${live}${fmtBytes(p.down + p.up)}</span></div>
      <div class="bar"><i style="width:${Math.max(3, ((p.down + p.up) / max) * 100)}%"></i></div>
      ${open ? `<div class="remotes">${p.exe ? `<div class="mono small muted">${esc(p.exe)}</div>` : ''}${p.remotes.map((r) =>
        `<div class="td-row small"><span><span class="mono">${esc(r.ip)}</span> <span class="badge">${esc(r.port || '')}</span>${r.host ? ` <span class="muted">${esc(r.host)}</span>` : ''}${r.geo ? `<br><span class="muted">${esc(geoText(r.geo))}</span>` : ''}</span>
         <span class="muted">↓${fmtBytes(r.down)} ↑${fmtBytes(r.up)} <button class="link small" data-trace="${esc(r.ip)}">Trace</button></span></div>`).join('')}</div>` : ''}
    </li>`;
  }).join('') : `<li class="muted">${hf.enabled ? 'No program has used the internet noticeably in the last hour.' : 'Not active.'}</li>`;
}
$('#hostflows').addEventListener('click', (e) => {
  const tr = e.target.closest('[data-trace]');
  if (tr) return traceRoute(tr.dataset.trace);
  const li = e.target.closest('[data-proc]');
  if (!li) return;
  state.openProc = state.openProc === li.dataset.proc ? null : li.dataset.proc;
  renderHostFlows();
  renderMap();
});

// ---------- map of where the server connects ----------
const flag = (cc) => (cc ? String.fromCodePoint(...[...cc.toUpperCase()].map((c) => 0x1f1a5 + c.charCodeAt(0))) : '');
const geoText = (g) => (g ? `${flag(g.cc)} ${[g.city, g.country].filter(Boolean).join(', ')}${g.org ? ` · ${g.org}` : ''}` : '');
function ensureMap() {
  if (state.map || !window.L) return state.map;
  state.map = L.map('map', { worldCopyJump: true }).setView([50, 10], 3);
  L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', { maxZoom: 18, attribution: '© OpenStreetMap' }).addTo(state.map);
  state.mapLayer = L.layerGroup().addTo(state.map);
  state.traceLayer = L.layerGroup().addTo(state.map);
  return state.map;
}
function renderMap() {
  const hf = state.status?.host_flows;
  // The map only shows the program selected in the list above, otherwise it gets too cluttered.
  // If the program is not in the last hour's traffic, the address from the event is shown instead.
  const x = state.mapExtra;
  const sel = hf?.procs.find((p) => p.name === state.openProc)
    || (x && x.name === state.openProc ? { name: x.name, remotes: [x] } : null);
  $('#map-panel').hidden = !sel;
  if (!sel || $('#tab-overview').hidden || !ensureMap()) return;
  $('#map-title').textContent = `Where ${sel.name} connects`;
  if (state.mapProc !== sel.name) {
    state.mapProc = sel.name;
    state.mapFitted = false;
    state.traceLayer.clearLayers();
    $('#hops').innerHTML = '';
    $('#trace-info').textContent = '';
    setTimeout(() => state.map.invalidateSize(), 0);
  }
  const pts = new Map();
  for (const p of [sel]) {
    for (const r of p.remotes) {
      if (r.geo?.lat == null) continue;
      const k = `${r.geo.lat},${r.geo.lon}`;
      const e = pts.get(k) || { g: r.geo, items: new Set() };
      e.items.add(`${esc(p.name)} → ${esc(r.host || r.ip)}`);
      pts.set(k, e);
    }
  }
  const sig = JSON.stringify([...pts].map(([k, e]) => [k, [...e.items]]));
  if (sig === state.mapSig) return;
  state.mapSig = sig;
  state.mapLayer.clearLayers();
  const home = hf.home?.lat != null ? [hf.home.lat, hf.home.lon] : null;
  const css = getComputedStyle(document.documentElement);
  const accent = css.getPropertyValue('--accent').trim(), info = css.getPropertyValue('--info').trim();
  if (home) L.circleMarker(home, { radius: 7, color: info, fillOpacity: 0.9 }).bindPopup('<b>Home</b>').addTo(state.mapLayer);
  for (const { g, items } of pts.values()) {
    const ll = [g.lat, g.lon];
    if (home) L.polyline([home, ll], { color: accent, weight: 1, opacity: 0.35 }).addTo(state.mapLayer);
    L.circleMarker(ll, { radius: 6, color: accent, fillOpacity: 0.8 })
      .bindPopup(`<b>${esc(geoText(g))}</b><br>${[...items].join('<br>')}`).addTo(state.mapLayer);
  }
  if (!state.mapFitted && pts.size) {
    state.mapFitted = true;
    state.map.fitBounds(L.latLngBounds([...pts.values()].map(({ g }) => [g.lat, g.lon]).concat(home ? [home] : [])), { padding: [20, 20], maxZoom: 6 });
  }
}
async function traceRoute(ip) {
  if (!ensureMap()) return;
  $('#trace-info').textContent = `Tracing ${ip}… (up to 30 s)`;
  $('#map').scrollIntoView({ behavior: 'smooth', block: 'center' });
  let hops;
  try { hops = await api(`/api/trace/${ip}`, 'POST'); } catch (err) { $('#trace-info').textContent = `Trace failed: ${err.message}`; return; }
  state.traceLayer.clearLayers();
  const bad = getComputedStyle(document.documentElement).getPropertyValue('--warn').trim();
  const geoHops = hops.filter((h) => h.geo?.lat != null);
  const home = state.status?.host_flows?.home;
  const line = (home?.lat != null ? [[home.lat, home.lon]] : []).concat(geoHops.map((h) => [h.geo.lat, h.geo.lon]));
  if (line.length > 1) L.polyline(line, { color: bad, weight: 3 }).addTo(state.traceLayer);
  geoHops.forEach((h) => L.circleMarker([h.geo.lat, h.geo.lon], { radius: 5, color: bad, fillOpacity: 1 })
    .bindPopup(`<b>Hop ${h.n}</b> ${esc(h.ip)}${h.ms != null ? ` · ${h.ms} ms` : ''}<br>${esc(geoText(h.geo))}`).addTo(state.traceLayer));
  if (line.length) state.map.fitBounds(L.latLngBounds(line), { padding: [30, 30], maxZoom: 7 });
  $('#trace-info').textContent = `Route to ${ip}: ${hops.length} hops`;
  $('#hops').innerHTML = hops.map((h) => `<li><span class="mono">${esc(h.ip)}</span>${h.ms != null ? ` · ${h.ms} ms` : ''}${h.geo ? ` · ${esc(geoText(h.geo))}` : ' · <span class="muted">private / unknown</span>'}</li>`).join('');
}

setInterval(() => $$('.inv-elapsed').forEach((el) => { el.textContent = `${Math.round((Date.now() - Number(el.dataset.t0)) / 1000)} s`; }), 1000);
// Result of "Investigate": what the device probably is, plus everything that could be found out.
function invHtml(r) {
  if (!r) return '';
  if (r.running) {
    const done = r.steps.filter((s) => s.summary != null).length;
    return `<div class="inv"><div class="inv-guess"><span class="spinner"></span> Investigating ${r.steps.length ? `${done}/${r.steps.length}` : '…'} · <span class="inv-elapsed" data-t0="${r.t0}">${Math.round((Date.now() - r.t0) / 1000)} s</span></div>
      <ul class="inv-steps">${r.steps.map((s) => `<li class="${s.summary != null ? 'done' : ''}"><span class="ic">${s.summary != null ? '✓' : '<span class="spinner"></span>'}</span>${esc(s.label)}${s.summary != null ? ` <span class="muted">· <span>${esc(s.summary)}</span></span>` : ''}</li>`).join('')}</ul></div>`;
  }
  const close = '<button class="ghost small inv-close" data-act="inv-close" title="Close">✕ Close</button>';
  if (r.error) return `<div class="inv danger-text small">${close}${esc(r.error)}</div>`;
  return `<div class="inv">${close}
    <div class="inv-guess">${r.guess.length ? `<span>Probably:</span> ${r.guess.map((g) => `<span class="badge">${esc(g)}</span>`).join(' ')}` : '<span class="muted">No clear match. See the details below.</span>'}</div>
    <dl>${r.facts.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}
      <dt>Open ports</dt><dd>${r.ports.length ? r.ports.map((p) => `<div><span class="badge">${p.port} ${esc(p.name)}</span>${p.banner ? ` <span class="muted small">${esc(p.banner)}</span>` : ''}</div>`).join('') : 'none of the common ports'}</dd>
    </dl></div>`;
}

// Detail row under a device: traffic over the last day, signal and open ports.
// Wi-Fi signal over the day. Values are drawn as dBm + 100 so the graph goes up for better signal.
function wifiHtml(w) {
  if (!w) return '';
  if (!w.points.length) return `<div class="muted small">Wi-Fi: ${w.conn ? `${esc(w.conn)} (no signal data, e.g. cable or an access point that does not report it)` : 'no data yet'}${w.switches ? ` · switched connection ${w.switches} times in 24 h` : ''}</div>`;
  return `${spark([{ name: 'Wi-Fi signal', cls: 's-up', pts: w.points.map(([ts, s]) => [ts, s + 100]) }], SPARK_FMT.dbm,
    `${w.conn ? `now ${w.conn} · ` : ''}switched connection ${w.switches} times in 24 h · above -60 dBm great, below -75 dBm weak`, 'dbm')}`;
}
// Filter form: choose the level (the whole site or one subdomain), who it applies to, and block/allow.
function domainLevels(domain) {
  const p = domain.split('.'), out = [];
  const minLen = p.length >= 3 && ['co', 'com', 'net', 'org', 'gov', 'ac', 'edu', 'or', 'ne', 'go'].includes(p[p.length - 2]) && p[p.length - 1].length === 2 ? 3 : 2;
  for (let i = 0; i <= p.length - minLen; i++) out.push(p.slice(i).join('.'));
  return out;
}
function fltHtml(domain) {
  const lv = domainLevels(domain), f = state.flt, d = state.devices.get(f.mac);
  return `<div class="flt">
    <div class="flt-head">Choose what to filter. It applies to that name and everything under it:</div>
    ${lv.map((x, i) => `<label><input type="radio" name="flt-lv" value="${esc(x)}" ${i === lv.length - 1 ? 'checked' : ''}> <span class="mono">${esc(x)}</span>${
      i === lv.length - 1 ? ' <span class="muted">(whole site)</span>' : i === 0 && lv.length > 1 ? ' <span class="muted">(only this exact name)</span>' : ''}</label>`).join('')}
    <label class="flt-for">For <select name="flt-scope"><option value="">all devices</option><option value="${f.mac}">only ${esc(d ? deviceLabel(d) : f.mac)}</option></select></label>
    <div class="flt-btns"><button class="ghost bad-text" data-act="flt-do" data-action="block">Block</button><button class="ghost ok-text" data-act="flt-do" data-action="allow">Allow</button><button class="ghost" data-act="flt-cancel">Cancel</button></div>
  </div>`;
}

// Which domains the device looked up through the DNS filter in the last day. Blocked ones are red.
function dnsHtml(x) {
  if (!x) return '';
  if (!x.enabled) return '<div class="muted small">With a DNS filter such as AdGuard Home you can see which sites this device contacts, and block them. <button type="button" class="link small" data-go="modules:dns">Install a DNS filter module</button></div>';
  if (!x.total) return '<div class="muted small">Contacts (DNS filter, 24 h): no lookups. The device may use another DNS, or has been quiet.</div>';
  const show = state.dnsAll ? x.domains : x.domains.slice(0, 12);
  return `<details class="dns-box"${state.dnsOpen ? ' open' : ''}><summary class="small">Contacts (DNS filter, 24 h): <b>${x.distinct}</b> sites · ${x.total} lookups${x.blocked ? ` · <span class="bad-text">${x.blocked} blocked</span>` : ''}</summary>
    <ul class="dns-list">${show.map((r) => `<li class="${r.blocked >= r.n ? 'bad-text' : ''}"><span class="mono">${esc(r.domain)}</span><span class="muted">${r.n}${r.blocked ? ` · ${r.blocked} blocked` : ''}<button class="link small" data-act="flt" data-domain="${esc(r.domain)}" title="Block or allow this site in AdGuard">filter</button></span></li>${
      state.flt?.domain === r.domain ? `<li class="flt-row">${fltHtml(r.domain)}</li>` : ''}`).join('')}</ul>
    ${!state.dnsAll && x.domains.length > 12 ? `<button class="link small" data-act="dns-all">Show ${x.domains.length - 12} more</button>` : ''}</details>`;
}
// The name of an enabled smart-home module (e.g. "Home Assistant"), if any: devices can be shown there.
function smartHome() {
  const m = (state.status?.modules || []).find((x) => x.enabled && x.provides.includes('smart_home'));
  return m ? (m.label || m.name) : '';
}
// What modules know about a device (switch port, access point, containers ...): device_info() in a module.
function devModsHtml(list) {
  if (!list?.length) return '';
  return list.map((m) => `<div class="dev-mods small"><b>${esc(m.name)}</b>${m.rows.length ? modRowsHtml(m.rows) : ''}${m.actions?.length ? mpActs(m.module, m.actions) : ''}</div>`).join('');
}
// rows from a module (status() rows, device_info): a coloured dot from state, value parts translated one by one
function modRowsHtml(rows) {
  return `<table class="mp-table mp-list"><tbody>${rows.map((r) => `<tr class="${esc(r.state || '')}">
    <td class="mp-name"><span class="dot"></span><b>${esc(r.label)}</b></td><td class="mp-val">${String(r.value || '').split(' · ').map((x) => `<span>${esc(x)}</span>`).join(' · ')}</td></tr>`).join('')}</tbody></table>`;
}
function loadDevMods(mac, force = false) {
  const have = (state.devMods ||= {})[mac];
  if (!force && have && (have.busy || Date.now() - have.ts < 60000)) return;
  state.devMods[mac] = { ...(have || {}), busy: true, ts: Date.now() };
  api(`/api/devices/${mac}/modules`).then((data) => {
    const changed = JSON.stringify(data) !== JSON.stringify(have?.data);
    state.devMods[mac] = { data, ts: Date.now() };
    if (changed) renderDevices();
  }).catch(() => { state.devMods[mac] = { ...(have || {}), ts: Date.now() }; });
}
// Things that follow the status message: module translations, graphs and device info stay current.
function moduleSideEffects(s) {
  const sig = (s.modules || []).map((m) => `${m.id}@${m.version}`).sort().join(',');
  if (state.modSig !== undefined && state.modSig !== sig) window.i18n?.reloadModules?.();
  state.modSig = sig;
  modColumns();
  loadModCells();
  if (state.openDev) loadDevMods(state.openDev);
  for (const m of s.modules || []) if (m.enabled && m.charts?.length) loadModMetrics(m.id);
}
function loadModMetrics(mid) {
  const have = (state.modMetrics ||= {})[mid];
  if (have && (have.busy || Date.now() - have.ts < 60000)) return;
  if (!document.querySelector(`[data-charts="${CSS.escape(mid)}"]`)) return;  // nowhere to draw them
  state.modMetrics[mid] = { ...(have || {}), busy: true, ts: Date.now() };
  api(`/api/modules/${mid}/metrics?hours=24`).then((data) => {
    state.modMetrics[mid] = { data, ts: Date.now() };
    for (const el of $$(`[data-charts="${CSS.escape(mid)}"]`)) redrawBox(el, modCharts(mid));
  }).catch(() => { state.modMetrics[mid] = { ...(have || {}), ts: Date.now() }; });
}
function modCharts(mid) {
  const data = state.modMetrics?.[mid]?.data;
  if (!data) return '';
  return Object.values(data).filter((c) => c.points?.length).map((c) =>
    `<div class="mod-chart"><div class="small"><b>${esc(c.label)}</b>${c.device ? ` <span translate="no">· ${esc(c.device)}</span>` : ''} <span class="muted">· 24 h</span></div>${
      spark([{ name: c.label, cls: 's-down', pts: c.points }], unitFmt(c.unit), '', `u:${c.unit || ''}`).replace('class="sparkbox"', 'class="sparkbox short"')}</div>`).join('');
}
// ---------- uptime checks (ping or a TCP port) per device ----------
const CHECK_STATE = { up: ['ok', '✓', 'Up'], slow: ['warn', '!', 'Slow'], down: ['bad', '✗', 'Not responding'], unknown: ['', '…', 'Checking…'] };
const devChecks = (mac) => (state.status?.checks || []).filter((c) => c.mac === mac);
const checkLabel = (c) => (c.port ? `${c.service || 'Port'} ${c.port}` : 'Ping');
function checkBadges(mac) {
  return devChecks(mac).map((c) => {
    const [cls, mark, text] = CHECK_STATE[c.state] || CHECK_STATE.unknown;
    return ` <span class="badge chk ${cls}" title="Uptime check: ${esc(checkLabel(c))} · ${text}">${esc(checkLabel(c))} ${mark}</span>`;
  }).join('');
}
function checksHtml(d, ports) {
  const list = devChecks(d.mac), have = new Set(list.map((c) => c.port));
  const names = state.status?.ports?.names || {};
  const opts = [[0, 'Ping'], ...(ports || []).map((p) => [p, `${window.i18n?.t('Port') || 'Port'} ${p}${names[p] ? ` (${names[p]})` : ''}`])].filter(([p]) => !have.has(p));
  // keep what the user picked or typed when the list is redrawn by live updates
  const dr = state.chkDraft?.mac === d.mac ? state.chkDraft : {};
  const sel = dr.port ?? String(opts[0]?.[0] ?? 'other');
  return `<div class="checks">
    <div class="small"><b>Uptime check</b> <span class="muted">· alerts when it stops answering for about 1.5 min</span></div>
    ${list.map((c) => {
      const [cls, mark, text] = CHECK_STATE[c.state] || CHECK_STATE.unknown;
      return `<div class="check-row"><span class="badge chk ${cls}">${esc(checkLabel(c))} ${mark}</span>
        <span class="small muted"><span>${text}</span>${c.median_ms != null ? ` · ${Math.round(c.median_ms)} ms` : ''}${c.checked ? `<span> · checked ${fmtAgo(c.checked)} ago</span>` : ''}</span>
        <button class="link small" data-act="chk-del" data-id="${esc(c.id)}">Stop watching</button></div>`;
    }).join('')}
    <div class="check-add">
      <select data-chk-port aria-label="What to check">${opts.map(([p, l]) => `<option value="${p}"${String(p) === sel ? ' selected' : ''}>${esc(l)}</option>`).join('')}<option value="other"${sel === 'other' ? ' selected' : ''}>Other port…</option></select>
      <input type="number" min="1" max="65535" placeholder="Port" data-chk-custom value="${esc(dr.custom || '')}" ${sel === 'other' ? '' : 'hidden'} aria-label="Port number">
      <button class="ghost small" data-act="chk-add">Watch</button>
    </div>
  </div>`;
}
// Services that are unsafe by design (FTP, Telnet, VNC). File sharing, databases and the like are normal at home.
const UNSAFE = [21, 23, 5900];
// ---------- a device's own panel ----------
// Everything about one device in one place. Opened by a click anywhere on its row, from events and from Monitoring.
function openDevice(mac) {
  if (!state.devices.has(mac)) return;
  const was = state.openDev;
  state.openDev = mac;
  state.renaming = state.editing = state.flt = null;
  state.dnsAll = false;
  $('#dev-sheet').hidden = false;
  document.body.classList.add('sheet-open');
  if (!was) { try { history.pushState({ dev: 1 }, ''); } catch { /* not allowed in this frame */ } }  // the phone's back button closes it
  if (was !== mac) { $('#sheet-body').replaceChildren(); $('.sheet-box').scrollTop = 0; $('.sheet-box').focus(); }
  renderSheet();
  api(`/api/usage/${mac}?hours=24`).then((h) => { (state.hist ||= {})[mac] = h; renderSheet(); }).catch(() => {});
  api(`/api/wifi/${mac}?hours=24`).then((w) => { (state.wifiHist ||= {})[mac] = w; renderSheet(); }).catch(() => {});
  api(`/api/dns/${mac}?hours=24`).then((x) => { (state.dnsHist ||= {})[mac] = x; renderSheet(); }).catch(() => {});
  loadDevMods(mac, true);
}
function closeDevice(fromBack = false) {
  if (!state.openDev) return;
  state.openDev = state.renaming = state.editing = null;
  $('#dev-sheet').hidden = true;
  document.body.classList.remove('sheet-open');
  if (!fromBack && history.state?.dev) history.back();
}
window.addEventListener('popstate', () => { if (!history.state?.dev) closeDevice(true); });
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Escape' || !state.openDev || document.querySelector('dialog[open]')) return;
  if (state.renaming) { state.renaming = state.editing = null; renderSheet(true); } else closeDevice();
});
$('#dev-sheet').addEventListener('click', (e) => { if (e.target.id === 'dev-sheet') closeDevice(); });

const switchRow = (attr, on, title, help, disabled = false) => `<label class="switch-row${disabled ? ' off' : ''}"><span><b>${title}</b><span class="muted small">${help}</span></span>
  <input type="checkbox" class="switch" ${attr} ${on ? 'checked' : ''} ${disabled ? 'disabled' : ''}></label>`;
// A new device may be one we know that has changed its MAC address (private Wi-Fi address).
const MAYBE_WHY = { name: 'They have the same name on the network.', kind: 'They call themselves something similar.',
  time: 'One left at about the time the other appeared.', ip: 'They have used the same IP address.' };
function maybeHtml(d) {
  const o = d.maybe && state.devices.get(d.maybe.mac);
  if (!o) return '';
  return `<div class="banner note warn maybe"><div><b>${esc(`Is this ${deviceLabel(o)} with a new address?`)}</b>
    <span class="muted small">${d.maybe.why.map((w) => `<span>${MAYBE_WHY[w]}</span>`).join(' ')} <span>If you say yes, its name, history and choices follow along.</span></span></div>
    <span class="row"><button type="button" class="primary" data-act="same-yes">Yes, same device</button><button type="button" class="ghost" data-act="same-no">No</button></span></div>`;
}
// Devices that were gone before this one appeared, so they could be the same one.
const earlier = (d) => d.name ? [] : [...state.devices.values()].filter((o) => o.mac !== d.mac && o.trusted && Date.now() / 1000 - o.last_seen > ONLINE_S
  && o.last_seen <= d.first_seen + 900).sort((a, b) => b.last_seen - a.last_seen);
async function sameDevice(mac, old, same) {
  const o = state.devices.get(old), ls = lists();
  const ip = o?.ip && ![...state.devices.values()].some((x) => x.mac !== old && x.ip === o.ip && x.mac !== mac) ? o.ip : null;
  const wasPaused = state.status?.router?.blocked?.includes(old);
  const d = await api(`/api/devices/${mac}/same`, 'POST', { old, same });
  state.devices.set(mac, d);
  if (same) {
    state.devices.delete(old);
    for (const key of ['routers', 'protect']) {  // these choices are kept by IP address
      if (ip && d.ip && ip !== d.ip && ls[key][ip] !== undefined) await editList(key, (m) => { m[d.ip] = m[ip]; delete m[ip]; });
    }
    for (const k of ['hist', 'wifiHist', 'devMods']) delete state[k]?.[mac];
    if (state.openDev === mac) openDevice(mac);
    if (wasPaused) alert('Internet was paused for the old address. Pause it again here if it should stay paused.');
  }
  renderDevices();
}
const ROUTER_TEXT = ['Router or access point', 'Watched all the time, with an alert if it stops answering. Its name is also used for its logs.'];
const PROTECT_TEXT = ['Never pause the internet', 'For things that must always be online, such as an alarm or a home server.'];
function sheetParts(d) {
  const st = state.status || {}, ls = lists(), mac = d.mac, label = deviceLabel(d);
  const on = Date.now() / 1000 - d.last_seen < ONLINE_S;
  const h = state.hist?.[mac], pr = st.ports, t = st.router?.traffic?.[mac], ports = pr?.open?.[mac];
  const paused = st.router?.blocked?.includes(mac), why = st.protected?.[mac];
  const isGw = !!d.ip && !!st.targets?.some((x) => x.kind === 'gateway' && x.host === d.ip);
  const calls = d.suggest || d.hostname;
  const actBtn = (act, ic, text) => `<button type="button" class="ghost act" data-act="${act}">${icon(ic)}<span>${text}</span></button>`;
  const parts = [];

  parts.push(['head', `<div class="sheet-head"><div>
      ${state.renaming === mac ? `<form data-rename class="rename"><input id="dev-name" value="${esc(d.name || '')}" placeholder="${esc(calls || d.vendor || 'Name')}" aria-label="Name" maxlength="80">
        <button type="submit" class="primary">Save</button><button type="button" class="ghost" data-act="rename-cancel">Cancel</button></form>`
      : `<h2 id="sheet-name"><span class="online-dot ${on ? 'on' : ''}"></span><span class="${d.name ? '' : 'placeholder'}">${esc(label)}</span></h2>`}
      <div class="muted small">${on ? '<span>Online now</span>' : `<span>Last seen ${fmtAgo(d.last_seen)} ago</span>`} · <span class="mono">${esc(d.ip || '–')}</span>${d.vendor && d.vendor !== label ? ` · ${esc(d.vendor)}` : ''}</div></div>
    <button type="button" class="ghost sheet-x" data-act="close" aria-label="Close">✕</button></div>`]);

  const note = (warn, text, act, btn, primary) => `<div class="banner note${warn ? ' warn' : ''}"><div>${text}</div><button type="button" class="${primary ? 'primary' : 'ghost'}" data-act="${act}">${btn}</button></div>`;
  parts.push(['note', [
    maybeHtml(d),
    d.trusted || maybeHtml(d) ? '' : note(true, '<b>This device is not approved.</b> <span>Do you recognise it? If not, investigate it.</span>', 'trust', 'Approve', true),
    !d.name && calls && state.renaming !== mac ? note(false, `<span>It calls itself</span> <b>${esc(calls)}</b>`, 'name-ok', 'Use as name') : '',
    paused ? note(true, '<b>Internet is paused for this device.</b>', 'unblock', 'Turn on again', true) : '',
  ].join('')]);

  const can = st.router?.can_block, own = ls.protect[d.ip] !== undefined;
  parts.push(['acts', `<div class="sheet-acts">${deviceActions(d).filter((a) => a.main).map((a) => actBtn(a.act, a.icon, a.act === 'wake' && woken(mac) ? 'Wake signal sent ✓' : a.label)).join('')}</div>
    ${why && own && can && !paused ? '<div class="muted small">You have chosen never to pause the internet here, see Choices below.</div>' : why && !own && can && !paused ? `<div class="muted small">The internet can't be paused here. <span>This is ${esc(why)}.</span></div>`
      : !can && !paused ? '<div class="muted small">To pause the internet for a device, NetMaster needs a module for your router. <button type="button" class="link small" data-go="modules:router">Install a router module</button></div>' : ''}`]);
  parts.push(['inv', invHtml(state.inv?.[mac])]);

  const pts = h?.points || [], total = pts.reduce((a, p) => a + p.down + p.up, 0);
  parts.push(['use', `<h3 class="sub-h">Internet use</h3>${!h ? '<div class="muted small">Loading…</div>'
    : !pts.length && !st.router?.enabled ? '<div class="muted small">How much each device uses the internet comes from the router. <button type="button" class="link small" data-go="modules:router">Install a router module</button></div>'
    : `${spark([{ name: 'Download', cls: 's-down', pts: pts.map((p) => [p.ts, p.down / h.bucket_s]) }, { name: 'Upload', cls: 's-up', pts: pts.map((p) => [p.ts, p.up / h.bucket_s]) }],
      fmtRateBits, `this device's average speed per ${Math.round(h.bucket_s / 60)} min, last 24 h`)}<div class="small"><span>Last 24 h:</span> <b>${fmtBytes(total)}</b></div>`}
    ${st.router?.enabled || state.wifiHist?.[mac]?.points?.length ? wifiHtml(state.wifiHist?.[mac]) : ''}`]);
  parts.push(['dns', dnsHtml(state.dnsHist?.[mac])]);
  parts.push(['checks', checksHtml(d, ports)]);

  parts.push(['choices', `<h3 class="sub-h">Choices</h3><div class="choices">
    ${switchRow('data-act="watch"', d.watch, 'Tell me when it comes and goes', 'A notification when it comes online or goes offline.')}
    ${d.always && !d.watch && !isGw && ls.routers[d.ip] === undefined ? switchRow('data-act="always"', d.always === 'on', 'Tell me if it disappears', 'NetMaster has learned that it is always online.') : ''}
    ${isGw ? switchRow('', true, ROUTER_TEXT[0], 'This is your main router. It is always watched.', true)
      : switchRow('data-act="router"', ls.routers[d.ip] !== undefined, ...ROUTER_TEXT, !d.ip)}
    ${why && !own ? switchRow('', true, PROTECT_TEXT[0], 'Always on here, so the network keeps working.', true)
      : switchRow('data-act="protect"', own, ...PROTECT_TEXT, !d.ip)}
    ${smartHome() ? switchRow('data-act="share"', d.share, `Show in ${esc(smartHome())}`, 'Presence, addresses, top sites and an Internet switch.') : ''}</div>`]);

  const portHtml = ports == null ? '<span>not scanned yet</span>' : ports.length
    ? ports.map((p) => `<span class="badge${UNSAFE.includes(p) ? ' bad' : ''}">${p} ${esc(pr.names[p] || '')}</span>`).join(' ') : '<span>none</span>';
  const ap = apOf(d);
  const facts = [['IP address', `<span class="mono">${esc(d.ip || '–')}</span>`], ['MAC address', `<span class="mono">${esc(mac)}</span>${d.randomized ? ' <span class="muted">random MAC</span>' : ''}`],
    ['Vendor', esc(d.vendor || '–')], ['Calls itself', esc(calls || '')],
    ['Access point', ap && !ap.cable ? `${esc(ap.name)}${ap.ip && ap.ip !== d.ip && devByIp(ap.ip) ? ` <button type="button" class="link small" data-go="ip:${esc(ap.ip)}">Show</button>` : ''}` : ''],
    ['Connection', ap ? [ap.cable ? ap.name : ap.band, t?.ssid, ap.signal].filter(Boolean).join(' · ').split(' · ').map((x) => `<span>${esc(x)}</span>`).join(' · ') : ''],
    ['Open ports', portHtml], ['First seen', d.first_seen ? fmtTime(d.first_seen) : '–']].filter(([, v]) => v);
  parts.push(['facts', `<h3 class="sub-h">Details</h3><dl class="facts">${facts.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join('')}</dl>${devModsHtml(state.devMods?.[mac]?.data)}`]);
  parts.push(['end', `<div class="sheet-end">${d.trusted ? '<button type="button" class="link small" data-act="untrust">Remove the approval</button>' : ''}
    ${!d.maybe && earlier(d).length ? '<button type="button" class="link small" data-act="same-pick">This is a device I already have</button>' : ''}
    <button type="button" class="link small danger-text" data-act="forget">Forget this device</button></div>`]);
  return parts;
}
function renderSheet(force = false) {
  if (!state.openDev) return;
  const d = state.devices.get(state.openDev);
  if (!d) { closeDevice(); return; }
  renderParts($('#sheet-body'), sheetParts(d), force);
}
$('#sheet-body').addEventListener('submit', (e) => {
  if (!e.target.matches('[data-rename]')) return;
  e.preventDefault();
  setName(state.openDev, $('#dev-name').value.trim());
});
async function setName(mac, name) {
  const d = state.devices.get(mac);
  try {
    state.devices.set(mac, await api(`/api/devices/${mac}`, 'PATCH', { name }));
    for (const key of ['routers', 'protect']) {  // the name is used in its alerts and logs too
      const old = d.ip ? lists()[key][d.ip] : undefined;
      if (name && old !== undefined && old !== name) await editList(key, (m) => { m[d.ip] = name; });
    }
    state.renaming = state.editing = null;
  } catch (err) { alert(err.message); }
  renderSheet(true);
  renderDevices();
}

// ---------- swipe between tabs (mobile) ----------
{
  let x0 = null, y0 = 0;
  const main = document.querySelector('main');
  main.addEventListener('touchstart', (e) => {
    const el = e.target;
    // Let tables, charts and fields scroll sideways on their own.
    if (e.touches.length !== 1 || el.closest('input, textarea, select, .chart, .seg, .sp-plot, #map') || !$('.tabs button[aria-selected="true"]') ||
        [...$$('.table-wrap')].some((w) => w.contains(el) && w.scrollWidth > w.clientWidth)) { x0 = null; return; }
    x0 = e.touches[0].clientX; y0 = e.touches[0].clientY;
  }, { passive: true });
  main.addEventListener('touchend', (e) => {
    if (x0 == null) return;
    const dx = e.changedTouches[0].clientX - x0, dy = e.changedTouches[0].clientY - y0;
    x0 = null;
    if (Math.abs(dx) < 60 || Math.abs(dx) < Math.abs(dy) * 1.5) return;
    const o = $$('.tabs button').filter((b) => !b.hidden).map((b) => b.dataset.tab);
    const cur = $('.tabs button[aria-selected="true"]')?.dataset.tab;
    const next = o[o.indexOf(cur) + (dx < 0 ? 1 : -1)];
    if (next) {
      showTab(next);
      $(`.tabs button[data-tab="${next}"]`)?.scrollIntoView({ inline: 'center', block: 'nearest' });
      window.scrollTo({ top: 0 });
    }
  }, { passive: true });
}

// ---------- diagram ----------
async function loadChart() {
  try {
    state.chartData = await api(`/api/samples?minutes=${state.range}`);
    renderChart();
  } catch (e) { console.warn(e); }
}

function seriesMeta() {
  const s = state.status;
  const all = s ? [...s.targets, ...s.dns.targets] : [];
  return all.map((t, i) => ({ key: t.key, name: t.name, color: cssVar(SERIES_COLORS[i % SERIES_COLORS.length]) }));
}

function renderChart() {
  const el = $('#chart');
  const data = state.chartData;
  const meta = seriesMeta();
  const W = el.clientWidth || 600, H = el.clientHeight || 240;
  const pad = { l: 44, r: 10, t: 10, b: 22 };
  const now = Date.now() / 1000, x0 = now - state.range * 60;
  const x = (ts) => pad.l + ((ts - x0) / (now - x0)) * (W - pad.l - pad.r);

  const visible = meta.filter((m) => !state.hidden.has(m.key) && data?.series[m.key]?.length);
  const vals = visible.flatMap((m) => data.series[m.key].map((p) => p[1]).filter((v) => v != null)).sort((a, b) => a - b);
  let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Response times over time">`;

  if (!vals.length) {
    svg += `<text class="empty" x="${W / 2}" y="${H / 2}" text-anchor="middle">No measurements yet</text></svg>`;
    el.innerHTML = svg;
    renderLegend(meta);
    return;
  }
  // The scale follows the highest value so peaks are never cut off.
  const yMax = niceMax(Math.max(vals[vals.length - 1] * 1.05, 5));
  const y = (v) => pad.t + (1 - Math.min(v, yMax) / yMax) * (H - pad.t - pad.b);

  for (let i = 0; i <= 4; i++) {
    const v = (yMax / 4) * i, yy = y(v);
    svg += `<line class="gridline" x1="${pad.l}" x2="${W - pad.r}" y1="${yy}" y2="${yy}"/>`;
    svg += `<text class="axis" x="${pad.l - 6}" y="${yy + 4}" text-anchor="end">${Math.round(v)} ms</text>`;
  }
  const ticks = 5;
  for (let i = 0; i <= ticks; i++) {
    const ts = x0 + ((now - x0) / ticks) * i;
    const d = new Date(ts * 1000);
    const lbl = state.range > 1440 ? d.toLocaleDateString(LOCALE, { weekday: 'short', day: 'numeric' }) : d.toLocaleTimeString(LOCALE, { hour: '2-digit', minute: '2-digit' });
    svg += `<text class="axis" x="${x(ts)}" y="${H - 6}" text-anchor="${i === 0 ? 'start' : i === ticks ? 'end' : 'middle'}">${lbl}</text>`;
  }

  const gapLimit = data.bucket_s * 3;
  for (const m of visible) {
    const pts = data.series[m.key];
    let d = '', prev = null;
    const lossMarks = [];
    for (const [ts, v, loss] of pts) {
      if (loss > 0) lossMarks.push([ts, loss]);
      if (v == null) { prev = null; continue; }
      d += `${prev == null || ts - prev > gapLimit ? 'M' : 'L'}${x(ts).toFixed(1)},${y(v).toFixed(1)}`;
      prev = ts;
    }
    svg += `<path d="${d}" fill="none" stroke="${m.color}" stroke-width="1.6" stroke-linejoin="round"/>`;
    // Number at the series' highest peak.
    const peak = pts.reduce((a, p) => (p[1] != null && (!a || p[1] > a[1]) ? p : a), null);
    if (peak) {
      const px = x(peak[0]), py = y(peak[1]);
      const anchor = px > W - 60 ? 'end' : px < pad.l + 30 ? 'start' : 'middle';
      svg += `<circle cx="${px}" cy="${py}" r="3" fill="${m.color}"/>`;
      svg += `<text class="peak" x="${px}" y="${Math.max(pad.t + 9, py - 6)}" text-anchor="${anchor}" fill="${m.color}">${Math.round(peak[1])} ms</text>`;
    }
    for (const [ts, loss] of lossMarks) {
      svg += `<rect x="${x(ts) - 1}" y="${pad.t}" width="2" height="${(H - pad.t - pad.b) * Math.min(1, 0.15 + loss)}" fill="${cssVar('--bad')}" opacity="${0.25 + 0.6 * loss}"><title>${m.name}: ${Math.round(loss * 100)} % loss ${fmtTime(ts)}</title></rect>`;
    }
  }
  svg += '</svg>';
  el.innerHTML = svg;
  renderLegend(meta);
}

function niceMax(v) {
  const p = 10 ** Math.floor(Math.log10(v));
  // Tight steps so the highest peak lands near the top (54 ms -> 60, not 100).
  for (const m of [1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

function renderLegend(meta) {
  $('#legend').innerHTML = meta.map((m) => `
    <button data-key="${esc(m.key)}" aria-pressed="${!state.hidden.has(m.key)}"><i style="background:${m.color}"></i>${esc(m.name)}</button>`).join('');
  $$('#legend button').forEach((b) => b.addEventListener('click', () => {
    const k = b.dataset.key;
    state.hidden.has(k) ? state.hidden.delete(k) : state.hidden.add(k);
    renderChart();
  }));
}

$$('#range button').forEach((b) => b.addEventListener('click', () => {
  $$('#range button').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
  state.range = Number(b.dataset.min);
  loadChart();
}));
window.addEventListener('resize', () => renderChart());
{ let was = '';  // its card can change size
  new ResizeObserver(() => { const el = $('#chart'), now = `${el.clientWidth}x${el.clientHeight}`; if (el.clientWidth && now !== was) { was = now; renderChart(); } }).observe($('#chart')); }

// ---------- events ----------
const NEW_PROG = 'New program on the server is using the internet: ';
const progIp = (detail) => (detail || '').match(/Talking to (\d+\.\d+\.\d+\.\d+)/)?.[1] || '';
// Where a click on an event leads: the device, the watched thing, the speed graph or the security page.
function evGo(e) {
  const src = e.source || '', mac = evDevice(e);
  if (e.title.startsWith('Router setting changed')) return ['security', 'Security →'];
  if (state.devices.has(mac)) return [`dev:${mac}`, 'Device →'];
  const svc = Object.entries(lists().services).find(([, url]) => url === src);
  if (svc) return [`watch:svc:${svc[0]}`, 'Monitoring →'];
  if (/^(cert|domain):/.test(src) || e.title.startsWith('StatusGator: ')) return ['watch:', 'Monitoring →'];
  if (/^(NetMaster \S+ is available|Module updates are available)$/.test(e.title)) return ['update', 'Update →'];
  if (e.ntype === 'internet_slow') return ['ov:speed', 'Speed →'];
  const mod = (state.status?.modules || []).find((m) => src === m.id || src.startsWith(`${m.id}:`));
  if (mod) return [`modules:=${mod.id}`, 'Module →'];
  return e.category === 'security' ? ['security', 'Security →'] : null;
}
function eventHtml(e) {
  const prog = e.title.startsWith(NEW_PROG) ? e.title.slice(NEW_PROG.length) : null;
  const ip = prog ? progIp(e.detail) : '';
  const to = prog ? null : evGo(e);
  return `<li class="${e.severity}${prog || to ? ' clickable' : ''}"${prog ? ` data-proc="${esc(prog)}" data-ip="${esc(ip)}" title="Show on map"` : to ? ` data-go="${esc(to[0])}"` : ''}>
    <span class="dot"></span>
    <span class="title"><span>${esc(e.title)}</span><span class="tag">${CAT_LABEL[e.category] || esc(e.category)}</span>${prog ? '<span class="tag to">Map →</span>' : to ? `<span class="tag to">${to[1]}</span>` : ''}</span>
    <span class="meta">${fmtTime(e.ts)}${e.severity !== 'info' ? muteMark(e) : ''}</span>
    ${e.detail ? `<span class="detail">${esc(e.detail).split('\n').map((l) => `<span>${l}</span>`).join('\n')}</span>` : ''}
  </li>`;
}
// The list shows EV_STEP events; "Show more" adds more and fetches older ones from the server when needed.
const EV_STEP = 20;
state.evShown = EV_STEP;
function renderEvents() {
  const all = state.events.filter((e) => !state.evFilter || e.category === state.evFilter);
  const list = all.slice(0, state.evShown);
  $('#events').innerHTML = list.map(eventHtml).join('') || '<li><span class="none">No events</span></li>';
  const more = all.length > list.length || !state.evEnd;
  const box = $('#ev-more');
  box.hidden = !list.length || !more && state.evShown <= EV_STEP;
  box.innerHTML = `<span class="muted">Showing ${list.length}</span>
    ${more ? `<button type="button" class="link" data-ev-more="${EV_STEP}">Show ${EV_STEP} more</button>
      <button type="button" class="link" data-ev-more="100">Show 100 more</button>` : ''}
    ${state.evShown > EV_STEP ? `<button type="button" class="link" data-ev-more="0">Show fewer</button>` : ''}`;
  const recent = state.events.filter((e) => e.severity !== 'info' || e.category !== 'system').slice(0, 8);
  $('#recent-events').innerHTML = recent.map(eventHtml).join('') || '<li><span class="none">Nothing to report</span></li>';
}
$$('#ev-filter button').forEach((b) => b.addEventListener('click', () => {
  $$('#ev-filter button').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
  state.evFilter = b.dataset.cat;
  state.evShown = EV_STEP;
  renderEvents();
}));
$('#ev-more').addEventListener('click', async (e) => {
  const b = e.target.closest('[data-ev-more]');
  if (!b) return;
  const n = Number(b.dataset.evMore);
  if (!n) { state.evShown = EV_STEP; renderEvents(); return; }
  state.evShown += n;
  b.disabled = true;
  // fetch older events until there are enough of the chosen category, or there are no more
  const have = () => state.events.filter((x) => !state.evFilter || x.category === state.evFilter).length;
  try {
    while (!state.evEnd && have() < state.evShown) {
      const last = state.events.at(-1);
      const older = await api(`/api/events?limit=200${last ? `&before_id=${last.id}` : ''}`);
      state.events.push(...older);
      if (older.length < 200) state.evEnd = true;
    }
  } catch (err) { console.warn(err); }
  renderEvents();
});

// ---------- routerloggar ----------
async function loadLogs() {
  try {
    state.logs = await api('/api/syslog?limit=500');
    state.logsLoaded = true;
    renderLogs();
  } catch (e) { console.warn(e); }
}
// Tidy router log lines: "date time LEVEL TYPE: text" -> "Type: text". Full line on hover.
const LOG_TYPES = {
  NAT: 'Port forwarding', UPNP: 'UPnP', QOS: 'QoS', FIREWALL: 'Firewall', BASIC_SECURITY: 'Basic security',
  ACCESS_CONTROL: 'Access control', PARENTAL_CONTROL: 'Parental control', TRAFFIC_STATS: 'Traffic stats',
  REMOTE_MANAGEMENT: 'Remote management', LOCAL_MANAGEMENT: 'Local management', TIME_SETTINGS: 'Time',
  FACTORY_RESET: 'Factory reset', LED_CONTROLLER: 'LEDs', MODEM: 'Modem', DHCPS: 'DHCP server',
  DHCPC: 'DHCP client', WAN: 'WAN', WIRELESS: 'Wi-Fi', WIFI: 'Wi-Fi', SYSTEM: 'System', IMB: 'IP/MAC binding',
  DDNS: 'Dynamic DNS', VPN: 'VPN', OPENVPN: 'OpenVPN', PPTP: 'PPTP', HOMECARE: 'HomeShield', SECURITY: 'Security',
};
const LOG_PHRASES = [
  [/Virtual server created succeeded\[ex-port:(\S+) ip:(\S+) in-port:(\S+) protocol:(\S+)\]/i,
    'Port $1 opened to the internet → $2:$3 ($4)'],
  [/backup: switch network to (\S+?)\.?$/i, 'Internet connection switched to $1'],
  [/Start to run NIGHT/i, 'LED night mode'],
];
function translateLog(msg) {
  const m = msg.match(/^(?:\S+ \S+ )?(?:[A-Z]+ )?([A-Z_]+): (.*)$/);  // "date time LEVEL TYPE: text"
  if (!m) return null;
  let text = m[2];
  for (const [re, out] of LOG_PHRASES) if (re.test(text)) { text = text.replace(re, out); break; }
  const type = LOG_TYPES[m[1]] || m[1];
  return `${type}: ${text}`;
}
const logName = (l) => {
  const st = state.status || {};
  return st.syslog?.sources.find((s) => s.host === l.host)?.name
    || (st.router?.host === l.host && (st.router.model || 'Main router'))
    || st.modules?.flatMap((m) => m.devices || []).find((d) => d.host === l.host)?.name
    || st.modules?.find((m) => m.host === l.host)?.label || l.host;
};
const LOG_COLS = [
  { id: 'who', label: 'Router', cell: (l) => `<span class="h">${esc(logName(l))}</span>`, v: logName },
  { id: 'what', label: 'What happened', cell: (l) => `<span class="m sev${l.severity}" title="${esc(l.message)}">${esc(translateLog(l.message) || l.message)}</span>`, v: (l) => translateLog(l.message) || l.message },
  { id: 'level', label: 'Level', off: true, cell: (l) => LOG_LEVEL[l.severity] || '', v: (l) => l.severity },
  { id: 'raw', label: 'Original text', off: true, cell: (l) => `<span class="m mono">${esc(l.message)}</span>`, v: (l) => l.message },
];
const LOG_LEVEL = ['Critical', 'Critical', 'Critical', 'Error', 'Warning', 'Notice', 'Info', 'Debug'];
listDefine('logs', LOG_COLS, () => renderLogs());
function renderLogs() {
  const q = $('#log-search').value.trim().toLowerCase();
  const list = q ? state.logs.filter((l) => l.message.toLowerCase().includes(q) || l.host.includes(q) || logName(l).toLowerCase().includes(q)) : state.logs;
  redrawBox($('#logs'), listHtml('logs', { columns: LOG_COLS, rows: list, name: 'Time', label: (l) => `<span class="t">${fmtTime(l.ts)}</span>`, cell: (l, c) => c.cell(l),
    val: (l, c) => (c ? LOG_COLS.find((x) => x.id === c).v(l) : l.ts), empty: 'Nothing in the log yet.' }));
}
// Where the logs come from: modules read them from the routers; syslog is an optional extra.
function logSources() {
  const st = state.status || {}, sl = st.syslog, out = [];
  const src = (name, ok, text) => out.push({ name, ok, text });
  (st.modules || []).filter((m) => m.enabled && m.provides.includes('logs')).flatMap((m) => m.devices || [m]).forEach((m) => src(m.label || m.name,
    !m.last_error && !!m.last_ok, m.last_error ? esc(m.last_error) : m.last_ok ? `read directly · ${fmtAgo(m.last_ok)} ago` : 'connecting…'));
  (sl?.sources || []).forEach((s) => src(s.name || s.host, true, 'sends syslog'));
  return out;
}
function renderLogHelp() {
  const srcs = logSources(), sl = state.status?.syslog;
  if (!state.status) return;
  $('#log-help').innerHTML = srcs.length
    ? `<div class="log-srcs">${srcs.map((s) => `<span class="${s.ok ? 'ok-text' : 'warn-text'}">${s.ok ? '✓' : '!'} <b>${esc(s.name)}</b> <span class="muted">${s.text}</span></span>`).join('')}</div>`
    : `<span>No router sends its log here yet.</span> <button type="button" class="link" data-go="modules:logs">Install a router module</button> <span>Or set the router to send its system log to this computer, port</span> <code>${sl?.port}</code> (UDP).`;
}
$('#log-search').addEventListener('input', renderLogs);

// ---------- devices ----------
const ONLINE_S = 600;
const isOnline = (d) => Date.now() / 1000 - d.last_seen < ONLINE_S;
async function loadDnsTop() {
  try { state.dnsTop = await api('/api/dns-top?hours=24'); renderDevices(); } catch { /* no DNS filter module */ }
}
setInterval(() => { if (!$('#tab-devices').hidden) loadDnsTop(); }, 300000);
async function loadDevices() {
  try {
    const list = await api('/api/devices');
    const first = !state.devices?.size;
    state.devices = new Map(list.map((d) => [d.mac, d]));
    renderDevices();
    if (first) renderEvents();  // device names in the 🔕 texts
    loadDnsTop();
  } catch (e) { console.warn(e); }
}
function fmtBytes(n) {
  if (n == null) return '–';
  const u = ['B', 'kB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (n >= 1000 && i < u.length - 1) { n /= 1000; i++; }
  return `${n < 10 && i ? n.toFixed(1) : Math.round(n)} ${u[i]}`;
}
function trafficHtml(t) {
  if (!t) return '<span class="host">–</span>';
  // Rounded in the list; exact values and a graph appear when you click the device.
  const r = (bps) => { const b = (bps || 0) * 8; if (!b) return "0"; return b >= 1e6 ? `${b >= 1e7 ? Math.round(b / 1e6) : (b / 1e6).toFixed(1)} Mbit/s` : `${Math.max(1, Math.round(b / 1e3))} kbit/s`; };
  const speed = (t.down || 0) + (t.up || 0) >= 125 ? `↓${r(t.down)} · ↑${r(t.up)}` : '<span class="muted">idle</span>';
  const tot = t.usage == null ? '–' : fmtBytes(t.usage).replace(/(\d+)\.\d+/, '$1');
  return `${speed}<span class="host">${tot} total</span>`;
}
function deviceLabel(d) { return d.name || d.hostname || d.vendor || (d.randomized ? 'Unknown (random MAC)' : 'Unknown device'); }
// Icon buttons. The text shows as a tooltip and is read out by screen readers.
const ICONS = {
  investigate: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
  pause: '<circle cx="12" cy="12" r="9"/><path d="M10 9v6M14 9v6"/>',
  paused: '<circle cx="12" cy="12" r="9"/><path d="m10 8.5 5 3.5-5 3.5z"/>',
  rename: '<path d="M4 20h4L19 9l-4-4L4 16z"/><path d="m13 7 4 4"/>',
  wake: '<path d="M12 3v9"/><path d="M6.5 7a8 8 0 1 0 11 0"/>',
  bell: '<path d="M6 16V11a6 6 0 0 1 12 0v5l1.5 2h-15z"/><path d="M10 21h4"/>',
  approve: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
  pulse: '<path d="M3 12h4l3-7 4 14 3-7h4"/>',
  sites: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/>',
  router: '<rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 16.5h.01M11 16.5h.01M17 13V5"/>',
  shield: '<path d="M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6z"/>',
  home: '<path d="m4 11 8-7 8 7"/><path d="M6 10v10h12V10"/>',
  same: '<path d="M9 12h6"/><path d="M10 7H8a5 5 0 0 0 0 10h2M14 7h2a5 5 0 0 1 0 10h-2"/>',
  forget: '<path d="M5 7h14M10 7V4h4v3M7 7l1 13h8l1-13"/>',
  more: '<circle cx="5" cy="12" r="1.2"/><circle cx="12" cy="12" r="1.2"/><circle cx="19" cy="12" r="1.2"/>',
};
const icon = (n) => `<svg viewBox="0 0 24 24" aria-hidden="true">${ICONS[n]}</svg>`;
const WAKE_TIP = 'Wake-on-LAN: turns on a sleeping computer, if it has Wake-on-LAN enabled';
// ---------- What can be done with a device ----------
// One list, used by the row, its menu (⋯) and the device's details, so that everything is found on the device itself.
// An entry: {act, icon, label, tip, group, row: also a button in the row, main: also a big button in the details,
// on: a choice that is on or off, why: cannot be used now, and the reason}. Modules add theirs with device_actions().
function deviceActions(d) {
  const st = state.status || {}, ls = lists(), paused = !!st.router?.blocked?.includes(d.mac), why = st.protected?.[d.mac];
  const own = ls.protect[d.ip] !== undefined, online = isOnline(d), gw = !!d.ip && !!st.targets?.some((x) => x.kind === 'gateway' && x.host === d.ip);
  return [
    !d.trusted && { act: 'trust', icon: 'approve', label: 'Approve', tip: 'Mark as a known device you recognise' },
    { act: 'rename', icon: 'rename', label: 'Rename', row: true, main: true },
    { act: 'investigate', icon: 'investigate', label: 'Investigate', tip: 'Finds out what kind of device it is', row: true, main: true },
    paused ? { act: 'unblock', icon: 'paused', label: 'Turn the internet on again', tip: 'Internet is paused for this device. Click to turn it back on.', row: true }
      : { act: 'block', icon: 'pause', label: 'Pause internet', row: !why && !!st.router?.can_block, main: !why && !!st.router?.can_block,
        why: !st.router?.can_block ? 'Needs a module for your router' : why ? (own ? 'You have chosen never to pause it' : 'It must always be online') : '' },
    { act: 'wake', icon: 'wake', label: 'Wake up', tip: WAKE_TIP, row: !online, main: true },
    { act: 'sites', icon: 'sites', label: 'See and block sites' },
    { act: 'checks', icon: 'pulse', label: 'Check that it answers' },
    { act: 'watch', icon: 'bell', label: 'Tell me when it comes and goes', on: !!d.watch, row: true, group: 'Choices' },
    !gw && d.ip && { act: 'router', icon: 'router', label: 'Router or access point', on: ls.routers[d.ip] !== undefined, group: 'Choices' },
    (own || !why) && d.ip && { act: 'protect', icon: 'shield', label: 'Never pause the internet', on: own, group: 'Choices' },
    smartHome() && { act: 'share', icon: 'home', label: `Show in ${smartHome()}`, on: !!d.share, group: 'Choices' },
    !d.maybe && earlier(d).length && { act: 'same-pick', icon: 'same', label: 'This is a device I already have', group: 'end' },
    d.trusted && { act: 'untrust', icon: 'approve', label: 'Remove the approval', group: 'end' },
    { act: 'forget', icon: 'forget', label: 'Forget this device', danger: true, group: 'end' },
  ].filter(Boolean);
}
const woken = (mac) => Date.now() - (state.woken[mac] || 0) < 60000;
function deviceRowActions(d) {
  const all = deviceActions(d), btn = (a) => a.act === 'wake' && woken(d.mac) ? '<span class="ok-text small">Wake signal sent ✓</span>'
    : `<button type="button" class="ib ib-${a.icon}${a.on ? ' is-on' : ''}" data-act="${a.act}"${a.on === undefined ? '' : ` aria-pressed="${a.on}"`} title="${esc(a.tip || a.label)}" aria-label="${esc(a.label)}">${icon(a.icon)}</button>`;
  return `<div class="row-actions">${d.trusted ? '' : '<button type="button" class="approve" data-act="trust" title="Mark as a known device you recognise">Approve</button>'}<span class="row-ib">${
    all.filter((a) => a.row).map(btn).join('')}</span><button type="button" class="ib ib-more" data-act="menu" aria-haspopup="menu" aria-expanded="${state.devMenu === d.mac}" title="Everything you can do with this device" aria-label="Everything you can do with this device">${icon('more')}</button></div>`;
}
function deviceMenuHtml(d) {
  const item = (a) => `<button type="button" role="${a.on === undefined ? 'menuitem' : 'menuitemcheckbox'}"${a.on === undefined ? '' : ` aria-checked="${a.on}"`} class="${a.danger ? 'danger-text' : ''}" data-act="${a.act}"${a.why ? ' disabled' : ''} title="${esc(a.tip || '')}">${icon(a.icon)}<span class="t"><span>${esc(a.label)}</span>${a.why ? `<span class="host">${esc(a.why)}</span>` : ''}</span>${a.on === undefined ? '' : `<span class="tick" aria-hidden="true">${a.on ? '✓' : ''}</span>`}</button>`;
  const all = deviceActions(d), of = (g) => all.filter((a) => a.group === g).map(item).join('');
  const mods = (state.devMods?.[d.mac]?.data || []).filter((m) => m.actions?.length);
  return `<div class="dm-head"><b translate="no">${esc(deviceLabel(d))}</b><button type="button" class="link small" data-act="open">Show details</button></div>${of()}
    ${mods.map((m) => `<div class="dm-group">${esc(m.name)}</div><div class="dev-mods dm-mod">${mpActs(m.module, m.actions)}</div>`).join('')}
    <div class="dm-group">Choices</div>${of('Choices')}<hr>${of('end')}`;
}
function renderDeviceMenu() {
  const box = $('#dev-menu'), d = state.devMenu && state.devices.get(state.devMenu);
  if (!d) { closeDeviceMenu(); return; }
  const html = deviceMenuHtml(d);
  if (box.nmHtml === html || box.querySelector('select:focus')) return;
  const at = [...box.querySelectorAll('button')].indexOf(document.activeElement);
  box.innerHTML = html; box.nmHtml = html;
  if (at >= 0) box.querySelectorAll('button')[at]?.focus({ preventScroll: true });
}
function openDeviceMenu(mac, from) {
  if (state.devMenu === mac) { closeDeviceMenu(); return; }
  state.devMenu = mac;
  const box = $('#dev-menu'), r = from.getBoundingClientRect();
  box.hidden = false;
  box.nmHtml = null;
  renderDeviceMenu();
  loadDevMods(mac, true);  // the modules' own actions come a moment later
  // Beside its button, on the side with the most room. A phone shows it along the bottom instead (style.css).
  const up = r.bottom > innerHeight * 0.55;
  Object.assign(box.style, { right: `${Math.max(8, document.documentElement.clientWidth - r.right)}px`, top: up ? 'auto' : `${r.bottom + 4}px`, bottom: up ? `${innerHeight - r.top + 4}px` : 'auto',
    maxHeight: `${(up ? r.top : innerHeight - r.bottom) - 16}px` });
  box.querySelector('[role^=menuitem]:not(:disabled)')?.focus({ preventScroll: true });
  renderDevices();
}
function closeDeviceMenu(focus = false) {
  const mac = state.devMenu;
  if (!mac) return;
  state.devMenu = null;
  $('#dev-menu').hidden = true;
  renderDevices();
  if (focus) $(`#devices tr[data-mac="${mac}"] [data-act=menu]`)?.focus({ preventScroll: true });
}
$('#dev-menu').addEventListener('click', (e) => {
  const btn = e.target.closest('[data-act]'), mac = state.devMenu;
  if (!btn || !mac) return;
  if (btn.getAttribute('role') !== 'menuitemcheckbox') closeDeviceMenu();  // a choice stays open, so the tick is seen
  devAction(btn, mac);
});
document.addEventListener('pointerdown', (e) => { if (state.devMenu && !e.target.closest('#dev-menu, [data-act=menu], dialog')) closeDeviceMenu(); });
addEventListener('scroll', (e) => { if (state.devMenu && !$('#dev-menu').contains(e.target) && innerWidth > 640) closeDeviceMenu(); }, { passive: true, capture: true });
addEventListener('resize', () => closeDeviceMenu());
document.addEventListener('keydown', (e) => {
  if (!state.devMenu || document.querySelector('dialog[open]')) return;
  if (e.key === 'Escape') { e.stopImmediatePropagation(); closeDeviceMenu(true); return; }
  if (e.key === 'Tab') { closeDeviceMenu(true); return; }
  const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
  if (!step || e.target.matches('select')) return;
  e.preventDefault();
  const all = [...$('#dev-menu').querySelectorAll('button:not(:disabled)')], i = all.indexOf(document.activeElement);
  all[(i + step + all.length) % all.length]?.focus();
});

// If all devices share the first three parts (e.g. 192.168.0.), only the last part is shown. Otherwise the whole address.
const shortIp = (ip) => {
  if (!ip) return '–';
  const pre = ip.slice(0, ip.lastIndexOf('.') + 1);
  for (const d of state.devices?.values() || []) if (d.ip && !d.ip.startsWith(pre)) return ip;
  return ip.slice(pre.length - 1);
};

function devNameHtml(d, c) {
  const st = state.status;
  return `<span class="online-dot ${c.on ? 'on' : ''}" title="${c.on ? 'Online now' : 'Offline'}"></span><span class="nm${d.name ? '' : ' placeholder'} ${c.on ? 'is-on' : 'is-off'}">${esc(c.label)}</span>${st?.router?.blocked?.includes(d.mac) ? ' <span class="badge bad">Internet paused</span>' : ''}${
    d.watch ? ' <span class="badge" title="You get a notification when it comes online or goes offline">🔔</span>' : ''}${checkBadges(d.mac)}${
    d.share && smartHome() ? ` <span class="badge" title="Shown in ${esc(smartHome())}">🏠</span>` : ''}${
    c.risky.length ? ` <span class="badge bad" title="Risky open ports">${c.risky.map((p) => esc(c.pr.names[p])).join(', ')}</span>` : ''}${c.sub ? `<span class="host">${mpParts(c.sub)}</span>` : ''}${
    d.maybe && state.devices.get(d.maybe.mac) ? `<span class="host"><b class="warn-text">${esc(`Is this ${deviceLabel(state.devices.get(d.maybe.mac))}?`)}</b></span>` : ''}${
    d.suggest && !d.name ? `<span class="host"><span>It calls itself</span> <b>${esc(d.suggest)}</b> · <button type="button" class="link small" data-act="name-ok">Use as name</button></span>` : ''}`;
}
// How a device is connected, in words.
const BAND = { '2g': '2.4 GHz', '5g': '5 GHz', '6g': '6 GHz' };
function connText(c) {
  if (!c) return '';
  const m = c.match(/^(host|guest|iot|mlo)_?(2g|5g|6g)?/);
  if (m) return [BAND[m[2]] || 'Wi-Fi', m[1] === 'guest' ? 'guest network' : ''].filter(Boolean).join(' · ');
  return { wired: 'Cable', wifi: 'Wi-Fi' }[c] || c;
}
const isAir = (c) => /^(host|guest|iot|mlo|wifi)/.test(c || '');
const routerTargets = () => (state.status?.targets || []).filter((t) => t.kind === 'gateway' || t.kind === 'device');
const routerName = (ip) => routerTargets().find((t) => t.host === ip)?.name || (devByIp(ip) ? deviceLabel(devByIp(ip)) : ip);
// The routers and access points that have not told who uses their Wi-Fi (they need a module and its login).
const silentRouters = () => routerTargets().filter((t) => !(state.status?.router?.ap_read || []).includes(t.host) && !(t.kind === 'gateway' && gatewayTells()));
const gatewayTells = () => Object.values(state.status?.router?.traffic || {}).some((t) => t.conn);
// Which access point a device uses: {name, ip, band, sure}. null when nothing is known about it.
function apOf(d) {
  const t = state.status?.router?.traffic?.[d.mac];
  if (!t) return null;
  const band = connText(t.ap_conn || (isAir(t.conn) ? t.conn : '')), signal = t.signal != null ? `${t.signal} dBm` : '';
  if (t.ap_ip || t.ap) return { name: t.ap || routerName(t.ap_ip), ip: t.ap_ip, band, signal, sure: true };
  if (isAir(t.conn)) { const gw = routerTargets().find((x) => x.kind === 'gateway'); return { name: gw?.name || 'Main router', ip: gw?.host, band, signal, sure: true }; }
  if (!t.conn) return null;
  // The main router sees it on a cable. That cable may lead to an access point nobody has asked.
  const maybe = silentRouters().filter((x) => x.host !== d.ip && x.kind !== 'gateway');
  if (!maybe.length || routerTargets().some((x) => x.host === d.ip)) return { name: 'Cable', cable: true, band: '', signal: '', sure: true };
  return { name: maybe.length === 1 ? `Cable or ${maybe[0].name}` : 'Cable or another access point', cable: true, band: '', signal: '', sure: false };
}
const apHtml = (a) => (a ? `<span${a.sure ? '' : ' class="muted"'}>${esc(a.name)}</span>${a.band || a.signal ? `<span class="host">${[a.band, a.signal].filter(Boolean).join(' · ').split(' · ').map((x) => `<span>${esc(x)}</span>`).join(' · ')}</span>` : ''}` : '<span class="muted">–</span>');
// The modules that can log in to a router or access point, installed or not, and the one for the make of this router.
const routerModules = () => (state.mods?.modules || []).filter((m) => m.recognizes && m.device_by === 'host' && !m.needs_netmaster);
const makeOf = (ip, mods) => { const v = `${devByIp(ip)?.vendor || ''} ${routerName(ip)}`; return mods.find((m) => { try { return new RegExp(m.recognizes, 'i').test(v); } catch { return false; } }); };
// The entry for a router in the module that logs in to it: {m, d}. Undefined when NetMaster has no login for it.
const loginOf = (ip) => { for (const m of state.status?.modules || []) { const d = m.enabled && m.devices?.find((x) => x.host === ip); if (d) return { m, d }; } };
// Why a router does not say who uses its Wi-Fi, and what helps. A login that works is never asked for again.
function silentWhy(ip) {
  const x = loginOf(ip), link = (t, tip = '') => `<button type="button" class="link small" data-go="login:${esc(ip)}" title="${esc(tip)}">${t}</button>`;
  return !x ? link('Enter its login to see them') : x.d.last_error ? link('Could not read it', x.d.last_error)
    : x.d.last_ok ? '<span class="muted small" title="The login works, but this router does not say who uses its Wi-Fi">It does not tell</span>' : '<span class="muted small">starting…</span>';
}
// "Enter its login": the settings of that router if a module has it, else the form to add it.
async function routerLogin(ip) {
  const m = loginOf(ip)?.m;
  if (m) { openModDevice(m.id, ip); openSetting(`mod:${m.id}`); return; }
  addRouter(ip);
}
// Columns in the device list. "v" is what the column is sorted by.
const DEV_COLS = [
  { id: 'name', label: 'Name', fixed: true, v: (d, c) => c.label, cell: (d, c) => `<td class="name">${devNameHtml(d, c)}</td>` },
  { id: 'ip', label: 'IP', v: (d) => (d.ip ? ipNum(d.ip) : null), cell: (d, c) => `<td class="mono ${c.on ? 'is-on' : 'is-off'}" title="${esc(d.ip)}">${esc(shortIp(d.ip))}</td>` },
  { id: 'ap', label: 'Access point', tip: 'The router or access point whose Wi-Fi the device uses', v: (d) => { const a = apOf(d); return a ? `${a.cable ? '\uffff' : ''}${a.name} ${a.band}` : null; }, cell: (d) => `<td>${apHtml(apOf(d))}</td>` },
  { id: 'vendor', label: 'Vendor', v: (d) => d.vendor || null, cell: (d) => `<td>${esc(d.vendor || '–')}</td>` },
  { id: 'mac', label: 'MAC', v: (d) => d.mac, cell: (d) => `<td class="mono">${esc(d.mac)}</td>` },
  { id: 'traffic', label: 'Traffic', first: -1, tip: 'Current speed (down/up) and total traffic since connecting',
    v: (d, c) => { const t = c.t, s = (t?.down || 0) + (t?.up || 0); return t && (s || t.usage != null) ? (s >= 125 ? s * 1e6 : 0) + (t.usage || 0) / 1e9 : null; }, cell: (d, c) => `<td>${trafficHtml(c.t)}</td>` },
  { id: 'seen', label: 'Last seen', first: -1, v: (d, c) => (c.on ? Infinity : d.last_seen), cell: (d, c) => `<td><span class="online-dot ${c.on ? 'on' : ''}"></span>${c.on ? 'Now' : `${fmtAgo(d.last_seen)} ago`}</td>` },
  { id: 'sites', label: 'Top sites', first: -1, tip: 'Most looked-up sites in the last 24 h, from the DNS filter', v: (d) => state.dnsTop?.[d.ip]?.total ?? null, cell: (d) => {
    const x = state.dnsTop?.[d.ip];
    return `<td class="small sites-cell" title="${x ? `${x.sites} sites · ${x.total} lookups in 24 h` : ''}">${x ? `${esc(x.top.join(', '))}${x.blocked ? ` <span class="bad-text">· ${x.blocked} blocked</span>` : ''}` : '<span class="muted">–</span>'}</td>`;
  } },
  { id: 'conn', label: 'Connection', off: true, v: (d) => { const a = apOf(d); return a ? a.band || a.name : null; }, cell: (d) => { const a = apOf(d); return `<td>${a ? [a.band || a.name, a.signal].filter(Boolean).join(' · ').split(' · ').map((x) => `<span>${esc(x)}</span>`).join(' · ') : '–'}</td>`; } },
  { id: 'hostname', label: 'Hostname', off: true, v: (d) => d.hostname || null, cell: (d) => `<td class="mono">${esc(d.hostname || '–')}</td>` },
  { id: 'first', label: 'First seen', off: true, first: -1, v: (d) => d.first_seen || null, cell: (d) => `<td>${d.first_seen ? fmtTime(d.first_seen) : '–'}</td>` },
  { id: 'ports', label: 'Open ports', off: true, first: -1, v: (d, c) => c.pr?.open?.[d.mac]?.length || null, cell: (d, c) => `<td class="small">${(c.pr?.open?.[d.mac] || []).map((p) => `<span class="badge${UNSAFE.includes(p) ? ' bad' : ''}">${p}</span>`).join(' ') || '–'}</td>` },
  { id: 'actions', label: 'Actions', plain: true, cell: (d) => `<td class="act-cell">${deviceRowActions(d)}</td>` },
];
// Columns from modules: device_columns() says which, device_cells() what is in them.
function modColumns() {
  const cols = (state.status?.modules || []).flatMap((m) => m.columns || []), sig = JSON.stringify(cols);
  if (state.modColSig === sig) return;
  state.modColSig = sig;
  for (let i = DEV_COLS.length; i--;) if (DEV_COLS[i].mod) DEV_COLS.splice(i, 1);
  const end = DEV_COLS.findIndex((c) => c.id === 'actions');
  DEV_COLS.splice(end < 0 ? DEV_COLS.length : end, 0, ...cols.map((c) => {
    const val = (d) => state.modCells?.[c.id]?.[d.mac], text = (v) => (v == null ? '' : typeof v === 'object' ? v.text ?? '' : v);
    return { ...c, mod: true, off: !c.default, v: (d) => { const v = val(d); return v == null ? null : v.sort ?? sortVal(text(v)); },
      cell: (d) => { const v = val(d); return `<td>${v == null || text(v) === '' ? '<span class="muted">–</span>' : `${v.state ? `<span class="mp-sdot ${esc(v.state)}"></span>` : ''}${mpParts(text(v))}`}</td>`; } };
  }));
  state.modCellsTs = 0;
  if (!$('#tab-devices').hidden) { renderDevices(); loadModCells(); }
}
function loadModCells() {  // only while the list is on screen and a module's column is chosen
  if (Date.now() - (state.modCellsTs || 0) < 30000 || $('#tab-devices').hidden || !listCols('devices').some((c) => c.mod && c.on)) return;
  state.modCellsTs = Date.now();
  api('/api/modules/cells').then((x) => { const was = JSON.stringify(state.modCells); state.modCells = x; if (JSON.stringify(x) !== was) renderDevices(); }).catch(() => {});
}
listDefine('devices', DEV_COLS, () => renderDevices(), 'nm.devcols');

// ---------- routers and access points (Network → Wi-Fi) ----------
// A module's box with "router": its address is not a box of its own but what Manage opens on that router's row.
const mpRouters = {};        // "module/panel" -> {mid, p}
const rtOpen = new Set();    // the routers whose row is open
const routerPanels = (host) => Object.entries(mpRouters).filter(([, x]) => x.p.router === host);
const routerBand = (host, band) => routerPanels(host).map(([, x]) => x.p.bands?.[band]).find(Boolean);
function bandCell(r, band, n) {
  const b = routerBand(r.host, band);
  if (b && !b.on) return '<span class="pill degraded">off</span>';
  return [r.tells ? String(n) : '', b?.channel ? `<span class="muted small">channel ${esc(b.channel)}</span>` : ''].filter(Boolean).join(' · ');
}
const routerMore = (host) => `<div class="rt-more">${routerPanels(host).map(([key, { mid, p }]) => `<div class="mod-panel" data-mp="${esc(mid)}" data-mp-key="${esc(key)}"><b>${esc(p.title || '')}</b>${
  mpPanelHtml(mid, '', { ...p, note: '', list: p.list || key, rows: (p.rows || []).map((r) => (r.short ? { ...r, key: r.key || r.label, label: r.short } : r)) })}${p.note ? `<div class="muted small">${esc(p.note)}</div>` : ''}</div>`).join('')}</div>`;
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-rt]');
  if (!b) return;
  if (!rtOpen.delete(b.dataset.rt)) rtOpen.add(b.dataset.rt);
  renderRouters(true);
});
const ROUTER_COLS = [
  { id: 'ip', label: 'IP address', cell: (r) => `<span class="mono">${esc(r.host)}</span>`, v: (r) => ipNum(r.host) },
  { id: 'state', label: 'Status', cell: (r) => `<span class="pill ${r.state}">${STATE_LABEL[r.state]}</span>`, v: (r) => -rank(r.state) },
  { id: 'ms', label: 'Response', cell: (r) => esc(fmtMs(r.median_ms)), v: (r) => r.median_ms },
  { id: 'loss', label: 'Loss', first: -1, cell: (r) => (r.extra ? '' : `${r.loss_pct ?? 0} %`), v: (r) => r.loss_pct || 0 },
  { id: 'g2', label: '2.4 GHz', first: -1, tip: 'Devices on its Wi-Fi now', cell: (r) => bandCell(r, '2.4 GHz', r.n['2.4 GHz'] || 0), v: (r) => (r.tells ? r.n['2.4 GHz'] || 0 : null) },
  { id: 'g5', label: '5 GHz', first: -1, tip: 'Devices on its Wi-Fi now', cell: (r) => bandCell(r, '5 GHz', (r.n['5 GHz'] || 0) + (r.n['6 GHz'] || 0)), v: (r) => (r.tells ? r.n['5 GHz'] || 0 : null) },
  { id: 'tells', label: 'Devices on its Wi-Fi', cell: (r) => (r.tells ? `<b>${r.total}</b>` : silentWhy(r.host)), v: (r) => (r.tells ? r.total : null), first: -1 },
];
listDefine('routers', ROUTER_COLS, () => renderRouters());
function renderRouters(now = false) {
  if (!state.status || !subShown('network', 'wifi')) return;
  const box = $('#routers'), a = document.activeElement;
  if (!now && (box.querySelector(':active') || (box.contains(a) && a.matches('select')))) return;  // being pressed or chosen in
  const silent = new Set(silentRouters().map((t) => t.host)), on = {};
  for (const d of state.devices?.values() || []) {
    const a = apOf(d);
    if (!a?.ip || a.cable || Date.now() / 1000 - d.last_seen > ONLINE_S) continue;
    const n = on[a.ip] ||= { total: 0 }, band = a.band.split(' · ')[0];
    n.total++; n[band] = (n[band] || 0) + 1;
  }
  const targets = routerTargets(), read = state.status.router?.ap_read || [];
  for (const host of new Set(Object.values(mpRouters).map((x) => x.p.router))) {  // one a module knows but that is not measured
    if (targets.some((t) => t.host === host)) continue;
    const d = devByIp(host);
    targets.push({ host, name: loginOf(host)?.d.name || routerName(host), kind: 'device', extra: true, state: d && isOnline(d) ? 'up' : 'unknown' });
  }
  const rows = targets.map((t) => ({ ...t, tells: t.extra ? read.includes(t.host) : !silent.has(t.host), n: on[t.host] || {}, total: on[t.host]?.total || 0 }));
  const under = (r) => [r.kind === 'gateway' ? '<span>main router</span>' : '', ...routerPanels(r.host).flatMap(([, x]) => x.p.badges || []).map((b) => `<span class="${b.state === 'down' ? 'bad-text' : ''}">${esc(b.text)}</span>`)].filter(Boolean).join(' · ');
  const btns = () => [...box.querySelectorAll('button')], at = btns().indexOf(a), said = a?.textContent;
  redrawBox(box, listHtml('routers', { columns: ROUTER_COLS, rows, tools: '<button type="button" class="ghost" data-add="router">+ Add</button>', label: (r) => `<b translate="no">${esc(r.name)}</b>${under(r) ? `<span class="host">${under(r)}</span>` : ''}`,
    acts: (r) => (routerPanels(r.host).length ? `<button type="button" class="ghost small" data-rt="${esc(r.host)}" aria-expanded="${rtOpen.has(r.host)}">Manage</button>` : ''),
    more: (r) => (rtOpen.has(r.host) && routerPanels(r.host).length ? routerMore(r.host) : ''),
    cell: (r, c) => c.cell(r), val: (r, c) => (c ? ROUTER_COLS.find((x) => x.id === c).v(r) : r.name), attrs: (r) => `class="${esc(r.state)}" data-go="ip:${esc(r.host)}" tabindex="0"`, empty: 'No router found yet.' }));
  if (at >= 0 && !box.contains(document.activeElement) && btns()[at]?.textContent === said) btns()[at].focus({ preventScroll: true });
}
// ---------- what is measured (Overview → Targets) ----------
const TARGET_COLS = [
  { id: 'host', label: 'Address', cell: (t) => esc(t.host), v: (t) => t.host },
  { id: 'now', label: 'Now', cell: (t) => fmtMs(t.last_ms), v: (t) => t.last_ms },
  { id: 'median', label: 'Median', cell: (t) => fmtMs(t.median_ms), v: (t) => t.median_ms },
  { id: 'loss', label: 'Loss', first: -1, cell: (t) => `${t.loss_pct} %`, v: (t) => t.loss_pct },
  { id: 'state', label: 'Status', cell: (t) => `<span class="pill ${t.state}">${STATE_LABEL[t.state]}</span>`, v: (t) => -rank(t.state) },
];
listDefine('targets', TARGET_COLS, () => renderTargets());
function renderTargets() {
  const rows = [...(state.status?.targets || []), ...(state.status?.dns?.targets || [])];
  redrawBox($('#targets'), listHtml('targets', { columns: TARGET_COLS, rows, label: (t) => esc(t.name), cell: (t, c) => c.cell(t), val: (t, c) => (c ? TARGET_COLS.find((x) => x.id === c).v(t) : t.name) }));
}

function renderDevices() {
  renderSheet();
  if (state.devMenu) renderDeviceMenu();
  if (subShown('watch', 'watched')) renderWatch();  // it shows device names
  if ($('#tab-devices').hidden) return;
  const now = Date.now() / 1000;
  const q = $('#dev-search').value.trim().toLowerCase();
  const all = [...state.devices.values()];
  const list = all.filter((d) => {
    if (state.devFilter === 'new' && d.trusted) return false;
    if (state.devFilter === 'online' && !isOnline(d)) return false;
    if (state.devFilter === 'offline' && isOnline(d)) return false;
    if (state.devFilter === 'noname' && d.name) return false;
    if (q && ![d.name, d.hostname, d.suggest, d.vendor, d.ip, d.mac].some((x) => (x || '').toLowerCase().includes(q))) return false;
    return true;
  }).sort((a, b) => a.trusted - b.trusted || ipNum(a.ip) - ipNum(b.ip));

  const untrusted = all.filter((d) => !d.trusted).length;
  const online = all.filter(isOnline).length;
  const counts = { all: all.length, online, offline: all.length - online, new: untrusted, noname: all.filter((d) => !d.name).length };
  $$('#dev-filter button').forEach((b) => {
    b.setAttribute('aria-pressed', String(b.dataset.f === state.devFilter));
    b.querySelector('.n').textContent = counts[b.dataset.f];
  });
  $('#dev-count').textContent = `${all.length} devices · ${online} online`;
  $('#dev-trust-all').hidden = !untrusted;

  const inv = state.status?.security?.inventory;
  let banner = '';
  if (inv?.in_baseline) {
    banner = `<div class="banner">Inventory in progress until ${fmtTime(inv.baseline_until)}. Devices found until then are treated as known. After that, every new device raises an alert.</div>`;
  } else if (untrusted) {
    banner = `<div class="banner warn"><b>${untrusted} device${untrusted > 1 ? 's are' : ' is'} not approved.</b> Approve the ones you recognise. Find out what unknown devices are, or change your Wi-Fi password.</div>`;
  }
  $('#dev-banner').innerHTML = banner;

  const cols = listCols('devices').filter((c) => c.on), pr = state.status?.ports, ctxs = new Map();
  const head = cols.map((c) => listTh('devices', c)).join('');
  if ($('#dev-head').nmHtml !== head) { const on = document.activeElement?.closest?.('#dev-head') ? document.activeElement.dataset.col : null; $('#dev-head').innerHTML = head; $('#dev-head').nmHtml = head; if (on) $(`#dev-head [data-col="${on}"]`)?.focus({ preventScroll: true }); }
  for (const d of list) ctxs.set(d, {
    on: now - d.last_seen < ONLINE_S, label: deviceLabel(d), pr, t: state.status?.router?.traffic?.[d.mac],
    sub: [d.name && d.hostname && d.hostname !== d.name ? d.hostname : null, d.randomized ? 'random MAC' : null].filter(Boolean).join(' · '),
    risky: (pr?.open?.[d.mac] || []).filter((p) => UNSAFE.includes(p)),
  });
  const html = listSorted('devices', list, (d, c) => DEV_COLS.find((x) => x.id === c).v?.(d, ctxs.get(d)) ?? null)
    .map((d) => `<tr class="${d.trusted ? '' : 'untrusted'}${isOnline(d) ? '' : ' is-off'}" data-mac="${d.mac}" tabindex="0">${cols.map((c) => c.cell(d, ctxs.get(d))).join('')}</tr>`).join('')
    || `<tr><td colspan="${cols.length}" class="muted">No devices</td></tr>`;
  const body = $('#devices');
  if (body.nmHtml !== html) { body.innerHTML = html; body.nmHtml = html; }
  // Access points that have not told who uses them: say so, and how to fix it.
  const silent = cols.some((c) => c.id === 'ap') ? silentRouters() : [];
  redrawBox($('#dev-ap'), silent.length ? `<span>NetMaster cannot see who is connected to:</span> ${silent.map((t) => `<b translate="no">${esc(t.name)}</b>`).join(', ')}. ${silent.length === 1 ? silentWhy(silent[0].host) : silent.some((t) => !loginOf(t.host)) ? '<button type="button" class="link small" data-go="network:wifi">Enter its login to see them</button>' : '<button type="button" class="link small" data-go="network:wifi">See why</button>'}` : '');
  renderByHand();
}
// Addresses added by hand that do not belong to a device NetMaster has found.
function renderByHand() {
  const ls = lists(), known = new Set([...state.devices.values()].map((d) => d.ip));
  const ips = [...new Set([...Object.keys(ls.routers), ...Object.keys(ls.protect)])].filter((ip) => !known.has(ip));
  renderParts($('#dev-extra'), ips.length ? [['x', `<h3 class="sub-h">Added by address</h3><ul class="w-list">${ips.map((ip) => `<li class="w-row"><div class="w-line"><b class="mono">${esc(ip)}</b>
    <span class="muted small">${[ls.routers[ip] !== undefined ? `<span>${esc(ls.routers[ip])}</span> · <span>${ROUTER_TEXT[0]}</span>` : '', ls.protect[ip] !== undefined ? `<span>${PROTECT_TEXT[0]}</span>` : ''].filter(Boolean).join(' · ')}</span>
    <button type="button" class="link small" data-hand-del="${esc(ip)}">Remove</button></div></li>`).join('')}</ul>`]] : []);
}
$('#dev-extra').addEventListener('click', async (e) => {
  const ip = e.target.closest('[data-hand-del]')?.dataset.handDel;
  if (!ip || !confirm('Remove this address from the list?')) return;
  try {
    for (const key of ['routers', 'protect']) if (lists()[key][ip] !== undefined) await editList(key, (m) => { delete m[ip]; });
  } catch (err) { alert(err.message); }
  renderDevices();
});
const isIp = (s) => IPV4.test(s) && s.split('.').every((x) => Number(x) < 256);
$('#dev-add').addEventListener('click', () => formDialog({
  title: 'Add by address',
  html: `<p class="muted small">For a router, access point or other device that NetMaster has not found by itself. To change a device in the list, click it.</p>
    <label class="cfg-row"><span>IP address</span><input type="text" name="ip" inputmode="decimal" placeholder="192.168.1.2" required></label>
    <label class="cfg-row"><span>Name</span><input type="text" name="label" required maxlength="60"></label>
    <div class="choices">${switchRow('name="router"', true, ...ROUTER_TEXT)}${switchRow('name="protect"', false, ...PROTECT_TEXT)}</div>`,
  submit: 'Add',
  ok: async (f) => {
    const { ip: ipEl, label, router, protect } = f.elements, ip = ipEl.value.trim(), name = label.value.trim();
    if (!isIp(ip)) throw new Error('Enter an IP address, for example 192.168.1.2.');
    if (!router.checked && !protect.checked) throw new Error('Choose at least one of the two.');
    if (router.checked) await editList('routers', (m) => { m[ip] = name; });
    if (protect.checked) await editList('protect', (m) => { m[ip] = name; });
    renderDevices();
  },
}));
const ipNum = (ip) => (ip || '0.0.0.0').split('.').reduce((a, b) => a * 256 + Number(b), 0);

$('#devices').addEventListener('click', (e) => {
  const tr = e.target.closest('tr[data-mac]');
  if (!tr || String(getSelection())) return;  // selecting text (an address to copy) is not a click
  const btn = e.target.closest('[data-act]');
  if (btn?.dataset.act === 'menu') openDeviceMenu(tr.dataset.mac, btn);
  else if (btn) devAction(btn, tr.dataset.mac); else openDevice(tr.dataset.mac);
});
$('#sheet-body').addEventListener('click', (e) => {
  const btn = e.target.closest('[data-act]');
  if (btn && state.openDev) devAction(btn, state.openDev);
});
async function investigateDevice(mac) {
  if (state.inv?.[mac]?.running) return;
  const run = (state.inv ||= {})[mac] = { running: true, t0: Date.now(), steps: [] };
  renderSheet();
  $('#sheet-body [data-part="inv"]')?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  try {
    // The server sends one line of JSON per finished step, so you can see how far it has come.
    const r = await fetch(`${BASE}/api/devices/${mac}/investigate`, { method: 'POST', cache: 'no-store' });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const reader = r.body.getReader(), dec = new TextDecoder();
    let buf = '';
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      buf += dec.decode(value, { stream: true });
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const ev = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1);
        if (ev.steps) run.steps = ev.steps;
        if (ev.step) { const s = run.steps.find((x) => x.id === ev.step); if (s) s.summary = ev.summary; }
        if (ev.result) state.inv[mac] = ev.result;
        renderSheet();
      }
    }
    if (state.inv[mac] === run) throw new Error('no result');
  } catch (err) { state.inv[mac] = { error: `Investigation failed: ${err.message}` }; }
  renderSheet();
}
async function devAction(btn, mac) {
  const act = btn.dataset.act, dev = state.devices.get(mac);
  if (act === 'close') { closeDevice(); return; }
  // Some actions continue in the details, also when they are started from the list.
  if (act === 'open') { openDevice(mac); return; }
  if (['rename', 'investigate', 'sites', 'checks'].includes(act) && state.openDev !== mac) openDevice(mac);
  if (act === 'sites' || act === 'checks') {
    if (act === 'sites') state.dnsOpen = true;
    const show = () => $(`#sheet-body [data-part="${act === 'sites' ? 'dns' : 'checks'}"]`)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    renderSheet(); show(); setTimeout(show, 700);  // once more when the history has come and moved things
    return;
  }
  if (act === 'rename') {
    state.renaming = state.editing = mac;
    renderSheet(true);
    $('.sheet-box').scrollTop = 0;
    $('#dev-name')?.focus();
    return;
  }
  if (act === 'rename-cancel') { state.renaming = state.editing = null; renderSheet(true); return; }
  if (act === 'name-ok') { setName(mac, dev.suggest || dev.hostname); return; }
  if (act === 'same-yes' || act === 'same-no') {
    btn.disabled = true;
    try { await sameDevice(mac, dev.maybe.mac, act === 'same-yes'); } catch (err) { alert(err.message); btn.disabled = false; }
    return;
  }
  if (act === 'same-pick') {
    formDialog({
      title: 'Which device is it?', submit: 'Same device',
      html: `<p class="muted small">Phones and computers can change their address, and then look new. Choose the one it was before. Its name, history and choices follow along, and the old entry goes away.</p>
        <label class="cfg-row"><span>Device</span><select name="old">${earlier(dev).map((o) => `<option value="${o.mac}">${esc(deviceLabel(o))} (${esc(fmtTime(o.last_seen))})</option>`).join('')}</select></label>`,
      ok: (f) => sameDevice(mac, f.elements.old.value, true),
    });
    return;
  }
  if (act === 'inv-close') { delete state.inv[mac]; renderSheet(); return; }
  if (act === 'investigate') { investigateDevice(mac); return; }
  if (act === 'router' || act === 'protect') {
    const key = act === 'router' ? 'routers' : 'protect', on = btn.type === 'checkbox' ? btn.checked : lists()[key][dev.ip] === undefined;
    try {
      await editList(key, (m) => { if (on) m[dev.ip] = deviceLabel(dev); else delete m[dev.ip]; });
    } catch (err) { alert(err.message); btn.checked = !on; }
    renderDevices();
    return;
  }
  if (act === 'block' || act === 'unblock') {
    const d = state.devices.get(mac), name = d ? deviceLabel(d) : mac;
    if (act === 'block' && !confirm(`Pause internet for ${name}?\n\nThe main router blocks it until you turn it back on. It stays connected to Wi-Fi but gets no internet.`)) return;
    btn.disabled = true;
    try {
      const r = await api(`/api/devices/${mac}/block`, 'POST', { blocked: act === 'block' });
      const ra = state.status.router;
      ra.blocked = (ra.blocked || []).filter((m) => m !== mac).concat(r.blocked ? [mac] : []);
    } catch (err) { alert(err.message); }
    renderDevices();
    return;
  }
  if (act === 'flt') { state.flt = { mac, domain: btn.dataset.domain }; state.dnsOpen = true; renderDevices(); return; }
  if (act === 'flt-cancel') { state.flt = null; renderDevices(); return; }
  if (act === 'flt-do') {
    const box = btn.closest('.flt'), domain = box.querySelector('[name=flt-lv]:checked').value, scope = box.querySelector('[name=flt-scope]').value;
    const action = btn.dataset.action;
    if (action === 'block' && !scope && !confirm(`Block ${domain} and everything under it for all devices?`)) return;
    btn.disabled = true;
    try {
      await api('/api/dnsfilter/rules', 'POST', { domain, action, mac: scope || null });
      state.flt = null;
      renderSheet(true);
      alert(`${action === 'block' ? 'Blocked' : 'Allowed'}: ${domain}${scope ? ' for this device' : ' for all devices'}. Devices may keep a cached answer for a few minutes.`);
    } catch (err) { alert(err.message); btn.disabled = false; }
    return;
  }
  if (act === 'dns-all') { state.dnsAll = true; state.dnsOpen = true; renderDevices(); return; }
  if (act === 'watch') {
    const d = state.devices.get(mac);
    state.devices.set(mac, await api(`/api/devices/${mac}`, 'PATCH', { watch: !d.watch }));
    renderDevices();
    return;
  }
  if (act === 'always') {
    const d = state.devices.get(mac);
    state.devices.set(mac, await api(`/api/devices/${mac}`, 'PATCH', { always: d.always !== 'on' }));
    renderDevices();
    return;
  }
  if (act === 'share') {
    const d = state.devices.get(mac);
    state.devices.set(mac, await api(`/api/devices/${mac}`, 'PATCH', { share: !d.share }));
    renderDevices();
    return;
  }
  if (act === 'chk-add') {
    const box = btn.closest('.checks'), sel = box.querySelector('[data-chk-port]');
    const port = sel.value === 'other' ? Number(box.querySelector('[data-chk-custom]').value) : Number(sel.value);
    if (sel.value === 'other' && !(port >= 1 && port <= 65535)) { alert('Enter a port between 1 and 65535.'); return; }
    btn.disabled = true;
    try {
      const c = await api('/api/checks', 'POST', { mac, port });
      state.chkDraft = null;
      document.activeElement?.blur?.();
      state.status.checks = [...(state.status.checks || []).filter((x) => x.id !== c.id), c];
    } catch (err) { alert(err.message); }
    renderDevices();
    return;
  }
  if (act === 'chk-del') {
    try {
      await api(`/api/checks/${encodeURIComponent(btn.dataset.id)}`, 'DELETE');
      state.status.checks = (state.status.checks || []).filter((x) => x.id !== btn.dataset.id);
    } catch (err) { alert(err.message); }
    renderDevices();
    return;
  }
  if (act === 'wake') {
    btn.disabled = true;
    try {
      await api(`/api/devices/${mac}/wake`, 'POST');
      state.woken[mac] = Date.now();
      setTimeout(renderDevices, 61000);
    } catch (err) { alert(err.message); }
    btn.disabled = false;
    renderDevices();
    return;
  }
  if (act === 'untrust' && !confirm('Remove the approval? The device will be listed as not approved again.')) return;
  if (act === 'forget' && !confirm('Forget this device? It will alert as new if it shows up again.')) return;
  try {
    if (act === 'trust' || act === 'untrust') {
      const d = await api(`/api/devices/${mac}`, 'PATCH', { trusted: act === 'trust' });
      state.devices.set(mac, d);
    } else if (act === 'forget') {
      await api(`/api/devices/${mac}`, 'DELETE');
      state.devices.delete(mac);
    }
    renderDevices();
  } catch (err) { alert(`Failed: ${err.message}`); }
}
['change', 'input'].forEach((type) => $('#sheet-body').addEventListener(type, (e) => {
  const box = e.target.closest('.check-add');
  if (!box) return;
  const sel = box.querySelector('[data-chk-port]'), custom = box.querySelector('[data-chk-custom]');
  state.chkDraft = { mac: state.openDev, port: sel.value, custom: custom.value };
  custom.hidden = sel.value !== 'other';
  if (e.type === 'change' && e.target === sel && !custom.hidden) custom.focus();
}));
state.devFilter = ['online', 'offline', 'new', 'noname'].find((f) => f === store.get('nm-devfilter')) || 'all';
$$('#dev-filter button').forEach((b) => b.addEventListener('click', () => {
  state.devFilter = b.dataset.f;
  store.set('nm-devfilter', state.devFilter);
  renderDevices();
}));
$('#dev-search').addEventListener('input', renderDevices);
$('#dev-scan').addEventListener('click', (e) => buttonProgress(e.currentTarget, TOOL_STEPS.scan,
  async () => { await api('/api/devices/scan', 'POST'); await loadDevices(); },
  () => `<span>${state.devices.size} devices</span>`));
$('#dev-trust-all').addEventListener('click', async () => {
  if (!confirm('Approve all devices that are not approved?')) return;
  await api('/api/devices/trust-all', 'POST');
  loadDevices();
});

// ---------- Monitoring: everything that is watched, in one list ----------
const splitList = (s) => String(s || '').split(/[\s,;]+/).filter(Boolean);
const modInfo = (id) => state.mods?.modules?.find((m) => m.id === id);
const modLive = (id) => (state.status?.modules || []).find((m) => m.id === id && m.enabled);
const modValue = (m, key) => m?.settings?.find((s) => s.key === key)?.value;
async function loadMods() {
  try { state.mods = await api('/api/modules'); } catch { return; }
  if (subShown('watch', 'watched')) renderWatch();
}
// The same short form the certificates module shows: "nas.local:5001", or only the name for port 443.
function certLabel(s) {
  try { const u = new URL(s.includes('://') ? s : `https://${s}`); return u.hostname + (u.port && u.port !== '443' ? `:${u.port}` : ''); } catch { return s; }
}
function domainLabel(s) {
  try { return new URL(s.includes('://') ? s : `x://${s}`).hostname.replace(/^\.+|\.+$/g, '') || s; } catch { return s; }
}
const parts2html = (v) => String(v || '').split(' · ').filter(Boolean).map((x) => `<span>${esc(x)}</span>`).join(' · ');
const SITE_VALUE = (s) => (s?.state === 'up' ? `<span>Up</span>${s.ms != null ? ` · ${Math.round(s.ms)} ms` : ''}` : s?.state === 'down' ? '<b class="bad-text">Not responding</b>' : '<span>Checking…</span>');
function watchGroups() {
  const st = state.status || {}, ls = lists(), groups = [];
  const field = (name, label, value, type = 'text', attrs = '') => `<label class="cfg-row"><span>${label}</span><input type="${type}" name="${name}" value="${esc(value)}" ${attrs}></label>`;
  const foot = (del, save = true) => `<div class="cfg-actions">${save ? '<button type="submit" class="primary">Save</button>' : ''}${del ? `<button type="button" class="ghost danger-text" data-w-del>${del}</button>` : ''}<span class="small danger-text" data-w-msg></span></div>`;
  const devBtn = (mac) => `<button type="button" class="ghost" data-go="dev:${esc(mac)}">Open the device</button>`;

  groups.push({ id: 'site', title: 'Websites and services', add: 'site', empty: 'Nothing here yet. Add your website, or something you run at home.',
    rows: Object.entries(ls.services).map(([name, url]) => {
      const s = (st.services || []).find((x) => x.own && x.name === name);
      return { id: `svc:${name}`, state: s?.state, name, value: SITE_VALUE(s), sub: url,
        body: `<form data-w-form="svc" data-key="${esc(name)}">${s?.state === 'down' ? `<div class="small bad-text">${esc(s.error || '')} · <span>since ${fmtTime(s.since)}</span></div>` : ''}
          ${field('label', 'Name', name, 'text', 'required maxlength="60"')}${field('url', 'Address', url, 'text', 'required')}${foot('Stop watching')}</form>` };
    }) });

  groups.push({ id: 'dev', title: 'Devices and ports', add: 'device', empty: 'Nothing here yet. Choose a device, such as a computer or a printer, that should always answer.',
    rows: (st.checks || []).map((c) => ({
      id: `chk:${c.id}`, state: c.state === 'slow' ? 'degraded' : c.state, name: devName(c.mac),
      value: `<span>${(CHECK_STATE[c.state] || CHECK_STATE.unknown)[2]}</span>${c.median_ms != null ? ` · ${Math.round(c.median_ms)} ms` : ''}`, sub: `${checkLabel(c)} · ${c.ip || ''}`,
      body: `<form data-w-form="chk" data-key="${esc(c.id)}"><div class="cfg-actions">${devBtn(c.mac)}<button type="button" class="ghost danger-text" data-w-del>Stop watching</button><span class="small danger-text" data-w-msg></span></div></form>`,
    })) });

  const pings = (st.targets || []).filter((x) => x.kind === 'gateway' || x.kind === 'device');
  groups.push({ id: 'rtr', title: 'Routers and access points', add: 'router', empty: 'No router found yet.',
    rows: pings.map((x) => {
      const d = devByIp(x.host), mine = ls.routers[x.host] !== undefined;
      return { id: `rtr:${x.host}`, state: x.state, name: x.name, value: `<span>${STATE_LABEL[x.state] || ''}</span>${x.median_ms != null ? ` · ${fmtMs(x.median_ms)}` : ''}`,
        sub: `${x.host}${x.kind === 'gateway' ? ` · ${window.i18n?.t('main router') || 'main router'}` : ''}`,
        body: `<form data-w-form="rtr" data-key="${esc(x.host)}">${field('label', 'Name', x.name, 'text', 'required maxlength="60"')}
          <div class="cfg-actions"><button type="submit" class="primary">Save</button>${d ? devBtn(d.mac) : ''}${mine && x.kind !== 'gateway' ? '<button type="button" class="ghost danger-text" data-w-del>Stop watching</button>' : ''}<span class="small danger-text" data-w-msg></span></div></form>` };
    }) });

  const cm = modInfo('certs'), cl = modLive('certs');
  if (cl || cm?.installed_version) {
    const live = new Map((cl?.rows || []).map((r) => [r.label, r])), rows = [];
    const one = (kind, icon, raw, label) => {
      const r = live.get(`${icon} ${label}`);
      live.delete(`${icon} ${label}`);
      rows.push({ id: `${kind}:${label}`, state: r?.state, name: label, value: r ? parts2html(r.value) : '<span>Checking…</span>', sub: kind === 'cert' ? 'Certificate' : 'Domain name',
        body: `<form data-w-form="${kind}" data-key="${esc(raw)}">${field('label', kind === 'cert' ? 'Address' : 'Domain name', raw, 'text', 'required')}${foot('Stop watching')}</form>` });
    };
    if (cm) {
      splitList(modValue(cm, 'hosts')).forEach((h) => one('cert', '🔒', h, certLabel(h)));
      splitList(modValue(cm, 'domains')).forEach((d) => one('domain', '🌐', d, domainLabel(d).toLowerCase()));
    }
    for (const [l, r] of live) {
      rows.push({ id: `cert:${l}`, state: r.state, name: l.replace(/^\S+ /, ''), value: parts2html(r.value), sub: l.startsWith('🔒') ? 'Certificate' : 'Domain name',
        body: cm ? '<div class="muted small">Checked because the site is in the list Websites and services.</div>' : '' });
    }
    groups.push({ id: 'cert', title: 'Certificates and domain names', add: 'cert', empty: 'Nothing here yet. You get a warning in good time before one expires.', rows,
      head: cm ? switchRow('data-w-incl', modValue(cm, 'include_services') !== false, 'Also check the certificates of my sites above', 'For every address that starts with https://.') : '' });
  }
  const sg = modLive('statusgator');
  if (sg) {
    groups.push({ id: 'cloud', title: 'Cloud services', add: 'cloud', empty: 'No services yet. Choose them on statusgator.com and they show up here.',
      rows: (sg.rows || []).map((r) => ({ id: `sg:${r.label}`, state: r.state, name: r.label, value: parts2html(r.value), sub: 'StatusGator',
        body: '<div class="small"><span class="muted">You choose which cloud services to follow on StatusGator.</span> <a href="https://statusgator.com" target="_blank" rel="noopener">statusgator.com</a></div>' })),
      note: sg.last_error ? `<div class="small danger-text">${esc(sg.last_error)} <button type="button" class="link small" data-go="modules:=statusgator">Open the module</button></div>` : '' });
  }
  const rest = (st.services || []).filter((s) => !s.own && !['certs', 'statusgator'].includes(s.module));
  if (rest.length) {
    groups.push({ id: 'mod', title: 'From your modules', rows: rest.map((s) => ({ id: `mod:${s.module}:${s.name}`, state: s.state, name: s.name,
      value: s.value ? parts2html(s.value) : SITE_VALUE(s), sub: s.detail || s.url || '',
      body: `<div class="cfg-actions">${s.error ? `<span class="small bad-text">${esc(s.error)}</span>` : ''}<button type="button" class="ghost" data-go="modules:=${esc(s.module)}">Open the module</button></div>` })) });
  }
  return groups;
}
function renderWatch(force = false) {
  if (!state.status) return;
  // certificates added or removed from another phone: fetch the module's settings again
  const sig = (modLive('certs')?.rows || []).map((r) => r.label).sort().join('|') + (modLive('certs') ? '+' : '');
  if (state.certSig !== undefined && state.certSig !== sig) loadMods();
  state.certSig = sig;
  const groups = watchGroups(), all = groups.flatMap((g) => g.rows);
  const bad = all.filter((r) => r.state === 'down' || r.state === 'degraded').length;
  $('#watch-count').textContent = bad ? `${bad} with problems` : `all ${all.length} OK`;
  $('#watch-count').className = bad ? 'warn-text' : 'muted';
  const box = $('#watch-list'), ids = groups.map((g) => g.id);
  for (const el of [...box.children]) if (!ids.includes(el.dataset.part)) el.remove();
  let prev = null;
  for (const g of groups) {  // a box per group, side by side when there is room
    let el = [...box.children].find((x) => x.dataset.part === g.id);
    if (!el) { el = document.createElement('div'); el.className = 'panel'; el.dataset.part = g.id; if (prev) prev.after(el); else box.prepend(el); }
    prev = el;
    const parts = [['head', `<div class="panel-head"><h2>${g.title}</h2>${g.add ? `<button type="button" class="link small" data-add="${g.add}">+ Add</button>` : ''}</div>${g.note || ''}${g.rows.length ? '' : `<div class="muted small">${g.empty}</div>`}`]];
    for (const r of g.rows) {
      const open = state.wOpen === r.id;
      parts.push([r.id, `<div class="w-row ${esc(r.state || 'unknown')}" data-w="${esc(r.id)}">
        <button type="button" class="w-line" data-w-toggle aria-expanded="${open}"><span class="dot"></span><span class="w-name"><b translate="no">${esc(r.name)}</b><span class="muted small">${esc(r.sub)}</span></span><span class="w-val small">${r.value}</span><span class="chev">${open ? '⌄' : '›'}</span></button>
        ${open ? `<div class="w-body">${r.body}</div>` : ''}</div>`]);
    }
    if (g.head) parts.push(['foot', `<div class="choices">${g.head}</div>`]);
    renderParts(el, parts, force);
  }
}
async function editCerts(key, change) {
  await loadMods();
  const list = change(splitList(modValue(modInfo('certs'), key)));
  await api('/api/modules/certs', 'PUT', { settings: { [key]: list.join(', ') }, enabled: true });
  await loadMods();
}
$('#watch-list').addEventListener('click', async (e) => {
  const row = e.target.closest('[data-w]');
  if (e.target.closest('[data-w-toggle]')) {
    state.wOpen = state.wOpen === row.dataset.w ? null : row.dataset.w;
    renderWatch(true);
    return;
  }
  const b = e.target.closest('[data-w-del]');
  if (!b || !confirm('Stop watching this?')) return;
  const f = b.closest('form'), kind = f.dataset.wForm, key = f.dataset.key;
  b.disabled = true;
  try {
    if (kind === 'svc') await editList('services', (m) => { delete m[key]; });
    if (kind === 'rtr') { await editList('routers', (m) => { delete m[key]; }); state.status.targets = state.status.targets.filter((x) => x.host !== key || x.kind === 'gateway'); }
    if (kind === 'chk') { await api(`/api/checks/${encodeURIComponent(key)}`, 'DELETE'); state.status.checks = state.status.checks.filter((c) => c.id !== key); }
    if (kind === 'cert' || kind === 'domain') await editCerts(kind === 'cert' ? 'hosts' : 'domains', (l) => l.filter((x) => x !== key));
    state.wOpen = null;
  } catch (err) { alert(err.message); b.disabled = false; }
  renderWatch(true);
});
$('#watch-list').addEventListener('submit', async (e) => {
  const f = e.target.closest('[data-w-form]');
  if (!f) return;
  e.preventDefault();
  const kind = f.dataset.wForm, key = f.dataset.key, label = f.elements.label?.value.trim(), msg = f.querySelector('[data-w-msg]');
  try {
    if (kind === 'svc') await saveSite(label, f.elements.url.value, key);
    if (kind === 'rtr') { await editList('routers', (m) => { m[key] = label; }); const x = state.status.targets.find((y) => y.host === key); if (x) x.name = label; }
    if (kind === 'cert' || kind === 'domain') await editCerts(kind === 'cert' ? 'hosts' : 'domains', (l) => l.map((x) => (x === key ? checkHost(label) : x)));
    state.wOpen = null;
    document.activeElement?.blur?.();
    renderWatch(true);
  } catch (err) { msg.textContent = err.message; }
});
$('#watch-list').addEventListener('change', async (e) => {
  if (!e.target.matches('[data-w-incl]')) return;
  try { await api('/api/modules/certs', 'PUT', { settings: { include_services: e.target.checked }, enabled: true }); } catch (err) { alert(err.message); }
  loadMods();
});
function siteUrl(s) {
  s = s.trim();
  // without http(s): addresses at home usually have no certificate, names on the internet do
  if (!/^https?:\/\//i.test(s)) s = `${/^(\d+\.\d+\.\d+\.\d+|localhost|[^./:]+|[^/:]+\.(local|lan|home))(:\d+)?(\/|$)/i.test(s) ? 'http' : 'https'}://${s}`;
  try { if (!/\s/.test(s) && new URL(s).hostname) return s; } catch { /* below */ }
  throw new Error('That is not a web address. Example: https://example.com');
}
async function saveSite(name, address, old = null) {
  const url = siteUrl(address);
  name = (name || new URL(url).hostname).trim();
  if (name !== old && lists().services[name] !== undefined) throw new Error('There is already one with that name.');
  // keeps its place in the list when it is renamed
  await editList('services', (m) => (old !== null && old in m ? Object.fromEntries(Object.entries(m).map(([k, v]) => (k === old ? [name, url] : [k, v]))) : { ...m, [name]: url }));
  return name;
}
function checkHost(s) {
  s = s.trim();
  if (!s || /[\s,;]/.test(s)) throw new Error('Enter one address at a time.');
  return s;
}
async function installModule(id, say) {
  await api(`/api/modules/${id}/install`, 'POST');
  for (;;) {
    await new Promise((ok) => setTimeout(ok, 500));
    const j = (await api('/api/modules/jobs'))[id];
    if (j?.error) throw new Error(j.error);
    if (!j?.running) break;
    say(`${j.pct}% · ${j.step}`);
  }
  await loadMods();
}
// "+ Add": first what, then only the questions that kind needs.
const ADD_KINDS = [
  ['site', '🌍', 'Website or service', 'Your website, a NAS, a camera system: anything with a web address.'],
  ['device', '💻', 'Device on the network', 'Get an alert when a computer, printer or server stops answering.'],
  ['router', '📶', 'Router or access point', 'Watched all the time, like the main router.'],
  ['cert', '🔒', 'Certificate', 'A warning in good time before the certificate of a site expires.'],
  ['domain', '🌐', 'Domain name', 'A warning before your domain name has to be renewed.'],
  ['cloud', '☁️', 'Cloud service', 'Microsoft 365, GitHub, Cloudflare and others, through StatusGator.'],
];
// A router or access point: watched, and with its login NetMaster can also read it. Which fields is up to the module for that make.
async function addRouter(ip = '') {
  if (!state.mods) await loadMods();
  const mods = routerModules(), name = ip ? routerName(ip) : '', first = ip && makeOf(ip, mods);
  const fields = (m) => m.settings.filter((s) => s.key !== m.device_by && ['text', 'password'].includes(s.type || 'text')).map((s) => `<label class="cfg-row"><span>${esc(s.label)}</span>
    <input type="${s.type === 'password' ? 'password' : 'text'}" data-login="${esc(s.key)}" value="${esc(s.type === 'password' ? '' : s.default ?? '')}" autocomplete="${s.type === 'password' ? 'new-password' : 'off'}"${s.type === 'password' ? ' required' : ''}></label>`).join('')
    + (m.installed_version ? '' : `<p class="muted small"><span>This uses the free module</span> <b>${esc(m.name)}</b><span>. It is installed when you press Add.</span></p>`);
  const dlg = formDialog({ title: 'Router or access point', submit: 'Add', html: `<label class="cfg-row"><span>IP address</span><input type="text" name="ip" placeholder="192.168.1.2" value="${esc(ip)}" autocomplete="off" required inputmode="decimal"></label>
    <label class="cfg-row"><span>Name</span><input type="text" name="label" value="${esc(name === ip ? '' : name)}" autocomplete="off" required maxlength="60"></label>
    ${mods.length ? `<label class="cfg-row"><span>Log in to it</span><select name="make"><option value="">No, only watch that it answers</option>${mods.map((m) => `<option value="${esc(m.id)}"${m === first ? ' selected' : ''}>${esc(m.name)}</option>`).join('')}</select>
      <span class="muted small">With its login NetMaster also shows its log and who uses its Wi-Fi.</span></label>` : ''}<div data-login-box></div><div class="small muted" data-dlg-info></div>`,
    ok: async (f) => {
      const at = f.elements.ip.value.trim(), mid = f.elements.make?.value;
      if (!isIp(at)) throw new Error('Enter an IP address, for example 192.168.1.2.');
      if (mid) {  // first, so that nothing is half added when it fails
        if (!modInfo(mid)?.installed_version) await installModule(mid, (t) => { f.querySelector('[data-dlg-info]').textContent = t; });
        const m = modInfo(mid), settings = { [m.device_by]: at };
        f.querySelectorAll('[data-login]').forEach((i) => { settings[i.dataset.login] = i.value; });
        const had = m.devices?.find((d) => d.settings.find((s) => s.key === m.device_by)?.value === at);
        const id = had ? (await api(`/api/modules/${mid}`, 'PUT', { settings, enabled: true, device: had.id }), had.id) : (await api(`/api/modules/${mid}/devices`, 'POST', { settings })).id;
        state.devOpen[`${mid}/${id}`] = true;
      }
      if (at !== state.status?.router?.host) await editList('routers', (m) => { m[at] = f.elements.label.value.trim(); });
      if (mid) { openSetting(`mod:${mid}`); return; }  // there it shows whether the login works
      state.wOpen = null; showTab('watch', 'watched'); renderWatch(true);
      setTimeout(() => $(`#watch-list [data-w="${CSS.escape(`rtr:${at}`)}"]`)?.scrollIntoView({ behavior: 'smooth', block: 'center' }), 80);
    } });
  const f = dlg.querySelector('form'), make = f.elements.make, box = f.querySelector('[data-login-box]');
  const show = () => { const m = mods.find((x) => x.id === make?.value); box.innerHTML = m ? fields(m) : ''; };
  let chosen = false;
  make?.addEventListener('change', () => { chosen = true; show(); });
  f.elements.ip.addEventListener('change', () => {  // a known make: its login is asked for at once
    const m = !chosen && make && makeOf(f.elements.ip.value.trim(), mods);
    if (m && make.value !== m.id) { make.value = m.id; show(); }
  });
  show();
  if (ip) box.querySelector('input[type=password]')?.focus();
}
function addWatch(kind) {
  const inp = (name, label, ph, attrs = '') => `<label class="cfg-row"><span>${label}</span><input type="text" name="${name}" placeholder="${ph}" autocomplete="off" ${attrs}></label>`;
  const added = (id) => { state.wOpen = null; showTab('watch', 'watched'); renderWatch(true); setTimeout(() => $(`#watch-list [data-w="${CSS.escape(id)}"]`)?.scrollIntoView({ behavior: 'smooth', block: 'center' }), 80); };
  const progress = (f) => (text) => { f.querySelector('[data-dlg-info]').textContent = text; };
  if (!kind) {
    const kinds = ADD_KINDS.filter(([k]) => k !== 'cloud' || !state.mods || modInfo('statusgator'));
    return formDialog({ title: 'What do you want to watch?', submit: '', html: `<div class="add-kinds">${kinds.map(([k, ic, name, help]) => `<button type="button" class="add-kind" data-add="${k}"><span class="ic" aria-hidden="true">${ic}</span><span><b>${name}</b><span class="muted small">${help}</span></span></button>`).join('')}</div>` });
  }
  if (kind === 'site') {
    return formDialog({ title: 'Website or service', submit: 'Add', html: `<p class="muted small">Checked every 30 seconds.</p>${inp('url', 'Address', 'https://example.com', 'required inputmode="url"')}${inp('label', 'Name (optional)', 'My website', 'maxlength="60"')}`,
      ok: async (f) => added(`svc:${await saveSite(f.elements.label.value, f.elements.url.value)}`) });
  }
  if (kind === 'device') {
    const devs = [...state.devices.values()].sort((a, b) => deviceLabel(a).localeCompare(deviceLabel(b)));
    return formDialog({ title: 'Device on the network', submit: 'Add', html: `<label class="cfg-row"><span>Device</span><select name="mac" required><option value="">Choose…</option>${devs.map((d) => `<option value="${esc(d.mac)}">${esc(devName(d.mac))} (${esc(d.ip || '–')})</option>`).join('')}</select></label>
      <label class="cfg-row"><span>Port (optional)</span><input type="number" name="port" min="1" max="65535"><span class="muted small">Leave empty to only check that the device answers. With a port, the service on it is checked, for example 3389 for Remote Desktop.</span></label>`,
      ok: async (f) => {
        const c = await api('/api/checks', 'POST', { mac: f.elements.mac.value, port: Number(f.elements.port.value) || 0 });
        state.status.checks = [...(state.status.checks || []).filter((x) => x.id !== c.id), c];
        added(`chk:${c.id}`);
      } });
  }
  if (kind === 'router') return addRouter();
  const needs = (id, name) => (modInfo(id)?.installed_version || modLive(id) ? '' : `<p class="muted small"><span>This uses the free module</span> <b>${name}</b><span>. It is installed when you press Add.</span></p>`);
  if (kind === 'cert' || kind === 'domain') {
    const cert = kind === 'cert';
    return formDialog({ title: cert ? 'Certificate' : 'Domain name', submit: 'Add', html: `${needs('certs', 'Certificates and domains')}${cert ? inp('label', 'Address', 'nas.local:5001', 'required') : inp('label', 'Domain name', 'example.com', 'required')}
      <div class="muted small">${cert ? 'A name or IP address, with :port when it is not 443.' : 'Only the name itself, without www.'}</div><div class="small muted" data-dlg-info></div>`,
      ok: async (f) => {
        let v = checkHost(f.elements.label.value);
        if (!cert) v = domainLabel(v).toLowerCase().replace(/^www\./, '');
        if (!modInfo('certs')?.installed_version) await installModule('certs', progress(f));
        await editCerts(cert ? 'hosts' : 'domains', (l) => (l.includes(v) ? l : [...l, v]));
        added(`${kind}:${cert ? certLabel(v) : domainLabel(v).toLowerCase()}`);
      } });
  }
  if (modLive('statusgator')) {
    return formDialog({ title: 'Cloud service', submit: '', html: `<p>You choose which cloud services to follow on StatusGator. They show up here by themselves within an hour.</p>
      <p><a href="https://statusgator.com" target="_blank" rel="noopener">statusgator.com</a></p>` });
  }
  return formDialog({ title: 'Cloud service', submit: 'Add', html: `${needs('statusgator', 'StatusGator')}<ol class="small"><li><span>Create a free account on</span> <a href="https://statusgator.com" target="_blank" rel="noopener">statusgator.com</a><span>. It covers three services.</span></li>
      <li>Choose the cloud services you want to follow.</li><li>Create an API token there and paste it here.</li></ol>
    <label class="cfg-row"><span>API token</span><input type="password" name="token" autocomplete="off" required></label><div class="small muted" data-dlg-info></div>`,
    ok: async (f) => {
      if (!modInfo('statusgator')?.installed_version) await installModule('statusgator', progress(f));
      await api('/api/modules/statusgator', 'PUT', { settings: { token: f.elements.token.value }, enabled: true });
      await loadMods();
      showTab('watch', 'watched');
    } });
}
$('#watch-add').addEventListener('click', () => addWatch());
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-add]');
  if (!b) return;
  b.closest('dialog')?.close();
  addWatch(b.dataset.add);
});

// ---------- settings: one page at a time (on a phone: the list, then the page) ----------
const narrow = matchMedia('(max-width: 760px)');
state.setPage = store.get('nm-set', null);
function openSetting(id) {
  state.setPage = id === 'push' ? 'notif' : id;
  showTab('settings');
  window.scrollTo({ top: 0 });
}
function showSetPage() {
  let id = state.setPage;
  const mod = id?.startsWith('mod:') ? id.slice(4) : null, m = mod && state.mods?.modules.find((x) => x.id === mod);
  if (id && (mod ? state.mods && !m?.installed_version && !state.mods.jobs?.[mod]?.running : !$(`.set-page[data-set="${CSS.escape(id)}"]`))) id = state.setPage = mod ? 'modules' : null;
  if (!id && !narrow.matches) id = 'updates';
  const wrap = $('#set-wrap'), page = id?.startsWith('mod:') ? 'modules' : id;
  wrap.classList.toggle('at-page', !!id);
  $$('.set-page').forEach((p) => { p.hidden = p.dataset.set !== page; });
  const home = $('#mod-home'), one = id?.startsWith('mod:') ? id.slice(4) : '';
  if (one) home.dataset.one = one; else delete home.dataset.one;
  home.closest('.set-page').classList.toggle('one-mod', !!one);
  $$('#mod-panel > .mod').forEach((c) => c.classList.toggle('is-one', c.dataset.mod === one));
  const cfg = one && $(`#mod-panel > .mod[data-mod="${CSS.escape(one)}"] .mod-cfg`);
  if (cfg) cfg.open = true;  // a module's own page is its settings: never folded there
  $$('#set-wrap [data-set-go]').forEach((b) => b.setAttribute('aria-current', b.dataset.setGo === id ? 'page' : 'false'));
  store.set('nm-set', state.setPage);
}
narrow.addEventListener('change', () => { if (!$('#tab-settings').hidden) showSetPage(); });
// The installed modules in the menu, each with a dot for how it is doing.
function renderSetMods() {
  const mods = (state.mods?.modules || []).filter((m) => m.installed_version);
  const html = mods.length ? `<div class="set-h muted small">Your modules</div>${mods.map((m) => {
    const live = (state.status?.modules || []).find((x) => x.id === m.id), on = live ? live.enabled : m.enabled;
    return `<button type="button" data-set-go="mod:${esc(m.id)}"><span class="set-name"><i class="sdot ${!on ? '' : live?.last_error ? 'down' : live?.last_ok ? 'up' : ''}"></i><span>${esc(m.name)}</span>${on ? '' : '<span class="muted small">off</span>'}</span></button>`;
  }).join('')}` : '';
  const box = $('#set-mods');
  if (box.nmHtml === html) return;
  box.innerHTML = html; box.nmHtml = html;
  showSetPage();
}
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-set-go]');
  if (b) { state.setPage = b.dataset.setGo; if (state.setPage === 'modules') state.modQuery = ''; showSetPage(); window.scrollTo({ top: 0 }); }
  if (e.target.closest('#set-back')) { state.setPage = null; showSetPage(); window.scrollTo({ top: 0 }); }
});
function row(k, v, act = '') {
  return `<div class="row"><span class="k">${k}</span><span class="v">${v}</span><span class="act">${act}</span></div>`;
}
async function renderAdgRules() {
  const el = $('#adg-rules'), dns = state.status?.dnsfilter;
  const devs = [...(state.devices?.values() || [])].filter((d) => d.ip).sort((a, b) => deviceLabel(a).localeCompare(deviceLabel(b)));
  renderParts($('#adg-add'), dns?.enabled && dns.can_edit_rules ? [['f', `<form id="adg-form" class="adg-form"><input type="text" name="domain" placeholder="example.com" aria-label="Site" autocomplete="off" required>
    <select name="action" aria-label="Block or allow"><option value="block">Block</option><option value="allow">Allow</option></select>
    <select name="mac" aria-label="For"><option value="">all devices</option>${devs.map((d) => `<option value="${esc(d.mac)}">${esc(devName(d.mac))}</option>`).join('')}</select>
    <button type="submit" class="ghost">Add</button></form>`]] : []);
  if (!dns?.enabled) { el.innerHTML = '<div class="muted small">With a DNS filter such as AdGuard Home you can block sites for the whole home or for one device. <button type="button" class="link small" data-go="modules:dns">Install a DNS filter module</button></div>'; return; }
  try {
    const { rules } = await api('/api/dnsfilter/rules');
    const nice = (r) => { const m = r.match(/^(@@)?\|\|([^^$]+)\^?(?:\$(.*))?$/); if (m) m[3] = (m[3] || '').match(/client='([^']+)'/)?.[1]; return m ? `${m[1] ? '<span class="ok-text">Allow</span>' : '<span class="bad-text">Block</span>'} <span class="mono">${esc(m[2])}</span>${m[3] ? ` <span class="muted">for ${esc(devName([...state.devices.values()].find((d) => d.ip === m[3])?.mac || m[3]))}</span>` : ' <span class="muted">for all devices</span>'}` : `<span class="mono">${esc(r)}</span>`; };
    el.innerHTML = rules.length ? `<ul class="adg-rules">${rules.map((r) => `<li><span>${nice(r)}</span><button class="link small" data-rule="${esc(r)}" title="Remove this rule">remove</button></li>`).join('')}</ul>`
      : '<div class="muted small">No rules yet. Add one here, or open a device and choose "filter" next to a site it contacts.</div>';
  } catch (err) { el.innerHTML = `<div class="danger-text small">${esc(err.message)}</div>`; }
}
$('#adg-rules').addEventListener('click', async (e) => {
  const b = e.target.closest('[data-rule]');
  if (!b || !confirm('Remove this rule?')) return;
  try { await api('/api/dnsfilter/rules/remove', 'POST', { rule: b.dataset.rule }); } catch (err) { alert(err.message); }
  renderAdgRules();
});
$('#adg-add').addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = e.target, b = f.querySelector('button');
  let domain = f.elements.domain.value.trim().toLowerCase();
  try { domain = new URL(domain.includes('://') ? domain : `https://${domain}`).hostname; } catch { /* the server says what is wrong */ }
  b.disabled = true;
  try {
    await api('/api/dnsfilter/rules', 'POST', { domain, action: f.elements.action.value, mac: f.elements.mac.value || null });
    f.reset();
  } catch (err) { alert(err.message); }
  b.disabled = false;
  renderAdgRules();
});

function renderSettings() {
  renderPushPanel();
  loadHaPhones();
  renderNotifPrefs();
  renderModules();
  renderConfig();
  renderAccount();
  renderApiKeys();
  renderSetMods();
  showSetPage();
}

// ---------- modules ----------
function modSettingInput(m, s, dev = '') {
  const id = `mod-${m.id}-${dev ? `${dev}-` : ''}${s.key}`, help = s.help ? `<div class="muted small">${esc(s.help)}</div>` : '';
  let input;
  if (s.type === 'bool') input = `<input type="checkbox" class="switch" id="${id}" data-key="${esc(s.key)}" ${s.value ? 'checked' : ''}>`;
  else if (s.type === 'password') input = `<input type="password" id="${id}" data-key="${esc(s.key)}" autocomplete="new-password" placeholder="${s.is_set ? '•••••• (saved, leave empty to keep)' : ''}">`;
  else if (s.type === 'select') input = `<select id="${id}" data-key="${esc(s.key)}">${(s.options || []).map((o) =>
    `<option value="${esc(o.value)}"${String(s.value) === o.value ? ' selected' : ''}>${esc(o.label)}</option>`).join('')}</select>`;
  else input = `<input type="${s.type === 'number' ? 'number' : 'text'}" id="${id}" data-key="${esc(s.key)}" value="${esc(s.value ?? '')}">`;
  return `<div class="cfg-row"><label for="${id}">${esc(s.label || s.key)}</label>${input}${help}</div>`;
}
function modJob(m) {
  const j = state.mods?.jobs?.[m.id];
  if (j?.running) return `<div class="mod-job"><div class="bar"><span style="width:${j.pct}%"></span></div><div class="small muted">${j.pct}% · ${esc(j.step)}</div></div>`;
  if (j?.error) return `<div class="small danger-text">Installation failed: ${esc(j.error)}</div>`;
  return '';
}
// Modules for routers, servers and so on can have several: a list on the module's own page, each with its own settings.
const devState = (d, on) => (!on ? '' : d?.last_error ? 'down' : d?.last_ok ? 'up' : '');
const stateLine = (x) => (x?.last_error ? `<span class="danger-text">${esc(x.last_error)}</span>`
  : x?.last_ok ? `<span class="ok-text">working · ${fmtAgo(x.last_ok)} ago</span>` : '<span class="muted">starting…</span>');
const modDevices = (m) => { const live = (state.status?.modules || []).find((x) => x.id === m.id); return { live, on: live ? live.enabled : m.enabled, list: live?.devices || [] }; };
function modDevHead(m, d) {
  const { on, list } = modDevices(m), x = list.find((y) => y.id === d.id), name = x?.name || d.name;
  return `<i class="sdot ${devState(x, on)}"></i><b translate="no">${esc(name)}</b>${x?.host && x.host !== name ? ` <span class="muted small mono">${esc(x.host)}</span>` : ''}<span class="small mod-dev-st">${on ? stateLine(x) : '<span class="muted">off</span>'}</span>`;
}
function modDevForm(m, d) {
  const isNew = !d, host = isNew && state.devNew?.mid === m.id ? state.devNew.host : '';
  const fields = (d ? d.settings : m.settings).map((s) => (isNew && s.key === m.device_by ? { ...s, value: host || '', help: '' } : s));
  return `<form data-mod-form="${esc(m.id)}" data-dev="${esc(d?.id ?? 'new')}">${fields.map((s) => modSettingInput(m, s, d?.id ?? 'new')).join('')}
    <div class="cfg-actions"><button type="submit">${isNew ? 'Add' : 'Save'}</button>${isNew ? `<button type="button" class="ghost" data-dev-cancel>Cancel</button>`
      : m.devices.length > 1 ? `<button type="button" class="ghost danger-text" data-dev-remove="${esc(d.id)}">Remove from the list</button>` : ''}</div></form>`;
}
function modDevicesHtml(m) {
  const only = m.devices.length === 1;
  return `<div class="mod-devs" data-mod-devs="${esc(m.id)}">${m.devices.map((d) => `<details class="mod-dev" data-dev-id="${esc(d.id)}"${(state.devOpen[`${m.id}/${d.id}`] ?? only) ? ' open' : ''}><summary data-dev-head>${modDevHead(m, d)}</summary>${modDevForm(m, d)}</details>`).join('')}
    ${state.devNew?.mid === m.id ? `<div class="mod-dev is-new"><b>${esc(m.add_label)}</b>${modDevForm(m, null)}</div>` : `<button type="button" class="ghost" data-dev-add="${esc(m.id)}">+ <span>${esc(m.add_label)}</span></button>`}</div>`;
}
state.devOpen = {};    // "module/device" → is it unfolded
state.devNew = null;   // {mid, host}: the empty form for one more
function openModDevice(mid, host) {
  const d = (state.status?.modules || []).find((m) => m.id === mid)?.devices?.find((x) => x.host === host);
  if (d) state.devOpen[`${mid}/${d.id}`] = true;
}
document.addEventListener('toggle', (e) => {
  const d = e.target.closest?.('.mod-dev[data-dev-id]');
  if (d && e.target === d) state.devOpen[`${d.closest('[data-mod-devs]').dataset.modDevs}/${d.dataset.devId}`] = d.open;
}, true);
document.addEventListener('click', async (e) => {
  const add = e.target.closest('[data-dev-add]'), rm = e.target.closest('[data-dev-remove]');
  if (add) { state.devNew = { mid: add.dataset.devAdd, host: '' }; await renderModules(); $('.mod-dev.is-new input')?.focus(); return; }
  if (e.target.closest('[data-dev-cancel]')) { state.devNew = null; renderModules(); return; }
  if (!rm) return;
  const mid = rm.closest('[data-mod-form]').dataset.modForm, name = rm.closest('.mod-dev').querySelector('summary b').textContent;
  if (!confirm(`${window.i18n?.t('Remove from the list') || 'Remove from the list'}: ${name}?`)) return;
  rm.disabled = true;
  try { await api(`/api/modules/${mid}/devices/${encodeURIComponent(rm.dataset.devRemove)}/remove`, 'POST'); } catch (err) { alert(err.message); }
  renderModules();
});
// What is typed but not saved stays when the list is drawn again.
const unsaved = (root) => [...root.querySelectorAll('[data-mod-form] [data-key]')].filter((i) => i.id && (i.type === 'checkbox' ? i.checked !== i.defaultChecked
  : i.tagName === 'SELECT' ? ![...i.options].some((o) => o.selected && o.defaultSelected) && i.selectedIndex > 0 : i.value !== i.defaultValue)).map((i) => [i.id, i.type === 'checkbox' ? i.checked : i.value]);
function putBack(list) {
  for (const [id, v] of list) { const i = document.getElementById(id); if (i) { if (i.type === 'checkbox') i.checked = v; else i.value = v; } }
}
// A module's state line. Updated in place on every status message, so it is always current.
function modStatus(m) {
  const live = (state.status?.modules || []).find((x) => x.id === m.id);
  const enabled = live ? live.enabled : m.enabled;
  const line = !m.installed_version ? '' : !enabled ? '<span class="muted">off</span>'
    : live?.devices?.length > 1 ? `<div class="mod-dev-list">${live.devices.map((d) => `<div><b translate="no">${esc(d.name)}</b> ${stateLine(d)}</div>`).join('')}</div>` : stateLine(live);
  // What is measured is shown on the pages, never here. Only what is needed to set the module up ("setup": true).
  const rows = enabled ? (live?.rows || []).filter((r) => r.setup) : [];
  return line + (rows.length ? modRowsHtml(rows) : '');
}
function updateModStatus() {
  for (const m of state.mods?.modules || []) {
    const el = document.querySelector(`#mod-panel [data-mod-st="${m.id}"]`);
    if (!el) continue;
    const html = modStatus(m);
    if (el.dataset.html !== html) { el.innerHTML = html; el.dataset.html = html; }
    for (const d of m.devices || []) {
      const h = document.querySelector(`[data-mod-devs="${m.id}"] [data-dev-id="${d.id}"] > [data-dev-head]`);
      if (h) redrawBox(h, modDevHead(m, d));
    }
  }
  renderSetMods();
}
// What a module adds, in the user's words. Modules may use words of their own in "provides"; those are shown as they are.
const PROVIDES = { router: 'Routers', wifi: 'Wi-Fi', wifi_scan: 'Wi-Fi', logs: 'Router logs', dns: 'DNS filter', smart_home: 'Smart home', zigbee: 'Zigbee', service: 'Services' };
function modHtml(m) {
  const busy = state.mods?.jobs?.[m.id]?.running;
  const st = modStatus(m);
  const tags = [...new Set(m.provides.map((p) => PROVIDES[p] || p)), ...(!m.installed_version && m.requires.length ? [`needs ${m.requires.join(', ')}`] : []), ...(m.needs_netmaster ? [`needs NetMaster ${m.needs_netmaster}`] : [])].map((t) => `<span class="tag">${esc(t)}</span>`).join('');
  const head = `<div class="mod-head"><b>${esc(m.name)}</b> <span class="muted small">${esc(m.installed_version || m.available_version || '')}${m.author ? ` · ${esc(m.author)}` : ''}</span>
    ${m.installed_version ? `<input type="checkbox" class="switch" title="On/off" data-mod-toggle="${esc(m.id)}" ${m.enabled ? 'checked' : ''}>` : ''}</div>`;
  const cardActs = (m.actions || []).filter((a) => !a.panel_only);
  const acts = m.installed_version && m.enabled && cardActs.length ? `<div class="mod-acts">${cardActs.map((a) => `<div class="mod-act" data-mod-act="${esc(m.id)}" data-act-id="${esc(a.id)}" data-act-dev="${esc(a.device ?? '')}">
      ${a.options?.length ? `<select aria-label="${esc(a.label)}">${a.options.map((o) => `<option value="${esc(o.value)}">${esc(o.label)}</option>`).join('')}</select>` : ''}
      <button type="button" class="ghost small"><span>${esc(a.label)}</span>${a.device_name ? ` <span translate="no">· ${esc(a.device_name)}</span>` : ''}</button>${a.help ? `<div class="muted small">${esc(a.help)}</div>` : ''}<div class="small" data-act-msg></div></div>`).join('')}</div>` : '';
  const body = m.installed_version
    ? `${acts}<details class="mod-cfg"${state.modOpen === m.id || state.setPage === `mod:${m.id}` ? ' open' : ''}><summary class="small">Settings</summary><div class="mod-own" data-mod-own="${esc(m.id)}"></div>${m.devices ? `${modDevicesHtml(m)}<div>` : `<form data-mod-form="${esc(m.id)}">${m.settings.map((s) => modSettingInput(m, s)).join('')}`}
        <div class="cfg-actions">${m.devices ? '' : '<button type="submit">Save</button>'}${m.update && !busy ? `<button type="button" class="ghost" data-mod-install="${esc(m.id)}">Update to ${esc(m.available_version)}</button>` : ''}
        <button type="button" class="ghost danger-text" data-mod-remove="${esc(m.id)}">Uninstall</button></div>${m.devices ? '</div>' : '</form>'}</details>`
    : busy || m.needs_netmaster ? '' : `<button class="ghost" data-mod-install="${esc(m.id)}">Install</button>`;
  const page = m.installed_version ? `<button type="button" class="ghost small mod-page" data-set-go="mod:${esc(m.id)}">Settings</button>` : '';
  return `<div class="mod" data-mod="${esc(m.id)}">${head}<div class="muted small">${esc(m.description_i18n?.[window.i18n?.lang] || m.description)}</div><div class="tags">${tags}</div><div class="small" data-mod-st="${esc(m.id)}">${st}</div>${modJob(m)}${page}${body}</div>`;
}
async function renderModules(refresh = false) {
  const el = $('#mod-panel');
  if (!el) return;
  try { state.mods = await api(`/api/modules${refresh ? '?refresh=1' : ''}`); } catch (err) { el.innerHTML = `<div class="danger-text small">${esc(err.message)}</div>`; return; }
  const q = (state.modQuery || '').toLowerCase(), mods = state.mods.modules;
  const match = (m) => !q || `${m.name} ${m.description} ${m.description_i18n?.[window.i18n?.lang] || ''} ${m.provides.join(' ')}`.toLowerCase().includes(q);
  const inst = mods.filter((m) => m.installed_version), avail = mods.filter((m) => !m.installed_version && match(m));
  const typed = unsaved(el);
  el.innerHTML = `<h3 class="sub-h mod-h">Installed</h3>${inst.length ? inst.map(modHtml).join('') : '<div class="muted small">No modules installed yet. Pick the ones for your routers and services below.</div>'}
    <h3 class="sub-h mod-market"><span>Marketplace</span> <input type="search" id="mod-search" placeholder="Search modules" value="${esc(state.modQuery || '')}"> <button class="ghost small" id="mod-refresh">Refresh</button></h3>
    ${state.mods.source_error ? `<div class="small danger-text">${esc(state.mods.source_error)}</div>` : ''}
    ${avail.length ? avail.map(modHtml).join('') : `<div class="muted small">${q ? 'No module matches.' : 'Everything in the marketplace is installed.'}</div>`}
    <div class="muted small mod-about">Modules add support for specific routers and services, and anyone can write one (see the modules folder on GitHub). Only install modules you trust: they run with the same rights as NetMaster. Source: <span class="mono">${esc(state.mods.source)}</span></div>`;
  putBack(typed);
  for (const m of inst) mpSettings(m.id);
  renderSetMods();
  showSetPage();
  if (Object.values(state.mods.jobs || {}).some((j) => j.running)) setTimeout(pollJobs, 500);
}
async function pollJobs() {
  try { state.mods.jobs = await api('/api/modules/jobs'); } catch { return; }
  const running = Object.values(state.mods.jobs).some((j) => j.running);
  if (!running) {
    const id = state.modOpen, job = state.mods.jobs[id];
    await renderModules();
    if (id && job && !job.error && $('#mod-home').contains($('#mod-panel')) && !$('#tab-settings').hidden) { state.modOpen = null; openSetting(`mod:${id}`); }  // just installed: its settings
    return;
  }
  for (const m of state.mods.modules) {
    const card = document.querySelector(`#mod-panel [data-mod="${m.id}"]`);
    const j = state.mods.jobs[m.id];
    if (card && j?.running) {
      let box = card.querySelector('.mod-job');
      if (!box) { card.querySelector('[data-mod-install]')?.remove(); box = document.createElement('div'); box.className = 'mod-job'; card.append(box); }
      box.innerHTML = `<div class="bar"><span style="width:${j.pct}%"></span></div><div class="small muted">${j.pct}% · ${esc(j.step)}</div>`;
    }
  }
  setTimeout(pollJobs, 500);
}
document.addEventListener('input', (e) => {
  if (e.target.id !== 'mod-search') return;
  state.modQuery = e.target.value;
  clearTimeout(state.modSearchT);
  state.modSearchT = setTimeout(async () => { await renderModules(); const i = $('#mod-search'); i.focus(); i.setSelectionRange(i.value.length, i.value.length); }, 250);
});
document.addEventListener('click', async (e) => {
  if (e.target.id === 'mod-refresh') { renderModules(true); return; }
  const b = e.target.closest('[data-mod-install],[data-mod-remove]');
  if (!b || !$('#mod-panel').contains(b)) return;
  const id = b.dataset.modInstall || b.dataset.modRemove;
  if (b.dataset.modRemove) {
    if (!confirm('Uninstall this module? Its settings are removed too.')) return;
    try { await api(`/api/modules/${id}/uninstall`, 'POST'); } catch (err) { alert(err.message); }
    renderModules();
    return;
  }
  b.disabled = true;
  state.modOpen = id;
  try { await api(`/api/modules/${id}/install`, 'POST'); } catch (err) { alert(err.message); }
  pollJobs();
});
// Module buttons ("actions" in module.json)
document.addEventListener('click', async (e) => {
  const b = e.target.closest('.mod-act button');
  if (!b || !$('#mod-panel').contains(b)) return;
  const box = b.closest('.mod-act'), msg = box.querySelector('[data-act-msg]');
  b.disabled = true;
  msg.className = 'small muted'; msg.innerHTML = '<span class="spinner"></span> <span>Working…</span>';
  try {
    const r = await api(`/api/modules/${box.dataset.modAct}/action/${box.dataset.actId}`, 'POST', { value: box.querySelector('select')?.value ?? null, device: box.dataset.actDev || null });
    msg.className = 'small ok-text'; msg.textContent = r.message;
  } catch (err) { msg.className = 'small danger-text'; msg.textContent = err.message; }
  b.disabled = false;
});
document.addEventListener('change', async (e) => {
  const t = e.target.closest('[data-mod-toggle]');
  if (!t) return;
  try { await api(`/api/modules/${t.dataset.modToggle}`, 'PUT', { enabled: t.checked }); } catch (err) { alert(err.message); }
  setTimeout(renderModules, 800);
});
document.addEventListener('submit', async (e) => {
  const f = e.target.closest('[data-mod-form]');
  if (!f) return;
  e.preventDefault();
  const settings = {};
  f.querySelectorAll('[data-key]').forEach((i) => { settings[i.dataset.key] = i.type === 'checkbox' ? i.checked : i.value; });
  const mid = f.dataset.modForm, dev = f.dataset.dev;
  try {
    if (dev === 'new') {
      const r = await api(`/api/modules/${mid}/devices`, 'POST', { settings });
      state.devNew = null;
      state.devOpen[`${mid}/${r.id}`] = false;
    } else await api(`/api/modules/${mid}`, 'PUT', { settings, enabled: true, ...(dev ? { device: dev } : {}) });
  } catch (err) { alert(err.message); return; }
  f.reset();  // saved: nothing here is waiting any more
  state.modOpen = null;
  if (dev) { renderModules(); return; }
  setTimeout(renderModules, 1500);
});

// ---------- general settings ----------
function cfgInput(f) {
  const id = `cfg-${f.key}`;
  if (f.type === 'map') {
    const rows = Object.entries(f.value || {}).concat([['', '']]);
    return `<div class="cfg-map" data-cfg="${f.key}" data-type="map">${rows.map(([k, v]) => `<div class="cfg-pair">
      <input placeholder="${esc(f.key_label || 'Key')}" value="${esc(k)}"><input placeholder="${esc(f.value_label || 'Value')}" value="${esc(v)}"></div>`).join('')}
      <button type="button" class="ghost small" data-cfg-add>+ Add</button></div>`;
  }
  const v = f.type === 'list' || f.type === 'ports' ? (f.value || []).join(', ') : f.value ?? '';
  return `<input id="${id}" data-cfg="${f.key}" data-type="${f.type}" type="${f.type === 'int' || f.type === 'float' ? 'number' : 'text'}" step="any" value="${esc(v)}">`;
}
// Two groups under Settings. Lists of things to watch, trust or protect are edited next to the thing instead (see lists()).
const CFG_GROUPS = { network: ['Network', 'Thresholds'], server: ['Server', 'Storage'] };
const CFG_ELSEWHERE = ['routers', 'services', 'protect', 'expected_public_ports', 'dhcp_servers'];
async function renderConfig() {
  let view;
  try { view = await api('/api/settings'); } catch (err) { $('#cfg-network').innerHTML = `<div class="danger-text small">${esc(err.message)}</div>`; return; }
  const fields = view.fields.filter((f) => !CFG_ELSEWHERE.includes(f.key));
  for (const [id, secs] of Object.entries(CFG_GROUPS)) {
    $(`#cfg-${id}`).innerHTML = `<form class="cfg-form">${secs.map((sec) => `<section class="cfg-sec"><h3 class="sub-h">${esc(sec === 'Thresholds' ? 'Limits and how often' : sec)}</h3><div class="cfg-grid">
      ${fields.filter((f) => f.section === sec).map((f) => `<div class="cfg-row"><label for="cfg-${f.key}">${esc(f.label)}${f.restart ? ' <span class="muted small">(restart)</span>' : ''}</label>
        ${cfgInput(f)}${f.help ? `<div class="muted small">${esc(f.help)}</div>` : ''}</div>`).join('')}</div></section>`).join('')}
      <div class="cfg-actions"><button type="submit">Save</button><span class="cfg-msg small"></span></div></form>${id === 'network' ? `<div class="muted small moved"><span>Looking for something else?</span>
        <button type="button" class="link small" data-go="watch:">Sites and services to watch</button> · <button type="button" class="link small" data-go="devices">Routers and protected devices</button> · <button type="button" class="link small" data-go="security">Allowed ports and DHCP servers</button></div>` : ''}`;
  }
}
document.addEventListener('click', (e) => {
  const b = e.target.closest('[data-cfg-add]');
  if (!b) return;
  const pair = b.previousElementSibling.cloneNode(true);
  pair.querySelectorAll('input').forEach((i) => { i.value = ''; });
  b.before(pair);
});
document.addEventListener('submit', async (e) => {
  if (!e.target.matches('.cfg-form')) return;
  e.preventDefault();
  const body = {};
  e.target.querySelectorAll('[data-cfg]').forEach((i) => {
    const t = i.dataset.type;
    if (t === 'map') {
      body[i.dataset.cfg] = Object.fromEntries([...i.querySelectorAll('.cfg-pair')].map((p) => [...p.querySelectorAll('input')].map((x) => x.value.trim())).filter(([k]) => k));
    } else if (t === 'list' || t === 'ports') body[i.dataset.cfg] = i.value.split(',').map((x) => x.trim()).filter(Boolean);
    else body[i.dataset.cfg] = i.value;
  });
  const msg = e.target.querySelector('.cfg-msg');
  try {
    const r = await api('/api/settings', 'PUT', body);
    if (r.restart_needed && confirm('Some changes need a restart of NetMaster. Restart now?')) {
      await api('/api/restart', 'POST');
      msg.textContent = 'Restarting…';
      setTimeout(() => location.reload(), 8000);
      return;
    }
    msg.textContent = 'Saved.';
    msg.className = 'cfg-msg small ok-text';
  } catch (err) { msg.textContent = err.message; msg.className = 'cfg-msg small danger-text'; }
});

// ---------- which notifications you get ----------
const typeKey = (t) => t.replace(/\d+(?:[.,]\d+)?(?:\s*(?:ms|s|min|h|d|%|Mbit\/s|kbit\/s))?/g, '#').replace(/#(?:\s+#)+/g, '#').trim();
const IPV4 = /^\d+\.\d+\.\d+\.\d+$/, MAC = /^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/;
// The device an event is about (its MAC when known), or '' when the event is not about one device.
function evDevice(e) {
  const src = (e.source || '').toLowerCase();
  if (MAC.test(src)) return src;
  if (!IPV4.test(src)) return '';
  for (const d of state.devices?.values() || []) if (d.ip === src) return d.mac;
  return src;
}
const evIds = (e) => { const d = evDevice(e), x = state.devices?.get(d); return new Set([d, (e.source || '').toLowerCase(), x?.ip].filter(Boolean)); };
const typeInfo = (id) => state.notif?.types?.find((t) => t.id === id);
const devLabel = (id) => (MAC.test(id) ? devName(id) : id);
const shortTitle = (k) => k.replace(/#/g, '…');
function ruleText(r) {
  const t = r.type && (typeInfo(r.type)?.label || r.type), d = r.device && devLabel(r.device);
  if (r.title) return `Only "${shortTitle(r.title)}"${d ? ` from ${d}` : ''}`;
  if (t && d) return `"${t}" from ${d}`;
  if (d) return `Everything from ${d}`;
  return t ? `"${t}" from every device` : '?';
}
// Why an event gives no notification: a matching mute rule, or its whole type turned off. null = it does notify.
function muteRules(e) {
  const key = typeKey(e.title);
  let ids = null;
  return (state.notif?.muted || []).filter((r) => (!r.title || r.title === key) && (!r.type || r.type === e.ntype)
    && (!r.device || (ids ||= evIds(e)).has(r.device)));
}
// How wide a mute is, shown with its own icon, colour and word so it is clear without hovering.
const MUTE_LEVELS = {
  one: { icon: '🔕', label: 'Only this' },          // one kind of message (rule with title)
  devtype: { icon: '📱', label: 'Kind on device' }, // one notification type from one device
  device: { icon: '📵', label: 'Whole device' },    // everything from one device
  type: { icon: '🚫', label: 'Whole type' },        // a notification type from every device
};
const ruleLevel = (r) => (r.off || (r.type && !r.device && !r.title) ? 'type' : r.title ? 'one' : r.type ? 'devtype' : 'device');
const levelBadge = (lvl) => `<span class="mute-lvl lvl-${lvl}">${MUTE_LEVELS[lvl].icon} <span>${MUTE_LEVELS[lvl].label}</span></span>`;
function muteReason(e) {
  if (!state.notif) return null;
  if (e.ntype && typeInfo(e.ntype)?.on === false) return { off: e.ntype, level: 'type', text: `"${typeInfo(e.ntype).label}" is turned off` };
  const rules = muteRules(e);
  if (!rules.length) return null;
  // the widest matching rule decides the mark; turning on again removes all matching rules
  const order = ['type', 'device', 'devtype', 'one'], level = order.find((l) => rules.some((r) => ruleLevel(r) === l));
  const main = rules.find((r) => ruleLevel(r) === level);
  return { rules, level, text: ruleText(main) };
}
function muteMark(e) {
  const why = muteReason(e);
  return why
    ? ` <button class="link ev-mute is-muted lvl-${why.level}" data-unmute-ev="${e.id}" title="No notifications: ${esc(why.text)}. Tap to turn on again." aria-label="Notifications off: ${esc(why.text)}. Turn on again">${MUTE_LEVELS[why.level].icon} <span>${MUTE_LEVELS[why.level].label}</span></button>`
    : ` <button class="link ev-mute" data-mute-ev="${e.id}" title="Notifications on. Tap to stop notifications like this…" aria-label="Stop notifications like this">🔔</button>`;
}
const NOTIF_ORDER = ['Internet', 'Routers and access points', 'Devices', 'Websites and services', 'Security', 'NetMaster'];
const NOTIF_ICONS = { Internet: '🌐', 'Routers and access points': '📡', Devices: '💻', 'Websites and services': '🗄️', Security: '🛡️', NetMaster: '⚙️' };
const notifOpen = new Set();
function notifState(ts) {
  const on = ts.filter((t) => t.on).length;
  return `<span class="nt-state ${on === ts.length ? 'all' : on ? 'some' : 'none'}">${on === ts.length ? 'All on' : on ? `${on} of ${ts.length} on` : 'Off'}</span>`;
}
async function renderNotifPrefs() {
  const el = $('#notif-prefs');
  try { state.notif = await api('/api/push/prefs'); } catch (err) { el.innerHTML = `<div class="danger-text small">${esc(err.message)}</div>`; return; }
  const p = state.notif;
  const place = (g) => { const i = NOTIF_ORDER.indexOf(g); return i < 0 ? NOTIF_ORDER.length - 1.5 : i; };  // module groups come before NetMaster
  const groups = [...new Set(p.types.map((t) => t.group))].sort((a, b) => place(a) - place(b));
  const fold = (id, icon, name, sub, st, body) => `<details class="nt-group" data-nt="${esc(id)}"${notifOpen.has(id) ? ' open' : ''}>
    <summary><span class="nt-icon" aria-hidden="true">${icon}</span><span class="nt-name"><b>${esc(name)}</b><span class="muted small nt-sub">${sub}</span></span>${st}</summary>${body}</details>`;
  const typeRow = (t) => {
    const except = p.muted.filter((r) => r.type === t.id && r.device);
    return `<li class="nt-row${t.on ? '' : ' nt-off'}"><label class="switch-row"><span><b>${esc(t.label)}</b><span class="muted small">${esc(t.desc)}</span></span>
        <input type="checkbox" class="switch" data-type="${esc(t.id)}" ${t.on ? 'checked' : ''} aria-label="${esc(t.label)}"></label>
      ${except.length ? `<div class="small nt-except">🔕 <span>Muted for</span> ${except.map((r) => esc(devLabel(r.device))).join(', ')}</div>` : ''}
      ${t.n ? `<details class="small muted nt-seen" data-nt="seen:${esc(t.id)}"${notifOpen.has(`seen:${t.id}`) ? ' open' : ''}><summary>${t.n}× last 30 days · latest ${fmtAgo(t.last)} ago</summary><div>${esc(t.example || '')}</div></details>` : ''}</li>`;
  };
  const muted = p.muted.length ? fold('muted', '🔕', 'Muted devices and messages', '<span>Muted with 🔕 on an event</span>', `<span class="nt-state some">${p.muted.length}</span>`,
    `<ul class="nt-list">${p.muted.map((r, i) => `<li class="nt-row nt-mute"><span>${levelBadge(ruleLevel(r))} <span>${esc(ruleText(r))}</span></span><button class="ghost small" data-unmute="${i}">Turn on again</button></li>`).join('')}</ul>`) : '';
  el.innerHTML = `<div class="nt-groups">${muted}${groups.map((g) => {
    const ts = p.types.filter((t) => t.group === g);
    return fold(g, NOTIF_ICONS[g] || '🧩', g, ts.map((t) => `<span>${esc(t.label)}</span>`).join(' · '), notifState(ts), `<ul class="nt-list">${ts.map(typeRow).join('')}</ul>`);
  }).join('')}</div>
    <div class="muted small nt-foot"><span>What is off is still logged under Monitoring → Events.</span> <span>To mute just one device or one message, tap 🔔 on an event.</span></div>`;
}
$('#notif-prefs').addEventListener('toggle', (e) => {  // remembers what is open when the list is drawn again
  const id = e.target.dataset?.nt;
  if (id) notifOpen[e.target.open ? 'add' : 'delete'](id);
}, true);
$('#notif-prefs').addEventListener('change', async (e) => {
  const c = e.target.closest('input[data-type]');
  if (!c) return;
  try { await api('/api/push/prefs', 'PUT', { types: { [c.dataset.type]: c.checked } }); } catch (err) { alert(err.message); c.checked = !c.checked; }
  if (state.notif) typeInfo(c.dataset.type).on = c.checked;
  c.closest('.nt-row').classList.toggle('nt-off', !c.checked);
  const grp = typeInfo(c.dataset.type).group;
  c.closest('.nt-group').querySelector('.nt-state').outerHTML = notifState(state.notif.types.filter((t) => t.group === grp));
  renderEvents();
});
async function setMute(rule, mute) {
  try { state.notif = { ...(state.notif || {}), muted: (await api('/api/push/mute', 'POST', { rule, mute })).muted }; } catch (err) { alert(err.message); return false; }
  renderEvents();
  if ($('#notif-prefs').childElementCount) renderNotifPrefs();
  return true;
}
$('#notif-prefs').addEventListener('click', (e) => {
  const b = e.target.closest('[data-unmute]');
  if (b) setMute(state.notif.muted[+b.dataset.unmute], false);
});
// The choices when muting from an event, from narrow to wide. Only the levels that make sense for this event are shown.
function muteChoices(e) {
  const dev = evDevice(e), t = e.ntype && e.ntype !== 'other' && e.ntype !== 'system' ? typeInfo(e.ntype) : null;
  const dn = dev && devLabel(dev), key = typeKey(e.title), out = [];
  out.push({ rule: { title: key }, label: 'Only this one', sub: `"${shortTitle(key)}"${key.includes('#') ? ' (whatever the number)' : ''}` });
  if (t && dev) out.push({ rule: { type: t.id, device: dev }, label: `All "${t.label}" from ${dn}`, sub: `Other kinds from ${dn}, and this kind from other devices, still notify.` });
  if (dev) out.push({ rule: { device: dev }, label: `Everything from ${dn}`, sub: 'All kinds of notifications about this device.' });
  if (t) out.push({ off: t.id, label: `All "${t.label}" from every device`, sub: 'Turns off this whole kind (same switch as under Settings → Notifications).' });
  return out;
}
function muteDialog(e) {
  const ch = muteChoices(e);
  const dlg = document.createElement('dialog');
  dlg.className = 'mute-dlg';
  dlg.innerHTML = `<form method="dialog"><h3>Stop notifications</h3><div class="muted small">${esc(e.title)}</div>
    ${ch.map((c, i) => `<label class="wiz-opt"><input type="radio" name="lvl" value="${i}" ${i ? '' : 'checked'}><span>${levelBadge(ruleLevel(c.off ? { off: c.off } : c.rule))} <b>${esc(c.label)}</b><br><span class="muted small">${esc(c.sub)}</span></span></label>`).join('')}
    <div class="muted small">It is still logged under Monitoring → Events. Turn it on again with 🔕 on the event or under Settings → Notifications.</div>
    <div class="row"><button value="ok">Mute</button> <button value="cancel" class="ghost" formnovalidate>Cancel</button></div></form>`;
  document.body.append(dlg);
  dlg.addEventListener('close', async () => {
    const c = dlg.returnValue === 'ok' && ch[+dlg.querySelector('input[name=lvl]:checked').value];
    dlg.remove();
    if (!c) return;
    if (c.off) {
      try { await api('/api/push/prefs', 'PUT', { types: { [c.off]: false } }); typeInfo(c.off).on = false; } catch (err) { alert(err.message); return; }
      renderEvents();
      if ($('#notif-prefs').childElementCount) renderNotifPrefs();
    } else setMute(c.rule, true);
  });
  dlg.showModal();
}
async function unmuteFromEvent(e) {
  const why = muteReason(e);
  if (!why || !confirm(`Turn notifications on again?\n\nMuted: ${why.text}`)) return;
  if (why.rules) {
    try { state.notif.muted = (await api('/api/push/prefs', 'PUT', { muted: state.notif.muted.filter((r) => !why.rules.includes(r)) })).muted; } catch (err) { alert(err.message); return; }
    renderEvents();
    if ($('#notif-prefs').childElementCount) renderNotifPrefs();
    return;
  }
  try { await api('/api/push/prefs', 'PUT', { types: { [why.off]: true } }); typeInfo(why.off).on = true; } catch (err) { alert(err.message); return; }
  renderEvents();
  if ($('#notif-prefs').childElementCount) renderNotifPrefs();
}
['#events', '#recent-events'].forEach((id) => $(id).addEventListener('click', (ev) => {
  const b = ev.target.closest('[data-mute-ev],[data-unmute-ev]');
  if (!b) return;
  ev.stopPropagation();
  const e = state.events.find((x) => String(x.id) === (b.dataset.muteEv || b.dataset.unmuteEv));
  if (!e) return;
  if (b.dataset.muteEv) muteDialog(e); else unmuteFromEvent(e);
}, true));
api('/api/push/prefs').then((p) => { state.notif = p; renderEvents(); }).catch(() => {});

// Each row says in plain words what is checked and how it went. The technical side is folded under "Technical details".
const SEC_MARK = { ok: '✓', bad: '!', warn: '!', wait: '…', off: '–' };
function secRow(id, st, title, text, { act = '', tech = '' } = {}) {
  return [id, `<div class="sec-row ${st}" data-sec="${id}"><span class="sec-ic" aria-hidden="true">${SEC_MARK[st]}</span><div class="sec-txt"><b>${title}</b><div class="small">${text}</div>
    ${act ? `<div class="cfg-actions">${act}</div>` : ''}${tech ? `<details class="small" data-sec-k="${id}"${state.secOpen?.has(id) ? ' open' : ''}><summary class="muted">Technical details</summary><div class="muted">${tech}</div></details>` : ''}</div></div>`];
}
document.addEventListener('toggle', (e) => {
  const k = e.target.dataset?.secK;
  if (!k) return;
  state.secOpen ||= new Set();
  if (e.target.open) state.secOpen.add(k); else state.secOpen.delete(k);
}, true);
function renderSecurity() {
  const sec = state.status?.security;
  if (!sec) return;
  const inv = sec.inventory, dhcp = sec.dhcp, dns = sec.dns, l2 = sec.l2, win = state.status.platform === 'windows';
  const ago = (ts) => `<span>${ts ? `Last checked ${fmtAgo(ts)} ago.` : 'Not checked yet.'}</span>`;
  const mono = (x) => `<span class="mono">${esc(x)}</span>`;
  const ls = lists(), found = [];  // [row id, what to look at]
  const net = [];

  if (!inv.arp_ok) found.push(['router', 'Something else answers as your router']);
  net.push(secRow('router', inv.arp_ok ? (inv.gateway_mac ? 'ok' : 'wait') : 'bad', inv.arp_ok ? 'Your router is the real one' : 'Something else answers as your router', inv.arp_ok
    ? 'NetMaster keeps an eye on that nothing pretends to be your router to listen in on the traffic.'
    : 'Something else now answers as your router. If you have replaced the router, press the button. Otherwise a device may be listening in on your traffic: find out which one it is.',
  { act: inv.arp_ok ? '' : '<button type="button" class="ghost" data-sec-act="gw">I replaced my router</button>',
    tech: `<span>ARP protection.</span> <span>Router MAC address:</span> ${mono(inv.gateway_mac || '–')}${inv.arp_ok ? '' : ` · <span>now answers with:</span> ${mono(inv.current_gateway_mac || '–')}`}` }));

  const rogue = dhcp.rogue || [], extra = ls.dhcp_servers.filter((ip) => !(state.status.targets || []).some((x) => x.kind === 'gateway' && x.host === ip));
  if (rogue.length) found.push(['dhcp', 'An unknown device hands out network addresses']);
  net.push(secRow('dhcp', !dhcp.enabled ? 'off' : rogue.length ? 'bad' : dhcp.last_check ? 'ok' : 'wait', rogue.length ? 'An unknown device hands out network addresses' : 'Only the right device hands out addresses', !dhcp.enabled
    ? (win ? 'Not checked. It needs the free program Npcap on this computer.' : 'Not checked. NetMaster is not allowed to listen to the network here.')
    : rogue.length ? 'An unknown device tells your devices how to reach the internet. Common cause: an extra router that is plugged in the wrong way. Approve it only if you know what it is.'
      : 'One device, usually the router, tells the others how to reach the internet. Nothing else tries to do that here.',
  { act: rogue.map((ip) => `${mono(ip)} <button type="button" class="ghost" data-sec-act="dhcp-ok" data-v="${esc(ip)}">Approve</button>`).join(' ')
      + extra.map((ip) => `<span class="badge">${esc(ip)} ✓</span> <button type="button" class="link small" data-sec-act="dhcp-del" data-v="${esc(ip)}">Remove the approval</button>`).join(' '),
    tech: `<span>DHCP check.</span> ${dhcp.allowed.length ? `<span>Allowed:</span> ${mono(dhcp.allowed.join(', '))}. ` : ''}${dhcp.enabled ? ago(dhcp.last_check) : ''} <button type="button" class="link small" data-sec-act="dhcp-add">Approve an address by hand</button>` }));

  if (dns.problems.length) found.push(['dns', 'Web addresses may lead to the wrong place']);
  net.push(secRow('dns', dns.problems.length ? 'bad' : dns.last_check ? 'ok' : 'wait', dns.problems.length ? 'Web addresses may lead to the wrong place' : 'Web addresses lead to the right place', dns.problems.length
    ? `<span>Some answers look changed on the way. Check the DNS settings in your router.</span> ${esc(dns.problems.join('; '))}`
    : 'NetMaster looks up known sites and compares the answers, so nobody sends you to fake ones.',
  { tech: `<span>DNS check.</span> ${ago(dns.last_check)}${dns.system_dns ? ` <span>DNS servers on this computer:</span> ${mono(dns.system_dns.join(', '))}.` : ''}${dns.nx_redirect ? ' <span>The router DNS redirects non-existent names.</span>' : ''}` }));

  const unknown = inv.untrusted === 1 ? '1 device is not approved' : `${inv.untrusted} devices are not approved`;
  if (!inv.in_baseline && inv.untrusted) found.push(['devices', unknown]);
  net.push(secRow('devices', inv.in_baseline ? 'wait' : inv.untrusted ? 'warn' : 'ok', inv.in_baseline ? 'Getting to know your devices' : inv.untrusted ? unknown : 'You know every device', inv.in_baseline
    ? `NetMaster is getting to know your devices until ${fmtTime(inv.baseline_until)}. After that you get an alert for every new one.`
    : inv.untrusted ? 'Approve the ones you recognise, and find out what the others are.' : 'Every device is approved. You get an alert when a new one shows up.',
  { act: !inv.in_baseline && inv.untrusted ? '<button type="button" class="ghost" data-go="devices">Show the devices</button>' : '',
    tech: `<span>${inv.count} devices on the network</span> ${mono(inv.network || '')}. ${ago(inv.last_sweep)}` }));

  net.push(secRow('listen', l2.available ? 'ok' : 'off', 'Listening in real time', l2.available
    ? 'Attacks in the home network are noticed within seconds.'
    : win ? 'Off. Install the free program Npcap (npcap.com) on this computer for the best protection. The other checks work anyway.'
      : 'Off. The other checks work anyway, but strange devices that hand out addresses are not noticed.',
  { tech: l2.available ? `<span>Network card:</span> ${mono(l2.iface || '–')}` : esc(l2.reason || '') }));

  // what can be reached, from the internet and at home
  const ex = state.status.exposure, pr = state.status.ports, res = ex?.result, ok = ex?.expected || [], expo = [];
  const open = (res?.ports || []).filter((p) => !ok.includes(p)), vul = res?.vulns || [];
  if (open.length) found.push(['internet', open.length === 1 ? `Port ${open[0]} can be reached from the internet` : `${open.length} ports can be reached from the internet`]);
  if (vul.length) found.push(['internet', 'Known weaknesses are reported for your internet address']);
  expo.push(secRow('internet', ex?.error ? 'off' : !res ? 'wait' : open.length || vul.length ? 'bad' : 'ok', 'From the internet', ex?.error ? `<span>The check failed.</span> ${esc(ex.error)}`
    : !res ? 'Not checked yet.'
      : `${open.length ? '<span>These ports are open, so anyone on the internet can try to get in. If you did not open them yourself, close them in the router (port forwarding or UPnP).</span>' : '<span>Nothing unexpected is open towards the internet.</span>'}${
        vul.length ? ` <b class="danger-text">Known weaknesses:</b> ${esc(vul.slice(0, 10).join(', '))}` : ''}`,
  { act: open.map((p) => `<b class="danger-text">${p}</b> <button type="button" class="ghost" data-sec-act="port-ok" data-v="${p}">It's meant to be open</button>`).join(' ')
      + ok.map((p) => ` <span class="badge">${p} ✓</span> <button type="button" class="link small" data-sec-act="port-del" data-v="${p}">No longer meant to be open</button>`).join(''),
    tech: `${res ? `<span>Your address:</span> ${mono(res.ip)} · <span>Source:</span> Shodan. ${ago(res.ts)} ` : ''}<button type="button" class="link small" data-sec-act="port-add">Add a port that is meant to be open</button>` }));
  // Sharing files or a database at home is normal. Unencrypted remote control (FTP, Telnet, VNC) is worth a look.
  const risky = Object.entries(pr?.open || {}).map(([mac, ps]) => [mac, ps.filter((p) => pr.risky.includes(p))]).filter(([, ps]) => ps.length);
  const unsafe = risky.some(([, ps]) => ps.some((p) => UNSAFE.includes(p)));
  if (unsafe) found.push(['inside', 'Old or unsafe services are running at home']);
  expo.push(secRow('inside', !pr?.last_scan ? 'wait' : unsafe ? 'warn' : 'ok', unsafe ? 'Old or unsafe services are running at home' : 'Inside your home', !pr?.last_scan
    ? (pr?.running ? 'Scanning…' : 'First scan runs a few minutes after start.')
    : unsafe ? 'FTP, Telnet and VNC send passwords without protection. Turn them off in the device if you do not need them.'
      : risky.length ? 'These devices share something with the others at home, such as files or a database. That is normal, as long as you recognise them.' : 'No device has services that are known to be unsafe.',
  { act: !pr?.last_scan ? '' : risky.map(([mac, ps]) => `<button type="button" class="ghost" data-go="dev:${esc(mac)}"><b>${esc(devName(mac))}</b> · ${ps.map((p) => (UNSAFE.includes(p) ? `<b class="warn-text">${esc(pr.names[p] || String(p))}</b>` : esc(pr.names[p] || String(p)))).join(', ')}</button>`).join(''),
    tech: pr?.last_scan ? `<span>${Object.keys(pr.open).length} devices scanned.</span> ${ago(pr.last_scan)}` : '' }));

  // the router's own settings, read by a router module
  const ra = state.status.router, audit = [];
  if (ra?.audit) {
    ra.audit.forEach((c, i) => {
      if (c.ok === false) found.push([`audit-${c.id || i}`, window.i18n?.t(c.title) || c.title]);
      audit.push(secRow(`audit-${c.id || i}`, c.ok === false ? 'warn' : c.ok ? 'ok' : 'off', `<span>${esc(c.title)}</span>${c.where ? ` <span class="muted" translate="no">· ${esc(c.where)}</span>` : ''}`, esc(c.detail)));
    });
    audit.push(['ts', `<div class="muted small">${ago(ra.audit_ts)}</div>`]);
  } else {
    audit.push(['none', ra?.enabled ? '<div class="muted small">Waiting for the first check…</div>'
      : '<div class="muted small">NetMaster can check that your router is set up safely. It needs a module for your router. <button type="button" class="link small" data-go="modules:router">Install a router module</button></div>']);
  }

  state.secFound = found;
  const off = !l2.available || !dhcp.enabled;
  renderParts($('#sec-sum'), [['s', `<div class="sec-sum ${found.length ? 'warn' : 'ok'}"><span class="sec-ic" aria-hidden="true">${found.length ? '!' : '✓'}</span><div><h2>${
    !found.length ? 'Everything looks good' : found.length === 1 ? '1 thing to look at' : `${found.length} things to look at`}</h2>${
    found.length ? `<ul>${found.map(([id, text]) => `<li><button type="button" class="link" data-go="sec:${esc(id)}">${esc(text)}</button></li>`).join('')}</ul>`
      : `<div class="muted small">${off ? 'One of the checks is off, see below.' : inv.in_baseline ? 'NetMaster is still getting to know your network.' : 'NetMaster keeps checking and tells you if something changes.'}</div>`}</div></div>`]]);
  renderParts($('#sec-panel'), net);
  renderParts($('#expo-panel'), expo);
  renderParts($('#audit-panel'), audit);
}
$('#tab-security').addEventListener('click', async (e) => {
  const b = e.target.closest('[data-sec-act]');
  if (!b) return;
  const act = b.dataset.secAct, v = b.dataset.v;
  const approveDhcp = (ip) => editList('dhcp_servers', (l) => [...new Set([...(l.length ? l : state.status.security.dhcp.allowed), ip])]);
  if (act === 'port-add' || act === 'dhcp-add') {
    const port = act === 'port-add';
    formDialog({ title: port ? 'A port that is meant to be open' : 'Approve an address by hand', submit: 'Add',
      html: port ? '<label class="cfg-row"><span>Port</span><input type="number" name="v" min="1" max="65535" required><span class="muted small">No alert for this port when it is seen from the internet.</span></label>'
        : '<label class="cfg-row"><span>IP address</span><input type="text" name="v" inputmode="decimal" placeholder="192.168.1.2" required><span class="muted small">A device that is allowed to hand out network addresses (DHCP).</span></label>',
      ok: async (f) => {
        const x = f.elements.v.value.trim();
        if (port) await editList('expected_public_ports', (l) => [...new Set([...l, Number(x)])].sort((a, c) => a - c));
        else { if (!isIp(x)) throw new Error('Enter an IP address, for example 192.168.1.2.'); await approveDhcp(x); }
        renderSecurity();
      } });
    return;
  }
  if (act === 'gw' && !confirm('Accept the new MAC address as the main router? Only do this if you actually replaced the router.')) return;
  if (act === 'dhcp-ok' && !confirm('Approve this device? Only do this if you know what it is.')) return;
  b.disabled = true;
  try {
    if (act === 'gw') await api('/api/security/accept-gateway', 'POST');
    if (act === 'port-ok') { await editList('expected_public_ports', (l) => [...new Set([...l, Number(v)])].sort((a, c) => a - c)); state.status.exposure.expected = lists().expected_public_ports; }
    if (act === 'port-del') { await editList('expected_public_ports', (l) => l.filter((p) => p !== Number(v))); state.status.exposure.expected = lists().expected_public_ports; }
    if (act === 'dhcp-ok') { await approveDhcp(v); state.status.security.dhcp.rogue = state.status.security.dhcp.rogue.filter((x) => x !== v); }
    if (act === 'dhcp-del') await editList('dhcp_servers', (l) => { const rest = l.filter((x) => x !== v); return rest.length === 1 && state.status.targets.some((x) => x.kind === 'gateway' && x.host === rest[0]) ? [] : rest; });
  } catch (err) { alert(err.message); b.disabled = false; }
  renderSecurity();
});
$('#scan-ports').addEventListener('click', (e) => buttonProgress(e.currentTarget, TOOL_STEPS.ports, () => api('/api/portscan', 'POST')));
$('#sec-check').addEventListener('click', (e) => buttonProgress(e.currentTarget, TOOL_STEPS.security, () => api('/api/security/check', 'POST')));

// ---------- notiser (Web Push) ----------
const notifyBtn = $('#notify-btn');
const b64ToBytes = (s) => {
  const b = atob((s + '='.repeat((4 - (s.length % 4)) % 4)).replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
};
async function initPush() {
  if (!state.push.supported) return updateNotifyBtn();
  try {
    const reg = await navigator.serviceWorker.ready;
    let sub = await reg.pushManager.getSubscription();
    if (sub) {
      // Renew the subscription if the server's key has changed (e.g. a new installation)
      const { key } = await api('/api/push/key');
      const stored = localStorage.getItem('nm-push-key');
      if (stored && stored !== key) { await sub.unsubscribe(); sub = null; }
      else await api('/api/push/subscribe', 'POST', sub.toJSON()); // make sure the server knows about it
    }
    state.push.sub = sub;
  } catch (e) { console.warn('push', e); }
  updateNotifyBtn();
}
async function enablePush() {
  const perm = await Notification.requestPermission();
  if (perm !== 'granted') { alert('Notifications are blocked. Allow them in your browser settings for this site.'); return; }
  const reg = await navigator.serviceWorker.ready;
  const { key } = await api('/api/push/key');
  const sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64ToBytes(key) });
  await api('/api/push/subscribe', 'POST', sub.toJSON());
  try { localStorage.setItem('nm-push-key', key); } catch {}
  state.push.sub = sub;
  updateNotifyBtn();
  renderPushPanel();
}
async function disablePush() {
  const sub = state.push.sub;
  if (sub) {
    await api('/api/push/unsubscribe', 'POST', { endpoint: sub.endpoint }).catch(() => {});
    await sub.unsubscribe();
  }
  state.push.sub = null;
  updateNotifyBtn();
  renderPushPanel();
}
function updateNotifyBtn() {
  const ha = state.status?.push?.ha;
  notifyBtn.hidden = ha ? ha.on.length > 0 || !!state.push.sub : !state.push.supported || !!state.push.sub;
}
// Home Assistant: which phones with its app get the notifications
async function loadHaPhones() {
  if (!state.status?.push?.ha) return;
  try { state.push.ha = await api('/api/push/ha'); } catch (e) { state.push.ha = { phones: [], error: e.message }; }
  renderPushPanel();
}
function haPhonesHtml(ha) {
  const d = state.push.ha;
  if (!d) return row('Phones with the Home Assistant app', 'Loading…');
  const list = d.phones.map((p) => `<div class="cfg-actions"><label><input type="checkbox" data-ha-phone="${esc(p.id)}" ${ha.on.includes(p.id) ? 'checked' : ''}> <span>${esc(p.name)}</span></label>
    ${p.missing ? '<span class="danger-text small">No longer in Home Assistant</span>' : ha.on.includes(p.id) ? `<button type="button" class="ghost" data-ha-test="${esc(p.id)}">Send test</button>` : ''}</div>`).join('');
  const v = d.error ? `<span class="danger-text">${esc(d.error)}</span>`
    : list || '<span>No phones found. Install the Home Assistant app on your phone, log in and allow notifications. Then come back here.</span>';
  return row('Phones with the Home Assistant app', v, '<button type="button" class="ghost" id="ha-reload">Search again</button>') + (d.phones.length
    ? row('Critical alerts', `<label><input type="checkbox" id="ha-loud" ${ha.loud ? 'checked' : ''}> <span>Sound even when the phone is silent</span></label>`) : '');
}
$('#push-panel').addEventListener('change', async (e) => {
  const c = e.target, ha = state.status?.push?.ha;
  if (!ha || !(c.dataset.haPhone || c.id === 'ha-loud')) return;
  const body = c.id === 'ha-loud' ? { loud: c.checked } : { on: c.checked ? [...ha.on, c.dataset.haPhone] : ha.on.filter((p) => p !== c.dataset.haPhone) };
  try { state.status.push.ha = await api('/api/push/ha', 'PUT', body); } catch (err) { alert(err.message); state.push.html = null; }
  updateNotifyBtn();
  renderPushPanel();
});
$('#push-panel').addEventListener('click', async (e) => {
  if (e.target.id === 'ha-reload') { state.push.ha = null; renderPushPanel(); loadHaPhones(); return; }
  const b = e.target.closest('[data-ha-test]');
  if (!b) return;
  b.disabled = true;
  const r = await api('/api/push/test', 'POST', { endpoint: `ha:${b.dataset.haTest}` }).catch((err) => ({ sent: 0, error: err.message }));
  b.disabled = false;
  if (!r.sent) alert(`Test notification failed${r.error ? `: ${r.error}` : ''}`);
});
const showPushPanel = () => openSetting('notif');
notifyBtn.addEventListener('click', () => {
  if (state.status?.push?.ha) showPushPanel();
  else enablePush().catch((e) => alert(`Could not enable notifications: ${e.message}`));
});
function renderPushPanel() {
  const p = state.status?.push;
  const isIOS = /iPhone|iPad/.test(navigator.userAgent);
  const standalone = matchMedia('(display-mode: standalone)').matches || navigator.standalone;
  const ha = p?.ha;
  let v, act = '';
  if (ha && !state.push.ha && !state.push.haAsked) { state.push.haAsked = true; loadHaPhones(); }
  if (BASE) {
    const url = state.auth.url;
    v = `<span>Notifications come from NetMaster's own page, not from inside Home Assistant.</span> ${url?.startsWith('https')
      ? `<span>On your phone, open this address, or the name your certificate is for, and add it to the home screen:</span> <a href="${esc(url)}" target="_blank" rel="noopener">${esc(url)}</a>`
      : '<span>Phones need HTTPS for this. Turn it on in the Configuration tab of the NetMaster app in Home Assistant.</span>'}`;
  } else if (!state.push.supported) {
    v = isIOS && !standalone
      ? 'On iPhone/iPad: open the Share menu and choose <b>Add to Home Screen</b>. Then open the app from there and enable notifications.'
      : 'This browser does not support push notifications (requires HTTPS, e.g. via Tailscale).';
  } else if (state.push.sub) {
    v = '<b>On</b> for this device. You get notifications even when the app is closed.';
    act = '<button class="ghost" id="push-test">Send test</button><button class="ghost" id="push-off">Turn off</button>';
  } else {
    v = 'Off for this device.';
    act = '<button class="primary" id="push-on">Enable notifications</button>';
  }
  const html = (ha ? haPhonesHtml(ha) : '') + row(ha ? 'Without the Home Assistant app' : 'This device', v, act) +
    (ha && ha.on.length && (state.push.sub || p.subscribers > ha.on.length) ? row('', '<span>A phone with both ways turned on gets every notification twice.</span>') : '') +
    (p ? row('All devices', `${p.subscribers === 1 ? '1 device gets notifications.' : `${p.subscribers} devices get notifications.`}${p.last_error ? ` <span class="danger-text">Last error: ${esc(p.last_error)}</span>` : ''}`) : '');
  if (html === state.push.html && $('#push-panel').childElementCount) return; // nothing new: leave what the user is pressing
  state.push.html = html;
  $('#push-panel').innerHTML = html;
  $('#push-on')?.addEventListener('click', () => enablePush().catch((e) => alert(`Could not enable notifications: ${e.message}`)));
  $('#push-off')?.addEventListener('click', () => disablePush());
  $('#push-test')?.addEventListener('click', async (e) => {
    const b = e.currentTarget; b.disabled = true;
    const r = await api('/api/push/test', 'POST', { endpoint: state.push.sub.endpoint }).catch((err) => ({ sent: 0, error: err.message }));
    b.disabled = false;
    if (!r.sent) alert(`Test notification failed${r.error ? `: ${r.error}` : ''}`);
  });
}
// Local notification only when push is off (otherwise it comes from the server).
async function notify(ev) {
  if (state.push.sub || !('Notification' in window) || Notification.permission !== 'granted') return;
  if (!NOTIFY_SEVERITIES.has(ev.severity) || (document.visibilityState === 'visible' && document.hasFocus())) return;
  const reg = await navigator.serviceWorker?.getRegistration();
  const opts = { body: ev.detail || '', tag: `nm-${ev.id}`, icon: 'icons/icon-192.png', badge: 'icons/icon-192.png' };
  reg ? reg.showNotification(ev.title, opts) : new Notification(ev.title, opts);
}

// ---------- realtid ----------
let ws, retry = 0, chartTimer;
function connect() {
  const conn = $('#conn');
  ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}${BASE}/ws`);
  ws.onopen = () => {
    retry = 0;
    conn.className = 'conn ok'; conn.lastElementChild.textContent = 'Live';
    loadEvents();
    if (state.logsLoaded) loadLogs();
  };
  ws.onclose = (e) => {
    if (e.code === 4401) { showLogin(); return; }
    conn.className = 'conn bad'; conn.lastElementChild.textContent = 'Disconnected';
    setTimeout(connect, Math.min(15000, 1000 * 2 ** retry++));
  };
  ws.onmessage = (m) => {
    const { type, data } = JSON.parse(m.data);
    if (type === 'status') {
      // New frontend on the server? Reload automatically (not in the middle of a rename).
      if (data.build) {
        if (!state.build) state.build = data.build;
        else if (state.build !== data.build && !state.editing && !document.querySelector('dialog[open]')) {
          navigator.serviceWorker?.getRegistration().then((r) => r?.update()).finally(() => location.reload());
          return;
        }
      }
      const trafficChanged = data.router?.last_ok !== state.status?.router?.last_ok;
      const first = !state.status;
      if (!data.host_flows) $('#ov-grid [data-ov="programs"]')?.remove();
      renderStatus(data);
      updateModStatus();
      renderUpdate(data.update);
      renderModPanels(data.modules);
      if (first && state.pendingProc) { openProcOnMap(state.pendingProc.name, state.pendingProc.ip); state.pendingProc = null; }
      if (first) { loadChart(); loadSpeed(); loadCalls(); loadDevices().then(() => { renderTop(); loadUsage(); }); }
      if (trafficChanged && state.devices?.size) renderDevices();
    } else if (type === 'speedtest') {
      loadSpeed();
    } else if (type === 'event') {
      state.events.unshift(data);
      state.events.length = Math.min(state.events.length, Math.max(500, state.evShown + 200));
      renderEvents();
      notify(data);
    } else if (type === 'device') {
      state.devices.set(data.mac, data);
      renderDevices();
    } else if (type === 'device_removed') {
      state.devices.delete(data.mac);
      if (data.now && state.openDev === data.mac) openDevice(data.now);
      renderDevices();
    } else if (type === 'syslog' && state.logsLoaded) {
      state.logs.unshift(data);
      state.logs.length = Math.min(state.logs.length, 2000);
      renderLogs();
    }
  };
}
async function loadEvents() {
  try {
    state.events = await api('/api/events?limit=300');
    state.evEnd = state.events.length < 300;
    renderEvents();
  } catch (e) { console.warn(e); }
}

// ---------- login ----------
async function showLogin() {
  if (state.loginShown) return;
  state.loginShown = true;
  let a = { setup_needed: false, setup_local: false };
  try { a = await api('/api/auth/state'); } catch { /* server unreachable: show the login form anyway */ }
  const el = $('#login'), setup = a.setup_needed;
  if (setup && a.homeassistant && !a.ingress) {
    el.innerHTML = `<div class="login-box"><img src="icons/icon-192.png" alt="" width="56" height="56"><h1>NetMaster</h1>
      <p>Open NetMaster inside Home Assistant first and choose a password there, under Settings → Account and access.</p>
      <button type="button" onclick="location.reload()">Try again</button>${window.i18n?.picker() || ''}</div>`;
    el.hidden = false;
    document.body.classList.add('locked');
    return;
  }
  el.innerHTML = `<form class="login-box" id="login-form">
    <img src="icons/icon-192.png" alt="" width="56" height="56"><h1>NetMaster</h1>
    <p class="muted small">${setup ? 'Welcome! Choose a password for NetMaster (at least 8 characters).' : 'Log in to continue.'}</p>
    <input type="password" id="login-pw" placeholder="Password" autocomplete="${setup ? 'new-password' : 'current-password'}" required autofocus>
    ${setup ? '<input type="password" id="login-pw2" placeholder="Repeat the password" autocomplete="new-password" required>' : ''}
    ${setup && !a.setup_local ? '<input id="login-code" placeholder="Setup code" autocomplete="off" required><div class="muted small">The setup code is in data/setup-code.txt on the computer NetMaster runs on (or open NetMaster on that computer).</div>' : ''}
    <button type="submit">${setup ? 'Set password' : 'Log in'}</button>
    <div id="login-msg" class="small danger-text"></div>${window.i18n?.picker() || ''}</form>`;
  el.hidden = false;
  document.body.classList.add('locked');
  $('#login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const pw = $('#login-pw').value, msg = $('#login-msg');
    if (setup && pw !== $('#login-pw2').value) { msg.textContent = 'The passwords do not match.'; return; }
    try {
      await api(setup ? '/api/auth/setup' : '/api/auth/login', 'POST', setup ? { password: pw, code: $('#login-code')?.value || '' } : { password: pw });
      location.reload();
    } catch (err) { msg.textContent = err.message; }
  });
}
async function renderAccount() {
  if (state.auth.ingress) {  // Home Assistant takes care of the login here
    const url = state.auth.url;
    $('#account-panel').innerHTML = `<div class="muted small">Inside Home Assistant you are already logged in. The password is for opening NetMaster directly, for example as an app on your phone.</div>
      ${url ? `<div class="small"><a href="${esc(url)}" target="_blank" rel="noopener">${esc(url)}</a></div>` : ''}
      <form id="pw-form" class="cfg-row"><input type="password" id="pw-new" placeholder="New password (at least 8 characters)" autocomplete="new-password" required>
        <div class="cfg-actions"><button type="submit">${state.auth.setup_needed ? 'Set password' : 'Change password'}</button><span id="pw-msg" class="small"></span></div></form>
      <div class="cfg-actions"><button class="ghost" id="logout-all">Log out all other devices</button></div>
      <label class="cfg-row"><span>Language</span>${window.i18n?.picker() || ''}</label>`;
    return;
  }
  $('#account-panel').innerHTML = `<form id="pw-form" class="cfg-row">
      <input type="password" id="pw-cur" placeholder="Current password" autocomplete="current-password" required>
      <input type="password" id="pw-new" placeholder="New password (at least 8 characters)" autocomplete="new-password" required>
      <div class="cfg-actions"><button type="submit">Change password</button><span id="pw-msg" class="small"></span></div></form>
    <div class="cfg-actions"><button class="ghost" id="logout">Log out</button><button class="ghost" id="logout-all">Log out all other devices</button></div>
    <label class="cfg-row"><span>Language</span>${window.i18n?.picker() || ''}</label>`;
}
// ---------- backup, and moving to another computer ----------
function renderBackup() {
  const pw = (id) => (state.auth.ingress ? '' : `<input type="password" id="${id}" placeholder="Your NetMaster password" autocomplete="current-password" required>`);
  $('#backup-panel').innerHTML = `<div class="muted small">The file contains the saved passwords of your routers and services. Keep it in a safe place.</div>
    <form id="bak-form" class="cfg-row"><select id="bak-what" aria-label="What to include">
      <option value="all">Everything, including history</option><option value="settings">Only devices, settings, modules and passwords</option></select>${pw('bak-pw')}<div class="cfg-actions"><button type="submit">Download backup</button><span id="bak-msg" class="small"></span></div></form>
    <form id="res-form" class="cfg-row"><b>Restore from a file</b><span class="muted small">Replaces devices, settings, modules and passwords here. History is replaced only if the file contains it. Works between Windows and Home Assistant.</span>
      <input type="file" id="res-file" accept=".zip,application/zip" required>${pw('res-pw')}
      <div class="cfg-actions"><button type="submit" class="ghost">Restore</button><span id="res-msg" class="small"></span></div></form>`;
}
// After a restart: load the page again as soon as the server answers.
function reloadWhenBack() {
  const t = setInterval(async () => {
    try { if ((await fetch(`${BASE}/api/auth/state`, { cache: 'no-store' })).ok) { clearInterval(t); location.reload(); } } catch { /* still down */ }
  }, 2000);
}
document.addEventListener('submit', async (e) => {
  if (e.target.id !== 'bak-form' && e.target.id !== 'res-form') return;
  e.preventDefault();
  const make = e.target.id === 'bak-form', msg = $(make ? '#bak-msg' : '#res-msg'), b = e.target.querySelector('button');
  const say = (t, cls = '') => { msg.textContent = t; msg.className = `small ${cls}`; };
  const fail = async (r) => { let d; try { d = (await r.json()).detail; } catch { /* not JSON */ } throw new Error(typeof d === 'string' ? d : `Error ${r.status}`); };
  if (!make && !confirm('Replace what is in this NetMaster with the backup? Devices, settings, modules and passwords here are lost.')) return;
  b.disabled = true;
  try {
    if (make) {
      say('Preparing the file…');
      const r = await fetch(`${BASE}/api/backup`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ password: $('#bak-pw')?.value || '', history: $('#bak-what').value === 'all' }) });
      if (!r.ok) await fail(r);
      const { job } = await r.json();
      if ($('#bak-pw')) $('#bak-pw').value = '';
      await followJob(job, say, fail);
      // An ordinary link, so the browser shows the download and big files do not have to fit in memory
      const a = Object.assign(document.createElement('a'), { href: `${BASE}/api/backup/${job}/file`, download: '', textContent: 'Save the file again' });
      say('The file is ready. It is in your downloads.', 'ok-text');
      msg.append(' ', a);
      a.click();
    } else {
      const job = await upload($('#res-file').files[0], $('#res-pw')?.value || '', say);
      await followJob(job, say, fail);
      await api('/api/restart', 'POST');
      say('Restarting…');
      setTimeout(reloadWhenBack, 4000);
      return;
    }
  } catch (err) { say(err.message, 'danger-text'); }
  b.disabled = false;
});
const JOB_STEP = { copy: 'Copying the database…', pack: 'Compressing…', check: 'Checking the file…' };
async function followJob(job, say, fail) {
  for (let misses = 0; ;) {
    let r;
    try { r = await fetch(`${BASE}/api/backup/${job}`, { cache: 'no-store' }); misses = 0; } catch (err) { if (++misses > 20) throw err; }
    if (r && !r.ok) await fail(r);
    if (r) {
      const s = await r.json();
      if (s.error) throw new Error(s.error);
      if (s.step === 'ready') return;
      say(s.step === 'check' ? JOB_STEP.check : `${JOB_STEP[s.step]} ${s.percent} %`);
    }
    await new Promise((ok) => setTimeout(ok, 700));
  }
}
// XMLHttpRequest, because fetch cannot tell how much has been sent
function upload(file, password, say) {
  return new Promise((ok, no) => {
    const x = new XMLHttpRequest();
    x.open('POST', `${BASE}/api/restore`);
    x.setRequestHeader('content-type', 'application/zip');
    x.setRequestHeader('x-password', encodeURIComponent(password));
    say('Uploading…');
    x.upload.onprogress = (p) => { if (p.lengthComputable) say(p.loaded < p.total ? `Uploading… ${Math.floor(p.loaded / p.total * 100)} %` : 'Checking the file…'); };
    x.onerror = () => no(new Error('The connection was lost'));
    x.onload = () => {
      let d = {};
      try { d = JSON.parse(x.responseText); } catch { /* not JSON */ }
      if (x.status === 200) ok(d.job); else no(new Error(typeof d.detail === 'string' ? d.detail : `Error ${x.status}`));
    };
    x.send(file);
  });
}
// ---------- API keys: other programs (monitoring, ticket systems, scripts) use the REST API ----------
const KEY_SCOPE = { read: 'Read only', control: 'Read and control' };
async function renderApiKeys(newKey) {
  const el = $('#apikeys-panel');
  if (!el) return;
  let keys = [];
  try { keys = (await api('/api/keys')).keys; } catch { /* not logged in yet */ }
  // a new key is shown once, keep it on screen across redraws until the user closes it
  if (newKey !== undefined) state.newApiKey = newKey;
  const fresh = state.newApiKey ? `<div class="key-new">
      <div class="small"><b>Copy the key now.</b> <span>It is not shown again.</span></div>
      <div class="key-line"><code id="key-value">${esc(state.newApiKey)}</code><button type="button" class="small" id="key-copy">Copy</button><button type="button" class="ghost small" id="key-hide">Done</button></div></div>` : '';
  el.innerHTML = `<div class="muted small"><span>Other programs send the key in the header Authorization: Bearer (or X-API-Key). A key can never change the password, keys, settings or modules.</span>
      ${BASE ? '' : '<a href="api/docs" target="_blank" rel="noopener">API reference</a>'}</div>
    ${fresh}
    ${keys.length ? `<ul class="mod-rows key-list">${keys.map((k) => `<li>
      <span class="mono">${esc(k.name)}</span><span class="muted"><span>${esc(KEY_SCOPE[k.scope] || k.scope)}</span> · <code>${esc(k.hint)}</code> · <span>${
        k.last_used ? `used ${fmtAgo(k.last_used)} ago` : 'never used'}</span>${k.last_ip ? ` · ${esc(k.last_ip)}` : ''}</span>
      <button type="button" class="ghost small" data-key-del="${k.id}" data-key-name="${esc(k.name)}">Delete</button></li>`).join('')}</ul>`
    : '<div class="muted small">No API keys yet.</div>'}
    <form id="key-form" class="cfg-actions">
      <input id="key-name" placeholder="Name, e.g. Grafana or ServiceNow" maxlength="60" required>
      <select id="key-scope"><option value="read">${KEY_SCOPE.read}</option><option value="control">${KEY_SCOPE.control}</option></select>
      <button type="submit">Create key</button><span id="key-msg" class="small danger-text"></span></form>
    <div class="muted small">Read and control: may also approve, pause and scan devices and press module buttons.</div>`;
}
document.addEventListener('submit', async (e) => {
  if (e.target.id !== 'key-form') return;
  e.preventDefault();
  try {
    const r = await api('/api/keys', 'POST', { name: $('#key-name').value, scope: $('#key-scope').value });
    renderApiKeys(r.key);
  } catch (err) { $('#key-msg').textContent = err.message; }
});
document.addEventListener('click', async (e) => {
  if (e.target.id === 'key-copy') {
    try { await navigator.clipboard.writeText(state.newApiKey); e.target.textContent = window.i18n?.t('Copied') || 'Copied'; }
    catch { getSelection().selectAllChildren($('#key-value')); }
  }
  if (e.target.id === 'key-hide') renderApiKeys(null);
  const del = e.target.closest('[data-key-del]');
  if (del && confirm(`${window.i18n?.t('Delete the API key?') || 'Delete the API key?'} ${del.dataset.keyName}`)) {
    try { await api(`/api/keys/${del.dataset.keyDel}`, 'DELETE'); } catch (err) { alert(err.message); }
    renderApiKeys();
  }
});
document.addEventListener('submit', async (e) => {
  if (e.target.id !== 'pw-form') return;
  e.preventDefault();
  const msg = $('#pw-msg');
  try {
    await api('/api/auth/password', 'POST', { current: $('#pw-cur')?.value || '', new: $('#pw-new').value });
    msg.textContent = 'Password changed. Other devices have been logged out.'; msg.className = 'small ok-text';
    e.target.reset();
  } catch (err) { msg.textContent = err.message; msg.className = 'small danger-text'; }
});
document.addEventListener('click', async (e) => {
  if (e.target.id === 'logout') { await api('/api/auth/logout', 'POST').catch(() => {}); location.reload(); }
  if (e.target.id === 'logout-all' && confirm('Log out every other phone and computer?')) {
    try { await api('/api/auth/logout-all', 'POST'); alert('Done.'); } catch (err) { alert(err.message); }
  }
});

// ---------- first-run guide ----------
const WIZ_NET = ['gateway', 'lan_cidr', 'routers', 'uplink'];
async function showWizard(step = 0) {
  const el = $('#wizard'), steps = ['Your network', 'Modules', 'Access', 'Done'];
  el.hidden = false;
  document.body.classList.add('wizard-open');
  const nav = (next, label = 'Next') => `<div class="cfg-actions wiz-nav">${step ? '<button type="button" class="ghost" data-wiz="back">Back</button>' : ''}
    <button type="button" data-wiz="${next}">${label}</button><button type="button" class="ghost small" data-wiz="skip">Skip the guide</button></div>`;
  const shown = steps.filter((t) => !(state.auth.homeassistant && t === 'Access'));  // Home Assistant decides who gets in
  const at = shown.indexOf(steps[step]);
  const head = `<div class="wiz-steps">${shown.map((t, i) => `<span class="${i === at ? 'on' : i < at ? 'done' : ''}">${i + 1}. ${t}</span>`).join('')}</div>`;
  if ($('#wiz-body #mod-panel')) $('#mod-home').append($('#mod-panel'));  // put the module list back
  const info = state.wizInfo ||= await api('/api/setup/info').catch(() => ({}));
  let body = '';
  if (step === 0) {
    const view = await api('/api/settings');
    const fields = view.fields.filter((f) => WIZ_NET.includes(f.key));
    body = `<h2>Your network</h2><p class="muted small">NetMaster found your main router at <b>${esc(info.gateway || 'unknown')}</b>, and this computer is <b>${esc(info.local_ip || 'unknown')}</b>. Usually you can keep these as they are.</p>
      <form id="wiz-net">${fields.map((f) => `<div class="cfg-row"><label>${esc(f.label)}</label>${cfgInput(f)}${f.help ? `<div class="muted small">${esc(f.help)}</div>` : ''}</div>`).join('')}</form>${nav('net')}`;
  } else if (step === 1) {
    body = `<h2>Modules</h2><p class="muted small">Modules add support for your router brand, DNS filter and home servers. Install the ones that match your home, then open Settings on each to connect it. You can always add more later under Settings.</p><div id="wiz-mods"></div>${nav('next')}`;
  } else if (step === 2) {
    const ts = info.tailscale || {};
    body = `<h2>Access</h2><p class="muted small">How do you want to open NetMaster on your phone and other computers?</p>
      <label class="wiz-opt"><input type="radio" name="wiz-host" value="127.0.0.1" ${info.http_host !== '0.0.0.0' ? 'checked' : ''}> <span><b>Only this computer</b><br><span class="muted small">Safest. Use Tailscale (below) or your own reverse proxy to reach it from other devices.</span></span></label>
      <label class="wiz-opt"><input type="radio" name="wiz-host" value="0.0.0.0" ${info.http_host === '0.0.0.0' ? 'checked' : ''}> <span><b>Every device on my home network</b><br><span class="muted small">Open <span class="mono">http://${esc(info.local_ip || 'this-computer')}:${info.http_port}</span> on your phone while at home. Notifications on phones need HTTPS, so they won't work this way.</span></span></label>
      <div class="wiz-ts"><b>Tailscale</b> <span class="muted small">(free, optional): reach NetMaster securely from anywhere, with HTTPS and notifications.</span><br>
      ${ts.running ? (info.urls?.tailscale ? `<button type="button" class="ghost" id="wiz-ts">Publish with Tailscale</button> <span class="small" id="wiz-ts-msg"></span>` : '')
        : ts.installed ? '<span class="small">Tailscale is installed but not logged in. Log in, then come back here.</span>'
        : '<span class="small">Not installed. Get it at <span class="mono">tailscale.com/download</span>, on this computer and your phone.</span>'}</div>
      ${nav('access')}`;
  } else {
    const u = info.urls || {};
    body = `<h2>All set</h2><p>NetMaster is now watching your network. It learns your devices during the first 30 minutes.</p>
      <p class="small">Add the websites, services and devices that matter to you under Monitoring.</p>
      <ul class="small">${u.this_computer ? `<li>On this computer: <span class="mono">${esc(u.this_computer)}</span></li>` : ''}${u.home_network ? `<li>At home: <span class="mono">${esc(u.home_network)}</span></li>` : ''}${u.tailscale ? `<li>With Tailscale: <span class="mono">${esc(u.tailscale)}</span></li>` : ''}</ul>
      ${state.auth.ingress ? '<p class="small">To open it outside Home Assistant, first choose a password under Settings → Account and access.</p>' : ''}
      <p class="muted small">${state.status?.push?.ha ? 'Choose which phones get notifications under Settings → Notifications.' : 'Tip: open NetMaster on your phone and choose "Add to home screen", then press "Enable notifications".'}</p>${nav('done', 'Finish')}`;
  }
  el.innerHTML = `<div class="wiz-box">${head}<div id="wiz-body">${body}</div></div>`;
  if (step === 1) { $('#wiz-mods').append($('#mod-panel')); renderModules(); }
  state.wizStep = step;
}
document.addEventListener('click', async (e) => {
  const b = e.target.closest('[data-wiz]');
  if (e.target.id === 'wiz-ts') {
    const msg = $('#wiz-ts-msg');
    try { const r = await api('/api/setup/tailscale', 'POST'); msg.textContent = `Published: ${r.url}`; msg.className = 'small ok-text'; } catch (err) { msg.textContent = err.message; msg.className = 'small danger-text'; }
    return;
  }
  if (!b) return;
  const act = b.dataset.wiz, step = state.wizStep || 0;
  try {
    if (act === 'back') return showWizard(step - (state.auth.homeassistant && step === 3 ? 2 : 1));
    if (act === 'net') {
      const body = {};
      $('#wiz-net').querySelectorAll('[data-cfg]').forEach((i) => {
        body[i.dataset.cfg] = i.dataset.type === 'map'
          ? Object.fromEntries([...i.querySelectorAll('.cfg-pair')].map((p) => [...p.querySelectorAll('input')].map((x) => x.value.trim())).filter(([k]) => k))
          : i.value;
      });
      if ((await api('/api/settings', 'PUT', body)).restart_needed) state.wizRestart = true;
    }
    if (act === 'access') {
      const host = document.querySelector('[name=wiz-host]:checked')?.value;
      if (host && host !== state.wizInfo.http_host) { await api('/api/settings', 'PUT', { http_host: host }); state.wizRestart = true; }
      state.wizInfo = null;
    }
    if (act === 'skip' || act === 'done') {
      await api('/api/setup/done', 'POST');
      if ($('#wiz-body #mod-panel')) $('#mod-home').append($('#mod-panel'));
      $('#wizard').hidden = true;
      document.body.classList.remove('wizard-open');
      if (state.wizRestart) { await api('/api/restart', 'POST').catch(() => {}); setTimeout(() => location.reload(), 8000); }
      return;
    }
    showWizard(step + (state.auth.homeassistant && step === 1 ? 2 : 1));
  } catch (err) { alert(err.message); }
});

// ---------- start ----------
async function start() {
  try {
    const a = state.auth = await api('/api/auth/state');
    if (!a.logged_in) { showLogin(); return; }
    renderBackup();
    if (a.ingress) {
      renderAccount();
      api('/api/setup/info').then((i) => { a.url = i.urls?.home_network; renderAccount(); renderPushPanel(); }).catch(() => {});
    }
    if (a.wizard_needed) showWizard();
  } catch { /* offline: try the WebSocket anyway, it retries */ }
  updateNotifyBtn();
  try { const t = localStorage.getItem('nm-tab'); if (t) showTab(t); } catch {}
  connect();
  chartTimer = setInterval(() => { if (!$('#tab-overview').hidden) loadChart(); }, 30000);
  setInterval(() => state.status && renderStatus(state.status), 15000);
  initPush();
  eventsFromHash();
}
function eventsFromHash() { if (location.hash === '#events') showTab('watch', 'events'); }
window.addEventListener('hashchange', eventsFromHash);
if (!BASE && 'serviceWorker' in navigator) navigator.serviceWorker.register('sw.js', { updateViaCache: 'none' }).catch((e) => console.warn('SW', e));
start();

// A click on a "new program" event (or its push notification, via #proc=name) shows the program on the map.
// The map always shows, even long afterwards: if the program is missing from the last hour's traffic
// the address from the event (or the notification's link) is used.
async function openProcOnMap(name, ip) {
  showTab('overview');
  state.openProc = name;
  const live = state.status?.host_flows?.procs.some((p) => p.name === name);
  if (!live) {
    if (!ip) {
      try { ip = progIp((await api('/api/events?limit=1000')).find((e) => e.title === NEW_PROG + name)?.detail); } catch { /* no address */ }
    }
    if (ip) {
      try { state.mapExtra = { name, ...(await api(`/api/geo/${ip}`)), down: 0, up: 0 }; } catch { state.mapExtra = { name, ip }; }
    }
  }
  renderHostFlows();
  renderMap();
  if (!live) $('#hf-sub').textContent = `${name} has not used the internet in the last hour${ip ? `; showing ${ip} from the alert` : ''}.`;
  if (!live && ip) $('#trace-info').innerHTML = `<button class="link small" data-trace="${esc(ip)}">Trace ${esc(ip)}</button>`;
  setTimeout(() => $(live || ip ? '#map-panel' : '#hostflows').scrollIntoView({ behavior: 'smooth', block: 'center' }), 100);
}
$('#trace-info').addEventListener('click', (e) => {
  const b = e.target.closest('[data-trace]');
  if (b) traceRoute(b.dataset.trace);
});
['#events', '#recent-events'].forEach((sel) => $(sel).addEventListener('click', (e) => {
  const li = e.target.closest('[data-proc]');
  if (li) openProcOnMap(li.dataset.proc, li.dataset.ip);
}));
function procFromHash() {
  if (!location.hash.startsWith('#proc=')) return;
  const q = new URLSearchParams(location.hash.slice(1));
  state.pendingProc = { name: q.get('proc'), ip: q.get('ip') || '' };
  history.replaceState(null, '', location.pathname);
  if (state.status) { openProcOnMap(state.pendingProc.name, state.pendingProc.ip); state.pendingProc = null; }
}
window.addEventListener('hashchange', procFromHash);
procFromHash();
// Remember whether the domain list is expanded, so it does not collapse when the list is redrawn.
document.addEventListener('toggle', (e) => { if (e.target.classList?.contains('dns-box')) state.dnsOpen = e.target.open; }, true);

// ---------- Panels from modules ----------
// The pages are canvases: a module says where its boxes go with "place" ("network/wifi", "security", "cameras/garden").
// A part or a page that does not exist is made, and goes away with its last box. The status only carries a number that
// changes with the content; the panels are fetched when that number changes, so the live status stays small.
const PAGE_ICON = '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="4" y="4" width="7" height="7" rx="1.5"/><rect x="13" y="4" width="7" height="7" rx="1.5"/><rect x="4" y="13" width="7" height="7" rx="1.5"/><rect x="13" y="13" width="7" height="7" rx="1.5"/></svg>';
function mpPlace(key, p) {  // [page, part, the part's or page's name]. "tab" is the older way to say it.
  if (p.place) { const [page, part] = String(p.place).split('/'); return [/^[a-z][a-z0-9_-]*$/.test(page) ? page : 'overview', part || '', p.place_label || p.title || '']; }
  if (p.tab === 'devices') return ['devices', key, (p.title || '').replace(/ devices$/i, '')];
  return p.tab === 'tools' ? ['network', 'internet', ''] : [p.tab === 'settings' ? 'settings' : 'overview', '', ''];
}
function mpBox(key, p) {  // the element a box belongs in
  const [page, part, label] = mpPlace(key, p);
  if (page === 'overview') return $('#ov-grid');
  if (page === 'settings') return $(`.set-page[data-set="${CSS.escape(part)}"]`);
  let tab = $(`#tab-${page}`);
  if (!tab) {  // the module's own page
    tab = document.createElement('section');
    tab.id = `tab-${page}`; tab.className = 'tab'; tab.hidden = true; tab.dataset.own = '';
    tab.innerHTML = '<div class="seg subtabs" role="tablist" hidden></div>';
    $('#tab-settings').before(tab);
    const b = document.createElement('button');
    b.type = 'button'; b.setAttribute('role', 'tab'); b.setAttribute('aria-selected', 'false'); b.dataset.tab = page;
    b.innerHTML = `${PAGE_ICON}<span>${esc(label || page)}</span>`;
    $('.tabs').append(b);
  }
  let home = tab;
  if (tab.querySelector(':scope > .subtabs')) {
    const id = part || 'main';
    home = tab.querySelector(`:scope > .sub[data-sub="${CSS.escape(id)}"]`);
    if (!home) {
      home = document.createElement('div');
      home.className = 'sub'; home.dataset.sub = id; home.dataset.optional = ''; home.hidden = true;
      tab.append(home);
    }
    if ('optional' in home.dataset && (label || !home.dataset.label)) home.dataset.label = label || p.title || id;
  }
  let box = home.querySelector(':scope > .mod-panels');
  if (!box) { box = document.createElement('div'); box.className = 'mod-panels'; home.append(box); }
  return box;
}
// Boxes with the same "list" in the same place become one, whichever modules they come from.
function mpShared(box, p) {
  const home = box.closest('.sub, .set-page, .tab') || box;
  let el = home.querySelector(`[data-mp-list="${CSS.escape(p.list)}"]`);
  if (!el) {
    el = document.createElement('div');
    el.className = 'panel'; el.dataset.mpList = p.list; el.dataset.made = '';
    el.innerHTML = `<div class="panel-head"><h2>${esc(p.title || p.list)}</h2></div>`;
    if (box.id === 'ov-grid') { el.classList.add('ov-item'); el.dataset.ov = `list:${p.list}`; el.dataset.size = 'mod'; el.dataset.label = p.title || p.list; }
    box.append(el);
  }
  return el;
}
// On the module's own page under Settings, unless it names one of NetMaster's pages there ("settings/network").
const mpOwnPage = (p) => { const [page, part] = mpPlace('', p); return page === 'settings' && !(part && $(`.set-page[data-set="${CSS.escape(part)}"]`)); };
const modPanelRev = {};
const mpActMsg = {};  // "module/action/value/device" → {html, cls, t}: a button's answer, kept a while when the panel is drawn again
const mpOpen = {};    // "module/section" or "module/row key" → open, kept while the panel updates
const mpFilter = {};  // "module/section" → {q, bad}
const mpChoice = {};  // "module/action/device" → the value picked in its list, kept while the panel updates
// A module's buttons. "compact" (in a table row): a button with an icon shows only the icon, its label on hover.
// The icons are the module's own (svg markup by name, given through its view: nm.acts(acts, {compact, icons})).
function mpActs(mid, acts, compact = false, icons = null) {
  return `<span class="mp-acts">${(acts || []).map((a) => {
    const ico = (a.icon && icons?.[a.icon]) || '', only = compact && ico;
    return `<span class="mp-act${only ? ' mp-act-ico' : ''}" data-mp-act="${esc(mid)}" data-act-id="${esc(a.id)}" data-act-val="${esc(a.value ?? '')}" data-act-dev="${esc(a.device ?? '')}">
    ${a.options?.length ? `<select aria-label="${esc(a.label)}">${a.options.map((o) => `<option value="${esc(o.value)}"${mpChoice[`${mid}/${a.id}/${a.device ?? ''}`] === String(o.value) ? ' selected' : ''}>${esc(o.label)}</option>`).join('')}</select>` : ''}
    <button type="button" class="${a.style === 'primary' ? 'primary' : 'ghost'} small${a.style === 'danger' ? ' danger-text' : ''}${only ? ' mp-ibtn' : ''}"${only ? ` title="${esc(a.label)}" aria-label="${esc(a.label)}"` : ''}>${ico}${only ? '' : `${ico ? ' ' : ''}${esc(a.label)}`}</button>${mpMsgHtml(mid, a)}</span>`;
  }).join('')}</span>`;
}
function mpMsgHtml(mid, a) {  // per button: the same action on two rows (Remove) has its own answer
  const m = mpActMsg[`${mid}/${a.id}/${a.value ?? ''}/${a.device ?? ''}`];
  return m && Date.now() - m.t < 10000 ? `<span class="${m.cls}" data-act-msg>${m.html}</span>` : '<span class="small" data-act-msg></span>';
}
// Rows as a table: the name with its coloured dot, the value (parts translated one by one), the buttons.
function mpRows(mid, rows) {
  const acts = rows.some((r) => r.actions?.length);
  return `<div class="table-wrap"><table class="mp-table mp-list"><tbody>${rows.map((r) => {
    const k = `${mid}/${r.key || r.label}`;
    return `<tr class="${esc(r.state || '')}${r.sub ? ' mp-sub' : ''}" data-q="${esc(`${r.label} ${r.value || ''}`.toLowerCase())}">
    <td class="mp-name"><span class="dot"></span><b>${esc(r.label)}</b></td>
    <td class="mp-val">${String(r.value || '').split(' · ').map((x) => `<span>${esc(x)}</span>`).join(' · ')}
    ${r.detail ? `<details class="mp-raw" data-mp-open="${esc(k)}"${mpOpen[k] ? ' open' : ''}><summary class="small">Details</summary><pre>${esc(r.detail)}</pre></details>` : ''}</td>
    ${acts ? `<td class="mp-tacts">${r.actions?.length ? mpActs(mid, r.actions) : ''}</td>` : ''}</tr>`;
  }).join('')}</tbody></table></div>`;
}
// ---------- A module's own view ----------
// A module may ship web.js (and web.css), listed under "web" in its module.json. web.js is an ES module whose
// default export gets the helpers below and returns {views: {name: (section) => html}}; a section with
// "view": name is then drawn by the module itself, so a new look needs only a module update. Without it (or if
// it fails) NetMaster draws the section's rows as a plain list. Text in the html is translated like the rest of
// the page (the module's strings.tsv), so a view writes English.
const mpViews = {};  // module id → {ver, views}
const mpParts = (v) => String(v ?? '').split(' · ').map((x) => `<span>${esc(x)}</span>`).join(' · ');
async function mpLoadView(m) {
  const js = (m.web || []).find((f) => f.endsWith('.js'));
  if (!js) { delete mpViews[m.id]; return; }
  if (mpViews[m.id]?.ver === m.version) return;
  if (mpViews[m.id]) {  // updated: the old version's buttons and details sheet must not live on
    for (const k of mpListeners.keys()) if (k.startsWith(`${m.id}|`)) mpListeners.set(k, null);
    if (mpSheetFor === m.id) mpCloseSheet();
  }
  for (const css of (m.web || []).filter((f) => f.endsWith('.css'))) {
    let l = document.querySelector(`link[data-mp-css="${CSS.escape(`${m.id}/${css}`)}"]`);
    if (!l) { l = document.createElement('link'); l.rel = 'stylesheet'; l.dataset.mpCss = `${m.id}/${css}`; document.head.append(l); }
    l.href = `${BASE}/api/modules/${encodeURIComponent(m.id)}/web/${encodeURIComponent(css)}?v=${encodeURIComponent(m.version)}`;
  }
  try {
    const mod = await import(`${BASE}/api/modules/${encodeURIComponent(m.id)}/web/${encodeURIComponent(js)}?v=${encodeURIComponent(m.version)}`);
    mpViews[m.id] = { ver: m.version, views: (await mod.default(mpHelpers(m.id)))?.views || {} };
  } catch (err) {
    console.warn(`The view of module ${m.id} could not load`, err);
    mpViews[m.id] = { ver: m.version, views: {} };
  }
}
const mpListeners = new Map();  // "module id|type|selector", wired once → what the module's current version does
function mpHelpers(mid) {
  const mine = (t) => t.closest(`.mod-panel[data-mp="${CSS.escape(mid)}"]`) || (t.closest('#mp-sheet') && mpSheetFor === mid);
  return {
    esc, parts: mpParts,
    // the module's buttons, wired by NetMaster (pressing, confirming, answers)
    acts: (acts, o = {}) => mpActs(mid, acts, !!o.compact, o.icons),
    // what stays open or chosen between redraws (the panel is drawn again whenever the module's data changes)
    isOpen: (k) => !!mpOpen[`${mid}/${k}`], setOpen: (k, v) => { mpOpen[`${mid}/${k}`] = !!v; },
    // <details ${nm.openAttr('x')}>: NetMaster keeps it open or shut across redraws
    openAttr: (k) => `data-mp-open="${esc(`${mid}/${k}`)}"${mpOpen[`${mid}/${k}`] ? ' open' : ''}`,
    // kept in this browser, per module
    load: (k, dflt = null) => { try { return JSON.parse(localStorage.getItem(`nm-mp:${mid}/${k}`)) ?? dflt; } catch { return dflt; } },
    save: (k, v) => { try { if (v == null) localStorage.removeItem(`nm-mp:${mid}/${k}`); else localStorage.setItem(`nm-mp:${mid}/${k}`, JSON.stringify(v)); } catch { /* storage blocked */ } },
    redraw: () => mpRedraw(mid),
    // a list with columns, like NetMaster's own: sorting, choice of columns and side-scrolling come with it.
    // o: {id, columns: [{id, label, default: false (hidden from the start), first: -1}], rows: [{label, cells, sort: {col: number}}],
    // name, label(row) -> html, cell(value, row, col) -> html, attrs(row), acts(row) -> html, tools: html, empty}
    table: (o) => {
      const id = `${mid}/${o.id}`;
      listDefine(id, o.columns, () => mpRedraw(mid), `nm-mp:${mid}/cols/${o.id}`, `nm-mp:${mid}/sort/${o.id}`);
      return listHtml(id, { ...o, label: o.label || ((r) => `<b title="${esc(r.label)}">${esc(r.label)}</b>`), cell: (r, c) => { const v = r.cells?.[c.id]; return v == null || v === '' ? '' : o.cell ? o.cell(v, r, c) : mpParts(v); },
        val: (r, c) => (c ? r.sort?.[c] ?? sortVal(r.cells?.[c]) : r.label) });
    },
    // events inside the module's own panels and its details sheet: nm.on('click', '[data-x]', (e, el) => …)
    on: (type, sel, fn) => {
      const k = `${mid}|${type}|${sel}`;
      const wired = mpListeners.has(k);
      if (!mpListeners.get(k)) mpListeners.set(k, fn);
      if (wired) return;
      document.addEventListener(type, (e) => {
        const t = e.target.closest?.(sel);
        if (t && mine(t)) mpListeners.get(k)?.(e, t);
      });
    },
    // the details sheet at the side (as for a network device); draw() → {title, state, html}, drawn again on updates
    sheet: (draw) => mpOpenSheet(mid, draw),
  };
}
// The details sheet: NetMaster's frame (close, Escape, the phone's back button), the module's content.
let mpSheetFor = null, mpSheetDraw = null;
function mpOpenSheet(mid, draw) {
  const was = mpSheetFor;
  mpSheetFor = mid; mpSheetDraw = draw;
  $('#mp-sheet').hidden = false;
  document.body.classList.add('sheet-open');
  if (!was) { try { history.pushState({ mp: 1 }, ''); } catch { /* not allowed in this frame */ } }
  mpRenderSheet();
  $('#mp-sheet .sheet-box').scrollTop = 0;
  $('#mp-sheet .sheet-box').focus();
}
function mpCloseSheet(fromBack = false) {
  if (!mpSheetFor) return;
  mpSheetFor = mpSheetDraw = null;
  $('#mp-sheet').hidden = true;
  document.body.classList.remove('sheet-open');
  if (!fromBack && history.state?.mp) history.back();
}
function mpRenderSheet() {
  if (!mpSheetFor) return;
  let c = null;
  try { c = mpSheetDraw(); } catch (err) { console.warn(err); }
  if (!c) { mpCloseSheet(); return; }  // what it showed is gone
  $('#mp-sheet-body').innerHTML = `<div class="sheet-head"><div><h2 id="mp-sheet-name"><span class="mp-sdot ${esc(c.state || '')}"></span>${esc(c.title || '')}</h2></div>
      <button type="button" class="ghost sheet-x" data-mp-close aria-label="Close">✕</button></div>${c.html || ''}`;
}
window.addEventListener('popstate', () => { if (!history.state?.mp) mpCloseSheet(true); });
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && mpSheetFor && !document.querySelector('dialog[open]')) mpCloseSheet(); });
document.addEventListener('click', (e) => {
  if (mpSheetFor && (e.target.id === 'mp-sheet' || e.target.closest('[data-mp-close]'))) mpCloseSheet();
});
function mpSectionBody(mid, s) {
  const v = s.view && mpViews[mid]?.views?.[s.view];
  if (v) {
    try { return v(s); } catch (err) { console.warn(`Module ${mid}: view ${s.view} failed`, err); }
  }
  return s.rows?.length ? mpRows(mid, s.rows) : '';
}
const mpCount = (c) => c ? `<span class="mp-count" data-until="${Date.now() + c.seconds * 1000}">${esc(c.label || '')} <b></b></span>` : '';
function mpSection(mid, s) {
  const k = `${mid}/${s.id}`, open = k in mpOpen ? mpOpen[k] : !!s.open, f = mpFilter[k] || {};
  return `<details class="mp-sec" data-mp-open="${esc(k)}"${open ? ' open' : ''}><summary><b>${esc(s.title)}</b>${s.badge ? ` <span class="muted small">${String(s.badge).split(' · ').map((x) => `<span>${esc(x)}</span>`).join(' · ')}</span>` : ''}</summary>
    <div class="mp-sec-body">
    ${s.countdown ? mpCount(s.countdown) : ''}${s.actions?.length ? mpActs(mid, s.actions) : ''}
    ${s.note ? `<div class="muted small">${esc(s.note)}</div>` : ''}
    ${s.filter && s.rows?.length ? `<div class="mp-filter" data-mp-filter="${esc(k)}"><input type="search" placeholder="Filter" value="${esc(f.q || '')}">
      <label class="small"><input type="checkbox"${f.bad ? ' checked' : ''}> Only problems</label></div>` : ''}
    ${mpSectionBody(mid, s)}</div></details>`;
}
function mpApplyFilter(el) {
  for (const fb of el.querySelectorAll('[data-mp-filter]')) {
    const f = mpFilter[fb.dataset.mpFilter] || {};
    for (const li of fb.parentElement.querySelectorAll('[data-q]')) {  // the rows, in NetMaster's list or a module's view
      li.hidden = (f.q && !li.dataset.q.includes(f.q.toLowerCase())) || (f.bad && !/down|degraded/.test(li.className));
    }
  }
}
function mpTick() {
  for (const c of $$('.mod-panel [data-until]')) {
    const s = Math.max(0, Math.round((+c.dataset.until - Date.now()) / 1000));
    c.querySelector('b').textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
  }
}
setInterval(mpTick, 1000);
function refreshModPanel(mid) { delete modPanelRev[mid]; renderModPanels(state.status?.modules); }
document.addEventListener('toggle', (e) => {
  const d = e.target.closest?.('[data-mp-open]');
  if (d && e.target === d) mpOpen[d.dataset.mpOpen] = d.open;
}, true);
document.addEventListener('change', (e) => {
  const box = e.target.closest?.('.mod-panel .mp-act, #mp-sheet .mp-act, .dev-mods .mp-act');
  if (box && e.target.tagName === 'SELECT') mpChoice[`${box.dataset.mpAct}/${box.dataset.actId}/${box.dataset.actDev}`] = e.target.value;
});
document.addEventListener('input', (e) => {
  const fb = e.target.closest('[data-mp-filter]');
  if (!fb) return;
  mpFilter[fb.dataset.mpFilter] = { q: fb.querySelector('input[type=search]').value.trim(), bad: fb.querySelector('input[type=checkbox]').checked };
  mpApplyFilter(fb.closest('.mod-panel'));
});
document.addEventListener('click', async (e) => {
  const b = e.target.closest('.mod-panel .mp-act button, #mp-sheet .mp-act button, .dev-mods .mp-act button');
  if (!b) return;
  const box = b.closest('.mp-act'), msg = box.querySelector('[data-act-msg]'), mid = box.dataset.mpAct;
  b.disabled = true;
  msg.className = 'small muted'; msg.innerHTML = '<span class="spinner"></span> <span>Working…</span>';
  try {
    const r = await api(`/api/modules/${encodeURIComponent(mid)}/action/${box.dataset.actId}`, 'POST',
      { value: box.querySelector('select')?.value ?? (box.dataset.actVal || null), device: box.dataset.actDev || null });
    msg.className = 'small ok-text'; msg.innerHTML = r.message.trim() ? `✓ <span>${esc(r.message)}</span>` : '';  // a blank answer: the panel itself shows it
    mpActMsg[`${mid}/${box.dataset.actId}/${box.dataset.actVal}/${box.dataset.actDev}`] = { html: msg.innerHTML, cls: msg.className, t: Date.now() };
    b.disabled = false;
    const dev = b.closest('.dev-mods') && (b.closest('#dev-menu') ? state.devMenu : state.openDev);
    if (dev) setTimeout(() => loadDevMods(dev, true), 300);
    refreshModPanel(mid);  // at once, so the panel shows what started (and its progress)
  } catch (err) { msg.className = 'small danger-text'; msg.textContent = err.message; b.disabled = false; }
});
function mpShowBoxes() {
  for (const l of $$('[data-mp-list][data-made]')) if (!l.querySelector('[data-mp]')) l.remove();
  for (const b of $$('.mod-panels')) b.hidden = !b.querySelector('[data-mp]');
  for (const s of $$('.tab > .sub[data-optional]')) if (!s.querySelector('[data-mp]')) s.remove();
  for (const t of $$('.tab[data-own]')) {
    if (t.querySelector('[data-mp]')) continue;
    if (!t.hidden) showTab('overview');
    $(`.tabs [data-tab="${CSS.escape(t.id.slice(4))}"]`)?.remove();
    t.remove();
  }
  const want = state.wantTab;  // the page chosen last time was a module's own, and it is here now
  if (want && $(`#tab-${CSS.escape(want)}`)) { state.wantTab = null; showTab(want); }
  for (const t of $$('.tab')) if (t.querySelector(':scope > .subtabs')) renderSubs(t.id.slice(4));
}

// ---------- progress: a bar, the step going on and the time, for everything the user starts ----------
// Steps are [label, estimated seconds]. The bar follows the clock and never reaches the end before the answer.
const progPct = (e, total) => (e < total ? (e / total) * 90 : 90 + 9 * (1 - Math.exp(-(e - total) / Math.max(total, 1))));
const progStepHtml = (label, step, of) => `${of > 1 ? `<span>Step ${step} of ${of}</span> · ` : ''}<span>${esc(label)}</span>`;
function progHtml(p) {  // p: {label, step, of, started (ms), seconds (0: no estimate, a moving stripe)}
  return `<div class="prog${p.seconds ? '' : ' prog-open'}" role="status" data-prog-t0="${p.started}" data-prog-total="${p.seconds || 0}">
    <div class="prog-bar"><i></i></div>
    <div class="prog-txt small muted"><span class="spinner"></span> <span class="prog-step">${progStepHtml(p.label, p.step, p.of)}</span> · <span class="prog-secs">0 s</span></div></div>`;
}
function progTick(el) {
  const e = Math.max(0, (Date.now() - +el.dataset.progT0) / 1000), total = +el.dataset.progTotal;
  if (total) el.querySelector('.prog-bar i').style.width = `${progPct(e, total).toFixed(1)}%`;
  el.querySelector('.prog-secs').textContent = `${Math.round(e)} s`;
}
setInterval(() => $$('.prog[data-prog-t0]').forEach(progTick), 500);
// Shows a progress bar in out while fn runs, walking through the steps; gives back what fn gave.
async function withProgress(out, steps, fn) {
  const t0 = Date.now(), total = steps.reduce((a, s) => a + s[1], 0);
  out.hidden = false;
  out.className = 'tool-out small';
  out.innerHTML = progHtml({ label: steps[0][0], step: 1, of: steps.length, started: t0, seconds: total });
  const el = out.querySelector('.prog');
  progTick(el);
  let shown = 0;
  const iv = setInterval(() => {
    const e = (Date.now() - t0) / 1000;
    let acc = 0, i = 0;
    while (i < steps.length - 1 && e >= acc + steps[i][1]) acc += steps[i++][1];
    if (i !== shown) { shown = i; el.querySelector('.prog-step').innerHTML = progStepHtml(steps[i][0], i + 1, steps.length); }
  }, 250);
  try { return await fn(); } finally { clearInterval(iv); }
}
const doneIn = (t0) => `<span class="ok-text">✓</span> <span>Done in ${Math.max(1, Math.round((Date.now() - t0) / 1000))} s</span>`;
// For a button that starts something: progress right under the row it sits in, then the result for a while.
async function buttonProgress(b, steps, fn, result) {
  let out = b.parentElement.nextElementSibling;
  if (!out?.classList.contains('btn-prog')) { out = document.createElement('div'); out.className = 'btn-prog'; b.parentElement.after(out); }
  clearTimeout(out._hide);
  b.disabled = true;
  const t0 = Date.now();
  try {
    const r = await withProgress(out, steps, fn);
    out.className = 'tool-out small btn-prog';
    out.innerHTML = `${doneIn(t0)}${result ? ` · ${result(r)}` : ''}`;
    out._hide = setTimeout(() => out.remove(), 8000);
  } catch (err) {
    out.className = 'tool-out small btn-prog danger-text';
    out.textContent = err.message;
  }
  b.disabled = false;
}

// ---------- Network tools (Network → Internet), with the result right there ----------
const TOOL_STEPS = {
  speed: [['Measuring response time', 0.5], ['Measuring download', 1.5], ['Measuring upload', 1], ['Saving the result', 0.4]],
  scan: [['Asking the router for its devices', 1.5], ['Looking for devices on the network', 1.5], ['Reading the device list', 0.5]],
  ports: [['Trying the common ports on every device', 6], ['Comparing with the last scan', 0.5]],
  security: [['Checking that names lead to the right place (DNS)', 3], ['Looking for other DHCP servers', 3.5]],
  trace: [['Sending packets one step further at a time', 15], ['Looking up where each step is', 2]],
};
const TOOLS = {
  async speed() {
    const r = (await api('/api/speedtest', 'POST')).last;
    loadSpeed?.();
    return r ? [`${r.down_mbps} Mbit/s down`, `${r.up_mbps} Mbit/s up`, `${r.ping_ms} ms ping`].map((t) => `<span>${t}</span>`).join(' · ') : 'No result';
  },
  async trace() {
    const ip = $('#tool-trace-ip').value.trim();
    if (!ip) throw new Error('Write an IP address first');
    const hops = await api(`/api/trace/${encodeURIComponent(ip)}`, 'POST');
    return `<ol class="tool-hops">${hops.map((h) => `<li><span class="mono">${esc(h.ip)}</span>${h.ms != null ? ` · ${h.ms} ms` : ''}${h.geo ? ` · ${esc(geoText(h.geo))}` : ' · <span class="muted">private / unknown</span>'}</li>`).join('')}</ol>`;
  },
};
document.addEventListener('click', async (e) => {
  const b = e.target.closest('#net-tools [data-tool]');
  if (b) {
    const t = b.dataset.tool, out = $(`#net-tools [data-out="${t}"]`), t0 = Date.now();
    b.disabled = true;
    try {
      const html = await withProgress(out, TOOL_STEPS[t], TOOLS[t]);
      out.className = 'tool-out small';
      out.innerHTML = `${doneIn(t0)} · ${html}`;
    } catch (err) { out.className = 'tool-out small danger-text'; out.textContent = err.message; }
    b.disabled = false;
    return;
  }
});
function mpPanelHtml(mid, name, p) {
  const k = `${mid}/${p.id || 'main'}`, f = mpFilter[k] || {};
  const rows = p.rows || [], main = rows.filter((r) => r.label !== 'Tip'), tips = rows.filter((r) => r.label === 'Tip');
  return `${p.list && !p.subtitle && !p.link ? '' : `<div class="panel-head">${p.list ? '' : `<h2>${esc(p.title || name)}</h2>`}<span class="muted small">${String(p.subtitle || '').split(' · ').map((x) => `<span>${esc(x)}</span>`).join(' · ')}</span>
      ${p.link ? `<button type="button" class="link small" data-goto-tab="${esc(p.link.tab)}" data-goto-panel="${esc(p.link.panel ? `${mid}/${p.link.panel}` : '')}">${esc(p.link.label)}</button>` : ''}</div>`}
    ${p.svg ? `<div class="mp-img"><img alt="${esc(p.title || name)}" src="data:image/svg+xml;charset=utf-8,${encodeURIComponent(p.svg)}"></div>` : ''}
    ${p.countdown || p.actions?.length ? `<div class="mp-top">${mpCount(p.countdown)}${p.actions?.length ? mpActs(mid, p.actions) : ''}</div>` : ''}
    ${p.progress ? progHtml({ label: p.progress.label || '', step: p.progress.step || 1, of: p.progress.of || 1, started: (p.progress.started || Date.now() / 1000) * 1000, seconds: p.progress.seconds || 0 }) : ''}
    ${p.note ? `<div class="muted small">${esc(p.note)}</div>` : ''}
    ${p.filter && main.length ? `<div class="mp-filter" data-mp-filter="${esc(k)}"><input type="search" placeholder="Filter" value="${esc(f.q || '')}">
      <label class="small"><input type="checkbox"${f.bad ? ' checked' : ''}> Only problems</label></div>` : ''}
    ${main.length ? mpRows(mid, main) : ''}
    ${tips.length ? `<h3 class="sub-h">Suggestions</h3><ul class="mp-tips">${tips.map((t) => `<li>${esc(t.value)}</li>`).join('')}</ul>` : ''}
    ${(p.sections || []).map((s) => mpSection(mid, s)).join('')}
    ${p.charts ? `<details class="mp-sec" data-mp-open="${esc(`${k}/charts`)}"${mpOpen[`${k}/charts`] ?? p.charts !== 'folded' ? ' open' : ''}><summary><b>Last 24 hours</b></summary><div class="mp-charts" data-charts="${esc(mid)}">${modCharts(mid)}</div></details>` : ''}`;
}
// A module that measures something but draws no box of its own gets one under Monitoring, so that nothing it knows is
// only found in its settings. Certificates and StatusGator are in the list there already.
const IN_WATCH = new Set(['certs', 'statusgator']);
function mpPlain(m) {
  if (!m.enabled || m.panel || IN_WATCH.has(m.id)) return null;
  const rows = (m.devices?.length > 1 ? m.devices.flatMap((d) => d.rows.map((r) => ({ ...r, key: `${d.id}/${r.label}`, value: `${d.name} · ${r.value || ''}` }))) : m.rows || []).filter((r) => !r.setup);
  return rows.length || m.charts?.length ? { id: 'status', place: 'watch/watched', title: m.name, rows, charts: !!m.charts?.length } : null;
}
document.addEventListener('click', (e) => {
  const b = e.target.closest('.mod-panel [data-goto-tab]');
  if (!b) return;
  if (b.dataset.gotoTab === 'settings') {  // the module's own page, with the right fold open
    const mid = b.closest('.mod-panel').dataset.mp;
    if (b.dataset.gotoPanel) mpOpen[b.dataset.gotoPanel.replace('/', '/set:')] = true;
    go(`modules:=${mid}`);
    return;
  }
  const to = b.dataset.gotoPanel && $(`.mod-panel[data-mp-key="${CSS.escape(b.dataset.gotoPanel)}"]`);
  // a list that starts folded opens when you are sent to it
  to?.querySelectorAll('details.mp-sec[data-mp-open$="/all"]').forEach((d) => { d.open = true; mpOpen[d.dataset.mpOpen] = true; });
  const sub = to?.closest('.sub')?.dataset.sub;
  if (to) showTab(to.closest('.tab').id.slice(4), sub); else showTab(b.dataset.gotoTab);
  // again after a moment: lists above it may still be growing
  if (to?.previousElementSibling || to?.parentElement.previousElementSibling) for (const ms of [80, 500]) setTimeout(() => to.scrollIntoView({ block: 'start' }), ms); else window.scrollTo({ top: 0 });
});
// Panels with "tab": "settings" are the module's own choices. They are drawn on its page under Settings, each as a
// fold. That list is redrawn now and then, so the latest content is kept here.
const mpOwn = {};  // module id → [panel, …]
function mpSettings(mid) {
  const box = $(`#mod-panel [data-mod-own="${CSS.escape(mid)}"]`);
  if (!box) return;
  const ps = mpOwn[mid] || [], keys = ps.map((p) => `${mid}/${p.id}`);
  for (const el of [...box.children]) if (!keys.includes(el.dataset.mpKey)) el.remove();
  ps.forEach((p, i) => {
    let el = [...box.children].find((x) => x.dataset.mpKey === keys[i]);
    if (!el) {
      el = document.createElement('div');
      el.className = 'mod-panel mod-set'; el.dataset.mp = mid; el.dataset.mpKey = keys[i];
      box.append(el);
    }
    const k = `${mid}/set:${p.id}`;
    const html = `<details class="mp-sec" data-mp-open="${esc(k)}"${mpOpen[k] ?? p.open ? ' open' : ''}><summary><b>${esc(p.title)}</b></summary>${mpPanelHtml(mid, '', p)}</details>`;
    if (el.nmHtml !== html) { el.innerHTML = html; el.nmHtml = html; mpApplyFilter(el); }
  });
}
function renderModPanels(mods) {
  if (!$('#ov-grid')) return;
  const live = (mods || []).filter((m) => m.enabled && m.panel);
  // Just updated or restarted, and not done with its first round: what it drew before stays until then.
  const starting = (mods || []).filter((m) => m.enabled && m.running && !m.panel && !m.last_ok && !m.last_error);
  const plain = (mods || []).map((m) => [m, mpPlain(m)]).filter(([, p]) => p);
  for (const el of $$('.mod-panel[data-mp]')) {
    if (![...live, ...starting, ...plain.map(([m]) => m)].some((m) => m.id === el.dataset.mp)) { delete modPanelRev[el.dataset.mp]; delete mpOwn[el.dataset.mp]; el.replaceWith(); }
  }
  for (const [key, x] of Object.entries(mpRouters)) if (![...live, ...starting].some((m) => m.id === x.mid)) { delete mpRouters[key]; delete modPanelRev[x.mid]; }
  mpShowBoxes();
  for (const [m, p] of plain) mpDraw(m, { panels: [p] });
  for (const m of live) {
    const rev = `${m.version}/${m.panel}`;
    if (modPanelRev[m.id] === rev) continue;
    modPanelRev[m.id] = rev;
    Promise.all([api(`/api/modules/${encodeURIComponent(m.id)}/panel`), mpLoadView(m)]).then(([data]) => {
      mpData[m.id] = [m, data];
      mpDraw(m, data);
    }).catch((err) => { console.warn(err); delete modPanelRev[m.id]; });
  }
}
const mpData = {};  // module id → [module, its latest panels]: sorting and choosing columns needs no new fetch
const mpRedraw = (mid) => { if (mpData[mid]) mpDraw(...mpData[mid]); };
function mpDraw(m, data) {
  const keep = new Set();
  mpOwn[m.id] = (data.panels || []).filter(mpOwnPage);
  mpSettings(m.id);
  for (const [key, x] of Object.entries(mpRouters)) if (x.mid === m.id) delete mpRouters[key];
  for (const p of data.panels || []) {
    const key = `${m.id}/${p.id || 'main'}`;
    keep.add(key);
    if (mpOwnPage(p)) continue;
    if (p.router) {
      mpRouters[key] = { mid: m.id, p };
      for (const el of $$(`.mod-panel[data-mp-key="${CSS.escape(key)}"]`)) if (!el.closest('#routers')) el.remove();
      continue;
    }
    const home = mpBox(key, p), box = p.list ? mpShared(home, p) : home;
    let el = $(`.mod-panel[data-mp-key="${CSS.escape(key)}"]`);
    if (el && el.parentElement !== box) { el.remove(); el = null; }
    if (!el) { el = document.createElement('div'); el.className = p.list ? 'mod-panel mp-share' : `panel mod-panel${p.wide ? ' mp-wide' : ''}`; el.dataset.mp = m.id; el.dataset.mpKey = key;
      if (box.id === 'ov-grid') { el.classList.add('ov-item'); el.dataset.ov = `mp:${key}`; el.dataset.size = 'mod'; }
      box.append(el); }
    el.dataset.label = p.title || m.name;
    redrawBox(el, mpPanelHtml(m.id, m.name, p));
    mpApplyFilter(el);
  }
  renderRouters();
  mpRenderSheet();  // an open details sheet follows the new data
  for (const el of $$(`.mod-panel[data-mp="${CSS.escape(m.id)}"]`)) if (!keep.has(el.dataset.mpKey)) el.remove();
  mpShowBoxes();
  mpTick();
}

// ---------- Updates (Settings → Updates): NetMaster itself and the modules ----------
// Home Assistant does not let an app update itself, so there the button opens NetMaster's page in Home Assistant.
const haAppLink = (slug) => `https://my.home-assistant.io/redirect/supervisor_addon/?addon=${encodeURIComponent(slug)}`;
let modsWereUpdating = false;
function renderUpdate(u) {
  if (!u) return;
  state.update = u;
  const mods = u.modules || [], n = (u.available ? 1 : 0) + mods.length;
  const chip = $('#update-chip'), tab = $('[data-tab="settings"]');
  chip.hidden = !n;
  chip.textContent = n === 1 ? '1 update' : `${n} updates`;
  tab?.classList.toggle('has-update', !!n);
  const checked = u.checked ? ` · checked ${fmtAgo(u.checked)} ago` : '';
  const check = '<button type="button" class="link small" id="update-check">Check now</button>';
  const notes = u.notes && u.available ? `<details class="small"><summary>What's new</summary><pre class="update-notes">${esc(u.notes)}</pre></details>` : '';
  let html;
  if (u.updating) {
    html = `<div><b>Updating to ${esc(u.updating)}…</b></div><div class="muted small">NetMaster restarts in a minute or two. This page reloads by itself.</div>`;
  } else if (u.managed) {
    const slug = u.ha?.slug;
    const auto = u.ha?.auto_update ? '<div class="muted small">Automatic updates are on in Home Assistant, so it may update by itself.</div>' : '';
    html = u.available
      ? `<div><b>NetMaster ${esc(u.latest)} is available</b> <span class="muted small">(you have ${esc(u.current)})</span></div>${notes}
        <div class="row">${slug ? `<a class="primary btn" href="${haAppLink(slug)}" target="_blank" rel="noopener">Update in Home Assistant</a>` : ''}${check}</div>
        <div class="muted small">Home Assistant does not let an app update itself. The button opens NetMaster's page in Home Assistant: press Update there. Your settings and data are kept.</div>${auto}`
      : `<div>NetMaster ${esc(u.current)} · <span class="muted small">${u.ha ? 'up to date' : 'Home Assistant has not answered yet'}${checked}</span> ${check}</div>${auto}`;
  } else if (u.available) {
    html = `<div><b>NetMaster ${esc(u.latest)} is available</b> <span class="muted small">(you have ${esc(u.current)})</span></div>${notes}
      <div class="row">${u.can_update ? '<button type="button" class="primary" id="update-go">Update now</button>' : ''}
        ${u.url ? `<a class="small" href="${esc(u.url)}" target="_blank" rel="noopener">Release on GitHub</a>` : ''}${check}</div>
      ${u.why_not ? `<div class="muted small">${esc(u.why_not)}</div>` : ''}`;
  } else {
    html = `<div>NetMaster ${esc(u.current)} · <span class="muted small">${u.latest ? 'up to date' : 'no release found yet'}${checked}</span> ${check}</div>`;
  }
  if (u.error && !u.updating) html += `<div class="small warn-text">${esc(u.error)}</div>`;
  const box = $('#update-box');
  if (box.dataset.html !== html) { box.innerHTML = html; box.dataset.html = html; }

  // Modules with a newer version, each with its own button, and one for all of them.
  const busy = new Set(u.modules_updating || []), jobs = u.module_jobs || {};
  const row = (m) => {
    const j = jobs[m.id];
    const right = j?.running ? `<span class="muted small">${esc(j.step || 'Updating')} · ${j.pct || 0} %</span>`
      : busy.has(m.id) ? '<span class="muted small">Waiting…</span>'
        : `<button type="button" class="ghost small" data-mod-update="${esc(m.id)}">Update</button>`;
    return `<div class="mod-up"><span><b>${esc(m.name)}</b> <span class="muted small">${esc(m.installed)} → ${esc(m.available)}</span></span>${right}
      ${j?.error ? `<div class="small danger-text">${esc(j.error)}</div>` : ''}</div>`;
  };
  const mhtml = mods.length
    ? `${mods.map(row).join('')}${mods.length > 1 && !busy.size ? `<div class="row"><button type="button" class="primary" id="mod-update-all">Update all modules (${mods.length})</button></div>` : ''}`
    : `<div class="muted small">All installed modules are up to date.</div>`;
  const mbox = $('#mod-updates'), mfull = mhtml + (u.modules_error ? `<div class="small warn-text">${esc(u.modules_error)}</div>` : '');
  if (mbox.dataset.html !== mfull) { mbox.innerHTML = mfull; mbox.dataset.html = mfull; }
  // When module updates finish, the module cards show the new versions without a reload.
  const updatingNow = busy.size > 0 || Object.values(jobs).some((j) => j.running);
  if (modsWereUpdating && !updatingNow) renderModules();
  modsWereUpdating = updatingNow;

  renderOvState();
}
const gotoUpdate = () => openSetting('updates');
function updateFromHash() {
  if (location.hash !== '#update') return;
  history.replaceState(null, '', location.pathname);
  gotoUpdate();
}
window.addEventListener('hashchange', updateFromHash);
updateFromHash();
document.addEventListener('click', async (e) => {
  if (e.target.id === 'update-check') {
    e.target.disabled = true; e.target.textContent = 'Checking…';
    try { renderUpdate(await api('/api/update?check=1')); } catch (err) { alert(err.message); }
    $('#update-box').dataset.html = ''; renderUpdate(state.update);  // redraw even when nothing changed, so the button comes back
  } else if (e.target.id === 'update-go') {
    if (!confirm(`Update NetMaster to ${state.update.latest}?\n\nNetMaster stops for a minute or two while it updates. Your settings and data are kept.`)) return;
    e.target.disabled = true; e.target.textContent = 'Starting…';
    try { renderUpdate(await api('/api/update', 'POST')); } catch (err) { alert(err.message); e.target.disabled = false; e.target.textContent = 'Update now'; }
  } else if (e.target.id === 'mod-update-all' || e.target.dataset.modUpdate) {
    const ids = e.target.dataset.modUpdate ? [e.target.dataset.modUpdate] : undefined;
    e.target.disabled = true;
    try { renderUpdate(await api('/api/update/modules', 'POST', ids ? { ids } : {})); } catch (err) { alert(err.message); e.target.disabled = false; }
  }
});
api('/api/update').then(renderUpdate).catch(() => {});
