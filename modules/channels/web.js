// Wi-Fi and Zigbee: how this module's sections look in NetMaster (0.3.0+). NetMaster gives the helpers (nm) and
// draws the frame; everything here is this module's own, so a new look needs only a module update.
// Text is written in English and translated by NetMaster with this module's strings.tsv.

const ICONS = {
  check: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/></svg>',
  remove: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7h16"/><path d="M9 7V4h6v3"/><path d="M6 7l1 13h10l1-13"/><path d="M10 11v6M14 11v6"/></svg>',
  close: '<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg>',
};
// a step: done, now, failed, needs a look, or still to come
const STEP_MARK = { done: '✓', fail: '!', warn: '!' };

export default function setup(nm) {
  const { esc, parts } = nm;
  const bySec = {};  // section id → {row key → {cols, row}}: what the details sheet shows (new at every redraw)

  // A cell is text or {text, state, dot, tip}: "dot" draws a coloured dot, "tip" is the longer story (on hover).
  const cell = (c) => {
    if (c == null || c === '') return '<span class="muted">–</span>';
    const o = typeof c === 'object' ? c : { text: String(c) };
    const main = `${o.dot != null ? `<span class="zb-dot ${esc(o.dot)}"></span>` : ''}<span class="zb-txt${o.state ? ` st-${esc(o.state)}` : ''}">${parts(o.text)}</span>`;
    return o.tip ? `<span class="zb-tipped" tabindex="0">${main}<span class="zb-tip" role="tooltip">${parts(o.tip)}</span></span>` : main;
  };
  const empty = (v) => v == null || v === '';

  // One line per device; a click on a row opens the details. Sorting and the choice of columns are NetMaster's.
  function table(s) {
    const rows = bySec[s.id] = {};
    for (const r of s.rows) rows[r.key || r.label] = { cols: s.columns, row: r };
    return nm.table({
      id: s.id, columns: s.columns, rows: s.rows, name: s.name_label || 'Name', cell,
      attrs: (r) => `class="${esc(r.state || '')}" data-zb-row="${esc(r.key || r.label)}" tabindex="0" data-q="${esc(`${r.label} ${r.value || ''}`.toLowerCase())}"`,
      acts: (r) => (r.actions?.length ? nm.acts(r.actions, { compact: true, icons: ICONS }) : ''),
    });
  }

  // The details sheet: every column (the word and its story), the buttons and ZHA's own facts.
  function details(k) {
    const x = Object.values(bySec).find((m) => m[k])?.[k];  // gone when the device is
    if (!x) return null;
    const r = x.row, both = (v) => (typeof v === 'object' && v.tip ? { ...v, text: `${v.text} · ${v.tip}`, tip: null } : v);
    const facts = x.cols.map((c) => [c.label, r.cells?.[c.id]]).filter(([, v]) => !empty(v));
    return {
      title: r.label, state: r.state,
      html: `${r.actions?.length ? `<div class="zb-sheet-acts">${nm.acts(r.actions, { icons: ICONS })}</div>` : ''}
        <dl class="zb-facts">${facts.map(([l, v]) => `<dt>${esc(l)}</dt><dd>${cell(both(v))}</dd>`).join('')}</dl>
        ${r.detail ? `<h3 class="sub-h">Details</h3><pre class="zb-raw">${esc(r.detail)}</pre>` : ''}`,
    };
  }
  const openRow = (tr) => { const k = tr.dataset.zbRow; nm.sheet(() => details(k)); };
  nm.on('click', 'tr[data-zb-row]', (e, tr) => { if (!e.target.closest('button, a, input, select, .mp-act')) openRow(tr); });
  nm.on('keydown', 'tr[data-zb-row]', (e, tr) => {
    if (e.target === tr && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); openRow(tr); }
  });
  // What ZHA did and its log: time, device, what happened, newest first; a click shows ZHA's original text.
  function timeline(s) {
    return `<div class="table-wrap"><table class="mp-table zb-tl"><thead><tr><th>Time</th><th>Device</th><th>What happened</th></tr></thead><tbody>${s.rows.map((r) => {
      const txt = r.text ?? r.value ?? '';
      const t = `<span class="${r.state === 'down' ? 'st-down' : ''}">${parts(txt)}</span>`;
      return `<tr class="${esc(r.state || '')}" data-q="${esc(`${r.label} ${txt}`.toLowerCase())}"><td class="zb-time">${esc(r.time || '')}</td>
        <td class="zb-who-col"><span class="zb-dot ${esc(r.state || '')}"></span><b>${esc(r.label)}</b></td>
        <td><span class="zb-who"><span class="zb-dot ${esc(r.state || '')}"></span><b>${esc(r.label)}</b></span>${r.detail
          ? `<details class="zb-det" ${nm.openAttr(`tl/${r.key || r.label}`)}><summary>${t}<span class="zb-more" aria-hidden="true">›</span></summary><pre>${esc(r.detail)}</pre></details>` : t}</td></tr>`;
    }).join('')}</tbody></table></div>`;
  }

  // Adding a device: the whole way as numbered steps (where we are now), what to do, then one line per device
  // that joined; a line opens for its steps, the checks and what to do next.
  const stepsHtml = (steps, cur) => `<ol class="zb-steps">${steps.map((x, i) => `<li class="zb-step ${esc(x.st)}"${i === cur ? ' aria-current="step"' : ''}>
      <span class="zb-num">${STEP_MARK[x.st] || i + 1}</span><span class="zb-lbl">${esc(x.label)}</span></li>`).join('')}</ol>`;
  const mini = (steps) => `<span class="zb-mini" aria-hidden="true">${steps.map((x) => `<i class="${esc(x.st)}" title="${esc(x.label)}"></i>`).join('')}</span>`;
  const status = (c) => `${c.status_label ? `<span>${esc(c.status_label)}</span>: ` : ''}${parts(c.status)}`;
  function card(c) {
    return `<li class="zb-card ${esc(c.state || '')}"><details ${nm.openAttr(`join/${c.key}`)}>
      <summary><span class="zb-dot ${esc(c.state || '')}"></span><b class="zb-cname" title="${esc(c.name)}">${esc(c.name)}</b>${mini(c.steps)}
        <span class="zb-cstat${c.state === 'down' ? ' st-down' : ''}">${status(c)}</span><span class="zb-time">${esc(c.time)}</span><span class="zb-more" aria-hidden="true">›</span></summary>
      <div class="zb-cbody">
        <div class="small muted">${parts(c.kind)}</div>
        ${stepsHtml(c.steps, c.steps.findIndex((x) => x.st !== 'done'))}
        <div class="zb-times small muted">${c.steps.filter((x) => x.time).map((x) => `<span><span>${esc(x.label)}</span> ${esc(x.time)}</span>`).join(' · ')}</div>
        ${c.rows?.length ? `<table class="mp-table zb-checks"><tbody>${c.rows.map((r) => `<tr class="${esc(r.state || '')}">
          <th><span class="zb-dot ${esc(r.state || '')}"></span>${esc(r.label)}</th>
          <td>${parts(r.value)}${r.actions?.length ? ` ${nm.acts(r.actions, { icons: ICONS })}` : ''}
          ${r.detail ? `<details class="zb-det"><summary class="small">Details</summary><pre>${esc(r.detail)}</pre></details>` : ''}</td></tr>`).join('')}</tbody></table>` : ''}
        <details class="zb-det"><summary class="small">Details</summary><pre>${esc(c.detail)}</pre></details>
      </div></details>
      <span class="zb-cacts">${nm.acts(c.actions, { compact: true, icons: ICONS })}</span></li>`;
  }
  // Nothing shows up? Opens by itself once when nothing came; after that it stays as the person left it.
  let helpAuto = false;
  function help(h) {
    if (h.open && !helpAuto) { helpAuto = true; nm.setOpen('pair-help', true); }
    if (!h.open) helpAuto = false;
    return `<details class="zb-help" ${nm.openAttr('pair-help')}><summary>${esc(h.title)}</summary>
      ${h.heard ? `<p class="small"><b>${esc(h.heard)}</b></p>` : ''}<ul>${h.items.map((x) => `<li>${esc(x)}</li>`).join('')}</ul></details>`;
  }
  function pairing(s) {
    const f = s.flow;
    if (!f) return '';
    return `<div class="zb-flow ${esc(f.state || '')}">${stepsHtml(f.steps, f.at)}
      <div class="zb-flowmsg">${f.who ? `<b>${esc(f.who)}</b> ` : ''}${f.status ? `<span class="${f.state === 'down' ? 'st-down' : ''}">${status(f)}</span> ` : ''}${f.msg ? `<span>${esc(f.msg)}</span>` : ''}</div>
      ${f.help ? help(f.help) : ''}</div>
      ${(s.heard || []).map((h) => `<div class="zb-heard small"><span class="zb-dot ${esc(h.state || '')}"></span><b>${esc(h.label)}</b> ${parts(h.value)}</div>`).join('')}
      ${s.cards?.length ? `<ul class="zb-cards">${s.cards.map(card).join('')}</ul>` : ''}`;
  }

  // The stick: a clear answer first, then what needs a look; every other part is folded. A row with "sub" rows after
  // it opens to show them; a "tool" row is a button with what it does.
  function stick(s) {
    const groups = [];
    for (const r of s.rows) { if (r.sub && groups.length) groups[groups.length - 1].subs.push(r); else groups.push({ r, subs: [] }); }
    const bad = (x) => /down|degraded/.test(x || ''), q = (r) => `data-q="${esc(`${r.label} ${r.value || ''}`.toLowerCase())}"`;
    const line = (r) => `<span class="zb-k">${bad(r.state) || r.key?.startsWith('ping-') ? `<span class="zb-dot ${esc(r.state)}"></span>` : ''}<span>${esc(r.label)}</span></span><span class="zb-v">${parts(r.value)}</span>`;
    const raw = (r) => (r.detail ? `<details class="zb-det" ${nm.openAttr(`stick/raw/${r.key}`)}><summary class="small">Details</summary><pre class="zb-raw">${esc(r.detail)}</pre></details>` : '');
    const rowHtml = ({ r, subs }) => {
      if (r.head) return `<li class="zb-head ${esc(r.state)}"><span class="zb-dot ${esc(r.state)}"></span><div><b>${esc(r.label)}</b><div class="small muted">${parts(r.value)}</div></div></li>`;
      if (r.tool) return `<li class="zb-tool"><div><b>${esc(r.label)}</b><div class="small muted">${esc(r.value)}</div></div>${nm.acts(r.actions)}</li>`;
      if (subs.length) return `<li class="zb-fold ${esc(r.state || '')}" ${q(r)}><details ${nm.openAttr(`stick/${r.key}`)}><summary>${line(r)}<span class="zb-more" aria-hidden="true">›</span></summary>
        <ul class="zb-list">${subs.map((x) => `<li class="zb-line"><div class="zb-lr">${line(x)}</div>${raw(x)}</li>`).join('')}</ul></details></li>`;
      return `<li class="zb-line ${esc(r.state || '')}" ${q(r)}><div class="zb-lr">${line(r)}${r.actions?.length ? nm.acts(r.actions, { compact: true, icons: ICONS }) : ''}</div>${raw(r)}</li>`;
    };
    const tools = groups.filter((g) => g.r.tool);  // the buttons last, after what they are about
    const pings = groups.filter((g) => g.r.key?.startsWith('ping-'));
    const facts = groups.filter((g) => !tools.includes(g) && !pings.includes(g));
    return `<div class="zb-stick ${esc(s.state || '')}"><ul class="zb-list">${facts.map(rowHtml).join('')}</ul>
      ${tools.length ? `<ul class="zb-list zb-tools">${tools.map(rowHtml).join('')}${pings.map(rowHtml).join('')}</ul>` : ''}</div>`;
  }

  // The channels: every network as a shape over the channels it uses, higher when it is stronger, with its name above.
  // Drawn in real pixels, so a new size gives more room and never smaller text. Names always win: where they do not
  // fit, the picture grows.
  const SVG_BANDS = [
    { band: 2, title: '2.4 GHz', lo: 2398, hi: 2490, freq: (c) => (c === 14 ? 2484 : 2407 + 5 * c), ticks: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13] },
    { band: 5, title: '5 GHz', freq: (c) => 5000 + 5 * c, ticks: [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165, 169, 173, 177] },
    { band: 6, title: '6 GHz', freq: (c) => 5950 + 5 * c, ticks: Array.from({ length: 59 }, (_, i) => 1 + 4 * i) },
  ];
  const BT = { 37: 2402, 38: 2426, 39: 2480 }, LANE = 15, MINH = 90;
  const LEVEL = ['Very weak', 'Weak', 'Fairly strong', 'Strong'];
  const pen = document.createElement('canvas').getContext('2d');
  const textW = (t, bold) => { pen.font = `${bold ? '600 ' : ''}12px system-ui, "Segoe UI", Arial, sans-serif`; return pen.measureText(t).width; };
  const fit = (t, max, bold) => { if (textW(t, bold) <= max) return t; let s = [...t]; while (s.length > 3 && textW(`${s.join('')}…`, bold) > max) s.pop(); return `${s.join('')}…`; };
  const asIs = (t) => `\u2060${esc(t)}`;  // a name is never translated: the invisible mark keeps it from matching a word
  let spec = null, size = nm.load('spectrum', {}) || {};

  // Where each name goes: centred over its channels, at the top of its shape, else the nearest free place.
  function place(nets, x, W, H) {
    const groups = new Map();  // access points that share name, channel and width share one name in the picture
    for (const n of nets) { const k = `${n.ssid}|${n.lo}|${n.hi}`; (groups.get(k) || groups.set(k, []).get(k)).push(n); }
    const taken = [], out = [], lanes = Math.max(1, Math.floor((H + LANE) / LANE));
    for (const g of [...groups.values()].sort((a, b) => b[0].own - a[0].own || (b[0].signal ?? -100) - (a[0].signal ?? -100))) {
      const n = g[0], tail = ` · ${n.ch}${g.length > 1 ? ` ×${g.length}` : ''}`;
      const name = fit(n.ssid || 'Hidden', Math.min(W - 40, 190), n.own), w = textW(name + tail, n.own) + 8;
      const cx = Math.max(w / 2, Math.min(W - w / 2, (x(n.lo) + x(n.hi)) / 2)), want = Math.min(lanes - 1, Math.max(0, Math.round((H - peak(n, H)) / LANE)));
      const free = (l) => l >= 0 && l < lanes && !taken.some((t) => t.l === l && Math.abs(t.cx - cx) < (t.w + w) / 2);
      let l = -1;
      for (let d = 0; d < lanes && l < 0; d++) l = free(want + d) ? want + d : free(want - d) ? want - d : -1;
      if (l < 0) return null;  // no room: the caller makes the picture taller
      taken.push({ l, cx, w }); out.push({ n, name, tail, cx, y: l * LANE });
    }
    return out;
  }
  const peak = (n, H) => Math.max(10, Math.min(1, ((n.signal ?? -90) + 95) / 55) * H);

  function drawBand(b, nets, W, H, zb) {
    const lo = b.lo ?? Math.min(...nets.map((n) => n.lo), b.freq(b.ticks[0]) - 10) - 10, hi = b.hi ?? Math.max(...nets.map((n) => n.hi), b.freq(b.ticks[0]) + 150) + 10;
    const x = (f) => (f - lo) / (hi - lo) * W;
    let names = place(nets, x, W, H);
    while (!names) { H += LANE; names = place(nets, x, W, H); }
    const top = 40, base = top + H, g = [`<text class="zb-sp-title" x="0" y="14">${b.title}</text>`, `<line class="zb-sp-axis" x1="0" y1="${base}" x2="${W}" y2="${base}"/>`];
    let last = -99;
    for (const c of b.ticks) {
      const f = b.freq(c), px = x(f);
      if (f < lo || f > hi) continue;
      g.push(`<line class="zb-sp-axis" x1="${px}" y1="${base}" x2="${px}" y2="${base + 4}"/>`);
      if (px - last >= 22 && px < W - 8) { g.push(`<text class="zb-sp-tick" x="${px}" y="${base + 16}">${c}</text>`); last = px; }
    }
    let bottom = base + 20;
    if (zb) {
      const zy = base + 52;
      for (const [c, f] of Object.entries(BT)) g.push(`<line class="zb-sp-bt" x1="${x(f)}" y1="${base - 8}" x2="${x(f)}" y2="${base}"/>`);
      g.push(`<text class="zb-sp-zb" x="0" y="${zy + 13}">Zigbee</text>`);
      for (const [c, e] of Object.entries(zb.noise)) {
        const px = x(2405 + 5 * (c - 11)), cur = +c === zb.channel, h = 4 + (e || 0) / 100 * 24;
        g.push(`<rect class="zb-sp-noise${cur ? ' now' : ''}" x="${px - 5}" y="${zy - h}" width="10" height="${h}"/>`);
        if (W > 380 || cur) g.push(`<text class="zb-sp-tick${cur ? ' zb-sp-zb' : ''}" x="${px}" y="${zy + 13}">${c}</text>`);
        if (cur) g.push(`<line class="zb-sp-zbline" x1="${px}" y1="${top}" x2="${px}" y2="${zy - h}"/>`);
      }
      bottom = zy + 18;
    }
    // the strongest first, so a weaker one in front of it can still be pointed at
    const shapes = [...nets].sort((a, c) => (c.signal ?? -100) - (a.signal ?? -100)).map((n) => {
      const x1 = x(n.lo), x2 = x(n.hi), s = Math.min(10, (x2 - x1) / 5), y = base - peak(n, H);
      return `<path class="zb-sp-net${n.own ? ' own' : ''}${n.bad ? ' bad' : ''}" data-net="${esc(n.id)}" d="M${x1},${base}L${x1 + s},${y}L${x2 - s},${y}L${x2},${base}Z"/>`;
    });
    const labels = names.map(({ n, name, tail, cx, y }) => `<text class="zb-sp-name${n.own ? ' own' : ''}" data-net="${esc(n.id)}" tabindex="0" x="${cx}" y="${top + y - 4}"><tspan>${n.ssid ? asIs(name) : name}</tspan><tspan class="zb-sp-ch">${tail}</tspan></text>`);
    return `<svg width="${W}" height="${bottom}" viewBox="0 0 ${W} ${bottom}" role="group" aria-label="${b.title}">${g.join('')}${shapes.join('')}${labels.join('')}</svg>`;
  }

  const specEl = () => document.querySelector('.mod-panel .zb-spec');
  let drawn = '';
  function paint() {
    const el = specEl(), plot = el?.querySelector('.zb-sp-plot'), W = Math.floor(plot?.clientWidth || 0);
    if (!W || !spec) return;
    const key = `${W}/${size.h}`;
    if (plot.childElementCount && drawn === key) return;
    drawn = key;
    const bands = SVG_BANDS.map((b) => [b, spec.nets.filter((n) => n.band === b.band)]).filter(([b, n]) => b.band === 2 || n.length);
    const H = Math.max(MINH, ((size.h || 220 * bands.length + 60) - 46 - 62 * bands.length) / bands.length);
    plot.innerHTML = bands.map(([b, n]) => drawBand(b, n, W, H, b.band === 2 ? spec.zigbee : null)).join('');
    hideTip();
  }
  const seen = new ResizeObserver(() => paint());
  function applySize(el) {  // the whole box gets the chosen width, never wider than there is room for
    const box = el.closest('.mod-panel');
    box.style.width = size.w ? `${size.w}px` : '';
    box.style.maxWidth = '100%';
  }
  function mount() {
    const el = specEl();
    if (!el) return;
    seen.disconnect();
    seen.observe(el.querySelector('.zb-sp-plot'));
    applySize(el);
    paint();
  }
  const hash = (t) => { let h = 0; for (let i = 0; i < t.length; i++) h = (h * 31 + t.charCodeAt(i)) | 0; return h; };
  function spectrum(s) {
    spec = s;
    queueMicrotask(mount);  // as soon as NetMaster has put it on the page, before it is shown
    return `<div class="zb-spec" data-rev="${hash(JSON.stringify([s.nets, s.zigbee]))}"><div class="zb-sp-plot"></div>
      <div class="zb-sp-tip" role="tooltip" hidden></div>
      <button type="button" class="zb-sp-grip" title="Drag to change the size. Double-click for the normal size." aria-label="Change the size"></button></div>`;
  }

  // What is known about the network under the pointer (or the finger, or the keyboard).
  const row = (l, v) => (v == null || v === '' ? '' : `<dt>${l}</dt><dd>${v}</dd>`);
  function tipHtml(n) {
    const weak = /^(Open|WEP|WPA)$/.test(n.security || '');
    return `<b class="${n.own ? 'own' : ''}">${n.ssid ? asIs(n.ssid) : 'Hidden network'}</b> <span class="muted">${n.own ? 'Your network' : 'Neighbour'}</span><dl>
      ${row('Router', n.router && asIs(n.router))}
      ${row('Security', n.security && `<span class="${weak ? 'st-down' : ''}">${esc(n.security === 'Open' ? 'No password' : n.security)}</span>`)}
      ${row('Channel', `<span>${n.ch}</span>${n.width ? ` · <span>${n.width} MHz</span>` : ''}`)}
      ${row('Signal', `<span>${LEVEL[n.level]}</span>${n.signal != null ? ` · <span>${Math.round(n.signal)} dBm</span>` : ''}`)}
      ${row('Standard', n.wifi && `Wi-Fi ${n.wifi}`)}
      ${row('Connected devices', n.clients)}
      ${row('Channel in use', n.load != null ? `${n.load} %` : '')}
      ${row('Address', esc(n.id))}
      ${n.clash.length ? row('Shares channels with', asIs(n.clash.join(', '))) : ''}</dl>
      ${n.own && !n.ssid ? '<div class="muted">Your own router sends it, usually to link mesh units or extenders. It does not count as a disturbance.</div>' : ''}
      ${n.own && n.zigbee ? '<div class="st-down">Overlaps your Zigbee channel</div>' : ''}`;
  }
  let tipFor = null;
  function hideTip() {
    tipFor = null;
    const el = specEl();
    if (!el) return;
    el.querySelector('.zb-sp-tip').hidden = true;
    el.querySelectorAll('.hot').forEach((x) => x.classList.remove('hot'));
  }
  function showTip(t, at) {
    const el = specEl(), n = spec?.nets.find((x) => x.id === t.dataset.net);
    if (!el || !n || grip) return;
    const tip = el.querySelector('.zb-sp-tip'), r = el.getBoundingClientRect();
    if (tipFor !== n.id) {
      hideTip();
      tipFor = n.id;
      tip.innerHTML = tipHtml(n);
      tip.hidden = false;
      el.querySelectorAll(`[data-net="${CSS.escape(n.id)}"]`).forEach((x) => x.classList.add('hot'));
    }
    const px = at.x - r.left, py = at.y - r.top, w = tip.offsetWidth, h = tip.offsetHeight;
    tip.style.left = `${Math.max(0, Math.min(r.width - w, px + 14 + w > r.width ? px - w - 14 : px + 14))}px`;
    tip.style.top = `${at.y + 14 + h > innerHeight && py - h - 10 > -r.top ? py - h - 10 : py + 14}px`;
  }
  const mid = (t) => { const r = t.getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.bottom }; };
  nm.on('pointermove', '.zb-spec', (e) => {
    const t = e.target.closest('[data-net]');
    if (t) showTip(t, { x: e.clientX, y: e.clientY }); else if (e.pointerType === 'mouse') hideTip();
  });
  nm.on('click', '.zb-spec', (e) => { const t = e.target.closest('[data-net]'); if (t) showTip(t, { x: e.clientX, y: e.clientY }); else hideTip(); });
  nm.on('pointerout', '.zb-spec', (e, el) => { if (e.pointerType === 'mouse' && !el.contains(e.relatedTarget)) hideTip(); });
  nm.on('focusin', '.zb-sp-name', (e, t) => { if (t.matches(':focus-visible')) showTip(t, mid(t)); });
  nm.on('focusout', '.zb-sp-name', () => hideTip());

  // The size: drag the corner, or use the arrow keys on it. Kept in this browser.
  let grip = null;
  function resize(w, h) {
    const el = specEl(), box = el.closest('.mod-panel'), max = box.parentElement.clientWidth;
    size = { w: w >= max - 12 ? null : Math.max(Math.min(320, max), Math.round(w)), h: Math.max(240, Math.round(h)) };  // the whole width: follows the window
    applySize(el);
    paint();
  }
  const now = () => { const el = specEl(); return { w: el.closest('.mod-panel').offsetWidth, h: size.h || el.querySelector('.zb-sp-plot').offsetHeight }; };
  nm.on('pointerdown', '.zb-sp-grip', (e, g) => {
    if (e.button) return;
    e.preventDefault();
    hideTip();
    grip = { x: e.clientX, y: e.clientY + scrollY, ...now() };
    try { g.setPointerCapture(e.pointerId); } catch { /* the pointer is already gone */ }
  });
  nm.on('pointermove', '.zb-sp-grip', (e) => { if (grip) resize(grip.w + e.clientX - grip.x, grip.h + e.clientY + scrollY - grip.y); });
  for (const t of ['pointerup', 'pointercancel']) nm.on(t, '.zb-sp-grip', () => { if (grip) { grip = null; nm.save('spectrum', size); } });
  nm.on('dblclick', '.zb-sp-grip', () => { size = {}; nm.save('spectrum', null); applySize(specEl()); paint(); });
  nm.on('keydown', '.zb-sp-grip', (e) => {
    const d = { ArrowLeft: [-40, 0], ArrowRight: [40, 0], ArrowUp: [0, -40], ArrowDown: [0, 40] }[e.key];
    if (!d) return;
    e.preventDefault();
    const s = now();
    resize(s.w + d[0], s.h + d[1]);
    nm.save('spectrum', size);
  });

  return { views: { devices: table, timeline, pairing, stick, spectrum } };
}
