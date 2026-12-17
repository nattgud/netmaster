// UniFi: how this module's sections look in NetMaster (0.2.25+). NetMaster gives the helpers (nm) and draws the
// frame. Text is written in English and translated by NetMaster with this module's strings.tsv.

const svg = (d) => `<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;
const ICONS = {
  locate: svg('<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/>'),
  restart: svg('<path d="M20 11a8 8 0 1 0-2.3 5.7"/><path d="M20 4v7h-7"/>'),
  reconnect: svg('<path d="M5 12.5a10 10 0 0 1 14 0"/><path d="M8.5 16a5 5 0 0 1 7 0"/><circle cx="12" cy="19.5" r="1"/>'),
  block: svg('<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>'),
};

export default function setup(nm) {
  const { esc, parts } = nm;
  const rowsBy = {};  // row key → {cols, row}: what the details sheet shows

  // A cell is text or {text, state, dot, tip}.
  const cell = (c) => {
    if (c == null || c === '') return '<span class="muted">–</span>';
    const o = typeof c === 'object' ? c : { text: String(c) };
    const main = `${o.dot != null ? `<span class="uf-dot ${esc(o.dot)}"></span>` : ''}<span class="${o.state ? `st-${esc(o.state)}` : ''}">${parts(String(o.text))}</span>`;
    return o.tip ? `<span title="${esc(o.tip)}">${main}</span>` : main;
  };
  const empty = (v) => v == null || v === '';
  const pct = (v) => Math.max(0, Math.min(100, Math.round(v)));
  const useState = (v) => (v >= 70 ? 'bad' : v >= 45 ? 'warn' : 'ok');

  // A radio: band and channel, a bar for how busy the channel is, and its devices.
  const radio = (r) => `<div class="uf-radio">
      <span class="uf-band">${esc(r.band)}</span>
      <span class="uf-ch"><span>ch</span> <b>${esc(r.channel ?? '–')}</b>${r.width ? ` <span class="muted">${esc(r.width)}</span>` : ''}</span>
      ${r.use != null ? `<span class="uf-bar ${useState(r.use)}" title="${esc(`${pct(r.use)} %`)}"><i style="width:${pct(r.use)}%"></i></span><span class="uf-pct">${pct(r.use)} %</span>` : '<span></span><span></span>'}
      <span class="uf-n">${r.clients != null ? `<b>${esc(r.clients)}</b> <span>${r.clients === 1 ? 'device' : 'devices'}</span>` : ''}</span>
    </div>`;

  // The access points: one card each, with its radios; a click opens everything about it.
  function aps(s) {
    if (!s.rows.length) return '<p class="muted small">The controller has no access points on this site.</p>';
    return `<div class="uf-aps">${s.rows.map((r) => {
      const k = r.key || r.label, c = r.cells || {};
      rowsBy[k] = { cols: AP_COLS, row: r };
      const sub = [c.model].filter(Boolean);
      return `<div class="uf-ap ${esc(r.state || '')}" data-uf-row="${esc(k)}" tabindex="0" data-q="${esc(`${r.label} ${r.value || ''}`.toLowerCase())}">
        <div class="uf-head">
          <span class="uf-dot ${esc(r.state || '')}"></span>
          <b class="uf-name" title="${esc(r.label)}">${esc(r.label)}</b>
          <span class="uf-sub muted">${sub.map((x) => `<span>${esc(x)}</span>`).join('')}</span>
          <span class="uf-acts">${r.actions?.length ? nm.acts(r.actions, { compact: true, icons: ICONS }) : ''}</span>
        </div>
        ${r.state === 'up' || !r.state ? '' : `<div class="uf-state st-${esc(r.state)}">${parts(c.status?.text || '')}</div>`}
        ${r.radios?.length ? `<div class="uf-radios">${r.radios.map(radio).join('')}</div>` : ''}
        <div class="uf-foot muted small">${[
          c.exp ? `<span><span>experience</span> ${cell(c.exp)}</span>` : '',
          c.uplink ? `<span>${parts(c.uplink)}</span>` : '',
          c.uptime ? `<span><span>Up for</span> ${esc(c.uptime)}</span>` : '',
          typeof c.firmware === 'object' ? `<span class="st-degraded"><span>firmware update</span></span>` : '',
        ].filter(Boolean).join('')}</div>
      </div>`;
    }).join('')}</div>`;
  }

  // The Wi-Fi devices: a table, the columns the user picked (kept in this browser), worst first.
  const colState = (s) => {
    const saved = nm.load(`cols/${s.id}`, []), byId = new Map(s.columns.map((c) => [c.id, c]));
    const cols = (Array.isArray(saved) ? saved : []).filter((x) => byId.has(x.id)).map((x) => ({ ...byId.get(x.id), on: !!x.on }));
    s.columns.forEach((c, i) => { if (!cols.some((x) => x.id === c.id)) cols.splice(Math.min(i, cols.length), 0, { ...c, on: c.default !== false }); });
    return cols;
  };
  const colsOf = {};
  function clients(s) {
    if (!s.rows.length) return '<p class="muted small">No Wi-Fi devices are connected.</p>';
    colsOf[s.id] = s.columns;
    const all = colState(s), cols = all.filter((c) => c.on), open = nm.isOpen(`cols/${s.id}`);
    return `<div class="uf-tools"><button type="button" class="ghost small" data-uf-colbtn="${esc(s.id)}" aria-expanded="${open}">Columns</button></div>
    <div class="dev-cols uf-colpanel" data-uf-cols="${esc(s.id)}"${open ? '' : ' hidden'}><div class="small muted">Choose which columns to show, and their order.</div>
      <ul>${all.map((c, i) => `<li data-col="${esc(c.id)}"><label><input type="checkbox" ${c.on ? 'checked' : ''}> ${esc(c.label)}</label>
        <span><button type="button" class="ghost small" data-move="-1" ${i === 0 ? 'disabled' : ''} aria-label="Move up">↑</button><button type="button" class="ghost small" data-move="1" ${i === all.length - 1 ? 'disabled' : ''} aria-label="Move down">↓</button></span></li>`).join('')}</ul>
      <button type="button" class="link small" data-reset>Reset to default</button></div>
    <div class="table-wrap"><table class="mp-table uf-table"><thead><tr><th>Name</th>${cols.map((c) => `<th class="uf-c-${esc(c.id)}">${esc(c.label)}</th>`).join('')}<th></th></tr></thead>
    <tbody>${s.rows.map((r) => {
      const k = r.key || r.label;
      rowsBy[k] = { cols: s.columns, row: r };
      return `<tr class="${esc(r.state || '')}" data-uf-row="${esc(k)}" tabindex="0" data-q="${esc(`${r.label} ${r.value || ''}`.toLowerCase())}">
        <td class="uf-tname"><b title="${esc(r.label)}">${esc(r.label)}</b></td>
        ${cols.map((c) => `<td class="uf-c-${esc(c.id)}">${cell(r.cells?.[c.id])}</td>`).join('')}
        <td class="uf-acts">${r.actions?.length ? nm.acts(r.actions, { compact: true, icons: ICONS }) : ''}</td></tr>`;
    }).join('')}</tbody></table></div>`;
  }

  // The details sheet: every fact, the radios and the buttons with their names.
  function details(k) {
    const x = rowsBy[k];
    if (!x) return null;
    const r = x.row, both = (v) => (v && typeof v === 'object' && v.tip ? { ...v, text: `${v.text} · ${v.tip}`, tip: null } : v);
    const facts = x.cols.map((c) => [c.label, r.cells?.[c.id]]).filter(([, v]) => !empty(v));
    return {
      title: r.label, state: r.state,
      html: `${r.actions?.length ? `<div class="uf-sheet-acts">${nm.acts(r.actions, { icons: ICONS })}</div>` : ''}
        ${r.radios?.length ? `<div class="uf-radios">${r.radios.map(radio).join('')}</div>` : ''}
        <dl class="uf-facts">${facts.map(([l, v]) => `<dt>${esc(l)}</dt><dd>${cell(both(v))}</dd>`).join('')}</dl>`,
    };
  }
  const openRow = (el) => { const k = el.dataset.ufRow; nm.sheet(() => details(k)); };
  nm.on('click', '[data-uf-row]', (e, el) => { if (!e.target.closest('button, a, input, select, .mp-act')) openRow(el); });
  nm.on('keydown', '[data-uf-row]', (e, el) => {
    if (e.target === el && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); openRow(el); }
  });
  nm.on('click', '[data-uf-colbtn]', (e, b) => {
    const sid = b.dataset.ufColbtn, open = !nm.isOpen(`cols/${sid}`);
    nm.setOpen(`cols/${sid}`, open);
    b.setAttribute('aria-expanded', String(open));
    const p = b.closest('.mp-sec-body')?.querySelector(`[data-uf-cols="${CSS.escape(sid)}"]`);
    if (p) p.hidden = !open;
  });
  const save = (sid, cols) => nm.save(`cols/${sid}`, cols.map((c) => ({ id: c.id, on: c.on })));
  nm.on('click', '[data-uf-cols] [data-reset], [data-uf-cols] [data-move]', (e, b) => {
    const sid = b.closest('[data-uf-cols]').dataset.ufCols;
    if (b.matches('[data-reset]')) nm.save(`cols/${sid}`, null); else {
      const cols = colState({ id: sid, columns: colsOf[sid] }), id = b.closest('[data-col]').dataset.col;
      const i = cols.findIndex((c) => c.id === id), j = i + Number(b.dataset.move);
      [cols[i], cols[j]] = [cols[j], cols[i]];
      save(sid, cols);
    }
    nm.redraw();
  });
  nm.on('change', '[data-uf-cols] input[type=checkbox]', (e, cb) => {
    const sid = cb.closest('[data-uf-cols]').dataset.ufCols, cols = colState({ id: sid, columns: colsOf[sid] });
    cols.find((c) => c.id === cb.closest('[data-col]').dataset.col).on = cb.checked;
    save(sid, cols);
    nm.redraw();
  });

  return { views: { aps, clients } };
}

// What the details sheet lists for an access point.
const AP_COLS = [
  { id: 'status', label: 'Status' }, { id: 'type', label: 'Type' }, { id: 'model', label: 'Model' },
  { id: 'ip', label: 'IP address' }, { id: 'clients', label: 'Devices' }, { id: 'exp', label: 'Experience' },
  { id: 'uplink', label: 'Connected by' }, { id: 'firmware', label: 'Firmware' }, { id: 'uptime', label: 'Up for' },
  { id: 'load', label: 'Load' },
];
