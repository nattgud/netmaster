// Wi-Fi and Zigbee: how this module's sections look in NetMaster (0.2.25+). NetMaster gives the helpers (nm) and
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

  // The columns the user picked, in their order (kept in this browser); new columns land where they belong.
  const colState = (s) => {
    const saved = nm.load(`cols/${s.id}`, []), byId = new Map(s.columns.map((c) => [c.id, c]));
    const cols = (Array.isArray(saved) ? saved : []).filter((x) => byId.has(x.id)).map((x) => ({ ...byId.get(x.id), on: !!x.on }));
    s.columns.forEach((c, i) => { if (!cols.some((x) => x.id === c.id)) cols.splice(Math.min(i, cols.length), 0, { ...c, on: c.default !== false }); });
    return cols;
  };
  const saveCols = (sid, cols) => nm.save(`cols/${sid}`, cols.map((c) => ({ id: c.id, on: c.on })));
  const sections = {};  // section id → its columns, for the Columns panel

  // A table, one line per device; a click on a row opens the details. Columns picks and orders the columns.
  function table(s) {
    sections[s.id] = s.columns;
    const all = colState(s), cols = all.filter((c) => c.on), acts = s.rows.some((r) => r.actions?.length);
    const open = nm.isOpen(`cols/${s.id}`), rows = bySec[s.id] = {};
    return `<div class="zb-bar"><button type="button" class="ghost small" data-zb-colbtn="${esc(s.id)}" aria-expanded="${open}">Columns</button></div>
    <div class="dev-cols zb-colpanel" data-zb-cols="${esc(s.id)}"${open ? '' : ' hidden'}><div class="small muted">Choose which columns to show, and their order.</div>
      <ul>${all.map((c, i) => `<li data-col="${esc(c.id)}"><label><input type="checkbox" ${c.on ? 'checked' : ''}> ${esc(c.label)}</label>
        <span><button type="button" class="ghost small" data-move="-1" ${i === 0 ? 'disabled' : ''} aria-label="Move up">↑</button><button type="button" class="ghost small" data-move="1" ${i === all.length - 1 ? 'disabled' : ''} aria-label="Move down">↓</button></span></li>`).join('')}</ul>
      <button type="button" class="link small" data-reset>Reset to default</button></div>
    <div class="table-wrap"><table class="mp-table zb-table"><thead><tr><th>${esc(s.name_label || 'Name')}</th>${cols.map((c) => `<th class="zb-c-${esc(c.id)}">${esc(c.label)}</th>`).join('')}${acts ? '<th></th>' : ''}</tr></thead>
    <tbody>${s.rows.map((r) => {
      const k = r.key || r.label;
      rows[k] = { cols: s.columns, row: r };
      return `<tr class="${esc(r.state || '')}" data-zb-row="${esc(k)}" tabindex="0" data-q="${esc(`${r.label} ${r.value || ''}`.toLowerCase())}">
        <td class="zb-name"><b title="${esc(r.label)}">${esc(r.label)}</b></td>
        ${cols.map((c) => `<td class="zb-c-${esc(c.id)}">${cell(r.cells?.[c.id])}</td>`).join('')}
        ${acts ? `<td class="zb-acts">${r.actions?.length ? nm.acts(r.actions, { compact: true, icons: ICONS }) : ''}</td>` : ''}</tr>`;
    }).join('')}</tbody></table></div>`;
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
  nm.on('click', '[data-zb-colbtn]', (e, b) => {
    const sid = b.dataset.zbColbtn, open = !nm.isOpen(`cols/${sid}`);
    nm.setOpen(`cols/${sid}`, open);
    b.setAttribute('aria-expanded', String(open));
    const p = b.closest('.mp-sec-body')?.querySelector(`[data-zb-cols="${CSS.escape(sid)}"]`);
    if (p) p.hidden = !open;
  });
  nm.on('click', '[data-zb-cols] [data-reset], [data-zb-cols] [data-move]', (e, b) => {
    const sid = b.closest('[data-zb-cols]').dataset.zbCols;
    if (b.matches('[data-reset]')) nm.save(`cols/${sid}`, null); else {
      const cols = colState({ id: sid, columns: sections[sid] }), id = b.closest('[data-col]').dataset.col;
      const i = cols.findIndex((c) => c.id === id), j = i + Number(b.dataset.move);
      [cols[i], cols[j]] = [cols[j], cols[i]];
      saveCols(sid, cols);
    }
    nm.redraw();
  });
  nm.on('change', '[data-zb-cols] input[type=checkbox]', (e, cb) => {
    const sid = cb.closest('[data-zb-cols]').dataset.zbCols, cols = colState({ id: sid, columns: sections[sid] });
    cols.find((c) => c.id === cb.closest('[data-col]').dataset.col).on = cb.checked;
    saveCols(sid, cols);
    nm.redraw();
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

  return { views: { devices: table, timeline, pairing, stick } };
}
