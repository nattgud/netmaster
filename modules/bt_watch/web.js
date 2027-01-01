// Bluetooth watch: the device list under Devices (NetMaster 0.2.25+). NetMaster gives the helpers (nm) and draws the
// frame. Text is written in English and translated by NetMaster with this module's strings.tsv.

const GROUPS = [['own', 'Your devices'], ['unknown', 'Unknown devices'], ['home', 'Normal at home'], ['gone', 'Not nearby now']];
const DEFAULT = { own: true, unknown: true, home: true, gone: false };

export default function setup(nm) {
  const { esc, parts } = nm;
  let rowsBy = {}, columns = [], query = '', network = [], netQuery = '', open = '';

  const old = nm.load('list', null);  // choices from before 0.3.0
  if (old) { if (old.groups) nm.save('groups', old.groups); if (old.cols?.length) nm.save('cols/all', old.cols); nm.save('list', null); }
  const choice = () => ({ ...DEFAULT, ...nm.load('groups', null) });
  const order = { own: 0, unknown: 1, home: 2 };
  const usual = (a, b) => order[a.group] - order[b.group] || a.label.localeCompare(b.label) || a.key.localeCompare(b.key);
  const shown = (r, id) => (id === 'kind' && r.cells.kind === r.label ? '' : r.cells[id]);  // the name already says it
  const wanted = (r, c) => c[r.group] && (r.here || c.gone);

  // Both the English text and what the page shows after it was translated.
  function search(root) {
    if (!root) return;
    let n = 0;
    root.querySelectorAll('[data-bt-row]').forEach((tr) => { tr.hidden = !!query && !`${tr.dataset.text} ${tr.textContent.toLowerCase()}`.includes(query); n += !tr.hidden; });
    const none = root.querySelector('[data-bt-none]');
    if (none) none.hidden = n > 0;
  }

  function devices(s) {
    columns = s.columns;
    network = s.network || [];
    rowsBy = {};
    for (const r of s.rows) { rowsBy[r.key] = r; for (const k of r.was || []) rowsBy[k] = r; }
    if (query) setTimeout(() => search(document.querySelector('[data-bt-q]')?.closest('.mp-sec-body')), 50);  // once translated
    const c = choice(), rows = s.rows.filter((r) => wanted(r, c)).sort(usual);
    const text = (r) => [r.label, ...Object.values(r.cells)].join(' ').toLowerCase();
    return nm.table({
      id: 'all', columns: s.columns, rows, cell: (v, r, x) => (shown(r, x.id) ? parts(v) : ''), empty: 'No device matches what you chose to show.',
      label: (r) => `<span class="bt-dot ${esc(r.state || '')}"></span><b>${esc(r.label)}</b>`,
      attrs: (r) => `class="${esc(r.state || '')}" data-bt-row="${esc(r.key)}" data-text="${esc(text(r))}" tabindex="0"`,
      tools: `<input type="search" data-bt-q placeholder="Filter" aria-label="Filter" value="${esc(query)}">
        <div class="bt-groups">${GROUPS.map(([id, l]) => `<label><input type="checkbox" data-bt-group="${id}"${c[id] ? ' checked' : ''}> <span>${esc(l)}</span></label>`).join('')}</div>
        <span class="muted small">${esc(`${rows.length} of ${s.rows.length} shown`)}</span>`,
    }) + '<p class="muted small" data-bt-none hidden>No device matches</p>';
  }

  // Which device on the network is this? What fits comes first; the rest is found by searching.
  const netRow = (r, [mac, name, ip], tip) => `<li><span><b>${esc(name)}</b><br><span class="muted small">${tip ? '<span>Suggestion</span> · ' : ''}${esc(ip || mac)}</span></span>${nm.acts([{ id: 'link', label: 'Link', value: `${r.key}|${mac}` }])}</li>`;
  function netHits(r) {
    if (!netQuery) return network.filter((n) => r.suggest.includes(n[0])).map((n) => netRow(r, n, true)).join('');
    const hits = network.filter((n) => n.join(' ').toLowerCase().includes(netQuery));
    return hits.slice(0, 8).map((n) => netRow(r, n)).join('') || '<li class="muted small">No device matches</li>';
  }
  function netPart(r) {
    if (r.net.length) {
      return `<h3 class="sub-h">On the network</h3><dl class="bt-facts">${r.net.map(([l, v]) => `<dt>${esc(l)}</dt><dd>${l === 'Name' ? esc(v) : parts(v)}</dd>`).join('')}</dl>
        <div class="bt-acts">${nm.acts([{ id: 'unlink', label: 'Unlink', value: r.key }])}</div>`;
    }
    if (!r.can) return '<h3 class="sub-h">On the network</h3><p class="muted small">This device changes its Bluetooth address, so it cannot be linked. Enroll it in ESPresense first.</p>';
    return `<h3 class="sub-h">Link with a network device</h3><p class="muted small">Then you see where it is and what it does on the network in one place.</p>
      <input type="search" class="bt-netq" data-bt-netq="${esc(r.key)}" placeholder="Search name or IP" aria-label="Search name or IP" value="${esc(netQuery)}">
      <ul class="bt-hits" data-bt-hits>${netHits(r)}</ul>`;
  }

  // Everything known about one device.
  function details(k) {
    const r = rowsBy[k];
    if (!r) return null;
    const facts = [...columns.map((x) => [x.label, r.cells[x.id]]), ...r.facts].filter(([, v]) => v);
    return {
      title: r.label, state: r.state,
      html: `${r.actions.length ? `<div class="bt-acts">${nm.acts(r.actions)}</div>` : ''}
        <dl class="bt-facts">${facts.map(([l, v]) => `<dt>${esc(l)}</dt><dd>${parts(v)}</dd>`).join('')}</dl>
        ${netPart(r)}
        ${r.heard.length ? `<h3 class="sub-h">Heard by</h3><div class="table-wrap"><table class="mp-table"><thead><tr><th>Receiver</th><th>Distance</th><th>Signal</th><th>Last heard</th></tr></thead>
          <tbody>${r.heard.map((h) => `<tr>${h.map((v) => `<td>${v ? parts(v) : '–'}</td>`).join('')}</tr>`).join('')}</tbody></table></div>` : ''}
        ${r.raw ? `<details class="mp-raw" ${nm.openAttr('raw')}><summary class="small">Everything it sent last</summary><pre>${esc(r.raw)}</pre></details>` : ''}`,
    };
  }
  const openRow = (el) => { const k = el.dataset.btRow; if (k !== open) netQuery = ''; open = k; nm.sheet(() => details(k)); };
  nm.on('click', '[data-bt-row]', (e, el) => openRow(el));
  nm.on('keydown', '[data-bt-row]', (e, el) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openRow(el); } });
  nm.on('input', '[data-bt-q]', (e, el) => { query = el.value.trim().toLowerCase(); search(el.closest('.mp-sec-body')); });
  nm.on('input', '[data-bt-netq]', (e, el) => {
    netQuery = el.value.trim().toLowerCase();
    const r = rowsBy[el.dataset.btNetq];
    if (r) el.parentElement.querySelector('[data-bt-hits]').innerHTML = netHits(r);
  });
  nm.on('change', '[data-bt-group]', (e, cb) => { nm.save('groups', { ...choice(), [cb.dataset.btGroup]: cb.checked }); nm.redraw(); });

  return { views: { devices } };
}
