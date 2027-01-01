// Bluetooth watch: the device list under Devices (NetMaster 0.2.25+). NetMaster gives the helpers (nm) and draws the
// frame. Text is written in English and translated by NetMaster with this module's strings.tsv.

const GROUPS = [['own', 'Your devices'], ['unknown', 'Unknown devices'], ['home', 'Normal at home'], ['gone', 'Not nearby now']];
const SORTS = [['group', 'Yours first'], ['name', 'Name'], ['dist', 'Closest first'], ['last', 'Last heard'], ['since', 'Newest first']];
const DEFAULT = { groups: { own: true, unknown: true, home: true, gone: false }, sort: 'group', cols: [] };

export default function setup(nm) {
  const { esc, parts } = nm;
  let rowsBy = {}, columns = [], query = '', network = [], netQuery = '', open = '';

  const choice = () => {
    const c = nm.load('list', null) || {};
    return { groups: { ...DEFAULT.groups, ...c.groups }, sort: c.sort || DEFAULT.sort, cols: Array.isArray(c.cols) ? c.cols : [] };
  };
  const colState = (c) => {
    const byId = new Map(columns.map((x) => [x.id, x]));
    const cols = c.cols.filter((x) => byId.has(x.id)).map((x) => ({ ...byId.get(x.id), on: !!x.on }));
    columns.forEach((x, i) => { if (!cols.some((y) => y.id === x.id)) cols.splice(Math.min(i, cols.length), 0, { ...x, on: x.default !== false }); });
    return cols;
  };
  const change = (fn) => { const c = choice(); c.cols = colState(c).map(({ id, on }) => ({ id, on })); fn(c); nm.save('list', c); nm.redraw(); };

  const order = { own: 0, unknown: 1, home: 2 };
  const far = (v) => (v == null ? Infinity : v);
  const byName = (a, b) => a.label.localeCompare(b.label) || a.key.localeCompare(b.key);
  const sorters = {
    group: (a, b) => order[a.group] - order[b.group] || byName(a, b), name: byName,
    dist: (a, b) => far(a.sort.dist) - far(b.sort.dist) || byName(a, b),
    last: (a, b) => (b.sort.last || 0) - (a.sort.last || 0) || byName(a, b),
    since: (a, b) => (b.sort.since || 0) - (a.sort.since || 0) || byName(a, b),
  };
  const shown = (r, id) => (id === 'kind' && r.cells.kind === r.label ? '' : r.cells[id]);  // the name already says it
  const wanted = (r, c) => c.groups[r.group] && (r.here || c.groups.gone);

  function chooser(c, cols) {
    return `<div class="dev-cols bt-choose" data-bt-choose${nm.isOpen('choose') ? '' : ' hidden'}>
      <b class="small">Devices</b><ul>${GROUPS.map(([id, l]) => `<li><label><input type="checkbox" data-bt-group="${id}"${c.groups[id] ? ' checked' : ''}> <span>${esc(l)}</span></label></li>`).join('')}</ul>
      <b class="small">About each device</b><ul>${cols.map((x, i) => `<li data-col="${esc(x.id)}"><label><input type="checkbox" data-bt-col${x.on ? ' checked' : ''}> <span>${esc(x.label)}</span></label>
        <span><button type="button" class="ghost small" data-bt-move="-1"${i === 0 ? ' disabled' : ''} aria-label="Move up">↑</button><button type="button" class="ghost small" data-bt-move="1"${i === cols.length - 1 ? ' disabled' : ''} aria-label="Move down">↓</button></span></li>`).join('')}</ul>
      <label class="bt-sort"><b class="small">Order</b> <select data-bt-sort>${SORTS.map(([id, l]) => `<option value="${id}"${c.sort === id ? ' selected' : ''}>${esc(l)}</option>`).join('')}</select></label>
      <button type="button" class="link small" data-bt-reset>Reset to default</button></div>`;
  }

  // The list is drawn again when the data changes: the search box keeps its focus and its cursor.
  function keepFocus() {
    const a = document.activeElement, sel = ['[data-bt-q]', '[data-bt-netq]'].find((x) => a?.matches?.(x));
    if (!sel) return;
    const at = a.selectionStart;
    queueMicrotask(() => {
      const q = document.querySelector(sel);
      if (q && q !== document.activeElement) { q.focus({ preventScroll: true }); q.setSelectionRange(at, at); }
    });
  }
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
    keepFocus();
    if (query) setTimeout(() => search(document.querySelector('[data-bt-q]')?.closest('.mp-sec-body')), 50);  // once translated
    const c = choice(), cols = colState(c), on = cols.filter((x) => x.on);
    const rows = s.rows.filter((r) => wanted(r, c)).sort(sorters[c.sort] || sorters.group);
    const text = (r) => [r.label, ...Object.values(r.cells)].join(' ').toLowerCase();
    return `<div class="bt-tools"><input type="search" data-bt-q placeholder="Filter" aria-label="Filter" value="${esc(query)}">
        <button type="button" class="ghost small" data-bt-open aria-expanded="${nm.isOpen('choose')}">Choose what to show</button>
        <span class="muted small">${esc(`${rows.length} of ${s.rows.length} shown`)}</span></div>
      ${chooser(c, cols)}
      <div class="table-wrap"><table class="mp-table bt-table"><thead><tr><th>Name</th>${on.map((x) => `<th>${esc(x.label)}</th>`).join('')}</tr></thead><tbody>
      ${rows.map((r) => `<tr class="${esc(r.state || '')}" data-bt-row="${esc(r.key)}" data-text="${esc(text(r))}" tabindex="0">
        <td class="bt-name"><span class="bt-dot ${esc(r.state || '')}"></span><b>${esc(r.label)}</b></td>
        ${on.map((x) => { const v = shown(r, x.id); return `<td class="${v ? '' : 'bt-empty'}">${v ? parts(v) : '<span class="muted">–</span>'}</td>`; }).join('')}</tr>`).join('')}
      </tbody></table></div>
      <p class="muted small" data-bt-none${rows.length ? ' hidden' : ''}>No device matches what you chose to show.</p>`;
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
  nm.on('click', '[data-bt-open]', (e, b) => {
    const open = !nm.isOpen('choose');
    nm.setOpen('choose', open);
    b.setAttribute('aria-expanded', String(open));
    b.closest('.mp-sec-body').querySelector('[data-bt-choose]').hidden = !open;
  });
  nm.on('change', '[data-bt-group]', (e, cb) => change((c) => { c.groups[cb.dataset.btGroup] = cb.checked; }));
  nm.on('change', '[data-bt-col]', (e, cb) => change((c) => { c.cols.find((x) => x.id === cb.closest('[data-col]').dataset.col).on = cb.checked; }));
  nm.on('change', '[data-bt-sort]', (e, el) => change((c) => { c.sort = el.value; }));
  nm.on('click', '[data-bt-move]', (e, b) => change((c) => {
    const i = c.cols.findIndex((x) => x.id === b.closest('[data-col]').dataset.col), j = i + Number(b.dataset.btMove);
    [c.cols[i], c.cols[j]] = [c.cols[j], c.cols[i]];
  }));
  nm.on('click', '[data-bt-reset]', () => { nm.save('list', null); nm.redraw(); });

  return { views: { devices } };
}
