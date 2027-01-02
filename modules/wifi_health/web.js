// Network health: how the report under Network → Troubleshoot looks. NetMaster draws the frame, the folds and the
// buttons; report.py says what is in them. Text is written in English and translated with this module's strings.tsv.

const icon = (d) => `<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;
const ICONS = {
  internet: icon('<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3c3 3 3 15 0 18c-3-3-3-15 0-18"/>'),
  routers: icon('<rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 16.5h.01M11 16.5h.01"/><path d="M17 13V6"/><path d="M14 8a4 4 0 0 1 6 0"/>'),
  channels: icon('<path d="M5 20v-6M10 20V9M15 20v-9M20 20V5"/>'),
  lan: icon('<path d="M9 3v6M15 3v6"/><rect x="6" y="9" width="12" height="6" rx="2"/><path d="M12 15v6"/>'),
  one: icon('<rect x="7" y="3" width="10" height="18" rx="2"/><path d="M11 17.5h2"/>'),
  devices: icon('<rect x="3" y="5" width="12" height="10" rx="1.5"/><path d="M7 19h4"/><rect x="17" y="9" width="5" height="10" rx="1.5"/>'),
};
const MARK = { down: '✕', degraded: '!', better: '↑', up: '✓', '': '?' };
const WORD = { down: 'Not working', degraded: 'Needs attention', better: 'Can be better', up: 'Good', '': 'Information' };

// Without https (the usual way at home) the browser has no clipboard to write to, so an old way is kept as well.
async function copy(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch { /* not allowed here */ }
  const a = document.createElement('textarea');
  a.value = text; a.style.cssText = 'position:fixed;opacity:0';
  document.body.append(a); a.select();
  try { return document.execCommand('copy'); } catch { return false; } finally { a.remove(); }
}

export default function setup(nm) {
  const { esc, parts } = nm;
  const st = (s) => `nh-${esc(s || 'none')}`;
  const mark = (s) => `<span class="nh-mark ${st(s)}" role="img" aria-label="${WORD[s || '']}">${MARK[s || '']}</span>`;
  const facts = (rows) => `<dl class="nh-facts">${rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${parts(v)}</dd>`).join('')}</dl>`;

  function tools(s) {
    const b = s.banner;
    return `<div class="nh-banner ${st(b.state)}" role="status">${b.state ? mark(b.state) : ''}<div><b>${esc(b.title)}</b><div>${esc(b.text)}</div></div></div>
      <div class="nh-tiles">${s.tiles.map((t) => `<div class="nh-tile ${st(t.state)}">
        <div class="nh-head">${ICONS[t.id] || ''}<b>${esc(t.label)}</b></div>
        <div class="muted small">${esc(t.what)}</div>
        <div class="nh-says">${t.state ? mark(t.state) : ''}<span>${parts(t.value)}</span></div>
        ${t.short ? `<div class="small">${parts(t.short)}</div>` : ''}
        ${t.why ? `<div class="muted small">${esc(t.why)}</div>` : ''}
        <div class="nh-foot">${nm.acts(t.actions)}<span class="muted small">${esc(t.at)}</span></div></div>`).join('')}</div>`;
  }

  function findings(s) {
    const steps = s.steps?.length ? `<ol class="nh-steps">${s.steps.map((o) => `<li><div><b>${esc(o.label)}</b> <span class="muted small">${esc(o.value)}</span></div>${nm.acts(o.actions)}</li>`).join('')}</ol>` : '';
    return `${steps}<div class="nh-list">${s.rows.map((r) => `<article class="nh-card ${st(r.state)}">
      <div class="nh-top">${mark(r.state)}<b>${esc(r.label)}</b><span class="nh-chips"><span class="nh-chip">${esc(r.area)}</span>${r.by ? `<span class="nh-chip">${esc(r.by)}</span>` : ''}</span></div>
      <p>${parts(r.value)}</p>${r.more.map((x) => `<p>${esc(x)}</p>`).join('')}
      ${r.try.length ? `<div class="nh-do"><b>What you can do</b><ul>${r.try.map((x) => `<li>${esc(x)}</li>`).join('')}</ul></div>` : ''}
      ${r.plan?.length ? `<div class="nh-do"><b>What NetMaster changes</b>${facts(r.plan)}</div>` : ''}
      ${r.checks?.length ? `<div class="nh-do"><b>What it affects</b><ul class="nh-checks">${r.checks.map((c) => `<li class="${st(c.state)}">${mark(c.state)}<span><b>${esc(c.label)}</b> <span>${parts(c.value)}</span></span></li>`).join('')}</ul></div>` : ''}
      ${r.actions?.length ? nm.acts(r.actions) : ''}
      ${r.tech.length ? `<details ${nm.openAttr(`tech:${s.id}:${r.key}`)}><summary class="small">Technical details</summary>${facts(r.tech)}</details>` : ''}
    </article>`).join('')}</div>`;
  }

  function values(s) {
    return `<div><button type="button" class="ghost small" data-nh-copy>Copy the report</button> <span class="small" data-nh-copied></span></div>
      <div class="nh-values">${s.areas.map(([id, name]) => {
        const rows = s.rows.filter((r) => r.area === id);
        return rows.length ? `<section><h3 class="sub-h">${esc(name)}</h3><table class="mp-table mp-list"><tbody>${rows.map((r) => `<tr class="${esc(r.state)}" data-nh-line>
          <td class="mp-name"><span class="dot"></span><b>${esc(r.label)}</b></td><td class="mp-val">${parts(r.value)}</td></tr>`).join('')}</tbody></table></section>` : '';
      }).join('')}</div>`;
  }

  // The report as text, in the language on the page: for a support case, or to keep.
  nm.on('click', '[data-nh-copy]', async (e, el) => {
    const box = el.closest('.mod-panel'), t = (x) => x?.textContent.replace(/\s+/g, ' ').trim() || '', lines = [`NetMaster · ${new Date().toLocaleString()}`];
    const ban = box.querySelector('.nh-banner');
    if (ban) lines.push(`${t(ban.querySelector('b'))}. ${t(ban.querySelector('div > div'))}`);
    for (const c of box.querySelectorAll('.nh-card')) {
      lines.push('', `[${t(c.querySelector('.nh-chip'))}] ${t(c.querySelector('.nh-top b'))}`, ...[...c.querySelectorAll('p')].map((p) => `  ${t(p)}`), ...[...c.querySelectorAll('.nh-do li')].map((p) => `  - ${t(p)}`),
        ...[...c.querySelectorAll('dt')].map((d) => `  ${t(d)}: ${t(d.nextElementSibling)}`));
    }
    for (const g of box.querySelectorAll('.nh-values section')) lines.push('', t(g.querySelector('h3')), ...[...g.querySelectorAll('[data-nh-line]')].map((r) => `  ${t(r.cells[0])}: ${t(r.cells[1])}`));
    const ok = await copy(lines.join('\n')), out = el.parentElement.querySelector('[data-nh-copied]');
    out.className = `small ${ok ? 'ok-text' : 'danger-text'}`;
    out.textContent = ok ? 'Copied' : 'The browser did not allow copying';
  });

  // A check can be started far down on a small screen, but how it goes and the answer are at the top.
  nm.on('click', '.nh-tile button', (e, el) => el.closest('.mod-panel')?.scrollIntoView({ block: 'start', behavior: 'smooth' }));

  return { views: { tools, findings, values } };
}
