'use strict';
const path = require('path');

const VERDICT = {
  'money-from-client': 'Any player can pay themselves on this server.',
  'sql-unsafe': 'Any player can reach your database.',
  'code-from-client': 'Any player can run console commands on this server.',
  'job-from-client': 'Any player can give themselves any job.',
  'item-from-client': 'Any player can spawn items on this server.',
  'trigger-any-event': 'Any player can call your server-only events.',
  'unguarded-reward': 'Some rewards can be farmed in a loop.',
  'client-picks-player': 'Some events let one player hit another from anywhere.',
  'client-coords-check': 'Some distance checks can be faked.',
  'client-picks-entity': 'Some events let any player delete anything.',
  'metadata-from-client': 'Some player data is written straight from the client.',
};
const BACKDOOR_INTRO = 'Code that downloads or unpacks other code and runs it, starts programs, hands out rights or rewards to anyone, or hides behind a misleading file name. If you did not write it, check it, and remove it if you cannot explain it.';
const ORDER = ['code-from-client', 'sql-unsafe', 'money-from-client', 'item-from-client', 'job-from-client', 'trigger-any-event', 'unguarded-reward', 'client-coords-check', 'client-picks-player', 'client-picks-entity', 'metadata-from-client'];

function msgOf(x) {
  const p = `'${x.event}' `;
  if (!x.message.startsWith(p)) return x.message;
  const r = x.message.slice(p.length);
  return 'This event ' + r;
}
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function renderReport(report, opts = {}) {
  const all = [];
  let handlers = 0, files = 0, encrypted = 0;
  for (const r of report.resources) for (const f of r.files) {
    files++; handlers += f.handlers.length; if (f.encrypted) encrypted++;
    for (const x of f.findings) all.push({ ...x, resource: r.name, rel: path.relative(r.dir, x.file).replace(/\\/g, '/') });
  }
  // file name and fxmanifest checks belong to the resource, not to one Lua file
  for (const r of report.resources) for (const x of r.suspicious || []) all.push({ ...x, resource: r.name, rel: path.relative(r.dir, x.file).replace(/\\/g, '/') });
  // one entry per event + rule; extra sinks become "also at"
  const merged = [];
  for (const x of all) {
    // findings about a whole file (name, manifest entry) each name a different file: never merge them
    const m = !x.target && merged.find(y => !y.target && y.file === x.file && y.event === x.event && y.rule === x.rule);
    if (m) { m.also.push(x.line); continue; }
    merged.push({ ...x, also: [] });
  }
  all.length = 0; all.push(...merged);
  const sus = all.filter(x => x.group === 'backdoor'), evs = all.filter(x => x.group !== 'backdoor');
  const errors = all.filter(x => x.sev === 'error'), warns = all.filter(x => x.sev !== 'error');
  const worst = ORDER.find(r => evs.some(x => x.rule === r));
  const susRes = new Set(sus.map(x => x.resource)).size;
  const verdict = sus.length ? `Possible backdoor code in ${susRes} resource${susRes === 1 ? '' : 's'}.`
    : worst ? VERDICT[worst] : 'No client event can be abused in the ways this scan knows about.';
  const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
  const evE = evs.filter(x => x.sev === 'error').length, evW = evs.length - evE;
  const sub = (evs.length
    ? `${plural(evE, 'critical issue')} and ${plural(evW, 'risk')} in ${handlers} events that players can trigger, across ${plural(report.resources.length, 'resource')}.`
    : `${handlers} events that players can trigger were checked across ${plural(report.resources.length, 'resource')}.`)
    + (sus.length ? ` ${plural(sus.length, 'finding')} in the Backdoor section${worst ? '' : ', none in the events themselves'}.` : '');

  const byRes = new Map();
  for (const x of evs) { if (!byRes.has(x.resource)) byRes.set(x.resource, []); byRes.get(x.resource).push(x); }
  const resList = [...byRes.entries()].sort((a, b) => b[1].filter(x => x.sev === 'error').length - a[1].filter(x => x.sev === 'error').length || b[1].length - a[1].length);

  const item = x => {
    const snip = opts.snippet && !x.noSnippet ? opts.snippet(x.file, x.line) : [];
    const ind = Math.min(...snip.filter(l => l.t.trim()).map(l => /^\s*/.exec(l.t)[0].length), 99);
    snip.forEach(l => { l.t = l.t.slice(ind); if (l.t.length > 240) l.t = l.t.slice(0, 240) + ' …'; });
    const code = snip.map(l => `<span class="ln${l.n === x.line ? ' hit' : ''}"><i>${l.n}</i>${esc(l.t)}</span>`).join('');
    const attrs = opts.interactive ? ` data-file="${esc(x.file)}" data-line="${x.line}" data-col="${x.col}" tabindex="0" role="button"` : '';
    const bd = x.group === 'backdoor';
    return `<li class="f ${x.sev}" data-sev="${x.sev}" data-group="${bd ? 'backdoor' : 'event'}" data-text="${esc((x.event + ' ' + x.message + ' ' + x.resource + ' ' + x.rel).toLowerCase())}"${attrs}>
      <div class="head"><span class="kind">${x.sev === 'error' ? 'Critical' : 'Risk'}</span><h3>${esc(x.title)}</h3><span class="where">${esc(x.rel)}:${x.line}</span></div>
      <p class="ev">${esc(bd ? x.resource : x.event)}</p>
      <p class="msg">${esc(msgOf(x))}${x.also.length ? ` <span class="also">Same problem on line${x.also.length > 1 ? 's' : ''} ${x.also.join(', ')}.</span>` : ''}</p>
      ${code ? `<pre>${code}</pre>` : ''}
      <p class="fix"><b>Fix</b> ${esc(x.fix)}</p>
    </li>`;
  };

  const groups = resList.map(([name, xs]) => {
    const e = xs.filter(x => x.sev === 'error').length, w = xs.length - e;
    return `<section class="res"><h2>${esc(name)} <small>${e ? `${e} critical` : ''}${e && w ? ', ' : ''}${w ? `${w} risk${w > 1 ? 's' : ''}` : ''}</small></h2><ol>${xs.sort((a, b) => (a.sev === 'error' ? 0 : 1) - (b.sev === 'error' ? 0 : 1) || a.line - b.line).map(item).join('')}</ol></section>`;
  }).join('');

  const sevRank = x => x.sev === 'error' ? 0 : 1;
  const bdE = sus.filter(x => x.sev === 'error').length, bdW = sus.length - bdE;
  const backdoor = sus.length ? `<section class="res bd"><h2>Backdoor <small>${bdE ? `${bdE} critical` : ''}${bdE && bdW ? ', ' : ''}${bdW ? `${bdW} risk${bdW > 1 ? 's' : ''}` : ''}</small></h2><p class="intro">${esc(BACKDOOR_INTRO)}</p><ol>${sus.sort((a, b) => sevRank(a) - sevRank(b) || a.resource.localeCompare(b.resource) || a.rel.localeCompare(b.rel) || a.line - b.line).map(item).join('')}</ol></section>` : '';

  const nonce = opts.nonce || '';
  const csp = opts.interactive ? `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}';">` : '';
  const date = new Date(report.when).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'short' });

  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">${csp}<meta name="viewport" content="width=device-width,initial-scale=1"><title>OG Lint report</title>
<style>
:root{--ink:#050505;--blood:#D10A1F;--paper:#F2F2F2;--wine:#3A0A10;--bone:#E9E2D0;--dim:#8F8585}
*{box-sizing:border-box}
html,body{margin:0;background:var(--ink);color:var(--paper);font:15px/1.55 "Segoe UI",system-ui,sans-serif}
.wrap{max-width:980px;margin:0 auto;padding:48px 32px 96px}
.brand{font:600 13px/1 Bahnschrift,"Arial Narrow",sans-serif;letter-spacing:.02em;color:var(--dim);display:flex;gap:16px;align-items:center}
.brand b{color:var(--blood);font-weight:700}
h1{font:700 clamp(34px,5.6vw,64px)/1.02 Bahnschrift,"Arial Narrow",Impact,sans-serif;font-stretch:condensed;margin:28px 0 16px;color:var(--bone);max-width:16ch}
h1.clean{color:var(--paper)}
.sub{font-size:17px;color:var(--paper);opacity:.86;max-width:60ch;margin:0 0 10px}
.meta{color:var(--dim);font-size:13px;margin:0 0 36px}
.bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;border-top:1px solid #1d1d1d;border-bottom:1px solid #1d1d1d;padding:12px 0;margin-bottom:28px;position:sticky;top:0;background:var(--ink);z-index:2}
.bar button{background:none;border:1px solid #2a2a2a;color:var(--paper);font:inherit;font-size:13px;padding:6px 12px;border-radius:2px;cursor:pointer}
.bar button[aria-pressed=true]{border-color:var(--blood);color:#fff;background:var(--wine)}
.bar input{flex:1;min-width:180px;background:#0d0d0d;border:1px solid #2a2a2a;color:var(--paper);font:inherit;font-size:13px;padding:7px 10px;border-radius:2px}
.bar .act{margin-left:auto}
button:focus-visible,input:focus-visible,.f:focus-visible{outline:2px solid var(--blood);outline-offset:2px}
.res{margin:0 0 40px}
.res h2{font:600 22px/1.2 Bahnschrift,"Arial Narrow",sans-serif;margin:0 0 12px;color:var(--paper)}
.res h2 small{font:400 13px "Segoe UI",sans-serif;color:var(--dim);margin-left:10px}
ol{list-style:none;margin:0;padding:0}
.f{border-left:3px solid var(--bone);padding:14px 0 16px 18px;margin:0 0 14px;background:linear-gradient(90deg,#0c0c0c,transparent 70%)}
.f.error{border-left-color:var(--blood);background:linear-gradient(90deg,#1a0508,transparent 70%)}
.f[role=button]{cursor:pointer}
.f[role=button]:hover h3{text-decoration:underline;text-decoration-color:var(--blood);text-underline-offset:3px}
.head{display:flex;flex-wrap:wrap;align-items:baseline;gap:10px}
.kind{font:700 12px/1 Bahnschrift,sans-serif;color:var(--blood)}
.warning .kind{color:var(--bone)}
h3{margin:0;font:600 17px/1.3 "Segoe UI",sans-serif}
.where{margin-left:auto;font:12px "Cascadia Mono",Consolas,monospace;color:var(--dim)}
.ev{margin:4px 0 6px;font:13px "Cascadia Mono",Consolas,monospace;color:var(--bone)}
.msg{margin:0 0 10px;max-width:72ch}
pre::-webkit-scrollbar{height:8px}pre::-webkit-scrollbar-track{background:#0a0a0a}pre::-webkit-scrollbar-thumb{background:#2a2a2a;border-radius:4px}
.also{color:var(--dim)}
pre{margin:0 0 10px;padding:10px 0;background:#0a0a0a;border:1px solid #1a1a1a;overflow:auto;font:12.5px/1.6 "Cascadia Mono",Consolas,monospace;color:#bdb7ad}
.ln{display:block;padding:0 12px;white-space:pre}
.ln i{font-style:normal;display:inline-block;width:3.2em;color:#555;user-select:none}
.ln.hit{background:var(--wine);color:#fff}
.ln.hit i{color:var(--bone)}
.fix{margin:0;color:var(--paper);opacity:.9;max-width:72ch}
.fix b{color:var(--bone);font-weight:600;margin-right:6px}
.empty{color:var(--dim)}
.bd{border:1px solid var(--wine);padding:18px 18px 4px;background:#0b0304}
.bd h2{color:var(--blood)}
.intro{margin:0 0 16px;color:var(--paper);opacity:.8;max-width:72ch}
.hide{display:none}
footer{margin-top:64px;color:var(--dim);font-size:13px;max-width:70ch}
@media (max-width:640px){.wrap{padding:28px 18px 64px}.where{margin-left:0;width:100%}}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}
</style></head><body><div class="wrap">
<div class="brand"><span><b>OG</b> Lint</span><span>Server event safety scan</span></div>
<h1${worst || sus.length ? '' : ' class="clean"'}>${esc(verdict)}</h1>
<p class="sub">${esc(sub)}</p>
<p class="meta">${esc(date)}${encrypted ? `. ${encrypted} escrow-encrypted file${encrypted > 1 ? 's' : ''} could not be read.` : ''}</p>
${all.length ? `<div class="bar" role="toolbar">
<button data-f="all" aria-pressed="true">All ${all.length}</button><button data-f="error" aria-pressed="false">Critical ${errors.length}</button><button data-f="warning" aria-pressed="false">Risks ${warns.length}</button>${sus.length ? `<button data-f="backdoor" aria-pressed="false">Backdoor ${sus.length}</button>` : ''}
<input type="search" placeholder="Filter by event, resource or file" aria-label="Filter findings">
${opts.interactive ? '<span class="act"><button data-a="rescan">Scan again</button> <button data-a="save">Save as HTML</button></span>' : ''}
</div>${backdoor}${groups}` :'<p class="empty">Nothing to fix. Keep validating every value that comes from a client event.</p>'}
<footer>OG Lint follows values sent by players through RegisterNetEvent handlers and server callbacks into money, items, jobs, SQL, commands and other players. The Backdoor section lists code that runs downloaded or hidden code, starts programs, gives rights or rewards with no permission check, or uses misleading file names. It reads code, it does not run it, so treat each finding as a lead to check, and a clean scan as a good sign rather than a guarantee.</footer>
</div>
<script${nonce ? ` nonce="${nonce}"` : ''}>
(function(){
  var vs = typeof acquireVsCodeApi === 'function' ? acquireVsCodeApi() : null;
  var mode = 'all', q = '';
  function apply(){
    document.querySelectorAll('.f').forEach(function(el){
      var ok = (mode === 'all' || el.dataset.sev === mode || el.dataset.group === mode) &&(!q || el.dataset.text.indexOf(q) >= 0);
      el.classList.toggle('hide', !ok);
    });
    document.querySelectorAll('.res').forEach(function(s){ s.classList.toggle('hide', !s.querySelector('.f:not(.hide)')); });
  }
  document.querySelectorAll('[data-f]').forEach(function(b){ b.addEventListener('click', function(){
    mode = b.dataset.f; document.querySelectorAll('[data-f]').forEach(function(x){ x.setAttribute('aria-pressed', x === b); }); apply(); }); });
  var inp = document.querySelector('.bar input'); if (inp) inp.addEventListener('input', function(){ q = inp.value.trim().toLowerCase(); apply(); });
  document.querySelectorAll('[data-a]').forEach(function(b){ b.addEventListener('click', function(){ vs && vs.postMessage({ type: b.dataset.a }); }); });
  document.querySelectorAll('.f[role=button]').forEach(function(el){
    function go(){ vs && vs.postMessage({ type: 'open', file: el.dataset.file, line: +el.dataset.line, col: +el.dataset.col }); }
    el.addEventListener('click', go); el.addEventListener('keydown', function(e){ if (e.key === 'Enter') go(); });
  });
})();
</script></body></html>`;
}

module.exports = { renderReport };
