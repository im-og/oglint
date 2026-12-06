'use strict';
const fs = require('fs');
const path = require('path');
const { analyzeSource, parseManifest } = require('./analyzer');

const SKIP_DIRS = new Set(['node_modules', '.git', 'html', 'web', 'ui', 'nui', 'stream', 'dist', 'build', 'audio', 'sounds', 'images', 'img']);

function findResources(root, out = [], depth = 0) {
  let ents;
  try { ents = fs.readdirSync(root, { withFileTypes: true }); } catch { return out; }
  const man = ents.find(e => e.isFile() && /^(fxmanifest|__resource)\.lua$/i.test(e.name));
  if (man) { out.push({ dir: root, manifest: path.join(root, man.name) }); return out; }
  if (depth > 6) return out;
  for (const e of ents) if (e.isDirectory() && !SKIP_DIRS.has(e.name.toLowerCase())) findResources(path.join(root, e.name), out, depth + 1);
  return out;
}

function globToRx(g) {
  const s = g.replace(/\\/g, '/').replace(/[.+^${}()|[\]]/g, '\\$&').replace(/\*\*\/?/g, '\u0000').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]').replace(/\u0000/g, '(?:.*/)?');
  return new RegExp('^' + s + '$', 'i');
}
function listFiles(dir, base = dir, out = []) {
  let ents; try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of ents) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name.toLowerCase())) listFiles(p, base, out); }
    else if (/\.lua$/i.test(e.name)) out.push(path.relative(base, p).replace(/\\/g, '/'));
  }
  return out;
}

function serverFilesOf(res) {
  const man = parseManifest(fs.readFileSync(res.manifest, 'utf8'));
  const all = listFiles(res.dir);
  const pick = pats => { const set = new Set(); for (const p of pats) { const rx = globToRx(p); for (const f of all) if (rx.test(f)) set.add(f); } return set; };
  const server = pick(man.server), shared = pick(man.shared);
  const files = [...server, ...[...shared].filter(f => !/locale|config/i.test(f))];
  return files.map(f => path.join(res.dir, f));
}

function scanResource(res) {
  const files = serverFilesOf(res);
  const texts = files.map(f => { try { return fs.readFileSync(f, 'utf8'); } catch { return ''; } });
  const netNames = new Set();
  for (const t of texts) for (const m of t.matchAll(/Register(?:Net|Server)Event\s*\(\s*['"]([^'"]+)['"]/g)) netNames.add(m[1]);
  const results = files.map((f, i) => ({ file: f, ...analyzeSource(texts[i], f, { netNames }) }));
  return { name: path.basename(res.dir), dir: res.dir, files: results };
}

function scanFolder(root) {
  const resources = findResources(root).map(scanResource);
  return { root, resources, when: new Date().toISOString() };
}

module.exports = { scanFolder, scanResource, findResources, serverFilesOf };

if (require.main === module) {
  const root = process.argv[2] || '.';
  const r = scanFolder(root);
  let n = 0, h = 0, errs = 0;
  for (const res of r.resources) for (const f of res.files) {
    h += f.handlers.length;
    if (f.error) { errs++; console.log('PARSE', path.relative(root, f.file), f.error); }
    for (const x of f.findings) { n++; console.log(`${x.sev.toUpperCase().padEnd(7)} ${x.rule.padEnd(22)} ${path.relative(root, x.file)}:${x.line}  ${x.message}`); }
  }
  console.log(`\n${r.resources.length} resources, ${h} client-reachable handlers, ${n} findings, ${errs} parse errors`);
}
