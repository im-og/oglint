'use strict';
const vscode = require('vscode');
const fs = require('fs');
const path = require('path');
const { analyzeSource, parseManifest } = require('./analyzer');
const { globToRx } = require('./common');
const { checkResource } = require('./backdoor');
const { scanFolder } = require('./scan');
const { renderReport } = require('./report');

const NAME = 'OG Lint';
let diags, status, timers = new Map(), resCache = new Map(), lastReport = null, panel = null;

function activate(context) {
  diags = vscode.languages.createDiagnosticCollection('oglint');
  status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 50);
  status.command = 'oglint.scanWorkspace';
  context.subscriptions.push(diags, status);

  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument(d => schedule(d, 0)),
    vscode.workspace.onDidChangeTextDocument(e => schedule(e.document, 500)),
    vscode.workspace.onDidSaveTextDocument(d => { invalidate(d); schedule(d, 0); }),
    vscode.workspace.onDidCloseTextDocument(d => diags.delete(d.uri)),
    vscode.window.onDidChangeActiveTextEditor(updateStatus),
    vscode.commands.registerCommand('oglint.scanWorkspace', scanWorkspace),
    vscode.commands.registerCommand('oglint.ignoreLine', ignoreLine),
    vscode.commands.registerCommand('oglint.openFinding', openFinding),
    vscode.languages.registerCodeActionsProvider({ language: 'lua' }, new Fixes(), { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }),
    vscode.languages.registerCodeLensProvider({ language: 'lua' }, lenses),
    vscode.commands.registerCommand('oglint.applyFix', applyFix),
    vscode.commands.registerCommand('oglint.fixAtCursor', fixAtCursor),
  );
  vscode.workspace.textDocuments.forEach(d => schedule(d, 0));
  updateStatus();
}

function cfg() { return vscode.workspace.getConfiguration('oglint'); }

function schedule(doc, delay) {
  if (doc.languageId !== 'lua' || doc.uri.scheme !== 'file') return;
  const k = doc.uri.toString();
  clearTimeout(timers.get(k));
  timers.set(k, setTimeout(() => lintDocument(doc), delay));
}

// ---------- resource context ----------
function findResourceDir(file) {
  let d = path.dirname(file);
  for (let i = 0; i < 8; i++) {
    if (fs.existsSync(path.join(d, 'fxmanifest.lua')) || fs.existsSync(path.join(d, '__resource.lua'))) return d;
    const up = path.dirname(d); if (up === d) break; d = up;
  }
  return null;
}
function resourceInfo(dir) {
  if (resCache.has(dir)) return resCache.get(dir);
  const manPath = fs.existsSync(path.join(dir, 'fxmanifest.lua')) ? path.join(dir, 'fxmanifest.lua') : path.join(dir, '__resource.lua');
  const man = parseManifest(fs.readFileSync(manPath, 'utf8'));
  const serverRx = man.server.map(globToRx), sharedRx = man.shared.map(globToRx), clientRx = man.client.map(globToRx);
  const netNames = new Set();
  const walkDir = (d, depth = 0) => {
    if (depth > 6) return;
    let ents; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of ents) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) { if (!/^(node_modules|\.git|html|web|ui|stream)$/i.test(e.name)) walkDir(p, depth + 1); continue; }
      if (!/\.lua$/i.test(e.name)) continue;
      const rel = path.relative(dir, p).replace(/\\/g, '/');
      if (![...serverRx, ...sharedRx].some(r => r.test(rel))) continue;
      try { for (const m of fs.readFileSync(p, 'utf8').matchAll(/Register(?:Net|Server)Event\s*\(\s*['"]([^'"]+)['"]/g)) netNames.add(m[1]); } catch { }
    }
  };
  walkDir(dir);
  const info = { dir, serverRx, sharedRx, clientRx, netNames };
  resCache.set(dir, info);
  return info;
}
function invalidate(doc) {
  const dir = findResourceDir(doc.uri.fsPath);
  if (dir) resCache.delete(dir);
}
function sideOf(file) {
  const dir = findResourceDir(file);
  if (!dir) return { side: /[\\/](server|sv)[\\/_]|^sv_|server\.lua$/i.test(file) ? 'server' : 'unknown', info: null };
  const info = resourceInfo(dir), rel = path.relative(dir, file).replace(/\\/g, '/');
  if (info.serverRx.some(r => r.test(rel))) return { side: 'server', info };
  if (info.sharedRx.some(r => r.test(rel))) return { side: 'shared', info };
  if (info.clientRx.some(r => r.test(rel))) return { side: 'client', info };
  return { side: 'unknown', info };
}

// ---------- linting ----------
function suspiciousOpts() {
  return { suspicious: cfg().get('checkSuspiciousCode', true), ignoreFiles: cfg().get('ignoreFiles', []) || [] };
}
function isIgnoredFile(file, dir) {
  if (!dir) return false;
  const rel = path.relative(dir, file).replace(/\\/g, '/'), name = path.basename(dir);
  return (suspiciousOpts().ignoreFiles).some(g => { const rx = globToRx(g); return rx.test(rel) || rx.test(name + '/' + rel); });
}
function lintDocument(doc) {
  if (!cfg().get('enable', true)) { diags.delete(doc.uri); return; }
  if (/^(fxmanifest|__resource)\.lua$/i.test(path.basename(doc.uri.fsPath))) return lintManifest(doc);
  let s;
  try { s = sideOf(doc.uri.fsPath); } catch { s = { side: 'unknown', info: null }; }
  if (s.side === 'client' || (s.side === 'unknown' && !cfg().get('lintUnlistedFiles', false))) { diags.delete(doc.uri); updateStatus(); return; }
  const so = suspiciousOpts();
  const res = analyzeSource(doc.getText(), doc.uri.fsPath, { netNames: s.info ? s.info.netNames : [], suspicious: so.suspicious && !isIgnoredFile(doc.uri.fsPath, s.info && s.info.dir) });
  setDiagnostics(doc.uri, res.findings);
}
// fxmanifest.lua: lookalike names and misleading files it loads
function lintManifest(doc) {
  const so = suspiciousOpts();
  if (!so.suspicious) { diags.delete(doc.uri); updateStatus(); return; }
  const file = doc.uri.fsPath, dir = path.dirname(file);
  let found = [];
  try { found = checkResource(dir, file, { manifestText: doc.getText(), ignoreFiles: so.ignoreFiles }).filter(f => f.file === file); } catch { }
  setDiagnostics(doc.uri, found);
}
function setDiagnostics(uri, findings) {
  const min = cfg().get('minimumSeverity', 'warning');
  diags.set(uri, findings.filter(f => min === 'warning' || f.sev === 'error').map(f => toDiagnostic(f)));
  lensEvent.fire();
  updateStatus();
}
function toDiagnostic(f) {
  const range = new vscode.Range(f.line - 1, f.col, f.endLine - 1, f.endCol);
  const d = new vscode.Diagnostic(range, `${f.title}: ${f.message}\nFix: ${f.fix}`, f.sev === 'error' ? vscode.DiagnosticSeverity.Error : vscode.DiagnosticSeverity.Warning);
  d.source = NAME;
  d.code = f.rule;
  d.ogFinding = f;
  return d;
}
function updateStatus() {
  let e = 0, w = 0;
  diags.forEach((uri, list) => list.forEach(d => d.severity === vscode.DiagnosticSeverity.Error ? e++ : w++));
  status.text = `$(shield) ${e ? e + " critical" : "no critical issues"}${w ? ` · ${w} risk${w > 1 ? 's' : ''}` : ''}`;
  status.tooltip = `${NAME}: open files only. Click to scan the whole server.`;
  status.backgroundColor = e ? new vscode.ThemeColor('statusBarItem.errorBackground') : undefined;
  status.show();
}

// ---------- one-click fixes (shown above the line, no shortcut needed) ----------
const lensEvent = new vscode.EventEmitter();
const lenses = {
  onDidChangeCodeLenses: lensEvent.event,
  provideCodeLenses(doc) {
    if (!cfg().get('showFixButtons', true)) return [];
    const out = [], seen = new Set();
    for (const d of diags.get(doc.uri) || []) {
      const f = d.ogFinding || {}, line = d.range.start.line;
      const r = new vscode.Range(line, 0, line, 0);
      const g = guardFor(f, doc, line);
      if (g && !seen.has(g.line + g.text)) {
        seen.add(g.line + g.text);
        out.push(new vscode.CodeLens(r, { title: `$(wrench) Fix: ${g.title}`, command: 'oglint.applyFix', arguments: [doc.uri, line] }));
      }
      if (!seen.has('ig' + line)) { seen.add('ig' + line); out.push(new vscode.CodeLens(r, { title: 'Ignore this line', command: 'oglint.ignoreLine', arguments: [doc.uri, line] })); }
    }
    return out;
  },
};
async function applyFix(uri, line) {
  const doc = await vscode.workspace.openTextDocument(uri);
  const d = (diags.get(uri) || []).find(x => x.range.start.line === line && guardFor(x.ogFinding || {}, doc, line));
  if (!d) return;
  const g = guardFor(d.ogFinding, doc, line);
  const edit = new vscode.WorkspaceEdit();
  edit.insert(uri, new vscode.Position(g.line, 0), g.text);
  await vscode.workspace.applyEdit(edit);
}
async function fixAtCursor() {
  const ed = vscode.window.activeTextEditor; if (!ed) return;
  const line = ed.selection.active.line;
  const list = (diags.get(ed.document.uri) || []).filter(x => x.range.start.line <= line && x.range.end.line >= line);
  if (!list.length) { vscode.window.setStatusBarMessage('OG Lint: nothing to fix on this line', 2500); return; }
  const withFix = list.find(x => guardFor(x.ogFinding || {}, ed.document, x.range.start.line));
  if (withFix) return applyFix(ed.document.uri, withFix.range.start.line);
  return ignoreLine(ed.document.uri, list[0].range.start.line);
}

// ---------- quick fixes ----------
class Fixes {
  provideCodeActions(doc, range, context) {
    const out = [];
    for (const d of context.diagnostics) {
      if (d.source !== NAME) continue;
      const f = d.ogFinding || {};
      const guard = guardFor(f, doc, d.range.start.line);
      if (guard) {
        const a = new vscode.CodeAction(guard.title, vscode.CodeActionKind.QuickFix);
        a.edit = new vscode.WorkspaceEdit();
        a.edit.insert(doc.uri, new vscode.Position(guard.line, 0), guard.text);
        a.diagnostics = [d]; a.isPreferred = true;
        out.push(a);
      }
      const ig = new vscode.CodeAction('Ignore this line (OG Lint)', vscode.CodeActionKind.QuickFix);
      ig.command = { command: 'oglint.ignoreLine', title: 'Ignore', arguments: [doc.uri, d.range.start.line] };
      ig.diagnostics = [d];
      out.push(ig);
    }
    return out;
  }
}
function originVar(f) {
  const m = /from '([A-Za-z_][\w.]*)'/.exec(f.message || '');
  return m ? m[1] : null;
}
function guardFor(f, doc, line) {
  const v = originVar(f);
  if (!v || v === '...') return null;
  // put the check at the top of the handler, before anything is removed or paid
  if (f.fnLine && f.fnLine - 1 < line) line = f.fnLine;
  const indent = (/^\s*/.exec(doc.lineAt(Math.min(line, doc.lineCount - 1)).text) || [''])[0] || '    ';
  const max = cfg().get('defaultMaxAmount', 1000);
  if (f.rule === 'money-from-client' || (f.rule === 'item-from-client' && /amount/.test(f.message))) {
    return { title: `Reject bad '${v}' values (number, 1 to ${max})`, line, text: `${indent}${v} = tonumber(${v})\n${indent}if not ${v} or ${v} < 1 or ${v} > ${max} or ${v} ~= math.floor(${v}) then return end\n` };
  }
  if (f.rule === 'item-from-client') {
    return { title: `Only allow items from a server list`, line, text: `${indent}if type(${v}) ~= 'string' or not Config.AllowedItems[${v}] then return end -- add Config.AllowedItems = { ['bread'] = true, ... }\n` };
  }
  if (f.rule === 'job-from-client') {
    return { title: `Only allow jobs from a server list`, line, text: `${indent}if type(${v}) ~= 'string' or not Config.AllowedJobs[${v}] then return end -- add Config.AllowedJobs = { ['taxi'] = true, ... }\n` };
  }
  if (f.rule === 'trigger-any-event') {
    return { title: `Only allow events from a server list`, line, text: `${indent}if not Config.AllowedEvents[${v}] then return end\n` };
  }
  return null;
}
async function ignoreLine(uri, line) {
  const doc = await vscode.workspace.openTextDocument(uri);
  const text = doc.lineAt(line).text;
  const edit = new vscode.WorkspaceEdit();
  edit.insert(uri, new vscode.Position(line, text.length), ' -- oglint-ignore');
  await vscode.workspace.applyEdit(edit);
}

// ---------- whole server scan ----------
async function scanWorkspace() {
  const folders = vscode.workspace.workspaceFolders || [];
  if (!folders.length) { vscode.window.showWarningMessage('Open your server or resources folder first.'); return; }
  const report = await vscode.window.withProgress({ location: vscode.ProgressLocation.Notification, title: `${NAME}: scanning server events` }, async () => {
    const parts = folders.map(f => scanFolder(f.uri.fsPath, suspiciousOpts()));
    return { root: folders.map(f => f.uri.fsPath).join(' + '), resources: parts.flatMap(p => p.resources), when: new Date().toISOString() };
  });
  lastReport = report;
  // push results into Problems too
  const byFile = new Map();
  const addTo = (file, list) => { if (!byFile.has(file)) byFile.set(file, []); byFile.get(file).push(...list); };
  for (const r of report.resources) {
    for (const f of r.files) addTo(f.file, f.findings);
    for (const x of r.suspicious || []) addTo(x.file, [x]);
  }
  for (const [file, fs_] of byFile) diags.set(vscode.Uri.file(file), fs_.map(toDiagnostic));
  updateStatus();
  showReport(report);
}
function readSnippet(file, line) {
  try { const l = fs.readFileSync(file, 'utf8').split(/\r?\n/); return l.slice(Math.max(0, line - 2), line + 1).map((t, i) => ({ n: Math.max(1, line - 1) + i, t })); } catch { return []; }
}
function showReport(report) {
  if (!panel) {
    panel = vscode.window.createWebviewPanel('oglintReport', `${NAME} report`, vscode.ViewColumn.Active, { enableScripts: true, retainContextWhenHidden: true });
    panel.onDidDispose(() => { panel = null; });
    panel.webview.onDidReceiveMessage(m => {
      if (m.type === 'open') openFinding(m.file, m.line, m.col);
      if (m.type === 'rescan') scanWorkspace();
      if (m.type === 'save') saveReport();
    });
  }
  panel.webview.html = renderReport(report, { snippet: readSnippet, interactive: true, nonce: String(Math.random()).slice(2) });
  panel.reveal();
}
async function saveReport() {
  if (!lastReport) return;
  const uri = await vscode.window.showSaveDialog({ filters: { HTML: ['html'] }, defaultUri: vscode.Uri.file(path.join(lastReport.resources[0] ? path.dirname(lastReport.resources[0].dir) : '', 'oglint-report.html')) });
  if (!uri) return;
  fs.writeFileSync(uri.fsPath, renderReport(lastReport, { snippet: readSnippet, interactive: false }));
  vscode.window.showInformationMessage('Report saved.');
}
async function openFinding(file, line, col) {
  const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(file));
  const ed = await vscode.window.showTextDocument(doc, vscode.ViewColumn.One);
  const p = new vscode.Position(Math.max(0, line - 1), col || 0);
  ed.selection = new vscode.Selection(p, p);
  ed.revealRange(new vscode.Range(p, p), vscode.TextEditorRevealType.InCenter);
}

function deactivate() { }
module.exports = { activate, deactivate };
