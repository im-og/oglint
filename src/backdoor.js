'use strict';
// Suspicious code checks ("Backdoor" in the report).
// Flags code a server owner should look at before running a resource they did not write:
// code downloaded and run, code hidden in encoded strings, shell calls, permission grants
// anyone can trigger, lookalike file names and files that are not what their name says.
// It only reads files; it never runs or decodes anything.

const fs = require('fs');
const path = require('path');
const { calleeName, lastName, strVal, isFn, AUTH_RX, AUTH_CHAIN, walk, walkExpr, charCol, isIgnoredLine, globToRx, parseManifest } = require('./common');

const SUSPICIOUS_RULES = {
  'remote-code-load': { sev: 'error', title: 'Downloaded code is run', group: 'backdoor' },
  'obfuscated-load': { sev: 'error', title: 'Hidden code is run', group: 'backdoor' },
  'unchecked-admin-grant': { sev: 'error', title: 'Rights or rewards given with no permission check', group: 'backdoor' },
  'lookalike-filename': { sev: 'error', title: 'Misleading file name', group: 'backdoor' },
  'shell-or-file-access': { sev: 'warning', title: 'Runs programs or deletes files on the server', group: 'backdoor' },
  'misleading-manifest-file': { sev: 'warning', title: 'Loaded file is not what it looks like', group: 'backdoor' },
};

const LOAD_NAMES = /^(_G\.)?(load|loadstring)$/;
const BLOB_MIN = 500;      // characters of base64 / hex in one string
const ESCAPES_MIN = 8;     // \x41 or \65 escapes in one string
const LUA_LINE_MAX = 1000; // one line of Lua longer than this
const JS_LINE_MAX = 5000;  // one line of JS longer than this, and it decodes or evaluates code

function makeFinding(rule, file, lines, node, message, fix, extra) {
  const r = SUSPICIOUS_RULES[rule];
  const line = node.loc.start.line;
  return {
    rule, sev: r.sev, title: r.title, group: 'backdoor', message, fix, file, line,
    col: charCol(lines, line, node.loc.start.column), endLine: node.loc.end.line, endCol: charCol(lines, node.loc.end.line, node.loc.end.column),
    event: '', ...extra,
  };
}

// ======================================================================
// Lua code checks: run on the AST the event analyzer already parsed
// ======================================================================
function suspiciousLua(ast, lines, file, opts = {}) {
  const findings = [];
  const add = (rule, node, message, fix) => {
    const line = node.loc.start.line;
    if (isIgnoredLine(lines, line)) return;
    if (findings.some(f => f.rule === rule && f.line === line)) return;
    findings.push(makeFinding(rule, file, lines, node, message, fix));
  };

  // file-level facts: named functions, what each variable was assigned, net event names
  const funcs = new Map(), assigns = new Map(), netNames = new Set(opts.netNames || []);
  walk(ast, n => {
    if (n.type === 'FunctionDeclaration' && n.identifier) { const nm = calleeName(n.identifier); funcs.set(nm, n); funcs.set(lastName(nm), n); }
    if (n.type === 'LocalStatement' || n.type === 'AssignmentStatement') {
      n.variables.forEach((v, i) => {
        const init = n.init[i]; if (!init) return;
        const nm = calleeName(v);
        if (isFn(init)) { funcs.set(nm, init); funcs.set(lastName(nm), init); }
        if (!assigns.has(nm)) assigns.set(nm, []);
        assigns.get(nm).push(init);
      });
    }
    if (n.type === 'CallExpression' && /^(RegisterNetEvent|RegisterServerEvent)$/.test(calleeName(n.base))) { const s = strVal(n.arguments[0]); if (s) netNames.add(s); }
  });
  const resolveFn = a => isFn(a) ? a : (a && (a.type === 'Identifier' || a.type === 'MemberExpression') && funcs.get(calleeName(a))) || null;
  const firstArg = c => c.type === 'StringCallExpression' ? c.argument : c.type === 'TableCallExpression' ? c.arguments : (c.arguments || [])[0];
  const isCall = n => n.type === 'CallExpression' || n.type === 'StringCallExpression' || n.type === 'TableCallExpression';
  const uses = (e, names) => { let hit = false; walkExpr(e, n => { if (n.type === 'Identifier' && !n._member && names.has(n.name)) hit = true; }); return hit; };

  // ---- 1. PerformHttpRequest response passed to load / loadstring ----
  const followed = new Set();
  function loadsOf(fn, tainted, depth, httpLine) {
    const key = fn.range[0] + ':' + [...tainted].sort().join(',');
    if (followed.has(key)) return;
    followed.add(key);
    // values derived from the response: local code = body, local x = json.decode(body).code ...
    for (let round = 0; round < 5; round++) {
      let grew = false;
      walk(fn.body, s => {
        if (s.type !== 'LocalStatement' && s.type !== 'AssignmentStatement') return;
        s.variables.forEach((v, i) => {
          const init = s.init[i] || s.init[s.init.length - 1];
          if (v.type === 'Identifier' && init && !tainted.has(v.name) && uses(init, tainted)) { tainted.add(v.name); grew = true; }
        });
      });
      if (!grew) break;
    }
    walk(fn.body, c => {
      if (!isCall(c)) return;
      const nm = calleeName(c.base);
      if (LOAD_NAMES.test(nm)) {
        const a = firstArg(c);
        if (a && uses(a, tainted)) add('remote-code-load', c, `Code downloaded with PerformHttpRequest (line ${httpLine}) is run with ${lastName(nm)}(). Whoever controls that web address can run anything on your server, at any time.`, 'Remove this unless you wrote it. A resource should never run code it downloads; ship the code inside the resource instead.');
      }
      if (c.type !== 'CallExpression') return;
      // pcall(load, body)
      if (/^x?pcall$/.test(nm) && c.arguments[0] && LOAD_NAMES.test(calleeName(c.arguments[0])) && c.arguments.slice(1).some(a => uses(a, tainted))) {
        add('remote-code-load', c, `Code downloaded with PerformHttpRequest (line ${httpLine}) is run with ${lastName(calleeName(c.arguments[0]))}(). Whoever controls that web address can run anything on your server, at any time.`, 'Remove this unless you wrote it. A resource should never run code it downloads; ship the code inside the resource instead.');
      }
      // the response handed to a helper function in this file
      const f = funcs.get(nm) || funcs.get(lastName(nm));
      if (f && f !== fn && depth < 3) {
        const t = new Set();
        c.arguments.forEach((a, i) => { const p = f.parameters[i]; if (p && p.type === 'Identifier' && uses(a, tainted)) t.add(p.name); });
        if (t.size) loadsOf(f, t, depth + 1, httpLine);
      }
    });
  }
  walk(ast, n => {
    if (n.type !== 'CallExpression' || lastName(calleeName(n.base)) !== 'PerformHttpRequest') return;
    for (const a of n.arguments) {
      const cb = resolveFn(a);
      if (!cb) continue;
      const p = cb.parameters[1]; // function(statusCode, body, headers)
      if (p && p.type === 'Identifier') loadsOf(cb, new Set([p.name]), 0, n.loc.start.line);
      break;
    }
  });

  // ---- 2. load / loadstring on encoded strings ----
  function encodedWhy(e, depth, seen = new Set()) {
    let why = null;
    walkExpr(e, n => {
      if (why) return;
      // string.char(...), (''):char(...), or a local alias of string.char
      if (n.type === 'MemberExpression' && n.identifier.name === 'char' && (calleeName(n) === 'string.char' || n.indexer === ':' || n.base.type === 'StringLiteral')) why = 'a list of character codes (string.char)';
      if (n.type === 'StringLiteral') {
        const raw = n.raw || '';
        const escapes = (raw.match(/\\x[0-9a-fA-F]{2}|\\\d{1,3}|\\u\{[0-9a-fA-F]+\}/g) || []).length;
        if (escapes >= ESCAPES_MIN) { why = `escaped bytes (${escapes} \\x or \\ddd escapes)`; return; }
        const body = raw.replace(/^\[=*\[|\]=*\]$|^["']|["']$/g, '').replace(/\\\r?\n|\s+/g, '');
        if (body.length >= BLOB_MIN && (/^[A-Za-z0-9+/=_-]+$/.test(body))) why = `a long encoded string (${body.length} characters)`;
      }
      if (n.type === 'Identifier' && !n._member && depth < 3 && !seen.has(n.name) && assigns.has(n.name)) {
        seen.add(n.name);
        for (const init of assigns.get(n.name)) { const w = encodedWhy(init, depth + 1, seen); if (w) { why = w; break; } }
      }
    });
    return why;
  }
  walk(ast, c => {
    if (!isCall(c)) return;
    const nm = calleeName(c.base);
    const target = LOAD_NAMES.test(nm) ? firstArg(c)
      : (c.type === 'CallExpression' && /^x?pcall$/.test(nm) && c.arguments[0] && LOAD_NAMES.test(calleeName(c.arguments[0]))) ? c.arguments[1] : null;
    if (!target) return;
    const why = encodedWhy(target, 0);
    if (why) add('obfuscated-load', c, `Code hidden as ${why} is run with ${lastName(LOAD_NAMES.test(nm) ? nm : calleeName(c.arguments[0]))}(). Readable code has no reason to be stored this way; it is the usual way to hide a backdoor.`, 'Print the string instead of running it to see what it does. If you did not write it, remove it.');
  });

  // ---- 3. os.execute / io.popen / os.remove ----
  function normalPath(e, depth = 0) {
    if (!e) return true;
    let bad = false;
    walkExpr(e, n => { if (n.type === 'StringLiteral' && /(^|[\\/])\.\.([\\/]|$)/.test(strVal(n) || '')) bad = true; });
    if (bad) return false;
    let left = e;
    while (left.type === 'BinaryExpression' && left.operator === '..') left = left.left;
    if (left.type === 'StringLiteral') return !/^([A-Za-z]:|[\\/~])/.test(strVal(left) || '');
    if (left.type === 'CallExpression' && /^(GetResourcePath)$/.test(lastName(calleeName(left.base)))) return true;
    if (left.type === 'Identifier' && depth < 3 && assigns.has(left.name)) return assigns.get(left.name).every(i => normalPath(i, depth + 1));
    return false;
  }
  walk(ast, c => {
    if (c.type !== 'CallExpression') return;
    const nm = calleeName(c.base);
    if (nm === 'os.execute' || nm === 'io.popen') {
      add('shell-or-file-access', c, `${nm}() runs a program on the machine that hosts the server. FiveM resources almost never need this, and it is a common way to take over a server.`, 'Remove it unless you know exactly why this resource starts programs, and never pass it anything a player can influence.');
    }
    if (nm === 'os.remove' && !normalPath(c.arguments[0])) {
      add('shell-or-file-access', c, 'os.remove() deletes a file whose path is not a fixed path inside this resource. It can delete files anywhere the server process can reach.', 'Only delete files under GetResourcePath(GetCurrentResourceName()) with a fixed name, or remove this call.');
    }
  });

  // ---- 6. commands / events that hand out rights or rewards with no check ----
  const GRANT_PERM = /^(addAce|AddAce|addPrincipal|AddPrincipal)$/;
  const GRANT_GROUP = /^(setGroup|SetGroup|SetPlayerGroup|setPlayerGroup|addGroup|AddGroup|AddPermission|addPermission|SetPermission|setPermission|SetPermissions|setPermissions|setAdmin|SetAdmin)$/;
  const GRANT_MONEY = /^(AddMoney|addMoney|addAccountMoney|AddBankMoney|GiveMoney|SetMoney|setMoney|setAccountMoney)$/;
  const GRANT_ITEM = /^(AddItem|addInventoryItem|GiveItem|addItem|AddItemToInventory)$/;
  const falsy = n => !n || n.type === 'NilLiteral' || (n.type === 'BooleanLiteral' && !n.value);

  function hasCheck(fn) {
    let ok = false;
    walk(fn.body, n => {
      if (ok) return;
      if (n.type === 'CallExpression' && AUTH_RX.test(lastName(calleeName(n.base)))) ok = true;
      if ((n.type === 'MemberExpression' || n.type === 'IndexExpression') && AUTH_CHAIN.test(calleeName(n))) ok = true;
      // console-only: if source ~= 0 then return end
      if (n.type === 'BinaryExpression' && /^(==|~=|>|<=)$/.test(n.operator)) {
        const id = [n.left, n.right].find(x => x.type === 'Identifier' && /^(source|src)$/.test(x.name));
        const zero = [n.left, n.right].find(x => x.type === 'NumericLiteral' && x.value === 0);
        if (id && zero) ok = true;
      }
    });
    return ok;
  }
  function grantIn(fn, kind) {
    let g = null;
    walk(fn.body, n => {
      if (g || n.type !== 'CallExpression') return;
      const fnm = lastName(calleeName(n.base));
      if (fnm === 'ExecuteCommand') {
        let perm = false;
        walkExpr(n.arguments, s => { if (s.type === 'StringLiteral' && /\badd_(ace|principal)\b/.test(strVal(s) || '')) perm = true; });
        if (perm) g = { node: n, what: 'gives ace permissions (add_ace / add_principal)' };
      } else if (GRANT_PERM.test(fnm)) g = { node: n, what: `gives ace permissions (${fnm})` };
      else if (GRANT_GROUP.test(fnm)) g = { node: n, what: `sets an admin group or permission (${fnm})` };
      else if (kind === 'command' && GRANT_MONEY.test(fnm)) g = { node: n, what: `gives money (${fnm})` };
      else if (kind === 'command' && GRANT_ITEM.test(fnm)) g = { node: n, what: `gives items (${fnm})` };
    });
    return g;
  }
  walk(ast, c => {
    if (c.type !== 'CallExpression') return;
    const nm = calleeName(c.base), a = c.arguments, name = strVal(a[0]);
    let fn = null, open = false, kind = null;
    if (nm === 'RegisterCommand') { kind = 'command'; fn = resolveFn(a[1]); open = falsy(a[2]); }
    else if (/(^|\.)Commands\.Add$/.test(nm)) { // QBCore.Commands.Add(name, help, args, argsrequired, cb, permission = 'user')
      kind = 'command'; fn = resolveFn(a[4]); open = falsy(a[5]) || (a[5].type === 'StringLiteral' && /^user$/i.test(strVal(a[5])));
    }
    else if (/^ESX\.RegisterCommand$/.test(nm)) { // ESX.RegisterCommand(name, group, cb)
      kind = 'command'; fn = resolveFn(a[2]); open = falsy(a[1]) || (a[1].type === 'StringLiteral' && /^user$/i.test(strVal(a[1])));
    }
    else if (/^lib\.addCommand$/.test(nm)) { // lib.addCommand(name, { restricted = 'group.admin' }, cb)
      kind = 'command'; fn = resolveFn(a[2]);
      const p = a[1];
      open = !p || (p.type === 'TableConstructorExpression' && !p.fields.some(f => f.type === 'TableKeyString' && f.key.name === 'restricted' && !falsy(f.value)));
    }
    else if (/^(RegisterNetEvent|RegisterServerEvent)$/.test(nm) && a[1]) { kind = 'event'; fn = resolveFn(a[1]); open = true; }
    else if (nm === 'AddEventHandler' && a[1] && name && netNames.has(name)) { kind = 'event'; fn = resolveFn(a[1]); open = true; }
    if (!fn || !open || hasCheck(fn)) return;
    const g = grantIn(fn, kind);
    if (!g) return;
    const label = name ? (kind === 'command' ? `/${name}` : `'${name}'`) : '(dynamic name)';
    if (kind === 'command') add('unchecked-admin-grant', g.node, `The command ${label} ${g.what}, and anyone can type it: it is not restricted and nothing checks the player's permission first.`, "Restrict the command (RegisterCommand(name, handler, true) plus an ace), or check IsPlayerAceAllowed(source, '...') first. If you did not add this command, remove it.");
    else add('unchecked-admin-grant', g.node, `The server event ${label} ${g.what} with no permission check. Any player can trigger it from their client.`, "Check IsPlayerAceAllowed(source, '...') or your framework's permission function first. If you did not add this event, remove it.");
  });

  return findings;
}

// ======================================================================
// Resource checks: file names and files that fxmanifest.lua loads
// ======================================================================
const INVISIBLE = /[­͏؜ᅟᅠ឴឵᠎​-‏‪-‮⁠-⁤⁦-⁩ㅤ﻿ﾠ]/u;
// letters from other alphabets that look like Latin letters
const CONFUSABLE = new Set([...
  'аеорсухіјѕԁԛԝүһӏвкмнтАВЕКМНОРСТХІЈЅԜҮҺӀ' + // Cyrillic
  'αορτυικνΑΒΕΖΗΙΚΜΝΟΡΤΥΧ' +                  // Greek
  'օսցհոզ' +                                    // Armenian
  'ıɑɡʟℓ'                                       // Latin-looking symbols
]);
const SCRIPTS = ['Cyrillic', 'Greek', 'Armenian', 'Cherokee', 'Coptic', 'Georgian', 'Arabic', 'Hebrew', 'Han', 'Hangul', 'Hiragana', 'Katakana', 'Thai', 'Devanagari'];
const SCRIPT_RX = SCRIPTS.map(s => [s, new RegExp(`\\p{Script=${s}}`, 'u')]);
function charLabel(c) {
  const cp = c.codePointAt(0);
  let script = cp >= 0xFF01 && cp <= 0xFF5E ? 'fullwidth' : cp >= 0x1D400 && cp <= 0x1D7FF ? 'math' : null;
  if (!script) { const hit = SCRIPT_RX.find(([, rx]) => rx.test(c)); script = hit ? hit[0] : /\p{Script=Latin}/u.test(c) ? 'Latin-like' : 'non-Latin'; }
  return `'${c}' is ${script} U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
}
// letters that are not plain Latin: other alphabets, fullwidth or math letters, and Latin lookalike symbols
const foreign = c => /[\p{L}\p{N}]/u.test(c) && c.codePointAt(0) > 0x7F && (!/\p{Script=Latin}/u.test(c) || CONFUSABLE.has(c) || (c.codePointAt(0) >= 0xFF01 && c.codePointAt(0) <= 0xFF5E));

// Why a file name or path is misleading, or null.
function lookalikeReason(name) {
  if (INVISIBLE.test(name)) {
    const c = [...name].find(ch => INVISIBLE.test(ch));
    return `an invisible or text-direction character (U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}) that changes how the name looks`;
  }
  for (const seg of name.split(/[\\/._\-\s]+/)) {
    const odd = [...seg].filter(foreign);
    if (!odd.length) continue;
    const list = [...new Set(odd)].slice(0, 3).map(charLabel).join(', ');
    if (/[A-Za-z]/.test(seg)) return `letters from another alphabet mixed in with Latin letters (${list})`;
    const letters = [...seg].filter(c => /\p{L}/u.test(c));
    if (letters.length >= 2 && letters.every(c => CONFUSABLE.has(c))) return `only letters that look Latin but are not (${list})`;
    if ([...seg].some(c => (c.codePointAt(0) >= 0xFF01 && c.codePointAt(0) <= 0xFF5E) || (c.codePointAt(0) >= 0x1D400 && c.codePointAt(0) <= 0x1D7FF))) return `fullwidth or styled letters (${list})`;
  }
  const base = name.split(/[\\/]/).pop();
  const dbl = /\.(png|jpe?g|gif|webp|txt|json|html?|css|ogg|mp3|wav|pdf|md)\.(lua|js|dll)$/i.exec(base);
  if (dbl) return `a double extension (.${dbl[1]}.${dbl[2]}) that hides that it is a .${dbl[2]} file`;
  return null;
}

const TEXT_EXT = new Set(['.lua', '.js', '.json', '.html', '.htm', '.css', '.txt', '.xml', '.meta', '.md', '.cfg', '.yml', '.yaml', '.sql']);
const MAGIC = {
  '.png': [[0x89, 0x50, 0x4E, 0x47]], '.jpg': [[0xFF, 0xD8]], '.jpeg': [[0xFF, 0xD8]], '.gif': [[0x47, 0x49, 0x46, 0x38]],
  '.webp': [[0x52, 0x49, 0x46, 0x46]], '.ogg': [[0x4F, 0x67, 0x67, 0x53]], '.wav': [[0x52, 0x49, 0x46, 0x46]],
  '.mp3': [[0x49, 0x44, 0x33], [0xFF]], '.ttf': [[0x00, 0x01, 0x00, 0x00], [0x74, 0x72, 0x75, 0x65]], '.otf': [[0x4F, 0x54, 0x54, 0x4F]],
  '.woff': [[0x77, 0x4F, 0x46, 0x46]], '.woff2': [[0x77, 0x4F, 0x46, 0x32]], '.ico': [[0x00, 0x00, 0x01, 0x00]],
};
const SCRIPT_EXT = new Set(['.lua', '.js', '.dll']);
const MAX_FILES = 20000;
const MAX_READ = 5 * 1024 * 1024;

function listAllFiles(dir) {
  const out = [];
  const go = (d, depth) => {
    if (depth > 12 || out.length >= MAX_FILES) return;
    let ents; try { ents = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of ents) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) { if (!/^(\.git|node_modules)$/i.test(e.name)) go(p, depth + 1); }
      else if (e.isFile()) out.push(path.relative(dir, p).replace(/\\/g, '/'));
    }
  };
  go(dir, 0);
  return out;
}

function readHead(abs, limit = MAX_READ) {
  try {
    const st = fs.statSync(abs);
    const fd = fs.openSync(abs, 'r');
    try { const buf = Buffer.alloc(Math.min(st.size, limit)); fs.readSync(fd, buf, 0, buf.length, 0); return buf; } finally { fs.closeSync(fd); }
  } catch { return null; }
}

// Why a file loaded by fxmanifest.lua is misleading, as a list of reasons.
function inspectFile(abs, rel, asScript) {
  const reasons = [];
  if (rel.split('/').some(s => s.startsWith('.') && s !== '.' && s !== '..')) reasons.push('is hidden (its name starts with a dot)');
  const ext = path.extname(rel).toLowerCase();
  if (asScript && !SCRIPT_EXT.has(ext)) reasons.push(`is loaded as a script but is named ${ext || 'without an extension'}`);
  const full = ext === '.lua' || (ext === '.js' && asScript); // the long-line check needs the whole file
  const buf = readHead(abs, full ? MAX_READ : 8192);
  if (!buf || !buf.length) return reasons;
  if (buf.slice(0, 4).toString('latin1') === 'FXAP') return reasons; // escrow-encrypted, normal
  const binary = buf.subarray(0, 8000).includes(0);
  if (TEXT_EXT.has(ext) && binary) reasons.push(`holds binary data, not the text a ${ext} file should have`);
  if (MAGIC[ext] && !binary && !MAGIC[ext].some(m => m.every((b, i) => buf[i] === b))) {
    const text = buf.subarray(0, 4000).toString('utf8');
    reasons.push(`holds text${/\b(function|local|end|require|var|const|let|=>)\b/.test(text) ? ' that looks like code' : ''}, not a real ${ext} file`);
  }
  if (!binary && (ext === '.lua' || (ext === '.js' && asScript))) {
    const text = buf.toString('utf8');
    let max = 0; for (const l of text.split(/\r?\n/)) if (l.length > max) max = l.length;
    if (ext === '.lua' && max > LUA_LINE_MAX) reasons.push(`has a single line of ${max} characters, which is how packed or hidden code usually looks`);
    if (ext === '.js' && max > JS_LINE_MAX && /\beval\s*\(|new\s+Function\s*\(|fromCharCode|\batob\s*\(|Buffer\.from\([^)]*['"]base64['"]/.test(text)) reasons.push(`is one very long line (${max} characters) that also decodes or evaluates code`);
  }
  return reasons;
}

// quoted strings in fxmanifest.lua with their line, comments skipped
function manifestStrings(text) {
  const blank = s => s.replace(/[^\n]/g, ' ');
  const t = text.replace(/--\[(=*)\[[\s\S]*?\]\1\]/g, blank).replace(/--[^\n]*/g, blank);
  const out = [];
  const rx = /(['"])((?:\\.|(?!\1)[^\\\n])*)\1/g;
  let m;
  while ((m = rx.exec(t))) {
    const s = m[2];
    if (s.startsWith('@')) continue;
    // only things that look like paths: a slash, a glob, or a file extension
    if (!/[\\/*]/.test(s) && !/\.[^.\s'"]{1,8}$/u.test(s)) continue;
    out.push({ s, line: t.slice(0, m.index).split('\n').length, col: m.index - t.lastIndexOf('\n', m.index - 1) - 1 });
  }
  return out;
}

const JS_REF = /\brequire\s*\(\s*(['"`])([^'"`\n]+)\1\s*\)|\bimport\s*\(\s*(['"`])([^'"`\n]+)\3\s*\)|\bimport\s+(?:[\w*{}\s,]+\s+from\s+)?(['"])([^'"\n]+)\5|\bfrom\s+(['"])([^'"\n]+)\7/g;

// opts: { manifestText, ignoreFiles: [glob], resourceName }
function checkResource(dir, manifestPath, opts = {}) {
  const findings = [];
  const resName = opts.resourceName || path.basename(dir);
  const ignoreRx = (opts.ignoreFiles || []).filter(Boolean).map(g => globToRx(g));
  const skip = rel => ignoreRx.some(r => r.test(rel) || r.test(resName + '/' + rel));
  const manText = opts.manifestText != null ? opts.manifestText : (() => { try { return fs.readFileSync(manifestPath, 'utf8'); } catch { return ''; } })();
  const manLines = manText.split(/\r?\n/);
  const files = listAllFiles(dir);
  const done = new Set(); // rule + rel already reported

  const push = (rule, rel, at, message, fix) => {
    if (done.has(rule + '\u0000' + rel) || skip(rel)) return;
    if (at.lines && isIgnoredLine(at.lines, at.line)) return;
    done.add(rule + '\u0000' + rel);
    const r = SUSPICIOUS_RULES[rule];
    const lineText = at.lines ? at.lines[at.line - 1] || '' : '';
    findings.push({
      rule, sev: r.sev, title: r.title, group: 'backdoor', message, fix, file: at.file, line: at.line, col: at.col || 0,
      endLine: at.line, endCol: at.lines ? Math.max((at.col || 0) + 1, lineText.length) : 1, event: '', target: rel, noSnippet: !at.lines,
    });
  };
  const nameFix = 'Rename it with plain letters and check what it contains. A name made to look like another file is a common way to hide a backdoor; if you did not put it there, delete it.';
  const fileFix = 'Open the file and check what it does. If you did not put it there, remove it and its line in fxmanifest.lua.';

  // fxmanifest.lua references
  const man = parseManifest(manText);
  const scriptRx = [...man.server, ...man.shared, ...man.client].map(globToRx);
  const refAt = new Map(); // rel -> first manifest position that loads it
  for (const ref of manifestStrings(manText)) {
    const at = { file: manifestPath, line: ref.line, col: ref.col, lines: manLines };
    const bad = lookalikeReason(ref.s);
    if (bad) push('lookalike-filename', ref.s.replace(/\\/g, '/'), at, `fxmanifest.lua loads '${ref.s}', and that name has ${bad}.`, nameFix);
    const rx = globToRx(ref.s);
    for (const f of files) if (rx.test(f) && !refAt.has(f)) refAt.set(f, at);
  }
  for (const [rel, at] of refAt) {
    const bad = lookalikeReason(rel);
    if (bad) push('lookalike-filename', rel, at, `fxmanifest.lua loads '${rel}', and that name has ${bad}.`, nameFix);
    const why = inspectFile(path.join(dir, rel), rel, scriptRx.some(r => r.test(rel)));
    if (why.length) push('misleading-manifest-file', rel, at, `fxmanifest.lua loads '${rel}', which ${why.join(' and ')}.`, fileFix);
  }

  // every other file in the resource folder
  for (const rel of files) {
    if (refAt.has(rel)) continue;
    const bad = lookalikeReason(rel);
    if (bad) push('lookalike-filename', rel, { file: path.join(dir, rel), line: 1 }, `The file '${rel}' has ${bad}.`, nameFix);
  }

  // paths used by require / import in .js files
  for (const rel of files) {
    if (!/\.(c|m)?js$/i.test(rel) || skip(rel)) continue;
    const buf = readHead(path.join(dir, rel));
    if (!buf || buf.subarray(0, 8000).includes(0)) continue;
    const text = buf.toString('utf8'), lines = text.split(/\r?\n/);
    for (const m of text.matchAll(JS_REF)) {
      const p = m[2] || m[4] || m[6] || m[8];
      const bad = p && lookalikeReason(p);
      if (!bad) continue;
      const before = text.slice(0, m.index), line = before.split('\n').length, col = m.index - before.lastIndexOf('\n') - 1;
      push('lookalike-filename', rel + ' -> ' + p, { file: path.join(dir, rel), line, col, lines }, `'${rel}' loads '${p}', and that path has ${bad}.`, nameFix);
    }
  }
  // one finding per file: the misleading name (reported first) is the more specific one
  const out = [];
  for (const f of findings) {
    const o = out.find(x => x.target === f.target);
    if (!o) { out.push(f); continue; }
    o.message += ` Also: ${f.title.charAt(0).toLowerCase() + f.title.slice(1)} (${f.message.replace(/^fxmanifest\.lua loads '[^']*', which /, '')})`;
  }
  return out;
}

module.exports = { SUSPICIOUS_RULES, suspiciousLua, checkResource, lookalikeReason, inspectFile };
