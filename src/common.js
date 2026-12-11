'use strict';
// Helpers shared by the event analyzer (analyzer.js) and the suspicious code checks (backdoor.js).

function preprocess(src) {
  // CfxLua extensions -> plain Lua, keeping line numbers.
  let s = src.replace(/^﻿/, '');
  s = s.replace(/`[^`\n]*`/g, m => '0'.padEnd(m.length, ' '));          // `hash`
  s = s.replace(/\?\./g, '. ').replace(/\?\[/g, ' [');                  // safe navigation
  s = s.replace(/<\s*(const|close)\s*>/g, m => ' '.repeat(m.length));  // attribs
  // compound assignment  a.b += c  ->  a.b = a.b + c
  s = s.replace(/([A-Za-z_][\w.\[\]'"]*)\s*(\+|-|\*|\/|\.\.|%|\^)=(?!=)/g, (m, lhs, op) => `${lhs} = ${lhs} ${op}`);
  return s;
}

function toLatin1(str) { return Buffer.from(str, 'utf8').toString('latin1'); }

function calleeName(node) {
  // dotted name of a call base: QBCore.Functions.CreateCallback, exports.qb-inventory:AddItem
  if (!node) return '';
  switch (node.type) {
    case 'Identifier': return node.name;
    case 'MemberExpression': return calleeName(node.base) + node.indexer + node.identifier.name;
    case 'IndexExpression': {
      const b = calleeName(node.base);
      if (node.index.type === 'StringLiteral') return b + '.' + strVal(node.index);
      return b + '[]';
    }
    case 'CallExpression': return calleeName(node.base) + '()';
    default: return '?';
  }
}
function lastName(n) { const m = /([A-Za-z_]\w*)$/.exec(n); return m ? m[1] : ''; }
function rootName(node) {
  while (node && (node.type === 'MemberExpression' || node.type === 'IndexExpression' || node.type === 'CallExpression')) node = node.base;
  return node && node.type === 'Identifier' ? node.name : null;
}
function strVal(n) {
  if (!n) return null;
  if (n.type !== 'StringLiteral') return null;
  if (n.value != null) return n.value;
  const r = n.raw; return r.replace(/^\[=*\[|\]=*\]$|^["']|["']$/g, '');
}
function isFn(n) { return n && n.type === 'FunctionDeclaration'; }

const AUTH_RX = /^(HasPermission|IsPlayerAceAllowed|IsAdmin|isAdmin|HasGroup|hasGroup|getGroup|GetPermission|GetPermissions|IsPrincipalAceAllowed|hasPermission|isStaff|IsStaff|CheckPermission|checkPermission)$/;
const AUTH_CHAIN = /\.(job|gang)\.(name|isboss|grade|onduty|type)\b|\.PlayerData\.(job|gang|group)\b|\.(group|permission|perms)$/i;

// ---------- generic walkers ----------
function walk(node, f) {
  if (!node || typeof node !== 'object') return;
  if (Array.isArray(node)) { for (const n of node) walk(n, f); return; }
  if (node.type) f(node);
  for (const k in node) { if (k === 'loc' || k === 'range') continue; const v = node[k]; if (v && typeof v === 'object') walk(v, f); }
}
function walkExpr(node, f) {
  if (!node || typeof node !== 'object') return;
  if (node.type === 'MemberExpression' && node.identifier) node.identifier._member = true;
  if (node.type === 'TableKeyString' && node.key) node.key._member = true;
  if (node.type === 'FunctionDeclaration') return;
  if (Array.isArray(node)) { for (const n of node) walkExpr(n, f); return; }
  if (node.type) f(node);
  for (const k in node) { if (k === 'loc' || k === 'range') continue; const v = node[k]; if (v && typeof v === 'object') walkExpr(v, f); }
}

// ---------- source positions and ignore comments ----------
// luaparse columns count bytes of the UTF-8 text; editors count characters
function charCol(lines, line, byteCol) {
  const l = Buffer.from(lines[line - 1] || '', 'utf8');
  return l.slice(0, byteCol).toString('utf8').length;
}
// `oglint-ignore` on the line, or `oglint-ignore-next-line` on the line above (any comment style)
function isIgnoredLine(lines, line) {
  const prev = lines[line - 2] || '', cur = lines[line - 1] || '';
  return /oglint-ignore/.test(cur) || /oglint-ignore-next-line/.test(prev);
}

// ---------- paths ----------
function globToRx(g) {
  // `**/` = any folders, a trailing `**` = everything below (html/**), `*` and `?` stay inside one folder
  const s = g.replace(/\\/g, '/').replace(/[.+^${}()|[\]]/g, '\\$&').replace(/\*\*\//g, '\u0000').replace(/\*\*/g, '\u0001').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]').replace(/\u0000/g, '(?:.*/)?').replace(/\u0001/g, '.*');
  return new RegExp('^' + s + '$', 'i');
}

// ---------- manifest ----------
function parseManifest(text) {
  const t = text.replace(/--\[(=*)\[[\s\S]*?\]\1\]/g, '').replace(/--[^\n]*/g, '');
  const out = { server: [], shared: [], client: [] };
  const rx = /\b(server_scripts?|shared_scripts?|client_scripts?)\s*(\{[^}]*\}|\(?\s*['"][^'"]+['"]\s*\)?)/g;
  let m;
  while ((m = rx.exec(t))) {
    const kind = m[1].startsWith('server') ? 'server' : m[1].startsWith('shared') ? 'shared' : 'client';
    for (const p of m[2].match(/['"]([^'"]+)['"]/g) || []) { const s = p.slice(1, -1); if (!s.startsWith('@')) out[kind].push(s); }
  }
  return out;
}

module.exports = {
  preprocess, toLatin1, calleeName, lastName, rootName, strVal, isFn,
  AUTH_RX, AUTH_CHAIN, walk, walkExpr, charCol, isIgnoredLine, globToRx, parseManifest,
};
