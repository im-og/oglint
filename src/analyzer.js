'use strict';
// FiveM server event exploit analyzer.
// Finds client-triggerable server handlers (net events + server callbacks) and follows
// client-sent values into dangerous calls (money, items, jobs, commands, SQL, other players).

const luaparse = require('luaparse');
const { preprocess, toLatin1, calleeName, lastName, rootName, strVal, isFn, AUTH_RX, AUTH_CHAIN, walk, walkExpr, charCol, isIgnoredLine, parseManifest } = require('./common');
const { SUSPICIOUS_RULES, suspiciousLua } = require('./backdoor');

// ---------- rules ----------
const RULES = {
  'money-from-client': { sev: 'error', title: 'Client decides the money amount' },
  'item-from-client': { sev: 'error', title: 'Client decides the item or its amount' },
  'job-from-client': { sev: 'error', title: 'Client decides the job or gang' },
  'code-from-client': { sev: 'error', title: 'Client text runs as a command or code' },
  'sql-unsafe': { sev: 'error', title: 'Client text is glued into an SQL query' },
  'trigger-any-event': { sev: 'error', title: 'Client chooses which server event runs' },
  'metadata-from-client': { sev: 'warning', title: 'Client writes player metadata' },
  'client-picks-player': { sev: 'warning', title: 'Client picks which player gets hit' },
  'client-picks-entity': { sev: 'warning', title: 'Client picks which entity is deleted' },
  'unguarded-reward': { sev: 'warning', title: 'Free reward with no cost or cooldown' },
  'client-coords-check': { sev: 'warning', title: 'Distance check trusts client coords' },
  ...SUSPICIOUS_RULES,
};

function chainKey(node) {
  // "data.amount" for member chains, identifier name for identifiers
  if (!node) return null;
  if (node.type === 'Identifier') return node.name;
  if (node.type === 'MemberExpression' && node.indexer === '.') { const b = chainKey(node.base); return b ? b + '.' + node.identifier.name : null; }
  if (node.type === 'IndexExpression' && node.index.type === 'StringLiteral') { const b = chainKey(node.base); return b ? b + '.' + strVal(node.index) : null; }
  return null;
}

// ---------- taint values ----------
// A taint value: { o: Map<origin, Set<alias>>, bounded: bool, target: origin|null, entity: origin|null, num: bool }
// num: every client part went through tonumber / math.floor / math.ceil / math.tointeger, so it is a number
// and cannot carry command or SQL text.
const CLEAN = Object.freeze({ o: new Map(), bounded: false, target: null, entity: null, num: false });
function tv() { return { o: new Map(), bounded: false, target: null, entity: null, num: false }; }
function isT(v) { return v && v.o.size > 0; }
function textT(v) { return isT(v) && !v.num; } // client value that can hold any text
function merge(...vals) {
  const r = tv();
  let allBounded = true, any = false, allNum = true;
  for (const v of vals) {
    if (!v) continue;
    if (v.o.size) { any = true; if (!v.bounded) allBounded = false; if (!v.num) allNum = false; }
    for (const [k, s] of v.o) { if (!r.o.has(k)) r.o.set(k, new Set()); for (const a of s) r.o.get(k).add(a); }
    if (v.target && !r.target) r.target = v.target;
    if (v.entity && !r.entity) r.entity = v.entity;
  }
  r.bounded = any && allBounded;
  r.num = any && allNum;
  return r;
}
function withAlias(v, alias) {
  const r = tv(); r.bounded = v.bounded; r.target = v.target; r.entity = v.entity; r.num = v.num;
  for (const [k, s] of v.o) { const n = new Set(s); n.add(alias); r.o.set(k, n); }
  return r;
}

const TARGET_FNS = /^(GetPlayer|GetPlayerFromId|GetPlayerByCitizenId|GetPlayerFromIdentifier|GetPlayerPed|GetPlayerByPhone|getPlayer)$/;
const ENTITY_FNS = /^(NetworkGetEntityFromNetworkId|NetToVeh|NetToPed|NetToObj|NetworkGetEntityFromNetworkId)$/;
const DIST_RX = /dist|close|near|range|Distance/i;
const STATIC_GLOBALS = /^(Config|math|string|table|sharedItems|QBShared|Lang|vector3|vector2|vector4|tonumber|tostring|type|pairs|ipairs|next|select|json|os|_|Shared|SharedItems)$/;
const PLAYER_NAME = /^(x?player|ply|plr|src|source|xplayer|playerdata|pdata|char|character|user)$/i;

// ---------- analyzer ----------
class Ctx {
  constructor(parent) {
    this.vars = parent ? new Map(parent.vars) : new Map();
    this.checks = parent ? parent.checks : new Map(); // alias -> Set(kind)
    this.flags = parent ? parent.flags : { guard: false, dist: false, auth: false, paid: false };
    this.static = parent ? new Set(parent.static) : new Set();
    this.ped = parent ? new Set(parent.ped) : new Set();
    this.lookups = parent ? new Map(parent.lookups) : new Map(); // local -> aliases it was looked up with
    this.gated = parent ? parent.gated : false; // a permission check (AUTH_RX) guards the code from here on
  }
}

function analyzeSource(text, file, opts = {}) {
  if (/^\s*FXAP/.test(text) || /^FXAP/.test(text.slice(0, 8))) return { findings: [], handlers: [], error: null, encrypted: true };
  const code = toLatin1(preprocess(text));
  const lines = text.split(/\r?\n/);
  const findings = [];
  let curCtx = null;
  let ast;
  try {
    ast = luaparse.parse(code, { luaVersion: '5.3', locations: true, ranges: true, encodingMode: 'pseudo-latin1', comments: false });
  } catch (e) {
    return { findings, handlers: [], error: String(e.message || e) };
  }

  const col = (line, byteCol) => charCol(lines, line, byteCol);
  const ignored = line => isIgnoredLine(lines, line);

  // pass 1: collect functions by name (file scope) and net-registered event names
  const funcs = new Map();
  const netNames = new Set(opts.netNames || []);
  walk(ast, n => {
    if (n.type === 'FunctionDeclaration' && n.identifier) {
      const nm = calleeName(n.identifier); funcs.set(nm, n); funcs.set(lastName(nm), n);
    }
    if (n.type === 'LocalStatement' || n.type === 'AssignmentStatement') {
      n.variables.forEach((v, i) => { if (isFn(n.init[i])) { const nm = calleeName(v); funcs.set(nm, n.init[i]); funcs.set(lastName(nm), n.init[i]); } });
    }
    if (n.type === 'CallExpression' || n.type === 'StringCallExpression') {
      const nm = calleeName(n.base);
      const args = n.arguments || (n.argument ? [n.argument] : []);
      if (/^(RegisterNetEvent|RegisterServerEvent)$/.test(nm)) { const s = strVal(args[0]); if (s) netNames.add(s); }
    }
  });

  // pass 2: handlers
  const handlers = [];
  walk(ast, n => {
    if (n.type !== 'CallExpression') return;
    const nm = calleeName(n.base), ln = lastName(nm), args = n.arguments;
    let kind = null, fn = null, ev = strVal(args[0]);
    const resolve = a => isFn(a) ? a : (a && funcs.get(calleeName(a))) || null;
    if (/^(RegisterNetEvent|RegisterServerEvent)$/.test(nm) && args[1]) { kind = 'event'; fn = resolve(args[1]); }
    else if (nm === 'AddEventHandler' && args[1] && ev && netNames.has(ev)) { kind = 'event'; fn = resolve(args[1]); }
    else if (/CreateCallback$|RegisterServerCallback$|callback\.register$|RegisterCallback$/.test(nm) && args[1]) { kind = /callback\.register$/.test(nm) ? 'oxcb' : 'cb'; fn = resolve(args[1]); }
    if (!kind || !fn) return;
    if (opts.side === 'client') return;
    const h = { event: ev || '(dynamic name)', kind, line: n.loc.start.line, fnLine: fn.loc.start.line, findings: [] };
    handlers.push(h);
    const ctx = new Ctx();
    let params = fn.parameters.slice();
    if (kind === 'cb') params = params.slice(2); else if (kind === 'oxcb') params = params.slice(1);
    for (const p of params) {
      const pname = p.type === 'VarargLiteral' ? '...' : p.name;
      const v = tv(); v.o.set(pname, new Set([pname])); ctx.vars.set(pname, v);
    }
    const st = { h, funcs, depth: 0, seen: new Set() };
    block(fn.body, ctx, st);
  });

  // ---- statement walker ----
  function block(body, ctx, st) { for (const s of body) stmt(s, ctx, st); }

  function stmt(s, ctx, st) {
    switch (s.type) {
      case 'LocalStatement':
      case 'AssignmentStatement': {
        const vals = s.init.map(e => expr(e, ctx, st));
        // multi-return: extra vars take last value's taint
        s.variables.forEach((v, i) => {
          let val = vals[i] || (vals.length ? vals[vals.length - 1] : CLEAN);
          const key = chainKey(v);
          if (!key) { if (v.type !== 'Identifier') expr(v, ctx, st); return; }
          if (isT(val) || val.target || val.entity) ctx.vars.set(key, withAlias(val, key));
          else ctx.vars.delete(key);
          const ie0 = s.init[i];
          if (ie0 && ie0.type === 'TableConstructorExpression') for (const f of ie0.fields) {
            const fk = f.type === 'TableKeyString' ? f.key.name : f.type === 'TableKey' ? strVal(f.key) : null;
            if (!fk) continue; const fv = expr(f.value, ctx, st);
            if (isT(fv)) ctx.vars.set(key + '.' + fk, withAlias(fv, key + '.' + fk)); else ctx.vars.set(key + '.' + fk, tv());
          }
          if (v.type === 'Identifier') {
            if (s.init[i] && isStatic(s.init[i], ctx)) ctx.static.add(key); else ctx.static.delete(key);
            if (s.init[i] && isPed(s.init[i], ctx)) ctx.ped.add(key); else ctx.ped.delete(key);
            const ie = s.init[i]; let la = [];
            if (ie && ie.type === 'IndexExpression' && !isT(expr(ie.base, ctx, st))) la = aliasesOf(ie.index, ctx);
            else if (ie && ie.type === 'CallExpression' && !/^(tonumber|tostring|floor|ceil|abs|lower|upper)$/.test(lastName(calleeName(ie.base)))) la = ie.arguments.flatMap(a => aliasesOf(a, ctx));
            if (la.length) ctx.lookups.set(key, la); else ctx.lookups.delete(key);
          }
        });
        break;
      }
      case 'CallStatement': expr(s.expression, ctx, st); break;
      case 'IfStatement': {
        const gate = s.clauses[0].condition ? authGate(s.clauses[0].condition) : null;
        for (const c of s.clauses) {
          if (c.condition) cond(c.condition, ctx, st);
          const sub = new Ctx(ctx);
          if (gate === 'allowed' && c === s.clauses[0]) sub.gated = true;
          block(c.body, sub, st);
          for (const [k, v] of sub.vars) if (!ctx.vars.has(k)) ctx.vars.set(k, v);
        }
        // if not IsPlayerAceAllowed(src, ...) then return end
        if (gate === 'denied' && s.clauses.length === 1 && exits(s.clauses[0].body)) ctx.gated = true;
        break;
      }
      case 'WhileStatement': cond(s.condition, ctx, st); block(s.body, new Ctx(ctx), st); break;
      case 'RepeatStatement': block(s.body, new Ctx(ctx), st); cond(s.condition, ctx, st); break;
      case 'DoStatement': block(s.body, new Ctx(ctx), st); break;
      case 'ForNumericStatement': {
        const sub = new Ctx(ctx);
        const v = merge(expr(s.start, ctx, st), expr(s.end, ctx, st), s.step ? expr(s.step, ctx, st) : CLEAN);
        if (isT(v)) sub.vars.set(s.variable.name, withAlias(v, s.variable.name));
        block(s.body, sub, st); break;
      }
      case 'ForGenericStatement': {
        const sub = new Ctx(ctx);
        const v = merge(...s.iterators.map(e => expr(e, ctx, st)));
        if (isT(v)) for (const vr of s.variables) sub.vars.set(vr.name, withAlias(v, vr.name));
        block(s.body, sub, st); break;
      }
      case 'ReturnStatement': s.arguments.forEach(a => expr(a, ctx, st)); break;
      case 'FunctionDeclaration': break; // nested named function: analyzed when called
      default: break;
    }
  }

  // 'denied' when the condition is true for players without the permission (not IsPlayerAceAllowed(...), == false),
  // 'allowed' when it is true for players with it, null when it checks no permission
  function authGate(c) {
    let found = null;
    const visit = (n, neg) => {
      if (!n || found) return;
      if (n.type === 'UnaryExpression' && n.operator === 'not') return visit(n.argument, !neg);
      if (n.type === 'LogicalExpression') { visit(n.left, neg); visit(n.right, neg); return; }
      if (n.type === 'BinaryExpression' && /^(==|~=)$/.test(n.operator)) {
        const b = [n.left, n.right].find(x => x.type === 'BooleanLiteral'), other = n.left === b ? n.right : n.left;
        if (b) return visit(other, neg !== ((n.operator === '==') !== b.value));
      }
      if (n.type === 'CallExpression' && AUTH_RX.test(lastName(calleeName(n.base)))) found = neg ? 'denied' : 'allowed';
    };
    visit(c, false);
    return found;
  }
  function exits(body) {
    const last = body[body.length - 1];
    if (!last) return false;
    if (last.type === 'ReturnStatement') return true;
    return last.type === 'CallStatement' && /^(error|CancelEvent|DropPlayer)$/.test(calleeName(last.expression.base));
  }

  // condition: record checks on tainted aliases + guard flags
  function cond(c, ctx, st) {
    expr(c, ctx, st);
    curCtx = ctx;
    if (!trivialCond(c) && !inputOnly(c, ctx)) ctx.flags.guard = true;
    walkExpr(c, n => {
      if (n.type === 'Identifier' && !n._member && ctx.lookups.has(n.name)) addChecks(ctx, ctx.lookups.get(n.name), 'bound');
      if (n.type === 'BinaryExpression' && /^(==|~=|<|<=|>|>=)$/.test(n.operator)) {
        const arith = x => x.type === 'BinaryExpression' && /^[-+*\/]$/.test(x.operator) && (isT(expr(x.left, ctx, st)) !== isT(expr(x.right, ctx, st)));
        if (arith(n.left)) { const t = isT(expr(n.left.left, ctx, st)) ? n.left.left : n.left.right; addChecks(ctx, aliasesOf(t, ctx), 'bound'); }
        if (arith(n.right)) { const t = isT(expr(n.right.left, ctx, st)) ? n.right.left : n.right.right; addChecks(ctx, aliasesOf(t, ctx), 'bound'); }
        const L = aliasesOf(n.left, ctx), R = aliasesOf(n.right, ctx);
        const classify = (other, op, sideLeft) => {
          if (other.type === 'NilLiteral') return 'presence';
          if (other.type === 'StringLiteral' || other.type === 'BooleanLiteral') return (op === '==' || op === '~=') ? 'bound' : 'presence';
          if (other.type === 'NumericLiteral') {
            if (op === '==' || op === '~=') return 'bound';
            // v < 0 / v <= 0 / v > 0 / v >= 1 -> only a lower limit
            const upper = sideLeft ? (op === '>' || op === '>=') : (op === '<' || op === '<=');
            if (upper && other.value > 1) return 'bound';
            return 'lower';
          }
          if (other.type === 'CallExpression' && /^type$/.test(calleeName(other.base))) return 'type';
          // compared with another expression (config value, item count, money...) -> real limit
          const ot = expr(other, ctx, st);
          return isT(ot) ? 'presence' : 'bound';
        };
        if (L.length) addChecks(ctx, L, classify(n.right, n.operator, true));
        if (R.length) addChecks(ctx, R, classify(n.left, n.operator, false));
        // type(x) == 'number'
        if (n.left.type === 'CallExpression' && calleeName(n.left.base) === 'type') addChecks(ctx, aliasesOf(n.left.arguments[0], ctx), 'type');
      }
      if (n.type === 'IndexExpression') { // Config.Items[item]  -> whitelist lookup
        const A = aliasesOf(n.index, ctx); if (A.length && !isT(expr(n.base, ctx, st))) addChecks(ctx, A, 'bound');
      }
      if (n.type === 'CallExpression') {
        const fnm = lastName(calleeName(n.base));
        if (/^(type|tonumber|tostring|math\.floor)$/.test(fnm)) return;
        for (const a of n.arguments) { const A = aliasesOf(a, ctx); if (A.length) addChecks(ctx, A, 'bound'); }
      }
    });
  }
  function isStatic(e, ctx) {
    let ok = true;
    walkExpr(e, n => {
      if (!ok) return;
      if (n.type === 'Identifier' && !n._member && !ctx.static.has(n.name) && !STATIC_GLOBALS.test(n.name)) ok = false;
      if (n.type === 'CallExpression') { const r = rootName(n.base); if (!r || !STATIC_GLOBALS.test(r)) ok = false; }
      if (n.type === 'VarargLiteral') ok = false;
    });
    // identifiers used only as member names are fine; only roots matter
    return ok;
  }
  function isPed(e, ctx) {
    let ok = false;
    walkExpr(e, n => {
      if (n.type === 'CallExpression' && /^(GetEntityCoords|GetPlayerPed|GetPedBoneCoords|GetWorldPositionOfEntityBone)$/.test(lastName(calleeName(n.base)))) ok = true;
      if (n.type === 'Identifier' && !n._member && ctx.ped.has(n.name)) ok = true;
    });
    return ok;
  }
  // A condition that only validates what the client sent (type checks, ranges, whitelist lookups)
  // or only checks the player exists is not a real guard: it does not stop the event being fired in a loop.
  function inputOnly(c, ctx) {
    const atoms = [];
    const split = x => {
      if (x.type === 'LogicalExpression') { split(x.left); split(x.right); return; }
      if (x.type === 'UnaryExpression' && x.operator === 'not') { split(x.argument); return; }
      atoms.push(x);
    };
    split(c);
    return atoms.every(a => {
      if (trivialCond(a)) return true;
      const taintedIdx = new Set();
      walkExpr(a, n => { if (n.type === 'IndexExpression') { const k = chainKey(n.index); if (k && isT(lookup(k, ctx))) taintedIdx.add(n.base); } });
      let server = false;
      walkExpr(a, n => {
        if (n.type === 'Identifier' && !n._member) {
          if (isT(lookup(n.name, ctx))) return;
          if (ctx.static.has(n.name) || STATIC_GLOBALS.test(n.name) || PLAYER_NAME.test(n.name)) return;
          if ([...taintedIdx].some(b => b === n || (b.type !== 'Identifier' && rootName(b) === n.name))) return;
          server = true;
        }
        if (n.type === 'CallExpression') {
          const r = rootName(n.base);
          if (r && STATIC_GLOBALS.test(r)) return;
          server = true;
        }
      });
      return !server;
    });
  }
  function trivialCond(c) {
    if (isStatic(c, curCtx)) return true;
    let x = c;
    if (x.type === 'UnaryExpression' && x.operator === 'not') x = x.argument;
    if (x.type === 'BinaryExpression' && (x.operator === '==' || x.operator === '~=') && x.right.type === 'NilLiteral') x = x.left;
    if (x.type === 'Identifier') return PLAYER_NAME.test(x.name);
    return false;
  }
  function aliasesOf(e, ctx) {
    if (!e) return [];
    const k = chainKey(e);
    if (k) { const v = lookup(k, ctx); if (v && isT(v)) return [...new Set([...v.o.values()].flatMap(s => [...s]).concat([k]))]; }
    if (e.type === 'CallExpression' && /^(tonumber|tostring|math\.floor|math\.ceil|math\.abs|string\.lower|string\.upper)$/.test(calleeName(e.base))) return aliasesOf(e.arguments[0], ctx);
    if (e.type === 'LogicalExpression') return aliasesOf(e.left, ctx);
    if (e.type === 'CallExpression' && e.base.type === 'MemberExpression' && e.base.indexer === ':' && /^(lower|upper|gsub|sub|trim)$/.test(e.base.identifier.name)) return aliasesOf(e.base.base, ctx);
    return [];
  }
  function addChecks(ctx, aliases, kind) {
    for (const a of aliases) { if (!ctx.checks.has(a)) ctx.checks.set(a, new Set()); ctx.checks.get(a).add(kind); }
  }
  function lookup(key, ctx) {
    if (ctx.vars.has(key)) return ctx.vars.get(key);
    // data.amount -> tainted if data tainted
    const parts = key.split('.');
    for (let i = parts.length - 1; i > 0; i--) {
      const base = parts.slice(0, i).join('.');
      if (ctx.vars.has(base)) {
        const v = ctx.vars.get(base); if (!isT(v)) return null;
        // a field of a client table is its own client value: data.amount and data.item are checked separately
        const suffix = key.slice(base.length), r = tv(); r.bounded = v.bounded;
        for (const origin of v.o.keys()) r.o.set(origin + suffix, new Set([key, origin + suffix]));
        return r;
      }
    }
    return null;
  }

  // origin is unbounded if none of its aliases carries a real limit
  function unbounded(v, ctx) {
    if (v.bounded) return [];
    const out = [];
    for (const [origin, aliases] of v.o) {
      let ok = false;
      for (const a of aliases) { const c = ctx.checks.get(a); if (c && c.has('bound')) { ok = true; break; } }
      if (!ok) out.push({ origin, lower: [...aliases].some(a => (ctx.checks.get(a) || new Set()).has('lower')) });
    }
    return out;
  }

  // ---- expression evaluator: returns taint value ----
  function expr(e, ctx, st) {
    if (!e) return CLEAN;
    switch (e.type) {
      case 'Identifier': case 'MemberExpression': case 'IndexExpression': {
        const k = chainKey(e);
        markFlags(e, ctx, k);
        if (k) { const v = lookup(k, ctx); if (v) return v; }
        if ((e.type === 'MemberExpression' || e.type === 'IndexExpression') && e.base.type === 'IndexExpression') {
          // T[x].y errors when x is not a key of T, so x is effectively whitelisted
          const ib = e.base; if (!isT(expr(ib.base, ctx, st))) addChecks(ctx, aliasesOf(ib.index, ctx), 'bound');
        }
        if (e.type === 'IndexExpression') {
          // T[x]: value comes from the server table T, not from the client
          const b = expr(e.base, ctx, st); expr(e.index, ctx, st);
          return isT(b) ? b : CLEAN;
        }
        if (e.type === 'MemberExpression') return expr(e.base, ctx, st);
        return CLEAN;
      }
      case 'VarargLiteral': return ctx.vars.get('...') || CLEAN;
      case 'BinaryExpression': {
        const l = expr(e.left, ctx, st), r = expr(e.right, ctx, st);
        if (/^(==|~=|<|<=|>|>=)$/.test(e.operator)) return CLEAN;
        const m = merge(l, r);
        if (e.operator === '..') m.concat = true;
        m.target = null; m.entity = null;
        return m;
      }
      case 'LogicalExpression': return merge(expr(e.left, ctx, st), expr(e.right, ctx, st));
      case 'UnaryExpression': {
        const v = expr(e.argument, ctx, st);
        if (e.operator === '#' && e.argument.type === 'BinaryExpression' && e.argument.operator === '-') {
          const a = e.argument, ta = isT(expr(a.left, ctx, st)), tb = isT(expr(a.right, ctx, st));
          if ((ta || tb) && !isPed(a.left, ctx) && !isPed(a.right, ctx)) report('client-coords-check', e, ctx, st, `'${st.h.event}' checks distance with coords the client sends. A modified client just sends the right coords, so this check does nothing.`, 'Use the real position on the server: GetEntityCoords(GetPlayerPed(source)).');
          else ctx.flags.dist = true;
          return CLEAN;
        }
        if (e.operator === 'not' || e.operator === '#') return CLEAN;
        return v;
      }
      case 'TableConstructorExpression': return merge(...e.fields.map(f => expr(f.value, ctx, st)));
      case 'FunctionDeclaration': return CLEAN;
      case 'StringCallExpression': return CLEAN;
      case 'TableCallExpression': return CLEAN;
      case 'CallExpression': return call(e, ctx, st);
      default: return CLEAN;
    }
  }
  function markFlags(e, ctx, k) {
    if (k && k.includes('.') && AUTH_CHAIN.test(k) && !isT(lookup(k.split('.')[0], ctx) || CLEAN)) ctx.flags.auth = true;
  }

  function call(e, ctx, st) {
    const nm = calleeName(e.base), fn = lastName(nm);
    const args = e.arguments.map(a => expr(a, ctx, st));
    const baseRoot = rootName(e.base);
    const baseV = e.base.type === 'MemberExpression' ? expr(e.base.base, ctx, st) : CLEAN;
    if (AUTH_RX.test(fn)) ctx.flags.auth = true;
    if (DIST_RX.test(fn)) ctx.flags.dist = true;
    if (fn === 'ExploitBan' || fn === 'exploitBan') ctx.flags.guard = true;
    const paidNow = /^(RemoveMoney|removeMoney|removeAccountMoney|RemoveItem|removeInventoryItem)$/.test(fn);

    checkSink(e, nm, fn, args, baseRoot, baseV, ctx, st);
    if (paidNow) ctx.flags.paid = true;

    // result taint
    if (TARGET_FNS.test(fn)) {
      const a = args.find(isT); if (a) { const r = tv(); r.target = [...a.o.keys()][0]; return r; }
      return CLEAN;
    }
    if (ENTITY_FNS.test(fn)) { const a = args.find(isT); if (a) { const r = tv(); r.entity = [...a.o.keys()][0]; return r; } return CLEAN; }
    if (/^(min|clamp)$/.test(fn) && /math/.test(nm)) { const m = merge(...args); if (args.some(a => !isT(a))) m.bounded = true; return m; }
    if (nm === 'tonumber' || /^math\.(floor|ceil|tointeger)$/.test(nm)) { const m = merge(...args); if (isT(m)) m.num = true; return m; }
    if (/^(tonumber|tostring|floor|ceil|abs|lower|upper|format|sub|gsub|trim|round|Round|ceil)$/.test(fn)) return merge(...args);

    // local function in this file: follow tainted args into it
    const callee = st.funcs.get(nm) || st.funcs.get(fn);
    if (callee && st.depth < 4 && args.some(a => isT(a) || a.target)) {
      const sig = callee.range[0] + ':' + args.map(a => isT(a) ? 1 : 0).join('');
      if (!st.seen.has(sig)) {
        st.seen.add(sig);
        const sub = new Ctx(); sub.checks = ctx.checks; sub.flags = ctx.flags; sub.gated = ctx.gated;
        callee.parameters.forEach((p, i) => { if (p.name && args[i] && (isT(args[i]) || args[i].target)) sub.vars.set(p.name, withAlias(args[i], p.name)); });
        block(callee.body, sub, { ...st, depth: st.depth + 1 });
        st.seen.delete(sig);
      }
      return CLEAN;
    }
    if (e.base.type === 'MemberExpression' && isT(baseV)) return baseV;
    return CLEAN;
  }

  function report(rule, node, ctx, st, msg, fix) {
    const line = node.loc.start.line;
    if (ignored(line)) return;
    let sev = RULES[rule].sev;
    if (ctx.flags.auth && !/^(sql-unsafe|code-from-client)$/.test(rule)) return; // staff/job-gated: fine
    if (ctx.gated && rule === 'code-from-client') return; // only players with the permission get here
    const f = { rule, sev, title: RULES[rule].title, message: msg, fix, file, line, col: col(line, node.loc.start.column), endLine: node.loc.end.line, endCol: col(node.loc.end.line, node.loc.end.column), event: st.h.event, fnLine: st.h.fnLine };
    const dup = findings.find(x => x.rule === rule && x.line === f.line && x.file === file);
    if (dup) return;
    findings.push(f); st.h.findings.push(f);
  }

  function describe(list) { return list.map(u => `'${u.origin}'` + (u.lower ? ' (only checked to be above zero)' : '')).join(', '); }

  function checkSink(e, nm, fn, args, baseRoot, baseV, ctx, st) {
    // exports['inv']:AddItem(src, item, n) and plain AddItem(src, item, n) take the player first;
    // Player.Functions.AddItem(item, n) / xPlayer.addInventoryItem(item, n) do not
    const viaExports = /^exports/.test(nm) || e.base.type === 'Identifier';
    const off = viaExports ? 1 : 0;
    const A = i => args[i] || CLEAN;
    const onTarget = baseV.target || (baseRoot && ctx.vars.get(baseRoot) && ctx.vars.get(baseRoot).target);
    const ev = st.h.event;

    // money
    if (/^(AddMoney|SetMoney|addMoney|setMoney|addAccountMoney|setAccountMoney|AddBankMoney|GiveMoney)$/.test(fn)) {
      const idx = /^(addMoney|setMoney)$/.test(fn) ? 0 + off : 1 + off;
      const v = A(idx), u = isT(v) ? unbounded(v, ctx) : [];
      if (u.length) report('money-from-client', e, ctx, st, `'${ev}' pays out an amount built from ${describe(u)}, which the client sends. Any player can send any number.`, 'Work the amount out on the server (from Config or your own table), or reject values above a real limit.');
      else if (!ctx.flags.guard && !ctx.flags.paid && !/^exports\.(qb-banking|qb-management|qb-bossmenu|esx_society)/.test(nm)) report('unguarded-reward', e, ctx, st, `'${ev}' gives money for free: nothing on the server (a cost, a cooldown, the player's position or task) is checked first. Anyone can fire this event in a loop.`, 'Check the player is at the job spot, has finished the task, or add a cooldown.');
    }
    // items
    if (/^(AddItem|addInventoryItem|GiveItem|addItem|AddItemToInventory)$/.test(fn)) {
      let iIdx = 0 + off, aIdx = 1 + off;
      const item = A(iIdx), amt = A(aIdx);
      const ui = isT(item) ? unbounded(item, ctx) : [], ua = isT(amt) ? unbounded(amt, ctx) : [];
      if (ui.length) report('item-from-client', e, ctx, st, `'${ev}' gives an item whose name comes from ${describe(ui)}. Any player can ask for any item in the game.`, 'Only accept item names that exist in a server list (e.g. if not Config.Items[item] then return end).');
      else if (ua.length) report('item-from-client', e, ctx, st, `'${ev}' gives items with an amount from ${describe(ua)}. Any player can send any amount.`, 'Cap the amount on the server, or take it from your own data.');
      else if (!ctx.flags.guard && !ctx.flags.paid) report('unguarded-reward', e, ctx, st, `'${ev}' gives an item for free: nothing on the server (a cost, a cooldown, the player's position or task) is checked first. Anyone can fire this event in a loop.`, 'Check distance, task state or a cooldown before giving the item.');
    }
    // job / gang
    if (/^(SetJob|setJob|SetGang|setGang)$/.test(fn)) {
      const v = merge(A(0 + off), A(1 + off)), u = isT(v) ? unbounded(v, ctx) : [];
      if (u.length) report('job-from-client', e, ctx, st, `'${ev}' sets a job or gang from ${describe(u)}. Any player can make themselves police, boss or any grade.`, 'Pick the job on the server, or check the value against an allowed list and the player\'s rights.');
    }
    // metadata
    if (/^(SetMetaData|setMeta|SetPlayerData|SetMeta)$/.test(fn)) {
      const k = A(0), v = A(1), uk = isT(k) ? unbounded(k, ctx) : [], uv = isT(v) ? unbounded(v, ctx) : [];
      if (uk.length) report('metadata-from-client', e, ctx, st, `'${ev}' writes player data under a key from ${describe(uk)}. Any player can overwrite any field (jail time, licences, dead state...).`, 'Only allow known keys with an explicit list.');
      else if (uv.length) report('metadata-from-client', e, ctx, st, `'${ev}' stores a value from ${describe(uv)} in player data without a limit.`, 'Clamp or validate the value before saving it.');
    }
    // code / command
    if (/^(ExecuteCommand|load|loadstring|dofile|execute|popen)$/.test(fn) && (fn !== 'execute' || nm === 'os.execute') && (fn !== 'popen' || nm === 'io.popen')) {
      if (textT(A(0))) report('code-from-client', e, ctx, st, `'${ev}' runs text from ${describe([...A(0).o.keys()].map(o => ({ origin: o })))} as ${fn === 'ExecuteCommand' ? 'a server console command (admin rights, bans, restarts...)' : 'code'}.`, 'Never build commands or code from client data. Use a fixed command and validated numbers only.');
    }
    // trigger any event
    if (/^(TriggerEvent)$/.test(fn) && isT(A(0))) {
      const u = unbounded(A(0), ctx);
      if (u.length) report('trigger-any-event', e, ctx, st, `'${ev}' fires a server event whose name comes from ${describe(u)}. Any player can reach server-only events through it.`, 'Map allowed names in a table and look them up instead of using the client string.');
    }
    // SQL
    if (/^(MySQL|oxmysql|exports\.oxmysql|exports\.ghmattimysql)/.test(nm) || /^(execute|query|insert|update|scalar|single|fetchAll|fetchScalar|prepare|rawExecute)$/.test(fn) && /MySQL|mysql/.test(nm)) {
      const q = e.arguments[0];
      if (q && sqlConcat(q, ctx, st)) report('sql-unsafe', e, ctx, st, `'${ev}' builds an SQL query by joining in client text. Any player can read or wipe your database through it.`, "Use placeholders: MySQL.query('... WHERE id = ?', { value }).");
    }
    // other players / entities
    if (onTarget && /^(RemoveMoney|removeMoney|removeAccountMoney|RemoveItem|removeInventoryItem|SetJob|setJob|SetGang|ClearInventory|Logout|kick|Kick)$/.test(fn)) {
      if (!ctx.flags.dist) report('client-picks-player', e, ctx, st, `'${ev}' calls ${fn} on a player chosen by the client ('${onTarget}'), with no distance or permission check.`, 'Check the target is close to the caller (#(coordsA - coordsB) < 3.0) and that the caller is allowed to do this.');
    }
    if (/^(DropPlayer|SetEntityCoords|SetEntityHealth|SetPlayerRoutingBucket|TaskWarpPedIntoVehicle|FreezeEntityPosition)$/.test(fn)) {
      const a0 = A(0);
      if ((isT(a0) || a0.target) && !ctx.flags.dist && !(isT(a0) && !unbounded(a0, ctx).length)) report('client-picks-player', e, ctx, st, `'${ev}' calls ${fn} on a player or entity id sent by the client.`, 'Use source, or check the target is near the caller and the caller has the rights.');
    }
    if (/^(DeleteEntity|DeleteVehicle)$/.test(fn)) {
      const a0 = A(0);
      if ((a0.entity || isT(a0)) && !ctx.flags.dist && !ctx.flags.guard) report('client-picks-entity', e, ctx, st, `'${ev}' deletes an entity whose network id comes from the client. Any player can delete any car or object on the server.`, 'Check the entity belongs to the caller (owner, plate, state bag) or is near them.');
    }
  }

  function sqlConcat(q, ctx, st) {
    let bad = false;
    walkExpr(q, n => {
      if (n.type === 'BinaryExpression' && n.operator === '..') { if (textT(expr(n.left, ctx, st)) || textT(expr(n.right, ctx, st))) bad = true; }
      if (n.type === 'CallExpression' && /format$/.test(calleeName(n.base))) { if (n.arguments.slice(1).some(a => textT(expr(a, ctx, st)))) bad = true; }
    });
    return bad;
  }

  // suspicious code checks (remote code, obfuscated code, shell calls, unchecked permission grants)
  if (opts.suspicious !== false) findings.push(...suspiciousLua(ast, lines, file, { netNames }));

  const kept = onePerLine(findings);
  for (const h of handlers) h.findings = h.findings.filter(f => kept.includes(f));
  return { findings: kept, handlers, error: null };
}

// Most specific first. When two rules fire on the same line only the first is kept, and its message
// names the other, so the editor and the report show one problem per line.
const SPECIFIC = ['remote-code-load', 'obfuscated-load', 'unchecked-admin-grant', 'code-from-client', 'sql-unsafe', 'money-from-client', 'item-from-client', 'job-from-client', 'trigger-any-event', 'shell-or-file-access', 'client-picks-entity', 'client-picks-player', 'client-coords-check', 'metadata-from-client', 'unguarded-reward'];
const rank = r => { const i = SPECIFIC.indexOf(r); return i < 0 ? SPECIFIC.length : i; };
function onePerLine(findings) {
  const best = new Map();
  for (const f of findings) {
    const k = f.file + '\u0000' + f.line, cur = best.get(k);
    if (!cur) { best.set(k, f); continue; }
    const [keep, drop] = rank(f.rule) < rank(cur.rule) ? [f, cur] : [cur, f];
    keep.message += ` Also on this line: ${drop.title.charAt(0).toLowerCase() + drop.title.slice(1)}.`;
    best.set(k, keep);
  }
  const kept = new Set(best.values());
  return findings.filter(f => kept.has(f));
}

module.exports = { analyzeSource, parseManifest, RULES, preprocess, onePerLine };
