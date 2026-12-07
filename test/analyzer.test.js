'use strict';
// Run with: npm test
// Every file in fixtures/vulnerable must raise its expected rule on the expected line.
// Every file in fixtures/safe must raise nothing.

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { analyzeSource, parseManifest, RULES } = require('../src/analyzer');

const FIX = path.join(__dirname, 'fixtures');
const read = (dir, f) => fs.readFileSync(path.join(FIX, dir, f), 'utf8');
const run = (dir, f) => analyzeSource(read(dir, f), f);

// file -> [rule, line]
const VULNERABLE = {
  'money.lua': ['money-from-client', 4],
  'item.lua': ['item-from-client', 4],
  'job.lua': ['job-from-client', 4],
  'command.lua': ['code-from-client', 2],
  'sql.lua': ['sql-unsafe', 2],
  'trigger.lua': ['trigger-any-event', 2],
  'metadata.lua': ['metadata-from-client', 4],
  'entity.lua': ['client-picks-entity', 2],
  'player.lua': ['client-picks-player', 4],
  'coords.lua': ['client-coords-check', 4],
  'reward.lua': ['unguarded-reward', 4],
  'callback.lua': ['money-from-client', 4],
  'esx.lua': ['money-from-client', 4],
  'ox.lua': ['item-from-client', 2],
  'helper.lua': ['money-from-client', 4],
  'whitelist_free.lua': ['unguarded-reward', 7],
  'reward_player_check.lua': ['unguarded-reward', 5],
};

test('every fixture file has an expectation', () => {
  const files = fs.readdirSync(path.join(FIX, 'vulnerable')).sort();
  assert.deepEqual(files, Object.keys(VULNERABLE).sort());
});

for (const [file, [rule, line]] of Object.entries(VULNERABLE)) {
  test(`vulnerable/${file} -> ${rule}`, () => {
    const r = run('vulnerable', file);
    assert.equal(r.error, null, `parse error: ${r.error}`);
    const hit = r.findings.find(f => f.rule === rule);
    assert.ok(hit, `expected ${rule}, got: ${r.findings.map(f => f.rule).join(', ') || 'nothing'}`);
    assert.equal(hit.line, line);
    assert.equal(hit.sev, RULES[rule].sev);
  });
}

for (const file of fs.readdirSync(path.join(FIX, 'safe'))) {
  test(`safe/${file} -> no findings`, () => {
    const r = run('safe', file);
    assert.equal(r.error, null, `parse error: ${r.error}`);
    assert.deepEqual(r.findings.map(f => `${f.rule}@${f.line}`), []);
  });
}

test('escrow-encrypted files are skipped', () => {
  const r = analyzeSource('FXAP\x00\x01binary', 'escrow.lua');
  assert.equal(r.encrypted, true);
  assert.equal(r.findings.length, 0);
});

test('fxmanifest: server, shared and client files are told apart', () => {
  const m = parseManifest([
    "fx_version 'cerulean'",
    "game 'gta5'",
    "server_scripts { 'server/main.lua', '@oxmysql/lib/MySQL.lua' }",
    "client_script 'client.lua'",
    "shared_script 'config.lua'",
  ].join('\n'));
  assert.deepEqual(m.server, ['server/main.lua']);
  assert.deepEqual(m.shared, ['config.lua']);
  assert.deepEqual(m.client, ['client.lua']);
});

test('every rule has a title and a valid severity', () => {
  for (const [id, r] of Object.entries(RULES)) {
    assert.ok(r.title, `${id} has no title`);
    assert.ok(['error', 'warning'].includes(r.sev), `${id} has bad severity ${r.sev}`);
  }
});
