import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { aggregateDatabase } from '../src/aggregate.ts';
import { ingestAll } from '../src/ingest.ts';
import { isLoopbackHost, startServer } from '../src/serve.ts';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function prepareRawDir(): string {
  const rawDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fw-dashboard-raw-'));
  const runs: Array<[string, string[]]> = [
    ['extract-nginx.sh', ['--days', '36500', '--log-dir', path.join(ROOT, 'tests/fixtures/nginx')]],
    ['extract-ufw.sh', ['--days', '36500', '--log-dir', path.join(ROOT, 'tests/fixtures/ufw')]],
    ['extract-fail2ban.sh', ['--days', '36500', '--log-dir', path.join(ROOT, 'tests/fixtures/fail2ban')]],
  ];
  for (const [script, args] of runs) {
    const file = script.replace('extract-', '').replace('.sh', '');
    const out = execFileSync('bash', [path.join(ROOT, 'tools', script), ...args], { encoding: 'utf8' });
    fs.writeFileSync(path.join(rawDir, `${file}.ndjson`), out);
  }
  fs.copyFileSync(path.join(ROOT, 'tests/fixtures/status.json'), path.join(rawDir, 'status.json'));
  return rawDir;
}

test('pipeline completo: extraccion -> ingest SQLite -> agregacion del dashboard', async () => {
  const rawDir = prepareRawDir();
  const dbPath = path.join(rawDir, 'activity.db');
  const summary = await ingestAll(rawDir, dbPath);
  assert.equal(summary.nginxAccess, 5);
  assert.equal(summary.nginxErrors, 2);
  assert.equal(summary.ufwEvents, 5);
  assert.equal(summary.fail2banEvents, 8);
  assert.equal(summary.statusLoaded, true);
  assert.equal(summary.skipped, 0);

  const db = new DatabaseSync(dbPath);
  const data = aggregateDatabase(db);
  db.close();

  assert.equal(data.kpis.nginxRequests, 5);
  assert.equal(data.kpis.nginxAttackRequests, 3);
  assert.equal(data.kpis.nginxErrors, 2);
  assert.equal(data.kpis.nginx444, 1);
  assert.equal(data.kpis.nginx5xx, 0);
  assert.equal(data.kpis.ufwBlocks, 5);
  assert.equal(data.kpis.ufwUniqueIps, 3);
  assert.equal(data.kpis.fail2banBans, 2);
  assert.equal(data.kpis.fail2banUnbans, 1);
  assert.equal(data.kpis.fail2banRestoreBans, 1);
  assert.equal(data.kpis.fail2banActiveBans, 2);
  assert.equal(data.kpis.fail2banJails, 3);

  assert.deepEqual(data.daily.days, ['2026-12-22', '2026-12-23']);
  assert.equal(data.daily.nginx.requests.reduce((a, b) => a + b, 0), 5);
  assert.equal(data.daily.nginx.attacks.reduce((a, b) => a + b, 0), 3);
  assert.equal(data.daily.ufw.blocks.reduce((a, b) => a + b, 0), 5);
  assert.equal(data.daily.fail2ban.bans.reduce((a, b) => a + b, 0), 2);
  assert.equal(data.heatmaps.nginxRequests.length, 2);
  assert.equal(data.heatmaps.nginxRequests[0].length, 24);
  assert.equal(
    data.heatmaps.nginxRequests.flat().reduce((a, b) => a + b, 0),
    5
  );

  const ports = data.ufw.topPorts.map((p: any) => p.port);
  assert.ok(ports.includes(22));
  assert.ok(ports.includes(3389));
  assert.ok(ports.includes(53));
  assert.ok(ports.includes(23));
  assert.ok(data.ufw.topIps.some((i: any) => i.ip === '2001:db8::10'));

  const sshd = data.fail2ban.jails.find((j: any) => j.jail === 'sshd');
  assert.equal(sshd.currentlyBanned, 1);
  assert.deepEqual(sshd.bannedIps, ['203.0.113.10']);
  assert.equal(sshd.bans, 1);
  assert.equal(sshd.unbans, 1);
  assert.equal(sshd.found, 1);

  const exploit = data.fail2ban.jails.find((j: any) => j.jail === 'nginx-exploit-scan');
  assert.equal(exploit.currentlyBanned, 0);
  assert.equal(exploit.ignores, 1);
  assert.equal(exploit.alreadyBanned, 1);

  const ip10 = data.correlation.ipDirectory.find((i: any) => i.ip === '203.0.113.10');
  assert.ok(ip10);
  assert.equal(ip10.nginxRequests, 1);
  assert.equal(ip10.nginxAttacks, 1);
  assert.equal(ip10.nginxErrors, 1);
  assert.equal(ip10.ufwBlocks, 2);
  assert.equal(ip10.fail2banBans, 1);
  assert.equal(ip10.fail2banUnbans, 1);
  assert.equal(ip10.fail2banEvents, 3);
  assert.ok(ip10.tags.includes('dotfile'));
  assert.ok(ip10.tags.includes('scanner-ua'));
  assert.ok(ip10.tags.includes('jail:sshd'));

  const ip12 = data.correlation.ipDirectory.find((i: any) => i.ip === '203.0.113.12');
  assert.ok(ip12);
  assert.equal(ip12.nginxAttacks, 1);
  assert.equal(ip12.fail2banBans, 1);
  assert.ok(ip12.tags.includes('jail:nginx-rce-attempt'));

  const cloudflareIp = data.correlation.ipDirectory.find((i: any) => i.ip === '162.158.172.236');
  assert.ok(cloudflareIp);
  assert.equal(cloudflareIp.isCloudflareEdge, true);
  assert.ok(cloudflareIp.tags.includes('cloudflare-edge'));

  assert.equal(data.meta.sources.nginx.access, 5);
  assert.equal(data.meta.sources.nginx.errors, 2);
  assert.equal(data.meta.status.available, true);
  assert.equal(data.meta.status.ufwStatus, 'active');
  assert.equal(data.meta.days, 2);
  assert.match(data.meta.note, /Cloudflare/);

  // El JSON exportado debe ser serializable y estable.
  const json = JSON.stringify(data);
  const parsed = JSON.parse(json);
  assert.equal(parsed.kpis.nginxRequests, 5);

  // Reingesta idempotente: no duplica filas.
  const summary2 = await ingestAll(rawDir, dbPath);
  assert.equal(summary2.nginxAccess, 5);
  const db2 = new DatabaseSync(dbPath);
  const count = db2.prepare('SELECT COUNT(*) AS c FROM nginx_access').get() as any;
  assert.equal(Number(count.c), 5);
  db2.close();
});

test('serve solo acepta hosts loopback', () => {
  assert.equal(isLoopbackHost('127.0.0.1'), true);
  assert.equal(isLoopbackHost('localhost'), true);
  assert.equal(isLoopbackHost('::1'), true);
  assert.equal(isLoopbackHost('0.0.0.0'), false);
  assert.throws(
    () => startServer({ dir: path.join(ROOT, 'dashboard'), host: '0.0.0.0', port: 8787 }),
    /loopback/
  );
});
