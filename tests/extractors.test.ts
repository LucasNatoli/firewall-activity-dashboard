import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function runExtractor(script: string, args: string[]): any[] {
  const out = execFileSync('bash', [path.join(ROOT, 'tools', script), ...args], { encoding: 'utf8' });
  return out
    .split('\n')
    .map((l) => l.trim())
    .filter(Boolean)
    .map((l) => JSON.parse(l));
}

test('extract-nginx.sh lee access actual + rotado gz y error log, con cutoff', () => {
  const rows = runExtractor('extract-nginx.sh', ['--days', '36500', '--log-dir', path.join(ROOT, 'tests/fixtures/nginx')]);
  const access = rows.filter((r) => r.kind === 'access');
  const errors = rows.filter((r) => r.kind === 'error');
  assert.equal(access.length, 5);
  assert.equal(errors.length, 2);
  assert.equal(rows.filter((r) => r.parse_error).length, 0);
  // Chequea zona horaria con colon y lectura de .gz
  assert.ok(access.some((r) => r.ts === '2026-12-23T00:12:37+01:00'));
  assert.ok(access.some((r) => r.remote_addr === '203.0.113.13' && r.logfile === 'access.log.1.gz'));
  assert.equal(errors[0].level, 'error');
  assert.match(errors[0].message, /connect\(\) failed/);
});

test('extract-nginx.sh --kind access excluye errores', () => {
  const rows = runExtractor('extract-nginx.sh', [
    '--days',
    '36500',
    '--kind',
    'access',
    '--log-dir',
    path.join(ROOT, 'tests/fixtures/nginx'),
  ]);
  assert.equal(rows.length, 5);
  assert.ok(rows.every((r) => r.kind === 'access'));
});

test('extract-nginx.sh descarta eventos fuera de la ventana', () => {
  const rows = runExtractor('extract-nginx.sh', ['--days', '0', '--log-dir', path.join(ROOT, 'tests/fixtures/nginx')]);
  // Los fixtures son de 2026-12-22/23; con 0 dias solo entra el dia de hoy (2026-12-23 en este entorno).
  const access = rows.filter((r) => r.kind === 'access');
  assert.ok(access.length <= 5);
  assert.ok(rows.every((r) => String(r.ts || '').startsWith('2026-12-23')));
});

test('extract-ufw.sh extrae campos IPv4, IPv6 y protocolos sin puerto', () => {
  const rows = runExtractor('extract-ufw.sh', ['--days', '36500', '--log-dir', path.join(ROOT, 'tests/fixtures/ufw')]);
  assert.equal(rows.length, 5);
  assert.ok(rows.every((r) => r.source === 'ufw' && r.action === 'BLOCK'));
  const v6 = rows.find((r) => r.src === '2001:db8::10');
  assert.ok(v6);
  assert.equal(v6.dpt, 23);
  const gre = rows.find((r) => r.proto === '47');
  assert.ok(gre);
  assert.equal(gre.dpt, 0);
  assert.equal(rows.find((r) => r.dpt === 53).proto, 'UDP');
});

test('extract-fail2ban.sh emite todas las lineas normalizadas', () => {
  const rows = runExtractor('extract-fail2ban.sh', [
    '--days',
    '36500',
    '--log-dir',
    path.join(ROOT, 'tests/fixtures/fail2ban'),
  ]);
  assert.equal(rows.length, 8);
  assert.ok(rows.every((r) => r.source === 'fail2ban'));
  assert.equal(rows[0].ts, '2026-12-23T09:59:59.000');
  assert.equal(rows[1].component, 'fail2ban.filter');
  assert.match(rows[1].message, /^\[sshd\] Found 203\.0\.113\.10/);
  assert.equal(rows[2].pid, 100);
});
