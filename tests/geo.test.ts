import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { aggregateDatabase } from '../src/aggregate.ts';
import { ingestAll } from '../src/ingest.ts';
import {
  geoEnrichDatabase,
  isPublicIp,
  loadGeoApiKey,
  parseDotEnv,
  requestGeoLocation,
  selectGeoAttackers,
} from '../src/geo.ts';

function tempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function accessRow(
  ip: string,
  request: string,
  status: number,
  ts = '2026-12-23T10:00:00+00:00',
  userAgent = 'sqlmap/1.7'
) {
  return {
    kind: 'access',
    ts,
    logfile: 'access.log',
    remote_addr: ip,
    request,
    status,
    bytes: 100,
    referer: '-',
    user_agent: userAgent,
  };
}

function writeRawFixture(): string {
  const rawDir = tempDir('fw-geo-raw-');
  const nginxRows = [
    accessRow('34.156.61.185', 'GET /.env HTTP/1.1', 444, '2026-12-23T10:00:00+00:00'),
    accessRow('45.148.10.122', 'GET /.git/config HTTP/1.1', 403, '2026-12-23T10:01:00+00:00'),
    accessRow('45.148.10.122', 'GET /wp-admin HTTP/1.1', 403, '2026-12-23T10:02:00+00:00'),
    accessRow(
      '8.8.8.8',
      'GET / HTTP/1.1',
      200,
      '2026-12-23T10:03:00+00:00',
      'Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0'
    ),
    accessRow('104.22.1.2', 'GET /.env HTTP/1.1', 444, '2026-12-23T10:04:00+00:00'),
    accessRow('10.0.0.5', 'GET /.env HTTP/1.1', 444, '2026-12-23T10:05:00+00:00'),
    accessRow('198.51.100.7', 'GET /.env HTTP/1.1', 444, '2026-12-23T10:06:00+00:00'),
  ];
  fs.writeFileSync(path.join(rawDir, 'nginx.ndjson'), nginxRows.map((r) => JSON.stringify(r)).join('\n') + '\n');
  const f2bRows = [
    {
      ts: '2026-12-23T10:10:00+00:00',
      ts_ms: Date.parse('2026-12-23T10:10:00+00:00'),
      logfile: 'fail2ban.log',
      component: 'fail2ban.actions',
      pid: 100,
      level: 'NOTICE',
      message: '[sshd] Ban 34.156.61.185',
    },
  ];
  fs.writeFileSync(path.join(rawDir, 'fail2ban.ndjson'), f2bRows.map((r) => JSON.stringify(r)).join('\n') + '\n');
  return rawDir;
}

test('parseDotEnv lee comillas, export y comentarios; loadGeoApiKey prioriza entorno', () => {
  const parsed = parseDotEnv(`
# comentario
IPGEOLOCATION_KEY="clave-de-prueba"
export OTRA=valor # inline
VACIA=
INVALIDA
`);
  assert.equal(parsed.IPGEOLOCATION_KEY, 'clave-de-prueba');
  assert.equal(parsed.OTRA, 'valor');
  assert.equal(parsed.VACIA, '');

  const dir = tempDir('fw-geo-env-');
  const envFile = path.join(dir, '.env');
  fs.writeFileSync(envFile, "IPGEOLOCATION_KEY='desde-archivo'\n");
  const previous = process.env.IPGEOLOCATION_KEY;
  delete process.env.IPGEOLOCATION_KEY;
  try {
    assert.equal(loadGeoApiKey(envFile), 'desde-archivo');
    process.env.IPGEOLOCATION_KEY = 'desde-entorno';
    assert.equal(loadGeoApiKey(envFile), 'desde-entorno');
  } finally {
    if (previous === undefined) delete process.env.IPGEOLOCATION_KEY;
    else process.env.IPGEOLOCATION_KEY = previous;
  }
});

test('isPublicIp distingue IPs publicas de privadas, reservadas y documentacion', () => {
  assert.equal(isPublicIp('34.156.61.185'), true);
  assert.equal(isPublicIp('2606:4700:4700::1111'), true);
  assert.equal(isPublicIp('10.0.0.5'), false);
  assert.equal(isPublicIp('172.16.5.4'), false);
  assert.equal(isPublicIp('192.168.1.10'), false);
  assert.equal(isPublicIp('127.0.0.1'), false);
  assert.equal(isPublicIp('100.64.0.1'), false);
  assert.equal(isPublicIp('169.254.1.1'), false);
  assert.equal(isPublicIp('203.0.113.10'), false);
  assert.equal(isPublicIp('198.51.100.7'), false);
  assert.equal(isPublicIp('2001:db8::1'), false);
  assert.equal(isPublicIp('fe80::1'), false);
  assert.equal(isPublicIp('fd00::1'), false);
  assert.equal(isPublicIp('::1'), false);
});

test('selectGeoAttackers filtra Cloudflare, bots y no publicas, y prioriza bans', () => {
  const dir = [
    { ip: '45.148.10.122', nginxAttacks: 5, fail2banBans: 0, fail2banEvents: 0, nginxRequests: 10, ufwBlocks: 0, isCloudflareEdge: false, tags: ['dotfile'] },
    { ip: '34.156.61.185', nginxAttacks: 1, fail2banBans: 1, fail2banEvents: 3, nginxRequests: 2, ufwBlocks: 0, isCloudflareEdge: false, tags: ['jail:sshd'] },
    { ip: '104.22.1.2', nginxAttacks: 4, fail2banBans: 1, fail2banEvents: 1, nginxRequests: 4, ufwBlocks: 0, isCloudflareEdge: true, tags: [] },
    { ip: '8.8.4.4', nginxAttacks: 2, fail2banBans: 0, fail2banEvents: 0, nginxRequests: 2, ufwBlocks: 0, isCloudflareEdge: false, tags: ['bot'] },
    { ip: '10.0.0.5', nginxAttacks: 2, fail2banBans: 0, fail2banEvents: 0, nginxRequests: 2, ufwBlocks: 0, isCloudflareEdge: false, tags: [] },
    { ip: '8.8.8.8', nginxAttacks: 0, fail2banBans: 0, fail2banEvents: 0, nginxRequests: 99, ufwBlocks: 10, isCloudflareEdge: false, tags: [] },
  ];
  const selected = selectGeoAttackers(dir);
  assert.deepEqual(
    selected.map((p) => p.ip),
    ['34.156.61.185', '45.148.10.122']
  );
});

test('requestGeoLocation consulta fields=location,asn y redacta la clave en errores', async () => {
  let requestedUrl = '';
  const okFetch = async (input: any) => {
    requestedUrl = String(input);
    return new Response(
      JSON.stringify({
        ip: '45.148.10.122',
        location: {
          city: 'Los Angeles',
          state_prov: 'California',
          country_code2: 'US',
          country_name: 'United States',
          continent_code: 'NA',
          latitude: '34.05223',
          longitude: '-118.24368',
        },
        asn: { as_number: 'AS396982', organization: 'Google LLC' },
        time_zone: { name: 'America/Los_Angeles' },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json', 'X-Credits-Charged': '1' } }
    );
  };
  const ok = await requestGeoLocation('45.148.10.122', 'clave-secreta', okFetch as any);
  assert.equal(ok.status, 200);
  assert.equal(ok.credits, 1);
  assert.equal(ok.location?.city, 'Los Angeles');
  assert.equal(ok.location?.region, 'California');
  assert.equal(ok.location?.countryCode, 'US');
  assert.equal(ok.location?.latitude, 34.05223);
  assert.equal(ok.location?.asnOrg, 'Google LLC');
  const url = new URL(requestedUrl);
  assert.equal(url.hostname, 'api.ipgeolocation.io');
  assert.equal(url.searchParams.get('ip'), '45.148.10.122');
  assert.equal(url.searchParams.get('fields'), 'location,asn');

  const errFetch = async () =>
    new Response(JSON.stringify({ message: 'clave-secreta invalida' }), {
      status: 401,
      headers: { 'Content-Type': 'application/json' },
    });
  const err = await requestGeoLocation('45.148.10.122', 'clave-secreta', errFetch as any);
  assert.equal(err.status, 401);
  assert.ok(err.message && err.message.includes('HTTP 401'));
  assert.equal(err.message?.includes('clave-secreta'), false);
});

test('geoEnrichDatabase cachea, respeta limite/presupuesto, conserva cache al reingestar y agrega ciudades', async () => {
  const rawDir = writeRawFixture();
  const dbPath = path.join(rawDir, 'activity.db');
  await ingestAll(rawDir, dbPath);

  let db = new DatabaseSync(dbPath);
  const calls: string[] = [];
  const fakeFetch = async (input: any) => {
    const url = new URL(String(input));
    const ip = url.searchParams.get('ip') || '';
    calls.push(ip);
    const isFirst = ip === '34.156.61.185';
    return new Response(
      JSON.stringify({
        ip,
        location: isFirst
          ? {
              city: 'Mountain View',
              state_prov: 'California',
              country_code2: 'US',
              country_name: 'United States',
              continent_code: 'NA',
              latitude: '37.38605',
              longitude: '-122.08385',
            }
          : {
              city: 'Sao Paulo',
              state_prov: 'Sao Paulo',
              country_code2: 'BR',
              country_name: 'Brazil',
              continent_code: 'SA',
              latitude: '-23.55052',
              longitude: '-46.63331',
            },
        asn: { as_number: isFirst ? 'AS15169' : 'AS28573', organization: isFirst ? 'Google LLC' : 'Claro' },
        time_zone: { name: isFirst ? 'America/Los_Angeles' : 'America/Sao_Paulo' },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json', 'X-Credits-Charged': '1' } }
    );
  };

  const fixedNow = () => new Date('2026-12-23T12:00:00Z');
  const first = await geoEnrichDatabase(db, {
    limit: 1,
    budget: 900,
    apiKey: 'clave-test',
    fetcher: fakeFetch as any,
    now: fixedNow,
  });
  assert.equal(first.totalAttackers, 2);
  assert.equal(first.alreadyCached, 0);
  assert.equal(first.pendingBefore, 2);
  assert.equal(first.requested, 1);
  assert.equal(first.cachedNow, 1);
  assert.equal(first.remainingPending, 1);
  assert.equal(first.budgetDay, '2026-12-23');
  assert.equal(first.budgetUsed, 1);
  assert.deepEqual(calls, ['34.156.61.185']);

  let agg = aggregateDatabase(db);
  assert.equal(agg.geo.coverage.totalAttackers, 2);
  assert.equal(agg.geo.coverage.geolocated, 1);
  assert.equal(agg.geo.coverage.pending, 1);
  assert.equal(agg.geo.cities.length, 1);
  assert.equal(agg.geo.cities[0].city, 'Mountain View');
  assert.equal(agg.geo.cities[0].ips, 1);
  assert.equal(agg.geo.cities[0].nginxAttacks, 1);
  assert.equal(agg.geo.cities[0].fail2banBans, 1);
  assert.equal(agg.geo.cities[0].topIps[0].ip, '34.156.61.185');
  assert.equal(agg.geo.usage.day, '2026-12-23');
  assert.equal(agg.geo.usage.used, 1);
  const enrichedIp = agg.correlation.ipDirectory.find((p: any) => p.ip === '34.156.61.185');
  assert.equal(enrichedIp.geo.city, 'Mountain View');
  assert.equal(enrichedIp.geo.asnOrg, 'Google LLC');
  db.close();

  // La reingesta reemplaza los logs pero conserva cache y uso geografico.
  await ingestAll(rawDir, dbPath);
  db = new DatabaseSync(dbPath);
  assert.equal(Number((db.prepare('SELECT COUNT(*) AS c FROM geo_cache').get() as any).c), 1);
  assert.equal(Number((db.prepare('SELECT used FROM geo_usage WHERE day = ?').get('2026-12-23') as any).used), 1);

  const second = await geoEnrichDatabase(db, {
    limit: 5,
    budget: 900,
    apiKey: 'clave-test',
    fetcher: fakeFetch as any,
    now: fixedNow,
  });
  assert.equal(second.alreadyCached, 1);
  assert.equal(second.requested, 1);
  assert.equal(second.cachedNow, 1);
  assert.equal(second.remainingPending, 0);
  assert.equal(second.budgetUsed, 2);
  assert.deepEqual(calls, ['34.156.61.185', '45.148.10.122']);

  agg = aggregateDatabase(db);
  assert.equal(agg.geo.coverage.geolocated, 2);
  assert.equal(agg.geo.coverage.pending, 0);
  assert.equal(agg.geo.cities.length, 2);
  assert.equal(agg.geo.cities.some((c: any) => c.city === 'Sao Paulo'), true);
  db.close();
});

test('geoEnrichDatabase respeta presupuesto diario y se detiene ante 429 sin perder cache', async () => {
  const rawDir = writeRawFixture();
  const dbPath = path.join(rawDir, 'activity.db');
  await ingestAll(rawDir, dbPath);
  const db = new DatabaseSync(dbPath);

  const budgetRun = await geoEnrichDatabase(db, {
    limit: 10,
    budget: 1,
    apiKey: 'clave-test',
    fetcher: (async (input: any) => {
      const ip = new URL(String(input)).searchParams.get('ip');
      return new Response(
        JSON.stringify({
          ip,
          location: {
            city: 'Ciudad Uno',
            state_prov: 'Provincia',
            country_code2: 'AR',
            country_name: 'Argentina',
            continent_code: 'SA',
            latitude: '-34.6',
            longitude: '-58.4',
          },
          asn: { as_number: 'AS1', organization: 'Org' },
          time_zone: { name: 'America/Argentina/Buenos_Aires' },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      );
    }) as any,
    now: () => new Date('2026-12-23T12:00:00Z'),
  });
  assert.equal(budgetRun.requested, 1);
  assert.equal(budgetRun.cachedNow, 1);
  assert.equal(budgetRun.budgetExhausted, true);
  assert.equal(budgetRun.remainingPending, 1);

  const db2Path = path.join(tempDir('fw-geo-429-'), 'activity.db');
  await ingestAll(rawDir, db2Path);
  const db2 = new DatabaseSync(db2Path);
  let attempts = 0;
  const stopRun = await geoEnrichDatabase(db2, {
    limit: 10,
    budget: 900,
    apiKey: 'clave-super-secreta',
    fetcher: (async () => {
      attempts++;
      if (attempts === 1) {
        return new Response(
          JSON.stringify({
            ip: '34.156.61.185',
            location: {
              city: 'Primera',
              state_prov: 'P',
              country_code2: 'US',
              country_name: 'United States',
              continent_code: 'NA',
              latitude: '1.5',
              longitude: '2.5',
            },
            asn: { as_number: 'AS2', organization: 'Org2' },
            time_zone: { name: 'UTC' },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response(JSON.stringify({ message: 'limite alcanzado clave-super-secreta' }), {
        status: 429,
        headers: { 'Content-Type': 'application/json' },
      });
    }) as any,
    now: () => new Date('2026-12-23T12:00:00Z'),
  });
  assert.equal(attempts, 2);
  assert.equal(stopRun.requested, 2);
  assert.equal(stopRun.cachedNow, 1);
  assert.equal(stopRun.failed, 1);
  assert.ok(stopRun.apiError && stopRun.apiError.includes('HTTP 429'));
  assert.equal(stopRun.apiError?.includes('clave-super-secreta'), false);
  assert.equal(stopRun.budgetUsed, 1);
  assert.equal(stopRun.remainingPending, 1);
  assert.equal(Number((db2.prepare('SELECT COUNT(*) AS c FROM geo_cache').get() as any).c), 1);
  db.close();
  db2.close();
});

test('geoEnrichDatabase exige API key si hay IPs pendientes', async () => {
  const rawDir = writeRawFixture();
  const dbPath = path.join(rawDir, 'activity.db');
  await ingestAll(rawDir, dbPath);
  const db = new DatabaseSync(dbPath);
  const previous = process.env.IPGEOLOCATION_KEY;
  delete process.env.IPGEOLOCATION_KEY;
  try {
    await assert.rejects(
      () =>
        geoEnrichDatabase(db, {
          limit: 1,
          apiKey: '',
          envFile: path.join(rawDir, 'no-existe.env'),
        }),
      /IPGEOLOCATION_KEY/
    );
  } finally {
    if (previous !== undefined) process.env.IPGEOLOCATION_KEY = previous;
    db.close();
  }
});
