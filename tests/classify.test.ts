import test from 'node:test';
import assert from 'node:assert/strict';
import {
  classifyNginxRequest,
  classifyUfwPort,
  isCloudflareIp,
  parseFail2banMessage,
  parseNginxError,
  parseRequestLine,
} from '../src/classify.ts';

test('parseRequestLine separa metodo, path, query y protocolo', () => {
  const p = parseRequestLine('GET /v1/sales/orders?from=2026-11-21&to=2026-12-21 HTTP/1.1');
  assert.equal(p.method, 'GET');
  assert.equal(p.path, '/v1/sales/orders');
  assert.equal(p.query, 'from=2026-11-21&to=2026-12-21');
  assert.equal(p.protocol, 'HTTP/1.1');
});

test('parseRequestLine tolera URLs absolutas y basura', () => {
  const p = parseRequestLine('GET https://example.com/a/b?x=1 HTTP/1.1');
  assert.equal(p.path, '/a/b');
  assert.equal(p.query, 'x=1');
  const bad = parseRequestLine('linea rara');
  assert.equal(bad.method, 'UNKNOWN');
});

test('isCloudflareIp reconoce rangos IPv4 e IPv6', () => {
  assert.equal(isCloudflareIp('162.158.172.236'), true);
  assert.equal(isCloudflareIp('104.22.148.84'), true);
  assert.equal(isCloudflareIp('2606:4700::1'), true);
  assert.equal(isCloudflareIp('203.0.113.10'), false);
  assert.equal(isCloudflareIp('2001:db8::10'), false);
  assert.equal(isCloudflareIp('no-es-ip'), false);
});

test('clasifica .env con sqlmap como ataque y marca Cloudflare edge', () => {
  const r = classifyNginxRequest({
    method: 'GET',
    path: '/.env',
    query: '',
    status: 444,
    userAgent: 'sqlmap/1.7',
    remoteAddr: '162.158.172.236',
  });
  assert.equal(r.isAttack, true);
  assert.ok(r.categories.includes('dotfile'));
  assert.ok(r.categories.includes('scanner-ua'));
  assert.equal(r.isCloudflareEdge, true);
});

test('no clasifica como ataque un request normal de login', () => {
  const r = classifyNginxRequest({
    method: 'POST',
    path: '/v1/accounts/login',
    query: '',
    status: 200,
    userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Chrome/120.0',
    remoteAddr: '203.0.113.11',
  });
  assert.equal(r.isAttack, false);
  assert.equal(r.primary, null);
});

test('detecta traversal, RCE, wordpress, admin y bots', () => {
  const trav = classifyNginxRequest({ method: 'GET', path: '/%2e%2e/etc/passwd', query: '', status: 404, userAgent: 'Mozilla/5.0' });
  assert.ok(trav.categories.includes('traversal'));

  const rce = classifyNginxRequest({
    method: 'POST',
    path: '/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php',
    query: '',
    status: 200,
    userAgent: 'Mozilla/5.0',
  });
  assert.ok(rce.categories.includes('rce'));
  assert.equal(rce.isAttack, true);

  const wp = classifyNginxRequest({ method: 'GET', path: '/wp-admin', query: '', status: 403, userAgent: 'Mozilla/5.0' });
  assert.ok(wp.categories.includes('wordpress'));
  assert.equal(wp.isAttack, true);

  const bot = classifyNginxRequest({
    method: 'GET',
    path: '/robots.txt',
    query: '',
    status: 404,
    userAgent: 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
  });
  assert.ok(bot.categories.includes('bot'));
  assert.equal(bot.isAttack, false);
});

test('clasifica puertos UFW conocidos y desconocidos', () => {
  assert.deepEqual(classifyUfwPort(22, 'TCP'), { service: 'ssh', category: 'remote-access' });
  assert.deepEqual(classifyUfwPort(3389, 'TCP'), { service: 'rdp', category: 'remote-access' });
  assert.deepEqual(classifyUfwPort(3306, 'TCP'), { service: 'mysql', category: 'database' });
  assert.deepEqual(classifyUfwPort(53, 'UDP'), { service: 'dns', category: 'dns' });
  assert.deepEqual(classifyUfwPort(null, 'ICMP'), { service: 'icmp', category: 'other' });
  assert.deepEqual(classifyUfwPort(50777, 'TCP'), { service: 'high-port', category: 'other' });
});

test('parseNginxError extrae tipo, cliente, server, request y upstream', () => {
  const msg =
    '2384437#2384437: *34724 connect() failed (111: Connection refused) while connecting to upstream, client: 203.0.113.10, server: api.example.com, request: "GET /.env HTTP/1.1", upstream: "http://127.0.0.1:8787/.env", host: "api.example.com"';
  const e = parseNginxError(msg);
  assert.equal(e.type, 'upstream_connect_failed');
  assert.equal(e.clientIp, '203.0.113.10');
  assert.equal(e.serverName, 'api.example.com');
  assert.equal(e.request, 'GET /.env HTTP/1.1');
  assert.equal(e.upstream, 'http://127.0.0.1:8787/.env');

  const file = parseNginxError('open() "/var/www/missing" failed (2: No such file or directory), client: 203.0.113.11');
  assert.equal(file.type, 'file_not_found');
});

test('parseFail2banMessage interpreta eventos de jail', () => {
  assert.deepEqual(parseFail2banMessage('[sshd] Ban 203.0.113.10'), { jail: 'sshd', event: 'Ban', ip: '203.0.113.10' });
  assert.deepEqual(parseFail2banMessage('[sshd] Unban 203.0.113.10'), { jail: 'sshd', event: 'Unban', ip: '203.0.113.10' });
  assert.deepEqual(parseFail2banMessage('[nginx-rce-attempt] Restore Ban 203.0.113.12'), {
    jail: 'nginx-rce-attempt',
    event: 'RestoreBan',
    ip: '203.0.113.12',
  });
  assert.deepEqual(parseFail2banMessage('[nginx-exploit-scan] Ignore 104.22.1.2 by ip'), {
    jail: 'nginx-exploit-scan',
    event: 'Ignore',
    ip: '104.22.1.2',
  });
  assert.deepEqual(parseFail2banMessage('[nginx-exploit-scan] 198.51.100.7 already banned'), {
    jail: 'nginx-exploit-scan',
    event: 'AlreadyBanned',
    ip: '198.51.100.7',
  });
  assert.deepEqual(parseFail2banMessage('rollover performed on /var/log/fail2ban.log'), {
    jail: null,
    event: 'Other',
    ip: null,
  });
});
