import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';

const MIME: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.txt': 'text/plain; charset=utf-8',
};

export function isLoopbackHost(host: string): boolean {
  return host === '127.0.0.1' || host === '::1' || host === 'localhost';
}

export interface ServeOptions {
  dir: string;
  host?: string;
  port?: number;
  quiet?: boolean;
}

export function startServer(options: ServeOptions): Promise<http.Server> {
  const host = options.host ?? '127.0.0.1';
  const port = options.port ?? 8787;
  const quiet = options.quiet ?? false;

  if (!isLoopbackHost(host)) {
    throw new Error(
      `Por seguridad el dashboard solo puede escucharse en loopback (127.0.0.1 / ::1 / localhost). Host recibido: ${host}`
    );
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Puerto invalido: ${port}`);
  }

  const root = path.resolve(options.dir);
  if (!fs.existsSync(root)) {
    throw new Error(`Directorio del dashboard inexistente: ${root}`);
  }

  const server = http.createServer((req, res) => {
    const method = req.method ?? 'GET';
    if (method !== 'GET' && method !== 'HEAD') {
      res.writeHead(405, { Allow: 'GET, HEAD', 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Metodo no permitido: el dashboard es de solo lectura.');
      return;
    }

    let status = 200;
    try {
      const url = new URL(req.url ?? '/', 'http://localhost');
      let pathname: string;
      try {
        pathname = decodeURIComponent(url.pathname);
      } catch {
        status = 400;
        res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('URL invalida');
        return;
      }
      if (pathname.includes('\0')) {
        status = 400;
        res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('URL invalida');
        return;
      }

      const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
      let filePath = path.resolve(root, rel);
      if (filePath !== root && !filePath.startsWith(root + path.sep)) {
        status = 403;
        res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Acceso denegado');
        return;
      }
      if (fs.existsSync(filePath) && fs.statSync(filePath).isDirectory()) {
        filePath = path.join(filePath, 'index.html');
      }
      if (!fs.existsSync(filePath) || !fs.statSync(filePath).isFile()) {
        status = 404;
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('No encontrado');
        return;
      }

      const ext = path.extname(filePath).toLowerCase();
      const body = fs.readFileSync(filePath);
      const headers: Record<string, string | number> = {
        'Content-Type': MIME[ext] ?? 'application/octet-stream',
        'Content-Length': body.length,
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        'X-Frame-Options': 'DENY',
        'Content-Security-Policy':
          "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; worker-src 'self' blob:; child-src 'self' blob:; base-uri 'none'; frame-ancestors 'none'",
      };
      res.writeHead(200, headers);
      if (method === 'HEAD') {
        res.end();
      } else {
        res.end(body);
      }
    } catch (err) {
      status = 500;
      res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Error interno sirviendo el archivo');
    } finally {
      if (!quiet) {
        const stamp = new Date().toISOString();
        console.log(`${stamp} ${method} ${req.url} -> ${status}`);
      }
    }
  });

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => {
      const addr = server.address();
      const shownPort = typeof addr === 'object' && addr ? addr.port : port;
      const shownHost = host === '::1' ? '[::1]' : host;
      console.log(`Dashboard readonly disponible en http://${shownHost}:${shownPort}/`);
      console.log(`Escuchando solo en loopback. Para acceso remoto use un tunel SSH:`);
      console.log(`  ssh -L ${shownPort}:127.0.0.1:${shownPort} usuario@servidor`);
      resolve(server);
    });
  });
}
