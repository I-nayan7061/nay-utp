const http = require('http');
const fs = require('fs');
const path = require('path');

const PORT = process.env.PORT || 3000;
const PUBLIC_DIR = path.join(__dirname, 'NAY');
const IS_PROD = process.env.NODE_ENV === 'production';

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2',
  '.ttf': 'font/ttf',
  '.mp4': 'video/mp4',
  '.webm': 'video/webm'
};

const server = http.createServer((req, res) => {
  const start = Date.now();

  // Basic Security & CORS headers
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

  const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  let pathname = decodeURIComponent(parsedUrl.pathname);

  // Health check endpoint for Render zero-downtime deploys & liveness probes
  if (pathname === '/healthz' || pathname === '/health') {
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-cache'
    });
    res.end(JSON.stringify({
      status: 'healthy',
      uptime: Math.floor(process.uptime()),
      timestamp: new Date().toISOString()
    }));
    return;
  }

  // Normalize /NAY prefix if accessed via subdirectory path
  if (pathname.startsWith('/NAY/')) {
    pathname = pathname.substring(4);
  } else if (pathname === '/NAY') {
    pathname = '/';
  }

  // Default root to index.html
  if (pathname === '/') {
    pathname = '/index.html';
  }

  let safePath = path.normalize(path.join(PUBLIC_DIR, pathname));

  // Directory traversal defense
  if (!safePath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403, { 'Content-Type': 'text/plain' });
    res.end('403 Forbidden');
    return;
  }

  fs.stat(safePath, (err, stats) => {
    if (err || !stats.isFile()) {
      // Check clean URL fallback (e.g. /dashboard -> /dashboard.html)
      const htmlPath = safePath + '.html';
      if (fs.existsSync(htmlPath) && fs.statSync(htmlPath).isFile()) {
        safePath = htmlPath;
      } else {
        res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`
          <!DOCTYPE html>
          <html lang="en">
          <head>
            <meta charset="UTF-8">
            <title>404 Not Found - NAY UTP</title>
            <style>
              body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #080d1a; color: #f1f5f9; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }
              .box { text-align: center; background: #0f172a; padding: 40px; border-radius: 12px; border: 1px solid #1e293b; max-width: 480px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); }
              h1 { color: #f43f5e; margin-bottom: 12px; font-size: 1.5rem; }
              p { color: #94a3b8; line-height: 1.6; font-size: 0.95rem; }
              code { background: rgba(255,255,255,0.08); padding: 2px 6px; border-radius: 4px; color: #38bdf8; }
              a { display: inline-block; margin-top: 20px; padding: 10px 24px; background: #06b6d4; color: #000; text-decoration: none; border-radius: 6px; font-weight: 600; }
            </style>
          </head>
          <body>
            <div class="box">
              <h1>404 — Page Not Found</h1>
              <p>The requested path <code>${pathname}</code> was not found on this server.</p>
              <a href="/">Back to Home</a>
            </div>
          </body>
          </html>
        `);
        return;
      }
    }

    const ext = path.extname(safePath).toLowerCase();
    const contentType = MIME_TYPES[ext] || 'application/octet-stream';

    // Cache control: HTML files don't cache; static assets cache for 1 day
    if (ext === '.html') {
      res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
    } else {
      res.setHeader('Cache-Control', 'public, max-age=86400');
    }

    res.writeHead(200, { 'Content-Type': contentType });

    // Handle HEAD request (Render health checkers often use HEAD)
    if (req.method === 'HEAD') {
      res.end();
      return;
    }

    const stream = fs.createReadStream(safePath);
    stream.pipe(res);
  });
});

// Bind to 0.0.0.0 (required by Render and other cloud container platforms)
server.listen(PORT, '0.0.0.0', () => {
  console.log(`\n======================================================`);
  console.log(`  🛡️  NAY UTP Platform`);
  console.log(`  🚀  Server running on port ${PORT}`);
  console.log(`  🔗  URL: http://localhost:${PORT}`);
  console.log(`  🩺  Health Check: http://localhost:${PORT}/healthz`);
  console.log(`======================================================\n`);
});

// Graceful shutdown on SIGTERM / SIGINT for Render deploys
const shutdown = () => {
  console.log('\n[INFO] Gracefully shutting down server...');
  server.close(() => {
    console.log('[INFO] Server closed.');
    process.exit(0);
  });
};
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
