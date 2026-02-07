process.on('uncaughtException', (err) => {
  console.error('[ROFL-GUARD] Uncaught exception:', err.message);
  console.error('[ROFL-GUARD] Stack:', err.stack);
});

process.on('unhandledRejection', (reason) => {
  console.error('[ROFL-GUARD] Unhandled rejection:', reason);
});

process.on('SIGTERM', () => {
  console.log('[ROFL-GUARD] SIGTERM received');
  process.exit(0);
});

process.on('SIGINT', () => {
  console.log('[ROFL-GUARD] SIGINT received');
  process.exit(0);
});

const PORT = parseInt(process.env.PORT || '8080', 10);

console.log('[ROFL-GUARD] Starting crash-proof wrapper...');
console.log('[ROFL-GUARD] Node:', process.version);
console.log('[ROFL-GUARD] Platform:', process.platform, process.arch);
console.log('[ROFL-GUARD] CWD:', process.cwd());
console.log('[ROFL-GUARD] Memory:', JSON.stringify(process.memoryUsage()));

import('fs').then(fs => {
  try {
    const files = fs.readdirSync(process.cwd());
    console.log('[ROFL-GUARD] CWD files:', files.join(', '));
    if (fs.existsSync('src')) {
      const srcFiles = fs.readdirSync('src');
      console.log('[ROFL-GUARD] src/ files:', srcFiles.join(', '));
    }
  } catch (e) {
    console.error('[ROFL-GUARD] FS listing error:', e.message);
  }
});

import('./main.js')
  .then(() => {
    console.log('[ROFL-GUARD] Main module loaded successfully');
  })
  .catch((err) => {
    console.error('[ROFL-GUARD] FATAL: Failed to load main module:', err.message);
    console.error('[ROFL-GUARD] Stack:', err.stack);

    import('http').then(http => {
      const fallbackServer = http.createServer((req, res) => {
        res.setHeader('Content-Type', 'application/json');
        if (req.url === '/health') {
          res.writeHead(200);
          res.end(JSON.stringify({
            status: 'degraded',
            error: 'Main module failed to load: ' + err.message,
            mode: process.env.ROFL_MODE || 'unknown',
            timestamp: new Date().toISOString()
          }));
        } else {
          res.writeHead(503);
          res.end(JSON.stringify({
            error: 'Service starting - main module failed to load',
            details: err.message
          }));
        }
      });

      fallbackServer.listen(PORT, '0.0.0.0', () => {
        console.log(`[ROFL-GUARD] Fallback server running on port ${PORT}`);
        console.log('[ROFL-GUARD] Main module error:', err.message);
      });
    });
  });
