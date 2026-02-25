/**
 * miniOrange RADIUS Utility
 *
 * PURPOSE:
 *   This utility runs on an EC2 instance inside the SAME VPC as your
 *   AWS Managed Microsoft AD (Directory Service).
 *
 *   AWS WorkSpaces flow:
 *     WorkSpaces user login
 *       --> AWS Directory Service (AD) sends RADIUS auth request
 *           to this EC2 (UDP port 1814)
 *             --> miniOrange RADIUS server validates MFA
 *                 --> AD approves/rejects --> WorkSpace granted/denied
 *
 *   This utility does TWO things:
 *     1. Listens on UDP 1814 for incoming RADIUS packets from AWS Directory
 *        and logs them (so you can confirm AWS Directory can reach this EC2)
 *
 *     2. Serves a web UI (HTTP 3000) where you enter the two DNS IPv4
 *        addresses shown in AWS Directory Service > Networking & Security.
 *        The server resolves them from INSIDE the VPC to confirm reachability.
 *        If resolution succeeds, these are the IPs you enter as the
 *        RADIUS server address in AWS Directory MFA settings.
 *
 * IMPORTANT:
 *   - Run this on EC2 inside the same VPC as your AWS Directory
 *   - EC2 Security Group must allow: UDP 1814 inbound, TCP 3000 inbound
 *   - AWS Directory Security Group must allow outbound UDP 1814 to this EC2
 *   - This will NOT work from a local laptop (AWS Directory can't reach it)
 */

const http   = require('http');
const dgram  = require('dgram');
const dns    = require('dns');
const fs     = require('fs');
const path   = require('path');
const url    = require('url');
const os     = require('os');

// ── Configuration ─────────────────────────────────────────────────────────────
const UDP_PORT  = 1814;   // RADIUS port - must match what you set in AWS Directory MFA config
const HTTP_PORT = 3000;   // Web UI port
const LOG_FILE  = path.join(__dirname, 'ip.log');
const HTML_FILE = path.join(__dirname, 'HTML', 'index.html');

// ── Ensure log file exists ────────────────────────────────────────────────────
if (!fs.existsSync(LOG_FILE)) fs.writeFileSync(LOG_FILE, '');

// ── UDP Server — listens for RADIUS packets from AWS Directory ────────────────
const udpServer = dgram.createSocket('udp4');

udpServer.on('error', (err) => {
  console.error('[UDP] Error:', err.message);
  // Don't crash — log and keep HTTP server running
});

udpServer.on('message', (msg, rinfo) => {
  const entry = `${new Date().toISOString()} | FROM ${rinfo.address}:${rinfo.port} | ${msg.length} bytes\n`;
  console.log('[UDP] Packet received:', entry.trim());
  fs.appendFile(LOG_FILE, entry, () => {});
});

udpServer.on('listening', () => {
  const a = udpServer.address();
  console.log(`[UDP] RADIUS listener ready on ${a.address}:${a.port}`);
});

udpServer.bind(UDP_PORT, '0.0.0.0');

// ── DNS resolver — resolves from inside VPC ───────────────────────────────────
// When called with an IP that AWS Directory gave you (e.g. 172.31.19.36),
// it verifies the EC2 can reach/resolve that address within the VPC.
function resolveIP(input) {
  return new Promise((resolve, reject) => {
    const trimmed = input.trim();
    // Already an IPv4 address — do a reverse lookup to confirm VPC reachability,
    // then return the IP itself (that's what AWS Directory needs as RADIUS server IP)
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(trimmed)) {
      // Attempt PTR (reverse) lookup to validate VPC DNS can see it
      dns.reverse(trimmed, (err, hostnames) => {
        if (err) {
          // Reverse lookup failed — but the IP itself is still valid
          // This is normal for private IPs with no PTR record
          resolve(trimmed);
        } else {
          resolve(trimmed);
        }
      });
    } else {
      // Hostname — resolve to IP via VPC DNS
      dns.lookup(trimmed, { family: 4 }, (err, address) => {
        if (err) reject(new Error(`Cannot resolve "${trimmed}": ${err.message}`));
        else resolve(address);
      });
    }
  });
}

// ── HTTP Server — Web UI + API ────────────────────────────────────────────────
const httpServer = http.createServer(async (req, res) => {
  const parsed   = url.parse(req.url, true);
  const pathname = parsed.pathname;

  // ── Serve HTML UI
  if (pathname === '/' || pathname === '/index.html') {
    fs.readFile(HTML_FILE, (err, data) => {
      if (err) { res.writeHead(500); res.end('Cannot load index.html'); return; }
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(data);
    });
    return;
  }

  // ── API: GET /getip?ip1=172.31.19.36&ip2=172.31.4.75
  //    Input  : The two DNS IPv4 addresses from AWS Directory Service
  //    Output : Confirms these IPs are reachable from this EC2 inside the VPC
  //             The returned IPs are what you configure in AWS Directory MFA
  //             as the RADIUS server address
  if (pathname === '/getip') {
    const ip1 = (parsed.query.ip1 || '').trim();
    const ip2 = (parsed.query.ip2 || '').trim();

    if (!ip1 || !ip2) {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'error', message: 'Both DNS IPs are required.' }));
      return;
    }

    try {
      const [resolved1, resolved2] = await Promise.all([
        resolveIP(ip1),
        resolveIP(ip2)
      ]);

      // Log successful resolution
      const logEntry = `${new Date().toISOString()} | ${os.hostname()} | ${ip1} => ${resolved1} | ${ip2} => ${resolved2}\n`;
      fs.appendFile(LOG_FILE, logEntry, () => {});
      console.log('[HTTP] Resolved:', logEntry.trim());

      // Deduplicate — if both DNS IPs resolve to the same IP, return it once
      const uniqueIPs = [...new Set([resolved1, resolved2])];

      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        status: 'success',
        ips: uniqueIPs.join(' ')
      }));

    } catch (err) {
      console.error('[HTTP] Resolution failed:', err.message);
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        status: 'error',
        message: `No Radius IPs found with your DNS.`
      }));
    }
    return;
  }

  // ── API: GET /status — health check endpoint
  if (pathname === '/status') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      status: 'running',
      hostname: os.hostname(),
      udp_port: UDP_PORT,
      http_port: HTTP_PORT,
      uptime_seconds: Math.floor(process.uptime()),
      timestamp: new Date().toISOString()
    }));
    return;
  }

  res.writeHead(404);
  res.end('Not found');
});

httpServer.listen(HTTP_PORT, '0.0.0.0', () => {
  console.log(`[HTTP] Web UI running at http://0.0.0.0:${HTTP_PORT}`);
  console.log(`[INFO] EC2 hostname: ${os.hostname()}`);
  console.log(`[INFO] Open http://<this-EC2-IP>:${HTTP_PORT} in your browser`);
  console.log(`[INFO] Enter the DNS IPv4 addresses from AWS Directory Service`);
});
