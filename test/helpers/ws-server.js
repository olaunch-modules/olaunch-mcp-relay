// A WebSocket server for the tests on node:http, using the package's own frame codec in its
// server role (ws.test.js checks that codec against Node's built-in WebSocket client).

import http from 'node:http';
import { WsConnection, acceptKey } from '../../src/ws.js';

export async function startWsServer({ path, protocol, maxPayload = 1024 * 1024, onConnection, offerProtocol }) {
  const server = http.createServer((req, res) => res.writeHead(404).end());
  const sockets = new Set();
  server.on('connection', (s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });
  server.on('upgrade', (req, socket, head) => {
    const offered = String(req.headers['sec-websocket-protocol'] ?? '').split(',').map((p) => p.trim());
    if (req.url !== path || !offered.includes(protocol)) {
      socket.end('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
      return;
    }
    const answerProtocol = offerProtocol ?? protocol;
    socket.write([
      'HTTP/1.1 101 Switching Protocols',
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Accept: ${acceptKey(req.headers['sec-websocket-key'])}`,
      `Sec-WebSocket-Protocol: ${answerProtocol}`,
      '', '',
    ].join('\r\n'));
    const conn = new WsConnection(socket, { role: 'server', maxPayload, head });
    onConnection(conn, req);
    conn.start();
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    port,
    url: `ws://127.0.0.1:${port}${path}`,
    close: () => new Promise((resolve) => {
      for (const s of sockets) s.destroy();
      server.close(resolve);
    }),
  };
}
