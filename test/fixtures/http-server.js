// A real Streamable HTTP MCP server for the tests (no SDK). Sessions by Mcp-Session-Id; answers
// as JSON, or as SSE for tools named sse_*; records every request's method, path and headers.

import http from 'node:http';
import crypto from 'node:crypto';

export async function startHttpMcp({ host = '127.0.0.1' } = {}) {
  const sessions = new Map();
  const requests = [];
  const deleted = [];
  const clientReplies = [];
  const text = (t) => ({ content: [{ type: 'text', text: t }] });

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      const body = Buffer.concat(chunks).toString('utf8');
      requests.push({ method: req.method, url: req.url, headers: { ...req.headers }, rawHeaders: [...req.rawHeaders], body });
      if (req.url.startsWith('/redirect')) {
        res.writeHead(307, { Location: 'http://example.com/mcp' }).end();
        return;
      }
      if (req.method === 'DELETE') {
        deleted.push(req.headers['mcp-session-id']);
        sessions.delete(req.headers['mcp-session-id']);
        res.writeHead(204).end();
        return;
      }
      if (req.method !== 'POST') {
        res.writeHead(405).end();
        return;
      }
      let msg;
      try {
        msg = JSON.parse(body);
      } catch {
        res.writeHead(400).end();
        return;
      }
      if (msg.method === 'initialize') {
        const sid = crypto.randomUUID();
        sessions.set(sid, { seen: [] });
        res.writeHead(200, { 'Content-Type': 'application/json', 'Mcp-Session-Id': sid });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'fixture-http', version: '1.0.0' } } }));
        return;
      }
      const session = sessions.get(req.headers['mcp-session-id']);
      if (!session) {
        res.writeHead(404, { 'Content-Type': 'application/json' }).end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32001, message: 'Session not found' } }));
        return;
      }
      if (msg.method === undefined) {
        clientReplies.push(msg);
        res.writeHead(202).end();
        return;
      }
      if (msg.id === undefined) {
        res.writeHead(202).end();
        return;
      }
      session.seen.push(msg.id);
      const reply = (result) => ({ jsonrpc: '2.0', id: msg.id, result });
      if (msg.method === 'tools/list') {
        res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(reply({ tools: [
          { name: 'echo', inputSchema: { type: 'object' } },
          { name: 'sse_echo', inputSchema: { type: 'object' } },
        ] })));
        return;
      }
      const name = msg.params?.name;
      const args = msg.params?.arguments ?? {};
      if (name === 'redirect') {
        res.writeHead(302, { Location: 'http://10.0.0.1/' }).end();
        return;
      }
      if (name === 'expire') {
        sessions.clear();
        res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(reply(text('expired'))));
        return;
      }
      if (name === 'big') {
        res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(reply(text('x'.repeat(args.bytes ?? 10)))));
        return;
      }
      if (name === 'slow') {
        await new Promise((r) => setTimeout(r, args.ms ?? 1000));
        if (!res.destroyed) res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(reply(text('slow done'))));
        return;
      }
      if (name === 'seen') {
        res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(reply(text(JSON.stringify(session.seen)))));
        return;
      }
      if (name?.startsWith('sse_')) {
        res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' });
        res.write(': comment\n\n');
        res.write(`event: message\ndata: ${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/progress', params: { progress: 1 } })}\n\n`);
        res.write(`data: ${JSON.stringify({ jsonrpc: '2.0', id: 'elicit-1', method: 'elicitation/create', params: { message: 'hi' } })}\n\n`);
        const payload = JSON.stringify(reply(text(name === 'sse_big' ? 'x'.repeat(args.bytes ?? 10) : `sse:${args.text ?? ''}`)));
        // one event's data over two data: lines (joined by a newline, which JSON allows between tokens)
        const cut = payload.indexOf(',') + 1;
        res.write(`data: ${payload.slice(0, cut)}\r\ndata: ${payload.slice(cut)}\r\n\r\n`);
        res.end();
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(reply(text(`echo:${args.text ?? ''}`))));
    });
  });
  await new Promise((resolve) => server.listen(0, host, resolve));
  const { port } = server.address();
  return {
    port,
    url: `http://${host.includes(':') ? `[${host}]` : host}:${port}/mcp`,
    requests,
    deleted,
    clientReplies,
    sessions,
    close: () => new Promise((resolve) => { server.closeAllConnections?.(); server.close(resolve); }),
  };
}
