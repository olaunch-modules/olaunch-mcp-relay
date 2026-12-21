// The package's WebSocket: its frame codec against Node's built-in client, the subprotocol and
// extension checks, frame limits before buffering, fragments, and close codes.

import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { once } from 'node:events';
import { connectWebSocket, encodeFrame, WsError } from '../src/ws.js';
import { startWsServer } from './helpers/ws-server.js';

const echoServer = (opts = {}) => startWsServer({
  path: '/ws', protocol: 'p.1', ...opts,
  onConnection(conn) {
    conn.on('message', (text) => {
      if (text === 'close-4003') conn.close(4003);
      else conn.sendText(`echo:${text}`);
    });
    opts.onConnection?.(conn);
  },
});

test('the server codec talks to Node\'s built-in WebSocket client', { skip: typeof WebSocket !== 'function' }, async () => {
  const server = await echoServer();
  try {
    const ws = new WebSocket(server.url, 'p.1');
    await once(ws, 'open');
    const got = [];
    ws.addEventListener('message', (e) => got.push(e.data));
    const big = 'é'.repeat(70000);
    ws.send('small');
    ws.send(big);
    await new Promise((r) => { const t = setInterval(() => { if (got.length === 2) { clearInterval(t); r(); } }, 5); });
    assert.deepEqual(got, ['echo:small', `echo:${big}`]);
    ws.send('close-4003');
    const [ev] = await once(ws, 'close');
    assert.equal(ev.code, 4003);
  } finally {
    await server.close();
  }
});

test('client: connect, echo short, 16-bit and 64-bit lengths, close codes both ways', async () => {
  const server = await echoServer();
  try {
    const ws = await connectWebSocket(server.url, { protocol: 'p.1', maxPayload: 1 << 20 });
    const got = [];
    ws.on('message', (t) => got.push(t));
    ws.start();
    for (const t of ['a', 'b'.repeat(200), 'c'.repeat(70000)]) ws.sendText(t);
    while (got.length < 3) await new Promise((r) => setTimeout(r, 5));
    assert.deepEqual(got.map((g) => g.length), [6, 205, 70005]);
    ws.sendText('close-4003');
    const [code] = await once(ws, 'close');
    assert.equal(code, 4003);
    const ws2 = await connectWebSocket(server.url, { protocol: 'p.1', maxPayload: 1 << 20 });
    ws2.start();
    ws2.close(4009);
    const [code2] = await once(ws2, 'close');
    assert.equal(code2, 4009);
  } finally {
    await server.close();
  }
});

test('client: refuses another subprotocol, a 404 and a dead port', async () => {
  const server = await echoServer({ offerProtocol: 'other.1' });
  try {
    await assert.rejects(connectWebSocket(server.url, { protocol: 'p.1', maxPayload: 100 }), WsError);
    await assert.rejects(connectWebSocket(server.url.replace('/ws', '/nope'), { protocol: 'p.1', maxPayload: 100 }), WsError);
  } finally {
    await server.close();
  }
  await assert.rejects(connectWebSocket(server.url, { protocol: 'p.1', maxPayload: 100, timeoutMs: 2000 }), WsError);
});

test('client: a frame over the limit closes 1009 from its header, before the payload arrives', async () => {
  let serverConn;
  const server = await echoServer({ onConnection: (c) => { serverConn = c; } });
  try {
    const ws = await connectWebSocket(server.url, { protocol: 'p.1', maxPayload: 1024 });
    const got = [];
    ws.on('message', (t) => got.push(t));
    ws.start();
    while (!serverConn) await new Promise((r) => setTimeout(r, 5));
    // only the header of a 1 GiB frame: the client must not wait for (or buffer) the payload
    const header = Buffer.alloc(10);
    header[0] = 0x81;
    header[1] = 127;
    header.writeBigUInt64BE(1n << 30n, 2);
    serverConn.socket.write(header);
    const [code] = await once(ws, 'close');
    assert.equal(code, 1009);
    assert.deepEqual(got, []);
  } finally {
    await server.close();
  }
});

test('client: fragments are joined, and their total is held to the limit', async () => {
  let serverConn;
  const server = await echoServer({ onConnection: (c) => { serverConn = c; } });
  try {
    const ws = await connectWebSocket(server.url, { protocol: 'p.1', maxPayload: 100 });
    const got = [];
    ws.on('message', (t) => got.push(t));
    ws.start();
    while (!serverConn) await new Promise((r) => setTimeout(r, 5));
    serverConn.sendRaw(0x1, Buffer.from('hel'), { fin: false });
    serverConn.sendPing(Buffer.from('p'));
    serverConn.sendRaw(0x0, Buffer.from('lo'), { fin: true });
    while (!got.length) await new Promise((r) => setTimeout(r, 5));
    assert.deepEqual(got, ['hello']);
    serverConn.sendRaw(0x1, Buffer.alloc(60, 0x61), { fin: false });
    serverConn.sendRaw(0x0, Buffer.alloc(60, 0x61), { fin: true });
    const [code] = await once(ws, 'close');
    assert.equal(code, 1009);
  } finally {
    await server.close();
  }
});

test('client: invalid UTF-8 closes 1007; a binary frame is passed up as binary', async () => {
  let serverConn;
  const server = await echoServer({ onConnection: (c) => { serverConn = c; } });
  try {
    const ws = await connectWebSocket(server.url, { protocol: 'p.1', maxPayload: 100 });
    const got = [];
    ws.on('message', (t, binary) => got.push(binary ? 'BINARY' : t));
    ws.start();
    while (!serverConn) await new Promise((r) => setTimeout(r, 5));
    serverConn.sendRaw(0x2, Buffer.from([1, 2]));
    serverConn.sendRaw(0x1, Buffer.from([0xff, 0xfe]));
    const [code] = await once(ws, 'close');
    assert.equal(code, 1007);
    assert.deepEqual(got, ['BINARY']);
  } finally {
    await server.close();
  }
});

test('client: a masked frame from the server is a protocol error (1002)', async () => {
  let serverConn;
  const server = await echoServer({ onConnection: (c) => { serverConn = c; } });
  try {
    const ws = await connectWebSocket(server.url, { protocol: 'p.1', maxPayload: 100 });
    ws.start();
    while (!serverConn) await new Promise((r) => setTimeout(r, 5));
    serverConn.socket.write(encodeFrame(0x1, Buffer.from('x'), { mask: true }));
    const [code] = await once(ws, 'close');
    assert.equal(code, 1002);
  } finally {
    await server.close();
  }
});

test('client: an upgrade answer with extensions is refused', async () => {
  const server = net.createServer((socket) => {
    socket.once('data', (data) => {
      const key = /Sec-WebSocket-Key: (\S+)/i.exec(data.toString())[1];
      import('../src/ws.js').then(({ acceptKey }) => {
        socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${acceptKey(key)}\r\nSec-WebSocket-Protocol: p.1\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n`);
      });
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    await assert.rejects(connectWebSocket(`ws://127.0.0.1:${server.address().port}/ws`, { protocol: 'p.1', maxPayload: 100 }), /extensions/);
  } finally {
    server.close();
  }
});
