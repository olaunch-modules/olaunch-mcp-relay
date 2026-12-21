// A real stdio MCP server for the tests, written by hand (no SDK): newline-delimited JSON-RPC.
// Tools: echo, slow, big, sample (asks the client for sampling and reports the answer), crash,
// ids (the request ids it has seen), whoami, change (adds a tool and sends list_changed).

import readline from 'node:readline';

const seenIds = [];
const cancelled = [];
let initializeCount = 0;
let extraTool = false;
let nextServerId = 1;
const waiting = new Map();

const send = (message) => process.stdout.write(`${JSON.stringify(message)}\n`);
process.stdout.write('this server logs a non-JSON line to stdout at start\n');
if (process.argv.includes('--print-args')) process.stderr.write(`ARGS ${JSON.stringify(process.argv.slice(2))}\n`);

function tools() {
  const list = [
    { name: 'echo', description: 'Echo', inputSchema: { type: 'object', properties: { text: { type: 'string' } } } },
    { name: 'slow', inputSchema: { type: 'object' } },
    { name: 'big', inputSchema: { type: 'object' } },
    { name: 'sample', inputSchema: { type: 'object' } },
    { name: 'crash', inputSchema: { type: 'object' } },
    { name: 'ids', inputSchema: { type: 'object' } },
    { name: 'whoami', inputSchema: { type: 'object' } },
    { name: 'change', inputSchema: { type: 'object' } },
    { name: 'argv', inputSchema: { type: 'object' } },
  ];
  if (extraTool) list.push({ name: 'extra', inputSchema: { type: 'object' } });
  return list;
}

const text = (t) => ({ content: [{ type: 'text', text: t }] });

async function callTool(id, name, args) {
  send({ jsonrpc: '2.0', method: 'notifications/message', params: { level: 'info', data: 'a call' } });
  switch (name) {
    case 'echo': return text(String(args?.text ?? ''));
    case 'slow':
      await new Promise((r) => setTimeout(r, Number(args?.ms ?? 1000)));
      return cancelled.includes(id) ? null : text('slow done');
    case 'big': return text('x'.repeat(Number(args?.bytes ?? 10)));
    case 'sample': {
      const sid = `srv-${nextServerId++}`;
      const answer = new Promise((resolve) => waiting.set(sid, resolve));
      send({ jsonrpc: '2.0', id: sid, method: 'sampling/createMessage', params: { messages: [], maxTokens: 1 } });
      const reply = await answer;
      return text(JSON.stringify(reply.error ?? reply.result));
    }
    case 'crash': process.exit(3);
    // falls through (never reached)
    case 'ids': return text(JSON.stringify(seenIds));
    case 'whoami': return text(JSON.stringify({ pid: process.pid, initializeCount, cancelled }));
    case 'argv': return text(JSON.stringify(process.argv.slice(2)));
    case 'change':
      extraTool = true;
      send({ jsonrpc: '2.0', method: 'notifications/tools/list_changed' });
      return text('changed');
    default: return { content: [], isError: true };
  }
}

const rl = readline.createInterface({ input: process.stdin });
rl.on('line', async (line) => {
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    return;
  }
  if (msg.method === undefined && waiting.has(msg.id)) {
    waiting.get(msg.id)(msg);
    waiting.delete(msg.id);
    return;
  }
  if (msg.method === 'notifications/cancelled') {
    cancelled.push(msg.params?.requestId);
    return;
  }
  if (msg.id === undefined) return;
  seenIds.push(msg.id);
  if (msg.method === 'initialize') {
    initializeCount += 1;
    send({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: { listChanged: true } }, serverInfo: { name: 'fixture-stdio', version: '1.0.0' } } });
  } else if (msg.method === 'tools/list') {
    send({ jsonrpc: '2.0', id: msg.id, result: { tools: tools() } });
  } else if (msg.method === 'tools/call') {
    const result = await callTool(msg.id, msg.params?.name, msg.params?.arguments);
    if (result) send({ jsonrpc: '2.0', id: msg.id, result });
  } else if (msg.method === 'ping') {
    send({ jsonrpc: '2.0', id: msg.id, result: {} });
  } else {
    send({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'no such method' } });
  }
});
rl.on('close', () => process.exit(0));
