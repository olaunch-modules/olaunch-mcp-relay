// A proxy that counts every connection made to it and serves nothing: when the relay reads no
// proxy variable, its count stays at 0.

import net from 'node:net';

export async function startCountingProxy() {
  let hits = 0;
  const server = net.createServer((socket) => {
    hits += 1;
    socket.end('HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n');
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  return {
    url: `http://127.0.0.1:${server.address().port}`,
    hits: () => hits,
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}
