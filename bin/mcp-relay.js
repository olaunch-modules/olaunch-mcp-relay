#!/usr/bin/env node
import { main } from '../src/cli.js';

main(process.argv.slice(2)).then((code) => {
  process.exitCode = code;
  // stdin, timers or sockets left by a stopped relay never keep it alive
  setTimeout(() => process.exit(code), 200).unref();
});
