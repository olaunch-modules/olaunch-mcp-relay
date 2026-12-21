# @olaunch/mcp-relay

Connect an MCP server running on your computer to OLaunch. The relay starts your local server, dials out to OLaunch over a single TLS WebSocket, and forwards MCP calls. It opens no ports on your computer and listens on no network interface.

> **Pre-release:** The `@olaunch` npm scope is still unpublished. The commands below show how the published package runs.

## Requirements

Node.js 22 or later on Windows, macOS or Linux. Always pin an exact package version.

## Run on macOS and Linux

To start a stdio MCP server:

<!-- voice-ok: npx command separator "--" and Markdown code/list blocks trigger the HTML linter -->
```bash
npx -y @olaunch/mcp-relay@0.1.0 -- npx -y @playwright/mcp@0.0.41
```

To connect an MCP server already running over HTTP on this computer:

```bash
npx -y @olaunch/mcp-relay@0.1.0 --url http://127.0.0.1:8931/mcp
```

## Run on Windows (PowerShell)

PowerShell treats an unquoted `--` as its own argument separator, so wrap `'--'` in single quotes:

```powershell
npx -y @olaunch/mcp-relay@0.1.0 '--' npx -y @playwright/mcp@0.0.41
```

For a local HTTP server:

```powershell
npx -y @olaunch/mcp-relay@0.1.0 --url http://127.0.0.1:8931/mcp
```

Commands are resolved on `PATH` using `PATHEXT`, never in the current directory. `.cmd` and `.bat` shims (such as `npx` and `uvx`) run via `cmd.exe /d /s /c` with every argument quoted. Arguments to `.cmd` or `.bat` commands must exclude `"` and line breaks.

## First-time approval

On first run, the relay checks that your local server starts, then prints an approval address, an 8-character code and a 12-character fingerprint:

```text
OLaunch MCP relay 0.1.0

  Server       npx @playwright/mcp@0.0.41
  Computer     ALEX-DESKTOP
  Fingerprint  7F2A 91C4 0BD3

Open this page in your browser and sign in:

  https://www.olaunch.com/my/mcp-relay

Enter this code:

  K7QM-4XWD

Approve only if the page shows this exact fingerprint:

  7F2A 91C4 0BD3

Waiting for approval (expires in 10 minutes). Ctrl+C to cancel.
```

Open that page while signed in to OLaunch, enter the code, and verify that the computer name and fingerprint match your terminal. Choose where it goes, name the server, and approve.

Before connecting, the terminal shows which OLaunch account approved the request and where the server goes, then asks you to type `y`. Type `y` only if that account is yours or someone you trust, because it can call your local server. Any other answer or `Ctrl+C` declines the connection: OLaunch disconnects the server and the relay exits. Once you type `y`, the relay serves while the terminal stays open.

For a service or script with no terminal, pass `--approver <login>` with the OLaunch login or email allowed to approve it. OLaunch accepts approval only from that account, and the relay connects once approved. A non-interactive run needs `--approver` before it requests a code.

Run the same command later to reconnect automatically without a new code.

## Stop and remove a relay

- **Stop temporarily:** Press `Ctrl+C` in the terminal window. OLaunch shows the server as Offline until you run the command again.
- **Disconnect or remove in OLaunch:** Open **MCP Gateway > MCP servers** (or **My Account > AI tools** for staff) and choose **Remove server**. You can also use the **Disconnect** link in your approval email. Your computer disconnects straight away and the running command exits with code 3.
- **Clear local files:** To delete the saved key and config from your computer, remove its folder:
  - macOS and Linux: `~/.olaunch/mcp-relay/<name>/`
  - Windows: `%APPDATA%\OLaunch\mcp-relay\<name>\`

Running the command after a relay is disconnected or removed in OLaunch automatically generates a new key and prints a new approval code.

## What it sends and doesn't send

**Sent to OLaunch:**

- During setup: your computer's hostname, a short command or loopback label, the relay's Ed25519 public key and the relay version.
- While connected: your local server's tool list and its responses to MCP calls from OLaunch.

**Kept off OLaunch and off your logs:**

- Your Ed25519 private key stays on your computer in `key.pem`. On macOS and Linux it uses mode `0600` in a `0700` folder; on Windows its ACL allows only you, SYSTEM and Administrators.
- Call arguments and results are never printed to the terminal or written to logs, even with `--verbose`, `--json` or `OLAUNCH_MCP_RELAY_DEBUG`. Call lines show the time, tool name, caller, outcome and duration only.
- OLaunch sends MCP calls only: no shell commands, file paths, target URLs or environment variables. The command or loopback address you approve is locked in on your computer.
- The relay connects only to OLaunch and your local MCP server (`127.0.0.0/8` or `::1`; `localhost` is resolved once at setup to `127.0.0.1`). It ignores proxy environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`) and refuses HTTP redirects.
- The package has zero runtime dependencies and zero install scripts.

See [SECURITY.md](SECURITY.md) for the full trust model.

## Options

| Option | What it does |
| --- | --- |
| `-- <command> [args...]` | Local stdio MCP server command to start. |
| `--url http://127.0.0.1:PORT/mcp` | Loopback HTTP address of a running MCP server. |
| `--name <name>` | Relay name on this computer (default from command or port). |
| `--approver <login>` | OLaunch login or email allowed to approve this server. Required without a terminal; OLaunch accepts only that account. |
| `--reenrol` | Set up again with a new key and code (needed to change the target). |
| `--quiet` | Hide per-call lines. |
| `--verbose` | Show every MCP method and the local server's stderr output. |
| `--json` | Write JSON event lines to stdout only. |
| `--base <url>` | OLaunch URL (default `https://www.olaunch.com`; also `OLAUNCH_MCP_RELAY_BASE`). |
| `--insecure-dev` | Allow `http://` and `ws://` for a loopback or private dev host. |
| `--version`, `--help` | Print version or usage. |

Exit codes: `0` stopped with `Ctrl+C`, `1` failed to connect, `2` local server failed to start, `3` disconnected or removed in OLaunch while running.

## Local storage

Each relay name gets its own folder (`~/.olaunch/mcp-relay/<name>/` on macOS and Linux; `%APPDATA%\OLaunch\mcp-relay\<name>\` on Windows). Set `OLAUNCH_MCP_RELAY_HOME` to move the base directory.

Each folder stores `key.pem` (your Ed25519 private key) and `relay.json` (approved relay ID, hub URL and locked target). If the folder or files are readable by other users, the relay refuses to start and prints the command to fix permissions.

The command or address is fixed at approval. To change it under the same `--name`, pass `--reenrol` and approve it again, or use a new `--name`.

## Development

```bash
npm test                 # Unit, integration and end-to-end tests (node:test)
npm run vectors          # Regenerate test/vectors/relay_vectors.json after wire changes
npm run check-vectors    # Verify the same vectors in Python (needs cryptography)
```

Wire protocol code lives in `src/protocol.js`; terminal copy lives in `src/messages.js`.

Licensed under the [MIT License](LICENSE).
