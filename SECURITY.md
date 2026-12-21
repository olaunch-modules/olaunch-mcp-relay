# Security

## Reporting a vulnerability

Report security issues privately to OLaunch instead of opening a public issue.

**Security contact:** [support@olaunch.com](mailto:support@olaunch.com)

## Trust model

The relay connects three parties: the person running it, their local MCP server and OLaunch.

**Your computer trusts OLaunch only for MCP calls.** The hub can send only the frame types defined in `src/protocol.js`: `challenge`, `welcome`, `ping`, `call`, `cancel` and `bye`. Any other frame type or unexpected field closes the connection. Each `call` carries a single JSON-RPC request or notification with no headers, target URL or shell command. What the relay runs and where it connects are fixed locally at approval.

**Your private key stays on your computer.** Enrolment sends the Ed25519 public key only. The private key is written once and is never printed or logged. On macOS and Linux it uses mode `0600` in a `0700` directory; on Windows its ACL allows only the user, SYSTEM and Administrators. The relay refuses to start if anyone else can read or write the folder or its files.

**Human approval with a fingerprint check.** The terminal prints an 8-character code and a 12-character fingerprint (the first 48 bits of the SHA-256 of the public key). The user enters the code on OLaunch's approval page and confirms the fingerprint matches their terminal. The printed approval URL never contains the code.

**Terminal confirmation of the approving account.** Someone who sees the code could approve it under their own OLaunch account and call your local server. Before saving a key or connecting, the relay displays the approving account's login and asks you to type `y`. Any other answer, `Ctrl+C` or end of input sends a signed decline so OLaunch disconnects the relay and notifies the approver. When there is no terminal, `--approver <login>` names the allowed account up front. OLaunch rejects approval from any other account, and the relay declines if OLaunch returns a different one.

**Every connection proves key ownership.** The hub sends a fresh nonce with its name and region. The relay refuses a challenge for a different region, a different hub or a repeated nonce. It then signs the canonical JSON of the challenge and its own fields with Ed25519. Enrolment polls are signed the same way as a compact JWS.

**Local server isolation:**

- **stdio:** Commands start directly without a shell and resolve on `PATH` (and `PATHEXT` on Windows), never in the current working directory. On Windows, `.cmd` and `.bat` shims run via `cmd.exe /d /s /c` with every argument quoted and escaped; arguments containing `"` or line breaks are refused.
- **HTTP:** The target must be a loopback IP (`127.0.0.0/8` or `::1`), checked at approval and before every request. `localhost` resolves once at approval to `127.0.0.1`, and redirects are refused. Only the relay's own headers reach the local server; headers from the caller or hub are never forwarded.
- **Server-initiated requests:** Requests from the local MCP server back to the caller (such as sampling, elicitation or roots) receive a JSON-RPC error, and its notifications are dropped.

**Direct connections without proxies.** The relay opens its own connections using Node's `http`, `https` and `tls` modules with fresh agents. Proxy variables (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, `NODE_USE_ENV_PROXY`) have no effect.

**Metadata-only output.** Text output, `--json`, `--verbose` and `OLAUNCH_MCP_RELAY_DEBUG` record method, tool name, caller, byte sizes, call ID and outcome. Call arguments and results are never printed or logged.

**Protocol limits.** Frames are capped at 1 MiB, up to 8 calls can run concurrently, each call has a deadline and the hub must ping at least every 90 seconds. A relay revoked in OLaunch closes with code `4003` and exits; its next start enrols fresh with a new key and code.

## Supply chain

Package and release controls:

- Zero runtime dependencies and zero install scripts.
- Published with npm provenance from CI (`.github/workflows/publish.yml`).
- Always pin an exact version (`npx -y @olaunch/mcp-relay@<version>`).
- Every run prints the relay version and key fingerprint at startup.
