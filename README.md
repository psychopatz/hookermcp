<p align="center">
  <img src="assets/hookermcp-banner.svg" alt="HookerMCP — Plug your local folders, shells & stdio MCPs straight into any Web AI" width="100%">
</p>

<p align="center">
  <strong>Python 3.9+</strong> · <strong>0 Pip Dependencies (stdlib only)</strong> · <strong>Streamable HTTP + OAuth 2.1</strong> · <strong>CLI: <code>hooker</code></strong> · <a href="LICENSE"><strong>MIT License</strong></a>
</p>

**HookerMCP** is a zero-dependency Python 3.9+ unified local LLM hub that plugs your local folders, shell workflows, and external stdio MCP servers straight into **Gemini Web**, **Claude.ai**, **ChatGPT Web**, and **Local/LAN AI clients** — complete with an interactive Hub TUI, multi-ingress tunnel orchestration, Secret Shield redaction, pre-edit undo snapshots, and native desktop sudo approval.

> Local CLI quota exhausted while your browser AI subscription sits idle? Run `hooker serve --tui` and hook your entire local workstation into any web chat in seconds.

---

## Architecture Overview

```text
  Gemini Web · Claude.ai · ChatGPT Web · Local / LAN Extensions
                                │
        ┌───────────────────────┼───────────────────────┐
        ▼                       ▼                       ▼
  Managed ngrok          Cloudflare Tunnel        Local / LAN HTTP
 (static/dynamic +      (ephemeral host-bound    (direct loopback /
  Bearer / OAuth 2.1)     Bearer token)           private LAN token)
        └───────────────────────┼───────────────────────┘
                                ▼
  ┌─────────────────────────────────────────────────────────────┐
  │                       HookerMCP Hub                         │
  │  • RFC 9112 Chunked Decoder    • Outbound Secret Shield     │
  │  • OAuth 2.1 + PKCE + Lockout  • Pre-Edit Shadow Snapshots  │
  │  • Smart Batching (30 ops)     • Native Desktop Sudo Gate   │
  │  • Interactive Hub TUI         • Live Ingress Health Ping   │
  └──────────────────────┬───────────────────────┬──────────────┘
                         ▼                       ▼
             Scoped Workspaces (ro/rw)    Bridged Stdio MCPs
            (notes, code, projects...)   (codebase-memory, etc.)
```

---

## Why HookerMCP?

| Capability | Typical DIY MCP Script | HookerMCP |
|---|---|---|
| **Runtime dependencies** | Node.js / FastMCP / pip stack | **0 pip dependencies (Python 3.9+ stdlib)** |
| **Chunked HTTP (`Transfer-Encoding: chunked`)** | Breaks Gemini Web with HTTP 400 | **Native RFC 9112 chunked decoder** |
| **External Stdio MCPs** | Separate servers & tunnels per tool | **Built-in fault-isolated Stdio MCP Bridge** |
| **Ingress & Tunnels** | Manual terminal juggling | **Unified Exposure Hub (ngrok, Cloudflare, Local/LAN, Tailscale)** |
| **Tool Call Efficiency** | 1 round-trip per file read/edit | **`batch_ops` (up to 30 ops/call) + water-filling budgets** |
| **Folder Permissions** | All-or-nothing read/write | **Per-workspace `ro` & `rw` modes + path sandboxing** |
| **Accidental AI Edits** | Permanent overwrite | **Pre-edit shadow snapshots + `hooker undo` (single or batch)** |
| **Secrets in Workspace Files** | Sent verbatim to the cloud | **Outbound Secret Shield auto-redaction** |
| **High-Risk & Root Actions** | Unrestricted or missing | **Safe-by-default (`--allow-unsafe`) + Native Desktop Sudo (`--allow-sudo`)** |
| **Live Observability** | Raw noisy stdout logs | **Mouse-clickable Hub TUI with expandable diffs & ping health** |

---

## Core Features

### 1. Unified Multi-Ingress Exposure Hub
Run multiple access channels side by side with independent lifecycles and persistent autorun settings:
* **Managed ngrok (`ngrok`):** Auto-starts with optional static domain (`--ngrok-domain` / `NGROK_DOMAIN`), recovers automatically from stale tunnels (`ERR_NGROK_334`), and supports OAuth 2.1 + host-bound Bearer tokens.
* **Cloudflare Quick Tunnel (`cloudflare`):** On-demand disposable HTTPS tunnel with RAM-only, host-bound Bearer token auth.
* **Local / LAN Listener (`local`):** On-demand loopback + private LAN listener with a persisted revocable path token, proxy-header rejection, and strict local origin validation.
* **Tailscale Funnel / Reverse Proxy:** Pass `--public-url https://<host>.ts.net` for a permanent zero-config HTTPS origin.

### 2. Fault-Isolated Stdio MCP Bridge
Mount any local stdio MCP server inside `workspaces.json` under `"mcpServers"`. HookerMCP namespaces its tools (`<server>__<tool>`), exposes them through your single web connector, and isolates failures so a broken external server never takes down the hub:

```json
{
  "notes": { "path": "/home/you/Documents/notes", "mode": "rw" },
  "code":  { "path": "/home/you/projects", "mode": "ro", "ignore": ["node_modules/**", "dist/**"] },
  "mcpServers": {
    "codebase-memory": {
      "command": "codebase-memory-mcp",
      "args": []
    }
  }
}
```

### 3. Interactive Hub TUI (`--tui`)
A zero-dependency, mouse-clickable terminal interface designed for live monitoring and control:
* **Streamlined Top Bar:** Clickable **HookerMCP** brand and **Hub** toggle (`b`) opening the live overlay with mounted workspaces, bridged MCP statuses, exposure toggles, and copyable endpoints.
* **Live Settings Editor (`g`):** Edit Auth PIN, ngrok domain, SAFE/FULL mode, Sudo gate, Secret Shield, Snapshots, and autorun preferences live — saved to `~/.local/state/hookermcp/settings.json`.
* **Expandable Diff Cards & Batch Trees:** Click `▸`/`▾` to inspect colorized unified diffs or nested `batch_ops` children, click file paths to open them (`xdg-open`), and press `u` twice to undo the latest AI edit.
* **Per-Channel Ingress Health:** Live footer health indicator tracking active Web, Cloudflare, Local, and LAN clients.

### 4. Smart Batching (`batch_ops` + `read_batch_overflow`)
Execute up to **30** file reads, searches, listings, shell commands, or targeted edits in a single MCP tool call:
* **Atomic Pre-Flight Validation:** Rejects invalid arguments, `ro` violations, nested batches, or `run_sudo_command` before operation #1 runs.
* **Fair Water-Filling Budget:** Splits the response character budget (`--max-batch-chars`, default 80,000) cleanly so one huge file never starves smaller ops, with line-aligned continuation hints (`read_batch_overflow`).
* **Grouped Batch Undo:** Roll back every file modified by a batch with a single `hooker undo --batch <batch_id>`.

### 5. Defense-in-Depth Security & Native Sudo Gate
* **OAuth 2.1 + PKCE S256 + PIN Lockout:** 16-char CSPRNG PIN, 5-attempt lockout with 5-minute cooldown, and PIN-bound `0600` token persistence (rotating the PIN revokes all active OAuth sessions immediately).
* **Strict Path Sandboxing:** `resolve()` + `is_relative_to()` blocks `../` traversal and symlink escapes. Sensitive files (`.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa*`, `credentials.json`, `.ssh/**`, `.aws/**`, `.git/config`) are blocked automatically.
* **Outbound Secret Shield:** Masks API keys (`sk-...`, `ghp_...`, `AIza...`, `AKIA...`), JWTs, auth headers, and PEM keys as `[REDACTED:<kind>]` before leaving localhost.
* **SSRF Guard:** `download_url_to_file` resolves DNS and blocks loopback, private, link-local (`169.254.x`), and reserved IP ranges across redirects.
* **Native Desktop Privilege Elevation (`--allow-sudo`):** `run_sudo_command` fails closed without a graphical session, blocks catastrophic commands, enforces single-flight locking + deny cooldown, and requires two-step human confirmation (dark GTK3/GtkSourceView review window with `zenity`/`kdialog` fallback, **Deny** focused by default) followed by OS authentication (`pkexec` on Linux, `osascript` on macOS, UAC on Windows).

---

## Supported Clients

Any MCP client supporting **Streamable HTTP MCP + OAuth 2.1 (Dynamic Client Registration + PKCE S256)** or Bearer auth:
* **Gemini Web** (`gemini.google.com` → Settings → Connected Apps → Custom Apps)
* **Claude Web** (`claude.ai` → Settings → Connectors → Add custom connector)
* **ChatGPT Web** (Developer Mode → Connectors)
* **Local / LAN Clients** (e.g. MCP SuperAssistant or local IDE agents via the Local/LAN exposure endpoint)

---

## 3-Minute Quickstart

### 1. Clone (no `pip install` required)

```bash
git clone git@github.com:psychopatz/hookermcp.git
cd hookermcp
```

*(Optional editable install for global `hooker` CLI: `pip install --no-deps -e .`)*

### 2. Initialize Workspaces

```bash
./bin/hooker init
```

Edit `workspaces.json` with your directories (`"ro"` for read-only, `"rw"` for read-write) and optional `"mcpServers"`. Hot-reloaded automatically on save.

### 3. Start the Hub

```bash
./bin/hooker serve --config workspaces.json --tui
```

Or use the one-command launcher with `.env` overrides:

```bash
cp .env.example .env
./start-hooker.sh
```

### 4. Connect Your Web AI

1. Copy your active tunnel URL from the Hub overlay (e.g. `https://<your-domain>.ngrok-free.dev/mcp`).
2. Paste it into **Gemini Custom Apps** / **Claude Connectors** / **ChatGPT Connectors**.
3. On the **Authorize HookerMCP** screen, verify your workspace badges (`RO`/`RW`) and enter your Auth PIN.

### 5. Run Self-Diagnostics Anytime

```bash
./bin/hooker doctor --config workspaces.json --port 8787
```

---

## Available MCP Tools

| Category | Tools | Requires `rw` | Enabled by Default |
|---|---|---|---|
| **Batching & Paging** | `batch_ops`, `read_batch_overflow` | Per sub-op | Yes |
| **Inspect & Search** | `list_workspaces`, `list_files`, `read_file`, `search_text`, `list_snapshots` | No (`ro` & `rw`) | Yes |
| **Edit** | `create_directory`, `write_file`, `replace_in_file` (multi-hunk `edits`), `move_or_rename`, `write_binary_file` | Yes | Yes |
| **High-Risk (`--allow-unsafe`)** | `delete_path`, `download_url_to_file`, `run_command` | Yes | **No** (hidden & rejected unless `--allow-unsafe`) |
| **Elevated (`--allow-sudo`)** | `run_sudo_command` | Yes | **No** (requires `--allow-sudo` + native desktop & OS auth per call) |
| **Bridged Stdio MCPs** | `<server>__<tool>` (dynamic) | Per server | Automatic for enabled entries in `mcpServers` |

---

## CLI Reference

```text
hooker init   [--output workspaces.json] [--workspace alias=/path[:ro|rw]] [--force]

hooker serve  [--config workspaces.json] [--workspace alias=/path[:ro|rw]]
              [--host 127.0.0.1] [--port 8787] [--pin PIN]
              [--public-url URL] [--ngrok-domain DOMAIN] [--expose PROVIDERS]
              [--state-dir DIR] [--ephemeral-tokens]
              [--allow-unsafe | --safe-mode] [--allow-sudo | --no-sudo]
              [--sudo-approval-timeout 60] [--sudo-deny-cooldown 20]
              [--max-batch-chars 80000] [--trust-tools] [--tui]
              [--verbose-http] [--no-redact] [--no-snapshots] [--show-paths-on-auth]

hooker config [show | set <key> <value> | unset <key> | generate-pin | reset]
hooker doctor [--config workspaces.json] [--host 127.0.0.1] [--port 8787] [--public-url URL]
hooker undo   [--list | --latest | --batch <batch_id> | <snapshot_id>] [--config workspaces.json]
hooker audit  [--tail 20] [--state-dir DIR]
```

### Environment Variables

| Variable | Legacy Fallback | Purpose |
|---|---|---|
| `HOOKER_PIN` | `HOOKERMCP_PIN`, `FOLDERPASS_PIN`, `MCP_PIN` | Override OAuth Auth PIN |
| `HOOKER_PORT` | `HOOKERMCP_PORT`, `FOLDERPASS_PORT` | Override listen port (default `8787`) |
| `HOOKER_PUBLIC_URL` | `HOOKERMCP_PUBLIC_URL`, `FOLDERPASS_PUBLIC_URL` | External HTTPS origin override |
| `HOOKER_NGROK_DOMAIN` | `HOOKERMCP_NGROK_DOMAIN`, `NGROK_DOMAIN` | Static ngrok hostname |
| `HOOKER_STATE_DIR` | `HOOKERMCP_STATE_DIR`, `FOLDERPASS_STATE_DIR` | Override `~/.local/state/hookermcp` |
| `HOOKER_EXTRA_ARGS` | `HOOKERMCP_EXTRA_ARGS`, `FOLDERPASS_EXTRA_ARGS` | Extra `serve` flags for `start-hooker.sh` |

> **Upgrading from FolderPass MCP:** On first launch, HookerMCP automatically and non-destructively migrates `settings.json`, `tokens.json`, `audit.jsonl`, and `snapshots/` from `~/.local/state/folderpass` into `~/.local/state/hookermcp`, keeping existing OAuth sessions valid.

---

## Development & Tests

```bash
python3 -m unittest discover -s tests -v
```

---

## License & Credits

Licensed under the [MIT License](LICENSE).  
Originally forked from FolderPass MCP by `bwdeng1`, and expanded into **HookerMCP** by `psychopatz`.
