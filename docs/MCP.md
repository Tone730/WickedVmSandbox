# Using sandbox-lab from Claude Desktop / Claude Code (MCP)

`lab.py mcp-server` runs this project as a [Model Context
Protocol](https://modelcontextprotocol.io/) stdio server, so an MCP-speaking
client -- Claude Desktop, Claude Code, or any other MCP client -- can read
this lab's status, triage files, and check isolation posture directly,
instead of you copy-pasting command output back and forth.

## Security boundary -- read this first

This server **never** exposes `create` / `start` / `stop` / `restore` /
`snapshot` / `destroy` / `transfer-in` / `cape-submit` as tools, with or
without any flag. An MCP client is, from this project's point of view, an
untrusted caller -- it might be driven by a prompt-injected document, a
runaway agent loop, or just a mistake -- the same caution this project
applies to a malware sample itself. Handing that caller the power to spin
up, destroy, or push files into a VM would undo a good chunk of what the
rest of this project is for.

By default, **every tool is read-only**: it reports on existing state and
changes nothing. `--allow-actions` adds exactly two tools, both
deliberately one-directional:

| Tool | What it can do | What it can never do |
|---|---|---|
| `lab_panic` | Force-poweroff every lab VM, immediately | Start, create, or destroy a VM |
| `lab_quarantine_file` | Move a file into a read-only quarantine folder | Move a file into a VM |

Everything that creates, destroys, starts a VM, or moves a file *into* one
stays CLI-only -- you run `lab.py create` / `transfer-in` / `cape-submit`
yourself, by hand. This is a narrower surface than the CLI **on purpose**,
not an oversight.

## Available tools (read-only, always on)

| Tool | What it does |
|---|---|
| `lab_status` | One-screen live status: VMs, config, isolation posture |
| `lab_list_vms` | List this lab's VM names |
| `lab_verify_isolation` | Report each VM's recorded data-channel/network-risk posture |
| `lab_doctor` | Same checks as `lab.py doctor` |
| `lab_network_profiles` | List network egress profiles and their risk level |
| `lab_audit_tail` | Show recent audit-log entries (secrets already scrubbed) |
| `lab_triage_file` | Static triage of a file under the file allowlist root (below): type, entropy, hashes, PE overview, optional VirusTotal hash lookup |

## File-path allowlist

`lab_triage_file` and `lab_quarantine_file` only touch files under an
allowlist root — by default the lab root (the repo directory, the same
tree `quarantine/` and `logs/` live in). The operator can point it
elsewhere with the `SANDBOX_LAB_MCP_FILE_ROOT` environment variable in
the **server process's** environment (which the MCP client does not
control); use the OS path separator (`:` on Linux/macOS, `;` on
Windows) to allow several roots. Paths are resolved, symlinks
included, before the check — so a symlink inside the root pointing
outside it is refused, as is any path outside the root. Relative paths
resolve against the (first) allowlist root, not the working directory.
To let triage reach a downloads folder, for example, set it in the
client config's `env` block:

```json
      "env": { "SANDBOX_LAB_MCP_FILE_ROOT": "/absolute/path/to/downloads" }
```

`lab_quarantine_file` **moves** the file by default
(`keep_original` defaults to `false`; pass `true` to copy instead) and
writes an audit-log entry, same as the CLI path. Boolean arguments are
strict — the string `"false"` is an error, never truthy.

## Protocol hardening

Malformed JSON-RPC gets a proper error response (`-32700` parse error /
`-32600` invalid request) instead of crashing the server, and input
lines are length-capped. Action tools (`lab_panic`,
`lab_quarantine_file`) refuse JSON-RPC **notifications** (requests with
no `id`): a fire-and-forget message must never trigger a state-changing
action whose result nobody will see.

## Setup

### Claude Desktop

Add to your `claude_desktop_config.json` (Settings -> Developer -> Edit
Config):

```json
{
  "mcpServers": {
    "sandbox-lab": {
      "command": "python3",
      "args": ["/absolute/path/to/sandbox-lab/lab.py", "mcp-server"]
    }
  }
}
```

Restart Claude Desktop. The tools above will show up as available to Claude
in any conversation.

To also allow the panic/quarantine tools:

```json
      "args": ["/absolute/path/to/sandbox-lab/lab.py", "mcp-server", "--allow-actions"]
```

### Claude Code

```sh
claude mcp add sandbox-lab -- python3 /absolute/path/to/sandbox-lab/lab.py mcp-server
```

### Any other MCP client

Point it at `python3 lab.py mcp-server` (or with `--allow-actions`) as a
stdio server. It speaks plain JSON-RPC 2.0, newline-delimited, over
stdin/stdout -- no special transport needed.

## Notes

- `lab_status` and `lab_list_vms` need VirtualBox/VBoxManage installed and
  working, same as the CLI commands they mirror; the rest (`lab_verify_isolation`,
  `lab_network_profiles`, `lab_triage_file`) work with no VirtualBox install
  at all, so the server starts and answers useful questions even before
  you've set up a base VM.
- `lab.py mcp-server` is not listed in the interactive `lab.py menu` --
  it's meant to be launched by an MCP client's own config (above), not
  picked from a numbered list, since once it starts it blocks on stdin
  until the client disconnects.
- Nothing this server does is logged any differently than the CLI commands
  it wraps -- `lab_panic` and `lab_quarantine_file` write the same audit-log
  entries `lab.py panic` / `lab.py quarantine` would.
