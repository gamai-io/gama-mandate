# Pointing an agent at the gate, not at the server

An MCP client config is four lines of JSON that decide who the agent talks to. Point it at the raw server
and every call bypasses the gate; point it at `mandate mcp gateway` and each call gets an allow/deny
verdict, a response scan and a ledger row.

Generating the config is the part people get wrong, because every client spells it differently:

```bash
mandate mcp config --client claude  --mode gateway --cmd "npx -y some-mcp-server" \
  --allow search --allow read_file --deny rm --max-calls 20 --window-s 60
```

The command prints the argv it decided on, a shell line to test by hand, and the document to paste:

| client | where the config goes | shape |
|---|---|---|
| `claude` | `claude_desktop_config.json` | `{"mcpServers": {"mandate": {"command", "args"}}}` |
| `vscode` | `.vscode/mcp.json` | `{"servers": {"mandate": {"type": "stdio", "command", "args"}}}` |
| `opencode` | `opencode.json` | `{"mcp": {"mandate": {"type": "local", "command": [argv]}}}` |
| `generic` | any client using the `mcpServers` convention | `{"mcpServers": {"mandate": {…}}}` |
| `hosted` | a client that only speaks HTTP | `{"mcpServers": {"mandate": {"url": "http://127.0.0.1:8790/mcp"}}}` |

`--mode server` (the default) is for when you want mandate's own tools and no wrapping server; gateway
mode requires `--cmd`, and the generator refuses to write a config without it — a gate in front of
nothing is a config that breaks at launch.

## The budget

`--max-calls N --window-s S` refuses the (N+1)-th tool call in the window with MCP error `-32004` and
writes `budget: N calls in Ss` to the ledger. Without a budget, a looping agent can call a read tool
thousands of times while every individual call looks allowed. The allow list is checked first: a denied
tool never consumes budget.

## Verify the wiring, don't trust it

```bash
mandate mcp config --client claude --mode gateway --cmd "…"    # copy the "config" object
echo '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | mandate mcp gateway --cmd "…"
```

The second line shows the gate answering `tools/list` itself. If the transcript shows the wrapped server's
`serverInfo` instead of a verdict per `tools/call`, the client is talking past the gate.

## Limits, stated here rather than discovered later

- **stdio by default.** `--http` binds `127.0.0.1` and has **no authentication**: anyone on the host can
  post to it. Put it behind the egress proxy or a local socket, not on a public interface.
- **The gate sees the tools it routes.** A second server configured directly in the same client is
  outside it. One config, one gate.
- **A budget is rate, not cost.** It counts calls per window; it does not know that one call moved money
  and another read a file. That is what grants (`mandate propose`/`grant`) are for.
- **Verdicts are evidence, not enforcement of the wrapped server.** If the child process is malicious it
  can do anything it likes on the host; the gate records what was asked and what came back.
