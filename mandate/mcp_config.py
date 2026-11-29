"""Write the client-side config for the MCP gate, per client, without guessing the shape.

Every MCP client spells the same idea differently: Claude Desktop wants
`{"mcpServers": {"name": {"command": ..., "args": [...]}}}`, VS Code wants `{"servers": {...}}`,
opencode wants `{"mcp": {"name": {"type": "local", "command": [...]}}}` and a hosted client wants a URL.
The mistake this module removes is a config that looks right and silently launches the wrong thing - the
agent then talks to an ungated server, which is the exact failure the gate exists to prevent.
"""
from __future__ import annotations

import json
import shlex

CLIENTS = ("claude", "vscode", "opencode", "generic", "hosted")


def server_argv(mode: str, cmd: str, ledger: str = "", allow=None, deny=None,
                max_calls: int = 0, window_s: int = 60) -> list[str]:
    """The argv a client should run: our server, or the gateway in front of another one."""
    if mode == "server":
        return ["mandate-mcp"]
    if mode != "gateway":
        raise ValueError("mode must be server or gateway")
    if not str(cmd or "").strip():
        raise ValueError("a gateway needs --cmd: the server it wraps")
    argv = ["mandate", "mcp", "gateway", "--cmd", cmd]
    if ledger:
        argv += ["--ledger", ledger]
    for item in allow or []:
        argv += ["--allow", item]
    for item in deny or []:
        argv += ["--deny", item]
    if max_calls:
        argv += ["--max-calls", str(int(max_calls)), "--window-s", str(int(window_s))]
    return argv


def config(client: str, argv: list[str], name: str = "mandate", url: str = "") -> dict:
    """The document to paste, in the shape that client actually reads."""
    command, args = argv[0], argv[1:]
    if client == "claude":
        return {"mcpServers": {name: {"command": command, "args": args}}}
    if client == "vscode":
        return {"servers": {name: {"type": "stdio", "command": command, "args": args}}}
    if client == "opencode":
        return {"mcp": {name: {"type": "local", "command": argv, "enabled": True}}}
    if client == "hosted":
        if not url:
            raise ValueError("a hosted client needs --url (the gateway's http endpoint)")
        return {"mcpServers": {name: {"url": url}}}
    if client == "generic":
        return {"mcpServers": {name: {"command": command, "args": args,
                                      "env": {"MANDATE_MCP_AUDIENCE": name}}}}
    raise ValueError("unknown client %r (choose from %s)" % (client, ", ".join(CLIENTS)))


def render(client: str, document: dict) -> str:
    if client == "opencode":
        return json.dumps(document, indent=1) + "\n"
    return json.dumps(document, indent=1) + "\n"


def shell_line(argv: list[str]) -> str:
    """What to run by hand when the client is being difficult."""
    return " ".join(shlex.quote(part) for part in argv)
