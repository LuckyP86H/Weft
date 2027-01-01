"""Composition root: the one place that wires the layers together.

    config  -> says where the vault is        (cli.py calls it)
    vault   -> safe access to that directory
    tools   -> thin MCP adapters over vault/domain code
    server  -> this file: builds the MCPServer and hands it a Vault

The vault is passed in explicitly rather than read from a global, so tests can
build a server over a temp directory and nothing depends on import order.

stdio rule: stdout carries the JSON-RPC stream. Never ``print()`` in the
server; log to stderr.
"""

from __future__ import annotations

import difflib
import logging
import re
import traceback
from typing import Any

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError, UnexpectedToolError
from mcp.types import CallToolResult, InputRequiredResult, Tool
from pydantic import ValidationError

from weft import __version__
from weft.capture import INBOX_DIR
from weft.tools import register_all
from weft.tools.conventions import CONVENTIONS_URI
from weft.vault import Vault

logger = logging.getLogger(__name__)


class StrictServer(MCPServer):
    """An MCPServer that refuses unknown arguments and never repeats argument values.

    The SDK drops arguments a tool does not declare, so a mistyped ``dry_run``
    would write a real note. Its validation errors and crash logs also quote
    what was sent, which may be the very secret Weft is there to hide.

    This overrides two public methods instead of using the SDK's middleware
    hook, because middleware only sees a validation error as finished text.
    """

    async def list_tools(self) -> list[Tool]:
        """Every tool, with a schema that says no other arguments are accepted."""
        return [
            tool.model_copy(
                update={"input_schema": {**tool.input_schema, "additionalProperties": False}}
            )
            for tool in await super().list_tools()
        ]

    async def call_tool(
        self, name: str, arguments: dict[str, Any], context: Context | None = None
    ) -> CallToolResult | InputRequiredResult:
        """Run a tool; errors name the arguments at fault, never their values."""
        tools = await self.list_tools()
        if name not in {tool.name for tool in tools}:
            # The name that was sent is not repeated: a client that can send
            # a secret as a tool name must not get it echoed into a log.
            raise ToolError(
                "unknown tool. Valid tools: " + ", ".join(sorted(t.name for t in tools))
            )
        prefix = f"Error executing tool {name}"
        for tool in tools:
            if tool.name == name:
                valid = list(tool.input_schema.get("properties", {}))
                if unknown := [arg for arg in arguments if arg not in valid]:
                    # Name a mistyped argument only when it plainly is one: a
                    # plain lowercase word, or close to a valid name. Anything
                    # else could be a value sent in the wrong place, and
                    # echoing it would put it in the reply and the log.
                    shown = [
                        arg
                        for arg in unknown
                        if re.fullmatch(r"[a-z_]{1,30}", arg)
                        or (
                            re.fullmatch(r"[a-z_][a-z0-9_]{0,40}", arg)
                            and difflib.get_close_matches(arg, valid, n=1, cutoff=0.6)
                        )
                    ]
                    named = f" {', '.join(map(repr, shown))}" if shown else ""
                    raise ToolError(
                        f"{prefix}: unknown argument{named}. "
                        f"Valid arguments: {', '.join(valid) or 'none'}"
                    )
        try:
            return await super().call_tool(name, arguments, context)
        except UnexpectedToolError as exc:
            # The exception's own text may quote an argument (an OSError names
            # the path), so only its type and the code it came from are logged.
            crash = exc.__cause__ or exc
            frames = "".join(traceback.format_tb(crash.__traceback__))
            logger.error("Tool %s crashed: %s\n%s", name, type(crash).__name__, frames)
            raise ToolError(prefix) from None
        except ToolError as exc:
            if not isinstance(exc.__cause__, ValidationError):
                raise
            problems = "; ".join(
                f"{'.'.join(map(str, err['loc']))}: {err['msg']}"
                for err in exc.__cause__.errors(include_input=False, include_url=False)
            )
            raise ToolError(f"{prefix}: {problems}") from None


def instructions(vault: Vault) -> str:
    """What the agent is told about Weft when it connects."""
    text = (
        "Weft files and finds notes in the user's local Obsidian vault. "
        "It runs deterministic operations only; judgment stays with you."
    )
    if vault.conventions_path is not None:
        text += (
            f" This vault documents its conventions in its AGENTS.md, available as the "
            f"{CONVENTIONS_URI} resource. Read it before capturing, and fill "
            "weft_capture's note_type, domain, hub, summary and tags to match it."
        )
    return text


def build_server(vault: Vault, *, inbox_dir: str = INBOX_DIR) -> MCPServer:
    """Assemble the Weft MCP server, bound to ``vault``, capturing into ``inbox_dir``."""
    mcp = StrictServer(
        name="weft",
        version=__version__,
        instructions=instructions(vault),
        # At INFO the SDK logs the text of every tool error, and ours name the
        # hub, tag or note path that was asked for.
        log_level="WARNING",
    )
    register_all(mcp, vault, inbox_dir=inbox_dir)
    return mcp
