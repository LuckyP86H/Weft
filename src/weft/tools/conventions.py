"""``weft://conventions``: the vault's own rules for agents (its AGENTS.md).

Why a resource, not a tool: it *shows* something rather than doing
something. It is fixed context the agent (or the user, in clients where
resources are attached by hand) reads before acting, so that a note Weft
files follows the same frontmatter, folders and hubs as the rest of the
vault. Weft does not interpret the rules; choosing a domain or hub from them
is judgment, so it stays with the agent.

The text is scrubbed on the way out, like search snippets: it is handed to
the agent and on to its model provider.
"""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ResourceError

from weft.reading import read_conventions
from weft.vault import CONVENTIONS_FILE, Vault

CONVENTIONS_URI = "weft://conventions"


def register(mcp: MCPServer, vault: Vault) -> None:
    """Register the conventions resource on ``mcp`` if the vault has an AGENTS.md."""
    if vault.conventions_path is None:
        return

    @mcp.resource(
        CONVENTIONS_URI,
        name="vault_conventions",
        title=f"Vault conventions ({CONVENTIONS_FILE})",
        description=(
            "The vault's rules for agents: note anatomy, frontmatter fields, "
            "folders and hubs. Read before capturing."
        ),
        mime_type="text/markdown",
    )
    def vault_conventions() -> str:
        # Read fresh on every request, so edits show up without a restart.
        text = read_conventions(vault)
        if text is None:
            raise ResourceError(f"{CONVENTIONS_FILE} is gone, unreadable or too large.")
        return text
