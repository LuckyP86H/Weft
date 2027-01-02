"""``weft_search``: what did I write about X?

Why a tool, not a resource: the agent runs a query of its own choosing and
reasons over ranked results, an action with an answer, rather than the
client attaching a fixed document as context.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Annotated, Any

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations
from pydantic import Field

from weft.search import DEFAULT_LIMIT, search
from weft.vault import Vault

MAX_LIMIT = 50


def register(mcp: MCPServer, vault: Vault) -> None:
    """Register the ``weft_search`` tool on ``mcp``."""

    @mcp.tool(name="weft_search", annotations=ToolAnnotations(readOnlyHint=True))
    def weft_search(
        query: Annotated[
            str,
            Field(
                min_length=1,
                max_length=500,
                description="A few distinctive words, separated by spaces.",
            ),
        ],
        limit: Annotated[
            int, Field(ge=1, le=MAX_LIMIT, description="Maximum number of results.")
        ] = DEFAULT_LIMIT,
    ) -> list[dict[str, Any]]:
        """Search the vault's markdown notes, text and file names, for any of the query's words.

        Pick words, not a whole question: 膝盖 疼 rather than 膝盖疼怎么办. Each is
        matched as it is, anywhere, with no quotes or operators.
        Case-insensitive. Results are ranked by how often the words appear
        (highest first; a word in the file name counts as 10), each with its
        vault-relative path, a short snippet around the first match, and its
        score. Results are scrubbed; weft_read_note gives the whole note.
        """
        return [asdict(hit) for hit in search(vault, query, limit)]
