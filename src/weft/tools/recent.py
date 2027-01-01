"""``weft_recent``: what came into the vault lately?

Why a tool, not a prompt: listing by date is deterministic. What to make of
the list, such as a weekly review, is judgment and stays with the agent.
"""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime
from typing import Annotated, Any

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations
from pydantic import Field

from weft.recent import DEFAULT_DAYS, DEFAULT_LIMIT, recent_notes
from weft.vault import Vault

MAX_DAYS = 365
MAX_LIMIT = 100


def register(mcp: MCPServer, vault: Vault) -> None:
    """Register the ``weft_recent`` tool on ``mcp``."""

    @mcp.tool(name="weft_recent", annotations=ToolAnnotations(readOnlyHint=True))
    def weft_recent(
        days: Annotated[
            int, Field(ge=1, le=MAX_DAYS, description="How many days back to look.")
        ] = DEFAULT_DAYS,
        limit: Annotated[
            int, Field(ge=1, le=MAX_LIMIT, description="Maximum number of notes.")
        ] = DEFAULT_LIMIT,
    ) -> list[dict[str, Any]]:
        """List the vault's newest notes, for "what did I capture this week?".

        Newest first, each with its path, title, date and source_type.
        dated_by is "created" when the note says when it was created, and
        "modified" when only the file's last change is known. Read the ones
        that matter with weft_read_note. Results are scrubbed.
        """
        now = datetime.now().astimezone()
        return [asdict(note) for note in recent_notes(vault, now=now, days=days, limit=limit)]
