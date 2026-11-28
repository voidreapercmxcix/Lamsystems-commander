# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Voidreaper2026 / LamSystems
"""Entry point — `python -m lamsystems_commander` and the console script."""

from lamsystems_commander.server import mcp


def main() -> None:
    """Run the MCP server over stdio (default transport for local clients)."""
    mcp.run()


if __name__ == "__main__":
    main()
