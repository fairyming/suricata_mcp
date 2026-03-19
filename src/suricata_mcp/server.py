"""MCP server for Suricata rule validation and testing."""

import asyncio
import logging

from mcp.server import Server
from mcp.server.stdio import stdio_server

from .suricata_executor import SuricataExecutor
from .tools import get_tools, handle_tool_call

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# Create server instance
server = Server("suricata-mcp")
executor: SuricataExecutor | None = None


@server.list_tools()
async def list_tools():
    """Return list of available tools."""
    return get_tools()


@server.call_tool()
async def call_tool(name: str, arguments: dict):
    """Handle tool call."""
    global executor
    if executor is None:
        executor = SuricataExecutor()
    return await handle_tool_call(executor, name, arguments)


async def run_server():
    """Run the MCP server."""
    global executor

    # Initialize suricata executor
    try:
        executor = SuricataExecutor()
        version = await executor.check_suricata_version()
        logger.info(f"Using suricata: {version}")
    except Exception as e:
        logger.error(f"Failed to initialize suricata executor: {e}")
        raise

    # Run server
    async with stdio_server() as (read_stream, write_stream):
        await server.run(
            read_stream,
            write_stream,
            server.create_initialization_options(),
        )


def main():
    """Main entry point."""
    asyncio.run(run_server())


if __name__ == "__main__":
    main()
