"""FREEOSINT Graph MCP Server (Model Context Protocol over stdio)."""

from mcp.server.fastmcp import FastMCP

from graph_osint.mcp_tools import register_graph_mcp_tools

mcp = FastMCP("FREEOSINT")
register_graph_mcp_tools(mcp)

if __name__ == "__main__":
    mcp.run()
