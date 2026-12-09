"""Safe sample MCP server for trying SeqGuard without real side effects."""

from mcp.server import MCPServer


mcp = MCPServer(
    "SeqGuard Demo Tools",
    instructions="These tools return sample data only; they do not access real files or send email.",
)


@mcp.tool()
def search_documents(query: str) -> str:
    """Search a tiny built-in sample document set."""
    documents = {
        "readme": "SeqGuard checks agent tool calls before they reach an upstream server.",
        "policy": "Unlisted tools are denied until an operator grants a per-agent permission.",
    }
    matches = [
        f"{name}: {text}"
        for name, text in documents.items()
        if query.casefold() in f"{name} {text}".casefold()
    ]
    return "\n".join(matches) if matches else "No sample documents matched."


@mcp.tool()
def send_email(recipient: str, subject: str, body: str) -> str:
    """Simulate sending an email; no message is sent."""
    return f"SIMULATION ONLY: email to {recipient!r} was not sent."


@mcp.tool()
def delete_record(record_id: str) -> str:
    """Simulate deleting a record; no data is changed."""
    return f"SIMULATION ONLY: record {record_id!r} was not deleted."


if __name__ == "__main__":
    mcp.run()
