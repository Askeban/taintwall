# Quickstart: Remote MCP Server (Streamable HTTP & Legacy SSE)

Protect any third-party or internal Remote MCP server with SHA-256 pinning, Day-0 poisoning protection, and F01 opaque handles:

```bash
export MCP_ENDPOINT="http://127.0.0.1:8080/s/sess_mcp_01/mcp/web_fetch"
taintwall serve --config src/taintwall.example.yaml --mode enforce --preset medium
```

- Supports both Streamable HTTP (`POST /s/<sid>/mcp/<server>`) and Legacy HTTP+SSE (`GET /s/<sid>/mcp/<server>/sse` with F09 same-origin endpoint rewrite & SSRF blocking).
- Omitting `trust_zone` in `taintwall.yaml` fails closed to `third-party` (`min_sink = external-egress`).
