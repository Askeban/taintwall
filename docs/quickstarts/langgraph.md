# Quickstart: LangGraph + MCP (2-Line Drop-In)

Route both LLM and Remote MCP traffic through one shared session ID (`/s/<sid>/`):

```bash
export OPENAI_BASE_URL="http://127.0.0.1:8080/s/sess_langgraph_01/llm/openai/v1"
export MCP_SERVER_URL="http://127.0.0.1:8080/s/sess_langgraph_01/mcp/github"
```

1. Record clean traffic: `taintwall observe --config taintwall.yaml`
2. Synthesize pinned policy + Preset Impact Preview: `taintwall propose --db taintwall.db --out taintwall.pinned.yaml`
3. Enforce: `taintwall serve --config taintwall.pinned.yaml --mode enforce --preset medium`
