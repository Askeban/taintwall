# Quickstart: Anthropic SDK (2-Line Drop-In)

Point any unmodified Anthropic Messages API client at Taintwall:

```bash
export ANTHROPIC_BASE_URL="http://127.0.0.1:8080/s/sess_anthropic_01/llm/anthropic"
taintwall serve --config src/taintwall.example.yaml --mode enforce --preset medium
```

- Preserves Anthropic SSE streaming (`content_block_delta`) and protects against HTTP 400 errors on stripped historical `tool_use` tools via neutered disabled stubs (F08).
