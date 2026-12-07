# Quickstart: OpenAI SDK (2-Line Drop-In)

Point any unmodified OpenAI Python/TypeScript/Go client at Taintwall:

```bash
export OPENAI_BASE_URL="http://127.0.0.1:8080/s/sess_openai_01/llm/openai/v1"
taintwall serve --config src/taintwall.example.yaml --mode enforce --preset medium
```

- Zero SDK code changes; SSE streaming (`FlushInterval: -1`) and `tools[]` Dual Enforcement work out of the box.
- Use `/s/<parent>~<child>/llm/openai/v1` to propagate taint across sub-agent calls.
