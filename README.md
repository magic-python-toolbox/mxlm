# `mxlm`: Language Model Utils

## ▮ Features
- [chat_api](mxlm/chat_api.py): A simple object-oriented wrapper for the OpenAI chat API.
    - Supports caching chat requests to avoid starting over in case of errors.
    - Supports [api_protocols](mxlm/api_protocols) `"openai_responses" | "anthropic_messages" | "gemini_generate_content"`, and trajectory rollout by `return_traj=True`.
    - Supports `continue_final_message=True` for assistant prefill; with `response_template`, also continues structured reasoning and tool calls (partial message).
- [agent_session](mxlm/agent_session.py): `AgentSession(chat_api, trajectory)` runs the agentic loop over a pure-data trajectory with MCP tools (HTTP and stdio), approval and external tool results.
- [response_templates](mxlm/response_templates): Response Template `apply`/`parse` between structured assistant messages and model response text(chat mark language), including partial reasoning, content and tool calls.

## ▮ Usage
```bash
pip install mxlm
```

The `__main__` section at the bottom of the source code provides usage instructions and example code.
