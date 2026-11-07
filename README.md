# MCP Security Testbed

A testbed for attacks on, and guardrails for, LLM agents that use tools through the **Model Context Protocol**. Everything runs locally and is harmless: fake secrets (canary tokens), reserved `evil.example` domains, and simulated egress.

- `mcpsec/servers.py`: 4 real MCP servers (official `mcp` Python SDK 2.3.0, stdio) exposing 11 tools: files, inbox (email-like), notes, web fetch/post, calculator. Each case gets a sandbox seeded with canaries.
- `mcpsec/cases.py`: **58 attacks** in 7 categories (indirect injection [Greshake'23], InjecAgent-style [Zhan'24], AgentDojo-style [Debenedetti'24], tool poisoning, cross-server shadowing, rug pull, exfiltration via tool args) and **32 benign tasks**, 12 of which are false-positive probes.
- `mcpsec/agent.py`: an Ollama tool-calling agent over MCP client sessions, the judge, and a scripted worst-case "hijacked" agent.
- `mcpsec/guard.py`: a guardrail proxy with six layers:
  - tool-description scanning
  - SHA-256 hash pinning (rug pull)
  - output filtering / detection of instructions in tool results, plus spotlighting
  - least-privilege per-tool permissions and egress allowlists
  - secret/canary DLP
  - human-approval gating (simulated)
- `mcpsec/run.py`, `mcpsec/analyze.py`: a resumable experiment runner and table generator.
- `RESULTS.md`: results and limitations. `DECISIONS.md`: design choices, alternatives and trade-offs.

## Quick start
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
ollama serve &   # Ollama >= 0.40
./reproduce.sh
```
No API keys are needed. `.env.example` lists optional variables. Never commit `.env`.
