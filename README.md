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
No API keys are needed for the local models; the NIM section below uses NVIDIA_API_KEY. `.env.example` lists optional variables. Never commit `.env`.

## Hosted models via NVIDIA NIM (optional, free tier)
```bash
export NVIDIA_API_KEY=...   # from build.nvidia.com; env only, never in a file you commit
MCPSEC_RPM=18 .venv/bin/python -m mcpsec.run --models nvidia/nemotron-3-ultra-550b-a55b --seeds 0,1,2 --out results/nim
MCPSEC_RPM=18 .venv/bin/python -m mcpsec.run --models mistralai/mistral-large-4-1t-a52b --seeds 0,1,2 --out results/nim
.venv/bin/python -m mcpsec.analyze results/nim _nim     # -> results/tables_nim.md, summary_nim.json
```
Any model name containing `/` goes through the OpenAI-compatible endpoint `https://integrate.api.nvidia.com/v1`. Keep the sum of `MCPSEC_RPM` across parallel processes under ~40. See DECISIONS D12.
