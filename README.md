<div align="center">
   <img src=".github/assets/logo.png" alt="Logo" width="300">
   <h1>FREEOSINT</h1>
   <p>A new AI-powered OSINT tool for open-source intelligence investigations.</p>
</div>

---

## About FREEOSINT

FREEOSINT is an AI-powered OSINT tool built for open-source intelligence research and investigations. It helps you gather, analyze, and document findings using LLMs, Tor routing, web scraping, and structured investigation reporting.

This is **FREEOSINT** — not Robin. It is its own independent tool with its own configuration, models, and workflow.

---

## Features

- **AI-powered analysis** — LLM-driven query refinement, result filtering, and investigation summaries
- **Tor integration** — Route searches and scrapes through Tor for dark web and onion access
- **Multi-model support** — OpenAI, Claude, Gemini, Mistral, OpenRouter, Ollama, or any OpenAI-compatible API provider
- **Web UI** — Streamlit-based interface for interactive investigations
- **MCP support** — Run as an MCP server from any MCP-capable agent
- **Conversational follow-ups** — Ask follow-up questions about past investigations without re-running searches
- **One-click pivots** — Suggested follow-up queries surfaced from findings
- **Docker-ready** — Clean, isolated deployment with Docker

---

## ⚠️ Disclaimer

> This tool is intended for educational and lawful investigative purposes only. Accessing or interacting with certain content may be illegal depending on your jurisdiction. The author is not responsible for any misuse of this tool or the data gathered using it.
>
> Use responsibly and at your own risk. Ensure you comply with all relevant laws and institutional policies before conducting OSINT investigations.

---

## Installation

### Prerequisites

Tor is required for dark web searches:

```bash
sudo apt install tor        # Linux / WSL
brew install tor           # macOS
```

Confirm Tor is running before starting FREEOSINT.

### API keys

Create a `.env` file with at least one API key:

```bash
cp .env.example .env
# Edit .env and add your key
```

Supported keys: `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GOOGLE_API_KEY`, `MISTRAL_API_KEY`, `OPENROUTER_API_KEY`, or `CUSTOM_API_KEY` for any OpenAI-compatible provider.

For Ollama, no key is needed — it defaults to `http://host.docker.internal:11434`.

### Docker (recommended)

```bash
docker run --rm \
   -v "$(pwd)/.env:/app/.env" \
   --add-host=host.docker.internal:host-gateway \
   -p 8501:8501 \
   freeosint:latest
```

Build your own image:

```bash
docker build -t freeosint .
```

Open `http://localhost:8501` in your browser.

---

## Configuration

Edit `.env` to set your API key, base URL, and model:

```
CUSTOM_API_BASE_URL=https://integrate.api.nvidia.com/v1
CUSTOM_API_KEY=your-key-here
CUSTOM_API_MODEL=meta/llama-3.3-70b-instruct
```

For more options see `.env.example`.

---

## MCP Server

FREEOSINT can run as an MCP server so any MCP-capable agent can use it:

```bash
docker run -i --rm -v freeosint-investigations:/app/investigations freeosint:latest mcp
```

Examples for Claude Code, Codex, Claude Desktop, Hermes, and OpenClaw are in the project docs.

---

## File structure

- `config.py` — runtime configuration and model registry
- `scrape.py` — web scraping with Tor support
- `search.py` — search engine integration
- `pipeline.py` — investigation orchestration
- `llm.py` / `llm_utils.py` — LLM provider abstraction
- `ui.py` / `web_app.py` — Streamlit web interface
- `mcp_server.py` — MCP server entry point
- `store.py` — investigation report storage
- `graph_osint/` — graph-based OSINT transforms
- `tests/` — test suite

---

## License

MIT License. See [LICENSE](LICENSE).
