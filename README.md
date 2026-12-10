# Telegram Infra Bot

A lightweight, async Python Telegram bot that translates
natural-language queries into structured **Zabbix 8.0 JSON-RPC API**
calls using a local `llama.cpp` server
(`Qwen3-4B-Instruct-2507-Q5_K_M`).

Instead of letting the LLM summarize raw JSON (which risks hallucinated
metrics or alert states), the model acts strictly as a single-step tool
router (`tool_choice="required"`), while Python deterministically
queries Zabbix and formats the Telegram HTML response.

## Why this is created?

To be honest, this is a toy project that can use some of the learnings
from my AI Specialization. The best way that I know to understand new
concepts and programming techniques is finding some "real" project and 
use them.

So, instead of create a traditional helper bot, I wanted to include some
natural language capabilities, which forces me to install a local model,
choose which model is better to my environment and needs, tune the hints
for best performance, etc.

Almost all the contents of this repository, including this README, were
created with the help of `llama.cpp` using **Qwen4-35B-A3B** and
**Google Gemini**.  This session, specifically, was wrote by me, and
english isn't my native language, please be kind with the writing 
criticism.

## Features

- **Natural-Language Querying & Operations:** Ask questions or manage
  alerts in plain English (e.g., *"Which hosts are down?"*, *"Show disk
problems"*, *"Acknowledge #20427"*, *"Suppress disk alert on web-01 for
60 minutes"*).
- **Deterministic Formatting:** All responses are rendered directly by
  Python from live Zabbix 8.0 API data—zero LLM text generation after
tool routing.
- **9 Built-in LLM Tools:**
  - `list_hosts_by_status` — Filter hosts by availability (`available`,
    `unavailable`, `unknown`, `all`).
  - `get_hosts_with_problems` — Rank hosts by problem count and minimum
    severity.
  - `get_open_problems` — List active problems filtered by host,
    acknowledgment, or suppression state.
  - `search_problems` — Search open problems using Zabbix-aware alert
    synonyms (`disk` → `fs [`, `ram` → `memory`, `ping` → `icmp`, etc.).
  - `get_problem_stats` — Count open problems grouped by severity.
  - `get_host_health` — Inspect availability, interface errors, open
    problems, and recent items for a specific host.
  - `find_hosts` — Wildcard search across monitored hostnames and
    visible names.
  - `get_host_metric` — Fetch latest values and optional lookback
    statistics (`min`, `avg`, `max`) for CPU, memory, disk, load, or
uptime.
  - `update_problem` — Acknowledge, unacknowledge, suppress (timed or
    indefinite), unsuppress, close, or comment on open problems.
- **Follow-up Context Memory:** Tracks the last inspected host or listed
  event IDs per chat (resettable via `/clear`).
- **Slash Commands:** Direct deterministic commands alongside
  natural-language chat.
- **Security & Logging:** User ID allowlist (`ALLOWED_USER_IDS`) and
  automatic `TokenRedactFilter` log sanitization so `BOT_TOKEN` never
leaks into logs.

## Requirements

- **Python 3.10+** (uses PEP 604 union type hints)
- **Zabbix 8.0** with an API-enabled user account
- **llama.cpp (`llama-server`)** running an OpenAI-compatible
  `/v1/chat/completions` endpoint with tool-calling support (tested with
`Qwen3-4B-Instruct-2507-Q5_K_M`)
- **Telegram Bot Token** from [@BotFather](https://t.me/BotFather)

## Project Structure

   ```text 
   .  
   ├── bot.py            # Telegram handlers, LLM tool router, and deterministic HTML formatters 
   ├── zabbix.py         # Minimal async Zabbix 8.0 JSON-RPC client (httpx) 
   ├── requirements.txt  # Python dependencies 
   ├── .env.example      # Environment variable template 
   └── README.md
   ```

## Installation & Setup

1. **Clone the repository and create a virtual environment:**

   ```bash 
   git clone https://github.com/piterpunk/telegram-infra-bot.git
   cd telegram-infra-bot
   python3 -m venv .venv 
   source .venv/bin/activate
   ```

2. **Install dependencies:**

   ```bash 
   pip install -r requirements.txt
   ```

3. **Configure environment variables:**

   ```bash
   cp .env.example .env
   ```

   Edit `.env` with your credentials and endpoints:

   | Variable | Required | Default | Description |
   |---|---|---|---|
   |`BOT_TOKEN` | Yes | — | Telegram bot token from `@BotFather` | 
   |`ALLOWED_USER_IDS` | No | *(empty)* | Comma-separated numeric Telegram user IDs allowed to use the bot (empty allows all users) |
   |`ZABBIX_URL` | Yes | — | Base URL of your Zabbix frontend (without `/api_jsonrpc.php`) |
   |`ZABBIX_USER` | Yes | — | Zabbix username with API access |
   |`ZABBIX_PASSWORD` | Yes | — | Zabbix user password |
   |`LLAMA_URL` | Yes | — | Base URL of your `llama-server` instance (e.g.,`http://127.0.0.1:8080`) |
   | `LLAMA_MODEL` | No | `local-model` | Model name passed to `/v1/chat/completions` |

4. **Start `llama-server` (example):**

   ```bash 
   llama-server \ 
   -m Qwen3-4B-Instruct-2507-Q5_K_M.gguf \
   --host 127.0.0.1 \
   --port 8080 \
   --jinja 
   ```
   
   > Well, that example was created by Gemini, but it is not even
   close of the command line that I need for in my personal lab. The 
   `llama-server' is running in a mini-PC with an _AMD Ryzen 5 7430U 
   with Radeon Graphics (12) @ 4.390GHz_ CPU and _16GB_ RAM, so it 
   wants some aggressive optimizations:  
   > ```bash
   > llama-server \
   > --model Qwen_Qwen3-4B-Instruct-2507-Q5_K_M.gguf \
   > -c 2048 \
   > -np 1 \
   > -t 6 \
   > -ngl 0 \
   > -b 512 \
   > -ub 512 \
   > --cache-ram 1024 \
   > --reasoning off \
   > -fa on \
   > --jinja 
   > --temp 0.2 \
   > --presence-penalty 1.5 \
   > --host ip.of.this.host \
   > --port 8080
   > ```
   > The biggest improvements are from `-ngl 0`, `-c 2048` and 
   `--reasoning off` which disable the offload to GPU, limit the 
   prompt context to 2048 tokens and turns off the internal 
   "thinking" of the model.

   
5. **Run the bot:**

   ```bash 
   python bot.py
   ```

## Usage

### Slash Commands

| Command | Description |
|---|---|
| `/start` | Show command summary |
| `/problems [n]` | List open problems (default `15`, max `100`) |
|`/stats` | Count open problems by severity |
| `/hosts` | List all hosts with availability status and problem counts |
| `/health <host>` | Show host status, interface errors, open problems, and recent items | 
|`/find <text>` | Search monitored hosts by partial name | 
| `/match <text>` | Search open problems by keyword or hostname | 
| `/clear` | Reset per-chat follow-up context |

### Natural-Language Examples

- *"Are any hosts down right now?"*
- *"Which hosts have more than 2 problems?"*
- *"Show unacknowledged high severity problems"*
- *"Check CPU and RAM on web-01 over the last 60 minutes"*
- *"Acknowledge #20427 with message investigating disk usage"*
- *"Suppress disk alert on db-01 for 120 minutes"*

## Acknowledgments

- **Development & Prototyping:**
  - Initial prototype scaffolded locally using `llama.cpp` running
    **Qwen4-35B-A3B**.
  - Refactored, debugged, and finalized with coding and architectural
    assistance from **Google Gemini** (specifically for Python `httpx`
integration, Zabbix 8.0 JSON-RPC structures, and deterministic
tool-calling logic).
- **Runtime Stack:**
  - Powered by [llama.cpp](https://github.com/ggerganov/llama.cpp)
    running `Qwen3-4B-Instruct-2507-Q5_K_M` and [Zabbix
8.0](https://www.zabbix.com/).
