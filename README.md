# Telegram Infra Bot

A lightweight, async Python Telegram bot that translates
natural-language queries into structured **Zabbix 8.0 JSON-RPC API**
and **SaltProject (`salt-api`)** calls using a local `llama.cpp`
server (`Qwen3-4B-Instruct-2507-Q5_K_M`).

Instead of letting the LLM summarize raw JSON (which risks hallucinated
metrics or alert states), the model acts strictly as a single-step tool
router (`tool_choice="required"`), while Python deterministically
queries Zabbix/Salt and formats the Telegram HTML response.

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
**Google Gemini**. This session, specifically, was wrote by me, and
english isn't my native language, please be kind with the writing
criticism.

## Features

- **Natural-Language Querying & Operations:** Ask questions, triage
  Zabbix alerts, or manage Salt minions in plain English without needing
  command prefixes (e.g., *"Which hosts are down?"*, *"Ping web-01"*,
  *"Test ping web-*"*, *"Restart sshd in db-01"*).
- **Deterministic Formatting:** All responses are rendered directly by
  Python from live Zabbix 8.0 and Salt API data—zero LLM text generation
  after tool routing.
- **Zabbix-to-Salt Name Translation:** Resolves Zabbix visible names
  automatically into Salt minion IDs when targeting hosts, and maps
  minion IDs back to Zabbix visible names in output messages.
- **Inline Confirmation Gate:** State-changing Salt actions (`start`,
  `stop`, `restart`, `enable`, `disable`, and live `state.apply` /
  `highstate`) prompt with Telegram **Confirm / Cancel** buttons (60s
  TTL) restricted to the requesting user.
- **Async State & Highstate Execution:** `state.apply` (both individual
  SLS states and full highstates) runs via `local_async` with background
  `saltutil.running` + `jobs.lookup_jid` polling and live progress edits
  in Telegram, plus on-demand `/job <jid>` inspection with an inline
  **Refresh** button for running jobs.
- **14 Built-in LLM Tools:**
  - *Zabbix 8.0:* `list_hosts_by_status`, `get_hosts_with_problems`,
    `get_open_problems`, `search_problems`, `get_problem_stats`,
    `get_host_health`, `find_hosts`, `get_host_metric`,
    `update_problem`.
  - *SaltStack:* `salt_ping` (`test.ping`), `salt_list_services`
    (`service.get_enabled`, `service.get_disabled`, `service.status`),
    `salt_service_action` (`status`, `start`, `stop`, `restart`,
    `enable`, `disable`), `salt_apply_state` (`state.apply` for SLS
    states or full highstate), `salt_job_status` (`saltutil.running` +
    `jobs.lookup_jid`).
- **Follow-up Context Memory:** Tracks the last inspected host, event
  IDs, Salt target, or JID per chat (resettable via `/clear`).
- **Security & Logging:** User ID allowlist (`ALLOWED_USER_IDS`) and
  automatic `TokenRedactFilter` log sanitization so `BOT_TOKEN`,
  `ZABBIX_PASSWORD`, and `SALT_PASSWORD` never leak into logs.

## Requirements

- **Python 3.10+** (uses PEP 604 union type hints)
- **Zabbix 8.0** with an API-enabled user account
- **SaltProject (`salt-api` / `rest_cherrypy`)** *(optional)* with:
  - `local`, `local_async`, and `runner` enabled in
    `netapi_enable_clients`
  - `external_auth` permissions for `test.ping`, `service.get_enabled`,
    `service.get_disabled`, `service.status`, `service.start`,
    `service.stop`, `service.restart`, `service.enable`,
    `service.disable`, `state.apply`, `saltutil.running`, and runner
    `@jobs` (`jobs.lookup_jid`)
- **llama.cpp (`llama-server`)** running an OpenAI-compatible
  `/v1/chat/completions` endpoint with `--jinja` tool-calling support
  (tested with `Qwen3-4B-Instruct-2507-Q5_K_M`)
- **Telegram Bot Token** from [@BotFather](https://t.me/BotFather)

## Project Structure

```text
.
├── bot.py            # Telegram handlers, router & HTML formatters
├── zabbix.py         # Minimal async Zabbix 8.0 JSON-RPC client
├── salt_api.py       # Minimal async SaltProject salt-api client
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

   | Variable | Req | Default | Description |
   |---|---|---|---|
   | `BOT_TOKEN` | Yes | — | Telegram bot token from `@BotFather` |
   | `ALLOWED_USER_IDS` | No | *(empty)* | Allowed numeric user IDs (CSV) |
   | `ZABBIX_URL` | Yes | — | Zabbix base URL (no `/api_jsonrpc.php`) |
   | `ZABBIX_USER` | Yes | — | Zabbix username with API access |
   | `ZABBIX_PASSWORD` | Yes | — | Zabbix user password |
   | `LLAMA_URL` | Yes | — | Base URL of `llama-server` |
   | `LLAMA_MODEL` | No | `local-model` | Model ID sent to `llama-server` |
   | `SALT_URL` | No | *(empty)* | `salt-api` URL (disables Salt if unset) |
   | `SALT_USER` | No | — | Salt `external_auth` username |
   | `SALT_PASSWORD` | No | — | Salt `external_auth` password |
   | `SALT_EAUTH` | No | `pam` | Salt authentication backend |
   | `SALT_VERIFY_SSL` | No | `true` | Verify `salt-api` TLS certificate |
   | `SALT_TIMEOUT` | No | `60.0` | Timeout (s) for sync Salt calls |

4. **Start `llama-server` (example):**

   ```bash
   llama-server \
   -m Qwen3-4B-Instruct-2507-Q5_K_M.gguf \
   --host 127.0.0.1 \
   --port 8080 \
   --jinja
   ```

   > Well, that example was created by Gemini, but it is not even
   > close of the command line that I need for in my personal lab. The
   > `llama-server` is running in a mini-PC with an _AMD Ryzen 5 7430U
   > with Radeon Graphics (12) @ 4.390GHz_ CPU and _16GB_ RAM, so it
   > wants some aggressive optimizations:
   > ```bash
   > llama-server \
   > --model Qwen_Qwen3-4B-Instruct-2507-Q5_K_M.gguf \
   > -c 4096 \
   > -np 1 \
   > -t 6 \
   > -ngl 0 \
   > -b 512 \
   > -ub 512 \
   > --cache-ram 1024 \
   > --reasoning off \
   > -fa on \
   > --jinja \
   > --temp 0.2 \
   > --presence-penalty 1.5 \
   > --host ip.of.this.host \
   > --port 8080
   > ```
   > The biggest improvements are from `-ngl 0`, `-c 4096` and
   > `--reasoning off` which disable the offload to GPU, keep enough
   > context for all 14 Zabbix + Salt tool schemas, and turn off the
   > internal "thinking" of the model.

5. **Run the bot:**

   ```bash
   python bot.py
   ```

## Usage

### Slash Commands

| Command | Description |
|---|---|
| `/start` | Show command summary |
| `/problems [n]` | List open Zabbix problems (default `15`, max `100`) |
| `/stats` | Count open Zabbix problems by severity |
| `/hosts` | List all Zabbix hosts with status & problem counts |
| `/health <host>` | Show Zabbix host health, problems & recent items |
| `/find <text>` | Search monitored Zabbix hosts by partial name |
| `/match <text>` | Search open Zabbix problems by text or host |
| `/highstate <host> [test]` | Apply Salt highstate to a host (optional `test` dry-run) |
| `/state <host> <sls> [test]` | Apply a Salt SLS state to a host (optional `test` dry-run) |
| `/job <jid>` | Check Salt job running status & result by JID (with Refresh button) |
| `/clear` | Reset per-chat follow-up context |

### Natural-Language Examples

- *"Are any hosts down right now?"*
- *"Which hosts have more than 2 problems?"*
- *"Show unacknowledged high severity problems"*
- *"Check CPU and RAM on web-01 over the last 60 minutes"*
- *"Ping web-01"* (Zabbix ICMP ping) vs. *"Test ping web-01"* (Salt)
- *"Acknowledge #20427 with message investigating disk usage"*
- *"Suppress disk alert on db-01 for 120 minutes"*
- *"List running services on web-01"* / *"Show disabled services on db-01"*
- *"Is nginx running on web-01?"* / *"Enable nginx on web-01"*
- *"Restart sshd in db-01"* (prompts for inline confirmation)
- *"Apply state nginx on web-01"* / *"Apply highstate to web-01"* (async with JID progress updates)
- *"Check status of job 20261210183000123456"*

## Acknowledgments

- **Development & Prototyping:**
  - Initial prototype scaffolded locally using `llama.cpp` running
    **Qwen4-35B-A3B**.
  - Refactored, debugged, and finalized with coding and architectural
    assistance from **Google Gemini** (specifically for Python `httpx`
    integration, Zabbix 8.0 JSON-RPC structures, SaltProject `salt-api`
    async workflows, and deterministic tool-calling logic).
- **Runtime Stack:**
  - Powered by [llama.cpp](https://github.com/ggerganov/llama.cpp)
    running `Qwen3-4B-Instruct-2507-Q5_K_M`,
    [Zabbix 8.0](https://www.zabbix.com/), and
    [SaltProject](https://saltproject.io/).
