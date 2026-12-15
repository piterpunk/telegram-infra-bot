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
  Zabbix alerts, or manage Salt minions in plain English or Portuguese
  without needing command prefixes (e.g., *"Which hosts are down?"*,
  *"Ping web-01"*, *"Test ping web-*"*, *"Restart sshd in db-01"*).
- **Deterministic Formatting:** All responses are rendered directly by
  Python from live Zabbix 8.0 and Salt API data—zero LLM text generation
  after tool routing, with automatic human-readable unit scaling (bytes
  to `KB`/`MB`/`GB`, `uptime` to `N days, HH:MM:SS`, and durations).
- **Zabbix-to-Salt Name Translation:** Resolves Zabbix visible names
  automatically into Salt minion IDs when targeting hosts, and maps
  minion IDs back to Zabbix visible names in output messages.
- **Partial Service Matching & Inline Picker:** Service actions
  (`status`, `start`, `stop`, `restart`, `enable`, `disable`) accept
  partial service names—auto-resolving when a single match exists (e.g.,
  `zabbix` -> `zabbix_agentd`) or displaying a 2-column inline button
  picker (60s TTL) when multiple services match.
- **Inline Confirmation Gate:** State-changing Salt actions (`start`,
  `stop`, `restart`, `enable`, `disable`, and live `state.apply` /
  `highstate`) prompt with Telegram **Confirm / Cancel** buttons (60s
  TTL) restricted to the requesting user.
- **Async State & Highstate Execution:** `state.apply` (both individual
  SLS states and full highstates) runs via `local_async` with background
  `saltutil.running` + `jobs.lookup_jid` polling, transient timeout
  recovery, and live progress edits in Telegram, plus on-demand
  `/job <jid>` inspection with an inline **Refresh** button for running
  jobs.
- **15 Built-in LLM Tools:**
  - *Zabbix 8.0:* `list_hosts_by_status`, `get_hosts_with_problems`,
    `get_open_problems`, `search_problems`, `get_problem_stats`,
    `get_host_health`, `find_hosts`, `get_host_metric`,
    `update_problem`.
  - *SaltStack:* `salt_ping` (`test.ping`), `salt_list_services`
    (`service.get_enabled`, `service.get_disabled`, `service.status`),
    `salt_service_action` (`status`, `start`, `stop`, `restart`,
    `enable`, `disable`), `salt_apply_state` (`state.apply` for SLS
    states or full highstate), `salt_job_status` (`saltutil.running` +
    `jobs.lookup_jid`), `salt_get_grain` (`grains.item`, `grains.ls`).
- **Native POSIX Daemon Mode & Layered Config:** Run directly in the
  foreground or detach into the background with `--daemon`, PID file
  tracking (`--pid-file`), and automatic `env.conf` discovery across
  user and system directories.
- **Follow-up Context Memory:** Tracks the last inspected host, problem
  host/event IDs, Salt target, or JID per chat with a 3-minute TTL
  (also resettable immediately via `/clear`).
- **Security & Logging:** User ID allowlist (`ALLOWED_USER_IDS`) and
  automatic `TokenRedactFilter` log sanitization so `BOT_TOKEN`,
  `ZABBIX_PASSWORD`, and `SALT_PASSWORD` never leak into logs.

## Requirements

- **Python 3.10+** (uses PEP 604 union type hints)
- **Zabbix 8.0** with a dedicated least-privilege API user account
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
├─ telegram-infra-bot        # CLI & POSIX daemon entry point
├─ config.py                 # Constants, maps, SYSTEM_PROMPT, TOOLS
├─ zabbix_api.py             # Async Zabbix 8.0 JSON-RPC client
├─ zabbix_tools.py           # Zabbix fetchers, actions & formatters
├─ salt_api.py               # Async SaltProject HTTP client
├─ salt_tools.py             # Salt runners, job poller, services, etc
├─ handlers.py               # Commands, router, callbacks & formatters
├─ env.conf.example          # Sample configuration template
├─ salt_aliases.conf.example # Sample alias template
└─ README.md                 # Project documentation
```

## Installation & Setup

1. **Clone the repository and create a virtual environment:**

   ```bash
   git clone https://github.com/piterpunk/telegram-infra-bot.git
   cd telegram-infra-bot
   python3 -m venv .venv
   source .venv/bin/activate
   ```

2. **Install dependencies and make the executable available on `PATH`:**

   ```bash
   pip install -r requirements.txt
   chmod +x telegram-infra-bot
   sudo ln -sf "$(pwd)/telegram-infra-bot" /usr/local/bin/telegram-infra-bot
   ```

   *(If using a virtualenv without activating it globally, point the
   `#!/usr/bin/env python3` shebang directly to your `.venv/bin/python3`
   or run from inside the activated environment.)*

3. **Configure `env.conf`:**

   `telegram-infra-bot` loads configuration automatically using the
   following priority order (highest to lowest):

   1. `--conf <path>` (explicit CLI path; fails if the file does not exist)
   2. `~/.config/telegram-infra-bot/env.conf` (per-user configuration)
   3. `/etc/telegram-infra-bot/env.conf` (system-wide configuration)

   Explicit process environment variables always take precedence over
   values loaded from `env.conf`.

   For a single-user setup:

   ```bash
   mkdir -p ~/.config/telegram-infra-bot
   cp env.conf.example ~/.config/telegram-infra-bot/env.conf
   chmod 600 ~/.config/telegram-infra-bot/env.conf
   ```

   Or for a system-wide / daemon setup:

   ```bash
   sudo mkdir -p /etc/telegram-infra-bot
   sudo cp env.conf.example /etc/telegram-infra-bot/env.conf
   sudo chmod 600 /etc/telegram-infra-bot/env.conf
   ```

   Edit `env.conf` with your credentials and endpoints:

   | Variable | Req | Default | Description |
   |---|---|---|---|
   | `BOT_TOKEN` | Yes | — | Telegram bot token from `@BotFather` |
   | `ALLOWED_USER_IDS` | No | *(empty)* | Allowed numeric user IDs (CSV) |
   | `ZABBIX_URL` | Yes | — | Zabbix base URL (no `/api_jsonrpc.php`) |
   | `ZABBIX_USER` | Yes | — | Dedicated Zabbix API username (avoid `Admin`) |
   | `ZABBIX_PASSWORD` | Yes | — | Zabbix user password |
   | `LLAMA_URL` | Yes | — | Base URL of `llama-server` |
   | `LLAMA_MODEL` | No | `local-model` | Model ID sent to `llama-server` |
   | `SALT_URL` | No | *(empty)* | `salt-api` URL (disables Salt if unset) |
   | `SALT_USER` | No | — | Salt `external_auth` username |
   | `SALT_PASSWORD` | No | — | Salt `external_auth` password |
   | `SALT_EAUTH` | No | `pam` | Salt authentication backend |
   | `SALT_VERIFY_SSL` | No | `true` | Verify `salt-api` TLS certificate |
   | `SALT_TIMEOUT` | No | `60.0` | Read timeout (s) for sync Salt calls |
   | `SALT_CONNECT_TIMEOUT` | No | `5.0` | TCP/TLS connect timeout (s) for `salt-api` |
   | `SALT_MAX_RETRIES` | No | `2` | Retries on transient timeouts for idempotent calls |
   | `SALT_ALIASES_FILE` | No | `/etc/telegram-infra-bot/salt-aliases.conf` | Optional path to `salt_aliases.conf` |
   | `PID_FILE` | No | `/var/run/telegram-infra-bot.pid` | Default PID file path when `--daemon` is used |
   | `LOG_FILE` | No | `/var/log/telegram-infra-bot.log` | Default log file path when `--daemon` is used |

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
   # Foreground (reads ~/.config/telegram-infra-bot/env.conf or /etc/telegram-infra-bot/env.conf)
   telegram-infra-bot

   # Foreground with a custom config file
   telegram-infra-bot --conf ./my-env.conf

   # Background daemon (writes /var/run/telegram-infra-bot.pid & /var/log/telegram-infra-bot.log)
   sudo telegram-infra-bot --daemon

   # Background daemon with custom PID/log paths (no root required)
   telegram-infra-bot --daemon --pid-file /tmp/telegram-infra-bot.pid --log-file /tmp/telegram-infra-bot.log
   ```

   ### CLI Options

   | Flag | Description |
   |---|---|
   | `-c`, `--conf <path>` | Path to configuration file (overrides `~/.config/telegram-infra-bot/env.conf` and `/etc/telegram-infra-bot/env.conf`) |
   | `-d`, `--daemon` | Detach from terminal and run as a background POSIX daemon |
   | `-p`, `--pid-file <path>` | PID file path (defaults to `/var/run/telegram-infra-bot.pid` when `--daemon` is set) |
   | `-l`, `--log-file <path>` | Log file path (defaults to `/var/log/telegram-infra-bot.log` when `--daemon` is set) |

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
| `/fleet` | Salt minion presence status (`manage.status` up/down) |
| `/jobs [n]` | List recent Salt jobs from the master job cache |
| `/clear` | Reset per-chat follow-up context |

### Natural-Language Examples

- *"Are any hosts down right now?"*
- *"Which hosts have more than 2 problems?"*
- *"Show unacknowledged high severity problems"*
- *"Check CPU and RAM on web-01 over the last 60 minutes"*
- *"Ping web-01"* (Zabbix ICMP ping) vs. *"Test ping web-01"* (Salt)
- *"Acknowledge #20427 with message investigating disk usage"*
- *"Suppress disk alert on db-01 for 120 minutes"*
- *"Is there any service with zabbix in its name on web-01?"*
- *"List running services on web-01"* / *"Show disabled services on db-01"*
- *"Is nginx running on web-01?"* / *"Enable nginx on web-01"*
- *"Restart zabbix on web-01"* (auto-resolves `zabbix_agentd` or shows inline 
  picker, then prompts for confirmation)
- *"Apply state nginx on web-01"* / *"Apply highstate to web-01"* (async with 
  JID progress updates & Refresh button)
- *"Check status of job 20261210183000123456"*
- *"Show saltversion of web-01"*
- *"Give me the IP of web-01"* *(prompts with inline **IPv4** / **IPv6**
  buttons and filters loopback addresses)*
- *"Show the cpu grain of web-01"* *(explicitly queries Salt grains
  instead of live Zabbix CPU metrics)*
- *"List all grains on web-01"*
- *"Which Salt minions are up or down?"*
- *"Show active Salt jobs"*
- *"List the last 5 Salt jobs"*
- *"Check status of Salt job 20261215103000123456"*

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
