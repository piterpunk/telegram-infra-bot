"""
Telegram bot for natural-language Zabbix 8.0 monitoring and SaltProject operations via llama.cpp.

Provenance:
- Initial prototype scaffolded with Qwen4-35B-A3B (llama.cpp).
- Debugged, refactored, and completed with Google Gemini.
"""

import asyncio
import html
import json
import logging
import os
import secrets
import time
from datetime import datetime

import httpx
from dotenv import load_dotenv
from telegram import (
    BotCommand,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Update,
)
from telegram.constants import ChatAction
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

from salt_api import SaltAPI, SaltError
from zabbix import ZabbixAPI, ZabbixError


class TokenRedactFilter(logging.Filter):
    def __init__(self, token: str):
        super().__init__()
        self.token = token

    def filter(self, record: logging.LogRecord) -> bool:
        if self.token:
            record.msg = str(record.msg).replace(self.token, "<REDACTED>")
            if record.args:
                record.args = tuple(
                    arg.replace(self.token, "<REDACTED>") if isinstance(arg, str) else arg
                    for arg in record.args
                )
        return True


load_dotenv()
logging.basicConfig(
    format="%(asctime)s %(levelname)s %(name)s %(message)s", level=logging.INFO
)
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)

for _secret_env in ("BOT_TOKEN", "ZABBIX_PASSWORD", "SALT_PASSWORD"):
    if _secret_val := os.getenv(_secret_env, ""):
        for handler in logging.getLogger().handlers:
            handler.addFilter(TokenRedactFilter(_secret_val))

log = logging.getLogger("bot")

SALT_CONFIRM_TTL = 60.0        # seconds before inline Salt confirmation expires
SALT_JOB_INITIAL_DELAY = 2.0   # wait for minion to register proc/<jid> before first poll
SALT_JOB_POLL_INTERVAL = 5.0   # seconds between saltutil.running checks
SALT_JOB_MAX_WAIT = 900.0      # 15 minutes max background watch per async state job
SALT_GLOB_CHARS = set("*?[],")

SEV = {
    0: ("🔵", "Not classified"),
    1: ("🟢", "Info"),
    2: ("🟡", "Warning"),
    3: ("🟠", "Average"),
    4: ("🔴", "High"),
    5: ("💥", "Disaster"),
}

SEV_NAME_TO_INT = {
    "not_classified": 0,
    "info": 1,
    "warning": 2,
    "average": 3,
    "high": 4,
    "disaster": 5,
}

AVAIL = {0: "❔ unknown", 1: "✅ up", 2: "❌ down"}

METRIC_SYNONYMS = {
    "ram": "memory",
    "mem": "memory",
    "storage": "disk",
    "space": "disk",
    "net": "network",
    "bandwidth": "bits",
}

ALERT_SYNONYMS = {
    "disk": ["disk", "fs [", "filesystem", "space is low", "storage", "volume", "inode"],
    "storage": ["storage", "disk", "fs [", "filesystem", "space is low", "volume"],
    "space": ["space", "fs [", "filesystem", "disk", "storage"],
    "ram": ["memory", "ram", "swap", "oom"],
    "memory": ["memory", "ram", "swap", "oom"],
    "net": ["network", "interface", "link down", "bits", "bandwidth"],
    "network": ["network", "interface", "link down", "bits", "bandwidth"],
    "ping": ["ping", "icmp", "unavailable by icmp", "unreachable"],
    "down": ["down", "unavailable", "unreachable", "not running"],
}

STATUS_STOPWORDS = {
    "any", "all", "some", "none", "host", "hosts", "server", "servers",
    "unavailable", "available", "down", "up", "offline", "online", "unreachable",
}

SYSTEM_PROMPT = (
    "Zabbix 8.0 & SaltStack router. Pick ONE tool:\n"
    "- hosts up/down/offline/all -> list_hosts_by_status\n"
    "- hosts with problems / >1 problems / severity > warning -> get_hosts_with_problems\n"
    "- open/ack/unack/suppressed problems or problems on <host> -> get_open_problems\n"
    "- disk/cpu/ram/net problems or problems matching <kw> -> search_problems\n"
    "- problem count / stats / summary -> get_problem_stats\n"
    "- health/status of <host> -> get_host_health\n"
    "- cpu/ram/disk/load/uptime/ping on <host> or 'ping <host>' -> get_host_metric\n"
    "- find/search host <name> -> find_hosts\n"
    "- ack/unack/suppress/unsuppress/close/comment #<id> or problem on <host> -> update_problem\n"
    "- 'test ping <target>' -> salt_ping\n"
    "- list/find services (all/running/not running/enabled/disabled) on <host> -> salt_list_services\n"
    "- status/start/stop/restart/enable/disable <service> on <host> -> salt_service_action\n"
    "- apply/run state <state> or highstate on <host> -> salt_apply_state\n"
    "- job/jid <jid> status/result -> salt_job_status"
)

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "list_hosts_by_status",
            "description": "List Zabbix hosts by availability status.",
            "parameters": {
                "type": "object",
                "properties": {
                    "status": {"type": "string", "enum": ["unavailable", "available", "unknown", "all"]},
                    "include_disabled": {"type": "boolean"},
                },
                "required": ["status"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_hosts_with_problems",
            "description": "List hosts with open problems filtered by min severity or count.",
            "parameters": {
                "type": "object",
                "properties": {
                    "min_severity": {
                        "type": "string",
                        "enum": ["not_classified", "info", "warning", "average", "high", "disaster"],
                    },
                    "min_problems": {"type": "integer"},
                    "include_suppressed": {"type": "boolean"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_open_problems",
            "description": "List open Zabbix problems by host or ack/suppressed state.",
            "parameters": {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer"},
                    "host_query": {"type": "string", "description": "Hostname only (not alert keyword)."},
                    "state_filter": {"type": "string", "enum": ["all", "acknowledged", "unacknowledged", "suppressed"]},
                    "include_suppressed": {"type": "boolean"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_problems",
            "description": "Search open problems by alert keyword or host.",
            "parameters": {
                "type": "object",
                "properties": {
                    "keyword": {"type": "string"},
                },
                "required": ["keyword"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_problem_stats",
            "description": "Count open Zabbix problems by severity.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_host_health",
            "description": "Get Zabbix status, errors, problems, and items for one host.",
            "parameters": {
                "type": "object",
                "properties": {
                    "host_query": {"type": "string"},
                },
                "required": ["host_query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "find_hosts",
            "description": "Search Zabbix hosts by partial name.",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_host_metric",
            "description": "Get Zabbix metric values (cpu, memory, disk, load, uptime, ICMP ping) for one host.",
            "parameters": {
                "type": "object",
                "properties": {
                    "host_query": {"type": "string"},
                    "metric_query": {"type": "string"},
                    "minutes": {"type": "integer"},
                },
                "required": ["host_query", "metric_query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "update_problem",
            "description": "Acknowledge, unacknowledge, suppress, unsuppress, close, or comment on Zabbix problems.",
            "parameters": {
                "type": "object",
                "properties": {
                    "eventids": {"type": "array", "items": {"type": "string"}},
                    "host_query": {"type": "string"},
                    "keyword": {"type": "string"},
                    "operation": {
                        "type": "string",
                        "enum": ["acknowledge", "unacknowledge", "suppress", "unsuppress", "close", "comment"],
                    },
                    "message": {"type": "string"},
                    "suppress_minutes": {"type": "integer"},
                },
                "required": ["operation"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "salt_ping",
            "description": "Run Salt test.ping on target (only for 'test ping').",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                },
                "required": ["target"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "salt_list_services",
            "description": "List services and their states (running, not running, enabled, disabled) on a host via Salt.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "filter": {"type": "string", "description": "Optional service name substring."},
                    "state": {
                        "type": "string",
                        "enum": ["all", "running", "not_running", "enabled", "disabled"],
                    },
                },
                "required": ["target"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "salt_service_action",
            "description": "Check status, start, stop, restart, enable, or disable a system service on a host via Salt.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "service": {"type": "string"},
                    "action": {
                        "type": "string",
                        "enum": ["status", "start", "stop", "restart", "enable", "disable"],
                    },
                },
                "required": ["target", "service", "action"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "salt_apply_state",
            "description": "Apply a Salt SLS state or full highstate (omit state or pass 'highstate') to a host.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string"},
                    "state": {
                        "type": "string",
                        "description": "SLS state name, or omit / 'highstate' to apply full highstate.",
                    },
                    "test": {"type": "boolean"},
                },
                "required": ["target"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "salt_job_status",
            "description": "Check running status and results of a Salt job ID (JID).",
            "parameters": {
                "type": "object",
                "properties": {
                    "jid": {"type": "string"},
                },
                "required": ["jid"],
            },
        },
    },
]

# ---------- helpers ----------

def allowed(update: Update) -> bool:
    ids = {int(x) for x in os.getenv("ALLOWED_USER_IDS", "").split(",") if x.strip()}
    return not ids or (update.effective_user is not None and update.effective_user.id in ids)


def ts(clock) -> str:
    return datetime.fromtimestamp(int(clock)).strftime("%d-%m %H:%M")


def zbx(context: ContextTypes.DEFAULT_TYPE) -> ZabbixAPI:
    return context.application.bot_data["zbx"]


def salt(context: ContextTypes.DEFAULT_TYPE) -> SaltAPI | None:
    return context.application.bot_data.get("salt")


async def zbx_call(
    context: ContextTypes.DEFAULT_TYPE, method: str, params: dict | None = None
):
    return await zbx(context).call(method, params)


def matches_alert_keyword(text: str, raw_kw: str) -> bool:
    """Match trigger names using Zabbix-aware alert synonyms (e.g. 'disk' -> 'fs [')."""
    low_text = text.lower()
    low_kw = raw_kw.strip().lower()
    terms = ALERT_SYNONYMS.get(low_kw, [low_kw])
    return any(term in low_text for term in terms)


def problem_badges(p: dict) -> str:
    """Return Telegram HTML status badges for acknowledged/suppressed state."""
    badges = []
    if int(p.get("acknowledged") or 0) == 1:
        badges.append("✅ ack")
    if int(p.get("suppressed") or 0) == 1:
        until_str = ""
        for ack in reversed(p.get("acknowledges") or []):
            until = int(ack.get("suppress_until") or 0)
            if until > 0:
                until_str = f" until {ts(until)}"
                break
        badges.append(f"🔇 suppressed{until_str}")
    return f" [{' · '.join(badges)}]" if badges else ""


async def resolve_host(
    context: ContextTypes.DEFAULT_TYPE, needle: str, extra_params: dict | None = None
) -> dict | None:
    """Resolve a host query, prioritizing exact hostname/visible-name matches."""
    params: dict = {
        "search": {"host": needle, "name": needle},
        "searchByAny": True,
        "output": ["hostid", "host", "name", "status"],
        "limit": 10,
    }
    if extra_params:
        params.update(extra_params)

    found = await zbx_call(context, "host.get", params) or []
    if not found:
        return None

    low = needle.lower()
    found.sort(
        key=lambda h: 0 if low in (h["host"].lower(), h["name"].lower()) else 1
    )
    return found[0]


async def resolve_salt_target(
    context: ContextTypes.DEFAULT_TYPE, raw_target: str
) -> tuple[str, str]:
    """Resolve a Zabbix visible name or hostname into (minion_id, display_label).

    Preserves Salt globs/lists untouched; maps single hosts via Zabbix `resolve_host`.
    """
    needle = raw_target.strip()
    if not needle or any(ch in needle for ch in SALT_GLOB_CHARS):
        return needle, needle

    host = await resolve_host(context, needle)
    if not host:
        return needle, needle

    minion_id = host["host"]
    visible = host["name"] or minion_id
    label = f"{visible} ({minion_id})" if visible != minion_id else minion_id
    return minion_id, label


async def minion_display_map_from_api(
    zbx_client: ZabbixAPI, minion_ids: list[str]
) -> dict[str, str]:
    """Map Salt minion IDs to Zabbix visible names via a single host.get lookup."""
    clean_ids = [m for m in dict.fromkeys(minion_ids) if m]
    if not clean_ids:
        return {}

    hosts = await zbx_client.call("host.get", {
        "filter": {"host": clean_ids},
        "output": ["host", "name"],
    }) or []

    mapping: dict[str, str] = {}
    for h in hosts:
        hid = h["host"]
        vis = h["name"] or hid
        mapping[hid] = f"{vis} ({hid})" if vis != hid else hid
    return mapping


async def minion_display_map(
    context: ContextTypes.DEFAULT_TYPE, minion_ids: list[str]
) -> dict[str, str]:
    return await minion_display_map_from_api(zbx(context), minion_ids)


async def open_problems(
    context: ContextTypes.DEFAULT_TYPE,
    limit: int = 100,
    include_suppressed: bool = False,
    hostids: list[str] | None = None,
    acknowledged: bool | None = None,
) -> list[dict]:
    params: dict = {
        "output": ["eventid", "objectid", "name", "severity", "clock", "acknowledged", "suppressed"],
        "sortfield": ["eventid"],
        "sortorder": "DESC",
        "limit": limit,
    }
    if not include_suppressed:
        params["suppressed"] = False
    if hostids:
        params["hostids"] = hostids
    if acknowledged is not None:
        params["acknowledged"] = acknowledged

    problems = await zbx_call(context, "problem.get", params) or []
    if not problems:
        return []

    events = await zbx_call(context, "event.get", {
        "eventids": [p["eventid"] for p in problems],
        "output": ["eventid"],
        "selectHosts": ["hostid", "host", "name"],
    }) or []
    hosts_by_event = {e["eventid"]: e.get("hosts", []) for e in events}
    for p in problems:
        p["hosts"] = hosts_by_event.get(p["eventid"], [])
    return problems


def host_availability(host: dict) -> tuple[int, str, int]:
    """Return (avail_code, error_msg, errors_from) from Zabbix 8.0 host interfaces."""
    codes = []
    errors = []
    errors_from = 0

    for iface in host.get("interfaces") or []:
        code = int(iface.get("available") or 0)
        if code:
            codes.append(code)
        if iface.get("error"):
            errors.append(iface["error"].strip())
        errors_from = max(errors_from, int(iface.get("errors_from") or 0))

    if 2 in codes:
        final_code = 2
    elif 1 in codes:
        final_code = 1
    else:
        final_code = 0

    return final_code, "; ".join(dict.fromkeys(errors)), errors_from


def serialize_problem(p: dict) -> dict:
    """Compact problem dict for deterministic formatting."""
    return {
        "eventid": p["eventid"],
        "name": p["name"],
        "severity": SEV.get(int(p["severity"]), ("?", "Unknown"))[1],
        "severity_emoji": SEV.get(int(p["severity"]), ("•", "Unknown"))[0],
        "hosts": [h["name"] or h["host"] for h in p.get("hosts", [])],
        "time": ts(p["clock"]),
        "ack": int(p.get("acknowledged") or 0) == 1,
        "suppressed": int(p.get("suppressed") or 0) == 1,
    }


def format_value(raw: str, units: str) -> str:
    if raw is None or raw == "":
        return "n/a"
    try:
        num = float(raw)
        formatted = f"{num:.2f}".rstrip("0").rstrip(".")
    except ValueError:
        formatted = str(raw)
    return f"{formatted} {units}".strip() if units else formatted


def stage_salt_confirmation(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    summary: str,
    salt_call: dict,
) -> dict:
    """Store a pending state-changing Salt action and return confirmation metadata."""
    pending: dict = context.bot_data.setdefault("pending_salt", {})

    now = time.monotonic()
    for k in [k for k, v in pending.items() if now - v["created"] > SALT_CONFIRM_TTL]:
        pending.pop(k, None)

    action_id = secrets.token_hex(4)  # 8 chars -> fits well within 64-byte callback_data
    pending[action_id] = {
        "user_id": update.effective_user.id if update.effective_user else 0,
        "created": now,
        "summary": summary,
        "salt_call": salt_call,
    }
    return {
        "requires_confirmation": True,
        "action_id": action_id,
        "summary": summary,
    }


def confirmation_prompt_text(summary: str) -> str:
    """Render natural confirmation text like 'We will apply the highstate to Cameron'."""
    lowered = f"{summary[0].lower()}{summary[1:]}" if summary else summary
    return (
        f"⚠️ <b>Confirm Action</b> (expires in {int(SALT_CONFIRM_TTL)}s):\n"
        f"We will {lowered}."
    )


def unwrap_salt_jid_return(raw: object) -> tuple[dict, list[str]]:
    """Unwrap jobs.lookup_jid response into (completed_by_minion, still_running_minions).

    Handles Salt's {'outputter': 'highstate', 'data': {...}} wrapper and detects
    minion responses saying 'The function "state.apply" is running as PID ...'.
    """
    if not isinstance(raw, dict):
        return {}, []

    payload = (
        raw["data"]
        if isinstance(raw.get("data"), dict) and "outputter" in raw
        else raw
    )

    completed: dict = {}
    still_running: list[str] = []

    for minion, val in payload.items():
        m_str = str(minion)
        if (
            isinstance(val, list)
            and val
            and any("is running as PID" in str(item) for item in val)
        ):
            still_running.append(m_str)
        else:
            completed[m_str] = val

    return completed, still_running


def format_salt_state_apply(raw: dict, labels: dict[str, str] | None = None) -> list[str]:
    """Summarize Salt state.apply output using Zabbix visible names when available."""
    labels = labels or {}
    lines = []
    for minion, states in raw.items():
        m_esc = html.escape(labels.get(str(minion), str(minion)))
        if not isinstance(states, dict):
            lines.append(f"• <b>{m_esc}</b>: {html.escape(str(states))}")
            continue

        ok_count = 0
        changed_count = 0
        failed = []
        for state_key, detail in states.items():
            if not isinstance(detail, dict):
                continue
            if detail.get("result") is False:
                name = detail.get("name") or state_key
                comment = (detail.get("comment") or "failed").strip()
                failed.append(f"{html.escape(str(name))}: {html.escape(comment)}")
            else:
                ok_count += 1
                if detail.get("changes"):
                    changed_count += 1

        if failed:
            lines.append(
                f"❌ <b>{m_esc}</b> — {ok_count} ok ({changed_count} changed), "
                f"<b>{len(failed)} failed</b>:"
            )
            for err in failed[:5]:
                lines.append(f"   └ {err}")
        else:
            lines.append(
                f"✅ <b>{m_esc}</b> — {ok_count} ok ({changed_count} changed)"
            )
    return lines


def format_salt_result(
    summary: str, raw: dict, fun: str = "", labels: dict[str, str] | None = None
) -> str:
    """Format Salt LocalClient {minion: return_value} dict into clean Telegram HTML."""
    labels = labels or {}
    if not raw:
        return f"✅ <b>Executed:</b> {summary}\n<i>No minions matched target.</i>"

    if fun == "state.apply":
        body = format_salt_state_apply(raw, labels=labels)
        return (f"✅ <b>Executed:</b> {summary}\n" + "\n".join(body))[:4096]

    lines = [f"✅ <b>Executed:</b> {summary}"]
    for minion, val in raw.items():
        display = html.escape(labels.get(str(minion), str(minion)))
        status = (
            "✅ True"
            if val is True
            else ("❌ False" if val is False else html.escape(str(val)))
        )
        lines.append(f"• <b>{display}</b>: {status}")
    return "\n".join(lines)[:4096]


async def poll_salt_job(
    app: Application,
    chat_id: int,
    message_id: int,
    jid: str,
    tgt: str,
    expected_minions: list[str],
    summary: str,
    is_dry_run: bool = False,
    tgt_type: str = "glob",
) -> None:
    """Poll saltutil.running + jobs.lookup_jid until JID finishes on all minions."""
    salt_client: SaltAPI | None = app.bot_data.get("salt")
    if not salt_client:
        return

    deadline = time.monotonic() + SALT_JOB_MAX_WAIT
    last_active_count = -1

    try:
        # Allow minions to spawn the worker and register proc/<jid> before first poll
        await asyncio.sleep(SALT_JOB_INITIAL_DELAY)

        while time.monotonic() < deadline:
            running_raw = await salt_client.local(
                tgt=tgt, fun="saltutil.running", tgt_type=tgt_type
            )
            active_minions = {
                str(m)
                for m, jobs in (running_raw or {}).items()
                if isinstance(jobs, list)
                and any(str(j.get("jid")) == jid for j in jobs)
            }

            if not active_minions:
                raw = await salt_client.runner("jobs.lookup_jid", kwarg={"jid": jid})
                returned, pid_running = unwrap_salt_jid_return(raw)
                active_minions.update(pid_running)

                if not active_minions and not returned:
                    await asyncio.sleep(SALT_JOB_POLL_INTERVAL)
                    continue

                if not active_minions:
                    labels = await minion_display_map_from_api(
                        app.bot_data["zbx"], list(returned.keys())
                    )
                    prefix = (
                        "🧪 <b>Dry-run finished:</b>"
                        if is_dry_run
                        else "✅ <b>Executed:</b>"
                    )
                    body = format_salt_state_apply(returned, labels=labels)
                    text = (
                        f"{prefix} {summary}\n<code>JID {html.escape(jid)}</code>\n"
                        + "\n".join(body)
                    )[:4096]
                    await app.bot.edit_message_text(
                        chat_id=chat_id,
                        message_id=message_id,
                        text=text,
                        parse_mode="HTML",
                    )
                    return

            if len(active_minions) != last_active_count:
                last_active_count = len(active_minions)
                await app.bot.edit_message_text(
                    chat_id=chat_id,
                    message_id=message_id,
                    text=(
                        f"⏳ <b>Running:</b> {summary}\n"
                        f"<code>JID {html.escape(jid)}</code> · "
                        f"still running on {len(active_minions)}/{len(expected_minions)} minion(s)..."
                    ),
                    parse_mode="HTML",
                )

            await asyncio.sleep(SALT_JOB_POLL_INTERVAL)

        await app.bot.edit_message_text(
            chat_id=chat_id,
            message_id=message_id,
            text=(
                f"⌛ <b>Still running after {int(SALT_JOB_MAX_WAIT // 60)}m:</b> {summary}\n"
                f"<code>JID {html.escape(jid)}</code> — use <code>/job {html.escape(jid)}</code> to check later."
            ),
            parse_mode="HTML",
        )
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        log.exception("Failed polling Salt JID %s", jid)
        try:
            await app.bot.edit_message_text(
                chat_id=chat_id,
                message_id=message_id,
                text=(
                    f"⚠ <b>Error checking job:</b> {summary}\n"
                    f"<code>JID {html.escape(jid)}</code>: {html.escape(repr(exc))}"
                ),
                parse_mode="HTML",
            )
        except Exception:
            pass


async def launch_salt_state_job(
    app: Application,
    chat_id: int,
    message_id: int,
    tgt: str,
    state: str | None,
    summary: str,
    dry_run: bool = False,
    chat_data: dict | None = None,
    tgt_type: str = "glob",
) -> None:
    """Submit state.apply (or highstate when state is None) via local_async and spawn poller."""
    salt_client: SaltAPI | None = app.bot_data.get("salt")
    if not salt_client:
        await app.bot.edit_message_text(
            chat_id=chat_id, message_id=message_id, text="⚠ Salt API is not configured."
        )
        return

    kwarg = {"test": True} if dry_run else None
    job = await salt_client.local_async(
        tgt=tgt,
        fun="state.apply",
        arg=[state] if state else None,
        kwarg=kwarg,
        tgt_type=tgt_type,
    )
    jid = job["jid"]
    minions = job["minions"]

    if chat_data is not None:
        chat_data["last_context"] = f"Last Salt JID: {jid}."

    if not minions:
        await app.bot.edit_message_text(
            chat_id=chat_id,
            message_id=message_id,
            text=f"ℹ️ <b>No minions matched:</b> {summary}",
            parse_mode="HTML",
        )
        return

    await app.bot.edit_message_text(
        chat_id=chat_id,
        message_id=message_id,
        text=(
            f"⏳ <b>Running:</b> {summary}\n"
            f"<code>JID {html.escape(jid)}</code> · {len(minions)} minion(s) targeted..."
        ),
        parse_mode="HTML",
    )

    tasks: set[asyncio.Task] = app.bot_data.setdefault("salt_tasks", set())
    task = asyncio.create_task(
        poll_salt_job(
            app=app,
            chat_id=chat_id,
            message_id=message_id,
            jid=jid,
            tgt=tgt,
            expected_minions=minions,
            summary=summary,
            is_dry_run=dry_run,
            tgt_type=tgt_type,
        )
    )
    tasks.add(task)
    task.add_done_callback(tasks.discard)


def salt_job_keyboard(jid: str) -> InlineKeyboardMarkup:
    """Return an inline Refresh button for a Salt JID."""
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("🔄 Refresh", callback_data=f"salt_job:{jid}")]
    ])


async def fetch_salt_job_status(
    context: ContextTypes.DEFAULT_TYPE, raw_jid: str
) -> dict:
    """Query active minions (saltutil.running) and completed returns (jobs.lookup_jid) for a JID."""
    salt_client = salt(context)
    if not salt_client:
        return {"error": "Salt API is not configured (set SALT_URL in .env)."}

    jid = raw_jid.strip().lstrip("#")
    if not jid.isdigit():
        return {"error": "A valid numeric Salt JID is required."}

    try:
        running_raw = await asyncio.wait_for(
            salt_client.local(tgt="*", fun="saltutil.running"), timeout=8.0
        )
    except Exception:
        running_raw = {}

    lookup_raw = await salt_client.runner("jobs.lookup_jid", kwarg={"jid": jid})
    returned, pid_running = unwrap_salt_jid_return(lookup_raw)

    running_set: list[str] = list(pid_running)
    if isinstance(running_raw, dict):
        for minion, jobs in running_raw.items():
            if isinstance(jobs, list) and any(str(j.get("jid")) == jid for j in jobs):
                if str(minion) not in running_set:
                    running_set.append(str(minion))

    all_minions = list(dict.fromkeys([*running_set, *returned.keys()]))
    labels = await minion_display_map(context, all_minions)

    return {
        "jid": jid,
        "running": running_set,
        "returned": returned,
        "labels": labels,
    }


def format_salt_job_status(data: dict) -> str:
    """Format combined saltutil.running + jobs.lookup_jid data into Telegram HTML."""
    if "error" in data:
        return f"⚠ {html.escape(str(data['error']))}"

    jid = html.escape(data["jid"])
    running: list[str] = data.get("running") or []
    returned: dict = data.get("returned") or {}
    labels: dict[str, str] = data.get("labels") or {}

    if not running and not returned:
        return (
            f"🧂 <b>Job</b> <code>{jid}</code>: <i>no running tasks or stored results found</i> "
            f"(invalid JID or expired from job cache)."
        )

    state_badge = (
        f"⏳ <b>Running on {len(running)} minion(s)</b>"
        if running
        else "✅ <b>Completed</b>"
    )
    lines = [f"🧂 <b>Job</b> <code>{jid}</code> — {state_badge}"]

    if running:
        active_names = ", ".join(
            f"<b>{html.escape(labels.get(m, m))}</b>" for m in running
        )
        lines.append(f"• Still running: {active_names}")

    if returned:
        lines.append(f"• Returned ({len(returned)}):")
        for minion, val in returned.items():
            display = html.escape(labels.get(str(minion), str(minion)))
            if isinstance(val, dict) and val and all(
                isinstance(v, dict) and "result" in v for v in val.values()
            ):
                lines.extend(format_salt_state_apply({minion: val}, labels=labels))
            else:
                preview = (
                    "✅ True"
                    if val is True
                    else ("❌ False" if val is False else html.escape(str(val))[:200])
                )
                lines.append(f"   └ <b>{display}</b>: {preview}")

    return "\n".join(lines)[:4096]


async def fetch_salt_services(
    context: ContextTypes.DEFAULT_TYPE,
    raw_target: str,
    name_filter: str = "",
    state_filter: str = "all",
) -> dict:
    """Fetch services with runtime (running/not running) and boot (enabled/disabled) states."""
    salt_client = salt(context)
    if not salt_client:
        return {"error": "Salt API is not configured (set SALT_URL in .env)."}

    needle = raw_target.strip()
    if not needle:
        return {"error": "Target hostname is required."}

    minion_id, display_tgt = await resolve_salt_target(context, needle)

    enabled_raw, disabled_raw, status_raw = await asyncio.gather(
        salt_client.local(tgt=minion_id, fun="service.get_enabled"),
        salt_client.local(tgt=minion_id, fun="service.get_disabled"),
        salt_client.local(tgt=minion_id, fun="service.status", arg=["*"]),
    )

    all_minions = list(
        dict.fromkeys([*enabled_raw.keys(), *disabled_raw.keys(), *status_raw.keys()])
    )
    labels = await minion_display_map(context, all_minions)

    kw = name_filter.strip().lower()
    st = state_filter.strip().lower() or "all"
    per_minion: dict[str, list[dict] | str] = {}

    for minion in all_minions:
        en_val = enabled_raw.get(minion)
        dis_val = disabled_raw.get(minion)
        st_val = status_raw.get(minion)

        if not isinstance(en_val, list) and not isinstance(dis_val, list) and not isinstance(st_val, dict):
            per_minion[minion] = str(st_val or en_val or dis_val or "unavailable")
            continue

        enabled_set = {str(s) for s in en_val} if isinstance(en_val, list) else set()
        disabled_set = {str(s) for s in dis_val} if isinstance(dis_val, list) else set()
        status_map = (
            {str(k): bool(v) for k, v in st_val.items()}
            if isinstance(st_val, dict)
            else {}
        )

        service_names = sorted(enabled_set | disabled_set | set(status_map.keys()))
        entries = []
        for svc in service_names:
            if kw and kw not in svc.lower():
                continue

            running = status_map.get(svc)
            boot = (
                "enabled"
                if svc in enabled_set
                else ("disabled" if svc in disabled_set else "static")
            )

            if st == "running" and running is not True:
                continue
            if st == "not_running" and running is not False:
                continue
            if st == "enabled" and boot != "enabled":
                continue
            if st == "disabled" and boot != "disabled":
                continue

            entries.append({
                "name": svc,
                "running": running,
                "boot": boot,
            })

        per_minion[minion] = entries

    return {
        "target": display_tgt,
        "filter": kw,
        "state": st,
        "result": per_minion,
        "labels": labels,
    }


def build_context_note(tool_name: str, result: object) -> str:
    """Produce a tiny 1-line context note (~15 tokens) for follow-up queries."""
    if tool_name in ("get_open_problems", "search_problems") and isinstance(result, list) and result:
        ids = ", ".join(f"#{p['eventid']}" for p in result[:5])
        return f"Last listed problems: {ids}."
    if tool_name in ("get_host_health", "get_host_metric") and isinstance(result, dict) and result.get("host"):
        return f"Last inspected host: {result['host']}."
    if tool_name == "find_hosts" and isinstance(result, list) and result:
        names = ", ".join(h["host"] for h in result[:5])
        return f"Last found hosts: {names}."
    if tool_name in ("list_hosts_by_status", "get_hosts_with_problems") and isinstance(result, dict) and result.get("hosts"):
        names = ", ".join(h["host"] for h in result["hosts"][:5])
        return f"Last listed hosts: {names}."
    if tool_name == "salt_job_status" and isinstance(result, dict) and result.get("jid"):
        return f"Last Salt JID: {result['jid']}."
    if tool_name.startswith("salt_") and isinstance(result, dict) and result.get("target"):
        return f"Last Salt target: {result['target']}."
    return ""


def format_direct_reply(tool_name: str, result: object) -> str:
    """Deterministic Python formatter for ALL Zabbix & Salt tools (Telegram HTML)."""
    if isinstance(result, dict) and "error" in result:
        return f"⚠ {html.escape(str(result['error']))}"

    if tool_name in ("get_open_problems", "search_problems") and isinstance(result, list):
        if not result:
            return "🎉 No open problems."
        lines = []
        for p in result:
            badges = []
            if p.get("ack"):
                badges.append("✅ ack")
            if p.get("suppressed"):
                badges.append("🔇 suppressed")
            badge_str = f" [{' · '.join(badges)}]" if badges else ""
            hosts = html.escape(", ".join(p.get("hosts") or []) or "?")
            emoji = p.get("severity_emoji", "•")
            lines.append(
                f"{emoji} <b>[{hosts}]</b> {html.escape(p['name'])}{badge_str}\n"
                f"   <code>#{html.escape(str(p['eventid']))}</code> · {html.escape(p['severity'])} · {html.escape(p['time'])}"
            )
        return "\n".join(lines)

    if tool_name == "list_hosts_by_status" and isinstance(result, dict):
        hosts = result.get("hosts", [])
        if not hosts:
            return f"No hosts found with status: <b>{html.escape(str(result.get('filter')))}</b>."
        lines = []
        for h in hosts:
            err = f" — <i>{html.escape(h['error'])}</i>" if h.get("error") else ""
            lines.append(
                f"{h['availability']} <b>{html.escape(h['name'])}</b> ({html.escape(h['host'])}){err}"
            )
        return (
            f"Hosts (<b>{html.escape(str(result['filter']))}</b>: {result['count']}):\n"
            + "\n".join(lines)
        )

    if tool_name == "get_hosts_with_problems" and isinstance(result, dict):
        hosts = result.get("hosts", [])
        min_sev = html.escape(str(result.get("min_severity", "Not classified")))
        min_probs = int(result.get("min_problems") or 1)
        count_note = f" and ≥ <b>{min_probs}</b> problems" if min_probs > 1 else ""
        if not hosts:
            return f"🎉 No hosts have open problems with severity ≥ <b>{min_sev}</b>{count_note}."
        lines = [f"Hosts with problems ≥ <b>{min_sev}</b>{count_note} ({result['host_count']}):"]
        for h in hosts:
            top_emoji = SEV.get(int(h["max_severity"]), ("•", "?"))[0]
            prob_list = "; ".join(
                f"{p['emoji']} {html.escape(p['name'])} (<code>#{html.escape(str(p['eventid']))}</code>)"
                for p in h["problems"][:5]
            )
            extra = f" (+{len(h['problems']) - 5} more)" if len(h["problems"]) > 5 else ""
            lines.append(
                f"{top_emoji} <b>{html.escape(h['name'])}</b> ({html.escape(h['host'])}) — "
                f"{len(h['problems'])} problem(s): {prob_list}{extra}"
            )
        return "\n".join(lines)

    if tool_name == "get_problem_stats" and isinstance(result, dict):
        emoji_by_label = {label: emoji for emoji, label in SEV.values()}
        total = sum(int(v) for k, v in result.items() if k in emoji_by_label)
        lines = [
            f"{emoji_by_label.get(k, '🔇')} {html.escape(k)}: <b>{v}</b>"
            for k, v in result.items()
        ]
        return f"Open problems: <b>{total}</b>\n" + "\n".join(lines)

    if tool_name == "get_host_health" and isinstance(result, dict):
        if "hosts" in result:
            return format_direct_reply("list_hosts_by_status", result)
        lines = [
            f"<b>{html.escape(result['visible_name'])}</b> ({html.escape(result['host'])})",
            f"Status: {'enabled' if result['enabled'] else 'disabled'} · Availability: {result['availability']}",
        ]
        if result.get("interface_error"):
            since = f" (since {html.escape(result['errors_since'])})" if result.get("errors_since") else ""
            lines.append(f"Error{since}: <i>{html.escape(result['interface_error'])}</i>")

        probs = result.get("open_problems") or []
        lines.append(f"\nOpen problems: <b>{len(probs)}</b>")
        for p in probs[:10]:
            lines.append(f"  • {html.escape(p)}")

        items = result.get("recent_items") or []
        if items:
            lines.append("\nRecent items:")
            for it in items[:10]:
                state = "" if it["ok"] else " [unsupported]"
                lines.append(
                    f"  • {html.escape(it['name'])}: <b>{html.escape(str(it['value']))}</b>"
                    f"{state} ({html.escape(it['time'])})"
                )
        return "\n".join(lines)

    if tool_name == "find_hosts":
        if isinstance(result, dict) and "hosts" in result:
            return format_direct_reply("list_hosts_by_status", result)
        if isinstance(result, list):
            if not result:
                return "No matching hosts found."
            return "\n".join(
                f"{h['availability']} <b>{html.escape(h['name'])}</b> ({html.escape(h['host'])})"
                for h in result
            )

    if tool_name == "get_host_metric" and isinstance(result, dict):
        lines = [
            f"<b>{html.escape(result['host'])}</b> — {html.escape(result['metric_query'])}:"
        ]
        for it in result.get("items") or []:
            line = (
                f"• {html.escape(it['name'])}: <b>{html.escape(it['latest'])}</b> "
                f"({html.escape(it['updated'])})"
            )
            for k, v in it.items():
                if k.startswith("last_") and isinstance(v, dict):
                    line += (
                        f"\n   <i>{html.escape(k)}</i>: min {html.escape(v['min'])}, "
                        f"avg {html.escape(v['avg'])}, max {html.escape(v['max'])} ({v['samples']} samples)"
                    )
            lines.append(line)
        return "\n".join(lines)

    if tool_name == "update_problem" and isinstance(result, dict):
        probs = ", ".join(
            f"<code>#{html.escape(str(p['eventid']))}</code> ({html.escape(p['name'])})"
            for p in result.get("problems", [])
        )
        extra = (
            f" until <b>{html.escape(result['suppressed_until'])}</b>"
            if result.get("suppressed_until")
            else ""
        )
        return f"✅ <b>{html.escape(result['operation'].capitalize())}d</b>{extra}: {probs}"

    if tool_name == "salt_ping" and isinstance(result, dict):
        raw = result.get("result") or {}
        labels = result.get("labels") or {}
        if not raw:
            return f"Test ping (<b>{html.escape(result['target'])}</b>): <i>no minions matched</i>."
        lines = [f"🧂 <b>Test ping</b> (<b>{html.escape(result['target'])}</b>):"]
        for minion, ok in raw.items():
            display = html.escape(labels.get(str(minion), str(minion)))
            flag = "✅ pong" if ok is True else f"❌ {html.escape(str(ok))}"
            lines.append(f"• <b>{display}</b>: {flag}")
        return "\n".join(lines)

    if tool_name == "salt_list_services" and isinstance(result, dict):
        raw = result.get("result") or {}
        labels = result.get("labels") or {}
        kw = result.get("filter") or ""
        st = result.get("state") or "all"
        if not raw:
            return f"Services (<b>{html.escape(result['target'])}</b>): <i>no minions matched</i>."

        filter_bits = []
        if st != "all":
            filter_bits.append(st.replace("_", " "))
        if kw:
            filter_bits.append(f"matching '{kw}'")
        badge = f" [{', '.join(filter_bits)}]" if filter_bits else ""

        lines = [f"🧂 <b>Services</b> (<b>{html.escape(result['target'])}</b>){html.escape(badge)}:"]
        for minion, svcs in raw.items():
            display = html.escape(labels.get(str(minion), str(minion)))
            if not isinstance(svcs, list):
                lines.append(f"• <b>{display}</b>: {html.escape(str(svcs))}")
                continue
            if not svcs:
                lines.append(f"• <b>{display}</b>: <i>no matching services</i>")
                continue

            lines.append(f"• <b>{display}</b> ({len(svcs)}):")
            for item in svcs[:40]:
                run_icon = (
                    "🟢"
                    if item["running"] is True
                    else ("🔴" if item["running"] is False else "⚪")
                )
                run_lbl = (
                    "running"
                    if item["running"] is True
                    else ("not running" if item["running"] is False else "unknown")
                )
                lines.append(
                    f"   {run_icon} <code>{html.escape(item['name'])}</code> — "
                    f"{run_lbl} · {html.escape(item['boot'])}"
                )
            if len(svcs) > 40:
                lines.append(f"   <i>... (+{len(svcs) - 40} more; filter by name or state)</i>")
        return "\n".join(lines)[:4096]

    if tool_name == "salt_service_action" and isinstance(result, dict):
        raw = result.get("result") or {}
        labels = result.get("labels") or {}
        svc = html.escape(result["service"])
        if not raw:
            return f"Service <b>{svc}</b> (<b>{html.escape(result['target'])}</b>): <i>no minions matched</i>."
        lines = [f"🧂 <b>Service status:</b> <b>{svc}</b> (<b>{html.escape(result['target'])}</b>)"]
        for minion, active in raw.items():
            display = html.escape(labels.get(str(minion), str(minion)))
            flag = "🟢 running" if active is True else ("🔴 stopped" if active is False else html.escape(str(active)))
            lines.append(f"• <b>{display}</b>: {flag}")
        return "\n".join(lines)

    if tool_name == "salt_job_status" and isinstance(result, dict):
        return format_salt_job_status(result)

    return html.escape(json.dumps(result, ensure_ascii=False))


async def fetch_hosts_by_status(
    context: ContextTypes.DEFAULT_TYPE, status: str = "all", include_disabled: bool = False
) -> dict:
    params: dict = {
        "output": ["hostid", "host", "name", "status"],
        "selectInterfaces": ["interfaceid", "ip", "dns", "available", "errors_from", "error", "main"],
        "sortfield": "name",
        "limit": 500,
    }
    if not include_disabled:
        params["filter"] = {"status": "0"}

    hosts = await zbx_call(context, "host.get", params) or []
    target_map = {"unavailable": 2, "available": 1, "unknown": 0}
    target_code = target_map.get(status)

    matched = []
    for h in hosts:
        code, err_msg, err_from = host_availability(h)
        if target_code is not None and code != target_code:
            continue
        entry = {
            "host": h["host"],
            "name": h["name"],
            "availability": AVAIL.get(code, "unknown"),
        }
        if err_msg:
            entry["error"] = err_msg
        if err_from:
            entry["errors_since"] = ts(err_from)
        matched.append(entry)

    return {
        "filter": status,
        "count": len(matched),
        "hosts": matched[:50],
    }


async def fetch_hosts_with_problems(
    context: ContextTypes.DEFAULT_TYPE,
    min_severity: str = "not_classified",
    min_problems: int = 1,
    include_suppressed: bool = False,
) -> dict:
    min_sev_code = SEV_NAME_TO_INT.get(min_severity.strip().lower(), 0)
    min_count = max(1, int(min_problems or 1))
    probs = await open_problems(
        context, limit=1000, include_suppressed=include_suppressed
    )

    by_host: dict[str, dict] = {}
    for p in probs:
        sev = int(p.get("severity") or 0)
        if sev < min_sev_code:
            continue
        for h in p.get("hosts", []):
            hid = str(h["hostid"])
            entry = by_host.setdefault(hid, {
                "host": h["host"],
                "name": h["name"] or h["host"],
                "max_severity": sev,
                "problems": [],
            })
            entry["max_severity"] = max(entry["max_severity"], sev)
            entry["problems"].append({
                "eventid": p["eventid"],
                "name": p["name"],
                "severity": SEV.get(sev, ("•", "Unknown"))[1],
                "emoji": SEV.get(sev, ("•", "Unknown"))[0],
            })

    filtered = [
        item for item in by_host.values() if len(item["problems"]) >= min_count
    ]
    ranked = sorted(
        filtered,
        key=lambda item: (-len(item["problems"]), -item["max_severity"], item["name"].lower()),
    )
    return {
        "min_severity": SEV.get(min_sev_code, ("•", "Not classified"))[1],
        "min_problems": min_count,
        "host_count": len(ranked),
        "hosts": ranked[:50],
    }


async def fetch_host_metric(
    context: ContextTypes.DEFAULT_TYPE,
    host_query: str,
    metric_query: str,
    minutes: int = 0,
) -> dict:
    needle_host = host_query.strip()
    needle_metric = metric_query.strip()

    if not needle_host or needle_host.lower() in STATUS_STOPWORDS:
        return {"error": "A specific hostname is required for metric lookups."}
    if not needle_metric:
        return {"error": "metric_query is required (e.g., 'cpu', 'memory', 'disk')."}

    host = await resolve_host(context, needle_host)
    if not host:
        return {"error": f"No host matching '{needle_host}'"}

    hid = host["hostid"]
    search_term = METRIC_SYNONYMS.get(needle_metric.lower(), needle_metric)

    items = await zbx_call(context, "item.get", {
        "hostids": [hid],
        "filter": {"status": "0", "state": "0"},
        "search": {"name": search_term, "key_": search_term},
        "searchByAny": True,
        "output": ["itemid", "name", "key_", "lastvalue", "lastclock", "units", "value_type", "state"],
        "sortfield": "name",
        "limit": 12,
    }) or []

    if not items:
        return {
            "host": host["name"] or host["host"],
            "error": f"No supported items matching '{needle_metric}' found on this host.",
        }

    lookback = max(0, min(int(minutes or 0), 10080))
    time_from = int(time.time()) - (lookback * 60) if lookback > 0 else 0

    results = []
    for it in items:
        vtype = int(it.get("value_type", 0))
        units = it.get("units") or ""
        last_clock = int(it.get("lastclock") or 0)

        entry = {
            "name": it["name"],
            "key": it["key_"],
            "latest": format_value(it.get("lastvalue", ""), units),
            "updated": ts(last_clock) if last_clock else "never",
            "supported": int(it.get("state", 0)) == 0,
        }

        if lookback > 0 and vtype in (0, 3):
            hist = await zbx_call(context, "history.get", {
                "history": vtype,
                "itemids": [it["itemid"]],
                "time_from": time_from,
                "output": ["value"],
                "limit": 500,
            }) or []
            nums = []
            for row in hist:
                try:
                    nums.append(float(row["value"]))
                except (ValueError, TypeError):
                    pass
            if nums:
                entry[f"last_{lookback}m"] = {
                    "min": format_value(str(min(nums)), units),
                    "avg": format_value(str(sum(nums) / len(nums)), units),
                    "max": format_value(str(max(nums)), units),
                    "samples": len(nums),
                }

        results.append(entry)

    return {
        "host": host["name"] or host["host"],
        "metric_query": needle_metric,
        "items": results,
    }


async def manage_problem_event(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    operation: str,
    eventids: list[str] | None = None,
    host_query: str = "",
    keyword: str = "",
    message: str = "",
    suppress_minutes: int = 0,
) -> dict:
    clean_ids = [
        str(eid).strip().lstrip("#")
        for eid in (eventids or [])
        if str(eid).strip().lstrip("#").isdigit()
    ]
    needle_host = host_query.strip()
    needle_kw = keyword.strip().lower()

    if clean_ids:
        existing = await zbx_call(context, "problem.get", {
            "eventids": clean_ids,
            "output": ["eventid", "name", "acknowledged", "suppressed"],
        }) or []
        if not existing:
            return {"error": f"No open problems found with eventid(s): {', '.join(clean_ids)}"}
    else:
        if not needle_host and not needle_kw:
            return {"error": "Provide numeric eventid(s) or a hostname/keyword (e.g., 'disk problem on Cameron')."}

        hostids = None
        if needle_host and needle_host.lower() not in STATUS_STOPWORDS:
            host = await resolve_host(context, needle_host)
            if not host:
                return {"error": f"No host matching '{needle_host}'"}
            hostids = [host["hostid"]]

        candidates = await open_problems(
            context, limit=50, include_suppressed=True, hostids=hostids
        )
        if needle_kw and needle_kw not in ("all", "problem", "problems", "alert", "alerts"):
            candidates = [
                p for p in candidates if matches_alert_keyword(p["name"], needle_kw)
            ]

        if not candidates:
            target = f" on '{needle_host}'" if needle_host else ""
            kw_note = f" matching '{keyword}'" if needle_kw else ""
            return {"error": f"No open problems found{target}{kw_note}."}

        if len(candidates) > 1 and needle_kw != "all":
            choices = ", ".join(f"#{p['eventid']} ({p['name']})" for p in candidates[:5])
            return {
                "error": (
                    f"Multiple open problems matched ({len(candidates)}): {choices}. "
                    f"Specify the #eventid or say 'all' to update all of them."
                )
            }

        existing = candidates

    valid_ids = [p["eventid"] for p in existing]
    op = operation.strip().lower()

    op_bitmask = {
        "close": 1,
        "acknowledge": 2,
        "comment": 4,
        "unacknowledge": 16,
        "suppress": 32,
        "unsuppress": 64,
    }
    if op not in op_bitmask:
        return {"error": f"Unsupported operation '{operation}'."}

    action = op_bitmask[op]
    params: dict = {
        "eventids": valid_ids,
        "action": action,
    }

    actor = (
        f"@{update.effective_user.username}"
        if update.effective_user and update.effective_user.username
        else str(update.effective_user.id if update.effective_user else "telegram")
    )
    clean_msg = message.strip()

    if op == "comment":
        if not clean_msg:
            return {"error": "A non-empty message is required when operation is 'comment'."}
        params["message"] = f"[{actor}] {clean_msg}"
    elif clean_msg:
        params["action"] |= 4
        params["message"] = f"[{actor}] {clean_msg}"
    elif op in ("acknowledge", "suppress", "close"):
        params["action"] |= 4
        params["message"] = f"{op.capitalize()}d via Telegram by {actor}"

    if op == "suppress":
        mins = max(0, min(int(suppress_minutes or 0), 43200))
        params["suppress_until"] = (int(time.time()) + mins * 60) if mins > 0 else 0

    res = await zbx_call(context, "event.acknowledge", params)
    updated_ids = (res or {}).get("eventids", valid_ids)

    summary = {
        "status": "ok",
        "operation": op,
        "updated_eventids": updated_ids,
        "problems": [{"eventid": p["eventid"], "name": p["name"]} for p in existing],
    }
    if op == "suppress":
        summary["suppressed_until"] = (
            ts(params["suppress_until"]) if params["suppress_until"] > 0 else "indefinite"
        )
    return summary


async def run_tool(
    update: Update, context: ContextTypes.DEFAULT_TYPE, name: str, args: dict
) -> object:
    t_tool = time.monotonic()
    log.info("Running tool %s with args=%s", name, args)
    try:
        if name == "list_hosts_by_status":
            status = str(args.get("status", "all")).lower()
            include_disabled = bool(args.get("include_disabled", False))
            return await fetch_hosts_by_status(context, status, include_disabled)

        if name == "get_hosts_with_problems":
            min_sev = str(args.get("min_severity") or "not_classified")
            min_probs = int(args.get("min_problems") or 1)
            include_suppressed = bool(args.get("include_suppressed", False))
            return await fetch_hosts_with_problems(context, min_sev, min_probs, include_suppressed)

        if name == "get_open_problems":
            limit = max(1, min(int(args.get("limit", 10)), 50))
            state_filter = str(args.get("state_filter") or "all").strip().lower()
            include_suppressed = (
                bool(args.get("include_suppressed", False))
                or state_filter in ("acknowledged", "suppressed")
            )
            ack_filter = (
                True if state_filter == "acknowledged"
                else False if state_filter == "unacknowledged"
                else None
            )
            host_filter = str(args.get("host_query") or "").strip()

            if host_filter and host_filter.lower() not in STATUS_STOPWORDS:
                host = await resolve_host(context, host_filter)
                if host:
                    problems = await open_problems(
                        context,
                        limit=limit,
                        include_suppressed=True,
                        hostids=[host["hostid"]],
                        acknowledged=ack_filter,
                    )
                    if state_filter == "suppressed":
                        problems = [p for p in problems if int(p.get("suppressed") or 0) == 1]
                    return [serialize_problem(p) for p in problems[:limit]]

                all_probs = await open_problems(
                    context, 1000, include_suppressed=True, acknowledged=ack_filter
                )
                matched = [
                    p for p in all_probs
                    if matches_alert_keyword(p["name"], host_filter)
                    and (state_filter != "suppressed" or int(p.get("suppressed") or 0) == 1)
                ]
                return [serialize_problem(p) for p in matched[:limit]]

            problems = await open_problems(
                context,
                limit=limit,
                include_suppressed=include_suppressed,
                acknowledged=ack_filter,
            )
            if state_filter == "suppressed":
                problems = [p for p in problems if int(p.get("suppressed") or 0) == 1]
            return [serialize_problem(p) for p in problems[:limit]]

        if name == "search_problems":
            kw = str(args.get("keyword", "")).strip().lower()
            if not kw:
                return {"error": "keyword is required"}
            all_probs = await open_problems(context, 1000, include_suppressed=True)
            matched = [
                p for p in all_probs
                if matches_alert_keyword(p["name"], kw)
                or any(
                    kw in (h.get("name") or "").lower()
                    or kw in (h.get("host") or "").lower()
                    for h in p.get("hosts", [])
                )
            ]
            return [serialize_problem(p) for p in matched[:25]]

        if name == "get_problem_stats":
            counts = dict.fromkeys(SEV, 0)
            suppressed_count = 0
            for p in await open_problems(context, 1000, include_suppressed=True):
                counts[int(p["severity"])] += 1
                if int(p.get("suppressed") or 0) == 1:
                    suppressed_count += 1
            stats = {label: counts[sev] for sev, (_, label) in SEV.items()}
            if suppressed_count:
                stats["Suppressed (included above)"] = suppressed_count
            return stats

        if name == "get_host_health":
            needle = str(args.get("host_query", "")).strip()
            if not needle or needle.lower() in STATUS_STOPWORDS:
                status = (
                    "unavailable"
                    if needle.lower() in {"unavailable", "down", "offline", "unreachable"}
                    else "all"
                )
                return await fetch_hosts_by_status(context, status)

            host = await resolve_host(context, needle, {
                "selectInterfaces": ["available", "errors_from", "error", "main"],
            })
            if not host:
                return {"error": f"No host matching '{needle}'"}

            hid = host["hostid"]
            avail, err_msg, errors_from = host_availability(host)

            host_probs = await open_problems(
                context, limit=25, include_suppressed=True, hostids=[hid]
            )
            problems = [
                f"{p['name']}{' [suppressed]' if int(p.get('suppressed') or 0) == 1 else ''}"
                for p in host_probs
            ]
            items = await zbx_call(context, "item.get", {
                "hostids": [hid],
                "filter": {"status": "0", "state": "0"},
                "output": ["name", "lastclock", "lastvalue", "state"],
                "sortfield": "name",
                "limit": 10,
            }) or []
            return {
                "host": host["host"],
                "visible_name": host["name"],
                "enabled": int(host["status"]) == 0,
                "availability": AVAIL.get(avail, "unknown"),
                "interface_error": err_msg or None,
                "errors_since": ts(errors_from) if errors_from else None,
                "open_problems": problems[:10],
                "recent_items": [
                    {
                        "name": it["name"],
                        "value": it["lastvalue"],
                        "ok": int(it["state"]) == 0,
                        "time": ts(it["lastclock"]) if int(it.get("lastclock") or 0) else "never",
                    }
                    for it in items
                ],
            }

        if name == "find_hosts":
            needle = str(args.get("query", "")).strip()
            if not needle or needle.lower() in STATUS_STOPWORDS:
                status = (
                    "unavailable"
                    if needle.lower() in {"unavailable", "down", "offline", "unreachable"}
                    else "all"
                )
                return await fetch_hosts_by_status(context, status)

            hosts = await zbx_call(context, "host.get", {
                "search": {"host": needle, "name": needle},
                "searchByAny": True,
                "searchWildcardsEnabled": True,
                "output": ["hostid", "host", "name", "status"],
                "selectInterfaces": ["available", "error", "errors_from"],
                "limit": 25,
            }) or []
            return [
                {
                    "host": h["host"],
                    "name": h["name"],
                    "availability": AVAIL.get(host_availability(h)[0], "unknown"),
                }
                for h in hosts
            ]

        if name == "get_host_metric":
            return await fetch_host_metric(
                context,
                host_query=str(args.get("host_query", "")),
                metric_query=str(args.get("metric_query", "")),
                minutes=int(args.get("minutes") or 0),
            )

        if name == "update_problem":
            return await manage_problem_event(
                update=update,
                context=context,
                operation=str(args.get("operation", "")),
                eventids=args.get("eventids") or [],
                host_query=str(args.get("host_query") or ""),
                keyword=str(args.get("keyword") or ""),
                message=str(args.get("message") or ""),
                suppress_minutes=int(args.get("suppress_minutes") or 0),
            )

        # ---------- SaltStack tools ----------
        if name.startswith("salt_"):
            salt_client = salt(context)
            if not salt_client:
                return {"error": "Salt API is not configured (set SALT_URL in .env)."}

            if name == "salt_ping":
                raw_tgt = str(args.get("target") or "*").strip() or "*"
                minion_id, display_tgt = await resolve_salt_target(context, raw_tgt)
                res = await salt_client.local(tgt=minion_id, fun="test.ping")
                labels = await minion_display_map(context, list(res.keys()))
                return {"target": display_tgt, "result": res, "labels": labels}

            if name == "salt_list_services":
                return await fetch_salt_services(
                    context=context,
                    raw_target=str(args.get("target") or ""),
                    name_filter=str(args.get("filter") or ""),
                    state_filter=str(args.get("state") or "all"),
                )

            if name == "salt_service_action":
                raw_tgt = str(args.get("target") or "").strip()
                svc = str(args.get("service") or "").strip()
                act = str(args.get("action") or "").strip().lower()
                if not raw_tgt or not svc:
                    return {"error": "Both target hostname and service name are required."}

                minion_id, display_tgt = await resolve_salt_target(context, raw_tgt)
                if act == "status":
                    res = await salt_client.local(tgt=minion_id, fun="service.status", arg=[svc])
                    labels = await minion_display_map(context, list(res.keys()))
                    return {"target": display_tgt, "service": svc, "result": res, "labels": labels}

                action_map = {
                    "start": ("service.start", "Start"),
                    "stop": ("service.stop", "Stop"),
                    "restart": ("service.restart", "Restart"),
                    "enable": ("service.enable", "Enable"),
                    "disable": ("service.disable", "Disable"),
                }
                if act not in action_map:
                    return {"error": f"Unsupported service action '{act}'."}

                salt_fun, verb = action_map[act]
                return stage_salt_confirmation(
                    update=update,
                    context=context,
                    summary=f"{verb} service <b>{html.escape(svc)}</b> on <b>{html.escape(display_tgt)}</b>",
                    salt_call={"fun": salt_fun, "tgt": minion_id, "arg": [svc]},
                )

            if name == "salt_apply_state":
                raw_tgt = str(args.get("target") or "").strip()
                raw_state = str(args.get("state") or "").strip()
                dry_run = bool(args.get("test", False))
                if not raw_tgt:
                    return {"error": "Target hostname is required."}

                minion_id, display_tgt = await resolve_salt_target(context, raw_tgt)
                is_highstate = raw_state.lower() in ("", "highstate", "high", "all", "none")
                state_arg = None if is_highstate else raw_state
                target_desc = (
                    "the <b>highstate</b>"
                    if is_highstate
                    else f"state <b>{html.escape(raw_state)}</b>"
                )
                dry_suffix = " (test=True)" if dry_run else ""
                summary = f"Apply {target_desc} to <b>{html.escape(display_tgt)}</b>{dry_suffix}"

                if dry_run:
                    return {
                        "async_state_job": True,
                        "tgt": minion_id,
                        "state": state_arg,
                        "dry_run": True,
                        "summary": summary,
                    }

                return stage_salt_confirmation(
                    update=update,
                    context=context,
                    summary=summary,
                    salt_call={
                        "async": True,
                        "fun": "state.apply",
                        "tgt": minion_id,
                        "arg": [state_arg] if state_arg else [],
                    },
                )

            if name == "salt_job_status":
                return await fetch_salt_job_status(context, str(args.get("jid") or ""))

        return {"error": f"Unknown tool: {name}"}
    finally:
        log.info("Tool %s finished in %.2fs", name, time.monotonic() - t_tool)

# ---------- handlers ----------

async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "Zabbix & Salt bot\n"
        "/problems [n] — open problems (default 15)\n"
        "/stats — problems by severity\n"
        "/hosts — hosts with problem counts\n"
        "/health <host> — host health + recent items\n"
        "/find <text> — search hosts\n"
        "/match <text> — problems matching text\n"
        "/highstate <host> [test] — apply Salt highstate\n"
        "/state <host> <sls> [test] — apply a Salt SLS state\n"
        "/job <jid> — check Salt job status & result\n"
        "/clear — reset conversation context"
    )


async def cmd_clear(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    context.chat_data.pop("last_context", None)
    await update.message.reply_text("🧹 Conversation context cleared.")


async def cmd_problems(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    try:
        raw_limit = int(context.args[0]) if context.args else 15
    except ValueError:
        await update.message.reply_text("Usage: /problems [number]")
        return
    limit = max(1, min(raw_limit, 100))

    problems = await open_problems(context, limit)
    if not problems:
        await update.message.reply_text("🎉 No open problems.")
        return

    lines = []
    for p in problems[:limit]:
        emoji, _ = SEV.get(int(p["severity"]), ("•", "?"))
        host_list = p.get("hosts", [])
        primary = (
            html.escape(host_list[0]["name"] or host_list[0]["host"])
            if host_list
            else "?"
        )
        hosts = ", ".join(html.escape(h["name"] or h["host"]) for h in host_list)
        badges = problem_badges(p)

        lines.append(
            f"{emoji} <b>[{primary}]</b> {html.escape(p['name'])}{badges}\n"
            f"   <code>#{p['eventid']}</code> · {hosts} · {ts(p['clock'])}"
        )
    await update.message.reply_text("\n".join(lines), parse_mode="HTML")


async def cmd_stats(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    counts = dict.fromkeys(SEV, 0)
    for p in await open_problems(context, 1000):
        counts[int(p["severity"])] += 1
    body = "\n".join(
        f"{emoji} {label}: <b>{counts[sev]}</b>"
        for sev, (emoji, label) in SEV.items()
    )
    await update.message.reply_text(
        f"Open problems: <b>{sum(counts.values())}</b>\n{body}",
        parse_mode="HTML",
    )


async def cmd_hosts(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    hosts = await zbx_call(context, "host.get", {
        "output": ["hostid", "host", "name", "status"],
        "selectInterfaces": ["available", "errors_from", "error", "main"],
        "sortfield": "name",
        "limit": 200,
    }) or []

    counts: dict[int, int] = {}
    for p in await open_problems(context, 1000):
        for h in p.get("hosts", []):
            hid = int(h["hostid"])
            counts[hid] = counts.get(hid, 0) + 1

    lines = []
    for h in hosts:
        n = counts.get(int(h["hostid"]), 0)
        is_disabled = int(h["status"]) != 0
        avail, _, _ = host_availability(h)

        if is_disabled:
            flag = "⏸️"
        elif avail == 2:
            flag = "❌"
        elif n > 0:
            flag = "🔴"
        else:
            flag = AVAIL.get(avail, "❔")

        suffix = " (disabled)" if is_disabled else (f" — {n} problem(s)" if n else "")
        lines.append(f"{flag} <b>{html.escape(h['name'])}</b>{suffix}")

    await update.message.reply_text("\n".join(lines) or "No hosts found.", parse_mode="HTML")


async def cmd_health(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    if not context.args:
        await update.message.reply_text("Usage: /health <hostname>")
        return
    needle = " ".join(context.args)

    host = await resolve_host(context, needle, {
        "selectInterfaces": ["available", "errors_from", "error", "main"],
    })
    if not host:
        await update.message.reply_text(f"No host matching “{html.escape(needle)}”.")
        return
    hid = host["hostid"]
    avail, _, errors_from = host_availability(host)

    problems = await open_problems(context, limit=25, include_suppressed=True, hostids=[hid])
    items = await zbx_call(context, "item.get", {
        "hostids": [hid],
        "filter": {"status": "0", "state": "0"},
        "output": ["name", "lastclock", "lastvalue", "state"],
        "sortfield": "name",
        "limit": 10,
    }) or []

    body = [
        f"<b>{html.escape(host['name'])}</b> ({html.escape(host['host'])})",
        f"Availability: {AVAIL.get(avail, '❔ unknown')}"
        f" · status: {'enabled' if int(host['status']) == 0 else 'disabled'}",
        f"Errors since: {ts(errors_from) if errors_from else 'n/a'}",
        f"\nOpen problems: <b>{len(problems)}</b>",
    ]
    for p in problems[:10]:
        emoji, label = SEV.get(int(p["severity"]), ("•", "?"))
        badges = problem_badges(p)
        body.append(f"  {emoji} {html.escape(p['name'])} [{label}]{badges} {ts(p['clock'])}")

    if items:
        body.append("\nRecent items:")
        for it in items:
            when = ts(it["lastclock"]) if int(it.get("lastclock") or 0) else "never"
            body.append(
                f"  {html.escape(it['name'])} — {html.escape(it['lastvalue'])} @ {when}"
            )

    await update.message.reply_text("\n".join(body), parse_mode="HTML")


async def cmd_find(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    needle = " ".join(context.args) if context.args else ""
    hosts = await zbx_call(context, "host.get", {
        "search": {"host": needle, "name": needle},
        "searchByAny": True,
        "searchWildcardsEnabled": True,
        "output": ["hostid", "name"],
        "limit": 25,
    }) or []
    if not hosts:
        await update.message.reply_text("Nothing found.")
        return
    await update.message.reply_text(
        "\n".join(html.escape(h["name"]) for h in hosts), parse_mode="HTML"
    )


async def cmd_match(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    needle = (" ".join(context.args) if context.args else "").lower()
    matched = [
        p for p in await open_problems(context, 1000, include_suppressed=True)
        if matches_alert_keyword(p["name"], needle)
        or any(
            needle in (h.get("name") or "").lower()
            or needle in (h.get("host") or "").lower()
            for h in p.get("hosts", [])
        )
    ]
    if not matched:
        await update.message.reply_text("No matching open problems.")
        return
    lines = []
    for p in matched[:25]:
        emoji, _ = SEV.get(int(p["severity"]), ("•", "?"))
        host = html.escape(p["hosts"][0]["name"]) if p.get("hosts") else "?"
        badges = problem_badges(p)
        lines.append(f"{emoji} <b>{host}</b> {html.escape(p['name'])}{badges} · {ts(p['clock'])}")
    await update.message.reply_text("\n".join(lines), parse_mode="HTML")


async def _handle_state_command(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    raw_tgt: str,
    state_arg: str | None,
    dry_run: bool,
) -> None:
    """Resolve target and either run dry-run immediately or stage inline confirmation."""
    if not salt(context):
        await update.message.reply_text("⚠ Salt API is not configured (set SALT_URL in .env).")
        return

    minion_id, display_tgt = await resolve_salt_target(context, raw_tgt)
    target_desc = (
        "the <b>highstate</b>"
        if not state_arg
        else f"state <b>{html.escape(state_arg)}</b>"
    )
    dry_suffix = " (test=True)" if dry_run else ""
    summary = f"Apply {target_desc} to <b>{html.escape(display_tgt)}</b>{dry_suffix}"

    if dry_run:
        sent = await update.message.reply_text(
            f"⏳ <b>Submitting:</b> {summary}...",
            parse_mode="HTML",
        )
        await launch_salt_state_job(
            app=context.application,
            chat_id=sent.chat_id,
            message_id=sent.message_id,
            tgt=minion_id,
            state=state_arg,
            summary=summary,
            dry_run=True,
            chat_data=context.chat_data,
        )
        return

    staged = stage_salt_confirmation(
        update=update,
        context=context,
        summary=summary,
        salt_call={
            "async": True,
            "fun": "state.apply",
            "tgt": minion_id,
            "arg": [state_arg] if state_arg else [],
        },
    )
    aid = staged["action_id"]
    keyboard = InlineKeyboardMarkup([
        [
            InlineKeyboardButton("✅ Confirm", callback_data=f"salt_ok:{aid}"),
            InlineKeyboardButton("❌ Cancel", callback_data=f"salt_no:{aid}"),
        ]
    ])
    await update.message.reply_text(
        confirmation_prompt_text(staged["summary"]),
        parse_mode="HTML",
        reply_markup=keyboard,
    )


async def cmd_highstate(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    if not context.args:
        await update.message.reply_text("Usage: /highstate <target> [test]")
        return

    args = list(context.args)
    dry_run = len(args) > 1 and args[-1].lower() in ("test", "--test", "dry")
    if dry_run:
        args.pop()

    raw_tgt = " ".join(args).strip()
    if not raw_tgt:
        await update.message.reply_text("Usage: /highstate <target> [test]")
        return

    await _handle_state_command(
        update=update,
        context=context,
        raw_tgt=raw_tgt,
        state_arg=None,
        dry_run=dry_run,
    )


async def cmd_state(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    args = list(context.args or [])
    dry_run = len(args) > 2 and args[-1].lower() in ("test", "--test", "dry")
    if dry_run:
        args.pop()

    if len(args) < 2:
        await update.message.reply_text("Usage: /state <target> <sls_name> [test]")
        return

    raw_sls = args[-1].strip()
    raw_tgt = " ".join(args[:-1]).strip()
    if not raw_tgt or not raw_sls:
        await update.message.reply_text("Usage: /state <target> <sls_name> [test]")
        return

    is_highstate = raw_sls.lower() in ("highstate", "high", "all", "none")
    await _handle_state_command(
        update=update,
        context=context,
        raw_tgt=raw_tgt,
        state_arg=None if is_highstate else raw_sls,
        dry_run=dry_run,
    )


async def cmd_job(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return
    if not context.args:
        await update.message.reply_text("Usage: /job <jid>")
        return
    data = await fetch_salt_job_status(context, context.args[0])
    if "jid" in data:
        context.chat_data["last_context"] = f"Last Salt JID: {data['jid']}."
    markup = (
        salt_job_keyboard(data["jid"])
        if data.get("jid") and (data.get("running") or not data.get("returned"))
        else None
    )
    await update.message.reply_text(
        format_salt_job_status(data),
        parse_mode="HTML",
        reply_markup=markup,
    )


async def handle_nl(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update):
        return

    user_text = update.message.text.strip()
    if not user_text:
        return

    await update.message.chat.send_action(ChatAction.TYPING)

    llm: httpx.AsyncClient = context.application.bot_data["llm"]
    last_ctx = context.chat_data.get("last_context", "")
    user_prompt = f"{user_text}\n({last_ctx})" if last_ctx else user_text

    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": user_prompt},
    ]

    t0 = time.monotonic()
    resp = await llm.post("/v1/chat/completions", json={
        "model": os.getenv("LLAMA_MODEL", "local-model"),
        "messages": messages,
        "tools": TOOLS,
        "tool_choice": "required",
        "parallel_tool_calls": False,
        "id_slot": 0,
        "cache_prompt": True,
        "temperature": 0.2,
        "presence_penalty": 1.5,
        "max_tokens": 120,
        "reasoning_effort": "off",
        "chat_template_kwargs": {"enable_thinking": False},
    })
    if resp.is_error:
        log.error("LLM HTTP %s: %s", resp.status_code, resp.text)
    resp.raise_for_status()
    log.info("LLM tool-routing took %.2fs", time.monotonic() - t0)

    msg = resp.json()["choices"][0]["message"]
    tool_calls = msg.get("tool_calls") or []

    if not tool_calls:
        content = (msg.get("content") or "").strip()
        if "</think>" in content:
            content = content.split("</think>", 1)[-1].strip()
        await update.message.reply_text((content or "⚠ Could not route query.")[:4096])
        return

    tc = tool_calls[0]
    fn = tc["function"]
    raw_args = fn.get("arguments") or "{}"
    args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args
    result = await run_tool(update, context, fn["name"], args)

    if note := build_context_note(fn["name"], result):
        context.chat_data["last_context"] = note

    if isinstance(result, dict) and result.get("async_state_job"):
        sent = await update.message.reply_text(
            f"⏳ <b>Submitting:</b> {result['summary']}...",
            parse_mode="HTML",
        )
        await launch_salt_state_job(
            app=context.application,
            chat_id=sent.chat_id,
            message_id=sent.message_id,
            tgt=result["tgt"],
            state=result["state"],
            summary=result["summary"],
            dry_run=result.get("dry_run", False),
            chat_data=context.chat_data,
        )
        return

    if isinstance(result, dict) and result.get("requires_confirmation"):
        aid = result["action_id"]
        keyboard = InlineKeyboardMarkup([
            [
                InlineKeyboardButton("✅ Confirm", callback_data=f"salt_ok:{aid}"),
                InlineKeyboardButton("❌ Cancel", callback_data=f"salt_no:{aid}"),
            ]
        ])
        await update.message.reply_text(
            confirmation_prompt_text(result["summary"]),
            parse_mode="HTML",
            reply_markup=keyboard,
        )
        return

    final_reply = format_direct_reply(fn["name"], result)
    markup = (
        salt_job_keyboard(result["jid"])
        if fn["name"] == "salt_job_status"
        and isinstance(result, dict)
        and result.get("jid")
        and (result.get("running") or not result.get("returned"))
        else None
    )
    await update.message.reply_text(
        final_reply[:4096], parse_mode="HTML", reply_markup=markup
    )


async def handle_salt_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    if not query or not query.data:
        return

    if not allowed(update):
        await query.answer("Not authorized.", show_alert=True)
        return

    action, _, action_id = query.data.partition(":")
    pending: dict = context.bot_data.get("pending_salt") or {}
    item = pending.get(action_id)

    if not item:
        await query.answer("This confirmation has expired or was already handled.", show_alert=True)
        await query.edit_message_reply_markup(reply_markup=None)
        return

    if query.from_user and item["user_id"] != query.from_user.id:
        await query.answer("Only the user who requested this action can confirm it.", show_alert=True)
        return

    # Consume immediately so double-taps cannot run the command twice
    pending.pop(action_id, None)

    if time.monotonic() - item["created"] > SALT_CONFIRM_TTL:
        await query.answer("Confirmation timed out.", show_alert=True)
        await query.edit_message_text(
            f"⌛ <b>Expired:</b> {item['summary']}",
            parse_mode="HTML",
        )
        return

    if action == "salt_no":
        await query.answer("Cancelled.")
        await query.edit_message_text(
            f"🚫 <b>Cancelled:</b> {item['summary']}",
            parse_mode="HTML",
        )
        return

    if action == "salt_ok":
        await query.answer("Executing command...")
        await query.edit_message_text(
            f"⏳ <b>Running:</b> {item['summary']}...",
            parse_mode="HTML",
        )
        salt_client = salt(context)
        if not salt_client:
            await query.edit_message_text("⚠ Salt API is not configured.")
            return

        try:
            call = item["salt_call"]
            if call.get("async") and query.message:
                state_arg = call["arg"][0] if call.get("arg") else None
                await launch_salt_state_job(
                    app=context.application,
                    chat_id=query.message.chat_id,
                    message_id=query.message.message_id,
                    tgt=call["tgt"],
                    state=state_arg,
                    summary=item["summary"],
                    dry_run=False,
                    chat_data=context.chat_data,
                    tgt_type=call.get("tgt_type", "glob"),
                )
                return

            res = await salt_client.local(
                tgt=call["tgt"],
                fun=call["fun"],
                arg=call.get("arg"),
                kwarg=call.get("kwarg"),
                tgt_type=call.get("tgt_type", "glob"),
            )
            labels = await minion_display_map(context, list(res.keys()))
            await query.edit_message_text(
                format_salt_result(item["summary"], res, fun=call["fun"], labels=labels),
                parse_mode="HTML",
            )
        except SaltError as exc:
            await query.edit_message_text(
                f"⚠ <b>Salt error:</b> {html.escape(str(exc))}",
                parse_mode="HTML",
            )
        except Exception:
            log.exception("Salt execution failed for %s", item["summary"])
            await query.edit_message_text("⚠ Internal error while running Salt command.")


async def handle_salt_job_refresh(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    if not query or not query.data:
        return

    if not allowed(update):
        await query.answer("Not authorized.", show_alert=True)
        return

    _, _, jid = query.data.partition(":")
    await query.answer("Refreshing job status...")

    data = await fetch_salt_job_status(context, jid)
    new_text = format_salt_job_status(data)[:4096]
    markup = (
        salt_job_keyboard(data["jid"])
        if data.get("jid") and (data.get("running") or not data.get("returned"))
        else None
    )

    if query.message and query.message.text_html == new_text:
        return

    await query.edit_message_text(
        text=new_text,
        parse_mode="HTML",
        reply_markup=markup,
    )


def guarded(func):
    """Turn handler exceptions into friendly replies."""
    async def wrapper(update: Update, context: ContextTypes.DEFAULT_TYPE):
        try:
            await func(update, context)
        except ZabbixError as exc:
            await update.message.reply_text(f"⚠ Zabbix error: {exc}")
        except SaltError as exc:
            await update.message.reply_text(f"⚠ Salt error: {exc}")
        except httpx.HTTPError as exc:
            await update.message.reply_text(f"⚠ Telegram/network error: {exc}")
        except Exception:
            log.exception("Unhandled error in %s", func.__name__)
            await update.message.reply_text("⚠ Internal error — see bot logs.")
    return wrapper


async def post_init(app: Application):
    app.bot_data["zbx"] = ZabbixAPI(
        os.environ["ZABBIX_URL"], os.environ["ZABBIX_USER"], os.environ["ZABBIX_PASSWORD"]
    )
    if salt_url := os.getenv("SALT_URL", "").strip():
        salt_user = os.getenv("SALT_USER", "").strip()
        salt_pass = os.getenv("SALT_PASSWORD", "").strip()
        if not salt_user or not salt_pass:
            log.warning("SALT_URL is set but SALT_USER or SALT_PASSWORD is missing; Salt disabled.")
        else:
            verify_ssl = os.getenv("SALT_VERIFY_SSL", "true").strip().lower() not in ("0", "false", "no")
            app.bot_data["salt"] = SaltAPI(
                url=salt_url,
                user=salt_user,
                password=salt_pass,
                eauth=os.getenv("SALT_EAUTH", "pam"),
                verify_ssl=verify_ssl,
                timeout=float(os.getenv("SALT_TIMEOUT", "60.0")),
            )
    app.bot_data["llm"] = httpx.AsyncClient(
        base_url=os.environ["LLAMA_URL"].rstrip("/"),
        timeout=120.0,
    )
    await app.bot.set_my_commands([
        BotCommand("problems", "Open problems"),
        BotCommand("stats", "Problems by severity"),
        BotCommand("hosts", "Hosts with problems"),
        BotCommand("health", "Health of one host"),
        BotCommand("find", "Search hosts"),
        BotCommand("match", "Search problems by text"),
        BotCommand("highstate", "Apply Salt highstate to a host"),
        BotCommand("state", "Apply a Salt SLS state to a host"),
        BotCommand("job", "Check Salt job status by JID"),
        BotCommand("clear", "Reset conversation context"),
    ])


async def post_shutdown(app: Application):
    for task in list(app.bot_data.get("salt_tasks") or []):
        task.cancel()
    if client := app.bot_data.get("zbx"):
        await client.close()
    if salt_client := app.bot_data.get("salt"):
        await salt_client.close()
    if llm := app.bot_data.get("llm"):
        await llm.aclose()


if __name__ == "__main__":
    app = (
        Application.builder()
        .token(os.environ["BOT_TOKEN"])
        .concurrent_updates(True)
        .post_init(post_init)
        .post_shutdown(post_shutdown)
        .build()
    )
    app.add_handler(CommandHandler("start", cmd_start))
    app.add_handler(CommandHandler("clear", cmd_clear))
    app.add_handler(CommandHandler("problems", guarded(cmd_problems)))
    app.add_handler(CommandHandler("stats", guarded(cmd_stats)))
    app.add_handler(CommandHandler("hosts", guarded(cmd_hosts)))
    app.add_handler(CommandHandler("health", guarded(cmd_health)))
    app.add_handler(CommandHandler("find", guarded(cmd_find)))
    app.add_handler(CommandHandler("match", guarded(cmd_match)))
    app.add_handler(CommandHandler("highstate", guarded(cmd_highstate)))
    app.add_handler(CommandHandler("state", guarded(cmd_state)))
    app.add_handler(CommandHandler("job", guarded(cmd_job)))
    app.add_handler(CallbackQueryHandler(handle_salt_callback, pattern=r"^salt_(ok|no):"))
    app.add_handler(CallbackQueryHandler(handle_salt_job_refresh, pattern=r"^salt_job:"))
    app.add_handler(MessageHandler(
        filters.TEXT & ~filters.COMMAND, guarded(handle_nl)))
    print("Bot is up. Ctrl+C to stop.")
    app.run_polling(allowed_updates=Update.ALL_TYPES)