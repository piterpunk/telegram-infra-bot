"""
Telegram bot for natural-language Zabbix 8.0 monitoring via llama.cpp.

Provenance:
- Initial prototype scaffolded with Qwen4-35B-A3B (llama.cpp).
- Debugged, refactored, and completed with Google Gemini.
"""

import html
import json
import logging
import os
import time
from datetime import datetime

import httpx
from dotenv import load_dotenv
from telegram import BotCommand, Update
from telegram.ext import Application, CommandHandler, ContextTypes, MessageHandler, filters
from telegram.constants import ChatAction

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

_bot_token = os.getenv("BOT_TOKEN", "")
if _bot_token:
    for handler in logging.getLogger().handlers:
        handler.addFilter(TokenRedactFilter(_bot_token))

log = logging.getLogger("bot")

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
    "Zabbix 8.0 router. Always pick ONE exact tool and arguments:\n"
    "- 'any/which/all hosts down/unavailable/up/offline' or 'list hosts' -> list_hosts_by_status\n"
    "- 'which hosts have problems / >1 problems / severity > warning' -> get_hosts_with_problems\n"
    "- 'show/list open/acknowledged/unacknowledged/suppressed problems' or 'problems on <host>' -> get_open_problems\n"
    "- 'disk/cpu/memory/network problems' or 'problems with <keyword>' -> search_problems\n"
    "- 'how many problems / stats / summary' -> get_problem_stats\n"
    "- 'health/status of <host>' -> get_host_health\n"
    "- 'cpu/ram/memory/disk/load/uptime/ping on <host>' -> get_host_metric\n"
    "- 'find/search host <name>' -> find_hosts\n"
    "- 'ack/suppress/unsuppress/close/comment #<id>' or '<problem> on <host>' -> update_problem"
)

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "list_hosts_by_status",
            "description": "List hosts filtered by availability status or get fleet overview.",
            "parameters": {
                "type": "object",
                "properties": {
                    "status": {
                        "type": "string",
                        "enum": ["unavailable", "available", "unknown", "all"],
                        "description": "Availability filter ('unavailable' for down/offline).",
                    },
                    "include_disabled": {
                        "type": "boolean",
                        "description": "Include disabled hosts (default false).",
                    },
                },
                "required": ["status"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_hosts_with_problems",
            "description": "List hosts that currently have open problems, filtered by minimum severity or problem count.",
            "parameters": {
                "type": "object",
                "properties": {
                    "min_severity": {
                        "type": "string",
                        "enum": ["not_classified", "info", "warning", "average", "high", "disaster"],
                        "description": "Minimum severity threshold (e.g., 'average' for higher than warning).",
                    },
                    "min_problems": {
                        "type": "integer",
                        "description": "Minimum number of open problems per host (e.g., 2 for 'more than one problem'). Default 1.",
                    },
                    "include_suppressed": {
                        "type": "boolean",
                        "description": "Include suppressed problems (default false).",
                    },
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_open_problems",
            "description": "List active open Zabbix problems, optionally filtered by host or acknowledgment/suppression state.",
            "parameters": {
                "type": "object",
                "properties": {
                    "limit": {"type": "integer", "description": "Max items (1-50)."},
                    "host_query": {"type": "string", "description": "Optional hostname (never a metric/alert type like 'disk')."},
                    "state_filter": {
                        "type": "string",
                        "enum": ["all", "acknowledged", "unacknowledged", "suppressed"],
                        "description": "Filter by problem state (default 'all').",
                    },
                    "include_suppressed": {"type": "boolean", "description": "Include suppressed problems (default false)."},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "search_problems",
            "description": "Search open problems by keyword or hostname.",
            "parameters": {
                "type": "object",
                "properties": {
                    "keyword": {"type": "string", "description": "Keyword in problem name or hostname."}
                },
                "required": ["keyword"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_problem_stats",
            "description": "Count open problems by severity.",
            "parameters": {"type": "object", "properties": {}},
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_host_health",
            "description": "Get status, errors, problems, and items for ONE specific host.",
            "parameters": {
                "type": "object",
                "properties": {
                    "host_query": {"type": "string", "description": "Hostname or visible name."}
                },
                "required": ["host_query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "find_hosts",
            "description": "Search monitored hosts by partial hostname (no status words).",
            "parameters": {
                "type": "object",
                "properties": {
                    "query": {"type": "string", "description": "Partial hostname or name."}
                },
                "required": ["query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "get_host_metric",
            "description": "Get specific metric values (CPU, RAM, disk, load, uptime) for one host.",
            "parameters": {
                "type": "object",
                "properties": {
                    "host_query": {"type": "string", "description": "Hostname or visible name."},
                    "metric_query": {"type": "string", "description": "Metric keyword (e.g. cpu, memory, disk)."},
                    "minutes": {"type": "integer", "description": "Lookback minutes (0 for latest)."},
                },
                "required": ["host_query", "metric_query"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "update_problem",
            "description": "Acknowledge, suppress, unsuppress, close, or comment on open problems by eventid or host/keyword.",
            "parameters": {
                "type": "object",
                "properties": {
                    "eventids": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional numeric problem event IDs (e.g., ['20427']).",
                    },
                    "host_query": {
                        "type": "string",
                        "description": "Optional hostname when eventids are not specified (e.g., 'Cameron').",
                    },
                    "keyword": {
                        "type": "string",
                        "description": "Optional problem keyword filter (e.g., 'disk', 'cpu', or 'all').",
                    },
                    "operation": {
                        "type": "string",
                        "enum": ["acknowledge", "unacknowledge", "suppress", "unsuppress", "close", "comment"],
                        "description": "Action to perform.",
                    },
                    "message": {"type": "string", "description": "Comment text (required for 'comment')."},
                    "suppress_minutes": {"type": "integer", "description": "Suppress duration in minutes (0 = indefinite)."},
                },
                "required": ["operation"],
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
    return ""


def format_direct_reply(tool_name: str, result: object) -> str:
    """Deterministic Python formatter for ALL 9 tools (Telegram HTML)."""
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

                # Fallback when host_filter is actually an alert keyword (e.g., "disk", "cpu")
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

        return {"error": f"Unknown tool: {name}"}
    finally:
        log.info("Tool %s finished in %.2fs", name, time.monotonic() - t_tool)

# ---------- handlers ----------

async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text(
        "Zabbix bot\n"
        "/problems [n] — open problems (default 15)\n"
        "/stats — problems by severity\n"
        "/hosts — hosts with problem counts\n"
        "/health <host> — host health + recent items\n"
        "/find <text> — search hosts\n"
        "/match <text> — problems matching text\n"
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

    final_reply = format_direct_reply(fn["name"], result)
    await update.message.reply_text(final_reply[:4096], parse_mode="HTML")


def guarded(func):
    """Turn handler exceptions into friendly replies."""
    async def wrapper(update: Update, context: ContextTypes.DEFAULT_TYPE):
        try:
            await func(update, context)
        except ZabbixError as exc:
            await update.message.reply_text(f"⚠ Zabbix error: {exc}")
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
    app.bot_data["llm"] = httpx.AsyncClient(
        base_url=os.environ["LLAMA_URL"].rstrip("/"),
        timeout=120.0
    )
    await app.bot.set_my_commands([
        BotCommand("problems", "Open problems"),
        BotCommand("stats", "Problems by severity"),
        BotCommand("hosts", "Hosts with problems"),
        BotCommand("health", "Health of one host"),
        BotCommand("find", "Search hosts"),
        BotCommand("match", "Search problems by text"),
        BotCommand("clear", "Reset conversation context"),
    ])


async def post_shutdown(app: Application):
    if client := app.bot_data.get("zbx"):
        await client.close()
    if llm := app.bot_data.get("llm"):
        await llm.aclose()


if __name__ == "__main__":
    app = (
        Application.builder()
        .token(os.environ["BOT_TOKEN"])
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
    app.add_handler(MessageHandler(
        filters.TEXT & ~filters.COMMAND, guarded(handle_nl)))
    print("Bot is up. Ctrl+C to stop.")
    app.run_polling(allowed_updates=Update.ALL_TYPES)
