"""Zabbix 8.0 JSON-RPC helpers, data fetchers, problem actions, and value formatters."""

import os
import re
import time
from datetime import datetime

from telegram import Update
from telegram.ext import ContextTypes

from config import (
    ALERT_SYNONYMS,
    AVAIL,
    METRIC_SYNONYMS,
    SALT_ALIASES_FILE,
    SEV,
    SEV_NAME_TO_INT,
    STATUS_STOPWORDS,
)
from zabbix_api import ZabbixAPI


def ts(clock) -> str:
    return datetime.fromtimestamp(int(clock)).strftime("%d-%m %H:%M")


def get_client(context: ContextTypes.DEFAULT_TYPE) -> ZabbixAPI:
    return context.application.bot_data["zbx"]


async def zbx_call(
    context: ContextTypes.DEFAULT_TYPE, method: str, params: dict | None = None
):
    return await get_client(context).call(method, params)


def load_salt_alias_rules(
    path: str = SALT_ALIASES_FILE,
) -> list[tuple[re.Pattern[str], str]]:
    """Parse 'regex_pattern = replacement' lines from salt_aliases.conf.

    Returns compiled (pattern, replacement) tuples in file order.
    Missing file returns an empty list without failing startup.
    """
    if not path or not os.path.isfile(path):
        return []

    rules: list[tuple[re.Pattern[str], str]] = []
    with open(path, encoding="utf-8") as fh:
        for lineno, raw_line in enumerate(fh, start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if "=" not in line:
                raise ValueError(f"{path}:{lineno}: missing '=' in rule: {line}")
            pattern_str, replacement = line.split("=", 1)
            pattern_str = pattern_str.strip()
            replacement = replacement.strip()
            if not pattern_str:
                raise ValueError(f"{path}:{lineno}: empty regex pattern")
            try:
                compiled = re.compile(pattern_str)
            except re.error as exc:
                raise ValueError(
                    f"{path}:{lineno}: invalid regex '{pattern_str}': {exc}"
                ) from exc
            rules.append((compiled, replacement))
    return rules


def translate_zabbix_to_salt(
    zbx_host: str, rules: list[tuple[re.Pattern[str], str]] | None
) -> str:
    """Translate a Zabbix hostname to its Salt minion ID using ordered regex rules."""
    if not rules:
        return zbx_host
    for pattern, replacement in rules:
        if pattern.search(zbx_host):
            return pattern.sub(replacement, zbx_host)
    return zbx_host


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
    clean = needle.strip()
    if clean.endswith(")") and " (" in clean:
        clean = clean.rsplit(" (", 1)[1][:-1].strip()
    base_params: dict = {
        "output": ["hostid", "host", "name", "status"],
    }
    if extra_params:
        base_params.update(extra_params)

    params: dict = {
        **base_params,
        "search": {"host": clean, "name": clean},
        "searchByAny": True,
        "limit": 10,
    }
    found = await zbx_call(context, "host.get", params) or []
    low = clean.lower()
    if found:
        found.sort(
            key=lambda h: 0 if low in (h["host"].lower(), h["name"].lower()) else 1
        )
        return found[0]

    rules = context.application.bot_data.get("salt_alias_rules") or []
    if rules:
        all_hosts = await zbx_call(context, "host.get", base_params) or []
        for h in all_hosts:
            if translate_zabbix_to_salt(h["host"], rules).lower() == low:
                return h

    return None


async def open_problems(
    context: ContextTypes.DEFAULT_TYPE,
    limit: int = 100,
    include_suppressed: bool = False,
    hostids: list[str] | None = None,
    acknowledged: bool | None = None,
) -> list[dict]:
    params: dict = {
        "output": [
            "eventid",
            "objectid",
            "name",
            "severity",
            "clock",
            "acknowledged",
            "suppressed",
        ],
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

    events = (
        await zbx_call(
            context,
            "event.get",
            {
                "eventids": [p["eventid"] for p in problems],
                "output": ["eventid"],
                "selectHosts": ["hostid", "host", "name"],
            },
        )
        or []
    )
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


def _format_bytes(num: float, suffix: str = "B") -> str:
    sign = "-" if num < 0 else ""
    val = abs(num)
    for prefix in ("", "K", "M", "G", "T", "P"):
        if val < 1024.0 or prefix == "P":
            formatted = f"{val:.2f}".rstrip("0").rstrip(".")
            return f"{sign}{formatted} {prefix}{suffix}"
        val /= 1024.0
    return f"{num} {suffix}"


def _format_duration(seconds: float, uptime_style: bool = False) -> str:
    total_sec = int(abs(seconds))
    sign = "-" if seconds < 0 else ""
    days, rem = divmod(total_sec, 86400)
    hours, rem = divmod(rem, 3600)
    mins, secs = divmod(rem, 60)

    if uptime_style:
        clock = f"{hours:02d}:{mins:02d}:{secs:02d}"
        if days > 0:
            day_lbl = "day" if days == 1 else "days"
            return f"{sign}{days} {day_lbl}, {clock}"
        return f"{sign}{clock}"

    if 0 < abs(seconds) < 1:
        ms = f"{seconds * 1000:.2f}".rstrip("0").rstrip(".")
        return f"{ms} ms"

    parts = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if mins:
        parts.append(f"{mins}m")
    if secs or not parts:
        parts.append(f"{secs}s")
    return f"{sign}{' '.join(parts[:3])}"


def format_value(raw: str, units: str) -> str:
    if raw is None or raw == "":
        return "n/a"

    unit = (units or "").strip()
    try:
        num = float(raw)
    except ValueError:
        return f"{raw} {unit}".strip() if unit else str(raw)

    # Zabbix '!' prefix explicitly disables unit scaling (e.g. '!B', '!s')
    if unit.startswith("!"):
        lit_unit = unit[1:].strip()
        formatted = f"{num:.2f}".rstrip("0").rstrip(".")
        return f"{formatted} {lit_unit}".strip() if lit_unit else formatted

    if unit == "B":
        return _format_bytes(num, "B")
    if unit == "Bps":
        return _format_bytes(num, "Bps")
    if unit == "uptime":
        return _format_duration(num, uptime_style=True)
    if unit == "s":
        return _format_duration(num, uptime_style=False)
    if unit == "unixtime":
        return ts(int(num)) if num > 0 else "never"

    if unit in ("Hz", "W", "b", "bps") and abs(num) >= 1000.0:
        val = abs(num)
        sign = "-" if num < 0 else ""
        for prefix in ("", "K", "M", "G", "T"):
            if val < 1000.0 or prefix == "T":
                formatted = f"{val:.2f}".rstrip("0").rstrip(".")
                return f"{sign}{formatted} {prefix}{unit}"
            val /= 1000.0

    formatted = f"{num:.2f}".rstrip("0").rstrip(".")
    return f"{formatted} {unit}".strip() if unit else formatted


async def fetch_hosts_by_status(
    context: ContextTypes.DEFAULT_TYPE,
    status: str = "all",
    include_disabled: bool = False,
) -> dict:
    params: dict = {
        "output": ["hostid", "host", "name", "status"],
        "selectInterfaces": [
            "interfaceid",
            "ip",
            "dns",
            "available",
            "errors_from",
            "error",
            "main",
        ],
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
            entry = by_host.setdefault(
                hid,
                {
                    "host": h["host"],
                    "name": h["name"] or h["host"],
                    "max_severity": sev,
                    "problems": [],
                },
            )
            entry["max_severity"] = max(entry["max_severity"], sev)
            entry["problems"].append(
                {
                    "eventid": p["eventid"],
                    "name": p["name"],
                    "severity": SEV.get(sev, ("•", "Unknown"))[1],
                    "emoji": SEV.get(sev, ("•", "Unknown"))[0],
                }
            )

    filtered = [item for item in by_host.values() if len(item["problems"]) >= min_count]
    ranked = sorted(
        filtered,
        key=lambda item: (
            -len(item["problems"]),
            -item["max_severity"],
            item["name"].lower(),
        ),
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

    items = (
        await zbx_call(
            context,
            "item.get",
            {
                "hostids": [hid],
                "filter": {"status": "0", "state": "0"},
                "search": {"name": search_term, "key_": search_term},
                "searchByAny": True,
                "output": [
                    "itemid",
                    "name",
                    "key_",
                    "lastvalue",
                    "lastclock",
                    "units",
                    "value_type",
                    "state",
                ],
                "sortfield": "name",
                "limit": 12,
            },
        )
        or []
    )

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
            hist = (
                await zbx_call(
                    context,
                    "history.get",
                    {
                        "history": vtype,
                        "itemids": [it["itemid"]],
                        "time_from": time_from,
                        "output": ["value"],
                        "limit": 500,
                    },
                )
                or []
            )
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
        existing = (
            await zbx_call(
                context,
                "problem.get",
                {
                    "eventids": clean_ids,
                    "output": ["eventid", "name", "acknowledged", "suppressed"],
                },
            )
            or []
        )
        if not existing:
            return {
                "error": f"No open problems found with eventid(s): {', '.join(clean_ids)}"
            }
    else:
        if not needle_host and not needle_kw:
            return {
                "error": "Provide numeric eventid(s) or a hostname/keyword (e.g., 'disk problem on web-01')."
            }

        hostids = None
        if needle_host and needle_host.lower() not in STATUS_STOPWORDS:
            host = await resolve_host(context, needle_host)
            if not host:
                return {"error": f"No host matching '{needle_host}'"}
            hostids = [host["hostid"]]

        candidates = await open_problems(
            context, limit=50, include_suppressed=True, hostids=hostids
        )
        if needle_kw and needle_kw not in (
            "all",
            "problem",
            "problems",
            "alert",
            "alerts",
        ):
            candidates = [
                p for p in candidates if matches_alert_keyword(p["name"], needle_kw)
            ]

        if not candidates:
            target = f" on '{needle_host}'" if needle_host else ""
            kw_note = f" matching '{keyword}'" if needle_kw else ""
            return {"error": f"No open problems found{target}{kw_note}."}

        if len(candidates) > 1 and needle_kw != "all":
            choices = ", ".join(
                f"#{p['eventid']} ({p['name']})" for p in candidates[:5]
            )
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
            return {
                "error": "A non-empty message is required when operation is 'comment'."
            }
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
            ts(params["suppress_until"])
            if params["suppress_until"] > 0
            else "indefinite"
        )
    return summary
