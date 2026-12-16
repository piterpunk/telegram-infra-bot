"""Telegram slash commands, natural-language LLM router, inline button callbacks, and reply formatters."""

import html
import json
import logging
import time
from collections import Counter

import httpx
from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.constants import ChatAction
from telegram.error import TelegramError
from telegram.ext import ContextTypes

import salt_tools
import zabbix_tools
from config import (
    AVAIL,
    CONTEXT_TTL,
    SALT_CONFIRM_TTL,
    SEV,
    STATUS_STOPWORDS,
    SYSTEM_PROMPT,
    TOOLS,
)
from salt_api import SaltError
from zabbix_api import ZabbixError

log = logging.getLogger("bot")


def allowed(update: Update, context: ContextTypes.DEFAULT_TYPE) -> bool:
    ids = context.bot_data.get("allowed_user_ids", set())
    return not ids or (update.effective_user and update.effective_user.id in ids)


def build_context_note(tool_name: str, args: dict, result: object) -> str:
    """Produce a tiny 1-line context note (~15 tokens) for follow-up queries."""
    if (
        tool_name in ("get_open_problems", "search_problems")
        and isinstance(result, list)
        and result
    ):
        ids = ", ".join(f"#{p['eventid']}" for p in result[:5])
        hosts = list(
            dict.fromkeys(h for p in result for h in (p.get("hosts") or []) if h)
        )
        if len(hosts) == 1:
            return f"Last host: {hosts[0]}. Last listed problems: {ids}."
        if args.get("host_query"):
            return f"Last host: {args['host_query']}. Last listed problems: {ids}."
        return f"Last listed problems: {ids}."
    if (
        tool_name in ("get_host_health", "get_host_metric")
        and isinstance(result, dict)
        and result.get("host")
    ):
        return f"Last host: {result['host']}."
    if tool_name == "find_hosts" and isinstance(result, list) and result:
        names = ", ".join(h["host"] for h in result[:5])
        return f"Last found hosts: {names}."
    if (
        tool_name in ("list_hosts_by_status", "get_hosts_with_problems")
        and isinstance(result, dict)
        and result.get("hosts")
    ):
        names = ", ".join(h["host"] for h in result["hosts"][:5])
        return f"Last listed hosts: {names}."
    if tool_name == "salt_runner" and isinstance(result, dict) and result.get("jid"):
        return f"Last Salt JID: {result['jid']}."
    if (
        tool_name.startswith("salt_")
        and isinstance(result, dict)
        and result.get("target")
    ):
        clean_target = result.get("host") or result["target"].split(" (", 1)[0]
        return f"Last host: {clean_target}."
    return ""


def get_fresh_context(chat_data: dict) -> str:
    """Return stored context note only if it has not expired past CONTEXT_TTL."""
    ctx = chat_data.get("last_context")
    if isinstance(ctx, dict):
        if time.monotonic() - ctx.get("ts", 0.0) <= CONTEXT_TTL:
            return ctx.get("note", "")
        chat_data.pop("last_context", None)
    return ""


def format_direct_reply(tool_name: str, result: object) -> str:
    """Render tool output directly in Python — zero second LLM round, zero hallucinations."""
    if isinstance(result, dict) and "error" in result:
        return f"⚠ {html.escape(str(result['error']))}"

    if tool_name == "salt_runner" and isinstance(result, dict):
        return salt_tools.format_salt_runner(result)

    if tool_name == "salt_get_grain" and isinstance(result, dict):
        if result.get("grain_suggestions"):
            q = html.escape(str(result.get("query") or ""))
            tgt = html.escape(str(result.get("target") or ""))
            return (
                f"🌾 Multiple grains match <b>'{q}'</b> on <b>{tgt}</b>.\n"
                f"Select one below (expires in {int(SALT_CONFIRM_TTL)}s):"
            )
        if "ls_result" in result:
            labels = result.get("labels") or {}
            lines = [
                f"🌾 <b>Available grains</b> (<b>{html.escape(result['target'])}</b>):"
            ]
            for minion, keys in (result.get("ls_result") or {}).items():
                display = html.escape(labels.get(str(minion), str(minion)))
                if isinstance(keys, list):
                    preview = ", ".join(
                        f"<code>{html.escape(str(k))}</code>" for k in sorted(keys)[:60]
                    )
                    more = f" <i>(+{len(keys) - 60} more)</i>" if len(keys) > 60 else ""
                    lines.append(f"• <b>{display}</b> ({len(keys)}): {preview}{more}")
                else:
                    lines.append(f"• <b>{display}</b>: {html.escape(str(keys))}")
            return "\n".join(lines)[:4096]

        raw = result.get("result") or {}
        labels = result.get("labels") or {}
        grain_key = str(result.get("grain") or "")
        gname = html.escape(grain_key)
        if not raw:
            return f"Grain <b>{gname}</b> (<b>{html.escape(result['target'])}</b>): <i>no minions matched</i>."
        lines = [
            f"🌾 <b>Grain:</b> <code>{gname}</code> (<b>{html.escape(result['target'])}</b>)"
        ]
        for minion, gmap in raw.items():
            display = html.escape(labels.get(str(minion), str(minion)))
            if isinstance(gmap, dict) and grain_key in gmap:
                raw_val = gmap[grain_key]
                if grain_key in ("ipv4", "ipv6"):
                    raw_val = salt_tools.filter_loopback_ips(raw_val)
                lines.append(
                    f"• <b>{display}</b>: {salt_tools.format_grain_value(raw_val, indent=1)}"
                )
            else:
                lines.append(f"• <b>{display}</b>: <i>not found</i>")
        return "\n".join(lines)[:4096]

    if tool_name == "salt_list_services" and isinstance(result, dict):
        kw = result.get("filter") or ""
        st = result.get("state") or "all"
        labels = result.get("labels") or {}
        title_bits = [f"<b>{html.escape(result['target'])}</b>"]
        if kw:
            title_bits.append(f"matching <code>{html.escape(kw)}</code>")
        if st != "all":
            title_bits.append(f"state=<b>{html.escape(st)}</b>")
        header = f"🧂 <b>Services</b> ({', '.join(title_bits)}):"
        lines = [header]

        raw_map = result.get("result") or {}
        if not raw_map:
            lines.append("<i>No minions matched target.</i>")
            return "\n".join(lines)

        for minion, entries in raw_map.items():
            display = html.escape(labels.get(str(minion), str(minion)))
            if isinstance(entries, str):
                lines.append(f"• <b>{display}</b>: <i>{html.escape(entries)}</i>")
                continue
            if not entries:
                lines.append(f"• <b>{display}</b>: <i>0 matching services</i>")
                continue

            lines.append(f"\n<b>{display}</b> ({len(entries)}):")
            for item in entries[:60]:
                run_icon = (
                    "🟢"
                    if item["running"] is True
                    else ("🔴" if item["running"] is False else "⚪")
                )
                lines.append(
                    f"  {run_icon} <code>{html.escape(item['name'])}</code> ({item['boot']})"
                )
            if len(entries) > 60:
                lines.append(
                    f"  <i>… and {len(entries) - 60} more (narrow with a filter)</i>"
                )

        return "\n".join(lines)[:4096]

    if tool_name.startswith("salt_") and isinstance(result, dict):
        if result.get("service_suggestions"):
            q = html.escape(str(result.get("query") or ""))
            tgt = html.escape(str(result.get("target") or ""))
            act = html.escape(str(result.get("action") or "status"))
            matches = result.get("matches") or []
            if not matches:
                return f"⚠ No services matching <b>'{q}'</b> found on <b>{tgt}</b>."
            return (
                f"🔍 Multiple services match <b>'{q}'</b> on <b>{tgt}</b>.\n"
                f"Select which service to <b>{act}</b> (expires in {int(SALT_CONFIRM_TTL)}s):"
            )
        if result.get("requires_confirmation"):
            return salt_tools.confirmation_prompt_text(result["summary"])
        if "result" in result:
            return salt_tools.format_salt_result(
                result["summary"],
                result["result"],
                fun=result.get("fun", ""),
                labels=result.get("labels"),
            )

    if tool_name in ("get_open_problems", "search_problems") and isinstance(
        result, list
    ):
        if not result:
            return "No open problems matching your query."
        lines = [f"<b>Open problems ({len(result)}):</b>"]
        for p in result:
            hosts = ", ".join(p.get("hosts") or []) or "unknown"
            badges = []
            if p.get("ack"):
                badges.append("✅ ack")
            if p.get("suppressed"):
                badges.append("🔇 suppressed")
            badge_str = f" [{' · '.join(badges)}]" if badges else ""
            lines.append(
                f"{p['severity_emoji']} <code>#{p['eventid']}</code> <b>{html.escape(hosts)}</b>: "
                f"{html.escape(p['name'])} ({p['time']}){badge_str}"
            )
        return "\n".join(lines)[:4096]

    if tool_name == "get_problem_stats" and isinstance(result, dict):
        total = result.get("total", 0)
        if not total:
            return "No open problems right now."
        by_sev = result.get("by_severity") or {}
        lines = [f"<b>Open problems ({total} total):</b>"]
        for code in range(5, -1, -1):
            emoji, label = SEV[code]
            cnt = by_sev.get(label, 0)
            if cnt:
                lines.append(f"{emoji} {label}: <b>{cnt}</b>")
        return "\n".join(lines)

    if tool_name == "list_hosts_by_status" and isinstance(result, dict):
        hosts = result.get("hosts") or []
        cnt = result.get("count", len(hosts))
        flt = html.escape(str(result.get("filter", "all")))
        if not hosts:
            return f"No hosts found with status: <b>{flt}</b>."
        lines = [f"<b>Hosts ({flt} — {cnt}):</b>"]
        for h in hosts:
            label = (
                h["name"] if h["name"] == h["host"] else f"{h['name']} ({h['host']})"
            )
            err = f" — <code>{html.escape(h['error'])}</code>" if h.get("error") else ""
            since = f" since {h['errors_since']}" if h.get("errors_since") else ""
            lines.append(f"{h['availability']} <b>{html.escape(label)}</b>{err}{since}")
        return "\n".join(lines)[:4096]

    if tool_name == "get_hosts_with_problems" and isinstance(result, dict):
        hosts = result.get("hosts") or []
        if not hosts:
            return (
                f"No hosts found with ≥{result.get('min_problems', 1)} open problem(s) "
                f"(min severity: {html.escape(str(result.get('min_severity', 'Not classified')))})."
            )
        lines = [
            f"<b>Hosts with problems ({result.get('host_count', len(hosts))}, "
            f"≥{result.get('min_severity', 'Not classified')}):</b>"
        ]
        for h in hosts:
            label = (
                h["name"] if h["name"] == h["host"] else f"{h['name']} ({h['host']})"
            )
            probs = h.get("problems") or []
            lines.append(f"\n<b>{html.escape(label)}</b> ({len(probs)}):")
            for p in probs[:5]:
                lines.append(
                    f"  {p['emoji']} <code>#{p['eventid']}</code> {html.escape(p['name'])}"
                )
        return "\n".join(lines)[:4096]

    if tool_name == "get_host_health" and isinstance(result, dict):
        label = (
            result["visible_name"]
            if result["visible_name"] == result["host"]
            else f"{result['visible_name']} ({result['host']})"
        )
        lines = [
            f"<b>{html.escape(label)}</b>",
            f"Status: {'enabled' if result.get('enabled') else 'disabled'} · Interface: {result.get('availability', 'unknown')}",
        ]
        if result.get("interface_error"):
            since = (
                f" (since {result['errors_since']})"
                if result.get("errors_since")
                else ""
            )
            lines.append(
                f"Error: <code>{html.escape(result['interface_error'])}</code>{since}"
            )
        probs = result.get("open_problems") or []
        if probs:
            lines.append(f"\n<b>Open problems ({len(probs)}):</b>")
            for p in probs:
                lines.append(
                    f"  {p['severity_emoji']} <code>#{p['eventid']}</code> {html.escape(p['name'])} ({p['time']})"
                )
        else:
            lines.append("\nNo open problems.")
        items = result.get("recent_items") or []
        if items:
            lines.append("\n<b>Recent items:</b>")
            for it in items:
                lines.append(
                    f"  • {html.escape(it['name'])}: <b>{html.escape(str(it['value']))}</b> ({it['time']})"
                )
        return "\n".join(lines)[:4096]

    if tool_name == "find_hosts" and isinstance(result, list):
        if not result:
            return "No matching hosts found."
        lines = [f"<b>Matching hosts ({len(result)}):</b>"]
        for h in result:
            label = (
                h["name"] if h["name"] == h["host"] else f"{h['name']} ({h['host']})"
            )
            lines.append(f"{h['availability']} <b>{html.escape(label)}</b>")
        return "\n".join(lines)[:4096]

    if tool_name == "get_host_metric" and isinstance(result, dict):
        items = result.get("items") or []
        lines = [
            f"<b>{html.escape(result['host'])} — {html.escape(result['metric_query'])}:</b>"
        ]
        for it in items:
            stat_key = next((k for k in it if k.startswith("last_")), None)
            if stat_key:
                st = it[stat_key]
                lines.append(
                    f"• {html.escape(it['name'])}: <b>{html.escape(it['latest'])}</b> "
                    f"(min {html.escape(st['min'])}, avg {html.escape(st['avg'])}, max {html.escape(st['max'])})"
                )
            else:
                lines.append(
                    f"• {html.escape(it['name'])}: <b>{html.escape(it['latest'])}</b> ({it['updated']})"
                )
        return "\n".join(lines)[:4096]

    if tool_name == "update_problem" and isinstance(result, dict):
        op = html.escape(str(result.get("operation", "updated")).capitalize())
        probs = result.get("problems") or []
        until = (
            f" (until {html.escape(result['suppressed_until'])})"
            if result.get("suppressed_until")
            else ""
        )
        lines = [f"✅ <b>{op}d{until}:</b>"]
        for p in probs:
            lines.append(f"• <code>#{p['eventid']}</code> {html.escape(p['name'])}")
        return "\n".join(lines)

    return html.escape(json.dumps(result, ensure_ascii=False))[:4096]


async def run_tool(
    update: Update, context: ContextTypes.DEFAULT_TYPE, name: str, args: dict
) -> object:
    if name == "list_hosts_by_status":
        return await zabbix_tools.fetch_hosts_by_status(
            context,
            status=str(args.get("status") or "all"),
            include_disabled=bool(args.get("include_disabled", False)),
        )

    if name == "get_hosts_with_problems":
        return await zabbix_tools.fetch_hosts_with_problems(
            context,
            min_severity=str(args.get("min_severity") or "not_classified"),
            min_problems=int(args.get("min_problems") or 1),
            include_suppressed=bool(args.get("include_suppressed", False)),
        )

    if name == "get_open_problems":
        limit = max(1, min(int(args.get("limit") or 15), 50))
        host_query = str(args.get("host_query") or "").strip()
        state_filter = str(args.get("state_filter") or "all").strip().lower()
        include_suppressed = bool(args.get("include_suppressed", False))

        ack_filter = None
        if state_filter == "acknowledged":
            ack_filter = True
        elif state_filter == "unacknowledged":
            ack_filter = False
        elif state_filter == "suppressed":
            include_suppressed = True

        hostids = None
        if host_query and host_query.lower() not in STATUS_STOPWORDS:
            host = await zabbix_tools.resolve_host(context, host_query)
            if not host:
                return {"error": f"No host matching '{host_query}'"}
            hostids = [host["hostid"]]

        probs = await zabbix_tools.open_problems(
            context,
            limit=max(limit, 50) if state_filter == "suppressed" else limit,
            include_suppressed=include_suppressed,
            hostids=hostids,
            acknowledged=ack_filter,
        )
        if state_filter == "suppressed":
            probs = [p for p in probs if int(p.get("suppressed") or 0) == 1][:limit]

        return [zabbix_tools.serialize_problem(p) for p in probs]

    if name == "search_problems":
        kw = str(args.get("keyword") or "").strip().lower()
        if not kw:
            return {"error": "keyword is required"}
        probs = await zabbix_tools.open_problems(
            context, limit=200, include_suppressed=True
        )
        matched = [
            zabbix_tools.serialize_problem(p)
            for p in probs
            if zabbix_tools.matches_alert_keyword(p["name"], kw)
            or any(
                kw in (h.get("name") or "").lower()
                or kw in (h.get("host") or "").lower()
                for h in p.get("hosts", [])
            )
        ]
        return matched[:25]

    if name == "get_problem_stats":
        probs = await zabbix_tools.open_problems(
            context, limit=1000, include_suppressed=False
        )
        counts = Counter(int(p["severity"]) for p in probs)
        return {
            "total": len(probs),
            "by_severity": {SEV[k][1]: counts.get(k, 0) for k in range(5, -1, -1)},
        }

    if name == "get_host_health":
        needle = str(args.get("host_query") or "").strip()
        if not needle:
            return {"error": "host_query is required"}
        if needle.lower() in STATUS_STOPWORDS:
            return await zabbix_tools.fetch_hosts_by_status(
                context, status="unavailable"
            )

        host = await zabbix_tools.resolve_host(
            context,
            needle,
            {
                "selectInterfaces": [
                    "interfaceid",
                    "ip",
                    "dns",
                    "available",
                    "errors_from",
                    "error",
                    "main",
                ],
            },
        )
        if not host:
            return {"error": f"No host matching '{needle}'"}

        hid = host["hostid"]
        avail, err_msg, errors_from = zabbix_tools.host_availability(host)
        probs = await zabbix_tools.open_problems(
            context, limit=50, include_suppressed=True, hostids=[hid]
        )
        items = (
            await zabbix_tools.zbx_call(
                context,
                "item.get",
                {
                    "hostids": [hid],
                    "filter": {"status": "0", "state": "0"},
                    "output": ["name", "lastclock", "lastvalue", "units", "state"],
                    "sortfield": "name",
                    "limit": 10,
                },
            )
            or []
        )
        return {
            "host": host["host"],
            "visible_name": host["name"],
            "enabled": int(host["status"]) == 0,
            "availability": AVAIL.get(avail, "unknown"),
            "interface_error": err_msg or None,
            "errors_since": zabbix_tools.ts(errors_from) if errors_from else None,
            "open_problems": [zabbix_tools.serialize_problem(p) for p in probs[:10]],
            "recent_items": [
                {
                    "name": it["name"],
                    "value": zabbix_tools.format_value(
                        it["lastvalue"], it.get("units") or ""
                    ),
                    "ok": int(it["state"]) == 0,
                    "time": (
                        zabbix_tools.ts(it["lastclock"])
                        if int(it.get("lastclock") or 0)
                        else "never"
                    ),
                }
                for it in items
            ],
        }

    if name == "find_hosts":
        needle = str(args.get("query") or "").strip()
        if not needle:
            return {"error": "query is required"}
        if needle.lower() in STATUS_STOPWORDS:
            return await zabbix_tools.fetch_hosts_by_status(
                context, status="unavailable"
            )

        hosts = (
            await zabbix_tools.zbx_call(
                context,
                "host.get",
                {
                    "search": {"host": needle, "name": needle},
                    "searchByAny": True,
                    "output": ["hostid", "host", "name", "status"],
                    "selectInterfaces": ["available", "error", "errors_from"],
                    "limit": 20,
                },
            )
            or []
        )
        results = []
        for h in hosts:
            code, err_msg, _ = zabbix_tools.host_availability(h)
            entry = {
                "host": h["host"],
                "name": h["name"],
                "enabled": int(h["status"]) == 0,
                "availability": AVAIL.get(code, "unknown"),
            }
            if err_msg:
                entry["error"] = err_msg
            results.append(entry)
        return results

    if name == "get_host_metric":
        return await zabbix_tools.fetch_host_metric(
            context,
            host_query=str(args.get("host_query") or ""),
            metric_query=str(args.get("metric_query") or ""),
            minutes=int(args.get("minutes") or 0),
        )

    if name == "update_problem":
        return await zabbix_tools.manage_problem_event(
            update=update,
            context=context,
            operation=str(args.get("operation") or ""),
            eventids=args.get("eventids"),
            host_query=str(args.get("host_query") or ""),
            keyword=str(args.get("keyword") or ""),
            message=str(args.get("message") or ""),
            suppress_minutes=int(args.get("suppress_minutes") or 0),
        )

    if name.startswith("salt_"):
        salt_client = salt_tools.get_client(context)
        if not salt_client:
            return {
                "error": "Salt API is not configured (set SALT_URL, SALT_USER, SALT_PASSWORD)."
            }

        if name == "salt_runner":
            return await salt_tools.run_salt_runner(
                context=context,
                action=str(args.get("action") or ""),
                jid=str(args.get("jid") or ""),
                limit=int(args.get("limit") or 10),
            )

        raw_tgt = str(args.get("target") or "").strip()
        if not raw_tgt:
            return {"error": "target is required."}

        if name == "salt_get_grain":
            return await salt_tools.fetch_salt_grain(
                update=update,
                context=context,
                raw_target=raw_tgt,
                raw_grain=str(args.get("grain") or ""),
            )

        tgt, display_tgt = await salt_tools.resolve_salt_target(context, raw_tgt)

        if name == "salt_ping":
            res = await salt_client.local(tgt=tgt, fun="test.ping")
            labels = await salt_tools.minion_display_map(context, list(res.keys()))
            return {
                "target": display_tgt,
                "summary": f"test.ping on {html.escape(display_tgt)}",
                "fun": "test.ping",
                "result": res,
                "labels": labels,
            }

        if name == "salt_list_services":
            return await salt_tools.fetch_salt_services(
                context=context,
                raw_target=raw_tgt,
                name_filter=str(args.get("filter") or ""),
                state_filter=str(args.get("state") or "all"),
            )

        if name == "salt_service_action":
            raw_svc = str(args.get("service") or "").strip()
            act = str(args.get("action") or "").strip().lower()
            if not raw_svc:
                return {"error": "service name is required."}
            if act not in ("status", "start", "stop", "restart", "enable", "disable"):
                return {"error": f"Unsupported service action '{act}'."}

            svc, matches, resolved_display = await salt_tools.resolve_salt_service(
                context=context,
                raw_target=raw_tgt,
                raw_service=raw_svc,
            )
            if not svc:
                return salt_tools.stage_salt_service_pick(
                    update=update,
                    context=context,
                    minion_id=tgt,
                    display_tgt=resolved_display,
                    query=raw_svc,
                    action=act,
                    matches=matches,
                )

            if act == "status":
                res = await salt_client.local(tgt=tgt, fun="service.status", arg=[svc])
                labels = await salt_tools.minion_display_map(context, list(res.keys()))
                return {
                    "target": resolved_display,
                    "summary": f"service.status {html.escape(svc)} on {html.escape(resolved_display)}",
                    "fun": "service.status",
                    "result": res,
                    "labels": labels,
                }

            summary = f"service.{html.escape(act)} <code>{html.escape(svc)}</code> on <b>{html.escape(resolved_display)}</b>"
            return salt_tools.stage_salt_confirmation(
                update=update,
                context=context,
                summary=summary,
                salt_call={"tgt": tgt, "fun": f"service.{act}", "arg": [svc]},
            )

        if name == "salt_apply_state":
            raw_st = str(args.get("state") or "").strip()
            is_highstate = not raw_st or raw_st.lower() in (
                "highstate",
                "state.highstate",
                "all",
                "full",
            )
            st = None if is_highstate else raw_st
            dry = bool(args.get("test", False))
            target_desc = (
                f"highstate to <b>{html.escape(display_tgt)}</b>"
                if is_highstate
                else f"state <code>{html.escape(st)}</code> to <b>{html.escape(display_tgt)}</b>"
            )
            if dry:
                summary = f"Dry-run {target_desc}"
                return salt_tools.stage_salt_confirmation(
                    update=update,
                    context=context,
                    summary=summary,
                    salt_call={
                        "tgt": tgt,
                        "fun": "state.apply",
                        "arg": [st] if st else [],
                        "kwarg": {"test": True},
                        "async": True,
                        "dry_run": True,
                    },
                )
            summary = f"Apply {target_desc}"
            return salt_tools.stage_salt_confirmation(
                update=update,
                context=context,
                summary=summary,
                salt_call={
                    "tgt": tgt,
                    "fun": "state.apply",
                    "arg": [st] if st else [],
                    "async": True,
                    "dry_run": False,
                },
            )

    return {"error": f"Unknown tool: {name}"}


def guarded(func):
    """Turn handler exceptions into friendly replies."""

    async def wrapper(update: Update, context: ContextTypes.DEFAULT_TYPE):
        try:
            await func(update, context)
        except ZabbixError as exc:
            await update.message.reply_text(f"⚠ Zabbix error: {exc}")
        except SaltError as exc:
            await update.message.reply_text(f"⚠ Salt error: {exc}")
        except (httpx.HTTPError, TelegramError) as exc:
            log.warning(
                "Transient Telegram/network error in %s: %s", func.__name__, exc
            )
            try:
                await update.message.reply_text(f"⚠ Telegram/network error: {exc}")
            except TelegramError:
                pass
        except Exception:
            log.exception("Unhandled error in %s", func.__name__)
            await update.message.reply_text("⚠ Internal error — see bot logs.")

    return wrapper


@guarded
async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update, context):
        return
    await update.message.reply_text(
        "Zabbix & SaltStack bot ready.\n\n"
        "Commands:\n"
        "/problems — active problems\n"
        "/stats — problem counts by severity\n"
        "/hosts — monitored host count\n"
        "/health <host> — status, problems & recent items for one host\n"
        "/fleet — Salt minion online/offline presence\n"
        "/jobs [n] — recent Salt jobs from master cache\n"
        "/job <jid> — check running status & results of a Salt job\n"
        "/clear — reset follow-up context\n\n"
        "Or ask naturally, e.g.:\n"
        "• Which hosts are unavailable right now?\n"
        "• Show RAM consumption of web-01\n"
        "• Show saltversion or IP of web-01\n"
        "• Acknowledge #12345 or suppress disk alert on web-01 for 60m\n"
        "• Restart zabbix in web-01 / Apply highstate to web-01"
    )


@guarded
async def cmd_clear(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update, context):
        return
    context.chat_data.pop("last_context", None)
    await update.message.reply_text("Follow-up context cleared.")


@guarded
async def cmd_problems(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update, context):
        return
    probs = await zabbix_tools.open_problems(context, limit=15, include_suppressed=True)
    if not probs:
        await update.message.reply_text("No active problems.")
        return
    lines = []
    for p in probs:
        emoji, _ = SEV.get(int(p["severity"]), ("•", ""))
        hosts = (
            ", ".join(h["name"] or h["host"] for h in p.get("hosts", [])) or "unknown"
        )
        lines.append(
            f"{emoji} <code>#{p['eventid']}</code> <b>{html.escape(hosts)}</b>: "
            f"{html.escape(p['name'])} ({zabbix_tools.ts(p['clock'])}){zabbix_tools.problem_badges(p)}"
        )
    await update.message.reply_text("\n".join(lines)[:4096], parse_mode="HTML")


@guarded
async def cmd_stats(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update, context):
        return
    probs = await zabbix_tools.open_problems(
        context, limit=1000, include_suppressed=False
    )
    if not probs:
        await update.message.reply_text("No active problems.")
        return
    counts = Counter(int(p["severity"]) for p in probs)
    lines = [f"<b>Open problems ({len(probs)} total):</b>"]
    for code in range(5, -1, -1):
        emoji, label = SEV[code]
        if counts.get(code):
            lines.append(f"{emoji} {label}: <b>{counts[code]}</b>")
    await update.message.reply_text("\n".join(lines), parse_mode="HTML")


@guarded
async def cmd_hosts(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update, context):
        return
    total = await zabbix_tools.zbx_call(context, "host.get", {"countOutput": True})
    enabled = await zabbix_tools.zbx_call(
        context, "host.get", {"countOutput": True, "filter": {"status": "0"}}
    )
    await update.message.reply_text(
        f"Monitored hosts: {enabled} enabled / {total} total"
    )


@guarded
async def cmd_fleet(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update, context):
        return
    data = await salt_tools.fetch_salt_fleet_status(context)
    await update.message.reply_text(
        salt_tools.format_salt_fleet_status(data),
        parse_mode="HTML",
    )


@guarded
async def cmd_jobs(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update, context):
        return
    limit = 10
    if context.args and context.args[0].isdigit():
        limit = int(context.args[0])
    data = await salt_tools.fetch_salt_recent_jobs(context, limit=limit)
    await update.message.reply_text(
        salt_tools.format_salt_jobs_list(data),
        parse_mode="HTML",
    )


@guarded
async def cmd_job(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update, context):
        return
    jid = " ".join(context.args).strip()
    if not jid:
        await update.message.reply_text("Usage: /job <jid>")
        return
    data = await salt_tools.fetch_salt_job_status(context, jid)
    if "jid" in data:
        context.chat_data["last_context"] = {
            "note": f"Last Salt JID: {data['jid']}.",
            "ts": time.monotonic(),
        }
    markup = salt_tools.salt_job_keyboard(data["jid"]) if data.get("running") else None
    await update.message.reply_text(
        salt_tools.format_salt_job_status(data),
        parse_mode="HTML",
        reply_markup=markup,
    )


@guarded
async def cmd_health(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update, context):
        return
    needle = " ".join(context.args).strip()
    if not needle:
        await update.message.reply_text("Usage: /health <hostname>")
        return
    host = await zabbix_tools.resolve_host(
        context,
        needle,
        {
            "selectInterfaces": [
                "interfaceid",
                "ip",
                "dns",
                "available",
                "errors_from",
                "error",
                "main",
            ],
        },
    )
    if not host:
        await update.message.reply_text(f"No host matching '{needle}'.")
        return

    hid = host["hostid"]
    avail, err_msg, errors_from = zabbix_tools.host_availability(host)
    probs = await zabbix_tools.open_problems(
        context, limit=50, include_suppressed=True, hostids=[hid]
    )
    items = (
        await zabbix_tools.zbx_call(
            context,
            "item.get",
            {
                "hostids": [hid],
                "filter": {"status": "0", "state": "0"},
                "output": ["name", "lastclock", "lastvalue", "units", "state"],
                "sortfield": "name",
                "limit": 10,
            },
        )
        or []
    )

    header = f"<b>{html.escape(host['name'])}</b> ({html.escape(host['host'])})\n"
    header += f"Status: {'enabled' if int(host['status']) == 0 else 'disabled'} · Interface: {AVAIL.get(avail, 'unknown')}"
    if err_msg:
        since = f" (since {zabbix_tools.ts(errors_from)})" if errors_from else ""
        header += f"\nError: <code>{html.escape(err_msg)}</code>{since}"

    body = []
    if probs:
        body.append(f"\nOpen problems ({len(probs)}):")
        for p in probs[:10]:
            emoji, _ = SEV.get(int(p["severity"]), ("•", ""))
            body.append(
                f"  {emoji} <code>#{p['eventid']}</code> {html.escape(p['name'])} ({zabbix_tools.ts(p['clock'])}){zabbix_tools.problem_badges(p)}"
            )
    else:
        body.append("\nNo open problems.")

    if items:
        body.append("\nRecent items:")
        for it in items:
            when = (
                zabbix_tools.ts(it["lastclock"])
                if int(it.get("lastclock") or 0)
                else "never"
            )
            val_str = zabbix_tools.format_value(it["lastvalue"], it.get("units") or "")
            body.append(
                f"  {html.escape(it['name'])} — {html.escape(val_str)} @ {when}"
            )

    await update.message.reply_text(
        (header + "\n".join(body))[:4096], parse_mode="HTML"
    )


async def llama_chat(
    client: httpx.AsyncClient,
    llama_url: str,
    model: str,
    messages: list[dict],
    tools: list[dict],
) -> dict:
    r = await client.post(
        f"{llama_url}/v1/chat/completions",
        json={
            "model": model,
            "messages": messages,
            "tools": tools,
            "tool_choice": "required",
            "temperature": 0.0,
            "max_tokens": 256,
            "chat_template_kwargs": {"enable_thinking": False},
        },
    )
    r.raise_for_status()
    return r.json()["choices"][0]["message"]


@guarded
async def handle_nl(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not allowed(update, context) or not update.message or not update.message.text:
        return

    try:
        await update.message.chat.send_action(ChatAction.TYPING)
    except TelegramError as exc:
        log.warning("Transient error sending typing indicator: %s", exc)

    http: httpx.AsyncClient = context.application.bot_data["http"]
    llama_url: str = context.application.bot_data["llama_url"]
    model: str = context.application.bot_data["llama_model"]

    user_text = update.message.text.strip()
    last_note = get_fresh_context(context.chat_data)
    contextualized = f"{user_text} ({last_note})" if last_note else user_text

    messages: list[dict] = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": contextualized},
    ]

    msg = await llama_chat(http, llama_url, model, messages, TOOLS)
    tool_calls = msg.get("tool_calls") or []

    if not tool_calls:
        text = (msg.get("content") or "No response.").strip()
        await update.message.reply_text(text[:4096])
        return

    tc = tool_calls[0]
    fn = tc["function"]
    args = json.loads(fn.get("arguments") or "{}")
    log.info("Running tool %s with args=%s", fn["name"], args)
    result = await run_tool(update, context, fn["name"], args)

    if note := build_context_note(fn["name"], args, result):
        context.chat_data["last_context"] = {"note": note, "ts": time.monotonic()}

    markup = None
    if isinstance(result, dict) and result.get("requires_confirmation"):
        aid = result["action_id"]
        markup = InlineKeyboardMarkup(
            [
                [
                    InlineKeyboardButton("✅ Confirm", callback_data=f"salt_ok:{aid}"),
                    InlineKeyboardButton("❌ Cancel", callback_data=f"salt_no:{aid}"),
                ]
            ]
        )
    elif (
        isinstance(result, dict)
        and result.get("service_suggestions")
        and result.get("matches")
    ):
        markup = salt_tools.service_pick_keyboard(result)
    elif isinstance(result, dict) and result.get("grain_suggestions"):
        markup = salt_tools.grain_pick_keyboard(result)
    elif (
        fn["name"] == "salt_runner"
        and isinstance(result, dict)
        and result.get("running")
        and result.get("jid")
    ):
        markup = salt_tools.salt_job_keyboard(result["jid"])

    reply_text = format_direct_reply(fn["name"], result)
    await update.message.reply_text(
        reply_text,
        parse_mode="HTML",
        reply_markup=markup,
    )


async def handle_salt_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Execute or cancel a staged state-changing Salt action on inline button tap."""
    query = update.callback_query
    if not query or not query.data:
        return
    if not allowed(update, context):
        await query.answer("Not authorized.", show_alert=True)
        return

    parts = query.data.split(":", 1)
    if len(parts) != 2:
        return
    prefix, action_id = parts

    pending: dict = context.bot_data.get("pending_salt") or {}
    item = pending.get(action_id)
    if not item:
        await query.answer(
            "This action has expired or was already handled.", show_alert=True
        )
        await query.edit_message_reply_markup(reply_markup=None)
        return

    if query.from_user and item["user_id"] != query.from_user.id:
        await query.answer(
            "Only the user who requested this action can confirm it.", show_alert=True
        )
        return

    pending.pop(action_id, None)

    if time.monotonic() - item["created"] > SALT_CONFIRM_TTL:
        await query.answer("Confirmation timed out.", show_alert=True)
        await query.edit_message_text(
            f"⌛ <b>Expired:</b> {item['summary']}", parse_mode="HTML"
        )
        return

    if prefix == "salt_no":
        await query.answer("Cancelled.")
        await query.edit_message_text(
            f"🚫 <b>Cancelled:</b> {item['summary']}", parse_mode="HTML"
        )
        return

    salt_client = salt_tools.get_client(context)
    if not salt_client:
        await query.answer("Salt API not configured.", show_alert=True)
        await query.edit_message_text("⚠ Salt API is not configured.")
        return

    call = item["salt_call"]
    if call.get("async"):
        await query.answer("Submitting Salt job...")
        st_arg = (call.get("arg") or [None])[0]
        chat_data = (
            context.application.chat_data[query.message.chat_id]
            if query.message
            else None
        )
        try:
            await salt_tools.launch_salt_state_job(
                app=context.application,
                chat_id=query.message.chat_id,
                message_id=query.message.message_id,
                tgt=call["tgt"],
                state=st_arg,
                summary=item["summary"],
                dry_run=bool(call.get("dry_run", False)),
                chat_data=chat_data,
            )
        except SaltError as exc:
            await query.edit_message_text(
                f"⚠ <b>Salt error:</b> {html.escape(str(exc))}", parse_mode="HTML"
            )
        return

    await query.answer("Executing via Salt...")
    await query.edit_message_text(
        f"⏳ <b>Running:</b> {item['summary']}...", parse_mode="HTML"
    )
    try:
        raw = await salt_client.local(
            tgt=call["tgt"],
            fun=call["fun"],
            arg=call.get("arg") or None,
            kwarg=call.get("kwarg") or None,
        )
        labels = await salt_tools.minion_display_map(context, list(raw.keys()))
        text = salt_tools.format_salt_result(
            item["summary"], raw, fun=call["fun"], labels=labels
        )
    except SaltError as exc:
        text = f"⚠ <b>Salt error:</b> {html.escape(str(exc))}"

    await query.edit_message_text(text, parse_mode="HTML")


async def handle_salt_service_pick(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Handle inline button selection from ambiguous service matches."""
    query = update.callback_query
    if not query or not query.data:
        return
    if not allowed(update, context):
        await query.answer("Not authorized.", show_alert=True)
        return

    parts = query.data.split(":", 2)
    if len(parts) != 3:
        return
    _, pick_id, choice = parts

    pending: dict = context.bot_data.get("pending_svc_pick") or {}
    item = pending.get(pick_id)
    if not item:
        await query.answer(
            "This selection has expired or was already handled.", show_alert=True
        )
        await query.edit_message_reply_markup(reply_markup=None)
        return

    if query.from_user and item["user_id"] != query.from_user.id:
        await query.answer(
            "Only the user who requested this action can select a service.",
            show_alert=True,
        )
        return

    pending.pop(pick_id, None)

    if time.monotonic() - item["created"] > SALT_CONFIRM_TTL:
        await query.answer("Selection timed out.", show_alert=True)
        await query.edit_message_text(
            f"⌛ <b>Expired:</b> service selection for <b>{html.escape(item['query'])}</b>.",
            parse_mode="HTML",
        )
        return

    if choice == "cancel":
        await query.answer("Cancelled.")
        await query.edit_message_text(
            f"🚫 <b>Cancelled:</b> service selection for <b>{html.escape(item['query'])}</b>.",
            parse_mode="HTML",
        )
        return

    try:
        svc = item["services"][int(choice)]
    except (ValueError, IndexError):
        await query.answer("Invalid selection.", show_alert=True)
        return

    act = item["action"]
    tgt = item["minion_id"]
    display_tgt = item["display_tgt"]

    if act == "status":
        salt_client = salt_tools.get_client(context)
        if not salt_client:
            await query.answer("Salt API not configured.", show_alert=True)
            await query.edit_message_text("⚠ Salt API is not configured.")
            return

        await query.answer(f"Checking {svc}...")
        await query.edit_message_text(
            f"⏳ Checking <code>{html.escape(svc)}</code> on <b>{html.escape(display_tgt)}</b>...",
            parse_mode="HTML",
        )
        try:
            raw = await salt_client.local(tgt=tgt, fun="service.status", arg=[svc])
            labels = await salt_tools.minion_display_map(context, list(raw.keys()))
            summary = f"service.status {html.escape(svc)} on {html.escape(display_tgt)}"
            text = salt_tools.format_salt_result(
                summary, raw, fun="service.status", labels=labels
            )
        except SaltError as exc:
            text = f"⚠ <b>Salt error:</b> {html.escape(str(exc))}"
        await query.edit_message_text(text, parse_mode="HTML")
        return

    summary = f"service.{html.escape(act)} <code>{html.escape(svc)}</code> on <b>{html.escape(display_tgt)}</b>"
    staged = salt_tools.stage_salt_confirmation(
        update=update,
        context=context,
        summary=summary,
        salt_call={"tgt": tgt, "fun": f"service.{act}", "arg": [svc]},
    )
    aid = staged["action_id"]
    markup = InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton("✅ Confirm", callback_data=f"salt_ok:{aid}"),
                InlineKeyboardButton("❌ Cancel", callback_data=f"salt_no:{aid}"),
            ]
        ]
    )
    await query.answer(f"Selected {svc}")
    await query.edit_message_text(
        salt_tools.confirmation_prompt_text(summary),
        parse_mode="HTML",
        reply_markup=markup,
    )


async def handle_salt_grain_pick(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Handle inline button selection from ambiguous Salt grain matches (e.g. ipv4 vs ipv6)."""
    query = update.callback_query
    if not query or not query.data:
        return
    if not allowed(update, context):
        await query.answer("Not authorized.", show_alert=True)
        return

    parts = query.data.split(":", 2)
    if len(parts) != 3:
        return
    _, pick_id, choice = parts

    pending: dict = context.bot_data.get("pending_grain_pick") or {}
    item = pending.get(pick_id)
    if not item:
        await query.answer(
            "This selection has expired or was already handled.", show_alert=True
        )
        await query.edit_message_reply_markup(reply_markup=None)
        return

    if query.from_user and item["user_id"] != query.from_user.id:
        await query.answer(
            "Only the user who requested this action can select a grain.",
            show_alert=True,
        )
        return

    pending.pop(pick_id, None)

    if time.monotonic() - item["created"] > SALT_CONFIRM_TTL:
        await query.answer("Selection timed out.", show_alert=True)
        await query.edit_message_text(
            f"⌛ <b>Expired:</b> grain selection for <b>{html.escape(item['query'])}</b>.",
            parse_mode="HTML",
        )
        return

    if choice == "cancel":
        await query.answer("Cancelled.")
        await query.edit_message_text(
            f"🚫 <b>Cancelled:</b> grain selection for <b>{html.escape(item['query'])}</b>.",
            parse_mode="HTML",
        )
        return

    try:
        grain_key = item["grains"][int(choice)]
    except (ValueError, IndexError):
        await query.answer("Invalid selection.", show_alert=True)
        return

    await query.answer(f"Fetching {grain_key}...")
    try:
        data = await salt_tools.fetch_salt_grain(
            update=update,
            context=context,
            raw_target=item["minion_id"],
            raw_grain=grain_key,
            exact_only=True,
        )
        text = format_direct_reply("salt_get_grain", data)
    except SaltError as exc:
        text = f"⚠ <b>Salt error:</b> {html.escape(str(exc))}"

    await query.edit_message_text(text, parse_mode="HTML")


async def handle_salt_job_refresh(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Refresh a Salt JID status message in place on inline Refresh button tap."""
    query = update.callback_query
    if not query or not query.data:
        return
    if not allowed(update, context):
        await query.answer("Not authorized.", show_alert=True)
        return

    parts = query.data.split(":", 1)
    if len(parts) != 2 or not parts[1].isdigit():
        return
    jid = parts[1]

    await query.answer("Refreshing job status...")
    try:
        data = await salt_tools.fetch_salt_job_status(context, jid)
        markup = salt_tools.salt_job_keyboard(jid) if data.get("running") else None
        text = salt_tools.format_salt_job_status(data)
    except SaltError as exc:
        markup = salt_tools.salt_job_keyboard(jid)
        text = f"⚠ <b>Salt error:</b> {html.escape(str(exc))}"

    try:
        await query.edit_message_text(text, parse_mode="HTML", reply_markup=markup)
    except Exception:
        pass
