"""SaltStack local/runner operations, async job poller, service & grain resolvers, and formatters."""

import asyncio
import html
import ipaddress
import logging
import re
import secrets
import time

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import Application, ContextTypes

from config import (
    GRAIN_ALIASES,
    SALT_CONFIRM_TTL,
    SALT_GLOB_CHARS,
    SALT_JOB_INITIAL_DELAY,
    SALT_JOB_MAX_WAIT,
    SALT_JOB_POLL_INTERVAL,
)
from salt_api import SaltAPI, SaltError
from zabbix_api import ZabbixAPI
import zabbix_tools

log = logging.getLogger("bot")


def get_client(context: ContextTypes.DEFAULT_TYPE) -> SaltAPI | None:
    return context.application.bot_data.get("salt")


async def resolve_salt_target(
    context: ContextTypes.DEFAULT_TYPE, raw_target: str
) -> tuple[str, str]:
    """Resolve a Zabbix visible name, hostname, or Salt alias into (minion_id, display_label).

    Preserves Salt globs/lists untouched; maps single hosts via Zabbix `resolve_host`
    and applies `salt_alias_rules` (Zabbix host -> Salt minion ID).
    """
    needle = raw_target.strip()
    if not needle or any(ch in needle for ch in SALT_GLOB_CHARS):
        return needle, needle

    host = await zabbix_tools.resolve_host(context, needle)
    if not host:
        return needle, needle

    rules = context.application.bot_data.get("salt_alias_rules") or []
    zbx_host = host["host"]
    minion_id = zabbix_tools.translate_zabbix_to_salt(zbx_host, rules)
    visible = host["name"] or zbx_host
    label = f"{visible} ({minion_id})" if visible != minion_id else minion_id
    return minion_id, label


async def minion_display_map_from_api(
    zbx_client: ZabbixAPI,
    minion_ids: list[str],
    rules: list[tuple[re.Pattern[str], str]] | None = None,
) -> dict[str, str]:
    """Map Salt minion IDs to Zabbix visible names, applying reverse regex aliases."""
    clean_ids = [m for m in dict.fromkeys(minion_ids) if m]
    if not clean_ids:
        return {}

    if not rules:
        hosts = (
            await zbx_client.call(
                "host.get",
                {
                    "filter": {"host": clean_ids},
                    "output": ["host", "name"],
                },
            )
            or []
        )
        mapping: dict[str, str] = {}
        for h in hosts:
            hid = h["host"]
            vis = h["name"] or hid
            mapping[hid] = f"{vis} ({hid})" if vis != hid else hid
        return mapping

    # With alias rules active, fetch Zabbix hostnames and build reverse map (salt_id -> zbx host)
    hosts = (
        await zbx_client.call(
            "host.get",
            {
                "output": ["host", "name"],
            },
        )
        or []
    )
    wanted = set(clean_ids)
    mapping = {}
    for h in hosts:
        zbx_host = h["host"]
        salt_id = zabbix_tools.translate_zabbix_to_salt(zbx_host, rules)
        if salt_id in wanted:
            vis = h["name"] or zbx_host
            mapping[salt_id] = f"{vis} ({salt_id})" if vis != salt_id else salt_id
    return mapping


async def minion_display_map(
    context: ContextTypes.DEFAULT_TYPE, minion_ids: list[str]
) -> dict[str, str]:
    rules = context.application.bot_data.get("salt_alias_rules") or []
    return await minion_display_map_from_api(
        zabbix_tools.get_client(context), minion_ids, rules=rules
    )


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

    action_id = secrets.token_hex(4)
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


def stage_salt_service_pick(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    minion_id: str,
    display_tgt: str,
    query: str,
    action: str,
    matches: list[dict],
) -> dict:
    """Store ambiguous service matches so the user can tap an inline button to select one."""
    pending: dict = context.bot_data.setdefault("pending_svc_pick", {})

    now = time.monotonic()
    for k in [k for k, v in pending.items() if now - v["created"] > SALT_CONFIRM_TTL]:
        pending.pop(k, None)

    pick_id = secrets.token_hex(4)
    capped_matches = matches[:12]
    pending[pick_id] = {
        "user_id": update.effective_user.id if update.effective_user else 0,
        "created": now,
        "minion_id": minion_id,
        "display_tgt": display_tgt,
        "query": query,
        "action": action,
        "services": [m["name"] for m in capped_matches],
    }
    return {
        "service_suggestions": True,
        "pick_id": pick_id,
        "target": display_tgt,
        "query": query,
        "action": action,
        "matches": capped_matches,
    }


def service_pick_keyboard(data: dict) -> InlineKeyboardMarkup:
    """Build 2-column inline keyboard of matching service names + a Cancel button."""
    pick_id = data["pick_id"]
    matches = data.get("matches") or []
    rows: list[list[InlineKeyboardButton]] = []
    row: list[InlineKeyboardButton] = []

    for idx, item in enumerate(matches):
        icon = (
            "🟢"
            if item["running"] is True
            else ("🔴" if item["running"] is False else "⚪")
        )
        row.append(
            InlineKeyboardButton(
                text=f"{icon} {item['name']}",
                callback_data=f"salt_pick:{pick_id}:{idx}",
            )
        )
        if len(row) == 2:
            rows.append(row)
            row = []
    if row:
        rows.append(row)

    rows.append(
        [InlineKeyboardButton("❌ Cancel", callback_data=f"salt_pick:{pick_id}:cancel")]
    )
    return InlineKeyboardMarkup(rows)


def stage_salt_grain_pick(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    minion_id: str,
    display_tgt: str,
    query: str,
    candidates: list[str],
) -> dict:
    """Store ambiguous grain choices (e.g. ipv4 vs ipv6) for inline button selection."""
    pending: dict = context.bot_data.setdefault("pending_grain_pick", {})

    now = time.monotonic()
    for k in [k for k, v in pending.items() if now - v["created"] > SALT_CONFIRM_TTL]:
        pending.pop(k, None)

    pick_id = secrets.token_hex(4)
    capped = candidates[:12]
    pending[pick_id] = {
        "user_id": update.effective_user.id if update.effective_user else 0,
        "created": now,
        "minion_id": minion_id,
        "display_tgt": display_tgt,
        "query": query,
        "grains": capped,
    }
    return {
        "grain_suggestions": True,
        "pick_id": pick_id,
        "target": display_tgt,
        "query": query,
        "candidates": capped,
    }


def grain_pick_keyboard(data: dict) -> InlineKeyboardMarkup:
    """Build 2-column inline keyboard of grain keys + Cancel."""
    pick_id = data["pick_id"]
    candidates = data.get("candidates") or []
    rows: list[list[InlineKeyboardButton]] = []
    row: list[InlineKeyboardButton] = []

    for idx, grain_key in enumerate(candidates):
        row.append(
            InlineKeyboardButton(
                text=f"🌾 {grain_key}",
                callback_data=f"salt_grain:{pick_id}:{idx}",
            )
        )
        if len(row) == 2:
            rows.append(row)
            row = []
    if row:
        rows.append(row)

    rows.append(
        [
            InlineKeyboardButton(
                "❌ Cancel", callback_data=f"salt_grain:{pick_id}:cancel"
            )
        ]
    )
    return InlineKeyboardMarkup(rows)


def confirmation_prompt_text(summary: str) -> str:
    """Render natural confirmation text like 'We will apply the highstate to web-01'."""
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
        raw["data"] if isinstance(raw.get("data"), dict) and "outputter" in raw else raw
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


def format_salt_state_apply(
    raw: dict, labels: dict[str, str] | None = None
) -> list[str]:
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
            lines.append(f"✅ <b>{m_esc}</b> — {ok_count} ok ({changed_count} changed)")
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


def salt_job_keyboard(jid: str) -> InlineKeyboardMarkup:
    """Return an inline Refresh button for a Salt JID."""
    return InlineKeyboardMarkup(
        [[InlineKeyboardButton("🔄 Refresh", callback_data=f"salt_job:{jid}")]]
    )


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
    consecutive_errors = 0
    refresh_markup = salt_job_keyboard(jid)

    try:
        await asyncio.sleep(SALT_JOB_INITIAL_DELAY)

        while time.monotonic() < deadline:
            try:
                running_raw = await asyncio.wait_for(
                    salt_client.local(
                        tgt=tgt, fun="saltutil.running", tgt_type=tgt_type
                    ),
                    timeout=15.0,
                )
                consecutive_errors = 0
            except (asyncio.TimeoutError, SaltError) as poll_exc:
                consecutive_errors += 1
                log.warning(
                    "Transient error polling saltutil.running for JID %s (%d/5): %r",
                    jid,
                    consecutive_errors,
                    poll_exc,
                )
                if consecutive_errors >= 5:
                    raise SaltError(
                        f"Lost connection to salt-api after {consecutive_errors} consecutive poll failures: {poll_exc}"
                    ) from None

                try:
                    raw = await asyncio.wait_for(
                        salt_client.runner("jobs.lookup_jid", kwarg={"jid": jid}),
                        timeout=10.0,
                    )
                    returned, pid_running = unwrap_salt_jid_return(raw)
                    if returned and not pid_running:
                        labels = await minion_display_map_from_api(
                            app.bot_data["zbx"],
                            list(returned.keys()),
                            rules=app.bot_data.get("salt_alias_rules"),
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
                except Exception:
                    pass

                await asyncio.sleep(SALT_JOB_POLL_INTERVAL)
                continue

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
                        app.bot_data["zbx"],
                        list(returned.keys()),
                        rules=app.bot_data.get("salt_alias_rules"),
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
                    reply_markup=refresh_markup,
                )

            await asyncio.sleep(SALT_JOB_POLL_INTERVAL)

        await app.bot.edit_message_text(
            chat_id=chat_id,
            message_id=message_id,
            text=(
                f"⌛ <b>Still running after {int(SALT_JOB_MAX_WAIT // 60)}m:</b> {summary}\n"
                f"<code>JID {html.escape(jid)}</code> — tap Refresh or use <code>/job {html.escape(jid)}</code> to check later."
            ),
            parse_mode="HTML",
            reply_markup=refresh_markup,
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
                    f"<code>JID {html.escape(jid)}</code>: {html.escape(str(exc))}"
                ),
                parse_mode="HTML",
                reply_markup=refresh_markup,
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
        chat_data["last_context"] = {
            "note": f"Last Salt JID: {jid}.",
            "ts": time.monotonic(),
        }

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
        reply_markup=salt_job_keyboard(jid),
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


async def fetch_salt_job_status(
    context: ContextTypes.DEFAULT_TYPE, raw_jid: str
) -> dict:
    """Query active minions (saltutil.running) and completed returns (jobs.lookup_jid) for a JID."""
    salt_client = get_client(context)
    if not salt_client:
        return {"error": "Salt API is not configured."}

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
            if (
                isinstance(val, dict)
                and val
                and all(isinstance(v, dict) and "result" in v for v in val.values())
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


async def fetch_salt_fleet_status(context: ContextTypes.DEFAULT_TYPE) -> dict:
    """Query Salt master presence status (up vs down minions) with Zabbix visible names."""
    salt_client = get_client(context)
    if not salt_client:
        return {"error": "Salt API is not configured."}

    raw = await salt_client.runner("manage.status")
    data = raw if isinstance(raw, dict) else {}
    up = sorted(str(x) for x in (data.get("up") or []))
    down = sorted(str(x) for x in (data.get("down") or []))
    labels = await minion_display_map(context, [*up, *down])
    return {"action": "fleet_status", "up": up, "down": down, "labels": labels}


async def fetch_salt_active_jobs(context: ContextTypes.DEFAULT_TYPE) -> dict:
    """List currently running Salt jobs across the fleet."""
    salt_client = get_client(context)
    if not salt_client:
        return {"error": "Salt API is not configured."}

    raw = await salt_client.runner("jobs.active")
    data = raw if isinstance(raw, dict) else {}
    jobs = []
    for jid, info in sorted(data.items(), reverse=True):
        if not isinstance(info, dict):
            continue
        tgt = info.get("Target", "")
        if isinstance(tgt, list):
            tgt = ", ".join(str(x) for x in tgt)
        running = info.get("Running") or []
        returned = info.get("Returned") or []
        jobs.append(
            {
                "jid": str(jid),
                "fun": str(info.get("Function", "")),
                "target": str(tgt),
                "user": str(info.get("User", "")),
                "running": len(running) if isinstance(running, list) else 0,
                "returned": len(returned) if isinstance(returned, list) else 0,
            }
        )
    return {"action": "active_jobs", "jobs": jobs}


async def fetch_salt_recent_jobs(
    context: ContextTypes.DEFAULT_TYPE, limit: int = 10
) -> dict:
    """List recent Salt jobs from the master job cache."""
    salt_client = get_client(context)
    if not salt_client:
        return {"error": "Salt API is not configured."}

    cap = max(1, min(int(limit or 10), 25))
    raw = await salt_client.runner("jobs.list_jobs")
    data = raw if isinstance(raw, dict) else {}
    jobs = []
    for jid in sorted(data.keys(), reverse=True)[:cap]:
        info = data.get(jid)
        if not isinstance(info, dict):
            continue
        tgt = info.get("Target", "")
        if isinstance(tgt, list):
            tgt = ", ".join(str(x) for x in tgt)
        jobs.append(
            {
                "jid": str(jid),
                "fun": str(info.get("Function", "")),
                "target": str(tgt),
                "user": str(info.get("User", "")),
                "start_time": str(info.get("StartTime", "")),
            }
        )
    return {"action": "recent_jobs", "jobs": jobs}


async def run_salt_runner(
    context: ContextTypes.DEFAULT_TYPE,
    action: str,
    jid: str = "",
    limit: int = 10,
) -> dict:
    """Unified dispatcher for Salt master-side runner queries."""
    act = action.strip().lower()
    if act == "fleet_status":
        return await fetch_salt_fleet_status(context)
    if act == "active_jobs":
        return await fetch_salt_active_jobs(context)
    if act == "recent_jobs":
        return await fetch_salt_recent_jobs(context, limit=limit)
    if act == "job_status":
        res = await fetch_salt_job_status(context, jid)
        if isinstance(res, dict):
            res.setdefault("action", "job_status")
        return res
    return {"error": f"Unsupported runner action '{action}'."}


def format_salt_fleet_status(data: dict) -> str:
    """Format manage.status output into Telegram HTML."""
    if "error" in data:
        return f"⚠ {html.escape(str(data['error']))}"

    up: list[str] = data.get("up") or []
    down: list[str] = data.get("down") or []
    labels: dict[str, str] = data.get("labels") or {}

    lines = [f"🛰 <b>Salt Fleet Presence</b> (✅ {len(up)} up / ❌ {len(down)} down)"]
    if down:
        lines.append("\n<b>Down:</b>")
        for m in down:
            lines.append(f"• ❌ <b>{html.escape(labels.get(m, m))}</b>")
    if up:
        lines.append("\n<b>Up:</b>")
        for m in up:
            lines.append(f"• ✅ <b>{html.escape(labels.get(m, m))}</b>")
    if not up and not down:
        lines.append("<i>No minions registered on master.</i>")
    return "\n".join(lines)[:4096]


def format_salt_jobs_list(data: dict) -> str:
    """Format jobs.active or jobs.list_jobs output into Telegram HTML."""
    if "error" in data:
        return f"⚠ {html.escape(str(data['error']))}"

    act = data.get("action", "recent_jobs")
    jobs: list[dict] = data.get("jobs") or []
    title = (
        "⏳ <b>Active Salt Jobs</b>"
        if act == "active_jobs"
        else "📋 <b>Recent Salt Jobs</b>"
    )

    if not jobs:
        empty = (
            "No jobs currently running."
            if act == "active_jobs"
            else "No recent jobs found."
        )
        return f"{title}\n<i>{empty}</i>"

    lines = [f"{title} ({len(jobs)}):"]
    for j in jobs:
        jid = html.escape(j["jid"])
        fun = html.escape(j["fun"])
        tgt = html.escape(j["target"] or "*")
        if act == "active_jobs":
            meta = f"running: {j.get('running', 0)}, done: {j.get('returned', 0)}"
        else:
            ts_raw = j.get("start_time", "")
            meta = (
                html.escape(ts_raw.split(".")[0])
                if ts_raw
                else html.escape(j.get("user", ""))
            )
        lines.append(
            f"• <code>{jid}</code> — <b>{fun}</b> → <code>{tgt}</code> ({meta})"
        )
    return "\n".join(lines)[:4096]


def format_salt_runner(data: dict) -> str:
    """Format any run_salt_runner result into Telegram HTML."""
    if "error" in data:
        return f"⚠ {html.escape(str(data['error']))}"

    act = data.get("action")
    if act == "fleet_status":
        return format_salt_fleet_status(data)
    if act in ("active_jobs", "recent_jobs"):
        return format_salt_jobs_list(data)
    return format_salt_job_status(data)


async def fetch_salt_services(
    context: ContextTypes.DEFAULT_TYPE,
    raw_target: str,
    name_filter: str = "",
    state_filter: str = "all",
) -> dict:
    """Fetch services with runtime (running/not running) and boot (enabled/disabled) states."""
    salt_client = get_client(context)
    if not salt_client:
        return {"error": "Salt API is not configured."}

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

        if (
            not isinstance(en_val, list)
            and not isinstance(dis_val, list)
            and not isinstance(st_val, dict)
        ):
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

            entries.append(
                {
                    "name": svc,
                    "running": running,
                    "boot": boot,
                }
            )

        per_minion[minion] = entries

    return {
        "target": display_tgt,
        "filter": kw,
        "state": st,
        "result": per_minion,
        "labels": labels,
    }


def _normalize_svc_name(name: str) -> str:
    low = name.strip().lower()
    return low[:-8] if low.endswith(".service") else low


async def resolve_salt_service(
    context: ContextTypes.DEFAULT_TYPE,
    raw_target: str,
    raw_service: str,
) -> tuple[str | None, list[dict], str]:
    """Resolve a service name (exact or partial) on a Salt target.

    Returns (resolved_service_name_or_None, matching_entries, display_target).
    """
    svc_data = await fetch_salt_services(
        context=context,
        raw_target=raw_target,
        name_filter="",
        state_filter="all",
    )
    if "error" in svc_data:
        return None, [], raw_target

    display_tgt = svc_data["target"]
    needle_raw = raw_service.strip().lower()
    needle_norm = _normalize_svc_name(needle_raw)

    all_entries: list[dict] = []
    seen: set[str] = set()
    for _, entries in (svc_data.get("result") or {}).items():
        if not isinstance(entries, list):
            continue
        for item in entries:
            if item["name"] not in seen:
                seen.add(item["name"])
                all_entries.append(item)

    exact = [
        item
        for item in all_entries
        if item["name"].lower() == needle_raw
        or _normalize_svc_name(item["name"]) == needle_norm
    ]
    if len(exact) == 1:
        return exact[0]["name"], exact, display_tgt

    partial = [
        item
        for item in all_entries
        if needle_raw in item["name"].lower()
        or (needle_norm and needle_norm in _normalize_svc_name(item["name"]))
    ]
    if len(partial) == 1:
        return partial[0]["name"], partial, display_tgt

    return None, partial, display_tgt


def filter_loopback_ips(val: object) -> object:
    """Strip loopback IPs (127.0.0.0/8, ::1) from ipv4/ipv6 lists unless no other IP exists."""
    if not isinstance(val, list) or not val:
        return val

    non_loopback = []
    for item in val:
        try:
            if ipaddress.ip_address(str(item).strip()).is_loopback:
                continue
        except ValueError:
            pass
        non_loopback.append(item)

    return non_loopback if non_loopback else val


def format_grain_value(val: object, indent: int = 0) -> str:
    """Format scalar, list, or nested dict Salt grain values into clean Telegram HTML."""
    pad = "   " * indent
    if val is None or val == "":
        return "<i>empty</i>"
    if isinstance(val, bool):
        return "✅ True" if val else "❌ False"
    if isinstance(val, (int, float)):
        return html.escape(str(val))
    if isinstance(val, str):
        return html.escape(val)
    if isinstance(val, list):
        if not val:
            return "<i>[]</i>"
        if all(isinstance(x, (str, int, float, bool)) for x in val):
            return html.escape(", ".join(str(x) for x in val))
        return "\n" + "\n".join(
            f"{pad}• {format_grain_value(x, indent + 1)}" for x in val[:25]
        )
    if isinstance(val, dict):
        if not val:
            return "<i>{}</i>"
        lines = []
        for k, v in list(val.items())[:25]:
            lines.append(
                f"\n{pad}• <b>{html.escape(str(k))}</b>: {format_grain_value(v, indent + 1)}"
            )
        return "".join(lines)
    return html.escape(str(val))


async def fetch_salt_grain(
    update: Update,
    context: ContextTypes.DEFAULT_TYPE,
    raw_target: str,
    raw_grain: str,
    exact_only: bool = False,
) -> dict:
    """Fetch a Salt grain (or stage an inline picker for ambiguous queries like 'ip')."""
    salt_client = get_client(context)
    if not salt_client:
        return {"error": "Salt API is not configured."}

    minion_id, display_tgt = await resolve_salt_target(context, raw_target)
    needle = raw_grain.strip().lower()
    if not needle:
        return {"error": "Grain name is required."}

    # List available grain keys
    if needle in ("all", "list", "*"):
        ls_raw = await salt_client.local(tgt=minion_id, fun="grains.ls")
        labels = await minion_display_map(context, list(ls_raw.keys()))
        return {
            "target": display_tgt,
            "grain": "all",
            "ls_result": ls_raw,
            "labels": labels,
        }

    # Explicit alias choices like 'ip' -> ask ipv4 vs ipv6
    if (
        not exact_only
        and needle in GRAIN_ALIASES
        and not any(ch in minion_id for ch in SALT_GLOB_CHARS)
    ):
        return stage_salt_grain_pick(
            update=update,
            context=context,
            minion_id=minion_id,
            display_tgt=display_tgt,
            query=raw_grain.strip(),
            candidates=GRAIN_ALIASES[needle],
        )

    # Direct grains.item lookup (supports nested 'a:b' keys as well)
    res = await salt_client.local(tgt=minion_id, fun="grains.item", arg=[needle])
    labels = await minion_display_map(context, list(res.keys()))

    found_any = any(
        isinstance(gmap, dict) and needle in gmap and gmap[needle] not in (None, "")
        for gmap in res.values()
    )
    if found_any or exact_only or any(ch in minion_id for ch in SALT_GLOB_CHARS):
        return {"target": display_tgt, "grain": needle, "result": res, "labels": labels}

    # Fuzzy fallback via grains.ls for single-host queries
    ls_raw = await salt_client.local(tgt=minion_id, fun="grains.ls")
    all_keys: list[str] = []
    for keys in ls_raw.values():
        if isinstance(keys, list):
            for k in keys:
                if k not in all_keys:
                    all_keys.append(str(k))

    matches = [k for k in all_keys if needle in k.lower()]
    if len(matches) == 1:
        res = await salt_client.local(
            tgt=minion_id, fun="grains.item", arg=[matches[0]]
        )
        return {
            "target": display_tgt,
            "grain": matches[0],
            "result": res,
            "labels": labels,
        }
    if len(matches) > 1:
        return stage_salt_grain_pick(
            update=update,
            context=context,
            minion_id=minion_id,
            display_tgt=display_tgt,
            query=raw_grain.strip(),
            candidates=matches,
        )

    return {"error": f"No grain matching '{raw_grain}' found on {display_tgt}."}
