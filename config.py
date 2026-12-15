"""Configuration constants, lookup tables, system prompt, and tool schemas for telegram-infra-bot."""

import os

DEFAULT_USER_CONF = os.path.expanduser("~/.config/telegram-infra-bot/env.conf")
DEFAULT_SYS_CONF = "/etc/telegram-infra-bot/env.conf"
DEFAULT_PID_FILE = "/var/run/telegram-infra-bot.pid"
DEFAULT_LOG_FILE = "/var/log/telegram-infra-bot.log"
CONTEXT_TTL = 180.0            # seconds before follow-up context expires

SALT_CONFIRM_TTL = 60.0        # seconds before inline Salt confirmation/selection expires
SALT_JOB_INITIAL_DELAY = 2.0   # wait for minion to register proc/<jid> before first poll
SALT_JOB_POLL_INTERVAL = 5.0   # seconds between saltutil.running checks
SALT_JOB_MAX_WAIT = 900.0      # 15 minutes max background watch per async state job
SALT_GLOB_CHARS = set("*?[],")
SALT_ALIASES_FILE = os.getenv(
    "SALT_ALIASES_FILE", "/etc/telegram-infra-bot/salt_aliases.conf"
).strip()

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

GRAIN_ALIASES = {
    "ip": ["ipv4", "ipv6"],
    "ip_address": ["ipv4", "ipv6"],
    "ips": ["ipv4", "ipv6"],
    "ram": ["mem_total"],
    "memory": ["mem_total"],
    "cpu": ["cpu_model", "num_cpus", "cpuarch"],
    "os": ["osfullname", "os", "osrelease", "oscodename"],
    "kernel": ["kernel", "kernelrelease", "kernelversion"],
}

STATUS_STOPWORDS = {
    "any", "all", "some", "none", "host", "hosts", "server", "servers",
    "unavailable", "available", "down", "up", "offline", "online", "unreachable",
}

SYSTEM_PROMPT = (
    "Tool router for Zabbix monitoring & SaltStack host control. ALWAYS call ONE tool, NEVER reply with prose:\n"
    "Parenthetical '(Last ...)' gives the previous host/problem for follow-ups (e.g. 'And the RAM consumption?', 'Restart it', 'Ack #...'). "
    "Ignore '(Last ...)' ONLY for explicit global list/stats queries ('list open problems', 'all hosts', 'problem stats'):\n"
    "- open/ack/unack/suppressed problems (global) -> get_open_problems (leave host_query empty)\n"
    "- problems on <host> -> get_open_problems(host_query=<host>)\n"
    "- hosts up/down/offline/all -> list_hosts_by_status\n"
    "- hosts with problems / >1 problems / severity > warning -> get_hosts_with_problems\n"
    "- disk/cpu/ram/net problems or problems matching <kw> -> search_problems\n"
    "- problem count / stats / summary -> get_problem_stats\n"
    "- health/status of <host> -> get_host_health\n"
    "- cpu/ram/disk/load/uptime/ping on <host> (unless 'grain' is explicitly mentioned; also for follow-up metric without host) -> get_host_metric\n"
    "- find/search HOST <name> -> find_hosts\n"
    "- ack/unack/suppress/unsuppress/close/comment #<id> or problem on <host> -> update_problem\n"
    "- 'test ping <target>' -> salt_ping\n"
    "- salt grain / saltversion / os / kernel / ip / ipv4 / ipv6 / arch / hardware info (on <host> or follow-up without host) -> salt_get_grain\n"
    "- any service / is there a <name> service / list/find services on <host> -> salt_list_services\n"
    "- status/start/stop/restart/enable/disable <service> (including 'zabbix') on <host> -> salt_service_action\n"
    "- apply/run state <state> or highstate on <host> -> salt_apply_state\n"
    "- salt fleet/minions up/down / active jobs / recent jobs / job/jid <jid> status/result -> salt_runner"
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
                    "host_query": {
                        "type": "string",
                        "description": "Specific hostname ONLY when explicitly asked or referred to. Leave empty for all open problems.",
                    },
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
            "description": "Search monitored Zabbix hosts (machines/servers) by partial hostname. Never use for services.",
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
            "name": "salt_get_grain",
            "description": (
                "Get Salt minion grains (static system/OS/network facts like saltversion, os, osfullname, "
                "kernelrelease, ip, ipv4, ipv6, cpu_model, mem_total, or custom grains). "
                "For cpu/ram/memory/disk/uptime, ONLY use this if the user explicitly says 'grain'."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target hostname or Zabbix visible name."},
                    "grain": {
                        "type": "string",
                        "description": "Grain key or topic (e.g. 'saltversion', 'ip', 'ipv4', 'ipv6', 'os', 'kernel', or 'all' to list keys).",
                    },
                },
                "required": ["target", "grain"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "salt_list_services",
            "description": "Check if a service exists, or list/search OS services (e.g., zabbix, nginx, ssh) on a host via Salt.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target hostname or Zabbix visible name."},
                    "filter": {"type": "string", "description": "Service name or substring to search for."},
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
            "description": "Check status, start, stop, restart, enable, or disable any OS service (e.g., zabbix, sshd, nginx) on a host via Salt.",
            "parameters": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target hostname or Zabbix visible name."},
                    "service": {"type": "string", "description": "Service name or partial name (e.g., 'zabbix', 'sshd')."},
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
            "name": "salt_runner",
            "description": (
                "Run Salt master-side runner queries: fleet presence (up/down minions), "
                "currently running jobs, recent completed jobs, or detailed status of a specific JID."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["fleet_status", "active_jobs", "recent_jobs", "job_status"],
                        "description": (
                            "'fleet_status' for online/offline minions, 'active_jobs' for running jobs, "
                            "'recent_jobs' for recent job history, or 'job_status' to inspect a specific JID."
                        ),
                    },
                    "jid": {
                        "type": "string",
                        "description": "20-digit Salt Job ID (required when action='job_status').",
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Max recent jobs to return when action='recent_jobs' (default 10, max 25).",
                    },
                },
                "required": ["action"],
            },
        },
    },
]
