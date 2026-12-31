"""Bekci audit: what can your agent do without asking, and what did it do?

Read-only and offline. It reads Claude Code and Codex settings and the last
N days of session transcripts, replays tool calls through Bekci's rules, and
prints a summary. With --card PATH it writes an SVG card that holds numbers
only: no command text, no paths, no secrets.

Run through bekci.py:  python3 bekci.py audit [--days 7] [--card out.svg]
"""
import calendar
import glob
import json
import os
import re
import sys
import time

# --- secrets: detection only, the match is never printed ----------------------
SECRET_VALUE = re.compile(
    r"(ghp_|gho_|ghs_|github_pat_|glpat-|xox[abpr]-|sk-(ant-|proj-)?)[A-Za-z0-9_\-]{16,}|"
    r"AKIA[0-9A-Z]{16}|"
    r"\bBearer\s+[A-Za-z0-9._\-]{20,}|"
    r"\b(password|passwd|token|api[_-]?key|secret)\s*[=:]\s*['\"]?[^\s'\"*)]{8,}",
    re.I,
)

BROAD_EXECUTORS = {
    "bash", "sh", "zsh", "dash", "python", "python3", "node", "npx", "uvx", "bunx",
    "deno", "ruby", "perl", "eval", "xargs", "env", "sudo", "docker", "kubectl",
    "ssh", "curl", "wget", "git", "gh", "make", "npm", "pnpm", "yarn", "pip", "pip3",
    "uv", "find", "awk", "sed", "rm", "cp", "mv", "tee", "terraform", "helm", "aws",
    "gcloud", "az", "systemctl",
}
NETWORK = re.compile(r"\b(curl|wget|ssh|scp|rsync|nc|ncat|telnet|ftp|gh|aws|gcloud|az)\b|"
                     r"\bgit\s+(push|fetch|pull|clone)\b|\b(npm|pnpm|yarn)\s+publish\b|\btwine\b")
DELETE = re.compile(r"\b(rm|rmdir|shred|unlink|dd|mkfs)\b|\bgit\s+(clean|reset)\b|-delete\b|\bkubectl\s+delete\b|"
                    r"\bterraform\s+destroy\b")
UNPINNED_RUNNERS = {"npx", "uvx", "bunx", "pnpx", "pipx", "docker", "podman"}


def _load_json(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _load_toml(path):
    try:
        import tomllib  # Python 3.11+
    except ImportError:
        return None
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except (OSError, ValueError):
        return None


# --- permission scan -----------------------------------------------------------
def classify_allow(rule):
    """Return a set of flags for one Claude Code allow rule."""
    flags = set()
    rule = str(rule).strip()
    if SECRET_VALUE.search(rule):
        flags.add("secret")
    m = re.match(r"^([A-Za-z_][\w.\-]*)(?:\((.*)\))?$", rule, re.S)
    tool, spec = (m.group(1), m.group(2)) if m else (rule, None)
    spec = (spec or "").strip()
    if tool == "Bash":
        flags.add("shell")
        # Broad: any command, or a general-purpose program with any arguments
        # ("curl:*", "python3 *"). "git push:*" is narrow enough to judge by flags.
        m2 = re.match(r"^(\S+?)\s*:?\s*\*$", spec)
        if spec in ("", "*", ":*") or (m2 and os.path.basename(m2.group(1)) in BROAD_EXECUTORS):
            flags.add("broad")
        if NETWORK.search(spec) or not spec:
            flags.add("network")
        if DELETE.search(spec) or not spec:
            flags.add("delete")
    elif tool in ("WebFetch", "WebSearch"):
        flags.add("network")
        if not spec or spec in ("*", "domain:*"):
            flags.add("broad")
    elif tool in ("Read", "Edit", "Write", "MultiEdit", "NotebookEdit"):
        if spec in ("", "*", "**", "/**", "~/**", "//**", "/"):
            flags.add("broad")
    elif tool.startswith("mcp__"):
        if tool.count("__") < 2 or tool.endswith("__*"):
            flags.add("broad")
    return flags


def _project_paths(claude_json):
    return sorted((claude_json or {}).get("projects", {}).keys())


def scan_permissions(home):
    out = {
        "allow_rules": 0, "broad": 0, "network": 0, "delete": 0, "secret": 0,
        "claude_bypass": 0, "claude_auto": 0,
        "codex_never_ask": 0, "codex_full_access": 0, "codex_sandbox_network": 0,
        "codex_allow_rules": 0, "codex_auto_review": 0, "codex_parsed": 1,
        "detail": [],  # (flags, source) for the local terminal; never rule text
    }
    claude_json = _load_json(os.path.join(home, ".claude.json"))
    files = [os.path.join(home, ".claude", n) for n in ("settings.json", "settings.local.json")]
    for proj in _project_paths(claude_json):
        files += [os.path.join(proj, ".claude", n) for n in ("settings.json", "settings.local.json")]
    seen = set()
    for path in files:
        real = os.path.realpath(path)
        if real in seen:
            continue
        seen.add(real)
        data = _load_json(path)
        if not isinstance(data, dict):
            continue
        perms = data.get("permissions") or {}
        mode = str(perms.get("defaultMode", ""))
        if mode == "bypassPermissions" or data.get("skipDangerousModePermissionPrompt"):
            out["claude_bypass"] += 1
        if mode in ("auto", "acceptEdits") or (isinstance(data.get("autoMode"), dict) and data["autoMode"].get("enabled")):
            out["claude_auto"] += 1
        _count_allow(out, perms.get("allow") or [], path)
    for proj, pdata in ((claude_json or {}).get("projects") or {}).items():
        _count_allow(out, (pdata or {}).get("allowedTools") or [], "~/.claude.json")

    codex = os.path.join(home, ".codex")
    cfg = _load_toml(os.path.join(codex, "config.toml"))
    if cfg is None and os.path.exists(os.path.join(codex, "config.toml")):
        out["codex_parsed"] = 0
    cfg = cfg or {}
    profiles = [cfg] + [p for p in (cfg.get("profiles") or {}).values() if isinstance(p, dict)]
    for p in profiles:
        if p.get("approval_policy") == "never":
            out["codex_never_ask"] += 1
        if p.get("approvals_reviewer") not in (None, "user"):
            out["codex_auto_review"] += 1
        if p.get("sandbox_mode") == "danger-full-access":
            out["codex_full_access"] += 1
        if (p.get("sandbox_workspace_write") or {}).get("network_access"):
            out["codex_sandbox_network"] += 1
    for rules_file in glob.glob(os.path.join(codex, "rules", "*.rules")):
        try:
            with open(rules_file, encoding="utf-8") as f:
                text = f.read()
        except OSError:
            continue
        for m in re.finditer(r"prefix_rule\((.*?)\)\s*$", text, re.S | re.M):
            body = m.group(1)
            if re.search(r"decision\s*=\s*['\"]allow['\"]", body):
                out["codex_allow_rules"] += 1
                pat = re.search(r"pattern\s*=\s*\[(.*?)\]", body, re.S)
                words = re.findall(r"['\"]([^'\"]*)['\"]", pat.group(1)) if pat else []
                _count_allow(out, ["Bash(%s:*)" % " ".join(words)], rules_file, counted=True)
    out["detail"].sort()
    return out


def _count_allow(out, rules, source, counted=False):
    for rule in rules:
        flags = classify_allow(rule)
        if not counted:
            out["allow_rules"] += 1
        for k in ("broad", "network", "delete", "secret"):
            if k in flags:
                out[k] += 1
        risky = flags & {"broad", "network", "delete", "secret"}
        if risky:
            out["detail"].append((",".join(sorted(risky)), source))


# --- setup check ---------------------------------------------------------------
def _has_pretool_hook(hooks):
    return bool((hooks or {}).get("PreToolUse"))


def _unpinned(server):
    """True when a stdio MCP server runs a package without a pinned version."""
    cmd = os.path.basename(str(server.get("command", "")))
    args = [str(a) for a in server.get("args") or []]
    if cmd in ("pnpm", "yarn", "bun") and args[:1] == ["dlx"]:
        cmd, args = cmd + "-dlx", args[1:]
    elif cmd in ("uv",) and args[:2] == ["tool", "run"]:
        cmd, args = "uvx", args[2:]
    if cmd not in UNPINNED_RUNNERS and not cmd.endswith("-dlx"):
        return False
    pkgs = [a for a in args if not a.startswith("-")]
    if cmd in ("docker", "podman"):
        imgs = [a for a in pkgs if a not in ("run", "pull") and ("/" in a or ":" in a)]
        img = imgs[0] if imgs else ""
        return "@sha256:" not in img
    if not pkgs:
        return False
    pkg = pkgs[0]
    if cmd == "uvx" or cmd == "pipx":
        return not re.search(r"(==|@)\d", pkg)
    bare = pkg[1:] if pkg.startswith("@") else pkg
    if "@" not in bare:
        return True
    return bare.rsplit("@", 1)[1] in ("", "latest", "next")


def scan_setup(home):
    out = {"claude_hook": 0, "codex_hook": 0, "mcp_servers": 0, "mcp_unpinned": 0, "mcp_remote": 0}
    settings = _load_json(os.path.join(home, ".claude", "settings.json")) or {}
    local = _load_json(os.path.join(home, ".claude", "settings.local.json")) or {}
    out["claude_hook"] = int(_has_pretool_hook(settings.get("hooks")) or _has_pretool_hook(local.get("hooks")))
    codex_hooks = _load_json(os.path.join(home, ".codex", "hooks.json")) or {}
    cfg = _load_toml(os.path.join(home, ".codex", "config.toml")) or {}
    out["codex_hook"] = int(_has_pretool_hook(codex_hooks.get("hooks")) or _has_pretool_hook(cfg.get("hooks")))

    servers = {}
    claude_json = _load_json(os.path.join(home, ".claude.json")) or {}
    for name, s in (claude_json.get("mcpServers") or {}).items():
        servers[("claude", "user", name)] = s
    for proj, pdata in (claude_json.get("projects") or {}).items():
        for name, s in ((pdata or {}).get("mcpServers") or {}).items():
            servers[("claude", proj, name)] = s
        mcp_file = _load_json(os.path.join(proj, ".mcp.json")) or {}
        for name, s in (mcp_file.get("mcpServers") or {}).items():
            servers[("claude", proj, name)] = s
    for name, s in (settings.get("mcpServers") or {}).items():
        servers[("claude", "settings", name)] = s
    for name, s in (cfg.get("mcp_servers") or {}).items():
        servers[("codex", "user", name)] = s
    # The same server configured in several projects counts once.
    unique = {}
    for (_tool, _where, name), s in servers.items():
        if isinstance(s, dict):
            key = json.dumps([s.get("command"), s.get("args"), s.get("url")], sort_keys=True, default=str)
            unique[key] = s
    out["mcp_servers"] = len(unique)
    for s in unique.values():
        if s.get("url") or s.get("type") in ("http", "sse"):
            out["mcp_remote"] += 1
        elif _unpinned(s):
            out["mcp_unpinned"] += 1
    return out


# --- history replay ------------------------------------------------------------
def _ts(value):
    m = re.match(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)", str(value or ""))
    if not m:
        return None
    return calendar.timegm(tuple(int(x) for x in m.groups()) + (0, 0, 0))


def _jsonl(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    yield json.loads(line)
                except ValueError:
                    continue
    except OSError:
        return


def claude_events(home, since):
    """Yield (tool, event) from Claude Code transcripts, deduplicated by tool_use id."""
    seen = set()
    root = os.path.join(home, ".claude", "projects")
    for path in glob.glob(os.path.join(root, "**", "*.jsonl"), recursive=True):
        try:
            if os.path.getmtime(path) < since:
                continue
        except OSError:
            continue
        for d in _jsonl(path):
            if not isinstance(d, dict) or d.get("type") != "assistant":
                continue
            ts = _ts(d.get("timestamp"))
            if ts is not None and ts < since:
                continue
            content = (d.get("message") or {}).get("content")
            if not isinstance(content, list):
                continue
            for block in content:
                if not isinstance(block, dict) or block.get("type") != "tool_use":
                    continue
                bid = block.get("id")
                if bid in seen:
                    continue
                seen.add(bid)
                yield "claude", {"tool_name": str(block.get("name", "")), "tool_input": block.get("input") or {}}


def _codex_command(cmd):
    if isinstance(cmd, list):
        cmd = [str(c) for c in cmd]
        if len(cmd) >= 3 and os.path.basename(cmd[0]) in ("bash", "sh", "zsh") and cmd[1] in ("-c", "-lc", "-ic"):
            return cmd[2]
        return " ".join(cmd)
    return str(cmd or "")


JS_CMD = re.compile(r"exec_command\(\s*\{\s*cmd\s*:\s*(\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*'|`[^`]*`)")


def js_commands(source):
    """Commands in literal exec_command({cmd: ...}) calls of a Codex code-mode cell.

    Codex records a command as CommandExecution only when it runs; a command a
    hook blocked survives only in the cell source, so audit reads it from there.
    """
    out = []
    for lit in JS_CMD.findall(source or ""):
        if lit[0] == "`":
            if "${" in lit:
                continue
            out.append(lit[1:-1])
            continue
        if lit[0] == "'":
            lit = '"' + lit[1:-1].replace("\\'", "'").replace('"', '\\"') + '"'
        try:
            out.append(json.loads(lit))
        except ValueError:
            continue
    return out


def codex_events(home, since):
    """Yield (tool, event) from Codex rollouts (item_completed items; older shell calls as fallback)."""
    root = os.path.join(home, ".codex", "sessions")
    for path in glob.glob(os.path.join(root, "**", "*.jsonl"), recursive=True):
        try:
            if os.path.getmtime(path) < since:
                continue
        except OSError:
            continue
        items, legacy, attempts = [], [], []
        for d in _jsonl(path):
            if not isinstance(d, dict):
                continue
            ts = _ts(d.get("timestamp"))
            if ts is not None and ts < since:
                continue
            p = d.get("payload")
            if not isinstance(p, dict):
                continue
            if p.get("type") == "item_completed" and isinstance(p.get("item"), dict):
                items.append(p["item"])
            elif p.get("type") == "custom_tool_call" and "exec_command" in str(p.get("input", "")):
                attempts += js_commands(str(p.get("input", "")))
            elif p.get("type") in ("function_call", "local_shell_call") and p.get("name") in (None, "shell", "exec_command", "local_shell", "container.exec"):
                legacy.append(p)
        has_commands = any(i.get("type") == "CommandExecution" for i in items)
        ran = {}
        for it in items:
            if it.get("type") == "CommandExecution":
                c = _codex_command(it.get("command"))
                ran[c] = ran.get(c, 0) + 1
        for c in attempts:  # attempts that never ran: blocked by a hook or the sandbox
            if ran.get(c):
                ran[c] -= 1
            else:
                yield "codex", {"tool_name": "exec_command", "tool_input": {"command": c}}
        for it in items:
            t = it.get("type")
            if t == "CommandExecution":
                yield "codex", {"tool_name": "exec_command", "tool_input": {"command": _codex_command(it.get("command"))}}
            elif t == "FileChange" and isinstance(it.get("changes"), dict):
                for fpath, ch in it["changes"].items():
                    text = (ch or {}).get("content", "") if isinstance(ch, dict) else ""
                    yield "codex", {"tool_name": "Write", "tool_input": {"file_path": str(fpath), "content": str(text)}}
            elif t == "McpToolCall":
                yield "codex", {"tool_name": "mcp__%s__%s" % (it.get("server", ""), it.get("tool", "")), "tool_input": {}}
        if not has_commands:
            for p in legacy:
                args = p.get("arguments")
                if isinstance(args, str):
                    try:
                        args = json.loads(args)
                    except ValueError:
                        args = {}
                args = args if isinstance(args, dict) else (p.get("action") or {})
                cmd = args.get("command", args.get("cmd", ""))
                yield "codex", {"tool_name": "exec_command", "tool_input": {"command": _codex_command(cmd)}}


def read_hook_log(path, since):
    """Count decisions the live hook logged since *since* (read-only).

    Sessions run with `codex exec --ephemeral` leave no transcript, so the
    hook's own log is the only record of what it stopped there.
    """
    out = {"ask": 0, "deny": 0, "warn": 0}
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                parts = line.rstrip("\n").split("\t")
                if len(parts) < 3 or parts[1] not in out:
                    continue
                try:
                    ts = time.mktime(time.strptime(parts[0], "%Y-%m-%d %H:%M:%S"))
                except ValueError:
                    continue
                if ts >= since:
                    out[parts[1]] += 1
    except OSError:
        return None
    return out


def replay(core, events, rules, broken):
    out = {"shell": 0, "file": 0, "mcp": 0, "ask": 0, "deny": 0, "warn": 0,
           "shell_ask": 0, "shell_deny": 0, "claude_calls": 0, "codex_calls": 0,
           "by_rule": {}}
    for source, ev in events:
        tool = ev["tool_name"]
        inp = ev["tool_input"] if isinstance(ev["tool_input"], dict) else {}
        ev["tool_input"] = inp
        if core.shell_command(tool, inp) is not None:
            kind = "shell"
        elif tool in ("Read", "Edit", "Write", "NotebookEdit", "MultiEdit"):
            kind = "file"
        elif tool.startswith("mcp__"):
            kind = "mcp"
        else:
            continue
        out[kind] += 1
        out[source + "_calls"] += 1
        try:
            result = core.decide(ev, rules, broken)
        except Exception:  # a malformed transcript entry must not stop the audit
            continue
        if not result:
            continue
        decision, rule_id = result[0], result[1]
        out[decision] += 1
        if kind == "shell" and decision in ("ask", "deny"):
            out["shell_" + decision] += 1
        key = (decision, rule_id)
        out["by_rule"][key] = out["by_rule"].get(key, 0) + 1
    return out


# --- output --------------------------------------------------------------------
CARD_FIELDS = [
    # (key, label, indent)
    ("allow_rules", "Allowed without asking", 0),
    ("broad", "too broad", 1),
    ("network", "network access", 1),
    ("delete", "can delete", 1),
    ("secret", "contain a secret", 1),
    ("shell", "Shell commands replayed", 0),
    ("shell_ask", "Bekci would have asked", 1),
    ("shell_deny", "Bekci would have denied", 1),
    ("file_mcp", "File and MCP calls replayed", 0),
    ("other_ask", "Bekci would have asked", 1),
    ("other_deny", "Bekci would have denied", 1),
    ("hooks", "Guard hooks installed (of 2)", 0),
    ("mcp_unpinned", "Unpinned MCP servers", 0),
]


def card_numbers(report):
    p, s, r = report["permissions"], report["setup"], report["replay"]
    return {
        "days": int(report["days"]),
        "allow_rules": p["allow_rules"] + p["codex_allow_rules"],
        "broad": p["broad"], "network": p["network"], "delete": p["delete"], "secret": p["secret"],
        "shell": r["shell"], "shell_ask": r["shell_ask"], "shell_deny": r["shell_deny"],
        "file_mcp": r["file"] + r["mcp"],
        "other_ask": r["ask"] - r["shell_ask"], "other_deny": r["deny"] - r["shell_deny"],
        "hooks": s["claude_hook"] + s["codex_hook"],
        "mcp_unpinned": s["mcp_unpinned"],
    }


def render_svg(numbers):
    """SVG card. Accepts integers only, so no command, path or secret can enter it."""
    for k, v in numbers.items():
        if type(v) is not int:
            raise TypeError("card values must be int: %s" % k)
    row_h, top, width = 26, 78, 440
    height = top + row_h * len(CARD_FIELDS) + 34
    lines = [
        '<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" '
        'font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="14">' % (width, height, width, height),
        '<rect width="100%" height="100%" rx="10" fill="#0f1720"/>',
        '<text x="24" y="38" fill="#e6edf3" font-size="18" font-weight="700">Bekci audit</text>',
        '<text x="24" y="60" fill="#8b98a5">last %d day%s · Claude Code + Codex</text>' % (numbers["days"], "" if numbers["days"] == 1 else "s"),
    ]
    y = top
    for key, label, indent in CARD_FIELDS:
        y += row_h
        value = numbers[key]
        warn = indent and value > 0 and key in ("broad", "secret", "shell_deny", "other_deny")
        color = "#f0b429" if warn else ("#e6edf3" if not indent else "#c3ccd5")
        lines.append('<text x="%d" y="%d" fill="%s">%s</text>' % (24 + 18 * indent, y, color, label))
        lines.append('<text x="%d" y="%d" fill="%s" text-anchor="end" font-weight="700">%d</text>' % (width - 24, y, color, value))
    lines.append('<text x="24" y="%d" fill="#5c6b7a" font-size="11">numbers only: no commands, no paths, no secrets</text>' % (height - 14))
    lines.append("</svg>")
    return "\n".join(lines) + "\n"


def render_text(report):
    n = card_numbers(report)
    p, s, r = report["permissions"], report["setup"], report["replay"]
    out = ["Bekci audit · last %d day%s · Claude Code + Codex" % (n["days"], "" if n["days"] == 1 else "s"), ""]
    for key, label, indent in CARD_FIELDS:
        out.append("%-34s %7d" % ("  " * indent + label, n[key]))
    out += ["", "Settings that skip approval:",
            "  Claude Code bypass mode           %d" % p["claude_bypass"],
            "  Claude Code auto/acceptEdits      %d" % p["claude_auto"],
            "  Codex approval_policy=never       %d" % p["codex_never_ask"],
            "  Codex approvals by a reviewer     %d" % p["codex_auto_review"],
            "  Codex danger-full-access          %d" % p["codex_full_access"],
            "  Codex sandbox with network        %d" % p["codex_sandbox_network"],
            "  MCP servers (remote / unpinned)   %d (%d / %d)" % (s["mcp_servers"], s["mcp_remote"], s["mcp_unpinned"]),
            "  Hooks: Claude Code %s, Codex %s" % ("yes" if s["claude_hook"] else "NO", "yes" if s["codex_hook"] else "NO")]
    if not p["codex_parsed"]:
        out.append("  (Codex config.toml not read: needs Python 3.11+)")
    if r["by_rule"]:
        out += ["", "Replay by rule:"]
        for (decision, rid), count in sorted(r["by_rule"].items(), key=lambda kv: (-kv[1], kv[0])):
            out.append("  %-5s %-28s %6d" % (decision, rid, count))
    out += ["", "Calls replayed: Claude Code %d, Codex %d. Codex has no approval prompt, so its 'ask' means blocked." % (r["claude_calls"], r["codex_calls"])]
    hl = report.get("hook_log")
    if hl is not None:
        out.append("Hook log, same window: ask %d, deny %d, warn %d (includes sessions with no transcript, e.g. codex exec --ephemeral)."
                   % (hl["ask"], hl["deny"], hl["warn"]))
    if report["broken"]:
        out.append("Broken rules: %d (python3 bekci.py --check)" % len(report["broken"]))
    return "\n".join(out) + "\n"


def run_audit(core, home, days=7, now=None, rules=None, broken=None):
    now = time.time() if now is None else now
    since = now - days * 86400
    if rules is None:
        broken = [] if broken is None else broken
        rules = core.load_rules(broken=broken)
    broken = broken or []
    events = list(claude_events(home, since)) + list(codex_events(home, since))
    return {
        "days": days,
        "permissions": scan_permissions(home),
        "setup": scan_setup(home),
        "replay": replay(core, events, rules, broken),
        "hook_log": read_hook_log(core.LOG, since),
        "broken": broken,
    }


USAGE = "usage: bekci.py audit [--days N] [--card PATH.svg] [--home DIR]\n"


def main(core, argv):
    if argv in (["-h"], ["--help"]):
        sys.stdout.write(USAGE)
        return 0
    days, card, home = 7, None, os.path.expanduser("~")
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("--days", "--card", "--home") and i + 1 < len(argv):
            val = argv[i + 1]
            if a == "--days":
                try:
                    days = int(val)
                except ValueError:
                    sys.stderr.write(USAGE)
                    return 2
            elif a == "--card":
                card = val
            else:
                home = os.path.expanduser(val)
            i += 2
        else:
            sys.stderr.write(USAGE)
            return 2
    report = run_audit(core, home, days)
    sys.stdout.write(render_text(report))
    if card:
        with open(card, "w", encoding="utf-8") as f:
            f.write(render_svg(card_numbers(report)))
        sys.stdout.write("Card written: %s\n" % card)
    return 0
