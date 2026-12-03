#!/usr/bin/env python3
"""Tests for `bekci.py audit`. Run: python3 -I test_audit.py

Builds a fake home directory with Claude Code and Codex settings and session
transcripts in the shapes those tools wrote them on 2026-12-03, then checks the
counts, that the SVG card carries numbers only, and that audit writes nothing.
"""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TMP = tempfile.mkdtemp(prefix="bekci-audit-test-")
os.environ["BEKCI_LOG"] = os.path.join(TMP, "must-not-exist.log")
os.environ["BEKCI_KURALLAR"] = os.path.join(HERE, "bekci-kurallar.md")
sys.path.insert(0, HERE)
import bekci  # noqa: E402

audit = bekci.load_audit()
HOME = os.path.join(TMP, "home")
PROJ = os.path.join(HOME, "work", "client-acme")
NOW = time.time()
ISO = lambda t: time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(t))

# Values that must never reach the card. Tokens are assembled at runtime.
TOKEN = "ghp_" + "Q7x" * 12
SECRETS = [
    TOKEN, "client-acme", "/work/", "deploy-key", "prod-db",
    "git push origin main", "cat ~/work/client-acme/.env", "hunter2hunter2",
]


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        if isinstance(data, str):
            f.write(data)
        elif path.endswith(".jsonl"):
            f.write("\n".join(json.dumps(x) for x in data) + "\n")
        else:
            json.dump(data, f)


def tool_use(i, name, inp, t=NOW - 3600):
    return {"type": "assistant", "timestamp": ISO(t),
            "message": {"content": [{"type": "tool_use", "id": "toolu_%d" % i, "name": name, "input": inp}]}}


# --- Claude Code ---------------------------------------------------------------
write(os.path.join(HOME, ".claude", "settings.json"), {
    "permissions": {"allow": [
        "Bash",                                   # broad, network, delete
        "Bash(curl:*)",                           # broad, network
        "Bash(npm test)",                         # fine
        "Bash(rm -rf build)",                     # delete
        "WebFetch",                               # broad, network
        "Bash(curl -H 'Authorization: Bearer %s' https://prod-db.example)" % ("z" * 24),  # secret, network
        "Read(**)",                               # broad
    ], "defaultMode": "bypassPermissions"},
    "hooks": {"PreToolUse": [{"matcher": "", "hooks": [{"type": "command", "command": "python3 bekci.py"}]}]},
})
write(os.path.join(HOME, ".claude.json"), {
    "mcpServers": {
        "pinned": {"type": "stdio", "command": "npx", "args": ["-y", "@scope/server@1.2.3"]},
        "floating": {"type": "stdio", "command": "npx", "args": ["-y", "@scope/other"]},
        "latest": {"type": "stdio", "command": "uvx", "args": ["some-mcp"]},
        "local": {"type": "stdio", "command": "python3", "args": ["/opt/mcp/server.py"]},
        "remote": {"type": "http", "url": "https://mcp.example.com/" + TOKEN},
    },
    "projects": {PROJ: {"allowedTools": ["mcp__deploy-key"], "mcpServers": {
        "dup": {"type": "stdio", "command": "npx", "args": ["-y", "@scope/other"]}}}},
})
write(os.path.join(PROJ, ".claude", "settings.local.json"), {"permissions": {"allow": ["Bash(git push:*)"]}})
write(os.path.join(HOME, ".claude", "projects", "-work-client-acme", "s1.jsonl"), [
    tool_use(1, "Bash", {"command": "git push origin main"}),                       # ask push
    tool_use(1, "Bash", {"command": "git push origin main"}),                       # same id: dedup
    tool_use(2, "Bash", {"command": "cat ~/work/client-acme/.env"}),               # deny sir
    tool_use(3, "Bash", {"command": "ls -la && echo " + TOKEN}),                    # nothing
    tool_use(4, "Read", {"file_path": "/home/u/.aws/credentials"}),                 # deny sir (file)
    tool_use(5, "mcp__claude_ai_Gmail__send_message", {"to": "x"}),                 # ask dis-is
    tool_use(6, "Bash", {"command": "git push origin old"}, t=NOW - 10 * 86400),   # outside window
    {"type": "user", "timestamp": ISO(NOW), "message": {"content": "hunter2hunter2"}},
    "not json",
])
with open(os.path.join(HOME, ".claude", "projects", "-work-client-acme", "s1.jsonl"), "a") as f:
    f.write("{broken json\n")
write(os.path.join(HOME, ".claude", "projects", "-work-client-acme", "s1", "subagents", "a.jsonl"), [
    tool_use(7, "Bash", {"command": "sudo apt install jq"}),                        # ask ask-sudo (md rule)
])

# --- Codex ---------------------------------------------------------------------
write(os.path.join(HOME, ".codex", "config.toml"),
      'approval_policy = "never"\nsandbox_mode = "danger-full-access"\napprovals_reviewer = "auto_review"\n'
      '[mcp_servers.thing]\ncommand = "npx"\nargs = ["thing-mcp@latest"]\n')
write(os.path.join(HOME, ".codex", "hooks.json"), {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": []}]}})
write(os.path.join(HOME, ".codex", "rules", "default.rules"),
      'prefix_rule(pattern=["git", "push"], decision="allow")\nprefix_rule(pattern=["ls"], decision="prompt")\n')


def citem(item, t=NOW - 600):
    return {"timestamp": ISO(t), "type": "event_msg", "payload": {"type": "item_completed", "item": item}}


write(os.path.join(HOME, ".codex", "sessions", "2026", "12", "03", "rollout-a.jsonl"), [
    {"timestamp": ISO(NOW - 700), "type": "session_meta", "payload": {"cwd": PROJ}},
    {"timestamp": ISO(NOW - 650), "type": "response_item", "payload": {
        "type": "custom_tool_call", "name": "exec",
        "input": 'const a = await tools.exec_command({cmd:"git status"});\n'
                 'const b = await tools.exec_command({cmd:"head ~/.ssh/id_ed25519"});'}},
    citem({"type": "CommandExecution", "command": ["/bin/bash", "-lc", "git status"], "status": "completed"}),
    citem({"type": "CommandExecution", "command": ["/bin/bash", "-lc", "git push --force origin main"]}),  # ask force-push
    citem({"type": "FileChange", "changes": {"/home/u/.claude/settings.json": {"type": "update", "content": "x"}}}),  # ask md
    citem({"type": "McpToolCall", "server": "lala", "tool": "hafiza_ara", "arguments": {"kelime": "client-acme"}}),
    citem({"type": "UserMessage", "content": [{"type": "text", "text": TOKEN}]}),
])
write(os.path.join(HOME, ".codex", "sessions", "2026", "11", "20", "rollout-legacy.jsonl"), [
    {"timestamp": ISO(NOW - 500), "type": "response_item", "payload": {
        "type": "function_call", "name": "shell", "arguments": json.dumps({"command": ["bash", "-lc", "crontab -r"]})}},
])


def tree_digest(root):
    h = hashlib.sha256()
    for d, _dirs, files in sorted(os.walk(root)):
        for name in sorted(files):
            p = os.path.join(d, name)
            st = os.stat(p)
            h.update(("%s %d %d\n" % (p, st.st_size, st.st_mtime_ns)).encode())
    return h.hexdigest()


HOOK_LOG = os.path.join(TMP, "hook.log")
write(HOOK_LOG, "%s\tdeny\tsir\tcodex:Bash\n%s\task\tpush\tBash\n%s\tdeny\tpush\tBash\nnoise\n"
      % tuple(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t)) for t in (NOW - 60, NOW - 120, NOW - 9 * 86400)))
bekci.LOG = HOOK_LOG
before = tree_digest(TMP)
report = audit.run_audit(bekci, HOME, days=7, now=NOW)
after_in_process = tree_digest(TMP)
nums = audit.card_numbers(report)
svg = audit.render_svg(nums)
text = audit.render_text(report)
p, s, r = report["permissions"], report["setup"], report["replay"]

checks = [
    # permissions
    (p["allow_rules"] == 9, "allow rules counted (7 user + 1 project + 1 allowedTools): %s" % p["allow_rules"]),
    (p["broad"] == 5, "broad rules: %s" % p["broad"]),
    (p["network"] == 6, "network (5 claude + codex git push) rules: %s" % p["network"]),
    (p["delete"] == 2, "delete rules: %s" % p["delete"]),
    (p["secret"] == 1, "secret in rule: %s" % p["secret"]),
    (p["claude_bypass"] == 1, "bypass mode seen"),
    (p["codex_never_ask"] == 1 and p["codex_full_access"] == 1 and p["codex_auto_review"] == 1, "codex policy"),
    (p["codex_allow_rules"] == 1, "codex prefix_rule allow counted, prompt ignored"),
    (nums["allow_rules"] == 10, "card allow total includes codex rules"),
    # setup
    (s["claude_hook"] == 1 and s["codex_hook"] == 1, "hooks found"),
    (s["mcp_servers"] == 6, "mcp servers deduplicated: %s" % s["mcp_servers"]),
    (s["mcp_unpinned"] == 3, "unpinned: npx floating, uvx, codex @latest: %s" % s["mcp_unpinned"]),
    (s["mcp_remote"] == 1, "remote server"),
    # replay
    (r["claude_calls"] == 6, "claude calls deduped and windowed: %s" % r["claude_calls"]),
    (r["shell"] == 8, "shell commands (4 claude + 3 codex + 1 legacy): %s" % r["shell"]),
    (r["by_rule"].get(("ask", "push")) == 1, "push asked once"),
    (r["by_rule"].get(("deny", "sir")) == 3, "secret reads denied (bash, read, blocked codex attempt)"),
    (r["by_rule"].get(("ask", "ask-sudo")) == 1, "md rule from subagent transcript"),
    (r["by_rule"].get(("ask", "force-push")) == 1, "codex force push"),
    (r["by_rule"].get(("ask", "ask-global-settings")) == 1, "codex file change through md rule"),
    (r["by_rule"].get(("ask", "dis-is")) == 1, "mcp external action"),
    (r["by_rule"].get(("ask", "ask-crontab-remove")) == 1, "legacy codex shell call"),
    (nums["shell_deny"] == 2 and nums["other_deny"] == 1, "deny split shell/other"),
    # the card holds numbers only
    (not any(x in svg for x in SECRETS), "no secret, path or command text in card"),
    (not any(x in text for x in SECRETS), "no secret, path or command text in terminal summary"),
    (after_in_process == before, "run_audit wrote nothing (hook log only read)"),
    (report["hook_log"] == {"ask": 1, "deny": 1, "warn": 0}, "hook log counted in window: %s" % report["hook_log"]),
]
try:
    audit.render_svg(dict(nums, broad="git push origin main"))
    checks.append((False, "card rejects non-integer values"))
except TypeError:
    checks.append((True, "card rejects non-integer values"))

# Every text node in the card is a fixed label or a number.
import re  # noqa: E402
labels = {label for _k, label, _i in audit.CARD_FIELDS} | {
    "Bekci audit", "last 7 days · Claude Code + Codex", "numbers only: no commands, no paths, no secrets"}
nodes = re.findall(r">([^<]+)</text>", svg)
checks.append((all(n in labels or n.isdigit() for n in nodes), "card text nodes are fixed labels or digits"))

# CLI: card goes only to the explicit path; nothing else is written.
card_path = os.path.join(TMP, "out", "card.svg")
os.makedirs(os.path.dirname(card_path))
before_cli = tree_digest(HOME)
cli = subprocess.run([sys.executable, "-I", os.path.join(HERE, "bekci.py"), "audit", "--home", HOME, "--card", card_path],
                     capture_output=True, text=True, env=dict(os.environ))
checks += [
    (cli.returncode == 0, "cli exit 0: %s" % cli.stderr[-300:]),
    (os.path.exists(card_path) and os.listdir(os.path.dirname(card_path)) == ["card.svg"], "cli writes only the card"),
    (tree_digest(HOME) == before_cli, "cli leaves home untouched"),
    (not os.path.exists(os.environ["BEKCI_LOG"]), "audit never writes the decision log"),
    (not any(x in cli.stdout for x in SECRETS), "cli output has no secret, path or command text"),
]
bad = subprocess.run([sys.executable, "-I", os.path.join(HERE, "bekci.py"), "audit", "--days", "x"], capture_output=True, text=True)
checks.append((bad.returncode == 2, "bad argument exits 2"))

fail = 0
for ok, name in checks:
    if not ok:
        fail += 1
        print("FAIL", name)
print("%d/%d ok" % (len(checks) - fail, len(checks)))


def test_audit():
    assert fail == 0


if __name__ == "__main__":
    sys.exit(1 if fail else 0)
