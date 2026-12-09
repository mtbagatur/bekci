#!/usr/bin/env python3
"""Shell syntax must not hide a command from the guard.

Each case below once passed silently (or was denied by mistake) because the
rules matched raw command text. Run: python3 -I test_shell.py
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
os.environ["BEKCI_LOG"] = os.path.join(tempfile.mkdtemp(prefix="bekci-shell-"), "test.log")
os.environ["BEKCI_KURALLAR"] = os.pathsep.join(os.path.join(HERE, n) for n in ("bekci-kurallar.md", "bekci-devops.md"))
sys.path.insert(0, HERE)
import bekci  # noqa: E402

B = lambda c: {"tool_name": "Bash", "tool_input": {"command": c}}
CODEX = lambda argv: {"tool_name": "shell", "turn_id": "t1", "tool_input": {"command": argv}}
W = lambda p, text: {"tool_name": "Write", "tool_input": {"file_path": p, "content": text}}
TRAILER = 'git commit -m "x\n\nCo-Authored-By: Claude <noreply@anthropic.com>"'

CASES = [
    # Command lists: newline, ;, &&, ||, subshells, loops
    (B("echo hi\ngit push origin main"), "ask"),
    (B("cd r\ngit reset --hard HEAD~3"), "ask"),
    (B("cd r\r\ngit push origin main"), "ask"),
    (B("echo hi # note\ngit push origin main"), "ask"),
    (B("git status; git push origin main"), "ask"),
    (B("git status && git push origin main"), "ask"),
    (B("false || git push origin main"), "ask"),
    (B("(git push origin main)"), "ask"),
    (B("for r in a b; do git -C $r push; done"), "ask"),
    (B("if true; then git push; fi"), "ask"),
    (B("git \\\npush origin main"), "ask"),
    (B("echo it's\ngit push origin main"), "ask"),
    (B("cd r\n" + TRAILER), "deny"),
    (B("echo hi\nsudo rm -rf /var/lib/x"), "ask"),
    (B("bash <<'EOF'\ngit push origin main\nEOF"), "ask"),
    (B("ssh host <<'EOF'\nrm -rf /\nEOF"), "ask"),
    (B("bash <<'EOF'\ncat .env\nEOF"), "deny"),
    (B("python3 - <<'EOF'\nimport subprocess; subprocess.run(['cat', '.env'])\nEOF"), "deny"),
    # Prefixes and wrappers
    (B("time git push origin main"), "ask"),
    (B("nice git push origin main"), "ask"),
    (B("nohup git push origin main"), "ask"),
    (B("timeout 60 git push origin main"), "ask"),
    (B("sudo git push origin main"), "ask"),
    (B("env FOO=1 command git push origin main"), "ask"),
    (B("eval 'git push origin main'"), "ask"),
    # sh -c / bash -c / bash -lc, Claude and Codex
    (B("bash -lc 'git push origin main'"), "ask"),
    (B("/bin/bash -c 'rm -rf /'"), "ask"),
    (B("sh -euc 'git reset --hard'"), "ask"),
    (CODEX(["bash", "-lc", "git push origin main"]), "ask"),
    (CODEX(["bash", "-c", "git push origin main"]), "ask"),
    (CODEX(["bash", "-lc", TRAILER]), "deny"),
    (CODEX(["bash", "-lc", "cat .env"]), "deny"),
    (CODEX(["bash", "-lc", "helm uninstall api"]), "ask"),
    (B("bash -lc 'kubectl delete pod web-1'"), "ask"),
    # rm spellings
    (B("rm -Rf /"), "ask"),
    (B("rm -fR /"), "ask"),
    (B("rm -fr /"), "ask"),
    (B("rm -r -f /"), "ask"),
    (B("rm --recursive --force ~"), "ask"),
    (B("rm -rf /*"), "ask"),
    (B("rm -rf /usr"), "ask"),
    (B("rm -rf -- /etc/"), "ask"),
    (B("rm -rf / --no-preserve-root"), "ask"),
    (B("rm -rf ~ 2>/dev/null"), "ask"),
    (B('rm -rf "$HOME"'), "ask"),
    (B("sudo rm -rf /var"), "ask"),
    (B("cd /tmp && rm -rf /"), "ask"),
    # Credential reads
    (B("cat <.env"), "deny"),
    (B("cat .env.example .env"), "deny"),
    (B("cat .env.example; cat .env"), "deny"),
    (B("tac .env"), "deny"),
    (B("cat ~/.git-credentials"), "deny"),
    (B("grep .env .env"), "deny"),
    (B("grep -r password .env"), "deny"),
    # DevOps pack: options before the subcommand
    (B("helm -n x uninstall foo"), "ask"),
    (B("kubectl get -n x secret -o yaml"), "deny"),
    # Publishing
    (B("gh gist create --public x.md"), "ask"),
    # Commit message file written by hand
    (W("/repo/.git/COMMIT_EDITMSG", "fix\n\nCo-Authored-By: Claude <noreply@anthropic.com>\n"), "deny"),

    # Must stay quiet
    (B("grep -qx .env .gitignore"), None),
    (B("grep -q '^.env$' .gitignore"), None),
    (B("cat .env.example"), None),
    (B("cat <<'EOF' > notes.md\ngit push origin main\nrm -rf /\nEOF"), None),
    (B("cat <<EOF > notes.md\ngit push origin main\nEOF\nls"), None),
    (B("cat <<'EOF' > notes.md\nNever cat .env or .env.example here.\nEOF"), None),
    (B("echo 'git push origin main'"), None),
    (B('git commit -m "docs: explain git push; and rm -rf /"'), None),
    (B("bash -lc 'git status'"), None),
    (B("rm -rf ./build\nrm -rf /tmp/claude-1000/x"), None),
    (B("rm -f /tmp/x.lock"), None),
    (B("rm -r /var"), None),
    (B("make 2>&1 | tail -5"), None),
    (B("echo 'helm uninstall api'"), None),
    (CODEX(["bash", "-lc", "ls -la && git status"]), None),
    (W("/repo/.git/COMMIT_EDITMSG", "fix: handler\n"), None),
]

fail = 0
for ev, want in CASES:
    got = bekci.decide(ev)
    got = got[0] if got else None
    if got != want:
        fail += 1
        print("FAIL", want, got, repr(ev["tool_input"]))
total = len(CASES)
print(f"{total - fail}/{total} ok")


def test_shell_cases():
    assert fail == 0


if __name__ == "__main__":
    sys.exit(1 if fail else 0)
