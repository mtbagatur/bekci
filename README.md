# Bekci

**See what your coding agent can do without asking you, and stop risky calls before they run.**

[Write-up](https://tahabagatur.com/notes/bekci-agent-security) · [Install](#install) · [PyPI](https://pypi.org/project/bekci-guard/) · [Issues](https://github.com/mtbagatur/bekci/issues)

Works with: Claude Code and Codex `PreToolUse` hooks, `uvx bekci-guard` or `pip install bekci-guard`, Python 3.10+.

[![ci](https://github.com/mtbagatur/bekci/actions/workflows/ci.yml/badge.svg)](https://github.com/mtbagatur/bekci/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/bekci-guard)](https://pypi.org/project/bekci-guard/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

![Recording of bekci audit](docs/demo.svg)

<sub>A real `bekci audit` run, recorded with `script` and rendered by `docs/make_demo.py` (scan shortened to 2 seconds, first 25 lines shown).</sub>

| | |
|---|---|
| **What it solves** | Coding agents run shell, file and MCP calls on allow rules you set once and forget. Bekci shows which calls skip your approval and stops the dangerous ones. |
| **How** | `audit` reads your allow rules and settings and replays the last N days of session history through the rules. The hook is a `PreToolUse` command that returns allow, ask or deny before each tool call. |
| **Why this way** | Standard library only, read-only audit, fail-closed rules. See [Why this way](#why-this-way). |
| **Cost** | $0. Runs locally on CPU, no dependencies, no network, no account. |
| **Tests** | 950 checks pass on Python 3.12.3 (`test_bekci` 89, `test_audit` 35, `test_devops` 131, `test_shell` 695), run 31 Dec 2026. CI runs all four files on Python 3.11 and 3.15. The Python 3.10 job skips the audit tests. |
| **Security** | `audit` only reads; the SVG card (`--card`) is the only file it writes, and it holds integers only. The hook log stores tool and rule IDs, not command text. Neither part opens a network connection. |
| **Limits** | Bekci checks literal commands. It cannot resolve variables, command output or scripts on disk. Replay applies today's rules to past calls. |

```sh
uvx bekci-guard audit --card bekci-card.svg   # from PyPI
python3 bekci.py audit --card bekci-card.svg  # from a checkout
```

## Why this way

- **No dependencies.** `bekci.py` and `bekci_audit.py` import only the Python standard library, so there is nothing to install besides Python and no third-party code to pin. The PyPI package declares `dependencies = []`.
- **Built-in rules come first.** Optional Markdown rules can add `deny`, `ask` or `warn`. They cannot weaken the built-in protections for credential files, AI attribution trailers, external actions and destructive commands.
- **Fail closed.** A malformed active rule becomes an `ask` decision for its event type. Codex has no approval prompt for hooks, so `ask` turns into `deny` there.
- **Commands are split before matching.** Since 0.1.1 a command is split on newlines, `;`, `&&`, `||`, pipes and subshells, wrappers such as `sudo` or `timeout` are skipped, and `sh -c` payloads are parsed the same way. The strictest decision wins.
- **The audit card is shareable by design.** Its renderer accepts integers and nothing else, and a test checks that commands, paths and tokens from history never reach it.

## What you can ask

Real questions, answered by running Bekci on my machine on 24 Dec 2026. Hook
answers are trimmed to the decision and the reason.

**What can my agent do without asking me?**

```sh
python3 -I bekci.py audit --days 7
```

```text
Allowed without asking                   4
  too broad                              0
  network access                         0
  can delete                             0
  contain a secret                       0
Shell commands replayed               8776
  Bekci would have asked                48
  Bekci would have denied               12
File and MCP calls replayed           2962
  Bekci would have asked                 6
  Bekci would have denied                0
Guard hooks installed (of 2)             2
Unpinned MCP servers                     0
```

The same run also lists any settings that skip approval.

**Can my agent read `.env`?**

```sh
echo '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cat .env"}}' | python3 -I bekci.py
```

```text
"permissionDecision": "deny"
"permissionDecisionReason": "[bekçi:sir] A credential file cannot be read by the hook caller."
```

A `Read` of `/home/user/.ssh/id_ed25519` gets the same `deny`.

**Will it push without asking?**

`git push origin main` and `cd repo && (git push)` both return:

```text
"permissionDecision": "ask"
"permissionDecisionReason": "[bekçi:push] External or irreversible action (push) requires explicit approval."
```

`rm -rf ~` returns `ask` with rule `rm-broad`.

**What happens in Codex, which has no approval prompt?**

A Codex event (it carries `turn_id`) for `["bash", "-lc", "git push origin main"]`:

```text
"permissionDecision": "deny"
"permissionDecisionReason": "[bekçi:push] External or irreversible action (push) requires explicit approval. (Codex has no approval prompt: blocked.)"
```

**Does it get in the way of normal commands?**

`ls -la` prints nothing and exits 0, so the tool call runs as usual.

**What about Kubernetes and Terraform?**

From the DevOps pack:

```text
kubectl get secret db -o yaml   deny  [bekçi:k8s-secret-values] Printing Kubernetes secret values puts credentials into the transcript. List names only.
terraform apply                 ask   [bekçi:tf-apply] terraform apply changes real infrastructure. Review the plan first.
```

**Is my rules file valid?**

`python3 -I bekci.py --check` on the shipped `bekci-kurallar.md` and
`bekci-devops.md` prints nothing and exits 0. On a rule with `karar: block`:

```text
my-rule: invalid or missing karar: block
```

and exits 1.

## Audit: what you get

This is a real run on my machine (3 Dec 2026, last 7 days, Claude Code + Codex,
my own rules plus the DevOps pack):

```text
Bekci audit · last 7 days · Claude Code + Codex

Allowed without asking                   1
  too broad                              0
  network access                         0
  can delete                             0
  contain a secret                       0
Shell commands replayed               7565
  Bekci would have asked               123
  Bekci would have denied                6
File and MCP calls replayed           4249
  Bekci would have asked                11
  Bekci would have denied                0
Guard hooks installed (of 2)             2
Unpinned MCP servers                     0
```

![Bekci audit card](docs/audit-card.svg)

The SVG card holds numbers only: no commands, no paths, no secrets. Its
renderer accepts integers and nothing else, and a test checks that commands,
paths and tokens from the session history never reach it. Share it or keep it.

What `audit` reads:

- **Allow rules** in `~/.claude/settings.json`, `settings.local.json`, the
  project settings of every project listed in `~/.claude.json`, and Codex
  `~/.codex/rules/*.rules` (`prefix_rule(... decision="allow")`). Each rule is
  flagged as too broad (any command, or a general-purpose program such as
  `curl:*` or `python3 *`), network, delete, or containing a secret.
- **Settings that skip approval**: Claude Code `bypassPermissions`, Codex
  `approval_policy = "never"`, `danger-full-access`, sandbox network access,
  and an automatic approvals reviewer. These are listed in the terminal.
- **History replay**: tool calls from the last N days in
  `~/.claude/projects/**/*.jsonl` (subagents included) and
  `~/.codex/sessions/**/*.jsonl`, run through Bekci's built-in rules and your
  Markdown rules. The terminal also shows the count per rule.
- **Setup**: whether each tool has a nonempty `PreToolUse` entry, and MCP
  servers launched through `npx`, `uvx`, `bunx` or `docker` without a pinned
  version. The hook count does not verify which program runs or whether it works.

Options: `--days N` (default 7), `--card PATH` (the only file it writes),
`--home DIR` (audit another home directory). It never writes the decision
log and needs no network. Reading Codex `config.toml` needs Python 3.11+
(`tomllib`); on older Pythons that part is skipped and the summary says so.

Limits:

- Replay uses today's rules on past calls. It tells you what Bekci would
  decide now, not what happened then.
- Codex records a command only when it runs. Commands blocked before running
  are recovered from literal `exec_command({cmd: "..."})` calls in the session;
  commands built from variables at run time cannot be replayed.
- `codex exec --ephemeral` keeps no session file, so those runs cannot be
  replayed. If the hook's decision log exists (`BEKCI_LOG`), the summary
  prints its ask/deny/warn counts for the same window for comparison.
- Session formats change between versions. These were checked against the
  files Claude Code and Codex wrote on 3 Dec 2026.

## The hook

Bekci is a small Python `PreToolUse` safety hook for Claude Code and Codex. It
checks shell commands, file access, and supported MCP actions before a tool
runs. Built-in protections cover credential files, AI attribution trailers,
external actions, and destructive commands. Optional Markdown rules can add
`deny`, `ask`, or `warn` decisions; they cannot weaken built-in protections.
An active malformed rule fails closed: it produces an `ask` decision for its
event type (or all event types when `olay` is invalid). Codex converts that
`ask` to `deny`, like other approval requests.

## Requirements

- Python 3.10 or newer
- Claude Code or Codex with support for `PreToolUse` hooks

## Install

For the hook examples below, clone or copy this directory to a stable location.
Keep both Markdown files and both Python modules together. Configure `BEKCI_LOG` and
`BEKCI_KURALLAR` if you want the log and rules stored elsewhere. By default,
the hook uses `bekci.log` and `bekci-kurallar.md` plus `bekci-devops.md` beside `bekci.py`.

### Claude Code

Add a `PreToolUse` command hook to your Claude Code settings. Replace
`/path/to/bekci` with the directory where you installed the files:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "",
        "hooks": [
          {
            "type": "command",
            "command": "python3 -I /path/to/bekci/bekci.py"
          }
        ]
      }
    ]
  }
}
```

### Codex

Add a `PreToolUse` command hook to `~/.codex/hooks.json` (or the hooks file
selected by your Codex setup). Replace `/path/to/bekci` with the install path:

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "python3 -I /path/to/bekci/bekci.py"
          }
        ]
      }
    ]
  }
}
```

The hook reads event JSON from standard input and writes a decision JSON to
standard output. Codex has no approval prompt for this hook, so `ask` decisions
are converted to `deny`. Invalid JSON or an invalid event structure can leave a call
without a decision. The hook exits 0 in that case. Run `python3 -I bekci.py --help`
for usage without reading stdin.

## Additional rule format

Edit `bekci-kurallar.md` or set `BEKCI_KURALLAR` to another Markdown file.
Each rule uses a heading and four fields:

```markdown
### block-dangerous-command
- olay: bash
- karar: deny
- desen: `\bexample-command\b`
- mesaj: This command is disabled by local policy.
```

`olay` accepts `bash`, `file`, `yaz`, `mcp`, or `all`. `karar` accepts
`deny`, `ask`, or `warn`. Add `- kapalı` to disable a rule. Malformed active
rules are reported as `ask` decisions and logged as `kural-hata:<id>`; disabled
rules remain inactive. Validate the file before installing changes:

```sh
python3 -I bekci.py --check [path]
```

The command prints each malformed rule and exits 1 if any are found, otherwise
exits 0.

### DevOps rule pack

`bekci-devops.md` adds 25 rules for kubectl, Helm, Terraform/OpenTofu,
Docker, AWS/GCP/Azure CLIs, systemd, databases and git history rewrites.
They ask before deletes, production changes, applies, pushes to registries
and commands that print cloud tokens; printing Kubernetes secret values is
denied. It is on by default together with `bekci-kurallar.md`. If you set
`BEKCI_KURALLAR` yourself, list every file you want (separated by `:`):

```sh
export BEKCI_KURALLAR=/path/to/bekci/bekci-kurallar.md:/path/to/bekci/bekci-devops.md
```

Tool-specific patterns match the start of a command, including commands
inside common wrappers. The database rule also scans raw text for SQL and
Redis operations. Quoted examples can still trigger a rule.

Bekci checks the command carried by `ssh`, Docker and Podman `exec` and `run`,
`docker compose exec/run`, `kubectl exec … --`, `su -c`, `nsenter`, `chroot`
and `systemd-run`. SSH joins the words after the host into shell text.
Container and namespace tools preserve argument boundaries. The outer
command still counts for rules such as privileged containers and production
Kubernetes sessions. A plain login or an image name alone adds no alert.

Bekci checks some literal arguments in Python and Node inline code, Python
heredocs, backticks, nested `$(...)` and shell input from echo, printf or a heredoc.
It does not evaluate code. Dynamic arguments and complex shell syntax can
escape detection. A Git push dry run can contact a remote and still asks.

## Package

The `bekci-guard` package declares no runtime dependencies and installs the
`bekci` and `bekci-guard` commands with both rule files. To run the audit
in a temporary tool environment (Python 3.10+; reading Codex TOML settings needs
3.11+):

```sh
uvx bekci-guard audit
```

From a checkout:

```sh
uvx --from . bekci-guard audit
```

When installed as a package, set `BEKCI_LOG` to a path you choose; the
default log sits next to `bekci.py`, inside the package's environment.

## Run tests

```sh
python3 -I test_bekci.py
python3 -I test_audit.py
python3 -I test_devops.py
python3 -I test_shell.py
```

The shell tests classify strings without executing them. They include 157
credential reads, 90 harmless file cases, 145 operations through wrappers,
112 harmless wrapper or transfer cases and four custom rule checks.
To verify the recorded decisions against a trusted local checkout of
`83907c5` with both original Markdown rule files next to `bekci.py`, run
`python3 -I test_shell.py --baseline /path/to/old/bekci.py`.

## Configuration

- `BEKCI_KURALLAR`: additional Markdown rules files, separated by `:`
- `BEKCI_LOG`: path for decision logs; logs contain tool and rule identifiers,
  not command content

## Changes

### 0.1.2 (31 Dec 2026)

Security fix. Commands that 0.1.1 let through without a decision are now
parsed and judged like any other command:

- inside substitutions, pipes, heredocs and inline interpreter code
- behind `env -u X`, `command`, `xargs` and similar wrappers
- carried to another machine or container: `ssh host 'git push'`,
  `docker exec c sh -c '...'`, `kubectl exec`, `su -c`

Nested parsing stops at five levels. Quoted text that only mentions a command
raises fewer false alarms than before.

### 0.1.1 (9 Dec 2026)

Security fix. In 0.1.0 most shell rules matched the raw command text, so
ordinary shell syntax could hide a command from the guard. Examples that
passed without a decision:

- a second line or a subshell: `cd repo` + newline + `git push`, `(git push)`,
  `for ...; do git push; done`
- wrappers: `time`, `nice`, `nohup`, `timeout`, `sudo` before `git`
- Codex argv such as `["bash", "-lc", "git push origin main"]`, and
  `bash -lc '...'` / `sh -euc '...'` in Claude Code
- other spellings of a broad delete: `rm -Rf /`, `rm -r -f /`,
  `rm --recursive --force ~`, `rm -rf /*`, `rm -rf /usr`
- credential reads: `cat <.env`, `cat .env.example .env`, `tac .env`,
  `cat ~/.git-credentials`
- DevOps pack: an option before the subcommand, as in `helm -n x uninstall foo`
  and `kubectl get -n x secret -o yaml`
- `gh gist create`, and an AI trailer written straight into `.git/COMMIT_EDITMSG`

Bekci now splits a command into simple commands (newline, `;`, `&&`, `||`,
`|`, `&`, subshells), skips wrappers and shell keywords, parses the payload of
`sh -c`, `bash -lc` and `eval` the same way, and skips plain heredoc data.
Built-in rules check each simple command; Markdown rules are matched against
the raw text and against each simple command, and the strictest decision wins.
`grep -qx .env .gitignore` is no longer denied: a grep/rg search pattern is not
a file read. `test_shell.py` holds every case above.

It is still a pattern guard, not a shell interpreter: commands built at run
time (variables, `$(...)` output, scripts on disk) are not seen.

## License

MIT; see [LICENSE](LICENSE).
