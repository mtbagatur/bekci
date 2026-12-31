#!/usr/bin/env python3
"""Bekci: a PreToolUse safety guard for coding agents.

Ideas adapted from ECC (safety-guard, gateguard, governance-capture) and
ai-job-search (.claude/settings.json deny list), rewritten for our rules:
  1. GitHub'da AI izi yok  -> deny commits/PRs carrying Claude trailers.
  2. Şifre/token hiçbir araca -> deny reading .env, SSH keys, cloud creds.
  3. Dışarı giden iş son onayla -> ask before push, PR, mail send, publish.
  4. Geri alınamaz iş onaylı -> ask before broad rm -rf, force push, reset --hard.

Extra rules live in a Markdown file selected with BEKCI_KURALLAR. Built-in
rules are the floor: Markdown rules can add deny/ask/warn but cannot loosen
them. Broken rules fail closed with an ask decision. Codex hook events are supported.

Reads the hook JSON on stdin, prints a decision JSON only when it acts.
Fails open (exit 0, no output) on bad input so a bug never bricks a session.
Use --check [path] to validate the Markdown rules file.
Use `audit` for a read-only report of permissions and replayed history.
Logs decisions (tool + rule id, never content) to BEKCI_LOG, if configured.
"""
import functools
import json
import os
import re
import shlex
import sys
import time

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG = os.path.expanduser(os.environ.get("BEKCI_LOG", os.path.join(BASE_DIR, "bekci.log")))
DEFAULT_RULES = os.pathsep.join(os.path.join(BASE_DIR, n) for n in ("bekci-kurallar.md", "bekci-devops.md"))
RULES_MD = os.environ.get("BEKCI_KURALLAR", DEFAULT_RULES)
SHELL_TOOLS = {"Bash", "shell", "local_shell", "exec_command", "container.exec", "unified_exec"}
RANK = {"warn": 1, "ask": 2, "deny": 3}

AI_TRAILER = re.compile(
    r"co-authored-by:\s*claude|claude-session:|generated with \[?claude|"
    r"🤖 generated with",
    re.I,
)
SECRET_PATH = re.compile(
    r"(^|[\s/'\"=<])(\.env(?:rc)?(?![a-z0-9])|id_(rsa|ed25519|ecdsa)(?!\.pub)\b|"
    r"\.aws/credentials|\.netrc|\.pgpass|\.docker/config\.json|\.git-credentials|"
    r"((access|auth|api|refresh|oauth|bearer|secret|session|github|gh|id|service)[-_.])*tokens?\.(json|txt)|\.ssh/(?!config\b|known_hosts\b|[\w.-]+\.pub\b)[\w.-]+)",
    re.I,
)
SECRET_READERS = re.compile(r"\b(cat|tac|less|more|head|tail|[ef]?grep|rg|sed|awk|cp|scp|base64|xxd|od|hexdump|strings|bat|nl|sort)\b")
ENV_EXAMPLE = re.compile(r"\.env\.(example|sample|template)(?=$|[\s'\"<>;|)])", re.I)
GREP_TOOLS = {"grep", "egrep", "fgrep", "rg"}

BASH_ASK = [
    ("pr", re.compile(r"\bgh\s+(pr\s+(create|merge|comment|review)|issue\s+(create|comment)|release\s+create|repo\s+create|gist\s+create)\b")),
    ("publish", re.compile(r"\b(npm|pnpm|yarn)\s+publish\b|\btwine\s+upload\b")),
    ("rm-broad", re.compile(r"\brm\s+(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r)\b[^;&|]*\s(/|~|\$HOME|/home/[^/]+)(?:/.*)?\s*(?:$|[;&|])")),
    ("dd-mkfs", re.compile(r"\b(mkfs(\.\w+)?|dd\s+if=)")),
]
GIT_GLOBAL_VALUE_OPTIONS = {"-C", "-c", "--git-dir", "--work-tree", "--namespace"}
GIT_GLOBAL_FLAGS = {"--no-pager"}

# Words that run the rest of the line as a command.
WRAPPERS = {"env", "command", "builtin", "exec", "time", "nice", "nohup", "timeout",
            "sudo", "doas", "xargs", "stdbuf", "watch"}
WRAPPER_VALUES = {
    "env": {"-u", "--unset", "-C", "--chdir"},
    "xargs": {"-I", "-d", "-E", "-a", "-n", "-P", "-L", "-s", "--arg-file", "--delimiter"},
    "sudo": {"-u", "-g", "-h", "--user", "--group", "--host"},
    "timeout": {"-s", "-k", "--signal", "--kill-after"},
}
# Options whose value may occupy the next word. Attached values (-p22,
# --user=root) and short flag groups are handled by after_options.
SSH_VALUES = set("-o -i -p -l -F -J -L -R -D -b -c -E -e -m -O -Q -S -W -w -B -I -P".split())
CONTAINER_GLOBALS = set("""
    -H --host -c --context --config -l --log-level --tlscacert --tlscert --tlskey
    --connection --url --identity --root --runroot --runtime --storage-driver --storage-opt
""".split())
COMPOSE_VALUES = set("""
    -f --file -p --project-name --project-directory --env-file --profile --parallel --progress --ansi
""".split())
CONTAINER_VALUES = set("""
    -u --user -w --workdir -e --env --env-file --detach-keys --index --preserve-fds --preserve-fd
    -a --attach -c --cpu-shares -h --hostname -l --label -m --memory -p --publish -v --volume
    --add-host --annotation --authfile --blkio-weight --cap-add --cap-drop --cgroup-parent
    --cgroupns --cidfile --cpu-period --cpu-quota --cpus --cpuset-cpus --cpuset-mems
    --device --device-cgroup-rule --dns --dns-option --dns-search --domainname --entrypoint
    --env-merge --expose --gpus --group-add --health-cmd --health-interval --health-retries
    --health-start-period --health-timeout --init-path --ip --ip6 --ipc --isolation --label-file
    --link --link-local-ip --log-driver --log-opt --mac-address --memory-reservation --memory-swap
    --memory-swappiness --mount --name --net --net-alias --network --network-alias --oom-score-adj
    --pid --pids-limit --platform --pod --pull --restart --runtime --secret --security-opt
    --shm-size --stop-signal --stop-timeout --storage-opt --sysctl --tmpfs --ulimit --userns
    --uts --volume-driver --volumes-from
""".split())
KUBECTL_VALUES = set("""
    -n --namespace --context --cluster --user --kubeconfig -s --server --token --as --as-group
    --as-uid --request-timeout --certificate-authority --client-certificate --client-key
    --cache-dir --tls-server-name -v --v --vmodule
""".split())
SYSTEM_VALUES = {
    "nsenter": {"-t", "--target", "-S", "--setuid", "-G", "--setgid", "--wdns", "--net-socket"},
    "chroot": {"--userspec", "--groups"},
    "systemd-run": set("""
        -p --property -E --setenv -H --host -M --machine --unit --description --slice --service-type
        --uid --gid --nice --working-directory --on-active --on-boot --on-startup --on-unit-active
        --on-unit-inactive --on-calendar --timer-property --path-property --socket-property --expand-environment
    """.split()),
}
CARRIERS = {"ssh", "su", "docker", "podman", "kubectl", *SYSTEM_VALUES}


def after_options(args, i, values, long_options=None):
    """Find the first positional argument, optionally saving long options."""
    while i < len(args):
        opt = args[i]
        if opt == "--":
            return i + 1
        if not opt.startswith("-") or opt == "-":
            break
        i += 1
        if opt.startswith("--"):
            name, _, value = opt.partition("=")
            if opt in values and i < len(args):
                value = args[i]
                i += 1
            if long_options is not None:
                long_options[name] = value
        else:
            for pos, flag in enumerate(opt[1:], 2):
                if "-" + flag in values:
                    if pos == len(opt):
                        i += 1
                    break
    return i


def carried_command(base, args):
    """Return shell source, an argv list, or None for a non-carrier subcommand."""
    if base == "ssh":
        host = after_options(args, 0, SSH_VALUES)
        start = after_options(args, host + 1, SSH_VALUES)
        # OpenSSH joins even separately quoted trailing words with spaces.
        return " ".join(args[start:])
    if base == "su":
        for i, opt in enumerate(args):
            if opt == "--":
                break
            if opt.startswith(("--command=", "--session-command=")):
                return opt.partition("=")[2]
            short = re.fullmatch(r"-[lmpP]*c(.*)", opt, re.S)
            if short and short[1]:
                return short[1]
            if opt in ("--command", "--session-command") or short:
                return args[i + 1] if i + 1 < len(args) else ""
        return None
    if base in ("docker", "podman"):
        i = after_options(args, 0, CONTAINER_GLOBALS)
        if args[i:i + 1] == ["compose"]:
            i = after_options(args, i + 1, COMPOSE_VALUES)
        elif args[i:i + 1] == ["container"]:
            i += 1
        if i >= len(args) or args[i] not in ("exec", "run"):
            return None
        options = {}
        target = after_options(args, i + 1, CONTAINER_VALUES, options)
        command = args[target + 1:]
        if command and options.get("--entrypoint"):
            return [options["--entrypoint"], *command]
        return command
    if base == "kubectl":
        i = after_options(args, 0, KUBECTL_VALUES)
        if args[i:i + 1] == ["exec"] and "--" in args[i + 1:]:
            return args[args.index("--", i + 1) + 1:]
        return None
    i = after_options(args, 0, SYSTEM_VALUES[base])
    return args[i + 1:] if base == "chroot" else args[i:]


SHELL_KEYWORDS = {"if", "then", "else", "elif", "while", "until", "do", "!", "{", "}"}
SHELLS = {"sh", "bash", "dash", "zsh", "ksh"}
SEPARATORS = set(";&|()\n")
HEREDOC = re.compile(r"(?<!<)<<-?[ \t]*(['\"]?)(\w+)\1([^\n]*)\n(.*?)^[ \t]*\2[ \t]*$", re.S | re.M)
# Shell heredocs hold commands. For Python, inspect the AST instead.
HEREDOC_SHELL = re.compile(r"(^|[\s;&|(/])((ba|z|da|k)?sh|ssh|eval|source)(\s|$)")
PYTHON = re.compile(r"python[\d.]*")
HEREDOC_CODE = re.compile(r"(^|[\s;&|(/])((ba|z|da|k)?sh|ssh|eval|source|python[\d.]*|perl|ruby|node|php|"
                          r"psql|mysql|sqlite3|redis-cli|mongosh|kubectl|docker|podman|xargs)(\s|$)")


# A single quote inside double quotes is literal. Each $(...) has its own
# quote state. Only extract the outermost payloads here, then parse recursively.
SPECIAL = re.compile(r"""\\.|['"`()]|\$\(|(?:^|(?<=[\s;&|()]))#""")
BACKTICK = re.compile(r"`((?:[^`\\]|\\.)*)`", re.S)


def extract_substitutions(text, payloads, heredoc=False):
    pieces = []
    start = pos = 0
    quote = ""
    stack = []
    while match := SPECIAL.search(text, pos):
        pos = match.end()
        token = match.group()
        if quote == "'":
            if token.endswith("'"):
                quote = ""
            continue
        if token.startswith("\\"):
            continue
        literal_body = heredoc and not stack
        if token == "#" and not quote and not literal_body:
            end = text.find("\n", pos)
            pos = end if end >= 0 else len(text)
            if not stack:
                pieces.append(text[start:match.start()])
                start = pos
        elif token == "`":
            tick = BACKTICK.match(text, match.start())
            if tick:
                pos = tick.end()
                if not stack:
                    payloads.append(tick[1].replace("\\`", "`"))
                    pieces.extend((text[start:match.start()], "$_"))
                    start = pos
        elif token == "$(" or (stack and token == "(" and not quote):
            stack.append((match.start(), quote))
            quote = ""
        elif token == ")" and stack and not quote:
            opening, quote = stack.pop()
            if not stack:
                payloads.append(text[opening + 2:match.start()])
                pieces.extend((text[start:opening], "$_"))
                start = pos
        elif not literal_body and token in "'\"" and (not quote or token == quote):
            quote = "" if quote else token
    return "".join(pieces + [text[start:]])


def strip_heredocs(command, payloads, depth):
    """Keep shell scripts, parse literal Python calls, and skip plain data."""
    def sub(m):
        head = m.string[m.string.rfind("\n", 0, m.start()) + 1:m.start()]
        consumers = head + " " + m.group(3)
        if HEREDOC_SHELL.search(consumers):
            return m.group(0)
        body = m.group(4)
        if m.group().startswith("<<-"):
            body = re.sub(r"^\t+", "", body, flags=re.M)
        if not m.group(1):
            body = extract_substitutions(body, payloads, heredoc=True)
        if re.search(r"\bpython[\d.]*\b", consumers):
            for words, start, _ in _segments(consumers, depth + 1):
                if PYTHON.fullmatch(os.path.basename(words[start])) and all(
                        a.startswith("-") and a not in ("-c", "-m") for a in words[start + 1:]):
                    payloads.extend(inline_commands("python", ["-c", body]))
        return "<<" + m.group(2) + m.group(3)
    return HEREDOC.sub(sub, command)


# Match whole shell words before quote removal, so literal '<', braces and
# here-strings cannot be mistaken for file inputs.
SHELL_TOKEN = re.compile(
    r"""(?:[^ \t\r\n;&|()<>'"\\]+|'[^']*'|"(?:[^"\\]|\\.)*"|\\.)+"""
    r"""|<<<|<<-?|<>|[<>]&|>>?|<|[;&|()\n]"""
)
BRACES = re.compile(r"([^{}$]*)\{([^{}]*)\}([^{}]*)")
# NUL cannot occur in a shell argument. Keep literal stdin separate from
# filenames through quote removal until we know which program consumes it.
HERE_STRING = "\0<<<"


def file_syntax(text, inputs):
    pieces = []
    start = 0
    redirect = None
    conditional = False
    for match in SHELL_TOKEN.finditer(text):
        word = match.group()
        if word in ("[[", "]]", ";", "\n"):
            conditional = word == "[["
        if conditional:
            continue
        if word[0] in "<>":
            redirect = match
            continue
        if redirect:
            op = redirect.group()
            if word not in SEPARATORS:
                if op in ("<", "<>"):
                    inputs.extend(_split_words(word))
                replacement = " " + HERE_STRING + word + " " if op == "<<<" else " "
                pieces.extend((text[start:redirect.start()], replacement))
                start = match.end()
            redirect = None
        elif "{" in word and (brace := BRACES.fullmatch(word)) and not re.search(r"""['"\\]""", word):
            # One unquoted list, without evaluating ranges or Cartesian products.
            before, choices, after = brace.groups()
            if "," in choices and (len(before) + len(after)) * (choices.count(",") + 1) <= 65536:
                pieces.append(text[start:match.start()])
                pieces.append(" ".join(before + item + after for item in choices.split(",")))
                start = match.end()
    return "".join(pieces + [text[start:]])


PLAIN_WORD = re.compile(
    r"""[;&|()\n]+|[^ \t\r;&|()\n'"]+|"""
    r"""(?<![^ \t\r;&|()\n])(?:'[^']*'|"[^"]*")(?![^ \t\r;&|()\n])|['"]"""
)


def _split_words(text):
    """Split shell text into words and separator tokens (; & | ( ) newline)."""
    # Avoid quadratic shlex concatenation on long arguments. Leave escapes,
    # partial quotes and adjacent quoted fragments to the normal lexer.
    if len(text) > 4096 and "\\" not in text:
        words = PLAIN_WORD.findall(text)
        if "'" not in words and '"' not in words:
            return [w[1:-1] if w[0] in "'\"" else w for w in words]
    try:
        lex = shlex.shlex(text, posix=True, punctuation_chars=";&|()\n")
        lex.whitespace = " \t\r"
        lex.whitespace_split = True
        lex.commenters = ""
        return list(lex)
    except ValueError:
        # Unbalanced quotes: fall back to a plain split so later lines still count.
        return re.findall(r"[;&|()\n]+|[^\s;&|()]+", text)


MAX_DEPTH = 5


@functools.lru_cache(maxsize=32)
def _segments(command, depth=0):
    """Return (words, start, carried_text) for each command in *command*.

    words[start:] is the command itself; words[:start] are the wrappers,
    options and assignments in front of it. For carriers, keep both the
    outer command and its payload text for Markdown rules. The payload
    itself is parsed into separate segments. Represent file inputs separately
    as ("<", path), even when the redirection belongs to a compound command.
    """
    out = []
    if depth > MAX_DEPTH:
        return tuple(out)
    chunks, chunk, stdin = [], [], None
    payloads, inputs = [], []
    text = strip_heredocs(command.replace("\r\n", "\n").replace("\\\n", ""), payloads, depth)
    if "#" in text or "$(" in text or "`" in text:
        text = extract_substitutions(text, payloads)
    if "<" in text or ">" in text or "{" in text:
        text = file_syntax(text, inputs)
    for path in inputs:
        out.append((("<", path), 0, None))
    for payload in payloads:
        out += _segments(payload, depth + 1)
    for word in _split_words(text):
        if word.startswith(HERE_STRING):
            stdin = word[len(HERE_STRING):]
        elif word and set(word) <= SEPARATORS:
            if chunk or stdin is not None:
                chunks.append((chunk, word, stdin))
                chunk, stdin = [], None
        else:
            chunk.append(word)
    if chunk:
        chunks.append((chunk, "", stdin))
    for index, (argv, _, stdin) in enumerate(chunks):
        i = 0
        wrapper = None
        level = depth
        while i < len(argv):
            word = argv[i]
            base = os.path.basename(word)
            if base in WRAPPERS:
                wrapper = base
                i += 1
                continue
            if word in WRAPPER_VALUES.get(wrapper, ()):
                i += 2
                continue
            if (word in SHELL_KEYWORDS or (word.startswith("-") and word != "-")
                    or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", word) or re.fullmatch(r"\d+(\.\d+)?[smhd]?", word)):
                i += 1
                continue
            if base in CARRIERS:
                payload = carried_command(base, argv[i + 1:])
                if payload is not None:
                    # Keep the outer command for policies such as privileged
                    # containers and production kubectl exec. Only SSH and su
                    # introduce shell syntax. Other programs pass argv intact.
                    carried_text = payload if isinstance(payload, str) else shlex.join(payload)
                    out.append((tuple(argv), i, carried_text))
                    if not payload or level >= MAX_DEPTH:
                        break
                    if isinstance(payload, str):
                        out += _segments(payload, level + 1)
                        break
                    argv, i, wrapper = payload, 0, None
                    level += 1
                    continue
            if base in SHELLS:
                reads_stdin = argv[i + 1:i + 2] in ([], ["-s"], ["-"])
                if reads_stdin and stdin is not None:
                    out += _segments(stdin, level + 1)
                elif reads_stdin and index and chunks[index - 1][1].strip() == "|":
                    source = chunks[index - 1][0]
                    if source and os.path.basename(source[0]) == "echo":
                        out += _segments(" ".join(source[1:]), level + 1)
                    elif source and source[0] == "printf" and source[1:2] in (["%s"], ["%s\\n"]):
                        out += _segments("\n".join(source[2:]), level + 1)
                for j in range(i + 1, len(argv) - 1):
                    if re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", argv[j]):
                        out += _segments(argv[j + 1], level + 1)
                        break
                break
            if base == "eval":
                out += _segments(" ".join(argv[i + 1:]), level + 1)
                break
            if base == "find":
                j = i + 1
                while j < len(argv):
                    if argv[j] in ("-exec", "-execdir"):
                        end = next((k for k in range(j + 1, len(argv)) if argv[k] in ("+", ";")), len(argv))
                        out += _segments(shlex.join(argv[j + 1:end]), level + 1)
                        j = end
                    j += 1
            if base == "node" or PYTHON.fullmatch(base):
                for payload in inline_commands(base, argv[i + 1:]):
                    out += _segments(payload, level + 1)
            out.append((tuple(argv), i, None))
            break
    return tuple(out)


def inline_commands(program, args):
    """Extract literal API arguments only. Never import or run the supplied code."""
    if program == "node":
        if len(args) >= 2 and args[0] in ("-e", "--eval") and "child_process" in args[1]:
            for m in re.finditer(r"""\b(?:exec|execSync)\s*\(\s*(['"])(.*?)\1""", args[1]):
                yield m.group(2)
        return
    if "-c" not in args or args.index("-c") + 1 >= len(args):
        return
    import ast
    try:
        tree = ast.parse(args[args.index("-c") + 1])
    except (SyntaxError, ValueError, RecursionError, OverflowError):
        return
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call) or not call.args:
            continue
        func, arg = call.func, call.args[0]
        if isinstance(func, ast.Name) and func.id == "open" and isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            mode = next((kw.value for kw in call.keywords if kw.arg == "mode"),
                        call.args[1] if len(call.args) > 1 else None)
            if not (isinstance(mode, ast.Constant) and isinstance(mode.value, str)
                    and mode.value.startswith(("w", "a", "x")) and "+" not in mode.value):
                yield shlex.join(["cat", arg.value])
        if not isinstance(func, ast.Attribute) or not isinstance(func.value, ast.Name):
            continue
        if func.value.id == "os" and func.attr in ("system", "popen"):
            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                yield arg.value
        if func.value.id == "subprocess" and func.attr in ("run", "call", "check_call", "check_output", "Popen"):
            if isinstance(arg, (ast.List, ast.Tuple)) and all(isinstance(a, ast.Constant) and isinstance(a.value, str) for a in arg.elts):
                yield shlex.join(a.value for a in arg.elts)
            elif isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                yield arg.value


def simple_commands(command):
    """Yield the argv of every simple command in *command*.

    Command lists (newline, ;, &&, ||, |, &, subshells) are split, wrappers such
    as env, sudo, time and timeout and shell keywords are skipped, and the
    payload of sh/bash -c (including -lc) and eval is parsed the same way.
    """
    for words, start, carried_text in _segments(command):
        # Check the actual reader, not a wrapper containing e.g. a grep pattern.
        if carried_text is None:
            yield list(words[start:])


def git_actions(command):
    """Yield git subcommands from shell syntax, including common wrappers."""
    for argv in simple_commands(command):
        if os.path.basename(argv[0]) != "git":
            continue
        i = 1
        while i < len(argv):
            opt = argv[i]
            if opt in GIT_GLOBAL_FLAGS:
                i += 1
            elif opt in GIT_GLOBAL_VALUE_OPTIONS:
                i += 2
            elif opt.startswith("-") and opt != "-":
                i += 1
            else:
                break
        if i < len(argv):
            yield argv[i], argv[i + 1:]


def rm_broad(command):
    """True for rm with recursive and force flags (any spelling) on /, a top-level
    directory, /*, ~, $HOME or anything under /home/<user>."""
    for argv in simple_commands(command):
        if os.path.basename(argv[0]) != "rm":
            continue
        args = argv[1:]
        end = args.index("--") if "--" in args else len(args)
        opts = [a for a in args[:end] if a.startswith("-")]
        short = "".join(a[1:] for a in opts if not a.startswith("--"))
        recursive = "r" in short or "R" in short or "--recursive" in opts
        force = "f" in short or "--force" in opts
        targets = [a for k, a in enumerate(args) if k > end or (k < end and not a.startswith("-"))]
        if recursive and force and any(
                re.fullmatch(r"/[^/]*/?\*?|(~|\$HOME|\$\{HOME\}|/home/[^/]+)(/.*)?", t) for t in targets):
            return True
    return False


def tar_inputs(args):
    """In create mode, the archive is an output and the members are inputs."""
    create = False
    files = []
    options = True
    words = iter(args)
    for i, word in enumerate(words):
        if options and word == "--":
            options = False
        elif options and word.startswith("--"):
            create |= word == "--create"
            if word in ("--file", "--directory", "--exclude"):
                next(words, None)
        elif options and (word.startswith("-") or i == 0):
            flags = word.lstrip("-")
            create |= "c" in (flags.partition("f")[0] if word.startswith("-") else flags)
            if flags.endswith(("f", "C")) or (i == 0 and "f" in flags and not word.startswith("-")):
                next(words, None)
        else:
            files.append(word)
    return files if create else []


def secret_read(command):
    """True when a credential path appears next to a reader such as cat or grep.

    .env.example-style names and the search pattern of grep/rg do not count.
    """
    for argv in simple_commands(command):
        base = os.path.basename(argv[0])
        args = argv[1:]
        if base in GREP_TOOLS:
            # -e supplies a pattern, -f supplies a file. Otherwise the first
            # positional argument is the pattern and all following ones are files.
            explicit = False
            for k, a in enumerate(args):
                if a == "--":
                    break
                if a in ("-e", "--regexp") or re.fullmatch(r"-[a-zA-Z]+e", a):
                    if k + 1 < len(args):
                        args[k + 1] = ""
                    explicit = True
                elif a.startswith(("--regexp=", "-e")):
                    args[k] = ""
                    explicit = True
                elif a.startswith(("-f", "--file=")) or a == "--file" or re.fullmatch(r"-[a-zA-Z]+f", a):
                    explicit = True
            if not explicit:
                for k, a in enumerate(args):
                    if (k and args[k - 1] == "--") or not a.startswith("-"):
                        args[k] = ""
                        break
        elif base in ("source", "."):
            args = args[1:2] if args[:1] == ["--"] else args[:1]
        elif base == "tar":
            args = tar_inputs(args)
        elif base == "dd":
            args = [a[3:] for a in args if a.startswith("if=")]
        elif base == "zip":
            # The first positional argument is the destination archive.
            args = [a for a in args if a == "-" or not a.startswith("-")][1:]
        elif base not in ("<", "gzip", "bzip2", "xz", "zcat", "wc") and not SECRET_READERS.fullmatch(base):
            if not HEREDOC_CODE.match(base) or not SECRET_READERS.search(" ".join(args)):
                continue
        if any(SECRET_PATH.search(" " + ENV_EXAMPLE.sub(" ", a)) for a in args):
            return True
    # Other interpreters still use the reader/path heuristic for code bodies.
    if "<<" in command:
        for m in HEREDOC.finditer(command):
            head = command[command.rfind("\n", 0, m.start()) + 1:m.start()] + " " + m.group(3)
            if (HEREDOC_CODE.search(head) and not HEREDOC_SHELL.search(head)
                    and not re.search(r"\bpython[\d.]*\b", head)
                    and SECRET_READERS.search(m.group(4))
                    and SECRET_PATH.search(ENV_EXAMPLE.sub(" ", m.group(4)))):
                return True
    return False


def git_rule(command):
    for action, args in git_actions(command):
        if args and args[0] in ("-h", "--help"):
            continue
        if action == "push":
            force = any(a in ("--force", "--force-with-lease") or a.startswith(("--force-with-lease=", "+"))
                        or re.fullmatch(r"-[a-zA-Z]*f[a-zA-Z]*", a) for a in args)
            return "force-push" if force else "push"
        if action == "reset" and "--hard" in args:
            return "reset-hard"
        if action == "clean":
            force = preview = False
            opts = iter(args)
            for opt in opts:
                if opt == "--":
                    break
                short = opt[1:].partition("e")[0] if opt.startswith("-") and not opt.startswith("--") else ""
                force |= opt == "--force" or "f" in short
                preview |= opt == "--dry-run" or "n" in short
                if opt in ("--exclude", "-" + short + "e"):
                    next(opts, None)
            if force and not preview:
                return "reset-hard"
        if action == "checkout" and "--" in args and any(a in (".", ".\\") for a in args[args.index("--") + 1:]):
            return "reset-hard"
    return None

MCP_ASK = re.compile(
    r"^mcp__.*(Gmail__(send_message|reply|forward)|Calendar__(create_event|delete_event|respond_to_event)|"
    r"Drive__share_file|Notion__notion-(create-comment|send-message))",
)


def shell_command(tool, inp):
    """Return the command string for Claude Bash or Codex shell events, else None."""
    if tool not in SHELL_TOOLS:
        return None
    cmd = inp.get("command", inp.get("cmd", ""))
    if isinstance(cmd, list):
        cmd = shlex.join(str(c) for c in cmd)
    return str(cmd)


def decide_builtin(event):
    tool = event.get("tool_name", "")
    inp = event.get("tool_input") or {}

    cmd = shell_command(tool, inp)
    if cmd is not None:
        wrapped_commit = any(action == "commit" for action, _ in git_actions(cmd))
        if (wrapped_commit or re.search(r"\bgh\s+(pr|issue|release)\b", cmd)) and AI_TRAILER.search(cmd):
            return "deny", "ai-izi", "AI attribution trailer detected. Remove it before committing."
        if secret_read(cmd):
            return "deny", "sir", "A credential file cannot be read by the hook caller."
        git_rule_id = git_rule(cmd)
        if git_rule_id == "force-push":
            return "ask", "force-push", "Force push requires explicit approval."
        if git_rule_id:
            return "ask", git_rule_id, f"External or irreversible action ({git_rule_id}) requires explicit approval."
        if rm_broad(cmd):
            return "ask", "rm-broad", "External or irreversible action (rm-broad) requires explicit approval."
        for argv in simple_commands(cmd):
            text = " ".join([os.path.basename(argv[0]), *argv[1:]])
            for rid, rx in BASH_ASK:
                if rx.match(text):
                    return "ask", rid, f"External or irreversible action ({rid}) requires explicit approval."
        return None

    if tool in ("Read", "Edit", "Write", "NotebookEdit"):
        path = inp.get("file_path", "") or inp.get("notebook_path", "")
        if SECRET_PATH.search(" " + ENV_EXAMPLE.sub(" ", path)):
            return "deny", "sir", "A credential file cannot be accessed by the hook caller."
        if tool in ("Write", "Edit"):
            text = inp.get("content", "") + inp.get("new_string", "")
            if os.path.basename(path).upper() == "COMMIT_EDITMSG" and AI_TRAILER.search(text):
                return "deny", "ai-izi", "AI attribution trailer detected."
        return None

    if MCP_ASK.search(tool):
        return "ask", "dis-is", "This external action requires explicit approval."
    return None


def load_rules(path=None, broken=None):
    """Parse rules; append malformed active rules to *broken* with reasons.

    *path* may list several files separated by os.pathsep (':' on Linux), e.g.
    BEKCI_KURALLAR=bekci-kurallar.md:bekci-devops.md. Each must be readable.
    """
    broken = broken if broken is not None else []
    paths = [os.path.expanduser(p) for p in (path or RULES_MD).split(os.pathsep) if p]
    if len(paths) > 1:
        rules = []
        for one in paths:
            rules += load_rules(one, broken)
        return rules
    path = paths[0] if paths else (path or RULES_MD)
    rules, cur = [], None
    try:
        with open(path or RULES_MD, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except (OSError, UnicodeError) as exc:
        broken.append({"id": "?", "olay": "all", "reason": f"cannot read rules file: {exc}"})
        return rules

    def close(r):
        if not r or r.get("kapali"):
            return
        reason = None
        if r.get("olay") not in ("bash", "file", "yaz", "mcp", "all"):
            reason = f"invalid or missing olay: {r.get('olay', '<missing>')}"
        elif r.get("karar") not in RANK:
            reason = f"invalid or missing karar: {r.get('karar', '<missing>')}"
        elif not r.get("desen"):
            reason = "missing desen"
        else:
            try:
                r["rx"] = re.compile(r["desen"], re.I)
            except (re.error, OverflowError, RecursionError) as exc:
                reason = f"invalid regex: {exc}"
        if reason:
            broken.append({"id": r.get("id", "?"), "olay": r.get("olay"), "reason": reason})
        else:
            rules.append(r)

    for line in lines:
        m = re.match(r"^###\s+(\S+)", line)
        if m:
            close(cur)
            cur = {"id": m.group(1)}
            continue
        if cur is None:
            continue
        m = re.match(r"^-\s*(olay|karar|desen|mesaj)\s*:\s*(.*)$", line.strip())
        if m:
            key, val = m.group(1), m.group(2).strip()
            if key == "desen" and len(val) >= 2 and val[0] == val[-1] == "`":
                val = val[1:-1]
            cur[key] = val.lower() if key in ("olay", "karar") else val
        elif re.match(r"^-\s*kapal[ıi]\b", line.strip()):
            cur["kapali"] = True
    close(cur)
    return rules


def decide_rules(event, rules):
    tool = event.get("tool_name", "")
    inp = event.get("tool_input") or {}
    cmd = shell_command(tool, inp)
    if cmd is not None:
        # Match the raw text and each simple command on its own, so options,
        # wrappers, new lines and sh -c payloads cannot hide a command.
        kind, texts = "bash", [cmd]
        for words, start, carried_text in _segments(cmd):
            texts.append(shlex.join(words))
            if carried_text:
                texts.append(carried_text)
            if start:
                texts.append(shlex.join(words[start:]))
            name = os.path.basename(words[start])
            if name and name != words[start]:
                texts.append(shlex.join([name, *words[start + 1:]]))
        texts = list(dict.fromkeys(texts))
    elif tool in ("Read", "Edit", "Write", "NotebookEdit", "MultiEdit"):
        kind = "file"
        texts = [" ".join(str(inp.get(k, "")) for k in ("file_path", "notebook_path", "content", "new_string"))]
    elif tool.startswith("mcp__"):
        kind, texts = "mcp", [tool]
    else:
        return None
    best = None
    for r in rules:
        kinds = (kind, "all", "yaz") if kind == "file" and tool != "Read" else (kind, "all")
        if r["olay"] not in kinds:
            continue
        if any(r["rx"].search(t) for t in texts) and (best is None or RANK[r["karar"]] > RANK[best["karar"]]):
            best = r
    if best:
        return best["karar"], best["id"], best.get("mesaj") or "bekçi kuralı"
    return None


def decide(event, rules=None, broken=None):
    """Built-in floor first; md rules can only add stricter outcomes."""
    if not isinstance(event, dict) or not isinstance(event.get("tool_name", ""), str):
        return None
    inp = event.get("tool_input") or {}
    if not isinstance(inp, dict):
        return None
    if event.get("tool_name") in ("Read", "Edit", "Write", "NotebookEdit", "MultiEdit"):
        # Ignore malformed fields individually so a valid protected path still counts.
        fields = ("file_path", "notebook_path", "content", "new_string")
        if any(not isinstance(inp.get(k, ""), str) for k in fields):
            event = dict(event, tool_input={k: v for k, v in inp.items() if isinstance(v, str)})
    base = decide_builtin(event)
    if rules is None:
        if broken is None:
            broken = []
        rules = load_rules(broken=broken)
    if broken is None:
        broken = []
    extra = decide_rules(event, rules)
    tool = event.get("tool_name", "")
    cmd = shell_command(tool, event.get("tool_input") or {})
    if cmd is not None:
        kind = "bash"
    elif tool in ("Read", "Edit", "Write", "NotebookEdit", "MultiEdit"):
        kind = "file"
    elif tool.startswith("mcp__"):
        kind = "mcp"
    else:
        kind = "other"
    broken_result = None
    if kind:
        for item in broken:
            bad_kind = item.get("olay")
            if bad_kind not in ("bash", "file", "yaz", "mcp", "all") or bad_kind == "all" or bad_kind == kind or (bad_kind == "yaz" and kind == "file" and tool != "Read"):
                broken_result = ("ask", "kural-hata:" + item["id"], f"Bekci: broken rule {item['id']}: {item['reason']}; fix bekci-kurallar.md")
                break
    strict_extra = extra
    if broken_result and (not strict_extra or RANK["ask"] > RANK[strict_extra[0]]):
        strict_extra = broken_result
    if base and (not strict_extra or RANK[base[0]] > RANK[strict_extra[0]]):
        return base
    return strict_extra or base


def is_codex(event):
    return "turn_id" in event


def log(tool, rule, decision):
    try:
        with open(LOG, "a") as f:
            f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')}\t{decision}\t{rule}\t{tool}\n")
    except OSError:
        pass


def load_audit():
    """Load bekci_audit.py by path (python3 -I drops the script dir from sys.path)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("bekci_audit", os.path.join(BASE_DIR, "bekci_audit.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    if sys.argv[1:] in (["-h"], ["--help"]):
        print("usage: bekci [--check [PATH] | audit [--days N] [--card PATH.svg] [--home DIR]]\n"
              "With no arguments, read a PreToolUse JSON event from stdin.\n"
              "--check validates Markdown rules. audit replays local history (default 7 days).")
        return 0
    if len(sys.argv) >= 2 and sys.argv[1] == "audit":
        return load_audit().main(sys.modules[__name__], sys.argv[2:])
    if len(sys.argv) >= 2 and sys.argv[1] == "--check":
        path = sys.argv[2] if len(sys.argv) > 2 else RULES_MD
        broken = []
        load_rules(path, broken)
        for item in broken:
            print(f"{item['id']}: {item['reason']}")
        return 1 if broken else 0
    try:
        event = json.load(sys.stdin)
    except (ValueError, OSError, RecursionError):
        return 0
    result = decide(event)
    if not result:
        return 0
    decision, rule, reason = result
    if decision == "ask" and is_codex(event):
        # Codex hooks have no "ask"; convert it to deny so the command cannot
        # run without an approval mechanism.
        decision = "deny"
        reason += " (Codex has no approval prompt: blocked.)"
    logged_decision = "ask" if rule.startswith("kural-hata:") else decision
    log(("codex:" if is_codex(event) else "") + event.get("tool_name", ""), rule, logged_decision)
    if decision == "warn":
        print(json.dumps({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "additionalContext": f"[bekçi:{rule}] {reason}",
            }
        }, ensure_ascii=False))
        return 0
    print(json.dumps({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": f"[bekçi:{rule}] {reason}",
        }
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
