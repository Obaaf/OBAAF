"""What the checker reads about an egress control for an agent job (flagship slice 2c.3).

Four kinds of control are recognised, each from the workflow and, for GitHub's native firewall, from
the policy file in the repository:

- GitHub's native egress firewall: the job runs on `ubuntu-24.04-firewall` and
  `.github/egress-firewall.yaml` sets `mode: enforce`. It sits outside the runner's virtual machine and
  covers the whole job.
- OBAAF's egress action, `Obaaf/OBAAF/actions/egress`: it confines one command, so it holds only when
  the agent is that command and nothing later in the job runs what the command wrote.
- Harden-Runner, which runs beside the job and covers it only when its version, the removal of `sudo`
  and containers, its place in the job and the repository's tier can all be established.
- The Agent Workflow Firewall used directly, from a `run:` script.

Nothing here decides that a control holds from a declaration or a comment. What cannot be read is
"cannot tell".
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources

from obaaf import yamlutil

# The host names OBAAF's action accepts, as its own parser does (actions/egress/egress.py): two labels
# or more, the last starting with a letter, no wildcard, port, scheme, path or trailing dot.
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
HOST_RE = re.compile(rf"^(?:{_LABEL}\.)+[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])?$")

FIREWALL_LABEL = "ubuntu-24.04-firewall"
FIREWALL_POLICY = ".github/egress-firewall.yaml"
LIMIT = 1_000_000       # bytes of the policy file the checker reads; a larger file is "cannot tell"

# How OBAAF's egress action reads its `env` and `model-keys` inputs (actions/egress/egress.py, from the
# merge of slice 2c.4 on; a test keeps these the same as the action's). The checker reads a step that
# uses the action as the action would, which holds only for the commits OBAAF lists as released, and
# those may only be commits at or after `egress_action_floor` in detection.yaml (slice 2c.12b's last
# change to the action since that slice), which reads them the same way.
#
# MODEL_KEYS: the names `model-keys` accepts, each with the API host AWF's API proxy sends that key to
# whatever `allow` says. WITHHELD_BY_AWF: names the action refuses under `env`, because AWF withholds
# them from the command. NAME_RE: what the action takes for a variable name.
MODEL_KEYS = {
    "ANTHROPIC_API_KEY": "api.anthropic.com",
    "OPENAI_API_KEY": "api.openai.com",
}
WITHHELD_BY_AWF = frozenset({
    "AGENT_API_KEY", "OPENAI_API_KEY", "OPENAI_KEY", "CODEX_API_KEY",
    "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_API_KEY",
    "COPILOT_GITHUB_TOKEN", "COPILOT_PROVIDER_API_KEY", "GEMINI_API_KEY",
    "GOOGLE_API_KEY", "GITHUB_TOKEN", "GH_TOKEN", "GITHUB_PERSONAL_ACCESS_TOKEN",
    "GITHUB_API_TOKEN", "GITHUB_PAT", "GH_ACCESS_TOKEN",
})
NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# RESERVED_NAMES, RESERVED_PREFIXES and RESERVED_SUFFIXES: names the action refuses under `env` because
# it sets or withholds them on purpose, or because AWF reads them as its own configuration (egress.py's
# `parse_env_names`, at the floor). Matched exactly, as the action matches them. Added by the review of
# A3a (review-gpt #283): before it, the checker verified a step that the action refuses to run.
RESERVED_NAMES = frozenset({
    "PATH", "HOME", "TMPDIR", "SHELL", "BASH_ENV", "ENV", "IFS", "CDPATH",
    "LC_ALL", "TZ",
    "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT", "PYTHONPATH", "PYTHONSTARTUP",
    "PYTHONHOME", "NODE_OPTIONS", "PERL5LIB", "PERL5OPT", "RUBYOPT",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "FTP_PROXY",
    "http_proxy", "https_proxy", "all_proxy", "no_proxy", "ftp_proxy",
    "GIT_SSH", "GIT_SSH_COMMAND", "GIT_PROXY_COMMAND", "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM", "GIT_EXEC_PATH",
    "DOCKER_HOST", "DOCKER_CONFIG", "DOCKER_CONTEXT",
    "GITHUB_ENV", "GITHUB_PATH", "GITHUB_OUTPUT", "GITHUB_STATE",
    "GITHUB_STEP_SUMMARY", "GITHUB_WORKSPACE", "RUNNER_TEMP",
})
RESERVED_PREFIXES = ("AWF_", "OBAAF_EGRESS_", "ACTIONS_", "SQUID_", "OTEL_", "FOUNDRY_")
RESERVED_SUFFIXES = ("_API_TARGET", "_API_BASE_PATH", "_BASE_URL", "_ENDPOINT_OVERRIDE")


def reserved_under_env(name: str) -> bool:
    """Whether the action refuses `name` under its `env` input as a name it sets, withholds or reads as
    AWF's configuration (`PATH`, `NODE_OPTIONS`, `ACTIONS_*`, `*_BASE_URL` and the rest above)."""
    name = str(name)
    return name in RESERVED_NAMES or name.startswith(RESERVED_PREFIXES) or name.endswith(RESERVED_SUFFIXES)


def removed_before_inputs(name: str) -> bool:
    """Whether the action removes the variable `name` from its own steps before it reads its `env`
    input, so a name under `env` that is one of these is refused as unset: every name that, trimmed
    and upper-cased, begins `OPENSSL_` (egress.py from slice 2c.11a's change, which every commit at or
    after the floor has; issue #197 is about the message)."""
    return str(name).strip().upper().startswith("OPENSSL_")


def split_list(text: str) -> list[str]:
    """Entries separated by commas, spaces or new lines, as OBAAF's action splits `allow`."""
    return [item for item in re.split(r"[\s,]+", text or "") if item]


# ------------------------------------------------------------------ the public suffix list
@lru_cache(maxsize=1)
def _suffix_rules() -> tuple[frozenset, frozenset, frozenset, frozenset]:
    """(rules, wildcard parents, exceptions, ancestors) from the public suffix list OBAAF ships, ICANN
    and private sections both, with every name in its ASCII (punycode) form as well as as written.
    `ancestors` holds every name that has a public suffix under it (`amazonaws.com`, for
    `s3.amazonaws.com`)."""
    text = resources.files("obaaf.data").joinpath("public_suffix_list.dat").read_text(encoding="utf-8")
    rules: set = set()
    wild: set = set()
    exceptions: set = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        rule = line.split()[0].lower()
        target = rules
        if rule.startswith("!"):
            target, rule = exceptions, rule[1:]
        elif rule.startswith("*."):
            target, rule = wild, rule[2:]
        try:
            ascii_rule = ".".join(label.encode("idna").decode("ascii") if label else label
                                  for label in rule.split("."))
        except UnicodeError:
            ascii_rule = rule
        target.add(ascii_rule)
        target.add(rule)
    ancestors: set = set()
    for name in (*rules, *wild):
        labels = name.split(".")
        start = 1 if name in rules and name not in wild else 0
        for n in range(start, len(labels)):
            ancestors.add(".".join(labels[n:]))
    ancestors -= {""}
    return frozenset(rules), frozenset(wild), frozenset(exceptions), frozenset(ancestors)


def is_public_suffix(name: str) -> bool:
    """Whether `name` is itself a public suffix: a name under which anyone may register a host (`com`,
    `github.io`, `workers.dev`). A single label is one, by the list's default rule."""
    name = name.lower().rstrip(".")
    if "." not in name:
        return True
    rules, wild, exceptions, _ = _suffix_rules()
    if name in exceptions:
        return False
    if name in rules:
        return True
    parent = name.split(".", 1)[1]
    return parent in wild


def public_suffix_at_or_under(name: str) -> str | None:
    """A public suffix that a listed name covers, or None. A listed name covers itself and every name
    under it, so `github.io` and `amazonaws.com` (which has `s3.amazonaws.com` under it) both let in
    hosts anyone can register; `example.github.io` does not."""
    name = name.lower().rstrip(".")
    if is_public_suffix(name):
        return name
    rules, wild, _, ancestors = _suffix_rules()
    if name in ancestors:
        under = sorted((r for r in (*rules, *(f"*.{w}" for w in wild)) if r.endswith("." + name)),
                       key=lambda r: (r.startswith("*"), len(r), r))
        return under[0] if under else name
    return None


# ------------------------------------------------------------------ the native firewall's policy
@dataclass
class FirewallPolicy:
    """What the checker read of `.github/egress-firewall.yaml`. `state` is `read`, `missing`,
    `misnamed` (a file of another spelling, which the firewall does not discover) or `unreadable`."""
    state: str
    mode: str | None = None
    allow: list = field(default_factory=list)
    no_defaults: bool = False       # `no-default-urls: true`: GitHub's default endpoints are not allowed
    digest: str = ""
    detail: str = ""


def read_firewall_policy(root) -> FirewallPolicy:
    """Read the policy file GitHub's native egress firewall uses, from a repository root. The name is
    case sensitive and must be exactly `.github/egress-firewall.yaml` (the firewall's README), so the
    directory is listed rather than the path opened, which a case-insensitive file system would match
    with any spelling."""
    github = os.path.join(str(root), ".github")
    try:
        names = os.listdir(github)
    except OSError:
        return FirewallPolicy("missing")
    if "egress-firewall.yaml" not in names:
        others = sorted(n for n in names if n.lower() in ("egress-firewall.yaml", "egress-firewall.yml"))
        if others:
            return FirewallPolicy("misnamed", detail=f".github/{others[0]}")
        return FirewallPolicy("missing")
    path = os.path.join(github, "egress-firewall.yaml")
    if os.path.islink(path) or not os.path.isfile(path):
        return FirewallPolicy("unreadable", detail="it is not a plain file (a link or a directory), and what the "
                                                   "firewall reads from such an entry has not been established")
    try:
        with open(path, "rb") as handle:
            data = handle.read(LIMIT + 1)
    except OSError as exc:
        return FirewallPolicy("unreadable", detail=f"it cannot be read ({exc.strerror or exc})")
    if len(data) > LIMIT:
        return FirewallPolicy("unreadable", detail=f"it is larger than {LIMIT} bytes, more than the checker reads")
    digest = hashlib.sha256(data).hexdigest()[:32]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return FirewallPolicy("unreadable", digest=digest, detail="it is not UTF-8")
    for char, shown in (("\u0085", "U+0085"), ("\u2028", "U+2028"), ("\u2029", "U+2029")):
        if char in text:
            return FirewallPolicy("unreadable", digest=digest,
                                  detail=f"it contains {shown}, which YAML readers do not agree is a line break")
    try:
        merged = _has_merge_key(text)
        raw = yamlutil.load(text)
    except Exception as exc:     # YAML errors, duplicate keys, bytes that are not UTF-8
        return FirewallPolicy("unreadable", digest=digest, detail=f"it is not YAML the checker can read ({_short(exc)})")
    if merged:
        return FirewallPolicy("unreadable", digest=digest,
                              detail="it uses a merge key (<<), which YAML 1.1 readers merge and YAML 1.2 readers "
                                     "take for a key of that name")
    if not isinstance(raw, dict):
        return FirewallPolicy("unreadable", digest=digest, detail="its top level is not a mapping")
    from obaaf.checker.workflow import unreadable_text     # here: workflow imports this module
    odd = unreadable_text(raw)      # flagship slice 2d.30 (#429): a NUL or a lone surrogate, as in a workflow
    if odd:
        return FirewallPolicy("unreadable", digest=digest, detail=f"it {odd}")
    # The README describes three keys, and says the format may change. Another key, or one of the three in
    # another letter case beside it (`MODE: log`), may widen what the firewall allows or change its mode,
    # so the file is not read one way (flagship slice 2d.2f; before, other keys were left out unread).
    unknown = [key for key in raw if key not in POLICY_KEYS]
    if unknown:
        return FirewallPolicy("unreadable", mode=raw.get("mode") if isinstance(raw.get("mode"), str) else None,
                              digest=digest,
                              detail=f"it has {shown_keys(unknown)}, which the firewall's README does not describe "
                                     f"(it names {', '.join(POLICY_KEYS)}), so the checker cannot tell what the "
                                     "firewall makes of it")
    mode = raw.get("mode")
    allow = raw.get("allow")
    entries: list = []
    if isinstance(allow, list) and all(isinstance(entry, str) for entry in allow):
        entries = [entry for entry in allow]
    elif allow is not None:
        return FirewallPolicy("unreadable", mode=str(mode) if isinstance(mode, str) else None, digest=digest,
                              detail="its allow is not a list of host names")
    return FirewallPolicy("read", mode=mode if isinstance(mode, str) else None, allow=entries,
                          no_defaults=raw.get("no-default-urls") is True, digest=digest,
                          detail="" if isinstance(mode, str) else "its mode is not written as text")


# The keys of the firewall's policy file its README describes (read on 2026-11-15).
POLICY_KEYS = ("mode", "allow", "no-default-urls")
# The endpoints the firewall allows unless `no-default-urls: true`, as its README lists them on 2026-11-15:
# the two wildcard ones are GitHub-managed and expand to URLs from GitHub's /meta endpoint.
DEFAULT_ENDPOINTS = "github.com, codeload.github.com, and GitHub's own blob storage and Actions endpoints"


def shown_keys(keys: list) -> str:
    shown = ", ".join(f"'{str(key)[:40]}'" for key in keys[:3])
    return ("the key " if len(keys) == 1 else "the keys ") + shown + (" and more" if len(keys) > 3 else "")


def _has_merge_key(text: str) -> bool:
    """Whether any mapping in the document has a merge key: a key node the YAML reader tags as a merge
    (`<<`, `? <<`, `!!merge ...`), however it is spelt. Read from the composed nodes, before the
    reader merges them away."""
    import yaml
    seen: set = set()
    stack = [yaml.compose(text, Loader=yamlutil._Loader)]
    while stack:
        node = stack.pop()
        if node is None or id(node) in seen:
            continue
        seen.add(id(node))
        if isinstance(node, yaml.MappingNode):
            for key, value in node.value:
                if key.tag == "tag:yaml.org,2002:merge":
                    return True
                stack.extend((key, value))
        elif isinstance(node, yaml.SequenceNode):
            stack.extend(node.value)
    return False


def _short(exc: Exception) -> str:
    text = " ".join(str(exc).split())
    return text[:120] + ("..." if len(text) > 120 else "")


# ------------------------------------------------------------------ verdicts
@dataclass
class Reading:
    """What one control was found to be: its verdict, why, which case of OBAAF-GHA-020 it is and the
    values that case's message shows."""
    verdict: str
    detail: str
    kind: str
    values: dict
    conditions: tuple[str, ...] = ()  # full action diagnostics for a confinement draft


@dataclass
class Placement:
    """Where the credentials given to one step that uses OBAAF's egress action go, read as the action
    reads its inputs (flagship slice 2c.5). Each credential is in one of three places, or the step
    has a reason in `unsure` or `problems`:

    - `proxy`: (variable, credentials) set in the step's `env` under a name its `model-keys` input
      names, and not written into `run`; the action gives it to AWF's API proxy, which the command
      can use and cannot read;
    - `command`: (how, credentials) the command can read: set in the step's `env` under a name its
      `env` input names, or written in its `run` input, directly or through the `env` context
      (`${{ env.KEY }}`, which holds the step's own env);
    - `neither`: (variable, credentials) set in the step's `env` under a name neither input names,
      and not written into any input; the action passes it to neither.

    `hosts` are the API hosts AWF's API proxy reaches for the model keys the step names, whatever
    `allow` says. `unsure` holds what the checker cannot place ("cannot tell"); `problems` what makes
    the action refuse to run ("not met")."""
    step: str
    proxy: list = field(default_factory=list)
    command: list = field(default_factory=list)
    neither: list = field(default_factory=list)
    hosts: list = field(default_factory=list)
    unsure: list = field(default_factory=list)
    problems: list = field(default_factory=list)

    @property
    def reaches(self) -> bool:
        """Whether a credential reaches the confined command or AWF's API proxy: the evidence that the
        agent is the confined command (decision D-050)."""
        return bool(self.proxy or self.command)


def worst(problems: list, unsure: list) -> str:
    """The verdict from the conditions read: any that does not hold makes it "not met", any that cannot
    be read makes it "cannot tell"."""
    from obaaf.checker.rules import CANNOT_TELL, NOT_MET, VERIFIED
    return NOT_MET if problems else CANNOT_TELL if unsure else VERIFIED


def joined(items: list, limit: int = 5) -> str:
    more = f"; and {len(items) - limit} more" if len(items) > limit else ""
    return "; ".join(items[:limit]) + more


# An AWF command line in a script: `awf`, `sudo awf`, `sudo -E awf` or a path ending in `/awf`, where a
# command starts (the start of a line, or after `;`, `&`, `|`, `(` or a backtick), followed by an
# argument. Comments are taken out first (`uncommented`), so a note that mentions awf is not one.
AWF_RE = re.compile(r"(?:^|[;&|(`])[ \t]*(?:sudo[ \t]+(?:-\S+[ \t]+)*)?(?:[^\s;&|()`]*/)?awf[ \t]+\S", re.M)


def uncommented(script: str) -> str:
    """A shell script without its comments: from a `#` at the start of a word, outside quotes, to the
    end of the line, following `'`, `"` and backslashes. Approximate: shell has more quoting than
    this (`$'...'`, here-documents), so it can take text for a comment that is not one, or the other
    way round. It is used only to find an AWF command line, which is never better than "cannot tell";
    `--enable-dind` is searched in the whole script."""
    out: list[str] = []
    quote = ""
    i, text = 0, script or ""
    while i < len(text):
        ch = text[i]
        if quote == "'":
            out.append(ch)
            quote = "" if ch == "'" else quote
        elif ch == "\\" and i + 1 < len(text):
            out.append(text[i:i + 2])
            i += 1
        elif quote == '"':
            out.append(ch)
            quote = "" if ch == '"' else quote
        elif ch in "'\"":
            out.append(ch)
            quote = ch
        elif ch == "#" and (i == 0 or text[i - 1].isspace()):
            end = text.find("\n", i)
            i = len(text) if end < 0 else end
            continue
        else:
            out.append(ch)
        i += 1
    return "".join(out)


# How a step can name the scratch directory (/tmp/obaaf-egress.<random>) or /tmp, read the widest way
# (flagship slice 2d.2f): `/tmp` or `obaaf-egress` once quotes and backslashes are taken out and slashes
# and `.` parts collapsed; a top-level path whose first part is a pattern or built from an expansion
# (`/t[m]p`, `/t?p`, `/*/obaaf*`, `/{tmp,x}`, `/$D`, `/t$(echo m)p`); and a temporary directory asked
# for by name. Still a pattern search: a path assembled in a way none of these sees is not found.
_TOP_PATTERN_RE = re.compile(r"(?:^|[^\w.~$}-])/[^\s/'\"]*[*?\[{$`]")
_TEMP_NAME_RE = re.compile(r"mktemp|tmpdir|gettempdir|tempfile|mkdtemp|tmp_dir|os\.tmpdir|temp_dir",
                           re.I)


def names_temporary(text: str) -> bool:
    """Whether a value may name /tmp or the scratch directory under it (see `_TOP_PATTERN_RE`)."""
    raw = text or ""
    plain = re.sub(r"[\"'\\]", "", raw)
    plain = re.sub(r"/(?:\.?/)+", "/", plain)
    lowered = plain.lower()
    if "/tmp" in lowered or "obaaf-egress" in lowered or "obaaf-egress" in raw.lower():
        return True
    return bool(_TOP_PATTERN_RE.search(raw) or _TOP_PATTERN_RE.search(plain) or _TEMP_NAME_RE.search(raw))


# A process a step may leave running after it ends. Shell can start one in endless spellings (line
# continuations, full paths, `--detach=true`, backticks, `sudo at`), so the checker does not try to
# tell a detached container from one that ends with its step: any mention of a container engine, a
# terminal multiplexer or a detaching command counts, and so does `&` as an operator. The whole
# script is searched, comments and quoted text included, so a word in a comment or a string adds a
# "cannot tell" and never hides one. Both patterns are linear in the length of the script.
_AMPERSAND_RE = re.compile(r"(?<![&|>])&(?![&>])")
_DETACHING_RE = re.compile(
    r"\b(?:nohup|setsid|disown|daemonize|start-stop-daemon|systemd-run|systemctl|initctl|coproc"
    r"|docker|dockerd|docker-compose|containerd|podman|podman-compose|nerdctl|screen|tmux|batch|pm2|forever"
    r"|supervisord|supervisorctl|ssh-agent|autossh|sshd|socat|fork|spawn|popen|Popen|subprocess|child_process"
    r"|detached|crontab|atd)\b"
    r"|(?<![.\w-])daemon\b(?![ \t]*=)|\bservice[ \t]+\S+[ \t]+(?:start|restart)\b"
    r"|\bat[ \t]+(?:now|noon|midnight|teatime|today|tomorrow|[0-9]|-[A-Za-z])")
# `ssh -f` or `-N`, and `sudo -b` or `--background`, read word by word on each line (a pattern with
# `[^\n]*` between two words is quadratic on a line that repeats the first: found by the review of 2d.2f).
_SSH_DETACH = re.compile(r"-[A-Za-z]*[fN][A-Za-z]*")
_SUDO_DETACH = re.compile(r"-[A-Za-z]*b[A-Za-z]*|--background")


def leaves_process(script: str) -> str | None:
    """What in a script may leave a process running after its step ends, or None: `&` as an operator
    (not `&&`, `2>&1`, `&>` or `|&`), or a mention anywhere of `nohup`, `setsid`, `disown`,
    `daemonize`, `start-stop-daemon`, `systemd-run`, `coproc`, `batch`, `at` followed by a time word,
    a digit or an option, a container engine (`docker`, `docker-compose`, `podman`, `podman-compose`, `nerdctl`)
    or a terminal multiplexer (`screen`, `tmux`). From flagship slice 2d.2f, in any letter case, also a
    service manager or process manager (`systemctl`, `service ... start`, `pm2`, `forever`, `supervisord`),
    `ssh -f`, `ssh -N`, `ssh-agent` and `socat`, `sudo -b`, the container daemons, `crontab`, and the words a script language forks or spawns
    with (`fork`, `spawn`, `popen`, `subprocess`, `child_process`, `detached`). Still a list: a process
    started in a way it does not name is not found."""
    text = script or ""
    if _AMPERSAND_RE.search(text):
        return "&"
    found = _DETACHING_RE.search(text)
    if found:
        return found.group(0).split()[0]
    for line in text.splitlines():
        if "ssh" not in line and "sudo" not in line:
            continue
        words = re.split(r"[\s;&|()`]+", line)
        command = ""
        for word in words:
            if word in ("ssh", "sudo") or word.endswith(("/ssh", "/sudo")):
                command = word.rsplit("/", 1)[-1]
            elif command == "ssh" and _SSH_DETACH.fullmatch(word):
                return "ssh"
            elif command == "sudo" and _SUDO_DETACH.fullmatch(word):
                return "sudo"
    return None


# The AWF option its own documentation says "allows firewall bypass" (landscape.md, part 2).
AWF_UNSAFE_RE = re.compile(r"--enable-dind\b")
