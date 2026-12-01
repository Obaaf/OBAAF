"""The names bash makes of a script's command words, for the lanes (flagship slice 2d.31, #434 part 1).

The lanes find an agent by its command line (`Step.agent_text`, matched against the catalogue's `agent_commands`).
They read a script as written, with lines continued by a backslash joined by a space and with quotes and backslashes
taken out. Bash makes more of a word than that, so before this slice each of these ran `claude` and put its job in no
agent lane (`trusted (default)`, no agent rule): `cla\\<newline>ude -p x`, `cla$''ude -p x`, `cla$""ude -p x`,
`$'\\x63laude' -p x`, `cla${NOPE}ude -p x`, `cla$(:)ude -p x`, `{claude,-p,x}`, `x=claude; $x -p x` and
`"$(echo claude)" -p x`.

This reading is narrow on purpose (decision F-509, after the first design of the slice made every word's values and
read every nested text, so that its cost and bounds fired on ordinary scripts). It works out one thing: the name of a
command, where the name is a word bash makes (`made`), and the words after it as written. `made_lines` gives, for
such a command, a line `<program> <the other words>` for each agent program (`programs`, the catalogue's) the name
may be, and a line for each of the first few texts the name may be (for a repository's own `agents.commands` and an
agent's package name after `npx`). The lanes match the agent patterns at the start of these lines.

- **Words** are read by the bash lexer OBAAF-GHA-026 uses (`agent_flags._Lexer`): quotes, `$'...'`, `$"..."` and a
  line continued inside a word are read there. A brace word in a command's place is expanded as bash expands it
  (its first `_BRACE_WORDS` words; the first is the name). A glob in a command's place names each agent program its
  last part matches, when that part has two characters of its own (`d/cla?de`, not `./*`).
- **Where a name is.** After the reserved words and assignments before it (`then`, `!`, `time -p`, `function f {`,
  `coproc NAME {`); in the word after one that may make no word at all (`may_vanish`: an unquoted expansion of a name
  that is never given a value or is given an empty one, `$DRY $AG` with `DRY=""`; `"${RUN[@]}"`; not a quoted word,
  which is one word even when empty); and in the command a wrapper or a package runner runs, after its own options,
  their values (`_VALUE_OPTIONS`, `_RUNNER_VALUE_OPTIONS`) and the words it takes first (`sudo -u u $AG`, `timeout 60
  $AG`, `conda run -n base $AG`, `pnpm --filter web exec $AG`, `find -exec $AG`; `_operand`), the wrapper written or
  a value (`$SUDO $AG`, `"${SUDO[@]}" $AG`), its options written or in a value (`sudo $SUDO_FLAGS $AG`,
  `timeout $TO_ARGS 60 $AG`). The wrapped program's own arguments are not names (`node eval.js --provider "$p"`).
  `script -c`, `su -c` and `npx -c` run their string as a shell's `-c` does. `unset NAME` makes it nothing.
- **Values.** An expansion in the name is each value it may have: nothing; each value the step's `env` gives the name;
  each value the script gives it (`NAME=value` and `+=` anywhere, `export`, `local`, `readonly` and `declare`
  included, with `-l` and `-u`, and `-n` references; an array's words and keys, `a+=(...)`; `for NAME in ...`;
  `read`, `mapfile` and `readarray` from their own heredoc, here-string or process substitution, from a pipe, or
  from what the loop or group they are in is given (`done <<EOF`), a here-string's and an unquoted heredoc's
  expansions worked out (`given_values`); `printf -v NAME`; `${NAME:=...}`; `BASH_REMATCH` from `[[ ... =~ ... ]]`; `$_` from a command's last
  word); positional parameters from `bash -c '...' arg0 arg1`, `set --`, a call of a function the script defines and,
  where it defines `command_not_found_handle`, every command (each word as written); and what `echo`, `printf` or
  `cat` of a heredoc print in a command substitution. `${N:-w}`, `${N:+w}`, `${N#p}`, `${N%p}`, `${N/p/r}`,
  `${N:o:l}` with numbers, `${N,,}`, `${N^^}`, `${N~}`, `${N@L}`, `${N@P}`, `${!N}`, `${!prefix*}` and `${!m[@]}` are
  worked out. Values are not multiplied across the words of a command: the name is matched against each program by a
  walk over its parts' values (`_names`), which never lists their products.
- **Aliases.** `alias c=claude` and `hash -p path c` make `c` each of those values, whether or not the script turns
  `expand_aliases` on.
- **Nested scripts** are read again only where bash reads a text as a script: a command substitution or a process
  substitution; `eval`'s words and `trap`'s; a shell's `-c` string (after its options, `--` and a wrapper); a heredoc
  or here-string given to a shell or to `source /dev/stdin`; what a process substitution gives a shell (`bash <(...)`,
  `bash < <(...)`, `source <(...)`); and what `echo`, `printf` or `cat` print into a shell through a pipe, from a
  group or a subshell too. Where those words hold expansions, each text their values make is read as well, as a
  script whose every command counts (`eval "$CMD"`, `bash -c "$CMD"`, `bash <<< "$CMD"`); such a script is read for
  its commands only, not for values it gives names, and its own values are not read again.

Bounds: the reading counts its work (characters lexed, values made, steps of the walk) and stops past `_WORK` and
`_WORK_TIMES` for each character of the script and of the `env` values it is given, or past scripts nested `MAX_DEPTH` deep; `made_lines` then gives
`UNREAD`, and the step is an error of its file (`Step.env_put_in_why`). A reading this module did not foresee (an
exception) gives `UNREAD` too. A corpus of real shell scripts reaches neither (`tests/test_bash_made_names.py`,
`RealScriptsTest`). Past `_VALUES` texts of one computed value, each part of it is given each of its values with the
others at their first.

Stated limits (D-157): a name a program makes of data (`rev`, `base64 -d`, `sed`); the output of any command but
`echo`, `printf` and `cat` of a heredoc; a script written to a file and then run (`cat > s.sh <<EOF ... bash s.sh`),
and a `read` from a file; a function piped into a shell (`gen | bash`) or given a pipe (`echo claude | f`), a
`read` that is not the first command of the group a pipe feeds, and a group piped into a shell whose `echo` is more
than 64 commands before the pipe; what a program does with its own arguments (`env -S 'cla${X}ude'`);
a name whose own name is made (`declare "$n=claude"`, `eval "$n=claude"`) and the values a script made of values
gives; `export -f` into another shell; a repository script's own arguments (`bash ./run.sh claude`); an option bash
makes of a word after the name (`claude -$'p'`): the words after the name are read as written, with nothing put in
for an expansion, except `"$@"` and `$N` where a function's or `bash -c`'s words are known.
"""

from __future__ import annotations

import fnmatch
import itertools
import re

from obaaf.checker import agent_flags as af
from obaaf.checker import workflow as wf_mod

# How deep scripts inside scripts are read (a command substitution, `eval`, a shell's `-c` string, a heredoc).
MAX_DEPTH = 16
# How much work one reading may do: `_WORK`, and `_WORK_TIMES` for each character of the script.
_WORK = 2_000_000
_WORK_TIMES = 64
# The most texts a computed value keeps before it narrows (each part given each of its values, the others at
# their first); the most texts of a name put in a line for a repository's own patterns; the most words of a brace.
_VALUES = 64
_LINE_VALUES = 8
_BRACE_WORDS = 64
# The longest value a glob of `${N#p}` or `${N/p/r}` is matched against at every place.
_PATTERN_VALUE = 1024

UNREAD = (f"the names bash makes of its commands took more work than the checker does ({_WORK_TIMES} steps for "
          f"each character of the script and of its env values, and {_WORK:,} more) or scripts nested more than "
          f"{MAX_DEPTH} deep")

_HOLE = af._HOLE
_HOLE_RE = af._HOLE_RE
_MAY_MAKE_RE = re.compile(r"[$`{*?\[]|\\\r?\n|<\(|\b(?:alias|hash|eval)\b|\|\s*(?:ba|da|z|k|a|mk)?sh\b")
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_ASSIGN_SHOWN_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(\[[^\]]*\])?(\+?)=")
_ARRAY_RE = re.compile(r"(?:^|[\s;&|(){}])([A-Za-z_][A-Za-z0-9_]*)(\+?)=\(([^()]*)\)")
_DEFAULT_ASSIGN_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*):?=([^}]*)\}")
_FUNCTION_RE = re.compile(r"(?:^|[;&|(){}\s])(?:function\s+([^\s();&|<>]+)|([A-Za-z_][\w.:-]*)\s*\(\s*\))")
_PARAM_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*])(\[[^\]]*\])?(.*)\Z", re.S)
_INT_RE = re.compile(r"\s*\(?\s*(-?\s*[0-9]+)\s*\)?\s*\Z")
_PRINTF_RE = re.compile(r"%([-+ #0]*)(\*|[0-9]*)(?:\.(\*|[0-9]*))?([a-zA-Z%])")
_RESERVED = frozenset({"then", "else", "elif", "do", "if", "while", "until", "{", "}", "!", "time", "coproc", "(",
                       "function"})
# Commands that run a command given after their own options (`sudo -u u cmd`, `timeout 60 cmd`, `env X=1 cmd`): the
# word after those options is read as a command's name (`_operand`), and nothing else after one is.
_WRAPPERS = frozenset({
    "sudo", "doas", "env", "exec", "nohup", "time", "xargs", "npx", "bunx", "pnpx", "uvx", "command", "builtin", "nice",
    "stdbuf", "setsid", "ionice", "chrt", "taskset", "unbuffer", "timeout", "flock", "watch", "strace", "ltrace",
    "chroot", "runuser", "parallel", "caffeinate", "systemd-run", "xvfb-run", "unshare", "firejail", "bwrap", "proot",
    "catchsegv", "faketime", "tini", "dumb-init", "chronic", "retry", "nsenter", "with-contenv", "find"})
# Options of a wrapper that take the next word as their value.
_VALUE_OPTIONS = {
    **{k: set(v) for k, v in wf_mod._WRAPPER_VALUE_OPTIONS.items()},
    "exec": {"-a"}, "flock": {"-w", "-E", "--timeout", "--conflict-exit-code"}, "unshare": {"-S", "-G", "--setuid",
    "--setgid", "-R", "-w", "--root", "--wd"}, "xvfb-run": {"-n", "-s", "-f", "-e", "-p", "--server-num",
    "--server-args", "--auth-file", "--error-file", "--xauth-protocol"}, "systemd-run": {"-u", "-p", "--unit",
    "--property", "-E", "--setenv", "--uid", "--gid", "--slice"}, "runuser": {"-u", "-g", "-G", "--user", "--group"},
    "watch": {"-n", "--interval", "-d"}, "strace": {"-o", "-e", "-p", "-s", "-u"}, "ltrace": {"-o", "-e", "-p", "-s",
    "-u"}, "firejail": set(), "bwrap": set(), "proot": {"-r", "-b", "-w", "-q"}, "faketime": {"-f"},
    "parallel": {"-j", "--jobs", "-S", "--sshlogin", "--joblog", "-a", "--arg-file"}, "nsenter": {"-t", "--target"},
}
# Wrappers that take one word before the command (`timeout 60 cmd`, `flock /tmp/l cmd`, `chrt 10 cmd`).
_POSITIONALS = {"timeout": 1, "flock": 1, "chrt": 1, "taskset": 1, "faketime": 1}
# Options of a package runner, before or after its subcommand, that take the next word as their value.
_RUNNER_VALUE_OPTIONS = {
    "npm": {"--prefix", "-w", "--workspace", "-p", "--package", "--userconfig", "--cache", "--registry"},
    "pnpm": {"--filter", "-F", "-C", "--dir", "--package", "--reporter"},
    "yarn": {"--cwd", "-p", "--package"},
    "uv": {"--with", "-w", "--python", "-p", "--directory", "--project", "--from", "--with-requirements",
           "--env-file", "--extra", "--group", "--index", "--package", "--with-editable", "--index-url"},
    "uvx": {"--from", "--with", "-w", "--python", "-p", "--index", "--index-url", "--with-requirements"},
    "poetry": {"-C", "--directory", "-P", "--project"}, "hatch": {"-e", "--env"}, "pdm": {"-p", "--project"},
    "pixi": {"-e", "--environment", "--manifest-path"}, "rye": {"--pyproject"},
    "conda": {"-n", "--name", "-p", "--prefix", "--cwd"}, "mamba": {"-n", "--name", "-p", "--prefix", "--cwd"},
    "micromamba": {"-n", "--name", "-p", "--prefix", "--cwd"}, "mise": {"-C", "--cd", "-E", "--env"},
    "pipx": {"--spec", "--python", "--index-url", "--pip-args"}, "op": {"--env-file", "--account"},
    "doppler": {"-p", "--project", "-c", "--config"}, "infisical": {"--env", "--projectId", "--path"},
    "bun": set(), "asdf": set(), "pipenv": set(),
}
# Package runners and their subcommands that run a command (`npm exec claude`, `uv run claude`, `pnpm dlx ...`).
_RUNNERS = {"npm": {"exec", "x"}, "pnpm": {"exec", "dlx"}, "yarn": {"exec", "dlx"}, "uv": {"run", "tool"},
            "poetry": {"run"}, "pipenv": {"run"}, "hatch": {"run"}, "pdm": {"run"}, "rye": {"run"}, "pixi": {"run"},
            "conda": {"run"}, "mamba": {"run"}, "micromamba": {"run"}, "mise": {"exec", "x"}, "asdf": {"exec"},
            "bun": {"x"}, "pipx": {"run"}, "op": {"run"}, "doppler": {"run"}, "infisical": {"run"}}
_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "ash", "mksh"})
_SOURCE = frozenset({"source", "."})
# Commands whose words are data: no line is made for one (`echo "use $T -p"`, `gh issue edit --add-label "$L" -p x`).
_DATA = af._DATA_COMMANDS - {"find", "for", "select", "in", "do", "then", "else", "elif", "while", "until", "if",
                             "function", "{", "}", "!", "npm", "pnpm", "yarn", "uv", "poetry", "go", "cargo", "make",
                             "dotnet", "conda", "mamba", "pipenv", "hatch", "pdm", "corepack", "gem"}
_KEPT = 4096
_MADE: dict = {}
_FED = "\x00fed"            # an assignment that stands for what the script's loops are given (`fed_values`)
_OUTPUT = "\x00output:"     # one that stands for what a process substitution prints
_PIPED = "\x00piped:"       # one that stands for what a pipe gives a `read`
_GIVEN = "\x00given:"       # one that stands for a heredoc or here-string (`given_values`)
_DIGITS_RE = re.compile(r"[0-9]+\Z")


def _body(kind: str, body: str, quoted) -> str:
    """A heredoc's or here-string's text as bash gives it: a heredoc whose delimiter is not quoted takes its
    backslashes before `$`, a backquote, a backslash and a line break out."""
    if kind == "heredoc" and not quoted:
        return re.sub(r"\\([$`\\])", r"\1", body.replace("\\\n", ""))
    return body


def _fields(body: str) -> list:
    """A text a `read` may take, and its fields, split at white space and at what `IFS` is often given."""
    return list(dict.fromkeys([body, *body.splitlines(), *(f for f in re.split(r"[\s,:;|=]+", body) if f)]))


class _Unread(Exception):
    """The reading went past one of its bounds."""


def made_lines(text: str, env: dict | None = None, programs=()) -> tuple:
    """(lines, why): a line for each command of `text` (and of the scripts nested in it) whose name is a word bash
    makes, `<name> <the other words as written>`, for each agent program in `programs` the name may be and for the
    first `_LINE_VALUES` texts it may be (see the module's docstring); `why` is None, or `UNREAD` where the reading
    stopped at a bound (the lines made until then are given). `env`: the step's `env` text values. Nothing where the
    text has none of `$`, a backquote, a brace, a glob's characters, a line continued by a backslash, `alias`,
    `hash` or `eval`. Kept by text, `env` and `programs`."""
    if not text or not _MAY_MAKE_RE.search(text):
        return (), None
    env = {k: v for k, v in (env or {}).items() if isinstance(k, str) and isinstance(v, str)}
    key = (text, tuple(sorted(env.items())), tuple(programs))
    out = _MADE.get(key)
    if out is not None:
        return out
    # The `env` values are read as the script is, so the work they take is in the bound as the script's is.
    reader = _Reader(env, tuple(p for p in programs if isinstance(p, str) and p),
                     len(text) + sum(len(v) for v in env.values()))
    why = None
    try:
        reader.read(_clean(text))
    except (_Unread, RecursionError):
        why = UNREAD
    except (ValueError, OverflowError, MemoryError, LookupError, TypeError, AttributeError, ArithmeticError,
            RuntimeError, re.error):
        # A reading this module did not foresee fails closed, as past its bound, never as a traceback.
        why = UNREAD
    lines = tuple(dict.fromkeys(line for line in reader.lines if line.strip()))
    out = (lines, why)
    if len(_MADE) >= _KEPT:
        _MADE.clear()
    _MADE[key] = out
    return out


def _clean(text: str) -> str:
    # The lexer's own marks, written in a script, are no part of a name bash makes (it reads them as characters). A
    # `${{ }}` expression is text GitHub puts in before bash starts: it stands as text no name holds, so that this
    # reading makes no name of it (`${{ inputs.pre }}claude`); the lanes read the expressions they work out (2d.19)
    # in the text with them worked out, which this reading reads too.
    text = text.replace(af._EXPR, "�").replace(_HOLE, "�")
    if "${{" not in text:
        return text
    out, last = [], 0
    for start, end in af._expression_spans(text):
        out.append(text[last:start])
        last = end
    out.append(text[last:])
    return "".join(out)


def _literal(word) -> str:
    """A word as bash reads it with each expansion it does not know taken out (the words after a command's name)."""
    return _HOLE_RE.sub("", word.text)


def _raw(word) -> str:
    """A word as bash reads it with each expansion it does not know written again, for a text read as a script
    (`eval`'s words, a shell's `-c` string)."""
    return _HOLE_RE.sub(lambda m: m.group(0)[1:-1], word.text)


def _base(text: str) -> str:
    return text.rsplit("/", 1)[-1]


def _made(word) -> bool:
    """Whether bash makes the word otherwise than the lanes' other readings read it: an expansion, a glob, braces,
    `$'...'` or `$"..."`, or a backslash (a line continued inside it)."""
    shown = word.shown
    return word.computed or any(ch in shown for ch in "$`\\") or ("{" in shown and ("," in shown or ".." in shown))


def _pieces(word) -> list:
    """A word's text as (literal, None) and (raw expansion, True) parts."""
    out, last = [], 0
    for m in _HOLE_RE.finditer(word.text):
        if m.start() > last:
            out.append((word.text[last:m.start()], None))
        out.append((m.group(0)[1:-1], True))
        last = m.end()
    if last < len(word.text):
        out.append((word.text[last:], None))
    return out


class _Reader:
    def __init__(self, env: dict, programs: tuple, size: int) -> None:
        self.env = env
        self.programs = programs
        self.room = _WORK + _WORK_TIMES * size
        self.assigned: dict = {}        # name -> [(append, text with holes), ...]
        self.aliases: dict = {}         # name -> [text, ...]
        self.positional: list = []      # [[arg0 or None, arg1, ...], ...]: `bash -c`, `set --`, a function's call
        self.arrays: dict = {}          # name -> [[element text, ...], ...]
        self.fed: list = []             # every heredoc's and here-string's text, for a `read` given none of its own
        self._fed: list | None = None
        self.fed_inners: list = []      # the process substitutions a loop or a group reads (`done < <(...)`)
        self.given: list = []           # (kind, body, quoted) of each heredoc or here-string a `read` or a loop reads
        self.pipes: list = []           # (command, script) of each `read` whose input is a pipe
        self.cased: set = set()          # names given `declare -l` or `-u`: their values in either case
        self.keys: dict = {}             # an associative array's keys, for `${!m[@]}`
        self.split = " \t\n"           # where bash may split an unquoted value: white space and what `IFS` is given
        self.functions: set = set()
        self.memo: dict = {}
        self.busy: set = set()
        self.lexed: dict = {}
        self.lines: list = []

    # ------------------------------------------------------------------------------------------- bookkeeping
    def spend(self, n: int) -> None:
        self.room -= max(n, 1)
        if self.room < 0:
            raise _Unread()

    def commands(self, text: str) -> list:
        out = self.lexed.get(text)
        if out is None:
            self.spend(len(text))
            out = af._Lexer(text, {}).commands()
            self.lexed[text] = out
        return out

    # -------------------------------------------------------------------------------------------- the reading
    def read(self, text: str) -> None:
        texts: dict = {}
        self.gather(text, 0, texts, None)
        for t in texts:
            self.functions.update(a or b for a, b in _FUNCTION_RE.findall(t))
        for t in texts:
            for command in self.commands(t):
                # What a loop or a group is given (`done <<EOF`, `done < <(...)`): what a `read` in it may take.
                if command.words and _literal(command.words[0]) in ("done", "}", ")", "fi", "esac"):
                    self.fed.extend(self.given_marker(kind, body, flag) for kind, body, flag in command.stdin)
                    self.fed_inners.extend(inner for w in command.words if w.redirect for inner in w.inner)
        for t, positional in texts.items():
            self.collect(t, positional)
        self.split = "".join(dict.fromkeys(" \t\n" + "".join(v for v in self.name_values("IFS") if len(v) <= 16)))
        self.memo.clear()
        done: set = set()
        for t in list(texts):
            self.emit(t, False, 0, done)

    def gather(self, text: str, depth: int, texts: dict, positional) -> None:
        """Every text of the script that bash reads as a script and that does not depend on the names' values:
        the script, its command and process substitutions, `eval`'s words and a shell's `-c` string or heredoc
        (after a wrapper too: `sudo bash -c '...'`)."""
        if depth > MAX_DEPTH:
            raise _Unread()
        if text in texts:
            return
        texts[text] = positional
        for command in self.commands(text):
            words = [w for w in command.words if not w.redirect]
            for w in command.words:
                for inner in w.inner:
                    self.gather(inner, depth + 1, texts, None)
            for nested, given, _every in self.nested_scripts(command, words, None):
                if given is not None:
                    self.positional.append(given)
                self.gather(nested, depth + 1, texts, given)

    def places(self, words: list, valued: bool) -> list:
        """(index, names) for each word of a command that may be the program it runs: its name; the command a
        wrapper runs, after the wrapper's own options (`sudo -u u $AG`, `timeout 60 $AG`, `npm exec $AG`); and the
        word after a word that may be nothing or a wrapper (`$SUDO $AG`, `$DRY $AG`, `"${SUDO[@]}" $AG`, `$TO 60
        $AG`). `names` are the last parts of the texts the word may be (with `valued`; a word bash makes has none
        without). The wrapped program's own arguments are not names (`node eval.js --provider "$p"`)."""
        out: list = []
        todo = [_name_at(words)]
        seen: set = set()
        while todo and len(seen) < 16:
            i = todo.pop(0)
            if i >= len(words) or i in seen:
                continue
            seen.add(i)
            w = words[i]
            names = self.word_names(w, valued)
            out.append((i, names))
            # The words after it as `_operand` reads them, each with the index of its word (`at`).
            rest, at = self.operand_words(words[i + 1:], valued)
            if not _made(w):
                k = _operand([_literal(w), *rest])
                if k is not None:
                    todo.append(i + 1 + at[k - 1])
                if _base(_literal(w)) == "find":
                    # `find ... -exec cmd {} ;`: the word after each `-exec`.
                    todo += [i + 2 + n for n, t in enumerate(_literal(x) for x in words[i + 1:-1])
                             if t in ("-exec", "-execdir", "-ok", "-okdir")]
                continue
            if not valued:
                continue
            if self.may_vanish(w):
                todo.append(i + 1)              # the word may make no word at all: the next one is the name
            if not names & (_WRAPPERS | set(_RUNNERS)):
                continue
            for fields in self.prefix_values(w):
                if not fields:
                    continue
                if _base(fields[0]) not in _WRAPPERS and _base(fields[0]) not in _RUNNERS:
                    continue                    # the word is the name itself (`name_lines`)
                k = _operand([*fields, *rest])
                if k is not None and k >= len(fields):
                    todo.append(i + 1 + at[k - len(fields)])
                elif k is not None:
                    self.line(fields[k], " ".join([*fields[k + 1:], *rest]).replace("\x01", ""))
        return out

    def operand_words(self, words: list, valued: bool) -> tuple:
        """(texts, word indexes): the words after a command's name as `_operand` reads them. A word bash makes
        stands as one word (`\x01`); as nothing where it may make none (`may_vanish`); and as its fields where each
        text it may make is options or assignments (`sudo $SUDO_FLAGS $AG`, `timeout $TO_ARGS 60 $AG`, `env $ARGS
        $AG`)."""
        texts: list = []
        at: list = []
        for n, x in enumerate(words):
            if not _made(x):
                texts.append(_literal(x))
                at.append(n)
                continue
            if not valued:
                texts.append(_literal(x) or "\x01")
                at.append(n)
                continue
            if self.may_vanish(x):
                texts.append("")
                at.append(n)
                continue
            made = [v for v in self.values(x)[:16] if v]
            if made and all(v.lstrip().startswith("-") or v.split() and all(
                    re.match(r"[A-Za-z_][A-Za-z0-9_]*=", f) for f in v.split()) for v in made):
                # Options, or `env`'s assignments (`env $ENV_ARGS $AG` with `ENV_ARGS="A=1 B=2"`).
                fields = made[0].split() if not any(ch in x.shown for ch in "'\"") else [made[0]]
                texts.extend(fields or [""])
                at.extend([n] * max(len(fields), 1))
                continue
            texts.append(_literal(x) or "\x01")
            at.append(n)
        return texts, at

    def may_vanish(self, word) -> bool:
        """Whether a word bash makes may make no word at all, so that the next one is the command's name: `"$@"` or
        `"${a[@]}"`; or a word of expansions only, outside quotes, each of which may be empty: a name the script or
        the `env` gives an empty value (`SUDO=""`) or never gives one (`$NOPE`), or another expansion that may give
        nothing (`${T:+timeout 60}`, `$(...)`). A quoted word is one word even when it is empty (`"$R" "$AG"` runs
        `""`, not the agent)."""
        whole = _HOLE_RE.fullmatch(word.text)
        if whole and re.fullmatch(r"\$(?:\{(?:[@*]|[A-Za-z_][A-Za-z0-9_]*\[[@*]\])\}|[@*])", whole.group(0)[1:-1]):
            return True
        if any(ch in word.shown for ch in "'\"") or _literal(word) or not _HOLE in word.text:
            return False
        for raw, hole in _pieces(word):
            if hole is None:
                continue
            m = re.fullmatch(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?", raw)
            if m and (m.group(1) in self.env or m.group(1) in self.assigned):
                if not self.explicitly_empty(m.group(1)):
                    return False
            elif "" not in self.hole_values(raw):
                return False
        return True

    def explicitly_empty(self, name: str) -> bool:
        """Whether the `env` or the script gives `name` an empty value (`X=""`, `X=$(:)`, `X=$UNSET`)."""
        if self.env.get(name) == "":
            return True
        for append, text in self.assigned.get(name, []):
            if not append and not text.startswith("\x00") and "" in self.text_values(text):
                return True
        return False

    def prefix_values(self, word) -> list:
        """The fields each text a word bash makes may be (at most 16): a list's words for `"${A[@]}"` and `"$@"`."""
        whole = _HOLE_RE.fullmatch(word.text)
        listed = re.fullmatch(r"\$(?:\{([@*]|[A-Za-z_][A-Za-z0-9_]*\[[@*]\])\}|([@*]))", whole.group(0)[1:-1]) \
            if whole else None
        if listed:
            which = listed.group(1) or listed.group(2)
            lists = ([given[1:] for given in self.positional] if which in "@*" else
                     self.arrays.get(which.split("[", 1)[0], []))
            out = [[_HOLE_RE.sub("", t) for t in given if t is not None] for given in lists[:15]]
            return [*out, []]
        return [value.split() for value in self.values(word)[:16]]

    def word_names(self, word, valued: bool) -> set:
        if not _made(word):
            return {_base(_literal(word))}
        if not valued:
            return set()
        return self.first_names(word) or set()

    def first_names(self, word) -> set | None:
        """`named` for a word bash makes, kept by its text (a script names `$ECHO` or `$SED` thousands of times)."""
        key = ("\x00names", word.text)
        if key not in self.memo:
            parts = [(text, None) if hole is None else (text, self.hole_values(text)) for text, hole in _pieces(word)]
            self.memo[key] = (parts, self.named(parts))
        return self.memo[key][1]

    def nested_scripts(self, command, words: list, text: str | None, places: list | None = None) -> list:
        """(script, positional, every) for each script a command gives bash to read: `eval`'s words, `trap`'s, a
        shell's `-c` string, a heredoc or here-string given to a shell or to `source`, a process substitution it
        reads (`source <(...)`, `bash < <(...)`) and what is printed into it (`printf ... | bash`). With `text` (the
        script the command is in) the values of those words are read too, as scripts whose every command counts
        (`eval "$CMD"`); without, only what is written (for `gather`)."""
        valued = text is not None
        out: list = []
        for place, names in places if places is not None else self.places(words, valued):
            rest = words[place + 1:]
            if names & {"eval", "trap"} and rest:
                args = rest if "eval" in names else rest[:1]
                out.append((" ".join(_raw(w) for w in args), None, False))
                if valued:
                    out += [(v, None, True) for v in self.joined_values(args)]
            if names & {"script", "su", "runuser", "npx", "npm"}:
                # `script -qec 'cmd' /dev/null`, `su -c 'cmd'`: a command line their shell runs.
                for n, w in enumerate(rest[:-1]):
                    if w.text in ("-c", "--command", "--call") or (re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", w.text)
                                                                   and "script" in names):
                        out.append((_raw(rest[n + 1]), None, False))
                        if valued:
                            out += [(v, None, True) for v in self.joined_values(rest[n + 1:n + 2])]
                        break
            if not names & (_SHELLS | _SOURCE):
                continue
            i, flag = 0, False
            while i < len(rest):
                t = rest[i].text
                if t == "--":
                    i += 1
                    break
                if t in af._SHELL_VALUE_OPTIONS:
                    i += 2
                elif re.fullmatch(r"[-+][A-Za-z]+|--[A-Za-z-]+", t):
                    flag = flag or (t.startswith("-") and not t.startswith("--") and "c" in t)
                    i += 1
                else:
                    break
            if flag and names & _SHELLS:
                if i < len(rest):
                    given = [w.text for w in rest[i + 1:]]
                    out.append((_raw(rest[i]), [given[0] if given else None, *given[1:]], False))
                    if valued:
                        out += [(v, None, True) for v in self.joined_values(rest[i:i + 1])]
                continue
            operand = rest[i] if i < len(rest) else None
            if operand is None or operand.text in ("/dev/stdin", "-", "/dev/fd/0", "/proc/self/fd/0"):
                for kind, body, quoted in command.stdin:
                    out.append((_body(kind, body, quoted), None, False))
                    if valued and kind == "herestring":
                        out += [(v, None, True) for v in self.text_values(body)[:8] if v != body]
                if valued:
                    for w in command.words:
                        if w.redirect:
                            for inner in w.inner:
                                out += [(v, None, True) for v in self.inner_output(inner) if v]
                    if command.piped:
                        out += [(v, None, True) for v in self.piped_into(command, text)]
            elif valued:
                for inner in operand.inner:
                    out += [(v, None, True) for v in self.inner_output(inner) if v]
        return out

    def joined_values(self, words: list) -> list:
        """The texts the words may make together, joined by a space (what `eval` reads), where they differ from
        the words as written; at most `_LINE_VALUES`."""
        parts: list = []
        for n, w in enumerate(words[:16]):
            if n:
                parts.append([" "])
            parts.append(self.values(w))
        written = " ".join(_literal(w) for w in words[:16])
        return [v for v in self.combine(parts, _VALUES // 2) if v and v != written]

    def piped_into(self, command, text: str) -> list:
        """What a shell reading its input from a pipe may read: what the command before it prints, or, where that
        is a group or a subshell (`{ echo ...; } | bash`), what each `echo`, `printf` or `cat` of the script
        prints."""
        before = command.before
        while before is not None and before.words and _literal(before.words[0]) in ("cat", "tee") and \
                before.piped and before.before is not None:
            before = before.before              # `echo ... | tee log | bash`: what reaches the shell
        if before is not None and before.words:
            printed = [v for v in self.output(before) if v]
            if printed or _literal(before.words[0]) not in ("}", ")", "done", "fi", "esac"):
                return printed
        out: list = []
        commands = self.commands(text)
        at = next((n for n, other in enumerate(commands) if other is command), len(commands))
        for other in reversed(commands[max(0, at - 64):at]):     # the nearest first
            out += [v for v in self.output(other) if v]
        return out[:64]

    def collect(self, text: str, positional) -> None:
        """The values the script gives its names, its aliases and its positional parameters."""
        for m in _ARRAY_RE.finditer(text):
            self.spend(len(m.group(0)))
            elements: list = []
            for element in m.group(3).split():
                value = element.split("]=", 1)[1] if element.startswith("[") and "]=" in element else element
                if element.startswith("[") and "]=" in element:
                    for w in self.word_of(element[1:element.index("]=")]):
                        self.keys.setdefault(m.group(1), []).append(w.text)
                for w in self.word_of(value):
                    self.assigned.setdefault(m.group(1), []).append((False, w.text))
                    elements.append(w.text)
            lists = self.arrays.setdefault(m.group(1), [])
            if m.group(2):
                # `a+=(...)`: each list given before, with these words after it.
                lists.extend([[*given, *elements] for given in lists[-16:]])
            lists.append(elements)
            if len(lists) > 64:
                del lists[:len(lists) - 64]
        for m in _DEFAULT_ASSIGN_RE.finditer(text):
            for w in self.word_of(m.group(2)):
                self.assigned.setdefault(m.group(1), []).append((False, w.text))
        for command in self.commands(text):
            words = [w for w in command.words if not w.redirect]
            self.spend(len(words))
            for w in words:
                m = _ASSIGN_SHOWN_RE.match(w.shown)
                if m:
                    value = w.text[w.text.index("=") + 1:] if "=" in w.text else ""
                    self.assigned.setdefault(m.group(1), []).append((m.group(3) == "+", value))
            if words:
                self.assigned.setdefault("_", []).append((False, words[-1].text))
            if words and "command_not_found_handle" in self.functions:
                self.positional.append([w.text for w in words])
            for n, w in enumerate(words):
                if w.text == "=~" and n:
                    self.assigned.setdefault("BASH_REMATCH", []).append((False, words[n - 1].text))
            at = _name_at(words)
            if at >= len(words):
                continue
            name = _literal(words[at])
            rest = words[at + 1:]
            if name in ("for", "select") and len(rest) >= 2 and rest[1].text == "in":
                for w in rest[2:]:
                    for made in self.brace_words(w):
                        self.assigned.setdefault(rest[0].text, []).append((False, made.text))
            elif name in ("read", "mapfile", "readarray"):
                names = [w.text for w in rest if _NAME_RE.match(w.text)]
                own = [self.given_marker(kind, b, flag) for kind, b, flag in command.stdin]
                inners = [inner for w in command.words if w.redirect for inner in w.inner]
                if command.piped:
                    self.pipes.append((command, text))
                for target in names:
                    entries = self.assigned.setdefault(target, [])
                    entries.extend((False, marker) for marker in own)
                    # What a process substitution (`read t < <(echo claude)`) or a pipe (`echo claude | while read t`)
                    # gives it, worked out with the names' values; and, with no input of its own, what a loop or a
                    # group it is in is given (`done <<EOF`), once for the name however many `read`s there are.
                    entries.extend((False, _OUTPUT + inner) for inner in inners)
                    if command.piped:
                        entries.append((False, _PIPED + str(len(self.pipes) - 1)))
                    if not own and not inners and not command.piped and (False, _FED) not in entries:
                        entries.append((False, _FED))
            elif name == "printf" and len(rest) >= 3 and rest[0].text == "-v":
                for value in self.printf([self.values(w) for w in rest[2:]]):
                    self.assigned.setdefault(rest[1].text, []).append((False, value))
            elif name in ("declare", "local", "typeset", "readonly", "export") and any(
                    w.text.startswith("-") and "n" in w.text for w in rest):
                for w in rest:
                    m = _ASSIGN_SHOWN_RE.match(w.shown)
                    if m and _NAME_RE.match(w.text[w.text.index("=") + 1:]):
                        self.assigned.setdefault(m.group(1), []).append((False, "\x03$" + w.text[w.text.index("=") + 1:] + "\x03"))
            if name in ("declare", "local", "typeset", "readonly", "export"):
                options = "".join(w.text[1:] for w in rest if w.text.startswith("-"))
                for w in rest:
                    target = _ASSIGN_SHOWN_RE.match(w.shown)
                    target = target.group(1) if target else (w.text if _NAME_RE.match(w.text) else None)
                    if target and ("l" in options or "u" in options):
                        self.cased.add(target)
            if name == "unset":
                for w in rest:
                    if _NAME_RE.match(w.text):
                        self.assigned.setdefault(w.text, []).append((False, ""))
            if name == "set" and rest and rest[0].text == "--":
                self.positional.append([None, *(w.text for w in rest[1:])])
            elif name in ("alias",):
                for w in rest:
                    if "=" in w.text:
                        alias, value = w.text.split("=", 1)
                        self.aliases.setdefault(alias, []).append(value)
            elif name == "hash" and len(rest) >= 3 and rest[0].text == "-p":
                self.aliases.setdefault(rest[2].text, []).append(rest[1].text)
            elif name in self.functions:
                self.positional.append([name, *(w.text for w in rest)])

    def word_of(self, text: str) -> list:
        """The words of a text written in a script (an array's element, a default), read as bash reads them."""
        commands = self.commands(text)
        return [w for c in commands for w in c.words if not w.redirect]

    def emit(self, text: str, every: bool, depth: int, done: set) -> None:
        """The lines of each command of `text` whose name bash makes (with `every`, of each command), and of the
        scripts nested in it (`nested_scripts`), those made of values with `every`."""
        if depth > MAX_DEPTH:
            raise _Unread()
        if (text, every) in done:
            return
        done.add((text, every))
        for command in self.commands(text):
            words = [w for w in command.words if not w.redirect]
            places = self.places(words, True)
            for script in self.command_lines(words, every, places):
                self.read_again(script, depth, done)
            for script, given, made in self.nested_scripts(command, words, text, places):
                if made and every:
                    continue        # a value of a script made of values is not read again (one level of `eval "$x"`)
                if given is not None and given not in self.positional:
                    self.positional.append(given)
                    self.memo.clear()
                self.read_again(script, depth, done, made)

    def known(self) -> tuple:
        """How much the reading knows of the names' values, to tell whether a script read again added to it."""
        return (sum(len(v) for k, v in self.assigned.items() if k not in ("_", "BASH_REMATCH")), len(self.positional),
                len(self.functions),
                sum(len(v) for v in self.aliases.values()), sum(len(v) for v in self.arrays.values()))

    def read_again(self, script: str, depth: int, done: set, every: bool = True) -> None:
        """Read a script nested in another. One written in the script (after a wrapper bash makes: `$SUDO bash -c
        '...'`) first gives its names their values; one made of values (`eval "$CMD"`) is read for its commands
        only, so that a script that runs many such texts (libtool's `eval "$var=\\$value"`) is not worked out
        again for each."""
        if not script:
            return
        if not every and script not in self.lexed:
            before = self.known()
            self.collect(script, None)
            self.functions.update(a or b for a, b in _FUNCTION_RE.findall(script))
            if self.known() != before:
                self.memo.clear()       # the script gave a name a value: what was worked out may change
        # A script made of values: its commands' names are read whether or not bash makes them, as no other
        # reading of the lanes reads this text.
        self.emit(script, every, depth + 1, done)

    def command_lines(self, words: list, every: bool = False, places: list | None = None) -> list:
        """The lines of one command (see `made_lines`); the scripts its aliases make of it, to be read again. With
        `every`, a line for its name too where bash does not make it (a script made of values)."""
        at = _name_at(words)
        if at >= len(words):
            return []
        name = _literal(words[at])
        if not _made(words[at]) and _base(name) in _DATA:
            if every:
                self.line(_literal(words[at]), " ".join(_literal(w) for w in words[at + 1:]))
            return []
        again: list = []
        for place, _names_ in places if places is not None else self.places(words, True):
            word = words[place]
            if not _made(word) and _base(_literal(word)) in self.programs:
                self.given_lines(_base(_literal(word)), words[place + 1:])
            if _made(word):
                self.name_lines(word, words[place + 1:])
            elif every and place == at:
                self.line(_literal(words[at]), " ".join(_literal(w) for w in words[at + 1:]))
            for value in self.aliases.get(_literal(word), []) if not _made(word) else []:
                script = value + " " + " ".join(_raw(w) for w in words[place + 1:])
                self.spend(len(script))
                again.append(script)
        return again

    def line(self, first: str, rest: str) -> None:
        """A line for a command named `first`, with `rest` the words after it; and with the name's directories taken
        off, unless it is a package's name (`@scope/name`), as the lanes read a command's first word."""
        rest = rest.replace("\n", " ").strip()
        self.spend(len(first) + len(rest))
        self.lines.append(f"{first} {rest}".strip())
        if "/" in first and not first.startswith("@"):
            self.lines.append(f"{_base(first)} {rest}".strip())

    def named(self, parts: list) -> set | None:
        """The last parts of the first fields of every text the word made of `parts` may be, where there are at most
        `_VALUES` such texts, or where one part only has values (most words: `$x`, `"$dir/bin"`); None past that,
        where `_names` walks the parts for each program."""
        total = 1
        for _t, v in parts:
            total *= len(v) if v is not None else 1
        if total > _VALUES and sum(1 for _t, v in parts if v is not None) > 1:
            return None
        out: set = set()
        cut = re.compile("[" + re.escape(self.split) + "]+")
        for texts in itertools.product(*[[t] if v is None else [(x, True) for x in v] for t, v in parts]):
            made, split_at = [], None
            for piece in texts:
                if isinstance(piece, tuple):
                    value = piece[0]
                    if split_at is None:
                        m = cut.search(value.lstrip(self.split) if not made else value)
                        if m:
                            value = (value.lstrip(self.split) if not made else value)[:m.start()]
                            split_at = True
                        elif not made:
                            value = value.lstrip(self.split)
                    else:
                        value = ""
                    made.append(value)
                else:
                    made.append(piece if split_at is None else "")
            text = "".join(made)
            self.spend(len(text) + 1)
            out.add(_base(text))
        return out

    def given_lines(self, program: str, after: list) -> None:
        """`claude "$@"` in a function: a line for each list of words the function is given (`f -p x`), put in for
        `$@`, `$*` and `$N` in the words after the program."""
        if not any(re.search(r"\x03\$\{?[@*0-9]", w.text) for w in after):
            return
        for given in self.positional[:8]:
            def put(m, given=given):
                body = m.group(0)[2:-1].strip("{}")
                if body in "@*":
                    return " ".join(t for t in given[1:] if t is not None)
                if _DIGITS_RE.match(body) and int(body) < len(given) and given[int(body)] is not None:
                    return given[int(body)]
                return ""
            rest = " ".join(_HOLE_RE.sub(put, w.text) for w in after).replace("\n", " ")
            self.spend(len(rest))
            self.lines.append(f"{program} {rest}".rstrip())

    def name_lines(self, word, after: list) -> None:
        """The lines for a command whose name is `word`, a word bash makes, with `after` the words after it."""
        if "{" in word.shown:
            made = [w for shown in itertools.islice(_braces(word.shown), _BRACE_WORDS) for w in self.word_of(shown)]
            if not made:
                return
            word, after = made[0], [*made[1:], *after]
        rest = " ".join(_literal(w) for w in after).replace("\n", " ")
        self.spend(len(rest))
        # `"$@"`, `"${a[@]}"`: the command is the list's words, its first the name.
        whole = _HOLE_RE.fullmatch(word.text)
        listed = re.fullmatch(r"\$(?:\{([@*]|[A-Za-z_][A-Za-z0-9_]*\[[@*]\])\}|([@*]))", whole.group(0)[1:-1]) \
            if whole else None
        if listed:
            which = listed.group(1) or listed.group(2)
            # Each list from its first word, and from each later one (a `shift` drops the first ones).
            lists = ([given[k:] for given in self.positional for k in range(1, min(len(given), 9))]
                     if which in "@*" else self.arrays.get(which.split("[", 1)[0], []))
            for given in lists:
                value = " ".join(_HOLE_RE.sub("", t) for t in given[:64] if t is not None)
                self.spend(len(value))
                first = value.split(None, 1)
                if first:
                    self.line(first[0], f"{' '.join(first[1:])} {rest}")
        self.first_names(word)
        parts, named = self.memo[("\x00names", word.text)]
        if word.glob and all(hole is None for _t, hole in parts):
            glob = _base(word.text)
            if len(re.sub(r"\[[^\]]*\]|[*?]", "", glob)) >= 2:
                for program in self.programs:
                    self.spend(len(program))
                    if fnmatch.fnmatchcase(program, _bash_glob(glob)):
                        self.lines.append(f"{program} {rest}".rstrip())
        if named is None:
            letters = set("".join(t for t, v in parts if v is None))
            for _t, v in parts:
                if v is not None:
                    for value in v:
                        letters.update(value)
        for program in self.programs:
            if named is not None and program in named or named is None and set(program) <= letters and \
                    _names(parts, program, self):
                self.lines.append(f"{program} {rest}".rstrip())
                self.given_lines(program, after)
        cut = re.compile("[" + re.escape(self.split) + "]+")
        for value in self.combine([[t] if v is None else v for t, v in parts], _LINE_VALUES):
            fields = [f for f in cut.split(value) if f] if any(v is not None for _t, v in parts) else [value]
            if fields:
                self.line(fields[0], f"{' '.join(fields[1:])} {rest}")

    # --------------------------------------------------------------------------------------------- the values
    def values(self, word) -> list:
        """Each text a word bash makes may be (at most `_VALUES`). Kept by its text."""
        key = ("\x00word", word.text)
        out = self.memo.get(key)
        if out is None:
            out = self.memo[key] = self.combine(
                [[t] if hole is None else self.hole_values(t) for t, hole in _pieces(word)], _VALUES)
        return out

    def text_values(self, text: str) -> list:
        """Each text a word read by the lexer (its text, with holes) may be."""
        parts, last = [], 0
        for m in _HOLE_RE.finditer(text):
            if m.start() > last:
                parts.append([text[last:m.start()]])
            parts.append(self.hole_values(m.group(0)[1:-1]))
            last = m.end()
        if last < len(text):
            parts.append([text[last:]])
        return self.combine(parts, _VALUES)

    def combine(self, parts: list, most: int) -> list:
        """The texts made of one value of each part, in order: every way while there are at most `most`, and past
        that each part given each of its values with the others at their first."""
        total = 1
        for p in parts:
            total *= max(len(p), 1)
            if total > most:
                break
        if total <= most:
            out = [""]
            for p in parts:
                out = [o + v for o in out for v in (p or [""])]
                self.spend(sum(len(o) for o in out))
            return list(dict.fromkeys(out))
        firsts = [p[0] if p else "" for p in parts]
        before = list(itertools.accumulate(firsts, initial=""))
        after = list(itertools.accumulate(reversed(firsts), lambda a, b: b + a, initial=""))[::-1]
        made: dict = {before[-1]: None}
        for at, p in enumerate(parts):
            for v in p[1:]:
                if len(made) >= most * 4:
                    return list(made)
                text = before[at] + v + after[at + 1]
                self.spend(len(text))
                made[text] = None
        return list(made)

    def name_values(self, name: str) -> list:
        """Each value the script or the `env` may give `name`, and nothing (an unset name) last."""
        if name in self.memo:
            return self.memo[name]
        if name in self.busy:
            return [v for v in [self.env.get(name), ""] if v is not None]
        self.busy.add(name)
        try:
            made: dict = {}

            def add(value: str) -> None:
                if value not in made:
                    made[value] = None
                    self.spend(len(value) + 1)
            if name in self.env:
                add(self.env[name])
            if name == "BASH_ALIASES":
                for values in self.aliases.values():
                    for v in values:
                        add(v)
            elif name == "FUNCNAME":
                for f in sorted(self.functions):
                    add(f)
            elif name in ("BASH", "SHELL"):
                add("/bin/bash")
            elif name in ("USER", "LOGNAME") and name not in self.assigned:
                add("runner")                   # GitHub's hosted runners' user
            entries = self.assigned.get(name, [])
            for append, text in entries:
                if append:
                    continue
                if text == _FED:
                    for value in self.fed_values():
                        add(value)
                elif text.startswith(_GIVEN):
                    for given in self.given_values(int(text[len(_GIVEN):])):
                        for value in _fields(given):
                            add(value)
                elif text.startswith(_OUTPUT):
                    for printed in self.inner_output(text[len(_OUTPUT):]):
                        for value in _fields(printed):
                            add(value)
                elif text.startswith(_PIPED):
                    piped, script = self.pipes[int(text[len(_PIPED):])]
                    for printed in self.piped_into(piped, script):
                        for value in _fields(printed):
                            add(value)
                else:
                    for value in self.text_values(text):
                        add(value)
            # `+=`: each value given before, and nothing, with each value appended; and with every append in turn
            # (`x=cla; x+=u; x+=de`), so that the count grows with the appends, not with their products.
            bases = [*list(made)[:_VALUES], ""]
            joined = list(bases)
            for append, text in entries:
                if append:
                    tails = self.text_values(text)[:8]
                    for b in bases:
                        for t in tails:
                            add(b + t)
                    if len(joined[0]) < _PATTERN_VALUE:
                        joined = [j + tails[0] for j in joined]
                        for j in joined:
                            add(j)
            if name in self.cased:
                for value in list(made):
                    add(value.lower())
                    add(value.upper())
            add("")
            out = list(made)
        finally:
            self.busy.discard(name)
        self.memo[name] = out
        return out

    def given_marker(self, kind: str, body: str, quoted) -> str:
        """A marker for a heredoc or here-string a command is given, whose values `given_values` works out."""
        self.given.append((kind, body, quoted))
        return _GIVEN + str(len(self.given) - 1)

    def given_values(self, index: int) -> list:
        """The texts a heredoc or here-string may be: a here-string's expansions, and an unquoted heredoc's, read as
        bash reads them (as in double quotes), worked out (at most 8); a quoted heredoc as written."""
        kind, body, quoted = self.given[index]
        if kind == "heredoc" and not quoted and ("$" in body or "`" in body):
            self.spend(len(body))
            # In a heredoc a backslash before `"` is a character, as it is not in double quotes.
            quoted_body = re.sub(r'(\\*)"', lambda m: "\\" * (2 * ((len(m.group(1)) + 1) // 2)) + '\\"', body)
            words = self.word_of('"' + quoted_body + '"')
            return self.text_values("".join(w.text for w in words))[:8] if words else [_body(kind, body, quoted)]
        if kind == "herestring" and _HOLE in body:
            return self.text_values(body)[:8]
        return [_body(kind, body, quoted)]

    def fed_values(self) -> list:
        """What the script's loops and groups are given (`done <<EOF`, `done <<< ...`, `done < <(...)`, of the first
        256), and its fields: what a `read` given no input of its own may read. Worked out once."""
        if self._fed is None:
            self._fed = []
            made: dict = {}
            printed = [v for inner in self.fed_inners[:256] for v in self.inner_output(inner)[:8]]
            # A here-string's or an unquoted heredoc's expansions are worked out (`done <<< "$L"`, `done <<EOF`).
            given = [v for marker in self.fed[:256] for v in self.given_values(int(marker[len(_GIVEN):]))]
            for body in [*given, *printed]:
                for value in _fields(body):
                    if value not in made:
                        made[value] = None
                        self.spend(len(value) + 1)
            self._fed = list(made)
        return self._fed

    def positional_values(self, index: str, every: bool = False) -> list:
        """The values `$N`, `$@` or `$*` may have: for `$N`, the Nth word given and each after it (a `shift` moves
        them down); for `$@` and `$*`, the first word given, or each word with `every` (`${@:3:1}`)."""
        key = ("\x00positional", index, every)
        if key in self.memo:
            return self.memo[key]
        if key in self.busy:
            return [""]
        self.busy.add(key)
        try:
            out: list = []
            for given in self.positional:
                if index in "@*":
                    picks = given[1:] if every else given[1:2]
                else:
                    n = int(index)
                    picks = given[n:n + 1] if n == 0 else given[n:]
                # The words given as written: a word given with an expansion in it (`f "$@"`, `f "$x"`) is not
                # worked out again, which would read every call's words in every other call's.
                for text in picks:
                    if text is not None and _HOLE not in text:
                        out.append(text)
                        self.spend(len(text) + 1)
            out.append("")
            out = list(dict.fromkeys(out))
        finally:
            self.busy.discard(key)
        self.memo[key] = out
        return out

    def hole_values(self, raw: str) -> list:
        """Each value an expansion the lexer did not know (as written: `$x`, `${x:-w}`, `$(...)`) may have; nothing
        for one read again inside its own values (`f "$@"` in a function `f`). Kept by its text."""
        key = ("\x00hole", raw)
        if key in self.memo:
            return self.memo[key]
        if key in self.busy:
            return [""]
        self.busy.add(key)
        try:
            out = self._hole_values(raw)
        finally:
            self.busy.discard(key)
        self.memo[key] = out
        return out

    def _hole_values(self, raw: str) -> list:
        self.spend(len(raw))
        if raw.startswith("$(") and not raw.startswith("$(("):
            return self.inner_output(raw[2:-1] if raw.endswith(")") else raw[2:])
        if raw.startswith("`"):
            body = raw[1:-1] if raw.endswith("`") and len(raw) > 1 else raw[1:]
            return self.inner_output(re.sub(r"\\([$`\\])", r"\1", body))
        if raw.startswith("<(") or raw.startswith(">("):
            return [""]
        if raw.startswith("${") and raw.endswith("}"):
            return self.parameter(raw[2:-1])
        if raw.startswith("$"):
            body = raw[1:]
            if body in ("@", "*") or _DIGITS_RE.match(body):
                return self.parameter(body)
            if _NAME_RE.match(body):
                return self.name_values(body)
        return [""]

    def parameter(self, body: str) -> list:
        """The values of `${body}`."""
        if body.startswith("#"):
            return ["0", ""]
        if body.startswith("!"):
            inner = body[1:]
            listed = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\[[@*]\]", inner)
            if listed:
                keys = [v for t in self.keys.get(listed.group(1), []) for v in self.text_values(t)]
                return list(dict.fromkeys([*keys, " ".join(keys), ""]))
            if inner.endswith("*") or inner.endswith("@"):
                prefix = inner[:-1]
                names = sorted(n for n in {*self.assigned, *self.env} if n.startswith(prefix))
                return list(dict.fromkeys([" ".join(names), *names, ""]))
            m = _PARAM_RE.match(inner)
            if not m:
                return [""]
            out: list = []
            for target in self.base_values(m.group(1)):
                if _NAME_RE.match(target):
                    out.extend(self.name_values(target))
            return list(dict.fromkeys([*out, ""]))
        m = _PARAM_RE.match(body)
        if not m:
            return [""]
        op = m.group(3)
        if m.group(1) in "@*" and op.startswith(":"):
            values = self.positional_values(m.group(1), True)
        elif m.group(2) in ("[*]", "[@]") and m.group(1) in self.arrays:
            values = self.base_values(m.group(1))
            for elements in self.arrays[m.group(1)]:
                firsts = [_HOLE_RE.sub("", t) for t in elements[:64]]
                values = [*values, " ".join(firsts), "".join(firsts)]
        else:
            values = self.base_values(m.group(1))
        if m.group(1) == "*" and not op:
            for given in self.positional:
                firsts = [_HOLE_RE.sub("", t) for t in given[1:65] if t is not None]
                values = [*values, " ".join(firsts), "".join(firsts), *(c.join(firsts) for c in self.split[3:5])]
        if not op:
            return list(dict.fromkeys(values))
        if op.startswith(":") and (m.group(1) in "@*" or m.group(2) in ("[*]", "[@]")):
            return list(dict.fromkeys([*values, ""]))      # a slice of a list: each of its words
        return list(dict.fromkeys(self.operate(values, op)))

    def base_values(self, name: str) -> list:
        if name in ("@", "*") or _DIGITS_RE.match(name):
            return self.positional_values(name)
        return self.name_values(name)

    def word_values(self, text: str) -> list:
        """The values of a word written inside `${...}` (a default, a pattern, a replacement)."""
        if not text:
            return [""]
        words = self.word_of(text)
        if not words:
            return [""]
        return self.combine([self.values(w) for w in words[:8]], _VALUES) if len(words) == 1 else \
            [" ".join(v) for v in itertools.islice(itertools.product(*[self.values(w)[:4] for w in words[:8]]), 16)]

    def operate(self, values: list, op: str) -> list:
        """`values` with one of bash's operators after a parameter's name (`:-w`, `#p`, `/p/r`, `,,`, `:1:2`)."""
        for prefix in (":-", ":=", ":?", "-", "=", "?"):
            if op.startswith(prefix):
                return [*values, *self.word_values(op[len(prefix):])]
        for prefix in (":+", "+"):
            if op.startswith(prefix):
                return ["", *self.word_values(op[len(prefix):])]
        for prefix in ("##", "#", "%%", "%"):
            if op.startswith(prefix):
                out = list(values)
                for pattern in self.word_values(op[len(prefix):])[:8]:
                    rx = re.compile(fnmatch.translate(_bash_glob(pattern)), re.S)
                    for v in values:
                        out.append(_remove(v, rx, prefix, pattern))
                        self.spend(min(len(v), _PATTERN_VALUE))
                return out
        if op.startswith("/"):
            body = op[1:]
            every = body.startswith("/")
            anchor = body[:1] if body[:1] in "#%" else ""
            body = body[1:] if every or anchor else body
            pattern, _, replacement = body.partition("/")
            out = list(values)
            for p in self.word_values(pattern)[:8]:
                for r in self.word_values(replacement)[:8]:
                    for v in values:
                        out.append(_replace(v, p, r, every, anchor))
                        self.spend(len(v))
            return out
        for prefix, change in ((",,", str.lower), ("^^", str.upper), ("@L", str.lower), ("@U", str.upper),
                               (",", lambda v: v[:1].lower() + v[1:]), ("^", lambda v: v[:1].upper() + v[1:]),
                               ("@u", lambda v: v[:1].upper() + v[1:]), ("~~", str.swapcase),
                               ("~", lambda v: v[:1].swapcase() + v[1:]),
                               ("@E", af._ansi_c)):
            if op.startswith(prefix):
                return [*values, *(change(v) for v in values)]
        if op.startswith("@P"):
            # A prompt string's expansions are made again (`y='$(echo claude)'; ${y@P}`).
            out = list(values)
            for v in values[:8]:
                out.extend(self.text_values("".join(w.text for w in self.word_of('"' + v.replace('"', '\\"') + '"'))))
            return out
        if op.startswith(":"):
            offset, _, length = op[1:].partition(":")
            om = _INT_RE.match(offset)
            lm = _INT_RE.match(length) if length else None
            if om and (lm or not length):
                o = int(om.group(1).replace(" ", ""))
                out = list(values)
                for v in values:
                    start = o if o >= 0 else max(len(v) + o, 0)
                    if lm:
                        n = int(lm.group(1).replace(" ", ""))
                        end = start + n if n >= 0 else len(v) + n
                        out.append(v[start:end] if end >= start else "")
                    else:
                        out.append(v[start:])
                return out
            # An offset or length bash works out (`${y:n}`, `${y:1+1}`): each part of each value that is a name.
            out = list(values)
            for v in values:
                if len(out) > _VALUES * 16:
                    break
                if len(v) <= 32:
                    out.extend(v[a:b] for a in range(len(v)) for b in range(a + 1, len(v) + 1))
                    self.spend(len(v) * len(v))
            return out
        return values

    def inner_output(self, inner: str) -> list:
        """What a command substitution may print: nothing, and what its commands print when each is `echo`,
        `printf` or `cat` of a heredoc (at most `_VALUES`)."""
        commands = self.commands(inner)
        outputs: list = [[""]]
        for command in commands:
            printed = self.output(command)
            if printed == [""] and command.words:
                return [""]
            outputs.append(printed)
        made = self.combine(outputs, _VALUES) if len(outputs) > 1 else [""]
        return list(dict.fromkeys([*(m.rstrip("\n") for m in made), ""]))

    def output(self, command) -> list:
        """What one command may print, where it is `echo`, `printf` or `cat` of a heredoc or here-string."""
        words = [w for w in command.words if not w.redirect]
        at = _name_at(words)
        while at + 1 < len(words) and _literal(words[at]) in ("command", "builtin") and \
                words[at + 1].text not in ("-v", "-V"):
            at += 1
        if at >= len(words):
            return [""]
        name = _base(_literal(words[at]))
        rest = words[at + 1:]
        if name == "echo":
            escapes, newline = False, True
            while rest and re.fullmatch(r"-[neE]+", rest[0].text):
                escapes = escapes or "e" in rest[0].text
                newline = newline and "n" not in rest[0].text
                rest = rest[1:]
            parts: list = []
            for n, w in enumerate(rest):
                if n:
                    parts.append([" "])
                parts.append(self.values(w))
            texts = self.combine(parts, _VALUES) if parts else [""]
            if escapes:
                texts = [_echo_escapes(t) for t in texts]
            return [t + ("\n" if newline else "") for t in texts]
        if name == "printf":
            if rest and rest[0].text == "-v":
                return [""]
            return self.printf([self.values(w) for w in rest])
        if name in ("command", "type") and rest and rest[0].text in ("-v", "-P", "-p") or name == "which":
            # `$(command -v timeout)`: the program's path, whose last part is its name.
            return [v for w in rest if not w.text.startswith("-") for v in self.values(w)][:8] or [""]
        if name == "cat" and not rest:
            return [_body(kind, body, quoted) for kind, body, quoted in command.stdin] or [""]
        return [""]

    def printf(self, args: list) -> list:
        """What `printf` prints, for each format and the first values of its arguments."""
        if not args:
            return [""]
        out: list = []
        values = [a[0] if a else "" for a in args[1:]]
        for fmt in args[0][:8]:
            out.append(_printf(fmt, values))
            for at, choices in enumerate(args[1:]):
                for v in choices[1:]:
                    out.append(_printf(fmt, [*values[:at], v, *values[at + 1:]]))
                    self.spend(len(fmt) + len(v))
        return list(dict.fromkeys(out))

    def brace_words(self, word) -> list:
        if not word.brace:
            return [word]
        return [w for shown in itertools.islice(_braces(word.shown), _BRACE_WORDS) for w in self.word_of(shown)]


def _name_at(words: list) -> int:
    """Where a command's name is: after the reserved words before it (`then`, `do`, `!`) and its assignments."""
    at = 0
    while at < len(words):
        w = words[at]
        if not _made(w) and w.text == "function":
            at += 2                         # `function f { ...; }`: the name, then the body
        elif not _made(w) and w.text == "time":
            at += 1
            while at < len(words) and words[at].text in ("-p", "--"):
                at += 1
        elif not _made(w) and w.text == "coproc" and at + 2 < len(words) and words[at + 2].text in ("{", "("):
            at += 2                         # `coproc NAME { ...; }`
        elif not _made(w) and w.text in _RESERVED:
            at += 1
        elif _ASSIGN_SHOWN_RE.match(w.shown):
            at += 1
        else:
            break
    return at


def _operand(seq: list) -> int | None:
    """Where in `seq` (a command's words as texts, its name first) the command a wrapper or a package runner runs
    is: after the wrapper's options (and their values), its assignments (`env X=1`), the words it takes first
    (`timeout 60`) and `--`; None where `seq[0]` runs no command given after it, or none is given."""
    if not seq:
        return None
    name = _base(seq[0])
    j = 1
    values = _VALUE_OPTIONS.get(name, set()) | _RUNNER_VALUE_OPTIONS.get(name, set())
    if name in _RUNNERS:
        while j < len(seq) and seq[j].startswith("-"):
            j += 2 if seq[j] in values else 1
        if j >= len(seq) or seq[j] not in _RUNNERS[name]:
            return None
        j += 1
        if name == "uv" and seq[j - 1] == "tool":
            if j >= len(seq) or seq[j] != "run":
                return None
            j += 1
        if name in ("mise", "asdf") and "--" in seq[j:]:
            j = seq.index("--", j) + 1          # `mise exec node@20 -- cmd`: the tools, then the command
    elif name not in _WRAPPERS or name == "find":
        return None
    positionals = _POSITIONALS.get(name, 0)
    while j < len(seq):
        t = seq[j]
        if t == "":
            j += 1                  # a word that made nothing (`timeout $OPTS 60 cmd`)
            continue
        if t == "--":
            j += 1
            break
        if t.startswith("-") and len(t) > 1:
            j += 2 if t in values else 1
            continue
        if name == "env" and re.match(r"[A-Za-z_][A-Za-z0-9_]*=", t):
            j += 1
            continue
        if positionals:
            positionals -= 1
            j += 1
            continue
        break
    return j if j < len(seq) else None


def _first_word(value: str) -> str:
    first = value.split(None, 1)
    if not first:
        return ""
    return _base(first[0]) + (" " + first[1] if len(first) > 1 else "")


def _names(parts: list, program: str, reader: _Reader) -> bool:
    """Whether the word made of `parts` ((literal, None) or (raw, values)) may run `program`: the word's first
    field, split at white space bash puts in from a value, has `program` as its last part (after its last `/`). A
    walk over each part's values, keeping where in `program` the text made so far may stand, so that the products
    of the parts' values are never made."""
    end = len(program)
    # A state: (how much of `program` the last part of the text so far is, -1 for none; whether a field started).
    states = {(0, False)}
    for text, values in parts:
        split = values is not None
        new: set = set()
        for o, started in states:
            for value in ([text] if values is None else values):
                reader.spend(1 + len(value) // 256)
                state = _walk(program, end, o, started, value, reader.split if split else "")
                if state is True:
                    return True
                if state is not None:
                    new.add(state)
        states = new
        if not states:
            return False
    return any(o == end for o, _started in states)


def _walk(program: str, end: int, o: int, started: bool, value: str, split: str):
    """The state after `value` (see `_names`), split at the characters of `split`; True where the first field ended
    as `program`; None where it ended otherwise."""
    i, n = 0, len(value)
    while i < n:
        ch = value[i]
        if ch in split:
            if not started:
                i += 1
                continue
            return True if o == end else None
        started = True
        if ch == "/":
            o = 0
        elif o == -1:
            # Nothing can match until a `/` starts the name's last part again, or the field ends.
            m = _stops(split).search(value, i + 1)
            i = m.start() if m else n
            continue
        elif o < end and program[o] == ch:
            o += 1
        else:
            o = -1
        i += 1
    return (o, started)


_STOPS: dict = {}


def _stops(split: str):
    """A pattern that finds the next `/` or character of `split`."""
    rx = _STOPS.get(split)
    if rx is None:
        rx = _STOPS[split] = re.compile("[/" + re.escape(split) + "]")
    return rx


def _bash_glob(pattern: str) -> str:
    """A bash glob as `fnmatch` reads one: `[^...]` is `[!...]`, and POSIX classes (`[[:digit:]]`) are ranges."""
    pattern = re.sub(r"\[:([a-z]+):\]", lambda m: _POSIX_CLASSES.get(m.group(1), m.group(0)), pattern)
    return pattern.replace("[^", "[!")


_POSIX_CLASSES = {"alpha": "a-zA-Z", "digit": "0-9", "alnum": "a-zA-Z0-9", "upper": "A-Z", "lower": "a-z",
                  "space": " \t\n\r\f\v", "blank": " \t", "punct": "!-/:-@[-`{-~", "xdigit": "0-9A-Fa-f",
                  "word": "a-zA-Z0-9_", "print": " -~", "graph": "!-~", "cntrl": "\x00-\x1f"}


def _remove(value: str, rx, op: str, pattern: str = "") -> str:
    """`${v#p}`, `${v##p}`, `${v%p}` and `${v%%p}` for a pattern compiled whole (`rx`); a pattern without a glob's
    characters is taken off as text, and a glob is tried at `_PATTERN_VALUE` places at most."""
    if pattern and not any(ch in pattern for ch in "*?["):
        if op in ("#", "##"):
            return value[len(pattern):] if value.startswith(pattern) else value
        return value[:-len(pattern)] if value.endswith(pattern) else value
    n = len(value)
    up = range(min(n, _PATTERN_VALUE) + 1)
    down = [n - k for k in up]
    if op in ("#", "##"):
        for k in (up if op == "#" else down):
            if rx.match(value[:k]):
                return value[k:]
        return value
    for k in (down if op == "%" else up):
        if rx.match(value[k:]):
            return value[:k]
    return value


def _replace(value: str, pattern: str, replacement: str, every: bool, anchor: str) -> str:
    """`${v/p/r}` and its forms: a pattern without a glob's characters as text, one with them read by `fnmatch`
    (in a value of at most `_PATTERN_VALUE` characters)."""
    glob = any(ch in pattern for ch in "*?[")
    if anchor == "#":
        if not glob:
            return replacement + value[len(pattern):] if value.startswith(pattern) else value
        if len(value) > _PATTERN_VALUE:
            return value
        rx = re.compile(fnmatch.translate(_bash_glob(pattern)), re.S)
        for k in range(len(value), -1, -1):
            if rx.match(value[:k]):
                return replacement + value[k:]
        return value
    if anchor == "%":
        if not glob:
            return value[:len(value) - len(pattern)] + replacement if value.endswith(pattern) else value
        if len(value) > _PATTERN_VALUE:
            return value
        rx = re.compile(fnmatch.translate(_bash_glob(pattern)), re.S)
        for k in range(len(value) + 1):
            if rx.match(value[k:]):
                return value[:k] + replacement
        return value
    if not pattern:
        return value
    if not glob:
        return value.replace(pattern, replacement) if every else value.replace(pattern, replacement, 1)
    if len(value) > _PATTERN_VALUE:
        return value
    rx = re.compile(fnmatch.translate(_bash_glob(pattern))[:-2], re.S)     # without its `\Z`
    return rx.sub(replacement.replace("\\", "\\\\"), value, count=0 if every else 1)


def _echo_escapes(text: str) -> str:
    """`echo -e`'s and `printf %b`'s escapes: `\\0NNN` and `\\NNN` octal, `\\xHH`, `\\uHHHH`, `\\c` ending the output,
    and `$'...'`'s others."""
    cut = re.search(r"(?<!\\)(?:\\\\)*\\c", text)
    if cut:
        text = text[:cut.end() - 2]
    text = re.sub(r"\\0([0-7]{1,3})", lambda m: chr(int(m.group(1), 8) & 0xFF), text)
    return af._ansi_c(text)


def _printf(fmt: str, args: list) -> str:
    """What `printf fmt args...` prints, for `%s`, `%b`, `%c`, `%d`, `%q` and the rest read as `%s`, with widths and
    precisions (`%.6s`, `%*s`), the format used again while arguments are left (at most 64 times)."""
    fmt = _echo_escapes(fmt) if "\\" in fmt else fmt
    out: list = []
    args = list(args)
    for _round in range(64):
        used = 0

        def one(m):
            nonlocal used
            flags, width, precision, conv = m.groups()
            if conv == "%":
                return "%"

            def take() -> str:
                nonlocal used
                value = args[used] if used < len(args) else ""
                used += 1
                return value
            if width == "*":
                width = take()
            if precision == "*":
                precision = take()
            value = take()
            if conv == "b":
                value = _echo_escapes(value)
            elif conv == "c":
                value = value[:1]
            elif conv in "diouxX":
                value = value if re.fullmatch(r"-?[0-9]+", value) else "0"
            if precision not in (None, "") and _DIGITS_RE.match(str(precision).lstrip("-")) and conv in "sbq":
                value = value[:min(int(precision), _PATTERN_VALUE)]
            if width not in (None, "") and _DIGITS_RE.match(str(width).lstrip("-")):
                size = max(min(int(width), _PATTERN_VALUE), -_PATTERN_VALUE)
                value = value.ljust(abs(size)) if "-" in flags or size < 0 else value.rjust(size)
            return value
        out.append(_PRINTF_RE.sub(one, fmt))
        args = args[used:]
        if not args or not used:
            break
    return "".join(out)


def _braces(word: str):
    """Bash's brace expansion of a word as written (a brace in quotes or after `\\` does not count, `${` is no
    brace), the words in bash's order, made one at a time."""
    pieces = _brace_pieces(word, 0)
    if pieces is None:
        yield word
        return
    yield from _brace_product(pieces, 0)


def _brace_product(pieces: list, at: int):
    if at >= len(pieces):
        yield ""
        return
    piece = pieces[at]
    for head in (piece if isinstance(piece, list) else [piece]):
        for tail in _brace_product(pieces, at + 1):
            yield head + tail


def _brace_pieces(word: str, depth: int):
    """A word as literal pieces (text) and brace groups (a list of the texts each alternative expands to, at most
    `_BRACE_WORDS`); None where it has no group bash expands. A group inside a group is read to 16 deep."""
    if depth > 16 or len(word) > 4096 or word.count("{") > 64:
        return None
    pieces: list = []
    literal: list = []
    i, n, found = 0, len(word), False
    while i < n:
        ch = word[i]
        if ch == "\\" and i + 1 < n:
            literal.append(word[i:i + 2])
            i += 2
            continue
        if ch in "'\"":
            end = _quote_end(word, i)
            literal.append(word[i:end])
            i = end
            continue
        if ch == "$" and i + 1 < n and word[i + 1] in "{(":
            end = af._balanced(word, i + 1, word[i + 1], "}" if word[i + 1] == "{" else ")")
            literal.append(word[i:end])
            i = end
            continue
        if ch == "{":
            end, alternatives = _group(word, i)
            if alternatives is not None:
                expanded: list = []
                for alt in alternatives:
                    inner = _brace_pieces(alt, depth + 1)
                    expanded += ([alt] if inner is None else
                                 list(itertools.islice(_brace_product(inner, 0), _BRACE_WORDS)))
                    if len(expanded) >= _BRACE_WORDS:
                        break
                pieces.append("".join(literal))
                literal = []
                pieces.append(list(dict.fromkeys(expanded[:_BRACE_WORDS])))
                found = True
                i = end
                continue
        literal.append(ch)
        i += 1
    pieces.append("".join(literal))
    return pieces if found else None


def _quote_end(word: str, i: int) -> int:
    quote = word[i]
    j = i + 1
    while j < len(word):
        if word[j] == "\\" and quote == '"':
            j += 2
            continue
        if word[j] == quote:
            return j + 1
        j += 1
    return len(word)


_BRACE_RANGE_RE = re.compile(r"(-?[0-9]+|[A-Za-z])\.\.(-?[0-9]+|[A-Za-z])(?:\.\.(-?[0-9]+))?\Z")


def _group(word: str, i: int):
    """(end, alternatives) of the brace group at `word[i]`, the alternatives as written; (i + 1, None) where it is
    not one bash expands (no comma at its top level and no range, or white space in it)."""
    depth, j, n = 0, i, len(word)
    commas: list = []
    while j < n:
        ch = word[j]
        if ch == "\\":
            j += 2
            continue
        if ch in "'\"":
            j = _quote_end(word, j)
            continue
        if ch == "$" and j + 1 < n and word[j + 1] in "{(":
            j = af._balanced(word, j + 1, word[j + 1], "}" if word[j + 1] == "{" else ")")
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                if commas:
                    cuts = [i] + commas + [j]
                    return j + 1, [word[a + 1:b] for a, b in zip(cuts, cuts[1:])]
                m = _BRACE_RANGE_RE.match(word[i + 1:j])
                made = _range(m) if m else None
                return (j + 1, made) if made is not None else (i + 1, None)
        elif ch == "," and depth == 1:
            commas.append(j)
        elif ch.isspace():
            return i + 1, None
        j += 1
    return i + 1, None


def _range(m) -> list | None:
    a, b, step = m.group(1), m.group(2), m.group(3)
    step_n = (abs(int(step)) if step else 1) or 1
    if _DIGITS_RE.match(a.lstrip("-")) and _DIGITS_RE.match(b.lstrip("-")):
        lo, hi = int(a), int(b)
        rng = range(lo, hi + 1, step_n) if lo <= hi else range(lo, hi - 1, -step_n)
        return [str(x) for x in itertools.islice(rng, _BRACE_WORDS)]
    if len(a) == 1 and len(b) == 1 and a.isalpha() and b.isalpha():
        lo, hi = ord(a), ord(b)
        rng = range(lo, hi + 1, step_n) if lo <= hi else range(lo, hi - 1, -step_n)
        return [chr(x) for x in itertools.islice(rng, _BRACE_WORDS)]
    return None
