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
  (its first `_BRACE_WORDS` words). A glob in a command's place names each agent program its last part matches,
  when that part has two characters of its own (`d/cla?de`, not `./*`).
- **Values.** An expansion in the name is each value it may have: nothing; each value the step's `env` gives the name;
  each value the script gives it (`NAME=value` and `+=` anywhere, `export`, `local`, `readonly` and `declare` included,
  an array's words, `for NAME in ...`, `read NAME <<< ...`, `printf -v NAME`, `${NAME:=...}`); positional parameters
  from `bash -c '...' arg0 arg1`, `set --` and a call of a function the script defines; and what `echo`, `printf` or
  `cat` of a heredoc print in a command substitution. `${N:-w}`, `${N:+w}`, `${N#p}`, `${N%p}`, `${N/p/r}`, `${N:o:l}`
  with numbers, `${N,,}`, `${N^^}`, `${N@L}`, `${!N}` and `${!prefix*}` are worked out. Values are not multiplied
  across the words of a command: the name is matched against each program by a walk over its parts' values
  (`_names`), which never lists their products.
- **Aliases.** `alias c=claude` and `hash -p path c` make `c` each of those values, whether or not the script turns
  `expand_aliases` on.
- **Nested scripts** are read again only where bash reads a text as a script: a command substitution or a process
  substitution; `eval`'s words; a shell's `-c` string; a heredoc or here-string given to a shell; and what `echo` or
  `printf` print into a shell or into `source <(...)`.

Bounds: the reading counts its work (characters lexed, values made, steps of the walk) and stops past `_WORK` and
`_WORK_TIMES` for each character of the script, or past scripts nested `MAX_DEPTH` deep; `made_lines` then gives
`UNREAD`, and the step is an error of its file (`Step.env_put_in_why`). A corpus of real shell scripts reaches neither
(`tests/test_bash_made_names.py`, `RealScriptsTest`). Past `_VALUES` texts of one computed value, each part of it is
given each of its values with the others at their first, so that a value is never dropped in silence.

Stated limits (D-157): a name a program makes of data (`rev`, `base64 -d`, `sed`); the output of any command but
`echo`, `printf` and `cat` of a heredoc; `$_`, `$FUNCNAME`, `${BASH_REMATCH[...]}`, `${BASH_ALIASES[...]}`, `${x@P}`,
`command_not_found_handle`, `export -f`; `read` from a heredoc a loop is given, `mapfile`; an option bash makes of a
word (`claude -$'p'`): the words after the name are read as written, with nothing put in for an expansion.
"""

from __future__ import annotations

import fnmatch
import itertools
import re

from obaaf.checker import agent_flags as af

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
          f"each character of the script and {_WORK:,} more) or scripts nested more than {MAX_DEPTH} deep")

_HOLE = af._HOLE
_HOLE_RE = af._HOLE_RE
_MAY_MAKE_RE = re.compile(r"[$`{*?\[]|\\\r?\n|<\(|\b(?:alias|hash|eval)\b|\|\s*(?:ba|da|z|k|a|mk)?sh\b")
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
_ASSIGN_SHOWN_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(\[[^\]]*\])?(\+?)=")
_ARRAY_RE = re.compile(r"(?:^|[\s;&|(){}])([A-Za-z_][A-Za-z0-9_]*)\+?=\(([^()]*)\)")
_DEFAULT_ASSIGN_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*):?=([^}]*)\}")
_FUNCTION_RE = re.compile(r"(?:^|[;&|(){}\s])(?:function\s+([^\s();&|<>]+)|([A-Za-z_][\w.:-]*)\s*\(\s*\))")
_PARAM_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*])(\[[^\]]*\])?(.*)\Z", re.S)
_INT_RE = re.compile(r"\s*\(?\s*(-?\s*[0-9]+)\s*\)?\s*\Z")
_PRINTF_RE = re.compile(r"%([-+ #0]*)(\*|[0-9]*)(?:\.(\*|[0-9]*))?([a-zA-Z%])")
_RESERVED = frozenset({"then", "else", "elif", "do", "if", "while", "until", "{", "}", "!", "time", "coproc", "(",
                       "function"})
# Commands that run the words after them as a command: every word bash makes after one is read as a command's name.
_WRAPPERS = frozenset({"sudo", "doas", "env", "exec", "nohup", "time", "xargs", "npx", "bunx", "command", "builtin",
                       "nice", "stdbuf", "setsid", "ionice", "chrt", "taskset", "unbuffer", "timeout", "flock",
                       "find", "watch", "strace", "ltrace", "busybox", "nix-shell", "chroot", "runuser", "su",
                       "parallel", "caffeinate", "systemd-run", "script"})
_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "ash", "mksh"})
_SOURCE = frozenset({"source", "."})
# Commands whose words are data: no line is made for one (`echo "use $T -p"`, `gh issue edit --add-label "$L" -p x`).
_DATA = af._DATA_COMMANDS - {"find", "for", "select", "in", "do", "then", "else", "elif", "while", "until", "if",
                             "function", "{", "}", "!", "npm", "pnpm", "yarn", "uv", "poetry", "go", "cargo", "make",
                             "dotnet", "conda", "mamba", "pipenv", "hatch", "pdm", "corepack", "gem"}
_KEPT = 4096
_MADE: dict = {}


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
    reader = _Reader(env, tuple(p for p in programs if isinstance(p, str) and p), len(text))
    why = None
    try:
        reader.read(_clean(text))
    except (_Unread, RecursionError):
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
                self.fed.extend(body for _kind, body, _literal_ in command.stdin)
        for t, positional in texts.items():
            self.collect(t, positional)
        self.split = "".join(dict.fromkeys(" \t\n" + "".join(v for v in self.name_values("IFS") if len(v) <= 16)))
        self.memo.clear()
        done: set = set()
        for t in list(texts):
            self.emit(t, False, 0, done)

    def gather(self, text: str, depth: int, texts: dict, positional) -> None:
        """Every text of the script that bash reads as a script and that does not depend on the names' values:
        the script, its command and process substitutions, `eval`'s words and a shell's `-c` string or heredoc."""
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
            for nested, given in self.nested_texts(command, words):
                if given is not None:
                    self.positional.append(given)
                self.gather(nested, depth + 1, texts, given)

    def nested_texts(self, command, words) -> list:
        """(text, positional) for each script this command gives bash to read whatever the names' values are."""
        out: list = []
        at = _name_at(words)
        if at >= len(words):
            return out
        name = _base(_literal(words[at]))
        rest = words[at + 1:]
        if name == "eval" and rest:
            out.append((" ".join(_raw(w) for w in rest), None))
        elif name in _SHELLS:
            flag = next((n for n, w in enumerate(rest[:4]) if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", w.text)), None)
            if flag is not None and flag + 1 < len(rest):
                given = [w.text for w in rest[flag + 2:]]
                out.append((_raw(rest[flag + 1]), [given[0] if given else None, *given[1:]]))
            elif not any(not w.text.startswith("-") for w in rest):
                out.extend((body, None) for _kind, body, _literal_ in command.stdin)
        return out

    def collect(self, text: str, positional) -> None:
        """The values the script gives its names, its aliases and its positional parameters."""
        for m in _ARRAY_RE.finditer(text):
            self.spend(len(m.group(0)))
            elements: list = []
            for element in m.group(2).split():
                value = element.split("]=", 1)[1] if element.startswith("[") and "]=" in element else element
                for w in self.word_of(value):
                    self.assigned.setdefault(m.group(1), []).append((False, w.text))
                    elements.append(w.text)
            self.arrays.setdefault(m.group(1), []).append(elements)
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
                for body in [b for _kind, b, _literal_ in command.stdin] or self.fed:
                    self.spend(len(body) * max(len(names), 1))
                    for target in names:
                        for value in dict.fromkeys([body, *re.split(r"[\s,:;|=]+", body)]):
                            self.assigned.setdefault(target, []).append((False, value))
            elif name == "printf" and len(rest) >= 3 and rest[0].text == "-v":
                for value in self.printf([self.values(w) for w in rest[2:]]):
                    self.assigned.setdefault(rest[1].text, []).append((False, value))
            elif name in ("declare", "local", "typeset", "readonly", "export") and any(
                    w.text.startswith("-") and "n" in w.text for w in rest):
                for w in rest:
                    m = _ASSIGN_SHOWN_RE.match(w.shown)
                    if m and _NAME_RE.match(w.text[w.text.index("=") + 1:]):
                        self.assigned.setdefault(m.group(1), []).append((False, "\x03$" + w.text[w.text.index("=") + 1:] + "\x03"))
            elif name == "set" and rest and rest[0].text == "--":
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
        """The lines of each command of `text` whose name bash makes, and of the scripts made of the values of a
        command's words that bash reads as a script (`printf ... | bash`, `source <(printf ...)`)."""
        if depth > MAX_DEPTH:
            raise _Unread()
        if (text, every) in done:
            return
        done.add((text, every))
        for command in self.commands(text):
            words = [w for w in command.words if not w.redirect]
            for script in self.command_lines(words, every):
                self.emit(script, True, depth + 1, done)
            at = _name_at(words)
            if at >= len(words):
                continue
            name = _base(_literal(words[at]))
            rest = words[at + 1:]
            made: list = []
            if name in _SHELLS and not any(not w.text.startswith("-") for w in rest) and command.piped and \
                    command.before is not None:
                made = self.output(command.before)
            elif name in _SOURCE or name in _SHELLS:
                for w in rest[:1]:
                    for inner in w.inner:
                        made += [v for v in self.inner_output(inner) if v]
            for script in made:
                if script and script not in self.lexed:
                    self.collect(script, None)
                    self.memo.clear()
                # A script made of values: its commands' names are read whether or not bash makes them, as no other
                # reading of the lanes reads this text.
                self.emit(script, True, depth + 1, done)

    def command_lines(self, words: list, every: bool = False) -> list:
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
        places = [at]
        if not _made(words[at]) and _base(name) in _WRAPPERS:
            places += [n for n in range(at + 1, len(words)) if not words[n].text.startswith("-")]
        again: list = []
        for place in places:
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
        `_VALUES` such texts (most words); None past that, where `_names` walks the parts for each program."""
        total = 1
        for _t, v in parts:
            total *= len(v) if v is not None else 1
            if total > _VALUES:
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
                if body.isdigit() and int(body) < len(given) and given[int(body)] is not None:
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
        parts = [(text, None) if hole is None else (text, self.hole_values(text)) for text, hole in _pieces(word)]
        if word.glob and all(hole is None for _t, hole in parts):
            glob = _base(word.text)
            if len(re.sub(r"\[[^\]]*\]|[*?]", "", glob)) >= 2:
                for program in self.programs:
                    self.spend(len(program))
                    if fnmatch.fnmatchcase(program, _bash_glob(glob)):
                        self.lines.append(f"{program} {rest}".rstrip())
        named = self.named(parts)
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
        cut = re.compile("[" + re.escape(self.split) + "]+")
        for value in self.combine([[t] if v is None else v for t, v in parts], _LINE_VALUES):
            fields = [f for f in cut.split(value) if f] if any(v is not None for _t, v in parts) else [value]
            if fields:
                self.line(fields[0], f"{' '.join(fields[1:])} {rest}")

    # --------------------------------------------------------------------------------------------- the values
    def values(self, word) -> list:
        """Each text a word bash makes may be (at most `_VALUES`)."""
        return self.combine([[t] if hole is None else self.hole_values(t) for t, hole in _pieces(word)], _VALUES)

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
            out: list = []
            if name in self.env:
                out.append(self.env[name])
            if name == "BASH_ALIASES":
                out.extend(v for values in self.aliases.values() for v in values)
            elif name == "FUNCNAME":
                out.extend(sorted(self.functions))
            entries = self.assigned.get(name, [])
            for append, text in entries:
                if not append:
                    out.extend(self.text_values(text))
            # `+=`: each value given before, and nothing, with each value appended; and with every append in turn
            # (`x=cla; x+=u; x+=de`), so that the count grows with the appends, not with their products.
            bases = [*out, ""]
            joined = list(bases)
            for append, text in entries:
                if append:
                    tails = self.text_values(text)
                    out.extend(b + t for b in bases for t in tails)
                    joined = [j + tails[0] for j in joined]
                    out.extend(joined)
                    self.spend(len(out) + sum(len(j) for j in joined))
            out.append("")
            out = list(dict.fromkeys(out))
            self.spend(sum(len(v) for v in out))
        finally:
            self.busy.discard(name)
        self.memo[name] = out
        return out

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
            if body in ("@", "*") or body.isdigit():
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
        if name in ("@", "*") or name.isdigit():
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
        at = 0
        while at < len(words) and _literal(words[at]) in ("command", "builtin"):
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
        if name == "cat" and not rest:
            return [body for _kind, body, _literal_ in command.stdin] or [""]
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
        if not _made(w) and w.text in _RESERVED:
            at += 1
        elif _ASSIGN_SHOWN_RE.match(w.shown):
            at += 1
        else:
            break
    return at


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
                reader.spend(1)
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
            j = i + 1
            while j < n and value[j] != "/" and value[j] not in split:
                j += 1
            i = j
            continue
        elif o < end and program[o] == ch:
            o += 1
        else:
            o = -1
        i += 1
    return (o, started)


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
            if precision not in (None, "") and str(precision).lstrip("-").isdigit() and conv in "sbq":
                value = value[:int(precision)]
            if width not in (None, "") and str(width).lstrip("-").isdigit():
                size = int(width)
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
    if depth > 16 or len(word) > 4096:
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
    if a.lstrip("-").isdigit() and b.lstrip("-").isdigit():
        lo, hi = int(a), int(b)
        rng = range(lo, hi + 1, step_n) if lo <= hi else range(lo, hi - 1, -step_n)
        return [str(x) for x in itertools.islice(rng, _BRACE_WORDS)]
    if len(a) == 1 and len(b) == 1 and a.isalpha() and b.isalpha():
        lo, hi = ord(a), ord(b)
        rng = range(lo, hi + 1, step_n) if lo <= hi else range(lo, hi - 1, -step_n)
        return [chr(x) for x in itertools.islice(rng, _BRACE_WORDS)]
    return None
