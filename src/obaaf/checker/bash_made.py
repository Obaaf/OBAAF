"""What bash makes of a script's words, for the lanes (flagship slice 2d.31, #434 part 1).

The lanes find an agent by its command line (`Step.agent_text`, matched against the catalogue's `agent_commands`).
They read a script as written, with lines continued by a backslash joined by a space and with quotes and backslashes
taken out. Bash makes more of a word than that, so before this slice each of these ran `claude` and put its job in no
agent lane (`trusted (default)`, no agent rule): `cla\\<newline>ude -p x`, `cla$''ude -p x`, `cla$""ude -p x`,
`$'\\x63laude' -p x`, `cla${NOPE}ude -p x`, `cla$(:)ude -p x`, `{claude,-p,x}`, `x=claude; $x -p x` and
`"$(echo claude)" -p x`.

`made_lines` reads a script with the bash lexer OBAAF-GHA-026 uses (`agent_flags._Lexer`) and gives, for each command,
a line of the words bash may make of it: braces expanded as bash expands them (first, outside quotes), a line
continued inside a word joined to it, quotes, `$'...'` and `$"..."` read, each expansion replaced by each value it may
have, and a glob that may name an agent's program given that name. It reads the widest way, as the lanes do: what the
checker cannot know is read as empty (an unset name, the output of a command other than `echo`, `printf` or `cat` of
a heredoc) and as every value the script itself, or the step's `env`, gives it. A word bash may make in several ways
gives each of them, one after another, separated by spaces, which the agent patterns read past. A text that is a
script of its own (a command substitution, a quoted word, `eval`'s words, a heredoc, what is piped into a shell or
given to `source <(...)`) is read the same way, nested, to `MAX_DEPTH`.

The reading is bounded: values put in are counted as the lanes' `env` put-in counts them (D-137, `PutInBudget`); one
reading makes at most `_ROOM` characters and `_ROOM_TIMES` for each character of the script, matches globs at most
`_MATCHES` times, and reads scripts nested at most `MAX_DEPTH` deep. Past any of these the second value of
`made_lines` says so (`UNREAD`), the lines made until then are kept, and the step is an error of its file
(`Step.env_put_in_why`). Past `VARIANTS` ways of making one word, or values of one name, the reading narrows instead
(each part given each of its values with the others at their first) and does not stop.
"""

from __future__ import annotations

import fnmatch
import re
import warnings

from obaaf.checker import agent_flags as af
from obaaf.checker.workflow import ENV_PUT_IN_EXTRA, ENV_PUT_IN_TIMES, PutInBudget

# The most texts one word is made into, and the most values one name keeps apart, before the reading narrows.
VARIANTS = 64
# How deep scripts inside scripts are read (a command substitution, a quoted command line, `eval`, a heredoc).
MAX_DEPTH = 8
# How many characters of words one reading may make: `_ROOM`, and `_ROOM_TIMES` for each character of the script.
_ROOM = 2_000_000
_ROOM_TIMES = 16
# How many times one reading may match a glob against a piece of a value (`${x#p*}`, `${x/p*/r}`).
_MATCHES = 200_000
# The longest value a glob is matched against at each length, or at each place.
_PATTERN_VALUE = 4096
_REPLACE_VALUE = 256
# The longest word whose braces are expanded; a longer one is read as written.
_BRACE_WORD = 4096

UNREAD = ("the words bash makes of its script, with the values it and its `env` give its names put in, make a text "
          f"longer than the checker reads (a value put in more than {ENV_PUT_IN_TIMES} times, and those times come to "
          f"more than {ENV_PUT_IN_EXTRA:,} characters; {_ROOM_TIMES} times the script's length and {_ROOM:,} "
          f"characters more; or scripts nested more than {MAX_DEPTH} deep)")

_HOLE = af._HOLE
_MAY_MAKE_RE = re.compile(r"[$`{*?\[]|\\\r?\n|<\(|\b(?:alias|printf|eval|hash)\b|\|\s*(?:ba|da|z|k|a)?sh\b")
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ASSIGN_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(\[[^\]]*\])?(\+?)=(.*)\Z", re.S)
_ELEMENT_RE = re.compile(r"\[[^\]]*\]\+?=")
_DECLARERS = frozenset({"export", "local", "declare", "typeset", "readonly"})
# Words before a command that are not its name (`then t=claude`, `! cmd`, `time cmd`).
_RESERVED = frozenset({"then", "else", "elif", "do", "if", "while", "until", "{", "}", "!", "time", "coproc"})
_WRAPPERS = frozenset({"command", "builtin", "exec", "nohup", "env", "sudo", "time"})
_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "ash", "mksh", "busybox"})
_PARAM_RE = re.compile(r"(!?)([A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*#?$!-])(\[[^\]]*\])?(.*)\Z", re.S)
_ARITH_RE = re.compile(r"[0-9A-Za-z_+\-*/%() \t]*\Z")
_BRACE_RANGE_RE = re.compile(r"(-?[0-9]+|[A-Za-z])\.\.(-?[0-9]+|[A-Za-z])(?:\.\.(-?[0-9]+))?\Z")
_FUNCTION_RE = re.compile(r"(?:^|[;&|(){}\s])(?:function\s+([^\s();&|<>]+)|([A-Za-z_][\w.:-]*)\s*\(\s*\))")
_POSIX_CLASSES = {"alpha": "a-zA-Z", "digit": "0-9", "alnum": "a-zA-Z0-9", "upper": "A-Z", "lower": "a-z",
                  "space": " \t\n\r\f\v", "blank": " \t", "punct": "!-/:-@[-`{-~", "xdigit": "0-9A-Fa-f",
                  "word": "a-zA-Z0-9_", "print": " -~", "graph": "!-~", "cntrl": "\x00-\x1f"}
_SYNTAX = frozenset("$'\"\\{`*?[")
# What in a nested script may give a name a value, for `collect`.
_COLLECTS_RE = re.compile(r"=|\b(?:read|mapfile|readarray|printf|set|for|select|alias|hash|function)\b|\(\s*\)")
_KEPT = 4096
_MADE: dict = {}


class _Unread(Exception):
    """The reading went past one of its bounds."""


def made_lines(text: str, env: dict | None = None, programs=()) -> tuple:
    """(lines, why): a line for each command of `text`, read as bash, of the words bash may make of it (see the
    module's docstring), and nested scripts' lines after; `why` is None, or `UNREAD` where the reading stopped at a
    bound (the lines made until then are given). `env`: the step's `env` text values, which the script's expansions
    may read. `programs`: agent programs' names a glob in a word may name. Nothing where the text has none of `$`, a
    backquote, a brace, a glob's characters, a line continued by a backslash or `alias`, which the lanes' other
    readings read as bash does. Kept by text, `env` and `programs`."""
    if not text or not _MAY_MAKE_RE.search(text):
        return (), None
    env = {k: v for k, v in (env or {}).items() if isinstance(k, str) and isinstance(v, str)}
    key = (text, tuple(sorted(env.items())), tuple(programs))
    out = _MADE.get(key)
    if out is not None:
        return out
    reader = _Reader(env, programs)
    reader.room = _ROOM + _ROOM_TIMES * len(text)
    why = None
    try:
        # The names' values first, so that a name set later in the script, or in a nested one, is known where an
        # earlier line uses it; a second time only where a name was read before the script gave it a value.
        reader.collect(text, 0)
        if reader.missed & set(reader.values) or ("\x00positional" in reader.missed and reader.positional):
            reader.collect(text, 0)
    except _Unread:
        why = UNREAD
    reader.counting = True
    try:
        reader.lines_of(text, 0)
    except _Unread:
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
        out.append("")
        last = end
    out.append(text[last:])
    return "".join(out)


def _command_words(command) -> list:
    """The command's words, without its redirections and the reserved words before its name (`then`, `do`, `!`)."""
    words = [w for w in command.words if not w.redirect]
    while len(words) > 1 and not words[0].computed and words[0].text in _RESERVED:
        words = words[1:]
    return words


def _name_at(words: list) -> int:
    """Where a command's name is, after the assignments before it (`IFS=, read`) and wrappers (`command echo`)."""
    at = 0
    while at + 1 < len(words) and not words[at].computed and _ASSIGN_RE.match(words[at].text):
        at += 1
    while at + 1 < len(words) and not words[at].computed and words[at].text in _WRAPPERS:
        at += 1
    return at


class _Reader:
    def __init__(self, env: dict, programs) -> None:
        self.values: dict = {}          # name -> [value, ...], every value the script may give it
        self.extra: dict = {}           # name -> [value, ...] past `VARIANTS`
        self.env = env
        self.programs = [p for p in programs if isinstance(p, str) and p]
        self.links: dict = {}           # `declare -n ref=name`: ref -> {name, ...}
        self.positional: list = []      # `set -- a b`, and the words a function of the script is called with
        self.functions: set = set()
        self.aliases: dict = {}
        self.ifs: set = set()           # characters the script gives `IFS`
        self.bodies: list = []          # every heredoc and here-string, for a `read` whose input is elsewhere
        self.budget = PutInBudget()
        self.size = 0
        self.room = _ROOM
        self.matches = 0
        self.missed: set = set()        # names read before the script gave them a value
        self.reading: set = set()       # the texts being read, one inside another: a text is not read inside itself
        self.counting = False           # values put in are counted (D-137) while the lines are made, once
        self.lines: list = []
        self._lexed: dict = {}

    # ------------------------------------------------------------------------------------------ lexing
    def commands(self, text: str) -> list:
        text = _clean(text)
        got = self._lexed.get(text)
        if got is None:
            got = af._Lexer(text, {}).commands()
            if len(self._lexed) < 8192:
                self._lexed[text] = got
        return got

    def spend(self, made: str) -> str:
        self.size += len(made)
        if self.size > self.room:
            raise _Unread
        return made

    # --------------------------------------------------------------------------------- the names' values
    def add(self, name: str, value: str) -> None:
        self.spend(value)
        values = self.values.setdefault(name, [])
        if value in values:
            return
        if len(values) < VARIANTS:
            values.append(value)
            return
        extra = self.extra.setdefault(name, {})
        extra[value] = None

    def of(self, name: str, seen: frozenset = frozenset()) -> list:
        values = list(self.values.get(name, ()))
        if not values:
            self.missed.add(name)
        if name == "BASH_ALIASES":
            values += [v for vs in self.aliases.values() for v in vs]
        elif name == "FUNCNAME":
            values += sorted(self.functions)
        if name in self.env and self.env[name] not in values:
            values.append(self.env[name])
        if self.extra.get(name):
            # Past `VARIANTS` values the rest are one value, their words joined: a line made with it holds each.
            values.append(" ".join(self.extra[name]))
        for target in self.links.get(name, ()):
            if target not in seen:
                values += [v for v in self.of(target, seen | {name}) if v not in values]
        return values

    def names(self) -> list:
        return list(dict.fromkeys([*self.values, *self.env]))

    def collect(self, text: str, depth: int) -> None:
        """Every value the script gives a name: `NAME=value` (and `+=`), after `export`, `local`, `declare`,
        `typeset` or `readonly` (`-n` makes a name another's), an array's words (`a=(...)`, `[k]=v`), a `for` or
        `select` loop's words, `read` from a heredoc or here-string (its own, or any in the script), `printf -v`,
        `set --`, the words a function of the script is called with, `alias` and `IFS`. Nested scripts too."""
        if depth > MAX_DEPTH:
            raise _Unread
        if text in self.reading:
            return                      # `export PATH='$PATH:/opt/bin'`: the value holds its own name
        self.reading.add(text)
        try:
            self._collect(text, depth)
        finally:
            self.reading.discard(text)

    def _collect(self, text: str, depth: int) -> None:
        for m in _FUNCTION_RE.finditer(text):
            self.functions.add(m.group(1) or m.group(2))
        commands = self.commands(text)
        for command in commands:
            for _kind, body, _literal in command.stdin:
                if body not in self.bodies and len(self.bodies) < VARIANTS:
                    self.bodies.append(body)
        array_for: str | None = None
        for n, command in enumerate(commands):
            words = _command_words(command)
            texts = [w.text for w in words]
            if array_for is not None:
                elements = [_ELEMENT_RE.sub("", v, count=1) for w in words for v in self.variants(w, depth)]
                for v in elements:
                    self.add(array_for, v)
                self.add(array_for, " ".join(elements))
                self.add(array_for, "".join(elements))
                array_for = None
            if not words:
                continue
            at = _name_at(words)
            first = texts[at] if not words[at].computed else ""
            for w in words[:at]:
                # `IFS=, read ...`: an assignment before the command's name is in force for it.
                m = _ASSIGN_RE.match(w.text)
                if m and m.group(1) == "IFS":
                    self.ifs.update(ch for v in self.hole_variants(m.group(4), depth) for ch in v if not ch.isspace())
            if first in ("for", "select") and len(words) > at + 2 and _NAME_RE.fullmatch(texts[at + 1]):
                for w in (words[at + 3:] if texts[at + 2] == "in" else []):
                    for v in self.variants(w, depth):
                        for piece in v.split() or [v]:
                            self.add(texts[at + 1], piece)
            elif first == "set":
                i = at + 1
                while i < len(words) and words[i].text.startswith(("-", "+")) and words[i].text != "--":
                    i += 2 if words[i].text in ("-o", "+o") else 1
                if i < len(words) and words[i].text == "--":
                    i += 1
                if words[i:]:
                    made = [" ".join(self.variants(w, depth)) for w in words[i:]]
                    self.positional.append(self.spend(" ".join(made)))
            elif first in ("read", "mapfile", "readarray"):
                names = [t for t, w in zip(texts[at + 1:], words[at + 1:]) if _NAME_RE.fullmatch(t) and not w.computed]
                bodies = [command.stdin[-1][1]] if command.stdin else list(self.bodies)
                for name in names or ["REPLY", "MAPFILE"]:
                    for body in bodies:
                        self.add(name, body)
                        pieces = body.split()
                        for sep in self.ifs:
                            pieces += [p for line in body.split("\n") for p in line.split(sep)]
                        for piece in list(dict.fromkeys(pieces))[:VARIANTS * 4]:
                            self.add(name, piece)
            elif first == "printf" and len(texts) > at + 2 and texts[at + 1] == "-v" and \
                    _NAME_RE.fullmatch(texts[at + 2]):
                for out in self.printf(words[at + 3:], depth):
                    self.add(texts[at + 2], out)
            elif first == "hash" and len(texts) > at + 3 and texts[at + 1] == "-p":
                # `hash -p PATH NAME`: NAME runs PATH, as an alias would.
                self.aliases.setdefault(texts[at + 3], []).append(texts[at + 2])
            elif first == "alias":
                for w in words[at + 1:]:
                    m = _ASSIGN_RE.match(w.text.replace(_HOLE, ""))
                    if m:
                        values = self.aliases.setdefault(m.group(1), [])
                        if m.group(4) not in values:
                            values.append(m.group(4))
            if command.ended_by == "(" and n + 1 < len(commands) and texts and texts[-1].endswith("=") and \
                    _ASSIGN_RE.match(texts[-1]):
                array_for = _ASSIGN_RE.match(texts[-1]).group(1)    # `a=(claude -p x)`: the next command's words
            declaring = first in _DECLARERS
            nameref = declaring and any(t.startswith("-") and "n" in t for t in texts[at + 1:]
                                        if not t.startswith("--"))
            i = at + 1 if declaring else 0
            while i < len(words):
                w = words[i]
                if declaring and w.text.startswith(("-", "+")):
                    i += 1
                    continue
                m = _ASSIGN_RE.match(w.text)
                if not m:
                    if declaring:
                        i += 1
                        continue
                    break
                name, plus = m.group(1), m.group(3)
                # The value as the lexer read it, its expansions marked: bash does no brace expansion there.
                made = self.hole_variants(m.group(4), depth)
                if name == "IFS":
                    self.ifs.update(ch for v in made for ch in v if not ch.isspace())
                if nameref:
                    for v in made:
                        if _NAME_RE.fullmatch(v):
                            self.links.setdefault(name, set()).add(v)
                elif plus:
                    # The value before, as the script last gave it, and the three it gave before that.
                    for b in (self.values.get(name) or [""])[-4:]:
                        for v in made:
                            self.add(name, b + v)
                else:
                    for v in made:
                        self.add(name, v)
                i += 1
            if "=~" in texts:
                # `[[ WORD =~ RE ]]`: what `BASH_REMATCH` may hold, the word itself and its words.
                left = texts.index("=~") - 1
                if left >= 0:
                    for v in self.variants(words[left], depth):
                        self.add("BASH_REMATCH", v)
            if first and len(words) > at + 1 and (first in self.functions or (
                    "command_not_found_handle" in self.functions and first not in self.functions)):
                made = [" ".join(self.variants(w, depth)) for w in words[at + 1:]]
                self.positional.append(self.spend(" ".join(made)))
            self.nested(command, words, at, first, depth, self.collect)

    def nested(self, command, words: list, at: int, first: str, depth: int, read) -> None:
        """Read the scripts a command holds, with `read` (`collect` or `lines_of`). Only a text in which bash may
        make something of its words is read (`_MAY_MAKE_RE`, as `made_lines` asks): the lanes read any other as
        written; and, for `collect`, only one that may give a name a value."""
        def go(text: str, made: bool = False) -> None:
            # `made`: a text the reading made (`eval`'s words, a shell's `-c` string, what is printed into a shell),
            # which no other reading of the lanes has seen, is read whatever it holds.
            if text and (made or _MAY_MAKE_RE.search(text)) and (read != self.collect or _COLLECTS_RE.search(text)):
                read(text, depth + 1)
        base = first.rsplit("/", 1)[-1]
        prints = base in ("echo", "printf")         # its words are printed, not run (piped into a shell: below)
        for w in words:
            for inner in w.inner:
                go(inner)
            if prints:
                continue
            plain = re.sub(r"[\"'\\]", "", w.shown)
            for v in self.variants(w, depth):
                if _nested(v, w.shown):
                    go(v, made=v != plain)
        if first == "eval" and len(words) > at + 1:
            go(" ".join(" ".join(self.variants(w, depth)) for w in words[at + 1:]), made=True)
        for _kind, body, _literal in command.stdin:
            go(body)
        if base in _SHELLS:
            # `bash -c "f -p x"`: the string after `-c` is a script, read whatever it holds.
            for i in range(at + 1, len(words) - 1):
                if re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", words[i].text):
                    for v in self.variants(words[i + 1], depth):
                        go(v, made=True)
                    break
        if base in _SHELLS or base in ("source", "."):
            # `printf '...' | bash`: what the command before prints is a script; so is `source <(printf '...')`.
            if command.piped and command.before is not None:
                for out in self.printed(command.before, depth) or []:
                    go(out, made=True)
            for w in words[at + 1:]:
                if w.shown.startswith(("<(", "$(", '"$(')):
                    for inner in w.inner:
                        for out in self.output(inner, depth):
                            go(out, made=True)

    # ---------------------------------------------------------------------------------------- the lines
    def lines_of(self, text: str, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise _Unread
        if text in self.reading:
            return
        self.reading.add(text)
        try:
            self._lines_of(text, depth)
        finally:
            self.reading.discard(text)

    def _lines_of(self, text: str, depth: int) -> None:
        for command in self.commands(text):
            words = _command_words(command)
            if not words:
                for _kind, body, _literal in command.stdin:
                    self.lines_of(body, depth + 1)
                continue
            made = [self.variants(w, depth) for w in words]
            at = _name_at(words)
            if words[at].glob and self.programs:
                made[at] = self.globbed(made[at])
            first = words[at].text if not words[at].computed else ""
            if self.aliases:
                expanded, used = self.aliased(made, at)
                made = made[:at] + [expanded] + made[at + used:]
            # A line for each text the command's name may be, with the words before it and after it, each word's
            # texts joined by spaces: the lanes match an agent's pattern at the start of a command.
            before = " ".join(" ".join(v) for v in made[:at])
            after = " ".join(" ".join(v) for v in made[at + 1:])
            if all(_quiet(name, after) for name in made[at]):
                self.nested(command, words, at, first, depth, self.lines_of)
                continue
            for name in made[at]:
                line = self.spend(" ".join(p for p in (before, name, after) if p))
                self.lines.append(line)
                if self.ifs:
                    # An unquoted expansion is split at `IFS`'s characters too (`IFS=,; y=claude,-p,x; $y`).
                    self.lines.append(self.spend(re.sub("[" + re.escape("".join(sorted(self.ifs))) + "]", " ", line)))
            self.nested(command, words, at, first, depth, self.lines_of)

    def aliased(self, made: list, at: int) -> tuple:
        """(texts, n): the texts the command's name, and the words after it, may be with the script's aliases put in
        as bash puts them in (again for an alias's own first word, and for the next word after an alias whose value
        ends in a blank), and how many words that took. Read whether or not the script turns `expand_aliases` on."""
        out: list = []
        i = at
        while i < len(made):
            values = list(made[i])
            expanded = False
            for _round in range(8):
                more = []
                for v in values:
                    head, _, tail = v.partition(" ")
                    for a in self.aliases.get(head, ()):
                        more.append(a + (" " + tail if tail else ""))
                if not more:
                    break
                values = list(dict.fromkeys(values + more))[:VARIANTS]
                expanded = True
            out.append(values)
            i += 1
            if not (expanded and any(v.endswith((" ", "\t")) for v in values)):
                break
        combos = [""]
        for values in out:
            combos = [f"{c} {v}".strip() for c in combos for v in values][:VARIANTS]
        return [self.spend(c) for c in combos], len(out)

    # ---------------------------------------------------------------------------------------- the words
    def variants(self, w, depth: int) -> list:
        """The texts bash may make of a lexed word: its braces expanded first, then each expansion replaced by each
        value it may have, and a glob that may name an agent's program given that name."""
        made: list = []
        if w.brace or ("{" in w.shown and ("," in w.shown or ".." in w.shown) and len(w.shown) <= _BRACE_WORD):
            out: dict = {}
            for piece in _braces(w.shown):
                for command in self.commands(piece)[:1]:
                    for pw in command.words[:1]:
                        for v in self.hole_variants(pw.text, depth):
                            out[v] = None
                if len(out) > VARIANTS:
                    break
            if out and list(out) != [w.text]:
                made = [self.spend(" ".join(out))]
        if not made:
            made = self.hole_variants(w.text, depth)
        return made

    def globbed(self, made: list) -> list:
        """A command's name that is a glob (`d/cla?de`, `./c*e`) with each agent program it may name, where the glob
        holds at least two characters of its own (a lone `*`, a `case` pattern, names nothing in particular)."""
        out = list(made)
        for v in made:
            folder, slash, base = v.rpartition("/")
            if any(ch in base for ch in "*?[") and len(re.sub(r"[*?]|\[[^\]]*\]", "", base)) >= 2:
                pattern = _glob(base)
                for program in self.programs:
                    if self.match(program, pattern):
                        out.append(folder + slash + program)
        return out

    def hole_variants(self, text: str, depth: int) -> list:
        if _HOLE not in text:
            return [self.spend(text.replace(af._EXPR, ""))]
        parts = text.split(_HOLE)
        literals = parts[0::2]
        holes = [self.expansion(part, depth) for part in parts[1::2]]
        for values in holes:
            for v in values:
                if self.counting and not self.budget.take(v):
                    raise _Unread
        total = 1
        for values in holes:
            total *= max(1, len(values))
            if total > VARIANTS:
                break
        out: dict = {}
        if total <= VARIANTS:
            made = [""]
            for literal, values in zip(literals, holes + [[""]]):
                made = list(dict.fromkeys(o + literal + v for o in made for v in values))
            out = dict.fromkeys(made)
        else:
            # More ways than `VARIANTS`: each expansion is given each of its values with every other expansion
            # given its first, so that the count is the sum of the values, not their product.
            first = [values[0] if values else "" for values in holes]
            for at, values in enumerate(holes):
                for v in values:
                    pick = first[:at] + [v] + first[at + 1:]
                    made_one = self.spend("".join(lit + val for lit, val in zip(literals, pick + [""])))
                    out[made_one] = None
        made = [o.replace(af._EXPR, "") for o in out]
        for o in made:
            self.spend(o)
        return made

    def text_variants(self, text: str, depth: int) -> list:
        """What bash makes of a text read as one word (a default after `:-`, a pattern): its words' variants, the
        words joined by a space."""
        if not text:
            return [""]
        if depth > MAX_DEPTH:
            raise _Unread
        if not any(ch in text for ch in "$`'\"\\{"):
            return [text]
        out: dict = {}
        for command in self.commands(text):
            for w in command.words:
                for v in self.variants(w, depth + 1):
                    out[v] = None
        return list(out) or [""]

    # ------------------------------------------------------------------------------------- expansions
    def expansion(self, raw: str, depth: int) -> list:
        """Each value an expansion may have, as the widest reading takes it."""
        if raw.startswith("$(") or raw.startswith("`"):
            inner = raw[2:-1] if raw.startswith("$(") else raw[1:-1]
            return self.output(inner, depth)
        if raw.startswith("${"):
            return self.parameter(raw[2:-1], depth)
        if raw.startswith("$"):
            return self.parameter(raw[1:], depth)
        return [""]

    def parameter(self, body: str, depth: int) -> list:
        m = _PARAM_RE.match(body)
        if not m:
            return [""]
        bang, name, index, op = m.groups()
        if name == "#" and op and not index and _NAME_RE.match(op):
            return ["0"]                                # `${#x}`, a length: a number
        if bang and op in ("*", "@") and not index:
            # `${!prefix*}`, `${!prefix@}`: the names that begin so.
            named = [n for n in self.names() if n.startswith(name)]
            return list(dict.fromkeys([" ".join(named), "".join(named), *named, ""]))
        if name == "0":
            values: list = []                           # the script's own path
        elif name.isdigit() or name in ("@", "*"):
            if not self.positional:
                self.missed.add("\x00positional")
            values = list(self.positional) if name in ("@", "*") else [
                p.split()[int(name) - 1] for p in self.positional if 0 < int(name) <= len(p.split())]
            if name == "*":
                values += [p.replace(" ", "") for p in values]
        elif name in "#?$!-":
            values = ["0"]
        else:
            values = self.of(name)
            if index and index not in ("[@]", "[*]", "[0]"):
                values = [piece for v in values for piece in [v, *v.split()]]
            if index == "[*]":
                values += [v.replace(" ", "") for v in values]
        if bang:
            # `${!ref}`: the value of the name each value of `ref` names.
            targets = [v for v in values if _NAME_RE.fullmatch(v)]
            values = [x for t in targets for x in self.of(t)]
        values = list(dict.fromkeys(values))
        if not op:
            return values + [""]
        if op[:2] in (":-", ":=") or op[:1] in ("-", "="):
            word = op[2:] if op[0] == ":" else op[1:]
            given = self.text_variants(word, depth)
            if "=" in op[:2] and not bang and _NAME_RE.fullmatch(name):
                for v in given:
                    self.add(name, v)                   # `${X:=claude}` gives `X` the value too
            return list(dict.fromkeys(values + given + [""]))
        if op[:2] == ":+" or op[:1] == "+":
            word = op[2:] if op[0] == ":" else op[1:]
            return list(dict.fromkeys(self.text_variants(word, depth) + [""]))
        if op[:2] == ":?" or op[:1] == "?":
            return values + [""]
        if op[:1] == ":":
            out = self.substrings(values, op[1:])
            if index in ("[@]", "[*]") or name in ("@", "*"):
                # An array's or the positional parameters' elements, sliced (`${a[@]:2:1}`, `${@:3:1}`).
                out += self.substrings([" ".join(v.split()) for v in values], op[1:], words=True)
            return list(dict.fromkeys(out)) + [""]
        if op[:1] in "#%":
            return self.trimmed(values, op, depth) + [""]
        if op[:1] == "/":
            return self.replaced(values, op[1:], depth) + [""]
        if op[:1] in "^,~":
            return self.cased(values, op) + [""]
        if op[:1] == "@":
            return self.transformed(values, op[1:]) + [""]
        return values + [""]

    def number(self, text: str) -> int | None:
        """A substring's offset or length, as bash's arithmetic reads it, where it is plain: digits, `+ - * / %`,
        parentheses, and names that hold one number."""
        text = text.strip()
        if not text or len(text) > 64 or not _ARITH_RE.match(text):
            return None

        def name(m):
            values = [v.strip() for v in self.of(m.group(0)) if re.fullmatch(r"\s*-?[0-9]+\s*", v)]
            return values[0] if len(set(values)) == 1 else "0" if not self.of(m.group(0)) else "x"
        made = re.sub(r"[A-Za-z_][A-Za-z0-9_]*", name, text)
        if "x" in made or "**" in made or not re.fullmatch(r"[0-9+\-*/%() \t]*", made):
            return None
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")         # `1(2)` warns before it fails
                value = eval(made.replace("/", "//"), {"__builtins__": {}}, {})    # digits and operators only
        except Exception:
            return None
        return value if isinstance(value, int) and abs(value) < 1 << 31 else None

    def substrings(self, values: list, spec: str, words: bool = False) -> list:
        if words:
            # Each value's words sliced, then joined again; `${@:N}` counts from 1, as `$0` is the script.
            made = []
            for v in values:
                parts = v.split()
                start_end = _split_offset(spec)
                start = self.number(start_end[0])
                length = self.number(start_end[1]) if len(start_end) > 1 else None
                if start is None:
                    made += [" ".join(parts[k:]) for k in range(min(len(parts), VARIANTS))]
                    continue
                for first in {start, start - 1}:
                    s0 = first if first >= 0 else max(0, len(parts) + first)
                    made.append(" ".join(parts[s0:s0 + length] if length is not None and length >= 0 else parts[s0:]))
            return made
        pieces = _split_offset(spec)
        start = self.number(pieces[0])
        length = self.number(pieces[1]) if len(pieces) > 1 else None
        if start is None or (len(pieces) > 1 and length is None):
            # An offset or length the checker does not work out: each piece the value starts or ends with.
            out: list = []
            for v in values:
                out += [v[k:] for k in range(min(len(v), VARIANTS))] + [v[:k] for k in range(1, min(len(v), VARIANTS))]
            return list(dict.fromkeys(out))
        out = []
        for v in values:
            s = start if start >= 0 else max(0, len(v) + start)
            if length is None:
                out.append(v[s:])
            elif length >= 0:
                out.append(v[s:s + length])
            else:
                out.append(v[s:len(v) + length])
        return out

    def match(self, piece: str, pattern: str) -> bool:
        self.matches += 1
        if self.matches > _MATCHES:
            raise _Unread
        return fnmatch.fnmatchcase(piece, pattern)

    def trimmed(self, values: list, op: str, depth: int) -> list:
        longest = op[:2] in ("##", "%%")
        side = op[0]
        pattern_text = op[2:] if longest else op[1:]
        out = list(values)
        for pattern in self.text_variants(pattern_text, depth):
            literal = not any(ch in pattern for ch in "*?[")
            glob = _glob(pattern)
            for v in values:
                if literal:
                    if side == "#" and v.startswith(pattern):
                        out.append(v[len(pattern):])
                    elif side == "%" and v.endswith(pattern):
                        out.append(v[:len(v) - len(pattern)])
                    continue
                if len(v) > _PATTERN_VALUE:
                    # A long value: the longest match, by a regular expression (`fnmatch.translate`), on either side.
                    rx = _glob_rx(glob)
                    if side == "#":
                        m = re.match(rx, v)
                        if m is not None:
                            out.append(v[m.end():])
                    else:
                        cut = _last_suffix(rx, v)
                        if cut is not None:
                            out.append(v[:cut])
                    continue
                cuts = range(len(v), -1, -1) if longest else range(len(v) + 1)
                for k in cuts:
                    piece = v[:k] if side == "#" else v[len(v) - k:]
                    if self.match(piece, glob):
                        out.append(v[k:] if side == "#" else v[:len(v) - k])
                        break
        return list(dict.fromkeys(out))

    def replaced(self, values: list, spec: str, depth: int) -> list:
        every = spec.startswith("/")
        anchor = spec[:1] if spec[:1] in "#%" else ""
        if every or anchor:
            spec = spec[1:]
        pattern_text, _, replacement_text = spec.partition("/")
        out = list(values)
        for pattern in self.text_variants(pattern_text, depth):
            literal = not any(ch in pattern for ch in "*?[")
            glob = _glob(pattern)
            for replacement in self.text_variants(replacement_text, depth):
                for v in values:
                    if anchor == "#" and not pattern:
                        out.append(replacement + v)
                    elif anchor == "%" and not pattern:
                        out.append(v + replacement)
                    elif not pattern:
                        continue
                    elif literal:
                        if anchor == "#":
                            out.append(replacement + v[len(pattern):] if v.startswith(pattern) else v)
                        elif anchor == "%":
                            out.append(v[:len(v) - len(pattern)] + replacement if v.endswith(pattern) else v)
                        else:
                            out.append(v.replace(pattern, replacement, -1 if every else 1))
                    elif len(v) <= _REPLACE_VALUE:
                        out.append(self.replace(v, glob, replacement, every, anchor))
                    else:
                        # A long value: the longest match at each place, by a regular expression.
                        rx = _glob_rx(glob)
                        if anchor == "#":
                            m = re.match(rx, v)
                            out.append(replacement + v[m.end():] if m else v)
                        elif anchor == "%":
                            cut = _last_suffix(rx, v)
                            out.append(v[:cut] + replacement if cut is not None else v)
                        else:
                            out.append(re.sub(rx, lambda _m: replacement, v, count=0 if every else 1))
                    if len(out) > VARIANTS * 4:
                        return list(dict.fromkeys(out))
        return list(dict.fromkeys(out))

    def replace(self, value: str, pattern: str, replacement: str, every: bool, anchor: str) -> str:
        """`${value/pattern/replacement}` with a glob, the longest match at each place, as bash does."""
        n = len(value)
        if anchor == "#":
            for k in range(n, -1, -1):
                if self.match(value[:k], pattern):
                    return replacement + value[k:]
            return value
        if anchor == "%":
            for k in range(n + 1):
                if self.match(value[k:], pattern):
                    return value[:k] + replacement
            return value
        out, i = [], 0
        while i <= n:
            hit = None
            for k in range(n, i, -1):
                if self.match(value[i:k], pattern):
                    hit = k
                    break
            if hit is None:
                if i < n:
                    out.append(value[i])
                i += 1
                continue
            out.append(replacement)
            i = hit
            if not every:
                out.append(value[i:])
                return "".join(out)
        return "".join(out)

    @staticmethod
    def cased(values: list, op: str) -> list:
        out = []
        for v in values:
            if op[:2] == "^^":
                out.append(v.upper())
            elif op[:1] == "^":
                out.append(v[:1].upper() + v[1:])
            elif op[:2] == ",,":
                out.append(v.lower())
            elif op[:1] == ",":
                out.append(v[:1].lower() + v[1:])
            elif op[:2] == "~~":
                out.append(v.swapcase())
            else:
                out.append(v[:1].swapcase() + v[1:])
        # With a pattern after the operator only the letters it matches change, so the value as it is counts too.
        return out + (list(values) if op.lstrip("^,~") else [])

    @staticmethod
    def transformed(values: list, op: str) -> list:
        out = []
        for v in values:
            if op == "L":
                out.append(v.lower())
            elif op == "U":
                out.append(v.upper())
            elif op == "u":
                out.append(v[:1].upper() + v[1:])
            elif op == "E":
                out.append(af._ansi_c(v))
            else:
                out.append(v)
        return out

    # ---------------------------------------------------------------------------------- what is printed
    def output(self, inner: str, depth: int) -> list:
        """What a command substitution may give: what its `echo`, `printf` and `cat` of a heredoc or here-string
        print, in order, with trailing new lines taken off; and nothing, where it runs any other command."""
        if depth >= MAX_DEPTH:
            raise _Unread
        outs = [""]
        other = False
        for command in self.commands(inner):
            printed = self.printed(command, depth)
            if printed is None:
                other = True
                continue
            outs = list(dict.fromkeys(o + p for o in outs for p in printed))[:VARIANTS]
        outs = [self.spend(o.rstrip("\n")) for o in outs]
        if other:
            outs.append("")
        return list(dict.fromkeys(outs))

    def printed(self, command, depth: int) -> list | None:
        """What one command prints, where it is `echo`, `printf`, `cat` of its input or a command that prints
        nothing; None for any other."""
        words = _command_words(command)
        if not words:
            return None
        at = _name_at(words)
        first = words[at].text.rsplit("/", 1)[-1] if not words[at].computed else ""
        if first == "echo":
            args = words[at + 1:]
            decode, newline = False, True
            while args and re.fullmatch(r"-[neE]+", args[0].text):
                decode = decode or "e" in args[0].text
                newline = newline and "n" not in args[0].text
                args = args[1:]
            made = " ".join(" ".join(self.variants(w, depth + 1)) for w in args)
            if decode:
                made = _echo_escapes(made)
            return [made + ("\n" if newline else "")]
        if first == "printf":
            return self.printf(words[at + 1:], depth + 1)
        if first == "cat" and len(words) == at + 1:
            return [command.stdin[-1][1] + "\n"] if command.stdin else None
        if first in (":", "true", "false"):
            return [""]
        rest = [w for w in words[at + 1:] if not w.text.startswith("-")]
        if rest and (first in ("which", "realpath", "readlink", "basename") or (
                first in ("command", "type") and any(w.text in ("-v", "-p", "-P") for w in words[at + 1:]))):
            # `$(command -v claude)`, `$(which claude)`: the program's path, which names it.
            return [" ".join(v for w in rest for v in self.variants(w, depth + 1))]
        return None

    def printf(self, words: list, depth: int) -> list:
        """What `printf FORMAT ARGS` prints: the format used again until the words are all used; `%s`, `%q`, `%c`
        (its first character), `%b` (with echo's escapes) and a precision (`%.6s`, `%.*s`) read; every other
        conversion given its word."""
        if not words:
            return [""]
        formats = self.variants(words[0], depth)
        args = [" ".join(self.variants(w, depth)) for w in words[1:]]
        out = []
        conversion = re.compile(r"%([-+ #0]*)(\*|[0-9]*)(?:\.(\*|[0-9]*))?([a-zA-Z%])")
        for fmt in formats[:VARIANTS]:
            fmt = _echo_escapes(fmt)
            takes = [m for m in conversion.finditer(fmt) if m.group(4) != "%"]
            rest = list(args)
            text = ""
            for _round in range(len(args) + 1):
                def one(m, rest=rest):
                    _flags, width, precision, kind = m.groups()
                    if kind == "%":
                        return "%"
                    if width == "*" and rest:
                        rest.pop(0)
                    if precision == "*":
                        precision = rest.pop(0) if rest else ""
                    value = rest.pop(0) if rest else ""
                    if kind == "b":
                        value = _echo_escapes(value)
                    elif kind == "c":
                        value = value[:1]
                    if precision and precision.lstrip("-").isdigit() and kind in "sbq":
                        value = value[:max(0, int(precision))]
                    return value
                text += conversion.sub(one, fmt)
                if not rest or not takes:
                    break
            out.append(self.spend(text))
        return out


def _split_offset(spec: str) -> list:
    """`${x:OFFSET:LENGTH}`'s two parts, a `:` inside parentheses kept (`${x:(-6)}`)."""
    depth = 0
    for i, ch in enumerate(spec):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == ":" and depth == 0:
            return [spec[:i], spec[i + 1:]]
    return [spec]


def _echo_escapes(text: str) -> str:
    """`echo -e`'s and `printf %b`'s escapes: `\\0NNN` and `\\NNN` octal, `\\xHH`, `\\uHHHH`, `\\c` ending the output,
    and `$'...'`'s others."""
    cut = re.search(r"(?<!\\)(?:\\\\)*\\c", text)
    if cut:
        text = text[:cut.end() - 2]
    text = re.sub(r"\\0([0-7]{1,3})", lambda m: chr(int(m.group(1), 8) & 0xFF), text)
    return af._ansi_c(text)


# Commands whose words are data: a line made of one is not read for an agent (`echo "use $T -p"`, `gh issue edit
# --add-label "$LABEL" -p x`), unless it runs what follows (`find -exec`, `git -c alias...` is read by the base).
_DATA = af._DATA_COMMANDS - {"find", "for", "select", "in", "do", "then", "else", "elif", "while", "until", "if",
                             "function", "{", "}", "!", "npm", "pnpm", "yarn", "uv", "poetry", "go", "cargo", "make",
                             "dotnet", "conda", "mamba", "pipenv", "hatch", "pdm", "corepack", "gem"}


def _quiet(name: str, after: str) -> bool:
    """Whether a command named `name` (a text the reading made) only handles data, so that its line is not read for
    an agent: `echo`, `printf`, `gh`, `git`, `curl`, `jq` and the like (`agent_flags._DATA_COMMANDS`, without the
    package managers and builders, which run what they are given)."""
    base = name.split(" ", 1)[0].rsplit("/", 1)[-1]
    return base in _DATA


def _nested(text: str, shown: str) -> bool:
    """Whether a word bash made may be a script of its own: it holds white space, or bash's syntax that its own
    lexing did not already read (a single-quoted `'$x'`, a word made by an expansion)."""
    if not text or text == shown:
        return False            # read as written already (a process substitution's `<(...)` is one word)
    return any(ch.isspace() for ch in text) or any(ch in _SYNTAX for ch in text)


def _glob_rx(glob: str) -> str:
    """A glob as an unanchored regular expression (what `fnmatch.translate` makes, without its `\\Z`)."""
    rx = fnmatch.translate(glob)
    return rx[:-2] if rx.endswith("\\Z") else rx


def _last_suffix(rx: str, value: str) -> int | None:
    """Where the longest suffix of `value` that `rx` matches whole begins, or None; tried at no more than
    `VARIANTS` places from the start (a long value is matched once per place)."""
    whole = re.compile(f"(?:{rx})\\Z", re.S)
    for k in range(min(len(value) + 1, VARIANTS)):
        if whole.match(value, k):
            return k
    return None


def _glob(pattern: str) -> str:
    """A bash glob as `fnmatch` reads one: `[^...]` is `[!...]`, and POSIX classes (`[[:digit:]]`) are ranges."""
    pattern = re.sub(r"\[:([a-z]+):\]", lambda m: _POSIX_CLASSES.get(m.group(1), m.group(0)), pattern)
    return pattern.replace("[^", "[!")


def _braces(word: str) -> list:
    """Bash's brace expansion of a word as written (a brace in quotes or after `\\` does not count, `${` is no
    brace), at most `VARIANTS` words: past that, each group is given each of its alternatives with every other group
    given its first, so that the count is the sum, not the product. A range that would make more than `VARIANTS`
    words is left as written (a range of numbers or letters makes no name)."""
    pieces = _brace_pieces(word, 0)
    if pieces is None:
        return [word]
    groups = [p for p in pieces if isinstance(p, list)]
    total = 1
    for g in groups:
        total *= len(g)
        if total > VARIANTS:
            break
    if total <= VARIANTS:
        out = [""]
        for p in pieces:
            out = [o + a for o in out for a in (p if isinstance(p, list) else [p])]
        return list(dict.fromkeys(out))
    firsts = [g[0] for g in groups]
    made: dict = {}
    for at, g in enumerate(groups):
        for alt in g:
            pick = iter(firsts[:at] + [alt] + firsts[at + 1:])
            made["".join(next(pick) if isinstance(p, list) else p for p in pieces)] = None
    return list(made)


def _brace_pieces(word: str, depth: int):
    """A word as literal pieces (text) and brace groups (a list of the texts each alternative expands to, itself
    expanded); None where it has no group bash expands. Read in one pass, without recursion for a group after a
    group; a group inside a group is read to 16 deep."""
    if depth > 16 or len(word) > _BRACE_WORD:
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
                    expanded += _expanded(_brace_pieces(alt, depth + 1), alt)
                    if len(expanded) > VARIANTS:
                        expanded = expanded[:VARIANTS]
                        break
                pieces.append("".join(literal))
                literal = []
                pieces.append(list(dict.fromkeys(expanded)))
                found = True
                i = end
                continue
        literal.append(ch)
        i += 1
    pieces.append("".join(literal))
    return pieces if found else None


def _expanded(pieces, text: str) -> list:
    if pieces is None:
        return [text]
    out = [""]
    for p in pieces:
        out = [o + a for o in out for a in (p if isinstance(p, list) else [p])][:VARIANTS]
    return out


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
        if abs(hi - lo) // step_n + 1 > VARIANTS:
            return None
        rng = range(lo, hi + 1, step_n) if lo <= hi else range(lo, hi - 1, -step_n)
        return [str(x) for x in rng]
    if len(a) == 1 and len(b) == 1 and a.isalpha() and b.isalpha():
        lo, hi = ord(a), ord(b)
        if abs(hi - lo) // step_n + 1 > VARIANTS:
            return None
        rng = range(lo, hi + 1, step_n) if lo <= hi else range(lo, hi - 1, -step_n)
        return [chr(x) for x in rng]
    return None
