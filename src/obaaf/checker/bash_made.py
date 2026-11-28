"""What bash makes of a script's words, for the lanes (flagship slice 2d.31, #434 part 1).

The lanes find an agent by its command line (`Step.agent_text`, matched against the catalogue's `agent_commands`).
They read a script as written, with lines continued by a backslash joined by a space, with quotes taken out and with
backslashes taken out. Bash makes more of a word than that, so before this slice each of these ran `claude` and put
its job in no agent lane (`trusted (default)`, no agent rule): `cla\\<newline>ude -p x`, `cla$''ude -p x`,
`cla$""ude -p x`, `$'\\x63laude' -p x`, `cla${NOPE}ude -p x`, `cla$(:)ude -p x`, `{claude,-p,x}`, `x=claude; $x -p x`
and `"$(echo claude)" -p x`.

`made_lines` reads a script with the bash lexer OBAAF-GHA-026 uses (`agent_flags._Lexer`) and gives, for each command,
a line of the words bash may make of it: a line continued inside a word joined to it, quotes, `$'...'` and `$"..."`
read, each expansion replaced by each value it may have, and brace expansion done. It reads the widest way, as the
lanes do: what the checker cannot know is read as empty (an unset name, the output of a command other than `echo`,
`printf` or `cat` of a heredoc) and as every value the script itself gives it. A word bash may make in several ways
gives each of them, one after another, separated by spaces, which the agent patterns read past. A text that is a
script of its own (a command substitution, a quoted word, `eval`'s words, a heredoc) is read the same way, nested.

What the values put in make is bounded as the lanes' `env` put-in is (D-137, `PutInBudget`), and a word is made in at
most `VARIANTS` ways; past either the second value of `made_lines` says so, and the step is an error of its file
(`Step.env_put_in_why`). What is still not read: a name a command computes from data (`base64 -d`, `rev`, `tr`), a
value an earlier step writes to `GITHUB_ENV`, and what a program the script runs prints.
"""

from __future__ import annotations

import fnmatch
import re

from obaaf.checker import agent_flags as af
from obaaf.checker.workflow import ENV_PUT_IN_EXTRA, ENV_PUT_IN_TIMES, PutInBudget

# The most texts one word may be made into, and the most values one name may hold, before the reading stops.
VARIANTS = 64
# How deep scripts inside scripts are read (a command substitution, a quoted command line, `eval`, a heredoc).
MAX_DEPTH = 4
# The longest value a glob (`${x#p*}`) is matched against at each length, and (`${x/p*/r}`) at each place.
_PATTERN_VALUE = 4096
_REPLACE_VALUE = 256
# How many characters of words one reading may make: this, and `_ROOM_TIMES` for each character of the script.
_ROOM = 2_000_000
_ROOM_TIMES = 16
_GLOB_CHARS = frozenset("*?[")
_FUNCTION_RE = re.compile(r"(?:^|[;&|(){}\s])(?:function\s+([^\s();&|<>]+)|([A-Za-z_][\w.:-]*)\s*\(\s*\))")

UNREAD = ("the words bash makes of its script, with the values it gives its own names put in, make a text longer "
          f"than the checker reads (a value put in more than {ENV_PUT_IN_TIMES} times, and those times come to more "
          f"than {ENV_PUT_IN_EXTRA:,} characters; {_ROOM_TIMES} times the script's length and {_ROOM:,} characters "
          f"more; or a brace that makes more than {VARIANTS} words)")

_HOLE = af._HOLE
_MAY_MAKE_RE = re.compile(r"[$`{]|\\\r?\n|expand_aliases")
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ASSIGN_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(\[[^\]]*\])?(\+?)=(.*)\Z", re.S)
_DECLARERS = frozenset({"export", "local", "declare", "typeset", "readonly"})
_PARAM_RE = re.compile(r"(!?)([A-Za-z_][A-Za-z0-9_]*|[0-9]+|[@*#?$!-])(\[[^\]]*\])?(.*)\Z", re.S)
_INT_RE = re.compile(r"\s*(-?\s*[0-9]+)\s*\Z")
_BRACE_RANGE_RE = re.compile(r"(-?[0-9]+|[A-Za-z])\.\.(-?[0-9]+|[A-Za-z])(?:\.\.(-?[0-9]+))?\Z")
_SYNTAX = frozenset("$'\"\\{`")
_KEPT = 4096
_MADE: dict = {}


class _Unread(Exception):
    """The values put in, or the ways a word may be made, went past what the checker reads."""


def made_lines(text: str) -> tuple:
    """(lines, why): a line for each command of `text`, read as bash, of the words bash may make of it (see the
    module's docstring), and nested scripts' lines after; `why` is None, or `UNREAD` where the reading stopped at its
    bound (the lines made until then are given). Nothing where the text has none of `$`, a backquote, `{` or a line
    continued by a backslash, which the lanes' other readings read as bash does. Kept by text."""
    if not text or not _MAY_MAKE_RE.search(text):
        return (), None
    out = _MADE.get(text)
    if out is not None:
        return out
    reader = _Reader()
    reader.room = _ROOM + _ROOM_TIMES * len(text)
    why = None
    try:
        # The table of values is filled twice, so that a name a nested script or a later line sets is known
        # where an earlier one uses it; then the lines are made with it.
        for _ in range(2):
            reader.collect(text, 0)
        reader.lines_of(text, 0)
    except _Unread:
        why = UNREAD
    lines = tuple(dict.fromkeys(line for line in reader.lines if line.strip()))
    out = (lines, why)
    if len(_MADE) >= _KEPT:
        _MADE.clear()
    _MADE[text] = out
    return out


def _clean(text: str) -> str:
    # The lexer's own marks, written in a script, are no part of a name bash makes (it reads them as characters).
    return text.replace(af._EXPR, "�").replace(_HOLE, "�")


def _base(word: str) -> str:
    return word.rsplit("/", 1)[-1]


class _Reader:
    def __init__(self) -> None:
        self.values: dict = {}          # name -> [value, ...], every value the script may give it
        self.links: dict = {}           # `declare -n ref=name`: ref -> {name, ...}
        self.positional: list = []      # `set -- a b`, and the words a function of the script is called with
        self.functions: set = set()
        self.aliases: dict = {}
        self.expand_aliases = False
        self.budget = PutInBudget()
        self.size = 0                   # the characters of the words made so far
        self.room = 0                   # how many it may make: set by `made_lines` from the text's length
        self.lines: list = []
        self._lexed: dict = {}

    # ------------------------------------------------------------------------------------------ lexing
    def commands(self, text: str) -> list:
        text = _clean(text)
        got = self._lexed.get(text)
        if got is None:
            lexer = af._Lexer(text, {})
            got = lexer.commands()
            if len(self._lexed) < 1024:
                self._lexed[text] = got
        return got

    # --------------------------------------------------------------------------------- the names' values
    def add(self, name: str, value: str) -> None:
        values = self.values.setdefault(name, [])
        if value in values:
            return
        if len(values) >= VARIANTS:
            # Past `VARIANTS` values (`for f in` a long list), the others are kept as one value, joined by spaces:
            # a command line made with it still holds each of them as a word.
            if value not in values[-1].split(" "):
                values[-1] = values[-1] + " " + value
            return
        values.append(value)

    def of(self, name: str, seen: frozenset = frozenset()) -> list:
        values = list(self.values.get(name, ()))
        for target in self.links.get(name, ()):
            if target not in seen:
                values += [v for v in self.of(target, seen | {name}) if v not in values]
        return values

    def collect(self, text: str, depth: int) -> None:
        """Every value the script gives a name: `NAME=value` (and `+=`), after `export`, `local`, `declare`,
        `typeset` or `readonly` (`-n` makes a name another's), an array's words (`a=(...)`), a `for` or `select`
        loop's words, `read` from a heredoc or here-string, `printf -v`, `set --`, the words a function of the
        script is called with, and `alias` where the script turns `expand_aliases` on. Nested scripts too."""
        if depth > MAX_DEPTH:
            return
        if "expand_aliases" in text:
            self.expand_aliases = True
        for m in _FUNCTION_RE.finditer(text):
            self.functions.add(m.group(1) or m.group(2))
        commands = self.commands(text)
        array_for: str | None = None
        for n, command in enumerate(commands):
            words = [w for w in command.words if not w.redirect]
            texts = [w.text for w in words]
            if array_for is not None:
                for w in words:
                    for v in self.variants(w, depth):
                        self.add(array_for, v)
                self.add(array_for, " ".join(" ".join(self.variants(w, depth)) for w in words))
                array_for = None
            if not words:
                continue
            first = texts[0] if not words[0].computed else ""
            if first in ("for", "select") and len(words) > 2 and texts[1] and _NAME_RE.fullmatch(texts[1]):
                rest = words[3:] if texts[2] == "in" else []
                for w in rest:
                    for v in self.variants(w, depth):
                        for piece in v.split() or [v]:
                            self.add(texts[1], piece)
                continue
            if first == "set":
                # Its options first (`set -eu`, `set -o pipefail`); after `--`, or from the first other word on,
                # the words are the positional parameters.
                at = 1
                while at < len(words) and words[at].text.startswith(("-", "+")) and words[at].text != "--":
                    at += 2 if words[at].text in ("-o", "+o") else 1
                if at < len(words) and words[at].text == "--":
                    at += 1
                args = words[at:]
                if args:
                    self.positional.append(" ".join(" ".join(self.variants(w, depth)) for w in args))
                continue
            if first == "read" and command.stdin:
                names = [t for t, w in zip(texts[1:], words[1:]) if _NAME_RE.fullmatch(t) and not w.computed]
                body = command.stdin[-1][1]
                for name in names or ["REPLY"]:
                    self.add(name, body)
                    for piece in body.split()[:VARIANTS]:
                        self.add(name, piece)
                continue
            if first == "printf" and len(texts) > 2 and texts[1] == "-v" and _NAME_RE.fullmatch(texts[2]):
                for out in self.printf(words[3:], depth):
                    self.add(texts[2], out)
                continue
            if first == "alias":
                for w in words[1:]:
                    m = _ASSIGN_RE.match(w.text.replace(_HOLE, ""))
                    if m:
                        self.aliases[m.group(1)] = m.group(4)
                continue
            if n + 1 < len(commands) and command.ended_by == "(" and texts[-1:] and texts[-1].endswith("=") and \
                    len(words) >= 1 and words[-1].text == texts[-1]:
                m = _ASSIGN_RE.match(texts[-1])
                if m:
                    array_for = m.group(1)          # `a=(claude -p x)`: the next command holds its words
            declaring = first in _DECLARERS
            nameref = declaring and any(t.startswith("-") and "n" in t for t in texts[1:] if not t.startswith("--"))
            at = 1 if declaring else 0
            while at < len(words):
                w = words[at]
                if declaring and w.text.startswith(("-", "+")):
                    at += 1
                    continue
                m = _ASSIGN_RE.match(w.text)
                if not m or not w.text.startswith(m.group(1)):
                    break
                name, plus = m.group(1), m.group(3)
                # The value as the lexer read it, its expansions marked: bash does no brace expansion there.
                made = self.hole_variants(m.group(4), depth)
                if nameref:
                    for v in made:
                        if _NAME_RE.fullmatch(v):
                            self.links.setdefault(name, set()).add(v)
                elif plus:
                    for before in self.of(name) or [""]:
                        for v in made:
                            self.add(name, before + v)
                else:
                    for v in made:
                        self.add(name, v)
                at += 1
            # The words a function of the script is called with, for `$1` and `$@`.
            if first and first in self.functions and len(words) > 1:
                self.positional.append(" ".join(" ".join(self.variants(w, depth)) for w in words[1:]))
            for w in words:
                for inner in w.inner:
                    self.collect(inner, depth + 1)
                if depth < MAX_DEPTH:
                    for v in self.variants(w, depth):
                        if _nested(v):
                            self.collect(v, depth + 1)
            if first == "eval" and len(words) > 1:
                self.collect(" ".join(" ".join(self.variants(w, depth)) for w in words[1:]), depth + 1)
            for _kind, body, _literal in command.stdin:
                self.collect(body, depth + 1)

    # ---------------------------------------------------------------------------------------- the lines
    def lines_of(self, text: str, depth: int) -> None:
        if depth > MAX_DEPTH:
            return
        for command in self.commands(text):
            words = [w for w in command.words if not w.redirect]
            if not words:
                for _kind, body, _literal in command.stdin:
                    self.lines_of(body, depth + 1)
                continue
            made = [self.variants(w, depth) for w in words]
            parts = [" ".join(v) for v in made]
            first = words[0].text if not words[0].computed else ""
            if self.expand_aliases and first in self.aliases:
                parts[0] = self.aliases[first] + " " + parts[0]
            self.lines.append(" ".join(parts))
            for w, variants in zip(words, made):
                for inner in w.inner:
                    self.lines_of(inner, depth + 1)
                for v in variants:
                    if _nested(v):
                        self.lines_of(v, depth + 1)
            if first == "eval" and len(words) > 1:
                self.lines_of(" ".join(parts[1:]), depth + 1)
            for _kind, body, _literal in command.stdin:
                self.lines_of(body, depth + 1)

    # ---------------------------------------------------------------------------------------- the words
    def variants(self, w, depth: int) -> list:
        """The texts bash may make of a lexed word: each expansion replaced by each value it may have, then its
        braces expanded."""
        out = self.hole_variants(w.text, depth)
        if w.brace:
            expanded: list = []
            for v in out:
                for piece in _braces(v):
                    if piece not in expanded:
                        expanded.append(piece)
                if len(expanded) > VARIANTS:
                    raise _Unread
            out = [" ".join(expanded)] if expanded else out
        return out

    def hole_variants(self, text: str, depth: int) -> list:
        if _HOLE not in text:
            return [text.replace(af._EXPR, "")]
        parts = text.split(_HOLE)
        literals = parts[0::2]
        holes = [self.expansion(part, depth) for part in parts[1::2]]
        for values in holes:
            for v in values:
                if not self.budget.take(v):
                    raise _Unread
        total = 1
        for values in holes:
            total *= max(1, len(values))
            if total > VARIANTS:
                break
        if total <= VARIANTS:
            out = [""]
            for literal, values in zip(literals, holes + [[""]]):
                out = list(dict.fromkeys(o + literal + v for o in out for v in values))
        else:
            # More ways than `VARIANTS`: each expansion is given each of its values with every other expansion
            # given its first, so that the count is the sum of the values, not their product.
            first = [values[0] if values else "" for values in holes]
            out = []
            for at, values in enumerate(holes):
                for v in values:
                    pick = first[:at] + [v] + first[at + 1:]
                    made = "".join(lit + val for lit, val in zip(literals, pick + [""]))
                    if made not in out:
                        out.append(made)
        out = [o.replace(af._EXPR, "") for o in out]
        self.size += sum(len(o) for o in out)
        if self.size > self.room:
            raise _Unread
        return out

    def text_variants(self, text: str, depth: int) -> list:
        """What bash makes of a text read as one word (an assignment's value, a default after `:-`): its words'
        variants, the words joined by a space."""
        if not text:
            return [""]
        if depth > MAX_DEPTH:
            return [""]
        if not any(ch in text for ch in "$`'\"\\{"):
            return [text]
        out: list = []
        for command in self.commands(text):
            for w in command.words:
                for v in self.variants(w, depth + 1):
                    if v not in out:
                        out.append(v)
        if len(out) > VARIANTS:
            raise _Unread
        return out or [""]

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
        if name == "0":
            values = []                                 # the script's own path
        elif name.isdigit() or name in ("@", "*"):
            values = list(self.positional) if name in ("@", "*") else [
                p.split()[int(name) - 1] for p in self.positional if 0 < int(name) <= len(p.split())]
        elif name in "#?$!-":
            values = ["0"]
        else:
            values = self.of(name)
            if index and index not in ("[@]", "[*]", "[0]"):
                values = [piece for v in values for piece in [v, *v.split()]]
        if bang:
            # `${!ref}`: the value of the name each value of `ref` names (`${!prefix*}` names names: none here).
            targets = [v for v in values if _NAME_RE.fullmatch(v)]
            values = [x for t in targets for x in self.of(t)]
        values = list(dict.fromkeys(values))
        if not op:
            return values + [""]
        if op[:2] in (":-", ":=") or op[:1] in ("-", "="):
            word = op[2:] if op[0] == ":" else op[1:]
            return list(dict.fromkeys(values + self.text_variants(word, depth) + [""]))
        if op[:2] == ":+" or op[:1] == "+":
            word = op[2:] if op[0] == ":" else op[1:]
            return list(dict.fromkeys(self.text_variants(word, depth) + [""]))
        if op[:2] == ":?" or op[:1] == "?":
            return values + [""]
        if op[:1] == ":":
            return self.substrings(values, op[1:]) + [""]
        if op[:1] in "#%":
            return self.trimmed(values, op, depth) + [""]
        if op[:1] == "/":
            return self.replaced(values, op[1:], depth) + [""]
        if op[:1] in "^,~":
            return self.cased(values, op) + [""]
        if op[:1] == "@":
            return self.transformed(values, op[1:]) + [""]
        return values + [""]

    def substrings(self, values: list, spec: str) -> list:
        pieces = spec.split(":", 1)
        offsets = [_INT_RE.match(p) for p in pieces]
        if not all(offsets):
            return values                               # an offset the checker does not work out: as written
        start = int(offsets[0].group(1).replace(" ", ""))
        length = int(offsets[1].group(1).replace(" ", "")) if len(pieces) > 1 else None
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

    def pattern_variants(self, text: str, depth: int) -> list:
        return self.text_variants(text, depth) if text else [""]

    def trimmed(self, values: list, op: str, depth: int) -> list:
        longest = op[:2] in ("##", "%%")
        side = op[0]
        pattern_text = op[2:] if longest else op[1:]
        out = list(values)
        for pattern in self.pattern_variants(pattern_text, depth):
            for v in values:
                if not _GLOB_CHARS & set(pattern):
                    if side == "#" and v.startswith(pattern):
                        out.append(v[len(pattern):])
                    elif side == "%" and v.endswith(pattern):
                        out.append(v[:len(v) - len(pattern)])
                    continue
                if len(v) > _PATTERN_VALUE:
                    continue
                cuts = range(len(v), -1, -1) if longest else range(len(v) + 1)
                for k in cuts:
                    piece = v[:k] if side == "#" else v[len(v) - k:]
                    if fnmatch.fnmatchcase(piece, pattern):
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
        for pattern in self.pattern_variants(pattern_text, depth):
            if not pattern:
                continue
            for replacement in self.text_variants(replacement_text, depth):
                for v in values:
                    if not _GLOB_CHARS & set(pattern):
                        if anchor == "#":
                            out.append(replacement + v[len(pattern):] if v.startswith(pattern) else v)
                        elif anchor == "%":
                            out.append(v[:len(v) - len(pattern)] + replacement if v.endswith(pattern) else v)
                        else:
                            out.append(v.replace(pattern, replacement, -1 if every else 1))
                        continue
                    if len(v) > _REPLACE_VALUE:
                        continue
                    out.append(_replace(v, pattern, replacement, every, anchor))
        return list(dict.fromkeys(out))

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
        return out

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

    def output(self, inner: str, depth: int) -> list:
        """What a command substitution may give: what its `echo`, `printf` and `cat` of a heredoc or here-string
        print, in order, with trailing new lines taken off; and nothing, where it runs any other command."""
        if depth >= MAX_DEPTH:
            return [""]
        outs = [""]
        other = False
        for command in self.commands(inner):
            words = [w for w in command.words if not w.redirect]
            if not words:
                continue
            first = words[0].text if not words[0].computed else ""
            printed: list | None = None
            if first == "echo":
                args = words[1:]
                decode = False
                while args and re.fullmatch(r"-[neE]+", args[0].text):
                    decode = decode or "e" in args[0].text
                    args = args[1:]
                made = [" ".join(self.variants(w, depth + 1)) for w in args]
                printed = [af._ansi_c(" ".join(made)) if decode else " ".join(made)]
                printed = [p + "\n" for p in printed]
            elif first == "printf":
                printed = self.printf(words[1:], depth + 1)
            elif first == "cat" and len(words) == 1 and command.stdin:
                printed = [command.stdin[-1][1] + "\n"]
            elif first in (":", "true", "false") or first.startswith(("export", "local")):
                printed = [""]
            if printed is None:
                other = True
                continue
            outs = [o + p for o in outs for p in printed]
            if len(outs) > VARIANTS:
                raise _Unread
        outs = [o.rstrip("\n") for o in outs]
        if other:
            outs.append("")
        return list(dict.fromkeys(outs))

    def printf(self, words: list, depth: int) -> list:
        """What `printf FORMAT ARGS` prints, the format used again until the words are all used, `%s` and `%b`
        given the next word and every other conversion given nothing."""
        if not words:
            return [""]
        formats = self.variants(words[0], depth)
        args = [" ".join(self.variants(w, depth)) for w in words[1:]]
        out = []
        for fmt in formats:
            fmt = af._ansi_c(fmt)
            convs = re.findall(r"%[-+ #0-9.]*[a-zA-Z%]", fmt)
            takes = [c for c in convs if c != "%%"]
            rest = list(args)
            text = ""
            while True:
                def one(m, rest=rest):
                    c = m.group(0)
                    if c == "%%":
                        return "%"
                    value = rest.pop(0) if rest else ""
                    if c.endswith("b"):
                        return af._ansi_c(value)
                    return value if c.endswith(("s", "q")) else ""
                text += re.sub(r"%[-+ #0-9.]*[a-zA-Z%]", one, fmt)
                if not rest or not takes:
                    break
            out.append(text)
        return out


def _nested(text: str) -> bool:
    """Whether a word bash made may be a script of its own: it holds white space or bash's syntax."""
    return bool(text) and (any(ch.isspace() for ch in text) or any(ch in _SYNTAX for ch in text))


def _replace(value: str, pattern: str, replacement: str, every: bool, anchor: str) -> str:
    """`${value/pattern/replacement}` with a glob `pattern`, the longest match at each place, as bash does."""
    n = len(value)
    if anchor == "#":
        for k in range(n, -1, -1):
            if fnmatch.fnmatchcase(value[:k], pattern):
                return replacement + value[k:]
        return value
    if anchor == "%":
        for k in range(n + 1):
            if fnmatch.fnmatchcase(value[k:], pattern):
                return value[:k] + replacement
        return value
    out, i = [], 0
    while i <= n:
        hit = None
        for k in range(n, i - 1, -1):
            if k > i and fnmatch.fnmatchcase(value[i:k], pattern):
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


def _braces(word: str) -> list:
    """Bash's brace expansion of a word (`a{b,c}d` is `abd acd`, `{1..3}`, nested groups), at most `VARIANTS`
    words; a range that would make more is left as written (a range of numbers or letters makes no name)."""
    i = _first_group(word)
    if i is None:
        return [word]
    start, end, alternatives = i
    out: list = []
    for alt in alternatives:
        for piece in _braces(word[:start] + alt + word[end:]):
            if piece not in out:
                out.append(piece)
            if len(out) > VARIANTS:
                raise _Unread
    return out


def _first_group(word: str):
    """(start, end, alternatives) of the first brace group bash expands in a word, or None."""
    depth, open_at = 0, None
    for i, ch in enumerate(word):
        if ch == "{" and not (i and word[i - 1] == "$"):
            if depth == 0:
                open_at = i
            depth += 1
        elif ch == "}" and depth:
            depth -= 1
            if depth == 0 and open_at is not None:
                body = word[open_at + 1:i]
                alternatives = _split_top(body)
                if len(alternatives) > 1:
                    return open_at, i + 1, alternatives
                m = _BRACE_RANGE_RE.match(body)
                if m:
                    made = _range(m)
                    if made is not None:
                        return open_at, i + 1, made
                open_at = None
    return None


def _split_top(body: str) -> list:
    parts, depth, last = [], 0, 0
    for i, ch in enumerate(body):
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(body[last:i])
            last = i + 1
    parts.append(body[last:])
    return parts


def _range(m) -> list | None:
    a, b, step = m.group(1), m.group(2), m.group(3)
    step_n = abs(int(step)) if step else 1
    step_n = step_n or 1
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
