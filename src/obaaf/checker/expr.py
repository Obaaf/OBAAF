"""Reading GitHub Actions expressions (the text inside `${{ }}`).

The rules ask two things of an expression: which secrets it can read, and whether it expands text
an outsider wrote. Matching patterns against the expression's text answers neither reliably: a
spelling the patterns did not expect is a way past the rule. Here the expression is split into
tokens and its context references are read from them. Where the reader cannot pin a reference
down it takes the wider reading: a reference to `secrets` that is not one literal name is every
secret, a wildcard or computed index matches any field, and an argument of a function is treated
as something the function may turn into text.

Nothing is evaluated, and nothing here has been checked against a run on GitHub. What the rules
built on this reader do not follow is listed in each rule's description (data/rules.yaml).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache

OPEN, CLOSE = "${{", "}}"
_ID = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_NUMBER = re.compile(r"[0-9][0-9A-Za-z_.]*")

# Kinds of path segment.
NAME, STAR, COMPUTED = "name", "star", "computed"


class TooComplex(ValueError):
    """Text the reader refuses rather than read slowly or wrongly: too many unfinished expression
    starts, or brackets and parentheses nested too deeply."""


_QUOTE_OR_CLOSE = re.compile(r"'|\}\}")


def bodies(text: str) -> list[str]:
    """The body of every `${{ }}` expression in a string.

    GitHub's runner ends an expression at the first `}}` that is not inside a single-quoted string,
    so `${{ format('}}{0}', secrets.KEY) }}` is one expression. A reader that stops at the first
    `}}` sees only `format('` and misses the secret. Both readings are returned (the second only
    where it differs), so a reference is found whichever one applies, and an expression with no
    end is read to the end of the text.
    """
    out: list[str] = []
    budget = 8 * len(text) + 65536       # an ordinary text needs about its own length
    start = text.find(OPEN)
    while start != -1:
        begin = start + len(OPEN)
        naive = text.find(CLOSE, begin)
        pos, in_string, end = begin, False, -1
        while True:
            match = _QUOTE_OR_CLOSE.search(text, pos)
            budget -= (match.end() if match else len(text)) - pos
            if match is None:
                break
            if match.group(0) == "'":
                in_string = not in_string      # '' inside a string toggles twice, as the runner does
                pos = match.end()
            elif in_string:
                pos = match.start() + 1
            else:
                end = match.start()
                break
        if budget < 0:
            raise TooComplex("too many unfinished ${{ expressions to read; the checker cannot tell what "
                             "this text expands")
        out.append(text[begin:end] if end != -1 else text[begin:])
        if naive != -1 and naive != end:
            out.append(text[begin:naive])
        # Continue after the shorter reading, so an expression that starts inside what the longer
        # reading took for a string is still read.
        nearest = min(p for p in (naive, end, len(text)) if p != -1)
        start = text.find(OPEN, max(nearest, begin))
    return out


def tokens(expr: str) -> list[tuple[str, str]]:
    """(kind, text) pairs: 'str', 'id', 'num' or 'op'. Whitespace is dropped. A string keeps its
    value without the quotes; a string with no closing quote runs to the end."""
    out: list[tuple[str, str]] = []
    i, n = 0, len(expr)
    while i < n:
        ch = expr[i]
        if ch.isspace():
            i += 1
        elif ch == "'":
            # Strings are single-quoted, with '' for a quote. A double quote is not valid in an
            # expression and is left as an operator, so `secrets["NAME"]` reads as a computed index.
            j, value = i + 1, []
            while j < n:
                if expr[j] == "'":
                    if j + 1 < n and expr[j + 1] == "'":
                        value.append("'")
                        j += 2
                        continue
                    break
                value.append(expr[j])
                j += 1
            out.append(("str", "".join(value)))
            i = j + 1
        elif (m := _ID.match(expr, i)):
            out.append(("id", m.group(0)))
            i = m.end()
        elif (m := _NUMBER.match(expr, i)):
            out.append(("num", m.group(0)))
            i = m.end()
        else:
            out.append(("op", ch))
            i += 1
    return out


@dataclass(frozen=True)
class Segment:
    kind: str            # NAME, STAR or COMPUTED
    value: str = ""      # the name as written, for NAME

    def shown(self) -> str:
        return self.value.lower() if self.kind == NAME else "*" if self.kind == STAR else "[...]"


@dataclass(frozen=True)
class Ref:
    """One context reference in an expression."""

    path: tuple            # of Segment
    extracted: bool = False   # an argument of a function call, which may turn an object into its text


# Deeper nesting of ( and [ than this is refused. Real expressions nest a handful of levels.
MAX_DEPTH = 64
# Segments kept per reference. The longest field the rules look for has six, and a reference longer
# than the field it is compared with never matches, so the rest can be dropped. Without the limit
# `(a || a || ...).b.b.b...` costs memory in proportion to its length squared.
MAX_SEGMENTS = 16


def _closers(toks: list) -> list[int]:
    """For each `(` or `[`, the index of the token that closes it, or len(toks) when nothing does."""
    close = [len(toks)] * len(toks)
    stack: list[int] = []
    for k, (kind, text) in enumerate(toks):
        if kind != "op":
            continue
        if text in "([":
            stack.append(k)
        elif text in ")]" and stack and toks[stack[-1]][1] == ("(" if text == ")" else "["):
            close[stack.pop()] = k
    return close


def _accessors(toks: list, close: list, j: int, hi: int, in_call: bool, depth: int, out: list,
               segments: list | None) -> int:
    """Read `.name`, `.*` and `[...]` from position j, adding them to `segments` (when given), and
    return the position after them. What a computed index itself reads is added to `out`."""
    while j < hi:
        if toks[j] == ("op", ".") and j + 1 < hi and toks[j + 1][0] == "id":
            segment = Segment(NAME, toks[j + 1][1])
            j += 2
        elif toks[j] == ("op", ".") and j + 1 < hi and toks[j + 1] == ("op", "*"):
            segment = Segment(STAR)
            j += 2
        elif toks[j] == ("op", "["):
            end = min(close[j], hi)
            if end - j == 2 and toks[j + 1][0] == "str":
                segment = Segment(NAME, toks[j + 1][1])
            else:
                segment = Segment(COMPUTED)
                _read(toks, close, j + 1, end, in_call, depth + 1, out)
            j = end + 1
        else:
            break
        if segments is not None and len(segments) < MAX_SEGMENTS:
            segments.append(segment)
    return j


def _read(toks: list, close: list, lo: int, hi: int, in_call: bool, depth: int, out: list) -> None:
    if depth > MAX_DEPTH:
        raise TooComplex("an expression is nested too deeply to read; the checker cannot tell what it expands")
    i = lo
    while i < hi:
        kind, text = toks[i]
        if kind == "id" and i + 1 < hi and toks[i + 1] == ("op", "("):
            # A function call. Its arguments are read as extracted: toJSON, join, format or a
            # function added later can turn an object into text. What follows the call (`.name`,
            # `[...]`) applies to the function's result, not to a context.
            end = min(close[i + 1], hi)
            _read(toks, close, i + 2, end, True, depth + 1, out)
            i = _accessors(toks, close, end + 1, hi, in_call, depth, out, None)
        elif (kind, text) == ("op", "("):
            # A group. `(github.event.issue).title` reads the same field as the plain spelling, and
            # `(a || b).title` reads it from either side, so what follows the group is added to each
            # reference inside it.
            end = min(close[i], hi)
            inner: list = []
            _read(toks, close, i + 1, end, in_call, depth + 1, inner)
            suffix: list = []
            i = _accessors(toks, close, end + 1, hi, in_call, depth, out, suffix)
            if suffix:
                added = tuple(suffix)
                inner = [r if r.extracted else Ref((r.path + added)[:MAX_SEGMENTS], False) for r in inner]
            out.extend(inner)
        elif kind == "id" and not (i > 0 and toks[i - 1] == ("op", ".")):
            segments = [Segment(NAME, text)]
            i = _accessors(toks, close, i + 1, hi, in_call, depth, out, segments)
            out.append(Ref(tuple(segments), in_call))
        else:
            i += 1


@lru_cache(maxsize=4096)
def refs(expr: str) -> tuple:
    """Every context reference in an expression. `github.event.issue.title`,
    `github['event'].issue.title`, `GITHUB.EVENT.ISSUE.TITLE` and `(github.event.issue).title` all
    give the same four names; `secrets.*` ends in a STAR and `secrets[format(...)]` in a COMPUTED
    segment. Raises TooComplex for an expression nested too deeply to read."""
    toks = tokens(expr)
    out: list = []
    _read(toks, _closers(toks), 0, len(toks), False, 0, out)
    return tuple(out)


def paths(expr: str) -> list[tuple]:
    return [ref.path for ref in refs(expr)]


# ------------------------------------------------------------------ the parts a value can hold
# Flagship slice 2d.37. `refs` gives every context an expression reads. Whether the expression's
# value can hold a context's text is a narrower question, and the rules that ask what text an
# expression expands (OBAAF-GHA-010, and what an `env`, matrix, input or output value holds for it
# and OBAAF-GHA-028) ask that one. GitHub's own expression implementation (actions/languageservices,
# `expressions/src/parser.ts` and `evaluator.ts`, read at 8e5973b on 2026-11-29) parses with this
# precedence, lowest first: `||`, `&&`, `==` `!=`, `<` `<=` `>` `>=`, `!`, then index, `.`, call and
# primary. A comparison and `!` give true or false; `contains`, `startsWith` and `endsWith` give true
# or false; `a && b && c` gives the first operand that is falsy (null, false, 0, NaN or '') or else
# the last, so no operand but the last gives text; `case(p1, v1, ..., default)` gives one of its
# values, never a predicate. Each such part is put out of the text as `''`, and the rest is read as
# before. Anything this reader does not take (a token GitHub's lexer would refuse or read otherwise,
# a lone `=`, `&` or `|`, whitespace other than space, tab, CR and LF, text left after the
# expression, nesting past MAX_DEPTH) leaves the body as written, which is the wider reading.

_BOOLEAN_FUNCTIONS = frozenset({"contains", "startswith", "endswith"})
_STATUS_FUNCTIONS = frozenset({"success", "always", "failure", "cancelled"})
_VALUE_ID = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_VALUE_NUMBER = re.compile(r"[+-]?(?:0x[0-9A-Fa-f]+|0o[0-7]+|(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)")
# What ends an identifier or a number in GitHub's lexer (`isBoundary`), whitespace aside.
_VALUE_BOUNDARY = frozenset("([)],.!><=&|")
_VALUE_SPACE = frozenset(" \t\r\n")
_KEYWORDS = frozenset({"true", "false", "null", "NaN", "Infinity"})
_TWO = {"!=": "!=", "==": "==", "<=": "<=", ">=": ">=", "&&": "&&", "||": "||"}


class _Refused(Exception):
    """The value reader does not take this expression; it is read as written."""


def _value_tokens(body: str) -> list:
    """(kind, text, start, end) for each token: 'str', 'num', 'id', 'kw' or 'op'. Raises _Refused for
    anything GitHub's lexer would refuse or that this reader does not read the same way."""
    out: list = []
    i, n = 0, len(body)
    while i < n:
        ch = body[i]
        if ch in _VALUE_SPACE:
            i += 1
            continue
        start = i
        if ch == "'":
            j = i + 1
            while True:
                if j >= n:
                    raise _Refused("a string with no end")
                if body[j] == "'":
                    if j + 1 < n and body[j + 1] == "'":
                        j += 2
                        continue
                    break
                j += 1
            out.append(("str", body[i + 1:j], start, j + 1))
            i = j + 1
            continue
        pair = body[i:i + 2]
        if pair in _TWO:
            out.append(("op", pair, start, i + 2))
            i += 2
            continue
        if ch in "()[],*!<>":
            out.append(("op", ch, start, i + 1))
            i += 1
            continue
        if ch == "." and out and (out[-1][0] == "id" or out[-1][0] == "op" and out[-1][1] in ("]", ")", "*")):
            out.append(("op", ".", start, i + 1))
            i += 1
            continue
        if ch in "=&|":
            raise _Refused("a lone " + ch)
        match = _VALUE_NUMBER.match(body, i) if (ch.isdigit() and ch.isascii()) or ch in "+-." else None
        if match:
            kind = "num"
        else:
            match = _VALUE_ID.match(body, i)
            kind = "id"
            if match is None:
                raise _Refused("a character the reader does not take")
        end = match.end()
        if end < n and body[end] not in _VALUE_BOUNDARY and body[end] not in _VALUE_SPACE:
            raise _Refused("a word that runs on")
        text = body[i:end]
        if kind == "id" and text in _KEYWORDS and not (out and out[-1][:2] == ("op", ".")):
            kind = "kw"
        out.append((kind, text, start, end))
        i = end
    return out


class _ValueParser:
    """GitHub's grammar over `_value_tokens`. Each method returns a node, (start, end, parts, boolean):
    its span, the spans inside it that are put out when its value is what is read, and whether its
    value is true or false."""

    def __init__(self, toks: list):
        self.toks = toks
        self.i = 0
        self.depth = 0

    def peek(self, *texts) -> bool:
        return self.i < len(self.toks) and self.toks[self.i][0] == "op" and self.toks[self.i][1] in texts

    def take(self, text: str) -> int:
        """The end of the token `text`, which must come next."""
        if not self.peek(text):
            raise _Refused("an unexpected token")
        self.i += 1
        return self.toks[self.i - 1][3]

    def expression(self):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise _Refused("nested too deeply")
        try:
            return self.logical("||", lambda: self.logical("&&", self.equality))
        finally:
            self.depth -= 1

    def logical(self, op: str, operand):
        items = [operand()]
        while self.peek(op):
            self.i += 1
            items.append(operand())
        if len(items) == 1:
            return items[0]
        if op == "&&":
            # Every operand but the last gives text only when it is falsy, which holds none.
            parts = [(s, e) for s, e, _p, _b in items[:-1]] + items[-1][2]
            return items[0][0], items[-1][1], parts, items[-1][3]
        return items[0][0], items[-1][1], [part for item in items for part in item[2]], all(i[3] for i in items)

    def binary(self, ops: tuple, operand):
        node = operand()
        while self.peek(*ops):
            self.i += 1
            right = operand()
            node = (node[0], right[1], [(node[0], right[1])], True)     # true or false
        return node

    def equality(self):
        return self.binary(("==", "!="), self.comparison)

    def comparison(self):
        return self.binary(("<", "<=", ">", ">="), self.unary)

    def unary(self):
        if not self.peek("!"):
            return self.index()
        start = self.toks[self.i][2]
        self.i += 1
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise _Refused("nested too deeply")
        try:
            inner = self.unary()
        finally:
            self.depth -= 1
        return start, inner[1], [(start, inner[1])], True

    def index(self):
        node, accessible = self.call()
        if not accessible:
            return node
        start, end, parts, boolean = node
        accessed = False
        while self.peek("[", "."):
            if self.peek("["):
                self.i += 1
                if self.peek("*"):
                    self.i += 1
                else:
                    self.expression()       # an index is read as written: `refs` reads what it reads
                end = self.take("]")
            else:
                self.i += 1
                if self.i < len(self.toks) and (self.toks[self.i][0] in ("id", "kw") or self.peek("*")):
                    end = self.toks[self.i][3]
                    self.i += 1
                else:
                    raise _Refused("a dot with no name after it")
            accessed = True
        if not accessed:
            return node
        # A field of true or false is null; a field of anything else is read as before.
        return (start, end, [(start, end)], True) if boolean else (start, end, parts, False)

    def call(self):
        """(node, whether an index or a `.` may follow it): a group, a call or a context may be indexed,
        a literal may not."""
        if self.i >= len(self.toks):
            raise _Refused("an expression that ends early")
        kind, text, start, end = self.toks[self.i]
        if kind in ("str", "num", "kw"):
            self.i += 1
            return (start, end, [], kind == "kw" and text in ("true", "false")), False
        if (kind, text) == ("op", "("):
            self.i += 1
            inner = self.expression()
            return (start, self.take(")"), inner[2], inner[3]), True
        if kind != "id":
            raise _Refused("an unexpected token")
        self.i += 1
        if not self.peek("("):
            return (start, end, [], False), True        # a context
        self.i += 1
        args = []
        while not self.peek(")"):
            args.append(self.expression())
            if not self.peek(")"):
                self.take(",")
        close = self.take(")")
        name = text.lower()
        if name in _BOOLEAN_FUNCTIONS or (name in _STATUS_FUNCTIONS and not args):
            return (start, close, [(start, close)], True), True
        if name == "case" and len(args) >= 3 and len(args) % 2 == 1:
            parts = []
            for k, arg in enumerate(args):
                if k % 2 == 0 and k < len(args) - 1:
                    parts.append((arg[0], arg[1]))      # a predicate: GitHub requires true or false
                else:
                    parts += arg[2]
            return (start, close, parts, False), True
        return (start, close, [part for arg in args for part in arg[2]], False), True


# ------------------------------------------------------------------------------------ a runner selector's values
# Flagship slice 2d.39 (#454): the values a `runs-on` written as one `${{ }}` may have, for `Job.selector_labels`.
# The lanes' value reader (`env_expr._Reader`) is built to read more than GitHub may give, for readings of a step's
# text; its review found that, asked whether every value is a label, it is wrong there (`.*` gives a list where
# GitHub gives a filtered array, which is always truthy; `fromJSON('.5')` is null to it and 0.5 to the runner).
# So this reader takes only what it can get right and refuses the rest: text literals, `true`, `false` and
# `null`, numbers (any value), contexts (any value), comparisons, `!`, `contains`, `startsWith` and `endsWith`
# (true or false), `&&`, `||` and brackets; not `env`, which `runs-on` may not read. A context's value is any value: `a && b` gives a falsy value or
# `b`'s, `a || b` a truthy value or `b`'s, which are not labels. Tokens are GitHub's lexer's (`_value_tokens`).
_RUNNER_ANY = ("any",)
_RUNNER_TRUTHY = ("truthy",)
_RUNNER_FALSY = ("falsy",)
_RUNNER_BOOLS = [("bool", True), ("bool", False)]
RUNNER_TEXT = 65536         # a longer `runs-on` body is not even tokenized (the second review of 2d.39)
RUNNER_TOKENS = 4096        # more tokens than this in one `runs-on`: not worked out
RUNNER_VALUES = 64          # more values than this: not worked out
_RUNNER_TESTS = frozenset({"contains", "startswith", "endswith"})


def _runner_truth(value) -> bool | None:
    if value[0] == "text":
        return value[1] != ""
    if value[0] == "bool":
        return value[1]
    if value is _RUNNER_TRUTHY:
        return True
    if value is _RUNNER_FALSY:
        return False
    return None


class _RunnerReader:
    """GitHub's grammar (`||` lowest, then `&&`, `==`/`!=`, `<`/`<=`/`>`/`>=`, `!`, then a primary) over
    `_value_tokens`, giving the values each part may have. Raises _Refused for anything it does not read."""

    def __init__(self, toks: list):
        self.toks, self.i, self.depth = toks, 0, 0

    def peek(self, *texts) -> bool:
        return self.i < len(self.toks) and self.toks[self.i][0] == "op" and self.toks[self.i][1] in texts

    def take(self, text: str) -> None:
        if not self.peek(text):
            raise _Refused("an unexpected token")
        self.i += 1

    @staticmethod
    def _unique(values: list) -> list:
        out = list(dict.fromkeys(values))
        if len(out) > RUNNER_VALUES:
            raise _Refused("too many values")
        return out

    def expression(self) -> list:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise _Refused("nested too deeply")
        try:
            left = self.and_()
            while self.peek("||"):
                self.i += 1
                right = self.and_()
                out: list = []
                for value in left:
                    truth = _runner_truth(value)
                    if truth is True:
                        out.append(value)
                    elif truth is False:
                        out.extend(right)
                    else:
                        out.append(_RUNNER_TRUTHY)
                        out.extend(right)
                left = self._unique(out)
            return left
        finally:
            self.depth -= 1

    def and_(self) -> list:
        left = self.equality()
        while self.peek("&&"):
            self.i += 1
            right = self.equality()
            out: list = []
            for value in left:
                truth = _runner_truth(value)
                if truth is True:
                    out.extend(right)
                elif truth is False:
                    out.append(value)
                else:
                    out.append(_RUNNER_FALSY)
                    out.extend(right)
            left = self._unique(out)
        return left

    def equality(self) -> list:
        left = self.comparison()
        while self.peek("==", "!="):
            self.i += 1
            self.comparison()
            left = list(_RUNNER_BOOLS)
        return left

    def comparison(self) -> list:
        left = self.unary()
        while self.peek("<", "<=", ">", ">="):
            self.i += 1
            self.unary()
            left = list(_RUNNER_BOOLS)
        return left

    def unary(self) -> list:
        if self.peek("!"):
            self.i += 1
            self.depth += 1
            if self.depth > MAX_DEPTH:
                raise _Refused("nested too deeply")
            try:
                self.unary()
            finally:
                self.depth -= 1
            return list(_RUNNER_BOOLS)
        return self.primary()

    def primary(self) -> list:
        if self.i >= len(self.toks):
            raise _Refused("an expression that ends early")
        kind, text, _start, _end = self.toks[self.i]
        if kind == "str":
            self.i += 1
            return [("text", text)]
        if kind == "num":
            self.i += 1
            return [_RUNNER_ANY]
        if kind == "kw":
            self.i += 1
            if text == "true":
                return [("bool", True)]
            if text == "false":
                return [("bool", False)]
            return [_RUNNER_FALSY] if text == "null" else [_RUNNER_ANY]      # NaN, Infinity
        if (kind, text) == ("op", "("):
            self.i += 1
            inner = self.expression()
            self.take(")")
            if self.peek("[", "."):
                raise _Refused("an index after a bracket")
            return inner
        if kind != "id":
            raise _Refused("an unexpected token")
        if text.lower() == "env":
            raise _Refused("the env context, which runs-on may not read")
        self.i += 1
        if self.peek("("):
            if text.lower() not in _RUNNER_TESTS:
                raise _Refused("a function this reader does not read")
            self.i += 1
            args = 0
            while not self.peek(")"):
                self.expression()
                args += 1
                if not self.peek(")"):
                    self.take(",")
            self.take(")")
            if args != 2:
                raise _Refused("a test with other than two arguments")
            return list(_RUNNER_BOOLS)
        # A context, with its properties and indexes: any value.
        while self.peek(".", "["):
            if self.peek("."):
                self.i += 1
                if self.peek("*"):
                    self.i += 1
                elif self.i < len(self.toks) and self.toks[self.i][0] in ("id", "kw"):
                    self.i += 1
                else:
                    raise _Refused("a dot with no name after it")
            else:
                self.i += 1
                if self.peek("*"):
                    self.i += 1
                else:
                    self.expression()
                self.take("]")
        return [_RUNNER_ANY]


@lru_cache(maxsize=1024)
def runner_values(body: str) -> tuple | None:
    """The texts the `${{ }}` body `body` may give, where every value it may have is a text (see above); None where
    one may be any other value (a context's, true or false, null, a number) or the reader refuses the body."""
    if len(body) > RUNNER_TEXT:
        return None
    try:
        toks = _value_tokens(body)
        if not toks or len(toks) > RUNNER_TOKENS:
            return None
        reader = _RunnerReader(toks)
        values = reader.expression()
        if reader.i != len(toks):
            return None
    except (_Refused, IndexError, RecursionError):
        return None
    if not values or any(value[0] != "text" for value in values):
        return None
    return tuple(value[1] for value in values)


@lru_cache(maxsize=4096)
def value_body(body: str) -> str:
    """The expression with every part whose value can hold no context's text put out as `''` (see
    the comment above), for the rules that ask what text an expression expands; the body as written
    where the reader does not take it. `github.head_ref == 'x'`, `startsWith(github.head_ref, 'x')`,
    `!github.event.issue.title` and the first operand of `github.event.issue.title && 'yes'` give
    no text; `github.event.issue.title || 'none'` gives the title."""
    try:
        toks = _value_tokens(body)
        if not toks:
            return body
        parser = _ValueParser(toks)
        _start, _end, parts, _boolean = parser.expression()
        if parser.i != len(toks):
            raise _Refused("text after the expression")
    except (_Refused, IndexError, RecursionError):
        return body
    if not parts:
        return body
    out, last = [], 0
    for start, end in sorted(parts):
        if start < last:
            continue                    # inside a part already put out
        out.append(body[last:start])
        out.append(" '' ")
        last = end
    out.append(body[last:])
    return "".join(out)


def dotted(path: tuple) -> str:
    return ".".join(s.shown() for s in path)


ALL = "*"
_SECRET_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*\Z")


def secret_refs(expr: str) -> set[str]:
    """Names of the secrets an expression reads, as written; ALL when it can read any of them.

    Only `secrets.NAME` and `secrets['NAME']` name one secret. Everything else that touches the
    `secrets` context (`toJSON(secrets)`, `secrets.*`, `secrets[matrix.key]`, `secrets` passed to a
    function, an index that is not a name) can reach every secret, and is reported as that.
    """
    names: set[str] = set()
    for path in paths(expr):
        if path[0].value.lower() != "secrets":
            continue
        if len(path) == 1 or path[1].kind != NAME or not _SECRET_NAME.match(path[1].value):
            names.add(ALL)
        else:
            names.add(path[1].value)
    return names


def reaches(path: tuple, pattern: tuple, extracted: bool = False) -> bool:
    """Whether a context reference can read the field a pattern names.

    A pattern is one accepted set of names per segment, or None where the data has an array index
    (which a wildcard, a computed index or a string that is not a name can stand for).
    A STAR or COMPUTED segment in the reference matches anything. A reference as long as the pattern
    reads the field. A shorter one reads an object that contains the field; it counts when
    something can turn that object into text: a STAR or COMPUTED segment (`github.event.issue.*`,
    `github.event[inputs.kind]`), or being an argument of a function (`extracted`). A longer one
    reads inside a text field, which holds nothing.
    """
    if len(path) > len(pattern):
        return False
    if len(path) < len(pattern) and not (extracted or any(s.kind != NAME for s in path)):
        return False
    for segment, accepted in zip(path, pattern):
        if segment.kind != NAME:
            continue
        if accepted is None:
            # An array index. A name such as `number` is not one; anything else written as a
            # string ('0', '', ' 0', '0x0') may be converted to one.
            if _SECRET_NAME.match(segment.value):
                return False
        elif segment.value.lower() not in accepted:
            return False
    return True
