"""Working out the `${{ }}` expressions in a step's command lines that read `env` (flagship slice 2d.19, #382).

GitHub works out every `${{ }}` in a step's `run` (and in the inputs it hands an action) before the shell starts,
with the `env` context: the workflow's, the job's and the step's own `env`, the nearest winning. So
`run: ${{ env.AGENT }} -p review` with `AGENT: claude` in the job's `env` runs `claude`. The lanes read a step's
command lines for an agent (`Step.agent_text`); before this slice they read such an expression as written, so the
job was in no agent lane and no agent rule applied.

`put_in(text, env)` (that is, `plan` and then `build`) gives the text with each expression that reads `env` worked out,
for the `Env` of the step's scopes and its runner (`env_case`), read the widest way:

- **Only `env` at the head of a reference counts** (`env.X`, `ENV.X`, `env['X']`, `(env).X`, `env[...]`);
  `matrix.env`, `inputs.env` and the string `'env'` do not. An expression that does not read `env` is left as
  written, as before.
- **Letter case follows the runner** (#387, the lead's decision on F-405): on a known GitHub-hosted Linux or macOS
  runner a name is looked up as written (`exact`); on a known GitHub-hosted Windows runner without regard to case,
  letter by letter (`fold`), the step's value over the job's over the workflow's (`folded`), and a name outside
  ASCII may be any name outside ASCII; anywhere else (`both`) each reading is kept where the two differ.
- **A reference not pinned to one name gives every value**: `env[matrix.key]`, the `env` object made into text
  (`toJSON(env)`, `format('{0}', env)`, `env.*`, `join(env.*, sep)`) give each value `env` holds, one reading each,
  as the local-action reader gives every input for `inputs[*]` (`join` gives the values joined in the order the
  workflow writes them too, and `toJSON` the JSON). A function the checker does not know given what
  an expression reads from `env`, or a form it does not read, make the step an error of its file (`Unread`).
- **Each expression is read on its own**; readings are made line by line, never multiplied across a step: a line
  (with the lines a backslash continues or an expression spans) holding several expressions with several values
  each is read in every combination, at most `LINE_READINGS` of them (`SINGLE_READINGS` where only one expression
  there has several values); past that the step is an error of its file. What the readings make (the values in
  every reading and the lines copied for readings past the first) is worked out before anything is made (`plan`),
  against the room the caller has left for the whole workflow.
- A value the checker does not know (another context: `matrix`, `inputs`, `github`, a step's output) makes no
  reading where the expression has values the checker knows (the lines as written are read anyway); where it is
  one operand of `||`, `&&`, `format()` or `join()`, the other readings are made, with it as an empty text where
  it is a piece of the text; an expression with no value the checker knows is left as written.

- **A scope written as one expression** (flagship slice 2d.19d: `env: ${{ fromJSON(vars.E) }}`, `env: ${{ matrix.env
  }}`) may give any name any text: a name that no mapping nearer the step sets, under the runner's comparison of
  names, and the whole `env` give `FROM_SCOPE`. It makes no reading, as a value of another context does, but the
  plan names each expression whose text may hold it (`Plan.scoped`), and the lanes make the step an error of its
  file where one stands where a command's program goes (`workflow._scope_at_program`). Before, such a scope gave a
  value of another context, so `run: ${{ env.AGENT }} -p x` under it was in no agent lane, with no error.

Nothing here is checked against a run on GitHub beyond what #387 asserts (letter case in the `env` context on
GitHub-hosted runners). What an earlier step writes to `GITHUB_ENV` is not read.
"""

from __future__ import annotations

import itertools
import json
import math
import re

from obaaf.checker import expr as expr_mod

# Readings of one line where two or more of its expressions give several values (their combinations), and where
# only one does (its values: `echo "${{ toJSON(env) }}"` with a large `env` is ordinary).
LINE_READINGS = 1024
SINGLE_READINGS = 4096
# Values one expression may give; more is an error of the file.
EXPRESSION_VALUES = 4096
# Characters the readings of a step's lines may add to the lines as written (the copies of lines, not the values
# put in, which the workflow's ledger counts).
COPIES_TEXT = 2_000_000
MAX_DEPTH = 64
# Characters `fromJSON` may parse for one step, each text once.
PARSE_TEXT = 4_000_000

# A quick test: a text that cannot hold an expression reading `env` is not read at all.
_MAY_READ_ENV = re.compile(r"\benv\b", re.I)


class Unread(Exception):
    """An expression reading `env` that the checker does not work out; `str()` says which and why."""


# Flagship slice 2d.30 (#429): a NUL character or a lone surrogate that `fromJSON` gives (`"cla\u0000ude"`), which a
# workflow's YAML cannot hold as it is. Bash drops a NUL from a script past its first lines and dash anywhere, so the
# text is not what the shell runs, and what the runner makes of either is not established.
_UNREADABLE_JSON_TEXT = re.compile("[\0\ud800-\udfff]")
_HOLDS_UNREADABLE = object()
_JSON_NUL_ESCAPE = re.compile(r"(?<!\\)(?:\\\\)*\\u0000")       # `\u0000` after an even number of backslashes


# Flagship slice 2d.35 (#444 item 1): what `_lenient_json` gives where it does not read the text.
_NOT_READ = object()
_LENIENT_ESCAPES = {'"': '"', "'": "'", "\\": "\\", "/": "/", "b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t"}
# A property name without quotes: letters and digits in any script, `_` and `$` (Newtonsoft's `char.IsLetterOrDigit`;
# Python's `\w` is near it). A number: JSON's, and the forms Newtonsoft also reads, `0x1F`, `07` and `1.`.
_LENIENT_NAME = re.compile(r"[\w$]+")
_LENIENT_NUMBER = re.compile(r"-?(?:0[xX][0-9a-fA-F]+|[0-9]+(?:\.[0-9]*)?(?:[eE][+-]?[0-9]+)?)")
_LENIENT_WORDS = (("-Infinity", float("-inf")), ("Infinity", float("inf")), ("NaN", float("nan")), ("true", True),
                  ("false", False), ("null", None), ("undefined", None))


class _NotRead(Exception):
    pass


def _lenient_json(text: str):
    """What the runner's reader may make of `text` where strict JSON refuses it (flagship slice 2d.35, #444 item 1),
    or `_NOT_READ`. GitHub's `fromJSON` reads with Newtonsoft's `JToken.ReadFrom`, as `Rules._json_text` reads a
    value too: it reads the first value and leaves the text after it unread, takes a string in single quotes, a
    property name without quotes, `//` and `/* */` comments, a comma before `]` or `}`, and `NaN`, `Infinity` and
    `undefined`. Not checked on GitHub, so the lanes read this value beside the null strict JSON gives, and the known
    reading is not whole (`Env.unparsed`). Anything else (a bare word, an escape JSON does not have, a text that ends
    inside a value, more than `MAX_DEPTH` levels) is not read."""
    n = len(text)

    def skip(i: int) -> int:
        while i < n:
            if text[i].isspace() or text[i] == "﻿":
                i += 1
            elif text.startswith("//", i):
                end = text.find("\n", i)
                i = n if end < 0 else end + 1
            elif text.startswith("/*", i):
                end = text.find("*/", i + 2)
                if end < 0:
                    raise _NotRead
                i = end + 2
            else:
                break
        return i

    def string(i: int) -> tuple:
        quote = text[i]
        i += 1
        out: list = []
        while True:
            j = i
            while j < n and text[j] != quote and text[j] != "\\":
                j += 1
            out.append(text[i:j])
            if j >= n:
                raise _NotRead
            if text[j] == quote:
                return "".join(out), j + 1
            if j + 1 >= n:
                raise _NotRead
            escape = text[j + 1]
            if escape == "u":
                digits = text[j + 2:j + 6]
                if len(digits) != 4 or any(c not in "0123456789abcdefABCDEF" for c in digits):
                    raise _NotRead
                code = int(digits, 16)
                i = j + 6
                # A pair of escapes for one character outside the BMP is that character, as .NET's UTF-16 string
                # holds it (a high and a low surrogate); a lone one stays a lone surrogate, which `_holds_unreadable` finds.
                low = text[i + 2:i + 6] if text.startswith("\\u", i) else ""
                if 0xD800 <= code < 0xDC00 and len(low) == 4 and all(c in "0123456789abcdefABCDEF" for c in low) and (
                        0xDC00 <= int(low, 16) < 0xE000):
                    code = 0x10000 + ((code - 0xD800) << 10) + (int(low, 16) - 0xDC00)
                    i += 6
                out.append(chr(code))
            elif escape in _LENIENT_ESCAPES:
                out.append(_LENIENT_ESCAPES[escape])
                i = j + 2
            else:
                raise _NotRead

    def ends(i: int) -> bool:
        # A word or a number ends at a separator, as the reader requires (`trueish` is not `true`).
        return i >= n or text[i].isspace() or text[i] in ",]}/)"

    def value(i: int, depth: int) -> tuple:
        if depth > MAX_DEPTH:
            raise _NotRead
        i = skip(i)
        if i >= n:
            raise _NotRead
        ch = text[i]
        if ch in "\"'":
            return string(i)
        if ch == "[":
            items: list = []
            i += 1
            while True:
                i = skip(i)
                if i < n and text[i] == "]":
                    return items, i + 1
                item, i = value(i, depth + 1)
                items.append(item)
                i = skip(i)
                if i < n and text[i] == ",":
                    i += 1
                elif i < n and text[i] == "]":
                    return items, i + 1
                else:
                    raise _NotRead
        if ch == "{":
            fields: dict = {}
            i += 1
            while True:
                i = skip(i)
                if i < n and text[i] == "}":
                    return fields, i + 1
                if i < n and text[i] in "\"'":
                    key, i = string(i)
                else:
                    match = _LENIENT_NAME.match(text, i)
                    if match is None:
                        raise _NotRead
                    key, i = match.group(0), match.end()
                i = skip(i)
                if i >= n or text[i] != ":":
                    raise _NotRead
                fields[key], i = value(i + 1, depth + 1)
                i = skip(i)
                if i < n and text[i] == ",":
                    i += 1
                elif i < n and text[i] == "}":
                    return fields, i + 1
                else:
                    raise _NotRead
        for word, made in _LENIENT_WORDS:
            if text.startswith(word, i) and ends(i + len(word)):
                return made, i + len(word)
        match = _LENIENT_NUMBER.match(text, i)
        if match is not None and ends(match.end()):
            number = match.group(0)
            digits = number.lstrip("-")
            if digits[:2] in ("0x", "0X"):
                made = int(digits, 16)
            elif any(c in digits for c in ".eE"):
                made = float(digits)
            elif len(digits) > 1 and digits[0] == "0" and all(c in "01234567" for c in digits):
                made = int(digits, 8)
            else:
                made = int(digits)
            return (-made if number.startswith("-") else made), match.end()
        raise _NotRead

    try:
        return value(0, 0)[0]
    except (_NotRead, RecursionError, ValueError, OverflowError):
        return _NOT_READ


def _holds_unreadable(value) -> bool:
    """Whether a value `json.loads` made holds such a character in a key or a text, looked at without recursion."""
    todo = [value]
    while todo:
        item = todo.pop()
        if isinstance(item, str):
            if _UNREADABLE_JSON_TEXT.search(item):
                return True
        elif isinstance(item, dict):
            todo.extend(item.keys())
            todo.extend(item.values())
        elif isinstance(item, list):
            todo.extend(item)
    return False


class TooMany(Unread):
    """An expression that can give more values than the checker reads (flagship slice 2d.32 tells it apart from the
    other refusals, for a called workflow's callers' values)."""


class NoRoom(Exception):
    """The readings of a step would make more text than the workflow's ledger has room for (`plan`'s `room`)."""


class _Unknown:
    """A value of another context, which the checker does not know: put in as the expression is written."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "UNKNOWN"


UNKNOWN = _Unknown()


class _EnvObject:
    """The `env` context itself, not yet indexed."""

    __slots__ = ()


ENV_OBJECT = _EnvObject()


class _AllValues:
    """`env.*`: every value `env` holds, as an array."""

    __slots__ = ()


ALL_VALUES = _AllValues()


class _FromScope:
    """What an `env` written as one expression the checker does not read may give (flagship slice 2d.19d): any
    text, or nothing. An expression whose text may hold it is named in its plan (`Plan.scoped`)."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "FROM_SCOPE"


FROM_SCOPE = _FromScope()


class _MatrixObject:
    """The `matrix` context itself, not yet indexed, where the job's matrix is written out in the file (flagship
    slice 2d.32, #434 point 2). Only the lanes' reading of known expressions gives an `Env` a matrix (`Matrix`)."""

    __slots__ = ()

    def __repr__(self) -> str:
        return "MATRIX"


MATRIX_OBJECT = _MatrixObject()


def dotnet_upper(name: str) -> str:
    """`name` in upper case as .NET's `ToUpperInvariant` makes it, as far as it can meet ASCII: ASCII letters in upper
    case, and the two letters outside ASCII it maps onto ASCII ones, `ı` (U+0131) onto `I` and `ſ` (U+017F) onto `S`
    (flagship slice 2d.34's review; not checked on GitHub). Other letters are kept, so the result is ASCII only where
    such a name can be equal to an ASCII one."""
    return "".join("I" if ch == "\u0131" else "S" if ch == "\u017f" else ch.upper() if ch.isascii() else ch
                   for ch in name)


class Matrix:
    """The values each key of a job's matrix written out in the file may give (flagship slice 2d.32, #434 point 2),
    read the widest way: every value its list holds and every value an `include` entry gives it, whatever `exclude`
    takes out, a key `include` alone gives also nothing (null), keys compared without regard to letter case as
    GitHub's expressions compare an object's keys (not checked on GitHub). `values` is keyed by the key in upper
    case; a value the checker does not know (an expression, `${{ fromJSON(...) }}` as a key's list) is `UNKNOWN`.
    `open` is True where a key not listed may still be set (an `include` written as one expression, an entry that
    is not a mapping, a key that is not text): such a key then gives `UNKNOWN`, not null."""

    __slots__ = ("values", "open", "rows", "folded")

    def __init__(self, values: dict, open_: bool, rows: "list | None" = None) -> None:
        # `rows`: the matrix's combinations, each a `Matrix` of one value for each key it sets, where the checker can
        # list them (`Job.matrix_table`); None otherwise, and then each key's values are read on their own.
        self.values, self.open, self.rows = values, open_, rows
        # The values of the keys outside ASCII that .NET's comparison folds onto an ASCII key (`flagſ` onto `FLAGS`;
        # `dotnet_upper`, flagship slice 2d.34's review), by that key.
        self.folded: dict = {}
        for key, found in values.items():
            if not key.isascii():
                upper = dotnet_upper(key)
                if upper.isascii():
                    self.folded.setdefault(upper, []).extend(found)

    def lookup(self, key: str) -> list:
        """The values `matrix.KEY` may give: a key in ASCII by its upper case; a key outside ASCII, whose comparison
        on GitHub is not copied here, every value of every such key. A key the matrix does not list is null, or
        `UNKNOWN` where the matrix is `open`."""
        # GitHub compares the keys without regard to letter case, and .NET's comparison folds two letters outside
        # ASCII onto ASCII ones (`ı` onto `I`, `ſ` onto `S`; `dotnet_upper`, not checked on GitHub, flagship slice
        # 2d.34's review): an ASCII key also gives the values of such a key, and a key outside ASCII the values of the
        # ASCII key it folds onto.
        if key.isascii():
            found = list(self.values.get(key.upper(), ()))
            odd = self.folded.get(key.upper())
            if odd:
                found = found + odd + ([] if found else [None])
        else:
            found = [v for k, vs in self.values.items() if not k.isascii() for v in vs]
            upper = dotnet_upper(key)
            if upper.isascii():
                found.extend(self.values.get(upper, ()))
            if found:
                found.append(None)
        if not found:
            return [UNKNOWN] if self.open else [None]
        return found + ([UNKNOWN] if self.open else [])

    def every(self) -> list:
        out = [v for vs in self.values.values() for v in vs] + [None]
        if self.open:
            out.append(UNKNOWN)
        return out


def env_case(job) -> str:
    """How the runner of `job` compares the names of the `env` context (#387, F-405): `exact` on a known
    GitHub-hosted Linux or macOS runner, `folded` on a known GitHub-hosted Windows runner, `both` where the runner
    is not resolved, not GitHub-hosted, or may be either."""
    if job is None:
        return "both"
    try:
        if job.self_hosted:
            return "both"
        sets = job.runner_label_sets()
    except Exception:       # a `runs-on` the reader refuses: the runner is not known
        return "both"
    if not sets:
        return "both"
    from obaaf.checker.workflow import is_hosted_label
    kinds = set()
    for labels in sets:
        low = {str(label).lower() for label in labels}
        if len(low) != 1:
            return "both"
        label = next(iter(low))
        if not is_hosted_label(label):
            return "both"
        kinds.add("folded" if label.startswith("windows-") else "exact")
    return kinds.pop() if len(kinds) == 1 else "both"


class Env:
    """The `env` context a step's expressions see, by letter-case mode: `exact` looks a name up as written,
    `folded` without regard to case (the nearest scope's value), `both` gives each where they differ. Each table
    is built once per reading of a step (the review of 2d.18 found it rebuilt for every reference).

    A scope that is not a mapping is written as one expression the checker does not read (flagship slice 2d.19d):
    the tables hold only the mappings nearer the step than the nearest such scope, and a name they do not settle,
    and the whole `env`, may then be anything (`FROM_SCOPE`)."""

    def __init__(self, scopes: list, case: str, labels: list | None = None, matrix: "Matrix | None" = None) -> None:
        # `scopes`: the `env` mappings, outermost first (the workflow's, the job's, the step's). `matrix`: the job's
        # matrix where the lanes read known expressions (flagship slice 2d.32); None everywhere else, so that
        # `matrix` stays a context the checker does not know, as before.
        self.case = case
        self.matrix = matrix
        # Whether the checker put a called workflow's callers' values into its `inputs` references (flagship slice
        # 2d.4b3a), so that `format('{0}{1}...', inputs.x, ...)` is that reading (`_is_caller_stand_in`).
        self.stand_ins = False
        if labels is None:
            labels = ["the workflow's", "the job's", "the step's own"] if len(scopes) == 3 else \
                ["the step's own"] * len(scopes)
        last = max((i for i, scope in enumerate(scopes) if scope is not None and not isinstance(scope, dict)),
                   default=-1)
        # The nearest scope the checker does not read, which decides what a name it does not settle may be.
        self.unread = last >= 0
        self.where = labels[last] if self.unread else None
        exact: dict = {}
        folded: dict = {}
        # Values under a name the checker may not spell as GitHub does: a key YAML gives as a number, a boolean
        # or null (GitHub names it by its text, not checked here), or a text key that YAML 1.2, which GitHub reads,
        # may read as one (`0o7`, `yes` is text to both). Every lookup may give them (found by the review of 2d.19).
        self.odd: list = []
        # Such text keys settle no name (found by the review of 2d.19d: GitHub names `0o7` `7`, so `env['0o7']`
        # comes from an outer scope).
        odd_names: set = set()
        for scope in scopes[last + 1:]:
            if not isinstance(scope, dict):
                continue
            for name, value in scope.items():
                text = _scalar_text(value)
                if not isinstance(name, str) or _YAML12_SCALAR.fullmatch(name):
                    if text is not None:
                        self.odd.append(text)
                    if not isinstance(name, str):
                        continue
                    odd_names.add(name)
                if text is None:
                    # Not text (a mapping, a list): GitHub refuses it, or gives what the checker does not know.
                    exact.pop(name, None)
                    folded.pop(fold(name), None)
                    continue
                exact[name] = text
                folded[fold(name)] = text
        self.exact, self.folded = exact, folded
        self.odd_folded = {fold(name) for name in odd_names}
        self.odd_names = odd_names
        # On Windows a name outside ASCII is compared by .NET's own mapping, which the checker does not copy (the
        # second review: U+1FB3 and U+1FBC are one name there), so such a lookup may give any such name's value.
        self.outside_ascii = [value for name, value in exact.items() if not name.isascii()]
        self.parsed: dict = {}
        self.parse_room = PARSE_TEXT
        # The texts strict JSON refused in `fromJSON`, and whether the expression read last met one (flagship slice
        # 2d.34: `Plan.whole`).
        self.unparsed: set = set()
        self.loose = False
        self.fields: dict = {}
        self.folded_fields: dict = {}
        self.kept: list = []
        self.every_texts = None

    def lookup(self, name: str) -> list:
        """The values `env.NAME` can give (None for a name `env` does not hold)."""
        out = []
        # A name outside ASCII may fold otherwise on Windows than here (.NET's ordinal comparison maps letter by
        # letter: `ß` is not `SS`), so there both tables are read.
        case = "both" if self.case == "folded" and not name.isascii() else self.case
        settled = True
        if case in ("exact", "both"):
            out.append(self.exact.get(name))
            settled = name in self.exact and name not in self.odd_names
        if case in ("folded", "both"):
            key = fold(name)
            out.append(self.folded.get(key))
            if not name.isascii():
                out.extend(self.outside_ascii)
            settled = settled and name.isascii() and key in self.folded and key not in self.odd_folded
        out.extend(self.odd)
        if self.unread and not settled:
            out.append(FROM_SCOPE)
        return _unique(out)

    def every(self) -> list:
        """Every value `env` can give, and nothing (a name it does not hold)."""
        values: list = []
        if self.case in ("exact", "both"):
            values.extend(self.exact.values())
        if self.case in ("folded", "both"):
            values.extend(self.folded.values())
        values.extend(self.odd)
        values.append(None)
        if self.unread:
            values.append(FROM_SCOPE)
        return _unique(values)

    def joined(self, sep: str) -> list:
        """`join(env.*, sep)`: the values in the order the workflow writes them, in each table."""
        if self.unread:
            return [FROM_SCOPE]
        out = []
        tables = []
        if self.case in ("exact", "both"):
            tables.append(list(self.exact.values()))
        if self.case in ("folded", "both"):
            tables.append(list(self.folded.values()))
        for values in tables:
            out.append(sep.join(values))
            if self.odd:
                # Where a name YAML may read otherwise stands among them is not known: first and last.
                out.append(sep.join(self.odd + values))
                out.append(sep.join(values + self.odd))
        return out

    def as_dict(self) -> list:
        """The object(s) `toJSON(env)` serialises (none where a scope is not read: `every` gives `FROM_SCOPE`)."""
        if self.unread:
            return []
        out = []
        if self.case in ("exact", "both"):
            out.append(dict(self.exact))
        if self.case in ("folded", "both") and (self.case == "folded" or set(self.folded) != {
                k.upper() for k in self.exact}):
            out.append(dict(self.folded))
        return out


_YAML12_SCALAR = re.compile(r"~|null|Null|NULL|true|True|TRUE|false|False|FALSE"
                            r"|[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+"
                            r"|[-+]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][-+]?[0-9]+)?"
                            r"|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN)")


def fold(name: str) -> str:
    """A name as a Windows runner compares it: each letter by its own upper case where that is one letter (.NET's
    ordinal comparison without regard to case maps letter by letter), so `ß` stays `ß`."""
    if name.isascii():
        return name.upper()
    out = []
    for ch in name:
        up = ch.upper()
        out.append(up if len(up) == 1 else ch)
    return "".join(out)


def _scalar_text(value) -> str | None:
    """A YAML value as the text GitHub's `env` holds, None for a mapping or a list."""
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _number_text(value)
    return None


def _number_text(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        try:
            return str(value)
        except ValueError:
            # More digits than Python prints (YAML reads `0x` and thousands of hex digits as one integer). The
            # text GitHub gives is not known: its YAML 1.2 reads `0x_FF...` as text where PyYAML reads a number, so
            # a reading in hexadecimal could pass `${{ env.X == '0x_FF...' && '--flag' || '' }}` (found by the
            # review of flagship slice 2d.29, #425; before, a traceback). Not worked out, as an expression the
            # checker does not read: where it matters, an error of the file.
            raise Unread("reads a number too long for the checker to print")
    if math.isnan(value):
        return "NaN"
    if math.isinf(value):
        return "Infinity" if value > 0 else "-Infinity"
    if value == int(value) and abs(value) < 1e15:
        return str(int(value))
    return repr(value)


def _key(value):
    if value is UNKNOWN or value is ENV_OBJECT or value is ALL_VALUES or value is FROM_SCOPE or value is MATRIX_OBJECT:
        return ("special", id(value))
    if isinstance(value, (dict, list)):
        return ("id", id(value))
    return (type(value).__name__, value)


def _unique(values: list) -> list:
    seen: dict = {}
    for value in values:
        seen.setdefault(_key(value), value)
    out = list(seen.values())
    if len(out) > EXPRESSION_VALUES:
        raise TooMany(f"can give more than {EXPRESSION_VALUES:,} values")
    return out


def _truthy(value):
    """True, False, or None where the checker cannot tell."""
    if value is UNKNOWN or value is FROM_SCOPE:
        return None
    if value is None:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return not (value == 0 or (isinstance(value, float) and math.isnan(value)))
    if isinstance(value, str):
        return value != ""
    return True     # an object or an array


def text_of(value, env: Env) -> list:
    """The texts a value gives where GitHub puts it into a string (`${{ }}` in `run`, an argument of `format`).
    An object made into text gives every value `env` holds (the checker reads it the widest way). What a scope the
    checker does not read may give stays `FROM_SCOPE` (flagship slice 2d.19d)."""
    if value is UNKNOWN or value is FROM_SCOPE:
        return [value]
    if value is MATRIX_OBJECT:
        return [UNKNOWN]        # `toJSON(matrix)`, `format('{0}', matrix)`: not worked out (flagship slice 2d.32)
    if value is None:
        return [""]
    if isinstance(value, bool):
        return ["true" if value else "false"]
    if isinstance(value, (int, float)):
        return [_number_text(value)]
    if isinstance(value, str):
        return [value]
    if value is ENV_OBJECT or value is ALL_VALUES:
        # Made once for each reading of a step (found by the second review: 30 `${{ env }}` over 4,000 values in
        # each of 150 steps).
        if env.every_texts is None:
            env.every_texts = _unique([text_of(v, env)[0] for v in env.every()])
        return env.every_texts
    if isinstance(value, (dict, list)):
        # An object or array from `fromJSON`, or a matrix's value (flagship slice 2d.32): its JSON and each text in
        # it. A matrix's value YAML gives as something JSON cannot write (a date, a set) has no JSON the checker knows.
        leaves: list = []
        _leaves(value, leaves, 0)
        try:
            whole = json.dumps(value, ensure_ascii=False)
        except (TypeError, ValueError, RecursionError):
            whole = UNKNOWN
        return _unique([whole, *leaves])
    return [UNKNOWN]


def _leaves(value, out: list, depth: int) -> None:
    if depth > MAX_DEPTH or len(out) > EXPRESSION_VALUES:
        raise Unread("holds JSON nested too deeply to read")
    if isinstance(value, dict):
        for item in value.values():
            _leaves(item, out, depth + 1)
    elif isinstance(value, list):
        for item in value:
            _leaves(item, out, depth + 1)
    else:
        out.append(text_of(value, None)[0] if not isinstance(value, (dict, list)) else "")


# --------------------------------------------------------------------------------- the reader
_COMPARE = ("==", "!=", "<=", ">=", "<", ">")
_KNOWN_FUNCTIONS = frozenset({"format", "join", "tojson", "fromjson", "contains", "startswith", "endswith",
                              "hashfiles", "success", "always", "failure", "cancelled"})


class _Reader:
    """A recursive-descent reader of one expression's tokens (`expr.tokens`), giving the values it can have."""

    def __init__(self, toks: list, env: Env) -> None:
        self.toks, self.env, self.pos = toks, env, 0

    def peek(self, k: int = 0):
        i = self.pos + k
        return self.toks[i] if i < len(self.toks) else None

    def op(self, text: str) -> bool:
        """Whether the operator `text` (one or two characters) is next; it is taken if so."""
        for k, ch in enumerate(text):
            if self.peek(k) != ("op", ch):
                return False
        if text in ("<", ">", "!") and self.peek(1) == ("op", "="):
            return False
        if text == "=" or text == "|" or text == "&":
            return False
        self.pos += len(text)
        return True

    def read(self) -> list:
        values = self.or_(0)
        if self.pos != len(self.toks):
            raise Unread("is written in a form the checker does not read")
        return values

    def or_(self, depth: int) -> list:
        left = self.and_(depth)
        while self.op("||"):
            right = self.and_(depth)
            out: list = []
            for value in left:
                truth = _truthy(value)
                if truth is None:
                    out.append(value)
                    out.extend(right)
                elif truth:
                    out.append(value)
                else:
                    out.extend(right)
            left = _unique(out)
        return left

    def and_(self, depth: int) -> list:
        left = self.compare(depth)
        while self.op("&&"):
            right = self.compare(depth)
            out: list = []
            for value in left:
                truth = _truthy(value)
                if value is FROM_SCOPE:
                    # Falsy, what a scope gives is an empty text, or false, 0 or null through `fromJSON` (found by
                    # the review of 2d.19d: `${{ env.DEBUG && 'V=1' || '' }}` can only be `V=1` or empty).
                    out.extend(["", False, 0])
                    out.extend(right)
                elif truth is None:
                    out.append(value)
                    out.extend(right)
                elif truth:
                    out.extend(right)
                else:
                    out.append(value)
            left = _unique(out)
        return left

    def compare(self, depth: int) -> list:
        left = self.unary(depth)
        while True:
            found = next((op for op in _COMPARE if self.op(op)), None)
            if found is None:
                return left
            right = self.unary(depth)
            left = _compared(found, left, right)

    def unary(self, depth: int) -> list:
        if depth > MAX_DEPTH:
            raise Unread("is nested too deeply to read")
        if self.peek() == ("op", "-") and self.peek(1) is not None and self.peek(1)[0] == "num":
            self.pos += 2
            number = _number(self.toks[self.pos - 1][1])
            return [UNKNOWN if number is UNKNOWN else -number]
        if self.op("!"):
            values = self.unary(depth + 1)
            out = []
            for value in values:
                truth = _truthy(value)
                out.extend([True, False] if truth is None else [not truth])
            return _unique(out)
        return self.postfix(depth)

    def postfix(self, depth: int) -> list:
        values = self.primary(depth)
        while True:
            if self.peek() == ("op", ".") and self.peek(1) is not None and self.peek(1)[0] == "id":
                name = self.peek(1)[1]
                self.pos += 2
                values = _unique([v for value in values for v in self.member(value, [name])])
            elif self.peek() == ("op", ".") and self.peek(1) == ("op", "*"):
                self.pos += 2
                values = _unique([ALL_VALUES if value is ENV_OBJECT else UNKNOWN if value is MATRIX_OBJECT
                                  else value if value is UNKNOWN or value is FROM_SCOPE else self._star(value)
                                  for value in values])
            elif self.op("["):
                keys = self.or_(depth + 1)
                if not self.op("]"):
                    raise Unread("has an index the checker does not read")
                values = _unique([v for value in values for v in self.member(value, keys)])
            else:
                return values

    def _star(self, value):
        if isinstance(value, dict):
            return list(value.values())
        if isinstance(value, list):
            return value
        return None

    def member(self, value, keys: list) -> list:
        """What `value.KEY` or `value[KEY]` gives for each key the index can be."""
        if value is UNKNOWN or value is FROM_SCOPE:
            return [value]
        if len(keys) > EXPRESSION_VALUES:
            raise TooMany(f"has an index that can give more than {EXPRESSION_VALUES:,} values")
        if value is ENV_OBJECT:
            out: list = []
            every = False
            for key in keys:
                if isinstance(key, str):
                    out.extend(self.env.lookup(key))
                elif isinstance(key, (int, float)):
                    out.extend(self.env.lookup(_number_text(key)))
                elif key is None:
                    out.append(None)        # `env[null]`, as `env[env.UNSET]`: no name, no value
                else:
                    # A key the checker does not know (another context, an object): any name, once however many
                    # such keys there are (found by the review: 4,000 of them built 16,000,000 values).
                    every = True
                if len(out) > 4 * EXPRESSION_VALUES:
                    out = _unique(out)
            if every:
                out.extend(self.env.every())
            return out
        if value is ALL_VALUES:
            # `env.*[0]`: some value, in an order the checker does not know.
            return self.env.every()
        if value is MATRIX_OBJECT:
            # `matrix.KEY`, `matrix['KEY']`: each value the matrix written out gives the key (flagship slice 2d.32);
            # a key the checker does not know (another context, a number) may be any key.
            table = self.env.matrix
            out = []
            every = False
            for key in keys:
                if isinstance(key, str):
                    out.extend(table.lookup(key))
                else:
                    every = True
            if every:
                out.extend(table.every())
            return out
        if isinstance(value, dict):
            out = []
            every = False
            # The fields by their names in upper case, made once for each object (found by the review: 5,000
            # fields read from one object of 5,000 compared every name each time).
            index = self.env.fields.get(id(value))
            if index is None:
                index = {}
                for k, v in value.items():
                    if isinstance(k, str):
                        index.setdefault(k.upper() if k.isascii() else k, []).append(v)
                self.env.fields[id(value)] = index
                self.env.kept.append(value)
            # A field outside ASCII that .NET folds onto an ASCII key (`flagſ` onto `FLAGS`; `dotnet_upper`, flagship
            # slice 2d.34's review) is that key's too, indexed once for each object.
            folded = self.env.folded_fields.get(id(value))
            if folded is None:
                folded = {}
                for k, vs in index.items():
                    if not k.isascii() and dotnet_upper(k).isascii():
                        folded.setdefault(dotnet_upper(k), []).extend(vs)
                self.env.folded_fields[id(value)] = folded
            for key in keys:
                if isinstance(key, str) and key.isascii():
                    out.extend(index.get(key.upper()) or [None])
                    out.extend(folded.get(key.upper(), ()))
                else:
                    every = True        # a key outside ASCII, or one the checker does not know: any field
            if every:
                out.extend(list(value.values()) + [None])
            return out
        if isinstance(value, list):
            out = []
            every = False
            for key in keys:
                if isinstance(key, (int, float)) and not isinstance(key, bool) and not math.isnan(key) \
                        and not math.isinf(key):
                    # GitHub takes the whole part of a number given as an index (`[1.9]` is `[1]`).
                    n = math.floor(key)
                    out.append(value[n] if 0 <= n < len(value) else None)
                else:
                    every = True
            if every:
                out.extend(list(value) + [None])
            return out
        return [None]       # a field of text, a number, true or null is null

    def primary(self, depth: int) -> list:
        tok = self.peek()
        if tok is None:
            raise Unread("ends where the checker expects a value")
        kind, text = tok
        if kind == "str":
            self.pos += 1
            return [text]
        if kind == "num":
            self.pos += 1
            return [_number(text)]
        if kind == "op" and text == "(":
            self.pos += 1
            values = self.or_(depth + 1)
            if not self.op(")"):
                raise Unread("has a bracket the checker does not see closed")
            return values
        if kind == "id":
            low = text.lower()
            if self.peek(1) == ("op", "("):
                self.pos += 2
                start = self.pos
                args: list = []
                first_arg = None
                # The checker's own reading of a called workflow's input (`_is_caller_stand_in`): a caller's value
                # that can give more values than the checker reads (many `x || 'default'` parts, found by the second
                # review of flagship slice 2d.32 on pytorch's workflows) is a value it does not know, not a refusal.
                stand_in = (low == "format" and self.env.stand_ins and self.peek(0) is not None
                            and self.peek(0)[0] == "str" and _STAND_IN_TEMPLATE.fullmatch(self.peek(0)[1]) is not None
                            and self.peek(1) == ("op", ",") and self.peek(2) is not None
                            and self.peek(2)[0] == "id" and self.peek(2)[1].lower() == "inputs")
                if not self.op(")"):
                    while True:
                        at = self.pos
                        if stand_in and len(args) >= 2:
                            try:
                                args.append(self.or_(depth + 1))
                            except TooMany:
                                self.pos = _arg_end(self.toks, at)
                                args.append([UNKNOWN])
                        else:
                            args.append(self.or_(depth + 1))
                        if len(args) == 2:
                            first_arg = self.toks[at:self.pos]
                        if self.op(")"):
                            break
                        if not self.op(","):
                            raise Unread("has a function call the checker does not read")
                if low == "format" and self.env.stand_ins and _is_caller_stand_in(args, first_arg):
                    # The checker's own reading of a called workflow's input (`format('{0}{1}...', inputs.x, <each
                    # caller's value>)`, `checker._CallerInputs.tail`): each caller gives the input one of those
                    # values, never all of them joined (found by the review of flagship slice 2d.32).
                    return _unique([UNKNOWN] + [v for values in args[2:] for v in values])
                return self.call(low, args, head_reads_env(self.toks[start:self.pos]))
            self.pos += 1
            if low == "env":
                return [ENV_OBJECT]
            if low == "matrix" and self.env.matrix is not None:
                return [MATRIX_OBJECT]
            if low == "true":
                return [True]
            if low == "false":
                return [False]
            if low == "null":
                return [None]
            if low in ("nan",):
                return [float("nan")]
            if low in ("infinity",):
                return [float("inf")]
            return [UNKNOWN]        # another context: github, inputs, matrix, steps, needs, vars, secrets, ...
        raise Unread("is written in a form the checker does not read")

    def call(self, name: str, args: list, reads_env: bool = False) -> list:
        env = self.env
        if name not in _KNOWN_FUNCTIONS:
            # GitHub's functions are a fixed list; one the checker does not know may make any text of its
            # arguments, so where they read `env` the step is an error of its file.
            if reads_env:
                raise Unread(f"passes what it reads from `env` to a function the checker does not know ({name})")
            return [UNKNOWN]
        if name in ("success", "always", "failure", "cancelled"):
            return [True, False]
        if name == "hashfiles":
            return [UNKNOWN]
        if name in ("contains", "startswith", "endswith"):
            return [True, False]
        if name == "tojson":
            if len(args) != 1:
                return [UNKNOWN]
            out: list = []
            for value in args[0]:
                if value is UNKNOWN or value is FROM_SCOPE:
                    out.append(value)
                elif value is ENV_OBJECT:
                    for table in env.as_dict():
                        out.append(json.dumps(table, ensure_ascii=False, indent=2))
                    out.extend(text_of(ENV_OBJECT, env))
                elif value is ALL_VALUES:
                    out.extend(text_of(ALL_VALUES, env))
                else:
                    try:
                        out.append(json.dumps(value, ensure_ascii=False, indent=2))
                    except (TypeError, ValueError):
                        out.append(UNKNOWN)
            return _unique(out)
        if name == "fromjson":
            if len(args) != 1:
                return [UNKNOWN]
            out = []
            for value in args[0]:
                if isinstance(value, str):
                    # One parse of each text for the whole step, the characters parsed counted (found by the
                    # review: 5,000 references to one 380 KB value parsed it 5,000 times).
                    memo = self.env.parsed
                    if value not in memo:
                        self.env.parse_room -= len(value)
                        if self.env.parse_room < 0:
                            raise Unread(f"gives fromJSON more than {PARSE_TEXT:,} characters to read")
                        try:
                            parsed = json.loads(value)
                        except (ValueError, RecursionError):
                            parsed = None           # GitHub fails the step: nothing runs
                            # Not established: the runner's reader takes more than strict JSON (a string in single
                            # quotes, text after the first value, comments), so the known reading is not whole
                            # (`Plan.whole`, flagship slice 2d.34's review), and what that reader may make of the text
                            # is read in place of null (`_lenient_json`, flagship slice 2d.35: before, a string in
                            # single quotes given to `fromJSON` in a program's place put its job in no agent lane).
                            # In place, not beside: where GitHub refuses the text the step fails and runs nothing, so
                            # null names no program, and beside it each such expression doubled its line's readings,
                            # which passed the bound where the base did not (the review). A lone surrogate it makes
                            # is refused as strict JSON's is (D-156; the review: one in another field hid the value).
                            self.env.unparsed.add(value)
                            lenient = _lenient_json(value)
                            if lenient is not _NOT_READ:
                                parsed = _HOLDS_UNREADABLE if _holds_unreadable(lenient) else lenient
                            # The runner's reader also takes a string in single quotes and leaves what follows the
                            # first value unread, so a text strict JSON refuses may still make a NUL: a `\u0000` escape
                            # anywhere in it counts, by a regular expression (a reader in Python took 4 to 7 times as
                            # long on a long value aliased into many steps; the expression is near the old cost except
                            # on a value of many backslashes, D-156). A lone surrogate such a text makes is not looked
                            # for.
                            if _JSON_NUL_ESCAPE.search(value):
                                parsed = _HOLDS_UNREADABLE
                        memo[value] = (_HOLDS_UNREADABLE if parsed is _HOLDS_UNREADABLE or _holds_unreadable(parsed)
                                       else parsed)
                    if value in self.env.unparsed:
                        self.env.loose = True
                    if memo[value] is _HOLDS_UNREADABLE:
                        raise Unread("gives fromJSON text that makes a NUL character or a lone surrogate (`\\u0000`, "
                                     "`\\ud800`), which dash drops from a script anywhere and bash past its first lines")
                    out.append(memo[value])
                elif value is ENV_OBJECT or value is ALL_VALUES:
                    raise Unread("passes the whole `env` to fromJSON")
                else:
                    out.append(UNKNOWN if value is UNKNOWN or value is MATRIX_OBJECT else value)
            return _unique(out)
        if name == "join":
            if not args:
                return [UNKNOWN]
            seps = [s for v in (args[1] if len(args) > 1 else [","]) for s in text_of(v, env)]
            if any(sep is FROM_SCOPE for sep in seps):
                return [FROM_SCOPE]
            out = []
            for value in args[0]:
                if value is ENV_OBJECT or value is ALL_VALUES:
                    # The values joined in the order the workflow writes them, as GitHub keeps them (not checked
                    # on GitHub), and each value on its own.
                    for sep in seps:
                        out.extend(env.joined("" if sep is UNKNOWN else sep))
                    out.extend(text_of(ALL_VALUES, env))
                    continue
                if value is FROM_SCOPE:
                    out.append(FROM_SCOPE)
                    continue
                if isinstance(value, list):
                    pieces = []
                    for item in value:
                        texts = text_of(item, env)
                        if len(texts) != 1:
                            raise Unread("joins values the checker reads more than one way")
                        pieces.append(texts[0])
                    for sep in seps:
                        if UNKNOWN in pieces or sep is UNKNOWN:
                            out.append(UNKNOWN)
                        out.append("".join("" if p is UNKNOWN else p for p in
                                           _interleave(pieces, "" if sep is UNKNOWN else sep)))
                elif value is UNKNOWN:
                    out.extend([UNKNOWN, ""])
                else:
                    out.extend(text_of(value, env))     # join of one value is that value as text
            return _unique(out)
        if name == "format":
            if not args:
                return [UNKNOWN]
            pieces = [[t for v in values for t in text_of(v, env)] for values in args]
            if any(t is FROM_SCOPE for piece in pieces for t in piece):
                # Any text, in the template or an argument: the result may be any text (flagship slice 2d.19d).
                return [FROM_SCOPE]
            count = 1
            for p in pieces:
                count *= len(p)
                if count > EXPRESSION_VALUES:
                    raise TooMany(f"can give more than {EXPRESSION_VALUES:,} values")
            out = []
            if UNKNOWN in pieces[0]:
                # A template the checker does not know may give any argument, or all of them together.
                for arg in pieces[1:]:
                    out.extend(arg)
                if all(len(arg) == 1 for arg in pieces[1:]):
                    out.append("".join("" if a[0] is UNKNOWN else a[0] for a in pieces[1:]))
            for choice in _product(pieces):
                if any(p is UNKNOWN for p in choice):
                    out.append(UNKNOWN)
                text = _format("" if choice[0] is UNKNOWN else choice[0],
                               ["" if p is UNKNOWN else p for p in choice[1:]])
                if text is not None:
                    out.append(text)
            return _unique(out or [None])
        return [UNKNOWN]


_STAND_IN_TEMPLATE = re.compile(r"(?:\{[0-9]+\})+")


def _arg_end(toks: list, at: int) -> int:
    """The position of the `,` or `)` that ends the function's argument starting at `at`."""
    depth = 0
    pos = at
    while pos < len(toks):
        tok = toks[pos]
        if tok in (("op", "("), ("op", "[")):
            depth += 1
        elif tok in (("op", ")"), ("op", "]")):
            if depth == 0:
                return pos
            depth -= 1
        elif tok == ("op", ",") and depth == 0:
            return pos
        pos += 1
    return pos


def _is_caller_stand_in(args: list, first_arg) -> bool:
    """Whether `format`'s arguments are the checker's reading of a called workflow's input: a template of the
    places `{0}` to `{n}` in order, then `inputs.NAME` (or `inputs['NAME']`, or the `inputs` context read another way),
    then the callers' n values (`checker._CallerInputs.tail`)."""
    if len(args) < 3 or len(args[0]) != 1 or not isinstance(args[0][0], str) or not first_arg:
        return False
    template = args[0][0]
    if template != "".join("{" + str(n) + "}" for n in range(len(args) - 1)):
        return False
    kind, word = first_arg[0]
    return kind == "id" and word.lower() == "inputs"


def _interleave(pieces: list, sep: str) -> list:
    out: list = []
    for n, piece in enumerate(pieces):
        if n:
            out.append(sep)
        out.append(piece)
    return out


def _product(lists: list):
    return itertools.product(*lists)


_FORMAT_RE = re.compile(r"\{\{|\}\}|\{(\d+)\}")


def _format(template: str, args: list) -> str | None:
    """GitHub's `format`: `{N}` is argument N, `{{` and `}}` are braces. None where GitHub fails the step (an
    index with no argument)."""
    out: list = []
    pos = 0
    for match in _FORMAT_RE.finditer(template):
        out.append(template[pos:match.start()])
        token = match.group(0)
        if token == "{{":
            out.append("{")
        elif token == "}}":
            out.append("}")
        else:
            n = int(match.group(1))
            if n >= len(args):
                return None
            out.append(args[n])
        pos = match.end()
    out.append(template[pos:])
    return "".join(out)


def _number(text: str):
    try:
        if text.lower().startswith("0x"):
            return int(text, 16)
        if text.lower().startswith("0o"):
            return int(text[2:], 8)
        value = float(text)
        return int(value) if value.is_integer() and "." not in text and "e" not in text.lower() else value
    except ValueError:
        return UNKNOWN


def _reads_env(value) -> bool:
    return value is ENV_OBJECT or value is ALL_VALUES


def _compared(op: str, left: list, right: list) -> list:
    """A comparison gives true or false; where both sides are one known text or number it is worked out, as
    GitHub compares them (texts without regard to case), and otherwise it may be either."""
    if len(left) == 1 and len(right) == 1:
        a, b = left[0], right[0]
        if isinstance(a, str) and isinstance(b, str) and op in ("==", "!=") and a.isascii() and b.isascii():
            # GitHub compares texts without regard to case, letter by letter (.NET's ordinal comparison); outside
            # ASCII Python's mapping differs from it (`ß` and `SS`), so there the answer may be either (found by
            # the review of 2d.19).
            same = a.upper() == b.upper()
            return [same if op == "==" else not same]
        if (isinstance(a, (int, float)) and isinstance(b, (int, float)) and not isinstance(a, bool)
                and not isinstance(b, bool)):
            if any(isinstance(x, float) and math.isnan(x) for x in (a, b)):
                return [op == "!="]
            return [{"==": a == b, "!=": a != b, "<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]]
    return [True, False]


def possible_texts(body: str) -> list | None:
    """Every value the `${{ }}` body `body` may have, where each is a text, with every context the checker is
    not given read as a value it does not know (flagship slice 2d.39, for `runs-on`): `github.event_name ==
    'pull_request' && 'ubuntu-26.04-arm' || 'ubuntu-24.04'` gives both texts, since the comparison may be true or
    false and GitHub's `&&` and `||` give one operand or the other. None where any value may be other than a
    known text (a context's value, a number, true or false, null, an object or an array), where the body reads
    `env` at the head of a reference (the `env` context is not one `runs-on` may read), where GitHub's lexer
    (`expr.github_lexes`) or this reader refuses it, or where it is nested too deeply or has too many values."""
    if not expr_mod.github_lexes(body):
        return None
    try:
        toks = expr_mod.tokens(body)
        if not toks or head_reads_env(toks):
            return None
        values = _Reader(toks, Env([], "both")).read()
    except (Unread, RecursionError):
        return None
    if not values or not all(isinstance(value, str) for value in values):
        return None
    return values


# --------------------------------------------------------------------------------- the text
def head_reads_env(toks: list) -> bool:
    """Whether an expression's tokens hold `env` at the head of a reference (not `matrix.env`, not the text
    'env', not a function's name)."""
    for i, (kind, text) in enumerate(toks):
        if kind == "id" and text.lower() == "env":
            if i and toks[i - 1] == ("op", "."):
                continue
            return True
    return False


def spans(text: str) -> list:
    """(start, end, body) of each `${{ }}` in `text`, ended where GitHub's runner ends it: at the first `}}` that
    is not inside a single-quoted string (`expr.bodies`). An expression with no end is left out (GitHub refuses
    the workflow). Raises `expr.TooComplex` as `expr.bodies` does."""
    out: list = []
    budget = 8 * len(text) + 65536
    start = text.find(expr_mod.OPEN)
    quote_or_close = re.compile(r"'|\}\}")
    while start != -1:
        begin = start + len(expr_mod.OPEN)
        pos, in_string, end = begin, False, -1
        while True:
            match = quote_or_close.search(text, pos)
            budget -= (match.end() if match else len(text)) - pos
            if match is None:
                break
            if match.group(0) == "'":
                in_string = not in_string
                pos = match.end()
            elif in_string:
                pos = match.start() + 1
            else:
                end = match.start()
                break
        if budget < 0:
            raise expr_mod.TooComplex("too many unfinished ${{ expressions to read")
        if end == -1:
            break
        out.append((start, end + 2, text[begin:end]))
        start = text.find(expr_mod.OPEN, end + 2)
    return out


def names_read(text: str):
    """The names the `${{ }}` expressions of `text` read from `env` with `env.NAME` or `env['NAME']`, or None where
    one reads it any other way (`env[x]`, `(env).X`, `toJSON(env)`) or the text cannot be read. Used to keep the
    key of a reading small (found by the third review: a key of the whole `env` for each of 2,000 steps took
    1 GB)."""
    try:
        found = spans(text)
    except expr_mod.TooComplex:
        return None
    names: set = set()
    for _start, _end, body in found:
        toks = expr_mod.tokens(body)
        for i, (kind, word) in enumerate(toks):
            if kind != "id" or word.lower() != "env" or (i and toks[i - 1] == ("op", ".")):
                continue
            nxt = toks[i + 1:i + 4]
            if len(nxt) >= 2 and nxt[0] == ("op", ".") and nxt[1][0] == "id":
                names.add(nxt[1][1])
            elif len(nxt) == 3 and nxt[0] == ("op", "[") and nxt[1][0] == "str" and nxt[2] == ("op", "]"):
                names.add(nxt[1][1])
            else:
                return None
    return names


def relevant(name, names, case: str) -> bool:
    """Whether a scope's entry `name` can give a value to the expressions that read `names` (`names_read`)."""
    if names is None or not isinstance(name, str) or _YAML12_SCALAR.fullmatch(name):
        return True
    if name in names:
        return True
    if case == "exact":
        return False
    return not name.isascii() or any(fold(name) == fold(n) for n in names if isinstance(n, str))


def may_read_env(text: str) -> bool:
    return expr_mod.OPEN in text and _MAY_READ_ENV.search(text) is not None


class Plan:
    """What `put_in` will make of a text, worked out before any of it is made (found by the review of 2d.19:
    readings made first, and counted after, kept 1.2 GB for 600 steps past the workflow's bound): the units of the
    text with the values of their expressions, the characters of values put in in every reading (`size`, which
    the lanes ledger counts as D-138 counts `$NAME`), the characters the text made comes to past the text as
    written (`copies`: the first reading's values, and for each reading past the first its line again with its
    values), the most readings of one line (`readings`), and (start, end) of each expression whose text may hold
    what a scope written as one expression gives (`scoped`, flagship slice 2d.19d).

    `whole` (flagship slice 2d.34, the known reading only): True where every `${{ }}` of the text was worked out and
    every value each gave is a text, so the readings are every text GitHub may put in. False where an expression was
    left as written, or one of its values was left out: a value of another context (`inputs.f || '--yolo'` gives
    `--yolo` and a value the checker does not know), what a scope written as one expression may give, a true, a false
    or a number, a matrix row in which it gave no text, a text `fromJSON` was given that strict JSON refuses (the
    runner's reader takes more), and a line past the bound where some expressions are read alone. OBAAF-GHA-026 reads
    the readings in place of the text only where it is True, and only where at most one line has several readings."""

    __slots__ = ("units", "size", "copies", "readings", "scoped", "whole")

    def __init__(self, units, size, copies, readings, scoped=()) -> None:
        self.units, self.size, self.copies, self.readings = units, size, copies, readings
        self.scoped = tuple(scoped)
        self.whole = False


def plan(text: str, env: Env, room: int | None = None) -> Plan:
    """`_plan`, and where it refuses the text (`Unread`), the characters its work came to before it stopped, as the
    refusal's `spent`, so the caller can count them for the workflow too (found by the second review: 300 steps,
    each refused at its own bound, each worked to that bound)."""
    state = [0]
    try:
        return _plan(text, env, room, state)
    except (Unread, NoRoom) as error:
        error.spent = state[0]
        raise


def _plan(text: str, env: Env, room: int | None, state: list) -> Plan:
    """The `Plan` for `text`. Raises `Unread` (its text says why) where the checker does not work an expression
    out, or the readings would pass what it reads for one step; `NoRoom` where the text they make (the copies and
    the values in every reading) would pass `room`, the room left on the workflow's ledger, which is checked as
    the work goes, so a step past it costs little (found by the second review)."""
    room = COPIES_TEXT * 1000 if room is None else room
    whole_room = room
    scoped: list = []
    try:
        found = spans(text)
    except expr_mod.TooComplex as error:
        raise Unread(f"has {error}") from None
    work: list = []
    for start, end, body in found:
        try:
            toks = expr_mod.tokens(body)
        except RecursionError:
            raise Unread("is nested too deeply to read") from None
        if not head_reads_env(toks):
            continue
        try:
            values = _Reader(toks, env).read()
        except Unread as error:
            raise Unread(f"('{_short(text[start:end])}') {error}") from None
        except RecursionError:
            raise Unread(f"('{_short(text[start:end])}') is nested too deeply to read") from None
        texts: list = []
        for value in values:
            texts.extend(text_of(value, env))
        if any(t is FROM_SCOPE for t in texts):
            # GitHub puts in what that scope gives, which the checker does not read: like a value of another
            # context it makes no reading, and the lanes make the step an error where it stands where a command's
            # program goes (flagship slice 2d.19d; before, nothing was said, so `${{ env.AGENT }} -p x` was in no
            # agent lane, with no error).
            scoped.append((start, end))
        known = _unique([t for t in texts if t is not UNKNOWN and t is not FROM_SCOPE])
        # Each value is in at least one reading: what they come to is a floor of what the readings make.
        room -= sum(len(t) for t in known)
        state[0] = whole_room - room
        if room < 0:
            raise NoRoom
        # A value the checker does not know is the expression as written, which the lanes read anyway in the
        # lines as written; where the expression also has values it knows, only those are made into readings, so
        # the default idiom `${{ inputs.k || env.K }}` gives one reading, not two (found by the review: nine of
        # them in one `helm` command were an error).
        work.append((start, end, known or [text[start:end]]))
    if not work:
        return Plan([], 0, 0, 1, scoped)
    return _plan_units(text, work, room, whole_room, state, scoped)


def _plan_units(text: str, work: list, room: int, whole_room: int, state: list, scoped: list,
                what: str = "expressions that read `env`") -> Plan:
    """The second half of `_plan` (and of `_plan_known`, flagship slice 2d.32): `work`'s expressions, each
    (start, end, texts), joined into the units of `text` they stand in, with the readings each unit makes
    counted against the bounds before anything is made. `what` names the expressions in a refusal."""
    units_ = _units(text, [(start, end) for start, end, _texts in work])
    planned: list = []
    size = copies = firsts = 0
    most = 1
    w = 0
    for u_start, u_end in units_:
        here = []
        while w < len(work) and work[w][0] < u_end:
            here.append(work[w])
            w += 1
        if not here:
            continue
        several = [item for item in here if len(item[2]) > 1]
        count = 1
        for item in several:
            count *= len(item[2])
        limit = SINGLE_READINGS if len(several) <= 1 else LINE_READINGS
        if count > limit:
            raise Unread(f"holds {what} which together give more than {limit:,} readings of one line")
        most = max(most, count)
        # The readings' length, worked out without making them: each holds the line's text outside its
        # expressions, and each value of an expression is in count / (its number of values) of them.
        outside = (u_end - u_start) - sum(end - start for start, end, _texts in here)
        values = first = 0
        for _start, _end, texts in here:
            values += sum(len(t) for t in texts) * (count // len(texts))
            first += len(texts[0])
        size += values
        firsts += first
        # The copies are what the readings past the first make: the line's text outside its expressions again for
        # each, and the values in them (found by the second review: counting only the text outside let 100 lines
        # of five expressions with 1,000-character values make 768 MB). One reading's values are what GitHub puts
        # in, bounded for the workflow like any value (D-138).
        copies += (count - 1) * (outside + 1) + (values - first)
        state[0] = copies + firsts
        if copies > COPIES_TEXT:
            raise Unread(f"holds {what} whose readings come to more than {COPIES_TEXT:,} characters")
        # What the text made comes to: the first reading's values and the copies (found by the third review:
        # counting every reading's values again gave false errors earlier than D-138 gives them for `$NAME`).
        if copies + firsts > whole_room:
            raise NoRoom
        planned.append((u_start, u_end, here))
    return Plan(planned, size, copies + firsts, most, scoped)


def build(text: str, made: Plan) -> str:
    """The text a `Plan` says: each unit replaced by its readings, one per line."""
    out: list = []
    pos = 0
    for u_start, u_end, here in made.units:
        out.append(text[pos:u_start])
        pos = u_end
        readings = []
        for choice in _product([item[2] for item in here]):
            pieces = []
            at = u_start
            for (start, end, _texts), value in zip(here, choice):
                pieces.append(text[at:start])
                pieces.append(value)
                at = end
            pieces.append(text[at:u_end])
            readings.append("".join(pieces))
        out.append("\n".join(readings))
    out.append(text[pos:])
    return "".join(out)


def build_variant(text: str, made: Plan, j: int) -> str:
    """The text a `Plan` says with one reading of each unit, the `j`-th (counted round its readings), instead of all
    of them one per line (flagship slice 2d.32): what bash reads where a unit's readings, one under another, would
    each open a `$(` that only a later line closes."""
    out: list = []
    pos = 0
    for u_start, u_end, here in made.units:
        out.append(text[pos:u_start])
        pos = u_end
        at = u_start
        for start, end, texts in here:
            out.append(text[at:start])
            out.append(texts[j % len(texts)])
            at = end
        out.append(text[at:u_end])
    out.append(text[pos:])
    return "".join(out)


def put_in(text: str, env: Env) -> tuple:
    """(text, size, readings): `text` with each expression that reads `env` worked out, line by line, the
    characters of values put in, and the most readings made of one line (`plan` and `build`)."""
    made = plan(text, env)
    if not made.units:
        return text, 0, 1
    return build(text, made), made.size, made.readings


# --------------------------------------------------------------------------------- known expressions (2d.32)
# Flagship slice 2d.32 (#434 point 2): the lanes also work out the `${{ }}` expressions whose value the checker knows
# without `env`: one built from literals alone (`${{ fromJSON('"claude"') }}`, `${{ format('{0}{1}', 'cla', 'ude') }}`)
# and one that reads the job's matrix written out in the file (`${{ matrix.tool }}`). GitHub works these out before
# the shell starts as it does those that read `env` (2d.19), so `run: ${{ matrix.tool }} -p x` with `tool: [claude]`
# runs claude; before this slice such a job was in no agent lane.
_KNOWN_WHAT = "expressions"


def _heads(toks: list) -> set:
    """The contexts an expression's tokens read, in lower case: each name at the head of a reference (not after
    `.`, not a function's name, not `true`, `false`, `null`, `NaN` or `Infinity`)."""
    out = set()
    for i, (kind, text) in enumerate(toks):
        if kind != "id" or (i and toks[i - 1] == ("op", ".")):
            continue
        if i + 1 < len(toks) and toks[i + 1] == ("op", "("):
            continue
        low = text.lower()
        if low in ("true", "false", "null", "nan", "infinity"):
            continue
        out.add(low)
    return out


def adds_known(toks: list, matrix_known: bool) -> bool:
    """Whether the known reading (`plan_known`) may give an expression a text `plan` does not: it reads the matrix
    (where the job's matrix is written out), or it holds a literal text and reads no `env` (an expression that reads
    `env` is `plan`'s)."""
    heads = _heads(toks)
    if matrix_known and "matrix" in heads:
        return True
    return "env" not in heads and any(kind == "str" for kind, _text in toks)


def may_add_known(text: str, matrix_known: bool) -> bool:
    """A quick test: whether `text` may hold an expression `adds_known` takes (a literal text, or `matrix` where the
    job's matrix is written out)."""
    if expr_mod.OPEN not in text:
        return False
    return "'" in text or (matrix_known and re.search(r"\bmatrix\b", text, re.I) is not None)


def plan_known(text: str, env: Env, room: int | None = None) -> Plan:
    """`_plan_known`, and where it refuses the text, the characters its work came to (`spent`), as `plan` does."""
    state = [0]
    try:
        return _plan_known(text, env, room, state)
    except (Unread, NoRoom) as error:
        error.spent = state[0]
        raise


def _known_texts(values: list, env: Env) -> list:
    """The texts a known reading puts in for an expression's values: texts only (a true, false or a number names no
    program, and a comparison or a status function would only multiply a line's readings), with what `text_of` makes
    of null, an object or an array; not a value of another context or what an unread scope gives."""
    texts: list = []
    for value in values:
        if isinstance(value, (bool, int, float)) or value is UNKNOWN or value is FROM_SCOPE:
            continue
        texts.extend(t for t in text_of(value, env) if isinstance(t, str))
    return _unique(texts)


def _all_texts(values: list, env: Env) -> bool:
    """Whether `_known_texts` leaves none of `values` out (flagship slice 2d.34, for `Plan.whole`): each is a text,
    null, or an object or an array every text of which `text_of` knows; not a true, a false, a number, a value of
    another context, what an unread scope gives, or the whole `env`, whose values OBAAF-GHA-026 reads otherwise."""
    for value in values:
        if value is None or isinstance(value, str):
            continue
        if isinstance(value, bool) or not isinstance(value, (dict, list)):
            return False
        if not all(isinstance(t, str) for t in text_of(value, env)):
            return False
    return True


def _unit_readings(text: str, u_start: int, u_end: int, here: list, rows) -> tuple:
    """(readings, count, every) for one line of the known reading (`_plan_known`): `readings()` gives, for each
    reading, the value of each of `here`'s expressions in order, `count` how many there are, worked out before any is
    made, and `every` whether they are every combination of the values (not where the bound below reads some of the
    expressions on their own; flagship slice 2d.34). The expressions that read the matrix take one row's values together; the same expression written twice
    takes one value; the others are combined. Where that passes the bound, the expressions that also read a context
    the checker does not know are each read on their own, with the others at their first value, and only past the
    bound for what is left is the line refused (`Unread`)."""
    by_row = [item for item in here if item[3] is not None]
    full: dict = {}
    partly: dict = {}
    for item in here:
        if item[3] is None:
            (partly if item[5] else full).setdefault(item[2], item[4])
    projections = list(dict.fromkeys(tuple(item[3][r] for item in by_row) for r in range(len(rows)))) \
        if by_row else [()]
    row_count = sum(math.prod(len(t) for t in p) for p in projections)
    full_count = row_count * math.prod(len(t) for t in full.values())
    varying = (row_count > 1) + sum(len(t) > 1 for t in full.values())
    limit = SINGLE_READINGS if varying <= 1 else LINE_READINGS
    if full_count > limit:
        raise Unread(f"together they give more than {limit:,} readings of one line")
    names, others = list(full), list(partly)
    together = full_count * math.prod(len(t) for t in partly.values())
    varying_all = varying + sum(len(t) > 1 for t in partly.values())
    if together <= (SINGLE_READINGS if varying_all <= 1 else LINE_READINGS):
        choices = None
        count = together
    else:
        # Each such expression on its own and each two of them together, the others at their first value:
        # `./configure ${{ inputs.a && '--a' || '' }} ...` with eleven flags gives 67 readings, not 2,048 (found by
        # the first review: a false error), and a program and its keyword each from such an expression are still
        # read together (found by the second: `${{ inputs.agent && 'claude' || 'echo' }} ${{ inputs.h && '-p' || ''
        # }} ...` with nine flags after them).
        # Where even that passes the bound (a called workflow with 80 callers naming three inputs on one line), each
        # on its own.
        extra = [len(partly[name]) - 1 for name in others]
        pairs = sum(a * b for n, a in enumerate(extra) for b in extra[n + 1:])
        two = full_count * (1 + sum(extra) + pairs) <= SINGLE_READINGS
        count = full_count * (1 + sum(extra) + (pairs if two else 0))
        if count > SINGLE_READINGS:
            raise Unread(f"together they give more than {SINGLE_READINGS:,} readings of one line")
        base = {name: partly[name][0] for name in others}
        choices = [base]
        for n, name in enumerate(others):
            for value in partly[name][1:]:
                choices.append({**base, name: value})
                if not two:
                    continue
                for other in others[n + 1:]:
                    for second in partly[other][1:]:
                        choices.append({**base, name: value, other: second})

    def readings():
        for projection in projections:
            for picked in itertools.product(*projection, *(full[name] for name in names)):
                rowed, fixed = picked[:len(by_row)], dict(zip(names, picked[len(by_row):]))
                tails = (itertools.product(*(partly[name] for name in others)) if choices is None else
                         (tuple(choice[name] for name in others) for choice in choices))
                for tail in tails:
                    chosen = {**fixed, **dict(zip(others, tail))}
                    rowed_iter = iter(rowed)
                    yield [next(rowed_iter) if item[3] is not None else chosen[item[2]] for item in here]
    return readings, count, choices is None


def _fill(text: str, u_start: int, u_end: int, here: list, values: list) -> str:
    pieces = []
    at = u_start
    for (start, end, *_rest), value in zip(here, values):
        pieces.append(text[at:start])
        pieces.append(value)
        at = end
    pieces.append(text[at:u_end])
    return "".join(pieces)


def _plan_known(text: str, env: Env, room: int | None, state: list) -> Plan:
    """The `Plan` of the known reading of `text` (flagship slice 2d.32): every `${{ }}` the checker can give a text
    is worked out, with `env` (the step's scopes), the job's matrix (`env.matrix`, where written out) and literals,
    as `_plan` works out those that read `env`, line by line and within the same bounds (`_known_texts` says which
    values are put in). A value of another context is not put in, except as `_Reader` reads it in a piece of a text
    (an empty text in `format('{0}x', github.y)`, as for `env`); where an expression has no text the checker knows it
    is read as written. Empty (no units) where no expression adds what `plan` does not (`adds_known`).

    Where the matrix's rows are known (`Matrix.rows`), an expression that reads it is worked out row by row, and the
    expressions of one line that read it take the values of one row together, as GitHub gives them in one job: a
    line naming `${{ matrix.build }}` three times over 19 rows has 19 readings, not 19 x 19 x 19. Elsewhere the same
    expression written twice in a line takes one value in each reading.

    It raises `Unread` where an expression that adds to `plan` is one the reader refuses (a form it does not read,
    a NUL `fromJSON` makes, more values than it reads) or the readings pass a bound, and `NoRoom` past `room`:
    the lanes make the step an error of its file then, as for an expression that reads `env`."""
    room = COPIES_TEXT * 1000 if room is None else room
    whole_room = room
    try:
        found = spans(text)
    except expr_mod.TooComplex as error:
        raise Unread(f"the text has {error}") from None
    table = env.matrix
    rows = table.rows if table is not None else None
    parsed: list = []
    adds = False
    for start, end, body in found:
        try:
            toks = expr_mod.tokens(body)
        except RecursionError:
            raise Unread("one is nested too deeply to read") from None
        added = adds_known(toks, table is not None)
        adds = adds or added
        parsed.append((start, end, body, toks, added))
    if not adds:
        return Plan([], 0, 0, 1, ())
    # Each expression's texts are worked out once for the same body (found by the review: 2,000 lines naming
    # `${{ matrix.k }}` over 256 rows read each line's expression 256 times).
    memo: dict = {}
    items: list = []        # (start, end, key, per_row or None, texts or None, partly)
    whole = True
    for start, end, body, toks, added in parsed:
        written = text[start:end]
        key = tuple(toks)
        heads = _heads(toks)
        # An expression that also reads a context the checker does not know (`inputs.x && '--flag' || ''`) is read
        # line by line on its own where the line's readings would pass the bound (`_unit_readings`).
        partly = bool(heads - {"env", "matrix"}) or ("matrix" in heads and table is None)
        by_row = rows is not None and "matrix" in heads
        if key not in memo:
            try:
                if by_row:
                    per_row = []
                    every = True
                    try:
                        for row in rows:
                            env.matrix = row
                            env.loose = False
                            values = _Reader(toks, env).read()
                            per_row.append(tuple(_known_texts(values, env)))
                            every = every and bool(per_row[-1]) and _all_texts(values, env) and not env.loose
                    finally:
                        env.matrix = table
                    memo[key] = (tuple(per_row), None, every)
                else:
                    env.loose = False
                    values = _Reader(toks, env).read()
                    texts = tuple(_known_texts(values, env))
                    memo[key] = (None, texts, bool(texts) and _all_texts(values, env) and not env.loose)
            except (Unread, RecursionError) as error:
                if not added:
                    # `plan`'s to refuse, where it reads `env`; another context's otherwise
                    memo[key] = (None, (), False)
                else:
                    why = error if isinstance(error, Unread) else "is nested too deeply to read"
                    raise Unread(f"one ('{_short(written)}') {why}") from None
        per_row, texts, every = memo[key]
        # Every value of every expression a text (`Plan.whole`, flagship slice 2d.34); an expression read as written,
        # or a value left out, makes the plan not whole.
        whole = whole and every
        if per_row is not None:
            if not any(per_row):
                continue
            per_row = [row_texts or (written,) for row_texts in per_row]
            known = _unique([t for row_texts in per_row for t in row_texts])
        else:
            if not texts:
                continue
            known = list(texts)
        room -= sum(len(t) for t in known)
        state[0] = whole_room - room
        if room < 0:
            raise NoRoom
        items.append((start, end, key, per_row, known if per_row is None else None, partly))
    if not items:
        return Plan([], 0, 0, 1, ())
    work: list = []
    made = 0
    i = 0
    for u_start, u_end in _units(text, [(start, end) for start, end, *_rest in items]):
        here = []
        while i < len(items) and items[i][0] < u_end:
            here.append(items[i])
            i += 1
        if not here:
            continue
        readings, count, every = _unit_readings(text, u_start, u_end, here, rows)
        whole = whole and every
        # What the readings come to, at most, before any is made: the line's text outside its expressions and the
        # longest value of each expression, in each reading.
        outside = (u_end - u_start) - sum(end - start for start, end, *_rest in here)
        longest = sum(max(len(t) for texts in item[3] for t in texts) if item[3] is not None else
                      max(len(t) for t in item[4]) for item in here)
        made += count * (outside + longest + 1)
        state[0] = made
        if made > COPIES_TEXT:
            raise Unread(f"their readings come to more than {COPIES_TEXT:,} characters")
        if made > whole_room:
            raise NoRoom
        built = list(dict.fromkeys(_fill(text, u_start, u_end, here, choice) for choice in readings()))
        if built:
            work.append((u_start, u_end, built))
    if not work:
        return Plan([], 0, 0, 1, ())
    made_plan = _plan_units(text, work, room, whole_room, state, [], _KNOWN_WHAT)
    made_plan.whole = whole
    return made_plan


def _units(text: str, spans_: list) -> list:
    """(start, end) of each line of `text` that holds a span, joined with the lines a backslash continues and the
    lines a span reaches into, in order; lines with no span are left out."""
    lines: list = []
    pos = 0
    for line in text.split("\n"):
        lines.append([pos, pos + len(line)])
        pos += len(line) + 1
    # Join a line ending in a backslash with the next.
    merged: list = []
    for start, end in lines:
        if merged and text[merged[-1][0]:merged[-1][1]].endswith("\\"):
            merged[-1][1] = end
        else:
            merged.append([start, end])
    out: list = []
    i = 0
    for start, end in spans_:
        while i < len(merged) and merged[i][1] < start:
            i += 1
        if i >= len(merged):
            break
        unit = [merged[i][0], merged[i][1]]
        j = i
        while unit[1] < end and j + 1 < len(merged):
            j += 1
            unit[1] = merged[j][1]
        if out and out[-1][1] >= unit[0]:
            out[-1][1] = max(out[-1][1], unit[1])
        else:
            out.append(unit)
        i = j
    return [tuple(u) for u in out]


def _short(text: str) -> str:
    one = " ".join(text.split())
    return one if len(one) <= 60 else one[:57] + "..."
