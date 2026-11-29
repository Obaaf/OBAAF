"""Flagship slice 2d.37: a field an expression reads only to compare or test is not text it expands.

`expr.refs` gives every context an expression reads, and OBAAF-GHA-010 and the readers of what an `env`, matrix,
input or output value holds (and so OBAAF-GHA-028) took each one as text the expression may expand. A comparison,
`!`, `contains`, `startsWith`, `endsWith` and the status functions give true or false, and `a && b` gives `a` only
when `a` is falsy (null, false, 0, NaN or ''), so none of those hold an outsider's text. On a corpus of 1,341
workflow files from 40 public repositories this class gave the only false highs of the two rules found:
facebook/react's `(github.event.pull_request.head.repo.full_name != github.repository && '--noVerify') || ''`
(OBAAF-GHA-010) and electron/electron's `startsWith(github.head_ref, 'roller/')`, handed to a called workflow as
a boolean input (two high and three medium OBAAF-GHA-028).

The grammar and the values are GitHub's own expression implementation's (actions/languageservices,
`expressions/src/parser.ts`, `evaluator.ts`, `result.ts`, `funcs/case.ts`, read at 8e5973b on 2026-11-29). None of
these workflows has been run on GitHub.
"""

import json
import random
import time
import unittest

from helpers import TempDir

from obaaf import checker
from obaaf.checker import expr

PRT = "pull_request_target"


def check(files: dict):
    with TempDir() as tmp:
        root = tmp / "repo"
        (root / ".github" / "workflows").mkdir(parents=True)
        (root / ".github" / "CODEOWNERS").write_text("* @example/maintainers\n", encoding="utf-8")
        for name, text in files.items():
            (root / ".github" / "workflows" / name).write_text(text, encoding="utf-8")
        return checker.check(root)


def findings(files, rule):
    result = check(files)
    return [(f.severity, f.message) for f in result.findings if f.rule == rule], result.errors


def run_job(run, on=PRT, env="", job_env="", extra_jobs="", outputs=""):
    step_env = "".join(f"          {pair}\n" for pair in env.splitlines() if pair)
    jenv = "".join(f"      {pair}\n" for pair in job_env.splitlines() if pair)
    lines = "".join(f"          {line}\n" for line in run.splitlines())
    return (f"on: {on}\npermissions:\n  contents: read\njobs:\n{extra_jobs}  work:\n    runs-on: ubuntu-latest\n"
            + outputs + (f"    env:\n{jenv}" if jenv else "")
            + "    steps:\n      - name: Work\n" + (f"        env:\n{step_env}" if step_env else "")
            + f"        run: |\n{lines}")


def kept(body):
    """The dotted references `value_body` keeps (`refs` reads `true`, `false` and `null` as names too)."""
    return sorted(expr.dotted(ref.path) for ref in expr.refs(expr.value_body(body))
                  if expr.dotted(ref.path) not in ("true", "false", "null"))


class ValueBodyTest(unittest.TestCase):
    def test_parts_that_give_no_text(self):
        for body in ["github.head_ref == 'main'", "github.event.issue.title != ''", "github.event.issue.title < 'b'",
                     "github.event.issue.title <= 'b'", "github.event.issue.title > 'b'",
                     "github.event.issue.title >= 'b'", "!github.event.issue.title", "!!github.event.issue.title",
                     "contains(github.event.issue.title, 'bug')", "CONTAINS(github.event.issue.title, 'bug')",
                     "startsWith(github.head_ref, 'roller/')", "StartsWith(github.head_ref, 'x')",
                     "endsWith(github.head_ref, 'x')", "contains(github.event.pull_request.labels.*.name, 'ok')",
                     "github.event.issue.title && true", "(github.event.issue.title == 'x').length",
                     "contains(github.event.issue.title, 'x').y", "!(github.event.issue.title)",
                     "github.event.issue.title == 'a' || github.head_ref != 'b'",
                     "github.event.issue.title && github.head_ref == 'x'"]:
            with self.subTest(body=body):
                self.assertEqual(kept(body), [])

    def test_parts_that_can_give_text_are_kept(self):
        cases = {
            "github.event.issue.title": ["github.event.issue.title"],
            "github.event.issue.title || 'none'": ["github.event.issue.title"],
            "'x' && github.event.issue.title": ["github.event.issue.title"],
            "github.head_ref == 'x' && github.event.issue.title": ["github.event.issue.title"],
            "github.head_ref == 'x' || github.event.issue.title": ["github.event.issue.title"],
            "github.event.issue.body && github.event.issue.title || github.head_ref":
                ["github.event.issue.title", "github.head_ref"],
            "format('{0}', github.event.issue.title)": ["github.event.issue.title"],
            "format('{0}', github.event.issue.title == 'x')": [],
            "toJSON(github.event)": ["github.event"],
            "fromJSON(github.event.issue.title).x": ["github.event.issue.title"],
            "join(github.event.pull_request.labels.*.name, ' ')": ["github.event.pull_request.labels.*.name"],
            "hashFiles(github.event.issue.title)": ["github.event.issue.title"],
            "(github.event.issue.title)": ["github.event.issue.title"],
            "(github.event.issue).title": ["github.event.issue.title"],
            "(github.event.issue.body && github.event.issue).title": ["github.event.issue.title"],
            "(github.head_ref == 'x' && github.event.issue || github.event.comment).body":
                ["github.event.comment.body", "github.event.issue.body"],
            # A group of `||` is true or false only when every operand is, and one of `&&` when its last is.
            "(github.head_ref == 'x' || github.event.issue).title": ["github.event.issue.title"],
            "(github.head_ref == 'x' && github.event.issue).title": ["github.event.issue.title"],
            # Here both operands are put out anyway (the first as an operand of `&&`, the last as a comparison).
            "(github.event.issue && github.head_ref == 'x').title": [],
            "case(github.event.issue.title == 'x', github.event.issue.body, 'd')": ["github.event.issue.body"],
            "case(github.head_ref, 'a', github.event.issue.title)": ["github.event.issue.title"],
            "success(github.event.issue.title)": ["github.event.issue.title"],
            # An index is read as written: what it reads is read, as `refs` reads it.
            "github.event[github.head_ref == 'x']": ["github.event.[...]", "github.head_ref"],
        }
        for body, want in cases.items():
            with self.subTest(body=body):
                self.assertEqual(kept(body), want)

    def test_precedence_follows_githubs_parser(self):
        # actions/languageservices expressions/testdata/operators_precedence.json, with contexts for numbers.
        self.assertEqual(kept("a == a && b"), ["b"])           # == binds tighter than &&
        self.assertEqual(kept("a == (a && b)"), [])
        self.assertEqual(kept("a || b && c"), ["a", "c"])      # && binds tighter than ||
        self.assertEqual(kept("(a || b) && c"), ["c"])
        self.assertEqual(kept("!a.b"), [])                      # . binds tighter than !
        self.assertEqual(kept("(!a).b"), [])
        self.assertEqual(kept("!a < b || c"), ["c"])
        self.assertEqual(kept("a < b == c || d"), ["d"])

    def test_what_the_reader_does_not_take_is_read_as_written(self):
        for body in ["a = b", "a & b", "a | b", "github.event.issue.title == 'x'", "'open == x",
                     "a == b c", "a.", "a ==", "contains(a, b", "github.head_ref == 'x')", "a$ == b",
                     "x == 'a'.b", "1x == a", "- == a", "a *", "true.x == a", "а == b"]:
            with self.subTest(body=body):
                self.assertEqual(expr.value_body(body), body)

    def test_nesting_past_the_limit_is_read_as_written(self):
        deep = "(" * 70 + "github.head_ref == 'x'" + ")" * 70
        self.assertEqual(expr.value_body(deep), deep)
        bangs = "!" * 70 + "github.head_ref"
        self.assertEqual(expr.value_body(bangs), bangs)

    def test_cost_is_linear(self):
        body = " || ".join(f"contains(github.event.issue.title, 'w{n}') && 'v{n}'" for n in range(20000))
        start = time.perf_counter()
        expr.value_body(body)
        self.assertLess(time.perf_counter() - start, 5.0)


# ---------------------------------------------------------------- a property test against GitHub's values
# A small evaluator with the semantics of actions/languageservices' evaluator.ts for what decides what a value is
# made of: `&&` gives the first falsy operand (null, false, 0, NaN, '') or the last, `||` the first truthy or the
# last, a comparison and `!` true or false, `contains`/`startsWith`/`endsWith` true or false, `format`, `join` and
# `toJSON` their arguments' text, `fromJSON` what its text holds (an error where it is not JSON), `case` the value
# after the first predicate that is true (a predicate that is not a boolean is an error), a field of anything but
# an object null. Each leaf is its own context, so each reference is checked on its own; a context holds a marker
# text, an object, an array or JSON text holding one, or a falsy value. The text is written with only the
# parentheses GitHub's precedence needs (and some more), so a reader with another precedence reads another tree.
# Whenever a marker is in the result, its reference must be one `value_body` keeps.

_PREC = {"or": 1, "and": 2, "eq": 3, "cmp": 4, "not": 5}


class _Error(Exception):
    pass


def _falsy(v):
    return v is None or v is False or v == "" or (isinstance(v, (int, float)) and not isinstance(v, bool)
                                                  and (v == 0 or v != v))


def _text(v):
    if v is None:
        return ""
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, (dict, list)):
        return json.dumps(v)
    return str(v)


def _gen(rng, depth, names):
    if depth <= 0 or rng.random() < 0.2:
        if rng.random() < 0.6:
            names.append(f"c{len(names)}")
            return ("ctx", names[-1], rng.random() < 0.3)               # with `.f` after it
        return ("lit", rng.choice(["'x'", "''", "true", "false", "null", "0", "1", "'y'", "NaN"]))
    kind = rng.choice(["or", "and", "eq", "cmp", "not", "fn", "fmt", "case", "field", "json", "join", "tojson"])
    if kind in ("or", "and"):
        return (kind, [_gen(rng, depth - 1, names) for _ in range(rng.randint(2, 3))])
    if kind == "eq":
        return ("eq", rng.choice(["==", "!="]), _gen(rng, depth - 1, names), _gen(rng, depth - 1, names))
    if kind == "cmp":
        return ("cmp", rng.choice(["<", "<=", ">", ">="]), _gen(rng, depth - 1, names), _gen(rng, depth - 1, names))
    if kind == "not":
        return ("not", _gen(rng, depth - 1, names))
    if kind == "fn":
        return ("fn", rng.choice(["contains", "startsWith", "ENDSWITH"]), _gen(rng, depth - 1, names),
                _gen(rng, depth - 1, names))
    if kind == "fmt":
        return ("fmt", [_gen(rng, depth - 1, names) for _ in range(rng.randint(1, 2))])
    if kind == "case":
        return ("case", _gen(rng, depth - 1, names), _gen(rng, depth - 1, names), _gen(rng, depth - 1, names))
    if kind in ("field", "json", "join", "tojson"):
        return (kind, _gen(rng, depth - 1, names))
    raise AssertionError(kind)


def _render(node, rng):
    """(text, precedence): 6 for what may be indexed (a context, a call, a group), 7 for a literal."""
    sp = lambda: rng.choice(["", " ", "  ", "\t", "\n"])           # noqa: E731

    def wrap(child, needed):
        text, prec = _render(child, rng)
        if prec < needed or rng.random() < 0.1:
            return "(" + sp() + text + sp() + ")"
        return text

    kind = node[0]
    if kind == "ctx":
        return node[1] + (".f" if node[2] else ""), 6
    if kind == "lit":
        return node[1], 7
    if kind in ("or", "and"):
        op = "||" if kind == "or" else "&&"
        return (sp() + op + sp()).join(wrap(n, _PREC[kind] + 1) for n in node[1]), _PREC[kind]
    if kind in ("eq", "cmp"):
        p = _PREC[kind]
        return wrap(node[2], p) + sp() + node[1] + sp() + wrap(node[3], p + 1), p
    if kind == "not":
        return "!" + sp() + wrap(node[1], 5), 5
    if kind == "fn":
        return node[1] + "(" + _render(node[2], rng)[0] + "," + sp() + _render(node[3], rng)[0] + ")", 6
    if kind == "fmt":
        return "format('" + "".join("{%d}" % n for n in range(len(node[1]))) + "', " + \
            ", ".join(_render(n, rng)[0] for n in node[1]) + ")", 6
    if kind == "case":
        return "case(" + ", ".join(_render(n, rng)[0] for n in node[1:]) + ")", 6
    if kind == "field":
        text, prec = _render(node[1], rng)
        return (text if prec == 6 else "(" + text + ")") + ".f", 6
    name = {"json": "fromJSON", "join": "join", "tojson": "toJSON"}[kind]
    return name + "(" + _render(node[1], rng)[0] + ")", 6


def _eval(node, values):
    kind = node[0]
    if kind == "ctx":
        v = values[node[1]]
        if node[2]:
            return v.get("f") if isinstance(v, dict) else None
        return v
    if kind == "lit":
        return {"'x'": "x", "''": "", "true": True, "false": False, "null": None, "0": 0, "1": 1, "'y'": "y",
                "NaN": float("nan")}[node[1]]
    if kind == "or":
        for n in node[1]:
            r = _eval(n, values)
            if not _falsy(r):
                return r
        return r
    if kind == "and":
        for n in node[1]:
            r = _eval(n, values)
            if _falsy(r):
                return r
        return r
    if kind in ("eq", "cmp", "fn"):
        left, right = _text(_eval(node[2], values)), _text(_eval(node[3], values))
        return (left.lower() == right.lower()) != (node[1] == "!=") if kind == "eq" else left < right
    if kind == "not":
        return _falsy(_eval(node[1], values))
    if kind == "fmt":
        return "".join(_text(_eval(n, values)) for n in node[1])
    if kind == "case":
        p = _eval(node[1], values)
        if not isinstance(p, bool):
            raise _Error("a predicate that is not true or false")
        return _eval(node[2], values) if p else _eval(node[3], values)
    v = _eval(node[1], values)
    if kind == "field":
        return v.get("f") if isinstance(v, dict) else None
    if kind == "json":
        try:
            return json.loads(_text(v))
        except ValueError:
            raise _Error("not JSON") from None
    if kind == "join":
        return ",".join(_text(x) for x in v) if isinstance(v, list) else _text(v)
    return json.dumps(v)                         # toJSON


class ValuePropertyTest(unittest.TestCase):
    def test_no_reference_whose_text_reaches_the_value_is_put_out(self):
        rng = random.Random(2037)
        checked = 0
        for _ in range(4000):
            names: list = []
            tree = _gen(rng, rng.randint(1, 5), names)
            body = _render(tree, rng)[0]
            kept_names = {ref.path[0].value for ref in expr.refs(expr.value_body(body))}
            for _ in range(6):
                values = {}
                for name in names:
                    marker = f"<{name}>"
                    values[name] = rng.choice([marker, "", None, 0, 1, "0", False, True, {"f": marker}, {"f": ""},
                                               [marker], json.dumps(marker), json.dumps({"f": marker})])
                try:
                    result = _eval(tree, values)
                except _Error:
                    continue
                shown = _text(result)
                for name in names:
                    if f"<{name}>" in shown:
                        checked += 1
                        self.assertIn(name, kept_names, f"{body!r} gave {shown!r} with {values!r}")
        self.assertGreater(checked, 1000)

    def test_a_reader_with_another_precedence_is_caught(self):
        # The test above would pass a reader that swaps `&&` and `||`; check that it does not.
        original = expr._ValueParser.expression

        def swapped(parser):
            parser.depth += 1
            try:
                return parser.logical("&&", lambda: parser.logical("||", parser.equality))
            finally:
                parser.depth -= 1
        expr._ValueParser.expression = swapped
        expr.value_body.cache_clear()
        try:
            with self.assertRaises(AssertionError):
                self.test_no_reference_whose_text_reaches_the_value_is_put_out()
        finally:
            expr._ValueParser.expression = original
            expr.value_body.cache_clear()

    def test_what_is_left_is_read_again_the_same_way(self):
        rng = random.Random(7)
        for _ in range(2000):
            body = _render(_gen(rng, rng.randint(1, 5), []), rng)[0]
            rewritten = expr.value_body(body)
            # What is left is an expression the reader takes again, with no more references to put out.
            self.assertEqual(kept(rewritten), kept(body))
            self.assertLessEqual(set(kept(body)), {expr.dotted(r.path) for r in expr.refs(body)})


# ---------------------------------------------------------------- the rules
class InjectionTest(unittest.TestCase):
    def test_a_comparison_or_test_in_a_script_is_not_expanded(self):
        for expression in ["github.event.pull_request.title == 'x'", "startsWith(github.head_ref, 'roller/')",
                           "contains(github.event.pull_request.body, 'skip ci')",
                           "(github.event.pull_request.head.repo.full_name != github.repository && '--noVerify') || ''",
                           "!github.event.pull_request.title",
                           "case(github.head_ref == 'main', 'prod', 'dev')"]:
            with self.subTest(expression=expression):
                found, errors = findings({"wf.yml": run_job("echo ${{ " + expression + " }}")}, "OBAAF-GHA-010")
                self.assertEqual((found, errors), ([], []))

    def test_text_an_expression_can_give_is_still_expanded(self):
        for expression in ["github.event.pull_request.title || 'x'", "github.head_ref == 'x' && github.head_ref",
                           "format('{0}', github.event.pull_request.title)",
                           "case(github.head_ref == 'main', github.event.pull_request.title, 'dev')",
                           "github.event.pull_request.title"]:
            with self.subTest(expression=expression):
                found, _ = findings({"wf.yml": run_job("echo ${{ " + expression + " }}")}, "OBAAF-GHA-010")
                self.assertEqual([severity for severity, _ in found], ["high"])

    def test_through_env_an_output_and_the_matrix(self):
        boolean = "${{ startsWith(github.head_ref, 'r/') }}"
        through_env = run_job("echo ${{ env.FULL }}", job_env=f"FULL: {boolean}")
        self.assertEqual(findings({"wf.yml": through_env}, "OBAAF-GHA-010")[0], [])
        through_env = run_job("echo ${{ env.FULL }}", job_env="FULL: ${{ github.head_ref || 'x' }}")
        self.assertEqual(len(findings({"wf.yml": through_env}, "OBAAF-GHA-010")[0]), 1)
        producer = ("  pick:\n    runs-on: ubuntu-latest\n    outputs:\n      full: OUT\n"
                    "    steps:\n      - run: echo\n")
        for value, want in ((boolean, 0), ("${{ github.head_ref }}", 1)):
            with self.subTest(output=value):
                wf = run_job("echo ${{ needs.pick.outputs.full }}", extra_jobs=producer.replace("OUT", value))
                wf = wf.replace("  work:\n    runs-on: ubuntu-latest\n", "  work:\n    needs: pick\n    runs-on: ubuntu-latest\n")
                self.assertEqual(len(findings({"wf.yml": wf}, "OBAAF-GHA-010")[0]), want)
        for value, want in (("${{ github.event.pull_request.title == 'a' }}", 0),
                            ("${{ github.event.pull_request.title }}", 1)):
            with self.subTest(matrix=value):
                wf = run_job("echo ${{ matrix.x }}").replace(
                    "    runs-on: ubuntu-latest\n    steps:",
                    f"    runs-on: ubuntu-latest\n    strategy:\n      matrix:\n        x: [\"{value}\"]\n    steps:")
                self.assertEqual(len(findings({"wf.yml": wf}, "OBAAF-GHA-010")[0]), want)


class RunnerFileTest(unittest.TestCase):
    def test_a_boolean_in_env_written_to_github_env(self):
        script = 'echo "KEY=${BUILD}_x" >> "$GITHUB_ENV"'
        quiet = run_job(script, env="BUILD: ${{ startsWith(github.head_ref, 'r/') && 'full' || 'part' }}")
        self.assertEqual(findings({"wf.yml": quiet}, "OBAAF-GHA-028"), ([], []))
        loud = run_job(script, env="BUILD: ${{ github.head_ref || 'part' }}")
        self.assertEqual([s for s, _ in findings({"wf.yml": loud}, "OBAAF-GHA-028")[0]], ["high"])

    def test_electron_s_shape_a_boolean_handed_to_a_called_workflow(self):
        called = ("on:\n  workflow_call:\n    inputs:\n      full:\n        type: boolean\n"
                  "permissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
                  "    env:\n      LIST: ${{ !inputs.full && 'some.txt' || '' }}\n      KIND: ${{ inputs.full }}\n"
                  "    steps:\n      - run: |\n          echo \"KEY=${KIND}_${LIST}\" >> $GITHUB_ENV\n")
        caller = ("on: pull_request_target\npermissions:\n  contents: read\njobs:\n  call:\n"
                  "    uses: ./.github/workflows/called.yml\n    with:\n      full: GIVEN\n")
        for given, want in (("${{ github.event_name != 'pull_request' || startsWith(github.head_ref, 'roller/') }}", []),
                            ("${{ github.head_ref }}", ["high"])):
            with self.subTest(given=given):
                found, errors = findings({"called.yml": called, "caller.yml": caller.replace("GIVEN", given)},
                                         "OBAAF-GHA-028")
                self.assertEqual(([s for s, _ in found], errors), (want, []))


if __name__ == "__main__":
    unittest.main()
