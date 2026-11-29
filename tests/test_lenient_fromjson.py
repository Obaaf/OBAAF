"""Flagship slice 2d.35 (#444, item 1): `fromJSON` of text strict JSON refuses but the runner's reader takes.

GitHub's `fromJSON` reads with Newtonsoft's `JToken.ReadFrom`, which takes more than strict JSON: a string in single
quotes, text after the first value, comments, a property name without quotes and a comma before `]` or `}`. The
checker read every such text as null (`GitHub fails the step`), so `run: ${{ fromJSON('''claude''') }} -p x` on
`pull_request_target` with a model key was `trusted (default)`, with no agent rule. Now the lanes read what that
reader may make of the text (`env_expr._lenient_json`) beside null; what GitHub's runner does with each form has not
been checked on GitHub, so OBAAF-GHA-026 keeps the text as written beside it (`Plan.whole`, slice 2d.34).
"""

import time
import unittest

from test_env_expressions import problems as problems_of
from test_known_expression_options import CANNOT_TELL, HIGH, SKIP, gha026
from test_known_expressions import lane, matrix, target

from obaaf.checker import env_expr

FORMS = ("'''claude'''", "'\"claude\" x'", "'[\"claude\",]'", "'/*c*/\"claude\"'", "'// c\n\"claude\"'",
         "'{f: ''claude''}'", "'{\"f\": \"claude\",}'", "' \"claude\"'")


def run_of(form: str) -> str:
    """`${{ fromJSON(<form>) }} -p x`, taking the field `f` where the form is an object and item 0 where a list."""
    tail = ".f" if "f" in form.split("claude")[0] else "[0]" if form.startswith("'[") else ""
    return "${{ fromJSON(" + form + ")" + tail + " }} -p x"


class TheIssueCaseTest(unittest.TestCase):
    def test_each_form_is_an_agent_job(self):
        for form in FORMS:
            with self.subTest(form=form):
                text = target(run_of(form))
                self.assertEqual(problems_of(text), [])
                self.assertEqual(lane(text), "agent")

    def test_strict_json_reads_as_before(self):
        self.assertEqual(lane(target("${{ fromJSON('\"claude\"') }} -p x")), "agent")
        self.assertEqual(lane(target("${{ fromJSON('\"echo\"') }} -p x")), "trusted")

    def test_what_the_reader_does_not_take_stays_null(self):
        # A bare word, an escape JSON does not have, a text that ends inside a value, two commas.
        for form in ("'claude'", "'\"cla\\qude\"'", "'''claude'", "'[\"claude\",,]'", "'claudeish'"):
            with self.subTest(form=form):
                self.assertEqual(lane(target("${{ fromJSON(" + form + ") }} -p x")), "trusted")

    def test_through_env_and_the_matrix(self):
        self.assertEqual(lane(target("${{ fromJSON(env.A) }} -p x", step_env="{A: \"'claude'\"}")), "agent")
        self.assertEqual(lane(target("${{ fromJSON(matrix.a) }} -p x", extra=matrix("a: [\"'claude'\"]"))), "agent")


class TheRuleTest(unittest.TestCase):
    """OBAAF-GHA-026: the option is found, and the text as written stays "cannot tell" beside it (not whole)."""

    def test_a_warned_option_in_single_quotes(self):
        self.assertEqual(gha026(target("claude ${{ fromJSON('''" + SKIP + "''') }} -p x")),
                         sorted(CANNOT_TELL + HIGH))

    def test_through_env(self):
        # As before: D-143 does not work `fromJSON(env.F)` out for the rule, so it stays "cannot tell".
        found = gha026(target("claude ${{ fromJSON(env.F) }} -p x", step_env="{F: \"'" + SKIP + "'\"}"))
        self.assertEqual(found, CANNOT_TELL)

    def test_harmless(self):
        self.assertEqual(gha026(target("claude ${{ fromJSON('''--verbose''') }} -p x")), CANNOT_TELL)


class TheBoundTest(unittest.TestCase):
    def test_the_reading_is_in_place_of_null_so_no_line_doubles(self):
        # The review: put in beside null, each such `fromJSON` doubled its line's readings, so 600 rows passed the bound
        # where 2d.34 read them: the high was lost, or the job left the agent lane, for an error of the file.
        rows = ", ".join(f"--v{n}" for n in range(599)) + f", {SKIP}"
        text = target("claude ${{ matrix.f }} ${{ fromJSON('''--verbose''') }} -p x", extra=matrix(f"f: [{rows}]"))
        self.assertIn(("high", "command-option"), gha026(text))
        tools = ", ".join(f"t{n}" for n in range(599)) + ", claude"
        text = target("${{ matrix.tool }} ${{ fromJSON('''--verbose''') }} -p x", extra=matrix(f"tool: [{tools}]"))
        self.assertEqual(problems_of(text), [])
        self.assertEqual(lane(text), "agent")
        flags = " ".join(f"${{{{ fromJSON('''--f{n}''') }}}}" for n in range(11))
        self.assertEqual(problems_of(target(f"claude {SKIP} {flags} -p x")), [])


class TheReaderTest(unittest.TestCase):
    def read(self, text):
        found = env_expr._lenient_json(text)
        return "not read" if found is env_expr._NOT_READ else found

    def test_values(self):
        self.assertEqual(self.read("'a'"), "a")
        self.assertEqual(self.read("'it\\'s'"), "it's")
        self.assertEqual(self.read('"a\\u0062"'), "ab")
        self.assertEqual(self.read("{a: 1, 'b': [true, null, undefined,], $c_1: -2.5e1}"),
                         {"a": 1, "b": [True, None, None], "$c_1": -25.0})
        self.assertEqual(self.read("true // off"), True)
        self.assertEqual(self.read("/* a */ [ /* b */ 'x' /* c */ ]"), ["x"])

    def test_not_read(self):
        for text in ("", "claude", "trueish", "[1,,2]", "{a 1}", "'a", "/* a", "[" * 100, "\"\\x41\""):
            with self.subTest(text=text):
                self.assertEqual(self.read(text), "not read")

    def test_a_surrogate_pair_is_one_character_and_a_lone_one_is_an_error(self):
        self.assertEqual(self.read('"\\ud83d\\ude00" x'), "\U0001F600")
        # A lone surrogate the reader makes is refused as strict JSON's is (D-156): left out, one in another field hid
        # the value (`.t` below is claude), found by the review.
        for run in ("${{ fromJSON('\"\\ud800\" x') }} -p x", "${{ fromJSON('{a: ''\\ud800'', t: ''claude''}').t }} -p x"):
            with self.subTest(run=run):
                found = problems_of(target(run))
                self.assertEqual(len(found), 1, found)
                self.assertIn("lone surrogate", found[0])

    def test_names_and_numbers_newtonsoft_reads(self):
        # The review: a name outside ASCII, and a number in hexadecimal, octal or ending in a point, dropped the value.
        self.assertEqual(self.read("{fé: 'a'}"), {"fé": "a"})
        self.assertEqual(self.read("{a: 0x10, b: 07, c: 1., d: 'x'}"), {"a": 16, "b": 7, "c": 1.0, "d": "x"})
        self.assertEqual(lane(target("${{ fromJSON('{fé: ''claude''}')['fé'] }} -p x")), "agent")
        self.assertEqual(lane(target("${{ fromJSON('{a: 0x10, b: ''claude''}').b }} -p x")), "agent")

    def test_a_nul_the_reader_makes_is_an_error_of_the_file(self):
        found = problems_of(target("${{ fromJSON('''cla\\u0000ude''') }} -p x"))
        self.assertEqual(len(found), 1, found)
        self.assertIn("NUL", found[0])

    def test_cost(self):
        deep = "[" * 3000 + "'claude'" + "]" * 3000
        start = time.monotonic()
        self.assertEqual(self.read(deep), "not read")
        long = "'" + "x" * 3_000_000 + "'"
        self.assertEqual(len(self.read(long)), 3_000_000)
        self.assertLess(time.monotonic() - start, 5)


if __name__ == "__main__":
    unittest.main()
