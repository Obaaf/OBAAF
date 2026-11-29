"""Flagship slice 2d.32 (#434, point 2): `${{ }}` expressions the checker knows a text for without `env`.

GitHub works out every `${{ }}` in a step's `run` before the shell starts. Slice 2d.19 made the lanes work out
those that read `env`. One built from literals alone (`${{ fromJSON('"claude"') }}`) and one that reads the job's
matrix written out in the file (`${{ matrix.tool }}` with `tool: [claude]`) were still read as written, so a job
that ran an agent that way on `pull_request_target` with a model key was `trusted (default)` and got no agent rule.
Now the lanes also read each step with those expressions worked out (`env_expr.plan_known`), the matrix's
combinations row by row (`workflow._matrix_rows`).
"""

import shutil
import subprocess
import unittest

from helpers import TempDir
from test_env_expressions import flow, lane, problems
from test_local_composite_actions import KEY, check, lane_of

from obaaf.checker import env_expr
from obaaf.checker import workflow as wf

UNREAD = wf.KNOWN_EXPRESSIONS_UNREAD


def matrix(body: str) -> str:
    """A job-level `strategy.matrix`, for `flow`'s `extra`; `body` is the matrix's YAML, indented by 6."""
    return "    strategy:\n      matrix:\n" + "".join(f"        {line}\n" for line in body.split("\n"))


def target(run: str, extra: str = "", step_env: str = "", shell: str = "bash") -> str:
    """`flow` on `pull_request_target`, as the issue's cases are."""
    return flow(run, extra=extra, step_env=step_env, shell=shell).replace("on: workflow_dispatch",
                                                                          "on: pull_request_target", 1)


class TheIssueCasesTest(unittest.TestCase):
    """#434 point 2, each case as the issue writes it."""

    def test_fromjson_of_a_literal(self):
        self.assertEqual(lane(target("${{ fromJSON('\"claude\"') }} -p x")), "agent")

    def test_the_literal_the_issue_compares_it_with(self):
        self.assertEqual(lane(target("${{ 'claude' }} -p x")), "agent")

    def test_a_matrix_value_in_the_programs_place(self):
        self.assertEqual(lane(target("${{ matrix.a }} -p x", extra=matrix("a: [claude]"))), "agent")

    def test_the_agent_rules_apply(self):
        with TempDir() as tmp:
            result = check(tmp, target("${{ matrix.a }} -p x", extra=matrix("a: [claude]")))
        rules = {f.rule for f in result.findings if f.job == "a"}
        self.assertIn("OBAAF-GHA-005", rules)
        self.assertIn("OBAAF-GHA-020", rules)
        self.assertEqual(list(result.errors), [])


class LiteralsTest(unittest.TestCase):
    """An expression built from literals alone has one text, which GitHub puts in."""

    def test_forms(self):
        for run in ("${{ format('{0}{1}', 'cla', 'ude') }} -p x",
                    "${{ join(fromJSON('[\"cla\",\"ude\"]'), '') }} -p x",
                    "${{ fromJSON('[\"claude\"]')[0] }} -p x",
                    "${{ fromJSON('{\"a\":\"claude\"}').a }} -p x",
                    "${{ toJSON('claude') }} -p x",
                    "${{ '' || 'claude' }} -p x",
                    "${{ false && 'echo' || 'claude' }} -p x",
                    "cla${{ 'ude' }} -p x",
                    "if true; then\n  ${{ fromJSON('\"claude\"') }} -p x\nfi"):
            with self.subTest(run=run):
                self.assertEqual(lane(target(run)), "agent")

    def test_a_default_after_another_context(self):
        # GitHub gives the literal where the input is empty: the widest reading has it.
        self.assertEqual(lane(target("${{ inputs.tool || 'claude' }} -p x")), "agent")
        self.assertEqual(lane(target("${{ github.event_name == 'push' && 'echo' || 'claude' }} -p x")), "agent")

    def test_other_texts_stay_out(self):
        for run in ("${{ 'echo' }} -p x", "echo ${{ format('{0}', 'claude') }}", "${{ fromJSON('\"echo\"') }} claude"):
            with self.subTest(run=run):
                self.assertEqual(lane(target(run)), "trusted")

    def test_the_same_lane_as_the_text_written_out(self):
        # The lanes read the text GitHub puts in as they read the same text written out (`TheLiteralFormTest`'s rule
        # for `env`): `echo claude -p x` is an agent job written out, so it is one worked out too.
        for written, run in (("echo claude -p x", "echo ${{ format('{0}', 'claude') }} -p x"),
                             ("echo claude", "echo ${{ format('{0}', 'claude') }}"),
                             ("claude -p x", "${{ fromJSON('\"claude\"') }} -p x")):
            with self.subTest(run=run):
                self.assertEqual(lane(target(run)), lane(target(written)))

    def test_a_nul_fromjson_makes_is_an_error_of_the_file(self):
        found = problems(target("${{ fromJSON('\"cla\\u0000ude\"') }} -p x"))
        self.assertEqual(len(found), 1, found)
        self.assertIn(UNREAD, found[0])
        self.assertIn("NUL", found[0])

    def test_booleans_and_numbers_are_not_put_in(self):
        # A comparison or a status function gives true or false, which names no program: no reading is made, so a
        # line of many of them is not a bound.
        run = " ".join(f"${{{{ github.event_name == 'e{n}' }}}}" for n in range(40)) + " claude-like"
        self.assertEqual(problems(target(run)), [])
        self.assertEqual(lane(target(run)), "trusted")


class MatrixTest(unittest.TestCase):
    """A matrix written out in the file: each value of a key, row by row."""

    def test_forms(self):
        cases = [
            ("${{ matrix.tool }} -p x", "tool: [codex, claude]"),
            ("${{ matrix.tool }} -p x", "os: [ubuntu-24.04]\ninclude:\n  - tool: claude"),
            ("${{ matrix.tool }} -p x", "include:\n  - {tool: echo}\n  - {tool: claude}"),
            ("${{ matrix.t.name }} -p x", "t: [{name: claude}]"),
            ("${{ matrix['tool'] }} -p x", "tool: [claude]"),
            ("${{ matrix.TOOL }} -p x", "tool: [claude]"),
            ("${{ matrix.a }}${{ matrix.b }} -p x", "include:\n  - {a: cla, b: ude}"),
            ("${{ format('{0}{1}', matrix.a, 'ude') }} -p x", "a: [cla]"),
            ("npx ${{ matrix.pkg }} -p x", "pkg: ['@anthropic-ai/claude-code@1.0.0']"),
        ]
        for run, body in cases:
            with self.subTest(run=run, matrix=body):
                self.assertEqual(lane(target(run, extra=matrix(body))), "agent")

    def test_through_the_steps_env(self):
        self.assertEqual(lane(target("$AG -p x", extra=matrix("a: [claude]"), step_env="{AG: '${{ matrix.a }}'}")),
                         "agent")

    def test_powershell(self):
        self.assertEqual(lane(target("& ${{ matrix.a }} -p x", extra=matrix("a: [claude]"), shell="pwsh")), "agent")

    def test_values_that_name_no_agent(self):
        for run, body in (("${{ matrix.tool }} -p x", "tool: [echo, printf]"),
                          ("${{ matrix.nope }} claude", "tool: [echo]")):
            with self.subTest(run=run):
                self.assertEqual(lane(target(run, extra=matrix(body))), "trusted")

    def test_one_row_at_a_time(self):
        # `cla` and `ude` are in two rows, never one: GitHub never runs `claude`.
        body = "include:\n  - {a: cla, b: zz}\n  - {a: zz, b: ude}"
        self.assertEqual(lane(target("${{ matrix.a }}${{ matrix.b }} -p x", extra=matrix(body))), "trusted")

    def test_an_include_entry_on_the_combinations_it_fits(self):
        # The entry adds `tool` to the combination whose `os` it names, and to no other.
        body = "os: [linux, mac]\ninclude:\n  - {os: mac, tool: claude}"
        self.assertEqual(lane(target("${{ matrix.tool }} -p x", extra=matrix(body))), "agent")
        self.assertEqual(lane(target("${{ matrix.os }}-${{ matrix.tool }} -p x", extra=matrix(body))), "trusted")
        self.assertEqual(lane(target("${{ matrix.tool }}-${{ matrix.os }} -p x", extra=matrix(body))), "trusted")

    def test_exclude_is_not_taken_out(self):
        body = "tool: [claude, echo]\nexclude:\n  - tool: claude"
        self.assertEqual(lane(target("${{ matrix.tool }} -p x", extra=matrix(body))), "agent")

    def test_a_computed_matrix_is_read_as_written_as_before(self):
        # A stated limit (D-158): a value of another context, which the lanes read as written.
        text = target("${{ matrix.a }} -p x").replace(
            "    steps:", "    strategy:\n      matrix: ${{ fromJSON(inputs.m) }}\n    steps:", 1)
        self.assertEqual(lane(text), "trusted")
        self.assertEqual(problems(text), [])

    def test_many_references_to_a_long_include_list(self):
        # The first adopter's discovery job names `${{ matrix.build }}` three times in one continued command, over
        # 19 rows: 19 readings, not 19 x 19 x 19 (the first head of this slice made it an error of the file).
        rows = "\n".join(f"  - {{build: b{n}, patch: p{n}}}" for n in range(19))
        run = ("x=\"${{ matrix.build }}:${{ matrix.patch }}\"\n"
               "tool --out \"runs/${{ matrix.build }}\" \\\n  --id \"ci-${{ matrix.build }}\" --p ${{ matrix.patch }}")
        text = target(run, extra=matrix("include:\n" + rows))
        self.assertEqual(problems(text), [])
        self.assertEqual(lane(text), "trusted")

    def test_past_the_bound_is_an_error_of_the_file(self):
        values = ", ".join(f"v{n}" for n in range(40))
        body = f"a: [{values}]\nb: [{values}]\nc: [x{', x'.join(str(n) for n in range(40))}]"
        found = problems(target("echo ${{ matrix.a }} ${{ matrix.b }} ${{ matrix.c }}", extra=matrix(body)))
        self.assertEqual(len(found), 1, found)
        self.assertIn(UNREAD, found[0])

    def test_the_matrix_is_the_jobs_own(self):
        text = (target("${{ matrix.a }} -p x", extra=matrix("a: [echo]"))
                + "  b:\n    runs-on: ubuntu-24.04\n    strategy:\n      matrix:\n        a: [claude]\n"
                  "    steps:\n      - run: echo ${{ matrix.a }}\n")
        with TempDir() as tmp:
            rows, _notes = lane_of(tmp, text)
        self.assertEqual(rows["a"][0], "trusted")


class TheRowsTest(unittest.TestCase):
    """`workflow._matrix_rows` against GitHub's documented examples of `include`."""

    def rows(self, text):
        import yaml
        table = wf._matrix_rows(yaml.safe_load(text), False)
        return None if table is None else [{k: v[0] for k, v in row.values.items()} for row in table]

    def test_the_documentation_example(self):
        # docs.github.com, "Running variations of jobs in a workflow", expanding or adding matrix configurations.
        text = ("fruit: [apple, pear]\nanimal: [cat, dog]\ninclude:\n  - color: green\n  - color: pink\n"
                "    animal: cat\n  - fruit: apple\n    shape: circle\n  - fruit: banana\n  - fruit: banana\n"
                "    animal: cat\n")
        self.assertEqual(self.rows(text), [
            {"FRUIT": "apple", "ANIMAL": "cat", "COLOR": "pink", "SHAPE": "circle"},
            {"FRUIT": "apple", "ANIMAL": "dog", "COLOR": "green", "SHAPE": "circle"},
            {"FRUIT": "pear", "ANIMAL": "cat", "COLOR": "pink"},
            {"FRUIT": "pear", "ANIMAL": "dog", "COLOR": "green"},
            {"FRUIT": "banana"},
            {"FRUIT": "banana", "ANIMAL": "cat"},
        ])

    def test_unlisted(self):
        for text in ("a: ${{ fromJSON(inputs.a) }}", "a: [x]\ninclude: ${{ fromJSON(inputs.i) }}",
                     "a: [x]\ninclude: [x]"):
            with self.subTest(text=text):
                self.assertIsNone(self.rows(text))

    def test_past_the_bound(self):
        values = list(range(33))
        import yaml
        self.assertIsNone(wf._matrix_rows({"a": values, "b": values}, False))
        self.assertIsNone(wf._matrix_rows(yaml.safe_load("a: [1]"), True))


@unittest.skipUnless(shutil.which("bash"), "bash is not installed")
class ShellPremiseTest(unittest.TestCase):
    """What the readings assume of bash: the text GitHub puts in is the script, so a quoted name runs."""

    def test_tojson_text_runs_the_program_it_names(self):
        out = subprocess.run(["bash", "--noprofile", "--norc", "-c", '"echo" ok'], capture_output=True, text=True)
        self.assertEqual(out.stdout, "ok\n")


class TheReaderTest(unittest.TestCase):
    """`env_expr.plan_known` on its own."""

    def made(self, text, table=None):
        env = env_expr.Env([None, None, {}], "exact", matrix=table)
        plan = env_expr.plan_known(text, env)
        return env_expr.build(text, plan) if plan.units else text

    def test_nothing_to_add_leaves_the_text(self):
        for text in ("echo ${{ github.sha }}", "echo ${{ env.A }}", "no expression 'here'"):
            with self.subTest(text=text):
                self.assertEqual(self.made(text), text)

    def test_the_same_expression_twice_takes_one_value(self):
        text = "${{ fromJSON('[\"a\",\"b\"]')[github.x] }}-${{ fromJSON('[\"a\",\"b\"]')[github.x] }}"
        # An index of another context gives every value, or null (an empty text): never `a-b`.
        self.assertEqual(sorted(self.made(text).split("\n")), ["-", "a-a", "b-b"])

    def test_matrix_without_a_table_is_another_context(self):
        self.assertEqual(self.made("${{ matrix.a }} -p x"), "${{ matrix.a }} -p x")


if __name__ == "__main__":
    unittest.main()
