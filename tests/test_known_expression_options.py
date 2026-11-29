"""Flagship slice 2d.34 (#441, item 1): OBAAF-GHA-026 reads the texts the lanes work out without `env`.

Slice 2d.32 (D-158) made the lanes work out each `${{ }}` whose text the checker knows without `env`: one built from
literals alone (`${{ fromJSON('"--yolo"') }}`) and one that reads the job's matrix written out in the file
(`${{ matrix.flags }}`). OBAAF-GHA-026 still read such a command line as written, so
`claude ${{ matrix.flags }} -p x` with `flags: [--dangerously-skip-permissions]` was its medium "cannot tell"
(`command-computed`), its message calling `${{ matrix.flags }}` a word the checker cannot read, where the same option
written out is high; and a harmless value was "cannot tell" too. Now the rule reads each reading
(`Rules._known_options_texts`): in place of the text where the readings are every text GitHub may put in
(`Plan.whole`), beside it otherwise, so what an expression leaves unknown stays "cannot tell".
"""

import time
import unittest

from helpers import TempDir
from test_egress_recognised import RELEASED, action, run_check, workflow
from test_known_expressions import matrix, target
from test_local_composite_actions import check

from obaaf.checker import env_expr

SKIP = "--dangerously-skip-permissions"
HIGH = [("high", "command-option")]
CANNOT_TELL = [("medium", "command-computed")]


def result_of(text):
    with TempDir() as tmp:
        return check(tmp, text)


def gha026(text):
    """(severity, kind) of each OBAAF-GHA-026 finding on job `a`, after checking that the file is no error."""
    result = result_of(text)
    assert list(result.errors) == [], result.errors
    return sorted((f.severity, f.kind) for f in result.findings if f.rule == "OBAAF-GHA-026" and f.job == "a")


def options(text):
    """The `option` fact of each OBAAF-GHA-026 `command-option` finding on job `a`."""
    result = result_of(text)
    return sorted(str(f.facts["option"]) for f in result.findings
                  if f.rule == "OBAAF-GHA-026" and f.job == "a" and f.kind == "command-option")


class TheIssueCaseTest(unittest.TestCase):
    """#441 item 1, as the issue writes it."""

    def test_written_out_is_high(self):
        # The oracle: the same option written in the script.
        self.assertEqual(gha026(target(f"claude {SKIP} -p x")), HIGH)

    def test_a_matrix_value_is_the_finding_it_is_written_out(self):
        self.assertEqual(gha026(target("claude ${{ matrix.flags }} -p x", extra=matrix(f"flags: [{SKIP}]"))), HIGH)

    def test_the_finding_names_the_option(self):
        self.assertEqual(options(target("claude ${{ matrix.flags }} -p x", extra=matrix(f"flags: [{SKIP}]"))),
                         [SKIP])

    def test_the_lanes_and_the_rule_agree(self):
        # The lanes read the job as an agent job (2d.32); the rule now reads the same text.
        text = target("${{ matrix.tool }} " + SKIP + " -p x", extra=matrix("tool: [claude]"))
        self.assertEqual(gha026(text), HIGH)


class EveryTextIsKnownTest(unittest.TestCase):
    """Where every value of every expression is a text, the readings stand in place of the text."""

    def test_two_rows_one_warned(self):
        self.assertEqual(gha026(target("claude ${{ matrix.flags }} -p x",
                                       extra=matrix(f"flags: [{SKIP}, --verbose]"))), HIGH)

    def test_harmless_values_are_quiet(self):
        # Before, "cannot tell": every text GitHub may put in is known, and none is warned.
        for body in ("flags: [--verbose]", "flags: [--verbose, '--model opus']", "flags: ['']"):
            with self.subTest(body=body):
                self.assertEqual(gha026(target("claude ${{ matrix.flags }} -p x", extra=matrix(body))), [])

    def test_literals(self):
        for run in ("claude ${{ fromJSON('\"" + SKIP + "\"') }} -p x",
                    "claude ${{ format('--{0}', 'dangerously-skip-permissions') }} -p x",
                    "claude ${{ join(fromJSON('[\"--dangerously\",\"skip-permissions\"]'), '-') }} -p x",
                    "claude ${{ '" + SKIP + "' }} -p x",
                    "claude --dangerously-skip${{ '-permissions' }} -p x"):
            with self.subTest(run=run):
                self.assertEqual(gha026(target(run)), HIGH)

    def test_a_harmless_literal_is_quiet(self):
        self.assertEqual(gha026(target("claude ${{ fromJSON('\"--verbose\"') }} -p x")), [])

    def test_include_and_an_object_field(self):
        for run, body in (("claude ${{ matrix.flags }} -p x", f"os: [ubuntu-24.04]\ninclude:\n  - flags: {SKIP}"),
                          ("claude ${{ matrix.t.flag }} -p x", f"t: [{{flag: {SKIP}}}]"),
                          ("claude ${{ matrix.a }}${{ matrix.b }} -p x",
                           "include:\n  - {a: --dangerously-skip, b: -permissions}")):
            with self.subTest(run=run, body=body):
                self.assertEqual(gha026(target(run, extra=matrix(body))), HIGH)

    def test_one_row_at_a_time(self):
        # `--dangerously-skip` and `-permissions` in two different rows never stand together.
        self.assertEqual(gha026(target("claude ${{ matrix.a }}${{ matrix.b }} -p x",
                                       extra=matrix("include:\n  - {a: --dangerously-skip, b: x}\n"
                                                    "  - {a: y, b: -permissions}"))), [])

    def test_a_condition_on_another_context_gives_only_texts(self):
        # `github.event_name == 'push'` is a true or a false; the expression gives either text.
        self.assertEqual(gha026(target("claude ${{ github.event_name == 'push' && '" + SKIP + "' || '' }} -p x")),
                         HIGH)
        self.assertEqual(gha026(target("claude ${{ github.event_name == 'push' && '--verbose' || '' }} -p x")), [])

    def test_each_reading_is_read_on_its_own(self):
        # The readings one per line, read together, would put the second row's line inside the heredoc the first
        # opens, so the warned option would not be found (`_KNOWN_VARIANTS = 0` reads them that way: "cannot tell").
        run = "claude ${{ matrix.f }} -p x <<EOF\nhello\nEOF"
        self.assertEqual(gha026(target(run, extra=matrix(f"f: [--verbose, {SKIP}]"))), HIGH)

    def test_powershell(self):
        self.assertEqual(gha026(target("claude ${{ matrix.f }} -p x", extra=matrix(f"f: [{SKIP}]"), shell="pwsh")),
                         HIGH)
        self.assertEqual(gha026(target("claude ${{ matrix.f }} -p x", extra=matrix("f: [--verbose]"), shell="pwsh")),
                         [])

    def test_github_script(self):
        def text(value):
            step = ("      - uses: actions/github-script@" + "a" * 40 + "\n        with:\n"
                    "          script: await exec.exec('claude', ['${{ matrix.f }}', '-p', 'x'])\n"
                    "        env:\n          ANTHROPIC_API_KEY: ${{ secrets.K }}\n")
            return ("on: workflow_dispatch\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    permissions: {contents: read}\n"
                    + matrix(f"f: [{value}]") + "    steps:\n" + step)
        self.assertEqual(gha026(text(SKIP)), HIGH)
        self.assertEqual(gha026(text("--verbose")), [])

    def test_the_egress_actions_command(self):
        for value, expected in ((SKIP, HIGH), ("--verbose", [])):
            with self.subTest(value=value):
                text = workflow(action(run="claude ${{ matrix.f }} -p review", ref=RELEASED),
                                job_extra=matrix(f"f: [{value}]").rstrip("\n"))
                result = run_check(text)
                self.assertEqual(list(result.errors), [])
                found = sorted((f.severity, f.kind) for f in result.findings if f.rule == "OBAAF-GHA-026")
                self.assertEqual(found, expected)

    def test_another_actions_command_input(self):
        text = target("echo hi", extra=matrix(f"f: [{SKIP}]")).replace(
            "      - shell: bash\n        run: |\n          echo hi\n",
            "      - uses: nick-fields/retry@ce71cc2ab81d554ebbe88c79ab5975992d79ba08\n"
            "        with:\n          command: claude ${{ matrix.f }} -p x\n")
        self.assertEqual(gha026(text), HIGH)


class WhatStaysUnknownTest(unittest.TestCase):
    """Where an expression leaves a value unknown, the text as written is still read: never quieter than before."""

    def test_a_default_after_another_context(self):
        # `inputs.f` may be any text: the default's option is found, and the rest stays "cannot tell".
        self.assertEqual(gha026(target("claude ${{ inputs.f || '" + SKIP + "' }} -p x")), sorted(CANNOT_TELL + HIGH))
        self.assertEqual(gha026(target("claude ${{ inputs.f || '--verbose' }} -p x")), CANNOT_TELL)

    def test_format_with_a_piece_of_another_context(self):
        # The reader puts an unknown piece in as nothing (`--`): that text is not every text GitHub may put in.
        self.assertEqual(gha026(target("claude ${{ format('--{0}', inputs.mode) }} -p x")), CANNOT_TELL)

    def test_a_key_written_as_one_expression(self):
        self.assertEqual(gha026(target("claude ${{ matrix.flags }} -p x",
                                       extra=matrix("flags: ${{ fromJSON(inputs.f) }}"))), CANNOT_TELL)

    def test_a_matrix_written_as_one_expression(self):
        text = target("claude ${{ matrix.flags }} -p x").replace(
            "    steps:\n", "    strategy:\n      matrix: ${{ fromJSON(inputs.m) }}\n    steps:\n", 1)
        self.assertEqual(gha026(text), CANNOT_TELL)

    def test_a_value_holding_an_expression(self):
        self.assertEqual(gha026(target("claude ${{ matrix.flags }} -p x",
                                       extra=matrix("flags: ['${{ inputs.f }}']"))), CANNOT_TELL)

    def test_a_number(self):
        # A number names no option and is not put in: the line is read as written too, as before.
        self.assertEqual(gha026(target("claude ${{ matrix.flags }} -p x", extra=matrix("flags: [5]"))),
                         CANNOT_TELL)

    def test_an_expression_that_still_reads_env(self):
        # D-143 says when the rule knows `env`: a step before that may set it leaves the text as written.
        text = target("echo ok >> \"$GITHUB_ENV\"").replace(
            "      - shell: bash\n", "      - run: echo F=x >> \"$GITHUB_ENV\"\n      - shell: bash\n", 1)
        text = text.replace("          echo ok >> \"$GITHUB_ENV\"\n",
                            "          claude ${{ env.F }} ${{ matrix.g }} -p x\n", 1)
        text = text.replace("    steps:\n", matrix(f"g: [{SKIP}]") + "    steps:\n", 1)
        self.assertEqual(gha026(text), CANNOT_TELL)

    def test_many_rows_past_the_readings_read_one_by_one(self):
        # 100 rows: the readings one per line are read, and the text as written beside them.
        rows = ", ".join(f"--v{n}" for n in range(99)) + f", {SKIP}"
        self.assertEqual(gha026(target("claude ${{ matrix.f }} -p x", extra=matrix(f"f: [{rows}]"))),
                         sorted(CANNOT_TELL + HIGH))
        harmless = ", ".join(f"--v{n}" for n in range(100))
        self.assertEqual(gha026(target("claude ${{ matrix.f }} -p x", extra=matrix(f"f: [{harmless}]"))),
                         CANNOT_TELL)


class TheFirstReviewTest(unittest.TestCase):
    """The first review's ways past and false highs, each as it gave them; each is now as on the base or better."""

    TWO_LINES = ("TOOL=${{ matrix.tool }}\n$TOOL ${{ matrix.flags }} -p x",
                 "include:\n  - {tool: claude, flags: --verbose}\n  - {tool: claude, flags: " + SKIP + "}\n"
                 "  - {tool: codex, flags: --dangerously-bypass-approvals-and-sandbox}")

    def test_two_lines_with_several_readings_are_read_as_written(self):
        # The j-th reading of each line is not one of GitHub's combinations: read so, this was quiet.
        found = gha026(target(self.TWO_LINES[0], extra=matrix(self.TWO_LINES[1])))
        self.assertTrue(found and all(kind == "command-computed" for _sev, kind in found), found)

    def test_and_give_no_false_high(self):
        # Rows {codex, --verbose}, {claude, --verbose}, {codex, warned}: GitHub never runs claude with the option.
        body = ("include:\n  - {tool: codex, flags: --verbose}\n  - {tool: claude, flags: --verbose}\n"
                "  - {tool: codex, flags: " + SKIP + "}")
        found = gha026(target(self.TWO_LINES[0], extra=matrix(body)))
        self.assertNotIn(("high", "command-option"), found)

    def test_two_lines_of_literals_on_another_context(self):
        run = ("${{ github.event_name == 'push' && 'cat <<EOF' || 'true' }}\n"
               "claude ${{ github.event_name == 'pull_request_target' && '" + SKIP + "' || '--verbose' }} -p x\nEOF")
        self.assertEqual(gha026(target(run)), CANNOT_TELL)

    def test_fromjson_of_text_strict_json_refuses(self):
        # The runner's reader takes more than strict JSON; the checker reads such a value as null, which is not
        # every text GitHub may put in. Since slice 2d.35 it also reads what that reader may make of the text
        # (`env_expr._lenient_json`), so the option is found, and the text as written stays "cannot tell" beside it.
        for run, extra in (("claude ${{ fromJSON('''" + SKIP + "''') }} -p x", ""),
                           ("claude ${{ fromJSON('\"" + SKIP + "\" x') }} -p x", ""),
                           ("claude ${{ fromJSON('[\"" + SKIP + "\",]')[0] }} -p x", ""),
                           ("claude ${{ fromJSON('/*c*/\"" + SKIP + "\"') }} -p x", ""),
                           ("claude ${{ fromJSON('{f: ''" + SKIP + "''}').f }} -p x", ""),
                           ("claude ${{ fromJSON(matrix.f) }} -p x", matrix("f: [\"'" + SKIP + "'\"]"))):
            with self.subTest(run=run):
                self.assertEqual(gha026(target(run, extra=extra)), sorted(CANNOT_TELL + HIGH))

    def test_keys_outside_ascii(self):
        # .NET's comparison folds `ſ` onto `S` (not checked on GitHub): read the widest way, by the lanes too.
        for run, body in (("claude ${{ matrix.flags }} -p x", f"flagſ: [{SKIP}]"),
                          ("claude ${{ matrix['flagſ'] }} -p x", f"flags: [{SKIP}]"),
                          ("claude ${{ matrix.t.flags }} -p x", f"t: [{{flagſ: {SKIP}}}]")):
            with self.subTest(run=run, body=body):
                self.assertIn(("high", "command-option"), gha026(target(run, extra=matrix(body))))

    def test_a_key_outside_ascii_names_the_agent_for_the_lanes(self):
        from test_known_expressions import lane
        # `toolſ` is `TOOLS` to .NET's comparison, so `matrix.tools` may be it; `matrix.tool` is not, nor is `ñ` any
        # ASCII key (the second review: reading every key outside ASCII for every lookup made false agents).
        self.assertEqual(lane(target("${{ matrix.tools }} -p x", extra=matrix("toolſ: [claude]"))), "agent")
        self.assertEqual(lane(target("${{ matrix['toolſ'] }} -p x", extra=matrix("tools: [claude]"))), "agent")
        self.assertEqual(lane(target("${{ matrix.tool }} -p x", extra=matrix("toolſ: [claude]"))), "trusted")
        self.assertEqual(lane(target("${{ matrix.tool }} -p x", extra=matrix("tool: [echo]\nñ: [claude]"))), "trusted")

    def test_a_key_outside_ascii_that_folds_onto_no_ascii_key(self):
        # The second review: `ñ` never matches `flags`, so its warned value is no false high.
        self.assertEqual(gha026(target("claude ${{ matrix.flags }} -p x",
                                       extra=matrix(f"flags: [--verbose]\nñ: [{SKIP}]"))), [])

    def test_exclude_is_read_as_written(self):
        # The known reading does not take `exclude`'s combinations out, so the excluded option would be a false high.
        body = f"flags: [--verbose, {SKIP}]\nexclude:\n  - flags: {SKIP}"
        self.assertEqual(gha026(target("claude ${{ matrix.flags }} -p x", extra=matrix(body))), CANNOT_TELL)

    def test_an_expression_an_env_value_puts_in_is_text(self):
        # GitHub works expressions out once: `${{ env.A }}${{ env.B }}` with `A: $` and `B: "{{ '...' }}"` puts the
        # text `${{ '...' }}` in, which bash refuses; the known reading must not work it out again.
        text = target("claude ${{ env.A }}${{ env.B }} -p x",
                      step_env="{A: $, B: \"{{ '" + SKIP + "' }}\"}")
        self.assertNotIn(("high", "command-option"), gha026(text))

    def test_the_word_env_elsewhere_in_the_text(self):
        # Only an expression that reads `env` keeps the text as written, not the word in a prompt.
        self.assertEqual(gha026(target("claude ${{ matrix.f }} -p \"read .env\"", extra=matrix(f"f: [{SKIP}]"))),
                         HIGH)


class ThePlanTest(unittest.TestCase):
    """`Plan.whole`, read directly."""

    def whole(self, text, rows=None):
        table = None
        if rows is not None:
            table = env_expr.Matrix({"F": list(rows)}, False,
                                    [env_expr.Matrix({"F": [row]}, False) for row in rows])
        plan = env_expr.plan_known(text, env_expr.Env([{}, {}, {}], "exact", matrix=table))
        return plan.units != [] and plan.whole

    def test_cases(self):
        self.assertTrue(self.whole("claude ${{ matrix.f }}", ["a", "b"]))
        self.assertTrue(self.whole("claude ${{ fromJSON('\"a\"') }}"))
        self.assertFalse(self.whole("claude ${{ matrix.f }} ${{ inputs.g }}", ["a"]))
        self.assertFalse(self.whole("claude ${{ inputs.g || 'a' }}"))
        self.assertFalse(self.whole("claude ${{ format('{0}', inputs.g) }}"))
        self.assertFalse(self.whole("claude ${{ matrix.f }}", ["a", 5]))
        self.assertFalse(self.whole("claude ${{ matrix.f }}", ["a", env_expr.UNKNOWN]))

    def test_past_the_bound_for_the_line_it_is_not_whole(self):
        # Eleven flags on another context: read each alone and in pairs, not every combination.
        flags = " ".join(f"${{{{ github.event_name == 'e{n}' && '--f{n}' || '' }}}}" for n in range(14))
        plan = env_expr.plan_known("claude " + flags, env_expr.Env([{}, {}, {}], "exact"))
        self.assertFalse(plan.whole)


class TheSecondReviewTest(unittest.TestCase):
    def test_steps_that_name_no_tool_take_no_room(self):
        # Seventeen steps that name no agent tool, each with a line over 64 rows, used to spend the workflow's room
        # for readings, so the step that runs claude with a warned row fell back to "cannot tell".
        rows = ", ".join(f"--v{n}" for n in range(63)) + f", {SKIP}"
        body = "echo build line 0 for ${{ matrix.f }}\n" + "\n".join(f"echo filler {n}" for n in range(60))
        echo = "".join(f"          {line}\n" for line in body.split("\n"))
        prompt = "x" * 250
        steps = "".join(f"      - run: |\n{echo}" for _n in range(17))
        steps += f"      - run: claude ${{{{ matrix.f }}}} -p \"{prompt}\"\n        env:\n          ANTHROPIC_API_KEY: k\n"
        text = ("on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    permissions: {contents: read}\n"
                + matrix(f"f: [{rows}]") + "    steps:\n" + steps)
        self.assertEqual(gha026(text), HIGH)

    def test_many_fields_of_one_object(self):
        # The fields folded onto an ASCII key are indexed once for each object, not once for each lookup.
        fields = ", ".join(f"k{n}: v{n}" for n in range(4000))
        run = "\n".join(f"echo ${{{{ matrix.cfg.k{n} }}}}" for n in range(4000)) + "\nclaude -p x"
        start = time.monotonic()
        result_of(target(run, extra=matrix(f"cfg: [{{{fields}}}]")))
        self.assertLess(time.monotonic() - start, 30)


class CostTest(unittest.TestCase):
    def test_many_steps_of_many_rows(self):
        # The first review: 200 steps of a 3.5 KB script ending `claude ${{ matrix.f }} -p x` over 64 rows took 70 s,
        # against 6 s on the base. The readings read for a workflow are bounded (`_KNOWN_WORKFLOW_READ`).
        rows = ", ".join(f"--v{n}" for n in range(64))
        body = "\n".join(f"echo line {n} of the step" for n in range(140)) + "\nclaude ${{ matrix.f }} -p x"
        step = "".join(f"          {line}\n" for line in body.split("\n"))
        steps = "".join(f"      - shell: bash\n        run: |\n{step}        env:\n          ANTHROPIC_API_KEY: k\n"
                        for _n in range(200))
        text = ("on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    permissions: {contents: read}\n"
                + matrix(f"f: [{rows}]") + "    steps:\n" + steps)
        start = time.monotonic()
        result = result_of(text)
        self.assertLess(time.monotonic() - start, 30)
        self.assertEqual(list(result.errors), [])

    def test_a_long_script_named_by_many_rows(self):
        rows = ", ".join(f"--v{n}" for n in range(60))
        run = "\n".join(f"echo line {n}" for n in range(3000)) + "\nclaude ${{ matrix.f }} -p x"
        start = time.monotonic()
        found = gha026(target(run, extra=matrix(f"f: [{rows}]")))
        self.assertLess(time.monotonic() - start, 20)
        self.assertEqual(found, CANNOT_TELL)


if __name__ == "__main__":
    unittest.main()
