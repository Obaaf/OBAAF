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
        for text in ("a: [x]\ninclude: ${{ fromJSON(inputs.i) }}", "a: [x]\ninclude: [x]"):
            with self.subTest(text=text):
                self.assertIsNone(self.rows(text))

    def test_a_list_written_as_one_expression_is_one_unknown_value(self):
        rows = self.rows("a: ${{ fromJSON(inputs.a) }}\ninclude:\n  - {a: x, b: y}\n  - {b: z}")
        # The first entry may or may not extend the combination (`a` is not known): it does, and is a combination of
        # its own; the second extends the original combination only, putting `z` over the `y` the first added.
        self.assertEqual(rows, [{"A": "${{ fromJSON(inputs.a) }}", "B": "z"}, {"A": "x", "B": "y"}])

    def test_past_the_bound(self):
        values = list(range(33))
        import yaml
        self.assertIsNone(wf._matrix_rows({"a": values, "b": values}, False))
        self.assertIsNone(wf._matrix_rows(yaml.safe_load("a: [1]"), True))


SHA = "0123456789abcdef0123456789abcdef01234567"


class TheFirstReviewTest(unittest.TestCase):
    """What the first review of 2d.32 found on its first head, each now a test."""

    def files(self, files):
        with TempDir() as tmp:
            root = tmp / "repo"
            for rel, body in files.items():
                path = root / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(body, encoding="utf-8")
            from obaaf import checker
            notes: list = []
            errors: list = []
            rows = checker.lanes(root, notes=notes, errors=errors, seen=[])
            result = checker.check(root)
        return {f"{path}#{job}": lane for path, job, lane, _reason in rows}, list(result.errors)

    def test_b1_many_callers_of_a_called_workflow(self):
        # vercel/next.js's shape: the checker's own reading of a called workflow's input joins every caller's value;
        # each caller gives one (before, 13 callers made 2**13 readings, an error of the file).
        called = ("on: {workflow_call: {inputs: {stepName: {type: string, required: true}}}}\njobs:\n  build:\n"
                  "    runs-on: ubuntu-24.04\n    steps:\n      - run: echo \"${{ inputs.stepName }}\"\n")
        jobs = "".join(f"  t{n}:\n    strategy: {{matrix: {{group: [1, 2]}}}}\n    uses: ./.github/workflows/called.yml\n"
                       f"    with:\n      stepName: test-{n}-${{{{ matrix.group }}}}\n" for n in range(13))
        lanes, errors = self.files({".github/workflows/called.yml": called,
                                    ".github/workflows/caller.yml": "on: pull_request\njobs:\n" + jobs})
        self.assertEqual(errors, [])

    def test_b1_each_caller_gives_its_own_value(self):
        called = ("on: {workflow_call: {inputs: {tool: {type: string}}}}\njobs:\n  run:\n    runs-on: ubuntu-24.04\n"
                  f"    env: {{ANTHROPIC_API_KEY: '{KEY}'}}\n    steps:\n      - run: ${{{{ inputs.tool }}}} -p x\n")
        caller = ("on: pull_request_target\njobs:\n"
                  "  a: {uses: ./.github/workflows/called.yml, with: {tool: echo}, secrets: inherit}\n"
                  "  b: {uses: ./.github/workflows/called.yml, with: {tool: claude}, secrets: inherit}\n")
        lanes, _errors = self.files({".github/workflows/called.yml": called, ".github/workflows/caller.yml": caller})
        self.assertEqual(lanes[".github/workflows/called.yml#run"], "agent")

    def test_b2_a_date_in_a_matrix_value(self):
        for body in ("rust:\n  - {channel: nightly, date: 2024-05-01}", "include: [{pins: [2024-05-01]}]"):
            with self.subTest(body=body):
                text = target("echo \"testing ${{ matrix.rust }} ${{ matrix.pins }}\"", extra=matrix(body))
                self.assertEqual(problems(text), [])
                self.assertEqual(lane(text), "trusted")
        self.assertEqual(lane(target("cla${{ matrix.d }} -p x", extra=matrix("d: [2024-05-01]"))), "trusted")

    def test_b3_a_key_written_as_one_expression_and_an_include_list(self):
        entries = "\n".join(f"  - {{name: job{n}, os: os{n}, script: ./ci/run{n}.sh}}" for n in range(11))
        text = target("echo \"${{ matrix.name }} on ${{ matrix.os }}\" && ${{ matrix.script }}",
                      extra=matrix("python: ${{ fromJSON(inputs.pythons) }}\ninclude:\n" + entries))
        self.assertEqual(problems(text), [])
        self.assertEqual(lane(target("${{ matrix.tool }} -p x",
                                     extra=matrix("python: ${{ fromJSON(inputs.p) }}\ninclude:\n  - {tool: claude}"))),
                         "agent")

    def test_b4_many_conditional_flags_on_one_command(self):
        flags = "".join(f"  ${{{{ inputs.opt{n} && '--enable-opt{n}' || '' }}}} \\\n" for n in range(11))
        text = target("./configure \\\n" + flags + "  --prefix=/usr\nmake")
        self.assertEqual(problems(text), [])
        self.assertEqual(lane(text), "trusted")
        # Each is still read on its own.
        flags = "".join(f"  ${{{{ inputs.opt{n} && '--x{n}' || '' }}}} \\\n" for n in range(11))
        self.assertEqual(lane(target("${{ inputs.t || 'claude' }} \\\n" + flags + "  -p x")), "agent")

    def test_b5_other_actions_inputs_and_docker_arguments(self):
        retry = (f"      - uses: nick-fields/retry@{SHA}\n        with:\n          timeout_minutes: 5\n"
                 "          command: {command}\n")
        for command in ("claude -p x", "${{ matrix.tool }} -p x", "${{ fromJSON('\"claude\"') }} -p x"):
            with self.subTest(command=command):
                text = target("echo hi", extra=matrix("tool: [claude]")) + retry.format(command=command)
                self.assertEqual(lane(text), "agent")
        docker = ("      - uses: docker://node:20\n        with:\n          entrypoint: npx\n"
                  "          args: ${{ matrix.pkg }} -p x\n")
        text = target("echo hi", extra=matrix("pkg: ['@anthropic-ai/claude-code']")) + docker
        self.assertEqual(lane(text), "agent")

    def test_r1a_readings_inside_a_substitution_a_later_line_closes(self):
        # pytorch's shape (the second review): 17 readings of a line that opens `$(`, one under another, were more
        # than bash_made reads; each reading is now a script of its own for it.
        values = ", ".join(f"img{n}" for n in range(17))
        run = "container=$(docker run --detach \\\n  \"${{ matrix.image }}\"\n)\ndocker exec \"$container\" make test"
        text = target(run, extra=matrix(f"image: [{values}]"))
        self.assertEqual(problems(text), [])
        self.assertEqual(lane(text), "trusted")

    def test_r1a_a_name_bash_makes_from_a_matrix_value(self):
        self.assertEqual(lane(target("AG=${{ matrix.a }}\n$AG -p x", extra=matrix("a: [echo, claude]"))), "agent")
        self.assertEqual(lane(target("AG=\"${{ matrix.a }}\"\ncla${AG}ude -p x", extra=matrix("a: ['']"))), "agent")

    def test_r2_two_such_expressions_together_past_the_bound(self):
        flags = "".join(f"  ${{{{ inputs.opt{n} && '--opt{n}' || '' }}}} \\\n" for n in range(9))
        run = ("${{ inputs.agent && 'claude' || 'echo' }} ${{ inputs.headless && '-p' || '' }} \"review\" \\\n"
               + flags + "  --end")
        self.assertEqual(lane(target(run)), "agent")

    def test_r3_a_matrix_value_of_text_and_an_expression(self):
        cases = [("${{ matrix.cmd }}", "cmd: [\"claude -p 'Fix issue ${{ github.event.issue.number }}'\"]"),
                 ("${{ matrix.cmd }}", "include: [{cmd: \"npx @anthropic-ai/claude-code@${{ inputs.v || 'latest' }} -p x\"}]"),
                 ("${{ matrix.cfg.tool }} -p x", "cfg: [{tool: claude, model: \"${{ inputs.model || 'sonnet' }}\"}]"),
                 ("${{ matrix.tool }} -p x", "tool: [\"${{ 'cla' }}ude\"]")]
        for run, body in cases:
            with self.subTest(body=body):
                self.assertEqual(lane(target(run, extra=matrix(body))), "agent")

    def test_a_user_written_format_in_a_called_workflow(self):
        # The checker's stand-in for callers' values is read as each value; a format() the workflow writes is not one.
        called = ("on: {workflow_call: {inputs: {x: {type: string}}}}\njobs:\n  run:\n    runs-on: ubuntu-24.04\n"
                  f"    env: {{ANTHROPIC_API_KEY: '{KEY}'}}\n    steps:\n"
                  "      - run: ${{ format('{0}{1}', inputs.x || 'cla', 'ude') }} -p x\n")
        caller = ("on: pull_request_target\njobs:\n"
                  "  a: {uses: ./.github/workflows/called.yml, with: {x: ''}, secrets: inherit}\n")
        lanes, _errors = self.files({".github/workflows/called.yml": called, ".github/workflows/caller.yml": caller})
        self.assertEqual(lanes[".github/workflows/called.yml#run"], "agent")

    def test_the_memo_tells_apart_texts_that_differ_in_spaces(self):
        run = ("${{ fromJSON('{\"a  b\":\"echo\",\"a b\":\"claude\"}')['a  b'] }} -p x\n"
               "${{ fromJSON('{\"a  b\":\"echo\",\"a b\":\"claude\"}')['a b'] }} -p x")
        self.assertEqual(lane(target(run)), "agent")

    def test_third_review_refusals_stay_errors_beside_another_context(self):
        # The relief for a caller's many-valued value is for the checker's own stand-in only (the third review).
        for run in ("${{ inputs.x || fromJSON('\"cla\\u0000ude\"') }} -p x",
                    "${{ fromJSON('[" + ",".join(f'\"t{n}\"' for n in range(4100)) + ",\"claude\"]')[inputs.i] }} -p x"):
            with self.subTest(run=run[:40]):
                found = problems(target(run))
                self.assertEqual(len(found), 1, found)
                self.assertIn(UNREAD, found[0])

    def test_r1b_pytorch_a_callers_value_of_many_defaulted_parts(self):
        # A caller's value of twelve `x || 'default'` parts, read through an action's input (pytorch's
        # `_linux-build.yml` shape, the second review): more values than the checker reads, as a value it does not know.
        called = ("on:\n  workflow_call:\n    inputs:\n      test-matrix: {type: string}\njobs:\n  build:\n"
                  "    runs-on: ubuntu-24.04\n    steps:\n      - uses: some/filter-action@" + SHA + "\n"
                  "        with:\n          test-matrix: ${{ inputs.test-matrix }}\n")
        entries = "".join(f"          {{ config: \"default\", shard: {n}, runner: \"${{{{ github.event.inputs.runner || "
                          f"'linux.arm64.2xlarge' }}}}\" }},\n" for n in range(12))
        caller = ("on:\n  workflow_dispatch:\n    inputs:\n      runner: {type: string}\njobs:\n  test:\n"
                  "    uses: ./.github/workflows/called.yml\n    with:\n      test-matrix: |\n        { include: [\n"
                  + entries + "        ]}\n")
        _lanes, errors = self.files({".github/workflows/called.yml": called, ".github/workflows/caller.yml": caller})
        self.assertEqual(errors, [])

    def test_r1a_pytorch_three_callers_and_a_substitution_a_later_line_closes(self):
        # pytorch's `_binary-test-linux.yml` shape (the second review): three callers' values of three inputs in one
        # `env` value, put into a `$(` that a later line closes.
        called = ("on:\n  workflow_call:\n    inputs:\n      host: {type: string}\n      image: {type: string}\n"
                  "      tag: {type: string}\njobs:\n  test:\n    runs-on: ubuntu-24.04\n    env:\n"
                  "      DOCKER_IMAGE: ${{ inputs.host }}pytorch/${{ inputs.image }}:${{ inputs.tag }}\n    steps:\n"
                  "      - shell: bash\n        run: |\n          container_name=$(docker run \\\n            --detach \\\n"
                  "            \"${DOCKER_IMAGE}\"\n          )\n          docker exec -t \"${container_name}\" make test\n")
        caller = "on: push\njobs:\n" + "".join(
            f"  b{n}:\n    uses: ./.github/workflows/called.yml\n    with:\n      host: reg{n}.example.com/\n"
            f"      image: manylinux-cuda{n}\n      tag: tag-{n}\n" for n in range(3))
        _lanes, errors = self.files({".github/workflows/called.yml": called, ".github/workflows/caller.yml": caller})
        self.assertEqual(errors, [])

    def test_fourth_review_a_workflow_written_stand_in_is_still_refused(self):
        # The callers' values put in wrap `inputs.unused` in the checker's own `format('{0}{1}', inputs.unused, '')`,
        # so the workflow's outer `format()` no longer begins with `inputs` and is not taken for a stand-in: the step
        # is an error of its file.
        big = "fromJSON('[" + ",".join(f'"t{n}"' for n in range(4100)) + ",\"claude\"]')[github.run_attempt]"
        called = ("on: {workflow_call: {inputs: {unused: {type: string}}}}\njobs:\n  run:\n    runs-on: ubuntu-24.04\n"
                  f"    env: {{ANTHROPIC_API_KEY: '{KEY}'}}\n    steps:\n"
                  f"      - run: |\n          ${{{{ format('{{0}}{{1}}', inputs.unused, {big}) }}}} -p x\n")
        caller = "on: pull_request_target\njobs:\n  a: {uses: ./.github/workflows/called.yml, secrets: inherit}\n"
        _lanes, errors = self.files({".github/workflows/called.yml": called, ".github/workflows/caller.yml": caller})
        self.assertEqual(len(errors), 1, errors)
        self.assertIn(UNREAD, errors[0])

    def test_third_review_a_name_bash_makes_after_the_sixteenth_reading(self):
        values = ", ".join([f"tool{n}" for n in range(17)] + ["claude"])
        run = "out=$(BIN=${{ matrix.bin }}; \"$BIN\" -p \"review\" \\\n  --output-format json\n)"
        self.assertEqual(lane(target(run, extra=matrix(f"bin: [{values}]"))), "agent")

    def test_third_review_an_object_of_many_defaulted_fields(self):
        fields = ", ".join(f"{k}: \"${{{{ inputs.{k} || 'x' }}}}\"" for k in "abcde")
        self.assertEqual(lane(target("${{ matrix.cfg.tool }} -p x", extra=matrix(f"cfg: [{{tool: claude, {fields}}}]"))),
                         "agent")

    def test_a_matrix_value_that_is_one_expression(self):
        for value in ("${{ 'claude' }}", "${{ inputs.t || 'claude' }}"):
            with self.subTest(value=value):
                self.assertEqual(lane(target("${{ matrix.tool }} -p x", extra=matrix(f"tool: [\"{value}\"]"))),
                                 "agent")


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
