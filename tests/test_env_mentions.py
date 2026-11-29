"""Flagship slice 2d.38: an `env` value that only mentions an agent's name does not make a step name the tool.

OBAAF-GHA-026 reads a command the checker cannot name (`bash "${RUNNER_TEMP}/x.sh"`, `$AGENT` where `AGENT` is not
known) as "cannot tell" where the step names the tool. Before this slice every `env` value of the step, its job and
its workflow counted as the step naming it, wherever the name stood in the value. GitHub's agentic-workflow lock
files set `OTEL_RESOURCE_ATTRIBUTES: '...,gh-aw.engine.id=claude'` in the workflow's `env`, which no step reads, so
every step of every job that runs a script from `RUNNER_TEMP` was a medium "cannot tell": 431 findings on three
public repositories (elastic/kibana, home-assistant/core, microsoft/vscode) that an adopter could only accept.

Now an `env` value counts where a text of the step reads its variable (the name as a word, in any letter case), or
reads variables by a name the checker cannot see (`${!n}`, `eval`, a name reference, `os.environ[...]`), or where
the value is itself a command that starts the tool (`claude`, `npx @anthropic-ai/claude-code`, `/opt/bin/claude`):
code the checker cannot read may run a variable that holds a command. A value that only mentions the name (prose,
an attribute list, a folder `.claude/skills`) reaches nothing the checker reads, and is no longer the step naming
the tool. The workflows here are written for these tests; none is copied from another project.
"""

import unittest

from test_agent_tool_flags import check, found

CANNOT_TELL = [("medium", "command-computed")]


def workflow(wf_env=None, job_env=None, steps="", on="issues"):
    text = f"on: {on}\npermissions: {{contents: read}}\n"
    if wf_env:
        text += "env:\n" + "".join(f"  {k}: {v}\n" for k, v in wf_env.items())
    text += "jobs:\n  a:\n    runs-on: ubuntu-latest\n"
    if job_env:
        text += "    env:\n" + "".join(f"      {k}: {v}\n" for k, v in job_env.items())
    return text + "    steps:\n" + steps


def gha026(text):
    result = check(text)
    assert list(result.errors) == [], result.errors
    return sorted((f.severity, f.kind) for f in found(result))


RUNNER_TEMP_SCRIPT = '      - run: bash "${RUNNER_TEMP}/gh-aw/actions/mask_otlp_headers.sh"\n'
OTEL = "'gh-aw.workflow.name=Triage,gh-aw.repository=${{ github.repository }},gh-aw.engine.id=claude'"
# A step before the one read that can set variables for later steps: the job's and the workflow's `env` values
# are then not known, so `$AGENT` is a word the checker cannot read.
UNTRUSTED = '      - run: echo "X=1" >> "$GITHUB_ENV"\n'


class AMentionAloneTest(unittest.TestCase):
    """The false findings: a value that only mentions the tool, which no step reads."""

    def test_an_attribute_list_in_the_workflow_env(self):
        self.assertEqual(gha026(workflow({"OTEL_RESOURCE_ATTRIBUTES": OTEL}, steps=RUNNER_TEMP_SCRIPT)), [])

    def test_a_model_name_in_the_job_env(self):
        self.assertEqual(gha026(workflow(job_env={"NOTE": '"Reviewed by: claude-opus-5-5"'},
                                         steps='      - run: bash "$RUNNER_TEMP/x.sh"\n')), [])

    def test_a_folder_in_the_step_env(self):
        steps = '      - env: {SKILLS: .claude/skills, AGENT_FILES: "AGENTS.md CLAUDE.md"}\n' \
                '        run: bash "$RUNNER_TEMP/x.sh"\n'
        self.assertEqual(gha026(workflow(steps=steps)), [])

    def test_an_assignment_a_list_or_a_data_command_is_no_command_of_the_tool(self):
        # The third review: the probe made `CN=host` and `claude,gemini` into commands, and PowerShell's widest
        # reading took the name anywhere (`echo use claude`).
        for value in ("'CN=build.example.com, O=Example, C=US'", "'uid=bot,cn=users,dc=example,dc=com'",
                      "'CLAUDE=1 make test'", "'claude=on,codex=off'", "'claude,gemini'", "'copilot[bot],dependabot[bot]'",
                      "'[\"claude\",\"codex\"]'", "'grep -q claude CHANGELOG.md'", "'echo use claude'",
                      "'echo claude | tee f'"):
            with self.subTest(value=value):
                text = workflow(job_env={"UNREAD": value}, steps='      - run: bash "$RUNNER_TEMP/sign.sh"\n')
                self.assertEqual(gha026(text), [])

    def test_every_step_of_every_job(self):
        steps = "".join([RUNNER_TEMP_SCRIPT] * 3)
        text = workflow({"OTEL_RESOURCE_ATTRIBUTES": OTEL}, steps=steps)
        text += "  b:\n    runs-on: ubuntu-latest\n    steps:\n" + RUNNER_TEMP_SCRIPT
        self.assertEqual(gha026(text), [])


class StillNamedTest(unittest.TestCase):
    """What counted before and still counts."""

    def test_a_value_put_in_is_still_read(self):
        steps = "      - run: $AGENT --dangerously-skip-permissions -p x\n"
        self.assertEqual(gha026(workflow(job_env={"AGENT": "claude"}, steps=steps)), [("high", "command-option")])

    def test_a_variable_the_step_reads_and_the_checker_cannot_know(self):
        for value in ("claude", '"xvfb-run claude"', '"use claude"', '"gh-aw.engine.id=claude"'):
            with self.subTest(value=value):
                steps = UNTRUSTED + "      - run: $AGENT -p x\n"
                self.assertEqual(gha026(workflow(job_env={"AGENT": value}, steps=steps)), CANNOT_TELL)

    def test_the_name_is_read_in_any_letter_case_and_any_form(self):
        for line in ("${tool} -p x", '"${TOOL:-x}" -p x', "${{ env.TOOL }} -p x", "printf %s \"$Tool\" | sh"):
            with self.subTest(line=line):
                steps = UNTRUSTED + f"      - run: |\n          {line}\n"
                self.assertEqual(gha026(workflow({"TOOL": '"xvfb-run claude"'}, steps=steps)), CANNOT_TELL)

    def test_a_value_that_is_a_command_starting_the_tool_counts_unread(self):
        for value in ("claude", '"npx @anthropic-ai/claude-code"', "/opt/tools/bin/claude", '"Claude Code"',
                      '"sudo -E claude --print"'):
            with self.subTest(value=value):
                text = workflow(job_env={"CMD_OF_TOOL": value}, steps='      - run: bash "$RUNNER_TEMP/x.sh"\n')
                self.assertEqual(gha026(text), CANNOT_TELL)
                text = workflow(steps=f"      - env: {{CMD_OF_TOOL: {value}}}\n"
                                      '        run: bash "$RUNNER_TEMP/x.sh"\n')
                self.assertEqual(gha026(text), CANNOT_TELL)

    def test_a_value_the_rule_reads_as_running_the_tool_counts_unread(self):
        # The review's ways past (B1): what the rule's own reader takes for running the tool in a `run`, it takes for
        # a command in a value too, wrappers, runners, paths and nested shells included. Prose whose first word is
        # not a data command is such a value (#264), as it is in a `run`.
        for value, program in (('"uvx --python 3.12 openhands --headless"', "openhands"),
                               ('"uv tool run openhands"', "openhands"), ('"pipx run openhands"', "openhands"),
                               ('"node /opt/cc/node_modules/@anthropic-ai/claude-code/cli.js"', "claude-code"),
                               ("'C:\\npm\\claude.cmd --print'", "claude-code"),
                               ('"xvfb-run -a claude"', "claude-code"), ("\"script -q -c 'claude -p x'\"", "claude-code"),
                               ('"exec -a x claude"', "claude-code"), ('"docker run img claude"', "claude-code"),
                               ('"if true; then claude -p x; fi"', "claude-code"), ('"!claude -p x"', "claude-code"),
                               ('"pnpm --silent dlx @anthropic-ai/claude-code"', "claude-code"),
                               ('"Ask claude to review"', "claude-code"),
                               # The second pass: code given to an interpreter, and PowerShell's `-Command`.
                               ("\"python3 -c 'import os; os.execvp(\\\"claude\\\", [\\\"claude\\\", \\\"-p\\\"])'\"",
                                "claude-code"),
                               ("\"node -e 'require(`child_process`).spawnSync(`claude`, [`-p`])'\"", "claude-code"),
                               ("'pwsh -NoProfile -Command \"claude -p x\"'", "claude-code"),
                               ("'pwsh -Command \"Start-Process claude -ArgumentList x\"'", "claude-code"),
                               ('"powershell -Command claude -p x"', "claude-code"), ('"cmd /c claude -p x"', "claude-code")):
            with self.subTest(value=value):
                text = workflow(job_env={"CMD_OF_TOOL": value}, steps='      - run: bash "$RUNNER_TEMP/x.sh"\n')
                result = check(text)
                self.assertEqual(list(result.errors), [])
                self.assertIn(("medium", "command-computed", program),
                              [(f.severity, f.kind, f.facts.get("program")) for f in found(result)])

    def test_the_review_repros_stay_cannot_tell(self):
        # r2 and r7: a command in the job's `env` handed on through GITHUB_ENV; r4: a reusable workflow that runs
        # what it is given, beside such a value.
        for value in ("node /opt/cc/node_modules/@anthropic-ai/claude-code/cli.js --dangerously-skip-permissions",
                      "xvfb-run -a claude --dangerously-skip-permissions"):
            with self.subTest(value=value):
                steps = '      - run: echo "RUN=$CLAUDE_CMD" >> "$GITHUB_ENV"\n      - run: $RUN -p review\n'
                self.assertEqual(gha026(workflow(job_env={"CLAUDE_CMD": f'"{value}"'}, steps=steps)), CANNOT_TELL)
        text = ("on: {workflow_call: {inputs: {command: {type: string, required: true}}}}\n"
                "permissions: {contents: read}\njobs:\n  a:\n    runs-on: ubuntu-latest\n"
                "    env: {AGENT_CMD: uvx --python 3.12 openhands --headless}\n"
                "    steps:\n      - run: ${{ inputs.command }}\n")
        result = check(text)
        self.assertEqual(list(result.errors), [])
        self.assertIn(("medium", "command-computed"), [(f.severity, f.kind) for f in found(result)])

    def test_a_name_the_checker_cannot_see_reads_every_variable(self):
        for script in ('n=NO; n+=TE; "${!n}" -p x', 'eval "$(printf %s "$1")" -p x',
                       "declare -n ref=$1; $ref -p x", 'bash -c "\\$$1 -p x"',
                       'export -p > e; . ./e; ${!1} -p x'):
            with self.subTest(script=script):
                text = workflow(job_env={"NOTE": '"cla"', "NOTE2": "'gh-aw.engine.id=claude'"},
                                steps=f"      - run: |\n          {script}\n")
                self.assertEqual(gha026(text), CANNOT_TELL, script)

    def test_an_expression_in_a_value_counts_as_before(self):
        # What GitHub puts in at run time is not known: a secret, a variable or an output named for the tool may be
        # the command, so an unread value's `${{ }}` counts as it did.
        for value in ("${{ secrets.CLAUDE_CODE_OAUTH_TOKEN }}", "'x=${{ vars.CLAUDE_BIN }}'",
                      "${{ steps.claude.outputs.bin }}"):
            with self.subTest(value=value):
                text = workflow(job_env={"UNREAD": value}, steps="      - run: |\n          IFS=,\n"
                                                                    "          set -- $AGENT_CMD\n          \"$@\"\n")
                self.assertEqual(gha026(text), CANNOT_TELL)

    def test_an_expression_cut_short_or_left_open_makes_the_whole_value_count(self):
        for value in ("\"${{ format('}}', 'a') }} claude here\"", "\"${{ 'a' claude here\""):
            with self.subTest(value=value):
                text = workflow(job_env={"UNREAD": value}, steps='      - run: bash "$RUNNER_TEMP/x.sh"\n')
                self.assertEqual(gha026(text), CANNOT_TELL)

    def test_a_name_that_is_not_a_plain_word_is_looked_for_anywhere(self):
        # A literal `env['...']` is no name the checker cannot see, so only the look-up anywhere finds `my-tool`.
        value = "'gh-aw.engine.id=claude'"
        steps = UNTRUSTED + "      - run: ${{ env['my-tool'] }} -p x\n"
        self.assertEqual(gha026(workflow({"my-tool": value}, steps=steps)), CANNOT_TELL)
        steps = '      - run: bash "$RUNNER_TEMP/x.sh"\n'
        self.assertEqual(gha026(workflow({"my-tool": value}, steps=steps)), [])
        steps = '      - env: {other-name: "--from my-tool"}\n        run: bash "$RUNNER_TEMP/x.sh"\n'
        self.assertEqual(gha026(workflow({"my-tool": value}, steps=steps)), CANNOT_TELL)

    def test_a_value_is_not_read_by_its_own_text_but_by_another_one(self):
        # `SKILLS: .claude/skills` holds the word `skills`; another value of the step that names `SKILLS` reads it.
        steps = '      - env: {SKILLS: .claude/skills}\n        run: bash "$RUNNER_TEMP/x.sh"\n'
        self.assertEqual(gha026(workflow(steps=steps)), [])
        steps = '      - env: {SKILLS: .claude/skills, ARGS: "--from SKILLS"}\n        run: bash "$RUNNER_TEMP/x.sh"\n'
        self.assertEqual(gha026(workflow(steps=steps)), CANNOT_TELL)

    def test_the_program_name_as_a_value_still_counts_unread(self):
        # GitHub's agentic workflows set `GH_AW_ENGINE_ID: "claude"` in a job's `env`: a script the checker cannot
        # read may run the variable, so a step there that runs one is still "cannot tell" (a stated limit).
        text = workflow(job_env={"GH_AW_ENGINE_ID": '"claude"', "GH_AW_ENGINE_MODEL": '"claude-opus-5-5"'},
                        steps=RUNNER_TEMP_SCRIPT)
        self.assertEqual(gha026(text), CANNOT_TELL)

    def test_the_step_script_itself_still_counts(self):
        steps = '      - run: |\n          # hand over to claude\n          bash "$RUNNER_TEMP/x.sh"\n'
        self.assertEqual(gha026(workflow(steps=steps)), CANNOT_TELL)


if __name__ == "__main__":
    unittest.main()
