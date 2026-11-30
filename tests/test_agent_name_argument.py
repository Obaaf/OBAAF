"""Flagship slice 2d.44 (#264): an agent program's name among the arguments of another command.

OBAAF-GHA-026 read a program's name wherever a command not on a fixed data list stood, and also as an argument of
such a command, so that runners (`ssh host claude ...`, `tmux new -d 'claude ...'`, `docker run img claude ...`,
`cross-env A=1 claude ...`) are read. The cost was that an ordinary argument was taken for the program: a variable
after it gave a medium "cannot tell", which fails the default gate, and an option of the other command that the tool
warns about gave a high. Now the program's name among the arguments of a command not known to run its arguments is
read only for a warned option written after it, and not at all where it is the value of the option before it; a
script file given to an interpreter is not read as code from a heredoc or a pipe. The workflows here are written for
these tests; none is copied from another project.
"""

import json
import unittest

from helpers import TempDir

from obaaf import agent_tools, checker
from obaaf.catalog import load
from obaaf.checker import agent_flags

RULE = "OBAAF-GHA-026"
D = "--dangerously-skip-permissions"


def kinds_of(scripts, shell=None):
    """The OBAAF-GHA-026 kinds of each script, each the one step of its own workflow, read in one check."""
    with TempDir() as tmp:
        root = tmp / "repo"
        (root / ".github" / "workflows").mkdir(parents=True)
        (root / ".github" / "CODEOWNERS").write_text("* @example/maintainers\n", encoding="utf-8")
        for n, script in enumerate(scripts):
            extra = f"        shell: {shell}\n" if shell else ""
            (root / ".github" / "workflows" / f"w{n}.yml").write_text(
                "on: push\npermissions: {contents: read}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
                f"      - name: step\n{extra}        run: {json.dumps(script)}\n", encoding="utf-8")
        result = checker.check(root)
        out = {n: set() for n in range(len(scripts))}
        for f in result.findings:
            if f.rule == RULE:
                out[int(f.path.rsplit("/", 1)[-1][1:-4])].add(f.kind)
        return [sorted(out[n]) for n in range(len(scripts))]


class Expect(unittest.TestCase):
    def expect(self, cases, shell=None):
        got = kinds_of([script for script, _want in cases], shell)
        for (script, want), kinds in zip(cases, got):
            with self.subTest(script=script):
                if want == "hit":
                    self.assertIn("command-option", kinds, script)
                elif want == "cannot":
                    self.assertEqual(kinds, ["command-computed"], script)
                else:
                    self.assertEqual(kinds, [], script)


class TheIssueTest(Expect):
    """#264's cases: each was a medium "cannot tell" on `flagship` `a174f33`."""

    def test_the_issues_cases_give_no_finding(self):
        self.expect([
            ("ollama run qwen $PROMPT", "none"),
            ("python eval.py --agent openhands $ARGS", "none"),
            ("python eval.py --provider copilot $ARGS", "none"),
            ("python run.py --agent cline --task ${{ inputs.task }}", "none"),
            ("node index.js goose $X", "none"),
            ("python bench.py --model gemini $EXTRA", "none"),
        ])

    def test_an_option_of_the_other_command_is_not_the_tools(self):
        # Each was a finding on `a174f33`: Qwen Code's and Gemini CLI's `-y` (yolo) and OpenHands's `--headless`,
        # which here are options of the evaluation script.
        self.expect([
            ("python eval.py --model qwen -y", "none"),
            ("python bench.py --model gemini -y", "none"),
            ("python eval.py --agent openhands --headless", "none"),
            ("python eval.py --agent \"openhands\" --headless $ARGS", "none"),
            ("python eval.py -m gemini --yolo", "none"),
        ])

    def test_the_same_in_other_places_a_command_is_read(self):
        self.expect([
            ("if true; then python eval.py --agent openhands $ARGS; fi", "none"),
            ("X=$(python eval.py --agent openhands $ARGS)", "none"),
            ("python eval.py -- openhands $ARGS", "none"),
            ("npm run eval -- --agent claude $F", "none"),
            ("go run ./cmd/eval --agent claude $F", "none"),
            ("cargo run -- --agent claude $F", "none"),
        ])
        self.expect([("python eval.py --agent openhands $ARGS", "none")], shell="sh")


class RunnersKeepTheirReadingTest(Expect):
    """The runner cases 2d.5c2a's reviewers found, and the other commands known to run their arguments."""

    def test_runners_still_give_cannot_tell(self):
        self.expect([
            ('tmux new -d "claude $F"', "cannot"),
            ("ssh host claude $F", "cannot"),
            ("ssh -t host claude $F", "cannot"),
            ("sshpass -p pw ssh host claude $F", "cannot"),
            ("docker run img claude $F", "cannot"),
            ("docker compose run app claude $F", "cannot"),
            ("kubectl exec pod -- claude $F", "cannot"),
            ("cross-env A=1 claude $F", "cannot"),
            ("npx cross-env A=1 claude $F", "cannot"),
            ("xvfb-run -a claude $F", "cannot"),
            ("strace -f claude $F", "cannot"),
            ("firejail --quiet claude $F", "cannot"),
            ("screen -dmS s claude $F", "cannot"),
            ("op run -- claude $F", "cannot"),
            ("doppler run -- claude $F", "cannot"),
            ("aws-vault exec p -- claude $F", "cannot"),
            ("nix develop -c claude $F", "cannot"),
            ("mise exec -- claude $F", "cannot"),
            ("direnv exec . claude $F", "cannot"),
            ("conda run -n e claude $F", "cannot"),
            ("poetry run claude $F", "cannot"),
            ("micromamba run -n e claude $F", "cannot"),
        ])

    def test_commands_at_a_command_position_are_unchanged(self):
        self.expect([
            ("claude $F", "cannot"),
            ("nohup claude $F &", "cannot"),
            ("timeout 60 claude $F", "cannot"),
            ("sudo -u x claude $F", "cannot"),
            ("env -i claude $F", "cannot"),
            ("time claude $F", "cannot"),
            ("npm exec claude $F", "cannot"),
            ("uvx openhands $F", "cannot"),
        ])

    def test_an_option_whose_value_is_a_command_and_python_m(self):
        self.expect([
            ("mywrap --exec claude $F", "cannot"),
            ("mywrap --command claude $F", "cannot"),
            ("mywrap -c claude $F", "cannot"),
            ("python -m openhands $ARGS", "cannot"),
            ("python3 -m openhands --always-approve", "hit"),
            (f"mywrap --cmd claude {D}", "hit"),
        ])

    def test_a_quoted_command_line_given_to_any_command_is_still_read(self):
        self.expect([
            (f"python eval.py --cmd 'claude {D} -p x'", "hit"),
            ('python eval.py --cmd "claude -p x $F"', "cannot"),
            ('bash -c "python eval.py --agent openhands $ARGS"', "cannot"),
        ])


class AWarnedOptionAfterTheNameTest(Expect):
    """A warned option written after the program's name, as a positional argument of any command, is reported."""

    def test_a_literal_warned_option_after_a_positional_name_is_kept(self):
        self.expect([
            (f"mywrap claude {D} -p x", "hit"),
            (f"./run-agent.sh claude {D}", "hit"),
            (f"python eval.py claude {D}", "hit"),
        ])

    def test_what_is_no_longer_read(self):
        # Stated in D-170: an unknown command given the name and words the checker cannot read, and the name as an
        # option's value, are not read; written as the program's own command, or behind a known runner, they are.
        self.expect([
            ("mywrap claude $F", "none"),
            ("./run-agent.sh claude $F", "none"),
            ("python eval.py claude $F", "none"),
            (f"python eval.py --tool claude {D}", "none"),
            (f"claude {D}", "hit"),
            ("claude $F", "cannot"),
        ])


class InterpreterInputTest(Expect):
    """A script file given to an interpreter: a heredoc or a pipe is its input, not code."""

    def test_a_pipe_or_heredoc_into_a_script_file_is_not_code(self):
        self.expect([
            ("git diff origin/main | python review.py --provider claude", "none"),
            ("cat x | python eval.py --agent openhands $ARGS", "none"),
            (f"python eval.py <<'EOF'\nclaude {D}\nEOF", "none"),
            ("node index.js < prompt.txt", "none"),
        ])

    def test_code_from_standard_input_is_still_read(self):
        self.expect([
            (f"python3 <<'EOF'\nimport subprocess\nsubprocess.run([\"claude\", \"{D}\"])\nEOF", "hit"),
            (f"python3 - <<'EOF'\nimport subprocess\nsubprocess.run([\"claude\", \"{D}\"])\nEOF", "hit"),
            (f"python3 /dev/stdin <<'EOF'\nimport subprocess\nsubprocess.run([\"claude\", \"{D}\"])\nEOF", "hit"),
            ("python3 - \"$@\" <<'EOF'\nimport subprocess,sys\nsubprocess.run(['claude', *sys.argv[1:]])\nEOF", "cannot"),
            ("bun run - <<'EOF'\nBun.spawnSync(['claude', ...process.argv.slice(2)])\nEOF", "cannot"),
            (f"echo 'import os; os.system(\"claude {D}\")' | python3", "hit"),
        ])


class RunsProgramTest(unittest.TestCase):
    """`runs_program` (D-164) follows the same reading: a value that names the tool only as another command's
    option's value does not count as the step naming it."""

    def setUp(self):
        readers = agent_tools.flag_readers(load().detection)
        self.programs = [p for r in readers for p in r[3]]
        self.packages = [p for r in readers for p in r[4]]

    def test_runs_program(self):
        for text, want in [("python eval.py --agent openhands", False), ("python bench.py --model gemini", False),
                           ("ssh host claude", True), ("npx cross-env A=1 claude", True), ("claude -p x", True),
                           ("python -m openhands", True), ("xvfb-run -a claude", True)]:
            with self.subTest(text=text):
                self.assertIs(agent_flags.runs_program(text, self.programs, self.packages), want)


if __name__ == "__main__":
    unittest.main()
