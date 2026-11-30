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


class FirstReviewTest(Expect):
    """What the first review of slice 2d.44 found, each a case."""

    def test_an_interpreter_started_by_a_runner_reads_its_script_s_arguments_as_any_other(self):
        # The runner decided for every later word (blocking 1): each was still a finding.
        self.expect([
            ("uv run python eval.py --agent openhands $ARGS", "none"),
            ("uv run python eval.py --model qwen -y", "none"),
            ("poetry run python -m swebench.harness.run_evaluation --model claude $ARGS", "none"),
            ("docker run img python eval.py --model qwen -y", "none"),
            ("doppler run -- python eval.py --model qwen -y", "none"),
            ("op run -- python eval.py --agent openhands --headless", "none"),
            ("xvfb-run -a python eval.py --agent openhands $X", "none"),
            ("cross-env NODE_ENV=test node eval.js --agent claude $F", "none"),
            # The runner's own reading stays where it runs the program.
            ("uv run claude $F", "cannot"),
            ("docker run img claude $F", "cannot"),
            ("docker run img python -m openhands --headless", "hit"),
        ])

    def test_a_package_runner_s_target_with_a_version_or_another_name(self):
        # Blocking 2: each was "cannot tell" on the base and nothing on the first head.
        self.expect([
            ("npx cross-env@7 CI=1 claude $F", "cannot"),
            ("npx -y cross-env@7.0.3 CI=1 claude $F", "cannot"),
            ("npx @dotenvx/dotenvx@1 run -- claude $F", "cannot"),
            ("npx env-cmd@10 -f .env claude $F", "cannot"),
            ("pnpm dlx concurrently@8 claude $F", "cannot"),
            ("npx dotenv-cli -- claude $F", "cannot"),
            ("npx @devcontainers/cli exec --workspace-folder . claude $F", "cannot"),
            ("devcontainer exec --workspace-folder . claude $F", "cannot"),
        ])

    def test_python_s_module_and_an_interpreter_s_script_named_for_the_program(self):
        # Blocking 3 and point 5: each was a finding on the base and nothing on the first head.
        self.expect([
            ("mywrap python -m openhands --headless", "hit"),
            ("./run.sh python -m openhands --always-approve", "hit"),
            ("gtimeout 600 python -m openhands --headless", "hit"),
            ("npx dotenv-cli -- python -m openhands --headless", "hit"),
            ("python -um openhands --headless", "hit"),
            ("python3 -Im openhands --headless", "hit"),
            ("python $PYFLAGS -m openhands --headless", "hit"),
            ("node /usr/local/bin/claude $F", "cannot"),
            ("node ./node_modules/.bin/claude $F", "cannot"),
            ("bun run claude $F", "cannot"),
            ("go run ./cmd --agent claude $F", "none"),
        ])

    def test_a_runner_s_long_options(self):
        # Point 4: `_command_positions` took the long option's value for the command.
        self.expect([
            ("sudo --user runner claude $F", "cannot"),
            ("sudo --group g claude $F", "cannot"),
            ("xargs --max-procs 4 claude $F < list", "cannot"),
            ("flock --timeout 10 /tmp/l claude $F", "cannot"),
            ("runuser --user x -- claude $F", "cannot"),
            ("ionice --class 3 claude $F", "cannot"),
        ])

    def test_a_warned_option_that_takes_a_value_and_ollama_s_own_flags(self):
        self.expect([
            ("mywrap claude --permission-mode $MODE", "cannot"),
            ("ollama pull qwen --insecure", "none"),
            ("python eval.py -C claude $F", "none"),
        ])


class SecondReviewTest(Expect):
    """What the second review of slice 2d.44 found, each a case."""

    def test_an_interpreter_s_name_as_an_option_s_value_starts_nothing(self):
        # Blocking 1: each real run was "cannot tell" on the base and nothing on the second head.
        self.expect([
            ("docker run --rm --user node img claude $F", "cannot"),
            ("docker run --rm -u node -v $PWD:/w img claude -p \"$P\" $F", "cannot"),
            ("podman run --user node img claude $F", "cannot"),
            ("docker compose exec -u node app claude $F", "cannot"),
            ("kubectl exec -it pod -c node -- claude $F", "cannot"),
            ("kubectl exec pod -c python -- claude $F", "cannot"),
            ("ssh -l node host claude $F", "cannot"),
            ("docker run --name python img claude $F", "cannot"),
            # And the false findings it brought back are gone again.
            ("python bench.py --language python --model qwen -y", "none"),
            ("python eval.py --interpreter python3 --agent openhands --headless", "none"),
            ("python bench.py --lang python --agent claude $F", "none"),
            ("./run_eval.sh --runtime node --agent claude $F", "none"),
            ("./bench --lang ruby --model gemini -y", "none"),
            ("./x --executor perl --agent openhands $X", "none"),
        ])

    def test_a_script_file_a_runner_runs(self):
        # Blocking 2, for a target written as a script file.
        self.expect([
            ("uv run eval.py --model qwen -y", "none"),
            ("ssh host ./eval.sh --model qwen -y", "none"),
            ("docker run img ./eval.sh --agent claude $F", "none"),
            ("npx cross-env CI=1 tsx eval.ts --agent claude $F", "none"),
            ("docker run --env-file ./x.sh img claude $F", "cannot"),
            ("uv run ./node_modules/.bin/claude $F", "cannot"),
        ])

    def test_the_equals_form_and_a_runner_s_name_as_a_file_of_the_repository(self):
        self.expect([
            ("mywrap claude --permission-mode=$MODE", "cannot"),
            ("mywrap gemini --approval-mode=$M", "cannot"),
            ("./toolbox eval --agent claude $F", "none"),
            ("npx @foo/toolbox eval --agent claude $F", "none"),
            ("toolbox run claude $F", "cannot"),
            ("flatpak-spawn --host claude $F", "cannot"),
            ("xargs -P 4 --max-lines claude -p x $F < list", "cannot"),
        ])

    def test_ollama_launch_passes_the_words_after_two_dashes_to_the_tool(self):
        # docs.ollama.com/integrations/claude-code (read on 2026-11-30): "Arguments after `--` are passed directly to
        # Claude Code."
        self.expect([
            (f"ollama launch claude --model gemma4:cloud --yes -- -p x {D}", "hit"),
            ("ollama launch claude --model qwen3.5 -- -p x $F", "cannot"),
            ("ollama launch claude --model qwen3.5", "none"),
            # A tool the checker cannot name is "cannot tell" only where the step names one, as for any command.
            ("ollama launch $TOOL -- -p x", "none"),
            ("ollama launch $TOOL -- -p x; claude --version", "cannot"),
        ])


class ThirdReviewTest(Expect):
    """What the third review of slice 2d.44 found, each a case."""

    def test_a_runner_s_switches_before_an_interpreter_or_a_script(self):
        # Blocking 1: each was a finding on the base and again on the third head.
        self.expect([
            ("uv run --frozen python -m evals.run --model qwen -y", "none"),
            ("uv run --locked python -m evals.run --agent openhands --headless", "none"),
            ("nix develop -c python -m evals --model qwen -y", "none"),
            ("xvfb-run -a python -m pytest tests --agent claude $F", "none"),
            ("conda run -n e --no-capture-output python -m evals --agent openhands $X", "none"),
            ("uv run --frozen eval.py --model qwen -y", "none"),
            ("mywrap --exec python -m openhands --headless", "hit"),
            ("kubectl run python --image=x -- claude $F", "cannot"),
        ])

    def test_runners_in_a_bin_folder_and_script_files_that_are_not_the_target(self):
        self.expect([
            ("./node_modules/.bin/cross-env CI=1 claude $F", "cannot"),
            ("node_modules/.bin/concurrently claude $F", "cannot"),
            (".venv/bin/dotenv run -- claude $F", "cannot"),
            ("~/.local/bin/op run -- claude $F", "cannot"),
            ("npx ./node_modules/.bin/cross-env A=1 claude $F", "cannot"),
            ("ssh host.sh claude $F", "cannot"),
            ("ssh user@build.example.sh claude $F", "cannot"),
            ("uv run $GITHUB_WORKSPACE/eval.py --model qwen -y", "none"),
            ('ssh host "$DIR/eval.sh" --model qwen -y', "none"),
            ("uv run eval.PY --model qwen -y", "none"),
        ])

    def test_ollama_launch_s_options_before_the_tool_and_words_before_two_dashes(self):
        self.expect([
            (f"ollama launch --yes claude -- {D}", "hit"),
            ("ollama launch --model x claude -- $F", "cannot"),
            ("ollama launch claude $F", "cannot"),
            ("ollama launch claude --model qwen3.5 --yes", "none"),
        ])


class FourthReviewTest(Expect):
    """What the fourth review of slice 2d.44 found, each a case."""

    def test_an_interpreter_s_name_as_an_option_s_value_before_a_path(self):
        # Blocking 1: each was "cannot tell" on the base and nothing on the fourth head.
        self.expect([
            ("docker run --rm -u node -w /workspace img claude $F", "cannot"),
            ("docker run --rm --user node -w /workspace img claude -p \"$P\" $F", "cannot"),
            ("docker run --rm --user node --workdir /w img claude $F", "cannot"),
            ("docker run --rm -u node -v /src:/w img claude $F", "cannot"),
            ("docker run --rm --user node -v ./src:/src img claude $F", "cannot"),
            ("docker run --rm --user node ghcr.io/acme/agent:1 claude $F", "cannot"),
            ("docker run --name python ghcr.io/x/img claude $F", "cannot"),
            ("podman run --user node -w /work img claude $F", "cannot"),
            ("docker compose run --rm -u node -w /app app claude $F", "cannot"),
            ("uv run --frozen python -m evals.run --model qwen -y", "none"),
            ("docker run img python /app/eval.py --model qwen -y", "none"),
        ])

    def test_repository_bin_scripts_and_computed_runner_paths(self):
        self.expect([
            ("bin/toolbox eval --agent claude $F", "none"),
            ("./bin/parallel eval --agent claude $F", "none"),
            ("node_modules/.bin/concurrently claude $F", "cannot"),
            ('"$HOME/.local/bin/op" run -- claude $F', "cannot"),
            ("$(npm bin)/cross-env CI=1 claude $F", "cannot"),
            ("$GITHUB_WORKSPACE/node_modules/.bin/cross-env CI=1 claude $F", "cannot"),
            ("micromamba run -a eval.py claude $F", "cannot"),
            # The fifth review: switches of pixi, poetry and firejail before an interpreter.
            ("pixi run --frozen python -m evals --model qwen -y", "none"),
            ("poetry run -q python -m evals --agent openhands --headless", "none"),
            ("firejail --quiet python -m evals --model qwen -y", "none"),
            ("uv run --compile-bytecode python -m evals --model qwen -y", "hit"),
            (f"ollama launch --config claude -- {D}", "hit"),
        ])


class SharedReaderTest(unittest.TestCase):
    """`workflow._RUNNERS` reads the wrappers' long options, for every rule that uses `_command_positions`."""

    def test_a_checkout_behind_a_wrapper_with_a_long_option_is_reported(self):
        from obaaf.checker.workflow import _command_positions
        for words, at in [("sudo --user runner git fetch x", 3), ("flock --timeout 60 /tmp/l git checkout x", 4),
                          ("runuser --user b -- git checkout x", 4), ("ionice --class 3 git fetch x", 3),
                          ("stdbuf --output L git fetch x", 3), ("xargs --replace git fetch x", 2),
                          ("xargs --max-procs 4 git fetch x", 3)]:
            with self.subTest(words=words):
                self.assertEqual(max(_command_positions(words.split())), at)
        text = ("on: pull_request_target\npermissions: {contents: read}\njobs:\n  a:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: sudo --user runner git fetch origin pull/${{ github.event.number }}/head:pr\n")
        with TempDir() as tmp:
            root = tmp / "repo"
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "w.yml").write_text(text, encoding="utf-8")
            rules = {f.rule for f in checker.check(root).findings}
        self.assertIn("OBAAF-GHA-002", rules)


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
                           ("python -m openhands", True), ("xvfb-run -a claude", True),
                           ("node ./node_modules/.bin/claude", True), ("uv run python eval.py --agent openhands", False)]:
            with self.subTest(text=text):
                self.assertIs(agent_flags.runs_program(text, self.programs, self.packages), want)


if __name__ == "__main__":
    unittest.main()
