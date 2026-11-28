"""Flagship slice 2d.30 (#429): a NUL character, or a surrogate, in a workflow, an action file or a Jenkinsfile.

YAML refuses both as written, but a double-quoted value can write either with an escape (`\\0`, `\\x00`,
`\\u0000`, `\\ud800`). Bash drops a NUL from a script after its first line, and dash anywhere, so
`run: "echo hi\\ncla\\0ude -p x"` runs `claude`. Before this slice every reader of the checker read `cla\\0ude`:
the job was `trusted (default)`, in no agent lane, with no agent rule; and a path made of such text (`cp a\\0b`,
`bash ./a\\ud800b.sh`) ended `obaaf check` and `--lanes` in a traceback. What GitHub's runner and other programs
make of one is not established, so a workflow or action file that holds one is an error, which fails the check. A
repository script a step runs and what `fromJSON` makes of a local action's input are read as bash and dash read a script, with
every NUL dropped. A NUL in a Jenkinsfile is read as before (#437).
"""

import random
import shutil
import subprocess
import time
import unittest

import yaml
from helpers import RISKY, ROOT, TEMPLATES, TempDir, git, run_cli

from obaaf import checker, render, yamlutil
from obaaf.checker import egress as egress_mod
from obaaf.checker import workflow as wf_mod
from obaaf.checker.jenkins import lexer as jenkins_lexer

SHA = "1111111111111111111111111111111111111111"
KEY = "    env:\n      ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}\n"


def repo(tmp, files):
    root = tmp / "repo"
    if root.exists():
        shutil.rmtree(root)
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(text, bytes):
            path.write_bytes(text)
        else:
            path.write_text(text, encoding="utf-8")
    return root


def workflow(step, on="pull_request_target", env=KEY):
    return f"on: {on}\njobs:\n  a:\n    runs-on: ubuntu-latest\n{env}    steps:\n{step}"


def errors_of(result, rel=".github/workflows/w.yml"):
    return [e for e in result.errors if e.startswith(f"{rel}:")]


class AWorkflowThatHoldsANulIsAnErrorTest(unittest.TestCase):
    """The way past of #429, and every place a NUL can be written in a workflow."""

    def test_the_way_past_is_an_error_of_the_file(self):
        with TempDir() as tmp:
            root = repo(tmp, {".github/workflows/w.yml": workflow(
                '      - run: "echo hi\\ncla\\0ude --dangerously-skip-permissions -p x"\n')})
            result = checker.check(root)
            found = errors_of(result)
            self.assertEqual(len(found), 1, result.errors)
            self.assertIn("holds a NUL character (U+0000) in a value on line 8", found[0])
            self.assertIn("remove it", found[0])
            self.assertEqual([f for f in result.findings if f.path == ".github/workflows/w.yml"], [])
            code, out, err = run_cli("check", root, "--fail-on", "never")
            self.assertEqual(code, 1, out + err)
            self.assertIn("NUL character", out + err)
            code, out, err = run_cli("check", "--lanes", root)
            self.assertEqual(code, 1, out + err)
            self.assertNotIn("trusted (default)", out)

    def test_the_same_job_without_the_nul_is_an_agent_job(self):
        # The premise of the test above: the text bash runs is an agent job to the checker.
        with TempDir() as tmp:
            root = repo(tmp, {".github/workflows/w.yml": workflow(
                '      - run: "echo hi\\nclaude --dangerously-skip-permissions -p x"\n')})
            rows = checker.lanes(root)
            self.assertEqual([lane for _, _, lane, _ in rows], ["agent"])

    def test_every_escape_and_every_place(self):
        steps = {
            "\\0 in run": '      - run: "echo hi\\ncla\\0ude -p x"\n',
            "\\x00 in run": '      - run: "echo hi\\ncla\\x00ude -p x"\n',
            "\\u0000 in run": '      - run: "echo hi\\ncla\\u0000ude -p x"\n',
            "\\U00000000 in run": '      - run: "echo hi\\ncla\\U00000000ude -p x"\n',
            "first line": '      - run: "cla\\0ude -p x"\n',
            "shell": '      - shell: "bash\\0"\n        run: claude -p x\n',
            "working-directory": '      - run: echo\n        working-directory: "a\\0b"\n',
            "env value": '      - run: $AGENT -p x\n        env:\n          AGENT: "cla\\0ude"\n',
            "env key": '      - run: echo\n        env:\n          "A\\0": x\n',
            "with input": f'      - uses: actions/github-script@{SHA}\n        with:\n          script: "exec(\\"cla\\0ude\\")"\n',
            "uses": '      - uses: "actions/checkout\\0@v4"\n',
            "if": '      - run: echo\n        if: "github.actor\\0 == \'x\'"\n',
            "name": '      - name: "a\\0"\n        run: echo\n',
            "flow list": '      - uses: docker://alpine@sha256:' + "a" * 64 + '\n        with:\n          args: ["a", "cla\\0ude"]\n',
        }
        with TempDir() as tmp:
            for case, step in steps.items():
                with self.subTest(case=case):
                    root = repo(tmp, {".github/workflows/w.yml": workflow(step)})
                    found = errors_of(checker.check(root))
                    self.assertEqual(len(found), 1, case)
                    self.assertIn("NUL character (U+0000)", found[0])

    def test_a_nul_outside_the_steps(self):
        texts = {
            "job id": 'on: push\njobs:\n  "a\\0":\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n',
            "trigger": 'on: ["push\\0"]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n',
            "runs-on": 'on: push\njobs:\n  a:\n    runs-on: "ubuntu-latest\\0"\n    steps:\n      - run: echo\n',
            "workflow env": 'on: push\nenv:\n  X: "\\0"\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n',
            "environment": 'on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    environment: "main-only\\0"\n'
                           '    steps:\n      - run: echo\n',
        }
        with TempDir() as tmp:
            for case, text in texts.items():
                with self.subTest(case=case):
                    root = repo(tmp, {".github/workflows/w.yml": text})
                    found = errors_of(checker.check(root))
                    self.assertEqual(len(found), 1, case)
                    self.assertIn("NUL character", found[0])

    def test_the_line_named_is_where_the_value_is(self):
        text = 'on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n' \
               '      - run: echo\n        env:\n          OK: fine\n          BAD: "x\\0"\n'
        wf = wf_mod.parse("w.yml", text)
        self.assertIn("in a value on line 10", wf.error)
        wf = wf_mod.parse("w.yml", 'on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n'
                                   '      - run: echo\n        with:\n          args: [a, "\\0"]\n')
        self.assertIn("in an item of a list on line 8", wf.error)
        wf = wf_mod.parse("w.yml", 'on:\n  push:\n    branches:\n      - main\n      - dev\n      - "x\\0"\n'
                                   'jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n')
        self.assertIn("in an item of a list on line 6", wf.error)

    def test_a_plain_backslash_zero_is_text_not_a_nul(self):
        # `printf '\0'` in a block or single-quoted value is a backslash and a zero, which bash reads as such.
        with TempDir() as tmp:
            root = repo(tmp, {".github/workflows/w.yml": workflow(
                "      - run: |\n          printf 'a\\0b' | xargs -0 echo\n", on="push", env="")})
            result = checker.check(root)
            self.assertEqual(result.errors, [])


class ASurrogateIsAnErrorTest(unittest.TestCase):

    def test_a_lone_surrogate_in_a_value_is_an_error(self):
        with TempDir() as tmp:
            for escape in ("\\ud800", "\\uDFFF", "\\udc80"):
                with self.subTest(escape=escape):
                    root = repo(tmp, {".github/workflows/w.yml": workflow(
                        f'      - run: "bash ./a{escape}b.sh"\n', on="push", env="")})
                    found = errors_of(checker.check(root))
                    self.assertEqual(len(found), 1)
                    self.assertIn("holds a surrogate (U+", found[0])

    def test_a_pair_written_as_two_escapes_is_an_error_too(self):
        # This reader keeps the two escapes as two code points; libyaml refuses them, and a reader on UTF-16 strings
        # may make them one character. Which GitHub does is not established, so the file is not read one way.
        wf = wf_mod.parse("w.yml", 'on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n'
                                   '      - run: "echo \\ud83d\\ude00"\n')
        self.assertIn("holds a surrogate (U+D83D) in a value on line 6", wf.error)

    def test_the_character_written_as_itself_is_text(self):
        wf = wf_mod.parse("w.yml", 'on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n'
                                   '      - run: "echo \U0001F600 \\U0001F600"\n')
        self.assertIsNone(wf.error)
        self.assertEqual(wf.jobs["a"].steps[0].run, "echo \U0001F600 \U0001F600")


class NoTracebackTest(unittest.TestCase):
    """The tracebacks of #429: resolving a path made of such text raised ValueError or UnicodeEncodeError."""

    def test_paths_made_of_such_text_are_errors_not_tracebacks(self):
        runs = ['"cp a\\0b dest"', '"bash ./a\\0b.sh"', '"bash ./a\\ud800b.sh"', '"cp ./a\\udc80.sh d && bash d"',
                '"source x\\0.sh"']
        with TempDir() as tmp:
            for run in runs:
                with self.subTest(run=run):
                    root = repo(tmp, {".github/workflows/w.yml": workflow(f"      - run: {run}\n", on="push", env="")})
                    result = checker.check(root)
                    self.assertEqual(len(errors_of(result)), 1, result.errors)
                    errors: list = []
                    checker.lanes(root, errors=errors)
                    self.assertEqual(len(errors), 1, errors)
                    code, out, err = run_cli("check", "--lanes", root)
                    self.assertEqual(code, 1, out + err)
                    self.assertNotIn("Traceback", err)

    def test_a_working_directory_under_a_local_action(self):
        action = "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: bash run.sh\n" \
                 '      working-directory: "./.github/actions/x/a\\0b"\n'
        with TempDir() as tmp:
            root = repo(tmp, {".github/workflows/w.yml": workflow("      - uses: ./.github/actions/x\n"),
                              ".github/actions/x/action.yml": action})
            result = checker.check(root)
            self.assertEqual(len(errors_of(result)), 1, result.errors)
            self.assertIn(".github/actions/x/action.yml holds a NUL character", errors_of(result)[0])


class ALocalActionThatHoldsANulIsAnErrorTest(unittest.TestCase):

    def test_an_agent_behind_a_nul_in_a_composite_action(self):
        action = 'runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: "echo hi\\ncla\\x00ude -p x"\n'
        with TempDir() as tmp:
            root = repo(tmp, {".github/workflows/w.yml": workflow("      - uses: ./.github/actions/x\n"),
                              ".github/actions/x/action.yml": action})
            result = checker.check(root)
            found = errors_of(result)
            self.assertEqual(len(found), 1, result.errors)
            self.assertIn(".github/actions/x/action.yml holds a NUL character (U+0000) in a value on line 5", found[0])
            errors: list = []
            checker.lanes(root, errors=errors)
            self.assertTrue(any("action.yml holds a NUL character" in e for e in errors), errors)

    def test_an_input_default_of_an_action(self):
        action = 'inputs:\n  tool:\n    default: "cla\\0ude"\nruns:\n  using: composite\n  steps:\n' \
                 '    - shell: bash\n      run: ${{ inputs.tool }} -p x\n'
        with TempDir() as tmp:
            root = repo(tmp, {".github/workflows/w.yml": workflow("      - uses: ./.github/actions/x\n"),
                              ".github/actions/x/action.yaml": action})
            self.assertEqual(len(errors_of(checker.check(root))), 1)

    def test_a_called_local_workflow(self):
        called = 'on: workflow_call\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n' \
                 '      - run: "echo\\ncla\\0ude -p x"\n'
        caller = 'on: pull_request_target\njobs:\n  a:\n    uses: ./.github/workflows/called.yml\n    secrets: inherit\n'
        with TempDir() as tmp:
            root = repo(tmp, {".github/workflows/w.yml": caller, ".github/workflows/called.yml": called})
            result = checker.check(root)
            self.assertEqual(len(errors_of(result, ".github/workflows/called.yml")), 1, result.errors)


class FromJsonTest(unittest.TestCase):
    """What `fromJSON` makes of a text the workflow writes without a NUL (`'"cla\\u0000ude"'`), found by the review."""

    def test_an_env_value_given_to_fromjson_is_an_error_where_it_names_the_program(self):
        step = "      - run: |\n          echo hi\n          ${{ fromJSON(env.A) }} --dangerously-skip-permissions -p x\n"
        env = KEY + "      A: '\"cla\\u0000ude\"'\n"
        with TempDir() as tmp:
            root = repo(tmp, {".github/workflows/w.yml": workflow(step, env=env)})
            errors: list = []
            checker.lanes(root, errors=errors)
            self.assertEqual(len(errors), 1, errors)
            self.assertIn("gives fromJSON text that makes a NUL character", errors[0])
            self.assertEqual(len(errors_of(checker.check(root))), 1)

    def test_a_surrogate_pair_or_an_escaped_backslash_is_no_error(self):
        # Found by the third review: the first form of the lenient check took these for a NUL or a lone surrogate.
        with TempDir() as tmp:
            for value in ("'{\"m\":\"\\ud83d\\ude00\",}'", "'\"\\ud83d\\ude00\" // greeting'",
                          "'\"\\\\u0000\" x'", "'\"\\ud83d\\ude00\"'"):
                with self.subTest(value=value):
                    step = "      - run: echo ${{ fromJSON(env.A) }}\n"
                    root = repo(tmp, {".github/workflows/w.yml": workflow(step, on="push", env=f"    env:\n      A: {value}\n")})
                    self.assertEqual(checker.check(root).errors, [])

    def test_a_nul_the_runner_reader_would_make_is_an_error(self):
        # Single quotes and text after the string, which strict JSON refuses and the runner's reader takes.
        with TempDir() as tmp:
            for value in ("\"'cla\\\\u0000ude'\"", "'\"cla\\u0000ude\" x'", "'{\"m\":\"cla\\u0000ude\",}'"):
                with self.subTest(value=value):
                    step = "      - run: |\n          echo hi\n          ${{ fromJSON(env.A) }} -p x\n"
                    root = repo(tmp, {".github/workflows/w.yml": workflow(step, env=KEY + f"      A: {value}\n")})
                    self.assertEqual(len(errors_of(checker.check(root))), 1)

    def test_the_same_without_the_nul_is_an_agent_job(self):
        step = "      - run: |\n          echo hi\n          ${{ fromJSON(env.A) }} --dangerously-skip-permissions -p x\n"
        env = KEY + "      A: '\"claude\"'\n"
        with TempDir() as tmp:
            root = repo(tmp, {".github/workflows/w.yml": workflow(step, env=env)})
            self.assertEqual([lane for _, _, lane, _ in checker.lanes(root)], ["agent"])

    def test_a_local_action_input_given_to_fromjson(self):
        action = ("inputs:\n  tool: {}\nruns:\n  using: composite\n  steps:\n    - shell: bash\n"
                  "      run: ${{ fromJSON(inputs.tool) }} --dangerously-skip-permissions -p x\n")
        with TempDir() as tmp:
            for given in ("'\"cla\\u0000ude\"'", "'\"claude\"'", "'\"cla\\ud800ude\"'", "'\"\\u0063laude\"'"):
                with self.subTest(given=given):
                    root = repo(tmp, {
                        ".github/workflows/w.yml": workflow(f"      - uses: ./.github/actions/x\n        with:\n"
                                                            f"          tool: {given}\n"),
                        ".github/actions/x/action.yml": action})
                    rows = checker.lanes(root)
                    want = "agent" if "ud800" not in given else "trusted"
                    self.assertTrue(rows[0][2].startswith(want), rows)

    def test_fromjson_in_a_local_action_read_through_its_argument(self):
        # Found by the second review: the action step's own `env`, `fromJSON` of `fromJSON`, of `format(...)`, a string
        # in single quotes and text after the string, as the runner's reader takes them.
        cases = {
            "own env": ("run: ${{ fromJSON(env.A) }} -p x\n      env:\n        A: '\"cla\\u0000ude\"'", None),
            "twice": ("run: ${{ fromJSON(fromJSON(inputs.tool)) }} -p x", "'\"\\\"cla\\\\u0000ude\\\"\"'"),
            "format": ("run: ${{ fromJSON(format('\"{0}\"', inputs.tool)) }} -p x", "'cla\\u0000ude'"),
            "single quotes": ("run: ${{ fromJSON(inputs.tool) }} -p x", "\"'cla\\\\u0000ude'\""),
            "text after": ("run: ${{ fromJSON(inputs.tool) }} -p x", "'\"cla\\u0000ude\" x'"),
        }
        with TempDir() as tmp:
            for case, (run, given) in cases.items():
                with self.subTest(case=case):
                    action = ("inputs:\n  tool: {default: ''}\nruns:\n  using: composite\n  steps:\n"
                              f"    - shell: bash\n      {run}\n")
                    step = "      - uses: ./.github/actions/x\n"
                    if given:
                        step += f"        with:\n          tool: {given}\n"
                    root = repo(tmp, {".github/workflows/w.yml": workflow(step),
                                      ".github/actions/x/action.yml": action})
                    rows = checker.lanes(root)
                    self.assertEqual([lane for _, _, lane, _ in rows], ["agent"], (case, rows))

    def test_a_path_made_by_fromjson_is_no_traceback(self):
        action = ("inputs:\n  p: {}\nruns:\n  using: composite\n  steps:\n    - shell: bash\n"
                  "      run: cp ${{ fromJSON(inputs.p) }} d && bash d\n")
        with TempDir() as tmp:
            for given in ("'\"a\\u0000b.sh\"'", "'\"a\\ud800b.sh\"'"):
                with self.subTest(given=given):
                    root = repo(tmp, {
                        ".github/workflows/w.yml": workflow(f"      - uses: ./.github/actions/x\n        with:\n"
                                                            f"          p: {given}\n", on="push", env=""),
                        ".github/actions/x/action.yml": action})
                    code, out, err = run_cli("check", "--lanes", root)
                    self.assertNotIn("Traceback", err)
                    self.assertIn(code, (0, 1))


class ARepositoryScriptIsReadAsBashReadsItTest(unittest.TestCase):
    """A script a step runs is a file of the repository, which can hold a NUL byte as it is."""

    def test_a_nul_in_a_script_hides_no_agent(self):
        for body in (b"echo hi\ncla\0ude -p x\n", b"cla\0ude -p x\n", b"\0\0\0echo\nclaude -p x\n"):
            with self.subTest(body=body), TempDir() as tmp:
                root = repo(tmp, {".github/workflows/w.yml": workflow("      - run: bash scripts/run.sh\n"),
                                  "scripts/run.sh": body})
                rows = checker.lanes(root)
                self.assertEqual([(lane, why) for _, _, lane, why in rows],
                                 [("agent", "runs an agent in the script scripts/run.sh")])

    def test_a_script_named_through_a_local_action(self):
        action = "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: bash ${{ github.action_path }}/run.sh\n"
        with TempDir() as tmp:
            root = repo(tmp, {".github/workflows/w.yml": workflow("      - uses: ./.github/actions/x\n"),
                              ".github/actions/x/action.yml": action,
                              ".github/actions/x/run.sh": b"echo hi\nclau\0de -p x\n"})
            rows = checker.lanes(root)
            self.assertEqual([lane for _, _, lane, _ in rows], ["agent"], rows)


@unittest.skipUnless(shutil.which("bash") and shutil.which("dash"), "bash and dash are not both installed")
class ShellPremiseTest(unittest.TestCase):
    """What the readings above rest on, asserted on the shells this machine has (bash 5.2 and dash on Ubuntu
    24.04, as on GitHub's `ubuntu-24.04` image). `bash --noprofile --norc -eo pipefail {0}` is how GitHub runs a
    bash step, and `sh -e {0}` a sh step."""

    def run_script(self, tmp, shell, data):
        path = tmp / "s.sh"
        path.write_bytes(data)
        args = [shell, "--noprofile", "--norc", "-eo", "pipefail", str(path)] if shell == "bash" else [shell, "-e", str(path)]
        done = subprocess.run(args, capture_output=True, timeout=10)
        return done.returncode, done.stdout.decode()

    def test_bash_drops_a_nul_after_the_first_line(self):
        with TempDir() as tmp:
            self.assertEqual(self.run_script(tmp, "bash", b"echo first\nech\0o second\n"), (0, "first\nsecond\n"))
            self.assertEqual(self.run_script(tmp, "bash", b"echo 'a\0b'\n" + b"#" * 90 + b"\n")[0], 126)
            code, out = self.run_script(tmp, "bash", b"echo " + b"a" * 90 + b" \0x\necho second\n")
            self.assertEqual((code, out), (0, "a" * 90 + " x\nsecond\n"))

    def test_dash_drops_a_nul_anywhere(self):
        with TempDir() as tmp:
            self.assertEqual(self.run_script(tmp, "dash", b"ech\0o first\nech\0o second\n"), (0, "first\nsecond\n"))


class JenkinsfileTest(unittest.TestCase):

    def check(self, tmp, jenkinsfile, files=None):
        root = repo(tmp, {"Jenkinsfile": jenkinsfile, **(files or {})})
        git(root, "init", "-q")
        git(root, "add", "-A")
        return root, checker.check(root)

    PIPELINE = ("pipeline {{\n  agent any\n  stages {{\n    stage('a') {{\n      steps {{\n"
                "        withCredentials([string(credentialsId: 'k', variable: 'ANTHROPIC_API_KEY')]) {{\n"
                "          {step}\n        }}\n      }}\n    }}\n  }}\n}}\n")

    def test_a_nul_in_a_shebang_does_not_clear_the_release_checks(self):
        # Found by the third review: dropping the NUL in `#!/bin/sh -\u0000e` read the line as `sh -e`, so the
        # release checks counted; the kernel cuts the option at the NUL, so dash runs without `-e` and a failed
        # check does not stop the step. The Jenkinsfile's NULs are read as before this slice (#437).
        text = ("pipeline {\n  agent any\n  stages {\n    stage('Verify') {\n      steps {\n"
                "        sh \"#!/bin/sh -\\u0000e\\nobaaf verify release --policy p.yaml --artifacts dist --approvals a.json "
                "--repo-dir . --source-revision 0123456789abcdef0123456789abcdef01234567\\necho done\"\n"
                "      }\n    }\n    stage('Publish') {\n      steps {\n        sh 'npm publish'\n      }\n    }\n  }\n}\n")
        with TempDir() as tmp:
            _, result = self.check(tmp, text)
            self.assertTrue({"OBAAF-JEN-011", "OBAAF-JEN-012"} <= {f.rule for f in result.findings},
                            sorted({f.rule for f in result.findings}))

    def test_a_nul_where_no_shell_runs_it_is_no_error(self):
        # `git ls-files -z` output split on NUL: an ordinary Groovy idiom (found by the review).
        step = "def files = sh(script: 'git ls-files -z', returnStdout: true).split('\\0')"
        with TempDir() as tmp:
            _, result = self.check(tmp, self.PIPELINE.format(step=step) + "// \\u0000 in a comment\n")
            self.assertEqual(errors_of(result, "Jenkinsfile"), [])

    def test_a_nul_in_groovy_text_is_not_dropped(self):
        # Found by the second review: dropping NULs from the whole source turned `/\u0000/` into a `//` comment that
        # hid the next step, and `env."CHANGE\u0000_ID"`, which Jenkins never sets, into a test of CHANGE_ID.
        hidden = ("node {\n  stage('Review') {\n"
                  "    withCredentials([string(credentialsId: 'k', variable: 'ANTHROPIC_API_KEY')]) {\n"
                  "      def r = /\\u0000/; sh 'claude -p x'\n      'pad'\n    }\n  }\n}\n")
        test = ("node {\n  stage('Build') {\n    if (env.\"CHANGE\\u0000_ID\") {\n      echo 'pr'\n    } else {\n"
                "      withCredentials([string(credentialsId: 'k', variable: 'K')]) {\n        sh './gradlew test'\n"
                "      }\n    }\n  }\n}\n")
        with TempDir() as tmp:
            root, result = self.check(tmp, hidden)
            self.assertEqual(result.errors, [])
            self.assertEqual([lane for _, _, lane, _ in checker.lanes(root)], ["agent"])
            root, result = self.check(tmp, test)
            self.assertEqual([lane for _, _, lane, _ in checker.lanes(root)], ["untrusted"])
            self.assertIn("OBAAF-JEN-001", {f.rule for f in result.findings})

    def test_an_image_a_script_with_a_nul_tags_is_not_credited_as_built(self):
        # Found by the fourth review: with the script read NULs dropped, `docker tag x ubu\0ntu:22.04` in a script
        # bash may refuse (or `|| true` passes over) credited `ubuntu:22.04` as built here, which cleared OBAAF-JEN-008.
        text = ("pipeline {\n  agent any\n  stages {\n    stage('a') {\n      steps {\n"
                "        sh 'bash ./build.sh || true'\n        sh 'docker run ubuntu:22.04 echo hi'\n"
                "      }\n    }\n  }\n}\n")
        with TempDir() as tmp:
            _, result = self.check(tmp, text, {"build.sh": b"#!/bin/bash\ndocker tag x ubu\0ntu:22.04\n"})
            self.assertIn("OBAAF-JEN-008", {f.rule for f in result.findings})

    def test_a_surrogate_pair_is_read_as_before(self):
        # Found by the first review: making surrogates errors failed an ordinary `echo "\uD83D\uDE80 deployed"`.
        with TempDir() as tmp:
            _, result = self.check(tmp, self.PIPELINE.format(step='echo "\\uD83D\\uDE80 deployed"'))
            self.assertEqual(errors_of(result, "Jenkinsfile"), [])

    def test_without_the_nul_the_stage_is_an_agent_stage(self):
        with TempDir() as tmp:
            root, result = self.check(tmp, self.PIPELINE.format(step='sh "echo hi\\nclaude -p x"'))
            self.assertEqual(result.errors, [])
            self.assertEqual([lane for _, _, lane, _ in checker.lanes(root)], ["agent"])

    def test_an_escaped_backslash_before_u0000_is_text(self):
        # `\\u0000` is a backslash and the text u0000 to Groovy, not a NUL.
        with TempDir() as tmp:
            _, result = self.check(tmp, self.PIPELINE.format(step="sh 'printf \\\\u0000'"))
            self.assertEqual(errors_of(result, "Jenkinsfile"), [])

    def test_a_nul_in_a_script_the_stage_runs(self):
        with TempDir() as tmp:
            root, result = self.check(tmp, self.PIPELINE.format(step="sh 'bash scripts/run.sh'"),
                                      {"scripts/run.sh": b"echo hi\ncla\0ude -p x\n"})
            self.assertEqual(result.errors, [])
            self.assertEqual([lane for _, _, lane, _ in checker.lanes(root)], ["agent"])

    def test_the_lexer_keeps_a_nul(self):
        # Groovy keeps a NUL in a string, as the lexer did before this slice.
        tokens = jenkins_lexer.tokenize("a\nb\nc 'x\\u0000y\\0z'\n")
        self.assertIn(("lit", "x\0y\0z"), [part for tok in tokens for part in tok.parts])


class FirewallPolicyTest(unittest.TestCase):

    def test_a_policy_that_holds_a_nul_is_unreadable(self):
        with TempDir() as tmp:
            root = repo(tmp, {".github/egress-firewall.yaml": 'mode: enforce\nallowed:\n  - "api.anthropic.com\\0"\n'})
            policy = egress_mod.read_firewall_policy(root)
            self.assertEqual(policy.state, "unreadable")
            self.assertIn("NUL character", policy.detail)


class EveryNulInTheCorpusTest(unittest.TestCase):
    """Property: a NUL or a surrogate put anywhere in any key or value of any workflow of the corpus (the
    risky set, the templates and this repository's own workflows) makes that file an error, and never raises."""

    ROUNDS = 6

    @staticmethod
    def corpus():
        paths = [ROOT / case["file"] for case in render.read_test_set(RISKY)]
        return paths + sorted((TEMPLATES / "workflows").glob("*.yml")) + sorted((ROOT / ".github" / "workflows").glob("*.yml"))

    @staticmethod
    def plain(value):
        """The checker's own reading of a file (YAML 1.2 booleans, so `on` stays a key), as plain containers."""
        if isinstance(value, dict):
            return {key: EveryNulInTheCorpusTest.plain(item) for key, item in value.items()}
        if isinstance(value, list):
            return [EveryNulInTheCorpusTest.plain(item) for item in value]
        return value

    @staticmethod
    def places(value, out, path=()):
        if isinstance(value, dict):
            for key, item in value.items():
                if isinstance(key, str):
                    out.append(path + (("key", key),))
                EveryNulInTheCorpusTest.places(item, out, path + (("in", key),))
        elif isinstance(value, list):
            for i, item in enumerate(value):
                EveryNulInTheCorpusTest.places(item, out, path + (("in", i),))
        elif isinstance(value, str):
            out.append(path)
        return out

    @staticmethod
    def put(value, place, char, rng):
        *inner, last = place
        for _, step in inner:
            value = value[step]
        if last[0] == "key":
            items = list(value.items())
            value.clear()
            for key, item in items:
                if key == last[1]:
                    at = rng.randrange(len(key) + 1)
                    key = key[:at] + char + key[at:]
                value[key] = item
        else:
            text = value[last[1]]
            at = rng.randrange(len(text) + 1)
            value[last[1]] = text[:at] + char + text[at:]

    def test_a_nul_anywhere_is_an_error_of_the_file(self):
        rng = random.Random(20261128)
        paths = self.corpus()
        self.assertGreater(len(paths), 20)
        tried = 0
        with TempDir() as tmp:
            for path in paths:
                data = self.plain(yamlutil.load(path.read_text(encoding="utf-8")))
                if not isinstance(data, dict):
                    continue
                places = [p for p in self.places(data, []) if p]
                for _ in range(self.ROUNDS):
                    changed = self.plain(yamlutil.load(path.read_text(encoding="utf-8")))
                    place = rng.choice(places)
                    char = rng.choice(["\0", "\0", "\ud800", "\udfff"])
                    self.put(changed, place, char, rng)
                    text = yaml.safe_dump(changed, allow_unicode=True, sort_keys=False)
                    root = repo(tmp, {".github/workflows/w.yml": text})
                    with self.subTest(file=path.name, place=place, char=repr(char)):
                        try:
                            result = checker.check(root)
                        except Exception as exc:  # noqa: BLE001 - the property is that nothing is raised
                            self.fail(f"{type(exc).__name__}: {exc}")
                        self.assertEqual(len(errors_of(result)), 1, text)
                        self.assertEqual([f for f in result.findings if f.path == ".github/workflows/w.yml"], [])
                    tried += 1
        self.assertGreater(tried, 100)


class CostTest(unittest.TestCase):

    def test_a_long_text_aliased_many_times_is_looked_at_once(self):
        text = ("on: push\nx-long: &long \"" + "a" * 200_000 + "\"\njobs:\n  a:\n    runs-on: ubuntu-latest\n"
                "    steps:\n" + "".join("      - run: echo\n        env: {A: *long}\n" for _ in range(3000)))
        started = time.monotonic()
        wf = wf_mod.parse("w.yml", text)
        self.assertLess(time.monotonic() - started, 5.0)
        started = time.monotonic()
        self.assertIsNone(wf_mod.unreadable_text(wf.raw))
        self.assertLess(time.monotonic() - started, 0.5)

    def test_deep_nesting_does_not_recurse(self):
        value: list = ["\0"]
        for _ in range(100_000):
            value = [value]
        self.assertIn("NUL character", wf_mod.unreadable_text({"a": value}))


if __name__ == "__main__":
    unittest.main()
