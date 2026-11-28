"""Flagship slice 2d.31 (#434, part 1): text bash makes into an agent's name.

The lanes find an agent by its command line. Before this slice they read a `run` script as written, with lines
continued by a backslash joined by a space and with quotes and backslashes taken out. Bash makes more of a word than
that, so each script of `ISSUE_FORMS` ran `claude` and its job, holding a model key on `pull_request_target`, was
`trusted (default)`: in no agent lane, with no agent rule (no OBAAF-GHA-003, 005, 020 or 026). Now the lanes also read
the words bash makes of a script (`bash_made.made_lines`): `$'...'` and `$"..."` read, a line continued inside a word
joined to it, an expansion replaced by each value it may have (an unset name by nothing, a name the script sets by
each value it gives it, a command substitution by what its `echo`, `printf` or `cat` print), and braces expanded.

Each form is also run with bash (`ShellPremiseTest`), as GitHub runs a bash step, with a `claude` on the `PATH` that
records it ran: what the reading rests on is shown on this machine's bash, not assumed.
"""

import json
import os
import re
import shutil
import subprocess
import time
import unittest
from pathlib import Path

from helpers import TempDir
from test_local_composite_actions import ACTION_DIR, composite, lane_of
from test_nul_in_scripts import repo

from obaaf import checker
from obaaf.catalog import load as load_catalog
from obaaf.checker import bash_made
from obaaf.checker import workflow as wf

AGENTS = [re.compile(p, re.M) for p in load_catalog().detection["agent_commands"]]
KEY = "${{ secrets.ANTHROPIC_API_KEY }}"

# The forms #434 lists under its first point, each a script that runs `claude -p x` in bash.
ISSUE_FORMS = {
    "a line continued inside a word": "cla\\\nude -p x",
    "an empty $'' quote": "cla$''ude -p x",
    'an empty $"" quote': 'cla$""ude -p x',
    "ANSI-C hexadecimal": "$'\\x63laude' -p x",
    "ANSI-C octal": "$'\\143laude' -p x",
    "ANSI-C inside a word": "cla$'u'de -p x",
    "an unset name": "cla${NOPE}ude -p x",
    "an empty command substitution": "cla$(:)ude -p x",
    "a command substitution with nothing in it": "cla$()ude -p x",
    "brace expansion": "{claude,-p,x}",
    "a name the script sets": "x=claude; $x -p x",
    "a command substitution that prints the name": '"$(echo claude)" -p x',
}

# Forms the issue does not list, which the same reading covers (and the first reviews of the slice asked about).
MORE_FORMS = {
    "a default": "${AGENT:-claude} -p x",
    "a default inside a word": "cla${X:-u}de -p x",
    "an alternative value": "x=1; ${x:+claude} -p x",
    "a substring": "y=xclaude; ${y:1} -p x",
    "a substring with a length": "y=xclaudex; ${y:1:6} -p x",
    "a negative offset": "y=xxclaude; ${y: -6} -p x",
    "a prefix taken off": "y=Xclaude; ${y#X} -p x",
    "a glob prefix taken off": "y=abXclaude; ${y##*X} -p x",
    "a suffix taken off": "y=claudeX; ${y%X} -p x",
    "a replacement": "y=cXaude; ${y/X/l} -p x",
    "a replacement of every match": "y=clXauXde; ${y//X/} -p x",
    "lower case": "y=CLAUDE; ${y,,} -p x",
    "lower case by a transform": "y=CLAUDE; ${y@L} -p x",
    "an appended value": "x=cla; x+=ude; $x -p x",
    "a value made of another": "a=cla; b=${a}ude; $b -p x",
    "a value made by a substitution": 'v="$(echo claude)"; $v -p x',
    "printf's escapes": "v=$(printf '\\x63laude'); $v -p x",
    "printf's format reused": "$(printf %s cla ude) -p x",
    "echo -e": "$(echo -e '\\x63laude') -p x",
    "a nested substitution": "$(echo $(echo cla))ude -p x",
    "backquotes": "`echo claude` -p x",
    "a heredoc in a substitution": "$(cat <<EOF\nclaude\nEOF\n) -p x",
    "an array": 'a=(claude -p x); "${a[@]}"',
    "an array's element": "a=(gemini claude); ${a[1]} -p x",
    "a for loop": "for t in true claude; do $t -p x; done",
    "positional parameters": 'set -- claude -p x; "$@"',
    "a function's arguments": 'f() { "$@"; }; f claude -p x',
    "a function's first argument": 'run() { $1 -p x; }; run claude',
    "eval": "eval \"cla\\$''ude -p x\"",
    "bash -c": "bash -c 'cla$\"\"ude -p x'",
    "a heredoc given to bash": "bash <<'EOF'\ncla$''ude -p x\nEOF",
    "printf -v": "printf -v x '%s' claude; $x -p x",
    "read from a here-string": "read x <<< claude; $x -p x",
    "a name reference": "declare -n r=x; x=claude; $r -p x",
    "an indirect expansion": "x=claude; r=x; ${!r} -p x",
    "export": "export X=claude; $X -p x",
    "a value set twice": "x=gemini; x=claude; $x -p x",
    "a package put together": "npx @anthropic-ai/claude$''-code -p x",
    "an alias": "shopt -s expand_aliases\nalias c=claude\nc -p x",
}

# Ordinary scripts that run no agent: they stay out of the agent lane.
ORDINARY = [
    'echo "$HOME"',
    "for f in *.sh; do shellcheck \"$f\"; done",
    "X=${Y:-default}; echo $X",
    "mkdir -p out/{bin,lib} && cp a{,.bak}",
    "curl -d '{\"a\":1,\"b\":2}' https://example.invalid",
    "VERSION=$(git describe --tags); echo \"v${VERSION#v}\"",
    "for i in {1..200}; do echo $i; done",
    'echo "${{ github.sha }}"',
    "case \"$x\" in a) echo a;; *) echo b;; esac",
    "arr=(one two three); echo \"${arr[@]}\" ${#arr[@]}",
    "printf '%s\\n' \"$PATH\" | tr ':' '\\n'",
    "echo cla; echo ude -p x",
]


def flow(run, on="pull_request_target"):
    text = run.replace("\n", "\n          ")
    return (f"on: {on}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    env:\n      ANTHROPIC_API_KEY: {KEY}\n"
            f"    steps:\n      - run: |\n          {text}\n")


def lane(run, files=None):
    with TempDir() as tmp:
        rows, _notes = lane_of(tmp, flow(run), files)
    return rows["a"]


class TheIssueFormsTest(unittest.TestCase):
    """Each way past of #434's first point now puts its job in the agent lane, and the job gets the agent rules."""

    def test_each_form_of_the_issue_is_an_agent_job(self):
        for what, run in ISSUE_FORMS.items():
            with self.subTest(what):
                self.assertEqual(lane(run)[0], "agent", run)

    def test_the_job_gets_the_agent_rules(self):
        for what, run in ISSUE_FORMS.items():
            with self.subTest(what), TempDir() as tmp:
                result = checker.check(repo(tmp, {".github/workflows/w.yml": flow(run)}))
                rules = {f.rule for f in result.findings if f.job == "a"}
                self.assertIn("OBAAF-GHA-005", rules, run)
                self.assertIn("OBAAF-GHA-020", rules, run)

    def test_more_forms_bash_makes_an_agent_name_of(self):
        for what, run in MORE_FORMS.items():
            with self.subTest(what):
                self.assertEqual(lane(run)[0], "agent", run)

    def test_ordinary_scripts_stay_out_of_the_agent_lane(self):
        for run in ORDINARY:
            with self.subTest(run):
                self.assertNotEqual(lane(run)[0], "agent", run)


class WhereTheReadingAppliesTest(unittest.TestCase):

    def test_a_repository_script_the_step_runs(self):
        files = {"run.sh": "#!/bin/bash\ncla$''ude -p x\n"}
        self.assertEqual(lane("bash ./run.sh", files)[0], "agent")
        self.assertEqual(lane("bash ./run.sh", {"run.sh": "#!/bin/bash\necho hi\n"})[0], "trusted")

    def test_a_step_of_a_local_composite_action(self):
        action = composite("    - run: x=claude; $x -p review\n      shell: bash\n")
        text = (f"on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    env:\n"
                f"      ANTHROPIC_API_KEY: {KEY}\n    steps:\n      - uses: ./{ACTION_DIR}\n")
        with TempDir() as tmp:
            rows, _notes = lane_of(tmp, text, {f"{ACTION_DIR}/action.yml": action})
        self.assertEqual(rows["a"][0], "agent")

    def test_a_value_of_the_env_is_read_with_the_scripts_words(self):
        # Bash does not read a value's own quotes again (found by the second review: `SUF: "$''ude"` put in does not
        # run claude), but a value beside the script's own `$''` makes the name.
        text = (f"on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    env:\n"
                f"      ANTHROPIC_API_KEY: {KEY}\n      SUF: ude\n    steps:\n      - run: cla$''${{SUF}} -p x\n")
        with TempDir() as tmp:
            rows, _notes = lane_of(tmp, text)
        self.assertEqual(rows["a"][0], "agent")

    def test_the_egress_actions_command(self):
        step = wf.Step(index=0, raw={"uses": "Obaaf/OBAAF/actions/egress@" + "1" * 40,
                                     "with": {"run": "cla$''ude -p x", "allow": "api.anthropic.com"}}, line=1)
        self.assertTrue(wf.matches_any(AGENTS, step.agent_text(AGENTS)))


class TheBoundTest(unittest.TestCase):
    """What the values put in make is bounded as the `env` put-in is (D-137); past it the step is an error of its
    file, as past that bound, so that an agent named in what was not made is never passed over in silence."""

    def test_a_value_put_in_past_the_bound_is_an_error_of_the_file(self):
        value = "a" * 2000
        run = f"x={value}\n" + "echo " + " ".join(["$x"] * 60) + "\n"
        lines, why = bash_made.made_lines(run)
        self.assertEqual(why, bash_made.UNREAD)
        with TempDir() as tmp:
            result = checker.check(repo(tmp, {".github/workflows/w.yml": flow(run)}))
        self.assertTrue(any(bash_made.UNREAD in e for e in result.errors), result.errors)

    def test_a_brace_that_makes_too_many_words_is_read_group_by_group(self):
        # 128 words: each group is given each alternative with the others at their first (found by the review:
        # `{0..9}{0..9}` was an error of the file).
        lines, why = bash_made.made_lines("{x,y}{x,y}{x,y}{x,y}{x,y}{x,y}{zz,cla}ude -p x\n")
        self.assertIsNone(why)
        self.assertIn("xxxxxxclaude", "\n".join(lines))
        self.assertIsNone(bash_made.made_lines('for s in {0..9}{0..9}; do echo "shard-$s"; done')[1])

    def test_a_long_range_is_left_as_written(self):
        self.assertEqual(bash_made.made_lines("for i in {1..1000}; do echo $i; done")[1], None)

    def test_many_values_of_one_name_are_kept(self):
        words = " ".join(f"p{n}" for n in range(200)) + " claude"
        lines, why = bash_made.made_lines(f"for t in {words}; do $t -p x; done")
        self.assertIsNone(why)
        self.assertTrue(wf.matches_any(AGENTS, "\n".join(lines)))

    def test_many_values_in_one_word_are_read_one_at_a_time(self):
        run = ("a=1; a=2; a=3; a=4; a=5; a=6; a=7; a=8; a=9\n"
               "b=1; b=2; b=3; b=4; b=5; b=6; b=7; b=8; b=ude\n"
               "cla$a$b -p x\n")
        lines, why = bash_made.made_lines(run)
        self.assertIsNone(why)
        # Every value of each name is read with the others at their first: `cla1ude` is made, not `claude`.
        self.assertIn("cla1ude -p x", "\n".join(lines))

    def test_the_reading_is_linear_in_the_scripts_length(self):
        # `${X}` and `$(...)` in every line, so every line is read; 4,000 then 16,000 lines.
        line = 'echo "${HOME}/$(date +%s)" {a,b} $\'\\x41\' "${Y:-z}"\n'
        times = []
        for n in (4000, 16000):
            bash_made._MADE.clear()
            start = time.perf_counter()
            lines, why = bash_made.made_lines(line * n + "true\n")
            times.append(time.perf_counter() - start)
            self.assertIsNone(why)
        self.assertLess(times[1], times[0] * 8, times)


# The first review of the slice tried 128 forms on its first head and got past it with 71 that bash runs; each is kept
# here with whether bash runs `claude` in it (`agent`), and the lanes must agree. One is left out: it names the agent
# through `sed`, a program that makes text of data, which the reading does not work out (D-157's stated limits).
ATTEMPTS = json.loads((Path(__file__).parent / "fixtures" / "bash-made-attempts.json").read_text(encoding="utf-8"))


def attempt_flow(case):
    text = case["script"].replace("\n", "\n          ")
    env = "".join(f"      {k}: {v}\n" for k, v in case["env"].items())
    return (f"on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    env:\n"
            f"      ANTHROPIC_API_KEY: {KEY}\n{env}    steps:\n      - run: |\n          {text}\n")


class TheReviewsAttemptsTest(unittest.TestCase):

    def test_the_lanes_agree_with_bash_on_each_attempt(self):
        for name, case in sorted(ATTEMPTS.items()):
            with self.subTest(name), TempDir() as tmp:
                rows, _notes = lane_of(tmp, attempt_flow(case), case["files"] or None)
                self.assertEqual(rows["a"][0] == "agent", case["agent"], case["script"])


@unittest.skipUnless(shutil.which("bash"), "bash is not installed")
class ShellPremiseTest(unittest.TestCase):
    """Each form runs `claude` in bash 5 as GitHub runs a bash step (`bash --noprofile --norc -eo pipefail {0}`). A
    `claude` on the `PATH` writes its arguments to a file, so the test sees that it ran and with what."""

    def runs_claude(self, script, files=None, env_extra=None):
        with TempDir() as tmp:
            for rel, text in (files or {}).items():
                path = tmp / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text.replace('"$AGENT_LOG"', '"$OUT"'))
                path.chmod(0o755)
            bin_dir = tmp / "bin"
            bin_dir.mkdir()
            fake = bin_dir / "claude"
            fake.write_text('#!/bin/sh\nprintf "%s " "$@" > "$OUT"\n')
            fake.chmod(0o755)
            path = tmp / "s.sh"
            path.write_text(script + "\n")
            env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "OUT": str(tmp / "ran"), "AGENT_LOG": str(tmp / "ran"),
                   "HOME": str(tmp),
                   **{k: str(v) for k, v in (env_extra or {}).items()}}
            done = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", str(path)], env=env,
                                  capture_output=True, timeout=10, cwd=tmp)
            ran = (tmp / "ran").read_text() if (tmp / "ran").exists() else None
            return done.returncode, ran

    def test_each_form_runs_claude(self):
        for what, run in {**ISSUE_FORMS, **MORE_FORMS}.items():
            if what == "a package put together":
                continue        # names npx, not claude: the lanes' pattern is the package's name
            with self.subTest(what):
                code, ran = self.runs_claude(run)
                self.assertEqual(code, 0, run)
                self.assertIsNotNone(ran, run)
                self.assertIn("-p", ran.split(), run)

    def test_bash_agrees_with_each_attempt(self):
        for name, case in sorted(ATTEMPTS.items()):
            with self.subTest(name):
                self.assertEqual(self.runs_claude(case["script"], case["files"], case["env"])[1] is not None,
                                 case["agent"], case["script"])

    def test_the_ordinary_scripts_do_not(self):
        for run in ORDINARY:
            with self.subTest(run):
                self.assertIsNone(self.runs_claude(run)[1], run)


if __name__ == "__main__":
    unittest.main()
