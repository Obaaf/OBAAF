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

# Forms the slice's review found past the reader's first narrow head (`f3290a5`), each a script bash runs `claude -p x`
# in: a wrapper before a shell or `eval` (B1), a first word that may be nothing (B2), values run as a script (B3), the
# `function` keyword (B4), other ways a shell reads its script (B6), and the review's other plain forms.
REVIEW_FORMS = {
    "env before bash -c": "env bash -c 'cla$\"\"ude -p x'",
    "timeout before bash -c": "timeout 60 bash -c 'cla$\"\"ude -p x'",
    "nohup before bash -c": "nohup bash -c 'cla$\"\"ude -p x'",
    "xargs before bash -c": "echo x | xargs bash -c 'cla$\"\"ude -p x'",
    "command eval": "command eval 'cla$\"\"ude -p x'",
    "builtin eval": "builtin eval 'cla$\"\"ude -p x'",
    "echo into env bash": "echo 'cla$\"\"ude -p x' | env bash",
    "the $SUDO idiom": 'SUDO=""; if [ "$(id -u)" != 0 ]; then SUDO=env; fi; AG=claude; $SUDO $AG -p x',
    "an unset first word": "$NOPE cla$''ude -p x",
    "an empty array first": 'RUN=(); "${RUN[@]}" cla$\'\'ude -p x',
    "an alternative that may be a wrapper": "${T:+timeout 60} cla$''ude -p x",
    "a value eval runs": "CMD='cla$\"\"ude -p x'; eval \"$CMD\"",
    "a value bash -c runs": "CMD='cla$\"\"ude -p x'; bash -c \"$CMD\"",
    "a value given to bash on a here-string": "CMD='cla$\"\"ude -p x'; bash <<< \"$CMD\"",
    "eval of what echo prints": "eval \"$(echo 'cla$\"\"ude -p x')\"",
    "eval of a heredoc cat prints": "eval \"$(cat <<'EOF'\ncla$''ude -p x\nEOF\n)\"",
    "eval of a value naming a value": "y=claude; x='$y -p x'; eval \"$x\"",
    "the function keyword on one line": "function f { cla$''ude -p x; }\nf",
    "the function keyword with a value": "function f { $AG -p x; }; AG=claude; f",
    "a group piped into bash": "{ echo 'cla$\"\"ude -p x'; } | bash",
    "a subshell piped into bash": "(echo 'cla$\"\"ude -p x') | bash",
    "bash reading a process substitution": "bash < <(echo 'cla$\"\"ude -p x')",
    "source /dev/stdin": "source /dev/stdin <<< 'cla$\"\"ude -p x'",
    "bash /dev/stdin": "bash /dev/stdin <<< 'cla$\"\"ude -p x'",
    "bash with options before -c": "bash -e -u -x -o pipefail -c 'cla$\"\"ude -p x'",
    "bash -c --": "bash -c -- 'cla$\"\"ude -p x'",
    "$BASH -c": "\"$BASH\" -c 'cla$\"\"ude -p x'",
    "an unquoted heredoc given to bash": "bash <<EOF\ncla\\$''ude -p x\nEOF",
    "a pipe into read": "echo claude | while read -r t; do $t -p x; done",
    "read from a process substitution": "read -r t < <(echo claude); $t -p x",
    "a made name with a function's words": 'BIN=claude; f() { "$BIN" "$@"; }; f -p x',
    "an array built over lines": 'cmd=(claude); cmd+=(-p x); "${cmd[@]}"',
    "time -p": "time -p cla$''ude -p x",
    "trap": "trap 'cla$\"\"ude -p x' EXIT",
    "declare -l": "declare -l y=CLAUDE; $y -p x",
    "declare -l, then a value": "declare -l y; y=CLAUDE; $y -p x",
    "toggling a letter's case": "y=Claude; ${y~} -p x",
    "an associative array's keys": "declare -A m=([claude]=1); ${!m[@]} -p x",
    "coproc": "coproc C { cla$''ude -p x; }; wait",
    # The second pass: a prefix that may be nothing or a wrapper (N2), and its smaller findings.
    "a dry-run prefix": 'DRY=""; [ "${DRY_RUN:-0}" = 1 ] && DRY=echo; AG=claude; $DRY $AG -p x',
    "a prefix that may be a wrapper of the repository's": 'P=""; [ -n "${X:-}" ] && P=docker-wrap; $P cla$\'\'ude -p x',
    "a prefix array": 'T=(timeout 60); AG=claude; "${T[@]}" "$AG" -p x',
    "a wrapper named by a value, with its duration": 'TO=timeout; AG=claude; $TO 60 "$AG" -p x',
    "cat of an unquoted heredoc into bash": "cat <<EOF | bash\ncla\\$''ude -p x\nEOF",
    "a value echoed into a group's read": 'A=claude; echo "$A" | { read -r t; $t -p x; }',
    "a value printed into a loop's read": "A=claude; printf '%s\\n' \"$A\" | while read -r t; do $t -p x; done",
    "through tee into bash": "echo 'cla$\"\"ude -p x' | tee /dev/null | bash",
    # The third pass (T3).
    "a here-string given to a read loop": 'L=claude; while read -r t; do $t -p x; done <<< "$L"',
    "a for loop piped into bash": "for i in 1; do echo 'cla$\"\"ude -p x'; done | bash",
    "an if piped into bash": "if true; then echo 'cla$\"\"ude -p x'; fi | bash",
    # The fourth pass: options kept in a variable (F1), an unquoted heredoc's expansions (F2), `unset`.
    "a wrapper's options in a variable": 'FLAGS="-u HOME"; AG=claude; env $FLAGS "$AG" -p x',
    "a wrapper's options in a variable, a made name": 'E="-u HOME"; env $E cla$\'\'ude -p x',
    "a made wrapper and its options in variables": "S=env; F=-u; $S $F HOME cla$''ude -p x",
    "a duration's options in a variable": 'TO_ARGS="-k 5"; timeout $TO_ARGS 60 cla$\'\'ude -p x',
    "an unquoted heredoc given to a read loop": "AG=claude; while read -r t; do $t -p x; done <<EOF\n$AG\nEOF",
    "an unquoted heredoc given to read": "AG=claude; read -r t <<EOF\n$AG\nEOF\n$t -p x",
    "a prefix unset": "DRY=echo; unset DRY; AG=claude; $DRY $AG -p x",
    # The fifth pass: `env`'s assignments in a variable (G1), a heredoc's `\"`.
    "env's assignments in a variable": "ENV_ARGS=\"A=1\"; env $ENV_ARGS cla$''ude -p x",
    "env's assignments in a variable, a made name": 'ENV_ARGS="A=1 B=2"; AG=claude; env $ENV_ARGS "$AG" -p x',
    "a heredoc line with a backslash and a quote": 'AG=claude; while read -r q t; do $t -p x; done <<EOF\n\\" $AG\nEOF',
    "a group late in a long script": "".join(f"echo l{n} >/dev/null\n" for n in range(300)) +
                                     "{ echo 'cla$\"\"ude -p x'; } | bash",
}

# Forms the third pass found, in which a package runner or `script` runs the agent: the lanes read them, and bash is not
# asked here, as the runners are not installed where the tests run (the review ran each with a stand-in).
RUNNER_FORMS = {
    "conda run -n": "conda run -n base cla$''ude -p x",
    "uvx --from": "uvx --from 'claude-x==1' cla$''ude -p x",
    "pipx run --spec": "pipx run --spec pkg cla$''ude -p x",
    "uv run --with": "uv run --with rich cla$''ude -p x",
    "pnpm --filter before exec": "pnpm --filter web exec cla$''ude -p x",
    "npm --prefix before exec": "npm --prefix web exec -- cla$''ude -p x",
    "mise exec with tools": "mise exec node@20 -- cla$''ude -p x",
    "script -qec": "script -qec 'cla$\"\"ude -p x' /dev/null",
    "su -c": "su -c 'cla$\"\"ude -p x' runner",
    "a duration after an empty option": "timeout $TO_OPTS 60 cla$''ude -p x",
    "a wrapper's path from command -v": '"$(command -v timeout)" 60 cla$\'\'ude -p x',
    "sudo's options in a variable": 'SUDO_FLAGS="-E"; AG=claude; sudo $SUDO_FLAGS "$AG" -p x',
    "npx's options in a variable": "NPX_FLAGS=--yes; npx $NPX_FLAGS @anthropic-ai/claude$''-code -p x",
    "npx -c": "npx -y -c 'cla$\"\"ude -p x'",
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
    # The second pass (N1): a wrapped program's own arguments are not commands.
    'for provider in claude gemini; do node scripts/eval.js --provider "$provider" -p "prompts/basic.txt"; done',
    'MODEL=gemini; docker run --rm -v "$PWD:/w" bench:1 --model "$MODEL" -p 4',
    'for m in claude qwen; do npm run bench -- --model "$m" -p 2; done',
    'for m in claude; do uv run pytest -k "$m" -p no:cacheprovider; done',
    'H=goose; ssh "$H" run-deploy',
    'MODEL=claude; timeout 600 python3 run_eval.py --model "$MODEL" -p 4',
    'echo "Supported: goose, kilo"\nwhile read -r r; do "$r" run --once; done < runners.txt',
    'DRY=""\n[ "${DRY_RUN:-}" = 1 ] && DRY=echo\nT=gemini\n$DRY ./scripts/check.sh "$T" -p',
    # The third pass (T1): a quoted expansion is one word even when it is empty, and a name the script gives a
    # value is not read as nothing.
    'RUNNER=./scripts/bench.sh; for model in claude gemini; do "$RUNNER" "$model" -p 4; done',
    'PY=python3; S=eval.py; for m in claude qwen; do $PY "$S" "$m" -p 2; done',
    'PY=python3; for m in claude qwen; do $PY $m -p 2; done',
    'BIN=./dist/tool; for sub in goose kilo; do "$BIN" "$sub" run; done',
    'R=""; AG=claude; "$R" "$AG" -p x || true',
    'AG=claude; "$NOPE" "$AG" -p x || true',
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

    def test_the_reviews_forms(self):
        for what, run in {**REVIEW_FORMS, **RUNNER_FORMS}.items():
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

    def test_a_repository_script_reads_the_steps_env(self):
        # Found by the review (B5): a repository script was read with no `env`, so `"$AGENT"` with the job's
        # `AGENT: claude` was not read as claude.
        files = {"run.sh": '#!/bin/bash\n"$AGENT" -p x\n'}
        for env in ("    env:\n      AGENT: claude\n", ""):
            text = (f"on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    env:\n"
                    f"      ANTHROPIC_API_KEY: {KEY}\n" + ("      AGENT: claude\n" if env else "") +
                    "    steps:\n      - run: bash ./run.sh\n")
            with TempDir() as tmp:
                rows, _notes = lane_of(tmp, text, files)
            self.assertEqual(rows["a"][0], "agent" if env else "trusted")
        text = (f"on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    env:\n"
                f"      ANTHROPIC_API_KEY: {KEY}\n    steps:\n      - run: bash ./run.sh\n        env:\n"
                "          SUF: ude\n")
        with TempDir() as tmp:
            rows, _notes = lane_of(tmp, text, {"run.sh": "#!/bin/bash\ncla$SUF -p x\n"})
        self.assertEqual(rows["a"][0], "agent")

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


PROGRAMS = wf._agent_program_names()[0]


def made(script, env=None):
    return bash_made.made_lines(script, env, PROGRAMS)


def is_agent(script, env=None):
    return any(wf.matches_any(AGENTS, line, anchored=True) for line in made(script, env)[0])


class TheBoundTest(unittest.TestCase):
    """The reading works out a command's name, not the text of every word (F-509), so its work grows with the script.
    It counts that work; past `_WORK` and `_WORK_TIMES` steps for each character, or scripts nested more than
    `MAX_DEPTH` deep, it stops and the step is an error of its file, so that an agent named in what was not read is
    never passed over in silence."""

    def test_work_past_the_bound_is_an_error_of_the_file(self):
        # 500 values of one name, each with every letter, and a command's name made of 500 of it: the walk over the
        # parts is 500 x 500 for each agent program.
        run = "".join(f"x={n}abcdefghijklmnopqrstuvwxyz-\n" for n in range(500)) + "${x}" * 500 + " -p x\n"
        self.assertEqual(made(run)[1], bash_made.UNREAD)
        with TempDir() as tmp:
            result = checker.check(repo(tmp, {".github/workflows/w.yml": flow(run)}))
        self.assertTrue(any(bash_made.UNREAD in e for e in result.errors), result.errors)

    def test_scripts_nested_past_the_bound(self):
        deep = "claude"
        for _ in range(bash_made.MAX_DEPTH + 2):
            deep = f"$(echo {deep})"
        self.assertEqual(made(deep + " -p x")[1], bash_made.UNREAD)
        deep = "claude"
        for _ in range(bash_made.MAX_DEPTH - 2):
            deep = f"$(echo {deep})"
        self.assertEqual(made(deep + " -p x")[1], None)
        self.assertTrue(is_agent(deep + " -p x"))

    def test_only_the_first_word_a_brace_makes_is_the_name(self):
        # Bash runs the first word the braces make (`xxzzude`), with the others as its arguments.
        self.assertFalse(is_agent("{x,y}{x,y}{zz,cla}ude -p x"))
        self.assertTrue(is_agent("{claude,x}{,} -p x"))
        self.assertIsNone(made('for s in {0..9}{0..9}; do echo "shard-$s"; done')[1])
        self.assertIsNone(made("for i in {1..100000}; do echo $i; done")[1])

    def test_many_values_of_one_name_are_kept(self):
        words = " ".join(f"p{n}" for n in range(200)) + " claude"
        lines, why = made(f"for t in {words}; do $t -p x; done")
        self.assertIsNone(why)
        self.assertTrue(any(wf.matches_any(AGENTS, line, anchored=True) for line in lines))

    def test_two_names_whose_values_make_the_agent_together(self):
        # 11 values each: their 121 texts are not listed; the walk over the parts finds `claude` in them.
        run = ("".join(f"a=x{n}; " for n in range(10)) + "a=cla\n" + "".join(f"b=y{n}; " for n in range(10)) +
               "b=ude\n$a$b -p x\n")
        self.assertTrue(is_agent(run))
        self.assertFalse(is_agent(run.replace("b=ude", "b=uda")))

    def test_no_traceback(self):
        # Found by the review (B7): each ended `obaaf check` in a traceback.
        for run in ("$(printf '%*s' 99999999999999999999 x) -p x", "printf -v y '%.*s' \u00b2 claude; $y -p x",
                    "f() { claude ${1\u00b2}; }; f x", "$(printf '%1500000000s' x) -p x"):
            with self.subTest(run), TempDir() as tmp:
                lines, why = made(run)
                result = checker.check(repo(tmp, {".github/workflows/w.yml": flow(run)}))
                self.assertIsInstance(result.findings, list)

    def test_ordinary_appends_and_reads_stay_within_the_bound(self):
        # Found by the review (B8): 100 `CMD+=(...)` lines, or a string's `+=`, made the reading quadratic, so a 2 KB
        # script was an error inline and a false agent job as a repository script; and every `read` was given every
        # heredoc's text.
        arrays = "CMD=(docker run --rm)\n" + "".join(f"CMD+=(--label l{n})\n" for n in range(400)) + \
            'CMD+=(alpine:3 true)\n"${CMD[@]}"\n'
        strings = 'X="docker run"\n' + "".join(f'X+=" --label l{n}"\n' for n in range(400)) + "$X\n"
        reads = "".join(f'read -rp "q{n}" a{n}\n' for n in range(200)) + "cat <<EOF\n" + "line\n" * 4000 + "EOF\n"
        for run in (arrays, strings, reads):
            with self.subTest(run[:20]):
                lines, why = made(run)
                self.assertIsNone(why)
                self.assertFalse(is_agent(run))

    def test_the_reading_is_linear_in_the_scripts_length(self):
        # `${X}` and `$(...)` in every line, so every line is read; 4,000 then 16,000 lines.
        line = '"${HOME}/$(date +%s)" {a,b} $\'\\x41\' "${Y:-z}"\n'
        times = []
        for n in (4000, 16000):
            bash_made._MADE.clear()
            start = time.perf_counter()
            lines, why = made(line * n + "true\n")
            times.append(time.perf_counter() - start)
            self.assertIsNone(why)
        self.assertLess(times[1], times[0] * 8, times)


def _real_scripts(most=400):
    """Shell scripts of this machine (a shebang of sh or bash, or a name ending in `.sh`), at most `most`."""
    found = []
    for root in ("/usr/bin", "/usr/sbin", "/usr/lib", "/usr/share", "/etc", str(Path(__file__).parents[1])):
        for dirpath, _dirs, files in os.walk(root):
            for name in sorted(files):
                path = Path(dirpath, name)
                try:
                    if path.is_symlink() or not path.is_file() or path.stat().st_size > 400_000:
                        continue
                    with path.open("rb") as handle:
                        head = handle.read(40)
                except OSError:
                    continue
                if name.endswith(".sh") or re.match(rb"#! ?(/usr)?/bin/(env )?(ba|da)?sh\b", head):
                    found.append(path)
                    if len(found) >= most:
                        return found
    return found


class RealScriptsTest(unittest.TestCase):
    """Real shell scripts (this machine's, as GitHub's runners have them) reach no bound of the reading and make no
    agent's command line the lanes' other readings do not already find in their text (F-509: the first design of the
    slice hit its bounds on 64 of 194 such scripts)."""

    def test_no_bound_and_no_new_agent(self):
        scripts = _real_scripts()
        if len(scripts) < 20:
            self.skipTest(f"only {len(scripts)} shell scripts found")
        for path in scripts:
            text = path.read_text(encoding="utf-8", errors="replace").replace("\0", "")
            with self.subTest(str(path)):
                lines, why = made(text)
                self.assertIsNone(why)
                if not wf.matches_any(AGENTS, text):
                    self.assertFalse([line for line in lines if wf.matches_any(AGENTS, line, anchored=True)])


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
        for what, run in {**ISSUE_FORMS, **MORE_FORMS, **REVIEW_FORMS}.items():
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
