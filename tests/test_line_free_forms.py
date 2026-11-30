"""Flagship slice 2d.45, from #424: text an outsider writes, made into text with no line break, on one line.

OBAAF-GHA-028 reports an outsider's text that a step writes to GITHUB_ENV, because a line break in it lets the
outsider set any variable for the later steps (`BASH_ENV`, `LD_PRELOAD`). Slice 2d.41 (D-167) took out the finding
for a branch's name written after a literal `NAME=`, which cannot hold a line break. This slice does the same for
text of any kind that the step itself makes into text with none before it writes it: `${TITLE:+yes}`, the title with
every character but those of a set taken out (`${TITLE//[^a-zA-Z0-9._-]/}`), and bash's `printf %q`, which quotes the
text as one line (`$'a\\nb'`). Before this slice each was a high an adopter could only accept, on the very forms an
adopter writes to clean a value. Each test below that keeps the finding names the guard that keeps it; the bash
tests at the end run each form in bash with text that holds line breaks and count the lines it writes.
"""

import os
import random
import shutil
import subprocess
import tempfile
import time
import unittest

from helpers import TempDir

from obaaf import checker
from obaaf.checker import rules

TITLE = "${{ github.event.pull_request.title }}"


def check(text):
    with TempDir() as tmp:
        root = tmp / "repo"
        (root / ".github" / "workflows").mkdir(parents=True)
        (root / ".github" / "CODEOWNERS").write_text("* @example/maintainers\n", encoding="utf-8")
        (root / ".github" / "workflows" / "wf.yml").write_text(text, encoding="utf-8")
        return checker.check(root)


def workflow(script, on="pull_request", env=f"TITLE: {TITLE}", later="echo done", shell="", runs_on="ubuntu-latest",
             container=""):
    lines = "".join(f"          {line}\n" for line in script.splitlines())
    env_block = "".join(f"          {pair}\n" for pair in env.splitlines() if pair)
    later_block = "".join(f"          {line}\n" for line in later.splitlines())
    return (f"on: {on}\npermissions:\n  contents: read\njobs:\n  notes:\n    runs-on: {runs_on}\n"
            + (f"    container: {container}\n" if container else "") + "    steps:\n      - name: Save\n"
            + (f"        shell: {shell}\n" if shell else "")
            + (f"        env:\n{env_block}" if env_block else "")
            + f"        run: |\n{lines}      - name: Use it\n        run: |\n{later_block}")


def gha028(result):
    return [f for f in result.findings if f.rule == "OBAAF-GHA-028"]


def severities(text):
    return sorted(f.severity for f in gha028(check(text)))


def reader(script, held=frozenset({"TITLE"}), bash=True, free=True):
    return rules._runner_file_writes(script, held, loose=False, free_forms=free, bash=bash)


def assert_kept(case, script):
    """The reader says what it said before the slice (its forms off), and the step keeps a finding."""
    case.assertEqual(reader(script), reader(script, free=False, bash=False))
    case.assertNotEqual(severities(workflow(script)), [])


# The forms an adopter writes: each is one line `NAME=` whose outsider text cannot hold a line break.
SHAPES = [
    'echo "HAS_TITLE=${TITLE:+yes}" >> "$GITHUB_ENV"',
    'echo "HAS_TITLE=${TITLE+set}" >> "$GITHUB_ENV"',
    'echo "SAFE_TITLE=${TITLE//[^a-zA-Z0-9._-]/}" >> "$GITHUB_ENV"',
    'echo "SAFE_TITLE=${TITLE//[^a-zA-Z0-9 ._-]/}" >> $GITHUB_ENV',
    'echo "SLUG=${TITLE//[![:alnum:]]/-}" >> "$GITHUB_ENV"',
    'echo "SLUG=${TITLE//[^[:alnum:][:blank:]_-]}" >> "${GITHUB_ENV}"',
    'echo "TITLE_LENGTH=${#TITLE}" >> "$GITHUB_ENV"',
    "printf 'TITLE_QUOTED=%q\\n' \"$TITLE\" >> \"$GITHUB_ENV\"",
    'printf "TITLE_QUOTED=%q\\n" "$TITLE" >> "$GITHUB_ENV"',
    "printf -- 'TITLE_QUOTED=%q\\n' \"$TITLE\" >> \"$GITHUB_ENV\"",
    "printf $'TITLE_QUOTED=%q\\n' \"$TITLE\" >> \"$GITHUB_ENV\"",
    "printf 'SAFE_TITLE=%s\\n' \"${TITLE//[^a-z0-9]/}\" >> \"$GITHUB_ENV\"",
    "printf '%s\\n' \"SAFE_TITLE=${TITLE//[^a-z0-9]/}\" >> \"$GITHUB_ENV\"",
    "printf 'T=%q (%s%%)\\n' \"$TITLE\" \"${#TITLE}\" >> \"$GITHUB_ENV\"",
    "printf '%s=%q\\n' TITLE_QUOTED \"$TITLE\" >> \"$GITHUB_ENV\"",
    # Through a variable the script sets once from such a form.
    'SAFE_TITLE="${TITLE//[^a-zA-Z0-9 ]/}"\necho "SAFE_TITLE=$SAFE_TITLE" >> "$GITHUB_ENV"',
    'export SAFE_TITLE="${TITLE//[^a-zA-Z0-9 ]/}"\necho "SAFE_TITLE=${SAFE_TITLE:0:50}" >> "$GITHUB_ENV"',
    'SAFE=pr-${TITLE//[^a-z0-9]/-}\necho "SLUG=${SAFE,,}" >> "$GITHUB_ENV"',
    "SAFE=\"${TITLE//[^a-z]/}\"\nprintf 'SAFE=%s\\n' \"$SAFE\" >> \"$GITHUB_ENV\"",
    # What else such a script holds: GitHub's shell options, a log line, a literal line, a second form.
    'set -euo pipefail\necho "Saving the title"\necho "A=1" >> "$GITHUB_ENV"\n'
    'echo "SAFE_TITLE=${TITLE//[^a-z]/}" >> "$GITHUB_ENV"\necho "HAS_TITLE=${TITLE:+yes}" >> "$GITHUB_ENV"',
    '{\n  echo "Saving"\n} >&2\necho "SAFE_TITLE=${TITLE//[^a-z]/}" >> "$GITHUB_ENV"',
]


class TheFormsTest(unittest.TestCase):

    def test_the_forms_are_no_finding(self):
        for on in ("pull_request", "pull_request_target", "issue_comment"):
            for script in SHAPES:
                with self.subTest(on=on, script=script):
                    self.assertEqual(severities(workflow(script, on=on)), [])

    def test_each_form_was_high_without_the_reader(self):
        # The reader without the slice's forms (as before it) says the text is written.
        for script in SHAPES:
            if "${#" in script:
                continue                    # a length was no finding before either: nothing is written
            with self.subTest(script=script):
                self.assertEqual(reader(script, free=False, bash=False).state, "written")
                self.assertEqual(reader(script).state, "set")

    def test_the_reader_names_the_variables_set(self):
        found = reader('echo "SAFE_TITLE=${TITLE//[^a-z]/}" >> "$GITHUB_ENV"\n'
                       "printf 'Q=%q\\n' \"$TITLE\" >> \"$GITHUB_ENV\"")
        self.assertEqual((found.state, found.lines), ("set", frozenset({"SAFE_TITLE", "Q"})))

    def test_shell_bash_and_sh(self):
        for shell in ("bash", "bash --noprofile --norc -eo pipefail {0}", "sh", "sh -e {0}"):
            with self.subTest(shell=shell):
                self.assertEqual(severities(workflow(SHAPES[2], shell=shell)), [])


class TheExpansionTest(unittest.TestCase):
    """Only an expansion whose result holds no line break whatever the variable holds counts."""

    KEPT = [
        "$TITLE", "${TITLE}", "${TITLE:-x}", "${TITLE-x}", "${TITLE:=x}", "${TITLE:?x}",
        "${TITLE//[a-z]/}",                 # takes out letters only: the rest, a line break with it, stays
        "${TITLE/[^a-z]/}",                 # takes out the first such character only
        "${TITLE//[^[:space:]]/}",          # a line feed is a space
        "${TITLE//[^[:cntrl:]]/}",          # and a control character
        "${TITLE//[^a/b]/}",                # bash ends the pattern at `/`: it takes out `[^a` only
        "${TITLE//[^]/}",                   # `]` first is part of the set: the bracket is open
        "${TITLE//[^a-z]x/}", "${TITLE//x[^a-z]/}", "${TITLE//[^a-z]*/}", "${TITLE//*/}", "${TITLE//?/}",
        "${TITLE//[^a-z]/$OTHER}", "${TITLE//[^a-z]/&}", "${TITLE//[^a-z]/~}", "${TITLE//[^a-z]/\"x\"}",
        "${TITLE//[^a-z]/*}", "${TITLE//[^a-z\\n]/}", "${TITLE//[^a-z$'\\n']/}",
        "${TITLE//[^ -~]/}",                # a range of punctuation, which a locale may order otherwise
        "${TITLE//[^!-~]/}", "${TITLE//[^a-Z]/}", "${TITLE//[^z-a]/}", "${TITLE//[^a-z-0]/}",
        "${TITLE//[^[:alnum:]*]/}", "${TITLE//[^[:alpha]/}", "${TITLE//[^[:nope:]]/}", "${TITLE//[^*]/}",
        "${TITLE//[^?]/}", "${TITLE//[^[]/}", "${TITLE//[^\\]]/}",
        "${TITLE:+$TITLE}", "${TITLE:+${TITLE}}", "${TITLE:+\"a b\"}", "${TITLE:+a b}", "${TITLE:+*}",
        "${TITLE:+~}", "${TITLE:+$(id)}",
        "${TITLE@Q}", "${TITLE@E}", "${TITLE^^}", "${!TITLE}", "${TITLE[@]//[^a-z]/}",
    ]

    def test_other_expansions_keep_the_finding(self):
        for part in self.KEPT:
            script = f'echo "T={part}" >> "$GITHUB_ENV"'
            with self.subTest(part=part):
                assert_kept(self, script)

    def test_the_set_reader(self):
        for body in ("a-z", "a-zA-Z0-9._-", "-a-z", "[:alnum:]", "[:alnum:][:blank:]_-", "0-9a-f",
                     "[:word:]", "a", " "):
            with self.subTest(body=body):
                self.assertTrue(rules._free_set(body))
        for body in ("", "[:space:]", "[:cntrl:]", "[:print:]", "[:graph:]", "[:punct:]", "a-Z", "z-a", " -~", "!-~", "a-z-0", "a/b", "[:alpha", "*", "?",
                     "\\n", "a\nb", "é", "[:nope:]", "--z", "a--"):
            with self.subTest(body=body):
                self.assertFalse(rules._free_set(body))


class TheLineTest(unittest.TestCase):
    """The line must be one `NAME=` line of GITHUB_ENV for a name no tool reads as code or a path."""

    def test_names_kept_whatever_the_text(self):
        for name in ("BASH_ENV", "LD_PRELOAD", "NODE_OPTIONS", "PATH", "GITHUB_TOKEN", "JAVA_TOOL_OPTIONS",
                     "PYTHONPATH", "git_dir"):
            with self.subTest(name=name):
                self.assertEqual(severities(workflow(f'echo "{name}=${{TITLE//[^a-z.]/}}" >> "$GITHUB_ENV"')),
                                 ["high"])
                self.assertEqual(severities(workflow(f"printf '{name}=%q\\n' \"$TITLE\" >> \"$GITHUB_ENV\"")),
                                 ["high"])

    def test_github_path_is_kept(self):
        # A folder's name an outsider writes, put first on PATH.
        self.assertEqual(severities(workflow('echo "${TITLE//[^a-z]/}" >> "$GITHUB_PATH"')), ["high"])
        self.assertEqual(severities(workflow('echo "$HOME/${TITLE//[^a-z]/}" >> "$GITHUB_PATH"')), ["high"])

    def test_a_later_step_that_reads_the_variable_in_an_expression(self):
        later = 'echo "${{ env.SAFE_TITLE }}"'
        self.assertEqual(severities(workflow(SHAPES[2], later=later)), ["high"])
        self.assertEqual(severities(workflow(SHAPES[2], later='echo "$SAFE_TITLE"')), [])

    def test_a_line_left_open_or_not_a_name(self):
        for script in ('echo -n "T=${TITLE:+yes}" >> "$GITHUB_ENV"', 'echo -e "T=${TITLE:+yes}" >> "$GITHUB_ENV"',
                       'echo "${TITLE:+yes}=1" >> "$GITHUB_ENV"', 'echo "T<<${TITLE:+yes}" >> "$GITHUB_ENV"',
                       'echo "T=${TITLE:+yes}" "$TITLE" >> "$GITHUB_ENV"',
                       'printf "BASH_" >> "$GITHUB_ENV"\necho "ENV=${TITLE//[^a-z/]/}" >> "$GITHUB_ENV"',
                       'echo "T=${TITLE:+yes}" >> "$GITHUB_ENV"\necho "$TITLE" >> "$GITHUB_ENV"'):
            with self.subTest(script=script):
                self.assertEqual(severities(workflow(script)), ["high"])

    def test_the_vouching_terms_of_d167(self):
        # GitHub's own forms of the shell only, no container, no extended glob and no opaque script.
        self.assertEqual(severities(workflow(SHAPES[2], shell="bash -O extglob {0}")), ["high"])
        self.assertEqual(severities(workflow(SHAPES[2], container="ubuntu:24.04")), ["high"])
        self.assertEqual(severities(workflow("alias echo='printf %s'\n" + SHAPES[2])), ["high"])
        self.assertEqual(severities(workflow("echo() { printf '%s' \"$*\"; }\n" + SHAPES[2])), ["high"])
        self.assertEqual(severities(workflow("set -x\n" + SHAPES[2])), ["high"])

    def test_a_windows_job_reads_powershell(self):
        found = severities(workflow(SHAPES[2], runs_on="${{ matrix.os }}").replace(
            "    runs-on:", "    strategy:\n      matrix:\n        os: [ubuntu-latest, windows-latest]\n    runs-on:"))
        self.assertEqual(found, ["medium"])


class ThePrintfTest(unittest.TestCase):
    """bash's builtin `printf`, with a literal format of one line whose outsider text goes through `%q`."""

    KEPT = [
        "printf 'T=%s\\n' \"$TITLE\"",                    # `%s` prints the text as it is
        "printf 'T=%b\\n' \"$TITLE\"",                    # `%b` reads escapes in it
        "printf 'T=%c\\n' \"$TITLE\"",                    # its first character may be a line feed
        "printf 'T=%d\\n' \"$TITLE\"",                    # an error prints it
        "printf 'T=%*q\\n' 3 \"$TITLE\"", "printf 'T=%.*q\\n' 3 \"$TITLE\"", "printf 'T=%(%s)T\\n' \"$TITLE\"",
        "printf 'T=%Q\\n' \"$TITLE\"",                    # bash 5.2's; older bash stops at it
        "printf 'T=%.3s%q\\n' \"$TITLE\" \"$TITLE\"",
        "printf 'T=%q' \"$TITLE\"",                       # no line end: the next write finishes the line
        "printf 'T=%q\\n\\c' \"$TITLE\"", "printf 'T=%q\\nX=1\\n' \"$TITLE\"", "printf 'T=%q\\012' \"$TITLE\"",
        "printf 'T=%q\\n' \"$TITLE\" \"$TITLE\"",         # the format is used again: `%q` then ... and more lines
        "printf 'T=%s %q\\n' x \"$TITLE\" \"$TITLE\"",
        "printf 'T=%q\\n' $TITLE",                        # unquoted: split and globbed
        "printf 'T=%q\\n' \"$(printf '%s' \"$TITLE\")\"",  # code that runs
        "printf 'T=%q\\n' \"${!TITLE}\"", "printf 'T=%q\\n' \"$1\"",
        "printf \"$FORMAT\" \"$TITLE\"", "printf \"T=%q\\n$X\" \"$TITLE\"",
        "printf -v OUT 'T=%q\\n' \"$TITLE\"\necho \"$OUT\"", "printf -vOUT 'T=%q\\n' \"$TITLE\"\necho \"$OUT\"",
        "printf 'T=%q\\n' \"$TITLE\" < /dev/null",
        "command printf 'T=%q\\n' \"$TITLE\"", "builtin printf 'T=%q\\n' \"$TITLE\"", "/usr/bin/printf 'T=%q\\n' \"$TITLE\"",
        "printf '\\x54=%q\\n' \"$TITLE\"",
    ]

    def test_other_printf_forms_keep_the_finding(self):
        for line in self.KEPT:
            script = line + ' >> "$GITHUB_ENV"' if "\n" not in line else line.replace(
                'echo "$OUT"', 'echo "$OUT" >> "$GITHUB_ENV"')
            with self.subTest(script=script):
                assert_kept(self, script)

    def test_sh_has_no_q(self):
        # dash's `printf` stops at `%q` with what came before it, leaving the line open for the next write.
        script = "printf 'TITLE_QUOTED=%q\\n' \"$TITLE\" >> \"$GITHUB_ENV\""
        self.assertEqual(severities(workflow(script, shell="sh")), ["high"])
        self.assertEqual(severities(workflow(script, shell="sh -e {0}")), ["high"])
        self.assertEqual(severities(workflow(script, shell="bash")), [])


class TheVariableTest(unittest.TestCase):
    """A variable the script sets once from such a form, which nothing else sets or names."""

    KEPT = [
        'SAFE="${TITLE//[^a-z]/}"\nSAFE="$TITLE"\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',            # set twice
        'SAFE="${TITLE//[^a-z]/}"\nSAFE+="$TITLE"\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',
        'SAFE+="${TITLE//[^a-z]/}"\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',                         # appends
        'SAFE="$TITLE"\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',
        'SAFE="x${TITLE}"\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',
        'SAFE="${TITLE//[^a-z]/}"\nread -r SAFE <<< "$TITLE"\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',
        'SAFE="${TITLE//[^a-z]/}"\nprintf -v SAFE "%s" "$TITLE"\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',
        'SAFE="${TITLE//[^a-z]/}"\nmapfile -t SAFE <<< "$TITLE"\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',
        'SAFE="${TITLE//[^a-z]/}"\n: "${SAFE:=$TITLE}"\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',
        'SAFE="${TITLE//[^a-z]/}"\nfor SAFE in "$TITLE"; do :; done\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',
        'SAFE="${TITLE//[^a-z]/}"\nwait -p SAFE\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',
        'SAFE=("${TITLE//[^a-z]/}")\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',
        'SAFE[0]="${TITLE//[^a-z]/}"\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',
        'declare -a SAFE="${TITLE//[^a-z]/}"\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',
        'declare -n SAFE=TITLE\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',
        'SAFE="${TITLE//[^a-z]/}"\nunset SAFE\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',
        'SAFE="${TITLE//[^a-z]/}"\neval "SAFE=\\$TITLE"\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',
        'SAFE="${TITLE//[^a-z]/}\\n"\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',
        # bash sets these itself.
        'REPLY="${TITLE//[^a-z]/}"\nread\necho "SAFE=$REPLY" >> "$GITHUB_ENV"',
    ]

    def test_other_variables_keep_the_finding(self):
        for script in self.KEPT:
            with self.subTest(script=script):
                assert_kept(self, script)

    def test_a_name_the_steps_env_sets(self):
        script = 'SAFE="${TITLE//[^a-z]/}"\necho "SAFE=$SAFE" >> "$GITHUB_ENV"'
        self.assertEqual(severities(workflow(script, env=f"TITLE: {TITLE}\nSAFE: {TITLE}")), ["high"])
        self.assertEqual(severities(workflow(script, env=f"TITLE: {TITLE}\nsafe: {TITLE}")), ["high"])
        self.assertEqual(severities(workflow(script)), [])

    def test_the_assignment_must_have_run(self):
        # Before it runs, the name holds what the step was started with, which an earlier remote action can set.
        set_line, write = 'SAFE="${TITLE//[^a-z]/}"', 'echo "SAFE=$SAFE" >> "$GITHUB_ENV"'
        for script in (write + "\n" + set_line, f"if true; then\n  {set_line}\nfi\n{write}",
                       f"( {set_line} )\n{write}", f"true && {set_line}\n{write}", f"false || {set_line}\n{write}",
                       f"{set_line} | cat\n{write}", f"{set_line} true\n{write}".replace('" true', '" true'),
                       f"for i in 1; do {set_line}; done\n{write}", f"{{ {set_line}; }}\n{write}"):
            with self.subTest(script=script):
                assert_kept(self, script)
        self.assertEqual(severities(workflow(f"{set_line} || exit 1\n{write}")), [])
        self.assertEqual(severities(workflow(f"set -e\n{set_line}\n{write}")), [])


class FirstReviewTest(unittest.TestCase):
    """The first review's ways past `02e0a99`, each run in bash 5.2.21 with a temporary GITHUB_ENV, where bash wrote a
    second line `MARKER_X=1` and the checker gave no finding. Each is fixed by class."""

    def test_an_unquoted_result_is_globbed(self):
        # `[:print:]`, `[:punct:]` and `[:graph:]` keep `*?[`, and an unquoted result is globbed against the files a
        # pull request adds, whose names may hold a line feed. Those classes are out, and a line that holds a form
        # of its own is read only quoted.
        for script in ('echo PRINTABLE=${TITLE//[^[:print:]]/} >> "$GITHUB_ENV"',
                       'echo P=${TITLE//[^[:punct:]]/} >> "$GITHUB_ENV"', 'echo P=${TITLE//[^[:graph:]]/} >> "$GITHUB_ENV"',
                       'echo P=${TITLE//[^a-z]/} >> "$GITHUB_ENV"', 'echo P=${TITLE:+yes} >> "$GITHUB_ENV"',
                       'SAFE="*${TITLE:+x}"\necho PRINTABLE=$SAFE >> "$GITHUB_ENV"'):
            with self.subTest(script=script):
                assert_kept(self, script)

    def test_writes_running_at_the_same_time(self):
        # bash writes a line longer than 4,096 bytes in pieces; a write running beside it puts its own between them.
        for script in ("printf 'NOTES=%q\\n' \"$TITLE\" >> \"$GITHUB_ENV\" &\n"
                       "printf 'COPY1=%q\\n' \"$TITLE\" >> \"$GITHUB_ENV\" &\nwait",
                       "sleep 1 &\nprintf 'NOTES=%q\\n' \"$TITLE\" >> \"$GITHUB_ENV\"",
                       "printf 'A=%q\\n' \"$TITLE\" >> \"$GITHUB_ENV\" | printf 'B=%q\\n' \"$TITLE\" >> \"$GITHUB_ENV\"",
                       'tee >(cat) < /dev/null\necho "S=${TITLE//[^a-z]/}" >> "$GITHUB_ENV"'):
            with self.subTest(script=script):
                assert_kept(self, script)

    def test_an_echo_that_reads_escapes(self):
        # `shopt -s xpg_echo` (and macOS's `sh`, bash 3.2 in its POSIX mode) reads `\n` and `\c` in what `echo` prints:
        # no class that keeps a backslash is read.
        script = 'shopt -s xpg_echo\necho "X=${TITLE//[^[:print:]]/}" >> "$GITHUB_ENV"'
        assert_kept(self, script)
        self.assertNotEqual(severities(workflow('echo "X=${TITLE//[^[:print:]]/}" >> "$GITHUB_ENV"', shell="sh",
                                                runs_on="macos-latest")), [])

    def test_a_default_that_sets_the_name_where_the_reader_does_not_look(self):
        for script in ('SAFE="${TITLE//[^a-z]/}"\nL=l\n: > "/dev/nul${L#${SAFE:=$TITLE}}"\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',
                       'SAFE="${TITLE//[^a-z]/}"\nZERO=0\n: $(( ${ZERO#${SAFE:=$TITLE}} ))\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',
                       'SAFE="${TITLE//[^a-z]/}"\n: > "/dev/nul${L#${SAFE[0]:=$TITLE}}"\necho "SAFE=$SAFE" >> "$GITHUB_ENV"'):
            with self.subTest(script=script):
                assert_kept(self, script)

    def test_a_setter_given_the_name_in_quotes(self):
        for script in ('SAFE="${TITLE//[^a-z]/}"\nprintf -vS\'\'AFE \'%s\' "$TITLE"\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',
                       'SAFE="${TITLE//[^a-z]/}"\nprintf -vS\\AFE \'%s\' "$TITLE"\necho "SAFE=$SAFE" >> "$GITHUB_ENV"',
                       'SAFE="${TITLE//[^a-z]/}"\nread -r "S"AFE <<< "$TITLE"\necho "SAFE=$SAFE" >> "$GITHUB_ENV"'):
            with self.subTest(script=script):
                assert_kept(self, script)

    def test_the_same_gap_in_d167(self):
        # D-167's scan read the words as written only: `printf -vHEAD''_REF` set the branch's variable unseen.
        env = f"TITLE: {TITLE}\nHEAD_REF: ${{{{ github.head_ref }}}}"
        script = 'printf -vHEAD\'\'_REF \'%s\' "$TITLE"\necho "BRANCH=$HEAD_REF" >> "$GITHUB_ENV"'
        self.assertEqual(severities(workflow(script, env=env)), ["high"])
        self.assertEqual(severities(workflow('echo "BRANCH=$HEAD_REF" >> "$GITHUB_ENV"', env=env)), [])

    def test_a_read_before_the_assignment(self):
        assert_kept(self, 'echo "PR_NOTES=$PR_NOTES" >> "$GITHUB_ENV"\nPR_NOTES="${TITLE//[^a-z]/}"')

    def test_a_quote_in_a_comment_inside_a_substitution(self):
        # The lexer reads the `'` of `it's` as a quote and pulls the next lines into the substitution; bash runs them.
        script = ('SAFE="${TITLE//[^a-z]/}"\n: $( : # it\'s\n) "${SAFE:=$TITLE}" $( : # \'\n)\n'
                  'echo "SAFE=$SAFE" >> "$GITHUB_ENV"')
        assert_kept(self, script)
        script = 'SAFE="${TITLE//[^a-z]/}"\n: $( : # it\'s\n)\nread -r SAFE <<< "$TITLE"\n: $( : # \'\n)\n' \
                 'echo "SAFE=$SAFE" >> "$GITHUB_ENV"'
        assert_kept(self, script)
        # A mention in a comment is read too: the raw text and the lexer's words must agree.
        assert_kept(self, 'SAFE="${TITLE//[^a-z]/}"  # SAFE\necho "SAFE=$SAFE" >> "$GITHUB_ENV"')

    def test_many_names_cost_little(self):
        names = [f"SAFE_{'x' * 60}_{n}" for n in range(3000)]
        script = "\n".join(f'{name}="${{TITLE//[^a-z]/}}"' for name in names) + \
            "\n" + "\n".join(f'echo "{name}=${name}" >> "$GITHUB_ENV"' for name in names[:200])
        start = time.monotonic()
        found = reader(script)
        self.assertEqual(found.state, "set")
        self.assertLess(time.monotonic() - start, 20)


class SecondReviewTest(unittest.TestCase):
    """The second review's ways past `e5cc5e2`, each run in bash 5.2.21 (a second line `MARKER_X=1`, with the step's
    environment giving `SAFE` such text where the case is an assignment bash does not run, as an earlier remote
    action's `core.exportVariable` would). Each is fixed by class."""

    SET, WRITE = 'SAFE="${TITLE//[^a-z]/}"', 'echo "SAFE=$SAFE" >> "$GITHUB_ENV"'

    def test_an_index_that_sets_the_name(self):
        # An index the reader cannot read to its end (`[${#X[0]}]`) hid the `:=` after it.
        assert_kept(self, f'{self.SET}\n: "${{SAFE[${{#X[0]}}]:=$TITLE}}"\n{self.WRITE}')
        env = f"TITLE: {TITLE}\nHEAD_REF: ${{{{ github.head_ref }}}}"
        script = ': "${HEAD_REF[a[0]]:=$TITLE}"\necho "B=$HEAD_REF" >> "$GITHUB_ENV"'
        self.assertEqual(severities(workflow(script, env=env)), ["high"])

    def test_an_assignment_bash_does_not_run(self):
        for script in (f"local {self.SET} || true\n{self.WRITE}",            # `local` outside a function fails
                       f"case x in\nfi) {self.SET} ;;\nesac\n{self.WRITE}",  # the lexer pairs `fi)` with nothing
                       f"cat <<EOF >/dev/null\nx\\\nEOF\n{self.SET}\nEOF\n{self.WRITE}",   # bash joins `x\` and `EOF`
                       f"(({self.SET}); :)\n{self.WRITE}"):
            with self.subTest(script=script):
                assert_kept(self, script)

    def test_compound_commands_in_a_pipeline(self):
        # Each side of a pipeline runs at the same time; bash wrote the two long lines in interleaved pieces.
        q = "printf '{0}=%q\\n' \"$TITLE\" >> \"$GITHUB_ENV\""
        for script in ("{ " + q.format("NOTES") + "; } | { :; " + q.format("COPY1") + "; }",
                       "for i in 1; do " + q.format("NOTES") + "; done | for j in 1; do " + q.format("COPY1") + "; done",
                       "if true; then " + q.format("NOTES") + "; fi | if true; then " + q.format("COPY1") + "; fi",
                       "( " + q.format("NOTES") + " ) | ( " + q.format("COPY1") + " )",
                       "git log -1 | cat\n" + q.format("NOTES")):
            with self.subTest(script=script):
                assert_kept(self, script)

    def test_arithmetic_that_runs_the_text(self):
        # `: $(( TITLE ))` evaluates `a[$(printf "MARKER_X=1\n" >> "$GITHUB_ENV")]` from the title.
        line = 'echo "HAS_TITLE=${TITLE:+yes}" >> "$GITHUB_ENV"'
        for other in (": $(( TITLE ))", "(( TITLE > 0 )) || true", '[[ "$TITLE" -eq 1 ]] || true', ': "${A:TITLE}"',
                      ': "${A[TITLE]}"', "A[TITLE]=1", "N=$((N + 1))"):
            with self.subTest(other=other):
                assert_kept(self, f"{line}\n{other}")
        self.assertEqual(severities(workflow(f"{line}\nN=$((1 + 1))")), [])


class ThirdReviewTest(unittest.TestCase):
    """The third review's ways past `56e2564`, each run in bash 5.2.21 with the title shown, where bash wrote a line
    `MARKER_X=1` and the checker gave no finding."""

    LINE = 'echo "T=${TITLE//[^a-z]/}" >> "$GITHUB_ENV"'

    def test_a_test_that_takes_the_text_for_a_name(self):
        # Title `a[$(echo MARKER_X=1 >> "$GITHUB_ENV")]`: bash evaluates the index of the name `-v` is given.
        for other in ("[[ -v $TITLE ]] || true", '[[ -v "$TITLE" ]] || true', 'test -v "$TITLE" || true',
                      '[ -v "$TITLE" ] || true', '[[ -R $TITLE ]] || true'):
            with self.subTest(other=other):
                assert_kept(self, f"{other}\n{self.LINE}")
        assert_kept(self, 'SAFE="${TITLE//[^a-z]/}"\n[[ -v "$TITLE" ]] || true\nprintf "SAFE=%q\\n" "$SAFE" >> "$GITHUB_ENV"')
        self.assertEqual(severities(workflow(f"[[ -v GITHUB_SHA ]]\n{self.LINE}")), [])

    def test_a_shell_given_the_text_on_its_input(self):
        # Title `echo MARKER_X=1 >> "$GITHUB_ENV"`, run by the shell as its script.
        for other in ('bash <<< "$TITLE"', 'bash -s <<< "$TITLE"', 'sh <<< "$TITLE"', 'bash <<EOF\n$TITLE\nEOF',
                      '/bin/bash <<< "$TITLE"'):
            with self.subTest(other=other):
                assert_kept(self, f"{other}\n{self.LINE}")

    def test_many_lines_cost_little(self):
        script = "\n".join(f'echo "Q{n}=${{TITLE:+x}}" >> "$GITHUB_ENV"' for n in range(3000))
        start = time.monotonic()
        self.assertEqual(reader(script).state, "set")
        self.assertLess(time.monotonic() - start, 10)


class FourthReviewTest(unittest.TestCase):
    """The fourth review's ways past `07aeff6`, each run in bash 5.2.21: the third review's two classes in other
    spellings."""

    LINE = 'echo "T=${TITLE//[^a-z]/}" >> "$GITHUB_ENV"'

    def test_a_name_test_after_and_or_or(self):
        # The lexer splits `[[ ... && ... ]]` at `&&`: the second command's name is `-v`.
        for other in ("[[ -n x && -v $TITLE ]] || true", "[[ x == x || -v $TITLE ]] || true",
                      "[[ -n x && ! -R $TITLE ]] || true"):
            with self.subTest(other=other):
                assert_kept(self, f"{other}\n{self.LINE}")

    def test_a_shell_behind_a_wrapper(self):
        for other in ('timeout 5 bash <<< "$TITLE"', 'env bash <<< "$TITLE"', '/usr/bin/env bash <<< "$TITLE"',
                      'nice bash <<< "$TITLE"', 'stdbuf -o0 bash <<< "$TITLE"', 'setsid sh <<< "$TITLE"',
                      'exec bash <<< "$TITLE"', '$SHELL <<< "$TITLE"', 'env bash <<EOF\n$TITLE\nEOF',
                      # The fifth review's: a descriptor `exec` opens on the text, and a shell given an input.
                      'exec 3<<< "$TITLE"\nbash <&3', 'bash < "$RUNNER_TEMP/t"'):
            with self.subTest(other=other):
                assert_kept(self, f"{other}\n{self.LINE}")

    def test_a_name_test_of_a_literal_index(self):
        # `[[ -v 'a[TITLE]' ]]` evaluates `TITLE` as an index, and its value `a[$(...)]` in turn (the fifth review).
        for other in ("[[ -v 'a[TITLE]' ]] || true", "test -v a[TITLE] || true", '[[ -R "a[TITLE]" ]] || true'):
            with self.subTest(other=other):
                assert_kept(self, f"{other}\n{self.LINE}")


def _bash():
    return shutil.which("bash")


@unittest.skipUnless(_bash(), "bash is not on PATH")
class InBashTest(unittest.TestCase):
    """Each form run in bash with outsider text that holds line breaks, quotes, expansions and other characters:
    what it writes to the file is one line, `NAME=` and text, as the runner then reads it."""

    TEXTS = ["a\nBASH_ENV=/tmp/x", "\n", "x\r\nLD_PRELOAD=/tmp/y.so\n", "$(id)`id`\n'\"\\", "\u2028é\u0085\n\x01",
             "T<<EOF\nEOF\n", "*\n?\n[a]\n", "-n\n-e", "%s%q%b\\n\n", ""]

    def run_bash(self, script, title):
        with tempfile.TemporaryDirectory() as tmp:
            target = os.path.join(tmp, "env")
            open(target, "w").close()
            env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "TITLE": title, "GITHUB_ENV": target,
                   "LC_ALL": "C.UTF-8"}
            subprocess.run([_bash(), "--noprofile", "--norc", "-eo", "pipefail", "-c", script], env=env, cwd=tmp,
                           check=True, capture_output=True)
            with open(target, "rb") as handle:
                return handle.read()

    def test_each_form_writes_one_line_per_write(self):
        rng = random.Random(245)
        texts = self.TEXTS + ["".join(rng.choice("ab\n\r $`'\"\\*?[]{}()<>|&;=%-é\x00\t") for _ in range(24))
                              .replace("\x00", "") for _ in range(40)]
        for script in SHAPES:
            writes = script.count("$GITHUB_ENV") + script.count("${GITHUB_ENV}")
            for title in texts:
                with self.subTest(script=script, title=title):
                    out = self.run_bash(script, title)
                    lines = out.split(b"\n")
                    self.assertEqual(lines[-1], b"")
                    self.assertEqual(len(lines) - 1, writes)
                    for line in lines[:-1]:
                        self.assertRegex(line.decode("utf-8", "replace"), r"\A[A-Za-z_][A-Za-z0-9_]*=")

    def test_the_kept_forms_can_write_a_second_line(self):
        # The guard is not idle: each of these writes more than one line for some text.
        for part in ("${TITLE//[a-z]/}", "${TITLE/[^a-z]/}", "${TITLE//[^[:space:]]/}", "${TITLE//[^a/b]/}",
                     "${TITLE//[^]/}", "${TITLE:-x}", "${TITLE//[^[:cntrl:]]/}"):
            with self.subTest(part=part):
                out = self.run_bash(f'echo "T={part}" >> "$GITHUB_ENV"', "a\n\nBASH_ENV=/tmp/x")
                self.assertGreater(out.count(b"\n"), 1)
        out = self.run_bash("printf 'T=%s\\n' \"$TITLE\" >> \"$GITHUB_ENV\"", "a\nBASH_ENV=/tmp/x")
        self.assertIn(b"\nBASH_ENV=", out)


if __name__ == "__main__":
    unittest.main()
