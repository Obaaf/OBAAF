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
    'echo "PRINTABLE=${TITLE//[^[:print:]]/}" >> "$GITHUB_ENV"',
    'echo "TITLE_LENGTH=${#TITLE}" >> "$GITHUB_ENV"',
    'echo SAFE_TITLE=${TITLE//[^a-z]/} >> "$GITHUB_ENV"',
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
        for body in ("a-z", "a-zA-Z0-9._-", "-a-z", "[:alnum:]", "[:alnum:][:blank:]_-", "[:print:]", "0-9a-f",
                     "[:word:]", "a", " "):
            with self.subTest(body=body):
                self.assertTrue(rules._free_set(body))
        for body in ("", "[:space:]", "[:cntrl:]", "a-Z", "z-a", " -~", "!-~", "a-z-0", "a/b", "[:alpha", "*", "?",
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
        # Before the assignment runs, `SAFE` holds the `env` value, an outsider's text.
        script = 'echo "SAFE=$SAFE" >> "$GITHUB_ENV"\nSAFE="${TITLE//[^a-z]/}"'
        self.assertEqual(severities(workflow(script, env=f"TITLE: {TITLE}\nSAFE: {TITLE}")), ["high"])
        self.assertEqual(severities(workflow(script, env=f"TITLE: {TITLE}\nsafe: {TITLE}")), ["high"])
        self.assertEqual(severities(workflow(script)), [])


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
