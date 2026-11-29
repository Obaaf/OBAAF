"""Flagship slice 2d.42, from #424: the runner's multi-line form of GITHUB_ENV with a delimiter drawn at random.

OBAAF-GHA-028 reports an outsider's text that a step writes to GITHUB_ENV, because a line break in it lets the
outsider set any variable for the later steps (`BASH_ENV`, `LD_PRELOAD`). The runner's own multi-line form,
`NAME<<DELIMITER`, the value's lines, then a line that is the delimiter, is safe for such text when the step draws
the delimiter at random: the outsider's text was fixed when the event started the run, before the delimiter
existed, so no line of it can be the delimiter, and every line of it is part of NAME's value. GitHub's page on
workflow commands shows the form with a fixed `EOF` and warns that the delimiter must not occur on a line of its own
within the value; a delimiter drawn at random (`EOF=$(dd if=/dev/urandom bs=15 count=1 status=none | base64)`)
is the common way to meet that warning for text the step does not control. Before this slice it was a high an
adopter could only accept. Each test below that keeps the finding names the guard that keeps it.
"""

import unittest

from helpers import TempDir

from obaaf import checker
from obaaf.checker import rules

BODY = "${{ github.event.pull_request.body }}"
DD = "EOF=$(dd if=/dev/urandom bs=15 count=1 status=none | base64)"
DOCS = DD + '\necho "PR_TEXT<<$EOF" >> "$GITHUB_ENV"\necho "$BODY" >> "$GITHUB_ENV"\necho "$EOF" >> "$GITHUB_ENV"'
GROUP = ('delimiter="$(openssl rand -hex 16)"\n{\n  echo "PR_TEXT<<${delimiter}"\n  echo "$BODY"\n'
         '  echo "${delimiter}"\n} >> "$GITHUB_ENV"')


def check(text):
    with TempDir() as tmp:
        root = tmp / "repo"
        (root / ".github" / "workflows").mkdir(parents=True)
        (root / ".github" / "CODEOWNERS").write_text("* @example/maintainers\n", encoding="utf-8")
        (root / ".github" / "workflows" / "wf.yml").write_text(text, encoding="utf-8")
        return checker.check(root)


def workflow(script, on="pull_request", env=f"BODY: {BODY}", later="echo done", shell="", earlier="",
             job_env=""):
    lines = "".join(f"          {line}\n" for line in script.splitlines())
    env_block = "".join(f"          {pair}\n" for pair in env.splitlines() if pair)
    later_block = "".join(f"          {line}\n" for line in later.splitlines())
    jenv = "".join(f"      {pair}\n" for pair in job_env.splitlines() if pair)
    first = (f"      - name: Before\n        run: |\n" + "".join(f"          {line}\n" for line in earlier.splitlines())
             if earlier else "")
    return (f"on: {on}\npermissions:\n  contents: read\njobs:\n  notes:\n    runs-on: ubuntu-latest\n"
            + (f"    env:\n{jenv}" if jenv else "") + "    steps:\n" + first + "      - name: Save\n"
            + (f"        shell: {shell}\n" if shell else "")
            + (f"        env:\n{env_block}" if env_block else "")
            + f"        run: |\n{lines}      - name: Use it\n        run: |\n{later_block}")


def gha028(result):
    return [f for f in result.findings if f.rule == "OBAAF-GHA-028"]


def severities(text):
    return sorted(f.severity for f in gha028(check(text)))


def reader(script, held=frozenset({"BODY"})):
    return rules._runner_file_writes(script, held, loose=False, delimit=True)


class TheFormTest(unittest.TestCase):
    """The forms an adopter writes, from GitHub's pages and common workflows."""

    SHAPES = [
        DOCS,
        GROUP,
        DD.replace("EOF=", "EOF=") + '\n{ echo "PR_TEXT<<$EOF"; echo "$BODY"; echo "$EOF"; } >> "$GITHUB_ENV"',
        'D=`openssl rand -hex 16`\necho "PR_TEXT<<$D" >> $GITHUB_ENV\necho "$BODY" >> $GITHUB_ENV\n'
        'echo "$D" >> $GITHUB_ENV',
        'D=$(openssl rand -base64 24)\necho "PR_TEXT<<${D}" >>"$GITHUB_ENV"\nprintf \'%s\\n\' "$BODY" >>"$GITHUB_ENV"\n'
        'echo "${D}" >>"$GITHUB_ENV"',
        'D=$(uuidgen)\necho "PR_TEXT<<$D" >> "$GITHUB_ENV"\necho "$BODY" >> "$GITHUB_ENV"\n'
        'echo "$D" >> "$GITHUB_ENV"',
        # What else the script may hold, read whole: GitHub's shell options, a log line, a plain assignment.
        'set -euo pipefail\n' + DD + '\necho "Saving the text"\nTEXT="$BODY"\n'
        '{\n  echo "PR_TEXT<<$EOF"\n  echo "$TEXT"\n  echo "$EOF"\n} >> "$GITHUB_ENV"\necho "A=1" >> "$GITHUB_ENV"',
        'D=$(cat /proc/sys/kernel/random/uuid)\necho "PR_TEXT<<$D" >> "$GITHUB_ENV"\necho "$BODY" >> "$GITHUB_ENV"\n'
        'echo "$D" >> "$GITHUB_ENV"',
        'D=$(head -c 32 /dev/urandom | base64)\necho "PR_TEXT<<$D" >> "$GITHUB_ENV"\necho "$BODY" >> "$GITHUB_ENV"\n'
        'echo "$D" >> "$GITHUB_ENV"',
        'D=$(dd if=/dev/urandom bs=15 count=1 2>/dev/null | base64)\necho "A=1" >> "$GITHUB_ENV"\n'
        'echo "PR_TEXT<<$D" >> "$GITHUB_ENV"\necho "Title:" >> "$GITHUB_ENV"\necho "$BODY" >> "$GITHUB_ENV"\n'
        'echo "$D" >> "$GITHUB_ENV"\necho "B=2" >> "$GITHUB_ENV"',
        # Two blocks with one delimiter.
        DD + '\necho "ONE<<$EOF" >> "$GITHUB_ENV"\necho "$BODY" >> "$GITHUB_ENV"\necho "$EOF" >> "$GITHUB_ENV"\n'
        'echo "TWO<<$EOF" >> "$GITHUB_ENV"\necho "$BODY" >> "$GITHUB_ENV"\necho "$EOF" >> "$GITHUB_ENV"',
    ]

    def test_the_forms_are_no_finding(self):
        for on in ("pull_request", "pull_request_target", "issue_comment"):
            for script in self.SHAPES:
                with self.subTest(on=on, script=script):
                    self.assertEqual(severities(workflow(script, on=on)), [])

    def test_the_reader_says_set_with_the_name(self):
        found = reader(DOCS)
        self.assertEqual((found.state, found.lines), ("set", frozenset({"PR_TEXT"})))
        found = reader(GROUP)
        self.assertEqual((found.state, found.lines), ("set", frozenset({"PR_TEXT"})))

    def test_without_the_delimiter_drawn_at_random_it_is_high(self):
        # The same form with a fixed delimiter: the outsider writes a line `EOF` and then any variable.
        fixed = 'echo "PR_TEXT<<EOF" >> "$GITHUB_ENV"\necho "$BODY" >> "$GITHUB_ENV"\necho "EOF" >> "$GITHUB_ENV"'
        self.assertEqual(severities(workflow(fixed)), ["high"])
        grouped = '{\n  echo "PR_TEXT<<EOF"\n  echo "$BODY"\n  echo EOF\n} >> "$GITHUB_ENV"'
        self.assertEqual(severities(workflow(grouped)), ["high"])


class TheDrawTest(unittest.TestCase):
    """Only a draw of at least 64 bits from the kernel's random source, printed on one line, counts."""

    def test_weak_or_predictable_draws_keep_the_finding(self):
        draws = ["$RANDOM", "$(date +%s)", "$(date +%s%N)", "$(openssl rand -hex 7)", "$(openssl rand -base64 49)",
                 "$(dd if=/dev/urandom bs=7 count=1 status=none | base64)",
                 "$(dd if=/dev/urandom bs=58 count=1 status=none | base64)",
                 "$(dd if=/dev/zero bs=15 count=1 status=none | base64)",
                 "$(dd if=/dev/urandom bs=15 count=2 status=none | base64)",
                 "$(dd if=/dev/urandom bs=15 status=none | base64)",
                 "$(head -c 7 /dev/urandom | base64)", "$(echo $GITHUB_RUN_ID | sha256sum)",
                 "$(openssl rand -hex 16 || true)", "$(openssl rand -hex 16; echo x)", "$(./rand.sh)",
                 "$(echo deadbeefdeadbeef)", "abc$(openssl rand -hex 16)", "$(openssl rand -hex 16)x",
                 "$((RANDOM * RANDOM))", "${GITHUB_SHA}"]
        for draw in draws:
            script = f'EOF={draw}\necho "PR_TEXT<<$EOF" >> "$GITHUB_ENV"\necho "$BODY" >> "$GITHUB_ENV"\n' \
                     'echo "$EOF" >> "$GITHUB_ENV"'
            with self.subTest(draw=draw):
                self.assertEqual(severities(workflow(script)), ["high"])

    def test_the_draws_taken(self):
        for inner in ("dd if=/dev/urandom bs=15 count=1 status=none | base64", "dd bs=8 count=1 if=/dev/urandom|base64",
                      "openssl rand -hex 8", "openssl rand -hex 4096", "openssl rand -base64 48", "uuidgen",
                      "uuidgen -r", "cat /proc/sys/kernel/random/uuid", "head -c 57 /dev/urandom | base64"):
            with self.subTest(inner=inner):
                self.assertTrue(rules._random_delimiter_source(inner))


class TheDelimiterTest(unittest.TestCase):
    """The delimiter is set once, at the top of the script, before the block, and read only by its lines."""

    CASES = {
        "set twice": DD + "\nEOF=$(openssl rand -hex 16)\n",
        "set again by read": DD + "\nread -r EOF < /dev/null || true\n",
        "set again by printf -v": DD + "\nprintf -v EOF '%s' x\n",
        "set by a name the checker cannot read": DD + '\nn=EOF\nread -r "$n" < /dev/null || true\n',
        "set inside an if": "if true; then\n  " + DD + "\nfi\n",
        "set after &&": "true && " + DD + "\n",
        "set after the block's first line": None,
        "read elsewhere": DD + '\nCOPY="$EOF"\n',
        "printed elsewhere": DD + '\necho "$EOF"\n',
        "set by a default": DD + '\n: "${EOF:=abc}"\n',
        "a function may stand for the command": "dd() { echo fixed; }\n" + DD + "\n",
        "an alias": "alias base64='echo fixed'\n" + DD + "\n",
        "PATH set in the script": 'PATH="$PWD/bin:$PATH"\n' + DD + "\n",
        "hash": "hash -p ./fake base64\n" + DD + "\n",
    }

    def test_each_keeps_the_finding(self):
        block = 'echo "PR_TEXT<<$EOF" >> "$GITHUB_ENV"\necho "$BODY" >> "$GITHUB_ENV"\necho "$EOF" >> "$GITHUB_ENV"'
        for why, before in self.CASES.items():
            if before is None:
                script = 'echo "PR_TEXT<<$EOF" >> "$GITHUB_ENV"\n' + DD + \
                         '\necho "$BODY" >> "$GITHUB_ENV"\necho "$EOF" >> "$GITHUB_ENV"'
            else:
                script = before + block
            with self.subTest(why=why):
                self.assertNotEqual(severities(workflow(script)), [], script)

    def test_path_in_an_env_keeps_the_finding(self):
        self.assertEqual(severities(workflow(DOCS, env=f"BODY: {BODY}\nPATH: ./bin:/usr/bin")), ["high"])
        self.assertEqual(severities(workflow(DOCS, job_env="PATH: ./bin:/usr/bin")), ["high"])
        for name in ("EXECIGNORE", "CDPATH", "BASH_COMPAT", "Path"):
            with self.subTest(name=name):
                self.assertEqual(severities(workflow(DOCS, env=f"BODY: {BODY}\n{name}: x")), ["high"])


class TheBlockTest(unittest.TestCase):
    """Each line of the block is the builtin `echo`, runs after the one before it whatever its status, appends to
    GITHUB_ENV with `>>`, and the text between is a value's lines."""

    def block(self, first='echo "PR_TEXT<<$EOF" >> "$GITHUB_ENV"', middle='echo "$BODY" >> "$GITHUB_ENV"',
              last='echo "$EOF" >> "$GITHUB_ENV"', before="", after=""):
        return "\n".join(part for part in (DD, before, first, middle, last, after) if part)

    CASES = {
        "the first line runs only if something succeeds": dict(first='[ -n "$X" ] && echo "PR_TEXT<<$EOF" >> "$GITHUB_ENV"'),
        "the first line inside an if": dict(first='if [ -n "$BODY" ]; then echo "PR_TEXT<<$EOF" >> "$GITHUB_ENV"; fi'),
        "the last line runs only if something fails": dict(middle='echo "$BODY" >> "$GITHUB_ENV" || true'),
        "the text sent to the background": dict(middle='echo "$BODY" >> "$GITHUB_ENV" &'),
        "a subshell sent to the background": dict(middle='(\necho "$BODY" >> "$GITHUB_ENV"\n) &'),
        "a subshell sent to the background, then wait": dict(middle='(\necho "$BODY" >> "$GITHUB_ENV"\n) &\nwait'),
        "the first line to descriptor 2": dict(first='echo "PR_TEXT<<$EOF" 2>> "$GITHUB_ENV"'),
        "the first line to descriptor 1 named": dict(first='echo "PR_TEXT<<$EOF" 1>> "$GITHUB_ENV"'),
        "the text empties the file first": dict(middle='echo "$BODY" > "$GITHUB_ENV"'),
        "the text through tee": dict(middle='echo "$BODY" | tee -a "$GITHUB_ENV"'),
        "the first line with -n": dict(first='echo -n "PR_TEXT<<$EOF" >> "$GITHUB_ENV"'),
        "the first line with -e": dict(first='echo -e "PR_TEXT<<$EOF" >> "$GITHUB_ENV"'),
        "the first line through printf": dict(first='printf "PR_TEXT<<%s\\n" "$EOF" >> "$GITHUB_ENV"'),
        "the last line through printf": dict(last='printf "%s\\n" "$EOF" >> "$GITHUB_ENV"'),
        "no last line": dict(last=""),
        "the last line before the first": dict(first='echo "$EOF" >> "$GITHUB_ENV"',
                                               last='echo "PR_TEXT<<$EOF" >> "$GITHUB_ENV"'),
        "the text read in a command substitution": dict(middle='echo "$(printf %s "$BODY")" >> "$GITHUB_ENV"'),
        "the delimiter printed inside the block": dict(middle='echo "$EOF" >> "$GITHUB_ENV"\necho "$BODY" >> "$GITHUB_ENV"'),
        "a line left open before the block": dict(before='printf "LD_PRELOAD=" >> "$GITHUB_ENV"'),
        "a fixed multi-line form open before the block": dict(before='echo "NOTES<<END" >> "$GITHUB_ENV"'),
        "a name that steers": dict(first='echo "BASH_ENV<<$EOF" >> "$GITHUB_ENV"'),
        "a loader's name": dict(first='echo "LD_PRELOAD<<$EOF" >> "$GITHUB_ENV"'),
        "node's options": dict(first='echo "NODE_OPTIONS<<$EOF" >> "$GITHUB_ENV"'),
        "the text to GITHUB_PATH": dict(middle='echo "$BODY" >> "$GITHUB_PATH"'),
        "the text after the last line": dict(after='echo "$BODY" >> "$GITHUB_ENV"'),
        "a program between": dict(middle='./notes.sh\necho "$BODY" >> "$GITHUB_ENV"'),
        "the first line with a second redirection": dict(first='echo "PR_TEXT<<$EOF" >> "$GITHUB_ENV" 2>&1'),
    }

    def test_each_keeps_the_finding(self):
        for why, parts in self.CASES.items():
            script = self.block(**parts)
            with self.subTest(why=why):
                self.assertNotEqual(severities(workflow(script)), [], script)

    def test_a_program_between_is_cannot_tell_as_before(self):
        script = self.block(middle='./notes.sh >> "$GITHUB_ENV"')
        self.assertEqual([(f.severity, f.kind) for f in gha028(check(workflow(script)))], [("medium", "unresolved")])

    GROUPS = {
        "a group with a second redirection": '{\n  echo "PR_TEXT<<$EOF"\n  echo "$BODY"\n  echo "$EOF"\n} >> "$GITHUB_ENV" 2>&1',
        "a group that empties the file": '{\n  echo "PR_TEXT<<$EOF"\n  echo "$BODY"\n  echo "$EOF"\n} > "$GITHUB_ENV"',
        "a group inside an if": 'if true; then\n{\n  echo "PR_TEXT<<$EOF"\n  echo "$BODY"\n  echo "$EOF"\n} >> "$GITHUB_ENV"\nfi',
        "a group with a nested if": '{\n  echo "PR_TEXT<<$EOF"\n  if true; then echo "$BODY"; fi\n  echo "$EOF"\n} >> "$GITHUB_ENV"',
        "a group whose line is redirected": '{\n  echo "PR_TEXT<<$EOF" >&2\n  echo "$BODY"\n  echo "$EOF"\n} >> "$GITHUB_ENV"',
        "a group with a line before the first": '{\n  echo "A=1"\n  echo "PR_TEXT<<$EOF"\n  echo "$BODY"\n  echo "$EOF"\n} >> "$GITHUB_ENV"',
        "a group sent to the background": '{\n  echo "PR_TEXT<<$EOF"\n  echo "$BODY"\n  echo "$EOF"\n} >> "$GITHUB_ENV" &\nwait',
        "a group run only on success": 'true && {\n  echo "PR_TEXT<<$EOF"\n  echo "$BODY"\n  echo "$EOF"\n} >> "$GITHUB_ENV"',
        "a group with the text after the last line": '{\n  echo "PR_TEXT<<$EOF"\n  echo "$EOF"\n  echo "$BODY"\n} >> "$GITHUB_ENV"',
        "a while loop": 'while false; do :; done\nwhile true; do\n  echo "PR_TEXT<<$EOF"\n  echo "$BODY"\n  echo "$EOF"\n  break\ndone >> "$GITHUB_ENV"',
    }

    def test_each_group_keeps_the_finding(self):
        for why, group in self.GROUPS.items():
            script = DD + "\n" + group
            with self.subTest(why=why):
                self.assertNotEqual(severities(workflow(script)), [], script)


class TheStepTest(unittest.TestCase):
    """What 2d.41 asks of the step, its shell, the earlier steps and the later ones holds here too."""

    def test_a_later_step_that_reads_the_name_keeps_the_finding(self):
        self.assertEqual(severities(workflow(DOCS, later='echo "${{ env.PR_TEXT }}"')), ["high"])
        self.assertEqual(severities(workflow(DOCS, on="pull_request_target", later='echo "$PR_TEXT"')), ["high"])

    def test_an_earlier_step_that_writes_the_files_keeps_the_finding(self):
        self.assertEqual(severities(workflow(DOCS, earlier='echo "X=1" >> "$GITHUB_ENV"')), ["high"])

    def test_a_shell_of_its_own_keeps_the_finding(self):
        self.assertEqual(severities(workflow(DOCS, shell="bash -O extglob {0}")), ["high"])

    def test_a_shell_the_checker_does_not_read_is_cannot_tell(self):
        self.assertEqual([(f.severity, f.kind) for f in gha028(check(workflow(DOCS, shell="pwsh")))],
                         [("medium", "unresolved")])

    def test_github_forms_of_bash_and_sh(self):
        for shell in ("bash", "sh", "bash --noprofile --norc -eo pipefail {0}", "sh -e {0}"):
            with self.subTest(shell=shell):
                self.assertEqual(severities(workflow(DOCS, shell=shell)), [])

    def test_a_function_in_the_env_keeps_the_finding(self):
        self.assertEqual(severities(workflow(DOCS, env=f"BODY: {BODY}\nBASH_FUNC_echo%%: () {{ :; }}")), ["high"])


if __name__ == "__main__":
    unittest.main()


class FirstReviewTest(unittest.TestCase):
    """The first review's ways past `92b5b2b`, each run in bash 5.2 and a copy of the runner's parser: an outsider who
    writes BODY set `BASH_ENV` for the later steps. Each is fixed by class."""

    BLOCK = 'echo "PR_TEXT<<$EOF" >> "$GITHUB_ENV"\necho "$BODY" >> "$GITHUB_ENV"\necho "$EOF" >> "$GITHUB_ENV"'

    def assert_kept(self, before, block=None, **kw):
        script = before + "\n" + (block or self.BLOCK)
        self.assertNotEqual(severities(workflow(script, on="pull_request_target", **kw)), [], script)

    def test_an_assignment_the_lexer_takes_for_the_top_of_the_script(self):
        # A `(` alone on its line is lost by the lexer, so the draw runs in a subshell and the block reads what the
        # variable held before; the lines of a multi-line array are read as commands of their own.
        for name in ("HOME", "CI", "EOF"):
            block = self.BLOCK.replace("$EOF", "$" + name)
            with self.subTest(name=name):
                self.assert_kept(f"(\n  {name}=$(openssl rand -hex 16)\n)", block)
        self.assert_kept("(\n  EOF=$(openssl rand -hex 16)\n)", env=f"BODY: {BODY}\nEOF: END")
        self.assert_kept("OPTS=(\n  --quiet\n  EOF=$(openssl rand -hex 16)\n)")
        self.assert_kept("case x in\n  (x) EOF=$(openssl rand -hex 16) ;;\nesac")

    def test_arithmetic_that_assigns_the_delimiter(self):
        draw = "EOF=$(openssl rand -hex 16)\n"
        for line in ("x=E\nx+=OF=7\n: $(( x ))", "x=E\nx+=OF=7\n[[ $x -eq 7 ]] || true",
                     'if [[ "$BODY" -gt 0 ]]; then :; fi', "if (( BODY > 0 )); then :; fi",
                     'declare -i n\nn="$BODY"', 'y=abc\necho "${y:$BODY}"', 'echo "${a[$BODY]}"', 'b[$BODY]=1',
                     "echo $[BODY]", "for ((i=BODY; 0; )); do :; done"):
            with self.subTest(line=line):
                self.assert_kept(draw + line)

    def test_prompt_expansion_of_the_text(self):
        self.assert_kept(DD, self.BLOCK.replace('echo "$BODY"', 'echo "${BODY@P}"'))
        self.assert_kept(DD, self.BLOCK.replace('echo "$BODY"', 'echo "${BODY@E}"'))

    def test_the_drawing_command_replaced_through_bash_cmds(self):
        self.assert_kept("BASH_CMDS[openssl]=/bin/echo\nEOF=$(openssl rand -hex 16)")
        self.assert_kept("BASH_CMDS=([openssl]=/bin/echo)\nEOF=$(openssl rand -hex 16)")

    def test_text_fetched_after_the_draw(self):
        self.assert_kept(DD + '\nLATER=$(gh api repos/o/r/issues/comments/1 --jq .body)',
                         self.BLOCK.replace('echo "$BODY"', "printf '%s\\n%s\\n' \"$BODY\" \"$LATER\""))

    def test_a_value_line_github_pastes(self):
        line = 'echo "${{ github.event.pull_request.body }}" >> "$GITHUB_ENV"'
        found = check(workflow(DD + "\n" + self.BLOCK.replace('echo "$BODY" >> "$GITHUB_ENV"', line),
                               on="pull_request_target"))
        self.assertIn("OBAAF-GHA-028", {f.rule for f in found.findings})
        self.assertIn("OBAAF-GHA-010", {f.rule for f in found.findings})

    def test_tracing_turned_on_in_a_quoted_form(self):
        for line in ('set -"x"', 'set "-x"', "set -'x'", "set -o xtrace"):
            with self.subTest(line=line):
                self.assert_kept(DD + "\n" + line)


class SecondReviewTest(unittest.TestCase):
    """The second review's ways past `c0d6901`, each run in bash 5.2: the raw-text guards missed forms of what they
    list, so the whole script must now be read (`plain_command`), and the raw text must agree with the lexer."""

    BLOCK = FirstReviewTest.BLOCK

    def assert_kept(self, before, block=None):
        script = before + "\n" + (block or self.BLOCK)
        self.assertNotEqual(severities(workflow(script, on="pull_request_target")), [], script)

    def test_arithmetic_the_patterns_missed(self):
        draw = "EOF=$(openssl rand -hex 16)\nx=E\nx+=OF=7\n"
        for line in ("[[ $x -e\\\nq 7 ]] || true", 'declare -"i" n\nn=$x', 'declare "-i" n\nn=$x',
                     'test -v "a[x]" || true', ": $\\\n[x]", ': "${@:x}"', "read 'a[x]' <<< v",
                     "[[ -v a[x] ]] || true"):
            with self.subTest(line=line):
                self.assert_kept(draw + line)

    def test_a_steering_name_set_through_read(self):
        self.assert_kept("read 'BASH_CMDS[openssl]' <<< /bin/echo\n" + DD)
        self.assert_kept("read 'PATH[0]' <<< /usr/local/sbin\n" + DD)

    def test_text_fetched_after_the_draw_into_a_held_name(self):
        self.assert_kept(DD + "\nBODY=$(gh api repos/o/r/issues/comments/1 --jq .body)")
        self.assert_kept(DD + '\nX="$BODY $(gh api repos/o/r/issues/comments/1 --jq .body)"',
                         self.BLOCK.replace('echo "$BODY"', 'echo "$X"'))
        self.assert_kept(DD + "\ndeclare -p\nsleep 3")

    def test_a_here_document_the_lexer_ends_early(self):
        self.assert_kept("cat <<true\\\nY >/dev/null\nPATH=\"$PWD/tools:$PATH\"\ntrue\nY\n" + DD)

    def test_a_value_line_of_cat(self):
        self.assert_kept(DD, self.BLOCK.replace('echo "$BODY" >> "$GITHUB_ENV"', 'cat <<END >> "$GITHUB_ENV"\n$BODY\nEND'))

    def test_any_other_command_refuses_the_block(self):
        for line in ("ls", "if true; then :; fi", "for f in a; do :; done", "{ :; }", "! true", "f=x; $f",
                     'echo "${BODY:0:80}"', 'TITLE="${BODY,,}"', "printf -v X '%s' y", "echo $(date)"):
            with self.subTest(line=line):
                self.assert_kept(DD + "\n" + line)

    def test_no_tracing_is_not_read_as_tracing(self):
        # The second review: reading the script with its quotes taken out (a fix tried for quoted tracing) made
        # `grep -q 'func main\(\)'` a function and `grep -c "set" "-x"` tracing, and was quadratic. It was taken out.
        for line in ("grep -q 'func main\\(\\)' main.go || true", 'echo "$BODY" | grep -c "set" "-x" || true'):
            script = f'echo "VERSION=1.2" >> "$GITHUB_ENV"\n{line}'
            with self.subTest(line=line):
                self.assertEqual(severities(workflow(script)), [])


class ThirdReviewTest(unittest.TestCase):
    """The third review's way past `881326c`: `printf` given an expansion as its first argument takes the outsider's
    `-vEOF` as an option and assigns the delimiter (in bash 5.2 the runner then set a variable from BODY)."""

    def test_printf_with_an_expansion_for_its_format(self):
        env = f"BODY: {BODY}\nTITLE: ${{{{ github.event.pull_request.title }}}}"
        block = FirstReviewTest.BLOCK
        for line in ('printf "$TITLE" "$BODY"', 'printf "$TITLE"', 'printf "${TITLE}x" y', "printf -v X '%s' y",
                     "printf -- '%s' x"):
            with self.subTest(line=line):
                script = "EOF=$(openssl rand -hex 16)\n" + line + "\n" + block
                self.assertNotEqual(severities(workflow(script, on="pull_request_target", env=env)), [], script)
        inside = block.replace('echo "$BODY" >> "$GITHUB_ENV"', 'printf "$TITLE" "$BODY" >> "$GITHUB_ENV"')
        self.assertNotEqual(severities(workflow(DD + "\n" + inside, on="pull_request_target", env=env)), [])

    def test_printf_with_a_literal_format_still_holds(self):
        script = DD + "\nprintf 'Saving %s\\n' \"$BODY\"\n" + FirstReviewTest.BLOCK.replace(
            'echo "$BODY"', "printf '%s\\n' \"$BODY\"")
        self.assertEqual(severities(workflow(script, on="pull_request_target")), [])


class FourthReviewTest(unittest.TestCase):
    """The fourth review: a command outside the block that writes to a file named by the outsider's text, which bash
    globs, may write into the step's GITHUB_ENV (`.../_runner_file_commands/set_env_*`) outside any block."""

    def test_a_target_from_the_text(self):
        env = f"BODY: {BODY}\nTITLE: ${{{{ github.event.pull_request.title }}}}"
        for line in ('echo "$TITLE" >> $BODY', 'echo "$TITLE" >> "$BODY"', 'echo x > ${BODY}.txt', 'echo x >> *.log'):
            with self.subTest(line=line):
                script = DD + "\n" + line + "\n" + FirstReviewTest.BLOCK
                self.assertNotEqual(severities(workflow(script, on="pull_request_target", env=env)), [], script)

    def test_literal_targets_still_hold(self):
        script = DD + '\necho "saving" >&2\necho "x" >> notes.txt\necho "y" > /dev/null\n' + FirstReviewTest.BLOCK
        self.assertEqual(severities(workflow(script, on="pull_request_target")), [])
