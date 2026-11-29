"""Flagship slice 2d.43, from #461: what makes a script opaque to OBAAF-GHA-028, read as bash runs it.

D-154 says OBAAF-GHA-028 vouches for nothing in a script that turns tracing on ("`set -x` in any of its forms"), sets a
trap or defines an alias. The checker read those in the raw text, so a quote or a backslash inside the name or the
option got past it: `set -"x"`, `set "-x"`, `tr''ap`, `en''able`. Tracing prints every command bash runs, with its
words expanded, to stderr; so does a DEBUG trap what it likes. Where a redirected group sends stderr to GITHUB_ENV,
an outsider's text with a line break in it then sets any variable for the later steps. Each case below was run in
bash 5.2.21 first, and wrote the text's second line to the file as a line of its own.

The same review of the group found commands it took to print nothing though they run code whose output goes where the
group's does: a command or process substitution in an assignment, a loop's list, a `case` word or a redirection.
"""

import itertools
import random
import shutil
import subprocess
import time
import unittest

from helpers import TempDir

from obaaf import checker
from obaaf.checker import agent_flags, rules

BODY = "${{ github.event.pull_request.body }}"
UNREAD = [("medium", "unresolved")]
# A group whose stderr goes to GITHUB_ENV, and whose commands print nothing unless tracing is on.
GROUP = '{ T="$BODY"; echo A=1; } >> "$GITHUB_ENV" 2>&1'


def check(text):
    with TempDir() as tmp:
        root = tmp / "repo"
        (root / ".github" / "workflows").mkdir(parents=True)
        (root / ".github" / "CODEOWNERS").write_text("* @example/maintainers\n", encoding="utf-8")
        (root / ".github" / "workflows" / "wf.yml").write_text(text, encoding="utf-8")
        return checker.check(root)


def job(script, env=f"BODY: {BODY}", shell=""):
    lines = "".join(f"          {line}\n" for line in script.splitlines())
    env_block = "".join(f"          {pair}\n" for pair in env.splitlines() if pair)
    step = "      - name: Save\n" + (f"        env:\n{env_block}" if env_block else "")
    step += (f"        shell: {shell}\n" if shell else "") + f"        run: |\n{lines}"
    return ("on: pull_request_target\npermissions:\n  contents: read\njobs:\n  label:\n    runs-on: ubuntu-latest\n"
            f"    steps:\n{step}      - name: Use it\n        run: echo done\n")


def outcome(script, **kwargs):
    return [(f.severity, f.kind) for f in check(job(script, **kwargs)).findings if f.rule == "OBAAF-GHA-028"]


def opaque(line):
    """`_opaque_command` for the first command of `line`."""
    commands, problem = agent_flags.lex(line)
    assert not problem, problem
    name, at = rules._command_name(commands[0].words)
    return rules._opaque_command(commands[0].words, at)


class TracingTest(unittest.TestCase):
    def test_the_issue(self):
        """#461's three forms, and the others bash reads as `set -x`; each gave no finding on `523a635`."""
        for line in ('set -"x"', 'set "-x"', "set -'x'", 'set -o x"trace"', 'set -{x,e}', 'set -[x]', '"s"et -x',
                     's\\et -x', 'time set -"x"', '! set -"x"', 'command -p set -"x"', 'builtin -- set "-x"',
                     'shopt -s -o xtrace', 'shopt -os xtrace', 'shopt -o -s -- xtrace', 'sh""opt -so xtrace',
                     'F=-x; set $F', 'set -o "$O"', 'S=set; $S -x', 'set -o -x', 'set +o -x', 'set + -x',
                     'set -oe -x', 'set -oo -x xtrace'):
            with self.subTest(line=line):
                self.assertEqual(outcome(line + "\n" + GROUP), UNREAD)

    def test_the_forms_the_raw_text_already_read(self):
        for line in ("set -x", "set -euxo pipefail", "set -o xtrace", "set -oe xtrace", "set -ox pipefail",
                     "set -oo pipefail xtrace", "builtin set -x", "command set -x", "\\set -x"):
            with self.subTest(line=line):
                self.assertEqual(outcome(line + "\n" + GROUP), UNREAD)

    def test_no_tracing_no_finding(self):
        # (`set +o xtrace` and `set -- -x` keep the raw text's reading, which reports them, as before.)
        for line in ("set -euo pipefail", "set -e", "set +x", 'set -o +x', "shopt -s nullglob",
                     "shopt -o xtrace", "shopt -u -o xtrace", "command -v set >/dev/null", 'grep -c "set" "-x" f || :',
                     'echo set -"x"', 'X=$(set -"x"; true)', 'cat <(set -"x"; : "$BODY") >/dev/null',
                     '"$GITHUB_WORKSPACE/tools/run.sh" -x', "$TOOL --version"):
            with self.subTest(line=line):
                self.assertEqual(outcome(line + "\n" + GROUP), [])

    def test_the_shell_option_in_quotes(self):
        """The runner hands `shell:`'s words to the program as a command line; double quotes come out (ci.yml's
        `shell-quote-premise`), and single quotes are taken out too, the wider reading."""
        for shell in ('bash -"x" {0}', 'bash "-x" {0}', "bash -'x' {0}", 'bash -o "xtrace" {0}',
                      'bash -o x"trace" {0}', "bash -x {0}"):
            with self.subTest(shell=shell):
                self.assertEqual(outcome(GROUP, shell=shell), UNREAD)
        self.assertEqual(outcome(GROUP, shell="bash -e {0}"), [])
        self.assertEqual(outcome(GROUP), [])

    def test_tracing_with_nothing_else_in_the_group(self):
        """A group of assignments only (or of quiet builtins) printed nothing as the checker read it, under tracing too:
        `set -x` (written plainly) let `{ T="$BODY"; } 2>> "$GITHUB_ENV"` through on `523a635`."""
        for script in ('set -x\n{ T="$BODY"; } 2>> "$GITHUB_ENV"', 'set -x\n{ T="$BODY"; true; } 2>> "$GITHUB_ENV"',
                       'set -x\n{ for x in "$BODY"; do :; done; } 2>> "$GITHUB_ENV"',
                       'set -x\nfor x in "$BODY"; do :; done 2>> "$GITHUB_ENV"'):
            with self.subTest(script=script):
                self.assertEqual(outcome(script), UNREAD)

    def test_a_written_finding_stays_high_in_an_opaque_script(self):
        self.assertEqual(outcome('set -"x"\n{ echo "B=$BODY"; } >> "$GITHUB_ENV"'), [("high", "")])


class ReaderTest(unittest.TestCase):
    def test_set_reads_options_as_bash_does(self):
        on = ['set -x', 'set -vx', 'set -e -x', 'set -oe xtrace', 'set -oo pipefail xtrace', 'set -o -x',
              'set +o -x', 'set + -x', 'set -xo', 'set -ox nounset', 'set -o pipefail -x', 'set -o ""  -x']
        off = ['set', 'set -e', 'set +x', 'set -- -x', 'set - -x', 'set a -x', 'set "" -x', 'set -o pipefail xtrace',
               'set +o xtrace', 'set -o +x', 'set -o -- -x', 'set +ox xtrace', 'set -e -- -x', 'set -o nounset xtrace']
        for line in on:
            with self.subTest(line=line):
                self.assertTrue(opaque(line))
        for line in off:
            with self.subTest(line=line):
                self.assertFalse(opaque(line))

    def test_shopt(self):
        for line in ("shopt -s -o xtrace", "shopt -so xtrace", "shopt -o -s xtrace", "shopt -s expand_aliases",
                     "shopt -s -- expand_aliases", 'shopt -s "$OPT"'):
            with self.subTest(line=line):
                self.assertTrue(opaque(line))
        for line in ("shopt -s extglob", "shopt -o xtrace", "shopt -u -o xtrace", "shopt -s xtrace", "shopt -q xtrace",
                     "shopt -os expand_aliases", "shopt"):
            with self.subTest(line=line):
                self.assertFalse(opaque(line))

    def test_the_builtins_by_the_name_bash_runs(self):
        for line in ("tr''ap 'printenv BODY >&2' DEBUG", '"tr"ap x DEBUG', "t\\rap x ERR", "builtin trap x DEBUG",
                     "en''able -f ./x.so echo", "command enable -n echo", "al''ias echo=printenv", "builtin eval x",
                     "command source ./x", "builtin declare -n R=BODY", 'command declare "$N=x"', "builtin unset X"):
            with self.subTest(line=line):
                self.assertTrue(opaque(line))
        for line in ("./trap x", "tools/set -x", "command -v trap", "command -V enable", "echo trap", "declare X=1",
                     "eval x", "builtin echo A=1", "time make -j4"):
            with self.subTest(line=line):
                # `eval` and a plain `declare` are the main loop's (`_RENAMERS`, `_DECLARERS`), as before.
                self.assertFalse(opaque(line))

    @unittest.skipUnless(shutil.which("bash"), "needs bash")
    def test_no_form_bash_traces_is_read_as_off(self):
        """Generated `set` lines, each run in bash: where bash turns tracing on, the reader must too. The reader may
        read a line as tracing that bash does not (one that turns it on and then off), the wider reading."""
        words = ["-x", "+x", "-o", "+o", "xtrace", "pipefail", "-e", "-oo", "-ox", "-xo", "-oe", "+ox", "--", "-", "+",
                 "a", '-"x"', "-'x'", "-v", "''", "x\"trace\"", "-euo"]
        lines = ["set " + " ".join(combo) for n in (1, 2, 3) for combo in itertools.product(words, repeat=n)]
        random.Random(461).shuffle(lines)
        lines = lines[:300]
        tail = " >/dev/null\ncase $- in *x*) echo T;; esac"
        got = [subprocess.run(["bash", "--norc", "--noprofile", "-c", line + tail], capture_output=True, text=True,
                              timeout=10, stdin=subprocess.DEVNULL).stdout.strip() for line in lines]
        self.assertGreater(got.count("T"), 50)      # the probe sees tracing where bash turns it on
        missed = [line for line, traced in zip(lines, got) if traced == "T" and not opaque(line)]
        self.assertEqual(missed, [])


class RunsCodeTest(unittest.TestCase):
    """Commands inside a group redirected to GITHUB_ENV that print nothing themselves but run code: each wrote the
    text to the file in bash, and each gave no finding on `523a635`."""

    def test_not_silent(self):
        for script in ('{ X=$(printenv BODY >&2); echo A=1; } 2>> "$GITHUB_ENV"',
                       '{ X=`printenv BODY >&2`; echo A=1; } 2>> "$GITHUB_ENV"',
                       '{ for x in $(printenv BODY >&2); do :; done; } 2>> "$GITHUB_ENV"',
                       'for x in $(printenv BODY >&2); do :; done 2>> "$GITHUB_ENV"',
                       '{ case $(printenv BODY >&2) in *) ;; esac; } 2>> "$GITHUB_ENV"',
                       '{ if X=$(printenv BODY >&2); then :; fi; } 2>> "$GITHUB_ENV"',
                       'while X=$(printenv BODY >&2); do break; done 2>> "$GITHUB_ENV"',
                       '{ X=<(printenv BODY >&2); } 2>> "$GITHUB_ENV"',
                       '{ read -r x < <(printenv BODY >&2); } 2>> "$GITHUB_ENV"',
                       '{ echo A=1 > >(printenv BODY >&2); } 2>> "$GITHUB_ENV"',
                       '{ N=$((a[$(printenv BODY >&2)])); } 2>> "$GITHUB_ENV"',
                       '{ :; } 2>> "$GITHUB_ENV" < <(printenv BODY >&2)',
                       '{ X=$(set -"x"; : "$BODY"); echo A=1; } >> "$GITHUB_ENV" 2>&1',
                       'S=tr; S+=ap; { X=$($S "printenv BODY >&2" DEBUG; :); } 2>> "$GITHUB_ENV"'):
            with self.subTest(script=script):
                self.assertEqual(outcome(script), UNREAD)

    def test_what_runs_no_code_stays_clean(self):
        for script in ('{ T="$BODY"; N=$((1 + 2)); echo A=1; } >> "$GITHUB_ENV"',
                       '{ for x in a b; do echo "A=$x"; done; } >> "$GITHUB_ENV"',
                       '{ case "$BODY" in *) echo A=1 ;; esac; } >> "$GITHUB_ENV"',
                       "{ : <<'EOT'\n$(printenv BODY >&2)\nEOT\necho A=1; } 2>> \"$GITHUB_ENV\"",
                       'X=$(printenv BODY)\n{ echo A=1; } >> "$GITHUB_ENV"'):
            with self.subTest(script=script):
                self.assertEqual(outcome(script), [])


class ReviewTest(unittest.TestCase):
    """The first review of slice 2d.43 (`734d9e8`), each case run in bash 5.2.21 first: bash wrote the text's second
    line into the file as a line of its own, and the checker gave no finding, on `734d9e8` and on `523a635` alike."""

    def test_a_name_behind_an_expansion_or_a_keyword(self):
        for line in ('$NOPE set -"x"', '"$@" set -"x"', '${NOPE} set -"x"', '$NOPE $NOPE set -"x"',
                     '$NOPE shopt -os xtrace', "$NOPE trap 'printenv BODY >&2' DEBUG", "$NOPE s''et -x",
                     "\"$NOPE\"tr''ap 'printenv BODY >&2' DEBUG", "${NOPE:-}t\\rap 'printenv BODY >&2' DEBUG",
                     'time ! set -"x"', 'time -p ! set -"x"', 'time { set -"x"; }', 'time -p { set -"x"; }',
                     'time if set -"x"; then :; fi', 'time while set -"x"; do break; done', '{set,-x}', '{set,"-x"}'):
            with self.subTest(line=line):
                self.assertEqual(outcome(line + "\n" + GROUP), UNREAD)

    def test_a_substitution_inside_another_expansion(self):
        for script in ('echo "A=${HOME:+$(printenv BODY)}" >> "$GITHUB_ENV"',
                       'X=1\necho "A=${X:+$(printenv BODY)}" >> "$GITHUB_ENV"',
                       'echo "A=${HOME:+`printenv BODY`}" >> "$GITHUB_ENV"',
                       'cat <<< "${HOME:+$(printenv BODY)}" >> "$GITHUB_ENV"',
                       '{ T=${X:-$(printenv BODY >&2)}; } 2>> "$GITHUB_ENV"',
                       '{ : "${X:=$(printenv BODY >&2)}"; } 2>> "$GITHUB_ENV"',
                       '{ for x in ${HOME:+$(printenv BODY >&2)}; do :; done; } 2>> "$GITHUB_ENV"',
                       '{ :; } 2>> "$GITHUB_ENV" <<< "${HOME:+$(printenv BODY >&2)}"'):
            with self.subTest(script=script):
                self.assertEqual(outcome(script), UNREAD)

    def test_arithmetic_and_errors_that_print_the_text(self):
        for script in ('{ T=$((BODY)); } 2>> "$GITHUB_ENV"', '{ echo $((BODY)); } 2>> "$GITHUB_ENV"',
                       '{ [[ BODY -eq 1 ]]; } 2>> "$GITHUB_ENV"', 'T=1; { echo "${T:BODY}"; } 2>> "$GITHUB_ENV"',
                       'T=1; { echo "${T[BODY]}"; } 2>> "$GITHUB_ENV"', '{ T[$BODY]=1; } 2>> "$GITHUB_ENV"',
                       '{ X=$[BODY]; } 2>> "$GITHUB_ENV"', 'declare -i T\n{ T=$BODY; } 2>> "$GITHUB_ENV"',
                       '{ T=${!BODY}; } 2>> "$GITHUB_ENV"', '{ T="${X?"$BODY"}"; } 2>> "$GITHUB_ENV"'):
            with self.subTest(script=script):
                self.assertEqual(outcome(script), UNREAD)

    def test_aliases_and_commands_put_elsewhere(self):
        for script in ('set -o posix\nBASH_ALIASES[echo]="printenv BODY >&2; echo"\n{ echo A=1; } >> "$GITHUB_ENV" 2>&1',
                       'POSIXLY_CORRECT=1\nBASH_ALIASES[echo]="printenv BODY >&2; echo"\n{ echo A=1; } >> "$GITHUB_ENV"',
                       "declare BASH_A''LIASES[echo]=x\n{ echo A=1; } >> \"$GITHUB_ENV\"",
                       "hash -p /usr/bin/printenv cat\ncat >> \"$GITHUB_ENV\" <<'EOT'\nA=1\nEOT",
                       "BASH_CMDS[cat]=/usr/bin/printenv\ncat >> \"$GITHUB_ENV\" <<'EOT'\nA=1\nEOT"):
            with self.subTest(script=script):
                self.assertEqual(outcome(script), UNREAD)

    def test_quiet_expansions_stay_clean(self):
        for script in ('echo "SHA=${GITHUB_SHA::7}" >> "$GITHUB_ENV"', 'echo "T=${GITHUB_REF#refs/tags/}" >> "$GITHUB_ENV"',
                       '{ X="${GITHUB_REF##*/}"; echo "B=$X"; } >> "$GITHUB_ENV"', 'echo "A=${HOME:-/x}" >> "$GITHUB_ENV"',
                       '{ N=$((1 + 2)); echo "N=$N"; } >> "$GITHUB_ENV"', '[[ -n "$HOME" ]]\n' + GROUP):
            with self.subTest(script=script):
                self.assertEqual(outcome(script), [])


class SecondReviewTest(unittest.TestCase):
    """The second review (`b5963db`), each case run in bash 5.2.21 first: bash wrote the text's second line into the
    file, and the checker gave no finding, on `b5963db` and on `523a635` alike."""

    E = ' 2>> "$GITHUB_ENV"'

    def test_braces_and_names_the_lexer_does_not_mark(self):
        for script in ("t{r..r}ap 'printenv BODY >&2' DEBUG\n" + GROUP, "e{v..v}al 'set -\"x\"'\n" + GROUP,
                       "h{a..a}sh -p /usr/bin/printenv cat\ncat >> \"$GITHUB_ENV\" <<'EOT'\nA=1\nEOT",
                       "de{c..c}lare -i T\n{ T=$BODY; }" + self.E, "{tr''ap,'printenv BODY >&2'} DEBUG\n" + GROUP,
                       "{set,-x,' '}\n" + GROUP, "$NOPE eval 'set -\"x\"'\n" + GROUP, "\"$NOPE\"eval 'set -\"x\"'\n" + GROUP,
                       "$NOPE declare -i T\n{ T=$BODY; }" + self.E, "\"$NOPE\"declare -i T\n{ T=$BODY; }" + self.E,
                       "shopt -s nullglob\nno[n]e set -\"x\"\n" + GROUP,
                       'set -o posix\nN=BASH_; N+=ALIASES\nread -r "$N[echo]" <<< "printenv BODY >&2; echo"\n'
                       '{ echo A=1; } >> "$GITHUB_ENV" 2>&1',
                       'command -p -p -p -p -p -p -p -p -p -p set -"x"\n' + GROUP,
                       'time ! ! ! ! ! ! ! ! ! ! set -"x"\n' + GROUP):
            with self.subTest(script=script):
                self.assertEqual(outcome(script), UNREAD)

    def test_parts_that_are_not_quiet_text(self):
        for script in ('{ : "${!BODY}"; }', 'T=1; { : "${T:BODY}"; }', 'T=1; { [ -n "${T:BODY}" ]; }',
                       'T=1; { [[ -n ${T:BODY} ]]; }', 'T=1; { read -r v <<< "${T:BODY}"; }', '{ true "${A[BODY]}"; }',
                       'A=(1 2); { echo "${A[@]:BODY}"; }', 'A=(1 2); { echo "${A[0]:BODY}"; }',
                       '{ T=${A[0]?$BODY}; }', '{ T=${X:-${Y?$BODY}}; }', 'T=1; { echo "A=${X:-${T:BODY}}"; }',
                       '{ T=$(( (1)+BODY )); }', '{ echo $(( (1)+BODY )); }', '{ ((T=BODY)); }',
                       '{ for ((i=BODY;;)); do break; done; }', '{ [[ -v A[BODY] ]]; }', "{ [ -v 'A[BODY]' ]; }",
                       'T=1\n{ cat <<EOT\n${T:BODY}\nEOT\n}', '{ : <<EOT\n${!BODY}\nEOT\n}',
                       '{ cat <<EOT\n$[BODY]\nEOT\n}'):
            with self.subTest(script=script):
                self.assertEqual(outcome(script + self.E), UNREAD)

    def test_the_runners_numbers(self):
        """Arithmetic may name the runner's own numbers, where nothing in the step sets them."""
        for script in ('echo "BUILD=$((GITHUB_RUN_NUMBER + 100))" >> "$GITHUB_ENV"',
                       '{ N=$((GITHUB_RUN_NUMBER % 2)); echo "N=$N"; } >> "$GITHUB_ENV"',
                       '{ [[ 2 -gt 1 ]] && echo A=1; } >> "$GITHUB_ENV"'):
            with self.subTest(script=script):
                self.assertEqual(outcome(script), [])
        self.assertEqual(outcome('GITHUB_RUN_NUMBER=BODY\n{ N=$((GITHUB_RUN_NUMBER)); }' + self.E), UNREAD)


class ThirdReviewTest(unittest.TestCase):
    """The third review (`bde0237`), each case run in bash 5.2.21 first: bash wrote the text's second line into the
    file, and the checker gave no finding, on `bde0237` and on `523a635` alike."""

    E = ' 2>> "$GITHUB_ENV"'

    def test_not_silent(self):
        for script in ("{t..t}{r..r}ap 'printenv BODY >&2' DEBUG\n" + GROUP, "t{r..r}{a..a}p 'printenv BODY >&2' DEBUG\n" + GROUP,
                       "{{t..t}rap,} 'printenv BODY >&2' DEBUG\n" + GROUP, '{,} set -"x"\n' + GROUP,
                       "{,,} s''et -x\n" + GROUP, 'cat >> "$GITHUB_ENV" 2>&1 <<< "$((BODY))"',
                       'cat >> "$GITHUB_ENV" 2>&1 <<< "$[BODY]"', '{ read -r v <<< "$((BODY))"; }' + self.E,
                       '{ :; } 2>> "$GITHUB_ENV" <<< "$((BODY))"', 'set -- "$BODY"\n{ T=$(( $1 )); }' + self.E,
                       'set -- "$BODY"\n{ T=$(( $@ )); }' + self.E, '{ (\\\n(T=BODY)); }' + self.E,
                       '{ for (\\\n(i=BODY;;)); do break; done; }' + self.E, "{ read -r 'A[BODY]' <<< x; }" + self.E,
                       "{ mapfile -t -C 'printenv BODY >&2 #' -c 1 L <<< x; }" + self.E,
                       '{ T=${X?"}$BODY"}; }' + self.E, '{ T=${X:?"}$BODY"}; }' + self.E,
                       '{ for i in ${X?"}$BODY"}; do :; done; }' + self.E):
            with self.subTest(script=script):
                self.assertEqual(outcome(script), UNREAD)

    def test_the_fourth_reviews_cases(self):
        """The fourth review (`6cd0660`): the same, on `6cd0660` and on `523a635` alike."""
        alias = 'set -o posix\nN=BASH_; N+=ALIASES\n'
        for script in ('set -- "$BODY"\n{ T=$(( ${1} )); }' + self.E, 'set -- "$BODY"\n{ T=$(( ${@} )); }' + self.E,
                       '{ T=${X?"\n$BODY"}; }' + self.E, '{ for i in ${X:?"\n$BODY"}; do :; done; }' + self.E,
                       "{set,-x,'}'}\n" + GROUP, "{set,-x,\\}}\n" + GROUP,
                       "{tr''ap,'printenv BODY >&2 #}'} DEBUG\n" + GROUP,
                       alias + 'builtin read -r "$N[echo]" <<< "printenv BODY >&2; echo"\n' + GROUP,
                       alias + 'command read -r "$N[echo]" <<< "printenv BODY >&2; echo"\n' + GROUP,
                       alias + '$NOPE read -r "$N[echo]" <<< "printenv BODY >&2; echo"\n' + GROUP,
                       alias + 'builtin printf -v "$N[echo]" %s "printenv BODY >&2; echo"\n' + GROUP,
                       'builtin printf -v SAFE %s "$BODY"\necho "A=$SAFE" >> "$GITHUB_ENV"'):
            with self.subTest(script=script):
                self.assertEqual(outcome(script, env=f"BODY: {BODY}\nSAFE: fixed"), UNREAD)

    def test_the_fifth_reviews_cases(self):
        """The fifth review (`68be818`): a brace name with a `/` in one of its words; on `523a635` too."""
        for script in ("{source,/dev/stdin} <<< 'set -\"x\"'\n" + GROUP, "{.,/dev/stdin} <<< 'set -\"x\"'\n" + GROUP,
                       "{set,-x,/}\n" + GROUP):
            with self.subTest(script=script):
                self.assertEqual(outcome(script), UNREAD)
        for line in ('/no*/x set -"x"', './no[n]e set -"x"', "./no[n]e tr''ap 'printenv BODY >&2' DEBUG", "{set,-x,*}",
                     "{tr''ap,'printenv BODY >&2 #'*} DEBUG", "{ev''al,'set -\"x\" #'*}",
                     ": > tr''ap\ntra[p] 'printenv BODY >&2' DEBUG", ": > ev''al\ne[v]al 'set -\"x\"'"):
            with self.subTest(line=line):
                self.assertEqual(outcome("shopt -s nullglob\n" + line + "\n" + GROUP), UNREAD)
        self.assertEqual(outcome('echo "N=$(( ${#GITHUB_SHA} + 1 ))" >> "$GITHUB_ENV"'), [])
        self.assertEqual(outcome('{./a,./b} x\n' + GROUP), [])

    def test_ordinary_scripts_stay_clean(self):
        for script in ('i=0; ((i++))', 'i=0; while (( i < 2 )); do i=$((i+1)); done', 'for ((i=0; i<2; i++)); do :; done',
                       '# retry ((up to 3 times))', 'read -r -p "$PROMPT" ans < /dev/null || true',
                       'while getopts "$OPTS" o; do :; done', 'mapfile -t -d "$D" L < /dev/null',
                       'if (( GITHUB_RUN_ATTEMPT > 1 )); then :; fi'):
            with self.subTest(script=script):
                self.assertEqual(outcome(script + '\necho "A=1" >> "$GITHUB_ENV"'), [])

    def test_linear(self):
        started = time.monotonic()
        rules._runner_file_writes('echo "' + "((1))" * 50000 + '"\n' + GROUP, frozenset({"BODY"}))
        rules._runner_file_writes("cat <<EOT\n" + "((1))\n" * 50000 + "EOT\n" + GROUP, frozenset({"BODY"}))
        self.assertEqual(rules._brace_words("{" + "a," * 20000), ["{" + "a," * 20000])   # unclosed: no brace
        self.assertLess(time.monotonic() - started, 10)


class LooseWordsTest(unittest.TestCase):
    def test_a_quoted_shopt_or_ifs_keeps_the_line_unvouched(self):
        """2d.41's line is vouched for only where the script names none of `IFS`, `shopt`, `extglob` and `GLOBIGNORE`;
        the words are read as bash makes them too. On `523a635` `_runner_file_writes` gave "set" for each (the rule
        kept its finding for another reason)."""
        for before in ("sh''opt -s ext''glob", "declare I''FS=x", "read -r I''FS <<< x", "GLOB''IGNORE=x; :"):
            script = before + "\necho ZQ=$HEAD_REF >> $GITHUB_ENV"
            with self.subTest(before=before):
                found = rules._runner_file_writes(script, frozenset({"HEAD_REF"}), single_line=frozenset({"HEAD_REF"}),
                                                  loose=False)
                self.assertEqual(found.state, "written")
        found = rules._runner_file_writes("echo ZQ=$HEAD_REF >> $GITHUB_ENV", frozenset({"HEAD_REF"}),
                                          single_line=frozenset({"HEAD_REF"}), loose=False)
        self.assertEqual(found.state, "set")


class CostTest(unittest.TestCase):
    def test_linear(self):
        """The reading is one pass over the commands: a script of 20,000 quoted `set` and `shopt` lines, and a long
        quoted word (which made the first attempt's squeezed search quadratic, #461), read in about a second."""
        lines = "\n".join(["set -e -u -o pipefail +x", "shopt -s nullglob", 'echo "set -x"'] * 6700) + "\n" + GROUP
        started = time.monotonic()
        rules._runner_file_writes(lines, frozenset({"BODY"}))
        rules._runner_file_writes('echo "' + "a\\(\\)" * 15000 + '"\n' + GROUP, frozenset({"BODY"}))
        # Wrappers and empty expansions before a name are read at most `_NAME_READS` deep (the review: re-slicing the
        # words for each made 40,000 `builtin` words take ten seconds).
        rules._runner_file_writes("builtin " * 40000 + "set -e\n" + GROUP, frozenset({"BODY"}))
        rules._runner_file_writes("$N " * 40000 + "set -e\n" + GROUP, frozenset({"BODY"}))
        self.assertLess(time.monotonic() - started, 10)


if __name__ == "__main__":
    unittest.main()
