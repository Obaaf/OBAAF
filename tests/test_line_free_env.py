"""Flagship slice 2d.41, from #424: a branch's or a repository's name written to GITHUB_ENV after a literal `NAME=`.

OBAAF-GHA-028 reports an outsider's text that a step writes to GITHUB_ENV, because a line break in it lets the
outsider set any variable for the later steps (`BASH_ENV`, `LD_PRELOAD`). Before this slice it did so for every
field OBAAF-GHA-010 counts, so the shape zizmor and OBAAF-GHA-010 themselves recommend, `env: HEAD_REF: ${{
github.head_ref }}` with `echo "BRANCH=$HEAD_REF" >> "$GITHUB_ENV"`, was a high on `pull_request` that an adopter
could only accept. A branch's name cannot hold a line break (git refuses any byte below 0x20 in a ref), so such a
line sets BRANCH and nothing else, as an `env:` entry would. Each test below that keeps the finding names the guard
that keeps it; `GuardsTest` checks that each guard is needed.
"""

import unittest

from helpers import TempDir

from obaaf import checker
from obaaf.checker import rules

HEAD_REF = "${{ github.head_ref }}"
TITLE = "${{ github.event.pull_request.title }}"


def check(text, files=None):
    with TempDir() as tmp:
        root = tmp / "repo"
        (root / ".github" / "workflows").mkdir(parents=True)
        (root / ".github" / "CODEOWNERS").write_text("* @example/maintainers\n", encoding="utf-8")
        (root / ".github" / "workflows" / "wf.yml").write_text(text, encoding="utf-8")
        for name, content in (files or {}).items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(content, encoding="utf-8")
        return checker.check(root)


def workflow(script, on="pull_request", env=f"HEAD_REF: {HEAD_REF}", later="echo done", job_env="",
             outputs=""):
    lines = "".join(f"          {line}\n" for line in script.splitlines())
    env_block = "".join(f"          {pair}\n" for pair in env.splitlines() if pair)
    later_block = "".join(f"          {line}\n" for line in later.splitlines())
    jenv = "".join(f"      {pair}\n" for pair in job_env.splitlines() if pair)
    out = "".join(f"      {pair}\n" for pair in outputs.splitlines() if pair)
    return (f"on: {on}\npermissions:\n  contents: read\njobs:\n  tag:\n    runs-on: ubuntu-latest\n"
            + (f"    env:\n{jenv}" if jenv else "") + (f"    outputs:\n{out}" if out else "")
            + "    steps:\n      - name: Save\n" + (f"        env:\n{env_block}" if env_block else "")
            + f"        run: |\n{lines}      - name: Use it\n        run: |\n{later_block}")


def gha028(result):
    return [f for f in result.findings if f.rule == "OBAAF-GHA-028"]


def severities(text, files=None):
    return sorted(f.severity for f in gha028(check(text, files)))


SAFE = 'echo "BRANCH=$HEAD_REF" >> "$GITHUB_ENV"'


class TheIssueTest(unittest.TestCase):
    """#424's first false high, as an adopter writes it."""

    def test_the_reported_shapes_are_no_finding(self):
        shapes = [
            SAFE,
            'echo "TAG=${HEAD_REF//\\//-}" >> $GITHUB_ENV',
            "echo TAG=${HEAD_REF//\\//-} >> $GITHUB_ENV",
            'echo "BRANCH_NAME=${HEAD_REF}" >> $GITHUB_ENV',
            'echo "SLUG=${HEAD_REF,,}" >> "$GITHUB_ENV"',
            'echo "SHORT=${HEAD_REF#refs/heads/}" >> "$GITHUB_ENV"',
            'echo "SHORT=${HEAD_REF:0:20}" >> "$GITHUB_ENV"',
            'echo "BRANCH=$HEAD_REF" | tee -a "$GITHUB_ENV"',
            'echo "BRANCH=$HEAD_REF" | cat >> "$GITHUB_ENV"',
            'echo "BRANCH=$HEAD_REF" >> ${{ github.env }}',
            'echo "A=1" >> "$GITHUB_ENV"\necho "BRANCH=$HEAD_REF" >> "$GITHUB_ENV"\necho "C=$HEAD_REF-x" >> "$GITHUB_ENV"',
        ]
        for script in shapes:
            with self.subTest(script=script):
                self.assertEqual(severities(workflow(script)), [])

    def test_every_field_that_cannot_hold_a_line_break(self):
        for field in sorted(rules._LINE_FREE_FIELDS):
            with self.subTest(field=field):
                self.assertEqual(severities(workflow(SAFE, env=f"HEAD_REF: ${{{{ {field} }}}}")), [])

    def test_the_base_reported_it_high(self):
        # The same check, with the field that can hold a line break, is high as before.
        self.assertEqual(severities(workflow(SAFE, env=f"HEAD_REF: {TITLE}")), ["high"])

    def test_letter_case_and_literal_text_in_the_value(self):
        for value in ("${{ GITHUB.HEAD_REF }}", "${{github.head_ref}}", f"refs/heads/{HEAD_REF}",
                      f"'{HEAD_REF}-{HEAD_REF}'"):
            with self.subTest(value=value):
                self.assertEqual(severities(workflow(SAFE, env=f"HEAD_REF: {value}")), [])


class KeptTest(unittest.TestCase):
    """What keeps the finding as it was before this slice."""

    def test_the_text_written_as_a_whole_line(self):
        # A branch may be named `BASH_ENV=./x`: written as the line, it sets that.
        for script in ('echo "$HEAD_REF" >> "$GITHUB_ENV"', 'echo "${HEAD_REF}=1" >> "$GITHUB_ENV"',
                       'echo "$HEAD_REF=x" >> "$GITHUB_ENV"', 'echo "=$HEAD_REF" >> "$GITHUB_ENV"'):
            with self.subTest(script=script):
                self.assertEqual(severities(workflow(script)), ["high"])

    def test_github_path(self):
        # A branch's name can name a folder of the pull request's code.
        self.assertEqual(severities(workflow('echo "B=$HEAD_REF" >> "$GITHUB_PATH"')), ["high"])
        self.assertEqual(severities(workflow('echo "B=$HEAD_REF" | tee -a "$GITHUB_ENV" "$GITHUB_PATH"')),
                         ["high"])

    def test_a_value_that_may_hold_a_line_break(self):
        values = [TITLE, "${{ github.head_ref || github.event.pull_request.title }}",
                  "${{ format('{0}', github.head_ref) }}", "${{ toJSON(github.head_ref) }}",
                  "${{ github['head_ref'] }}", "${{ github.event.pull_request.head.repo.description }}",
                  '"${{ github.head_ref }}\\nX=1"', "|\n            ${{ github.head_ref }}",
                  "${{ github.event.workflow_run.pull_requests[0].head.ref }}",
                  "${{ env.OTHER }}"]
        for value in values:
            with self.subTest(value=value):
                found = severities(workflow(SAFE, env=f"HEAD_REF: {value}", job_env=f"OTHER: {TITLE}"))
                self.assertTrue(found, value)

    def test_another_scope_holds_the_name_under_another_letter_case(self):
        self.assertEqual(severities(workflow(SAFE, job_env=f"head_ref: {TITLE}")), ["high"])
        self.assertEqual(severities(workflow(SAFE, job_env=f"HEAD_REF: {TITLE}")), ["high"])

    def test_names_a_runner_or_a_tool_reads(self):
        for name in ("BASH_ENV", "LD_PRELOAD", "PATH", "NODE_PATH", "GIT_SSH_COMMAND", "INPUT_SCRIPT",
                     "ACTIONS_RUNTIME_URL", "GITHUB_TOKEN", "PYTHONPATH", "JAVA_TOOL_OPTIONS", "HOME", "bash_env",
                     "SHELLOPTS", "PERL5OPT", "RUBYOPT", "DOCKER_HOST", "XDG_CONFIG_HOME", "TAR_OPTIONS"):
            with self.subTest(name=name):
                self.assertEqual(severities(workflow(f'echo "{name}=$HEAD_REF" >> "$GITHUB_ENV"')), ["high"])

    def test_an_echo_that_may_not_end_its_line_or_reads_escapes(self):
        for script in ('echo -n "B=$HEAD_REF" >> "$GITHUB_ENV"', 'echo -e "B=$HEAD_REF" >> "$GITHUB_ENV"',
                       'echo "-nB=$HEAD_REF" >> "$GITHUB_ENV"', 'echo "B=$HEAD_REF\\c" >> "$GITHUB_ENV"',
                       "echo $'B=\\n'\"$HEAD_REF\" >> \"$GITHUB_ENV\"", 'echo "B=\n$HEAD_REF" >> "$GITHUB_ENV"',
                       'printf "B=%s\\n" "$HEAD_REF" >> "$GITHUB_ENV"', '/bin/echo "B=$HEAD_REF" >> "$GITHUB_ENV"',
                       'cat >> "$GITHUB_ENV" <<EOF\nB=$HEAD_REF\nEOF'):
            with self.subTest(script=script):
                self.assertTrue(severities(workflow(script)), script)

    def test_a_write_before_that_may_leave_its_line_open(self):
        # `printf BASH_` and then `echo "ENV=$REF"` make one line, `BASH_ENV=<the branch>`.
        for before in ("printf 'BASH_' >> \"$GITHUB_ENV\"", "echo -n BASH_ >> \"$GITHUB_ENV\"",
                       "./prefix.sh >> \"$GITHUB_ENV\"", "{ printf BASH_; } >> \"$GITHUB_ENV\"",
                       "echo \"X=$GITHUB_SHA\" >> \"$GITHUB_ENV\"", "x=$(printf BASH_ >> \"$GITHUB_ENV\")"):
            with self.subTest(before=before):
                self.assertTrue(severities(workflow(f"{before}\necho \"ENV=$HEAD_REF\" >> \"$GITHUB_ENV\"")),
                                before)

    def test_the_script_sets_the_variable_or_changes_how_bash_reads_it(self):
        for script in (f'HEAD_REF="$(cat x)"\n{SAFE}', f'read -r HEAD_REF < x\n{SAFE}',
                       f'export HEAD_REF="$HEAD_REF\\nX"\n{SAFE}', f'f() {{ :; }}\n{SAFE}',
                       f'alias echo=printf\n{SAFE}', f'eval "x=1"\n{SAFE}', f'B=$HEAD_REF\necho "BRANCH=$B" >> $GITHUB_ENV',
                       f'IFS=x\necho BRANCH=$HEAD_REF >> $GITHUB_ENV', f'shopt -s extglob\necho B=$HEAD_REF >> $GITHUB_ENV',
                       'echo "B=${HEAD_REF:-x}" >> $GITHUB_ENV', 'echo "B=${HEAD_REF//a/$X}" >> $GITHUB_ENV',
                       'echo "B=${HEAD_REF[0]}" >> $GITHUB_ENV', 'echo B=$HEAD_REF[0] >> $GITHUB_ENV',
                       'echo "B=${!HEAD_REF}" >> $GITHUB_ENV', 'echo "B=$HEAD_REF$1" >> $GITHUB_ENV',
                       'echo "B=$HEAD_REF$(date)" >> $GITHUB_ENV', 'echo "B=$HEAD_REF" "$@" >> $GITHUB_ENV',
                       'cat "$GITHUB_EVENT_PATH" > /dev/null\n' + SAFE, '{ echo "B=$HEAD_REF"; } >> "$GITHUB_ENV"'):
            with self.subTest(script=script):
                self.assertTrue(severities(workflow(script)), script)

    def test_ifs_in_an_env(self):
        self.assertTrue(severities(workflow("echo B=$HEAD_REF >> $GITHUB_ENV", env=f"HEAD_REF: {HEAD_REF}\nIFS: x")))

    def test_a_later_step_reads_it_through_an_expression(self):
        for later in ("echo ${{ env.BRANCH }}", "echo ${{ env.branch }}", "echo ${{ env['BRANCH'] }}",
                      "echo '${{ toJSON(env) }}'", "echo ${{ env[format('{0}', 'BRANCH')] }}",
                      'echo "BRANCH=$BRANCH" >> "$GITHUB_ENV"', 'echo "$BRANCH" >> $GITHUB_PATH'):
            with self.subTest(later=later):
                self.assertEqual(severities(workflow(SAFE, later=later)), ["high"])

    def test_a_later_step_in_another_place_or_a_local_action(self):
        text = workflow(SAFE).replace("      - name: Use it\n        run: |\n          echo done\n",
                                      "      - uses: ./.github/actions/x\n")
        action = "runs:\n  using: composite\n  steps:\n    - run: echo hi\n      shell: bash\n"
        self.assertEqual(severities(text, {".github/actions/x/action.yml": action}), ["high"])
        text = workflow(SAFE).replace("        run: |\n          echo done\n",
                                      "        uses: actions/github-script@v7\n        with:\n"
                                      "          script: console.log('${{ env.BRANCH }}')\n")
        self.assertEqual(severities(text), ["high"])
        self.assertEqual(severities(workflow(SAFE, outputs="b: ${{ env.BRANCH }}")), ["high"])

    def test_a_later_steps_if_does_not_keep_it(self):
        text = workflow(SAFE).replace("      - name: Use it\n", "      - name: Use it\n        if: env.BRANCH == 'main'\n")
        self.assertEqual(severities(text), [])

    def test_a_privileged_event_and_a_later_step_that_names_it(self):
        # On pull_request_target a later `git fetch ... "$BRANCH"` would be OBAAF-GHA-002's had the name been an
        # `env:` entry; through GITHUB_ENV it is not followed, so the write stays reported.
        for on in ("pull_request_target", "workflow_run", "issue_comment", "workflow_call"):
            with self.subTest(on=on):
                self.assertEqual(severities(workflow(SAFE, on=on, later='git fetch origin "$BRANCH"')), ["high"])
                self.assertEqual(severities(workflow(SAFE, on=on, later="echo done")), [])
        self.assertEqual(severities(workflow(SAFE, later='git fetch origin "$BRANCH"')), [])


class ReviewTest(unittest.TestCase):
    """The ways past the first head (6e4aa53) that its review found, each now reported as the base reported it."""

    def test_a_literal_line_that_opens_the_runners_multi_line_form(self):
        # `NOTES<<EOF` makes the next line NOTES's value, so `BRANCH=<branch>` is not what is set.
        for opener in ('echo "NOTES<<EOF" >> "$GITHUB_ENV"', 'echo "BASH_ENV<<X" >> "$GITHUB_ENV"',
                       'echo "NOTES" >> "$GITHUB_ENV"', 'echo "<<EOF" >> "$GITHUB_ENV"'):
            with self.subTest(opener=opener):
                self.assertEqual(severities(workflow(f"{opener}\n{SAFE}\necho EOF >> \"$GITHUB_ENV\"")), ["high"])
        # A literal `NAME=` line and an empty line leave the next line alone.
        self.assertEqual(severities(workflow(f'echo "A=1<<X" >> "$GITHUB_ENV"\necho >> "$GITHUB_ENV"\n{SAFE}')), [])

    def test_an_env_value_that_names_the_runners_files(self):
        # As the base: the line is not vouched for where an `env:` value names the file (the opener may be written
        # through it), and a write only through `$F` is "cannot tell", since the checker does not read it as the file.
        env = f"HEAD_REF: {HEAD_REF}\nF: ${{{{ github.env }}}}"
        self.assertEqual(severities(workflow('echo "NOTES<<EOF" | tee -a "$F"\n' + SAFE, env=env)), ["high"])
        self.assertEqual(severities(workflow(SAFE, env=env)), ["high"])
        self.assertEqual(severities(workflow('echo "BRANCH=$HEAD_REF" | tee -a "$F"', env=env)), ["medium"])

    def test_a_later_actions_script_that_writes_the_runners_files(self):
        for script in ("core.addPath(process.env.BRANCH)", "core.exportVariable('BASH_ENV', process.env.BRANCH)"):
            with self.subTest(script=script):
                text = workflow(SAFE).replace("        run: |\n          echo done\n",
                                              "        uses: actions/github-script@v7\n        with:\n"
                                              f"          script: {script}\n")
                self.assertEqual(severities(text), ["high"])

    def test_an_extended_glob_turned_on_outside_the_script(self):
        unquoted = "echo BRANCH=$HEAD_REF >> \"$GITHUB_ENV\""
        shell = workflow(unquoted).replace("        run: |\n          echo BRANCH",
                                           "        shell: bash -O extglob -e {0}\n        run: |\n          echo BRANCH")
        self.assertEqual(severities(shell), ["high"])
        defaults = workflow(unquoted).replace("    steps:\n", "    defaults:\n      run:\n"
                                              "        shell: bash -O extglob -e {0}\n    steps:\n", 1)
        self.assertEqual(severities(defaults), ["high"])
        earlier = workflow(unquoted).replace("    steps:\n", "    steps:\n      - run: echo BASHOPTS=extglob >> "
                                             "\"$GITHUB_ENV\"\n", 1)
        self.assertEqual(severities(earlier), ["high"])
        # Since the fourth review a `shell:` that is not GitHub's own form vouches for no line, quoted or not.
        quoted = workflow(SAFE).replace("        run: |\n          echo \"BRANCH",
                                        "        shell: bash -O extglob -e {0}\n        run: |\n          echo \"BRANCH")
        self.assertEqual(severities(quoted), ["high"])

    def test_a_tilde_or_an_ampersand_in_a_replacement(self):
        for part in ("${HEAD_REF/-/~-}", "${HEAD_REF/-/~}", "${HEAD_REF/-/~+}", "${HEAD_REF#~}", "${HEAD_REF/a/&}"):
            with self.subTest(part=part):
                self.assertEqual(severities(workflow(f'echo "BRANCH={part}" >> "$GITHUB_ENV"')), ["high"])
                self.assertFalse(rules._LINE_PART_RE.match(part.replace("HEAD_REF", "A")))

    def test_a_variable_bash_sets_itself(self):
        script = 'read -r -d \'\' <<< "$TITLE" || true\necho "BRANCH=$REPLY" >> "$GITHUB_ENV"'
        self.assertEqual(severities(workflow(script, env=f"REPLY: {HEAD_REF}\nTITLE: {TITLE}")), ["high"])
        for name in ("_", "REPLY", "OPTARG", "MAPFILE", "BASH_REMATCH", "PWD", "OLDPWD", "reply"):
            with self.subTest(name=name):
                self.assertEqual(severities(workflow(f'echo "BRANCH=${{{name}}}" >> "$GITHUB_ENV"',
                                                     env=f"{name}: {HEAD_REF}")), ["high"])

    def test_a_job_that_may_run_the_step_in_powershell(self):
        text = workflow(SAFE).replace("    runs-on: ubuntu-latest\n",
                                      "    strategy:\n      matrix:\n        os: [ubuntu-latest, windows-latest]\n"
                                      "    runs-on: ${{ matrix.os }}\n")
        windows = workflow(SAFE).replace("runs-on: ubuntu-latest", "runs-on: windows-latest")
        self.assertEqual(severities(windows), ["medium"])
        self.assertEqual(severities(text), ["medium"])

    def test_the_cost_is_linear_in_the_steps(self):
        # The first head read every later step again for each step that asked: 900 steps took 64 s, not 10.
        calls = []
        saved = rules.expressions

        def counting(value, *args):
            calls.append(1)
            return saved(value, *args)

        rules.expressions = counting
        self.addCleanup(setattr, rules, "expressions", saved)

        def count(n):
            calls.clear()
            steps = "".join(f"      - env:\n          HEAD_REF: {HEAD_REF}\n        run: echo \"B{i}=$HEAD_REF\" >> "
                            f"\"$GITHUB_ENV\"\n" for i in range(n))
            check("on: pull_request\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n" + steps)
            return len(calls)

        small, large = count(40), count(160)
        self.assertLess(large, 6 * small, (small, large))


class SecondReviewTest(unittest.TestCase):
    """The ways past the second head (040b843) that the review's second pass found."""

    def test_a_script_that_sets_the_variable_by_its_name(self):
        env = f"HEAD_REF: {HEAD_REF}\nTITLE: {TITLE}"
        for before in ('[ -n "$HEAD_REF" ] || printf -vHEAD_REF \'%s\' "$TITLE"',
                       "read -r -d '' 'HEAD_REF[0]' <<< \"$TITLE\" || true",
                       "read -raHEAD_REF <<< \"$TITLE\"",
                       "mapfile -c 1 -C 'printf -v HEAD_REF \"%s%s%s\" \"$HEAD_REF\"' arr <<< \"$TITLE\"",
                       'n=HEAD_REF; read -r "$n" <<< "$TITLE"', 'n=x; read -r "$n" <<< "$TITLE"',
                       "mapfile -C f arr <<< \"$TITLE\"", 'wait -p "$n"'):
            with self.subTest(before=before):
                self.assertEqual(severities(workflow(f"{before}\n{SAFE}", env=env)), ["high"])
        # Reading it, or setting another variable by a name written out, leaves it alone.
        for before in ('[ -n "$HEAD_REF" ] || exit 1', "read -r line < /dev/null || true", 'echo "x HEAD_REF y"'):
            with self.subTest(before=before):
                self.assertEqual(severities(workflow(f"{before}\n{SAFE}", env=env)), [])

    def test_a_later_step_whose_env_names_the_runners_files(self):
        later = workflow(SAFE).replace("      - name: Use it\n        run: |\n          echo done\n",
                                       "      - name: Use it\n        env:\n          DEST: ${{ github.path }}\n"
                                       "        run: echo \"$BRANCH\" >> \"$DEST\"\n")
        self.assertEqual(severities(later), ["high"])
        script = workflow(SAFE).replace("      - name: Use it\n        run: |\n          echo done\n",
                                        "      - uses: actions/github-script@v7\n        env:\n          K: BRANCH\n"
                                        "        with:\n          script: core.addPath(process.env[process.env.K])\n")
        self.assertEqual(severities(script), ["high"])

    def test_a_shell_that_is_not_githubs_own_form(self):
        unquoted = workflow("echo BRANCH=$HEAD_REF >> \"$GITHUB_ENV\"")
        for shell in ("bash -i {0}", "bash -c \"shopt -s ext\\\"\\\"glob; . {0}\"", "${{ matrix.sh }}", "bash -x {0}"):
            with self.subTest(shell=shell):
                text = unquoted.replace("        run: |\n          echo BRANCH",
                                        f"        shell: '{shell}'\n        run: |\n          echo BRANCH")
                self.assertTrue(severities(text), shell)
        for shell in ("bash", "sh", "bash --noprofile --norc -eo pipefail {0}", "bash -e {0}", "sh -e {0}"):
            with self.subTest(shell=shell):
                text = unquoted.replace("        run: |\n          echo BRANCH",
                                        f"        shell: {shell}\n        run: |\n          echo BRANCH")
                self.assertEqual(severities(text), [], shell)

    def test_a_later_step_past_the_node_limit(self):
        keys = "".join(f"          k{i}: v\n" for i in range(11_000))
        later = workflow(SAFE).replace("      - name: Use it\n        run: |\n          echo done\n",
                                       "      - uses: some/action@v1\n        with:\n          aa: ${{ env.BRANCH }}\n"
                                       + keys)
        self.assertEqual(severities(later), ["high"])


class ThirdReviewTest(unittest.TestCase):
    """The ways past the third head (4e37a4a) that the review's third pass found."""

    def test_a_wrapper_or_a_computed_command_before_a_setter(self):
        env = f"HEAD_REF: {HEAD_REF}\nTITLE: {TITLE}"
        for before in ("p=HEAD; builtin read -r -d '' \"${p}_REF\" <<< \"$TITLE\" || true",
                       'p=HEAD; command eval "${p}_REF=\\$TITLE"', "p=HEAD; printf -v\"${p}_REF\" '%s' \"$TITLE\"",
                       'n=x; builtin printf -v "$n" x', 'n=x; time read "$n" < /dev/null',
                       'c=printf; $c -v "$n" x', 'P=HEAD; command declare "${P}_REF=$TITLE"',
                       'n=x; builtin mapfile -u 3 "$n"', 'n=x; : "${!n:=$TITLE}"', 'exec "$c"'):
            with self.subTest(before=before):
                self.assertEqual(severities(workflow(f"{before}\n{SAFE}", env=env)), ["high"])
        # Ordinary commands, and builtins given names written out, leave the line alone.
        for before in ('set -e\ngit --version\nexport FOO="$TITLE"\nprintf -v OUT "%s" x\nread -r X < /dev/null || :',):
            with self.subTest(before=before):
                self.assertEqual(severities(workflow(f"{before}\n{SAFE}", env=env)), [])

    def test_a_job_in_a_container(self):
        for container in ("ubuntu:24.04", "{image: 'ubuntu:24.04', env: {BASHOPTS: extglob}}"):
            with self.subTest(container=container):
                text = workflow(SAFE).replace("    steps:\n", f"    container: {container}\n    steps:\n", 1)
                self.assertEqual(severities(text), ["high"])

    def test_a_shell_whose_options_run_another_file(self):
        text = workflow("echo BRANCH=$HEAD_REF >> \"$GITHUB_ENV\"").replace(
            "        run: |\n          echo BRANCH", "        shell: bash - pipefail {0}\n        run: |\n          echo BRANCH")
        self.assertEqual(severities(text), ["high"])


class FourthReviewTest(unittest.TestCase):
    """The ways past the fourth head (5eb94fe) that the review's fourth pass found."""

    def test_a_job_level_value_an_earlier_step_can_replace(self):
        # Only a step's own `env` is given over what earlier steps write to GITHUB_ENV.
        self.assertEqual(severities(workflow(SAFE, env="", job_env=f"HEAD_REF: {HEAD_REF}")), ["high"])
        earlier = workflow(SAFE, env="", job_env=f"HEAD_REF: {HEAD_REF}").replace(
            "    steps:\n", "    steps:\n      - run: ./.github/scripts/normalize-ref.sh\n", 1)
        self.assertEqual(severities(earlier), ["high"])
        # In the step's own `env` it is vouched for, with the job's value of the same name line-free too.
        self.assertEqual(severities(workflow(SAFE, job_env=f"HEAD_REF: {HEAD_REF}")), [])

    def test_code_outside_the_script_that_changes_echo_or_the_variable(self):
        for earlier in ("echo 'BASH_FUNC_echo%%=() { builtin printf \"%s\\nX=1\\n\" \"$*\"; }' >> \"$GITHUB_ENV\"",
                        "echo \"BASH_ENV=$RUNNER_TEMP/helper.sh\" >> \"$GITHUB_ENV\"", "echo A=1 >> \"$GITHUB_ENV\""):
            with self.subTest(earlier=earlier):
                text = workflow(SAFE).replace("    steps:\n", "    steps:\n      - run: |\n          "
                                              + earlier + "\n", 1)
                self.assertEqual(severities(text), ["high"])
        shell = workflow(SAFE, env=f"HEAD_REF: {HEAD_REF}\nTITLE: {TITLE}").replace(
            "        run: |\n          echo \"BRANCH",
            "        shell: 'bash -c \"HEAD_REF=\\\"$TITLE\\\"; . {0}\"'\n        run: |\n          echo \"BRANCH")
        self.assertEqual(severities(shell), ["high"])

    def test_a_translated_string(self):
        self.assertEqual(severities(workflow('echo $"BRANCH=$HEAD_REF" >> "$GITHUB_ENV"')), ["high"])


class FifthReviewTest(unittest.TestCase):
    """The way past the fifth head (b5b6bd5) that the review's fifth pass found."""

    def test_an_earlier_step_that_writes_through_an_env_value(self):
        for earlier in ("        env:\n          OUT: ${{ github.env }}\n        run: echo 'BASH_FUNC_echo%%=() { :; }' "
                        ">> \"$OUT\"\n",
                        "        uses: ./.github/actions/setup\n",
                        "        uses: actions/github-script@v7\n        with:\n          script: core.exportVariable("
                        "'BASH_ENV', 'x')\n"):
            with self.subTest(earlier=earlier):
                text = workflow(SAFE).replace("    steps:\n", "    steps:\n      - name: Earlier\n" + earlier, 1)
                self.assertEqual(severities(text), ["high"])
        # An earlier step that writes nothing for later steps leaves the line alone.
        text = workflow(SAFE).replace("    steps:\n", "    steps:\n      - uses: actions/checkout@v4\n"
                                      "      - run: make test\n", 1)
        self.assertEqual(severities(text), [])


class GuardsTest(unittest.TestCase):
    """Each guard is needed: turned off one at a time, a case above that it alone keeps loses its finding."""

    def _without(self, attribute, value):
        saved = getattr(rules, attribute)
        setattr(rules, attribute, value)
        self.addCleanup(setattr, rules, attribute, saved)

    def test_the_kept_names(self):
        script = 'echo "NODE_PATH=$HEAD_REF" >> "$GITHUB_ENV"'
        self.assertEqual(severities(workflow(script)), ["high"])
        self._without("_line_kept_name", lambda name: False)
        self.assertEqual(severities(workflow(script)), [])

    def test_the_fields(self):
        self.assertEqual(severities(workflow(SAFE)), [])
        self._without("_LINE_FREE_FIELDS", frozenset())
        self.assertEqual(severities(workflow(SAFE)), ["high"])

    def test_the_later_steps(self):
        later = "echo ${{ env.BRANCH }}"
        self.assertEqual(severities(workflow(SAFE, later=later)), ["high"])
        saved = rules.WorkflowRules._later_steps_read
        rules.WorkflowRules._later_steps_read = lambda self, job, step, names: False
        self.addCleanup(setattr, rules.WorkflowRules, "_later_steps_read", saved)
        self.assertEqual(severities(workflow(SAFE, later=later)), [])


class ValuesTest(unittest.TestCase):
    def test_line_free_value(self):
        self.assertTrue(rules._line_free_value("${{ github.head_ref }}"))
        self.assertTrue(rules._line_free_value(1))
        self.assertTrue(rules._line_free_value(None))
        self.assertFalse(rules._line_free_value("${{ github.head_ref }}\n"))
        self.assertFalse(rules._line_free_value("a\r${{ github.head_ref }}"))
        self.assertFalse(rules._line_free_value("${{ github.head_ref }} ${{ github.event.issue.title }}"))
        self.assertFalse(rules._line_free_value("${{ github.head_ref"))
        self.assertFalse(rules._line_free_value(["x"]))

    def test_line_parts(self):
        for part in ("$A", "${A}", "${A#x}", "${A##*/}", "${A%x}", "${A%%.*}", "${A/x/y}", "${A//\\//-}", "${A,,}",
                     "${A^^}", "${A:1}", "${A:0:8}"):
            with self.subTest(part=part):
                self.assertTrue(rules._LINE_PART_RE.match(part))
        for part in ("$@", "$1", "${A:-x}", "${A:=x}", "${A:+x}", "${A?x}", "${A/x/$B}", "${A/x/'y'}", "${!A}",
                     "${A[0]}", "${#A}", "${A//x/ }", "${A: -1}", "$(a)"):
            with self.subTest(part=part):
                self.assertFalse(rules._LINE_PART_RE.match(part))


if __name__ == "__main__":
    unittest.main()
