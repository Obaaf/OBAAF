"""Flagship slice 2d.46 (#466): an agent program's name among another command's arguments, in PowerShell and cmd.

Slice 2d.44 (D-170) changed how a bash or sh step is read: an agent program's name among the arguments of a command not
known to run them is read only for a warned option written after it, and not where it is the value of the option
before it. A step in another shell (`shell: pwsh`, `shell: powershell`, `shell: cmd`, or a `run` on a Windows runner,
whose default is pwsh) was still read the widest way, the program found anywhere in a command, so `python eval.py
--agent openhands --headless` was high there. Now such a step's commands are read word by word by `agent_code`'s
reader of those shells, which hands a command that is not the program to bash's reader of a command's words, and the
widest reading takes the program only where a command starts, as for bash. The workflows here are written for these
tests; none is copied from another project.
"""

import json
import unittest

from helpers import TempDir

from obaaf import checker

RULE = "OBAAF-GHA-026"
D = "--dangerously-skip-permissions"

# The places a script is read as PowerShell or cmd: (shell, runner).
PWSH_PLACES = [("pwsh", "ubuntu-latest"), ("powershell", "windows-latest"), (None, "windows-latest")]
CMD_PLACES = [("cmd", "windows-latest")]


def kinds_of(scripts, shell=None, runner="ubuntu-latest", env=None):
    """The OBAAF-GHA-026 kinds of each script, each the one step of its own workflow, read in one check."""
    with TempDir() as tmp:
        root = tmp / "repo"
        (root / ".github" / "workflows").mkdir(parents=True)
        (root / ".github" / "CODEOWNERS").write_text("* @example/maintainers\n", encoding="utf-8")
        for n, script in enumerate(scripts):
            extra = f"        shell: {shell}\n" if shell else ""
            job_env = f"    env: {json.dumps(env)}\n" if env else ""
            (root / ".github" / "workflows" / f"w{n}.yml").write_text(
                f"on: push\npermissions: {{contents: read}}\njobs:\n  a:\n    runs-on: {runner}\n{job_env}    steps:\n"
                f"      - name: step\n{extra}        run: {json.dumps(script)}\n", encoding="utf-8")
        result = checker.check(root)
        out = {n: set() for n in range(len(scripts))}
        for f in result.findings:
            if f.rule == RULE:
                out[int(f.path.rsplit("/", 1)[-1][1:-4])].add(f.kind)
        return [sorted(out[n]) for n in range(len(scripts))]


class Expect(unittest.TestCase):
    def expect(self, cases, places, env=None):
        for shell, runner in places:
            got = kinds_of([script for script, _want in cases], shell, runner, env)
            for (script, want), kinds in zip(cases, got):
                with self.subTest(script=script, shell=shell, runner=runner):
                    if want == "hit":
                        self.assertIn("command-option", kinds, script)
                    elif want == "cannot":
                        self.assertEqual(kinds, ["command-computed"], script)
                    elif want == "both":
                        self.assertEqual(kinds, ["command-computed", "command-option"], script)
                    else:
                        self.assertEqual(kinds, [], script)


class TheIssueTest(Expect):
    """#466's cases: each was a finding in a PowerShell or cmd step on `flagship` `171f0e8`."""

    def test_the_issues_cases_give_no_finding(self):
        cases = [
            ("python eval.py --agent openhands --headless", "none"),     # was high
            ("python eval.py --model qwen -y", "none"),                  # was high
            ("python bench.py --model gemini -y", "none"),               # was medium
        ]
        self.expect(cases, PWSH_PLACES + CMD_PLACES)

    def test_data_commands_are_data_there_too(self):
        # Each was high in PowerShell and cmd: the widest reading found the name anywhere in the command.
        cases = [
            (f"echo claude {D}", "none"),
            (f'git commit -m "claude {D}"', "none"),
            ("ollama run qwen -y", "none"),
            ("ollama pull qwen --insecure", "none"),
            ("npm install -g @anthropic-ai/claude-code", "none"),
        ]
        self.expect(cases, PWSH_PLACES + CMD_PLACES)


class TheSameAsBashTest(Expect):
    """Cases of `test_agent_name_argument` (D-170) written so that PowerShell reads them as bash does: each gives in
    PowerShell what it gives in bash, which is checked too."""

    CASES = [
        # #264's cases and the options of the other command.
        ("ollama run qwen $PROMPT", "none"),
        ("python eval.py --agent openhands $ARGS", "none"),
        ("python eval.py --provider copilot $ARGS", "none"),
        ("node index.js goose $X", "none"),
        ("python bench.py --model gemini $EXTRA", "none"),
        ("python eval.py -m gemini --yolo", "none"),
        ("npm run eval -- --agent claude $F", "none"),
        ("go run ./cmd/eval --agent claude $F", "none"),
        ("cargo run -- --agent claude $F", "none"),
        # Runners keep their reading.
        ("ssh host claude $F", "cannot"),
        ("ssh -t host claude $F", "cannot"),
        ("docker run img claude $F", "cannot"),
        ("docker compose run app claude $F", "cannot"),
        ("kubectl exec pod -- claude $F", "cannot"),
        ("cross-env A=1 claude $F", "cannot"),
        ("npx cross-env A=1 claude $F", "cannot"),
        ("op run -- claude $F", "cannot"),
        ("doppler run -- claude $F", "cannot"),
        ("aws-vault exec p -- claude $F", "cannot"),
        ("mise exec -- claude $F", "cannot"),
        ("conda run -n e claude $F", "cannot"),
        ("poetry run claude $F", "cannot"),
        ("uvx openhands $F", "cannot"),
        ("npm exec claude $F", "cannot"),
        ("wsl claude $F", "cannot"),
        ('ssh host "claude $F"', "cannot"),
        ('tmux new -d "claude $F"', "cannot"),
        # An option named for a command, and Python's `-m`.
        ("mywrap --exec claude $F", "cannot"),
        ("mywrap -c claude $F", "cannot"),
        ("python -m openhands $ARGS", "cannot"),
        ("python3 -m openhands --always-approve", "hit"),
        (f"mywrap --cmd claude {D}", "hit"),
        # A quoted command line given to any command is read again.
        (f"python eval.py --cmd 'claude {D} -p x'", "hit"),
        ('python eval.py --cmd "claude -p x $F"', "cannot"),
        # A warned option written after a positional name is kept; what D-170 no longer reads is not read.
        (f"mywrap claude {D} -p x", "hit"),
        (f"./run-agent.sh claude {D}", "hit"),
        (f"python eval.py claude {D}", "hit"),
        ("mywrap claude $F", "none"),
        ("./run-agent.sh claude $F", "none"),
        ("python eval.py claude $F", "none"),
        (f"python eval.py --tool claude {D}", "none"),
        (f"claude {D}", "hit"),
        ("claude $F", "cannot"),
        # An interpreter started by a runner reads its script's arguments as any other command.
        ("uv run python eval.py --agent openhands $ARGS", "none"),
        ("uv run python eval.py --model qwen -y", "none"),
        ("docker run img python eval.py --model qwen -y", "none"),
        ("op run -- python eval.py --agent openhands --headless", "none"),
        ("uv run claude $F", "cannot"),
        ("docker run img python -m openhands --headless", "hit"),
        ("mywrap python -m openhands --headless", "hit"),
        ("python -um openhands --headless", "hit"),
        ("node ./node_modules/.bin/claude $F", "cannot"),
        ("bun run claude $F", "cannot"),
        # An interpreter's name as an option's value starts nothing.
        ("docker run --rm --user node img claude $F", "cannot"),
        ("kubectl exec pod -c python -- claude $F", "cannot"),
        ("python bench.py --language python --model qwen -y", "none"),
        ("./run_eval.sh --runtime node --agent claude $F", "none"),
        # A script file a runner runs, a warned option that takes a value, and Ollama's own words.
        ("uv run eval.py --model qwen -y", "none"),
        ("ssh host ./eval.sh --model qwen -y", "none"),
        ("mywrap claude --permission-mode $MODE", "cannot"),
        (f"ollama launch claude --model gemma4:cloud --yes -- -p x {D}", "hit"),
        ("ollama launch claude --model qwen3.5 -- -p x $F", "cannot"),
        ("ollama launch claude --model qwen3.5", "none"),
        ("uv run --frozen python -m evals.run --model qwen -y", "none"),
        ("./node_modules/.bin/cross-env CI=1 claude $F", "cannot"),
        ("~/.local/bin/op run -- claude $F", "cannot"),
        ("bin/toolbox eval --agent claude $F", "none"),
    ]

    def test_bash_reads_them_so(self):
        self.expect(self.CASES, [(None, "ubuntu-latest")])

    def test_powershell_reads_them_as_bash_does(self):
        self.expect(self.CASES, PWSH_PLACES)

    def test_cmd_reads_them_as_bash_does(self):
        # cmd puts in `%NAME%`, and `$F` is text to it.
        cases = [(script.replace("$F", "%F%").replace("$ARGS", "%ARGS%").replace("$PROMPT", "%P%").replace(
            "$X", "%X%").replace("$EXTRA", "%E%").replace("$MODE", "%M%"), want) for script, want in self.CASES
            if "'" not in script and '"' not in script and "~" not in script]
        self.expect(cases, CMD_PLACES)


class WhatTheShellReadersStillReadTest(Expect):
    """What slices 2d.25 and 2d.27a read in PowerShell and cmd is read as before."""

    def test_powershell_forms(self):
        self.expect([
            (f"& claude {D}", "hit"),
            (f"claude.exe {D}", "hit"),
            (f"C:\\tools\\claude.exe {D}", "hit"),
            (f"& 'C:\\Program Files\\claude\\claude.exe' {D} -p x", "hit"),
            (f"$a = 'claude'; & $a {D}", "hit"),
            (f"$out = claude {D} -p x", "hit"),
            (f"Start-Process claude -ArgumentList '{D}'", "hit"),
            (f"Start-Process -Wait -FilePath claude.exe -ArgumentList '{D}','-p','x'", "hit"),
            (f"cmd /c claude {D}", "hit"),
            (f"pwsh -NoProfile -Command \"claude.exe {D} -p x\"", "hit"),
            (f"iex 'claude.exe {D} -p x'", "hit"),
            (f"if ($x) {{ claude {D} }}", "hit"),
            (f"Write-Output $(claude {D})", "hit"),
            (f"npx @anthropic-ai/claude-code {D}", "hit"),
            ("& $exe -p x; claude --version", "cannot"),
            ("claude @flags", "cannot"),
        ], PWSH_PLACES)

    def test_an_agent_named_through_env(self):
        self.expect([(f"& $env:AGENT {D} -p x", "hit"), ("& $env:AGENT -p x $flags", "cannot")],
                    PWSH_PLACES, env={"AGENT": "claude"})

    def test_cmd_forms(self):
        self.expect([
            (f"call claude {D}", "hit"),
            (f"@claude {D}", "hit"),
            (f"start /wait claude.exe {D}", "hit"),
            (f"if exist x claude {D}", "hit"),
            (f"for %%a in (x) do claude {D}", "hit"),
            (f"cmd /d /s /c \"claude.exe {D} -p x\"", "hit"),
            (f"set BIN=claude\n%BIN% {D} -p x", "hit"),
            (f"^claude {D}", "hit"),
            ("claude %F%", "cannot"),
        ], CMD_PLACES)


class ScriptFilesAndPackageRunnersTest(Expect):
    """What the review of a command through bash's reader found in PowerShell and cmd, each a case."""

    def test_a_script_file_is_no_builtin_named_like_it(self):
        # `af._base` takes `.ps1`, `.bat` and `.cmd` off, so `eval.ps1` was bash's `eval` and `install.ps1` bash's
        # `install` (it copies the program under another name), each "cannot tell" on the first version of this slice.
        self.expect([
            ("./scripts/eval.ps1 -Provider claude $X", "none"),
            ("& ./scripts/eval.ps1 -Provider $env:PROVIDER", "none"),
            (".\\tools\\install.ps1 claude", "none"),
            ("eval.bat --agent openhands --headless", "none"),
            (f"./test.ps1 claude {D}", "hit"),
            ("npx.cmd cross-env A=1 claude $F", "cannot"),
        ], PWSH_PLACES, env={"PROVIDER": "claude"})

    def test_package_runners_with_a_subcommand(self):
        # `pnpm dlx`, `yarn dlx`, `npm exec` and `bun x` run the package, and the words after `--` are its own.
        self.expect([
            (f"pnpm dlx @anthropic-ai/claude-code {D}", "hit"),
            (f"yarn dlx @anthropic-ai/claude-code {D}", "hit"),
            (f"npm exec @anthropic-ai/claude-code -- {D}", "hit"),
            (f"npx @anthropic-ai/claude-code -- {D}", "hit"),
            (f"bun x @anthropic-ai/claude-code {D}", "hit"),
            ("pnpm dlx @anthropic-ai/claude-code $F", "cannot"),
        ], PWSH_PLACES)

    def test_iex_and_start_process_keep_their_own_reading(self):
        # `iex` runs one string as code and refuses more words: `iex '& ' claude.exe ...` runs nothing (the generated
        # cases of `test_shell_lanes`, read through bash's reader, said high).
        self.expect([
            (f"iex '& \u2018D:/x/Claude.exe\u2019 --print x {D}'", "none"),
            (f"Start-Process python -ArgumentList \"eval.py --agent openhands --headless\"", "none"),
        ], PWSH_PLACES)


class PowerShellWordsTest(Expect):
    """What PowerShell itself does with a word, where bash's reader would read it otherwise."""

    def test_at_signs(self):
        # `@` splats only where an unquoted word begins with `@name` that the word does not go on from; it is text inside
        # a word, in a double-quoted string and in a scoped package's name (the CI job "Runner premise: @ in a PowerShell
        # word" shows what PowerShell hands a program). Each text below was any words to the reader before the slice.
        self.expect([
            (f"node /opt/cc/node_modules/@anthropic-ai/claude-code/cli.js {D}", "hit"),
            ("node node_modules/@anthropic-ai/claude-code/cli.js -p fix", "none"),
            ("claude -p x --add-dir user@host", "none"),
            ("claude -p \"mail a@b\"", "none"),
            ("claude @flags", "cannot"),
            ("claude -p x @args", "cannot"),
            ("docker run img npx @anthropic-ai/claude-code -p hi", "none"),
            ("docker run img npx @anthropic-ai/claude-code $F", "cannot"),
        ], PWSH_PLACES)

    def test_bash_s_own_forms_are_no_command_there(self):
        # `NAME=value command` and bash's builtins mean nothing to PowerShell or cmd, which run a command of that name.
        self.expect([
            ("args=(--case $CASE --agent claude)", "none"),
            ("A=1 claude $F", "none"),
            ("command claude $F", "none"),
            ("alias c='command claude'", "none"),
            (f"time claude {D}", "hit"),
        ], PWSH_PLACES)

    def test_powershell_s_output_commands_are_data(self):
        # A case of slice 2d.5c2c's review: a message that names the tool is no command line.
        self.expect([
            ("Write-Host \"claude finished: $result\"", "none"),
            ("Write-Output \"claude finished: $result\"", "none"),
            (f"Write-Host claude {D}", "none"),
            ("throw \"claude failed: $code\"", "none"),
            (f"Write-Output \"result: $(claude {D})\"", "hit"),
        ], PWSH_PLACES)


class FirstReviewTest(Expect):
    """What the first review of slice 2d.46 found, each a case: ways past the first version (the base was high), and
    new findings it gave where the base gave none."""

    def test_a_windows_virtual_environment_s_python(self):
        self.expect([
            (".venv\\Scripts\\python.exe -m openhands --headless", "hit"),
            ("venv\\Scripts\\python.exe -m openhands --always-approve", "hit"),
        ], PWSH_PLACES + CMD_PLACES)
        self.expect([(".venv\\Scripts\\python.exe -m openhands $ARGS", "cannot")], PWSH_PLACES)
        self.expect([(".venv\\Scripts\\python.exe -m openhands %ARGS%", "cannot")], CMD_PLACES)

    def test_a_runner_or_an_interpreter_inside_a_group(self):
        self.expect([
            (f"Write-Host (docker run img claude {D})", "hit"),
            (f"Write-Output \"r: $(docker run img claude {D})\"", "hit"),
            (f"echo (wsl claude {D})", "hit"),
            (f"python eval.py $(wsl claude {D})", "hit"),
            (f"if (docker run img claude {D}) {{ echo ok }}", "hit"),
            (f"while (wsl claude {D}) {{ break }}", "hit"),
            (f"[void](wsl claude {D})", "hit"),
            (f"[string](docker run img claude {D})", "hit"),
            (f"Set-Content out.txt -Value (docker run img claude {D})", "hit"),
            (f"Test-Path (wsl claude {D})", "hit"),
            (f"return (wsl claude {D})", "hit"),
            (f"function F {{ param($a) docker run img claude {D} }}", "hit"),
            (f"$r = $(docker run img claude {D})", "hit"),
            (f"$r = @(wsl claude {D})", "hit"),
            (f"[scriptblock]::Create('wsl claude {D}')", "hit"),
        ], PWSH_PLACES)

    def test_start_process_given_another_program(self):
        self.expect([
            (f"Start-Process docker -ArgumentList 'run img claude {D}'", "hit"),
            (f"Start-Process wsl 'claude {D}'", "hit"),
            (f"Start-Process npx '@anthropic-ai/claude-code {D}'", "hit"),
            (f"Start-Process cmd '/c claude {D}'", "hit"),
            (f"Start-Process -FilePath \"cmd.exe\" -ArgumentList \"/c claude {D}\"", "hit"),
            (f"Start-Process pwsh '-c claude {D}'", "hit"),
            ("Start-Process python '-m openhands --headless'", "hit"),
            ("Start-Process uvx 'openhands --headless'", "hit"),
            (f"saps docker 'run img claude {D}'", "hit"),
            (f"Start-Process python 'eval.py claude {D}'", "hit"),
            ("Start-Process python -ArgumentList \"eval.py --agent openhands --headless\"", "none"),
        ], PWSH_PLACES)

    def test_other_assignments_and_pipeline_keywords(self):
        self.expect([
            (f"[string]$out = claude {D}", "hit"),
            (f"$a, $b = claude {D}", "hit"),
            (f"$x ??= claude {D}", "hit"),
            (f"$x= claude {D}", "hit"),
            (f"[string]$out = docker run img claude {D}", "hit"),
            (f"return claude {D}", "hit"),
            (f"function F {{ return claude {D} }}", "hit"),
            (f"return wsl claude {D}", "hit"),
            (f"exit (claude {D})", "hit"),
            ("throw \"claude --dangerously-skip-permissions is refused here\"", "none"),
        ], PWSH_PLACES)

    def test_a_pipe_into_a_reader_of_code(self):
        self.expect([
            (f"echo 'claude {D}' | iex", "hit"),
            (f"Write-Output 'claude {D}' | iex", "hit"),
            (f"echo 'claude {D}' | pwsh -", "hit"),
            (f"echo 'claude {D}' | powershell -", "hit"),
            (f"echo 'claude {D}' | cmd", "hit"),
            (f"echo 'claude {D}' | bash", "hit"),
            (f"echo 'claude {D}' | wsl bash", "hit"),
            ("echo 'echo hello' | bash; claude --version", "none"),
            ("'echo hello' | bash; claude --version", "none"),
            ("Write-Output 'uname -a' | wsl bash; claude --version", "none"),
        ], PWSH_PLACES)

    def test_cmd_for_f_and_start(self):
        self.expect([
            (f"for /f %%i in ('docker run img claude {D}') do echo %%i", "hit"),
            (f"for /f %%i in ('wsl claude {D}') do echo %%i", "hit"),
            ("for /f %%i in ('python -m openhands --headless') do echo %%i", "hit"),
            (f"for /f \"usebackq\" %%i in (`docker run img claude {D}`) do echo %%i", "hit"),
            (f"start cmd /c claude {D}", "hit"),
            (f"start /b cmd /k claude {D}", "hit"),
            (f"start powershell -Command claude {D}", "hit"),
        ], CMD_PLACES)

    def test_cmd_or_pwsh_given_the_rest_of_the_line(self):
        self.expect([
            (f"C:\\Windows\\System32\\cmd.exe /c claude {D}", "hit"),
            (f"wsl pwsh -c claude {D}", "hit"),
            (f"ssh winhost cmd /c claude {D}", "hit"),
            (f"ssh winhost powershell -Command claude {D}", "hit"),
            (f"docker run img pwsh -c claude {D}", "hit"),
            (f"cross-env A=1 cmd /c claude {D}", "hit"),
        ], PWSH_PLACES)
        # The same in a bash step: PowerShell's `-Command` and cmd's `/c` run every word after them.
        self.expect([
            (f"pwsh -c claude {D}", "hit"),
            (f"cmd /c claude {D}", "hit"),
            ("pwsh -c python eval.py --agent openhands --headless", "none"),
            (f"cmd /c echo claude {D}", "none"),
        ], [(None, "ubuntu-latest")])

    def test_a_command_word_the_checker_cannot_read_before_a_runner(self):
        self.expect([
            (f"& \"$env:ProgramFiles\\Docker\\docker.exe\" run img claude {D}", "hit"),
            (f"& $env:DOCKER run img claude {D}", "hit"),
            (f"$docker='docker'; & $docker run img claude {D}", "hit"),
        ], PWSH_PLACES)
        # Stated in D-172: an interpreter at a path the checker cannot read is "cannot tell", where the base was high
        # too; the widest reading takes the backslashes out, and taking them for folders' separators instead made a
        # path with a space in it (`C:\\Program Files\\...`) a program's name (the generated cases of `test_shell_lanes`).
        self.expect([("& \"$env:pythonLocation\\python.exe\" -m openhands --headless", "both")], PWSH_PLACES)

    def test_a_splat_with_a_scope(self):
        self.expect([("claude -p hi @script:flags", "cannot"), ("claude -p hi @global:AgentArgs", "cannot")],
                    PWSH_PLACES)

    def test_a_message_given_to_a_cmdlet_is_no_command_line(self):
        self.expect([
            ("Invoke-RestMethod -Uri $u -Method Post -Body \"claude finished: $result\"", "none"),
            ("irm $u -Method Post -Body \"claude finished: $result\"", "none"),
            ("iwr $u -Body \"claude says $msg\"", "none"),
            ("Send-MailMessage -Subject \"claude run $env:GITHUB_RUN_ID\"", "none"),
            ("Set-Variable -Name r -Value \"claude finished: $result\"", "none"),
            ("Write-Log \"claude exited with $LASTEXITCODE\"", "none"),
        ], PWSH_PLACES)


class SecondReviewTest(Expect):
    """What the second review of slice 2d.46 found, each a case: ways past its second version (the base was high)."""

    def test_start_process_with_its_program_as_a_parameter(self):
        self.expect([
            (f"Start-Process -FilePath \"wsl\" -ArgumentList \"claude {D}\" -Wait -NoNewWindow", "hit"),
            (f"Start-Process -FilePath wsl.exe -ArgumentList \"-e claude {D}\"", "hit"),
            (f"Start-Process wsl -ArgumentList 'claude {D}'", "hit"),
            (f"saps wsl -Args 'claude {D}'", "hit"),
            ("Start-Process -FilePath \"uvx\" -ArgumentList \"openhands --headless\"", "hit"),
            ("Start-Process -FilePath \"python\" -ArgumentList \"-m openhands --headless\"", "hit"),
            ("Start-Process -FilePath \"py\" -ArgumentList \"-m openhands --headless\"", "hit"),
            ("Start-Process -FilePath python '-m openhands --headless'", "hit"),
            (f"Start-Process -FilePath \"bash\" -ArgumentList \"-c 'claude {D}'\"", "hit"),
            (f"$p = Start-Process -FilePath wsl -ArgumentList \"claude {D}\" -PassThru", "hit"),
            (f"Start-Process -WorkingDirectory C:\\w -FilePath wsl -ArgumentList \"claude {D}\"", "hit"),
        ], PWSH_PLACES)

    def test_a_windows_path_to_an_interpreter_where_only_the_widest_reading_looks(self):
        self.expect([
            ("[void](C:\\Python312\\python.exe -m openhands --headless)", "hit"),
            ("Write-Host (C:\\Python312\\python.exe -m openhands --headless)", "hit"),
            ("Write-Output \"r: $(.venv\\Scripts\\python.exe -m openhands --headless)\"", "hit"),
            ("[string]$o = .venv\\Scripts\\python.exe -m openhands --headless", "hit"),
            ("if (C:\\Python312\\python.exe -m openhands --headless) { }", "hit"),
            ("Start-Process C:\\Python312\\python.exe -ArgumentList '-m openhands --headless'", "hit"),
            ("Start-Process -FilePath .venv\\Scripts\\python.exe -ArgumentList '-m openhands --headless'", "hit"),
        ], PWSH_PLACES)
        # Stated in D-172: a quoted path with a space in it, where only the widest reading looks (inside a group), is two
        # words once the quotes are out, so the interpreter is not named and `-m openhands` is an option's value. The
        # base was high here, by the reading that made #466's cases high.
        self.expect([("[void](& 'C:\\Program Files\\Python312\\python.exe' -m openhands --headless)", "none"),
                     ("& 'C:\\Program Files\\Python312\\python.exe' -m openhands --headless", "hit")], PWSH_PLACES)
        self.expect([
            ("for /f %%i in ('C:\\Python312\\python.exe -m openhands --headless') do echo %%i", "hit"),
            ("for /f %%i in ('.venv\\Scripts\\python -m openhands --headless') do echo %%i", "hit"),
        ], CMD_PLACES)

    def test_a_script_the_step_writes_and_runs(self):
        # As bash has `echo '...' > run.sh; bash run.sh`: "cannot tell", the written text not read.
        self.expect([
            (f"Set-Content run.ps1 'claude {D}'; ./run.ps1", "cannot"),
            (f"Set-Content -Path run.sh -Value 'claude {D}'; bash run.sh", "cannot"),
            (f"Write-Output 'claude {D}' > run.sh; bash ./run.sh", "cannot"),
            (f"Add-Content run.cmd \"claude {D}\"; .\\run.cmd", "cannot"),
            (f"New-Item -Path run.ps1 -Value 'claude {D}'; & ./run.ps1", "cannot"),
            (f"Set-Content run.ps1 'claude {D}'; pwsh -File run.ps1", "cannot"),
            ("Set-Content notes.txt 'claude is great'; ./build.ps1", "none"),
        ], PWSH_PLACES)
        self.expect([
            (f"echo claude {D} > run.cmd & call run.cmd", "cannot"),
            (f"(echo claude {D}) > run.cmd & run.cmd", "cannot"),
        ], CMD_PLACES)

    def test_more_pipes_into_a_reader_of_code(self):
        self.expect([
            (f"echo 'claude {D}' | & pwsh -Command -", "hit"),
            (f"echo 'claude {D}' | ForEach-Object {{ iex $_ }}", "hit"),
            (f"echo 'claude {D}' | ssh host", "hit"),
        ], PWSH_PLACES)


class ThirdReviewTest(Expect):
    """What the third review of slice 2d.46 found, each a case."""

    def test_a_relative_path_is_still_the_program(self):
        # The rule for a path in pieces dropped every relative path with a folder (base high, bash high).
        self.expect([
            (f"docker run img bin/claude {D}", "hit"),
            (f"kubectl exec pod -- usr/local/bin/claude {D}", "hit"),
            (f"ssh host bin/claude {D}", "hit"),
            (f"wsl opt/claude/bin/claude {D}", "hit"),
            (f"python report.py tools/claude {D}", "hit"),
            (f"Start-Process wsl -ArgumentList 'opt/claude/bin/claude {D}'", "hit"),
            ("docker run img bin/claude $F", "cannot"),
        ], PWSH_PLACES)

    def test_more_ways_to_run_a_written_script(self):
        self.expect([
            (f"Set-Content run.cmd 'claude {D}'; cmd /c run.cmd", "cannot"),
            (f"Set-Content run.cmd 'claude {D}'; cmd.exe /c .\\run.cmd", "cannot"),
            (f"Set-Content run.ps1 'claude {D}'; powershell -ExecutionPolicy Bypass -File .\\run.ps1", "cannot"),
            (f"Set-Content run.cmd 'claude {D}'; Start-Process run.cmd -Wait", "cannot"),
            (f"Set-Content run.ps1 'claude {D}'; Start-Process pwsh -ArgumentList '-File run.ps1'", "cannot"),
            (f"Set-Content run.ps1 'claude {D}'; iex (Get-Content run.ps1 -Raw)", "cannot"),
            (f"Set-Content run.sh 'claude {D}'; wsl ./run.sh", "cannot"),
            (f"Set-Content -Path:run.ps1 -Value 'claude {D}'; ./run.ps1", "cannot"),
            (f"Set-Content run.sh 'claude {D}'; bash -c ./run.sh", "cannot"),
        ], PWSH_PLACES)
        # The fourth review: a copy or a move is no written script, as bash's reader has `cp` (no finding there).
        self.expect([
            ("Copy-Item .github\\scripts\\review.py review.py; python review.py --model claude-sonnet", "none"),
            ("Move-Item build\\setup.py setup.py; python setup.py bdist_wheel; claude --version", "none"),
        ], PWSH_PLACES)
        self.expect([("cp scripts/review.py review.py; python review.py --model claude-sonnet", "none")],
                    [(None, "ubuntu-latest")])
        self.expect([
            (f"echo claude {D} > run.cmd\ncmd /c run.cmd", "cannot"),
            (f"echo claude {D} > run.cmd\nrun", "cannot"),
        ], CMD_PLACES)

    def test_a_written_folder_or_program_is_no_script(self):
        self.expect([
            (f"New-Item -ItemType Directory -Force -Path docker; docker run --rm img claude {D}", "hit"),
            ("New-Item -ItemType Directory -Force -Path docker; docker run --rm img claude -p review", "none"),
            ("New-Item -ItemType Directory -Force -Path ssh; ssh host claude -p review", "none"),
            ("Set-Content python 'x'; python eval.py --agent claude -p review", "none"),
        ], PWSH_PLACES)
        # A copy of an interpreter in a folder of the repository is read as bash reads `./tools/python -m openhands`
        # (D-170: a file of the repository that bears an interpreter's name is not that interpreter): no finding; the base
        # was high by its widest reading. Stated in D-172.
        self.expect([("Copy-Item C:\\Python312\\python.exe .\\tools\\python.exe; .\\tools\\python.exe -m openhands "
                      "--headless", "none")], PWSH_PLACES)
        self.expect([("./tools/python -m openhands --headless", "none")], [(None, "ubuntu-latest")])
        self.expect([("echo x > docker & docker run --rm img claude -p review", "none")], CMD_PLACES)

    def test_an_interpreter_under_an_environment_variable_s_folder(self):
        self.expect([
            ("Start-Process -FilePath \"$env:ProgramFiles\\Python312\\python.exe\" -ArgumentList '-m openhands --headless'",
             "hit"),
            ("& \"$env:pythonLocation\\python.exe\" -m openhands --headless", "both"),
        ], PWSH_PLACES)
        self.expect([("\"%ProgramFiles%\\Python312\\python.exe\" -m openhands --headless", "hit")], CMD_PLACES)


class TheWindowsPythonLauncherTest(Expect):
    """`py` is the Python launcher for Windows: its `-m` runs a module, as Python's own does (D-170)."""

    def test_py_m(self):
        cases = [
            ("py -m openhands --headless", "hit"),
            ("py -3 -m openhands --headless", "hit"),
            ("py -3.12 -m openhands $ARGS", "cannot"),
            ("py eval.py --agent openhands --headless", "none"),
            (f"py -c \"import os; os.system('claude {D}')\"", "hit"),
        ]
        self.expect(cases, PWSH_PLACES + [(None, "ubuntu-latest")])


class PowerShellCodeFromBashTest(Expect):
    """PowerShell or cmd code a bash step gives `pwsh -Command` or `cmd /c` is read as a step in that shell is."""

    def test_code_given_to_pwsh_or_cmd(self):
        self.expect([
            ('pwsh -Command "python eval.py --agent openhands --headless"', "none"),
            ('powershell -Command "python eval.py --model qwen -y"', "none"),
            ('cmd /c "python eval.py --model qwen -y"', "none"),
            (f'pwsh -c "echo claude {D}"', "none"),
            (f'pwsh -c "claude {D}"', "hit"),
            (f"pwsh -c 'Write-Output $(claude {D})'", "hit"),
            (f"pwsh -c 'docker run img claude {D}'", "hit"),
            ("pwsh -c 'docker run img claude $F'", "cannot"),
        ], [(None, "ubuntu-latest")])


class APipeIntoAShellTest(Expect):
    """A shell that reads its script from a pipe, in a PowerShell step, is "cannot tell" where the step names the tool,
    as in bash."""

    def test_a_pipe_into_bash(self):
        self.expect([
            ("Get-Content s.sh | bash; claude --version", "cannot"),
            ("Get-Content s.sh | python eval.py --agent openhands $X", "none"),
        ], PWSH_PLACES)


if __name__ == "__main__":
    unittest.main()
