"""Flagship slice 2d.33 (#434, point 3): a repository script run from another folder.

The lanes read a repository script a step runs for an agent (`_agent_via_script`, `_script_with_agent`). Before this
slice a relative path was read from the repository's root only, so `run: ./run.sh` with `working-directory: sub`, or
`run: cd sub && ./run.sh`, with `claude -p x` in `sub/run.sh`, left the job `trusted (default)` on `pull_request_target`
with a model key. Now the path is read from the root, from the folder the step runs in (its `working-directory`, or
its job's or workflow's `defaults.run.working-directory`) and from each folder a literal `cd` or `pushd` names.
"""

import unittest

from helpers import TempDir
from test_local_composite_actions import KEY, lane_of

from obaaf.checker import _cd_folders, _relative_folder

AGENT = "#!/bin/bash\nclaude -p x\n"


def lane(steps: str, job_extra: str = "", top: str = "", files: dict | None = None) -> str:
    text = (f"on: pull_request_target\n{top}jobs:\n  a:\n    runs-on: ubuntu-24.04\n"
            f"    env: {{ANTHROPIC_API_KEY: '{KEY}'}}\n{job_extra}    steps:\n{steps}")
    with TempDir() as tmp:
        rows, _notes = lane_of(tmp, text, files if files is not None else {"sub/run.sh": AGENT})
    return rows["a"][0]


class TheIssueCasesTest(unittest.TestCase):
    def test_working_directory(self):
        self.assertEqual(lane("      - run: ./run.sh\n        working-directory: sub\n"), "agent")

    def test_cd(self):
        self.assertEqual(lane("      - run: cd sub && ./run.sh\n"), "agent")

    def test_the_base_read_from_the_root(self):
        self.assertEqual(lane("      - run: ./run.sh\n"), "trusted")
        self.assertEqual(lane("      - run: ./sub/run.sh\n"), "agent")


class FoldersTest(unittest.TestCase):
    def test_the_jobs_and_the_workflows_defaults(self):
        defaults = "    defaults:\n      run:\n        working-directory: sub\n"
        self.assertEqual(lane("      - run: bash run.sh\n", job_extra=defaults), "agent")
        self.assertEqual(lane("      - run: bash run.sh\n", top=defaults.replace("    ", "", 1)), "agent")

    def test_a_steps_own_working_directory_wins(self):
        defaults = "    defaults:\n      run:\n        working-directory: other\n"
        self.assertEqual(lane("      - run: ./run.sh\n        working-directory: sub\n", job_extra=defaults), "agent")

    def test_a_working_directory_from_the_matrix(self):
        extra = "    strategy:\n      matrix:\n        dir: [docs, sub]\n"
        self.assertEqual(lane("      - run: ./run.sh\n        working-directory: ${{ matrix.dir }}\n", job_extra=extra),
                         "agent")

    def test_cd_and_pushd_in_turn(self):
        files = {"deep/er/go.sh": AGENT}
        self.assertEqual(lane("      - run: |\n          pushd deep\n          cd er; ./go.sh\n", files=files), "agent")
        self.assertEqual(lane("      - run: ./go.sh\n        working-directory: deep\n", files=files), "trusted")
        self.assertEqual(lane("      - run: cd er && ./go.sh\n        working-directory: deep\n", files=files), "agent")

    def test_the_egress_actions_command(self):
        sha = "0123456789abcdef0123456789abcdef01234567"
        step = (f"      - uses: Obaaf/OBAAF/actions/egress@{sha}\n        with:\n          allow: api.anthropic.com\n"
                "          run: cd sub && ./run.sh\n")
        self.assertEqual(lane(step), "agent")

    def test_the_reviews_forms(self):
        # The first review of 2d.33: a subshell, a group, `if`, the workspace by its variable or its expression, a number.
        for steps in ("      - run: (cd sub && ./run.sh)\n", "      - run: '{ cd sub && ./run.sh; }'\n",
                      "      - run: if cd sub; then ./run.sh; fi\n", "      - run: time cd sub; ./run.sh\n",
                      "      - run: cd \"$GITHUB_WORKSPACE/sub\" && ./run.sh\n",
                      "      - run: cd ${{ github.workspace }}/sub && ./run.sh\n",
                      "      - run: ./run.sh\n        working-directory: ${{ github.workspace }}/sub\n"):
            with self.subTest(steps=steps):
                self.assertEqual(lane(steps), "agent")
        self.assertEqual(lane("      - run: ./run.sh\n        working-directory: 2024\n", files={"2024/run.sh": AGENT}),
                         "agent")

    def test_many_cds_cost_what_one_does(self):
        # The first review: sixteen `cd packages/pN && npm publish && cd ../..` lines made 2**16 folders first.
        import time
        run = "".join(f"          cd packages/p{n} && npm publish && cd ../..\n" for n in range(16))
        start = time.perf_counter()
        for _ in range(5):
            lane("      - run: |\n" + run)
        self.assertLess(time.perf_counter() - start, 10)

    def test_folders_that_are_not_followed(self):
        for run in ("cd $DIR && ./run.sh", "cd /tmp && ./run.sh", "cd ~ && ./run.sh", "cd - && ./run.sh",
                    "cd .. && ./run.sh"):
            with self.subTest(run=run):
                self.assertEqual(lane(f"      - run: {run}\n"), "trusted")

    def test_a_folder_outside_the_repository_is_not_read(self):
        self.assertEqual(lane("      - run: ./run.sh\n        working-directory: ../sub\n"), "trusted")


class HelpersTest(unittest.TestCase):
    def test_relative_folder(self):
        self.assertEqual(_relative_folder("", "sub"), "sub")
        self.assertEqual(_relative_folder("a/b", "../c"), "a/c")
        self.assertEqual(_relative_folder("a", "./b/"), "a/b")
        self.assertIsNone(_relative_folder("", ".."))
        self.assertIsNone(_relative_folder("", "/abs"))
        self.assertIsNone(_relative_folder("", "$X"))

    def test_cd_folders(self):
        self.assertEqual(_cd_folders("cd a && make\npushd 'b c'\ncd -P d; x"), ["a", "b c", "d"])
        self.assertEqual(_cd_folders("echo cd a"), [])
        self.assertEqual(_cd_folders("cd 'unclosed"), [])


if __name__ == "__main__":
    unittest.main()
