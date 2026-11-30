"""What the settings audit does not guess about GitHub's requirement that actions be pinned to a commit (flagship slice
2b.12, issue #209 items 1 to 3).

Whether GitHub's requirement covers a container image (`docker://`, in lower case or not, with a digest or not),
whether it reads `Docker://` in another letter case as an image, and whether it trims space or a line break round a
`uses` value, were not established: the session that wrote this could not read GitHub's pages. So none of them is
taken to pass the requirement or to fail it. The file "may not run", and OBAAF-SET-015 says "cannot tell". A
reference that is not pinned once trimmed is refused either way, and stays a definite finding.
"""

import tempfile
import unittest
from pathlib import Path

from test_settings_audit import TOKEN, take
from test_settings_audit_gaps import steps
from test_settings_bypasses import ACTIONS_PERMISSIONS, ADMIN, MATRIX_313, PIN, PR, answer, answered, assess, job, wf

from obaaf.audit import rules, workflows

W = ".github/workflows/"
DIGEST = "docker://alpine@sha256:" + "a" * 64


def permissions(pinning, allowed="all"):
    return answer(ADMIN, ACTIONS_PERMISSIONS, {"enabled": True, "allowed_actions": allowed,
                                               "sha_pinning_required": pinning})


PINNING = permissions(True)
FREE = permissions(False)


def files_with(*uses):
    return {"ci.yml": wf(PR, job("test", MATRIX_313, steps=steps(*uses)))}


def usage_of(files):
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / ".github" / "workflows"
        target.mkdir(parents=True)
        for name, text in files.items():
            (target / name).write_text(text, encoding="utf-8")
        return workflows.read(tmp)


def stops(files, entries):
    snap, _ = take(entries, token=TOKEN)
    stopped, maybe, _, _ = rules._stops(rules._Run(rules.RULES[0], snap, usage_of(files)))
    return stopped.get(W + "ci.yml"), maybe.get(W + "ci.yml")


def set015(entries, *uses):
    return answered(assess(entries, files_with(*uses)), "OBAAF-SET-015")


class UnderThePinningRequirementTest(unittest.TestCase):
    def test_an_image_is_neither_a_pass_nor_a_refusal(self):
        for uses in ("docker://alpine:3.20", "Docker://alpine:3.20", "DOCKER://alpine:3.20", DIGEST):
            with self.subTest(uses):
                self.assertEqual(set015(PINNING, uses), "cannot-tell")
                stopped, maybe = stops(files_with(uses), PINNING)
                self.assertIsNone(stopped)
                self.assertIn("whether that requirement covers a container image", maybe)

    def test_space_round_a_reference(self):
        cases = {
            # pinned once trimmed: GitHub trims it and runs the file, or refuses it
            f"' {PIN}'": ("cannot-tell", None),
            f'"{PIN}\\n"': ("cannot-tell", None),
            "' docker://alpine:3.20'": ("cannot-tell", None),
            # not pinned once trimmed: refused whether GitHub trims it or refuses the value
            "' actions/checkout@v4'": ("finding medium", "so GitHub refuses it"),
            "'actions/checkout@v4 '": ("finding medium", "so GitHub refuses it"),
        }
        for uses, (answer_, refused) in cases.items():
            with self.subTest(uses):
                self.assertEqual(set015(PINNING, uses), answer_)
                stopped, maybe = stops(files_with(uses), PINNING)
                if refused:
                    self.assertIn(refused, stopped)
                else:
                    self.assertIsNone(stopped)
                    self.assertTrue(maybe)

    def test_a_local_action_with_space_round_it_is_not_an_unpinned_action(self):
        self.assertEqual(set015(PINNING, "' ./local'"), "not-applicable")
        stopped, maybe = stops(files_with("' ./local'"), PINNING)
        self.assertIsNone(stopped)
        self.assertIn("space or a line break at its start", maybe)

    def test_an_action_that_is_not_pinned_beside_an_image_is_the_definite_finding_alone(self):
        found = assess(PINNING, files_with("actions/checkout@v4", "docker://alpine:3.20"))
        results = [r for r in found["results"] if r["rule"] == "OBAAF-SET-015"]
        self.assertEqual([(r["state"], r["severity"]) for r in results], [("finding", "medium")])
        stopped, _ = stops(files_with("actions/checkout@v4", "docker://alpine:3.20"), PINNING)
        self.assertIn("so GitHub refuses it", stopped)

    def test_a_pinned_action_alone_is_as_before(self):
        self.assertEqual(set015(PINNING, PIN), "no-finding")
        self.assertEqual(stops(files_with(PIN), PINNING), (None, None))

    def test_the_message_says_what_was_not_established(self):
        found = assess(PINNING, files_with("Docker://alpine:3.20"))
        result, = [r for r in found["results"] if r["rule"] == "OBAAF-SET-015"]
        self.assertIn('uses "Docker://alpine:3.20"', result["message"])
        self.assertIn("Whether that requirement covers a container image", result["message"])
        self.assertIn("so whether GitHub refuses the workflow is not known", result["message"])
        self.assertNotIn("GitHub refuses a workflow that uses", result["message"])


class WithoutTheRequirementTest(unittest.TestCase):
    def test_an_image_is_read_as_before(self):
        for entries in (FREE, permissions(None)):
            with self.subTest(pinning=entries is FREE):
                self.assertEqual(set015(entries, "docker://alpine:3.20"), "not-applicable")
                self.assertEqual(stops(files_with("docker://alpine:3.20"), entries), (None, None))

    def test_docker_in_another_letter_case_is_no_longer_an_unpinned_action(self):
        # Before, `Docker://` was an action that is not pinned, so with every other action pinned and pinning not
        # required, OBAAF-SET-015's low finding was not given; it is an image, as the checker reads it.
        self.assertEqual(set015(FREE, PIN, "Docker://alpine:3.20"), "finding low")

    def test_space_round_a_value_may_stop_the_file_whatever_the_setting(self):
        for uses in (f"' {PIN}'", f'"{PIN}\\n"', "' ./local'", "' docker://alpine:3.20'"):
            with self.subTest(uses):
                stopped, maybe = stops(files_with(uses), FREE)
                self.assertIsNone(stopped)
                self.assertIn("whether GitHub reads it or refuses the file is not established", maybe)

    def test_a_job_level_call_with_space_round_it(self):
        files = {"ci.yml": wf(PR, "  c:\n    uses: ' ./.github/workflows/r.yml'\n"),
                 "r.yml": wf("  workflow_call:\n", job("test"))}
        _, maybe = stops(files, FREE)
        self.assertTrue(maybe)


class ReaderTest(unittest.TestCase):
    def test_what_each_job_records(self):
        usage = usage_of(files_with("Docker://a:1", "docker://b:2", f"' {PIN}'", "' actions/x@v1'", "' ./l'", PIN))
        record, = usage["files"][0]["jobs"]
        self.assertEqual(record["pin_unsure"], sorted({"Docker://a:1", "docker://b:2", f" {PIN}"}))
        self.assertEqual(record["unpinned"], [" actions/x@v1"])
        self.assertEqual(record["remote_actions"], sorted({f" {PIN}", " actions/x@v1", PIN}))
        self.assertEqual(record["actions"], 3)
        self.assertEqual(sorted(record["unread_actions"]), sorted({"Docker://a:1", "docker://b:2", " ./l"}))


if __name__ == "__main__":
    unittest.main()
