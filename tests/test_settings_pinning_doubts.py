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


def rules_maybe_reasons(files):
    """Why GitHub may refuse the file, as the reader records it (`may_refuse`), whatever the settings."""
    return usage_of(files)["files"][0]["may_refuse"]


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

    def test_a_local_action_with_space_round_it_is_in_the_same_doubt_as_a_pin(self):
        # Trimmed it passes; untrimmed the value may be refused (the review of 2b.12: it had become no finding).
        self.assertEqual(set015(PINNING, "' ./local'"), "cannot-tell")
        self.assertEqual(set015(PINNING, PIN, "' ./local'"), "cannot-tell")
        stopped, maybe = stops(files_with("' ./local'"), PINNING)
        self.assertIsNone(stopped)
        self.assertTrue(maybe)

    def test_a_value_that_is_only_space_is_an_unpinned_action_as_before(self):
        self.assertEqual(set015(PINNING, "'   '"), "finding medium")
        stopped, _ = stops(files_with("'   '"), PINNING)
        self.assertIn("so GitHub refuses it", stopped)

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


class RequirementNotKnownTest(unittest.TestCase):
    """The review of 2b.12: with the requirement not known, `Docker://` alone had become "does not apply"."""

    def test_an_image_or_a_padded_reference_alone_is_cannot_tell(self):
        for uses in ("docker://alpine:3.20", "Docker://alpine:3.20", f"' {PIN}'", "' ./local'"):
            with self.subTest(uses):
                found = assess(permissions(None), files_with(uses))
                result, = [r for r in found["results"] if r["rule"] == "OBAAF-SET-015"]
                self.assertEqual(result["state"], "cannot-tell")
                self.assertIn("1 job uses a container image, or a reference written with space round it, and "
                              "whether the repository requires pinning", result["message"])

    def test_with_the_permissions_not_read_it_names_them(self):
        from test_settings_audit import entry_for
        from test_settings_bypasses import ACTIONS_PERMISSIONS as PATH
        import copy
        refused = copy.deepcopy(ADMIN)
        entry_for(refused, PATH).update({"status": 403, "body": {"message": "Resource not accessible by integration"}})
        found = assess(refused, files_with("Docker://alpine:3.20"))
        result, = [r for r in found["results"] if r["rule"] == "OBAAF-SET-015"]
        self.assertEqual(result["state"], "cannot-tell")
        self.assertIn("actions_permissions", result["unread"])

    def test_an_unpinned_action_is_said_first(self):
        found = assess(permissions(None), files_with("actions/checkout@v4", "docker://alpine:3.20"))
        result, = [r for r in found["results"] if r["rule"] == "OBAAF-SET-015"]
        self.assertIn("an action that is not pinned", result["message"])

    def test_the_file_is_not_taken_to_be_stopped(self):
        # It is taken as running, and since slice 2b.13 (#475 item 1) the check rules say so in what they assumed;
        # tests/test_settings_pinning_follow_ups.py has the rest.
        self.assertEqual(stops(files_with("docker://alpine:3.20"), permissions(None)), (None, None))
        snap, _ = take(permissions(None), token=TOKEN)
        *_, assumed = rules._stops(rules._Run(rules.RULES[0], snap, usage_of(files_with("docker://alpine:3.20"))))
        self.assertEqual(len(assumed), 1)
        self.assertTrue(assumed[0].startswith(".github/workflows/ci.yml was taken as running though it uses"))


class WithoutTheRequirementTest(unittest.TestCase):
    def test_an_image_is_read_as_before(self):
        self.assertEqual(set015(FREE, "docker://alpine:3.20"), "not-applicable")
        self.assertEqual(stops(files_with("docker://alpine:3.20"), FREE), (None, None))

    def test_the_low_finding_and_references_with_space_round_them(self):
        # The low finding says every action is pinned. A pin followed by space or a line break is not a pin as
        # written, and was an unpinned action before: it still keeps the finding from being given. A pin with space
        # before it is a pin in either reading, and an image or a local action is no action from another
        # repository, so they do not (the second review of 2b.12: the first guard withheld the finding for them).
        for uses in (f'"{PIN}\\n"', f"'{PIN} '", "'   '"):
            with self.subTest(uses):
                self.assertEqual(set015(FREE, PIN, uses), "no-finding")
        for uses in (f"' {PIN}'", "' ./local'", "'./local '", "' docker://alpine:3.20'", "Docker://alpine:3.20"):
            with self.subTest(uses):
                self.assertEqual(set015(FREE, PIN, uses), "finding low")
        self.assertEqual(set015(FREE, PIN), "finding low")

    def test_docker_in_another_letter_case_is_no_longer_an_unpinned_action(self):
        # Before, `Docker://` was an action that is not pinned, so with every other action pinned and pinning not
        # required, OBAAF-SET-015's low finding was not given; it is an image, as the checker reads it.
        self.assertEqual(set015(FREE, PIN, "Docker://alpine:3.20"), "finding low")

    def test_space_round_a_value_may_stop_the_file_whatever_the_setting(self):
        for entries in (FREE, permissions(None), permissions(False, "local_only")):
            for uses in (f"' {PIN}'", f'"{PIN}\\n"', "' ./local'", "' docker://alpine:3.20'"):
                with self.subTest(uses):
                    stopped, maybe = stops(files_with(uses), entries)
                    self.assertIsNone(stopped)
                    self.assertTrue(maybe)
                    reasons = " ".join(rules_maybe_reasons(files_with(uses)))
                    self.assertIn("whether GitHub reads it or refuses the file is not established", reasons)

    def test_a_job_level_call_with_space_round_it(self):
        files = {"ci.yml": wf(PR, "  c:\n    uses: ' ./.github/workflows/r.yml'\n"),
                 "r.yml": wf("  workflow_call:\n", job("test"))}
        _, maybe = stops(files, FREE)
        self.assertTrue(maybe)


class ReaderTest(unittest.TestCase):
    def test_what_each_job_records(self):
        usage = usage_of(files_with("Docker://a:1", "docker://b:2", f"' {PIN}'", "' actions/x@v1'", "' ./l'", PIN))
        record, = usage["files"][0]["jobs"]
        self.assertEqual(record["pin_unsure"], sorted({"Docker://a:1", "docker://b:2", f" {PIN}", " ./l"}))
        self.assertEqual(record["unpinned"], [" actions/x@v1"])
        self.assertEqual(record["remote_actions"], sorted({f" {PIN}", " actions/x@v1", PIN}))
        self.assertEqual(record["actions"], 3)
        self.assertEqual(sorted(record["unread_actions"]), sorted({"Docker://a:1", "docker://b:2", " ./l"}))


if __name__ == "__main__":
    unittest.main()
