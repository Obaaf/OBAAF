"""OBAAF-SET-007 and what it could not read (flagship slice 2b.14, issue #209 item 4).

A required check that the job reporting it gives only on some pull requests (a paths filter, activity types) or on
none (a trigger that never runs on a pull request's commit) is a finding: the merge stays blocked. Two things the
audit does not read could still report the check on the other pull requests:

1. a workflow file it could not read (not YAML, not UTF-8, too large), whose jobs may report the check on a route with
   no filter, and whose tokens `_api_reporters` does not see. The finding was given; now it is "cannot tell", naming
   the files, as OBAAF-SET-006 already weighs them;
2. another app, or a commit status, where the requirement names no app (`integration_id: null`). A job of the files
   reports the check, so GitHub Actions is most likely its source: the finding stands and says what it rests on.
"""

import unittest

from test_settings_bypasses import (ACTIONS, ADMIN, BRANCH_RULES, PR, answered, assess, changed, checks_rule, job, of,
                                    pr_rule, requiring, wf)

PATHS = "  pull_request:\n    paths: ['src/**']\n"
TYPES = "  pull_request:\n    types: [labeled]\n"
NEVER = "  issues:\n"
UNREADABLE = "on: [push\njobs: {\n"          # not YAML: the audit cannot read it


def required(*checks, entries=ADMIN):
    """main requires these (name, app) checks, and one approval."""
    return changed(entries, BRANCH_RULES, lambda body: body.__setitem__(
        slice(None), [pr_rule(1), checks_rule(*checks)]))


def set007(found):
    return of(found, "OBAAF-SET-007")


class UnreadFilesTest(unittest.TestCase):
    """Item 4, first half."""

    def test_a_finding_that_a_file_not_read_could_undo_is_cannot_tell(self):
        for on in (PATHS, TYPES, NEVER):
            with self.subTest(on=on):
                files = {"ci.yml": wf(on, job("test"))}
                self.assertEqual(answered(assess(requiring("test"), files), "OBAAF-SET-007"), "finding medium")
                files["broken.yml"] = UNREADABLE
                found = assess(requiring("test"), files)
                self.assertEqual(answered(found, "OBAAF-SET-007", subject='required check "test"'), "cannot-tell")
                result, = [r for r in set007(found) if r["subject"].endswith('required check "test"')]
                self.assertIn("1 workflow file could not be read (.github/workflows/broken.yml)", result["message"])
                self.assertIn("so whether it reports on every pull request is not known", result["message"])
                self.assertFalse([r for r in set007(found) if r["state"] == "finding"])

    def test_the_rule_still_says_the_file_was_not_read(self):
        found = assess(requiring("test"), {"ci.yml": wf(PATHS, job("test")), "broken.yml": UNREADABLE})
        self.assertTrue([r for r in set007(found) if r["subject"] == "workflow files that were not read"])

    def test_three_files_are_named_and_the_rest_counted(self):
        files = {"ci.yml": wf(PATHS, job("test"))}
        files.update({f"b{n}.yml": UNREADABLE for n in range(4)})
        found = assess(requiring("test"), files)
        result, = [r for r in set007(found) if r["subject"].endswith('required check "test"')]
        self.assertIn("4 workflow files could not be read (.github/workflows/b0.yml, .github/workflows/b1.yml, "
                      ".github/workflows/b2.yml and 1 more)", result["message"])

    def test_without_a_file_not_read_nothing_changes(self):
        found = assess(requiring("test"), {"ci.yml": wf(PATHS, job("test")), "other.yml": wf(PR, job("lint"))})
        self.assertEqual(answered(found, "OBAAF-SET-007"), "finding medium")
        result, = [r for r in set007(found) if r["state"] == "finding"]
        self.assertNotIn("could not be read", result["message"])

    def test_a_rival_is_still_named_first(self):
        # Another job that reports the check on every pull request decides, as before; the unread file is not needed.
        files = {"ci.yml": wf(PATHS, job("test")), "b.yml": wf(PR, "  x:\n    name: test\n    runs-on: ubuntu-latest\n"
                                                                  "    steps:\n      - run: echo\n"),
                 "broken.yml": UNREADABLE}
        found = assess(requiring("test"), files)
        results = [r for r in set007(found) if r["subject"].endswith('required check "test"')]
        self.assertEqual(results, [])     # the check reports on every pull request: no finding, no doubt

    def test_a_check_that_reports_everywhere_is_unaffected(self):
        found = assess(requiring("test"), {"ci.yml": wf(PR, job("test")), "broken.yml": UNREADABLE})
        self.assertEqual([r for r in set007(found) if r["subject"].endswith('required check "test"')], [])


class AnyAppTest(unittest.TestCase):
    """Item 4, second half."""

    SENTENCE = ("The requirement does not say the check must come from GitHub Actions, so this holds only if no other "
                "app, and no commit status, reports \"test\" on those pull requests; what other apps report is not read.")

    def test_the_finding_stands_and_says_what_it_rests_on(self):
        for on in (PATHS, TYPES, NEVER):
            with self.subTest(on=on):
                found = assess(required(("test", None)), {"ci.yml": wf(on, job("test"))})
                self.assertEqual(answered(found, "OBAAF-SET-007"), "finding medium")
                result, = [r for r in set007(found) if r["state"] == "finding"]
                self.assertIn(self.SENTENCE, result["message"])

    def test_a_requirement_from_github_actions_says_nothing_more(self):
        for checks in ((("test", ACTIONS),), (("test", ACTIONS), ("test", None))):
            with self.subTest(checks):
                found = assess(required(*checks), {"ci.yml": wf(PATHS, job("test"))})
                result, = [r for r in set007(found) if r["state"] == "finding"]
                self.assertNotIn("does not say the check must come from GitHub Actions", result["message"])

    def test_another_app_alone_is_left_to_set006_as_before(self):
        found = assess(required(("test", 999)), {"ci.yml": wf(PATHS, job("test"))})
        self.assertEqual([r for r in set007(found) if r["subject"].endswith('required check "test"')], [])


if __name__ == "__main__":
    unittest.main()
