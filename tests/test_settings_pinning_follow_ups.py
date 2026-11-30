"""The settings audit after slice 2b.12 (flagship slice 2b.13, issue #475 items 1 to 4).

1. GitHub's answer for the Actions permissions can be read whole and still not say whether the repository requires
   actions pinned to a full commit (`sha_pinning_required` absent or null). A file that uses an action not pinned, a
   container image or a reference with space round it was then taken as running, and OBAAF-SET-006 to 008 said "no
   finding" with nothing assumed. Now their line names the file and what was taken for granted, as it does when the
   setting was not read at all.
2. OBAAF-SET-011 listed a `uses` the checker cannot place twice: once as the checker's problem, which every job of the
   file carries, and once as a reason GitHub may refuse the file. It lists it once.
3. A step whose `uses` is empty or null is a doubt of its file, as an empty `uses` on a job is.
4. A `uses` of only space, or with a line break round it, is said in words, not shown as `" "` or `"?"`.
"""

import copy
import unittest

from test_settings_audit import entry_for
from test_settings_audit_gaps import steps
from test_settings_bypasses import (ACTIONS_PERMISSIONS, ADMIN, PIN, POLICIES, PR, answer, answered, assess, environment,
                                    job, of, requiring, status, wf, with_environments)
from test_settings_pinning_doubts import W, permissions, stops, usage_of

from obaaf.audit import report, rules

PINNING = permissions(True)
FREE = permissions(False)
CHECK_RULES = ("OBAAF-SET-006", "OBAAF-SET-007", "OBAAF-SET-008")


def silent(base=ADMIN):
    """GitHub's answer has no `sha_pinning_required` at all."""
    return answer(base, ACTIONS_PERMISSIONS, {"enabled": True, "allowed_actions": "all"})


def one_job(*uses):
    return {"ci.yml": wf(PR, job("test", "", steps(*uses)))}


def assumed(found, rule_id):
    return next(r["assumed"] for r in found["rules"] if r["id"] == rule_id)


def full_stops(files, entries):
    """`rules._stops` with all four parts."""
    from test_settings_audit import take
    from test_settings_audit import TOKEN
    snap, _ = take(entries, token=TOKEN)
    return rules._stops(rules._Run(rules.RULES[0], snap, usage_of(files)))


class RequirementNotSaidTest(unittest.TestCase):
    """Item 1."""

    def test_the_check_rules_name_the_file_they_took_as_running(self):
        for entries in (permissions(None), silent()):
            for uses in ("actions/checkout@v4", "docker://alpine:3.20", "Docker://alpine:3.20"):
                with self.subTest(uses=uses):
                    found = assess(requiring("test", entries=entries), one_job(uses))
                    for rule_id in CHECK_RULES:
                        self.assertEqual(status(found, rule_id), "no-finding")
                        said = assumed(found, rule_id)
                        self.assertEqual(said, ".github/workflows/ci.yml was taken as running though it uses an "
                                               "action not pinned to a full commit or a container image: GitHub's "
                                               "answer for the Actions permissions did not say whether pinning is "
                                               "required (sha_pinning_required)")
                    # OBAAF-SET-015 still says "cannot tell" about the requirement itself.
                    self.assertEqual(answered(found, "OBAAF-SET-015"), "cannot-tell")

    def test_the_report_shows_it_on_each_rules_line(self):
        from test_settings_audit import TOKEN, take
        entries = requiring("test", entries=permissions(None))
        found = assess(entries, one_job("actions/checkout@v4"))
        snap, _ = take(entries, token=TOKEN)
        text = report.to_text(snap, assessment=found, usage=usage_of(one_job("actions/checkout@v4")))
        lines = [line for line in text.splitlines() if line.strip().startswith(CHECK_RULES)]
        self.assertEqual(len(lines), 3)
        for line in lines:
            self.assertIn("assumed: .github/workflows/ci.yml was taken as running though it uses an action not "
                          "pinned to a full commit or a container image: GitHub's answer", line)

    def test_nothing_changes_but_the_line(self):
        # The answers, the findings and "cannot tell" are those of the requirement read as not required.
        base = assess(requiring("test", entries=FREE), one_job("actions/checkout@v4"))
        now = assess(requiring("test", entries=permissions(None)), one_job("actions/checkout@v4"))
        for rule_id in CHECK_RULES:
            self.assertEqual(of(base, rule_id), of(now, rule_id))
            self.assertEqual(status(base, rule_id), status(now, rule_id))
            self.assertEqual(assumed(base, rule_id), "")

    def test_two_files_are_both_named(self):
        files = {"a.yml": wf(PR, job("test", "", steps("actions/checkout@v4"))),
                 "b.yml": wf(PR, job("lint", "", steps("docker://alpine:3.20")))}
        found = assess(requiring("test", "lint", entries=permissions(None)), files)
        said = assumed(found, "OBAAF-SET-006")
        self.assertTrue(said.startswith(".github/workflows/a.yml, .github/workflows/b.yml were taken as running "
                                        "though they use an action"), said)

    def test_a_file_whose_every_action_is_pinned_needs_no_assumption(self):
        found = assess(requiring("test", entries=permissions(None)), one_job(PIN, "./local"))
        for rule_id in CHECK_RULES:
            self.assertEqual(assumed(found, rule_id), "")
        _, _, _, said = full_stops(one_job(PIN), permissions(None))
        self.assertEqual(said, [])

    def test_a_file_already_doubtful_or_stopped_is_not_named(self):
        off = answer(ADMIN, ACTIONS_PERMISSIONS, {"enabled": False, "allowed_actions": "all"})
        stopped, maybe, _, said = full_stops(one_job("actions/checkout@v4"), off)
        self.assertIn(W + "ci.yml", stopped)
        self.assertEqual(said, [])
        local = answer(ADMIN, ACTIONS_PERMISSIONS, {"enabled": True, "allowed_actions": "local_only"})
        stopped, maybe, _, said = full_stops(one_job("actions/checkout@v4"), local)
        self.assertIn(W + "ci.yml", maybe)
        self.assertEqual(said, [])
        # A reference with space round it makes its file one GitHub may not run whatever the settings.
        for uses in (f"' {PIN}'", "' actions/checkout@v4'", "'docker://alpine:3.20 '"):
            with self.subTest(uses):
                _, maybe, _, said = full_stops(one_job(uses), permissions(None))
                self.assertIn(W + "ci.yml", maybe)
                self.assertEqual(said, [])
                found = assess(requiring("test", entries=permissions(None)), one_job(uses))
                self.assertEqual(answered(found, "OBAAF-SET-006"), "cannot-tell")

    def test_with_the_requirement_known_nothing_is_assumed(self):
        for entries in (PINNING, FREE):
            with self.subTest(entries is PINNING):
                _, _, _, said = full_stops(one_job("actions/checkout@v4", "docker://alpine:3.20"), entries)
                self.assertEqual(said, [])

    def test_with_the_setting_not_read_the_sentence_is_as_before(self):
        refused = copy.deepcopy(ADMIN)
        entry_for(refused, ACTIONS_PERMISSIONS).update(
            {"status": 403, "body": {"message": "Resource not accessible by integration"}})
        found = assess(requiring("test", entries=refused), one_job("actions/checkout@v4"))
        self.assertEqual(assumed(found, "OBAAF-SET-006"),
                         "every workflow file was taken as running, because whether GitHub Actions is on, requires "
                         "pinning, or has a policy that blocks an event was not read (\"Which actions may run, and "
                         "whether they must be pinned\" was not read (forbidden))")

    def test_the_actions_policies_not_read_do_not_hide_it(self):
        # The review of slice 2b.13: `whole` was the Actions policies', read after the permissions under the same name,
        # so on an older GitHub, where the policies are not found, nothing was named.
        for status_code in (404, 403):
            with self.subTest(status_code):
                entries = silent()
                entry_for(entries, POLICIES).update({"status": status_code, "body": {"message": "Not Found"}})
                found = assess(requiring("test", entries=entries), one_job("actions/checkout@v4"))
                said = assumed(found, "OBAAF-SET-006")
                first, second = said.split("; .github/")
                self.assertTrue(first.startswith("every workflow file was taken as running"), first)
                self.assertIn("Actions policies", first)
                self.assertTrue(second.startswith("workflows/ci.yml was taken as running though it uses"), second)
                self.assertTrue(second.endswith("(sha_pinning_required)"))
                # The report's line carries both sentences whole.
                from test_settings_audit import TOKEN, take
                snap, _ = take(requiring("test", entries=entries), token=TOKEN)
                text = report.to_text(snap, assessment=found, usage=usage_of(one_job("actions/checkout@v4")))
                line, = [x for x in text.splitlines() if x.strip().startswith("OBAAF-SET-006")]
                self.assertTrue(line.endswith("(sha_pinning_required)"), line)

    def test_the_permissions_read_in_part_add_nothing(self):
        # Read in part only when the list of selected actions was refused, and then every file with an action from
        # another repository, a local action or an image may not run: the old sentence alone is said.
        partial = answer(ADMIN, ACTIONS_PERMISSIONS, {"enabled": True, "allowed_actions": "selected"})
        entry_for(partial, ACTIONS_PERMISSIONS + "/selected-actions").update({"status": 403, "body": {"message": "x"}})
        for uses in ("actions/checkout@v4", "docker://alpine:3.20"):
            with self.subTest(uses):
                _, maybe, _, said = full_stops(one_job(uses), partial)
                self.assertIn(W + "ci.yml", maybe)
                self.assertEqual(len(said), 1)
                self.assertTrue(said[0].startswith("every workflow file was taken as running"))

    def test_a_file_that_calls_one_is_named_too(self):
        # The caller reports the called jobs' checks ("c / t"), so it is taken as running on the same assumption.
        files = {"ci.yml": wf(PR, "  c:\n    uses: ./.github/workflows/r.yml\n"),
                 "r.yml": wf("  workflow_call:\n", job("t", "", steps("actions/checkout@v4"))),
                 "top.yml": wf(PR, "  x:\n    uses: ./.github/workflows/ci.yml\n"),
                 "other.yml": wf(PR, job("o", "", steps(PIN)))}
        found = assess(requiring("c / t", entries=permissions(None)), files)
        said = assumed(found, "OBAAF-SET-006")
        self.assertTrue(said.startswith(".github/workflows/r.yml was taken as running though it uses an action not "
                                        "pinned to a full commit or a container image, and so were "
                                        ".github/workflows/ci.yml, .github/workflows/top.yml, which call it:"), said)
        self.assertNotIn("other.yml", said)

    def test_a_snapshot_made_by_hand_without_the_key(self):
        # The snapshot format requires the key, so `--from-snapshot` refuses such a file; `rules.evaluate` given one
        # directly no longer fails OBAAF-SET-015 with a KeyError (the second review of 2b.13).
        from test_settings_audit import TOKEN, take
        snap, _ = take(requiring("test", entries=permissions(True)), token=TOKEN)
        del snap["settings"]["actions_permissions"]["value"]["sha_pinning_required"]
        found = rules.evaluate(snap, usage_of(one_job("actions/checkout@v4")))
        self.assertIn(".github/workflows/ci.yml was taken as running", assumed(found, "OBAAF-SET-007"))
        entry = next(r for r in found["rules"] if r["id"] == "OBAAF-SET-015")
        self.assertFalse(entry["failed"])
        self.assertEqual(answered(found, "OBAAF-SET-015"), "cannot-tell")
        self.assertIn("GitHub's answer did not say", of(found, "OBAAF-SET-015")[0]["message"])

    def test_a_file_whose_jobs_all_carry_a_doubt_is_not_named(self):
        # A merge key gives every job of the file a doubt, so none is counted as reporting: not "taken as running".
        merged = ("x: &x\n  runs-on: ubuntu-latest\n" +
                  wf(PR, "  test:\n    <<: *x\n    steps:\n      - uses: actions/checkout@v4\n"))
        found = assess(requiring("test", entries=permissions(None)), {"ci.yml": merged})
        self.assertEqual(answered(found, "OBAAF-SET-006"), "cannot-tell")
        self.assertEqual(assumed(found, "OBAAF-SET-006"), "")
        # A caller with a merge key: its calling job carries a doubt, so it is not named, and neither is the file
        # that calls it in turn, whose calling job carries the doubt of the file it calls.
        files = {"ci.yml": "x: &x\n  secrets: inherit\n" + wf(PR, "  c:\n    <<: *x\n"
                                                                    "    uses: ./.github/workflows/r.yml\n"),
                 "r.yml": wf("  workflow_call:\n", job("t", "", steps("actions/checkout@v4"))),
                 "top.yml": wf(PR, "  x:\n    uses: ./.github/workflows/ci.yml\n"),
                 "other.yml": wf(PR, "  y:\n    uses: ./.github/workflows/r.yml\n")}
        said = assumed(assess(requiring("c / t", entries=permissions(None)), files), "OBAAF-SET-006")
        self.assertTrue(said.startswith(".github/workflows/r.yml was taken as running though it uses an action not "
                                        "pinned to a full commit or a container image, and so was "
                                        ".github/workflows/other.yml, which calls it:"), said)
        self.assertNotIn("ci.yml", said)
        self.assertNotIn("top.yml", said)


class OnceInSet011Test(unittest.TestCase):
    """Item 2, the case of the issue."""

    CALLER = wf(PR, "  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: \" " + PIN + "\"\n"
                    "  c:\n    uses: \" ./.github/workflows/r.yml\"\n    secrets: inherit\n"
                    "  d:\n    uses: ./.github/workflows/r.yml\n    secrets: inherit\n")
    CALLED = wf("  workflow_call:\n", "  t:\n    runs-on: ubuntu-latest\n    environment: prod\n    steps:\n"
                                      "      - run: echo ${{ secrets.X }}\n")

    def test_each_doubt_is_listed_once(self):
        found = assess(ADMIN, {"ci.yml": self.CALLER, "r.yml": self.CALLED})
        results = of(found, "OBAAF-SET-011")
        self.assertEqual({r["subject"] for r in results}, {"job .github/workflows/ci.yml#c",
                                                           "job .github/workflows/ci.yml#d"})
        for result in results:
            self.assertEqual(result["state"], "cannot-tell")
            self.assertNotIn("more)", result["message"])
            self.assertNotIn("so the checker cannot tell which", result["message"])
            self.assertEqual(result["message"].count("has uses written as"), 2)

    def test_the_checker_still_reports_the_problem_and_the_file_is_still_doubtful(self):
        usage = usage_of({"ci.yml": self.CALLER, "r.yml": self.CALLED})
        ci = next(f for f in usage["files"] if f["path"].endswith("ci.yml"))
        self.assertEqual(len(ci["restated"]), 2)
        for problem in ci["restated"]:
            self.assertIn(problem, ci["doubt"])
            self.assertIn(problem, ci["jobs"][0]["doubt"])
        self.assertEqual(len(ci["may_refuse"]), 2)

    def test_a_doubt_of_another_kind_is_kept(self):
        # A merge key is a problem of the file that `may_refuse` does not say again.
        caller = "x: &x\n  runs-on: ubuntu-latest\n" + self.CALLER + "  e:\n    <<: *x\n    steps:\n      - run: echo\n"
        found = assess(ADMIN, {"ci.yml": caller, "r.yml": self.CALLED})
        result = next(r for r in of(found, "OBAAF-SET-011") if r["subject"].endswith("#d"))
        self.assertEqual(result["state"], "cannot-tell")
        self.assertIn("merge key", result["message"])

    def test_the_problem_is_kept_where_nothing_says_it_again(self):
        # Only beside the file's own `may_refuse` is it left out, so the list is never emptied by the match and the
        # answer stays "cannot tell": here `may_refuse` is emptied by hand, and the checker's problem is listed.
        from test_settings_audit import TOKEN, take
        usage = usage_of({"ci.yml": self.CALLER, "r.yml": self.CALLED})
        ci = next(f for f in usage["files"] if f["path"].endswith("ci.yml"))
        self.assertTrue(ci["restated"])
        ci["may_refuse"] = []
        snap, _ = take(ADMIN, token=TOKEN)
        found = rules.evaluate(snap, usage)
        result = next(r for r in of(found, "OBAAF-SET-011") if r["subject"].endswith("#d"))
        self.assertEqual(result["state"], "cannot-tell")
        self.assertIn("so the checker cannot tell which", result["message"])

    def test_a_step_in_a_parallel_group_keeps_the_checkers_number(self):
        # The review of slice 2b.13: the flattened list called the second step written "step 3".
        caller = wf(PR, "  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n      - parallel:\n"
                        "          - run: echo a\n          - uses: ' o/r@v1'\n"
                        "  d:\n    uses: ./.github/workflows/r.yml\n    secrets: inherit\n")
        result, = of(assess(ADMIN, {"ci.yml": caller, "r.yml": self.CALLED}), "OBAAF-SET-011")
        self.assertIn("(step 2 of the job 'a' has uses written as ' o/r@v1'", result["message"])
        self.assertEqual(result["message"].count("has uses written as"), 1)
        usage = usage_of({"ci.yml": caller})
        self.assertTrue(any("job 'a', step 2 has uses written as" in p for p in usage["files"][0]["problems"]))

    def test_the_match_costs_the_length_of_the_problems(self):
        # It cost the number of problems times the number of values: 3 s for 8,000 steps (the review of 2b.13).
        import time
        from obaaf.audit import workflows
        from obaaf.checker import workflow as wf_mod
        text = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n" + "".join(
            f"      - uses: ' o/r{i}@v1'\n" for i in range(8000))
        parsed = wf_mod.parse("x.yml", text)
        started = time.perf_counter()
        restated = workflows._restated(parsed)
        self.assertLess(time.perf_counter() - started, 1.5)
        self.assertEqual(len(restated), 8000)

    def test_space_at_the_end_only_is_one_doubt_too(self):
        # The checker reads past space after a reference with an `@`, so only the audit's doubt is there.
        caller = wf(PR, "  c:\n    uses: \"./.github/workflows/r.yml\"\n    secrets: inherit\n"
                        "  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: \"" + PIN + " \"\n")
        found = assess(ADMIN, {"ci.yml": caller, "r.yml": self.CALLED})
        result, = of(found, "OBAAF-SET-011")
        self.assertEqual(result["message"].count("has uses written as"), 1)


class EmptyStepUsesTest(unittest.TestCase):
    """Item 3."""

    def test_an_empty_or_null_step_uses_is_a_doubt_whatever_the_settings(self):
        for written in ("''", '""', "", "null", "~"):
            files = {"ci.yml": wf(PR, job("test", "", f"      - uses: {written}\n      - run: echo\n"))}
            with self.subTest(written=written):
                reasons = usage_of(files)["files"][0]["may_refuse"]
                self.assertEqual(reasons, ["step 1 of the job 'test' has an empty uses, which names no action, and "
                                           "whether GitHub refuses the file is not established"])
                for entries in (PINNING, FREE, permissions(None)):
                    stopped, maybe = stops(files, entries)
                    self.assertIsNone(stopped)
                    self.assertIn("has an empty uses", maybe)

    def test_a_check_only_that_file_reports_is_cannot_tell(self):
        files = {"ci.yml": wf(PR, job("test", "", "      - uses: ''\n      - run: echo\n"))}
        found = assess(requiring("test", entries=FREE), files)
        self.assertEqual(answered(found, "OBAAF-SET-006"), "cannot-tell")
        before = assess(requiring("test", entries=FREE), one_job(PIN))
        self.assertEqual(answered(before, "OBAAF-SET-006"), "no-finding")

    def test_a_finding_can_become_cannot_tell(self):
        # The review of slice 2b.13: a file GitHub may not run is weighed so by every rule, so a medium finding about
        # it becomes "cannot tell", and `--fail-on medium` can pass where it failed (as for an empty job `uses`).
        files = {"ci.yml": wf(PR, job("test") + job("lint", "", steps("actions/checkout@v4")))}
        before = assess(requiring("test", entries=FREE), files)
        self.assertEqual(answered(before, "OBAAF-SET-008", subject="#lint"), "finding medium")
        files = {"ci.yml": wf(PR, job("test") + job("lint", "", steps("''")))}
        now = assess(requiring("test", entries=FREE), files)
        self.assertEqual(answered(now, "OBAAF-SET-008", subject="#lint"), "cannot-tell")
        called = wf("  workflow_call:\n", job("propose", "    environment: main-only\n",
                                               "      - run: ./propose\n        env:\n"
                                               "          K: ${{ secrets.HELDOUT_TOKEN }}\n"))
        entries = with_environments(ADMIN, [environment("main-only")], secrets={"main-only": ["HELDOUT_TOKEN"]})
        incident = wf("  workflow_dispatch:\n", "  case:\n    uses: ./.github/workflows/w.yml\n")
        self.assertEqual(answered(assess(entries, {"bench.yml": incident, "w.yml": called}), "OBAAF-SET-011"),
                         "finding medium")
        empty = incident + "  lint:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ''\n"
        self.assertEqual(answered(assess(entries, {"bench.yml": empty, "w.yml": called}), "OBAAF-SET-011"),
                         "cannot-tell")

    def test_a_step_without_uses_and_a_value_of_only_space_are_as_before(self):
        files = {"ci.yml": wf(PR, job("test", "", "      - run: echo\n"))}
        self.assertEqual(usage_of(files)["files"][0]["may_refuse"], [])
        spaced = {"ci.yml": wf(PR, job("test", "", "      - uses: '   '\n"))}
        reasons = usage_of(spaced)["files"][0]["may_refuse"]
        self.assertEqual(len(reasons), 1)
        self.assertIn("with space or a line break at its start", reasons[0])

    def test_a_uses_that_is_not_text_is_the_checkers_problem_as_before(self):
        files = {"ci.yml": wf(PR, job("test", "", "      - uses: 0\n")),
                 "b.yml": wf(PR, job("b", "", "      - uses: false\n"))}
        for file in usage_of(files)["files"]:
            with self.subTest(file["path"]):
                self.assertFalse(any("empty uses" in r for r in file["may_refuse"]))
                self.assertTrue(file["doubt"])


class UsesInWordsTest(unittest.TestCase):
    """Item 4."""

    def test_what_a_message_shows(self):
        cases = {
            "actions/checkout@v4": '"actions/checkout@v4"',
            "   ": "a reference that is only space",
            "\n": "a reference that is only a line break",
            " \n": "a reference that is only space and a line break",
            "\t": "a reference that is only a tab",
            "\u00a0": "a reference that is only space",
            "\x1f": "a reference that is only another blank character",
            " actions/x@v1": '"actions/x@v1" with space before it',
            PIN + "\n": f'"{PIN}" with a line break after it',
            " " + PIN + "\n": f'"{PIN}" with space before it and a line break after it',
            "''": "\"''\"",
        }
        for value, shown in cases.items():
            with self.subTest(repr(value)):
                self.assertEqual(rules._uses_q(value), shown)

    def test_the_messages_of_the_issue(self):
        stopped, _ = stops(one_job("'   '"), PINNING)
        self.assertIn("it uses a reference that is only space, so GitHub refuses it", stopped)
        stopped, _ = stops(one_job('"\\n"'), PINNING)
        self.assertIn("it uses a reference that is only a line break, so GitHub refuses it", stopped)
        found = assess(PINNING, one_job(f'" {PIN}\\n"'))
        result, = [r for r in found["results"] if r["rule"] == "OBAAF-SET-015"]
        self.assertIn(f'uses "{PIN}" with space before it and a line break after it. Whether', result["message"])
        self.assertNotIn('?"', result["message"])

    def test_a_long_value_is_still_cut(self):
        long = " " + "a" * 300 + "@v1"
        shown = rules._uses_q(long, 100)
        self.assertTrue(shown.endswith('…" with space before it'))


if __name__ == "__main__":
    unittest.main()
