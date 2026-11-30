"""OBAAF-SET-007 and the routes by which a job reports a required check (flagship slice 2b.15, issue #209 items 5 to 7).

OBAAF-SET-007 asks whether a required check reports on every pull request. It ranks each job that reports the check
by how the job comes to run on a pull request's commit, and gives a finding when the deciding route reports on only
some pull requests (a paths filter, activity types) or on none, unless another route may cover the rest.

Item 7. Every event but pull_request, pull_request_target, push and workflow_dispatch was ranked "never runs on a
pull request's commit". GitHub's page "Events that trigger workflows" (read 2026-11-30) gives each event's
GITHUB_SHA. pull_request_review and pull_request_review_comment have the pull request's own, as pull_request does.
deployment and deployment_status have "Commit to be deployed", release "Last commit in the tagged release",
registry_package "Commit of the published package" and create "Last commit on the created branch or tag": a commit
that something else names, which may be a pull request's head commit. A required check reported only from them got
a false medium, and they were never weighed as covering what a filtered route leaves out. Only the events the page
gives the default branch's last commit (and merge_group, whose runs are the merge queue's) still never run there.

Item 6. Filtered routes were counted by file, because jobs of one file share its filters. Filters are set per event,
so two events of one file may cover every pull request between them, and a finding there could be false. Routes are
now counted by the filter itself: two routes cover the same pull requests only when their filters are the same.

Item 5. When every route that reports the check on every pull request is in a file GitHub may not run, other jobs of
those files, and jobs that never run on a pull request's commit, were counted as other routes, so OBAAF-SET-007 said
"cannot tell" where OBAAF-SET-006 already says it.

Each test fails on the commit before the slice, except those marked as holding before and after.
"""

import unittest

from test_settings_audit_gaps import SHA, steps
from test_settings_bypasses import (ACTIONS_PERMISSIONS, ADMIN, PR, answer, answered, assess, job, of, policy, requiring, wf,
                                    with_policies)

PATHS = "  pull_request:\n    paths: ['src/**']\n"
IGNORE = "  pull_request:\n    paths-ignore: ['src/**']\n"
SCHEDULE = "  schedule:\n    - cron: '0 3 * * *'\n"
WRITES = "permissions:\n  checks: write\n"
LOCAL_ONLY = answer(ADMIN, ACTIONS_PERMISSIONS, {"enabled": True, "allowed_actions": "local_only"})
REMOTE = steps(f"someone/tool@{SHA}")        # an action from another owner: under local_only, GitHub may not run it
COMPUTED = "    name: ${{ 'lint' }}\n"       # a name the audit does not write out


def set007(found, context="lint"):
    return [r for r in of(found, "OBAAF-SET-007") if r["subject"].endswith(f'required check "{context}"')]


def one(found, context="lint"):
    result, = set007(found, context)
    return result


class NamedCommitTest(unittest.TestCase):
    """Item 7: events that run on a commit something else names."""

    EVENTS = ("deployment", "deployment_status", "release", "registry_package", "create")

    def test_a_check_reported_only_from_such_an_event_is_cannot_tell(self):
        for event in self.EVENTS:
            with self.subTest(event=event):
                found = assess(requiring("lint"), {"e2e.yml": wf(f"  {event}:\n", job("lint"))})
                result = one(found)
                self.assertEqual(result["state"], "cannot-tell")
                self.assertIn(f"{event} starts that job on the commit", result["message"])
                self.assertIn("may be a pull request's head commit", result["message"])
                self.assertNotIn("never runs on the commit", result["message"])

    def test_with_a_token_that_may_write_checks_it_is_still_cannot_tell(self):
        found = assess(requiring("lint"), {"e2e.yml": wf("  deployment_status:\n", job("lint"), permissions=WRITES)})
        self.assertIn("may be a pull request's head commit", one(found)["message"])

    def test_it_may_cover_what_a_paths_filter_leaves_out(self):
        for event in self.EVENTS:
            with self.subTest(event=event):
                files = {"ci.yml": wf(PATHS, job("lint")), "e2e.yml": wf(f"  {event}:\n", job("lint"))}
                result = one(assess(requiring("lint"), files))
                self.assertEqual(result["state"], "cannot-tell")
                # It ranks before a paths filter, so it is the route the answer names.
                self.assertIn(f"e2e.yml#lint reports. {event} starts that job", result["message"])

    def test_in_the_same_job_as_the_paths_filter(self):
        found = assess(requiring("lint"), {"ci.yml": wf(PATHS + "  deployment_status:\n", job("lint"))})
        result = one(found)
        self.assertEqual(result["state"], "cannot-tell")
        self.assertIn("deployment_status starts that job on the commit", result["message"])

    def test_an_event_github_does_not_list_is_read_the_same_way(self):
        # commit_comment is not on GitHub's page; what commit it runs on is not known, so it fails closed.
        found = assess(requiring("lint"), {"c.yml": wf("  commit_comment:\n", job("lint"))})
        self.assertEqual(one(found)["state"], "cannot-tell")

    def test_a_misspelling_in_lower_case_is_read_the_same_way(self):
        # The fifth review of 2b.15: a name in lower-case letters and underscores raises no problem with the file, so
        # its job is counted, and what commit such an event runs on is not known.
        found = assess(requiring("lint"), {"c.yml": wf("  scheduled:\n", job("lint"))})
        self.assertIn("scheduled starts that job on the commit", one(found)["message"])

    def test_events_on_the_default_branch_still_never_run_there(self):
        # Holds before and after: GitHub gives "Last commit on default branch" for these.
        for on in (SCHEDULE, "  issue_comment:\n", "  workflow_run:\n    workflows: [CI]\n", "  check_suite:\n",
                   "  repository_dispatch:\n", "  status:\n", "  merge_group:\n"):
            with self.subTest(on=on):
                found = assess(requiring("lint"), {"n.yml": wf(on, job("lint"))})
                result = one(found)
                self.assertEqual((result["state"], result["severity"]), ("finding", "medium"))
                self.assertIn("never runs on the commit of a pull request", result["message"])

    def test_a_default_branch_event_is_no_rival(self):
        # Holds before and after.
        files = {"ci.yml": wf(PATHS, job("lint")), "n.yml": wf("  issue_comment:\n", job("lint"))}
        self.assertEqual(answered(assess(requiring("lint"), files), "OBAAF-SET-007"), "finding medium")


class ReviewTest(unittest.TestCase):
    """Item 7: pull_request_review and pull_request_review_comment run on the pull request's own commit."""

    def test_a_check_reported_only_on_review_is_a_finding_that_says_so(self):
        for event in ("pull_request_review", "pull_request_review_comment"):
            for permissions in ("permissions:\n  contents: read\n", WRITES):
                with self.subTest(event=event, permissions=permissions):
                    found = assess(requiring("lint"), {"r.yml": wf(f"  {event}:\n", job("lint"),
                                                                    permissions=permissions)})
                    result = one(found)
                    self.assertEqual((result["state"], result["severity"]), ("finding", "medium"))
                    self.assertIn(f"only through {event}", result["message"])
                    self.assertIn("not whenever a pull request is opened or updated", result["message"])
                    self.assertNotIn("never runs on the commit", result["message"])

    def test_its_activity_types_are_named(self):
        found = assess(requiring("lint"), {"r.yml": wf("  pull_request_review:\n    types: [submitted]\n",
                                                       job("lint"))})
        self.assertIn("dismissed (limited here to submitted), not whenever", one(found)["message"])

    def test_it_may_cover_what_a_paths_filter_leaves_out(self):
        files = {"ci.yml": wf(PATHS, job("lint")), "r.yml": wf("  pull_request_review:\n", job("lint"))}
        result = one(assess(requiring("lint"), files))
        self.assertEqual(result["state"], "cannot-tell")
        self.assertIn("r.yml#lint may also report it", result["message"])

    def test_both_review_events_are_still_a_finding(self):
        # The review of 2b.15: the two events were counted as two filters that might cover every pull request.
        for on in ("  pull_request_review:\n  pull_request_review_comment:\n",
                   "  pull_request_review:\n    types: [submitted]\n  pull_request_review_comment:\n"):
            with self.subTest(on=on):
                result = one(assess(requiring("lint"), {"r.yml": wf(on, job("lint"))}))
                self.assertEqual((result["state"], result["severity"]), ("finding", "medium"), result["message"])
                self.assertIn("only through pull_request_review, pull_request_review_comment, which GitHub runs when "
                              "a review is submitted", result["message"])
                self.assertIn("or a comment on the pull request's diff is created, edited or deleted",
                              result["message"])

    def test_a_review_route_in_two_files_counts_once(self):
        # Holds before and after (before, both were ranked as never running on a pull request's commit).
        files = {"a.yml": wf("  pull_request_review:\n", job("lint")),
                 "b.yml": wf("  pull_request_review_comment:\n", job("x", "    name: lint\n"))}
        self.assertEqual(answered(assess(requiring("lint"), files), "OBAAF-SET-007"), "finding medium")

    def test_beside_a_route_on_every_pull_request_nothing_is_said(self):
        # Holds before and after.
        found = assess(requiring("lint"), {"ci.yml": wf(PR + "  pull_request_review:\n", job("lint"))})
        self.assertEqual(set007(found), [])


class EventsOnlyInIfTest(unittest.TestCase):
    """The review of 2b.15: in a file callers may use, the checker adds to a job the events its `if:` names, for callers
    in other repositories. A called job reports under its caller's name, so only the file's own events count.

    Each holds before and after the slice; its first version failed them."""

    MATRIX = "    strategy:\n      matrix:\n        os: [a]\n"

    def test_a_dispatch_only_matrix_job(self):
        on = "  workflow_dispatch:\n  workflow_call:\n"
        cond = "    if: github.event_name == 'pull_request_review' || github.event_name == 'workflow_dispatch'\n"
        result = one(assess(requiring("lint (a)"), {"ci.yml": wf(on, job("lint", self.MATRIX + cond))}), "lint (a)")
        self.assertEqual(result["state"], "cannot-tell", result["message"])
        self.assertNotIn("pull_request_review", result["message"])

    def test_a_calling_job(self):
        called = "name: C\non:\n  workflow_call:\npermissions:\n  contents: read\njobs:\n" + job("t")
        caller = ("  ci:\n    if: github.event_name == 'pull_request_review' || github.event_name == 'workflow_dispatch'\n"
                  "    uses: ./.github/workflows/called.yml\n")
        found = assess(requiring("ci / t"), {"called.yml": called,
                                             "x.yml": wf("  workflow_dispatch:\n  workflow_call:\n", caller)})
        self.assertEqual(answered(found, "OBAAF-SET-007"), "cannot-tell")

    def test_a_named_event_in_if_does_not_hide_a_paths_finding(self):
        on = PATHS + "  workflow_call:\n"
        cond = "    if: github.event_name == 'pull_request' || github.event_name == 'deployment_status'\n"
        found = assess(requiring("lint (a)"), {"ci.yml": wf(on, job("lint", self.MATRIX + cond))})
        self.assertEqual(answered(found, "OBAAF-SET-007"), "finding medium")


class CostTest(unittest.TestCase):
    """The second review of 2b.15: an entry for every "named" event in every job's answer, kept for the run, took
    gigabytes on a 600 KB file of 40,000 events; the base finished it."""

    def test_named_events_are_one_entry(self):
        from obaaf.audit import rules
        file = {"path": "w", "triggers": {f"ev{n}": {} for n in range(5000)}}
        routes = rules._event_routes(file, {"triggers": []}, "main", skipped=True)
        self.assertEqual(routes, {None: "named"})
        self.assertEqual(len(rules._named_events(file, {"triggers": []}, True)), 5000)


class OwnEventsTest(unittest.TestCase):
    """The second review of 2b.15: a message about a job that never runs on a pull request's commit listed the events
    only its `if:` names, so it said pull_request_review "never runs on the commit of a pull request"."""

    def test_the_message_names_only_the_events_that_start_the_job(self):
        on = SCHEDULE + "  workflow_call:\n"
        body = ("    strategy:\n      matrix:\n        os: [a]\n"
                "    if: github.event_name == 'pull_request_review' || github.event_name == 'schedule'\n")
        for permissions in ("permissions:\n  contents: read\n", WRITES):
            with self.subTest(permissions=permissions):
                found = assess(requiring("lint (a)"), {"ci.yml": wf(on, job("lint", body), permissions=permissions)})
                message = one(found, "lint (a)")["message"]
                self.assertIn("started only by schedule, workflow_call, which never runs", message)
                self.assertNotIn("pull_request_review", message)


class NeverMessageTest(unittest.TestCase):
    """The third review of 2b.15: the message must still name workflow_run when the checker has put its stand-in for a
    workflow_run after trusted events in the job's events, and it named callers' events and, for a job whose `if:`
    rules out every event, nothing at all (both before the slice too)."""

    WR = "  workflow_run:\n    workflows: [CI]\n    types: [completed]\n"
    TRUSTED = "    if: github.event.workflow_run.event == 'push'\n"
    MATRIX = "    strategy:\n      matrix:\n        os: [a]\n"

    def test_workflow_run_is_named(self):
        for on, context, body, events in ((self.WR, "lint", self.TRUSTED, "workflow_run"),
                                          (SCHEDULE + self.WR, "lint", self.TRUSTED, "schedule, workflow_run"),
                                          (self.WR, "lint (a)", self.MATRIX + self.TRUSTED,
                                           "workflow_run (after push, release, dispatch or schedule)")):
            with self.subTest(on=on, context=context):
                found = assess(requiring(context), {"n.yml": wf(on, job("lint", body))})
                self.assertIn(f"started only by {events}, which never runs", one(found, context)["message"])

    def test_a_callers_events_are_not_named(self):
        called = wf(SCHEDULE + "  workflow_call:\n", job("t"))
        caller = wf(PR, "  ci:\n    uses: ./.github/workflows/c.yml\n")
        message = one(assess(requiring("t"), {"c.yml": called, "ci.yml": caller}), "t")["message"]
        self.assertIn("started only by schedule, workflow_call, which never runs", message)

    def test_a_job_whose_if_rules_out_every_event(self):
        body = self.MATRIX + "    if: github.event_name == 'push'\n"
        message = one(assess(requiring("lint (a)"), {"n.yml": wf(SCHEDULE, job("lint", body))}), "lint (a)")["message"]
        self.assertIn("that job runs for none of its workflow's events (its `if:`, or a job it needs, rules each out), "
                      "so never on the commit of a pull request", message)
        # The fourth review of 2b.15: a job it needs can rule them out too.
        jobs = job("a", "    if: github.event_name == 'push'\n") + job("b", "    needs: a\n" + self.MATRIX)
        message = one(assess(requiring("b (a)"), {"n.yml": wf(SCHEDULE, jobs)}), "b (a)")["message"]
        self.assertIn("(its `if:`, or a job it needs, rules each out)", message)

    def test_events_an_actions_policy_blocks_are_named_as_blocked(self):
        # The fourth review of 2b.15: the message named a blocked pull_request as an event that never runs on a pull
        # request's commit.
        everywhere = {"workflow_path": {"include": ["~ALL"], "exclude": []},
                      "repository_name": {"include": ["~ALL"], "exclude": []}}
        for body, context in (("", "lint"), (self.MATRIX, "lint (a)")):
            with self.subTest(context=context):
                entries = with_policies(requiring(context), [policy(7, everywhere, ["schedule"])])
                message = one(assess(entries, {"n.yml": wf(PR + SCHEDULE, job("lint", body))}), context)["message"]
                self.assertIn("started only by schedule (an enforced Actions policy blocks pull_request for its "
                              "workflow), which never runs", message)
        entries = with_policies(requiring("lint"), [policy(7, everywhere, ["push"])])
        message = one(assess(entries, {"n.yml": wf(PR, job("lint"))}))["message"]
        self.assertIn("an enforced Actions policy blocks pull_request for its workflow, so that job never runs on the "
                      "commit of a pull request", message)
        # The fifth review of 2b.15: the checker's stand-in for a workflow_run is blocked with workflow_run, and
        # workflow_call, how other workflows call this one, is not named as an event a policy blocks.
        entries = with_policies(requiring("lint (a)"), [policy(7, everywhere, ["schedule"])])
        message = one(assess(entries, {"n.yml": wf(self.WR, job("lint", self.MATRIX + self.TRUSTED))}),
                      "lint (a)")["message"]
        self.assertIn("an enforced Actions policy blocks workflow_run (after push, release, dispatch or schedule) for "
                      "its workflow, so that job never runs", message)
        entries = with_policies(requiring("lint"), [policy(7, everywhere, ["schedule"])])
        message = one(assess(entries, {"n.yml": wf(SCHEDULE + "  workflow_call:\n", job("lint"))}))["message"]
        self.assertIn("started only by schedule, workflow_call, which never runs", message)
        # A plain job skipped by `if:` reports as passed on each event of its file, which the message names.
        message = one(assess(requiring("lint"), {"n.yml": wf(SCHEDULE, job("lint", "    if: github.event_name == "
                                                                              "'push'\n"))}))["message"]
        self.assertIn("started only by schedule, which never runs", message)


class SharedNameTest(unittest.TestCase):
    """Item 7 for OBAAF-SET-008: a job that may run on a pull request's commit and reports a name another job reports."""

    def test_a_deployment_or_review_job_reporting_the_same_name_is_weighed(self):
        for on in ("  deployment_status:\n", "  pull_request_review:\n"):
            with self.subTest(on=on):
                files = {"ci.yml": wf(PR, job("lint")), "e2e.yml": wf(on, job("x", "    name: lint\n"))}
                found = assess(requiring("lint"), files)
                result, = [r for r in of(found, "OBAAF-SET-008") if r["subject"].endswith("ci.yml#lint")]
                self.assertEqual(result["state"], "cannot-tell")
                self.assertIn("which another job reports too", result["message"])

    def test_a_default_branch_job_reporting_the_same_name_is_not(self):
        # Holds before and after.
        files = {"ci.yml": wf(PR, job("lint")), "n.yml": wf(SCHEDULE, job("x", "    name: lint\n"))}
        self.assertEqual(answered(assess(requiring("lint"), files), "OBAAF-SET-008"), "no-finding")


class FilterPerEventTest(unittest.TestCase):
    """Item 6: filters are set per event, so routes are counted by their filter, not by their file."""

    def test_two_events_of_one_file_with_different_filters(self):
        on = PATHS + "  push:\n    paths-ignore: ['src/**']\n"
        jobs = (job("a", "    name: lint\n    if: github.event_name == 'pull_request'\n")
                + job("b", "    name: lint\n    if: github.event_name == 'push'\n"))
        for label, files in (("two jobs", {"ci.yml": wf(on, jobs)}), ("one job", {"ci.yml": wf(on, job("lint"))})):
            with self.subTest(label):
                result = one(assess(requiring("lint"), files))
                self.assertEqual(result["state"], "cannot-tell")
                self.assertIn("may cover every pull request between them", result["message"])

    def test_two_kinds_of_activity_in_one_file(self):
        on = "  pull_request:\n    types: [opened]\n  pull_request_target:\n    types: [synchronize]\n"
        jobs = job("lint", "    if: github.event_name == 'pull_request'\n") + job(
            "x", "    name: lint\n    if: github.event_name == 'pull_request_target'\n")
        self.assertEqual(one(assess(requiring("lint"), {"ci.yml": wf(on, jobs)}))["state"], "cannot-tell")

    def test_the_same_filter_on_push_and_pull_request_leaves_the_same_pull_requests_out(self):
        # Holds before and after: a pull request that never touches src/ is missed by both.
        on = PATHS + "  push:\n    paths: ['src/**']\n"
        self.assertEqual(answered(assess(requiring("lint"), {"ci.yml": wf(on, job("lint"))}), "OBAAF-SET-007"),
                         "finding medium")

    def test_the_same_filter_on_pull_request_and_pull_request_target(self):
        # Holds before and after the slice; its first version said their filters differed (the review of 2b.15). The
        # same paths, and the same activity types, leave the same pull requests out on both events.
        for on in (PATHS + "  pull_request_target:\n    paths: ['src/**']\n",
                   "  pull_request:\n    types: [labeled]\n  pull_request_target:\n    types: [labeled]\n"):
            with self.subTest(on=on):
                self.assertEqual(answered(assess(requiring("lint"), {"ci.yml": wf(on, job("lint"))}),
                                          "OBAAF-SET-007"), "finding medium")

    def test_the_same_filter_in_two_files_leaves_the_same_pull_requests_out(self):
        files = {"a.yml": wf(PATHS, job("lint")), "b.yml": wf(PATHS, job("x", "    name: lint\n"))}
        result = one(assess(requiring("lint"), files))
        self.assertEqual((result["state"], result["severity"]), ("finding", "medium"))
        self.assertIn("runs only when certain paths change", result["message"])

    def test_different_filters_in_two_files_may_still_cover(self):
        # Holds before and after.
        files = {"a.yml": wf(PATHS, job("lint")), "b.yml": wf(IGNORE, job("lint"))}
        self.assertEqual(one(assess(requiring("lint"), files))["state"], "cannot-tell")

    def test_a_filter_written_otherwise_is_never_taken_for_the_same(self):
        # Holds before and after; the first version of the slice took `paths` and `paths-ignore` with no value for
        # one filter (the review of 2b.15). One list in another order, or a value that is not text, may let other
        # pull requests through.
        for first, other in (("  pull_request:\n    paths: ['lib/**', 'src/**']\n",
                              "  pull_request:\n    paths: ['src/**', 'lib/**']\n"),
                             ("  pull_request:\n    paths: [3]\n", "  pull_request:\n    paths: [3]\n"),
                             ("  pull_request:\n    paths: {a: b}\n", "  pull_request:\n    paths: {a: b}\n"),
                             # The review of 2b.15: written with no value, `paths` and `paths-ignore` were one key.
                             ("  pull_request:\n    paths:\n", "  pull_request:\n    paths-ignore:\n")):
            with self.subTest(first=first, other=other):
                files = {"a.yml": wf(first, job("lint")), "b.yml": wf(other, job("x", "    name: lint\n"))}
                self.assertEqual(one(assess(requiring("lint"), files))["state"], "cannot-tell")

    def test_the_same_activity_types_in_two_files(self):
        on = "  pull_request:\n    types: [labeled]\n"
        files = {"a.yml": wf(on, job("lint")), "b.yml": wf("  pull_request:\n    types: [labeled, labeled]\n",
                                                            job("lint"))}
        self.assertEqual(answered(assess(requiring("lint"), files), "OBAAF-SET-007"), "finding medium")


class AlwaysInAFileThatMayNotRunTest(unittest.TestCase):
    """Item 5: what OBAAF-SET-006 already says is not said again."""

    def test_another_job_of_the_same_file_adds_nothing(self):
        files = {"a.yml": wf(PR + "  workflow_dispatch:\n", job("lint", steps=REMOTE) + job("x", COMPUTED))}
        found = assess(requiring("lint", entries=LOCAL_ONLY), files)
        self.assertEqual(set007(found), [])
        self.assertEqual(answered(found, "OBAAF-SET-006"), "cannot-tell")

    def test_a_job_that_never_runs_on_a_pull_requests_commit_adds_nothing(self):
        for other in (wf(SCHEDULE, job("lint", steps=REMOTE)), wf(SCHEDULE, job("x", COMPUTED))):
            with self.subTest(other=other):
                files = {"a.yml": wf(PR, job("lint", steps=REMOTE)), "b.yml": other}
                found = assess(requiring("lint", entries=LOCAL_ONLY), files)
                self.assertEqual(set007(found), [])
                self.assertEqual(answered(found, "OBAAF-SET-006"), "cannot-tell")

    def test_a_route_of_its_own_elsewhere_still_counts(self):
        # Holds before and after: if the first file does not run, the second file's paths filter decides.
        files = {"a.yml": wf(PR, job("lint", steps=REMOTE)), "c.yml": wf(PATHS, job("x", COMPUTED))}
        self.assertEqual(one(assess(requiring("lint", entries=LOCAL_ONLY), files))["state"], "cannot-tell")


if __name__ == "__main__":
    unittest.main()
