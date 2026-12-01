"""The settings audit reads the repository's own self-hosted runners (flagship slice 2b.10, issue #456 item 4).

GitHub's REST reference, "List self-hosted runners for a repository" (read on 2026-11-30): it needs the
"Administration" repository permission (read) and admin access; each runner has `id`, `name`, `os`, `status`,
`busy`, `ephemeral`, `version` and `labels` (`id`, `name`, `type`). The answers here are written by hand in that
shape; none was read from GitHub with a token that may see the list.
"""

import copy
import json
import unittest

from helpers import TempDir
from test_settings_audit import R, REPO, TOKEN, entry_for, recording, take
from test_settings_rules import assess_files, job, of, status, with_body, workflow

from obaaf.audit import drift, report, settings as settings_mod, snapshot as snapshot_mod

RUNNERS = f"{R}/actions/runners?per_page=100"
APPROVAL = f"{R}/actions/permissions/fork-pr-contributor-approval"
ADMIN = recording("admin-token")
QUIET = {"ci.yml": workflow("  pull_request:\n", job("build"))}
NAMED = {"ci.yml": workflow("  pull_request:\n", "  build:\n    runs-on: [self-hosted, linux]\n    steps:\n"
                                                  "      - run: make\n")}


def runner(name, ephemeral=False, labels=("self-hosted", "Linux", "X64"), custom=(), **extra):
    item = {"id": 1, "name": name, "os": "linux", "status": "online", "busy": False, "ephemeral": ephemeral,
            "version": "2.323.0",
            "labels": [{"id": n, "name": label, "type": "read-only"} for n, label in enumerate(labels, 1)]
            + [{"id": 100 + n, "name": label, "type": "custom"} for n, label in enumerate(custom)]}
    item.update(extra)
    if ephemeral is None:
        del item["ephemeral"]
    return item


def with_runners(entries, *runners, total=None):
    def change(body):
        body["runners"] = list(runners)
        body["total_count"] = len(runners) if total is None else total
    return with_body(entries, RUNNERS, change)


def owned_by_user(entries):
    out = copy.deepcopy(entries)
    entry_for(out, R)["body"]["owner"]["type"] = "User"
    return out


class ReaderTest(unittest.TestCase):
    def test_what_is_kept_of_each_runner(self):
        snap, transport = take(with_runners(ADMIN, runner("build-02", custom=("gpu",)),
                                            runner("jit-7f3a", ephemeral=True, status="offline", busy=True)),
                               token=TOKEN)
        self.assertEqual(transport.missing, [])
        self.assertEqual(snap["settings"]["self_hosted_runners"], {"status": "read", "value": [
            {"name": "build-02", "os": "linux", "ephemeral": False, "labels": [
                {"name": "Linux", "type": "read-only"}, {"name": "X64", "type": "read-only"},
                {"name": "gpu", "type": "custom"}, {"name": "self-hosted", "type": "read-only"}]},
            {"name": "jit-7f3a", "os": "linux", "ephemeral": True, "labels": [
                {"name": "Linux", "type": "read-only"}, {"name": "X64", "type": "read-only"},
                {"name": "self-hosted", "type": "read-only"}]}]})
        # The id, status, busy flag and version change between reads, and no rule weighs them.
        self.assertNotIn("online", json.dumps(snap["settings"]["self_hosted_runners"]))

    def test_without_a_token_it_is_not_asked_for(self):
        snap, transport = take(recording("public-no-token"))
        entry = snap["settings"]["self_hosted_runners"]
        self.assertEqual((entry["status"], entry["reason_code"]), ("unread", "no_token"))
        self.assertEqual(entry["needs"], '"Administration" repository permission (read)')
        self.assertNotIn(RUNNERS, [path for path, _ in transport.seen])

    def test_a_refusal_is_unread_with_what_github_would_accept(self):
        snap, _ = take(recording("workflow-token"), token=TOKEN)
        entry = snap["settings"]["self_hosted_runners"]
        self.assertEqual((entry["status"], entry["reason_code"], entry["accepted_permissions"]),
                         ("unread", "forbidden", "administration=read"))

    def test_answers_of_another_shape_are_unread_never_a_guess(self):
        cases = {
            "two runners with one name": with_runners(ADMIN, runner("a"), runner("a")),
            "a runner with no labels list": with_runners(ADMIN, {k: v for k, v in runner("a").items() if k != "labels"}),
            "a runner with no name": with_runners(ADMIN, {k: v for k, v in runner("a").items() if k != "name"}),
            "a label with no name": with_runners(ADMIN, runner("a") | {"labels": [{"id": 1, "type": "custom"}]}),
            "a count that disagrees": with_runners(ADMIN, runner("a"), total=2),
            "ephemeral that is not true or false": with_runners(ADMIN, runner("a", ephemeral="no")),
        }
        for why, entries in cases.items():
            entry = take(entries, token=TOKEN)[0]["settings"]["self_hosted_runners"]
            self.assertEqual((entry["status"], entry["reason_code"]), ("unread", "unexpected"), why)

    def test_ephemeral_not_given_is_not_known(self):
        snap, _ = take(with_runners(ADMIN, runner("a", ephemeral=None)), token=TOKEN)
        self.assertIsNone(snap["settings"]["self_hosted_runners"]["value"][0]["ephemeral"])

    def test_the_report_lists_each_runner(self):
        snap, _ = take(with_runners(ADMIN, runner("build-02", custom=("gpu",)), runner("jit", ephemeral=True),
                                    runner("odd", ephemeral=None)), token=TOKEN)
        text = report.to_text(snap)
        self.assertIn('"build-02" (linux, not ephemeral): labels "Linux", "X64", "gpu", "self-hosted"', text)
        self.assertIn('"jit" (linux, ephemeral)', text)
        self.assertIn('"odd" (linux, not said whether ephemeral)', text)
        empty, _ = take(ADMIN, token=TOKEN)
        self.assertIn("none is registered to the repository (runners of the organisation and larger runners are not "
                      "in this list, and runners registered for one job may not be)", report.to_text(empty))


class OlderSnapshotTest(unittest.TestCase):
    """A snapshot written before slice 2b.10 has no entry for the runners. It is read, and the setting is not read
    in it, never "none"."""

    def written_before(self) -> dict:
        snap, _ = take(ADMIN, token=TOKEN)
        del snap["settings"]["self_hosted_runners"]
        return snap

    def test_it_loads_and_the_runners_are_not_recorded(self):
        with TempDir() as tmp:
            snapshot_mod.write(self.written_before(), tmp / "s.json")
            loaded = snapshot_mod.load(tmp / "s.json")
        entry = loaded["settings"]["self_hosted_runners"]
        self.assertEqual((entry["status"], entry["reason_code"]), ("unread", "not_recorded"))
        self.assertEqual(list(loaded["settings"]), [s.key for s in settings_mod.SETTINGS])
        self.assertEqual(snapshot_mod.problems(loaded), [])

    def test_only_a_setting_added_later_may_be_missing(self):
        snap = self.written_before()
        del snap["settings"]["collaborators"]
        self.assertEqual(snapshot_mod.problems(snap), ["no entry for: collaborators"])

    def test_a_runner_of_another_shape_is_refused(self):
        snap, _ = take(with_runners(ADMIN, runner("a")), token=TOKEN)
        for change in (lambda r: r.update(status="online"), lambda r: r.pop("ephemeral"),
                       lambda r: r["labels"].append({"name": "x"}), lambda r: r.update(name=7)):
            bad = copy.deepcopy(snap)
            change(bad["settings"]["self_hosted_runners"]["value"][0])
            self.assertTrue(snapshot_mod.problems(bad))
        bad = copy.deepcopy(snap)
        bad["settings"]["self_hosted_runners"] = {"status": "not_applicable", "reason": "none"}
        self.assertTrue(snapshot_mod.problems(bad))

    def test_the_rule_reads_it_as_not_read(self):
        snap = snapshot_mod.with_added_settings(self.written_before())
        from obaaf.audit import rules, workflows
        with TempDir() as tmp:
            from test_settings_rules import tree
            usage = workflows.read(tree(tmp, QUIET))
        result, = [r for r in rules.evaluate(snap, usage)["results"] if r["rule"] == "OBAAF-SET-014"]
        self.assertEqual(result["state"], "cannot-tell")
        self.assertEqual(result["unread"], ["self_hosted_runners"])
        self.assertIn("(not_recorded)", result["message"])


class ForkPullRequestRuleTest(unittest.TestCase):
    """OBAAF-SET-014 in a public repository whose fork pull requests run without approval for some."""

    def test_a_registered_runner_no_job_names_is_a_finding(self):
        finding, = of(assess_files(with_runners(ADMIN, runner("build-02")), QUIET), "OBAAF-SET-014")
        self.assertEqual((finding["state"], finding["severity"]), ("finding", "high"))
        self.assertIn("1 self-hosted runner is registered to the repository", finding["message"])
        self.assertIn('required only for "first_time_contributors"', finding["message"])
        self.assertIn('not known to be ephemeral, so able to keep what one job leaves for the next: "build-02"',
                      finding["message"])

    def test_only_ephemeral_runners_are_still_a_finding_and_say_so(self):
        finding, = of(assess_files(with_runners(ADMIN, runner("a", ephemeral=True), runner("b", ephemeral=True)),
                                   QUIET), "OBAAF-SET-014")
        self.assertEqual(finding["severity"], "high")
        self.assertIn("2 self-hosted runners are registered", finding["message"])
        self.assertIn("The 2 runners registered to the repository are ephemeral: each takes one job.",
                      finding["message"])

    def test_a_runner_github_does_not_say_is_ephemeral_is_counted_as_one_that_is_not(self):
        finding, = of(assess_files(with_runners(ADMIN, runner("a", ephemeral=None), runner("b", ephemeral=True)),
                                   QUIET), "OBAAF-SET-014")
        self.assertIn('the next: "a" (GitHub did not say whether it is ephemeral).', finding["message"])

    def test_a_job_that_names_one_and_the_registered_runners(self):
        finding, = of(assess_files(with_runners(ADMIN, runner("build-02"), runner("jit", ephemeral=True)), NAMED),
                      "OBAAF-SET-014")
        self.assertIn("1 job runs on a self-hosted runner", finding["message"])
        self.assertIn('the next: "build-02".', finding["message"])
        finding, = of(assess_files(ADMIN, NAMED), "OBAAF-SET-014")
        self.assertTrue(finding["message"].endswith("None is registered to the repository itself."))

    def test_an_empty_list_is_cannot_tell_and_says_what_it_does_not_hold(self):
        result, = of(assess_files(ADMIN, QUIET), "OBAAF-SET-014")
        self.assertEqual(result["state"], "cannot-tell")
        self.assertEqual(result["unread"], [])
        self.assertIn("none was registered to the repository when it was read", result["message"])
        # Since slice 2b.16 the organisation's runner groups are read too (here, none may reach the repository), so
        # the message no longer names runners of the organisation as a list it may lack.
        self.assertIn("no runner group of the organisation that may reach it held a self-hosted runner",
                      result["message"])
        self.assertIn("Those lists may not show a runner registered for a single job", result["message"])
        # A repository of a user has no organisation, and so no runner of one.
        result, = of(assess_files(owned_by_user(ADMIN), QUIET), "OBAAF-SET-014")
        self.assertEqual(result["state"], "cannot-tell")
        self.assertNotIn("organisation", result["message"])
        self.assertIn("a runner registered for a single job", result["message"])

    def test_a_list_not_read_is_cannot_tell_naming_it(self):
        refused = copy.deepcopy(ADMIN)
        entry_for(refused, RUNNERS).update(status=403, body={"message": "Resource not accessible by integration"})
        result, = of(assess_files(refused, QUIET), "OBAAF-SET-014")
        self.assertEqual((result["state"], result["unread"]), ("cannot-tell", ["self_hosted_runners"]))
        # Since slice 2b.16 the organisation's runner groups, read here, are said beside it.
        self.assertIn("whether one is registered to the repository is not known", result["message"])
        self.assertIn("\"The repository's own self-hosted runners\" was not read (forbidden)", result["message"])
        # A refused list never counts as an empty one, whatever the jobs say.
        result, = of(assess_files(refused, NAMED), "OBAAF-SET-014")
        self.assertEqual(result["state"], "finding")
        self.assertNotIn("registered", result["message"])

    def test_approval_for_every_outside_contributor_leaves_nothing_to_report(self):
        everyone = with_body(with_runners(ADMIN, runner("build-02")), APPROVAL,
                             lambda body: body.update(approval_policy="all_external_contributors"))
        self.assertEqual(status(assess_files(everyone, QUIET), "OBAAF-SET-014"), "no-finding")

    def test_a_private_repository_is_judged_by_what_forks_are_sent_as_before(self):
        def private(body):
            body.update(private=True, visibility="private")
        entries = with_body(with_runners(ADMIN, runner("build-02")), R, private)
        entries.append({"path": f"{R}/actions/permissions/fork-pr-workflows-private-repos", "status": 200,
                        "headers": {}, "body": {"run_workflows_from_fork_pull_requests": False,
                                                "send_write_tokens_to_workflows": False,
                                                "send_secrets_and_variables": False,
                                                "require_approval_for_fork_pr_workflows": True}})
        self.assertEqual(status(assess_files(entries, QUIET), "OBAAF-SET-014"), "no-finding")


class ReviewCasesTest(unittest.TestCase):
    """Cases the review of slice 2b.10 found."""

    def evaluate(self, snap, files=QUIET):
        from obaaf.audit import rules, workflows
        from test_settings_rules import tree
        with TempDir() as tmp:
            usage = workflows.read(tree(tmp, files))
        return [r for r in rules.evaluate(snap, usage)["results"] if r["rule"] == "OBAAF-SET-014"]

    def partly(self, *runners):
        snap, _ = take(with_runners(ADMIN, *runners), token=TOKEN)
        value = snap["settings"]["self_hosted_runners"]["value"]
        snap["settings"]["self_hosted_runners"] = {
            "status": "partial", "value": value, "needs": "x",
            "problems": [{"key": "2", "what": "the second page", "reason_code": "forbidden", "reason": "refused"}]}
        self.assertEqual(snapshot_mod.problems(snap), [])
        return snap

    def test_a_list_read_in_part_is_never_none(self):
        snap = self.partly()
        self.assertIn("no runner was read", report.to_text(snap))
        self.assertNotIn("none is registered", report.to_text(snap))
        result, = self.evaluate(snap)
        self.assertEqual((result["state"], result["unread"]), ("cannot-tell", ["self_hosted_runners"]))
        self.assertIn("was only partly read", result["message"])

    def test_a_runner_a_list_read_in_part_names_is_there(self):
        result, = self.evaluate(self.partly(runner("build-02")))
        self.assertEqual((result["state"], result["severity"]), ("finding", "high"))
        # Slice 2b.11 (#470 item 4): "at least", and the sentences about the runners are about those read.
        self.assertTrue(result["message"].startswith("At least 1 self-hosted runner is registered"), result["message"])
        self.assertTrue(result["message"].endswith(
            "The list of the repository's runners was read only in part. Of those read, not known to be ephemeral, "
            "so able to keep what one job leaves for the next: \"build-02\"."), result["message"])

    def test_nothing_is_reported_where_actions_is_turned_off(self):
        def off(body):
            body["enabled"] = False
        entries = with_body(with_runners(ADMIN, runner("build-02")), f"{R}/actions/permissions", off)
        for files in (QUIET, NAMED):
            self.assertEqual(status(assess_files(entries, files), "OBAAF-SET-014"), "no-finding")
        from obaaf.audit import rules
        self.assertIn("actions_permissions", next(r for r in rules.RULES if r.id == "OBAAF-SET-014").reads)

    def test_the_fix_does_not_say_moving_the_jobs_is_enough(self):
        from obaaf.audit import rules
        fix = next(r for r in rules.RULES if r.id == "OBAAF-SET-014").fix
        self.assertIn("remove the self-hosted runners registered to the repository", fix)
        self.assertIn("moving the jobs alone is not enough", fix)

    def test_with_the_workflow_files_not_read_a_registered_runner_is_still_a_finding(self):
        # D-173 stated this as a limit; slice 2b.11 (#470 item 3) lifts it: the runner needs no file.
        from obaaf.audit import rules, workflows
        snap, _ = take(with_runners(ADMIN, runner("build-02")), token=TOKEN)
        result, = [r for r in rules.evaluate(snap, workflows.not_read("not part of this test"))["results"]
                   if r["rule"] == "OBAAF-SET-014"]
        self.assertEqual((result["state"], result["severity"]), ("finding", "high"))
        self.assertIn("The workflow files were not read, so whether a job here names one is not known, and that "
                      "does not matter", result["message"])


class DriftTest(unittest.TestCase):
    def snap(self, *runners):
        return take(with_runners(ADMIN, *runners), token=TOKEN)[0]

    def test_ephemeral_runners_coming_and_going_are_not_drift(self):
        result = drift.compare(self.snap(runner("build-02"), runner("jit-1", ephemeral=True)),
                               self.snap(runner("build-02"), runner("jit-2", ephemeral=True)))
        self.assertEqual(result["outcomes"]["self_hosted_runners"], "matches")
        self.assertFalse(drift.failed(result))

    def test_a_persistent_runner_added_or_changed_is_drift(self):
        result = drift.compare(self.snap(runner("build-02")), self.snap(runner("build-02"), runner("build-03")))
        difference, = result["differences"]
        self.assertEqual((difference["setting"], difference["item"], difference["changes"][0]["change"]),
                         ("self_hosted_runners", "build-03", "added"))
        self.assertIn('self-hosted runner "build-03"', drift.to_text(result))
        made_ephemeral = drift.compare(self.snap(runner("build-02")), self.snap(runner("build-02", ephemeral=True)))
        self.assertEqual(made_ephemeral["differences"][0]["changes"][0]["change"], "removed")
        relabelled = drift.compare(self.snap(runner("build-02")), self.snap(runner("build-02", custom=("gpu",))))
        self.assertEqual(relabelled["outcomes"]["self_hosted_runners"], "differs")
        unknown = drift.compare(self.snap(runner("a", ephemeral=None)), self.snap())
        self.assertEqual(unknown["outcomes"]["self_hosted_runners"], "differs")

    def test_two_entries_with_one_name_in_a_file_are_refused_even_if_one_is_ephemeral(self):
        twin = {"name": "a", "os": "linux", "ephemeral": True, "labels": []}
        for first in (True, False):   # the ephemeral one first, then last (the review of slice 2b.10)
            snap = self.snap(runner("a"))
            listed = snap["settings"]["self_hosted_runners"]["value"]
            listed.insert(0 if first else len(listed), dict(twin))
            with self.assertRaises(drift.DriftError, msg=first):
                drift.compare(snap, self.snap(runner("a")))

    def test_an_expected_snapshot_from_before_is_not_compared_when_the_list_is_read_now(self):
        before = self.snap(runner("build-02"))
        del before["settings"]["self_hosted_runners"]
        before = snapshot_mod.with_added_settings(before)
        result = drift.compare(before, self.snap(runner("build-02")))
        self.assertEqual(result["outcomes"]["self_hosted_runners"], "not compared")
        self.assertTrue(drift.failed(result))
        refused, _ = take(recording("workflow-token"), token=TOKEN)
        result = drift.compare(before, refused)
        self.assertEqual(result["outcomes"]["self_hosted_runners"], "not covered")


if __name__ == "__main__":
    unittest.main()
