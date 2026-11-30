"""The settings audit's runner limits that slice 2b.10 stated (flagship slice 2b.11, issue #470 items 3 and 4).

- OBAAF-SET-014 runs when the workflow files were not read: a runner registered to the repository, and what a
  private repository sends to fork pull requests, are findings whatever the files say (item 3).
- A runner list read only in part says "at least", and its sentences are about the runners read (item 4).
- A snapshot file that names one thing twice is refused when it is read, as the reader refuses such an answer and
  drift refuses such a file (item 3).
- The report's sentence about rules without the workflow files is worked out from the rules.

The answers are written by hand in the shape slice 2b.10 recorded from GitHub's REST reference; none was read from
GitHub with a token that may see the runners.
"""

import copy
import unittest

from helpers import TempDir
from test_settings_audit import R, TOKEN, recording, take
from test_settings_rules import tree, with_body, workflow
from test_settings_runners import ADMIN, QUIET, runner, with_runners

from obaaf.audit import report, rules, snapshot as snapshot_mod, workflows

NOT_READ = workflows.not_read("not part of this test")
PRIVATE_FORKS = f"{R}/actions/permissions/fork-pr-workflows-private-repos"


def set014(snap, usage=NOT_READ):
    return [r for r in rules.evaluate(snap, usage)["results"] if r["rule"] == "OBAAF-SET-014"]


def rule_status(snap, usage=NOT_READ, rule="OBAAF-SET-014"):
    return next(r for r in rules.evaluate(snap, usage)["rules"] if r["id"] == rule)


def private(entries, **sent):
    out = with_body(entries, R, lambda body: body.update(private=True, visibility="private"))
    out.append({"path": PRIVATE_FORKS, "status": 200, "headers": {},
                "body": {"run_workflows_from_fork_pull_requests": True,
                         "send_write_tokens_to_workflows": sent.get("tokens", False),
                         "send_secrets_and_variables": sent.get("secrets", False),
                         "require_approval_for_fork_pr_workflows": False}})
    return out


def snap_of(entries):
    return take(entries, token=TOKEN)[0]


def partly(snap, key="self_hosted_runners"):
    snap = copy.deepcopy(snap)
    value = snap["settings"][key]["value"]
    snap["settings"][key] = {"status": "partial", "value": value, "needs": "x",
                             "problems": [{"key": "2", "what": "the second page", "reason_code": "forbidden",
                                           "reason": "refused"}]}
    assert snapshot_mod.problems(snap) == [], snapshot_mod.problems(snap)
    return snap


class WithoutTheFilesTest(unittest.TestCase):
    """#470 item 3: OBAAF-SET-014 no longer waits for files it does not need."""

    def test_the_rule_is_marked_and_is_the_only_one(self):
        either = [r.id for r in rules.RULES if r.runs_without_files]
        self.assertEqual(either, ["OBAAF-SET-014"])
        self.assertTrue(all(r.files for r in rules.RULES if r.runs_without_files))

    def test_a_registered_persistent_runner_is_high(self):
        result, = set014(snap_of(with_runners(ADMIN, runner("build-02"))))
        self.assertEqual((result["state"], result["severity"]), ("finding", "high"))
        self.assertTrue(result["message"].startswith("1 self-hosted runner is registered to the repository"))
        self.assertIn("The workflow files were not read, so whether a job here names one is not known", result["message"])
        self.assertNotIn("No job here names one", result["message"])
        self.assertTrue(result["message"].endswith('so able to keep what one job leaves for the next: "build-02".'))

    def test_registered_runners_that_are_all_ephemeral_are_still_high(self):
        # As D-173 decided with the files read: a fork's workflow can still name the runner.
        result, = set014(snap_of(with_runners(ADMIN, runner("j1", ephemeral=True), runner("j2", ephemeral=True))))
        self.assertEqual((result["state"], result["severity"]), ("finding", "high"))
        self.assertIn("The 2 runners registered to the repository are ephemeral: each takes one job.", result["message"])

    def test_no_runner_registered_is_cannot_tell_and_says_why(self):
        result, = set014(snap_of(with_runners(ADMIN)))
        self.assertEqual(result["state"], "cannot-tell")
        self.assertIn("The workflow files were not read, so whether a job here names one is not known, and none "
                      "was registered to the repository when it was read", result["message"])
        self.assertNotIn("No job here names one", result["message"])

    def test_the_runners_not_read_is_cannot_tell_naming_them(self):
        # The administrator's answers, but the runners refused as the workflow token's recording has them refused.
        from test_settings_audit import entry_for
        from test_settings_runners import RUNNERS
        refused = copy.deepcopy(ADMIN)
        entry_for(refused, RUNNERS).update(copy.deepcopy(entry_for(recording("workflow-token"), RUNNERS)))
        snap = snap_of(refused)
        self.assertEqual(snap["settings"]["self_hosted_runners"]["status"], "unread")
        result, = set014(snap)
        self.assertEqual(result["state"], "cannot-tell")
        self.assertIn("self_hosted_runners", result["unread"])

    def test_approval_for_every_outside_contributor_is_no_finding_saying_what_was_compared(self):
        everyone = with_body(with_runners(ADMIN, runner("build-02")), f"{R}/actions/permissions/fork-pr-contributor-approval",
                             lambda body: body.update(approval_policy="all_external_contributors"))
        found = rule_status(snap_of(everyone))
        self.assertEqual(found["status"], "no-finding")
        self.assertIn("the workflow files were not read", found["note"])

    def test_actions_turned_off_is_still_nothing(self):
        def off(body):
            body["enabled"] = False
        entries = with_body(with_runners(ADMIN, runner("build-02")), f"{R}/actions/permissions", off)
        self.assertEqual(rule_status(snap_of(entries))["status"], "no-finding")

    def test_a_private_repository_needs_no_file(self):
        result, = set014(snap_of(private(ADMIN, secrets=True)))
        self.assertEqual((result["state"], result["severity"]), ("finding", "high"))
        self.assertIn("are sent secrets and variables", result["message"])
        self.assertEqual(rule_status(snap_of(private(ADMIN)))["status"], "no-finding")

    def test_the_same_answer_with_the_files_read_and_with_a_job_that_names_none(self):
        # Reading files that name no self-hosted runner changes only the sentence about them.
        snap = snap_of(with_runners(ADMIN, runner("build-02")))
        without, = set014(snap)
        with TempDir() as tmp:
            usage = workflows.read(tree(tmp, QUIET))
        withf, = set014(snap, usage)
        self.assertEqual((without["state"], without["severity"]), (withf["state"], withf["severity"]))
        self.assertEqual(withf["message"].replace(
            "No job here names one", "The workflow files were not read, so whether a job here names one is not known"),
            without["message"])

    def test_other_rules_that_need_the_files_still_cannot_tell(self):
        evaluated = rules.evaluate(snap_of(with_runners(ADMIN, runner("build-02"))), NOT_READ)
        for rule in rules.RULES:
            entry = next(r for r in evaluated["rules"] if r["id"] == rule.id)
            if rule.files and not rule.runs_without_files:
                self.assertEqual(entry["status"], "cannot-tell", rule.id)
                self.assertTrue(any("The workflow files were not read" in r["message"]
                                    for r in evaluated["results"] if r["rule"] == rule.id), rule.id)

    def test_the_command_reports_it_from_a_snapshot_with_no_files(self):
        from test_settings_rules import audit_command
        code, out, _ = audit_command(with_runners(ADMIN, runner("build-02")), None, "--fail-on", "high", token=True)
        self.assertEqual(code, 1)
        self.assertIn("OBAAF-SET-014", out)
        self.assertIn("OBAAF-SET-014 still runs", out)


class ReadInPartTest(unittest.TestCase):
    """#470 item 4: a list read only in part says "at least" and speaks of the runners read."""

    def test_at_least_and_of_those_read(self):
        snap = partly(snap_of(with_runners(ADMIN, runner("build-02"), runner("jit", ephemeral=True))))
        for usage in (NOT_READ, None):
            with self.subTest(files=usage is None):
                if usage is None:
                    with TempDir() as tmp:
                        usage = workflows.read(tree(tmp, QUIET))
                result, = set014(snap, usage)
                self.assertEqual((result["state"], result["severity"]), ("finding", "high"))
                self.assertTrue(result["message"].startswith("At least 2 self-hosted runners are registered"))
                self.assertIn(" The list of the repository's runners was read only in part. Of those read, these are "
                              "not known to be ephemeral", result["message"])
                self.assertEqual(result["message"].count("read only in part"), 1)

    def test_all_ephemeral_of_those_read_does_not_say_all_are(self):
        snap = partly(snap_of(with_runners(ADMIN, runner("j1", ephemeral=True))))
        result, = set014(snap)
        self.assertIn("Of those read, the 1 runner is ephemeral and take one job each; a runner not read may not be.",
                      result["message"])
        self.assertNotIn("registered to the repository is ephemeral", result["message"])

    def test_a_job_on_a_self_hosted_runner_and_a_list_read_in_part(self):
        named = {"ci.yml": workflow("  pull_request:\n", "  build:\n    runs-on: [self-hosted]\n    steps:\n"
                                                          "      - run: make\n")}
        snap = partly(snap_of(with_runners(ADMIN, runner("build-02"))))
        with TempDir() as tmp:
            usage = workflows.read(tree(tmp, named))
        result, = set014(snap, usage)
        self.assertTrue(result["message"].startswith("1 job runs on a self-hosted runner"))
        self.assertIn("Of those read, these are not known to be ephemeral", result["message"])
        self.assertEqual(result["message"].count("read only in part"), 1)

    def test_read_in_full_is_unchanged(self):
        result, = set014(snap_of(with_runners(ADMIN, runner("build-02"), runner("odd", ephemeral=None))))
        self.assertTrue(result["message"].endswith(
            ' Registered to the repository and not known to be ephemeral, so able to keep what one job leaves for the '
            'next: "build-02", "odd" (GitHub did not say whether it is ephemeral).'), result["message"])
        self.assertNotIn("At least", result["message"])


class NamedTwiceTest(unittest.TestCase):
    """#470 item 3: a file that names one thing twice is refused, as drift and the reader refuse it."""

    def setUp(self):
        self.snap = snap_of(with_runners(ADMIN, runner("build-02")))

    def write_and_load(self, snap):
        with TempDir() as tmp:
            path = f"{tmp}/s.json"
            snapshot_mod.write(snap, path)
            return snapshot_mod.load(path)

    def cases(self):
        def runners_twice(s):
            s["settings"]["self_hosted_runners"]["value"].append(dict(s["settings"]["self_hosted_runners"]["value"][0]))

        def ephemeral_twin(s):
            twin = dict(s["settings"]["self_hosted_runners"]["value"][0], ephemeral=True)
            s["settings"]["self_hosted_runners"]["value"].insert(0, twin)

        def hosted_twice(s):
            s["settings"]["hosted_runners"] = {"status": "read", "value": [{"name": "big", "platform": "linux-x64"},
                                                                            {"name": "big", "platform": None}]}

        def environment_twice(s):
            s["settings"]["environments"]["value"].append(copy.deepcopy(s["settings"]["environments"]["value"][0]))

        def secret_twice(s):
            s["settings"]["repository_secrets"] = {"status": "read", "value": ["A", "A"]}

        def ruleset_twice(s):
            s["settings"]["rulesets"]["value"].append(copy.deepcopy(s["settings"]["rulesets"]["value"][0]))

        def partial_twice(s):
            runners_twice(s)
            s["settings"]["self_hosted_runners"].update(status="partial", needs="x", problems=[
                {"key": "2", "what": "page 2", "reason_code": "forbidden", "reason": "refused"}])

        return {"self_hosted_runners": runners_twice, "self_hosted_runners ": ephemeral_twin,
                "hosted_runners": hosted_twice, "environments": environment_twice,
                "repository_secrets": secret_twice, "rulesets": ruleset_twice, "self_hosted_runners  ": partial_twice}

    def test_each_is_refused_by_name(self):
        for key, change in self.cases().items():
            with self.subTest(key):
                snap = copy.deepcopy(self.snap)
                self.assertTrue(snap["settings"][key.strip()]["value"] if key.strip() != "hosted_runners" else True)
                change(snap)
                found = snapshot_mod.problems(snap)
                self.assertEqual(len(found), 1, found)
                self.assertTrue(found[0].startswith(f"settings/{key.strip()}/value: "), found)
                with self.assertRaises(snapshot_mod.SnapshotError) as caught:
                    self.write_and_load(snap)
                self.assertIn("not a usable settings snapshot", str(caught.exception))

    def test_a_name_in_the_message_cannot_forge_a_line(self):
        snap = copy.deepcopy(self.snap)
        listed = snap["settings"]["self_hosted_runners"]["value"]
        listed[0]["name"] = "a\nFINDINGS: 0‮"
        listed.append(dict(listed[0]))
        found, = snapshot_mod.problems(snap)
        self.assertNotIn("\n", found)
        self.assertNotIn("‮", found)

    def test_unread_and_not_applicable_entries_are_not_looked_into(self):
        snap = copy.deepcopy(self.snap)
        snap["settings"]["hosted_runners"] = {"status": "not_applicable", "reason": "a user's repository"}
        self.assertEqual(snapshot_mod.problems(snap), [])

    def test_the_reader_records_a_doubled_answer_as_not_read_never_as_two(self):
        # The reader refuses doubled runners itself (slice 2b.10); a doubled value it builds for a setting whose reader
        # does not check, as for the names of secrets, is recorded as not read by `settle`, not raised as a fault.
        snap = copy.deepcopy(self.snap)
        snap["settings"]["repository_secrets"] = {"status": "read", "value": ["A", "A"]}
        settled = snapshot_mod.settle(snap)
        entry = settled["settings"]["repository_secrets"]
        self.assertEqual((entry["status"], entry["reason_code"]), ("unread", "unexpected"))
        self.assertIn("named one thing twice", entry["reason"])
        self.assertEqual(snapshot_mod.problems(settled), [])

    def test_the_committed_and_recorded_snapshots_still_load(self):
        from pathlib import Path
        root = Path(__file__).resolve().parent.parent
        for path in [root / ".github/obaaf-settings.json", *sorted((root / "tests/fixtures/settings").glob("*/snapshot.json"))]:
            with self.subTest(str(path.relative_to(root))):
                self.assertTrue(snapshot_mod.load(path)["settings"])


class ReportSentenceTest(unittest.TestCase):
    def test_it_is_worked_out_from_the_rules(self):
        need = sum(1 for r in rules.RULES if r.files and not r.runs_without_files)
        self.assertEqual(need, 11)
        self.assertEqual(report.WITHOUT_FILES,
                         'The eleven rules that compare a setting with what the workflows use answer "cannot tell"; '
                         "OBAAF-SET-004, OBAAF-SET-005 and OBAAF-SET-013 read settings only and do not need the "
                         "files; OBAAF-SET-014 still runs and says what it cannot tell without them.")

    def test_it_is_in_the_text_report(self):
        self.assertEqual(report._usage_line(NOT_READ),
                         f"The workflow files were not read: not part of this test. {report.WITHOUT_FILES}")

if __name__ == "__main__":
    unittest.main()
