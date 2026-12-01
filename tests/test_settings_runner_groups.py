"""The settings audit reads the organisation's runner groups, and OBAAF-SET-014 uses them (flagship slice 2b.16,
issue #470 item 2).

GitHub's REST reference "REST API endpoints for self-hosted runner groups" (read on 2026-12-01): "List self-hosted
runner groups for an organization" needs the "Self-hosted runners" organization permission (read) and answers
{"total_count", "runner_groups": [...]}, each group with `id`, `name`, `visibility` (`selected`, `all` or `private`),
`default`, `inherited`, `allows_public_repositories`, `restricted_to_workflows`, `selected_workflows` and URLs; a
group's repositories are {"total_count", "repositories": [...]} and its runners {"total_count", "runners": [...]}.
The answers here are written by hand in that shape; none was read from GitHub.
"""

import copy
import json
import unittest

from test_settings_audit import R, REPO, TOKEN, entry_for, full_report, recording, take
from test_settings_rules import assess_files, job, of, status, workflow
from test_settings_runners import APPROVAL, NAMED, QUIET, RUNNERS, owned_by_user, runner, with_runners

from obaaf.audit import drift, report, settings as settings_mod, snapshot as snapshot_mod

ORG = "/orgs/example-studio/actions/runner-groups"
GROUPS = f"{ORG}?per_page=100"
ADMIN = recording("admin-token")


def group(ident, name, visibility="all", public=True, restricted=False, **extra):
    item = {"id": ident, "name": name, "visibility": visibility, "default": False,
            "runners_url": f"https://api.github.com{ORG}/{ident}/runners", "inherited": False,
            "allows_public_repositories": public, "restricted_to_workflows": restricted,
            "selected_workflows": ["example-studio/other/.github/workflows/deploy.yml@refs/heads/main"]
            if restricted else [], "workflow_restrictions_read_only": False}
    if visibility == "selected":
        item["selected_repositories_url"] = f"https://api.github.com{ORG}/{ident}/repositories"
    item.update(extra)
    for key, value in list(item.items()):
        if value is ...:
            del item[key]
    return item


def answer(path, body, code=200):
    return {"path": path, "status": code, "headers": {"content-type": "application/json; charset=utf-8"},
            "body": body}


def with_groups(entries, *groups, runners=None, repositories=None, refused=()):
    """A copy of a recording whose list of runner groups is ``groups``, with an answer for each group's runners
    (``runners``: id to a list of runners, default none) and each `selected` group's repositories
    (``repositories``: id to a list of full names, default none). A path in ``refused`` is answered 403."""
    out = copy.deepcopy(entries)
    out = [e for e in out if not e["path"].startswith(ORG)]
    out.append(answer(GROUPS, {"total_count": len(groups), "runner_groups": list(groups)}))
    for g in groups:
        if not isinstance(g.get("id"), int):
            continue
        listed = (repositories or {}).get(g["id"], [])
        out.append(answer(f"{ORG}/{g['id']}/repositories?per_page=100", {"total_count": len(listed), "repositories": [
            {"id": 100 + n, "name": name.split("/")[1], "full_name": name, "private": False}
            for n, name in enumerate(listed)]}))
        held = (runners or {}).get(g["id"], [])
        out.append(answer(f"{ORG}/{g['id']}/runners?per_page=100", {"total_count": len(held), "runners": held}))
    for path in refused:
        entry_for(out, path).update(status=403, body={"message": "Resource not accessible by integration"})
    return out


def private(entries):
    out = copy.deepcopy(entries)
    entry_for(out, R)["body"].update(private=True, visibility="private")
    out.append(answer(f"{R}/actions/permissions/fork-pr-workflows-private-repos", {
        "run_workflows_from_fork_pull_requests": False, "send_write_tokens_to_workflows": False,
        "send_secrets_and_variables": False, "require_approval_for_fork_pr_workflows": True}))
    return out


def asked(transport):
    return [path for path, _ in transport.seen if path.startswith(ORG)]


class ReaderTest(unittest.TestCase):
    def test_the_recording_keeps_no_group_that_cannot_reach_the_repository(self):
        # The administrator's recording: "Default" is closed to public repositories and "studio-builds" is
        # selected without this one. Neither is kept, and neither group's runners are asked for.
        snap, transport = take(ADMIN, token=TOKEN)
        self.assertEqual(transport.missing, [])
        self.assertEqual(snap["settings"]["runner_groups"], {"status": "read", "value": []})
        self.assertEqual(asked(transport), [GROUPS, f"{ORG}/2/repositories?per_page=100"])

    def test_what_is_kept_of_a_group_and_its_runners(self):
        entries = with_groups(ADMIN, group(7, "builders", default=True, inherited=True),
                              runners={7: [runner("farm-1", custom=("gpu",)), runner("jit-9", ephemeral=True)]})
        snap, transport = take(entries, token=TOKEN)
        self.assertEqual(transport.missing, [])
        self.assertEqual(snap["settings"]["runner_groups"], {"status": "read", "value": [{
            "name": "builders", "visibility": "all", "default": True, "inherited": True,
            "allows_public_repositories": True, "restricted_to_workflows": False,
            "runners": [
                {"name": "farm-1", "os": "linux", "ephemeral": False, "labels": [
                    {"name": "Linux", "type": "read-only"}, {"name": "X64", "type": "read-only"},
                    {"name": "gpu", "type": "custom"}, {"name": "self-hosted", "type": "read-only"}]},
                {"name": "jit-9", "os": "linux", "ephemeral": True, "labels": [
                    {"name": "Linux", "type": "read-only"}, {"name": "X64", "type": "read-only"},
                    {"name": "self-hosted", "type": "read-only"}]}]}]})
        # Not kept: the group's id, its URLs and the list of selected workflows, which names other repositories.
        text = json.dumps(snap["settings"]["runner_groups"])
        for left_out in ("runners_url", "selected_workflows", "workflow_restrictions_read_only", '"id"'):
            self.assertNotIn(left_out, text)

    def test_a_selected_group_is_kept_only_when_it_lists_this_repository_in_any_letter_case(self):
        entries = with_groups(ADMIN, group(3, "listed", "selected"), group(4, "other", "selected"),
                              repositories={3: ["Example-Studio/GAME"], 4: ["example-studio/engine"]},
                              runners={3: [runner("r3")], 4: [runner("r4")]})
        snap, transport = take(entries, token=TOKEN)
        value = snap["settings"]["runner_groups"]["value"]
        self.assertEqual([(g["name"], g["this_repository"]) for g in value], [("listed", True)])
        self.assertNotIn(f"{ORG}/4/runners?per_page=100", asked(transport))

    def test_a_group_closed_to_public_repositories_is_not_asked_about_for_a_public_one(self):
        entries = with_groups(ADMIN, group(3, "closed", "selected", public=False),
                              group(5, "priv", "private", public=False))
        snap, transport = take(entries, token=TOKEN)
        self.assertEqual(snap["settings"]["runner_groups"]["value"], [])
        self.assertEqual(asked(transport), [GROUPS])
        # A group limited to private repositories with the public switch on is kept: which wins is not said.
        snap, _ = take(with_groups(ADMIN, group(5, "priv", "private")), token=TOKEN)
        self.assertEqual([g["name"] for g in snap["settings"]["runner_groups"]["value"]], ["priv"])

    def test_a_private_repository_keeps_private_and_closed_groups(self):
        entries = private(with_groups(ADMIN, group(3, "closed", public=False), group(5, "priv", "private")))
        snap, _ = take(entries, token=TOKEN)
        self.assertEqual([g["name"] for g in snap["settings"]["runner_groups"]["value"]], ["closed", "priv"])

    def test_a_group_of_which_reach_is_not_known_is_kept(self):
        entries = with_groups(ADMIN, group(3, "odd", "everyone"), group(4, "unsaid", allows_public_repositories=...))
        snap, _ = take(entries, token=TOKEN)
        value = snap["settings"]["runner_groups"]["value"]
        self.assertEqual([(g["name"], g["visibility"], g["allows_public_repositories"]) for g in value],
                         [("odd", "everyone", True), ("unsaid", "all", None)])

    def test_a_part_of_a_group_not_read_is_null_and_the_setting_is_read_in_part(self):
        entries = with_groups(ADMIN, group(3, "sel", "selected"), group(4, "all"),
                              refused=(f"{ORG}/3/repositories?per_page=100", f"{ORG}/4/runners?per_page=100"))
        snap, _ = take(entries, token=TOKEN)
        entry = snap["settings"]["runner_groups"]
        self.assertEqual(entry["status"], "partial")
        self.assertEqual([(g["name"], g.get("this_repository", "-"), g["runners"]) for g in entry["value"]],
                         [("all", "-", None), ("sel", None, [])])
        self.assertEqual([(p["key"], p["reason_code"]) for p in entry["problems"]],
                         [("all", "forbidden"), ("sel", "forbidden")])
        self.assertIn('which repositories may use runner group "sel"', [p["what"] for p in entry["problems"]])

    def test_two_runners_with_one_name_in_a_group_are_that_group_not_read(self):
        entries = with_groups(ADMIN, group(4, "all"), group(5, "fine"),
                              runners={4: [runner("twin"), runner("twin")], 5: [runner("ok")]})
        snap, _ = take(entries, token=TOKEN)
        entry = snap["settings"]["runner_groups"]
        self.assertEqual(entry["status"], "partial")
        self.assertEqual([(g["name"], g["runners"] is None) for g in entry["value"]], [("all", True), ("fine", False)])
        self.assertEqual([p["reason_code"] for p in entry["problems"]], ["unexpected"])

    def test_two_groups_with_one_name_and_a_group_with_no_name_are_not_read(self):
        def without(key):
            item = group(3, "x")
            del item[key]
            return item
        for groups in ((group(3, "same"), group(4, "same")), (without("name"),), (without("visibility"),),
                       (without("id"),), ({**group(3, "x"), "id": "3"},), ({**group(3, "x"), "default": "yes"},)):
            with self.subTest(groups=groups):
                snap, _ = take(with_groups(ADMIN, *groups), token=TOKEN)
                self.assertEqual((snap["settings"]["runner_groups"]["status"],
                                  snap["settings"]["runner_groups"]["reason_code"]), ("unread", "unexpected"))

    def test_refused_without_a_token_and_for_a_user(self):
        snap, transport = take(with_groups(ADMIN, group(3, "all"), refused=(GROUPS,)), token=TOKEN)
        self.assertEqual(snap["settings"]["runner_groups"]["reason_code"], "forbidden")
        snap, transport = take(with_groups(ADMIN, group(3, "all")), token=None)
        self.assertEqual(snap["settings"]["runner_groups"]["reason_code"], "no_token")
        self.assertEqual(asked(transport), [])
        snap, transport = take(owned_by_user(with_groups(ADMIN, group(3, "all"))), token=TOKEN)
        self.assertEqual(snap["settings"]["runner_groups"]["status"], "not_applicable")
        self.assertEqual(asked(transport), [])


class ReachTest(unittest.TestCase):
    def test_what_reaches_which_repository(self):
        reaches = settings_mod.group_reaches
        cases = [
            # (group, repository visibility, expected)
            ({"visibility": "all", "allows_public_repositories": True}, "public", True),
            ({"visibility": "all", "allows_public_repositories": False}, "public", False),
            ({"visibility": "all", "allows_public_repositories": None}, "public", None),
            ({"visibility": "all", "allows_public_repositories": False}, "private", True),
            ({"visibility": "selected", "allows_public_repositories": True, "this_repository": True}, "public", True),
            ({"visibility": "selected", "allows_public_repositories": True, "this_repository": False}, "public", False),
            ({"visibility": "selected", "allows_public_repositories": True, "this_repository": None}, "public", None),
            ({"visibility": "selected", "allows_public_repositories": False, "this_repository": None}, "public", False),
            # Limited to private repositories with the public switch on: which wins is not said (the review).
            ({"visibility": "private", "allows_public_repositories": True}, "public", None),
            ({"visibility": "private", "allows_public_repositories": False}, "public", False),
            ({"visibility": "private", "allows_public_repositories": None}, "public", None),   # the second review
            ({"visibility": "private", "allows_public_repositories": False}, "private", True),
            ({"visibility": "private", "allows_public_repositories": False}, "internal", None),
            ({"visibility": "all", "allows_public_repositories": False}, "internal", True),
            ({"visibility": "everyone", "allows_public_repositories": True}, "public", None),
            ({"visibility": "everyone", "allows_public_repositories": False}, "public", False),
            ({"visibility": "all", "allows_public_repositories": True}, None, None),
        ]
        for group_, visibility, expected in cases:
            with self.subTest(group=group_, visibility=visibility):
                self.assertIs(reaches(group_, visibility), expected)


class ForkPullRequestRuleTest(unittest.TestCase):
    """OBAAF-SET-014 in the recording's public repository, whose fork pull requests need approval only from
    first-time contributors."""

    def test_a_group_the_repository_may_use_that_holds_a_runner_is_a_finding(self):
        entries = with_groups(ADMIN, group(7, "builders"), runners={7: [runner("farm-1"), runner("jit", ephemeral=True)]})
        finding, = of(assess_files(entries, QUIET), "OBAAF-SET-014")
        self.assertEqual((finding["state"], finding["severity"]), ("finding", "high"))
        self.assertTrue(finding["message"].startswith('1 runner group of the organisation that this repository may '
                                                      'use holds 2 self-hosted runners ("builders"), and approval'))
        self.assertIn('required only for "first_time_contributors"', finding["message"])
        self.assertIn('not known to be ephemeral, so able to keep what one job leaves for the next: "farm-1" in '
                      '"builders".', finding["message"])

    def test_it_is_a_finding_without_the_workflow_files_too(self):
        entries = with_groups(ADMIN, group(7, "builders"), runners={7: [runner("farm-1")]})
        snap, _ = take(entries, token=TOKEN)
        text = full_report(snap)
        self.assertIn("OBAAF-SET-014  Fork pull requests", text.split("\nCANNOT TELL:")[0])
        self.assertIn("The workflow files were not read, so whether a job here names one is not known", text)

    def test_only_ephemeral_runners_are_still_a_finding_and_say_so(self):
        entries = with_groups(ADMIN, group(7, "builders"), runners={7: [runner("a", ephemeral=True)]})
        finding, = of(assess_files(entries, QUIET), "OBAAF-SET-014")
        self.assertEqual(finding["severity"], "high")
        self.assertTrue(finding["message"].endswith("The runner in that group is ephemeral: it takes one job."))

    def test_a_group_with_no_runner_adds_nothing_and_the_rule_still_cannot_tell(self):
        entries = with_groups(ADMIN, group(7, "empty"))
        result, = of(assess_files(entries, QUIET), "OBAAF-SET-014")
        self.assertEqual((result["state"], result["unread"]), ("cannot-tell", []))
        self.assertIn("no runner group of the organisation that may reach it held a self-hosted runner",
                      result["message"])
        self.assertIn("Those lists may not show a runner registered for a single job", result["message"])

    def test_a_group_that_takes_only_selected_workflows_is_cannot_tell(self):
        entries = with_groups(ADMIN, group(7, "deploy", restricted=True), runners={7: [runner("d1")]})
        result, = of(assess_files(entries, QUIET), "OBAAF-SET-014")
        self.assertEqual(result["state"], "cannot-tell")
        self.assertIn('"deploy": it may take only workflows the organisation selected, and which those are is not '
                      'read, it holds 1 self-hosted runner', result["message"])
        unsaid = with_groups(ADMIN, group(7, "deploy", restricted_to_workflows=...), runners={7: [runner("d1")]})
        result, = of(assess_files(unsaid, QUIET), "OBAAF-SET-014")
        self.assertIn("GitHub did not say whether it takes only selected workflows", result["message"])

    def test_a_group_whose_reach_or_runners_are_not_known_is_cannot_tell_naming_why(self):
        entries = with_groups(ADMIN, group(3, "sel", "selected"), group(4, "unsaid", allows_public_repositories=...),
                              group(5, "odd", "everyone"), group(6, "lost"),
                              runners={3: [runner("s")], 4: [runner("u")], 5: [runner("o")]},
                              refused=(f"{ORG}/3/repositories?per_page=100", f"{ORG}/6/runners?per_page=100"))
        result, = of(assess_files(entries, QUIET), "OBAAF-SET-014")
        self.assertEqual((result["state"], result["unread"]), ("cannot-tell", ["runner_groups"]))
        message = result["message"]
        self.assertIn('"sel": its list of repositories was not read, it holds 1 self-hosted runner', message)
        self.assertIn('"unsaid": GitHub did not say whether public repositories may use it', message)
        self.assertIn('"odd": its visibility, "everyone", is not a word GitHub\'s reference gives', message)
        both = with_groups(ADMIN, group(5, "priv", "private"), group(6, "quiet", "private", allows_public_repositories=...),
                           runners={5: [runner("p")], 6: [runner("q")]})
        result, = of(assess_files(both, QUIET), "OBAAF-SET-014")
        self.assertIn('"priv": it is limited to private repositories and also allows public ones, and which of the two '
                      'wins is not said, it holds 1 self-hosted runner', result["message"])
        self.assertIn('"quiet": GitHub did not say whether public repositories may use it', result["message"])
        self.assertIn('"lost": its runners were not read', message)
        self.assertIn("\"The organisation's runner groups that may reach this repository\" was only partly read",
                      message)

    def test_a_known_finding_stands_beside_groups_not_known(self):
        entries = with_groups(ADMIN, group(3, "sel", "selected"), group(7, "builders"),
                              runners={3: [runner("s")], 7: [runner("b")]},
                              refused=(f"{ORG}/3/repositories?per_page=100",))
        finding, = of(assess_files(entries, QUIET), "OBAAF-SET-014")
        self.assertEqual(finding["state"], "finding")
        self.assertTrue(finding["message"].startswith("At least 1 runner group of the organisation"))

    def test_groups_not_read_are_named_in_the_cannot_tell(self):
        result, = of(assess_files(with_groups(ADMIN, group(7, "b"), refused=(GROUPS,)), QUIET), "OBAAF-SET-014")
        self.assertEqual((result["state"], result["unread"]), ("cannot-tell", ["runner_groups"]))
        self.assertIn("none was registered to the repository when it was read. That list may not show",
                      result["message"])
        self.assertIn("\"The organisation's runner groups that may reach this repository\" was not read (forbidden)",
                      result["message"])
        both = with_groups(ADMIN, group(7, "b"), refused=(GROUPS, RUNNERS))
        result, = of(assess_files(both, QUIET), "OBAAF-SET-014")
        self.assertEqual((result["state"], result["unread"]), ("cannot-tell", ["runner_groups", "self_hosted_runners"]))
        self.assertIn("whether the repository has one is not known", result["message"])

    def test_a_registered_runner_or_a_named_one_leads_and_the_groups_are_added(self):
        entries = with_groups(with_runners(ADMIN, runner("own-1")), group(7, "builders"),
                              runners={7: [runner("farm-1")]})
        finding, = of(assess_files(entries, QUIET), "OBAAF-SET-014")
        self.assertTrue(finding["message"].startswith("1 self-hosted runner is registered to the repository"))
        self.assertIn('The organisation runner group "builders", which this repository may use, also holds 1 '
                      'self-hosted runner.', finding["message"])
        self.assertIn('"farm-1" in "builders"', finding["message"])
        entries = with_groups(ADMIN, group(7, "builders"), runners={7: [runner("farm-1")]})
        finding, = of(assess_files(entries, NAMED), "OBAAF-SET-014")
        self.assertIn("1 job runs on a self-hosted runner", finding["message"])
        self.assertIn('runner group "builders"', finding["message"])

    def test_a_private_repository_and_approval_for_everyone_are_as_before(self):
        entries = private(with_groups(ADMIN, group(7, "builders", public=False), runners={7: [runner("farm-1")]}))
        self.assertEqual(status(assess_files(entries, QUIET), "OBAAF-SET-014"), "no-finding")

        def everyone(entries):
            out = copy.deepcopy(entries)
            entry_for(out, APPROVAL)["body"]["approval_policy"] = "all_external_contributors"
            return out
        entries = everyone(with_groups(ADMIN, group(7, "builders"), runners={7: [runner("farm-1")]}))
        self.assertEqual(status(assess_files(entries, QUIET), "OBAAF-SET-014"), "no-finding")

    def test_a_repository_of_a_user_is_unchanged(self):
        result, = of(assess_files(owned_by_user(ADMIN), QUIET), "OBAAF-SET-014")
        self.assertEqual((result["state"], result["unread"]), ("cannot-tell", []))
        self.assertNotIn("organisation", result["message"])
        self.assertNotIn("runner group", result["message"])


class SnapshotTest(unittest.TestCase):
    def snap(self, entries=None):
        return take(entries or with_groups(ADMIN, group(7, "builders"), runners={7: [runner("farm-1")]}),
                    token=TOKEN)[0]

    def test_an_earlier_snapshot_is_read_with_the_groups_not_recorded(self):
        snap = self.snap()
        del snap["settings"]["runner_groups"]
        self.assertEqual(snapshot_mod.problems(snap), [])
        read = snapshot_mod.with_added_settings(snap)
        self.assertEqual(read["settings"]["runner_groups"]["reason_code"], "not_recorded")
        self.assertEqual(list(read["settings"]), [s.key for s in settings_mod.SETTINGS])

    def test_a_file_that_names_a_group_or_a_runner_twice_is_refused(self):
        snap = self.snap()
        twice = copy.deepcopy(snap)
        twice["settings"]["runner_groups"]["value"].append(copy.deepcopy(twice["settings"]["runner_groups"]["value"][0]))
        self.assertIn('two entries have the name "builders"', " ".join(snapshot_mod.problems(twice)))
        twice = copy.deepcopy(snap)
        held = twice["settings"]["runner_groups"]["value"][0]["runners"]
        held.append(copy.deepcopy(held[0]))
        self.assertIn('two runners in the group "builders" have the name "farm-1"',
                      " ".join(snapshot_mod.problems(twice)))

    def test_the_schema_refuses_a_group_with_a_field_it_does_not_know(self):
        snap = self.snap()
        snap["settings"]["runner_groups"]["value"][0]["selected_workflows"] = []
        self.assertTrue(snapshot_mod.problems(snap))
        snap = self.snap()
        snap["settings"]["runner_groups"]["value"][0]["runners"] = "none"
        self.assertTrue(snapshot_mod.problems(snap))

    def test_the_groups_may_be_marked_as_not_applying_only_for_a_users_repository(self):
        # The review: a file that said so of an organisation's repository passed, and the rule then said "no runner
        # group of the organisation that may reach it held a self-hosted runner", which nothing had read.
        snap = self.snap()
        snap["settings"]["runner_groups"] = {"status": "not_applicable", "reason": "a user's repository"}
        self.assertIn("only for a repository a user owns, and this repository is not known to be one: "
                      "runner_groups", " ".join(snapshot_mod.problems(snap)))
        snap["settings"]["repository"]["value"]["owner_type"] = "User"
        self.assertEqual(snapshot_mod.problems(snap), [])

    def test_a_group_the_reader_would_not_keep_is_refused(self):
        # The review: such groups were listed as ones that may reach the repository.
        for change in (lambda g: g.update(this_repository=False),               # an `all` group
                       lambda g: g.update(visibility="selected", this_repository=False),
                       lambda g: g.update(allows_public_repositories=False),    # for a public repository
                       lambda g: g.update(visibility="private", allows_public_repositories=False)):
            snap = self.snap()
            change(snap["settings"]["runner_groups"]["value"][0])
            with self.subTest(group=snap["settings"]["runner_groups"]["value"][0]):
                self.assertIn('the group "builders"', " ".join(snapshot_mod.problems(snap)))
        # A part not read (null) needs a problem keyed by the group, as the reader writes it (the second review).
        for part in ({"runners": None}, {"visibility": "selected", "this_repository": None}):
            snap = self.snap()
            snap["settings"]["runner_groups"]["value"][0].update(part)
            with self.subTest(part=part):
                self.assertIn("holds a part as not read (null), and no problem names it",
                              " ".join(snapshot_mod.problems(snap)))
                entry = snap["settings"]["runner_groups"]
                entry.update(status="partial", needs=settings_mod.BY_KEY["runner_groups"].needs, problems=[
                    {"key": "builders", "what": "x", "reason_code": "forbidden", "reason": "x"}])
                self.assertEqual(snapshot_mod.problems(snap), [])


class DriftTest(unittest.TestCase):
    def snaps(self, **changes):
        before = take(with_groups(ADMIN, group(7, "builders"), runners={7: [runner("farm-1")]}), token=TOKEN)[0]
        return before, copy.deepcopy(before)

    def outcome(self, before, after):
        return drift.compare(before, after)["outcomes"]["runner_groups"]

    def test_what_changes_a_group(self):
        before, after = self.snaps()
        self.assertEqual(self.outcome(before, after), "matches")
        cases = {
            "a group now reaches the repository": lambda v: v.append(
                {**copy.deepcopy(v[0]), "name": "new", "runners": []}),
            "a group is gone": lambda v: v.clear(),
            "it is opened to all": lambda v: v[0].update(visibility="selected", this_repository=True),
            "it now takes only selected workflows": lambda v: v[0].update(restricted_to_workflows=True),
            "a runner that is not ephemeral is added": lambda v: v[0]["runners"].append(
                {"name": "farm-2", "os": "linux", "ephemeral": False, "labels": []}),
            "a runner is relabelled": lambda v: v[0]["runners"][0]["labels"].clear(),
        }
        for what, change in cases.items():
            with self.subTest(what):
                _, after = self.snaps()
                change(after["settings"]["runner_groups"]["value"])
                self.assertEqual(self.outcome(before, after), "differs")

    def test_an_ephemeral_runner_in_a_group_is_not_drift(self):
        before, after = self.snaps()
        after["settings"]["runner_groups"]["value"][0]["runners"].append(
            {"name": "jit-123", "os": "linux", "ephemeral": True, "labels": []})
        self.assertEqual(self.outcome(before, after), "matches")

    def test_runners_one_side_could_not_read_are_not_compared(self):
        before = take(with_groups(ADMIN, group(7, "builders"), runners={7: [runner("farm-1")]}), token=TOKEN)[0]
        after = take(with_groups(ADMIN, group(7, "builders"), refused=(f"{ORG}/7/runners?per_page=100",)),
                     token=TOKEN)[0]
        result = drift.compare(before, after)
        # The group is held by the expected snapshot and read only in part now: a failure, never "no change".
        self.assertEqual(result["outcomes"]["runner_groups"], "in part")
        self.assertEqual([(e["item"], e["reason_code"]) for e in result["not_compared"]
                          if e["setting"] == "runner_groups"], [("builders", "forbidden")])
        # Both sides read it only in part: the rest of the group is compared, and the runners are not covered.
        result = drift.compare(after, copy.deepcopy(after))
        self.assertEqual(result["differences"], [])
        self.assertEqual([e["item"] for e in result["not_covered"] if e["setting"] == "runner_groups"], ["builders"])


class NullWithoutAProblemTest(unittest.TestCase):
    def test_a_null_part_no_problem_names_is_never_no_change(self):
        # The review: a "read" entry whose group's runners are null in both files, with no problem, gave "NO DRIFT".
        snap = take(with_groups(ADMIN, group(7, "builders"), runners={7: [runner("farm-1")]}), token=TOKEN)[0]
        snap["settings"]["runner_groups"]["value"][0]["runners"] = None
        # Since the second review such a file is refused when it is read; drift, given one directly, still does not
        # take the null for a value.
        self.assertTrue(snapshot_mod.problems(snap))
        result = drift.compare(snap, copy.deepcopy(snap))
        # Neither side read the runners: the rest of the group is compared, and the runners are listed as not covered,
        # as for an environment both sides read in part.
        self.assertEqual([e["item"] for e in result["not_covered"] if e["setting"] == "runner_groups"], ["builders"])
        other = copy.deepcopy(snap)
        other["settings"]["runner_groups"]["value"][0]["runners"] = [runner("farm-1")]
        del other["settings"]["runner_groups"]["value"][0]["runners"][0]["id"]
        result = drift.compare(other, snap)
        self.assertEqual([e["item"] for e in result["not_compared"] if e["setting"] == "runner_groups"], ["builders"])


class ReportTest(unittest.TestCase):
    def test_what_was_read_names_each_group(self):
        entries = with_groups(ADMIN, group(3, "sel", "selected"), group(7, "builders", default=True),
                              repositories={3: [REPO]},
                              runners={3: [], 7: [runner("farm-1"), runner("jit", ephemeral=True)]})
        text = report.to_text(take(entries, token=TOKEN)[0])
        block = text.split("The organisation's runner groups that may reach this repository\n")[1]
        self.assertIn('"builders" (visibility all, public repositories: yes, only selected workflows: no, the default '
                      'group): 2 self-hosted runners, not known to be ephemeral: "farm-1"', block)
        self.assertIn('"sel" (visibility selected, lists this repository, public repositories: yes, only selected '
                      'workflows: no): no self-hosted runner', block)
        text = report.to_text(take(ADMIN, token=TOKEN)[0])
        self.assertIn("no runner group of the organisation may reach this repository (groups that cannot are not "
                      "listed)", text)


if __name__ == "__main__":
    unittest.main()
