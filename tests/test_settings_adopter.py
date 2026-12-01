"""The settings audit on the first adopter, 2026-11-13 (flagship slice 2b.4).

tests/fixtures/settings/live-expectrail-2026-11-13/ holds GitHub's answers to a caller with no token about
Expectrail/Expectrail and the snapshot the audit made of them, both as the live workflow printed them
(.github/workflows/settings-audit-live.yml, run 43399109471, 2026-11-13 09:10 UTC). docs/expectrail-settings-
audit.md is the record of that run. These tests hold the record to the data: the snapshot is what the answers
give, and what the page says the settings were is what the snapshot says. The findings that depend on the
adopter's workflow files are not repeated here: those files are another project's and are not copied into
this one. The page says how to make that part of the report again from the snapshot and a clone.
"""

import json
import re
import unittest
from datetime import datetime, timezone

from helpers import ROOT
from test_settings_audit import SETTINGS_DIR

from obaaf import audit
from obaaf.audit import cli as audit_cli, report, rules, settings as settings_mod, snapshot as snapshot_mod, workflows

FIXTURE = SETTINGS_DIR / "live-expectrail-2026-11-13"
PAGE = ROOT / "docs" / "expectrail-settings-audit.md"
TAKEN = datetime(2026, 11, 13, 9, 10, 57, tzinfo=timezone.utc)
ADOPTER = "Expectrail/Expectrail"


def committed() -> dict:
    return snapshot_mod.load(str(FIXTURE / "snapshot.json"))


def replayed() -> dict:
    client = audit.Client(transport=audit.ReplayTransport.load(FIXTURE), token=None)
    return audit.take(client, ADOPTER, (), now=TAKEN)


def without_files(snap: dict) -> dict:
    return rules.evaluate(snap, workflows.not_read("not part of this test"))


def results(assessment: dict, rule: str) -> list[dict]:
    return [r for r in assessment["results"] if r["rule"] == rule]


def status(assessment: dict, rule: str) -> str:
    return next(r["status"] for r in assessment["rules"] if r["id"] == rule)


class TheRecordIsGitHubsAnswersTest(unittest.TestCase):
    def test_the_snapshot_is_valid_and_of_the_adopter_read_with_no_token(self):
        snap = committed()
        self.assertEqual(snapshot_mod.problems(snap), [])
        self.assertEqual(snap["repository"], ADOPTER)
        self.assertEqual(snap["taken_at"], "2026-11-13T09:10:57Z")
        self.assertFalse(snap["viewer"]["authenticated"])

    def test_the_snapshot_is_what_the_recorded_answers_give(self):
        # The page's reproduction starts from the snapshot; this ties the snapshot to GitHub's own answers.
        # Since slice 2b.9b the reader also asks for each environment's custom deployment protection rules, which
        # the recording of that day does not hold. This undoes that one change and compares the rest exactly: the
        # extra requests, each answered with nothing, the field they fill (null), and the problems they add.
        snap, again = committed(), replayed()
        custom = [r for r in again["requests"] if r["path"].endswith("/deployment_protection_rules?per_page=100")]
        self.assertEqual(custom, [{"path": f"/repos/{ADOPTER}/environments/{name}/deployment_protection_rules"
                                           "?per_page=100", "status": 0}
                                  for name in ("github-pages", "main-only", "unity")])
        envs = again["settings"]["environments"]
        self.assertEqual([(p["key"], p["reason_code"]) for p in envs["problems"]],
                         [("github-pages", "network"), ("main-only", "network"), ("unity", "network")])
        self.assertTrue(all(p["what"].startswith("the custom deployment protection rules of environment ")
                            for p in envs["problems"]))
        for env in envs["value"]:
            self.assertIsNone(env.pop(settings_mod.CUSTOM_RULES))
        again["settings"]["environments"] = {"status": "read", "value": envs["value"]}
        # Since slice 2b.10 the reader also lists the repository's own self-hosted runners, which needs a token:
        # it is not asked for here (no request is added), and it is the one setting the committed file predates,
        # which `snapshot.load` records as not read. Both are taken out, after saying so, and the rest compared.
        self.assertEqual(again["settings"].pop("self_hosted_runners")["reason_code"], "no_token")
        self.assertEqual(snap["settings"].pop("self_hosted_runners")["reason_code"], "not_recorded")
        # Since slice 2d.47 the same holds for the organisation's larger runners.
        self.assertEqual(again["settings"].pop("hosted_runners")["reason_code"], "no_token")
        self.assertEqual(snap["settings"].pop("hosted_runners")["reason_code"], "not_recorded")
        # Since slice 2b.16 the same holds for the organisation's runner groups.
        self.assertEqual(again["settings"].pop("runner_groups")["reason_code"], "no_token")
        self.assertEqual(snap["settings"].pop("runner_groups")["reason_code"], "not_recorded")
        self.assertEqual(again["settings"], snap["settings"])
        self.assertEqual(again["branches"], snap["branches"])
        self.assertEqual([r for r in again["requests"] if r not in custom], snap["requests"])

    def test_the_recording_holds_eight_get_answers_and_nothing_a_token_could_be_in(self):
        data = json.loads((FIXTURE / "responses.json").read_text(encoding="utf-8"))
        self.assertEqual(data["format"], "obaaf-api-recording/v0.1")
        self.assertEqual(len(data["responses"]), 8)
        headers = {name.lower() for entry in data["responses"] for name in entry["headers"]}
        self.assertFalse(headers & {"authorization", "cookie", "set-cookie"})


class WhatThePageSaysTest(unittest.TestCase):
    def setUp(self):
        self.page = PAGE.read_text(encoding="utf-8")
        self.snap = committed()

    def page_block(self) -> str:
        return self.page.split("```text\nREAD: 5 of 15\n")[1].split("```")[0]

    # Since slice 2b.10 the audit knows 16 settings, and a report made from this snapshot says "of 16" where the
    # record says "of 15". The setting added, the repository's own self-hosted runners, is not read in it, so
    # the lines under READ are the same.
    # Since slice 2d.47 it knows 17: the organisation's larger runners are not read in it either.
    # Since slice 2b.16 it knows 18: the organisation's runner groups are not read in it either.
    NOW_READ = "READ: 5 of 18\n"

    def test_the_read_block_is_the_reports_own_but_for_the_quotes_added_since(self):
        # The block is the report as the development version printed it on 2026-11-13, and the page keeps it
        # so: a record of a dated run is not rewritten when a later version words the report otherwise (issue
        # #125). Since flagship slice 2b.8 the report quotes each name in a list, so this takes today's report
        # and undoes that one change: on each line, every quoted name after the first (the name the line begins
        # with, which was quoted then too) loses its quotes. What is left must be the record to the character.
        # A later change of wording adds its own step here; the record is not edited.
        quoted_name = re.compile(r'"((?:[^"\\]|\\.)*)"')

        def as_then(line: str) -> str:
            first = quoted_name.search(line)
            if not first:
                return line
            return line[:first.end()] + quoted_name.sub(lambda m: m.group(1), line[first.end():])

        # Since slice 2b.9b the line of an environment of a snapshot that predates the read of custom deployment
        # protection rules says so; that clause is taken out too.
        predates = "; custom deployment protection rules: not read (this snapshot predates them)"
        usage = workflows.not_read("not part of this test")
        text = report.to_text(self.snap, assessment=rules.evaluate(self.snap, usage), usage=usage)
        now = text.split(self.NOW_READ)[1].split("\n\n")[0]
        self.assertEqual(now.count(predates), 3)
        self.assertEqual(self.page_block().rstrip("\n"),
                         "\n".join(as_then(line.replace(predates, "")) for line in now.splitlines()))

    def test_the_page_says_the_block_is_worded_as_it_was_printed_then(self):
        # The current report quotes the names the block prints bare; the page must say so (issue #125).
        usage = workflows.not_read("not part of this test")
        text = report.to_text(self.snap, assessment=rules.evaluate(self.snap, usage), usage=usage)
        now = text.split(self.NOW_READ)[1].split("\n\n")[0]
        self.assertNotEqual(now.rstrip("\n"), self.page_block().rstrip("\n"))
        self.assertIn('required_status_checks ("test", "obaaf-audit",', now)
        self.assertIn("Since slice 2b.8 the report prints each name in such a list in double quotes", self.page)

    def test_the_unread_settings_are_the_ten_the_page_names(self):
        # Since slice 2b.10 an eleventh, the repository's own self-hosted runners, is not in the snapshot, which
        # predates it; the record names the ten it had then.
        # Since slice 2d.47 a twelfth, the organisation's larger runners, is not in it either.
        unread = report.unread_keys(self.snap)
        # Since slice 2b.16 a thirteenth, the organisation's runner groups, is not in it either.
        self.assertEqual(unread[-3:], ["self_hosted_runners", "hosted_runners", "runner_groups"])
        for key in unread[-3:]:
            self.assertEqual(self.snap["settings"][key]["reason_code"], "not_recorded")
        unread = unread[:-3]
        self.assertEqual(sorted(unread), sorted([
            "ruleset_bypass_actors", "branch_protection", "environment_secrets", "repository_secrets",
            "organization_secrets", "actions_permissions", "workflow_permissions", "fork_pull_requests",
            "actions_policies", "collaborators"]))
        settings = self.snap["settings"]
        self.assertEqual(settings["ruleset_bypass_actors"]["reason_code"], "withheld")
        self.assertEqual({settings[k]["reason_code"] for k in unread if k != "ruleset_bypass_actors"}, {"no_token"})
        # The page lists them in the report's own words, one to a line, and those are exactly the ten.
        listed = self.page.split("Not read, 10 of 15, in the report's words:\n\n")[1].split("\n\n")[0]
        titles = {s.key: s.title for s in audit.SETTINGS}
        self.assertEqual(sorted(line[2:] for line in listed.splitlines()), sorted(titles[k] for k in unread))
        for title in (titles[k] for k in unread):
            usage = workflows.not_read("not part of this test")
            self.assertIn(title, report.to_text(self.snap, assessment=rules.evaluate(self.snap, usage), usage=usage)
                          .split("NOT READ: 13 of 18.")[1].split("READ: 5 of 18")[0])
        self.assertIn("**10 of the 15 settings were not read**", self.page)

    def test_the_rules_that_read_settings_only_answer_as_the_page_says(self):
        assessment = without_files(self.snap)
        self.assertEqual(status(assessment, "OBAAF-SET-004"), "cannot-tell")
        self.assertEqual([r["subject"] for r in results(assessment, "OBAAF-SET-004")],
                         ['branch "main": ruleset 26914817 "Protect main"'])
        self.assertEqual(status(assessment, "OBAAF-SET-005"), "not-applicable")
        self.assertEqual(status(assessment, "OBAAF-SET-013"), "cannot-tell")
        self.assertIn('ruleset "Protect main"', self.page)
        self.assertIn('"Protect main" requires 0 approvals by count, in this reading and in the first', self.page)

    def test_the_environment_unity_is_as_the_page_describes_it(self):
        environments = {e["name"]: e for e in self.snap["settings"]["environments"]["value"]}
        self.assertEqual(sorted(environments), ["github-pages", "main-only", "unity"])
        unity = environments["unity"]
        self.assertEqual([(r["type"], r["name"]) for r in unity["reviewers"]], [("User", "seanudeke")])
        self.assertIs(unity["prevent_self_review"], False)
        self.assertIs(unity["can_admins_bypass"], True)
        self.assertEqual(unity["deployment_branches"], "any")
        for name in ("github-pages", "main-only"):
            self.assertEqual(environments[name]["reviewers"], [], name)
        self.assertIn("one required reviewer (`seanudeke`), self-review allowed, and administrators allowed to "
                      "bypass", self.page)

    def test_twelve_checks_are_required_and_package_is_the_one_added_since_the_first_reading(self):
        def required(snap):
            return [c["context"] for rule in snap["settings"]["branch_rules"]["value"]["main"]
                    if rule["type"] == "required_status_checks"
                    for c in rule["parameters"]["required_status_checks"]]

        now = required(self.snap)
        self.assertEqual(len(now), 12)
        self.assertIn("12 checks are required", self.page)
        client = audit.Client(transport=audit.ReplayTransport.load(SETTINGS_DIR / "live-expectrail-no-token"),
                              token=None)
        before = required(audit.take(client, ADOPTER, (), now=TAKEN))
        self.assertEqual(sorted(set(now) - set(before)), ["package"])
        self.assertEqual(sorted(set(before) - set(now)), [])

    def test_the_approval_parameter_no_rule_reads_is_in_both_readings(self):
        def pull_request_rule(snap):
            return next(rule["parameters"] for rule in snap["settings"]["branch_rules"]["value"]["main"]
                        if rule["type"] == "pull_request")

        client = audit.Client(transport=audit.ReplayTransport.load(SETTINGS_DIR / "live-expectrail-no-token"),
                              token=None)
        for snap in (self.snap, audit.take(client, ADOPTER, (), now=TAKEN)):
            parameters = pull_request_rule(snap)
            self.assertIs(parameters["require_extra_approval_for_unattributed_changes"], True)
            self.assertEqual(parameters["required_approving_review_count"], 0)
        self.assertIn("`require_extra_approval_for_unattributed_changes: true`, in this reading and in the first",
                      self.page)

    def test_the_commit_and_the_run_are_named(self):
        self.assertIn("36a7a8aeb9b041ae70d481310bafe1d7a89d9fb5", self.page)
        self.assertIn("actions/runs/43399109471", self.page)
        self.assertIn("tests/fixtures/settings/live-expectrail-2026-11-13/snapshot.json", self.page)

    def test_the_reproduction_command_parses(self):
        line = next(l.strip() for l in self.page.splitlines() if l.strip().startswith("obaaf audit expectrail"))
        import argparse

        parser = argparse.ArgumentParser()
        audit_cli.add_parser(parser.add_subparsers())
        args = parser.parse_args(line.split()[1:])
        self.assertEqual(args.path, "expectrail")
        self.assertTrue((ROOT / args.from_snapshot).is_file())


if __name__ == "__main__":
    unittest.main()
