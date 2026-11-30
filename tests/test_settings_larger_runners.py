"""The organisation's larger runners in the settings audit, and `obaaf check --settings` using the snapshot's runners
for OBAAF-GHA-013 `other-labels` (flagship slice 2d.47, issue #470 item 1, the checker's half of #456 item 4).

The answers here are written by hand. "List GitHub-hosted runners for an organization" was not read by the session that
wrote this slice (its web fetches of docs.github.com were refused); the shape used, `{"total_count", "runners": [...]}`
with a `name` on each runner and no labels, and the organisation's "Administration" permission (read), rest on two
readings of GitHub's reference posted on issue #470 and on the sources of docs/settings-audit.md. None of it was read
from GitHub with a token that may see the list.
"""

import copy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from helpers import run_cli
from test_settings_audit import R, TOKEN, entry_for, recording, take
from test_settings_rules import with_body

from obaaf.audit import drift, report, snapshot as snapshot_mod
from obaaf.settings_evidence import SettingsEvidence

HOSTED = "/orgs/example-studio/actions/hosted-runners?per_page=100"
RUNNERS = f"{R}/actions/runners?per_page=100"
ADMIN = recording("admin-token")
LARGER = "ubuntu-24.04-16core"


def hosted(name, platform="linux-x64", **extra):
    item = {"id": 5, "name": name, "runner_group_id": 2, "platform": platform,
            "machine_size_details": {"id": "16-core", "cpu_cores": 16, "memory_gb": 64, "storage_gb": 600},
            "status": "Ready", "public_ip_enabled": True, "public_ips": [{"enabled": True, "prefix": "20.80.208.150",
                                                                            "length": 31}],
            "last_active_on": "2026-11-29T23:39:01Z"}
    item.update(extra)
    if platform is None:
        del item["platform"]
    return item


def registered(name, labels, ephemeral=False):
    return {"id": 1, "name": name, "os": "linux", "status": "online", "busy": False, "ephemeral": ephemeral,
            "version": "2.323.0", "labels": [{"id": n, "name": label, "type": "custom"}
                                              for n, label in enumerate(labels, 1)]}


def with_list(entries, path, *items, total=None):
    def change(body):
        body["runners"] = list(items)
        body["total_count"] = len(items) if total is None else total
    return with_body(entries, path, change)


def owned_by_user(entries):
    out = copy.deepcopy(entries)
    entry_for(out, R)["body"]["owner"]["type"] = "User"
    return out


class ReaderTest(unittest.TestCase):
    def test_only_the_name_and_platform_are_kept(self):
        snap, transport = take(with_list(ADMIN, HOSTED, hosted("win-8core", "win-x64"), hosted(LARGER),
                                         hosted("no-platform", None)), token=TOKEN)
        self.assertEqual(transport.missing, [])
        self.assertEqual(snap["settings"]["hosted_runners"], {"status": "read", "value": [
            {"name": "no-platform", "platform": None}, {"name": LARGER, "platform": "linux-x64"},
            {"name": "win-8core", "platform": "win-x64"}]})
        # The public addresses, size, status and activity are not in a file meant to be committed.
        text = json.dumps(snap["settings"]["hosted_runners"])
        for left_out in ("20.80.208.150", "Ready", "cpu_cores", "2026-11-29"):
            self.assertNotIn(left_out, text)
        self.assertIn(HOSTED, [path for path, _ in transport.seen])

    def test_without_a_token_it_is_not_asked_for(self):
        snap, transport = take(recording("public-no-token"))
        entry = snap["settings"]["hosted_runners"]
        self.assertEqual((entry["status"], entry["reason_code"]), ("unread", "no_token"))
        self.assertEqual(entry["needs"], '"Administration" organization permission (read)')
        self.assertFalse(any(path.startswith("/orgs/") for path, _ in transport.seen))

    def test_a_users_repository_has_none_to_list(self):
        snap, transport = take(owned_by_user(ADMIN), token=TOKEN)
        self.assertEqual(snap["settings"]["hosted_runners"]["status"], "not_applicable")
        self.assertFalse(any(path.startswith("/orgs/") for path, _ in transport.seen))

    def test_a_refusal_is_unread(self):
        snap, _ = take(recording("workflow-token"), token=TOKEN)
        entry = snap["settings"]["hosted_runners"]
        self.assertEqual((entry["status"], entry["reason_code"]), ("unread", "forbidden"))

    def test_answers_of_another_shape_are_unread_never_a_guess(self):
        def bodies():
            yield "no list", lambda body: body.pop("runners")
            yield "no count", lambda body: body.pop("total_count")
            yield "a count that disagrees", lambda body: body.update(total_count=3)
            yield "a runner with no name", lambda body: body["runners"][0].pop("name")
            yield "a name that is not text", lambda body: body["runners"][0].update(name=7)
            yield "two with one name", lambda body: body["runners"].append(copy.deepcopy(body["runners"][0])) or \
                body.update(total_count=2)
            yield "a platform that is not text", lambda body: body["runners"][0].update(platform=["linux"])
        for what, change in bodies():
            with self.subTest(what):
                snap, _ = take(with_body(ADMIN, HOSTED, change), token=TOKEN)
                entry = snap["settings"]["hosted_runners"]
                self.assertEqual((entry["status"], entry["reason_code"]), ("unread", "unexpected"))

    def test_the_report_lists_them_and_an_empty_list_says_what_it_covers(self):
        snap, _ = take(ADMIN, token=TOKEN)
        text = report.to_text(snap)
        self.assertIn(f'"{LARGER}" (linux-x64)', text)
        snap, _ = take(with_list(ADMIN, HOSTED), token=TOKEN)
        self.assertIn("the organisation lists none (larger runners shared from an enterprise are not taken to be "
                      "in this list)", report.to_text(snap))

    def test_an_earlier_snapshot_is_read_with_the_list_not_recorded(self):
        snap, _ = take(ADMIN, token=TOKEN)
        del snap["settings"]["hosted_runners"]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "s.json"
            path.write_text(json.dumps(snap))
            read = snapshot_mod.load(path)
        self.assertEqual(read["settings"]["hosted_runners"]["reason_code"], "not_recorded")

    def test_a_users_repository_may_say_it_does_not_apply_and_nothing_else_newly_may(self):
        self.assertIn("hosted_runners", snapshot_mod.MAY_NOT_APPLY)
        snap, _ = take(ADMIN, token=TOKEN)
        snap["settings"]["self_hosted_runners"] = {"status": "not_applicable", "reason": "edited"}
        self.assertTrue(snapshot_mod.problems(snap))


class DriftTest(unittest.TestCase):
    def test_a_runner_added_removed_or_moved_is_drift(self):
        before, _ = take(ADMIN, token=TOKEN)
        for change in (lambda v: v.append({"name": "arm-4core", "platform": "linux-arm64"}),
                       lambda v: v.clear(), lambda v: v[0].update(platform="win-x64")):
            with self.subTest(change=change):
                after = copy.deepcopy(before)
                change(after["settings"]["hosted_runners"]["value"])
                result = drift.compare(before, after)
                self.assertEqual(result["outcomes"]["hosted_runners"], "differs")
        self.assertEqual(drift.compare(before, copy.deepcopy(before))["outcomes"]["hosted_runners"], "matches")


WHEN = datetime(2026, 11, 12, 1, tzinfo=timezone.utc)


class EvidenceTest(unittest.TestCase):
    """`SettingsEvidence.larger_runner` and `persistent_runners`, on the admin-token recording, which lists the larger
    runner `ubuntu-24.04-16core` and no runner registered to the repository."""

    @classmethod
    def setUpClass(cls):
        cls.recorded, _ = take(ADMIN, token=TOKEN)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "settings.json"
        self.data = copy.deepcopy(self.recorded)
        self.settings = self.data["settings"]

    def evidence(self, repository="example-studio/game"):
        snapshot_mod.write(self.data, self.path)
        return SettingsEvidence.load(self.path, repository, WHEN)

    def verdict(self, sets, **kw):
        return self.evidence(**kw).larger_runner(sets)

    def test_exactly_a_listed_name_with_no_registered_runner_carrying_it(self):
        found = self.verdict([[LARGER]])
        self.assertEqual(found.verdict, "verified", found.reason)
        self.assertIn(LARGER, found.reason)
        self.assertEqual(self.verdict([[LARGER, LARGER]]).verdict, "verified")
        # A matrix whose other rows are GitHub's standard labels.
        self.assertEqual(self.verdict([[LARGER], ["ubuntu-latest"], ["UBUNTU-24.04"]]).verdict, "verified")

    def test_a_label_that_names_no_larger_runner_is_not_met(self):
        for sets in ([["depot-ubuntu-24.04"]], [[LARGER], ["blacksmith-4vcpu-ubuntu-2404"]], [["gpu", "linux"]]):
            with self.subTest(sets=sets):
                self.assertEqual(self.verdict(sets).verdict, "not met")

    def test_another_spelling_or_another_label_beside_it_cannot_tell(self):
        for sets in ([[LARGER.upper()]], [[" " + LARGER]], [[LARGER + " "]], [[LARGER, "linux"]],
                     [[LARGER, LARGER.upper()]]):
            with self.subTest(sets=sets):
                self.assertEqual(self.verdict(sets).verdict, "cannot tell")

    def test_an_empty_set_cannot_tell_and_confirms_nothing(self):
        # From the review of slice 2d.47: `matrix: {os: [[]]}` gave a traceback, and `[[], [gpu]]` a false high.
        self.assertEqual(self.verdict([[]]).verdict, "cannot tell")
        self.assertEqual(self.verdict([[LARGER], []]).verdict, "cannot tell")
        self.settings["self_hosted_runners"] = {"status": "read", "value": [
            {"name": "box", "os": "linux", "ephemeral": False, "labels": [{"name": "self-hosted", "type": "read-only"},
                                                                          {"name": "linux", "type": "read-only"}]}]}
        self.assertEqual(self.evidence().persistent_runners([[], ["gpu"]]), [])

    def test_a_standard_label_is_taken_at_its_word_when_confirming(self):
        self.settings["self_hosted_runners"] = {"status": "read", "value": [
            {"name": "box", "os": "linux", "ephemeral": False, "labels": [{"name": "self-hosted", "type": "read-only"},
                                                                          {"name": "ubuntu-latest", "type": "custom"}]}]}
        evidence = self.evidence()
        self.assertEqual(evidence.persistent_runners([["ubuntu-latest"], ["depot-x"]]), [])
        self.assertEqual(evidence.persistent_runners([["Ubuntu-Latest", "ubuntu-latest"]]), [])
        self.assertEqual(evidence.persistent_runners([["ubuntu-latest", "self-hosted"]]), ["box"])

    def test_labels_worked_out_when_the_job_runs_cannot_tell(self):
        self.assertEqual(self.verdict(None).verdict, "cannot tell")

    def test_a_yaml_12_number_as_a_name_cannot_tell(self):
        self.settings["hosted_runners"]["value"].append({"name": "0o14", "platform": None})
        self.assertEqual(self.verdict([["0o14"]]).verdict, "cannot tell")

    def test_a_registered_runner_carrying_the_label_is_not_met(self):
        for ephemeral in (True, False, None):
            with self.subTest(ephemeral=ephemeral):
                self.settings["self_hosted_runners"] = {"status": "read", "value": [
                    {"name": "jit-1", "os": "linux", "ephemeral": ephemeral,
                     "labels": [{"name": "self-hosted", "type": "read-only"},
                                {"name": " Ubuntu-24.04-16CORE", "type": "custom"}]}]}
                found = self.verdict([[LARGER]])
                self.assertEqual(found.verdict, "not met")
                self.assertIn('"jit-1"', found.reason)

    def test_lists_not_read_in_full_cannot_tell(self):
        for key in ("hosted_runners", "self_hosted_runners"):
            for entry in ({"status": "unread", "reason_code": "forbidden", "reason": "read refused", "needs": "x"},
                          {"status": "unread", "reason_code": "not_recorded", "reason": "predates it", "needs": "x"}):
                with self.subTest(key=key, code=entry["reason_code"]):
                    data = copy.deepcopy(self.data)
                    data["settings"][key] = entry
                    snapshot_mod.write(data, self.path)
                    found = SettingsEvidence.load(self.path, "example-studio/game", WHEN).larger_runner([[LARGER]])
                    self.assertEqual(found.verdict, "cannot tell")
                    self.assertIn(entry["reason"], found.reason)

    def test_a_users_repository_is_not_met(self):
        self.settings["hosted_runners"] = {"status": "not_applicable",
                                           "reason": "the repository belongs to a user, not an organisation"}
        self.assertEqual(self.verdict([[LARGER]]).verdict, "not met")

    def test_evidence_that_does_not_qualify_is_not_used(self):
        found = self.verdict([[LARGER]], repository="other/repo")
        self.assertEqual(found.verdict, "cannot tell")
        self.settings["self_hosted_runners"] = {"status": "read", "value": [
            {"name": "box", "os": "linux", "ephemeral": False, "labels": [{"name": "gpu", "type": "custom"}]}]}
        self.assertEqual(self.evidence(repository="other/repo").persistent_runners([["gpu"]]), [])

    def test_persistent_runners_carry_every_label_of_a_set(self):
        self.settings["self_hosted_runners"] = {"status": "read", "value": [
            {"name": "box-a", "os": "linux", "ephemeral": False,
             "labels": [{"name": "self-hosted", "type": "read-only"}, {"name": "GPU ", "type": "custom"}]},
            {"name": "box-b", "os": "linux", "ephemeral": None, "labels": [{"name": "gpu", "type": "custom"},
                                                                            {"name": "arm", "type": "custom"}]},
            {"name": "jit", "os": "linux", "ephemeral": True, "labels": [{"name": "gpu", "type": "custom"}]}]}
        evidence = self.evidence()
        self.assertEqual(evidence.persistent_runners([["gpu"]]), ["box-a", "box-b"])
        self.assertEqual(evidence.persistent_runners([["gpu", "arm"]]), ["box-b"])
        self.assertEqual(evidence.persistent_runners([["depot"], ["Gpu", "ARM"]]), ["box-b"])
        self.assertEqual(evidence.persistent_runners([["gpu", "x86"]]), [])
        self.settings["self_hosted_runners"] = {"status": "unread", "reason_code": "forbidden", "reason": "refused",
                                                "needs": "x"}
        self.assertEqual(self.evidence().persistent_runners([["gpu"]]), [])


PR_JOB = """name: ci
on: pull_request
permissions: {{}}
jobs:
  build:
    runs-on: {runs_on}
{extra}    steps:
      - run: make
"""


class CheckTest(unittest.TestCase):
    """`obaaf check --settings` on a repository whose pull-request job runs on a label that is not a standard one."""

    @classmethod
    def setUpClass(cls):
        cls.recorded, _ = take(ADMIN, token=TOKEN)

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        subprocess.run(["git", "-C", str(self.root), "remote", "add", "origin",
                        "https://github.com/example-studio/game.git"], check=True)
        (self.root / ".github/workflows").mkdir(parents=True)
        (self.root / ".github/CODEOWNERS").write_text("* @example/build\n")
        self.path = self.root / "policy/settings.json"
        self.data = copy.deepcopy(self.recorded)
        self.data["taken_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def workflow(self, runs_on, extra=""):
        (self.root / ".github/workflows/ci.yml").write_text(PR_JOB.format(runs_on=runs_on, extra=extra))

    def report(self, settings=True, fmt="json"):
        args = ["check", str(self.root), "--format", fmt, "--fail-on", "never"]
        if settings:
            snapshot_mod.write(self.data, self.path)
            args += ["--settings", str(self.path)]
        status, out, err = run_cli(*args)
        self.assertEqual(status, 0, err)
        return json.loads(out) if fmt == "json" else out

    @staticmethod
    def runner_findings(result, where="findings"):
        return [f for f in result[where] if f["rule"] == "OBAAF-GHA-013"]

    def test_without_a_snapshot_nothing_changes(self):
        self.workflow(LARGER)
        found = self.runner_findings(self.report(settings=False))
        self.assertEqual([(f["severity"], f["kind"]) for f in found], [("medium", "other-labels")])
        self.assertEqual(found[0].get("controls", []), [])

    def test_a_listed_larger_runner_clears_the_finding(self):
        self.workflow(LARGER)
        result = self.report()
        self.assertEqual(self.runner_findings(result), [])
        cleared = self.runner_findings(result, "fixed")
        self.assertEqual(len(cleared), 1)
        control = cleared[0]["controls"][0]
        self.assertEqual((control["id"], control["verdict"]), ("larger-runner", "verified"))
        self.assertIn(self.data["taken_at"], control["detail"])
        text = self.report(fmt="text")
        self.assertIn("cleared by controls the checker verified", text)

    def test_a_third_party_label_stays_new_with_the_control_not_met(self):
        self.workflow("depot-ubuntu-24.04")
        found = self.runner_findings(self.report())
        self.assertEqual([(f["severity"], f["kind"], f["state"]) for f in found], [("medium", "other-labels", "new")])
        self.assertEqual(found[0]["controls"][0]["verdict"], "not met")

    def test_an_unread_list_is_cannot_tell(self):
        self.data["settings"]["hosted_runners"] = {"status": "unread", "reason_code": "forbidden",
                                                   "reason": "GitHub refused", "needs": "x"}
        self.workflow(LARGER)
        found = self.runner_findings(self.report())
        self.assertEqual([(f["kind"], f["state"]) for f in found], [("other-labels", "cannot-tell")])

    def test_a_persistent_runner_carrying_the_labels_is_the_self_hosted_finding(self):
        self.data["settings"]["self_hosted_runners"] = {"status": "read", "value": [
            {"name": "build-01", "os": "linux", "ephemeral": False,
             "labels": [{"name": "self-hosted", "type": "read-only"}, {"name": "gpu", "type": "custom"}]}]}
        self.workflow("[gpu]")
        found = self.runner_findings(self.report())
        self.assertEqual([(f["severity"], f["kind"]) for f in found], [("high", "registered")])
        self.assertEqual(found[0]["facts"]["runners"], ["build-01"])
        self.assertIn("build-01", found[0]["message"])
        self.assertNotIn(self.data["taken_at"], json.dumps(found[0]["facts"]))

    def test_an_ephemeral_runner_carrying_the_labels_is_not_confirmed(self):
        self.data["settings"]["self_hosted_runners"] = {"status": "read", "value": [
            {"name": "jit-1", "os": "linux", "ephemeral": True, "labels": [{"name": "gpu", "type": "custom"}]}]}
        self.workflow("gpu")
        found = self.runner_findings(self.report())
        self.assertEqual([(f["kind"], f["controls"][0]["verdict"]) for f in found], [("other-labels", "not met")])

    def test_a_label_written_as_a_number_cannot_tell(self):
        self.data["settings"]["hosted_runners"]["value"].append({"name": "16", "platform": None})
        self.workflow("[16]")
        found = self.runner_findings(self.report())
        self.assertEqual(found[0]["controls"][0]["verdict"], "cannot tell")

    def test_an_empty_matrix_row_is_a_report_not_a_traceback(self):
        self.workflow("${{ matrix.os }}", "    strategy:\n      matrix:\n        os: [[]]\n")
        found = self.runner_findings(self.report())
        self.assertEqual([(f["kind"], f["controls"][0]["verdict"]) for f in found], [("other-labels", "cannot tell")])

    def test_a_baseline_entry_for_a_finding_the_control_clears_goes_stale(self):
        # Said in docs/upgrading.md, CHANGELOG.md and D-174 (from the review of slice 2d.47).
        self.workflow(LARGER)
        baseline = self.root / ".github/obaaf-baseline.json"
        status, _, err = run_cli("check", str(self.root), "--write-baseline", str(baseline), "--owner", "@example/build",
                                 "--reason", "larger runner", "--expires",
                                 (datetime.now(timezone.utc) + timedelta(days=60)).strftime("%Y-%m-%d"))
        self.assertIn(status, (0, 1), err)
        status, _, err = run_cli("check", str(self.root), "--baseline", str(baseline), "--fail-on", "medium")
        self.assertEqual(status, 0, err)
        snapshot_mod.write(self.data, self.path)
        status, out, err = run_cli("check", str(self.root), "--baseline", str(baseline), "--fail-on", "medium",
                                   "--settings", str(self.path))
        self.assertEqual(status, 1, err)
        self.assertIn("no longer found", out + err)

    def test_the_control_is_in_the_result_files_vocabulary(self):
        from obaaf import result
        self.assertIn("larger-runner", result.CONTROL_IDS)

    def test_a_matrix_of_larger_and_standard_runners_clears_and_one_other_does_not(self):
        matrix = "    strategy:\n      matrix:\n        os: [{0}, ubuntu-latest]\n"
        self.workflow("${{ matrix.os }}", matrix.format(LARGER))
        self.assertEqual(len(self.runner_findings(self.report(), "fixed")), 1)
        self.workflow("${{ matrix.os }}", matrix.format("depot-ubuntu-24.04"))
        found = self.runner_findings(self.report())
        self.assertEqual(found[0]["controls"][0]["verdict"], "not met")


if __name__ == "__main__":
    unittest.main()
