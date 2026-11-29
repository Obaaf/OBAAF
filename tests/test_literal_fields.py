"""A field's name inside a string literal is not that field (flagship slice 2d.40, issue #450).

`WorkflowRules._untrusted_fields` reads an expression's references first and, where none reaches a field an outsider
writes, falls back to `_untrusted_text`, which ran the field patterns over the expression's text, string literals
included. So `run: echo ${{ 'github.event.issue.title' }}` on `issue_comment` was a high OBAAF-GHA-010, though its value
is that literal text. The patterns now run on the text with each string literal emptied, after an index written as a
string (`github.event['issue']`) has been made a property.
"""

import json
import unittest

from helpers import TempDir, run_cli

from obaaf import checker
from obaaf.checker.rules import WorkflowRules


def write(tmp, steps: list, on: str = "issue_comment", extra: str = "") -> None:
    workflows = tmp / ".github" / "workflows"
    workflows.mkdir(parents=True, exist_ok=True)
    body = "".join(f"      - run: {json.dumps(step)}\n" for step in steps)
    (workflows / "a.yml").write_text(
        f"on: {on}\npermissions: {{}}\n{extra}jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n{body}",
        encoding="utf-8")


def gha010_lines(steps: list, **kw) -> list:
    with TempDir() as tmp:
        write(tmp, steps, **kw)
        result = checker.check(tmp)
    assert not result.errors, result.errors
    return sorted(f.line for f in result.findings if f.rule == "OBAAF-GHA-010")


FALSE = [
    # issue #450's two cases
    "echo ${{ 'github.event.issue.title' }}",
    "echo ${{ github.head_ref == 'x' && 'github.event.issue.title' }}",
    "echo ${{ format('{0} github.event.comment.body', github.sha) }}",
    "echo ${{ 'it''s github.event.review.body' }}",
]
TRUE = [
    "echo ${{ github.event.issue.title }}",
    "echo ${{ github.event['issue']['title'] }}",
    "echo ${{ github.event[ 'issue' ].title }}",
    "echo ${{ github['event']['issue']['title'] }}",
    "echo ${{ github.event[\"issue\"][\"title\"] }}",
    "echo ${{ github.event[('issue')].title }}",
    "echo ${{ github.event[format('{0}', 'issue')].title }}",
    "echo ${{ format('{0}', github.event.issue.title) }}",
    "echo ${{ 'a' || github.event.issue.title }}",
    "echo ${{ 'x' == 'y' || github.event.review.body }}",
    "echo ${{ 'it''s' && github.event.comment.body }}",
    "echo ${{ GITHUB.EVENT.ISSUE.TITLE }}",
    "echo ${{ github . event . issue . title }}",
    "echo ${{ join(github.event.commits.*.message, ',') }}",
    "echo ${{ toJSON(github.event.issue) }}",
    # a string with no end keeps what follows its quote (fails closed); GitHub refuses the workflow
    "echo ${{ 'x github.event.issue.title }}",
]


class LiteralFieldTest(unittest.TestCase):

    def test_a_field_name_inside_a_string_is_no_finding(self):
        for step in FALSE:
            with self.subTest(step=step):
                self.assertEqual(gha010_lines([step]), [])

    def test_a_field_read_outside_a_string_is_still_reported(self):
        for step in TRUE:
            with self.subTest(step=step):
                self.assertEqual(gha010_lines([step]), [7])

    def test_the_fallback_reads_strings_only_where_asked(self):
        body = "'github.event.issue.title'"
        self.assertIsNone(WorkflowRules._untrusted_text(body))
        self.assertEqual(WorkflowRules._untrusted_text(body, strings=True), "github.event.issue.title")
        self.assertEqual(WorkflowRules._untrusted_text("github.event['issue']['title']"), "github.event.issue.title")

    def test_through_env_a_string_is_no_finding(self):
        """The same reading decides what an `env` value holds, which OBAAF-GHA-010 follows into a script."""
        extra = "env:\n  T: ${{ 'github.event.issue.title' }}\n  U: ${{ github.event.issue.title }}\n"
        self.assertEqual(gha010_lines(["echo ${{ env.T }}"], extra=extra), [])
        self.assertEqual(gha010_lines(["echo ${{ env.U }}"], extra=extra), [10])

    def test_the_legacy_message_still_reads_inside_strings(self):
        """The message 0.3.0 wrote, which a v0.1 baseline entry names (`legacy`), is read as it was: the review of
        2d.40 found that switching `_legacy_injection` to the new reading changes it and the v0.1 fingerprint."""
        from obaaf.checker import baseline
        with TempDir() as tmp:
            write(tmp, ["echo ${{ 'github.event.issue.title' }} ${{ github.event.comment.body }}"])
            result = checker.check(tmp)
        found = [f for f in result.findings if f.rule == "OBAAF-GHA-010"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].legacy, "Step 'step 1' expands github.event.issue.title inside its script.")
        self.assertTrue(baseline.fingerprint(found[0]).startswith("sha256:5c5629ca1d4a7"))
        # Through an `env` value, which `_v1_held` reads (the second review of 2d.40).
        with TempDir() as tmp:
            write(tmp, ["echo ${{ env.T }} ${{ github.event.comment.body }}"],
                  extra="env:\n  T: ${{ 'github.event.issue.title' }}\n")
            result = checker.check(tmp)
        found = [f for f in result.findings if f.rule == "OBAAF-GHA-010"]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0].legacy,
                         "Step 'step 1' expands env.t, which holds github.event.issue.title, inside its script.")
        self.assertTrue(baseline.fingerprint(found[0]).startswith("sha256:811be8a9008f5"))

    def test_the_json_report_has_no_finding(self):
        with TempDir() as tmp:
            write(tmp, ["echo ${{ 'github.event.issue.title' }}"])
            code, out, err = run_cli("check", str(tmp), "--format", "json", "--fail-on", "never")
        self.assertEqual(code, 0, err)
        self.assertNotIn("OBAAF-GHA-010", [f["rule"] for f in json.loads(out)["findings"]])


if __name__ == "__main__":
    unittest.main()
