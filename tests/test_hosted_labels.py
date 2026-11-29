"""GitHub-hosted runner labels as GitHub listed them on 2026-11-29, and a `runs-on` selector whose every value is
one of them (flagship slice 2d.39, issue #454).

Before this slice OBAAF-GHA-013 gave a medium `other-labels` finding ("not standard GitHub-hosted labels") to a
pull-request job on `ubuntu-26.04`, which GitHub made generally available on 2026-09-17, and to one on
`${{ github.event_name == 'pull_request' && 'ubuntu-26.04-arm' || 'ubuntu-24.04' }}`, which can only be one of
GitHub's runners. On 47 public repositories' workflows that was 98 findings an adopter could only accept.
"""

import json
import unittest

from helpers import TempDir, run_cli, workflow

from obaaf import checker
from obaaf.checker import env_expr
from obaaf.checker import expr as expr_mod
from obaaf.checker import workflow as workflow_mod

NBSP = " "

# What GitHub's three pages name as labels of a current image, read on 2026-11-29 (decision D-165 records which
# page says what). A change to the list is a change to this test.
NAMED_ON_2026_11_29 = {
    "ubuntu-latest", "ubuntu-26.04", "ubuntu-24.04", "ubuntu-22.04", "ubuntu-slim",
    "ubuntu-26.04-arm", "ubuntu-24.04-arm", "ubuntu-22.04-arm",
    "windows-latest", "windows-2025", "windows-2025-vs2026", "windows-2022", "windows-11-arm", "windows-11-vs2026-arm",
    "macos-latest", "macos-26", "macos-15", "macos-26-intel", "macos-15-intel", "xcode-27",
    "macos-latest-large", "macos-26-large", "macos-15-large",
    "macos-latest-xlarge", "macos-26-xlarge", "macos-15-xlarge", "xcode-27-xlarge",
}
RETIRED = {"macos-14", "macos-14-large", "macos-14-xlarge", "macos-13", "macos-12", "ubuntu-20.04", "windows-2019"}


def write(tmp, runs_on: str, on: str = "pull_request", lane: str = "") -> None:
    """A workflow whose one job runs on `runs_on`, the text YAML gives: it is written as a JSON string, which YAML
    reads as the same text."""
    workflows = tmp / ".github" / "workflows"
    workflows.mkdir(parents=True, exist_ok=True)
    env = f"    env:\n      OBAAF_LANE: {lane}\n" if lane else ""
    (workflows / "ci.yml").write_text(
        f"name: ci\non: {on}\npermissions:\n  contents: read\njobs:\n  test:\n"
        f"    runs-on: {json.dumps(runs_on)}\n{env}    steps:\n      - run: make test\n", encoding="utf-8")


def gha013(runs_on: str, **kw) -> list:
    with TempDir() as tmp:
        write(tmp, runs_on, **kw)
        result = checker.check(tmp)
    assert not result.errors, result.errors
    return [(f.severity, f.kind) for f in result.findings if f.rule == "OBAAF-GHA-013"]


class HostedLabelListTest(unittest.TestCase):

    def test_the_list_is_what_github_named_on_2026_11_29_and_the_firewall_runner(self):
        self.assertEqual(set(workflow_mod.HOSTED_LABELS), NAMED_ON_2026_11_29 | {"ubuntu-24.04-firewall"})

    def test_labels_added_since_2026_11_14_get_no_finding(self):
        for label in ("ubuntu-26.04", "ubuntu-26.04-arm", "windows-2025-vs2026", "windows-11-vs2026-arm",
                      "macos-26-intel", "macos-26-large", "xcode-27", "xcode-27-xlarge", "UBUNTU-26.04"):
            with self.subTest(label=label):
                self.assertEqual(gha013(label), [])
                self.assertEqual(gha013(label, on="push", lane="agent"), [])

    def test_retired_labels_are_cannot_tell(self):
        """A retired label is taken by no GitHub-hosted runner, so whatever takes the job is not known to be
        GitHub's (actions/runner-images' README: macOS 14 retired from GitHub Actions on 2026-11-02)."""
        for label in sorted(RETIRED):
            with self.subTest(label=label):
                self.assertNotIn(label, workflow_mod.HOSTED_LABELS)
                self.assertEqual(gha013(label), [("medium", "other-labels")])

    def test_a_label_github_does_not_name_stays_medium(self):
        for label in ("ubuntu-26.04-large", "ubuntu-latest-16-cores", "depot-ubuntu-24.04", "ubuntu-26.10",
                      "ubuntu-26.04 ", " ubuntu-26.04", "macos-27", "xcode-26"):
            with self.subTest(label=label):
                self.assertEqual(gha013(label), [("medium", "other-labels")])


class SelectorTest(unittest.TestCase):
    """A `runs-on` written as one `${{ }}` whose every value is a GitHub-hosted label."""

    HOSTED = [
        # getsentry/sentry, 27 jobs
        "${{ github.event_name == 'pull_request' && 'ubuntu-26.04-arm' || 'ubuntu-24.04' }}",
        # denoland/deno
        "${{ !contains(github.event.pull_request.labels.*.name, 'ci-full') && github.event_name == 'pull_request' "
        "&& 'ubuntu-24.04' || 'windows-11-arm' }}",
        # python/cpython
        "${{ inputs.arch == 'arm64' && 'windows-11-arm' || 'windows-2025' }}",
        # bevyengine/bevy
        "${{ (matrix.language == 'swift' && 'macos-latest') || 'ubuntu-latest' }}",
        # apache/arrow
        "${{ contains(matrix.id, 'amd64') && 'ubuntu-latest' || 'ubuntu-24.04-arm' }}",
        "${{ fromJSON('\"windows-2025-vs2026\"') }}",
        "${{ format('ubuntu-{0}', '24.04') }}",
        "${{ 'UBUNTU-LATEST' }}",
        "${{ '' || 'macos-15' }}",
    ]
    NOT_HOSTED = [
        # a value that may be a label GitHub does not name
        "${{ vars.RUNNER_PROVIDER == 'github' && 'ubuntu-latest' || 'blacksmith-4vcpu-bmi-n8n' }}",
        "${{ github.repository_owner == 'astral-sh' && 'github-ubuntu-24.04-x86_64-4' || 'ubuntu-latest' }}",
        # a context's value
        "${{ inputs.runner }}",
        "${{ inputs.runner || 'ubuntu-latest' }}",
        "${{ fromJSON(inputs.runners).linux || 'ubuntu-latest' }}",
        # GitHub's `&&` gives its first operand where that is false: `false`, not a label
        "${{ github.event_name == 'push' && 'ubuntu-latest' }}",
        # a value that is not text
        "${{ github.event_name == 'push' && 'ubuntu-latest' || 1 }}",
        "${{ fromJSON('[\"ubuntu-latest\"]') }}",
        # space in the value, or round the expression, is part of the label
        "${{ 'ubuntu-latest ' }}",
        " ${{ 'ubuntu-latest' }}",
        "${{ 'ubuntu-latest' }} ",
        # the env context, which runs-on may not read
        "${{ env.X && 'ubuntu-latest' || 'ubuntu-24.04' }}",
        # two expressions, or text beside one
        "${{ 'ubuntu' }}-${{ 'latest' }}",
        "ubuntu-${{ 'latest' }}",
        # what GitHub's lexer refuses or the reader does not read
        "${{ 'ubuntu-latest' | 'x' }}",
        "${{ unknownfn('ubuntu-latest') }}",
        "${{ 'ubuntu-latest'" + NBSP + "}}",
    ]

    def test_selectors_whose_every_value_is_hosted_get_no_finding(self):
        for runs_on in self.HOSTED:
            with self.subTest(runs_on=runs_on):
                self.assertEqual(gha013(runs_on), [])
                self.assertEqual(gha013(runs_on, on="push", lane="agent"), [])

    def test_other_selectors_keep_the_medium(self):
        for runs_on in self.NOT_HOSTED:
            with self.subTest(runs_on=runs_on):
                self.assertEqual(gha013(runs_on), [("medium", "other-labels")])

    def test_a_selector_that_may_give_self_hosted_is_as_before(self):
        """The fork-safe selector stays informational and any other one naming `self-hosted` medium; neither is
        resolved by this slice (`runner_label_sets` still gives None)."""
        safe = "${{ github.event.pull_request.head.repo.full_name == github.repository && 'self-hosted' || 'ubuntu-latest' }}"
        self.assertEqual(gha013(safe), [("info", "runtime-choice")])
        other = "${{ github.event_name == 'push' && 'self-hosted' || 'ubuntu-latest' }}"
        self.assertEqual(gha013(other), [("medium", "other-labels")])

    def test_only_runner_kind_reads_the_selector(self):
        with TempDir() as tmp:
            write(tmp, self.HOSTED[0])
            wf = workflow(tmp / ".github" / "workflows" / "ci.yml")
        job = wf.jobs["test"]
        self.assertEqual(job.runner_kind, "github-hosted")
        self.assertIsNone(job.runner_label_sets())
        self.assertFalse(job.mixed_runner_expression)

    def test_possible_texts(self):
        self.assertEqual(env_expr.possible_texts("github.event_name == 'pull_request' && 'a' || 'b'"), ["a", "b"])
        self.assertEqual(env_expr.possible_texts("'a'"), ["a"])
        self.assertIsNone(env_expr.possible_texts("github.x && 'a' || 'b'"))     # a context's value, read widely
        self.assertIsNone(env_expr.possible_texts("env.X || 'a'"))
        self.assertIsNone(env_expr.possible_texts("'a' == 'a'"))                 # true, not text
        self.assertIsNone(env_expr.possible_texts(""))
        self.assertIsNone(env_expr.possible_texts("'a"))
        self.assertIsNone(env_expr.possible_texts("(" * 5000 + "'a'" + ")" * 5000))

    def test_github_lexes(self):
        self.assertTrue(expr_mod.github_lexes("a == 'b' && 'c' || 'd'"))
        for body in ("'a", "a = b", "a & b", "a | b", "'a'" + NBSP, "a@b"):
            with self.subTest(body=body):
                self.assertFalse(expr_mod.github_lexes(body))


class FirewallSelectorTest(unittest.TestCase):
    """OBAAF-GHA-020 under an enforcing native firewall policy: a selector that may give the firewall's label stays
    "cannot tell", as before this slice; one whose every value is another GitHub-hosted label has no firewall."""

    POLICY = "mode: enforce\nallow:\n  - api.anthropic.com\n"

    def gha020(self, runs_on: str):
        with TempDir() as tmp:
            write(tmp, runs_on, on="push", lane="agent")
            path = tmp / ".github" / "workflows" / "ci.yml"
            # `make test` may upload an artifact, which keeps the firewall "cannot tell" for its own reason.
            path.write_text(path.read_text(encoding="utf-8").replace("make test", "echo hi"), encoding="utf-8")
            (tmp / ".github" / "egress-firewall.yaml").write_text(self.POLICY, encoding="utf-8")
            (tmp / ".github" / "CODEOWNERS").write_text("* @example/maintainers\n", encoding="utf-8")
            result = checker.check(tmp)
        return [(f.state, f.kind) for f in result.findings if f.rule == "OBAAF-GHA-020"]

    def test_a_selector_that_may_give_the_firewall_label_is_cannot_tell(self):
        for runs_on in ("${{ github.event_name == 'push' && 'ubuntu-24.04-firewall' || 'ubuntu-latest' }}",
                        "${{ github.event_name == 'push' && 'ubuntu-24.04-firewall' || 'Ubuntu-24.04-Firewall' }}"):
            with self.subTest(runs_on=runs_on):
                self.assertEqual(self.gha020(runs_on), [("cannot-tell", "firewall-runner")])

    def test_a_selector_of_other_hosted_labels_has_no_firewall(self):
        self.assertEqual(self.gha020("${{ github.event_name == 'push' && 'ubuntu-latest' || 'ubuntu-24.04' }}"),
                         [("new", "none")])
        self.assertEqual(self.gha020("ubuntu-latest"), [("new", "none")])

    def test_the_firewall_label_written_plainly_is_as_before(self):
        self.assertEqual(self.gha020("ubuntu-24.04-firewall"), [("fixed", "firewall-runner")])


class CliTest(unittest.TestCase):

    def test_a_hosted_selector_gives_no_finding_in_json(self):
        with TempDir() as tmp:
            write(tmp, SelectorTest.HOSTED[0])
            (tmp / ".github" / "CODEOWNERS").write_text("* @example/maintainers\n", encoding="utf-8")
            code, out, err = run_cli("check", str(tmp), "--format", "json", "--fail-on", "never")
        self.assertEqual(code, 0, err)
        self.assertNotIn("OBAAF-GHA-013", [f["rule"] for f in json.loads(out)["findings"]])


if __name__ == "__main__":
    unittest.main()
