"""Flagship slice 2d.36 (#425, the keys left open by slice 2d.29): a key YAML reads as a number too long to print.

YAML reads `0x` and thousands of hexadecimal digits as one integer, which Python prints only up to its limit of digits
(4,300 by default). Slice 2d.29 made such a value "not known"; written as a key (`? 0xFF...: v`, the only form that
parses), it still ended `obaaf check` in a traceback wherever a reader made text of it: a job id, an `env`, `with:` or
`outputs` key, and, in the review of 2d.29, 1,057 of 3,152 key places. GitHub's YAML 1.2 reads `0x_FF...` as text, so
what such a key names is not established. Now a workflow, a local action file or the egress firewall policy with such a
key is an error of the file (`workflow.unreadable_text`), as one that holds a NUL is (D-156).
"""

import random
import re
import unittest

import yaml
from helpers import TempDir
from test_nul_in_scripts import EveryNulInTheCorpusTest, errors_of, repo, workflow

from obaaf import checker, yamlutil
from obaaf.checker import egress as egress_mod

BIG = "0x" + "F" * 4000           # 16,000 bits: more than 4,300 decimal digits


def explicit(indent: str, value: str) -> str:
    """`? BIG` and `: value` at `indent`, the only form in which YAML reads such a key."""
    return f"{indent}? {BIG}\n{indent}: {value}\n"


PLACES = {
    "a job id": "on: push\njobs:\n" + explicit("  ", "{runs-on: ubuntu-latest, steps: [{run: echo hi}]}"),
    "the workflow's env": "on: push\nenv:\n" + explicit("  ", "v") + "jobs:\n  a:\n    runs-on: ubuntu-latest\n"
                          "    steps:\n      - run: echo hi\n",
    "a job's env": "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    env:\n" + explicit("      ", "v")
                   + "    steps:\n      - run: echo hi\n",
    "a step's env": "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n"
                    "        env:\n" + explicit("          ", "v"),
    "a step's with": "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@"
                     + "a" * 40 + "\n        with:\n" + explicit("          ", "v"),
    "a job's outputs": "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    outputs:\n" + explicit("      ", "v")
                       + "    steps:\n      - run: echo hi\n",
    "an event": "on:\n" + explicit("  ", "{}") + "jobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n",
    "a matrix key": "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    strategy:\n      matrix:\n"
                    + explicit("        ", "[a]") + "    steps:\n      - run: echo ${{ matrix.a }}\n",
}


class AKeyTooLongToPrintTest(unittest.TestCase):
    def test_each_place_is_an_error_of_the_file_and_no_traceback(self):
        with TempDir() as tmp:
            for where, text in PLACES.items():
                with self.subTest(where=where):
                    root = repo(tmp, {".github/workflows/w.yml": text})
                    result = checker.check(root)
                    found = errors_of(result)
                    self.assertEqual(len(found), 1, result.errors)
                    self.assertIn("YAML reads as a number with more digits than the checker prints", found[0])
                    errors: list = []
                    checker.lanes(root, errors=errors)
                    self.assertTrue(any("more digits than the checker prints" in e for e in errors), errors)

    def test_an_agent_job_beside_it_is_not_read_either(self):
        # The file is not read one way, so none of its jobs is checked or listed, as for a NUL.
        text = workflow("      - run: claude -p x\n        env:\n" + explicit("          ", "v"))
        with TempDir() as tmp:
            result = checker.check(repo(tmp, {".github/workflows/w.yml": text}))
        self.assertEqual(len(errors_of(result)), 1)
        self.assertEqual([f for f in result.findings if f.path == ".github/workflows/w.yml"], [])

    def test_a_number_the_checker_prints_is_a_key_as_before(self):
        text = "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    env:\n" + explicit("      ", "v").replace(
            BIG, "0xFF") + "    steps:\n      - run: echo hi\n"
        with TempDir() as tmp:
            self.assertEqual(errors_of(checker.check(repo(tmp, {".github/workflows/w.yml": text}))), [])

    def test_a_local_action_file(self):
        action = "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: echo hi\n      env:\n" + explicit(
            "        ", "v")
        with TempDir() as tmp:
            root = repo(tmp, {".github/workflows/w.yml": workflow("      - uses: ./.github/actions/x\n"),
                              ".github/actions/x/action.yml": action})
            found = errors_of(checker.check(root))
        self.assertEqual(len(found), 1, found)
        self.assertIn(".github/actions/x/action.yml holds a key on line 7", found[0])

    def test_the_firewall_policy(self):
        with TempDir() as tmp:
            root = repo(tmp, {".github/egress-firewall.yaml": "mode: enforce\n" + explicit("", "[a]")})
            policy = egress_mod.read_firewall_policy(root)
        self.assertEqual(policy.state, "unreadable")
        self.assertIn("more digits than the checker prints", policy.detail)


class EveryKeyInTheCorpusTest(unittest.TestCase):
    """Property: any key of any workflow of the corpus written as such a number makes that file an error, and the
    check never raises (#425: 1,057 of 3,152 key places raised)."""

    ROUNDS = 4

    def test_any_key(self):
        rng = random.Random(20261129)
        paths = EveryNulInTheCorpusTest.corpus()
        tried = 0
        with TempDir() as tmp:
            for path in paths:
                data = EveryNulInTheCorpusTest.plain(yamlutil.load(path.read_text(encoding="utf-8")))
                if not isinstance(data, dict):
                    continue
                keys = [p for p in EveryNulInTheCorpusTest.places(data, []) if p and p[-1][0] == "key"]
                for _ in range(self.ROUNDS):
                    changed = EveryNulInTheCorpusTest.plain(yamlutil.load(path.read_text(encoding="utf-8")))
                    *inner, last = rng.choice(keys)
                    node = changed
                    for _kind, step in inner:
                        node = node[step]
                    items = list(node.items())
                    node.clear()
                    for key, item in items:
                        node["KEYMARKER" if key == last[1] else key] = item
                    text = yaml.safe_dump(changed, allow_unicode=True, sort_keys=False, default_flow_style=False,
                                          width=10_000)
                    match = re.search(r"^( *)(- )?KEYMARKER:", text, re.M)
                    if match is None:
                        continue
                    indent = match.group(1) + ("  " if match.group(2) else "")
                    text = (text[:match.start()] + match.group(1) + (match.group(2) or "") + f"? {BIG}\n{indent}:"
                            + text[match.end():])
                    root = repo(tmp, {".github/workflows/w.yml": text})
                    with self.subTest(file=path.name, key=last[1]):
                        try:
                            result = checker.check(root)
                            checker.lanes(root, errors=[])
                        except Exception as exc:  # noqa: BLE001 - the property is that nothing is raised
                            self.fail(f"{type(exc).__name__}: {exc}")
                        self.assertEqual(len(errors_of(result)), 1, text[:300])
                    tried += 1
        self.assertGreater(tried, 60)


if __name__ == "__main__":
    unittest.main()
