import json
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from convert_kelee_to_surge import (
    DELETE_BATCH_BYTES,
    JsonRewriteError,
    convert_delete_paths_to_jq,
    convert_delete_source_to_jq,
    convert_rewrite_line,
    path_segments,
)


def batches(paths):
    return [json.loads(program[1:-1].removeprefix("delpaths(").removesuffix(")"))
            for program in convert_delete_paths_to_jq(paths)]


def run_jq(programs, values):
    process = subprocess.run(
        ["jq", "-c", " | ".join(item[1:-1] for item in programs)],
        input="\n".join(json.dumps(value) for value in values), text=True,
        capture_output=True, timeout=10,
    )
    return process.returncode, [json.loads(row) for row in process.stdout.splitlines()]


class DeleteBatchesTest(unittest.TestCase):
    def test_large_sibling_group_keeps_every_path_and_its_order(self):
        paths = [f"result.cms_{n}" for n in range(703)]
        groups = batches(paths)
        self.assertEqual([len(group) for group in groups], [32] * 21 + [31])
        self.assertEqual([path for group in groups for path in group], list(map(path_segments, paths)))

    def test_limits_are_bytes_not_characters_and_never_truncate_single_keys(self):
        paths = ["data." + str(i) + "字" * 350 for i in range(2)] + ["a." + "x" * DELETE_BATCH_BYTES]
        self.assertEqual(batches(paths), [[path_segments(path)] for path in paths])
        with self.assertRaises(JsonRewriteError):
            convert_delete_paths_to_jq(["ok", "also_ok", "bad."])

    def test_array_paths_parent_changes_and_repeats_preserve_boundaries(self):
        groups = batches(["a", "b", "b", "b.a", "b.c", "b[1]", "b[0]", "b[1].d", "b[1].e",
                          "a.x", "a.y", "b.c", "a.z"])
        self.assertEqual(list(map(len, groups)), [2, 1, 2, 1, 1, 1, 1, 2, 1, 1])
        self.assertEqual(run_jq(convert_delete_paths_to_jq(["a[0]", "a[1]"]), [{"a": [1, 2, 3]}]),
                         (0, [{"a": [2]}]))

    def test_legacy_and_v2_share_batches_without_merging_across_actions(self):
        expected = "'delpaths([[\"a\",\"x\"],[\"a\",\"y\"]])'"
        self.assertEqual(convert_delete_source_to_jq("a.x a.y", [], "a", ""), [expected])
        sections = {"Body Rewrite": []}
        for action in ("request", "response"):
            line = (action + ' if $' + '{url} ~= /foo/ then ' + action + '.json.delete(["a.x","a.y"])'
                    + " | " + action + '.json.delete("a.z")')
            report = []
            convert_rewrite_line(line, sections, report, "a")
            self.assertEqual(report, [])
            self.assertEqual(sections["Body Rewrite"][-2:], [
                f"http-{action}-jq foo {expected}",
                f"""http-{action}-jq foo 'delpaths([["a","z"]])'""",
            ])

    def test_real_jq_matches_individual_deletions_including_errors(self):
        paths = ["data.a", 'data["key.with.dot"]', "data.z", "x", "keep.tracking"]
        before = [convert_delete_paths_to_jq([key])[0] for key in paths]
        after = convert_delete_paths_to_jq(paths)
        values = [{"data": {"a": 1, "other": 3, "key.with.dot": [], "z": True}, "x": 5,
                   "keep": {"tracking": 1, "ok": False}}, {"data": {"a": None}}, {}, None, {"data": None}]
        original = run_jq(before, values)
        self.assertEqual(original[0], 0)
        self.assertEqual(original[1][0], {"data": {"other": 3}, "keep": {"ok": False}})
        self.assertEqual(run_jq(after, values), original)
        for bad in ([], {"data": False}, {"data": "unexpected"}):
            self.assertEqual(run_jq(before, [bad]), run_jq(after, [bad]))
