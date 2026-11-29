import json
import unittest

from cycle_shards import PACKAGE, SHARDS, make_plan, parse_list, verify_events


def event(action, name=None):
    data = {"Package": PACKAGE, "Action": action}
    if name is not None:
        data["Test"] = name
    return json.dumps(data)


class CycleShardsTests(unittest.TestCase):
    def test_discovery_and_exact_cover(self):
        names = ["TestAlpha", "TestBeta", "ExampleGamma", "FuzzDelta", "TestNewUnknown"]
        listed = parse_list(names + ["ok\t" + PACKAGE + "\t0.002s"])
        plan = make_plan(listed, count=4)
        self.assertEqual(plan, make_plan(list(reversed(listed)), count=4))
        self.assertCountEqual([n for g in plan["include"] for n in g["tests"]], names)
        self.assertTrue(all(g["tests"] for g in plan["include"]))
        for group in plan["include"]:
            import re
            self.assertEqual([n for n in listed if re.fullmatch(group["pattern"], n)], group["tests"])

    def test_eight_shards_exact_cover(self):
        names = [f"TestFuture{i}" for i in range(244)]
        names[0] = "TestManualPartialReverseDurableBoundaries"
        plan = make_plan(names)
        self.assertEqual(SHARDS, 8)
        self.assertEqual(len(plan["include"]), SHARDS)
        self.assertEqual(plan, make_plan(list(reversed(names))))
        self.assertCountEqual([n for g in plan["include"] for n in g["tests"]], names)
        for group in plan["include"]:
            import re
            self.assertCountEqual([n for n in names if re.fullmatch(group["pattern"], n)], group["tests"])
        for invalid in (0, -1, 245):
            with self.assertRaises(ValueError):
                make_plan(names, count=invalid)

    def test_invalid_inventory(self):
        for lines in ([], ["TestA", "TestA", "ok " + PACKAGE], ["unexpected", "ok " + PACKAGE], ["TestA"]):
            with self.assertRaises(ValueError):
                parse_list(lines)
        with self.assertRaises(ValueError):
            make_plan(["TestA", "TestB"])

    def test_verify_complete_tree(self):
        lines = [event("run", "TestA"), event("run", "TestA/child"), event("pass", "TestA/child"),
                 event("pass", "TestA"), event("run", "TestB"), event("pass", "TestB"), event("pass")]
        verify_events(lines, ["TestA", "TestB"])
        for broken in (lines[:-1], lines[:2]+lines[3:], lines+[event("run", "TestA")],
                       lines+[event("skip", "TestA")], lines+[event("run", "TestForeign")],
                       lines+[event("fail")]):
            with self.assertRaises(ValueError):
                verify_events(broken, ["TestA", "TestB"])
        with self.assertRaises(ValueError):
            verify_events(lines, ["TestA", "TestB", "TestMissing"])


if __name__ == "__main__":
    unittest.main()
