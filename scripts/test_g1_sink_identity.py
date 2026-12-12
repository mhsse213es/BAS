"""A sink's identity covers ALL of its code.

The inventory stores only the first 400 characters of each right-hand side, and the identity used to be hashed from that
stored copy. An edit further along (an unescaped value appended to a long template) then kept the same sink_id: the
change was not listed for review and a waiver for that sink still applied.
"""
import csv
import importlib.util
import tempfile
import unittest
from pathlib import Path

from test_g1_insert_adjacent import sinks

spec = importlib.util.spec_from_file_location("g1_merge", Path(__file__).with_name("g1-merge-classification.py"))
merge_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(merge_mod)


def sink_ids(rhs):
    records = sinks("function paint(el, r) { el.innerHTML = %s; }" % rhs)
    tmp = Path(tempfile.mkdtemp())
    inv, trace = tmp / "inv.csv", tmp / "trace.csv"
    with inv.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(records[0]), extrasaction="ignore")
        w.writeheader()
        w.writerows(records)
    trace.write_text("line,resolved_category,notes\n", encoding="utf-8")
    return [row["sink_id"] for row in merge_mod.merge(inv, trace)]


class SinkIdentity(unittest.TestCase):
    LONG = "'<div>' + x(r.a) + '" + "p" * 500 + "'"

    def test_a_change_after_the_stored_prefix_changes_the_identity(self):
        self.assertNotEqual(sink_ids(self.LONG), sink_ids(self.LONG + " + r.serverName"))

    def test_reformatting_a_long_sink_keeps_its_identity(self):
        self.assertEqual(sink_ids(self.LONG), sink_ids(self.LONG.replace(" + ", "\n    + ")))

    def test_a_short_sink_keeps_the_identity_it_had(self):
        rhs = "'<b>' + x(r.a)"
        self.assertEqual(sink_ids(rhs), [merge_mod.sink_id_for("paint", "el", "=", rhs)[0]])


if __name__ == "__main__":
    unittest.main()
