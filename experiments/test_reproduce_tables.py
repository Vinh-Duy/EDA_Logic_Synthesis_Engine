"""Focused validation checks for regression-prone publication fields."""
import csv
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from reproduce_tables import ROOT, comparison_rows, load_design, load_observations


class AnalysisTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dataset, cls.jobs = load_design(ROOT)
        with (ROOT / "results/observations.csv").open(newline="") as source:
            reader = csv.DictReader(source)
            cls.fields, cls.rows = reader.fieldnames, list(reader)

    def reject(self, fields, rows, message):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "observations.csv"
            with path.open("w", newline="") as output:
                writer = csv.DictWriter(output, fieldnames=fields)
                writer.writeheader()
                writer.writerows(rows)
            with self.assertRaisesRegex(ValueError, message):
                load_observations(path, self.dataset, self.jobs)

    def test_invalid_rows(self):
        for rows, message in (
            (self.rows[:-1], "incomplete"),
            ([self.rows[0], *self.rows], "duplicate ordinal"),
            ([dict(self.rows[0], verification_status="6.395"), *self.rows[1:]], "verified equivalence"),
            ([dict(self.rows[0], protocol="A"), *self.rows[1:]], "scheduled job"),
            ([dict(self.rows[0], flow_s="nan"), *self.rows[1:]], "invalid duration"),
            ([dict(self.rows[0], output_depths="[1]"), *self.rows[1:]], "ordered output depths"),
        ):
            with self.subTest(message=message):
                self.reject(self.fields, rows, message)

    def test_duplicate_header(self):
        self.reject([*self.fields, "verification_status"], self.rows, "CSV columns")

    def test_zero_baselines(self):
        item = dict(protocol="A", baseline="b0", candidate="b1", strata=["all"])
        for endpoint in ("reachable_ands", "max_output_depth", "sum_output_depth"):
            item.update({f"base_{endpoint}": 0, f"delta_{endpoint}": -1, f"relative_{endpoint}": None})
        for row in comparison_rows([item]):
            self.assertEqual((row["regressions"], row["defined_ratios"], row["undefined_ratios"]), (1, 0, 1))
            self.assertIsNone(row["pooled"])
