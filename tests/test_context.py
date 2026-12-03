import json
import unittest

from aiops_triage import context as ctx


def payload(*alerts, status="firing"):
    return json.dumps({"status": status, "alerts": list(alerts)})


def alert(name, severity="warning", **extra):
    return {"status": "firing", "labels": dict({"alertname": name, "severity": severity}, **extra),
            "annotations": {"summary": "sum " + name, "description": "desc\n  of   " + name}}


class DetectTests(unittest.TestCase):
    def test_kinds(self):
        self.assertEqual(ctx.detect_kind(payload(alert("A"))), "alertmanager")
        self.assertEqual(ctx.detect_kind('{"hello": 1}'), "log")
        self.assertEqual(ctx.detect_kind("{not json"), "log")
        self.assertEqual(ctx.detect_kind("plain text"), "log")


class AlertmanagerTests(unittest.TestCase):
    def test_worst_first_and_compact(self):
        c = ctx.build(payload(alert("Low", "info"), alert("Hot", "critical", instance="db1:9100", team="dba")))
        lines = c.text.splitlines()
        self.assertTrue(lines[0].startswith("ALERTS (2 total, 2 firing, 0 resolved)"))
        self.assertIn("[firing/critical] Hot instance=db1:9100", lines[1])
        self.assertIn("  description: desc of Hot", c.text)
        self.assertIn("  labels: team=dba", c.text)
        self.assertLess(c.text.index("Hot"), c.text.index("Low"))

    def test_more_than_the_limit_is_counted_not_shown(self):
        c = ctx.build(payload(*[alert("A%02d" % i) for i in range(ctx.MAX_ALERTS + 5)]))
        self.assertIn("... 5 more alerts not shown", c.text)

    def test_errors_name_the_problem(self):
        with self.assertRaisesRegex(ValueError, "not valid JSON"):
            ctx.build("{nope", kind="alertmanager")
        with self.assertRaisesRegex(ValueError, "no 'alerts' list"):
            ctx.build('{"x": 1}', kind="alertmanager")
        with self.assertRaisesRegex(ValueError, "unknown input kind"):
            ctx.build("x", kind="syslog")


class LogTests(unittest.TestCase):
    def test_repeats_collapse_even_when_numbers_change(self):
        lines = ["2026-12-03T08:00:%02d.000Z INFO ok latency=%dms id=%08x" % (i, i, 0xdeadbe00 + i) for i in range(30)]
        c = ctx.build("\n".join(lines + ["2026-12-03T08:01:00Z ERROR disk full"]))
        self.assertEqual(c.lines_in, 31)
        self.assertEqual(len(c.text.splitlines()), 2)
        self.assertIn("(repeated 30x)", c.text)
        self.assertIn("ERROR disk full", c.text)

    def test_short_input_is_kept_whole(self):
        c = ctx.build("one\ntwo\nthree")
        self.assertEqual(c.text, "one\ntwo\nthree")
        self.assertFalse(c.truncated)

    def test_long_input_is_cut_to_the_limit_and_keeps_head_tail_and_trouble(self):
        def word(i):  # letters only, so no two lines normalise to the same text
            out = ""
            for _ in range(3):
                out += chr(97 + i % 26)
                i //= 26
            return out

        lines = ["entry %s ordinary words here" % word(i) for i in range(400)]
        lines[200] = "entry mid FATAL cannot open the database file"
        c = ctx.build("\n".join(lines), max_chars=1500)
        self.assertTrue(c.truncated)
        self.assertLessEqual(len(c.text), 1500)
        self.assertIn("FATAL cannot open the database file", c.text)
        self.assertIn(lines[0], c.text)
        self.assertIn(lines[399], c.text)
        self.assertIn("lines omitted", c.text)

    def test_long_lines_are_clipped(self):
        c = ctx.build("start " + "y" * 2000)
        self.assertIn("...[+", c.text)
        self.assertLess(len(c.text), 700)

    def test_blank_input_gives_empty_context(self):
        self.assertEqual(ctx.build("\n  \n").text, "")


if __name__ == "__main__":
    unittest.main()
