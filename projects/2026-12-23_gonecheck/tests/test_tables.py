"""CSV and JSON tables: columns, states, and rows that do not fit."""

from __future__ import annotations

import json
import unittest

from tests.support import Case, HEADERS, NAMES, STATUS_WORDS, run_json


TODAY = ("--today", "2026-12-23")

NOT_KNOWN = "its status is not a word this tool knows"


class TableCase(Case):
    def judge_list(self, text: str, *argv: str, name: str = "list.csv"):
        self.write(text, name)
        return self.judge("--list", name, *argv)

    def judge_items(self, content, *argv: str):
        if not isinstance(content, str):
            content = json.dumps(content)
        return self.judge_list(content, *argv, name="list.json")

    def assert_live(self, outcome, line: int = 2) -> str:
        self.assert_only(outcome, "GONE-005")
        self.assertEqual(outcome.lines("GONE-005"), [line])
        self.assertEqual((outcome.answer, outcome.code), ("still live", 1))
        message = outcome.messages("GONE-005")
        self.assertIn("a list row that is in use", message)
        return message

    def assert_off(self, outcome, line: int = 2) -> None:
        self.assert_only(outcome, "GONE-006")
        self.assertEqual(outcome.lines("GONE-006"), [line])
        self.assertEqual(outcome.messages("GONE-006"),
                         "a list row that is switched off names old-crm")
        self.assertEqual((outcome.answer, outcome.code), ("switched off", 1))


class StateTests(TableCase):
    def row(self, header: str, cells: str, *argv: str):
        return self.judge_list(
            "Name,%s\nold-crm,%s\n" % (header, cells), *argv)

    def test_every_word_of_the_vocabulary(self):
        for word in STATUS_WORDS["live"]:
            with self.subTest(word=word):
                message = self.assert_live(self.row("Status", word))
                self.assertNotIn(NOT_KNOWN, message)
        for word in STATUS_WORDS["off"]:
            with self.subTest(word=word):
                self.assert_off(self.row("Status", word))
        for word in STATUS_WORDS["retired"]:
            with self.subTest(word=word):
                self.assert_gone(self.row("Status", word))

    def test_case_dashes_and_blanks_around_do_not_matter(self):
        for word in ("RETIRED", " Retired ", "Disposed-Of", "disposed_of"):
            with self.subTest(word=word):
                self.assert_gone(self.row("Status", word))
        self.assert_off(self.row("Status", "Powered-Off"))
        self.assertNotIn(
            NOT_KNOWN, self.assert_live(self.row("Status", "IN_USE")))

    def test_an_unknown_word_counts_as_live(self):
        for word in ("Mothballed", "retired?", "not retired", "1", "true",
                     # a Cyrillic letter, a zero width space, a soft hyphen
                     "Ret\u0456red", "Retired\u200b", "Re\u00adtired"):
            with self.subTest(word=ascii(word)):
                message = self.assert_live(self.row("Status", word))
                self.assertIn(NOT_KNOWN, message)

    def test_no_status_at_all_counts_as_live(self):
        self.assertIn("the list has no status for it",
                      self.assert_live(self.row("Port", "443")))
        self.assert_live(self.row("Status", ""))

    def test_flags(self):
        for header, value, state in (
            ("Enabled", "true", "live"), ("Enabled", "YES", "live"),
            ("Enabled", "y", "live"), ("Enabled", "1", "live"),
            ("Enabled", "False", "off"), ("Enabled", "no", "off"),
            ("Enabled", "N", "off"), ("Enabled", "0", "off"),
            ("Enabled", "perhaps", "live"), ("Enabled", "", "live"),
            ("Disabled", "true", "off"), ("Disabled", "yes", "off"),
            ("Disabled", "1", "off"), ("Disabled", "false", "live"),
            ("Disabled", "0", "live"), ("Disabled", "perhaps", "live"),
        ):
            with self.subTest(header=header, value=value):
                outcome = self.row(header, value)
                if state == "live":
                    self.assert_live(outcome)
                else:
                    self.assert_off(outcome)

    def test_several_columns_that_speak_about_the_state(self):
        # One live: live. Else one retired: history. Else one off: off.
        self.assert_gone(self.row("Status,Lifecycle", "Retired,Disposed"))
        self.assert_live(self.row("Status,Lifecycle", "Retired,Active"))
        self.assert_gone(self.row("Status,Lifecycle", "Retired,Stopped"))
        self.assert_gone(self.row(
            "Install Status,Operational Status", "Retired,Non-Operational"))
        self.assert_live(self.row("Status,Enabled", "Retired,TRUE"))
        self.assert_gone(self.row("Status,Enabled", "Retired,FALSE"))
        # That a retired machine is not locked says nothing.
        self.assert_gone(self.row("Status,Locked", "Retired,no"))
        self.assert_off(self.row("Status,Locked", "Stopped,no"))
        self.assert_live(self.row("Locked,Notes", "no,x"))
        self.assert_live(self.row("Status,Locked", "Active,no"))
        # What nobody understands beside it is asked about.
        self.assert_only(self.row(
            "Status,Lifecycle", "Retired,Mothballed"), "GONE-010")
        self.assert_off(self.row("Enabled,Disabled", "FALSE,TRUE"))
        self.assert_live(self.row("Enabled,Disabled", "TRUE,TRUE"))

    def test_an_expiry_day(self):
        for value in ("2026-12-22", "2026-12-22T23:59:59Z",
                      "2001-01-01 00:00"):
            with self.subTest(value=value):
                self.assert_gone(self.row("Not After", value, *TODAY))
        for value in ("2026-12-23", "2027-01-31T00:00:00Z"):
            with self.subTest(value=value):
                self.assertIn(
                    "valid until " + value[:10],
                    self.assert_live(self.row("Not After", value, *TODAY)))

    def test_an_expiry_day_that_cannot_be_compared(self):
        for value in ("22.12.2026", "12/22/2026", "Dec 22 2026", "20261222",
                      "2026-13-01", "2026-02-30", "never", "",
                      "\u0662\u0660\u0660\u0661-01-01"):
            with self.subTest(value=ascii(value)):
                self.assert_live(self.row("Not After", value, *TODAY))
        # Without --today no date makes anything pass.
        for value in ("2026-12-22", "2001-01-01"):
            with self.subTest(value=value):
                self.assert_live(self.row("Not After", value))

    def test_a_live_status_outweighs_an_expiry_day(self):
        # "End date" is often the end of a lease or of a warranty.
        for header in ("Expires", "End Date", "Valid Until"):
            message = self.assert_live(self.row(
                "Status," + header, "In use,2026-12-22", *TODAY))
            self.assertIn("its last day has passed, but its status says that "
                          "it is in use", message)
        self.assertIn(NOT_KNOWN, self.assert_live(self.row(
            "Status,Expires", "Mothballed,2026-12-22", *TODAY)))
        self.assert_gone(self.row(
            "Status,Expires", "Disabled,2026-12-22", *TODAY))


class ColumnTests(TableCase):
    """Which header words are known, and what they are used for."""

    def test_header_words(self):
        for role, cell, state in (
            ("status", "Retired", "gone"), ("enabled", "FALSE", "off"),
            ("disabled", "TRUE", "off"), ("expires", "2026-12-22", "gone"),
        ):
            for header in HEADERS[role]:
                with self.subTest(header=header):
                    outcome = self.judge_list(
                        "Name,%s\nold-crm,%s\n" % (header, cell), *TODAY)
                    if state == "off":
                        self.assert_off(outcome)
                    else:
                        self.assert_gone(outcome)

    def test_remarks_and_owners_are_history(self):
        for role in ("remark", "owner"):
            for header in HEADERS[role]:
                with self.subTest(header=header):
                    outcome = self.judge_list(
                        "Name,%s,Status\nnew-shop,see old-crm,Active\n"
                        % header)
                    self.assert_gone(outcome)
                    if role == "remark":
                        self.assertTrue(
                            outcome.summary["mentioned_in_comments"])

    def test_every_other_cell_is_searched(self):
        for header in ("Description", "Target", "Username", "Login", "Path",
                       "old-crm", ""):
            with self.subTest(header=header):
                outcome = self.judge_list(
                    "Name,%s,Status\nnew-shop,see old-crm,Active\n" % header)
                self.assertIn(2, outcome.lines("GONE-005"))

    def test_a_column_can_be_named_on_the_command_line(self):
        text = "Name,Life Phase\nold-crm,Retired\n"
        self.assert_live(self.judge_list(text))
        for header in ("Life Phase", "life_phase", "LifePhase"):
            with self.subTest(header=header):
                self.assert_gone(self.judge_list(
                    text, "--column", "status=" + header))

    def test_every_role_can_be_given_to_a_column(self):
        for role, cell, state in (
            ("status", "Retired", "gone"), ("enabled", "no", "off"),
            ("disabled", "yes", "off"), ("expires", "2026-12-22", "gone"),
        ):
            with self.subTest(role=role):
                outcome = self.judge_list(
                    "Name,Field 7\nold-crm,%s\n" % cell,
                    "--column", role + "=Field 7", *TODAY)
                if state == "off":
                    self.assert_off(outcome)
                else:
                    self.assert_gone(outcome)
        for role in ("remark", "owner"):
            with self.subTest(role=role):
                self.assert_gone(self.judge_list(
                    "Name,Field 7\nbox,see old-crm\n",
                    "--column", role + "=Field 7"))
        for role, cell in (("name", "old-crm"), ("address", "192.0.2.20")):
            with self.subTest(role=role):
                self.write("Field 7,Status\n%s,Retired\n" % cell, "inv.csv")
                self.write("host %s\n" % cell, "app.conf")
                outcome = run_json("--inventory", "inv.csv", "--config",
                                   "app.conf", "--column", role + "=Field 7")
                self.assert_only(outcome, "GONE-005")

    def test_a_named_column_replaces_the_known_meaning(self):
        # "State" holds a region here.
        text = "Name,State,Status\nold-crm,Region 4,Retired\n"
        self.assert_only(self.judge_list(text), "GONE-010")
        self.assert_gone(self.judge_list(text, "--column", "remark=State"))

    def test_a_status_word_can_be_named_on_the_command_line(self):
        text = "Name,Status\nold-crm,Mothballed\n"
        self.assertIn(NOT_KNOWN, self.assert_live(self.judge_list(text)))
        self.assert_gone(self.judge_list(
            text, "--status-word", "retired=mothballed"))
        self.assert_off(self.judge_list(
            text, "--status-word", "off=MOTHBALLED"))
        self.assertNotIn(NOT_KNOWN, self.assert_live(self.judge_list(
            text, "--status-word", "live=Mothballed")))


class CsvTests(TableCase):
    def test_delimiters(self):
        for mark in ",;\t|":
            with self.subTest(mark=mark):
                text = "Name,Port,Status\nold-crm,443,%s\n".replace(",", mark)
                self.assert_gone(self.judge_list(text % "Retired"))
                self.assert_live(self.judge_list(text % "Active"))

    def test_the_most_frequent_mark_of_the_header_decides(self):
        self.assert_gone(self.judge_list(
            "Name;Size, GB;Status\nold-crm;1,5;Retired\n"))

    def test_line_numbers_with_line_breaks_inside_a_cell(self):
        self.assert_live(self.judge_list(
            "Name,Text,Status\n"
            "box1,\"one\ntwo\nthree\",Active\n"
            "old-crm,\"a \"\"quoted\"\" word\",Active\n"), line=5)

    def test_comments_above_the_header(self):
        text = "#TYPE Selected.Object\n# export\nName,Status\nold-crm,%s\n"
        self.assert_live(self.judge_list(text % "Active"), line=4)
        self.assert_gone(self.judge_list(text % "Retired"))

    def test_a_table_without_a_header_loses_nothing(self):
        for text, line in (("old-crm,192.0.2.20\nbox1,192.0.2.30\n", 1),
                           ("box1,192.0.2.30\nold-crm,192.0.2.20\n", 2)):
            with self.subTest(text=text):
                outcome = self.judge_list(text)
                self.assert_only(outcome, "GONE-005")
                self.assertEqual(outcome.lines("GONE-005"), [line])

    def test_a_row_with_another_number_of_cells_is_a_gap(self):
        for row in ("box1,Active,more", "box1"):
            with self.subTest(row=row):
                outcome = self.judge_list("Name,Status\nok,Active\n%s\n" % row)
                self.assert_only(outcome, "GONE-010")
                self.assertEqual(outcome.lines("GONE-010"), [3])
        for row in ("old-crm,Retired,more", "old-crm"):
            with self.subTest(row=row):
                outcome = self.judge_list("Name,Status\nok,Active\n%s\n" % row)
                self.assert_only(outcome, "GONE-005", "GONE-010")
                self.assertEqual(
                    outcome.messages("GONE-005"),
                    "a line that was not understood names old-crm")

    def test_a_damaged_cell_does_not_hide_a_live_row(self):
        # Two stray quotes turn three rows into one. The middle one is live
        # and now stands inside a cell that holds no name as a rule. It is no
        # status, flag or date either, so it must not vanish without a word.
        for header, before, after in (
            ("Status", "Active", "Disabled"), ("Enabled", "TRUE", "FALSE"),
            ("Disabled", "FALSE", "TRUE"),
            ("Expires", "2031-12-31", "2031-12-31"),
        ):
            for name in ("list.csv", "accounts.csv"):
                with self.subTest(header=header, name=name):
                    self.write(
                        "Name,Address,%s\nwww,192.0.2.10,\"%s\n"
                        "old-crm,192.0.2.20,%s\nfax,192.0.2.12,%s\"\n"
                        % (header, before, before, after), name)
                    outcome = self.judge(
                        "--list" if name == "list.csv" else "--logins", name,
                        *TODAY)
                    self.assertNotEqual(outcome.answer, "gone")
                    self.assertNotEqual(outcome.code, 0)

    def test_a_live_row_inside_a_remark_is_at_least_mentioned(self):
        # Remarks may have several lines, so this one looks almost like a
        # real one. It must not end in "gone" without a word about it.
        outcome = self.judge_list(
            "Name,Address,Notes\nwww,192.0.2.10,\"a\n"
            "old-crm,192.0.2.20,b\nfax,192.0.2.12,c\"\n")
        self.assertTrue(outcome.answer != "gone"
                        or outcome.summary["mentioned_in_comments"])

    def test_a_remark_of_several_lines_is_an_ordinary_cell(self):
        outcome = self.judge_list(
            "Name,Notes,Status\n"
            "new-shop,\"replaces old-crm,\nas agreed in May\",Active\n"
            "box1,,Active\n")
        self.assert_gone(outcome)
        self.assertTrue(outcome.summary["mentioned_in_comments"])

    def test_blank_lines_are_no_rows(self):
        self.assert_gone(self.judge_list(
            "Name,Status\nold-crm,Retired\n\nbox1,Active\n\n"))

    def test_files_that_are_refused(self):
        for text in (
            "Name,Status,status\nold-crm,Retired,Active\n",
            "Name,IP Address,ip_address\nold-crm,192.0.2.1,192.0.2.2\n",
            "Name,Status\n",                        # no row
            "# only a comment\n",
            # Without the other headers every live row would be a remark.
            "Notes\nold-crm;x;Active\nbox1;y;Active\n",
            "Status,Owner\nActive,old-crm\n",
        ):
            with self.subTest(text=text):
                self.write(text, "list.csv")
                self.assert_unusable(
                    "list.csv", "--retired", NAMES, "--list", "list.csv")

    def test_a_broken_quote_never_ends_in_gone(self):
        for text in ("Name,Status\nold-crm,\"Retired\n",
                     "Name,Status\n\"old-crm\"x,Active\n",
                     "Name,Status\n\"old-crm,Active\nbox1,Active\n",
                     "Name,Status\nbox1,\"Active\nold-crm,Active\n"):
            with self.subTest(text=text):
                outcome = self.judge_list(text)
                self.assertNotEqual(outcome.answer, "gone")
                self.assertNotEqual(outcome.code, 0)


class JsonTests(TableCase):
    def test_a_list_and_an_object_that_holds_one_list(self):
        items = [{"name": "box1", "status": "active"},
                 {"name": "old-crm", "status": "active"}]
        for content in (items, {"items": items},
                        {"count": 2, "next": None, "results": items}):
            with self.subTest(content=content):
                self.assert_live(self.judge_items(content), line=2)

    def test_nested_objects(self):
        for status in ({"value": "retired"}, {"label": "Retired"},
                       {"display": "Retired"},
                       {"value": "retired", "label": "Retired"}):
            with self.subTest(status=status):
                self.assert_gone(self.judge_items(
                    [{"name": "old-crm", "status": status}]))
        self.assert_live(self.judge_items(
            [{"name": "x", "site": {"room": {"rack": "next to old-crm"}},
              "status": "active"}]), line=1)

    def test_truth_values(self):
        for value, state in ((True, "live"), (False, "off"), ("no", "off"),
                             ("false", "off"), ("yes", "live"),
                             # not truth values, so they count as live
                             (0, "live"), (1, "live"), ("0", "live"),
                             (0.0, "live"), (None, "live")):
            with self.subTest(value=value):
                outcome = self.judge_items(
                    [{"name": "old-crm", "enabled": value}])
                if state == "live":
                    self.assert_live(outcome, line=1)
                else:
                    self.assert_off(outcome, line=1)

    def test_a_number_does_not_switch_a_row_off(self):
        for value in (1, "1"):
            with self.subTest(value=value):
                self.assert_live(self.judge_items(
                    [{"name": "old-crm", "disabled": value}]), line=1)

    def test_values_in_lists_are_not_lost(self):
        for item in ({"name": "x", "ips": ["192.0.2.30", "192.0.2.20"]},
                     {"name": "x", "links": [{"to": "old-crm"}]},
                     {"name": "x", "links": [[["old-crm"]]]}):
            with self.subTest(item=item):
                outcome = self.judge_items([item])
                self.assertNotEqual(outcome.answer, "gone")
                self.assertNotEqual(outcome.code, 0)

    def test_files_that_are_refused(self):
        for text in (
            "[]", "{}", "\"old-crm\"", "17", "null",
            "[{\"note\": \"old-crm\", \"status\": \"active\"}]",
            "{\"name\": \"old-crm\"}",
            "{\"a\": [{\"name\": \"x\"}], \"b\": [{\"name\": \"old-crm\"}]}",
            "[{\"name\": \"old-crm\"}", "[{\"name\": \"old-crm\"},]",
            "[{\"name\": \"x\"}] old-crm",
        ):
            with self.subTest(text=text):
                self.write(text, "list.json")
                self.assert_unusable(
                    "list.json", "--retired", NAMES, "--list", "list.json")

    def test_an_item_that_is_no_object_never_ends_in_gone(self):
        for content in ([{"name": "x"}, "old-crm"], ["old-crm"], [[]],
                        [{"name": "x"}, None]):
            with self.subTest(content=content):
                outcome = self.judge_items(content)
                self.assertNotEqual(outcome.answer, "gone")
                self.assertNotEqual(outcome.code, 0)


if __name__ == "__main__":
    unittest.main()
