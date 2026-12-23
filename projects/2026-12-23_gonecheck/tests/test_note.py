"""The closing note: survivors, shutdown work, look-alikes."""

from __future__ import annotations

import json
import unittest

from tests.support import (
    Case, NAMES, OLD_ZONE, ZONE, key_line, note, run_cli, run_json,
)


TODAY = ("--today", "2026-12-23")
KINDS = ("dns", "jobs", "logins", "config", "list")


class NoteCase(Case):
    def with_note(self, *argv: str, zone: str = ZONE, **content):
        """Run with a note. The retired thing comes from the command line."""
        self.write(note(**content), "note.json")
        return self.judge("--note", "note.json", *argv, zone=zone)

    def files(self, **contents: str):
        """Write files and return the arguments that name them."""
        argv = []
        for kind, content in contents.items():
            argv += ["--" + kind, self.write(content, kind + ".txt")]
        return argv


class RetiredTests(NoteCase):
    def test_the_names_can_stand_in_the_note(self):
        self.write(note(retired=[["old-crm", "192.0.2.20"], "old-fax"]),
                   "note.json")
        self.write("a 192.0.2.20\n# old-crm and old-fax\n", "app.conf")
        outcome = run_json("--note", "note.json", "--config", "app.conf")
        self.assertEqual(outcome.ids, ["GONE-005"])
        self.assertEqual(len(outcome.summary["retired"]), 2)
        self.assertEqual(outcome.thing("old-crm")["answer"], "still live")
        self.assertEqual(outcome.thing("old-fax")["answer"], "gone")
        self.assertEqual(outcome.thing("old-fax")["named_by"], "note.json")

    def test_a_name_from_the_note_has_to_be_seen(self):
        self.write(note(retired=["old-crn"]), "note.json")
        self.write("# old-crm\n", "app.conf")
        outcome = run_json("--note", "note.json", "--config", "app.conf")
        self.assert_only(outcome, "GONE-009")
        self.assertIn("old-crn", outcome.messages("GONE-009"))

    def test_an_empty_note_changes_nothing(self):
        self.assert_gone(self.with_note())
        self.assert_gone(self.with_note(
            retired=[], kept=[], shutdown_work=[], not_part_of_it=[]))


class ShapeTests(NoteCase):
    """Every wrong type and every unknown key ends the run with 2."""

    BAD = (
        [], "old-crm", 1, None, True,
        {"retird": ["old-crm"]},
        {"Retired": ["old-crm"]},
        {"retired": "old-crm"},
        {"retired": {"old-crm": []}},
        {"retired": [1]},
        {"retired": [None]},
        {"retired": [["old-crm", 1]]},
        {"retired": [[["old-crm"]]]},
        {"retired": [{"name": "old-crm"}]},
        {"retired": None},
        {"kept": {"name": "old-crm-archive", "owner": "a team"}},
        {"kept": "old-crm-archive"},
        {"kept": ["old-crm-archive"]},
        {"kept": [["old-crm-archive"]]},
        {"kept": [{}]},
        {"kept": [{"owner": "a team"}]},
        {"kept": [{"name": "", "owner": "a team"}]},
        {"kept": [{"name": 1, "owner": "a team"}]},
        {"kept": [{"name": ["old-crm-archive"], "owner": "a team"}]},
        {"kept": [{"name": "old-crm-archive", "onwer": "a team"}]},
        {"kept": [{"name": "old-crm-archive", "owner": 1}]},
        {"kept": [{"name": "old-crm-archive", "owner": ["a team"]}]},
        {"kept": [{"name": "old-crm-archive", "owner": True}]},
        {"kept": [{"name": "old-crm-archive", "owner": "a", "why": 1}]},
        {"kept": [{"name": "old-crm-archive", "owner": "a", "in": "dns"}]},
        {"kept": [{"name": "old-crm-archive", "owner": "a", "in": ["zone"]}]},
        {"kept": [{"name": "old-crm-archive", "owner": "a", "in": ["DNS"]}]},
        {"kept": [{"name": "old-crm-archive", "owner": "a", "in": [1]}]},
        {"kept": [{"name": "old-crm-archive", "owner": "a", "until": 2031}]},
        {"kept": [{"name": "old-crm-archive", "owner": "a", "until": ""}]},
        {"kept": [{"name": "old-crm-archive", "owner": "a", "until": "soon"}]},
        {"kept": [{"name": "old-crm-archive", "owner": "a",
                   "until": "2031-02-30"}]},
        {"kept": [{"name": "old-crm-archive", "owner": "a",
                   "until": "20311231"}]},
        {"kept": [{"name": "old-crm-archive", "owner": "a",
                   "until": "2031-12-31x"}]},
        {"shutdown_work": "crm-export"},
        {"shutdown_work": [1]},
        {"shutdown_work": [["crm-export"]]},
        {"shutdown_work": [""]},
        {"shutdown_work": {"crm-export": True}},
        {"not_part_of_it": "old-crm-museum"},
        {"not_part_of_it": [None]},
        {"not_part_of_it": ["https://old-crm-museum.example.com"]},
    )

    def test_every_wrong_shape(self):
        self.write("tidy\n", "app.conf")
        for content in self.BAD:
            with self.subTest(note=content):
                self.write(json.dumps(content), "note.json")
                code, out, err = run_cli(
                    "--retired", "old-crm", "--note", "note.json",
                    "--config", "app.conf")
                self.assertEqual(code, 2, (out, err))
                self.assertIn("note.json", err)
                self.assertNotIn("internal error", err)
                self.assertNotIn("(healthy)", out)

    def test_every_key_is_optional(self):
        for content in (
            {"kept": [{"name": "old-crm-archive", "owner": "a team",
                       "in": ["dns", "jobs"], "until": "2031-12-31",
                       "why": "invoices"}]},
            {"kept": [{"name": "old-crm-archive", "owner": "a team"}]},
            {"not_part_of_it": ["old-crm-museum"]},
        ):
            with self.subTest(note=content):
                self.assert_gone(self.with_note(*TODAY, **content))


class TooWideTests(NoteCase):
    """A name that covers the retired name would hide everything."""

    COVERING = ("old-crm", "OLD_CRM", "old-crm.example.com", "example.com",
                "192.0.2.20", "192.0.2.0/24")

    def refused(self, content) -> None:
        with self.subTest(note=content):
            self.write(json.dumps(content), "note.json")
            self.write(ZONE, "zone.txt")
            code, out, err = run_cli("--retired", NAMES, "--note", "note.json",
                                     "--dns", "zone.txt")
            self.assertEqual(code, 2, (out, err))
            self.assertNotEqual(err.strip(), "")
            self.assertNotIn("internal error", err)
            self.assertNotIn("(healthy)", out)

    def test_refused_in_all_three_lists(self):
        for name in self.COVERING:
            self.refused({"kept": [{"name": name, "owner": "a team"}]})
            self.refused({"kept": [{"name": name, "owner": "a team",
                                    "in": list(KINDS)}]})
            self.refused({"not_part_of_it": [name]})
            self.refused({"shutdown_work": [name]})

    def test_a_kept_name_may_cover_it_in_some_kinds_of_files(self):
        for count in (1, len(KINDS) - 1):
            with self.subTest(count=count):
                self.assert_gone(self.with_note(kept=[
                    {"name": "old-crm.example.com", "owner": "web team",
                     "in": list(KINDS[:count])}]))


class OwnerTests(NoteCase):
    """GONE-008: a survivor that nobody has taken over."""

    def kept(self, *argv: str, **entry):
        return self.with_note(
            *argv, kept=[dict(entry, name="old-crm-archive")])

    def test_placeholders_are_no_owner(self):
        for owner in ("", " ", "-", "?", "n/a", "N/A", "na", "none", "None",
                      "nobody", "null", "tbd", "TBD", " tbd ", "tba", "todo",
                      "unknown", "x", "X"):
            with self.subTest(owner=owner):
                outcome = self.kept(owner=owner)
                self.assert_only(outcome, "GONE-008")
                self.assertEqual(
                    outcome.messages("GONE-008"),
                    "old-crm-archive is kept, and the note names no owner "
                    "for it")
                self.assertEqual((outcome.answer, outcome.code),
                                 ("still live", 1))
        self.assert_only(self.kept(), "GONE-008")

    def test_real_owners(self):
        for owner in ("records team", "x-ray unit", "unknown-files desk",
                      "team none"):
            with self.subTest(owner=owner):
                self.assert_gone(self.kept(owner=owner))

    def test_the_last_day(self):
        self.assert_gone(self.kept(
            *TODAY, owner="records team", until="2031-12-31"))
        self.assert_gone(self.kept(
            *TODAY, owner="records team", until="2026-12-23"))
        outcome = self.kept(*TODAY, owner="records team", until="2026-12-22")
        self.assert_only(outcome, "GONE-008")
        self.assertEqual(
            outcome.messages("GONE-008"),
            "old-crm-archive was to be kept until 2026-12-22, and that day "
            "has passed")

    def test_a_last_day_without_today(self):
        for day in ("2031-12-31", "2001-01-01"):
            with self.subTest(day=day):
                outcome = self.kept(owner="records team", until=day)
                self.assert_only(outcome, "GONE-008")
                self.assertEqual(
                    outcome.messages("GONE-008"),
                    "old-crm-archive is kept until %s, and there is no "
                    "--today to compare it with" % day)


class KeptTests(NoteCase):
    """What a kept name explains, and what it does not."""

    ARCHIVE = {"name": "old-crm-archive", "owner": "records team"}

    def test_a_kept_record(self):
        kept = [{"name": "archive.old-crm.example.com", "owner": "a team"}]
        outcome = self.with_note(
            zone=ZONE + "archive.old-crm IN A 192.0.2.31\n"
                        "x.archive.old-crm IN A 192.0.2.31\n", kept=kept)
        self.assert_gone(outcome)
        self.assertIn("archive.old-crm.example.com",
                      json.dumps(outcome.summary["kept"]))

    def test_a_kept_name_does_not_hide_a_pointer_to_the_address(self):
        for kept in (
            {"name": "archive.old-crm.example.com", "owner": "a team"},
            {"name": "archive.old-crm.example.com", "owner": "a team",
             "in": ["dns"]},
        ):
            outcome = self.with_note(
                zone=ZONE + "archive.old-crm IN A 192.0.2.20\n", kept=[kept])
            self.assert_only(outcome, "GONE-002")
            self.assertEqual(outcome.lines("GONE-002"), [7])
            self.assertIn("192.0.2.20", outcome.messages("GONE-002"))

    def test_a_kept_redirect(self):
        kept = [{"name": "old-crm.example.com", "owner": "web team",
                 "in": ["dns"]}]
        self.assert_gone(self.with_note(
            zone=ZONE + "old-crm IN CNAME www\n", kept=kept))
        # The same name still counts everywhere else.
        outcome = self.with_note(
            *self.files(jobs="5 4 * * * ping old-crm.example.com\n"),
            zone=ZONE + "old-crm IN CNAME www\n", kept=kept)
        self.assert_only(outcome, "GONE-003")
        # And a redirect to the retired address is no redirect.
        outcome = self.with_note(
            zone=ZONE + "old-crm IN A 192.0.2.20\n", kept=kept)
        self.assert_only(outcome, "GONE-002")

    def test_a_kept_job(self):
        # The whole entry is kept if it carries the kept name itself.
        for command in (
            "/usr/local/bin/old-crm-archive --host old-crm",
            "root /usr/local/bin/old-crm-archive --from 192.0.2.20",
            "old-crm-archive old-crm.example.com",
        ):
            with self.subTest(command=command):
                self.assert_gone(self.with_note(
                    *self.files(jobs="5 4 * * * %s\n" % command),
                    kept=[self.ARCHIVE]))

    def test_a_job_that_only_mentions_a_kept_name(self):
        outcome = self.with_note(
            *self.files(jobs="5 4 * * * /bin/push --to old-crm-archive\n"
                             "5 4 * * * /bin/push --to old-crm-archive "
                             "--from old-crm\n"),
            kept=[self.ARCHIVE])
        self.assert_only(outcome, "GONE-003")
        self.assertEqual(outcome.lines("GONE-003"), [2])

    def test_a_retired_name_beside_the_kept_part_is_not_kept(self):
        outcome = self.with_note(
            *self.files(jobs="5 4 * * * /bin/old-crm-archive-of-old-crm\n"
                             "5 4 * * * /bin/old-crm-export\n"),
            kept=[self.ARCHIVE, {"name": "export", "owner": "a team"}])
        self.assertEqual(outcome.lines("GONE-003"), [1, 2])

    def test_kept_units_accounts_keys_and_rows(self):
        for kind, content in (
            ("jobs", "UNIT FILE STATE PRESET\n"
                     "old-crm-archive.timer enabled enabled\n"
                     "1 unit files listed.\n"),
            ("logins", "old-crm-archive:x:998:998:of old-crm:/srv/old-crm:"
                       "/bin/sh\n"),
            ("logins", key_line("old-crm-archive", "from=\"192.0.2.20\"")),
            ("list", "Name,Target,Status\n"
                     "old-crm-archive,old-crm.example.com,Active\n"),
        ):
            with self.subTest(content=content):
                argv = self.files(**{kind: content})
                self.assert_gone(self.with_note(*argv, kept=[self.ARCHIVE]))
                outcome = self.with_note(*argv)
                self.assertEqual(outcome.answer, "still live")

    def test_an_account_that_stays_switched_off_on_purpose(self):
        argv = self.files(
            logins="svc-crm:x:998:998::/srv/old-crm:/usr/sbin/nologin\n")
        self.assert_only(self.with_note(*argv), "GONE-006")
        self.assert_gone(self.with_note(
            *argv, kept=[{"name": "svc-crm", "owner": "audit team"}]))

    def test_the_kinds_of_files_are_respected(self):
        argv = self.files(config="host old-crm-archive\n",
                          jobs="5 4 * * * old-crm-archive\n")
        for kinds, left in ((["config"], "GONE-003"), (["jobs"], "GONE-005")):
            with self.subTest(kinds=kinds):
                self.assert_only(self.with_note(
                    *argv, kept=[dict(self.ARCHIVE, **{"in": kinds})]), left)
        self.assert_gone(self.with_note(*argv, kept=[self.ARCHIVE]))

    def test_the_report_lists_every_survivor(self):
        self.write(note(kept=[{
            "name": "archive.old-crm.example.com", "owner": "records team",
            "until": "2031-12-31", "why": "invoices"}]), "note.json")
        self.write(ZONE + "archive.old-crm IN A 192.0.2.31\n", "zone.txt")
        self.write(OLD_ZONE, "old.txt")
        code, out, err = run_cli(
            "--retired", NAMES, "--note", "note.json", "--dns", "zone.txt",
            "--before", "dns=old.txt", *TODAY)
        self.assertEqual((code, err), (0, ""))
        self.assertIn(
            "kept: archive.old-crm.example.com (owner: records team, until "
            "2031-12-31) at zone.txt:7\n", out)


class LookAlikeTests(NoteCase):
    """``not_part_of_it`` explains its own characters and nothing else."""

    OTHER = ["old-crm-museum.example.com", "old-crm-museum"]

    def test_look_alikes_are_left_out_and_listed(self):
        outcome = self.with_note(
            *self.files(config="host old-crm-museum.example.com\n"
                               "host old_crm_museum\n",
                        jobs="5 4 * * * ping old-crm-museum\n"),
            zone=ZONE + "old-crm-museum IN A 192.0.2.40\n"
                        "history IN CNAME old-crm-museum\n",
            not_part_of_it=self.OTHER)
        self.assert_gone(outcome)
        self.assertIn("old-crm-museum",
                      json.dumps(outcome.summary["left_out"]))
        # The text says it as well: nothing is narrowed quietly.
        _, out, _ = run_cli(
            "--retired", NAMES, "--note", "note.json", "--dns", "zone.txt",
            "--config", "config.txt", "--before", "dns=old-zone.txt")
        self.assertIn("old-crm-museum", out)

    def test_other_hits_on_the_same_line_stay(self):
        outcome = self.with_note(
            *self.files(config="proxy old-crm-museum.example.com old-crm\n"
                               "proxy old-crm-museum.example.com 192.0.2.20\n"
                               "proxy old-crm-museum.example.com\n"),
            not_part_of_it=self.OTHER)
        self.assert_only(outcome, "GONE-005", "GONE-005")
        self.assertEqual(outcome.lines("GONE-005"), [1, 2])

    def test_only_the_exact_name(self):
        outcome = self.with_note(
            *self.files(config="host old-crm-museum2\nhost my-old-crm\n"),
            not_part_of_it=self.OTHER)
        self.assertEqual(outcome.lines("GONE-005"), [1, 2])

    def test_a_short_name_that_belongs_to_something_else(self):
        # The hint of GONE-011 says so. The full name is still searched for.
        self.write("# db7.example.com\n", "old.conf")
        for content, rule_ids in (
            (note(), ["GONE-011"]),
            (note(not_part_of_it=["db7"]), []),
        ):
            self.write(content, "note.json")
            self.write("use db7\n", "app.conf")
            self.write(ZONE, "zone.txt")
            argv = ("--retired", "db7.example.com", "--dns", "zone.txt",
                    "--before", "config=old.conf", "--config", "app.conf",
                    "--note", "note.json")
            with self.subTest(note=content):
                self.assertEqual(run_json(*argv).ids, rule_ids)
                self.write("use db7.example.com\n", "app.conf")
                self.assertEqual(run_json(*argv).ids, ["GONE-005"])


class ShutdownWorkTests(NoteCase):
    """GONE-007: the shutdown itself is not over."""

    def test_work_that_still_runs(self):
        for kind, content in (
            ("jobs", "5 4 * * * /usr/local/bin/crm-export /backup\n"),
            ("jobs", "UNIT FILE STATE\ncrm-export.timer enabled\n"
                     "1 unit files listed.\n"),
            ("logins", "crm-export:x:998:998::/srv:/bin/sh\n"),
            ("config", "run crm-export\n"),
            ("list", "Name,Status\ncrm-export,Active\n"),
        ):
            with self.subTest(content=content):
                outcome = self.with_note(
                    *self.files(**{kind: content}),
                    shutdown_work=["crm-export"])
                self.assert_only(outcome, "GONE-007")
                message = outcome.messages("GONE-007")
                self.assertIn("the shutdown work is not finished: ", message)
                self.assertIn("crm-export", message)
                self.assertEqual((outcome.answer, outcome.code),
                                 ("still live", 1))

    def test_work_that_also_names_the_thing_is_one_finding(self):
        outcome = self.with_note(
            *self.files(jobs="5 4 * * * crm-export --from old-crm\n"),
            shutdown_work=["crm-export"])
        self.assert_only(outcome, "GONE-007")

    def test_work_that_is_switched_off(self):
        outcome = self.with_note(
            *self.files(jobs="#5 4 * * * crm-export\n"),
            shutdown_work=["crm-export"])
        self.assert_only(outcome, "GONE-006")
        self.assertEqual(outcome.answer, "switched off")

    def test_work_that_was_never_seen(self):
        outcome = self.with_note(shutdown_work=["crm-exprot"])
        self.assert_only(outcome, "GONE-009")
        self.assertIn("crm-exprot", outcome.messages("GONE-009"))
        self.assertEqual(outcome.answer, "cannot tell")

    def test_work_that_stands_in_an_older_copy_only(self):
        self.write("5 4 * * * crm-export\n", "old-jobs.txt")
        self.assert_gone(self.with_note(
            "--before", "jobs=old-jobs.txt", shutdown_work=["crm-export"]))


if __name__ == "__main__":
    unittest.main()
