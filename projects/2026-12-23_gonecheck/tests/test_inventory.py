"""The inventory: rows that say "retired" are claims to be checked."""

from __future__ import annotations

import json
import unittest

from tests.support import Case, HEADERS, run_cli, run_json


class InventoryCase(Case):
    def audit(self, text: str, *argv: str, config: str = "",
              name: str = "assets.csv"):
        """Check an inventory against one configuration file."""
        self.write(text, name)
        self.write(config or "nothing here\n", "app.conf")
        return run_json("--inventory", name, "--config", "app.conf", *argv)


class RetiredRows(InventoryCase):
    def test_every_retired_row_is_checked(self):
        outcome = self.audit(
            "Hostname,IP Address,Status\n"
            "old-crm,192.0.2.20,Decommissioned\n"
            "old-fax,192.0.2.21,Retired\n"
            "new-shop,192.0.2.30,In use\n",
            config="host 192.0.2.20\nhost new-shop\n")
        self.assertEqual(outcome.ids, ["GONE-005"])
        self.assertEqual(outcome.lines("GONE-005", "app.conf"), [1])
        self.assertEqual(len(outcome.summary["retired"]), 2)
        self.assertEqual(outcome.thing("old-crm")["answer"], "still live")
        self.assertEqual(outcome.thing("old-fax")["answer"], "gone")
        self.assertEqual(outcome.answer, "still live")

    def test_a_retired_row_needs_no_other_proof(self):
        # The row says that the thing was once there.
        self.assert_gone(self.audit("Hostname,Status\nold-crm,Retired\n"))

    def test_the_file_is_searched_like_a_list(self):
        outcome = self.audit(
            "Hostname,Status,Upstream\nold-crm,Retired,\n"
            "new-shop,In use,old-crm\n")
        self.assertEqual(outcome.ids, ["GONE-005"])
        self.assertEqual(outcome.lines("GONE-005", "assets.csv"), [3])
        # It is evidence for a thing that the command line names, too.
        self.write("Hostname,Status\nold-fax,Retired\nbox1,In use\n",
                   "more.csv")
        self.assert_gone(run_json(
            "--retired", "old-fax", "--list", "more.csv"))

    def test_where_a_thing_was_named(self):
        outcome = self.audit(
            "Hostname,Status\nbox1,Active\nold-crm,Retired\n",
            "--retired", "old-fax")
        self.assertEqual(outcome.thing("old-crm")["named_by"], "assets.csv:3")
        self.assertEqual(outcome.thing("old-fax")["named_by"], "--retired")

    def test_names_and_addresses_of_a_row(self):
        text = ("Hostname,FQDN,IP Address,Status\n"
                "\"old-crm, crm-old;crm-older|crm-oldest\ncrm-first\","
                "old-crm.example.com,192.0.2.20/24 192.0.2.21,Retired\n")
        for name in ("old-crm", "crm-old", "crm-older", "crm-oldest",
                     "crm-first", "db.old-crm.example.com", "192.0.2.20",
                     "192.0.2.21"):
            with self.subTest(name=name):
                outcome = self.audit(text, config="host %s\n" % name)
                self.assertEqual(outcome.lines("GONE-005", "app.conf"), [1])
                self.assertEqual(len(outcome.summary["retired"]), 1)
        # The netmask was dropped: the rest of the network is not retired.
        outcome = self.audit(text, config="host 192.0.2.22\n")
        self.assertNotIn("GONE-005", outcome.ids)

    def test_header_words_for_names_and_addresses(self):
        for role, cell in (("name", "old-crm"), ("address", "192.0.2.20")):
            for header in HEADERS[role]:
                with self.subTest(header=header):
                    outcome = self.audit(
                        "%s,Status\n%s,Retired\n" % (header, cell),
                        config="host %s\n" % cell)
                    self.assertEqual(
                        outcome.lines("GONE-005", "app.conf"), [1])

    def test_people_are_never_searched_for(self):
        for header in ("User", "Username", "Login", "Account"):
            with self.subTest(header=header):
                outcome = self.audit(
                    "%s,IP Address,Status\nsomebody,192.0.2.20,Retired\n"
                    % header, config="owner somebody\n")
                self.assert_gone(outcome)

    def test_a_row_that_contradicts_itself_is_reported(self):
        for columns, cells in (
            ("Status,Operational Status", "Retired,Operational"),
            ("Status,Lifecycle", "In use,Decommissioned"),
        ):
            with self.subTest(cells=cells):
                outcome = self.audit(
                    "Hostname,%s\nold-crm,%s\n" % (columns, cells))
                self.assertEqual(outcome.ids, ["GONE-005"])
                self.assertEqual(outcome.lines("GONE-005", "assets.csv"), [2])
                self.assertEqual(
                    outcome.thing("old-crm")["answer"], "still live")

    def test_json_with_nested_values(self):
        content = {"count": 2, "results": [
            {"name": "box1", "status": {"value": "active"}},
            {"name": "old-crm", "status": {"value": "decommissioned",
                                           "label": "Decommissioned"},
             "primary_ip4": {"address": "192.0.2.20/24"}},
        ]}
        outcome = self.audit(json.dumps(content), config="to 192.0.2.20\n",
                             name="assets.json")
        self.assertEqual(outcome.lines("GONE-005", "app.conf"), [1])
        self.assertEqual(outcome.thing("old-crm")["named_by"], "assets.json:2")

    def test_two_inventories(self):
        self.write("Hostname,Status\nold-fax,Retired\n", "second.csv")
        outcome = self.audit(
            "Hostname,Status\nold-crm,Retired\n", "--inventory", "second.csv",
            config="host old-fax\n")
        self.assertEqual(outcome.thing("old-fax")["answer"], "still live")
        self.assertEqual(outcome.thing("old-crm")["answer"], "gone")


class OneThingOrTwo(InventoryCase):
    def test_rows_with_a_common_name_are_one_thing(self):
        for text in (
            "Hostname,IP,Status\nold-crm,192.0.2.20,Retired\n"
            "old-crm,192.0.2.21,Disposed\n",
            "Hostname,FQDN,Status\ncrm-a,old-crm.example.com,Retired\n"
            "crm-b,old-crm.example.com,Retired\n",
        ):
            with self.subTest(text=text):
                outcome = self.audit(text)
                self.assertEqual(len(outcome.summary["retired"]), 1)

    def test_a_common_address_does_not_join_two_things(self):
        outcome = self.audit(
            "Hostname,IP,Status\nold-crm,192.0.2.20,Retired\n"
            "old-fax,192.0.2.20,Retired\n", config="host 192.0.2.20\n")
        self.assertEqual(len(outcome.summary["retired"]), 2)
        self.assertEqual(outcome.lines("GONE-005", "app.conf"), [1])
        self.assertEqual(outcome.of("GONE-005")[0]["target"],
                         "old-crm and 1 more")
        self.assertEqual({t["answer"] for t in outcome.summary["retired"]},
                         {"still live"})


class ReusedNames(InventoryCase):
    """GONE-012: what is in use again is not searched for."""

    def test_an_address_that_has_a_new_owner(self):
        outcome = self.audit(
            "Hostname,IP Address,Status\n"
            "old-fax,192.0.2.10,Retired\n"
            "new-web,192.0.2.10,In use\n",
            "--include-info", config="listen 192.0.2.10\n")
        self.assertEqual(outcome.ids, ["GONE-012"])
        self.assertEqual(
            outcome.messages("GONE-012"),
            "192.0.2.10 is in use again (assets.csv:3), so it was not "
            "searched for")
        self.assertEqual((outcome.answer, outcome.code), ("gone", 0))
        self.assertEqual(outcome.summary["not_searched_for"], [{
            "name": "192.0.2.10", "row": "assets.csv:2",
            "why": "it is in use again (assets.csv:3)"}])
        _, out, _ = run_cli("--inventory", "assets.csv",
                            "--config", "app.conf")
        self.assertIn("not searched for: 1 name of a retired row "
                      "(192.0.2.10 in assets.csv:2)\n", out)

    def test_a_name_that_was_given_to_a_new_machine(self):
        text = ("Hostname,IP Address,Status\n"
                "web1,192.0.2.10,Retired\n"
                "web1,192.0.2.11,In use\n")
        outcome = self.audit(text, "--include-info", config="host web1\n")
        self.assertEqual(outcome.ids, ["GONE-010"])
        self.assertIn("web1 is in use again (assets.csv:3)",
                      outcome.messages("GONE-010"))
        self.assertEqual(outcome.answer, "cannot tell")
        # The old address is still nobody else's.
        outcome = self.audit(text, config="host 192.0.2.10\n")
        self.assertEqual(outcome.lines("GONE-005", "app.conf"), [1])

    def test_under_strict_it_counts(self):
        outcome = self.audit(
            "Hostname,IP Address,Status\nold-fax,192.0.2.10,Retired\n"
            "new-web,192.0.2.10,In use\n", "--strict")
        self.assertEqual(outcome.ids, ["GONE-012"])
        self.assertEqual((outcome.verdict, outcome.code),
                         ("needs-attention", 1))


class RowsThatCannotBeDecided(InventoryCase):
    """GONE-010 (b) and (c)."""

    def test_an_unknown_status(self):
        outcome = self.audit(
            "Hostname,Status\nold-crm,Retired\nodd-box,Mothballed\n")
        self.assertEqual(outcome.ids, ["GONE-010"])
        self.assertEqual(
            outcome.messages("GONE-010"),
            "1 row has a status this tool does not know, so it cannot say "
            "whether they are retired: \"Mothballed\" (1)")
        self.assertEqual((outcome.answer, outcome.verdict, outcome.code),
                         ("cannot tell", "unknown", 1))
        # The things that are known to be retired keep their own answer.
        self.assertEqual(outcome.thing("old-crm")["answer"], "gone")

    def test_a_status_word_from_the_command_line(self):
        text = "Hostname,Status\nold-crm,Retired\nodd-box,Mothballed\n"
        outcome = self.audit(text, "--status-word", "retired=Mothballed",
                             config="host odd-box\n")
        self.assertEqual(outcome.ids, ["GONE-005"])
        self.assertEqual(outcome.thing("odd-box")["answer"], "still live")
        self.assert_gone(self.audit(text, "--status-word", "live=Mothballed"))

    def test_look_alike_words_are_unknown(self):
        for word in ("Ret\u0456red", "Retired\u200b", "Retired?"):
            with self.subTest(word=ascii(word)):
                outcome = self.audit(
                    "Hostname,Status\nold-crm,Retired\nodd-box,%s\n" % word)
                self.assertEqual(outcome.ids, ["GONE-010"])
                self.assertNotEqual(outcome.code, 0)

    def test_retired_rows_without_a_usable_name(self):
        for name in ("Old CRM server", "db", "", "17", "???"):
            with self.subTest(name=name):
                outcome = self.audit(
                    "Hostname,IP Address,Status\nold-crm,,Retired\n"
                    "%s,,Retired\n" % name)
                self.assertEqual(outcome.ids, ["GONE-010"])
                self.assertIn("line 3", outcome.messages("GONE-010"))
                self.assertEqual(outcome.answer, "cannot tell")
                self.assertEqual(outcome.thing("old-crm")["answer"], "gone")

    def test_the_message_for_two_such_rows(self):
        outcome = self.audit(
            "Hostname,Status\nold-crm,Retired\n"
            "Old CRM server,Retired\nOld fax machine,Retired\n")
        self.assertEqual(
            outcome.messages("GONE-010"),
            "2 retired rows have no name that can be searched for "
            "(the first is line 3)")

    def test_an_address_is_enough(self):
        outcome = self.audit(
            "Hostname,IP Address,Status\nOld CRM server,192.0.2.20,Retired\n",
            config="host 192.0.2.20\n")
        self.assertEqual(outcome.ids, ["GONE-005"])

    def test_a_row_that_does_not_fit_lowers_every_answer(self):
        outcome = self.audit(
            "Hostname,Status\nold-crm,Retired\nbox1,Active,more\n")
        self.assertEqual(outcome.ids, ["GONE-010"])
        self.assertEqual(outcome.thing("old-crm")["answer"], "cannot tell")


class Refused(InventoryCase):
    def test_an_inventory_alone_is_nothing_to_look_in(self):
        # Its retired rows prove themselves. Without another file all of
        # them would pass, and nobody would have looked anywhere.
        self.write("Hostname,Status\nold-crm,Retired\n", "assets.csv")
        self.assert_refused("--inventory", "assets.csv")

    def test_an_inventory_without_a_status_column(self):
        self.write("Hostname,IP Address\nold-crm,192.0.2.20\n", "assets.csv")
        self.write("tidy\n", "app.conf")
        self.assert_unusable(
            "assets.csv", "--retired", "old-crm",
            "--inventory", "assets.csv", "--config", "app.conf")
        code, out, err = run_cli("--inventory", "assets.csv",
                                 "--config", "app.conf")
        self.assertEqual(code, 2, (out, err))
        self.assertNotEqual(err.strip(), "")
        # Naming the column helps.
        outcome = self.audit("Hostname,Phase\nold-crm,Retired\n",
                             "--column", "status=Phase")
        self.assert_gone(outcome)

    def test_an_inventory_without_a_retired_row(self):
        self.write("Hostname,Status\nbox1,In use\n", "assets.csv")
        self.write("tidy\n", "app.conf")
        self.assert_refused("--inventory", "assets.csv",
                            "--config", "app.conf")
        # With a name from the command line there is something to check.
        outcome = run_json("--inventory", "assets.csv", "--retired", "box2",
                           "--config", "app.conf")
        self.assert_only(outcome, "GONE-009")


if __name__ == "__main__":
    unittest.main()
