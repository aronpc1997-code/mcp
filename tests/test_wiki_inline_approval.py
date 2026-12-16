"""Publicación Wiki tras aprobación local en la misma llamada (espera acotada), con simulaciones sin red."""
import os
import threading
import time
import unittest
from unittest import mock

import azure_boards_write as abw
import azure_devops as azdo
import azure_wiki as wiki
from tests.test_azure_wiki import BASE, DOC, WIKI_NAME, WikiTestCase


class ClickingApprover:
    """Simula el clic del operador unos milisegundos después de abrir el diálogo (como el diálogo real)."""

    name = "fake"

    def __init__(self, approved=True, delay=0.05, never=False):
        self.approved, self.delay, self.never = approved, delay, never
        self.requests = []
        self.callbacks = []

    def request(self, op, on_decision):
        self.requests.append(op)
        self.callbacks.append(on_decision)
        if not self.never:
            threading.Timer(self.delay, on_decision, (self.approved,)).start()

    def decide(self, approved=True):
        callbacks, self.callbacks = self.callbacks, []
        for callback in callbacks:
            callback(approved)


class InlineApprovalTests(WikiTestCase):
    def client(self, approver, wait=2.0, real=True):
        self.approver = approver
        store = abw.OperationStore(self.state)
        return wiki.WikiClient(azdo_pat(), wiki_policy(), transport=self.fake, store=store, approver=approver,
                               real_writes=real, approval_wait=0, write_tools_enabled=True,
                               inline_approval_wait=wait)

    def test_approved_within_window_publishes_in_same_call(self):
        result = self.client(ClickingApprover()).create_wiki_page(WIKI_NAME, BASE + "/Nueva", DOC)
        self.assertEqual((result["status"], result["verified"], result["approved_in_same_call"]),
                         ("executed", True, True))
        self.assertEqual(len(self.fake.puts()), 1)
        events = [e["event"] for e in self.audit()]
        self.assertEqual(events, ["prepared", "approved", "executed"])

    def test_retry_with_operation_id_replays_without_second_put(self):
        client = self.client(ClickingApprover())
        result = client.create_wiki_page(WIKI_NAME, BASE + "/Nueva", DOC)
        again = client.create_wiki_page(operation_id=result["operation_id"])
        self.assertTrue(again["replayed"])
        self.assertEqual(len(self.fake.puts()), 1)

    def test_rejected_within_window_publishes_nothing(self):
        client = self.client(ClickingApprover(approved=False))
        with self.assertRaises(abw.ApprovalRequiredError):
            client.create_wiki_page(WIKI_NAME, BASE + "/Nueva", DOC)
        self.assertEqual(self.fake.puts(), [])
        self.assertIn("rejected_by_operator", [e["event"] for e in self.audit()])

    def test_no_decision_in_window_falls_back_to_two_steps(self):
        approver = ClickingApprover(never=True)
        client = self.client(approver, wait=0.1)
        started = time.monotonic()
        pending = client.create_wiki_page(WIKI_NAME, BASE + "/Nueva", DOC)
        self.assertLess(time.monotonic() - started, 2)
        self.assertEqual((pending["status"], pending["published"]), ("pending_approval", False))
        self.assertEqual(pending["next_action"]["arguments"], {"operation_id": pending["operation_id"]})
        self.assertIn("NO SE HA PUBLICADO", pending["approval"])
        self.assertEqual(self.fake.puts(), [])
        approver.decide(True)
        done = client.create_wiki_page(operation_id=pending["operation_id"])
        self.assertEqual(done["status"], "executed")
        self.assertEqual(len(self.fake.puts()), 1)

    def test_update_inline_keeps_etag_check(self):
        client = self.client(ClickingApprover())
        page = client.get_wiki_page(WIKI_NAME, BASE + "/Buro")
        result = client.update_wiki_page(WIKI_NAME, BASE + "/Buro", DOC, page["version"])
        self.assertEqual(result["status"], "executed")
        self.assertEqual(self.fake.puts()[0]["headers"]["If-Match"], page["version"])

    def test_etag_change_while_waiting_is_conflict(self):
        approver = ClickingApprover(never=True)
        client = self.client(approver, wait=1.0)
        page = client.get_wiki_page(WIKI_NAME, BASE + "/Buro")

        def concurrent_edit_then_click(op, on_decision):
            approver.requests.append(op)
            def act():
                self.fake._store(BASE + "/Buro", "edición concurrente")
                on_decision(True)
            threading.Timer(0.05, act).start()
        approver.request = concurrent_edit_then_click
        with self.assertRaises(abw.ConflictError):
            client.update_wiki_page(WIKI_NAME, BASE + "/Buro", DOC, page["version"])
        self.assertEqual(self.fake.puts(), [])

    def test_real_writes_disabled_even_if_approved(self):
        client = self.client(ClickingApprover(), real=False)
        with self.assertRaises(abw.WriteDisabledError):
            client.create_wiki_page(WIKI_NAME, BASE + "/Nueva", DOC)
        self.assertEqual(self.fake.puts(), [])

    def test_policy_still_enforced_before_dialog(self):
        approver = ClickingApprover()
        with self.assertRaises(azdo.InvalidParameterError):
            self.client(approver).create_wiki_page(WIKI_NAME, "/Otra/Ruta", DOC)
        self.assertEqual(approver.requests, [])

    def test_wait_zero_is_classic_behavior(self):
        pending = self.client(ClickingApprover(), wait=0).create_wiki_page(WIKI_NAME, BASE + "/Nueva", DOC)
        self.assertEqual(pending["status"], "pending_approval")
        time.sleep(0.1)  # el clic llega después: no publica por sí solo
        self.assertEqual(self.fake.puts(), [])


class InlineSettingTests(unittest.TestCase):
    def test_env_parsing_and_bounds(self):
        cases = {"": 25, "0": 0, "10": 10, "40": 40, "41": 25, "-1": 25, "abc": 25}
        for raw, expected in cases.items():
            with mock.patch.dict(os.environ, {wiki.INLINE_APPROVAL_ENV: raw}):
                self.assertEqual(wiki.inline_approval_seconds(), expected, raw)

    def test_constructor_clamps(self):
        client = wiki.WikiClient(azdo_pat(), wiki_policy(), inline_approval_wait=999)
        self.assertEqual(client._inline_wait, wiki.INLINE_APPROVAL_MAX_SECONDS)


def azdo_pat():
    from tests.fakes import FAKE_PAT
    return FAKE_PAT


def wiki_policy():
    from tests.test_azure_wiki import POLICY
    return POLICY


if __name__ == "__main__":
    unittest.main()
