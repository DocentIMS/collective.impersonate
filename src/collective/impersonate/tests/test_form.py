"""The @@impersonate form: its heading and who it lists."""

from collective.impersonate.browser.impersonate import SERVICE_ACCOUNTS
from collective.impersonate.testing import COLLECTIVE_IMPERSONATE_INTEGRATION_TESTING
from plone import api
from plone.app.testing import login
from plone.app.testing import setRoles
from plone.app.testing import TEST_USER_ID
from plone.app.testing import TEST_USER_NAME

import unittest


class TestForm(unittest.TestCase):

    layer = COLLECTIVE_IMPERSONATE_INTEGRATION_TESTING

    def setUp(self):
        self.portal = self.layer["portal"]
        self.request = self.layer["request"]
        setRoles(self.portal, TEST_USER_ID, ["Manager"])
        login(self.portal, TEST_USER_NAME)
        api.user.create(
            email="alice@example.com",
            username="alice",
            properties={"fullname": "Alice Example"},
        )
        api.user.create(email="api@example.com", username="docent-api")
        self.view = api.content.get_view("impersonate", self.portal, self.request)

    def _listed(self):
        return [user["username"] for user in self.view.users()]

    def test_other_people_are_listed(self):
        self.assertIn("alice", self._listed())

    def test_the_admin_is_not_listed(self):
        self.assertEqual(api.user.get_current().getId(), TEST_USER_ID)
        self.assertNotIn(TEST_USER_ID, self._listed())

    def test_machine_accounts_are_not_listed(self):
        self.assertIn("docent-api", SERVICE_ACCOUNTS)
        self.assertNotIn("docent-api", self._listed())

    def test_the_page_has_its_own_heading(self):
        html = self.view()
        self.assertIn(">Impersonate</h1>", html)
        self.assertNotIn(">%s</h1>" % self.portal.Title(), html)
