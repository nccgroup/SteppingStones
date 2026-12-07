from django.contrib.auth.models import Permission, User
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone

from event_tracker.models import AttackTactic, Task, UserPreferences


class EventStreamPermissionTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        # Keep InitialConfigMiddleware from redirecting us into the setup wizard
        Task.objects.create(code="T1", name="Task", start_date=timezone.now(), end_date=timezone.now())
        AttackTactic.objects.create(mitre_id="TA0001", name="Initial Access", shortname="initial-acc", step=1)

    def login_operator(self, codename):
        operator = User.objects.create_user(f"operator-{codename}", password="unused")
        UserPreferences.objects.create(user=operator, timezone="UTC")
        operator.user_permissions.add(Permission.objects.get(codename=codename))
        self.client.force_login(operator)

    def test_view_importedevent_grants_access_to_the_eventstream_list(self):
        self.login_operator("view_importedevent")
        self.assertEqual(self.client.get(reverse("event_tracker:eventstream-list")).status_code, 200)

    def test_add_importedevent_grants_access_to_the_eventstream_upload(self):
        self.login_operator("add_importedevent")
        self.assertEqual(self.client.get(reverse("event_tracker:eventstream-upload")).status_code, 200)
