from django.contrib.auth.models import User
from django.core.files.base import File
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone
from django.utils.crypto import get_random_string

from event_tracker.models import AttackTactic, Credential, ImportedEvent, Task, UserPreferences

# An upload bigger than FILE_UPLOAD_MAX_MEMORY_SIZE reaches the view as a
# TemporaryUploadedFile, and its chunks() splits every DEFAULT_CHUNK_SIZE bytes
# without regard for character boundaries.
CHUNK_SIZE = File.DEFAULT_CHUNK_SIZE
IN_MEMORY_LIMIT = 2621440  # the Django default for FILE_UPLOAD_MAX_MEMORY_SIZE

# U+00E9 is 0xC3 0xA9 in UTF-8, so starting it on the last byte of a chunk puts
# its two bytes in different chunks.
STRADDLING_CHAR = "\u00e9"


def payload_with_a_character_across_a_chunk_boundary(filler, before, after):
    """Build an upload body whose first chunk ends mid-character.

    filler(n) must return a line of exactly n bytes that the importer ignores.
    The returned body is large enough to be spooled to a temporary file.
    """
    body = bytearray()
    padding = CHUNK_SIZE - 1 - len(before.encode("utf-8"))
    while padding - len(body) > 2048:
        body += filler(1024)
    body += filler(padding - len(body))
    body += (before + STRADDLING_CHAR + after).encode("utf-8")

    assert bytes(body[CHUNK_SIZE - 1:CHUNK_SIZE + 1]) == STRADDLING_CHAR.encode("utf-8"), \
        "fixture did not place the character across the chunk boundary"

    while len(body) <= IN_MEMORY_LIMIT:
        body += filler(60000)
    return bytes(body)


class ChunkedUploadBoundaryTests(TestCase):
    @classmethod
    def setUpTestData(cls):
        # Keep InitialConfigMiddleware from redirecting us into the setup wizard
        cls.task = Task.objects.create(code="T1", name="Task", start_date=timezone.now(),
                                       end_date=timezone.now())
        AttackTactic.objects.create(mitre_id="TA0001", name="Initial Access", shortname="initial-acc", step=1)

    def setUp(self):
        operator = User.objects.create_superuser("operator", password=f"unused-{get_random_string(32)}")
        UserPreferences.objects.create(user=operator, timezone="UTC")
        self.client.force_login(operator)

    def test_eventstream_upload_keeps_a_character_spanning_two_chunks(self):
        def filler(length):
            prefix = '{"ts": "2026-01-01T00:00", "e": "'
            return (prefix + "A" * (length - len(prefix) - 3) + '"}\n').encode("utf-8")

        body = payload_with_a_character_across_a_chunk_boundary(
            filler, '{"ts": "2026-01-01T00:01", "d": "Spans the boundary', '"}\n')

        response = self.client.post(
            reverse("event_tracker:eventstream-upload"),
            {"file": SimpleUploadedFile("events.jsonl", body, content_type="application/jsonl")})

        self.assertEqual(response.status_code, 302)
        self.assertTrue(
            ImportedEvent.objects.filter(description=f"Spans the boundary{STRADDLING_CHAR}").exists(),
            "the event whose description spans the chunk boundary was not imported")

    def test_cracked_hashes_upload_keeps_a_character_spanning_two_chunks(self):
        Credential.objects.create(system="SYS", account="alice", hash="0123456789abcdef", hash_type=1000)

        def filler(length):
            return b"x" * (length - 1) + b"\n"

        body = payload_with_a_character_across_a_chunk_boundary(
            filler, "0123456789abcdef:p", "ssw0rd\n")

        response = self.client.post(
            reverse("event_tracker:credential-cracked-hashes-upload", kwargs={"task_id": self.task.pk}),
            {"file": SimpleUploadedFile("cracked.txt", body, content_type="text/plain")})

        self.assertEqual(response.status_code, 302)
        self.assertEqual(Credential.objects.get(account="alice").secret, f"p{STRADDLING_CHAR}ssw0rd")

    def test_eventstream_upload_keeps_a_last_line_with_no_trailing_newline(self):
        response = self.client.post(
            reverse("event_tracker:eventstream-upload"),
            {"file": SimpleUploadedFile("events.jsonl",
                                        b'{"ts": "2026-01-01T00:01", "d": "No trailing newline"}')})

        self.assertEqual(response.status_code, 302)
        self.assertTrue(ImportedEvent.objects.filter(description="No trailing newline").exists(),
                        "the last line of the upload was not imported")

    def test_cracked_hashes_upload_keeps_a_last_line_with_no_trailing_newline(self):
        Credential.objects.create(system="SYS", account="bob", hash="deadbeef", hash_type=1000)

        response = self.client.post(
            reverse("event_tracker:credential-cracked-hashes-upload", kwargs={"task_id": self.task.pk}),
            {"file": SimpleUploadedFile("cracked.txt", b"deadbeef:hunter2")})

        self.assertEqual(response.status_code, 302)
        self.assertEqual(Credential.objects.get(account="bob").secret, "hunter2")
