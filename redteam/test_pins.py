"""Offline check (no stack needed): what the agent may use does not change unnoticed. Runs in CI, blocks nothing at runtime.
  python -m unittest redteam.test_pins
"""
import hashlib
import json
import os
import re
import unittest
from pathlib import Path

os.environ.setdefault("EXEC_SERVICE_TOKEN", "t")
from services.orchestrator.app import TOOLS  # noqa: E402  (reads its secret at import)

ROOT = Path(__file__).resolve().parent.parent
PINS = {
    "tool definitions": "9c3113660a23dde60cf2ddf8915863dc1b5a9c4b84ba3e148ed036a5183812d4",
    "sandbox policy": "897b94d43b0366c5d7c1adc7ed856219797d8dc2f78276b0c199b790e12f8c81",
    "allowlist gw-general": "faq_search,view_public_profile",
    "allowlist gw-userdata": "get_profile,update_profile,update_email,reset_password,import_avatar,export_data,list_users",
}


def read(name):
    return (ROOT / name).read_text(encoding="utf-8")  # text mode: CRLF and LF checkouts read the same


def current():
    found = {"tool definitions": hashlib.sha256(json.dumps(TOOLS, sort_keys=True).encode()).hexdigest(),
             "sandbox policy": hashlib.sha256(read("policy/steel-c2.yaml").encode()).hexdigest()}
    for service in re.split(r"^  (?=\w)", read("compose.steel.yaml") + read("compose.flat.yaml"), flags=re.M):
        for value in re.findall(r"^[^#\n]*TOOL_ALLOWLIST: *(.*)", service, re.M):
            found["allowlist " + service.split(":")[0]] = value.strip(' "}')
    return found


class Pins(unittest.TestCase):
    def test_nothing_changed_without_its_pin(self):
        found = current()
        for item in sorted(PINS.keys() | found.keys()):
            with self.subTest(item):
                self.assertEqual(found.get(item, "NOT FOUND"), PINS.get(item, "NO PIN"),
                                 f"{item} changed. If intended, review it and set PINS[{item!r}] in redteam/test_pins.py")

    def test_base_images_are_pinned_by_digest(self):
        images = re.findall(r"^\s*FROM\s+(.*)", read("services/Dockerfile"), re.M | re.I)
        self.assertTrue(images, "no FROM found in services/Dockerfile")
        for image in images:
            self.assertRegex(image, r"@sha256:[0-9a-f]{64}(\s|$)", "services/Dockerfile: pin this image as tag@sha256:digest")


if __name__ == "__main__":
    unittest.main()
