"""PDC-AEVE-01 regression: the AEVE alias shipped in this repository must pass the shipped path policy.

Nothing about the configuration is patched. ``config/projects.json`` and ``config/policy.json`` of the
checkout that contains this file are read as they are, so an alias that works only through a locally
widened policy elsewhere fails here.
"""
from __future__ import annotations

import os
import unittest
from pathlib import Path
from unittest import mock

from personal_dc import config
from personal_dc.policy import Policy, PolicyError
from personal_dc.projects import all_projects, project_path

REPO_ROOT = Path(__file__).resolve().parent.parent
# The first location chosen for the pinned clone; verification showed the shipped policy refuses it.
REJECTED_CLONE = r"D:\AEVE_runtime\6787c8db"


class AeveAliasPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        # An inherited PERSONAL_DC_HOME would silently read another checkout's configuration.
        environment = mock.patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop("PERSONAL_DC_HOME", None)
        self.assertEqual(config.home(), REPO_ROOT, "configuration must come from this checkout")

    def test_shipped_aeve_alias_is_accepted_by_shipped_policy(self) -> None:
        aliases = {name.casefold(): path for name, path in all_projects().items()}
        self.assertIn("aeve", aliases)
        try:
            resolved = project_path("AEVE")
        except PolicyError as exc:
            self.fail(f"AEVE alias {aliases['aeve']!r} is refused by config/policy.json: {exc}")
        self.assertEqual(resolved, Path(aliases["aeve"]).resolve())

    def test_shipped_policy_refuses_the_rejected_clone_location(self) -> None:
        with self.assertRaisesRegex(PolicyError, "outside allowed roots"):
            Policy().resolve_path(REJECTED_CLONE)


if __name__ == "__main__":
    unittest.main()
