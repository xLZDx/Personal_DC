"""PDC-AEVE-01 regression: the AEVE alias configured in this checkout.

``config/projects.json``, ``config/policy.json`` and ``config/aeve_bridge.json`` are read from the
working tree of the checkout that contains this file, including any uncommitted edits. A run is evidence
about a commit only when it is made in a clean worktree of that commit. The checks, on the machine
running them:

* the alias is an absolute path that does not lie under ``D:\\Temp``;
* the configured path policy accepts it;
* ``src``, ``src\\aeve`` and ``profile_runtime.py`` do not resolve (for example through a junction) out of
  the resolved alias root;
* it holds ``src\\aeve\\profile_runtime.py``, whose file hash and whose ``src\\aeve`` Python source tree
  hash equal the configured pins.

Not checked here: importing or starting the AEVE runtime, the bridge's rejection of reparse points inside
the package, and the git state of the runtime clone. Windows only, because the alias and the policy roots
are Windows paths.
"""
from __future__ import annotations

import hashlib
import os
import unittest
from pathlib import Path, PureWindowsPath
from unittest import mock

from personal_dc import config
from personal_dc.aeve_bridge import AeveBridge
from personal_dc.policy import Policy, PolicyError
from personal_dc.projects import all_projects, project_path

REPO_ROOT = Path(__file__).resolve().parent.parent
# The access contract allows all of C: and D:, so this lies on another drive letter. Refusal is a comparison of
# the resolved path with the allowed roots, so the drive does not have to exist.
OUTSIDE_ALLOWED_DRIVES = r"Z:\AEVE_runtime\6787c8db"
# A temporary snapshot placed here vanished and caused the outage.
VOLATILE_ROOT = PureWindowsPath(r"D:\Temp")


@unittest.skipUnless(os.name == "nt", "Windows only: the AEVE alias and policy roots are Windows paths")
class AeveAliasPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        # An inherited PERSONAL_DC_HOME would silently read another checkout's configuration.
        environment = mock.patch.dict(os.environ)
        environment.start()
        self.addCleanup(environment.stop)
        os.environ.pop("PERSONAL_DC_HOME", None)
        self.assertEqual(config.home(), REPO_ROOT, "configuration must come from this checkout")

    def _configured_alias(self) -> str:
        aliases = {name.casefold(): path for name, path in all_projects().items()}
        self.assertIn("aeve", aliases)
        return aliases["aeve"]

    def _runtime_package(self) -> Path:
        alias = self._configured_alias()
        package = Path(alias) / "src" / "aeve"
        self.assertTrue(
            (package / "profile_runtime.py").is_file(),
            f"AEVE alias {alias!r} has no src\\aeve\\profile_runtime.py",
        )
        return package.resolve(strict=True)

    def test_configured_aeve_alias_is_absolute(self) -> None:
        alias = self._configured_alias()
        self.assertTrue(PureWindowsPath(alias).is_absolute(), f"AEVE alias {alias!r} is not absolute")

    def test_configured_aeve_alias_is_not_under_temp(self) -> None:
        alias = self._configured_alias()
        # Both the written form (with ".." collapsed) and the link-resolved target must be durable.
        for candidate in (os.path.normpath(alias), str(Path(alias).resolve())):
            self.assertFalse(
                PureWindowsPath(candidate).is_relative_to(VOLATILE_ROOT),
                f"AEVE alias {alias!r} lies under {VOLATILE_ROOT}: {candidate}",
            )

    def test_configured_aeve_alias_is_accepted_by_configured_policy(self) -> None:
        alias = self._configured_alias()
        try:
            resolved = project_path("AEVE")
        except PolicyError as exc:
            self.fail(f"AEVE alias {alias!r} is refused by config/policy.json: {exc}")
        self.assertEqual(resolved, Path(alias).resolve())

    def test_resolved_runtime_package_stays_inside_resolved_alias_root(self) -> None:
        # The alias root can be durable while "src" or "src\aeve" is a junction leading elsewhere. The
        # bridge refuses that, so each resolved level must stay inside the one the bridge requires.
        package = self._runtime_package()
        root = Path(self._configured_alias()).resolve(strict=True)
        source_root = (root / "src").resolve(strict=True)
        runtime = (package / "profile_runtime.py").resolve(strict=True)
        for inner, outer in ((source_root, root), (package, source_root), (runtime, source_root)):
            self.assertTrue(inner.is_relative_to(outer), f"{inner} resolves outside {outer}")

    def test_resolved_runtime_file_matches_configured_pin(self) -> None:
        runtime = self._runtime_package() / "profile_runtime.py"
        self.assertEqual(
            hashlib.sha256(runtime.read_bytes()).hexdigest(),
            config.load_json("aeve_bridge.json")["expected_runtime_file_sha256"],
        )

    def test_resolved_source_tree_matches_configured_pin(self) -> None:
        # The bridge's own manifest function: it reads and hashes sources without importing them.
        _, tree_sha256 = AeveBridge._source_manifest(self._runtime_package())
        self.assertEqual(
            tree_sha256,
            config.load_json("aeve_bridge.json")["expected_aeve_source_tree_sha256"],
        )

    def test_configured_policy_refuses_a_location_outside_the_allowed_drives(self) -> None:
        with self.assertRaisesRegex(PolicyError, "outside allowed roots"):
            Policy().resolve_path(OUTSIDE_ALLOWED_DRIVES)


if __name__ == "__main__":
    unittest.main()
