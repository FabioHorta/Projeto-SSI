"""Test failure/interruption cleanup without contacting Docker or reading private test material."""

import importlib.util
from pathlib import Path
from types import SimpleNamespace
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]


class OwnerFixtureTests(unittest.TestCase):
    def module(self):
        spec = importlib.util.spec_from_file_location(
            "owner_fixture_lifecycle", ROOT / "integration/owner-flow/owner_fixture_lifecycle.py"
        )
        value = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(value)
        return value

    def test_launch_is_tracked_before_a_docker_timeout(self):
        module = self.module()
        calls = []

        def runner(command, **kwargs):
            calls.append(command)
            if command[:2] == ["docker", "run"]:
                raise subprocess.TimeoutExpired(command, 1)
            return SimpleNamespace(returncode=0, stdout="ssi-owner-e2e-0123456789\n")

        owned = module.OwnedResources(runner, "ssi-owner-e2e-0123456789")
        with self.assertRaises(subprocess.TimeoutExpired):
            owned.launch("ssi-owner-e2e-0123456789-mc-1", ["--rm", "synthetic-image"])
        self.assertEqual(owned.cleanup(), [])
        self.assertTrue(any(c[:3] == ["docker", "rm", "-f"] for c in calls))
        self.assertIn("--label", calls[0])

    def test_cleanup_continues_after_one_failure_and_preserves_foreign_resources(self):
        module = self.module()
        prefix = "ssi-owner-e2e-0123456789"
        calls = []

        def runner(command, **kwargs):
            calls.append(command)
            if command[:3] == ["docker", "rm", "-f"] and command[-1].endswith("-mc"):
                raise subprocess.TimeoutExpired(command, 1)
            label = "unrelated" if command[-1].endswith("-foreign") else prefix
            return SimpleNamespace(returncode=0, stdout=label + "\n")

        owned = module.OwnedResources(runner, prefix)
        owned.containers = [prefix + "-db", prefix + "-foreign", prefix + "-mc"]
        owned.network = prefix + "-network"
        failures = owned.cleanup()
        self.assertEqual(len(failures), 2)
        self.assertTrue(any(c[:3] == ["docker", "rm", "-f"] and c[-1].endswith("-db") for c in calls))
        self.assertFalse(any(c[:3] == ["docker", "rm", "-f"] and c[-1].endswith("-foreign") for c in calls))
        self.assertTrue(any(c[:3] == ["docker", "network", "rm"] for c in calls))


if __name__ == "__main__":
    unittest.main()
