"""Track Docker intentions before launch and attempt every scoped cleanup even after failures."""

import re


class OwnedResources:
    def __init__(self, runner, prefix):
        if not re.fullmatch(r"ssi-owner-e2e-[0-9a-f]{10}", prefix):
            raise ValueError("Synthetic owner prefix required")
        self.run, self.prefix = runner, prefix
        self.containers, self.network = [], None

    def launch(self, name, arguments, **kwargs):
        if not name.startswith(self.prefix + "-") or not re.fullmatch(r"[a-z0-9-]+", name):
            raise ValueError("Owned synthetic container name required")
        self.containers.append(name)
        return self.run(
            ["docker", "run", "--name", name, "--label", "ssi.validation=" + self.prefix, *arguments], **kwargs
        )

    def _remove(self, kind, name):
        marker = (
            '{{index .Config.Labels "ssi.validation"}}' if kind == "container" else '{{index .Labels "ssi.validation"}}'
        )
        info = self.run(["docker", kind, "inspect", "--format", marker, name], check=False, timeout=15)
        if info.returncode:
            # Distinguish known absence from a failed daemon/inspect command before reporting cleanup.
            listing = ["docker", kind, "ls", "--format", "{{.Name}}" if kind == "network" else "{{.Names}}"]
            if kind == "container":
                listing.append("-a")
            listing += ["--filter", "name=^/?" + re.escape(name) + "$"]
            absent = self.run(listing, check=False, timeout=15)
            return absent.returncode == 0 and not absent.stdout.strip()
        if info.stdout.strip() != self.prefix:
            return False
        command = ["docker", "rm", "-f", "-v", name] if kind == "container" else ["docker", "network", "rm", name]
        return self.run(command, check=False, timeout=15).returncode == 0

    def cleanup(self):
        failures = []
        items = [("container", name) for name in reversed(self.containers)]
        if self.network:
            items.append(("network", self.network))
        for kind, name in items:
            try:
                removed = self._remove(kind, name)
            except Exception:
                removed = False
            if not removed:
                failures.append(name)
        return failures
