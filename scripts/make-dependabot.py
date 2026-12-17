#!/usr/bin/env python3
"""Build a .github/dependabot.yml from a repo's file list (stdin: one path per line).
Dependabot then opens weekly PRs that update outdated / vulnerable dependencies."""
import sys
from collections import defaultdict
from pathlib import PurePosixPath

MANIFESTS = {
    "package.json": "npm", "requirements.txt": "pip", "pyproject.toml": "pip", "Pipfile": "pip",
    "setup.py": "pip", "go.mod": "gomod", "Cargo.toml": "cargo", "Gemfile": "bundler",
    "composer.json": "composer", "pom.xml": "maven", "build.gradle": "gradle",
    "build.gradle.kts": "gradle", "Dockerfile": "docker", "pubspec.yaml": "pub",
}
SKIP = ("node_modules/", "vendor/", "venv/", ".venv/", "dist/", "build/", "site-packages/")

dirs = defaultdict(set)
for line in sys.stdin:
    path = line.strip()
    if not path or any(s in path for s in SKIP):
        continue
    p = PurePosixPath(path)
    name = p.name
    eco = MANIFESTS.get(name)
    if eco is None and name.startswith("requirements") and name.endswith(".txt"):
        eco = "pip"
    if eco is None and name.endswith(".csproj"):
        eco = "nuget"
    if eco:
        dirs[eco].add("/" + str(p.parent).lstrip(".").lstrip("/"))
    if path.startswith(".github/workflows/"):
        dirs["github-actions"].add("/")

if not dirs:
    sys.exit(1)
out = ["# Created by Code Scanner Bot: Dependabot opens weekly PRs that update", "# outdated and vulnerable dependencies (one grouped PR per ecosystem).",
       "version: 2", "updates:"]
for eco in sorted(dirs):
    out += [f'  - package-ecosystem: "{eco}"', "    directories:"]
    out += [f'      - "{d}"' for d in sorted(dirs[eco])]
    out += ["    schedule:", '      interval: "weekly"', "    open-pull-requests-limit: 5",
            "    groups:", f"      {eco.replace('-', '_')}-updates:", '        patterns: ["*"]']
print("\n".join(out))
