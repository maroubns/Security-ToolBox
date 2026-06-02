"""
File Integrity Checker — Create and verify cryptographic manifests.
"""

import hashlib
import json
import os
import time
from tools.base import BaseTool

DEFAULT_ALGO = "sha256"
MANIFEST_FILE = "integrity_manifest.json"


class FileIntegrityChecker(BaseTool):
    name = "integrity"
    description = "Create or verify a SHA-256 integrity manifest for files."

    def run(self, args: list) -> None:
        parser = self.get_parser()
        sub = parser.add_subparsers(dest="action")

        # create sub-command
        p_create = sub.add_parser("create", help="Create an integrity manifest")
        p_create.add_argument("paths", nargs="+", help="Files or directories to include")
        p_create.add_argument("-o", "--output", default=MANIFEST_FILE,
                              help=f"Output manifest file (default: {MANIFEST_FILE})")
        p_create.add_argument("-a", "--algorithm", default=DEFAULT_ALGO,
                              choices=["sha256", "sha512", "sha1", "md5"],
                              help="Hash algorithm (default: sha256)")

        # verify sub-command
        p_verify = sub.add_parser("verify", help="Verify files against a manifest")
        p_verify.add_argument("manifest", nargs="?", default=MANIFEST_FILE,
                              help=f"Manifest file to verify against (default: {MANIFEST_FILE})")

        # show sub-command
        p_show = sub.add_parser("show", help="Display manifest contents")
        p_show.add_argument("manifest", nargs="?", default=MANIFEST_FILE)

        parsed = parser.parse_args(args)

        if parsed.action == "create":
            self._create(parsed.paths, parsed.output, parsed.algorithm)
        elif parsed.action == "verify":
            self._verify(parsed.manifest)
        elif parsed.action == "show":
            self._show(parsed.manifest)
        else:
            parser.print_help()

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _hash_file(self, path: str, algo: str) -> str:
        h = hashlib.new(algo)
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()

    def _collect_files(self, paths: list) -> list[str]:
        files = []
        for p in paths:
            if os.path.isfile(p):
                files.append(os.path.abspath(p))
            elif os.path.isdir(p):
                for root, _, filenames in os.walk(p):
                    for fn in filenames:
                        files.append(os.path.abspath(os.path.join(root, fn)))
            else:
                self.warning(f"Skipping (not found): {p}")
        return sorted(files)

    # ── Create ────────────────────────────────────────────────────────────────

    def _create(self, paths: list, output: str, algo: str) -> None:
        self.divider()
        self.info("Creating Integrity Manifest")
        self.divider()

        files = self._collect_files(paths)
        if not files:
            self.error("No files found to process.")
            return

        manifest = {
            "meta": {
                "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "algorithm": algo,
                "file_count": len(files),
            },
            "files": {},
        }

        for fp in files:
            try:
                digest = self._hash_file(fp, algo)
                size = os.path.getsize(fp)
                manifest["files"][fp] = {"hash": digest, "size": size}
                self.result(os.path.basename(fp), digest[:32] + "…")
            except (IOError, PermissionError) as e:
                self.warning(f"Skipped {fp}: {e}")

        with open(output, "w") as f:
            json.dump(manifest, f, indent=2)

        self.divider()
        self.success(f"Manifest saved → {output}")
        self.result("Files indexed", str(len(manifest["files"])))
        self.result("Algorithm", algo.upper())
        self.divider()

    # ── Verify ────────────────────────────────────────────────────────────────

    def _verify(self, manifest_path: str) -> None:
        if not os.path.isfile(manifest_path):
            self.error(f"Manifest not found: {manifest_path}")
            return

        self.divider()
        self.info("Verifying File Integrity")
        self.divider()

        with open(manifest_path) as f:
            manifest = json.load(f)

        algo = manifest["meta"]["algorithm"]
        files = manifest["files"]
        ok = 0
        modified = []
        missing = []

        for fp, info in files.items():
            if not os.path.isfile(fp):
                missing.append(fp)
                self.warning(f"MISSING   {os.path.basename(fp)}")
                continue
            computed = self._hash_file(fp, algo)
            if computed == info["hash"]:
                ok += 1
                self.success(f"OK        {os.path.basename(fp)}")
            else:
                modified.append(fp)
                self.error(f"MODIFIED  {os.path.basename(fp)}")

        self.divider()
        self.result("Total files", str(len(files)))
        self.result("Passed", str(ok))
        self.result("Modified", str(len(modified)))
        self.result("Missing", str(len(missing)))
        self.divider()

        if not modified and not missing:
            self.success("All files intact — integrity verified ✓")
        else:
            self.warning("Integrity check FAILED — review the results above.")
        self.divider()

    # ── Show ──────────────────────────────────────────────────────────────────

    def _show(self, manifest_path: str) -> None:
        if not os.path.isfile(manifest_path):
            self.error(f"Manifest not found: {manifest_path}")
            return

        with open(manifest_path) as f:
            manifest = json.load(f)

        self.divider()
        self.info("Manifest Contents")
        self.divider()
        meta = manifest["meta"]
        self.result("Created at", meta.get("created_at", "N/A"))
        self.result("Algorithm", meta.get("algorithm", "N/A").upper())
        self.result("File count", str(meta.get("file_count", 0)))
        self.divider()

        for fp, info in manifest["files"].items():
            print(f"  {os.path.basename(fp)}")
            print(f"    Hash : {info['hash']}")
            print(f"    Size : {info['size']:,} bytes")
        self.divider()
