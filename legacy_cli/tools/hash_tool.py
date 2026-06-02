"""
Hash Tool — Hash text or files, and verify hash integrity.
"""

import hashlib
import hmac
import os
from tools.base import BaseTool

ALGORITHMS = ["md5", "sha1", "sha224", "sha256", "sha384", "sha512"]


class HashTool(BaseTool):
    name = "hash"
    description = "Hash text/files with MD5, SHA1, SHA256, SHA512. Verify hashes."

    def run(self, args: list) -> None:
        parser = self.get_parser()
        sub = parser.add_subparsers(dest="action")

        # text sub-command
        p_text = sub.add_parser("text", help="Hash a string")
        p_text.add_argument("data", help="Text to hash")
        p_text.add_argument("-a", "--algorithm", choices=ALGORITHMS, default="sha256",
                            help="Hash algorithm (default: sha256)")
        p_text.add_argument("--all", action="store_true", dest="all_algos",
                            help="Show all algorithms at once")

        # file sub-command
        p_file = sub.add_parser("file", help="Hash a file")
        p_file.add_argument("path", help="Path to the file")
        p_file.add_argument("-a", "--algorithm", choices=ALGORITHMS, default="sha256")

        # verify sub-command
        p_verify = sub.add_parser("verify", help="Verify a hash matches expected")
        p_verify.add_argument("data", help="Text or file path to verify")
        p_verify.add_argument("expected", help="Expected hash value")
        p_verify.add_argument("-a", "--algorithm", choices=ALGORITHMS, default="sha256")
        p_verify.add_argument("--file", action="store_true", help="Treat data as a file path")

        parsed = parser.parse_args(args)

        if parsed.action == "text":
            self._hash_text(parsed.data, parsed.algorithm, parsed.all_algos)
        elif parsed.action == "file":
            self._hash_file(parsed.path, parsed.algorithm)
        elif parsed.action == "verify":
            self._verify(parsed.data, parsed.expected, parsed.algorithm, parsed.file)
        else:
            parser.print_help()

    # ── Implementations ───────────────────────────────────────────────────────

    def _hash_text(self, data: str, algo: str, all_algos: bool) -> None:
        self.divider()
        self.info("Text Hashing")
        self.divider()
        self.result("Input", data[:60] + ("…" if len(data) > 60 else ""))
        self.divider()

        algos = ALGORITHMS if all_algos else [algo]
        for a in algos:
            digest = hashlib.new(a, data.encode("utf-8")).hexdigest()
            self.result(a.upper(), digest)
        self.divider()

    def _hash_file(self, path: str, algo: str) -> None:
        if not os.path.isfile(path):
            self.error(f"File not found: {path}")
            return

        self.divider()
        self.info("File Hashing")
        self.divider()
        self.result("File", os.path.basename(path))
        self.result("Size", f"{os.path.getsize(path):,} bytes")
        self.divider()

        h = hashlib.new(algo)
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        self.result(algo.upper(), h.hexdigest())
        self.divider()

    def _verify(self, data: str, expected: str, algo: str, is_file: bool) -> None:
        self.divider()
        self.info("Hash Verification")
        self.divider()

        if is_file:
            if not os.path.isfile(data):
                self.error(f"File not found: {data}")
                return
            h = hashlib.new(algo)
            with open(data, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            computed = h.hexdigest()
        else:
            computed = hashlib.new(algo, data.encode("utf-8")).hexdigest()

        self.result("Algorithm", algo.upper())
        self.result("Computed", computed)
        self.result("Expected", expected)
        self.divider()

        # Constant-time comparison to prevent timing attacks
        if hmac.compare_digest(computed.lower(), expected.lower()):
            self.success("MATCH — Integrity verified ✓")
        else:
            self.warning("MISMATCH — Integrity check FAILED ✗")
        self.divider()
