"""
Password Analyzer — Strength analysis + secure password generator.
"""

import argparse
import re
import secrets
import string
from tools.base import BaseTool


class PasswordAnalyzer(BaseTool):
    name = "password"
    description = "Analyze password strength or generate a secure password."

    # Patterns that indicate weak passwords
    COMMON_PATTERNS = [
        r"^(password|pass|pwd|admin|root|user|login|letmein|welcome|monkey|dragon)$",
        r"^[0-9]+$",          # digits only
        r"^[a-zA-Z]+$",       # letters only
        r"(.)\1{3,}",         # 4+ repeated chars
        r"(012|123|234|345|456|567|678|789|abc|bcd|cde|qwerty|azerty)",
    ]

    def run(self, args: list) -> None:
        parser = self.get_parser()
        sub = parser.add_subparsers(dest="action")

        # analyze sub-command
        p_analyze = sub.add_parser("analyze", help="Analyze a password's strength")
        p_analyze.add_argument("password", help="Password to analyze")

        # generate sub-command
        p_gen = sub.add_parser("generate", help="Generate a secure random password")
        p_gen.add_argument("-l", "--length", type=int, default=20, help="Length (default: 20)")
        p_gen.add_argument("--no-symbols", action="store_true", help="Exclude special characters")
        p_gen.add_argument("-n", "--count", type=int, default=1, help="Number of passwords to generate")

        parsed = parser.parse_args(args)

        if parsed.action == "analyze":
            self._analyze(parsed.password)
        elif parsed.action == "generate":
            self._generate(parsed.length, parsed.no_symbols, parsed.count)
        else:
            parser.print_help()

    # ── Analyze ──────────────────────────────────────────────────────────────

    def _analyze(self, password: str) -> None:
        self.divider()
        self.info("Password Analysis")
        self.divider()

        length = len(password)
        has_upper = bool(re.search(r"[A-Z]", password))
        has_lower = bool(re.search(r"[a-z]", password))
        has_digit = bool(re.search(r"\d", password))
        has_symbol = bool(re.search(r"[^a-zA-Z0-9]", password))
        has_common_pattern = any(
            re.search(p, password, re.IGNORECASE) for p in self.COMMON_PATTERNS
        )

        # Entropy estimate
        pool = 0
        if has_upper:
            pool += 26
        if has_lower:
            pool += 26
        if has_digit:
            pool += 10
        if has_symbol:
            pool += 32
        import math
        entropy = length * math.log2(pool) if pool else 0

        score = self._score(length, has_upper, has_lower, has_digit, has_symbol, has_common_pattern, entropy)

        self.result("Length", str(length))
        self.result("Uppercase", "✓" if has_upper else "✗")
        self.result("Lowercase", "✓" if has_lower else "✗")
        self.result("Digits", "✓" if has_digit else "✗")
        self.result("Special chars", "✓" if has_symbol else "✗")
        self.result("Common pattern", "✗ DETECTED" if has_common_pattern else "✓ None")
        self.result("Entropy (bits)", f"~{entropy:.1f}")
        self.divider()

        label, color = self._strength_label(score)
        self.result("Strength", label)
        self.result("Score", f"{score}/100")
        self.divider()

        self._print_recommendations(length, has_upper, has_lower, has_digit, has_symbol, has_common_pattern)

    def _score(self, length, upper, lower, digit, symbol, common, entropy) -> int:
        score = 0
        # Length
        if length >= 8:   score += 10
        if length >= 12:  score += 15
        if length >= 16:  score += 15
        if length >= 20:  score += 10
        # Complexity
        if upper:   score += 10
        if lower:   score += 10
        if digit:   score += 10
        if symbol:  score += 15
        # Entropy
        if entropy > 40:  score += 5
        if entropy > 60:  score += 5
        if entropy > 80:  score += 5
        # Penalty
        if common: score -= 30
        return max(0, min(score, 100))

    @staticmethod
    def _strength_label(score: int):
        if score >= 80: return "STRONG  🟢", "green"
        if score >= 55: return "MODERATE  🟡", "yellow"
        if score >= 30: return "WEAK  🟠", "orange"
        return "VERY WEAK  🔴", "red"

    def _print_recommendations(self, length, upper, lower, digit, symbol, common):
        tips = []
        if length < 12:  tips.append("Use at least 12 characters.")
        if not upper:    tips.append("Add uppercase letters (A-Z).")
        if not lower:    tips.append("Add lowercase letters (a-z).")
        if not digit:    tips.append("Add digits (0-9).")
        if not symbol:   tips.append("Add special characters (!@#$...).")
        if common:       tips.append("Avoid common words or patterns.")

        if tips:
            self.warning("Recommendations:")
            for t in tips:
                print(f"     • {t}")
        else:
            self.success("No recommendations — this password looks solid!")
        self.divider()

    # ── Generate ─────────────────────────────────────────────────────────────

    def _generate(self, length: int, no_symbols: bool, count: int) -> None:
        if length < 8:
            self.error("Minimum length is 8.")
            return

        charset = string.ascii_letters + string.digits
        if not no_symbols:
            charset += "!@#$%^&*()-_=+[]{}|;:,.<>?"

        self.divider()
        self.info(f"Generated Password{'s' if count > 1 else ''}")
        self.divider()

        for i in range(count):
            # Guarantee at least one of each required category
            pwd = []
            pwd.append(secrets.choice(string.ascii_uppercase))
            pwd.append(secrets.choice(string.ascii_lowercase))
            pwd.append(secrets.choice(string.digits))
            if not no_symbols:
                pwd.append(secrets.choice("!@#$%^&*()-_=+"))
            while len(pwd) < length:
                pwd.append(secrets.choice(charset))
            secrets.SystemRandom().shuffle(pwd)
            print(f"  {'':>2}{'Password ' + str(i+1) if count > 1 else 'Password':<22}: {''.join(pwd)}")

        self.divider()
        self.info(f"Length: {length} | Symbols: {'No' if no_symbols else 'Yes'}")
        self.divider()
