"""
Base class for all Security Toolbox tools.
"""

import argparse
from abc import ABC, abstractmethod


class BaseTool(ABC):
    """Abstract base class that every tool inherits from."""

    name: str = "base"
    description: str = ""

    def get_parser(self) -> argparse.ArgumentParser:
        parser = argparse.ArgumentParser(
            prog=f"python main.py {self.name}",
            description=f"  {self.description}",
            formatter_class=argparse.RawDescriptionHelpFormatter,
        )
        return parser

    @abstractmethod
    def run(self, args: list) -> None:
        """Parse args and execute the tool logic."""

    # ── Shared output helpers ────────────────────────────────────────────────

    @staticmethod
    def success(msg: str) -> None:
        print(f"  [+] {msg}")

    @staticmethod
    def info(msg: str) -> None:
        print(f"  [*] {msg}")

    @staticmethod
    def warning(msg: str) -> None:
        print(f"  [!] {msg}")

    @staticmethod
    def error(msg: str) -> None:
        print(f"  [-] {msg}")

    @staticmethod
    def result(label: str, value: str) -> None:
        print(f"  {'':>2}{label:<22}: {value}")

    @staticmethod
    def divider() -> None:
        print("  " + "─" * 56)
