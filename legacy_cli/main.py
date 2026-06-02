#!/usr/bin/env python3
"""
Security Toolbox - Main Entry Point
A collection of cybersecurity utilities with secure coding practices.
"""

import argparse
import sys
from tools.password_analyzer import PasswordAnalyzer
from tools.hash_tool import HashTool
from tools.port_scanner import PortScanner
from tools.encoder import EncoderDecoder
from tools.ip_validator import IPValidator
from tools.file_integrity import FileIntegrityChecker

BANNER = r"""
╔══════════════════════════════════════════════════════════╗
║                                                          ║
║    ███████╗███████╗ ██████╗    ████████╗██████╗          ║
║    ██╔════╝██╔════╝██╔════╝       ██╔══╝██╔══██╗         ║
║    ███████╗█████╗  ██║            ██║   ██████╔╝         ║
║    ╚════██║██╔══╝  ██║            ██║   ██╔══██╗         ║
║    ███████║███████╗╚██████╗       ██║   ██████╔╝         ║
║    ╚══════╝╚══════╝ ╚═════╝       ╚═╝   ╚═════╝          ║
║                                                          ║
║              S E C U R I T Y   T O O L B O X            ║
║          Cybersecurity Utilities — v1.0.0                ║
╚══════════════════════════════════════════════════════════╝
"""

TOOLS = {
    "password": {
        "desc": "Analyze password strength and generate secure passwords",
        "class": PasswordAnalyzer,
    },
    "hash": {
        "desc": "Hash data using MD5, SHA1, SHA256, SHA512, bcrypt",
        "class": HashTool,
    },
    "portscan": {
        "desc": "Scan open ports on a host (TCP connect scan)",
        "class": PortScanner,
    },
    "encode": {
        "desc": "Encode/decode data: Base64, URL, Hex, ROT13",
        "class": EncoderDecoder,
    },
    "ipcheck": {
        "desc": "Validate and get information about IP addresses",
        "class": IPValidator,
    },
    "integrity": {
        "desc": "Check file integrity using cryptographic hashes",
        "class": FileIntegrityChecker,
    },
}


def print_banner():
    print(BANNER)


def list_tools():
    print_banner()
    print("  Available Tools:\n")
    for name, info in TOOLS.items():
        print(f"  {'[' + name + ']':<14}  {info['desc']}")
    print("\n  Usage:  python main.py <tool> [options]")
    print("  Help:   python main.py <tool> --help\n")


def main():
    if len(sys.argv) < 2 or sys.argv[1] in ("-l", "--list"):
        list_tools()
        return

    tool_name = sys.argv[1].lower()

    if tool_name not in TOOLS:
        print(f"\n  [!] Unknown tool: '{tool_name}'")
        print(f"  [*] Run 'python main.py --list' to see available tools.\n")
        sys.exit(1)

    tool_class = TOOLS[tool_name]["class"]
    tool_instance = tool_class()
    tool_instance.run(sys.argv[2:])


if __name__ == "__main__":
    main()
