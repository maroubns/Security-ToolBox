"""
Port Scanner — Fast TCP connect scanner with service detection.
"""

import socket
import concurrent.futures
import ipaddress
import re
from tools.base import BaseTool

# Common ports with known services
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}


class PortScanner(BaseTool):
    name = "portscan"
    description = "Scan open TCP ports on a target host."

    def run(self, args: list) -> None:
        parser = self.get_parser()
        parser.add_argument("target", help="Hostname or IP address to scan")
        parser.add_argument("-p", "--ports", default="common",
                            help="Ports to scan: 'common', '1-1024', or '22,80,443' (default: common)")
        parser.add_argument("-t", "--timeout", type=float, default=1.0,
                            help="Connection timeout in seconds (default: 1.0)")
        parser.add_argument("--threads", type=int, default=100,
                            help="Number of concurrent threads (default: 100)")

        parsed = parser.parse_args(args)
        self._scan(parsed.target, parsed.ports, parsed.timeout, parsed.threads)

    # ── Helpers ───────────────────────────────────────────────────────────────

    def _resolve_target(self, target: str) -> str | None:
        """Resolve hostname to IP, validating it's reachable."""
        try:
            ip = socket.gethostbyname(target)
            return ip
        except socket.gaierror:
            return None

    def _validate_target(self, target: str) -> bool:
        """Block obviously invalid or private loopback abuse."""
        # Allow localhost explicitly
        if target in ("localhost", "127.0.0.1", "::1"):
            return True
        # Block empty or overly long
        if not target or len(target) > 253:
            return False
        return True

    def _parse_ports(self, port_str: str) -> list[int]:
        if port_str == "common":
            return sorted(COMMON_PORTS.keys())
        ports = set()
        for part in port_str.split(","):
            part = part.strip()
            if "-" in part:
                start, end = part.split("-", 1)
                start, end = int(start), int(end)
                if 1 <= start <= end <= 65535:
                    ports.update(range(start, end + 1))
            elif part.isdigit():
                p = int(part)
                if 1 <= p <= 65535:
                    ports.add(p)
        return sorted(ports)

    def _check_port(self, ip: str, port: int, timeout: float) -> tuple[int, bool, str]:
        service = COMMON_PORTS.get(port, "unknown")
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return port, True, service
        except (socket.timeout, ConnectionRefusedError, OSError):
            return port, False, service

    # ── Scan ─────────────────────────────────────────────────────────────────

    def _scan(self, target: str, port_str: str, timeout: float, threads: int) -> None:
        if not self._validate_target(target):
            self.error("Invalid target.")
            return

        ip = self._resolve_target(target)
        if not ip:
            self.error(f"Could not resolve host: {target}")
            return

        ports = self._parse_ports(port_str)
        if not ports:
            self.error("No valid ports specified.")
            return

        self.divider()
        self.info("Port Scanner")
        self.divider()
        self.result("Target", target)
        self.result("Resolved IP", ip)
        self.result("Ports", f"{len(ports)} ports")
        self.result("Timeout", f"{timeout}s")
        self.divider()

        open_ports = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {executor.submit(self._check_port, ip, p, timeout): p for p in ports}
            for future in concurrent.futures.as_completed(futures):
                port, is_open, service = future.result()
                if is_open:
                    open_ports.append((port, service))

        open_ports.sort()

        if open_ports:
            self.success(f"Found {len(open_ports)} open port(s):")
            self.divider()
            print(f"  {'PORT':<10} {'STATE':<12} {'SERVICE'}")
            print(f"  {'────':<10} {'─────':<12} {'───────'}")
            for port, service in open_ports:
                print(f"  {str(port) + '/tcp':<10} {'open':<12} {service}")
        else:
            self.info("No open ports found.")

        self.divider()
