"""
IP Validator — Validate, classify, and inspect IPv4/IPv6 addresses.
"""

import ipaddress
import socket
from tools.base import BaseTool


class IPValidator(BaseTool):
    name = "ipcheck"
    description = "Validate and analyze IPv4/IPv6 addresses and CIDR ranges."

    def run(self, args: list) -> None:
        parser = self.get_parser()
        parser.add_argument("address", help="IP address, CIDR range, or hostname to analyze")
        parser.add_argument("--resolve", action="store_true",
                            help="Attempt reverse DNS lookup")

        parsed = parser.parse_args(args)
        self._analyze(parsed.address, parsed.resolve)

    def _analyze(self, address: str, resolve: bool) -> None:
        self.divider()
        self.info("IP / Network Analysis")
        self.divider()

        # Try as network (CIDR)
        if "/" in address:
            self._analyze_network(address)
            return

        # Try as IP address
        try:
            ip = ipaddress.ip_address(address)
            self._analyze_ip(ip, resolve)
            return
        except ValueError:
            pass

        # Try as hostname
        self.result("Input", address)
        self.result("Type", "Hostname")
        try:
            resolved = socket.gethostbyname(address)
            self.result("Resolved IP", resolved)
            ip = ipaddress.ip_address(resolved)
            self._analyze_ip(ip, resolve, show_header=False)
        except socket.gaierror:
            self.error(f"Could not resolve hostname: {address}")
            self.divider()

    def _analyze_ip(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
                    resolve: bool, show_header: bool = True) -> None:
        if show_header:
            self.result("Address", str(ip))

        version = ip.version
        self.result("Version", f"IPv{version}")
        self.result("Compressed", ip.compressed)

        if version == 4:
            self.result("Packed (hex)", ip.packed.hex(":"))

        # Classification
        flags = []
        if ip.is_private:         flags.append("Private")
        if ip.is_loopback:        flags.append("Loopback")
        if ip.is_multicast:       flags.append("Multicast")
        if ip.is_link_local:      flags.append("Link-local")
        if ip.is_reserved:        flags.append("Reserved")
        if ip.is_unspecified:     flags.append("Unspecified")
        if not flags:             flags.append("Public / Global")

        self.result("Classification", ", ".join(flags))

        # Security notes
        self.divider()
        if ip.is_loopback:
            self.info("Loopback — only accessible on the local machine.")
        elif ip.is_private:
            self.info("Private range — not routable on the public internet.")
        elif ip.is_multicast:
            self.info("Multicast — sent to a group of hosts.")
        else:
            self.success("Public IP — routable on the internet.")

        # Reverse DNS
        if resolve:
            self.divider()
            try:
                host = socket.gethostbyaddr(str(ip))[0]
                self.result("Reverse DNS", host)
            except socket.herror:
                self.result("Reverse DNS", "No PTR record found")

        self.divider()

    def _analyze_network(self, cidr: str) -> None:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError as e:
            self.error(f"Invalid CIDR notation: {e}")
            self.divider()
            return

        self.result("Network", str(net))
        self.result("Version", f"IPv{net.version}")
        self.result("Network address", str(net.network_address))
        self.result("Broadcast", str(net.broadcast_address) if net.version == 4 else "N/A")
        self.result("Netmask", str(net.netmask) if net.version == 4 else str(net.prefixlen))
        self.result("Prefix length", f"/{net.prefixlen}")
        self.result("Total hosts", f"{net.num_addresses:,}")
        self.result("Usable hosts", f"{max(0, net.num_addresses - 2):,}" if net.version == 4 else f"{net.num_addresses:,}")

        # Show first 5 and last host
        hosts = list(net.hosts())
        if hosts:
            self.divider()
            self.info("Host range sample:")
            for h in hosts[:3]:
                print(f"     {h}")
            if len(hosts) > 4:
                print(f"     ...")
                print(f"     {hosts[-1]}")

        self.divider()
