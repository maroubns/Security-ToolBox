# 🔐 Security Toolbox

> A professional collection of cybersecurity utilities built with Python, applying secure coding practices and security validation techniques.

---

## 📋 Overview

Security Toolbox is a command-line suite of six independent cybersecurity tools. It is written in **pure Python standard library** (no external dependencies), runs on Linux, macOS, and Windows, and follows secure coding principles throughout.

| Tool | Command | Purpose |
|------|---------|---------|
| Password Analyzer | `password` | Strength analysis + secure password generation |
| Hash Tool | `hash` | Hash text/files, verify integrity (MD5→SHA-512) |
| Port Scanner | `portscan` | TCP connect scan with service detection |
| Encoder / Decoder | `encode` | Base64, URL, Hex, ROT13, HTML encoding |
| IP Validator | `ipcheck` | IPv4/IPv6 validation and CIDR analysis |
| File Integrity | `integrity` | Create and verify cryptographic manifests |

---

## ⚙️ Requirements

- **Python 3.10+**
- No external packages (pure standard library)

---

## 🚀 Installation & Usage

```bash
# Clone or unzip the project
cd security_toolbox

# List all available tools
python main.py

# Get help for a specific tool
python main.py <tool> --help
```

---

## 🛠️ Tool Reference

### 1. Password Analyzer

Analyze a password's strength or generate cryptographically secure passwords.

```bash
# Analyze a password
python main.py password analyze "MyP@ssw0rd!"

# Generate one secure password (length 20)
python main.py password generate

# Generate 5 passwords of length 32, no symbols
python main.py password generate -l 32 --no-symbols -n 5
```

**Strength scoring** evaluates: length, character diversity, entropy (bits), and detects common patterns/dictionary words. Passwords are generated using `secrets.SystemRandom` — the cryptographically secure PRNG.

---

### 2. Hash Tool

Hash text or binary files. Supports: `md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512`.

```bash
# Hash a string with SHA-256 (default)
python main.py hash text "hello world"

# Hash with all algorithms
python main.py hash text "hello world" --all

# Hash a file
python main.py hash file /path/to/file.txt -a sha512

# Verify a hash (constant-time comparison — safe against timing attacks)
python main.py hash verify "hello world" 2cf24dba5fb0a30e26e83b2ac5b9e29e...
python main.py hash verify /path/to/file.txt <expected_hash> --file
```

> **Security note:** Hash verification uses `hmac.compare_digest()` to prevent timing-based side-channel attacks.

---

### 3. Port Scanner

Fast, threaded TCP connect scanner. Only scans hosts you have permission to test.

```bash
# Scan common ports on a host
python main.py portscan localhost

# Scan a port range
python main.py portscan 192.168.1.1 -p 1-1024

# Scan specific ports with a longer timeout
python main.py portscan example.com -p 22,80,443,8080 -t 2.0

# Adjust concurrency
python main.py portscan 10.0.0.1 -p 1-65535 --threads 200
```

> ⚠️ **Legal warning:** Only scan hosts and networks you own or have explicit written permission to test. Unauthorized port scanning may be illegal in your jurisdiction.

---

### 4. Encoder / Decoder

Encode or decode data using common schemes.

```bash
# Base64 encode (default)
python main.py encode encode "Hello, World!"

# URL decode
python main.py encode decode "Hello%2C%20World%21" -s url

# Hex encode
python main.py encode encode "secret" -s hex

# Show all encodings at once
python main.py encode encode "test data" --all

# HTML entity decode
python main.py encode decode "&lt;script&gt;" -s html
```

Available schemes: `base64`, `url`, `hex`, `rot13`, `html`

---

### 5. IP Validator

Validate, classify, and inspect IP addresses and CIDR ranges.

```bash
# Analyze an IPv4 address
python main.py ipcheck 192.168.1.1

# Analyze an IPv6 address
python main.py ipcheck ::1

# Analyze a CIDR network range
python main.py ipcheck 10.0.0.0/24

# Resolve a hostname + reverse DNS lookup
python main.py ipcheck example.com --resolve
```

Classification output includes: Public/Private/Loopback/Multicast/Link-local, version, netmask, host count for CIDR ranges, and reverse DNS.

---

### 6. File Integrity Checker

Create cryptographic manifests and verify files haven't been tampered with.

```bash
# Create a manifest for a directory
python main.py integrity create ./myproject -o manifest.json

# Create a manifest for specific files
python main.py integrity create file1.py file2.py -a sha512

# Verify files against the manifest
python main.py integrity verify manifest.json

# Display manifest contents
python main.py integrity show manifest.json
```

Manifests are JSON files storing file paths, sizes, and cryptographic hashes. Useful for detecting unauthorized modifications, supply-chain integrity checks, and deployment verification.

---

## 🔒 Security Principles Applied

| Principle | Implementation |
|-----------|----------------|
| **Secure randomness** | `secrets` module (CSPRNG) for password generation |
| **Timing-safe comparison** | `hmac.compare_digest()` for hash verification |
| **Input validation** | All user input is validated before processing |
| **No external dependencies** | Smaller attack surface; no supply-chain risk |
| **Principle of least privilege** | Tools only access what they need |
| **Defense in depth** | Multiple checks before network or file operations |
| **Error handling** | Exceptions caught; no sensitive info leaked in errors |

---

## 📁 Project Structure

```
security_toolbox/
├── main.py                  # CLI entry point & tool dispatcher
├── requirements.txt         # Dependencies (stdlib only)
├── README.md                # This file
└── tools/
    ├── __init__.py
    ├── base.py              # Abstract base class for all tools
    ├── password_analyzer.py # Password strength + generator
    ├── hash_tool.py         # Hashing + verification
    ├── port_scanner.py      # TCP port scanner
    ├── encoder.py           # Encode/decode utilities
    ├── ip_validator.py      # IP/network analysis
    └── file_integrity.py    # File manifest & verification
```

---

## 📄 License

This project is intended for educational and authorized security testing purposes only.  
**Always obtain explicit permission before scanning or testing systems you do not own.**

---

*Built with Python 3.10+ · Zero external dependencies · Secure by design*
