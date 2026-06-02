"""
Encoder / Decoder — Base64, URL, Hex, ROT13, HTML entities.
"""

import base64
import binascii
import codecs
import html
import urllib.parse
from tools.base import BaseTool

SCHEMES = ["base64", "url", "hex", "rot13", "html"]


class EncoderDecoder(BaseTool):
    name = "encode"
    description = "Encode or decode data: Base64, URL, Hex, ROT13, HTML."

    def run(self, args: list) -> None:
        parser = self.get_parser()
        parser.add_argument("mode", choices=["encode", "decode"], help="Operation mode")
        parser.add_argument("data", help="Data to encode or decode")
        parser.add_argument("-s", "--scheme", choices=SCHEMES, default="base64",
                            help="Encoding scheme (default: base64)")
        parser.add_argument("--all", action="store_true", dest="all_schemes",
                            help="Apply all schemes at once (encode only)")

        parsed = parser.parse_args(args)

        is_encode = parsed.mode == "encode"
        schemes = SCHEMES if parsed.all_schemes and is_encode else [parsed.scheme]

        self.divider()
        self.info(f"{'Encoding' if is_encode else 'Decoding'} — {', '.join(s.upper() for s in schemes)}")
        self.divider()
        self.result("Input", parsed.data[:60] + ("…" if len(parsed.data) > 60 else ""))
        self.divider()

        for scheme in schemes:
            try:
                output = self._process(parsed.data, scheme, is_encode)
                self.result(scheme.upper(), output)
            except Exception as e:
                self.result(scheme.upper(), f"[Error] {e}")

        self.divider()

    # ── Processing ────────────────────────────────────────────────────────────

    def _process(self, data: str, scheme: str, encode: bool) -> str:
        if scheme == "base64":
            if encode:
                return base64.b64encode(data.encode()).decode()
            else:
                decoded = base64.b64decode(data.encode())
                return decoded.decode("utf-8", errors="replace")

        elif scheme == "url":
            if encode:
                return urllib.parse.quote(data, safe="")
            else:
                return urllib.parse.unquote(data)

        elif scheme == "hex":
            if encode:
                return data.encode().hex()
            else:
                return bytes.fromhex(data).decode("utf-8", errors="replace")

        elif scheme == "rot13":
            # ROT13 is symmetric — encode == decode
            return codecs.encode(data, "rot_13")

        elif scheme == "html":
            if encode:
                return html.escape(data, quote=True)
            else:
                return html.unescape(data)

        raise ValueError(f"Unknown scheme: {scheme}")
