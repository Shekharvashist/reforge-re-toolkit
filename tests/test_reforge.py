import json
import struct
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from reforge.analyze import analyze_target, detect_type, extract_strings
from reforge.mcp_server import handle_request
from reforge.report import render_markdown


def fake_elf() -> bytes:
    header = bytearray(64)
    header[0:4] = b"\x7fELF"
    header[4] = 2  # 64-bit
    header[5] = 1  # little endian
    struct.pack_into("<HH", header, 16, 3, 0x3E)  # shared object, x86-64
    struct.pack_into("<Q", header, 24, 0x1000)  # entry point
    return bytes(header) + b"https://example.com/api\x00login token here\x00"


def fake_pe() -> bytes:
    data = bytearray(512)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHI", data, 0x84, 0x8664, 1, 1700000000)
    struct.pack_into("<H", data, 0x80 + 20, 240)  # optional header size
    struct.pack_into("<H", data, 0x80 + 24, 0x20B)  # PE32+
    section = 0x80 + 24 + 240
    data[section:section + 5] = b".text"
    struct.pack_into("<IIII", data, section + 8, 100, 0x1000, 64, 448)
    return bytes(data)


class AnalyzeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_detect_and_analyze_elf(self):
        target = self.root / "libsample.so"
        target.write_bytes(fake_elf())
        report = analyze_target(target)
        self.assertTrue(report["kind"].startswith("ELF"))
        self.assertEqual(report["format_details"]["machine"], "x86-64")
        self.assertIn("https://example.com/api",
                      report["interesting_strings"]["urls"])
        self.assertIn("Evidence", render_markdown(report))

    def test_analyze_pe_sections(self):
        target = self.root / "sample.exe"
        target.write_bytes(fake_pe())
        report = analyze_target(target)
        self.assertEqual(report["format_details"]["machine"], "x86-64")
        self.assertEqual(
            report["format_details"]["section_details"][0]["name"], ".text"
        )

    def test_analyze_apk_zip(self):
        target = self.root / "app.apk"
        with zipfile.ZipFile(target, "w") as archive:
            archive.writestr("AndroidManifest.xml", "<manifest/>")
            archive.writestr("classes.dex", b"dex\n035\x00")
            archive.writestr("lib/arm64-v8a/libcore.so", fake_elf())
        report = analyze_target(target)
        self.assertEqual(report["kind"], "Android APK (ZIP container)")
        self.assertEqual(report["format_details"]["dex_files"], ["classes.dex"])
        claims = [f["claim"] for f in report["findings"]]
        self.assertTrue(any("Android app" in claim for claim in claims))

    def test_analyze_directory_package_json(self):
        app = self.root / "my-app"
        app.mkdir()
        (app / "package.json").write_text(json.dumps({
            "name": "my-app", "version": "1.0.0", "main": "main.js",
            "dependencies": {"electron": "^30.0.0"},
        }))
        (app / "main.js").write_text("console.log('hello')")
        report = analyze_target(app)
        self.assertEqual(report["package_json"]["name"], "my-app")
        self.assertIn("electron", report["package_json"]["dependencies"])

    def test_strings_utf16(self):
        data = "hello world".encode("utf-16-le") + b"\x00\x00plain string here"
        strings = extract_strings(data)
        self.assertIn("hello world", strings)
        self.assertIn("plain string here", strings)

    def test_detect_text(self):
        self.assertEqual(detect_type(b"just some text\n"), "Text / script")


class McpTests(unittest.TestCase):
    def test_initialize_and_tools_list(self):
        init = handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init["result"]["serverInfo"]["name"], "reforge")
        tools = handle_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = [t["name"] for t in tools["result"]["tools"]]
        self.assertEqual(names, ["analyze_target", "analyze_url"])

    def test_tools_call_analyze(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "note.txt"
            target.write_text("visit https://example.com for details")
            response = handle_request({
                "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {
                    "name": "analyze_target",
                    "arguments": {"path": str(target)},
                },
            })
            payload = json.loads(response["result"]["content"][0]["text"])
            self.assertEqual(payload["kind"], "Text / script")


if __name__ == "__main__":
    unittest.main()
