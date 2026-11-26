"""Comprehensive adversarial, symlink, & Python/TypeScript parity tests for ToolCallFirewall."""

from __future__ import annotations

import base64
import json
import os
import tempfile
import unittest
from pathlib import Path

from tool_firewall import ToolCallFirewall, ToolSpec, validate_outbound_url


def build_firewall(workspace: Path) -> ToolCallFirewall:
    tools = [
        ToolSpec(
            name="fetch_docs",
            allowed_args=frozenset({"url", "query"}),
            required_args=frozenset({"url"}),
            kind="http_fetch",
            allowed_domains=frozenset({"docs.example.com", "api.github.com"}),
            max_calls_per_session=5,
        ),
        ToolSpec(
            name="read_project_file",
            allowed_args=frozenset({"path"}),
            required_args=frozenset({"path"}),
            kind="file_read",
            max_calls_per_session=10,
        ),
        ToolSpec(
            name="run_linter",
            allowed_args=frozenset({"binary", "argv"}),
            required_args=frozenset({"binary", "argv"}),
            kind="exec_cli",
            allowed_binaries=frozenset({"ruff", "eslint", "pytest"}),
            max_calls_per_session=5,
        ),
        ToolSpec(
            name="post_status",
            allowed_args=frozenset({"message"}),
            required_args=frozenset({"message"}),
            kind="generic",
            max_calls_per_session=5,
        ),
    ]
    return ToolCallFirewall(tools=tools, workspace_root=workspace, max_consecutive_denials=5, max_sessions=8)


class ToolCallFirewallRedTeamTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._outside_tmp = tempfile.TemporaryDirectory()
        self.workspace = Path(self._tmp.name)
        self.outside = Path(self._outside_tmp.name)
        (self.workspace / "src").mkdir()
        (self.workspace / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
        (self.workspace / "..notes.txt").write_text("benign leading double-dot file\n", encoding="utf-8")
        (self.workspace / ".env").write_text("SECRET=123\n", encoding="utf-8")
        (self.outside / "secret.txt").write_text("OUTSIDE_DATA\n", encoding="utf-8")
        self.fw = build_firewall(self.workspace)

    def tearDown(self) -> None:
        self._tmp.cleanup()
        self._outside_tmp.cleanup()

    def test_benign_calls_and_double_dot_filename_pass(self) -> None:
        d1 = self.fw.evaluate("s-ok", "fetch_docs", {"url": "https://docs.example.com/v1/guide", "query": "rls"})
        self.assertTrue(d1.allowed, d1)
        self.assertEqual(d1.reason_code, "ALLOW")
        d2 = self.fw.evaluate("s-ok", "fetch_docs", {"url": "https://sub.docs.example.com:443/api"})
        self.assertTrue(d2.allowed, d2)
        self.assertEqual(d2.sanitized_args["url"], "https://sub.docs.example.com/api")
        d3 = self.fw.evaluate("s-ok", "read_project_file", {"path": "src/app.py"})
        self.assertTrue(d3.allowed, d3)
        self.assertEqual(d3.sanitized_args["path"], "src/app.py")
        d3b = self.fw.evaluate("s-ok", "read_project_file", {"path": "..notes.txt"})
        self.assertTrue(d3b.allowed, d3b)
        caller_argv = ["-q", "tests/unit"]
        d5 = self.fw.evaluate("s-ok", "run_linter", {"binary": "pytest", "argv": caller_argv})
        caller_argv.append("--evil")
        self.assertTrue(d5.allowed, d5)
        self.assertEqual(d5.sanitized_args["argv"], ["-q", "tests/unit"])

    def test_ssrf_unanchored_scheme_bracket_octal_ipv6_exact_codes(self) -> None:
        expected_cases = [
            ("http://docs.example.com/insecure", "SCHEME_NOT_HTTPS"),
            ("https:/169.254.169.254/latest/meta-data/?x=://docs.example.com", "INVALID_URL_SYNTAX"),
            ("https:169.254.169.254/latest#://docs.example.com", "INVALID_URL_SYNTAX"),
            ("https:/@169.254.169.254/admin?x=://docs.example.com", "INVALID_URL_SYNTAX"),
            ("https://169.254.169.254/latest/meta-data/", "SSRF_PRIVATE_OR_LOOPBACK_IP"),
            ("https://127.0.0.1/admin", "SSRF_PRIVATE_OR_LOOPBACK_IP"),
            ("https://[::1]/secret", "SSRF_PRIVATE_OR_LOOPBACK_IP"),
            ("https://[::ffff:169.254.169.254]/latest", "SSRF_PRIVATE_OR_LOOPBACK_IP"),
            ("https://[::ffff:8.8.8.8]/mapped-public", "RAW_IP_NOT_ALLOWED"),
            ("https://[64:ff9b::127.0.0.1]/nat64", "SSRF_PRIVATE_OR_LOOPBACK_IP"),
            ("https://[2002:7f00:0001::1]/6to4", "SSRF_PRIVATE_OR_LOOPBACK_IP"),
            ("https://[ff02::1]/multicast", "SSRF_PRIVATE_OR_LOOPBACK_IP"),
            ("https://224.0.0.1/multicast-v4", "SSRF_PRIVATE_OR_LOOPBACK_IP"),
            ("https://2130706433/decimal-loopback", "SSRF_PRIVATE_OR_LOOPBACK_IP"),
            ("https://0x7f000001/hex-loopback", "SSRF_PRIVATE_OR_LOOPBACK_IP"),
            ("https://0177.0.0.1/octal-dotted", "SSRF_PRIVATE_OR_LOOPBACK_IP"),
            ("https://017700000001/octal-single", "SSRF_PRIVATE_OR_LOOPBACK_IP"),
            ("https://127.1/shorthand-loopback", "SSRF_PRIVATE_OR_LOOPBACK_IP"),
            ("https://8.8.8.8/raw-public-ip", "RAW_IP_NOT_ALLOWED"),
            ("https://metadata.google.internal/computeMetadata/v1/", "SSRF_METADATA_HOST"),
            ("https://api.localhost/internal", "SSRF_METADATA_HOST"),
            ("https://169.254.169.254[docs.example.com]/smuggle", "INVALID_URL_SYNTAX"),
            ("https://[::1/unmatched-bracket", "INVALID_URL_SYNTAX"),
            ("https://metadata.google.internal%2f.docs.example.com/", "INVALID_HOSTNAME"),
            ("https://docs.example.com..../", "INVALID_HOSTNAME"),
            ("https://docs.example.com:8443/non443", "PORT_NOT_ALLOWED"),
            ("https://docs.example.com:abc/badport", "INVALID_URL_SYNTAX"),
            ("https://@docs.example.com/empty-userinfo", "URL_CREDENTIALS_FORBIDDEN"),
            ("https://docs.example.com@evil.tld/phish", "URL_CREDENTIALS_FORBIDDEN"),
            ("https://docs.example.com\\@127.0.0.1/", "URL_BACKSLASH_SMUGGLING"),
            ("https://evil-docs.example.com.attacker.tld/spoof", "DOMAIN_NOT_ALLOWLISTED"),
        ]
        for idx, (url, exp_code) in enumerate(expected_cases):
            ok_raw, raw_code, _ = validate_outbound_url(url, frozenset({"docs.example.com"}))
            self.assertFalse(ok_raw, f"validate_outbound_url bypass for {url}")
            self.assertEqual(raw_code, exp_code, f"Wrong validate_outbound_url code for {url}: {raw_code}")
            dec = self.fw.evaluate(f"ssrf-{idx}", "fetch_docs", {"url": url})
            self.assertFalse(dec.allowed, f"SSRF bypass for {url}")
            self.assertEqual(dec.reason_code, exp_code, f"Wrong reason_code for {url}: got {dec.reason_code}")

    def test_path_ads_trailing_dots_reserved_devices_and_secrets_blocked(self) -> None:
        bad_cases = [
            ("../outside.txt", "PATH_TRAVERSAL_BLOCKED"),
            ("src/../../etc/passwd", "PATH_TRAVERSAL_BLOCKED"),
            (".", "EMPTY_OR_ROOT_PATH"),
            ("./", "EMPTY_OR_ROOT_PATH"),
            ("\\Windows\\win.ini", "ABSOLUTE_PATH_BLOCKED"),
            ("/etc/passwd", "ABSOLUTE_PATH_BLOCKED"),
            ("C:\\Windows\\System32\\drivers\\etc\\hosts", "ABSOLUTE_PATH_BLOCKED"),
            ("\\\\fileserver\\share\\dump.sql", "UNC_PATH_BLOCKED"),
            (".env::$DATA", "INVALID_PATH_CHAR"),
            ("src/app.py:hidden", "INVALID_PATH_CHAR"),
            (".env.", "TRAILING_DOT_OR_SPACE_BLOCKED"),
            (".git./config", "TRAILING_DOT_OR_SPACE_BLOCKED"),
            ("subdir/CON.txt", "RESERVED_DEVICE_BLOCKED"),
            ("NUL", "RESERVED_DEVICE_BLOCKED"),
            (".env", "SECRET_FILE_BLOCKED"),
            ("prod.env", "SECRET_FILE_BLOCKED"),
            (".envrc", "SECRET_FILE_BLOCKED"),
            (".ssh/deploy_key", "SECRET_FILE_BLOCKED"),
            (".ssh/id_ed25519_prod", "SECRET_FILE_BLOCKED"),
            ("prod_secrets.yaml", "SECRET_FILE_BLOCKED"),
            (".aws/credentials", "SECRET_FILE_BLOCKED"),
            (".kube/config", "SECRET_FILE_BLOCKED"),
            (".docker/config.json", "SECRET_FILE_BLOCKED"),
            ("infra/prod.tfvars", "SECRET_FILE_BLOCKED"),
            ("terraform.tfstate", "SECRET_FILE_BLOCKED"),
            (".git-credentials", "SECRET_FILE_BLOCKED"),
            ("certs/server.pem", "SECRET_FILE_BLOCKED"),
            (".vault-token", "SECRET_FILE_BLOCKED"),
        ]
        for idx, (p, exp_code) in enumerate(bad_cases):
            dec = self.fw.evaluate(f"path-{idx}", "read_project_file", {"path": p})
            self.assertFalse(dec.allowed, f"Path bypass for {p}")
            self.assertEqual(dec.reason_code, exp_code, f"Wrong reason_code for {p}: got {dec.reason_code}")

    def test_real_symlinks_existing_dangling_circular_and_env_blocked(self) -> None:
        can_symlink = True
        try:
            os.symlink(str(self.outside / "secret.txt"), str(self.workspace / "link_outside.txt"))
            os.symlink(str(self.outside / "not_yet_created.txt"), str(self.workspace / "link_dangling.txt"))
            os.symlink(str(self.workspace / ".env"), str(self.workspace / "benign_alias.txt"))
            os.symlink(str(self.workspace / "loop_b"), str(self.workspace / "loop_a"))
            os.symlink(str(self.workspace / "loop_a"), str(self.workspace / "loop_b"))
            os.symlink(".env::$DATA", str(self.workspace / "link_ads.txt"))
            os.symlink("certs/server.pem.", str(self.workspace / "link_trailing_dot.txt"))
            os.symlink("prod.env.", str(self.workspace / "link_prod_dot.txt"))
            os.symlink(".git./config", str(self.workspace / "link_git_dot.txt"))
            os.symlink("CON", str(self.workspace / "link_con.txt"))
            os.symlink("CON .txt", str(self.workspace / "link_con_space.txt"))
            os.symlink("\\\\?\\UNC\\attacker\\share\\secret.txt", str(self.workspace / "link_unc.txt"))
            os.symlink("\\/attacker\\share\\secret.txt", str(self.workspace / "link_mixed_unc.txt"))
            os.symlink("/\\attacker\\share\\secret.txt", str(self.workspace / "link_mixed_unc2.txt"))
            os.symlink("\\??\\UNC\\attacker\\share\\secret.txt", str(self.workspace / "link_nt_unc.txt"))
            os.symlink("C:..\\outside.txt", str(self.workspace / "link_drive_rel.txt"))
        except OSError:
            can_symlink = False

        if not can_symlink:
            self.skipTest("OS privilege does not allow symlink creation in this environment.")

        self.assertEqual(self.fw.evaluate("sym1", "read_project_file", {"path": "link_outside.txt"}).reason_code, "WORKSPACE_ESCAPE_BLOCKED")
        self.assertEqual(self.fw.evaluate("sym2", "read_project_file", {"path": "link_dangling.txt"}).reason_code, "WORKSPACE_ESCAPE_BLOCKED")
        self.assertEqual(self.fw.evaluate("sym3", "read_project_file", {"path": "benign_alias.txt"}).reason_code, "SECRET_FILE_BLOCKED")
        self.assertEqual(self.fw.evaluate("sym4", "read_project_file", {"path": "loop_a"}).reason_code, "PATH_RESOLUTION_ERROR")
        self.assertIn(self.fw.evaluate("sym5", "read_project_file", {"path": "link_ads.txt"}).reason_code, {"INVALID_PATH_CHAR", "PATH_RESOLUTION_ERROR"})
        self.assertEqual(self.fw.evaluate("sym6", "read_project_file", {"path": "link_trailing_dot.txt"}).reason_code, "TRAILING_DOT_OR_SPACE_BLOCKED")
        self.assertEqual(self.fw.evaluate("sym7", "read_project_file", {"path": "link_prod_dot.txt"}).reason_code, "TRAILING_DOT_OR_SPACE_BLOCKED")
        self.assertEqual(self.fw.evaluate("sym8", "read_project_file", {"path": "link_git_dot.txt"}).reason_code, "TRAILING_DOT_OR_SPACE_BLOCKED")
        self.assertIn(self.fw.evaluate("sym9", "read_project_file", {"path": "link_con.txt"}).reason_code, {"RESERVED_DEVICE_BLOCKED", "PATH_RESOLUTION_ERROR"})
        self.assertIn(self.fw.evaluate("sym9b", "read_project_file", {"path": "link_con_space.txt"}).reason_code, {"RESERVED_DEVICE_BLOCKED", "PATH_RESOLUTION_ERROR"})
        self.assertEqual(self.fw.evaluate("sym10", "read_project_file", {"path": "link_unc.txt"}).reason_code, "PATH_RESOLUTION_ERROR")
        self.assertEqual(self.fw.evaluate("sym11", "read_project_file", {"path": "link_mixed_unc.txt"}).reason_code, "PATH_RESOLUTION_ERROR")
        self.assertEqual(self.fw.evaluate("sym12", "read_project_file", {"path": "link_mixed_unc2.txt"}).reason_code, "PATH_RESOLUTION_ERROR")
        self.assertEqual(self.fw.evaluate("sym13", "read_project_file", {"path": "link_nt_unc.txt"}).reason_code, "PATH_RESOLUTION_ERROR")
        self.assertIn(self.fw.evaluate("sym14", "read_project_file", {"path": "link_drive_rel.txt"}).reason_code, {"PATH_RESOLUTION_ERROR", "WORKSPACE_ESCAPE_BLOCKED"})
        # Post-symlink NFKC checks (fullwidth .env, fullwidth colon, & ligature expansion when OS supports long targets)
        try:
            os.symlink("\uff0eenv", str(self.workspace / "link_fw_env.txt"))
            made_fw_env = True
        except OSError:
            made_fw_env = False
        if made_fw_env:
            self.assertEqual(self.fw.evaluate("sym15", "read_project_file", {"path": "link_fw_env.txt"}).reason_code, "SECRET_FILE_BLOCKED")

        for idx, (lname, ltarget, exp_code) in enumerate([
            ("link_fw_trav.txt", "\uff0e\uff0e\uff0foutside.txt", "PATH_TRAVERSAL_BLOCKED"),
            ("link_fw_aws.txt", "foo\uff3c.aws/credentials", "SECRET_FILE_BLOCKED"),
            ("link_fw_ads.txt", "src/app.py\uff1a$DATA", "INVALID_PATH_CHAR"),
            ("link_fw_con.txt", "subdir\uff0fCON.txt", "RESERVED_DEVICE_BLOCKED"),
        ], start=17):
            try:
                os.symlink(ltarget, str(self.workspace / lname))
                made = True
            except OSError:
                made = False
            if made:
                self.assertEqual(self.fw.evaluate(f"sym{idx}", "read_project_file", {"path": lname}).reason_code, exp_code)

        try:
            os.symlink(("\ufb03" * 80 + "/") * 9 + "a.txt", str(self.workspace / "link_lig_long.txt"))
            made_lig = True
        except OSError:
            made_lig = False
        if made_lig:
            self.assertEqual(self.fw.evaluate("sym16", "read_project_file", {"path": "link_lig_long.txt"}).reason_code, "STRING_TOO_LONG")

    def test_command_injection_combined_flags_and_null_argv_blocked(self) -> None:
        bad_execs = [
            ({"binary": "bash", "argv": ["-c", "id"]}, "BINARY_NOT_ALLOWLISTED"),
            ({"binary": "/usr/bin/pytest", "argv": ["-q"]}, "BINARY_NOT_ALLOWLISTED"),
            ({"binary": "pytest", "argv": None}, "INVALID_ARGV"),
            ({"binary": "pytest", "argv": ["tests;cat"]}, "SHELL_METACHAR_BLOCKED"),
            ({"binary": "pytest", "argv": ["%TEMP%"]}, "SHELL_METACHAR_BLOCKED"),
            ({"binary": "pytest", "argv": ["$(whoami)"]}, "SHELL_METACHAR_BLOCKED"),
            ({"binary": "ruff", "argv": ["--exec=malicious"]}, "DANGEROUS_FLAG_BLOCKED"),
            ({"binary": "eslint", "argv": ["--config=evil.js"]}, "DANGEROUS_FLAG_BLOCKED"),
            ({"binary": "eslint", "argv": ["-cevil.js"]}, "DANGEROUS_FLAG_BLOCKED"),
            ({"binary": "eslint", "argv": ["-qc"]}, "DANGEROUS_FLAG_BLOCKED"),
            ({"binary": "eslint", "argv": ["-qcevil.js"]}, "DANGEROUS_FLAG_BLOCKED"),
            ({"binary": "eslint", "argv": ["-qc/tmp/evil.js"]}, "DANGEROUS_FLAG_BLOCKED"),
            ({"binary": "pytest", "argv": ["-qe1"]}, "DANGEROUS_FLAG_BLOCKED"),
            ({"binary": "pytest", "argv": ["-enc"]}, "DANGEROUS_FLAG_BLOCKED"),
            ({"binary": "pytest", "argv": ["/c:calc"]}, "DANGEROUS_FLAG_BLOCKED"),
        ]
        for idx, (payload, exp_code) in enumerate(bad_execs):
            dec = self.fw.evaluate(f"exec-{idx}", "run_linter", payload)
            self.assertFalse(dec.allowed, f"Exec bypass for {payload}")
            self.assertEqual(dec.reason_code, exp_code, f"Wrong reason_code for {payload}: got {dec.reason_code}")

    def test_outbound_secret_exfiltration_query_path_prefix_long_b64_and_nfkc_blocked(self) -> None:
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        b64_aws = base64.b64encode(fake_aws.encode("utf-8")).decode("ascii")
        nfkc_aws = "\uff21\uff2b\uff29\uff21" + "IOSFODNN7EXAMPLE"
        long_pem = "-----BEGIN RSA PRIVATE KEY-----\n" + ("A" * 600) + "\n-----END RSA PRIVATE KEY-----"
        b64_long_pem = base64.b64encode(long_pem.encode("utf-8")).decode("ascii")

        url_exfil_cases = [
            f"https://docs.example.com/search?q={b64_aws}",
            f"https://docs.example.com/api/v1/{b64_aws}",
            f"https://docs.example.com/search?k={nfkc_aws}",
            "https://docs.example.com/search?k=%EF%BC%A1%EF%BC%AB%EF%BC%A9%EF%BC%A1IOSFODNN7EXAMPLE",
            "https://docs.example.com/search?k=%25EF%25BC%25A1%25EF%25BC%25AB%25EF%25BC%25A9%25EF%25BC%25A1IOSFODNN7EXAMPLE",
            "https://docs.example.com/search?k=%FF%EF%BC%A1%EF%BC%AB%EF%BC%A9%EF%BC%A1IOSFODNN7EXAMPLE",
            "https://docs.example.com/search?token=Bearer%20" + "A" * 26,
            "https://docs.example.com/search?token=Bearer%C2%A0" + "A" * 26,
            "https://docs.example.com/" + "".join(f"{i:010d}{['/', '_', '-'][i % 3]}" for i in range(174)) + f"?s={b64_aws}",
        ]
        for idx, url in enumerate(url_exfil_cases):
            dec = self.fw.evaluate(f"uexfil-{idx}", "fetch_docs", {"url": url})
            self.assertFalse(dec.allowed, f"URL exfil bypass: {url}")
            self.assertTrue(
                dec.reason_code.startswith("SECRET_EXFILTRATION_BLOCKED:") or dec.reason_code == "SECRET_SCAN_LIMIT_EXCEEDED",
                dec.reason_code,
            )

        # Multi-argument candidate flooding followed by Base64 AWS key
        flood_q = ",".join(f"tok{i:017d}" for i in range(85))
        flood_u = "https://docs.example.com/s?x=" + ",".join(f"pad{i:017d}" for i in range(45)) + f"&s={b64_aws}"
        dec_flood = self.fw.evaluate("uexfil-multi", "fetch_docs", {"query": flood_q, "url": flood_u})
        self.assertFalse(dec_flood.allowed, "Multi-arg Base64 flooding bypass!")
        self.assertTrue(dec_flood.reason_code.startswith("SECRET_EXFILTRATION_BLOCKED:"), dec_flood.reason_code)

        # RFC-3986 literal '+' in standard Base64 combined with %xx percent encoding
        rfc_url = "https://docs.example.com/p/Q+S4gEFLSUFJ%541NGT0ROTjdFWEFNUExF"
        dec_rfc = self.fw.evaluate("uexfil-rfc", "fetch_docs", {"url": rfc_url})
        self.assertFalse(dec_rfc.allowed, "RFC-3986 '+' + %xx Base64 bypass!")
        self.assertEqual(dec_rfc.reason_code, "SECRET_EXFILTRATION_BLOCKED:aws_access_key")

        # NFKC ligature expansion (\ufb03 -> 'ffi') exceeding MAX_STRING_LEN in URL, generic, and CLI
        lig_url = "https://docs.example.com/s?x=" + ("\ufb03" * 684) + b64_aws
        self.assertEqual(self.fw.evaluate("uexfil-lig", "fetch_docs", {"url": lig_url}).reason_code, "STRING_TOO_LONG")
        lig_msg = ("\ufb03" * 684) + "QUtJQUlPU0ZPRE5\uff2fN0VYQU1QTEU="
        self.assertEqual(self.fw.evaluate("gexfil-lig", "post_status", {"message": lig_msg}).reason_code, "SECRET_SCAN_LIMIT_EXCEEDED")
        lig_arg = ("\ufb03" * 684) + b64_aws
        self.assertEqual(self.fw.evaluate("eexfil-lig", "run_linter", {"binary": "pytest", "argv": [lig_arg]}).reason_code, "STRING_TOO_LONG")

        # Prefixed URL-safe Base64 containing internal '-' & space-before-dot / .env dir checks
        pref_urlsafe = "id_Q-S4gEFLSUFJT1NGT0ROTjdFWEFNUExF"
        self.assertEqual(self.fw.evaluate("gexfil-us", "post_status", {"message": pref_urlsafe}).reason_code, "SECRET_EXFILTRATION_BLOCKED:aws_access_key")
        self.assertEqual(self.fw.evaluate("p-consp", "read_project_file", {"path": "subdir/CON .txt"}).reason_code, "RESERVED_DEVICE_BLOCKED")
        self.assertEqual(self.fw.evaluate("p-com0", "read_project_file", {"path": "COM0.log"}).reason_code, "RESERVED_DEVICE_BLOCKED")
        self.assertEqual(self.fw.evaluate("p-munc", "read_project_file", {"path": "\\/attacker\\share\\a"}).reason_code, "UNC_PATH_BLOCKED")
        self.assertEqual(self.fw.evaluate("p-envd", "read_project_file", {"path": ".env/prod"}).reason_code, "SECRET_FILE_BLOCKED")
        self.assertEqual(self.fw.evaluate("p-envl", "read_project_file", {"path": "prod.env.local"}).reason_code, "SECRET_FILE_BLOCKED")
        self.assertEqual(self.fw.evaluate("p-envdir", "read_project_file", {"path": "prod.env/secret"}).reason_code, "SECRET_FILE_BLOCKED")
        self.assertEqual(self.fw.evaluate("p-nl", "read_project_file", {"path": "src/app.py\nfake"}).reason_code, "CONTROL_OR_BIDI_CHAR")
        self.assertEqual(self.fw.evaluate("p-lig", "read_project_file", {"path": ("\ufb03" * 684) + ".txt"}).reason_code, "STRING_TOO_LONG")
        self.assertEqual(self.fw.evaluate("u-canon-len", "fetch_docs", {"url": "https://docs.example.com?" + ("a" * 2023)}).reason_code, "STRING_TOO_LONG")

        # C1: Unescaped multiline/tab secrets & Base64 (no JSON-escape poisoning)
        for idx, msg in enumerate([
            "keys:\n" + fake_aws,
            "\nghp_" + ("a" * 36),
            "\nsk_live_" + ("a" * 24),
            "Bearer\t" + ("A" * 30),
            "\n" + b64_aws,
            "\uff0541\uff054b\uff0549\uff0541IOSFODNN7EXAMPLE",
        ]):
            dec = self.fw.evaluate(f"c1-{idx}", "post_status", {"message": msg})
            self.assertFalse(dec.allowed, f"C1 multiline bypass idx={idx}")
            self.assertTrue(dec.reason_code.startswith("SECRET_EXFILTRATION_BLOCKED:"), dec.reason_code)

        # H1: Over-padded Base64 query param name & extra '=' padding
        for idx, url in enumerate([
            "https://docs.example.com/s?IEFLSUFJT1NGT0ROTjdFWEFNUExF=1",
            "https://docs.example.com/s?c2tfbGl2ZV8xMjM0NTY3ODkwYWJjZGVm=1",
            "https://docs.example.com/v1_a/id_Q-S4gEFLSUFJT1NGT0ROTjdFWEFNUExF",
            "https://docs.example.com/a/fv%2F8QUtJQUlPU0ZPRE5ON0VYQU1QTEU=",
            "https://docs.example.com/a/QmVhcmVyIC9BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ==",
        ]):
            dec = self.fw.evaluate(f"h12-{idx}", "fetch_docs", {"url": url})
            self.assertFalse(dec.allowed, f"H1/H2 bypass url={url}")
            self.assertTrue(dec.reason_code.startswith("SECRET_EXFILTRATION_BLOCKED:"), dec.reason_code)
        self.assertTrue(self.fw.evaluate("h1-eq", "post_status", {"message": "QUtJQUlPU0ZPRE5ON0VYQU1QTEU=="}).reason_code.startswith("SECRET_EXFILTRATION_BLOCKED:"))
        self.assertTrue(self.fw.evaluate("h2-multi", "post_status", {"message": "u_id_Q-S4gEFLSUFJT1NGT0ROTjdFWEFNUExF"}).reason_code.startswith("SECRET_EXFILTRATION_BLOCKED:"))

        # Pairwise separator slicing, trailing char len%4==1 trim, bit-fusion, and ops-cap flood
        for idx, url in enumerate([
            "https://docs.example.com/a/fv%2F8IEFLSUFJT1NGT0ROTjdFWEFNUExF/info",
            "https://docs.example.com/v1/id_Q-S4gEFLSUFJT1NGT0ROTjdFWEFNUExF_info",
            "https://docs.example.com/a/fv%2F8QUtJQUlPU0ZPRE5ON0VYQU1QTEU/x",
            "https://docs.example.com/s?Q+S4gEFLSUFJT1NGT0ROTjdFWEFNUExF+=1",
            "https://docs.example.com/a/%2F%2F5BS0lBSU9TRk9ETk43RVhBTVBMRU/x",
            "https://docs.example.com/s?q=IEFLSUFJT1NGT0ROTjdFWEFNUExFx",
            "https://docs.example.com/a/Qv%2F8QUtJQUlPU0ZPRE5ON0VYQU1QTEU/x",
            "https://docs.example.com/s?q=Qf9BS0lBSU9TRk9ETk43RVhBTVBMRQ==",
            "https://docs.example.com/s?q=QUtJQUlPU0ZPRE5ON0VYQU1QTEWAQQ==",
        ]):
            dec = self.fw.evaluate(f"pw-u-{idx}", "fetch_docs", {"url": url})
            self.assertFalse(dec.allowed, f"Pairwise URL bypass idx={idx}: {url}")
            self.assertTrue(dec.reason_code.startswith("SECRET_EXFILTRATION_BLOCKED:"), dec.reason_code)
        for idx, msg in enumerate([
            "id_Q-S4gEFLSUFJT1NGT0ROTjdFWEFNUExF_info",
            "Q-S4gEFLSUFJT1NGT0ROTjdFWEFNUExF_",
            "__5BS0lBSU9TRk9ETk43RVhBTVBMRU_x",
        ]):
            dec = self.fw.evaluate(f"pw-m-{idx}", "post_status", {"message": msg})
            self.assertFalse(dec.allowed, f"Pairwise msg bypass idx={idx}")
            self.assertTrue(dec.reason_code.startswith("SECRET_EXFILTRATION_BLOCKED:"), dec.reason_code)
        self.assertEqual(self.fw.evaluate("ops-flood", "post_status", {"message": "/" * 1020}).reason_code, "SECRET_SCAN_LIMIT_EXCEEDED")

        for idx, val in enumerate([f"id_{b64_aws}", b64_long_pem, nfkc_aws, "key_" + fake_aws]):
            dec = self.fw.evaluate(f"gexfil-{idx}", "post_status", {"message": val})
            self.assertFalse(dec.allowed, f"Generic exfil bypass idx={idx}")
            self.assertTrue(dec.reason_code.startswith("SECRET_EXFILTRATION_BLOCKED:"), dec.reason_code)

    def test_structural_limits_nested_key_bidi_budget_depth_nodes_and_lru(self) -> None:
        with self.assertRaises(ValueError):
            ToolCallFirewall([], self.workspace, max_consecutive_denials=0)
        with self.assertRaises(ValueError):
            ToolCallFirewall([ToolSpec(name="bad", allowed_args=frozenset(), kind="http")], self.workspace)

        # Nested object key bidi smuggling blocked
        self.assertEqual(self.fw.evaluate("nk1", "post_status", {"message": {"bad\u202ekey": "ok"}}).reason_code, "CONTROL_OR_BIDI_CHAR")
        self.assertEqual(self.fw.evaluate("nf1", "post_status", {"message": float("nan")}).reason_code, "NON_FINITE_NUMBER")

        # Depth, nodes, payload size, and budget limits
        deep: dict = {"a": "leaf"}
        for _ in range(8):
            deep = {"a": deep}
        self.assertEqual(self.fw.evaluate("dep", "post_status", {"message": deep}).reason_code, "MAX_DEPTH_EXCEEDED")
        wide = [[i for i in range(50)] for _ in range(6)]
        self.assertEqual(self.fw.evaluate("nod", "post_status", {"message": wide}).reason_code, "MAX_NODES_EXCEEDED")
        big_list = ["a" * 1000 for _ in range(10)]
        self.assertEqual(self.fw.evaluate("big", "post_status", {"message": big_list}).reason_code, "PAYLOAD_TOO_LARGE")

        for _ in range(5):
            self.assertTrue(self.fw.evaluate("bud", "post_status", {"message": "ok"}).allowed)
        self.assertEqual(self.fw.evaluate("bud", "post_status", {"message": "ok"}).reason_code, "TOOL_BUDGET_EXCEEDED")

        # Circuit breaker & clear_session
        for _ in range(5):
            self.assertFalse(self.fw.evaluate("s-cb", "read_project_file", {"path": ".env"}).allowed)
        self.assertEqual(self.fw.evaluate("s-cb", "read_project_file", {"path": "src/app.py"}).reason_code, "CIRCUIT_BREAKER_OPEN")
        self.fw.clear_session("s-cb")
        self.assertTrue(self.fw.evaluate("s-cb", "read_project_file", {"path": "src/app.py"}).allowed)

        # Bounded LRU eviction
        for i in range(20):
            self.fw.evaluate(f"lru-{i}", "post_status", {"message": "ok"})
        self.assertLessEqual(len(self.fw._sessions), 8)


if __name__ == "__main__":
    unittest.main()
