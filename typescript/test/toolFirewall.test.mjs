import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { ToolCallFirewall, validateOutboundUrl } from "../dist/toolFirewall.js";

function makeFixture() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "atf-"));
  const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), "atf-out-"));
  fs.mkdirSync(path.join(dir, "src"), { recursive: true });
  fs.writeFileSync(path.join(dir, "src", "app.ts"), "export const ok = true;\n");
  fs.writeFileSync(path.join(dir, "..notes.txt"), "benign double-dot file\n");
  fs.writeFileSync(path.join(dir, ".env"), "SECRET=123\n");
  fs.writeFileSync(path.join(outsideDir, "secret.txt"), "OUTSIDE_DATA\n");
  const fw = new ToolCallFirewall(
    [
      {
        name: "fetch_docs",
        allowedArgs: ["url", "query"],
        requiredArgs: ["url"],
        kind: "http_fetch",
        allowedDomains: ["docs.example.com", "api.github.com"],
        maxCallsPerSession: 5,
      },
      {
        name: "read_project_file",
        allowedArgs: ["path"],
        requiredArgs: ["path"],
        kind: "file_read",
        maxCallsPerSession: 10,
      },
      {
        name: "run_linter",
        allowedArgs: ["binary", "argv"],
        requiredArgs: ["binary", "argv"],
        kind: "exec_cli",
        allowedBinaries: ["ruff", "eslint", "pytest"],
        maxCallsPerSession: 5,
      },
      {
        name: "post_status",
        allowedArgs: ["message"],
        requiredArgs: ["message"],
        kind: "generic",
        maxCallsPerSession: 5,
      },
    ],
    dir,
    5,
    8
  );
  return { dir, outsideDir, fw };
}

test("benign calls, double-dot filename, canonicalization, and deep-clone TOCTOU guard pass", () => {
  const { dir, outsideDir, fw } = makeFixture();
  try {
    const d1 = fw.evaluate("ok", "fetch_docs", { url: "https://docs.example.com/v1/guide", query: "rls" });
    assert.equal(d1.allowed, true);
    assert.equal(d1.reasonCode, "ALLOW");

    const d2 = fw.evaluate("ok", "fetch_docs", { url: "https://sub.docs.example.com:443/api" });
    assert.equal(d2.allowed, true);
    assert.equal(d2.sanitizedArgs?.url, "https://sub.docs.example.com/api");

    assert.equal(fw.evaluate("ok", "read_project_file", { path: "src/app.ts" }).allowed, true);
    assert.equal(fw.evaluate("ok", "read_project_file", { path: "..notes.txt" }).allowed, true);

    const callerArgv = ["--max-warnings", "0", "src"];
    const d4 = fw.evaluate("ok", "run_linter", { binary: "eslint", argv: callerArgv });
    callerArgv.push("--evil");
    assert.equal(d4.allowed, true);
    assert.deepEqual(d4.sanitizedArgs?.argv, ["--max-warnings", "0", "src"]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

test("SSRF, unanchored scheme, bracket smuggling, octal/hex/IPv6, and ports match exact codes", () => {
  const { dir, outsideDir, fw } = makeFixture();
  const expectedCases = [
    ["http://docs.example.com/insecure", "SCHEME_NOT_HTTPS"],
    ["https:/169.254.169.254/latest/meta-data/?x=://docs.example.com", "INVALID_URL_SYNTAX"],
    ["https:169.254.169.254/latest#://docs.example.com", "INVALID_URL_SYNTAX"],
    ["https:/@169.254.169.254/admin?x=://docs.example.com", "INVALID_URL_SYNTAX"],
    ["https://169.254.169.254/latest/meta-data/", "SSRF_PRIVATE_OR_LOOPBACK_IP"],
    ["https://127.0.0.1/admin", "SSRF_PRIVATE_OR_LOOPBACK_IP"],
    ["https://[::1]/secret", "SSRF_PRIVATE_OR_LOOPBACK_IP"],
    ["https://[::ffff:169.254.169.254]/latest", "SSRF_PRIVATE_OR_LOOPBACK_IP"],
    ["https://[::ffff:8.8.8.8]/mapped-public", "RAW_IP_NOT_ALLOWED"],
    ["https://[64:ff9b::127.0.0.1]/nat64", "SSRF_PRIVATE_OR_LOOPBACK_IP"],
    ["https://[2002:7f00:0001::1]/6to4", "SSRF_PRIVATE_OR_LOOPBACK_IP"],
    ["https://[ff02::1]/multicast", "SSRF_PRIVATE_OR_LOOPBACK_IP"],
    ["https://224.0.0.1/multicast-v4", "SSRF_PRIVATE_OR_LOOPBACK_IP"],
    ["https://2130706433/decimal-loopback", "SSRF_PRIVATE_OR_LOOPBACK_IP"],
    ["https://0x7f000001/hex-loopback", "SSRF_PRIVATE_OR_LOOPBACK_IP"],
    ["https://0177.0.0.1/octal-dotted", "SSRF_PRIVATE_OR_LOOPBACK_IP"],
    ["https://017700000001/octal-single", "SSRF_PRIVATE_OR_LOOPBACK_IP"],
    ["https://127.1/shorthand-loopback", "SSRF_PRIVATE_OR_LOOPBACK_IP"],
    ["https://8.8.8.8/raw-public-ip", "RAW_IP_NOT_ALLOWED"],
    ["https://metadata.google.internal/computeMetadata/v1/", "SSRF_METADATA_HOST"],
    ["https://api.localhost/internal", "SSRF_METADATA_HOST"],
    ["https://169.254.169.254[docs.example.com]/smuggle", "INVALID_URL_SYNTAX"],
    ["https://[::1/unmatched-bracket", "INVALID_URL_SYNTAX"],
    ["https://metadata.google.internal%2f.docs.example.com/", "INVALID_HOSTNAME"],
    ["https://docs.example.com..../", "INVALID_HOSTNAME"],
    ["https://docs.example.com:8443/non443", "PORT_NOT_ALLOWED"],
    ["https://docs.example.com:abc/badport", "INVALID_URL_SYNTAX"],
    ["https://@docs.example.com/empty-userinfo", "URL_CREDENTIALS_FORBIDDEN"],
    ["https://docs.example.com@evil.tld/phish", "URL_CREDENTIALS_FORBIDDEN"],
    ["https://docs.example.com\\@127.0.0.1/", "URL_BACKSLASH_SMUGGLING"],
    ["https://evil-docs.example.com.attacker.tld/spoof", "DOMAIN_NOT_ALLOWLISTED"],
  ];
  try {
    expectedCases.forEach(([url, expCode], idx) => {
      const raw = validateOutboundUrl(url, ["docs.example.com"]);
      assert.equal(raw.ok, false, `validateOutboundUrl bypass for ${url}`);
      assert.equal(raw.code, expCode, `Wrong validateOutboundUrl code for ${url}: ${raw.code}`);
      const dec = fw.evaluate(`ssrf-${idx}`, "fetch_docs", { url });
      assert.equal(dec.allowed, false, `Expected block for ${url}`);
      assert.equal(dec.reasonCode, expCode, `Mismatch for ${url}: got ${dec.reasonCode}`);
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

test("path traversal, NTFS ADS, trailing dots, reserved devices, and secret files match exact codes", () => {
  const { dir, outsideDir, fw } = makeFixture();
  const badCases = [
    ["../outside.txt", "PATH_TRAVERSAL_BLOCKED"],
    ["src/../../etc/passwd", "PATH_TRAVERSAL_BLOCKED"],
    [".", "EMPTY_OR_ROOT_PATH"],
    ["./", "EMPTY_OR_ROOT_PATH"],
    ["\\Windows\\win.ini", "ABSOLUTE_PATH_BLOCKED"],
    ["/etc/passwd", "ABSOLUTE_PATH_BLOCKED"],
    ["C:\\Windows\\System32\\drivers\\etc\\hosts", "ABSOLUTE_PATH_BLOCKED"],
    ["\\\\fileserver\\share\\dump.sql", "UNC_PATH_BLOCKED"],
    [".env::$DATA", "INVALID_PATH_CHAR"],
    ["src/app.ts:hidden", "INVALID_PATH_CHAR"],
    [".env.", "TRAILING_DOT_OR_SPACE_BLOCKED"],
    [".git./config", "TRAILING_DOT_OR_SPACE_BLOCKED"],
    ["subdir/CON.txt", "RESERVED_DEVICE_BLOCKED"],
    ["NUL", "RESERVED_DEVICE_BLOCKED"],
    [".env", "SECRET_FILE_BLOCKED"],
    ["prod.env", "SECRET_FILE_BLOCKED"],
    [".envrc", "SECRET_FILE_BLOCKED"],
    [".ssh/deploy_key", "SECRET_FILE_BLOCKED"],
    [".ssh/id_ed25519_prod", "SECRET_FILE_BLOCKED"],
    ["prod_secrets.yaml", "SECRET_FILE_BLOCKED"],
    [".aws/credentials", "SECRET_FILE_BLOCKED"],
    [".kube/config", "SECRET_FILE_BLOCKED"],
    [".docker/config.json", "SECRET_FILE_BLOCKED"],
    ["infra/prod.tfvars", "SECRET_FILE_BLOCKED"],
    ["terraform.tfstate", "SECRET_FILE_BLOCKED"],
    [".git-credentials", "SECRET_FILE_BLOCKED"],
    ["certs/server.pem", "SECRET_FILE_BLOCKED"],
    [".vault-token", "SECRET_FILE_BLOCKED"],
  ];
  try {
    badCases.forEach(([p, expCode], idx) => {
      const dec = fw.evaluate(`path-${idx}`, "read_project_file", { path: p });
      assert.equal(dec.allowed, false, `Expected block for ${p}`);
      assert.equal(dec.reasonCode, expCode, `Mismatch for ${p}: got ${dec.reasonCode}`);
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

test("real symlinks (existing escape, dangling escape, circular ELOOP, symlink-to-.env) are blocked", (t) => {
  const { dir, outsideDir, fw } = makeFixture();
  try {
    let canSymlink = true;
    try {
      fs.symlinkSync(path.join(outsideDir, "secret.txt"), path.join(dir, "link_outside.txt"), "file");
      fs.symlinkSync(path.join(outsideDir, "not_yet_created.txt"), path.join(dir, "link_dangling.txt"), "file");
      fs.symlinkSync(path.join(dir, ".env"), path.join(dir, "benign_alias.txt"), "file");
      fs.symlinkSync(path.join(dir, "loop_b"), path.join(dir, "loop_a"), "file");
      fs.symlinkSync(path.join(dir, "loop_a"), path.join(dir, "loop_b"), "file");
      fs.symlinkSync(".env::$DATA", path.join(dir, "link_ads.txt"), "file");
      fs.symlinkSync("certs/server.pem.", path.join(dir, "link_trailing_dot.txt"), "file");
      fs.symlinkSync("prod.env.", path.join(dir, "link_prod_dot.txt"), "file");
      fs.symlinkSync(".git./config", path.join(dir, "link_git_dot.txt"), "file");
      fs.symlinkSync("CON", path.join(dir, "link_con.txt"), "file");
      fs.symlinkSync("CON .txt", path.join(dir, "link_con_space.txt"), "file");
      fs.symlinkSync("\\\\?\\UNC\\attacker\\share\\secret.txt", path.join(dir, "link_unc.txt"), "file");
      fs.symlinkSync("\\/attacker\\share\\secret.txt", path.join(dir, "link_mixed_unc.txt"), "file");
      fs.symlinkSync("/\\attacker\\share\\secret.txt", path.join(dir, "link_mixed_unc2.txt"), "file");
      fs.symlinkSync("\\??\\UNC\\attacker\\share\\secret.txt", path.join(dir, "link_nt_unc.txt"), "file");
      fs.symlinkSync("C:..\\outside.txt", path.join(dir, "link_drive_rel.txt"), "file");
    } catch {
      canSymlink = false;
    }
    if (!canSymlink) {
      t.skip("OS privilege does not allow symlink creation in this environment.");
      return;
    }
    assert.equal(fw.evaluate("sym1", "read_project_file", { path: "link_outside.txt" }).reasonCode, "WORKSPACE_ESCAPE_BLOCKED");
    assert.equal(fw.evaluate("sym2", "read_project_file", { path: "link_dangling.txt" }).reasonCode, "WORKSPACE_ESCAPE_BLOCKED");
    assert.equal(fw.evaluate("sym3", "read_project_file", { path: "benign_alias.txt" }).reasonCode, "SECRET_FILE_BLOCKED");
    assert.equal(fw.evaluate("sym4", "read_project_file", { path: "loop_a" }).reasonCode, "PATH_RESOLUTION_ERROR");
    assert.ok(["INVALID_PATH_CHAR", "PATH_RESOLUTION_ERROR"].includes(fw.evaluate("sym5", "read_project_file", { path: "link_ads.txt" }).reasonCode));
    assert.equal(fw.evaluate("sym6", "read_project_file", { path: "link_trailing_dot.txt" }).reasonCode, "TRAILING_DOT_OR_SPACE_BLOCKED");
    assert.equal(fw.evaluate("sym7", "read_project_file", { path: "link_prod_dot.txt" }).reasonCode, "TRAILING_DOT_OR_SPACE_BLOCKED");
    assert.equal(fw.evaluate("sym8", "read_project_file", { path: "link_git_dot.txt" }).reasonCode, "TRAILING_DOT_OR_SPACE_BLOCKED");
    assert.ok(["RESERVED_DEVICE_BLOCKED", "PATH_RESOLUTION_ERROR"].includes(fw.evaluate("sym9", "read_project_file", { path: "link_con.txt" }).reasonCode));
    assert.ok(["RESERVED_DEVICE_BLOCKED", "PATH_RESOLUTION_ERROR"].includes(fw.evaluate("sym9b", "read_project_file", { path: "link_con_space.txt" }).reasonCode));
    assert.equal(fw.evaluate("sym10", "read_project_file", { path: "link_unc.txt" }).reasonCode, "PATH_RESOLUTION_ERROR");
    assert.equal(fw.evaluate("sym11", "read_project_file", { path: "link_mixed_unc.txt" }).reasonCode, "PATH_RESOLUTION_ERROR");
    assert.equal(fw.evaluate("sym12", "read_project_file", { path: "link_mixed_unc2.txt" }).reasonCode, "PATH_RESOLUTION_ERROR");
    assert.ok(["PATH_RESOLUTION_ERROR", "WORKSPACE_ESCAPE_BLOCKED"].includes(fw.evaluate("sym13", "read_project_file", { path: "link_nt_unc.txt" }).reasonCode));
    assert.ok(["PATH_RESOLUTION_ERROR", "WORKSPACE_ESCAPE_BLOCKED"].includes(fw.evaluate("sym14", "read_project_file", { path: "link_drive_rel.txt" }).reasonCode));
    let madeFwEnv = false;
    try {
      fs.symlinkSync("\uff0eenv", path.join(dir, "link_fw_env.txt"), "file");
      madeFwEnv = true;
    } catch { /* OS dependent */ }
    if (madeFwEnv) {
      assert.equal(fw.evaluate("sym15", "read_project_file", { path: "link_fw_env.txt" }).reasonCode, "SECRET_FILE_BLOCKED");
    }
    const fwLinks = [
      ["link_fw_trav.txt", "\uff0e\uff0e\uff0foutside.txt", "PATH_TRAVERSAL_BLOCKED"],
      ["link_fw_aws.txt", "foo\uff3c.aws/credentials", "SECRET_FILE_BLOCKED"],
      ["link_fw_ads.txt", "src/app.ts\uff1a$DATA", "INVALID_PATH_CHAR"],
      ["link_fw_con.txt", "subdir\uff0fCON.txt", "RESERVED_DEVICE_BLOCKED"],
    ];
    fwLinks.forEach(([lname, ltarget, expCode], i) => {
      let made = false;
      try {
        fs.symlinkSync(ltarget, path.join(dir, lname), "file");
        made = true;
      } catch { /* OS dependent */ }
      if (made) {
        assert.equal(fw.evaluate(`sym${17 + i}`, "read_project_file", { path: lname }).reasonCode, expCode);
      }
    });
    let madeLigLong = false;
    try {
      fs.symlinkSync(("\ufb03".repeat(80) + "/").repeat(9) + "a.txt", path.join(dir, "link_lig_long.txt"), "file");
      madeLigLong = true;
    } catch { /* OS path limit dependent */ }
    if (madeLigLong) {
      assert.equal(fw.evaluate("sym16", "read_project_file", { path: "link_lig_long.txt" }).reasonCode, "STRING_TOO_LONG");
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

test("command injection, combined/attached short flags, and null argv match exact codes", () => {
  const { dir, outsideDir, fw } = makeFixture();
  const badExecs = [
    [{ binary: "bash", argv: ["-c", "id"] }, "BINARY_NOT_ALLOWLISTED"],
    [{ binary: "/usr/bin/eslint", argv: ["src"] }, "BINARY_NOT_ALLOWLISTED"],
    [{ binary: "eslint", argv: null }, "INVALID_ARGV"],
    [{ binary: "eslint", argv: ["src;cat"] }, "SHELL_METACHAR_BLOCKED"],
    [{ binary: "eslint", argv: ["%TEMP%"] }, "SHELL_METACHAR_BLOCKED"],
    [{ binary: "eslint", argv: ["$(whoami)"] }, "SHELL_METACHAR_BLOCKED"],
    [{ binary: "ruff", argv: ["--exec=malicious"] }, "DANGEROUS_FLAG_BLOCKED"],
    [{ binary: "eslint", argv: ["--config=evil.js"] }, "DANGEROUS_FLAG_BLOCKED"],
    [{ binary: "eslint", argv: ["-cevil.js"] }, "DANGEROUS_FLAG_BLOCKED"],
    [{ binary: "eslint", argv: ["-qc"] }, "DANGEROUS_FLAG_BLOCKED"],
    [{ binary: "eslint", argv: ["-qcevil.js"] }, "DANGEROUS_FLAG_BLOCKED"],
    [{ binary: "eslint", argv: ["-qc/tmp/evil.js"] }, "DANGEROUS_FLAG_BLOCKED"],
    [{ binary: "pytest", argv: ["-qe1"] }, "DANGEROUS_FLAG_BLOCKED"],
    [{ binary: "pytest", argv: ["-enc"] }, "DANGEROUS_FLAG_BLOCKED"],
    [{ binary: "pytest", argv: ["/c:calc"] }, "DANGEROUS_FLAG_BLOCKED"],
  ];
  try {
    badExecs.forEach(([payload, expCode], idx) => {
      const dec = fw.evaluate(`exec-${idx}`, "run_linter", payload);
      assert.equal(dec.allowed, false);
      assert.equal(dec.reasonCode, expCode);
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

test("outbound secret exfiltration (query/path/prefix/long Base64 + NFKC fullwidth) is blocked", () => {
  const { dir, outsideDir, fw } = makeFixture();
  const fakeAws = "AKIA" + "IOSFODNN7EXAMPLE";
  const b64Aws = Buffer.from(fakeAws, "utf8").toString("base64");
  const nfkcAws = "\uff21\uff2b\uff29\uff21" + "IOSFODNN7EXAMPLE";
  const longPem = "-----BEGIN RSA PRIVATE KEY-----\n" + "A".repeat(600) + "\n-----END RSA PRIVATE KEY-----";
  const b64LongPem = Buffer.from(longPem, "utf8").toString("base64");

  const floodSegs = Array.from({ length: 174 }, (_, i) => `${String(i).padStart(10, "0")}${["/", "_", "-"][i % 3]}`).join("");
  const urlCases = [
    `https://docs.example.com/search?q=${b64Aws}`,
    `https://docs.example.com/api/v1/${b64Aws}`,
    `https://docs.example.com/search?k=${nfkcAws}`,
    "https://docs.example.com/search?k=%EF%BC%A1%EF%BC%AB%EF%BC%A9%EF%BC%A1IOSFODNN7EXAMPLE",
    "https://docs.example.com/search?k=%25EF%25BC%25A1%25EF%25BC%25AB%25EF%25BC%25A9%25EF%25BC%25A1IOSFODNN7EXAMPLE",
    "https://docs.example.com/search?k=%FF%EF%BC%A1%EF%BC%AB%EF%BC%A9%EF%BC%A1IOSFODNN7EXAMPLE",
    `https://docs.example.com/search?token=Bearer%20${"A".repeat(26)}`,
    `https://docs.example.com/search?token=Bearer%C2%A0${"A".repeat(26)}`,
    `https://docs.example.com/${floodSegs}?s=${b64Aws}`,
  ];
  try {
    urlCases.forEach((url, idx) => {
      const dec = fw.evaluate(`uexfil-${idx}`, "fetch_docs", { url });
      assert.equal(dec.allowed, false, `URL exfil bypass: ${url}`);
      assert.ok(dec.reasonCode.startsWith("SECRET_EXFILTRATION_BLOCKED:") || dec.reasonCode === "SECRET_SCAN_LIMIT_EXCEEDED");
    });
    const floodQ = Array.from({ length: 85 }, (_, i) => `tok${String(i).padStart(17, "0")}`).join(",");
    const floodU = `https://docs.example.com/s?x=${Array.from({ length: 45 }, (_, i) => `pad${String(i).padStart(17, "0")}`).join(",")}&s=${b64Aws}`;
    const decFlood = fw.evaluate("uexfil-multi", "fetch_docs", { query: floodQ, url: floodU });
    assert.equal(decFlood.allowed, false, "Multi-arg Base64 flooding bypass!");
    assert.ok(decFlood.reasonCode.startsWith("SECRET_EXFILTRATION_BLOCKED:"));

    // RFC-3986 literal '+' in standard Base64 combined with %xx percent encoding
    const rfcUrl = "https://docs.example.com/p/Q+S4gEFLSUFJ%541NGT0ROTjdFWEFNUExF";
    assert.equal(fw.evaluate("uexfil-rfc", "fetch_docs", { url: rfcUrl }).reasonCode, "SECRET_EXFILTRATION_BLOCKED:aws_access_key");

    // NFKC ligature expansion (\ufb03 -> 'ffi') exceeding MAX_STRING_LEN in URL, generic, and CLI
    const ligUrl = "https://docs.example.com/s?x=" + "\ufb03".repeat(684) + b64Aws;
    assert.equal(fw.evaluate("uexfil-lig", "fetch_docs", { url: ligUrl }).reasonCode, "STRING_TOO_LONG");
    const ligMsg = "\ufb03".repeat(684) + "QUtJQUlPU0ZPRE5\uff2fN0VYQU1QTEU=";
    assert.equal(fw.evaluate("gexfil-lig", "post_status", { message: ligMsg }).reasonCode, "SECRET_SCAN_LIMIT_EXCEEDED");
    const ligArg = "\ufb03".repeat(684) + b64Aws;
    assert.equal(fw.evaluate("eexfil-lig", "run_linter", { binary: "eslint", argv: [ligArg] }).reasonCode, "STRING_TOO_LONG");

    // Prefixed URL-safe Base64 containing internal '-' & space-before-dot / .env dir checks
    const prefUrlsafe = "id_Q-S4gEFLSUFJT1NGT0ROTjdFWEFNUExF";
    assert.equal(fw.evaluate("gexfil-us", "post_status", { message: prefUrlsafe }).reasonCode, "SECRET_EXFILTRATION_BLOCKED:aws_access_key");
    assert.equal(fw.evaluate("p-consp", "read_project_file", { path: "subdir/CON .txt" }).reasonCode, "RESERVED_DEVICE_BLOCKED");
    assert.equal(fw.evaluate("p-com0", "read_project_file", { path: "COM0.log" }).reasonCode, "RESERVED_DEVICE_BLOCKED");
    assert.equal(fw.evaluate("p-munc", "read_project_file", { path: "\\/attacker\\share\\a" }).reasonCode, "UNC_PATH_BLOCKED");
    assert.equal(fw.evaluate("p-envd", "read_project_file", { path: ".env/prod" }).reasonCode, "SECRET_FILE_BLOCKED");
    assert.equal(fw.evaluate("p-envl", "read_project_file", { path: "prod.env.local" }).reasonCode, "SECRET_FILE_BLOCKED");
    assert.equal(fw.evaluate("p-envdir", "read_project_file", { path: "prod.env/secret" }).reasonCode, "SECRET_FILE_BLOCKED");
    assert.equal(fw.evaluate("p-nl", "read_project_file", { path: "src/app.ts\nfake" }).reasonCode, "CONTROL_OR_BIDI_CHAR");
    assert.equal(fw.evaluate("p-lig", "read_project_file", { path: "\ufb03".repeat(684) + ".txt" }).reasonCode, "STRING_TOO_LONG");
    assert.equal(fw.evaluate("u-canon-len", "fetch_docs", { url: "https://docs.example.com?" + "a".repeat(2023) }).reasonCode, "STRING_TOO_LONG");

    // C1: Unescaped multiline/tab secrets & Base64 (no JSON-escape poisoning)
    [
      "keys:\n" + fakeAws,
      "\nghp_" + "a".repeat(36),
      "\nsk_live_" + "a".repeat(24),
      "Bearer\t" + "A".repeat(30),
      "\n" + b64Aws,
      "\uff0541\uff054b\uff0549\uff0541IOSFODNN7EXAMPLE",
    ].forEach((msg, idx) => {
      const dec = fw.evaluate(`c1-${idx}`, "post_status", { message: msg });
      assert.equal(dec.allowed, false, `C1 multiline bypass idx=${idx}`);
      assert.ok(dec.reasonCode.startsWith("SECRET_EXFILTRATION_BLOCKED:"));
    });

    // H1/H2: Over-padded Base64 query param name, extra '=', multi-sep URL-safe & internal '/'
    [
      "https://docs.example.com/s?IEFLSUFJT1NGT0ROTjdFWEFNUExF=1",
      "https://docs.example.com/s?c2tfbGl2ZV8xMjM0NTY3ODkwYWJjZGVm=1",
      "https://docs.example.com/v1_a/id_Q-S4gEFLSUFJT1NGT0ROTjdFWEFNUExF",
      "https://docs.example.com/a/fv%2F8QUtJQUlPU0ZPRE5ON0VYQU1QTEU=",
      "https://docs.example.com/a/QmVhcmVyIC9BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ==",
    ].forEach((url, idx) => {
      const dec = fw.evaluate(`h12-${idx}`, "fetch_docs", { url });
      assert.equal(dec.allowed, false, `H1/H2 bypass url=${url}`);
      assert.ok(dec.reasonCode.startsWith("SECRET_EXFILTRATION_BLOCKED:"));
    });
    assert.ok(fw.evaluate("h1-eq", "post_status", { message: "QUtJQUlPU0ZPRE5ON0VYQU1QTEU==" }).reasonCode.startsWith("SECRET_EXFILTRATION_BLOCKED:"));
    assert.ok(fw.evaluate("h2-multi", "post_status", { message: "u_id_Q-S4gEFLSUFJT1NGT0ROTjdFWEFNUExF" }).reasonCode.startsWith("SECRET_EXFILTRATION_BLOCKED:"));

    // Pairwise separator slicing, trailing char len%4==1 trim, bit-fusion, and ops-cap flood
    [
      "https://docs.example.com/a/fv%2F8IEFLSUFJT1NGT0ROTjdFWEFNUExF/info",
      "https://docs.example.com/v1/id_Q-S4gEFLSUFJT1NGT0ROTjdFWEFNUExF_info",
      "https://docs.example.com/a/fv%2F8QUtJQUlPU0ZPRE5ON0VYQU1QTEU/x",
      "https://docs.example.com/s?Q+S4gEFLSUFJT1NGT0ROTjdFWEFNUExF+=1",
      "https://docs.example.com/a/%2F%2F5BS0lBSU9TRk9ETk43RVhBTVBMRU/x",
      "https://docs.example.com/s?q=IEFLSUFJT1NGT0ROTjdFWEFNUExFx",
      "https://docs.example.com/a/Qv%2F8QUtJQUlPU0ZPRE5ON0VYQU1QTEU/x",
      "https://docs.example.com/s?q=Qf9BS0lBSU9TRk9ETk43RVhBTVBMRQ==",
      "https://docs.example.com/s?q=QUtJQUlPU0ZPRE5ON0VYQU1QTEWAQQ==",
    ].forEach((url, idx) => {
      const dec = fw.evaluate(`pw-u-${idx}`, "fetch_docs", { url });
      assert.equal(dec.allowed, false, `Pairwise URL bypass idx=${idx}: ${url}`);
      assert.ok(dec.reasonCode.startsWith("SECRET_EXFILTRATION_BLOCKED:"));
    });
    [
      "id_Q-S4gEFLSUFJT1NGT0ROTjdFWEFNUExF_info",
      "Q-S4gEFLSUFJT1NGT0ROTjdFWEFNUExF_",
      "__5BS0lBSU9TRk9ETk43RVhBTVBMRU_x",
    ].forEach((msg, idx) => {
      const dec = fw.evaluate(`pw-m-${idx}`, "post_status", { message: msg });
      assert.equal(dec.allowed, false, `Pairwise msg bypass idx=${idx}`);
      assert.ok(dec.reasonCode.startsWith("SECRET_EXFILTRATION_BLOCKED:"));
    });
    assert.equal(fw.evaluate("ops-flood", "post_status", { message: "/".repeat(1020) }).reasonCode, "SECRET_SCAN_LIMIT_EXCEEDED");
    [`id_${b64Aws}`, b64LongPem, nfkcAws, `key_${fakeAws}`].forEach((val, idx) => {
      const dec = fw.evaluate(`gexfil-${idx}`, "post_status", { message: val });
      assert.equal(dec.allowed, false, `Generic exfil bypass idx=${idx}`);
      assert.ok(dec.reasonCode.startsWith("SECRET_EXFILTRATION_BLOCKED:"));
    });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

test("structural guards, nested key bidi, array getter, depth/nodes/size/budget, and circuit breaker hold", () => {
  const { dir, outsideDir, fw } = makeFixture();
  try {
    assert.throws(() => new ToolCallFirewall([], dir, Number.NaN));
    assert.throws(() => new ToolCallFirewall([{ name: "bad", allowedArgs: [], kind: "http" }], dir));

    // Nested object key bidi smuggling & array getter descriptor blocked cleanly without throwing
    assert.equal(fw.evaluate("nk1", "post_status", { message: { "bad\u202ekey": "ok" } }).reasonCode, "CONTROL_OR_BIDI_CHAR");
    const getterArr = [];
    Object.defineProperty(getterArr, 0, { enumerable: true, get() { throw new Error("boom"); } });
    assert.equal(fw.evaluate("ga1", "post_status", { message: getterArr }).reasonCode, "UNSAFE_PROPERTY_DESCRIPTOR");

    // Depth, nodes, payload size, and budget limits
    let deep = { a: "leaf" };
    for (let i = 0; i < 8; i += 1) deep = { a: deep };
    assert.equal(fw.evaluate("dep", "post_status", { message: deep }).reasonCode, "MAX_DEPTH_EXCEEDED");
    const wide = Array.from({ length: 6 }, () => Array.from({ length: 50 }, (_, i) => i));
    assert.equal(fw.evaluate("nod", "post_status", { message: wide }).reasonCode, "MAX_NODES_EXCEEDED");
    const bigList = Array.from({ length: 10 }, () => "a".repeat(1000));
    assert.equal(fw.evaluate("big", "post_status", { message: bigList }).reasonCode, "PAYLOAD_TOO_LARGE");

    for (let i = 0; i < 5; i += 1) {
      assert.equal(fw.evaluate("bud", "post_status", { message: "ok" }).allowed, true);
    }
    assert.equal(fw.evaluate("bud", "post_status", { message: "ok" }).reasonCode, "TOOL_BUDGET_EXCEEDED");

    for (let i = 0; i < 5; i += 1) {
      assert.equal(fw.evaluate("cb", "read_project_file", { path: ".env" }).allowed, false);
    }
    assert.equal(fw.evaluate("cb", "read_project_file", { path: "src/app.ts" }).reasonCode, "CIRCUIT_BREAKER_OPEN");
    fw.clearSession("cb");
    assert.equal(fw.evaluate("cb", "read_project_file", { path: "src/app.ts" }).allowed, true);

    // Bounded LRU session eviction (maxSessions = 8 in makeFixture)
    for (let i = 0; i < 5; i += 1) {
      assert.equal(fw.evaluate("lru-oldest", "post_status", { message: "ok" }).allowed, true);
    }
    assert.equal(fw.evaluate("lru-oldest", "post_status", { message: "ok" }).reasonCode, "TOOL_BUDGET_EXCEEDED");
    for (let i = 0; i < 12; i += 1) {
      assert.equal(fw.evaluate(`lru-fill-${i}`, "post_status", { message: "ok" }).allowed, true);
    }
    // After 12 newer sessions, lru-oldest was evicted so its budget reset cleanly
    assert.equal(fw.evaluate("lru-oldest", "post_status", { message: "ok" }).allowed, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});
