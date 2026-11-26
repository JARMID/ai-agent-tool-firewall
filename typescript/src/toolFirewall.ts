/**
 * Zero-Trust Tool-Call & MCP Firewall for Autonomous AI Agents (TypeScript 5+ / Node 20+).
 *
 * 100% rule & reasonCode parity with python/tool_firewall.py, zero runtime dependencies.
 */

import path from "node:path";
import fs from "node:fs";

export const MAX_PAYLOAD_BYTES = 8192;
export const MAX_NESTING_DEPTH = 6;
export const MAX_STRING_LEN = 2048;
export const MAX_TOTAL_NODES = 256;
export const MAX_OBJECT_KEYS = 64;
export const MAX_LIST_ITEMS = 64;
export const MAX_SESSION_ID_LEN = 128;
const MAX_SYMLINK_HOPS = 40;
const MAX_B64_CANDIDATES = 1024;

const VALID_KINDS = new Set<ToolKind>(["http_fetch", "file_read", "exec_cli", "generic"]);

const BIDI_AND_CONTROL_RE =
  /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/;

const FORBIDDEN_KEYS = new Set([
  "__proto__",
  "constructor",
  "prototype",
  "__class__",
  "__globals__",
  "toJSON",
]);

const ANCHORED_SCHEME_RE = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/(.*)$/;
const ASCII_HOST_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/;

const WINDOWS_RESERVED_DEVICE_RE = /^(?:CON|PRN|AUX|NUL|CLOCK\$|CONIN\$|CONOUT\$|COM[0-9]|LPT[0-9])$/i;

const SECRET_FILENAME_PATTERNS: readonly RegExp[] = [
  /(^|\/)\.env(?:$|[/\._-].*)/i,
  /(^|\/)[^/]*\.env(?:$|[/\._-].*)/i,
  /(^|\/)\.envrc$/i,
  /(^|\/)\.ssh(?:\/|$)/i,
  /(^|\/)(?:id_rsa|id_ed25519|id_ecdsa|id_dsa|known_hosts|authorized_keys)(?:[\._-].*)?$/i,
  /\.(?:pem|key|p12|pfx|jks|keystore|ppk|tfvars)$/i,
  /(^|\/)terraform\.tfstate(?:\.backup)?$/i,
  /(^|\/)\.git\/(?:config|credentials)$/i,
  /(^|\/)\.git-credentials$/i,
  /(^|\/)(?:\.npmrc|\.pypirc|\.netrc|_netrc|\.pgpass|\.my\.cnf|\.vault-token)$/i,
  /(^|\/)\.aws\/(?:credentials|config)$/i,
  /(^|\/)\.kube\/config$/i,
  /(^|\/)\.docker\/config\.json$/i,
  /(^|\/)[^/]*credentials[^/]*\.(?:json|ya?ml|toml|ini)$/i,
  /(^|\/)[^/]*secrets?[^/]*\.(?:json|ya?ml|toml|ini|env)$/i,
];

const OUTBOUND_SECRET_PATTERNS: readonly [string, RegExp][] = [
  ["aws_access_key", /(?<![A-Za-z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Za-z0-9])/],
  ["github_pat", /(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})/],
  ["stripe_or_llm_secret", /(?<![A-Za-z0-9])(?:sk_live_|sk_test_|sk-proj-|sk-ant-)[A-Za-z0-9_\-]{16,}/],
  ["slack_token", /(?<![A-Za-z0-9])(?:xox[bpas]-[A-Za-z0-9\-]{10,}|xapp-[A-Za-z0-9\-]{10,})/],
  ["google_api_key", /(?<![A-Za-z0-9])AIza[0-9A-Za-z\-_]{35}(?![A-Za-z0-9\-_])/],
  ["private_key_pem", /-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----/],
  ["jwt_token", /(?<![A-Za-z0-9_\-])eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}/],
  ["bearer_token", /(?<![A-Za-z0-9])bearer\s+[A-Za-z0-9_\-\.=+/~]{24,}/i],
  ["basic_auth", /(?<![A-Za-z0-9])basic\s+[A-Za-z0-9+/=]{16,}/i],
];

const BASE64_CANDIDATE_RE = /[A-Za-z0-9+/_-]{20,}={0,2}/g;

const SHELL_META_RE = /[;&|`$><\r\n\t\x00%^!(){}\[\]*?~\\'" ]/;
const SAFE_ARGV_RE = /^[A-Za-z0-9._/@:=+,-]+$/;
const BLOCKED_EXEC_FLAG_HEADS = new Set([
  "-c",
  "-e",
  "--eval",
  "--exec",
  "-exec",
  "--config",
  "/c",
  "/k",
  "-command",
  "-cmd",
  "-encodedcommand",
  "-encoded",
  "-enc",
  "-ec",
  "-executionpolicy",
  "-ep",
]);

const METADATA_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata.google.internal",
  "metadata.goog",
  "instance-data",
  "metadata",
]);

export type ToolKind = "http_fetch" | "file_read" | "exec_cli" | "generic";

export interface ToolSpec {
  readonly name: string;
  readonly allowedArgs: readonly string[];
  readonly requiredArgs?: readonly string[];
  readonly kind?: ToolKind;
  readonly allowedDomains?: readonly string[];
  readonly allowedBinaries?: readonly string[];
  readonly maxCallsPerSession?: number;
  readonly scanSecrets?: boolean;
}

export interface FirewallDecision {
  readonly allowed: boolean;
  readonly reasonCode: string;
  readonly detail: string;
  readonly sanitizedArgs?: Record<string, unknown>;
}

interface SessionState {
  callsByTool: Map<string, number>;
  consecutiveDenials: number;
  circuitOpen: boolean;
}

function normalizeText(value: string): string {
  return value.normalize("NFKC");
}

function isValidPositiveInt(val: unknown): val is number {
  return typeof val === "number" && Number.isSafeInteger(val) && val >= 1;
}

function isPlainObject(obj: unknown): obj is Record<string, unknown> {
  if (typeof obj !== "object" || obj === null || Array.isArray(obj)) {
    return false;
  }
  const proto = Object.getPrototypeOf(obj);
  return proto === Object.prototype || proto === null;
}

function validateAndClone(
  obj: unknown,
  depth: number,
  counter: { count: number },
  seen: Set<unknown>
): { ok: boolean; code: string; value?: unknown } {
  counter.count += 1;
  if (counter.count > MAX_TOTAL_NODES) {
    return { ok: false, code: "MAX_NODES_EXCEEDED" };
  }
  if (depth > MAX_NESTING_DEPTH) {
    return { ok: false, code: "MAX_DEPTH_EXCEEDED" };
  }
  if (obj === null || typeof obj === "boolean") {
    return { ok: true, code: "OK", value: obj };
  }
  if (typeof obj === "number") {
    if (!Number.isFinite(obj)) {
      return { ok: false, code: "NON_FINITE_NUMBER" };
    }
    return { ok: true, code: "OK", value: obj };
  }
  if (typeof obj === "string") {
    if (obj.length > MAX_STRING_LEN) {
      return { ok: false, code: "STRING_TOO_LONG" };
    }
    if (BIDI_AND_CONTROL_RE.test(obj)) {
      return { ok: false, code: "CONTROL_OR_BIDI_CHAR" };
    }
    return { ok: true, code: "OK", value: obj };
  }
  if (Array.isArray(obj)) {
    if (seen.has(obj)) return { ok: false, code: "CIRCULAR_REFERENCE" };
    if (Object.getOwnPropertySymbols(obj).length > 0) {
      return { ok: false, code: "SYMBOL_KEY_FORBIDDEN" };
    }
    if (obj.length > MAX_LIST_ITEMS) return { ok: false, code: "LIST_TOO_LARGE" };
    seen.add(obj);
    const out: unknown[] = [];
    try {
      for (let i = 0; i < obj.length; i += 1) {
        const desc = Object.getOwnPropertyDescriptor(obj, i);
        if (!desc || !desc.enumerable || typeof desc.get === "function" || typeof desc.set === "function") {
          return { ok: false, code: "UNSAFE_PROPERTY_DESCRIPTOR" };
        }
        const res = validateAndClone(desc.value, depth + 1, counter, seen);
        if (!res.ok) return res;
        out.push(res.value);
      }
    } finally {
      seen.delete(obj);
    }
    return { ok: true, code: "OK", value: out };
  }
  if (isPlainObject(obj)) {
    if (seen.has(obj)) return { ok: false, code: "CIRCULAR_REFERENCE" };
    if (Object.getOwnPropertySymbols(obj).length > 0) {
      return { ok: false, code: "SYMBOL_KEY_FORBIDDEN" };
    }
    const ownNames = Object.getOwnPropertyNames(obj);
    if (ownNames.length > MAX_OBJECT_KEYS) {
      return { ok: false, code: "TOO_MANY_KEYS" };
    }
    seen.add(obj);
    const out: Record<string, unknown> = Object.create(null);
    try {
      for (const key of ownNames) {
        if (FORBIDDEN_KEYS.has(key)) {
          return { ok: false, code: `FORBIDDEN_KEY:${key}` };
        }
        if (key.length > MAX_STRING_LEN) {
          return { ok: false, code: "STRING_TOO_LONG" };
        }
        if (BIDI_AND_CONTROL_RE.test(key)) {
          return { ok: false, code: "CONTROL_OR_BIDI_CHAR" };
        }
        const desc = Object.getOwnPropertyDescriptor(obj, key);
        if (!desc || !desc.enumerable || typeof desc.get === "function" || typeof desc.set === "function") {
          return { ok: false, code: "UNSAFE_PROPERTY_DESCRIPTOR" };
        }
        const res = validateAndClone(desc.value, depth + 1, counter, seen);
        if (!res.ok) return res;
        out[key] = res.value;
      }
    } finally {
      seen.delete(obj);
    }
    return { ok: true, code: "OK", value: out };
  }
  return { ok: false, code: "UNSUPPORTED_TYPE" };
}

function parseIntAuto(token: string): number | null {
  if (/^0x[0-9a-f]+$/i.test(token)) return Number.parseInt(token.slice(2), 16);
  if (/^0[0-7]+$/.test(token)) return Number.parseInt(token, 8);
  if (/^[0-9]+$/.test(token)) return Number.parseInt(token, 10);
  return null;
}

function isIpv4NonPublic(a: number, b: number, c: number, d: number): boolean {
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  void d;
  return false;
}

function parseIpv6ToGroups(raw: string): number[] | null {
  let addr = raw.toLowerCase();
  const lastColon = addr.lastIndexOf(":");
  if (lastColon !== -1 && addr.slice(lastColon + 1).includes(".")) {
    const v4Part = addr.slice(lastColon + 1).split(".");
    if (v4Part.length !== 4 || !v4Part.every((p) => /^\d+$/.test(p))) return null;
    const oct = v4Part.map((p) => Number.parseInt(p, 10));
    if (oct.some((o) => o < 0 || o > 255)) return null;
    const g1 = ((oct[0] << 8) | oct[1]).toString(16);
    const g2 = ((oct[2] << 8) | oct[3]).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${g1}:${g2}`;
  }

  const dblParts = addr.split("::");
  if (dblParts.length > 2) return null;
  const left = dblParts[0] ? dblParts[0].split(":") : [];
  const right = dblParts.length === 2 && dblParts[1] ? dblParts[1].split(":") : [];

  const parseGroup = (g: string): number | null => {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    return Number.parseInt(g, 16);
  };

  const leftNums = left.map(parseGroup);
  const rightNums = right.map(parseGroup);
  if (leftNums.some((x) => x === null) || rightNums.some((x) => x === null)) return null;

  if (dblParts.length === 1) {
    if (leftNums.length !== 8) return null;
    return leftNums as number[];
  }
  const missing = 8 - (leftNums.length + rightNums.length);
  if (missing < 1) return null;
  return [...(leftNums as number[]), ...new Array<number>(missing).fill(0), ...(rightNums as number[])];
}

function isIpv6NonPublic(groups: number[]): boolean {
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups;
  const allZero0to5 = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0;
  if (allZero0to5) return true;
  // ::ffff:0:0/96 (IPv4-mapped): check embedded IPv4 address for exact parity with Python
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
    return isIpv4NonPublic((g6 >> 8) & 0xff, g6 & 0xff, (g7 >> 8) & 0xff, g7 & 0xff);
  }
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) return true;
  if (g0 === 0x0064 && g1 === 0xff9b && ((g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) || g2 === 1)) {
    return true;
  }
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return true;
  if (g0 === 0x2001 && (g1 === 0 || g1 === 0x0db8 || (g1 === 2 && g2 === 0))) return true;
  if (g0 === 0x2002) return true;
  if ((g0 & 0xfe00) === 0xfc00) return true;
  if ((g0 & 0xffc0) === 0xfe80) return true;
  if ((g0 & 0xffc0) === 0xfec0) return true;
  if ((g0 & 0xff00) === 0xff00) return true;
  return false;
}

function detectIpLiteral(host: string): { isIp: boolean; nonPublic: boolean } {
  let cleaned = host.trim();
  if (cleaned.endsWith(".")) cleaned = cleaned.slice(0, -1);
  if (cleaned.startsWith("[") && cleaned.endsWith("]")) {
    cleaned = cleaned.slice(1, -1);
  }
  const zoneIdx = cleaned.indexOf("%");
  if (zoneIdx !== -1) cleaned = cleaned.slice(0, zoneIdx);

  if (cleaned.includes(":")) {
    const groups = parseIpv6ToGroups(cleaned);
    if (groups) {
      return { isIp: true, nonPublic: isIpv6NonPublic(groups) };
    }
    return { isIp: false, nonPublic: false };
  }

  if (/^(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)$/i.test(cleaned)) {
    const n = parseIntAuto(cleaned);
    if (n !== null && n >= 0 && n <= 0xffffffff) {
      return {
        isIp: true,
        nonPublic: isIpv4NonPublic((n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff),
      };
    }
  }

  const parts = cleaned.split(".");
  if (parts.length >= 2 && parts.length <= 4) {
    const vals = parts.map(parseIntAuto);
    if (vals.every((v): v is number => v !== null && v >= 0)) {
      let n: number | null = null;
      if (vals.length === 2 && vals[0] <= 255 && vals[1] <= 0xffffff) {
        n = ((vals[0] << 24) >>> 0) + vals[1];
      } else if (vals.length === 3 && vals[0] <= 255 && vals[1] <= 255 && vals[2] <= 0xffff) {
        n = ((vals[0] << 24) >>> 0) + (vals[1] << 16) + vals[2];
      } else if (vals.length === 4 && vals.every((v) => v <= 255)) {
        n = ((vals[0] << 24) >>> 0) + (vals[1] << 16) + (vals[2] << 8) + vals[3];
      }
      if (n !== null) {
        return {
          isIp: true,
          nonPublic: isIpv4NonPublic((n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff),
        };
      }
    }
  }

  return { isIp: false, nonPublic: false };
}

function domainMatches(host: string, allowedDomains: readonly string[]): boolean {
  const norm = host.toLowerCase().replace(/\.$/, "");
  for (const allowed of allowedDomains) {
    const a = allowed.toLowerCase().replace(/\.$/, "");
    if (norm === a || norm.endsWith(`.${a}`)) return true;
  }
  return false;
}

export function validateOutboundUrl(
  rawUrl: string,
  allowedDomains: readonly string[]
): { ok: boolean; code: string; value: string } {
  const url = normalizeText(rawUrl).trim();
  if (url.length > MAX_STRING_LEN) {
    return { ok: false, code: "STRING_TOO_LONG", value: "Normalized URL exceeds maximum length." };
  }
  if (!url || /\s/.test(url)) {
    return { ok: false, code: "INVALID_URL_FORMAT", value: "URL must be non-empty without whitespace." };
  }
  if (url.includes("\\")) {
    return { ok: false, code: "URL_BACKSLASH_SMUGGLING", value: "Backslashes are prohibited in outbound URLs." };
  }

  // Anchor scheme parsing at index 0 to defeat WHATWG 'https:/host?x=://allowed' confusion
  const schemeMatch = url.match(ANCHORED_SCHEME_RE);
  if (!schemeMatch) {
    return { ok: false, code: "INVALID_URL_SYNTAX", value: "URL must start with '<scheme>://'." };
  }
  const rawScheme = schemeMatch[1].toLowerCase();
  const afterScheme = schemeMatch[2];
  if (rawScheme !== "https") {
    return { ok: false, code: "SCHEME_NOT_HTTPS", value: `Only HTTPS is permitted, got '${rawScheme}:'.` };
  }

  const rawAuthority = afterScheme.split(/[/?#]/, 1)[0];
  if (!rawAuthority) {
    return { ok: false, code: "MISSING_HOSTNAME", value: "URL lacks a valid authority." };
  }
  if (rawAuthority.includes("@")) {
    return { ok: false, code: "URL_CREDENTIALS_FORBIDDEN", value: "Embedded credentials or '@' in authority are blocked." };
  }
  if (rawAuthority.includes("%")) {
    return { ok: false, code: "INVALID_HOSTNAME", value: "Percent-encoded characters are prohibited in hostnames." };
  }
  if (/[^\x20-\x7e]/.test(rawAuthority)) {
    return { ok: false, code: "INVALID_HOSTNAME", value: "Non-ASCII characters in authority are blocked." };
  }

  const hasBracket = rawAuthority.includes("[") || rawAuthority.includes("]");
  if (hasBracket && !/^\[[0-9a-fA-F:.]+\](?::[0-9]+)?$/.test(rawAuthority)) {
    return { ok: false, code: "INVALID_URL_SYNTAX", value: "Malformed bracketed authority." };
  }

  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return { ok: false, code: "INVALID_URL_SYNTAX", value: "Malformed URL syntax." };
  }

  if (parsed.username !== "" || parsed.password !== "") {
    return { ok: false, code: "URL_CREDENTIALS_FORBIDDEN", value: "Embedded credentials in URLs are blocked." };
  }
  if (parsed.port !== "" && parsed.port !== "443") {
    return { ok: false, code: "PORT_NOT_ALLOWED", value: `Only HTTPS port 443 is permitted, got '${parsed.port}'.` };
  }

  const rawHost = rawAuthority.startsWith("[")
    ? rawAuthority.slice(0, rawAuthority.indexOf("]") + 1).toLowerCase()
    : rawAuthority.split(":", 1)[0].toLowerCase();

  if (!rawHost) {
    return { ok: false, code: "MISSING_HOSTNAME", value: "URL lacks a valid hostname." };
  }
  if (rawHost.endsWith("..")) {
    return { ok: false, code: "INVALID_HOSTNAME", value: "Multiple trailing dots in hostname are blocked." };
  }
  const host = rawHost.endsWith(".") ? rawHost.slice(0, -1) : rawHost;

  if (
    METADATA_HOSTNAMES.has(host) ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    return { ok: false, code: "SSRF_METADATA_HOST", value: `Blocked internal/metadata hostname '${host}'.` };
  }

  const ipCheck = detectIpLiteral(host);
  if (ipCheck.isIp) {
    if (ipCheck.nonPublic) {
      return { ok: false, code: "SSRF_PRIVATE_OR_LOOPBACK_IP", value: `Blocked non-public IP literal '${host}'.` };
    }
    return { ok: false, code: "RAW_IP_NOT_ALLOWED", value: "Raw IP literals are blocked; use an allowlisted domain." };
  }

  if (!ASCII_HOST_RE.test(host)) {
    return { ok: false, code: "INVALID_HOSTNAME", value: `Invalid hostname characters in '${host}'.` };
  }
  if (parsed.hostname.toLowerCase().replace(/\.$/, "") !== host) {
    return { ok: false, code: "INVALID_URL_SYNTAX", value: "Parsed hostname diverges from raw authority." };
  }
  if (allowedDomains.length === 0 || !domainMatches(host, allowedDomains)) {
    return { ok: false, code: "DOMAIN_NOT_ALLOWLISTED", value: `Host '${host}' is outside the domain allowlist.` };
  }

  parsed.hostname = host;
  parsed.port = "";
  if (parsed.href.length > MAX_STRING_LEN) {
    return { ok: false, code: "STRING_TOO_LONG", value: "Canonicalized URL exceeds maximum length." };
  }
  return { ok: true, code: "OK", value: parsed.href };
}

function resolveWithSymlinkGuard(rootResolved: string, segments: readonly string[]): string {
  let current = rootResolved;
  const queue = [...segments];
  let hops = 0;
  const seenLinks = new Set<string>();

  while (queue.length > 0) {
    const seg = queue.shift()!;
    if (seg === "" || seg === ".") continue;
    if (seg === "..") {
      current = path.dirname(current);
      continue;
    }
    const nxt = path.resolve(current, seg);
    let stat: { isSymbolicLink(): boolean } | null = null;
    try {
      stat = fs.lstatSync(nxt);
    } catch (err) {
      const code = (err as { code?: string } | null)?.code;
      if (code === "ENOENT") {
        current = nxt;
        continue;
      }
      throw err;
    }

    if (stat.isSymbolicLink()) {
      const linkKey = process.platform === "win32" ? nxt.toLowerCase() : nxt;
      hops += 1;
      if (hops > MAX_SYMLINK_HOPS || seenLinks.has(linkKey)) {
        throw new Error("ELOOP: circular or excessive symlink indirection.");
      }
      seenLinks.add(linkKey);
      let target = fs.readlinkSync(nxt);
      if (/^[\\/]{2}\?[\\/]unc[\\/]/i.test(target)) {
        throw new Error("UNC symlink target blocked.");
      }
      if (/^\\\\\?\\[A-Za-z]:\\/.test(target)) {
        target = target.slice(4);
      } else if (/^(?:[\\/]{2}|\\\?\?[\\/])/.test(target)) {
        throw new Error("UNC or device symlink target blocked.");
      }
      if (/^[A-Za-z]:(?![\\/])/.test(target)) {
        throw new Error("Drive-relative symlink target blocked.");
      }
      if (path.isAbsolute(target)) {
        const rawRoot = path.parse(target).root;
        current =
          process.platform === "win32" && (rawRoot === "\\" || rawRoot === "/")
            ? path.parse(current).root
            : rawRoot;
        const remainder = target.slice(rawRoot.length).replace(/\\/g, "/").split("/").filter(Boolean);
        queue.unshift(...remainder);
      } else {
        const remainder = target.replace(/\\/g, "/").split("/").filter(Boolean);
        queue.unshift(...remainder);
      }
    } else {
      current = nxt;
    }
  }

  return path.resolve(current);
}

export function validateWorkspacePath(
  rawPath: string,
  workspaceRoot: string
): { ok: boolean; code: string; value: string } {
  if (/[\x00\r\n\t]/.test(rawPath)) {
    return { ok: false, code: "CONTROL_OR_BIDI_CHAR", value: "Control/newline/tab characters are prohibited in path." };
  }
  const normRaw = normalizeText(rawPath).trim();
  if (!normRaw) {
    return { ok: false, code: "EMPTY_PATH", value: "Path cannot be empty." };
  }
  if (normRaw.length > MAX_STRING_LEN) {
    return { ok: false, code: "STRING_TOO_LONG", value: "Normalized path exceeds maximum length." };
  }
  if (/^[\\/]{2}/.test(normRaw)) {
    return { ok: false, code: "UNC_PATH_BLOCKED", value: "Network UNC paths are blocked." };
  }
  if (/^[A-Za-z]:/.test(normRaw) || normRaw.startsWith("/") || normRaw.startsWith("\\")) {
    return { ok: false, code: "ABSOLUTE_PATH_BLOCKED", value: "Only workspace-relative paths are accepted." };
  }
  if (normRaw.includes(":")) {
    return { ok: false, code: "INVALID_PATH_CHAR", value: "Colons (including NTFS alternate data streams) are blocked." };
  }

  const posixNorm = normRaw.replace(/\\/g, "/");
  const segments = posixNorm.split("/").filter(Boolean);
  if (segments.length === 0) {
    return { ok: false, code: "EMPTY_OR_ROOT_PATH", value: "Workspace root access is blocked." };
  }

  for (const seg of segments) {
    if (seg === "..") {
      return { ok: false, code: "PATH_TRAVERSAL_BLOCKED", value: "Parent directory traversal ('..') is blocked." };
    }
    if (seg === ".") {
      return { ok: false, code: "EMPTY_OR_ROOT_PATH", value: "Dot segments are prohibited in canonical paths." };
    }
    if (seg !== seg.replace(/[. ]+$/, "")) {
      return { ok: false, code: "TRAILING_DOT_OR_SPACE_BLOCKED", value: `Trailing dot or space in '${seg}' is blocked.` };
    }
    const baseName = seg.split(".", 1)[0].replace(/ +$/, "");
    if (WINDOWS_RESERVED_DEVICE_RE.test(baseName)) {
      return { ok: false, code: "RESERVED_DEVICE_BLOCKED", value: `Reserved Windows device name '${seg}' is blocked.` };
    }
  }

  let resolvedRoot: string;
  let finalCandidate: string;
  try {
    resolvedRoot = fs.existsSync(workspaceRoot) ? fs.realpathSync(workspaceRoot) : path.resolve(workspaceRoot);
    finalCandidate = resolveWithSymlinkGuard(resolvedRoot, segments);
  } catch {
    return { ok: false, code: "PATH_RESOLUTION_ERROR", value: "Unable to resolve path safely (symlink loop or OS error)." };
  }

  const rel = path.relative(resolvedRoot, finalCandidate);
  if (rel === "" || rel === ".") {
    return { ok: false, code: "EMPTY_OR_ROOT_PATH", value: "Workspace root access is blocked." };
  }
  if (rel === ".." || rel.startsWith(`..${path.sep}`) || rel.startsWith("../") || path.isAbsolute(rel)) {
    return { ok: false, code: "WORKSPACE_ESCAPE_BLOCKED", value: "Resolved path escapes workspace root." };
  }

  const relPosix = rel.replace(/\\/g, "/");
  const normRel = normalizeText(relPosix);
  if (relPosix.length > MAX_STRING_LEN || normRel.length > MAX_STRING_LEN) {
    return { ok: false, code: "STRING_TOO_LONG", value: "Resolved path exceeds maximum length." };
  }
  if (/^[\\/]{2}/.test(normRel)) {
    return { ok: false, code: "UNC_PATH_BLOCKED", value: "Resolved path normalizes to UNC path." };
  }
  if (/^[A-Za-z]:/.test(normRel) || normRel.startsWith("/") || normRel.startsWith("\\")) {
    return { ok: false, code: "ABSOLUTE_PATH_BLOCKED", value: "Resolved path normalizes to absolute path." };
  }
  if (relPosix.includes(":") || normRel.includes(":")) {
    return { ok: false, code: "INVALID_PATH_CHAR", value: "Resolved path contains prohibited colon/NTFS stream." };
  }
  if (
    BIDI_AND_CONTROL_RE.test(relPosix) ||
    BIDI_AND_CONTROL_RE.test(normRel) ||
    /[\r\n\t]/.test(relPosix) ||
    /[\r\n\t]/.test(normRel)
  ) {
    return { ok: false, code: "CONTROL_OR_BIDI_CHAR", value: "Resolved path contains control, newline, or bidi characters." };
  }
  const normRelPosix = normRel.replace(/\\/g, "/");
  const allResolvedSegs = [
    ...relPosix.split("/"),
    ...normRelPosix.split("/").filter(Boolean),
  ];
  for (const rseg of allResolvedSegs) {
    const nrseg = normalizeText(rseg);
    if (nrseg === "..") {
      return { ok: false, code: "PATH_TRAVERSAL_BLOCKED", value: "Resolved path normalizes to parent traversal." };
    }
    if (nrseg === ".") {
      return { ok: false, code: "EMPTY_OR_ROOT_PATH", value: "Resolved path normalizes to dot segment." };
    }
    if (nrseg !== nrseg.replace(/[. ]+$/, "")) {
      return {
        ok: false,
        code: "TRAILING_DOT_OR_SPACE_BLOCKED",
        value: `Resolved path segment '${rseg}' has trailing dot or space.`,
      };
    }
    const rbase = nrseg.split(".", 1)[0].replace(/ +$/, "");
    if (WINDOWS_RESERVED_DEVICE_RE.test(rbase)) {
      return {
        ok: false,
        code: "RESERVED_DEVICE_BLOCKED",
        value: `Resolved path targets reserved Windows device '${rseg}'.`,
      };
    }
  }

  const normJoined = segments.join("/");
  for (const pat of SECRET_FILENAME_PATTERNS) {
    if (pat.test(relPosix) || pat.test(normRel) || pat.test(normRelPosix) || pat.test(normJoined)) {
      return { ok: false, code: "SECRET_FILE_BLOCKED", value: `Access to sensitive file '${relPosix}' is denied.` };
    }
  }

  return { ok: true, code: "OK", value: relPosix };
}

export function validateExecArgs(
  binary: string,
  argv: unknown,
  allowedBinaries: readonly string[]
): { ok: boolean; code: string; value: string; cleanBinary?: string; cleanArgv?: string[] } {
  const normBin = normalizeText(binary).trim();
  if (normBin.includes("/") || normBin.includes("\\") || !allowedBinaries.includes(normBin)) {
    return { ok: false, code: "BINARY_NOT_ALLOWLISTED", value: `Binary '${normBin}' is not allowlisted.` };
  }
  if (!Array.isArray(argv) || !argv.every((a): a is string => typeof a === "string")) {
    return { ok: false, code: "INVALID_ARGV", value: "Arguments must be a flat array of strings." };
  }

  const cleanArgv: string[] = [];
  for (const arg of argv) {
    const normArg = normalizeText(arg).trim();
    if (!normArg) {
      return { ok: false, code: "INVALID_ARGV", value: "Empty CLI arguments are blocked." };
    }
    if (normArg.length > MAX_STRING_LEN) {
      return { ok: false, code: "STRING_TOO_LONG", value: "Normalized CLI argument exceeds maximum length." };
    }
    if (SHELL_META_RE.test(normArg) || !SAFE_ARGV_RE.test(normArg)) {
      return { ok: false, code: "SHELL_METACHAR_BLOCKED", value: `Blocked unsafe character in arg '${normArg}'.` };
    }
    const low = normArg.toLowerCase();
    const flagHead = low.split(/[=:]/, 1)[0];
    if (BLOCKED_EXEC_FLAG_HEADS.has(flagHead)) {
      return { ok: false, code: "DANGEROUS_FLAG_BLOCKED", value: `Blocked dangerous execution flag '${normArg}'.` };
    }
    if (!flagHead.startsWith("--")) {
      const shortMatch = flagHead.match(/^-([a-z]+)/);
      if (shortMatch && (shortMatch[1].includes("c") || shortMatch[1].includes("e"))) {
        return { ok: false, code: "DANGEROUS_FLAG_BLOCKED", value: `Blocked combined/attached short flag '${normArg}'.` };
      }
    }
    cleanArgv.push(normArg);
  }

  return { ok: true, code: "OK", value: "Validated argv.", cleanBinary: normBin, cleanArgv };
}

function safeDecodeUri(input: string, plusAsSpace: boolean): string {
  const prepared = plusAsSpace ? input.replace(/\+/g, " ") : input;
  return prepared.replace(/(?:%[0-9a-fA-F]{2})+/g, (seq) => {
    const bytes = new Uint8Array(seq.length / 3);
    for (let i = 0; i < seq.length; i += 3) {
      bytes[i / 3] = Number.parseInt(seq.slice(i + 1, i + 3), 16);
    }
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  });
}

function matchSecretText(text: string): string | null {
  for (const [label, pattern] of OUTBOUND_SECRET_PATTERNS) {
    if (pattern.test(text)) {
      return `SECRET_EXFILTRATION_BLOCKED:${label}`;
    }
  }
  return null;
}

function collectStrings(value: unknown, out: string[]): void {
  if (typeof value === "string") {
    out.push(value);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out);
    return;
  }
  if (value !== null && typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out.push(k);
      collectStrings(v, out);
    }
  }
}

function decodeBase64Candidates(
  text: string,
  seen: Set<string>,
  ops: { count: number }
): { ok: boolean; chunks: string[] } {
  const out: string[] = [];
  const matches = text.match(BASE64_CANDIDATE_RE);
  if (!matches) return { ok: true, chunks: out };

  const newTokens: string[] = [];
  for (const full of matches) {
    if (full.length > MAX_STRING_LEN) {
      return { ok: false, chunks: [] };
    }
    const bounds: number[] = [-1];
    for (let i = 0; i < full.length; i += 1) {
      const ch = full[i];
      if (ch === "/" || ch === "_" || ch === "-" || ch === "+") bounds.push(i);
    }
    bounds.push(full.length);

    for (let bi = 0; bi < bounds.length; bi += 1) {
      const start = bounds[bi] + 1;
      for (let bj = bi + 1; bj < bounds.length; bj += 1) {
        const end = bounds[bj];
        if (end - start < 20) continue;
        ops.count += 1;
        if (ops.count > MAX_B64_CANDIDATES * 4) {
          return { ok: false, chunks: [] };
        }
        const tok = full.slice(start, end);
        if (!seen.has(tok)) {
          seen.add(tok);
          if (seen.size > MAX_B64_CANDIDATES) {
            return { ok: false, chunks: [] };
          }
          newTokens.push(tok);
        }
      }
    }
  }

  for (const token of newTokens) {
    for (const urlsafe of [false, true]) {
      const std = urlsafe ? token.replace(/-/g, "+").replace(/_/g, "/") : token;
      let core = std.replace(/=+$/, "");
      if (core.length % 4 === 1) core = core.slice(0, -1);
      if (core.length < 20) continue;
      const padded = core + "=".repeat((4 - (core.length % 4)) % 4);
      try {
        const bin = atob(padded);
        const bytes = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
        const chunk = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
        if (chunk.length >= 8) out.push(chunk);
      } catch {
        // Ignore non-base64 tokens
      }
    }
  }
  return { ok: true, chunks: out };
}

export function scanOutboundSecrets(args: Record<string, unknown>): { ok: boolean; code: string } {
  const rawStrings: string[] = [];
  collectStrings(args, rawStrings);
  const seenB64 = new Set<string>();
  const b64Ops = { count: 0 };

  for (const s of rawStrings) {
    const nfkc = normalizeText(s);
    const rfc1 = safeDecodeUri(s, false);
    const rfc2 = safeDecodeUri(rfc1, false);
    const plus1 = safeDecodeUri(s, true);
    const plus2 = safeDecodeUri(plus1, true);
    const nfkcRfc1 = safeDecodeUri(nfkc, false);
    const nfkcRfc2 = safeDecodeUri(nfkcRfc1, false);
    const nfkcPlus1 = safeDecodeUri(nfkc, true);
    const nfkcPlus2 = safeDecodeUri(nfkcPlus1, true);

    const forms = [
      s, nfkc,
      rfc1, normalizeText(rfc1),
      rfc2, normalizeText(rfc2),
      plus1, normalizeText(plus1),
      plus2, normalizeText(plus2),
      nfkcRfc1, normalizeText(nfkcRfc1),
      nfkcRfc2, normalizeText(nfkcRfc2),
      nfkcPlus1, normalizeText(nfkcPlus1),
      nfkcPlus2, normalizeText(nfkcPlus2),
    ];
    const candidates: string[] = [];
    for (const form of forms) {
      if (form && !candidates.includes(form)) candidates.push(form);
    }

    for (const text of candidates) {
      const hit = matchSecretText(text);
      if (hit) return { ok: false, code: hit };
      const b64Res = decodeBase64Candidates(text, seenB64, b64Ops);
      if (!b64Res.ok) return { ok: false, code: "SECRET_SCAN_LIMIT_EXCEEDED" };
      for (const decoded of b64Res.chunks) {
        const b64Hit = matchSecretText(decoded) ?? matchSecretText(normalizeText(decoded));
        if (b64Hit) return { ok: false, code: b64Hit };
      }
    }
  }
  return { ok: true, code: "OK" };
}

export class ToolCallFirewall {
  private readonly tools = new Map<string, ToolSpec>();
  private readonly workspaceRoot: string;
  private readonly maxConsecutiveDenials: number;
  private readonly maxSessions: number;
  private readonly sessions = new Map<string, SessionState>();

  constructor(
    tools: readonly ToolSpec[],
    workspaceRoot: string,
    maxConsecutiveDenials = 5,
    maxSessions = 10_000
  ) {
    if (!isValidPositiveInt(maxConsecutiveDenials)) {
      throw new Error("maxConsecutiveDenials must be a positive integer >= 1.");
    }
    if (!isValidPositiveInt(maxSessions)) {
      throw new Error("maxSessions must be a positive integer >= 1.");
    }
    for (const tool of tools) {
      if (this.tools.has(tool.name)) {
        throw new Error(`Duplicate tool name '${tool.name}'.`);
      }
      const kind = tool.kind ?? "generic";
      if (!VALID_KINDS.has(kind)) {
        throw new Error(`Unsupported tool kind '${String(kind)}'.`);
      }
      const maxCalls = tool.maxCallsPerSession ?? 20;
      if (!isValidPositiveInt(maxCalls)) {
        throw new Error(`Tool '${tool.name}' maxCallsPerSession must be >= 1.`);
      }
      // Deep-clone Spec arrays so caller mutation post-construction cannot tamper policies
      this.tools.set(tool.name, {
        name: tool.name,
        allowedArgs: [...tool.allowedArgs],
        requiredArgs: tool.requiredArgs ? [...tool.requiredArgs] : [],
        kind,
        allowedDomains: tool.allowedDomains ? [...tool.allowedDomains] : [],
        allowedBinaries: tool.allowedBinaries ? [...tool.allowedBinaries] : [],
        maxCallsPerSession: maxCalls,
        scanSecrets: tool.scanSecrets,
      });
    }
    this.workspaceRoot = fs.existsSync(workspaceRoot) ? fs.realpathSync(workspaceRoot) : path.resolve(workspaceRoot);
    this.maxConsecutiveDenials = maxConsecutiveDenials;
    this.maxSessions = maxSessions;
  }

  clearSession(sessionId: string): void {
    this.sessions.delete(sessionId);
  }

  private getSession(sessionId: string): SessionState {
    const existing = this.sessions.get(sessionId);
    if (existing) {
      this.sessions.delete(sessionId);
      this.sessions.set(sessionId, existing);
      return existing;
    }
    if (this.sessions.size >= this.maxSessions) {
      const oldest = this.sessions.keys().next().value;
      if (oldest !== undefined) this.sessions.delete(oldest);
    }
    const state: SessionState = { callsByTool: new Map(), consecutiveDenials: 0, circuitOpen: false };
    this.sessions.set(sessionId, state);
    return state;
  }

  private deny(state: SessionState, reasonCode: string, detail: string): FirewallDecision {
    state.consecutiveDenials += 1;
    if (state.consecutiveDenials >= this.maxConsecutiveDenials) {
      state.circuitOpen = true;
    }
    return { allowed: false, reasonCode, detail };
  }

  evaluate(sessionId: unknown, toolName: unknown, rawArgs: unknown): FirewallDecision {
    if (typeof sessionId !== "string" || !sessionId.trim() || sessionId.length > MAX_SESSION_ID_LEN) {
      return {
        allowed: false,
        reasonCode: "INVALID_SESSION_ID",
        detail: "sessionId must be a non-empty string <= 128 chars.",
      };
    }

    const state = this.getSession(sessionId);
    if (state.circuitOpen) {
      return {
        allowed: false,
        reasonCode: "CIRCUIT_BREAKER_OPEN",
        detail: "Session halted after repeated policy violations.",
      };
    }

    if (typeof toolName !== "string" || !this.tools.has(toolName)) {
      return this.deny(state, "UNKNOWN_TOOL", `Tool '${String(toolName)}' is not registered.`);
    }

    if (!isPlainObject(rawArgs)) {
      return this.deny(state, "ARGS_NOT_OBJECT", "Tool arguments must be a plain object.");
    }

    const structRes = validateAndClone(rawArgs, 0, { count: 0 }, new Set());
    if (!structRes.ok || !isPlainObject(structRes.value)) {
      return this.deny(state, structRes.code, `Structural validation failed: ${structRes.code}.`);
    }
    const sanitized = structRes.value;

    const encodedBytes = new TextEncoder().encode(JSON.stringify(sanitized)).byteLength;
    if (encodedBytes > MAX_PAYLOAD_BYTES) {
      return this.deny(state, "PAYLOAD_TOO_LARGE", `Payload ${encodedBytes} bytes exceeds ${MAX_PAYLOAD_BYTES}.`);
    }

    const spec = this.tools.get(toolName)!;
    const maxCalls = spec.maxCallsPerSession ?? 20;
    const used = state.callsByTool.get(toolName) ?? 0;
    if (used >= maxCalls) {
      return this.deny(state, "TOOL_BUDGET_EXCEEDED", `Tool '${toolName}' exceeded ${maxCalls} calls.`);
    }

    const allowedSet = new Set(spec.allowedArgs);
    const unknownKeys = Object.keys(sanitized).filter((k) => !allowedSet.has(k));
    if (unknownKeys.length > 0) {
      return this.deny(state, "UNKNOWN_ARGUMENTS", `Unexpected keys: ${unknownKeys.sort().join(", ")}.`);
    }

    const missingKeys = (spec.requiredArgs ?? []).filter((k) => !Object.hasOwn(sanitized, k));
    if (missingKeys.length > 0) {
      return this.deny(state, "MISSING_ARGUMENTS", `Missing required keys: ${missingKeys.sort().join(", ")}.`);
    }

    if (spec.kind === "http_fetch") {
      if (typeof sanitized.url !== "string") {
        return this.deny(state, "INVALID_URL_TYPE", "URL must be a string.");
      }
      const urlRes = validateOutboundUrl(sanitized.url, spec.allowedDomains ?? []);
      if (!urlRes.ok) {
        return this.deny(state, urlRes.code, urlRes.value);
      }
      sanitized.url = urlRes.value;
    } else if (spec.kind === "file_read") {
      if (typeof sanitized.path !== "string") {
        return this.deny(state, "INVALID_PATH_TYPE", "Path must be a string.");
      }
      const pathRes = validateWorkspacePath(sanitized.path, this.workspaceRoot);
      if (!pathRes.ok) {
        return this.deny(state, pathRes.code, pathRes.value);
      }
      sanitized.path = pathRes.value;
    } else if (spec.kind === "exec_cli") {
      if (typeof sanitized.binary !== "string") {
        return this.deny(state, "INVALID_BINARY_TYPE", "Binary must be a string.");
      }
      const argvVal = Object.hasOwn(sanitized, "argv") ? sanitized.argv : [];
      const execRes = validateExecArgs(sanitized.binary, argvVal, spec.allowedBinaries ?? []);
      if (!execRes.ok || !execRes.cleanBinary || !execRes.cleanArgv) {
        return this.deny(state, execRes.code, execRes.value);
      }
      sanitized.binary = execRes.cleanBinary;
      sanitized.argv = execRes.cleanArgv;
    }

    // Scan canonicalized sanitized args for outbound secret exfiltration
    const shouldScanSecrets =
      spec.scanSecrets !== undefined
        ? spec.scanSecrets
        : spec.kind === "http_fetch" || spec.kind === "generic" || spec.kind === "exec_cli";
    if (shouldScanSecrets) {
      const sec = scanOutboundSecrets(sanitized);
      if (!sec.ok) {
        return this.deny(state, sec.code, "Blocked potential secret exfiltration in tool arguments.");
      }
    }

    state.callsByTool.set(toolName, used + 1);
    state.consecutiveDenials = 0;
    return {
      allowed: true,
      reasonCode: "ALLOW",
      detail: `Approved call to '${toolName}'.`,
      sanitizedArgs: sanitized,
    };
  }
}
