/**
 * Pure ES module for safely parsing WireGuard `.conf` profiles in browsers and Node.js.
 * Zero dependencies, zero DOM/window access.
 */

export const MAX_WG_CONF_BYTES = 16 * 1024;
export const MAX_WG_CONF_LINES = 200;

const INTERFACE_ALLOWLIST = new Set(["privatekey", "address", "mtu", "reserved"]);
const PEER_ALLOWLIST = new Set(["publickey", "presharedkey", "endpoint"]);
const DANGEROUS_DIRECTIVES = new Set([
  "preup",
  "postup",
  "predown",
  "postdown",
  "table",
  "saveconfig",
]);

const B64_STD_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_32_RE = /^[A-Za-z0-9+/]{43}=$/;
const B64_STRICT_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const HOSTNAME_RE = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$/;
const INT_RE = /^\d+$/;

const encoder = new TextEncoder();

function decodeBase64Bytes(raw, label) {
  if (!raw || typeof raw !== "string" || !B64_STRICT_RE.test(raw)) {
    throw new Error(`Invalid Base64 format for ${label}`);
  }
  const pad = raw.endsWith("==") ? 2 : raw.endsWith("=") ? 1 : 0;
  const outLen = (raw.length / 4) * 3 - pad;
  const bytes = new Uint8Array(outLen);
  let outIdx = 0;

  for (let i = 0; i < raw.length; i += 4) {
    const c1 = B64_STD_CHARS.indexOf(raw[i]);
    const c2 = B64_STD_CHARS.indexOf(raw[i + 1]);
    const c3 = raw[i + 2] === "=" ? 0 : B64_STD_CHARS.indexOf(raw[i + 2]);
    const c4 = raw[i + 3] === "=" ? 0 : B64_STD_CHARS.indexOf(raw[i + 3]);
    if (c1 < 0 || c2 < 0 || (raw[i + 2] !== "=" && c3 < 0) || (raw[i + 3] !== "=" && c4 < 0)) {
      throw new Error(`Invalid Base64 character in ${label}`);
    }
    const triple = (c1 << 18) | (c2 << 12) | (c3 << 6) | c4;
    if (outIdx < outLen) bytes[outIdx++] = (triple >> 16) & 0xff;
    if (outIdx < outLen) bytes[outIdx++] = (triple >> 8) & 0xff;
    if (outIdx < outLen) bytes[outIdx++] = triple & 0xff;
  }
  return bytes;
}

function validateWgKey(value, label) {
  if (!B64_32_RE.test(value)) {
    throw new Error(`${label} must be a valid 32-byte Base64 WireGuard key`);
  }
  const bytes = decodeBase64Bytes(value, label);
  if (bytes.length !== 32) {
    throw new Error(`${label} must decode to exactly 32 bytes`);
  }
  return value;
}

function isValidIpv4(ip) {
  const m = IPV4_RE.exec(ip);
  if (!m) return false;
  for (let i = 1; i <= 4; i++) {
    const part = m[i];
    if (part.length > 1 && part.startsWith("0")) return false;
    const n = Number(part);
    if (n < 0 || n > 255) return false;
  }
  return true;
}

function isValidIpv6(ip) {
  if (!ip || ip.includes("%") || ip.includes(" ") || !/^[0-9a-fA-F:.]+$/.test(ip)) {
    return false;
  }
  if (!ip.includes(":")) return false;
  const doubleColonParts = ip.split("::");
  if (doubleColonParts.length > 2) return false;

  const parseGroups = (segment) => {
    if (!segment) return { count: 0, ok: true };
    const tokens = segment.split(":");
    let count = 0;
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (!tok) return { count: 0, ok: false };
      if (tok.includes(".")) {
        if (i !== tokens.length - 1 || !isValidIpv4(tok)) {
          return { count: 0, ok: false };
        }
        count += 2;
      } else if (/^[0-9a-fA-F]{1,4}$/.test(tok)) {
        count += 1;
      } else {
        return { count: 0, ok: false };
      }
    }
    return { count, ok: true };
  };

  if (doubleColonParts.length === 1) {
    const res = parseGroups(ip);
    return res.ok && res.count === 8;
  }
  const left = parseGroups(doubleColonParts[0]);
  const right = parseGroups(doubleColonParts[1]);
  return left.ok && right.ok && left.count + right.count < 8;
}

function normalizeAddressList(rawAddress) {
  const parts = rawAddress
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length < 1 || parts.length > 2) {
    throw new Error("Address must contain 1 or 2 IPv4/IPv6 addresses");
  }
  return parts.map((entry) => {
    const slashIdx = entry.indexOf("/");
    let ip = entry;
    let prefixStr = "";
    if (slashIdx >= 0) {
      if (entry.indexOf("/", slashIdx + 1) >= 0) {
        throw new Error(`Invalid Address CIDR: ${entry}`);
      }
      ip = entry.slice(0, slashIdx).trim();
      prefixStr = entry.slice(slashIdx + 1).trim();
    }
    if (isValidIpv4(ip)) {
      if (!prefixStr) return `${ip}/32`;
      if (!INT_RE.test(prefixStr)) throw new Error(`Invalid IPv4 prefix in Address: ${entry}`);
      const pfx = Number(prefixStr);
      if (pfx < 0 || pfx > 32) throw new Error(`IPv4 prefix out of range (0-32): ${entry}`);
      return `${ip}/${pfx}`;
    }
    if (isValidIpv6(ip)) {
      if (!prefixStr) return `${ip}/128`;
      if (!INT_RE.test(prefixStr)) throw new Error(`Invalid IPv6 prefix in Address: ${entry}`);
      const pfx = Number(prefixStr);
      if (pfx < 0 || pfx > 128) throw new Error(`IPv6 prefix out of range (0-128): ${entry}`);
      return `${ip}/${pfx}`;
    }
    throw new Error(`Invalid IP address in Address: ${entry}`);
  });
}

function parseEndpoint(rawEndpoint) {
  const text = rawEndpoint.trim();
  if (!text) {
    throw new Error("Endpoint must not be empty");
  }
  let server = "";
  let portStr = "";

  if (text.startsWith("[")) {
    const closeIdx = text.indexOf("]");
    if (closeIdx < 0 || text[closeIdx + 1] !== ":") {
      throw new Error(`Invalid IPv6 Endpoint format: ${text}`);
    }
    server = text.slice(1, closeIdx).trim();
    portStr = text.slice(closeIdx + 2).trim();
    if (!isValidIpv6(server)) {
      throw new Error(`Invalid IPv6 address in Endpoint: ${text}`);
    }
  } else {
    const colonIdx = text.lastIndexOf(":");
    if (colonIdx <= 0) {
      throw new Error(`Endpoint must include port (host:port): ${text}`);
    }
    if (text.indexOf(":") !== colonIdx) {
      throw new Error(`IPv6 Endpoint must wrap address in brackets ([ipv6]:port): ${text}`);
    }
    server = text.slice(0, colonIdx).trim();
    portStr = text.slice(colonIdx + 1).trim();
    if (!server || /\s/.test(server) || server.includes("[") || server.includes("]")) {
      throw new Error(`Invalid host in Endpoint: ${text}`);
    }
    if (!isValidIpv4(server) && !HOSTNAME_RE.test(server)) {
      throw new Error(`Invalid hostname or IP in Endpoint: ${text}`);
    }
  }

  if (!INT_RE.test(portStr)) {
    throw new Error(`Invalid port in Endpoint: ${text}`);
  }
  const server_port = Number(portStr);
  if (server_port < 1 || server_port > 65535) {
    throw new Error(`Endpoint port out of range (1-65535): ${server_port}`);
  }
  return { server, server_port };
}

function parseReserved(rawReserved) {
  const text = rawReserved.trim();
  if (!text) return [];

  // JSON array or comma-separated integers: "[12, 34, 56]" or "12, 34, 56"
  if (text.startsWith("[") || text.includes(",")) {
    let body = text;
    if (text.startsWith("[")) {
      if (!text.endsWith("]")) {
        throw new Error("Invalid Reserved array syntax");
      }
      body = text.slice(1, -1).trim();
    }
    const parts = body
      .split(",")
      .map((p) => p.trim())
      .filter((p) => p.length > 0);
    if (parts.length !== 3) {
      throw new Error("Reserved must contain exactly 3 byte integers (0-255)");
    }
    return parts.map((p) => {
      if (!INT_RE.test(p)) {
        throw new Error(`Invalid integer in Reserved: ${p}`);
      }
      const n = Number(p);
      if (n < 0 || n > 255) {
        throw new Error(`Reserved byte out of range (0-255): ${n}`);
      }
      return n;
    });
  }

  // 3-byte Base64 form (e.g., Cloudflare WARP "AAAA" -> [0, 0, 0])
  if (text.length !== 4 || !B64_STRICT_RE.test(text)) {
    throw new Error("Reserved must be 3 integers (0-255) or a 3-byte Base64 string");
  }
  const bytes = decodeBase64Bytes(text, "Reserved");
  if (bytes.length !== 3) {
    throw new Error("Base64 Reserved must decode to exactly 3 bytes");
  }
  return [bytes[0], bytes[1], bytes[2]];
}

function parseMtu(rawMtu) {
  const text = rawMtu.trim();
  if (!INT_RE.test(text)) {
    throw new Error(`Invalid MTU value: ${text}`);
  }
  const mtu = Number(text);
  if (mtu < 576 || mtu > 1500) {
    throw new Error(`MTU must be between 576 and 1500, got ${mtu}`);
  }
  return mtu;
}

/**
 * Parse a WireGuard `.conf` text into normalized fields compatible with relay-box exit nodes.
 *
 * @param {string} rawText
 * @returns {{
 *   private_key: string,
 *   local_address: string[],
 *   mtu: number,
 *   reserved: number[],
 *   public_key: string,
 *   pre_shared_key: string,
 *   server: string,
 *   server_port: number,
 *   ignoredDirectives: string[],
 *   dangerousDirectives: string[],
 * }}
 */
export function parseWireGuardConf(rawText) {
  if (typeof rawText !== "string") {
    throw new Error("WireGuard config must be a string");
  }
  const byteLen = encoder.encode(rawText).length;
  if (byteLen > MAX_WG_CONF_BYTES) {
    throw new Error(`WireGuard config exceeds ${MAX_WG_CONF_BYTES} bytes limit (got ${byteLen})`);
  }

  const normalized = rawText.replace(/^\uFEFF/, "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const lines = normalized.split("\n");
  if (lines.length > MAX_WG_CONF_LINES) {
    throw new Error(`WireGuard config exceeds ${MAX_WG_CONF_LINES} lines limit (got ${lines.length})`);
  }

  let section = "";
  let seenInterface = 0;
  let seenPeer = 0;
  const ifaceKeys = new Map();
  const peerKeys = new Map();
  const ignoredDirectives = [];
  const dangerousDirectives = [];

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith(";")) {
      continue;
    }

    if (trimmed.startsWith("[") && trimmed.endsWith("]")) {
      const secName = trimmed.slice(1, -1).trim().toLowerCase();
      if (secName === "interface") {
        seenInterface += 1;
        if (seenInterface > 1) {
          throw new Error("Multiple [Interface] sections are not allowed");
        }
        section = "interface";
        continue;
      }
      if (secName === "peer") {
        seenPeer += 1;
        if (seenPeer > 1) {
          throw new Error("Multiple [Peer] sections are not allowed");
        }
        section = "peer";
        continue;
      }
      throw new Error(`Unsupported WireGuard section: [${secName}]`);
    }

    if (!section) {
      throw new Error(`Directive found outside [Interface] or [Peer] on line ${i + 1}`);
    }

    const eqIdx = trimmed.indexOf("=");
    if (eqIdx <= 0) {
      throw new Error(`Malformed WireGuard directive on line ${i + 1}`);
    }
    // Split on FIRST '=' only so Base64 '=' padding is never truncated.
    const rawKey = trimmed.slice(0, eqIdx).trim();
    const rawVal = trimmed.slice(eqIdx + 1).trim();
    const keyLower = rawKey.toLowerCase();

    if (DANGEROUS_DIRECTIVES.has(keyLower)) {
      dangerousDirectives.push(rawKey);
      ignoredDirectives.push(rawKey);
      continue;
    }

    const allowlist = section === "interface" ? INTERFACE_ALLOWLIST : PEER_ALLOWLIST;
    const targetMap = section === "interface" ? ifaceKeys : peerKeys;

    if (!allowlist.has(keyLower)) {
      ignoredDirectives.push(rawKey);
      continue;
    }

    if (targetMap.has(keyLower)) {
      throw new Error(`Duplicate directive '${rawKey}' in [${section === "interface" ? "Interface" : "Peer"}]`);
    }
    targetMap.set(keyLower, rawVal);
  }

  if (seenInterface !== 1) {
    throw new Error("WireGuard config must contain exactly one [Interface] section");
  }
  if (seenPeer !== 1) {
    throw new Error("WireGuard config must contain exactly one [Peer] section");
  }

  const rawPrivateKey = ifaceKeys.get("privatekey") || "";
  if (!rawPrivateKey) {
    throw new Error("Missing required [Interface] PrivateKey");
  }
  const private_key = validateWgKey(rawPrivateKey, "PrivateKey");

  const rawAddress = ifaceKeys.get("address") || "";
  if (!rawAddress) {
    throw new Error("Missing required [Interface] Address");
  }
  const local_address = normalizeAddressList(rawAddress);

  const mtu = ifaceKeys.has("mtu") && ifaceKeys.get("mtu") !== ""
    ? parseMtu(ifaceKeys.get("mtu"))
    : 1280;

  const reserved = ifaceKeys.has("reserved") && ifaceKeys.get("reserved") !== ""
    ? parseReserved(ifaceKeys.get("reserved"))
    : [];

  const rawPublicKey = peerKeys.get("publickey") || "";
  if (!rawPublicKey) {
    throw new Error("Missing required [Peer] PublicKey");
  }
  const public_key = validateWgKey(rawPublicKey, "PublicKey");

  let pre_shared_key = "";
  const rawPsk = peerKeys.get("presharedkey") || "";
  if (rawPsk) {
    pre_shared_key = validateWgKey(rawPsk, "PresharedKey");
  }

  const rawEndpoint = peerKeys.get("endpoint") || "";
  if (!rawEndpoint) {
    throw new Error("Missing required [Peer] Endpoint");
  }
  const { server, server_port } = parseEndpoint(rawEndpoint);

  return {
    private_key,
    local_address,
    mtu,
    reserved,
    public_key,
    pre_shared_key,
    server,
    server_port,
    ignoredDirectives,
    dangerousDirectives,
  };
}
