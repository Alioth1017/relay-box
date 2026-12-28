import assert from "node:assert/strict";
import test from "node:test";
import {
  MAX_WG_CONF_BYTES,
  MAX_WG_CONF_LINES,
  parseWireGuardConf,
} from "../app/web/js/wg_import.mjs";

const PRIV_KEY = "oA6e6rY2wK1Q0yT+v7N2p9r5S3u1W8x0Z4b6d8f2h0k=";
const PUB_KEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";
const PSK_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=";

test("parses standard IPv4 config and preserves Base64 '=' padding", () => {
  const conf = `
[Interface]
PrivateKey = ${PRIV_KEY}
Address = 172.16.0.2/32
DNS = 1.1.1.1
MTU = 1420

[Peer]
PublicKey = ${PUB_KEY}
PresharedKey = ${PSK_KEY}
AllowedIPs = 0.0.0.0/0
Endpoint = engage.cloudflareclient.com:2408
PersistentKeepalive = 25
`;
  const result = parseWireGuardConf(conf);
  assert.equal(result.private_key, PRIV_KEY);
  assert.equal(result.public_key, PUB_KEY);
  assert.equal(result.pre_shared_key, PSK_KEY);
  assert.deepEqual(result.local_address, ["172.16.0.2/32"]);
  assert.equal(result.mtu, 1420);
  assert.deepEqual(result.reserved, []);
  assert.equal(result.server, "engage.cloudflareclient.com");
  assert.equal(result.server_port, 2408);
  assert.deepEqual(result.ignoredDirectives, ["DNS", "AllowedIPs", "PersistentKeepalive"]);
  assert.deepEqual(result.dangerousDirectives, []);
});

test("handles dual-stack Address with missing prefixes and defaults MTU to 1280", () => {
  const conf = `[interface]
privatekey=${PRIV_KEY}
address = 10.0.0.2, 2606:4700:110:8a36:df92:102a:9602:fa18

[peer]
publickey=${PUB_KEY}
endpoint=162.159.192.1:2408
`;
  const result = parseWireGuardConf(conf);
  assert.deepEqual(result.local_address, [
    "10.0.0.2/32",
    "2606:4700:110:8a36:df92:102a:9602:fa18/128",
  ]);
  assert.equal(result.mtu, 1280);
  assert.equal(result.pre_shared_key, "");
  assert.equal(result.server, "162.159.192.1");
  assert.equal(result.server_port, 2408);
});

test("parses bracketed [ipv6]:port Endpoint and rejects unbracketed IPv6", () => {
  const conf = `[Interface]
PrivateKey = ${PRIV_KEY}
Address = fd00::2/128

[Peer]
PublicKey = ${PUB_KEY}
Endpoint = [2606:4700:d0::a29f:c001]:2408
`;
  const result = parseWireGuardConf(conf);
  assert.equal(result.server, "2606:4700:d0::a29f:c001");
  assert.equal(result.server_port, 2408);

  const badConf = conf.replace("[2606:4700:d0::a29f:c001]:2408", "2606:4700:d0::a29f:c001:2408");
  assert.throws(() => parseWireGuardConf(badConf), /brackets/i);
});

test("parses Cloudflare WARP Reserved in CSV, JSON array, and 3-byte Base64 formats", () => {
  const makeConf = (reservedLine) => `[Interface]
PrivateKey = ${PRIV_KEY}
Address = 172.16.0.2/32
${reservedLine}

[Peer]
PublicKey = ${PUB_KEY}
Endpoint = 162.159.192.1:2408
`;
  assert.deepEqual(parseWireGuardConf(makeConf("Reserved = 12, 34, 56")).reserved, [12, 34, 56]);
  assert.deepEqual(parseWireGuardConf(makeConf("Reserved = [255, 0, 128]")).reserved, [255, 0, 128]);
  assert.deepEqual(parseWireGuardConf(makeConf("Reserved = AAAA")).reserved, [0, 0, 0]);
  assert.deepEqual(parseWireGuardConf(makeConf("Reserved = AQID")).reserved, [1, 2, 3]);
  assert.throws(() => parseWireGuardConf(makeConf("Reserved = 1, 2, 256")), /0-255/);
  assert.throws(() => parseWireGuardConf(makeConf("Reserved = 1, 2")), /3 byte/);
});

test("strips and warns on dangerous wg-quick directives without executing them", () => {
  const conf = `[Interface]
PrivateKey = ${PRIV_KEY}
Address = 10.0.0.2/32
PreUp = echo preup
PostUp = iptables -A FORWARD -i %i -j ACCEPT
PreDown = echo predown
PostDown = iptables -D FORWARD -i %i -j ACCEPT
Table = off
SaveConfig = true

[Peer]
PublicKey = ${PUB_KEY}
Endpoint = 162.159.192.1:2408
`;
  const result = parseWireGuardConf(conf);
  assert.deepEqual(result.dangerousDirectives, [
    "PreUp",
    "PostUp",
    "PreDown",
    "PostDown",
    "Table",
    "SaveConfig",
  ]);
  assert.deepEqual(result.ignoredDirectives, result.dangerousDirectives);
});

test("strips '#' and ';' comments and handles CRLF line endings", () => {
  const conf = [
    "\uFEFF# Full line hash comment",
    "; Full line semicolon comment",
    "[Interface]",
    `PrivateKey = ${PRIV_KEY}`,
    "# Mid-section comment",
    "Address = 10.8.0.2/24, fd00::2/64",
    "",
    "[Peer]",
    "; Another comment",
    `PublicKey = ${PUB_KEY}`,
    "Endpoint = wg.example.org:51820",
  ].join("\r\n");

  const result = parseWireGuardConf(conf);
  assert.deepEqual(result.local_address, ["10.8.0.2/24", "fd00::2/64"]);
  assert.equal(result.server, "wg.example.org");
  assert.equal(result.server_port, 51820);
});

test("rejects multiple [Peer], multiple [Interface], and duplicate allowlisted keys", () => {
  const multiPeer = `[Interface]
PrivateKey = ${PRIV_KEY}
Address = 10.0.0.2/32
[Peer]
PublicKey = ${PUB_KEY}
Endpoint = 1.1.1.1:51820
[Peer]
PublicKey = ${PUB_KEY}
Endpoint = 2.2.2.2:51820
`;
  assert.throws(() => parseWireGuardConf(multiPeer), /Multiple \[Peer\]/);

  const multiIface = `[Interface]
PrivateKey = ${PRIV_KEY}
Address = 10.0.0.2/32
[Interface]
PrivateKey = ${PRIV_KEY}
Address = 10.0.0.3/32
[Peer]
PublicKey = ${PUB_KEY}
Endpoint = 1.1.1.1:51820
`;
  assert.throws(() => parseWireGuardConf(multiIface), /Multiple \[Interface\]/);

  const dupKey = `[Interface]
PrivateKey = ${PRIV_KEY}
privatekey = ${PRIV_KEY}
Address = 10.0.0.2/32
[Peer]
PublicKey = ${PUB_KEY}
Endpoint = 1.1.1.1:51820
`;
  assert.throws(() => parseWireGuardConf(dupKey), /Duplicate directive/i);
});

test("rejects oversized configs (>16 KiB or >200 lines)", () => {
  const tooLarge = "#".repeat(MAX_WG_CONF_BYTES + 1);
  assert.throws(() => parseWireGuardConf(tooLarge), /bytes/i);

  const tooManyLines = new Array(MAX_WG_CONF_LINES + 1).fill("# comment").join("\n");
  assert.throws(() => parseWireGuardConf(tooManyLines), /lines/i);
});

test("validates required fields and 32-byte Base64 keys without echoing secret values", () => {
  const badPriv = "not-a-valid-secret-key-at-all";
  const badConf = `[Interface]
PrivateKey = ${badPriv}
Address = 10.0.0.2/32
[Peer]
PublicKey = ${PUB_KEY}
Endpoint = 1.1.1.1:51820
`;
  assert.throws(
    () => parseWireGuardConf(badConf),
    (err) => {
      assert.match(err.message, /PrivateKey/);
      assert.ok(!err.message.includes(badPriv));
      return true;
    }
  );

  const missingEndpoint = `[Interface]
PrivateKey = ${PRIV_KEY}
Address = 10.0.0.2/32
[Peer]
PublicKey = ${PUB_KEY}
`;
  assert.throws(() => parseWireGuardConf(missingEndpoint), /Endpoint/);
});
