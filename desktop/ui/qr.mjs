// Pure zero-dependency ISO/IEC 18004 QR Code SVG generator (Byte mode, EC Level L, Versions 1..30).

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i += 1) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i += 1) {
    GF_EXP[i] = GF_EXP[i - 255];
  }
})();

function gfMul(a, b) {
  if (a === 0 || b === 0) return 0;
  return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree) {
  let poly = [1];
  for (let i = 0; i < degree; i += 1) {
    const next = new Array(poly.length + 1).fill(0);
    const root = GF_EXP[i];
    for (let j = 0; j < poly.length; j += 1) {
      next[j] ^= poly[j];
      next[j + 1] ^= gfMul(poly[j], root);
    }
    poly = next;
  }
  return poly;
}

function rsEncode(data, ecCount) {
  const gen = rsGeneratorPoly(ecCount);
  const rem = new Uint8Array(ecCount);
  for (let i = 0; i < data.length; i += 1) {
    const factor = data[i] ^ rem[0];
    rem.copyWithin(0, 1);
    rem[ecCount - 1] = 0;
    if (factor !== 0) {
      for (let j = 0; j < ecCount; j += 1) {
        rem[j] ^= gfMul(gen[j + 1], factor);
      }
    }
  }
  return rem;
}

// Level L block specs: [version]: [ecPerBlock, [[numBlocks, dataCodewords], ...]]
const VERSION_BLOCKS_L = [
  null,
  [7, [[1, 19]]],
  [10, [[1, 34]]],
  [15, [[1, 55]]],
  [20, [[1, 80]]],
  [26, [[1, 108]]],
  [18, [[2, 68]]],
  [20, [[2, 78]]],
  [24, [[2, 97]]],
  [30, [[2, 116]]],
  [18, [[2, 68], [2, 69]]],
  [20, [[4, 81]]],
  [24, [[2, 92], [2, 93]]],
  [26, [[4, 107]]],
  [30, [[3, 115], [1, 116]]],
  [22, [[5, 87], [1, 88]]],
  [24, [[5, 98], [1, 99]]],
  [28, [[1, 107], [5, 108]]],
  [30, [[5, 120], [1, 121]]],
  [28, [[3, 113], [4, 114]]],
  [28, [[3, 107], [5, 108]]],
  [28, [[4, 116], [4, 117]]],
  [28, [[2, 111], [7, 112]]],
  [30, [[4, 121], [5, 122]]],
  [30, [[6, 117], [4, 118]]],
  [26, [[8, 106], [4, 107]]],
  [28, [[10, 114], [2, 115]]],
  [30, [[8, 122], [4, 123]]],
  [30, [[3, 117], [10, 118]]],
  [30, [[7, 116], [7, 117]]],
  [30, [[5, 115], [10, 116]]]
];

const ALIGNMENT_CENTERS = [
  null,
  [],
  [6, 18],
  [6, 22],
  [6, 26],
  [6, 30],
  [6, 34],
  [6, 22, 38],
  [6, 24, 42],
  [6, 26, 46],
  [6, 28, 50],
  [6, 30, 54],
  [6, 32, 58],
  [6, 34, 62],
  [6, 26, 46, 66],
  [6, 26, 48, 70],
  [6, 26, 50, 74],
  [6, 30, 54, 78],
  [6, 30, 56, 82],
  [6, 30, 58, 86],
  [6, 34, 62, 90],
  [6, 28, 50, 72, 94],
  [6, 26, 50, 74, 98],
  [6, 30, 54, 78, 102],
  [6, 28, 54, 80, 106],
  [6, 32, 58, 84, 110],
  [6, 30, 58, 86, 114],
  [6, 34, 62, 90, 118],
  [6, 26, 50, 74, 98, 122],
  [6, 30, 54, 78, 102, 126],
  [6, 26, 52, 78, 104, 130]
];

function totalDataCodewords(version) {
  return VERSION_BLOCKS_L[version][1].reduce((sum, [n, k]) => sum + n * k, 0);
}

function chooseVersion(byteLen) {
  for (let v = 1; v < VERSION_BLOCKS_L.length; v += 1) {
    const countBits = v <= 9 ? 8 : 16;
    const neededBits = 4 + countBits + byteLen * 8;
    if (neededBits <= totalDataCodewords(v) * 8) {
      return v;
    }
  }
  return 0;
}

function buildCodewords(bytes, version) {
  const cap = totalDataCodewords(version);
  const bits = [];
  const pushBits = (val, len) => {
    for (let i = len - 1; i >= 0; i -= 1) {
      bits.push((val >>> i) & 1);
    }
  };
  pushBits(0b0100, 4); // Byte mode
  pushBits(bytes.length, version <= 9 ? 8 : 16);
  for (let i = 0; i < bytes.length; i += 1) {
    pushBits(bytes[i], 8);
  }
  const rem = cap * 8 - bits.length;
  pushBits(0, Math.min(4, rem));
  while (bits.length % 8 !== 0) bits.push(0);

  const data = new Uint8Array(cap);
  for (let i = 0; i < bits.length / 8; i += 1) {
    let b = 0;
    for (let j = 0; j < 8; j += 1) {
      b = (b << 1) | bits[i * 8 + j];
    }
    data[i] = b;
  }
  let padIdx = bits.length / 8;
  const pads = [0xec, 0x11];
  let toggle = 0;
  while (padIdx < cap) {
    data[padIdx] = pads[toggle];
    toggle ^= 1;
    padIdx += 1;
  }

  const [ecPerBlock, groups] = VERSION_BLOCKS_L[version];
  const dataBlocks = [];
  const ecBlocks = [];
  let offset = 0;
  for (const [count, size] of groups) {
    for (let i = 0; i < count; i += 1) {
      const slice = data.subarray(offset, offset + size);
      offset += size;
      dataBlocks.push(slice);
      ecBlocks.push(rsEncode(slice, ecPerBlock));
    }
  }

  const maxDataLen = Math.max(...dataBlocks.map((b) => b.length));
  const out = [];
  for (let i = 0; i < maxDataLen; i += 1) {
    for (const blk of dataBlocks) {
      if (i < blk.length) out.push(blk[i]);
    }
  }
  for (let i = 0; i < ecPerBlock; i += 1) {
    for (const ec of ecBlocks) {
      out.push(ec[i]);
    }
  }
  return new Uint8Array(out);
}

function makeMatrix(size) {
  return Array.from({ length: size }, () => new Uint8Array(size));
}

function reservePatterns(version) {
  const size = 17 + 4 * version;
  const modules = makeMatrix(size);
  const reserved = makeMatrix(size);

  const setFixed = (r, c, dark) => {
    if (r < 0 || c < 0 || r >= size || c >= size) return;
    modules[r][c] = dark ? 1 : 0;
    reserved[r][c] = 1;
  };

  const placeFinder = (top, left) => {
    for (let dr = -1; dr <= 7; dr += 1) {
      for (let dc = -1; dc <= 7; dc += 1) {
        const r = top + dr;
        const c = left + dc;
        if (r < 0 || c < 0 || r >= size || c >= size) continue;
        const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
        const onRing = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const inCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        setFixed(r, c, inOuter && (onRing || inCenter));
      }
    }
  };

  placeFinder(0, 0);
  placeFinder(0, size - 7);
  placeFinder(size - 7, 0);

  for (let i = 8; i < size - 8; i += 1) {
    setFixed(6, i, i % 2 === 0);
    setFixed(i, 6, i % 2 === 0);
  }

  const centers = ALIGNMENT_CENTERS[version];
  for (const r0 of centers) {
    for (const c0 of centers) {
      const isFinderCorner =
        (r0 === 6 && c0 === 6) ||
        (r0 === 6 && c0 === size - 7) ||
        (r0 === size - 7 && c0 === 6);
      if (isFinderCorner) continue;
      for (let dr = -2; dr <= 2; dr += 1) {
        for (let dc = -2; dc <= 2; dc += 1) {
          const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
          setFixed(r0 + dr, c0 + dc, dark);
        }
      }
    }
  }

  setFixed(size - 8, 8, true); // Dark module

  // Format info placeholders
  for (let i = 0; i <= 8; i += 1) {
    if (i !== 6) {
      reserved[8][i] = 1;
      reserved[i][8] = 1;
    }
  }
  for (let i = 0; i < 8; i += 1) {
    reserved[8][size - 1 - i] = 1;
  }
  for (let i = 0; i < 7; i += 1) {
    reserved[size - 1 - i][8] = 1;
  }

  // Version info (v >= 7)
  if (version >= 7) {
    let rem = version;
    for (let i = 0; i < 12; i += 1) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    const vbits = (version << 12) | rem;
    for (let i = 0; i < 18; i += 1) {
      const dark = ((vbits >>> i) & 1) === 1;
      const a = size - 11 + (i % 3);
      const b = Math.floor(i / 3);
      setFixed(a, b, dark);
      setFixed(b, a, dark);
    }
  }

  return { size, modules, reserved };
}

function drawFormatBits(modules, size, mask) {
  // EC Level L indicator = 01
  const data = (0b01 << 3) | mask;
  let rem = data;
  for (let i = 0; i < 10; i += 1) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  const bits = ((data << 10) | rem) ^ 0x5412;

  for (let i = 0; i <= 5; i += 1) modules[i][8] = (bits >>> i) & 1;
  modules[7][8] = (bits >>> 6) & 1;
  modules[8][8] = (bits >>> 7) & 1;
  modules[8][7] = (bits >>> 8) & 1;
  for (let i = 9; i < 15; i += 1) modules[8][14 - i] = (bits >>> i) & 1;

  for (let i = 0; i < 8; i += 1) modules[8][size - 1 - i] = (bits >>> i) & 1;
  for (let i = 8; i < 15; i += 1) modules[size - 15 + i][8] = (bits >>> i) & 1;
  modules[size - 8][8] = 1;
}

function maskBit(mask, r, c) {
  switch (mask) {
    case 0: return (r + c) % 2 === 0;
    case 1: return r % 2 === 0;
    case 2: return c % 3 === 0;
    case 3: return (r + c) % 3 === 0;
    case 4: return (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0;
    case 5: return ((r * c) % 2) + ((r * c) % 3) === 0;
    case 6: return (((r * c) % 2) + ((r * c) % 3)) % 2 === 0;
    case 7: return (((r + c) % 2) + ((r * c) % 3)) % 2 === 0;
    default: return false;
  }
}

function penaltyScore(modules, size) {
  let score = 0;
  for (let r = 0; r < size; r += 1) {
    let runColor = modules[r][0];
    let runLen = 1;
    for (let c = 1; c < size; c += 1) {
      if (modules[r][c] === runColor) {
        runLen += 1;
      } else {
        if (runLen >= 5) score += 3 + (runLen - 5);
        runColor = modules[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) score += 3 + (runLen - 5);
  }
  for (let c = 0; c < size; c += 1) {
    let runColor = modules[0][c];
    let runLen = 1;
    for (let r = 1; r < size; r += 1) {
      if (modules[r][c] === runColor) {
        runLen += 1;
      } else {
        if (runLen >= 5) score += 3 + (runLen - 5);
        runColor = modules[r][c];
        runLen = 1;
      }
    }
    if (runLen >= 5) score += 3 + (runLen - 5);
  }
  for (let r = 0; r < size - 1; r += 1) {
    for (let c = 0; c < size - 1; c += 1) {
      const v = modules[r][c];
      if (v === modules[r][c + 1] && v === modules[r + 1][c] && v === modules[r + 1][c + 1]) {
        score += 3;
      }
    }
  }
  // Rule N3: finder-like 1:1:3:1:1 pattern adjacent to 4 light modules on either side
  const isFinderLike = (get, i) =>
    get(i) === 1 &&
    get(i + 1) === 0 &&
    get(i + 2) === 1 &&
    get(i + 3) === 1 &&
    get(i + 4) === 1 &&
    get(i + 5) === 0 &&
    get(i + 6) === 1;
  const checkLineN3 = (get) => {
    for (let i = 0; i <= size - 11; i += 1) {
      const patLeft =
        isFinderLike(get, i) &&
        get(i + 7) === 0 && get(i + 8) === 0 && get(i + 9) === 0 && get(i + 10) === 0;
      const patRight =
        get(i) === 0 && get(i + 1) === 0 && get(i + 2) === 0 && get(i + 3) === 0 &&
        isFinderLike(get, i + 4);
      if (patLeft || patRight) score += 40;
    }
  };
  for (let r = 0; r < size; r += 1) {
    const row = modules[r];
    checkLineN3((i) => row[i]);
  }
  for (let c = 0; c < size; c += 1) {
    checkLineN3((i) => modules[i][c]);
  }
  // Rule N4: dark module ratio deviation from 50%
  let darkCount = 0;
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (modules[r][c]) darkCount += 1;
    }
  }
  const total = size * size;
  const pct = (darkCount * 100) / total;
  const prev5 = Math.floor(pct / 5) * 5;
  const next5 = prev5 + 5;
  score += Math.min(Math.abs(prev5 - 50), Math.abs(next5 - 50)) * 2;
  return score;
}

function safeHexColor(raw, fallback) {
  const s = String(raw || "").trim();
  return /^#[0-9a-fA-F]{3,8}$/.test(s) ? s : fallback;
}

function safeQuietZone(raw, fallback = 4) {
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(0, Math.min(16, Math.trunc(n)));
}

export function makeQrModel(text, { quietZone = 4 } = {}) {
  const input = String(text || "");
  if (!input) return null;
  const bytes = new TextEncoder().encode(input);
  const version = chooseVersion(bytes.length);
  if (!version) return null;

  const qz = safeQuietZone(quietZone, 4);
  const codewords = buildCodewords(bytes, version);
  const { size, modules: base, reserved } = reservePatterns(version);

  // Place data bits in zig-zag columns
  const placed = base.map((row) => new Uint8Array(row));
  let bitIdx = 0;
  const totalBits = codewords.length * 8;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let step = 0; step < size; step += 1) {
      const upward = ((right + 1) & 2) === 0;
      const r = upward ? size - 1 - step : step;
      for (let j = 0; j < 2; j += 1) {
        const c = right - j;
        if (reserved[r][c]) continue;
        let darkBit = 0;
        if (bitIdx < totalBits) {
          darkBit = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
          bitIdx += 1;
        }
        placed[r][c] = darkBit;
      }
    }
  }

  let bestScore = Infinity;
  let bestMatrix = null;
  for (let mask = 0; mask < 8; mask += 1) {
    const candidate = placed.map((row) => new Uint8Array(row));
    for (let r = 0; r < size; r += 1) {
      for (let c = 0; c < size; c += 1) {
        if (!reserved[r][c] && maskBit(mask, r, c)) {
          candidate[r][c] ^= 1;
        }
      }
    }
    drawFormatBits(candidate, size, mask);
    const s = penaltyScore(candidate, size);
    if (s < bestScore) {
      bestScore = s;
      bestMatrix = candidate;
    }
  }

  const dim = size + qz * 2;
  const parts = [];
  for (let r = 0; r < size; r += 1) {
    for (let c = 0; c < size; c += 1) {
      if (bestMatrix[r][c]) {
        parts.push(`M${c + qz},${r + qz}h1v1h-1z`);
      }
    }
  }
  return { dim, size, version, pathD: parts.join("") };
}

export function makeQrSvg(text, { quietZone = 4, dark = "#0f172a", light = "#ffffff" } = {}) {
  const model = makeQrModel(text, { quietZone });
  if (!model) return "";
  const safeDark = safeHexColor(dark, "#0f172a");
  const safeLight = safeHexColor(light, "#ffffff");
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${model.dim} ${model.dim}" shape-rendering="crispEdges"><rect width="${model.dim}" height="${model.dim}" fill="${safeLight}"/><path d="${model.pathD}" fill="${safeDark}"/></svg>`;
}
