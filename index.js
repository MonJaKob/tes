gopeed.events.onResolve(async (ctx) => {
  const url = ctx.req.url;
  const match = url.match(/gofile\.io\/d\/([a-zA-Z0-9_-]+)/);
  if (!match) return;

  const contentId = match[1];
  const rawPassword =
    (ctx.settings && typeof ctx.settings.password === 'string'
      ? ctx.settings.password
      : '') || '';

  const userAgent =
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36';

  function toUtf8Bytes(str) {
    if (typeof TextEncoder !== 'undefined') {
      return new TextEncoder().encode(str);
    }
    const bytes = [];
    for (let i = 0; i < str.length; i++) {
      let code = str.charCodeAt(i);
      if (code >= 0xd800 && code <= 0xdbff && i + 1 < str.length) {
        const next = str.charCodeAt(i + 1);
        if (next >= 0xdc00 && next <= 0xdfff) {
          code = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00);
          i++;
        }
      }
      if (code < 0x80) bytes.push(code);
      else if (code < 0x800) bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
      else if (code < 0x10000) {
        bytes.push(
          0xe0 | (code >> 12),
          0x80 | ((code >> 6) & 0x3f),
          0x80 | (code & 0x3f)
        );
      } else {
        bytes.push(
          0xf0 | (code >> 18),
          0x80 | ((code >> 12) & 0x3f),
          0x80 | ((code >> 6) & 0x3f),
          0x80 | (code & 0x3f)
        );
      }
    }
    return new Uint8Array(bytes);
  }

  function sha256Utf8Hex(str) {
    const data = toUtf8Bytes(str);
    const bitLen = data.length * 8;
    const paddedLen = Math.ceil((data.length + 9) / 64) * 64;
    const buf = new Uint8Array(paddedLen);
    buf.set(data);
    buf[data.length] = 0x80;

    const view = new DataView(buf.buffer);
    view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
    view.setUint32(paddedLen - 4, bitLen >>> 0, false);

    const K = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    let H0 = 0x6a09e667, H1 = 0xbb67ae85, H2 = 0x3c6ef372, H3 = 0xa54ff53a;
    let H4 = 0x510e527f, H5 = 0x9b05688c, H6 = 0x1f83d9ab, H7 = 0x5be0cd19;
    const W = new Uint32Array(64);
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));

    for (let off = 0; off < paddedLen; off += 64) {
      for (let i = 0; i < 16; i++) W[i] = view.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
        const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
        W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
      }
      let a = H0, b = H1, c = H2, d = H3, e = H4, f = H5, g = H6, h = H7;
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ (~e & g);
        const temp1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const temp2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + temp1) >>> 0;
        d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
      }
      H0 = (H0 + a) >>> 0; H1 = (H1 + b) >>> 0; H2 = (H2 + c) >>> 0; H3 = (H3 + d) >>> 0;
      H4 = (H4 + e) >>> 0; H5 = (H5 + f) >>> 0; H6 = (H6 + g) >>> 0; H7 = (H7 + h) >>> 0;
    }

    return [H0, H1, H2, H3, H4, H5, H6, H7]
      .map((v) => v.toString(16).padStart(8, '0'))
      .join('');
  }

  function sanitizeSegment(name, fallback = 'item') {
    const cleaned = String(name || '')
      .replace(/[\\/:*?"<>|]/g, '_')
      .replace(/\s+/g, ' ')
      .trim();
    return cleaned || fallback;
  }

  try {
    const accRes = await fetch('https://api.gofile.io/accounts', {
      method: 'POST',
      headers: { 'User-Agent': userAgent, 'Content-Type': 'application/json' },
    });
    const accData = await accRes.json();
    const token = accData?.data?.token;
    if (accData?.status !== 'ok' || !token) {
      throw new Error('ไม่สามารถสร้าง Guest Token ของ Gofile ได้');
    }

    let wt = '4fd6sg89d7s6';
    try {
      const cfgRes = await fetch('https://gofile.io/dist/js/config.js', {
        headers: { 'User-Agent': userAgent },
      });
      const cfgText = await cfgRes.text();
      const wtMatch = cfgText.match(/appdata\.wt\s*=\s*["']([^"']+)["']/);
      if (wtMatch && wtMatch[1]) wt = wtMatch[1];
    } catch (_) {}

    const passwordHash = rawPassword ? sha256Utf8Hex(rawPassword) : '';

    async function fetchContent(id) {
      const params = new URLSearchParams({ wt });
      if (passwordHash) params.set('password', passwordHash);
      const res = await fetch(
        `https://api.gofile.io/contents/${id}?${params.toString()}`,
        {
          method: 'GET',
          headers: { 'User-Agent': userAgent, Authorization: `Bearer ${token}` },
        }
      );
      const data = await res.json();
      if (data?.status !== 'ok') {
        const status = data?.status || 'unknown';
        if (status === 'error-passwordRequired' || status === 'error-passwordWrong') {
          throw new Error('รหัสผ่านไม่ถูกต้องหรือยังไม่ได้กรอกรหัสผ่านของลิงก์นี้');
        }
        throw new Error(`Gofile API Error (${id}): ${status}`);
      }
      return data.data;
    }

    const rootData = await fetchContent(contentId);
    const rootFolder = sanitizeSegment(rootData?.name || contentId, contentId);
    const files = [];
    const visited = new Set([contentId]);

    async function collectFiles(nodeData, folderSegments) {
      const children = nodeData?.children || {};
      for (const key of Object.keys(children)) {
        const item = children[key];
        if (!item) continue;

        if (item.type === 'file' && item.link) {
          const fileName = sanitizeSegment(item.name || key, 'file');
          const label = [...folderSegments, fileName].join(' - ');
          files.push({
            name: label,
            size: item.size || 0,
            req: {
              url: item.link,
              extra: {
                header: {
                  'User-Agent': userAgent,
                  Cookie: `accountToken=${token}`,
                  Referer: 'https://gofile.io/',
                },
              },
            },
          });
        } else if (item.type === 'folder') {
          const folderId = item.id || key;
          if (!folderId || visited.has(folderId)) continue;
          visited.add(folderId);
          const folderName = sanitizeSegment(item.name || folderId, folderId);
          try {
            const subData = await fetchContent(folderId);
            await collectFiles(subData, [...folderSegments, folderName]);
          } catch (subErr) {
            gopeed.logger.error(`ข้ามโฟลเดอร์ย่อย ${folderName}: ${subErr.message}`);
          }
        }
      }
    }

    await collectFiles(rootData, []);

    if (files.length === 0) {
      throw new Error('ไม่พบไฟล์ในลิงก์นี้ หรือรหัสผ่านไม่ถูกต้อง');
    }

    ctx.res = { name: rootFolder, files };
  } catch (err) {
    gopeed.logger.error('Gofile Resolve Error:', err.message);
    throw err;
  }
});