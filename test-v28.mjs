// Local test harness for zptb-api v28 (PDA app self-update):
// GET /api/pda/version.json and /api/pda/ZPTB-PDA.apk serve the two
// fixed R2 keys under pda/ WITHOUT auth (the shell checks before
// login); no other R2 path is reachable through them; missing
// objects 404; HEAD works with no body.
// Usage: node test-v28.mjs   (exit 0 = all pass)

import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const DIR = dirname(fileURLToPath(import.meta.url));
const worker = (await import(join(DIR, 'src', 'index.js'))).default;

const store = new Map();
const env = {
  PHOTOS: {
    async get(key) {
      if (!store.has(key)) return null;
      const bytes = store.get(key);
      return { body: bytes, size: bytes.byteLength, httpEtag: '"test-etag"' };
    },
  },
  DB: { prepare() { throw new Error('DB must not be touched by update routes'); } },
};

let pass = 0;
let fail = 0;
function check(name, cond) {
  if (cond) { pass += 1; console.log('ok -', name); }
  else { fail += 1; console.log('FAIL -', name); }
}
const req = (path, method = 'GET') =>
  worker.fetch(new Request('https://zptb-api.test' + path, { method }), env);

// Not published yet -> 404, still no auth needed to learn that.
let res = await req('/api/pda/version.json');
check('unpublished version.json 404s without auth', res.status === 404);

const versionJson = new TextEncoder().encode(
  JSON.stringify({ versionCode: 6, versionName: '1.5' }));
const apkBytes = new Uint8Array([0x50, 0x4b, 0x03, 0x04, 1, 2, 3]);
store.set('pda/version.json', versionJson);
store.set('pda/ZPTB-PDA.apk', apkBytes);
store.set('photos/secret.jpg', new Uint8Array([9, 9, 9]));

res = await req('/api/pda/version.json');
check('version.json 200 without auth', res.status === 200);
check('version.json content-type json',
  (res.headers.get('content-type') || '').includes('application/json'));
check('version.json no-cache', res.headers.get('cache-control') === 'no-cache');
const body = await res.json();
check('version.json body round-trips', body.versionCode === 6 && body.versionName === '1.5');

res = await req('/api/pda/ZPTB-PDA.apk');
check('apk 200 without auth', res.status === 200);
check('apk content-type package-archive',
  res.headers.get('content-type') === 'application/vnd.android.package-archive');
check('apk attachment disposition',
  (res.headers.get('content-disposition') || '').includes('ZPTB-PDA.apk'));
check('apk content-length', res.headers.get('content-length') === String(apkBytes.byteLength));
const got = new Uint8Array(await res.arrayBuffer());
check('apk bytes round-trip', got.length === apkBytes.length && got[0] === 0x50);

res = await req('/api/pda/ZPTB-PDA.apk', 'HEAD');
check('apk HEAD 200', res.status === 200);
check('apk HEAD empty body', (await res.arrayBuffer()).byteLength === 0);

// Only the two fixed keys: other pda/ paths and R2 keys stay behind auth.
res = await req('/api/pda/other.txt');
check('unknown pda path requires auth (401)', res.status === 401);
res = await req('/api/pda/../photos/secret.jpg');
check('traversal does not serve photos', res.status !== 200);
res = await req('/api/pda/version.json', 'POST');
check('POST version.json requires auth (401)', res.status === 401);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
