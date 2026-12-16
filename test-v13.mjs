// Local test harness for zptb-api v13 (learning site / 学习网站）:
// learn.access + learn.manage permissions (admin default both on,
// staff/legacy both off; manage holders assign courses and toggle
// access but cannot grant manage),
// assignments, anti-skip heartbeat + 98% completion, checkpoint
// questions, 10-question quiz sampling, perfect-score certificate,
// certificate verification, deadline reminders with dedupe, and
// Range video streaming from R2, and the 2h ?vt= stream token
// (detail video_url, no-auth Range playback, expired/wrong-course 403).
// Runs the real Worker against in-memory SQLite + stub R2.
// Usage: node test-v13.mjs   (exit 0 = all pass)

import { DatabaseSync } from 'node:sqlite';
import { pbkdf2Sync, randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const DIR = dirname(fileURLToPath(import.meta.url));
const worker = (await import(join(DIR, 'src', 'index.js'))).default;

// The answer key lives only in the Worker source; the test reads it
// from there to answer quizzes, and separately asserts it never
// appears in any API payload.
const src = readFileSync(join(DIR, 'src', 'index.js'), 'utf8');
function extractBank(name) {
  const m = new RegExp(`const ${name} = (\\{[\\s\\S]*?\\n\\});`).exec(src);
  if (!m) throw new Error(`cannot extract ${name}`);
  return JSON.parse(m[1].replace(/,\s*([}\]])/g, '$1'));
}
const BANK = extractBank('LEARN_QUESTIONS');
const CHECKPOINTS = extractBank('LEARN_CHECKPOINTS');
const correctZh = (courseId, qid, bank = BANK) => {
  const q = bank[courseId].find((x) => x.id === qid);
  return q.options[q.answer].zh;
};

function makeDb(sqlite) {
  function wrapStmt(sql) {
    return {
      _sql: sql, _params: [],
      bind(...params) { this._params = params; return this; },
      async run() {
        const info = sqlite.prepare(this._sql).run(...this._params);
        return { meta: { changes: info.changes, last_row_id: info.lastInsertRowid ?? null } };
      },
      async first() {
        const row = sqlite.prepare(this._sql).get(...this._params);
        return row === undefined ? null : row;
      },
      async all() { return { results: sqlite.prepare(this._sql).all(...this._params) }; },
    };
  }
  return {
    prepare: (sql) => wrapStmt(sql),
    async batch(stmts) {
      const out = [];
      sqlite.exec('BEGIN');
      try {
        for (const s of stmts) out.push(await s.run());
        sqlite.exec('COMMIT');
      } catch (e) { sqlite.exec('ROLLBACK'); throw e; }
      return out;
    },
  };
}

const sqlite = new DatabaseSync(':memory:');
function splitSql(text) {
  const noComments = text.split('\n').map((l) => {
    const i = l.indexOf('--');
    return i >= 0 ? l.slice(0, i) : l;
  }).join('\n');
  return noComments.split(';').map((s) => s.trim()).filter(Boolean);
}
for (const file of ['schema.sql', 'migrate-v5.sql', 'migrate-v6.sql', 'migrate-v10.sql', 'migrate-v11.sql', 'migrate-v13.sql']) {
  for (const stmt of splitSql(readFileSync(join(DIR, file), 'utf8'))) sqlite.exec(stmt);
}
for (const stmt of splitSql(readFileSync(join(DIR, 'migrate-v9.sql'), 'utf8'))) {
  if (/ALTER TABLE notifications ADD COLUMN/i.test(stmt)) continue;
  sqlite.exec(stmt);
}
// Drop the video-token table the migration just created: the Worker
// must recreate it lazily (ensureAuxTables) on first use, so
// deploying code before running migrate-v13.sql cannot break playback.
sqlite.exec('DROP TABLE IF EXISTS learn_video_tokens');

// Pre-v13 stored shape: NO bulk key, NO learn key (legacy parsing).
const FULL_STAFF = {
  warehouse: { view: true, add: true, edit: true, check: true, inbound: true, outbound: true, export: true, manage: false },
  suit: { view: true, create: true, edit: true, export: true },
  procurement: { view: true, create: true, edit: true, export: true },
  admin: { users: false, permissions: false, approveDelete: false, clear: false },
};
const clone = (o) => JSON.parse(JSON.stringify(o));

function seedUser(username, role, password, duty = '', permsJson = null) {
  const salt = randomBytes(16).toString('base64');
  const hash = pbkdf2Sync(password, Buffer.from(salt, 'base64'), 100000, 32, 'sha256').toString('base64');
  const id = randomUUID();
  sqlite.prepare(
    'INSERT INTO users (id, username, password_hash, salt, role, duty, permissions, disabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)',
  ).run(id, username, hash, salt, role, duty, permsJson ?? (role === 'admin' ? '{}' : JSON.stringify(FULL_STAFF)), Date.now());
  return { id, username, password, duty };
}

const PW = 'test-password-13';
const cody = seedUser('Cody', 'admin', PW);
const learner = seedUser('learner', 'staff', PW, '文员');
const noLearn = seedUser('nolearn', 'staff', PW, '文员');
// learn-only account: every business view off, learn.access on.
const learnOnlyPerms = clone(FULL_STAFF);
for (const s of ['warehouse', 'suit', 'procurement']) {
  for (const k of Object.keys(learnOnlyPerms[s])) learnOnlyPerms[s][k] = false;
}
learnOnlyPerms.bulk = { view: false, create: false, edit: false, approve: false, export: false };
learnOnlyPerms.learn = { access: true };
const learnOnly = seedUser('learnonly', 'staff', PW, '', JSON.stringify(learnOnlyPerms));
// Course manager （课程设置）: staff with learn.access + learn.manage,
// no admin role. Stored shape predates nothing — both switches set.
const managerPerms = clone(FULL_STAFF);
managerPerms.learn = { access: true, manage: true };
const manager = seedUser('manager', 'staff', PW, '文员A', JSON.stringify(managerPerms));

const r2 = new Map();
const videoBytes = new Uint8Array(1000).map((_, i) => i % 251);
r2.set('learn/videos/bulk.mp4', videoBytes);
r2.set('learn/videos/overview.mp4', videoBytes);
const env = {
  DB: makeDb(sqlite),
  PHOTOS: {
    put: async (key, body) => { r2.set(key, body); },
    head: async (key) => (r2.has(key) ? { size: r2.get(key).byteLength ?? r2.get(key).length } : null),
    get: async (key, opts) => {
      if (!r2.has(key)) return null;
      let body = r2.get(key);
      if (opts?.range) body = body.slice(opts.range.offset, opts.range.offset + opts.range.length);
      return { body, size: r2.get(key).byteLength ?? r2.get(key).length };
    },
    delete: async (key) => { r2.delete(key); },
    list: async ({ prefix }) => ({
      objects: [...r2.keys()].filter((k) => k.startsWith(prefix)).map((key) => ({ key })),
      truncated: false,
    }),
  },
};

async function call(path, { method = 'GET', token = null, body = null, headers = {} } = {}) {
  const h = { ...headers };
  if (token) h['Authorization'] = 'Bearer ' + token;
  let payload = null;
  if (body !== null) { h['Content-Type'] = 'application/json'; payload = JSON.stringify(body); }
  const res = await worker.fetch(new Request('https://api.test' + path, { method, headers: h, body: payload }), env);
  const buf = new Uint8Array(await res.arrayBuffer());
  const text = new TextDecoder().decode(buf);
  let data = null;
  try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, data, headers: res.headers, bytes: buf };
}
async function login(user) {
  const r = await call('/api/auth/login', { method: 'POST', body: { username: user.username, password: user.password } });
  if (r.status !== 200) throw new Error(`login ${user.username} failed: ${r.status} ${JSON.stringify(r.data)}`);
  return r.data.token;
}
const notifsOf = async (token) => (await call('/api/notifications', { token })).data.notifications;
const countType = async (token, type) => (await notifsOf(token)).filter((n) => n.type === type).length;

let passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = '') {
  if (cond) { passed++; console.log(`  PASS ${name}`); }
  else { failed++; failures.push(name); console.log(`  FAIL ${name} ${extra}`); }
}

console.log('== 0. question bank shape ==');
for (const cid of ['overview', 'bulk', 'suit', 'warehouse', 'procurement', 'fsa']) {
  check(`${cid}: 20 quiz questions`, BANK[cid].length === 20);
  check(`${cid}: 6 checkpoints`, CHECKPOINTS[cid].length === 6);
}
const DUR = { overview: 348, bulk: 286, suit: 212, warehouse: 275, procurement: 137, fsa: 173 };
check('checkpoint at_seconds within 10%-80% of duration (authored vs original segment)',
  Object.entries(CHECKPOINTS).every(([cid, qs]) =>
    qs.every((q) => q.at_seconds >= DUR[cid] * 0.1 && q.at_seconds <= DUR[cid] * 0.8)));

const tCody = await login(cody);
const tLearner = await login(learner);
const tNoLearn = await login(noLearn);
const tLearnOnly = await login(learnOnly);
const tManager = await login(manager);

console.log('== 1. learn permission parsing ==');
let r = await call('/api/auth/me', { token: tCody });
check('admin me: learn.access + learn.manage true',
  r.data.user.permissions.learn.access === true && r.data.user.permissions.learn.manage === true,
  JSON.stringify(r.data.user.permissions));
r = await call('/api/auth/me', { token: tLearner });
check('legacy staff (no learn key): learn.access/manage false, no parse error',
  r.status === 200 && r.data.user.permissions.learn.access === false &&
  r.data.user.permissions.learn.manage === false, JSON.stringify(r.data));
check('legacy staff bulk duty preset still applies', r.data.user.permissions.bulk.view === true);
r = await call('/api/auth/me', { token: tLearnOnly });
const lp = r.data.user.permissions;
check('learn-only me: learn access true, manage false (missing sub-key), all five site views false',
  lp.learn.access === true && lp.learn.manage === false && !lp.warehouse.view && !lp.suit.view &&
  !lp.procurement.view && !lp.bulk.view, JSON.stringify(lp));
r = await call('/api/auth/me', { token: tManager });
check('manager me: learn.access + learn.manage true, not admin',
  r.data.user.role === 'staff' && r.data.user.permissions.learn.access === true &&
  r.data.user.permissions.learn.manage === true, JSON.stringify(r.data.user.permissions));
r = await call('/api/learn/courses', { token: tNoLearn });
check('no learn.access: GET courses 403 learn.access',
  r.status === 403 && /learn\.access/.test(r.data.detail || ''), JSON.stringify(r.data));
r = await call('/api/learn/admin/access', { method: 'POST', token: tLearner, body: { user_id: learner.id, access: true } });
check('non-admin non-manage cannot grant learn access 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/learn/admin/access', { method: 'POST', token: tCody, body: { user_id: learner.id, access: true } });
check('admin grants learner access', r.status === 200 && r.data.learn_access === true &&
  r.data.user.permissions.learn.access === true, JSON.stringify(r.data));
check('grant preserves other permissions (bulk duty preset baked in, warehouse view kept)',
  r.data.user.permissions.warehouse.view === true && r.data.user.permissions.bulk.view === true);
r = await call('/api/auth/me', { token: tLearner });
check('learner me now learn.access true', r.data.user.permissions.learn.access === true);
r = await call('/api/learn/courses', { method: 'OPTIONS', headers: { Origin: 'https://zptb-learn.1316668677.workers.dev' } });
check('CORS allows learn origin',
  r.headers.get('access-control-allow-origin') === 'https://zptb-learn.1316668677.workers.dev',
  r.headers.get('access-control-allow-origin'));

console.log('== 2. assignments + courses + deadline reminder ==');
const deadline = Date.now() + 2 * 24 * 60 * 60 * 1000;
r = await call('/api/learn/admin/assignments', {
  method: 'POST', token: tCody,
  body: { user_id: learner.id, courses: [{ course_id: 'bulk', deadline }, { course_id: 'suit', deadline: null }] },
});
check('admin assigns bulk+suit', r.status === 200 && r.data.assignments.length === 2, JSON.stringify(r.data));
r = await call('/api/learn/admin/assignments', {
  method: 'POST', token: tCody, body: { user_id: learner.id, courses: [{ course_id: 'nope' }] },
});
check('unknown course rejected 400', r.status === 400, JSON.stringify(r.data));
r = await call('/api/learn/courses', { token: tLearner });
check('learner courses: bulk+suit with deadline/progress/cert state',
  r.status === 200 && r.data.courses.length === 2 &&
  r.data.courses[0].id === 'bulk' && r.data.courses[0].deadline === deadline &&
  r.data.courses[0].duration_seconds === 286 && r.data.courses[0].passed === false &&
  r.data.courses[0].progress.completed === false, JSON.stringify(r.data));
check('deadline reminder: learner notified once', (await countType(tLearner, 'learn_deadline')) === 1);
check('deadline reminder: admin notified once', (await countType(tCody, 'learn_deadline')) === 1);
const dlNotif = (await notifsOf(tLearner)).find((n) => n.type === 'learn_deadline');
check('deadline notification mentions course', dlNotif.body.includes('大货下单'), dlNotif.body);
r = await call('/api/learn/courses', { token: tLearner });
r = await call('/api/learn/admin/overview', { token: tCody });
check('deadline reminder deduped across courses+overview triggers',
  (await countType(tLearner, 'learn_deadline')) === 1 &&
  (await countType(tCody, 'learn_deadline')) === 1);
r = await call('/api/learn/courses/warehouse', { token: tLearner });
check('unassigned course detail 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/learn/courses/bulk', { token: tLearner });
check('assigned detail: 6 checkpoints, at_seconds, bilingual, no answers',
  r.status === 200 && r.data.course.checkpoints.length === 6 &&
  r.data.course.checkpoints.every((q) => q.at_seconds > 0 && q.question_zh && q.question_en &&
    q.options.length >= 2 && !('answer' in q)),
  JSON.stringify(r.data).slice(0, 300));
check('detail payload contains no answer field anywhere', !JSON.stringify(r.data).includes('"answer"'));

console.log('== 3. video streaming ==');
r = await call('/api/learn/video/warehouse', { token: tLearner });
check('unassigned video 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/learn/video/bulk', { token: tLearner, headers: { Range: 'bytes=100-199' } });
check('range request 206 + Content-Range + 100 bytes',
  r.status === 206 && r.headers.get('content-range') === 'bytes 100-199/1000' &&
  r.bytes.length === 100 && r.headers.get('content-type') === 'video/mp4',
  `${r.status} ${r.headers.get('content-range')} ${r.bytes.length}`);
check('range bytes are the right slice', r.bytes[0] === 100 % 251 && r.bytes[99] === 199 % 251);
r = await call('/api/learn/video/bulk', { token: tLearner, headers: { Range: 'bytes=-50' } });
check('suffix range 206 last 50', r.status === 206 &&
  r.headers.get('content-range') === 'bytes 950-999/1000' && r.bytes.length === 50);
r = await call('/api/learn/video/bulk', { token: tLearner });
check('full video 200 video/mp4', r.status === 200 &&
  r.headers.get('content-type') === 'video/mp4' && r.bytes.length === 1000);
r = await call('/api/learn/video/overview', { token: tCody });
check('admin may watch unassigned course', r.status === 200, JSON.stringify(r.data).slice(0, 120));
r = await call('/api/learn/video/suit', { token: tLearner });
check('assigned but video not uploaded 404', r.status === 404, JSON.stringify(r.data));

console.log('== 3b. video stream token (?vt=) ==');
r = await call('/api/learn/courses/bulk', { token: tLearner });
const videoUrl = r.data.course.video_url || '';
const vtMatch = /^\/api\/learn\/video\/bulk\?vt=([A-Za-z0-9_-]+)$/.exec(videoUrl);
check('detail course.video_url is relative /api/learn/video/bulk?vt=<token>',
  r.status === 200 && !!vtMatch, videoUrl);
const vt = vtMatch ? vtMatch[1] : '';
const vtRow = sqlite.prepare('SELECT * FROM learn_video_tokens WHERE token = ?').get(vt);
check('vt row minted for learner/bulk, expires ~2h out (lazy table creation works)',
  !!vtRow && vtRow.user_id === learner.id && vtRow.course_id === 'bulk' &&
  vtRow.expires_at > Date.now() + 110 * 60 * 1000 &&
  vtRow.expires_at < Date.now() + 130 * 60 * 1000,
  JSON.stringify(vtRow));
r = await call(videoUrl, { headers: { Range: 'bytes=100-199' } });
check('vt playback without Authorization: Range 206 + 100 bytes',
  r.status === 206 && r.headers.get('content-range') === 'bytes 100-199/1000' &&
  r.bytes.length === 100 && r.bytes[0] === 100 % 251,
  `${r.status} ${r.headers.get('content-range')} ${r.bytes.length}`);
r = await call(videoUrl);
check('vt playback full video 200', r.status === 200 && r.bytes.length === 1000);
r = await call(`/api/learn/video/overview?vt=${vt}`, { headers: { Range: 'bytes=0-9' } });
check('bulk vt on overview (wrong course) 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/learn/video/bulk?vt=not-a-real-token');
check('unknown vt 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/learn/video/bulk?vt=');
check('empty vt 403 (not treated as no-vt)', r.status === 403, JSON.stringify(r.data));
sqlite.prepare('UPDATE learn_video_tokens SET expires_at = ? WHERE token = ?')
  .run(Date.now() - 1000, vt);
r = await call(videoUrl, { headers: { Range: 'bytes=0-9' } });
check('expired vt 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/learn/video/bulk');
check('no vt + no Authorization 401', r.status === 401, JSON.stringify(r.data));
r = await call('/api/learn/video/bulk', { headers: { Range: 'bytes=0-9' } });
check('no vt + no Authorization + Range still 401', r.status === 401, JSON.stringify(r.data));

console.log('== 4. heartbeat anti-skip + completion ==');
const heartbeat = (token, course_id, position) =>
  call('/api/learn/progress/heartbeat', { method: 'POST', token, body: { course_id, position } });
r = await heartbeat(tLearner, 'warehouse', 10);
check('heartbeat unassigned 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/learn/quiz/start', { method: 'POST', token: tLearner, body: { course_id: 'suit' } });
check('quiz before completion 403', r.status === 403, JSON.stringify(r.data));
r = await heartbeat(tLearner, 'bulk', 200);
check('first heartbeat jump to 200 truncated to <=15, corrected',
  r.status === 200 && r.data.corrected === true && r.data.progress.max_position <= 15,
  JSON.stringify(r.data));
const firstMax = r.data.progress.max_position;
r = await heartbeat(tLearner, 'bulk', 200);
check('immediate repeat jump advances <= elapsed+3 tolerance',
  r.data.progress.max_position <= firstMax + 3.5, JSON.stringify(r.data));
check('watched_seconds does not run ahead of real time',
  r.data.progress.watched_seconds <= 16, JSON.stringify(r.data.progress));
// Simulate watching: backdate last heartbeat 10s, advance position 10s.
let pos = r.data.progress.max_position;
let completed = false;
for (let i = 0; i < 40 && !completed; i++) {
  sqlite.prepare('UPDATE learn_progress SET last_heartbeat_at = last_heartbeat_at - 10000 WHERE user_id = ? AND course_id = ?')
    .run(learner.id, 'bulk');
  pos = Math.min(286, pos + 10);
  r = await heartbeat(tLearner, 'bulk', pos);
  completed = r.data.progress.completed;
}
check('98% of duration marks completed', completed && r.data.progress.max_position >= 286 * 0.98,
  JSON.stringify(r.data.progress));
check('watched_seconds capped at duration', r.data.progress.watched_seconds <= 286);
const completedAt = r.data.progress.completed_at;
r = await heartbeat(tLearner, 'bulk', 286);
check('completed_at stamped once', r.data.progress.completed_at === completedAt);

console.log('== 5. checkpoints ==');
const cp = CHECKPOINTS.bulk[0];
const cpRight = cp.options.findIndex((o) => o.zh === correctZh('bulk', cp.id, CHECKPOINTS));
r = await call('/api/learn/checkpoint', {
  method: 'POST', token: tLearner,
  body: { course_id: 'bulk', question_id: cp.id, answer_index: cpRight },
});
check('checkpoint correct answer -> correct:true', r.status === 200 && r.data.correct === true, JSON.stringify(r.data));
r = await call('/api/learn/checkpoint', {
  method: 'POST', token: tLearner,
  body: { course_id: 'bulk', question_id: cp.id, answer_index: (cpRight + 1) % cp.options.length },
});
check('checkpoint wrong answer -> correct:false', r.data.correct === false, JSON.stringify(r.data));

console.log('== 6. quiz sampling, grading, certificate ==');
async function startQuiz(token, course_id) {
  const res = await call('/api/learn/quiz/start', { method: 'POST', token, body: { course_id } });
  if (res.status !== 200) throw new Error(`quiz start failed ${res.status} ${JSON.stringify(res.data)}`);
  return res.data;
}
const answerAll = (quiz, courseId, wrongFirst = false) => quiz.questions.map((q, i) => {
  const right = q.options.findIndex((o) => o.zh === correctZh(courseId, q.id));
  return wrongFirst && i === 0 ? (right + 1) % q.options.length : right;
});
let quiz = await startQuiz(tLearner, 'bulk');
check('quiz samples exactly 10 questions', quiz.questions.length === 10 && quiz.total === 10);
check('quiz questions unique', new Set(quiz.questions.map((q) => q.id)).size === 10);
check('quiz payload has no answers', !JSON.stringify(quiz).includes('"answer"'));
r = await call('/api/learn/quiz/submit', {
  method: 'POST', token: tLearner,
  body: { session_id: quiz.session_id, answers: answerAll(quiz, 'bulk', true) },
});
check('one wrong: 9/10, not passed, no certificate',
  r.status === 200 && r.data.score === 9 && r.data.total === 10 &&
  r.data.passed === false && r.data.cert_no === null, JSON.stringify(r.data));
r = await call('/api/learn/quiz/submit', {
  method: 'POST', token: tLearner,
  body: { session_id: quiz.session_id, answers: answerAll(quiz, 'bulk') },
});
check('resubmitting same session 400', r.status === 400, JSON.stringify(r.data));
quiz = await startQuiz(tLearner, 'bulk');
r = await call('/api/learn/quiz/submit', {
  method: 'POST', token: tLearner,
  body: { session_id: quiz.session_id, answers: answerAll(quiz, 'bulk') },
});
check('perfect score passes and issues certificate',
  r.status === 200 && r.data.score === 10 && r.data.passed === true &&
  /^ZPTB-LEARN-\d{8}-[A-Z0-9]{6}$/.test(r.data.cert_no || ''), JSON.stringify(r.data));
const certNo = r.data.cert_no;
r = await call(`/api/learn/certificates/${certNo}`, { token: tNoLearn });
check('certificate verifies for any logged-in user (no learn.access)',
  r.status === 200 && r.data.valid === true && r.data.username === 'learner' &&
  r.data.course_id === 'bulk' && r.data.course_title_zh === '大货下单' && r.data.issued_at > 0,
  JSON.stringify(r.data));
r = await call('/api/learn/certificates/ZPTB-LEARN-20260101-XXXXXX', { token: tLearner });
check('fake certificate valid:false', r.status === 200 && r.data.valid === false, JSON.stringify(r.data));
r = await call('/api/learn/courses', { token: tLearner });
const bulkView = r.data.courses.find((c) => c.id === 'bulk');
check('courses shows passed + certificate after quiz',
  bulkView.passed === true && bulkView.certificate.cert_no === certNo, JSON.stringify(bulkView));
quiz = await startQuiz(tLearner, 'bulk');
r = await call('/api/learn/quiz/submit', {
  method: 'POST', token: tLearner,
  body: { session_id: quiz.session_id, answers: answerAll(quiz, 'bulk') },
});
check('re-pass returns same certificate (one per user/course)',
  r.data.passed === true && r.data.cert_no === certNo, JSON.stringify(r.data));

console.log('== 7. admin overview + assignment replace ==');
r = await call('/api/learn/admin/overview', { token: tLearner });
check('non-admin non-manage overview 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/learn/admin/overview', { token: tCody });
const learnerRow = r.data.users.find((u) => u.username === 'learner');
const learnerBulk = learnerRow?.courses.find((c) => c.id === 'bulk');
check('overview: learner access/attempts/best/cert',
  r.status === 200 && learnerRow.learn_access === true &&
  learnerBulk.attempts === 3 && learnerBulk.best_score === 10 &&
  learnerBulk.certificate.cert_no === certNo, JSON.stringify(learnerRow).slice(0, 400));
check('overview lists all 6 courses catalogue', r.data.courses.length === 6 && r.data.courses.some((c) => c.id === 'fsa'));
const noLearnRow = r.data.users.find((u) => u.username === 'nolearn');
check('overview: nolearn access false', noLearnRow.learn_access === false);
// Replace assignments: drop suit, keep bulk (same deadline), add
// warehouse with a date-string deadline.
const whDate = new Date(Date.now() + 2 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
r = await call('/api/learn/admin/assignments', {
  method: 'POST', token: tCody,
  body: { user_id: learner.id, courses: [{ course_id: 'bulk', deadline }, { course_id: 'warehouse', deadline: whDate }] },
});
check('assignment replace accepts date-string deadline', r.status === 200 &&
  typeof r.data.assignments[1].deadline === 'number', JSON.stringify(r.data));
r = await call('/api/learn/courses', { token: tLearner });
check('replace drops suit, adds warehouse',
  r.data.courses.map((c) => c.id).join(',') === 'bulk,warehouse', JSON.stringify(r.data.courses.map((c) => c.id)));
check('new near deadline (warehouse, unpassed) alerts once more',
  (await countType(tLearner, 'learn_deadline')) === 2);
r = await call('/api/learn/courses', { token: tLearner });
check('warehouse deadline alert deduped', (await countType(tLearner, 'learn_deadline')) === 2);
check('passed bulk deadline does not re-alert', (await countType(tCody, 'learn_deadline')) === 2);

console.log('== 8. learn.manage course settings ==');
// Manager (staff + learn.manage) can read the overview, toggle
// access and assign courses/deadlines for other people.
r = await call('/api/learn/admin/overview', { token: tManager });
const mgrRow = r.data.users?.find((u) => u.username === 'manager');
check('manager overview 200 with learn_manage flags',
  r.status === 200 && mgrRow.learn_manage === true && mgrRow.learn_access === true &&
  r.data.users.find((u) => u.username === 'learner').learn_manage === false &&
  r.data.users.find((u) => u.username === 'Cody').learn_manage === true,
  JSON.stringify(r.data).slice(0, 300));
r = await call('/api/learn/admin/access', { method: 'POST', token: tManager, body: { user_id: noLearn.id, access: true } });
check('manager can grant learn.access to another account',
  r.status === 200 && r.data.learn_access === true && r.data.learn_manage === false, JSON.stringify(r.data));
r = await call('/api/learn/admin/assignments', {
  method: 'POST', token: tManager,
  body: { user_id: noLearn.id, courses: [{ course_id: 'procurement', deadline: null }] },
});
check('manager can assign courses', r.status === 200 && r.data.assignments.length === 1, JSON.stringify(r.data));
r = await call('/api/learn/courses', { token: tNoLearn });
check('manager-assigned course visible to learner',
  r.status === 200 && r.data.courses.map((c) => c.id).join(',') === 'procurement', JSON.stringify(r.data));
// ...but manage itself is admin-only to grant or revoke.
r = await call('/api/learn/admin/access', { method: 'POST', token: tManager, body: { user_id: noLearn.id, manage: true } });
check('manager cannot grant learn.manage 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/learn/admin/access', { method: 'POST', token: tManager, body: { user_id: manager.id, manage: false } });
check('manager cannot revoke own learn.manage 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/learn/admin/access', { method: 'POST', token: tManager, body: { user_id: noLearn.id, access: true, manage: true } });
check('manager access+manage combined grant still 403 (no partial apply)', r.status === 403, JSON.stringify(r.data));
r = await call('/api/learn/admin/overview', { token: tManager });
check('failed manage grant left target manage=false',
  r.data.users.find((u) => u.username === 'nolearn').learn_manage === false);
// Plain learner (access, no manage) gets 403 on every admin route.
r = await call('/api/learn/admin/assignments', {
  method: 'POST', token: tLearner, body: { user_id: learner.id, courses: [] },
});
check('non-manage assignments 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/learn/admin/access', { method: 'POST', token: tLearner, body: { user_id: learner.id, manage: true } });
check('non-manage cannot self-grant manage 403', r.status === 403, JSON.stringify(r.data));
// Malformed manage values are rejected, not silently ignored.
r = await call('/api/learn/admin/access', { method: 'POST', token: tCody, body: { user_id: noLearn.id, manage: 'yes' } });
check('admin access with non-boolean manage 400', r.status === 400, JSON.stringify(r.data));
r = await call(`/api/admin/users/${noLearn.id}`, {
  method: 'PATCH', token: tCody, body: { permissions: { learn: { manage: 'yes' } } },
});
check('permission save with non-boolean learn.manage 400', r.status === 400, JSON.stringify(r.data));
// Admin grants and revokes manage; effect is immediate.
r = await call('/api/learn/admin/access', { method: 'POST', token: tCody, body: { user_id: noLearn.id, manage: true } });
check('admin grants learn.manage (access preserved)',
  r.status === 200 && r.data.learn_manage === true && r.data.learn_access === true, JSON.stringify(r.data));
r = await call('/api/learn/admin/overview', { token: tNoLearn });
check('new manager can read overview', r.status === 200, JSON.stringify(r.data).slice(0, 200));
r = await call('/api/learn/admin/access', { method: 'POST', token: tCody, body: { user_id: noLearn.id, manage: false } });
check('admin revokes learn.manage', r.status === 200 && r.data.learn_manage === false, JSON.stringify(r.data));
r = await call('/api/learn/admin/overview', { token: tNoLearn });
check('revoked manager overview 403 again', r.status === 403, JSON.stringify(r.data));
// Permission-save path (account editor) stores learn.manage too.
r = await call(`/api/admin/users/${manager.id}`, {
  method: 'PATCH', token: tCody, body: { permissions: { learn: { access: true, manage: false } } },
});
check('admin permission save turns manager manage off',
  r.status === 200 && r.data.user.permissions.learn.manage === false &&
  r.data.user.permissions.learn.access === true, JSON.stringify(r.data));
r = await call('/api/learn/admin/overview', { token: tManager });
check('manager overview 403 after permission-save revoke', r.status === 403, JSON.stringify(r.data));
r = await call(`/api/admin/users/${manager.id}`, {
  method: 'PATCH', token: tCody, body: { permissions: { learn: { manage: true } } },
});
check('admin permission save restores manage (access kept)',
  r.status === 200 && r.data.user.permissions.learn.manage === true &&
  r.data.user.permissions.learn.access === true, JSON.stringify(r.data));

console.log('== 9. procurement video versions (en/zh) ==');
r2.set('learn/videos/procurement.mp4', videoBytes);
r2.set('learn/videos/procurement-zh.mp4', videoBytes.slice(0, 500));
const variantLearner = seedUser('variantlearner', 'staff', PW, '文员',
  JSON.stringify({ ...clone(FULL_STAFF), learn: { access: true, manage: false } }));
const tVariant = await login(variantLearner);
r = await call('/api/learn/admin/assignments', {
  method: 'POST', token: tCody,
  body: { user_id: variantLearner.id, courses: [{ course_id: 'procurement', deadline: null }] },
});
check('assign procurement for variant tests', r.status === 200, JSON.stringify(r.data));
r = await call('/api/learn/courses', { token: tVariant });
const procCard = r.data.courses.find((c) => c.id === 'procurement');
check('procurement card lists en 137s + zh 103s versions',
  !!procCard && procCard.variants.length === 2 &&
  procCard.variants[0].id === 'en' && procCard.variants[0].duration_seconds === 137 &&
  procCard.variants[1].id === 'zh' && procCard.variants[1].duration_seconds === 103,
  JSON.stringify(procCard));
r = await call('/api/learn/courses/procurement', { token: tVariant });
check('detail default = English 137s, checkpoint times unscaled',
  r.status === 200 && r.data.course.variant === 'en' &&
  r.data.course.duration_seconds === 137 &&
  r.data.course.checkpoints[0].at_seconds === CHECKPOINTS.procurement[0].at_seconds,
  JSON.stringify(r.data.course).slice(0, 300));
r = await call('/api/learn/courses/procurement?variant=zh', { token: tVariant });
const zhDetail = r.data.course;
check('detail zh = Chinese 103s, checkpoint times scaled by 103/137',
  r.status === 200 && zhDetail.variant === 'zh' && zhDetail.duration_seconds === 103 &&
  zhDetail.checkpoints.every((q, i) =>
    q.at_seconds === Math.round(CHECKPOINTS.procurement[i].at_seconds * 103 / 137)),
  JSON.stringify(zhDetail.checkpoints.map((q) => q.at_seconds)));
r = await call('/api/learn/courses/procurement?variant=fr', { token: tVariant });
check('unknown version 400', r.status === 400, JSON.stringify(r.data));
r = await call('/api/learn/courses/bulk?variant=zh', { token: tCody });
check('single-version course rejects zh 400', r.status === 400, JSON.stringify(r.data));
// Stream token is bound to its version.
const zhVt = /[?&]vt=([A-Za-z0-9_-]+)/.exec(zhDetail.video_url)[1];
const zhVtRow = sqlite.prepare('SELECT * FROM learn_video_tokens WHERE token = ?').get(zhVt);
check('zh stream token row records variant zh', zhVtRow && zhVtRow.variant === 'zh',
  JSON.stringify(zhVtRow));
r = await call(zhDetail.video_url);
check('zh vt streams the Chinese file (500 bytes)', r.status === 200 && r.bytes.length === 500);
r = await call(zhDetail.video_url + '&variant=en');
check('?variant=en cannot switch a zh token to English', r.status === 200 && r.bytes.length === 500);
r = await call('/api/learn/video/procurement?variant=zh', { token: tVariant });
check('bearer zh video 500 bytes', r.status === 200 && r.bytes.length === 500);
r = await call('/api/learn/video/procurement', { token: tVariant });
check('bearer default video = English 1000 bytes', r.status === 200 && r.bytes.length === 1000);
// Watch English to 60s (backdating last heartbeat to simulate real time).
const hbV = (variant, position) => call('/api/learn/progress/heartbeat', {
  method: 'POST', token: tVariant, body: { course_id: 'procurement', position, variant },
});
const backdate = (sec) => sqlite.prepare(
  'UPDATE learn_progress SET last_heartbeat_at = last_heartbeat_at - ? WHERE user_id = ? AND course_id = ?',
).run(sec * 1000, variantLearner.id, 'procurement');
r = await hbV('en', 10);
for (let pos = 20; pos <= 60; pos += 10) { backdate(10); r = await hbV('en', pos); }
check('english watched to 60s', r.data.progress.max_position === 60 &&
  r.data.progress.variant === 'en' && r.data.progress.duration_seconds === 137,
  JSON.stringify(r.data));
// Switching version must not unlock unseen Chinese content.
r = await hbV('zh', 90);
check('zh jump to 90 after en 60 truncated near 0, corrected',
  r.data.corrected === true && r.data.progress.max_position <= 5 &&
  r.data.progress.variant_progress.en === 60 &&
  r.data.progress.duration_seconds === 103, JSON.stringify(r.data));
r = await call('/api/learn/courses/procurement?variant=zh', { token: tVariant });
check('zh detail percent uses zh duration and zh position',
  r.data.course.progress.percent < 5 && r.data.course.progress.variant_progress.en === 60,
  JSON.stringify(r.data.course.progress));
r = await call('/api/learn/courses', { token: tVariant });
check('course card percent = furthest version (en 60/137)',
  Math.abs(r.data.courses[0].progress.percent - 43.8) < 0.2,
  JSON.stringify(r.data.courses[0].progress));
// Finish the Chinese version: completion is shared, quiz unlocks.
for (let pos = 10; pos <= 100; pos += 10) { backdate(10); r = await hbV('zh', pos); }
backdate(10); r = await hbV('zh', 103);
check('zh watched to end completes the course',
  r.data.progress.completed === true && r.data.progress.max_position === 103,
  JSON.stringify(r.data));
r = await call('/api/learn/courses/procurement', { token: tVariant });
check('english detail also shows completed (shared record)',
  r.data.course.progress.completed === true &&
  r.data.course.progress.variant_progress.en === 60 &&
  r.data.course.progress.variant_progress.zh === 103,
  JSON.stringify(r.data.course.progress));
r = await call('/api/learn/quiz/start', {
  method: 'POST', token: tVariant, body: { course_id: 'procurement' },
});
check('quiz unlocks after zh completion (same course)', r.status === 200 && r.data.total === 10,
  JSON.stringify(r.data).slice(0, 200));
// Checkpoint answering accepts the version; bad version rejected.
const cp0 = CHECKPOINTS.procurement[0];
r = await call('/api/learn/checkpoint', {
  method: 'POST', token: tVariant,
  body: { course_id: 'procurement', question_id: cp0.id, answer_index: cp0.answer, variant: 'zh' },
});
check('checkpoint with variant zh graded', r.status === 200 && r.data.correct === true,
  JSON.stringify(r.data));
r = await call('/api/learn/checkpoint', {
  method: 'POST', token: tVariant,
  body: { course_id: 'procurement', question_id: cp0.id, answer_index: cp0.answer, variant: 'fr' },
});
check('checkpoint unknown version 400', r.status === 400, JSON.stringify(r.data));
// Legacy pre-v14 row: max_position counts as English only.
const legacyLearner = seedUser('legacylearner', 'staff', PW, '文员',
  JSON.stringify({ ...clone(FULL_STAFF), learn: { access: true, manage: false } }));
const tLegacy = await login(legacyLearner);
await call('/api/learn/admin/assignments', {
  method: 'POST', token: tCody,
  body: { user_id: legacyLearner.id, courses: [{ course_id: 'procurement', deadline: null }] },
});
sqlite.prepare(
  `INSERT INTO learn_progress (user_id, course_id, watched_seconds, max_position, completed_at, last_heartbeat_at)
   VALUES (?, 'procurement', 100, 100, NULL, ?)`,
).run(legacyLearner.id, Date.now());
r = await call('/api/learn/courses/procurement', { token: tLegacy });
check('legacy row: english max_position preserved at 100',
  r.data.course.progress.max_position === 100, JSON.stringify(r.data.course.progress));
r = await call('/api/learn/courses/procurement?variant=zh', { token: tLegacy });
check('legacy row: zh starts at 0 (no cross-version unlock)',
  r.data.course.progress.max_position === 0 &&
  r.data.course.progress.variant_progress.en === 100,
  JSON.stringify(r.data.course.progress));


console.log('== 10. self-service change password + admin reset + immutable username ==');
const pwUser = seedUser('Pw Clerk', 'staff', PW, '文员',
  JSON.stringify({ ...clone(FULL_STAFF), learn: { access: true, manage: false } }));
const tPw1 = await login(pwUser);
const tPw2 = await login(pwUser); // second device session
r = await call('/api/auth/change-password', {
  method: 'POST', token: tPw1,
  body: { current_password: 'wrong-password', new_password: 'new-password-99' },
});
check('wrong current password rejected 401', r.status === 401 && r.data.error === 'invalid_credentials',
  JSON.stringify(r.data));
r = await call('/api/auth/change-password', {
  method: 'POST', token: tPw1,
  body: { current_password: PW, new_password: 'short' },
});
check('short new password rejected 400', r.status === 400 && r.data.error === 'password_too_short',
  JSON.stringify(r.data));
r = await call('/api/auth/change-password', {
  method: 'POST', body: { current_password: PW, new_password: 'new-password-99' },
});
check('change password without login 401', r.status === 401, JSON.stringify(r.data));
r = await call('/api/auth/change-password', {
  method: 'POST', token: tPw1,
  body: { current_password: PW, new_password: 'new-password-99' },
});
check('change password ok', r.status === 200 && r.data.ok === true, JSON.stringify(r.data));
r = await call('/api/auth/me', { token: tPw1 });
check('current session stays logged in after change', r.status === 200, JSON.stringify(r.data));
r = await call('/api/auth/me', { token: tPw2 });
check('other session revoked after change', r.status === 401, JSON.stringify(r.data));
r = await call('/api/auth/login', { method: 'POST', body: { username: 'Pw Clerk', password: PW } });
check('old password login fails after change', r.status === 401, JSON.stringify(r.data));
r = await call('/api/auth/login', { method: 'POST', body: { username: 'Pw Clerk', password: 'new-password-99' } });
check('new password login works (full name with space)', r.status === 200 && !!r.data.token,
  JSON.stringify(r.data));
// Admin reset in the hub (PATCH password) + username cannot change.
r = await call(`/api/admin/users/${pwUser.id}`, {
  method: 'PATCH', token: tCody, body: { username: 'Renamed Clerk' },
});
check('admin rename rejected 400 username_immutable',
  r.status === 400 && r.data.error === 'username_immutable', JSON.stringify(r.data));
r = await call(`/api/admin/users/${pwUser.id}`, {
  method: 'PATCH', token: tCody, body: { username: 'Pw Clerk', password: 'reset-password-77' },
});
check('admin reset password ok (same username in payload allowed)',
  r.status === 200 && r.data.user.username === 'Pw Clerk', JSON.stringify(r.data));
r = await call('/api/auth/login', { method: 'POST', body: { username: 'Pw Clerk', password: 'new-password-99' } });
check('pre-reset password login fails', r.status === 401, JSON.stringify(r.data));
r = await call('/api/auth/login', { method: 'POST', body: { username: 'Pw Clerk', password: 'reset-password-77' } });
check('reset password login works', r.status === 200 && !!r.data.token, JSON.stringify(r.data));

console.log('== 11. login records ==');
const logUser = seedUser('Log Clerk', 'staff', PW, '文员',
  JSON.stringify({ ...clone(FULL_STAFF), learn: { access: true, manage: false } }));
const IPHONE_UA = 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1';
r = await call('/api/auth/login', {
  method: 'POST', headers: { 'User-Agent': IPHONE_UA, 'CF-Connecting-IP': '203.0.113.9' },
  body: { username: 'Log Clerk', password: 'wrong-password' },
});
check('failed login still 401', r.status === 401, JSON.stringify(r.data));
r = await call('/api/auth/login', {
  method: 'POST', headers: { 'User-Agent': IPHONE_UA, 'CF-Connecting-IP': '203.0.113.9' },
  body: { username: 'Log Clerk', password: PW },
});
check('successful login 200', r.status === 200 && !!r.data.token, JSON.stringify(r.data));
const tLog = r.data.token;
r = await call('/api/auth/login', {
  method: 'POST', body: { username: 'No Such Person', password: 'whatever-123' },
});
check('unknown-user login 401', r.status === 401, JSON.stringify(r.data));
r = await call('/api/admin/login-logs?limit=200', { token: tCody });
const logEntries = (r.data && r.data.entries) || [];
const mine = logEntries.filter((e) => e.username === 'Log Clerk');
check('admin reads login logs 200 with entries+total+usernames',
  r.status === 200 && logEntries.length > 0 && r.data.total >= logEntries.length &&
  Array.isArray(r.data.usernames) && r.data.usernames.includes('Log Clerk'),
  JSON.stringify(r.data).slice(0, 300));
check('success + failure both recorded for Log Clerk',
  mine.some((e) => e.success === 1) && mine.some((e) => e.success === 0),
  JSON.stringify(mine));
check('record carries time, ip and plain-words device',
  mine.every((e) => e.created_at > 0 && e.ip === '203.0.113.9' &&
    /手机/.test(e.device) && /Safari/.test(e.device)),
  JSON.stringify(mine));
check('unknown username recorded as typed',
  logEntries.some((e) => e.username === 'No Such Person' && e.success === 0),
  JSON.stringify(logEntries.slice(0, 3)));
check('newest first (created_at descending)',
  logEntries.every((e, i) => i === 0 || logEntries[i - 1].created_at >= e.created_at));
check('latest attempt overall is the unknown-user failure',
  logEntries[0].username === 'No Such Person' && logEntries[0].success === 0,
  JSON.stringify(logEntries[0]));
r = await call('/api/admin/login-logs?username=' + encodeURIComponent('log clerk'), { token: tCody });
check('username filter (case-insensitive) returns only that account',
  r.status === 200 && r.data.entries.length === mine.length &&
  r.data.entries.every((e) => e.username === 'Log Clerk'),
  JSON.stringify(r.data).slice(0, 300));
r = await call('/api/admin/login-logs', { token: tLog });
check('non-admin login logs 403', r.status === 403, JSON.stringify(r.data));
r = await call('/api/admin/login-logs');
check('no-login login logs 401', r.status === 401, JSON.stringify(r.data));

console.log('== 11. fsa course (sixth course) ==');
r2.set('learn/videos/fsa.mp4', videoBytes);
r = await call('/api/learn/admin/assignments', {
  method: 'POST', token: tCody,
  body: { user_id: learner.id, courses: [{ course_id: 'fsa', deadline: null }] },
});
check('admin assigns fsa', r.status === 200 && r.data.assignments.length === 1, JSON.stringify(r.data));
r = await call('/api/learn/courses', { token: tLearner });
const fsaCard = r.data.courses.find((c) => c.id === 'fsa');
check('fsa card: title + 173s duration',
  !!fsaCard && fsaCard.title_zh === 'FSA稽核' && fsaCard.title_en === 'FSA Audit' &&
  fsaCard.duration_seconds === 173, JSON.stringify(fsaCard));
r = await call('/api/learn/courses/fsa', { token: tLearner });
check('fsa detail: 6 checkpoints, bilingual, no answers',
  r.status === 200 && r.data.course.checkpoints.length === 6 &&
  r.data.course.checkpoints.every((q) => q.at_seconds > 0 && q.question_zh && q.question_en &&
    !('answer' in q)), JSON.stringify(r.data).slice(0, 300));
sqlite.prepare(
  `INSERT INTO learn_progress (user_id, course_id, watched_seconds, max_position, completed_at, last_heartbeat_at)
   VALUES (?, 'fsa', 173, 173, ?, ?) ON CONFLICT(user_id, course_id) DO UPDATE SET completed_at = excluded.completed_at`
).run(learner.id, Date.now(), Date.now());
quiz = await startQuiz(tLearner, 'fsa');
check('fsa quiz samples 10 of 20, unique, no answers',
  quiz.questions.length === 10 && new Set(quiz.questions.map((q) => q.id)).size === 10 &&
  quiz.questions.every((q) => q.id.startsWith('fsa-q')) &&
  !JSON.stringify(quiz).includes('"answer"'));
r = await call('/api/learn/quiz/submit', {
  method: 'POST', token: tLearner,
  body: { session_id: quiz.session_id, answers: answerAll(quiz, 'fsa') },
});
check('fsa perfect score passes and issues certificate',
  r.status === 200 && r.data.score === 10 && r.data.passed === true &&
  /^ZPTB-LEARN-\d{8}-[A-Z0-9]{6}$/.test(r.data.cert_no || ''), JSON.stringify(r.data));
r = await call(`/api/learn/certificates/${r.data.cert_no}`, { token: tLearner });
check('fsa certificate verifies with FSA title',
  r.status === 200 && r.data.valid === true && r.data.course_id === 'fsa' &&
  r.data.course_title_zh === 'FSA稽核', JSON.stringify(r.data));

console.log(`\n${passed} passed, ${failed} failed`);
if (failures.length) console.log('failures:', failures.join(', '));
process.exit(failed ? 1 : 0);
