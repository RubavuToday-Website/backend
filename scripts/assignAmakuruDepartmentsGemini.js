'use strict';

const fs = require('fs');
const path = require('path');
const dotenv = require('dotenv');

const ROOT = path.resolve(__dirname, '..');
dotenv.config({ path: path.join(ROOT, '.env') });

const dbModule = require(path.join(ROOT, 'database', 'db'));
const { GoogleGenAI } = require('@google/genai');

const DEPARTMENTS = Object.freeze([
  'Ubuzima',
  'Iyobokamana',
  'Poritike',
  'Ikoranabuhanga',
  'Mu Karere',
  'Mu Mahanga',
  'Ubuvumbuzi',
  'Uburezi',
]);

const DEPARTMENT_SET = new Set(DEPARTMENTS);

const WORK_DIR = path.join(ROOT, 'migrations');
const BACKUP_DIR = path.join(WORK_DIR, 'backups');
const STATE_DIR = path.join(WORK_DIR, 'state');
const REPORT_DIR = path.join(WORK_DIR, 'reports');
const LOG_DIR = path.join(WORK_DIR, 'logs');
const APPLIED_FILE = path.join(STATE_DIR, 'department-assignments-applied.jsonl');

const DEFAULT_MODEL = String(process.env.GEMINI_MODEL || 'gemini-3.6-flash').trim();
const API_KEY = String(process.env.GEMINI_API_KEY || '').trim();
const DEFAULT_APPROVER = 'Rubavu Today Bot';

const SYSTEM_INSTRUCTION = `You classify Rwandan news articles for Rubavu Today.

Choose EXACTLY ONE department from this list:
- Ubuzima: health, medicine, hospitals, doctors, disease, nutrition, mental health, ubuvuzi, indwara.
- Iyobokamana: religion, church, faith, worship, bishops, mosques, amatorero, imana, umuco w'idini.
- Poritike: politics, government, elections, parliament, parties, ministers, policy, diplomacy.
- Ikoranabuhanga: technology, internet, telecom, mobile money, gadgets, AI, cyber, digitale.
- Mu Karere: local Rubavu, Western Province, districts, local government, community events, roads, markets, security in the region.
- Mu Mahanga: international news, other countries, foreign affairs, global events.
- Ubuvumbuzi: innovation, startups, research, science, inventions, entrepreneurship.
- Uburezi: education, schools, universities, students, exams, teachers, scholarships, training.

Rules:
1. Return ONLY valid JSON, no markdown and no explanation.
2. Use this shape: [{"id": 123, "department": "Ubuzima"}]
3. Include every input id exactly once.
4. The department must be one of the eight names above, spelled exactly.
5. Judge from title, summary, description, tags and content.
6. If the article is local to Rubavu/Western Province and no stronger topic fits, choose "Mu Karere".
7. If unsure between international politics and local politics, use "Mu Mahanga" only when the story is mainly about another country.`;

class ClassificationError extends Error {}

function nowIso() {
  return new Date().toISOString();
}

function fileTimestamp() {
  return nowIso().replace(/[:.]/g, '-');
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
}

function writeJsonAtomic(file, data) {
  ensureDir(path.dirname(file));
  const tmp = `${file}.tmp-${process.pid}-${Date.now()}`;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2));
  try {
    fs.renameSync(tmp, file);
  } catch (error) {
    if (error && (error.code === 'EEXIST' || error.code === 'EPERM')) {
      try {
        fs.unlinkSync(file);
      } catch { }
      fs.renameSync(tmp, file);
    } else {
      throw error;
    }
  }
}

function uniquePath(file) {
  if (!fs.existsSync(file)) {
    return file;
  }

  const ext = path.extname(file);
  const base = file.slice(0, file.length - ext.length);
  let index = 1;

  while (fs.existsSync(`${base}-${index}${ext}`)) {
    index += 1;
  }

  return `${base}-${index}${ext}`;
}

function appendJsonl(file, record) {
  ensureDir(path.dirname(file));
  fs.appendFileSync(file, `${JSON.stringify(record)}\n`);
}

let logFile = null;

function log(level, message, data = {}) {
  const record = { ts: nowIso(), level, message, ...data };
  console.log(JSON.stringify(record));

  if (logFile) {
    try {
      appendJsonl(logFile, record);
    } catch { }
  }
}

async function createPool() {
  if (typeof dbModule.createDatabasePool === 'function') {
    return dbModule.createDatabasePool();
  }

  throw new Error(
    'database/db.js does not export createDatabasePool. Add "createDatabasePool," to module.exports in database/db.js, then retry. Refusing to call init() because it may run schema migrations.'
  );
}

function parseArgs(argv) {
  const opts = {
    execute: false,
    confirm: false,
    noPublish: false,
    help: false,
    limit: null,
    onlyIds: null,
    batchSize: 8,
    retries: 3,
    delayMs: 350,
    model: DEFAULT_MODEL,
    approver: DEFAULT_APPROVER,
  };

  for (const arg of argv) {
    if (arg === '--execute') {
      opts.execute = true;
    } else if (arg === '--confirm' || arg === '--yes') {
      opts.confirm = true;
    } else if (arg === '--no-publish') {
      opts.noPublish = true;
    } else if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg.startsWith('--limit=')) {
      const value = Number(arg.split('=')[1]);
      if (!Number.isInteger(value) || value < 1) {
        throw new Error('--limit must be a positive integer');
      }
      opts.limit = value;
    } else if (arg.startsWith('--post-id=')) {
      opts.onlyIds = [...new Set(
        String(arg.split('=')[1] || '')
          .split(',')
          .map((value) => Number(value.trim()))
          .filter((value) => Number.isInteger(value) && value > 0)
      )];
      if (!opts.onlyIds.length) {
        throw new Error('--post-id requires at least one valid post id');
      }
    } else if (arg.startsWith('--batch-size=')) {
      const value = Number(arg.split('=')[1]);
      if (!Number.isInteger(value) || value < 1 || value > 25) {
        throw new Error('--batch-size must be an integer between 1 and 25');
      }
      opts.batchSize = value;
    } else if (arg.startsWith('--retries=')) {
      const value = Number(arg.split('=')[1]);
      if (!Number.isInteger(value) || value < 0 || value > 10) {
        throw new Error('--retries must be an integer between 0 and 10');
      }
      opts.retries = value;
    } else if (arg.startsWith('--delay-ms=')) {
      const value = Number(arg.split('=')[1]);
      if (!Number.isInteger(value) || value < 0) {
        throw new Error('--delay-ms must be a non-negative integer');
      }
      opts.delayMs = value;
    } else if (arg.startsWith('--model=')) {
      opts.model = String(arg.split('=')[1] || '').trim() || DEFAULT_MODEL;
    } else if (arg.startsWith('--approver=')) {
      opts.approver = String(arg.split('=')[1] || '').trim() || DEFAULT_APPROVER;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  if (opts.execute && !opts.confirm) {
    throw new Error(
      'Refusing to run --execute without explicit confirmation. Re-run with --confirm.'
    );
  }

  return opts;
}

function printHelp() {
  console.log(`Assign every post to one of the eight Amakuru departments using Gemini.

Usage:
  node scripts/assignAmakuruDepartmentsGemini.js [options]

Modes:
  (default)            Dry run. Classifies posts and writes a report; no DB changes.
  --execute            Update departments and approve draft/pending posts. Requires --confirm.

Options:
  --confirm            Explicitly confirm the execute mode.
  --no-publish         Only assign departments; leave status unchanged.
  --limit=N            Process only the first N posts (ordered by id).
  --post-id=1,2,3      Process only these post ids.
  --batch-size=N       Posts per Gemini request (default 8, max 25).
  --retries=N          Retries per batch (default 3).
  --delay-ms=N         Delay between Gemini calls (default 350).
  --model=NAME         Gemini model (default: GEMINI_MODEL or ${DEFAULT_MODEL}).
  --approver=NAME      approved_by value for published posts (default: ${DEFAULT_APPROVER}).
  --help               Show this help.

Notes:
  - Rejected posts are classified but never approved.
  - Every post, including posts that already have a department, is re-classified.
  - A timestamped backup is written before any --execute update.
  - Applied updates are logged to migrations/state/department-assignments-applied.jsonl.
  - The running server caches public posts briefly; wait for the cache TTL after running.
`);
}

function safeJsonParse(text) {
  const raw = String(text || '').trim();

  try {
    return JSON.parse(raw);
  } catch { }

  const first = raw.indexOf('[');
  const last = raw.lastIndexOf(']');

  if (first !== -1 && last > first) {
    try {
      return JSON.parse(raw.slice(first, last + 1));
    } catch { }
  }

  return null;
}

function collectText(value, maxLength) {
  if (value === null || value === undefined) {
    return '';
  }

  if (typeof value === 'string') {
    return value.slice(0, maxLength);
  }

  if (Array.isArray(value)) {
    const parts = [];
    let used = 0;

    for (const item of value) {
      const text = collectText(item, maxLength - used);

      if (text) {
        parts.push(text);
        used += text.length;
      }

      if (used >= maxLength) {
        break;
      }
    }

    return parts.join(' ').slice(0, maxLength);
  }

  if (typeof value === 'object') {
    const parts = [];
    let used = 0;

    for (const item of Object.values(value)) {
      const text = collectText(item, maxLength - used);

      if (text) {
        parts.push(text);
        used += text.length;
      }

      if (used >= maxLength) {
        break;
      }
    }

    return parts.join(' ').slice(0, maxLength);
  }

  return String(value).slice(0, maxLength);
}

function contentText(raw) {
  if (!raw) {
    return '';
  }

  const parsed = safeJsonParse(raw);

  if (parsed === null) {
    return String(raw).slice(0, 1200);
  }

  return collectText(parsed, 1200);
}

function buildArticle(row) {
  return {
    id: Number(row.id),
    title: String(row.title || '').slice(0, 200),
    category: String(row.category || '').slice(0, 80),
    status: String(row.status || '').slice(0, 20),
    currentDepartment: String(row.amakuru_department || '').slice(0, 80),
    summary: String(row.summary || '').slice(0, 400),
    excerpt: String(row.excerpt || '').slice(0, 400),
    tags: String(row.tags || '').slice(0, 200),
    description: String(row.description || '').slice(0, 1200),
    content: contentText(row.content_blocks),
  };
}

function normalizeDepartment(value) {
  const normalized = String(value || '').trim().toLowerCase();

  return DEPARTMENTS.find(
    (department) => department.toLowerCase() === normalized
  ) || null;
}

async function classifyWithGemini(client, articles, model) {
  const prompt = `${SYSTEM_INSTRUCTION}

Articles (JSON):
${JSON.stringify(articles)}

Return the JSON array now.`;

  const response = await client.models.generateContent({
    model,
    contents: [
      {
        role: 'user',
        parts: [{ text: prompt }],
      },
    ],
    config: {
      temperature: 0.1,
      maxOutputTokens: 4096,
      responseMimeType: 'application/json',
    },
  });

  const text = response && response.text ? response.text : '';
  const parsed = safeJsonParse(text);

  if (!Array.isArray(parsed)) {
    throw new ClassificationError('Gemini returned no valid JSON array');
  }

  const expected = new Set(articles.map((article) => article.id));
  const result = new Map();

  for (const item of parsed) {
    if (!item || typeof item !== 'object') {
      throw new ClassificationError('Gemini returned a non-object item');
    }

    const id = Number(item.id);
    const department = normalizeDepartment(item.department);

    if (!Number.isInteger(id) || !expected.has(id)) {
      throw new ClassificationError(`Gemini returned an unexpected id: ${item.id}`);
    }

    if (!department) {
      throw new ClassificationError(`Gemini returned an invalid department: ${item.department}`);
    }

    if (result.has(id)) {
      throw new ClassificationError(`Gemini returned duplicate id: ${id}`);
    }

    result.set(id, department);
  }

  for (const id of expected) {
    if (!result.has(id)) {
      throw new ClassificationError(`Gemini omitted id: ${id}`);
    }
  }

  return result;
}

async function classifyBatch(client, articles, opts, stats) {
  let lastError = null;

  for (let attempt = 1; attempt <= opts.retries + 1; attempt += 1) {
    try {
      return await classifyWithGemini(client, articles, opts.model);
    } catch (error) {
      lastError = error;
      log('warn', 'Gemini batch failed', {
        attempt,
        size: articles.length,
        error: error.message,
      });

      if (attempt <= opts.retries) {
        await sleep(Math.min(8000, 600 * 2 ** (attempt - 1)));
      }
    }
  }

  if (lastError instanceof ClassificationError) {
    log('warn', 'Falling back to per-article classification', {
      size: articles.length,
    });

    const result = new Map();

    for (const article of articles) {
      let assigned = null;

      for (let attempt = 1; attempt <= 2; attempt += 1) {
        try {
          const single = await classifyWithGemini(client, [article], opts.model);
          assigned = single.get(article.id) || null;
          break;
        } catch (error) {
          lastError = error;
          await sleep(400 * attempt);
        }
      }

      result.set(article.id, assigned);

      if (!assigned) {
        stats.failedClassification += 1;
        stats.failures.push({
          id: article.id,
          stage: 'classification',
          error: lastError ? lastError.message : 'unknown error',
        });
      }

      if (opts.delayMs > 0) {
        await sleep(opts.delayMs);
      }
    }

    return result;
  }

  stats.failedClassification += articles.length;
  stats.failures.push({
    stage: 'classification',
    ids: articles.map((article) => article.id),
    error: lastError ? lastError.message : 'unknown error',
  });

  const result = new Map();

  for (const article of articles) {
    result.set(article.id, null);
  }

  return result;
}

async function fetchTargetIds(pool, opts) {
  if (opts.onlyIds) {
    return opts.onlyIds.slice().sort((a, b) => a - b);
  }

  const limitSql = opts.limit ? ' LIMIT ?' : '';
  const params = opts.limit ? [opts.limit] : [];
  const [rows] = await pool.query(
    `SELECT id FROM posts ORDER BY id ASC${limitSql}`,
    params
  );

  return rows.map((row) => Number(row.id));
}

async function fetchRowsByIds(pool, ids) {
  if (!ids.length) {
    return [];
  }

  const [rows] = await pool.query(
    `SELECT
       id, title, category, status, amakuru_department,
       description, summary, excerpt, tags, content_blocks,
       approved_by, approved_at, published_at, rejection_reason
     FROM posts
     WHERE id IN (?)
     ORDER BY id ASC`,
    [ids]
  );

  return rows;
}

async function fetchBackupRows(pool, ids) {
  if (!ids.length) {
    return [];
  }

  const [rows] = await pool.query(
    `SELECT
       id, amakuru_department, status, approved_by,
       approved_at, published_at, rejection_reason
     FROM posts
     WHERE id IN (?)
     ORDER BY id ASC`,
    [ids]
  );

  return rows;
}

function chunk(list, size) {
  const chunks = [];

  for (let index = 0; index < list.length; index += size) {
    chunks.push(list.slice(index, index + size));
  }

  return chunks;
}

async function recordStatusHistory(pool, row, approver, stats) {
  try {
    await pool.execute(
      `INSERT INTO post_status_history
         (post_id, actor_role, actor_name, previous_status, new_status, reason)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [
        row.id,
        'system',
        approver,
        row.status,
        'approved',
        'Bulk department assignment and publication',
      ]
    );
  } catch (error) {
    stats.historyWarnings += 1;
    log('warn', 'Could not record post status history', {
      postId: row.id,
      error: error.message,
    });
  }
}

async function applyClassification(pool, row, department, opts, stats) {
  const oldDepartment = row.amakuru_department === undefined ? null : row.amakuru_department;
  const oldStatus = row.status === undefined ? null : row.status;
  const normalizedStatus = String(oldStatus || '').trim().toLowerCase();
  const shouldPublish = !opts.noPublish
    && (normalizedStatus === 'draft' || normalizedStatus === 'pending');
  const departmentChanged = String(oldDepartment || '').trim() !== department;

  if (!shouldPublish && !departmentChanged) {
    stats.unchanged += 1;
    return {
      action: 'unchanged',
      oldDepartment,
      newDepartment: department,
      oldStatus,
      newStatus: oldStatus,
    };
  }

  if (shouldPublish) {
    const [result] = await pool.execute(
      `UPDATE posts
       SET amakuru_department = ?,
           status = 'approved',
           rejection_reason = NULL,
           approved_by = COALESCE(approved_by, ?),
           approved_at = COALESCE(approved_at, NOW()),
           published_at = COALESCE(published_at, NOW())
       WHERE id = ?
         AND amakuru_department <=> ?
         AND status <=> ?`,
      [department, opts.approver, row.id, oldDepartment, oldStatus]
    );

    if (result.affectedRows !== 1) {
      stats.skippedConcurrent += 1;
      return {
        action: 'skipped-concurrent',
        oldDepartment,
        newDepartment: department,
        oldStatus,
        newStatus: oldStatus,
      };
    }

    await recordStatusHistory(pool, row, opts.approver, stats);
    appendJsonl(APPLIED_FILE, {
      id: row.id,
      department,
      status: 'approved',
      assignedAt: nowIso(),
    });

    stats.published += 1;
    stats.departmentUpdated += departmentChanged ? 1 : 0;

    return {
      action: 'published',
      oldDepartment,
      newDepartment: department,
      oldStatus,
      newStatus: 'approved',
    };
  }

  const [result] = await pool.execute(
    `UPDATE posts
     SET amakuru_department = ?
     WHERE id = ?
       AND amakuru_department <=> ?
       AND status <=> ?`,
    [department, row.id, oldDepartment, oldStatus]
  );

  if (result.affectedRows !== 1) {
    stats.skippedConcurrent += 1;
    return {
      action: 'skipped-concurrent',
      oldDepartment,
      newDepartment: department,
      oldStatus,
      newStatus: oldStatus,
    };
  }

  appendJsonl(APPLIED_FILE, {
    id: row.id,
    department,
    status: oldStatus,
    assignedAt: nowIso(),
  });

  stats.departmentUpdated += 1;

  return {
    action: 'department-updated',
    oldDepartment,
    newDepartment: department,
    oldStatus,
    newStatus: oldStatus,
  };
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.help) {
    printHelp();
    return;
  }

  ensureDir(WORK_DIR);
  ensureDir(BACKUP_DIR);
  ensureDir(STATE_DIR);
  ensureDir(REPORT_DIR);
  ensureDir(LOG_DIR);

  const stamp = fileTimestamp();
  logFile = path.join(LOG_DIR, `departments-${stamp}.log`);

  if (!API_KEY) {
    throw new Error('GEMINI_API_KEY is not configured. Set it in .env before running.');
  }

  const client = new GoogleGenAI({ apiKey: API_KEY });

  const stats = {
    departmentUpdated: 0,
    published: 0,
    unchanged: 0,
    skippedConcurrent: 0,
    failedClassification: 0,
    failedDb: 0,
    historyWarnings: 0,
    failures: [],
  };

  const assignments = [];
  const departmentCounts = Object.fromEntries(DEPARTMENTS.map((name) => [name, 0]));

  const pool = await createPool();

  let backupFile = null;

  try {
    const targetIds = await fetchTargetIds(pool, opts);

    log('info', 'Loaded target posts', {
      mode: opts.execute ? 'execute' : 'dry-run',
      targets: targetIds.length,
      model: opts.model,
      batchSize: opts.batchSize,
    });

    if (opts.execute) {
      const backupRows = [];

      for (const ids of chunk(targetIds, 500)) {
        const rows = await fetchBackupRows(pool, ids);
        backupRows.push(...rows);
      }

      backupFile = uniquePath(
        path.join(BACKUP_DIR, `departments-backup-${stamp}.json`)
      );

      writeJsonAtomic(backupFile, {
        kind: 'department-assignment',
        createdAt: nowIso(),
        model: opts.model,
        count: backupRows.length,
        posts: backupRows,
      });

      if (!fs.existsSync(backupFile)) {
        throw new Error(`Backup was not written: ${backupFile}`);
      }

      log('info', 'Backup written', {
        file: backupFile,
        count: backupRows.length,
      });
    }

    let processed = 0;

    for (const ids of chunk(targetIds, 200)) {
      const rows = await fetchRowsByIds(pool, ids);

      for (const batchRows of chunk(rows, opts.batchSize)) {
        const articles = batchRows.map(buildArticle);
        let classified;

        try {
          classified = await classifyBatch(client, articles, opts, stats);
        } catch (error) {
          stats.failedClassification += articles.length;
          stats.failures.push({
            stage: 'classification',
            ids: articles.map((article) => article.id),
            error: error.message,
          });

          for (const article of articles) {
            assignments.push({
              id: article.id,
              oldDepartment: article.currentDepartment || null,
              newDepartment: null,
              oldStatus: article.status,
              newStatus: null,
              action: 'failed-classification',
              error: error.message,
            });
          }

          processed += articles.length;
          continue;
        }

        for (const row of batchRows) {
          const article = buildArticle(row);
          const department = classified.get(article.id) || null;

          if (!department) {
            assignments.push({
              id: row.id,
              oldDepartment: row.amakuru_department || null,
              newDepartment: null,
              oldStatus: row.status,
              newStatus: null,
              action: 'failed-classification',
            });

            if (opts.delayMs > 0) {
              await sleep(opts.delayMs);
            }

            processed += 1;
            continue;
          }

          departmentCounts[department] = (departmentCounts[department] || 0) + 1;

          if (!opts.execute) {
            const normalizedStatus = String(row.status || '').trim().toLowerCase();
            const wouldPublish = !opts.noPublish
              && (normalizedStatus === 'draft' || normalizedStatus === 'pending');
            const departmentChanged = String(row.amakuru_department || '').trim() !== department;

            assignments.push({
              id: row.id,
              oldDepartment: row.amakuru_department || null,
              newDepartment: department,
              oldStatus: row.status,
              newStatus: wouldPublish ? 'approved' : row.status,
              action: wouldPublish
                ? 'would-publish'
                : departmentChanged
                  ? 'would-update-department'
                  : 'unchanged',
            });

            if (wouldPublish) {
              stats.published += 1;
            } else if (departmentChanged) {
              stats.departmentUpdated += 1;
            } else {
              stats.unchanged += 1;
            }

            processed += 1;
            continue;
          }

          try {
            const result = await applyClassification(pool, row, department, opts, stats);

            assignments.push({
              id: row.id,
              oldDepartment: result.oldDepartment,
              newDepartment: result.newDepartment,
              oldStatus: result.oldStatus,
              newStatus: result.newStatus,
              action: result.action,
            });
          } catch (error) {
            stats.failedDb += 1;
            stats.failures.push({
              id: row.id,
              stage: 'database',
              error: error.message,
            });

            assignments.push({
              id: row.id,
              oldDepartment: row.amakuru_department || null,
              newDepartment: department,
              oldStatus: row.status,
              newStatus: null,
              action: 'failed-database',
              error: error.message,
            });
          }

          processed += 1;
        }

        if (opts.delayMs > 0) {
          await sleep(opts.delayMs);
        }
      }

      log('info', 'Progress', {
        processed,
        targets: targetIds.length,
        updated: stats.departmentUpdated,
        published: stats.published,
        failures: stats.failedClassification + stats.failedDb,
      });
    }

    const reportFile = uniquePath(
      path.join(REPORT_DIR, `departments-${opts.execute ? 'execute' : 'dry-run'}-${stamp}.json`)
    );

    const report = {
      mode: opts.execute ? 'execute' : 'dry-run',
      model: opts.model,
      startedAt: nowIso(),
      targets: targetIds.length,
      processed,
      noPublish: opts.noPublish,
      approver: opts.approver,
      departmentCounts,
      stats: {
        departmentUpdated: stats.departmentUpdated,
        published: stats.published,
        unchanged: stats.unchanged,
        skippedConcurrent: stats.skippedConcurrent,
        failedClassification: stats.failedClassification,
        failedDb: stats.failedDb,
        historyWarnings: stats.historyWarnings,
      },
      backupFile,
      appliedLog: APPLIED_FILE,
      failures: stats.failures,
      assignments,
      finishedAt: nowIso(),
    };

    writeJsonAtomic(reportFile, report);

    log('info', 'Finished', {
      mode: report.mode,
      processed,
      reportFile,
      backupFile,
      stats: report.stats,
    });

    if (!opts.execute) {
      console.log('Dry run only. No database changes were made.');
    }

    if (stats.failedClassification > 0 || stats.failedDb > 0) {
      process.exitCode = 1;
    }
  } finally {
    await pool.end();
  }
}

main().catch((error) => {
  console.error('Fatal error:', error.message);
  process.exitCode = 1;
});
