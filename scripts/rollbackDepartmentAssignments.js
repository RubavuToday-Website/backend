'use strict';

const fs = require('fs');
const path = require('path');
const dotenv = require('dotenv');

const ROOT = path.resolve(__dirname, '..');
dotenv.config({ path: path.join(ROOT, '.env') });

const dbModule = require(path.join(ROOT, 'database', 'db'));

const BACKUP_DIR = path.join(ROOT, 'migrations', 'backups');
const STATE_DIR = path.join(ROOT, 'migrations', 'state');
const REPORT_DIR = path.join(ROOT, 'migrations', 'reports');
const APPLIED_FILE = path.join(STATE_DIR, 'department-assignments-applied.jsonl');

const FIELDS = [
  'id',
  'amakuru_department',
  'status',
  'approved_by',
  'approved_at',
  'published_at',
  'rejection_reason',
];

const DATETIME_FIELDS = new Set(['approved_at', 'published_at']);

function nowIso() {
  return new Date().toISOString();
}

function fileTimestamp() {
  return nowIso().replace(/[:.]/g, '-');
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

async function createPool() {
  if (typeof dbModule.createDatabasePool === 'function') {
    return dbModule.createDatabasePool();
  }

  throw new Error(
    'database/db.js does not export createDatabasePool. Add "createDatabasePool," to module.exports in database/db.js, then retry. Refusing to call init() because it may run schema migrations.'
  );
}

function latestBackup() {
  if (!fs.existsSync(BACKUP_DIR)) {
    return null;
  }

  const files = fs
    .readdirSync(BACKUP_DIR)
    .filter((name) => name.startsWith('departments-backup-') && name.endsWith('.json'))
    .map((name) => ({
      name,
      file: path.join(BACKUP_DIR, name),
      mtime: fs.statSync(path.join(BACKUP_DIR, name)).mtimeMs,
    }))
    .sort((a, b) => b.mtime - a.mtime);

  return files.length ? files[0].file : null;
}

function parseArgs(argv) {
  const opts = {
    execute: false,
    confirm: false,
    force: false,
    backup: null,
    onlyIds: null,
    applied: null,
    help: false,
  };

  for (const arg of argv) {
    if (arg === '--execute') {
      opts.execute = true;
    } else if (arg === '--confirm' || arg === '--yes') {
      opts.confirm = true;
    } else if (arg === '--force') {
      opts.force = true;
    } else if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg.startsWith('--backup=')) {
      opts.backup = String(arg.split('=')[1] || '').trim();
    } else if (arg.startsWith('--applied=')) {
      opts.applied = String(arg.split('=')[1] || '').trim();
    } else if (arg.startsWith('--only-ids=')) {
      opts.onlyIds = String(arg.split('=')[1] || '')
        .split(',')
        .map((value) => Number(value.trim()))
        .filter((value) => Number.isInteger(value) && value > 0);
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
  console.log(`Rollback department assignments using a backup file

Usage:
  node scripts/rollbackDepartmentAssignments.js [options]

Modes:
  (default)            Dry run. Shows what would be restored.
  --execute            Restore departments/status from the backup. Requires --confirm.

Options:
  --backup=PATH        Backup file (default: latest departments-backup-*.json)
  --applied=PATH       Applied-post log (default: migrations/state/department-assignments-applied.jsonl)
  --only-ids=1,2,3     Restore only these post IDs
  --force              Bypass migration-state checks (row must still be unchanged since read)
  --help               Show this help
`);
}

function parseDateTime(value, field) {
  if (value === null || value === undefined || value === '') {
    return null;
  }

  if (value instanceof Date) {
    return value;
  }

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    throw new Error(`Backup contains an invalid ${field}: ${value}`);
  }

  return date;
}

function sameValue(left, right) {
  const a = left === undefined ? null : left;
  const b = right === undefined ? null : right;

  if (a === null || b === null) {
    return a === b;
  }

  if (a instanceof Date || b instanceof Date) {
    const aTime = a instanceof Date ? a.getTime() : new Date(a).getTime();
    const bTime = b instanceof Date ? b.getTime() : new Date(b).getTime();
    return aTime === bTime;
  }

  return String(a) === String(b);
}

function rowsMatch(left, right) {
  return FIELDS.every((field) => sameValue(left[field], right[field]));
}

function validateBackup(payload, file) {
  if (!payload || typeof payload !== 'object' || !Array.isArray(payload.posts)) {
    throw new Error(`Backup file is malformed: ${file}`);
  }

  if (payload.count !== payload.posts.length) {
    throw new Error(`Backup count mismatch: expected ${payload.count}, found ${payload.posts.length}`);
  }

  const seen = new Set();

  for (const post of payload.posts) {
    if (!Number.isInteger(post.id) || post.id < 1) {
      throw new Error('Backup contains a post without a valid id');
    }

    if (seen.has(post.id)) {
      throw new Error(`Backup contains duplicate post id ${post.id}`);
    }

    seen.add(post.id);

    for (const field of FIELDS) {
      if (!Object.prototype.hasOwnProperty.call(post, field)) {
        throw new Error(`Backup post ${post.id} is missing field "${field}"`);
      }
    }
  }
}

function loadAppliedSnapshots(file) {
  if (!fs.existsSync(file)) {
    return new Map();
  }

  const snapshots = new Map();
  const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/);

  for (const line of lines) {
    if (!line.trim()) {
      continue;
    }

    try {
      const record = JSON.parse(line);

      if (record && Number.isInteger(record.id) && record.id > 0) {
        snapshots.set(record.id, record);
      }
    } catch { }
  }

  return snapshots;
}

function normalizeStatus(value) {
  return String(value || '').trim().toLowerCase();
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.help) {
    printHelp();
    return;
  }

  const backupFile = opts.backup || latestBackup();

  if (!backupFile) {
    throw new Error('No department backup found. Pass --backup=PATH.');
  }

  if (!fs.existsSync(backupFile)) {
    throw new Error(`Backup file not found: ${backupFile}`);
  }

  const payload = JSON.parse(fs.readFileSync(backupFile, 'utf8'));
  validateBackup(payload, backupFile);

  const onlyIds = opts.onlyIds && opts.onlyIds.length
    ? new Set(opts.onlyIds)
    : null;

  const targets = (onlyIds
    ? payload.posts.filter((post) => onlyIds.has(post.id))
    : payload.posts
  ).map((post) => ({
    ...post,
    approved_at: parseDateTime(post.approved_at, 'approved_at'),
    published_at: parseDateTime(post.published_at, 'published_at'),
  }));

  const summary = {
    mode: opts.execute ? 'execute' : 'dry-run',
    backup: backupFile,
    backupCreatedAt: payload.createdAt || null,
    backupCount: payload.count,
    targetCount: targets.length,
    force: opts.force,
    restored: 0,
    skipped: 0,
    failed: 0,
    skippedIds: [],
    skippedByReason: {},
    failures: [],
    startedAt: nowIso(),
  };

  if (!opts.execute) {
    console.log(JSON.stringify({
      mode: summary.mode,
      backup: summary.backup,
      targetCount: summary.targetCount,
      sampleIds: targets.slice(0, 10).map((post) => post.id),
    }, null, 2));
    console.log('Dry run only. No database changes were made.');
    return;
  }

  const applied = loadAppliedSnapshots(opts.applied || APPLIED_FILE);

  const skip = (reason, id) => {
    summary.skipped += 1;
    summary.skippedIds.push(id);
    summary.skippedByReason[reason] = (summary.skippedByReason[reason] || 0) + 1;
  };

  const pool = await createPool();

  try {
    for (const post of targets) {
      try {
        const [rows] = await pool.execute(
          `SELECT ${FIELDS.join(', ')} FROM posts WHERE id = ?`,
          [post.id]
        );

        if (!rows.length) {
          skip('missing-row', post.id);
          continue;
        }

        const current = rows[0];

        if (rowsMatch(current, post)) {
          skip('already-matches-backup', post.id);
          continue;
        }

        if (!opts.force) {
          const snapshot = applied.get(post.id);

          if (!snapshot) {
            skip('unverified-assignment-state', post.id);
            continue;
          }

          const departmentMatches = sameValue(
            current.amakuru_department,
            snapshot.department
          );
          const statusMatches = normalizeStatus(current.status)
            === normalizeStatus(snapshot.status);

          if (!departmentMatches || !statusMatches) {
            skip('modified-after-assignment', post.id);
            continue;
          }
        }

        const [result] = await pool.execute(
          `UPDATE posts
           SET amakuru_department = ?,
               status = ?,
               approved_by = ?,
               approved_at = ?,
               published_at = ?,
               rejection_reason = ?
           WHERE id = ?
             AND amakuru_department <=> ?
             AND status <=> ?
             AND approved_by <=> ?
             AND approved_at <=> ?
             AND published_at <=> ?
             AND rejection_reason <=> ?`,
          [
            post.amakuru_department,
            post.status,
            post.approved_by,
            post.approved_at,
            post.published_at,
            post.rejection_reason,
            post.id,
            current.amakuru_department,
            current.status,
            current.approved_by,
            current.approved_at,
            current.published_at,
            current.rejection_reason,
          ]
        );

        if (result.affectedRows >= 1) {
          summary.restored += 1;
        } else {
          skip('changed-during-rollback', post.id);
        }
      } catch (error) {
        summary.failed += 1;
        summary.failures.push({ id: post.id, error: error.message });
      }
    }
  } finally {
    await pool.end();
  }

  summary.finishedAt = nowIso();

  ensureDir(REPORT_DIR);
  const reportFile = uniquePath(
    path.join(REPORT_DIR, `department-rollback-${fileTimestamp()}.json`)
  );
  writeJsonAtomic(reportFile, summary);

  console.log(JSON.stringify({ ...summary, reportFile }, null, 2));

  if (summary.failed > 0) {
    process.exitCode = 1;
  }
}

main().catch((error) => {
  console.error('Fatal error:', error.message);
  process.exitCode = 1;
});
