'use strict';

const fs = require('fs');
const path = require('path');
const dotenv = require('dotenv');

const ROOT = path.resolve(__dirname, '..');
dotenv.config({ path: path.join(ROOT, '.env') });

const dbModule = require(path.join(ROOT, 'database', 'db'));

async function createPool() {
  if (typeof dbModule.createDatabasePool === 'function') {
    return dbModule.createDatabasePool();
  }

  throw new Error(
    'database/db.js does not export createDatabasePool. Add "createDatabasePool," to module.exports in database/db.js, then retry. Refusing to call init() because it may run schema migrations.'
  );
}

const BACKUP_DIR = path.join(ROOT, 'migrations', 'backups');
const STATE_DIR = path.join(ROOT, 'migrations', 'state');
const REPORT_DIR = path.join(ROOT, 'migrations', 'reports');
const MAP_FILE = path.join(STATE_DIR, 'cloudinary-r2-map.json');
const APPLIED_FILE = path.join(STATE_DIR, 'cloudinary-r2-applied.jsonl');
const DEFAULT_R2_PUBLIC_URL = 'https://media.rubavutoday.com';
const R2_PUBLIC_URL = String(process.env.R2_PUBLIC_URL || DEFAULT_R2_PUBLIC_URL).replace(/\/+$/, '');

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

function latestBackup() {
  if (!fs.existsSync(BACKUP_DIR)) {
    return null;
  }

  const files = fs
    .readdirSync(BACKUP_DIR)
    .filter((name) => name.endsWith('.json'))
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
    map: null,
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
    } else if (arg.startsWith('--map=')) {
      opts.map = String(arg.split('=')[1] || '').trim();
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
  console.log(`Rollback a Cloudinary to R2 migration using a backup file

Usage:
  node scripts/rollbackCloudinaryMigration.js [options]

Modes:
  (default)            Dry run. Shows what would be restored.
  --execute            Restore database values from the backup. Requires --confirm.

Options:
  --confirm            Explicitly confirm the rollback.
  --backup=PATH        Backup file (default: latest in migrations/backups)
  --map=PATH           Migration map (default: migrations/state/cloudinary-r2-map.json)
  --applied=PATH       Applied-post log (default: migrations/state/cloudinary-r2-applied.jsonl)
  --only-ids=1,2,3     Restore only these post IDs
  --force              Bypass migration-state checks (row must still be unchanged since read)
  --help               Show this help
`);
}

function containsR2(value) {
  if (typeof value !== 'string' || !value) {
    return false;
  }

  if (value.includes(R2_PUBLIC_URL)) {
    return true;
  }

  return value.includes('media.rubavutoday.com');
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

    for (const field of ['image', 'images', 'content_blocks']) {
      if (!Object.prototype.hasOwnProperty.call(post, field)) {
        throw new Error(`Backup post ${post.id} is missing field "${field}"`);
      }
    }
  }
}

function loadKnownR2Urls(file) {
  if (!fs.existsSync(file)) {
    return null;
  }

  const payload = JSON.parse(fs.readFileSync(file, 'utf8'));
  const entries = payload && payload.entries ? payload.entries : {};
  const urls = new Set();

  for (const entry of Object.values(entries)) {
    if (entry && typeof entry.r2Url === 'string' && entry.r2Url) {
      urls.add(entry.r2Url);
    }
  }

  return urls;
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
    } catch {
      /* ignore malformed log lines; the optimistic update still protects the row */
    }
  }

  return snapshots;
}

function sameDbValue(left, right) {
  return (left === undefined ? null : left) === (right === undefined ? null : right);
}

function rowsMatch(left, right) {
  return (
    sameDbValue(left.image, right.image) &&
    sameDbValue(left.images, right.images) &&
    sameDbValue(left.content_blocks, right.content_blocks)
  );
}

function extractR2Urls(value) {
  if (typeof value !== 'string' || !value) {
    return [];
  }

  const matches = value.match(/https?:\/\/[^\s"'<>\\]+/gi) || [];
  const urls = [];

  for (const match of matches) {
    const url = match.replace(/[),.;]+$/, '');

    if (url.includes(R2_PUBLIC_URL) || url.includes('media.rubavutoday.com')) {
      urls.push(url);
    }
  }

  return urls;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.help) {
    printHelp();
    return;
  }

  const backupFile = opts.backup || latestBackup();

  if (!backupFile) {
    throw new Error('No backup file found. Pass --backup=PATH.');
  }

  if (!fs.existsSync(backupFile)) {
    throw new Error(`Backup file not found: ${backupFile}`);
  }

  const payload = JSON.parse(fs.readFileSync(backupFile, 'utf8'));
  validateBackup(payload, backupFile);

  const onlyIds = opts.onlyIds && opts.onlyIds.length
    ? new Set(opts.onlyIds)
    : null;

  const targets = onlyIds
    ? payload.posts.filter((post) => onlyIds.has(post.id))
    : payload.posts;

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

  console.log(
    JSON.stringify(
      {
        mode: summary.mode,
        backup: summary.backup,
        targetCount: summary.targetCount,
        sampleIds: targets.slice(0, 10).map((post) => post.id),
      },
      null,
      2
    )
  );

  if (!opts.execute) {
    console.log('Dry run only. No database changes were made.');
    return;
  }

  const knownR2Urls = loadKnownR2Urls(opts.map || MAP_FILE);
  const appliedSnapshots = loadAppliedSnapshots(opts.applied || APPLIED_FILE);

  if (!opts.force && !knownR2Urls) {
    console.warn(
      'Warning: migration map not found. Posts without an applied snapshot will be skipped. Use --force only if you accept that risk.'
    );
  }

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
          'SELECT image, images, content_blocks FROM posts WHERE id = ?',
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
          if (
            !containsR2(current.image) &&
            !containsR2(current.images) &&
            !containsR2(current.content_blocks)
          ) {
            skip('not-migrated', post.id);
            continue;
          }

          const snapshot = appliedSnapshots.get(post.id);

          if (snapshot) {
            if (!rowsMatch(current, snapshot)) {
              skip('modified-after-migration', post.id);
              continue;
            }
          } else {
            const currentR2Urls = [
              ...extractR2Urls(current.image),
              ...extractR2Urls(current.images),
              ...extractR2Urls(current.content_blocks),
            ];

            if (
              !knownR2Urls ||
              currentR2Urls.some((url) => !knownR2Urls.has(url))
            ) {
              skip('unverified-migration-state', post.id);
              continue;
            }
          }
        }

        const [result] = await pool.execute(
          `UPDATE posts
           SET image = ?, images = ?, content_blocks = ?
           WHERE id = ?
             AND image <=> ?
             AND images <=> ?
             AND content_blocks <=> ?`,
          [
            post.image,
            post.images,
            post.content_blocks,
            post.id,
            current.image,
            current.images,
            current.content_blocks,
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
    path.join(REPORT_DIR, `rollback-${fileTimestamp()}.json`)
  );
  writeJsonAtomic(reportFile, summary);

  console.log(JSON.stringify({ ...summary, reportFile }, null, 2));
}

main().catch((error) => {
  console.error('Fatal error:', error.message);
  process.exitCode = 1;
});
