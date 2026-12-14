'use strict';

const fs = require('fs');
const path = require('path');
const https = require('https');
const http = require('http');
const crypto = require('crypto');
const { URL } = require('url');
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

const CLOUDINARY_HOST = 'res.cloudinary.com';
const CLOUDINARY_CLOUD = String(process.env.CLOUDINARY_CLOUD_NAME || 'zyxt9llj').trim();
const CLOUDINARY_PATH_PREFIX = `/${CLOUDINARY_CLOUD}/`;
const DEFAULT_R2_PUBLIC_URL = 'https://media.rubavutoday.com';
const R2_PUBLIC_URL = String(process.env.R2_PUBLIC_URL || DEFAULT_R2_PUBLIC_URL).replace(/\/+$/, '');
const R2_PUBLIC_HOST = (() => {
  try {
    return new URL(R2_PUBLIC_URL).host.toLowerCase();
  } catch {
    return 'media.rubavutoday.com';
  }
})();

const IMAGE_KEYS = new Set([
  'url',
  'src',
  'image',
  'imageUrl',
  'image_url',
  'imageURL',
  'imageSrc',
  'image_src',
  'img',
  'imgUrl',
  'photoUrl',
  'photo_url',
  'file',
  'fileUrl',
  'background',
  'backgroundImage',
  'background_image',
  'logo',
  'icon',
  'thumbnail',
  'thumbnailUrl',
  'thumbnail_url',
  'thumb',
  'poster',
  'posterUrl',
  'cover',
  'coverImage',
  'cover_image',
  'featuredImage',
  'featured_image',
  'avatar',
  'profileImage',
  'profile_image',
  'photo',
  'picture',
]);

const ALLOWED_MIME = new Map([
  ['image/jpeg', 'jpg'],
  ['image/png', 'png'],
  ['image/gif', 'gif'],
  ['image/webp', 'webp'],
  ['image/avif', 'avif'],
]);

const WORK_DIR = path.join(ROOT, 'migrations');
const BACKUP_DIR = path.join(WORK_DIR, 'backups');
const STATE_DIR = path.join(WORK_DIR, 'state');
const REPORT_DIR = path.join(WORK_DIR, 'reports');
const LOG_DIR = path.join(WORK_DIR, 'logs');
const MAP_FILE = path.join(STATE_DIR, 'cloudinary-r2-map.json');
const APPLIED_FILE = path.join(STATE_DIR, 'cloudinary-r2-applied.jsonl');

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

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, 'utf8'));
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

function recordAppliedPost(ctx, snapshot) {
  try {
    ensureDir(STATE_DIR);
    fs.appendFileSync(
      APPLIED_FILE,
      `${JSON.stringify({ ...snapshot, migratedAt: nowIso() })}\n`
    );
  } catch (error) {
    ctx.logger.warn('failed to record applied post snapshot', {
      postId: snapshot.id,
      error: error.message,
    });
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

function looksLikeHttpUrl(value) {
  return typeof value === 'string' && /^https?:\/\//i.test(value.trim());
}

function isCloudinaryImageUrl(value) {
  if (typeof value !== 'string') {
    return false;
  }

  const trimmed = value.trim();

  if (!/^https?:\/\//i.test(trimmed)) {
    return false;
  }

  let parsed;

  try {
    parsed = new URL(trimmed);
  } catch {
    return false;
  }

  if (parsed.host.toLowerCase() !== CLOUDINARY_HOST) {
    return false;
  }

  const pathname = parsed.pathname.toLowerCase();

  if (!pathname.startsWith(CLOUDINARY_PATH_PREFIX)) {
    return false;
  }

  if (pathname.includes('/video/upload/') || pathname.includes('/raw/upload/')) {
    return false;
  }

  if (pathname.includes('/image/upload/')) {
    return true;
  }

  return /\.(jpe?g|jfif|png|gif|webp|avif)$/i.test(pathname);
}

function isR2Url(value) {
  if (typeof value !== 'string') {
    return false;
  }

  const trimmed = value.trim();

  if (!/^https?:\/\//i.test(trimmed)) {
    return false;
  }

  if (trimmed.startsWith(`${R2_PUBLIC_URL}/`)) {
    return true;
  }

  try {
    return new URL(trimmed).host.toLowerCase() === R2_PUBLIC_HOST;
  } catch {
    return false;
  }
}

function looksLikeImageUrl(value) {
  if (!looksLikeHttpUrl(value)) {
    return false;
  }

  const trimmed = value.trim();

  try {
    const parsed = new URL(trimmed);
    const pathname = parsed.pathname.toLowerCase();
    return (
      pathname.includes('/image/upload/') ||
      /\.(jpe?g|jfif|png|gif|webp|avif)$/i.test(pathname)
    );
  } catch {
    return false;
  }
}

function sniffImageMime(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 12) {
    return null;
  }

  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return 'image/jpeg';
  }

  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    return 'image/png';
  }

  const header = buffer.toString('ascii', 0, 12);

  if (header.startsWith('GIF87a') || header.startsWith('GIF89a')) {
    return 'image/gif';
  }

  if (header.slice(0, 4) === 'RIFF' && header.slice(8, 12) === 'WEBP') {
    return 'image/webp';
  }

  if (header.slice(4, 8) === 'ftyp') {
    const brand = header.slice(8, 12);
    if (brand === 'avif' || brand === 'avis') {
      return 'image/avif';
    }
  }

  return null;
}

function resolveImageMime(contentType, buffer) {
  const sniffed = sniffImageMime(buffer);

  if (!sniffed || !ALLOWED_MIME.has(sniffed)) {
    return null;
  }

  const declared = String(contentType || '').split(';')[0].trim().toLowerCase();

  if (!declared) {
    return sniffed;
  }

  if (declared === 'text/html' || declared.startsWith('text/') || declared === 'application/json') {
    return null;
  }

  if (declared.startsWith('image/')) {
    const normalized = declared === 'image/jpg' ? 'image/jpeg' : declared;
    return ALLOWED_MIME.has(normalized) ? normalized : sniffed;
  }

  return sniffed;
}

function buildOriginalName(sourceUrl, mimeType) {
  const extension = ALLOWED_MIME.get(mimeType) || 'bin';
  const hash = crypto.createHash('sha256').update(sourceUrl).digest('hex').slice(0, 12);
  return `cloudinary-migrated-${hash}.${extension}`;
}

function parseRetryAfter(value) {
  if (!value) {
    return null;
  }

  const seconds = Number(value);

  if (Number.isFinite(seconds) && seconds >= 0) {
    return seconds * 1000;
  }

  const date = Date.parse(value);

  if (!Number.isNaN(date)) {
    return Math.max(0, date - Date.now());
  }

  return null;
}

function backoffDelay(attempt, error) {
  if (error && Number.isFinite(error.retryAfterMs)) {
    return Math.min(error.retryAfterMs, 60000);
  }

  const base = Math.min(500 * Math.pow(2, attempt - 1), 8000);
  return base + Math.floor(Math.random() * 250);
}

function httpRequest(url, options = {}) {
  const {
    method = 'GET',
    headers = {},
    timeoutMs = 30000,
    maxBytes = 25 * 1024 * 1024,
    redirects = 5,
    collectBody = true,
  } = options;

  return new Promise((resolve, reject) => {
    let parsed;

    try {
      parsed = new URL(url);
    } catch {
      return reject(new Error(`Invalid URL: ${url}`));
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return reject(new Error(`Unsupported protocol: ${parsed.protocol}`));
    }

    const client = parsed.protocol === 'http:' ? http : https;

    const req = client.request(
      parsed,
      {
        method,
        headers: {
          'User-Agent': 'RubavuTodayImageMigration/1.0',
          ...headers,
        },
      },
      (res) => {
        const status = res.statusCode || 0;

        if ([301, 302, 303, 307, 308].includes(status) && res.headers.location) {
          res.resume();

          if (redirects <= 0) {
            return reject(new Error('Too many redirects'));
          }

          let next;

          try {
            next = new URL(res.headers.location, parsed).toString();
          } catch {
            return reject(new Error('Invalid redirect location'));
          }

          return resolve(
            httpRequest(next, {
              ...options,
              redirects: redirects - 1,
            })
          );
        }

        const contentType = String(res.headers['content-type'] || '').toLowerCase();
        const result = {
          status,
          headers: res.headers,
          contentType,
          finalUrl: parsed.toString(),
          body: null,
        };

        if (!collectBody) {
          res.resume();
          res.on('end', () => resolve(result));
          res.on('error', reject);
          return;
        }

        const declaredLength = Number(res.headers['content-length'] || 0);

        if (declaredLength && declaredLength > maxBytes) {
          res.resume();
          return reject(new Error(`Content-Length ${declaredLength} exceeds ${maxBytes} bytes`));
        }

        const chunks = [];
        let total = 0;
        let failed = false;

        res.on('data', (chunk) => {
          if (failed) {
            return;
          }

          total += chunk.length;

          if (total > maxBytes) {
            failed = true;
            req.destroy(new Error(`Response exceeds ${maxBytes} bytes`));
            return;
          }

          chunks.push(chunk);
        });

        res.on('end', () => {
          if (failed) {
            return;
          }

          result.body = Buffer.concat(chunks);
          resolve(result);
        });

        res.on('error', reject);
      }
    );

    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`Request timed out after ${timeoutMs}ms`));
    });

    req.on('error', reject);
    req.end();
  });
}

function httpStatusError(result) {
  const error = new Error(`HTTP ${result.status}`);
  error.status = result.status;
  error.retryAfterMs = parseRetryAfter(result.headers && result.headers['retry-after']);
  return error;
}

async function verifyR2Url(url, ctx) {
  let lastError = null;

  for (let attempt = 1; attempt <= ctx.opts.retries; attempt += 1) {
    try {
      let result = await httpRequest(url, {
        method: 'HEAD',
        timeoutMs: ctx.opts.timeoutMs,
        collectBody: false,
        redirects: 5,
      });

      if ([400, 403, 405, 501].includes(result.status)) {
        result = await httpRequest(url, {
          method: 'GET',
          headers: { Range: 'bytes=0-1' },
          timeoutMs: ctx.opts.timeoutMs,
          maxBytes: 64 * 1024,
          collectBody: true,
          redirects: 5,
        });
      }

      if (result.status < 200 || result.status >= 300) {
        throw httpStatusError(result);
      }

      const contentType = String(result.contentType || '').split(';')[0].trim().toLowerCase();

      if (!contentType.startsWith('image/')) {
        throw new Error(`Unexpected content-type: ${contentType || 'none'}`);
      }

      return { status: result.status, contentType };
    } catch (error) {
      lastError = error;

      if (attempt < ctx.opts.retries) {
        await sleep(backoffDelay(attempt, error));
      }
    }
  }

  throw lastError || new Error('R2 URL verification failed');
}

function inspectValue(value, field, keyHint, result) {
  if (Array.isArray(value)) {
    for (const item of value) {
      inspectValue(item, field, keyHint, result);
    }
    return;
  }

  if (value && typeof value === 'object') {
    for (const [key, nested] of Object.entries(value)) {
      inspectValue(nested, field, key, result);
    }
    return;
  }

  if (typeof value !== 'string') {
    return;
  }

  const trimmed = value.trim();

  if (!trimmed) {
    return;
  }

  const keyAllowed = field === 'images' ? true : IMAGE_KEYS.has(keyHint);

  if (!keyAllowed) {
    return;
  }

  if (isCloudinaryImageUrl(trimmed)) {
    result.fieldRefs[field].push(trimmed);
    result.urlSet.add(trimmed);
    return;
  }

  if (isR2Url(trimmed)) {
    result.alreadyR2 += 1;
    return;
  }

  if (looksLikeImageUrl(trimmed)) {
    result.unsupportedCount += 1;

    if (result.unsupported.length < 200) {
      result.unsupported.push({
        field,
        key: keyHint || null,
        value: trimmed,
        reason: 'not a Cloudinary image URL',
      });
    }
  }
}

function inspectPost(row) {
  const result = {
    postId: row.id,
    fieldRefs: { image: [], images: [], content_blocks: [] },
    urlSet: new Set(),
    malformed: [],
    unsupported: [],
    unsupportedCount: 0,
    alreadyR2: 0,
  };

  if (typeof row.image === 'string' && row.image.trim()) {
    const value = row.image.trim();

    if (isCloudinaryImageUrl(value)) {
      result.fieldRefs.image.push(value);
      result.urlSet.add(value);
    } else if (isR2Url(value)) {
      result.alreadyR2 += 1;
    } else if (looksLikeImageUrl(value)) {
      result.unsupportedCount += 1;
      result.unsupported.push({
        field: 'image',
        key: null,
        value,
        reason: 'not a Cloudinary image URL',
      });
    }
  }

  if (typeof row.images === 'string' && row.images.trim()) {
    try {
      const parsed = JSON.parse(row.images);

      if (!Array.isArray(parsed)) {
        result.malformed.push({ field: 'images', error: 'expected a JSON array' });
      } else {
        inspectValue(parsed, 'images', null, result);
      }
    } catch (error) {
      result.malformed.push({ field: 'images', error: error.message });
    }
  }

  if (typeof row.content_blocks === 'string' && row.content_blocks.trim()) {
    try {
      const parsed = JSON.parse(row.content_blocks);
      inspectValue(parsed, 'content_blocks', null, result);
    } catch (error) {
      result.malformed.push({ field: 'content_blocks', error: error.message });
    }
  }

  return result;
}

function totalRefs(inspection) {
  return (
    inspection.fieldRefs.image.length +
    inspection.fieldRefs.images.length +
    inspection.fieldRefs.content_blocks.length
  );
}

function mapContentValue(node, keyHint, entries, counter) {
  if (Array.isArray(node)) {
    return node.map((item) => mapContentValue(item, keyHint, entries, counter));
  }

  if (node && typeof node === 'object') {
    const output = {};

    for (const [key, nested] of Object.entries(node)) {
      output[key] = mapContentValue(nested, key, entries, counter);
    }

    return output;
  }

  if (typeof node !== 'string' || !IMAGE_KEYS.has(keyHint)) {
    return node;
  }

  if (!isCloudinaryImageUrl(node)) {
    return node;
  }

  const entry = entries[node.trim()];

  if (entry && entry.r2Url) {
    counter.count += 1;
    return entry.r2Url;
  }

  return node;
}

function mapImagesValue(node, entries, counter) {
  if (Array.isArray(node)) {
    return node.map((item) => mapImagesValue(item, entries, counter));
  }

  if (node && typeof node === 'object') {
    const output = {};

    for (const [key, nested] of Object.entries(node)) {
      output[key] = mapImagesValue(nested, entries, counter);
    }

    return output;
  }

  if (typeof node !== 'string' || !isCloudinaryImageUrl(node)) {
    return node;
  }

  const entry = entries[node.trim()];

  if (entry && entry.r2Url) {
    counter.count += 1;
    return entry.r2Url;
  }

  return node;
}

function loadR2Service() {
  const modulePath = path.join(ROOT, 'services', 'r2Storage.js');

  if (!fs.existsSync(modulePath)) {
    throw new Error(
      'services/r2Storage.js was not found. Live migration requires the R2 service on the server.'
    );
  }

  const service = require(modulePath);

  if (typeof service.uploadToR2 !== 'function') {
    throw new Error('services/r2Storage.js does not export uploadToR2');
  }

  return service;
}

function validateR2Environment() {
  const required = [
    'R2_ACCOUNT_ID',
    'R2_ACCESS_KEY_ID',
    'R2_SECRET_ACCESS_KEY',
    'R2_BUCKET_NAME',
    'R2_ENDPOINT',
    'R2_PUBLIC_URL',
  ];

  const missing = required.filter((key) => !String(process.env[key] || '').trim());

  if (missing.length) {
    throw new Error(`Missing R2 environment variables: ${missing.join(', ')}`);
  }
}

function summarizeOptions(opts) {
  return {
    execute: opts.execute,
    confirm: opts.confirm,
    verify: opts.verify,
    backupOnly: opts.backupOnly,
    preflight: opts.preflight,
    batchSize: opts.batchSize,
    concurrency: opts.concurrency,
    retries: opts.retries,
    timeoutMs: opts.timeoutMs,
    maxBytes: opts.maxBytes,
    limit: opts.limit,
    postId: opts.postId,
    folder: opts.folder,
  };
}

function parseArgs(argv) {
  const opts = {
    execute: false,
    confirm: false,
    verify: false,
    backupOnly: false,
    preflight: false,
    help: false,
    batchSize: 10,
    concurrency: 3,
    retries: 3,
    timeoutMs: 30000,
    maxBytes: 25 * 1024 * 1024,
    limit: null,
    postId: null,
    folder: 'rubavu-today/posts',
  };

  for (const arg of argv) {
    if (arg === '--execute') {
      opts.execute = true;
    } else if (arg === '--confirm' || arg === '--yes') {
      opts.confirm = true;
    } else if (arg === '--verify') {
      opts.verify = true;
    } else if (arg === '--backup-only') {
      opts.backupOnly = true;
    } else if (arg === '--preflight') {
      opts.preflight = true;
    } else if (arg === '--help' || arg === '-h') {
      opts.help = true;
    } else if (arg.startsWith('--batch-size=')) {
      opts.batchSize = Number(arg.split('=')[1]);
    } else if (arg.startsWith('--concurrency=')) {
      opts.concurrency = Number(arg.split('=')[1]);
    } else if (arg.startsWith('--retries=')) {
      opts.retries = Number(arg.split('=')[1]);
    } else if (arg.startsWith('--timeout-ms=')) {
      opts.timeoutMs = Number(arg.split('=')[1]);
    } else if (arg.startsWith('--max-bytes=')) {
      opts.maxBytes = Number(arg.split('=')[1]);
    } else if (arg.startsWith('--limit=')) {
      opts.limit = Number(arg.split('=')[1]);
    } else if (arg.startsWith('--post-id=')) {
      opts.postId = Number(arg.split('=')[1]);
    } else if (arg.startsWith('--folder=')) {
      opts.folder = String(arg.split('=')[1] || '').trim() || opts.folder;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  if (!Number.isInteger(opts.batchSize) || opts.batchSize < 1) {
    throw new Error('--batch-size must be a positive integer');
  }

  if (!Number.isInteger(opts.concurrency) || opts.concurrency < 1) {
    throw new Error('--concurrency must be a positive integer');
  }

  if (!Number.isInteger(opts.retries) || opts.retries < 1 || opts.retries > 10) {
    throw new Error('--retries must be between 1 and 10');
  }

  if (!Number.isInteger(opts.timeoutMs) || opts.timeoutMs < 1000) {
    throw new Error('--timeout-ms must be at least 1000');
  }

  if (!Number.isInteger(opts.maxBytes) || opts.maxBytes < 1024) {
    throw new Error('--max-bytes must be at least 1024');
  }

  if (opts.limit !== null && (!Number.isInteger(opts.limit) || opts.limit < 1)) {
    throw new Error('--limit must be a positive integer');
  }

  if (opts.postId !== null && (!Number.isInteger(opts.postId) || opts.postId < 1)) {
    throw new Error('--post-id must be a positive integer');
  }

  const modes = [opts.execute, opts.verify, opts.backupOnly, opts.preflight].filter(Boolean);

  if (modes.length > 1) {
    throw new Error('Use only one of --execute, --verify, --backup-only, --preflight');
  }

  if (opts.execute && !opts.confirm) {
    throw new Error(
      'Refusing to run --execute without explicit confirmation. Re-run with --confirm.'
    );
  }

  return opts;
}

function printHelp() {
  console.log(`Cloudinary to Cloudflare R2 migration

Usage:
  node scripts/migrateCloudinaryToR2.js [options]

Modes:
  (default)        Dry run. Reads the database only.
  --backup-only    Create a timestamped backup of affected post fields.
  --execute        Upload images, verify R2 URLs, and update database rows.
                   Requires --confirm.
  --confirm        Explicitly confirm a live migration.
  --verify         Check every R2 URL referenced in the database and map.
  --preflight      Report whether R2 environment and module are available.

Options:
  --batch-size=N     Posts per batch (default 10)
  --concurrency=N    Parallel downloads/uploads (default 3)
  --retries=N        Attempts per image (default 3)
  --timeout-ms=N     Per-request timeout (default 30000)
  --max-bytes=N      Maximum image size (default 26214400)
  --limit=N          Inspect at most N posts
  --post-id=N        Inspect or migrate a single post
  --folder=PATH      R2 folder (default rubavu-today/posts)
  --help             Show this help
`);
}

function createLogger(mode) {
  let stream = null;
  let logFile = null;

  if (mode !== 'preflight') {
    ensureDir(LOG_DIR);
    logFile = uniquePath(path.join(LOG_DIR, `${mode}-${fileTimestamp()}.log`));
    stream = fs.createWriteStream(logFile, { flags: 'a' });
  }

  const write = (level, message, meta) => {
    const record = {
      timestamp: nowIso(),
      level,
      message,
      ...(meta && typeof meta === 'object' ? meta : {}),
    };

    if (stream) {
      stream.write(`${JSON.stringify(record)}\n`);
    }

    const printable = meta && typeof meta === 'object'
      ? `${message} ${JSON.stringify(meta)}`
      : message;

    if (level === 'error') {
      console.error(printable);
    } else if (level === 'warn') {
      console.warn(printable);
    } else {
      console.log(printable);
    }
  };

  return {
    info: (message, meta) => write('info', message, meta),
    warn: (message, meta) => write('warn', message, meta),
    error: (message, meta) => write('error', message, meta),
    logFile,
    close: () => {
      if (stream) {
        stream.end();
        stream = null;
      }
    },
  };
}

function createStats() {
  return {
    postsInspected: 0,
    postsWithCloudinary: 0,
    uniqueUrlSet: new Set(),
    refs: 0,
    alreadyR2: 0,
    malformedCount: 0,
    malformed: [],
    malformedRows: new Set(),
    unsupportedCount: 0,
    unsupported: [],
    uploaded: 0,
    reused: 0,
    failed: 0,
    failures: [],
    failedDownloads: 0,
    failedUploads: 0,
    failedVerifications: 0,
    postsUpdated: 0,
    postsSkipped: 0,
    postsUnchanged: 0,
    referencesUpdated: 0,
    remainingRefs: 0,
    failedDbUpdates: 0,
    verifyChecked: 0,
    verifyOk: 0,
    verifyFailed: 0,
    verifyFailures: [],
  };
}

function recordInspection(stats, inspection) {
  stats.postsInspected += 1;
  stats.refs += totalRefs(inspection);
  stats.alreadyR2 += inspection.alreadyR2;

  for (const url of inspection.urlSet) {
    stats.uniqueUrlSet.add(url);
  }

  if (inspection.urlSet.size > 0) {
    stats.postsWithCloudinary += 1;
  }

  if (inspection.malformed.length > 0) {
    stats.malformedCount += inspection.malformed.length;
    stats.malformedRows.add(inspection.postId);

    for (const item of inspection.malformed) {
      if (stats.malformed.length < 200) {
        stats.malformed.push({
          postId: inspection.postId,
          field: item.field,
          error: item.error,
        });
      }
    }
  }

  stats.unsupportedCount += inspection.unsupportedCount;

  for (const item of inspection.unsupported) {
    if (stats.unsupported.length < 200) {
      stats.unsupported.push({ postId: inspection.postId, ...item });
    }
  }
}

async function fetchBatch(pool, cursor, opts) {
  if (opts.postId) {
    const [rows] = await pool.execute(
      'SELECT id, image, images, content_blocks FROM posts WHERE id = ?',
      [opts.postId]
    );
    return rows;
  }

  const [rows] = await pool.execute(
    `SELECT id, image, images, content_blocks FROM posts WHERE id > ? ORDER BY id ASC LIMIT ${opts.batchSize}`,
    [cursor]
  );
  return rows;
}

async function runPool(items, limit, worker) {
  let index = 0;
  const results = new Array(items.length);
  const workers = Array.from(
    { length: Math.min(limit, items.length) },
    async () => {
      while (index < items.length) {
        const current = index;
        index += 1;

        try {
          results[current] = await worker(items[current], current);
        } catch (error) {
          results[current] = error;
        }
      }
    }
  );

  await Promise.all(workers);
  return results;
}

function loadMap(ctx) {
  if (!fs.existsSync(MAP_FILE)) {
    return {
      version: 1,
      cloudinaryHost: CLOUDINARY_HOST,
      cloudinaryCloud: CLOUDINARY_CLOUD,
      r2PublicUrl: ctx.r2PublicUrl,
      createdAt: nowIso(),
      updatedAt: nowIso(),
      entries: {},
    };
  }

  const map = readJson(MAP_FILE);

  if (!map || typeof map !== 'object' || !map.entries) {
    throw new Error('Migration map file is malformed. Move it aside and retry.');
  }

  if (map.cloudinaryCloud !== CLOUDINARY_CLOUD) {
    throw new Error('Migration map cloud name does not match CLOUDINARY_CLOUD_NAME.');
  }

  if (map.r2PublicUrl && map.r2PublicUrl !== ctx.r2PublicUrl) {
    throw new Error('Migration map R2_PUBLIC_URL does not match the current environment.');
  }

  return map;
}

function attachMapState(ctx) {
  const map = loadMap(ctx);
  ctx.map = map;
  ctx.entries = map.entries;
  ctx.dirty = false;
  ctx.saveTimer = null;
  ctx.saving = Promise.resolve();

  const flush = async () => {
    if (!ctx.dirty) {
      return ctx.saving;
    }

    ctx.dirty = false;
    map.updatedAt = nowIso();
    map.cloudinaryCloud = CLOUDINARY_CLOUD;
    map.cloudinaryHost = CLOUDINARY_HOST;
    map.r2PublicUrl = ctx.r2PublicUrl;

    ctx.saving = ctx.saving
      .catch(() => {})
      .then(() => writeJsonAtomic(MAP_FILE, map))
      .catch((error) => {
        ctx.logger.error('failed to save migration map', { error: error.message });
        throw error;
      });

    return ctx.saving;
  };

  const scheduleSave = () => {
    ctx.dirty = true;

    if (ctx.saveTimer) {
      return;
    }

    ctx.saveTimer = setTimeout(() => {
      ctx.saveTimer = null;
      flush().catch(() => {});
    }, 1000);
  };

  ctx.flush = async () => {
    if (ctx.saveTimer) {
      clearTimeout(ctx.saveTimer);
      ctx.saveTimer = null;
    }

    await flush();
  };

  ctx.scheduleSave = scheduleSave;
}

async function migrateOneUrl(url, ctx) {
  const entry =
    ctx.entries[url] ||
    (ctx.entries[url] = {
      status: 'pending',
      attempts: 0,
      createdAt: nowIso(),
    });

  if (entry.status === 'done' && entry.r2Url) {
    ctx.stats.reused += 1;
    return entry;
  }

  let lastError = null;
  let lastStage = 'download';

  for (let attempt = 1; attempt <= ctx.opts.retries; attempt += 1) {
    entry.attempts = (entry.attempts || 0) + 1;
    entry.updatedAt = nowIso();
    lastStage = 'download';

    try {
      const download = await httpRequest(url, {
        method: 'GET',
        headers: { Accept: 'image/avif,image/webp,image/*,*/*;q=0.8' },
        timeoutMs: ctx.opts.timeoutMs,
        maxBytes: ctx.opts.maxBytes,
        collectBody: true,
        redirects: 5,
      });

      if (download.status < 200 || download.status >= 300) {
        throw httpStatusError(download);
      }

      const mimeType = resolveImageMime(download.contentType, download.body);

      if (!mimeType) {
        throw new Error(
          `Invalid or unsupported image content${download.contentType ? ` (${download.contentType})` : ''}`
        );
      }

      lastStage = 'upload';
      const originalName = buildOriginalName(url, mimeType);
      const uploaded = await ctx.r2.uploadToR2(
        download.body,
        ctx.opts.folder,
        mimeType,
        originalName
      );

      const key = uploaded && (uploaded.key || uploaded.public_id);
      const r2Url =
        uploaded &&
        (uploaded.url ||
          uploaded.secure_url ||
          (key
            ? `${ctx.r2PublicUrl}/${String(key).replace(/^\/+/, '')}`
            : null));

      if (!key) {
        throw new Error('uploadToR2 returned no key');
      }

      if (!r2Url) {
        throw new Error('uploadToR2 returned no URL');
      }

      lastStage = 'verify';
      await verifyR2Url(r2Url, ctx);

      Object.assign(entry, {
        status: 'done',
        key,
        r2Url,
        mimeType,
        bytes: download.body.length,
        sha256: crypto.createHash('sha256').update(download.body).digest('hex'),
        sourceUrl: url,
        error: null,
        failedStage: null,
        updatedAt: nowIso(),
      });

      ctx.stats.uploaded += 1;
      ctx.scheduleSave();
      ctx.logger.info('uploaded image to R2', {
        sourceUrl: url,
        r2Url,
        bytes: download.body.length,
        mimeType,
      });

      return entry;
    } catch (error) {
      lastError = error;
      entry.status = 'pending';
      entry.error = error.message;
      entry.failedStage = lastStage;
      entry.updatedAt = nowIso();

      if (attempt < ctx.opts.retries) {
        const delay = backoffDelay(attempt, error);
        ctx.logger.warn('image attempt failed, retrying', {
          sourceUrl: url,
          attempt,
          stage: lastStage,
          delay,
          error: error.message,
        });
        await sleep(delay);
      }
    }
  }

  entry.status = 'failed';
  entry.updatedAt = nowIso();
  ctx.stats.failed += 1;

  if (lastError && lastError.status === 429) {
    ctx.logger.warn('cloudinary rate limit encountered', { sourceUrl: url });
  }

  if (entry.failedStage === 'download') {
    ctx.stats.failedDownloads += 1;
  } else if (entry.failedStage === 'upload') {
    ctx.stats.failedUploads += 1;
  } else {
    ctx.stats.failedVerifications += 1;
  }

  ctx.stats.failures.push({
    sourceUrl: url,
    stage: entry.failedStage,
    error: lastError ? lastError.message : 'unknown error',
  });

  ctx.scheduleSave();
  ctx.logger.error('failed to migrate image', {
    sourceUrl: url,
    stage: entry.failedStage,
    error: lastError ? lastError.message : 'unknown error',
  });

  return entry;
}

async function updatePost(pool, inspection, ctx) {
  const row = inspection.row;
  const expected = totalRefs(inspection);

  if (expected === 0) {
    return;
  }

  const unresolved = [...inspection.urlSet].filter((url) => {
    const entry = ctx.entries[url];
    return !entry || entry.status !== 'done' || !entry.r2Url;
  });

  if (unresolved.length > 0) {
    ctx.stats.postsSkipped += 1;
    ctx.stats.remainingRefs += expected;
    ctx.logger.warn('post left unchanged because images are not ready', {
      postId: row.id,
      unresolved: unresolved.slice(0, 10),
    });
    return;
  }

  const counter = { count: 0 };
  let newImage = row.image;

  if (typeof row.image === 'string' && isCloudinaryImageUrl(row.image)) {
    const entry = ctx.entries[row.image.trim()];

    if (entry && entry.r2Url) {
      newImage = entry.r2Url;
      counter.count += 1;
    }
  }

  let newImages = row.images;

  if (inspection.fieldRefs.images.length > 0) {
    try {
      const parsed = JSON.parse(row.images);
      newImages = JSON.stringify(mapImagesValue(parsed, ctx.entries, counter));
    } catch (error) {
      ctx.logger.warn('images JSON parse failed, leaving column unchanged', {
        postId: row.id,
        error: error.message,
      });
      newImages = row.images;
    }
  }

  let newBlocks = row.content_blocks;

  if (inspection.fieldRefs.content_blocks.length > 0) {
    try {
      const parsed = JSON.parse(row.content_blocks);
      newBlocks = JSON.stringify(mapContentValue(parsed, null, ctx.entries, counter));
    } catch (error) {
      ctx.logger.warn('content_blocks JSON parse failed, leaving column unchanged', {
        postId: row.id,
        error: error.message,
      });
      newBlocks = row.content_blocks;
    }
  }

  if (counter.count !== expected) {
    ctx.stats.postsSkipped += 1;
    ctx.stats.remainingRefs += expected;
    ctx.logger.error('post left unchanged because replacement count does not match', {
      postId: row.id,
      expected,
      replaced: counter.count,
    });
    return;
  }

  if (
    newImage === row.image &&
    newImages === row.images &&
    newBlocks === row.content_blocks
  ) {
    ctx.stats.postsUnchanged += 1;
    return;
  }

  try {
    const [result] = await pool.execute(
      `UPDATE posts
       SET image = ?, images = ?, content_blocks = ?
       WHERE id = ?
         AND image <=> ?
         AND images <=> ?
         AND content_blocks <=> ?`,
      [
        newImage,
        newImages,
        newBlocks,
        row.id,
        row.image,
        row.images,
        row.content_blocks,
      ]
    );

    if (result.affectedRows === 1) {
      recordAppliedPost(ctx, {
        id: row.id,
        image: newImage,
        images: newImages,
        content_blocks: newBlocks,
        referencesReplaced: counter.count,
      });
      ctx.stats.postsUpdated += 1;
      ctx.stats.referencesUpdated += counter.count;
      ctx.logger.info('post updated', {
        postId: row.id,
        referencesReplaced: counter.count,
      });
    } else {
      ctx.stats.failedDbUpdates += 1;
      ctx.stats.postsSkipped += 1;
      ctx.stats.remainingRefs += expected;
      ctx.logger.error('post update skipped because the row changed since it was read', {
        postId: row.id,
        affectedRows: result.affectedRows,
      });
    }
  } catch (error) {
    ctx.stats.failedDbUpdates += 1;
    ctx.stats.postsSkipped += 1;
    ctx.stats.remainingRefs += expected;
    ctx.logger.error('post update failed', {
      postId: row.id,
      error: error.message,
    });
  }
}

async function runMigration(pool, ctx) {
  let cursor = 0;
  let inspected = 0;

  while (true) {
    if (ctx.opts.limit !== null && inspected >= ctx.opts.limit) {
      break;
    }

    const batch = await fetchBatch(pool, cursor, ctx.opts);

    if (!batch.length) {
      break;
    }

    const inspections = [];
    const batchUrls = new Set();

    for (const row of batch) {
      if (ctx.opts.limit !== null && inspected >= ctx.opts.limit) {
        break;
      }

      const inspection = inspectPost(row);
      inspection.row = row;
      inspections.push(inspection);
      inspected += 1;
      cursor = row.id;
      recordInspection(ctx.stats, inspection);

      for (const url of inspection.urlSet) {
        batchUrls.add(url);
      }
    }

    if (!inspections.length) {
      break;
    }

    if (ctx.opts.execute && batchUrls.size > 0) {
      let alreadyDone = 0;

      for (const url of batchUrls) {
        if (!ctx.entries[url]) {
          ctx.entries[url] = {
            status: 'pending',
            attempts: 0,
            createdAt: nowIso(),
          };
        } else if (ctx.entries[url].status === 'done' && ctx.entries[url].r2Url) {
          alreadyDone += 1;
        }
      }

      ctx.stats.reused += alreadyDone;

      const pending = [...batchUrls].filter((url) => {
        const entry = ctx.entries[url];
        return !(entry && entry.status === 'done' && entry.r2Url);
      });

      if (pending.length > 0) {
        await runPool(pending, ctx.opts.concurrency, (url) => migrateOneUrl(url, ctx));
        await ctx.flush();
      }

      for (const inspection of inspections) {
        await updatePost(pool, inspection, ctx);
      }

      await ctx.flush();
    }

    ctx.logger.info('batch processed', {
      postsInBatch: inspections.length,
      urlsInBatch: batchUrls.size,
      cursor,
      mode: ctx.opts.execute ? 'execute' : 'dry-run',
    });

    if (ctx.opts.postId) {
      break;
    }

    if (batch.length < ctx.opts.batchSize) {
      break;
    }
  }

  ctx.stats.uniqueCloudinaryUrls = ctx.stats.uniqueUrlSet.size;
  ctx.stats.duplicateReferences = Math.max(
    0,
    ctx.stats.refs - ctx.stats.uniqueUrlSet.size
  );

  if (ctx.opts.execute) {
    ctx.stats.remainingCloudinaryReferences = ctx.stats.remainingRefs;
    ctx.stats.r2References = ctx.stats.alreadyR2 + ctx.stats.referencesUpdated;
  } else {
    ctx.stats.remainingCloudinaryReferences = ctx.stats.refs;
    ctx.stats.r2References = ctx.stats.alreadyR2;
  }
}

function collectR2FromNode(node, keyHint, field, set) {
  if (Array.isArray(node)) {
    for (const item of node) {
      collectR2FromNode(item, keyHint, field, set);
    }
    return;
  }

  if (node && typeof node === 'object') {
    for (const [key, nested] of Object.entries(node)) {
      collectR2FromNode(nested, key, field, set);
    }
    return;
  }

  if (typeof node !== 'string' || !isR2Url(node)) {
    return;
  }

  if (field === 'images' || IMAGE_KEYS.has(keyHint)) {
    set.add(node.trim());
  }
}

async function runVerify(pool, ctx) {
  let cursor = 0;
  const r2Urls = new Set();

  while (true) {
    if (ctx.opts.limit !== null && cursor !== 0 && ctx.stats.postsInspected >= ctx.opts.limit) {
      break;
    }

    const batch = await fetchBatch(pool, cursor, ctx.opts);

    if (!batch.length) {
      break;
    }

    for (const row of batch) {
      const inspection = inspectPost(row);
      recordInspection(ctx.stats, inspection);

      if (typeof row.image === 'string' && isR2Url(row.image)) {
        r2Urls.add(row.image.trim());
      }

      if (typeof row.images === 'string' && row.images.trim()) {
        try {
          collectR2FromNode(JSON.parse(row.images), null, 'images', r2Urls);
        } catch { }
      }

      if (typeof row.content_blocks === 'string' && row.content_blocks.trim()) {
        try {
          collectR2FromNode(JSON.parse(row.content_blocks), null, 'content_blocks', r2Urls);
        } catch { }
      }

      cursor = row.id;
    }

    if (ctx.opts.postId || batch.length < ctx.opts.batchSize) {
      break;
    }
  }

  for (const entry of Object.values(ctx.entries)) {
    if (entry && entry.status === 'done' && entry.r2Url) {
      r2Urls.add(entry.r2Url);
    }
  }

  const urls = [...r2Urls];
  ctx.logger.info('verifying R2 URLs', { count: urls.length });

  await runPool(urls, ctx.opts.concurrency, async (url) => {
    ctx.stats.verifyChecked += 1;

    try {
      const result = await verifyR2Url(url, ctx);
      ctx.stats.verifyOk += 1;
      ctx.logger.info('R2 URL verified', {
        url,
        status: result.status,
        contentType: result.contentType,
      });
    } catch (error) {
      ctx.stats.verifyFailed += 1;
      ctx.stats.verifyFailures.push({ url, error: error.message });
      ctx.logger.error('R2 URL verification failed', { url, error: error.message });
    }
  });

  ctx.stats.remainingCloudinaryReferences = ctx.stats.refs;
  ctx.stats.r2References = urls.length;
  ctx.stats.uniqueCloudinaryUrls = ctx.stats.uniqueUrlSet.size;
  ctx.stats.duplicateReferences = Math.max(
    0,
    ctx.stats.refs - ctx.stats.uniqueUrlSet.size
  );
}

async function createBackup(pool, ctx) {
  ensureDir(BACKUP_DIR);
  const file = uniquePath(
    path.join(BACKUP_DIR, `posts-image-fields-${fileTimestamp()}.json`)
  );
  const posts = [];
  const like = `%${CLOUDINARY_HOST}%`;
  const pageSize = 100;
  let cursor = 0;

  while (true) {
    const [rows] = await pool.execute(
      `SELECT id, image, images, content_blocks
       FROM posts
       WHERE (image LIKE ? OR images LIKE ? OR content_blocks LIKE ?)
         AND id > ?
       ORDER BY id ASC
       LIMIT ${pageSize}`,
      [like, like, like, cursor]
    );

    if (!rows.length) {
      break;
    }

    for (const row of rows) {
      posts.push({
        id: row.id,
        image: row.image,
        images: row.images,
        content_blocks: row.content_blocks,
      });
      cursor = row.id;
    }

    if (rows.length < pageSize) {
      break;
    }
  }

  const payload = {
    version: 1,
    createdAt: nowIso(),
    database: String(process.env.DB_NAME || 'defaultdb').trim(),
    cloudinaryHost: CLOUDINARY_HOST,
    cloudinaryCloud: CLOUDINARY_CLOUD,
    r2PublicUrl: ctx.r2PublicUrl,
    folder: ctx.opts.folder,
    count: posts.length,
    posts,
  };

  writeJsonAtomic(file, payload);

  const check = readJson(file);

  if (check.count !== posts.length) {
    throw new Error('Backup verification failed: record count mismatch');
  }

  ctx.logger.info('database backup created', { file, count: posts.length });
  return { file, count: posts.length };
}

function buildReport(ctx, mode, startedAt, extra) {
  const stats = ctx.stats;
  const finishedAt = Date.now();

  return {
    mode,
    startedAt: new Date(startedAt).toISOString(),
    finishedAt: nowIso(),
    durationMs: finishedAt - startedAt,
    cloudinary: {
      host: CLOUDINARY_HOST,
      cloud: CLOUDINARY_CLOUD,
    },
    r2: {
      publicUrl: ctx.r2PublicUrl,
      folder: ctx.opts.folder,
    },
    options: summarizeOptions(ctx.opts),
    totals: {
      postsInspected: stats.postsInspected,
      postsWithCloudinary: stats.postsWithCloudinary,
      uniqueCloudinaryUrls: stats.uniqueUrlSet.size,
      cloudinaryReferences: stats.refs,
      duplicateReferencesReused: Math.max(0, stats.refs - stats.uniqueUrlSet.size),
      malformedJsonFields: stats.malformedCount,
      malformedPosts: stats.malformedRows.size,
      unsupportedUrls: stats.unsupportedCount,
      alreadyR2References: stats.alreadyR2,
      imagesUploadedToR2: stats.uploaded,
      imagesReusedFromMap: stats.reused,
      failedImages: stats.failed,
      failedDownloads: stats.failedDownloads,
      failedUploads: stats.failedUploads,
      failedVerifications: stats.failedVerifications,
      postsUpdated: stats.postsUpdated,
      postsSkipped: stats.postsSkipped,
      postsUnchanged: stats.postsUnchanged,
      referencesUpdated: stats.referencesUpdated,
      failedDatabaseUpdates: stats.failedDbUpdates,
      remainingCloudinaryReferences:
        stats.remainingCloudinaryReferences === undefined
          ? stats.refs
          : stats.remainingCloudinaryReferences,
      r2References:
        stats.r2References === undefined ? stats.alreadyR2 : stats.r2References,
      r2UrlsVerified: stats.verifyChecked,
      r2UrlsOk: stats.verifyOk,
      r2UrlsFailed: stats.verifyFailed,
    },
    malformed: stats.malformed,
    unsupported: stats.unsupported,
    failures: stats.failures,
    verificationFailures: stats.verifyFailures,
    ...(extra || {}),
  };
}

function preflight() {
  const required = [
    'R2_ACCOUNT_ID',
    'R2_ACCESS_KEY_ID',
    'R2_SECRET_ACCESS_KEY',
    'R2_BUCKET_NAME',
    'R2_ENDPOINT',
    'R2_PUBLIC_URL',
  ];

  const r2Env = {};

  for (const key of required) {
    r2Env[key] = String(process.env[key] || '').trim() ? 'present' : 'missing';
  }

  const modulePath = path.join(ROOT, 'services', 'r2Storage.js');
  let r2Module = { found: false };

  if (fs.existsSync(modulePath)) {
    try {
      const service = require(modulePath);
      r2Module = {
        found: true,
        uploadToR2: typeof service.uploadToR2 === 'function',
        deleteFromR2: typeof service.deleteFromR2 === 'function',
      };
    } catch (error) {
      r2Module = { found: true, error: error.message };
    }
  }

  const result = {
    r2Environment: r2Env,
    r2PublicUrlConfigured: Boolean(String(process.env.R2_PUBLIC_URL || '').trim()),
    r2PublicUrl: R2_PUBLIC_URL,
    r2Module,
    database: {
      hostConfigured: Boolean(String(process.env.DB_HOST || '').trim()),
      portConfigured: Boolean(String(process.env.DB_PORT || '').trim()),
      userConfigured: Boolean(String(process.env.DB_USER || '').trim()),
      passwordConfigured: Boolean(String(process.env.DB_PASSWORD || '').trim()),
      nameConfigured: Boolean(String(process.env.DB_NAME || '').trim()),
      sslCaConfigured:
        fs.existsSync(process.env.DB_SSL_CA_FILE || '/etc/secrets/aiven-ca.pem') ||
        Boolean(String(process.env.DB_SSL_CA || '').trim()),
    },
    cloudinary: {
      host: CLOUDINARY_HOST,
      cloud: CLOUDINARY_CLOUD,
    },
  };

  console.log(JSON.stringify(result, null, 2));
  return result;
}

async function main() {
  const startedAt = Date.now();
  const opts = parseArgs(process.argv.slice(2));

  if (opts.help) {
    printHelp();
    return;
  }

  const mode = opts.execute
    ? 'execute'
    : opts.verify
      ? 'verify'
      : opts.backupOnly
        ? 'backup'
        : opts.preflight
          ? 'preflight'
          : 'dry-run';

  if (opts.preflight) {
    preflight();
    return;
  }

  const logger = createLogger(mode);
  const ctx = {
    opts,
    logger,
    stats: createStats(),
    r2: null,
    r2PublicUrl: R2_PUBLIC_URL,
    entries: {},
  };

  let pool = null;
  let report = null;
  let backup = null;

  try {
    if (opts.execute) {
      validateR2Environment();
      ctx.r2 = loadR2Service();
      logger.warn('live migration confirmed', {
        folder: opts.folder,
        backupRequired: true,
      });
    }

    if (opts.execute || opts.verify) {
      attachMapState(ctx);
    }

    pool = await createPool();
    logger.info('database connection established', {
      database: String(process.env.DB_NAME || 'defaultdb').trim(),
      mode,
    });

    if (opts.verify) {
      await runVerify(pool, ctx);
    } else if (opts.backupOnly) {
      backup = await createBackup(pool, ctx);
    } else if (opts.execute) {
      backup = await createBackup(pool, ctx);
      await runMigration(pool, ctx);
    } else {
      await runMigration(pool, ctx);
    }

    report = buildReport(ctx, mode, startedAt, {
      backup: backup || null,
      mapFile: MAP_FILE,
      logFile: logger.logFile,
    });
  } catch (error) {
    logger.error('migration run failed', { error: error.message });
    report = buildReport(ctx, mode, startedAt, {
      backup: backup || null,
      mapFile: MAP_FILE,
      logFile: logger.logFile,
      error: error.message,
    });
    process.exitCode = 1;
  } finally {
    try {
      if (ctx.flush) {
        await ctx.flush();
      }
    } catch { }

    if (pool) {
      try {
        await pool.end();
      } catch { }
    }

    if (report) {
      ensureDir(REPORT_DIR);
      const reportFile = uniquePath(
        path.join(REPORT_DIR, `${mode}-report-${fileTimestamp()}.json`)
      );
      writeJsonAtomic(reportFile, report);
      logger.info('report written', { file: reportFile });
      console.log(JSON.stringify(report.totals, null, 2));
    }

    logger.close();
  }
}

main().catch((error) => {
  console.error('Fatal error:', error.message);
  process.exitCode = 1;
});
