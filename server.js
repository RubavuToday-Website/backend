require('dotenv').config();

const express = require('express');
const cors = require('cors');
const compression = require('compression');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const multer = require('multer');
const cloudinary = require('./config/cloudinary');
const { Readable } = require('stream');
const https = require('https');

const { chatWithGemini, chatSirGPT, translateTexts } = require('./services/geminiService');

const {
  withCache,
  invalidateContentCaches,
  invalidateCategories,
  invalidateAdvertisements,
  invalidateRadioCaches,
} = require('./services/cache');
const {
  isAmakuruCategory,
  normalizeAmakuruDepartment,
  requiresAmakuruDepartmentOnUpdate,
} = require('./services/amakuruDepartments');
const { normalizeArticleLanguage } = require('./services/articleLanguage');

function articleLanguageOf(post) {
  return normalizeArticleLanguage(post?.language, 'rw');
}

function withArticleLanguage(url, language) {
  const parsed = new URL(url);
  parsed.searchParams.set('lang', articleLanguageOf({ language }));
  return parsed.toString();
}

function articleLanguageMetaTags(post, canonicalUrl) {
  const language = articleLanguageOf(post);
  const alternate = language === 'rw' ? 'en' : 'rw';
  return [
    `<link rel="alternate" hreflang="${language}" href="${escapeHtml(canonicalUrl)}" />`,
    `<link rel="alternate" hreflang="${alternate}" href="${escapeHtml(withArticleLanguage(canonicalUrl, alternate))}" />`,
    `<link rel="alternate" hreflang="x-default" href="${escapeHtml(withArticleLanguage(canonicalUrl, 'rw'))}" />`,
  ];
}

const {
  validatePostImageFiles,
  COMPRESS_IMAGE_URL,
  COUNT_MESSAGE,
  POST_MAX_IMAGES,
} = require('./services/imageValidation');

const { createPublicRateLimiter, getClientIp } = require('./middleware/rateLimiter');
const {
  getVisitorAnalytics,
  getAdminAnalytics,
  getPropertyId,
  hasAnalyticsCredentials,
} = require('./services/analytics');

const {
  getDailyTaskState,
  getMyWeeklyPerformance,
  getAdminWeeklyReport,
  getAdminDailyPerformance,
  getAdminPerformanceSummary,
} = require('./services/dailyTasks');

const {
  getPool,
  hashPassword,
  verifyPassword,
  init,
  closePool
} = require('./database/db');
const {
  PERMISSION_DEFINITIONS,
  DEFAULT_EMPLOYEE_PERMISSION_KEYS,
  normalizePermissionKey,
  buildPermissionMap,
  hasEmployeePermission,
  isPrivilegedRole,
  isPostOwner,
  normalizePostStatus,
  buildPostCapabilities,
  attachPostCapabilities,
} = require('./permissionRules');

const app = express();

const port = Number(process.env.PORT) || 5000;

/* =========================================================
   BASIC MIDDLEWARE
========================================================= */

app.disable('x-powered-by');

app.use(compression());

app.use(
  cors({
    origin: true,
    credentials: true
  })
);

app.use(
  express.json({
    limit: '5mb'
  })
);

app.use(
  express.urlencoded({
    extended: true,
    limit: '5mb'
  })
);

/* =========================================================
   REQUEST LOGGER
========================================================= */

app.use((req, res, next) => {
  const start = process.hrtime.bigint();

  const originalEnd = res.end;
  res.end = function end(...args) {
    const ns = Number(process.hrtime.bigint() - start);
    const ms = (ns / 1e6).toFixed(1);

    console.log(
      `[request] ${req.method} ${req.originalUrl} ${res.statusCode} ${ms}ms`
    );

    res.end = originalEnd;
    return res.end(...args);
  };

  next();
});

/* =========================================================
   PUBLIC CACHE SETTINGS
   Conservative TTLs so newly published articles never stay
   invisible for long. Writes invalidate these caches eagerly
   (see invalidateContentCaches) instead of waiting for TTL.
========================================================= */

const PUBLIC_CACHE_TTL = {
  postsList: Number(process.env.CACHE_TTL_POSTS_LIST || 30),
  postDetail: Number(process.env.CACHE_TTL_POST_DETAIL || 600),
  categories: Number(process.env.CACHE_TTL_CATEGORIES || 600),
  categoryDetail: Number(process.env.CACHE_TTL_CATEGORY_DETAIL || 300),
  advertisements: Number(process.env.CACHE_TTL_ADS || 120),
  radio: Number(process.env.CACHE_TTL_RADIO || 60),
  sitemap: Number(process.env.CACHE_TTL_SITEMAP || 300),
};

const PUBLIC_POST_DETAIL_FIELDS = `
  id, title, slug, category, language, description, summary, subtitle, excerpt,
  image, images, content_blocks, createdDate, published_at, youtube_url, youtube_urls,
  Author, author_profile_image, author_profile_image_url, tags, location,
  views, seo_title, seo_description, seo_keywords, status
`;

/* Lightweight per-instance guard for read-heavy public endpoints. */
const publicRateLimiter = createPublicRateLimiter();

/* Splat mount: every PUBLIC read route registered after this point is
   rate-limited. Authenticated dashboard routes are unaffected. */
app.use('/api/posts', publicRateLimiter);
app.use('/api/search', publicRateLimiter);
app.use('/api/categories', publicRateLimiter);
app.use('/api/advertisements', publicRateLimiter);
app.use('/api/radio', publicRateLimiter);

function setPublicCacheHeaders(res, { maxAge, sMaxAge, swr }) {
  const parts = ['public'];

  if (maxAge) parts.push(`max-age=${maxAge}`);
  if (sMaxAge) parts.push(`s-maxage=${sMaxAge}`);
  if (swr) parts.push(`stale-while-revalidate=${swr}`);

  res.set('Cache-Control', parts.join(', '));
}

/* =========================================================
   LOGIN RATE LIMITING (in-memory, per IP + email)
   Protects /api/auth/login against brute-force attempts.
   Sliding window: 8 failed attempts per 15 minutes.
========================================================= */

const loginAttempts = new Map();

function checkLoginRateLimit(ip, email) {
  const key = `${ip}|${String(email || '').toLowerCase()}`;
  const now = Date.now();
  const windowMs = 15 * 60 * 1000;
  const maxAttempts = 8;

  let entry = loginAttempts.get(key);

  if (!entry || now - entry.firstAt > windowMs) {
    entry = { firstAt: now, count: 0 };
    loginAttempts.set(key, entry);
  }

  if (entry.count >= maxAttempts) {
    return {
      blocked: true,
      retryAfterMs: entry.firstAt + windowMs - now,
    };
  }

  entry.count += 1;

  return { blocked: false };
}

function clearLoginRateLimit(ip, email) {
  const key = `${ip}|${String(email || '').toLowerCase()}`;
  loginAttempts.delete(key);
}

/* Map an authenticated user role to its database table name.
   Only whitelisted values are allowed (prevents SQL injection). */
function userTableForRole(roleType) {
  switch (String(roleType || '').trim()) {
    case 'admin':
      return 'admins';
    case 'chief_editor':
      return 'chief_editors';
    case 'employee':
      return 'employees';
    default:
      return null;
  }
}

async function loadEmployeePermissionMap(employeeId) {
  if (!employeeId) {
    return {};
  }

  const pool = getPool();

  const [rows] = await pool.query(
    `
      SELECT permission_key
      FROM employee_permissions
      WHERE employee_id = ?
        AND permission_key <> 'edit_own_pending_post'
    `,
    [employeeId]
  );

  return buildPermissionMap(rows);
}

async function ensureEmployeeDefaultPermissions(employeeId) {
  if (!employeeId) {
    return;
  }

  const pool = getPool();

  const permissionSet = new Set(
    DEFAULT_EMPLOYEE_PERMISSION_KEYS.map((value) => normalizePermissionKey(value))
  );

  if (!permissionSet.size) {
    return;
  }

  const [rows] = await pool.query(
    `
      SELECT permission_key
      FROM employee_permissions
      WHERE employee_id = ?
    `,
    [employeeId]
  );

  const current = new Set(
    (rows || []).map((row) => normalizePermissionKey(row.permission_key))
  );

  const missing = [...permissionSet].filter((key) => !current.has(key));

  if (!missing.length) {
    return;
  }

  await pool.execute(
    `
      INSERT INTO employee_permissions (employee_id, permission_key)
      VALUES ${missing.map(() => '(?, ?)').join(', ')}
      ON DUPLICATE KEY UPDATE permission_key = permission_key
    `,
    missing.flatMap((key) => [employeeId, key])
  );
}

async function getEmployeePermissionSummary(employeeId) {
  const permissionMap = await loadEmployeePermissionMap(employeeId);

  return PERMISSION_DEFINITIONS.map((permission) => ({
    ...permission,
    enabled: Boolean(permissionMap[permission.key]),
  }));
}

/* Publish the backend-authoritative action map alongside a post list so the
   dashboard only renders the actions the backend will actually accept. */
function withPostCapabilities(user, rows) {
  return attachPostCapabilities(user, rows);
}

/* =========================================================
   NICKNAME HELPERS

   `full_name` is the official name and stays controlled by the Admin
   Dashboard. `nickname` is an optional alias an employee may set for
   themselves; it is stored in its own column and never replaces the
   real name.
   ========================================================= */

const NICKNAME_MAX_LENGTH = 100;

/* Normalize an incoming nickname to either a trimmed string or null.
   Blank / whitespace-only values become null so the UI never renders
   empty parentheses such as "Name ()". */
function normalizeNickname(value) {
  if (value === undefined || value === null) {
    return null;
  }

  const trimmed = String(value).trim();

  if (!trimmed) {
    return null;
  }

  return trimmed.slice(0, NICKNAME_MAX_LENGTH);
}

/* Build the public byline for an author: the real name stays primary and
   the optional nickname is appended in parentheses.
     MBONYINSHUTI Claude (TPLAY WARAKAYE)
     MBONYINSHUTI Claude
   A nickname identical to the real name is ignored to avoid noise. */
function buildAuthorDisplayName(fullName, nickname) {
  const name = String(fullName || '').trim();
  const alias = normalizeNickname(nickname);

  if (!alias) {
    return name;
  }

  if (!name) {
    return alias;
  }

  if (alias.toLowerCase() === name.toLowerCase()) {
    return name;
  }

  return `${name} (${alias})`;
}

/* =========================================================
   AI WEBSITE ASSISTANT � Google Gemini
========================================================= */

app.post('/api/ai/chat', async (req, res) => {
  const question = String(req.body?.question || '').trim();
  const history = Array.isArray(req.body?.history)
    ? req.body.history.slice(-8)
    : [];

  if (!question) {
    return res.status(400).json({ error: 'Question is required.' });
  }

  if (question.length > 1000) {
    return res.status(400).json({ error: 'Question is too long. Maximum 1000 characters.' });
  }

  if (!process.env.GEMINI_API_KEY) {
    return res.status(503).json({
      error: 'AI model is not configured.',
      code: 'AI_NOT_CONFIGURED'
    });
  }

  try {
    const result = await chatWithGemini({ question, history });
    return res.json(result);
  } catch (error) {
    console.error('[ai] Gemini request failed:', error.message || error);
    return res.status(502).json({
      error: 'Mbabarira, serivisi ya AI ntabwo iri kuboneka ubu. Ongera ugerageze nyuma.'
    });
  }
});

/* =========================================================
   TRANSLATION — Gemini-powered (public, rate limited)
========================================================= */

const TRANSLATE_SUPPORTED = ['rw', 'en', 'fr', 'sw'];
const TRANSLATE_MAX_ITEMS = 40;
const TRANSLATE_MAX_ITEM_LENGTH = 5000;
const translateBuckets = new Map();
const TRANSLATE_WINDOW_MS = 60 * 1000;
const TRANSLATE_MAX_PER_WINDOW = 120;

function translateRateLimited(req) {
  const ip = getClientIp(req);
  const now = Date.now();
  let entry = translateBuckets.get(ip);

  if (!entry || now - entry.windowStart >= TRANSLATE_WINDOW_MS) {
    entry = { windowStart: now, count: 0 };
    translateBuckets.set(ip, entry);
  }

  entry.count += 1;
  return entry.count > TRANSLATE_MAX_PER_WINDOW;
}

setInterval(() => {
  const now = Date.now();
  for (const [key, entry] of translateBuckets) {
    if (now - entry.windowStart >= TRANSLATE_WINDOW_MS) {
      translateBuckets.delete(key);
    }
  }
}, 5 * 60 * 1000).unref();

app.post('/api/translate', async (req, res) => {
  if (translateRateLimited(req)) {
    return res.status(429).json({ error: 'Too many translation requests. Please try again later.' });
  }

  const target = String(req.body?.target || '').trim().toLowerCase();
  const source = String(req.body?.source || 'rw').trim().toLowerCase();
  const rawTexts = Array.isArray(req.body?.texts)
    ? req.body.texts
    : typeof req.body?.text === 'string'
      ? [req.body.text]
      : [];

  if (!TRANSLATE_SUPPORTED.includes(target)) {
    return res.status(400).json({ error: 'Unsupported target language.' });
  }

  const texts = rawTexts.map((item) => String(item ?? ''));

  if (texts.length === 0) {
    return res.status(400).json({ error: 'No texts provided.' });
  }

  if (texts.length > TRANSLATE_MAX_ITEMS) {
    return res.status(400).json({ error: `Too many texts. Maximum ${TRANSLATE_MAX_ITEMS} per request.` });
  }

  if (texts.some((item) => item.length > TRANSLATE_MAX_ITEM_LENGTH)) {
    return res.status(400).json({ error: 'One or more texts are too long.' });
  }

  if (!process.env.GEMINI_API_KEY) {
    return res.status(503).json({
      error: 'Translation service is not configured.',
      code: 'AI_NOT_CONFIGURED'
    });
  }

  if (target === 'rw' || target === source) {
    return res.json({ translations: texts });
  }

  try {
    const translations = await translateTexts({ texts, target, source });
    return res.json({ translations });
  } catch (error) {
    console.error('[translate] Gemini request failed:', error.message || error);
    return res.status(502).json({ error: 'Translation failed. Please try again.' });
  }
});

/* =========================================================
   SIR GPT � GENERAL-PURPOSE AI (Gemini)
========================================================= */

app.post('/api/sir-gpt', async (req, res) => {
  try {
    const { message } = req.body;

    if (!message || !String(message).trim()) {
      return res.status(400).json({ error: 'Message is required' });
    }

    if (!process.env.GEMINI_API_KEY) {
      return res.status(503).json({
        error: 'AI model is not configured.',
        code: 'AI_NOT_CONFIGURED'
      });
    }

    const reply = await chatSirGPT(message);

    if (!reply) {
      return res.status(502).json({ error: 'AI returned an empty response' });
    }

    res.json({ reply });

  } catch (error) {
    console.error('[sir-gpt] Error:', error.message || error);
    res.status(500).json({ error: 'Failed to get response from Sir GPT' });
  }
});

/* =========================================================
   UPLOADS DIRECTORY
========================================================= */

const uploadsDir = path.resolve(
  __dirname,
  'uploads'
);

const profileUploadsDir = path.join(
  uploadsDir,
  'profiles'
);

try {
  if (!fs.existsSync(uploadsDir)) {
    fs.mkdirSync(uploadsDir, {
      recursive: true
    });

    console.log(
      `[uploads] Created directory: ${uploadsDir}`
    );
  } else {
    console.log(
      `[uploads] Directory exists: ${uploadsDir}`
    );
  }

  if (!fs.existsSync(profileUploadsDir)) {
    fs.mkdirSync(profileUploadsDir, {
      recursive: true
    });
  }
} catch (error) {
  console.error(
    '[uploads] Failed to create uploads directory:',
    error
  );

  process.exit(1);
}

/* =========================================================
   UPLOAD CACHE HEADERS
========================================================= */

app.use(
  '/uploads',
  (req, res, next) => {
    res.set(
      'Cache-Control',
      'public, max-age=604800, immutable'
    );

    next();
  }
);

/* =========================================================
   STATIC UPLOADS
========================================================= */

app.use(
  '/uploads',
  express.static(uploadsDir, {
    fallthrough: true,

    index: false,

    dotfiles: 'deny',

    etag: true,

    maxAge: '7d',

    setHeaders: (res) => {
      res.set(
        'Cache-Control',
        'public, max-age=604800, immutable'
      );
    }
  })
);

/* =========================================================
   PROFILE IMAGE FALLBACK
   Legacy accounts may still reference local profile pictures
   (e.g. /uploads/profiles/profile-14-....jpg) that no longer
   exist on disk � Render wipes the ephemeral filesystem on
   every deploy and uploads now go to Cloudinary. When the
   static middleware above cannot find the file, serve a
   neutral default avatar instead of falling through to the
   404 handler (which spammed the logs on every page load).
========================================================= */

const DEFAULT_PROFILE_AVATAR_SVG = [
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128">',
  '  <rect width="128" height="128" rx="64" fill="#e2e8f0"/>',
  '  <circle cx="64" cy="52" r="24" fill="#94a3b8"/>',
  '  <path d="M26 116c4-26 23-38 38-38s34 12 38 38z" fill="#94a3b8"/>',
  '</svg>',
].join('\n');

app.use(
  '/uploads/profiles',
  (req, res, next) => {
    /* A request reaching here means express.static could not
       serve the file (it fell through). Respond with a default
       avatar so broken legacy references resolve gracefully. */
    res.set({
      'Content-Type': 'image/svg+xml; charset=utf-8',
      'Cache-Control': 'public, max-age=86400',
    });

    return res.status(200).send(DEFAULT_PROFILE_AVATAR_SVG);
  }
);

/* =========================================================
   UPLOAD FILE TYPES
========================================================= */

const ALLOWED_IMAGE_MIME_TYPES = new Set([
  'image/jpeg',
  'image/jpg',
  'image/jfif',
  'image/png',
  'image/webp',
  'image/gif',
  'image/avif'
]);

const ALLOWED_IMAGE_EXTENSIONS = new Set([
  '.jpg',
  '.jpeg',
  '.jfif',
  '.png',
  '.webp',
  '.gif',
  '.avif'
]);

/* =========================================================
   MULTER STORAGE (Memory)
========================================================= */

const storage = multer.memoryStorage();

/* =========================================================
   IMAGE FILTER
========================================================= */

function imageFileFilter(req, file, cb) {
  const extension = path
    .extname(file.originalname || '')
    .toLowerCase();

  const mimeOk =
    ALLOWED_IMAGE_MIME_TYPES.has(
      file.mimetype
    );

  const extOk =
    ALLOWED_IMAGE_EXTENSIONS.has(
      extension
    );

  if (!mimeOk || !extOk) {
    return cb(
      new Error(
        'Only JPG, JPEG, JFIF, PNG, GIF, AVIF, and WEBP image files are allowed.'
      )
    );
  }

  cb(null, true);
}

/* =========================================================
   MULTER UPLOAD
========================================================= */

/* Every dashboard image upload (posts, profiles, ads, media library) is
   capped at the same size so the rule cannot be bypassed from any role. */
const IMAGE_UPLOAD_MAX_BYTES = 300 * 1024; // 300 KB
const IMAGE_UPLOAD_MAX_KB = IMAGE_UPLOAD_MAX_BYTES / 1024;

const upload = multer({
  storage,

  fileFilter: imageFileFilter,

  limits: {
    fileSize: IMAGE_UPLOAD_MAX_BYTES + 1,

    fieldSize: 5 * 1024 * 1024,

    files: 12
  }
});

const profileUpload = multer({
  storage: multer.memoryStorage(),
  fileFilter: imageFileFilter,
  limits: {
    fileSize: IMAGE_UPLOAD_MAX_BYTES + 1,
    files: 1
  }
});

/* =========================================================
   POST IMAGE UPLOAD (Admin / Chief Editor / Employee)
   ---------------------------------------------------------
   A post may carry at most 3 images and each image may be at
   most 300 KB. These limits are enforced here so they apply to
   every role and cannot be bypassed from the browser.
========================================================= */

const POST_IMAGE_MAX_BYTES = IMAGE_UPLOAD_MAX_BYTES;

const ARTICLE_TITLE_MAX_LENGTH = 119;

const ARTICLE_TITLE_MAX_MESSAGE =
  `Title must be ${ARTICLE_TITLE_MAX_LENGTH} characters or fewer.`;

const postUpload = multer({
  storage,
  fileFilter: imageFileFilter,
  limits: {
    /* busboy rejects a file the moment its size reaches `fileSize`, so we
       pass POST_IMAGE_MAX_BYTES + 1 to allow a file of exactly 300 KB and
       reject anything larger. validatePostImages() below is the exact,
       authoritative check. */
    fileSize: POST_IMAGE_MAX_BYTES + 1,
    /* `files` caps the combined total across every field, so a post can
       never carry more than POST_MAX_IMAGES images no matter how the
       browser splits them between `image` and `images`. */
    files: POST_MAX_IMAGES
  }
});

/* Wrap multer so upload failures return the same clear, post-specific
   validation messages the frontend shows instead of the generic
   "file too large" message from the global error handler. */
function postImageUpload(req, res, next) {
  postUpload.fields([
    { name: 'image', maxCount: 1 },
    { name: 'images', maxCount: POST_MAX_IMAGES }
  ])(req, res, (error) => {
    if (error) {
      if (error instanceof multer.MulterError) {
        if (error.code === 'LIMIT_FILE_SIZE') {
          return res.status(400).json({
            error: `Each image must be ${IMAGE_UPLOAD_MAX_KB} KB or smaller. Compress your image here: ${COMPRESS_IMAGE_URL}`
          });
        }

        if (
          error.code === 'LIMIT_FILE_COUNT' ||
          error.code === 'LIMIT_UNEXPECTED_FILE'
        ) {
          return res.status(400).json({
            error: COUNT_MESSAGE
          });
        }

        return res.status(400).json({
          error: 'Image upload error: ' + error.message
        });
      }

      if (/image files are allowed/i.test(error.message || '')) {
        return res.status(400).json({ error: error.message });
      }

      return next(error);
    }

    const incomingFiles = [
      ...((req.files && req.files.image) || []),
      ...((req.files && req.files.images) || [])
    ];

    const contentError = validatePostImageFiles(incomingFiles);

    if (contentError) {
      return res.status(400).json({ error: contentError });
    }

    return next();
  });
}

/* Defensive re-validation for the rare case multer is bypassed or its
   limits drift. Returns a clear message for both failure modes. */
function validatePostImages(files) {
  const list = Array.isArray(files) ? files.filter(Boolean) : [];

  if (list.length > POST_MAX_IMAGES) {
    return COUNT_MESSAGE;
  }

  const tooLarge = list.find(
    (file) => file && Number(file.size) > POST_IMAGE_MAX_BYTES
  );

  if (tooLarge) {
    return `Each image must be ${IMAGE_UPLOAD_MAX_KB} KB or smaller. Compress your image here: ${COMPRESS_IMAGE_URL}`;
  }

  return validatePostImageFiles(list);
}

/* =========================================================
   CLOUDINARY CLOCK SKEW
========================================================= */

/* Cloudinary signs every upload with a UNIX timestamp. If the host clock is
   skewed from real time (common on virtual machines without NTP), Cloudinary
   rejects the signature and the upload fails with the generic "Failed to
   upload image to Cloudinary." We measure the offset once against an external
   time source and pass a corrected `timestamp` on every upload.

   The measurement is best-effort: if it fails we keep skew = 0 and uploads
   behave exactly as before (rely on the OS clock being correct). */

let cloudinarySkewMs = 0;
let skewMeasurementStarted = false;

function measureCloudinarySkew() {
  return new Promise((resolve) => {
    const req = https.request(
      {
        host: 'www.google.com',
        path: '/',
        method: 'HEAD',
        timeout: 8000,
      },
      (res) => {
        const dateHeader = res.headers['date'];
        res.resume();

        if (dateHeader) {
          const realMs = Date.parse(dateHeader);
          if (!Number.isNaN(realMs)) {
            const skew = realMs - Date.now();

            /* Sanity guard: ignore measurements outside a sane window so a
               proxy/bad response can never corrupt uploads. */
            if (Math.abs(skew) < 24 * 60 * 60 * 1000) {
              cloudinarySkewMs = skew;
              console.log('[cloudinary] measured clock skew (ms):', cloudinarySkewMs);
            }
          }
        }

        resolve();
      }
    );

    req.on('error', () => resolve());
    req.on('timeout', () => {
      req.destroy();
      resolve();
    });

    req.end();
  });
}

function ensureCloudinaryClockSkewMeasured() {
  if (skewMeasurementStarted) return;
  skewMeasurementStarted = true;
  measureCloudinarySkew();
}

/* =========================================================
   CLOUDINARY UPLOAD HELPER
========================================================= */

function validateCloudinaryConfig() {
  const config = cloudinary.config();
  const missing = [];

  if (!config.cloud_name) missing.push('CLOUDINARY_CLOUD_NAME');
  if (!config.api_key) missing.push('CLOUDINARY_API_KEY');
  if (!config.api_secret) missing.push('CLOUDINARY_API_SECRET');

  if (missing.length > 0) {
    throw new Error(`Cloudinary configuration is missing: ${missing.join(', ')}`);
  }

  return config;
}

function uploadToCloudinary(buffer, folder = 'rubavu-today', options = {}) {
  console.log('[cloudinary] BEFORE upload UTC:', new Date().toISOString());
  console.log('[cloudinary] BEFORE upload epoch:', Math.floor(Date.now() / 1000));
  console.log('[cloudinary] SDK version:', require('cloudinary/package.json').version);

  /* Kick off (once) a lazily triggered clock-skew measurement if the startup
     measurement did not run yet. */
  ensureCloudinaryClockSkewMeasured();

  try {
    const config = validateCloudinaryConfig();
    console.log('[cloudinary] cloud_name:', config.cloud_name);
  } catch (error) {
    return Promise.reject(error);
  }

  return new Promise((resolve, reject) => {
    /* Corrected UNIX timestamp (seconds) so Cloudinary's signature check
       passes even when the host clock is behind/ahead of real time. */
    const correctedEpoch = Math.floor((Date.now() + cloudinarySkewMs) / 1000);

    const stream = cloudinary.uploader.upload_stream(
      {
        folder,
        resource_type: 'image',
        transformation: [
          {
            width: 1600,
            height: 1600,
            crop: 'limit',
            quality: 'auto',
            fetch_format: 'auto',
          },
        ],
        timestamp: correctedEpoch,
        ...options,
      },
      (error, result) => {
        if (error) {
          console.error('[cloudinary] upload_stream error:', error && error.message || error);
          reject(error);
        } else {
          resolve(result);
        }
      }
    );

    Readable.from(buffer).pipe(stream);
  });
}

function uploadImagesToCloudinary(files, folder = 'rubavu-today/posts') {
  const list = Array.isArray(files) ? files : [];

  return Promise.all(
    list.map(async (file) => {
      if (!file || !file.buffer) {
        return null;
      }

      const result = await uploadToCloudinary(file.buffer, folder);

      return result && result.secure_url
        ? result.secure_url
        : null;
    })
  ).then((urls) =>
    urls.filter(Boolean)
  );
}

function normalizeProfileImageValue(value) {
  if (typeof value !== 'string') {
    return value || null;
  }

  const trimmed = value.trim();

  return trimmed || null;
}

const ALLOWED_IMAGE_POSITIONS = new Set([
  'header',
  'full',
  'center',
  'left',
  'right',
  'inline',
  'gallery',
]);

const ALLOWED_BLOCK_TYPES = new Set([
  'paragraph',
  'heading',
  'image',
  'quote',
  'list',
  'divider',
  'video',
]);

const MAX_RUNS_PER_BLOCK = 4000;
const MAX_RUN_TEXT_LENGTH = 50000;
const MAX_LIST_ITEMS = 300;
const MAX_LIST_ITEM_LENGTH = 5000;

function sanitizeRichHref(value) {
  const href = String(value || '').trim().slice(0, 2000);
  if (!href) return null;
  if (/^(javascript|data|vbscript|file):/i.test(href)) return null;
  if (/^(https?:\/\/|mailto:|tel:)/i.test(href)) return href;
  if (href.startsWith('/') || href.startsWith('#')) return href;
  return null;
}

function sanitizeRichRuns(rawRuns) {
  if (!Array.isArray(rawRuns)) return null;

  const runs = [];

  for (let i = 0; i < rawRuns.length && runs.length < MAX_RUNS_PER_BLOCK; i += 1) {
    const item = rawRuns[i];
    if (!item || typeof item !== 'object') continue;

    const text = String(
      item.text !== undefined ? item.text : item.t || ''
    ).slice(0, MAX_RUN_TEXT_LENGTH);

    if (!text) continue;

    const run = { text };

    if (item.bold === true || item.b === true) run.bold = true;
    if (item.italic === true || item.i === true) run.italic = true;
    if (item.underline === true || item.u === true) run.underline = true;

    const href = sanitizeRichHref(item.href || item.link);
    if (href) run.href = href;

    runs.push(run);
  }

  return runs.length > 0 ? runs : null;
}

function richRunsToText(runs) {
  if (!Array.isArray(runs)) return '';
  return runs.map((run) => String(run && run.text ? run.text : '')).join('');
}

function extractEmbeddedYouTubeId(value) {
  const raw = String(value || '').trim();
  if (!raw) return null;
  if (/^[a-zA-Z0-9_-]{11}$/.test(raw)) return raw;

  let candidate = raw;

  if (/<iframe\b/i.test(raw)) {
    const match = raw.match(
      /<iframe\b[^>]*\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i
    );
    if (!match) return null;
    candidate = String(match[1] || match[2] || match[3] || '')
      .replace(/&amp;/g, '&')
      .trim();
  }

  return parseYoutubeVideoId(candidate);
}

function isDirectVideoFileUrl(value) {
  const raw = String(value || '').trim();
  if (!isValidHttpUrl(raw)) return false;
  if (/\.(mp4|m4v|webm|ogv|ogg|mov)(?:[?#].*)?$/i.test(raw)) return true;
  try {
    const parsed = new URL(raw);
    return /\/video\/upload\//i.test(parsed.pathname);
  } catch (e) {
    return false;
  }
}

function sanitizeVideoBlock(block) {
  const rawUrl = String(block.url || '').slice(0, 4000).trim();
  const declaredId =
    block.videoId && /^[a-zA-Z0-9_-]{11}$/.test(String(block.videoId))
      ? String(block.videoId)
      : null;
  const videoId = declaredId || extractEmbeddedYouTubeId(rawUrl);

  if (videoId) {
    return {
      type: 'video',
      provider: 'youtube',
      videoId,
      url: `https://www.youtube.com/watch?v=${videoId}`,
      caption: String(block.caption || '').slice(0, 1000).trim(),
    };
  }

  // Arbitrary HTML (including non-YouTube embed code) is rejected outright.
  if (!rawUrl || rawUrl.includes('<') || !isDirectVideoFileUrl(rawUrl)) {
    return null;
  }

  return {
    type: 'video',
    provider: 'file',
    url: rawUrl,
    caption: String(block.caption || '').slice(0, 1000).trim(),
  };
}

function sanitizeBlock(block) {
  if (!block || typeof block !== 'object') {
    return null;
  }

  if (!ALLOWED_BLOCK_TYPES.has(block.type)) {
    return null;
  }

  if (block.type === 'video') {
    return sanitizeVideoBlock(block);
  }

  const clean = {
    type: block.type,
  };

  if (block.type === 'paragraph') {
    const runs = sanitizeRichRuns(block.runs);
    clean.text = String(block.text || '').trim().slice(0, 50000);

    if (runs) {
      clean.runs = runs;
      if (!clean.text) {
        clean.text = richRunsToText(runs).trim().slice(0, 50000);
      }
    }

    if (!clean.text && !clean.runs) {
      return null;
    }
  }

  if (block.type === 'heading') {
    const level = Number(block.level);
    const runs = sanitizeRichRuns(block.runs);
    clean.level = [2, 3, 4].includes(level) ? level : 2;
    clean.text = String(block.text || '').trim().slice(0, 500);

    if (runs) {
      clean.runs = runs;
      if (!clean.text) {
        clean.text = richRunsToText(runs).trim().slice(0, 500);
      }
    }

    if (!clean.text && !clean.runs) {
      return null;
    }
  }

  if (block.type === 'quote') {
    const runs = sanitizeRichRuns(block.runs);
    clean.text = String(block.text || '').trim().slice(0, 5000);

    if (runs) {
      clean.runs = runs;
      if (!clean.text) {
        clean.text = richRunsToText(runs).trim().slice(0, 5000);
      }
    }

    if (!clean.text && !clean.runs) {
      return null;
    }
  }

  if (block.type === 'list') {
    const items = (Array.isArray(block.items) ? block.items : [])
      .slice(0, MAX_LIST_ITEMS)
      .map((item) => {
        if (!item || typeof item !== 'object') return null;

        const runs = sanitizeRichRuns(item.runs);
        let text = String(item.text || '').trim().slice(0, MAX_LIST_ITEM_LENGTH);

        if (runs && !text) {
          text = richRunsToText(runs).trim().slice(0, MAX_LIST_ITEM_LENGTH);
        }

        if (!text && !runs) return null;

        const cleaned = {};
        if (text) cleaned.text = text;
        if (runs) cleaned.runs = runs;
        return cleaned;
      })
      .filter(Boolean);

    if (items.length === 0) {
      return null;
    }

    clean.ordered = block.ordered === true;
    clean.items = items;
    return clean;
  }

  if (block.type === 'divider') {
    return { type: 'divider' };
  }

  if (block.type === 'image') {
    clean.url = String(block.url || '').trim().slice(0, 2000);
    clean.position = ALLOWED_IMAGE_POSITIONS.has(block.position)
      ? block.position
      : 'center';
    clean.caption = String(block.caption || '').slice(0, 3000).trim();
    clean.alt = String(block.alt || '').slice(0, 500).trim();
    clean.fileKey = String(block.fileKey || '').slice(0, 20);
    clean.uploadIndex =
      Number.isInteger(block.uploadIndex) && block.uploadIndex >= 0
        ? block.uploadIndex
        : null;
  }

  return clean;
}

function sanitizeContentBlocks(raw) {
  if (!raw) {
    return null;
  }

  let list = null;

  try {
    list = JSON.parse(raw);
  } catch (e) {
    return null;
  }

  if (!Array.isArray(list)) {
    return null;
  }

  const cleaned = list
    .map(sanitizeBlock)
    .filter(Boolean)
    .slice(0, 200);

  return cleaned.length > 0 ? cleaned : null;
}

function resolveBlockImages(blocks, uploadedUrls) {
  let nextIndex = 0;

  return blocks.map((block) => {
    if (block.type !== 'image') {
      return block;
    }

    const resolved = { ...block };

    const fileIndex =
      typeof resolved.uploadIndex === 'number'
        ? resolved.uploadIndex
        : null;

    if (fileIndex !== null && uploadedUrls[fileIndex]) {
      resolved.url = uploadedUrls[fileIndex];
    }

    delete resolved.fileKey;
    delete resolved.uploadIndex;

    if (!resolved.url) {
      return null;
    }

    nextIndex += 1;

    return resolved;
  }).filter(Boolean);
}

function pickHeaderImage(blocks, fallbackUrl) {
  if (fallbackUrl) {
    return fallbackUrl;
  }

  const first = blocks.find(
    (block) =>
      block.type === 'image' &&
      block.position === 'header' &&
      block.url
  );

  if (first) {
    return first.url;
  }

  const anyImage = blocks.find(
    (block) =>
      block.type === 'image' &&
      block.url
  );

  return anyImage ? anyImage.url : null;
}

/* =========================================================
   TOKEN
========================================================= */

function generateToken() {
  return crypto
    .randomBytes(32)
    .toString('hex');
}

/* =========================================================
   NOTIFICATION HELPER
   recipient_id = 0 broadcasts to every account of that role.
========================================================= */

async function createNotification({
  recipientType = 'employee',
  recipientId = 0,
  type = 'announcement',
  title = '',
  message = null,
  postId = null,
}) {
  try {
    await getPool().execute(
      `
        INSERT INTO notifications
        (
          recipient_type,
          recipient_id,
          type,
          title,
          message,
          post_id
        )
        VALUES (?, ?, ?, ?, ?, ?)
      `,
      [
        recipientType,
        recipientId,
        type,
        String(title).slice(0, 255),
        message ? String(message).slice(0, 2000) : null,
        postId,
      ]
    );
  } catch (error) {
    console.error(
      '[notification] Failed to create notification:',
      error.message
    );
  }
}

/* Notify every chief editor that a new employee submission needs review. */
async function notifyChiefEditorsAboutPost(postId, title, employeeName) {
  try {
    const [chiefs] = await getPool().query(
      `
        SELECT id
        FROM chief_editors
        WHERE status = 'active'
      `
    );

    for (const chief of chiefs) {
      await createNotification({
        recipientType: 'chief_editor',
        recipientId: chief.id,
        type: 'submitted',
        title: 'Inkuru nshya yatanzwe',
        message: `${employeeName} yatanze inkuru: ${title}`,
        postId,
      });
    }
  } catch (error) {
    console.error(
      '[notification] Failed to notify chief editors:',
      error.message
    );
  }
}

/* Find the employee id that authored a post, then notify them. */
async function notifyPostAuthor(post, notification) {
  try {
    const authorName = String(
      post?.Author || post?.author_name || ''
    ).trim();

    if (!authorName || authorName.toLowerCase() === 'admin') {
      return;
    }

    const [employees] = await getPool().query(
      `
        SELECT id, full_name
        FROM employees
        WHERE full_name = ?
        LIMIT 1
      `,
      [authorName]
    );

    if (!employees.length) {
      return;
    }

    await createNotification({
      recipientType: 'employee',
      recipientId: employees[0].id,
      type: notification.type,
      title: notification.title,
      message: notification.message,
      postId: post?.id || null,
    });
  } catch (error) {
    console.error(
      '[notification] Failed to notify post author:',
      error.message
    );
  }
}

/* =========================================================
   STATUS HISTORY + AUDIT LOG HELPERS
   Every status change is stored (who, previous, new,
   date/time, feedback). Admin/Chief actions also get an
   audit trail entry.
========================================================= */

async function recordStatusHistory({
  postId,
  actorRole = 'system',
  actorName = 'System',
  previousStatus = null,
  newStatus = '',
  reason = null,
}) {
  try {
    await getPool().execute(
      `
        INSERT INTO post_status_history
        (post_id, actor_role, actor_name, previous_status, new_status, reason)
        VALUES (?, ?, ?, ?, ?, ?)
      `,
      [
        postId,
        String(actorRole).slice(0, 30),
        String(actorName || '').slice(0, 150),
        previousStatus ? String(previousStatus).slice(0, 20) : null,
        String(newStatus).slice(0, 20),
        reason ? String(reason).slice(0, 2000) : null,
      ]
    );
  } catch (error) {
    console.error(
      '[status-history] Failed to record status change:',
      error.message
    );
  }
}

async function recordAudit({
  actorRole = 'system',
  actorName = 'System',
  action = '',
  targetType = null,
  targetId = null,
  targetTitle = null,
  previousValue = null,
  newValue = null,
}) {
  try {
    await getPool().execute(
      `
        INSERT INTO audit_log
        (actor_role, actor_name, action, target_type, target_id, target_title, previous_value, new_value)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
      `,
      [
        String(actorRole).slice(0, 30),
        String(actorName || '').slice(0, 150),
        String(action).slice(0, 50),
        targetType ? String(targetType).slice(0, 50) : null,
        targetId != null ? Number(targetId) : null,
        targetTitle ? String(targetTitle).slice(0, 255) : null,
        previousValue != null ? String(previousValue).slice(0, 2000) : null,
        newValue != null ? String(newValue).slice(0, 2000) : null,
      ]
    );
  } catch (error) {
    console.error(
      '[audit] Failed to record audit entry:',
      error.message
    );
  }
}

/* Notify every active admin about important events. */
async function notifyAdmins({ type = 'announcement', title = '', message = '', postId = null }) {
  try {
    const [admins] = await getPool().query(
      `
        SELECT id
        FROM admins
        WHERE status = 'active'
      `
    );

    for (const admin of admins) {
      await createNotification({
        recipientType: 'admin',
        recipientId: admin.id,
        type,
        title,
        message,
        postId,
      });
    }
  } catch (error) {
    console.error(
      '[notification] Failed to notify admins:',
      error.message
    );
  }
}

/* =========================================================
   POST LIST FILTERING (search + pagination)
   Non-breaking: when a `page` query param is present we
   return { posts, total, page, pageCount, limit }, otherwise
   the legacy array shape is preserved.
=========================================== ============== */

function parsePostListFilters(req) {
  const rawPage = parseInt(req.query.page, 10);
  const hasPaging = Number.isInteger(rawPage) && rawPage > 0;

  return {
    hasPaging,
    page: hasPaging ? rawPage : 1,
    limit: Math.min(parseInt(req.query.limit, 10) || 20, 100),
    search: req.query.search ? String(req.query.search).trim() : '',
    status: req.query.status ? String(req.query.status).trim() : '',
    language: normalizeArticleLanguage(req.query.language, ''),
    category: req.query.category ? String(req.query.category).trim() : '',
    department: req.query.department ? String(req.query.department).trim() : '',
    author: req.query.author ? String(req.query.author).trim() : '',
    from: req.query.from ? String(req.query.from).trim() : '',
    to: req.query.to ? String(req.query.to).trim() : '',
  };
}

/* Public list cap: the legacy array shape is preserved (no pagination).
   The default is UNLIMITED so the complete approved archive stays visible
   and reachable; a hard cap previously hid older published articles from
   the homepage, category pages and related-post lookups. Set
   PUBLIC_POSTS_LIMIT to a positive number to re-enable a bounded feed
   (older posts are then woven in by buildMixedFeed instead of dropped). */
const PUBLIC_POSTS_LIMIT =
  Math.max(Number(process.env.PUBLIC_POSTS_LIMIT || 0) || 0, 0);

function addMaxRowsFilter(filters) {
  return {
    ...filters,
    search: filters.search || '',
    category: filters.category || '',
    status: filters.status || '',
    author: filters.author || '',
    publicFeed: true,
    maxRows: PUBLIC_POSTS_LIMIT,
  };
}

/* Deterministically pick `count` items spread evenly across `list`. */
function pickEvenly(list, count) {
  if (count >= list.length) return list.slice();

  const step = list.length / count;
  const picked = [];

  for (let i = 0; i < count; i += 1) {
    picked.push(list[Math.min(list.length - 1, Math.floor(i * step))]);
  }

  return picked;
}

/* Build a natural mixed feed: recent posts get the most space, but older
   posts are woven in throughout so the grid never shows only the newest
   articles. Deterministic, so every post appears at most once. */
function buildMixedFeed(rows, limit, recencyRatio = 0.6, runLength = 3) {
  if (!rows.length || limit <= 0) return [];

  const count = Math.min(limit, rows.length);

  if (count <= 1) return rows.slice(0, count);

  const recentCount = Math.max(1, Math.round(count * recencyRatio));
  const archiveCount = count - recentCount;

  const recent = rows.slice(0, recentCount);
  const archive = pickEvenly(rows.slice(recentCount), archiveCount);

  const mixed = [recent[0]];
  let recentIndex = 1;
  let archiveIndex = 0;

  while (mixed.length < count) {
    for (let i = 0; i < runLength && recentIndex < recent.length && mixed.length < count; i += 1) {
      mixed.push(recent[recentIndex]);
      recentIndex += 1;
    }

    if (archiveIndex < archive.length && mixed.length < count) {
      mixed.push(archive[archiveIndex]);
      archiveIndex += 1;
    }

    if (recentIndex >= recent.length) {
      while (archiveIndex < archive.length && mixed.length < count) {
        mixed.push(archive[archiveIndex]);
        archiveIndex += 1;
      }
      break;
    }
  }

  return mixed;
}

async function queryPostList({ fixedWhere = '1=1', fixedParams = [], filters = {}, selectFields = 'p.*, p.Author AS author_name' }) {
  const conditions = [fixedWhere];
  const params = [...fixedParams];

  if (filters.status) {
    conditions.push('p.status = ?');
    params.push(filters.status);
  }
  if (filters.language) {
    conditions.push('p.language = ?');
    params.push(filters.language);
  }
  if (filters.category) {
    conditions.push('p.category = ?');
    params.push(filters.category);
  }
  if (filters.department) {
    conditions.push('LOWER(p.amakuru_department) = LOWER(?)');
    params.push(filters.department);
  }
  if (filters.author) {
    conditions.push('p.Author LIKE ?');
    params.push(`%${filters.author}%`);
  }
  if (filters.search) {
    conditions.push('(p.title LIKE ? OR p.description LIKE ? OR p.Author LIKE ? OR p.category LIKE ? OR p.amakuru_department LIKE ?)');
    const like = `%${filters.search}%`;
    params.push(like, like, like, like, like);
  }
  if (filters.from) {
    conditions.push('p.createdDate >= ?');
    params.push(`${filters.from} 00:00:00`);
  }
  if (filters.to) {
    conditions.push('p.createdDate <= ?');
    params.push(`${filters.to} 23:59:59`);
  }

  const whereSql = conditions.join(' AND ');

  const [[countRow]] = await getPool().query(
    `SELECT COUNT(*) AS total FROM posts p WHERE ${whereSql}`,
    params
  );

  const total = Number(countRow.total || 0);

  let rows;
  if (filters.hasPaging) {
    const offset = (filters.page - 1) * filters.limit;
    const [result] = await getPool().query(
      `
        SELECT ${selectFields}
        FROM posts p
        WHERE ${whereSql}
        ORDER BY p.id DESC
        LIMIT ? OFFSET ?
      `,
      [...params, filters.limit, offset]
    );
    rows = result;
  } else if (filters.maxRows) {
    /* Opt-in bounded public feed: mix the newest posts with older ones,
       then trim to the configured cap. */
    const fetchLimit = Math.max(filters.maxRows * 10, 200);
    const [result] = await getPool().query(
      `
        SELECT ${selectFields}
        FROM posts p
        WHERE ${whereSql}
        ORDER BY p.createdDate DESC, p.id DESC
        LIMIT ?
      `,
      [...params, fetchLimit]
    );
    rows = buildMixedFeed(result, filters.maxRows);
  } else if (filters.publicFeed) {
    /* Unbounded public feed: return the complete approved collection,
       newest first, so no published article is hidden by a row cap. */
    const [result] = await getPool().query(
      `
        SELECT ${selectFields}
        FROM posts p
        WHERE ${whereSql}
        ORDER BY p.createdDate DESC, p.id DESC
      `,
      params
    );
    rows = result;
  } else {
    const [result] = await getPool().query(
      `
        SELECT ${selectFields}
        FROM posts p
        WHERE ${whereSql}
        ORDER BY
          CASE
            WHEN p.status = 'pending' THEN 1
            WHEN p.status = 'approved' THEN 2
            WHEN p.status = 'rejected' THEN 3
            ELSE 4
          END,
          p.id DESC
      `,
      params
    );
    rows = result;
  }

  return { rows, total, page: filters.page, limit: filters.limit };
}

/* =========================================================
   AUTHENTICATION
========================================================= */

async function requireAuth(
  req,
  res,
  next
) {
  try {
    const authHeader =
      req.headers.authorization || '';

    const token =
      authHeader
        .replace(/^Bearer\s+/i, '')
        .trim();

    if (!token) {
      return res.status(401).json({
        error:
          'Authentication required.'
      });
    }

    const pool = getPool();

    let rows = [];

    [rows] = await pool.query(
      `
        SELECT *
        FROM (
          SELECT
            id,
            full_name,
            NULL AS nickname,
            email,
            phone,
            password,
            authToken,
            resetToken,
            resetExpires,
            created_at,
            profile_image,
            profile_image_url,
            profile_image_public_id,
            language,
            NULL AS role,
            status,
            'admin' AS role_type
          FROM admins
          WHERE authToken = ?

          UNION ALL

          SELECT
            id,
            full_name,
            NULL AS nickname,
            email,
            phone,
            password,
            authToken,
            resetToken,
            resetExpires,
            created_at,
            profile_image,
            profile_image_url,
            profile_image_public_id,
            language,
            NULL AS role,
            status,
            'chief_editor' AS role_type
          FROM chief_editors
          WHERE authToken = ?

          UNION ALL

          SELECT
            id,
            full_name,
            nickname,
            email,
            phone,
            password,
            authToken,
            resetToken,
            resetExpires,
            created_at,
            profile_image,
            profile_image_url,
            profile_image_public_id,
            language,
            role,
            status,
            'employee' AS role_type
          FROM employees
          WHERE authToken = ?
        ) AS users
        LIMIT 1
      `,
      [
        token,
        token,
        token
      ]
    );

    if (!rows.length) {
      return res.status(401).json({
        error:
          'Invalid or expired token.'
      });
    }

    if (
      rows[0].status &&
      rows[0].status !== 'active'
    ) {
      return res.status(403).json({
        error:
          'Your account is not active.'
      });
    }

    req.user = rows[0];

    if (req.user.role_type === 'employee') {
      req.user.permissions = await loadEmployeePermissionMap(req.user.id);
    }

    next();

  } catch (error) {
    console.error(
      'Authentication error:',
      error
    );

    return res.status(500).json({
      error:
        'Authentication validation failed.'
    });
  }
}

/* =========================================================
   ROLE MIDDLEWARE
========================================================= */

function requireAdmin(
  req,
  res,
  next
) {
  if (
    !req.user ||
    req.user.role_type !== 'admin'
  ) {
    return res.status(403).json({
      error:
        'Admin permission required.'
    });
  }

  next();
}

function requireChiefEditor(
  req,
  res,
  next
) {
  if (
    !req.user ||
    req.user.role_type !==
    'chief_editor'
  ) {
    return res.status(403).json({
      error:
        'Chief Editor permission required.'
    });
  }

  next();
}

function requirePostManagement(
  req,
  res,
  next
) {
  if (!req.user) {
    return res.status(403).json({
      error: 'Authentication required.'
    });
  }

  const isEmployeeRoleAction =
    req.user.role_type === 'employee' && (
      req.originalUrl.includes('/approve') ||
      req.originalUrl.includes('/reject') ||
      req.originalUrl.includes('/review')
    );

  if (
    req.user.role_type === 'admin' ||
    req.user.role_type === 'chief_editor' ||
    isEmployeeRoleAction
  ) {
    return next();
  }

  return res.status(403).json({
    error:
      'Admin or Chief Editor permission required.'
  });
}

/* =========================================================
   ROOT ROUTE
========================================================= */

app.get(
  '/',
  (req, res) => {
    res.status(200).json({
      success: true,
      message:
        'Rubavu Today backend is running.',
      service:
        'rubavu-today-backend',
      version:
        '1.0.0'
    });
  }
);

app.head(
  '/',
  (req, res) => {
    res.status(200).end();
  }
);

/* =========================================================
   UPLOAD TEST ROUTE
========================================================= */

app.get(
  '/api/uploads',
  (req, res) => {
    try {
      const files =
        fs.readdirSync(
          uploadsDir
        );

      res.json({
        success: true,
        directory:
          uploadsDir,
        count:
          files.length,
        files
      });

    } catch (error) {
      console.error(
        'List uploads error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to list uploaded files.'
      });
    }
  }
);

function slugifyTitle(value) {
  if (value === undefined || value === null) {
    return '';
  }

  const normalized = String(value)
    .replace(/&/g, ' and ')
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[’'`]/g, '')
    .replace(/[^\p{L}\p{N}\s-]/gu, ' ')
    .replace(/[\s_]+/g, ' ')
    .trim();

  if (!normalized) {
    return '';
  }

  return normalized
    .split(' ')
    .filter(Boolean)
    .join('-')
    .replace(/-+/g, '-')
    .replace(/^-+|-+$/g, '');
}

async function ensureUniqueSlug(title, fallbackId = null) {
  const base = slugifyTitle(title) || `post-${fallbackId || Date.now()}`;
  let slug = base;
  let counter = 2;

  while (true) {
    const [rows] = await getPool().query(
      `
        SELECT id
        FROM posts
        WHERE slug = ?
          AND (? IS NULL OR id != ?)
        LIMIT 1
      `,
      [slug, fallbackId, fallbackId]
    );

    if (!rows.length) {
      return slug;
    }

    slug = `${base}-${counter}`;
    counter += 1;
  }
}

async function attachPostAuthors(posts) {
  const list = Array.isArray(posts) ? posts : [];
  const authorNames = [...new Set(
    list
      .map((post) => post?.Author || post?.author_name || '')
      .map((name) => String(name).trim())
      .filter(Boolean)
  )];

  const authorMap = new Map();

  if (authorNames.length) {
    const placeholders = authorNames.map(() => '?').join(', ');
    const [matches] = await getPool().query(
      `
        SELECT id, full_name, nickname, profile_image, profile_image_url, role_type
        FROM (
          SELECT id, full_name, NULL AS nickname, profile_image, profile_image_url, 'admin' AS role_type
          FROM admins
          WHERE full_name IN (${placeholders})

          UNION ALL

          SELECT id, full_name, NULL AS nickname, profile_image, profile_image_url, 'chief_editor' AS role_type
          FROM chief_editors
          WHERE full_name IN (${placeholders})

          UNION ALL

          SELECT id, full_name, nickname, profile_image, profile_image_url, 'employee' AS role_type
          FROM employees
          WHERE full_name IN (${placeholders})
        ) AS authors
        ORDER BY full_name, role_type
      `,
      [...authorNames, ...authorNames, ...authorNames]
    );

    for (const match of matches) {
      const name = String(match.full_name || '').trim();
      const existing = authorMap.get(name) || [];
      existing.push(match);
      authorMap.set(name, existing);
    }
  }

  return list.map((post) => {
    const name = String(
      post?.Author ||
      post?.author_name ||
      (typeof post?.author === 'string' ? post.author : '') ||
      'Rubavu Today'
    ).trim();
    const matches = authorMap.get(name) || [];
    const matchedAuthor = matches.length === 1 ? matches[0] : null;
    const existingImage =
      post?.author_profile_image_url ||
      post?.author_profile_image ||
      null;

    /* The real name stays primary; the optional employee nickname is
       exposed separately and as a ready-to-render display name. */
    const nickname =
      normalizeNickname(
        matchedAuthor?.nickname
      ) ||
      null;

    const displayName =
      buildAuthorDisplayName(
        name,
        nickname
      );

    return {
      ...post,
      author: {
        id: matchedAuthor?.id || null,
        name,
        nickname,
        display_name: displayName,
        role: matchedAuthor?.role_type || 'unknown',
        profile_image:
          existingImage ||
          matchedAuthor?.profile_image_url ||
          matchedAuthor?.profile_image ||
          null,
      },
      author_nickname: nickname,
      author_display_name: displayName,
      author_profile_image:
        existingImage ||
        matchedAuthor?.profile_image_url ||
        matchedAuthor?.profile_image ||
        null,
    };
  });
}

app.get(
  '/api/posts',
  async (req, res) => {
    try {
      const filters = parsePostListFilters(req);
      filters.language = normalizeArticleLanguage(req.query.language, 'rw');

      if (!filters.hasPaging) {
        /* Public feed: bound result set (array shape preserved). */
        Object.assign(filters, addMaxRowsFilter(filters));
      }

      const cacheKey = 'pub:posts:list:v6:' + JSON.stringify({
        search: filters.search,
        language: filters.language,
        category: filters.category,
        department: filters.department,
        hasPaging: filters.hasPaging,
        page: filters.page,
        limit: filters.limit,
      });

      const body = await withCache(
        cacheKey,
        PUBLIC_CACHE_TTL.postsList,
        async () => {
          const { rows, total, page, limit } = await queryPostList({
            fixedWhere: "p.status = 'approved'",
            filters,
            selectFields: `
          p.id,
          p.title,
          p.slug,
          p.category,
          p.language,
          p.amakuru_department,
          p.image,
          p.createdDate,
          p.youtube_url,
          p.youtube_urls,
          p.Author,
          p.author_profile_image,
          p.status,
          SUBSTRING(p.description, 1, 400) AS description
        `,
          });

          const enriched = await attachPostAuthors(rows);

          if (filters.hasPaging) {
            return {
              posts: enriched,
              total,
              page,
              pageCount: Math.ceil(total / limit),
              limit,
            };
          }

          return enriched;
        }
      );

      setPublicCacheHeaders(res, {
        maxAge: 30,
        sMaxAge: 60,
        swr: 120,
      });

      res.json(body);
    } catch (error) {
      console.error(
        'Fetch public posts error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to fetch posts.'
      });
    }
  }
);

app.get(
  '/api/search',
  async (req, res) => {
    const query = String(req.query.q || '').trim();
    const page = Math.max(parseInt(req.query.page, 10) || 1, 1);
    const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 12, 1), 30);
    const articleLanguage = normalizeArticleLanguage(req.query.language, 'rw');

    if (!query) {
      return res.json({ posts: [], total: 0, page, pageCount: 0, limit });
    }

    try {
      const terms = query.split(/\s+/).filter(Boolean).slice(0, 8);
      const likeTerms = terms.map((term) => `%${term}%`);
      const searchable = `(
        p.title LIKE ? OR p.description LIKE ? OR p.content_blocks LIKE ? OR
        p.category LIKE ? OR p.amakuru_department LIKE ? OR p.tags LIKE ? OR p.summary LIKE ? OR p.excerpt LIKE ? OR
        p.seo_keywords LIKE ? OR p.location LIKE ?
      )`;
      const whereSql = terms.map(() => searchable).join(' AND ');
      const params = terms.flatMap((term) => Array(10).fill(`%${term}%`));
      const languageSql = articleLanguage ? 'p.language = ? AND ' : '';
      const languageParams = articleLanguage ? [articleLanguage] : [];

      const [[countRow]] = await getPool().query(
        `SELECT COUNT(*) AS total FROM posts p WHERE p.status = 'approved' AND ${languageSql}${whereSql}`,
        [...languageParams, ...params]
      );

      const total = Number(countRow.total || 0);
      const offset = (page - 1) * limit;
      const relevanceParams = Array(6).fill(likeTerms[0]);
      const [rows] = await getPool().query(
        `
          SELECT p.id, p.title, p.slug, p.category, p.language, p.amakuru_department, p.image, p.createdDate,
            p.Author, p.author_profile_image, p.summary, p.excerpt,
            SUBSTRING(p.description, 1, 400) AS description,
            CASE
              WHEN p.title LIKE ? THEN 100
              WHEN p.category LIKE ? OR p.amakuru_department LIKE ? OR p.tags LIKE ? THEN 70
              WHEN p.summary LIKE ? OR p.excerpt LIKE ? THEN 50
              ELSE 10
            END AS relevance
          FROM posts p
          WHERE p.status = 'approved' AND ${languageSql}${whereSql}
          ORDER BY relevance DESC, p.createdDate DESC, p.id DESC
          LIMIT ? OFFSET ?
        `,
        [...relevanceParams, ...languageParams, ...params, limit, offset]
      );

      const enriched = await attachPostAuthors(rows);
      setPublicCacheHeaders(res, { maxAge: 15, sMaxAge: 30, swr: 60 });
      return res.json({
        posts: enriched,
        total,
        page,
        pageCount: Math.ceil(total / limit),
        limit,
      });
    } catch (error) {
      console.error('Search public posts error:', error);
      return res.status(500).json({ error: 'Unable to search posts.' });
    }
  }
);

app.get(
  '/sitemap.xml',
  async (req, res) => {
    try {
      const sitemap = await withCache(
        'pub:sitemap:v2',
        PUBLIC_CACHE_TTL.sitemap,
        async () => {
          const [rows] = await getPool().query(
            `
              SELECT slug, language, createdDate
              FROM posts
              WHERE status = 'approved'
                AND slug IS NOT NULL
                AND slug != ''
              ORDER BY createdDate DESC, id DESC
            `
          );

          const urls = [
            `  <url>\n    <loc>https://www.rubavutoday.com/</loc>\n    <changefreq>daily</changefreq>\n    <priority>1.0</priority>\n  </url>`,
            ...rows.map((post) => {
              const loc = withArticleLanguage(
                `https://www.rubavutoday.com/${post.slug}.html`,
                post.language
              );
              const lastmod = post.createdDate
                ? `\n    <lastmod>${new Date(post.createdDate).toISOString()}</lastmod>`
                : '';

              return `  <url>\n    <loc>${escapeXml(loc)}</loc>${lastmod}\n    <changefreq>weekly</changefreq>\n    <priority>0.8</priority>\n  </url>`;
            }),
          ];

          return [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">',
            urls.join('\n'),
            '</urlset>',
          ].join('\n');
        }
      );

      res.set({
        'Content-Type': 'application/xml; charset=utf-8',
        'Cache-Control': 'public, max-age=300',
      });

      return res.send(sitemap);
    } catch (error) {
      console.error('Sitemap generation error:', error);
      return res.status(500).type('application/xml').send(
        '<?xml version="1.0" encoding="UTF-8"?><error>Sitemap unavailable</error>'
      );
    }
  }
);

/* =========================================================
   NEXT PUBLISHED ARTICLE  ("Soma Andi Makuru")

   Walks the published archive in the same order the home page shows
   articles: newest -> oldest. The reader is given a strict cursor based
   on (createdDate, id) so the walk can never loop, never skip an
   article, and never depends on the size of the cached post list.

   Query:
     /api/posts/next            -> the newest published article
     /api/posts/next?id=123     -> the article after 123
     /api/posts/next?slug=abc   -> the article after slug "abc"

   Response:
     { post: <summary|null>, hasMore: boolean }
   `post: null` means the reader reached the oldest article.
   ========================================================= */

app.get(
  '/api/posts/next',
  async (req, res) => {
    try {
      const rawId =
        Number.parseInt(
          req.query.id,
          10
        );

    const rawSlug =
      String(
        req.query.slug ||
        ''
      )
        .replace(/\.html$/i, '')
        .trim();

      const articleLanguage = normalizeArticleLanguage(req.query.language, 'rw');
      const languageFilter = 'AND p.language = ?';
      const languageParams = [articleLanguage];

      let cursor = null;

      if (
        Number.isInteger(rawId) &&
        rawId > 0
      ) {
        const [cursorRows] =
          await getPool().query(
            `
              SELECT id, createdDate
              FROM posts
              WHERE id = ?
                AND status = 'approved'
                AND language = ?
              LIMIT 1
            `,
            [rawId, articleLanguage]
          );

        if (cursorRows.length) {
          cursor = cursorRows[0];
        }

      } else if (
        rawSlug
      ) {
        const [cursorRows] =
          await getPool().query(
            `
              SELECT id, createdDate
              FROM posts
              WHERE slug = ?
                AND status = 'approved'
                AND language = ?
              LIMIT 1
            `,
            [rawSlug, articleLanguage]
          );

        if (cursorRows.length) {
          cursor = cursorRows[0];
        }
      }

      if (
        (Number.isInteger(rawId) &&
          rawId > 0) ||
        rawSlug
      ) {
        if (!cursor) {
          return res.status(404).json({
            error:
              'Article not found.'
          });
        }
      }

      /* Strictly older than the cursor, newest first. Two rows are read
         so `hasMore` is known without a second COUNT query. */
      const olderFilter =
        cursor
          ? `AND (
               p.createdDate < ?
               OR (p.createdDate = ? AND p.id < ?)
             )`
          : '';

      const olderParams =
        cursor
          ? [
              cursor.createdDate,
              cursor.createdDate,
              cursor.id
            ]
          : [];

      const cacheKey =
        'pub:post:next:v4:' +
        articleLanguage + ':' +
        (cursor
          ? `${cursor.id}`
          : 'first');

      const payload =
        await withCache(
          cacheKey,
          PUBLIC_CACHE_TTL.postsList,
          async () => {
            const [rows] =
              await getPool().query(
                `
                  SELECT
                    p.id,
                    p.title,
          p.slug,
          p.category,
          p.language,
          p.amakuru_department,
                    p.image,
                    p.createdDate,
                    p.published_at,
                    p.status,
                    p.Author,
                    p.author_profile_image,
                    p.author_profile_image_url,
                    p.summary,
                    p.excerpt,
                    SUBSTRING(
                      p.description,
                      1,
                      300
                    ) AS description
                  FROM posts p
                  WHERE p.status = 'approved'
                  ${languageFilter}
                  ${olderFilter}
                  ORDER BY
                    p.createdDate DESC,
                    p.id DESC
                  LIMIT 2
                `,
                [...languageParams, ...olderParams]
              );

            const next = rows[0] || null;

            const [enriched] =
              next
                ? await attachPostAuthors([
                    next
                  ])
                : [null];

            return {
              post: enriched,
              hasMore: rows.length > 1
            };
          }
        );

      setPublicCacheHeaders(
        res,
        {
          maxAge: 30,
          sMaxAge: 60,
          swr: 300
        }
      );

      return res.json(
        payload || {
          post: null,
          hasMore: false
        }
      );

    } catch (error) {
      console.error(
        'Next post error:',
        error
      );

      return res.status(500).json({
        error:
          'Unable to fetch the next article.'
      });
    }
  }
);

app.get(
  '/api/posts/:id',
  async (req, res) => {
    try {
      const articleLanguage = normalizeArticleLanguage(req.query.language, 'rw');
      const cacheKey = `pub:post:id:${articleLanguage}:${String(req.params.id)}`;

      const post = await withCache(
        cacheKey,
        PUBLIC_CACHE_TTL.postDetail,
        async () => {
          const [rows] =
            await getPool().query(
              `
            SELECT ${PUBLIC_POST_DETAIL_FIELDS}
            FROM posts
            WHERE id = ?
            AND status = 'approved'
            AND language = ?
          `,
              [
                req.params.id,
                articleLanguage,
              ]
            );

          if (!rows.length) {
            return null;
          }

          try {
            await getPool().execute(
              `
            UPDATE posts
            SET views = views + 1
            WHERE id = ?
          `,
              [rows[0].id]
            );
          } catch (error) {
            console.warn(
              '[posts] View counter update failed:',
              error.message
            );
          }

          const row = rows[0];
          row.views = Number(row.views || 0) + 1;

          return (await attachPostAuthors([row]))[0];
        }
      );

      if (!post) {
        return res.status(404).json({
          error:
            'Post not found.'
        });
      }

      setPublicCacheHeaders(res, {
        maxAge: 300,
        sMaxAge: 600,
        swr: 86400,
      });

      res.json(post);
    } catch (error) {
      console.error(
        'Fetch post error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to fetch post.'
      });
    }
  }
);

app.get(
  '/api/posts/slug/:slug',
  async (req, res) => {
    try {
      const normalizedSlug = String(req.params.slug || '').replace(/\.html$/i, '');
      const articleLanguage = normalizeArticleLanguage(req.query.language, 'rw');

      const cacheKey = `pub:post:slug:${articleLanguage}:${normalizedSlug}`;

      const post = await withCache(
        cacheKey,
        PUBLIC_CACHE_TTL.postDetail,
        async () => {
          const [rows] = await getPool().query(
            `
          SELECT ${PUBLIC_POST_DETAIL_FIELDS}
          FROM posts
          WHERE slug = ?
            AND status = 'approved'
            AND language = ?
          LIMIT 1
        `,
            [normalizedSlug, articleLanguage]
          );

          if (!rows.length) {
            return null;
          }

          try {
            await getPool().execute(
              `
            UPDATE posts
            SET views = views + 1
            WHERE id = ?
          `,
              [rows[0].id]
            );
          } catch (error) {
            console.warn(
              '[posts] View counter update failed:',
              error.message
            );
          }

          const row = rows[0];
          row.views = Number(row.views || 0) + 1;

          return (await attachPostAuthors([row]))[0];
        }
      );

      if (!post) {
        return res.status(404).json({
          error: 'Post not found.'
        });
      }

      setPublicCacheHeaders(res, {
        maxAge: 300,
        sMaxAge: 600,
        swr: 86400,
      });

      res.json(post);
    } catch (error) {
      console.error('Fetch post by slug error:', error);
      res.status(500).json({
        error: 'Unable to fetch post.'
      });
    }
  }
);

app.get(
  '/post/:id',
  async (req, res) => {
    try {
      const postId = parseInt(req.params.id, 10);
      const requestedLanguage = normalizeArticleLanguage(req.query.lang, 'rw');

      if (!postId || postId <= 0) {
        return res.status(404).send('Article not found');
      }

      const [rows] = await getPool().query(
        `
          SELECT *
          FROM posts
          WHERE id = ?
            AND status = 'approved'
            AND language = ?
          LIMIT 1
        `,
        [postId, requestedLanguage]
      );

      if (!rows.length) {
        return res.status(404).send('Article not found');
      }

      const post = rows[0];

      const appUrl = process.env.PUBLIC_URL || process.env.FRONTEND_URL || 'https://www.rubavutoday.com';
      const backendUrl = process.env.BACKEND_URL || process.env.RENDER_EXTERNAL_URL || `${req.protocol}://${req.get('host')}`;

      const rawTitle =
        post.seo_title || post.title || 'Rubavu Today';
      const rawDescription = getArticleDescription(
        post,
        rawTitle,
        post.seo_description || post.excerpt
      );
      const ogImage = getArticleImageUrl(
        post.image || post.image_url || post.imageUrl || post.featured_image,
        backendUrl
      );

      const articleLanguage = articleLanguageOf(post);
      const canonicalUrl = withArticleLanguage(
        post.slug
          ? `${appUrl}/${post.slug}.html`
          : `${appUrl}/post/${post.id}`,
        articleLanguage
      );

      // Serve metadata to social crawlers; redirect real human
      // visitors to the React SPA route so they never see the bot
      // page or hit a redirect loop on a proxied .html URL.
      if (!isSocialCrawler(req)) {
        return res.redirect(
          302,
          withArticleLanguage(`${appUrl}/post/${post.id}`, articleLanguage)
        );
      }

      const postDate = post.createdDate || post.created_at || post.createdAt || post.date;
      const publishedTime = postDate ? new Date(postDate).toISOString() : '';

      const escaped = {
        title: escapeHtml(rawTitle),
        description: escapeHtml(rawDescription),
        ogImage: escapeHtml(ogImage),
        canonicalUrl: escapeHtml(canonicalUrl),
        author: escapeHtml(post.Author || 'Rubavu Today'),
        category: escapeHtml(post.category || ''),
        publishedTime: escapeHtml(publishedTime),
      };

      const metaTags = [
        `<title>${escaped.title} | Rubavu Today</title>`,
        `<meta name="description" content="${escaped.description}" />`,
        post.seo_keywords
          ? `<meta name="keywords" content="${escapeHtml(String(post.seo_keywords).slice(0, 500))}" />`
          : "",
        `<meta name="robots" content="index, follow" />`,
        `<meta name="language" content="${articleLanguage === 'rw' ? 'Kinyarwanda' : 'English'}" />`,
        `<meta property="og:locale" content="${articleLanguage === 'rw' ? 'rw_RW' : 'en_US'}" />`,
        `<link rel="canonical" href="${escaped.canonicalUrl}" />`,
        ...articleLanguageMetaTags(post, canonicalUrl),
        `<link rel="icon" type="image/jpeg" href="https://www.rubavutoday.com/favicon.jpg" />`,
        `<link rel="apple-touch-icon" href="https://www.rubavutoday.com/favicon.jpg" />`,

        `<meta property="og:type" content="article" />`,
        `<meta property="og:title" content="${escaped.title}" />`,
        `<meta property="og:description" content="${escaped.description}" />`,
        `<meta property="og:image" content="${escaped.ogImage}" />`,
        `<meta property="og:image:secure_url" content="${escaped.ogImage}" />`,
        `<meta property="og:image:alt" content="${escaped.title}" />`,
        `<meta property="og:url" content="${escaped.canonicalUrl}" />`,
        `<meta property="og:site_name" content="Rubavu Today" />`,

        `<meta name="twitter:card" content="summary_large_image" />`,
        `<meta name="twitter:title" content="${escaped.title}" />`,
        `<meta name="twitter:description" content="${escaped.description}" />`,
        `<meta name="twitter:image" content="${escaped.ogImage}" />`,
        `<meta name="twitter:image:alt" content="${escaped.title}" />`,
      ];

      const articleLd = getArticleJsonLd(
        post,
        canonicalUrl,
        ogImage,
        rawTitle,
        rawDescription
      );

      if (escaped.publishedTime) {
        metaTags.push(`<meta property="article:published_time" content="${escaped.publishedTime}" />`);
      }

      if (escaped.author) {
        metaTags.push(`<meta property="article:author" content="${escaped.author}" />`);
      }

      if (escaped.category) {
        metaTags.push(`<meta property="article:section" content="${escaped.category}" />`);
      }

      const frontendUrl = withArticleLanguage(
        post.slug
          ? `${appUrl}/${post.slug}.html`
          : `${appUrl}/post/${post.id}`,
        articleLanguage
      );

      const html = `<!DOCTYPE html>
<html lang="${articleLanguage}">
<head>
<meta charset="utf-8" />
${metaTags.join('\n')}
<script type="application/ld+json">${articleLd}</script>
</head>
<body>
<p>Redirecting to article...</p>
<script>window.location.href=${JSON.stringify(frontendUrl)};</script>
<noscript><meta http-equiv="refresh" content="0;url=${frontendUrl}" /></noscript>
</body>
</html>`;

      res.set({
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'public, max-age=300',
        'Link': `<${canonicalUrl}>; rel="canonical"`,
      });

      return res.send(html);
    } catch (error) {
      console.error('Post SEO page error:', error);
      return res.status(500).send('Unable to load article');
    }
  }
);

app.get(
  '/:slug.html',
  async (req, res) => {
    const slug = String(req.params.slug || '').replace(/\.html$/i, '');
    const requestedLanguage = normalizeArticleLanguage(req.query.lang, 'rw');

    if (!slug) {
      return res.status(404).send('Article not found');
    }

    try {
      const [rows] = await getPool().query(
        `
          SELECT *
          FROM posts
          WHERE slug = ?
            AND language = ?
          LIMIT 1
        `,
        [slug, requestedLanguage]
      );

      if (!rows.length) {
        return res.status(404).send('Article not found');
      }

      if (rows[0].status !== 'approved') {
        return res.status(404).send('Article not found');
      }

      const post = rows[0];
      const appUrl = process.env.PUBLIC_URL || process.env.FRONTEND_URL || 'https://www.rubavutoday.com';
      const backendUrl = process.env.BACKEND_URL || process.env.RENDER_EXTERNAL_URL || `${req.protocol}://${req.get('host')}`;
      const articleLanguage = articleLanguageOf(post);
      const canonical = withArticleLanguage(
        new URL(`/${slug}.html`, appUrl).toString(),
        articleLanguage
      );

      // Serve the metadata page to social crawlers, but let real
      // human visitors reach the React app without hitting a redirect
      // loop (the frontend host proxies .html routes to this backend).
      if (!isSocialCrawler(req)) {
        return res.redirect(
          302,
          withArticleLanguage(`${appUrl}/post/${post.id}`, articleLanguage)
        );
      }

      const ogImage = getArticleImageUrl(
        post.image || post.image_url || post.imageUrl || post.featured_image,
        backendUrl
      );

      const title = escapeHtml(post.seo_title || post.title || 'Rubavu Today');
      const description = escapeHtml(
        getArticleDescription(
          post,
          post.title || 'Rubavu Today',
          post.seo_description || post.excerpt
        )
      );
      const ogImageEscaped = escapeHtml(ogImage);
      const author = escapeHtml(post.Author || 'Rubavu Today');
      const category = escapeHtml(post.category || '');
      const postDate = post.createdDate || post.created_at || post.createdAt || post.date;
      const publishedTime = postDate ? new Date(postDate).toISOString() : '';
      const frontendUrl = withArticleLanguage(
        `${appUrl}/${slug}.html`,
        articleLanguage
      );

      const metaTags = [
        `<title>${title} | Rubavu Today</title>`,
        `<meta name="description" content="${description}" />`,
        post.seo_keywords
          ? `<meta name="keywords" content="${escapeHtml(String(post.seo_keywords).slice(0, 500))}" />`
          : "",
        `<meta name="robots" content="index, follow" />`,
        `<meta name="language" content="${articleLanguage === 'rw' ? 'Kinyarwanda' : 'English'}" />`,
        `<meta property="og:locale" content="${articleLanguage === 'rw' ? 'rw_RW' : 'en_US'}" />`,
        `<link rel="canonical" href="${escapeHtml(canonical)}" />`,
        ...articleLanguageMetaTags(post, canonical),
        `<link rel="icon" type="image/jpeg" href="https://www.rubavutoday.com/favicon.jpg" />`,
        `<link rel="apple-touch-icon" href="https://www.rubavutoday.com/favicon.jpg" />`,
        `<meta property="og:type" content="article" />`,
        `<meta property="og:title" content="${title}" />`,
        `<meta property="og:description" content="${description}" />`,
        `<meta property="og:image" content="${ogImageEscaped}" />`,
        `<meta property="og:image:alt" content="${title}" />`,
        `<meta property="og:url" content="${escapeHtml(canonical)}" />`,
        `<meta property="og:site_name" content="Rubavu Today" />`,
        `<meta name="twitter:card" content="summary_large_image" />`,
        `<meta name="twitter:title" content="${title}" />`,
        `<meta name="twitter:description" content="${description}" />`,
        `<meta name="twitter:image" content="${ogImageEscaped}" />`,
      ];

      const articleLd = getArticleJsonLd(
        post,
        canonical,
        ogImage,
        post.seo_title || post.title || 'Rubavu Today',
        getArticleDescription(
          post,
          post.title || 'Rubavu Today',
          post.seo_description || post.excerpt
        )
      );

      if (publishedTime) {
        metaTags.push(`<meta property="article:published_time" content="${escapeHtml(publishedTime)}" />`);
      }
      if (author) {
        metaTags.push(`<meta property="article:author" content="${author}" />`);
      }
      if (category) {
        metaTags.push(`<meta property="article:section" content="${category}" />`);
      }

      const html = `<!DOCTYPE html>
<html lang="${articleLanguage}">
<head>
<meta charset="utf-8" />
${metaTags.join('\n')}
<script type="application/ld+json">${articleLd}</script>
</head>
<body>
<p>Redirecting to article...</p>
<script>window.location.href=${JSON.stringify(frontendUrl)};</script>
<noscript><meta http-equiv="refresh" content="0;url=${frontendUrl}" /></noscript>
</body>
</html>`;

      res.set({
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'public, max-age=300',
        'Link': `<${canonical}>; rel="canonical"`,
      });

      res.send(html);
    } catch (error) {
      console.error('Slug page error:', error);
      res.status(500).send('Unable to load article');
    }
  }
);

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

function isSocialCrawler(req) {
  const ua = String(
    req.headers['user-agent'] || ''
  );
  if (!ua) return false;

  return /(whatsapp|facebookexternalhit|facebot|twitterbot|telegrambot|slackbot|discordbot|linkedinbot|pinterest|tumblr|skypeuripreview|snapchat|line-poker|viber|wechat|applebot|redditbot|baiduspider|googlebot|bingbot|duckduckbot|yandex|msnbot|ia_archiver|curl|wget|python-requests)/i.test(
    ua
  );
}

function getArticleJsonLd(post, canonicalUrl, image, title, description) {
  const postDate = post.createdDate || post.created_at || post.createdAt || post.date;
  const modifiedDate = post.updatedDate || post.updated_at || post.updatedAt || postDate;
  const publishedTime = postDate ? new Date(postDate).toISOString() : undefined;
  const modifiedTime = modifiedDate ? new Date(modifiedDate).toISOString() : undefined;

  return JSON.stringify({
    '@context': 'https://schema.org',
    '@type': 'NewsArticle',
    headline: title,
    description,
    image: [image],
    url: canonicalUrl,
    ...(publishedTime ? { datePublished: publishedTime } : {}),
    ...(modifiedTime ? { dateModified: modifiedTime } : {}),
    author: {
      '@type': 'Person',
      name: post.Author || post.author || post.author_name || 'Rubavu Today',
    },
    publisher: {
      '@type': 'Organization',
      name: 'Rubavu Today',
      url: 'https://www.rubavutoday.com/',
      logo: {
        '@type': 'ImageObject',
        url: 'https://www.rubavutoday.com/Rubavu.jpeg',
      },
    },
    mainEntityOfPage: {
      '@type': 'WebPage',
      '@id': canonicalUrl,
    },
  }).replace(/</g, '\\u003c');
}

function escapeXml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function getArticleDescription(post, title, seoDescription) {
  const preferred = String(seoDescription || '')
    .replace(/<[^>]*>/g, '')
    .replace(/\s+/g, ' ')
    .trim();

  if (preferred) {
    return preferred.slice(0, 200);
  }

  const rawDescription = String(post.description || post.summary || '')
    .replace(/<[^>]*>/g, '')
    .replace(/\s+/g, ' ')
    .trim();

  return rawDescription.slice(0, 200) || title;
}

function getArticleImageUrl(image, backendUrl) {
  const value = String(image || '').trim();

  if (!value) {
    return 'https://www.rubavutoday.com/Rubavu.jpeg';
  }

  if (/^https?:\/\//i.test(value)) {
    return value.replace(/^http:\/\//i, 'https://');
  }

  return `${backendUrl}${value.startsWith('/') ? '' : '/'}${value}`;
}

/* =========================================================
   CHIEF EDITOR DASHBOARD
========================================================= */

app.get(
  '/api/chief-editor/dashboard',
  requireAuth,
  requirePostManagement,
  async (req, res) => {
    try {
      const pool = getPool();

      const [[totalResult]] =
        await pool.query(
          `
            SELECT COUNT(*) AS total
            FROM posts
          `
        );

      const [[pendingResult]] =
        await pool.query(
          `
            SELECT COUNT(*) AS total
            FROM posts
            WHERE status = 'pending'
          `
        );

      const [[approvedResult]] =
        await pool.query(
          `
            SELECT COUNT(*) AS total
            FROM posts
            WHERE status = 'approved'
          `
        );

      const [[rejectedResult]] =
        await pool.query(
          `
            SELECT COUNT(*) AS total
            FROM posts
            WHERE status = 'rejected'
          `
        );

      const [[draftsResult]] =
        await pool.query(
          `
            SELECT COUNT(*) AS total
            FROM posts
            WHERE status = 'draft'
          `
        );

      const [[viewsResult]] =
        await pool.query(
          `
            SELECT COALESCE(SUM(views), 0) AS total
            FROM posts
          `
        );

      const [[submissionsResult]] =
        await pool.query(
          `
            SELECT COUNT(*) AS total
            FROM posts
            WHERE Author IN (SELECT full_name FROM employees)
          `
        );

      const [[correctionsResult]] =
        await pool.query(
          `
            SELECT COUNT(*) AS total
            FROM posts
            WHERE status = 'rejected'
          `
        );

      const [[approvedTodayResult]] =
        await pool.query(
          `
            SELECT COUNT(*) AS total
            FROM post_status_history
            WHERE new_status = 'approved'
              AND DATE(created_at) = CURDATE()
          `
        );

      const [[rejectedTodayResult]] =
        await pool.query(
          `
            SELECT COUNT(*) AS total
            FROM post_status_history
            WHERE new_status = 'rejected'
              AND DATE(created_at) = CURDATE()
          `
        );

      const [pendingPosts] =
        await pool.query(
          `
            SELECT
              p.*,
              p.Author AS author_name
            FROM posts p
            WHERE p.status = 'pending'
            ORDER BY p.id DESC
          `
        );

      res.json({
        totalPosts:
          Number(
            totalResult.total
          ),

        pendingReview:
          Number(
            pendingResult.total
          ),

        approved:
          Number(
            approvedResult.total
          ),

        rejected:
          Number(
            rejectedResult.total
          ),

        drafts:
          Number(
            draftsResult.total
          ),

        totalViews:
          Number(
            viewsResult.total
          ),

        totalSubmissions:
          Number(
            submissionsResult.total
          ),

        pendingCorrections:
          Number(
            correctionsResult.total
          ),

        approvedToday:
          Number(
            approvedTodayResult.total
          ),

        rejectedToday:
          Number(
            rejectedTodayResult.total
          ),

        publishedToday:
          Number(
            approvedTodayResult.total
          ),

        pendingPosts
      });

    } catch (error) {
      console.error(
        'Chief Editor dashboard error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to fetch dashboard data.'
      });
    }
  }
);

/* =========================================================
   ADMIN POSTS
========================================================= */

app.get(
  '/api/admin/accounts',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const rawPage = Number.parseInt(req.query.page, 10);
      const rawLimit = Number.parseInt(req.query.limit, 10);
      const page = Number.isInteger(rawPage) && rawPage > 0 ? rawPage : 1;
      const limit = Math.min(Math.max(rawLimit || 20, 1), 100);
      const search = String(req.query.search || '').trim();
      const like = `%${search}%`;

      const accountQuery = `
        SELECT id, full_name, email, role_type, status, created_at
        FROM (
          SELECT id, full_name, email, status, created_at, 'employee' AS role_type FROM employees
          UNION ALL
          SELECT id, full_name, email, status, created_at, 'chief_editor' AS role_type FROM chief_editors
          UNION ALL
          SELECT id, full_name, email, status, created_at, 'admin' AS role_type FROM admins
        ) accounts
        WHERE (? = '' OR full_name LIKE ? OR email LIKE ?)
      `;
      const pool = getPool();
      const [[countRow]] = await pool.query(
        `SELECT COUNT(*) AS total FROM (${accountQuery}) matched_accounts`,
        [search, like, like]
      );
      const total = Number(countRow.total || 0);
      const offset = (page - 1) * limit;
      const [accounts] = await pool.query(
        `
          SELECT matched.id, matched.full_name AS name, matched.email, matched.role_type AS role,
            matched.status, matched.created_at,
            COUNT(p.id) AS post_count,
            MAX(COALESCE(p.updated_at, p.createdDate)) AS last_activity
          FROM (${accountQuery}) matched
          LEFT JOIN posts p ON p.Author = matched.full_name
          GROUP BY matched.id, matched.full_name, matched.email, matched.role_type, matched.status, matched.created_at
          ORDER BY matched.full_name ASC, matched.role_type ASC
          LIMIT ? OFFSET ?
        `,
        [search, like, like, limit, offset]
      );

      res.set('Cache-Control', 'no-store, no-cache, must-revalidate');
      res.json({ accounts, total, page, pageCount: Math.ceil(total / limit), limit });
    } catch (error) {
      console.error('Admin accounts error:', error.message);
      res.status(500).json({ error: 'Unable to load accounts.' });
    }
  }
);

app.get(
  '/api/admin/accounts/:role/:id/posts',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const roleTables = {
        employee: 'employees',
        chief_editor: 'chief_editors',
        admin: 'admins',
      };
      const table = roleTables[String(req.params.role || '').toLowerCase()];
      const id = Number.parseInt(req.params.id, 10);
      if (!table || !Number.isInteger(id) || id < 1) {
        return res.status(400).json({ error: 'Valid account role and ID are required.' });
      }

      const rawPage = Number.parseInt(req.query.page, 10);
      const rawLimit = Number.parseInt(req.query.limit, 10);
      const page = Number.isInteger(rawPage) && rawPage > 0 ? rawPage : 1;
      const limit = Math.min(Math.max(rawLimit || 20, 1), 100);
      const search = String(req.query.search || '').trim();
      const status = String(req.query.status || '').trim();
      const category = String(req.query.category || '').trim();
      const [accountRows] = await getPool().query(
        `SELECT id, full_name AS name, email, status, created_at FROM ${table} WHERE id = ? LIMIT 1`,
        [id]
      );
      if (!accountRows.length) return res.status(404).json({ error: 'Account not found.' });

      const account = accountRows[0];
      const conditions = ['p.Author = ?'];
      const params = [account.name];
      const [statRows] = await getPool().query(
        `
          SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN status = 'approved' THEN 1 ELSE 0 END) AS published,
            SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS pending,
            SUM(CASE WHEN status = 'rejected' THEN 1 ELSE 0 END) AS rejected,
            SUM(CASE WHEN status = 'draft' THEN 1 ELSE 0 END) AS drafts
          FROM posts
          WHERE Author = ?
        `,
        [account.name]
      );
      if (search) {
        conditions.push('(p.title LIKE ? OR p.category LIKE ?)');
        const postLike = `%${search}%`;
        params.push(postLike, postLike);
      }
      if (status) {
        conditions.push('p.status = ?');
        params.push(status);
      }
      if (category) {
        conditions.push('p.category = ?');
        params.push(category);
      }
      const whereSql = conditions.join(' AND ');
      const [[countRow]] = await getPool().query(
        `SELECT COUNT(*) AS total FROM posts p WHERE ${whereSql}`,
        params
      );
      const total = Number(countRow.total || 0);
      const offset = (page - 1) * limit;
      const [posts] = await getPool().query(
        `
          SELECT p.id, p.title, p.Author AS author, p.category, p.language, p.amakuru_department, p.status, p.image,
            p.createdDate AS created_at, p.updated_at, p.published_at, p.views
          FROM posts p
          WHERE ${whereSql}
          ORDER BY COALESCE(p.updated_at, p.createdDate) DESC, p.id DESC
          LIMIT ? OFFSET ?
        `,
        [...params, limit, offset]
      );

      res.set('Cache-Control', 'no-store, no-cache, must-revalidate');
      res.json({
        account,
        stats: statRows[0] || { total: 0, published: 0, pending: 0, rejected: 0, drafts: 0 },
        posts,
        total,
        page,
        pageCount: Math.ceil(total / limit),
        limit,
      });
    } catch (error) {
      console.error('Admin account posts error:', error.message);
      res.status(500).json({ error: 'Unable to load account posts.' });
    }
  }
);

app.get(
  '/api/admin/posts',
  requireAuth,
  requirePostManagement,
  async (req, res) => {
    try {
      const filters = parsePostListFilters(req);

      const { rows, total, page, limit } = await queryPostList({ filters });

      if (filters.hasPaging) {
        return res.json({
          posts: rows,
          total,
          page,
          pageCount: Math.ceil(total / limit),
          limit,
        });
      }

      res.json(rows);
    } catch (error) {
      console.error(
        'Admin/Chief Editor fetch all posts error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to fetch posts.'
      });
    }
  }
);

app.get(
  '/api/admin/posts/pending',
  requireAuth,
  requirePostManagement,
  async (req, res) => {
    try {
      const filters = parsePostListFilters(req);

      const { rows, total, page, limit } = await queryPostList({
        fixedWhere: "p.status = 'pending'",
        filters,
      });

      if (filters.hasPaging) {
        return res.json({
          posts: rows,
          total,
          page,
          pageCount: Math.ceil(total / limit),
          limit,
        });
      }

      res.json(rows);
    } catch (error) {
      console.error(
        'Admin/Chief Editor pending posts error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to fetch pending posts.'
      });
    }
  }
);

app.get(
  '/api/admin/posts/:id',
  requireAuth,
  requirePostManagement,
  async (req, res) => {
    try {
      const [rows] =
        await getPool().query(
          `
            SELECT *
            FROM posts
            WHERE id = ?
          `,
          [req.params.id]
        );

      if (!rows.length) {
        return res.status(404).json({
          error: 'Post not found.'
        });
      }

      res.json(rows[0]);

    } catch (error) {
      console.error(
        'Admin fetch single post error:',
        error
      );

      res.status(500).json({
        error: 'Unable to fetch post.'
      });
    }
  }
);

/* =========================================================
   CHIEF EDITOR POSTS
========================================================= */

app.get(
  '/api/chief-editor/posts',
  requireAuth,
  requirePostManagement,
  async (req, res) => {
    try {
      const filters = parsePostListFilters(req);

      const { rows, total, page, limit } = await queryPostList({ filters });

      if (filters.hasPaging) {
        return res.json({
          posts: rows,
          total,
          page,
          pageCount: Math.ceil(total / limit),
          limit,
        });
      }

      res.json(rows);
    } catch (error) {
      console.error(
        'Chief Editor/Admin fetch posts error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to fetch posts.'
      });
    }
  }
);

app.get(
  '/api/chief-editor/posts/pending',
  requireAuth,
  requirePostManagement,
  async (req, res) => {
    try {
      const filters = parsePostListFilters(req);

      const { rows, total, page, limit } = await queryPostList({
        fixedWhere: "p.status = 'pending'",
        filters,
      });

      if (filters.hasPaging) {
        return res.json({
          posts: rows,
          total,
          page,
          pageCount: Math.ceil(total / limit),
          limit,
        });
      }

      res.json(rows);
    } catch (error) {
      console.error(
        'Chief Editor/Admin pending posts error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to fetch pending posts.'
      });
    }
  }
);

/* =========================================================
   APPROVE POST
========================================================= */

app.put(
  '/api/chief-editor/posts/:id/approve',
  requireAuth,
  requirePostManagement,
  async (req, res) => {
    try {
      const {
        id
      } = req.params;

      const pool =
        getPool();

      const [existingRows] =
        await pool.query(
          `
            SELECT *
            FROM posts
            WHERE id = ?
            LIMIT 1
          `,
          [id]
        );

      if (!existingRows.length) {
        return res.status(404).json({
          error:
            'Post not found.'
        });
      }

      const existing =
        existingRows[0];

      if (req.user.role_type === 'employee') {
        const canApprove =
          hasEmployeePermission(req.user, 'approve_posts') ||
          hasEmployeePermission(req.user, 'publish_approve_posts');

        if (!canApprove) {
          return res.status(403).json({
            error: 'You do not have permission to approve posts.'
          });
        }
      }

      if (
        existing.status ===
        'approved'
      ) {
        return res.status(400).json({
          error:
            'This post is already approved.'
        });
      }

      /* An approved Amakuru article is the one every visitor sees, so it has
         to belong to a sub-department. Without this guard a post created as a
         draft (which may be saved without a department) can be published and
         then appear in none of the department pages. */
      if (isAmakuruCategory(existing.category) && !existing.amakuru_department) {
        return res.status(400).json({
          error:
            'Choose an Amakuru department before approving this post.'
        });
      }

      const approverName =
        req.user.full_name ||
        req.user.email ||
        (
          req.user.role_type ===
            'admin'
            ? 'Admin'
            : 'Chief Editor'
        );

      await pool.execute(
        `
          UPDATE posts
          SET
            status = 'approved',
            rejection_reason = NULL,
            approved_by = ?,
            approved_at = NOW(),
            published_at = COALESCE(published_at, NOW())
          WHERE id = ?
        `,
        [
          approverName,
          id
        ]
      );

      const [rows] =
        await pool.query(
          `
            SELECT *
            FROM posts
            WHERE id = ?
          `,
          [id]
        );

      await recordStatusHistory({
        postId: id,
        actorRole: req.user.role_type,
        actorName: approverName,
        previousStatus: existing.status,
        newStatus: 'approved',
      });

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: approverName,
        action: 'post.approve',
        targetType: 'post',
        targetId: id,
        targetTitle: existing.title,
        previousValue: existing.status,
        newValue: 'approved',
      });

      await notifyPostAuthor(existing, {
        type: 'approved',
        title: 'Inkuru yemejwe',
        message: `${approverName} yemeje inkuru yawe: ${existing.title}. Isanzwe ku rubuga rwa Rubavu Today.`,
      });

      await notifyAdmins({
        type: 'approved',
        title: 'Inkuru yemejwe',
        message: `${approverName} yemeje inkuru: ${existing.title}`,
        postId: id,
      });

      await invalidateContentCaches();

      res.json({
        message:
          'Post approved successfully.',
        post:
          rows[0]
      });

    } catch (error) {
      console.error(
        'Approve post error:',
        error
      );

      res.status(500).json({
        error:
          error.message ||
          'Unable to approve post.'
      });
    }
  }
);

/* =========================================================
   REJECT POST
========================================================= */

app.put(
  '/api/chief-editor/posts/:id/reject',
  requireAuth,
  requirePostManagement,
  async (req, res) => {
    try {
      const {
        id
      } = req.params;

      const {
        reason
      } = req.body;

      const pool =
        getPool();

      const [existingRows] =
        await pool.query(
          `
            SELECT *
            FROM posts
            WHERE id = ?
            LIMIT 1
          `,
          [id]
        );

      if (!existingRows.length) {
        return res.status(404).json({
          error:
            'Post not found.'
        });
      }

      if (req.user.role_type === 'employee') {
        if (!hasEmployeePermission(req.user, 'reject_posts')) {
          return res.status(403).json({
            error: 'You do not have permission to reject posts.'
          });
        }
      }

      const rejectionReason =
        reason &&
          String(reason).trim()
          ? String(reason).trim()
          : `Post rejected by ${req.user.role_type ===
            'admin'
            ? 'Admin'
            : 'Chief Editor'
          }.`;

      await pool.execute(
        `
          UPDATE posts
          SET
            status = 'rejected',
            rejection_reason = ?,
            approved_by = NULL,
            approved_at = NULL,
            published_at = NULL
          WHERE id = ?
        `,
        [
          rejectionReason,
          id
        ]
      );

      const [rows] =
        await pool.query(
          `
            SELECT *
            FROM posts
            WHERE id = ?
          `,
          [id]
        );

      await recordStatusHistory({
        postId: id,
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        previousStatus: existing.status,
        newStatus: 'rejected',
        reason: rejectionReason,
      });

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        action: 'post.reject',
        targetType: 'post',
        targetId: id,
        targetTitle: existing.title,
        previousValue: existing.status,
        newValue: 'rejected',
      });

      await notifyPostAuthor(existing, {
        type: 'rejected',
        title: 'Inkuru yanzwe',
        message: `Inkuru yawe yanzwe. Igisubizo: ${rejectionReason}`,
      });

      await notifyAdmins({
        type: 'rejected',
        title: 'Inkuru yanzwe',
        message: `${req.user.full_name || 'Chief Editor'} yanze inkuru: ${existing.title}. Impamvu: ${rejectionReason}`,
        postId: id,
      });

      await invalidateContentCaches();

      res.json({
        message:
          'Post rejected successfully.',
        post:
          rows[0]
      });

    } catch (error) {
      console.error(
        'Reject post error:',
        error
      );

      res.status(500).json({
        error:
          error.message ||
          'Unable to reject post.'
      });
    }
  }
);

/* =========================================================
   RETURN POST TO REVIEW
========================================================= */

app.put(
  '/api/chief-editor/posts/:id/review',
  requireAuth,
  requirePostManagement,
  async (req, res) => {
    try {
      const {
        id
      } = req.params;

      const pool =
        getPool();

      const [existingRows] =
        await pool.query(
          `
            SELECT id, title, Author
            FROM posts
            WHERE id = ?
            LIMIT 1
          `,
          [id]
        );

      if (!existingRows.length) {
        return res.status(404).json({
          error:
            'Post not found.'
        });
      }

      const existing =
        existingRows[0];

      await pool.execute(
        `
          UPDATE posts
          SET
            status = 'pending',
            rejection_reason = NULL,
            approved_by = NULL,
            approved_at = NULL
          WHERE id = ?
        `,
        [id]
      );

      const [rows] =
        await pool.query(
          `
            SELECT *
            FROM posts
            WHERE id = ?
          `,
          [id]
        );

      await recordStatusHistory({
        postId: id,
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        previousStatus: existing.status,
        newStatus: 'pending',
      });

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        action: 'post.review',
        targetType: 'post',
        targetId: id,
        targetTitle: existing.title,
        previousValue: existing.status,
        newValue: 'pending',
      });

      await notifyPostAuthor(existing, {
        type: 'feedback',
        title: 'Inkuru isubijwe ku ntego',
        message: `Inkuru yawe: ${existing.title}, yasubijwe gukurikirana. Nyungure hanyuma usubire uyitange.`,
      });

      await invalidateContentCaches();

      res.json({
        message:
          'Post returned to pending review.',
        post:
          rows[0]
      });

    } catch (error) {
      console.error(
        'Return post to review error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to return post to review.'
      });
    }
  }
);

/* =========================================================
   CREATE POST
========================================================= */

app.post(
  '/api/posts',
  requireAuth,
  postImageUpload,
  async (req, res) => {
    try {
      const {
        title,
        category,
        language,
        amakuru_department,
        description,
        youtube_url,
        youtube_url_1,
        youtube_url_2,
        youtube_urls,
        youtubeUrls,
        author,
        tags,
        location,
        summary,
        subtitle,
        excerpt,
        seo_title,
        seo_description,
        seo_keywords,
        status
      } = req.body;

      let youtubeUrlsList = [];
      try {
        youtubeUrlsList = extractYouTubeUrlsFromRequest(req.body);
      } catch (e) {
        return res.status(400).json({ error: e.message || 'Invalid YouTube URL.' });
      }
      const youtubeUrlsValue = normalizeYouTubeUrlsForStorage(youtubeUrlsList);
      const youtubeUrlValue = youtubeUrlsList[0] || youtube_url || null;

      const incomingImages = [
        ...((req.files && req.files.image) || []),
        ...((req.files && req.files.images) || [])
      ];

      const postImageError = validatePostImages(incomingImages);

      if (postImageError) {
        return res.status(400).json({ error: postImageError });
      }

      const isEmployee =
        req.user.role_type ===
        'employee';

      const requestedStatus =
        String(status || '')
          .trim()
          .toLowerCase();

      /* Drafts are intentionally allowed to be incomplete so an employee
         can save a headline now and finish the article later. Anything
         that is going to be reviewed still needs the required fields. */
      const isDraftRequest =
        requestedStatus ===
        'draft';

      const articleLanguage =
        normalizeArticleLanguage(language, isDraftRequest ? 'rw' : null);

      if (!articleLanguage) {
        return res.status(400).json({
          error: 'Choose the article language before submitting.'
        });
      }

      const requestedDepartment = String(amakuru_department || '').trim();
      const amakuruDepartment = isAmakuruCategory(category)
        ? normalizeAmakuruDepartment(requestedDepartment)
        : null;

      if (isAmakuruCategory(category) && requestedDepartment && !amakuruDepartment) {
        return res.status(400).json({
          error: 'Choose a valid Amakuru department.'
        });
      }

      if (isAmakuruCategory(category) && !isDraftRequest && !amakuruDepartment) {
        return res.status(400).json({
          error: 'Choose an Amakuru department before submitting this post.'
        });
      }

      if (
        !title ||
        !category ||
        (
          !description &&
          !isDraftRequest
        )
      ) {
        return res.status(400).json({
          error:
            'Title, category, and description are required.'
        });
      }

      if (String(title).length > ARTICLE_TITLE_MAX_LENGTH) {
        return res.status(400).json({
          error: ARTICLE_TITLE_MAX_MESSAGE
        });
      }

      let imageUrl = null;
      let images = [];

      const rawBlocks = sanitizeContentBlocks(req.body.content_blocks);
      let blocks = rawBlocks
        ? rawBlocks.map((block) => ({ ...block }))
        : null;

      const featuredFile =
        req.files &&
          req.files.image &&
          req.files.image[0]
          ? req.files.image[0]
          : null;

      const galleryFiles =
        req.files &&
          req.files.images
          ? req.files.images
          : [];

      if (featuredFile) {
        try {
          const result = await uploadToCloudinary(
            featuredFile.buffer,
            'rubavu-today/posts'
          );

          imageUrl = result.secure_url;

          console.log(
            `[cloudinary] Post image uploaded: ${imageUrl}`
          );

        } catch (uploadError) {
          console.error(
            '[cloudinary] Post image upload failed:',
            uploadError
          );

          return res.status(500).json({
            error:
              'Failed to upload image to Cloudinary.'
          });
        }
      }

      const uploadedUrls = [];

      if (galleryFiles.length > 0) {
        try {
          for (const file of galleryFiles) {
            try {
              const result = await uploadToCloudinary(
                file.buffer,
                'rubavu-today/posts'
              );

              uploadedUrls.push(result.secure_url);
            } catch (fileError) {
              console.error(
                '[cloudinary] One extra post image failed:',
                fileError
              );

              uploadedUrls.push(null);
            }
          }

          console.log(
            `[cloudinary] ${uploadedUrls.filter(Boolean).length} extra post images uploaded`
          );

        } catch (uploadError) {
          console.error(
            '[cloudinary] Extra post images upload failed:',
            uploadError
          );

          return res.status(500).json({
            error:
              'Failed to upload post images to Cloudinary.'
          });
        }
      }

      if (blocks) {
        blocks = resolveBlockImages(blocks, uploadedUrls);

        images = images.concat(
          blocks
            .filter((block) => block.type === 'image' && block.url)
            .map((block) => block.url)
        );

        if (!imageUrl) {
          imageUrl = pickHeaderImage(blocks, null);
        }
      } else {
        images = images.concat(uploadedUrls.filter(Boolean));

        if (!imageUrl && uploadedUrls.length > 0) {
          imageUrl = uploadedUrls[0];
        }
      }

      const imagesJson = images.length > 0
        ? JSON.stringify(images)
        : null;

      const blocksJson = blocks && blocks.length > 0
        ? JSON.stringify(blocks)
        : null;

      /* Security: an employee may never post under someone else's name.
         Admins and Chief Editors may still set the byline explicitly. */
      const authorName =
        isEmployee
          ? req.user.full_name ||
            req.user.email ||
            'Admin'
          : author &&
              String(author).trim()
            ? String(author).trim()
            : req.user.full_name ||
              req.user.email ||
              'Admin';

      let postStatus =
        'pending';

      if (
        isEmployee
      ) {
        if (isDraftRequest) {
          postStatus = 'draft';
        }
      } else if (
        req.user.role_type ===
        'admin' ||
        req.user.role_type ===
        'chief_editor'
      ) {
        postStatus =
          'approved';
      }

      const approvedBy =
        postStatus ===
          'approved'
          ? req.user.full_name ||
          req.user.email ||
          null
          : null;

      const approvedAt =
        postStatus ===
          'approved'
          ? new Date()
          : null;

      const authorProfileImage =
        req.user.profile_image ||
        null;

      const tagsValue = tags !== undefined && String(tags).trim()
        ? String(tags).slice(0, 500)
        : null;

      const locationValue = location !== undefined && String(location).trim()
        ? String(location).slice(0, 255)
        : null;

      const summaryValue = summary !== undefined && String(summary).trim()
        ? String(summary).slice(0, 2000)
        : null;

      const subtitleValue = subtitle !== undefined && String(subtitle).trim()
        ? String(subtitle).slice(0, 500)
        : null;

      const excerptValue = excerpt !== undefined && String(excerpt).trim()
        ? String(excerpt).slice(0, 2000)
        : null;

      const seoTitleValue = seo_title !== undefined && String(seo_title).trim()
        ? String(seo_title).slice(0, 255)
        : null;

      const seoDescriptionValue = seo_description !== undefined && String(seo_description).trim()
        ? String(seo_description).slice(0, 2000)
        : null;

      const seoKeywordsValue = seo_keywords !== undefined && String(seo_keywords).trim()
        ? String(seo_keywords).slice(0, 500)
        : null;

      const publishedAtValue = postStatus === 'approved'
        ? new Date()
        : null;

      const [result] =
        await getPool().execute(
          `
            INSERT INTO posts
            (
              title,
              slug,
              category,
              language,
              amakuru_department,
              description,
              image,
              images,
              content_blocks,
              createdDate,
              youtube_url,
              youtube_urls,
              Author,
              author_profile_image,
              status,
              tags,
              location,
              summary,
              subtitle,
              excerpt,
              seo_title,
              seo_description,
              seo_keywords,
              published_at,
              rejection_reason,
              approved_by,
              approved_at,
              author_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)
          `,
          [
            String(title).trim(),
            '',
            String(category).trim(),
            articleLanguage,
            amakuruDepartment,
            description
              ? String(description)
              : '',
            imageUrl,
            imagesJson,
            blocksJson,
            new Date(),
            youtubeUrlValue || null,
            youtubeUrlsValue ? JSON.stringify(youtubeUrlsValue) : null,
            authorName,
            authorProfileImage,
            postStatus,
            tagsValue,
            locationValue,
            summaryValue,
            subtitleValue,
            excerptValue,
            seoTitleValue,
            seoDescriptionValue,
            seoKeywordsValue,
            publishedAtValue,
            approvedBy,
            approvedAt,
            ['employee', 'chief_editor'].includes(req.user.role_type)
              ? req.user.id
              : null
          ]
        );

      const generatedSlug = await ensureUniqueSlug(String(title).trim(), result.insertId);

      await getPool().execute(
        `
          UPDATE posts
          SET slug = ?
          WHERE id = ?
        `,
        [generatedSlug, result.insertId]
      );

      if (
        postStatus !== 'draft' &&
        ['employee', 'chief_editor'].includes(req.user.role_type)
      ) {
        await getPool().execute(
          `
            UPDATE posts
            SET submitted_at = ?
            WHERE id = ?
          `,
          [
            new Date().toISOString().slice(0, 19).replace('T', ' '),
            result.insertId,
          ]
        );
      }

      const [rows] =
        await getPool().query(
          `
            SELECT *
            FROM posts
            WHERE id = ?
          `,
          [result.insertId]
        );

      if (postStatus === 'pending') {
        await notifyChiefEditorsAboutPost(
          result.insertId,
          String(title).trim(),
          authorName
        );

        await notifyAdmins({
          type: 'submitted',
          title: 'Inkuru nshya yatanzwe',
          message: `${authorName} yatanze inkuru: ${String(title).trim()}`,
          postId: result.insertId,
        });
      }

      await recordStatusHistory({
        postId: result.insertId,
        actorRole: req.user.role_type,
        actorName: authorName || req.user.full_name || req.user.email,
        previousStatus: null,
        newStatus: postStatus,
      });

      if (postStatus === 'approved') {
        await invalidateContentCaches();
      }

      res.status(201).json({
        message:
          postStatus ===
            'pending'
            ? 'Post submitted successfully and is waiting for Admin or Chief Editor approval.'
            : postStatus === 'draft'
              ? 'Draft saved successfully.'
              : 'Post published successfully.',
        post:
          rows[0]
      });

    } catch (error) {
      console.error(
        'Create post error:',
        error
      );

      res.status(500).json({
        error:
          error.message ||
          'Unable to create post.'
      });
    }
  }
);

/* =========================================================
   UPDATE POST
========================================================= */

app.put(
  '/api/posts/:id',
  requireAuth,
  postImageUpload,
  async (req, res) => {
    try {
      const {
        id
      } = req.params;

      const incomingImages = [
        ...((req.files && req.files.image) || []),
        ...((req.files && req.files.images) || [])
      ];

      const postImageError = validatePostImages(incomingImages);

      if (postImageError) {
        return res.status(400).json({ error: postImageError });
      }

      const {
        title,
        category,
        language,
        amakuru_department,
        description,
        youtube_url,
        author,
        tags,
        location,
        summary,
        subtitle,
        excerpt,
        seo_title,
        seo_description,
        seo_keywords,
        status
      } = req.body;

      const encodedStatus = String(
        status || ''
      ).trim().toLowerCase();

      const userRole =
        String(
          req.user?.role_type || ''
        ).trim();

      const pool =
        getPool();

      const [existingRows] =
        await pool.query(
          `
            SELECT *
            FROM posts
            WHERE id = ?
          `,
          [id]
        );

      if (!existingRows.length) {
        return res.status(404).json({
          error:
            'Post not found.'
        });
      }

      const existing =
        existingRows[0];

      const requestedArticleLanguage =
        normalizeArticleLanguage(language, null);

      if (language !== undefined && !requestedArticleLanguage) {
        return res.status(400).json({
          error: 'Choose a valid article language.'
        });
      }

      const updatedLanguage =
        requestedArticleLanguage ||
        normalizeArticleLanguage(existing.language, 'rw');

      const featuredFile =
        req.files &&
          req.files.image &&
          req.files.image[0]
          ? req.files.image[0]
          : null;

      const galleryFiles =
        req.files &&
          req.files.images
          ? req.files.images
          : [];

      const requestedTextUpdate =
        title !== undefined ||
        category !== undefined ||
        language !== undefined ||
        description !== undefined ||
        youtube_url !== undefined ||
        author !== undefined ||
        tags !== undefined ||
        location !== undefined ||
        summary !== undefined ||
        subtitle !== undefined ||
        excerpt !== undefined ||
        seo_title !== undefined ||
        seo_description !== undefined ||
        seo_keywords !== undefined ||
        amakuru_department !== undefined ||
        status !== undefined ||
        req.body.content_blocks !== undefined;

      const requestedImageUpdate = Boolean(featuredFile || galleryFiles.length > 0);

      if (
        userRole === 'employee'
      ) {
        const capabilities = buildPostCapabilities(req.user, existing);
        const employeeOwnsPost = capabilities.isOwner;

        /* Text fields and images are gated separately so an employee can be
           allowed to rewrite copy without touching artwork, and vice versa. */
        if (
          requestedTextUpdate &&
          !capabilities.canEditText
        ) {
          return res.status(403).json({
            error: requestedImageUpdate && !capabilities.canEditImage
              ? 'You do not have permission to edit this post.'
              : employeeOwnsPost
                ? 'You do not have permission to edit your pending post.'
                : 'You do not have permission to edit this post.'
          });
        }

        if (
          requestedImageUpdate &&
          !capabilities.canEditImage
        ) {
          return res.status(403).json({
            error:
              'You do not have permission to change this post image.'
          });
        }

        /* Status transitions stay a separate grant: seeing a post never lets an
           employee move it into (or out of) publication. */
        if (
          encodedStatus &&
          encodedStatus !== normalizePostStatus(existing.status) &&
          ['approved', 'rejected', 'pending'].includes(encodedStatus)
        ) {
          const canApprove =
            hasEmployeePermission(req.user, 'approve_posts') ||
            hasEmployeePermission(req.user, 'publish_approve_posts');
          const canReject = hasEmployeePermission(req.user, 'reject_posts');
          const targetIsApproved = encodedStatus === 'approved';

          if (
            (targetIsApproved && !canApprove) ||
            (encodedStatus === 'rejected' && !canReject)
          ) {
            return res.status(403).json({
              error:
                'You do not have permission to change the post status.'
            });
          }
        }
      }

      if (
        !['admin', 'chief_editor'].includes(userRole) &&
        userRole !== 'employee'
      ) {
        return res.status(403).json({
          error:
            'You are not allowed to edit posts.'
        });
      }

      let imageUrl =
        existing.image;

      let images = [];

      try {
        const parsed =
          existing.images
            ? JSON.parse(existing.images)
            : [];

        images = Array.isArray(parsed)
          ? parsed
          : [];
      } catch (e) {
        images = [];
      }

      let existingBlocks = null;

      try {
        const parsedBlocks =
          existing.content_blocks
            ? JSON.parse(existing.content_blocks)
            : null;

        existingBlocks = Array.isArray(parsedBlocks)
          ? parsedBlocks
          : null;
      } catch (e) {
        existingBlocks = null;
      }

      const incomingBlocks = sanitizeContentBlocks(req.body.content_blocks);
      const blocksChanged =
        req.body.content_blocks !== undefined &&
        req.body.content_blocks !== '';

      let blocks = blocksChanged ? incomingBlocks : existingBlocks;

      if (featuredFile) {
        try {
          const result = await uploadToCloudinary(
            featuredFile.buffer,
            'rubavu-today/posts'
          );

          imageUrl = result.secure_url;

          console.log(
            `[cloudinary] Updated post image: ${imageUrl}`
          );

        } catch (uploadError) {
          console.error(
            '[cloudinary] Post image upload failed:',
            uploadError
          );

          return res.status(500).json({
            error:
              'Failed to upload image to Cloudinary.'
          });
        }
      }

      const uploadedUrls = [];

      if (galleryFiles.length > 0) {
        try {
          for (const file of galleryFiles) {
            try {
              const result = await uploadToCloudinary(
                file.buffer,
                'rubavu-today/posts'
              );

              uploadedUrls.push(result.secure_url);
            } catch (fileError) {
              console.error(
                '[cloudinary] One extra post image failed:',
                fileError
              );

              uploadedUrls.push(null);
            }
          }

          console.log(
            `[cloudinary] ${uploadedUrls.filter(Boolean).length} extra post images uploaded`
          );

        } catch (uploadError) {
          console.error(
            '[cloudinary] Extra post images upload failed:',
            uploadError
          );

          return res.status(500).json({
            error:
              'Failed to upload post images to Cloudinary.'
          });
        }
      }

      if (blocks) {
        blocks = resolveBlockImages([...blocks], uploadedUrls);

        images = blocks
          .filter((block) => block.type === 'image' && block.url)
          .map((block) => block.url);

        if (!imageUrl) {
          imageUrl = pickHeaderImage(blocks, existing.image);
        }
      } else if (galleryFiles.length > 0) {
        images = images.concat(uploadedUrls.filter(Boolean));

        if (!imageUrl && uploadedUrls.length > 0) {
          imageUrl = uploadedUrls[0];
        }
      }

      const imagesJson = images.length > 0
        ? JSON.stringify(images)
        : null;

      const blocksJson = blocks && blocks.length > 0
        ? JSON.stringify(blocks)
        : null;

      const hasYouTubeUpdate =
        req.body.youtube_url !== undefined ||
        req.body.youtubeUrl !== undefined ||
        req.body.youtube_url_1 !== undefined ||
        req.body.youtube_url1 !== undefined ||
        req.body.youtubeUrl1 !== undefined ||
        req.body.youtube_url_2 !== undefined ||
        req.body.youtube_url2 !== undefined ||
        req.body.youtubeUrl2 !== undefined ||
        req.body.youtube_url_3 !== undefined ||
        req.body.youtube_url3 !== undefined ||
        req.body.youtubeUrl3 !== undefined ||
        req.body.youtube_url_4 !== undefined ||
        req.body.youtube_url4 !== undefined ||
        req.body.youtubeUrl4 !== undefined ||
        req.body.youtube_url_5 !== undefined ||
        req.body.youtube_url5 !== undefined ||
        req.body.youtubeUrl5 !== undefined ||
        req.body.youtube_urls !== undefined ||
        req.body.youtubeUrls !== undefined ||
        req.body.youtube_videos !== undefined;

      let existingYoutubeUrls = null;
      try {
        const parsedExistingUrls = existing.youtube_urls
          ? JSON.parse(existing.youtube_urls)
          : null;
        existingYoutubeUrls = Array.isArray(parsedExistingUrls)
          ? parsedExistingUrls
          : null;
      } catch {
        existingYoutubeUrls = null;
      }

      let updatedYoutubeUrls = existingYoutubeUrls;
      let updatedYoutubeUrl = existing.youtube_url || null;

      if (hasYouTubeUpdate) {
        let youtubeUrlsList = [];
        try {
          youtubeUrlsList = extractYouTubeUrlsFromRequest(req.body);
        } catch (e) {
          return res.status(400).json({ error: e.message || 'Invalid YouTube URL.' });
        }
        updatedYoutubeUrls = normalizeYouTubeUrlsForStorage(youtubeUrlsList);
        updatedYoutubeUrl = updatedYoutubeUrls ? updatedYoutubeUrls[0] : null;
      }

      const updatedCategory = category !== undefined && String(category).trim()
        ? String(category).trim()
        : existing.category;
      const departmentInput = req.body.amakuru_department !== undefined
        ? req.body.amakuru_department
        : existing.amakuru_department;
      const departmentValue = String(departmentInput || '').trim();
      const amakuruDepartment = isAmakuruCategory(updatedCategory)
        ? normalizeAmakuruDepartment(departmentValue)
        : null;

      /* Security: employees keep their own byline, so the nickname shown
         on the article always belongs to the signed-in reporter. */
      const updatedAuthor =
        userRole === 'employee'
          ? req.user.full_name ||
            req.user.email ||
            existing.Author
          : author !==
              undefined &&
              String(author).trim()
            ? String(author).trim()
            : existing.Author;

      let updatedStatus =
        existing.status;

      let approvedBy =
        existing.approved_by;

      let approvedAt =
        existing.approved_at;

      let rejectionReason =
        existing.rejection_reason;

      if (
        req.user.role_type ===
        'employee'
      ) {
        if (encodedStatus === 'draft') {
          updatedStatus = 'draft';
        } else {
          updatedStatus = 'pending';
        }

        approvedBy =
          null;

        approvedAt =
          null;

        rejectionReason =
          null;
      }

      if (
        req.user.role_type ===
        'admin' ||
        req.user.role_type ===
        'chief_editor'
      ) {
        const requestedStatus = String(
          req.body?.status || ''
        ).trim().toLowerCase();

        const validStatuses = [
          'approved',
          'pending',
          'rejected',
        ];

        let nextStatus = existing.status;

        if (validStatuses.includes(requestedStatus)) {
          nextStatus = requestedStatus;
        } else if (existing.status === 'approved') {
          nextStatus = 'approved';
        }

        updatedStatus = nextStatus;

        if (nextStatus === 'approved') {
          approvedBy =
            req.user.full_name ||
            req.user.email;

          approvedAt =
            existing.approved_at ||
            new Date();

          rejectionReason =
            null;
        } else if (nextStatus === 'rejected') {
          approvedBy = null;
          approvedAt = null;
          rejectionReason =
            existing.rejection_reason ||
            'Post was sent back for revision.';
        } else {
          approvedBy = null;
          approvedAt = null;
          rejectionReason = null;
        }
      }

      const departmentRequired = requiresAmakuruDepartmentOnUpdate({
        category: updatedCategory,
        updatedStatus,
      });

      if (isAmakuruCategory(updatedCategory) && departmentValue && !amakuruDepartment) {
        return res.status(400).json({
          error: 'Choose a valid Amakuru department.'
        });
      }

      if (departmentRequired && !amakuruDepartment) {
        return res.status(400).json({
          error: 'Choose an Amakuru department before submitting this post.'
        });
      }

      /* A draft may be saved incomplete, but an article that goes to
         review must have readable content. */
      const nextDescription =
        description !== undefined
          ? String(description || '')
          : String(existing.description || '');

      const hasBody =
        Boolean(nextDescription.trim()) ||
        Boolean(blocks && blocks.length);

      if (
        updatedStatus === 'pending' &&
        !hasBody
      ) {
        return res.status(400).json({
          error:
            'Add the article text before sending it for review.'
        });
      }

      const incomingTitle = title !== undefined && String(title).trim()
        ? String(title).trim()
        : existing.title;

      if (String(incomingTitle).length > ARTICLE_TITLE_MAX_LENGTH) {
        return res.status(400).json({
          error: ARTICLE_TITLE_MAX_MESSAGE
        });
      }

      const nextSlug = existing.slug || await ensureUniqueSlug(incomingTitle, Number(id));
      const normalizedUpdatedSlug = String(incomingTitle).trim()
        ? await ensureUniqueSlug(incomingTitle, Number(id))
        : nextSlug;

      const tagsValue = tags !== undefined
        ? (String(tags).trim() ? String(tags).slice(0, 500) : null)
        : existing.tags || null;

      const locationValue = location !== undefined
        ? (String(location).trim() ? String(location).slice(0, 255) : null)
        : existing.location || null;

      const summaryValue = summary !== undefined
        ? (String(summary).trim() ? String(summary).slice(0, 2000) : null)
        : existing.summary || null;

      const subtitleValue = subtitle !== undefined
        ? (String(subtitle).trim() ? String(subtitle).slice(0, 500) : null)
        : existing.subtitle || null;

      const excerptValue = excerpt !== undefined
        ? (String(excerpt).trim() ? String(excerpt).slice(0, 2000) : null)
        : existing.excerpt || null;

      const seoTitleValue = seo_title !== undefined
        ? (String(seo_title).trim() ? String(seo_title).slice(0, 255) : null)
        : existing.seo_title || null;

      const seoDescriptionValue = seo_description !== undefined
        ? (String(seo_description).trim() ? String(seo_description).slice(0, 2000) : null)
        : existing.seo_description || null;

      const seoKeywordsValue = seo_keywords !== undefined
        ? (String(seo_keywords).trim() ? String(seo_keywords).slice(0, 500) : null)
        : existing.seo_keywords || null;

      const publishedAtValue = updatedStatus === 'approved'
        ? (existing.published_at || new Date())
        : null;

      await pool.execute(
        `
          UPDATE posts
          SET
            title = ?,
            slug = ?,
            category = ?,
            language = ?,
            amakuru_department = ?,
            description = ?,
            image = ?,
            images = ?,
            content_blocks = ?,
            youtube_url = ?,
            youtube_urls = ?,
            Author = ?,
            status = ?,
            tags = ?,
            location = ?,
            summary = ?,
            subtitle = ?,
            excerpt = ?,
            seo_title = ?,
            seo_description = ?,
            seo_keywords = ?,
            published_at = ?,
            updated_at = NOW(),
            rejection_reason = ?,
            approved_by = ?,
            approved_at = ?
          WHERE id = ?
        `,
        [
          incomingTitle,
          normalizedUpdatedSlug,

          updatedCategory,

          updatedLanguage,

          amakuruDepartment,

          description !== undefined
            ? description
            : existing.description,

          imageUrl,

          imagesJson,

          blocksJson,

          updatedYoutubeUrl,

          updatedYoutubeUrls
            ? JSON.stringify(updatedYoutubeUrls)
            : null,

          updatedAuthor,

          updatedStatus,

          tagsValue,

          locationValue,

          summaryValue,

          subtitleValue,

          excerptValue,

          seoTitleValue,

          seoDescriptionValue,

          seoKeywordsValue,

          publishedAtValue,

          rejectionReason,

          approvedBy,

          approvedAt,

          id
        ]
      );

      const isOwnDraft =
        existing.status === 'draft' &&
        updatedStatus === 'pending' &&
        ['employee', 'chief_editor'].includes(req.user.role_type) &&
        (
          Number(existing.author_id) === Number(req.user.id) ||
          (!existing.author_id && [req.user.full_name, req.user.email]
            .filter(Boolean)
            .includes(existing.Author))
        );

      if (isOwnDraft) {
        await pool.execute(
          `
            UPDATE posts SET submitted_at = ?
            WHERE id = ? AND submitted_at IS NULL
          `,
          [
            new Date().toISOString().slice(0, 19).replace('T', ' '),
            id,
          ]
        );
      }

      const [rows] =
        await pool.query(
          `
            SELECT *
            FROM posts
            WHERE id = ?
          `,
          [id]
        );

      if (
        req.user.role_type === 'employee' &&
        updatedStatus === 'pending'
      ) {
        await notifyChiefEditorsAboutPost(
          id,
          incomingTitle,
          updatedAuthor || req.user.full_name || req.user.email
        );

        await notifyAdmins({
          type: 'submitted',
          title: 'Inkuru yasubijwe',
          message: `${updatedAuthor || req.user.full_name || req.user.email} yasubije inkuru: ${incomingTitle}`,
          postId: id,
        });
      }

      if (
        updatedStatus !== existing.status
      ) {
        const reasonForHistory =
          updatedStatus === 'rejected'
            ? (req.body?.reason
              ? String(req.body.reason).trim()
              : existing.rejection_reason || null)
            : null;

        await recordStatusHistory({
          postId: id,
          actorRole: req.user.role_type,
          actorName: req.user.full_name || req.user.email,
          previousStatus: existing.status,
          newStatus: updatedStatus,
          reason: reasonForHistory,
        });

        if (
          req.user.role_type === 'admin' ||
          req.user.role_type === 'chief_editor'
        ) {
          await recordAudit({
            actorRole: req.user.role_type,
            actorName: req.user.full_name || req.user.email,
            action: 'post.status',
            targetType: 'post',
            targetId: id,
            targetTitle: incomingTitle,
            previousValue: existing.status,
            newValue: updatedStatus,
          });
        }
      }

      await invalidateContentCaches();

      res.json({
        message:
          req.user.role_type ===
            'employee'
            ? updatedStatus === 'draft'
              ? 'Draft saved successfully.'
              : 'Post updated and sent back for Admin or Chief Editor approval.'
            : 'Post updated successfully.',
        post:
          rows[0]
      });

    } catch (error) {
      console.error(
        'Update post error:',
        error
      );

      res.status(500).json({
        error:
          error.message ||
          'Unable to update post.'
      });
    }
  }
);

/* =========================================================
   DELETE POST
========================================================= */

app.delete(
  '/api/posts/:id',
  requireAuth,
  async (req, res) => {
    try {
      const {
        id
      } = req.params;

      const pool =
        getPool();

      const [existing] =
        await pool.query(
          `
            SELECT id, image, Author, status
            FROM posts
            WHERE id = ?
          `,
          [id]
        );

      if (!existing.length) {
        return res.status(404).json({
          error:
            'Post not found.'
        });
      }

      const post =
        existing[0];

      if (
        req.user.role_type ===
        'employee'
      ) {
        const capabilities = buildPostCapabilities(req.user, post);

        /* Never removable by an employee: anything already published. */
        if (
          normalizePostStatus(post.status) === 'approved'
        ) {
          return res.status(403).json({
            error:
              'Published posts cannot be deleted. Ask the Chief Editor or Admin for help.'
          });
        }

        /* Own posts need "Delete Own Pending Post"; other people's posts need
           the separate, stronger "Delete Any Post" grant. */
        if (
          !capabilities.canDelete
        ) {
          return res.status(403).json({
            error: capabilities.isOwner
              ? 'You do not have permission to delete your post.'
              : 'You do not have permission to delete this post.'
          });
        }
      } else if (
        req.user.role_type !== 'admin' &&
        req.user.role_type !== 'chief_editor'
      ) {
        return res.status(403).json({
          error:
            'You are not allowed to delete posts.'
        });
      }

      await pool.execute(
        `
          DELETE FROM posts
          WHERE id = ?
        `,
        [id]
      );

      if (
        req.user.role_type === 'admin' ||
        req.user.role_type === 'chief_editor'
      ) {
        await recordAudit({
          actorRole: req.user.role_type,
          actorName: req.user.full_name || req.user.email,
          action: 'post.delete',
          targetType: 'post',
          targetId: id,
          targetTitle: existing[0].Author || String(id),
          previousValue: `status=${existing[0].status || 'unknown'}`,
        });
      }

      await invalidateContentCaches();

      res.json({
        message:
          'Post deleted successfully.'
      });

    } catch (error) {
      console.error(
        'Delete post error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to delete post.'
      });
    }
  }
);

/* =========================================================
   MY POSTS
   ========================================================= */

/* Card-level projection for the "View all posts" management list. Selecting
   p.* here shipped the heavy per-post MEDIUMTEXT blobs (content_blocks,
   images) for every article in the database, which turned one workspace load
   into an ~1.8 MB response and starved the browser. This list only renders
   cards, so the blobs are omitted and the full record is fetched on demand
   through GET /api/my-posts/:id. `author_id` is kept because it drives the
   backend capability map, and `Author` is kept for the author lookup. */
const EMPLOYEE_ALL_POSTS_SELECT = `
  p.id,
  p.author_id,
  p.title,
  p.slug,
                    p.category,
                    p.language,
                    p.amakuru_department,
  p.status,
  p.image,
      p.youtube_url,
      p.youtube_urls,
      p.Author,
      p.Author AS author_name,
      p.author_profile_image,
      p.createdDate,
      SUBSTRING(p.description, 1, 600) AS description
`;

app.get(
  '/api/my-posts',
  requireAuth,
  async (req, res) => {
    try {
      if (
        req.user.role_type !==
        'employee'
      ) {
        return res.status(403).json({
          error:
            'Employee permission required.'
        });
      }

      const authorName =
        req.user.full_name ||
        req.user.email;

      /* "scope=all" is only honoured when the admin explicitly granted
         "View All Posts". Requesting it without the permission silently falls
         back to the employee's own posts, so the API can never be used to widen
         visibility. */
      const wantsAllPosts = ['all', 'true', '1'].includes(
        String(req.query.scope || '').trim().toLowerCase()
      );

      const canViewAllPosts = isPrivilegedRole(req.user)
        || hasEmployeePermission(req.user, 'view_all_posts');

      const scopeAll = wantsAllPosts && canViewAllPosts;

      const filters = parsePostListFilters(req);

      /* Own-post matching covers the numeric owner column *and* the legacy
         author text column, so employees keep their history across the
         author_id migration and never lose access to their own posts. */
      const ownPostsWhere =
        '(p.author_id = ? OR p.Author = ? OR p.Author = ?)';

      const ownPostsParams =
        authorName === req.user.email
          ? [req.user.id, authorName]
          : [req.user.id, authorName, req.user.email];

      const { rows, total, page, limit } = await queryPostList({
        fixedWhere: scopeAll ? '1=1' : ownPostsWhere,
        fixedParams: scopeAll ? [] : ownPostsParams,
        filters,
        /* The "own posts" list stays full-fidelity because the article
           details modal reads content_blocks. Only the "all posts" list is
           projected down to card columns. */
        selectFields: scopeAll ? EMPLOYEE_ALL_POSTS_SELECT : undefined,
      });

      /* Every post carries the backend-authoritative action map so the
         dashboard renders exactly the buttons the API will accept. */
      const posts = withPostCapabilities(req.user, rows);

      if (filters.hasPaging) {
        return res.json({
          posts,
          total,
          page,
          pageCount: Math.ceil(total / limit),
          limit,
          scope: scopeAll ? 'all' : 'own',
          permissions: req.user.permissions || {},
        });
      }

      res.json(posts);

    } catch (error) {
      console.error(
        'Fetch employee posts error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to fetch your posts.'
      });
    }
  }
);

/* Single-post read for the employee workspace. Mirrors the list rules: an
   employee may open their own post, or any post when "View All Posts" is
   granted. Every other post stays closed. */
app.get(
  '/api/my-posts/:id',
  requireAuth,
  async (req, res) => {
    try {
      if (
        req.user.role_type !==
        'employee'
      ) {
        return res.status(403).json({
          error:
            'Employee permission required.'
        });
      }

      const [rows] = await getPool().query(
        `SELECT * FROM posts WHERE id = ? LIMIT 1`,
        [req.params.id]
      );

      if (!rows.length) {
        return res.status(404).json({
          error: 'Post not found.'
        });
      }

      const capabilities = buildPostCapabilities(req.user, rows[0]);

      if (!capabilities.canView) {
        return res.status(403).json({
          error: 'You do not have permission to view this post.'
        });
      }

      const [post] = withPostCapabilities(req.user, rows);

      res.json(post);
    } catch (error) {
      console.error(
        'Fetch employee post error:',
        error
      );

      res.status(500).json({
        error: 'Unable to fetch this post.'
      });
    }
  }
);

/* =========================================================
   NOTIFICATIONS
========================================================= */

function notificationRecipientFilter(user) {
  const id = Number(user?.id) || 0;

  return {
    recipientType: String(user?.role_type || 'employee'),
    recipientId: id,
  };
}

async function notificationQuery(user, { unreadOnly = false, limit = 100 } = {}) {
  const { recipientType, recipientId } = notificationRecipientFilter(user);

  let where = `
    (recipient_type = ?
      AND (recipient_id = ? OR recipient_id = 0))
  `;
  const params = [recipientType, recipientId];

  if (unreadOnly) {
    where += ` AND read_flag = 0`;
  }

  const [rows] = await getPool().query(
    `
      SELECT
        id,
        recipient_type,
        recipient_id,
        type,
        title,
        message,
        post_id,
        read_flag,
        created_at
      FROM notifications
      WHERE ${where}
      ORDER BY created_at DESC, id DESC
      LIMIT ?
    `,
    [...params, limit]
  );

  return rows;
}

app.get(
  '/api/notifications',
  requireAuth,
  async (req, res) => {
    try {
      const rows = await notificationQuery(req.user, { limit: 100 });
      res.json(rows);
    } catch (error) {
      console.error(
        'Fetch notifications error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to fetch notifications.'
      });
    }
  }
);

app.get(
  '/api/notifications/unread-count',
  requireAuth,
  async (req, res) => {
    try {
      const { recipientType, recipientId } = notificationRecipientFilter(req.user);

      const [rows] = await getPool().query(
        `
          SELECT COUNT(*) AS unread
          FROM notifications
          WHERE (recipient_type = ?
              AND (recipient_id = ? OR recipient_id = 0))
            AND read_flag = 0
        `,
        [recipientType, recipientId]
      );

      res.json({ unread: Number(rows[0]?.unread || 0) });
    } catch (error) {
      console.error(
        'Fetch unread notification count error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to fetch unread count.'
      });
    }
  }
);

app.put(
  '/api/notifications/:id/read',
  requireAuth,
  async (req, res) => {
    try {
      const { id } = req.params;
      const { recipientType, recipientId } = notificationRecipientFilter(req.user);

      const [result] = await getPool().execute(
        `
          UPDATE notifications
          SET read_flag = 1
          WHERE id = ?
            AND recipient_type = ?
            AND (recipient_id = ? OR recipient_id = 0)
        `,
        [id, recipientType, recipientId]
      );

      if (result.affectedRows === 0) {
        return res.status(404).json({
          error:
            'Notification not found.'
        });
      }

      res.json({
        message:
          'Notification marked as read.',
        id
      });
    } catch (error) {
      console.error(
        'Mark notification read error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to update notification.'
      });
    }
  }
);

app.put(
  '/api/notifications/read-all',
  requireAuth,
  async (req, res) => {
    try {
      const { recipientType, recipientId } = notificationRecipientFilter(req.user);

      await getPool().execute(
        `
          UPDATE notifications
          SET read_flag = 1
          WHERE recipient_type = ?
            AND (recipient_id = ? OR recipient_id = 0)
            AND read_flag = 0
        `,
        [recipientType, recipientId]
      );

      res.json({
        message:
          'All notifications marked as read.'
      });
    } catch (error) {
      console.error(
        'Mark all notifications read error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to update notifications.'
      });
    }
  }
);

/* =========================================================
   CATEGORIES
   Public read of the canonical category list + admin CRUD.
   posts.category remains a plain string for compatibility.
========================================================= */

app.get(
  '/api/categories',
  async (req, res) => {
    try {
      const articleLanguage = normalizeArticleLanguage(req.query.language, 'rw');
      const rows = await withCache(
        `pub:categories:${articleLanguage}`,
        PUBLIC_CACHE_TTL.categories,
        async () => {
          const [result] = await getPool().query(
            `
          SELECT
            c.id,
            c.name,
            c.slug,
            c.icon,
            c.color,
            c.description,
            c.sort_order,
            c.active,
            COUNT(p.id) AS postCount
          FROM categories c
          LEFT JOIN posts p ON p.category = c.name
            AND p.status = 'approved'
            AND p.language = ?
          WHERE c.active = 1
          GROUP BY c.id, c.name, c.slug, c.icon, c.color, c.description, c.sort_order, c.active
          ORDER BY c.sort_order ASC, c.id ASC
        `,
            [articleLanguage]
          );

          return result;
        }
      );

      setPublicCacheHeaders(res, {
        maxAge: 600,
        sMaxAge: 1800,
        swr: 3600,
      });

      res.json(rows);
    } catch (error) {
      console.error('Fetch categories error:', error);
      res.status(500).json({
        error: 'Unable to fetch categories.'
      });
    }
  }
);

app.get(
  '/api/categories/:slug',
  async (req, res) => {
    try {
      const { slug } = req.params;
      const articleLanguage = normalizeArticleLanguage(req.query.language, 'rw');

      const body = await withCache(
        `pub:category:v4:${articleLanguage}:${String(slug)}`,
        PUBLIC_CACHE_TTL.categoryDetail,
        async () => {
          const [rows] = await getPool().query(
            `
          SELECT
            c.id,
            c.name,
            c.slug,
            c.icon,
            c.color,
            c.description,
            c.sort_order,
            c.active,
            COUNT(p.id) AS postCount
          FROM categories c
          LEFT JOIN posts p ON p.category = c.name
            AND p.status = 'approved'
            AND p.language = ?
          WHERE c.slug = ? AND c.active = 1
          GROUP BY c.id, c.name, c.slug, c.icon, c.color, c.description, c.sort_order, c.active
          LIMIT 1
        `,
            [articleLanguage, String(slug)]
          );

          if (!rows.length) {
            return { notFound: true };
          }

          const category = rows[0];

          const { rows: postRows } = await queryPostList({
            fixedWhere: "p.status = 'approved'",
            filters: addMaxRowsFilter({
              category: category.name,
              language: articleLanguage,
            }),
            selectFields: `
          p.id,
          p.title,
          p.slug,
          p.category,
          p.language,
          p.amakuru_department,
          p.image,
          p.createdDate,
          p.youtube_url,
          p.youtube_urls,
          p.Author,
          p.author_profile_image,
          p.status,
          SUBSTRING(p.description, 1, 400) AS description
        `,
          });

          const posts = await attachPostAuthors(postRows);

          return { category, posts };
        }
      );

      if (body.notFound) {
        return res.status(404).json({ error: 'Category not found.' });
      }

      setPublicCacheHeaders(res, {
        maxAge: 300,
        sMaxAge: 600,
        swr: 1200,
      });

      res.json(body);
    } catch (error) {
      console.error('Fetch category error:', error);
      res.status(500).json({ error: 'Unable to fetch category.' });
    }
  }
);

app.post(
  '/api/categories',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const { name, slug, icon, color, description, sort_order, active } = req.body || {};

      if (!name || !String(name).trim()) {
        return res.status(400).json({ error: 'Category name is required.' });
      }

      const categoryName = String(name).trim().slice(0, 100);
      const categorySlug = String(slug || '').trim() || slugifyTitle(categoryName);

      await getPool().execute(
        `
          INSERT INTO categories (name, slug, icon, color, description, sort_order, active)
          VALUES (?, ?, ?, ?, ?, ?, ?)
        `,
        [
          categoryName,
          categorySlug,
          icon ? String(icon).slice(0, 64) : null,
          color ? String(color).slice(0, 100) : null,
          description ? String(description).slice(0, 500) : null,
          Number.isFinite(Number(sort_order)) ? Number(sort_order) : 0,
          active === false || active === 0 ? 0 : 1,
        ]
      );

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        action: 'category.create',
        targetType: 'category',
        targetTitle: categoryName,
        newValue: categoryName,
      });

      await invalidateCategories();

      res.status(201).json({ message: 'Category created successfully.' });
    } catch (error) {
      if (error.code === 'ER_DUP_ENTRY') {
        return res.status(409).json({ error: 'A category with that name or slug already exists.' });
      }
      console.error('Create category error:', error);
      res.status(500).json({ error: 'Unable to create category.' });
    }
  }
);

app.put(
  '/api/categories/:id',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const { id } = req.params;
      const { name, slug, icon, color, description, sort_order, active } = req.body || {};

      const [existingRows] = await getPool().query(
        `SELECT * FROM categories WHERE id = ? LIMIT 1`,
        [id]
      );

      if (!existingRows.length) {
        return res.status(404).json({ error: 'Category not found.' });
      }

      const existing = existingRows[0];
      const newName = name !== undefined ? String(name).trim().slice(0, 100) : existing.name;
      const newSlug = slug !== undefined ? String(slug).trim() : existing.slug;
      const newIcon = icon !== undefined
        ? (String(icon).trim() ? String(icon).slice(0, 64) : null)
        : existing.icon;
      const newColor = color !== undefined
        ? (String(color).trim() ? String(color).slice(0, 100) : null)
        : existing.color;
      const newDescription = description !== undefined
        ? (String(description).trim() ? String(description).slice(0, 500) : null)
        : existing.description;
      const newSortOrder = sort_order !== undefined
        ? (Number.isFinite(Number(sort_order)) ? Number(sort_order) : existing.sort_order)
        : existing.sort_order;
      const newActive = active !== undefined ? (active === false || active === 0 ? 0 : 1) : existing.active;

      await getPool().execute(
        `
          UPDATE categories
          SET name = ?, slug = ?, icon = ?, color = ?, description = ?, sort_order = ?, active = ?
          WHERE id = ?
        `,
        [newName, newSlug || slugifyTitle(newName), newIcon, newColor, newDescription, newSortOrder, newActive, id]
      );

      if (newName !== existing.name) {
        await getPool().execute(
          `UPDATE posts SET category = ? WHERE category = ?`,
          [newName, existing.name]
        );
      }

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        action: 'category.update',
        targetType: 'category',
        targetId: id,
        targetTitle: existing.name,
        previousValue: existing.name,
        newValue: newName,
      });

      await invalidateCategories();

      res.json({ message: 'Category updated successfully.' });
    } catch (error) {
      if (error.code === 'ER_DUP_ENTRY') {
        return res.status(409).json({ error: 'A category with that name or slug already exists.' });
      }
      console.error('Update category error:', error);
      res.status(500).json({ error: 'Unable to update category.' });
    }
  }
);

app.delete(
  '/api/categories/:id',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const { id } = req.params;

      const [existingRows] = await getPool().query(
        `SELECT * FROM categories WHERE id = ? LIMIT 1`,
        [id]
      );

      if (!existingRows.length) {
        return res.status(404).json({ error: 'Category not found.' });
      }

      const existing = existingRows[0];

      const [postRows] = await getPool().query(
        `SELECT COUNT(*) AS count FROM posts WHERE category = ?`,
        [existing.name]
      );

      const inUse = Number(postRows[0]?.count || 0) > 0;

      if (inUse) {
        await getPool().execute(
          `UPDATE categories SET active = 0 WHERE id = ?`,
          [id]
        );

        await recordAudit({
          actorRole: req.user.role_type,
          actorName: req.user.full_name || req.user.email,
          action: 'category.update',
          targetType: 'category',
          targetId: id,
          targetTitle: existing.name,
          previousValue: 'active',
          newValue: 'inactive (in use, kept for existing posts)',
        });

        await invalidateCategories();

        return res.json({ message: 'Icyiciro gikoreshwa, nuko cyahagaritswe mu mbuga ngororamubiri ariko cyakomeje ku nkuru zisanzwe.' });
      }

      await getPool().execute(
        `DELETE FROM categories WHERE id = ?`,
        [id]
      );

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        action: 'category.delete',
        targetType: 'category',
        targetId: id,
        targetTitle: existingRows[0].name,
        previousValue: existingRows[0].name,
      });

      await invalidateCategories();

      res.json({ message: 'Category deleted successfully.' });
    } catch (error) {
      console.error('Delete category error:', error);
      res.status(500).json({ error: 'Unable to delete category.' });
    }
  }
);

/* =========================================================
   MEDIA LIBRARY
========================================================= */

app.get(
  '/api/media-library',
  requireAuth,
  async (req, res) => {
    try {
      const pool = getPool();
      let rows = [];

      if (
        req.user.role_type === 'admin' ||
        req.user.role_type === 'chief_editor'
      ) {
        [rows] = await pool.query(
          `
            SELECT *
            FROM media_library
            ORDER BY created_at DESC, id DESC
          `
        );
      } else {
        [rows] = await pool.query(
          `
            SELECT *
            FROM media_library
            WHERE employee_id = ?
            ORDER BY created_at DESC, id DESC
          `,
          [req.user.id]
        );
      }

      res.json(rows);
    } catch (error) {
      console.error(
        'Fetch media library error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to fetch media library.'
      });
    }
  }
);

app.post(
  '/api/media-library',
  requireAuth,
  upload.single('image'),
  async (req, res) => {
    try {
      if (!req.file || !req.file.buffer) {
        return res.status(400).json({
          error:
            'No image file was uploaded.'
        });
      }

      const result = await uploadToCloudinary(
        req.file.buffer,
        'rubavu-today/media'
      );

      const imageUrl = result.secure_url;
      const publicId = result.public_id || null;
      const filename = req.file.originalname || 'image';

      const [insertResult] = await getPool().execute(
        `
          INSERT INTO media_library
          (
            employee_id,
            employee_name,
            image_url,
            public_id,
            filename
          )
          VALUES (?, ?, ?, ?, ?)
        `,
        [
          req.user.role_type === 'employee'
            ? req.user.id
            : null,
          req.user.full_name || req.user.email || null,
          imageUrl,
          publicId,
          filename,
        ]
      );

      const [rows] = await getPool().query(
        `
          SELECT *
          FROM media_library
          WHERE id = ?
        `,
        [insertResult.insertId]
      );

      res.status(201).json({
        message:
          'Image uploaded to the media library.',
        media: rows[0]
      });
    } catch (error) {
      console.error(
        'Media library upload error:',
        error
      );

      res.status(500).json({
        error:
          error.message ||
          'Unable to upload image.'
      });
    }
  }
);

app.delete(
  '/api/media-library/:id',
  requireAuth,
  async (req, res) => {
    try {
      const { id } = req.params;
      const pool = getPool();

      const [rows] = await pool.query(
        `
          SELECT id, public_id
          FROM media_library
          WHERE id = ?
        `,
        [id]
      );

      if (!rows.length) {
        return res.status(404).json({
          error:
            'Media item not found.'
        });
      }

      const media = rows[0];

      if (
        req.user.role_type === 'employee'
      ) {
        const [owner] = await pool.query(
          `
            SELECT id, employee_id
            FROM media_library
            WHERE id = ?
          `,
          [id]
        );

        if (
          owner[0].employee_id !== req.user.id
        ) {
          return res.status(403).json({
            error:
              'You can only delete images you uploaded.'
          });
        }
      }

      if (media.public_id) {
        try {
          await cloudinary.uploader.destroy(media.public_id);
        } catch (destroyError) {
          console.warn(
            '[media] Cloudinary destroy failed (row will still be deleted):',
            destroyError.message
          );
        }
      }

      await pool.execute(
        `
          DELETE FROM media_library
          WHERE id = ?
        `,
        [id]
      );

      res.json({
        message:
          'Image deleted from the media library.'
      });
    } catch (error) {
      console.error(
        'Media library delete error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to delete image.'
      });
    }
  }
);

/* =========================================================
   DAILY TASKS + PERFORMANCE TRACKING
   Employee and chief-editor roles get a persistent 24h
   task cycle (target = 3 articles) with a live countdown
   and a personal weekly report. Admins can view a weekly
   performance report for every writer and chief editor.
========================================================= */

app.get(
  '/api/tasks/daily',
  requireAuth,
  async (req, res) => {
    try {
      if (!['employee', 'chief_editor'].includes(req.user.role_type)) {
        return res.status(403).json({
          error: 'Daily tasks are only available to writers and chief editors.'
        });
      }

      const state = await getDailyTaskState(req.user);

      res.set(
        'Cache-Control',
        'no-store, no-cache, must-revalidate'
      );

      res.json(state);
    } catch (error) {
      console.error(
        'Daily task state error:',
        error.message
      );

      res.status(500).json({
        error: 'Failed to load daily task state.'
      });
    }
  }
);

app.get(
  '/api/tasks/my-performance',
  requireAuth,
  async (req, res) => {
    try {
      if (!['employee', 'chief_editor'].includes(req.user.role_type)) {
        return res.status(403).json({
          error: 'Performance reports are only available to writers and chief editors.'
        });
      }

      const report = await getMyWeeklyPerformance(req.user);

      res.set(
        'Cache-Control',
        'no-store, no-cache, must-revalidate'
      );

      res.json(report);
    } catch (error) {
      console.error(
        'My performance report error:',
        error.message
      );

      res.status(500).json({
        error: 'Failed to load performance report.'
      });
    }
  }
);

app.get(
  '/api/admin/performance/daily',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const data = await getAdminDailyPerformance({
        role: String(req.query.role || 'all'),
      });

      res.set('Cache-Control', 'no-store, no-cache, must-revalidate');
      res.json(data);
    } catch (error) {
      console.error('Admin daily performance error:', error.message);
      res.status(500).json({ error: 'Failed to load daily performance.' });
    }
  }
);

app.get(
  '/api/admin/analytics/visitors',
  (req, res, next) => {
    console.info('[analytics] Admin visitor request received', {
      method: req.method,
      path: req.path,
      authorizationHeaderPresent: Boolean(req.headers.authorization),
    });
    next();
  },
  requireAuth,
  requireAdmin,
  async (req, res) => {
    let propertyConfigured = false;
    let credentialsDetected = false;
    try {
      propertyConfigured = Boolean(getPropertyId());
    } catch (error) {
      propertyConfigured = false;
    }
    credentialsDetected = hasAnalyticsCredentials();
    console.info('[analytics] Admin visitor endpoint called', {
      preset: String(req.query.preset || 'today'),
      propertyConfigured,
      credentialsDetected,
    });

    try {
      const data = await getVisitorAnalytics({
        preset: String(req.query.preset || 'today'),
      });
      console.info('[analytics] Admin visitor endpoint success');
      res.set('Cache-Control', 'private, max-age=300');
      res.json(data);
    } catch (error) {
      console.error('Admin visitor analytics error:', {
        code: error.code || 'GA_API_ERROR',
        message: error.message || 'Unknown Google Analytics error',
        status: error.response?.status || error.status || undefined,
        details: error.details || undefined,
      });
      const status = [
        'GA_PROPERTY_MISSING',
        'GA_PROPERTY_INVALID',
        'GA_CREDENTIALS_MISSING',
        'GA_CREDENTIALS_INCOMPLETE',
        'GA_CONFIG_INVALID',
      ].includes(error.code) ? 503 : 502;
      const diagnostic = {
        GA_PROPERTY_MISSING: 'GA_PROPERTY_ID missing.',
        GA_PROPERTY_INVALID: 'GA_PROPERTY_ID must be the numeric GA4 Property ID.',
        GA_CREDENTIALS_MISSING: 'Google credentials missing.',
        GA_CREDENTIALS_INCOMPLETE: 'Google credentials incomplete.',
        GA_CONFIG_INVALID: 'Google credentials configuration is invalid.',
      }[error.code] || 'Google Analytics Data API unavailable.';
      res.status(status).json({
        error: 'Google Analytics ntiboneka ubu.',
        diagnostic,
        code: error.code || 'GA_API_ERROR',
      });
    }
  }
);

app.get(
  '/api/admin/analytics',
  (req, res, next) => {
    console.info('[analytics] Admin dashboard request received', {
      method: req.method,
      path: req.path,
      authorizationHeaderPresent: Boolean(req.headers.authorization),
    });
    next();
  },
  requireAuth,
  requireAdmin,
  async (req, res) => {
    let propertyConfigured = false;
    try {
      propertyConfigured = Boolean(getPropertyId());
    } catch (error) {
      propertyConfigured = false;
    }
    const credentialsDetected = hasAnalyticsCredentials();
    console.info('[analytics] Admin dashboard endpoint called', {
      startDate: String(req.query.startDate || ''),
      endDate: String(req.query.endDate || ''),
      propertyConfigured,
      credentialsDetected,
    });

    try {
      const data = await getAdminAnalytics({
        startDate: String(req.query.startDate || ''),
        endDate: String(req.query.endDate || ''),
      });
      res.set('Cache-Control', 'private, max-age=60');
      res.json(data);
    } catch (error) {
      console.error('Admin analytics error:', {
        code: error.code || 'GA_API_ERROR',
        message: error.message || 'Unknown Google Analytics error',
        status: error.response?.status || error.status || undefined,
        details: error.details || undefined,
      });
      const status = [
        'GA_PROPERTY_MISSING',
        'GA_PROPERTY_INVALID',
        'GA_CREDENTIALS_MISSING',
        'GA_CREDENTIALS_INCOMPLETE',
        'GA_CONFIG_INVALID',
      ].includes(error.code) ? 503 : 502;
      const diagnostic = {
        GA_PROPERTY_MISSING: 'GA_PROPERTY_ID missing.',
        GA_PROPERTY_INVALID: 'GA_PROPERTY_ID must be the numeric GA4 Property ID.',
        GA_CREDENTIALS_MISSING: 'Google credentials missing.',
        GA_CREDENTIALS_INCOMPLETE: 'Google credentials incomplete.',
        GA_CONFIG_INVALID: 'Google credentials configuration is invalid.',
      }[error.code] || 'Google Analytics Data API unavailable.';
      res.status(status).json({
        error: 'Google Analytics ntiboneka ubu.',
        diagnostic,
        code: error.code || 'GA_API_ERROR',
      });
    }
  }
);

app.get(
  '/api/admin/performance/weekly',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const report = await getAdminWeeklyReport({
        role: String(req.query.role || 'all'),
        start: String(req.query.start || ''),
        end: String(req.query.end || ''),
      });

      res.set('Cache-Control', 'no-store, no-cache, must-revalidate');
      res.json(report);
    } catch (error) {
      console.error(
        'Admin weekly performance error:',
        error.message
      );

      res.status(500).json({
        error: 'Failed to load weekly performance report.'
      });
    }
  }
);

app.get(
  '/api/admin/performance/summary',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const data = await getAdminPerformanceSummary({
        role: String(req.query.role || 'all'),
        start: String(req.query.start || ''),
        end: String(req.query.end || ''),
      });

      res.set('Cache-Control', 'no-store, no-cache, must-revalidate');
      res.json(data);
    } catch (error) {
      console.error(
        'Admin performance summary error:',
        error.message
      );

      res.status(500).json({
        error: 'Failed to load performance summary.'
      });
    }
  }
);

/* =========================================================
   COMMENTS
========================================================= */

app.get(
  '/api/comments/:postId',
  async (req, res) => {
    try {
      const deviceId =
        String(
          req.query.device_id ||
          ''
        ).slice(0, 64) || null;

      const [rows] =
        await getPool().query(
          `
            SELECT
              c.*,
              COUNT(
                CASE
                  WHEN r.reaction = 'like'
                  THEN 1
                END
              ) AS likes,
              COUNT(
                CASE
                  WHEN r.reaction =
                    'dislike'
                  THEN 1
                END
              ) AS dislikes,
              MAX(
                CASE
                  WHEN r.device_id = ?
                  THEN r.reaction
                END
              ) AS my_reaction
            FROM comments c
            LEFT JOIN comment_reactions r
              ON r.comment_id = c.id
            WHERE c.post_id = ?
            GROUP BY c.id
            ORDER BY c.created_at ASC
          `,
          [deviceId, req.params.postId]
        );

      res.set(
        'Cache-Control',
        'no-store, no-cache, must-revalidate'
      );
      res.json(rows);

    } catch (error) {
      console.error(
        'Fetch comments error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to fetch comments.'
      });
    }
  }
);

app.post(
  '/api/comments/:id/reaction',
  async (req, res) => {
    try {
      const {
        id
      } = req.params;

      const deviceId = String(
        req.body?.device_id || ''
      ).slice(0, 64);

      const action = String(
        req.body?.action || 'none'
      );

      if (!deviceId) {
        return res.status(400).json({
          error:
            'Device ID is required.'
        });
      }

      if (
        action !== 'like' &&
        action !== 'dislike' &&
        action !== 'none'
      ) {
        return res.status(400).json({
          error:
            'Invalid action.'
        });
      }

      const pool =
        getPool();

      const [existing] =
        await pool.query(
          `
            SELECT id
            FROM comments
            WHERE id = ?
          `,
          [id]
        );

      if (!existing.length) {
        return res.status(404).json({
          error:
            'Comment not found.'
        });
      }

      if (action === 'none') {
        await pool.execute(
          `
            DELETE FROM comment_reactions
            WHERE comment_id = ?
              AND device_id = ?
          `,
          [id, deviceId]
        );
      } else {
        await pool.execute(
          `
            INSERT INTO comment_reactions
              (comment_id, device_id, reaction)
            VALUES (?, ?, ?)
            ON DUPLICATE KEY UPDATE
              reaction = VALUES(reaction)
          `,
          [id, deviceId, action]
        );
      }

      const [counts] =
        await pool.query(
          `
            SELECT
              COUNT(
                CASE
                  WHEN reaction = 'like'
                  THEN 1
                END
              ) AS likes,
              COUNT(
                CASE
                  WHEN reaction = 'dislike'
                  THEN 1
                END
              ) AS dislikes,
              MAX(
                CASE
                  WHEN device_id = ?
                  THEN reaction
                END
              ) AS my_reaction
            FROM comment_reactions
            WHERE comment_id = ?
          `,
          [deviceId, id]
        );

      res.json({
        likes: counts[0].likes || 0,
        dislikes: counts[0].dislikes || 0,
        my_reaction:
          counts[0].my_reaction || null
      });

    } catch (error) {
      console.error(
        'Set comment reaction error:',
        error
      );

      res.status(500).json({
        error:
          error.message ||
          'Unable to update reaction.'
      });
    }
  }
);

app.post(
  '/api/comments',
  async (req, res) => {
    try {
      const {
        post_id,
        name,
        comment,
        parent_id
      } = req.body;

      if (
        !post_id ||
        !name ||
        !comment
      ) {
        return res.status(400).json({
          error:
            'Missing fields.'
        });
      }

      const [result] =
        await getPool().execute(
          `
            INSERT INTO comments
            (
              post_id,
              name,
              comment,
              parent_id,
              likes,
              dislikes
            )
            VALUES (?, ?, ?, ?, 0, 0)
          `,
          [
            post_id,
            String(name).trim(),
            String(comment).trim(),
            parent_id || null
          ]
        );

      const [rows] =
        await getPool().query(
          `
            SELECT *
            FROM comments
            WHERE id = ?
          `,
          [result.insertId]
        );

      res.status(201).json(
        rows[0]
      );

    } catch (error) {
      console.error(
        'Create comment error:',
        error
      );

      res.status(500).json({
        error:
          error.message ||
          'Unable to create comment.'
      });
    }
  }
);

/* List ALL comments across every post, with the related post title/slug and
   live like/dislike counts. Used by the Admin and Chief Editor dashboards so
   moderators can see every reader comment and delete any of them. Only the
   Admin / Chief Editor roles may access it (matches requirePostManagement). */
app.get(
  '/api/comments',
  requireAuth,
  requirePostManagement,
  async (req, res) => {
    try {
      const [rows] =
        await getPool().query(
          `
            SELECT
              c.*,
              p.title AS post_title,
              p.slug AS post_slug,
              COUNT(
                CASE
                  WHEN r.reaction = 'like'
                  THEN 1
                END
              ) AS like_count,
              COUNT(
                CASE
                  WHEN r.reaction = 'dislike'
                  THEN 1
                END
              ) AS dislike_count
            FROM comments c
            LEFT JOIN posts p
              ON p.id = c.post_id
            LEFT JOIN comment_reactions r
              ON r.comment_id = c.id
            GROUP BY c.id
            ORDER BY c.created_at DESC
          `
        );

      res.set(
        'Cache-Control',
        'no-store, no-cache, must-revalidate'
      );

      res.json(rows);

    } catch (error) {
      console.error(
        'Fetch all comments error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to fetch all comments.'
      });
    }
  }
);

app.delete(
  '/api/comments/:id',
  requireAuth,
  requirePostManagement,
  async (req, res) => {
    try {
      const {
        id
      } = req.params;

      const pool =
        getPool();

      const [existing] =
        await pool.query(
          `
            SELECT id
            FROM comments
            WHERE id = ?
          `,
          [id]
        );

      if (!existing.length) {
        return res.status(404).json({
          error:
            'Comment not found.'
        });
      }

      await pool.execute(
        `
          DELETE FROM comments
          WHERE id = ?
        `,
        [id]
      );

      res.json({
        message:
          'Comment deleted successfully.'
      });

    } catch (error) {
      console.error(
        'Delete comment error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to delete comment.'
      });
    }
  }
);

/* =========================================================
   ADMIN AUDIT LOG
   Paginated, filterable read of the audit trail.
========================================================= */

app.get(
  '/api/admin/audit-log',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const pool = getPool();

      const page = Math.max(parseInt(req.query.page, 10) || 1, 1);
      const limit = Math.min(parseInt(req.query.limit, 10) || 30, 100);
      const action = req.query.action ? String(req.query.action).trim() : '';
      const actor = req.query.actor ? String(req.query.actor).trim() : '';
      const targetType = req.query.target_type ? String(req.query.target_type).trim() : '';
      const from = req.query.from ? String(req.query.from).trim() : '';
      const to = req.query.to ? String(req.query.to).trim() : '';

      const conditions = ['1=1'];
      const params = [];

      if (action) {
        conditions.push('action = ?');
        params.push(action);
      }

      if (actor) {
        conditions.push('actor_name LIKE ?');
        params.push(`%${actor}%`);
      }

      if (targetType) {
        conditions.push('target_type = ?');
        params.push(targetType);
      }

      if (from) {
        conditions.push('created_at >= ?');
        params.push(from);
      }

      if (to) {
        conditions.push('created_at <= ?');
        params.push(to);
      }

      const whereSql = conditions.join(' AND ');
      const offset = (page - 1) * limit;

      const [[{ total }]] = await pool.query(
        `SELECT COUNT(*) AS total FROM audit_log WHERE ${whereSql}`,
        params
      );

      const [rows] = await pool.query(
        `
          SELECT id, actor_role, actor_name, action, target_type, target_id, target_title,
                 previous_value, new_value, created_at
          FROM audit_log
          WHERE ${whereSql}
          ORDER BY id DESC
          LIMIT ${limit} OFFSET ${offset}
        `,
        params
      );

      res.json({
        entries: rows,
        total,
        page,
        pageCount: Math.max(Math.ceil(total / limit), 1),
        limit,
      });
    } catch (error) {
      console.error('Audit log fetch error:', error);
      res.status(500).json({ error: 'Unable to fetch audit log.' });
    }
  }
);

/* =========================================================
   ADMIN REPORTS
   Aggregations used by the admin Reports dashboard.
========================================================= */

app.get(
  '/api/admin/reports',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const pool = getPool();

      const [byEmployee] = await pool.query(
        `
          SELECT
            Author AS author,
            COUNT(*) AS total,
            SUM(status = 'pending') AS pending,
            SUM(status = 'approved') AS approved,
            SUM(status = 'rejected') AS rejected,
            SUM(status = 'draft') AS drafts,
            COALESCE(SUM(views), 0) AS views
          FROM posts
          GROUP BY Author
          ORDER BY total DESC
          LIMIT 100
        `
      );

      const [byCategory] = await pool.query(
        `
          SELECT
            category,
            COUNT(*) AS total,
            COALESCE(SUM(views), 0) AS views
          FROM posts
          GROUP BY category
          ORDER BY total DESC
        `
      );

      const [byStatus] = await pool.query(
        `
          SELECT
            status,
            COUNT(*) AS total
          FROM posts
          GROUP BY status
          ORDER BY total DESC
        `
      );

      const [byMonth] = await pool.query(
        `
          SELECT
            DATE_FORMAT(createdDate, '%Y-%m') AS month,
            COUNT(*) AS total,
            COALESCE(SUM(views), 0) AS views
          FROM posts
          WHERE DATE_FORMAT(createdDate, '%Y-%m') >= DATE_FORMAT(DATE_SUB(CURDATE(), INTERVAL 12 MONTH), '%Y-%m')
          GROUP BY month
          ORDER BY month ASC
        `
      );

      const [activity] = await pool.query(
        `
          SELECT
            DATE(created_at) AS day,
            COUNT(*) AS total
          FROM post_status_history
          WHERE created_at >= DATE_SUB(CURDATE(), INTERVAL 30 DAY)
          GROUP BY day
          ORDER BY day ASC
        `
      );

      const [[totals]] = await pool.query(
        `
          SELECT
            COUNT(*) AS total,
            SUM(status = 'pending') AS pending,
            SUM(status = 'approved') AS approved,
            SUM(status = 'rejected') AS rejected,
            SUM(status = 'draft') AS drafts,
            COALESCE(SUM(views), 0) AS views
          FROM posts
        `
      );

      const [auditRecent] = await pool.query(
        `
          SELECT
            actor_role,
            actor_name,
            action,
            target_type,
            target_title,
            previous_value,
            new_value,
            created_at
          FROM audit_log
          ORDER BY id DESC
          LIMIT 50
        `
      );

      res.json({
        totals: {
          total: Number(totals.total || 0),
          pending: Number(totals.pending || 0),
          approved: Number(totals.approved || 0),
          rejected: Number(totals.rejected || 0),
          drafts: Number(totals.drafts || 0),
          views: Number(totals.views || 0),
        },
        byEmployee,
        byCategory,
        byStatus,
        byMonth,
        activity,
        auditRecent,
      });
    } catch (error) {
      console.error('Admin reports error:', error);
      res.status(500).json({
        error: 'Unable to fetch reports.'
      });
    }
  }
);

/* =========================================================
   ADVERTISEMENTS
========================================================= */

app.get(
  '/api/advertisements',
  async (req, res) => {
    try {
      const rows = await withCache(
        'pub:ads',
        PUBLIC_CACHE_TTL.ads,
        async () => {
          const [result] =
            await getPool().query(
              `
            SELECT *
            FROM advertisements
            ORDER BY id DESC
          `
            );

          return result;
        }
      );

      setPublicCacheHeaders(res, {
        maxAge: 120,
        sMaxAge: 600,
        swr: 600,
      });

      res.json(rows);

    } catch (error) {
      console.error(
        'Fetch advertisements error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to fetch advertisements.'
      });
    }
  }
);

app.post(
  '/api/advertisements',
  requireAuth,
  requireAdmin,
  upload.single('image'),
  async (req, res) => {
    try {
      const {
        title,
        description,
        target_url,
        link,
        position,
        start_date,
        end_date,
        status
      } = req.body;

      if (
        !title ||
        !String(title).trim()
      ) {
        return res.status(400).json({
          error:
            'Advertisement title is required.'
        });
      }

      let imageUrl = null;

      if (req.file) {
        try {
          const result = await uploadToCloudinary(
            req.file.buffer,
            'rubavu-today/advertisements'
          );

          imageUrl = result.secure_url;

          console.log(
            `[cloudinary] Advertisement image uploaded: ${imageUrl}`
          );

        } catch (uploadError) {
          console.error(
            '[cloudinary] Advertisement image upload failed:',
            uploadError
          );

          return res.status(500).json({
            error:
              'Failed to upload image to Cloudinary.'
          });
        }
      }

      const finalLink =
        target_url ||
        link ||
        null;

      const finalPosition =
        position ||
        'sidebar';

      const finalStatus =
        status ||
        'active';

      const [result] =
        await getPool().execute(
          `
            INSERT INTO advertisements
            (
              title,
              image,
              link,
              position,
              start_date,
              end_date,
              status,
              description,
              target_url
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
          `,
          [
            String(title).trim(),
            imageUrl,
            finalLink,
            finalPosition,
            start_date || null,
            end_date || null,
            finalStatus,
            description || null,
            finalLink
          ]
        );

      const [rows] =
        await getPool().query(
          `
            SELECT *
            FROM advertisements
            WHERE id = ?
          `,
          [result.insertId]
        );

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        action: 'advertisement.create',
        targetType: 'advertisement',
        targetId: result.insertId,
        targetTitle: String(title).trim(),
        newValue: `${finalPosition} | ${finalStatus}`,
      });

      await invalidateAdvertisements();

      res.status(201).json(
        rows[0]
      );

    } catch (error) {
      console.error(
        'Create advertisement error:',
        error
      );

      res.status(500).json({
        error:
          error.message ||
          'Unable to create advertisement.'
      });
    }
  }
);

app.put(
  '/api/advertisements/:id',
  requireAuth,
  requireAdmin,
  upload.single('image'),
  async (req, res) => {
    try {
      const {
        id
      } = req.params;

      const {
        title,
        description,
        target_url,
        link,
        position,
        start_date,
        end_date,
        status
      } = req.body;

      const pool =
        getPool();

      const [existingRows] =
        await pool.query(
          `
            SELECT *
            FROM advertisements
            WHERE id = ?
          `,
          [id]
        );

      if (!existingRows.length) {
        return res.status(404).json({
          error:
            'Advertisement not found.'
        });
      }

      const existing =
        existingRows[0];

      let imageUrl =
        existing.image;

      if (req.file) {
        try {
          const result = await uploadToCloudinary(
            req.file.buffer,
            'rubavu-today/advertisements'
          );

          imageUrl = result.secure_url;

          console.log(
            `[cloudinary] Updated advertisement image: ${imageUrl}`
          );

        } catch (uploadError) {
          console.error(
            '[cloudinary] Advertisement image upload failed:',
            uploadError
          );

          return res.status(500).json({
            error:
              'Failed to upload image to Cloudinary.'
          });
        }
      }

      let finalLink =
        existing.target_url ||
        existing.link ||
        null;

      if (
        target_url !==
        undefined
      ) {
        finalLink =
          target_url || null;
      } else if (
        link !== undefined
      ) {
        finalLink =
          link || null;
      }

      const finalPosition =
        position !== undefined
          ? position || 'sidebar'
          : existing.position ||
          'sidebar';

      const finalStatus =
        status !== undefined
          ? status || 'active'
          : existing.status ||
          'active';

      const finalStartDate =
        start_date !==
          undefined
          ? start_date || null
          : existing.start_date;

      const finalEndDate =
        end_date !==
          undefined
          ? end_date || null
          : existing.end_date;

      const finalDescription =
        description !==
          undefined
          ? description
          : existing.description;

      const finalTitle =
        title !== undefined &&
          String(title).trim()
          ? String(title).trim()
          : existing.title;

      await pool.execute(
        `
          UPDATE advertisements
          SET
            title = ?,
            image = ?,
            link = ?,
            position = ?,
            start_date = ?,
            end_date = ?,
            status = ?,
            description = ?,
            target_url = ?
          WHERE id = ?
        `,
        [
          finalTitle,
          imageUrl,
          finalLink,
          finalPosition,
          finalStartDate,
          finalEndDate,
          finalStatus,
          finalDescription,
          finalLink,
          id
        ]
      );

      const [rows] =
        await pool.query(
          `
            SELECT *
            FROM advertisements
            WHERE id = ?
          `,
          [id]
        );

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        action: 'advertisement.update',
        targetType: 'advertisement',
        targetId: id,
        targetTitle: existing.title,
        previousValue: `${existing.position || 'sidebar'} | ${existing.status || 'active'}`,
        newValue: `${finalPosition} | ${finalStatus}`,
      });

      await invalidateAdvertisements();

      res.json(rows[0]);

    } catch (error) {
      console.error(
        'Update advertisement error:',
        error
      );

      res.status(500).json({
        error:
          error.message ||
          'Unable to update advertisement.'
      });
    }
  }
);

app.delete(
  '/api/advertisements/:id',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const {
        id
      } = req.params;

      const pool =
        getPool();

      const [existing] =
        await pool.query(
          `
            SELECT id, title
            FROM advertisements
            WHERE id = ?
          `,
          [id]
        );

      if (!existing.length) {
        return res.status(404).json({
          error:
            'Advertisement not found.'
        });
      }

      await pool.execute(
        `
          DELETE FROM advertisements
          WHERE id = ?
        `,
        [id]
      );

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        action: 'advertisement.delete',
        targetType: 'advertisement',
        targetId: id,
        targetTitle: existing[0].title,
        previousValue: existing[0].title,
      });

      await invalidateAdvertisements();

      res.json({
        message:
          'Advertisement deleted successfully.'
      });

    } catch (error) {
      console.error(
        'Delete advertisement error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to delete advertisement.'
      });
    }
  }
);

function parseYoutubeVideoId(url) {
  const value = String(url || '').trim();
  if (!value) return null;
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    return null;
  }
  const host = parsed.hostname.replace(/^(www\.|m\.)/i, '');
  if (host !== 'youtube.com' && host !== 'youtu.be' && host !== 'youtube-nocookie.com') {
    return null;
  }
  let videoId = null;
  if (host === 'youtu.be') {
    const shortMatch = parsed.pathname.match(/^\/([\w-]{11})/);
    videoId = shortMatch ? shortMatch[1] : null;
  } else {
    videoId = parsed.searchParams.get('v');
    if (!videoId) {
      const pathMatch = parsed.pathname.match(/\/(?:embed|shorts|live|v)\/([\w-]{11})/);
      videoId = pathMatch ? pathMatch[1] : null;
    }
  }
  return videoId && /^[\w-]{11}$/.test(videoId) ? videoId : null;
}

function isValidYouTubeUrl(url) {
  return parseYoutubeVideoId(url) !== null;
}

function extractYouTubeUrlsFromRequest(body = {}) {
  const urls = [];
  const candidates = [];

  if (body.youtube_url !== undefined) candidates.push(body.youtube_url);
  if (body.youtubeUrl !== undefined) candidates.push(body.youtubeUrl);
  if (body.youtube_url_1 !== undefined) candidates.push(body.youtube_url_1);
  if (body.youtubeUrl1 !== undefined) candidates.push(body.youtubeUrl1);
  if (body.youtube_url1 !== undefined) candidates.push(body.youtube_url1);
  if (body.youtube_url_2 !== undefined) candidates.push(body.youtube_url_2);
  if (body.youtubeUrl2 !== undefined) candidates.push(body.youtubeUrl2);
  if (body.youtube_url2 !== undefined) candidates.push(body.youtube_url2);
  if (body.youtube_url_3 !== undefined) candidates.push(body.youtube_url_3);
  if (body.youtubeUrl3 !== undefined) candidates.push(body.youtubeUrl3);
  if (body.youtube_url3 !== undefined) candidates.push(body.youtube_url3);
  if (body.youtube_url_4 !== undefined) candidates.push(body.youtube_url_4);
  if (body.youtubeUrl4 !== undefined) candidates.push(body.youtubeUrl4);
  if (body.youtube_url4 !== undefined) candidates.push(body.youtube_url4);
  if (body.youtube_url_5 !== undefined) candidates.push(body.youtube_url_5);
  if (body.youtubeUrl5 !== undefined) candidates.push(body.youtubeUrl5);
  if (body.youtube_url5 !== undefined) candidates.push(body.youtube_url5);
  if (Array.isArray(body.youtube_urls)) candidates.push(...body.youtube_urls);
  if (Array.isArray(body.youtubeUrls)) candidates.push(...body.youtubeUrls);
  if (Array.isArray(body.youtube_videos)) candidates.push(...body.youtube_videos);

  for (let i = 0; i < candidates.length; i++) {
    const value = String(candidates[i] || '').trim();
    if (!value) continue;
    if (!isValidYouTubeUrl(value)) {
      throw new Error('Invalid YouTube URL.');
    }
    if (!urls.includes(value)) {
      urls.push(value);
    }
    if (urls.length >= 5) break;
  }

  return urls;
}

function normalizeYouTubeUrlsForStorage(urls) {
  if (!Array.isArray(urls) || urls.length === 0) return null;
  const result = [];
  for (let i = 0; i < urls.length && result.length < 5; i++) {
    const value = String(urls[i] || '').trim();
    if (value && isValidYouTubeUrl(value) && !result.includes(value)) {
      result.push(value);
    }
  }
  return result.length > 0 ? result.slice(0, 5) : null;
}

function isValidHttpUrl(value) {
  const str = String(value || '').trim();
  if (!str) return true;
  try {
    const parsed = new URL(str);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function isValidStationUrl(value) {
  const str = String(value || '').trim();
  if (!str || str.length > 1000) return false;
  try {
    const parsed = new URL(str);
    return (
      (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
      Boolean(parsed.hostname) &&
      !parsed.username &&
      !parsed.password
    );
  } catch {
    return false;
  }
}

async function readRadioSettings() {
  const [rows] = await getPool().query(
    'SELECT station_page_url FROM radio_settings WHERE id = 1'
  );
  const stationPageUrl = rows[0]?.station_page_url || '';
  return {
    station_page_url: stationPageUrl,
    stationPageUrl
  };
}

async function updateRadioSettings(req, res) {
  try {
    const body = req.body || {};
    const rawValue =
      body.station_page_url !== undefined
        ? body.station_page_url
        : body.stationPageUrl;

    const stationPageUrl = String(rawValue ?? '').trim();

    if (!isValidStationUrl(stationPageUrl)) {
      return res.status(400).json({
        error: 'Enter a valid HTTP(S) station URL.'
      });
    }

    await getPool().execute(
      `
        INSERT INTO radio_settings (id, station_page_url, updated_at)
        VALUES (1, ?, NOW())
        ON DUPLICATE KEY UPDATE
          station_page_url = VALUES(station_page_url),
          updated_at = NOW()
      `,
      [stationPageUrl]
    );

    await invalidateRadioCaches();

    res.json({
      station_page_url: stationPageUrl,
      stationPageUrl
    });

  } catch (error) {
    console.error('Update radio settings error:', error);
    res.status(500).json({
      error: 'Unable to save radio settings.'
    });
  }
}

function cleanRadioText(value, maxLength) {
  if (value === undefined || value === null) return '';
  return String(value)
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .trim()
    .slice(0, maxLength);
}

function normalizeRadioStatus(status) {
  return status === 'active' ? 'active' : 'inactive';
}

function normalizeRadioOrder(value) {
  const num = Math.floor(Number(value));
  return Number.isFinite(num) && num >= 0 ? num : 0;
}

async function buildPublicRadio() {
  const [rows] =
    await getPool().query(
      `
        SELECT
          id,
          title,
          description,
          youtube_url,
          thumbnail,
          audio_stream_url,
          audio_url,
          status,
          queue_order,
          now_playing
        FROM radio_items
        WHERE status = 'active'
        ORDER BY queue_order ASC, id ASC
      `
    );
  const items = rows;
  const nowPlaying = items.find((item) => item.now_playing) || null;
  const settings = await readRadioSettings();

  return {
    nowPlaying,
    items,
    stationPageUrl: settings.stationPageUrl,
  };
}

app.get(
  '/api/radio',
  async (req, res) => {
    try {
      const data = await withCache(
        'pub:radio',
        PUBLIC_CACHE_TTL.radio,
        buildPublicRadio
      );

      setPublicCacheHeaders(res, {
        maxAge: PUBLIC_CACHE_TTL.radio,
        sMaxAge: 600,
        swr: 600,
      });
      res.set('Cache-Control', 'no-store');

      res.json(data);

    } catch (error) {
      console.error('Fetch radio error:', error);
      res.status(500).json({
        error: 'Unable to fetch radio.'
      });
    }
  }
);

app.get(
  '/api/radio/active',
  async (req, res) => {
    try {
      const data = await withCache(
        'pub:radio',
        PUBLIC_CACHE_TTL.radio,
        buildPublicRadio
      );

      setPublicCacheHeaders(res, {
        maxAge: PUBLIC_CACHE_TTL.radio,
        sMaxAge: 600,
        swr: 600,
      });
      res.set('Cache-Control', 'no-store');

      res.json(data);

    } catch (error) {
      console.error('Fetch active radio error:', error);
      res.status(500).json({
        error: 'Unable to fetch active radio.'
      });
    }
  }
);

app.get(
  '/api/admin/radio',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const [rows] =
        await getPool().query(
          `
            SELECT *
            FROM radio_items
            ORDER BY queue_order ASC, id ASC
          `
        );

      res.json(rows);

    } catch (error) {
      console.error('Fetch admin radio error:', error);
      res.status(500).json({
        error: 'Unable to fetch radio items.'
      });
    }
  }
);

app.get(
  '/api/radio/settings',
  async (req, res) => {
    try {
      res.json(await readRadioSettings());
    } catch (error) {
      console.error('Fetch radio settings error:', error);
      res.status(500).json({ error: 'Unable to fetch radio settings.' });
    }
  }
);

app.put(
  '/api/radio/settings',
  requireAuth,
  requireAdmin,
  updateRadioSettings
);

app.post(
  '/api/admin/radio',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const {
        title,
        description,
        youtube_url,
        thumbnail,
        audio_stream_url,
        audio_url,
        status,
        queue_order
      } = req.body;

      const cleanTitle =
        cleanRadioText(title, 255);

      if (!cleanTitle) {
        return res.status(400).json({
          error: 'Radio title is required.'
        });
      }

      const cleanYouTubeUrl = cleanRadioText(youtube_url, 500);
      const cleanThumbnail =
        cleanRadioText(thumbnail, 500);
      const cleanAudioStreamUrl = cleanRadioText(
        audio_stream_url ?? audio_url,
        500
      );
      const finalStatus =
        normalizeRadioStatus(status);
      const finalOrder =
        normalizeRadioOrder(queue_order);

      if (!cleanYouTubeUrl || !parseYoutubeVideoId(cleanYouTubeUrl)) {
        return res.status(400).json({
          error: 'Invalid YouTube URL.'
        });
      }

      if (
        cleanThumbnail &&
        !isValidHttpUrl(cleanThumbnail)
      ) {
        return res.status(400).json({
          error: 'Thumbnail must be a valid http(s) URL.'
        });
      }

      if (
        cleanAudioStreamUrl &&
        !isValidHttpUrl(cleanAudioStreamUrl)
      ) {
        return res.status(400).json({
          error: 'Audio stream must be a valid http(s) URL.'
        });
      }

      const [result] =
        await getPool().execute(
          `
            INSERT INTO radio_items
            (
              title,
              description,
              youtube_url,
              thumbnail,
              audio_stream_url,
              audio_url,
              status,
              queue_order,
              created_by
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
          `,
          [
            cleanTitle,
            cleanRadioText(description, 5000) || null,
            cleanYouTubeUrl || null,
            cleanThumbnail || null,
            cleanAudioStreamUrl || null,
            cleanAudioStreamUrl || null,
            finalStatus,
            finalOrder,
            req.user.full_name || req.user.email
          ]
        );

      const [rows] =
        await getPool().query(
          `
            SELECT *
            FROM radio_items
            WHERE id = ?
          `,
          [result.insertId]
        );

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        action: 'radio.create',
        targetType: 'radio',
        targetId: result.insertId,
        targetTitle: cleanTitle,
        newValue: `${finalStatus} | order ${finalOrder}`,
      });

      await invalidateRadioCaches();

      res.status(201).json(rows[0]);

    } catch (error) {
      console.error('Create radio item error:', error);
      res.status(500).json({
        error: 'Unable to create radio item.'
      });
    }
  }
);

app.put(
  '/api/admin/radio/:id',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const { id } = req.params;

      if (!/^\d+$/.test(id)) {
        return res.status(400).json({
          error: 'Invalid radio item id.'
        });
      }

      const pool = getPool();

      const [existing] =
        await pool.query(
          `
            SELECT id, title, status, queue_order,
                   description, youtube_url, thumbnail, audio_stream_url, audio_url
            FROM radio_items
            WHERE id = ?
          `,
          [id]
        );

      if (!existing.length) {
        return res.status(404).json({
          error: 'Radio item not found.'
        });
      }

      const {
        title,
        description,
        youtube_url,
        thumbnail,
        audio_stream_url,
        audio_url,
        status,
        queue_order
      } = req.body;

      const cleanTitle =
        req.body.title === undefined
          ? existing[0].title
          : cleanRadioText(title, 255);

      if (!cleanTitle) {
        return res.status(400).json({
          error: 'Radio title is required.'
        });
      }

      const cleanYouTubeUrl =
        cleanRadioText(youtube_url, 500);
      const cleanThumbnail =
        cleanRadioText(thumbnail, 500);
      const cleanAudioStreamUrl = cleanRadioText(
        audio_stream_url ?? audio_url,
        500
      );

      if (
        cleanYouTubeUrl &&
        !parseYoutubeVideoId(cleanYouTubeUrl)
      ) {
        return res.status(400).json({
          error: 'Invalid YouTube URL.'
        });
      }

      if (
        cleanThumbnail &&
        !isValidHttpUrl(cleanThumbnail)
      ) {
        return res.status(400).json({
          error: 'Thumbnail must be a valid http(s) URL.'
        });
      }

      if (
        cleanAudioStreamUrl &&
        !isValidHttpUrl(cleanAudioStreamUrl)
      ) {
        return res.status(400).json({
          error: 'Audio stream must be a valid http(s) URL.'
        });
      }

      const finalStatus =
        req.body.status === undefined
          ? normalizeRadioStatus(existing[0].status)
          : normalizeRadioStatus(status);
      const finalOrder =
        req.body.queue_order === undefined
          ? normalizeRadioOrder(existing[0].queue_order)
          : normalizeRadioOrder(queue_order);
      const finalDesc =
        req.body.description === undefined
          ? existing[0].description
          : (cleanRadioText(description, 5000) || null);
      const finalYouTube = cleanYouTubeUrl || null;
      const finalThumb =
        req.body.thumbnail === undefined
          ? existing[0].thumbnail
          : (cleanThumbnail || null);
      const finalAudioStreamUrl =
        req.body.audio_stream_url === undefined && req.body.audio_url === undefined
          ? (existing[0].audio_stream_url || existing[0].audio_url)
          : (cleanAudioStreamUrl || null);

      await pool.execute(
        `
          UPDATE radio_items
          SET title = ?,
              description = ?,
              youtube_url = ?,
              thumbnail = ?,
              audio_stream_url = ?,
              audio_url = ?,
              status = ?,
              queue_order = ?,
              updated_at = NOW()
          WHERE id = ?
        `,
        [
          cleanTitle,
          finalDesc,
          finalYouTube,
          finalThumb,
          finalAudioStreamUrl,
          finalAudioStreamUrl,
          finalStatus,
          finalOrder,
          id
        ]
      );

      const [rows] =
        await pool.query(
          `
            SELECT *
            FROM radio_items
            WHERE id = ?
          `,
          [id]
        );

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        action: 'radio.update',
        targetType: 'radio',
        targetId: id,
        targetTitle: cleanTitle,
        previousValue: `${existing[0].status} | order ${existing[0].queue_order}`,
        newValue: `${finalStatus} | order ${finalOrder}`,
      });

      await invalidateRadioCaches();

      res.json(rows[0]);

    } catch (error) {
      console.error('Update radio item error:', error);
      res.status(500).json({
        error: 'Unable to update radio item.'
      });
    }
  }
);

app.delete(
  '/api/admin/radio/:id',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const { id } = req.params;

      if (!/^\d+$/.test(id)) {
        return res.status(400).json({
          error: 'Invalid radio item id.'
        });
      }

      const pool = getPool();

      const [existing] =
        await pool.query(
          `
            SELECT id, title
            FROM radio_items
            WHERE id = ?
          `,
          [id]
        );

      if (!existing.length) {
        return res.status(404).json({
          error: 'Radio item not found.'
        });
      }

      await pool.execute(
        `
          DELETE FROM radio_items
          WHERE id = ?
        `,
        [id]
      );

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        action: 'radio.delete',
        targetType: 'radio',
        targetId: id,
        targetTitle: existing[0].title,
        previousValue: existing[0].title,
      });

      await invalidateRadioCaches();

      res.json({
        message: 'Radio item deleted successfully.'
      });

    } catch (error) {
      console.error('Delete radio item error:', error);
      res.status(500).json({
        error: 'Unable to delete radio item.'
      });
    }
  }
);

app.patch(
  '/api/admin/radio/:id/status',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const { id } = req.params;

      if (!/^\d+$/.test(id)) {
        return res.status(400).json({
          error: 'Invalid radio item id.'
        });
      }

      const finalStatus =
        normalizeRadioStatus(req.body.status);
      const pool = getPool();

      const [existing] =
        await pool.query(
          `
            SELECT id, title, status
            FROM radio_items
            WHERE id = ?
          `,
          [id]
        );

      if (!existing.length) {
        return res.status(404).json({
          error: 'Radio item not found.'
        });
      }

      await pool.execute(
        `
          UPDATE radio_items
          SET status = ?,
              updated_at = NOW()
          WHERE id = ?
        `,
        [finalStatus, id]
      );

      const [rows] =
        await pool.query(
          `
            SELECT *
            FROM radio_items
            WHERE id = ?
          `,
          [id]
        );

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        action: 'radio.status',
        targetType: 'radio',
        targetId: id,
        targetTitle: existing[0].title,
        previousValue: existing[0].status,
        newValue: finalStatus,
      });

      await invalidateRadioCaches();

      res.json(rows[0]);

    } catch (error) {
      console.error('Update radio status error:', error);
      res.status(500).json({
        error: 'Unable to update radio status.'
      });
    }
  }
);

app.patch(
  '/api/admin/radio/:id/reorder',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const { id } = req.params;

      if (!/^\d+$/.test(id)) {
        return res.status(400).json({
          error: 'Invalid radio item id.'
        });
      }

      const finalOrder =
        normalizeRadioOrder(req.body.queue_order);
      const pool = getPool();

      const [existing] =
        await pool.query(
          `
            SELECT id, title
            FROM radio_items
            WHERE id = ?
          `,
          [id]
        );

      if (!existing.length) {
        return res.status(404).json({
          error: 'Radio item not found.'
        });
      }

      await pool.execute(
        `
          UPDATE radio_items
          SET queue_order = ?,
              updated_at = NOW()
          WHERE id = ?
        `,
        [finalOrder, id]
      );

      await invalidateRadioCaches();

      res.json({
        message: 'Radio queue order updated.',
        queue_order: finalOrder
      });

    } catch (error) {
      console.error('Reorder radio error:', error);
      res.status(500).json({
        error: 'Unable to reorder radio.'
      });
    }
  }
);

app.patch(
  '/api/admin/radio/:id/now-playing',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const { id } = req.params;

      if (!/^\d+$/.test(id)) {
        return res.status(400).json({
          error: 'Invalid radio item id.'
        });
      }

      const raw = req.body.now_playing;
      const isNowPlaying =
        raw === true ||
        raw === 'true' ||
        raw === 1 ||
        raw === '1';
      const pool = getPool();

      const [existing] =
        await pool.query(
          `
            SELECT id, title
            FROM radio_items
            WHERE id = ?
          `,
          [id]
        );

      if (!existing.length) {
        return res.status(404).json({
          error: 'Radio item not found.'
        });
      }

      await pool.execute(
        `
          UPDATE radio_items
          SET now_playing = 0,
              updated_at = NOW()
        `,
        []
      );

      if (isNowPlaying) {
        await pool.execute(
          `
            UPDATE radio_items
            SET now_playing = 1,
                updated_at = NOW()
            WHERE id = ?
          `,
          [id]
        );
      }

      const [rows] =
        await pool.query(
          `
            SELECT *
            FROM radio_items
            WHERE id = ?
          `,
          [id]
        );

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        action: 'radio.now_playing',
        targetType: 'radio',
        targetId: id,
        targetTitle: existing[0].title,
        newValue: isNowPlaying ? 'true' : 'false',
      });

      await invalidateRadioCaches();

      res.json(rows[0]);

    } catch (error) {
      console.error('Update now playing error:', error);
      res.status(500).json({
        error: 'Unable to update now playing.'
      });
    }
  }
);

/* =========================================================
   EMPLOYEES
========================================================= */

app.get(
  '/api/employees',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const [rows] =
        await getPool().query(
          `
            SELECT
              id,
              full_name,
              nickname,
              email,
              phone,
              role,
              created_at,
              status
            FROM employees
            ORDER BY id DESC
          `
        );

      res.json(rows);

    } catch (error) {
      console.error(
        'Fetch employees error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to fetch employees.'
      });
    }
  }
);

app.get(
  '/api/permissions',
  requireAuth,
  async (req, res) => {
    try {
      res.json(PERMISSION_DEFINITIONS);
    } catch (error) {
      console.error('Fetch permission definitions error:', error);
      res.status(500).json({ error: 'Unable to fetch permissions.' });
    }
  }
);

app.get(
  '/api/admin/employees/:id/permissions',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const employeeId = Number(req.params.id);

      if (!employeeId) {
        return res.status(400).json({ error: 'Employee ID is required.' });
      }

      const [employeeRows] = await getPool().query(
        `
          SELECT id, full_name, nickname, email, role, status
          FROM employees
          WHERE id = ?
          LIMIT 1
        `,
        [employeeId]
      );

      if (!employeeRows.length) {
        return res.status(404).json({ error: 'Employee not found.' });
      }

      const permissions = await getEmployeePermissionSummary(employeeId);

      res.json({
        employee: employeeRows[0],
        permissions,
      });
    } catch (error) {
      console.error('Fetch employee permissions error:', error);
      res.status(500).json({ error: 'Unable to fetch employee permissions.' });
    }
  }
);

app.put(
  '/api/admin/employees/:id/permissions',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      /* Defence in depth alongside `requireAdmin`: permissions are an admin
         concern only, so no other role — least of all the employee being
         edited — can ever grant, widen or revoke their own permissions. */
      if (
        req.user.role_type !== 'admin'
      ) {
        return res.status(403).json({
          error: 'Admin permission required.'
        });
      }

      const employeeId = Number(req.params.id);
      const requestedPermissions = Array.isArray(req.body?.permissions)
        ? req.body.permissions
        : [];

      if (!employeeId) {
        return res.status(400).json({ error: 'Employee ID is required.' });
      }

      /* Admins are not employees; the target must be a real employee row, so an
         admin cannot accidentally rewrite their own or another role's access. */
      if (Number(req.user.id) === employeeId) {
        return res.status(400).json({
          error: 'You cannot change your own permissions.'
        });
      }

      const [employeeRows] = await getPool().query(
        `SELECT id, full_name, email FROM employees WHERE id = ? LIMIT 1`,
        [employeeId]
      );

      if (!employeeRows.length) {
        return res.status(404).json({ error: 'Employee not found.' });
      }

      const validPermissionKeys = new Set(
        PERMISSION_DEFINITIONS.map((permission) => permission.key)
      );

      const cleanedPermissions = [...new Set(
        requestedPermissions
          .map((entry) => normalizePermissionKey(entry))
          .filter((value) => validPermissionKeys.has(value))
      )];

      await getPool().execute(
        `DELETE FROM employee_permissions WHERE employee_id = ?`,
        [employeeId]
      );

      if (cleanedPermissions.length) {
        await getPool().execute(
          `
            INSERT INTO employee_permissions (employee_id, permission_key)
            VALUES ${cleanedPermissions.map(() => '(?, ?)').join(', ')}
          `,
          cleanedPermissions.flatMap((key) => [employeeId, key])
        );
      }

      const permissions = await getEmployeePermissionSummary(employeeId);

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        action: 'employee.permissions.update',
        targetType: 'employee',
        targetId: employeeId,
        targetTitle: employeeRows[0].full_name || employeeRows[0].email,
        newValue: cleanedPermissions.join(', ') || 'none',
      });

      res.json({
        message: 'Employee permissions saved successfully.',
        permissions,
      });
    } catch (error) {
      console.error('Update employee permissions error:', error);
      res.status(500).json({ error: 'Unable to update employee permissions.' });
    }
  }
);

app.post(
  '/api/employees',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const {
        full_name,
        nickname,
        email,
        phone,
        password,
        role,
        status
      } = req.body;

      if (
        !full_name ||
        !String(full_name).trim()
      ) {
        return res.status(400).json({
          error:
            'Full name is required.'
        });
      }

      if (
        !email ||
        !String(email).trim()
      ) {
        return res.status(400).json({
          error:
            'Email is required.'
        });
      }

      if (
        !password ||
        !String(password).trim()
      ) {
        return res.status(400).json({
          error:
            'Password is required.'
        });
      }

      const pool =
        getPool();

      const cleanName =
        String(full_name).trim();

      const cleanNickname =
        normalizeNickname(nickname);

      const cleanEmail =
        String(email)
          .trim()
          .toLowerCase();

      const cleanPhone =
        phone
          ? String(phone).trim()
          : null;

      const cleanRole =
        String(
          role || 'reporter'
        )
          .trim()
          .toLowerCase();

      const cleanStatus =
        String(
          status || 'active'
        )
          .trim()
          .toLowerCase();

      if (
        cleanRole !==
        'reporter'
      ) {
        return res.status(400).json({
          error:
            'Invalid employee role. Use reporter.'
        });
      }

      const [existing] =
        await pool.query(
          `
            SELECT id
            FROM employees
            WHERE email = ?
            LIMIT 1
          `,
          [cleanEmail]
        );

      if (existing.length) {
        return res.status(409).json({
          error:
            'Email is already registered as an employee.'
        });
      }

      const hashedPassword =
        hashPassword(
          String(password)
        );

      const [result] =
        await pool.execute(
          `
            INSERT INTO employees
            (
              full_name,
              nickname,
              email,
              phone,
              password,
              role,
              status,
              authToken
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
          `,
          [
            cleanName,
            cleanNickname,
            cleanEmail,
            cleanPhone,
            hashedPassword,
            cleanRole,
            cleanStatus
          ]
        );

      const [rows] =
        await pool.query(
          `
            SELECT
              id,
              full_name,
              nickname,
              email,
              phone,
              role,
              created_at,
              status
            FROM employees
            WHERE id = ?
          `,
          [result.insertId]
        );

      await ensureEmployeeDefaultPermissions(result.insertId);

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        action: 'employee.create',
        targetType: 'employee',
        targetId: result.insertId,
        targetTitle: cleanName,
        newValue: cleanEmail,
      });

      res.status(201).json({
        message:
          'Employee created successfully.',
        employee:
          rows[0]
      });

    } catch (error) {
      console.error(
        'Create employee error:',
        error
      );

      res.status(500).json({
        error:
          error.message ||
          'Unable to create employee.'
      });
    }
  }
);

app.put(
  '/api/employees/:id',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const {
        id
      } = req.params;

      const {
        full_name,
        nickname,
        email,
        phone,
        password,
        role,
        status
      } = req.body;

      const pool =
        getPool();

      const [existingRows] =
        await pool.query(
          `
            SELECT *
            FROM employees
            WHERE id = ?
          `,
          [id]
        );

      if (!existingRows.length) {
        return res.status(404).json({
          error:
            'Employee not found.'
        });
      }

      const existing =
        existingRows[0];

      let updatedPassword =
        existing.password;

      if (
        password &&
        String(password).trim()
      ) {
        updatedPassword =
          hashPassword(
            String(password)
          );
      }

      const updatedName =
        full_name !==
          undefined &&
          String(full_name).trim()
          ? String(full_name).trim()
          : existing.full_name;

      /* Admin may set or clear the employee's nickname. An omitted
         nickname keeps the stored value; an empty one clears it. */
      const updatedNickname =
        nickname !== undefined
          ? normalizeNickname(nickname)
          : normalizeNickname(
              existing.nickname
            );

      const updatedEmail =
        email !== undefined &&
          String(email).trim()
          ? String(email)
            .trim()
            .toLowerCase()
          : existing.email;

      const updatedPhone =
        phone !== undefined
          ? phone
            ? String(phone).trim()
            : null
          : existing.phone;

      const updatedRole =
        role !== undefined &&
          String(role).trim()
          ? String(role)
            .trim()
            .toLowerCase()
          : existing.role ||
          'reporter';

      if (
        updatedRole !==
        'reporter'
      ) {
        return res.status(400).json({
          error:
            'Employee role must be reporter.'
        });
      }

      const updatedStatus =
        status !== undefined &&
          String(status).trim()
          ? String(status)
            .trim()
            .toLowerCase()
          : existing.status ||
          'active';

      const [duplicateEmail] =
        await pool.query(
          `
            SELECT id
            FROM employees
            WHERE email = ?
            AND id <> ?
            LIMIT 1
          `,
          [
            updatedEmail,
            id
          ]
        );

      if (
        duplicateEmail.length
      ) {
        return res.status(409).json({
          error:
            'Email is already registered to another employee.'
        });
      }

      await pool.execute(
        `
          UPDATE employees
          SET
            full_name = ?,
            nickname = ?,
            email = ?,
            phone = ?,
            password = ?,
            role = ?,
            status = ?
          WHERE id = ?
        `,
        [
          updatedName,
          updatedNickname,
          updatedEmail,
          updatedPhone,
          updatedPassword,
          updatedRole,
          updatedStatus,
          id
        ]
      );

      const [updatedRows] =
        await pool.query(
          `
            SELECT
              id,
              full_name,
              nickname,
              email,
              phone,
              role,
              created_at,
              status
            FROM employees
            WHERE id = ?
          `,
          [id]
        );

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        action: 'employee.update',
        targetType: 'employee',
        targetId: id,
        targetTitle: existing.full_name,
        previousValue: `${existing.email} | ${existing.status || 'active'}`,
        newValue: `${updatedEmail} | ${updatedStatus}`,
      });

      res.json({
        message:
          'Employee updated successfully.',
        employee:
          updatedRows[0]
      });

    } catch (error) {
      console.error(
        'Update employee error:',
        error
      );

      res.status(500).json({
        error:
          error.message ||
          'Unable to update employee.'
      });
    }
  }
);

app.delete(
  '/api/employees/:id',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const {
        id
      } = req.params;

      const pool =
        getPool();

      const [existing] =
        await pool.query(
          `
            SELECT id
            FROM employees
            WHERE id = ?
          `,
          [id]
        );

      if (!existing.length) {
        return res.status(404).json({
          error:
            'Employee not found.'
        });
      }

      await pool.execute(
        `
          DELETE FROM employees
          WHERE id = ?
        `,
        [id]
      );

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        action: 'employee.delete',
        targetType: 'employee',
        targetId: id,
        targetTitle: existingRows[0].full_name || existingRows[0].email,
        previousValue: existingRows[0].email,
      });

      res.json({
        message:
          'Employee deleted successfully.'
      });

    } catch (error) {
      console.error(
        'Delete employee error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to delete employee.'
      });
    }
  }
);

/* =========================================================
   CHIEF EDITORS
========================================================= */

app.get(
  '/api/chief-editors',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const [rows] =
        await getPool().query(
          `
            SELECT
              id,
              full_name,
              email,
              phone,
              status,
              created_at
            FROM chief_editors
            ORDER BY id DESC
          `
        );

      res.json(rows);

    } catch (error) {
      console.error(
        'Fetch chief editors error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to fetch chief editors.'
      });
    }
  }
);

app.post(
  '/api/chief-editors',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const {
        full_name,
        email,
        phone,
        password,
        status
      } = req.body;

      if (
        !full_name ||
        !String(full_name).trim()
      ) {
        return res.status(400).json({
          error:
            'Full name is required.'
        });
      }

      if (
        !email ||
        !String(email).trim()
      ) {
        return res.status(400).json({
          error:
            'Email is required.'
        });
      }

      if (
        !password ||
        !String(password).trim()
      ) {
        return res.status(400).json({
          error:
            'Password is required.'
        });
      }

      const pool =
        getPool();

      const cleanName =
        String(full_name).trim();

      const cleanEmail =
        String(email)
          .trim()
          .toLowerCase();

      const cleanPhone =
        phone
          ? String(phone).trim()
          : null;

      const cleanStatus =
        String(
          status || 'active'
        )
          .trim()
          .toLowerCase();

      const [existing] =
        await pool.query(
          `
            SELECT id
            FROM chief_editors
            WHERE email = ?
            LIMIT 1
          `,
          [cleanEmail]
        );

      if (existing.length) {
        return res.status(409).json({
          error:
            'Email is already registered as a Chief Editor.'
        });
      }

      const hashedPassword =
        hashPassword(
          String(password)
        );

      const [result] =
        await pool.execute(
          `
            INSERT INTO chief_editors
            (
              full_name,
              email,
              phone,
              password,
              status,
              authToken
            )
            VALUES (?, ?, ?, ?, ?, NULL)
          `,
          [
            cleanName,
            cleanEmail,
            cleanPhone,
            hashedPassword,
            cleanStatus
          ]
        );

      const [rows] =
        await pool.query(
          `
            SELECT
              id,
              full_name,
              email,
              phone,
              status,
              created_at
            FROM chief_editors
            WHERE id = ?
          `,
          [result.insertId]
        );

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        action: 'chief_editor.create',
        targetType: 'chief_editor',
        targetId: result.insertId,
        targetTitle: cleanName,
        newValue: cleanEmail,
      });

      res.status(201).json({
        message:
          'Chief Editor created successfully.',
        chiefEditor:
          rows[0]
      });

    } catch (error) {
      console.error(
        'Create chief editor error:',
        error
      );

      res.status(500).json({
        error:
          error.message ||
          'Unable to create chief editor.'
      });
    }
  }
);

app.put(
  '/api/chief-editors/:id',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const {
        id
      } = req.params;

      const {
        full_name,
        email,
        phone,
        status,
        password
      } = req.body;

      const pool =
        getPool();

      const [existingRows] =
        await pool.query(
          `
            SELECT *
            FROM chief_editors
            WHERE id = ?
          `,
          [id]
        );

      if (!existingRows.length) {
        return res.status(404).json({
          error:
            'Chief Editor not found.'
        });
      }

      const existing =
        existingRows[0];

      let updatedPassword =
        existing.password;

      if (
        password &&
        String(password).trim()
      ) {
        updatedPassword =
          hashPassword(
            String(password)
          );
      }

      const updatedName =
        full_name !== undefined &&
          String(full_name).trim()
          ? String(full_name).trim()
          : existing.full_name;

      const updatedEmail =
        email !== undefined &&
          String(email).trim()
          ? String(email)
            .trim()
            .toLowerCase()
          : existing.email;

      const updatedPhone =
        phone !== undefined
          ? phone
            ? String(phone).trim()
            : null
          : existing.phone;

      const updatedStatus =
        status !== undefined &&
          String(status).trim()
          ? String(status)
            .trim()
            .toLowerCase()
          : existing.status ||
          'active';

      const [duplicate] =
        await pool.query(
          `
            SELECT id
            FROM chief_editors
            WHERE email = ?
            AND id <> ?
            LIMIT 1
          `,
          [
            updatedEmail,
            id
          ]
        );

      if (duplicate.length) {
        return res.status(409).json({
          error:
            'Email is already registered to another Chief Editor.'
        });
      }

      await pool.execute(
        `
          UPDATE chief_editors
          SET
            full_name = ?,
            email = ?,
            phone = ?,
            status = ?,
            password = ?
          WHERE id = ?
        `,
        [
          updatedName,
          updatedEmail,
          updatedPhone,
          updatedStatus,
          updatedPassword,
          id
        ]
      );

      const [updatedRows] =
        await pool.query(
          `
            SELECT
              id,
              full_name,
              email,
              phone,
              status,
              created_at
            FROM chief_editors
            WHERE id = ?
          `,
          [id]
        );

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        action: 'chief_editor.update',
        targetType: 'chief_editor',
        targetId: id,
        targetTitle: existing.full_name,
        previousValue: `${existing.email} | ${existing.status || 'active'}`,
        newValue: `${updatedEmail} | ${updatedStatus}`,
      });

      res.json({
        message:
          'Chief Editor updated successfully.',
        chiefEditor:
          updatedRows[0]
      });

    } catch (error) {
      console.error(
        'Update chief editor error:',
        error
      );

      res.status(500).json({
        error:
          error.message ||
          'Unable to update chief editor.'
      });
    }
  }
);

app.delete(
  '/api/chief-editors/:id',
  requireAuth,
  requireAdmin,
  async (req, res) => {
    try {
      const {
        id
      } = req.params;

      const pool =
        getPool();

      const [existing] =
        await pool.query(
          `
            SELECT id
            FROM chief_editors
            WHERE id = ?
          `,
          [id]
        );

      if (!existing.length) {
        return res.status(404).json({
          error:
            'Chief Editor not found.'
        });
      }

      await pool.execute(
        `
          DELETE FROM chief_editors
          WHERE id = ?
        `,
        [id]
      );

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        action: 'chief_editor.delete',
        targetType: 'chief_editor',
        targetId: id,
        targetTitle: existingRows[0].full_name || existingRows[0].email,
        previousValue: existingRows[0].email,
      });

      res.json({
        message:
          'Chief Editor deleted successfully.'
      });

    } catch (error) {
      console.error(
        'Delete chief editor error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to delete chief editor.'
      });
    }
  }
);

/* =========================================================
   AUTH LOGIN
========================================================= */

app.post(
  '/api/auth/login',
  async (req, res) => {
    try {
      const {
        email,
        password
      } = req.body;

      if (
        !email ||
        !password
      ) {
        return res.status(400).json({
          error:
            'Email and password are required.'
        });
      }

      const pool =
        getPool();

      const cleanEmail =
        String(email)
          .trim()
          .toLowerCase();

      const clientIp =
        req.headers?.['x-forwarded-for'] || req.socket?.remoteAddress || 'unknown';

      const rateCheck =
        checkLoginRateLimit(clientIp, cleanEmail);

      if (rateCheck.blocked) {
        return res.status(429).json({
          error:
            'Too many login attempts. Please wait a few minutes and try again.'
        });
      }

      let user = null;

      let userTable = '';

      const [adminRows] =
        await pool.query(
          `
            SELECT *
            FROM admins
            WHERE email = ?
            LIMIT 1
          `,
          [cleanEmail]
        );

      if (adminRows.length) {
        user =
          adminRows[0];

        userTable =
          'admins';
      }

      if (!user) {
        const [chiefRows] =
          await pool.query(
            `
              SELECT *
              FROM chief_editors
              WHERE email = ?
              LIMIT 1
            `,
            [cleanEmail]
          );

        if (chiefRows.length) {
          user =
            chiefRows[0];

          userTable =
            'chief_editors';
        }
      }

      if (!user) {
        const [employeeRows] =
          await pool.query(
            `
              SELECT *
              FROM employees
              WHERE email = ?
              LIMIT 1
            `,
            [cleanEmail]
          );

        if (
          employeeRows.length
        ) {
          user =
            employeeRows[0];

          userTable =
            'employees';
        }
      }

      if (!user) {
        return res.status(401).json({
          error:
            'Invalid credentials.'
        });
      }

      if (
        user.status &&
        user.status !==
        'active'
      ) {
        return res.status(403).json({
          error:
            'Your account is not active.'
        });
      }

      let validPassword =
        false;

      try {
        validPassword =
          verifyPassword(
            password,
            user.password
          );
      } catch (passwordError) {
        console.error(
          'Password verification error:',
          passwordError
        );
      }

      if (!validPassword) {
        return res.status(401).json({
          error:
            'Invalid credentials.'
        });
      }

      const token =
        generateToken();

      await pool.execute(
        `
          UPDATE ${userTable}
          SET authToken = ?
          WHERE id = ?
        `,
        [
          token,
          user.id
        ]
      );

      let userRole =
        'Staff';

      let roleType =
        'employee';

      if (
        userTable ===
        'admins'
      ) {
        userRole =
          'admin';

        roleType =
          'admin';

      } else if (
        userTable ===
        'chief_editors'
      ) {
        userRole =
          'Chief Editor';

        roleType =
          'chief_editor';

      } else if (
        userTable ===
        'employees'
      ) {
        userRole =
          user.role ||
          'reporter';

        roleType =
          'employee';
      }

      clearLoginRateLimit(clientIp, cleanEmail);

      const responseUser = {
        id:
          user.id,

        email:
          user.email,

        full_name:
          user.full_name,

        nickname:
          userTable ===
          'employees'
            ? normalizeNickname(
                user.nickname
              )
            : null,

        phone:
          user.phone ||
          null,

        profile_image:
          user.profile_image ||
          user.profile_image_url ||
          null,

        profile_image_url:
          user.profile_image_url ||
          user.profile_image ||
          null,

        profile_image_public_id:
          user.profile_image_public_id ||
          null,

        language:
          user.language ||
          null,

        role:
          userRole,

        role_type:
          roleType,

        permissions:
          roleType === 'employee'
            ? await loadEmployeePermissionMap(user.id)
            : {}
      };

      res.json({
        user: responseUser,

        token
      });

    } catch (error) {
      console.error(
        'Login error:',
        error
      );

      res.status(500).json({
        error:
          error.message ||
          'Unable to log in.'
      });
    }
  }
);

/* =========================================================
   AUTH ME
========================================================= */

app.get(
  '/api/auth/me',
  requireAuth,
  async (req, res) => {
    try {
      let role =
        'Staff';

      if (
        req.user.role_type ===
        'admin'
      ) {
        role =
          'admin';

      } else if (
        req.user.role_type ===
        'chief_editor'
      ) {
        role =
          'Chief Editor';

      } else if (
        req.user.role_type ===
        'employee'
      ) {
        role =
          req.user.role ||
          'reporter';
      }

      res.json({
        user: {
          id:
            req.user.id,

          email:
            req.user.email,

          full_name:
            req.user.full_name,

          nickname:
            normalizeNickname(
              req.user.nickname
            ),

          phone:
            req.user.phone ||
            null,

          profile_image:
            req.user.profile_image ||
            req.user.profile_image_url ||
            null,

          profile_image_url:
            req.user.profile_image_url ||
            req.user.profile_image ||
            null,

          profile_image_public_id:
            req.user.profile_image_public_id ||
            null,

          language:
            req.user.language ||
            null,

          role,

          role_type:
            req.user.role_type,

          permissions:
            req.user.role_type === 'employee'
              ? (req.user.permissions || await loadEmployeePermissionMap(req.user.id))
              : {}
        }
      });

    } catch (error) {
      console.error(
        'Current user error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to get current user.'
      });
    }
  }
);

/* =========================================================
   CHANGE PASSWORD
========================================================= */

app.put(
  '/api/auth/change-password',
  requireAuth,
  async (req, res) => {
    try {
      const {
        current_password,
        new_password
      } = req.body;

      if (
        !current_password ||
        !new_password
      ) {
        return res.status(400).json({
          error:
            'Current password and new password are required.'
        });
      }

      if (
        String(new_password).length <
        6
      ) {
        return res.status(400).json({
          error:
            'New password must be at least 6 characters.'
        });
      }

      if (
        !verifyPassword(
          current_password,
          req.user.password
        )
      ) {
        return res.status(401).json({
          error:
            'Current password is incorrect.'
        });
      }

      const targetTable =
        userTableForRole(req.user.role_type);

      if (!targetTable) {
        return res.status(403).json({
          error:
            'Your account role is not supported.'
        });
      }

      await getPool().execute(
        `
          UPDATE ${targetTable}
          SET password = ?
          WHERE id = ?
        `,
        [
          hashPassword(
            new_password
          ),
          req.user.id
        ]
      );

      res.json({
        message:
          'Password changed successfully.'
      });

    } catch (error) {
      console.error(
        'Change password error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to change password.'
      });
    }
  }
);

/* =========================================================
   CHANGE EMAIL
========================================================= */

app.put(
  '/api/auth/change-email',
  requireAuth,
  async (req, res) => {
    try {
      const {
        new_email,
        current_password
      } = req.body;

      const cleanEmail =
        String(
          new_email || ''
        )
          .trim()
          .toLowerCase();

      if (
        !cleanEmail ||
        !current_password
      ) {
        return res.status(400).json({
          error:
            'New email and current password are required.'
        });
      }

      if (
        !/^\S+@\S+\.\S+$/.test(
          cleanEmail
        )
      ) {
        return res.status(400).json({
          error:
            'Please provide a valid email address.'
        });
      }

      if (
        !verifyPassword(
          current_password,
          req.user.password
        )
      ) {
        return res.status(401).json({
          error:
            'Current password is incorrect.'
        });
      }

      const targetTable =
        userTableForRole(req.user.role_type);

      if (!targetTable) {
        return res.status(403).json({
          error:
            'Your account role is not supported.'
        });
      }

      const [adminMatch] = await getPool().query(
        `SELECT id FROM admins WHERE email = ? LIMIT 1`,
        [cleanEmail]
      );

      const [chiefMatch] = await getPool().query(
        `SELECT id FROM chief_editors WHERE email = ? LIMIT 1`,
        [cleanEmail]
      );

      const [employeeMatch] = await getPool().query(
        `SELECT id FROM employees WHERE email = ? LIMIT 1`,
        [cleanEmail]
      );

      const ownedById = req.user.role_type === 'admin'
        ? adminMatch
        : req.user.role_type === 'chief_editor'
          ? chiefMatch
          : employeeMatch;

      const usedElsewhere =
        (adminMatch.length > 0 && ownedById !== adminMatch) ||
        (chiefMatch.length > 0 && ownedById !== chiefMatch) ||
        (employeeMatch.length > 0 && ownedById !== employeeMatch);

      if (usedElsewhere) {
        return res.status(409).json({
          error:
            'That email is already used by another account.'
        });
      }

      await getPool().execute(
        `
          UPDATE ${targetTable}
          SET email = ?
          WHERE id = ?
        `,
        [
          cleanEmail,
          req.user.id
        ]
      );

      const returnedRole =
        req.user.role_type === 'admin'
          ? 'admin'
          : req.user.role_type === 'chief_editor'
            ? 'Chief Editor'
            : req.user.role || 'Staff';

      res.json({
        message:
          'Email changed successfully.',

        user: {
          id:
            req.user.id,

          email:
            cleanEmail,

          full_name:
            req.user.full_name,

          nickname:
            normalizeNickname(
              req.user.nickname
            ),

          phone:
            req.user.phone ||
            null,

          profile_image:
            req.user.profile_image ||
            req.user.profile_image_url ||
            null,

          profile_image_url:
            req.user.profile_image_url ||
            req.user.profile_image ||
            null,

          profile_image_public_id:
            req.user.profile_image_public_id ||
            null,

          language:
            req.user.language ||
            null,

          role:
            returnedRole,

          role_type:
            req.user.role_type
        }
      });

    } catch (error) {
      console.error(
        'Change email error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to change email.'
      });
    }
  }
);

/* =========================================================
   LOGOUT
========================================================= */

app.post(
  '/api/auth/logout',
  requireAuth,
  async (req, res) => {
    try {
      const pool =
        getPool();

      let table =
        'employees';

      if (
        req.user.role_type ===
        'admin'
      ) {
        table =
          'admins';

      } else if (
        req.user.role_type ===
        'chief_editor'
      ) {
        table =
          'chief_editors';
      }

      await pool.execute(
        `
          UPDATE ${table}
          SET authToken = NULL
          WHERE id = ?
        `,
        [
          req.user.id
        ]
      );

      res.json({
        message:
          'Logged out successfully.'
      });

    } catch (error) {
      console.error(
        'Logout error:',
        error
      );

      res.status(500).json({
        error:
          'Unable to log out.'
      });
    }
  }
);

/* =========================================================
   PROFILE IMAGE UPDATE
========================================================= */

app.put(
  '/api/profile/image',
  requireAuth,
  profileUpload.single('image'),
  async (req, res) => {
    try {
      if (!req.file || !req.file.buffer) {
        return res.status(400).json({
          error: 'No image file was uploaded.'
        });
      }

      const table = req.user.role_type === 'admin'
        ? 'admins'
        : req.user.role_type === 'chief_editor'
          ? 'chief_editors'
          : 'employees';

      // Upload to Cloudinary instead of the local filesystem so
      // profile pictures survive container restarts on Render.
      // Optimize eagerly: 400x400 fill, face-aware crop, auto
      // format/quality so avatars are never served at full size.
      const { secure_url, public_id } = await uploadToCloudinary(
        req.file.buffer,
        'rubavu-today/profiles',
        {
          transformation: [
            {
              width: 400,
              height: 400,
              crop: 'fill',
              gravity: 'face',
              fetch_format: 'auto',
              quality: 'auto',
            },
          ],
        }
      );

      // Remove the previous Cloudinary asset if one exists.
      if (req.user.profile_image_public_id) {
        try {
          await cloudinary.uploader.destroy(req.user.profile_image_public_id);
        } catch (cleanupError) {
          console.error(
            '[profile-image] Failed to remove previous image:',
            cleanupError.message
          );
        }
      }

      await getPool().execute(
        `
          UPDATE ${table}
          SET profile_image = ?, profile_image_url = ?, profile_image_public_id = ?
          WHERE id = ?
        `,
        [secure_url, secure_url, public_id, req.user.id]
      );

      // Keep historical article author photos in sync so a changed
      // profile picture also refreshes on article cards/author boxes.
      const authorName = req.user.full_name || req.user.name || null;

      if (authorName) {
        try {
          await getPool().execute(
            `
              UPDATE posts
              SET author_profile_image = ?, author_profile_image_url = ?
              WHERE Author = ?
            `,
            [secure_url, secure_url, authorName]
          );
        } catch (syncError) {
          console.error(
            '[profile-image] Failed to sync post author images:',
            syncError.message
          );
        }
      }

      return res.json({
        message: 'Profile image updated successfully.',
        profile_image: secure_url,
        profile_image_url: secure_url,
        profile_image_public_id: public_id,
      });
    } catch (error) {
      console.error('Profile image update error:', error);
      return res.status(500).json({
        error: 'Unable to update profile image.'
      });
    }
  }
);

app.delete(
  '/api/profile/image',
  requireAuth,
  async (req, res) => {
    try {
      const table = req.user.role_type === 'admin'
        ? 'admins'
        : req.user.role_type === 'chief_editor'
          ? 'chief_editors'
          : 'employees';

      if (req.user.profile_image_public_id) {
        try {
          await cloudinary.uploader.destroy(req.user.profile_image_public_id);
        } catch (cleanupError) {
          console.error(
            '[profile-image] Failed to remove Cloudinary asset:',
            cleanupError.message
          );
        }
      }

      await getPool().execute(
        `
          UPDATE ${table}
          SET profile_image = NULL, profile_image_url = NULL, profile_image_public_id = NULL
          WHERE id = ?
        `,
        [req.user.id]
      );

      const authorName = req.user.full_name || req.user.name || null;

      if (authorName) {
        try {
          await getPool().execute(
            `
              UPDATE posts
              SET author_profile_image = NULL, author_profile_image_url = NULL
              WHERE Author = ?
            `,
            [authorName]
          );
        } catch (syncError) {
          console.error(
            '[profile-image] Failed to sync post author images on removal:',
            syncError.message
          );
        }
      }

      return res.json({
        message: 'Profile image removed successfully.',
        profile_image: null,
        profile_image_url: null,
        profile_image_public_id: null,
      });
    } catch (error) {
      console.error('Profile image removal error:', error);
      return res.status(500).json({
        error: 'Unable to remove profile image.'
      });
    }
  }
);

/* =========================================================
   EMPLOYEE PROFILE UPDATE
========================================================= */

app.put(
  '/api/profile',
  requireAuth,
  async (req, res) => {
    try {
      const {
        full_name,
        nickname,
        department,
        phone,
        bio
      } = req.body || {};

      const isEmployee =
        req.user.role_type ===
        'employee';

      /* Security: the official full_name is controlled by the Admin
         Dashboard. An employee may only change their own nickname. */
      if (
        isEmployee &&
        full_name !== undefined &&
        String(full_name).trim() &&
        String(full_name).trim() !==
          String(req.user.full_name || '').trim()
      ) {
        return res.status(403).json({
          error:
            'Usobwa urashobora guhindura nickname gusa. Amazina yombi yahindurwa n\'umuyobozi.'
        });
      }

      if (
        !full_name &&
        nickname === undefined &&
        department === undefined &&
        phone === undefined &&
        bio === undefined
      ) {
        return res.status(400).json({
          error: 'Nta kintu gihinduka.'
        });
      }

      const table =
        req.user.role_type === 'admin'
          ? 'admins'
          : req.user.role_type === 'chief_editor'
            ? 'chief_editors'
            : 'employees';

      const updates = [];
      const params = [];

      /* Only Admin / Chief Editor may change the real name. */
      if (
        !isEmployee &&
        full_name &&
        String(full_name).trim()
      ) {
        updates.push('full_name = ?');
        params.push(String(full_name).trim().slice(0, 100));
      }

      /* Nicknames are an employee-only column. */
      if (
        isEmployee &&
        nickname !== undefined
      ) {
        updates.push('nickname = ?');
        params.push(
          normalizeNickname(nickname)
        );
      }

      if (department !== undefined) {
        updates.push('department = ?');
        params.push(
          department === ''
            ? null
            : String(department).trim().slice(0, 100)
        );
      }

      if (phone !== undefined) {
        updates.push('phone = ?');
        params.push(
          phone === ''
            ? null
            : String(phone).trim().slice(0, 20)
        );
      }

      if (bio !== undefined) {
        updates.push('bio = ?');
        params.push(
          bio === ''
            ? null
            : String(bio).trim().slice(0, 2000)
        );
      }

      if (!updates.length) {
        return res.status(400).json({
          error: 'Nta kintu gihinduka.'
        });
      }

      params.push(req.user.id);

      await getPool().execute(
        `
          UPDATE ${table}
          SET ${updates.join(', ')}
          WHERE id = ?
        `,
        params
      );

      await recordAudit({
        actorRole: req.user.role_type,
        actorName: req.user.full_name || req.user.email,
        action: 'profile.update',
        targetType: table,
        targetId: req.user.id,
        targetTitle: full_name || 'profile',
      });

      const [rows] = await getPool().query(
        `
          SELECT *
          FROM ${table}
          WHERE id = ?
          LIMIT 1
        `,
        [req.user.id]
      );

      const user = rows?.[0] || null;

      if (user) {
        delete user.password;
      }

      res.json({
        message: 'Umwirondoro wahinduwe neza.',
        user
      });
    } catch (error) {
      console.error(
        'Profile update error:',
        error
      );
      return res.status(500).json({
        error:
          error.message ||
          'Unable to update profile.'
      });
    }
  }
);

/* =========================================================
   PREFERRED LANGUAGE
   Persists the language the signed-in user picked on the site so it
   follows them to any other device/browser they log in from.
========================================================= */

const SUPPORTED_LANGUAGE_CODES = [
  'rw',
  'en',
  'fr',
  'sw'
];

app.put(
  '/api/profile/language',
  requireAuth,
  async (req, res) => {
    try {
      const value =
        String(
          (req.body || {}).language || ''
        ).trim();

      if (
        !SUPPORTED_LANGUAGE_CODES.includes(
          value
        )
      ) {
        return res.status(400).json({
          error:
            'Unsupported language.'
        });
      }

      const table =
        req.user.role_type === 'admin'
          ? 'admins'
          : req.user.role_type === 'chief_editor'
            ? 'chief_editors'
            : 'employees';

      await getPool().execute(
        `
          UPDATE ${table}
          SET language = ?
          WHERE id = ?
        `,
        [
          value,
          req.user.id
        ]
      );

      res.json({
        language: value
      });

    } catch (error) {
      console.error(
        'Preferred language error:',
        error
      );

      return res.status(500).json({
        error:
          error.message ||
          'Unable to save language.'
      });
    }
  }
);

/* =========================================================
   HEALTH
========================================================= */
app.get(
  '/api/health',
  async (req, res) => {
    try {
      await getPool().query('SELECT 1');

      res.status(200).json({
        success: true,
        message: 'Rubavu Today backend is running.',
        db: 'ok',
        time: new Date().toISOString()
      });
    } catch (error) {
      res.status(503).json({
        success: false,
        message: 'Database is unreachable.',
        db: 'error',
        time: new Date().toISOString()
      });
    }
  }
);

/* =========================================================
   404 HANDLER
========================================================= */

app.use(
  (req, res) => {
    console.log(
      `[404] No route matched: ${req.method} ${req.originalUrl}`
    );

    res.status(404).json({
      error:
        'API endpoint not found.'
    });
  }
);

/* =========================================================
   GLOBAL ERROR HANDLER
========================================================= */

app.use(
  (
    error,
    req,
    res,
    next
  ) => {
    console.error(
      'Global server error:',
      error
    );

    if (
      error instanceof
      multer.MulterError
    ) {
      const message =
        error.code === 'LIMIT_FILE_SIZE'
          ? `Image is too large. Maximum allowed size is ${IMAGE_UPLOAD_MAX_KB} KB.`
          : 'File upload error: ' + error.message;

      return res.status(400).json({
        error: message
      });
    }

    if (
      error &&
      /image files are allowed/i.test(
        error.message || ''
      )
    ) {
      return res.status(400).json({
        error:
          error.message
      });
    }

    return res.status(500).json({
      error:
        error.message ||
        'Internal server error.'
    });
  }
);

/* =========================================================
   START SERVER
========================================================= */

async function startServer() {
  try {
    console.log(
      '[server] Initializing database...'
    );

    await init();

    console.log(
      '[server] Database initialization completed.'
    );

    /* ------------------------------------------
       Cloudinary startup diagnostics
    ------------------------------------------- */

    console.log(
      '[cloudinary] Cloud:',
      process.env.CLOUDINARY_CLOUD_NAME || 'MISSING'
    );

    console.log(
      '[cloudinary] API Key:',
      process.env.CLOUDINARY_API_KEY
        ? `${String(process.env.CLOUDINARY_API_KEY).slice(0, 4)}****`
        : 'MISSING'
    );

    console.log(
      '[cloudinary] API Secret:',
      process.env.CLOUDINARY_API_SECRET ? 'LOADED' : 'MISSING'
    );

    /* Measure host-clock skew so Cloudinary uploads use a corrected timestamp
       even if the machine clock is out of sync with real time. */
    ensureCloudinaryClockSkewMeasured();

    console.log(
      `[server] Upload directory: ${uploadsDir}`
    );

    const server =
      app.listen(
        port,
        '0.0.0.0',
        () => {
          console.log(
            `Backend server is running on port ${port}`
          );

          console.log(
            `Uploads directory: ${uploadsDir}`
          );

          console.log(
            `Health endpoint: /api/health`
          );

          console.log(
            `Uploads endpoint: /uploads/`
          );
        }
      );

    server.on(
      'error',
      (err) => {
        if (
          err.code ===
          'EADDRINUSE'
        ) {
          console.error(
            `[FATAL] Port ${port} is already in use.`
          );

          process.exit(1);

        } else {
          console.error(
            'Server failed to start:',
            err
          );

          process.exit(1);
        }
      }
    );

    const shutdownInProgress =
      { current: false };

    const handleShutdown = (
      signal
    ) => {
      if (shutdownInProgress.current) {
        return;
      }

      shutdownInProgress.current = true;

      console.log(
        `[server] ${signal} received. Shutting down gracefully...`
      );

      const forceExitTimer = setTimeout(
        () => {
          console.error(
            '[server] Forced exit after shutdown timeout.'
          );

          process.exit(1);
        },
        15000
      );

      if (typeof server.closeIdleConnections === 'function') {
        server.closeIdleConnections();
      }

      server.close(
        async () => {
          try {
            await closeCache();
          } catch (error) {
            console.error(
              '[cache] Failed to close cache:',
              error.message
            );
          }

          clearTimeout(forceExitTimer);

          console.log(
            '[server] HTTP server closed.'
          );

          process.exit(0);
        }
      );
    };

    process.once(
      'SIGTERM',
      () => handleShutdown('SIGTERM')
    );

    process.once(
      'SIGINT',
      () => handleShutdown('SIGINT')
    );

  } catch (error) {
    console.error(
      'Server startup failed:',
      error
    );

    process.exit(1);
  }
}

startServer();
