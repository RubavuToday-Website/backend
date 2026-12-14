const ARTICLE_LANGUAGES = Object.freeze(['rw', 'en']);

function normalizeArticleLanguage(value, fallback = null) {
  const normalized = String(value || '').trim().toLowerCase();
  if (normalized === 'rw' || normalized === 'en') return normalized;
  return fallback;
}

function isArticleLanguage(value) {
  return normalizeArticleLanguage(value) === value;
}

const RW_MARKERS = Object.freeze([
  'amakuru', 'abaturage', 'uburezi', 'ubuzima', 'ubukungu', 'imyidagaduro',
  'imikino', 'inkuru', 'iyi', 'iyo', 'muri', 'ku', 'kuri', 'wa', 'ya', 'yi',
  'yagize', 'yavuze', 'yari', 'ari', 'ni', 'nta', 'nka', 'cyane', 'mushya',
  'mashya', 'agezweho', 'hagati', 'munsi', 'ubwo', 'nabwo', 'kwari', 'bavuze',
  'bacye', 'turimo', 'dufite', 'iryo', 'uri', 'uyu', 'ubu', 'ntibyashobotse',
]);

const EN_MARKERS = Object.freeze([
  'the', 'and', 'in', 'of', 'to', 'a', 'is', 'are', 'was', 'were', 'for', 'on',
  'with', 'this', 'that', 'from', 'by', 'said', 'says', 'has', 'have', 'had',
  'news', 'report', 'reports', 'government', 'minister', 'people', 'according',
  'announced', 'during', 'after', 'before', 'against', 'between', 'country',
  'district', 'education', 'health', 'economy', 'sports', 'entertainment',
  'police', 'officials', 'meeting', 'program', 'project', 'million', 'year',
]);

function tokenize(text) {
  return String(text || '')
    .toLowerCase()
    .replace(/<[^>]*>/g, ' ')
    .match(/[\p{L}]+/gu) || [];
}

function classifyPostLanguage(post) {
  const source = [
    post?.title,
    post?.summary,
    post?.description,
    post?.seo_description,
    post?.content_blocks,
  ].filter(Boolean).join(' ');

  const tokens = tokenize(source);
  if (!tokens.length) return null;

  const counts = new Map();
  tokens.forEach((token) => counts.set(token, (counts.get(token) || 0) + 1));

  let rwScore = 0;
  let enScore = 0;

  RW_MARKERS.forEach((marker) => {
    if (counts.has(marker)) rwScore += Math.min(counts.get(marker), 4);
  });

  EN_MARKERS.forEach((marker) => {
    if (counts.has(marker)) enScore += Math.min(counts.get(marker), 4);
  });

  if (rwScore === enScore) return null;
  return rwScore > enScore ? 'rw' : 'en';
}

module.exports = {
  ARTICLE_LANGUAGES,
  normalizeArticleLanguage,
  isArticleLanguage,
  classifyPostLanguage,
};
