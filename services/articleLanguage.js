const ARTICLE_LANGUAGES = Object.freeze(['rw', 'en']);

function normalizeArticleLanguage(value, fallback = null) {
  const normalized = String(value || '').trim().toLowerCase();
  if (normalized === 'rw' || normalized === 'en') return normalized;
  return fallback;
}

function isArticleLanguage(value) {
  return normalizeArticleLanguage(value) === value;
}

function canChangeArticleLanguage(role, currentLanguage, requestedLanguage) {
  const current = normalizeArticleLanguage(currentLanguage, 'rw');
  const requested = normalizeArticleLanguage(requestedLanguage, null);
  if (!requested || current === requested) return true;

  return ['admin', 'chief_editor'].includes(
    String(role || '').trim().toLowerCase()
  );
}

const RW_MARKERS = Object.freeze([
  'amakuru', 'abaturage', 'uburezi', 'ubuzima', 'ubukungu', 'imyidagaduro',
  'imikino', 'inkuru', 'yagize', 'yavuze', 'mushya', 'mashya', 'agezweho',
  'hagati', 'munsi', 'ntibyashobotse', 'akarere', 'abanyarwanda', 'igihugu',
  'umuyobozi', 'ubuyobozi', 'yatangaje', 'yabwiye', 'urwego', 'bemeje',
  'icyiciro', 'umwaka', 'yabaye', 'bashya', 'yemeje', 'ibihugu', 'abanyamakuru',
]);

const EN_MARKERS = Object.freeze([
  'news', 'report', 'reports', 'government', 'minister', 'people', 'according',
  'announced', 'during', 'after', 'before', 'against', 'between', 'country',
  'district', 'education', 'health', 'economy', 'sports', 'entertainment',
  'police', 'officials', 'meeting', 'program', 'project', 'million', 'year',
  'national', 'international', 'president', 'school', 'university', 'business',
  'election', 'court', 'families', 'services', 'support', 'policy',
]);

function tokenize(text) {
  return String(text || '')
    .toLowerCase()
    .replace(/<[^>]*>/g, ' ')
    .match(/[\p{L}]+/gu) || [];
}

function classifyPostLanguage(post) {
  const source = [
    post?.summary,
    post?.description,
    post?.seo_description,
    post?.content_blocks,
  ].filter(Boolean).join(' ');

  const tokens = tokenize(source);
  if (tokens.length < 30) return null;

  const counts = new Map();
  tokens.forEach((token) => counts.set(token, (counts.get(token) || 0) + 1));

  const scoreMarkers = (markers) => {
    let score = 0;
    let matches = 0;
    markers.forEach((marker) => {
      if (counts.has(marker)) {
        matches += 1;
        score += Math.min(counts.get(marker), 4);
      }
    });
    return { score, matches };
  };

  const rw = scoreMarkers(RW_MARKERS);
  const en = scoreMarkers(EN_MARKERS);
  const difference = Math.abs(rw.score - en.score);
  if (difference < 3) return null;

  const winner = rw.score > en.score ? rw : en;
  const loser = rw.score > en.score ? en : rw;
  if (
    winner.score < 5 ||
    winner.matches < 3 ||
    winner.score < loser.score * 1.5
  ) {
    return null;
  }

  return rw.score > en.score ? 'rw' : 'en';
}

module.exports = {
  ARTICLE_LANGUAGES,
  normalizeArticleLanguage,
  isArticleLanguage,
  canChangeArticleLanguage,
  classifyPostLanguage,
};
