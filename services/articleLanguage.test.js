const test = require('node:test');
const assert = require('node:assert/strict');

const {
  normalizeArticleLanguage,
  isArticleLanguage,
  classifyPostLanguage,
} = require('./articleLanguage');

test('normalizes article language codes', () => {
  assert.equal(normalizeArticleLanguage(' EN '), 'en');
  assert.equal(normalizeArticleLanguage('RW'), 'rw');
  assert.equal(normalizeArticleLanguage('fr', 'rw'), 'rw');
  assert.equal(normalizeArticleLanguage('', null), null);
  assert.equal(isArticleLanguage('en'), true);
  assert.equal(isArticleLanguage('fr'), false);
});

test('classifies Kinyarwanda article text', () => {
  const language = classifyPostLanguage({
    title: 'Amakuru mashya muri Rubavu',
    description: 'Abaturage bavuze ko uburezi bukeneye kuvugururwa muri aka karere.',
  });

  assert.equal(language, 'rw');
});

test('classifies English article text', () => {
  const language = classifyPostLanguage({
    title: 'Rubavu education program expands',
    description: 'The government said the program will help people in the district.',
  });

  assert.equal(language, 'en');
});

test('returns null for text without reliable markers', () => {
  assert.equal(classifyPostLanguage({ title: 'Rubavu 2026' }), null);
});
