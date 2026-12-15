const test = require('node:test');
const assert = require('node:assert/strict');

const {
  normalizeArticleLanguage,
  isArticleLanguage,
  canChangeArticleLanguage,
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
    description: [
      'Abaturage bo mu karere bavuga ko uburezi n’ubuzima bigomba kunozwa.',
      'Umuyobozi w’akarere yatangaje ko ubuyobozi buzashyigikira abaturage.',
      'Abanyamakuru bavuze ko iki gihugu gikomeje gutera imbere muri uyu mwaka.',
    ].join(' '),
  });

  assert.equal(language, 'rw');
});

test('classifies English article text', () => {
  const language = classifyPostLanguage({
    title: 'Rubavu education program expands',
    description: [
      'The government announced a new education program during a meeting.',
      'Officials said the project will support families and services across the district.',
      'The minister said the national policy will improve schools and public health.',
    ].join(' '),
  });

  assert.equal(language, 'en');
});

test('returns null for text without reliable markers', () => {
  assert.equal(classifyPostLanguage({
    title: 'The government announces an education program',
  }), null);
});

test('employees cannot change an existing post language', () => {
  assert.equal(canChangeArticleLanguage('employee', 'rw', 'en'), false);
  assert.equal(canChangeArticleLanguage('employee', 'en', 'rw'), false);
  assert.equal(canChangeArticleLanguage('employee', 'rw', 'rw'), true);
});

test('admins and chief editors can change an existing post language', () => {
  assert.equal(canChangeArticleLanguage('admin', 'rw', 'en'), true);
  assert.equal(canChangeArticleLanguage('chief_editor', 'en', 'rw'), true);
});
