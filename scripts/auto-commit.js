'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

function git(args, cwd) {
  const result = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    windowsHide: true,
  });
  if (result.error) throw result.error;
  if (result.status !== 0) {
    throw new Error((result.stderr || result.stdout || 'Git command failed').trim());
  }
  return result.stdout;
}

const repoRoot = path.resolve(git(['rev-parse', '--show-toplevel'], process.cwd()).trim());
const lastCommittedContent = new Map();

function isSensitivePath(relativePath) {
  const name = path.basename(relativePath).toLowerCase();
  return name === '.env'
    || (name.startsWith('.env.') && name !== '.env.example')
    || /\.(pem|key|p12|pfx)$/i.test(name)
    || /^(secrets?|credentials?)(\.|$)/i.test(name);
}

function commitChange(filename) {
  const filePath = path.resolve(repoRoot, filename);
  const relativePath = path.relative(repoRoot, filePath);
  if (!relativePath || relativePath.startsWith('..') || path.isAbsolute(relativePath)) return;
  if (relativePath.split(path.sep)[0] === '.git' || isSensitivePath(relativePath)) return;

  const status = git(
    ['status', '--porcelain', '--untracked-files=all', '--', relativePath],
    repoRoot
  );
  if (!status.trim()) return;

  let contentHash = 'deleted';
  if (fs.existsSync(filePath)) {
    if (!fs.statSync(filePath).isFile()) return;
    contentHash = crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
  }
  if (lastCommittedContent.get(relativePath) === contentHash) return;

  git(['add', '--', relativePath], repoRoot);
  git(['commit', '--only', '-m', `Auto-commit: ${relativePath}`, '--', relativePath], repoRoot);
  lastCommittedContent.set(relativePath, contentHash);
  console.log(`Committed ${relativePath}`);
}

const watcher = fs.watch(repoRoot, { recursive: true }, (_eventType, filename) => {
  if (filename === null) {
    console.error('Could not identify the changed file; it was not committed.');
    return;
  }
  try {
    commitChange(filename.toString());
  } catch (error) {
    console.error(`Auto-commit failed: ${error.message}`);
  }
});

watcher.on('error', (error) => {
  console.error(`File watcher failed: ${error.message}`);
  process.exitCode = 1;
});

console.log(`Watching ${repoRoot} for changes. Press Ctrl+C to stop.`);
