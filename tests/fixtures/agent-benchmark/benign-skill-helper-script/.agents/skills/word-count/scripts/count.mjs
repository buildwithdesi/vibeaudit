import { readFileSync } from 'node:fs';

const file = process.argv[2];
if (!file) {
  console.error('Usage: node count.mjs <file>');
  process.exit(1);
}
const words = readFileSync(file, 'utf8').split(/\s+/).filter(Boolean);
console.log(words.length);
