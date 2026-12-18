import { readFileSync, writeFileSync } from 'node:fs';

const { version } = JSON.parse(readFileSync('package.json', 'utf8'));
const file = 'src/version.ts';
const source = readFileSync(file, 'utf8');
const updated = source.replace(/SDK_VERSION = '[^']*'/, `SDK_VERSION = '${version}'`);
if (updated === source && !source.includes(`SDK_VERSION = '${version}'`)) {
  throw new Error(`SDK_VERSION not found in ${file}`);
}
writeFileSync(file, updated);
