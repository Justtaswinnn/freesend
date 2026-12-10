import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');
const distDir = path.join(__dirname, 'dist');

await fs.rm(distDir, { recursive: true, force: true });
await fs.mkdir(distDir, { recursive: true });
await fs.cp(path.join(rootDir, 'web'), distDir, { recursive: true });
await fs.cp(path.join(rootDir, 'shared'), path.join(distDir, 'shared'), { recursive: true });

console.log(`Prepared Tauri frontend dist at ${distDir}`);
