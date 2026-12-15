// Bundles the ML-DSA implementation into one readable ES module that the browser
// loads from our own origin (no CDN: a login page should not run third-party code
// fetched at runtime). Run:  npm install && npm run build
//
// The output is deliberately NOT minified so it can be read and diffed. To check
// that the committed bundle really is what the pinned package produces, rebuild
// and compare the SHA-256 in public/vendor/noble-ml-dsa.js.sha256.
import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';

const outDir = 'public/vendor';
const outfile = `${outDir}/noble-ml-dsa.js`;
mkdirSync(outDir, { recursive: true });

await build({
  stdin: {
    contents: "export { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';\n",
    resolveDir: process.cwd(),
    sourcefile: 'vendor-entry.js',
  },
  bundle: true,
  format: 'esm',
  platform: 'browser',
  target: 'es2022',
  minify: false,
  legalComments: 'inline',
  outfile,
  logLevel: 'info',
});

const sha = createHash('sha256').update(readFileSync(outfile)).digest('hex');
writeFileSync(`${outfile}.sha256`, `${sha}  noble-ml-dsa.js\n`);

// Read package.json by path: these packages restrict their "exports", so it cannot be require()d.
const version = (name) => JSON.parse(readFileSync(`node_modules/${name}/package.json`, 'utf8')).version;
writeFileSync(
  `${outDir}/VERSIONS.txt`,
  [
    'Contents of noble-ml-dsa.js (ML-DSA, FIPS 204), bundled with esbuild:',
    `  @noble/post-quantum ${version('@noble/post-quantum')}  (MIT)`,
    `  @noble/curves       ${version('@noble/curves')}  (MIT)`,
    `  @noble/hashes       ${version('@noble/hashes')}  (MIT)`,
    `  esbuild             ${version('esbuild')}`,
    '',
    'The library states it has not been independently audited and does not claim',
    'constant-time execution. See docs/DESIGN.md before relying on it.',
    '',
  ].join('\n'),
);
copyFileSync('node_modules/@noble/post-quantum/LICENSE', `${outDir}/LICENSE-noble-post-quantum.txt`);
console.log(`sha256 ${sha}`);