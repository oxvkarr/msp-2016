'use strict';

// upload-missing-assets.js
// Uploads all files from extracted ZIP public/ to R2, skipping those already present.
// Usage: node tools/upload-missing-assets.js
// Env: R2_ENDPOINT, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, R2_BUCKET, PUBLIC_DIR

const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const PUBLIC_DIR = process.env.PUBLIC_DIR || 'C:/Users/oskar/AppData/Local/Temp/opencode/msp2016_extracted/MSP2016/app/public';

let S3Client, PutObjectCommand, HeadObjectCommand;
try {
  ({ S3Client, PutObjectCommand, HeadObjectCommand } = require('@aws-sdk/client-s3'));
} catch (e) {
  console.error('AWS SDK not found');
  process.exit(1);
}

const endpoint = process.env.R2_ENDPOINT;
const accessKeyId = process.env.R2_ACCESS_KEY_ID;
const secretAccessKey = process.env.R2_SECRET_ACCESS_KEY;
const bucket = process.env.R2_BUCKET || 'msp-assets';
const prefix = '2016';

if (!endpoint || !accessKeyId || !secretAccessKey) {
  console.error('Missing R2 credentials');
  process.exit(1);
}

const client = new S3Client({ region: 'auto', endpoint, credentials: { accessKeyId, secretAccessKey } });

function walkDir(dir) {
  const files = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) files.push(...walkDir(full));
    else files.push(full);
  }
  return files;
}

function guessContentType(filePath) {
  const ext = path.extname(filePath).toLowerCase();
  const map = {
    '.swf': 'application/x-shockwave-flash',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.gif': 'image/gif',
    '.mp3': 'audio/mpeg',
    '.txt': 'text/plain',
    '.xml': 'text/xml',
    '.json': 'application/json',
    '.css': 'text/css',
    '.html': 'text/html',
    '.js': 'application/javascript',
    '.mp4': 'video/mp4',
    '.otf': 'font/otf',
    '.ttf': 'font/ttf',
    '.jsonc': 'application/json',
    '.dbswf': 'application/x-shockwave-flash',
  };
  return map[ext] || 'application/octet-stream';
}

async function fileExistsInR2(key) {
  try {
    await client.send(new HeadObjectCommand({ Bucket: bucket, Key: key }));
    return true;
  } catch (e) {
    return false;
  }
}

async function main() {
  if (!fs.existsSync(PUBLIC_DIR)) {
    console.error('Public dir not found: ' + PUBLIC_DIR);
    process.exit(1);
  }
  const files = walkDir(PUBLIC_DIR);
  console.log('[R2] found ' + files.length + ' files in public/');
  let uploaded = 0;
  let skipped = 0;
  let failed = 0;
  for (const f of files) {
    const relative = path.relative(PUBLIC_DIR, f).replace(/\\/g, '/');
    const r2Key = prefix + '/' + relative;
    // Check if already in R2
    if (await fileExistsInR2(r2Key)) {
      skipped++;
      continue;
    }
    try {
      const body = fs.readFileSync(f);
      await client.send(new PutObjectCommand({ Bucket: bucket, Key: r2Key, Body: body, ContentType: guessContentType(f) }));
      uploaded++;
      console.log('[OK] ' + r2Key + ' (' + body.length + ' bytes)');
    } catch (e) {
      failed++;
      console.log('[FAIL] ' + r2Key + ': ' + e.message);
    }
  }
  console.log('\nDone: uploaded=' + uploaded + ', skipped=' + skipped + ', failed=' + failed);
}

main().catch(e => { console.error(e); process.exit(1); });
