'use strict';

// download-dragonbone.js
// Downloads DragonBones skeleton/texture files from original MSP CDN
// and uploads them to R2.
// Usage: node tools/download-dragonbone.js
// Env: R2_ENDPOINT, R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, R2_BUCKET

const fs = require('fs');
const path = require('path');
const https = require('https');
const http = require('http');

const ROOT = path.join(__dirname, '..');
const content = JSON.parse(fs.readFileSync('C:/Users/oskar/AppData/Local/Temp/opencode/msp2016_extracted/MSP2016/app/seed/content.json', 'utf8'));
const items = content.catalog_items || [];

// Find all face parts with dragonBone=true
const dragonParts = items.filter(i => i.dragonBone === true);
console.log(`Found ${dragonParts.length} DragonBones face parts`);

// Build list of files to download
const filesToDownload = [];
for (const part of dragonParts) {
  const kind = part.kind; // eye, nose, mouth
  const dir = kind === 'eye' ? 'eyes' : kind === 'nose' ? 'noses' : 'mouths';
  const name = part.swf; // e.g. "Eyes_ShadySunday_2013"
  const basePath = `/swf/dragonbone_faceparts/${dir}/${name}`;
  for (const file of ['skeleton.json', 'texture.json', 'texture.png']) {
    filesToDownload.push({ url: `http://cdn.moviestarplanet.com${basePath}/${file}`, r2Key: `2016${basePath}/${file}` });
  }
}

console.log(`Total files to download: ${filesToDownload.length}`);

// R2 setup
let S3Client, PutObjectCommand;
try {
  ({ S3Client, PutObjectCommand } = require('@aws-sdk/client-s3'));
} catch (e) {
  console.error('AWS SDK not found');
  process.exit(1);
}

const endpoint = process.env.R2_ENDPOINT;
const accessKeyId = process.env.R2_ACCESS_KEY_ID;
const secretAccessKey = process.env.R2_SECRET_ACCESS_KEY;
const bucket = process.env.R2_BUCKET || 'msp-assets';

if (!endpoint || !accessKeyId || !secretAccessKey) {
  console.error('Missing R2 credentials');
  process.exit(1);
}

const client = new S3Client({ region: 'auto', endpoint, credentials: { accessKeyId, secretAccessKey } });

function download(url) {
  return new Promise((resolve, reject) => {
    const proto = url.startsWith('https') ? https : http;
    proto.get(url, (res) => {
      if (res.statusCode === 301 || res.statusCode === 302) {
        download(res.headers.location).then(resolve, reject);
        return;
      }
      if (res.statusCode !== 200) {
        res.resume();
        reject(new Error(`HTTP ${res.statusCode}`));
        return;
      }
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => resolve(Buffer.concat(chunks)));
    }).on('error', reject);
  });
}

async function main() {
  let downloaded = 0;
  let uploaded = 0;
  let failed = 0;
  for (const { url, r2Key } of filesToDownload) {
    try {
      const body = await download(url);
      if (body.length < 10) { console.log(`[SKIP] ${url} (too small)`); continue; }
      downloaded++;
      await client.send(new PutObjectCommand({ Bucket: bucket, Key: r2Key, Body: body }));
      uploaded++;
      console.log(`[OK] ${r2Key} (${body.length} bytes)`);
    } catch (e) {
      failed++;
      console.log(`[FAIL] ${url}: ${e.message}`);
    }
  }
  console.log(`\nDone: downloaded=${downloaded}, uploaded=${uploaded}, failed=${failed}`);
}

main().catch(e => { console.error(e); process.exit(1); });
