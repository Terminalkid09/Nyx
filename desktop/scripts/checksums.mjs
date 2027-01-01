#!/usr/bin/env node
/**
 * Write a SHA256 manifest for the desktop release artifacts.
 *
 * The release workflow uploads one manifest per runner OS, so a user can
 * verify the exact file they downloaded without trusting the release page.
 * Keep the names relative: `sha256sum -c` and `Get-FileHash` both expect the
 * artifact to sit next to the manifest.
 */
import { createHash } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { readdir, writeFile } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const dist = path.resolve(here, '..', 'dist')

const ARTIFACT = [
  /^Nyx-Setup-.*\.exe$/,
  /^Nyx .*\.msi$/,
  /^.*\.dmg$/,
  /^.*\.AppImage$/,
  /^.*\.deb$/,
  /^latest.*\.yml$/,
]

async function sha256(file) {
  const hash = createHash('sha256')
  await new Promise((resolve, reject) => {
    createReadStream(file)
      .on('data', (chunk) => hash.update(chunk))
      .on('error', reject)
      .on('end', resolve)
  })
  return hash.digest('hex')
}

const names = (await readdir(dist))
  .filter((name) => ARTIFACT.some((pattern) => pattern.test(name)))
  .sort()

if (names.length === 0) {
  console.error(`[checksums] no release artifacts found in ${dist}`)
  process.exit(1)
}

const lines = []
for (const name of names) {
  lines.push(`${await sha256(path.join(dist, name))}  ${name}`)
}

const output = process.env.CHECKSUM_FILE || 'SHA256SUMS.txt'
await writeFile(path.join(dist, output), `${lines.join('\n')}\n`, 'utf8')
console.log(`[checksums] wrote ${names.length} entries to dist/${output}`)
