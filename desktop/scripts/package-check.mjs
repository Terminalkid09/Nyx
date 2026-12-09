#!/usr/bin/env node
/**
 * Packaging smoke check.
 *
 * This does not install anything (that needs UAC on Windows and a clean
 * machine); it proves that the build actually produced the installer, the
 * update metadata and the unpacked runtime resources, and that the versions
 * agree. Run it after `npm run dist`.
 */
import { createHash } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { access, readFile, readdir, stat } from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const desktop = path.resolve(here, '..')
const repo = path.resolve(desktop, '..')
const dist = path.join(desktop, 'dist')
const errors = []

async function exists(file) {
  try {
    await access(file)
    return true
  } catch {
    return false
  }
}

async function requireFile(file, minBytes = 1) {
  if (!(await exists(file))) {
    errors.push(`missing: ${path.relative(repo, file)}`)
    return
  }
  const info = await stat(file)
  if (info.size < minBytes) {
    errors.push(`too small: ${path.relative(repo, file)} (${info.size} bytes)`)
  }
}

async function hash(file) {
  const digest = createHash('sha256')
  await new Promise((resolve, reject) => {
    createReadStream(file)
      .on('data', (chunk) => digest.update(chunk))
      .on('error', reject)
      .on('end', resolve)
  })
  return digest.digest('hex')
}

const pkg = JSON.parse(await readFile(path.join(desktop, 'package.json'), 'utf8'))
const version = pkg.version
const platform = process.platform

await requireFile(path.join(repo, 'dist', platform === 'win32' ? 'nyx-backend.exe' : 'nyx-backend'), 20_000_000)
await requireFile(
  path.join(repo, 'dist', platform === 'win32' ? 'nyx-collaborator.exe' : 'nyx-collaborator'),
  1_000_000,
)

if (platform === 'win32') {
  const installer = path.join(dist, `Nyx-Setup-${version}.exe`)
  const msi = path.join(dist, `Nyx ${version}.msi`)
  await requireFile(installer, 50_000_000)
  await requireFile(msi, 50_000_000)
  await requireFile(path.join(dist, 'latest.yml'))
  await requireFile(path.join(dist, 'win-unpacked', 'Nyx.exe'), 10_000_000)
  await requireFile(path.join(dist, 'win-unpacked', 'resources', 'app.asar'), 100_000)
  await requireFile(path.join(dist, 'win-unpacked', 'resources', 'backend', 'nyx-backend.exe'), 20_000_000)
  await requireFile(path.join(dist, 'win-unpacked', 'resources', 'frontend', 'index.html'))

  if (await exists(path.join(dist, 'latest.yml'))) {
    const latest = await readFile(path.join(dist, 'latest.yml'), 'utf8')
    if (!latest.includes(`version: ${version}`)) errors.push(`latest.yml does not pin ${version}`)
    if (!/sha512:\s*\S+/.test(latest)) errors.push('latest.yml has no sha512')
  }

  for (const file of [installer, msi]) {
    if (await exists(file)) console.log(`[package] sha256 ${path.basename(file)} ${await hash(file)}`)
  }
} else {
  const names = await readdir(dist).catch(() => [])
  const expected = platform === 'darwin'
    ? names.filter((name) => name.endsWith('.dmg'))
    : names.filter((name) => name.endsWith('.AppImage') || name.endsWith('.deb'))
  if (expected.length === 0) errors.push(`no ${platform} installer in desktop/dist`)
  for (const name of expected) await requireFile(path.join(dist, name), 20_000_000)
}

if (errors.length) {
  for (const error of errors) console.error(`[package] FAIL ${error}`)
  process.exit(1)
}

console.log(`[package] PASS ${pkg.name} ${version} on ${platform}`)
