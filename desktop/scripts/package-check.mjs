#!/usr/bin/env node
/**
 * Packaging smoke check.
 *
 * This does not install anything (that needs UAC on Windows and a clean
 * machine); it proves that the build actually produced the installer, the
 * update metadata and the unpacked runtime resources, and that the versions
 * agree. Run it after `npm run dist`.
 */
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { access, chmod, mkdtemp, readFile, readdir, rm, stat } from 'node:fs/promises'
import os from 'node:os'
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

  for (const name of expected) {
    const file = path.join(dist, name)
    await requireFile(file, 20_000_000)

    // A file that exists is not a package. Inspect the payload so a broken
    // electron-builder config cannot ship an installer with no backend or UI.
    if (name.endsWith('.deb')) {
      try {
        const listing = execFileSync('dpkg-deb', ['-c', file], { encoding: 'utf8' })
        for (const needle of [
          'resources/backend/nyx-backend',
          'resources/frontend/index.html',
          'resources/app.asar',
          'resources/linux-capture-helper.sh',
        ]) {
          if (!listing.includes(needle)) errors.push(`${name} is missing ${needle}`)
        }
      } catch (error) {
        errors.push(`${name} could not be inspected with dpkg-deb: ${error.message}`)
      }
    }

    if (name.endsWith('.AppImage')) {
      const tmp = await mkdtemp(path.join(os.tmpdir(), 'nyx-appimage-'))
      try {
        await chmod(file, 0o755)
        execFileSync(file, ['--appimage-extract'], { cwd: tmp, stdio: 'pipe', timeout: 120_000 })
        await requireFile(
          path.join(tmp, 'squashfs-root', 'resources', 'backend', 'nyx-backend'),
          20_000_000,
        )
        await requireFile(
          path.join(tmp, 'squashfs-root', 'resources', 'frontend', 'index.html'),
        )
        await requireFile(
          path.join(tmp, 'squashfs-root', 'resources', 'app.asar'),
          100_000,
        )
        await requireFile(
          path.join(tmp, 'squashfs-root', 'resources', 'linux-capture-helper.sh'),
        )
      } catch (error) {
        errors.push(`${name} could not be extracted: ${error.message}`)
      } finally {
        await rm(tmp, { recursive: true, force: true })
      }
    }
  }
}

if (errors.length) {
  for (const error of errors) console.error(`[package] FAIL ${error}`)
  process.exit(1)
}

console.log(`[package] PASS ${pkg.name} ${version} on ${platform}`)
