import { useState } from 'react'
import { Router, ShieldCheck, Trash2 } from 'lucide-react'
import {
  createRouterProfile,
  deleteRouterProfile,
  detectRouterCapabilities,
  errorDetail,
  type RouterCapabilities,
  type RouterProfile,
} from '../../api/endpoints/remoteInterception'

interface Props {
  routers: RouterProfile[]
  onRefresh: () => Promise<void> | void
}

export function RouterProfilesSection({ routers, onRefresh }: Props) {
  const [name, setName] = useState('')
  const [host, setHost] = useState('')
  const [port, setPort] = useState('22')
  const [username, setUsername] = useState('root')
  const [hostKey, setHostKey] = useState('')
  const [password, setPassword] = useState('')
  const [privateKey, setPrivateKey] = useState('')
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  const [capabilities, setCapabilities] = useState<Record<string, RouterCapabilities>>({})

  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    setError('')
    setMessage('')
    if (!name.trim() || !host.trim() || !username.trim() || !hostKey.trim()) {
      setError('Profile name, host, username and pinned host key are required')
      return
    }
    if (!password && !privateKey.trim()) {
      setError('Provide a password or a private key')
      return
    }
    const parsedPort = Number(port)
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      setError('SSH port must be between 1 and 65535')
      return
    }
    setBusy(true)
    try {
      await createRouterProfile({
        name: name.trim(),
        host: host.trim(),
        port: parsedPort,
        username: username.trim(),
        host_key: hostKey.trim(),
        password: password || null,
        private_key: privateKey.trim() || null,
      })
      setName('')
      setHost('')
      setPort('22')
      setUsername('root')
      setHostKey('')
      setPassword('')
      setPrivateKey('')
      setMessage('Router profile saved on the host (secrets are not displayed)')
      await onRefresh()
    } catch (err: any) {
      setError(errorDetail(err, 'Could not save router profile'))
    } finally {
      setBusy(false)
    }
  }

  const remove = async (profile: RouterProfile) => {
    setError('')
    try {
      await deleteRouterProfile(profile.name)
      await onRefresh()
    } catch (err: any) {
      setError(errorDetail(err, 'Could not delete router profile'))
    }
  }

  const detect = async (profile: RouterProfile) => {
    setError('')
    try {
      const result = await detectRouterCapabilities(profile.name)
      setCapabilities((current) => ({ ...current, [profile.name]: result }))
    } catch (err: any) {
      setError(errorDetail(err, 'Capability detection failed'))
    }
  }

  return (
    <section className="rounded-lg border border-gray-800 bg-gray-900/50 p-4" aria-labelledby="remote-routers-heading">
      <div className="mb-3 flex items-center gap-2">
        <Router size={16} className="text-purple-400" aria-hidden="true" />
        <h2 id="remote-routers-heading" className="text-sm font-semibold text-gray-200">
          OpenWrt router profiles
        </h2>
      </div>
      <p className="mb-3 text-xs text-gray-500">
        SSH credentials are stored only in the owner-only nyx.secret store. Status, logs and responses never return
        passwords or private keys; saving an existing name rotates the credentials.
      </p>
      <form onSubmit={submit} className="grid grid-cols-1 gap-3 md:grid-cols-3">
        <label className="text-xs text-gray-400">
          Router profile name
          <input
            aria-label="Router profile name"
            value={name}
            onChange={(event) => setName(event.target.value)}
            placeholder="lab-router"
            className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
          />
        </label>
        <label className="text-xs text-gray-400">
          Router host
          <input
            aria-label="Router host"
            value={host}
            onChange={(event) => setHost(event.target.value)}
            placeholder="192.0.2.1"
            className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
          />
        </label>
        <div className="grid grid-cols-2 gap-2">
          <label className="text-xs text-gray-400">
            SSH port
            <input
              aria-label="SSH port"
              type="number"
              min={1}
              max={65535}
              value={port}
              onChange={(event) => setPort(event.target.value)}
              className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
            />
          </label>
          <label className="text-xs text-gray-400">
            SSH username
            <input
              aria-label="SSH username"
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
            />
          </label>
        </div>
        <label className="text-xs text-gray-400 md:col-span-2">
          Pinned host key
          <input
            aria-label="Pinned host key"
            value={hostKey}
            onChange={(event) => setHostKey(event.target.value)}
            placeholder="ssh-ed25519 AAAA…"
            className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 font-mono text-[11px] text-gray-200"
          />
        </label>
        <label className="text-xs text-gray-400">
          SSH password
          <input
            aria-label="SSH password"
            type="password"
            autoComplete="new-password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
          />
        </label>
        <label className="text-xs text-gray-400 md:col-span-3">
          SSH private key (alternative to password)
          <textarea
            aria-label="SSH private key"
            value={privateKey}
            onChange={(event) => setPrivateKey(event.target.value)}
            rows={3}
            placeholder="-----BEGIN OPENSSH PRIVATE KEY-----"
            className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 font-mono text-[11px] text-gray-200"
          />
        </label>
        <div className="md:col-span-3">
          <button
            type="submit"
            disabled={busy}
            className="rounded bg-purple-600/30 px-3 py-1.5 text-xs text-purple-200 hover:bg-purple-600/40 disabled:opacity-50"
          >
            Save router profile
          </button>
        </div>
      </form>
      {error && (
        <p role="alert" className="mt-2 text-xs text-red-400">
          {error}
        </p>
      )}
      {message && (
        <p role="status" className="mt-2 text-xs text-green-400">
          {message}
        </p>
      )}
      <ul className="mt-3 space-y-2">
        {routers.length === 0 && <li className="text-xs text-gray-500">No router profiles stored.</li>}
        {routers.map((router) => {
          const caps = capabilities[router.name]
          return (
            <li
              key={router.name}
              className="rounded border border-gray-800 bg-gray-950/60 px-2.5 py-2 text-xs text-gray-300"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span>
                  <strong className="text-gray-200">{router.name}</strong>
                  <span className="ml-2 text-gray-500">
                    {router.username}@{router.host}:{router.port} · {router.auth_mode}
                  </span>
                </span>
                <span className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => detect(router)}
                    aria-label={`Detect capabilities for ${router.name}`}
                    className="flex items-center gap-1 rounded border border-gray-700 px-2 py-0.5 text-[11px] text-gray-300 hover:bg-gray-800"
                  >
                    <ShieldCheck size={11} aria-hidden="true" />
                    Detect
                  </button>
                  <button
                    type="button"
                    onClick={() => remove(router)}
                    aria-label={`Delete router profile ${router.name}`}
                    className="rounded p-1 text-gray-500 hover:bg-red-500/10 hover:text-red-400"
                  >
                    <Trash2 size={12} aria-hidden="true" />
                  </button>
                </span>
              </div>
              {caps && (
                <div className="mt-1 text-[11px]" role="status">
                  {caps.supported
                    ? `${caps.release || 'OpenWrt'} · redirect ${caps.redirect ? 'supported' : 'unsupported'} · SPAN ${
                        caps.span ? 'supported' : 'unsupported'
                      }`
                    : `Unsupported: ${caps.reason || 'router did not answer capability probes'}`}
                </div>
              )}
            </li>
          )
        })}
      </ul>
    </section>
  )
}
