// The bridge site and relay for every network and chain (src/networks.js), picked by hostname:
//   mainnet-bridge.ama.one, testnet-bridge.ama.one; anything else (wrangler dev) = DEV_NETWORK
//   GET  /         the frontend (public/, bundled by Vite) with the network's settings in it
//   POST /deliver  {from: "amadeus"} after a tipped Amadeus send, {from: "<chain key>", tx} after a tipped chain send
//   GET  /status   queue, cursors, light client trust (alert: the relay is falling behind), recent log
// One Durable Object per network sends every transaction from its alarm, so nothing races the
// network's key (one Amadeus account, one address on every EVM chain). The alarm sleeps until a
// delivery is queued or the next sweep (validator sets, light clients, orders nobody reported)
// is due; the cron only re-arms it.
import { DurableObject } from 'cloudflare:workers'
import networks, { live } from '../src/networks.js'
import { createRelay } from '../src/core.js'

const SWEEP_MS = 5 * 60_000
//Workers Free allows 50 subrequests per invocation (each alarm and each request is one). Every
//fetch is counted; a step starts only while there is room, and past HARD a fetch fails (that step is
//retried on the next alarm, a second later). The sweep and the queues carry on across alarms.
const SUBREQUESTS_HARD = 47
const SUBREQUESTS_ROOM = 30
let used = 0
const realFetch = globalThis.fetch.bind(globalThis)
globalThis.fetch = (...a) => (++used > SUBREQUESTS_HARD ? Promise.reject(new Error('subrequest budget spent')) : realFetch(...a))
const fresh = () => { used = 0 }
const room = () => used < SUBREQUESTS_ROOM
const spent = () => used >= SUBREQUESTS_HARD
const NEXT_MS = 1000

const MAX_QUEUE = 500
const RETRY_MAX_MS = 3_600_000
//per chain and per alarm: a backlog drains over several alarms, each within an invocation's request budget
const MAX_PER_ALARM = 5
const AMA_SCAN = 4
const SCAN_BLOCKS = 20_000
const WAKE_MS = 10_000
const STATUS_MS = 3_000

const networkOf = (host, env) => host.startsWith('testnet-bridge.') ? 'testnet' : host.startsWith('mainnet-bridge.') ? 'mainnet' : env.DEV_NETWORK
const keyOf = (env, net) => env[`${net.toUpperCase()}_PRIVATE_KEY`]
const relayFor = (env, net) => env.RELAY.get(env.RELAY.idFromName(net))

export class Relay extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env)
    ctx.blockConcurrencyWhile(async () => {
      this.logs = (await ctx.storage.get('log')) ?? []
      this.net = await ctx.storage.get('net')
    })
  }

  //each object serves one network; the worker names it on every call, the alarm reads it back
  async use(net) {
    if (this.net !== net) { this.net = net; await this.ctx.storage.put('net', net) }
  }

  note(...a) {
    const line = `${new Date().toISOString()} ${a.join(' ')}`
    console.log(line)
    this.logs = [...this.logs, line].slice(-50)
    this.ctx.storage.put('log', this.logs)
  }

  get relay() {
    return (this._relay ??= createRelay(networks[this.net], keyOf(this.env, this.net), (...a) => this.note(...a)))
  }

  configError() {
    try { this.relay; return null } catch (e) { return e.message }
  }

  async kick(net) {
    fresh()
    await this.use(net)
    if (!this.configError() && !(await this.ctx.storage.getAlarm())) await this.ctx.storage.setAlarm(Date.now() + 1000)
  }

  async deliver(net, req) {
    fresh()
    await this.use(net)
    const s = this.ctx.storage
    const err = this.configError()
    if (err) throw new Error(`relay not running: ${err}`)
    if ((await s.list({ prefix: 'q:' })).size >= MAX_QUEUE) throw new Error('queue full, retry later')
    if (req?.from === 'amadeus') {
      //Amadeus orders are found by scanning the new nonces
      await s.put('scanAma', true)
    } else if (this.relay.chains[req?.from]) {
      if (!/^0x[0-9a-fA-F]{64}$/.test(req.tx ?? '')) throw new Error('tx must be a transaction hash')
      const o = await this.relay.chains[req.from].orderCreatedBy(req.tx)
      if (!o) throw new Error('no bridge order in that transaction')
      await this.enqueue(`q:${req.from}:${o.n}`, o)
    } else {
      throw new Error(`from must be "amadeus" or one of: ${Object.keys(this.relay.chains).join(', ')}`)
    }
    //callers wake the relay at most once per WAKE_MS: soon, never sooner
    const wakeAt = Math.max(Date.now(), ((await s.get('wokenAt')) ?? 0) + WAKE_MS)
    const alarm = await s.getAlarm()
    if (alarm === null || alarm > wakeAt) {
      await s.put('wokenAt', wakeAt)
      await s.setAlarm(wakeAt)
    }
    return { ok: true }
  }

  async enqueue(key, item) {
    if (!(await this.ctx.storage.get(key))) await this.ctx.storage.put(key, { ...item, tries: 0, due: Date.now() })
  }

  async status(net) {
    fresh()
    await this.use(net)
    if (this.statusCache && Date.now() - this.statusCache.at < STATUS_MS) return this.statusCache.value
    const value = await this.freshStatus(net)
    this.statusCache = { at: Date.now(), value }
    return value
  }

  async freshStatus(net) {
    const s = this.ctx.storage
    const err = this.configError()
    const list = async prefix => [...(await s.list({ prefix })).entries()].map(([k, v]) => ({ order: k.slice(prefix.length), ...v }))
    return {
      network: net, configError: err, relay: err ? null : this.relay.address, chains: err ? [] : Object.keys(this.relay.chains),
      amaNext: await s.get('amaNext'), from: Object.fromEntries(await s.list({ prefix: 'from:' })),
      lightClients: err ? {} : Object.fromEntries(await Promise.all(Object.values(this.relay.chains).map(async c =>
        [c.key, await c.lightClientTrust().catch(e => ({ error: e.shortMessage ?? e.message }))]))),
      amadeusSets: err ? {} : Object.fromEntries(await Promise.all(Object.values(this.relay.chains).map(async c =>
        [c.key, await c.amadeusSetLag().catch(e => ({ error: e.shortMessage ?? e.message }))]))),
      nextSweep: await s.get('sweepAt'), alarm: await s.getAlarm(), queue: await list('q:'), failed: await list('failed:'), log: this.logs,
    }
  }

  async step(name, f) {
    try { await f(); return true } catch (e) { this.note(name, 'error', e.shortMessage ?? e.message); return false }
  }

  async findTippedAmadeusOrders() {
    const s = this.ctx.storage
    const last = await this.relay.amaNonce()
    const start = networks[this.net].amaNext
    //never from "now": orders created before the first scan would be skipped
    const from = (await s.get('amaNext')) ?? (start ? Number(start) : 1)
    const to = Math.min(last, from + AMA_SCAN - 1)
    const { tipped, next } = await this.relay.findTippedAmadeusOrders(from, to)
    for (const n of tipped) await this.enqueue(`q:amadeus:${n}`, { n })
    await s.put('amaNext', Math.max(from, next))
    //caught up only past the latest nonce; otherwise the alarm comes back for the rest right away
    return next > last
  }

  async scanChain(c) {
    const s = this.ctx.storage
    const head = await c.finalizedHead()
    const start = networks[this.net].chains[c.key].from
    const from = (await s.get(`from:${c.key}`)) ?? Number(start) //live chains always have it
    const to = Math.min(head, from + SCAN_BLOCKS - 1)
    for (const o of await c.findTippedOrders(from, to)) await this.enqueue(`q:${c.key}:${o.n}`, o)
    await s.put(`from:${c.key}`, Math.max(from, to + 1))
  }

  //never given up: caps reset, pauses lift, RPCs come back. Backs off up to RETRY_MAX_MS
  //`wait`: an order waiting for its chain's finality is looked at again after that long, not backed off
  //a wait is no failure: it neither backs off later retries nor repeats in the log
  async retryLater(key, { wait, ...item }, e, before = item.error) {
    const tries = item.tries + (wait ? 0 : 1)
    const error = e.shortMessage ?? e.message
    if (!wait) this.note('delivery', key.slice(2), 'failed', `(try ${tries})`, error)
    else if (error !== before) this.note('delivery', key.slice(2), 'waiting:', error)
    await this.ctx.storage.put(key, { ...item, tries, error, due: Date.now() + (wait ?? Math.min(5000 * 2 ** tries, RETRY_MAX_MS)) })
  }

  async work() {
    const now = Date.now()
    const due = [...(await this.ctx.storage.list({ prefix: 'q:' })).entries()].filter(([, v]) => v.due <= now)
    for (const [key, item] of due.filter(([k]) => k.startsWith('q:amadeus:')).slice(0, MAX_PER_ALARM)) {
      if (!room()) return
      try {
        if (!(await this.relay.deliverIfTipped(item.n))) this.note('amadeus order', item.n, 'not tipped for this relay')
        await this.ctx.storage.delete(key)
      } catch (e) { await this.retryLater(key, item, e) }
    }
    for (const c of Object.values(this.relay.chains)) {
      const batch = due.filter(([k]) => k.startsWith(`q:${c.key}:`)).slice(0, MAX_PER_ALARM)
      if (batch.length === 0) continue
      if (!room()) return
      try {
        const failed = new Map((await c.deliverToAmadeus(batch.map(([, v]) => v))).map(f => [f.n, f]))
        await this.ctx.storage.delete(batch.filter(([, v]) => !failed.has(v.n)).map(([k]) => k))
        for (const [key, item] of batch.filter(([, v]) => failed.has(v.n))) await this.retryLater(key, { ...item, ...failed.get(item.n) }, new Error(failed.get(item.n).error), item.error)
      } catch (e) {
        for (const [key, item] of batch) await this.retryLater(key, item, e)
      }
    }
  }

  //account moves (2026-11-30): every storage entry and the alarm, types kept (bigint tagged)
  async exportState() {
    const entries = [...(await this.ctx.storage.list()).entries()]
    return { entries: tag(entries), alarm: await this.ctx.storage.getAlarm() }
  }

  //refuses to overwrite a relay that already has work; the old relay must be stopped first
  async importState(net, { entries, alarm }) {
    const s = this.ctx.storage
    const have = await s.list({ prefix: 'q:' })
    if (have.size) throw new Error(`refusing import: ${have.size} queued deliveries already here`)
    const rows = untag(entries)
    for (let i = 0; i < rows.length; i += 100) await s.put(Object.fromEntries(rows.slice(i, i + 100)))
    this.logs = (await s.get('log')) ?? []
    this.net = net; await s.put('net', net)
    await s.setAlarm(Math.max(Date.now() + 1000, alarm ?? 0))
    return { ok: true, imported: rows.length }
  }

  async alarm() {
    fresh()
    if (!this.net) return
    const err = this.configError()
    if (err) return this.note('not running:', err)
    const s = this.ctx.storage
    let sweepAt = (await s.get('sweepAt')) ?? 0
    //the sweep: per chain its validator set, light client and order scan, one step at a time,
    //resumed where it stopped (sweepStep) on the next alarm while there is no room left
    let step = await s.get('sweepStep')
    if (step === undefined && Date.now() >= sweepAt) step = 0
    if (step !== undefined) {
      const steps = Object.values(this.relay.chains).flatMap(c => [
        [`${c.key} amadeus set`, () => c.adoptNewAmadeusValidatorRecord()],
        [`${c.key} light client`, () => c.syncAmadeusLightClient()],
        [`${c.key} scan`, () => this.scanChain(c)],
      ])
      while (step < steps.length && room()) {
        const [name, f] = steps[step]
        //a step cut short by the budget is run again, not skipped
        if (!(await this.step(name, f)) && spent()) break
        step++
        await s.put('sweepStep', step)
      }
      if (step >= steps.length) {
        await s.delete('sweepStep')
        step = undefined
        await s.put('scanAma', true)
        sweepAt = Date.now() + SWEEP_MS
        await s.put('sweepAt', sweepAt)
      }
    }
    if (await s.get('scanAma')) {
      let caughtUp = false
      while (room() && !caughtUp) {
        if (!(await this.step('amadeus scan', async () => { caughtUp = await this.findTippedAmadeusOrders() }))) break
      }
      if (caughtUp) await s.delete('scanAma')
    }
    if (room()) await this.work()
    const queued = [...(await s.list({ prefix: 'q:' })).values()].map(v => v.due)
    const soon = step !== undefined || (await s.get('scanAma')) ? [Date.now() + NEXT_MS] : []
    await s.setAlarm(Math.max(Date.now() + NEXT_MS, Math.min(sweepAt, ...queued, ...soon)))
  }

}

const json = (body, status = 200) => new Response(JSON.stringify(body, (_, v) => (typeof v === 'bigint' ? v.toString() : v)), { status, headers: { 'content-type': 'application/json' } })

const tag = v => JSON.parse(JSON.stringify(v, (_, x) => (typeof x === 'bigint' ? { $bigint: x.toString() } : x)))
const untag = v => JSON.parse(JSON.stringify(v), (_, x) => (x && typeof x === 'object' && Object.keys(x).length === 1 && typeof x.$bigint === 'string' ? BigInt(x.$bigint) : x))
//MIGRATE_TOKEN unset = these routes do not exist
const migrateAllowed = (req, env) => Boolean(env.MIGRATE_TOKEN) && req.headers.get('authorization') === `Bearer ${env.MIGRATE_TOKEN}`

function pageSettings(net) {
  const n = networks[net]
  const chains = Object.entries(n.chains).filter(([, c]) => live(c)).map(([key, c]) => ({
    key, name: c.name, label: c.label, chainId: c.chainId, rpc: c.rpc, explorer: c.explorer, gasSymbol: c.gasSymbol, inbound: c.inbound !== false, opStack: Boolean(c.opStack), arbitrum: c.arbitrum ?? null, polygon: c.polygon ?? null,
    bridge: c.bridge, lightClient: c.lightClient, wama: c.wama, from: Number(c.from || 0),
    amaPerGasCoin: c.amaPerGasCoin, amadeusCost: c.amadeusCost, listFrom: c.listFrom, deliveryGas: c.deliveryGas, gasDrop: c.gasDrop, maxGasDrop: c.maxGasDrop,
  }))
  return { network: net, amadeusApi: n.amadeus.url, amaChain: n.amadeus.chain, amaListFrom: n.amaListFrom, amadeusCost: n.amadeusCost, gasDropAma: n.gasDropAma, maxGasDropAma: n.maxGasDropAma, chains }
}

async function pageWithSettings(req, env, net) {
  const html = await env.ASSETS.fetch(new URL('/', req.url))
  const settings = JSON.stringify(pageSettings(net)).replace(/</g, '\\u003c')
  return new HTMLRewriter().on('script#config', { element: e => e.setInnerContent(settings, { html: true }) }).transform(html)
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url)
    const net = networkOf(url.hostname, env)
    if (!networks[net]) return json({ error: `no network for ${url.hostname}` }, 404)
    const relay = relayFor(env, net)
    if (url.pathname === '/' || url.pathname === '/index.html') return pageWithSettings(req, env, net)
    const ip = req.headers.get('cf-connecting-ip') ?? 'local'
    const limiter = url.pathname === '/deliver' ? env.DELIVER_LIMIT : url.pathname === '/status' ? env.STATUS_LIMIT : null
    if (limiter && !(await limiter.limit({ key: ip })).success) return json({ error: 'rate limited, retry in a minute' }, 429)
    if (url.pathname === '/deliver' && req.method === 'POST') {
      try { return json(await relay.deliver(net, await req.json().catch(() => null))) } catch (e) { return json({ error: e.message }, 400) }
    }
    if (url.pathname === '/admin/export' && req.method === 'GET') {
      if (!migrateAllowed(req, env)) return json({ error: 'not found' }, 404)
      return json(await relay.exportState())
    }
    if (url.pathname === '/admin/import' && req.method === 'POST') {
      if (!migrateAllowed(req, env)) return json({ error: 'not found' }, 404)
      try { return json(await relay.importState(net, await req.json())) } catch (e) { return json({ error: e.message }, 409) }
    }
    if (url.pathname === '/status') {
      await relay.kick(net)
      return json(await relay.status(net))
    }
    return json({ error: 'not found' }, 404)
  },

  //starts each network's alarm after a deploy and re-arms it if it was ever lost
  async scheduled(_event, env) {
    for (const net of Object.keys(networks)) await relayFor(env, net).kick(net)
  },
}
