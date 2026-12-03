import { test } from 'node:test'
import assert from 'node:assert/strict'
import { recordsBetween } from '../src/evm.js'

//a chain whose sets begin every 100,000 heights from 4,950,000 (as Amadeus testnet), and one with a gap
const every = start => async h => ({ height: h < start ? 0 : start + Math.floor((h - start) / 100000) * 100000 })

test('the records between the light client and h, oldest first', async () => {
  const vs = every(4950000)
  assert.deepEqual(await recordsBetween(10950000, 11750000, vs), [11050000, 11150000, 11250000, 11350000, 11450000, 11550000, 11650000, 11750000])
  assert.deepEqual(await recordsBetween(11650000, 11712345, vs), [])          //h is still in the client's set... 
  assert.deepEqual(await recordsBetween(11650000, 11750000, vs), [11750000])  //...one set later: one record
  assert.deepEqual(await recordsBetween(11750000, 11799999, vs), [])          //already there
})

test('a long lag walks every record (an idle route), and gaps between records are followed', async () => {
  const vs = every(4950000)
  const long = await recordsBetween(4950000, 11750000, vs)
  assert.equal(long.length, 68)
  assert.equal(long[0], 5050000)
  assert.equal(long.at(-1), 11750000)
  const gappy = async h => ({ height: h >= 700 ? 700 : h >= 300 ? 300 : h >= 100 ? 100 : 0 })
  assert.deepEqual(await recordsBetween(100, 900, gappy), [300, 700])
})

test('the same records the old recursive walk adopted', async () => {
  const vs = every(4950000)
  const old = []
  const walk = async (setHeight, h) => {
    const { height: record } = await vs(h)
    if (record <= setHeight) return
    if ((await vs(record - 1)).height > setHeight) await walk(setHeight, record - 1)
    old.push(record)
  }
  await walk(10950000, 11750000)
  assert.deepEqual(await recordsBetween(10950000, 11750000, vs), old)
})
