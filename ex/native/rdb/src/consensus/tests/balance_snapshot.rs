#![cfg(test)]

use crate::bcat;
use crate::consensus::bic::epoch::{next, BALANCE_SNAPSHOT_PREFIX};
use crate::consensus::bic::protocol::{SNAPSHOT_HEIGHT, SNAPSHOT_HEIGHT_TESTNET};
use crate::consensus::tests::chain_harness::{new_wallet, Chain};

const AMA: i128 = 1_000_000_000;

fn boundary_into(chain: &mut Chain, epoch: u64, testnet: bool) {
    let height = chain.with_env(&[0u8; 48], |env| env.caller_env.entry_height);
    chain.advance_blocks((epoch - 1) * 100_000 + 99_999 - height);
    chain.with_env(&[0u8; 48], |env| {
        env.testnet = testnet;
        next(env)
    });
}

fn snapshot(chain: &Chain) -> Option<Vec<(Vec<u8>, i128)>> {
    let mut out = Vec::new();
    chain.with_env(&[0u8; 48], |env| {
        let mut cursor: Vec<u8> = Vec::new();
        while let Some((pk, value)) = crate::consensus::consensus_kv::kv_get_next(env, BALANCE_SNAPSHOT_PREFIX, &cursor) {
            out.push((pk.clone(), std::str::from_utf8(&value).unwrap().parse::<i128>().unwrap()));
            cursor = pk;
        }
    });
    (!out.is_empty()).then_some(out)
}

#[test]
fn snapshot_records_every_ama_balance_at_the_snapshot_epoch() {
    for (testnet, height) in [(false, SNAPSHOT_HEIGHT), (true, SNAPSHOT_HEIGHT_TESTNET)] {
        let epoch = height / 100_000;
        let mut chain = Chain::new();
        chain.put(b"bic:epoch:diff_bits", b"24");
        let (a, b, empty) = (chain.wallet(5 * AMA), chain.wallet(7), new_wallet());
        chain.fund(&empty.pk, 0);
        chain.put(&bcat(&[b"account:", &empty.pk, b":balance:PRIME"]), b"100");

        boundary_into(&mut chain, epoch - 1, testnet);
        assert_eq!(snapshot(&chain), None);

        chain.advance_blocks(1);
        boundary_into(&mut chain, epoch, testnet);
        let mut expected = vec![(a.pk.to_vec(), 5 * AMA), (b.pk.to_vec(), 7)];
        expected.sort();
        assert_eq!(snapshot(&chain), Some(expected));
    }
}

#[test]
fn a_mainnet_sized_snapshot_writes_one_key_per_address() {
    let mut chain = Chain::new();
    chain.put(b"bic:epoch:diff_bits", b"24");
    let mut expected: Vec<(Vec<u8>, i128)> = (0..73_000u32)
        .map(|i| {
            let mut pk = [7u8; 48];
            pk[..4].copy_from_slice(&i.to_be_bytes());
            let balance = i128::from(i) * 1_000_003 + i64::MAX as i128;
            chain.fund(&pk, balance);
            chain.put(&bcat(&[b"account:", &pk, b":nonce"]), b"5");
            (pk.to_vec(), balance)
        })
        .collect();
    expected.sort();
    boundary_into(&mut chain, SNAPSHOT_HEIGHT / 100_000, false);
    assert_eq!(chain.get(&bcat(&[BALANCE_SNAPSHOT_PREFIX, &expected[0].0])), Some(expected[0].1.to_string().into_bytes()));
    assert_eq!(snapshot(&chain), Some(expected));
}

#[test]
fn lockup_is_gone() {
    let chain = Chain::new();
    let w = chain.wallet(10 * AMA);
    for (contract, function) in [(b"Lockup".as_slice(), b"lock".as_slice()), (b"Lockup", b"unlock"), (b"LockupPrime", b"lock"), (b"LockupPrime", b"unlock"), (b"LockupPrime", b"daily_checkin")] {
        let err = chain.call(&w, contract, function, &[&w.pk, b"1000000000", b"AMA", b"1"]).unwrap_err();
        assert!(err.contains("invalid_bic_action"), "{err}");
    }
    assert_eq!(chain.balance(&w.pk), 10 * AMA);
}
