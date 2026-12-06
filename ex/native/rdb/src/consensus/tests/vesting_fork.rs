#![cfg(test)]

use crate::bcat;
use crate::consensus::bic::epoch::{next, SOLVER_ACCRUED_POOL_KEY, TREASURY_DONATION_ADDRESS, VAULT_ACCRUED_POOL_KEY};
use crate::consensus::bic::lockup_vault::{months_to_epochs, Vault};
use crate::consensus::bic::protocol::FORKHEIGHT;
use crate::consensus::bic::vesting::{
    fork_allocations, month_of, scheduled_upow, FUTURE_UPOW, HISTORICAL_UPOW, LIQUID_FLOOR, MAX_SUPPLY, UPOW_POOL_KEY, UPOW_SCHEDULE,
    STAKING, STAKING_POOL_KEY, UNLOCK_EPOCH,
};
use crate::consensus::tests::chain_harness::{new_wallet, Chain, Wallet};

const AMA: i128 = 1_000_000_000;
const FORK: u64 = FORKHEIGHT / 100_000;

fn at_epoch_end(chain: &mut Chain, epoch: u64) {
    let height = chain_height(chain);
    chain.advance_blocks(epoch * 100_000 + 99_999 - height);
}

fn chain_height(chain: &Chain) -> u64 {
    let mut probe = 0;
    chain.with_env(&[0u8; 48], |env| probe = env.caller_env.entry_height);
    probe
}

fn snapshot(chain: &Chain) {
    chain.with_env(&[0u8; 48], crate::consensus::bic::epoch::take_balance_snapshot);
}

fn mainnet_next(chain: &Chain) {
    chain.with_env(&[0u8; 48], |env| {
        env.testnet = false;
        next(env)
    });
}

fn vesting_vaults(chain: &Chain, who: &[u8]) -> Vec<(Vec<u8>, Vault)> {
    chain.with_env(who, |env| crate::consensus::bic::lockup_vault::vaults_by_owner(env, who).into_iter().filter(|(_, v)| v.is_vesting()).collect())
}

fn lock(chain: &Chain, who: &[u8], _index: u64) -> Option<(i128, i128)> {
    vesting_vaults(chain, who).first().map(|(_, v)| (v.amount, v.claimed))
}

fn schedule(chain: &Chain, who: &[u8]) -> Option<(u64, Option<u64>)> {
    vesting_vaults(chain, who).first().map(|(_, v)| (v.mature_epoch, v.vest_end_epoch))
}

fn claim(chain: &Chain, who: &[u8]) -> Result<(), String> {
    let index = vesting_vaults(chain, who).first().map(|(index, _)| index.clone()).unwrap_or_default();
    chain.call_as(who, b"LockupVault", b"claim", &[&index])
}

fn put_vault(chain: &Chain, owner: &[u8], validator: &[u8], amount: i128) {
    let vault = Vault {
        vault_type: b"og".to_vec(),
        amount,
        accrued: 0,
        rate_bps: 0,
        created_epoch: 760,
        mature_epoch: 1434,
        payout_address: None,
        validator: Some(validator.to_vec()),
        validator_pending: None,
        validator_pending_epoch: None,
        unlock_start_epoch: None,
        unlock_at_epoch: None,
        vest_end_epoch: None,
        claimed: 0,
    };
    chain.put(&bcat(&[b"bic:lockup_vault:vault:", owner, b":1"]), &vecpak::encode(vault.to_term()).unwrap());
}

fn set_participation(chain: &Chain, solver: &Wallet, pflops: i128) {
    chain.put(b"bic:epoch:diff_bits", b"24");
    let per_sol: i128 = (1i128 << 24) * 25_722_880;
    let denom: i128 = (99_999 + 2) * 500_000_000_000_000;
    let sols = pflops * denom / per_sol + 1;
    chain.put(&bcat(&[b"bic:epoch:solutions_count:", &solver.pk]), sols.to_string().as_bytes());
}

fn total_issued(chain: &Chain) -> i128 {
    let mut total = 0i128;
    chain.with_env(&[0u8; 48], |env| {
        let mut cursor: Vec<u8> = Vec::new();
        while let Some((suffix, value)) = crate::consensus::consensus_kv::kv_get_next(env, b"account:", &cursor) {
            if suffix.len() == 48 + b":balance:AMA".len() && suffix.ends_with(b":balance:AMA") {
                total += std::str::from_utf8(&value).unwrap().parse::<i128>().unwrap();
            }
            cursor = suffix;
        }
        total += crate::consensus::bic::lockup_vault::total_vaulted(env);
        let mut cursor: Vec<u8> = Vec::new();
        while let Some((suffix, value)) = crate::consensus::consensus_kv::kv_get_next(env, b"bic:lockup:vault:", &cursor) {
            let parts: Vec<&[u8]> = value.split(|b| *b == b'-').collect();
            if parts[2] == b"AMA" {
                total += std::str::from_utf8(parts[1]).unwrap().parse::<i128>().unwrap();
            }
            cursor = suffix;
        }
    });
    total
}

#[test]
fn upow_schedule_matches_the_allocation_month_by_month() {
    assert_eq!(UPOW_SCHEDULE.iter().sum::<i128>() * AMA, FUTURE_UPOW);
    assert_eq!((UPOW_SCHEDULE[0], UPOW_SCHEDULE[14], UPOW_SCHEDULE[60], UPOW_SCHEDULE[94]), (476_475, 1_216_301, 745_117, 518_712));
    assert!(UPOW_SCHEDULE[..15].windows(2).all(|w| w[0] < w[1]) && UPOW_SCHEDULE[14..].windows(2).all(|w| w[0] > w[1]));
    assert_eq!(month_of(0), (0, 0, 52));
    assert_eq!(month_of(51), (0, 0, 52));
    assert_eq!(month_of(52), (1, 52, 52));
    let mut by_month = vec![0i128; UPOW_SCHEDULE.len()];
    let end = months_to_epochs(UPOW_SCHEDULE.len() as u64);
    for offset in 0..end {
        let (amount, from_pool) = scheduled_upow(offset);
        assert!(!from_pool);
        by_month[month_of(offset).0 as usize] += amount;
    }
    let expected: Vec<i128> = UPOW_SCHEDULE.iter().map(|m| m * AMA).collect();
    assert_eq!(by_month, expected);
    assert!(scheduled_upow(end).1);
}

#[test]
fn fork_scales_miners_mints_the_treasury_remainder_and_hits_the_max_supply() {
    let mut chain = Chain::new();
    let (validator, owner) = (chain.wallet(10_000_000 * AMA).pk, chain.wallet(5_000_000 * AMA).pk);
    let mut miners: Vec<(Wallet, i128)> = [200_000_000 * AMA, 150_000_000 * AMA, AMA / 2, 2 * AMA, 7, 33_333_333_333].into_iter().map(|b| (chain.wallet(b), b)).collect();
    let solver = chain.wallet(7_000_000 * AMA);
    miners.push((Wallet { sk: solver.sk, pk: solver.pk }, 7_000_000 * AMA));
    chain.put(b"bic:epoch:diff_bits", b"24");
    chain.fund(TREASURY_DONATION_ADDRESS, 40_000_000 * AMA);
    let flat: Vec<(Vec<u8>, i128)> = fork_allocations().into_iter().filter(|a| a.liquid_pct == 100).map(|a| (a.pk, a.amount)).collect();
    assert_eq!(flat.len(), 4);
    for (address, amount) in &flat[1..3] {
        chain.fund(address, *amount);
    }
    chain.fund(&flat[3].0, 2_000_000 * AMA);
    put_vault(&chain, &validator, &validator, 1_000_000 * AMA);
    chain.put(&bcat(&[b"bic:lockup_vault:vault:", &owner, b":2"]), &chain.get(&bcat(&[b"bic:lockup_vault:vault:", &validator, b":1"])).unwrap());
    let lockers = (new_wallet(),);
    chain.put(&bcat(&[b"bic:lockup:vault:", &lockers.0.pk, b":1"]), format!("99999999-{}-AMA", 3_000_000 * AMA).as_bytes());
    chain.put(&bcat(&[b"bic:lockup:vault:", &lockers.0.pk, b":2"]), b"99999999-500-PRIME");
    chain.put(VAULT_ACCRUED_POOL_KEY, (17_000_000 * AMA).to_string().as_bytes());
    chain.put(SOLVER_ACCRUED_POOL_KEY, (16_000_000 * AMA).to_string().as_bytes());
    chain.put(&bcat(&[b"bic:epoch:validators:height:", format!("{:012}", 0).as_bytes()]), &crate::consensus::bic::list_of_binaries_to_vecpak(vec![validator.to_vec(), solver.pk.to_vec()]));

    snapshot(&chain);
    let (dust, late) = (chain.wallet(AMA / 20), [AMA / 2, 5 * AMA].map(|b| (chain.wallet(b), b)));
    chain.fund(&miners[2].0.pk, AMA / 4);
    at_epoch_end(&mut chain, FORK - 1);
    let kept = || [validator.as_slice(), owner.as_slice(), &flat[1].0, &flat[2].0, &flat[3].0].map(|a| chain.balance(a));
    let kept_before = kept();
    mainnet_next(&chain);

    let (small, miners): (Vec<_>, Vec<_>) = miners.into_iter().partition(|(_, b)| *b < AMA);
    assert_eq!(small.len(), 2);
    let total_old: i128 = miners.iter().chain(late.iter()).map(|(_, b)| b).sum();
    let target = HISTORICAL_UPOW - 2_000_000 * AMA;
    let mut total_new = 0i128;
    assert_eq!((chain.balance(&small[0].0.pk), lock(&chain, &small[0].0.pk, 0)), (AMA / 2 + AMA / 4, None));
    assert_eq!((chain.balance(&small[1].0.pk), lock(&chain, &small[1].0.pk, 0)), (7, None));
    assert_eq!((chain.balance(&dust.pk), lock(&chain, &dust.pk, 0)), (0, None));
    for (wallet, old) in &late {
        let new = old * target / total_old;
        assert_eq!((chain.balance(&wallet.pk), lock(&chain, &wallet.pk, 0)), (0, Some((new, 0))));
        total_new += new;
    }
    for (miner, old) in &miners {
        let new = old * target / total_old;
        let liquid = new.min(LIQUID_FLOOR);
        assert_eq!(chain.balance(&miner.pk), liquid);
        assert_eq!(lock(&chain, &miner.pk, 0), if new > liquid { Some((new - liquid, 0)) } else { None });
        total_new += new;
    }
    assert!(target - total_new < (miners.len() + late.len()) as i128);
    assert_eq!(kept_before, kept());
    assert!(flat[1..].iter().all(|(a, _)| lock(&chain, a, 0).is_none()));
    assert!(lock(&chain, &validator, 0).is_none() && lock(&chain, &owner, 0).is_none());

    assert_eq!(total_issued(&chain) + FUTURE_UPOW + STAKING, MAX_SUPPLY);
    chain.with_env(&[0u8; 48], |env| assert!(crate::consensus::consensus_kv::kv_get_next(env, crate::consensus::bic::epoch::BALANCE_SNAPSHOT_PREFIX, &[]).is_none()));
    let (treasury, _) = lock(&chain, TREASURY_DONATION_ADDRESS, 0).unwrap();
    assert!(treasury > 0);
    assert_eq!(chain.get(UPOW_POOL_KEY), Some(b"0".to_vec()));
    assert_eq!(chain.get(STAKING_POOL_KEY), Some(STAKING.to_string().into_bytes()));
    assert_eq!((chain.get(VAULT_ACCRUED_POOL_KEY), chain.get(SOLVER_ACCRUED_POOL_KEY)), (None, None));
}

#[test]
fn locks_vest_per_epoch_for_historical_upow_and_are_claimed_by_the_owner() {
    let mut chain = Chain::new();
    let (miner, solver) = (chain.wallet(300_000_000 * AMA), new_wallet());
    chain.put(b"bic:epoch:diff_bits", b"24");
    chain.put(&bcat(&[b"bic:epoch:validators:height:", format!("{:012}", 0).as_bytes()]), &crate::consensus::bic::list_of_binaries_to_vecpak(vec![solver.pk.to_vec()]));
    let boundary = |chain: &mut Chain, epoch: u64, sols: bool| {
        if sols {
            set_participation(chain, &solver, 100);
            chain.put(&bcat(&[b"bic:epoch:validators:height:", format!("{:012}", (epoch - 1) * 100_000 + 1).as_bytes()]), &crate::consensus::bic::list_of_binaries_to_vecpak(vec![solver.pk.to_vec()]));
        }
        at_epoch_end(chain, epoch - 1);
        mainnet_next(chain);
        chain.advance_blocks(1);
    };
    snapshot(&chain);
    boundary(&mut chain, FORK, false);
    let vest_end = UNLOCK_EPOCH + months_to_epochs(48);
    let schedule = schedule(&chain, &miner.pk);
    assert_eq!(schedule, Some((UNLOCK_EPOCH, Some(vest_end))));
    let (locked, _) = lock(&chain, &miner.pk, 0).unwrap();
    let (treasury, _) = lock(&chain, TREASURY_DONATION_ADDRESS, 0).unwrap();
    assert_eq!(locked, HISTORICAL_UPOW - LIQUID_FLOOR);

    boundary(&mut chain, FORK + 1, true);
    let (first, _) = scheduled_upow(0);
    assert_eq!((chain.balance(&solver.pk), lock(&chain, &solver.pk, 0)), (first, None));

    boundary(&mut chain, FORK + months_to_epochs(13), false);
    assert_eq!(claim(&chain, &miner.pk), Err("nothing_to_claim".to_string()));
    assert_eq!(claim(&chain, TREASURY_DONATION_ADDRESS), Err("nothing_to_claim".to_string()));
    assert_eq!((chain.balance(&miner.pk), lock(&chain, &miner.pk, 0)), (LIQUID_FLOOR, Some((locked, 0))));

    boundary(&mut chain, UNLOCK_EPOCH, true);
    let (last_reward, _) = scheduled_upow(UNLOCK_EPOCH - 1 - FORK);
    assert_eq!((chain.balance(TREASURY_DONATION_ADDRESS), lock(&chain, TREASURY_DONATION_ADDRESS, 0)), (0, Some((treasury, 0))));
    claim(&chain, TREASURY_DONATION_ADDRESS).unwrap();
    assert_eq!((chain.balance(TREASURY_DONATION_ADDRESS), lock(&chain, TREASURY_DONATION_ADDRESS, 0)), (treasury, None));
    assert_eq!((chain.balance(&solver.pk), lock(&chain, &solver.pk, 0)), (first + last_reward, None));
    assert_eq!(claim(&chain, &miner.pk), Err("nothing_to_claim".to_string()));

    let vested = |epoch: u64| locked * (epoch - UNLOCK_EPOCH) as i128 / (vest_end - UNLOCK_EPOCH) as i128;
    boundary(&mut chain, UNLOCK_EPOCH + 1, true);
    let (reward, _) = scheduled_upow(UNLOCK_EPOCH - FORK);
    assert_eq!((chain.balance(&solver.pk), lock(&chain, &solver.pk, 0)), (first + last_reward + reward, None));
    assert_eq!((chain.balance(&miner.pk), lock(&chain, &miner.pk, 0)), (LIQUID_FLOOR, Some((locked, 0))));
    claim(&chain, &miner.pk).unwrap();
    assert_eq!((chain.balance(&miner.pk), lock(&chain, &miner.pk, 0)), (LIQUID_FLOOR + vested(UNLOCK_EPOCH + 1), Some((locked, vested(UNLOCK_EPOCH + 1)))));
    assert_eq!(claim(&chain, &miner.pk), Err("nothing_to_claim".to_string()));
    let month_1 = UNLOCK_EPOCH + months_to_epochs(1);
    boundary(&mut chain, month_1, false);
    assert_eq!(chain.balance(&miner.pk), LIQUID_FLOOR + vested(UNLOCK_EPOCH + 1));
    claim(&chain, &miner.pk).unwrap();
    assert_eq!((chain.balance(&miner.pk), lock(&chain, &miner.pk, 0)), (LIQUID_FLOOR + vested(month_1), Some((locked, vested(month_1)))));
    assert!((vested(month_1) - locked / 48).abs() <= locked / (vest_end - UNLOCK_EPOCH) as i128);

    boundary(&mut chain, vest_end - 1, false);
    claim(&chain, &miner.pk).unwrap();
    assert!(lock(&chain, &miner.pk, 0).is_some());
    boundary(&mut chain, vest_end, false);
    claim(&chain, &miner.pk).unwrap();
    assert_eq!((chain.balance(&miner.pk), lock(&chain, &miner.pk, 0)), (LIQUID_FLOOR + locked, None));
}

#[test]
fn upow_after_the_fork_pays_the_schedule_curbed_into_the_pool_with_no_tax() {
    for pflops in [100i128, 50] {
        let mut chain = Chain::new();
        let solver = new_wallet();
        chain.put(UPOW_POOL_KEY, b"0");
        set_participation(&chain, &solver, pflops);
        chain.put(&bcat(&[b"bic:epoch:validators:height:", format!("{:012}", 0).as_bytes()]), &crate::consensus::bic::list_of_binaries_to_vecpak(vec![solver.pk.to_vec()]));
        at_epoch_end(&mut chain, FORK);
        mainnet_next(&chain);
        let (scheduled, _) = scheduled_upow(0);
        let paid = scheduled * pflops / 100;
        assert_eq!((chain.balance(&solver.pk), lock(&chain, &solver.pk, 0)), (paid, None));
        assert_eq!(chain.get(UPOW_POOL_KEY), Some((scheduled - paid).to_string().into_bytes()));
        assert_eq!(chain.balance(TREASURY_DONATION_ADDRESS), 0);
    }
}

#[test]
fn after_the_schedule_upow_pays_from_the_pool_until_it_is_empty() {
    let mut chain = Chain::new();
    let solver = new_wallet();
    let tail_epoch = FORK + months_to_epochs(UPOW_SCHEDULE.len() as u64);
    let (rate, from_pool) = scheduled_upow(tail_epoch - FORK);
    assert!(from_pool && rate > 0);
    let pool = rate + rate / 2;
    chain.put(UPOW_POOL_KEY, pool.to_string().as_bytes());
    set_participation(&chain, &solver, 100);
    chain.put(&bcat(&[b"bic:epoch:validators:height:", format!("{:012}", 0).as_bytes()]), &crate::consensus::bic::list_of_binaries_to_vecpak(vec![solver.pk.to_vec()]));
    at_epoch_end(&mut chain, tail_epoch);
    mainnet_next(&chain);
    assert_eq!(chain.balance(&solver.pk), rate);
    assert_eq!(chain.get(UPOW_POOL_KEY), Some((pool - rate).to_string().into_bytes()));
    chain.advance_blocks(1);
    set_participation(&chain, &solver, 100);
    at_epoch_end(&mut chain, tail_epoch + 1);
    mainnet_next(&chain);
    assert_eq!(chain.balance(&solver.pk), pool);
    assert_eq!(chain.get(UPOW_POOL_KEY), Some(b"0".to_vec()));
}

#[test]
fn reported_emission_and_issuance_follow_the_schedule_from_the_fork() {
    use crate::consensus::bic::epoch::{circulating_without_burn, epoch_emission_active};
    use crate::consensus::bic::vesting::{reported_emission, reported_issuance};
    assert_eq!(reported_emission(FORK - 1, false), epoch_emission_active(FORK - 1));
    assert_eq!(reported_issuance(FORK - 1, false), circulating_without_burn(FORK - 1));
    assert_eq!(reported_emission(FORK, false), scheduled_upow(0).0);
    assert_eq!(reported_issuance(FORK, false), MAX_SUPPLY - FUTURE_UPOW - STAKING);
    assert_eq!(reported_issuance(FORK + months_to_epochs(36), false), MAX_SUPPLY - FUTURE_UPOW - STAKING + UPOW_SCHEDULE[..36].iter().sum::<i128>() * AMA);
    assert_eq!(reported_issuance(FORK + months_to_epochs(95), false), MAX_SUPPLY - STAKING);
    assert_eq!(reported_issuance(FORK + months_to_epochs(400), false), MAX_SUPPLY - STAKING);
}

#[test]
fn a_wallet_holds_several_vesting_vaults_and_same_terms_merge() {
    use crate::consensus::bic::lockup_vault::add_vesting;
    let mut chain = Chain::new();
    let owner = new_wallet();
    let vaults = |chain: &Chain| {
        let mut v: Vec<(i128, u64)> = vesting_vaults(chain, &owner.pk).into_iter().map(|(_, v)| (v.amount, v.mature_epoch)).collect();
        v.sort();
        v
    };
    chain.with_env(&owner.pk, |env| {
        add_vesting(env, &owner.pk, 10, FORK + 5, FORK + 5);
        add_vesting(env, &owner.pk, 20, FORK + 9, FORK + 9);
        add_vesting(env, &owner.pk, 1, FORK + 5, FORK + 5);
    });
    assert_eq!(vaults(&chain), vec![(11, FORK + 5), (20, FORK + 9)]);
    chain.advance_epochs(FORK + 5);
    let index_of = |chain: &Chain, mature: u64| vesting_vaults(chain, &owner.pk).into_iter().find(|(_, v)| v.mature_epoch == mature).unwrap().0;
    assert_eq!(chain.call(&owner, b"LockupVault", b"claim", &[&index_of(&chain, FORK + 9)]), Err("nothing_to_claim".to_string()));
    chain.call(&owner, b"LockupVault", b"claim", &[&index_of(&chain, FORK + 5)]).unwrap();
    assert_eq!((chain.balance(&owner.pk), vaults(&chain)), (11, vec![(20, FORK + 9)]));
    chain.with_env(&owner.pk, |env| add_vesting(env, &owner.pk, 3, FORK + 7, FORK + 7));
    assert_eq!(vaults(&chain), vec![(3, FORK + 7), (20, FORK + 9)]);
}

#[test]
fn a_vesting_vault_backs_a_validator_with_pop_but_cannot_be_unlocked_or_extended() {
    use crate::consensus::bic::lockup_vault::{add_vesting, close_matured_and_sum_stakes, promote_pending_validators};
    let mut chain = Chain::new();
    let (owner, validator) = (chain.wallet(10 * AMA), chain.wallet(10 * AMA));
    chain.with_env(&owner.pk, |env| add_vesting(env, &owner.pk, 500 * AMA, FORK + 1, FORK + 11));
    let (index, vault) = vesting_vaults(&chain, &owner.pk).remove(0);
    assert_eq!((vault.rate_bps, vault.accrued, vault.vault_type.as_slice()), (0, 0, b"vest".as_slice()));

    assert_eq!(chain.call(&owner, b"LockupVault", b"set_validator", &[&index, &validator.pk]), Err("validator_pop_missing".to_string()));
    let pop = crate::consensus::bls12_381::sign(&validator.sk, &validator.pk, crate::consensus::aggsig::DST_POP).unwrap();
    chain.call(&validator, b"Epoch", b"register_pop", &[&validator.pk, &pop]).unwrap();
    chain.call(&owner, b"LockupVault", b"set_validator", &[&index, &validator.pk]).unwrap();
    assert_eq!(chain.call(&owner, b"LockupVault", b"unlock", &[&index]), Err("vault_is_vesting".to_string()));
    assert_eq!(chain.call(&owner, b"LockupVault", b"extend_lock", &[&index, b"5"]), Err("vault_is_vesting".to_string()));

    let promote_at = chain.epoch() + crate::consensus::bic::lockup_vault::VALIDATOR_CHANGE_QUEUE_EPOCHS;
    chain.advance_blocks(100_000 * crate::consensus::bic::lockup_vault::VALIDATOR_CHANGE_QUEUE_EPOCHS);
    chain.with_env(&owner.pk, |env| promote_pending_validators(env, promote_at));
    chain.advance_epochs(FORK + 6 - chain.epoch());
    claim(&chain, &owner.pk).unwrap();
    let stakes = chain.with_env(&owner.pk, |env| close_matured_and_sum_stakes(env, FORK + 6));
    assert_eq!(stakes.get(validator.pk.as_slice()), Some(&(250 * AMA)));
    assert_eq!((chain.balance(&owner.pk), lock(&chain, &owner.pk, 0)), (10 * AMA + 250 * AMA, Some((500 * AMA, 250 * AMA))));
    chain.advance_epochs(5);
    claim(&chain, &owner.pk).unwrap();
    assert_eq!((chain.balance(&owner.pk), lock(&chain, &owner.pk, 0)), (10 * AMA + 500 * AMA, None));
}

#[test]
fn testnet_unlocks_the_epoch_after_its_fork() {
    use crate::consensus::bic::protocol::FORKHEIGHT_TESTNET;
    let fork = FORKHEIGHT_TESTNET / 100_000;
    let mut chain = Chain::new();
    let (miner, solver) = (chain.wallet(300_000_000 * AMA), new_wallet());
    chain.put(b"bic:epoch:diff_bits", b"24");
    let testnet_next = |chain: &mut Chain, epoch: u64| {
        if epoch > fork {
            set_participation(chain, &solver, 100);
            chain.put(&bcat(&[b"bic:epoch:validators:height:", format!("{:012}", (epoch - 1) * 100_000 + 1).as_bytes()]), &crate::consensus::bic::list_of_binaries_to_vecpak(vec![solver.pk.to_vec()]));
        }
        at_epoch_end(chain, epoch - 1);
        chain.with_env(&[0u8; 48], |env| {
            env.testnet = true;
            next(env)
        });
        chain.advance_blocks(1);
    };
    snapshot(&chain);
    testnet_next(&mut chain, fork);
    let schedule = schedule(&chain, &miner.pk);
    assert_eq!(schedule, Some((fork + 1, Some(fork + 1 + months_to_epochs(48)))));
    let (locked, _) = lock(&chain, &miner.pk, 0).unwrap();
    let (treasury, _) = lock(&chain, TREASURY_DONATION_ADDRESS, 0).unwrap();
    testnet_next(&mut chain, fork + 1);
    claim(&chain, TREASURY_DONATION_ADDRESS).unwrap();
    assert_eq!((chain.balance(TREASURY_DONATION_ADDRESS), lock(&chain, TREASURY_DONATION_ADDRESS, 0)), (treasury, None));
    assert_eq!(lock(&chain, &miner.pk, 0), Some((locked, 0)));
    let (first, _) = scheduled_upow(0);
    assert_eq!((chain.balance(&solver.pk), lock(&chain, &solver.pk, 0)), (first, None));
    testnet_next(&mut chain, fork + 2);
    claim(&chain, &miner.pk).unwrap();
    let vested = locked / months_to_epochs(48) as i128;
    assert_eq!((chain.balance(&miner.pk), lock(&chain, &miner.pk, 0)), (LIQUID_FLOOR + vested, Some((locked, vested))));
    let (second, _) = scheduled_upow(1);
    assert_eq!((chain.balance(&solver.pk), lock(&chain, &solver.pk, 0)), (first + second, None));
}

#[test]
fn change_owner_is_disabled_on_every_vault() {
    use crate::consensus::bic::lockup_vault::add_vesting;
    let chain = Chain::new();
    let (owner, other) = (chain.wallet(10 * AMA), new_wallet());
    put_vault(&chain, &owner.pk, &owner.pk, 1_000_000 * AMA);
    chain.with_env(&owner.pk, |env| add_vesting(env, &owner.pk, 500 * AMA, FORK + 1, FORK + 11));
    let vest_index = vesting_vaults(&chain, &owner.pk).remove(0).0;
    for index in [b"1".to_vec(), vest_index] {
        assert_eq!(chain.call(&owner, b"LockupVault", b"change_owner", &[&index, &other.pk]), Err("change_owner_disabled".to_string()));
    }
}

#[test]
fn allocations_vest_on_their_terms_and_any_extra_is_scaled_like_miners() {
    let all = fork_allocations();
    assert_eq!(all.len(), 436);
    assert!(all.iter().all(|a| a.pk.len() == 48 && a.amount > 0 && a.liquid_pct <= 100));
    assert_eq!(all.iter().map(|a| &a.pk).collect::<std::collections::HashSet<_>>().len(), all.len());
    let allocations: Vec<_> = all.into_iter().filter(|a| a.liquid_pct < 100).collect();
    assert!(allocations.iter().all(|a| a.cliff_epoch > FORK));
    let sprint = allocations.iter().find(|a| a.liquid_pct == 30).unwrap();
    let team = allocations.iter().find(|a| a.liquid_pct == 0 && a.vest_months == 48).unwrap();
    assert_eq!((sprint.cliff_epoch, sprint.vest_months, team.cliff_epoch), (1353, 36, UNLOCK_EPOCH));

    let mut chain = Chain::new();
    let miner = chain.wallet(300_000_000 * AMA);
    chain.put(b"bic:epoch:diff_bits", b"24");
    chain.put(&bcat(&[b"bic:epoch:validators:height:", format!("{:012}", 0).as_bytes()]), &crate::consensus::bic::list_of_binaries_to_vecpak(vec![miner.pk.to_vec()]));
    let (winner, won) = (sprint.pk.clone(), sprint.amount);
    let (member, granted) = (team.pk.clone(), team.amount);
    let sold = allocations.iter().find(|a| a.pk != winner && a.pk != member).unwrap().pk.clone();
    chain.fund(&winner, won + 3_000 * AMA);
    chain.fund(&member, granted + AMA / 2);
    snapshot(&chain);
    at_epoch_end(&mut chain, FORK - 1);
    mainnet_next(&chain);
    chain.advance_blocks(1);

    let target = HISTORICAL_UPOW;
    let base = 300_000_000 * AMA + 3_000 * AMA;
    let extra = 3_000 * AMA * target / base;
    let liquid = won * 30 / 100;
    let end = 1353 + months_to_epochs(36);
    let vest_end = UNLOCK_EPOCH + months_to_epochs(48);
    let mut terms: Vec<(i128, u64, Option<u64>)> = vesting_vaults(&chain, &winner).into_iter().map(|(_, v)| (v.amount, v.mature_epoch, v.vest_end_epoch)).collect();
    terms.sort_by_key(|t| t.1);
    assert_eq!(chain.balance(&winner), liquid);
    assert_eq!(terms, vec![(won - liquid, 1353, Some(end)), (extra, UNLOCK_EPOCH, Some(vest_end))]);
    assert_eq!((chain.balance(&member), lock(&chain, &member, 0)), (AMA / 2, Some((granted, 0))));
    assert_eq!(schedule(&chain, &member), Some((UNLOCK_EPOCH, Some(vest_end))));
    assert_eq!((chain.balance(&sold), lock(&chain, &sold, 0)), (0, None));
    assert_eq!(lock(&chain, &miner.pk, 0), Some((300_000_000 * AMA * target / base - LIQUID_FLOOR, 0)));
    assert_eq!(total_issued(&chain) + FUTURE_UPOW + STAKING, MAX_SUPPLY);

    let sprint_index = vesting_vaults(&chain, &winner).into_iter().find(|(_, v)| v.mature_epoch == 1353).unwrap().0;
    chain.advance_epochs(1353 - chain.epoch());
    assert_eq!(chain.call_as(&winner, b"LockupVault", b"claim", &[&sprint_index]), Err("nothing_to_claim".to_string()));
    chain.advance_epochs(end - chain.epoch());
    chain.call_as(&winner, b"LockupVault", b"claim", &[&sprint_index]).unwrap();
    assert_eq!(chain.balance(&winner), won);
}
