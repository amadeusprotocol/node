#![cfg(test)]

use crate::bcat;
use crate::consensus::bic::epoch::{next, TREASURY_DONATION_ADDRESS};
use crate::consensus::bic::lockup_vault::{months_to_epochs, Vault};
use crate::consensus::bic::vesting::{month_of, scheduled_upow, FUTURE_UPOW, MAX_SUPPLY, STAKING, UPOW_POOL_KEY, UPOW_SCHEDULE};
use crate::consensus::tests::chain_harness::{new_wallet, Chain, Wallet};

const AMA: i128 = 1_000_000_000;
const FORK: u64 = crate::consensus::bic::vesting::START_EPOCH;

fn at_epoch_end(chain: &mut Chain, epoch: u64) {
    let height = chain_height(chain);
    chain.advance_blocks(epoch * 100_000 + 99_999 - height);
}

fn chain_height(chain: &Chain) -> u64 {
    let mut probe = 0;
    chain.with_env(&[0u8; 48], |env| probe = env.caller_env.entry_height);
    probe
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

fn put_vesting(chain: &Chain, owner: &[u8], index: u64, amount: i128, start: u64, end: u64) {
    let vault = Vault {
        vault_type: b"vest".to_vec(),
        amount,
        accrued: 0,
        rate_bps: 0,
        created_epoch: FORK,
        mature_epoch: start,
        payout_address: None,
        validator: None,
        validator_pending: None,
        validator_pending_epoch: None,
        unlock_start_epoch: None,
        unlock_at_epoch: None,
        vest_end_epoch: Some(end),
        claimed: 0,
    };
    chain.put(&bcat(&[b"bic:lockup_vault:vault:", owner, b":", index.to_string().as_bytes()]), &vecpak::encode(vault.to_term()).unwrap());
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
    chain.put(&bcat(&[b"account:", &solver.pk, b":attribute:pop"]), b"1");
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
fn reported_emission_and_issuance_follow_the_schedule() {
    use crate::consensus::bic::vesting::{reported_emission, reported_issuance};
    assert_eq!(reported_emission(FORK), scheduled_upow(0).0);
    assert_eq!(reported_issuance(FORK), MAX_SUPPLY - FUTURE_UPOW - STAKING);
    assert_eq!(reported_issuance(FORK + months_to_epochs(36)), MAX_SUPPLY - FUTURE_UPOW - STAKING + UPOW_SCHEDULE[..36].iter().sum::<i128>() * AMA);
    assert_eq!(reported_issuance(FORK + months_to_epochs(95)), MAX_SUPPLY - STAKING);
    assert_eq!(reported_issuance(FORK + months_to_epochs(400)), MAX_SUPPLY - STAKING);
}


#[test]
fn a_wallet_holds_several_vesting_vaults_claimed_independently() {
    let mut chain = Chain::new();
    let owner = new_wallet();
    let vaults = |chain: &Chain| {
        let mut v: Vec<(i128, u64)> = vesting_vaults(chain, &owner.pk).into_iter().map(|(_, v)| (v.amount, v.mature_epoch)).collect();
        v.sort();
        v
    };
    put_vesting(&chain, &owner.pk, 1, 11, FORK + 5, FORK + 5);
    put_vesting(&chain, &owner.pk, 2, 20, FORK + 9, FORK + 9);
    assert_eq!(vaults(&chain), vec![(11, FORK + 5), (20, FORK + 9)]);
    chain.advance_epochs(FORK + 5);
    let index_of = |chain: &Chain, mature: u64| vesting_vaults(chain, &owner.pk).into_iter().find(|(_, v)| v.mature_epoch == mature).unwrap().0;
    assert_eq!(chain.call(&owner, b"LockupVault", b"claim", &[&index_of(&chain, FORK + 9)]), Err("nothing_to_claim".to_string()));
    chain.call(&owner, b"LockupVault", b"claim", &[&index_of(&chain, FORK + 5)]).unwrap();
    assert_eq!((chain.balance(&owner.pk), vaults(&chain)), (11, vec![(20, FORK + 9)]));
}


#[test]
fn a_vesting_vault_backs_a_validator_with_pop_but_cannot_be_unlocked_or_extended() {
    use crate::consensus::bic::lockup_vault::{close_matured_and_sum_stakes, promote_pending_validators};
    let mut chain = Chain::new();
    let (owner, validator) = (chain.wallet(10 * AMA), chain.wallet(10 * AMA));
    put_vesting(&chain, &owner.pk, 1, 500 * AMA, FORK + 1, FORK + 11);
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
fn change_owner_is_disabled_on_every_vault() {
    let chain = Chain::new();
    let (owner, other) = (chain.wallet(10 * AMA), new_wallet());
    put_vault(&chain, &owner.pk, &owner.pk, 1_000_000 * AMA);
    put_vesting(&chain, &owner.pk, 2, 500 * AMA, FORK + 1, FORK + 11);
    let vest_index = vesting_vaults(&chain, &owner.pk).remove(0).0;
    for index in [b"1".to_vec(), vest_index] {
        assert_eq!(chain.call(&owner, b"LockupVault", b"change_owner", &[&index, &other.pk]), Err("change_owner_disabled".to_string()));
    }
}

fn create_vest(chain: &Chain, owner: &Wallet, fields: &[(&[u8], i128)]) -> Result<(), String> {
    use vecpak::Term;
    let pairs: Vec<(Term, Term)> = fields.iter().map(|(k, v)| (Term::Binary(k.to_vec()), Term::VarInt(*v))).collect();
    let blob = vecpak::encode(Term::PropList(pairs)).unwrap();
    chain.call(owner, b"LockupVault", b"create", &[&blob])
}

#[test]
fn a_vest_end_epoch_locks_the_callers_coins_and_releases_them_linearly_via_claim() {
    let mut chain = Chain::new();
    chain.advance_epochs(FORK + 10);
    let owner = chain.wallet(10_000 * AMA);
    let (start, end) = ((FORK + 20) as i128, (FORK + 120) as i128);
    let vest = |amount: i128, start: i128, end: i128| create_vest(&chain, &owner, &[(b"amount", amount), (b"unlock_epoch", start), (b"vest_end_epoch", end)]);
    assert_eq!(vest(20_000 * AMA, start, end), Err("insufficient_funds".to_string()));
    assert_eq!(vest(999 * AMA, start, end), Err("vault_amount_below_minimum".to_string()));
    assert_eq!(vest(6_000 * AMA, (FORK + 9) as i128, end), Err("invalid_unlock_epoch".to_string()));
    assert_eq!(vest(6_000 * AMA, start, start - 1), Err("invalid_vest_end_epoch".to_string()));
    let now = chain.epoch() as i128;
    let min = crate::consensus::bic::lockup_vault::UNLOCK_PERIOD_EPOCHS as i128;
    assert_eq!(vest(6_000 * AMA, now, now), Err("vest_period_too_short".to_string()));
    assert_eq!(vest(6_000 * AMA, now + 1, now + min - 1), Err("vest_period_too_short".to_string()));
    assert_eq!(create_vest(&chain, &owner, &[(b"amount", 6_000 * AMA), (b"vest_end_epoch", end)]), Err("invalid_unlock_epoch".to_string()));
    assert_eq!(create_vest(&chain, &owner, &[(b"amount", 6_000 * AMA), (b"unlock_epoch", start)]), Err("invalid_vault_type".to_string()));
    assert_eq!(create_vest(&chain, &owner, &[(b"amount", 6_000 * AMA), (b"unlock_epoch", start), (b"vest_end_epoch", end), (b"months", 3)]), Err("months_not_allowed".to_string()));
    vest(6_000 * AMA, start, end).unwrap();

    let (index, vault) = vesting_vaults(&chain, &owner.pk).remove(0);
    assert_eq!((chain.balance(&owner.pk), vault.amount, vault.mature_epoch, vault.vest_end_epoch, vault.rate_bps), (4_000 * AMA, 6_000 * AMA, start as u64, Some(end as u64), 0));
    assert_eq!(chain.call(&owner, b"LockupVault", b"claim", &[&index]), Err("nothing_to_claim".to_string()));
    chain.advance_epochs(60);
    chain.call(&owner, b"LockupVault", b"claim", &[&index]).unwrap();
    assert_eq!(chain.balance(&owner.pk), 4_000 * AMA + 6_000 * AMA * 50 / 100);
    chain.advance_epochs(100);
    chain.call(&owner, b"LockupVault", b"claim", &[&index]).unwrap();
    assert_eq!((chain.balance(&owner.pk), vesting_vaults(&chain, &owner.pk).len()), (10_000 * AMA, 0));
}

#[test]
fn a_vesting_create_takes_the_same_owner_validator_and_payout_args_as_any_vault() {
    use vecpak::Term;
    let mut chain = Chain::new();
    chain.advance_epochs(FORK + 10);
    let (funder, owner, validator, payee) = (chain.wallet(10_000 * AMA), new_wallet(), chain.wallet(AMA), new_wallet());
    let blob = |validator_pk: &[u8]| {
        vecpak::encode(Term::PropList(vec![
            (Term::Binary(b"amount".to_vec()), Term::VarInt(6_000 * AMA)),
            (Term::Binary(b"unlock_epoch".to_vec()), Term::VarInt((FORK + 20) as i128)),
            (Term::Binary(b"vest_end_epoch".to_vec()), Term::VarInt((FORK + 120) as i128)),
            (Term::Binary(b"owner".to_vec()), Term::Binary(owner.pk.to_vec())),
            (Term::Binary(b"validator".to_vec()), Term::Binary(validator_pk.to_vec())),
            (Term::Binary(b"payout_address".to_vec()), Term::Binary(payee.pk.to_vec())),
        ]))
        .unwrap()
    };
    let create = |blob: Vec<u8>| chain.call(&funder, b"LockupVault", b"create", &[&blob]);
    assert_eq!(create(blob(&validator.pk)), Err("validator_pop_missing".to_string()));
    assert_eq!(create(blob(&[1u8; 48])), Err("invalid_validator_pk".to_string()));
    let pop = crate::consensus::bls12_381::sign(&validator.sk, &validator.pk, crate::consensus::aggsig::DST_POP).unwrap();
    chain.call(&validator, b"Epoch", b"register_pop", &[&validator.pk, &pop]).unwrap();
    create(blob(&validator.pk)).unwrap();

    assert!(vesting_vaults(&chain, &funder.pk).is_empty());
    let (_, vault) = vesting_vaults(&chain, &owner.pk).remove(0);
    assert_eq!((chain.balance(&funder.pk), vault.amount, vault.rate_bps), (4_000 * AMA, 6_000 * AMA, 0));
    assert_eq!((vault.validator_pending, vault.payout_address), (Some(validator.pk.to_vec()), Some(payee.pk.to_vec())));
    assert_eq!(vault.validator_pending_epoch, Some(chain.epoch() + crate::consensus::bic::lockup_vault::VALIDATOR_CHANGE_QUEUE_EPOCHS));
}

#[test]
fn the_fork_locks_the_treasury_float_and_tops_it_up_from_the_treasury_vault_into_one_million_vaults() {
    use crate::consensus::bic::protocol::FORKHEIGHT;
    use crate::consensus::bic::vesting::{OPERATIONS, OPERATIONS_LIQUID, TGE_CLIFF_LOCKS, TGE_EPOCH, TREASURY_LOCK, TREASURY_LOCK_END_EPOCH, TREASURY_LOCK_START_EPOCH, TREASURY_LOCK_VAULT, TREASURY_VAULT_CLIFF_EPOCH, TREASURY_VAULT_TOPUP};
    let mint = 295_396_656_688_077_200i128;
    for (held, minted, locked) in [
        (262_303_602_308_926_100i128, mint, TREASURY_LOCK + TREASURY_VAULT_TOPUP),
        (2_500_000 * AMA, AMA, 2_500_001 * AMA),
        (400_000 * AMA, 0, 400_000 * AMA),
        (0, 0, 0),
    ] {
        let mut chain = Chain::new();
        let solver = new_wallet();
        chain.fund(TREASURY_DONATION_ADDRESS, held);
        let operations = bs58::decode(OPERATIONS).into_vec().unwrap();
        let ops_held = if minted == mint { 24_691_809_025_921_915i128 } else { held / 100 };
        chain.fund(&operations, ops_held);
        if minted > 0 {
            put_vesting(&chain, TREASURY_DONATION_ADDRESS, 1_000_000, minted, TREASURY_VAULT_CLIFF_EPOCH, TREASURY_VAULT_CLIFF_EPOCH);
        }
        chain.put(b"bic:epoch:diff_bits", b"24");
        chain.put(&bcat(&[b"bic:epoch:validators:height:", format!("{:012}", 0).as_bytes()]), &crate::consensus::bic::list_of_binaries_to_vecpak(vec![solver.pk.to_vec()]));
        at_epoch_end(&mut chain, FORKHEIGHT / 100_000 - 1);
        mainnet_next(&chain);
        chain.advance_blocks(1);

        let all = vesting_vaults(&chain, TREASURY_DONATION_ADDRESS);
        let cliff: i128 = all.iter().filter(|(_, v)| v.mature_epoch == TREASURY_VAULT_CLIFF_EPOCH).map(|(_, v)| v.amount).sum();
        assert!(all.iter().all(|(_, v)| v.vest_end_epoch != Some(TGE_EPOCH)));
        let mut tge: Vec<i128> = vesting_vaults(&chain, &operations)
            .into_iter()
            .map(|(_, v)| {
                assert_eq!((v.mature_epoch, v.vest_end_epoch, v.claimed), (TGE_EPOCH, Some(TGE_EPOCH), 0));
                v.amount
            })
            .collect();
        tge.sort();
        let tge_total: i128 = tge.iter().sum();
        assert_eq!(chain.balance(&operations) + tge_total, ops_held);
        assert_eq!(chain.balance(&operations), ops_held.min(OPERATIONS_LIQUID));
        let mut vaults: Vec<i128> = all
            .iter()
            .filter(|(_, v)| v.mature_epoch != TREASURY_VAULT_CLIFF_EPOCH && v.vest_end_epoch != Some(TGE_EPOCH))
            .map(|(_, v)| {
                assert_eq!((v.mature_epoch, v.vest_end_epoch, v.claimed, v.rate_bps, v.validator.clone()), (TREASURY_LOCK_START_EPOCH, Some(TREASURY_LOCK_END_EPOCH), 0, 0, None));
                v.amount
            })
            .collect();
        vaults.sort();
        assert_eq!(vaults.iter().sum::<i128>(), locked);
        assert_eq!(chain.balance(TREASURY_DONATION_ADDRESS) + cliff + locked, held + minted);
        let count = (locked / TREASURY_LOCK_VAULT).max(if locked > 0 { 1 } else { 0 }) as usize;
        assert_eq!(vaults.len(), count);
        if count > 1 {
            assert!(vaults[..count - 1].iter().all(|a| *a == TREASURY_LOCK_VAULT));
            assert!(vaults[count - 1] >= TREASURY_LOCK_VAULT && vaults[count - 1] < 2 * TREASURY_LOCK_VAULT);
        }
        if minted == mint {
            assert_eq!((locked, count, vaults[count - 1]), (165_600_000 * AMA, 165, 1_600_000 * AMA));
            let mut expected = TGE_CLIFF_LOCKS.to_vec();
            expected.push(ops_held - 24_272_301_960_000_000 - OPERATIONS_LIQUID);
            expected.sort();
            assert_eq!((tge, expected[0]), (expected.clone(), 419_506_065_921_915));
            assert_eq!((chain.balance(TREASURY_DONATION_ADDRESS), cliff), (held - TREASURY_LOCK, mint - TREASURY_VAULT_TOPUP));
        }
    }
}

#[test]
fn the_fork_makes_the_fnf_buyer_whole_on_investor_terms_from_the_treasury_vault() {
    use crate::consensus::bic::protocol::FORKHEIGHT;
    use crate::consensus::bic::vesting::{FNF_BUYER, FNF_BUYER_ALLOCATION, FNF_BUYER_SCALED, INVESTOR_VEST_END_EPOCH, MINER_VEST_END_EPOCH, TREASURY_VAULT_CLIFF_EPOCH};
    let buyer = bs58::decode(FNF_BUYER).into_vec().unwrap();
    let mint = 292_519_766_062_925_240i128;
    for (held, expected) in [
        (Some(1_746_101_667_368_708i128), vec![(332_794_569_434_587i128, MINER_VEST_END_EPOCH), (FNF_BUYER_ALLOCATION, INVESTOR_VEST_END_EPOCH)]),
        (Some(1_000 * AMA), vec![(FNF_BUYER_ALLOCATION, INVESTOR_VEST_END_EPOCH)]),
        (None, vec![]),
    ] {
        let mut chain = Chain::new();
        let solver = new_wallet();
        put_vesting(&chain, TREASURY_DONATION_ADDRESS, 1_000_000, mint, TREASURY_VAULT_CLIFF_EPOCH, TREASURY_VAULT_CLIFF_EPOCH);
        if let Some(amount) = held {
            put_vesting(&chain, &buyer, 1_000_001, amount, TREASURY_VAULT_CLIFF_EPOCH, MINER_VEST_END_EPOCH);
        }
        chain.put(b"bic:epoch:diff_bits", b"24");
        chain.put(&bcat(&[b"bic:epoch:validators:height:", format!("{:012}", 0).as_bytes()]), &crate::consensus::bic::list_of_binaries_to_vecpak(vec![solver.pk.to_vec()]));
        at_epoch_end(&mut chain, FORKHEIGHT / 100_000 - 1);
        mainnet_next(&chain);
        chain.advance_blocks(1);

        let mut vaults: Vec<(i128, u64)> = vesting_vaults(&chain, &buyer).into_iter().map(|(_, v)| (v.amount, v.vest_end_epoch.unwrap())).collect();
        vaults.sort();
        assert_eq!(vaults, expected);
        let treasury: i128 = vesting_vaults(&chain, TREASURY_DONATION_ADDRESS).iter().filter(|(_, v)| v.vest_end_epoch == Some(TREASURY_VAULT_CLIFF_EPOCH)).map(|(_, v)| v.amount).sum();
        let ecosystem: i128 = vesting_vaults(&chain, TREASURY_DONATION_ADDRESS).iter().filter(|(_, v)| v.vest_end_epoch != Some(TREASURY_VAULT_CLIFF_EPOCH)).map(|(_, v)| v.amount).sum();
        let after: i128 = vaults.iter().map(|(a, _)| a).sum();
        assert_eq!(treasury + ecosystem + after, mint + held.unwrap_or(0));
        if held == Some(1_746_101_667_368_708) {
            assert_eq!(mint - ecosystem - treasury, FNF_BUYER_ALLOCATION - FNF_BUYER_SCALED);
            assert_eq!(FNF_BUYER_ALLOCATION - FNF_BUYER_SCALED, 1_958_931_162_065_879);
        }
    }
}

#[test]
fn a_validator_needs_a_registered_pop_to_enter_the_set() {
    use crate::consensus::bic::epoch::kv_get_trainers;
    let mut chain = Chain::new();
    let (staked, staked_pop, solver, solver_pop) = (new_wallet(), new_wallet(), new_wallet(), new_wallet());
    for (i, validator) in [&staked, &staked_pop].into_iter().enumerate() {
        chain.put(&bcat(&[b"bic:lockup_vault:vault:", &validator.pk, b":", (i + 1).to_string().as_bytes()]), &{
            let mut vault = vesting_template(1_000_000 * AMA);
            vault.validator = Some(validator.pk.to_vec());
            vecpak::encode(vault.to_term()).unwrap()
        });
    }
    for with_pop in [&staked_pop, &solver_pop] {
        chain.put(&bcat(&[b"account:", &with_pop.pk, b":attribute:pop"]), b"1");
    }
    chain.put(b"bic:epoch:diff_bits", b"24");
    chain.put(&bcat(&[b"bic:epoch:validators:height:", format!("{:012}", 0).as_bytes()]), &crate::consensus::bic::list_of_binaries_to_vecpak(vec![solver.pk.to_vec(), solver_pop.pk.to_vec()]));
    for s in [&solver, &solver_pop] {
        chain.put(&bcat(&[b"bic:epoch:solutions_count:", &s.pk]), b"5");
    }
    at_epoch_end(&mut chain, FORK);
    mainnet_next(&chain);
    chain.advance_blocks(1);
    let mut set = chain.with_env(&[0u8; 48], |env| kv_get_trainers(env, env.caller_env.entry_height));
    set.sort();
    let mut expected = vec![staked_pop.pk.to_vec(), solver_pop.pk.to_vec()];
    expected.sort();
    assert_eq!(set, expected);
}

fn vesting_template(amount: i128) -> Vault {
    Vault {
        vault_type: b"og".to_vec(),
        amount,
        accrued: 0,
        rate_bps: 0,
        created_epoch: 0,
        mature_epoch: 0,
        payout_address: None,
        validator: None,
        validator_pending: None,
        validator_pending_epoch: None,
        unlock_start_epoch: None,
        unlock_at_epoch: None,
        vest_end_epoch: None,
        claimed: 0,
    }
}
