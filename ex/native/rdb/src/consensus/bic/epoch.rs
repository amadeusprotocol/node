use crate::consensus::aggsig::DST_MOTION;
use crate::{bcat, consensus};
use std::collections::{BTreeMap, HashSet};
use std::panic::panic_any;

use crate::consensus::consensus_apply::ApplyEnv;
use crate::consensus::consensus_kv::{kv_delete, kv_exists, kv_get, kv_get_next, kv_get_prev_or_first, kv_increment, kv_put, kv_set_bit};

pub const EPOCH_INTERVAL: i128 = 100_000;

pub const SOLVER_PARTICIPATION_TARGET: i128 = 100;

//participation never drops below this floor, so a low/idle network still pays out
//at least this percentage
pub const SOLVER_PARTICIPATION_FLOOR: i128 = 10;

pub const TREASURY_DONATION_ADDRESS: &[u8; 48] = &[
    140, 71, 6, 83, 31, 185, 171, 240, 47, 5, 14, 246, 98, 23, 105, 24, 183, 118, 193, 92, 66, 82, 64, 5, 239, 255, 254, 87, 139, 252, 148, 176, 113, 6, 207,
    153, 51, 25, 202, 45, 48, 153, 223, 248, 219, 210, 80, 254,
];

pub fn call_set_emission_address(env: &mut crate::consensus::consensus_apply::ApplyEnv, args: Vec<Vec<u8>>) {
    if args.len() != 1 {
        panic_any("invalid_args")
    }
    let address = args[0].as_slice();
    if address.len() != 48 {
        panic_any("invalid_address_pk")
    }

    kv_put(env, &bcat(&[b"account:", &env.caller_env.account_caller, b":attribute:emission_address"]), address);
}

pub fn has_pop(env: &mut ApplyEnv, pk: &[u8]) -> bool {
    kv_exists(env, &bcat(&[b"account:", pk, b":attribute:pop"]))
}

//consensus sums signer keys: a key without a proof of possession could cancel others' out (rogue key)
pub fn call_register_pop(env: &mut ApplyEnv, args: Vec<Vec<u8>>) {
    let [pk, pop] = <[Vec<u8>; 2]>::try_from(args).unwrap_or_else(|_| panic_any("invalid_args"));
    if pk.len() != 48 || !consensus::bls12_381::validate_public_key(&pk) {
        panic_any("invalid_validator_pk")
    }
    if has_pop(env, &pk) {
        return;
    }
    consensus::consensus_kv::exec_budget_decr(env, consensus::bic::protocol::RISCV_BLS_VERIFY_COST);
    if consensus::bls12_381::verify(&pk, &pop, &pk, consensus::aggsig::DST_POP).is_err() {
        panic_any("invalid_pop")
    }
    kv_put(env, &bcat(&[b"account:", &pk, b":attribute:pop"]), &pop);
}

pub fn call_submit_sol(env: &mut crate::consensus::consensus_apply::ApplyEnv, args: Vec<Vec<u8>>) {
    if args.len() != 1 {
        panic_any("invalid_args")
    }
    let sol = args[0].as_slice();
    if sol.len() != consensus::bic::sol::SOL_SIZE {
        panic_any("invalid_sol_seed_size")
    }
    let sol: [u8; consensus::bic::sol::SOL_SIZE] = sol.try_into().unwrap();

    let hash = blake3::hash(&sol);
    let mut flips = 0;
    for seg in consensus::bic::sol_bloom::segs_from_digest(hash.as_bytes()) {
        let key = format!("bic:epoch:solbloom:{}", seg.page).into_bytes();
        if kv_set_bit(env, &key, seg.bit_offset) {
            flips += 1
        }
    }
    if flips == 0 {
        panic_any("sol_exists")
    }

    let usol = consensus::bic::sol::unpack(&sol);
    if env.caller_env.entry_epoch != usol.epoch {
        panic_any("invalid_epoch")
    }

    let segment_vr_hash = kv_get(env, b"bic:epoch:segment_vr_hash").unwrap();
    let diff_bits = kv_get(env, b"bic:epoch:diff_bits").unwrap();
    let diff_bits_int = std::str::from_utf8(&diff_bits).ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or_else(|| panic_any("invalid_diff_bits"));
    let cache_key = (*hash.as_bytes(), segment_vr_hash.clone(), diff_bits_int);
    let cached = env.sol_cache.lock().unwrap().get(&cache_key).copied();
    let valid = cached.unwrap_or_else(|| {
        let valid = consensus::bic::sol::verify(&sol, hash.as_bytes(), &segment_vr_hash, &env.caller_env.entry_vr_b3, diff_bits_int).unwrap_or(false);
        env.sol_cache.lock().unwrap().insert(cache_key, valid);
        valid
    });
    if !valid {
        panic_any("invalid_sol");
    }

    if !kv_exists(env, &bcat(&[b"account:", &usol.pk, b":attribute:pop"])) {
        match consensus::bls12_381::verify(&usol.pk, &usol.pop, &usol.pk, consensus::aggsig::DST_POP) {
            Ok(()) => kv_put(env, &bcat(&[b"account:", &usol.pk, b":attribute:pop"]), &usol.pop),
            Err(_) => panic_any("invalid_pop"),
        }
    }
    kv_increment(env, &bcat(&[b"bic:epoch:solutions_count:", usol.pk.as_slice()]), 1);
}

// Historical records are legacy lists before the fork, roster + active mask after it.
// A legacy record at the activation boundary seeds an all-active roster.
pub fn kv_get_validator_set(env: &mut ApplyEnv, height: u64) -> consensus::validator_set::ValidatorSet {
    let height_padded = format!("{:012}", height).into_bytes();
    match kv_get_prev_or_first(env, b"bic:epoch:validators:height:", &height_padded) {
        None => consensus::validator_set::ValidatorSet::new(Vec::new()),
        Some((_, value)) => consensus::validator_set::ValidatorSet::decode(&value),
    }
}

pub fn kv_get_trainers(env: &mut ApplyEnv, height: u64) -> Vec<Vec<u8>> {
    kv_get_validator_set(env, height).active()
}

pub fn kv_get_trainers_removed(env: &mut crate::consensus::consensus_apply::ApplyEnv) -> Vec<Vec<u8>> {
    let trainers_start = kv_get_trainers(env, env.caller_env.entry_epoch * 100_000);
    let trainers_now = kv_get_trainers(env, env.caller_env.entry_height.saturating_add(1));

    let trainers_now_set: HashSet<Vec<u8>> = trainers_now.into_iter().collect();
    trainers_start.into_iter().filter(|t| !trainers_now_set.contains(t)).collect()
}

pub fn call_slash_trainer(env: &mut crate::consensus::consensus_apply::ApplyEnv, args: Vec<Vec<u8>>) {
    if args.len() != 5 {
        panic_any("invalid_args")
    }
    let malicious_pk = args[0].as_slice();
    let epoch = args[1].as_slice();
    let epoch = std::str::from_utf8(&epoch).ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or_else(|| panic_any("invalid_epoch"));
    let signature = args[2].as_slice();
    let mask_size = args[3].as_slice();
    let mask_size = std::str::from_utf8(&mask_size).ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or_else(|| panic_any("invalid_mask_size"));
    let mask = args[4].to_vec();

    if epoch != env.caller_env.entry_epoch {
        panic_any("invalid_epoch")
    }

    let set = kv_get_validator_set(env, env.caller_env.entry_height);
    let trainers = set.active();
    if !trainers.iter().any(|v| v.as_slice() == malicious_pk) {
        panic_any("invalid_trainer_pk")
    }

    let signers = set.signers(&mask, mask_size).unwrap_or_else(|error| panic_any(error));
    if (signers.len() as u64) * 100 < (trainers.len() as u64) * 67 {
        panic_any("invalid_amount_of_signatures")
    }

    let apk = consensus::bls12_381::aggregate_public_keys(signers).unwrap_or_else(|_| panic_any("invalid_aggregation"));
    let msg = bcat(&[b"slash_trainer", (epoch as u32).to_le_bytes().as_slice(), malicious_pk]);
    let signature_valid = match consensus::bls12_381::verify(&apk, signature, msg.as_slice(), DST_MOTION) {
        Ok(()) => true,
        _ => false,
    };
    if !signature_valid {
        panic_any("invalid_signature")
    }

    let height_next = env.caller_env.entry_height.saturating_add(1);
    let key_next = format!("bic:epoch:validators:height:{:012}", height_next);
    // Each motion is authorized by the block's starting set. Accumulate
    // removals in the next-height state, including multiple TXs in one block.
    let mut next_set = match kv_get(env, key_next.as_bytes()) {
        Some(value) => consensus::validator_set::ValidatorSet::decode(&value),
        None => set,
    };
    next_set.remove(malicious_pk).unwrap_or_else(|error| panic_any(error));
    kv_put(env, key_next.as_bytes(), &next_set.encode());
}

//  * queued vault validator changes post once, first thing (the only promotion site)
//  * solvers are paid the UPOW_SCHEDULE amount curbed by participation (pflops): below
//    SOLVER_PARTICIPATION_TARGET only pflops% pays and the rest accrues to the upow pool;
//    after the schedule ends, payouts come from that pool until it is empty
//  * validator set = every >=1m-stake vault validator + top 33 solvers
pub fn next(env: &mut ApplyEnv) {
    let epoch_cur = env.caller_env.entry_epoch;
    let epoch_next = env.caller_env.entry_epoch + 1;

    //one-shot fork: PRIME issued at the per-network epoch; an existing testnet
    //PRIME keeps its supply/runtime state but is made soulbound and receives
    //the canonical admin permissions
    if epoch_next == consensus::bic::prime::prime_issuance_epoch(env) {
        consensus::bic::prime::issue_prime(env);
    }

    consensus::bic::lockup_vault::promote_pending_validators(env, epoch_next);

    let trainers = kv_get_trainers(env, env.caller_env.entry_height.saturating_add(1));
    let trainers_map: HashSet<Vec<u8>> = trainers.into_iter().collect();
    let trainers_removed = kv_get_trainers_removed(env);
    let trainers_removed_map: HashSet<Vec<u8>> = trainers_removed.into_iter().collect();

    //total_score_all sums EVERY sol submitter (matching the stats `score()` used by
    //pflops); leaders excludes slashed (removed) trainers.
    let mut leaders: Vec<(Vec<u8>, i128)> = Vec::new();
    let mut total_score_all: i128 = 0;
    let mut cursor: Vec<u8> = Vec::new();
    while let Some((pk, val)) = kv_get_next(env, b"bic:epoch:solutions_count:", &cursor) {
        let count = std::str::from_utf8(&val).ok().and_then(|s| s.parse::<i128>().ok()).unwrap_or_else(|| panic_any("invalid_solutions_count"));
        total_score_all = total_score_all.checked_add(count).unwrap_or_else(|| panic_any("invalid_solutions_count"));
        if !trainers_removed_map.contains(&pk) {
            leaders.push((pk.clone(), count));
        }
        cursor = pk;
    }
    // sort descending; highest sol count first; tiebreak on PK
    leaders.sort_unstable_by(|(ka, ca), (kb, cb)| match cb.cmp(ca) {
        std::cmp::Ordering::Equal => kb.cmp(ka),
        other => other,
    });

    //every sol-submitting solver in the set is eligible — no cap
    let solvers: Vec<(Vec<u8>, i128)> =
        leaders.iter().cloned().filter(|(pk, _)| trainers_map.contains(pk)).collect();
    let total_sols: i128 = solvers.iter().map(|(_, count)| count).sum();

    //--- participation (pflops) ---
    //at pflops >= SOLVER_PARTICIPATION_TARGET (100 PFLOPS) full emission pays; below that
    //only pflops% pays and the shortfall accrues, so a low-participation (bear) period
    //can't take the lion's share of easy emissions.
    let height_in_epoch = (env.caller_env.entry_height % 100_000) as i128;
    let pflops = net_pflops(env, total_score_all, height_in_epoch);
    let participation = pflops.clamp(SOLVER_PARTICIPATION_FLOOR, SOLVER_PARTICIPATION_TARGET);

    let mut report = consensus::bic::epoch_report::Report::new();
    let pool = consensus::bic::vesting::pool(env, consensus::bic::vesting::UPOW_POOL_KEY);
    let (scheduled, from_pool) = consensus::bic::vesting::scheduled_upow(epoch_cur.saturating_sub(consensus::bic::vesting::START_EPOCH));
    let scheduled = if from_pool { scheduled.min(pool) } else { scheduled };
    let budget = scheduled.checked_mul(participation).unwrap_or_else(|| panic_any("emission_overflow")) / SOLVER_PARTICIPATION_TARGET;
    let paid = distribute_emissions_to_trainers(env, &solvers, budget, total_sols, &mut report);
    let new_pool = if from_pool { pool - paid } else { pool + scheduled - paid };
    kv_put(env, consensus::bic::vesting::UPOW_POOL_KEY, new_pool.to_string().as_bytes());
    report.add(consensus::bic::vesting::UPOW_POOL_KEY, "upow_pool", new_pool - pool);
    let vault_stakes = consensus::bic::lockup_vault::close_matured_and_sum_stakes(env, epoch_next);
    if !env.readonly {
        report.write(epoch_cur);
    }

    //--- validators for next epoch: >=1m vault validators + top 33 solvers ---
    let new_validators = build_and_shuffle_new_validators(env, &leaders, &vault_stakes);
    let new_validators = consensus::validator_set::ValidatorSet::new(new_validators).encode();
    let height_next = format!("{:012}", env.caller_env.entry_height.saturating_add(1)).into_bytes();
    let _ = kv_put(env, &bcat(&[b"bic:epoch:validators:height:", &height_next]), &new_validators);

    update_difficulty_and_log_sols(env, epoch_cur, epoch_next, total_sols);
    clear_epoch_data(env);

    if consensus::bic::protocol::forkheight(env) > 0 && epoch_next == consensus::bic::vesting::fork_epoch(env) {
        consensus::bic::vesting::execute_fork(env);
    }
}

fn net_pflops(env: &mut ApplyEnv, total_sols: i128, height_in_epoch: i128) -> i128 {
    const OPS: i128 = 16 * 16 * 50_240 * 2; //25_722_880 (MACs x2, per pflops)

    let diff_bits = kv_get(env, b"bic:epoch:diff_bits")
        .and_then(|v| std::str::from_utf8(&v).ok().and_then(|s| s.parse::<u32>().ok()))
        .unwrap_or(24);
    let diff_multiplier: i128 = if diff_bits >= 127 { i128::MAX } else { 1i128 << diff_bits };

    let total_calcs = total_sols.checked_mul(diff_multiplier).unwrap_or(i128::MAX);
    let numer = total_calcs.checked_mul(OPS).unwrap_or(i128::MAX);
    let denom = (height_in_epoch + 2).checked_mul(500_000_000_000_000).unwrap_or_else(|| panic_any("pflops_denom_overflow"));
    numer / denom
}

//distributes `total_emission` to solvers pro rata by sol count (paid in full);
//returns the total actually paid, which the caller uses for tax accounting.
fn distribute_emissions_to_trainers(
    env: &mut ApplyEnv,
    trainers_to_recv: &Vec<(Vec<u8>, i128)>,
    total_emission: i128,
    total_sols: i128,
    report: &mut consensus::bic::epoch_report::Report,
) -> i128 {
    if total_sols == 0 {
        return 0;
    }

    let mut paid: i128 = 0;
    for (trainer, trainer_sols) in trainers_to_recv {
        let coins = trainer_sols
            .checked_mul(total_emission)
            .unwrap_or_else(|| panic_any("emission_overflow"))
            / total_sols;

        let emission_address = kv_get(env, &bcat(&[b"account:", trainer, b":attribute:emission_address"]));
        let credited = emission_address.unwrap_or_else(|| trainer.clone());
        let balance_key = bcat(&[b"account:", &credited, b":balance:AMA"]);

        let _ = kv_increment(env, &balance_key, coins);
        report.add(&credited, "emission", coins);
        paid = paid.checked_add(coins).unwrap_or_else(|| panic_any("emission_overflow"));
    }
    paid
}

//number of top solvers admitted to the validator set
const SOLVER_VALIDATOR_SLOTS: usize = 33;

//validator set: every >=1m-stake vault validator + top 33 solvers,
//deduped, no fixed size cap.
fn build_and_shuffle_new_validators(env: &mut ApplyEnv, leaders: &Vec<(Vec<u8>, i128)>, vault_stakes: &BTreeMap<Vec<u8>, i128>) -> Vec<Vec<u8>> {
    let mut new_validators: Vec<Vec<u8>> = Vec::new();

    //vault-backed validators with at least VALIDATOR_MIN_STAKE (1m AMA amount+accrued)
    for (validator, stake) in vault_stakes {
        if *stake >= consensus::bic::lockup_vault::VALIDATOR_MIN_STAKE && has_pop(env, validator) {
            new_validators.push(validator.clone());
        }
    }

    //top SOLVER_VALIDATOR_SLOTS solvers (leaders are pre-sorted by sol count desc,
    //so a low-sol solver only enters if fewer than 33 out-sol it)
    let mut top_solvers: Vec<Vec<u8>> = Vec::new();
    for (pk, _) in leaders {
        if top_solvers.len() == SOLVER_VALIDATOR_SLOTS {
            break;
        }
        if has_pop(env, pk) {
            top_solvers.push(pk.clone());
        }
    }
    new_validators.extend(top_solvers);

    //a vault validator may also be a top solver; keep first occurrence
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    new_validators.retain(|pk| seen.insert(pk.clone()));

    shuffle_validators(env, &mut new_validators);
    new_validators
}

fn shuffle_validators(env: &ApplyEnv, validators: &mut Vec<Vec<u8>>) {
    let seed_bytes = &env.caller_env.seed;
    let seed_array: [u8; 32] = seed_bytes.get(..32).and_then(|s| s.try_into().ok()).unwrap_or([0u8; 32]);
    let mut rng = crate::consensus::bic::exsss::Exsss::from_seed(&seed_array);
    rng.shuffle(validators);
}

fn update_difficulty_and_log_sols(env: &mut ApplyEnv, epoch_cur: u64, epoch_next: u64, total_sols: i128) {
    use crate::consensus::consensus_kv::kv_put;
    let old_diff_bits = kv_get(env, b"bic:epoch:diff_bits").unwrap();
    let old_diff_bits = std::str::from_utf8(&old_diff_bits).ok().and_then(|s| s.parse::<u32>().ok()).unwrap_or_else(|| panic_any("invalid_diff_bits"));

    let target = crate::consensus::bic::sol_difficulty::TARGET_SOLS_EPOCH;
    let next_diff_bits = crate::consensus::bic::sol_difficulty::next(old_diff_bits, total_sols as u64, target);
    let _ = kv_put(env, b"bic:epoch:diff_bits", next_diff_bits.to_string().as_bytes());
    let _ = kv_put(env, format!("bic:epoch:diff_bits:{}", epoch_next).as_bytes(), next_diff_bits.to_string().as_bytes());
    let _ = kv_put(env, format!("bic:epoch:total_sols:{}", epoch_cur).as_bytes(), total_sols.to_string().as_bytes());
}

fn clear_epoch_data(env: &mut ApplyEnv) {
    let mut cursor: Vec<u8> = Vec::new();

    let prefix = b"bic:epoch:solbloom:";
    while let Some((next_key_wo_prefix, _val)) = kv_get_next(env, prefix, &cursor) {
        let mut key = Vec::with_capacity(prefix.len() + next_key_wo_prefix.len());
        key.extend_from_slice(prefix);
        key.extend_from_slice(&next_key_wo_prefix);

        kv_delete(env, &key);
        cursor = next_key_wo_prefix;
    }

    let prefix = b"bic:epoch:solutions_count:";
    cursor = Vec::new();
    while let Some((next_key_wo_prefix, _val)) = kv_get_next(env, prefix, &cursor) {
        let mut key = Vec::with_capacity(prefix.len() + next_key_wo_prefix.len());
        key.extend_from_slice(prefix);
        key.extend_from_slice(&next_key_wo_prefix);

        kv_delete(env, &key);
        cursor = next_key_wo_prefix;
    }
}
