use crate::bcat;
use crate::consensus::bic::{coin, epoch, lockup_vault, protocol};
use crate::consensus::consensus_apply::ApplyEnv;
use crate::consensus::consensus_kv::{kv_delete, kv_exists, kv_get, kv_get_next, kv_increment, kv_put};
use std::collections::{HashMap, HashSet};
use std::panic::panic_any;

const AMA: i128 = 1_000_000_000;

pub const MAX_SUPPLY: i128 = 1_000_000_000 * AMA;
pub const HISTORICAL_UPOW: i128 = 121_889_760 * AMA;
pub const FUTURE_UPOW: i128 = 78_110_240 * AMA;
pub const STAKING: i128 = 80_000_000 * AMA;
pub const LIQUID_FLOOR: i128 = AMA;
pub const UNTOUCHED_BELOW: i128 = AMA;
pub const SWEEP_BELOW: i128 = 110_000_000;

pub const UNLOCK_EPOCH: u64 = 1665;
pub const HISTORICAL_UPOW_VEST_MONTHS: u64 = 48;


pub const UPOW_POOL_KEY: &[u8] = b"bic:epoch:upow_pool";
pub const STAKING_POOL_KEY: &[u8] = b"bic:epoch:staking_pool";

pub struct Allocation {
    pub pk: Vec<u8>,
    pub amount: i128,
    pub liquid_pct: i128,
    pub cliff_epoch: u64,
    pub vest_months: u64,
}

pub fn fork_allocations() -> Vec<Allocation> {
    include_str!("fork_allocations.txt")
        .lines()
        .map(|line| {
            let f: Vec<&str> = line.split(' ').collect();
            if f.len() != 5 {
                panic_any("invalid_allocation_line")
            }
            let num = |s: &str| s.parse::<u64>().unwrap_or_else(|_| panic_any("invalid_allocation_number"));
            Allocation {
                pk: bs58::decode(f[0]).into_vec().unwrap_or_else(|_| panic_any("invalid_allocation_address")),
                amount: num(f[1]) as i128,
                liquid_pct: num(f[2]) as i128,
                cliff_epoch: num(f[3]),
                vest_months: num(f[4]),
            }
        })
        .collect()
}

pub const UPOW_SCHEDULE: [i128; 95] = [
    476475, 537536, 597250, 655637, 712720, 768520, 823057, 876352, 928426, 979297, 1028986, 1077512, 1124894, 1171151, 1216301, 1203413, 1190661,
    1178045, 1165562, 1153211, 1140992, 1128901, 1116939, 1105104, 1093394, 1081808, 1070345, 1059003, 1047782, 1036679, 1025694, 1014826, 1004073,
    993433, 982906, 972491, 962187, 951991, 941904, 931923, 922048, 912278, 902611, 893047, 883584, 874221, 864958, 855792, 846724, 837752, 828875,
    820092, 811402, 802804, 794298, 785881, 777554, 769315, 761163, 753097, 745117, 737222, 729410, 721681, 714034, 706468, 698982, 691575, 684247,
    676997, 669823, 662726, 655703, 648755, 641881, 635079, 628350, 621692, 615104, 608586, 602138, 595757, 589444, 583199, 577019, 570905, 564855,
    558870, 552948, 547089, 541292, 535556, 529881, 524266, 518712,
];

pub fn fork_epoch(env: &ApplyEnv) -> u64 {
    protocol::forkheight(env) / epoch::EPOCH_INTERVAL as u64
}

pub fn unlock_epoch(env: &ApplyEnv) -> u64 {
    if env.testnet { fork_epoch(env) + 1 } else { UNLOCK_EPOCH }
}

pub fn active(env: &ApplyEnv, epoch: u64) -> bool {
    protocol::forkheight(env) > 0 && epoch >= fork_epoch(env)
}

fn month_start(month: u64) -> u64 {
    lockup_vault::months_to_epochs(month)
}

pub fn month_of(offset: u64) -> (u64, u64, u64) {
    let mut month = offset.saturating_mul(epoch::EPOCH_INTERVAL as u64) / (lockup_vault::BLOCKS_PER_DAY * lockup_vault::DAYS_PER_MONTH);
    while month > 0 && month_start(month) > offset {
        month -= 1;
    }
    while month_start(month + 1) <= offset {
        month += 1;
    }
    let start = month_start(month);
    (month, start, month_start(month + 1) - start)
}

fn epoch_share(month_amount: i128, index: u64, epochs: u64) -> i128 {
    let total = month_amount * AMA;
    let base = total / epochs as i128;
    if index + 1 == epochs { total - base * (epochs as i128 - 1) } else { base }
}

pub fn scheduled_upow(offset: u64) -> (i128, bool) {
    let (month, start, epochs) = month_of(offset);
    let index = offset - start;
    match UPOW_SCHEDULE.get(month as usize) {
        Some(amount) => (epoch_share(*amount, index, epochs), false),
        None => (epoch_share(UPOW_SCHEDULE[UPOW_SCHEDULE.len() - 2], index, epochs), true),
    }
}

pub fn scheduled_total(offset_end: u64) -> i128 {
    let (month, start, _) = month_of(offset_end);
    let whole: i128 = UPOW_SCHEDULE.iter().take(month as usize).sum::<i128>() * AMA;
    let partial: i128 = (start..offset_end).map(|o| scheduled_upow(o)).filter(|(_, from_pool)| !from_pool).map(|(a, _)| a).sum();
    (whole + partial).min(FUTURE_UPOW)
}

pub fn reported_emission(epoch: u64, testnet: bool) -> i128 {
    let fork = protocol::forkheight_for(testnet) / epoch::EPOCH_INTERVAL as u64;
    if protocol::forkheight_for(testnet) > 0 && epoch >= fork { scheduled_upow(epoch - fork).0 } else { epoch::epoch_emission_active(epoch) }
}

pub fn reported_issuance(epoch: u64, testnet: bool) -> i128 {
    let fork = protocol::forkheight_for(testnet) / epoch::EPOCH_INTERVAL as u64;
    if protocol::forkheight_for(testnet) > 0 && epoch >= fork {
        MAX_SUPPLY - FUTURE_UPOW - STAKING + scheduled_total(epoch - fork)
    } else {
        epoch::circulating_without_burn(epoch)
    }
}

pub fn pool(env: &mut ApplyEnv, key: &[u8]) -> i128 {
    kv_get(env, key).and_then(|v| std::str::from_utf8(&v).ok().and_then(|s| s.parse::<i128>().ok())).unwrap_or(0)
}

fn ama_balances(env: &mut ApplyEnv) -> Vec<(Vec<u8>, i128)> {
    let mut out = Vec::new();
    let mut cursor: Vec<u8> = Vec::new();
    while let Some((suffix, _)) = kv_get_next(env, b"account:", &cursor) {
        if suffix.len() < 48 {
            cursor = bcat(&[&suffix, &[0xff]]);
            continue;
        }
        let owner = suffix[..48].to_vec();
        cursor = bcat(&[&owner, &[0xff]]);
        let balance = coin::balance(env, &owner, b"AMA");
        if balance != 0 {
            out.push((owner, balance));
        }
    }
    out
}

fn parse_amount(field: &[u8]) -> i128 {
    std::str::from_utf8(field).ok().and_then(|s| s.parse::<i128>().ok()).unwrap_or_else(|| panic_any("invalid_lock_data"))
}

fn lockup_ama(env: &mut ApplyEnv) -> i128 {
    let mut total = 0i128;
    let mut cursor: Vec<u8> = Vec::new();
    while let Some((suffix, value)) = kv_get_next(env, b"bic:lockup:vault:", &cursor) {
        cursor = suffix;
        let parts: Vec<&[u8]> = value.split(|b| *b == b'-').collect();
        total += match parts.as_slice() {
            [_, amount, b"AMA"] => parse_amount(amount),
            [_, _, _] => 0,
            _ => panic_any("invalid_lock_data"),
        };
    }
    total
}

pub fn execute_fork(env: &mut ApplyEnv) {
    let kept: HashSet<Vec<u8>> = lockup_vault::vault_owners(env).into_iter().collect();

    let allocations: HashMap<Vec<u8>, Allocation> = fork_allocations().into_iter().filter(|a| !kept.contains(&a.pk)).map(|a| (a.pk.clone(), a)).collect();

    let balances = ama_balances(env);
    let all_before: i128 = balances.iter().map(|(_, b)| b).sum();
    let (mut miners, mut allocated, mut extras, mut swept) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for (pk, balance) in balances {
        if balance <= 0 || kept.contains(&pk) {
            continue;
        }
        let snapshotted = kv_exists(env, &bcat(&[epoch::BALANCE_SNAPSHOT_PREFIX, &pk]));
        if snapshotted && balance <= UNTOUCHED_BELOW {
            continue;
        }
        if let Some(a) = allocations.get(&pk) {
            if balance - a.amount >= UNTOUCHED_BELOW {
                extras.push((pk.clone(), balance - a.amount));
            }
            allocated.push((pk, balance.min(a.amount)));
        } else if !snapshotted && balance < SWEEP_BELOW {
            swept.push((pk, balance));
        } else {
            miners.push((pk, balance, snapshotted));
        }
    }
    let base: i128 = miners.iter().map(|(_, b, _)| b).chain(extras.iter().map(|(_, b)| b)).sum();
    let swept_total: i128 = swept.iter().map(|(_, b)| b).sum();
    for (owner, balance) in &swept {
        kv_increment(env, &bcat(&[b"account:", owner, b":balance:AMA"]), -balance);
    }
    let target = (HISTORICAL_UPOW - coin::balance_burnt(env, b"AMA")).clamp(0, base);

    let vaulted: i128 = lockup_vault::total_vaulted(env);
    let unlock = unlock_epoch(env);
    let vest_end = unlock + lockup_vault::months_to_epochs(HISTORICAL_UPOW_VEST_MONTHS);
    let (mut liquid_total, mut locked_total) = (0i128, 0i128);
    for (owner, balance, floor) in &miners {
        let new = balance.checked_mul(target).unwrap_or_else(|| panic_any("fork_overflow")) / base;
        let liquid = if *floor { new.min(LIQUID_FLOOR) } else { 0 };
        let locked = new - liquid;
        kv_increment(env, &bcat(&[b"account:", owner, b":balance:AMA"]), liquid - balance);
        if locked > 0 {
            lockup_vault::add_vesting(env, owner, locked, unlock, vest_end);
        }
        liquid_total += liquid;
        locked_total += locked;
    }
    for (owner, rest) in &extras {
        let new = rest.checked_mul(target).unwrap_or_else(|| panic_any("fork_overflow")) / base;
        kv_increment(env, &bcat(&[b"account:", owner, b":balance:AMA"]), -rest);
        lockup_vault::add_vesting(env, owner, new, unlock, vest_end);
        locked_total += new;
    }

    for (owner, held) in &allocated {
        let a = &allocations[owner];
        let cliff = if env.testnet { fork_epoch(env) + 1 } else { a.cliff_epoch };
        let locked = held - held * a.liquid_pct / 100;
        kv_increment(env, &bcat(&[b"account:", owner, b":balance:AMA"]), -locked);
        lockup_vault::add_vesting(env, owner, locked, cliff, cliff + lockup_vault::months_to_epochs(a.vest_months));
    }

    let lockups = lockup_ama(env);
    let issued = all_before - base - swept_total + liquid_total + locked_total + vaulted + lockups;
    let treasury = MAX_SUPPLY - issued - FUTURE_UPOW - STAKING;
    if treasury < 0 {
        panic_any("supply_exceeds_max")
    }
    lockup_vault::add_vesting(env, epoch::TREASURY_DONATION_ADDRESS, treasury, unlock, unlock);

    kv_delete(env, epoch::VAULT_ACCRUED_POOL_KEY);
    kv_delete(env, epoch::SOLVER_ACCRUED_POOL_KEY);
    kv_put(env, UPOW_POOL_KEY, b"0");
    kv_put(env, STAKING_POOL_KEY, STAKING.to_string().as_bytes());

    let mut cursor: Vec<u8> = Vec::new();
    while let Some((suffix, _)) = kv_get_next(env, epoch::BALANCE_SNAPSHOT_PREFIX, &cursor) {
        kv_delete(env, &bcat(&[epoch::BALANCE_SNAPSHOT_PREFIX, &suffix]));
        cursor = suffix;
    }
}
