use crate::bcat;
use crate::consensus::bic::{coin, epoch, lockup_vault, protocol};
use crate::consensus::consensus_apply::ApplyEnv;
use crate::consensus::consensus_kv::{kv_get, kv_increment};
use std::panic::panic_any;

const AMA: i128 = 1_000_000_000;

pub const MAX_SUPPLY: i128 = 1_000_000_000 * AMA;
pub const FUTURE_UPOW: i128 = 78_110_240 * AMA;
pub const STAKING: i128 = 80_000_000 * AMA;

pub const UPOW_POOL_KEY: &[u8] = b"bic:epoch:upow_pool";

pub const START_EPOCH: u64 = 937;

pub const UPOW_SCHEDULE: [i128; 95] = [
    476475, 537536, 597250, 655637, 712720, 768520, 823057, 876352, 928426, 979297, 1028986, 1077512, 1124894, 1171151, 1216301, 1203413, 1190661,
    1178045, 1165562, 1153211, 1140992, 1128901, 1116939, 1105104, 1093394, 1081808, 1070345, 1059003, 1047782, 1036679, 1025694, 1014826, 1004073,
    993433, 982906, 972491, 962187, 951991, 941904, 931923, 922048, 912278, 902611, 893047, 883584, 874221, 864958, 855792, 846724, 837752, 828875,
    820092, 811402, 802804, 794298, 785881, 777554, 769315, 761163, 753097, 745117, 737222, 729410, 721681, 714034, 706468, 698982, 691575, 684247,
    676997, 669823, 662726, 655703, 648755, 641881, 635079, 628350, 621692, 615104, 608586, 602138, 595757, 589444, 583199, 577019, 570905, 564855,
    558870, 552948, 547089, 541292, 535556, 529881, 524266, 518712,
];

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

pub fn reported_emission(epoch: u64) -> i128 {
    scheduled_upow(epoch.saturating_sub(START_EPOCH)).0
}

pub fn reported_issuance(epoch: u64) -> i128 {
    MAX_SUPPLY - FUTURE_UPOW - STAKING + scheduled_total(epoch.saturating_sub(START_EPOCH))
}

pub fn pool(env: &mut ApplyEnv, key: &[u8]) -> i128 {
    kv_get(env, key).and_then(|v| std::str::from_utf8(&v).ok().and_then(|s| s.parse::<i128>().ok())).unwrap_or(0)
}

pub const TREASURY_LOCK: i128 = 162_723_109_374_848_037;
pub const TREASURY_VAULT_TOPUP: i128 = 2_876_890_625_151_963;
pub const TREASURY_VAULT_CLIFF_EPOCH: u64 = 1665;
pub const TREASURY_LOCK_VAULT: i128 = 1_000_000 * AMA;
pub const TREASURY_LOCK_START_EPOCH: u64 = 1042;
pub const TREASURY_LOCK_END_EPOCH: u64 = 1042 + 3111;

pub const TGE_EPOCH: u64 = 1042;
pub const TGE_CLIFF_LOCKS: [i128; 4] = [14_400_000 * AMA, 5_000_000 * AMA, 2_872_301_960_000_000, 2_000_000 * AMA];
pub const OPERATIONS: &str = "6969GaCysicYUFd6JQhxG1QPwRvXdTGtWVCCAEgM6Kq1jcSMX7RySrSFU9WRHWbJyE";
pub const OPERATIONS_LIQUID: i128 = AMA;

pub const FNF_BUYER: &str = "6XW9wFgkjKfVWN9Mx3vo828SYmEe5LiGv7BuKYbGDAXuA8a2VLx2Leo3AoVpnXkXWD";
pub const FNF_BUYER_ALLOCATION: i128 = 3_372_238_260_000_000;
pub const FNF_BUYER_SCALED: i128 = 1_413_307_097_934_121;
pub const INVESTOR_VEST_END_EPOCH: u64 = 2910;
pub const MINER_VEST_END_EPOCH: u64 = 4154;

pub fn fork_epoch(env: &ApplyEnv) -> u64 {
    protocol::forkheight(env) / epoch::EPOCH_INTERVAL as u64
}

pub fn execute_fork(env: &mut ApplyEnv) {
    let tdon = epoch::TREASURY_DONATION_ADDRESS.as_slice();
    let liquid = TREASURY_LOCK.min(coin::balance(env, tdon, b"AMA")).max(0);
    kv_increment(env, &bcat(&[b"account:", tdon, b":balance:AMA"]), -liquid);
    let total = liquid + lockup_vault::take_from_vesting_vault(env, tdon, TREASURY_VAULT_CLIFF_EPOCH, TREASURY_VAULT_CLIFF_EPOCH, TREASURY_VAULT_TOPUP);
    let vaults = if total > 0 { (total / TREASURY_LOCK_VAULT).max(1) } else { 0 };
    for i in 0..vaults {
        let amount = if i + 1 == vaults { total - TREASURY_LOCK_VAULT * (vaults - 1) } else { TREASURY_LOCK_VAULT };
        lockup_vault::insert_vesting(env, tdon, amount, TREASURY_LOCK_START_EPOCH, TREASURY_LOCK_END_EPOCH);
    }

    let operations = bs58::decode(OPERATIONS).into_vec().unwrap_or_else(|_| panic_any("invalid_operations"));
    let remainder = (coin::balance(env, &operations, b"AMA") - TGE_CLIFF_LOCKS.iter().sum::<i128>() - OPERATIONS_LIQUID).max(0);
    for amount in TGE_CLIFF_LOCKS.into_iter().chain([remainder]) {
        let locked = amount.min(coin::balance(env, &operations, b"AMA") - OPERATIONS_LIQUID).max(0);
        if locked > 0 {
            kv_increment(env, &bcat(&[b"account:", &operations, b":balance:AMA"]), -locked);
            lockup_vault::insert_vesting(env, &operations, locked, TGE_EPOCH, TGE_EPOCH);
        }
    }

    let buyer = bs58::decode(FNF_BUYER).into_vec().unwrap_or_else(|_| panic_any("invalid_fnf_buyer"));
    let scaled = lockup_vault::take_from_vesting_vault(env, &buyer, TREASURY_VAULT_CLIFF_EPOCH, MINER_VEST_END_EPOCH, FNF_BUYER_SCALED);
    if scaled > 0 {
        let topup = lockup_vault::take_from_vesting_vault(env, tdon, TREASURY_VAULT_CLIFF_EPOCH, TREASURY_VAULT_CLIFF_EPOCH, FNF_BUYER_ALLOCATION - scaled);
        lockup_vault::insert_vesting(env, &buyer, scaled + topup, TREASURY_VAULT_CLIFF_EPOCH, INVESTOR_VEST_END_EPOCH);
    }
}
