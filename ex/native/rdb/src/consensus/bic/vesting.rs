use crate::consensus::bic::{epoch, lockup_vault};
use crate::consensus::consensus_apply::ApplyEnv;
use crate::consensus::consensus_kv::kv_get;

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
