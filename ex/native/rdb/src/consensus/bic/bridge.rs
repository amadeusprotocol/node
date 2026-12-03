//! Bridge: send coins to remote chains and receive from them, settled by proofs only.
//!
//! - Routes are constants here (add/remove = commit + fork); ADMIN can pause/unpause one.
//! - send: takes the coin, burns the fee, locks (native coin) or burns (wrapped) the rest
//!   and writes `bic:bridge:order:<nonce>`, which the remote contract proves.
//!   The fee is charged only here, on Amadeus: orders from remote chains carry none.
//! - update: advances a remote light client (BSC: Parlia fast finality) and stores the
//!   state root of each finalized block.
//! - receive: proves the remote contract's `orders[nonce] == keccak(order)` against a
//!   stored root, then releases (native) or mints (wrapped) on Amadeus. Once per nonce.
//!   Anyone may deliver: the caller gets the order's gas_drop_fee and pays its gas_drop
//!   (AMA) to the recipient, unless the caller is the recipient (consensus/bridge/order.rs).

use crate::bcat;
use crate::consensus::bic::{coin, protocol};
use crate::consensus::bridge::bsc::{finality, header, keccak256, mpt};
use crate::consensus::bridge::{arb, eth, polygon};
use crate::consensus::bridge::order::{chain_name, Order};
use crate::consensus::consensus_apply::ApplyEnv;
use crate::consensus::consensus_kv::{exec_budget_decr, kv_delete, kv_exists, kv_get, kv_increment, kv_put};
use std::panic::panic_any;

/// holds locked native coins; not a valid BLS key, so nobody can sign for it
pub const ESCROW: [u8; 48] = {
    let mut a = [0u8; 48];
    a[47] = 1;
    a
};
/// may pause/unpause routes, nothing else. set before the bridge fork
pub const ADMIN: [u8; 48] = [0u8; 48];
/// the fee on sends from Amadeus, burned: parts per million, ADMIN sets it (set_fee) up to MAX_FEE_PPM
pub const DEFAULT_FEE_PPM: u128 = 0;
pub const MAX_FEE_PPM: u128 = 10_000;
const KEY_FEE_PPM: &[u8] = b"bic:bridge:fee_ppm";

/// subgroup check of one vote key in a caller-supplied signing header
pub const COST_VOTE_KEY_CHECK: i128 = 20_000;
/// parsing and hashing one header (a tx may spend at most protocol::TX_EXEC_LOCK)
pub const COST_HEADER: i128 = 2_000;
/// headers in one source ancestry
pub const BSC_MAX_ANCESTRY: usize = 256;
/// recovering one header's seal: ~30 headers fit one tx, so a seal spans several
pub const COST_SEAL_RECOVER: i128 = 50_000;
const BSC_CHAIN_ID: u64 = 56;
const BSC_TESTNET_CHAIN_ID: u64 = 97;
/// a stored set vouches for votes on blocks from its epoch block to this many blocks past it.
/// Bounds only how far one catch-up jumps: stepping one epoch past the stored set always fits,
/// so no amount of time without updates stalls the light client. Votes Amadeus takes while it
/// is current then stay inside BSC's slashing window (SlashIndicator 0x…1001 felonySlashScope
/// 192_000, ~1 day at 0.45 s; a governance value, recheck before mainnet)
pub const BSC_TRUST_PERIOD_BLOCKS: u64 = 128_000;
pub const COST_PROOF_NODE: i128 = 5_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// coin lives on Amadeus: locked in ESCROW on send, released on receive
    Native,
    /// coin lives on the remote chain: burned on send, minted on receive
    Wrapped,
}

pub struct Route {
    pub id: &'static [u8],
    /// true: Amadeus -> remote
    pub outbound: bool,
    pub remote_chain: &'static [u8],
    pub local_coin: &'static [u8],
    pub remote_coin: &'static [u8],
    pub kind: Kind,
}

pub struct Remote {
    pub name: &'static [u8],
    pub address_len: usize,
    /// bridge contract whose `mapping(uint64 => bytes32) orders` we prove
    pub contract: [u8; 20],
    pub orders_slot: u64,
}


//TODO before the mainnet bridge fork: deployed BSC bridge, wAMA and the trust epoch header
pub const BSC: Remote = Remote { name: b"bsc", address_len: 20, contract: [0u8; 20], orders_slot: 0 };
const BSC_WAMA: [u8; 20] = [0u8; 20];
pub const BSC_TRUST_EPOCH_HEADER: &[u8] = &[];
pub const ROUTES: &[Route] = &[
    Route { id: b"ama-to-bsc", outbound: true, remote_chain: b"bsc", local_coin: b"AMA", remote_coin: &BSC_WAMA, kind: Kind::Native },
    Route { id: b"bsc-to-ama", outbound: false, remote_chain: b"bsc", local_coin: b"AMA", remote_coin: &BSC_WAMA, kind: Kind::Native },
];

//BSC testnet (Chapel, chain id 97), contracts in bridge/evm
//AmaBridge 0x9A0b97147DE379D84c45D4E56649bEa6bD7A7B92
pub const BSC_TESTNET: Remote = Remote { name: b"bsc", address_len: 20, contract: [0x9a, 0x0b, 0x97, 0x14, 0x7d, 0xe3, 0x79, 0xd8, 0x4c, 0x45, 0xd4, 0xe5, 0x66, 0x49, 0xbe, 0xa6, 0xbd, 0x7a, 0x7b, 0x92], orders_slot: 0 };
//WAMA 0xA2B32A87E971E3deE4A895bc4de4f8f4D887Df44
pub const BSC_TESTNET_WAMA: [u8; 20] = [0xa2, 0xb3, 0x2a, 0x87, 0xe9, 0x71, 0xe3, 0xde, 0xe4, 0xa8, 0x95, 0xbc, 0x4d, 0xe4, 0xf8, 0xf4, 0xd8, 0x87, 0xdf, 0x44];
//finalized Chapel epoch header (bridge/relayer `init-trust`), re-baked before a deploy
const BSC_TESTNET_TRUST_EPOCH_HEADER: &[u8] = include_bytes!("bsc_testnet_trust_header.bin");
pub const ROUTES_TESTNET: &[Route] = &[
    Route { id: b"ama-to-bsc", outbound: true, remote_chain: b"bsc", local_coin: b"AMA", remote_coin: &BSC_TESTNET_WAMA, kind: Kind::Native },
    Route { id: b"bsc-to-ama", outbound: false, remote_chain: b"bsc", local_coin: b"AMA", remote_coin: &BSC_TESTNET_WAMA, kind: Kind::Native },
    Route { id: b"ama-to-base", outbound: true, remote_chain: b"base", local_coin: b"AMA", remote_coin: &BASE_TESTNET_WAMA, kind: Kind::Native },
    Route { id: b"ama-to-eth", outbound: true, remote_chain: b"eth", local_coin: b"AMA", remote_coin: &ETH_TESTNET_WAMA, kind: Kind::Native },
    Route { id: b"eth-to-ama", outbound: false, remote_chain: b"eth", local_coin: b"AMA", remote_coin: &ETH_TESTNET_WAMA, kind: Kind::Native },
    Route { id: b"ama-to-robinhood", outbound: true, remote_chain: b"robinhood", local_coin: b"AMA", remote_coin: &ROBINHOOD_TESTNET_WAMA, kind: Kind::Native },
    Route { id: b"robinhood-to-ama", outbound: false, remote_chain: b"robinhood", local_coin: b"AMA", remote_coin: &ROBINHOOD_TESTNET_WAMA, kind: Kind::Native },
    Route { id: b"ama-to-arbitrum", outbound: true, remote_chain: b"arbitrum", local_coin: b"AMA", remote_coin: &ARBITRUM_TESTNET_WAMA, kind: Kind::Native },
    Route { id: b"arbitrum-to-ama", outbound: false, remote_chain: b"arbitrum", local_coin: b"AMA", remote_coin: &ARBITRUM_TESTNET_WAMA, kind: Kind::Native },
    Route { id: b"ama-to-polygon", outbound: true, remote_chain: b"polygon", local_coin: b"AMA", remote_coin: &POLYGON_TESTNET_WAMA, kind: Kind::Native },
    Route { id: b"polygon-to-ama", outbound: false, remote_chain: b"polygon", local_coin: b"AMA", remote_coin: &POLYGON_TESTNET_WAMA, kind: Kind::Native },
];

//Base: Amadeus -> Base only, until Amadeus verifies Base (an Ethereum light client, as Base's state
//roots settle on Ethereum); orders from BSC reach Base through Amadeus
pub const BASE: Remote = Remote { name: b"base", address_len: 20, contract: [0u8; 20], orders_slot: 0 };
//Base testnet (Base Sepolia, chain id 84532), contracts in bridge/evm; sends from it stay paused
//AmaBridge 0x46D39a5C027d00EbdA7528812bD4a5110b6cDb6D
pub const BASE_TESTNET: Remote = Remote { name: b"base", address_len: 20, contract: [0x46, 0xd3, 0x9a, 0x5c, 0x02, 0x7d, 0x00, 0xeb, 0xda, 0x75, 0x28, 0x81, 0x2b, 0xd4, 0xa5, 0x11, 0x0b, 0x6c, 0xdb, 0x6d], orders_slot: 0 };
//WAMA 0x02D1E0dB4Df9F03e1E316746292173E7490173c7
pub const BASE_TESTNET_WAMA: [u8; 20] = [0x02, 0xd1, 0xe0, 0xdb, 0x4d, 0xf9, 0xf0, 0x3e, 0x1e, 0x31, 0x67, 0x46, 0x29, 0x21, 0x73, 0xe7, 0x49, 0x01, 0x73, 0xc7];

fn routes(env: &ApplyEnv) -> &'static [Route] {
    if env.testnet { ROUTES_TESTNET } else { ROUTES }
}

pub fn bsc(env: &ApplyEnv) -> &'static Remote {
    if env.testnet { &BSC_TESTNET } else { &BSC }
}

pub const ETH: Remote = Remote { name: b"eth", address_len: 20, contract: [0u8; 20], orders_slot: 0 };
pub const ROBINHOOD: Remote = Remote { name: b"robinhood", address_len: 20, contract: [0u8; 20], orders_slot: 0 };
pub const ARBITRUM: Remote = Remote { name: b"arbitrum", address_len: 20, contract: [0u8; 20], orders_slot: 0 };
pub const POLYGON: Remote = Remote { name: b"polygon", address_len: 20, contract: [0u8; 20], orders_slot: 0 };
//Ethereum Sepolia (chain id 11155111)
//AmaBridge 0x989D3047bB7C9f4cdE03F579C1dA82a2e1AD8A9e
pub const ETH_TESTNET: Remote = Remote { name: b"eth", address_len: 20, contract: [0x98, 0x9d, 0x30, 0x47, 0xbb, 0x7c, 0x9f, 0x4c, 0xde, 0x03, 0xf5, 0x79, 0xc1, 0xda, 0x82, 0xa2, 0xe1, 0xad, 0x8a, 0x9e], orders_slot: 0 };
//WAMA 0x70b2e7ca598101f0D1aDD4602085aCD4413ffA27
pub const ETH_TESTNET_WAMA: [u8; 20] = [0x70, 0xb2, 0xe7, 0xca, 0x59, 0x81, 0x01, 0xf0, 0xd1, 0xad, 0xd4, 0x60, 0x20, 0x85, 0xac, 0xd4, 0x41, 0x3f, 0xfa, 0x27];
//Robinhood Chain testnet (chain id 46630)
//AmaBridge 0xfD0a63B491662ddd37c86D68948E6793300C3E8e
pub const ROBINHOOD_TESTNET: Remote = Remote { name: b"robinhood", address_len: 20, contract: [0xfd, 0x0a, 0x63, 0xb4, 0x91, 0x66, 0x2d, 0xdd, 0x37, 0xc8, 0x6d, 0x68, 0x94, 0x8e, 0x67, 0x93, 0x30, 0x0c, 0x3e, 0x8e], orders_slot: 0 };
//WAMA 0x989D3047bB7C9f4cdE03F579C1dA82a2e1AD8A9e
pub const ROBINHOOD_TESTNET_WAMA: [u8; 20] = [0x98, 0x9d, 0x30, 0x47, 0xbb, 0x7c, 0x9f, 0x4c, 0xde, 0x03, 0xf5, 0x79, 0xc1, 0xda, 0x82, 0xa2, 0xe1, 0xad, 0x8a, 0x9e];

pub fn eth(env: &ApplyEnv) -> &'static Remote {
    if env.testnet { &ETH_TESTNET } else { &ETH }
}

/// an Arbitrum chain: its orders are proven as L2 -> L1 messages in the parent chain's Outbox
pub struct Arbitrum {
    pub parent: &'static [u8],
    pub outbox: [u8; 20],
}
//Outbox 0x8D180Caf588f3Da027BEf1F42a106Da93F90b166 on Sepolia
pub const ROBINHOOD_TESTNET_ARB: Arbitrum = Arbitrum { parent: b"eth", outbox: [0x8d, 0x18, 0x0c, 0xaf, 0x58, 0x8f, 0x3d, 0xa0, 0x27, 0xbe, 0xf1, 0xf4, 0x2a, 0x10, 0x6d, 0xa9, 0x3f, 0x90, 0xb1, 0x66] };

fn arbitrum_of(env: &ApplyEnv, chain: &[u8]) -> Option<&'static Arbitrum> {
    if !env.testnet { None }
    else if chain == network_name(env, b"robinhood") { Some(&ROBINHOOD_TESTNET_ARB) }
    else if chain == network_name(env, b"arbitrum") { Some(&ARBITRUM_TESTNET_ARB) }
    else { None }
}

fn arbitrum_config(env: &ApplyEnv, chain: &[u8]) -> &'static Arbitrum {
    arbitrum_of(env, chain).unwrap_or_else(|| panic_any("bridge_not_arbitrum"))
}

//Arbitrum Sepolia (chain id 421614)
//AmaBridge 0x9d9Af25190820fdbd18336C00959875AE9517817
pub const ARBITRUM_TESTNET: Remote = Remote { name: b"arbitrum", address_len: 20, contract: [0x9d, 0x9a, 0xf2, 0x51, 0x90, 0x82, 0x0f, 0xdb, 0xd1, 0x83, 0x36, 0xc0, 0x09, 0x59, 0x87, 0x5a, 0xe9, 0x51, 0x78, 0x17], orders_slot: 0 };
//WAMA 0xC15644e8885f9edB05F0D6eaBE1701C7d80D132B
pub const ARBITRUM_TESTNET_WAMA: [u8; 20] = [0xc1, 0x56, 0x44, 0xe8, 0x88, 0x5f, 0x9e, 0xdb, 0x05, 0xf0, 0xd6, 0xea, 0xbe, 0x17, 0x01, 0xc7, 0xd8, 0x0d, 0x13, 0x2b];
//Outbox 0x65f07C7D521164a4d5DaC6eB8Fac8DA067A3B78F on Sepolia
pub const ARBITRUM_TESTNET_ARB: Arbitrum = Arbitrum { parent: b"eth", outbox: [0x65, 0xf0, 0x7c, 0x7d, 0x52, 0x11, 0x64, 0xa4, 0xd5, 0xda, 0xc6, 0xeb, 0x8f, 0xac, 0x8d, 0xa0, 0x67, 0xa3, 0xb7, 0x8f] };

//Polygon Amoy (chain id 80002)
//AmaBridge 0x9d9Af25190820fdbd18336C00959875AE9517817
pub const POLYGON_TESTNET: Remote = Remote { name: b"polygon", address_len: 20, contract: [0x9d, 0x9a, 0xf2, 0x51, 0x90, 0x82, 0x0f, 0xdb, 0xd1, 0x83, 0x36, 0xc0, 0x09, 0x59, 0x87, 0x5a, 0xe9, 0x51, 0x78, 0x17], orders_slot: 0 };
//WAMA 0xC15644e8885f9edB05F0D6eaBE1701C7d80D132B
pub const POLYGON_TESTNET_WAMA: [u8; 20] = [0xc1, 0x56, 0x44, 0xe8, 0x88, 0x5f, 0x9e, 0xdb, 0x05, 0xf0, 0xd6, 0xea, 0xbe, 0x17, 0x01, 0xc7, 0xd8, 0x0d, 0x13, 0x2b];

/// a Polygon PoS chain: its blocks are proven by checkpoints in the parent chain's RootChain
pub struct PolygonPos {
    pub parent: &'static [u8],
    pub root_chain: [u8; 20],
}
//RootChain 0xbd07D7E1E93c8d4b2a261327F3C28a8EA7167209 on Sepolia
pub const POLYGON_TESTNET_POS: PolygonPos = PolygonPos { parent: b"eth", root_chain: [0xbd, 0x07, 0xd7, 0xe1, 0xe9, 0x3c, 0x8d, 0x4b, 0x2a, 0x26, 0x13, 0x27, 0xf3, 0xc2, 0x8a, 0x8e, 0xa7, 0x16, 0x72, 0x09] };

pub fn polygon(env: &ApplyEnv) -> &'static Remote {
    if env.testnet { &POLYGON_TESTNET } else { &POLYGON }
}

fn polygon_of(env: &ApplyEnv, chain: &[u8]) -> Option<&'static PolygonPos> {
    (env.testnet && chain == network_name(env, b"polygon")).then_some(&POLYGON_TESTNET_POS)
}

fn polygon_config(env: &ApplyEnv, chain: &[u8]) -> &'static PolygonPos {
    polygon_of(env, chain).unwrap_or_else(|| panic_any("bridge_not_polygon"))
}

pub fn arbitrum(env: &ApplyEnv) -> &'static Remote {
    if env.testnet { &ARBITRUM_TESTNET } else { &ARBITRUM }
}

pub fn robinhood(env: &ApplyEnv) -> &'static Remote {
    if env.testnet { &ROBINHOOD_TESTNET } else { &ROBINHOOD }
}

pub fn base(env: &ApplyEnv) -> &'static Remote {
    if env.testnet { &BASE_TESTNET } else { &BASE }
}

fn bsc_trust_epoch_header(env: &ApplyEnv) -> &'static [u8] {
    if env.testnet { BSC_TESTNET_TRUST_EPOCH_HEADER } else { BSC_TRUST_EPOCH_HEADER }
}

/// chain name on the wire: testnet networks carry a "-testnet" suffix
pub fn network_name(env: &ApplyEnv, chain: &[u8]) -> Vec<u8> {
    if env.testnet { bcat(&[chain, b"-testnet"]) } else { chain.to_vec() }
}

pub fn local_chain(env: &ApplyEnv) -> [u8; 32] {
    chain_name(&network_name(env, b"amadeus")).unwrap()
}

fn remote(env: &ApplyEnv, name: &[u8]) -> &'static Remote {
    [bsc(env), base(env), eth(env), robinhood(env), arbitrum(env), polygon(env)].into_iter().find(|r| network_name(env, r.name) == name).unwrap_or_else(|| panic_any("bridge_unknown_chain"))
}

fn route(env: &ApplyEnv, outbound: bool, remote_chain: &[u8], local_coin: &[u8], remote_coin: &[u8]) -> &'static Route {
    routes(env).iter()
        .find(|r| r.outbound == outbound && network_name(env, r.remote_chain) == remote_chain && r.local_coin == local_coin && r.remote_coin == remote_coin)
        .unwrap_or_else(|| panic_any("bridge_no_route"))
}

fn check_active(env: &ApplyEnv) {
    if env.caller_env.entry_height < protocol::bridge_forkheight(env) {
        panic_any("bridge_not_active")
    }
}

/// DEFAULT_FEE_PPM unless ADMIN set another
pub fn fee(env: &mut ApplyEnv, amount: u128) -> u128 {
    let ppm = kv_get(env, KEY_FEE_PPM).and_then(|v| std::str::from_utf8(&v).ok()?.parse::<u128>().ok()).unwrap_or(DEFAULT_FEE_PPM);
    amount * ppm / 1_000_000
}

/// call(op, ...args): the bridge's single entry point
///   send     src_coin, amount, dst_chain, dst_coin, recipient, refund_to, fill_deadline[, gas_drop, gas_drop_fee]
///   receive  src_chain, ...: an order, proven the way the source chain needs (storage proof at a
///            stored root, an Arbitrum Outbox message, or a Polygon checkpoint)
///   update   chain, ...: a step of the chain's light client (BSC finality, Ethereum sync committee)
///   seal     chain, candidate, headers: BSC set adoption by sealed headers
///   vote_key chain, height, vote_key, account_proof, storage_proof
///   pause    route_id, "true" | "false"      (ADMIN)
///   pause_all "true" | "false": every route, in and out (ADMIN)
///   set_fee  ppm                             (ADMIN)
pub fn call(env: &mut ApplyEnv, mut args: Vec<Vec<u8>>) {
    if args.is_empty() { panic_any("invalid_args") }
    let op = args.remove(0);
    let chain = args.first().cloned().unwrap_or_default();
    match op.as_slice() {
        b"send" => call_send(env, args),
        b"receive" if arbitrum_of(env, &chain).is_some() => call_receive_arb(env, args),
        b"receive" if polygon_of(env, &chain).is_some() => call_receive_polygon(env, args),
        b"receive" => call_receive(env, args),
        b"update" if chain == network_name(env, b"eth") && args.len() == 4 => call_eth_init(env, args),
        b"update" if chain == network_name(env, b"eth") => call_eth_update(env, args),
        b"update" => call_update(env, args),
        b"seal" => call_seal_update(env, args),
        b"vote_key" => call_vote_key(env, args),
        b"pause" => call_pause(env, args),
        b"pause_all" => call_pause_all(env, args),
        b"set_fee" => call_set_fee(env, args),
        _ => panic_any("bridge_invalid_op"),
    }
}

/// set_fee(ppm): ADMIN only, at most MAX_FEE_PPM; orders already made keep theirs
fn call_set_fee(env: &mut ApplyEnv, args: Vec<Vec<u8>>) {
    check_active(env);
    let [ppm] = <[Vec<u8>; 1]>::try_from(args).unwrap_or_else(|_| panic_any("invalid_args"));
    if env.caller_env.account_caller != ADMIN { panic_any("no_permissions") }
    let ppm = parse_u128(&ppm);
    if ppm > MAX_FEE_PPM { panic_any("bridge_fee_too_high") }
    kv_put(env, KEY_FEE_PPM, ppm.to_string().as_bytes());
}

fn key_paused(r: &Route) -> Vec<u8> { bcat(&[b"bic:bridge:paused:", r.id]) }
fn key_order(nonce: u64) -> Vec<u8> { bcat(&[b"bic:bridge:order:", format!("{:020}", nonce).as_bytes()]) }
/// per bridge contract: a redeployed remote contract starts its own nonces, no LAST_NONCE needed
fn key_received(chain: &[u8], contract: &[u8], nonce: u64) -> Vec<u8> {
    let hex: String = contract.iter().map(|b| format!("{:02x}", b)).collect();
    bcat(&[b"bic:bridge:received:", chain, b":", hex.as_bytes(), b":", format!("{:020}", nonce).as_bytes()])
}
fn key_root(chain: &[u8], height: u64) -> Vec<u8> { bcat(&[b"bic:bridge:", chain, b":root:", format!("{:020}", height).as_bytes()]) }
const KEY_NONCE: &[u8] = b"bic:bridge:nonce";
const KEY_BSC_SET: &[u8] = b"bic:bridge:bsc:set";
const KEY_BSC_NEXT: &[u8] = b"bic:bridge:bsc:next";
/// every vote key of a set adopted from a finalized epoch header: genuine BSC keys, registered
/// there with a proof of possession, so an aggregate over them cannot hide a rogue key
fn key_bsc_vote_key(k: &[u8; 48]) -> Vec<u8> { bcat(&[b"bic:bridge:bsc:vote_key:", k]) }
/// a seal in progress, by its epoch block's hash and who submits it: a fabricated header
/// someone appends only spoils their own candidate
fn key_bsc_seal(e_hash: &[u8; 32], caller: &[u8]) -> Vec<u8> { bcat(&[b"bic:bridge:bsc:seal:", e_hash, b":", caller]) }

/// BSC StakeHub: `mapping(bytes => address) voteToOperator` (slot 69), written only once the
/// owner proved possession of the key's BLS secret
const BSC_STAKE_HUB: [u8; 20] = { let mut a = [0u8; 20]; a[18] = 0x20; a[19] = 0x02; a };
const BSC_VOTE_TO_OPERATOR_SLOT: u64 = 69;

fn balance_key(addr: &[u8], symbol: &[u8]) -> Vec<u8> { bcat(&[b"account:", addr, b":balance:", symbol]) }

fn parse_u128(b: &[u8]) -> u128 {
    std::str::from_utf8(b).ok().and_then(|s| s.parse::<u128>().ok()).unwrap_or_else(|| panic_any("bridge_invalid_number"))
}
fn parse_u64(b: &[u8]) -> u64 {
    std::str::from_utf8(b).ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or_else(|| panic_any("bridge_invalid_number"))
}
fn to_i128(v: u128) -> i128 {
    i128::try_from(v).unwrap_or_else(|_| panic_any("bridge_amount_too_large"))
}

const KEY_PAUSED_ALL: &[u8] = b"bic:bridge:paused_all";

fn check_open(env: &mut ApplyEnv, r: &Route) {
    if kv_exists(env, KEY_PAUSED_ALL) || kv_exists(env, &key_paused(r)) {
        panic_any("bridge_route_paused")
    }
}

/// at most this much AMA outside Amadeus at once (in ESCROW): whatever goes wrong on a remote chain,
/// no more can be lost. Coins coming back to Amadeus free room; moving between remote chains
/// through Amadeus does not count (they never left the escrow)
pub const MAX_ESCROW: i128 = 10_000_000 * 1_000_000_000;

/// the part of ESCROW backing each chain's wAMA: coins leave a chain only out of its own backing,
/// so a chain whose verification failed could never take what backs another chain
fn key_backing(chain: &[u8]) -> Vec<u8> { bcat(&[b"bic:bridge:backing:", chain]) }
const KEY_BACKING_SINCE: &[u8] = b"bic:bridge:backing_since";

fn backing_add(env: &mut ApplyEnv, chain: &[u8], amount: i128) {
    kv_increment(env, &key_backing(chain), amount);
}

fn backing_take(env: &mut ApplyEnv, chain: &[u8], amount: i128) {
    if kv_get(env, &key_backing(chain)).and_then(|v| std::str::from_utf8(&v).ok()?.parse::<i128>().ok()).unwrap_or(0) < amount {
        panic_any("bridge_chain_backing_insufficient")
    }
    kv_increment(env, &key_backing(chain), -amount);
}

//escrow from before backing was kept per chain all backs BSC's wAMA, the only chain then
//(testnet). Runs first in send and receive, before either touches the escrow
fn backing_init(env: &mut ApplyEnv) {
    if kv_exists(env, KEY_BACKING_SINCE) { return }
    kv_put(env, KEY_BACKING_SINCE, b"");
    let escrow = coin::balance(env, &ESCROW, b"AMA");
    let bsc = network_name(env, b"bsc");
    if escrow > 0 { kv_increment(env, &key_backing(&bsc), escrow); }
}

/// send(src_coin, amount, dst_chain, dst_coin, recipient, refund_to, fill_deadline[, gas_drop, gas_drop_fee]).
/// gas_drop (remote native units) and gas_drop_fee (in dst_coin, out of the amount) ask a relay
/// to deliver and fund the recipient's gas; without them the recipient claims it
fn call_send(env: &mut ApplyEnv, mut args: Vec<Vec<u8>>) {
    check_active(env);
    backing_init(env);
    let (gas_drop, gas_drop_fee) = match args.len() {
        7 => (0, 0),
        9 => { let fee = args.pop().unwrap(); let drop = args.pop().unwrap(); (parse_u128(&drop), parse_u128(&fee)) }
        _ => panic_any("invalid_args"),
    };
    let [src_coin, amount, dst_chain, dst_coin, recipient, refund_to, fill_deadline] =
        <[Vec<u8>; 7]>::try_from(args).unwrap_or_else(|_| panic_any("invalid_args"));
    let amount = parse_u128(&amount);
    let fee_amount = fee(env, amount);
    if gas_drop_fee > amount - fee_amount { panic_any("bridge_gas_drop_fee_too_large") }
    let dst = chain_name(&dst_chain).unwrap_or_else(|| panic_any("bridge_invalid_chain"));
    let r = route(env, true, &dst_chain, &src_coin, &dst_coin);
    if amount == 0 { panic_any("invalid_amount") }
    if recipient.len() != remote(env, &dst_chain).address_len || recipient.iter().all(|b| *b == 0) || refund_to.len() > 48 { panic_any("bridge_invalid_address") }
    check_open(env, r);

    let caller = env.caller_env.account_caller.clone();
    let (amount_i, fee_i) = (to_i128(amount), to_i128(fee_amount));
    if amount_i > coin::balance(env, &caller, &src_coin) { panic_any("insufficient_funds") }
    if coin::paused(env, &src_coin) { panic_any("paused") }
    kv_increment(env, &balance_key(&caller, &src_coin), -amount_i);
    kv_increment(env, &balance_key(&coin::BURN_ADDRESS, &src_coin), fee_i);
    match r.kind {
        Kind::Native => {
            if kv_increment(env, &balance_key(&ESCROW, &src_coin), amount_i - fee_i) > MAX_ESCROW { panic_any("bridge_cap_reached") }
            backing_add(env, &dst_chain, amount_i - fee_i);
        }
        Kind::Wrapped => { kv_increment(env, &bcat(&[b"coin:", &src_coin, b":totalSupply"]), -(amount_i - fee_i)); }
    }

    let nonce = kv_increment(env, KEY_NONCE, 1) as u64;
    let order = Order {
        src_chain: local_chain(env),
        nonce,
        sender: caller.clone(),
        refund_to: if refund_to.is_empty() { caller } else { refund_to },
        src_coin,
        amount,
        dst_chain: dst,
        dst_coin,
        recipient,
        output_amount: amount - fee_amount - gas_drop_fee,
        fill_deadline: parse_u64(&fill_deadline),
        gas_drop,
        gas_drop_fee,
        ..Default::default()
    };
    kv_put(env, &key_order(nonce), &order.pack());
}

fn refs(p: &[Vec<u8>]) -> Vec<&[u8]> {
    p.iter().map(|n| n.as_slice()).collect()
}

fn proof_list(arg: &[u8]) -> Vec<Vec<u8>> {
    match vecpak::decode(arg) {
        Ok(vecpak::Term::List(items)) => items.into_iter().map(|t| match t {
            vecpak::Term::Binary(b) => b,
            _ => panic_any("bridge_invalid_proof"),
        }).collect(),
        _ => panic_any("bridge_invalid_proof"),
    }
}

/// receive(src_chain, height, order, account_proof, storage_proof); proofs are vecpak lists of nodes
fn call_receive(env: &mut ApplyEnv, args: Vec<Vec<u8>>) {
    let [src_chain, height, packed, account_proof, storage_proof] =
        <[Vec<u8>; 5]>::try_from(args).unwrap_or_else(|_| panic_any("invalid_args"));
    receive_order(env, &src_chain, &packed, |env, remote, order| {
        let root: [u8; 32] = kv_get(env, &key_root(&src_chain, parse_u64(&height)))
            .and_then(|v| v.try_into().ok())
            .unwrap_or_else(|| panic_any("bridge_unknown_root"));
        let (account_proof, storage_proof) = (proof_list(&account_proof), proof_list(&storage_proof));
        exec_budget_decr(env, COST_PROOF_NODE * (account_proof.len() + storage_proof.len()) as i128);
        let account = mpt::verify_account(&root, &remote.contract, &refs(&account_proof))
            .ok().flatten().unwrap_or_else(|| panic_any("bridge_invalid_account_proof"));
        let mut slot_preimage = [0u8; 64];
        slot_preimage[24..32].copy_from_slice(&order.nonce.to_be_bytes());
        slot_preimage[56..64].copy_from_slice(&remote.orders_slot.to_be_bytes());
        let word = mpt::verify_storage(&account.storage_root, &keccak256(&slot_preimage), &refs(&storage_proof))
            .unwrap_or_else(|_| panic_any("bridge_invalid_storage_proof"));
        if word != keccak256(&packed) { panic_any("bridge_order_not_found") }
    });
}

/// receive on an Arbitrum chain: (chain, l1_height, order, outbox_account_proof, roots_storage_proof, l2_block,
/// l1_block, timestamp, index, merkle_proof): the order's hash went out from the bridge as an
/// L2 -> L1 message (leaf `index` of the send tree, `merkle_proof` 32-byte siblings) under a send
/// root that the parent chain's Outbox holds at its stored root for l1_height
fn call_receive_arb(env: &mut ApplyEnv, args: Vec<Vec<u8>>) {
    let [src_chain, l1_height, packed, account_proof, storage_proof, l2_block, l1_block, timestamp, index, merkle] =
        <[Vec<u8>; 10]>::try_from(args).unwrap_or_else(|_| panic_any("invalid_args"));
    receive_order(env, &src_chain, &packed, |env, remote, _| {
        let a = arbitrum_config(env, &src_chain);
        if merkle.len() % 32 != 0 { panic_any("invalid_args") }
        let siblings: Vec<[u8; 32]> = merkle.chunks_exact(32).map(|c| c.try_into().unwrap()).collect();
        let data = keccak256(&packed);
        let msg = arb::Message { caller: remote.contract, destination: [0u8; 20], l2_block: parse_u64(&l2_block), l1_block: parse_u64(&l1_block),
                                 timestamp: parse_u64(&timestamp), callvalue: [0u8; 32], data: &data };
        let send_root = arb::send_root(&msg.item_hash(), parse_u64(&index), &siblings).unwrap_or_else(|| panic_any("bridge_invalid_message_proof"));
        let root: [u8; 32] = kv_get(env, &key_root(&network_name(env, a.parent), parse_u64(&l1_height)))
            .and_then(|v| v.try_into().ok())
            .unwrap_or_else(|| panic_any("bridge_unknown_root"));
        let (account_proof, storage_proof) = (proof_list(&account_proof), proof_list(&storage_proof));
        exec_budget_decr(env, COST_PROOF_NODE * (account_proof.len() + storage_proof.len() + 1) as i128);
        let account = mpt::verify_account(&root, &a.outbox, &refs(&account_proof))
            .ok().flatten().unwrap_or_else(|| panic_any("bridge_invalid_account_proof"));
        let word = mpt::verify_storage(&account.storage_root, &arb::roots_slot(&send_root), &refs(&storage_proof))
            .unwrap_or_else(|_| panic_any("bridge_invalid_storage_proof"));
        if word == [0u8; 32] { panic_any("bridge_order_not_found") }
    });
}

/// receive on a Polygon PoS chain: (chain, l1_height, order, root_chain_account_proof, root_storage_proof,
/// start_storage_proof, checkpoint_id, block_number, timestamp, transactions_root, receipts_root,
/// block_proof, tx_index, receipt_proof, log_index): the order's OrderCreated log, from the bridge,
/// is in a receipt of a block that checkpoint `checkpoint_id` covers, which the parent chain's
/// RootChain holds at its stored root for l1_height (block_proof: 32-byte siblings)
fn call_receive_polygon(env: &mut ApplyEnv, args: Vec<Vec<u8>>) {
    let [src_chain, l1_height, packed, account_proof, root_proof, start_proof, checkpoint_id, number, timestamp, transactions_root, receipts_root, block_proof, tx_index, receipt_proof, log_index] =
        <[Vec<u8>; 15]>::try_from(args).unwrap_or_else(|_| panic_any("invalid_args"));
    receive_order(env, &src_chain, &packed, |env, remote, order| {
        let pos = polygon_config(env, &src_chain);
        let root: [u8; 32] = kv_get(env, &key_root(&network_name(env, pos.parent), parse_u64(&l1_height)))
            .and_then(|v| v.try_into().ok())
            .unwrap_or_else(|| panic_any("bridge_unknown_root"));
        let (account_proof, root_proof, start_proof, receipt_proof) = (proof_list(&account_proof), proof_list(&root_proof), proof_list(&start_proof), proof_list(&receipt_proof));
        exec_budget_decr(env, COST_PROOF_NODE * (account_proof.len() + root_proof.len() + start_proof.len() + receipt_proof.len() + 1) as i128);
        let account = mpt::verify_account(&root, &pos.root_chain, &refs(&account_proof))
            .ok().flatten().unwrap_or_else(|| panic_any("bridge_invalid_account_proof"));
        let id = parse_u64(&checkpoint_id);
        let storage = |slot: [u8; 32], proof: &Vec<Vec<u8>>| mpt::verify_storage(&account.storage_root, &slot, &refs(proof)).unwrap_or_else(|_| panic_any("bridge_invalid_storage_proof"));
        let checkpoint = storage(polygon::header_block_slot(id, 0), &root_proof);
        let start_word = storage(polygon::header_block_slot(id, 1), &start_proof);
        if checkpoint == [0u8; 32] || start_word[..24] != [0u8; 24] { panic_any("bridge_unknown_checkpoint") }
        let (start, number) = (u64::from_be_bytes(start_word[24..].try_into().unwrap()), parse_u64(&number));
        let roots: [[u8; 32]; 2] = [&transactions_root, &receipts_root].map(|r| r.as_slice().try_into().unwrap_or_else(|_| panic_any("invalid_args")));
        if block_proof.len() % 32 != 0 || number < start { panic_any("bridge_invalid_block_proof") }
        let siblings: Vec<[u8; 32]> = block_proof.chunks_exact(32).map(|c| c.try_into().unwrap()).collect();
        let leaf = polygon::checkpoint_leaf(number, parse_u64(&timestamp), &roots[0], &roots[1]);
        if polygon::checkpoint_root(&leaf, number - start, &siblings) != Some(checkpoint) { panic_any("bridge_invalid_block_proof") }
        let receipt = mpt::verify_key(&roots[1], &polygon::receipt_key(parse_u64(&tx_index)), &refs(&receipt_proof))
            .ok().flatten().unwrap_or_else(|| panic_any("bridge_invalid_receipt_proof"));
        let (ok, logs) = polygon::receipt_logs(&receipt).unwrap_or_else(|_| panic_any("bridge_invalid_receipt"));
        let log = logs.get(parse_u64(&log_index) as usize).filter(|_| ok).unwrap_or_else(|| panic_any("bridge_order_not_found"));
        let mut nonce = [0u8; 32];
        nonce[24..].copy_from_slice(&order.nonce.to_be_bytes());
        if log.address != remote.contract || log.topics.len() != 2 || log.topics[0] != keccak256(b"OrderCreated(uint64,bytes)") || log.topics[1] != nonce
            || polygon::abi_bytes(log.data) != Some(packed.as_slice()) { panic_any("bridge_order_not_found") }
    });
}

/// checks and effects shared by every way of proving an order; `verify` proves it on its chain
fn receive_order(env: &mut ApplyEnv, src_chain: &[u8], packed: &[u8], verify: impl FnOnce(&mut ApplyEnv, &'static Remote, &Order)) {
    check_active(env);
    backing_init(env);
    let remote = remote(env, src_chain);
    let order = Order::unpack(packed).unwrap_or_else(|| panic_any("bridge_invalid_order"));
    if order.src_chain != chain_name(src_chain).unwrap() { panic_any("bridge_wrong_chain") }
    //for Amadeus, or for another chain through Amadeus (forward)
    let onward = order.dst_chain != local_chain(env);
    let r = routes(env).iter()
        .find(|r| !r.outbound && network_name(env, r.remote_chain) == src_chain && r.remote_coin == order.src_coin.as_slice())
        .unwrap_or_else(|| panic_any("bridge_no_route"));
    if !onward && order.dst_coin != r.local_coin { panic_any("bridge_no_route") }
    if order.output_amount.checked_add(order.gas_drop_fee) != Some(order.amount) { panic_any("bridge_invalid_output_amount") }
    if !(order.exclusive_filler.is_empty() && order.message.is_empty()) { panic_any("bridge_unsupported_order") }
    let received = key_received(src_chain, &remote.contract, order.nonce);
    if kv_exists(env, &received) { panic_any("bridge_already_received") }

    verify(env, remote, &order);

    check_open(env, r);
    if onward {
        forward(env, r, &order, &src_chain);
        kv_put(env, &received, b"");
        return;
    }
    //the remote chain cannot check that the recipient is a valid key: the coins go back instead of sticking
    let valid = order.recipient.len() == 48 && crate::consensus::bls12_381::validate_public_key(&order.recipient);
    if !valid && r.kind == Kind::Native {
        refund(env, r, &order, &src_chain);
        kv_put(env, &received, b"");
        return;
    }
    if !valid { panic_any("bridge_invalid_recipient") }
    let (out, tip, total) = (to_i128(order.output_amount), to_i128(order.gas_drop_fee), to_i128(order.amount));
    match r.kind {
        Kind::Native => {
            if coin::balance(env, &ESCROW, r.local_coin) < total { panic_any("bridge_escrow_insufficient") }
            backing_take(env, &src_chain, total);
            kv_increment(env, &balance_key(&ESCROW, r.local_coin), -total);
        }
        Kind::Wrapped => {
            if !coin::exists(env, r.local_coin) { panic_any("symbol_doesnt_exist") }
            kv_increment(env, &bcat(&[b"coin:", r.local_coin, b":totalSupply"]), total);
        }
    }
    if out > 0 { kv_increment(env, &balance_key(&order.recipient, r.local_coin), out); }
    let caller = env.caller_env.account_caller.clone();
    if tip > 0 { kv_increment(env, &balance_key(&caller, r.local_coin), tip); }
    //a recipient claiming its own order owes itself no gas drop, so no gas_drop can lock an order
    if order.gas_drop > 0 && caller != order.recipient {
        let drop = to_i128(order.gas_drop);
        if coin::balance(env, &caller, b"AMA") < drop { panic_any("bridge_gas_drop_insufficient_funds") }
        kv_increment(env, &balance_key(&caller, b"AMA"), -drop);
        kv_increment(env, &balance_key(&order.recipient, b"AMA"), drop);
    }
    kv_put(env, &received, b"");
}

/// Ethereum Sepolia's beacon chain: what its sync committees sign under (Gloas)
const ETH_TESTNET_NETWORK: eth::Network = eth::Network {
    genesis_validators_root: [0xd8, 0xea, 0x17, 0x1f, 0x3c, 0x94, 0xae, 0xa2, 0x1e, 0xbc, 0x42, 0xa1, 0xed, 0x61, 0x05, 0x2a, 0xcf, 0x3f, 0x92, 0x09, 0xc0, 0x0e, 0x4e, 0xfb, 0xaa, 0xdd, 0xac, 0x09, 0xed, 0x9b, 0x80, 0x78],
    forks: &[(0, [0x90, 0x00, 0x00, 0x75]), (353024, [0x90, 0x00, 0x00, 0x76])],
};
/// the trust anchor: a finalized Sepolia beacon block root (the first Ethereum update proves its sync committee)
const ETH_TESTNET_TRUST_ROOT: [u8; 32] = [0x67, 0x9e, 0x8d, 0x73, 0xbd, 0x67, 0x4a, 0x73, 0xc4, 0x02, 0x27, 0x02, 0xbe, 0xbf, 0xf0, 0x18, 0x46, 0x1f, 0x96, 0xf6, 0xe1, 0x6b, 0xf3, 0x13, 0x83, 0x2f, 0x5b, 0x2b, 0x34, 0xee, 0x71, 0x7d];
/// sync committee period u64 | current committee root 32 | next committee root 32 (zero: not known yet)
const KEY_ETH_LC: &[u8] = b"bic:bridge:eth:lc";
/// parsing a committee's 512 keys and hashing it
pub const COST_ETH_COMMITTEE: i128 = 150_000;

fn eth_network(env: &ApplyEnv) -> (&'static eth::Network, [u8; 32]) {
    if env.testnet { (&ETH_TESTNET_NETWORK, ETH_TESTNET_TRUST_ROOT) } else { panic_any("bridge_unknown_chain") }
}

fn eth_committee(env: &mut ApplyEnv, raw: &[u8]) -> eth::Committee {
    exec_budget_decr(env, COST_ETH_COMMITTEE);
    eth::Committee::parse(raw).unwrap_or_else(|_| panic_any("bridge_invalid_committee"))
}

fn eth_beacon(raw: &[u8]) -> eth::BeaconHeader {
    eth::BeaconHeader::parse(raw).unwrap_or_else(|_| panic_any("bridge_invalid_header"))
}

/// update on Ethereum with 4 args (chain, beacon_header, committee, branch): the light client's first sync committee,
/// proven in the state of the baked trust anchor
fn call_eth_init(env: &mut ApplyEnv, args: Vec<Vec<u8>>) {
    check_active(env);
    let [chain, beacon, committee, branch] = <[Vec<u8>; 4]>::try_from(args).unwrap_or_else(|_| panic_any("invalid_args"));
    if chain != network_name(env, b"eth") { panic_any("invalid_args") }
    if kv_exists(env, KEY_ETH_LC) { panic_any("bridge_already_initialized") }
    let (_, trust) = eth_network(env);
    let h = eth_beacon(&beacon);
    if h.root() != trust { panic_any("bridge_not_the_trust_anchor") }
    let c = eth_committee(env, &committee);
    if eth::verify_branch(&c.root, &branch, eth::CURRENT_SYNC_COMMITTEE_GINDEX, &h.state_root).is_err() { panic_any("bridge_invalid_branch") }
    let mut st = h.period().to_be_bytes().to_vec();
    st.extend_from_slice(&c.root);
    st.extend_from_slice(&[0u8; 32]);
    kv_put(env, KEY_ETH_LC, &st);
}

/// update on Ethereum (chain, attested, finalized, finality_branch, exec_hash, exec_branch, exec_header,
///            committee, bits, signature, signature_slot, next_committee, next_branch).
/// The stored committee of the signature's period (the next one moves in once signatures come from
/// its period: periods are never skipped) signed `attested` with >= 2/3 of its members; the finality
/// branch proves `finalized` in it, the execution branch the hash of the execution block it builds
/// on. `exec_header` is that block, or a vecpak list of parent-linked headers ending at it (an
/// order proven at an earlier block): the state roots of the first and last are stored (finalized empty:
/// no root, the update only moves committees). next_committee (may be empty) is the next period's,
/// proven in the attested state
fn call_eth_update(env: &mut ApplyEnv, args: Vec<Vec<u8>>) {
    check_active(env);
    let [chain, attested, finalized, finality_branch, exec_hash, exec_branch, exec_header, committee, bits, signature, signature_slot, next_committee, next_branch] =
        <[Vec<u8>; 13]>::try_from(args).unwrap_or_else(|_| panic_any("invalid_args"));
    if chain != network_name(env, b"eth") { panic_any("invalid_args") }
    let (net, _) = eth_network(env);
    let st = kv_get(env, KEY_ETH_LC).unwrap_or_else(|| panic_any("bridge_not_initialized"));
    let (mut period, mut current, mut next) = (u64::from_be_bytes(st[..8].try_into().unwrap()), st[8..40].to_vec(), st[40..72].to_vec());
    let attested = eth_beacon(&attested);
    let signature_slot = parse_u64(&signature_slot);
    if signature_slot <= attested.slot { panic_any("bridge_invalid_slots") }

    //the next committee takes over once signatures come from its period
    let signing_period = signature_slot / eth::SLOTS_PER_PERIOD;
    if signing_period == period + 1 && next != [0u8; 32] {
        (period, current, next) = (period + 1, next, vec![0u8; 32]);
    }
    if signing_period != period { panic_any("bridge_committee_unknown") }
    let c = eth_committee(env, &committee);
    if c.root.as_slice() != current.as_slice() { panic_any("bridge_wrong_committee") }
    exec_budget_decr(env, protocol::RISCV_BLS_VERIFY_COST);
    if eth::verify_sync_aggregate(net, &c, &bits, &signature, &attested, signature_slot).is_err() { panic_any("bridge_invalid_attestation") }

    //an update may only move the committees (a period's best update can lack finality)
    if !finalized.is_empty() {
        let finalized = eth_beacon(&finalized);
        if finalized.slot > attested.slot { panic_any("bridge_invalid_slots") }
        if eth::verify_branch(&finalized.root(), &finality_branch, eth::FINALIZED_ROOT_GINDEX, &attested.state_root).is_err() { panic_any("bridge_invalid_branch") }
        let exec_hash: [u8; 32] = exec_hash.try_into().unwrap_or_else(|_| panic_any("invalid_args"));
        if eth::verify_branch(&exec_hash, &exec_branch, eth::EXECUTION_BLOCK_HASH_GINDEX, &finalized.body_root).is_err() { panic_any("bridge_invalid_branch") }
        let raw = header_list(&exec_header);
        let headers = ancestry(env, &raw, &exec_hash);
        for h in [&headers[0], headers.last().unwrap()] {
            let root = key_root(&chain, h.number);
            if !kv_exists(env, &root) { kv_put(env, &root, &h.state_root); }
        }
    }

    if !next_committee.is_empty() && attested.period() == period {
        let n = eth_committee(env, &next_committee);
        if eth::verify_branch(&n.root, &next_branch, eth::NEXT_SYNC_COMMITTEE_GINDEX, &attested.state_root).is_err() { panic_any("bridge_invalid_branch") }
        next = n.root.to_vec();
    }
    let mut st = period.to_be_bytes().to_vec();
    st.extend_from_slice(&current);
    st.extend_from_slice(&next);
    kv_put(env, KEY_ETH_LC, &st);
}

/// vote_key(chain, height, vote_key, account_proof, storage_proof): learn a BSC vote key from
/// StakeHub's registry at a stored state root, so a set bringing it can be caught up to even if
/// no epoch block announcing it was ever finalized on its own
fn call_vote_key(env: &mut ApplyEnv, args: Vec<Vec<u8>>) {
    check_active(env);
    let [chain, height, key, account_proof, storage_proof] =
        <[Vec<u8>; 5]>::try_from(args).unwrap_or_else(|_| panic_any("invalid_args"));
    if chain != network_name(env, b"bsc") { panic_any("invalid_args") }
    let key: [u8; 48] = key.try_into().unwrap_or_else(|_| panic_any("bridge_invalid_vote_key"));
    let root: [u8; 32] = kv_get(env, &key_root(&chain, parse_u64(&height)))
        .and_then(|v| v.try_into().ok())
        .unwrap_or_else(|| panic_any("bridge_unknown_root"));
    let (account_proof, storage_proof) = (proof_list(&account_proof), proof_list(&storage_proof));
    exec_budget_decr(env, COST_PROOF_NODE * (account_proof.len() + storage_proof.len()) as i128);
    let account = mpt::verify_account(&root, &BSC_STAKE_HUB, &refs(&account_proof))
        .ok().flatten().unwrap_or_else(|| panic_any("bridge_invalid_account_proof"));
    let mut preimage = key.to_vec();
    preimage.extend_from_slice(&[0u8; 24]);
    preimage.extend_from_slice(&BSC_VOTE_TO_OPERATOR_SLOT.to_be_bytes());
    let word = mpt::verify_storage(&account.storage_root, &keccak256(&preimage), &refs(&storage_proof))
        .unwrap_or_else(|_| panic_any("bridge_invalid_storage_proof"));
    if word == [0u8; 32] { panic_any("bridge_vote_key_not_registered") }
    let k = key_bsc_vote_key(&key);
    if !kv_exists(env, &k) { kv_put(env, &k, b""); }
}

/// an inbound native order whose recipient can hold nothing on Amadeus: the deliverer still gets
/// the tip, the rest goes back to the remote chain (refund_to, else the sender) as an outbound
/// order paying the usual fee. The coins never leave ESCROW, so it still backs what the remote
/// chain mints for the refund
fn refund(env: &mut ApplyEnv, inbound: &Route, order: &Order, src_chain: &[u8]) {
    let back = route(env, true, src_chain, inbound.local_coin, inbound.remote_coin);
    //a refund is an outbound order like any other: it waits while that route is paused
    check_open(env, back);
    let len = remote(env, src_chain).address_len;
    let to = if order.refund_to.len() == len { order.refund_to.clone() } else { order.sender.clone() };
    if to.len() != len { panic_any("bridge_invalid_refund_address") }
    let tip = order.gas_drop_fee;
    let amount = order.amount - tip;
    let fee_amount = fee(env, amount);
    let (tip_i, fee_i) = (to_i128(tip), to_i128(fee_amount));
    if coin::balance(env, &ESCROW, inbound.local_coin) < tip_i + fee_i { panic_any("bridge_escrow_insufficient") }
    //the rest stays in escrow backing the same chain, which mints the refund
    backing_take(env, src_chain, tip_i + fee_i);
    let caller = env.caller_env.account_caller.clone();
    kv_increment(env, &balance_key(&ESCROW, inbound.local_coin), -(tip_i + fee_i));
    if tip > 0 { kv_increment(env, &balance_key(&caller, inbound.local_coin), tip_i); }
    kv_increment(env, &balance_key(&coin::BURN_ADDRESS, inbound.local_coin), fee_i);
    if amount == 0 { return; }
    let nonce = kv_increment(env, KEY_NONCE, 1) as u64;
    let out = Order {
        src_chain: local_chain(env),
        nonce,
        sender: ESCROW.to_vec(),
        refund_to: ESCROW.to_vec(),
        src_coin: inbound.local_coin.to_vec(),
        amount,
        dst_chain: order.src_chain,
        dst_coin: back.remote_coin.to_vec(),
        recipient: to,
        output_amount: amount - fee_amount,
        ..Default::default()
    };
    kv_put(env, &key_order(nonce), &out.pack());
}

/// seal(chain, candidate, headers): the fallback for when fast finality cannot vouch
/// for a set any more (over 1/3 of the stored set stopped voting, then BSC replaced them).
/// Adopts the set an epoch block E announces once headers from E on, parent-linked, were sealed
/// by more than half of the trusted set (pending if any, else current): the rule BSC itself
/// relies on without fast finality. Seals cost too much for one tx, so headers come in parts:
/// candidate "" starts one with headers[0] = E, candidate = E's hash continues it from its last
/// header (GET /api/bridge/remote_seal/<chain>/<E hash>/<caller>). Each caller has its own. Adopts the set only: roots still
/// come only from finality votes, which that set then signs
fn call_seal_update(env: &mut ApplyEnv, args: Vec<Vec<u8>>) {
    check_active(env);
    let [chain, candidate, list] = <[Vec<u8>; 3]>::try_from(args).unwrap_or_else(|_| panic_any("invalid_args"));
    if chain != network_name(env, b"bsc") { panic_any("invalid_args") }
    let raw = proof_list(&list);
    if raw.is_empty() || raw.len() > BSC_MAX_ANCESTRY { panic_any("bridge_invalid_ancestry") }
    exec_budget_decr(env, (COST_HEADER + COST_SEAL_RECOVER) * raw.len() as i128);
    if init_once(env) { return; }
    let caller = env.caller_env.account_caller.clone();
    let headers: Vec<header::Header> = raw.iter().map(|r| header::parse(r).unwrap_or_else(|_| panic_any("bridge_invalid_header"))).collect();
    let last = headers.last().unwrap();
    if finality::verify_ancestry(&headers, &last.hash).is_err() { panic_any("bridge_invalid_ancestry") }

    let current = kv_get(env, KEY_BSC_SET).unwrap_or_else(|| panic_any("bridge_not_initialized"));
    let (epoch, set) = decode_set(&current);
    let next = kv_get(env, KEY_BSC_NEXT).map(|n| decode_set(&n));
    let (trusted_epoch, trusted) = next.as_ref().map(|(e, s)| (*e, s)).unwrap_or((epoch, &set));

    //candidate: trusted epoch u64 | E number u64 | last hash 32 | last number u64 | len u32 | E's set (encode_set) | sealers 20 each
    let (e_hash, e_number, e_set, mut sealers) = if candidate.is_empty() {
        let e = &headers[0];
        if !header::is_epoch_block(e) || e.number <= trusted_epoch { panic_any("bridge_no_epoch_block") }
        check_vouches(trusted_epoch, e.number);
        let (validators, turn) = header::epoch_validators(e).unwrap_or_else(|_| panic_any("bridge_invalid_epoch_header"));
        let adopted = finality::ValidatorSet::new(validators, turn).unwrap_or_else(|_| panic_any("bridge_invalid_validator_set"));
        (e.hash, e.number, encode_set(e.number, &adopted), Vec::<[u8; 20]>::new())
    } else {
        let e_hash: [u8; 32] = candidate.try_into().unwrap_or_else(|_| panic_any("invalid_args"));
        let c = kv_get(env, &key_bsc_seal(&e_hash, &caller)).unwrap_or_else(|| panic_any("bridge_no_seal_candidate"));
        if u64::from_be_bytes(c[..8].try_into().unwrap()) != trusted_epoch { panic_any("bridge_seal_candidate_stale") }
        if headers[0].parent_hash != c[16..48] { panic_any("bridge_invalid_ancestry") }
        let n = u32::from_be_bytes(c[56..60].try_into().unwrap()) as usize;
        let sealers = c[60 + n..].chunks_exact(20).map(|a| a.try_into().unwrap()).collect();
        (e_hash, u64::from_be_bytes(c[8..16].try_into().unwrap()), c[60..60 + n].to_vec(), sealers)
    };

    let chain_id = if env.testnet { BSC_TESTNET_CHAIN_ID } else { BSC_CHAIN_ID };
    for r in &raw {
        let a = header::sealer(r, chain_id).unwrap_or_else(|_| panic_any("bridge_invalid_seal"));
        if trusted.validators.iter().any(|v| v.address == a) && !sealers.contains(&a) { sealers.push(a); }
    }
    if sealers.len() > trusted.validators.len() / 2 {
        kv_delete(env, &key_bsc_seal(&e_hash, &caller));
        let (_, adopted) = decode_set(&e_set);
        kv_put(env, KEY_BSC_NEXT, &e_set);
        remember_vote_keys(env, &adopted);
        return;
    }
    let mut c = trusted_epoch.to_be_bytes().to_vec();
    c.extend_from_slice(&e_number.to_be_bytes());
    c.extend_from_slice(&last.hash);
    c.extend_from_slice(&last.number.to_be_bytes());
    c.extend_from_slice(&(e_set.len() as u32).to_be_bytes());
    c.extend_from_slice(&e_set);
    for a in &sealers { c.extend_from_slice(a); }
    kv_put(env, &key_bsc_seal(&e_hash, &caller), &c);
}

/// an inbound native order for another chain Amadeus bridges to: passed on as an Amadeus order to
/// it, keeping its source chain so the destination knows its fee was taken there. The AMA stays
/// in ESCROW, now backing what that chain mints; nothing is burned. Its delivery fee and gas drop
/// go with it, for whoever delivers the last leg. An order Amadeus cannot pass on (unknown chain
/// or coin, wrong address length) goes back instead
fn forward(env: &mut ApplyEnv, inbound: &Route, order: &Order, src_chain: &[u8]) {
    let name = order.dst_chain.iter().position(|b| *b == 0).map(|i| &order.dst_chain[..i]).unwrap_or(&order.dst_chain);
    let out = routes(env).iter().find(|r| r.outbound && network_name(env, r.remote_chain) == name
        && r.local_coin == inbound.local_coin && r.remote_coin == order.dst_coin.as_slice());
    let fits = out.is_some_and(|_| remote(env, name).address_len == order.recipient.len());
    let Some(out) = out.filter(|_| fits && inbound.kind == Kind::Native) else { return refund(env, inbound, order, src_chain) };
    check_open(env, out);
    backing_take(env, src_chain, to_i128(order.amount));
    backing_add(env, name, to_i128(order.amount));
    let nonce = kv_increment(env, KEY_NONCE, 1) as u64;
    let onward = Order {
        src_chain: order.src_chain,
        nonce,
        sender: order.sender.clone(),
        refund_to: order.refund_to.clone(),
        src_coin: inbound.local_coin.to_vec(),
        amount: order.amount,
        dst_chain: order.dst_chain,
        dst_coin: order.dst_coin.clone(),
        recipient: order.recipient.clone(),
        output_amount: order.output_amount,
        gas_drop: order.gas_drop,
        gas_drop_fee: order.gas_drop_fee,
        ..Default::default()
    };
    kv_put(env, &key_order(nonce), &onward.pack());
}

fn call_update(env: &mut ApplyEnv, args: Vec<Vec<u8>>) {
    check_active(env);
    match args.first() {
        Some(chain) if args.len() == 3 && *chain == network_name(env, b"bsc") => update_bsc(env, &args[1], &args[2], None),
        Some(chain) if args.len() == 4 && *chain == network_name(env, b"bsc") => update_bsc(env, &args[1], &args[2], Some(&args[3])),
        _ => panic_any("invalid_args"),
    }
}

//validator set: epoch u64 | turn_length u8 | n * (address 20 | vote key 48), sorted by address
fn encode_set(epoch: u64, set: &finality::ValidatorSet) -> Vec<u8> {
    let mut o = epoch.to_be_bytes().to_vec();
    o.push(set.turn_length);
    for v in &set.validators {
        o.extend_from_slice(&v.address);
        o.extend_from_slice(&v.vote_key);
    }
    o
}

fn decode_set(b: &[u8]) -> (u64, finality::ValidatorSet) {
    let epoch = u64::from_be_bytes(b[..8].try_into().unwrap());
    let validators = b[9..].chunks_exact(68)
        .map(|c| header::Validator { address: c[..20].try_into().unwrap(), vote_key: c[20..].try_into().unwrap() })
        .collect();
    //already validated and sorted when stored
    (epoch, finality::ValidatorSet { validators, turn_length: b[8] })
}

/// the trust anchor: a finalized BSC epoch header, baked in at the bridge fork
pub fn init_bsc(env: &mut ApplyEnv, epoch_header: &[u8]) {
    let h = header::parse(epoch_header).unwrap_or_else(|_| panic_any("bridge_invalid_header"));
    let (validators, turn) = header::epoch_validators(&h).unwrap_or_else(|_| panic_any("bridge_invalid_epoch_header"));
    let set = finality::ValidatorSet::new(validators, turn).unwrap_or_else(|_| panic_any("bridge_invalid_validator_set"));
    kv_put(env, KEY_BSC_SET, &encode_set(h.number, &set));
    remember_vote_keys(env, &set);
    kv_put(env, &key_root(&network_name(env, b"bsc"), h.number), &h.state_root);
}

/// the first light-client call only plants the baked trust anchor: together with the work it
/// was sent for it could pass a tx's exec cap, so that call is repeated (true: it did so)
fn init_once(env: &mut ApplyEnv) -> bool {
    if kv_exists(env, KEY_BSC_SET) { return false }
    let trust = bsc_trust_epoch_header(env);
    if trust.is_empty() { panic_any("bridge_not_initialized") }
    init_bsc(env, trust);
    true
}

fn remember_vote_keys(env: &mut ApplyEnv, set: &finality::ValidatorSet) {
    for v in &set.validators {
        let k = key_bsc_vote_key(&v.vote_key);
        if !kv_exists(env, &k) { kv_put(env, &k, b""); }
    }
}

/// `source`: one header, or a vecpak list of parent-linked headers (at most BSC_MAX_ANCESTRY)
fn header_list(source: &[u8]) -> Vec<Vec<u8>> {
    let raw: Vec<Vec<u8>> = match vecpak::decode(source) {
        Ok(vecpak::Term::List(items)) => items.into_iter().map(|t| match t {
            vecpak::Term::Binary(b) => b,
            _ => panic_any("bridge_invalid_header"),
        }).collect(),
        _ => vec![source.to_vec()],
    };
    if raw.is_empty() || raw.len() > BSC_MAX_ANCESTRY { panic_any("bridge_invalid_ancestry") }
    raw
}

/// the headers of a header_list, linked and ending at the final block `hash`: all final with it
fn ancestry<'a>(env: &mut ApplyEnv, raw: &'a [Vec<u8>], hash: &[u8; 32]) -> Vec<header::Header<'a>> {
    exec_budget_decr(env, COST_HEADER * raw.len() as i128);
    let headers: Vec<header::Header> = raw.iter()
        .map(|r| header::parse(r).unwrap_or_else(|_| panic_any("bridge_invalid_header")))
        .collect();
    if headers.last().unwrap().hash != *hash { panic_any("bridge_wrong_source_header") }
    if finality::verify_ancestry(&headers, hash).is_err() { panic_any("bridge_invalid_ancestry") }
    headers
}

/// update(chain, attesting_header, source[, signing_epoch_header]); source is the finalized
/// header, or a vecpak list of parent-linked headers ending at it.
/// Without the 4th arg the vote must come from the stored set. With it (a catch-up over any
/// number of epochs) the vote is checked against the set that epoch header announces, which is
/// NOT trusted: every signer's vote key must already be known (adopted from an earlier set, so
/// none is a rogue key) and >= 2/3 of the trusted set (pending if any, else current) must have
/// signed. Either way the target lies between the epoch block of the set vouching for it and
/// BSC_TRUST_PERIOD_BLOCKS past it, never at block numbers that set was not around for. Sets are
/// only ever adopted from the finalized source header, never from the signing header.
fn update_bsc(env: &mut ApplyEnv, attesting: &[u8], source: &[u8], signing_epoch: Option<&[u8]>) {
    let attesting = header::parse(attesting).unwrap_or_else(|_| panic_any("bridge_invalid_header"));
    let att = header::attestation(&attesting).ok().flatten().unwrap_or_else(|| panic_any("bridge_no_attestation"));
    let (number, hash) = finality::finalized(&att).unwrap_or_else(|| panic_any("bridge_not_finalizing"));
    //BSC finalizes some blocks only through a descendant, epoch blocks included
    let raw = header_list(source);
    let headers = ancestry(env, &raw, &hash);
    let source = headers.last().unwrap();
    if source.number != number { panic_any("bridge_wrong_source_header") }
    let target = att.data.target_number;

    if init_once(env) { return; }
    let current = kv_get(env, KEY_BSC_SET).unwrap_or_else(|| panic_any("bridge_not_initialized"));
    let (mut epoch, mut set) = decode_set(&current);
    let mut next = kv_get(env, KEY_BSC_NEXT).map(|n| decode_set(&n));
    //a set announced at an epoch block signs from (epoch block + old set's switch offset)
    if let Some((next_epoch, next_set)) = next.take() {
        if finality::uses_announced_set(target, next_epoch, &set) {
            kv_put(env, KEY_BSC_SET, &encode_set(next_epoch, &next_set));
            kv_delete(env, KEY_BSC_NEXT);
            (epoch, set) = (next_epoch, next_set);
        } else {
            next = Some((next_epoch, next_set));
        }
    }
    exec_budget_decr(env, protocol::RISCV_BLS_VERIFY_COST);
    match signing_epoch {
        None => {
            check_vouches(epoch, target);
            if finality::verify_attestation(&att, &set).is_err() { panic_any("bridge_invalid_attestation") }
        }
        Some(raw) => {
            let h = header::parse(raw).unwrap_or_else(|_| panic_any("bridge_invalid_header"));
            let (validators, turn) = header::epoch_validators(&h).unwrap_or_else(|_| panic_any("bridge_invalid_epoch_header"));
            //the caller picks this header: its keys are checked at the caller's expense
            exec_budget_decr(env, COST_VOTE_KEY_CHECK * validators.len() as i128);
            let signing = finality::ValidatorSet::new(validators, turn).unwrap_or_else(|_| panic_any("bridge_invalid_validator_set"));
            let (trusted_epoch, trusted) = next.as_ref().map(|(e, s)| (*e, s)).unwrap_or((epoch, &set));
            check_vouches(trusted_epoch, target);
            for v in finality::signers(&att, &signing) {
                if !kv_exists(env, &key_bsc_vote_key(&v.vote_key)) { panic_any("bridge_unknown_vote_key") }
            }
            if finality::trusted_signers(&att, &signing, trusted) < trusted.quorum() { panic_any("bridge_not_enough_trusted_signers") }
            if finality::verify_attestation(&att, &signing).is_err() { panic_any("bridge_invalid_attestation") }
        }
    }

    //the first header is the block wanted, the last the one finalized: their roots are stored
    let chain = network_name(env, b"bsc");
    for h in [&headers[0], source] {
        let root = key_root(&chain, h.number);
        if !kv_exists(env, &root) { kv_put(env, &root, &h.state_root); }
    }
    let pending = next.map(|(e, _)| e).unwrap_or(0);
    if let Some(e) = headers.iter().rev().find(|h| header::is_epoch_block(h) && h.number > epoch && h.number > pending) {
        let (validators, turn) = header::epoch_validators(e).unwrap_or_else(|_| panic_any("bridge_invalid_epoch_header"));
        let next = finality::ValidatorSet::new(validators, turn).unwrap_or_else(|_| panic_any("bridge_invalid_validator_set"));
        kv_put(env, KEY_BSC_NEXT, &encode_set(e.number, &next));
        remember_vote_keys(env, &next);
    }
}

fn check_vouches(set_epoch: u64, target: u64) {
    if target <= set_epoch { panic_any("bridge_target_before_set") }
    if target > set_epoch + BSC_TRUST_PERIOD_BLOCKS { panic_any("bridge_trust_period_expired") }
}

/// pause_all("true" | "false"): ADMIN only; while set, no route moves in or out
fn call_pause_all(env: &mut ApplyEnv, args: Vec<Vec<u8>>) {
    check_active(env);
    let [direction] = <[Vec<u8>; 1]>::try_from(args).unwrap_or_else(|_| panic_any("invalid_args"));
    if env.caller_env.account_caller != ADMIN { panic_any("no_permissions") }
    match direction.as_slice() {
        b"true" => kv_put(env, KEY_PAUSED_ALL, b""),
        b"false" => kv_delete(env, KEY_PAUSED_ALL),
        _ => panic_any("invalid_direction"),
    }
}

/// pause(route_id, "true" | "false"): ADMIN only
fn call_pause(env: &mut ApplyEnv, args: Vec<Vec<u8>>) {
    check_active(env);
    let [id, direction] = <[Vec<u8>; 2]>::try_from(args).unwrap_or_else(|_| panic_any("invalid_args"));
    if env.caller_env.account_caller != ADMIN { panic_any("no_permissions") }
    let r = routes(env).iter().find(|r| r.id == id.as_slice()).unwrap_or_else(|| panic_any("bridge_no_route"));
    match direction.as_slice() {
        b"true" => kv_put(env, &key_paused(r), b""),
        b"false" => kv_delete(env, &key_paused(r)),
        _ => panic_any("invalid_direction"),
    }
}
