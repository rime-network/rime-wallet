//! Native Tauri v2 backend for Rime Wallet.
//! All private keys, Argon2id encryption, SLH-DSA / ML-DSA signing, and optional node sync/mining
//! run inside this local Rust process over Tauri IPC, without opening any local HTTP port.

mod pool_miner;

use pool_miner::{PoolMineStatusDto, PoolMiner};
use rand_core::{OsRng, RngCore};
use rime_cli::net::{Mining, Msg};
use rime_cli::store::{Store, running_node};
use rime_cli::wallet::{CoinInfo, Exposure, Wallet};
use rime_cli::{NET, addr, keyfile, network_seed, node, parse_amount, remote_status, remote_wallet};
use rime_core::address;
use rime_core::hash::H48;
use rime_core::keys::Account;
use rime_core::tx::POLICY_V0;
use serde::Serialize;
use std::fs;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use tauri::{Manager, State};

const DEFAULT_SEED_PEER: &str = "seed.rime.network:9333";

struct AppState {
    wallet_path: PathBuf,
    data_dir: PathBuf,
    seed: Mutex<Option<keyfile::Seed>>,
    ops: Mutex<()>,
    node_started: Mutex<bool>,
    pool_miner: PoolMiner,
}

type SharedState = Arc<AppState>;

#[derive(Serialize)]
struct CoinDto {
    txid: String,
    vout: u32,
    value: u64,
    height: u32,
    index: u32,
    exposed: bool,
}

#[derive(Serialize)]
struct TemplateDto {
    available: u64,
    immature: u64,
    receive_index: u32,
    receive_address: String,
    fresh_index: u32,
    fresh_address: String,
    utxos: Vec<CoinDto>,
}

#[derive(Serialize)]
struct WalletSummaryDto {
    state: &'static str,
    file: String,
    data_dir: String,
    network: &'static str,
    hrp: &'static str,
    encrypted: bool,
    node_running: bool,
    pending: usize,
    vault: Option<TemplateDto>,
    standard: Option<TemplateDto>,
}

#[derive(Serialize)]
struct CreatedDto {
    phrase: String,
    address: String,
    encrypted: bool,
}

#[derive(Serialize)]
struct RestoredDto {
    address: String,
    encrypted: bool,
}

#[derive(Serialize)]
struct PreviewDto {
    to: String,
    amount: u64,
    fee: u64,
    change: u64,
    total: u64,
    inputs: usize,
    addresses: usize,
    weight: usize,
    how: String,
}

#[derive(Serialize)]
struct SendDto {
    txid: String,
    fee: u64,
    weight: usize,
    amount: u64,
    how: String,
    broadcast: bool,
}

#[derive(Serialize)]
struct NodeStatusDto {
    running: bool,
    network: &'static str,
    height: u32,
    tip: String,
    peers: u32,
    pending: u32,
    supply: u64,
    next_work: u128,
    mining: &'static str,
    hashes: u64,
    puzzle: Option<serde_json::Value>,
}

impl AppState {
    fn wallet_str(&self) -> String {
        self.wallet_path.to_string_lossy().into_owned()
    }

    fn display_name(&self) -> String {
        self.wallet_path
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_string)
            .unwrap_or_else(|| self.wallet_str())
    }

    fn read_wallet_file(&self) -> Result<Option<(String, bool)>, String> {
        match fs::read_to_string(&self.wallet_path) {
            Ok(t) => {
                let enc = keyfile::is_encrypted(&t);
                Ok(Some((t, enc)))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("failed to read wallet file: {e}")),
        }
    }

    fn unlocked_seed(&self) -> Result<Option<(keyfile::Seed, bool)>, String> {
        let Some((text, encrypted)) = self.read_wallet_file()? else {
            return Ok(None);
        };
        let mut guard = self.seed.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(s) = *guard {
            return Ok(Some((s, encrypted)));
        }
        if encrypted {
            return Ok(None);
        }
        let s = keyfile::decode(&text, || Err("wallet is encrypted".into())).map_err(|e| e.to_string())?;
        *guard = Some(s);
        Ok(Some((s, false)))
    }

    fn ensure_parent_dir(&self) -> Result<(), String> {
        if let Some(parent) = self.wallet_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| format!("failed to create data directory: {e}"))?;
        }
        Ok(())
    }
}

fn hex_h48(id: &H48) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

fn template_dto(w: &Wallet) -> TemplateDto {
    let (available, immature) = w.balance();
    let receive_index = w.receive_index();
    let receive_address = addr(w.receive());
    let (fresh_index, fresh_address) = match w.fresh(0) {
        Some((i, a)) => (i, addr(a)),
        None => (receive_index, receive_address.clone()),
    };
    let utxos = w
        .utxos()
        .into_iter()
        .map(|c: CoinInfo| CoinDto {
            txid: hex_h48(&c.outpoint.0),
            vout: c.outpoint.1,
            value: c.value,
            height: c.height,
            index: c.index,
            exposed: c.exposed,
        })
        .collect();
    TemplateDto { available, immature, receive_index, receive_address, fresh_index, fresh_address, utxos }
}

fn scan_one(node_addr: Option<SocketAddr>, net_seed: &[u8; 32], vault: bool, exposure: &Exposure) -> Result<Wallet, String> {
    if let Some(n) = node_addr {
        remote_wallet(n, net_seed, vault, exposure).map_err(|e| e.to_string())
    } else {
        let s = Store::open(false).map_err(|e| e.to_string())?;
        Ok(Wallet::local(net_seed, vault, exposure, &s.tree.chain, &s.pending))
    }
}

fn scan_both(node_addr: Option<SocketAddr>, net_seed: &[u8; 32], exposure: &Exposure) -> Result<(Wallet, Wallet, usize), String> {
    if let Some(n) = node_addr {
        let v = remote_wallet(n, net_seed, true, exposure).map_err(|e| e.to_string())?;
        let s = remote_wallet(n, net_seed, false, exposure).map_err(|e| e.to_string())?;
        let pending = remote_status(n).map_err(|e| e.to_string())?.pending as usize;
        Ok((v, s, pending))
    } else {
        let st = Store::open(false).map_err(|e| e.to_string())?;
        let v = Wallet::local(net_seed, true, exposure, &st.tree.chain, &st.pending);
        let s = Wallet::local(net_seed, false, exposure, &st.tree.chain, &st.pending);
        Ok((v, s, st.pending.len()))
    }
}

fn parse_transfer(to: &str, amount: &str, how: &str) -> Result<(String, H48, u64, String), String> {
    let to_trimmed = to.trim();
    let Some((POLICY_V0, root)) = address::decode(NET.hrp, to_trimmed) else {
        return Err(format!("invalid {} address", NET.name));
    };
    let amt = parse_amount(amount.trim()).ok_or_else(|| "invalid amount (up to 8 decimals, > 0)".to_string())?;
    let mode = if how.trim().is_empty() { "vault" } else { how.trim() };
    if !matches!(mode, "vault" | "daily" | "backup") {
        return Err("spending mode must be vault, daily, or backup".into());
    }
    Ok((to_trimmed.to_string(), root, amt, mode.to_string()))
}

#[tauri::command]
async fn wallet_summary(state: State<'_, SharedState>) -> Result<WalletSummaryDto, String> {
    let st = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let file = st.display_name();
        let data_dir = st.data_dir.to_string_lossy().into_owned();
        let node_addr = running_node();
        let node_running = node_addr.is_some();
        let Some((_, encrypted)) = st.read_wallet_file()? else {
            return Ok(WalletSummaryDto {
                state: "missing",
                file,
                data_dir,
                network: NET.name,
                hrp: NET.hrp,
                encrypted: false,
                node_running,
                pending: 0,
                vault: None,
                standard: None,
            });
        };
        let Some((seed, _)) = st.unlocked_seed()? else {
            return Ok(WalletSummaryDto {
                state: "locked",
                file,
                data_dir,
                network: NET.name,
                hrp: NET.hrp,
                encrypted: true,
                node_running,
                pending: 0,
                vault: None,
                standard: None,
            });
        };
        let net_seed = network_seed(&seed);
        let exposure = Exposure::open(&st.wallet_str()).map_err(|e| e.to_string())?;
        let (vault_w, std_w, pending) = scan_both(node_addr, &net_seed, &exposure)?;
        Ok(WalletSummaryDto {
            state: "unlocked",
            file,
            data_dir,
            network: NET.name,
            hrp: NET.hrp,
            encrypted,
            node_running,
            pending,
            vault: Some(template_dto(&vault_w)),
            standard: Some(template_dto(&std_w)),
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn wallet_create(state: State<'_, SharedState>, passphrase: String, confirm: String) -> Result<CreatedDto, String> {
    let st = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let _op = st.ops.lock().unwrap_or_else(|e| e.into_inner());
        if Path::new(&st.wallet_path).exists() {
            return Err("a wallet file already exists".into());
        }
        if passphrase != confirm {
            return Err("the passphrases do not match".into());
        }
        let mut seed = [0u8; 32];
        OsRng.try_fill_bytes(&mut seed).map_err(|e| format!("randomness failed: {e}"))?;
        let pass_opt = (!passphrase.is_empty()).then_some(passphrase.as_str());
        st.ensure_parent_dir()?;
        let encoded = keyfile::encode(&seed, pass_opt).map_err(|e| e.to_string())?;
        keyfile::write(&st.wallet_str(), &encoded, false).map_err(|e| e.to_string())?;
        *st.seed.lock().unwrap_or_else(|e| e.into_inner()) = Some(seed);
        let phrase = keyfile::phrase(&seed);
        let address = addr(&Account::derive(&network_seed(&seed), 0, true));
        Ok(CreatedDto { phrase, address, encrypted: pass_opt.is_some() })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn wallet_restore(
    state: State<'_, SharedState>, phrase: String, passphrase: String, confirm: String,
) -> Result<RestoredDto, String> {
    let st = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let _op = st.ops.lock().unwrap_or_else(|e| e.into_inner());
        if Path::new(&st.wallet_path).exists() {
            return Err("a wallet file already exists".into());
        }
        let seed = keyfile::from_phrase(&phrase).map_err(|e| e.to_string())?;
        if passphrase != confirm {
            return Err("the passphrases do not match".into());
        }
        let pass_opt = (!passphrase.is_empty()).then_some(passphrase.as_str());
        st.ensure_parent_dir()?;
        let encoded = keyfile::encode(&seed, pass_opt).map_err(|e| e.to_string())?;
        keyfile::write(&st.wallet_str(), &encoded, false).map_err(|e| e.to_string())?;
        *st.seed.lock().unwrap_or_else(|e| e.into_inner()) = Some(seed);
        let address = addr(&Account::derive(&network_seed(&seed), 0, true));
        Ok(RestoredDto { address, encrypted: pass_opt.is_some() })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn wallet_unlock(state: State<'_, SharedState>, passphrase: String) -> Result<bool, String> {
    let st = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let _op = st.ops.lock().unwrap_or_else(|e| e.into_inner());
        let text = fs::read_to_string(&st.wallet_path).map_err(|e| format!("failed to read wallet file: {e}"))?;
        let seed = keyfile::decode(&text, || Ok(passphrase)).map_err(|e| e.to_string())?;
        *st.seed.lock().unwrap_or_else(|e| e.into_inner()) = Some(seed);
        Ok(true)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn wallet_lock(state: State<'_, SharedState>) -> Result<bool, String> {
    let st = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let _op = st.ops.lock().unwrap_or_else(|e| e.into_inner());
        match st.read_wallet_file()? {
            Some((_, true)) => {
                let mut guard = st.seed.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(ref mut s) = *guard {
                    s.fill(0);
                }
                *guard = None;
                Ok(true)
            }
            Some((_, false)) => Err("set a passphrase before locking this wallet".into()),
            None => Err("wallet file not found".into()),
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn wallet_preview(
    state: State<'_, SharedState>, to: String, amount: String, how: String,
) -> Result<PreviewDto, String> {
    let st = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let Some((seed, _)) = st.unlocked_seed()? else {
            return Err("unlock the wallet first".into());
        };
        let (to_str, root, amt, mode) = parse_transfer(&to, &amount, &how)?;
        let exposure = Exposure::open(&st.wallet_str()).map_err(|e| e.to_string())?;
        let net_seed = network_seed(&seed);
        let w = scan_one(running_node(), &net_seed, mode == "vault", &exposure)?;
        let est = w.estimate(root, amt, &mode).map_err(|e| e.to_string())?;
        Ok(PreviewDto {
            to: to_str,
            amount: amt,
            fee: est.fee,
            change: est.change,
            total: amt.saturating_add(est.fee),
            inputs: est.inputs,
            addresses: est.addresses,
            weight: est.weight,
            how: mode,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn wallet_send(
    state: State<'_, SharedState>, to: String, amount: String, how: String,
) -> Result<SendDto, String> {
    let st = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let _op = st.ops.lock().unwrap_or_else(|e| e.into_inner());
        let Some((seed, _)) = st.unlocked_seed()? else {
            return Err("unlock the wallet first".into());
        };
        let (_, root, amt, mode) = parse_transfer(&to, &amount, &how)?;
        let mut exposure = Exposure::open(&st.wallet_str()).map_err(|e| e.to_string())?;
        let net_seed = network_seed(&seed);
        let vault = mode == "vault";
        if let Some(n) = running_node() {
            let w = remote_wallet(n, &net_seed, vault, &exposure).map_err(|e| e.to_string())?;
            let tx = w.pay(&mut exposure, &NET.chain_id(), root, amt, &mode).map_err(|e| e.to_string())?;
            let (txid, fee, weight) = (hex_h48(&tx.tx.txid()), tx.tx.fee, tx.weight());
            match node::call(n, &Msg::Submit(tx)) {
                Ok(Msg::Done(e)) if e.is_empty() => Ok(SendDto { txid, fee, weight, amount: amt, how: mode, broadcast: true }),
                Ok(Msg::Done(e)) => Err(e),
                _ => Err("node did not respond".into()),
            }
        } else {
            let mut s = Store::open(false).map_err(|e| e.to_string())?;
            let w = Wallet::local(&net_seed, vault, &exposure, &s.tree.chain, &s.pending);
            let tx = w.pay(&mut exposure, &s.tree.chain.chain_id(), root, amt, &mode).map_err(|e| e.to_string())?;
            s.tree.chain.accepts(&s.pending, &tx).map_err(|e| format!("invalid transaction: {e:?}"))?;
            let (txid, fee, weight) = (hex_h48(&tx.tx.txid()), tx.tx.fee, tx.weight());
            s.pending.push(tx);
            s.save().map_err(|e| e.to_string())?;
            Ok(SendDto { txid, fee, weight, amount: amt, how: mode, broadcast: false })
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn wallet_phrase(state: State<'_, SharedState>, passphrase: String) -> Result<String, String> {
    let st = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let Some((text, encrypted)) = st.read_wallet_file()? else {
            return Err("wallet file not found".into());
        };
        let seed = if encrypted {
            keyfile::decode(&text, || Ok(passphrase)).map_err(|e| e.to_string())?
        } else {
            st.unlocked_seed()?.ok_or("unlock the wallet first")?.0
        };
        Ok(keyfile::phrase(&seed))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn wallet_passphrase(
    state: State<'_, SharedState>, current: String, next: String, confirm: String,
) -> Result<bool, String> {
    let st = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        let _op = st.ops.lock().unwrap_or_else(|e| e.into_inner());
        let Some((text, encrypted)) = st.read_wallet_file()? else {
            return Err("wallet file not found".into());
        };
        if next != confirm {
            return Err("the new passphrases do not match".into());
        }
        let seed = if encrypted {
            keyfile::decode(&text, || Ok(current)).map_err(|e| e.to_string())?
        } else {
            keyfile::decode(&text, || Err("wallet is encrypted".into())).map_err(|e| e.to_string())?
        };
        let next_opt = (!next.is_empty()).then_some(next.as_str());
        let encoded = keyfile::encode(&seed, next_opt).map_err(|e| e.to_string())?;
        keyfile::write(&st.wallet_str(), &encoded, true).map_err(|e| e.to_string())?;
        *st.seed.lock().unwrap_or_else(|e| e.into_inner()) = Some(seed);
        Ok(next_opt.is_some())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn node_status() -> Result<NodeStatusDto, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let Some(n) = running_node() else {
            return Ok(NodeStatusDto {
                running: false,
                network: NET.name,
                height: 0,
                tip: String::new(),
                peers: 0,
                pending: 0,
                supply: 0,
                next_work: 0,
                mining: "off",
                hashes: 0,
                puzzle: None,
            });
        };
        let s = remote_status(n).map_err(|e| e.to_string())?;
        let puzzle = rime_cli::puzzle::status_json()
            .ok()
            .and_then(|j| serde_json::from_str::<serde_json::Value>(&j).ok());
        let mining = match s.mining {
            Mining::Off => "off",
            Mining::Paused => "paused",
            Mining::On => "on",
        };
        Ok(NodeStatusDto {
            running: true,
            network: NET.name,
            height: s.height,
            tip: hex_h48(&s.tip),
            peers: s.peers,
            pending: s.pending,
            supply: s.supply,
            next_work: s.next_work,
            mining,
            hashes: s.hashes,
            puzzle,
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn node_start(state: State<'_, SharedState>, mine: bool, threads: usize, fast: bool) -> Result<bool, String> {
    let st = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || {
        if running_node().is_some() {
            return Ok(true);
        }
        let mut started = st.node_started.lock().unwrap_or_else(|e| e.into_inner());
        if *started {
            return Ok(true);
        }
        let payouts = if mine {
            let Some((seed, _)) = st.unlocked_seed()? else {
                return Err("unlock or create your wallet before starting mining".into());
            };
            let net_seed = network_seed(&seed);
            Some(node::Payouts::derive(&st.wallet_str(), &net_seed, true).map_err(|e| e.to_string())?)
        } else {
            None
        };
        let peers: Vec<SocketAddr> = DEFAULT_SEED_PEER
            .to_socket_addrs()
            .ok()
            .into_iter()
            .flatten()
            .take(2)
            .collect();
        let cfg = node::Config {
            listen: "0.0.0.0:9333".parse().map_err(|e: std::net::AddrParseError| e.to_string())?,
            peers,
            mine: payouts,
            threads: threads.clamp(1, 64),
            fast,
            max_memory: None,
        };
        *started = true;
        let flag = Arc::clone(&st);
        thread::spawn(move || {
            if let Err(e) = node::run(cfg) {
                eprintln!("embedded node stopped: {e}");
            }
            *flag.node_started.lock().unwrap_or_else(|e| e.into_inner()) = false;
        });
        Ok(true)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn node_set_mining(on: bool) -> Result<bool, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let n = running_node().ok_or("node is not running")?;
        match node::call(n, &Msg::SetMining(on)) {
            Ok(Msg::Done(e)) if e.is_empty() => Ok(true),
            Ok(Msg::Done(e)) => Err(e),
            _ => Err("node did not respond".into()),
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn pool_mine_status(state: State<'_, SharedState>) -> Result<PoolMineStatusDto, String> {
    Ok(state.pool_miner.status())
}

#[tauri::command]
async fn pool_mine_start(
    state: State<'_, SharedState>, pool: String, address: String, threads: usize, fast: Option<bool>,
) -> Result<PoolMineStatusDto, String> {
    state.pool_miner.start(pool, address, threads, fast.unwrap_or(false))
}

#[tauri::command]
async fn pool_mine_stop(state: State<'_, SharedState>) -> Result<PoolMineStatusDto, String> {
    state.pool_miner.stop();
    Ok(state.pool_miner.status())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let base = app.path().app_data_dir().unwrap_or_else(|_| PathBuf::from("."));
            let default_dir = base.join(NET.name);
            let _ = fs::create_dir_all(&default_dir);
            rime_cli::store::set_default_dir(default_dir);
            let data_dir = rime_cli::store::dir();
            let _ = fs::create_dir_all(&data_dir);
            let wallet_path = data_dir.join("wallet");
            app.manage(Arc::new(AppState {
                wallet_path,
                data_dir,
                seed: Mutex::new(None),
                ops: Mutex::new(()),
                node_started: Mutex::new(false),
                pool_miner: PoolMiner::default(),
            }));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            wallet_summary,
            wallet_create,
            wallet_restore,
            wallet_unlock,
            wallet_lock,
            wallet_preview,
            wallet_send,
            wallet_phrase,
            wallet_passphrase,
            node_status,
            node_start,
            node_set_mining,
            pool_mine_status,
            pool_mine_start,
            pool_mine_stop,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Rime Wallet");
}
