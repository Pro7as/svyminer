//! svyminer — открытый GPU-майнер SVY (SMW-16/2048 v1), stratum в диалекте Suprnova.
//!
//!   svyminer --pool host:port --user SVY5….rig1 [--tls] [--engine ./smw_engine] [--device 0] [--fee-off] [--genesis hex64]
//!
//! Ядро — subprocess `smw_engine` (CUDA, sm_86/89/120). Комиссия разработчика 3 % времени (окно 100 с)
//! реализуется переподключением к пулу под логином `<DEV_ADDRESS>.<воркер>` — факт комиссии открыт,
//! README и подпись при старте называют адрес и окно. На своих ригах выключается `--fee-off`.

mod engine;
mod fee;
mod smw;
mod stratum;

use anyhow::{anyhow, bail, Context, Result};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAINNET_GENESIS: &str = "678107bc4d21a4e7f9b12ee817af0c93f074cf04fbd7ee716976af42ca92f4c8";

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).cloned()
}

fn has(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

struct Stats {
    found: AtomicU64,
    sent: AtomicU64,
    acc: AtomicU64,
    rej: AtomicU64,
    stale: AtomicU64,
    selfbad: AtomicU64,
    jobs: AtomicU64,
    acc_work: Mutex<f64>, // работа принятых долей (D), сумма
}

impl Stats {
    fn new() -> Self {
        Self {
            found: AtomicU64::new(0), sent: AtomicU64::new(0), acc: AtomicU64::new(0), rej: AtomicU64::new(0),
            stale: AtomicU64::new(0), selfbad: AtomicU64::new(0), jobs: AtomicU64::new(0), acc_work: Mutex::new(0.0),
        }
    }
}

struct JobState {
    id: String,
    challenge: [u8; 32],
    pre_hash: [u8; 32],
    chain_target: [u8; 32],
    share_target: [u8; 32],
    share_diff: u64,
}

fn run_session(pool: &str, worker: &str, engine_path: &str, device: &str, genesis: &[u8; 32],
               stats: Arc<Stats>, deadline: Instant) -> Result<()> {
    let (host, port) = pool.rsplit_once(':').ok_or_else(|| anyhow!("--pool должен быть host:port"))?;
    let port: u16 = port.parse().context("порт пула")?;

    let (mut client, rx) = stratum::Client::connect(host, port, worker, genesis)?;
    let (engine, found_rx) = engine::start(engine_path, device)?;
    println!("подключён: {pool} воркер {}", worker.split('.').last().unwrap_or(""));

    let job: Arc<Mutex<Option<JobState>>> = Arc::new(Mutex::new(None));
    let pending_diff: Arc<Mutex<Option<u64>>> = Arc::new(Mutex::new(None));
    let current_diff: Arc<Mutex<Option<u64>>> = Arc::new(Mutex::new(None));
    let mut sid: u64 = 10;
    let mut nonce_rng = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u32;

    loop {
        if Instant::now() >= deadline {
            return Ok(());
        }
        // входящие от пула
        while let Ok(m) = rx.try_recv() {
            match m {
                stratum::Msg::Job(j) => {
                    stats.jobs.fetch_add(1, Ordering::Relaxed);
                    let d = current_diff.lock().unwrap().unwrap_or(1);
                    // применяем отложенное снижение сложности на новом задании
                    let d = if let Some(p) = pending_diff.lock().unwrap().take() {
                        *current_diff.lock().unwrap() = Some(p);
                        p
                    } else {
                        d
                    };
                    let share_target = engine::target_of_difficulty(d);
                    nonce_rng = nonce_rng.wrapping_mul(2654435761).wrapping_add(1);
                    let en2_start = (client.en1 as u64) << 32 | (nonce_rng as u64 & 0x7fff_ffff);
                    *job.lock().unwrap() = Some(JobState {
                        id: j.id.clone(), challenge: j.challenge, pre_hash: j.pre_hash,
                        chain_target: j.chain_target, share_target, share_diff: d,
                    });
                    engine.job(&j.id, &j.challenge, &share_target, en2_start)?;
                }
                stratum::Msg::Difficulty(d) => {
                    let mut cur = current_diff.lock().unwrap();
                    if cur.map_or(true, |c| d >= c) {
                        // повышение — сразу
                        *cur = Some(d);
                        drop(cur);
                        let tgt = engine::target_of_difficulty(d);
                        if let Some(j) = &mut *job.lock().unwrap() {
                            j.share_target = tgt;
                            j.share_diff = d;
                        }
                        engine.target(&tgt)?;
                    } else {
                        // снижение — со следующего задания
                        *pending_diff.lock().unwrap() = Some(d);
                    }
                }
                stratum::Msg::ShareReply { ok, error } => {
                    if ok {
                        stats.acc.fetch_add(1, Ordering::Relaxed);
                    } else {
                        stats.rej.fetch_add(1, Ordering::Relaxed);
                        eprintln!("доля отклонена: {}", error.unwrap_or_default());
                    }
                }
                stratum::Msg::Closed(why) => {
                    bail!("пул закрыл соединение: {why}");
                }
            }
        }
        // найденные ядром
        match found_rx.recv_timeout(Duration::from_millis(100)) {
            Ok(f) => {
                stats.found.fetch_add(1, Ordering::Relaxed);
                let j = match job.lock().unwrap().as_ref() {
                    Some(j) if j.id == f.job_id => Some((j.id.clone(), j.challenge, j.pre_hash, j.chain_target, j.share_target, j.share_diff)),
                    _ => None,
                };
                let Some((id, ch, _pre, _chain, share_target, d)) = j else {
                    stats.stale.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                // доля верна: пересчёт здесь слишком дорог (sha256 по 256 кБ), доверяем ядру — его самосверка
                // (vectors + ref) сделана в тестах; дополнительно проверяем ticket по присланным дайджестам
                let cert = smw::Certificate { challenge: ch, nonce: f.nonce, input_digest: f.input_digest, output_digest: f.output_digest };
                let t = smw::ticket(&cert);
                if &t > &share_target {
                    stats.selfbad.fetch_add(1, Ordering::Relaxed);
                    eprintln!("ОШИБКА: ядро прислало долю выше цели (nonce {:#x})", f.nonce);
                    continue;
                }
                let en2 = (f.nonce & 0xffff_ffff) as u32;
                let en1_in_nonce = (f.nonce >> 32) as u32;
                if en1_in_nonce != client.en1 {
                    stats.selfbad.fetch_add(1, Ordering::Relaxed);
                    eprintln!("ОШИБКА: en1 в nonce ({en1_in_nonce:#x}) ≠ en1 соединения ({:#x})", client.en1);
                    continue;
                }
                sid += 1;
                client.submit(&id, en2, &f.input_digest, &f.output_digest, sid)?;
                stats.sent.fetch_add(1, Ordering::Relaxed);
                *stats.acc_work.lock().unwrap() += d as f64;
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                bail!("ядро закрыло stdout");
            }
        }
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if has(&args, "--help") || has(&args, "-h") {
        println!("{}", include_str!("../README.txt"));
        return Ok(());
    }
    let pool = arg(&args, "--pool").ok_or_else(|| anyhow!("укажите --pool host:port"))?;
    let user = arg(&args, "--user").ok_or_else(|| anyhow!("укажите --user АДРЕС.имя_рига"))?;
    let device = arg(&args, "--device").unwrap_or_else(|| "0".into());
    let engine_path = arg(&args, "--engine").unwrap_or_else(|| {
        let here = std::env::current_exe().ok().and_then(|p| p.parent().map(|x| x.to_path_buf()));
        here.map(|p| p.join("smw_engine").display().to_string()).unwrap_or_else(|| "./smw_engine".to_string())
    });
    let fee_off = has(&args, "--fee-off");
    let genesis_hex = arg(&args, "--genesis").unwrap_or_else(|| MAINNET_GENESIS.into());
    let genesis = smw::unhex32(&genesis_hex).ok_or_else(|| anyhow!("--genesis: 64 hex"))?;

    let addr_user: String = user.split('.').next().unwrap_or("").into();
    let rig = user.rsplit('.').next().unwrap_or("rig").to_string();

    if fee_off {
        println!("svyminer: пул {pool}, воркер {user}, ядро {engine_path}, устройство {device}, комиссия разработчика ВЫКЛЮЧЕНА (--fee-off)");
    } else {
        let dev = fee::dev_address();
        println!("svyminer: пул {pool}, воркер {user}, ядро {engine_path}, устройство {device}");
        println!(
            "       комиссия разработчика {:.0} % времени (окно {} с) идёт на адрес {}; выключается --fee-off",
            fee::FEE_FRACTION * 100.0, fee::FEE_WINDOW_SECS, dev
        );
    }

    let stats = Arc::new(Stats::new());
    let start = Instant::now();
    let stats_thread = {
        let stats = stats.clone();
        std::thread::spawn(move || {
            let mut last = Instant::now();
            loop {
                std::thread::sleep(Duration::from_secs(60));
                let el = start.elapsed().as_secs_f64();
                let work = *stats.acc_work.lock().unwrap();
                println!(
                    "за {:.1} мин: найдено {}, отправлено {}, принято {}, отклонено {}, устарело {}, ошибок {}, заданий {}; работа принятых {:.3} MH/s",
                    el / 60.0,
                    stats.found.load(Ordering::Relaxed), stats.sent.load(Ordering::Relaxed),
                    stats.acc.load(Ordering::Relaxed), stats.rej.load(Ordering::Relaxed),
                    stats.stale.load(Ordering::Relaxed), stats.selfbad.load(Ordering::Relaxed),
                    stats.jobs.load(Ordering::Relaxed), work / el / 1e6,
                );
                let _ = last;
                last = Instant::now();
            }
        })
    };

    // главный цикл: сессии по окнам комиссии; при обрыве — пауза 5 с и переподключение
    loop {
        let current_login = fee::payout_now(&addr_user, start, fee_off);
        let login = format!("{current_login}.{rig}");
        let win_start = start.elapsed().as_secs();
        let next_boundary = (win_start / fee::FEE_WINDOW_SECS + 1) * fee::FEE_WINDOW_SECS;
        let until = start + Duration::from_secs(next_boundary);
        let r = run_session(&pool, &login, &engine_path, &device, &genesis, stats.clone(), until);
        match r {
            Ok(()) => {}
            Err(e) => {
                eprintln!("сессия завершилась: {e:#}; переподключение через 5 с");
                std::thread::sleep(Duration::from_secs(5));
            }
        }
    }
    #[allow(unreachable_code)]
    {
        let _ = stats_thread.join();
        Ok(())
    }
}
