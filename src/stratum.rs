//! Клиент stratum SMW (диалект Suprnova). Чтение — в отдельном потоке, работа идёт каналом.
//! Протокол — `D:\aiОБЗОР\svy\реверс\ПРОТОКОЛ-STRATUM-SUPRNOVA.md`:
//!   subscribe → [[set_difficulty, notify], en1 8 hex, 4]
//!   authorize [логин, пароль]
//!   notify [job, challenge, pre_hash, высота, цель сети, clean, parent_hash] (hex без 0x)
//!   set_difficulty [D]     D = ожидаемое число попыток; цель ⌊(2²⁵⁶−1)/D⌋
//!   submit [логин, job, en2 (8 hex), input_digest, output_digest]
//!
//! irisminer откладывает СНИЖЕНИЕ сложности до следующего notify («strict next-notify pools»); повышение
//! применяет сразу — повторяем.

use crate::smw::challenge as compute_challenge;
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::sync::mpsc::{channel, Receiver};
use std::time::Duration;

pub struct StratumJob {
    pub id: String,
    pub challenge: [u8; 32],
    pub pre_hash: [u8; 32],
    pub height: u64,
    pub chain_target: [u8; 32],
    pub clean: bool,
}

pub enum Msg {
    Job(StratumJob),
    Difficulty(u64),     // D
    ShareReply { ok: bool, error: Option<String> },
    Closed(String),
}

pub struct Client {
    sock: TcpStream,
    pub en1: u32,         // 4 байта от сервера (старшие 32 бита nonce)
    pub worker: String,
}

fn write_line(sock: &mut TcpStream, v: &Value) -> Result<()> {
    let mut s = v.to_string();
    s.push('\n');
    sock.write_all(s.as_bytes())?;
    Ok(())
}

fn hex32(s: &str) -> Result<[u8; 32]> {
    if s.len() != 64 {
        bail!("hex32: не 64 знака: {s}");
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).with_context(|| format!("hex32 байт {i}"))?;
    }
    Ok(out)
}

impl Client {
    pub fn connect(host: &str, port: u16, worker: &str, genesis: &[u8; 32]) -> Result<(Client, Receiver<Msg>)> {
        let mut sock = TcpStream::connect((host, port)).with_context(|| format!("подключение к stratum {host}:{port}"))?;
        sock.set_read_timeout(Some(Duration::from_secs(20)))?;
        let mut reader = BufReader::new(sock.try_clone()?);

        write_line(&mut sock, &json!({ "id": 1, "method": "mining.subscribe", "params": ["svyminer/0.1"] }))?;
        let mut line = String::new();
        reader.read_line(&mut line)?;
        let sub: Value = serde_json::from_str(line.trim()).context("ответ на subscribe не JSON")?;
        let res = sub["result"].as_array().ok_or_else(|| anyhow!("subscribe отклонён: {sub}"))?;
        let en1_hex = res.get(1).and_then(|v| v.as_str()).ok_or_else(|| anyhow!("нет en1: {sub}"))?;
        if en1_hex.len() != 8 {
            bail!("extranonce1 не 8 hex: {en1_hex}");
        }
        let en1 = u32::from_str_radix(en1_hex, 16).context("en1 не hex")?;
        let en2_size = res.get(2).and_then(|v| v.as_u64()).unwrap_or(0);
        if en2_size != 4 {
            bail!("extranonce2_size = {en2_size}, нужен 4");
        }

        write_line(&mut sock, &json!({ "id": 2, "method": "mining.authorize", "params": [worker, "x"] }))?;
        line.clear();
        reader.read_line(&mut line)?;
        let auth: Value = serde_json::from_str(line.trim()).context("ответ на authorize не JSON")?;
        if auth["result"].as_bool() != Some(true) {
            bail!("authorize отклонён: {auth}");
        }
        sock.set_read_timeout(Some(Duration::from_secs(1800)))?;

        let (tx, rx) = channel();
        let genesis = *genesis;
        std::thread::spawn(move || loop {
            let mut l = String::new();
            match reader.read_line(&mut l) {
                Ok(0) => {
                    let _ = tx.send(Msg::Closed("сервер закрыл соединение".into()));
                    return;
                }
                Ok(_) => {
                    let v: Value = match serde_json::from_str(l.trim()) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    let method = v["method"].as_str().unwrap_or("");
                    let out = match method {
                        "mining.notify" => {
                            let p = v["params"].as_array();
                            match p {
                                Some(p) if p.len() >= 6 => {
                                    let (id, ch, pre, h, tgt, clean) = (
                                        p[0].as_str(), p[1].as_str(), p[2].as_str(),
                                        p[3].as_u64(), p[4].as_str(), p[5].as_bool().unwrap_or(true),
                                    );
                                    match (id, ch, pre, h, tgt) {
                                        (Some(id), Some(ch), Some(pre), Some(h), Some(tgt)) => {
                                            match (hex32(ch), hex32(pre), hex32(tgt)) {
                                                (Ok(ch_b), Ok(pre_b), Ok(tgt_b)) => {
                                                    // сверка challenge: защита от подменного пула («wrong chain or pool tampering»)
                                                    if compute_challenge(&genesis, &pre_b) != ch_b {
                                                        Some(Msg::Closed(format!("challenge пула не совпал с пересчётом по pre_hash (job {id}): подмена цепи или ошибка пула")))
                                                    } else {
                                                        Some(Msg::Job(StratumJob { id: id.to_string(), challenge: ch_b, pre_hash: pre_b, height: h, chain_target: tgt_b, clean }))
                                                    }
                                                }
                                                _ => None,
                                            }
                                        }
                                        _ => None,
                                    }
                                }
                                _ => None,
                            }
                        }
                        "mining.set_difficulty" => v["params"].as_array().and_then(|p| p.get(0))
                            .and_then(|d| d.as_u64().or_else(|| d.as_f64().map(|x| x as u64)))
                            .map(Msg::Difficulty),
                        _ => {
                            if v.get("id").is_some() && v["method"].is_null() {
                                Some(Msg::ShareReply {
                                    ok: v["result"].as_bool() == Some(true),
                                    error: (!v["error"].is_null()).then(|| v["error"].to_string()),
                                })
                            } else {
                                None
                            }
                        }
                    };
                    if let Some(m) = out {
                        if tx.send(m).is_err() {
                            return;
                        }
                    }
                }
                Err(e) => {
                    let _ = tx.send(Msg::Closed(format!("{e}")));
                    return;
                }
            }
        });

        Ok((Client { sock, en1, worker: worker.to_string() }, rx))
    }

    /// Отправка доли: nonce = en1 << 32 | en2 (en2 — младшие 32 бита, hex без 0x).
    pub fn submit(&mut self, job_id: &str, en2: u32, input_digest: &[u8; 32], output_digest: &[u8; 32], id: u64) -> Result<()> {
        write_line(&mut self.sock, &json!({
            "id": id,
            "method": "mining.submit",
            "params": [self.worker, job_id, format!("{en2:08x}"), hex(input_digest), hex(output_digest)]
        }))
    }
}

pub fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}
