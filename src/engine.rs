//! Запуск ядра CUDA (`smw_engine`) как отдельного процесса. Протокол (stdin/stdout, строками):
//!   stdin:  job <job_id> <challenge hex64> <target hex64> <nonce_start>  — новая работа
//!           target <hex64>                                               — смена цели доли (vardiff)
//!           stop | quit
//!   stdout: found <job_id> <nonce_dec> <input_digest hex64> <output_digest hex64> <ticket hex64>
//!   stderr: engine: * / rate <MH/s>
//!
//! Подробности в `D:\aiОБЗОР\svy\майнер\cuda\smw_engine.cu`. Бинарник ядра собран отдельно (sm_86/89/120).

use anyhow::{anyhow, bail, Context, Result};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};

pub struct Found {
    pub job_id: String,
    pub nonce: u64,
    pub input_digest: [u8; 32],
    pub output_digest: [u8; 32],
}

pub struct Engine {
    stdin: Arc<Mutex<ChildStdin>>,
    child: Child,
    pub last_rate_mhs: Arc<Mutex<f64>>,   // последний замер ядра MH/s (из stderr)
}

pub fn start(engine_path: &str, device: &str) -> Result<(Engine, Receiver<Found>)> {
    let mut child = Command::new(engine_path)
        .args(["--device", device])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("запуск ядра {engine_path}"))?;
    let stdin = child.stdin.take().ok_or_else(|| anyhow!("нет stdin ядра"))?;
    let stdout = child.stdout.take().ok_or_else(|| anyhow!("нет stdout ядра"))?;
    let stderr = child.stderr.take().ok_or_else(|| anyhow!("нет stderr ядра"))?;
    let last_rate = Arc::new(Mutex::new(0.0f64));
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let r = BufReader::new(stdout);
        for line in r.lines().flatten() {
            let p: Vec<&str> = line.split_whitespace().collect();
            if p.len() == 6 && p[0] == "found" {
                let nonce: u64 = match p[2].parse() {
                    Ok(n) => n,
                    Err(_) => continue,
                };
                let ind = match crate::smw::unhex32(p[3]) {
                    Some(b) => b,
                    None => continue,
                };
                let outd = match crate::smw::unhex32(p[4]) {
                    Some(b) => b,
                    None => continue,
                };
                let _ = tx.send(Found { job_id: p[1].to_string(), nonce, input_digest: ind, output_digest: outd });
            }
        }
    });
    {
        let last_rate = last_rate.clone();
        std::thread::spawn(move || {
            let r = BufReader::new(stderr);
            for line in r.lines().flatten() {
                let s = line.trim();
                if let Some(rest) = s.strip_prefix("rate ") {
                    if let Some(val) = rest.split_whitespace().next().and_then(|x| x.parse::<f64>().ok()) {
                        *last_rate.lock().unwrap() = val;
                    }
                }
                eprintln!("engine: {s}");
            }
        });
    }
    Ok((Engine { stdin: Arc::new(Mutex::new(stdin)), child, last_rate_mhs: last_rate }, rx))
}

impl Engine {
    pub fn cmd(&self, s: &str) -> Result<()> {
        let mut st = self.stdin.lock().unwrap();
        st.write_all(s.as_bytes())?;
        st.write_all(b"\n")?;
        st.flush()?;
        Ok(())
    }

    pub fn job(&self, id: &str, challenge: &[u8; 32], target: &[u8; 32], nonce_start: u64) -> Result<()> {
        self.cmd(&format!("job {id} {} {} {nonce_start}", hex(challenge), hex(target)))
    }

    pub fn target(&self, target: &[u8; 32]) -> Result<()> {
        self.cmd(&format!("target {}", hex(target)))
    }

    pub fn stop(&mut self) {
        let _ = self.cmd("stop");
        std::thread::sleep(std::time::Duration::from_millis(500));
        let _ = self.cmd("quit");
        std::thread::sleep(std::time::Duration::from_millis(300));
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Цель доли по D: ⌊(2²⁵⁶−1)/D⌋, big-endian.
pub fn target_of_difficulty(d: u64) -> [u8; 32] {
    if d == 0 {
        return [0xff; 32];
    }
    let mut out = [0u8; 32];
    let mut rem: u128 = 0;
    for b in out.iter_mut() {
        let cur = (rem << 8) | 0xff;
        *b = (cur / d as u128) as u8;
        rem = cur % d as u128;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn target_d1_is_all_ff() {
        assert_eq!(target_of_difficulty(1), [0xff; 32]);
    }
    #[test]
    fn target_d500k_matches_suprnova_sample() {
        // живое число Suprnova: D = 500 000 → цель 0000218def41…
        let t = target_of_difficulty(500_000);
        assert_eq!(&t[..6], &[0x00, 0x00, 0x21, 0x8d, 0xef, 0x41]);
    }
}
