//! SMW-16/2048 v1 (MX10, n = 16) — перенос из узла Solvyren без изменений логики:
//! `chain-core/node/src/gpu_pow_mx10.rs` (compute, ticket, challenge_from_pre_hash, verify_pre_hash),
//! `smw_activation.rs` (форма 16 × 2048), исходник main 57ffe40 (= mainnet-node-52780).
//! Отличие одно — ускорение без смены результата: первый 64-байтный блок BLAKE2s (домен ‖ challenge ‖ часть
//! nonce) одинаков для всех 2048 счётчиков, поэтому состояние после него считается раз на nonce
//! (`Blake2s256::clone`). Сверка бит в бит — тесты внизу (векторы узла и майнера).

use blake2::{Blake2s256, Digest as _};
use sha2::Sha256;

pub const VERSION: u8 = 10;
pub const CERTIFICATE_BYTES: usize = 105;
pub const CHALLENGE_DOMAIN: &[u8] = b"SVY-POW-MX10-CHALLENGE\0";
pub const INPUT_DOMAIN: &[u8] = b"SVY-POW-MX10-INPUT\0";
pub const COMMIT_DOMAIN: &[u8] = b"SVY-POW-MX10-COMMIT\0";
pub const TICKET_DOMAIN: &[u8] = b"SVY-POW-MX10-TICKET\0";
/// `workAlgorithm` задания узла для SMW-16/2048 v1 (`chain_spec::MX10_WORK_ALGORITHM`).
pub const WORK_ALGORITHM: &str = "25cdf8f5acd57e409d8324c71c15b271314e4effd3ef2ca75ff2c897d2275d17";
pub const N: usize = 16;
pub const K: usize = 2048;

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// challenge = SHA-256(CHALLENGE_DOMAIN ‖ 10 ‖ genesis ‖ pre_hash).
pub fn challenge(genesis: &[u8; 32], pre_hash: &[u8; 32]) -> [u8; 32] {
    sha256(&[CHALLENGE_DOMAIN, &[VERSION], genesis, pre_hash])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    pub challenge: [u8; 32],
    pub nonce: u64,
    pub input_digest: [u8; 32],
    pub output_digest: [u8; 32],
}

impl Certificate {
    /// SCALE-кортеж (u8, [u8;32], u64 LE, [u8;32], [u8;32]) — 105 байт, как `encode_fixed` узла.
    pub fn encode(&self) -> [u8; CERTIFICATE_BYTES] {
        let mut out = [0u8; CERTIFICATE_BYTES];
        out[0] = VERSION;
        out[1..33].copy_from_slice(&self.challenge);
        out[33..41].copy_from_slice(&self.nonce.to_le_bytes());
        out[41..73].copy_from_slice(&self.input_digest);
        out[73..105].copy_from_slice(&self.output_digest);
        out
    }

    pub fn decode(b: &[u8]) -> Option<Certificate> {
        if b.len() != CERTIFICATE_BYTES || b[0] != VERSION {
            return None;
        }
        Some(Certificate {
            challenge: b[1..33].try_into().ok()?,
            nonce: u64::from_le_bytes(b[33..41].try_into().ok()?),
            input_digest: b[41..73].try_into().ok()?,
            output_digest: b[73..105].try_into().ok()?,
        })
    }
}

/// ticket = SHA-256(TICKET_DOMAIN ‖ f ‖ SHA-256(COMMIT_DOMAIN ‖ f)), f = challenge ‖ nonce_le ‖ in ‖ out.
/// Сравнивается с целью как 32-байтное big-endian число (≤ включительно).
pub fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 { return None; }
    let mut out = [0u8; 32];
    for i in 0..32 { out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?; }
    Some(out)
}

pub fn ticket(c: &Certificate) -> [u8; 32] {
    let nonce = c.nonce.to_le_bytes();
    let f: [&[u8]; 4] = [&c.challenge, &nonce, &c.input_digest, &c.output_digest];
    let commit = sha256(&[COMMIT_DOMAIN, f[0], f[1], f[2], f[3]]);
    sha256(&[TICKET_DOMAIN, f[0], f[1], f[2], f[3], &commit])
}

/// Полный пересчёт попытки: 2·16·2048 значений из BLAKE2s, SHA-256 входа, C = A·Bᵀ (i32), SHA-256 выхода.
pub fn compute(challenge: &[u8; 32], nonce: u64) -> Certificate {
    let elements = 2 * N * K;
    let mut values = vec![0i32; elements];
    let mut base = Blake2s256::new();
    base.update(INPUT_DOMAIN);
    base.update(challenge);
    base.update(nonce.to_le_bytes());
    base.update((N as u32).to_le_bytes());
    base.update((K as u32).to_le_bytes());
    let mut input = Sha256::new();
    let mut bytes = [0u8; 128];
    for counter in 0..(elements / 32) as u32 {
        let mut h = base.clone();
        h.update(counter.to_le_bytes());
        let out = h.finalize();
        for (i, b) in out.iter().enumerate() {
            let v = (*b as i32) - 128; // map_byte: 0..=255 → −128..=127, не i8
            values[counter as usize * 32 + i] = v;
            bytes[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        input.update(bytes);
    }
    let mut output = Sha256::new();
    for row in 0..N {
        let a = &values[row * K..(row + 1) * K];
        for col in 0..N {
            let b = &values[(N + col) * K..(N + col + 1) * K];
            let mut dot = 0i32;
            for k in 0..K {
                dot += a[k] * b[k];
            }
            output.update(dot.to_le_bytes());
        }
    }
    Certificate { challenge: *challenge, nonce, input_digest: input.finalize().into(), output_digest: output.finalize().into() }
}

#[derive(Debug, PartialEq, Eq)]
pub enum VerifyError {
    InvalidEncoding,
    ChallengeMismatch,
    AboveTarget,
    WorkMismatch,
}

/// Порядок узла (T2): разбор и версия → challenge → ticket по заявленным полям против цели → полный пересчёт.
pub fn verify(challenge: &[u8; 32], seal: &[u8], target: &[u8; 32]) -> Result<[u8; 32], VerifyError> {
    let c = Certificate::decode(seal).ok_or(VerifyError::InvalidEncoding)?;
    if &c.challenge != challenge {
        return Err(VerifyError::ChallengeMismatch);
    }
    let t = ticket(&c);
    if &t > target {
        return Err(VerifyError::AboveTarget);
    }
    let calc = compute(challenge, c.nonce);
    if calc.input_digest != c.input_digest || calc.output_digest != c.output_digest {
        return Err(VerifyError::WorkMismatch);
    }
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hx(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// Вектор узла `mx10_fixed_vectors_python_hashlib` для n = 16 и challenge-вектор оттуда же.
    #[test]
    fn node_fixed_vector() {
        let c = compute(&[0; 32], 7);
        assert_eq!(hx(&c.input_digest), "3184c893ff6f9eb5303277b834df2e3fc0c290c29e8a148a46c5c145093961c5");
        assert_eq!(hx(&c.output_digest), "30bfe89cb3fc5ce7a4c37e0fbfd47fa6cb0859272347bba6737ce9cee70a7dbf");
        assert_eq!(hx(&ticket(&c)), "2c483ea905c9f360bac61e5e141124293e0dee21447e88a7430a3838a62a7bc0");
        assert_eq!(hx(&challenge(&[7; 32], &[1; 32])), "66b3d26dca3e62c429f2a263c450381e2c95f60afad767e0f1f42755c15a40e0");
    }

    /// Векторы ядра майнера (`майнер\cuda\vectors.txt`, сделаны эталоном Python, сверенным с узлом):
    /// строка «challenge nonce input output ticket».
    #[test]
    fn miner_vectors() {
        let text = include_str!("../tests/vectors.txt");
        let mut n = 0;
        for line in text.lines().filter(|l| !l.trim().is_empty() && !l.starts_with('#')) {
            let p: Vec<&str> = line.split_whitespace().collect();
            let ch: [u8; 32] = unhex(p[0]).try_into().unwrap();
            let nonce: u64 = p[1].parse().unwrap();
            let c = compute(&ch, nonce);
            assert_eq!(hx(&c.input_digest), p[2], "nonce {nonce}");
            assert_eq!(hx(&c.output_digest), p[3], "nonce {nonce}");
            assert_eq!(hx(&ticket(&c)), p[4], "nonce {nonce}");
            n += 1;
        }
        assert!(n >= 10, "векторов {n}");
    }

    /// Печати настоящих блоков основной сети (`пул\проверка\mainnet_seals.py`: challenge сверен с pre_hash
    /// заголовка): пересчёт даёт ровно их дайджесты.
    #[test]
    fn mainnet_seals() {
        let mut n = 0;
        for line in include_str!("../tests/mainnet_seals.txt").lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()) {
            let p: Vec<&str> = line.split_whitespace().collect();
            let ch: [u8; 32] = unhex(p[1]).try_into().unwrap();
            let c = compute(&ch, p[2].parse().unwrap());
            assert_eq!((hx(&c.input_digest), hx(&c.output_digest)), (p[3].to_string(), p[4].to_string()), "блок {}", p[0]);
            n += 1;
        }
        assert!(n >= 5);
    }

    /// Отрицательные: чужой challenge, порча дайджеста, версия 2, длина, цель ниже ticket — в порядке узла.
    #[test]
    fn verify_rejects() {
        let ch = challenge(&[7; 32], &[1; 32]);
        let c = compute(&ch, 42);
        let seal = c.encode();
        let t = ticket(&c);
        assert_eq!(verify(&ch, &seal, &t), Ok(t));
        assert_eq!(verify(&ch, &seal, &[0xff; 32]), Ok(t));
        let mut below = t;
        let i = below.iter().rposition(|&b| b > 0).unwrap();
        below[i] -= 1;
        assert_eq!(verify(&ch, &seal, &below), Err(VerifyError::AboveTarget));
        assert_eq!(verify(&challenge(&[7; 32], &[2; 32]), &seal, &[0xff; 32]), Err(VerifyError::ChallengeMismatch));
        for off in [41usize, 73, 104] {
            let mut bad = seal;
            bad[off] ^= 1;
            assert_eq!(verify(&ch, &bad, &[0xff; 32]), Err(VerifyError::WorkMismatch), "байт {off}");
        }
        let mut v2 = seal;
        v2[0] = 2;
        assert_eq!(verify(&ch, &v2, &[0xff; 32]), Err(VerifyError::InvalidEncoding));
        assert_eq!(verify(&ch, &seal[..104], &[0xff; 32]), Err(VerifyError::InvalidEncoding));
        assert_eq!(Certificate::decode(&seal).unwrap(), c);
    }
}
