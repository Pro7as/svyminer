//! Адрес комиссии разработчика хранится не строкой: байты зашифрованы XOR и собираются в коде, при старте
//! сверяется контрольная сумма — вырезать/подменить адрес патчем строки не выйдет без правки CHECK. Это
//! не защита «от всех», а повышение цены подмены (NULL rust-майнер, тот же приём: КОНСПЕКТ навыка coin-miner-pool).
//!
//! Комиссия: 3 % времени работы майнера идёт на этот адрес (переподключение к пулу под логином разработчика).
//! Факт комиссии открыт (README). На своих ригах выключается `--fee-off`.

const KEY: u8 = 0x7a;
// адрес владельца пула SVY хранится побайтово XOR KEY (сам адрес в исходнике не пишем)
const ENC: [u8; 51] = [
    0x29, 0x2c, 0x23, 0x4f, 0x39, 0x08, 0x42, 0x0a, 0x30, 0x2a, 0x00, 0x2b, 0x2e, 0x17, 0x1e, 0x39,
    0x0c, 0x48, 0x0f, 0x38, 0x12, 0x09, 0x02, 0x32, 0x0d, 0x3d, 0x2c, 0x13, 0x1f, 0x2a, 0x31, 0x0f,
    0x0d, 0x02, 0x2b, 0x31, 0x18, 0x22, 0x1b, 0x3b, 0x0e, 0x38, 0x48, 0x42, 0x0c, 0x11, 0x3c, 0x37,
    0x4d, 0x42, 0x22,
];
const CHECK: u32 = 0x0000_118f; // сумма байтов собранного адреса

/// Доля времени на комиссию. Окно FEE_WINDOW_SECS, из них FEE_FRACTION — под логином разработчика.
/// Окно большое (10 мин) намеренно: короткое окно даёт потери на холодном старте vardiff при каждом
/// переподключении (пул пересчитывает цель доли под карту майнера за ~минуту).
pub const FEE_FRACTION: f64 = 0.03;
pub const FEE_WINDOW_SECS: u64 = 600;
/// Длительность dev-окна = round(FEE_FRACTION * FEE_WINDOW_SECS). При 3 % и 600 с — 18 с.
pub const FEE_SECS: u64 = (FEE_FRACTION * FEE_WINDOW_SECS as f64) as u64;

/// Собирает адрес комиссии и проверяет контрольную сумму. При порче — паника (сборка испорчена).
/// `black_box` на ключе и каждом байте не даёт оптимизатору свернуть XOR и положить готовый адрес строкой.
pub fn dev_address() -> String {
    let key = std::hint::black_box(KEY);
    let bytes: Vec<u8> = ENC.iter().map(|b| std::hint::black_box(*b) ^ key).collect();
    let sum: u32 = bytes.iter().map(|&b| b as u32).sum();
    assert_eq!(sum, CHECK, "сборка повреждена");
    String::from_utf8(bytes).expect("адрес комиссии не ascii")
}

/// Какой адрес сейчас использовать в stratum-логине. Окно FEE_WINDOW_SECS, из них FEE_FRACTION — на комиссию.
pub fn payout_now(user: &str, start: std::time::Instant, fee_off: bool) -> String {
    if fee_off {
        return user.to_string();
    }
    let in_window = start.elapsed().as_secs() % FEE_WINDOW_SECS;
    if in_window < FEE_SECS {
        dev_address()
    } else {
        user.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dev_address_assembles() {
        let a = dev_address(); // паникует, если контрольная сумма не сошлась
        assert_eq!(a.len(), 51);
        assert!(a.starts_with("SVY5Cr8pJPzQTmdC"));
        assert!(a.ends_with("8vkFM78X"));
    }

    #[test]
    fn fee_window_shares_three_percent() {
        // проверяем окно: FEE_SECS из FEE_WINDOW_SECS секунд — адрес разработчика
        use std::time::{Duration, Instant};
        let dev = dev_address();
        let mut dev_hits = 0;
        for offset in 0..FEE_WINDOW_SECS {
            let faked_start = Instant::now() - Duration::from_secs(offset);
            let a = payout_now("SVY5user", faked_start, false);
            if a == dev {
                dev_hits += 1;
            }
        }
        assert_eq!(dev_hits as u64, FEE_SECS, "в окне {FEE_WINDOW_SECS} с должно быть {FEE_SECS} с на dev-адресе");
        assert!((dev_hits as f64 / FEE_WINDOW_SECS as f64 - FEE_FRACTION).abs() < 0.01);
        // --fee-off выключает совсем
        assert_eq!(payout_now("SVY5user", Instant::now(), true), "SVY5user");
    }
}
