# svyminer

Open-source GPU miner for **Solvyren** (SVY) — PoW algorithm SMW-16/2048 v1 (BLAKE2s → 16×2048
matrices → SHA-256). Rust wrapper + CUDA kernel, Suprnova-dialect stratum.

[English](#english) · [Русский](#русский)

---

## English

**Dev fee: 3 %.** In every 600-second window, 18 seconds are mined under the author's pool login
(address `SVY5Cr8pJPzQTmdCv2uBhsxHwGViePKuwxQKbXaAtB28vkFM78X`), the remaining 582 seconds — under
yours. The fee is announced in the log on every start-up. Disable it on your own rigs with
`--fee-off` — a plain boolean flag (no argument, no environment variable). See [`src/fee.rs`](src/fee.rs).

### Download — Linux x86_64

Pre-built binaries for every release are published on the [Releases page][releases]. The 0.1.0
set contains:

* `svyminer` — Rust wrapper, musl-static.
* `smw_engine` — CUDA kernel, compiled for sm_86, sm_89 and sm_120 with a PTX fallback.
* `vectors.txt` — kernel self-test vectors.
* `SHA256SUMS` — manifest, verify with `sha256sum -c SHA256SUMS`.

**Windows:** the CUDA kernel `smw_engine.exe` is not yet built for Windows. Until the 0.2.0 drop,
Windows users should run this Linux build under WSL2.

[releases]: https://github.com/Pro7as/svyminer/releases

### Quick start

```
chmod +x svyminer smw_engine
./svyminer --pool svy.begemod.xyz:3480 --user SVY5…your_address.rig1
```

### Options

```
--pool host:port         Pool address, e.g. svy.begemod.xyz:3480
--user ADDRESS.rig_name  Your SVY address + a worker name
--device N               GPU index (default 0)
--engine path            Path to smw_engine (default: beside svyminer)
--fee-off                Disable the 3 % dev fee (your rigs only)
--genesis hex64          Custom chain genesis (testnet)
```

### Build from source

```
cargo build --release --target x86_64-unknown-linux-musl
```

Release profile is `lto="fat"`, `strip=true`, `panic="abort"`, `codegen-units=1`. Add
`--remap-path-prefix` to scrub local paths out of the binary:

```
RUSTFLAGS='--remap-path-prefix=$HOME/.cargo=/cargo --remap-path-prefix=$HOME=/build' \
  cargo build --release --target x86_64-unknown-linux-musl
```

The CUDA kernel is built separately — see [`kernels/build.sh`](kernels/build.sh). It needs
`nvcc 12.9+` with `g++-14` (WSL/Linux). Example:

```
cd kernels && mkdir -p bin && bash build.sh smw_v5.cu smw_engine -DFMA_ADDS=0 -DB2FMA=0 -DB2HOIST=1
```

The resulting `kernels/bin/smw_engine` goes next to `svyminer`.

### Expected speed

| GPU | Power | Hashrate |
|---|---|---|
| NVIDIA RTX 5080 | 320 W | ~2.14 MH/s |

### Safety

The miner connects only to your pool, does not touch the clipboard, browser or wallet files, and
does not require administrator rights. If something calling itself "svyminer" asks you to disable
antivirus system-wide, run as administrator, or hand over a seed phrase — that is not this miner.
Always verify downloaded binaries against `SHA256SUMS` on the Releases page.

### Links

* Pool & stats: <https://svy.begemod.xyz>
* Explorer: <https://scan.solvyren.com/explorer>
* Project site: <https://solvyren.com/>

### License

MIT. See [LICENSE](LICENSE).

### Reporting vulnerabilities

See [SECURITY.md](SECURITY.md).

---

## Русский

**Комиссия разработчика — 3 %.** В каждом окне 600 с 18 с майнинг идёт под логином автора
(адрес `SVY5Cr8pJPzQTmdCv2uBhsxHwGViePKuwxQKbXaAtB28vkFM78X`), остальные 582 с — под вашим.
Комиссия объявляется в журнале при каждом запуске. Выключается ключом `--fee-off` на своих
ригах (булев флаг, без аргумента и без переменной окружения). См. [`src/fee.rs`](src/fee.rs).

### Скачать — Linux x86_64

Готовые бинарники каждого выпуска — на странице [Releases][releases-ru]. В наборе 0.1.0:

* `svyminer` — обвязка на Rust, musl-статический.
* `smw_engine` — CUDA-ядро, собрано под sm_86, sm_89 и sm_120, с PTX для будущих поколений.
* `vectors.txt` — эталонные векторы selftest ядра.
* `SHA256SUMS` — список сумм, проверка `sha256sum -c SHA256SUMS`.

**Windows:** CUDA-ядро `smw_engine.exe` ещё не собрано. До выпуска 0.2.0 Windows-пользователям —
запуск этого набора через WSL2.

[releases-ru]: https://github.com/Pro7as/svyminer/releases

### Быстрый старт

```
chmod +x svyminer smw_engine
./svyminer --pool svy.begemod.xyz:3480 --user SVY5…ваш_адрес.rig1
```

### Ключи

```
--pool host:port         Адрес пула, например svy.begemod.xyz:3480
--user АДРЕС.имя_рига    Ваш SVY-адрес + имя воркера
--device N               Номер видеокарты (по умолчанию 0)
--engine путь            Путь до smw_engine (по умолчанию — рядом со svyminer)
--fee-off                Выключить комиссию 3 % (только для своих ригов)
--genesis hex64          Другой генезис (тестовая цепь)
```

### Собрать из исходника

```
cargo build --release --target x86_64-unknown-linux-musl
```

Release-профиль: `lto="fat"`, `strip=true`, `panic="abort"`, `codegen-units=1`. Добавьте
`--remap-path-prefix`, чтобы в бинарнике не осталось локальных путей:

```
RUSTFLAGS='--remap-path-prefix=$HOME/.cargo=/cargo --remap-path-prefix=$HOME=/build' \
  cargo build --release --target x86_64-unknown-linux-musl
```

CUDA-ядро собирается отдельно, см. [`kernels/build.sh`](kernels/build.sh). Нужен `nvcc 12.9+`
с `g++-14` (WSL/Linux). Пример:

```
cd kernels && mkdir -p bin && bash build.sh smw_v5.cu smw_engine -DFMA_ADDS=0 -DB2FMA=0 -DB2HOIST=1
```

Готовый `kernels/bin/smw_engine` кладётся рядом с `svyminer`.

### Ожидаемая скорость

| Видеокарта | Мощность | Хешрейт |
|---|---|---|
| NVIDIA RTX 5080 | 320 Вт | ~2,14 MH/s |

### Безопасность

Майнер подключается только к вашему пулу, не читает буфер обмена, браузер и файлы кошелька,
не требует прав администратора. Если что-то под именем «svyminer» просит отключить антивирус
целиком, запустить от администратора или ввести сид-фразу — это не этот майнер. Всегда проверяйте
скачанные бинарники по `SHA256SUMS` со страницы Releases.

### Ссылки

* Пул и статистика: <https://svy.begemod.xyz>
* Обозреватель блоков: <https://scan.solvyren.com/explorer>
* Сайт проекта: <https://solvyren.com/>

### Лицензия

MIT. См. [LICENSE](LICENSE).

### Как сообщить об уязвимости

См. [SECURITY.md](SECURITY.md).
