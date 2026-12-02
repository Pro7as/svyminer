// SMW-16/2048 v1 (Solvyren MX10, n=16) — вычислительное ядро майнера, версия v1.
// Сверено с эталоном майнер/эталон/smw_ref.py (векторы узла gpu_pow_mx10.rs).
//
// Попытка (nonce):
//   mid = BLAKE2s-сжатие первого 64-байтного блока (домен||challenge||nonce||n||k[0]) — раз на nonce;
//   для ctr = 0..2047: второй блок (k[1..3]||ctr, 7 байт) -> 32 байта -> 32 значения int8 (x^0x80 == x-128)
//     -> 2 блока SHA-256 входа (каждое значение — i32 LE = 4 байта) + запись 32 байт int8 в буфер;
//   C = A(16x2048)·B(2048x16) — DP4A варпом из буфера; output_digest = SHA-256(C как i32 LE);
//   ticket = SHA256(TICKET||fields||SHA256(COMMIT||fields)) <= target (big-endian).
//
// Режим работы с обёрткой (svy_miner.py): строки в stdin
//   job <id> <challenge hex64> <target hex64> <nonce_start>
// в stdout: found <id> <nonce> <input_digest> <output_digest> <ticket>; в stderr: rate ...
#include <cstdio>
#include <cstdlib>
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <string>
#include <vector>
#include <chrono>
#include <cuda_runtime.h>
#ifndef _WIN32
#include <poll.h>
#include <unistd.h>
#endif

// Сборка на новой glibc (2.38+) для ригов на Ubuntu 22.04 (glibc 2.35): scanf/strtol из C23 привязать к старым версиям.
#if defined(__linux__) && defined(__x86_64__) && !defined(__CUDA_ARCH__)
__asm__(".symver __isoc23_sscanf,sscanf@GLIBC_2.2.5");
__asm__(".symver __isoc23_fscanf,fscanf@GLIBC_2.2.5");
__asm__(".symver __isoc23_strtol,strtol@GLIBC_2.2.5");
#endif

#define CK(x) do { cudaError_t e_ = (x); if (e_ != cudaSuccess) { fprintf(stderr, "CUDA %s at %s:%d\n", cudaGetErrorString(e_), __FILE__, __LINE__); exit(2); } } while (0)

// ---------------------------------------------------------------- константы
__constant__ uint32_t K256[64] = {
 0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
 0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
 0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
 0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
 0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
 0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
 0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
 0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

#define SHA_H0 0x6a09e667u
#define SHA_H1 0xbb67ae85u
#define SHA_H2 0x3c6ef372u
#define SHA_H3 0xa54ff53au
#define SHA_H4 0x510e527fu
#define SHA_H5 0x9b05688cu
#define SHA_H6 0x1f83d9abu
#define SHA_H7 0x5be0cd19u

struct Job {
    uint32_t m[12];          // слова 0..11 первого блока BLAKE2s (домен + challenge[0..28])
    uint32_t m12base;        // байты 48..50 = challenge[29..31], байт 51 — nonce[0] (добавляется в ядре)
    uint32_t one;            // = 1; непрозрачная для компилятора единица для IMAD-сложений (FMA_ADDS)
    uint32_t p2[32];         // p2[k] = 2^k — множители для сдвигов/поворотов на конвейере FMA (ROT_FMA)
    uint32_t target[8];      // цель, слова big-endian (target[0] — старшие 4 байта)
    uint8_t  challenge[32];
};
__constant__ Job cjob;

struct Result { uint64_t nonce; uint32_t in[8]; uint32_t out[8]; uint32_t tk[8]; };

// ---------------------------------------------------------------- примитивы
__device__ __forceinline__ uint32_t rotr(uint32_t x, uint32_t n) { return __funnelshift_r(x, x, n); }
__device__ __forceinline__ uint32_t prmt(uint32_t a, uint32_t b, uint32_t s) {
    uint32_t r; asm("prmt.b32 %0, %1, %2, %3;" : "=r"(r) : "r"(a), "r"(b), "r"(s)); return r;
}
// i32 LE значения int8 (байт j слова t, j=0..3) -> слово сообщения SHA-256 (big-endian):
// байты BE = [t_j, s, s, s], s = знак t_j. prmt: селектор с битом 3 = размножить знак байта.
__device__ __forceinline__ uint32_t sw(uint32_t t, int j) {
    return prmt(t, 0, (uint32_t)(j << 12) | (uint32_t)((j | 8) << 8) | (uint32_t)((j | 8) << 4) | (uint32_t)(j | 8));
}

// Сложение на конвейере FMA: IMAD r = a*one + b. Единица берётся из константной памяти, поэтому
// ptxas не превращает её обратно в IADD3 на целочисленном конвейере (тот занят логикой SHA).
#ifndef FMA_ADDS
#define FMA_ADDS 1
#endif
__device__ __forceinline__ uint32_t FA(uint32_t a, uint32_t b) {
#if FMA_ADDS
    uint32_t r; asm("mad.lo.u32 %0, %1, %2, %3;" : "=r"(r) : "r"(a), "r"(cjob.one), "r"(b)); return r;
#else
    return a + b;
#endif
}

// Сдвиг и поворот на конвейере FMA: x>>n = mulhi(x, 2^(32-n)); rotr(x,n) = x*2^(32-n) + mulhi(x, 2^(32-n)).
// ROT_FMA: 0 — всё на SHF; 1 — сдвиги σ; 2 — плюс по одному повороту в Σ0 и Σ1; 3 — плюс по одному в σ0 и σ1.
#ifndef ROT_FMA
#define ROT_FMA 0
#endif
__device__ __forceinline__ uint32_t shr_f(uint32_t x, int n) {
    uint32_t r; asm("mul.hi.u32 %0, %1, %2;" : "=r"(r) : "r"(x), "r"(cjob.p2[32 - n])); return r;
}
__device__ __forceinline__ uint32_t rotr_f(uint32_t x, int n) {
    uint32_t h, r;
    asm("mul.hi.u32 %0, %1, %2;" : "=r"(h) : "r"(x), "r"(cjob.p2[32 - n]));
    asm("mad.lo.u32 %0, %1, %2, %3;" : "=r"(r) : "r"(x), "r"(cjob.p2[32 - n]), "r"(h));
    return r;
}
#define SHR_S(x, n) (ROT_FMA >= 1 ? shr_f(x, n) : ((x) >> (n)))
#define ROT_B(x, n) (ROT_FMA >= 2 ? rotr_f(x, n) : rotr(x, n))
#define ROT_s(x, n) (ROT_FMA >= 3 ? rotr_f(x, n) : rotr(x, n))

__device__ __forceinline__ void sha256_block(uint32_t st[8], uint32_t W[16]) {
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3], e = st[4], f = st[5], g = st[6], h = st[7];
#pragma unroll
    for (int i = 0; i < 64; i++) {
        uint32_t w;
        if (i < 16) w = W[i];
        else {
            uint32_t w15 = W[(i + 1) & 15], w2 = W[(i + 14) & 15];
            uint32_t s0 = rotr(w15, 7) ^ ROT_s(w15, 18) ^ SHR_S(w15, 3);
            uint32_t s1 = rotr(w2, 17) ^ ROT_s(w2, 19) ^ SHR_S(w2, 10);
            w = W[i & 15] = FA(FA(FA(W[i & 15], s0), W[(i + 9) & 15]), s1);
        }
        uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ ROT_B(e, 25), ch = (e & f) ^ (~e & g);
        uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ ROT_B(a, 22), mj = (a & b) | (c & (a | b));
        uint32_t t1 = FA(FA(FA(FA(h, K256[i]), w), S1), ch);
        h = g; g = f; f = e; e = FA(d, t1); d = c; c = b; b = a; a = FA(FA(t1, S0), mj);
    }
    st[0] = FA(st[0], a); st[1] = FA(st[1], b); st[2] = FA(st[2], c); st[3] = FA(st[3], d);
    st[4] = FA(st[4], e); st[5] = FA(st[5], f); st[6] = FA(st[6], g); st[7] = FA(st[7], h);
}

__device__ __forceinline__ void G(uint32_t v[16], int a, int b, int c, int d, uint32_t x, uint32_t y) {
    v[a] = v[a] + v[b] + x; v[d] = prmt(v[d] ^ v[a], 0, 0x1032);  // rotr 16
    v[c] = v[c] + v[d];     v[b] = rotr(v[b] ^ v[c], 12);
    v[a] = v[a] + v[b] + y; v[d] = prmt(v[d] ^ v[a], 0, 0x0321);  // rotr 8
    v[c] = v[c] + v[d];     v[b] = rotr(v[b] ^ v[c], 7);
}
#define B2IV0 0x6A09E667u
#define B2IV1 0xBB67AE85u
#define B2IV2 0x3C6EF372u
#define B2IV3 0xA54FF53Au
#define B2IV4 0x510E527Fu
#define B2IV5 0x9B05688Cu
#define B2IV6 0x1F83D9ABu
#define B2IV7 0x5BE0CD19u

__device__ __forceinline__ void blake2s_compress(uint32_t h[8], const uint32_t m[16], uint32_t t, bool last) {
    constexpr uint8_t S[10][16] = {
        {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},{14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3},
        {11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4},{7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8},
        {9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13},{2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9},
        {12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11},{13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10},
        {6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5},{10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0}};
    uint32_t v[16] = {h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7],
                      B2IV0, B2IV1, B2IV2, B2IV3, B2IV4 ^ t, B2IV5, last ? ~B2IV6 : B2IV6, B2IV7};
#pragma unroll
    for (int r = 0; r < 10; r++) {
        G(v, 0, 4, 8, 12, m[S[r][0]], m[S[r][1]]);   G(v, 1, 5, 9, 13, m[S[r][2]], m[S[r][3]]);
        G(v, 2, 6, 10, 14, m[S[r][4]], m[S[r][5]]);  G(v, 3, 7, 11, 15, m[S[r][6]], m[S[r][7]]);
        G(v, 0, 5, 10, 15, m[S[r][8]], m[S[r][9]]);  G(v, 1, 6, 11, 12, m[S[r][10]], m[S[r][11]]);
        G(v, 2, 7, 8, 13, m[S[r][12]], m[S[r][13]]); G(v, 3, 4, 9, 14, m[S[r][14]], m[S[r][15]]);
    }
#pragma unroll
    for (int i = 0; i < 8; i++) h[i] ^= v[i] ^ v[i + 8];
}

// midstate: сжатие первого блока BLAKE2s (домен||challenge||nonce||n||k[0]) — раз на nonce
__device__ __forceinline__ void midstate(uint64_t nonce, uint32_t mid[8]) {
    mid[0] = B2IV0 ^ 0x01010020u; mid[1] = B2IV1; mid[2] = B2IV2; mid[3] = B2IV3;
    mid[4] = B2IV4; mid[5] = B2IV5; mid[6] = B2IV6; mid[7] = B2IV7;
    uint32_t m[16];
#pragma unroll
    for (int i = 0; i < 12; i++) m[i] = cjob.m[i];
    m[12] = cjob.m12base | ((uint32_t)nonce << 24);
    m[13] = (uint32_t)(nonce >> 8);
    m[14] = (uint32_t)(nonce >> 40) | 0x10000000u;
    m[15] = 0;
    blake2s_compress(mid, m, 64, false);
}
// значения ctr: 32 байта int8 (x^0x80)
__device__ __forceinline__ void blake_ctr(const uint32_t mid[8], uint32_t ctr, uint32_t h[8]) {
    uint32_t m[16] = {0x08u | (ctr << 24), ctr >> 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
#pragma unroll
    for (int i = 0; i < 8; i++) h[i] = mid[i];
    blake2s_compress(h, m, 71, true);
#pragma unroll
    for (int i = 0; i < 8; i++) h[i] ^= 0x80808080u;
}

// ---------------------------------------------------------------- BLAKE2s второго блока (v4)
// B2FMA=1: сложения G на конвейере FMA (IMAD с единицей из констант), как в SHA-256.
// B2HOIST=1: столбцы G1..G3 раунда 1 не зависят от счётчика (слова сообщения 2..7 — нули) — считаются раз на nonce.
#ifndef B2FMA
#define B2FMA 0
#endif
#ifndef B2HOIST
#define B2HOIST 0
#endif
__device__ __forceinline__ uint32_t BA(uint32_t a, uint32_t b) {
#if B2FMA
    return FA(a, b);
#else
    return a + b;
#endif
}
// G с известными нулями: xz/yz — слово сообщения заведомо 0 (после разворота циклов условие сворачивается).
__device__ __forceinline__ void Gz(uint32_t v[16], int a, int b, int c, int d, uint32_t x, bool xz, uint32_t y, bool yz) {
    v[a] = BA(v[a], v[b]); if (!xz) v[a] = BA(v[a], x);
    v[d] = prmt(v[d] ^ v[a], 0, 0x1032);
    v[c] = BA(v[c], v[d]);  v[b] = rotr(v[b] ^ v[c], 12);
    v[a] = BA(v[a], v[b]); if (!yz) v[a] = BA(v[a], y);
    v[d] = prmt(v[d] ^ v[a], 0, 0x0321);
    v[c] = BA(v[c], v[d]);  v[b] = rotr(v[b] ^ v[c], 7);
}
// начальное v второго блока (t=71, последний блок) и, при B2HOIST, столбцы 1..3 раунда 1
__device__ __forceinline__ void b2_pre(const uint32_t mid[8], uint32_t pre[16]) {
    pre[0] = mid[0]; pre[1] = mid[1]; pre[2] = mid[2]; pre[3] = mid[3];
    pre[4] = mid[4]; pre[5] = mid[5]; pre[6] = mid[6]; pre[7] = mid[7];
    pre[8] = B2IV0; pre[9] = B2IV1; pre[10] = B2IV2; pre[11] = B2IV3;
    pre[12] = B2IV4 ^ 71u; pre[13] = B2IV5; pre[14] = ~B2IV6; pre[15] = B2IV7;
#if B2HOIST
    Gz(pre, 1, 5, 9, 13, 0, true, 0, true);
    Gz(pre, 2, 6, 10, 14, 0, true, 0, true);
    Gz(pre, 3, 7, 11, 15, 0, true, 0, true);
#endif
}
__device__ __forceinline__ void blake_ctr4(const uint32_t mid[8], const uint32_t pre[16], uint32_t ctr, uint32_t h[8]) {
    constexpr uint8_t S[10][16] = {
        {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15},{14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3},
        {11,8,12,0,5,2,15,13,10,14,3,6,7,1,9,4},{7,9,3,1,13,12,11,14,2,6,5,10,4,0,15,8},
        {9,0,5,7,2,4,10,15,14,1,11,12,6,8,3,13},{2,12,6,10,0,11,8,3,4,13,7,5,15,14,1,9},
        {12,5,1,15,14,13,4,10,0,7,6,3,9,2,8,11},{13,11,7,14,12,1,3,9,5,0,15,4,8,6,2,10},
        {6,15,14,9,11,3,0,8,12,2,13,7,1,4,10,5},{10,2,8,4,7,6,1,5,15,11,9,14,3,12,13,0}};
    const uint32_t m0 = 0x08u | (ctr << 24), m1 = ctr >> 8;
    uint32_t v[16];
#pragma unroll
    for (int i = 0; i < 16; i++) v[i] = pre[i];
#define MW(k) (S[r][k] == 0 ? m0 : S[r][k] == 1 ? m1 : 0u), (S[r][k] >= 2)
#pragma unroll
    for (int r = 0; r < 10; r++) {
        Gz(v, 0, 4, 8, 12, MW(0), MW(1));
        if (!B2HOIST || r > 0) {
            Gz(v, 1, 5, 9, 13, MW(2), MW(3));
            Gz(v, 2, 6, 10, 14, MW(4), MW(5));
            Gz(v, 3, 7, 11, 15, MW(6), MW(7));
        }
        Gz(v, 0, 5, 10, 15, MW(8), MW(9));   Gz(v, 1, 6, 11, 12, MW(10), MW(11));
        Gz(v, 2, 7, 8, 13, MW(12), MW(13));  Gz(v, 3, 4, 9, 14, MW(14), MW(15));
    }
#undef MW
#pragma unroll
    for (int i = 0; i < 8; i++) h[i] = mid[i] ^ v[i] ^ v[i + 8] ^ 0x80808080u;
}

// ---------------------------------------------------------------- таблица σ для слов входа (v5, SIGTAB)
// Слово входа SHA-256 — знаковое расширение байта: (b<<24) | (b>=128 ? 0xFFFFFF : 0). Значит, σ0 и σ1 слова — функция
// одного байта: таблица 2×256 слов в общей памяти. Адрес — IMAD (конвейер FMA), байт — один PRMT.
#ifndef SIGTAB
#define SIGTAB 1
#endif
__device__ __forceinline__ uint32_t sw_of_byte(uint32_t b) { return (b << 24) | ((b & 0x80u) ? 0x00FFFFFFu : 0u); }
__device__ __forceinline__ void sigtab_fill(uint32_t* tab) {
    for (uint32_t b = threadIdx.x; b < 256; b += blockDim.x) {
        uint32_t w = sw_of_byte(b);
        tab[b] = rotr(w, 7) ^ rotr(w, 18) ^ (w >> 3);
        tab[256 + b] = rotr(w, 17) ^ rotr(w, 19) ^ (w >> 10);
    }
    __syncthreads();
}
__device__ __forceinline__ uint32_t ltab(uint32_t idx, uint32_t base) {
    uint32_t a, r;
    asm("mad.lo.u32 %0, %1, %2, %3;" : "=r"(a) : "r"(idx), "r"(cjob.p2[2]), "r"(base));
    asm volatile("ld.shared.u32 %0, [%1];" : "=r"(r) : "r"(a));
    return r;
}
// как sha256_block, но σ0 слов входа 1..15 и σ1 слов 14..15 — из таблицы по байту sb[k]
__device__ __forceinline__ void sha256_block_in(uint32_t st[8], uint32_t W[16], const uint32_t sb[16], uint32_t tab) {
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3], e = st[4], f = st[5], g = st[6], h = st[7];
#pragma unroll
    for (int i = 0; i < 64; i++) {
        uint32_t w;
        if (i < 16) w = W[i];
        else {
            uint32_t w15 = W[(i + 1) & 15], w2 = W[(i + 14) & 15];
            uint32_t s0 = (SIGTAB && i <= 30) ? ltab(sb[i - 15], tab) : (rotr(w15, 7) ^ ROT_s(w15, 18) ^ SHR_S(w15, 3));
            uint32_t s1 = (SIGTAB && i <= 17) ? ltab(sb[i - 2], tab + 1024) : (rotr(w2, 17) ^ ROT_s(w2, 19) ^ SHR_S(w2, 10));
            w = W[i & 15] = FA(FA(FA(W[i & 15], s0), W[(i + 9) & 15]), s1);
        }
        uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ ROT_B(e, 25), ch = (e & f) ^ (~e & g);
        uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ ROT_B(a, 22), mj = (a & b) | (c & (a | b));
        uint32_t t1 = FA(FA(FA(FA(h, K256[i]), w), S1), ch);
        h = g; g = f; f = e; e = FA(d, t1); d = c; c = b; b = a; a = FA(FA(t1, S0), mj);
    }
    st[0] = FA(st[0], a); st[1] = FA(st[1], b); st[2] = FA(st[2], c); st[3] = FA(st[3], d);
    st[4] = FA(st[4], e); st[5] = FA(st[5], f); st[6] = FA(st[6], g); st[7] = FA(st[7], h);
}

// ---------------------------------------------------------------- проход 1
// Поток = попытка. Выход: буфер int8 [ctr][batch] по 32 байта, input_digest в indig.
template <bool STORE>
__device__ __forceinline__ void input_body(uint32_t gid, uint32_t batch, uint4* __restrict__ buf, uint32_t* __restrict__ indig, uint64_t base, uint32_t tab) {
    const uint64_t nonce = base + gid;
    uint32_t mid[8];
    midstate(nonce, mid);
    uint32_t pre[16];
    b2_pre(mid, pre);
    uint32_t st[8] = {SHA_H0, SHA_H1, SHA_H2, SHA_H3, SHA_H4, SHA_H5, SHA_H6, SHA_H7};
    for (uint32_t ctr = 0; ctr < 2048; ctr++) {
        uint32_t h[8];
        blake_ctr4(mid, pre, ctr, h);                            // байт x -> int8 (x-128)
        if (STORE) {
            uint4* dst = buf + ((size_t)ctr * batch + gid) * 2;
            dst[0] = make_uint4(h[0], h[1], h[2], h[3]);
            dst[1] = make_uint4(h[4], h[5], h[6], h[7]);
        }
#pragma unroll
        for (int half = 0; half < 2; half++) {
            uint32_t W[16], sb[16];
#pragma unroll
            for (int i = 0; i < 4; i++)
#pragma unroll
                for (int j = 0; j < 4; j++) { W[i * 4 + j] = sw(h[half * 4 + i], j); sb[i * 4 + j] = __byte_perm(h[half * 4 + i], 0, 0x4440 | j); }
            sha256_block_in(st, W, sb, tab);
        }
    }
    {   // добивка: 262144 байт = 2097152 бит
        uint32_t W[16] = {0x80000000u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2097152u};
        sha256_block(st, W);
    }
#pragma unroll
    for (int i = 0; i < 8; i++) indig[(size_t)gid * 8 + i] = st[i];
}
template <bool STORE>
#ifndef LBMIN
#define LBMIN 1
#endif
__global__ void __launch_bounds__(128, LBMIN) k_input(uint4* __restrict__ buf, uint32_t* __restrict__ indig, uint64_t base) {
    __shared__ uint32_t sigtab[512];
    sigtab_fill(sigtab);
    input_body<STORE>(blockIdx.x * blockDim.x + threadIdx.x, gridDim.x * blockDim.x, buf, indig, base, (uint32_t)__cvta_generic_to_shared(sigtab));
}

// ---------------------------------------------------------------- SHA-256 по байтам (короткие сообщения)
__device__ void sha256_bytes(const uint8_t* p, int len, uint32_t out[8]) {
    uint32_t st[8] = {SHA_H0, SHA_H1, SHA_H2, SHA_H3, SHA_H4, SHA_H5, SHA_H6, SHA_H7};
    int total = ((len + 9 + 63) / 64) * 64;
    for (int off = 0; off < total; off += 64) {
        uint32_t W[16];
        for (int i = 0; i < 16; i++) {
            uint32_t w = 0;
            for (int k = 0; k < 4; k++) {
                int idx = off + i * 4 + k; uint32_t byte;
                if (idx < len) byte = p[idx];
                else if (idx == len) byte = 0x80;
                else if (idx >= total - 8) { uint64_t bits = (uint64_t)len * 8; byte = (uint32_t)(bits >> (8 * (total - 1 - idx))) & 0xff; }
                else byte = 0;
                w = (w << 8) | byte;
            }
            W[i] = w;
        }
        sha256_block(st, W);
    }
    for (int i = 0; i < 8; i++) out[i] = st[i];
}
__device__ __forceinline__ void put_be(uint8_t* p, uint32_t w) { p[0] = w >> 24; p[1] = w >> 16; p[2] = w >> 8; p[3] = w; }

// ---------------------------------------------------------------- проход 2
// Варп = попытка: C = A·B (DP4A) -> cmat[попытка][256] (i32, row-major).
template <bool RECOMPUTE>
__device__ __forceinline__ void matrix_body(uint32_t mblock, uint32_t (*chunk)[32][9], const uint4* __restrict__ buf, uint64_t base, uint32_t batch, int32_t* __restrict__ cmat) {
    const uint32_t lane = threadIdx.x & 31, w = threadIdx.x >> 5;
    const uint32_t gid = mblock * 4 + w;              // номер попытки в пачке
    if (gid >= batch) return;
    const uint32_t r = lane >> 1, cb = 16 + (lane & 1) * 8;
    int acc[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    uint32_t mid[8];
    if (RECOMPUTE) midstate(base + gid, mid);
    for (uint32_t j = 0; j < 64; j++) {
        uint32_t ctr = lane < 16 ? lane * 64 + j : 1024 + (lane - 16) * 64 + j;
        uint32_t* d = chunk[w][lane];
        if (RECOMPUTE) {
            uint32_t h[8];
            blake_ctr(mid, ctr, h);
#pragma unroll
            for (int i = 0; i < 8; i++) d[i] = h[i];
        } else {
            const uint4* src = buf + ((size_t)ctr * batch + gid) * 2;
            uint4 lo = __ldg(src), hi = __ldg(src + 1);
            d[0] = lo.x; d[1] = lo.y; d[2] = lo.z; d[3] = lo.w; d[4] = hi.x; d[5] = hi.y; d[6] = hi.z; d[7] = hi.w;
        }
        __syncwarp();
        uint32_t a[8];
#pragma unroll
        for (int k = 0; k < 8; k++) a[k] = chunk[w][r][k];
#pragma unroll
        for (int cc = 0; cc < 8; cc++)
#pragma unroll
            for (int k = 0; k < 8; k++) acc[cc] = __dp4a((int)a[k], (int)chunk[w][cb + cc][k], acc[cc]);
        __syncwarp();
    }
#pragma unroll
    for (int cc = 0; cc < 8; cc++) cmat[(size_t)gid * 256 + r * 16 + (lane & 1) * 8 + cc] = acc[cc];
}
template <bool RECOMPUTE>
__global__ void __launch_bounds__(128) k_matrix(const uint4* __restrict__ buf, uint64_t base, uint32_t batch, int32_t* __restrict__ cmat) {
    __shared__ uint32_t chunk[4][32][9];
    matrix_body<RECOMPUTE>(blockIdx.x, chunk, buf, base, batch, cmat);
}
// Одна сетка на две пачки: блоки [0, nin) — проход 1 пачки x, остальные — матрица пачки y.
// Так целочисленная логика SHA/BLAKE и DP4A+чтение памяти идут на SM одновременно.
__global__ void __launch_bounds__(128, LBMIN) k_fused(uint4* __restrict__ xbuf, uint32_t* __restrict__ xindig, uint64_t xbase,
                                               const uint4* __restrict__ ybuf, uint64_t ybase, int32_t* __restrict__ ycmat,
                                               uint32_t batch, uint32_t nin) {
    __shared__ uint32_t chunk[4][32][9];
    if (blockIdx.x < nin) {
        uint32_t* sigtab = &chunk[0][0][0];               // 1152 слова; таблице нужно 512
        sigtab_fill(sigtab);
        input_body<true>(blockIdx.x * blockDim.x + threadIdx.x, batch, xbuf, xindig, xbase, (uint32_t)__cvta_generic_to_shared(sigtab));
    }
    else matrix_body<false>(blockIdx.x - nin, chunk, ybuf, ybase, batch, ycmat);
}

// ---------------------------------------------------------------- проход 3
// Поток = попытка: output_digest = SHA-256(C), ticket, сравнение с целью.
__global__ void __launch_bounds__(128) k_final(const int32_t* __restrict__ cmat, const uint32_t* __restrict__ indig,
                                               uint64_t base, uint32_t batch, Result* res, uint32_t* nres, uint32_t cap) {
    const uint32_t gid = blockIdx.x * blockDim.x + threadIdx.x;
    if (gid >= batch) return;
    const uint4* cp = (const uint4*)(cmat + (size_t)gid * 256);
    uint32_t st[8] = {SHA_H0, SHA_H1, SHA_H2, SHA_H3, SHA_H4, SHA_H5, SHA_H6, SHA_H7};
    for (int b = 0; b < 16; b++) {
        uint32_t W[16];
#pragma unroll
        for (int q = 0; q < 4; q++) {
            uint4 v = __ldg(cp + b * 4 + q);
            W[q * 4 + 0] = __byte_perm(v.x, 0, 0x0123); W[q * 4 + 1] = __byte_perm(v.y, 0, 0x0123);
            W[q * 4 + 2] = __byte_perm(v.z, 0, 0x0123); W[q * 4 + 3] = __byte_perm(v.w, 0, 0x0123);
        }
        sha256_block(st, W);
    }
    { uint32_t W[16] = {0x80000000u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8192u}; sha256_block(st, W); }
    const uint64_t nonce = base + gid;
    uint8_t fields[20 + 104 + 32];
    const char* COMMIT = "SVY-POW-MX10-COMMIT";   // + NUL = 20 байт
    const char* TICKET = "SVY-POW-MX10-TICKET";
    uint8_t* f = fields + 20;
    for (int i = 0; i < 32; i++) f[i] = cjob.challenge[i];
    for (int i = 0; i < 8; i++) f[32 + i] = (uint8_t)(nonce >> (8 * i));
    uint32_t in[8];
    for (int i = 0; i < 8; i++) { in[i] = indig[(size_t)gid * 8 + i]; put_be(f + 40 + 4 * i, in[i]); put_be(f + 72 + 4 * i, st[i]); }
    for (int i = 0; i < 19; i++) fields[i] = COMMIT[i];
    fields[19] = 0;
    uint32_t commit[8];
    sha256_bytes(fields, 124, commit);
    for (int i = 0; i < 19; i++) fields[i] = TICKET[i];
    for (int i = 0; i < 8; i++) put_be(fields + 124 + 4 * i, commit[i]);
    uint32_t tk[8];
    sha256_bytes(fields, 156, tk);
    bool le = true;   // ticket <= target (big-endian)
    for (int i = 0; i < 8; i++) { if (tk[i] < cjob.target[i]) { le = true; break; } if (tk[i] > cjob.target[i]) { le = false; break; } }
    if (le) {
        uint32_t k = atomicAdd(nres, 1);
        if (k < cap) {
            res[k].nonce = nonce;
            for (int i = 0; i < 8; i++) { res[k].in[i] = in[i]; res[k].out[i] = st[i]; res[k].tk[i] = tk[i]; }
        }
    }
}

// ---------------------------------------------------------------- хост
static int hexval(char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
static bool parse_hex32(const char* s, uint8_t out[32]) {
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    if (strlen(s) < 64) return false;
    for (int i = 0; i < 32; i++) { int a = hexval(s[2 * i]), b = hexval(s[2 * i + 1]); if (a < 0 || b < 0) return false; out[i] = (uint8_t)(a * 16 + b); }
    return true;
}
// смена цели без смены задания (повышение сложности доли пулом): только cjob.target
static void set_target(const uint8_t target[32]) {
    uint32_t t[8];
    for (int i = 0; i < 8; i++) t[i] = (uint32_t)target[4 * i] << 24 | target[4 * i + 1] << 16 | target[4 * i + 2] << 8 | target[4 * i + 3];
    CK(cudaMemcpyToSymbol(cjob, t, sizeof t, offsetof(Job, target)));
}
static void set_job(const uint8_t ch[32], const uint8_t target[32]) {
    Job j; memset(&j, 0, sizeof j);
    uint8_t blk[64]; memset(blk, 0, 64);
    const char* dom = "SVY-POW-MX10-INPUT";   // 18 + NUL = 19 байт
    memcpy(blk, dom, 18); blk[18] = 0;
    memcpy(blk + 19, ch, 32);                 // байты 19..50
    for (int i = 0; i < 12; i++) j.m[i] = blk[4 * i] | blk[4 * i + 1] << 8 | blk[4 * i + 2] << 16 | (uint32_t)blk[4 * i + 3] << 24;
    j.m12base = blk[48] | blk[49] << 8 | blk[50] << 16;
    for (int i = 0; i < 8; i++) j.target[i] = (uint32_t)target[4 * i] << 24 | target[4 * i + 1] << 16 | target[4 * i + 2] << 8 | target[4 * i + 3];
    memcpy(j.challenge, ch, 32);
    j.one = 1;
    for (int k = 0; k < 32; k++) j.p2[k] = 1u << k;
    CK(cudaMemcpyToSymbol(cjob, &j, sizeof j));
}
static std::string hexw(const uint32_t w[8]) { char b[65]; for (int i = 0; i < 8; i++) sprintf(b + 8 * i, "%08x", w[i]); return std::string(b, 64); }

struct Engine {
    uint32_t batch, blocks1;
    // Два набора буферов: проход 1 пачки n (поток s0) идёт одновременно с матрицей и итогом пачки n-1 (поток s1).
    struct Slot { uint4* buf = nullptr; uint32_t* indig; int32_t* cmat; Result* res; uint32_t* nres; Result* hres; uint32_t* hn; uint64_t base; bool busy = false; };
    Slot sl[2]; int cur = 0; uint32_t cap; bool rc; cudaStream_t s0, s1;
    Engine(uint32_t batch_, uint32_t cap_ = 64, bool recompute = false) : batch(batch_), cap(cap_), rc(recompute) {
        blocks1 = batch / 128;
        for (auto& x : sl) {
            if (!rc) CK(cudaMalloc(&x.buf, (size_t)batch * 2048 * 32));
            CK(cudaMalloc(&x.cmat, (size_t)batch * 1024));
            CK(cudaMalloc(&x.indig, (size_t)batch * 32));
            CK(cudaMalloc(&x.res, sizeof(Result) * cap));
            CK(cudaMalloc(&x.nres, 4));
            CK(cudaMallocHost(&x.hres, sizeof(Result) * cap));
            CK(cudaMallocHost(&x.hn, 4));
        }
        CK(cudaStreamCreateWithFlags(&s0, cudaStreamNonBlocking));
        CK(cudaStreamCreateWithFlags(&s1, cudaStreamNonBlocking));
    }
    float t_in = 0, t_mat = 0, t_fin = 0; bool timing = false, fused = true, inputonly = false;
    void launch_input(Slot& x, cudaStream_t s) {
        if (rc) k_input<false><<<blocks1, 128, 0, s>>>(x.buf, x.indig, x.base);
        else k_input<true><<<blocks1, 128, 0, s>>>(x.buf, x.indig, x.base);
    }
    void launch_rest(Slot& x, cudaStream_t s) {
        CK(cudaMemsetAsync(x.nres, 0, 4, s));
        if (rc) k_matrix<true><<<(batch + 3) / 4, 128, 0, s>>>(x.buf, x.base, batch, x.cmat);
        else k_matrix<false><<<(batch + 3) / 4, 128, 0, s>>>(x.buf, x.base, batch, x.cmat);
        k_final<<<blocks1, 128, 0, s>>>(x.cmat, x.indig, x.base, batch, x.res, x.nres, cap);
        CK(cudaMemcpyAsync(x.hn, x.nres, 4, cudaMemcpyDeviceToHost, s));
        CK(cudaMemcpyAsync(x.hres, x.res, sizeof(Result) * cap, cudaMemcpyDeviceToHost, s));
    }
    static void collect(Slot& x, uint32_t cap, std::vector<Result>& out) {
        uint32_t n = *x.hn < cap ? *x.hn : cap;
        out.insert(out.end(), x.hres, x.hres + n);
    }
    // одна пачка синхронно (selftest, замер долей)
    uint32_t run(uint64_t base, std::vector<Result>& out) {
        Slot& x = sl[0]; x.base = base; out.clear();
        cudaEvent_t e0, e1, e2;
        if (timing) { cudaEventCreate(&e0); cudaEventCreate(&e1); cudaEventCreate(&e2); cudaEventRecord(e0, s0); }
        launch_input(x, s0);
        if (timing) cudaEventRecord(e1, s0);
        launch_rest(x, s0);
        if (timing) cudaEventRecord(e2, s0);
        CK(cudaStreamSynchronize(s0));
        CK(cudaGetLastError());
        if (timing) {
            float a, b; cudaEventElapsedTime(&a, e0, e1); cudaEventElapsedTime(&b, e1, e2); t_in += a; t_mat += b;
            cudaEventDestroy(e0); cudaEventDestroy(e1); cudaEventDestroy(e2);
        }
        collect(x, cap, out);
        return (uint32_t)out.size();
    }
    // конвейер: запустить пачку base; вернуть найденное в завершённых пачках
    void step(uint64_t base, std::vector<Result>& out) {
        out.clear();
        Slot& x = sl[cur]; Slot& y = sl[cur ^ 1];
        x.base = base;
        if (!rc && fused) {
            if (y.busy) {
                k_fused<<<blocks1 + (batch + 3) / 4, 128, 0, s0>>>(x.buf, x.indig, x.base, y.buf, y.base, y.cmat, batch, blocks1);
                CK(cudaMemsetAsync(y.nres, 0, 4, s0));
                k_final<<<blocks1, 128, 0, s0>>>(y.cmat, y.indig, y.base, batch, y.res, y.nres, cap);
                CK(cudaMemcpyAsync(y.hn, y.nres, 4, cudaMemcpyDeviceToHost, s0));
                CK(cudaMemcpyAsync(y.hres, y.res, sizeof(Result) * cap, cudaMemcpyDeviceToHost, s0));
            } else launch_input(x, s0);
            CK(cudaStreamSynchronize(s0));
        } else {
            launch_input(x, s0);
            if (y.busy) launch_rest(y, s1);
            CK(cudaStreamSynchronize(s0));
            CK(cudaStreamSynchronize(s1));
        }
        CK(cudaGetLastError());
        if (y.busy) { collect(y, cap, out); y.busy = false; }
        x.busy = true; cur ^= 1;
    }
    // дочитать незавершённую пачку (перед сменой задания)
    void flush(std::vector<Result>& out) {
        out.clear();
        Slot& y = sl[cur ^ 1];
        if (!y.busy) return;
        launch_rest(y, s1); CK(cudaStreamSynchronize(s1)); collect(y, cap, out); y.busy = false;
    }
};

static int selftest(const char* vecfile, bool rcm) {
    // формат строк: challenge nonce input output ticket (hex), nonce — десятичный
    FILE* f = fopen(vecfile, "r");
    if (!f) { fprintf(stderr, "нет файла векторов %s\n", vecfile); return 2; }
    Engine e(128, 128, rcm);
    uint8_t tmax[32]; memset(tmax, 0xff, 32);
    char ch[80], in[80], out[80], tk[80]; unsigned long long nonce; int ok = 0, bad = 0;
    for (int pass = 0; pass < 2; pass++) {
    rewind(f);
    while (fscanf(f, "%79s %llu %79s %79s %79s", ch, &nonce, in, out, tk) == 5) {
        uint8_t c[32]; parse_hex32(ch, c); set_job(c, tmax);
        std::vector<Result> r, r2;
        if (pass == 0) e.run(nonce, r);
        else { e.step(nonce, r2); e.step(nonce + 128, r); e.flush(r2); }   // пачка nonce идёт через k_fused
        bool found = false;
        for (auto& x : r) if (x.nonce == nonce) {
            found = true;
            bool g = hexw(x.in) == in && hexw(x.out) == out && hexw(x.tk) == tk;
            if (g) ok++; else { bad++; printf("FAIL nonce=%llu\n in  %s\n exp %s\n out %s\n exp %s\n tk  %s\n exp %s\n", nonce, hexw(x.in).c_str(), in, hexw(x.out).c_str(), out, hexw(x.tk).c_str(), tk); }
        }
        if (!found) { bad++; printf("FAIL pass %d nonce=%llu не найден в результатах (%zu)\n", pass, nonce, r.size()); }
    }
    }
    fclose(f);
    printf("selftest: %d совпало, %d не совпало\n", ok, bad);
    return bad ? 1 : 0;
}

static void bench(Engine& e, double secs) {
    uint8_t ch[32] = {1}, t0[32]; memset(t0, 0, 32);   // цель 0 — ничего не находится
    set_job(ch, t0);
    std::vector<Result> r;
    e.run(0, r);                                       // прогрев
    auto start = std::chrono::steady_clock::now(); uint64_t done = 0, base = 1u << 20;
    while (true) {
        if (e.inputonly) { k_input<false><<<e.blocks1, 128, 0, e.s0>>>(nullptr, e.sl[0].indig, base); CK(cudaStreamSynchronize(e.s0)); }
        else if (e.timing) e.run(base, r); else e.step(base, r);
        base += e.batch; done += e.batch;
        double dt = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
        if (dt >= secs) {
            printf("bench: %llu попыток за %.2f с = %.4f MH/s (batch %u)\n", (unsigned long long)done, dt, done / dt / 1e6, e.batch);
            if (e.timing) { float t = e.t_in + e.t_mat + e.t_fin; printf("доли времени: вход %.1f%%, матрица %.1f%%, итог %.1f%%; вход %.4f MH/s отдельно\n", 100 * e.t_in / t, 100 * e.t_mat / t, 100 * e.t_fin / t, done / (e.t_in / 1e3) / 1e6); }
            break;
        }
    }
}

int main(int argc, char** argv) {
    int dev = 0; uint32_t batch = 0; const char* vec = nullptr; double bsecs = 0; bool rcm = false, timing = false, nofuse = false, inputonly = false;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--device") && i + 1 < argc) dev = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--batch") && i + 1 < argc) batch = (uint32_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--selftest") && i + 1 < argc) vec = argv[++i];
        else if (!strcmp(argv[i], "--bench") && i + 1 < argc) bsecs = atof(argv[++i]);
        else if (!strcmp(argv[i], "--recompute")) rcm = true;
        else if (!strcmp(argv[i], "--timing")) timing = true;
        else if (!strcmp(argv[i], "--nofuse")) nofuse = true;
        else if (!strcmp(argv[i], "--inputonly")) inputonly = true;
    }
    CK(cudaSetDevice(dev));
    cudaDeviceProp p; CK(cudaGetDeviceProperties(&p, dev));
    fprintf(stderr, "device %d: %s, SM %d, cc %d.%d, mem %.1f GB\n", dev, p.name, p.multiProcessorCount, p.major, p.minor, p.totalGlobalMem / 1e9);
    if (vec) return selftest(vec, rcm);
    if (!batch) batch = p.multiProcessorCount * 512;
    batch = (batch + 127) / 128 * 128;
    Engine e(batch, 64, rcm);
    e.timing = timing; e.fused = !nofuse; e.inputonly = inputonly;
    fprintf(stderr, "режим %s, batch %u\n", rcm ? "recompute (без буфера)" : "buffer (вход int8 в памяти)", batch);
    if (bsecs > 0) { bench(e, bsecs); return 0; }
#ifdef _WIN32
    fprintf(stderr, "режим работы только под Linux\n"); return 2;
#else
    // режим работы: задания из stdin
    char id[96] = ""; bool have = false; uint64_t base = 0; char line[512];
    auto t_last = std::chrono::steady_clock::now(); uint64_t cnt = 0;
    std::vector<Result> r;
    setvbuf(stdout, nullptr, _IOLBF, 0);
    auto emit = [&](std::vector<Result>& v) {
        for (auto& x : v)
            printf("found %s %llu %s %s %s\n", id, (unsigned long long)x.nonce, hexw(x.in).c_str(), hexw(x.out).c_str(), hexw(x.tk).c_str());
    };
    while (true) {
        struct pollfd pf = {0, POLLIN, 0};
        while (poll(&pf, 1, have ? 0 : 200) > 0) {
            if (!fgets(line, sizeof line, stdin)) return 0;
            char cid[96], chs[80], ts[80]; unsigned long long ns;
            if (sscanf(line, "job %95s %79s %79s %llu", cid, chs, ts, &ns) == 4) {
                uint8_t c[32], t[32];
                if (parse_hex32(chs, c) && parse_hex32(ts, t)) {
                    e.flush(r); emit(r);                     // дочитать пачку прежнего задания
                    set_job(c, t); strcpy(id, cid); base = ns; have = true;
                } else fprintf(stderr, "bad job line\n");
            } else if (!strncmp(line, "target ", 7)) {
                uint8_t t[32];
                if (parse_hex32(line + 7, t)) { CK(cudaDeviceSynchronize()); set_target(t); }
                else fprintf(stderr, "bad target line\n");
            } else if (!strncmp(line, "stop", 4)) { e.flush(r); emit(r); have = false; }
            else if (!strncmp(line, "quit", 4)) return 0;
        }
        if (!have) continue;
        e.step(base, r); emit(r);
        base += batch; cnt += batch;
        double dt = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_last).count();
        if (dt >= 10) { fprintf(stderr, "rate %.4f MH/s\n", cnt / dt / 1e6); cnt = 0; t_last = std::chrono::steady_clock::now(); }
    }
#endif
}
