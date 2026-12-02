#!/bin/bash
# Сборка в WSL (nvcc 12.9, g++-14): bash build.sh <src.cu> <out> [доп. ключи nvcc].
# Пишет bin/<out> (sm_86/89/120 + PTX) и bin/<out>.sm120.cubin для листинга (nvdisasm на Windows).
set -e
cd "$(dirname "$0")"
SRC=$1; OUT=$2; shift 2
NV="/usr/local/cuda-12.9/bin/nvcc -ccbin g++-14 -O3 -std=c++17"
ARCH="-gencode arch=compute_86,code=sm_86 -gencode arch=compute_89,code=sm_89 -gencode arch=compute_120,code=sm_120 -gencode arch=compute_120,code=compute_120"
$NV $ARCH "$@" -o bin/$OUT $SRC
$NV -arch sm_120 -cubin -Xptxas -v "$@" -o bin/$OUT.sm120.cubin $SRC 2>&1 | grep -E 'Function properties|registers|spill' | grep -v ' 0 bytes spill' | paste - - | sed 's/ptxas info    ://g' | head -20
echo "glibc: $(objdump -T bin/$OUT | grep -oE 'GLIBC_[0-9.]+' | sort -uV | tail -1)"
sha256sum bin/$OUT
