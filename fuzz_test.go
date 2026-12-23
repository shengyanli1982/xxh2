package xxh2

import (
	"bytes"
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/require"
)

// fuzz 守卫：基于原生 go test fuzz（go1.18+）验证流式与一次性计算的一致性。
// 函数名 FuzzStreamEqualsOneShot 被 CI 的 fuzz 作业按名引用，禁止重命名。
// 核心不变量：同 seed 下流式 == 一次性，Digest32/Digest64 双算法覆盖。
// 种子语料 = 官方 sanity 向量的 len/seed 组合（fillTestBuffer 生成，与
// sanity_test.go 同源）+ 全 0xFF 边界字节（16B/32B/33B 块边界与单字节）。
// Fuzz 目标在测试主 goroutine 运行，可安全使用 require。

// FuzzStreamEqualsOneShot 对任意 (data, seed) 验证四条流式==一次性不变量：
// ① 整块单次 Write（XXH64）；② 逐字节 Write（len(data) ≤ 4096 时执行，防
// 大输入拖垮 fuzz 吞吐；XXH64/XXH32 双侧）；③ 伪随机切分（随机源为
// PCG(uint64(len(data)), seed)，失败语料可精确复现切分序列；双侧，XXH32 侧
// seed 取 uint32(seed)）；④ WriteString == Write（XXH64）。
func FuzzStreamEqualsOneShot(f *testing.F) {
	// 种子语料一：sanity 向量 len{0,1,4,14,222} × seed{0, prime32_1}。
	buf := fillTestBuffer(222)
	for _, l := range []int{0, 1, 4, 14, 222} {
		for _, seed := range []uint64{0, uint64(prime32_1)} {
			f.Add(buf[:l], seed)
		}
	}
	// 种子语料二：边界字节——16B（Digest32 BlockSize 边界）、32B（Digest64 BlockSize
	// 边界）、33B（块边界 +1）、单字节。
	f.Add(bytes.Repeat([]byte{0xFF}, 16), uint64(0))
	f.Add(bytes.Repeat([]byte{0xFF}, 32), uint64(prime32_1))
	f.Add(bytes.Repeat([]byte{0xFF}, 33), uint64(0))
	f.Add([]byte{0xFF}, uint64(0))

	f.Fuzz(func(t *testing.T, data []byte, seed uint64) {
		seed32 := uint32(seed)

		// ① 整块单次 Write（XXH64）：Write 契约返回 (len, nil) 是硬性前提，用 require 断言。
		d64 := New64WithSeed(seed)
		n, err := d64.Write(data)
		require.NoError(t, err)
		require.Equal(t, len(data), n)
		require.Equal(t, Sum64Seed(data, seed), d64.Sum64(), "whole-input stream != one-shot (64)")

		// ② 逐字节 Write（XXH64/XXH32 双侧）；仅小输入执行，防大输入拖垮 fuzz 吞吐。
		if len(data) <= 4096 {
			b64 := New64WithSeed(seed)
			b32 := New32WithSeed(seed32)
			for i := range data {
				n64, err := b64.Write(data[i : i+1])
				require.NoError(t, err)
				require.Equal(t, 1, n64)
				n32, err := b32.Write(data[i : i+1])
				require.NoError(t, err)
				require.Equal(t, 1, n32)
			}
			require.Equal(t, Sum64Seed(data, seed), b64.Sum64(), "byte-at-a-time stream != one-shot (64)")
			require.Equal(t, Sum32Seed(data, seed32), b32.Sum32(), "byte-at-a-time stream != one-shot (32)")
		}

		// ③ 伪随机切分（XXH64/XXH32 双侧）：随机源由 (len(data), seed) 派生，
		// 失败语料可精确复现切分序列；块长 ∈ 1..剩余，保证必然前进、无死循环。
		rng := rand.New(rand.NewPCG(uint64(len(data)), seed))
		c64 := New64WithSeed(seed)
		c32 := New32WithSeed(seed32)
		for pos := 0; pos < len(data); {
			k := 1 + rng.IntN(len(data)-pos)
			wn, err := c64.Write(data[pos : pos+k])
			require.NoError(t, err)
			require.Equal(t, k, wn)
			wn, err = c32.Write(data[pos : pos+k])
			require.NoError(t, err)
			require.Equal(t, k, wn)
			pos += k
		}
		require.Equal(t, Sum64Seed(data, seed), c64.Sum64(), "random-chunked stream != one-shot (64)")
		require.Equal(t, Sum32Seed(data, seed32), c32.Sum32(), "random-chunked stream != one-shot (32)")

		// ④ WriteString == Write（XXH64，与 ① 的 d64 对照）。
		s64 := New64WithSeed(seed)
		sn, err := s64.WriteString(string(data))
		require.NoError(t, err)
		require.Equal(t, len(data), sn)
		require.Equal(t, d64.Sum64(), s64.Sum64(), "WriteString != Write (64)")
	})
}
