package xxh2

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSanityXXH64 逐条比对官方 sanity 向量中的全部 9 条 XXH64 用例：
// len{0,1,4,14,222} × seed{0, 2654435761}，其中 len4 仅 seed0；seed 2654435761 =
// 0x9E3779B1 = prime32_1。期望值逐条誊抄自官方 cli/xsum_sanity_check.c 的
// XSUM_XXH64_testdata 表。
// 输入缓冲由 fillTestBuffer（golden_test.go）生成，与官方 XSUM_fillTestBuffer 一致，
// 测试通过同时间接验证生成器移植的正确性。
func TestSanityXXH64(t *testing.T) {
	buf := fillTestBuffer(222)
	require.Len(t, buf, 222)
	cases := []struct {
		name string
		n    int
		seed uint64
		want uint64
	}{
		{"len0_seed0", 0, 0, 0xEF46DB3751D8E999}, // 官方锚点值
		{"len0_seedPrime32_1", 0, 2654435761, 0xAC75FDA2929B17EF},
		{"len1_seed0", 1, 0, 0xE934A84ADB052768},
		{"len1_seedPrime32_1", 1, 2654435761, 0x5014607643A9B4C3},
		{"len4_seed0", 4, 0, 0x9136A0DCA57457EE}, // 官方 len4 仅 seed0
		{"len14_seed0", 14, 0, 0x8282DCC4994E35C8},
		{"len14_seedPrime32_1", 14, 2654435761, 0xC3BD6BF63DEB6DF0},
		{"len222_seed0", 222, 0, 0xB641AE8CB691C174}, // 官方锚点值
		{"len222_seedPrime32_1", 222, 2654435761, 0x20CB8AB7AE10C14A},
	}
	require.Len(t, cases, 9)
	for _, c := range cases {
		assert.Equalf(t, c.want, Sum64Seed(buf[:c.n], c.seed), "sanity %s", c.name)
	}
}

// TestSum64ZeroAllocInterim 断言一次性 Sum64/Sum64Seed 热路径零分配，与
// alloc_test.go 的 TestAllocs 同口径互补。测量采用 testing.AllocsPerRun 1000
// 次（大次数防整除截断失真），结果以 assert.Zero 断言。
func TestSum64ZeroAllocInterim(t *testing.T) {
	buf := fillTestBuffer(4096)
	require.Len(t, buf, 4096)
	assert.Zero(t, testing.AllocsPerRun(1000, func() {
		Sum64(buf)
		Sum64Seed(buf, 42)
	}))
}

// TestSanityXXH32 逐条比对官方 sanity 向量中的全部 8 条 XXH32 用例：
// len{0,1,4,14,222} × seed{0, 2654435761}；seed 2654435761 = 0x9E3779B1 = prime32_1。
// 期望值逐条誊抄自官方 cli/xsum_sanity_check.c 的 XSUM_XXH32_testdata 表。
// 输入缓冲由 fillTestBuffer（golden_test.go）生成，与官方 XSUM_fillTestBuffer
// 一致（XXH32 与 XXH64 共用同一生成器与 PRIME64 常量），测试通过同时间接验证
// 生成器移植的正确性。
func TestSanityXXH32(t *testing.T) {
	buf := fillTestBuffer(222)
	require.Len(t, buf, 222)
	cases := []struct {
		name string
		n    int
		seed uint32
		want uint32
	}{
		{"len0_seed0", 0, 0, 0x02CC5D05}, // 官方锚点值
		{"len0_seedPrime32_1", 0, 2654435761, 0x36B78AE7},
		{"len1_seed0", 1, 0, 0xCF65B03E},
		{"len1_seedPrime32_1", 1, 2654435761, 0xB4545AA4},
		{"len14_seed0", 14, 0, 0x1208E7E2},
		{"len14_seedPrime32_1", 14, 2654435761, 0x6AF1D1FE},
		{"len222_seed0", 222, 0, 0x5BD11DBD},
		{"len222_seedPrime32_1", 222, 2654435761, 0x58803C5F},
	}
	require.Len(t, cases, 8)
	for _, c := range cases {
		assert.Equalf(t, c.want, Sum32Seed(buf[:c.n], c.seed), "sanity %s", c.name)
	}
}

// TestSum32ZeroAllocInterim 断言一次性 Sum32/Sum32Seed 热路径零分配，与
// TestSum64ZeroAllocInterim 互为镜像，并与 alloc_test.go 的 TestAllocs 同口径
// 互补。测量采用 testing.AllocsPerRun 1000 次（大次数防整除截断失真），结果以
// assert.Zero 断言。
func TestSum32ZeroAllocInterim(t *testing.T) {
	buf := fillTestBuffer(4096)
	require.Len(t, buf, 4096)
	assert.Zero(t, testing.AllocsPerRun(1000, func() {
		Sum32(buf)
		Sum32Seed(buf, 42)
	}))
}
