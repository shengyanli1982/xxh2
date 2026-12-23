package xxh2

import (
	"math"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// inlineWanted 是 TestInlining 断言必须内联的函数集合：String 一次性 API 4 函数 +
// round 系小函数 + Digest 的 WriteString 两方法。方法条目的书写形式须与编译器
// -m 输出一致（如 (*Digest64).WriteString）。
var inlineWanted = []string{
	"Sum32String",
	"Sum64String",
	"Sum32StringSeed",
	"Sum64StringSeed",
	"round32",
	"round64",
	"(*Digest32).WriteString",
	"(*Digest64).WriteString",
}

// TestInlining 内联守卫：以 runtime.Caller(0) 定位包目录，执行
// `go build -gcflags=-m .` 捕获编译诊断输出，逐行解析 "can inline <name>" 汇成
// 已内联集合后逐项精确断言（token 级比对，避免 Sum64String 被 Sum64StringSeed
// 行的子串误判）。go 构建缓存会重放 -m 诊断输出，缓存命中时断言同样有效。
func TestInlining(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	require.True(t, ok, "runtime.Caller(0) failed")
	cmd := exec.Command("go", "build", "-gcflags=-m", ".")
	cmd.Dir = filepath.Dir(file)
	out, err := cmd.CombinedOutput()
	require.NoErrorf(t, err, "go build -gcflags=-m . failed: %v\n%s", err, out)

	inlined := make(map[string]bool)
	for _, line := range strings.Split(string(out), "\n") {
		i := strings.Index(line, "can inline ")
		if i < 0 {
			continue
		}
		if fields := strings.Fields(line[i+len("can inline "):]); len(fields) > 0 {
			inlined[fields[0]] = true
		}
	}
	for _, name := range inlineWanted {
		assert.Truef(t, inlined[name], "%s not inlined (missing 'can inline'); full -gcflags=-m output:\n%s", name, out)
	}
}

// stringSeeds64/stringSeeds32 是 String==[]byte 一致性测试的 seed 集：0（默认值）、
// 42（任意值）、2654435761（官方 sanity seed，= prime32_1）、MaxUint（位宽上界）。
var (
	stringSeeds64 = []uint64{0, 42, 2654435761, math.MaxUint64}
	stringSeeds32 = []uint32{0, 42, 2654435761, math.MaxUint32}
)

// TestStringEqualsBytes 断言 String 版与 []byte 版逐位一致：长度复用 golden
// 长度集（len 0..1024 逐一遍历 + 边界 4095/4096/1MB，覆盖空串与各档边界）×
// 多 seed，无 seed 版与 Seed 版分别断言；另以官方 sanity 硬编码值锚定 len0 的
// 绝对值（String 路径不止相对一致）。循环内用 assert，单点失败不中断遍历。
func TestStringEqualsBytes(t *testing.T) {
	// 空串边界 + 官方 sanity len0 锚点（期望值与 sanity_test.go 一致）。
	assert.Equal(t, uint64(0xEF46DB3751D8E999), Sum64String(""))
	assert.Equal(t, uint64(0xAC75FDA2929B17EF), Sum64StringSeed("", 2654435761))
	assert.Equal(t, uint32(0x02CC5D05), Sum32String(""))
	assert.Equal(t, uint32(0x36B78AE7), Sum32StringSeed("", 2654435761))

	buf := fillTestBuffer(1048576)
	require.Len(t, buf, 1048576)
	for _, l := range golden64Lens {
		b := buf[:l]
		s := string(b)
		assert.Equalf(t, Sum64(b), Sum64String(s), "XXH64 no-seed len %d mismatch", l)
		assert.Equalf(t, Sum32(b), Sum32String(s), "XXH32 no-seed len %d mismatch", l)
		for _, seed := range stringSeeds64 {
			assert.Equalf(t, Sum64Seed(b, seed), Sum64StringSeed(s, seed), "XXH64 len %d seed %d", l, seed)
		}
		for _, seed := range stringSeeds32 {
			assert.Equalf(t, Sum32Seed(b, seed), Sum32StringSeed(s, seed), "XXH32 len %d seed %d", l, seed)
		}
	}
}

// TestSumStringZeroAllocInterim 断言 String 一次性 API 零分配，与 alloc_test.go 的
// TestAllocs 同口径互补。测量采用 testing.AllocsPerRun 1000 次（大次数防整除截断
// 失真）；输入 s 预先构造并由闭包捕获，闭包内禁止 []byte(s) 转换（转换会引入
// 分配，使测量失真）。
func TestSumStringZeroAllocInterim(t *testing.T) {
	s := string(fillTestBuffer(4096))
	require.Len(t, s, 4096)
	assert.Zero(t, testing.AllocsPerRun(1000, func() {
		Sum64String(s)
		Sum64StringSeed(s, 42)
		Sum32String(s)
		Sum32StringSeed(s, 42)
	}))
}
