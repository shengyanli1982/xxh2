package xxh2

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// allocRuns 是 AllocsPerRun 的迭代次数（≥1000，大次数防整除截断失真）。
const allocRuns = 1000

// alloc 汇变量防止结果被丢弃的纯计算闭包（New 系/Sum 系/常量方法）被优化器 DCE
// 消除，导致守卫空转。bench 侧由 b.Loop 自动保活，alloc 测量无该机制，改用包级
// 汇赋值保活；汇赋值本身零分配，不污染测量。
var (
	allocSinkU64 uint64
	allocSinkU32 uint32
	allocSinkB64 []byte
	allocSinkB32 []byte
	allocSinkInt int
)

// assertZeroAllocs 对单个闭包做零分配断言：机制用 testing.AllocsPerRun，
// 结果数值以 assert.Zero 呈现。
func assertZeroAllocs(t *testing.T, f func()) {
	t.Helper()
	assert.Zerof(t, testing.AllocsPerRun(allocRuns, f),
		"zero-alloc gate failed: AllocsPerRun(%d), want 0", allocRuns)
}

// TestAllocs 热路径零分配守卫。函数名被门禁命令 `go test -run TestAllocs ./...`
// 按名引用，禁止修改。
//
// 覆盖面：
//   - 一次性 8 函数：Sum32/Sum64/Sum32Seed/Sum64Seed/Sum32String/Sum64String/
//     Sum32StringSeed/Sum64StringSeed（4KB 代表性缓冲与字符串预构造后闭包捕获）；
//   - Digest32/64 热路径全量：New/NewWithSeed/Write/WriteString/Sum/Sum32(Sum64)/
//     Reset/ResetWithSeed/Size/BlockSize（Digest 预构造捕获）。
//
// MarshalBinary/UnmarshalBinary 为非热路径，不计入门禁（快照返回值的一次分配
// 属设计承诺）。
//
// 测量注意事项：
//   - Sum(b) 须传预分配足容量缓冲 sum[:0]——容量不足时的 append 增长属调用方
//     分配，传 nil 会误报门禁失败；
//   - 闭包内禁止 []byte(s)/string(b) 转换（转换分配使测量失真），输入一律预构造；
//   - New/NewWithSeed 的测量口径为“是否逃逸由调用方决定”：以非逃逸闭包验证
//     构造器自身零堆分配（不逃逸即栈分配）；调用方使 Digest 逃逸的场景不属
//     本门禁语义。
func TestAllocs(t *testing.T) {
	buf := fillTestBuffer(4096) // 4KB 代表性缓冲，预构造后由闭包捕获
	str := string(buf)          // String 系输入预构造；闭包内禁止 []byte(s) 转换
	require.Len(t, buf, 4096)
	require.Len(t, str, 4096)

	// —— 一次性 8 函数（sum64/sum32 内核不可内联，调用不会被 DCE，无需汇）——
	t.Run("Sum32", func(t *testing.T) { assertZeroAllocs(t, func() { Sum32(buf) }) })
	t.Run("Sum64", func(t *testing.T) { assertZeroAllocs(t, func() { Sum64(buf) }) })
	t.Run("Sum32Seed", func(t *testing.T) { assertZeroAllocs(t, func() { Sum32Seed(buf, 42) }) })
	t.Run("Sum64Seed", func(t *testing.T) { assertZeroAllocs(t, func() { Sum64Seed(buf, 42) }) })
	t.Run("Sum32String", func(t *testing.T) { assertZeroAllocs(t, func() { Sum32String(str) }) })
	t.Run("Sum64String", func(t *testing.T) { assertZeroAllocs(t, func() { Sum64String(str) }) })
	t.Run("Sum32StringSeed", func(t *testing.T) { assertZeroAllocs(t, func() { Sum32StringSeed(str, 42) }) })
	t.Run("Sum64StringSeed", func(t *testing.T) { assertZeroAllocs(t, func() { Sum64StringSeed(str, 42) }) })

	// —— Digest64 热路径全量（写方法经捕获实例产生真实状态变更，不可被 DCE；
	// 纯计算方法经汇保活）——
	d64 := New64()                 // 预构造后由闭包捕获
	sum64Buf := make([]byte, 0, 8) // Sum 足容量缓冲：cap=Size()=8
	t.Run("Digest64/New", func(t *testing.T) {
		assertZeroAllocs(t, func() { allocSinkU64 = New64().Sum64() })
	})
	t.Run("Digest64/NewWithSeed", func(t *testing.T) {
		assertZeroAllocs(t, func() { allocSinkU64 = New64WithSeed(42).Sum64() })
	})
	t.Run("Digest64/Write", func(t *testing.T) {
		assertZeroAllocs(t, func() { d64.Write(buf) })
	})
	t.Run("Digest64/WriteString", func(t *testing.T) {
		assertZeroAllocs(t, func() { d64.WriteString(str) })
	})
	t.Run("Digest64/Sum", func(t *testing.T) {
		assertZeroAllocs(t, func() { allocSinkB64 = d64.Sum(sum64Buf[:0]) })
	})
	t.Run("Digest64/Sum64", func(t *testing.T) {
		assertZeroAllocs(t, func() { allocSinkU64 = d64.Sum64() })
	})
	t.Run("Digest64/Reset", func(t *testing.T) {
		assertZeroAllocs(t, func() { d64.Reset() })
	})
	t.Run("Digest64/ResetWithSeed", func(t *testing.T) {
		assertZeroAllocs(t, func() { d64.ResetWithSeed(42) })
	})
	t.Run("Digest64/Size", func(t *testing.T) {
		assertZeroAllocs(t, func() { allocSinkInt = d64.Size() })
	})
	t.Run("Digest64/BlockSize", func(t *testing.T) {
		assertZeroAllocs(t, func() { allocSinkInt = d64.BlockSize() })
	})

	// —— Digest32 热路径全量（Digest64 对称；Sum 缓冲 cap=Size()=4）——
	d32 := New32()
	sum32Buf := make([]byte, 0, 4)
	t.Run("Digest32/New", func(t *testing.T) {
		assertZeroAllocs(t, func() { allocSinkU32 = New32().Sum32() })
	})
	t.Run("Digest32/NewWithSeed", func(t *testing.T) {
		assertZeroAllocs(t, func() { allocSinkU32 = New32WithSeed(42).Sum32() })
	})
	t.Run("Digest32/Write", func(t *testing.T) {
		assertZeroAllocs(t, func() { d32.Write(buf) })
	})
	t.Run("Digest32/WriteString", func(t *testing.T) {
		assertZeroAllocs(t, func() { d32.WriteString(str) })
	})
	t.Run("Digest32/Sum", func(t *testing.T) {
		assertZeroAllocs(t, func() { allocSinkB32 = d32.Sum(sum32Buf[:0]) })
	})
	t.Run("Digest32/Sum32", func(t *testing.T) {
		assertZeroAllocs(t, func() { allocSinkU32 = d32.Sum32() })
	})
	t.Run("Digest32/Reset", func(t *testing.T) {
		assertZeroAllocs(t, func() { d32.Reset() })
	})
	t.Run("Digest32/ResetWithSeed", func(t *testing.T) {
		assertZeroAllocs(t, func() { d32.ResetWithSeed(42) })
	})
	t.Run("Digest32/Size", func(t *testing.T) {
		assertZeroAllocs(t, func() { allocSinkInt = d32.Size() })
	})
	t.Run("Digest32/BlockSize", func(t *testing.T) {
		assertZeroAllocs(t, func() { allocSinkInt = d32.BlockSize() })
	})
}
