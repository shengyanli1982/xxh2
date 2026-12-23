package xxh2

import (
	"encoding/binary"
	"math"
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 性质测试：Digest64 与 Digest32 两侧用例逐项镜像。随机源一律 math/rand/v2 PCG
// 固定种子（可复现）；批量对照循环内用 assert（单点失败不中断遍历），致命前置
// 用 require（失败即终止，后续对照失去意义）。

// propertySeeds64 Digest64 性质测试种子集：0（默认）、42（任意值）、MaxUint64（u64 上界回绕）。
var propertySeeds64 = []uint64{0, 42, math.MaxUint64}

// writeChunked64 按 rng 随机切分将 data 写入 d（含 1/8 概率的空 Write 边界路径），
// 逐段校验 Write 恒返回 (len(p), nil)。块长 ∈ 1..剩余保证前进（防死循环）；
// Write 契约是本文件全部性质对照的致命前置，故用 require。
func writeChunked64(t *testing.T, rng *rand.Rand, d *Digest64, data []byte) {
	t.Helper()
	for pos := 0; pos < len(data); {
		if rng.IntN(8) == 0 { // 空 Write：(0, nil) 边界路径
			n, err := d.Write(nil)
			require.NoError(t, err)
			require.Zero(t, n)
		}
		k := 1 + rng.IntN(len(data)-pos) // 块长 1..剩余
		n, err := d.Write(data[pos : pos+k])
		require.NoError(t, err)
		require.Equal(t, k, n)
		pos += k
	}
}

// TestPropertyDigest64RandomChunking 任意随机分块 Write 序列的流式结果 == 一次性
// Sum64Seed（同 seed）。1024 轮 × 3 seeds = 3072 用例；数据长度 0..4096（跨越
// stripe 边界与短路径），切分点与空块由固定 PCG 随机源生成（可复现）。
func TestPropertyDigest64RandomChunking(t *testing.T) {
	rng := rand.New(rand.NewPCG(42, 1024))
	full := fillTestBuffer(4096)
	for i := 0; i < 1024; i++ {
		data := full[:rng.IntN(len(full)+1)] // 长度 0..4096
		for _, seed := range propertySeeds64 {
			want := Sum64Seed(data, seed)
			d := New64WithSeed(seed)
			writeChunked64(t, rng, d, data)
			assert.Equalf(t, want, d.Sum64(), "chunking round %d seed %d len %d mismatch", i, seed, len(data))
		}
	}
}

// TestPropertyDigest64SumIdempotent Sum64()/Sum(b) 重复调用幂等且不改变状态：
// 结果相同；其后继续 Write 的结果仍 == 一次性全长（finalize 返回值副本，不就
// 地修改累加器状态）。
func TestPropertyDigest64SumIdempotent(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 77))
	full := fillTestBuffer(4096)
	sumBuf := make([]byte, 0, 8) // 预分配足容量：append 增长属调用方分配
	for i := 0; i < 256; i++ {
		prefixLen := rng.IntN(len(full) + 1)
		prefix, suffix := full[:prefixLen], full[prefixLen:]
		seed := propertySeeds64[rng.IntN(len(propertySeeds64))]
		d := New64WithSeed(seed)
		_, err := d.Write(prefix)
		require.NoError(t, err)
		first := d.Sum64()
		for j := 0; j < 3; j++ { // 重复调用幂等
			assert.Equalf(t, first, d.Sum64(), "Sum64 round %d repeat %d mismatch", i, j)
			out := d.Sum(sumBuf[:0])
			require.Len(t, out, 8)
			assert.Equalf(t, first, binary.BigEndian.Uint64(out), "Sum round %d repeat %d mismatch", i, j)
		}
		// 状态不变：Sum 之后继续写后缀，结果仍 == 一次性全长
		n, err := d.Write(suffix)
		require.NoError(t, err)
		require.Equal(t, len(suffix), n)
		assert.Equalf(t, Sum64Seed(full, seed), d.Sum64(), "sum-then-write round %d seed %d mismatch", i, seed)
	}
}

// TestPropertyDigest64ResetEquivalence Write 序列污染状态后：Reset() 等价 New64()
// 新实例、ResetWithSeed(s) 等价 New64WithSeed(s)——行为（哈希值）与状态（序列化
// 快照）双对照（Reset 系重建初始态即可，内部缓冲无需清零）。
func TestPropertyDigest64ResetEquivalence(t *testing.T) {
	rng := rand.New(rand.NewPCG(11, 22))
	full := fillTestBuffer(1024)
	for i := 0; i < 128; i++ {
		pollute := full[:rng.IntN(len(full)+1)] // 污染数据（任意长度，跨 stripe 边界）
		data := full[:rng.IntN(len(full)+1)]    // 重置后的对照数据
		for _, seed := range propertySeeds64 {
			d := New64WithSeed(seed)
			_, err := d.Write(pollute)
			require.NoError(t, err)

			d.Reset() // 应等价 seed=0 新实例
			fresh := New64()
			_, err = d.Write(data)
			require.NoError(t, err)
			_, err = fresh.Write(data)
			require.NoError(t, err)
			assert.Equalf(t, fresh.Sum64(), d.Sum64(), "Reset hash round %d mismatch", i)
			assert.Equalf(t, Sum64(data), d.Sum64(), "Reset vs one-shot round %d mismatch", i)
			wantSnap, err := fresh.MarshalBinary()
			require.NoError(t, err)
			gotSnap, err := d.MarshalBinary()
			require.NoError(t, err)
			assert.Equalf(t, wantSnap, gotSnap, "Reset snapshot round %d mismatch", i)

			d.ResetWithSeed(seed) // 应等价同 seed 新实例
			seeded := New64WithSeed(seed)
			_, err = d.Write(data)
			require.NoError(t, err)
			_, err = seeded.Write(data)
			require.NoError(t, err)
			assert.Equalf(t, seeded.Sum64(), d.Sum64(), "ResetWithSeed hash round %d seed %d mismatch", i, seed)
			assert.Equalf(t, Sum64Seed(data, seed), d.Sum64(), "ResetWithSeed vs one-shot round %d mismatch", i)
		}
	}
}

// TestPropertyDigest64WriteStringEqualsWrite d.WriteString(s) 与 d.Write([]byte(s))
// 在同内容、同 seed、同随机切分下逐位一致：哈希值与序列化快照双对照
// （str.go 的零拷贝只读视图不改变语义）。
func TestPropertyDigest64WriteStringEqualsWrite(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 33))
	full := fillTestBuffer(4096)
	for i := 0; i < 512; i++ {
		data := full[:rng.IntN(len(full)+1)]
		s := string(data)
		seed := propertySeeds64[rng.IntN(len(propertySeeds64))]
		ds := New64WithSeed(seed) // WriteString 路径
		db := New64WithSeed(seed) // Write 路径对照
		for pos := 0; pos < len(s); {
			k := 1 + rng.IntN(len(s)-pos) // 同一随机切分同时驱动两条路径
			ns, err := ds.WriteString(s[pos : pos+k])
			require.NoError(t, err)
			require.Equal(t, k, ns)
			nb, err := db.Write([]byte(s[pos : pos+k]))
			require.NoError(t, err)
			require.Equal(t, k, nb)
			pos += k
		}
		assert.Equalf(t, db.Sum64(), ds.Sum64(), "WriteString hash round %d len %d mismatch", i, len(s))
		assert.Equalf(t, Sum64Seed(data, seed), ds.Sum64(), "WriteString vs one-shot round %d mismatch", i)
		snapS, err := ds.MarshalBinary()
		require.NoError(t, err)
		snapB, err := db.MarshalBinary()
		require.NoError(t, err)
		assert.Equalf(t, snapB, snapS, "WriteString snapshot round %d mismatch", i)
	}
}

// TestPropertyDigest64MarshalRoundTrip 任意 Write 序列 → MarshalBinary →
// UnmarshalBinary 到零值新实例 → 继续 Write，结果 == 不中断路径的一次性
// Sum64Seed；且恢复端快照逐字节 == 源快照（快照布局确定性是跨 GOARCH 一致的
// 前提，交叉恢复由 CI 交叉编译矩阵验证）。附确定性边界前缀表（跨 stripe 边界）。
func TestPropertyDigest64MarshalRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 55))
	full := fillTestBuffer(4096)
	for i := 0; i < 512; i++ {
		totalLen := rng.IntN(len(full) + 1)
		split := rng.IntN(totalLen + 1) // 前缀/后缀切点 0..totalLen
		prefix, suffix := full[:split], full[split:totalLen]
		seed := propertySeeds64[rng.IntN(len(propertySeeds64))]
		d := New64WithSeed(seed)
		writeChunked64(t, rng, d, prefix) // 随机切分前缀（含空块，n 覆盖 0..31）
		snap, err := d.MarshalBinary()
		require.NoError(t, err)
		var restored Digest64 // 零值实例：经合法快照恢复即就绪
		require.NoError(t, restored.UnmarshalBinary(snap))
		resnap, err := restored.MarshalBinary() // 恢复端快照逐字节 == 源快照
		require.NoError(t, err)
		assert.Equalf(t, snap, resnap, "re-marshal round %d mismatch", i)
		n, err := restored.Write(suffix)
		require.NoError(t, err)
		require.Equal(t, len(suffix), n)
		n, err = d.Write(suffix) // 不中断路径同步推进
		require.NoError(t, err)
		require.Equal(t, len(suffix), n)
		want := Sum64Seed(full[:totalLen], seed)
		assert.Equalf(t, want, d.Sum64(), "no-interruption round %d mismatch", i)
		assert.Equalf(t, want, restored.Sum64(), "round-trip round %d split %d total %d mismatch", i, split, totalLen)
	}
	// 确定性边界：前缀长度跨 stripe 边界 {0,1,31,32,33,63,64,65} × 全部 seeds
	boundary := []int{0, 1, 31, 32, 33, 63, 64, 65}
	for _, pl := range boundary {
		for _, seed := range propertySeeds64 {
			prefix, suffix := full[:pl], full[pl:100]
			d := New64WithSeed(seed)
			_, err := d.Write(prefix)
			require.NoError(t, err)
			snap, err := d.MarshalBinary()
			require.NoError(t, err)
			var restored Digest64
			require.NoError(t, restored.UnmarshalBinary(snap))
			_, err = restored.Write(suffix)
			require.NoError(t, err)
			_, err = d.Write(suffix)
			require.NoError(t, err)
			assert.Equalf(t, d.Sum64(), restored.Sum64(), "boundary prefix %d seed %d mismatch", pl, seed)
			assert.Equalf(t, Sum64Seed(full[:100], seed), restored.Sum64(), "boundary vs one-shot prefix %d seed %d mismatch", pl, seed)
		}
	}
}

// —— Digest32 侧性质测试：逐项镜像上方 Digest64 用例。随机源同为 math/rand/v2
// PCG 固定种子（与 64 侧独立、均可复现）；assert/require 纪律同上——

// propertySeeds32 Digest32 性质测试种子集：0（默认）、42（任意值）、MaxUint32（u32 上界回绕）。
var propertySeeds32 = []uint32{0, 42, math.MaxUint32}

// writeChunked32 按 rng 随机切分将 data 写入 d（含 1/8 概率的空 Write 边界路径），
// 逐段校验 Write 恒返回 (len(p), nil)。块长 ∈ 1..剩余保证前进（防死循环）；
// Write 契约是本文件全部性质对照的致命前置，故用 require。
func writeChunked32(t *testing.T, rng *rand.Rand, d *Digest32, data []byte) {
	t.Helper()
	for pos := 0; pos < len(data); {
		if rng.IntN(8) == 0 { // 空 Write：(0, nil) 边界路径
			n, err := d.Write(nil)
			require.NoError(t, err)
			require.Zero(t, n)
		}
		k := 1 + rng.IntN(len(data)-pos) // 块长 1..剩余
		n, err := d.Write(data[pos : pos+k])
		require.NoError(t, err)
		require.Equal(t, k, n)
		pos += k
	}
}

// TestPropertyDigest32RandomChunking 任意随机分块 Write 序列的流式结果 == 一次性
// Sum32Seed（同 seed）。1024 轮 × 3 seeds = 3072 用例；数据长度 0..4096（跨越
// 16B stripe 边界与短路径），切分点与空块由固定 PCG 随机源生成（可复现）。
func TestPropertyDigest32RandomChunking(t *testing.T) {
	rng := rand.New(rand.NewPCG(4232, 102432))
	full := fillTestBuffer(4096)
	for i := 0; i < 1024; i++ {
		data := full[:rng.IntN(len(full)+1)] // 长度 0..4096
		for _, seed := range propertySeeds32 {
			want := Sum32Seed(data, seed)
			d := New32WithSeed(seed)
			writeChunked32(t, rng, d, data)
			assert.Equalf(t, want, d.Sum32(), "chunking round %d seed %d len %d mismatch", i, seed, len(data))
		}
	}
}

// TestPropertyDigest32SumIdempotent Sum32()/Sum(b) 重复调用幂等且不改变状态：
// 结果相同；其后继续 Write 的结果仍 == 一次性全长（finalize 返回值副本，不就
// 地修改累加器状态）。
func TestPropertyDigest32SumIdempotent(t *testing.T) {
	rng := rand.New(rand.NewPCG(732, 7732))
	full := fillTestBuffer(4096)
	sumBuf := make([]byte, 0, 4) // 预分配足容量：append 增长属调用方分配
	for i := 0; i < 256; i++ {
		prefixLen := rng.IntN(len(full) + 1)
		prefix, suffix := full[:prefixLen], full[prefixLen:]
		seed := propertySeeds32[rng.IntN(len(propertySeeds32))]
		d := New32WithSeed(seed)
		_, err := d.Write(prefix)
		require.NoError(t, err)
		first := d.Sum32()
		for j := 0; j < 3; j++ { // 重复调用幂等
			assert.Equalf(t, first, d.Sum32(), "Sum32 round %d repeat %d mismatch", i, j)
			out := d.Sum(sumBuf[:0])
			require.Len(t, out, 4)
			assert.Equalf(t, first, binary.BigEndian.Uint32(out), "Sum round %d repeat %d mismatch", i, j)
		}
		// 状态不变：Sum 之后继续写后缀，结果仍 == 一次性全长
		n, err := d.Write(suffix)
		require.NoError(t, err)
		require.Equal(t, len(suffix), n)
		assert.Equalf(t, Sum32Seed(full, seed), d.Sum32(), "sum-then-write round %d seed %d mismatch", i, seed)
	}
}

// TestPropertyDigest32ResetEquivalence Write 序列污染状态后：Reset() 等价 New32()
// 新实例、ResetWithSeed(s) 等价 New32WithSeed(s)——行为（哈希值）与状态（序列化
// 快照）双对照（Reset 系重建初始态即可，内部缓冲无需清零）。
func TestPropertyDigest32ResetEquivalence(t *testing.T) {
	rng := rand.New(rand.NewPCG(1132, 2232))
	full := fillTestBuffer(1024)
	for i := 0; i < 128; i++ {
		pollute := full[:rng.IntN(len(full)+1)] // 污染数据（任意长度，跨 stripe 边界）
		data := full[:rng.IntN(len(full)+1)]    // 重置后的对照数据
		for _, seed := range propertySeeds32 {
			d := New32WithSeed(seed)
			_, err := d.Write(pollute)
			require.NoError(t, err)

			d.Reset() // 应等价 seed=0 新实例
			fresh := New32()
			_, err = d.Write(data)
			require.NoError(t, err)
			_, err = fresh.Write(data)
			require.NoError(t, err)
			assert.Equalf(t, fresh.Sum32(), d.Sum32(), "Reset hash round %d mismatch", i)
			assert.Equalf(t, Sum32(data), d.Sum32(), "Reset vs one-shot round %d mismatch", i)
			wantSnap, err := fresh.MarshalBinary()
			require.NoError(t, err)
			gotSnap, err := d.MarshalBinary()
			require.NoError(t, err)
			assert.Equalf(t, wantSnap, gotSnap, "Reset snapshot round %d mismatch", i)

			d.ResetWithSeed(seed) // 应等价同 seed 新实例
			seeded := New32WithSeed(seed)
			_, err = d.Write(data)
			require.NoError(t, err)
			_, err = seeded.Write(data)
			require.NoError(t, err)
			assert.Equalf(t, seeded.Sum32(), d.Sum32(), "ResetWithSeed hash round %d seed %d mismatch", i, seed)
			assert.Equalf(t, Sum32Seed(data, seed), d.Sum32(), "ResetWithSeed vs one-shot round %d mismatch", i)
		}
	}
}

// TestPropertyDigest32WriteStringEqualsWrite d.WriteString(s) 与 d.Write([]byte(s))
// 在同内容、同 seed、同随机切分下逐位一致：哈希值与序列化快照双对照
// （str.go 的零拷贝只读视图不改变语义）。
func TestPropertyDigest32WriteStringEqualsWrite(t *testing.T) {
	rng := rand.New(rand.NewPCG(332, 3332))
	full := fillTestBuffer(4096)
	for i := 0; i < 512; i++ {
		data := full[:rng.IntN(len(full)+1)]
		s := string(data)
		seed := propertySeeds32[rng.IntN(len(propertySeeds32))]
		ds := New32WithSeed(seed) // WriteString 路径
		db := New32WithSeed(seed) // Write 路径对照
		for pos := 0; pos < len(s); {
			k := 1 + rng.IntN(len(s)-pos) // 同一随机切分同时驱动两条路径
			ns, err := ds.WriteString(s[pos : pos+k])
			require.NoError(t, err)
			require.Equal(t, k, ns)
			nb, err := db.Write([]byte(s[pos : pos+k]))
			require.NoError(t, err)
			require.Equal(t, k, nb)
			pos += k
		}
		assert.Equalf(t, db.Sum32(), ds.Sum32(), "WriteString hash round %d len %d mismatch", i, len(s))
		assert.Equalf(t, Sum32Seed(data, seed), ds.Sum32(), "WriteString vs one-shot round %d mismatch", i)
		snapS, err := ds.MarshalBinary()
		require.NoError(t, err)
		snapB, err := db.MarshalBinary()
		require.NoError(t, err)
		assert.Equalf(t, snapB, snapS, "WriteString snapshot round %d mismatch", i)
	}
}

// TestPropertyDigest32MarshalRoundTrip 任意 Write 序列 → MarshalBinary →
// UnmarshalBinary 到零值新实例 → 继续 Write，结果 == 不中断路径的一次性
// Sum32Seed；且恢复端快照逐字节 == 源快照（快照布局确定性是跨 GOARCH 一致的
// 前提，交叉恢复由 CI 交叉编译矩阵验证）。附确定性边界前缀表（跨 16B stripe 边界）。
func TestPropertyDigest32MarshalRoundTrip(t *testing.T) {
	rng := rand.New(rand.NewPCG(532, 5532))
	full := fillTestBuffer(4096)
	for i := 0; i < 512; i++ {
		totalLen := rng.IntN(len(full) + 1)
		split := rng.IntN(totalLen + 1) // 前缀/后缀切点 0..totalLen
		prefix, suffix := full[:split], full[split:totalLen]
		seed := propertySeeds32[rng.IntN(len(propertySeeds32))]
		d := New32WithSeed(seed)
		writeChunked32(t, rng, d, prefix) // 随机切分前缀（含空块，n 覆盖 0..15）
		snap, err := d.MarshalBinary()
		require.NoError(t, err)
		var restored Digest32 // 零值实例：经合法快照恢复即就绪
		require.NoError(t, restored.UnmarshalBinary(snap))
		resnap, err := restored.MarshalBinary() // 恢复端快照逐字节 == 源快照
		require.NoError(t, err)
		assert.Equalf(t, snap, resnap, "re-marshal round %d mismatch", i)
		n, err := restored.Write(suffix)
		require.NoError(t, err)
		require.Equal(t, len(suffix), n)
		n, err = d.Write(suffix) // 不中断路径同步推进
		require.NoError(t, err)
		require.Equal(t, len(suffix), n)
		want := Sum32Seed(full[:totalLen], seed)
		assert.Equalf(t, want, d.Sum32(), "no-interruption round %d mismatch", i)
		assert.Equalf(t, want, restored.Sum32(), "round-trip round %d split %d total %d mismatch", i, split, totalLen)
	}
	// 确定性边界：前缀长度跨 16B stripe 边界 {0,1,15,16,17,31,32,33} × 全部 seeds
	boundary := []int{0, 1, 15, 16, 17, 31, 32, 33}
	for _, pl := range boundary {
		for _, seed := range propertySeeds32 {
			prefix, suffix := full[:pl], full[pl:100]
			d := New32WithSeed(seed)
			_, err := d.Write(prefix)
			require.NoError(t, err)
			snap, err := d.MarshalBinary()
			require.NoError(t, err)
			var restored Digest32
			require.NoError(t, restored.UnmarshalBinary(snap))
			_, err = restored.Write(suffix)
			require.NoError(t, err)
			_, err = d.Write(suffix)
			require.NoError(t, err)
			assert.Equalf(t, d.Sum32(), restored.Sum32(), "boundary prefix %d seed %d mismatch", pl, seed)
			assert.Equalf(t, Sum32Seed(full[:100], seed), restored.Sum32(), "boundary vs one-shot prefix %d seed %d mismatch", pl, seed)
		}
	}
}
