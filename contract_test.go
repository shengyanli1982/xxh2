package xxh2

import (
	"encoding/binary"
	"math"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 契约测试：锁定 Digest 的公共行为契约。序列化 magic 基准字节在本文件硬编码，
// 独立于实现常量。magic 字节值为自定义：与 cespare、felixbuenenburg（"x32\x01"）、
// OneOfOne（"xxh\x07"/"xxh\x08"）等库刻意不同，避免跨库反序列化混淆。

// wantMagic64/wantMagic32 契约基准硬编码字节：独立于实现常量，实现漂移即测试失败。
var (
	wantMagic64 = [5]byte{'X', 'H', '6', '4', 0x01} // XXH64：算法标识 "XH64" + 格式版本 0x01
	wantMagic32 = [5]byte{'X', 'H', '3', '2', 0x01} // XXH32：算法标识 "XH32" + 格式版本 0x01，供跨算法 error 用例对照
)

// TestContractDigest64MagicLock 锁定序列化常量体系：magicV1 格式版本字节、
// algoXXH64/algoXXH32 算法标识与完整 magic 头。实现常量与硬编码基准任一漂移
// 即失败。
func TestContractDigest64MagicLock(t *testing.T) {
	assert.Equal(t, byte(0x01), magicV1)
	assert.Equal(t, "XH64", algoXXH64)
	assert.Equal(t, "XH32", algoXXH32)
	assert.Equal(t, wantMagic64, magic64)
	assert.Equal(t, wantMagic32, magic32)
}

// TestContractDigest64 基础契约：Write/WriteString 恒返回 (len, nil)；Size==8、
// BlockSize==32；Sum(b) 以大端追加 8 字节并保留 b 原前缀（append 语义）；
// Sum64 幂等，连续调用不改状态。
func TestContractDigest64(t *testing.T) {
	buf := fillTestBuffer(222)
	d := New64WithSeed(42)

	n, err := d.Write(buf[:100])
	require.NoError(t, err)
	assert.Equal(t, 100, n)
	ns, err := d.WriteString(string(buf[100:200]))
	require.NoError(t, err)
	assert.Equal(t, 100, ns)
	n, err = d.Write(nil) // 空 Write 边界：(0, nil)
	require.NoError(t, err)
	assert.Zero(t, n)

	assert.Equal(t, 8, d.Size())
	assert.Equal(t, 32, d.BlockSize())

	first := d.Sum64()
	assert.Equal(t, first, d.Sum64()) // 连续两次调用相等（值副本 finalize）

	// Sum(b)：canonical 大端追加，手工移位对照（不依赖 binary 包实现）
	prefix := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	out := d.Sum(prefix)
	require.Len(t, out, len(prefix)+8)
	assert.Equal(t, []byte{0xDE, 0xAD, 0xBE, 0xEF}, out[:4]) // 非空 b 原前缀保留
	wantBE := []byte{
		byte(first >> 56), byte(first >> 48), byte(first >> 40), byte(first >> 32),
		byte(first >> 24), byte(first >> 16), byte(first >> 8), byte(first),
	}
	assert.Equal(t, wantBE, out[4:]) // 大端 8 字节 == Sum64()

	// Sum 不改状态：追加后仍可续写并收敛到一次性结果
	n, err = d.Write(buf[200:222])
	require.NoError(t, err)
	assert.Equal(t, 22, n)
	assert.Equal(t, Sum64Seed(buf, 42), d.Sum64())
}

// TestContractDigest64SnapshotLayout 快照逐字段对照（固定头 49B）：
// [0:5]==magic64、[5:13]==total LE、[13:45]==v1..v4 LE、[45:49]==n LE、
// [49:]==mem[:n]；总长==49+n（n∈0..31）。字段期望值独立推导：短路径按 seed
// 初始态算术，长路径以 round64 链复算，锁定偏移、字节序与字段序。
func TestContractDigest64SnapshotLayout(t *testing.T) {
	// 导出快照长度上界与布局互相钉死：MaxSnapshotLen64 == 固定头 49 + n 上界 31
	require.Equal(t, 49+31, MaxSnapshotLen64)

	buf := fillTestBuffer(100)
	seed := uint64(0x0123456789ABCDEF)

	t.Run("short", func(t *testing.T) { // 短路径：total<32，无 stripe 消费
		d := New64WithSeed(seed)
		_, err := d.Write(buf[:20])
		require.NoError(t, err)
		snap, err := d.MarshalBinary()
		require.NoError(t, err)
		require.Len(t, snap, 49+20)
		assert.Equal(t, wantMagic64[:], snap[0:5])
		assert.Equal(t, uint64(20), binary.LittleEndian.Uint64(snap[5:13]))                // total LE
		assert.Equal(t, seed+prime64_1+prime64_2, binary.LittleEndian.Uint64(snap[13:21])) // v1
		assert.Equal(t, seed+prime64_2, binary.LittleEndian.Uint64(snap[21:29]))           // v2
		assert.Equal(t, seed, binary.LittleEndian.Uint64(snap[29:37]))                     // v3
		assert.Equal(t, seed-prime64_1, binary.LittleEndian.Uint64(snap[37:45]))           // v4
		assert.Equal(t, uint32(20), binary.LittleEndian.Uint32(snap[45:49]))               // n LE
		assert.Equal(t, buf[:20], snap[49:])                                               // mem[:n] 原始字节
	})

	t.Run("striped", func(t *testing.T) { // 长路径：2 stripe + 6B 尾部
		d := New64WithSeed(seed)
		_, err := d.Write(buf[:70])
		require.NoError(t, err)
		v1 := round64(seed+prime64_1+prime64_2, binary.LittleEndian.Uint64(buf[0:8]))
		v2 := round64(seed+prime64_2, binary.LittleEndian.Uint64(buf[8:16]))
		v3 := round64(seed, binary.LittleEndian.Uint64(buf[16:24]))
		v4 := round64(seed-prime64_1, binary.LittleEndian.Uint64(buf[24:32]))
		v1 = round64(v1, binary.LittleEndian.Uint64(buf[32:40]))
		v2 = round64(v2, binary.LittleEndian.Uint64(buf[40:48]))
		v3 = round64(v3, binary.LittleEndian.Uint64(buf[48:56]))
		v4 = round64(v4, binary.LittleEndian.Uint64(buf[56:64]))
		snap, err := d.MarshalBinary()
		require.NoError(t, err)
		require.Len(t, snap, 49+6)
		assert.Equal(t, wantMagic64[:], snap[0:5])
		assert.Equal(t, uint64(70), binary.LittleEndian.Uint64(snap[5:13]))
		assert.Equal(t, v1, binary.LittleEndian.Uint64(snap[13:21]))
		assert.Equal(t, v2, binary.LittleEndian.Uint64(snap[21:29]))
		assert.Equal(t, v3, binary.LittleEndian.Uint64(snap[29:37]))
		assert.Equal(t, v4, binary.LittleEndian.Uint64(snap[37:45]))
		assert.Equal(t, uint32(6), binary.LittleEndian.Uint32(snap[45:49]))
		assert.Equal(t, buf[64:70], snap[49:])
	})

	t.Run("nrange", func(t *testing.T) { // n 值域：任意 L 后 n==L mod 32 ∈ 0..31
		full := fillTestBuffer(200)
		d := New64()
		for l := 0; l <= 200; l++ {
			d.Reset()
			_, err := d.Write(full[:l])
			require.NoError(t, err)
			snap, err := d.MarshalBinary()
			require.NoError(t, err)
			n := binary.LittleEndian.Uint32(snap[45:49])
			assert.Equalf(t, uint32(l%32), n, "len %d: n field", l)
			assert.LessOrEqualf(t, n, uint32(31), "len %d: n range", l)
			assert.Lenf(t, snap, 49+int(n), "len %d: snapshot total length", l)
			assert.Equalf(t, uint64(l), binary.LittleEndian.Uint64(snap[5:13]), "len %d: total field", l)
		}
	})
}

// TestContractUnmarshalInvalid64 无效数据表：截断/坏 magic/坏版本/跨算法标识/
// n 越域/总长失配，全部返回 error 且不 panic；error 身份以 errors.Is 锁定
// （哨兵错误）。跨算法用例手工构造 XXH32 形状字节，无需 Digest32 参与。
func TestContractUnmarshalInvalid64(t *testing.T) {
	// 合法基准快照：seed=0 零输入状态（n=0，总长 49）
	valid, err := New64().MarshalBinary()
	require.NoError(t, err)
	require.Len(t, valid, 49)

	// 跨算法 XXH32 形状快照：magic32(5) + total u64(8) + v1..v4 u32(16)
	// + n u32(4) = 33B 合法 XXH32 快照长度，数值字段以零值垃圾填充。
	xxh32Shaped := make([]byte, 33)
	copy(xxh32Shaped, wantMagic32[:])
	require.Len(t, xxh32Shaped, 33)

	// 跨算法且长度 ≥49：绕过长度前置校验，专门命中 magic 校验分支
	xxh32Padded := make([]byte, 49)
	copy(xxh32Padded, wantMagic32[:]) // 其余全零：n=0、总长 49==49+0

	badMagic := make([]byte, 49)
	copy(badMagic, valid)
	badMagic[0] = 'Y' // 坏算法标识

	badVersion := make([]byte, 49)
	copy(badVersion, valid)
	badVersion[4] = 0x02 // 坏格式版本

	nOutOfRange := make([]byte, 49+32)
	copy(nOutOfRange, valid)
	binary.LittleEndian.PutUint32(nOutOfRange[45:49], 32) // n=32 越域（合法 0..31）

	nHuge := make([]byte, 49)
	copy(nHuge, valid)
	binary.LittleEndian.PutUint32(nHuge[45:49], 0xFFFFFFFF) // n u32 上界

	lenMismatchShort := make([]byte, 49+4) // 声明 n=5 但尾部仅 4 字节
	copy(lenMismatchShort, valid)
	binary.LittleEndian.PutUint32(lenMismatchShort[45:49], 5)

	lenMismatchLong := make([]byte, 49+6) // 声明 n=5 但尾部多 1 字节
	copy(lenMismatchLong, valid)
	binary.LittleEndian.PutUint32(lenMismatchLong[45:49], 5)

	cases := []struct {
		name string
		data []byte
		want error
	}{
		{"empty slice", []byte{}, ErrSnapshotLength},
		{"nil slice", nil, ErrSnapshotLength},
		{"truncated to 48B", valid[:48], ErrSnapshotLength},
		{"bad magic algo id", badMagic, ErrSnapshotMagic},
		{"bad format version", badVersion, ErrSnapshotMagic},
		{"cross-algo XXH32-shaped 33B", xxh32Shaped, ErrSnapshotLength},
		{"cross-algo XXH32 header 49B", xxh32Padded, ErrSnapshotMagic},
		{"n=32 out of range", nOutOfRange, ErrBufferCount},
		{"n=u32 upper bound out of range", nHuge, ErrBufferCount},
		{"total < 49+n", lenMismatchShort, ErrSnapshotLength},
		{"total > 49+n", lenMismatchLong, ErrSnapshotLength},
	}
	for _, c := range cases {
		var d Digest64 // 零值实例：无效数据不得 panic
		var err error
		assert.NotPanicsf(t, func() { err = d.UnmarshalBinary(c.data) }, "case %s", c.name)
		assert.Errorf(t, err, "case %s", c.name)
		assert.ErrorIsf(t, err, c.want, "case %s", c.name)
	}
}

// TestContractZeroValueUnmarshalReady64 零值 Digest64 经合法快照 UnmarshalBinary 后
// 就绪：直接 Write 续写 == 源实例不中断写同一序列 == 一次性全长结果。前缀切点
// 覆盖 stripe 边界与 n 值域两端。
func TestContractZeroValueUnmarshalReady64(t *testing.T) {
	buf := fillTestBuffer(200)
	seeds := []uint64{0, 42, math.MaxUint64}
	splits := []int{0, 1, 31, 32, 33, 100, 199}
	for _, seed := range seeds {
		for _, split := range splits {
			src := New64WithSeed(seed)
			_, err := src.Write(buf[:split])
			require.NoError(t, err)
			snap, err := src.MarshalBinary()
			require.NoError(t, err)

			var zero Digest64 // 零值：直接 Write 不可用（见包文档警告），经合法快照就绪
			require.NoError(t, zero.UnmarshalBinary(snap))
			nz, err := zero.Write(buf[split:])
			require.NoError(t, err)
			assert.Equal(t, len(buf)-split, nz)

			ns, err := src.Write(buf[split:]) // 源实例不中断对照
			require.NoError(t, err)
			assert.Equal(t, len(buf)-split, ns)

			assert.Equalf(t, src.Sum64(), zero.Sum64(), "seed %d split %d mismatch", seed, split)
			assert.Equalf(t, Sum64Seed(buf, seed), zero.Sum64(), "seed %d split %d vs one-shot", seed, split)
		}
	}
}

// TestContractDigest64ReadOnlyConcurrency d 写入数据后，多 goroutine 并发调用全部
// 只读方法（Sum64/Sum/Size/BlockSize/MarshalBinary），无数据竞争，须以 -race
// 运行判定。子 goroutine 内只用 assert：require 失败会触发 Goexit，跳过 wg.Done。
// Sum 传预分配足容量缓冲，避免 append 增长引入分配。写方法非并发安全属契约，
// 由调用方负责，故不做并发写测试。
func TestContractDigest64ReadOnlyConcurrency(t *testing.T) {
	buf := fillTestBuffer(4096)
	d := New64WithSeed(42)
	_, err := d.Write(buf)
	require.NoError(t, err)
	want := d.Sum64()
	wantSnap, err := d.MarshalBinary()
	require.NoError(t, err)

	const goroutines = 8
	const iterations = 256
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for range goroutines {
		go func() {
			defer wg.Done()
			out := make([]byte, 0, 8)
			for i := range iterations {
				switch i % 5 {
				case 0:
					assert.Equal(t, want, d.Sum64())
				case 1:
					got := d.Sum(out[:0])
					assert.Len(t, got, 8)
					assert.Equal(t, want, binary.BigEndian.Uint64(got))
				case 2:
					assert.Equal(t, 8, d.Size())
				case 3:
					assert.Equal(t, 32, d.BlockSize())
				case 4:
					snap, err := d.MarshalBinary()
					assert.NoError(t, err)
					assert.Equal(t, wantSnap, snap)
				}
			}
		}()
	}
	wg.Wait()
}

// TestDigest64ZeroAllocInterim 断言 Digest64 热路径 Reset/Write/Sum64/Sum(预分配)/
// ResetWithSeed/WriteString 零分配（AllocsPerRun ≥1000 次防整除截断）。Sum 须传
// 预分配足容量缓冲——Sum(nil) 的 append 增长属调用方分配。MarshalBinary/
// UnmarshalBinary 非热路径，不计入。
func TestDigest64ZeroAllocInterim(t *testing.T) {
	d := New64()
	buf := fillTestBuffer(4096)
	sum := make([]byte, 0, 8)
	assert.Zero(t, testing.AllocsPerRun(1000, func() {
		d.Reset()
		d.Write(buf)
		d.Sum64()
		d.Sum(sum[:0])
		d.ResetWithSeed(7)
		d.WriteString("xxh2")
	}))
}

// —— Digest32 侧契约测试，逐项镜像上方 Digest64 用例。magic 与哨兵错误常量引用
// xxh64.go 同包定义，不重复定义；magic32 字节以本文件 wantMagic32 硬编码基准
// 对照。反向跨算法用例：手工构造 XXH64 标识快照喂 Digest32.UnmarshalBinary，
// 必须返回 error——

// TestContractDigest32 基础契约：Write/WriteString 恒返回 (len, nil)；Size==4、
// BlockSize==16；Sum(b) 以大端追加 4 字节并保留 b 原前缀（append 语义）；
// Sum32 幂等，连续调用不改状态。
func TestContractDigest32(t *testing.T) {
	buf := fillTestBuffer(222)
	d := New32WithSeed(42)

	n, err := d.Write(buf[:100])
	require.NoError(t, err)
	assert.Equal(t, 100, n)
	ns, err := d.WriteString(string(buf[100:200]))
	require.NoError(t, err)
	assert.Equal(t, 100, ns)
	n, err = d.Write(nil) // 空 Write 边界：(0, nil)
	require.NoError(t, err)
	assert.Zero(t, n)

	assert.Equal(t, 4, d.Size())
	assert.Equal(t, 16, d.BlockSize())

	first := d.Sum32()
	assert.Equal(t, first, d.Sum32()) // 连续两次调用相等（值副本 finalize）

	// Sum(b)：canonical 大端追加，手工移位对照（不依赖 binary 包实现）
	prefix := []byte{0xDE, 0xAD, 0xBE, 0xEF}
	out := d.Sum(prefix)
	require.Len(t, out, len(prefix)+4)
	assert.Equal(t, []byte{0xDE, 0xAD, 0xBE, 0xEF}, out[:4]) // 非空 b 原前缀保留
	wantBE := []byte{byte(first >> 24), byte(first >> 16), byte(first >> 8), byte(first)}
	assert.Equal(t, wantBE, out[4:]) // 大端 4 字节 == Sum32()

	// Sum 不改状态：追加后仍可续写并收敛到一次性结果
	n, err = d.Write(buf[200:222])
	require.NoError(t, err)
	assert.Equal(t, 22, n)
	assert.Equal(t, Sum32Seed(buf, 42), d.Sum32())
}

// TestContractDigest32SnapshotLayout 快照逐字段对照（固定头 33B）：
// [0:5]==wantMagic32、[5:13]==total u64 LE、[13:29]==v1..v4 u32 LE、
// [29:33]==n u32 LE、[33:]==mem[:n]；总长==33+n（n∈0..15）。字段期望值独立
// 推导：短路径按 seed 初始态算术，长路径以 round32 链复算，锁定偏移、字节序
// 与字段序。
func TestContractDigest32SnapshotLayout(t *testing.T) {
	// 导出快照长度上界与布局互相钉死：MaxSnapshotLen32 == 固定头 33 + n 上界 15
	require.Equal(t, 33+15, MaxSnapshotLen32)

	buf := fillTestBuffer(100)
	seed := uint32(0x01234567)

	t.Run("short", func(t *testing.T) { // 短路径：total<16，无 stripe 消费
		d := New32WithSeed(seed)
		_, err := d.Write(buf[:12])
		require.NoError(t, err)
		snap, err := d.MarshalBinary()
		require.NoError(t, err)
		require.Len(t, snap, 33+12)
		assert.Equal(t, wantMagic32[:], snap[0:5])
		assert.Equal(t, uint64(12), binary.LittleEndian.Uint64(snap[5:13]))                // total LE（u64 前置）
		assert.Equal(t, seed+prime32_1+prime32_2, binary.LittleEndian.Uint32(snap[13:17])) // v1
		assert.Equal(t, seed+prime32_2, binary.LittleEndian.Uint32(snap[17:21]))           // v2
		assert.Equal(t, seed, binary.LittleEndian.Uint32(snap[21:25]))                     // v3
		assert.Equal(t, seed-prime32_1, binary.LittleEndian.Uint32(snap[25:29]))           // v4
		assert.Equal(t, uint32(12), binary.LittleEndian.Uint32(snap[29:33]))               // n LE
		assert.Equal(t, buf[:12], snap[33:])                                               // mem[:n] 原始字节
	})

	t.Run("striped", func(t *testing.T) { // 长路径：2 stripe + 6B 尾部
		d := New32WithSeed(seed)
		_, err := d.Write(buf[:38])
		require.NoError(t, err)
		v1 := round32(seed+prime32_1+prime32_2, binary.LittleEndian.Uint32(buf[0:4]))
		v2 := round32(seed+prime32_2, binary.LittleEndian.Uint32(buf[4:8]))
		v3 := round32(seed, binary.LittleEndian.Uint32(buf[8:12]))
		v4 := round32(seed-prime32_1, binary.LittleEndian.Uint32(buf[12:16]))
		v1 = round32(v1, binary.LittleEndian.Uint32(buf[16:20]))
		v2 = round32(v2, binary.LittleEndian.Uint32(buf[20:24]))
		v3 = round32(v3, binary.LittleEndian.Uint32(buf[24:28]))
		v4 = round32(v4, binary.LittleEndian.Uint32(buf[28:32]))
		snap, err := d.MarshalBinary()
		require.NoError(t, err)
		require.Len(t, snap, 33+6)
		assert.Equal(t, wantMagic32[:], snap[0:5])
		assert.Equal(t, uint64(38), binary.LittleEndian.Uint64(snap[5:13]))
		assert.Equal(t, v1, binary.LittleEndian.Uint32(snap[13:17]))
		assert.Equal(t, v2, binary.LittleEndian.Uint32(snap[17:21]))
		assert.Equal(t, v3, binary.LittleEndian.Uint32(snap[21:25]))
		assert.Equal(t, v4, binary.LittleEndian.Uint32(snap[25:29]))
		assert.Equal(t, uint32(6), binary.LittleEndian.Uint32(snap[29:33]))
		assert.Equal(t, buf[32:38], snap[33:])
	})

	t.Run("nrange", func(t *testing.T) { // n 值域：任意 L 后 n==L mod 16 ∈ 0..15
		full := fillTestBuffer(200)
		d := New32()
		for l := 0; l <= 200; l++ {
			d.Reset()
			_, err := d.Write(full[:l])
			require.NoError(t, err)
			snap, err := d.MarshalBinary()
			require.NoError(t, err)
			n := binary.LittleEndian.Uint32(snap[29:33])
			assert.Equalf(t, uint32(l%16), n, "len %d: n field", l)
			assert.LessOrEqualf(t, n, uint32(15), "len %d: n range", l)
			assert.Lenf(t, snap, 33+int(n), "len %d: snapshot total length", l)
			assert.Equalf(t, uint64(l), binary.LittleEndian.Uint64(snap[5:13]), "len %d: total field", l)
		}
	})
}

// TestContractUnmarshalInvalid32 无效数据表：截断/坏 magic/坏版本/反向跨算法
// XXH64 标识/n 越域/总长失配，全部返回 error 且不 panic；error 身份以 errors.Is
// 锁定（哨兵错误复用 xxh64.go 同包定义）。反向跨算法用例：手工构造 XXH64 标识
// 快照与真实 Digest64 快照喂 Digest32.UnmarshalBinary，必须返回 error。
func TestContractUnmarshalInvalid32(t *testing.T) {
	// 合法基准快照：seed=0 零输入状态（n=0，总长 33）
	valid, err := New32().MarshalBinary()
	require.NoError(t, err)
	require.Len(t, valid, 33)

	// 反向跨算法一：真实 XXH64 快照（magic64 头，49B≥33 绕过长度前置校验，
	// 专门命中 magic 校验分支）
	snap64, err := New64().MarshalBinary()
	require.NoError(t, err)
	require.Len(t, snap64, 49)

	// 反向跨算法二：手工构造 XXH64 标识 33B 形状（magic64 头 + 零值垃圾，恰为
	// Digest32 固定头长度）
	xxh64Shaped := make([]byte, 33)
	copy(xxh64Shaped, wantMagic64[:])
	require.Len(t, xxh64Shaped, 33)

	badMagic := make([]byte, 33)
	copy(badMagic, valid)
	badMagic[0] = 'Y' // 坏算法标识

	badVersion := make([]byte, 33)
	copy(badVersion, valid)
	badVersion[4] = 0x02 // 坏格式版本

	nOutOfRange := make([]byte, 33+16)
	copy(nOutOfRange, valid)
	binary.LittleEndian.PutUint32(nOutOfRange[29:33], 16) // n=16 越域（合法 0..15）

	nHuge := make([]byte, 33)
	copy(nHuge, valid)
	binary.LittleEndian.PutUint32(nHuge[29:33], 0xFFFFFFFF) // n u32 上界

	lenMismatchShort := make([]byte, 33+4) // 声明 n=5 但尾部仅 4 字节
	copy(lenMismatchShort, valid)
	binary.LittleEndian.PutUint32(lenMismatchShort[29:33], 5)

	lenMismatchLong := make([]byte, 33+6) // 声明 n=5 但尾部多 1 字节
	copy(lenMismatchLong, valid)
	binary.LittleEndian.PutUint32(lenMismatchLong[29:33], 5)

	cases := []struct {
		name string
		data []byte
		want error
	}{
		{"empty slice", []byte{}, ErrSnapshotLength},
		{"nil slice", nil, ErrSnapshotLength},
		{"truncated to 32B", valid[:32], ErrSnapshotLength},
		{"bad magic algo id", badMagic, ErrSnapshotMagic},
		{"bad format version", badVersion, ErrSnapshotMagic},
		{"reverse cross-algo real XXH64 snapshot 49B", snap64, ErrSnapshotMagic},
		{"reverse cross-algo XXH64-shaped 33B", xxh64Shaped, ErrSnapshotMagic},
		{"n=16 out of range", nOutOfRange, ErrBufferCount},
		{"n=u32 upper bound out of range", nHuge, ErrBufferCount},
		{"total < 33+n", lenMismatchShort, ErrSnapshotLength},
		{"total > 33+n", lenMismatchLong, ErrSnapshotLength},
	}
	for _, c := range cases {
		var d Digest32 // 零值实例：无效数据不得 panic
		var err error
		assert.NotPanicsf(t, func() { err = d.UnmarshalBinary(c.data) }, "case %s", c.name)
		assert.Errorf(t, err, "case %s", c.name)
		assert.ErrorIsf(t, err, c.want, "case %s", c.name)
	}
}

// TestContractZeroValueUnmarshalReady32 零值 Digest32 经合法快照 UnmarshalBinary 后
// 就绪：直接 Write 续写 == 源实例不中断写同一序列 == 一次性全长结果。前缀切点
// 覆盖 16B stripe 边界与 n 值域两端。
func TestContractZeroValueUnmarshalReady32(t *testing.T) {
	buf := fillTestBuffer(200)
	seeds := []uint32{0, 42, math.MaxUint32}
	splits := []int{0, 1, 15, 16, 17, 100, 199}
	for _, seed := range seeds {
		for _, split := range splits {
			src := New32WithSeed(seed)
			_, err := src.Write(buf[:split])
			require.NoError(t, err)
			snap, err := src.MarshalBinary()
			require.NoError(t, err)

			var zero Digest32 // 零值：直接 Write 不可用（见包文档警告），经合法快照就绪
			require.NoError(t, zero.UnmarshalBinary(snap))
			nz, err := zero.Write(buf[split:])
			require.NoError(t, err)
			assert.Equal(t, len(buf)-split, nz)

			ns, err := src.Write(buf[split:]) // 源实例不中断对照
			require.NoError(t, err)
			assert.Equal(t, len(buf)-split, ns)

			assert.Equalf(t, src.Sum32(), zero.Sum32(), "seed %d split %d mismatch", seed, split)
			assert.Equalf(t, Sum32Seed(buf, seed), zero.Sum32(), "seed %d split %d vs one-shot", seed, split)
		}
	}
}

// TestContractDigest32ReadOnlyConcurrency d 写入数据后，多 goroutine 并发调用全部
// 只读方法（Sum32/Sum/Size/BlockSize/MarshalBinary），无数据竞争，须以 -race
// 运行判定。子 goroutine 内只用 assert：require 失败会触发 Goexit，跳过 wg.Done。
// Sum 传预分配足容量缓冲，避免 append 增长引入分配。写方法非并发安全属契约，
// 由调用方负责，故不做并发写测试。
func TestContractDigest32ReadOnlyConcurrency(t *testing.T) {
	buf := fillTestBuffer(4096)
	d := New32WithSeed(42)
	_, err := d.Write(buf)
	require.NoError(t, err)
	want := d.Sum32()
	wantSnap, err := d.MarshalBinary()
	require.NoError(t, err)

	const goroutines = 8
	const iterations = 256
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for range goroutines {
		go func() {
			defer wg.Done()
			out := make([]byte, 0, 4)
			for i := range iterations {
				switch i % 5 {
				case 0:
					assert.Equal(t, want, d.Sum32())
				case 1:
					got := d.Sum(out[:0])
					assert.Len(t, got, 4)
					assert.Equal(t, want, binary.BigEndian.Uint32(got))
				case 2:
					assert.Equal(t, 4, d.Size())
				case 3:
					assert.Equal(t, 16, d.BlockSize())
				case 4:
					snap, err := d.MarshalBinary()
					assert.NoError(t, err)
					assert.Equal(t, wantSnap, snap)
				}
			}
		}()
	}
	wg.Wait()
}

// TestDigest32ZeroAllocInterim 断言 Digest32 热路径 Reset/Write/Sum32/Sum(预分配)/
// ResetWithSeed/WriteString 零分配（AllocsPerRun ≥1000 次防整除截断）。Sum 须传
// 预分配足容量缓冲——Sum(nil) 的 append 增长属调用方分配。MarshalBinary/
// UnmarshalBinary 非热路径，不计入。
func TestDigest32ZeroAllocInterim(t *testing.T) {
	d := New32()
	buf := fillTestBuffer(4096)
	sum := make([]byte, 0, 4)
	assert.Zero(t, testing.AllocsPerRun(1000, func() {
		d.Reset()
		d.Write(buf)
		d.Sum32()
		d.Sum(sum[:0])
		d.ResetWithSeed(7)
		d.WriteString("xxh2")
	}))
}
