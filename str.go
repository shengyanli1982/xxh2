package xxh2

import "unsafe"

// sliceHeader 布局与 []byte 切片头一致：前两字段（string 的 ptr 与 len）对应
// 切片的 Data/Len，第三字段 cap 对应切片容量。仅限包内使用，禁止外泄。
type sliceHeader struct {
	s   string
	cap int
}

// strBytes 返回 s 的零拷贝只读视图，免去 string→[]byte 的转换分配。
// 纪律：哈希内核禁止写输入；视图禁止外泄出包；len=0 时不解引用数据指针
// （空串 → 空视图，内核对 len=0 输入无解引用）。
// 选用 sliceHeader 组合字面量转换而非 unsafe.Slice：后者是编译器 builtin，
// 自带空指针/长度越界的运行时检查分支，短输入（4B-32B）热路径每次必付、
// 约占 4-6% 开销；组合字面量形态零额外检查且保持可内联（TestInlining 守卫）。
// String 版与 []byte 版逐位一致（TestStringEqualsBytes 守卫）。
func strBytes(s string) []byte {
	return *(*[]byte)(unsafe.Pointer(&sliceHeader{s, len(s)}))
}
