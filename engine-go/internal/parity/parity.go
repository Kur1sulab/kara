// Package parity 提供离线的、以 golden fixture 为准的 Python↔Go 对拍。
//
// Kara 的引擎早期是 Python 实现，Go 侧靠「同一份输入跑两边、逐行比对」来保证移植正确。
// Python 引擎后来退出仓库（单一 CLI + Go 内核），对照失去对象，这里的测试一度退化成
// 一条 skip —— 产品却在对外宣称「Python↔Go 一致」，等于没人看门。
//
// 现在换成 fixture 对拍：golden 来自 docs/parity-samples/ 的历史留证（见 testdata/PROVENANCE.md），
// 当前 Go 输出由 mockweb 回环现跑产生，全程离线、不启动 Python 进程。
// 它的边界同样写在 PROVENANCE 里：守的是「Go 别漂」，不是「某个 Python 实现今天仍一致」。
//
//go:generate go run ./gen -samples ../../docs/parity-samples -out testdata
package parity
