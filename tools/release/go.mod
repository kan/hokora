// リリースのツール(goxz / gocredits)専用の module。repo root で
// `go tool -modfile=tools/release/go.mod <tool>` として呼ぶ(Makefile の RELEASE_TOOL)。
//
// tools/(golangci-lint / govulncheck)と分けてあるのは、build list を共有させない
// ためである。同じ module に置くと、リリースのツールの依存が MVS で lint の依存版を
// 引き上げ、リリースのツールの更新が lint を動かす(goreleaser で実際に起きた)。
//
// go / toolchain の宣言は root と揃える(`make toolchain-check` が検査する)。
// toolchain 行が消えることがある理由は AGENTS.md「root と tools は Go の最新に
// 追随する」にある。
module github.com/kan/hokora/tools/release

go 1.27

toolchain go1.27.5

tool (
	github.com/Songmu/gocredits/cmd/gocredits
	github.com/Songmu/goxz/cmd/goxz
)

require (
	github.com/Songmu/gocredits v1.1.0 // indirect
	github.com/Songmu/goxz v0.13.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
)
