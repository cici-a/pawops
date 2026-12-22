# Paw 运维控制面 / agent 构建
#
# 在 POSIX shell（含 Git Bash）下运行。Windows cmd 里 `rm -rf` 不可用，
# 所以 clean 目标只在 bash 下有效。

GO      ?= go
VERSION ?= 0.1.0-dev

# -trimpath：不把本机路径编进二进制，换机器复现时栈才对得上。
# -s -w：去符号表与调试信息，体积约减 30%。
LDFLAGS := -trimpath -ldflags "-s -w -X main.Version=$(VERSION)"

.PHONY: build packages test vet fmt clean

## build: 编本机版 paw-cp 与 pawd 到 bin/
build:
	@mkdir -p bin
	$(GO) build $(LDFLAGS) -o bin/paw-cp ./cmd/paw-cp
	$(GO) build $(LDFLAGS) -o bin/pawd ./cmd/pawd
	@ls -lh bin/

## packages: 交叉编译两个架构的 pawd，产物给 /deploy 打包用
##
## 只编 pawd：paw-cp 跑在 CP 上，不进部署包，没必要交叉编译。
packages:
	@mkdir -p packages
	GOOS=linux GOARCH=amd64 $(GO) build $(LDFLAGS) -o packages/pawd-linux-amd64 ./cmd/pawd
	GOOS=linux GOARCH=arm64 $(GO) build $(LDFLAGS) -o packages/pawd-linux-arm64 ./cmd/pawd
	@ls -lh packages/

## test: 全量用例
test:
	$(GO) test ./...

## vet: 静态检查
vet:
	$(GO) vet ./...

## fmt: 格式化
fmt:
	gofmt -l -w cmd internal

## clean: 删构建产物
clean:
	rm -rf bin packages
