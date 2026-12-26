---
title: "安装"
description: "安装 shoes，并确认文档与配置所对应的版本。"
---

## 发行版二进制文件

从 [GitHub Releases](https://github.com/cfal/shoes/releases) 下载适合操作系统和架构的压缩包。Unix 压缩包包含 `shoes`；Windows 的 `shoes-x86_64-pc-windows-msvc.zip` 压缩包包含 `shoes.exe`。解压后将可执行文件放入 `PATH`，或直接从解压目录运行。请阅读对应版本的说明，确认支持的平台、校验和与安装要求。

针对 32 位 MIPS 路由器，发行版还提供 `mips-unknown-linux-musl`（大端，自 v0.3.7 起）和 `mipsel-unknown-linux-musl`（小端，适用于 MediaTek MT7621、MT7628 等路由器）。两者都是静态的 MIPS32r2、o32、软浮点 CLI 可执行文件，不支持 MIPS64、pre-R2 或 R6 CPU，且需要 4 KiB 内核页。每个可执行文件约 32 MiB，请检查可用存储空间。验证仅使用 QEMU 用户模式（24Kc CPU），而非物理路由器或 OpenWrt 内核；MIPS TUN 与独立对端 WireGuard 运行尚未验证。不提供 MIPS 共享库或容器镜像。Tier 3 构建使用 Rust 1.100.1 与匹配的 `rust-src`、`RUSTC_BOOTSTRAP=1` 和 `-Z build-std`，并使用固定的 OpenWrt 25.12.7 GCC 14.3.0/musl 1.2.5 工具链（`ath79/generic` 和 `ramips/mt7621`）以及[发布工作流](https://github.com/cfal/shoes/blob/master/.github/workflows/build.yml)中的 GCC unwinder 适配脚本。

```sh
shoes --version
```

在 Windows 上，可以使用 PowerShell 解压并运行，无需进行系统级安装：

```powershell
Expand-Archive .\shoes-x86_64-pc-windows-msvc.zip -DestinationPath .\shoes
.\shoes\shoes.exe --version
```

Windows 构建不支持 TUN、WireGuard、Unix 域套接字（包括 `path` 监听器和 `clash_api_path`）、远程规则更新或 `rule_cache_dir`，也不支持通过 `bind_interface` 将套接字绑定到网络接口。需要这些功能的配置会被拒绝。本地文件规则源仍可使用。

本站页眉显示文档对应的源代码版本。开发版文档可能包含最新发行版尚未提供的功能。使用旧版本时，请查阅其 Git 标签中的文档，不要假定本站的所有字段都受该版本支持。

## 从源代码构建

当前源代码需要 Rust 1.99.1 或更高版本。切换到要运行的修订版本，并使用仓库提交的依赖锁文件构建：

```sh
git clone https://github.com/cfal/shoes.git
cd shoes
# Select the release tag or source commit you intend to run before building.
cargo build --release --locked
./target/release/shoes --version
```

在内存受限的机器上设置 `CARGO_BUILD_JOBS=1`。生成的二进制文件位于 `target/release/shoes`。Unix 平台上的 WireGuard 构建包含受 MPL-2.0 许可约束的 GotaTun 代码；分发者必须保留仓库中的依赖声明和相应的源代码信息。

将构建好的可执行文件放入 `PATH`。如果从仓库根目录运行，也可以在后续指南中使用 `./target/release/shoes` 代替 `shoes`。

Android 原生库要求 API 级别 24 或更高版本。使用 `cargo ndk` 构建时指定 `-P 24`，并将集成该库的应用的 `minSdk` 设为 24 或更高。

### 构建元数据

即使使用 `--release` 或从发行版标签构建，本地构建仍包含提交哈希。官方发布流程显式设置
`SHOES_RELEASE_TAG`，其值为 `v` 加上软件包版本。标签不匹配或已知工作区存在修改时，
构建会失败。此标记只是构建标签，并非产物来源的证明。

没有 Git 元数据的构建（包括 Docker 构建上下文和源代码归档）可以通过
`SHOES_BUILD_REVISION` 提供 12-64 位十六进制 Git 修订哈希，并可附加 `.dirty`。
若 Git 和显式修订信息均不可用，非发行版构建将显示 `+unknown`。这两个输入都是构建时
环境变量，仓库的 `Cross.toml` 也会转发它们；运行 Shoes 时设置它们不会产生影响。
Docker 构建通过同名的 `--build-arg` 参数接收这些值。

在已有源代码目录中添加或删除 Git 元数据，或不通过 Git 恢复已删除的跟踪文件后，
请先运行 `cargo clean -p shoes` 再重新构建。
如果二进制文件构建时存在已跟踪文件的修改，本地冒烟检查所指定的修订信息必须包含
`.dirty`；不指定修订信息时，检查允许本地开发构建的两种形式。

## 作为 Rust 库使用

shoes 未发布到 crates.io。请通过 Git 依赖它；Cargo 会在 `Cargo.lock` 中锁定提交：

```toml
[dependencies]
shoes = { git = "https://github.com/cfal/shoes" }
tokio = { version = "1", features = ["macros", "rt-multi-thread", "signal", "sync"] }
```

没有这九个 fork 补丁，shoes 无法编译，而 Cargo 会忽略依赖项的 `[patch.crates-io]` 表且不给出警告。
请从你的项目实际依赖的同一修订版本（即 `Cargo.lock` 中的提交）的根目录 `Cargo.toml` 中，把每个
`[patch]` 表（当前为 `[patch.crates-io]`）复制到自己项目的根 `Cargo.toml`，而不是从 master 分支复制。
更新 shoes 时请同步这些条目。[`tests/embedding/Cargo.toml`](https://github.com/cfal/shoes/blob/master/tests/embedding/Cargo.toml)
中的副本由 `python3 scripts/check-embedding-patches.py` 对照根目录表进行检查。

在 Unix 上，宿主通过依次调用 `config::load_configs`、`config::compile_configs`、
`dns::build_dns_registry` 和 `tun::run_tun_from_config` 运行 TUN 服务。完整程序见
[`tests/embedding/src/main.rs`](https://github.com/cfal/shoes/blob/master/tests/embedding/src/main.rs)，
CI 在 Linux 上构建它。此入口只运行非托管 TUN 设备：`auto_route: true` 不受支持并会导致报错，
请保持 `auto_route` 为默认值 `false`。

公开 Rust 模块可能在版本之间发生变更，每次变更都会在
[`CHANGELOG.md`](https://github.com/cfal/shoes/blob/master/CHANGELOG.md) 中记录条目。Git 依赖在更新前
一直停留在锁定的提交上，因此升级 shoes 前请先查阅该文件。

继续阅读[首次配置](/zh-cn/start/first-config/)。
