# SMOT · 国密不经意传输系统

**Authenticated 1-out-of-N Oblivious Transfer based on SM2, SM3 and SM4**

![C++17](https://img.shields.io/badge/C%2B%2B-17-00599C)
![Platform](https://img.shields.io/badge/platform-Windows-0078D4)
![Crypto](https://img.shields.io/badge/crypto-SM2%20%7C%20SM3%20%7C%20SM4-0F766E)
![OT](https://img.shields.io/badge/OT-1--out--of--N-123344)
![Dependencies](https://img.shields.io/badge/third--party%20libraries-none-64748B)
[![Download SMOT](https://img.shields.io/badge/Download-SMOT.exe-0F766E?style=for-the-badge&logo=windows)](https://github.com/someside/SMOT/releases/latest/download/SMOT.exe)

SMOT 是一个面向密码学课程实验的多选一不经意传输（Oblivious Transfer，OT）系统。项目采用 C++17，从大整数运算、椭圆曲线和国密密码原语出发，自主实现 OT 协议、预共享密钥认证、网络报文封装和文件传输，并提供命令行及原生 Win32 图形界面。

发送方 Alice 持有 $N$ 份消息或文件，接收方 Bob 私下选择其中一项。在协议的安全假设下，Bob 只能获得所选项的解密密钥，而 Alice 无法从正常协议交互中获知 Bob 的选择。

> 本项目为教学与研究原型，未经过独立安全审计，不适用于生产环境或真实敏感数据。详见 [安全边界](SECURITY.md)。

## 主要功能

- **多选一 OT**：支持 2–16 份文本或二进制文件，包含非 2 的幂次的选择数量。
- **国密密码原语**：大整数运算、SM2 曲线点运算与公钥加解密、SM3、SM3-KDF、HMAC-SM3、HKDF-SM3、SM4-CTR 与 SM4-GCM。
- **双向认证**：基于 256 bit 随机 PSK 的挑战应答认证，分离两个通信方向的认证密钥。
- **认证传输**：TCP 报文长度限制、会话绑定、方向与序号校验、HMAC 完整性保护。
- **文件保护**：统一长度填充、独立文件密钥、SM4-GCM 认证加密；接收全部密文后关闭连接，再恢复所选项。
- **双端应用**：CLI 与 Win32 GUI 复用同一协议层，支持密钥生成、文件选择、秘密索引输入、路径保存及运行日志。

## 快速开始

有直接运行和从源码构建、编译两种方式。

### 直接运行（推荐）

1. 下载 [SMOT.exe](https://github.com/someside/SMOT/releases/latest/download/SMOT.exe)。
2. 双击运行软件。
3. 打开两个实例，分别作为发送方和接收方。
4. 生成并加载相同的 PSK，开始传输。

适用于 Windows 10 / 11 (x64)。

### 从源码构建

#### 环境要求

| 组件 | 要求 |
| --- | --- |
| 操作系统 | Windows 10 / 11（x64 为推荐环境） |
| 编译器 | MinGW-w64 GCC，支持 C++17；开发环境使用 GCC 15.2.0 |
| 构建工具 | GNU Make（通常为 `mingw32-make.exe`）、`windres` |
| 系统库 | BCrypt、WinSock2、User32、GDI32、Comdlg32、Ole32、UUID |

不依赖 OpenSSL、Boost、Qt 等第三方密码或图形界面库。MinGW 的运行时与线程库仍可能是可执行文件的运行依赖。

将 MinGW-w64 的 `bin` 目录加入 `PATH`，在 PowerShell 中检查：

```powershell
g++ --version
windres --version
mingw32-make --version
```

#### 获取与编译

```powershell
git clone https://github.com/someside/SMOT.git
cd SMOT
mingw32-make -j2
```

编译产物统一保存到 `build/`：

| 程序 | 用途 |
| --- | --- |
| `build/smot.exe` | 图形界面（发送端 / 接收端） |
| `build/sender.exe` | CLI 发送端 |
| `build/receiver.exe` | CLI 接收端 |
| `build/keygen.exe` | PSK 生成工具 |

常用构建命令：

```powershell
mingw32-make gui       # 只编译 GUI
mingw32-make cli       # 只编译 CLI 与密钥工具
mingw32-make tests     # 编译选定的测试程序
mingw32-make test      # 编译并顺序运行这些测试
mingw32-make clean     # 清理 build/ 中的产物
```

也可使用 PowerShell 包装脚本（需要允许执行本地脚本）：

```powershell
.\build.ps1
.\build.ps1 -Target test -Jobs 2
```

如果 GNU Make 名称为 `make.exe`，可直接使用 `make`；包装脚本会自动寻找上述两个名称。请在重新编译或清理前退出所有正在运行的 SMOT 程序。

<details>
<summary>不使用 Make 的手动编译方式</summary>

在仓库根目录执行：

```powershell
New-Item -ItemType Directory -Force build | Out-Null
windres -I gui -i gui/smot.rc -O coff -o build/smot_res.o
g++ -std=c++17 -O2 -Wall -Wextra -DUNICODE -D_UNICODE -municode -mwindows -finput-charset=UTF-8 gui/main.cpp build/smot_res.o -o build/smot.exe -lbcrypt -lws2_32 -pthread -lcomdlg32 -lgdi32 -luser32 -lole32 -luuid
g++ -std=c++17 -O2 -Wall -Wextra app/sender.cpp -o build/sender.exe -lbcrypt -lws2_32 -pthread
g++ -std=c++17 -O2 -Wall -Wextra app/receiver.cpp -o build/receiver.exe -lbcrypt -lws2_32 -pthread
g++ -std=c++17 -O2 -Wall -Wextra app/keygen.cpp -o build/keygen.exe -lbcrypt
```

</details>

## 使用方法

### 1. 准备预共享密钥

双方需要通过可信的带外渠道获得同一份 32 字节随机 PSK。不要通过待认证的 SMOT 网络连接分发 PSK，也不要将密钥提交到 Git。

```powershell
New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\SMOT" | Out-Null
.\build\keygen.exe "$env:LOCALAPPDATA\SMOT\alice_bob.key"
```

已有密钥可直接使用；生成工具不会覆盖现存密钥文件。GUI 也支持浏览与生成 PSK。

### 2. 图形界面

![SMOT GUI](docs/images/gui.png)

```powershell
Start-Process .\build\smot.exe
Start-Process .\build\smot.exe
```

在同一台计算机打开两个实例，均加载上述 PSK。默认 IPv4 地址为 `127.0.0.1`，端口为 `9000`。

1. **Alice**：添加 2–16 份文本或文件，点击“启动发送服务”。
2. **Bob**：点击“连接发送方”，收到 Offer 后选择索引 `0` 至 `N-1`，确认秘密选择。
3. **Bob**：认证解密完成后查看文本，或将文件保存到已有目录（保留原名），也可以另存为指定文件。

路径输入兼容外围双引号；浏览菜单支持选择文件夹及另存为文件。默认不覆盖已有文件。

局域网演示时，Alice 可监听自己的局域网 IPv4 地址，Bob 填写 Alice 的实际 IPv4 地址与对应端口。仅在可信网络中测试，必要时为指定程序和端口配置防火墙，不要直接暴露到公网。

### 3. 命令行

在两个 PowerShell 窗口分别运行：

```powershell
.\build\sender.exe
```

```powershell
.\build\receiver.exe
```

按照提示加载同一 PSK、配置消息及网络参数。接收方在获得 Offer 后输入秘密索引。发送方不会得到所选索引、解密结果或文件保存状态。

## 系统架构

```mermaid
flowchart TD
    GUI[Win32 GUI] --> TRANS[OTNTransfer]
    CLI[CLI sender / receiver] --> TRANS
    TRANS --> OTN[OTN · 1-out-of-N]
    TRANS --> PAYLOAD[OTNPayload / OTNCodec]
    TRANS --> AUTH[AuthChannel]
    OTN --> OT[Base OT · 1-out-of-2]
    OTN --> KDF[HMAC-SM3 / HKDF-SM3]
    OT --> ECC[SM2 elliptic curve]
    OT --> KDF
    OT --> GCM[SM4-GCM]
    PAYLOAD --> GCM
    ECC --> FIELD[BigInt / Montgomery / Jacobian]
    AUTH --> KDF
    AUTH --> TCP[TCP / WinSock2]
```

目录职责：

```text
SMOT/
├── app/          CLI、PSK 生成工具
├── gui/          Win32 GUI、主题与资源文件
├── auth/         PSK、双向认证、认证通道
├── ot/           基础 OT、多选一 OT、报文及传输封装
├── network/      TCP Socket 封装
├── bigint/       自实现大整数运算
├── sm2/          椭圆曲线与 SM2 相关运算
├── sm3/          SM3、KDF、HMAC、HKDF
├── sm4/          SM4 与工作模式
├── utils/        字节处理、文件读写、路径解析
├── Makefile      构建与回归测试入口
├── build.ps1     PowerShell 构建包装脚本
├── SECURITY.md   安全边界说明
└── README.md
```

## 协议原理

### 基础二选一 OT

设 $G$ 为 SM2 曲线的基点，Alice 随机生成标量 $a$，Bob 随机生成标量 $r$，秘密选择 $c\in\{0,1\}$。

$$A=aG,\qquad B=rG+cA$$

Alice 计算两个共享点：

$$S_0=aB,\qquad S_1=a(B-A)$$

Bob 只需计算：

$$S=rA=arG=S_c$$

协议使用共享点、会话 ID、公开曲线点及分支索引派生对应的对称密钥，然后通过 SM4-GCM 封装消息。在所采用的计算安全假设及诚实执行模型下，Bob 能恢复选定分支，Alice 则不能由公开点直接判定其选择。这里使用的是 **SM2 曲线上的 OT 构造**，并非将标准 SM2 公钥加密直接当作 OT 协议。

### 多选一扩展

对于 $N$ 个可选项，令 $t=\lceil\log_2 N\rceil$。Alice 为每一轮生成两份独立随机秘密种子，Bob 根据秘密索引的二进制表示执行 $t$ 轮二选一 OT，每轮仅获得一份种子。

随后通过带会话上下文的 HMAC-SM3 PRF 组合与 HKDF-SM3 派生文件密钥。Alice 可计算全部 $N$ 个文件密钥，而 Bob 按协议只获得其选定索引对应的种子组合。密钥获取阶段所需的基础 OT 轮数为 $O(\log N)$；全部文件的加密、传输和发送方密钥派生仍随消息数量及数据量增长，并非整个传输流程都是对数复杂度。

### 完整通信流程

```mermaid
sequenceDiagram
    participant A as Alice / Sender
    participant B as Bob / Receiver
    B->>A: TCP connect
    A->>B: Auth Hello
    B->>A: Auth Response + proof
    A->>B: Auth Finish + proof
    A->>B: OTN Offer
    Note over B: 本地选择秘密索引
    B->>A: OTN Request
    A->>B: OTN Reply（封装种子）
    A->>B: Manifest
    loop N 个候选项
        A->>B: SM4-GCM 文件密文
    end
    Note over A,B: 关闭网络连接
    Note over B: 恢复选定密钥、验证并解密
    Note over B: 本地显示或保存，不返回解密结果
```

PSK 握手采用随机挑战及 HMAC 证明，利用 HKDF 派生用途与方向分离的密钥。后续认证通道检查会话 ID、报文类型、方向、序号、长度及 HMAC。文件本身使用 SM4-GCM 保护，AAD 绑定文件索引及相关会话上下文。

文件名和真实数据长度放入加密负载。所有候选项统一填充至相同长度（4 KiB 对齐），但消息数量、填充后长度、连接端点和流量时间等元数据仍可能被观察。

## 性能与测试

### 密钥获取基准测试

下表为开发过程中在 Windows / MinGW-w64 环境下记录的本地基准结果（GCC 15.2.0，`-O2`，每组 20 次）。统计范围是多选一密钥获取及测试中的相关检查，不包含完整网络文件传输、GUI 等待或文件保存。

| 可选项 N | 基础 OT 轮数 | 平均耗时（ms） |
| ---: | ---: | ---: |
| 2 | 1 | 6.805 |
| 4 | 2 | 13.833 |
| 8 | 3 | 20.433 |
| 16 | 4 | 27.668 |

当候选数量从 2 增加至 16 时，密钥获取耗时约增长 4.07 倍。此结果仅反映开发环境中的测量，未进行跨机器性能比较，也不代表实际文件传输吞吐量。

### 回归测试

```powershell
mingw32-make test
```

构建脚本选取 14 个现有测试入口，涵盖大整数、SM2、SM3、SM4-GCM、HMAC、HKDF、PSK、身份认证、认证通道、基础 OT、序列化、文件负载、多选一 OT 和端到端 TCP 传输。测试程序分别编译，保留 `assert()`，在 `build/tests/` 下顺序执行，遇到非零退出状态即停止。

可单独运行多选一与集成测试：

```powershell
mingw32-make tests
.\build\tests\test_ot_n.exe
.\build\tests\test_transfer.exe
```

此前开发过程中已完成基础 OT 的 18 项测试、多选一 OT 的 23 项测试及综合传输的 13 项测试。覆盖正确性、非法曲线点、会话替换、错误密钥、密文篡改及选中/未选中分支等情况。测试通过并不构成安全证明；新增统一构建入口仍需在目标 Windows 环境复跑验收。

真实文件的独立完整性检查示例：

```powershell
(Get-FileHash .\original.jpg -Algorithm SHA256).Hash -eq `
    (Get-FileHash .\received.jpg -Algorithm SHA256).Hash
```

## 当前限制

| 项目 | 约束 |
| --- | --- |
| 选择数量 | 2–16，每次会话选择一项 |
| 单项原始内容 | 最大 16 MiB |
| 全部填充后负载 | 最大 64 MiB（不含报文开销） |
| 网络 | IPv4 TCP，一次处理一个连接 |
| GUI | 原生 Win32，阶段日志；暂未实现优雅的任务取消 |
| 安全性 | 教学原型；未证明完整恶意敌手安全性，未进行恒定时间加固 |

更多安全假设、PSK 管理与已知限制见 [SECURITY.md](SECURITY.md)。

## 参考资料

- GB/T 32918 系列：SM2 椭圆曲线公钥密码算法。
- GB/T 32905：SM3 密码杂凑算法。
- GB/T 32907：SM4 分组密码算法。
- [RFC 5869 — HMAC-based Extract-and-Expand Key Derivation Function (HKDF)](https://www.rfc-editor.org/rfc/rfc5869)
- [RFC 8998 — ShangMi (SM) Cipher Suites for TLS 1.3](https://www.rfc-editor.org/rfc/rfc8998)（SM4-GCM 测试向量参考，不代表本项目实现 TLS）。
- [NIST SP 800-38D — Galois/Counter Mode (GCM)](https://csrc.nist.gov/pubs/sp/800/38/d/final)
- Chou and Orlandi, *The Simplest Protocol for Oblivious Transfer*, LATINCRYPT 2015（基础 OT 构造思路参考）。

## 项目说明

本项目源自《密码学引论》课程实验。源码公开用于学习交流；当前未指定开源许可证，复用或再分发前请与作者确认授权。
