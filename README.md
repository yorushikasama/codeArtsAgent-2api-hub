# CodeArts Agent 2API Hub — 码道模型网关

把**华为云码道（CodeArts）**的推理能力封装成标准 API：**OpenAI Chat Completions / Responses / Anthropic Messages** 三种协议，自带账号管理、每日签到、Web 看板与用量统计。

<p align="center">
  <a href="https://github.com/yorushikasama/codeArtsAgent-2api-hub">
    <img src="docs/images/dashboard-gateway.png" alt="CodeArts 网关看板" width="920">
  </a>
</p>

- **开箱即用**：运行只需 Python 标准库；可选安装 Pillow 以尝试压缩较大的内嵌图片，缺少 Pillow 时原图照常发送；`start-codearts-hub.bat` / `.command` / `.sh` 双击即启；
- **单一上游**：只对接华为云码道（`snap-access.cn-north-4.myhuaweicloud.com`），账号、限额与用量都按这一个出口记账；
- **三种协议**：`/v1/chat/completions`、`/v1/responses`（Codex）、`/v1/messages`（Claude Code / Anthropic SDK，面板开关，默认关闭）；
- **模型清单自动跟进**：`/v1/models` 只列**可用**的模型，带上下文窗口、最大输出、思考档位与视觉能力；清单不是写死的白名单——每小时从上游 `/v1/model/builtin` 收 `enable=true` 的新模型，上游上新不用改代码；
- **图片自动转写**：主模型不支持视觉时，网关先用视觉模型（`deepseek-v4.1-flash` 优先，失败依次退 `kimi-k3` / `kimi-k3.1-pro`）把图**转成文字描述**再发请求，与官方客户端同构——所以 `glm-5.3` / `deepseek` 这类纯文本模型也能「看图」；
- **官方客户端对齐**：出站头族、思考档位白名单、逐模型 `max_tokens`、`tool_stream` 与服务器排队协议均按官方客户端逆向对齐——断流、拒答与 `APIG.0203` 显著减少；
- **韧性栈**：建连预算 → 退避重试 → flow-control 分流 → 请求前能力预检（图片自动转写）→ 大上下文 history-snip 软剪枝；
- **账号接入**：看板点链接走华为云 PKCE + DPoP 授权，浏览器直接回跳本机网关；STS 临时凭证约 2 小时到期，网关自动续期；
- **每日签到**：00:05 自动为所有码道账号签到领积分，账号卡片直接看「今日已领」；
- **Web 看板**：调用量、积分消耗、Token 时序、成功率、工作回溯热力图、请求流水、账号与设置一屏可查。

> ⚡ **Vibe Coding 产物**：本项目为 100% Vibe Coding 协同产物——人类开发者提出架构与业务意图，AI 助手端到端完成逆向分析、链路调度与界面编写。

---

## 一、快速启动

### 1. 本机运行

**Windows** 双击 **`start-codearts-hub.bat`**，保持窗口运行；**macOS** 双击 **`start-codearts-hub.command`**
（首次被 Gatekeeper 拦截时右键 →「打开」确认一次），或在终端执行 `./start-codearts-hub.sh [端口]`（默认 8788）。

启动后：**API 地址** `http://127.0.0.1:8788/v1`，**Web 看板** `http://127.0.0.1:8788/`。
首次启动还没有账号，打开看板点「添加 / 管理码道账号」完成授权即自动入库。

> 绿色包自带的精简 Python 运行时只覆盖 Windows；macOS / Linux 直接使用系统 Python，需要 **3.9+**。

### 2. 面板访问密码

看板需要**面板访问密码**，它与 API Key 相互独立：密码只用于打开看板，可在「设置」页修改
（或启动时 `--panel-password` 指定），以 PBKDF2-SHA256 摘要存于 `accounts/settings.json`（不存明文）。

本机 / 受信局域网自用可带 `?pwd=面板密码` 免手输直接进面板；**公网暴露时不要用**——
密码会留在浏览器历史与反向代理日志里。**首次登录后请立即改掉默认密码。**

### 3. Docker 部署

```yaml
services:
  codearts-hub:
    image: ghcr.io/yorushikasama/codeartsagent-2api-hub:latest
    container_name: codearts-hub
    restart: unless-stopped
    ports:
      - "8788:8788"
    environment:
      - HOST=0.0.0.0
      - PORT=8788
      - TZ=Asia/Shanghai
    volumes:
      - ./accounts:/app/accounts
      - ./usage:/app/usage
```

镜像自带 `HEALTHCHECK`（每 30s 探一次 `/health`）。

### 4. 测试

```bash
python tests/run_all.py            # 全部套件
python tests/run_all.py realm      # 只跑名字里含 realm 的
```

- **115 个套件：92 个 Python + 23 个 JS**；JS 需要 PATH 上有 `node`，缺失时会跳过并提示。
- 面板页的源码按域拆在 `dashboard_src/`（11 个片段：样式 / i18n / 面板脚本
  按域 4 段 / 数据看板页等），`dashboard.html` 由
  `python scripts/build_dashboard.py` 纯拼接生成（无模板、无压缩、无依赖）；
  `tests/_test_dashboard_build.py` 逐字节钉住两边不漂移 —— 改片段后必须重建。
- 测试里替换网关全局状态一律走 `tests/_isolated_dirs.py` 的
  `patched_state(module, **kw)` 上下文管理器（退出自动还原），不再手写
  save/restore 成对赋值 —— 漏一半会把脏状态留给同进程后续用例。
- `tests/_test_protocol_pure.py` 只 import `ca_protocol`，钉住「协议层不依赖 ca_proxy、不碰 I/O」；
  `tests/_test_protocol_golden.py` 对拍两种流式协议的**逐字节帧序列**（`tests/golden/*.json`）。
- 仓库不含 CI：测试在本地 / 服务器手工跑（`--jobs 4` 可并行）。

---

## 二、看板一览

访问 `http://127.0.0.1:8788/`。顶部页签：「网关与账号 / 数据看板 / 设置 / 运行日志」，每个主页面左侧有按区块现场生成的导航。

**网关与账号**——上游状态、当日调用量 / 积分消耗 / 成功率、码道账号卡片（STS 剩余、并发占用、积分与签到状态）、最近请求流水、模型清单，即顶部大图所示页面。

**数据看板**——Token 时序、请求成功率、生成速度、缓存命中率、按模型 / 账号 / API Key 的用量明细与近一年工作回溯热力图：

<p align="center"><img src="docs/images/dashboard-analytics.png" alt="数据看板" width="920"></p>

**设置**——面板密码、API Key 管理、界面语言、上游超时、码道并发与冷却、用量聚合保留窗口、日志落库等全部运行参数，保存即生效：

<p align="center"><img src="docs/images/dashboard-settings.png" alt="设置页" width="920"></p>

**Anthropic Messages 开关**——Claude Code 接入入口，默认关闭，知晓缓存语义差异后一键开启：

<p align="center"><img src="docs/images/dashboard-anthropic.png" alt="设置页：Anthropic Messages 开关" width="920"></p>

> 四张图取自一个真实运行中的实例，账号名已替换为通用标签。

---

## 三、账号接入（华为云 PKCE + DPoP）

账号区点「添加 / 管理码道账号」→ 弹窗里生成授权链接 → 浏览器完成华为云登录 → 自动 307 回跳
`http://127.0.0.1:<网关端口>/oauth/callback?code=…`，网关当场换 token 落盘。

拿到的是 **STS 临时 AK/SK + securitytoken**（约 2 小时到期）外加一张 **30 天可续期**的 refresh_token。几个必须知道的边界：

- **浏览器必须能访问到网关端口**。回跳地址写死成 `127.0.0.1:<端口>`（跟官方客户端一致），
  所以网关跑在 NAS / 容器 / 别的机器上时，要先把该端口映射到你自己这台机器；映射不出来时用
  弹窗里的**手动提交回调**逃生通道：浏览器完成授权后，把地址栏里完整的
  `http://127.0.0.1:<端口>/oauth/callback?code=…` 复制进弹窗提交即可（与真实回跳同一条链路）。
- **DPoP 私钥与 refresh_token 绑定**（`cnf.jkt` 把 token 钉在登录时那把 P-256 私钥上），
  续期必须用同一把私钥签 proof。私钥随会话存在 `accounts/codearts/<账号ID>.json`，别把该目录同步出去。
- **refresh_token 是一次性轮换**的：每次续期成功都会换一张新的，旧的立即作废。
  若提示 `STS5.1806`，说明这张被别的客户端用掉了或已过 30 天，需要重新登录。
  **但这不总是「永久作废」**：换 token 的请求如果超时/断连，上游可能已经用掉
  旧 token 而我们没收到新 token —— 网关把这种情况单独识别（`indeterminate`），
  不写进「链已断」的判决。被判 1806 的账号也会**每小时自动再探一次**
  （`CODEARTS_STS_REPROBE`），重新登录或续期成功则当场解除，不会一直躺在池外。
- **STS 到期不等于账号失效**：AK/SK 只是几小时的临时凭据，到期前网关自动续（`CODEARTS_REFRESH_MARGIN`，默认 300 秒；后台巡检线程每 `CODEARTS_STS_TICK`（默认 30 秒）扫一遍，空闲也会续），不需要重新走浏览器。

**每日签到**：网关内置调度器，默认每天 **00:05**（`CODEARTS_CHECKIN_AT` 可调）为所有账号签到领积分；
当天失败的账号低频补试，签到结果在账号卡片上直接可见。

> **签到不止一项**。上游的活动清单里可以同时有多条「登录即领」的活动
> （基础「每日签到领100积分」+ 活动期加开的限时签到礼），网关会**逐条领完**，
> 面板显示的是这次真领到的合计，不是清单里某个一次性活动的额度。
> 只挑第一条的做法曾导致「面板说已签到 2000 积分、账上却没进账」——那条其实是
> 早已到账的一次性「报名礼」。现在按 `claimable` + 未领状态筛，一条失败不影响其余。

---

## 四、客户端配置与接入

- **API 接口地址 (Base URL)**：`http://127.0.0.1:8788/v1`（局域网为 `http://<局域网IP>:8788/v1`）
- **API Key**：本机单机模式可留空或填任意字符；已配置 Key 请用看板「设置」页里启用中的 Key。
  看板是唯一的凭据来源：只要看板配置过 Key，`--api-key` / `.credentials` 一律忽略；
- **模型名称**：填 `/v1/models` 里列出的任意模型 ID（如 `glm-5.3`、`deepseek-v4.1-flash`）。

**尽量用流式**：glm-5.3 一类的思考模型单次生成常达数分钟（思考就能写 1-3 万 token），
非流式请求要等全部生成完才返回，客户端读超时低于 5 分钟基本必超时——官方客户端全程流式
就是这个原因。能开 `stream: true` 就开。

**OpenAI 兼容客户端（Chat Completions）**

```bash
export OPENAI_BASE_URL="http://127.0.0.1:8788/v1"
export OPENAI_API_KEY="你在看板设置中添加的 API Key"
```

**Codex CLI（Responses API）**

```bash
export OPENAI_BASE_URL="http://127.0.0.1:8788/v1"
export OPENAI_API_KEY="同上"
```

**Claude Code（Anthropic Messages）**

先在看板「设置 → 启用 Anthropic Messages 接口 (Claude)」打开开关（默认关闭——转换层不保留
`cache_control` 语义，长会话可能因缓存命中率降低导致积分消耗偏高，请知晓后开启），然后：

```bash
export ANTHROPIC_BASE_URL="http://127.0.0.1:8788"
export ANTHROPIC_AUTH_TOKEN="你在看板设置中添加的 API Key"
```

---

## 五、接口一览

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | / | Web 用量与任务监控看板 |
| GET | /health | 健康检查（Docker HEALTHCHECK 用） |
| POST | /v1/chat/completions | 标准 Chat Completions 接口 |
| POST | /v1/responses | Responses API 协议接口（Codex） |
| POST | /v1/messages | Anthropic Messages 协议（面板开关，默认关闭；关闭时返回 400 说明） |
| POST | /v1/messages/count_tokens | Anthropic 计数估算，随 Messages 入口开关 |
| GET | /v1/models | 当前可用模型列表（含上下文窗口、最大输出、思考档位与视觉能力宣告） |
| GET | /accounts/codearts | 码道账号列表：STS 剩余 / 并发 / 积分与签到状态（需面板会话） |
| POST | /accounts/codearts/login/start | 生成码道授权链接（PKCE + DPoP），返回 `authUrl` 与 `state`（需面板会话） |
| GET | /accounts/codearts/login/poll?state= | 轮询码道登录结果：`pending` / `ok` / `error` / `expired`（需面板会话） |
| POST | /accounts/codearts/login/callback | 手动提交回跳 URL（浏览器够不到网关端口时的逃生通道，需面板会话） |
| POST | /accounts/codearts/refresh | 用存档里的 DPoP 私钥 + refresh_token 续一次 STS（需面板会话） |
| POST | /accounts/codearts/delete | 删除某个码道账号的本地会话（需面板会话） |
| GET | /oauth/callback | 华为云授权回跳端点（**免面板鉴权**：浏览器 307 裸跳转带不上会话） |

---

## 六、运营要点

**环境变量**：全部运行参数（默认值 / 约束 / 哪些面板可覆盖）的权威清单见
**[docs/ENV.md](docs/ENV.md)**，由 `scripts/gen_env_doc.py` 从源码提取生成——
改默认值后重跑该脚本同步文档。

**内存护栏**：systemd 单元（`deploy/codearts-hub.service`）带 cgroup 上限
`MemoryHigh=192M / MemoryMax=384M / MemorySwapMax=256M`。这台服务器只有
952MB 内存，进程稳态约 94MB、峰值 160MB——上限不是按当前用量给的，是防
「一次泄漏拖死整机」（2026-08-22 本机 ugrep 33GB 教训）。触线时被杀重启的
只是这个秒级恢复的服务，而不是 Kernel-Power 41。`deploy-full.sh` 每次部署
会把仓库版单元同步到服务器并 `daemon-reload`，护栏不会因手工改过而漂移。

**部署同步一律全量**：本地改动推送后用 `scripts/deploy-full.sh` 部署——服务器端 git
全新克隆 + 运行时数据白名单搬运（accounts/usage/logs/catalog 等）+ 原子换目录 + 自动
留 3 份回滚。**不要增量 scp 单个文件**：2026-10-25 实测旧测试 + 新代码的漂移跑出过
9 个假失败，白排查半小时。

**并发护栏**：码道账号的并发会话上限只有 3 个（撞上就是 `400 TM.00001041`），上游还会把结束的会话再留约 20-30 秒。
网关每账号一个信号量（默认 2，留 1 个余量），满员自动换号；并发、续期间隔与两种冷却都能在设置页调，
保存后**下一个请求就生效**，不用重启。

**按 Key 的三道闸门**（把 Key 分发出去时用，设置页每个 Key 各自可调，`0` = 不限）：

| 限制 | 管什么 | 超额返回 |
|---|---|---|
| 最大并发 | **同时**几条在跑 | 429 + `Retry-After` |
| 每分钟请求数 | 多快能来，60 秒**滑动**窗口 | 429 + `Retry-After`（窗口剩余秒数） |
| 积分总额度 | 这个 Key **一生**能烧多少积分 | 429（不会自愈，需在设置页改额度） |

积分额度是**累计总量**、不按天重置——把 Key 交出去要防的就是「这个人一共能花掉多少」。
已用量从 `usage.jsonl` 增量累加，重启后自动续算；改额度立即生效，填 `0` 即解除。
**设置页的每个 Key 卡片直接显示「已用 / 上限」和进度条**（数值来自同一份增量累加器，
`/settings` 的 `credit_used` 字段）；没设额度的 Key 也会显示已用多少，因为「这把 Key
一共烧了多少」是分发时最该看的数，而不只是额度判定。读不到用量日志时该字段是 `null`、
面板显示「—」，与「0.00」区分开。
`count_tokens` 这类纯本地计算不打上游、不产生用量，**不占**这三道额度。
读用量日志失败时按「放行 + 告警」处理，不会因为一次 I/O 抖动就把所有 Key 停掉。

**账号卡片为什么打得开得快**：积分与签到这两栏不是进面板时才去问上游的。
后台线程每 60 秒（`CODEARTS_ACCOUNT_SNAPSHOT_TICK`）拉一遍全部账号，写进
`accounts/account-snapshot.json`；面板直接读这个文件。线上实测（4 账号）：

| | 耗时 |
|---|---|
| 现场问上游（改造前，含每次重启后第一次进面板） | **3.6 秒** |
| 读快照 | **0.01 秒** |

快照超过 `CODEARTS_ACCOUNT_SNAPSHOT_STALE`（默认 300 秒）没更新时，面板会标注
「积分为 N 分钟前的快照」——旧数字不会被当成实时值。文件坏了 / 还没生成 / 版本不认识
时自动退回原来「现场问上游」的慢路径，**不会**因此让面板打不开。

**流式推理超时**：从上游调度到首个有效 SSE 事件，普通请求共享 **210 秒**预算（`CODEARTS_OPEN_BUDGET`）；
大请求仍按体积放宽，但默认最多 **240 秒**（`CODEARTS_OPEN_BUDGET_CEILING`）。选号、心跳、上传、响应头、
排队和重试都用同一个截止时间。到点取消在途请求并返回 `504`；收到首帧后，继续使用独立的流空闲超时。

> 写入和响应头仍各有单次超时，且首帧前不得超过剩余总预算。`codearts stream timing` 日志按请求 ID
> 记录各阶段耗时和尝试次数，便于分辨上传慢、响应头慢和首帧慢。该截止从调度开始，不含前置图片转写。

流式推理发送请求体时，连续 **60 秒**没有写入进度就丢弃连接。`CODEARTS_CHAT_UPLOAD_STALL=0`
可关闭这项保护。持续写入仍受单次写入总时限和首帧预算约束。首次发送超时且确认还有一部分未尝试发送时，
预算允许才重试一次。最后一段写入超时不会自动重发。

`codearts chat upload` 为每次推理 POST 单独记录连接是否复用（`reused`）、实际请求体大小（`body_bytes`）、
本地 socket 已接受的字节数（`sent_bytes`）、请求体写入耗时（`body_ms`）、最长无进度间隔（`max_gap_ms`）
是否触发停滞保护（`stalled`）、响应头等待时间（`headers_ms`）和收到的 HTTP 状态码（`status`）。
未进入的阶段不填耗时。本地写入完成不能证明上游已经收齐。原 `upload_ms` 仍包含心跳等辅助请求。

**图片怎么处理**：主模型不支持视觉时，网关**不让这次请求失败**，而是先用视觉模型把图转成
文字描述再发（`deepseek-v4.1-flash-1017` 优先，失败依次退 `kimi-k3` / `kimi-k3.1-pro`）。较大的内嵌 PNG/JPEG/WebP 也会尝试压成 WebP；压缩不可用或无收益时保留原图。这与官方客户端完全同构——
逆向确认 CodeArts Agent 的 kernel 在图片进入上下文之前就把它整个替换成
`[Image: analyzed by VLM, see results below]`，主模型从头到尾只读文字。所以
`glm-5.3` / `deepseek` 这类 `supports_images=false` 的模型照样能「看图」，只是多花一次
VLM 调用（约几秒）。转写全失败才回 400，并把原因写清；部分失败会在上下文里留占位说明，
不会静默丢图。

**排障速查：三种「看着像网关坏了」的情况**

| 症状 | 真实原因 | 怎么办 |
|---|---|---|
| 正文一个字没有，`finish_reason=stop` | `stop` 序列对**思考内容**同样生效：模型在 reasoning 阶段撞上停止串就结束，正文还没开始写。 | 放宽或去掉 `stop`（调试时先别带）；`usage` 里的 reasoning tokens 会明显偏高，可以据此确认。不是「流被吞了」。 |
| 400 `... response_format.type=... is not supported ...` | 上游把 `response_format` 当未知键**忽略**（实测连非法 type 都回 200），网关无法保证 JSON 输出，于是请求阶段直接拒绝，避免客户端拿到散文再解析失败。 | 去掉该字段、自己解析文本；要强制 schema 用 `tools` / function calling。 |
| 400 `messages must contain at least one user or assistant message` | 只发了 system 消息（或空列表）。上游会回 `ModelArts.81001.400 messages 参数非法`，报错点离真正原因很远，网关改成请求阶段就说清楚。 | 把真正的问题作为 user 消息发；Responses 的 `instructions` 不能单独用。 |

流式响应里偶尔出现的 `: keepalive` 是**注释行**（SSE 规范允许，标准客户端都会跳过）：
上游静默超过续期间隔时网关发它，防止中间代理把空闲连接掐掉。它不属于任何帧。

`stop_sequence` 为什么常常是 `null`：上游把命中的停止串从输出里**删掉了**，只回
`finish_reason=stop`，网关无从知道是哪条命中；只有上游真把串吐出来时才会填。
`stop_reason` 仍是准确的 `end_turn`。

---

## 七、更新记录

已发布版本的完整记录见 **[docs/CHANGELOG.md](docs/CHANGELOG.md)**。

---

## 八、致谢与引用声明 (Credits & References)

本项目的网关骨架、看板与调度器来自上游 **[ardeyouxipianyi/workbuddy2api-hub](https://github.com/ardeyouxipianyi/workbuddy2api-hub)**
（MIT）。码道（华为云）链路为本项目新增：PKCE + DPoP 授权、STS 续期、每日签到、
协议对齐与并发护栏均为独立实现，不依赖上游的账号体系。

---

## 九、免责声明 (Disclaimer)

1. 本项目为非官方自托管网关，仅供技术研究、协议学习与个人合法授权账号在私有环境测试使用。
2. 本项目不提供任何账号及额度。请严格遵守官方服务条款，禁止用于任何商业转售、恶意并发或违规滥用。
