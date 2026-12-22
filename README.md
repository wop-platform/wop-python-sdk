# WOP Python SDK

[![PyPI](https://img.shields.io/pypi/v/wop-python-sdk)](https://pypi.org/project/wop-python-sdk/) [![Python 3.9+](https://img.shields.io/pypi/pyversions/wop-python-sdk)](https://pypi.org/project/wop-python-sdk/) [![Release](https://img.shields.io/github/v/release/wop-platform/wop-python-sdk)](https://github.com/wop-platform/wop-python-sdk/releases)
[![Coverage](https://img.shields.io/badge/coverage-100%25-brightgreen)](https://github.com/wop-platform/wop-python-sdk/actions/workflows/ci.yml) [![Gherkin](https://img.shields.io/badge/bdd-21%20scenarios-orange)](tests/features/wop_merchant.feature) ![CodeRabbit Pull Request Reviews](https://img.shields.io/coderabbit/prs/github/wop-platform/wop-python-sdk?utm_source=oss&utm_medium=github&utm_campaign=wop-platform%2Fwop-python-sdk&labelColor=171717&color=FF570A&link=https%3A%2F%2Fcoderabbit.ai&label=CodeRabbit+Reviews)


> **WOP · 万联易达开放平台** 官方 Python SDK —— 协议与黄金向量真源：[wop-specs](https://github.com/wop-platform/wop-specs)

WOP 网关商户侧官方 Python 客户端库：封装协议核心（套件解析 / 结构化签名 / 内容摘要 /
L2 数字信封 / 验签解密）与可插拔 HTTP 适配层，使商户无需理解 canonicalRequest、
算法套件推导与线上字节格式即可安全对接网关。

- 协议真源：[crypto-strategy-spec.md](https://github.com/wop-platform/wop-specs/blob/main/crypto/crypto-strategy-spec.md)（v0.3-reviewed）+ [wop-sdk-spec.md](https://github.com/wop-platform/wop-specs/blob/main/docs/specs/wop-sdk-spec.md)（v1.0-ratified）
- 向量真源：[crypto-vectors.json](https://github.com/wop-platform/wop-specs/blob/main/crypto/crypto-vectors.json)（本仓 fixture 为字节级副本，禁手改）
- Python ≥ 3.9
- 四套件全支持：`WOP-RSA2048-SHA256` / `WOP-RSA3072-SHA256` / `WOP-RSA4096-SHA256` / `WOP-SM2-SM3`
- 密码依赖（唯一指定路径）：`cryptography`（RSA/AES）+ `gmssl ≥ 3.2.2`（SM2/SM3/SM4）
- 主包零额外依赖；HTTP 适配器以 peer 依赖交付（`wop-python-sdk[httpx]` / `wop-python-sdk[requests]`）

## 快速开始

```bash
pip install wop-python-sdk            # 或从源码：pip install -e .
pip install 'wop-python-sdk[httpx]'   # 可选：httpx peer 适配器（另含 requests extras）
```

```python
from wop_sdk import WopClient, WopConfig
from wop_sdk.transports import UrllibTransport, send_draft

client = WopClient(WopConfig(
    app_key="app_10012481831",
    suite="WOP-RSA2048-SHA256",            # 或 WOP-RSA4096-SHA256 / WOP-SM2-SM3
    merchant_private_key=MERCHANT_PRIV_PEM,  # 商户私钥（PEM 或 Base64 单行）
    platform_public_key=PLATFORM_PUB_PEM,    # 平台公钥（PEM 或 Base64 单行）
    gateway_base_url="https://wop.example.com",
))

# L0 明文请求
draft = client.build_request("POST", "/gateway/order.create", {"orderId": 42})

# 发送（任意 HTTP 栈；此处 stdlib urllib 适配器）
resp = send_draft(UrllibTransport(), client._config.gateway_base_url, draft)

# 校验平台响应（F6 固定顺序：验签 → digest 复核 → DEK 解包 → alg 族比对 → bulk 解密）
result = client.verify_response(resp.headers, resp.body, "/gateway/order.create")
if result.ok:
    print(result.plaintext)
else:
    print(result.reason)  # 验签/解密失败对外模糊（I7），格式/完整性/一致性类明确
```

## 指定 API 环境或版本

已获 API 授权的商户可为单次请求选择以下一项。

- 按环境调用时，`x-wop-api-env` 可选 `prod`、`gray`、`draft`。例如 `client.execute("POST", path, body, api_route="draft")`。
- 按版本调用时，`x-wop-api-ver` 使用 API 业务版本号（1 至 2147483647），请勿填写版本记录 ID。例如 `client.execute("POST", path, body, api_route=8)`。

SDK 在签名完成后追加所选请求头，两个头均不参与签名。`api_route` 只接受一个环境名或业务版本号。省略路由时沿用默认路由。网关地址和 API 路径保持不变。

## ISV 子商户身份（ISV D-13）

代子商户调用业务 API 时，按请求传 `sub_mch_id`（值 = 子商户 `plf_co_id`）：

```python
draft = client.build_request("POST", "/gateway/order/create", body, level="L0",
                             sub_mch_id="PLF-SUB-001")
# 一站式调用：
result = client.execute("POST", "/gateway/order/create", body, level="L0",
                        sub_mch_id="PLF-SUB-001")
```

SDK 在签名前写入 `x-wop-sub-mch-id`，并自动纳入 `x-wop-sign` 的 signedHeaders。
首尾空白 trim 后发送；仅接受可打印 ASCII（0x20–0x7E）、无内部空白、≤128 字符，
违规抛 `ConfigurationError`。不传或纯空白 = 应用自身身份，头缺席，请求头集合与签名
与旧版逐字节一致（AC-20）。`extra_headers` 携带该头等价于参数；双来源同传构造即拒。
该头仅在网关子商户灰度放行且应用为 ISV 应用（`app_type=20`）时生效。

## 请求 body 输入

`build_request` / `execute` 的 `body` 接受三类输入：

- `None`、省略、空 `bytes`、空 `str`：无 body，`x-wop-content-digest` 缺席（D2）；
- `bytes` / `str`：按 UTF-8 原文直传，不做 JSON 引号包裹（既有调用方线上字节不变）；
- dataclass、`dict`、`list`、`tuple`、`Decimal`、`datetime`、`date`：以紧凑 UTF-8 JSON 编码后作为
  wire body，再进入摘要、签名与 L2 加密链路。

编码规则（`wop-specs` 附录 O6）：

- `Decimal` 按原数字输出，不带指数：`Decimal("1.10")` → `1.10`，`Decimal("1E+21")` → `1000000000000000000000`；
- `float` 保持最短往返表示，SDK 不改写；
- `datetime` → `yyyy-MM-dd HH:mm:ss`，亚秒非零时追加 `.SSS`（更细部分截断）。带时区的值换算到
  UTC+8，不带时区的值原样输出；`date` → `yyyy-MM-dd`；
- SDK 数值上界：`Decimal` 指数绝对值超过 9999、`int` 超过 4300 位同样拒绝（平铺展开的长度由输入决定）；
- `NaN`、`±Inf`、循环引用与上列之外的类型没有忠实的 JSON 表示，按不可编码输入拒绝。

普通类实例、`set`、循环引用等不可编码输入在签名与任何网络 IO 之前抛
`ConfigurationError`。空 body 与 `level="L2"` 组合构造即拒（L2 不加密空明文）。
响应方向 `verify_response` / `verify_callback` 仍只接收原始 `bytes` / `str`。

## 密钥准备

密钥入参为字符串（PEM 或 Base64 单行），SDK 内部解析（D12 分发契约）：

| 套件 | 商户私钥 | 平台公钥 | 约束 |
|------|----------|----------|------|
| `WOP-RSA2048-SHA256` | PKCS#8 DER，Base64/PEM | X.509 SPKI DER，Base64/PEM | 密钥必须 2048 位 |
| `WOP-RSA3072-SHA256` | PKCS#8 DER，Base64/PEM | X.509 SPKI DER，Base64/PEM | 密钥必须 3072 位 |
| `WOP-RSA4096-SHA256` | 同上 | 同上 | 密钥必须 4096 位 |
| `WOP-SM2-SM3` | `d` 标量 32 字节，Base64 | 未压缩点 `04‖X‖Y` 65 字节，Base64 | 点必须在 sm2p256v1 曲线上（I5） |

- RSA 公钥与私钥均接受 PEM 包装（`-----BEGIN PUBLIC KEY-----`）或裸 Base64；
- SM2 材料喂给 RSA 套件（或反向）在配置期即拒绝；跨族算法组合（如 `WOP-RSA3072-SM3`）
  在套件解析期拒绝。

## L0 / L2 示例

### L0（明文，摘要为唯一完整性防线）

```python
draft = client.build_request("POST", "/gateway/order.query", {"orderId": 42})
# 有 body 必产 x-wop-content-digest 且必入 signedHeaders（D2/I1）；GET 无 body 则缺席
```

### L2（数字信封：AES-256-GCM / SM4-GCM 全文加密）

```python
draft = client.build_request("POST", "/gateway/order.create", {"card": "6222..."}, level="L2")
# wire_body = {"encrypted":"<base64url(ciphertext||tag)>"}
# x-wop-encrypt: L2;dek=<base64url(OAEP/SM2 包装的 DEK 载荷)>
# DEK 与 IV 每次调用 CSPRNG 新生成（I4：同一密钥下 IV 永不复用）

result = client.verify_response(resp.headers, resp.body, "/gateway/order.create")
# result.plaintext = 解密后的业务报文

# 回调校验（URI 取回调 path，方法恒 POST）
cb = client.verify_callback(cb_headers, cb_body, "/callback/notify")
```

线上字节格式（F7/D9/D10）：全部 base64url **无填充**（严格拒收 `=`）；
RSA 签名 = PKCS#1 v1.5；SM2 签名 = 裸 `r‖s` 64 字节（禁 DER）；
SM2 密文 = `C1C3C2` 裸拼接（C1 = 未压缩点 65B）；RSA-OAEP = 显式双 SHA-256 + 空 label。

## 备用网关（Failover）

候选集 = `[server_root] ++ backup_server_roots`（去重保序），尝试上限
`1 + min(max_retry_count, 候选数 - 1)`。仅**连接阶段**失败切下一台（DNS 不可达 /
连接拒绝 / 路由不可达）；读超时、任何 HTTP 状态码、协议类错误一律不重试。

**连接超时可切备用随传输而异**：httpx/requests 的 `ConnectTimeout` 属连接阶段
（连接未建立、请求未发出），可切下一台；urllib 的连接超时与写请求体超时同为
`URLError(reason=TimeoutError)`，读超时为裸 `TimeoutError`，阶段不可判别，按
§7.3/K4 fail-safe 一律不切。`ConnectError`/`ProxyError` 与连接拒绝、DNS 失败属
连接阶段，可切；`ReadTimeout`/`WriteTimeout` 意味着请求已发出，不切。

默认 urllib 仅下发单个 timeout，不区分连接/读阶段，`connectTimeout` 配置对
urllib 不独立生效；httpx/requests peer 按配置分别下发连接与读超时。

未配 `backup_server_roots` 时单候选显式下发该地址：不重试、底层异常原样上抛。

```python
cfg = (
    WopSdkConfig.builder()
    .app_key("app_001").suite("WOP-RSA3072-SHA256")
    .merchant_private_key(priv).platform_public_key(pub)
    .server_root("https://gw-primary.example.com/gateway")
    .backup_server_roots(("https://gw-backup1.example.com/gateway",))
    .build()
)
```

## 请求级网关覆盖（server_root）

`execute` 支持 `server_root` 参数按笔覆盖目标网关（§6.1/K3）：提供（trim 后非空）时
本笔候选集 = `[归一化覆盖地址]`，备用网关与重试全部关闭，失败异常原样上抛（不包装
K22 消息）。覆盖值与加载期 `serverRoot` 同口径校验归一（HTTPS、拒 query/fragment/非空 user-info、
host 小写、去显式 `:443`、去尾 `/`），非法值调用期即抛 `ConfigurationError`；trim 后
为空 = 未覆盖。签名请求只构建一次，与不覆盖时逐字节等价（签名覆盖 path 不含 host）。

```python
result = client.execute("POST", "/gateway/order/create", body,
                        server_root="https://gw-other.example.com/gateway")
```

## 向量自测

黄金向量 fixture 位于 `tests/fixtures/crypto-vectors.json`（与网关真源字节级一致，
禁手改）。本地复跑 conformance 套件：

```bash
pip install -e '.[httpx]' coverage
python3 -m pytest --cov=wop_sdk --cov-branch --cov-fail-under=98
```

覆盖：RSA2048/3072/4096 与 SM2 签名字节级断言、OAEP 包装/解包、AES-256-GCM 与 SM4-GCM
密文字节级断言、SM3/SHA-256 摘要、DEK 载荷组装、digest 头全部格式规则；负向量含
tamper / 跨族 / 63B、65B 签名 / 带 `=` 的 base64url / C1C2C3 旧国标顺序 /
MGF1-SHA1 陷阱密文，全部必须拒绝。CI（3.9–3.14 × linux/macOS 矩阵）执行同一命令。

另消费 `wop-specs` 组织级 interop 样本集（`tests/fixtures/interop-cases.json` 字节
副本，sha256 哨兵钉死）：build 方向按冻结输入复现 draft（RSA byte-exact；SM2 按
opaque 剥离签名/包装段），verify 方向 24 条冻结样本逐条对账明文与错误分类
（canonical class 映射表见 `tests/test_interop.py`）。

## 破坏性变更

网关地址（`serverRoot`、`backupServerRoots[i]`、请求级 `server_root`）校验与 `ConfigurationError`
文案变化：

- 含非空 userinfo 的地址（如 `https://u:p@gw.example.com`、`https://:@gw.example.com`）
  由接受变拒绝，报 `<字段> 不得含 user-info: <host>`（只报主机名，不带端口/路径）；
  空 userinfo（`https://@gw.example.com`）仍接受。
- 其余拒绝消息回显地址前剥离 userinfo（`https://u:p@gw.example.com?x=1` →
  `... https://gw.example.com?x=1`）。
- 解析不出 host 且原串含 `@`（如 `http:/user:pw@host`、`https:/user:pw@host`）只报类别、不回显地址；
  解析不出 host 且原串不含 `@` 的照旧回显原地址（如 `gw.example.com/gateway`、`https:///gateway`）。
- 空主机地址（如 `https://@`、`https://:`、`https://:443`）由接受变拒绝，报
  `<字段> 不是合法 URL`（不含 `@` 回显原串，含 `@` 不回显）；准确清单取 QA R4 探针
  `probes-S.tsv`/`probes-extra.tsv` 空主机类输入（按 `710020e` → `cca2df2` 判定由接受变拒绝）。
- authority 含反斜杠的地址（如 `https://host\evil.example.com/gateway`、
  `https://host\gateway\..\..\evil`）由接受变拒绝，报 `<字段> 不是合法 URL`；
  原串含 `@` 不回显，不含 `@` 回显原串。
- 备用网关报错里的序号改为数组下标、从 0 起（首项报 `backupServerRoots[0]`），
  与同一数组类型错误的下标一致。

## 错误处理与模糊化

- **明确**（公开协议知识，帮助集成自查）：套件格式/跨族、密钥材料、digest 头格式、
  缺失与不匹配（D2/I1 结构前置校验）、信封 JSON 形态与各 base64url 段（F7）、
  DEK alg 与套件族不符；
- **模糊**（依赖密钥参与，防 oracle，I7）：签名验证失败、解密失败——对外消息不区分
  tag 失败 / 密钥不符等原因细节；DEK 载荷（解包后明文）结构畸形除 alg 跨族外一律
  归入解密失败（interop 合同 n13 / 故障注入手册 P3）。

---

## 🧩 WOP 生态导航 | Ecosystem

| 类别 | 组件 |
|------|------|
| 协议与向量真源 | [wop-specs](https://github.com/wop-platform/wop-specs) —— crypto-strategy-spec · wop-sdk-spec · 黄金测试向量 |
| 官方 SDK（六语言） | [Java](https://github.com/wop-platform/wop-java-sdk) · [Go](https://github.com/wop-platform/wop-go-sdk) · [Python](https://github.com/wop-platform/wop-python-sdk) · [PHP](https://github.com/wop-platform/wop-php-sdk) · [.NET](https://github.com/wop-platform/wop-dotnet-sdk) · [TypeScript](https://github.com/wop-platform/wop-typescript-sdk) |
| 浏览器工作台 | [wop-web-tools](https://github.com/wop-platform/wop-web-tools) —— 密钥生成 · 报文联调 · 国密 · 六语言代码片段 |
| Agent 技能包 | [wop-skills](https://github.com/wop-platform/wop-skills) —— 零代码调用 · 联调对拍 · 62 错误码排错 |
| 平台服务（企业内部） | 统一接入网关 · 核心逻辑服务 · 回调服务 · 开发者门户 · 文档中心 |
