# ADR: 请求 body 支持 DTO 传参

- 状态: Accepted
- 基线: `a351052`
- 范围: `src/wop_sdk/client.py` 的 `_normalize_body`、`BodyInput`、`build_request`、`execute`，
  `tests/test_client.py` 的 `TestBodyInput`
- 部分取代: value 形态的编码规则与异常边界见 [0002](0002-encoding-fidelity.md)

## 背景与裁决

商户此前必须自行把 DTO 序列化为 `bytes` 或字符串再传入 `build_request` / `execute`。
body 参数统一接受三类输入：none（`None` / 省略 / 空 bytes / 空 str）、raw（bytes / str 原样，
字符串按 UTF-8 发送且不包 JSON 引号）、value（dataclass、dict、list、tuple）。
`_normalize_body` 是唯一归一化点，归一后的字节进入既有签名、digest 与 L2 链路。

跨语言契约见 `wop-specs` 附录 O（body 三态），本 ADR 不复制。

### `BodyInput` 用结构 Protocol 表达 dataclass

`dataclasses.dataclass` 是装饰器函数，不是类型，不能直接放进 `Union`。
`_DataclassInstance(Protocol)` 以 `__dataclass_fields__: ClassVar[dict[str, Any]]`
描述所有 dataclass 实例的结构形状，使静态检查接受任意 dataclass 实例。
`BodyInput` 只列 `bytes`、`str`、`dict`、`list`、`tuple` 与 `_DataclassInstance`，
与运行时白名单一致，不再承诺 `Mapping` / `Sequence` / `object`。

### 白名单拒绝任意对象，不做 `__dict__` 兜底

`_normalize_body` 运行时只接受 dataclass 实例与 dict / list / tuple。
普通类实例、set 等其他类型构造即抛既有 `ConfigurationError`，消息列出可接受的形态与实际类型。
`__dict__` 兜底会把任意对象静默序列化为错误报文，故不提供。

### 紧凑 UTF-8 JSON 即 wire body

value 形态经 `json.dumps(..., separators=(",", ":"), ensure_ascii=False).encode("utf-8")`
编码；编码结果就是 wire body，digest 与 L2 加密均覆盖该字节序列。
不承诺跨语言 JSON 字节一致（字段顺序、浮点格式、Unicode 转义因编码器而异），不新增跨语言黄金向量。

### `asdict` 与 `json.dumps` 共用异常边界

`asdict` 与 `json.dumps` 放入同一个 `try`，捕获 `(TypeError, ValueError, RecursionError)`
并统一转为 `ConfigurationError`，保留底层原因，发生在签名与网络 IO 之前：

- `TypeError`：字段含不可 deepcopy / 不可序列化对象（如 `threading.Lock`）；
- `ValueError`：JSON 编码失败（如循环引用）；
- `RecursionError`：自引用 dataclass 在 `asdict` 展开时递归溢出。

类型白名单校验留在 `try` 之外先判，使「类型不接受」与「编码失败」两类错误消息可区分。

### L2 与 none 组合构造即拒（附录 O5）

L2 不静默降级为明文，也不加密空明文。`_normalize_body(None)` 返回 `b""`，
L2 分支用 `if not plaintext: raise ConfigurationError("L2 封装需要明文 body")` 判定，
与 Go 的 `len(rawBody) == 0` 同构；L2 规则只保留在 L2 分支一处。
L0 分支 `wire = self._normalize_body(body) or None` 保持空 bytes / 空 str / none 同义，
digest 头缺席（D2）。

## 不做

- 不改 `verify_response` / `verify_callback`，响应侧仍只接收原始字节与字符串。
- 不新增运行时依赖，只用标准库 `dataclasses` 与 `json`。
- 不改变既有 bytes / str / dict 调用方的线上字节、头与签名结果。

## 证据

`tests/test_client.py` 的 `TestBodyInput` 断言：bytes、str、dict、dataclass（含嵌套与中文）、
list、tuple 的 wire body 与独立 `hashlib.sha256` 计算的 digest；str 原文不加引号；
None / 空 bytes / 空 str 无 digest 头；L2 空 body 拒；普通类、set、循环引用、锁字段 dataclass、
自引用 dataclass 抛 `ConfigurationError`；归一失败时 `sign` 零调用；L2 + dataclass 解密明文等于 JSON 字节。

门禁：`pytest -q`、`pytest --cov=wop_sdk --cov-branch --cov-fail-under=98`、`ruff check .`、
`python scripts/check-api-snapshot.py`。
