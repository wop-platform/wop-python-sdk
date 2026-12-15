# ADR: 请求体编码保真（十进制与日期时间）

- 状态: Accepted
- 基线: `291e966`
- 范围: `src/wop_sdk/body_json.py`，`src/wop_sdk/client.py` 的 `_normalize_body` 与 `BodyInput`，
  `tests/test_body_json.py`
- 取代: [0001](0001-request-body-dto.md) 的「紧凑 UTF-8 JSON 即 wire body」与「`asdict` 与 `json.dumps`
  共用异常边界」两节

## 背景与裁决

商户反馈 DTO 请求体丢失精度。`json.dumps` 没有十进制与日期时间类型：`Decimal`、`datetime`、`date`
直接抛 `TypeError`；`float("nan")` 与 `float("inf")` 被写成 `NaN` 与 `Infinity`，不是合法 JSON。
跨语言契约见 `wop-specs` 附录 O6，本 ADR 不复制。本 ADR 只记录契约之外、代码表达不了的决定。

### 自写编码器，不用 `default` 钩子

`json.dumps` 没有输出原始 number 的钩子：`default` 的返回值仍走标准编码，`float` 子类的 `__repr__`
被编码器忽略。`Decimal` 与 `datetime` 因此无法经 `json.dumps` 落线。`body_json.dumps` 自写编码，
只替换「请求体对象 → JSON 文本」一段；`_normalize_body` 的其余分支与异常边界不变。

### JSON 兼容值与 `json.dumps` 逐字符一致

`None`、`bool`、`int`、`float`、`str`、`dict`、`list`、`tuple` 的输出等于
`json.dumps(value, separators=(",", ":"), ensure_ascii=False)`。实现逐类对齐标准库：

- `int` 用 `int.__repr__`：`IntEnum` 输出 digits；
- `float` 用 `float.__repr__`：最短往返表示（O6.2）；
- `str` 用 `json.encoder.encode_basestring`；
- 键强制规则同 `json.dumps`：`str`、`bool`、`None`、`int`、`float` 转文本，其余类型抛 `TypeError`。
- 键强制后重名（如 `{1: "a", "1": "b"}`）按原顺序输出两个同名键，与 `json.dumps` 一致，不去重。

UTF-8 编码留在 `_normalize_body`。编码器输出 `str`；孤立代理项在 `.encode("utf-8")` 抛
`UnicodeEncodeError`（`ValueError` 子类），同样收归 `ConfigurationError`。

### 非有限 float 键拒绝

`json.dumps({float("nan"): 1})` 输出 `{"NaN": 1}`。O6.3 不区分值与键，编码器对非有限 float 键
抛 `ValueError`。这是与 `json.dumps` 唯一的有意差异。

### 亚秒规则

`microsecond != 0` 即追加 `.SSS`，取 `microsecond // 1000`，更细部分截断：`17:00:00.999999` 输出
`17:00:00.999`，`17:00:00.000999` 输出 `17:00:00.000`。带时区的值先换算到 +08:00，再截断。

### `tzinfo` 存在但 `utcoffset()` 为 `None` 视为不带时区

Python 把这类值当 naive。`astimezone` 对 naive 值按系统时区解释，输出随机器而变。编码器以
`tzinfo is not None and utcoffset() is not None` 判定带时区。

### 年份手工补零

C 标准未规定 `strftime("%Y")` 的补零宽度。编码器用 `f"{year:04d}"`，不依赖 strftime。

### 数值上界

- `Decimal` 指数绝对值上限 9999：读 `as_tuple().exponent`，超界即抛 `ValueError`，不先平铺展开。
  上限与 Java 侧 Jackson 平铺 BigDecimal 的 scale 范围（-9999..9999）对齐。`1E+9999` 落线 10000 个字符，
  `1E-9999` 落线 10001 个字符；零值（如 `0E+10000`）也按指数判。
- `int` 十进制位数上限 4300：判据是 `10 ** 4300` 的整数比较，等价于十进制位数 > 4300。
  不用 `bit_length()` 阈值：4300 与 4301 位整数的 `bit_length()` 区间重叠（`10**4300` 与
  `10**4300 - 1` 同为 14285），任一 bit 阈值都会放过介于其间的 4301 位整数，3.9 能发而
  新版本被 `int.__repr__` 拒，跨版本仍不一致。上限取 CPython 新版本 int→str 的默认位数上限
  `4300`（实测 3.10.16、3.11.11、3.12.9、3.13.12、3.14.0、3.15.3 有，3.9.6 无）；
  由 SDK 统一判定，与进程是否带该上限、是否调低 `sys.set_int_max_str_digits` 无关，进程上限更低时以更严者为准。
- `_normalize_body` 的异常边界补 `MemoryError` 与 `OverflowError` 兜底，同样收归 `ConfigurationError`。

### 越界与深度收归 `ConfigurationError`

- 带时区的值换算到 +08:00 后超出 `datetime` 范围（如 `9999-12-31 23:00 UTC`）时，`astimezone`
  抛 `OverflowError`。编码器转 `ValueError`，对外是 `ConfigurationError`。
- 编码器是纯 Python 递归，每层嵌套占一帧。嵌套深度超过解释器递归上限时抛 `RecursionError`，
  对外是 `ConfigurationError`。默认递归上限 1000 下实测：CPython 3.9–3.11 两者上限相同
  （`json.dumps` 993 层，本编码器 994 层）；CPython 3.12–3.14 的 `json.dumps` C 编码器上限更高
  （9997、9998、31222 层，本编码器 995 层）。调用方调高 `sys.setrecursionlimit` 后可以更深
  （实测 100000 时 2 万层嵌套在 3.9.6 与 3.12.9 均可编码），风险由调用方承担。

## 不做

- 不改 raw / none 形态，不改响应方向。
- 不新增运行时依赖。
- 不为 `Decimal`、`datetime`、`date` 之外的类型提供落线形态（如 `Fraction`）：没有契约形态，
  一律抛 `TypeError`。
- 不转义孤立代理项：带代理项的 UTF-8 字节不是合法 JSON 文本。

## 证据

`tests/test_body_json.py` 断言：

- V1–V11 的 wire body 字节逐条写死在用例里，digest 头等于 wire body 的 SHA-256；
- V13 断言 `float` 往返读回相等；
- V12、V14、循环引用、不支持的键类型、孤立代理项、越界时间经 `execute` 断言三件事：
  `ConfigurationError`、`sign` 零调用、传输零调用。同文件的对照用例断言同一套记录对合法 body
  记到 1 次签名与 1 次传输；
- JSON 兼容值（Unicode、转义与控制字符、大整数、各 `float` 表示、emoji、孤立代理项、非 ASCII 键、
  混合键类型、键强制后重名、多层嵌套、共享引用）的编码器文本等于 `json.dumps`，wire body 等于其 UTF-8 字节；
- 容器子类（`OrderedDict`、`defaultdict`、`namedtuple`、`IntEnum` 作值与键）的 wire 字节写死；容器内嵌
  dataclass 拒绝；编码器抛 `MemoryError` / `OverflowError` 收归 `ConfigurationError`；
- 数值上界：`1E+9999` 与 `1E-9999` 的 wire 字节写死；`1E+10000`、`1E-10000`、`1E+1000000`、
  `1E+1000000000`、`0E+10000` 用覆盖 `__format__` 的 `Decimal` 子类断言未发生平铺展开并抛
  `ConfigurationError`；`10**4300 - 1` 落线 4300 个 `9`，`±10**4300` 及以上（作值与作键）抛
  `ConfigurationError`。

门禁：`pytest -q`、`pytest --cov=wop_sdk --cov-branch --cov-fail-under=98`、`ruff check .`、
`python scripts/check-api-snapshot.py`。
