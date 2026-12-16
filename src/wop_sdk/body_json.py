# -*- coding: utf-8 -*-
"""请求体 JSON 编码（wop-specs 附录 O6）：请求体对象 → 紧凑 JSON 文本。

- 十进制（``Decimal``）输出原 digits、不带指数；float 保持 ``float.__repr__`` 最短往返表示（O6.1 / O6.2）；
- ``datetime`` / ``date`` 输出 ``yyyy-MM-dd HH:mm:ss[.SSS]`` / ``yyyy-MM-dd``，带时区的值先换算到 +08:00 墙钟（O6.4）；
- 数值上界：``Decimal`` 指数绝对值 ≤ 9999、``int`` 十进制位数 ≤ 4300，超出与其余无忠实表示的值（NaN / ±Inf、
  不支持的类型或键、循环引用）一并抛 ValueError / TypeError（O6.3 / O6.5）。

JSON 兼容值（None / bool / int / float / str / dict / list / tuple）的输出与
``json.dumps(value, separators=(",", ":"), ensure_ascii=False)`` 逐字符一致。
"""
import math
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from json.encoder import encode_basestring
from typing import Any, List, Optional, Set, Tuple

_PLATFORM_TZ = timezone(timedelta(hours=8))
_DECIMAL_EXPONENT_LIMIT = 9999  # 与 Java 侧 Jackson 平铺 BigDecimal 的 scale 上界一致
# 与 10 ** 4300 直接比较，不用 bit_length 阈值：4300 位与 4301 位整数的 bit_length 区间重叠。
# 上限取 CPython 新版本 int→str 的默认位数上限，各 Python 版本判定一致
_INT_DIGIT_LIMIT = 10 ** 4300


def dumps(value: Any) -> str:
    """请求体对象 → 紧凑 JSON 文本；编码不了的值抛 ValueError / TypeError。"""
    parts: List[str] = []
    _write(value, parts, set())
    return "".join(parts)


def _write(value: Any, parts: List[str], stack: Set[int]) -> None:
    """容器与标量在同一函数内递归：每层嵌套只占一帧调用栈。"""
    if isinstance(value, dict):
        entries: List[Tuple[Optional[str], Any]] = [(_key(key), item) for key, item in value.items()]
        opener, closer = "{", "}"
    elif isinstance(value, (list, tuple)):
        entries = [(None, item) for item in value]  # 键为 None 表示数组元素
        opener, closer = "[", "]"
    else:
        parts.append(_scalar(value))
        return
    if id(value) in stack:
        raise ValueError("Circular reference detected")
    stack.add(id(value))
    parts.append(opener)
    for position, (key, item) in enumerate(entries):
        if position:
            parts.append(",")
        if key is not None:
            parts.extend((key, ":"))
        _write(item, parts, stack)
    stack.discard(id(value))
    parts.append(closer)


def _key(key: Any) -> str:
    """dict 键的强制规则同 json.dumps；区别只有一处：非有限 float 键同样拒绝（O6.3）。"""
    if isinstance(key, str):
        return encode_basestring(key)
    if key is not None and not isinstance(key, (int, float)):
        raise TypeError(f"keys must be str, int, float, bool or None, not {type(key).__name__}")
    return encode_basestring(_scalar(key))


def _scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, str):
        return encode_basestring(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if abs(value) >= _INT_DIGIT_LIMIT:
            raise ValueError(f"整数超过 4300 位，无法编码为 JSON（bit_length={value.bit_length()}）")
        return int.__repr__(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"非有限数值无法编码为 JSON：{value}")
        return float.__repr__(value)
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError(f"非有限数值无法编码为 JSON：{value}")
        exponent = value.as_tuple().exponent
        if abs(exponent) > _DECIMAL_EXPONENT_LIMIT:
            raise ValueError(f"Decimal 指数超出 ±{_DECIMAL_EXPONENT_LIMIT}，无法编码为 JSON：{value}")
        return format(value, "f")
    if isinstance(value, datetime):
        return encode_basestring(_datetime_text(value))
    if isinstance(value, date):
        return encode_basestring(_day_text(value))
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def _datetime_text(value: datetime) -> str:
    """O6.4：带时区的值换算到 +08:00 墙钟；亚秒非零追加 3 位毫秒。"""
    # utcoffset() 为 None 即不带时区：astimezone 会改按系统时区解释，结果随机器而变
    if value.tzinfo is not None and value.utcoffset() is not None:
        try:
            value = value.astimezone(_PLATFORM_TZ)
        except OverflowError as exc:
            raise ValueError("datetime 换算到 +08:00 后超出可表示范围") from exc
    text = f"{_day_text(value)} {value.hour:02d}:{value.minute:02d}:{value.second:02d}"
    return f"{text}.{value.microsecond // 1000:03d}" if value.microsecond else text


def _day_text(value: date) -> str:
    # 手工补零，不依赖 strftime 的 %Y：C 标准未规定其补零宽度
    return f"{value.year:04d}-{value.month:02d}-{value.day:02d}"
