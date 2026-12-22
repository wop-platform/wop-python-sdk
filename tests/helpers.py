"""测试共享 helper（独立模块：test 模块间禁止互相 import，Sourcery dont-import-test-modules）。"""
import json
from pathlib import Path

RSA_REQ = "WOP-RSA3072-SHA256"

# 解析不出 host 的带凭据畸形地址：(地址, 拒绝类别)；拒绝只报类别、不回显地址
MALFORMED_CREDENTIAL_URLS = [
    ("http:/user:pw@host", "须为 HTTPS 绝对 URL"),
    ("http:user:pw@host", "须为 HTTPS 绝对 URL"),
    ("HTTP:/user:pw@gateway", "须为 HTTPS 绝对 URL"),
    ("/user:pw@host", "须为 HTTPS 绝对 URL"),
    ("https:/u:p@gateway?x=1", "不得含 query 或 fragment"),
    ("https:/user:pw@host", "不是合法 URL"),
    ("https:///user:pw@host", "不是合法 URL"),
    ("https:/:pw@gateway", "不是合法 URL"),
    ("https://@", "不是合法 URL"),
    ("https://@/gateway", "不是合法 URL"),
]


def _valid_config_dict(vec_keys) -> dict:
    return {
        "appKey": "app_10012481831",
        "suite": RSA_REQ,
        "merchantPrivateKey": vec_keys["rsa3072"]["privatePkcs8B64"],
        "platformPublicKey": vec_keys["rsa3072"]["publicSpkiB64"],
        "serverRoot": "https://gw.example.com/gateway",
        "backupServerRoots": ["https://gw-backup.example.com/gateway"],
        "expiredSeconds": 1800,
        "httpClient": {
            "connectTimeout": 10000,
            "readTimeout": 30000,
            "maxRetryCount": 3,
        },
    }


def _write_config(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
