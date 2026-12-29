#!/usr/bin/env python3
"""VPN Gate SSTP 节点检测流水线（模板仓库）。

流程:
  1. 抓取 VPN Gate 原始节点（官方 API 为主源 + 7 天滚动镜像池补充稀缺国家，
     两者都失败才回退旧镜像；官方窗口仅约 100 行，美国等国家常滑出窗口）
  2. 只保留带 TCP 入口的 SSTP 节点（VPN Gate 的 TCP 端口即 SSTP 端口；
     UDP 节点无法用 SSTP Worker 验证，不假装验证）
  3. 合并历史保留（上次验证成功、7 天内）→ 去重 → 按国家配额选候选
     （稀缺国家不被 JP/KR 挤掉）
  4. 并发调用检测 Worker
  5. 合并静态优选域名与优选 API 端点
  6. 生成 public/data.json + public/index.html + public/nodes.txt

配置全部来自环境变量。模板仓库约定：用户只需在仓库里配置 Secret `DOMAIN`，
工作流会拼出检测地址；本地运行时可以直接设置 CHECK_WORKER。
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import quote, urlsplit

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------
REPO_DIR = os.path.dirname(os.path.abspath(__file__))

SCHEMA_VERSION = 2  # v2: 节点新增 quality 纯净度字段（向后兼容新增）

# VPN Gate 没有 HTTPS 接口，官方 API 只提供 HTTP。
DEFAULT_VPNGATE_API = "http://www.vpngate.net/api/iphone/"
DEFAULT_VPNGATE_MIRROR = (
    "https://raw.githubusercontent.com/fdciabdul/Vpngate-Scraper-API/main/json/data.json"
)
DEFAULT_OPTIMAL_API = ""

# 7 天滚动镜像池（GeorgeXie2333/vpngate-list-mirror）：每小时官方快照保留 7 天。
# 索引 -> 固定 commit -> jsDelivr，servers.json 与每个 config 都做大小/SHA-256 校验。
# 镜像元数据只用于选候选，绝不作安全依据：入选节点仍走本地 TCP 解析 +
# Worker SSTP 实测 + 纯净度评分，与官方节点同一套门。
DEFAULT_ROLLING_INDEX = (
    "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/pool/latest.json"
)
ROLLING_CDN = "https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@%s/%s"
ROLLING_PER_COUNTRY = 40
ROLLING_US_CAP = 80
ROLLING_MAX_ADD = 300
RETENTION_TTL_DAYS = 7

# 占位符检测：命中任意一个就认为用户还没配置
PLACEHOLDER_MARKERS = ("你的", "YOUR_", "YOUR-", "example.com", "yourdomain")

# 静态优选域名池（可用 EDGE_HOSTS 整体覆盖）
DEFAULT_EDGE_HOSTS = [
    "saas.sin.fan:443",
    "www.mfyx.cn:443",
    "cf.nyanya.moe:443",
    "cf.877774.xyz:443",
    "cdn.204910.best:443",
    "cdn.ctn32.us.kg:443",
    "p.etime.vip:443",
    "cmcc.vvvv.ee:443",
    "cfsaas.080112.xyz:443",
    "cdn.aneko.ink:443",
    "hk.cf.3666888.xyz:443",
    "best.hzample.kdns.fr:443",
    "ctsg.cfyx.aliyun.20237737.xyz:443",
    "china-unicom.cname.cloudflare.468123.xyz:443",
]

NON_RETRYABLE_ERROR_MARKERS = ("http 400","http 401","http 403","http 404","http 429","too many requests","quota","refused","econnrefused","nxdomain","enotfound","no such host","invalid","unauthorized","auth failed")

DATA_CENTER_ORG_KEYWORDS = [
    "GOOGLE", "AMAZON", "AWS", "MICROSOFT", "OVH", "HETZNER", "DIGITALOCEAN",
    "AKAMAI", "CLOUDFLARE", "FASTLY", "RACKSPACE", "EQUINIX", "LINODE", "VULTR",
    "HURRICANE", "TENCENT", "ALIBABA", "ALIYUN", "LEASEWEB",
]

# IP 纯净度（参考 vpngate-clean-mihomo 的 assessQuality 信号权重，自行实现）
# 数据源 ip-api.com 免费批量接口：仅 http、单批 <=100、约 15 次/分。
IP_API_BATCH_URL = "http://ip-api.com/batch"
IP_API_FIELDS = "status,query,isp,org,as,proxy,hosting,mobile"
QUALITY_KEYWORDS = [
    "HOSTING", "DATACENTER", "DATA CENTER", "CLOUD", "SERVER", "VPS",
    "VPN", "PROXY", "COLOCATION", "DEDICATED",
]

RESIDENTIAL_ORG_KEYWORDS = [
    "NTT EAST", "NTT WEST", "NTT COMMUNICATIONS", "NTT BROADBAND", "KDDI", "DOCOMO",
    "SOFTBANK", "AU COMMUNICATIONS", "J:COM", "JCOM", "OCN", "BIGLOBE",
    "IIJ", "SEIKO", "CLEVER-NET", "AT&T", "COMCAST", "XFINITY", "VERIZON",
    "TELUS", "ROGERS", "BELL CANADA", "VODAFONE", "ORANGE", "DEUTSCHE TELEKOM",
    "BREEZE", "TIM S.P.A", "LIBERO", "FASTWEB", "FREE FRANCE", "BT OPEN",
]

COUNTRY_ZH = {
    "JP": "日本", "KR": "韩国", "US": "美国", "CA": "加拿大", "RU": "俄罗斯",
    "RO": "罗马尼亚", "TH": "泰国", "VN": "越南", "DE": "德国", "FR": "法国",
    "GB": "英国", "UK": "英国", "SG": "新加坡", "TW": "台湾", "HK": "香港",
    "CN": "中国", "AU": "澳大利亚", "NL": "荷兰", "SE": "瑞典", "CH": "瑞士",
    "IT": "意大利", "ES": "西班牙", "PL": "波兰", "IN": "印度", "BR": "巴西",
    "MX": "墨西哥", "ID": "印度尼西亚", "MY": "马来西亚", "PH": "菲律宾",
    "TR": "土耳其", "UA": "乌克兰", "CZ": "捷克", "GR": "希腊", "PT": "葡萄牙",
    "FI": "芬兰", "NO": "挪威", "DK": "丹麦", "IE": "爱尔兰", "BE": "比利时",
    "AT": "奥地利", "HU": "匈牙利", "AR": "阿根廷", "CL": "智利", "CO": "哥伦比亚",
    "NZ": "新西兰", "ZA": "南非", "IL": "以色列", "AE": "阿联酋", "SA": "沙特",
    "EG": "埃及", "HR": "克罗地亚", "BY": "白俄罗斯", "GD": "格林纳达",
    "LV": "拉脱维亚", "EE": "爱沙尼亚", "LT": "立陶宛", "SK": "斯洛伐克",
    "SI": "斯洛文尼亚", "BG": "保加利亚", "RS": "塞尔维亚", "GE": "格鲁吉亚",
    "MD": "摩尔多瓦", "AM": "亚美尼亚", "KZ": "哈萨克斯坦", "UZ": "乌兹别克斯坦",
    "MN": "蒙古", "NP": "尼泊尔", "LK": "斯里兰卡", "MM": "缅甸",
}

_PROTO_TCP_RE = re.compile(r"^proto\s+(tcp|tcp4|tcp6|tcp-client)\b", re.M)
_REMOTE_RE = re.compile(r"^remote\s+(\S+)\s+(\d+)", re.M)


# ---------------------------------------------------------------------------
# 日志与错误
# ---------------------------------------------------------------------------
_section: str | None = None


def log(section: str, msg: str = "") -> None:
    global _section
    if section != _section:
        print(f"========== {section} ==========")
        _section = section
    if msg:
        print(msg, flush=True)


class ConfigError(Exception):
    """配置缺失或非法；main 会把它转成可读的失败信息。"""


def die(section: str, msg: str, code: int = 2) -> None:
    log(section, f"[失败] {msg}")
    raise SystemExit(code)


# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------
def _env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ConfigError(f"{name} 需要是整数，当前值：{raw!r}") from None
    if value < minimum:
        raise ConfigError(f"{name} 不能小于 {minimum}，当前值：{value}")
    return value


def _env_float(name: str, default: float, minimum: float = 0.0) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        raise ConfigError(f"{name} 需要是数字，当前值：{raw!r}") from None
    if value < minimum:
        raise ConfigError(f"{name} 不能小于 {minimum}，当前值：{value}")
    return value


def normalize_worker_base(raw: str) -> str:
    """把 CHECK_WORKER / DOMAIN 归一化成以 `sstp=vpn:vpn@` 结尾的检测地址前缀。

    允许的写法：
      - https://abc.workers.dev/check?sstp=vpn:vpn@
      - abc.workers.dev                （自动补 https:// 与 /check?sstp=vpn:vpn@）
      - https://abc.workers.dev/check  （自动补查询串）
    """
    value = (raw or "").strip()
    if not value:
        raise ConfigError(
            "未配置检测 Worker 地址。请在仓库 Settings → Secrets and variables → Actions "
            "添加 Secret `DOMAIN`（只填 host，例如 abc.workers.dev），"
            "或本地运行时设置环境变量 CHECK_WORKER。"
        )
    lowered = value.lower()
    if any(marker.lower() in lowered for marker in PLACEHOLDER_MARKERS):
        raise ConfigError(
            "检测地址仍是占位符。请在仓库 Settings → Secrets and variables → Actions "
            "添加 Secret `DOMAIN`（只填 host，例如 abc.workers.dev），工作流会自动拼出检测地址。"
        )
    if not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", value):
        value = "https://" + value
    parts = urlsplit(value)
    if not parts.netloc:
        raise ConfigError(f"无法解析检测 Worker 地址：{value!r}")

    path = parts.path.rstrip("/")
    if not path.endswith("/check"):
        path = path + "/check"

    query = parts.query
    if "sstp=" not in query:
        query = (query + "&" if query else "") + "sstp=vpn:vpn@"
    else:
        params = [item for item in query.split("&") if item]
        for i, item in enumerate(params):
            if item.startswith("sstp="):
                target = item[len("sstp="):]
                if "@" not in target:
                    params[i] = "sstp=" + (target or "vpn:vpn") + "@"
        query = "&".join(params)
    return f"{parts.scheme}://{parts.netloc}{path}?{query}"


def normalize_endpoint(raw: str) -> str | None:
    """把 `IP:端口` / 域名 / IPv6 归一化成可用的 `host:port` 或 `[v6]:port`。"""
    text = (raw or "").strip()
    if not text:
        return None
    text = text.split("#", 1)[0].strip().split("/", 1)[0].strip()
    if not text:
        return None

    host: str
    port: str
    if text.startswith("["):
        match = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?", text)
        if not match:
            return None
        host = match.group(1)
        port = match.group(2) or "443"
    else:
        colons = text.count(":")
        if colons == 0:
            host, port = text, "443"
        elif colons == 1:
            host, port = text.rsplit(":", 1)
        else:  # 裸 IPv6
            host, port = text, "443"
        if colons <= 1 and not re.fullmatch(r"[A-Za-z0-9.-]+", host):
            return None

    try:
        port_number = int(port)
    except ValueError:
        return None
    if not 1 <= port_number <= 65535:
        return None
    if ":" in host:
        return f"[{host}]:{port_number}"
    return f"{host}:{port_number}"


def parse_edge_hosts(raw: str) -> list[str]:
    endpoints: list[str] = []
    seen: set[str] = set()
    for item in raw.split(","):
        endpoint = normalize_endpoint(item)
        if endpoint and endpoint not in seen:
            seen.add(endpoint)
            endpoints.append(endpoint)
    return endpoints


def derive_nodes_url() -> str:
    """从 GITHUB_REPOSITORY 推导 nodes.txt 地址；本地运行回退占位。"""
    explicit = os.environ.get("NODES_URL", "").strip()
    if explicit:
        return explicit
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if "/" in repo:
        owner, name = repo.split("/", 1)
        if owner and name:
            return f"https://{owner}.github.io/{name}/nodes.txt"
    return "https://<owner>.github.io/<repo>/nodes.txt"


@dataclass(frozen=True)
class Config:
    vpngate_api: str
    vpngate_mirror: str
    worker_base: str
    concurrency: int
    check_timeout: float
    deadline_s: float
    http_timeout: float
    max_check_nodes: int
    public_dir: str
    template_html: str
    edge_hosts: tuple[str, ...]
    optimal_api: str
    nodes_url: str
    min_success_ratio: float
    max_residential_per_country: int
    max_datacenter_per_country: int
    speed_bytes: int = 262144
    quality_enabled: bool = True
    quality_timeout: float = 15.0
    rolling_enabled: bool = True
    rolling_index: str = DEFAULT_ROLLING_INDEX
    candidate_per_country: int = 60
    candidate_us_cap: int = 120
    retained_file: str = ""
    check_retries: int = 1

    @classmethod
    def load(cls) -> "Config":
        raw_worker = os.environ.get("CHECK_WORKER", "").strip()
        if not raw_worker:
            domain = os.environ.get("DOMAIN", "").strip()
            if domain:
                raw_worker = f"https://{domain}/check?sstp=vpn:vpn@"
        worker_base = normalize_worker_base(raw_worker)

        static_raw = os.environ.get("HOSTS_ENTRY", "").strip()
        if not static_raw:
            static_raw = os.environ.get("EDGE_HOSTS", "").strip()
        edge_hosts = parse_edge_hosts(static_raw) if static_raw else []
        if not edge_hosts:
            edge_hosts = [h for h in (normalize_endpoint(x) for x in DEFAULT_EDGE_HOSTS) if h]

        return cls(
            vpngate_api=os.environ.get("VPNGATE_API", DEFAULT_VPNGATE_API),
            vpngate_mirror=os.environ.get("VPNGATE_MIRROR", DEFAULT_VPNGATE_MIRROR),
            worker_base=worker_base,
            concurrency=_env_int("CHECK_CONCURRENCY", 32, minimum=1),
            check_timeout=_env_float("CHECK_TIMEOUT", 25.0, minimum=1.0),
            deadline_s=_env_float("CHECK_DEADLINE", 1200.0, minimum=30.0),
            http_timeout=_env_float("HTTP_TIMEOUT", 60.0, minimum=5.0),
            max_check_nodes=_env_int("MAX_CHECK_NODES", 0),
            public_dir=os.environ.get("PUBLIC_DIR", os.path.join(REPO_DIR, "public")),
            template_html=os.path.join(REPO_DIR, "web", "index.html"),
            edge_hosts=tuple(edge_hosts),
            optimal_api=os.environ.get("OPTIMAL_API", DEFAULT_OPTIMAL_API),
            nodes_url=derive_nodes_url(),
            min_success_ratio=_env_float("MIN_SUCCESS_RATIO", 0.0, minimum=0.0),
            max_residential_per_country=_env_int("MAX_RESIDENTIAL_PER_COUNTRY", 20),
            max_datacenter_per_country=_env_int("MAX_DATACENTER_PER_COUNTRY", 10),
            speed_bytes=_env_int("SPEED_BYTES", 262144, minimum=0),
            quality_enabled=os.environ.get("QUALITY_ENABLED", "1").strip() not in ("0", "false", "False"),
            quality_timeout=_env_float("QUALITY_TIMEOUT", 15.0, minimum=1.0),
            rolling_enabled=os.environ.get("ROLLING_MIRROR_ENABLED", "1").strip() not in ("0", "false", "False"),
            rolling_index=os.environ.get("ROLLING_MIRROR_INDEX", DEFAULT_ROLLING_INDEX),
            candidate_per_country=_env_int("CANDIDATE_PER_COUNTRY", 60, minimum=1),
            candidate_us_cap=_env_int("CANDIDATE_US_CAP", 120, minimum=1),
            retained_file=os.environ.get("RETAINED_FILE", os.path.join(REPO_DIR, "retained.json")),
            check_retries=_env_int("CHECK_RETRIES", 1, minimum=0),
        )


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------
def make_session(pool_size: int = 32, retries: int = 2) -> requests.Session:
    session = requests.Session()
    retry = Retry(
        total=retries,
        connect=retries,
        read=retries,
        backoff_factor=0.5,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset({"GET"}),
        raise_on_status=False,
    )
    adapter = HTTPAdapter(
        pool_connections=pool_size,
        pool_maxsize=pool_size,
        max_retries=retry,
    )
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    session.headers.update({"User-Agent": "Mozilla/5.0 (compatible; gate-checker)"})
    return session


# ---------------------------------------------------------------------------
# 数据抓取与解析
# ---------------------------------------------------------------------------
def _sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _parse_ts(raw: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def select_rolling_candidates(
    servers: list[dict[str, Any]], existing: set[str], now: datetime
) -> list[dict[str, Any]]:
    """滚动池候选选择：按国家配额（US 80 / 其他 40 / 总 300），
    近期验证成功与仍在最新窗口者优先。元数据仅用于选择。"""
    by_country: dict[str, list[tuple[int, dict[str, Any]]]] = {}
    for server in servers:
        if not isinstance(server, dict):
            continue
        cc = str(server.get("country_code") or "").strip().upper()
        host = str(server.get("hostname") or "").strip().lower()
        ip = str(server.get("ip") or "").strip()
        cfg = server.get("config") or {}
        if not cc or not host or not ip or not cfg.get("path"):
            continue
        last_seen = _parse_ts(server.get("last_seen_at"))
        if last_seen is None or (now - last_seen).days > RETENTION_TTL_DAYS:
            continue
        score = int(last_seen.timestamp())
        if server.get("present_in_latest_source"):
            score += 1 << 40
        probe = server.get("vpn_probe") or {}
        ok_at = _parse_ts(probe.get("last_success_at"))
        if ok_at is not None:
            age_h = (now - ok_at).total_seconds() / 3600
            if age_h < 12:
                score += 1 << 42
            elif age_h < 48:
                score += 1 << 41
        by_country.setdefault(cc, []).append((score, server))
    out: list[dict[str, Any]] = []
    for cc in sorted(by_country, key=lambda c: (c != "US", c)):
        cap = ROLLING_US_CAP if cc == "US" else ROLLING_PER_COUNTRY
        added = 0
        for _, server in sorted(by_country[cc], key=lambda e: -e[0]):
            if added >= cap or len(out) >= ROLLING_MAX_ADD:
                break
            key = f"{str(server.get('hostname')).strip().lower()}|{str(server.get('ip')).strip()}"
            if key in existing:
                continue
            out.append(server)
            added += 1
    return out


def fetch_rolling_rows(
    cfg: Config, session: requests.Session, existing: set[str]
) -> tuple[list[dict[str, Any]], int]:
    """拉滚动池并返回候选行（config_b64 待本地 TCP 解析）；失败抛错由调用方降级。"""
    resp = session.get(cfg.rolling_index, timeout=cfg.http_timeout)
    resp.raise_for_status()
    index = resp.json()
    commit = str(index.get("data_commit") or "")
    meta = (index.get("files") or {}).get("pool/servers.json") or {}
    if index.get("schema_version") != 1 or len(commit) != 40 or not meta:
        raise RuntimeError("滚动池索引 schema/commit 不支持")
    resp = session.get(ROLLING_CDN % (commit, "pool/servers.json"), timeout=cfg.http_timeout)
    resp.raise_for_status()
    raw = resp.content
    if len(raw) != int(meta.get("bytes") or -1) or _sha256_hex(raw) != str(meta.get("sha256") or "").lower():
        raise RuntimeError("滚动池 servers.json 校验失败（大小/哈希不符）")
    pool = json.loads(raw.decode("utf-8"))
    servers = pool.get("servers") or []
    candidates = select_rolling_candidates(servers, existing, datetime.now(timezone.utc))

    def fetch_config(server: dict[str, Any]) -> dict[str, Any] | None:
        cfg_meta = server.get("config") or {}
        try:
            r = session.get(ROLLING_CDN % (commit, cfg_meta["path"]), timeout=cfg.http_timeout)
            r.raise_for_status()
            if cfg_meta.get("sha256") and _sha256_hex(r.content) != str(cfg_meta["sha256"]).lower():
                return None
            config_b64 = str(r.json().get("openvpn_config_base64") or "").strip()
        except Exception:  # noqa: BLE001 - 单个 config 失败跳过
            return None
        if not config_b64:
            return None
        return {
            "host": str(server.get("hostname") or "").strip(),
            "ip": str(server.get("ip") or "").strip(),
            "country_long": str(server.get("country_name") or "").strip(),
            "country_short": str(server.get("country_code") or "").strip().upper(),
            "config_b64": config_b64,
            "ping": None,
            "score": server.get("score") if isinstance(server.get("score"), int) else None,
            "source": "mirror",
        }

    rows: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=8) as pool_exec:
        for row in pool_exec.map(fetch_config, candidates):
            if row:
                rows.append(row)
    return rows, int(pool.get("server_count") or len(servers))


def fetch_vpngate(cfg: Config, session: requests.Session) -> tuple[list[dict[str, Any]], str]:
    """官方为主源，滚动池补充，旧镜像仅作双失败回退；任一补充源失败不阻断。"""
    rows: list[dict[str, Any]] = []
    sources: list[str] = []
    try:
        log("VPN GATE", f"获取官方 API: {cfg.vpngate_api}")
        resp = session.get(cfg.vpngate_api, timeout=cfg.http_timeout)
        resp.raise_for_status()
        official = parse_csv(resp.text)
        if not official:
            raise RuntimeError("官方 API 返回 0 行数据")
        for row in official:
            row.setdefault("source", "official")
        rows.extend(official)
        sources.append("vpngate.net/api/iphone")
        log("VPN GATE", f"主源(官方 API) 获取到 {len(official)} 个原始节点")
    except Exception as exc:  # noqa: BLE001
        log("VPN GATE", f"官方 API 获取失败: {exc}")

    if cfg.rolling_enabled:
        existing = {
            f"{str(r.get('host') or '').strip().lower()}|{str(r.get('ip') or '').strip()}"
            for r in rows
        }
        try:
            rolling, pool_total = fetch_rolling_rows(cfg, session, existing)
            rows.extend(rolling)
            sources.append("vpngate-list-mirror(7d)")
            log("VPN GATE", f"滚动镜像池全池 {pool_total} 个，合并候选 {len(rolling)} 个")
        except Exception as exc:  # noqa: BLE001 - 补充源失败降级
            log("VPN GATE", f"滚动镜像池获取失败（仅用已有来源）: {exc}")

    if rows:
        return rows, "+".join(sources)

    try:
        log("VPN GATE", f"回退镜像: {cfg.vpngate_mirror}")
        resp = session.get(cfg.vpngate_mirror, timeout=cfg.http_timeout)
        resp.raise_for_status()
        fallback = parse_mirror_json(resp.json())
        if fallback:
            for row in fallback:
                row.setdefault("source", "fallback-mirror")
            log("VPN GATE", f"回退源(镜像) 获取到 {len(fallback)} 个原始节点")
            return fallback, "github-mirror"
    except Exception as exc:  # noqa: BLE001
        log("VPN GATE", f"回退镜像也失败: {exc}")
    die("VPN GATE", "官方 API、滚动池与回退镜像均不可用，数据源完全失败")


def parse_csv(text: str) -> list[dict[str, Any]]:
    lines = [ln for ln in text.splitlines() if ln.strip()]
    header_idx = None
    for i, line in enumerate(lines):
        if line.lstrip("#").startswith("HostName"):
            header_idx = i
            break
    if header_idx is None:
        raise RuntimeError("找不到 CSV 表头行 (HostName)")

    header = [h.strip().lstrip("*").lower() for h in lines[header_idx].lstrip("#").split(",")]
    column = {name: idx for idx, name in enumerate(header) if name}

    def pick(*names: str, default: int | None = None) -> int | None:
        for name in names:
            if name in column:
                return column[name]
        return default

    idx_host = pick("hostname", default=0)
    idx_ip = pick("ip", default=1)
    idx_long = pick("countrylong", default=5)
    idx_short = pick("countryshort", default=6)
    idx_ping = pick("ping")
    idx_score = pick("score")
    idx_config = pick("openvpn_configdata_base64")
    if idx_config is None:
        idx_config = next(
            (i for i, name in enumerate(header) if "base64" in name),
            len(header) - 1,
        )

    rows: list[dict[str, Any]] = []
    for line in lines[header_idx + 1:]:
        if line.startswith(("*", "#")):
            continue
        try:
            fields = next(csv.reader(io.StringIO(line)))
        except Exception:  # noqa: BLE001 - 坏行直接跳过
            continue
        if len(fields) <= max(idx_host or 0, idx_ip or 0):
            continue

        def cell(index: int | None) -> str:
            if index is None or index >= len(fields):
                return ""
            return fields[index].strip()

        host = cell(idx_host)
        ip = cell(idx_ip)
        if not host or not ip:
            continue

        def to_int(index: int | None) -> int | None:
            raw = cell(index)
            return int(raw) if raw.isdigit() else None

        rows.append(
            {
                "host": host,
                "ip": ip,
                "country_long": cell(idx_long),
                "country_short": cell(idx_short),
                "config_b64": cell(idx_config),
                "ping": to_int(idx_ping),
                "score": to_int(idx_score),
            }
        )
    return rows


def parse_mirror_json(data: Any) -> list[dict[str, Any]]:
    servers: list[dict[str, Any]] = []
    items = data if isinstance(data, list) else [data]
    for item in items:
        if isinstance(item, dict) and isinstance(item.get("servers"), list):
            servers.extend(item["servers"])
        elif isinstance(item, dict) and item.get("hostname"):
            servers.append(item)

    rows: list[dict[str, Any]] = []
    for server in servers:
        if not isinstance(server, dict):
            continue
        host = str(server.get("hostname") or server.get("host") or "").strip()
        ip = str(server.get("ip") or "").strip()
        if not host or not ip:
            continue

        def as_int(key: str) -> int | None:
            try:
                return int(str(server.get(key) or "").strip())
            except (TypeError, ValueError):
                return None

        rows.append(
            {
                "host": host,
                "ip": ip,
                "country_long": str(
                    server.get("countrylong") or server.get("country_long") or server.get("country") or ""
                ).strip(),
                "country_short": str(
                    server.get("countryshort") or server.get("country_short") or ""
                ).strip(),
                "config_b64": str(
                    server.get("openvpn_configdata_base64") or server.get("config_b64") or ""
                ).strip(),
                "ping": as_int("ping"),
                "score": as_int("score"),
            }
        )
    return rows


# ---------------------------------------------------------------------------
# 筛选 SSTP 节点
# ---------------------------------------------------------------------------
@dataclass
class Node:
    host: str
    port: int
    ip: str
    country: str
    country_code: str
    ping: int | None = None
    score: int | None = None
    source: str = "official"

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "ip": self.ip,
            "country": self.country,
            "country_code": self.country_code,
            "ping": self.ping,
            "score": self.score,
            "source": self.source,
        }


def to_sstp_nodes(rows: Iterable[dict[str, Any]]) -> list[Node]:
    nodes: list[Node] = []
    for row in rows:
        config_b64 = row.get("config_b64") or ""
        if not config_b64:
            continue
        try:
            config = base64.b64decode(config_b64, validate=False).decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            continue
        if not _PROTO_TCP_RE.search(config):
            continue
        match = _REMOTE_RE.search(config)
        if not match:
            continue
        port = int(match.group(2))
        if not 1 <= port <= 65535:
            continue

        host = (row.get("host") or "").strip().lower()
        if not host:
            continue
        # VPN Gate 主机名有时是 public-vpn-153，有时已是完整域名
        if "." not in host:
            host = f"{host}.opengw.net"

        nodes.append(
            Node(
                host=host,
                port=port,
                ip=(row.get("ip") or "").strip(),
                country=(row.get("country_long") or "").strip(),
                country_code=(row.get("country_short") or "").strip().upper(),
                ping=row.get("ping"),
                score=row.get("score"),
                source=str(row.get("source") or "official"),
            )
        )
    return nodes


def dedupe_nodes(nodes: Iterable[Node]) -> list[Node]:
    seen: set[tuple[str, int]] = set()
    unique: list[Node] = []
    for node in nodes:
        key = (node.host, node.port)
        if key in seen:
            continue
        seen.add(key)
        unique.append(node)
    return unique


def prioritize(nodes: list[Node]) -> list[Node]:
    """按 Ping 升序、Score 降序预排序，让抽样先测质量更好的节点。"""
    return sorted(
        nodes,
        key=lambda n: (n.ping is None, n.ping or 0, -(n.score or 0), n.host),
    )


def select_candidates(
    nodes: list[Node], max_total: int, per_country_cap: int, us_cap: int
) -> list[Node]:
    """按国家配额选检测候选：JP/KR 等大国封顶，US 配额更高，
    稀缺国家（候选数 <= 配额）全保留；全局上限时稀缺国家优先、
    其余轮转，避免全局 Ping 排序把稀缺国家挤掉。"""
    by_country: dict[str, list[Node]] = {}
    for node in nodes:
        by_country.setdefault(node.country_code or "??", []).append(node)
    capped: dict[str, list[Node]] = {}
    for cc, group in by_country.items():
        cap = us_cap if cc == "US" else per_country_cap
        capped[cc] = prioritize(group)[:cap]
    # 稀缺国家（未被配额截断）优先，其次 US，再按候选数升序
    order = sorted(
        capped,
        key=lambda cc: (len(by_country[cc]) > len(capped[cc]), cc != "US", len(capped[cc]), cc),
    )
    if max_total <= 0:
        return [node for cc in order for node in capped[cc]]
    selected: list[Node] = []
    depth = 0
    while len(selected) < max_total:
        progressed = False
        for cc in order:
            if depth < len(capped[cc]) and len(selected) < max_total:
                selected.append(capped[cc][depth])
                progressed = True
        if not progressed:
            break
        depth += 1
    return selected


def country_counts(nodes: Iterable[Node]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for node in nodes:
        cc = node.country_code or "??"
        counts[cc] = counts.get(cc, 0) + 1
    return counts


# ---------------------------------------------------------------------------
# 历史保留：上次验证成功的节点跨运行保留 7 天，每轮重新实测，
# 未通过当轮实测的节点绝不发布。状态文件默认 retained.json，
# workflow 用 actions/cache 跨运行保存（见 check.yml；缓存 7 天未用
# 会被 GitHub 清理，与保留期一致；也可改提交进仓库，代价是每轮提交噪声）。
# ---------------------------------------------------------------------------
def load_retained(path: str, now: datetime) -> list[Node]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except Exception:  # noqa: BLE001 - 无状态文件即无保留
        return []
    nodes: list[Node] = []
    for item in data.get("nodes") or []:
        if not isinstance(item, dict):
            continue
        verified = _parse_ts(item.get("last_verified_at"))
        host = str(item.get("host") or "").strip().lower()
        port = item.get("port")
        if verified is None or (now - verified).days > RETENTION_TTL_DAYS:
            continue
        if not host or not isinstance(port, int) or not 1 <= port <= 65535:
            continue
        nodes.append(Node(
            host=host, port=port, ip=str(item.get("ip") or ""),
            country=str(item.get("country") or ""),
            country_code=str(item.get("country_code") or "").upper(),
            source="history",
        ))
    return nodes


def save_retained(
    path: str, previous: list[Node], results: list[dict[str, Any]], now: datetime
) -> None:
    """成功节点刷新 last_verified；本轮失败但未过期的保留待下轮重测。"""
    entries: dict[tuple[str, int], dict[str, Any]] = {}
    # previous 无时间戳字段，过期判断已在 load 时完成；失败保留需原时间戳，
    # 故从文件重读原始条目。
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for item in (json.load(handle).get("nodes") or []):
                if isinstance(item, dict) and item.get("host") and isinstance(item.get("port"), int):
                    verified = _parse_ts(item.get("last_verified_at"))
                    if verified is not None and (now - verified).days <= RETENTION_TTL_DAYS:
                        entries[(str(item["host"]).lower(), item["port"])] = item
    except Exception:  # noqa: BLE001
        pass
    stamp = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    for result in results:
        if result.get("success"):
            entries[(str(result["host"]).lower(), int(result["port"]))] = {
                "host": result["host"], "port": result["port"],
                "ip": result.get("ip") or "", "country": result.get("country") or "",
                "country_code": result.get("country_code") or "",
                "last_verified_at": stamp,
            }
    # 上限保护：稀缺国家优先保留（按国家计数升序截断到 600）
    items = list(entries.values())
    if len(items) > 600:
        counts: dict[str, int] = {}
        for item in items:
            counts[item.get("country_code") or "??"] = counts.get(item.get("country_code") or "??", 0) + 1
        items.sort(key=lambda i: (counts.get(i.get("country_code") or "??", 0),
                                  i.get("country_code") != "US"))
        items = items[:600]
    atomic_write_text(path, json.dumps({"nodes": items}, ensure_ascii=False))


# ---------------------------------------------------------------------------
# 分类（以 Worker 的出口信息为准，缺失时才看 Operator 关键字）
# ---------------------------------------------------------------------------
def classify_network(org: str | None, is_datacenter: bool | None) -> str:
    if is_datacenter is True:
        return "datacenter"
    if is_datacenter is False:
        return "residential"
    upper = (org or "").upper()
    if upper:
        if any(keyword in upper for keyword in DATA_CENTER_ORG_KEYWORDS):
            return "datacenter"
        if any(keyword in upper for keyword in RESIDENTIAL_ORG_KEYWORDS):
            return "residential"
    return "unknown"


# ---------------------------------------------------------------------------
# 检测
# ---------------------------------------------------------------------------
def _check_once(
    node: Node,
    session: requests.Session,
    worker_base: str,
    timeout: float,
    speed_bytes: int = 0,
) -> dict[str, Any]:
    result: dict[str, Any] = node.to_dict()
    result.update(
        {
            "protocol": "sstp",
            "link": f"sstp://vpn:vpn@{node.host}:{node.port}",
            "status": "failed",
            "success": False,
            "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "exit": None,
            "latency_ms": None,
            "throughput_bps": None,
            "colo": None,
            "error": None,
            "worker_error": False,
            "rate_limited": False,
            "residential": "unknown",
            "quality": None,
        }
    )
    url = worker_base + quote(f"{node.host}:{node.port}", safe="")
    if speed_bytes > 0:
        url += f"&bytes={speed_bytes}"
    try:
        response = session.get(url, timeout=timeout)
        if response.status_code != 200:
            result["error"] = f"HTTP {response.status_code}"
            result["worker_error"] = True
            if response.status_code == 429:
                result["rate_limited"] = True
            return result

        payload = response.json()
        success = bool(payload.get("success"))
        result["success"] = success
        result["status"] = "success" if success else "failed"
        result["latency_ms"] = payload.get("responseTime")
        result["throughput_bps"] = payload.get("throughput_bps")
        result["colo"] = payload.get("colo")
        result["error"] = None if success else (
            payload.get("error") or payload.get("message") or "check failed"
        )

        exit_info = payload.get("exit") or {}
        if success and exit_info:
            asn = exit_info.get("asn") or {}
            org = str(asn.get("org") or asn.get("name") or "")
            result["exit"] = {
                "ip": exit_info.get("ip"),
                "country": exit_info.get("country"),
                "country_code": exit_info.get("country_code"),
                "city": exit_info.get("city"),
                "continent": exit_info.get("continent"),
                "asn": asn.get("asn"),
                "org": org,
                "is_datacenter": exit_info.get("is_datacenter"),
            }
            result["residential"] = classify_network(org, exit_info.get("is_datacenter"))
        elif success:
            result["residential"] = "unknown"
        return result
    except Exception as exc:  # noqa: BLE001 - 单节点失败不影响整体
        result["error"] = f"{type(exc).__name__}: {exc}"
        result["worker_error"] = True
        return result


def _is_retryable_failure(result):
    if result.get("success") or result.get("rate_limited"):
        return False
    err = str(result.get("error") or "").lower()
    return not err or not any(m in err for m in NON_RETRYABLE_ERROR_MARKERS)

def check_one(node, session, worker_base, timeout, speed_bytes=0, retries=0, retry_delay=1.5, stop_event=None):
    if stop_event is not None and stop_event.is_set():
        stub = node.to_dict()
        stub.update(
            {
                "protocol": "sstp",
                "link": f"sstp://vpn:vpn@{node.host}:{node.port}",
                "status": "failed",
                "success": False,
                "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                "exit": None,
                "latency_ms": None,
                "throughput_bps": None,
                "colo": None,
                "error": "Worker 限流保护，已跳过剩余检测",
                "worker_error": True,
                "rate_limited": True,
                "residential": "unknown",
                "quality": None,
                "attempts": 0,
            }
        )
        return stub
    attempts = 1
    result = _check_once(node, session, worker_base, timeout, speed_bytes)
    if result.get("rate_limited") and stop_event is not None:
        stop_event.set()
        result["attempts"] = attempts
        return result
    for _ in range(max(0, retries)):
        if result.get("success") or not _is_retryable_failure(result):
            break
        if stop_event is not None and stop_event.is_set():
            break
        if retry_delay > 0:
            time.sleep(retry_delay)
        attempts += 1
        result = _check_once(node, session, worker_base, timeout, speed_bytes)
        if result.get("rate_limited") and stop_event is not None:
            stop_event.set()
            break
    result["attempts"] = attempts
    return result


def check_all(
    nodes: list[Node],
    session: requests.Session,
    cfg: Config,
) -> tuple[list[dict[str, Any]], int]:
    """并发检测；返回 (结果列表, 因整体超时未完成的数量)。"""
    results: list[dict[str, Any]] = []
    deadline = time.monotonic() + cfg.deadline_s
    stop_event = threading.Event()
    with ThreadPoolExecutor(max_workers=cfg.concurrency) as pool:
        futures = {
            pool.submit(
                check_one, node, session, cfg.worker_base, cfg.check_timeout, cfg.speed_bytes, cfg.check_retries, 1.5, stop_event
            ): node
            for node in nodes
        }
        pending = set(futures)
        try:
            for future in as_completed(pending, timeout=max(0.1, deadline - time.monotonic())):
                pending.discard(future)
                results.append(future.result())
        except TimeoutError:
            log("CLOUDFLARE WORKER", f"整体检测超时（{cfg.deadline_s:.0f}s），未完成的节点按失败处理")

    timed_out = 0
    for future in pending:
        node = futures[future]
        if future.done() and not future.cancelled():
            # 截止瞬间刚好完成的请求，结果依然有效，不要丢掉
            try:
                results.append(future.result())
                continue
            except Exception:  # noqa: BLE001
                pass
        future.cancel()
        stub = node.to_dict()
        stub.update(
            {
                "protocol": "sstp",
                "link": f"sstp://vpn:vpn@{node.host}:{node.port}",
                "status": "failed",
                "success": False,
                "checked_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
                "exit": None,
                "latency_ms": None,
                "colo": None,
                "error": "整体检测超时，未完成",
                "worker_error": False,
                "rate_limited": False,
                "residential": "unknown",
                "quality": None,
                "attempts": 0,
            }
        )
        results.append(stub)
        timed_out += 1
    if stop_event.is_set():
        log("CLOUDFLARE WORKER", "检测到 HTTP 429 限流，已自动熔断剩余检测以保护免费额度")
    return results, timed_out



# ---------------------------------------------------------------------------
# IP 纯净度（clean / risk）
# 信号权重参考 chestnut918/vpngate-clean-mihomo 的 assessQuality 思路，
# 本实现为独立编写；评分仅作排序参考，不构成安全性保证。
# ---------------------------------------------------------------------------
def assess_quality(info: dict[str, Any] | None) -> dict[str, Any] | None:
    """由 ip-api 单条结果计算纯净度；无数据返回 None（未知，不阻断发布）。"""
    if not info or info.get("status") != "success":
        return None
    proxy = bool(info.get("proxy"))
    hosting = bool(info.get("hosting"))
    mobile = bool(info.get("mobile"))
    isp = str(info.get("isp") or "")
    org = str(info.get("org") or "")
    asn = str(info.get("as") or "")
    risk = 0
    if proxy:
        risk += 45
    if hosting:
        risk += 25
    text = f"{isp} {org} {asn}".upper()
    if "BUSINESS" in text:
        risk += 6
    if any(keyword in text for keyword in QUALITY_KEYWORDS):
        risk += 15
    if mobile:
        risk -= 20
    if not proxy and not hosting:
        risk = min(risk, 10)  # 普通住宅 ISP 风险封顶
    risk = max(0, min(100, risk))
    clean = 100 - risk
    grade = "clean" if clean >= 80 else ("medium" if clean >= 50 else "high-risk")
    return {
        "clean": clean,
        "risk": risk,
        "grade": grade,
        "proxy": proxy,
        "hosting": hosting,
        "mobile": mobile,
        "isp": isp,
    }


def fetch_quality(
    ips: Iterable[str],
    session: requests.Session,
    timeout: float = 15.0,
    cache: dict[str, dict[str, Any] | None] | None = None,
) -> dict[str, dict[str, Any] | None]:
    """批量查询出口 IP 纯净度（ip-api，单批 <=100）。

    失败/限速时对应 IP 返回 None（未知），绝不抛错阻断发布。
    cache 可跨调用复用（同一流水线内去重）；免费接口约 15 次/分，
    批次间留间隔，节点量大时宁可部分未知也不打爆限速。
    """
    result: dict[str, dict[str, Any] | None] = dict(cache or {})
    todo = [ip for ip in dict.fromkeys(ips) if ip and ip not in result]
    for start in range(0, len(todo), 100):
        batch = todo[start:start + 100]
        if start:
            time.sleep(4.5)  # 免费接口约 15 次/分
        try:
            response = session.post(
                IP_API_BATCH_URL,
                json=[{"query": ip, "fields": IP_API_FIELDS} for ip in batch],
                timeout=timeout,
            )
            if response.status_code != 200:
                log("QUALITY", f"ip-api 返回 HTTP {response.status_code}，本批 {len(batch)} 个按未知处理")
                for ip in batch:
                    result[ip] = None
                continue
            payload = response.json()
            by_ip = {str(item.get("query")): item for item in payload if isinstance(item, dict)}
            for ip in batch:
                result[ip] = assess_quality(by_ip.get(ip))
        except Exception as exc:  # noqa: BLE001 - 纯净度失败不影响发布
            log("QUALITY", f"ip-api 查询失败（{type(exc).__name__}），本批 {len(batch)} 个按未知处理")
            for ip in batch:
                result[ip] = None
    return result


def attach_quality(results: list[dict[str, Any]], cfg: Config, session: requests.Session) -> None:
    """给成功节点附加 quality；未启用/无出口 IP 时 quality=None。"""
    for node in results:
        node.setdefault("quality", None)
    if not cfg.quality_enabled:
        log("QUALITY", "纯净度查询已禁用（QUALITY_ENABLED=0）")
        return
    ips = [
        str((node.get("exit") or {}).get("ip"))
        for node in results
        if node.get("success") and (node.get("exit") or {}).get("ip")
    ]
    if not ips:
        return
    quality = fetch_quality(ips, session, timeout=cfg.quality_timeout)
    known = 0
    for node in results:
        ip = str((node.get("exit") or {}).get("ip") or "")
        if ip and quality.get(ip):
            node["quality"] = quality[ip]
            known += 1
    clean = sum(1 for n in results if (n.get("quality") or {}).get("grade") == "clean")
    log("QUALITY", f"纯净度已知 {known}/{len(set(ips))} 个出口 IP，其中干净 {clean} 个节点")


def clean_score(node: dict[str, Any]) -> int:
    """排序用纯净分：未知按 50（中性），不奖不罚。"""
    quality = node.get("quality") or {}
    clean = quality.get("clean")
    return int(clean) if isinstance(clean, (int, float)) else 50


def node_sort_key(node: dict[str, Any]) -> tuple[Any, ...]:
    """住宅优先 → 纯净分高优先 → 延迟低优先（官方集群等高风险自动靠后兜底）。"""
    return (
        node.get("residential") != "residential",
        -clean_score(node),
        node.get("latency_ms") is None,
        node.get("latency_ms") or 0,
    )

# ---------------------------------------------------------------------------
# 优选入口
# ---------------------------------------------------------------------------
def fetch_optimal_endpoints(cfg: Config, session: requests.Session) -> list[str]:
    raw = (cfg.optimal_api or "").strip()
    if not raw:
        return []
    endpoints: list[str] = []
    seen: set[str] = set()
    for url in (u.strip() for u in raw.split(",") if u.strip()):
        try:
            log("OPTIMAL API", f"请求优选 API: {url}")
            response = session.get(url, timeout=min(cfg.http_timeout, 15))
            if response.status_code != 200:
                log("OPTIMAL API", f"API 返回状态码异常: {response.status_code}")
                continue
            count = 0
            for line in response.text.splitlines():
                endpoint = normalize_endpoint(line)
                if endpoint and endpoint not in seen:
                    seen.add(endpoint)
                    endpoints.append(endpoint)
                    count += 1
            log("OPTIMAL API", f"成功从 API 获取到 {count} 个优选端点")
        except Exception as exc:  # noqa: BLE001
            log("OPTIMAL API", f"拉取优选 API 失败 ({url}): {exc}")
    return endpoints


def get_combined_edge_hosts(cfg: Config, session: requests.Session) -> list[str]:
    api_endpoints = fetch_optimal_endpoints(cfg, session)
    combined: list[str] = []
    seen: set[str] = set()
    for endpoint in list(cfg.edge_hosts) + api_endpoints:
        if endpoint and endpoint not in seen:
            seen.add(endpoint)
            combined.append(endpoint)
    if not combined:  # 双保险：静态池在 Config 里已兜底，这里再兜一次
        combined = [h for h in (normalize_endpoint(x) for x in DEFAULT_EDGE_HOSTS) if h]
    log(
        "EDGE POOL",
        f"入口地址池: 静态/配置 {len(cfg.edge_hosts)} 个, API {len(api_endpoints)} 个, 合并 {len(combined)} 个",
    )
    return combined


# ---------------------------------------------------------------------------
# 产物
# ---------------------------------------------------------------------------
def sanitize_remark(text: str) -> str:
    """备注会出现在 nodes.txt 的 `入口#备注$链接` 里，去掉分隔符与换行。"""
    return re.sub(r"[#$\r\n]", "", text).strip() or "节点"


def build_outputs(
    results: list[dict[str, Any]],
    raw_count: int,
    sstp_count: int,
    source: str,
    worker_host: str,
    duration_s: float,
    timed_out: int,
    raw_by_country: dict[str, int] | None = None,
    candidate_by_country: dict[str, int] | None = None,
) -> dict[str, Any]:
    available = [r for r in results if r.get("success")]
    countries: dict[str, dict[str, Any]] = {}
    for node in available:
        code = (node.get("country_code") or "").upper() or "??"
        name = node.get("country") or COUNTRY_ZH.get(code) or code
        group = countries.setdefault(
            code, {"code": code, "name": name, "count": 0, "residential": 0, "datacenter": 0, "unknown": 0, "nodes": []}
        )
        if group["name"] == code and name:
            group["name"] = name
        group["nodes"].append(node)

    for group in countries.values():
        group["count"] = len(group["nodes"])
        group["residential"] = sum(1 for n in group["nodes"] if n.get("residential") == "residential")
        group["datacenter"] = sum(1 for n in group["nodes"] if n.get("residential") == "datacenter")
        group["unknown"] = group["count"] - group["residential"] - group["datacenter"]
        group["nodes"].sort(key=node_sort_key)

    stats = {
        "raw_nodes": raw_count,
        "sstp_nodes": sstp_count,
        "checked": len(results),
        "success": len(available),
        "failed": len(results) - len(available),
        "worker_errors": sum(1 for r in results if r.get("worker_error")),
        "timed_out": timed_out,
        "countries": len(countries),
        "residential_est": sum(1 for n in available if n.get("residential") == "residential"),
        "datacenter_est": sum(1 for n in available if n.get("residential") == "datacenter"),
        "unknown_est": sum(1 for n in available if n.get("residential") == "unknown"),
        "clean_est": sum(1 for n in available if (n.get("quality") or {}).get("grade") == "clean"),
        "high_risk_est": sum(1 for n in available if (n.get("quality") or {}).get("grade") == "high-risk"),
        "quality_known": sum(1 for n in available if n.get("quality")),
        "by_country": {
            cc: {
                "raw": (raw_by_country or {}).get(cc, 0),
                "candidate": (candidate_by_country or {}).get(cc, 0),
                "verified": sum(1 for n in available if (n.get("country_code") or "??") == cc),
            }
            for cc in sorted(set(raw_by_country or {}) | set(candidate_by_country or {})
                             | {(n.get("country_code") or "??") for n in available})
        },
        "by_source": {
            src: sum(1 for n in available if (n.get("source") or "official") == src)
            for src in sorted({(n.get("source") or "official") for n in available})
        },
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "source": source,
        "worker_host": worker_host,
        "duration_s": round(duration_s, 1),
        "stats": stats,
        "countries": countries,
    }


def build_nodes_text(data: dict[str, Any], edge_hosts: list[str], cfg: Config) -> str:
    if not edge_hosts:
        raise ConfigError("优选入口池为空，无法生成 nodes.txt")
    lines: list[str] = []
    seen_links: set[str] = set()
    index = 0
    ordered = sorted(
        data["countries"].items(),
        key=lambda kv: (-int(kv[1].get("count") or 0), str(kv[1].get("code") or kv[0])),
    )
    for code, group in ordered:
        name = COUNTRY_ZH.get(code) or group.get("name") or code
        nodes = sorted(group["nodes"], key=node_sort_key)
        residential = [n for n in nodes if n.get("residential") == "residential"]
        others = [n for n in nodes if n.get("residential") != "residential"]
        chosen = residential[: cfg.max_residential_per_country] + others[: cfg.max_datacenter_per_country]
        counters = {"residential": 0, "datacenter": 0, "unknown": 0}
        for node in chosen:
            link = f"sstp://vpn:vpn@{node['host']}:{node['port']}"
            if link in seen_links:
                continue
            seen_links.add(link)
            kind_key = node.get("residential") if node.get("residential") in counters else "unknown"
            counters[kind_key] += 1
            kind = {"residential": "住宅", "datacenter": "机房", "unknown": "未知"}[kind_key]
            grade = (node.get("quality") or {}).get("grade")
            grade_zh = {"clean": "干净", "medium": "中等", "high-risk": "高风险"}.get(grade, "")
            remark = f"{name}-{kind}-{counters[kind_key]:02d}" + (f"-{grade_zh}" if grade_zh else "")
            entry = edge_hosts[index % len(edge_hosts)]
            index += 1
            lines.append(f"{entry}#{sanitize_remark(remark)}${link}")
    return "\n".join(lines) + ("\n" if lines else "")


def atomic_write_text(path: str, text: str) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    temp_path = f"{path}.tmp-{os.getpid()}"
    with open(temp_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    os.replace(temp_path, path)


def write_outputs(
    data: dict[str, Any], cfg: Config, edge_hosts: list[str]
) -> tuple[str, str, str, str]:
    os.makedirs(cfg.public_dir, exist_ok=True)
    data_path = os.path.join(cfg.public_dir, "data.json")
    html_path = os.path.join(cfg.public_dir, "index.html")
    nodes_path = os.path.join(cfg.public_dir, "nodes.txt")

    atomic_write_text(data_path, json.dumps(data, ensure_ascii=False, separators=(",", ":")))

    if os.path.exists(cfg.template_html):
        with open(cfg.template_html, "r", encoding="utf-8") as handle:
            html = handle.read()
    else:
        html = (
            "<!doctype html><html><head><meta charset='utf-8'><title>VPN Gate SSTP</title></head>"
            "<body><h1>VPN Gate SSTP 节点</h1><pre id='out'>加载中…</pre></body>"
            "<script>fetch('data.json').then(r=>r.json())"
            ".then(d=>out.textContent=JSON.stringify(d.stats,null,2))"
            ".catch(e=>out.textContent='加载失败: '+e)</script></html>"
        )
    atomic_write_text(html_path, html)
    nodes_text = build_nodes_text(data, edge_hosts, cfg)
    atomic_write_text(nodes_path, nodes_text)
    write_warp_endpoints(cfg.public_dir)
    return data_path, html_path, nodes_path, nodes_text


def write_warp_endpoints(public_dir: str) -> None:
    """生成 public/warp-endpoints.json（WarpOS 端点表，定时生效）。

    无状态确定性生成：以仓库根 warp-endpoints.json 为 base，按隔日
    epoch 种子轮换（scripts/update_warp_endpoints.py 的
    emit_public_table），纯本地计算、不探测不发包。挂在既有 6 小时
    定时流水线内随 Pages 一起发布，内容隔日才变化。任何失败只记
    警告，绝不阻断 data.json/index.html/nodes.txt 与 Pages 部署；
    仓库根静态表保留作 jsDelivr/raw 兜底。
    """
    try:
        import importlib.util

        script = os.path.join(
            REPO_DIR, "scripts", "update_warp_endpoints.py"
        )
        spec = importlib.util.spec_from_file_location(
            "update_warp_endpoints", script
        )
        if spec is None or spec.loader is None:
            raise RuntimeError(f"无法加载 {script}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        summary = module.emit_public_table(
            os.path.join(REPO_DIR, "warp-endpoints.json"),
            os.path.join(public_dir, "warp-endpoints.json"),
            datetime.now(timezone.utc).date(),
        )
        log(
            "WARP ENDPOINTS",
            f"生成 public/warp-endpoints.json：version "
            f"{summary['version']}，共 {summary['size']} 条"
            f"（base {summary['base_size']} + 轮换 "
            f"{summary['rotation_size']}，epoch {summary['epoch']}）",
        )
    except Exception as exc:  # noqa: BLE001 - 端点表失败不阻断发布
        log("WARP ENDPOINTS", f"[警告] 端点表生成失败（不阻断发布）: {exc}")


def write_step_summary(data: dict[str, Any], nodes_count: int, cfg: Config) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_path:
        return
    stats = data["stats"]
    rows = [
        "| 指标 | 数值 |\n| :--- | ---: |\n",
        f"| 原始节点 | {stats['raw_nodes']} |\n",
        f"| SSTP 候选 | {stats['sstp_nodes']} |\n",
        f"| 已检测 | {stats['checked']} |\n",
        f"| 可用 | {stats['success']} |\n",
        f"| 失败 | {stats['failed']}（Worker 异常 {stats['worker_errors']}）|\n",
        f"| 国家/地区 | {stats['countries']} |\n",
        f"| 住宅 / 机房 / 未知 | {stats['residential_est']} / {stats['datacenter_est']} / {stats['unknown_est']} |\n",
        f"| 发布节点行数 | {nodes_count} |\n",
        f"| 用时 | {data['duration_s']}s |\n",
        f"| 数据源 | {data['source']} |\n",
    ]
    top = sorted(data["countries"].values(), key=lambda g: -g["count"])[:5]
    if top:
        rows.append("\n**节点最多的 5 个国家/地区**\n\n| 国家/地区 | 数量 | 住宅 |\n| :--- | ---: | ---: |\n")
        for group in top:
            rows.append(f"| {group['name']}（{group['code']}）| {group['count']} | {group['residential']} |\n")
    by_country = stats.get("by_country") or {}
    if by_country:
        rows.append("\n**各国家 原始 → 候选 → 验证成功**\n\n| 国家 | 原始 | 候选 | 成功 |\n| :--- | ---: | ---: | ---: |\n")
        for cc in sorted(by_country, key=lambda c: (c != "US", -by_country[c]["candidate"])):
            entry = by_country[cc]
            rows.append(f"| {cc} | {entry['raw']} | {entry['candidate']} | {entry['verified']} |\n")
    rows.append(f"\n订阅地址：`{cfg.nodes_url}`\n")
    with open(summary_path, "a", encoding="utf-8") as handle:
        handle.write("".join(rows))


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main() -> None:
    started = time.time()
    try:
        cfg = Config.load()
    except ConfigError as exc:
        die("配置", str(exc))

    session = make_session(pool_size=cfg.concurrency)
    log("CONFIG", f"检测地址: {cfg.worker_base.rsplit('?', 1)[0]}?sstp=***")
    log("CONFIG", f"并发 {cfg.concurrency}, 单节点超时 {cfg.check_timeout}s, 整体截止 {cfg.deadline_s}s")

    rows, source = fetch_vpngate(cfg, session)
    raw_count = len(rows)
    if raw_count == 0:
        die("VPN GATE", "VPN Gate 返回 0 个原始节点，拒绝生成空结果")

    sstp_nodes = to_sstp_nodes(rows)
    sstp_count = len(sstp_nodes)
    if sstp_count == 0:
        die("VPN GATE", f"从 {raw_count} 个原始节点中没有解析出任何 SSTP(TCP) 节点")

    retained = load_retained(cfg.retained_file, datetime.now(timezone.utc)) if cfg.retained_file else []
    if retained:
        log("VPN GATE", f"历史保留 {len(retained)} 个（7 天内验证成功，本轮重测）")
    deduped = dedupe_nodes([*sstp_nodes, *retained])
    unique_nodes = select_candidates(
        deduped, cfg.max_check_nodes, cfg.candidate_per_country, cfg.candidate_us_cap
    )
    raw_by_country: dict[str, int] = {}
    for row in rows:
        cc = str(row.get("country_short") or "").strip().upper() or "??"
        raw_by_country[cc] = raw_by_country.get(cc, 0) + 1
    candidate_by_country = country_counts(unique_nodes)
    log("VPN GATE", f"原始节点 {raw_count}, SSTP {sstp_count}, 去重后 {len(deduped)}, 候选 {len(unique_nodes)}")
    for cc in sorted(candidate_by_country, key=lambda c: (c != "US", -candidate_by_country[c])):
        log("VPN GATE", f"  {cc}: 原始 {raw_by_country.get(cc, 0)} → 候选 {candidate_by_country[cc]}")
    log("CLOUDFLARE WORKER", f"提交检测: {len(unique_nodes)}")

    check_started = time.time()
    results, timed_out = check_all(unique_nodes, session, cfg)
    elapsed = time.time() - check_started

    success = [r for r in results if r.get("success")]
    failed = [r for r in results if not r.get("success")]
    worker_errors = [r for r in failed if r.get("worker_error")]

    log("CLOUDFLARE WORKER", f"成功 {len(success)}, 失败 {len(failed)}（Worker 异常 {len(worker_errors)}）, 用时 {elapsed:.1f}s")

    if unique_nodes and not success and len(worker_errors) == len(unique_nodes):
        die("CLOUDFLARE WORKER", "检测 Worker 全部请求异常，本次不发布（保留上一次产物）")

    if unique_nodes and not success:
        die("RESULT", "所有节点检测失败，本次不发布（保留上一次产物）")

    ratio = len(success) / len(unique_nodes) if unique_nodes else 0.0
    if cfg.min_success_ratio > 0 and ratio < cfg.min_success_ratio:
        die(
            "RESULT",
            f"成功率 {ratio:.1%} 低于阈值 {cfg.min_success_ratio:.1%}，"
            "本次不发布（保留上一次产物）；确认无误可调低 MIN_SUCCESS_RATIO",
        )

    if cfg.retained_file:
        try:
            save_retained(cfg.retained_file, retained, results, datetime.now(timezone.utc))
        except Exception as exc:  # noqa: BLE001 - 保留失败不阻断发布
            log("VPN GATE", f"历史保留保存失败（不阻断发布）: {exc}")
    attach_quality(results, cfg, session)

    worker_host = urlsplit(cfg.worker_base).netloc or "unknown"
    data = build_outputs(
        results=results,
        raw_count=raw_count,
        sstp_count=sstp_count,
        source=source,
        worker_host=worker_host,
        duration_s=time.time() - started,
        timed_out=timed_out,
        raw_by_country=raw_by_country,
        candidate_by_country=candidate_by_country,
    )

    edge_hosts = get_combined_edge_hosts(cfg, session)
    data_path, html_path, nodes_path, nodes_text = write_outputs(data, cfg, edge_hosts)
    nodes_count = len([line for line in nodes_text.splitlines() if line.strip()])
    log("RESULT", f"可用节点 {data['stats']['success']}, 国家/地区 {data['stats']['countries']}, nodes.txt {nodes_count} 行")
    log("WEBSITE", f"生成 {os.path.relpath(data_path, REPO_DIR)}")
    log("WEBSITE", f"生成 {os.path.relpath(html_path, REPO_DIR)}")
    log("WEBSITE", f"生成 {os.path.relpath(nodes_path, REPO_DIR)}")
    log("USAGE", f"把 {cfg.nodes_url} 填入 edgetunnel 后台「自定义优选 IP」")
    write_step_summary(data, nodes_count, cfg)
    log("WEBSITE", "完成（GitHub Pages 部署由 workflow 执行）")


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except KeyboardInterrupt:
        die("INTERRUPT", "已被中断")
    except Exception as exc:  # noqa: BLE001
        die("FATAL", f"程序异常: {type(exc).__name__}: {exc}")
