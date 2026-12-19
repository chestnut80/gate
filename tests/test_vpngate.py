import base64

import pytest

import vpngate
from vpngate import ConfigError, Node


def b64(text: str) -> str:
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def make_config(**overrides):
    values = dict(
        vpngate_api="http://example.invalid/api",
        vpngate_mirror="https://example.invalid/mirror.json",
        worker_base="https://worker.example.com/check?sstp=vpn:vpn@",
        concurrency=4,
        check_timeout=5.0,
        deadline_s=60.0,
        http_timeout=5.0,
        max_check_nodes=0,
        public_dir="/tmp/public",
        template_html="/tmp/index.html",
        edge_hosts=("a.example.com:443", "b.example.com:443"),
        optimal_api="",
        nodes_url="https://owner.github.io/repo/nodes.txt",
        min_success_ratio=0.0,
        max_residential_per_country=20,
        max_datacenter_per_country=10,
    )
    values.update(overrides)
    return vpngate.Config(**values)


# ---------------------------------------------------------------------------
# 配置归一化
# ---------------------------------------------------------------------------
def test_normalize_worker_full_url_kept():
    url = "https://abc.workers.dev/check?sstp=vpn:vpn@"
    assert vpngate.normalize_worker_base(url) == url


def test_normalize_worker_bare_host():
    assert (
        vpngate.normalize_worker_base("abc.workers.dev")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_missing_query():
    assert (
        vpngate.normalize_worker_base("https://abc.workers.dev/check")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_incomplete_sstp_value():
    result = vpngate.normalize_worker_base("https://abc.workers.dev/check?sstp=")
    assert result.endswith("sstp=vpn:vpn@")


def test_normalize_worker_placeholder_raises():
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("https://你的域名/check?sstp=vpn:vpn@")
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("https://YOUR_GITHUB_USERNAME.github.io")


def test_normalize_worker_query_without_path():
    assert (
        vpngate.normalize_worker_base("https://abc.workers.dev?sstp=vpn:vpn@")
        == "https://abc.workers.dev/check?sstp=vpn:vpn@"
    )


def test_normalize_worker_empty_raises():
    with pytest.raises(ConfigError):
        vpngate.normalize_worker_base("")


# ---------------------------------------------------------------------------
# 端点归一化（含 IPv6）
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("1.2.3.4:443", "1.2.3.4:443"),
        ("example.com", "example.com:443"),
        ("example.com:8443", "example.com:8443"),
        ("2001:db8::1", "[2001:db8::1]:443"),
        ("[2001:db8::1]:8443", "[2001:db8::1]:8443"),
        ("1.2.3.4:443#备注", "1.2.3.4:443"),
        ("1.2.3.4:99999", None),
        ("", None),
        ("bad host", None),
    ],
)
def test_normalize_endpoint(raw, expected):
    assert vpngate.normalize_endpoint(raw) == expected


def test_parse_edge_hosts_dedupes_and_skips_invalid():
    result = vpngate.parse_edge_hosts("a.com:443, a.com:443, b.com:8443, bad host")
    assert result == ["a.com:443", "b.com:8443"]


# ---------------------------------------------------------------------------
# CSV / 镜像解析
# ---------------------------------------------------------------------------
HEADER = (
    "#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,"
    "TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64"
)


def test_parse_csv_reads_header_and_skips_star_rows():
    tcp_config = b64("proto tcp\nremote 219.100.37.153 443\n")
    udp_config = b64("proto udp\nremote 219.100.37.154 1194\n")
    text = "\n".join(
        [
            "*",
            HEADER,
            f"public-vpn-153,219.100.37.153,123456,45,1000000,Japan,JP,10,100,100,100,2weeks,op,,{tcp_config}",
            "*",
            f"public-vpn-154,219.100.37.154,999,80,1000000,Japan,JP,1,1,1,1,2weeks,op,,{udp_config}",
            "#",
        ]
    )
    rows = vpngate.parse_csv(text)
    assert len(rows) == 2
    assert rows[0]["host"] == "public-vpn-153"
    assert rows[0]["country_short"] == "JP"
    assert rows[0]["ping"] == 45

    nodes = vpngate.to_sstp_nodes(rows)
    assert len(nodes) == 1
    assert nodes[0].host == "public-vpn-153.opengw.net"
    assert nodes[0].port == 443


def test_to_sstp_nodes_keeps_full_domain_and_skips_missing_proto():
    rows = [
        {
            "host": "public-vpn-9.vpngate.net",
            "ip": "1.1.1.1",
            "country_long": "Japan",
            "country_short": "JP",
            "config_b64": b64("remote 1.1.1.1 443\n"),
        },
        {
            "host": "public-vpn-10",
            "ip": "1.1.1.2",
            "country_long": "Japan",
            "country_short": "JP",
            "config_b64": b64("proto tcp\nremote 1.1.1.2 443\n"),
        },
    ]
    nodes = vpngate.to_sstp_nodes(rows)
    assert len(nodes) == 1
    assert nodes[0].host == "public-vpn-10.opengw.net"


def test_parse_mirror_json_reads_servers():
    data = [
        {
            "servers": [
                {
                    "hostname": "public-vpn-1",
                    "ip": "1.1.1.1",
                    "countrylong": "Japan",
                    "countryshort": "JP",
                    "ping": "12",
                    "score": "999",
                    "openvpn_configdata_base64": b64("proto tcp\nremote 1.1.1.1 443\n"),
                }
            ]
        },
        1700000000000,
    ]
    rows = vpngate.parse_mirror_json(data)
    assert len(rows) == 1
    assert rows[0]["ping"] == 12
    assert vpngate.to_sstp_nodes(rows)[0].port == 443


# ---------------------------------------------------------------------------
# 去重 / 排序 / 分类
# ---------------------------------------------------------------------------
def test_dedupe_and_prioritize():
    nodes = [
        Node("b.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=100, score=1),
        Node("a.opengw.net", 443, "1.1.1.1", "Japan", "JP", ping=None, score=5),
        Node("b.opengw.net", 443, "1.1.1.2", "Japan", "JP", ping=100, score=1),
        Node("c.opengw.net", 443, "1.1.1.3", "Japan", "JP", ping=20, score=3),
    ]
    unique = vpngate.dedupe_nodes(nodes)
    assert len(unique) == 3
    ordered = vpngate.prioritize(unique)
    assert [n.host for n in ordered] == ["c.opengw.net", "b.opengw.net", "a.opengw.net"]


def test_classify_prefers_worker_flag():
    assert vpngate.classify_network("GOOGLE LLC", False) == "residential"
    assert vpngate.classify_network("NTT EAST", True) == "datacenter"
    assert vpngate.classify_network("", None) == "unknown"


def test_classify_falls_back_to_org_keywords():
    assert vpngate.classify_network("Google LLC", None) == "datacenter"
    assert vpngate.classify_network("NTT EAST", None) == "residential"
    assert vpngate.classify_network(None, None) == "unknown"


# ---------------------------------------------------------------------------
# 产物
# ---------------------------------------------------------------------------
def sample_data():
    return {
        "countries": {
            "JP": {
                "code": "JP",
                "name": "日本",
                "count": 3,
                "residential": 2,
                "datacenter": 1,
                "unknown": 0,
                "nodes": [
                    {"host": "a.opengw.net", "port": 443, "residential": "residential", "latency_ms": 30},
                    {"host": "b.opengw.net", "port": 443, "residential": "residential", "latency_ms": 50},
                    {"host": "c.opengw.net", "port": 443, "residential": "datacenter", "latency_ms": 10},
                ],
            }
        }
    }


def test_build_nodes_text_caps_and_formats():
    cfg = make_config(max_residential_per_country=1, max_datacenter_per_country=1)
    text = vpngate.build_nodes_text(sample_data(), ["a.example.com:443"], cfg)
    lines = text.strip().splitlines()
    assert len(lines) == 2
    assert lines[0].startswith("a.example.com:443#日本-住宅-01$sstp://vpn:vpn@a.opengw.net:443")
    assert lines[1].startswith("a.example.com:443#日本-机房-01$sstp://vpn:vpn@c.opengw.net:443")


def test_build_nodes_text_sanitizes_remark_and_dedupes_links():
    data = {"countries": {"XX": {"code": "XX", "name": "Bad#Name$X", "nodes": [
        {"host": "a.opengw.net", "port": 443, "residential": "unknown", "latency_ms": 5},
        {"host": "a.opengw.net", "port": 443, "residential": "unknown", "latency_ms": 5},
    ]}}}
    cfg = make_config()
    text = vpngate.build_nodes_text(data, ["edge.example.com:443"], cfg)
    lines = text.strip().splitlines()
    assert len(lines) == 1
    assert "#" in lines[0]
    remark = lines[0].split("#", 1)[1].split("$", 1)[0]
    assert "#" not in remark and "$" not in remark


def test_build_nodes_text_requires_edge_pool():
    with pytest.raises(ConfigError):
        vpngate.build_nodes_text(sample_data(), [], make_config())


def test_build_outputs_stats_and_country_grouping():
    results = [
        {"host": "a.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "residential", "latency_ms": 40, "worker_error": False},
        {"host": "b.opengw.net", "port": 443, "success": True, "country": "Japan", "country_code": "JP",
         "residential": "datacenter", "latency_ms": 10, "worker_error": False},
        {"host": "c.opengw.net", "port": 443, "success": False, "country": "Japan", "country_code": "JP",
         "residential": "unknown", "latency_ms": None, "worker_error": True},
    ]
    data = vpngate.build_outputs(
        results=results,
        raw_count=10,
        sstp_count=8,
        source="vpngate.net/api/iphone",
        worker_host="worker.example.com",
        duration_s=12.34,
        timed_out=0,
    )
    assert data["schema_version"] == vpngate.SCHEMA_VERSION
    assert data["stats"]["success"] == 2
    assert data["stats"]["failed"] == 1
    assert data["stats"]["worker_errors"] == 1
    assert data["stats"]["countries"] == 1
    group = data["countries"]["JP"]
    assert group["count"] == 2
    assert group["residential"] == 1
    assert group["datacenter"] == 1
    assert group["nodes"][0]["host"] == "a.opengw.net"
    assert "available" not in data


def test_atomic_write_text(tmp_path):
    target = tmp_path / "out" / "nodes.txt"
    vpngate.atomic_write_text(str(target), "line1\nline2\n")
    assert target.read_text(encoding="utf-8") == "line1\nline2\n"
    assert list(target.parent.glob("*.tmp-*")) == []


# --- 纯净度评分（assess_quality / fetch_quality / 排序） ---

def test_assess_quality_residential_clean():
    q = vpngate.assess_quality(
        {"status": "success", "proxy": False, "hosting": False, "mobile": False,
         "isp": "SoftBank Corp.", "org": "SoftBank", "as": "AS17676 SoftBank"}
    )
    assert q["clean"] >= 90 and q["grade"] == "clean"


def test_assess_quality_proxy_hosting_high_risk():
    q = vpngate.assess_quality(
        {"status": "success", "proxy": True, "hosting": True, "mobile": False,
         "isp": "Example Hosting", "org": "Example VPN", "as": "AS12345 Example"}
    )
    # 45 + 25 + 15 = 85 risk
    assert q["risk"] == 85 and q["clean"] == 15 and q["grade"] == "high-risk"


def test_assess_quality_mobile_bonus_and_cap():
    q = vpngate.assess_quality(
        {"status": "success", "proxy": False, "hosting": False, "mobile": True,
         "isp": "Docomo", "org": "Docomo", "as": "AS9605 Docomo"}
    )
    assert q["risk"] == 0 and q["clean"] == 100
    q2 = vpngate.assess_quality(
        {"status": "success", "proxy": False, "hosting": False, "mobile": False,
         "isp": "Business Cloud", "org": "Business Cloud", "as": "AS1 Business"}
    )
    assert q2["risk"] == 10  # 非代理非机房封顶


def test_assess_quality_unknown():
    assert vpngate.assess_quality(None) is None
    assert vpngate.assess_quality({"status": "fail"}) is None


class _FakeResponse:
    status_code = 200

    def __init__(self, payload):
        self._payload = payload

    def json(self):
        return self._payload


class _FakeSession:
    def __init__(self, payload=None, fail=False):
        self.payload = payload or []
        self.fail = fail
        self.calls = []

    def post(self, url, json=None, timeout=None):
        self.calls.append(json)
        if self.fail:
            raise RuntimeError("boom")
        return _FakeResponse(self.payload)


def test_fetch_quality_batches_and_degrades():
    payload = [{"status": "success", "query": "1.2.3.4", "proxy": False,
                "hosting": False, "mobile": False, "isp": "ISP", "org": "", "as": ""}]
    session = _FakeSession(payload)
    out = vpngate.fetch_quality(["1.2.3.4", "5.6.7.8", "1.2.3.4"], session)
    assert out["1.2.3.4"]["grade"] == "clean"
    assert out["5.6.7.8"] is None
    assert len(session.calls) == 1 and len(session.calls[0]) == 2  # 去重后单批
    out2 = vpngate.fetch_quality(["9.9.9.9"], _FakeSession(fail=True))
    assert out2["9.9.9.9"] is None  # 失败降级未知，不抛错


def test_node_sort_key_clean_first():
    dirty = {"residential": "residential", "latency_ms": 10,
             "quality": {"clean": 20, "grade": "high-risk"}}
    clean = {"residential": "residential", "latency_ms": 900,
             "quality": {"clean": 95, "grade": "clean"}}
    unknown = {"residential": "residential", "latency_ms": 100, "quality": None}
    ordered = sorted([dirty, unknown, clean], key=vpngate.node_sort_key)
    assert ordered == [clean, unknown, dirty]


# --- 节点获取优化：滚动池选择 / 国家配额 / 历史保留 ---

def _rolling_server(cc, host, days_ago=0, probe_hours=None, present=False):
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    server = {
        "hostname": host, "ip": "1.2.3.4", "country_code": cc,
        "country_name": cc, "score": 1,
        "last_seen_at": (now - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "present_in_latest_source": present,
        "config": {"path": f"pool/configs/{host}.json"},
        "vpn_probe": {},
    }
    if probe_hours is not None:
        server["vpn_probe"] = {
            "last_success_at": (now - timedelta(hours=probe_hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
        }
    return server


def test_select_rolling_candidates_caps_and_expiry():
    from datetime import datetime, timezone
    servers = [_rolling_server("JP", f"jp{i}") for i in range(60)]
    servers += [_rolling_server("US", f"us{i}") for i in range(100)]
    servers += [_rolling_server("US", "us-old", days_ago=9)]
    out = vpngate.select_rolling_candidates(servers, set(), datetime.now(timezone.utc))
    assert sum(1 for s in out if s["country_code"] == "JP") == 40
    assert sum(1 for s in out if s["country_code"] == "US") == 80
    assert all(s["hostname"] != "us-old" for s in out)


def test_select_rolling_candidates_skips_existing_and_prefers_verified():
    from datetime import datetime, timezone
    servers = [_rolling_server("US", "us-a"), _rolling_server("US", "us-b", probe_hours=1)]
    out = vpngate.select_rolling_candidates(servers, {"us-a|1.2.3.4"}, datetime.now(timezone.utc))
    assert [s["hostname"] for s in out] == ["us-b"]


def test_select_candidates_country_quota_scarce_first():
    nodes = [Node(f"jp{i}.opengw.net", 443, "1.1.1.1", "Japan", "JP", ping=i) for i in range(200)]
    nodes += [Node(f"us{i}.opengw.net", 443, "2.2.2.2", "United States", "US", ping=500) for i in range(5)]
    selected = vpngate.select_candidates(nodes, max_total=10, per_country_cap=60, us_cap=120)
    assert sum(1 for n in selected if n.country_code == "US") == 5  # 稀缺全保留
    assert len(selected) == 10
    uncapped = vpngate.select_candidates(nodes, max_total=0, per_country_cap=60, us_cap=120)
    assert sum(1 for n in uncapped if n.country_code == "JP") == 60
    assert sum(1 for n in uncapped if n.country_code == "US") == 5


def test_retained_roundtrip_and_expiry(tmp_path):
    import json
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    path = str(tmp_path / "retained.json")
    results = [{"host": "us1.opengw.net", "port": 443, "ip": "2.2.2.2",
                "country": "United States", "country_code": "US", "success": True}]
    vpngate.save_retained(path, [], results, now)
    loaded = vpngate.load_retained(path, now)
    assert len(loaded) == 1 and loaded[0].source == "history"
    assert vpngate.load_retained(path, now + timedelta(days=8)) == []
    # 本轮失败但未过期：保留待重测
    vpngate.save_retained(path, loaded, [{**results[0], "success": False}], now)
    assert len(vpngate.load_retained(path, now)) == 1
    assert json.loads(open(path).read())["nodes"][0]["country_code"] == "US"


def test_build_outputs_by_country_stats():
    results = [{"host": "a.opengw.net", "port": 443, "success": True, "country": "United States",
                "country_code": "US", "residential": "residential", "latency_ms": 40,
                "worker_error": False, "source": "mirror", "quality": None}]
    data = vpngate.build_outputs(results, 100, 80, "official+mirror", "w.example.com", 1.0, 0,
                                 raw_by_country={"US": 162, "JP": 46},
                                 candidate_by_country={"US": 80, "JP": 40})
    assert data["stats"]["by_country"]["US"] == {"raw": 162, "candidate": 80, "verified": 1}
    assert data["stats"]["by_source"] == {"mirror": 1}

def test_retryable_and_429_circuit():
    assert vpngate._is_retryable_failure({"success": False, "error": "timeout"})
    assert not vpngate._is_retryable_failure({"success": False, "error": "HTTP 404"})
    assert not vpngate._is_retryable_failure({"success": False, "rate_limited": True, "error": "HTTP 429"})
