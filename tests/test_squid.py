"""Тесты для squid config generator."""

from app.squid import generate_squid_conf


def test_generate_squid_conf_contains_parents():
    pool = [
        {"ip": "1.2.3.4", "port": 8080, "protocol": "http"},
        {"ip": "5.6.7.8", "port": 3128, "protocol": "http"},
    ]
    conf = generate_squid_conf(pool, http_port=3128)
    assert "cache_peer 1.2.3.4 parent 8080" in conf
    assert "cache_peer 5.6.7.8 parent 3128" in conf
    assert "http_port 3128" in conf
    assert "CONNECT" in conf
    assert "never_direct allow all" in conf
    assert "always_direct allow all" not in conf
    assert "never_direct deny all" not in conf


def test_generate_squid_conf_empty_pool():
    conf = generate_squid_conf([])
    assert "WARNING: pool is empty" in conf
    assert "never_direct allow all" in conf
    assert "always_direct allow all" not in conf


def test_generate_squid_conf_skips_socks_and_marks_https():
    pool = [
        {"ip": "1.2.3.4", "port": 1080, "protocol": "socks5"},
        {"ip": "5.6.7.8", "port": 443, "protocol": "https"},
    ]
    conf = generate_squid_conf(pool, http_port=3128)
    assert "1.2.3.4" not in conf
    assert "cache_peer 5.6.7.8 parent 443 0" in conf
    assert " ssl" in conf.split("cache_peer 5.6.7.8", 1)[1].splitlines()[0]


def test_generate_squid_conf_custom_ports():
    pool = [{"ip": "1.2.3.4", "port": 8080, "protocol": "http"}]
    conf = generate_squid_conf(pool, http_port=9999)
    assert "http_port 9999" in conf
