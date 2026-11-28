#!/usr/bin/env python3
"""Создаёт шаблон ProxyForLCA в Zabbix 7.0 через API."""

import json
import urllib.request
import urllib.error

ZABBIX_URL = "http://localhost/zabbix/api_jsonrpc.php"
ZABBIX_USER = "Admin"
ZABBIX_PASSWORD = "zabbix"


def api_call(method, params, auth_token=None):
    payload = {
        "jsonrpc": "2.0",
        "method": method,
        "params": params,
        "id": 1,
    }
    if auth_token:
        payload["auth"] = auth_token

    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        ZABBIX_URL,
        data=data,
        headers={"Content-Type": "application/json-rpc"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            result = json.loads(resp.read())
            if "error" in result:
                print(f"  ✗ API error: {result['error']['message']}")
                return None
            return result.get("result")
    except urllib.error.URLError as e:
        print(f"  ✗ Connection error: {e.reason}")
        return None


def login():
    print("🔐 Logging in...")
    result = api_call("user.login", {"username": ZABBIX_USER, "password": ZABBIX_PASSWORD})
    if result:
        print(f"✅ Logged in as {ZABBIX_USER}")
        return result
    print("❌ Login failed. Check credentials.")
    return None


def main():
    # Login
    auth = login()
    if not auth:
        return

    # 1. Create group
    print("\n📁 Creating group...")
    groups = api_call("hostgroup.get", {"filter": {"name": "Proxy Services"}}, auth)
    if not groups:
        result = api_call("hostgroup.create", {"name": "Proxy Services"}, auth)
        print(f"✅ Created group")
    else:
        group_id = groups[0]["groupid"]
        print(f"✅ Group exists: {group_id}")

    # 2. Create template
    print("\n📦 Creating template...")
    templates = api_call("template.get", {
        "filter": {"name": "Proxy for Low-connectivity areas"},
        "output": ["templateid"],
    }, auth)

    template_id = None
    if templates:
        template_id = templates[0]["templateid"]
        print(f"✅ Template already exists: {template_id}")
    else:
        result = api_call("template.create", {
            "host": "ProxyForLCA",
            "name": "Proxy for Low-connectivity areas",
            "groups": [{"groupid": group_id}],
        }, auth)
        if result:
            template_id = result
            print(f"✅ Created template: {template_id}")
        else:
            return

    # 3. Create items
    print("\n📊 Creating items...")
    items_config = [
        {
            "name": "API Health Status",
            "key_": "proxy.api.health",
            "url": "http://localhost:9000/api/health",
            "jsonpath": "$..status",
            "valuemap": "proxy_api_status",
        },
        {
            "name": "API Response Time",
            "key_": "proxy.api.response_time",
            "url": "http://localhost:9000/api/health",
            "jsonpath": "$..uptime_seconds",
            "units": "ms",
        },
        {
            "name": "Proxy Pool Size",
            "key_": "proxy.pool.size",
            "url": "http://localhost:9000/api/stats",
            "jsonpath": "$..pool_size",
        },
        {
            "name": "Proxy Avg Latency",
            "key_": "proxy.pool.avg_latency",
            "url": "http://localhost:9000/api/stats",
            "jsonpath": "$..avg_latency_ms",
            "units": "ms",
        },
        {
            "name": "Proxy Best Latency",
            "key_": "proxy.pool.best_latency",
            "url": "http://localhost:9000/api/stats",
            "jsonpath": "$..best_latency_ms",
            "units": "ms",
        },
        {
            "name": "Squid Running",
            "key_": "proxy.squid.running",
            "url": "http://localhost:9000/api/stats",
            "jsonpath": "$..squid_running",
            "valuemap": "proxy_squid_status",
        },
        {
            "name": "Last Sync Timestamp",
            "key_": "proxy.sync.last_timestamp",
            "url": "http://localhost:9000/api/stats",
            "jsonpath": "$.last_sync",
            "history": "30d",
        },
        {
            "name": "Container Uptime",
            "key_": "proxy.uptime",
            "url": "http://localhost:9000/api/health",
            "jsonpath": "$..uptime_seconds",
            "units": "s",
            "history": "30d",
        },
    ]

    for item_cfg in items_config:
        existing = api_call("item.get", {
            "filter": {"key_": item_cfg["key_"]},
            "output": ["itemid"],
        }, auth)
        if existing:
            print(f"  ⏭  Exists: {item_cfg['name']}")
            continue

        item_params = {
            "hostid": template_id,
            "name": item_cfg["name"],
            "key_": item_cfg["key_"],
            "type": 18,  # HTTP_AGENT
            "url": item_cfg["url"],
            "request_method": 0,  # GET
            "timeout": "5s",
            "fields": [{"key": "jsonpath", "value": item_cfg["jsonpath"]}],
        }
        if "units" in item_cfg:
            item_params["units"] = item_cfg["units"]
        if "history" in item_cfg:
            item_params["history"] = item_cfg["history"]
        if "valuemap" in item_cfg:
            item_params["valuemaps"] = [{"valuemap": item_cfg["valuemap"]}]

        result = api_call("item.create", item_params, auth)
        if result:
            print(f"  ✅ Created: {item_cfg['name']}")

    # 4. Create value maps
    print("\n🗺  Creating value maps...")
    value_maps = {
        "proxy_api_status": [("ok", "1")],
        "proxy_squid_status": [("0", "0"), ("1", "1")],
    }
    for name, mappings in value_maps.items():
        existing = api_call("valuemap.get", {
            "filter": {"name": name},
            "output": ["valuemapid"],
        }, auth)
        if existing:
            print(f"  ⏭  Exists: {name}")
            continue
        api_call("valuemap.create", {
            "name": name,
            "mappings": [
                {"value": v, "newvalue": n} for v, n in mappings
            ],
        }, auth)
        print(f"  ✅ Created: {name}")

    # 5. Create triggers
    print("\n🚨 Creating triggers...")
    triggers = [
        {
            "name": "API недоступен",
            "expression": f"{{ProxyForLCA:proxy.api.health.last()}}<>1",
            "severity": 4,  # DISASTER
        },
        {
            "name": "Пул прокси пуст",
            "expression": f"{{ProxyForLCA:proxy.pool.size.last()}}=0",
            "severity": 3,  # HIGH
        },
        {
            "name": "Мало прокси в пуле",
            "expression": f"{{ProxyForLCA:proxy.pool.size.last()}}<5",
            "severity": 1,  # WARNING
        },
        {
            "name": "Высокая средняя задержка",
            "expression": f"{{ProxyForLCA:proxy.pool.avg_latency.last()}}>5000",
            "severity": 2,  # AVERAGE
        },
        {
            "name": "Squid остановлен",
            "expression": f"{{ProxyForLCA:proxy.squid.running.last()}}=0",
            "severity": 3,  # HIGH
        },
    ]

    for t in triggers:
        existing = api_call("trigger.get", {
            "filter": {"description": t["name"]},
            "output": ["triggerid"],
        }, auth)
        if existing:
            print(f"  ⏭  Exists: {t['name']}")
            continue
        api_call("trigger.create", {
            "description": t["name"],
            "expression": t["expression"],
            "priority": t["severity"],
        }, auth)
        print(f"  ✅ Created: {t['name']}")

    # 6. Create graphs
    print("\n📈 Creating graphs...")
    graphs = {
        "Pool Size & Latency": [
            {"host": "Proxy for Low-connectivity areas", "key_": "proxy.pool.size", "color": "A6C7FF"},
            {"host": "Proxy for Low-connectivity areas", "key_": "proxy.pool.avg_latency", "color": "FFA6A6"},
            {"host": "Proxy for Low-connectivity areas", "key_": "proxy.pool.best_latency", "color": "96D696"},
        ],
        "Squid Status": [
            {"host": "Proxy for Low-connectivity areas", "key_": "proxy.squid.running", "color": "96D696"},
        ],
    }

    for name, graph_items in graphs.items():
        existing = api_call("graph.get", {
            "filter": {"name": name},
            "output": ["graphid"],
        }, auth)
        if existing:
            print(f"  ⏭  Exists: {name}")
            continue

        api_call("graph.create", {
            "hostid": template_id,
            "name": name,
            "width": 900,
            "height": 250,
            "yaxismin": 0 if name == "Pool Size & Latency" else None,
            "graph_items": [
                {
                    "host": gi["host"],
                    "key_": gi["key_"],
                    "color": gi["color"],
                }
                for gi in graph_items
            ],
        }, auth)
        print(f"  ✅ Created: {name}")

    print("\n✅ Template 'Proxy for Low-connectivity areas' created successfully!")
    print(f"   Template ID: {template_id}")
    print(f"   Host: ProxyForLCA")
    print(f"   Items: {len(items_config)}")
    print(f"   Triggers: {len(triggers)}")
    print(f"   Graphs: {len(graphs)}")


if __name__ == "__main__":
    main()
