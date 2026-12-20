#!/usr/bin/env python3
"""
v2ray-prober: server-side fetcher + prober for the
MinaProNetVPN Android client's "Free V2Ray Servers" screen.

Runs the same fetch + probe pipeline the app does on-device, but
parallelised with asyncio and unconstrained by Android's binder
pool, so the whole 5000+ candidate list completes in ~1-2 minutes
instead of tens of minutes.

Protocols: VMess, VLESS (TLS / Reality / WS / gRPC / XHTTP / HTTPUpgrade /
mKCP), Trojan, Shadowsocks (AEAD + 2022), Hysteria2, SOCKS and WireGuard —
every outbound protocol xray-core (V2Ray) speaks.  Sources may be plain
share-link lists, base64 subscriptions, HTML/markdown pages or Clash YAML.

Output: v2ray-verified.json — a flat JSON array of objects matching
the PublicServer schema in
app/src/main/java/vpn/minapronet/com/eg/model/PublicServer.kt.
The client fetches that JSON in a single HTTP GET and shows every
server immediately, with no on-device probing.

Usage (locally):
    pip install -r requirements.txt
    python probe.py --output v2ray-verified.json

Usage (CI): see probe-workflow.yml.example.

License: MIT (this file and the surrounding tools/ directory only).
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
import hashlib
import hmac
import io
import ipaddress
import json
import logging
import os
import random
import re
import shutil
import socket
import ssl
import struct
import sys
import tempfile
import time
import uuid as uuid_mod
from dataclasses import asdict, dataclass, field
from typing import Iterable, List, Optional, Set, Tuple
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse

import aiohttp

try:
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.serialization import Encoding
    _HAS_CRYPTO = True
except ImportError:  # pragma: no cover — required, but we want a useful error
    _HAS_CRYPTO = False

try:  # Clash / Clash-Meta YAML subscriptions
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

try:  # GeoIP country fallback
    import maxminddb
except ImportError:  # pragma: no cover
    maxminddb = None

try:  # QUIC handshake probe for Hysteria2
    from aioquic.asyncio import connect as quic_connect
    from aioquic.quic.configuration import QuicConfiguration
    _HAS_AIOQUIC = True
except ImportError:  # pragma: no cover
    _HAS_AIOQUIC = False

# ---------------------------------------------------------------------------
# Subscription sources — must stay in sync with API_SOURCES in
# PublicServersActivity.kt.  Every URL below was checked to return
# content; dead (404) sources were removed.  Protocol-split lists are
# included so every protocol gets its own steady supply of candidates.
# ---------------------------------------------------------------------------
API_SOURCES: List[str] = [
    # w1770946466/Auto_proxy
    "https://raw.githubusercontent.com/w1770946466/Auto_proxy/main/Long_term_subscription_num",
    "https://raw.githubusercontent.com/w1770946466/Auto_proxy/main/Long_term_subscription1",
    "https://raw.githubusercontent.com/w1770946466/Auto_proxy/main/Long_term_subscription2",
    "https://raw.githubusercontent.com/w1770946466/Auto_proxy/main/Long_term_subscription3",
    "https://raw.githubusercontent.com/w1770946466/Auto_proxy/main/Long_term_subscription4",
    "https://raw.githubusercontent.com/w1770946466/Auto_proxy/main/Long_term_subscription5",
    "https://raw.githubusercontent.com/w1770946466/Auto_proxy/main/Long_term_subscription6",
    "https://raw.githubusercontent.com/w1770946466/Auto_proxy/main/Long_term_subscription7",
    "https://raw.githubusercontent.com/w1770946466/Auto_proxy/main/Long_term_subscription_try",

    # peasoft/NoMoreWalls
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list_raw.txt",
    "https://cdn.jsdelivr.net/gh/peasoft/NoMoreWalls@master/list_raw.txt",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt",
    "https://cdn.jsdelivr.net/gh/peasoft/NoMoreWalls@master/list.txt",
    "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.yml",

    # roosterkid/openproxylist
    "https://cdn.jsdelivr.net/gh/roosterkid/openproxylist@main/V2RAY_RAW.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt",
    "https://cdn.jsdelivr.net/gh/roosterkid/openproxylist@main/SOCKS5_RAW.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/SOCKS5_RAW.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_BASE64.txt",

    # mahdibland/V2RayAggregator
    "https://cdn.jsdelivr.net/gh/mahdibland/V2RayAggregator@master/sub/sub_merge.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt",
    "https://cdn.jsdelivr.net/gh/mahdibland/V2RayAggregator@master/sub/sub_merge_base64.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge_base64.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/vmess.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/trojan.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/splitted/ss.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/Eternity.txt",
    "https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/EternityAir.txt",

    # mahdibland/ShadowsocksAggregator
    "https://cdn.jsdelivr.net/gh/mahdibland/ShadowsocksAggregator@master/Eternity",
    "https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/Eternity",
    "https://cdn.jsdelivr.net/gh/mahdibland/ShadowsocksAggregator@master/EternityAir",
    "https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/EternityAir",

    # ts-sf/fly
    "https://cdn.jsdelivr.net/gh/ts-sf/fly@master/v2",
    "https://raw.githubusercontent.com/ts-sf/fly/master/v2",

    # freefq/free
    "https://cdn.jsdelivr.net/gh/freefq/free@master/v2",
    "https://raw.githubusercontent.com/freefq/free/master/v2",

    # Pawdroid/Free-servers
    "https://cdn.jsdelivr.net/gh/Pawdroid/Free-servers@main/sub",
    "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub",

    # ermaozi/get_subscribe
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt",
    "https://cdn.jsdelivr.net/gh/ermaozi/get_subscribe@main/subscribe/v2ray.txt",
    "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/clash.yml",

    # ermaozi01/free_clash_vpn
    "https://raw.githubusercontent.com/ermaozi01/free_clash_vpn/main/subscribe/v2ray.txt",
    "https://cdn.jsdelivr.net/gh/ermaozi01/free_clash_vpn@main/subscribe/v2ray.txt",

    # wrfree/free
    "https://raw.githubusercontent.com/wrfree/free/main/v2",
    "https://cdn.jsdelivr.net/gh/wrfree/free@main/v2",

    # mheidari98/.proxy
    "https://raw.githubusercontent.com/mheidari98/.proxy/main/all",
    "https://cdn.jsdelivr.net/gh/mheidari98/.proxy@main/all",

    # Leon406/SubCrawler
    "https://raw.githubusercontent.com/Leon406/SubCrawler/master/sub/share/vless",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/master/sub/share/ss",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/master/sub/share/a11",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/master/sub/share/hysteria2",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/master/sub/share/tr",
    "https://raw.githubusercontent.com/Leon406/SubCrawler/master/sub/share/v2",

    # proxifly/free-proxy-list
    "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/protocols/socks5/data.txt",

    # SoliSpirit/v2ray-configs
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/all_configs.txt",
    "https://cdn.jsdelivr.net/gh/SoliSpirit/v2ray-configs@main/all_configs.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/vless.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/vmess.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/trojan.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/Protocols/ss.txt",

    # Surfboardv2ray/v2ray-worker-sub
    "https://raw.githubusercontent.com/Surfboardv2ray/v2ray-worker-sub/master/Eternity.txt",
    "https://cdn.jsdelivr.net/gh/Surfboardv2ray/v2ray-worker-sub@master/Eternity.txt",

    # kaoxindalao/v2raycheshi
    "https://raw.githubusercontent.com/kaoxindalao/v2raycheshi/main/v2raycheshi",
    "https://cdn.jsdelivr.net/gh/kaoxindalao/v2raycheshi@main/v2raycheshi",

    # misaka-blog/chromego_merge
    "https://raw.githubusercontent.com/misaka-blog/chromego_merge/main/sub/merged_proxies_new.yaml",
    "https://cdn.jsdelivr.net/gh/misaka-blog/chromego_merge@main/sub/merged_proxies_new.yaml",

    # ZywChannel/free
    "https://raw.githubusercontent.com/ZywChannel/free/main/sub",
    "https://cdn.jsdelivr.net/gh/ZywChannel/free@main/sub",

    # codingbox/Free-Node-Merge
    "https://raw.githubusercontent.com/codingbox/Free-Node-Merge/main/node.txt",
    "https://cdn.jsdelivr.net/gh/codingbox/Free-Node-Merge@main/node.txt",

    # awesome-vpn/awesome-vpn
    "https://raw.githubusercontent.com/awesome-vpn/awesome-vpn/master/all",
    "https://cdn.jsdelivr.net/gh/awesome-vpn/awesome-vpn@master/all",

    # imohammadkhalili/V2RAY
    "https://raw.githubusercontent.com/imohammadkhalili/V2RAY/main/Mkhalili",
    "https://cdn.jsdelivr.net/gh/imohammadkhalili/V2RAY@main/Mkhalili",

    # resasanian/Mirza
    "https://raw.githubusercontent.com/resasanian/Mirza/main/best.txt",
    "https://cdn.jsdelivr.net/gh/resasanian/Mirza@main/best.txt",
    "https://raw.githubusercontent.com/resasanian/Mirza/main/sub",
    "https://cdn.jsdelivr.net/gh/resasanian/Mirza@main/sub",

    # barry-far/V2ray-Config
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Sub1.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vmess.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-Config/main/Splitted-By-Protocol/ss.txt",

    # MhdiTaheri/V2rayCollector
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/mix",
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/vless",
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/vmess",
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/trojan",
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector/main/sub/ss",

    # MhdiTaheri/V2rayCollector_Py
    "https://raw.githubusercontent.com/MhdiTaheri/V2rayCollector_Py/main/sub/Mix/mix.txt",

    # Mahdi0024/ProxyCollector
    "https://raw.githubusercontent.com/Mahdi0024/ProxyCollector/master/sub/proxies.txt",

    # 10ium/V2ray-Config
    "https://raw.githubusercontent.com/10ium/V2ray-Config/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/10ium/V2ray-Config/main/Splitted-By-Protocol/vmess.txt",
    "https://raw.githubusercontent.com/10ium/V2ray-Config/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/10ium/V2ray-Config/main/Splitted-By-Protocol/ss.txt",
    "https://raw.githubusercontent.com/10ium/V2ray-Config/main/Splitted-By-Protocol/hysteria2.txt",

    # Kwinshadow/TelegramV2rayCollector
    "https://raw.githubusercontent.com/Kwinshadow/TelegramV2rayCollector/main/sublinks/mix.txt",
    "https://raw.githubusercontent.com/Kwinshadow/TelegramV2rayCollector/main/sublinks/vless.txt",
    "https://raw.githubusercontent.com/Kwinshadow/TelegramV2rayCollector/main/sublinks/vmess.txt",
    "https://raw.githubusercontent.com/Kwinshadow/TelegramV2rayCollector/main/sublinks/trojan.txt",
    "https://raw.githubusercontent.com/Kwinshadow/TelegramV2rayCollector/main/sublinks/ss.txt",

    # hans-thomas/v2ray-subscription
    "https://raw.githubusercontent.com/hans-thomas/v2ray-subscription/master/servers.txt",

    # V2RayRoot/V2RayConfig
    "https://raw.githubusercontent.com/V2RayRoot/V2RayConfig/main/Config/vless.txt",
    "https://raw.githubusercontent.com/V2RayRoot/V2RayConfig/main/Config/vmess.txt",
    "https://raw.githubusercontent.com/V2RayRoot/V2RayConfig/main/Config/trojan.txt",
    "https://raw.githubusercontent.com/V2RayRoot/V2RayConfig/main/Config/shadowsocks.txt",

    # NiREvil/vless
    "https://raw.githubusercontent.com/NiREvil/vless/main/sub/SSTime",

    # Danialsamadi/v2go
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/AllConfigsSub.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Protocol/vmess.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/Danialsamadi/v2go/main/Splitted-By-Protocol/ss.txt",

    # hamedcode/port-based-v2ray-configs
    "https://raw.githubusercontent.com/hamedcode/port-based-v2ray-configs/main/sub/vless.txt",
    "https://raw.githubusercontent.com/hamedcode/port-based-v2ray-configs/main/sub/vmess.txt",
    "https://raw.githubusercontent.com/hamedcode/port-based-v2ray-configs/main/sub/trojan.txt",
    "https://raw.githubusercontent.com/hamedcode/port-based-v2ray-configs/main/sub/ss.txt",

    # Rayan-Config/C-Sub
    "https://raw.githubusercontent.com/Rayan-Config/C-Sub/main/configs/proxy.txt",

    # 4n0nymou3/multi-proxy-config-fetcher
    "https://raw.githubusercontent.com/4n0nymou3/multi-proxy-config-fetcher/main/configs/proxy_configs.txt",

    # youfoundamin/V2rayCollector
    "https://raw.githubusercontent.com/youfoundamin/V2rayCollector/main/mixed_iran.txt",
    "https://raw.githubusercontent.com/youfoundamin/V2rayCollector/main/vless_iran.txt",

    # MrAbolfazlNorouzi/iran-configs
    "https://raw.githubusercontent.com/MrAbolfazlNorouzi/iran-configs/main/configs/working-configs.txt",

    # mahdibland/SSAggregator
    "https://raw.githubusercontent.com/mahdibland/SSAggregator/master/sub/sub_merge.txt",
    "https://raw.githubusercontent.com/mahdibland/SSAggregator/master/sub/airport_sub_merge.txt",

    # MatinGhanbari/v2ray-configs
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vless.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/vmess.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/trojan.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/ss.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/filtered/subs/hysteria2.txt",

    # arshiacomplus/v2rayExtractor
    "https://raw.githubusercontent.com/arshiacomplus/v2rayExtractor/main/mix/sub.html",
    "https://raw.githubusercontent.com/arshiacomplus/v2rayExtractor/main/vless.html",
    "https://raw.githubusercontent.com/arshiacomplus/v2rayExtractor/main/vmess.html",
    "https://raw.githubusercontent.com/arshiacomplus/v2rayExtractor/main/ss.html",
    "https://raw.githubusercontent.com/arshiacomplus/v2rayExtractor/main/trojan.html",
    "https://raw.githubusercontent.com/arshiacomplus/v2rayExtractor/main/hy2.html",

    # ShatakVPN/ConfigForge-V2Ray
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/all.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/vless.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/vmess.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/trojan.txt",
    "https://raw.githubusercontent.com/ShatakVPN/ConfigForge-V2Ray/main/configs/hysteria2.txt",

    # Argh94/V2RayAutoConfig
    "https://raw.githubusercontent.com/Argh94/V2RayAutoConfig/main/configs/Vless.txt",
    "https://raw.githubusercontent.com/Argh94/V2RayAutoConfig/main/configs/Vmess.txt",
    "https://raw.githubusercontent.com/Argh94/V2RayAutoConfig/main/configs/Trojan.txt",
    "https://raw.githubusercontent.com/Argh94/V2RayAutoConfig/main/configs/ShadowSocks.txt",
    "https://raw.githubusercontent.com/Argh94/V2RayAutoConfig/main/configs/Hysteria2.txt",

    # nyeinkokoaung404/V2ray-Configs
    "https://raw.githubusercontent.com/nyeinkokoaung404/V2ray-Configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/nyeinkokoaung404/V2ray-Configs/main/Splitted-By-Protocol/vless.txt",
    "https://raw.githubusercontent.com/nyeinkokoaung404/V2ray-Configs/main/Splitted-By-Protocol/vmess.txt",
    "https://raw.githubusercontent.com/nyeinkokoaung404/V2ray-Configs/main/Splitted-By-Protocol/trojan.txt",
    "https://raw.githubusercontent.com/nyeinkokoaung404/V2ray-Configs/main/Splitted-By-Protocol/ss.txt",
    "https://raw.githubusercontent.com/nyeinkokoaung404/V2ray-Configs/main/Splitted-By-Protocol/hysteria2.txt",

    # Mosifree/-FREE2CONFIG
    "https://raw.githubusercontent.com/Mosifree/-FREE2CONFIG/main/Reality",
    "https://raw.githubusercontent.com/Mosifree/-FREE2CONFIG/main/Vmess",
    "https://raw.githubusercontent.com/Mosifree/-FREE2CONFIG/main/SS",

    # miladtahanian/V2RayCFGDumper
    "https://raw.githubusercontent.com/miladtahanian/V2RayCFGDumper/main/sub.txt",

    # LalatinaHub/Mineral
    "https://raw.githubusercontent.com/LalatinaHub/Mineral/master/result/nodes",

    # ripaojiedian/freenode
    "https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub",

    # zhangkaiitugithub/passcro
    "https://raw.githubusercontent.com/zhangkaiitugithub/passcro/main/speednodes.yaml",

    # chengaopan/AutoMergePublicNodes
    "https://raw.githubusercontent.com/chengaopan/AutoMergePublicNodes/master/list.txt",
    "https://raw.githubusercontent.com/chengaopan/AutoMergePublicNodes/master/list_raw.txt",

    # Barabama/FreeNodes
    "https://raw.githubusercontent.com/Barabama/FreeNodes/main/nodes/merged.txt",
    "https://raw.githubusercontent.com/Barabama/FreeNodes/main/nodes/clashmeta.txt",

    # snakem982/proxypool
    "https://raw.githubusercontent.com/snakem982/proxypool/main/source/v2ray-2.txt",
    "https://raw.githubusercontent.com/snakem982/proxypool/main/source/clash-meta-2.yaml",

    # anaer/Sub
    "https://raw.githubusercontent.com/anaer/Sub/main/clash.yaml",

    # Ruk1ng001/freeSub
    "https://raw.githubusercontent.com/Ruk1ng001/freeSub/main/clash.yaml",

    # go4sharing/sub
    "https://raw.githubusercontent.com/go4sharing/sub/main/sub.yaml",

    # free18/v2ray
    "https://raw.githubusercontent.com/free18/v2ray/main/v.txt",
    "https://raw.githubusercontent.com/free18/v2ray/main/c.yaml",

    # shaoyouvip/free
    "https://raw.githubusercontent.com/shaoyouvip/free/main/base64.txt",

    # mgit0001/test_clash
    "https://raw.githubusercontent.com/mgit0001/test_clash/main/heima.txt",

    # Surfboardv2ray/TGParse
    "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/mixed",
    "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/vless",
    "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/vmess",
    "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/trojan",
    "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/ss",
    "https://raw.githubusercontent.com/Surfboardv2ray/TGParse/main/splitted/hy2",

    # Pasimand/v2ray-config-agg
    "https://raw.githubusercontent.com/Pasimand/v2ray-config-agg/main/config.txt",

    # F0rc3Run/F0rc3Run
    "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/main/splitted-by-protocol/vless.txt",
    "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/main/splitted-by-protocol/vmess.txt",
    "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/main/splitted-by-protocol/trojan.txt",
    "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/main/splitted-by-protocol/shadowsocks.txt",

    # Created-By/Telegram-Eag1e_YT
    "https://raw.githubusercontent.com/Created-By/Telegram-Eag1e_YT/main/%40Eag1e_YT",

    # igareck/vpn-configs-for-russia
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/BLACK_VLESS_RUS.txt",
    "https://raw.githubusercontent.com/igareck/vpn-configs-for-russia/main/Vless-Reality-White-Lists-Rus-Mobile.txt",

    # zieng2/wl
    "https://raw.githubusercontent.com/zieng2/wl/main/vless_lite.txt",

    # sakha1370/OpenRay
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/all_valid_proxies.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/kind/vless.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/kind/vmess.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/kind/trojan.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/kind/ss.txt",
    "https://raw.githubusercontent.com/sakha1370/OpenRay/main/output/kind/hysteria2.txt",

    # wuqb2i4f/xray-config-toolkit
    "https://raw.githubusercontent.com/wuqb2i4f/xray-config-toolkit/main/output/base64/mix-uri",

    # mohamadfg-dev/telegram-v2ray-configs-collector
    "https://raw.githubusercontent.com/mohamadfg-dev/telegram-v2ray-configs-collector/main/category/vless.txt",
    "https://raw.githubusercontent.com/mohamadfg-dev/telegram-v2ray-configs-collector/main/category/vmess.txt",
    "https://raw.githubusercontent.com/mohamadfg-dev/telegram-v2ray-configs-collector/main/category/trojan.txt",
    "https://raw.githubusercontent.com/mohamadfg-dev/telegram-v2ray-configs-collector/main/category/ss.txt",

    # ndsphonemy/proxy-sub
    "https://raw.githubusercontent.com/ndsphonemy/proxy-sub/main/speed.txt",
    "https://raw.githubusercontent.com/ndsphonemy/proxy-sub/main/default.txt",

    # Mr-Meshky/vify
    "https://raw.githubusercontent.com/Mr-Meshky/vify/main/configs/vless.txt",
    "https://raw.githubusercontent.com/Mr-Meshky/vify/main/configs/vmess.txt",
    "https://raw.githubusercontent.com/Mr-Meshky/vify/main/configs/trojan.txt",
    "https://raw.githubusercontent.com/Mr-Meshky/vify/main/configs/ss.txt",
    "https://raw.githubusercontent.com/Mr-Meshky/vify/main/configs/wireguard.txt",
]

# ---------------------------------------------------------------------------
# Protocols the prober collects, parses, probes and publishes.  Every one
# of these is a protocol the xray-core (V2Ray) engine speaks as an
# outbound, so every server that ends up in v2ray-verified.json has been
# verified end-to-end by the same engine family the app uses.
# ---------------------------------------------------------------------------
SUPPORTED_PROTOCOLS: Tuple[str, ...] = (
    "vmess", "vless", "trojan", "ss", "hysteria2", "socks", "wireguard",
)

# Fetch / probe tuning.  Server-side has none of the netd binder
# constraints the on-device probe has, so we can be aggressive.
SOURCE_FETCH_CONCURRENCY = 16
SOURCE_FETCH_TIMEOUT = 30.0
SOURCE_MAX_BYTES = 20 * 1024 * 1024   # skip giant dumps that would stall the run
PROBE_CONCURRENCY = 300
PROBE_TCP_TIMEOUT = 2.5
PROBE_TLS_TIMEOUT = 3.5
PROBE_QUIC_TIMEOUT = 4.0

# Stop probing once we have this many verified servers.
MAX_WORKING = 1500

# Per-protocol budgets.  Without them one protocol that dominates the
# public lists (Shadowsocks, historically 95% of the output) crowds every
# other protocol out of the result.  Buckets: one per protocol, with
# VLESS-Reality split out of plain VLESS because it is the protocol most
# users in filtered networks actually want.
MAX_CANDIDATES_PER_BUCKET = 5000      # Stage 1 input per bucket
MAX_UNPROBED_PER_BUCKET = 600         # buckets with no Stage 1 check (WireGuard, salamander Hy2)
MAX_STAGE1_PER_BUCKET = 700           # Stage 1 survivors handed to Stage 2 per bucket

# Shadowsocks ciphers the xray engine (and therefore the app) supports.
# Legacy stream ciphers (aes-256-cfb, rc4-md5, ...) are rejected by the
# engine, so servers using them can never connect — drop them early.
SS_SUPPORTED_CIPHERS = {
    "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305", "chacha20-ietf-poly1305",
    "xchacha20-poly1305", "xchacha20-ietf-poly1305", "none", "plain",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
}

# Transports modern xray-core can dial.  h2 and quic were removed from
# the engine (replaced by xhttp), so servers on them cannot be verified.
XRAY_NETWORKS = {"tcp", "raw", "ws", "grpc", "xhttp", "splithttp", "httpupgrade", "kcp", "mkcp"}

# GeoIP database used to fill in the country for servers whose
# subscription remark carries no flag / country name (most of them).
# Without it those servers would be dropped as "Unknown" by the client.
GEOIP_URLS = [
    "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country.mmdb",
    "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country.mmdb",
    "https://cdn.jsdelivr.net/gh/P3TERX/GeoLite.mmdb@download/GeoLite2-Country.mmdb",
]

# Country/flag heuristic for hosts that don't already carry a flag in
# their subscription name.  Built from the common ccTLDs that show up
# in subscription remarks; servers with no hint at all fall back to the
# GeoIP database (see GeoIP below).
FLAG_BY_CC = {
    "US": "🇺🇸", "CA": "🇨🇦", "MX": "🇲🇽", "BR": "🇧🇷", "AR": "🇦🇷",
    "GB": "🇬🇧", "DE": "🇩🇪", "FR": "🇫🇷", "NL": "🇳🇱", "IT": "🇮🇹",
    "ES": "🇪🇸", "PL": "🇵🇱", "SE": "🇸🇪", "FI": "🇫🇮", "NO": "🇳🇴",
    "DK": "🇩🇰", "CH": "🇨🇭", "AT": "🇦🇹", "IE": "🇮🇪", "RO": "🇷🇴",
    "BG": "🇧🇬", "PT": "🇵🇹", "BE": "🇧🇪", "GR": "🇬🇷", "CZ": "🇨🇿",
    "HU": "🇭🇺", "EE": "🇪🇪", "LT": "🇱🇹", "LV": "🇱🇻",
    "RU": "🇷🇺", "UA": "🇺🇦", "TR": "🇹🇷",
    "JP": "🇯🇵", "KR": "🇰🇷", "CN": "🇨🇳", "HK": "🇭🇰", "TW": "🇹🇼",
    "SG": "🇸🇬", "MY": "🇲🇾", "TH": "🇹🇭", "VN": "🇻🇳", "ID": "🇮🇩",
    "PH": "🇵🇭", "IN": "🇮🇳", "PK": "🇵🇰", "BD": "🇧🇩",
    "AU": "🇦🇺", "NZ": "🇳🇿",
    "AE": "🇦🇪", "SA": "🇸🇦", "EG": "🇪🇬", "MA": "🇲🇦", "DZ": "🇩🇿",
    "TN": "🇹🇳", "JO": "🇯🇴", "QA": "🇶🇦", "KW": "🇰🇼", "OM": "🇴🇲",
    "BH": "🇧🇭", "IQ": "🇮🇶", "LB": "🇱🇧", "ZA": "🇿🇦", "NG": "🇳🇬",
    "KE": "🇰🇪",
}

# Best-effort country guess from the subscription remark.  Most public
# subscriptions encode the country in the remark as a flag emoji or as
# the country name; this regex matches the latter.
COUNTRY_NAME_PATTERNS = [
    (re.compile(r"\b((?i:United States)|USA|US)\b"), ("US", "United States", "🇺🇸")),
    (re.compile(r"\b((?i:United Kingdom|England|Britain)|UK)\b"), ("GB", "United Kingdom", "🇬🇧")),
    (re.compile(r"\b((?i:Germany)|DE)\b"), ("DE", "Germany", "🇩🇪")),
    (re.compile(r"\b((?i:France)|FR)\b"), ("FR", "France", "🇫🇷")),
    (re.compile(r"\b((?i:Netherlands|Holland)|NL)\b"), ("NL", "Netherlands", "🇳🇱")),
    (re.compile(r"\b((?i:Hong Kong)|HK)\b"), ("HK", "Hong Kong", "🇭🇰")),
    (re.compile(r"\b((?i:Singapore)|SG)\b"), ("SG", "Singapore", "🇸🇬")),
    (re.compile(r"\b((?i:Japan)|JP)\b"), ("JP", "Japan", "🇯🇵")),
    (re.compile(r"\b((?i:South Korea|Korea)|KR)\b"), ("KR", "South Korea", "🇰🇷")),
    (re.compile(r"\b((?i:Canada)|CA)\b"), ("CA", "Canada", "🇨🇦")),
    (re.compile(r"\b((?i:India)|IN)\b"), ("IN", "India", "🇮🇳")),
    (re.compile(r"\b((?i:Russia)|RU)\b"), ("RU", "Russia", "🇷🇺")),
    (re.compile(r"\b((?i:Turkey)|TR)\b"), ("TR", "Turkey", "🇹🇷")),
    (re.compile(r"\b((?i:Australia)|AU)\b"), ("AU", "Australia", "🇦🇺")),
    (re.compile(r"\b((?i:United Arab Emirates)|UAE|AE)\b"), ("AE", "United Arab Emirates", "🇦🇪")),
    (re.compile(r"\b((?i:Egypt)|EG)\b"), ("EG", "Egypt", "🇪🇬")),
]

# Skip Israel-flagged servers to match the client-side filter.
SKIP_FLAGS = {"🇮🇱"}
SKIP_COUNTRY_NAMES = {"israel", "unknown"}


@dataclass
class PublicServer:
    """Exact JSON shape of vpn.minapronet.com.eg.model.PublicServer."""
    id: str = ""
    name: str = ""
    country: str = ""
    flag: str = "🌐"
    protocol: str = ""
    host: str = ""
    port: str = ""
    uuid: str = ""
    password: str = ""
    security: str = ""
    sni: str = ""
    flow: str = ""
    network: str = ""
    path: str = ""
    cipher: str = ""
    ping: str = "auto ping"
    status: str = "online"
    config_uri: str = ""
    remark: str = ""

    # ---- internal fields: used for probing / xray configs, NOT exported
    # (the app reads everything it needs from config_uri). ----
    host_header: str = field(default="", repr=False)
    alpn: str = field(default="", repr=False)
    fingerprint: str = field(default="", repr=False)
    public_key: str = field(default="", repr=False)      # Reality pbk / WireGuard peer key
    short_id: str = field(default="", repr=False)
    spider_x: str = field(default="", repr=False)
    service_name: str = field(default="", repr=False)
    mode: str = field(default="", repr=False)
    header_type: str = field(default="", repr=False)
    encryption: str = field(default="none", repr=False)
    extra: str = field(default="", repr=False)
    plugin: str = field(default="", repr=False)
    obfs: str = field(default="", repr=False)
    obfs_password: str = field(default="", repr=False)
    pin_sha256: str = field(default="", repr=False)      # from the share link
    cert_sha256: str = field(default="", repr=False)     # captured in Stage 1
    wg_address: str = field(default="", repr=False)
    wg_reserved: str = field(default="", repr=False)
    wg_mtu: str = field(default="", repr=False)
    wg_psk: str = field(default="", repr=False)
    stage1_skipped: bool = field(default=False, repr=False)

    def as_dict(self) -> dict:
        # Gson reads "config_uri" as configUri via @SerializedName.  Keep
        # the underscored key in JSON to match the SerializedName values.
        # Only the PublicServer schema fields are exported.
        d = asdict(self)
        return {k: d[k] for k in _EXPORTED_FIELDS}


_EXPORTED_FIELDS = (
    "id", "name", "country", "flag", "protocol", "host", "port", "uuid",
    "password", "security", "sni", "flow", "network", "path", "cipher",
    "ping", "status", "config_uri", "remark",
)


# ---------------------------------------------------------------------------
# Subscription parsing.
# ---------------------------------------------------------------------------
def _b64decode(s: str) -> str:
    """Tolerant base64 decode that handles missing padding and URL-safe alphabet."""
    s = re.sub(r"\s+", "", s or "")
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * ((-len(s)) % 4)
    try:
        return base64.b64decode(s).decode("utf-8", errors="replace")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return ""


def _looks_like_base64(s: str) -> bool:
    s = re.sub(r"\s+", "", s or "")
    if len(s) < 16:
        return False
    return re.match(r"^[A-Za-z0-9+/=_-]+$", s) is not None


def _guess_country_and_flag(remark: str) -> Tuple[str, str, str]:
    if not remark:
        return "", "Unknown", "🌐"
    # 1. Look for a flag emoji literal (two regional indicators in a row).
    for idx, ch in enumerate(remark[:-1]):
        ch2 = remark[idx + 1]
        if 0x1F1E6 <= ord(ch) <= 0x1F1FF and 0x1F1E6 <= ord(ch2) <= 0x1F1FF:
            cc = chr(ord(ch) - 0x1F1E6 + ord("A")) + chr(ord(ch2) - 0x1F1E6 + ord("A"))
            return cc, _country_for_cc(cc), ch + ch2
    # 2. Look for a known ccTLD or country word.
    for pattern, (cc, name, flag) in COUNTRY_NAME_PATTERNS:
        if pattern.search(remark):
            return cc, name, flag
    # 3. Single 2-letter token at start of remark, e.g. "US-Server-1".
    m = re.match(r"^\s*([A-Z]{2})[\W_]", remark)
    if m:
        cc = m.group(1)
        if cc in FLAG_BY_CC:
            return cc, _country_for_cc(cc), FLAG_BY_CC[cc]
    return "", "Unknown", "🌐"


def _flag_for_cc(cc: str) -> str:
    cc = (cc or "").upper()
    if len(cc) != 2 or not cc.isalpha():
        return "🌐"
    return chr(0x1F1E6 + ord(cc[0]) - ord("A")) + chr(0x1F1E6 + ord(cc[1]) - ord("A"))


def _country_for_cc(cc: str) -> str:
    # Reverse lookup the common-name map.
    common_names = {
        "US": "United States", "GB": "United Kingdom", "DE": "Germany",
        "FR": "France", "NL": "Netherlands", "HK": "Hong Kong",
        "SG": "Singapore", "JP": "Japan", "KR": "South Korea",
        "CA": "Canada", "IN": "India", "RU": "Russia", "TR": "Turkey",
        "AU": "Australia", "AE": "United Arab Emirates", "EG": "Egypt",
        "BR": "Brazil", "MX": "Mexico", "IT": "Italy", "ES": "Spain",
        "PL": "Poland", "SE": "Sweden", "FI": "Finland", "NO": "Norway",
        "DK": "Denmark", "CH": "Switzerland", "AT": "Austria",
        "IE": "Ireland", "RO": "Romania", "BG": "Bulgaria", "PT": "Portugal",
        "BE": "Belgium", "GR": "Greece", "CZ": "Czech Republic",
        "HU": "Hungary", "UA": "Ukraine", "CN": "China", "TW": "Taiwan",
        "MY": "Malaysia", "TH": "Thailand", "VN": "Vietnam", "ID": "Indonesia",
        "PH": "Philippines", "PK": "Pakistan", "BD": "Bangladesh",
        "NZ": "New Zealand", "SA": "Saudi Arabia", "MA": "Morocco",
        "DZ": "Algeria", "TN": "Tunisia", "JO": "Jordan", "QA": "Qatar",
        "KW": "Kuwait", "OM": "Oman", "BH": "Bahrain", "IQ": "Iraq",
        "LB": "Lebanon", "ZA": "South Africa", "NG": "Nigeria", "KE": "Kenya",
        "EE": "Estonia", "LT": "Lithuania", "LV": "Latvia", "IR": "Iran",
        "IL": "Israel", "KZ": "Kazakhstan", "AM": "Armenia", "GE": "Georgia",
        "MD": "Moldova", "RS": "Serbia", "HR": "Croatia", "SI": "Slovenia",
        "SK": "Slovakia", "LU": "Luxembourg", "IS": "Iceland", "CY": "Cyprus",
        "CL": "Chile", "CO": "Colombia", "PE": "Peru", "AZ": "Azerbaijan",
    }
    return common_names.get(cc, cc)


def _qs(query: str) -> dict:
    """parse_qs flattened to the first value of each key (keys lower-cased)."""
    out = {}
    for k, v in parse_qs(query or "", keep_blank_values=True).items():
        if v:
            out[k.lower()] = v[0]
    return out


def _split_userinfo(netloc: str) -> Tuple[str, str]:
    """Return (raw userinfo, host[:port]) without urlparse's ':' splitting,
    so credentials that contain ':' (hysteria2 "user:pass", SS-2022 keys)
    survive intact."""
    if "@" in netloc:
        user, hostport = netloc.rsplit("@", 1)
        return unquote(user), hostport
    return "", netloc


def _split_hostport(hostport: str) -> Tuple[str, str]:
    """Split host:port, handling [IPv6]:port and port-hopping lists such as
    443,20000-30000 (we keep the first port, which is what clients dial
    first)."""
    hostport = hostport.strip()
    if hostport.startswith("["):
        end = hostport.find("]")
        if end == -1:
            return "", ""
        host = hostport[1:end]
        rest = hostport[end + 1:]
        port = rest[1:] if rest.startswith(":") else ""
    elif hostport.count(":") == 1:
        host, port = hostport.split(":", 1)
    else:
        return hostport, ""
    port = re.split(r"[,\-]", port, maxsplit=1)[0].strip()
    return host.strip(), port


def _remark_fields(remark: str, host: str, port: str) -> dict:
    cc, country, flag = _guess_country_and_flag(remark)
    return {
        "name": remark or f"{host}:{port}",
        "country": country,
        "flag": flag,
        "remark": remark,
    }


def _normalize_network(net: str) -> str:
    net = (net or "tcp").strip().lower()
    return {"raw": "tcp", "websocket": "ws", "splithttp": "xhttp",
            "mkcp": "kcp", "http": "h2", "gun": "grpc"}.get(net, net)


def parse_vmess(uri: str) -> Optional[PublicServer]:
    body = uri[len("vmess://"):].split("#", 1)[0]
    decoded = _b64decode(body)
    if not decoded.lstrip().startswith("{"):
        return None
    try:
        cfg = json.loads(decoded)
    except json.JSONDecodeError:
        return None
    if not isinstance(cfg, dict):
        return None
    host = str(cfg.get("add", "")).strip()
    port = str(cfg.get("port", "")).strip()
    if not host or not port:
        return None
    remark = str(cfg.get("ps", "")).strip()
    tls = str(cfg.get("tls", "") or "").lower()
    network = _normalize_network(str(cfg.get("net", "tcp")))
    host_header = str(cfg.get("host", "") or "")
    path = str(cfg.get("path", "") or "")
    return PublicServer(
        **_remark_fields(remark, host, port),
        protocol="vmess",
        host=host,
        port=port,
        uuid=str(cfg.get("id", "")).strip(),
        security=tls if tls in ("tls", "reality") else "",
        sni=str(cfg.get("sni", "") or host_header.split(",")[0]),
        network=network,
        path=path,
        cipher=str(cfg.get("scy", "") or "auto"),
        config_uri=uri,
        host_header=host_header,
        alpn=str(cfg.get("alpn", "") or ""),
        fingerprint=str(cfg.get("fp", "") or ""),
        header_type=str(cfg.get("type", "") or ""),
        service_name=path if network == "grpc" else "",
    )


def _parse_vless_like(uri: str, scheme: str) -> Optional[PublicServer]:
    """Shared parser for vless:// and trojan:// share links (identical
    query-string vocabulary: security, sni, fp, pbk, sid, spx, type, host,
    path, serviceName, mode, headerType, flow, alpn, extra)."""
    parsed = urlparse(uri)
    if parsed.scheme.lower() != scheme:
        return None
    cred, hostport = _split_userinfo(parsed.netloc)
    host, port = _split_hostport(hostport)
    if not host or not port.isdigit() or not cred:
        return None
    q = _qs(parsed.query)
    remark = unquote(parsed.fragment or "").strip()
    default_sec = "tls" if scheme == "trojan" else "none"
    security = (q.get("security") or default_sec).lower()
    if security in ("", "0", "false"):
        security = "none"
    network = _normalize_network(q.get("type", "tcp"))
    path = q.get("path", "")
    service_name = q.get("servicename", "") or (path if network == "grpc" else "")
    return PublicServer(
        **_remark_fields(remark, host, port),
        protocol=scheme,
        host=host,
        port=port,
        uuid=cred if scheme == "vless" else "",
        password=cred if scheme == "trojan" else "",
        security=security,
        sni=q.get("sni", "") or q.get("peer", "") or q.get("host", "").split(",")[0],
        flow=q.get("flow", ""),
        network=network,
        path=path,
        config_uri=uri,
        host_header=q.get("host", ""),
        alpn=q.get("alpn", ""),
        fingerprint=q.get("fp", ""),
        public_key=q.get("pbk", ""),
        short_id=q.get("sid", ""),
        spider_x=q.get("spx", ""),
        service_name=service_name,
        mode=q.get("mode", ""),
        header_type=q.get("headertype", ""),
        encryption=q.get("encryption", "none") or "none",
        extra=q.get("extra", ""),
        pin_sha256=q.get("pcs", "") or q.get("pinnedpeercertsha256", ""),
    )


def parse_vless(uri: str) -> Optional[PublicServer]:
    return _parse_vless_like(uri, "vless")


def parse_trojan(uri: str) -> Optional[PublicServer]:
    return _parse_vless_like(uri, "trojan")


def parse_shadowsocks(uri: str) -> Optional[PublicServer]:
    # SIP002:  ss://base64url(method:pass)@host:port/?plugin=...#remark
    #          ss://method:pass@host:port#remark            (SS-2022, url-encoded)
    # Legacy:  ss://base64(method:pass@host:port)#remark
    body = uri[len("ss://"):]
    remark = ""
    if "#" in body:
        body, frag = body.split("#", 1)
        remark = unquote(frag).strip()
    query = ""
    if "?" in body:
        body, query = body.split("?", 1)
    body = body.rstrip("/")
    q = _qs(query)
    if "@" not in body:
        decoded = _b64decode(body)
        if "@" not in decoded:
            return None
        body = decoded.strip()
    userinfo, hostport = body.rsplit("@", 1)
    hostport = hostport.split("/", 1)[0]
    method = password = ""
    decoded_user = _b64decode(userinfo) if ":" not in unquote(userinfo) else ""
    for cand in (decoded_user, unquote(userinfo)):
        if cand and ":" in cand:
            m, p = cand.split(":", 1)
            if m.strip().lower() in SS_SUPPORTED_CIPHERS or re.match(r"^[a-z0-9-]+$", m.strip().lower()):
                method, password = m.strip().lower(), p
                break
    if not method:
        return None
    host, port = _split_hostport(hostport)
    if not host or not port.isdigit():
        return None
    plugin = q.get("plugin", "")
    return PublicServer(
        **_remark_fields(remark, host, port),
        protocol="ss",
        host=host,
        port=port,
        password=password,
        cipher=method,
        network="tcp",
        config_uri=uri,
        plugin=plugin,
    )


def parse_hysteria2(uri: str) -> Optional[PublicServer]:
    parsed = urlparse(uri)
    if parsed.scheme.lower() not in ("hysteria2", "hy2"):
        return None
    auth, hostport = _split_userinfo(parsed.netloc)
    host, port = _split_hostport(hostport)
    if not host or not port.isdigit():
        return None
    q = _qs(parsed.query)
    remark = unquote(parsed.fragment or "").strip()
    obfs = (q.get("obfs", "") or "").lower()
    return PublicServer(
        **_remark_fields(remark, host, port),
        protocol="hysteria2",
        host=host,
        port=port,
        password=auth or q.get("auth", "") or q.get("password", ""),
        security="tls",
        sni=q.get("sni", "") or q.get("peer", ""),
        network="udp",
        config_uri=uri,
        alpn=q.get("alpn", ""),
        obfs=obfs if obfs not in ("none", "") else "",
        obfs_password=q.get("obfs-password", "") or q.get("obfs_password", ""),
        pin_sha256=q.get("pinsha256", "") or q.get("pcs", ""),
    )


def parse_socks(uri: str) -> Optional[PublicServer]:
    # socks://base64(user:pass)@host:port#remark   (v2rayN)
    # socks5://user:pass@host:port#remark          (generic)
    parsed = urlparse(uri)
    if parsed.scheme.lower() not in ("socks", "socks5", "socks5h"):
        return None
    userinfo, hostport = _split_userinfo(parsed.netloc)
    host, port = _split_hostport(hostport)
    if not host or not port.isdigit():
        return None
    user = pwd = ""
    if userinfo:
        plain = userinfo if ":" in userinfo else _b64decode(userinfo)
        if ":" in plain:
            user, pwd = plain.split(":", 1)
    remark = unquote(parsed.fragment or "").strip()
    # Normalise to the v2rayN share-link format the app imports.
    cred = ""
    if user:
        cred = base64.urlsafe_b64encode(f"{user}:{pwd}".encode()).decode().rstrip("=") + "@"
    fmt_host = f"[{host}]" if ":" in host else host
    norm_uri = f"socks://{cred}{fmt_host}:{port}"
    if remark:
        norm_uri += "#" + quote(remark)
    return PublicServer(
        **_remark_fields(remark, host, port),
        protocol="socks",
        host=host,
        port=port,
        uuid=user,
        password=pwd,
        network="tcp",
        config_uri=norm_uri,
    )


def parse_wireguard(uri: str) -> Optional[PublicServer]:
    # wireguard://<url-encoded private key>@host:port?publickey=..&address=..
    #             &reserved=a,b,c&mtu=1280#remark
    parsed = urlparse(uri)
    if parsed.scheme.lower() not in ("wireguard", "wg"):
        return None
    secret, hostport = _split_userinfo(parsed.netloc)
    host, port = _split_hostport(hostport)
    q = _qs(parsed.query)
    secret = secret or q.get("privatekey", "") or q.get("secretkey", "")
    peer_pub = q.get("publickey", "") or q.get("peerpublickey", "")
    if not host or not port.isdigit() or not secret or not peer_pub:
        return None
    remark = unquote(parsed.fragment or "").strip()
    return PublicServer(
        **_remark_fields(remark, host, port),
        protocol="wireguard",
        host=host,
        port=port,
        password=secret,
        network="udp",
        config_uri=uri,
        public_key=peer_pub,
        wg_address=q.get("address", "") or q.get("ip", ""),
        wg_reserved=q.get("reserved", ""),
        wg_mtu=q.get("mtu", ""),
        wg_psk=q.get("presharedkey", "") or q.get("psk", ""),
    )


PARSERS = {
    "vmess": parse_vmess,
    "vless": parse_vless,
    "trojan": parse_trojan,
    "ss": parse_shadowsocks,
    "hysteria2": parse_hysteria2,
    "hy2": parse_hysteria2,
    "socks": parse_socks,
    "socks5": parse_socks,
    "wireguard": parse_wireguard,
    "wg": parse_wireguard,
}

# Pulls share links out of any text — plain lists, HTML pages, markdown,
# Telegram dumps.  The look-behind stops "ss://" matching inside "vmess://".
_URI_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])(vmess|vless|trojan|ss|hysteria2|hy2|socks5?|wireguard|wg)://"
    r"[^\s\"'<>`|\\]+",
    re.I,
)


def parse_one(line: str) -> Optional[PublicServer]:
    line = line.strip().rstrip(",;")
    if "://" not in line:
        return None
    scheme = line.split("://", 1)[0].lower()
    parser = PARSERS.get(scheme)
    if parser is None:
        return None
    # Normalise the scheme to lower case for urlparse-based parsers.
    line = scheme + line[len(scheme):]
    try:
        return parser(line)
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Clash / Clash-Meta YAML support.  A big share of the Chinese aggregators
# only publish Clash configs; converting their `proxies:` entries into
# standard share links lets the app import them like any other server.
# ---------------------------------------------------------------------------
def _clash_to_uri(p: dict) -> Optional[str]:
    t = str(p.get("type", "")).lower()
    server = str(p.get("server", "")).strip()
    port = str(p.get("port", "")).strip()
    name = quote(str(p.get("name", "") or ""))
    if not server or not port.isdigit():
        return None
    hp = f"[{server}]:{port}" if ":" in server else f"{server}:{port}"
    tls = bool(p.get("tls"))
    sni = str(p.get("servername", "") or p.get("sni", "") or "")
    net = str(p.get("network", "tcp") or "tcp").lower()
    ws = p.get("ws-opts") or {}
    grpc = p.get("grpc-opts") or {}
    h2 = p.get("h2-opts") or {}
    path = str(ws.get("path", "") or (h2.get("path") if h2 else "") or "")
    ws_headers = ws.get("headers") or {}
    host_header = str(ws_headers.get("Host", "") or ws_headers.get("host", "") or "")
    service = str(grpc.get("grpc-service-name", "") or "")
    fp = str(p.get("client-fingerprint", "") or "")
    alpn = p.get("alpn") or []
    alpn_s = ",".join(alpn) if isinstance(alpn, list) else str(alpn)

    def common_qs(security: str) -> dict:
        q = {"type": net, "security": security}
        if sni:
            q["sni"] = sni
        if fp:
            q["fp"] = fp
        if alpn_s:
            q["alpn"] = alpn_s
        if path:
            q["path"] = path
        if host_header:
            q["host"] = host_header
        if service:
            q["serviceName"] = service
        reality = p.get("reality-opts") or {}
        if reality:
            q["security"] = "reality"
            q["pbk"] = str(reality.get("public-key", "") or "")
            if reality.get("short-id"):
                q["sid"] = str(reality.get("short-id"))
            if not fp:
                q["fp"] = "chrome"
        return q

    if t == "ss":
        cipher = str(p.get("cipher", "")).lower()
        pwd = str(p.get("password", ""))
        if not cipher or not pwd or p.get("plugin"):
            return None
        user = base64.urlsafe_b64encode(f"{cipher}:{pwd}".encode()).decode().rstrip("=")
        return f"ss://{user}@{hp}#{name}"
    if t == "vmess":
        uid = str(p.get("uuid", ""))
        if not uid:
            return None
        cfg = {
            "v": "2", "ps": unquote(name), "add": server, "port": port, "id": uid,
            "aid": str(p.get("alterId", 0) or 0), "scy": str(p.get("cipher", "auto") or "auto"),
            "net": net, "type": "none", "host": host_header or (h2.get("host", [""])[0] if h2 else ""),
            "path": path or service, "tls": "tls" if tls else "", "sni": sni,
            "alpn": alpn_s, "fp": fp,
        }
        return "vmess://" + base64.b64encode(json.dumps(cfg, ensure_ascii=False).encode()).decode()
    if t == "vless":
        uid = str(p.get("uuid", ""))
        if not uid:
            return None
        q = common_qs("tls" if tls else "none")
        if p.get("flow"):
            q["flow"] = str(p["flow"])
        q["encryption"] = "none"
        return f"vless://{uid}@{hp}?{urlencode(q)}#{name}"
    if t == "trojan":
        pwd = str(p.get("password", ""))
        if not pwd:
            return None
        q = common_qs("tls")
        return f"trojan://{quote(pwd, safe='')}@{hp}?{urlencode(q)}#{name}"
    if t in ("hysteria2", "hy2"):
        pwd = str(p.get("password", "") or p.get("auth", ""))
        q = {}
        if sni:
            q["sni"] = sni
        if p.get("skip-cert-verify"):
            q["insecure"] = "1"
        if p.get("obfs"):
            q["obfs"] = str(p["obfs"])
            q["obfs-password"] = str(p.get("obfs-password", ""))
        return f"hysteria2://{quote(pwd, safe='')}@{hp}/?{urlencode(q)}#{name}"
    if t in ("socks5", "socks"):
        user = str(p.get("username", "") or "")
        cred = ""
        if user:
            cred = base64.urlsafe_b64encode(f"{user}:{p.get('password', '')}".encode()).decode().rstrip("=") + "@"
        return f"socks://{cred}{hp}#{name}"
    return None


def _parse_clash_yaml(text: str) -> List[str]:
    if yaml is None or "proxies:" not in text:
        return []
    try:
        doc = yaml.safe_load(text)
    except Exception:
        return []
    proxies = doc.get("proxies") if isinstance(doc, dict) else None
    if not isinstance(proxies, list):
        return []
    out = []
    for p in proxies:
        if isinstance(p, dict):
            try:
                uri = _clash_to_uri(p)
            except Exception:
                uri = None
            if uri:
                out.append(uri)
    return out


def _extract_uris(text: str) -> List[str]:
    uris = [m.group(0) for m in _URI_RE.finditer(text)]
    # Some lists base64-encode each line individually.
    if not uris or len(uris) < 3:
        for line in text.splitlines():
            line = line.strip()
            if "://" not in line and _looks_like_base64(line) and len(line) > 24:
                dec = _b64decode(line)
                uris.extend(m.group(0) for m in _URI_RE.finditer(dec))
    return uris


def parse_subscription(text: str) -> Iterable[PublicServer]:
    """A subscription body may be plain (one URI per line), base64-encoded,
    an HTML/markdown page with links in it, or a Clash YAML config."""
    text = (text or "").strip()
    if not text:
        return
    uris: List[str] = []
    if "proxies:" in text[:200000]:
        uris.extend(_parse_clash_yaml(text))
    if _looks_like_base64(text) and "://" not in text[:64]:
        decoded = _b64decode(text)
        if "://" in decoded:
            text = decoded
    uris.extend(_extract_uris(text))
    for uri in uris:
        s = parse_one(uri)
        if s is not None:
            yield s


# ---------------------------------------------------------------------------
# Probing — Stage 1.
#
# Why TCP+TLS isn't enough:
#   - TLS terminators (Nginx, Cloudflare, Caddy) accept the handshake even
#     when the V2Ray backend they're fronting is dead.  Probe says "fast
#     ping!", real client times out on the first VMess/VLESS packet.
#   - GFW / MENA carrier filters SYN-ACK then RST after handshake.
#   - Servers configured for a different protocol on that port still pass
#     TCP+TLS but reject the V2Ray handshake byte-for-byte.
#
# What V2RAY NG actually does (and we mirror here): for each protocol,
# send the real handshake bytes derived from the server's UUID/password,
# then check whether the server speaks the matching wire protocol back.
#
# Transports that can't be checked with raw bytes (gRPC, XHTTP, Reality,
# mKCP, HTTP-header obfuscation) only need to pass the transport layer
# here; Stage 2 runs the real engine against them.  UDP protocols
# (Hysteria2 over QUIC, WireGuard) get a QUIC handshake or go straight
# to Stage 2.
# ---------------------------------------------------------------------------
def _needs_tls(server: PublicServer) -> bool:
    sec = (server.security or "").lower()
    return sec in ("tls", "reality")


def _is_udp(server: PublicServer) -> bool:
    return server.protocol in ("hysteria2", "wireguard") or server.network in ("kcp", "quic")


# VMess AEAD constants.  The cmd_key suffix and the KDF salt are fixed
# in the protocol — see the v2fly VMess AEAD spec.
_VMESS_CMD_KEY_SUFFIX = b"c48619fe-8f02-49e0-b9e9-edf763e17e21"
_VMESS_KDF_KEY = b"VMess AEAD KDF"
_VMESS_AUTH_ID_SALT = b"AES Auth ID Encryption"


def _vmess_cmd_key(uuid_str: str) -> Optional[bytes]:
    try:
        uid = uuid_mod.UUID(uuid_str).bytes
    except (ValueError, AttributeError, TypeError):
        return None
    return hashlib.md5(uid + _VMESS_CMD_KEY_SUFFIX).digest()


def _vmess_kdf(key: bytes, *paths: bytes) -> bytes:
    """VMess AEAD KDF — HMAC-SHA256 chain.  See v2fly docs."""
    result = hmac.new(_VMESS_KDF_KEY, key, hashlib.sha256).digest()
    for path in paths:
        result = hmac.new(result, path, hashlib.sha256).digest()
    return result


def _vmess_create_auth_id(cmd_key: bytes) -> bytes:
    """Create a 16-byte VMess AEAD AuthID.

    Layout: timestamp (8 BE) || random (4) || crc32 (4 BE) — encrypted
    with AES-128-ECB using KDF(cmd_key, "AES Auth ID Encryption")[:16].
    """
    if not _HAS_CRYPTO:
        raise RuntimeError("cryptography package is required for VMess probe")
    plaintext = struct.pack(">Q", int(time.time())) + os.urandom(4)
    plaintext += struct.pack(">I", binascii.crc32(plaintext) & 0xFFFFFFFF)
    aes_key = _vmess_kdf(cmd_key, _VMESS_AUTH_ID_SALT)[:16]
    cipher = Cipher(algorithms.AES(aes_key), modes.ECB(), backend=default_backend())
    encryptor = cipher.encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


async def _drain_briefly(reader: asyncio.StreamReader, timeout: float) -> Tuple[bool, bytes]:
    """Wait for unsolicited data from the peer.

    Returns (got_data_or_eof, data).  Real V2Ray protocols stay silent
    after the TLS handshake until the client sends the protocol header,
    so any data here is a strong signal the server isn't V2Ray.
    """
    try:
        data = await asyncio.wait_for(reader.read(4096), timeout=timeout)
        return True, data  # data may be empty bytes (EOF)
    except asyncio.TimeoutError:
        return False, b""
    except (OSError, ssl.SSLError, ConnectionError):
        return True, b""


async def _http_upgrade_probe(
    reader, writer, host_header: str, path: str, websocket: bool = True, timeout: float = 2.5
) -> bool:
    """Send a WebSocket / HTTPUpgrade request to the configured path and
    verify the server responds with HTTP/1.1 101 Switching Protocols.

    Catches the most common WS-transport false positive: a Cloudflare
    tunnel URL whose backend has gone down but whose edge still terminates
    TLS (dead tunnel → 503, wrong path → 404, default site → 200).
    """
    if not path:
        path = "/"
    elif not path.startswith("/"):
        path = "/" + path
    lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host_header}",
        "Upgrade: websocket",
        "Connection: Upgrade",
    ]
    if websocket:
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        lines += [f"Sec-WebSocket-Key: {ws_key}", "Sec-WebSocket-Version: 13"]
    lines += ["User-Agent: Mozilla/5.0", "", ""]
    try:
        writer.write("\r\n".join(lines).encode("utf-8", errors="ignore"))
        await writer.drain()
        head = await asyncio.wait_for(reader.read(256), timeout=timeout)
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        return False
    if not head:
        return False
    return b" 101 " in head[:64] or b"HTTP/1.1 101" in head[:64]


async def _vless_probe(reader, writer, server: PublicServer) -> bool:
    """Real VLESS handshake probe — send the actual client header with the
    server's UUID and a CONNECT request to a benign target, expect the
    server to respond with a valid VLESS response header.
    """
    if (server.encryption or "none").lower() != "none":
        # Post-quantum VLESS encryption — leave it to the real engine.
        return True
    try:
        uuid_bytes = uuid_mod.UUID(server.uuid).bytes
    except (ValueError, AttributeError, TypeError):
        return False
    header = (
        b"\x00" + uuid_bytes + b"\x00" + b"\x01"
        + struct.pack(">H", 80)
        + b"\x01" + b"\x01\x01\x01\x01"
    )
    payload = b"GET / HTTP/1.1\r\nHost: one.one.one.one\r\nUser-Agent: probe\r\n\r\n"
    try:
        writer.write(header + payload)
        await writer.drain()
        response = await asyncio.wait_for(reader.read(4096), timeout=2.5)
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        return False
    # Real VLESS response begins with [version 0x00][addons_length 0x00].
    return len(response) >= 2 and response[0] == 0x00 and response[1] == 0x00


async def _vmess_probe(reader, writer, server: PublicServer) -> bool:
    """Real VMess AEAD probe — derive the auth ID from the server's UUID
    and send it.  A real VMess server with a matching UUID silently waits
    for the encrypted command section; everything else sends back data or
    RSTs within a few hundred ms.
    """
    cmd_key = _vmess_cmd_key(server.uuid)
    if cmd_key is None:
        return False
    try:
        auth_id = _vmess_create_auth_id(cmd_key)
        writer.write(auth_id)
        await writer.drain()
    except (OSError, ssl.SSLError, RuntimeError):
        return False
    got_data, _ = await _drain_briefly(reader, 0.6)
    return not got_data


async def _trojan_probe(reader, writer, server: PublicServer) -> bool:
    """Real Trojan handshake probe — send SHA224(password) hex + a CONNECT
    request to 1.1.1.1:80, then check the response is HTTP-shaped (either
    tunnelled from 1.1.1.1 or from the fallback site), not a dead backend.
    """
    try:
        pw_hash = hashlib.sha224(server.password.encode("utf-8")).hexdigest().encode("ascii")
    except Exception:
        return False
    req = (
        pw_hash + b"\r\n"
        + b"\x01"
        + b"\x01" + b"\x01\x01\x01\x01" + struct.pack(">H", 80)
        + b"\r\n"
        + b"GET / HTTP/1.1\r\nHost: one.one.one.one\r\nUser-Agent: probe\r\n\r\n"
    )
    try:
        writer.write(req)
        await writer.drain()
        response = await asyncio.wait_for(reader.read(4096), timeout=2.5)
    except (OSError, asyncio.TimeoutError, ssl.SSLError):
        return False
    if not response:
        return False
    return response.startswith(b"HTTP/") or b"<html" in response[:512].lower()


async def _socks_probe(reader, writer, server: PublicServer) -> bool:
    """SOCKS5 greeting: offer no-auth (and user/pass when we have
    credentials) and expect a valid method selection back."""
    methods = b"\x00\x02" if server.uuid else b"\x00"
    try:
        writer.write(b"\x05" + bytes([len(methods)]) + methods)
        await writer.drain()
        resp = await asyncio.wait_for(reader.readexactly(2), timeout=2.5)
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, ssl.SSLError):
        return False
    return resp[0] == 0x05 and resp[1] in methods


async def _quic_probe(server: PublicServer) -> Optional[Tuple[int, str]]:
    """Hysteria2 runs over QUIC (UDP) and masquerades as an HTTP/3 server,
    so a plain QUIC handshake with ALPN h3 tells us the server is alive.
    Returns (ms, sha256 of the leaf certificate) — the hash is pinned in
    Stage 2 so self-signed ("insecure=1") servers can still be verified
    by xray-core, which no longer accepts allowInsecure."""
    if not _HAS_AIOQUIC:
        return None
    try:
        port = int(server.port)
    except ValueError:
        return None
    alpn = [a for a in (server.alpn or "h3").split(",") if a] or ["h3"]
    cfg = QuicConfiguration(
        is_client=True,
        alpn_protocols=alpn,
        verify_mode=ssl.CERT_NONE,
        server_name=server.sni or server.host,
        idle_timeout=PROBE_QUIC_TIMEOUT,
    )
    start = time.monotonic()

    async def _run() -> Tuple[int, str]:
        async with quic_connect(server.host, port, configuration=cfg, wait_connected=True) as client:
            elapsed = max(1, int((time.monotonic() - start) * 1000))
            cert_hash = ""
            try:
                cert = client._quic.tls._peer_certificate  # noqa: SLF001
                if cert is not None:
                    cert_hash = hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()
            except Exception:
                pass
            client.close()
            return elapsed, cert_hash

    try:
        return await asyncio.wait_for(_run(), timeout=PROBE_QUIC_TIMEOUT)
    except Exception:
        return None


async def probe(server: PublicServer) -> Optional[int]:
    """Stage 1.  Returns ping in ms, or None if the server failed the probe.

    Per-protocol handshake check, NOT just TCP+TLS — see the section
    comment above for why TCP+TLS alone produced false positives.
    """
    try:
        port = int(server.port)
    except ValueError:
        return None
    if not (1 <= port <= 65535) or not server.host:
        return None

    proto = (server.protocol or "").lower()

    if proto == "hysteria2":
        if server.obfs:
            # Salamander obfuscation scrambles every QUIC packet, so only
            # the real engine (Stage 2) can talk to these.
            server.stage1_skipped = True
            return 1
        res = await _quic_probe(server)
        if res is None:
            return None
        ms, cert_hash = res
        if cert_hash and not server.pin_sha256:
            server.cert_sha256 = cert_hash
        return ms
    if proto == "wireguard" or server.network == "kcp":
        # Pure UDP with no unauthenticated handshake reply — Stage 2 only.
        server.stage1_skipped = True
        return 1

    start = time.monotonic()
    reader: Optional[asyncio.StreamReader] = None
    writer: Optional[asyncio.StreamWriter] = None
    try:
        if _needs_tls(server):
            sni = server.sni or server.host
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            alpn = [a for a in (server.alpn or "").split(",") if a]
            if server.network in ("ws", "httpupgrade"):
                alpn = ["http/1.1"]
            if alpn:
                try:
                    ctx.set_alpn_protocols(alpn)
                except (NotImplementedError, ssl.SSLError):
                    pass
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(
                        server.host, port, ssl=ctx,
                        server_hostname=sni if not _is_ip(sni) else None,
                    ),
                    timeout=PROBE_TCP_TIMEOUT + PROBE_TLS_TIMEOUT,
                )
            except (OSError, asyncio.TimeoutError, ssl.SSLError, ValueError):
                return None
            # Remember the leaf certificate so Stage 2 can pin it.
            try:
                sslobj = writer.get_extra_info("ssl_object")
                der = sslobj.getpeercert(binary_form=True) if sslobj else None
                if der and (server.security or "").lower() == "tls":
                    server.cert_sha256 = hashlib.sha256(der).hexdigest()
            except Exception:
                pass
        else:
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(server.host, port),
                    timeout=PROBE_TCP_TIMEOUT,
                )
            except (OSError, asyncio.TimeoutError):
                return None

        network = server.network or "tcp"
        try:
            if network in ("ws", "httpupgrade"):
                host_header = (server.host_header or server.sni or server.host).split(",")[0]
                ok = await _http_upgrade_probe(
                    reader, writer, host_header, server.path, websocket=(network == "ws"),
                )
            elif (server.security or "").lower() == "reality" or network in ("grpc", "xhttp", "h2") \
                    or (server.header_type or "").lower() == "http":
                # Handshake succeeded; the inner protocol needs the real
                # engine (Reality auth, HTTP/2 framing, header obfs).
                ok = True
            elif proto == "vless":
                ok = await _vless_probe(reader, writer, server)
            elif proto == "vmess":
                ok = await _vmess_probe(reader, writer, server)
            elif proto == "trojan":
                ok = await _trojan_probe(reader, writer, server)
            elif proto == "socks":
                ok = await _socks_probe(reader, writer, server)
            else:
                # Shadowsocks: without the full cipher the most we can do
                # is a "stays silent like a real proxy" check.
                got_data, _ = await _drain_briefly(reader, 0.4)
                ok = not got_data
        except Exception:
            ok = False

        if not ok:
            return None
        return max(1, int((time.monotonic() - start) * 1000))
    except Exception:
        return None
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass
            try:
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
            except Exception:
                pass


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Stage 2: real V2Ray engine verification via xray-core.
#
# For each Stage 1 survivor, generate a minimal xray config that uses the
# candidate as outbound and a SOCKS inbound on a fresh local port, start
# the xray subprocess, then `curl --socks5-hostname` a connectivity-check
# URL.  Only candidates that return HTTP 204 / 200 are accepted.  This is
# the same gold-standard test V2RAY NG runs, and with xray-core v26 it
# covers every protocol we publish: VMess, VLESS (incl. Reality, XHTTP,
# gRPC, HTTPUpgrade, mKCP), Trojan, Shadowsocks (incl. 2022), Hysteria2,
# SOCKS and WireGuard.
#
# xray-core removed "allowInsecure" (it is a hard error since 2026-06-01).
# Instead we pin the exact certificate the server presented during
# Stage 1 via "pinnedPeerCertSha256", which accepts self-signed servers
# while still proving we're talking to that very server.
# ---------------------------------------------------------------------------
XRAY_BINARY = os.environ.get("XRAY_BINARY") or shutil.which("xray") or shutil.which("v2ray")
XRAY_TEST_TARGETS: List[str] = [
    "https://www.gstatic.com/generate_204",
    "https://www.cloudflare.com/cdn-cgi/trace",
]
XRAY_STARTUP_TIMEOUT_S = 3.0
XRAY_TEST_TIMEOUT_S = 6.0
XRAY_OVERALL_TIMEOUT_S = 14.0
XRAY_CONCURRENCY = 50


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _tls_settings(server: PublicServer, default_alpn: Optional[List[str]] = None) -> dict:
    tls: dict = {"serverName": server.sni or (server.host if not _is_ip(server.host) else "")}
    alpn = [a for a in (server.alpn or "").split(",") if a] or default_alpn
    if alpn:
        tls["alpn"] = alpn
    if server.fingerprint:
        tls["fingerprint"] = server.fingerprint
    pin = (server.pin_sha256 or server.cert_sha256 or "").replace(":", "").strip()
    if pin and re.fullmatch(r"[0-9a-fA-F]{64}(,[0-9a-fA-F]{64})*", pin):
        tls["pinnedPeerCertSha256"] = pin
    if not tls["serverName"]:
        del tls["serverName"]
    return tls


def _xray_stream_settings(server: PublicServer) -> Optional[dict]:
    """Build the streamSettings block for an xray outbound matching the
    server's transport and security mode, or None if xray can't dial it.
    """
    network = _normalize_network(server.network)
    if network not in ("tcp", "ws", "grpc", "xhttp", "httpupgrade", "kcp"):
        return None
    security = (server.security or "none").lower()
    host_header = (server.host_header or "").split(",")[0]
    settings: dict = {
        "network": {"tcp": "raw"}.get(network, network),
        "security": security if security in ("tls", "reality") else "none",
    }

    if security == "tls":
        default_alpn = ["http/1.1"] if network in ("ws", "httpupgrade") else None
        settings["tlsSettings"] = _tls_settings(server, default_alpn)
    elif security == "reality":
        if not server.public_key:
            return None
        settings["realitySettings"] = {
            "serverName": server.sni or server.host,
            "fingerprint": server.fingerprint or "chrome",
            "publicKey": server.public_key,
            "shortId": server.short_id or "",
            "spiderX": server.spider_x or "",
        }

    path = server.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    if network == "ws":
        settings["wsSettings"] = {"path": path, "host": host_header or server.sni or ""}
    elif network == "httpupgrade":
        settings["httpupgradeSettings"] = {"path": path, "host": host_header or server.sni or ""}
    elif network == "grpc":
        settings["grpcSettings"] = {
            "serviceName": (server.service_name or server.path or "").lstrip("/"),
            "multiMode": (server.mode or "").lower() == "multi",
        }
        if host_header:
            settings["grpcSettings"]["authority"] = host_header
    elif network == "xhttp":
        xs: dict = {"path": path, "mode": server.mode or "auto"}
        if host_header:
            xs["host"] = host_header
        if server.extra:
            try:
                extra = json.loads(server.extra)
                if isinstance(extra, dict):
                    xs["extra"] = extra
            except (ValueError, TypeError):
                pass
        settings["xhttpSettings"] = xs
    elif network == "kcp":
        kcp: dict = {}
        if server.path:  # v2rayN stores the mKCP seed in "path"
            kcp["seed"] = server.path
        if server.header_type and server.header_type != "none":
            kcp["header"] = {"type": server.header_type}
        settings["kcpSettings"] = kcp
    elif network == "tcp" and (server.header_type or "").lower() == "http":
        settings["rawSettings"] = {
            "header": {
                "type": "http",
                "request": {
                    "path": [p for p in path.split(",") if p] or ["/"],
                    "headers": {"Host": [h for h in (server.host_header or server.host).split(",") if h]},
                },
            }
        }
    return settings


def _xray_outbound(server: PublicServer) -> Optional[dict]:
    proto = (server.protocol or "").lower()
    try:
        port_int = int(server.port)
    except ValueError:
        return None
    if not (1 <= port_int <= 65535):
        return None

    if proto in ("vless", "vmess", "trojan"):
        stream = _xray_stream_settings(server)
        if stream is None:
            return None
    if proto == "vless":
        if not server.uuid:
            return None
        user = {"id": server.uuid, "encryption": server.encryption or "none"}
        if server.flow:
            user["flow"] = server.flow
        return {
            "protocol": "vless",
            "settings": {"vnext": [{"address": server.host, "port": port_int, "users": [user]}]},
            "streamSettings": stream,
        }
    if proto == "vmess":
        if not server.uuid:
            return None
        sec = (server.cipher or "auto").lower()
        if sec not in ("auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"):
            sec = "auto"
        return {
            "protocol": "vmess",
            "settings": {"vnext": [{
                "address": server.host, "port": port_int,
                "users": [{"id": server.uuid, "security": sec}],
            }]},
            "streamSettings": stream,
        }
    if proto == "trojan":
        if not server.password:
            return None
        return {
            "protocol": "trojan",
            "settings": {"servers": [{"address": server.host, "port": port_int, "password": server.password}]},
            "streamSettings": stream,
        }
    if proto == "ss":
        if not server.password or server.cipher not in SS_SUPPORTED_CIPHERS or server.plugin:
            return None
        return {
            "protocol": "shadowsocks",
            "settings": {"servers": [{
                "address": server.host, "port": port_int,
                "method": server.cipher, "password": server.password,
            }]},
        }
    if proto == "socks":
        srv: dict = {"address": server.host, "port": port_int}
        if server.uuid:
            srv["users"] = [{"user": server.uuid, "pass": server.password}]
        return {"protocol": "socks", "settings": {"servers": [srv]}}
    if proto == "hysteria2":
        stream = {
            "network": "hysteria",
            "security": "tls",
            "tlsSettings": _tls_settings(server, ["h3"]),
            "hysteriaSettings": {"version": 2, "auth": server.password},
        }
        if server.obfs:
            if server.obfs != "salamander" or not server.obfs_password:
                return None
            stream["finalmask"] = {"udp": [{
                "type": "salamander", "settings": {"password": server.obfs_password},
            }]}
        return {
            "protocol": "hysteria",
            "settings": {"version": 2, "address": server.host, "port": port_int},
            "streamSettings": stream,
        }
    if proto == "wireguard":
        addresses = [a.strip() for a in unquote(server.wg_address or "").split(",") if a.strip()]
        if not addresses:
            addresses = ["172.16.0.2/32"]
        addresses = [a if "/" in a else (a + ("/128" if ":" in a else "/32")) for a in addresses]
        peer: dict = {
            "publicKey": unquote(server.public_key),
            "endpoint": (f"[{server.host}]" if ":" in server.host else server.host) + f":{port_int}",
        }
        if server.wg_psk:
            peer["preSharedKey"] = unquote(server.wg_psk)
        out: dict = {
            "protocol": "wireguard",
            "settings": {
                "secretKey": unquote(server.password),
                "address": addresses,
                "peers": [peer],
                "noKernelTun": True,
                "mtu": int(server.wg_mtu) if (server.wg_mtu or "").isdigit() else 1280,
            },
        }
        reserved = [int(x) for x in re.findall(r"\d+", unquote(server.wg_reserved or ""))]
        if len(reserved) == 3 and all(0 <= x <= 255 for x in reserved):
            out["settings"]["reserved"] = reserved
        return out
    return None


def _xray_config(server: PublicServer, socks_port: int) -> Optional[dict]:
    """Generate a minimal xray config for the given server, or None if
    the server has missing fields the engine can't tolerate.
    """
    outbound = _xray_outbound(server)
    if outbound is None:
        return None
    outbound["tag"] = "out"
    return {
        "log": {"loglevel": "none"},
        "inbounds": [{
            "port": socks_port,
            "listen": "127.0.0.1",
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False},
            "tag": "socks-in",
        }],
        "outbounds": [outbound],
    }


async def _wait_port(port: int, proc: asyncio.subprocess.Process, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.returncode is not None:
            return False
        try:
            _, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), timeout=0.5)
            w.close()
            return True
        except Exception:
            await asyncio.sleep(0.1)
    return False


async def _xray_curl_test(socks_port: int) -> Optional[int]:
    """Try every connectivity-check target through the SOCKS proxy until
    one succeeds.  Returns latency in ms on success, None on full failure.
    """
    for target in XRAY_TEST_TARGETS:
        start = time.monotonic()
        try:
            proc = await asyncio.create_subprocess_exec(
                "curl",
                "-sS", "-o", "/dev/null", "-w", "%{http_code}",
                "--socks5-hostname", f"127.0.0.1:{socks_port}",
                "--max-time", str(int(XRAY_TEST_TIMEOUT_S)),
                target,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=XRAY_TEST_TIMEOUT_S + 1.0)
            elapsed_ms = int((time.monotonic() - start) * 1000)
            code = stdout.decode("ascii", errors="ignore").strip()
            if code in ("200", "204"):
                return max(1, elapsed_ms)
        except Exception:
            continue
    return None


async def xray_probe(server: PublicServer) -> Optional[int]:
    """Stage-2 probe: spin up xray with this server as outbound, fetch a
    connectivity-check URL through the resulting SOCKS proxy, return
    the elapsed time in ms.  Returns None on any failure.
    """
    if XRAY_BINARY is None:
        return None
    socks_port = _find_free_port()
    config = _xray_config(server, socks_port)
    if config is None:
        return None

    fd, config_path = tempfile.mkstemp(suffix=".json", prefix="xray-probe-")
    proc: Optional[asyncio.subprocess.Process] = None
    try:
        os.write(fd, json.dumps(config).encode("utf-8"))
        os.close(fd)
        try:
            proc = await asyncio.create_subprocess_exec(
                XRAY_BINARY, "run", "-c", config_path,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
        except (FileNotFoundError, OSError):
            return None
        if not await _wait_port(socks_port, proc, XRAY_STARTUP_TIMEOUT_S):
            return None
        try:
            return await asyncio.wait_for(_xray_curl_test(socks_port), timeout=XRAY_OVERALL_TIMEOUT_S)
        except asyncio.TimeoutError:
            return None
    except Exception as e:
        logging.debug("xray_probe %s: %s", server.host, e)
        return None
    finally:
        if proc is not None and proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            try:
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            except asyncio.TimeoutError:
                pass
        try:
            os.unlink(config_path)
        except OSError:
            pass


def xray_check_configs(servers: List[PublicServer]) -> None:
    """Debug helper (--check-configs): run `xray run -test` on the config
    generated for each server and log the ones the engine rejects."""
    import subprocess
    bad = 0
    for s in servers:
        cfg = _xray_config(s, 10808)
        if cfg is None:
            continue
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(cfg, f)
            path = f.name
        try:
            r = subprocess.run([XRAY_BINARY, "run", "-test", "-c", path],
                               capture_output=True, text=True, timeout=20)
            if r.returncode != 0:
                bad += 1
                logging.warning("xray rejected %s %s:%s — %s", s.protocol, s.host, s.port,
                                (r.stdout + r.stderr).strip().splitlines()[-1:])
        finally:
            os.unlink(path)
    logging.info("config check: %d/%d rejected", bad, len(servers))


# ---------------------------------------------------------------------------
# GeoIP fallback for servers whose remark has no country.
# ---------------------------------------------------------------------------
class GeoIP:
    def __init__(self) -> None:
        self.reader = None

    async def load(self, session: "aiohttp.ClientSession") -> None:
        if maxminddb is None:
            logging.warning("maxminddb not installed — GeoIP fallback disabled")
            return
        for url in GEOIP_URLS:
            try:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=60)) as resp:
                    if resp.status != 200:
                        continue
                    data = await resp.read()
                self.reader = maxminddb.open_database(io.BytesIO(data), mode=maxminddb.MODE_FD)
                logging.info("GeoIP database loaded from %s", url)
                return
            except Exception as e:
                logging.warning("GeoIP download failed: %s — %s", url, e)

    def lookup(self, ip: str) -> Optional[str]:
        if self.reader is None or not ip:
            return None
        try:
            rec = self.reader.get(ip)
        except Exception:
            return None
        if not rec:
            return None
        country = rec.get("country") or rec.get("registered_country") or {}
        cc = country.get("iso_code")
        return cc.upper() if cc else None


async def _resolve(host: str) -> Optional[str]:
    if _is_ip(host):
        return host
    try:
        infos = await asyncio.wait_for(
            asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM), timeout=3.0
        )
        return infos[0][4][0] if infos else None
    except Exception:
        return None


async def fill_countries(servers: List[PublicServer], geo: GeoIP) -> None:
    """Fill country/flag from GeoIP where the remark carried none.  The
    remark-based guess wins when present (it reflects where the operator
    says the exit is, which survives CDN fronting)."""
    if geo.reader is None:
        return
    sem = asyncio.Semaphore(100)

    async def one(s: PublicServer) -> None:
        if s.country and s.country.lower() != "unknown":
            return
        async with sem:
            ip = await _resolve(s.host)
        cc = geo.lookup(ip) if ip else None
        if cc:
            s.country = _country_for_cc(cc)
            s.flag = _flag_for_cc(cc)

    await asyncio.gather(*(one(s) for s in servers))


# ---------------------------------------------------------------------------
# Pipeline.
# ---------------------------------------------------------------------------
async def fetch_source(session: aiohttp.ClientSession, url: str) -> str:
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=SOURCE_FETCH_TIMEOUT)) as resp:
            if resp.status != 200:
                logging.warning("source HTTP %s: %s", resp.status, url)
                return ""
            if (resp.content_length or 0) > SOURCE_MAX_BYTES:
                logging.warning("source too large (%s bytes), skipped: %s", resp.content_length, url)
                return ""
            data = await resp.content.read(SOURCE_MAX_BYTES + 1)
            if len(data) > SOURCE_MAX_BYTES:
                logging.warning("source too large, skipped: %s", url)
                return ""
            return data.decode("utf-8", errors="replace")
    except Exception as e:
        logging.warning("source failed: %s — %s", url, e)
        return ""


def bucket_of(server: PublicServer) -> str:
    if server.protocol == "vless" and (server.security or "").lower() == "reality":
        return "vless-reality"
    return server.protocol


def _is_publicly_routable(host: str) -> bool:
    if not host or host == "localhost" or "example" in host or host.endswith(".local"):
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return "." in host
    return ip.is_global


def _usable(server: PublicServer) -> bool:
    """Cheap static checks — drop entries no client could ever connect to."""
    if server.protocol not in SUPPORTED_PROTOCOLS:
        return False
    if not server.port.isdigit() or not (1 <= int(server.port) <= 65535):
        return False
    if not _is_publicly_routable(server.host):
        return False
    p = server.protocol
    if p in ("vmess", "vless"):
        try:
            uuid_mod.UUID(server.uuid)
        except (ValueError, AttributeError, TypeError):
            # VLESS also accepts any 1-30 byte string mapped to a UUIDv5.
            if not (p == "vless" and 0 < len(server.uuid) <= 30):
                return False
    if (server.security or "").lower() not in ("", "none", "tls", "reality"):
        return False
    if p in ("vmess", "vless", "trojan"):
        if _normalize_network(server.network) not in ("tcp", "ws", "grpc", "xhttp", "httpupgrade", "kcp"):
            return False
        if (server.security or "").lower() == "reality" and not server.public_key:
            return False
    if p == "trojan" and not server.password:
        return False
    if p == "ss" and (server.cipher not in SS_SUPPORTED_CIPHERS or server.plugin or not server.password):
        return False
    if p == "hysteria2" and server.obfs and server.obfs != "salamander":
        return False
    return True


def balance(servers: List[PublicServer], limit: int) -> List[PublicServer]:
    """Round-robin across protocol buckets (each sorted by ping) so every
    protocol is represented in the final list instead of the most common
    one taking every slot."""
    def ping_of(s: PublicServer) -> int:
        try:
            return int(s.ping.replace("ms", ""))
        except ValueError:
            return 99999

    buckets: dict = {}
    for s in servers:
        buckets.setdefault(bucket_of(s), []).append(s)
    for b in buckets.values():
        b.sort(key=ping_of)
    out: List[PublicServer] = []
    idx = 0
    while len(out) < limit and any(idx < len(b) for b in buckets.values()):
        for name in sorted(buckets):
            b = buckets[name]
            if idx < len(b) and len(out) < limit:
                out.append(b[idx])
        idx += 1
    out.sort(key=ping_of)
    return out


def _protocol_summary(servers: Iterable[PublicServer]) -> str:
    counts: dict = {}
    for s in servers:
        counts[bucket_of(s)] = counts.get(bucket_of(s), 0) + 1
    return ", ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "none"


async def collect_candidates(session: aiohttp.ClientSession) -> List[PublicServer]:
    sem = asyncio.Semaphore(SOURCE_FETCH_CONCURRENCY)

    async def get(url: str) -> str:
        async with sem:
            return await fetch_source(session, url)

    texts = await asyncio.gather(*(get(u) for u in API_SOURCES))
    seen: Set[str] = set()
    buckets: dict = {}
    ok_sources = 0
    for text in texts:
        if not text:
            continue
        ok_sources += 1
        for server in parse_subscription(text):
            if not _usable(server):
                continue
            if server.flag in SKIP_FLAGS or server.country.lower() == "israel":
                continue
            key = f"{server.protocol}|{server.host.lower()}|{server.port}"
            if key in seen:
                continue
            seen.add(key)
            buckets.setdefault(bucket_of(server), []).append(server)

    logging.info("fetched %d/%d sources; unique usable candidates: %s",
                 ok_sources, len(API_SOURCES),
                 ", ".join(f"{k}={len(v)}" for k, v in sorted(buckets.items())))

    # Shuffle within each bucket so the cap samples every source rather
    # than whichever came first, and successive runs surface different
    # servers.
    candidates: List[PublicServer] = []
    for name, items in buckets.items():
        random.shuffle(items)
        cap = MAX_CANDIDATES_PER_BUCKET
        if name == "wireguard":
            cap = MAX_UNPROBED_PER_BUCKET
        candidates.extend(items[:cap])
    random.shuffle(candidates)
    return candidates


async def main_async(output_path: str, limit: int, check_configs: bool = False) -> int:
    logging.info("starting prober — limit=%d, concurrency=%d, protocols=%s",
                 limit, PROBE_CONCURRENCY, ",".join(SUPPORTED_PROTOCOLS))
    # aioquic leaves "Future exception was never retrieved" noise behind for
    # every unreachable QUIC server; it is expected, so keep it out of the log.
    loop = asyncio.get_running_loop()

    def _quiet(lp, ctx):
        if isinstance(ctx.get("exception"), (ConnectionError, OSError, asyncio.TimeoutError)):
            return
        lp.default_exception_handler(ctx)

    loop.set_exception_handler(_quiet)
    headers = {"User-Agent": "Mozilla/5.0"}
    geo = GeoIP()
    async with aiohttp.ClientSession(headers=headers) as session:
        candidates, _ = await asyncio.gather(collect_candidates(session), geo.load(session))

    logging.info("probing %d candidates (%s)", len(candidates), _protocol_summary(candidates))

    if check_configs and XRAY_BINARY:
        xray_check_configs(candidates[:2000])
        return 0

    # ---- Stage 1: per-protocol wire-level handshake ----
    sem = asyncio.Semaphore(PROBE_CONCURRENCY)
    stage1: dict = {}
    unprobed_count: dict = {}
    progress = {"done": 0}

    async def probe_one(server: PublicServer) -> None:
        b = bucket_of(server)
        if len(stage1.get(b, [])) >= MAX_STAGE1_PER_BUCKET:
            return
        async with sem:
            if len(stage1.get(b, [])) >= MAX_STAGE1_PER_BUCKET:
                return
            ping = await probe(server)
            progress["done"] += 1
            if progress["done"] % 2000 == 0:
                logging.info("Stage 1 progress: %d/%d probed (%s)", progress["done"], len(candidates),
                             _protocol_summary(s for v in stage1.values() for s in v))
            if ping is None:
                return
            if server.stage1_skipped:
                if unprobed_count.get(b, 0) >= MAX_UNPROBED_PER_BUCKET:
                    return
                unprobed_count[b] = unprobed_count.get(b, 0) + 1
            server.ping = f"{ping}ms"
            server.status = "online"
            stage1.setdefault(b, []).append(server)

    await asyncio.gather(*(probe_one(s) for s in candidates))
    survivors = [s for v in stage1.values() for s in v]
    logging.info("Stage 1: %d survivors (%s)", len(survivors), _protocol_summary(survivors))

    # ---- Stage 2: real V2Ray engine verification via xray-core ----
    if XRAY_BINARY is None:
        logging.warning(
            "xray binary not found on PATH — skipping Stage 2 (real engine verification). "
            "Install xray-core v26+ for V2RAY NG-grade accuracy (see the workflow)."
        )
        verified = [s for s in survivors if not s.stage1_skipped]
    else:
        logging.info("Stage 2: verifying %d survivors with %s (concurrency=%d)",
                     len(survivors), XRAY_BINARY, XRAY_CONCURRENCY)
        verified = []
        xray_sem = asyncio.Semaphore(XRAY_CONCURRENCY)
        progress2 = {"done": 0}

        async def xray_verify(server: PublicServer) -> None:
            async with xray_sem:
                ping = await xray_probe(server)
                progress2["done"] += 1
                if progress2["done"] % 200 == 0:
                    logging.info("Stage 2 progress: %d/%d (%s)", progress2["done"], len(survivors),
                                 _protocol_summary(verified))
                if ping is not None:
                    # Actual end-to-end latency through the tunnel.
                    server.ping = f"{ping}ms"
                    server.status = "online"
                    verified.append(server)

        await asyncio.gather(*(xray_verify(s) for s in survivors))
        logging.info("Stage 2: %d / %d passed the real engine test (%s)",
                     len(verified), len(survivors), _protocol_summary(verified))

    # Country fallback via GeoIP, then the client-side filters.
    await fill_countries(verified, geo)
    verified = [
        s for s in verified
        if s.flag not in SKIP_FLAGS and s.country.lower() not in SKIP_COUNTRY_NAMES
    ]

    final = balance(verified, limit)
    payload = [s.as_dict() for s in final]
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
        f.write("\n")
    logging.info("wrote %d verified servers to %s (%s)", len(payload), output_path, _protocol_summary(final))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--output", default="v2ray-verified.json",
                        help="output JSON path (default: v2ray-verified.json)")
    parser.add_argument("--limit", type=int, default=MAX_WORKING,
                        help="maximum verified servers to keep (default: %d)" % MAX_WORKING)
    parser.add_argument("--check-configs", action="store_true",
                        help="debug: validate generated xray configs with `xray run -test` and exit")
    parser.add_argument("--verbose", "-v", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )
    # aioquic logs every connection open/close at INFO.
    logging.getLogger("quic").setLevel(logging.WARNING)
    return asyncio.run(main_async(args.output, args.limit, args.check_configs))


if __name__ == "__main__":
    sys.exit(main())
