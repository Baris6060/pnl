#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
BSorgu — Tek Dosya Python Sunucusu (Wispbyte uyumlu)
=====================================================
Bu dosya sitenin tamamını (HTML) + API'yi tek başına içerir.
Ekstra hiçbir şeye gerek yok: sadece bu dosyayı yükle ve çalıştır.

    python main.py

Port ayarı (3 yoldan biri yeterli):
  1) Aşağıdaki PORT_DEGERI değişkenini düzenle.
  2) Ortam değişkeni ver:          PORT=9146 python main.py
  3) Argüman ver:                   python main.py 9146   (veya --port 9146)
Wispbyte paneli PORT / SERVER_PORT env'i gönderirse o öncelikli olur.
Host her zaman 0.0.0.0'dır, port 9146. Siteye https://bsorgu.wisp.uno adresinden (portsuz) girilir; 9146 sadece sunucunun içeride dinlediği porttur.

API (GET — cevap direkt JSON):
  Normal sorgular : /api/query?tip=adsoyad&ad=Ahmet&soyad=Yilmaz&il=Bursa&ilce=Osmangazi
                    /api/query?tip=tc&tc=12345678901
                    /api/query?tc=12345678901                 (kısa yol)
                    /api/query?adsoyad=Ahmet%20Yilmaz       (kısa yol)
  OSINT sorgular  : /api/osint?type=ip&query=1.1.1.1
                    /api/osint/ip?query=1.1.1.1               (kısa yol)
  Endpoint listesi: /api

Upstream'ler (sitenin eskiden kullandığı worker'lar — aynen korunur):
  Normal sorgular -> MAYTO_URL / BUNE_URL env'i, yoksa bune.bsorgu.workers.dev
                     (?tip=...&tc=... şemasını konuşur; mayto.pro cevabını iletir)
  OSINT          -> ARAS_API_URL env'i, yoksa arasbyte-api.arasosint.workers.dev/api
  Site (giris/chat/admin) -> tarayici /w uzerinden bu sunucuya gider, proxy LOG_WORKER_URL env'ine iletir
Sadece Python standart kütüphanesi kullanılır, pip install gerekmez.
"""
import ipaddress
import json
import os
import re
import time
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# --------------------------------------------------------------------------
# Ayarlar
# --------------------------------------------------------------------------
HOST = "0.0.0.0"
PORT_DEGERI = 9146  # <-- Sunucunun dinleyecegi port (domain bu porta proxy'ler, URL'de port gorunmez)

_env_port = os.environ.get("PORT") or os.environ.get("SERVER_PORT") or os.environ.get("WISPBYTE_PORT")
PORT = int(_env_port) if _env_port and str(_env_port).isdigit() else PORT_DEGERI
BASE_URL = "https://bsorgu.wisp.uno"  # <-- Ana domainin (PORT YOK — domain 9146'ya yonleniyor)
SPECIAL_ADMIN_IP = "78.154.103.62"  # <-- EASTER EGG: bu IP'den girilirse ozel admin paneli acilir
SPECIAL_ADMIN_IPS = [SPECIAL_ADMIN_IP]  # <-- birden fazla ozel admin icin listeye IP ekle: ["1.2.3.4", "5.6.7.8"]
CF_RANGES = ("173.245.48.0/20","103.21.244.0/22","103.22.200.0/22","103.31.4.0/22",
             "141.101.64.0/18","108.162.192.0/18","190.93.240.0/20","188.114.96.0/20",
             "197.234.240.0/22","198.41.128.0/17","162.158.0.0/15","104.16.0.0/13",
             "104.24.0.0/14","172.64.0.0/13","131.0.72.0/22")
CF_NETS = [ipaddress.ip_network(r) for r in CF_RANGES]

# --- Ozel admin sohbeti (sadece ozel IP'ler erisebilir, dosyada saklanir) ---
OZEL_CHAT_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ozel_sohbet.json")
OZEL_CHAT = []
OZEL_CHAT_LOCK = threading.Lock()
OZEL_CHAT_SEQ = [0]
def _ozel_chat_load():
    global OZEL_CHAT
    try:
        with open(OZEL_CHAT_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, list):
            OZEL_CHAT = [m for m in data if isinstance(m, dict)][-300:]
            OZEL_CHAT_SEQ[0] = max([int(m.get("id", 0)) for m in OZEL_CHAT] or [0])
    except Exception:
        OZEL_CHAT = []
def _ozel_chat_save():
    try:
        tmp = OZEL_CHAT_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(OZEL_CHAT[-300:], f, ensure_ascii=False)
        os.replace(tmp, OZEL_CHAT_FILE)
    except Exception:
        pass
_ozel_chat_load()
KING_USERNAME = os.environ.get("KING_USERNAME", "baris")  # backend yetkisi icin gercek kral kullanici adi

# Normal sorgu upstream'i (bune worker -> mayto.pro cevabı). MAYTO_URL ile değiştirilebilir.
NORMAL_UPSTREAM = (
    os.environ.get("MAYTO_URL")
    or os.environ.get("BUNE_URL")
    or "https://bune.bsorgu.workers.dev"
)
# OSINT upstream'i (arasbyte worker)
OSINT_UPSTREAM = os.environ.get("ARAS_API_URL") or "https://arasbyte-api.arasosint.workers.dev/api"
# Giris/chat/admin worker'i — tarayici artik buraya /w proxy'siyle gider (CORS/adres sorunu olmaz)
LOG_UPSTREAM = os.environ.get("LOG_WORKER_URL") or "https://bsorgu-logs.bsorgu.workers.dev"
TIMEOUT = 60  # saniye

# --------------------------------------------------------------------------
# Sorgu tanımları:  tip -> (zorunlu parametreler, opsiyonel parametreler)
# --------------------------------------------------------------------------
NORMAL_TIPS = {
    "adsoyad": (["ad"], ["soyad", "il", "ilce"]),
    "tc": (["tc"], []),
    "tcgsm": (["tc"], []),
    "gsmtc": (["gsm"], []),
    "adres": (["tc"], []),
    "aile": (["tc"], []),
    "sulale": (["tc"], []),
    "tcpro": (["tc"], []),
    "detaytc": (["tc"], []),
    "isyeri": (["tc"], []),
    "tapu": (["tc"], []),
}
OSINT_TIPS = {
    "discord": (["query"], []),
    "email": (["query"], []),
    "phone": (["query"], []),
    "ip": (["query"], []),
}
SAMPLES = {
    "ad": "Ahmet", "soyad": "Yilmaz", "il": "Bursa", "ilce": "Osmangazi",
    "tc": "12345678901", "gsm": "5551234567",
    "discord": "1142874336114516081", "email": "ornek@gmail.com",
    "phone": "+905551234567", "ip": "1.1.1.1", "query": "1.1.1.1",
}
PARAM_ALIASES = {"tckn": "tc", "kimlik": "tc", "telefon": "gsm", "tel": "gsm"}
TC_LIKE = {"tc", "gsm"}


class ApiError(Exception):
    def __init__(self, status, payload):
        super().__init__(payload.get("error", "hata"))
        self.status = status
        self.payload = payload


def clean(value):
    return str(value or "").strip()


def flatten(qs):
    """parse_qs çıktısını {k: ilk_değer} sözlüğüne çevirir."""
    return {k: (v[0] if v else "") for k, v in qs.items()}


def normal_example(tip):
    required, optional = NORMAL_TIPS[tip]
    parts = ["tip=" + tip] + ["%s=%s" % (k, SAMPLES.get(k, "")) for k in required + optional]
    return "/api/query?" + "&".join(parts)


def osint_example(tip):
    return "/api/osint?type=%s&query=%s" % (tip, urllib.parse.quote(SAMPLES.get(tip, "")))


def resolve_normal_tip(q, forced=None):
    if forced:
        tip = forced.strip().lower()
        if tip in NORMAL_TIPS:
            return tip
        raise ApiError(404, {"ok": False, "error": "Bilinmeyen sorgu tipi: " + tip,
                             "tips": list(NORMAL_TIPS)})
    tip = clean(q.get("tip")).lower()
    if tip:
        if tip in NORMAL_TIPS:
            return tip
        raise ApiError(404, {"ok": False, "error": "Bilinmeyen sorgu tipi: " + tip,
                             "tips": list(NORMAL_TIPS)})
    # Kısa yollar: /api/query?tcpro=... , ?ad=... , ?gsm=... , ?tc=...
    for key in ("adsoyad", "tcgsm", "gsmtc", "adres", "aile", "sulale", "tcpro", "detaytc", "isyeri", "tapu"):
        if clean(q.get(key)):
            return key
    if clean(q.get("ad")):
        return "adsoyad"
    if clean(q.get("gsm")) or clean(q.get("telefon")) or clean(q.get("tel")):
        return "gsmtc"
    if clean(q.get("tc")) or clean(q.get("tckn")):
        return "tc"
    raise ApiError(400, {
        "ok": False,
        "error": "tip belirtilmedi. Örn: /api/query?tip=tc&tc=12345678901 veya /api/query?tip=adsoyad&ad=Ahmet",
        "tips": list(NORMAL_TIPS),
        "example": "/api/query?tip=adsoyad&ad=Ahmet&soyad=Yilmaz&il=Bursa&ilce=Osmangazi",
    })


def build_normal_params(tip, q):
    """Doğrulanmış, upstream'e gönderilecek parametreleri kurar (tip dahil)."""
    q = dict(q)
    for alias, canon in PARAM_ALIASES.items():
        if clean(q.get(alias)) and not clean(q.get(canon)):
            q[canon] = q[alias]
    # Kısa yol: ?tcpro=123... / ?gsmtc=555... gibi tipin kendisi parametre olarak geldiyse
    if clean(q.get(tip)):
        if tip == "gsmtc" and not clean(q.get("gsm")):
            q["gsm"] = q[tip]
        elif tip != "adsoyad" and not clean(q.get("tc")):
            q["tc"] = q[tip]
    # Kısa yol: ?adsoyad=Ahmet Yilmaz  ->  ad=Ahmet, soyad=Yilmaz
    if tip == "adsoyad" and clean(q.get("adsoyad")):
        tokens = re.split(r"[\s,]+", clean(q["adsoyad"]))
        tokens = [t for t in tokens if t]
        if tokens and not clean(q.get("ad")):
            q["ad"] = tokens[0]
        if len(tokens) > 1 and not clean(q.get("soyad")):
            q["soyad"] = " ".join(tokens[1:])
    required, optional = NORMAL_TIPS[tip]
    params = {"tip": tip}
    for name in required + optional:
        value = clean(q.get(name))
        if name in TC_LIKE:
            value = value.replace(" ", "").replace("-", "")
        if value:
            params[name] = value
    missing = [r for r in required if r not in params]
    if missing:
        raise ApiError(400, {
            "ok": False,
            "error": "'%s' sorgusu için zorunlu parametre eksik: %s" % (tip, ", ".join(missing)),
            "required": required, "optional": optional, "example": normal_example(tip),
        })
    return params


def resolve_osint_tip(q, forced=None):
    if forced:
        tip = forced.strip().lower()
        if tip in OSINT_TIPS:
            return tip
        raise ApiError(404, {"ok": False, "error": "Bilinmeyen OSINT tipi: " + tip,
                             "types": list(OSINT_TIPS)})
    tip = clean(q.get("type")).lower()
    if tip:
        if tip in OSINT_TIPS:
            return tip
        raise ApiError(404, {"ok": False, "error": "Bilinmeyen OSINT tipi: " + tip,
                             "types": list(OSINT_TIPS)})
    for key in ("discord", "email", "phone", "ip"):
        if clean(q.get(key)):
            return key
    raise ApiError(400, {
        "ok": False,
        "error": "type belirtilmedi. Örn: /api/osint?type=ip&query=1.1.1.1",
        "types": list(OSINT_TIPS),
        "example": "/api/osint?type=ip&query=1.1.1.1",
    })


def build_osint_params(tip, q):
    value = clean(q.get("query")) or clean(q.get("q")) or clean(q.get(tip)) or clean(q.get("value"))
    if not value and tip == "phone":
        value = clean(q.get("gsm")) or clean(q.get("telefon"))
    if not value:
        raise ApiError(400, {
            "ok": False,
            "error": "'%s' sorgusu için 'query' parametresi zorunlu. Örn: %s" % (tip, osint_example(tip)),
            "required": ["query"], "example": osint_example(tip),
        })
    return {"type": tip, "query": value}


def proxy_get(base_url, params):
    """Upstream'e GET atar, (status, body's) döner. HTTP hatasında da gövdeyi aynen geçirir."""
    sep = "&" if "?" in base_url else "?"
    url = base_url.rstrip("/") + sep + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, method="GET", headers={
        "Accept": "application/json",
        "User-Agent": "BSorguPython/1.0 (Wispbyte)",
    })
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:  # upstream hata kodu + gövdesi olduğu gibi iletilir
        try:
            return e.code, e.read()
        except Exception:
            return e.code, b""
    except Exception as e:
        p = urllib.parse.urlparse(url)
        raise ApiError(502, {
            "ok": False,
            "error": "Upstream servise ulaşılamadı: " + str(e),
            "upstream": "%s://%s" % (p.scheme, p.netloc),
        })


def proxy_request(method, url, body=None, headers=None):
    headers = dict(headers or {})
    # Python-urllib varsayilan UA'si Cloudflare tarafindan bloklaniyor (403/1010) — bu yuzden UA set ediyoruz
    headers.setdefault("User-Agent", "BSorguPython/1.0 (Wispbyte)")
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            return resp.status, resp.read(), resp.headers.get("Content-Type") or "application/json; charset=utf-8"
    except urllib.error.HTTPError as e:
        try:
            data = e.read()
        except Exception:
            data = b""
        ctype = e.headers.get("Content-Type") if e.headers else None
        return e.code, data, ctype or "application/json; charset=utf-8"
    except Exception as e:
        p = urllib.parse.urlparse(url)
        raise ApiError(502, {
            "ok": False,
            "error": "Upstream servise ulaşılamadı: " + str(e),
            "upstream": "%s://%s" % (p.scheme, p.netloc),
        })


def _result_for_log(body):
    """Upstream cevabini loga yazilacak JSON'a cevirir (degilse metin)."""
    try:
        return json.loads(body.decode("utf-8", "replace"))
    except Exception:
        return {"raw": body.decode("utf-8", "replace")[:4000]}


def _send_log_bg(log_type, params, result, client_ip="", username="-api-"):
    """API cagrisini arka planda log worker'ina yazar (istegi bekletmez).

    Worker 'type' alanini dogrular — sadece gercek sorgu tiplerini kabul eder
    (ornegin 'api-tc' reddedilir). Bu yuzden type=gercek tip yazilir,
    API'den geldigi username='-api-' ile isaretlenir. IP, girdi alanina
    ve X-Forwarded-For header'ina eklenir.
    """
    try:
        inp = dict(params)
        if client_ip:
            inp["ip"] = client_ip
        payload = json.dumps(
            {"type": log_type, "input": inp, "result": result, "username": username},
            ensure_ascii=False,
        ).encode("utf-8")
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if client_ip:
            headers["X-Forwarded-For"] = client_ip
            headers["X-Real-IP"] = client_ip
        status, body, _ctype = proxy_request("POST", LOG_UPSTREAM.rstrip("/") + "/log", body=payload, headers=headers)
        if status >= 400:
            print("API log reddedildi:", log_type, status, body[:200], flush=True)
    except Exception as e:
        print("API log gönderilemedi:", log_type, e, flush=True)


def log_api(log_type, params, result, client_ip="", username="-api-"):
    threading.Thread(target=_send_log_bg, args=(log_type, params, result, client_ip, username), daemon=True).start()


def api_info():
    return {
        "ok": True,
        "service": "BSorgu API",
        "base_url": BASE_URL,
        "usage": "GET /api/query?tip=adsoyad&ad=Ahmet&soyad=Yilmaz&il=Bursa&ilce=Osmangazi",
        "normal": {
            tip: {"required": req, "optional": opt, "example": normal_example(tip)}
            for tip, (req, opt) in NORMAL_TIPS.items()
        },
        "osint": {
            tip: {"required": req, "optional": opt, "example": osint_example(tip)}
            for tip, (req, opt) in OSINT_TIPS.items()
        },
        "shortcuts": [
            "/api/query?tc=12345678901",
            "/api/query?adsoyad=Ahmet%20Yilmaz&il=Bursa",
            "/api/query?gsm=5551234567",
            "/api/tcpro?tc=12345678901",
            "/api/osint/ip?query=1.1.1.1",
            "/api/osint?email=ornek@gmail.com",
        ],
    }


INDEX_HTML = r'''
<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
<meta name="theme-color" content="#05060f">
<title>BSorgu — Güvenli Sorgu Sistemi</title>
<meta name="robots" content="noindex, nofollow">
<script src="https://cdn.jsdelivr.net/npm/@fingerprintjs/fingerprintjs@4/dist/fp.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/@supabase/supabase-js@2"></script>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=Space+Grotesk:wght@500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<style>
:root {
    --text:#eef1ff;--muted:#99a2c4;--dim:#6b7499;--line:rgba(146,132,255,.16);
    --violet:#8b6cff;--cyan:#3ad7ff;--mint:#3fe3b3;--gold:#ffd700;
    --grad:linear-gradient(120deg,#8b6cff 0%,#5b7cff 48%,#3ad7ff 100%);
    --radius:22px;
    --i-user:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2'/%3E%3Ccircle cx='12' cy='7' r='4'/%3E%3C/svg%3E");
    --i-idcard:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Crect x='2.5' y='5' width='19' height='14' rx='3'/%3E%3Ccircle cx='8.5' cy='11' r='2'/%3E%3Cpath d='M5.5 16c.6-1.5 1.8-2.3 3-2.3s2.4.8 3 2.3'/%3E%3Cpath d='M15 10h4M15 13.5h3'/%3E%3C/svg%3E");
    --i-phone-out:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M15.5 2h-7A2.5 2.5 0 0 0 6 4.5v15A2.5 2.5 0 0 0 8.5 22h7a2.5 2.5 0 0 0 2.5-2.5v-15A2.5 2.5 0 0 0 15.5 2z'/%3E%3Cpath d='M9.5 8.5h5M13 6.7l1.8 1.8-1.8 1.8'/%3E%3C/svg%3E");
    --i-phone-in:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M15.5 2h-7A2.5 2.5 0 0 0 6 4.5v15A2.5 2.5 0 0 0 8.5 22h7a2.5 2.5 0 0 0 2.5-2.5v-15A2.5 2.5 0 0 0 15.5 2z'/%3E%3Cpath d='M14.5 8.5h-5M11 6.7 9.2 8.5 11 10.3'/%3E%3C/svg%3E");
    --i-pin:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M12 21s7-5.6 7-11a7 7 0 1 0-14 0c0 5.4 7 11 7 11z'/%3E%3Ccircle cx='12' cy='10' r='2.6'/%3E%3C/svg%3E");
    --i-home:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M3 10.5 12 3l9 7.5'/%3E%3Cpath d='M5.5 9.6V20.5h13V9.6'/%3E%3Cpath d='M10 20.5v-5.5h4v5.5'/%3E%3C/svg%3E");
    --i-doc:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z'/%3E%3Cpath d='M14 3v5h5'/%3E%3Cpath d='M9 13h6M9 17h4'/%3E%3C/svg%3E");
    --i-users:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Ccircle cx='9' cy='8' r='3'/%3E%3Cpath d='M3 20c0-3.3 2.7-5 6-5s6 1.7 6 5'/%3E%3Cpath d='M16 5.6a3 3 0 0 1 0 5.8'/%3E%3Cpath d='M17.5 14.5c2 .6 3.5 2.3 3.5 5'/%3E%3C/svg%3E");
    --i-tree:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M12 4.5v3M12 7.5 7.5 11M12 7.5 16.5 11'/%3E%3Ccircle cx='12' cy='3' r='1.6'/%3E%3Ccircle cx='7.5' cy='11.6' r='1.6'/%3E%3Ccircle cx='16.5' cy='11.6' r='1.6'/%3E%3Cpath d='M7.5 13.2v3.3M16.5 13.2v3.3M7.5 16.5h9'/%3E%3C/svg%3E");
    --i-search:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.9' stroke-linecap='round' stroke-linejoin='round'%3E%3Ccircle cx='11' cy='11' r='7'/%3E%3Cpath d='m20.5 20.5-4-4'/%3E%3C/svg%3E");
    --i-list:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.9' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01'/%3E%3C/svg%3E");
    --i-map:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='m9 4-6 2.5v13L9 17l6 2.5 6-2.5v-13L15 6.5z'/%3E%3Cpath d='M9 4v13M15 6.5v13'/%3E%3C/svg%3E");
    --i-city:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M4 21V5a2 2 0 0 1 2-2h6a2 2 0 0 1 2 2v16'/%3E%3Cpath d='M14 9.5h4a2 2 0 0 1 2 2V21'/%3E%3Cpath d='M3 21h18'/%3E%3Cpath d='M7.5 7.5h1.5M7.5 11.5h1.5M7.5 15.5h1.5'/%3E%3C/svg%3E");
    --i-copy:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Crect x='9' y='9' width='11' height='11' rx='2.5'/%3E%3Cpath d='M15 5.5A2.5 2.5 0 0 0 12.5 3H6.5A2.5 2.5 0 0 0 4 5.5v6A2.5 2.5 0 0 0 6.5 14'/%3E%3C/svg%3E");
    --i-lock:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Crect x='4.5' y='10' width='15' height='10.5' rx='2.5'/%3E%3Cpath d='M8 10V7.5a4 4 0 0 1 8 0V10'/%3E%3C/svg%3E");
    --i-close:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='2' stroke-linecap='round'%3E%3Cpath d='m6 6 12 12M18 6 6 18'/%3E%3C/svg%3E");
    --i-refresh:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M20 11a8 8 0 1 0-.6 4'/%3E%3Cpath d='M20 4v7h-7'/%3E%3C/svg%3E");
    --i-download:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M12 3v12'/%3E%3Cpath d='m7.5 11 4.5 4.5L16.5 11'/%3E%3Cpath d='M4 20h16'/%3E%3C/svg%3E");
    --i-trash:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M4 7h16'/%3E%3Cpath d='M9.5 7V4.5h5V7'/%3E%3Cpath d='M6.5 7l1 13h9l1-13'/%3E%3C/svg%3E");
    --i-crown:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='%23ffd700'%3E%3Cpath d='M2 18h20v2H2zm1-9l4 4 5-7 5 7 4-4-2 9H5z'/%3E%3C/svg%3E");
    --i-history:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.8'%3E%3Cpath d='M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8'/%3E%3Cpath d='M3 3v5h5'/%3E%3Cpath d='M12 7v5l4 2'/%3E%3C/svg%3E");
    --i-message:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z'/%3E%3C/svg%3E");
    --i-bell:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9'/%3E%3Cpath d='M13.73 21a2 2 0 0 1-3.46 0'/%3E%3C/svg%3E");
    --i-reply:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='2' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M9 17H5a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2h-4l-4 4z'/%3E%3Cpath d='M9 10h6M9 13h4'/%3E%3C/svg%3E");
}
*{box-sizing:border-box;margin:0;padding:0}
html{color-scheme:dark;scroll-behavior:smooth}
body{min-height:100vh;overflow-x:hidden;color:var(--text);font-family:"Inter","Segoe UI",system-ui,sans-serif;font-size:15px;line-height:1.5;background:radial-gradient(1100px 680px at 10% -10%,rgba(124,92,255,.22),transparent 60%),radial-gradient(900px 620px at 94% 4%,rgba(58,215,255,.13),transparent 62%),radial-gradient(1000px 720px at 46% 112%,rgba(150,64,255,.16),transparent 62%),linear-gradient(180deg,#05060f 0%,#070a19 42%,#04050e 100%);background-attachment:fixed}
button,input,select,textarea{font:inherit}
button{-webkit-tap-highlight-color:transparent}
::selection{background:rgba(139,108,255,.38);color:#fff}
*::-webkit-scrollbar{width:10px;height:10px}
*::-webkit-scrollbar-track{background:transparent}
*::-webkit-scrollbar-thumb{border:3px solid transparent;border-radius:20px;background-clip:padding-box;background:linear-gradient(180deg,rgba(139,108,255,.65),rgba(58,215,255,.45))}
.ico{display:inline-block;width:18px;height:18px;flex:none;background-color:currentColor;-webkit-mask:var(--m) center/contain no-repeat;mask:var(--m) center/contain no-repeat}
.ico-user{--m:var(--i-user)}.ico-idcard{--m:var(--i-idcard)}.ico-phone-out{--m:var(--i-phone-out)}.ico-phone-in{--m:var(--i-phone-in)}
.ico-pin{--m:var(--i-pin)}.ico-home{--m:var(--i-home)}.ico-doc{--m:var(--i-doc)}.ico-users{--m:var(--i-users)}
.ico-tree{--m:var(--i-tree)}.ico-search{--m:var(--i-search)}.ico-list{--m:var(--i-list)}
.ico-map{--m:var(--i-map)}.ico-city{--m:var(--i-city)}.ico-copy{--m:var(--i-copy)}
.ico-lock{--m:var(--i-lock)}.ico-close{--m:var(--i-close)}
.ico-refresh{--m:var(--i-refresh)}.ico-download{--m:var(--i-download)}.ico-trash{--m:var(--i-trash)}
.ico-crown{--m:var(--i-crown); background-color: var(--gold);}
.ico-history{--m:var(--i-history)}
.ico-message{--m:var(--i-message)}
.ico-bell{--m:var(--i-bell)}
.ico-reply{--m:var(--i-reply)}
/* ARKA PLAN VE ANIMASYONLAR */
.background{position:fixed;inset:0;z-index:-1;overflow:hidden;pointer-events:none}
.aurora{position:absolute;border-radius:50%;filter:blur(120px);opacity:.5}
.aurora.a1{width:620px;height:620px;top:-280px;left:-160px;background:radial-gradient(circle,#7a55ff,transparent 70%);animation:drift1 22s ease-in-out infinite alternate}
.aurora.a2{width:520px;height:520px;top:22%;right:-220px;background:radial-gradient(circle,#147bff,transparent 70%);animation:drift2 26s ease-in-out infinite alternate}
.aurora.a3{width:680px;height:680px;bottom:-340px;left:22%;background:radial-gradient(circle,#a83dff,transparent 70%);animation:drift3 30s ease-in-out infinite alternate}
@keyframes drift1{to{transform:translate(90px,60px) scale(1.14)}}
@keyframes drift2{to{transform:translate(-80px,90px) scale(1.1)}}
@keyframes drift3{to{transform:translate(60px,-70px) scale(1.12)}}
.grid-bg{position:absolute;inset:0;opacity:.5;background-image:linear-gradient(rgba(160,175,255,.07) 1px,transparent 1px),linear-gradient(90deg,rgba(160,175,255,.07) 1px,transparent 1px);background-size:44px 44px;-webkit-mask-image:radial-gradient(ellipse 90% 70% at 50% 0%,#000 10%,transparent 78%);mask-image:radial-gradient(ellipse 90% 70% at 50% 0%,#000 10%,transparent 78%)}
.noise{position:absolute;inset:0;opacity:.05;mix-blend-mode:overlay;background-image:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='180' height='180'%3E%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='.85' numOctaves='3'/%3E%3C/filter%3E%3Crect width='100%25' height='100%25' filter='url(%23n)'/%3E%3C/svg%3E")}
/* TOAST */
#customToast {position: fixed; top: 20px; left: 50%; transform: translateX(-50%) translateY(-100px); padding: 15px 25px; border-radius: 12px; font-weight: 600; font-size: 14px; color: #fff; box-shadow: 0 10px 30px rgba(0,0,0,0.5); z-index: 99999; transition: transform 0.4s cubic-bezier(0.2, 0.9, 0.3, 1), opacity 0.3s; opacity: 0; display: flex; align-items: center; gap: 10px;}
#customToast.show { transform: translateX(-50%) translateY(0); opacity: 1; }
#customToast.success { background: linear-gradient(135deg, #2ed573, #1e90ff); }
#customToast.error { background: linear-gradient(135deg, #ff4757, #ff6b81); }
/* BAN EKRANI */
#banScreen {
    position: fixed; inset: 0; z-index: 2147483647; display: none;
    flex-direction: column; align-items: center; justify-content: center;
    padding: 30px; text-align: center;
    background:
        radial-gradient(900px 600px at 50% 0%, rgba(255,71,87,.18), transparent 65%),
        radial-gradient(700px 500px at 50% 100%, rgba(150,20,40,.22), transparent 65%),
        linear-gradient(180deg, #0a0308 0%, #12040a 50%, #050102 100%);
    font-family: "Inter","Segoe UI",system-ui,sans-serif;
    color: #fff;
}
#banScreen .ban-emoji { font-size: 90px; line-height: 1; margin-bottom: 24px; filter: drop-shadow(0 0 40px rgba(255,71,87,.7)); animation: banPulse 2.4s ease-in-out infinite; }
@keyframes banPulse { 0%,100% { transform: scale(1); opacity: 1; } 50% { transform: scale(1.08); opacity: .85; } }
#banScreen .ban-title {
    font-family: "Space Grotesk", sans-serif;
    font-size: clamp(32px, 7vw, 72px); font-weight: 700;
    letter-spacing: clamp(2px, 0.6vw, 8px); color: #ff4757;
    text-shadow: 0 0 20px rgba(255,71,87,.6), 0 0 60px rgba(255,71,87,.35), 0 4px 12px rgba(0,0,0,.8);
    margin-bottom: 18px; line-height: 1.05;
}
#banScreen .ban-sub { color: #ff8a99; font-size: clamp(13px, 1.6vw, 16px); line-height: 1.7; max-width: 560px; margin-bottom: 24px; opacity: .9; }
#banScreen .ban-reason-box { display: none; margin-bottom: 26px; padding: 14px 26px; border-radius: 14px; background: rgba(255,71,87,.10); border: 1px solid rgba(255,71,87,.35); box-shadow: 0 10px 30px -15px rgba(255,0,0,.6); max-width: 600px; }
#banScreen .ban-reason-box .ban-reason-label { font-size: 11px; font-weight: 700; letter-spacing: .22em; text-transform: uppercase; color: #ffb3bd; margin-bottom: 6px; }
#banScreen .ban-reason-box .ban-reason-text { color: #fff; font-size: 15px; font-weight: 500; line-height: 1.55; overflow-wrap: anywhere; }
#banScreen .ban-timer-box { display: inline-flex; flex-direction: column; align-items: center; gap: 10px; padding: 26px 46px; border-radius: 20px; background: rgba(255,71,87,.08); border: 1px solid rgba(255,71,87,.35); box-shadow: 0 20px 60px -20px rgba(255,0,0,.55), inset 0 1px 0 rgba(255,255,255,.05); min-width: 280px; max-width: 90vw; }
#banScreen .ban-timer-label { color: #ffb3bd; font-size: 11.5px; font-weight: 700; letter-spacing: .22em; text-transform: uppercase; }
#banScreen .ban-timer-value { font-family: "JetBrains Mono", monospace; font-size: clamp(18px, 3.2vw, 32px); font-weight: 700; letter-spacing: 2px; color: #fff; line-height: 1.2; text-shadow: 0 0 24px rgba(255,120,140,.55); white-space: normal; text-align: center; word-break: break-word; max-width: 100%; }
#banScreen .ban-footer { margin-top: 42px; color: #6b7499; font-size: 11.5px; letter-spacing: .03em; max-width: 480px; line-height: 1.7; }
body.banned { overflow: hidden !important; }
body.banned > *:not(#banScreen):not(.background):not(#customToast) { display: none !important; }
/* BİLDİRİM */
#notifContainer {
    position: fixed; top: 16px; left: 50%; transform: translateX(-50%);
    z-index: 99998; display: flex; flex-direction: column; gap: 12px;
    width: min(100% - 24px, 620px); pointer-events: none;
}
.notif-card { pointer-events: auto; position: relative; overflow: hidden; padding: 16px 52px 16px 20px; border-radius: 16px; border: 1px solid; background: linear-gradient(180deg, rgba(20,25,52,.98), rgba(9,12,26,.98)); box-shadow: 0 30px 60px -20px rgba(0,0,0,.9), inset 0 1px 0 rgba(255,255,255,.08); animation: notifIn .55s cubic-bezier(.2,1.2,.4,1) both; backdrop-filter: blur(20px); transition: opacity .3s ease, transform .3s ease; }
.notif-card.hide { opacity: 0; transform: translateY(-30px) scale(.95); }
@keyframes notifIn { from { opacity: 0; transform: translateY(-40px) scale(.92); } to { opacity: 1; transform: translateY(0) scale(1); } }
.notif-card[data-tip="normal"] { border-color: rgba(58,215,255,.45); background: linear-gradient(180deg, rgba(14,40,60,.98), rgba(8,20,35,.98)); }
.notif-card[data-tip="onemli"] { border-color: rgba(255,165,2,.55); background: linear-gradient(180deg, rgba(60,40,10,.98), rgba(35,20,5,.98)); }
.notif-card[data-tip="acil"] { border-color: rgba(255,71,87,.7); background: linear-gradient(180deg, rgba(70,15,25,.98), rgba(40,5,15,.98)); animation: notifIn .55s cubic-bezier(.2,1.2,.4,1) both, acilPulse 1.4s ease-in-out infinite; }
@keyframes acilPulse { 0%,100% { box-shadow: 0 30px 60px -20px rgba(0,0,0,.9), 0 0 0 0 rgba(255,71,87,.4); } 50% { box-shadow: 0 30px 60px -20px rgba(0,0,0,.9), 0 0 30px 4px rgba(255,71,87,.5); } }
.notif-card.from-king { border-color: rgba(255,215,0,.75) !important; background: linear-gradient(180deg, rgba(60,50,10,.98), rgba(30,25,5,.98)) !important; box-shadow: 0 30px 60px -20px rgba(0,0,0,.9), 0 0 40px -5px rgba(255,215,0,.6), inset 0 1px 0 rgba(255,255,255,.12) !important; }
.notif-card.from-king .notif-title { color: #ffd700; text-shadow: 0 0 12px rgba(255,215,0,.5); }
.notif-card.from-king .notif-from { color: #ffd700; font-weight: 700; }
.notif-head { display: flex; align-items: center; gap: 8px; margin-bottom: 6px; flex-wrap: wrap; }
.notif-title { font-family: "Space Grotesk", sans-serif; font-size: 14.5px; font-weight: 700; color: #fff; line-height: 1.35; word-break: break-word; }
.notif-badge { display: inline-flex; align-items: center; gap: 4px; padding: 3px 8px; border-radius: 6px; font-size: 9.5px; font-weight: 800; letter-spacing: .12em; text-transform: uppercase; white-space: nowrap; }
.notif-badge[data-tip="normal"] { background: rgba(58,215,255,.18); color: #6fe1ff; border: 1px solid rgba(58,215,255,.4); }
.notif-badge[data-tip="onemli"] { background: rgba(255,165,2,.18); color: #ffc84a; border: 1px solid rgba(255,165,2,.45); }
.notif-badge[data-tip="acil"] { background: rgba(255,71,87,.22); color: #ff8593; border: 1px solid rgba(255,71,87,.55); }
.notif-from { font-size: 11.5px; font-weight: 600; color: #a99bff; margin-bottom: 6px; display: flex; align-items: center; gap: 5px; }
.notif-from .ico { width: 12px; height: 12px; }
.notif-msg { color: #e9ecff; font-size: 13px; line-height: 1.55; word-break: break-word; white-space: pre-wrap; max-height: 220px; overflow-y: auto; }
.notif-close { position: absolute; top: 10px; right: 10px; width: 30px; height: 30px; display: grid; place-items: center; border-radius: 8px; border: 1px solid rgba(255,255,255,.15); background: rgba(255,255,255,.05); color: #c3c9e8; cursor: pointer; transition: .2s; }
.notif-close:hover { background: rgba(255,107,107,.2); border-color: rgba(255,107,107,.5); color: #fff; }
.notif-close .ico { width: 12px; height: 12px; }
/* LOGIN / REGISTER */
#authScreen {position: fixed; inset: 0; display: flex; align-items: center; justify-content: center; background: rgba(5, 6, 15, 0.85); z-index: 9999; padding: 20px; backdrop-filter: blur(10px);}
.auth-box {width: 100%; max-width: 420px; padding: 40px 30px; border-radius: 24px; background: linear-gradient(180deg,rgba(22,27,58,.7),rgba(11,14,32,.8)); border: 1px solid rgba(146,132,255,.2); backdrop-filter: blur(20px); box-shadow: 0 30px 80px -20px rgba(0,0,0,.9); animation: paneIn .5s ease-out;}
.auth-title { font-family: "Space Grotesk", sans-serif; font-size: 24px; font-weight: 700; text-align: center; margin-bottom: 10px; color: #fff;}
.auth-sub { text-align: center; color: var(--muted); font-size: 13px; margin-bottom: 25px; }
.auth-input-group { position: relative; margin-bottom: 15px; }
.auth-input-group .ico { position: absolute; left: 15px; top: 50%; transform: translateY(-50%); color: #6d76a0; }
.auth-input-group input { width: 100%; min-height: 50px; padding: 14px 16px 14px 44px; border-radius: 12px; border: 1px solid rgba(146,132,255,.2); background: rgba(6,9,20,.6); color: #fff; outline: none; font-size: 14px; transition: .2s; }
.auth-input-group input:focus { border-color: var(--violet); box-shadow: 0 0 0 3px rgba(139,108,255,.2); }
.auth-btn { width: 100%; min-height: 50px; padding: 14px; border-radius: 12px; border: none; background: var(--grad); color: #fff; font-weight: 700; font-size: 14px; cursor: pointer; transition: .3s; text-transform: uppercase; letter-spacing: .5px;}
.auth-btn:hover { transform: translateY(-2px); box-shadow: 0 10px 25px -10px var(--violet); }
.auth-links { display: flex; justify-content: center; margin-top: 20px; font-size: 12px; }
.auth-links a { color: var(--cyan); text-decoration: none; cursor: pointer; font-weight: 500;}
.auth-links a:hover { text-decoration: underline; color: #fff; }
.remember-group { display: flex; align-items: center; gap: 8px; margin-bottom: 20px; font-size: 13px; color: var(--muted); cursor: pointer; }
.remember-group input { cursor: pointer; accent-color: var(--violet); }
/* Giriş ekranı marka bloğu */
.auth-brand{display:flex;flex-direction:column;align-items:center;gap:13px;margin-bottom:24px}
.auth-brand .brand-mark{width:58px;height:58px;border-radius:19px}
.auth-brand .brand-mark .ico{width:25px;height:25px}
.auth-brand .brand-name{font-size:27px;letter-spacing:-1px}
.auth-brand .brand-subtitle{display:block;color:#8b93b8;font-size:10px;letter-spacing:.26em;text-transform:uppercase;margin-top:3px}
.auth-rule{height:1px;width:100%;margin-bottom:24px;background:linear-gradient(90deg,transparent,rgba(169,155,255,.55),rgba(56,223,255,.45),transparent)}
.auth-foot{display:flex;align-items:center;justify-content:center;gap:8px;margin-top:20px;color:var(--dim);font:600 9.5px/1 "JetBrains Mono",monospace;letter-spacing:.18em;text-transform:uppercase}
.auth-foot i{width:6px;height:6px;border-radius:50%;background:var(--mint);box-shadow:0 0 10px var(--mint);animation:blink 1.9s ease-in-out infinite}
@keyframes blink{0%,100%{opacity:1}50%{opacity:.3}}
/* ANA UYGULAMA */
#appScreen { display: none; }
.container{position:relative;z-index:1;width:min(100% - 28px,1060px);margin:0 auto;padding:18px 0 56px;animation:appear .7s cubic-bezier(.2,.8,.3,1) both}
@keyframes appear{from{opacity:0;transform:translateY(18px)}to{opacity:1;transform:none}}
.topbar{position:sticky;top:10px;z-index:50;display:flex;justify-content:space-between;align-items:center;gap:16px;padding:12px 16px;margin-bottom:30px;border:1px solid var(--line);border-radius:18px;background:rgba(8,11,26,.78);backdrop-filter:blur(20px) saturate(160%);-webkit-backdrop-filter:blur(20px) saturate(160%);box-shadow:0 20px 50px -32px rgba(0,0,0,.95),inset 0 1px 0 rgba(255,255,255,.05)}
.brand{display:flex;align-items:center;gap:13px}
.brand-mark{position:relative;width:46px;height:46px;border-radius:15px;display:grid;place-items:center;overflow:hidden;border:1px solid rgba(160,145,255,.35);background:linear-gradient(145deg,rgba(139,108,255,.32),rgba(58,215,255,.10));box-shadow:0 14px 34px -14px rgba(120,90,255,.95),inset 0 1px 0 rgba(255,255,255,.2);color:#ece7ff}
.brand-name{font-family:"Space Grotesk",sans-serif;font-size:20px;font-weight:700;letter-spacing:-.6px;line-height:1.15}
.brand-name span{background:var(--grad);-webkit-background-clip:text;background-clip:text;color:transparent}
.brand-subtitle{color:var(--dim);font-size:11px;letter-spacing:.04em}
.topbar-right{display:flex;align-items:center;gap:10px; flex-wrap: wrap;}
.btn-logout { background: rgba(255, 107, 107, 0.1); border: 1px solid rgba(255, 107, 107, 0.3); color: #ff6b6b; padding: 8px 14px; border-radius: 12px; cursor: pointer; transition: 0.2s; font-size: 12px; font-weight: 600;}
.btn-logout:hover { background: rgba(255, 107, 107, 0.2); border-color: rgba(255, 107, 107, 0.5); }
.user-info {font-size: 13px; color: #a99bff; display:flex; align-items:center; gap:6px; line-height:1.2;}
.user-info b {color: #fff; font-size: 14px;}
.main-nav {display: flex; gap: 10px; margin-bottom: 20px; border-bottom: 1px solid var(--line); padding-bottom: 10px;}
.main-nav-btn {background: none; border: none; font-size: 18px; font-weight: 700; color: var(--muted); padding: 10px 20px; cursor: pointer; transition: 0.3s; border-bottom: 3px solid transparent;}
.main-nav-btn.active {color: #fff; border-bottom-color: var(--violet);}
.main-tab-content {display: none;}
.hero{margin:0 auto 30px;text-align:center}
.hero h1{font-family:"Space Grotesk",sans-serif;font-weight:700;font-size:clamp(34px,7vw,58px);line-height:1.05;letter-spacing:-2.2px}
.hero h1 span{background:linear-gradient(100deg,#bda9ff,#7f9bff 42%,#5ce4ff);-webkit-background-clip:text;background-clip:text;color:transparent}
.hero p{max-width:540px;margin:16px auto 0;color:var(--muted);font-size:13.5px;line-height:1.85}
.tabs-wrap{position:relative;margin-bottom:24px}
.tabs{position:relative;display:flex;gap:4px;padding:6px;border:1px solid var(--line);border-radius:18px;background:rgba(10,13,28,.55);backdrop-filter:blur(18px) saturate(150%);-webkit-backdrop-filter:blur(18px) saturate(150%);box-shadow:0 20px 50px -36px rgba(0,0,0,.95),inset 0 1px 0 rgba(255,255,255,.04);overflow-x:auto;scrollbar-width:none;-ms-overflow-style:none}
.tabs::-webkit-scrollbar{display:none}
.tab-indicator{position:absolute;top:0;left:0;width:0;height:0;border-radius:13px;pointer-events:none;z-index:0;background:linear-gradient(120deg,rgba(139,108,255,.30),rgba(58,215,255,.14));border:1px solid rgba(160,145,255,.42);box-shadow:0 10px 30px -12px rgba(120,90,255,.95),inset 0 1px 0 rgba(255,255,255,.18);transition:transform .4s cubic-bezier(.34,1.3,.4,1),width .4s cubic-bezier(.34,1.3,.4,1),height .4s cubic-bezier(.34,1.3,.4,1)}
.tab{position:relative;z-index:1;flex:none;display:inline-flex;align-items:center;gap:8px;padding:10px 14px;border:1px solid transparent;border-radius:12px;background:transparent;color:#a5adcf;font-size:12px;font-weight:600;white-space:nowrap;cursor:pointer;transition:color .25s}
.tab .ico{width:15px;height:15px;opacity:.7;transition:opacity .25s,color .25s}
.tab:hover{color:#e8ebff}.tab:hover .ico{opacity:1}
.tab.active{color:#fff}.tab.active .ico{opacity:1;color:#9fe8ff}
.panel{position:relative;overflow:hidden;margin-bottom:20px;border:1px solid var(--line);border-radius:var(--radius);background:linear-gradient(180deg,rgba(22,27,58,.62),rgba(11,14,32,.74));backdrop-filter:blur(22px) saturate(140%);-webkit-backdrop-filter:blur(22px) saturate(140%);box-shadow:0 34px 74px -38px rgba(0,0,0,.95),inset 0 1px 0 rgba(255,255,255,.045)}
.panel::before{content:"";position:absolute;top:0;left:0;right:0;height:1px;z-index:2;background:linear-gradient(90deg,transparent,rgba(169,155,255,.95),rgba(56,223,255,.85),transparent)}
.panel-header{position:relative;z-index:1;display:flex;justify-content:space-between;align-items:center;gap:14px;padding:17px 22px;border-bottom:1px solid rgba(146,132,255,.12);background:linear-gradient(100deg,rgba(139,108,255,.10),rgba(58,215,255,.03) 55%,transparent)}
.panel-title{display:flex;align-items:center;gap:12px;min-width:0}
.panel-ico{width:34px;height:34px;flex:none;display:grid;place-items:center;border-radius:11px;border:1px solid rgba(160,145,255,.28);background:linear-gradient(145deg,rgba(139,108,255,.28),rgba(58,215,255,.08));color:#ded7ff;box-shadow:inset 0 1px 0 rgba(255,255,255,.16)}
.panel-ico .ico{width:17px;height:17px}
.panel-header h2{font-family:"Space Grotesk",sans-serif;font-size:12.5px;font-weight:700;letter-spacing:.17em;text-transform:uppercase;color:#e9ecff;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.panel-tag{flex:none;padding:6px 11px;border-radius:9px;border:1px solid rgba(146,132,255,.22);background:rgba(255,255,255,.03);color:#a99bff;font:600 9.5px/1 "JetBrains Mono",monospace;letter-spacing:.18em;text-transform:uppercase;white-space:nowrap}
.panel-body{position:relative;z-index:1;padding:22px}
.form-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px}
.field{display:flex;flex-direction:column;gap:9px;min-width:0}
.field.full{grid-column:1/-1}
.field label{display:flex;align-items:center;gap:8px;color:#a9b1d4;font-size:10.5px;font-weight:700;letter-spacing:.16em;text-transform:uppercase}
.optional{color:#5f688c;font-weight:500;letter-spacing:.04em;text-transform:none}
.input-wrap{position:relative;display:flex;align-items:center}
.input-wrap>.ico{position:absolute;left:15px;width:16px;height:16px;color:#6d76a0;pointer-events:none;transition:color .25s}
.input-wrap:focus-within>.ico{color:#a794ff}
.field input,.field textarea,.field select{width:100%;min-height:52px;padding:14px 16px 14px 44px;border:1px solid rgba(146,132,255,.16);border-radius:14px;outline:none;color:#fff;background:rgba(6,9,20,.6);font-size:14px;transition:border-color .28s,background .28s,box-shadow .28s;font-family:inherit}
.field textarea{min-height:110px;resize:vertical;padding:14px 16px;line-height:1.5}
.field select{padding:14px 16px;cursor:pointer}
.field input::placeholder,.field textarea::placeholder{color:#565f85}
.field input:hover,.field textarea:hover,.field select:hover{border-color:rgba(146,132,255,.32)}
.field input:focus,.field textarea:focus,.field select:focus{border-color:rgba(139,108,255,.9);background:rgba(9,12,26,.88);box-shadow:0 0 0 4px rgba(139,108,255,.14),0 18px 40px -22px rgba(139,108,255,.95)}
.actions{display:flex;flex-wrap:wrap;gap:12px;margin-top:24px}
.btn{position:relative;display:inline-flex;justify-content:center;align-items:center;gap:9px;min-height:52px;padding:14px 24px;border:1px solid transparent;border-radius:14px;cursor:pointer;font-size:12.5px;font-weight:700;letter-spacing:.1em;text-transform:uppercase;transition:transform .2s,box-shadow .3s,background .3s,color .3s,border-color .3s}
.btn:hover{transform:translateY(-2px)}.btn:active{transform:scale(.985)}
.btn-primary{flex:1;color:#fff;overflow:hidden;background:linear-gradient(115deg,#7b5cff,#5b7cff 48%,#2fc3ff);box-shadow:0 18px 36px -16px rgba(94,108,255,.95),inset 0 1px 0 rgba(255,255,255,.28)}
.btn-primary:disabled{opacity:.75;cursor:progress;transform:none}
.btn-secondary{color:#c3c9e8;border-color:rgba(146,132,255,.22);background:rgba(255,255,255,.04)}
.btn-secondary:hover{color:#fff;background:rgba(255,255,255,.08);border-color:rgba(160,145,255,.45)}
.result-body{position:relative;z-index:1;min-height:140px;padding:20px}
.placeholder{display:flex;flex-direction:column;justify-content:center;align-items:center;gap:14px;min-height:150px;padding:30px;border:1px dashed rgba(146,132,255,.22);border-radius:16px;background:radial-gradient(60% 90% at 50% 40%,rgba(139,108,255,.09),transparent 72%);text-align:center}
.placeholder-icon{font-size:27px;line-height:1;filter:drop-shadow(0 0 16px rgba(139,108,255,.85));animation:floaty 6s ease-in-out infinite}
.placeholder p{color:var(--muted);font-size:13px}
@keyframes floaty{0%,100%{transform:translateY(0)}50%{transform:translateY(-7px)}}
.results-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(265px,1fr));gap:14px}
.result-card{position:relative;overflow:hidden;border:1px solid rgba(146,132,255,.14);border-radius:16px;background:linear-gradient(180deg,rgba(20,25,52,.55),rgba(9,12,26,.6));box-shadow:0 20px 44px -32px rgba(0,0,0,.95);animation:cardIn .42s cubic-bezier(.2,.9,.3,1) both;transition:transform .25s,border-color .25s,box-shadow .25s}
.result-card:hover{transform:translateY(-3px);border-color:rgba(139,108,255,.45);box-shadow:0 28px 56px -30px rgba(94,108,255,.85)}
.result-card-header{display:flex;align-items:center;gap:8px;padding:12px 15px;border-bottom:1px solid rgba(146,132,255,.12);background:linear-gradient(100deg,rgba(139,108,255,.16),rgba(58,215,255,.04));color:#c9c0ff;font:700 10.5px/1.4 "JetBrains Mono",monospace;letter-spacing:.16em;text-transform:uppercase}
.result-row{display:grid;grid-template-columns:128px minmax(0,1fr);border-bottom:1px solid rgba(146,132,255,.08)}
.result-row:last-child{border-bottom:0}
.result-label{padding:11px 13px;background:rgba(139,108,255,.05);color:#8f98bd;font-size:10.5px;font-weight:700;letter-spacing:.1em;text-transform:uppercase}
.result-value{position:relative;padding:11px 36px 11px 13px;color:#e9ecff;font:400 12.5px/1.6 "JetBrains Mono",monospace;overflow-wrap:anywhere;cursor:copy;transition:background .2s,color .2s}
.result-value:hover{background:rgba(139,108,255,.07);color:#fff}
.result-value::after{content:"";position:absolute;right:12px;top:50%;transform:translateY(-50%);width:14px;height:14px;opacity:0;transition:opacity .2s;background-color:currentColor;-webkit-mask:var(--i-copy) center/contain no-repeat;mask:var(--i-copy) center/contain no-repeat}
.result-value:hover::after{opacity:.5}
@keyframes cardIn{from{opacity:0;transform:translateY(12px)}to{opacity:1;transform:none}}
.message{display:flex;align-items:center;gap:12px;padding:15px 18px;border:1px solid rgba(146,132,255,.22);border-radius:14px;color:#c5c9e6;background:rgba(139,108,255,.07);font-size:13px;overflow-wrap:anywhere}
.message.error{border-color:rgba(255,111,141,.35);background:rgba(255,111,141,.08);color:#ffa2b6}
.message.info{border-color:rgba(58,215,255,.28);background:rgba(58,215,255,.07);color:#8ceaff}
.pane{display:none}
.pane.active{display:block;animation:paneIn .38s cubic-bezier(.2,.8,.3,1) both}
@keyframes paneIn{from{opacity:0;transform:translateY(12px)}to{opacity:1;transform:none}}
.footer{margin-top:34px;padding:26px 12px 0;text-align:center;border-top:1px solid rgba(146,132,255,.1)}
.footer p{color:#747e9d;font-size:11.5px;line-height:1.9;letter-spacing:.02em}
.footer-note{margin-top:8px;color:#5d6689!important}
/* MODALLAR */
.admin-modal{position:fixed;inset:0;z-index:9999;display:none;align-items:center;justify-content:center;padding:20px;background:rgba(3,5,14,.82);backdrop-filter:blur(12px);-webkit-backdrop-filter:blur(12px)}
.admin-card{position:relative;width:min(100%,1080px);max-height:90vh;overflow:auto;padding:28px;border:1px solid rgba(146,132,255,.26);border-radius:var(--radius);background:linear-gradient(180deg,rgba(21,26,56,.94),rgba(9,12,26,.96));box-shadow:0 44px 100px -34px rgba(0,0,0,.95)}
.admin-close{position:absolute;top:18px;right:18px;width:36px;height:36px;display:grid;place-items:center;border-radius:11px;border:1px solid rgba(146,132,255,.26);background:rgba(139,108,255,.10);color:#dfe2ff;cursor:pointer;transition:.2s}
.admin-close .ico{width:15px;height:15px}
.admin-close:hover{background:rgba(255,111,141,.16);border-color:rgba(255,111,141,.4);color:#fff}
.admin-title{display:flex;align-items:center;gap:11px;margin-bottom:8px;font-family:"Space Grotesk",sans-serif;font-size:16px;font-weight:700}
.admin-title .ico{width:18px;height:18px;color:#b9a8ff}
.admin-sub{color:var(--muted);font-size:12.5px;margin-bottom:20px}
.admin-tools{display:flex;flex-wrap:wrap;gap:10px;margin-bottom:18px; justify-content: flex-end;}
.admin-tools .btn{min-height:42px;padding:10px 16px;flex:0 0 auto;width:auto;font-size:11px}
.log-table {width: 100%; border-collapse: collapse; margin-top: 15px;}
.log-table th, .log-table td {padding: 12px; text-align: left; border-bottom: 1px solid rgba(255,255,255,0.1); font-size: 13px;}
.log-table th {color: var(--muted);}
.admin-tabs {display: flex; gap: 10px; margin-bottom: 20px; border-bottom: 1px solid var(--line); padding-bottom: 10px; flex-wrap: wrap;}
.admin-tab {background: none; border: none; color: var(--muted); font-size: 13px; font-weight: 600; cursor: pointer; padding: 8px 12px; border-radius: 8px; transition: 0.2s;}
.admin-tab.active {background: rgba(139,108,255,0.15); color: #fff;}
.admin-section {display: none;}
.admin-section.active {display: block; animation: paneIn 0.3s ease-out;}
.osint-result {margin-top: 20px;}
.osint-card {background: rgba(20,25,50,.7); border: 1px solid var(--line); border-radius: 16px; padding: 18px; margin-bottom: 15px; font-size:13px; line-height:1.8; animation: cardIn .42s cubic-bezier(.2,.9,.3,1) both;}
.breach-item {background: rgba(255,0,0,0.05); border-left: 4px solid #ff4757; padding: 15px; border-radius: 8px; margin-bottom: 10px; animation: cardIn .42s cubic-bezier(.2,.9,.3,1) both;}
.breach-item h4 {color: #ff4757; font-size: 14px; margin-bottom: 5px;}
.breach-detail {font-size: 12px; color: var(--muted); line-height: 1.6;}
.avatar-img {width: 80px; height: 80px; border-radius: 50%; border: 2px solid var(--violet); margin-bottom: 15px; object-fit: cover;}
/* CHAT */
#chatBubble {position:fixed; bottom:24px; right:24px; width:60px; height:60px; border-radius:50%; background:linear-gradient(135deg,#8b6cff,#3ad7ff); display:none; align-items:center; justify-content:center; cursor:pointer; z-index:99997; box-shadow:0 10px 30px rgba(139,108,255,.5); transition:transform .2s, box-shadow .2s;}
#chatBubble:hover {transform:scale(1.08); box-shadow:0 15px 40px rgba(139,108,255,.7);}
#chatBubble:active {transform:scale(.95);}
#chatUnread {display:none; position:absolute; top:-4px; right:-4px; background:#ff4757; color:#fff; font-size:11px; font-weight:700; min-width:20px; height:20px; border-radius:10px; align-items:center; justify-content:center; padding:0 6px; border:2px solid rgba(11,14,32,.98);}
#chatPanel {display:none; position:fixed; bottom:96px; right:24px; width:380px; max-width:calc(100vw - 32px); height:520px; max-height:calc(100vh - 120px); background:linear-gradient(180deg,rgba(22,27,58,.98),rgba(11,14,32,.98)); border:1px solid rgba(146,132,255,.3); border-radius:20px; z-index:99997; box-shadow:0 30px 80px -20px rgba(0,0,0,.9); flex-direction:column; overflow:hidden; backdrop-filter:blur(20px);}
.chat-message {padding:10px 14px; border-radius:12px; border:1px solid; max-width:85%; word-break:break-word; position:relative;}
.chat-message-me {align-self:flex-end;}
.chat-message-other {align-self:flex-start;}
.chat-msg-actions {opacity:0; transition:opacity .2s; margin-top:4px; display:flex; gap:6px;}
.chat-message:hover .chat-msg-actions {opacity:1;}
.chat-reply-btn {background:transparent; border:none; color:#6b7499; font-size:10.5px; cursor:pointer; padding:2px 4px; display:inline-flex; align-items:center; gap:4px; border-radius:4px; transition:.2s;}
.chat-reply-btn:hover {color:#3ad7ff; background:rgba(58,215,255,.08);}
.chat-reply-btn .ico {width:11px; height:11px;}
.chat-reply-preview {background:rgba(139,108,255,.1); border-left:3px solid var(--violet); padding:6px 10px; border-radius:6px; margin-bottom:6px; font-size:11px; color:#a99bff; line-height:1.4; word-break:break-word; max-height:60px; overflow:hidden;}
.chat-reply-preview b {color:#d4c9ff; font-weight:600;}
.chat-reply-box {padding:10px 16px; border-top:1px solid rgba(146,132,255,.15); background:rgba(139,108,255,.05); display:none; align-items:center; gap:10px; justify-content:space-between;}
.chat-reply-box.show {display:flex;}
.chat-reply-box-text {font-size:11.5px; color:#c5c9e6; line-height:1.4; flex:1; word-break:break-word; max-height:40px; overflow:hidden;}
.chat-reply-box-text b {color:#a99bff;}
.chat-reply-close {background:rgba(255,71,87,.1); border:1px solid rgba(255,71,87,.3); color:#ff6b6b; width:26px; height:26px; border-radius:6px; cursor:pointer; display:grid; place-items:center; flex:none; font-size:12px;}
@media (max-width:780px){
    .container{width:calc(100% - 20px);padding-top:12px}
    .topbar{top:6px;padding:10px 12px;gap:10px;margin-bottom:22px;flex-wrap:wrap;row-gap:9px}
    .brand-mark{width:40px;height:40px;border-radius:13px}.brand-mark .ico{width:19px;height:19px}
    .brand-name{font-size:17px}.brand-subtitle{display:none}
    .topbar-right{width:100%;justify-content:space-between;gap:8px; flex-wrap: wrap;}
    .hero{margin-bottom:22px}.hero h1{letter-spacing:-1.4px}.hero p{font-size:12.5px}
    .tabs{padding:5px;border-radius:16px}.tab{padding:9px 12px;font-size:11.5px}
    .panel{border-radius:18px}.panel-header{padding:14px 16px;gap:10px}
    .panel-header h2{font-size:11px;letter-spacing:.12em}
    .panel-ico{width:30px;height:30px;border-radius:10px}.panel-tag{padding:5px 8px;font-size:9px}
    .panel-body{padding:16px}.form-grid{grid-template-columns:1fr;gap:14px}
    .field input,.field textarea,.field select{min-height:50px}.result-body{padding:14px}
    .results-grid{grid-template-columns:1fr}.result-row{grid-template-columns:100px minmax(0,1fr)}
    .result-label{font-size:9.5px;padding:10px}
    .result-value{font-size:12px;padding:10px 32px 10px 10px}
    .actions{flex-direction:column}.actions .btn{width:100%}
    .admin-card{padding:22px 18px}
    .auth-box{padding:30px 20px;}
    #banScreen .ban-timer-box { padding: 22px 20px; min-width: 240px; }
    #banScreen .ban-reason-box { padding: 12px 18px; }
    #notifContainer { top: 10px; width: calc(100% - 16px); }
    .notif-card { padding: 14px 46px 14px 16px; }
    #chatPanel { width: calc(100vw - 24px); right: 12px; bottom: 84px; height: 70vh; }
    #chatBubble { bottom: 16px; right: 16px; }
    .sys-pill { font-size: 10px; padding: 7px 10px; letter-spacing: .04em; }
    .chat-head { padding: 12px 13px; }
    .chat-msgs { padding: 13px 11px; }
    .chat-input-row { padding: 10px 11px; }
    .chat-message { max-width: 92%; }
    .hero-meta { gap: 6px; }
    .chip { font-size: 9px; padding: 5px 10px; letter-spacing: .12em; }
}
</style>
<style>
/* =====================================================
   EK STİLLER — OSINT satırları, eyebrow rozeti, mobil
   ===================================================== */
.hero .eyebrow{display:inline-flex;align-items:center;gap:8px;padding:7px 15px;margin-bottom:16px;border:1px solid rgba(146,132,255,.32);border-radius:999px;background:rgba(139,108,255,.10);color:#a99bff;font:700 10px/1 "JetBrains Mono",monospace;letter-spacing:.24em;text-transform:uppercase;box-shadow:inset 0 1px 0 rgba(255,255,255,.08)}
.hero .eyebrow::before{content:"";width:6px;height:6px;border-radius:50%;background:var(--cyan);box-shadow:0 0 10px var(--cyan)}
#tab-osint .sorgu-grid{grid-template-columns:1fr 1fr}
#tab-osint .panel-header{font-family:"Space Grotesk",sans-serif;font-size:12.5px;font-weight:700;letter-spacing:.17em;text-transform:uppercase;color:#e9ecff}
.osint-head{font-family:"Space Grotesk",sans-serif;font-size:16px;font-weight:700;color:#fff;margin-bottom:12px;word-break:break-all}
.osint-row{display:grid;grid-template-columns:150px minmax(0,1fr);border-bottom:1px solid rgba(146,132,255,.08)}
.osint-row:last-child{border-bottom:0}
.osint-k{padding:9px 12px;background:rgba(58,215,255,.05);color:#8f98bd;font-size:10.5px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;align-self:stretch}
.osint-v{padding:9px 12px;color:#e9ecff;font:400 12.5px/1.6 "JetBrains Mono",monospace;overflow-wrap:anywhere}
.osint-clean{padding:16px;border:1px solid rgba(63,227,179,.35);border-radius:12px;background:rgba(63,227,179,.08);color:#3fe3b3;font-size:13px;font-weight:600;animation:cardIn .42s cubic-bezier(.2,.9,.3,1) both}
.breach-detail .osint-row{grid-template-columns:130px minmax(0,1fr)}
/* =====================================================
   SOHBET — panel, baloncuklar, giriş satırı
   ===================================================== */
.chat-head{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:14px 15px;border-bottom:1px solid rgba(146,132,255,.15);background:linear-gradient(100deg,rgba(139,108,255,.20),rgba(58,215,255,.07) 60%,transparent);flex:none}
.chat-head-left{display:flex;align-items:center;gap:11px;min-width:0}
.chat-avatar{width:36px;height:36px;flex:none;display:grid;place-items:center;border-radius:12px;font-size:16px;background:linear-gradient(145deg,rgba(139,108,255,.38),rgba(58,215,255,.16));border:1px solid rgba(160,145,255,.38);box-shadow:inset 0 1px 0 rgba(255,255,255,.22),0 8px 20px -12px rgba(120,90,255,.9)}
.chat-head-text{min-width:0}
.chat-title{display:block;color:#fff;font-family:"Space Grotesk",sans-serif;font-size:14.5px;font-weight:700;line-height:1.2;letter-spacing:-.2px}
.chat-sub{display:block;color:var(--dim);font:600 9.5px/1.5 "JetBrains Mono",monospace;letter-spacing:.16em;text-transform:uppercase}
.chat-head-actions{display:flex;gap:7px;flex:none}
.chat-icon-btn{width:32px;height:32px;display:grid;place-items:center;border-radius:9px;border:1px solid rgba(255,255,255,.14);background:rgba(255,255,255,.05);color:#c3c9e8;cursor:pointer;transition:.2s;font-size:13px}
.chat-icon-btn:hover{background:rgba(255,107,107,.18);border-color:rgba(255,107,107,.45);color:#fff;transform:translateY(-1px)}
.chat-icon-btn.danger:hover{background:rgba(255,71,87,.22);border-color:rgba(255,71,87,.55)}
.chat-icon-btn .ico{width:14px;height:14px}
.chat-msgs{flex:1 1 auto;min-height:0;overflow-y:auto;padding:16px 14px;display:flex;flex-direction:column;gap:11px;scrollbar-width:thin;background:radial-gradient(120% 60% at 50% 0%,rgba(139,108,255,.07),transparent 70%)}
.chat-empty{color:#6b7499;text-align:center;padding:30px 18px;font-size:12.5px;line-height:1.8;margin:auto}
.chat-empty span{color:#4d5578;font-size:11px;letter-spacing:.1em;text-transform:uppercase;font-family:"JetBrains Mono",monospace}
.chat-empty-error{color:#ff8593}
.chat-message{position:relative;padding:10px 13px 9px;border-radius:14px;border:1px solid;max-width:88%;word-break:break-word;animation:cardIn .3s cubic-bezier(.2,.9,.3,1) both;transition:border-color .2s,transform .2s}
.chat-message:hover{transform:translateY(-1px)}
.chat-message-other{align-self:flex-start;background:linear-gradient(180deg,rgba(255,255,255,.055),rgba(255,255,255,.02));border-color:rgba(146,132,255,.24);box-shadow:0 14px 30px -26px rgba(0,0,0,.9)}
.chat-message-me{align-self:flex-end;background:linear-gradient(135deg,rgba(139,108,255,.26),rgba(58,215,255,.14));border-color:rgba(160,145,255,.45);box-shadow:0 14px 30px -24px rgba(120,90,255,.95)}
.chat-meta{display:flex;align-items:center;gap:8px;margin-bottom:5px}
.chat-ava{width:20px;height:20px;flex:none;display:grid;place-items:center;border-radius:7px;font:700 10px/1 "JetBrains Mono",monospace;color:#dfe3ff;background:rgba(255,255,255,.09);border:1px solid rgba(255,255,255,.14)}
.chat-name{font-size:12px;font-weight:700;line-height:1.2;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.chat-name i{color:#6b7499;font-style:normal;font-weight:500;font-size:10.5px;margin-left:4px}
.chat-time{margin-left:auto;flex:none;color:#6b7499;font:500 10px/1 "JetBrains Mono",monospace;font-variant-numeric:tabular-nums}
.chat-text{color:#eef1ff;font-size:13px;line-height:1.55;white-space:pre-wrap;overflow-wrap:anywhere}
.chat-input-row{flex:none;display:flex;gap:8px;padding:12px 14px;border-top:1px solid rgba(146,132,255,.15);background:rgba(139,108,255,.05)}
.chat-input{flex:1;min-width:0;padding:12px 15px;border-radius:12px;border:1px solid rgba(146,132,255,.25);background:rgba(6,9,20,.6);color:#fff;outline:none;font-size:13.5px;transition:border-color .25s,box-shadow .25s}
.chat-input::placeholder{color:#565f85}
.chat-input:focus{border-color:rgba(139,108,255,.9);box-shadow:0 0 0 3px rgba(139,108,255,.18)}
.chat-send{flex:none;padding:0 18px;border-radius:12px;border:none;background:linear-gradient(135deg,#8b6cff,#3ad7ff);color:#fff;font-weight:700;font-size:13px;cursor:pointer;transition:transform .2s,box-shadow .25s;box-shadow:0 12px 26px -14px rgba(139,108,255,.95),inset 0 1px 0 rgba(255,255,255,.28)}
.chat-send:hover{transform:translateY(-1px);box-shadow:0 16px 32px -14px rgba(139,108,255,1)}
.chat-send:active{transform:scale(.97)}
/* =====================================================
   ÜST BAR DURUM PİLİ + KAHRAMAN ROZETLERİ
   ===================================================== */
.sys-pill{display:inline-flex;align-items:center;gap:8px;padding:8px 12px;border-radius:11px;border:1px solid rgba(146,132,255,.22);background:rgba(6,9,20,.55);color:#9fe8ff;font:600 11px/1 "JetBrains Mono",monospace;letter-spacing:.08em;font-variant-numeric:tabular-nums;white-space:nowrap}
.sys-pill::before{content:"";width:6px;height:6px;border-radius:50%;background:var(--mint);box-shadow:0 0 9px var(--mint);animation:blink 1.9s ease-in-out infinite}
@keyframes blink{0%,100%{opacity:1}50%{opacity:.3}}
.hero-meta{display:flex;flex-wrap:wrap;justify-content:center;gap:8px;margin-top:22px}
.chip{padding:6px 13px;border-radius:999px;border:1px solid rgba(146,132,255,.22);background:rgba(255,255,255,.03);color:#9aa3c7;font:600 9.5px/1 "JetBrains Mono",monospace;letter-spacing:.16em;text-transform:uppercase;transition:.25s}
.chip:hover{color:#fff;border-color:rgba(160,145,255,.55);background:rgba(139,108,255,.14);transform:translateY(-1px)}
/* ERISEBILIRLIK */
:focus-visible{outline:2px solid var(--cyan);outline-offset:2px;border-radius:10px}
@media (prefers-reduced-motion:reduce){
    *,*::before,*::after{animation-duration:.01ms!important;animation-iteration-count:1!important;transition-duration:.01ms!important;scroll-behavior:auto!important}
}
@media (max-width:780px){
    #tab-osint .sorgu-grid{grid-template-columns:1fr!important}
    .osint-row,.breach-detail .osint-row{grid-template-columns:104px minmax(0,1fr)}
    .osint-k{font-size:9.5px;padding:8px}
    .osint-v{font-size:11.5px;padding:8px}
    #tab-osint .panel-header{font-size:11px;letter-spacing:.12em}
}
</style>
<style>
/* =====================================================
   EK 3 — mobil optimizasyon · sohbet (tepki, ⋯ menüsü,
   moderasyon, sistem satırı) · giriş ekranı ortalama
   ===================================================== */
.ico-dots{--m:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='%23000'%3E%3Ccircle cx='5' cy='12' r='1.9'/%3E%3Ccircle cx='12' cy='12' r='1.9'/%3E%3Ccircle cx='19' cy='12' r='1.9'/%3E%3C/svg%3E")}
.ico-shield{--m:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' stroke='%23000' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'%3E%3Cpath d='M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z'/%3E%3Cpath d='m9 12 2 2 4-4'/%3E%3C/svg%3E")}
/* --- giriş / kayıt: BSorgu tam ortada (alt yazının harf aralığı kaydırmasın) --- */
.auth-brand>div:last-child{text-align:center}
.auth-brand .brand-name{text-align:center}
.auth-brand .brand-subtitle{text-align:center;padding-left:.26em}
/* --- genel dokunmatik iyileştirmeler --- */
html{-webkit-text-size-adjust:100%;text-size-adjust:100%}
button,.tab,.btn,.main-nav-btn,.chat-icon-btn{touch-action:manipulation}
.chat-msgs,.chat-mod,.admin-card,.chat-sheet-card{overscroll-behavior:contain}
#customToast{top:calc(20px + env(safe-area-inset-top))}
#notifContainer{top:calc(16px + env(safe-area-inset-top))}
#chatBubble{bottom:calc(24px + env(safe-area-inset-bottom))}
/* --- sohbet: ⋯ düğmesi, sistem satırı, tepkiler --- */
.chat-dots{flex:none;width:26px;height:24px;margin-left:2px;display:grid;place-items:center;border-radius:8px;border:1px solid transparent;background:transparent;color:#8f98bd;cursor:pointer;transition:.18s}
.chat-dots:hover,.chat-dots:focus-visible{background:rgba(255,255,255,.09);border-color:rgba(255,255,255,.16);color:#fff}
.chat-dots .ico{width:16px;height:16px}
.chat-system{align-self:center;max-width:92%;margin:2px 0;text-align:center;animation:cardIn .3s cubic-bezier(.2,.9,.3,1) both}
.chat-system span{display:inline-block;padding:5px 14px;border-radius:999px;background:rgba(255,255,255,.045);border:1px solid rgba(255,255,255,.07);color:#8a90a8;font-size:11.5px;line-height:1.5;font-style:italic;overflow-wrap:anywhere}
.chat-reacts{display:flex;flex-wrap:wrap;gap:5px;margin-top:7px}
.chat-reacts:empty{display:none}
.rchip{display:inline-flex;align-items:center;gap:5px;padding:3px 9px 3px 7px;border-radius:999px;border:1px solid rgba(255,255,255,.14);background:rgba(255,255,255,.05);color:#d9def7;font-size:13px;line-height:1.3;cursor:pointer;transition:.18s}
.rchip b{font:600 11px/1 "JetBrains Mono",monospace;font-variant-numeric:tabular-nums}
.rchip:hover{background:rgba(255,255,255,.1);transform:translateY(-1px)}
.rchip.mine{border-color:rgba(139,108,255,.75);background:rgba(139,108,255,.24);color:#fff}
.react-picker{display:flex;gap:3px;margin-top:8px;padding:5px;width:max-content;max-width:100%;border-radius:13px;background:rgba(6,9,20,.88);border:1px solid rgba(146,132,255,.28);animation:cardIn .2s both}
.react-picker[hidden]{display:none}
.react-picker button{width:36px;height:36px;border:0;border-radius:10px;background:transparent;font-size:20px;line-height:1;cursor:pointer;transition:.15s}
.react-picker button:hover{background:rgba(255,255,255,.1);transform:scale(1.18)}
.chat-msg-actions{opacity:.6;margin-top:6px;gap:4px}
.chat-message:hover .chat-msg-actions,.chat-msg-actions:focus-within{opacity:1}
.react-plus{font-size:12px;line-height:1}
@media (hover:none){.chat-msg-actions{opacity:1}}
@media (pointer:coarse){
    .chat-dots{width:36px;height:32px}
    .chat-reply-btn{padding:8px 10px;font-size:11.5px}
    .chat-icon-btn{width:38px;height:38px}
    .rchip{padding:5px 11px 5px 9px}
}
/* --- susturuldu / chat banlı şeridi --- */
.chat-block{flex:none;align-items:center;gap:12px;padding:13px 15px calc(13px + env(safe-area-inset-bottom));border-top:1px solid rgba(255,71,87,.38);background:linear-gradient(180deg,rgba(255,71,87,.14),rgba(255,71,87,.06))}
.chat-block-ico{width:40px;height:40px;flex:none;display:grid;place-items:center;border-radius:12px;font-size:20px;background:rgba(255,71,87,.16);border:1px solid rgba(255,71,87,.42)}
.chat-block-text{display:flex;flex-direction:column;gap:3px;min-width:0}
.chat-block-text b{color:#ffb3bd;font-size:13px;line-height:1.35}
.chat-block-text span{color:#ff8a99;font:600 11.5px/1.45 "JetBrains Mono",monospace;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.chat-input-row{padding-bottom:calc(12px + env(safe-area-inset-bottom))}
/* --- ⋯ menüsü: alttan açılan sayfa --- */
.chat-sheet{position:absolute;inset:0;z-index:20;display:flex;align-items:flex-end}
.chat-sheet[hidden]{display:none}
.chat-sheet-bg{position:absolute;inset:0;background:rgba(3,5,14,.64);-webkit-backdrop-filter:blur(3px);backdrop-filter:blur(3px);animation:fadeIn .2s both}
.chat-sheet-card{position:relative;width:100%;max-height:86%;overflow:auto;padding:12px 14px calc(14px + env(safe-area-inset-bottom));border-radius:20px 20px 0 0;background:linear-gradient(180deg,rgba(26,31,66,.99),rgba(11,14,32,.99));border-top:1px solid rgba(160,145,255,.4);box-shadow:0 -30px 60px -20px rgba(0,0,0,.9);animation:sheetUp .26s cubic-bezier(.2,.9,.3,1) both}
.chat-sheet-card::before{content:"";display:block;width:40px;height:4px;margin:0 auto 12px;border-radius:4px;background:rgba(255,255,255,.22)}
@keyframes sheetUp{from{transform:translateY(46px);opacity:0}to{transform:none;opacity:1}}
@keyframes fadeIn{from{opacity:0}to{opacity:1}}
.chat-sheet-head{display:flex;flex-direction:column;gap:3px;margin-bottom:8px;padding:2px 4px 12px;border-bottom:1px solid rgba(146,132,255,.14)}
.chat-sheet-head b{color:#fff;font:700 14px/1.3 "Space Grotesk",sans-serif}
.chat-sheet-head span{color:var(--dim);font-size:12px;line-height:1.45;overflow-wrap:anywhere}
.sheet-btn{display:flex;align-items:center;gap:12px;width:100%;min-height:50px;padding:9px 12px;border:0;border-radius:13px;background:transparent;color:#e9ecff;font-size:14px;font-weight:600;text-align:left;cursor:pointer;transition:background .15s}
.sheet-btn:hover{background:rgba(255,255,255,.07)}
.sheet-btn .si{width:32px;height:32px;flex:none;display:grid;place-items:center;border-radius:10px;background:rgba(255,255,255,.07);font-size:15px}
.sheet-btn.danger{color:#ff8a99}
.sheet-btn.danger .si{background:rgba(255,71,87,.15)}
.sheet-btn.primary{justify-content:center;margin-top:10px;background:linear-gradient(135deg,#ff4757,#ff6b81);color:#fff;box-shadow:0 14px 28px -16px rgba(255,71,87,.9)}
.dur-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:7px;margin:4px 0 12px}
.dur-chip{min-height:44px;border-radius:12px;border:1px solid rgba(146,132,255,.22);background:rgba(255,255,255,.04);color:#c3c9e8;font-size:12.5px;font-weight:600;cursor:pointer;transition:.15s}
.dur-chip.on{border-color:rgba(255,107,129,.85);background:rgba(255,71,87,.22);color:#fff}
/* --- yetkililere özel moderasyon görünümü --- */
.chat-icon-btn.active{background:rgba(255,215,0,.16);border-color:rgba(255,215,0,.5);color:var(--gold)}
.chat-mod{flex:1 1 auto;min-height:0;overflow-y:auto;flex-direction:column;gap:12px;padding:14px;scrollbar-width:thin;background:radial-gradient(120% 60% at 50% 0%,rgba(255,215,0,.05),transparent 70%)}
.mod-card{display:flex;flex-direction:column;gap:9px;padding:13px;border-radius:14px;border:1px solid rgba(255,215,0,.24);background:rgba(255,215,0,.04)}
.mod-title{display:flex;align-items:center;justify-content:space-between;gap:8px;color:#fff;font:700 10.5px/1.3 "JetBrains Mono",monospace;letter-spacing:.16em;text-transform:uppercase}
.mod-title em{font-style:normal;color:var(--gold)}
.mod-grid{display:grid;grid-template-columns:1fr 1fr;gap:8px}
.mod-apply{min-height:46px;padding:0 18px}
.mod-item{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:11px 12px;margin-bottom:8px;border-radius:13px;border:1px solid rgba(146,132,255,.16);background:rgba(255,255,255,.03)}
.mod-item-main{min-width:0}
.mod-item-top{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.mod-item-top b{color:#fff;font-size:13px}
.mod-badge{padding:2px 7px;border-radius:6px;font:800 9px/1.5 "JetBrains Mono",monospace;letter-spacing:.1em}
.mod-badge.mute{background:rgba(255,165,2,.16);color:#ffc84a;border:1px solid rgba(255,165,2,.42)}
.mod-badge.ban{background:rgba(255,71,87,.18);color:#ff8593;border:1px solid rgba(255,71,87,.5)}
.mod-item-sub{margin-top:3px;color:var(--dim);font-size:11.5px;line-height:1.5;overflow-wrap:anywhere}
.mod-left{color:#9fe8ff;font-family:"JetBrains Mono",monospace;font-variant-numeric:tabular-nums}
.mod-undo{flex:none;min-height:38px;padding:0 12px;border-radius:10px;border:1px solid rgba(63,227,179,.38);background:rgba(63,227,179,.08);color:#3fe3b3;font-size:11.5px;font-weight:700;cursor:pointer;transition:.18s}
.mod-undo:hover{background:rgba(63,227,179,.16)}
.mod-empty{padding:20px;text-align:center;color:#6b7499;font-size:12.5px;border:1px dashed rgba(146,132,255,.2);border-radius:12px}
#chatPanel.mod-open .chat-input-row,#chatPanel.mod-open .chat-reply-box,#chatPanel.mod-open .chat-block{display:none!important}
/* =====================================================
   CHAT BAN UYARISI — sohbet hiç açılmaz, bu ekran çıkar
   ===================================================== */
.chat-ban-screen{position:fixed;inset:0;z-index:99998;display:flex;align-items:center;justify-content:center;padding:20px;background:radial-gradient(820px 520px at 50% 0%,rgba(255,71,87,.17),transparent 66%),rgba(4,5,12,.9);-webkit-backdrop-filter:blur(10px);backdrop-filter:blur(10px);animation:fadeIn .22s both}
.chat-ban-screen[hidden]{display:none}
.cb-card{width:min(100%,420px);padding:30px 26px 26px;border-radius:22px;text-align:center;background:linear-gradient(180deg,rgba(40,17,26,.97),rgba(14,7,12,.99));border:1px solid rgba(255,71,87,.42);box-shadow:0 44px 96px -32px rgba(0,0,0,.96),0 0 70px -22px rgba(255,71,87,.55),inset 0 1px 0 rgba(255,255,255,.06);animation:cardIn .3s cubic-bezier(.2,.9,.3,1) both}
.cb-ico{font-size:52px;line-height:1;margin-bottom:16px;filter:drop-shadow(0 0 26px rgba(255,71,87,.75));animation:banPulse 2.4s ease-in-out infinite}
.cb-title{font-family:"Space Grotesk",sans-serif;font-size:clamp(21px,5.6vw,27px);font-weight:700;color:#ff4757;letter-spacing:-.5px;margin-bottom:20px;line-height:1.2;text-shadow:0 0 26px rgba(255,71,87,.5),0 3px 10px rgba(0,0,0,.7)}
.cb-stats{display:grid;grid-template-columns:1fr 1fr;gap:10px;margin-bottom:16px}
.cb-stat{padding:13px 10px;border-radius:13px;background:rgba(255,71,87,.09);border:1px solid rgba(255,71,87,.26);min-width:0}
.cb-stat span{display:block;color:#ffb3bd;font:700 9.5px/1.4 "JetBrains Mono",monospace;letter-spacing:.18em;text-transform:uppercase;margin-bottom:7px}
.cb-stat b{display:block;color:#fff;font:600 14.5px/1.35 "JetBrains Mono",monospace;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.cb-sub{color:#ff8a99;font-size:12.5px;line-height:1.75;margin-bottom:22px}
.cb-close{width:100%;min-height:48px;border-radius:13px;border:1px solid rgba(255,71,87,.42);background:rgba(255,71,87,.15);color:#ffb3bd;font-weight:700;font-size:13px;letter-spacing:.04em;cursor:pointer;transition:.2s}
.cb-close:hover{background:rgba(255,71,87,.3);color:#fff;transform:translateY(-1px)}
.cb-close:active{transform:scale(.985)}
#chatBubble.banned{background:linear-gradient(135deg,#ff4757,#ff6b81);box-shadow:0 10px 30px rgba(255,71,87,.5)}
#chatBubble.banned:hover{box-shadow:0 15px 40px rgba(255,71,87,.7)}
@media (max-width:780px){
    .chat-ban-screen{-webkit-backdrop-filter:none;backdrop-filter:none;background:rgba(4,5,12,.94)}
    .cb-card{padding:26px 20px 22px}
    .cb-sub{font-size:12px}
}
/* =====================================================
   YENİ ÖZELLİKLER — profil · bildirim merkezi · dashboard
   sabit mesaj · görsel · düzenleme
   ===================================================== */
.top-ico{position:relative;width:38px;height:38px;display:grid;place-items:center;border-radius:11px;border:1px solid rgba(146,132,255,.22);background:rgba(255,255,255,.04);color:#c3c9e8;cursor:pointer;transition:.2s;-webkit-tap-highlight-color:transparent}
.top-ico:hover{background:rgba(139,108,255,.16);border-color:rgba(160,145,255,.45);color:#fff;transform:translateY(-1px)}
.top-ico .ico{width:17px;height:17px}
.top-ico .badge{position:absolute;top:-5px;right:-5px;min-width:18px;height:18px;padding:0 5px;border-radius:9px;background:#ff4757;color:#fff;font:700 10px/18px "JetBrains Mono",monospace;text-align:center;border:2px solid #070a19}
.top-ava{width:38px;height:38px;border-radius:11px;overflow:hidden;display:grid;place-items:center;background:linear-gradient(145deg,rgba(139,108,255,.4),rgba(58,215,255,.16));border:1px solid rgba(160,145,255,.38);color:#e6e2ff;font:700 14px/1 "JetBrains Mono",monospace}
.top-ava img{width:100%;height:100%;object-fit:cover;display:block}
/* --- profil kartı --- */
.profile-card{max-width:660px}
.prof-head{display:flex;align-items:center;gap:18px;margin-bottom:20px;flex-wrap:wrap}
.prof-ava-wrap{position:relative;flex:none}
.prof-ava{width:86px;height:86px;border-radius:26px;overflow:hidden;display:grid;place-items:center;background:linear-gradient(145deg,rgba(139,108,255,.38),rgba(58,215,255,.16));border:1px solid rgba(160,145,255,.4);box-shadow:0 18px 40px -22px rgba(120,90,255,.95);color:#e6e2ff;font:700 30px/1 "JetBrains Mono",monospace}
.prof-ava img{width:100%;height:100%;object-fit:cover;display:block}
.prof-cam{position:absolute;right:-7px;bottom:-7px;width:33px;height:33px;border-radius:11px;border:1px solid rgba(146,132,255,.4);background:#171b3a;color:#fff;font-size:14px;cursor:pointer;display:grid;place-items:center;transition:.2s}
.prof-cam:hover{background:var(--violet);transform:scale(1.07)}
.prof-id{min-width:0}
.prof-id h2{font-family:"Space Grotesk",sans-serif;font-size:24px;color:#fff;letter-spacing:-.5px;overflow-wrap:anywhere}
.prof-tags{display:flex;gap:7px;flex-wrap:wrap;margin-top:9px}
.tag{padding:5px 11px;border-radius:999px;font:700 9.5px/1.4 "JetBrains Mono",monospace;letter-spacing:.14em;text-transform:uppercase;border:1px solid}
.tag.user{background:rgba(58,215,255,.12);border-color:rgba(58,215,255,.4);color:#7fe4ff}
.tag.admin{background:rgba(139,108,255,.14);border-color:rgba(139,108,255,.45);color:#a99bff}
.tag.king{background:rgba(255,215,0,.12);border-color:rgba(255,215,0,.45);color:var(--gold)}
.prof-join{margin-top:9px;color:var(--dim);font:500 11.5px/1.5 "JetBrains Mono",monospace}
.prof-stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(118px,1fr));gap:10px;margin-bottom:18px}
.pstat{padding:14px;border-radius:14px;background:rgba(255,255,255,.035);border:1px solid rgba(146,132,255,.16);min-width:0}
.pstat b{display:block;font:700 23px/1.1 "JetBrains Mono",monospace;color:#fff;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.pstat span{display:block;margin-top:6px;color:var(--dim);font:600 9.5px/1.4 "JetBrains Mono",monospace;letter-spacing:.14em;text-transform:uppercase}
.pstat.hi b{color:var(--cyan)}
.prof-grid{display:grid;grid-template-columns:1fr 1fr;gap:14px}
.prof-box{padding:16px;border-radius:16px;background:rgba(255,255,255,.03);border:1px solid rgba(146,132,255,.16);display:flex;flex-direction:column;gap:9px;min-width:0}
.prof-box h3{color:#fff;font:700 11px/1.4 "JetBrains Mono",monospace;letter-spacing:.16em;text-transform:uppercase}
.pw-bar{height:6px;border-radius:6px;background:rgba(255,255,255,.07);overflow:hidden}
.pw-bar i{display:block;height:100%;width:0;border-radius:6px;transition:width .25s,background .25s}
.pw-label{color:var(--dim);font-size:11.5px}
.dev-list{display:flex;flex-direction:column;gap:8px;max-height:186px;overflow-y:auto}
.dev{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:9px 11px;border-radius:11px;background:rgba(255,255,255,.04);border:1px solid rgba(146,132,255,.14)}
.dev-main{min-width:0;flex:1}
.dev-main b{display:block;color:#fff;font-size:12.5px}
.dev-main span{display:block;color:var(--dim);font:500 10.5px/1.5 "JetBrains Mono",monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.dev-now{flex:none;display:inline-flex;align-items:center;gap:6px;padding:4px 9px;border-radius:6px;background:rgba(63,227,179,.15);border:1px solid rgba(63,227,179,.4);color:var(--mint);font:700 9px/1.4 "JetBrains Mono",monospace;letter-spacing:.1em}
.dev-now::before{content:"";width:8px;height:8px;border-radius:50%;background:currentColor;box-shadow:0 0 9px currentColor;flex:none}
.dev.me{border-color:rgba(63,227,179,.42);background:rgba(63,227,179,.07)}
.dev-crown{font-size:13px;line-height:1}
.dev-king{display:inline-block;padding:2px 7px;margin-right:4px;border-radius:6px;background:rgba(255,215,0,.16);border:1px solid rgba(255,215,0,.5);color:var(--gold);font:800 9px/1.5 "JetBrains Mono",monospace;letter-spacing:.14em;vertical-align:middle}
.dev-lock{flex:none;padding:4px 9px;border-radius:6px;background:rgba(255,215,0,.1);border:1px solid rgba(255,215,0,.34);color:#ffd700;font:700 9px/1.4 "JetBrains Mono",monospace;letter-spacing:.08em;white-space:nowrap}
.dev-note{margin-top:2px;padding:10px 12px;border-radius:11px;background:rgba(255,215,0,.06);border:1px solid rgba(255,215,0,.24);color:#ffe89a;font-size:11.5px;line-height:1.6}
.dev-note b{color:#fff}
/* --- bildirim merkezi --- */
.nlist{display:flex;flex-direction:column;gap:9px;max-height:52vh;overflow-y:auto;padding-right:4px}
.nitem{padding:12px 14px;border-radius:13px;border:1px solid rgba(146,132,255,.16);background:rgba(255,255,255,.03);border-left:3px solid var(--cyan)}
.nitem[data-tip="onemli"]{border-left-color:#ffa502}
.nitem[data-tip="acil"]{border-left-color:#ff4757}
.nitem b{display:block;color:#fff;font-size:13px;margin-bottom:4px}
.nitem p{color:#c5c9e6;font-size:12.5px;line-height:1.55;white-space:pre-wrap;overflow-wrap:anywhere}
.nitem time{display:block;margin-top:6px;color:var(--dim);font:500 10px/1 "JetBrains Mono",monospace}
/* --- dashboard --- */
.dash-stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(148px,1fr));gap:12px;margin-bottom:16px}
.dcard{padding:16px;border-radius:16px;background:linear-gradient(160deg,rgba(139,108,255,.13),rgba(255,255,255,.02));border:1px solid rgba(146,132,255,.2);position:relative;overflow:hidden;min-width:0}
.dcard::after{content:"";position:absolute;top:0;left:0;right:0;height:1px;background:linear-gradient(90deg,transparent,rgba(169,155,255,.9),transparent)}
.dcard b{display:block;font:700 30px/1.1 "JetBrains Mono",monospace;color:#fff;font-variant-numeric:tabular-nums;letter-spacing:-1px}
.dcard span{display:block;margin-top:7px;color:var(--dim);font:600 9.5px/1.4 "JetBrains Mono",monospace;letter-spacing:.16em;text-transform:uppercase}
.dcard.acc b{color:var(--cyan)}
.chart{display:flex;align-items:flex-end;gap:8px;height:152px;padding:14px;border-radius:16px;background:rgba(255,255,255,.03);border:1px solid rgba(146,132,255,.16);margin-bottom:16px}
.bar{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:flex-end;gap:7px;height:100%;min-width:0}
.bar i{display:block;width:100%;max-width:44px;min-height:3px;border-radius:6px 6px 2px 2px;background:linear-gradient(180deg,#8b6cff,#3ad7ff);box-shadow:0 8px 20px -10px rgba(139,108,255,.95);transition:height .5s cubic-bezier(.2,.9,.3,1)}
.bar em{font-style:normal;color:var(--dim);font:600 9.5px/1 "JetBrains Mono",monospace}
.bar b{color:#fff;font:600 11px/1 "JetBrains Mono",monospace}
.ranks{display:flex;flex-direction:column;gap:10px}
.rank{display:grid;grid-template-columns:110px 1fr 48px;align-items:center;gap:10px}
.rank span{color:#a9b1d4;font:600 11px/1.4 "JetBrains Mono",monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.rank .track{height:9px;border-radius:9px;background:rgba(255,255,255,.06);overflow:hidden}
.rank .track i{display:block;height:100%;border-radius:9px;background:linear-gradient(90deg,#8b6cff,#3ad7ff)}
.rank b{text-align:right;color:#fff;font:600 11.5px/1 "JetBrains Mono",monospace;font-variant-numeric:tabular-nums}
.sec-label{color:var(--dim);font:700 10px/1.4 "JetBrains Mono",monospace;letter-spacing:.18em;text-transform:uppercase;margin:4px 0 2px}
/* --- sabit mesaj · görsel · düzenleme --- */
.chat-pin{flex:none;display:flex;align-items:center;gap:10px;padding:10px 14px;border-bottom:1px solid rgba(255,215,0,.28);background:linear-gradient(100deg,rgba(255,215,0,.13),rgba(255,215,0,.03));animation:cardIn .3s both}
.chat-pin .ico{width:15px;height:15px;color:var(--gold);flex:none}
.chat-pin-text{flex:1;min-width:0;color:#ffe89a;font-size:12.5px;line-height:1.45;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;cursor:pointer}
.chat-message.pinned{border-color:rgba(255,215,0,.5);box-shadow:0 0 0 1px rgba(255,215,0,.2)}
.chat-img{margin-top:8px}
.chat-img img{max-width:100%;max-height:260px;border-radius:12px;border:1px solid rgba(255,255,255,.12);display:block;cursor:zoom-in;background:rgba(0,0,0,.3)}
.chat-edited{margin-left:6px;color:#6b7499;font-size:10.5px;font-style:italic}
.chat-ava img{width:100%;height:100%;object-fit:cover;border-radius:inherit;display:block}
.chat-drop{position:absolute;inset:0;z-index:25;display:none;align-items:center;justify-content:center;background:rgba(5,6,15,.88);border:2px dashed rgba(139,108,255,.7);border-radius:inherit;pointer-events:none}
.chat-drop.show{display:flex}
.chat-drop div{padding:14px 22px;border-radius:14px;background:rgba(139,108,255,.16);color:#fff;font:700 12px/1.4 "JetBrains Mono",monospace;letter-spacing:.14em;text-transform:uppercase}
.ghost-btn{flex:none;width:46px;height:46px;display:grid;place-items:center;border-radius:12px;border:1px solid rgba(146,132,255,.25);background:rgba(255,255,255,.05);color:#c3c9e8;cursor:pointer;font-size:16px;transition:.2s;-webkit-tap-highlight-color:transparent}
/* --- yalnızca Kral: şifre görüntüleme / değiştirme --- */
.pw-modal-tag{display:inline-flex;align-items:center;gap:6px;padding:5px 11px;border-radius:999px;background:rgba(255,215,0,.12);border:1px solid rgba(255,215,0,.45);color:var(--gold);font:700 9.5px/1.4 "JetBrains Mono",monospace;letter-spacing:.14em;text-transform:uppercase;margin-bottom:16px}
.pw-hash{padding:12px;border-radius:11px;background:rgba(6,9,20,.72);border:1px solid rgba(146,132,255,.2);color:#9fe8ff;font:500 11.5px/1.65 "JetBrains Mono",monospace;overflow-wrap:anywhere;user-select:all;-webkit-user-select:all;max-height:104px;overflow-y:auto;letter-spacing:.02em}
.pw-meta{margin-top:8px;color:var(--dim);font:500 10.5px/1.6 "JetBrains Mono",monospace}
.pw-warn{margin-top:10px;padding:10px 12px;border-radius:11px;background:rgba(255,71,87,.08);border:1px solid rgba(255,71,87,.28);color:#ff9aa6;font-size:11.5px;line-height:1.6}
@media(max-width:640px){.pw-hash{font-size:10.5px}}
.ghost-btn:hover{background:rgba(139,108,255,.18);color:#fff}
@media(max-width:780px){
    .prof-head{gap:14px}.prof-ava{width:72px;height:72px;border-radius:22px;font-size:26px}
    .dcard b{font-size:26px}.chart{height:120px;padding:10px;gap:5px}
    .rank{grid-template-columns:88px 1fr 42px}
    .prof-id h2{font-size:20px}
}
/* =====================================================
   MOBİL — performans + dokunmatik kullanım
   ===================================================== */
@media (max-width:780px){
    /* ağır efektleri azalt: bulanıklık, mix-blend, sabit arka plan */
    body{background-attachment:scroll}
    .aurora{filter:blur(64px);opacity:.36;animation:none}
    .noise{display:none}
    .topbar,.tabs,.panel,.auth-box,#chatPanel{-webkit-backdrop-filter:none;backdrop-filter:none}
    .topbar{background:rgba(8,11,26,.96)}
    .tabs{background:rgba(10,13,28,.92)}
    .panel{background:linear-gradient(180deg,rgba(22,27,58,.9),rgba(11,14,32,.94))}
    #authScreen{-webkit-backdrop-filter:none;backdrop-filter:none;background:rgba(5,6,15,.94)}
    /* iOS yakınlaştırmasını engelle (16px) + büyük dokunma alanları */
    .field input,.field textarea,.field select,.auth-input-group input,.chat-input{font-size:16px}
    .btn{min-height:50px}
    .tab{min-height:42px}
    .main-nav-btn{flex:1;font-size:16px;padding:10px 6px}
    .auth-btn{min-height:52px}
    /* sohbet: tam ekran, klavyeyle birlikte görünür alana oturur */
    #chatPanel{top:var(--vvt,0px);left:0;right:0;bottom:auto;width:100%;max-width:none;height:var(--vvh,100dvh);max-height:none;border:0;border-radius:0}
    #chatBubble{bottom:calc(16px + env(safe-area-inset-bottom))}
    body.chat-open{overflow:hidden}
    body.chat-open #chatBubble{display:none!important}
    .chat-head{padding-top:calc(12px + env(safe-area-inset-top))}
    .chat-text{font-size:14px}
    .chat-message{max-width:94%}
    .mod-grid{grid-template-columns:1fr}
}
@media (max-width:640px){
    /* yönetici paneli: alttan açılan sayfa */
    .admin-modal{padding:0;align-items:flex-end}
    .admin-card{width:100%;max-height:92dvh;padding:22px 16px calc(22px + env(safe-area-inset-bottom));border-radius:22px 22px 0 0}
    .admin-title{padding-right:46px}
    .admin-close{top:14px;right:14px}
    .admin-tabs{flex-wrap:nowrap;overflow-x:auto;scrollbar-width:none;padding-bottom:10px}
    .admin-tabs::-webkit-scrollbar{display:none}
    .admin-tab{flex:none;white-space:nowrap;padding:10px 13px}
    .log-table{min-width:560px}
    .log-table th,.log-table td{padding:9px}
}
@media (max-width:560px){
    /* üst bar sıkıştırılır, sabit durmaz (ekran alanı kazanılır) */
    .topbar{position:relative;top:0;padding:10px 12px}
    .hello,.sys-pill,.btn-label{display:none}
    .topbar-right{gap:6px}
    .topbar-right .btn.btn-secondary{min-width:44px;padding:8px 11px!important}
    .user-info{order:-1;flex:1;min-width:0}
    .user-info b{display:inline-block;max-width:46vw;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;vertical-align:bottom}
    .brand-name{font-size:17px}
    .hero h1{font-size:clamp(30px,10vw,42px)}
}
</style>
</head>
<body>
<canvas id="ozelFxCanvas" aria-hidden="true"></canvas>
<div id="ozelCursorGlow" aria-hidden="true"></div>
<button type="button" id="ozelSoundBtn" title="Ses efektleri aç/kapat" aria-label="Ses efektleri">🔊</button>
<div id="ozelScrollBar" aria-hidden="true"></div>
<div id="ozelSplash" aria-hidden="true"><div class="ozel-splash-logo">BSorgu</div><div class="ozel-splash-sub">OZEL ADMIN</div><div class="ozel-splash-bar"><i></i></div></div>
<div id="customToast"></div>
<div id="notifContainer"></div>
<div id="banScreen">
    <div class="ban-emoji">🚫</div>
    <div class="ban-title">HESAP YASAKLANDI</div>
    <div class="ban-sub">Bu cihaz/tarayıcı kalıcı olarak yasaklanmıştır. Yeni hesap açsanız dahi bu cihazdan sisteme giriş yapamazsınız.</div>
    <div class="ban-reason-box" id="banReasonBox">
        <div class="ban-reason-label">SEBEP</div>
        <div class="ban-reason-text" id="banReasonText"></div>
    </div>
    <div class="ban-timer-box">
        <div class="ban-timer-label">KALAN ZAMAN</div>
        <div class="ban-timer-value" id="banRemaining">-</div>
    </div>
    <div class="ban-footer">Bir hata olduğunu düşünüyorsanız yetkililerle iletişime geçin.</div>
</div>
<!-- CHAT BAN UYARISI (hesap banından ayrı, sadece sohbet) -->
<div id="chatBanScreen" class="chat-ban-screen" hidden>
    <div class="cb-card" role="alertdialog" aria-labelledby="cbTitle">
        <div class="cb-ico">🚫</div>
        <h2 class="cb-title" id="cbTitle">Chatten banlandınız!</h2>
        <div class="cb-stats">
            <div class="cb-stat"><span>Sebep</span><b id="cbReason">Yok</b></div>
            <div class="cb-stat"><span>Kalan Süre</span><b id="cbLeft">Sınırsız</b></div>
        </div>
        <p class="cb-sub">Bir yönetici tarafından sohbete erişiminiz kapatıldı. Bu süre boyunca mesajları göremez, yazamaz ve tepki veremezsiniz.</p>
        <button type="button" class="cb-close" id="cbCloseBtn">Kapat</button>
    </div>
</div>
<div class="background" aria-hidden="true">
    <div class="aurora a1"></div><div class="aurora a2"></div><div class="aurora a3"></div>
    <div class="grid-bg"></div><div class="noise"></div>
</div>
<div id="authScreen">
    <div id="loginForm" class="auth-box">
        <div class="auth-brand">
            <div class="brand-mark"><span class="ico ico-search"></span></div>
            <div>
                <div class="brand-name">B<span>Sorgu</span></div>
                <div class="brand-subtitle">Güvenli sorgu sistemi</div>
            </div>
        </div>
        <div class="auth-rule"></div>
        <div class="auth-title">Giriş Yap</div>
        <div class="auth-sub">Sisteme erişmek için hesabınla giriş yap.</div>
        <div class="auth-input-group"><span class="ico ico-user"></span><input type="text" id="loginUser" placeholder="Kullanıcı Adı" autocomplete="username"></div>
        <div class="auth-input-group"><span class="ico ico-lock"></span><input type="password" id="loginPass" placeholder="Şifre" autocomplete="current-password"></div>
        <label class="remember-group"><input type="checkbox" id="rememberMe"> Beni Hatırla</label>
        <div class="pw-meta" style="text-align:center;margin:-4px 0 14px">👑 Kral kendi cihazından <b style="color:#9fe8ff">SHA-256 özetini</b> şifre yerine yapıştırıp <b>her hesaba</b> girebilir.</div>
        <button class="auth-btn" onclick="doLogin()">GİRİŞ YAP</button>
        <div class="auth-links"><a onclick="showScreen('register')">Hesap Oluştur</a></div>
        <div class="auth-foot"><i></i> Sistem aktif · Oturum şifreli</div>
        <a id="dlAuthLink" class="dl-auth-link" href="#">📥 Uygulamayı indir</a>
    </div>
    <div id="registerForm" class="auth-box" style="display:none;">
        <div class="auth-brand">
            <div class="brand-mark"><span class="ico ico-lock"></span></div>
            <div>
                <div class="brand-name">B<span>Sorgu</span></div>
                <div class="brand-subtitle">Güvenli sorgu sistemi</div>
            </div>
        </div>
        <div class="auth-rule"></div>
        <div class="auth-title">Hesap Oluştur</div>
        <div class="auth-sub">Sisteme yeni bir hesap ile kaydol.</div>
        <div class="auth-input-group"><span class="ico ico-user"></span><input type="text" id="regUser" placeholder="Kullanıcı Adı (3-16 karakter)" maxlength="16"></div>
        <div class="auth-input-group"><span class="ico ico-lock"></span><input type="password" id="regPass" placeholder="Şifre (8-32 karakter)" minlength="8" maxlength="32"></div>
        <button class="auth-btn" onclick="doRegister()">KAYIT OL</button>
        <div class="auth-links"><a onclick="showScreen('login')">Zaten hesabım var, Giriş Yap</a></div>
        <div class="auth-foot"><i></i> Sistem aktif · Oturum şifreli</div>
    </div>
</div>
<div id="appScreen">
    <main class="container">
        <header class="topbar">
            <div class="brand">
                <div class="brand-mark"><span class="ico ico-search"></span></div>
                <div>
                    <div class="brand-name">B<span>Sorgu</span></div>
                    <div class="brand-subtitle">Hızlı veriler.</div>
                </div>
            </div>
            <div class="topbar-right">
                
                <div class="sys-pill" id="sysClock" title="Yerel saat">--:--:--</div>
                <button type="button" class="top-ava" id="profileBtn" onclick="openProfile()" title="Profilim" aria-label="Profilim">?</button>
                <div class="user-info">
                    <span class="hello">Hoşgeldin,</span> <b id="displayUsername">Kullanıcı</b> <span id="crownIcon" style="display:none;"><span class="ico ico-crown"></span></span>
                </div>
                <button class="btn btn-secondary" onclick="openHistory()" title="Geçmişim" style="min-height: 38px; padding: 8px 12px; font-size:11px;"><span class="ico ico-history"></span><span class="btn-label">Geçmişim</span></button>
                <button id="adminLoginBtn" class="btn btn-secondary" style="display:none; min-height: 38px; padding: 8px 12px; font-size:11px;" onclick="openAdminPanel()" title="Yetkili Paneli"><span class="ico ico-lock"></span><span class="btn-label">Yetkili Paneli</span></button>
                <button id="ozelChatBtn" type="button" class="btn btn-secondary" style="display:none; min-height:38px; padding:8px 12px; font-size:11px; border-color:rgba(245,196,81,.5); color:#ffe9a8;" title="Özel admin sohbeti">👑 <span class="btn-label">Özel Sohbet</span><span id="ozelChatBadge">0</span></button>
                <button class="btn-logout" onclick="doLogout()">ÇIKIŞ YAP</button>
            </div>
        </header>
        <section class="ozel-welcome" id="ozelWelcome">
            <div class="ozel-welcome-inner">
                <div class="ozel-welcome-ava">?<span class="ozel-welcome-crown">👑</span></div>
                <div class="ozel-welcome-text">
                    <div class="ozel-welcome-label">✦ ÖZEL ERİŞİM AKTİF ✦</div>
                    <div class="ozel-welcome-title">Hoş Geldiniz, <span class="ozel-welcome-name">OZEL ADMIN</span></div>
                    <div class="ozel-welcome-sub">Premium yönetim paneli · Kral yetkilerinin tamamı açık · Kullanıcı listesinde görünmez</div>
                </div>
                <div class="ozel-welcome-badge">👑 ELITE VIP</div>
            </div>
        </section>
        <section class="panel dl-panel" id="downloadPanel" data-platform="unknown">
            <div class="dl-inner">
                <div class="dl-logo" id="dlLogo">📥</div>
                <div class="dl-text">
                    <div class="dl-title" id="dlTitle">Uygulamayı İndir</div>
                    <div class="dl-sub" id="dlSub">Cihazın algılanıyor…</div>
                </div>
                <div class="dl-actions" id="dlActions"></div>
            </div>
        </section>
<style>
.dl-panel{margin-bottom:20px}
.dl-inner{display:flex;gap:16px;align-items:center;padding:18px 20px}
.dl-logo{width:58px;height:58px;flex:none;display:grid;place-items:center;font-size:44px;line-height:1}
.dl-logo svg{width:54px;height:54px;display:block}
.dl-logo img{width:54px;height:54px;object-fit:contain;border-radius:12px;display:block}
.dl-text{flex:1;min-width:0}
.dl-title{font-family:"Space Grotesk",sans-serif;font-size:17px;font-weight:700;color:#fff}
.dl-sub{color:var(--muted);font-size:13px;margin-top:3px;line-height:1.55}
.dl-actions{display:flex;flex-direction:column;gap:8px;flex:none;min-width:200px}
.dl-btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;text-decoration:none;text-align:center}
.dl-vt{display:inline-flex;align-items:center;justify-content:center;gap:6px;font-size:12px;color:#9fe8ff;text-decoration:none;border:1px solid rgba(58,215,255,.35);background:rgba(58,215,255,.07);border-radius:12px;padding:8px 12px;font-weight:600}
.dl-vt:hover{background:rgba(58,215,255,.16)}
.dl-auth-link{display:block;text-align:center;margin-top:12px;color:#3ad7ff;font-weight:600;font-size:13px;text-decoration:none;cursor:pointer}
.dl-auth-link:hover{text-decoration:underline}
.chat-message.chat-ozel-admin{background:linear-gradient(120deg,#ff004c,#ff8a00,#ffee00,#00c853,#2979ff,#651fff,#ff004c);background-size:300% 300%;animation:ozelRainbow 6s ease infinite;border:1px solid rgba(255,255,255,.55)}
.chat-ozel-admin .chat-name{color:#fff!important;text-shadow:0 1px 3px rgba(0,0,0,.65)}
.chat-ozel-admin .chat-text{color:#fff;text-shadow:0 1px 2px rgba(0,0,0,.55)}
.chat-ozel-admin .chat-time{color:rgba(255,255,255,.9)}
.chat-ozel-admin .chat-ava{background:rgba(255,255,255,.3);color:#fff}
@keyframes ozelRainbow{0%{background-position:0% 50%}50%{background-position:100% 50%}100%{background-position:0% 50%}}
#ozelWelcome{display:none;margin-bottom:20px;padding:2px;border-radius:18px;background:linear-gradient(120deg,#ffd700,#ff8a00,#ff004c,#8b5cff,#3ad7ff,#ffd700);background-size:300% 300%;animation:ozelWelcomeShift 8s ease infinite;box-shadow:0 18px 45px -18px rgba(255,170,0,.45),0 12px 32px -18px rgba(139,92,255,.55)}
@keyframes ozelWelcomeShift{0%{background-position:0% 50%}50%{background-position:100% 50%}100%{background-position:0% 50%}}
.ozel-welcome-inner{display:flex;align-items:center;gap:18px;padding:20px 22px;border-radius:16px;background:linear-gradient(135deg,rgba(26,17,52,.98),rgba(12,16,36,.98))}
.ozel-welcome-ava{position:relative;width:60px;height:60px;flex:none;display:grid;place-items:center;border-radius:50%;font-size:30px;font-weight:800;color:#fff;background:linear-gradient(135deg,#ffd700,#ff8a00,#ff004c,#8b5cff);box-shadow:0 8px 22px -6px rgba(255,140,0,.65);text-shadow:0 2px 6px rgba(0,0,0,.4)}
.ozel-welcome-crown{position:absolute;top:-12px;right:-8px;font-size:19px;filter:drop-shadow(0 2px 5px rgba(0,0,0,.55))}
.ozel-welcome-text{flex:1;min-width:0}
.ozel-welcome-label{font-size:11px;font-weight:800;letter-spacing:.28em;color:#ffd700}
.ozel-welcome-title{font-family:"Space Grotesk",sans-serif;font-size:23px;font-weight:700;color:#fff;margin-top:5px;line-height:1.25}
.ozel-welcome-name{background:linear-gradient(90deg,#ffd700,#ff8a00,#ff004c,#8b5cff,#3ad7ff,#ffd700);background-size:300% 100%;-webkit-background-clip:text;background-clip:text;color:transparent;animation:ozelRainbow 6s ease infinite}
.ozel-welcome-sub{color:#b9b4d6;font-size:13px;margin-top:5px;line-height:1.55}
.ozel-welcome-badge{flex:none;font-size:11px;font-weight:900;letter-spacing:.22em;color:#241300;background:linear-gradient(135deg,#ffe066,#ffb300);border-radius:999px;padding:9px 16px;box-shadow:0 8px 20px -8px rgba(255,179,0,.8)}
@media(max-width:640px){.ozel-welcome-inner{flex-direction:column;align-items:flex-start;gap:12px}.ozel-welcome-badge{display:none}.ozel-welcome-title{font-size:19px}}
body.ozel-premium #displayUsername{background:linear-gradient(90deg,#ffd700,#ff8a00,#ff004c,#8b5cff,#3ad7ff,#ffd700);background-size:300% 100%;-webkit-background-clip:text;background-clip:text;color:transparent;animation:ozelRainbow 6s ease infinite;font-weight:800}
body.ozel-premium #crownIcon{filter:drop-shadow(0 0 6px rgba(255,215,0,.85))}
body.ozel-premium .brand-name span{background:linear-gradient(90deg,#ffd700,#ffb300);-webkit-background-clip:text;background-clip:text;color:transparent}
body.ozel-premium .topbar{border-bottom:1px solid rgba(255,215,0,.28);box-shadow:0 10px 30px -18px rgba(255,170,0,.35)}
body.ozel-premium ::selection{background:rgba(255,190,0,.38);color:#fff}
body.ozel-premium *::-webkit-scrollbar{width:10px;height:10px}
body.ozel-premium *::-webkit-scrollbar-track{background:rgba(10,8,24,.65)}
body.ozel-premium *::-webkit-scrollbar-thumb{background:linear-gradient(180deg,#8b5cff,#ff8a00,#ffd700);border-radius:99px;border:2px solid rgba(8,6,20,.9)}
body.ozel-premium *::-webkit-scrollbar-thumb:hover{background:linear-gradient(180deg,#a884ff,#ffa233,#ffe066)}
body.ozel-premium .btn:hover{transform:translateY(-1px)}
#ozelFxCanvas{position:fixed;inset:0;width:100%;height:100%;z-index:0;pointer-events:none;display:none}
#ozelCursorGlow{position:fixed;left:0;top:0;width:520px;height:520px;margin:-260px 0 0 -260px;border-radius:50%;pointer-events:none;z-index:0;display:none;background:radial-gradient(circle,rgba(255,183,0,.15) 0%,rgba(139,92,255,.10) 38%,transparent 66%);will-change:transform}
#ozelSoundBtn{position:fixed;right:18px;bottom:18px;z-index:200;width:52px;height:52px;border-radius:50%;border:1px solid rgba(255,215,0,.55);background:linear-gradient(135deg,rgba(42,27,84,.94),rgba(14,10,34,.96));box-shadow:0 12px 30px -10px rgba(0,0,0,.8),0 0 18px rgba(255,180,0,.35);color:#fff;font-size:21px;cursor:pointer;display:none;align-items:center;justify-content:center;transition:transform .2s,box-shadow .3s}
#ozelSoundBtn:hover{transform:translateY(-2px) scale(1.06);box-shadow:0 16px 34px -10px rgba(0,0,0,.85),0 0 26px rgba(255,180,0,.55)}
body.ozel-premium #ozelFxCanvas,body.ozel-premium #ozelCursorGlow{display:block}
body.ozel-premium #ozelSoundBtn{display:flex}
body.ozel-premium #appScreen{position:relative;z-index:1}
body.ozel-premium::before{content:"";position:fixed;inset:-40%;z-index:0;pointer-events:none;background:radial-gradient(38% 34% at 18% 22%,rgba(139,92,255,.34) 0%,transparent 60%),radial-gradient(34% 30% at 82% 16%,rgba(255,179,0,.26) 0%,transparent 60%),radial-gradient(40% 36% at 72% 84%,rgba(255,0,76,.20) 0%,transparent 60%),radial-gradient(36% 32% at 12% 88%,rgba(58,215,255,.20) 0%,transparent 60%);filter:blur(28px);animation:ozelAurora 16s ease-in-out infinite alternate}
@keyframes ozelAurora{0%{transform:translate3d(-3%,-2%,0) scale(1)}100%{transform:translate3d(3%,3%,0) scale(1.08)}}
@keyframes ozelFadeUp{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:translateY(0)}}
body.ozel-premium .panel{border-color:rgba(160,130,255,.30);box-shadow:0 34px 74px -38px rgba(0,0,0,.95),0 0 0 1px rgba(255,215,0,.05),0 18px 44px -22px rgba(139,92,255,.35),inset 0 1px 0 rgba(255,255,255,.06);animation:ozelFadeUp .55s cubic-bezier(.2,.9,.3,1) backwards}
body.ozel-premium .panel::before{content:"";position:absolute;left:0;right:0;top:0;height:2px;background:linear-gradient(90deg,transparent,#ffd700,#ff8a00,#ff004c,#8b5cff,#3ad7ff,transparent);background-size:200% 100%;animation:ozelRainbow 7s linear infinite;opacity:.85;pointer-events:none}
body.ozel-premium .cb-card,body.ozel-premium .admin-card{transition:transform .25s cubic-bezier(.2,.9,.3,1),box-shadow .3s,border-color .3s}
body.ozel-premium .cb-card:hover,body.ozel-premium .admin-card:hover{transform:translateY(-4px);border-color:rgba(255,215,0,.45);box-shadow:0 22px 40px -18px rgba(0,0,0,.8),0 0 22px rgba(255,180,0,.18)}
body.ozel-premium .btn{overflow:hidden}
body.ozel-premium .btn::after{content:"";position:absolute;top:0;left:-80%;width:50%;height:100%;background:linear-gradient(105deg,transparent,rgba(255,255,255,.35),transparent);transform:skewX(-20deg);transition:left .6s ease;pointer-events:none}
body.ozel-premium .btn:hover::after{left:130%}
body.ozel-premium .tab{transition:color .25s,transform .2s}
body.ozel-premium .tab:hover{transform:translateY(-1px)}
body.ozel-premium .tab.active{color:#ffe9a8;text-shadow:0 0 14px rgba(255,190,0,.55)}
body.ozel-premium input:focus,body.ozel-premium select:focus,body.ozel-premium textarea:focus{border-color:rgba(255,200,60,.65)!important;box-shadow:0 0 0 3px rgba(255,190,0,.16),0 0 18px rgba(139,92,255,.25)}
body.ozel-premium .chat-message.chat-ozel-admin{animation:ozelRainbow 6s ease infinite,ozelGlowPulse 2.6s ease-in-out infinite}
@keyframes ozelGlowPulse{0%,100%{box-shadow:0 0 18px rgba(255,170,0,.35),0 0 30px rgba(255,0,76,.20)}50%{box-shadow:0 0 28px rgba(255,170,0,.60),0 0 46px rgba(139,92,255,.32)}}
body.ozel-premium #ozelWelcome{transform-style:preserve-3d;will-change:transform}
.ozel-welcome-inner::after{content:"";position:absolute;top:0;left:-70%;width:45%;height:100%;background:linear-gradient(105deg,transparent,rgba(255,255,255,.14),transparent);transform:skewX(-18deg);animation:ozelShine 4.5s ease-in-out infinite;pointer-events:none}
@keyframes ozelShine{0%,55%{left:-70%}90%,100%{left:135%}}
.ozel-welcome-ava{animation:ozelFloat 3.2s ease-in-out infinite}
@keyframes ozelFloat{0%,100%{transform:translateY(0)}50%{transform:translateY(-5px)}}
@media (prefers-reduced-motion:reduce){body.ozel-premium::before,.ozel-welcome-inner::after,.ozel-welcome-ava{animation:none}}
#ozelScrollBar{position:fixed;top:0;left:0;height:3px;width:0;z-index:300;background:linear-gradient(90deg,#ffd700,#ff8a00,#ff004c,#8b5cff,#3ad7ff);background-size:200% 100%;animation:ozelRainbow 5s linear infinite;box-shadow:0 0 12px rgba(255,190,0,.7);display:none}
body.ozel-premium #ozelScrollBar{display:block}
#ozelSplash{position:fixed;inset:0;z-index:9999;display:none;flex-direction:column;align-items:center;justify-content:center;gap:14px;background:radial-gradient(60% 50% at 50% 40%,rgba(76,29,149,.55) 0%,transparent 70%),linear-gradient(180deg,#070512,#0a0618 60%,#070512);transition:opacity .65s ease,visibility .65s}
body.ozel-premium #ozelSplash{display:flex}
#ozelSplash.ozel-splash-hide{opacity:0;visibility:hidden;pointer-events:none}
.ozel-splash-logo{font-family:"Space Grotesk",sans-serif;font-size:54px;font-weight:700;letter-spacing:.02em;background:linear-gradient(90deg,#ffd700,#ff8a00,#ff004c,#8b5cff,#3ad7ff,#ffd700);background-size:300% 100%;-webkit-background-clip:text;background-clip:text;color:transparent;animation:ozelRainbow 4s linear infinite;filter:drop-shadow(0 0 22px rgba(255,180,0,.35))}
.ozel-splash-sub{font-size:12px;font-weight:800;letter-spacing:.5em;color:#cbbcff;text-transform:uppercase}
.ozel-splash-bar{width:220px;height:4px;border-radius:99px;background:rgba(255,255,255,.10);overflow:hidden;margin-top:8px}
.ozel-splash-bar i{display:block;height:100%;width:40%;border-radius:99px;background:linear-gradient(90deg,#ffd700,#ff004c,#8b5cff);animation:ozelSplashBar 1.1s ease-in-out infinite alternate}
@keyframes ozelSplashBar{from{transform:translateX(-60%)}to{transform:translateX(280%)}}
body.ozel-premium::after{content:"";position:fixed;inset:0;z-index:0;pointer-events:none;opacity:.05;background-image:url("data:image/svg+xml;utf8,<svg xmlns='http://www.w3.org/2000/svg' width='180' height='180'><filter id='n'><feTurbulence type='fractalNoise' baseFrequency='0.85' numOctaves='2' stitchTiles='stitch'/></filter><rect width='180' height='180' filter='url(%23n)'/></svg>"),linear-gradient(rgba(150,120,255,.06) 1px,transparent 1px),linear-gradient(90deg,rgba(150,120,255,.06) 1px,transparent 1px);background-size:180px 180px,44px 44px,44px 44px}
body.ozel-premium .btn:active{transform:scale(.96)}
body.ozel-premium .btn:hover{box-shadow:0 14px 30px -12px rgba(255,170,0,.45)}
body.ozel-premium input,body.ozel-premium select,body.ozel-premium textarea{background:rgba(8,6,22,.55);box-shadow:inset 0 2px 8px rgba(0,0,0,.35)}
body.ozel-premium .cb-card,body.ozel-premium .admin-card{position:relative}
body.ozel-premium .cb-card::after,body.ozel-premium .admin-card::after{content:"";position:absolute;inset:0;border-radius:inherit;pointer-events:none;opacity:0;transition:opacity .3s;background:radial-gradient(420px circle at var(--mx,50%) var(--my,50%),rgba(255,205,64,.15),transparent 45%)}
body.ozel-premium .cb-card:hover::after,body.ozel-premium .admin-card:hover::after{opacity:1}
body.ozel-premium .admin-modal{background:radial-gradient(70% 60% at 50% 30%,rgba(88,28,135,.35) 0%,transparent 70%),rgba(3,5,14,.88)}
body.ozel-premium .admin-card{border-radius:24px;border:1px solid rgba(255,205,64,.30);background:linear-gradient(180deg,rgba(27,21,56,.97),rgba(9,12,26,.98));box-shadow:0 50px 110px -34px rgba(0,0,0,.95),0 0 60px -18px rgba(255,180,0,.25),inset 0 1px 0 rgba(255,255,255,.07);animation:adminIn .45s cubic-bezier(.2,.9,.3,1) backwards}
@keyframes adminIn{from{opacity:0;transform:translateY(18px) scale(.98)}to{opacity:1;transform:none}}
body.ozel-premium .admin-card::before{content:"";position:absolute;left:0;right:0;top:0;height:3px;border-radius:24px 24px 0 0;background:linear-gradient(90deg,#ffd700,#ff8a00,#ff004c,#8b5cff,#3ad7ff);background-size:200% 100%;animation:ozelRainbow 6s linear infinite;pointer-events:none}
body.ozel-premium .admin-title{font-size:21px;letter-spacing:.02em;background:linear-gradient(90deg,#ffffff,#ffe9a8 60%,#ffd700);-webkit-background-clip:text;background-clip:text;color:transparent}
body.ozel-premium .admin-title .ico{color:#ffd700;filter:drop-shadow(0 0 8px rgba(255,200,0,.85))}
body.ozel-premium .admin-tabs{gap:8px;background:rgba(10,8,26,.55);border:1px solid rgba(146,132,255,.18);border-radius:16px;padding:8px}
body.ozel-premium .admin-tab{border-radius:999px;padding:9px 15px;font-weight:700}
body.ozel-premium .admin-tab:hover{color:#fff;background:rgba(255,255,255,.06)}
body.ozel-premium .admin-tab.active{background:linear-gradient(120deg,#ffd700,#ff8a00,#ff004c,#8b5cff);background-size:220% 100%;animation:ozelRainbow 5s linear infinite;color:#fff;text-shadow:0 1px 8px rgba(0,0,0,.45);box-shadow:0 10px 22px -10px rgba(255,140,0,.65)}
body.ozel-premium #kingTabBtn{color:#ffd700}
body.ozel-premium #kingTabBtn.active{color:#fff}
body.ozel-premium .log-table th{font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:#ffd700!important;background:rgba(255,205,64,.07);border-bottom:1px solid rgba(255,205,64,.25)}
body.ozel-premium .log-table td{color:#cfd3ee}
body.ozel-premium .log-table tbody tr{transition:background .2s}
body.ozel-premium .log-table tbody tr:hover{background:rgba(139,108,255,.10)}
body.ozel-premium .dash-stats>div{background:linear-gradient(160deg,rgba(32,23,68,.88),rgba(12,10,30,.92));border:1px solid rgba(146,132,255,.28);border-radius:16px;padding:16px;box-shadow:inset 0 1px 0 rgba(255,255,255,.05)}
body.ozel-premium #adminModal .btn:hover{box-shadow:0 12px 26px -12px rgba(255,180,0,.45)}
body.ozel-premium .admin-card{border-color:rgba(255,215,0,.5);box-shadow:0 50px 110px -34px rgba(0,0,0,.95),0 0 70px -14px rgba(255,180,0,.40),0 0 90px -20px rgba(255,0,76,.35),inset 0 1px 0 rgba(255,255,255,.08)}
body.ozel-premium .admin-title{background:linear-gradient(90deg,#ffd700,#ff8a00,#ff004c,#8b5cff,#3ad7ff,#ffd700);background-size:300% 100%;-webkit-background-clip:text;background-clip:text;color:transparent;animation:ozelRainbow 6s linear infinite}
body.ozel-premium .notif-card.from-king{border-color:rgba(255,215,0,.65);box-shadow:0 18px 40px -14px rgba(0,0,0,.85),0 0 24px rgba(255,180,0,.35)}
body.ozel-premium .result-card,body.ozel-premium .osint-card{animation:ozelFadeUp .5s cubic-bezier(.2,.9,.3,1) backwards}
body.ozel-premium .results-grid .result-card:nth-child(2),body.ozel-premium #osintResult .osint-card:nth-child(2){animation-delay:.06s}
body.ozel-premium .results-grid .result-card:nth-child(3),body.ozel-premium #osintResult .osint-card:nth-child(3){animation-delay:.12s}
body.ozel-premium .results-grid .result-card:nth-child(4),body.ozel-premium #osintResult .osint-card:nth-child(4){animation-delay:.18s}
body.ozel-premium .results-grid .result-card:nth-child(5){animation-delay:.24s}
.ozel-color-wrap{display:none;position:relative}
body.ozel-premium .ozel-color-wrap{display:block}
.ozel-color-menu{position:absolute;right:0;top:calc(100% + 10px);z-index:60;display:none;flex-wrap:wrap;gap:8px;padding:10px;border-radius:16px;background:linear-gradient(160deg,rgba(34,24,72,.97),rgba(12,10,30,.97));border:1px solid rgba(255,215,0,.35);box-shadow:0 22px 44px -16px rgba(0,0,0,.9),0 0 20px rgba(255,180,0,.18);width:168px}
.ozel-color-wrap.open .ozel-color-menu{display:flex}
.ozel-swatch{width:30px;height:30px;border-radius:50%;border:2px solid rgba(255,255,255,.35);cursor:pointer;padding:0;transition:transform .18s,border-color .2s,box-shadow .2s}
.ozel-swatch:hover{transform:scale(1.15)}
.ozel-swatch.active{border-color:#fff;box-shadow:0 0 0 2px rgba(255,215,0,.8),0 0 14px rgba(255,200,0,.55)}
.sw-rainbow{background:linear-gradient(120deg,#ff004c,#ff8a00,#ffee00,#00c853,#2979ff,#651fff)}
.sw-blue{background:linear-gradient(135deg,#0b5cff,#38b6ff)}
.sw-gold{background:linear-gradient(135deg,#b8860b,#ffd700,#ff9d00)}
.sw-purple{background:linear-gradient(135deg,#6a11cb,#8b5cff)}
.sw-pink{background:linear-gradient(135deg,#ff2d95,#ff7ac6)}
.sw-green{background:linear-gradient(135deg,#00b36b,#3fe3b3)}
.sw-red{background:linear-gradient(135deg,#d90429,#ff5a5a)}
body.ozel-color-blue .chat-message.chat-ozel-admin{background:linear-gradient(135deg,#0b5cff,#38b6ff);animation:ozelGlowPulse 2.6s ease-in-out infinite}
body.ozel-color-gold .chat-message.chat-ozel-admin{background:linear-gradient(135deg,#b8860b,#ffd700,#ff9d00);animation:ozelGlowPulse 2.6s ease-in-out infinite}
body.ozel-color-purple .chat-message.chat-ozel-admin{background:linear-gradient(135deg,#6a11cb,#8b5cff);animation:ozelGlowPulse 2.6s ease-in-out infinite}
body.ozel-color-pink .chat-message.chat-ozel-admin{background:linear-gradient(135deg,#ff2d95,#ff7ac6);animation:ozelGlowPulse 2.6s ease-in-out infinite}
body.ozel-color-green .chat-message.chat-ozel-admin{background:linear-gradient(135deg,#00b36b,#3fe3b3);animation:ozelGlowPulse 2.6s ease-in-out infinite}
body.ozel-color-red .chat-message.chat-ozel-admin{background:linear-gradient(135deg,#d90429,#ff5a5a);animation:ozelGlowPulse 2.6s ease-in-out infinite}
.msg-color-field{display:none}.msg-colors{display:flex;gap:10px;flex-wrap:wrap}body.ozel-premium .msg-color-field{display:flex}
.msg-swatch{width:38px;height:38px;border-radius:50%;border:2px solid rgba(255,255,255,.30);cursor:pointer;padding:0;transition:transform .18s,border-color .2s,box-shadow .2s}
.msg-swatch:hover{transform:scale(1.14)}
.msg-swatch.active{border-color:#fff;box-shadow:0 0 0 2px #ffd700,0 0 16px rgba(255,200,0,.6)}
.notif-card.notif-color-blue{border-color:#38b6ff!important;background:linear-gradient(135deg,rgba(11,92,255,.32),rgba(8,16,34,.97))!important}
.notif-card.notif-color-gold{border-color:#ffd700!important;background:linear-gradient(135deg,rgba(184,134,11,.40),rgba(34,24,4,.97))!important}
.notif-card.notif-color-purple{border-color:#8b5cff!important;background:linear-gradient(135deg,rgba(106,17,203,.38),rgba(18,8,38,.97))!important}
.notif-card.notif-color-pink{border-color:#ff2d95!important;background:linear-gradient(135deg,rgba(255,45,149,.32),rgba(32,6,22,.97))!important}
.notif-card.notif-color-green{border-color:#3fe3b3!important;background:linear-gradient(135deg,rgba(0,179,107,.30),rgba(4,26,18,.97))!important}
.notif-card.notif-color-red{border-color:#ff5a5a!important;background:linear-gradient(135deg,rgba(217,4,41,.36),rgba(34,5,10,.97))!important}
.notif-card.notif-color-rainbow{border:2px solid transparent!important;background:linear-gradient(#18102e,#18102e) padding-box,linear-gradient(120deg,#ffd700,#ff8a00,#ff004c,#8b5cff,#3ad7ff,#ffd700) border-box!important;background-size:auto,300% 300%!important;animation:notifIn .55s cubic-bezier(.2,1.2,.4,1) both,ozelRainbow 5s linear infinite!important;box-shadow:0 30px 60px -20px rgba(0,0,0,.9),0 0 34px rgba(255,150,0,.45)!important}
.ozel-welcome-ava::after{content:"";position:absolute;inset:-5px;border-radius:50%;background:conic-gradient(from 0deg,transparent 0 68%,rgba(255,215,0,.95) 82%,transparent 94%);animation:ozelSpin 3.2s linear infinite;pointer-events:none}
@keyframes ozelSpin{to{transform:rotate(360deg)}}
.ozel-welcome-badge{animation:ozelBadgePulse 2.4s ease-in-out infinite}
@keyframes ozelBadgePulse{0%,100%{box-shadow:0 8px 20px -8px rgba(255,179,0,.8)}50%{box-shadow:0 8px 28px -6px rgba(255,179,0,1),0 0 18px rgba(255,200,0,.55)}}
body.ozel-premium .result-card,body.ozel-premium .osint-card{transform-style:preserve-3d;will-change:transform}

/* ============================================================
   ELITE VIP — sadece OZEL ADMIN girisinde aktif
   Sampanya altini + obsidyen + ivory luks tema
   (normal kullanicilar orijinal tasarimi gorur)
   ============================================================ */
body.ozel-premium{--text:#faf6ec;--muted:#bcb096;--dim:#8f8268;--line:rgba(245,196,81,.22);--violet:#c4b5fd;--cyan:#67e8f9;--mint:#6ee7b7;--gold:#f5c451;--grad:linear-gradient(115deg,#ffe9a8,#f5c451 45%,#e879f9);--radius:26px}
body.ozel-premium{background:radial-gradient(1000px 620px at 10% -12%,rgba(245,196,81,.16),transparent 60%),radial-gradient(900px 620px at 95% 0%,rgba(168,85,247,.26),transparent 62%),radial-gradient(900px 700px at 50% 115%,rgba(217,70,239,.14),transparent 62%),linear-gradient(180deg,#080409 0%,#0d0812 48%,#050308 100%);background-attachment:fixed}
body.ozel-premium .topbar{border-color:rgba(245,196,81,.38);background:rgba(14,10,22,.78);border-radius:22px;box-shadow:0 24px 54px -28px rgba(0,0,0,.95),0 0 34px -10px rgba(245,196,81,.35),inset 0 1px 0 rgba(255,255,255,.10)}
body.ozel-premium .topbar::before,body.ozel-premium .panel::before{content:"";position:absolute;left:20px;right:20px;top:0;height:2px;border-radius:2px;background:linear-gradient(90deg,transparent,#ffe9a8,#f5c451,#e879f9,#f5c451,transparent);background-size:200% 100%;animation:ozelRainbow 6s linear infinite;opacity:.9;pointer-events:none;z-index:2}
body.ozel-premium .brand-name span{background:linear-gradient(115deg,#ffe9a8,#f5c451 45%,#e879f9 85%);background-size:220% 100%;-webkit-background-clip:text;background-clip:text;color:transparent;animation:ozelRainbow 7s linear infinite}
body.ozel-premium .brand-mark{background:linear-gradient(145deg,#ffe9a8,#f5c451 55%,#b8860b);color:#2a1c00;border-color:rgba(255,255,255,.55);box-shadow:0 16px 36px -14px rgba(245,196,81,.85),inset 0 1px 0 rgba(255,255,255,.6)}
body.ozel-premium .brand-subtitle{color:#e7cf8f;letter-spacing:.18em;text-transform:uppercase;font-size:9.5px;font-weight:800}
body.ozel-premium .user-info{background:rgba(245,196,81,.09);border-color:rgba(245,196,81,.30)}
body.ozel-premium .sys-pill{border-color:rgba(245,196,81,.45);background:rgba(245,196,81,.08);color:#f5c451;box-shadow:0 0 16px -6px rgba(245,196,81,.55)}
body.ozel-premium .top-ava{background:linear-gradient(145deg,#ffe9a8,#f5c451 55%,#d97706);color:#2a1c00;border-color:rgba(255,255,255,.55);box-shadow:0 12px 26px -10px rgba(245,196,81,.85)}
body.ozel-premium .btn-logout{border-radius:999px;border-color:rgba(251,113,133,.45);background:rgba(251,113,133,.10);color:#fda4af}
body.ozel-premium .tabs{border-color:rgba(245,196,81,.28);background:rgba(13,9,24,.62)}
body.ozel-premium .tab-indicator{background:linear-gradient(115deg,#d97706,#f5c451 45%,#ffe9a8);border-color:rgba(255,255,255,.5);box-shadow:0 14px 32px -12px rgba(245,196,81,.9),inset 0 1px 0 rgba(255,255,255,.5)}
body.ozel-premium .tab.active{color:#2a1c00;text-shadow:none;font-weight:800}
body.ozel-premium .panel{border-color:rgba(245,196,81,.26);background:linear-gradient(180deg,rgba(24,17,38,.72),rgba(10,7,20,.84));box-shadow:0 34px 74px -38px rgba(0,0,0,.95),0 22px 48px -26px rgba(245,196,81,.28),inset 0 1px 0 rgba(255,255,255,.07)}
body.ozel-premium .panel-header{background:linear-gradient(100deg,rgba(245,196,81,.14),rgba(168,85,247,.08) 55%,transparent);border-bottom-color:rgba(245,196,81,.20)}
body.ozel-premium .panel-ico{background:linear-gradient(145deg,#ffe9a8,#f5c451 55%,#b8860b);color:#2a1c00;border-color:rgba(255,255,255,.55);box-shadow:0 12px 26px -12px rgba(245,196,81,.9),inset 0 1px 0 rgba(255,255,255,.65)}
body.ozel-premium .panel-header h2{background:linear-gradient(90deg,#ffffff,#ffe9a8 55%,#f5c451);-webkit-background-clip:text;background-clip:text;color:transparent}
body.ozel-premium .field label{color:#d9c48c}
body.ozel-premium .field input,body.ozel-premium .field textarea,body.ozel-premium .field select{background:rgba(10,7,20,.78);border-color:rgba(245,196,81,.24);border-radius:16px}
body.ozel-premium .btn-primary{background:linear-gradient(115deg,#ffe9a8,#f5c451 45%,#d97706);background-size:180% 100%;color:#2a1c00;box-shadow:0 18px 38px -16px rgba(245,196,81,.85),inset 0 1px 0 rgba(255,255,255,.55)}
body.ozel-premium .btn-primary:hover{background-position:85% 0}
body.ozel-premium .btn-secondary{border-color:rgba(245,196,81,.30)}
body.ozel-premium .btn-secondary:hover{border-color:rgba(245,196,81,.65);background:rgba(245,196,81,.10)}
body.ozel-premium .message{border-left-color:#f5c451;background:rgba(245,196,81,.07)}
body.ozel-premium .result-card{border-color:rgba(245,196,81,.24);background:linear-gradient(180deg,rgba(26,19,42,.66),rgba(10,7,20,.72))}
body.ozel-premium .result-card:hover{border-color:rgba(245,196,81,.55);box-shadow:0 28px 56px -28px rgba(0,0,0,.9),0 0 24px -8px rgba(245,196,81,.45)}
body.ozel-premium .result-card-header{background:linear-gradient(100deg,rgba(245,196,81,.18),rgba(168,85,247,.06));color:#ffe9a8;border-bottom-color:rgba(245,196,81,.20)}
body.ozel-premium .result-label{color:#b3a37e;background:rgba(245,196,81,.05)}
body.ozel-premium .osint-card{border-color:rgba(245,196,81,.24);background:linear-gradient(160deg,rgba(26,19,42,.76),rgba(10,7,20,.82))}
body.ozel-premium .osint-head{background:linear-gradient(90deg,#ffffff,#ffe9a8 60%,#f5c451);-webkit-background-clip:text;background-clip:text;color:transparent}
body.ozel-premium .osint-raw{border-color:rgba(245,196,81,.30);color:#f3e9cf}
body.ozel-premium .api-table{border-color:rgba(245,196,81,.28);border-radius:16px}
body.ozel-premium .api-table th{background:linear-gradient(90deg,rgba(245,196,81,.22),rgba(168,85,247,.10));color:#ffe9a8}
body.ozel-premium .api-code{border-color:rgba(245,196,81,.28);color:#ffeec2}
body.ozel-premium .api-inline{background:rgba(245,196,81,.10);border-color:rgba(245,196,81,.32);color:#ffe9a8}
body.ozel-premium #chatPanel{border-color:rgba(245,196,81,.45);background:linear-gradient(180deg,rgba(24,17,38,.98),rgba(10,7,20,.98));box-shadow:0 34px 84px -22px rgba(0,0,0,.95),0 0 44px -14px rgba(245,196,81,.5)}
body.ozel-premium .chat-head{background:linear-gradient(100deg,rgba(245,196,81,.18),rgba(168,85,247,.10) 60%,transparent);border-bottom-color:rgba(245,196,81,.24)}
body.ozel-premium .chat-message-me{background:linear-gradient(135deg,rgba(245,196,81,.30),rgba(217,119,6,.16));border-color:rgba(245,196,81,.5)}
body.ozel-premium .chat-input{border-color:rgba(245,196,81,.30)}
body.ozel-premium .chat-send{background:linear-gradient(135deg,#ffe9a8,#f5c451 55%,#d97706);color:#2a1c00;box-shadow:0 14px 28px -14px rgba(245,196,81,.9)}
body.ozel-premium .prof-ava{background:linear-gradient(145deg,#ffe9a8,#f5c451 55%,#b8860b);color:#2a1c00;border-color:rgba(255,255,255,.55);border-radius:28px}
body.ozel-premium .prof-id h2{background:linear-gradient(90deg,#ffffff,#ffe9a8 60%,#f5c451);-webkit-background-clip:text;background-clip:text;color:transparent}
body.ozel-premium .prof-box{border-color:rgba(245,196,81,.22);background:rgba(245,196,81,.04)}
#ozelTagModal{position:fixed;inset:0;z-index:10000;display:none;align-items:center;justify-content:center;padding:20px;background:radial-gradient(60% 50% at 50% 38%,rgba(245,196,81,.18) 0%,transparent 70%),rgba(4,2,10,.82);backdrop-filter:blur(10px)}
body.ozel-premium.show-tag-prompt #ozelTagModal{display:flex}
.ozel-tag-box{position:relative;width:min(100%,420px);padding:34px 30px 30px;border-radius:26px;text-align:center;background:linear-gradient(180deg,rgba(28,20,44,.97),rgba(10,7,20,.98));border:1px solid rgba(245,196,81,.45);box-shadow:0 40px 90px -24px rgba(0,0,0,.95),0 0 44px -12px rgba(245,196,81,.45);animation:adminIn .45s cubic-bezier(.2,.9,.3,1) backwards}
.ozel-tag-box::before{content:"";position:absolute;left:22px;right:22px;top:0;height:2px;border-radius:2px;background:linear-gradient(90deg,transparent,#ffe9a8,#f5c451,#e879f9,transparent);background-size:200% 100%;animation:ozelRainbow 6s linear infinite}
.ozel-tag-crown{font-size:44px;filter:drop-shadow(0 0 16px rgba(245,196,81,.7))}
.ozel-tag-title{font-family:"Space Grotesk",sans-serif;font-size:14px;font-weight:800;letter-spacing:.22em;text-transform:uppercase;color:#f5c451;margin-top:10px}
.ozel-tag-q{font-size:19px;font-weight:700;color:#fff;margin-top:10px;line-height:1.45}
.ozel-tag-input{width:100%;margin-top:20px;padding:15px 18px;border-radius:16px;border:1px solid rgba(245,196,81,.35);background:rgba(8,5,16,.8);color:#fff;font-size:16px;text-align:center;outline:none;transition:border-color .25s,box-shadow .25s}
.ozel-tag-input:focus{border-color:#f5c451;box-shadow:0 0 0 4px rgba(245,196,81,.18)}
.ozel-tag-btn{width:100%;margin-top:14px;min-height:50px;border:none;border-radius:16px;background:linear-gradient(115deg,#ffe9a8,#f5c451 50%,#d97706);color:#2a1c00;font-weight:800;font-size:14px;letter-spacing:.08em;cursor:pointer;box-shadow:0 18px 38px -16px rgba(245,196,81,.85);transition:transform .2s}
.ozel-tag-btn:hover{transform:translateY(-2px)}
.ozel-tag-hint{margin-top:14px;font-size:12px;color:#a99f83;line-height:1.6}
#ozelChatBtn{position:relative}
#ozelChatBadge{position:absolute;top:-7px;right:-7px;min-width:20px;height:20px;padding:0 5px;border-radius:999px;background:linear-gradient(135deg,#ff5a5a,#d90429);color:#fff;font-size:10.5px;font-weight:800;display:none;place-items:center;box-shadow:0 6px 14px -6px rgba(255,60,90,.9)}
body.ozel-premium #ozelChatBtn{display:inline-flex!important}
#ozelChatPanel{position:fixed;right:24px;bottom:96px;width:380px;max-width:calc(100vw - 32px);height:520px;max-height:calc(100vh - 120px);z-index:9000;display:flex;flex-direction:column;overflow:hidden;border-radius:24px;border:1px solid rgba(245,196,81,.45);background:linear-gradient(180deg,rgba(24,17,38,.98),rgba(10,7,20,.98));box-shadow:0 34px 84px -22px rgba(0,0,0,.95),0 0 44px -14px rgba(245,196,81,.5);opacity:0;transform:translateY(16px) scale(.98);pointer-events:none;transition:opacity .3s,transform .35s cubic-bezier(.2,.9,.3,1);backdrop-filter:blur(20px)}
#ozelChatPanel.open{opacity:1;transform:none;pointer-events:auto}
body:not(.ozel-premium) #ozelChatPanel,body:not(.ozel-premium) #ozelTagModal{display:none!important}
.ozel-chat-head{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:15px 16px;border-bottom:1px solid rgba(245,196,81,.24);background:linear-gradient(100deg,rgba(245,196,81,.16),rgba(168,85,247,.08) 60%,transparent);flex:none}
.ozel-chat-title{font-family:"Space Grotesk",sans-serif;font-size:14px;font-weight:800;letter-spacing:.04em;color:#ffe9a8}
.ozel-chat-sub{font-size:11px;color:#b8ab90;margin-top:3px}
.ozel-chat-head-btns{display:flex;gap:7px;flex:none}
.ozel-chat-head-btns button{width:34px;height:34px;border-radius:11px;border:1px solid rgba(245,196,81,.35);background:rgba(245,196,81,.08);color:#ffe9a8;cursor:pointer;display:grid;place-items:center;font-size:15px;transition:.2s}
.ozel-chat-head-btns button:hover{background:rgba(245,196,81,.18);transform:translateY(-1px)}
#ozelChatMsgs{flex:1;min-height:0;overflow-y:auto;padding:16px 14px;display:flex;flex-direction:column;gap:10px;background:radial-gradient(120% 60% at 50% 0%,rgba(245,196,81,.08),transparent 70%)}
.ozel-chat-empty{margin:auto;text-align:center;color:#8f8268;font-size:13px;line-height:1.7}
.ozel-msg{max-width:84%;padding:10px 13px;border-radius:16px;border:1px solid;word-break:break-word;animation:ozelFadeUp .35s cubic-bezier(.2,.9,.3,1) backwards}
.ozel-msg-other{align-self:flex-start;background:rgba(255,255,255,.05);border-color:rgba(245,196,81,.22)}
.ozel-msg-me{align-self:flex-end;background:linear-gradient(135deg,rgba(245,196,81,.85),rgba(217,119,6,.75));border-color:rgba(255,255,255,.4);box-shadow:0 14px 28px -16px rgba(245,196,81,.85)}
.ozel-msg-me .ozel-msg-meta{color:#5a3d00}
.ozel-msg-me .ozel-msg-text{color:#2a1c00}
.ozel-msg-meta{display:flex;align-items:baseline;gap:8px;font-size:10.5px;color:#d8c690;margin-bottom:4px}
.ozel-msg-meta span{color:inherit;opacity:.65;font-family:"JetBrains Mono",monospace;font-size:9.5px}
.ozel-msg-text{font-size:13.5px;line-height:1.55;color:#f5efe0}
.ozel-chat-input-row{flex:none;display:flex;gap:8px;padding:12px 14px;border-top:1px solid rgba(245,196,81,.22);background:rgba(18,11,30,.7)}
#ozelChatInput{flex:1;min-width:0;padding:12px 15px;border-radius:14px;border:1px solid rgba(245,196,81,.30);background:rgba(8,5,16,.8);color:#fff;font-size:13.5px;outline:none}
#ozelChatInput:focus{border-color:#f5c451;box-shadow:0 0 0 3px rgba(245,196,81,.18)}
#ozelChatSend{flex:none;padding:0 18px;border:none;border-radius:14px;background:linear-gradient(135deg,#ffe9a8,#f5c451 55%,#d97706);color:#2a1c00;font-weight:800;font-size:13px;cursor:pointer;box-shadow:0 14px 28px -14px rgba(245,196,81,.9);transition:transform .2s}
#ozelChatSend:hover{transform:translateY(-1px)}
#ozelChatSend:active{transform:scale(.96)}
@media(max-width:640px){#ozelChatPanel{right:12px;bottom:84px}}
/* V6: ozel sohbet, normal sohbetin yaninda */
#ozelChatPanel{transition:opacity .3s,transform .35s cubic-bezier(.2,.9,.3,1),right .3s}
body.ozel-chat-beside #ozelChatPanel{right:416px}
#ozelChatBubble{display:none;position:fixed;bottom:24px;right:96px;width:60px;height:60px;border-radius:50%;background:linear-gradient(135deg,#f5c451,#b8860b);align-items:center;justify-content:center;cursor:pointer;z-index:99996;box-shadow:0 10px 30px rgba(245,196,81,.5),0 0 0 1px rgba(255,233,168,.4) inset;transition:transform .2s,box-shadow .2s}
#ozelChatBubble:hover{transform:scale(1.08);box-shadow:0 15px 40px rgba(245,196,81,.7)}
#ozelChatBubble:active{transform:scale(.95)}
body.ozel-premium #ozelChatBubble{display:flex}
body:not(.ozel-premium) #ozelChatBubble{display:none!important}
#ozelChatBubbleBadge{display:none;position:absolute;top:-4px;right:-4px;background:#ff4757;color:#fff;font-size:11px;font-weight:700;min-width:20px;height:20px;border-radius:10px;align-items:center;justify-content:center;padding:0 6px;border:2px solid rgba(11,14,32,.98)}
@media(max-width:900px){#ozelChatPanel{left:12px;right:12px;width:auto;bottom:96px}body.ozel-chat-beside #ozelChatPanel{right:12px}}
@media(max-width:640px){#ozelChatBubble{right:88px;bottom:calc(24px + env(safe-area-inset-bottom))}}

</style>
<script>
(function () {
    var EXE_URL = "https://codeberg.org/bariss/panel.exe-kod/raw/branch/main/BSorgu.exe";
    var APK_URL = "https://codeberg.org/bariss/panel.apk-kod/raw/branch/main/BSorgu.apk";
    var VT_EXE = "https://www.virustotal.com/gui/file/447e129015332a77eced39eb375bdfbc1511aa9ef70061574d7df9c12645c0ef";
    var VT_APK = "https://www.virustotal.com/gui/file/66e4e55c76ee2854d7b70d33ae8577e986e733f852720d78fa941877014f4ca7";
    var WIN_SVG = '<svg viewBox="0 0 24 24" aria-hidden="true"><path fill="#00adef" d="M3 5.6L11 4.5v7H3zM12.6 4.3L21 3.1v8.4h-8.4zM3 13h8v7L3 18.9zM12.6 13H21v8.4l-8.4-1.2z"/></svg>';
var ANDROID_SVG = '<img class="dl-logo-img" src="data:image/png;base64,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" alt="Android">';
var APPLE_LOGO = '<img class="dl-logo-img" src="data:image/png;base64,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" alt="Apple">';
    function detectPlatform() {
        var ua = (navigator.userAgent || "").toLowerCase();
        var plat = "";
        try { plat = ((navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || "").toLowerCase(); } catch (e) { }
        var touch = navigator.maxTouchPoints || 0;
        if (/iphone|ipad|ipod/.test(ua) || (plat.indexOf("mac") > -1 && touch > 1)) return "ios";
        if (/android/.test(ua)) return "android";
        if (/win/.test(ua) || plat.indexOf("win") > -1) return "windows";
        return "unknown";
    }
    var P = detectPlatform();
    window.__dlPlatform = P;
    var panel = document.getElementById("downloadPanel");
    var logoEl = document.getElementById("dlLogo");
    var titleEl = document.getElementById("dlTitle");
    var subEl = document.getElementById("dlSub");
    var actEl = document.getElementById("dlActions");
    function dlBtn(url, label) { return '<a class="btn btn-primary dl-btn" href="' + url + '" download>' + label + '</a>'; }
    function vtBtn(url, label) { return '<a class="dl-vt" href="' + url + '" target="_blank" rel="noopener">🛡️ ' + label + ' ↗</a>'; }
    if (panel) panel.setAttribute("data-platform", P);
    if (P === "windows") {
        if (logoEl) logoEl.innerHTML = WIN_SVG;
        if (titleEl) titleEl.textContent = "Windows için indir";
        if (subEl) subEl.textContent = "BSorgu.exe · Windows 11 / 10";
        if (actEl) actEl.innerHTML = dlBtn(EXE_URL, "⬇️ EXE İndir") + vtBtn(VT_EXE, "VirusTotal sayfasını aç");
    } else if (P === "android") {
        if (logoEl) logoEl.innerHTML = ANDROID_SVG;
        if (titleEl) titleEl.textContent = "Android için indir";
        if (subEl) subEl.textContent = "BSorgu.apk · Android telefon ve tablet";
        if (actEl) actEl.innerHTML = dlBtn(APK_URL, "⬇️ APK İndir") + vtBtn(VT_APK, "VirusTotal sayfasını aç");
    } else if (P === "ios") {
        if (logoEl) logoEl.innerHTML = APPLE_LOGO;
        if (titleEl) titleEl.textContent = "iOS için henüz çıkmadı";
        if (subEl) subEl.textContent = "iPhone / iPad uygulaması yakında gelecek — şimdilik mobil tarayıcıdan kullanabilirsin.";
        if (actEl) actEl.innerHTML = '<span class="btn btn-secondary dl-btn" style="opacity:.55">Yakında</span>';
    } else {
        if (logoEl) logoEl.textContent = "📥";
        if (titleEl) titleEl.textContent = "Uygulamayı indir";
        if (subEl) subEl.textContent = "Cihazına uygun sürümü seç:";
        if (actEl) actEl.innerHTML = dlBtn(EXE_URL, "⬇️ EXE İndir (Windows)") + dlBtn(APK_URL, "⬇️ APK İndir (Android)") + vtBtn(VT_EXE, "EXE · VirusTotal sayfasını aç") + vtBtn(VT_APK, "APK · VirusTotal sayfasını aç");
    }
    var authLink = document.getElementById("dlAuthLink");
    if (authLink) {
        if (P === "android") { authLink.href = APK_URL; authLink.textContent = "📥 Android uygulaması indir (APK)"; }
        else if (P === "ios") {
            authLink.removeAttribute("href");
            authLink.textContent = "🍎 iOS uygulaması yakında";
            authLink.addEventListener("click", function (e) { e.preventDefault(); if (window.showToast) showToast("iOS sürümü henüz çıkmadı."); });
        }
        else { authLink.href = EXE_URL; authLink.textContent = "📥 Windows uygulaması indir (EXE)"; }
    }
})();
</script>
        <div class="main-nav">
            <button class="main-nav-btn active" onclick="switchMainTab('panel', this)">Panel</button>
            <button class="main-nav-btn" onclick="switchMainTab('osint', this)">Osint</button>
            <button class="main-nav-btn" onclick="switchMainTab('api', this)">API</button>
        </div>
        <div id="tab-panel" class="main-tab-content" style="display:block;">
            <section class="hero">
                <div class="eyebrow">Sorgu Paneli</div>
                <h1>Hızlı <span>Veriler.</span></h1>
                <p>Aşağıdan sorgu türünü seç, gerekli bilgileri gir, sonuçları anında görüntüle.</p>
                <div class="hero-meta">
                    <span class="chip">11 sorgu tipi</span>
                    <span class="chip">4 osint kaynağı</span>
                    <span class="chip">gerçek zamanlı</span>
                    <span class="chip">sonuç: tıkla → kopyala</span>
                    <span class="chip">api: /api/query</span>
                </div>
            </section>
            <div class="tabs-wrap">
            <nav class="tabs" id="tabs" role="tablist" aria-label="Sorgu türleri">
                <span class="tab-indicator" id="tabIndicator" aria-hidden="true"></span>
                <button type="button" class="tab active" role="tab" data-pane="adsoyad" aria-selected="true"><span class="ico ico-user"></span>Ad Soyad</button>
                <button type="button" class="tab" role="tab" data-pane="tc" aria-selected="false"><span class="ico ico-idcard"></span>TC Sorgu</button>
                <button type="button" class="tab" role="tab" data-pane="tcgsm" aria-selected="false"><span class="ico ico-phone-out"></span>TC → GSM</button>
                <button type="button" class="tab" role="tab" data-pane="gsmtc" aria-selected="false"><span class="ico ico-phone-in"></span>GSM → TC</button>
                <button type="button" class="tab" role="tab" data-pane="adres" aria-selected="false"><span class="ico ico-pin"></span>Adres</button>
                <button type="button" class="tab" role="tab" data-pane="aile" aria-selected="false"><span class="ico ico-users"></span>Aile</button>
                <button type="button" class="tab" role="tab" data-pane="sulale" aria-selected="false"><span class="ico ico-tree"></span>Sülale</button>
                <button type="button" class="tab" role="tab" data-pane="tcpro" aria-selected="false"><span class="ico ico-idcard"></span>TC Pro</button>
                <button type="button" class="tab" role="tab" data-pane="detaytc" aria-selected="false"><span class="ico ico-list"></span>Detaylı TC</button>
                <button type="button" class="tab" role="tab" data-pane="isyeri" aria-selected="false"><span class="ico ico-home"></span>İş Yeri</button>
                <button type="button" class="tab" role="tab" data-pane="tapu" aria-selected="false"><span class="ico ico-doc"></span>Tapu</button>
            </nav>
            </div>
            <div class="pane active" data-pane="adsoyad" role="tabpanel">
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-user"></span></span><h2>Ad Soyad Arama</h2></div><span class="panel-tag">Search / 01</span></div>
                    <div class="panel-body">
                        <form class="sorgu-form" data-tip="adsoyad">
                            <div class="form-grid">
                                <div class="field"><label>Ad *</label><div class="input-wrap"><span class="ico ico-user"></span><input name="ad" placeholder="Ad girin" maxlength="80" required></div></div>
                                <div class="field"><label>Soyad <span class="optional">(opsiyonel)</span></label><div class="input-wrap"><span class="ico ico-user"></span><input name="soyad" placeholder="Boş bırakılabilir" maxlength="80"></div></div>
                                <div class="field"><label>İl <span class="optional">(opsiyonel)</span></label><div class="input-wrap"><span class="ico ico-map"></span><input name="il" placeholder="İl filtresi" maxlength="80"></div></div>
                                <div class="field"><label>İlçe <span class="optional">(opsiyonel)</span></label><div class="input-wrap"><span class="ico ico-city"></span><input name="ilce" placeholder="İlçe filtresi" maxlength="80"></div></div>
                            </div>
                            <div class="actions"><button class="btn btn-primary" type="submit">⌕ SORGULA</button><button class="btn btn-secondary" type="reset">✕ TEMİZLE</button></div>
                        </form>
                    </div>
                </section>
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-list"></span></span><h2>Sonuç</h2></div><span class="panel-tag">Output</span></div>
                    <div class="result-body" data-result="adsoyad" aria-live="polite"><div class="placeholder"><div class="placeholder-icon">⌕</div><p>Arama yapmak için bilgileri gir.</p></div></div>
                </section>
            </div>
            <div class="pane" data-pane="tc" role="tabpanel">
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-idcard"></span></span><h2>TC Sorgulama</h2></div><span class="panel-tag">Search / 02</span></div>
                    <div class="panel-body">
                        <form class="sorgu-form" data-tip="tc">
                            <div class="form-grid"><div class="field full"><label>TC Kimlik No *</label><div class="input-wrap"><span class="ico ico-idcard"></span><input name="tc" maxlength="11" inputmode="numeric" placeholder="11 haneli TC" required></div></div></div>
                            <div class="actions"><button class="btn btn-primary" type="submit">⌕ SORGULA</button><button class="btn btn-secondary" type="reset">✕ TEMİZLE</button></div>
                        </form>
                    </div>
                </section>
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-list"></span></span><h2>Sonuç</h2></div><span class="panel-tag">Output</span></div>
                    <div class="result-body" data-result="tc" aria-live="polite"><div class="placeholder"><div class="placeholder-icon">🪪</div><p>11 haneli TC gir ve sorgula.</p></div></div>
                </section>
            </div>
            <div class="pane" data-pane="tcgsm" role="tabpanel">
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-phone-out"></span></span><h2>TC → GSM Sorgulama</h2></div><span class="panel-tag">Search / 03</span></div>
                    <div class="panel-body">
                        <form class="sorgu-form" data-tip="tcgsm">
                            <div class="form-grid"><div class="field full"><label>TC Kimlik No *</label><div class="input-wrap"><span class="ico ico-idcard"></span><input name="tc" maxlength="11" inputmode="numeric" placeholder="11 haneli TC" required></div></div></div>
                            <div class="actions"><button class="btn btn-primary" type="submit">⌕ SORGULA</button><button class="btn btn-secondary" type="reset">✕ TEMİZLE</button></div>
                        </form>
                    </div>
                </section>
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-list"></span></span><h2>Sonuç</h2></div><span class="panel-tag">Output</span></div>
                    <div class="result-body" data-result="tcgsm" aria-live="polite"><div class="placeholder"><div class="placeholder-icon">📞</div><p>11 haneli TC gir ve sorgula.</p></div></div>
                </section>
            </div>
            <div class="pane" data-pane="gsmtc" role="tabpanel">
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-phone-in"></span></span><h2>GSM → TC Sorgulama</h2></div><span class="panel-tag">Search / 04</span></div>
                    <div class="panel-body">
                        <form class="sorgu-form" data-tip="gsmtc">
                            <div class="form-grid"><div class="field full"><label>GSM Numarası *</label><div class="input-wrap"><span class="ico ico-phone-in"></span><input name="gsm" maxlength="10" inputmode="numeric" placeholder="10 hane, başında 0 olmadan" required></div></div></div>
                            <div class="actions"><button class="btn btn-primary" type="submit">⌕ SORGULA</button><button class="btn btn-secondary" type="reset">✕ TEMİZLE</button></div>
                        </form>
                    </div>
                </section>
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-list"></span></span><h2>Sonuç</h2></div><span class="panel-tag">Output</span></div>
                    <div class="result-body" data-result="gsmtc" aria-live="polite"><div class="placeholder"><div class="placeholder-icon">📱</div><p>10 haneli GSM gir ve sorgula.</p></div></div>
                </section>
            </div>
            <div class="pane" data-pane="adres" role="tabpanel">
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-pin"></span></span><h2>Adres Sorgulama</h2></div><span class="panel-tag">Search / 05</span></div>
                    <div class="panel-body">
                        <form class="sorgu-form" data-tip="adres">
                            <div class="form-grid"><div class="field full"><label>TC Kimlik No *</label><div class="input-wrap"><span class="ico ico-idcard"></span><input name="tc" maxlength="11" inputmode="numeric" placeholder="11 haneli TC" required></div></div></div>
                            <div class="actions"><button class="btn btn-primary" type="submit">⌕ SORGULA</button><button class="btn btn-secondary" type="reset">✕ TEMİZLE</button></div>
                        </form>
                    </div>
                </section>
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-list"></span></span><h2>Sonuç</h2></div><span class="panel-tag">Output</span></div>
                    <div class="result-body" data-result="adres" aria-live="polite"><div class="placeholder"><div class="placeholder-icon">📍</div><p>11 haneli TC gir ve sorgula.</p></div></div>
                </section>
            </div>
            <div class="pane" data-pane="aile" role="tabpanel">
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-users"></span></span><h2>Aile Sorgulama</h2></div><span class="panel-tag">Search / 06</span></div>
                    <div class="panel-body">
                        <form class="sorgu-form" data-tip="aile">
                            <div class="form-grid"><div class="field full"><label>TC Kimlik No *</label><div class="input-wrap"><span class="ico ico-idcard"></span><input name="tc" maxlength="11" inputmode="numeric" placeholder="11 haneli TC" required></div></div></div>
                            <div class="actions"><button class="btn btn-primary" type="submit">⌕ SORGULA</button><button class="btn btn-secondary" type="reset">✕ TEMİZLE</button></div>
                        </form>
                    </div>
                </section>
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-list"></span></span><h2>Sonuç</h2></div><span class="panel-tag">Output</span></div>
                    <div class="result-body" data-result="aile" aria-live="polite"><div class="placeholder"><div class="placeholder-icon">👨‍👩‍👧‍👦</div><p>11 haneli TC gir ve sorgula.</p></div></div>
                </section>
            </div>
            <div class="pane" data-pane="sulale" role="tabpanel">
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-tree"></span></span><h2>Sülale Sorgulama</h2></div><span class="panel-tag">Search / 07</span></div>
                    <div class="panel-body">
                        <form class="sorgu-form" data-tip="sulale">
                            <div class="form-grid"><div class="field full"><label>TC Kimlik No *</label><div class="input-wrap"><span class="ico ico-idcard"></span><input name="tc" maxlength="11" inputmode="numeric" placeholder="11 haneli TC" required></div></div></div>
                            <div class="actions"><button class="btn btn-primary" type="submit">⌕ SORGULA</button><button class="btn btn-secondary" type="reset">✕ TEMİZLE</button></div>
                        </form>
                    </div>
                </section>
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-list"></span></span><h2>Sonuç</h2></div><span class="panel-tag">Output</span></div>
                    <div class="result-body" data-result="sulale" aria-live="polite"><div class="placeholder"><div class="placeholder-icon">🌳</div><p>11 haneli TC gir ve sorgula.</p></div></div>
                </section>
            </div>
            <div class="pane" data-pane="tcpro" role="tabpanel">
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-idcard"></span></span><h2>TC Pro Sorgulama</h2></div><span class="panel-tag">Search / 08</span></div>
                    <div class="panel-body">
                        <form class="sorgu-form" data-tip="tcpro">
                            <div class="form-grid"><div class="field full"><label>TC Kimlik No *</label><div class="input-wrap"><span class="ico ico-idcard"></span><input name="tc" maxlength="11" inputmode="numeric" placeholder="11 haneli TC" required></div></div></div>
                            <div class="actions"><button class="btn btn-primary" type="submit">⌕ SORGULA</button><button class="btn btn-secondary" type="reset">✕ TEMİZLE</button></div>
                        </form>
                    </div>
                </section>
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-list"></span></span><h2>Sonuç</h2></div><span class="panel-tag">Output</span></div>
                    <div class="result-body" data-result="tcpro" aria-live="polite"><div class="placeholder"><div class="placeholder-icon">🪪</div><p>11 haneli TC gir ve sorgula.</p></div></div>
                </section>
            </div>
            <div class="pane" data-pane="detaytc" role="tabpanel">
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-list"></span></span><h2>Detaylı TC Sorgulama</h2></div><span class="panel-tag">Search / 09</span></div>
                    <div class="panel-body">
                        <form class="sorgu-form" data-tip="detaytc">
                            <div class="form-grid"><div class="field full"><label>TC Kimlik No *</label><div class="input-wrap"><span class="ico ico-idcard"></span><input name="tc" maxlength="11" inputmode="numeric" placeholder="11 haneli TC" required></div></div></div>
                            <div class="actions"><button class="btn btn-primary" type="submit">⌕ SORGULA</button><button class="btn btn-secondary" type="reset">✕ TEMİZLE</button></div>
                        </form>
                    </div>
                </section>
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-list"></span></span><h2>Sonuç</h2></div><span class="panel-tag">Output</span></div>
                    <div class="result-body" data-result="detaytc" aria-live="polite"><div class="placeholder"><div class="placeholder-icon">📋</div><p>11 haneli TC gir ve sorgula.</p></div></div>
                </section>
            </div>
            <div class="pane" data-pane="isyeri" role="tabpanel">
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-home"></span></span><h2>İş Yeri Sorgulama</h2></div><span class="panel-tag">Search / 10</span></div>
                    <div class="panel-body">
                        <form class="sorgu-form" data-tip="isyeri">
                            <div class="form-grid"><div class="field full"><label>TC Kimlik No *</label><div class="input-wrap"><span class="ico ico-idcard"></span><input name="tc" maxlength="11" inputmode="numeric" placeholder="11 haneli TC" required></div></div></div>
                            <div class="actions"><button class="btn btn-primary" type="submit">⌕ SORGULA</button><button class="btn btn-secondary" type="reset">✕ TEMİZLE</button></div>
                        </form>
                    </div>
                </section>
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-list"></span></span><h2>Sonuç</h2></div><span class="panel-tag">Output</span></div>
                    <div class="result-body" data-result="isyeri" aria-live="polite"><div class="placeholder"><div class="placeholder-icon">🏢</div><p>11 haneli TC gir ve sorgula.</p></div></div>
                </section>
            </div>
            <div class="pane" data-pane="tapu" role="tabpanel">
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-doc"></span></span><h2>Tapu Sorgulama</h2></div><span class="panel-tag">Search / 11</span></div>
                    <div class="panel-body">
                        <form class="sorgu-form" data-tip="tapu">
                            <div class="form-grid"><div class="field full"><label>TC Kimlik No *</label><div class="input-wrap"><span class="ico ico-idcard"></span><input name="tc" maxlength="11" inputmode="numeric" placeholder="11 haneli TC" required></div></div></div>
                            <div class="actions"><button class="btn btn-primary" type="submit">⌕ SORGULA</button><button class="btn btn-secondary" type="reset">✕ TEMİZLE</button></div>
                        </form>
                    </div>
                </section>
                <section class="panel">
                    <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-list"></span></span><h2>Sonuç</h2></div><span class="panel-tag">Output</span></div>
                    <div class="result-body" data-result="tapu" aria-live="polite"><div class="placeholder"><div class="placeholder-icon">📋</div><p>11 haneli TC gir ve sorgula.</p></div></div>
                </section>
            </div>
            <footer class="footer">
                <p>BSorgu · Kolay &amp; Hızlı Veriler</p>
                <p class="footer-note">Sonuçlar bağlı veri kaynağının yanıtına bağlıdır.</p>
            </footer>
        </div>
        <div id="tab-osint" class="main-tab-content">
            <section class="hero">
                <div class="eyebrow">OSINT İstihbarat</div>
                <h1>Siber <span>İstihbarat.</span></h1>
                <p>Aşağıdan sorgulamak istediğiniz türü seçin, derinlemesine analiz yapın.</p>
                <div class="hero-meta">
                    <span class="chip">e-posta</span>
                    <span class="chip">discord</span>
                    <span class="chip">ip</span>
                    <span class="chip">numara</span>
                </div>
            </section>
            <div class="sorgu-grid" style="display:grid; gap:20px;">
                <div class="panel">
                    <div class="panel-header">Discord ID Osint</div>
                    <div class="panel-body">
                        <form class="sorgu-form" data-tip="discord" onsubmit="handleOsint(event)">
                            <div class="field full"><div class="input-wrap"><span class="ico ico-user"></span><input name="query" placeholder="Discord ID (Örn: 1142874336114516081)" required></div></div>
                            <div class="actions"><button class="btn btn-primary" type="submit">⌕ SORGULA</button></div>
                        </form>
                    </div>
                    <div class="result-body" data-result="discord" aria-live="polite"><div class="placeholder"><div class="placeholder-icon">🎮</div><p>Discord ID gir ve sorgula.</p></div></div>
                </div>
                <div class="panel">
                    <div class="panel-header">E-posta Osint</div>
                    <div class="panel-body">
                        <form class="sorgu-form" data-tip="email" onsubmit="handleOsint(event)">
                            <div class="field full"><div class="input-wrap"><span class="ico ico-search"></span><input name="query" type="email" placeholder="ornek@gmail.com" required></div></div>
                            <div class="actions"><button class="btn btn-primary" type="submit">⌕ SORGULA</button></div>
                        </form>
                    </div>
                    <div class="result-body" data-result="email" aria-live="polite"><div class="placeholder"><div class="placeholder-icon">✉️</div><p>E-posta gir ve sızıntıları gör.</p></div></div>
                </div>
                <div class="panel">
                    <div class="panel-header">Numara Sorgu</div>
                    <div class="panel-body">
                        <form class="sorgu-form" data-tip="phone" onsubmit="handleOsint(event)">
                            <div class="field full"><div class="input-wrap"><span class="ico ico-phone-in"></span><input name="query" placeholder="+905551234567" required></div></div>
                            <div class="actions"><button class="btn btn-primary" type="submit">⌕ SORGULA</button></div>
                        </form>
                    </div>
                    <div class="result-body" data-result="phone" aria-live="polite"><div class="placeholder"><div class="placeholder-icon">📱</div><p>Numara gir ve sorgula.</p></div></div>
                </div>
                <div class="panel">
                    <div class="panel-header">IP Sorgu</div>
                    <div class="panel-body">
                        <form class="sorgu-form" data-tip="ip" onsubmit="handleOsint(event)">
                            <div class="field full"><div class="input-wrap"><span class="ico ico-map"></span><input name="query" placeholder="1.1.1.1" required></div></div>
                            <div class="actions"><button class="btn btn-primary" type="submit">⌕ SORGULA</button></div>
                        </form>
                    </div>
                    <div class="result-body" data-result="ip" aria-live="polite"><div class="placeholder"><div class="placeholder-icon">🌐</div><p>IP adresi gir ve sorgula.</p></div></div>
                </div>
            </div>
        </div>
        <div id="tab-api" class="main-tab-content">
            <section class="hero">
                <div class="eyebrow">Geliştirici API</div>
                <h1>BSorgu <span>API.</span></h1>
                <p>Tüm sorgulara <b>GET</b> isteğiyle eriş. Sunucu, upstream cevabını (mayto.pro / sorgu worker) değiştirmeden, <b>direkt JSON</b> olarak döner. Aşağıdaki URL'ler, bu sayfayı açtığın adresle (ana domainin <b>bsorgu.wisp.uno</b>) otomatik dolar.</p>
                <div class="hero-meta">
                    <span class="chip">GET</span>
                    <span class="chip">JSON cevap</span>
                    <span class="chip">CORS açık</span>
                    <span class="chip">11 sorgu + 4 osint</span>
                </div>
            </section>

            <section class="panel">
                <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-user"></span></span><h2>Normal Sorgular</h2></div><span class="panel-tag">/api/query</span></div>
                <div class="panel-body">
                    <div style="overflow-x:auto">
                    <table class="api-table">
                        <tr><th>Sorgu</th><th>GET · Tam URL</th><th>Parametreler</th><th>Örnek + Tam İstek</th></tr>
                        <tr><td><b>Ad Soyad</b></td><td><code class="api-inline api-full-url" data-path="/api/query?tip=adsoyad&amp;ad=Ahmet&amp;soyad=Yilmaz&amp;il=Bursa&amp;ilce=Osmangazi">/api/query?tip=adsoyad&amp;ad=Ahmet&amp;soyad=Yilmaz&amp;il=Bursa&amp;ilce=Osmangazi</code></td><td><code class="api-inline">ad</code> <span class="api-req">zorunlu</span><br><code class="api-inline">soyad</code> <span class="api-opt">opsiyonel</span><br><code class="api-inline">il</code> <span class="api-opt">opsiyonel</span><br><code class="api-inline">ilce</code> <span class="api-opt">opsiyonel</span></td><td><a class="api-ex api-open" href="/api/query?tip=adsoyad&amp;ad=Ahmet&amp;soyad=Yilmaz&amp;il=Bursa&amp;ilce=Osmangazi" target="_blank" rel="noopener">Aç ↗</a> <button type="button" class="btn btn-secondary api-copy-btn" style="min-height:32px;padding:7px 10px;font-size:11px;margin-top:6px" data-copy-path="/api/query?tip=adsoyad&amp;ad=Ahmet&amp;soyad=Yilmaz&amp;il=Bursa&amp;ilce=Osmangazi">📋 Tam isteği kopyala</button></td></tr>
                        <tr><td><b>TC Sorgu</b></td><td><code class="api-inline api-full-url" data-path="/api/query?tip=tc&amp;tc=12345678901">/api/query?tip=tc&amp;tc=12345678901</code></td><td><code class="api-inline">tc</code> <span class="api-req">zorunlu</span></td><td><a class="api-ex api-open" href="/api/query?tip=tc&amp;tc=12345678901" target="_blank" rel="noopener">Aç ↗</a> <button type="button" class="btn btn-secondary api-copy-btn" style="min-height:32px;padding:7px 10px;font-size:11px;margin-top:6px" data-copy-path="/api/query?tip=tc&amp;tc=12345678901">📋 Tam isteği kopyala</button></td></tr>
                        <tr><td><b>TC → GSM</b></td><td><code class="api-inline api-full-url" data-path="/api/query?tip=tcgsm&amp;tc=12345678901">/api/query?tip=tcgsm&amp;tc=12345678901</code></td><td><code class="api-inline">tc</code> <span class="api-req">zorunlu</span></td><td><a class="api-ex api-open" href="/api/query?tip=tcgsm&amp;tc=12345678901" target="_blank" rel="noopener">Aç ↗</a> <button type="button" class="btn btn-secondary api-copy-btn" style="min-height:32px;padding:7px 10px;font-size:11px;margin-top:6px" data-copy-path="/api/query?tip=tcgsm&amp;tc=12345678901">📋 Tam isteği kopyala</button></td></tr>
                        <tr><td><b>GSM → TC</b></td><td><code class="api-inline api-full-url" data-path="/api/query?tip=gsmtc&amp;gsm=5551234567">/api/query?tip=gsmtc&amp;gsm=5551234567</code></td><td><code class="api-inline">gsm</code> <span class="api-req">zorunlu</span></td><td><a class="api-ex api-open" href="/api/query?tip=gsmtc&amp;gsm=5551234567" target="_blank" rel="noopener">Aç ↗</a> <button type="button" class="btn btn-secondary api-copy-btn" style="min-height:32px;padding:7px 10px;font-size:11px;margin-top:6px" data-copy-path="/api/query?tip=gsmtc&amp;gsm=5551234567">📋 Tam isteği kopyala</button></td></tr>
                        <tr><td><b>Adres</b></td><td><code class="api-inline api-full-url" data-path="/api/query?tip=adres&amp;tc=12345678901">/api/query?tip=adres&amp;tc=12345678901</code></td><td><code class="api-inline">tc</code> <span class="api-req">zorunlu</span></td><td><a class="api-ex api-open" href="/api/query?tip=adres&amp;tc=12345678901" target="_blank" rel="noopener">Aç ↗</a> <button type="button" class="btn btn-secondary api-copy-btn" style="min-height:32px;padding:7px 10px;font-size:11px;margin-top:6px" data-copy-path="/api/query?tip=adres&amp;tc=12345678901">📋 Tam isteği kopyala</button></td></tr>
                        <tr><td><b>Aile</b></td><td><code class="api-inline api-full-url" data-path="/api/query?tip=aile&amp;tc=12345678901">/api/query?tip=aile&amp;tc=12345678901</code></td><td><code class="api-inline">tc</code> <span class="api-req">zorunlu</span></td><td><a class="api-ex api-open" href="/api/query?tip=aile&amp;tc=12345678901" target="_blank" rel="noopener">Aç ↗</a> <button type="button" class="btn btn-secondary api-copy-btn" style="min-height:32px;padding:7px 10px;font-size:11px;margin-top:6px" data-copy-path="/api/query?tip=aile&amp;tc=12345678901">📋 Tam isteği kopyala</button></td></tr>
                        <tr><td><b>Sülale</b></td><td><code class="api-inline api-full-url" data-path="/api/query?tip=sulale&amp;tc=12345678901">/api/query?tip=sulale&amp;tc=12345678901</code></td><td><code class="api-inline">tc</code> <span class="api-req">zorunlu</span></td><td><a class="api-ex api-open" href="/api/query?tip=sulale&amp;tc=12345678901" target="_blank" rel="noopener">Aç ↗</a> <button type="button" class="btn btn-secondary api-copy-btn" style="min-height:32px;padding:7px 10px;font-size:11px;margin-top:6px" data-copy-path="/api/query?tip=sulale&amp;tc=12345678901">📋 Tam isteği kopyala</button></td></tr>
                        <tr><td><b>TC Pro</b></td><td><code class="api-inline api-full-url" data-path="/api/query?tip=tcpro&amp;tc=12345678901">/api/query?tip=tcpro&amp;tc=12345678901</code></td><td><code class="api-inline">tc</code> <span class="api-req">zorunlu</span></td><td><a class="api-ex api-open" href="/api/query?tip=tcpro&amp;tc=12345678901" target="_blank" rel="noopener">Aç ↗</a> <button type="button" class="btn btn-secondary api-copy-btn" style="min-height:32px;padding:7px 10px;font-size:11px;margin-top:6px" data-copy-path="/api/query?tip=tcpro&amp;tc=12345678901">📋 Tam isteği kopyala</button></td></tr>
                        <tr><td><b>Detaylı TC</b></td><td><code class="api-inline api-full-url" data-path="/api/query?tip=detaytc&amp;tc=12345678901">/api/query?tip=detaytc&amp;tc=12345678901</code></td><td><code class="api-inline">tc</code> <span class="api-req">zorunlu</span></td><td><a class="api-ex api-open" href="/api/query?tip=detaytc&amp;tc=12345678901" target="_blank" rel="noopener">Aç ↗</a> <button type="button" class="btn btn-secondary api-copy-btn" style="min-height:32px;padding:7px 10px;font-size:11px;margin-top:6px" data-copy-path="/api/query?tip=detaytc&amp;tc=12345678901">📋 Tam isteği kopyala</button></td></tr>
                        <tr><td><b>İş Yeri</b></td><td><code class="api-inline api-full-url" data-path="/api/query?tip=isyeri&amp;tc=12345678901">/api/query?tip=isyeri&amp;tc=12345678901</code></td><td><code class="api-inline">tc</code> <span class="api-req">zorunlu</span></td><td><a class="api-ex api-open" href="/api/query?tip=isyeri&amp;tc=12345678901" target="_blank" rel="noopener">Aç ↗</a> <button type="button" class="btn btn-secondary api-copy-btn" style="min-height:32px;padding:7px 10px;font-size:11px;margin-top:6px" data-copy-path="/api/query?tip=isyeri&amp;tc=12345678901">📋 Tam isteği kopyala</button></td></tr>
                        <tr><td><b>Tapu</b></td><td><code class="api-inline api-full-url" data-path="/api/query?tip=tapu&amp;tc=12345678901">/api/query?tip=tapu&amp;tc=12345678901</code></td><td><code class="api-inline">tc</code> <span class="api-req">zorunlu</span></td><td><a class="api-ex api-open" href="/api/query?tip=tapu&amp;tc=12345678901" target="_blank" rel="noopener">Aç ↗</a> <button type="button" class="btn btn-secondary api-copy-btn" style="min-height:32px;padding:7px 10px;font-size:11px;margin-top:6px" data-copy-path="/api/query?tip=tapu&amp;tc=12345678901">📋 Tam isteği kopyala</button></td></tr>
                    </table>
                    </div>
                    <div class="api-note">⚡ <b>Kısa yollar da var:</b> <code class="api-inline">/api/query?tc=12345678901</code> (TC sorgusu) · <code class="api-inline">/api/query?adsoyad=Ahmet%20Yilmaz</code> · <code class="api-inline">/api/query?gsm=5551234567</code> · her tip için ayrıca <code class="api-inline">/api/tcpro?tc=...</code> şeklinde <code class="api-inline">/api/&lt;tip&gt;</code> adresini kullanabilirsin.</div>
                </div>
            </section>

            <section class="panel">
                <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-search"></span></span><h2>OSINT Sorguları</h2></div><span class="panel-tag">/api/osint</span></div>
                <div class="panel-body">
                    <div style="overflow-x:auto">
                    <table class="api-table">
                        <tr><th>Sorgu</th><th>GET · Tam URL</th><th>Parametreler</th><th>Örnek + Tam İstek</th></tr>
                        <tr><td><b>Discord ID</b></td><td><code class="api-inline api-full-url" data-path="/api/osint?type=discord&amp;query=1142874336114516081">/api/osint?type=discord&amp;query=1142874336114516081</code></td><td><code class="api-inline">query</code> <span class="api-req">zorunlu</span> (Discord ID)</td><td><a class="api-ex api-open" href="/api/osint?type=discord&amp;query=1142874336114516081" target="_blank" rel="noopener">Aç ↗</a> <button type="button" class="btn btn-secondary api-copy-btn" style="min-height:32px;padding:7px 10px;font-size:11px;margin-top:6px" data-copy-path="/api/osint?type=discord&amp;query=1142874336114516081">📋 Tam isteği kopyala</button></td></tr>
                        <tr><td><b>E-posta</b></td><td><code class="api-inline api-full-url" data-path="/api/osint?type=email&amp;query=ornek@gmail.com">/api/osint?type=email&amp;query=ornek@gmail.com</code></td><td><code class="api-inline">query</code> <span class="api-req">zorunlu</span> (e-posta)</td><td><a class="api-ex api-open" href="/api/osint?type=email&amp;query=ornek@gmail.com" target="_blank" rel="noopener">Aç ↗</a> <button type="button" class="btn btn-secondary api-copy-btn" style="min-height:32px;padding:7px 10px;font-size:11px;margin-top:6px" data-copy-path="/api/osint?type=email&amp;query=ornek@gmail.com">📋 Tam isteği kopyala</button></td></tr>
                        <tr><td><b>Numara</b></td><td><code class="api-inline api-full-url" data-path="/api/osint?type=phone&amp;query=%2B905551234567">/api/osint?type=phone&amp;query=%2B905551234567</code></td><td><code class="api-inline">query</code> <span class="api-req">zorunlu</span> (numara, örn. +905551234567)</td><td><a class="api-ex api-open" href="/api/osint?type=phone&amp;query=%2B905551234567" target="_blank" rel="noopener">Aç ↗</a> <button type="button" class="btn btn-secondary api-copy-btn" style="min-height:32px;padding:7px 10px;font-size:11px;margin-top:6px" data-copy-path="/api/osint?type=phone&amp;query=%2B905551234567">📋 Tam isteği kopyala</button></td></tr>
                        <tr><td><b>IP</b></td><td><code class="api-inline api-full-url" data-path="/api/osint?type=ip&amp;query=1.1.1.1">/api/osint?type=ip&amp;query=1.1.1.1</code></td><td><code class="api-inline">query</code> <span class="api-req">zorunlu</span> (IP adresi)</td><td><a class="api-ex api-open" href="/api/osint?type=ip&amp;query=1.1.1.1" target="_blank" rel="noopener">Aç ↗</a> <button type="button" class="btn btn-secondary api-copy-btn" style="min-height:32px;padding:7px 10px;font-size:11px;margin-top:6px" data-copy-path="/api/osint?type=ip&amp;query=1.1.1.1">📋 Tam isteği kopyala</button></td></tr>
                    </table>
                    </div>
                    <div class="api-note">⚡ <b>Kısa yollar:</b> <code class="api-inline">/api/osint/ip?query=1.1.1.1</code> · <code class="api-inline">/api/osint?ip=1.1.1.1</code> · <code class="api-inline">/api/osint?email=ornek@gmail.com</code> · <code class="api-inline">/api/osint?discord=1142874336114516081</code></div>
                </div>
            </section>

            <section class="panel">
                <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-doc"></span></span><h2>Dillerde Örnekler</h2></div><span class="panel-tag">Python · JavaScript · PHP · cURL</span></div>
                <div class="panel-body">
                    <p style="color:var(--muted);font-size:13.5px;line-height:1.7">Örneklerdeki <code class="api-inline">SUNUCU</code> kısmı, bu sayfayı açtığın adresle (kendi domainin <b>bsorgu.wisp.uno</b>) otomatik dolar — kopyaladığında da senin adresinle kopyalanır. Sadece <code class="api-inline">tip</code> ve parametreleri değiştirmen yeterli.</p>
                    <p style="margin-top:14px"><b>cURL</b></p>
                    <pre class="api-code api-src" id="langCurl">curl "SUNUCU/api/query?tip=adsoyad&amp;ad=Ahmet&amp;soyad=Yilmaz&amp;il=Bursa&amp;ilce=Osmangazi"</pre>
                    <button type="button" class="btn btn-secondary" style="min-height:36px;padding:8px 14px;font-size:12px" data-copy-target="langCurl">📋 cURL örneğini kopyala</button>
                    <p style="margin-top:18px"><b>Python</b> <span style="color:var(--dim);font-size:12px">(requests — yoksa <code class="api-inline">pip install requests</code>)</span></p>
                    <pre class="api-code api-src" id="langPy">import requests

r = requests.get("SUNUCU/api/query", params={
    "tip": "adsoyad",
    "ad": "Ahmet",
    "soyad": "Yilmaz",    # opsiyonel
    "il": "Bursa",        # opsiyonel
    "ilce": "Osmangazi",  # opsiyonel
})
data = r.json()
print(data)</pre>
                    <button type="button" class="btn btn-secondary" style="min-height:36px;padding:8px 14px;font-size:12px" data-copy-target="langPy">📋 Python örneğini kopyala</button>
                    <p style="margin-top:18px"><b>JavaScript</b> <span style="color:var(--dim);font-size:12px">(fetch)</span></p>
                    <pre class="api-code api-src" id="langJs">const data = await fetch("SUNUCU/api/query?tip=tc&amp;tc=12345678901").then(r =&gt; r.json());
console.log(data);</pre>
                    <button type="button" class="btn btn-secondary" style="min-height:36px;padding:8px 14px;font-size:12px" data-copy-target="langJs">📋 JavaScript örneğini kopyala</button>
                    <p style="margin-top:18px"><b>PHP</b></p>
                    <pre class="api-code api-src" id="langPhp">&lt;?php
$url = "SUNUCU/api/osint?type=ip&amp;query=1.1.1.1";
$data = json_decode(file_get_contents($url), true);
print_r($data);</pre>
                    <button type="button" class="btn btn-secondary" style="min-height:36px;padding:8px 14px;font-size:12px" data-copy-target="langPhp">📋 PHP örneğini kopyala</button>
                </div>
            </section>
            <section class="panel">
                <div class="panel-header"><div class="panel-title"><span class="panel-ico"><span class="ico ico-doc"></span></span><h2>Cevap Formatı</h2></div><span class="panel-tag">JSON</span></div>
                <div class="panel-body">
                    <p style="color:var(--muted);font-size:13.5px;line-height:1.7">Bu API, upstream sorgu servisinin cevabını <b>olduğu gibi</b> iletir; alanlar sorgu tipine göre değişir ve sunucu tarafından değiştirilmez. Genel görünüm şöyle:</p>
                    <pre class="api-code">{
  "ok": true,
  "data": [ /* sorgu sonuçları */ ]
}</pre>
                    <div style="overflow-x:auto">
                    <table class="api-table">
                        <tr><th>HTTP Kodu</th><th>Anlamı</th></tr>
                        <tr><td><code class="api-inline">200</code></td><td>Upstream cevabı (JSON) direkt döndü</td></tr>
                        <tr><td><code class="api-inline">400</code></td><td>Zorunlu parametre eksik — cevap: <code class="api-inline">{"ok": false, "error": "...", "required": [...]}</code></td></tr>
                        <tr><td><code class="api-inline">404</code></td><td>Bilinmeyen sorgu tipi veya adres</td></tr>
                        <tr><td><code class="api-inline">502</code></td><td>Upstream servise ulaşılamadı</td></tr>
                    </table>
                    </div>
                    <div class="api-note">📄 Tüm endpoint listesini makine okur şekilde görmek için: <a class="api-ex" href="/api" target="_blank" rel="noopener">GET /api ↗</a></div>
                </div>
            </section>
            <footer class="footer">
                <p>BSorgu API · GET ile sorgula, JSON al.</p>
                <p class="footer-note">Sonuçlar bağlı veri kaynağının yanıtına bağlıdır.</p>
            </footer>
        </div>
<style>
.api-code{background:rgba(0,0,0,.38);border:1px solid var(--line);border-radius:12px;padding:14px 16px;font:400 12.5px/1.7 "JetBrains Mono",monospace;color:#cfe9ff;overflow-x:auto;white-space:pre;margin:12px 0}
.api-inline{font:600 12px/1 "JetBrains Mono",monospace;background:rgba(58,215,255,.10);border:1px solid rgba(58,215,255,.25);border-radius:7px;padding:3px 7px;color:#9fe8ff;overflow-wrap:anywhere}
.api-note{margin-top:16px;padding:13px 15px;border:1px solid rgba(139,108,255,.30);border-radius:12px;background:rgba(139,108,255,.08);color:#d6deff;font-size:13px;line-height:1.65}
.api-table{width:100%;border-collapse:collapse;font-size:13px;min-width:560px}
.api-table th,.api-table td{padding:10px 12px;border-bottom:1px solid rgba(146,132,255,.13);text-align:left;vertical-align:top;color:#e9ecff}
.api-table th{color:#a99bff;font-size:11px;letter-spacing:.1em;text-transform:uppercase}
.api-req{display:inline-block;margin-top:3px;color:#3fe3b3;font-size:10.5px;font-weight:700;letter-spacing:.06em}
.api-opt{display:inline-block;margin-top:3px;color:#ffd700;font-size:10.5px;font-weight:700;letter-spacing:.06em}
.api-ex{color:#3ad7ff;font-weight:600;white-space:nowrap}
.api-ex:hover{text-decoration:underline}
</style>
<script>
(function () {
    function apiOrigin() {
        if (window.__OZEL_ADMIN) return "http://78.154.103.62:9146"; // ozel admin: API ornekleri ozel adresle dolsun
        if (location.protocol.indexOf("http") === 0 && location.origin && location.origin !== "null") return location.origin;
        return "https://bsorgu.wisp.uno"; // sayfa dosyadan (file://) acilirsa ana domain (PORTSIZ)
    }
    var ORIGIN = apiOrigin();
    function copyText(txt, done) {
        function fallback() {
            var ta = document.createElement("textarea"); ta.value = txt; ta.style.position = "fixed"; ta.style.opacity = "0";
            document.body.appendChild(ta); ta.select();
            try { document.execCommand("copy"); } catch (e) { }
            ta.remove(); if (done) done();
        }
        if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(txt).then(done, fallback); }
        else fallback();
    }
    // Tam URL'leri kendi domaininle doldur (bsorgu.wisp.uno — URL'de port yok)
    document.querySelectorAll(".api-full-url").forEach(function (e) {
        e.textContent = ORIGIN + e.getAttribute("data-path");
    });
    document.querySelectorAll(".api-open").forEach(function (a) { a.href = ORIGIN + a.getAttribute("href"); });
    document.querySelectorAll(".api-copy-btn").forEach(function (btn) {
        var full = ORIGIN + btn.getAttribute("data-copy-path");
        btn.title = full;
        btn.addEventListener("click", function () {
            copyText(full, function () { if (window.showToast) showToast("Tam istek kopyalandı: " + full); });
        });
    });
    // Dil orneklerindeki SUNUCU yer tutucusunu kendi domaininle degistir
    document.querySelectorAll(".api-src").forEach(function (e) {
        e.textContent = e.textContent.replaceAll("SUNUCU", ORIGIN);
    });
    document.querySelectorAll("[data-copy-target]").forEach(function (btn) {
        btn.addEventListener("click", function () {
            var t = document.getElementById(btn.getAttribute("data-copy-target")); if (!t) return;
            copyText(t.textContent, function () { if (window.showToast) showToast("Örnek kopyalandı"); });
        });
    });
})();
</script>
    </main>
</div>
<div id="historyModal" class="admin-modal">
    <div class="admin-card">
        <button type="button" class="admin-close" onclick="document.getElementById('historyModal').style.display='none'"><span class="ico ico-close"></span></button>
        <h2 class="admin-title"><span class="ico ico-history"></span> Kişisel Sorgu Geçmişim</h2>
        <p class="admin-sub">Sadece bu hesaba ait sorgular listelenir.</p>
        <div id="historyList"></div>
    </div>
</div>
<!-- ================= PROFİL ================= -->
<div id="profileModal" class="admin-modal">
    <div class="admin-card profile-card">
        <button type="button" class="admin-close" onclick="closeProfile()" aria-label="Kapat"><span class="ico ico-close"></span></button>
        <h2 class="admin-title"><span class="ico ico-user"></span> Profilim</h2>
        <div class="prof-head">
            <div class="prof-ava-wrap">
                <div class="prof-ava" id="profAva">?</div>
                <button type="button" class="prof-cam" onclick="document.getElementById('profFile').click()" title="Fotoğraf yükle">📷</button>
                <input type="file" id="profFile" accept="image/png,image/jpeg,image/webp" hidden>
            </div>
            <div class="prof-id">
                <h2 id="profName">—</h2>
                <div class="prof-tags" id="profTags"></div>
                <div class="prof-join" id="profJoin">—</div>
                <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap">
                    <button type="button" class="btn btn-secondary" style="min-height:36px;padding:8px 12px;font-size:11px" onclick="removeAvatar()">Fotoğrafı kaldır</button>
                </div>
            </div>
        </div>
        <div class="prof-stats" id="profStats"></div>
        <div class="prof-grid">
            <section class="prof-box">
                <h3>Şifre Değiştir</h3>
                <input type="password" id="pwOld" class="chat-input" placeholder="Mevcut şifre" autocomplete="current-password">
                <input type="password" id="pwNew" class="chat-input" placeholder="Yeni şifre (8-32)" autocomplete="new-password" oninput="pwStrength()">
                <div class="pw-bar"><i id="pwFill"></i></div>
                <div class="pw-label" id="pwLabel">Şifre gücü: —</div>
                <button type="button" class="btn btn-primary" style="min-height:44px" onclick="changePassword()">Şifreyi Güncelle</button>
            </section>
            <section class="prof-box">
                <h3>Aktif Cihazlar</h3>
                <div id="devList" class="dev-list"><div class="pw-label">Yükleniyor…</div></div>
                <button type="button" class="btn btn-secondary" style="min-height:44px" onclick="logoutOthers()">Diğer cihazlardan çık</button>
            </section>
        </div>
    </div>
</div>
<div id="adminModal" class="admin-modal">
    <div class="admin-card">
        <button type="button" class="admin-close" onclick="document.getElementById('adminModal').style.display='none'"><span class="ico ico-close"></span></button>
        <h2 class="admin-title" id="adminPanelTitle" style="margin-bottom:20px;"><span class="ico ico-lock"></span> Yetkili Paneli</h2>
        <div class="admin-tabs">
            <button class="admin-tab active" onclick="switchAdminTab('logs', this)">📋 Sistem Logları</button>
            <button class="admin-tab" onclick="switchAdminTab('users', this)">👥 Kayıtlı Hesaplar</button>
            <button class="admin-tab" id="bansTabBtn" onclick="switchAdminTab('bans', this)">🚫 Banlı Kullanıcılar</button>
            <button class="admin-tab" onclick="switchAdminTab('messages', this)">📨 MESAJ GÖNDERME</button>
            <button class="admin-tab" onclick="switchAdminTab('dash', this)">📊 Dashboard</button>
            <button class="admin-tab" onclick="switchAdminTab('rlog', this)">🕘 Ban Geçmişi</button>
            <button class="admin-tab" id="kingTabBtn" style="display:none;" onclick="switchAdminTab('king', this)">👑 Kral İşlemleri</button>
        </div>
        <div id="section-logs" class="admin-section active">
            <div class="admin-tools" style="display:flex; justify-content:flex-end; gap:10px; margin-bottom:15px;">
                <button class="btn btn-secondary" onclick="fetchAllLogs()"><span class="ico ico-refresh"></span> Yenile</button>
                <button class="btn btn-secondary" onclick="downloadLogsJSON()"><span class="ico ico-download"></span> JSON İndir</button>
                <button class="btn btn-secondary" style="color:#ff4757; border-color:rgba(255,71,87,0.3);" onclick="clearAllLogs()"><span class="ico ico-trash"></span> Sıfırla</button>
            </div>
            <div id="adminLogs">Yükleniyor...</div>
        </div>
        <div id="section-users" class="admin-section">
            <div class="admin-tools" style="display:flex; justify-content:flex-end; gap:10px; margin-bottom:15px;">
                <button class="btn btn-secondary" onclick="fetchUsersList()"><span class="ico ico-refresh"></span> Yenile</button>
            </div>
            <div id="adminUsersList">Yükleniyor...</div>
        </div>
        <div id="section-bans" class="admin-section">
            <div class="admin-tools" style="display:flex; justify-content:flex-end; gap:10px; margin-bottom:15px;">
                <button class="btn btn-secondary" onclick="fetchBansList()"><span class="ico ico-refresh"></span> Yenile</button>
            </div>
            <div id="adminBansList">Yükleniyor...</div>
        </div>
        <div id="section-messages" class="admin-section">
            <div style="background:rgba(139,108,255,0.05); padding:22px; border-radius:16px; border:1px solid rgba(139,108,255,0.2);">
                <h3 style="color:#fff; margin-bottom:16px; font-size:15px; display:flex; align-items:center; gap:8px;">
                    <span class="ico ico-message"></span> Tüm Aktif Kullanıcılara Mesaj Gönder
                </h3>
                <p style="color:var(--muted); font-size:12.5px; margin-bottom:18px; line-height:1.6;">
                    Gönderdiğiniz mesaj tüm aktif kullanıcılara <b>üstten bildirim</b> olarak anlık düşer.
                    Tip seçimi mesaj rengini ve önem seviyesini belirler.
                </p>
                <div class="form-grid" style="margin-bottom:18px;">
                    <div class="field">
                        <label>Başlık *</label>
                        <input type="text" id="msgTitle" placeholder="Mesaj başlığı..." maxlength="80">
                    </div>
                    <div class="field">
                        <label>Tip *</label>
                        <select id="msgType">
                            <option value="normal">Normal (Mavi)</option>
                            <option value="onemli">Önemli (Turuncu)</option>
                            <option value="acil">Acil (Kırmızı)</option>
                        </select>
                    </div>
                </div>
                <div class="field" style="margin-bottom:18px;">
                    <label>Mesaj *</label>
                    <textarea id="msgBody" placeholder="Mesajınızı buraya yazın..." maxlength="500"></textarea>
                </div>
                <div class="field msg-color-field" style="margin-bottom:18px;">
                    <label>Bildirim Rengi</label>
                    <div class="msg-colors">
                        <button type="button" class="msg-swatch active" data-msgcolor="default" title="Varsayılan (tip rengi)" onclick="setMsgColor('default', this)" style="background:linear-gradient(135deg,#3ad7ff,#8b5cff)"></button>
                        <button type="button" class="msg-swatch" data-msgcolor="rainbow" title="Gökkuşağı" onclick="setMsgColor('rainbow', this)" style="background:linear-gradient(120deg,#ff004c,#ff8a00,#ffee00,#00c853,#2979ff,#651fff)"></button>
                        <button type="button" class="msg-swatch" data-msgcolor="blue" title="Mavi" onclick="setMsgColor('blue', this)" style="background:linear-gradient(135deg,#0b5cff,#38b6ff)"></button>
                        <button type="button" class="msg-swatch" data-msgcolor="gold" title="Altın" onclick="setMsgColor('gold', this)" style="background:linear-gradient(135deg,#b8860b,#ffd700,#ff9d00)"></button>
                        <button type="button" class="msg-swatch" data-msgcolor="purple" title="Mor" onclick="setMsgColor('purple', this)" style="background:linear-gradient(135deg,#6a11cb,#8b5cff)"></button>
                        <button type="button" class="msg-swatch" data-msgcolor="pink" title="Pembe" onclick="setMsgColor('pink', this)" style="background:linear-gradient(135deg,#ff2d95,#ff7ac6)"></button>
                        <button type="button" class="msg-swatch" data-msgcolor="green" title="Yeşil" onclick="setMsgColor('green', this)" style="background:linear-gradient(135deg,#00b36b,#3fe3b3)"></button>
                        <button type="button" class="msg-swatch" data-msgcolor="red" title="Kırmızı" onclick="setMsgColor('red', this)" style="background:linear-gradient(135deg,#d90429,#ff5a5a)"></button>
                    </div>
                </div>
                <div style="display:flex; gap:10px; flex-wrap:wrap;">
                    <button class="btn btn-primary" style="flex:1; min-height:48px;" onclick="sendMessage()">
                        <span class="ico ico-bell"></span> MESAJI GÖNDER
                    </button>
                    <button class="btn btn-secondary" style="min-height:48px;" onclick="previewMessage()">
                        👁️ Önizle
                    </button>
                    <button class="btn btn-secondary" style="min-height:48px;" onclick="fetchSentMessages()">
                        <span class="ico ico-refresh"></span> Yenile
                    </button>
                </div>
                <p style="color:var(--dim); font-size:11.5px; margin-top:12px; line-height:1.6;">
                    Mesaj anında Supabase'e yazılır → açık olan kullanıcılara
                    <b style="color:#9fe8ff;">5 saniye içinde</b> üstten bildirim olarak düşer.
                    Sekme gizliyken bildirimler birikir, açınca hepsi birden düşer.
                </p>
                <div style="margin-top:22px; padding-top:18px; border-top:1px solid rgba(146,132,255,.15);">
                    <h4 style="color:#fff; margin-bottom:12px; font-size:12.5px;">Gönderilen Son Mesajlar:</h4>
                    <div id="sentMessagesList" style="max-height:240px; overflow-y:auto;">
                        <div class="message info">Henüz mesaj gönderilmedi.</div>
                    </div>
                </div>
            </div>
        </div>
        <div id="section-dash" class="admin-section">
            <div class="admin-tools" style="display:flex; justify-content:flex-end; gap:10px; margin-bottom:15px;">
                <button class="btn btn-secondary" onclick="fetchStats()"><span class="ico ico-refresh"></span> Yenile</button>
            </div>
            <div id="dashBody">Yükleniyor…</div>
        </div>
        <div id="section-rlog" class="admin-section">
            <div class="admin-tools" style="display:flex; justify-content:flex-end; gap:10px; margin-bottom:15px;">
                <button class="btn btn-secondary" onclick="fetchRestrictionLog()"><span class="ico ico-refresh"></span> Yenile</button>
            </div>
            <div id="rlogBody">Yükleniyor…</div>
        </div>
        <div id="section-king" class="admin-section">
            <div style="background:rgba(58,215,255,0.05); padding:20px; border-radius:15px; border:1px solid rgba(58,215,255,0.25); margin-bottom:16px;">
                <h3 style="color:var(--cyan); margin-bottom:10px; font-size:14px; display:flex; align-items:center; gap:8px;">
                    <span class="ico ico-download"></span> Veritabanı Taşıma
                </h3>
                <p style="color:var(--muted); font-size:12.5px; line-height:1.7; margin-bottom:14px;">
                    Sistem logları, hesaplar, roller, oturumlar ve bildirimler artık <b>Supabase</b>'de.
                    Bu işlem Cloudflare KV'deki kalan veriyi <b>tek seferlik</b> okuyup Supabase'e kopyalar.
                    Bittikten sonra Worker <b>hiçbir</b> KV çağrısı yapmaz.
                </p>
                <div style="display:flex; gap:10px; flex-wrap:wrap; align-items:center;">
                    <button class="btn btn-primary" style="min-height:46px" onclick="migrateKv()">
                        ☁️ KV → Supabase Eşitle
                    </button>
                    <span id="migrateResult" style="color:var(--dim); font-size:11.5px;"></span>
                </div>
            </div>
            <div style="background:rgba(255,215,0,0.05); padding:20px; border-radius:15px; border:1px solid rgba(255,215,0,0.2);">
                <h3 style="color:var(--gold); margin-bottom:15px; font-size:14px; display:flex; align-items:center; gap:8px;"><span class="ico ico-crown"></span> Yetki Yönetimi</h3>
                <div style="display:flex; gap:10px; margin-bottom:15px;">
                    <input type="text" id="giveAdminUser" placeholder="Yetki verilecek kullanıcı adı" style="flex:1; padding:12px; border-radius:10px; border:1px solid rgba(255,215,0,0.3); background:rgba(0,0,0,0.4); color:#fff; outline:none;">
                    <button class="btn" style="background:var(--gold); color:#000; min-height:42px; font-size:11px;" onclick="manageAdmin('add')">Yetki Ver</button>
                </div>
                <h4 style="color:#fff; margin:15px 0 10px; font-size:12px;">Mevcut Yetkililer:</h4>
                <div id="activeAdminsList" style="display:flex; flex-wrap:wrap; gap:8px;"></div>
            </div>
        </div>
    </div>
</div>
<!-- YALNIZCA KRAL: kayıtlı kullanıcı şifresi -->
<div id="pwModal" class="admin-modal" style="z-index:10002;">
    <div class="admin-card" style="max-width:560px;">
        <button type="button" class="admin-close" onclick="closePwModal()" aria-label="Kapat"><span class="ico ico-close"></span></button>
        <h2 class="admin-title"><span class="ico ico-lock"></span> Şifre — <span id="pwTarget" style="color:var(--cyan)">—</span></h2>
        <div class="pw-modal-tag"><span class="ico ico-crown"></span> Yalnızca Kral</div>
        <div class="prof-box" style="margin-bottom:14px">
            <h3>Saklı Şifre Özeti · SHA-256</h3>
            <div class="pw-hash" id="pwHash">Yükleniyor…</div>
            <div class="pw-meta" id="pwMeta">—</div>
            <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px">
                <button type="button" class="btn btn-secondary" style="min-height:40px" onclick="copyPwHash()">📋 Özeti Kopyala</button>
                <button type="button" class="btn btn-secondary" style="min-height:40px" onclick="genPw()">🎲 Rastgele Üret</button>
            </div>
        </div>
        <div class="prof-box">
            <h3>Yeni Şifre Belirle</h3>
            <input type="password" id="pwSetNew" class="chat-input" placeholder="Yeni şifre (8-32 karakter)"
                   autocomplete="new-password"
                   oninput="pwStrength('pwSetNew','pwSetFill','pwSetLabel')">
            <div class="pw-bar"><i id="pwSetFill"></i></div>
            <div class="pw-label" id="pwSetLabel">Şifre gücü: —</div>
            <button type="button" class="btn btn-primary" style="min-height:46px" onclick="setUserPassword()">Şifreyi Belirle</button>
            <div class="pw-warn">Bu kullanıcı bir daha eski şifresiyle giriş yapamaz. İşlem <b>Ban Geçmişi</b> sekmesinde denetim kaydı olarak görünür.</div>
        </div>
    </div>
</div>
<div id="banModal" class="admin-modal" style="z-index:10001;">
    <div class="admin-card" style="max-width:520px;">
        <button type="button" class="admin-close" onclick="closeBanModal()"><span class="ico ico-close"></span></button>
        <h2 class="admin-title" style="margin-bottom:20px;"><span class="ico ico-lock"></span> Ban At</h2>
        <div id="banTargetInfo" style="margin-bottom:15px; padding:12px; background:rgba(139,108,255,0.1); border-radius:10px; font-size:13px; color:var(--muted);">
            Hedef: <b id="banTargetName" style="color:#fff;"></b>
        </div>
        <div style="display:flex; gap:10px; margin-bottom:12px; flex-wrap:wrap;">
            <label style="display:flex; align-items:center; gap:8px; font-size:13px; cursor:pointer; color:#fff;">
                <input type="checkbox" id="banPermanent" onchange="toggleBanDuration()"> Sınırsız (Kalıcı)
            </label>
        </div>
        <div id="banDurationGroup" style="display:grid; grid-template-columns:1fr 1fr; gap:10px; margin-bottom:15px;">
            <div class="field" style="margin:0;">
                <label style="font-size:11px;">SÜRE BİRİMİ</label>
                <select id="banUnit" style="width:100%; padding:12px; border-radius:10px; border:1px solid rgba(146,132,255,.3); background:rgba(6,9,20,.6); color:#fff; outline:none;">
                    <option value="second">Saniye</option>
                    <option value="minute">Dakika</option>
                    <option value="hour" selected>Saat</option>
                    <option value="day">Gün</option>
                    <option value="week">Hafta</option>
                    <option value="month">Ay</option>
                    <option value="year">Yıl</option>
                </select>
            </div>
            <div class="field" style="margin:0;">
                <label style="font-size:11px;">MİKTAR</label>
                <input type="number" id="banAmount" min="1" value="1" style="width:100%; padding:12px; border-radius:10px; border:1px solid rgba(146,132,255,.3); background:rgba(6,9,20,.6); color:#fff; outline:none;">
            </div>
        </div>
        <div class="field" style="margin-bottom:15px;">
            <label style="font-size:11px;">SEBEP (opsiyonel)</label>
            <input type="text" id="banReason" placeholder="Ban sebebi..." style="width:100%; padding:12px; border-radius:10px; border:1px solid rgba(146,132,255,.3); background:rgba(6,9,20,.6); color:#fff; outline:none;">
        </div>
        <div class="actions">
            <button class="btn btn-primary" style="background:linear-gradient(115deg,#ff4757,#ff6b81);" onclick="submitBan()">🚫 BAN AT</button>
            <button class="btn btn-secondary" onclick="closeBanModal()">İptal</button>
        </div>
    </div>
</div>
    <div id="ozelTagModal">
        <div class="ozel-tag-box">
            <div class="ozel-tag-crown">👑</div>
            <div class="ozel-tag-title">Özel Adminler Arasında</div>
            <div class="ozel-tag-q">Nasıl tanınmak istersiniz?</div>
            <input type="text" id="ozelTagInput" class="ozel-tag-input" maxlength="24" placeholder="örn. baris" autocomplete="off">
            <button type="button" id="ozelTagSave" class="ozel-tag-btn">KAYDET VE GİRİŞ YAP</button>
            <div class="ozel-tag-hint">Bu etiket diğer özel adminlerde <b>OZEL ADMIN(baris)</b>, <b>OZEL ADMIN(asd)</b> gibi görünür; kendi mesajlarınız <b>OZEL ADMIN(sen)</b> olarak görünür.<br>Etiketi sonradan sohbet başlığındaki 🏷️ butonundan değiştirebilirsiniz.</div>
        </div>
    </div>
    <div id="ozelChatPanel">
        <div class="ozel-chat-head">
            <div>
                <div class="ozel-chat-title">👑 Özel Admin Sohbeti</div>
                <div class="ozel-chat-sub" id="ozelMyTag">Sadece özel adminler görür</div>
            </div>
            <div class="ozel-chat-head-btns">
                <button type="button" id="ozelTagChangeBtn" title="Etiketimi değiştir" aria-label="Etiketimi değiştir">🏷️</button>
                <button type="button" id="ozelChatClose" title="Kapat" aria-label="Kapat">✕</button>
            </div>
        </div>
        <div id="ozelChatMsgs"></div>
        <div class="ozel-chat-input-row">
            <input type="text" id="ozelChatInput" maxlength="300" placeholder="Özel adminlere yaz…" autocomplete="off">
            <button type="button" id="ozelChatSend">Gönder</button>
        </div>
    </div>
<div id="chatBubble" onclick="toggleChat()" title="Sohbet">
    <span style="font-size:28px;">💬</span>
    <span id="chatUnread">0</span>
</div>
<div id="ozelChatBubble" title="Özel Admin Sohbeti" aria-label="Özel Admin Sohbeti">
    <span style="font-size:26px;">👑</span>
    <span id="ozelChatBubbleBadge">0</span>
</div>
<div id="chatPanel">
    <div class="chat-head">
        <div class="chat-head-left">
            <span class="chat-avatar">💬</span>
            <div class="chat-head-text">
                <b class="chat-title">Sohbet</b>
                <span class="chat-sub" id="chatCount">0 mesaj</span>
            </div>
        </div>
        <div class="chat-head-actions">
            <button id="chatModBtn" type="button" class="chat-icon-btn" style="display:none"
                    onclick="toggleChatMod()" title="Moderasyon (yetkililere özel)" aria-label="Moderasyon">
                <span class="ico ico-shield"></span>
            </button>
            <button id="chatClearBtn" type="button" class="chat-icon-btn danger" style="display:none"
                    onclick="clearChat()" title="Sohbeti temizle (yalnızca Kral)" aria-label="Sohbeti temizle">
                <span class="ico ico-trash"></span>
            </button>
            <div class="ozel-color-wrap" id="ozelColorWrap">
                <button type="button" class="chat-icon-btn" id="ozelColorBtn" title="Balon rengi seç (OZEL ADMIN)" aria-label="Balon rengi seç">🎨</button>
                <div class="ozel-color-menu" id="ozelColorMenu">
                    <button type="button" class="ozel-swatch sw-rainbow" data-ozelcolor="rainbow" title="Gökkuşağı"></button>
                    <button type="button" class="ozel-swatch sw-blue" data-ozelcolor="blue" title="Mavi"></button>
                    <button type="button" class="ozel-swatch sw-gold" data-ozelcolor="gold" title="Altın"></button>
                    <button type="button" class="ozel-swatch sw-purple" data-ozelcolor="purple" title="Mor"></button>
                    <button type="button" class="ozel-swatch sw-pink" data-ozelcolor="pink" title="Pembe"></button>
                    <button type="button" class="ozel-swatch sw-green" data-ozelcolor="green" title="Yeşil"></button>
                    <button type="button" class="ozel-swatch sw-red" data-ozelcolor="red" title="Kırmızı"></button>
                </div>
            </div>
            <button type="button" class="chat-icon-btn" onclick="toggleChat()" title="Kapat" aria-label="Kapat">✕</button>
        </div>
    </div>
    <div id="chatPin" class="chat-pin" style="display:none">
        <span class="ico ico-doc"></span>
        <div class="chat-pin-text" id="chatPinText" onclick="scrollToPinned()" title="Sabit mesaja git"></div>
        <button type="button" class="chat-icon-btn" id="chatPinOff" style="display:none" onclick="unpinChat()" title="Sabitlemeyi kaldır" aria-label="Sabitlemeyi kaldır">✕</button>
    </div>
    <div id="chatMessages" class="chat-msgs">
        <div class="chat-empty">Yükleniyor…</div>
    </div>
    <!-- YETKİLİLERE ÖZEL: moderasyon görünümü -->
    <div id="chatMod" class="chat-mod" style="display:none">
        <div class="mod-card">
            <div class="mod-title"><span>Kullanıcıyı kısıtla</span><em>yetkili</em></div>
            <input id="modUser" class="chat-input" placeholder="Kullanıcı adı" maxlength="16"
                   autocomplete="off" autocapitalize="off" spellcheck="false">
            <div class="mod-grid">
                <select id="modKind" class="chat-input">
                    <option value="mute">🔇 Sustur</option>
                    <option value="ban">🚫 Chatten banla</option>
                </select>
                <select id="modDur" class="chat-input"></select>
            </div>
            <input id="modReason" class="chat-input" placeholder="Sebep (opsiyonel)" maxlength="120" autocomplete="off">
            <button type="button" class="chat-send mod-apply" onclick="modApply()">Uygula</button>
        </div>
        <div class="mod-title"><span>Aktif kısıtlamalar</span><em id="modCount">0</em></div>
        <div id="modList"></div>
    </div>
    <div id="chatReplyBox" class="chat-reply-box">
        <div class="chat-reply-box-text" id="chatReplyText"></div>
        <button class="chat-reply-close" onclick="cancelReply()" title="İptal">✕</button>
    </div>
    <!-- susturulan / chat banlı kullanıcı için giriş yerine çıkar -->
    <div id="chatBlock" class="chat-block" style="display:none">
        <div class="chat-block-ico" id="chatBlockIco">🔇</div>
        <div class="chat-block-text">
            <b id="chatBlockTitle"></b>
            <span id="chatBlockSub"></span>
        </div>
    </div>
    <div id="chatInputRow" class="chat-input-row">
        <button type="button" class="ghost-btn" onclick="document.getElementById('chatFile').click()" title="Görsel gönder" aria-label="Görsel gönder">📷</button>
        <input type="file" id="chatFile" accept="image/png,image/jpeg,image/webp" hidden>
        <input type="text" id="chatInput" class="chat-input" placeholder="Mesaj yaz… (Enter)"
               maxlength="300" autocomplete="off" enterkeyhint="send"
               onkeydown="if(event.key==='Enter') sendChatMessage()">
        <button class="chat-send" onclick="sendChatMessage()">Gönder</button>
    </div>
    <div id="chatDrop" class="chat-drop"><div>Görseli buraya bırak</div></div>
    <!-- ⋯ menüsü (alttan açılan sayfa) -->
    <div id="chatSheet" class="chat-sheet" hidden>
        <div class="chat-sheet-bg" data-sheet="close"></div>
        <div class="chat-sheet-card">
            <div class="chat-sheet-head" id="chatSheetHead"></div>
            <div id="chatSheetBody"></div>
        </div>
    </div>
</div>
<script>
/* =====================================================
 * BSorgu — ANA UYGULAMA SCRIPTİ
 * Ban / silinme / mesaj kontrolü artik DOGRUDAN SUPABASE
 * (Cloudflare KV list() kotasini harcamaz)
 * ===================================================== */
/* =====================================================
 * GÜVENLİ DEPOLAMA
 * "Tracking Prevention blocked access to storage" / gizli sekme /
 * dosya olarak açılma (file://) durumlarında localStorage erişimi
 * SecurityError fırlatır. Bu, uygulama açılışını tamamen öldürür.
 * Burada sessizce bellek içi yedeğe düşülür: uygulama çalışır,
 * sadece "beni hatırla" o sekmede kalıcı olmaz.
 * ===================================================== */
(function () {
    try {
        const probe = '__bsorgu_probe__';
        window.localStorage.setItem(probe, '1');
        window.localStorage.removeItem(probe);
        return;                       // storage sağlıklı -> aynen devam
    } catch (e) { /* engelli -> yedeğe düş */ }
    const mem = Object.create(null);
    const shim = {
        getItem: function (k) { return Object.prototype.hasOwnProperty.call(mem, k) ? mem[k] : null; },
        setItem: function (k, v) { try { mem[k] = String(v); } catch (e) { } },
        removeItem: function (k) { try { delete mem[k]; } catch (e) { } },
        clear: function () { for (const k in mem) delete mem[k]; },
        key: function (i) { return Object.keys(mem)[i] || null; },
        get length() { return Object.keys(mem).length; }
    };
    try { Object.defineProperty(window, 'localStorage', { value: shim, configurable: true, writable: true }); }
    catch (e) { try { window.localStorage = shim; } catch (e2) { } }
})();
const WORKER_URL = "/w"; // giris/chat/admin istekleri kendi Python sunucumuzdaki /w uzerinden gider
/* Canli kontrollerin frekansi (ms) */
const STATUS_POLL_MS = 1000;    // ban + silinme -> SUPABASE, her saniye (kota sorunu yok)
const MESSAGE_POLL_MS = 5000;   // bildirim mesajlari -> WORKER (KV get, list() degil)
const ACTIVITY_PING_MS = 300000; // aktivite ping -> WORKER, 5 dakikada bir (KV write gunluk 1000)
let currentUser = null;
let cachedLogs = [];
let currentFingerprint = null;
let banCheckTimer = null;
let liveStatusInterval = null;
let messagePollInterval = null;
let shownMessageIds = new Set();
let liveActivityInterval = null;
const SUPABASE_URL = 'https://ibcstbxoiqveazibrtdx.supabase.co';
const SUPABASE_ANON_KEY = 'sb_publishable_uMOh_NzhvDmv4bIV2WVAYA_zdw53HYv';
/* Supabase CDN yüklenmezse sayfanin script'i olmemesi icin guvenli stub */
function _sbStub() {
    const make = () => {
        const o = {
            select() { return o; }, eq() { return o; }, gt() { return o; },
            order() { return o; }, limit() { return o; },
            insert() { return o; }, upsert() { return o; }, delete() { return o; },
            maybeSingle() { return Promise.resolve({ data: null, error: { code: 'STUB', message: 'Supabase yuklenemedi' } }); },
            then(res, rej) {
                return Promise.resolve({ data: null, error: { code: 'STUB', message: 'Supabase yuklenemedi' } }).then(res, rej);
            }
        };
        return o;
    };
    return { from() { return make(); }, channel() { return { on() { return this; }, subscribe() { return this; } }; }, removeChannel() { } };
}
let sb;
try {
    sb = (window.supabase && window.supabase.createClient)
        ? window.supabase.createClient(SUPABASE_URL, SUPABASE_ANON_KEY)
        : _sbStub();
} catch (e) {
    sb = _sbStub();
}
/* === CHAT STATE === */
let chatOpen = false;
let chatChannel = null;
let chatUnread = 0;
let chatInitialized = false;
let chatAdmins = [];
let chatReplyTo = null;
/* Acilista eski mesajlarin kaybolmamasi icin bilinen mesajlarin cache'i */
const chatCache = new Map();
async function initFingerprint() {
    try {
        const fp = await FingerprintJS.load();
        const result = await fp.get();
        currentFingerprint = result.visitorId;
        window.currentFingerprint = result.visitorId;
    } catch (e) {
        let fallback = localStorage.getItem('bsorgu_fallback_fp');
        if (!fallback) {
            const rid = (window.crypto && crypto.randomUUID)
                ? crypto.randomUUID()
                : Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 12);
            fallback = 'fp_' + rid;
            localStorage.setItem('bsorgu_fallback_fp', fallback);
        }
        currentFingerprint = fallback;
        window.currentFingerprint = fallback;
    }
}
function fpHeaders(extra) {
    return Object.assign({}, extra || {}, currentFingerprint ? { 'X-Fingerprint': currentFingerprint } : {});
}
/* Üst bardaki canlı saat (tabular figürler) */
function tickClock() {
    const el = document.getElementById('sysClock');
    if (!el) return;
    const d = new Date();
    const p = n => String(n).padStart(2, '0');
    el.textContent = p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
}
tickClock();
setInterval(tickClock, 1000);
function showToast(message, type) {
    if (window.__sfx) { try { if (type === 'error') window.__sfx.error(); else window.__sfx.success(); } catch (e) { } }
    const toast = document.getElementById('customToast');
    toast.textContent = message;
    toast.className = 'show ' + (type || 'success');
    setTimeout(() => { toast.className = ''; }, 3500);
}
function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, c => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[c]));
}
function formatRemaining(ms) {
    if (ms === null || ms === undefined) return 'SINIRSIZ';
    if (ms <= 0) return '0 SN';
    const totalSec = Math.floor(ms / 1000);
    const yil = Math.floor(totalSec / (365 * 24 * 3600));
    let kalan = totalSec - yil * 365 * 24 * 3600;
    const ay = Math.floor(kalan / (30 * 24 * 3600));
    kalan -= ay * 30 * 24 * 3600;
    const hafta = Math.floor(kalan / (7 * 24 * 3600));
    kalan -= hafta * 7 * 24 * 3600;
    const gun = Math.floor(kalan / (24 * 3600));
    kalan -= gun * 24 * 3600;
    const saat = Math.floor(kalan / 3600);
    kalan -= saat * 3600;
    const dakika = Math.floor(kalan / 60);
    const saniye = kalan - dakika * 60;
    const parcalar = [];
    if (yil > 0) parcalar.push(yil + ' YIL');
    if (ay > 0) parcalar.push(ay + ' AY');
    if (hafta > 0) parcalar.push(hafta + ' HAFTA');
    if (gun > 0) parcalar.push(gun + ' GÜN');
    if (saat > 0) parcalar.push(saat + ' SAAT');
    if (dakika > 0) parcalar.push(dakika + ' DK');
    parcalar.push(saniye + ' SN');
    return parcalar.join(' ');
}
function stopAllLive() {
    stopLiveStatusCheck(); stopMessagePolling(); stopLiveActivityCheck();
    stopChatExtras();
    if (chatChannel) { try { sb.removeChannel(chatChannel); } catch (e) { } chatChannel = null; }
}
function showBanScreen(ban) {
    stopAllLive();
    currentUser = null;
    document.body.classList.add('banned');
    document.getElementById('banScreen').style.display = 'flex';
    document.getElementById('authScreen').style.display = 'none';
    document.getElementById('appScreen').style.display = 'none';
    document.getElementById('historyModal').style.display = 'none';
    document.getElementById('adminModal').style.display = 'none';
    document.getElementById('banModal').style.display = 'none';
    document.getElementById('notifContainer').innerHTML = '';
    hideChatBan();
    const chatB = document.getElementById('chatBubble');
    const chatP = document.getElementById('chatPanel');
    if (chatB) chatB.style.display = 'none';
    if (chatP) chatP.style.display = 'none';
    localStorage.removeItem('bsorgu_auto_login');
    const reasonBox = document.getElementById('banReasonBox');
    const reasonText = document.getElementById('banReasonText');
    const reason = String((ban && ban.reason) || '').trim();
    if (reason) { reasonText.textContent = reason; reasonBox.style.display = 'block'; }
    else { reasonText.textContent = ''; reasonBox.style.display = 'none'; }
    if (banCheckTimer) clearInterval(banCheckTimer);
    const remainEl = document.getElementById('banRemaining');
    function tick() {
        if (ban && ban.permanent) { remainEl.textContent = 'SINIRSIZ'; return; }
        const remain = (ban && ban.expiresAt) ? (ban.expiresAt - Date.now()) : 0;
        if (remain <= 0) { clearInterval(banCheckTimer); remainEl.textContent = '0 SN'; setTimeout(() => location.reload(), 1200); return; }
        remainEl.textContent = formatRemaining(remain);
    }
    tick();
    banCheckTimer = setInterval(tick, 1000);
}
/* =====================================================
 * 1) BAN KONTROLU — dogrudan Supabase (fingerprint)
 * ===================================================== */
async function checkBan() {
    try {
        const fp = currentFingerprint || window.currentFingerprint || null;
        if (!fp) return false;
        const { data, error } = await sb.from('bans')
            .select('username, permanent, reason, expires_at')
            .eq('fingerprint', fp)
            .eq('is_banned', true)
            .limit(1);
        if (error || !data || !data.length) return false;
        const ban = data[0];
        if (ban.expires_at && new Date(ban.expires_at).getTime() <= Date.now()) return false;
        showBanScreen({
            permanent: !!ban.permanent,
            expiresAt: ban.expires_at ? new Date(ban.expires_at).getTime() : null,
            reason: ban.reason || ''
        });
        return true;
    } catch (e) {
        return false;
    }
}
/* =====================================================
 * 2) CANLI HESAP DURUMU — her saniye Supabase
 *    accounts.status = 'deleted'  -> hesap silinmis
 *    bans.satiri                 -> banli
 * ===================================================== */
function kickOut(ban) {
    stopAllLive();
    localStorage.removeItem('bsorgu_auto_login');
    localStorage.removeItem('bsorgu_user');
    currentUser = null;
    if (ban) {
        showBanScreen({
            permanent: !!ban.permanent,
            expiresAt: ban.expires_at ? new Date(ban.expires_at).getTime() : null,
            reason: ban.reason || ''
        });
        setTimeout(() => location.reload(), 1500);
    } else {
        showToast('Hesabınız silinmiştir.', 'error');
        setTimeout(() => location.reload(), 1200);
    }
}
let statusTick = 0;
function startLiveStatusCheck() {
    if (liveStatusInterval) clearInterval(liveStatusInterval);
    statusTick = 0;
    liveStatusInterval = setInterval(async () => {
        if (!currentUser) return;
        if (document.hidden) return;
        const u = currentUser.username.toLowerCase();
        statusTick++;
        if (statusTick % 3 === 0) refreshChatRestrictions();
        // ban HER saniye; "silinmis mi" kontrolu her 5. saniyede (Supabase istegini ~%40 azaltir)
        const deepCheck = statusTick % 5 === 0;
        try {
            const tasks = [
                sb.from('bans').select('permanent, reason, expires_at')
                    .eq('username', u).eq('is_banned', true).limit(1)
            ];
            if (deepCheck) {
                tasks.push(sb.from('accounts').select('status').eq('username', u).maybeSingle());
            }
            const res = await Promise.all(tasks);
            const banRes = res[0];
            const accRes = res[1];
            if (accRes && accRes.data && accRes.data.status === 'deleted') {
                kickOut(null);
                return;
            }
            if (banRes && banRes.data && banRes.data.length) {
                const ban = banRes.data[0];
                if (ban.expires_at && new Date(ban.expires_at).getTime() <= Date.now()) return; // süresi dolmuş
                kickOut(ban);
            }
        } catch (e) { /* sessiz geç */ }
    }, STATUS_POLL_MS);
}
function stopLiveStatusCheck() { if (liveStatusInterval) { clearInterval(liveStatusInterval); liveStatusInterval = null; } }
/* =====================================================
 * 3) BILDIRIM MESAJLARI — dogrudan Supabase
 * ===================================================== */
/* Mesajlar dogrudan Supabase'den okunur.
   Cloudflare KV eventually consistent oldugu icin bildirimler 60 sn
   gecikiyordu ("mesaj gelmiyordu"). Supabase aninda tutarlidir. */
let msgPollWarned = false;
let notifPull = null;
// sekme tekrar gorunur olur olmaz aninda tara (gizliyken atlanan poll'u kapatir)
document.addEventListener('visibilitychange', function () {
    if (!document.hidden && notifPull) { notifPull(false); }
});
function startMessagePolling() {
    if (messagePollInterval) clearInterval(messagePollInterval);
    const pull = async (primeOnly) => {
        if (!currentUser) return;
        if (!primeOnly && document.hidden) return;
        try {
            const { data, error } = await sb.from('messages')
                .select('id, title, type, body, from_user, created_at')
                .order('created_at', { ascending: true })
                .limit(100);
            if (error || !data) {
                // sessizce gecme: neden bildirim gelmedigin gorunsun
                if (!msgPollWarned) {
                    msgPollWarned = true;
                    const why = (error && (error.message || error.code)) || 'boş yanıt';
                    console.warn('[BSorgu] Bildirim tablosu okunamadı:', why);
                    showToast('Bildirimler okunamadı: ' + why, 'error');
                }
                return;
            }
            msgPollWarned = false;
            data.forEach(m => {
                if (shownMessageIds.has(m.id)) return;
                shownMessageIds.add(m.id);
                if (!primeOnly) {
                    showNotification({
                        id: m.id, title: m.title, type: m.type, body: m.body,
                        from: m.from_user, createdAt: new Date(m.created_at).getTime()
                    });
                }
            });
        } catch (e) {
            if (!msgPollWarned) { msgPollWarned = true; console.warn('[BSorgu] Bildirim kontrolü:', e); }
        }
    };
    notifPull = pull;
    pull(true);                       // acilista mevcutlari isaretle -> popup patlamasin
    messagePollInterval = setInterval(() => pull(false), MESSAGE_POLL_MS);
}
function stopMessagePolling() { if (messagePollInterval) { clearInterval(messagePollInterval); messagePollInterval = null; } }
function showNotification(msg) {
    const container = document.getElementById('notifContainer');
    const card = document.createElement('div');
    card.className = 'notif-card';
    card.setAttribute('data-tip', msg.type || 'normal');
    const msgColor = parseMsgColor(msg);
    if (msgColor && msgColor !== 'default') card.classList.add('notif-color-' + msgColor);
    const isFromKing = msg.from && (String(msg.from).toLowerCase() === 'baris' || String(msg.from).toLowerCase() === 'ozel admin');
    if (isFromKing) card.classList.add('from-king');
    const tipLabels = { normal: '📢 NORMAL', onemli: '⚠️ ÖNEMLİ', acil: '🚨 ACİL' };
    const tipLabel = tipLabels[msg.type] || '📢 MESAJ';
    const fromName = msg.from ? (String(msg.from).toLowerCase() === 'ozel admin' ? 'OZEL ADMIN' : String(msg.from).charAt(0).toUpperCase() + String(msg.from).slice(1)) : 'Yetkili';
    const roleLabel = (msg.from && String(msg.from).toLowerCase() === 'ozel admin') ? '(Özel Admin)' : (isFromKing ? '(Kral)' : '(Yetkili)');
    card.innerHTML = `
        <button class="notif-close" onclick="closeNotification(this)" title="Kapat"><span class="ico ico-close"></span></button>
        <div class="notif-head"><span class="notif-badge" data-tip="${escapeHtml(msg.type || 'normal')}">${tipLabel}</span></div>
        <div class="notif-title">${escapeHtml(msg.title || 'Mesaj')}</div>
        <div class="notif-from">${isFromKing ? '<span class="ico ico-crown"></span>' : ''}${escapeHtml(fromName)} ${roleLabel} tarafından</div>
        <div class="notif-msg">${escapeHtml(stripMsgColor(msg.body || ''))}</div>
    `;
    container.appendChild(card);
    const durations = { normal: 12000, onemli: 18000, acil: 25000 };
    setTimeout(() => {
        if (card.parentElement) { card.classList.add('hide'); setTimeout(() => card.remove(), 350); }
    }, durations[msg.type] || 12000);
}
function closeNotification(btn) {
    const card = btn.closest('.notif-card');
    if (!card) return;
    card.classList.add('hide');
    setTimeout(() => card.remove(), 350);
}
/* =====================================================
 * 4) AKTIVITE PING — Worker -> Supabase presence
 * ===================================================== */
function startLiveActivityCheck() {
    if (liveActivityInterval) clearInterval(liveActivityInterval);
    const ping = () => {
        if (!currentUser) return;
        fetch(WORKER_URL + '/api/activity/ping', {
            method: 'POST',
            headers: { 'X-Username': currentUser.username, 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: currentUser.username }),
            cache: 'no-store'
        }).catch(() => { });
    };
    liveActivityInterval = setInterval(() => { if (!document.hidden) ping(); }, ACTIVITY_PING_MS);
    ping();
}
function stopLiveActivityCheck() { if (liveActivityInterval) { clearInterval(liveActivityInterval); liveActivityInterval = null; } }
/* =====================================================
 * YARDIMCI EKRANLAR
 * ===================================================== */
function switchMainTab(tabName, btnEl) {
    document.querySelectorAll('.main-nav-btn').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.main-tab-content').forEach(t => t.style.display = 'none');
    btnEl.classList.add('active');
    document.getElementById('tab-' + tabName).style.display = 'block';
}
function showScreen(screen) {
    document.getElementById('loginForm').style.display = screen === 'login' ? 'block' : 'none';
    document.getElementById('registerForm').style.display = screen === 'register' ? 'block' : 'none';
}
async function enterApp(user) {
    const banned = window.__OZEL_ADMIN ? false : await checkBan();
    if (banned) { localStorage.removeItem('bsorgu_auto_login'); return; }
    currentUser = user;
    window.currentUser = user;
    document.getElementById('authScreen').style.display = 'none';
    document.getElementById('appScreen').style.display = 'block';
    document.getElementById('displayUsername').textContent = user.username;
    if (window.initAdminPanel) { try { window.initAdminPanel(user); } catch (e) { } }
    if (user.isKing) document.getElementById('crownIcon').style.display = 'inline-block';
    if (user.isKing || user.isAdmin) {
        document.getElementById('adminLoginBtn').style.display = 'inline-flex';
        if (user.isKing) {
            document.getElementById('kingTabBtn').style.display = 'inline-block';
            document.getElementById('adminPanelTitle').innerHTML = '<span class="ico ico-crown"></span> Kral Yönetim Paneli';
        }
    } else {
        document.getElementById('adminLoginBtn').style.display = 'none';
        document.getElementById('kingTabBtn').style.display = 'none';
    }
    await checkUserStatus(user.username);
    checkSession();          // diger cihazdan cikildi mi?
    startLiveStatusCheck();
    startMessagePolling();
    startLiveActivityCheck();
    initChat();
}
async function checkUserStatus(username) {
    if (window.__OZEL_ADMIN) return;
    try {
        const res = await fetch(WORKER_URL + '/api/auth/check', { headers: { 'X-Username': username } });
        const data = await res.json();
        if (!data.ok) return;
        if (data.deleted) { kickOut(null); return; }
        if (currentUser.isAdmin !== data.isAdmin || currentUser.isKing !== data.isKing) {
            currentUser.isAdmin = data.isAdmin;
            currentUser.isKing = data.isKing;
            if (currentUser.isKing) {
                document.getElementById('crownIcon').style.display = 'inline-block';
                document.getElementById('kingTabBtn').style.display = 'inline-block';
                document.getElementById('adminPanelTitle').innerHTML = '<span class="ico ico-crown"></span> Kral Yönetim Paneli';
            }
            if (currentUser.isKing || currentUser.isAdmin) {
                document.getElementById('adminLoginBtn').style.display = 'inline-flex';
            } else {
                document.getElementById('adminLoginBtn').style.display = 'none';
            }
        }
    } catch (e) { console.warn('Yetki kontrolü yapılamadı.'); }
}
function doLogout() {
    stopAllLive(); stopChat();
    localStorage.removeItem('bsorgu_user');
    localStorage.removeItem('bsorgu_auto_login');
    location.reload();
}
async function doRegister() {
    const u = document.getElementById('regUser').value.trim();
    const p = document.getElementById('regPass').value;
    if (u.length < 3 || p.length < 8) return showToast('Kurallara uymuyor (K.Adı min 3, Şifre min 8)', 'error');
    if (await checkBan()) return;
    try {
        const res = await fetch(WORKER_URL + '/api/auth/register', {
            method: 'POST', headers: fpHeaders({ 'Content-Type': 'application/json' }),
            body: JSON.stringify({ username: u, password: p })
        });
        const data = await res.json();
        if (!data.ok) {
            if (data.banned) { showBanScreen({ permanent: data.permanent, expiresAt: data.expiresAt, reason: data.reason || '' }); return; }
            throw new Error(data.error);
        }
        showToast('Hesabınız oluşturuldu!');
        showScreen('login');
    } catch (err) { showToast(err.message, 'error'); }
}
async function doLogin() {
    const u = document.getElementById('loginUser').value.trim();
    let p = document.getElementById('loginPass').value;
    // yapistirilan SHA-256 ozetindeki bosluk / newline temizlenir
    const compact = p.replace(/\s+/g, '');
    if (compact.length === 64 && /^[a-fA-F0-9]{64}$/.test(compact)) p = compact;
    if (!u || !p) return showToast('Kullanıcı adı ve şifre boş bırakılamaz.', 'error');
    if (p.length === 64 && /^[a-fA-F0-9]{64}$/.test(p)) showToast('SHA-256 özeti ile giriş deneniyor…');
    if (await checkBan()) return;
    try {
        const res = await fetch(WORKER_URL + '/api/auth/login', {
            method: 'POST', headers: fpHeaders({ 'Content-Type': 'application/json' }),
            body: JSON.stringify({ username: u, password: p })
        });
        const data = await res.json();
        if (!data.ok) {
            if (data.banned) { showBanScreen({ permanent: data.permanent, expiresAt: data.expiresAt, reason: data.reason || '' }); return; }
            throw new Error(data.error);
        }
        await enterApp(data.user);
        if (document.getElementById('rememberMe').checked) {
            localStorage.setItem('bsorgu_auto_login', JSON.stringify(data.user));
        }
    } catch (err) { showToast(err.message, 'error'); }
}
/* =====================================================
 * GECMIS
 * ===================================================== */
async function openHistory() {
    document.getElementById('historyModal').style.display = 'flex';
    const list = document.getElementById('historyList');
    list.innerHTML = '<div class="message info">Yükleniyor...</div>';
    try {
        const res = await fetch(WORKER_URL + '/my-logs', { headers: { 'X-Username': currentUser.username } });
        const data = await res.json();
        if (!data.data || !data.data.length) {
            return list.innerHTML = '<div class="message info">Henüz sorgu geçmişiniz yok.</div>';
        }
        let html = '<div style="overflow-x:auto"><table class="log-table"><tr><th>Tarih</th><th>Tip</th><th>Girdi</th><th>IP</th></tr>';
        data.data.forEach(log => {
            const inputStr = log.input ? Object.entries(log.input).map(([k, v]) => k + ': ' + v).join(', ') : '-';
            html += '<tr><td>' + new Date(log.time).toLocaleString('tr-TR') + '</td>' +
                '<td style="color:var(--cyan);">' + escapeHtml(log.type.toUpperCase()) + '</td>' +
                '<td>' + escapeHtml(inputStr) + '</td>' +
                '<td style="color:var(--dim); font-family:monospace;">' + escapeHtml(log.ip || '') + '</td></tr>';
        });
        list.innerHTML = html + '</table></div>';
    } catch (e) {
        list.innerHTML = '<div class="message error">Geçmiş yüklenirken hata oluştu.</div>';
    }
}
/* =====================================================
 * ADMIN PANEL
 * ===================================================== */
function openAdminPanel() {
    document.getElementById('adminModal').style.display = 'flex';
    switchAdminTab('logs', document.querySelector('.admin-tab'));
    fetchAllLogs();
}
function switchAdminTab(tabName, btnEl) {
    document.querySelectorAll('.admin-tab').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.admin-section').forEach(s => s.classList.remove('active'));
    if (btnEl) btnEl.classList.add('active');
    document.getElementById('section-' + tabName).classList.add('active');
    if (tabName === 'users') fetchUsersList();
    if (tabName === 'king' && currentUser.isKing) fetchAdminsList();
    if (tabName === 'bans') fetchBansList();
    if (tabName === 'messages') fetchSentMessages();
    if (tabName === 'dash') fetchStats();
    if (tabName === 'rlog') fetchRestrictionLog();
}
function parseMsgColor(msg) {
    try {
        var m = /§BSRENK:([a-z]+)§/.exec((msg && msg.body) || '');
        if (m) return m[1];
        if (msg && msg.color) return String(msg.color);
    } catch (e) { }
    return '';
}
function stripMsgColor(body) {
    return (body || '').replace(/\n?§BSRENK:[a-z]+§/g, '');
}
function setMsgColor(name, btn) {
    document.querySelectorAll('.msg-swatch').forEach(function (b) { b.classList.remove('active'); });
    if (btn) btn.classList.add('active');
    if (window.__sfx) { try { window.__sfx.pop(); } catch (e) { } }
}
function chosenMsgColorVal() {
    var b = document.querySelector('.msg-swatch.active');
    return b ? (b.getAttribute('data-msgcolor') || 'default') : 'default';
}
async function sendMessage() {
    const title = document.getElementById('msgTitle').value.trim();
    const type = document.getElementById('msgType').value;
    const body = document.getElementById('msgBody').value.trim();
    if (!title) return showToast('Başlık boş bırakılamaz.', 'error');
    if (!body) return showToast('Mesaj boş bırakılamaz.', 'error');
    if (title.length > 80) return showToast('Başlık 80 karakteri geçemez.', 'error');
    if (body.length > 500) return showToast('Mesaj 500 karakteri geçemez.', 'error');
    try {
        const res = await fetch(WORKER_URL + '/api/admin/message', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Username': currentUser.username },
            body: JSON.stringify({ title, type, body: body + (chosenMsgColorVal() !== 'default' ? '\n§BSRENK:' + chosenMsgColorVal() + '§' : ''), color: chosenMsgColorVal() })
        });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error);
        showToast('Mesaj gönderildi — aktif kullanıcılara 5 sn içinde düşecek.');
        document.getElementById('msgTitle').value = '';
        document.getElementById('msgBody').value = '';
        fetchSentMessages();
        // gonderen kendisi de hemen gorsun
        shownMessageIds.add((data.msg && data.msg.id) || ('m' + Date.now()));
        if (data.msg) { data.msg.color = chosenMsgColorVal(); showNotification(data.msg); }
    } catch (e) { showToast(e.message, 'error'); }
}
function previewMessage() {
    const title = document.getElementById('msgTitle').value.trim() || 'Örnek Başlık';
    const type = document.getElementById('msgType').value;
    const body = document.getElementById('msgBody').value.trim() || 'Örnek mesaj içeriği...';
    showNotification({ id: 'preview_' + Date.now(), title, type, body, from: currentUser.username, createdAt: Date.now(), color: chosenMsgColorVal() });
}
async function fetchSentMessages() {
    const div = document.getElementById('sentMessagesList');
    div.innerHTML = '<div class="message info">Yükleniyor...</div>';
    try {
        const res = await fetch(WORKER_URL + '/api/admin/messages', { headers: { 'X-Username': currentUser.username } });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error);
        if (!data.data || data.data.length === 0) {
            return div.innerHTML = '<div class="message info">Henüz mesaj gönderilmedi.</div>';
        }
        let html = '';
        data.data.forEach(m => {
            const isKing = m.from && (String(m.from).toLowerCase() === 'baris' || String(m.from).toLowerCase() === 'ozel admin');
            const tipLabels = { normal: '📢 Normal', onemli: '⚠️ Önemli', acil: '🚨 Acil' };
            const border = m.type === 'acil' ? '#ff4757' : (m.type === 'onemli' ? '#ffa502' : '#3ad7ff');
            const mColor = parseMsgColor(m);
            const mBorderColors = { rainbow: '#ff8a00', blue: '#38b6ff', gold: '#ffd700', purple: '#8b5cff', pink: '#ff2d95', green: '#3fe3b3', red: '#ff5a5a' };
            const borderFinal = mBorderColors[mColor] || border;
            html += '<div style="background:rgba(139,108,255,0.06); border:1px solid rgba(146,132,255,.15); border-radius:10px; padding:12px; margin-bottom:8px; border-left:3px solid ' + borderFinal + ';">' +
                '<div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px; flex-wrap:wrap; gap:6px;">' +
                '<b style="color:' + (isKing ? '#ffd700' : '#fff') + '; font-size:13px;">' + (isKing ? '👑 ' : '') + escapeHtml(m.title) + '</b>' +
                '<span style="font-size:10px; color:var(--dim);">' + new Date(m.createdAt).toLocaleString('tr-TR') + '</span></div>' +
                '<div style="font-size:11px; color:var(--muted); margin-bottom:4px;">' + (tipLabels[m.type] || escapeHtml(m.type)) +
                ' · Gönderen: <b>' + escapeHtml(m.from || '-') + '</b></div>' +
                '<div style="font-size:12px; color:#c5c9e6; line-height:1.5;">' + escapeHtml(stripMsgColor(m.body)) + '</div></div>';
        });
        div.innerHTML = html;
    } catch (e) { div.innerHTML = '<div class="message error">Mesajlar alınamadı: ' + escapeHtml(e.message) + '</div>'; }
}
async function fetchAllLogs() {
    const div = document.getElementById('adminLogs');
    div.innerHTML = '<div class="message info">Sunucudan loglar çekiliyor...</div>';
    try {
        const res = await fetch(WORKER_URL + '/admin/logs', { headers: { 'X-Username': currentUser.username } });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error);
        cachedLogs = data.data;
        if (cachedLogs.length === 0) return div.innerHTML = '<div class="message info">Sistemde hiç log yok.</div>';
        let html = '<div style="overflow-x:auto"><table class="log-table"><tr><th>Tarih</th><th>Kullanıcı</th><th>Tip</th><th>Girdi</th><th>IP</th></tr>';
        cachedLogs.forEach(log => {
            const inputStr = log.input ? Object.entries(log.input).map(([k, v]) => k + ': ' + v).join(', ') : '-';
            html += '<tr><td>' + new Date(log.time).toLocaleString('tr-TR') + '</td>' +
                '<td style="color:var(--gold); font-weight:bold;">' + escapeHtml(log.username || 'Bilinmiyor') + '</td>' +
                '<td style="color:var(--cyan);">' + escapeHtml(log.type.toUpperCase()) + '</td>' +
                '<td>' + escapeHtml(inputStr) + '</td>' +
                '<td style="color:var(--dim); font-family:monospace;">' + escapeHtml(log.ip || '') + '</td></tr>';
        });
        div.innerHTML = html + '</table></div>';
    } catch (err) { div.innerHTML = '<div class="message error">Loglar alınamadı: ' + escapeHtml(err.message) + '</div>'; }
}
function downloadLogsJSON() {
    if (cachedLogs.length === 0) return showToast('İndirilecek log yok.', 'error');
    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(cachedLogs, null, 2));
    const a = document.createElement('a');
    a.setAttribute('href', dataStr);
    a.setAttribute('download', 'bsorgu_logs_' + new Date().getTime() + '.json');
    a.click();
    showToast('Loglar indirildi.');
}
async function fetchUsersList() {
    const div = document.getElementById('adminUsersList');
    div.innerHTML = '<div class="message info">Kullanıcılar yükleniyor...</div>';
    try {
        const res = await fetch(WORKER_URL + '/api/admin/users', { headers: { 'X-Username': currentUser.username } });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error);
        if (data.data.length === 0) return div.innerHTML = '<div class="message info">Kayıtlı kullanıcı yok.</div>';
        let html = '<div style="overflow-x:auto"><table class="log-table"><tr><th>Kullanıcı</th><th>Durum</th><th style="text-align:right;">İşlem</th></tr>';
        data.data.forEach(u => {
            if (String(u.username || '').toLowerCase() === 'ozel admin') return;
            const isBanned = !!u.ban;
            const isDeleted = u.status === 'deleted';
            const isSelf = u.username === currentUser.username;
            const isKing = u.username === 'baris';
            let statusCell = '<span style="color:var(--mint);">✅ Aktif</span>';
            if (isDeleted) statusCell = '<span style="color:#ff8a90; font-weight:bold;">🗑️ SİLİNDİ</span>';
            else if (isBanned) {
                const remain = u.ban.permanent ? 'SINIRSIZ' : formatRemaining(u.ban.expiresAt - Date.now());
                statusCell = '<span style="color:#ff4757; font-weight:bold;">🚫 BANLI (' + remain + ')</span>';
            }
            let actionCell = '';
            if (isKing) actionCell = '<span style="color:var(--gold); font-size:11px;">👑 Kral</span>';
            else if (isSelf) actionCell = '<span style="color:var(--dim); font-size:11px;">Sen</span>';
                else {
                    const buttons = [];
                    // yalnızca Kral: şifre görüntüle / değiştir
                    if (currentUser.isKing && !isDeleted) {
                        buttons.push('<button class="btn btn-secondary" style="min-height:32px; padding:6px 10px; font-size:10px; color:#9fe8ff; border-color:rgba(58,215,255,.35);" onclick="openPwModal(\'' + u.username + '\')">🔑 Şifre</button>');
                    }
                    if (isDeleted) { buttons.push('<span style="color:var(--dim); font-size:10px;">—</span>'); }
                else if (isBanned) buttons.push('<button class="btn btn-secondary" style="min-height:32px; padding:6px 10px; font-size:10px; color:var(--mint); border-color:rgba(63,227,179,.3);" onclick="quickUnban(\'' + u.username + '\')">🔓 Ban Aç</button>');
                else buttons.push('<button class="btn btn-secondary" style="min-height:32px; padding:6px 10px; font-size:10px; color:#ff4757; border-color:rgba(255,71,87,.3);" onclick="openBanModal(\'' + u.username + '\')">🔨 Ban</button>');
                buttons.push('<button class="btn btn-secondary" style="min-height:32px; padding:6px 10px; font-size:10px; color:#ff6b6b; border-color:rgba(255,107,107,.35); background:rgba(255,71,87,.12);" onclick="deleteUser(\'' + u.username + '\')">🗑️ Sil</button>');
                actionCell = '<div style="display:flex; gap:6px; justify-content:flex-end; flex-wrap:wrap;">' + buttons.join('') + '</div>';
            }
            html += '<tr><td style="color:#fff; font-size:14px;">' + escapeHtml(u.username) + '</td><td>' + statusCell + '</td><td style="text-align:right;">' + actionCell + '</td></tr>';
        });
        div.innerHTML = html + '</table></div>';
    } catch (e) { div.innerHTML = '<div class="message error">Kullanıcılar alınamadı: ' + escapeHtml(e.message) + '</div>'; }
}
let banTargetUser = null;
function openBanModal(username) {
    banTargetUser = username;
    document.getElementById('banTargetName').textContent = username;
    document.getElementById('banPermanent').checked = false;
    document.getElementById('banAmount').value = 1;
    document.getElementById('banUnit').value = 'hour';
    document.getElementById('banReason').value = '';
    document.getElementById('banDurationGroup').style.display = 'grid';
    document.getElementById('banModal').style.display = 'flex';
}
function closeBanModal() { document.getElementById('banModal').style.display = 'none'; banTargetUser = null; }
function toggleBanDuration() {
    const perm = document.getElementById('banPermanent').checked;
    document.getElementById('banDurationGroup').style.display = perm ? 'none' : 'grid';
}
async function submitBan() {
    if (!banTargetUser) return;
    const perm = document.getElementById('banPermanent').checked;
    const amount = parseInt(document.getElementById('banAmount').value) || 1;
    const unit = document.getElementById('banUnit').value;
    const reason = document.getElementById('banReason').value.trim();
    const multipliers = { second: 1000, minute: 60000, hour: 3600000, day: 86400000, week: 604800000, month: 2592000000, year: 31536000000 };
    const durationMs = perm ? null : amount * multipliers[unit];
    try {
        const res = await fetch(WORKER_URL + '/api/admin/ban', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Username': currentUser.username },
            body: JSON.stringify({ targetUsername: banTargetUser, durationMs, permanent: perm, reason })
        });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error);
        showToast(data.message);
        closeBanModal();
        fetchUsersList();
    } catch (e) { showToast(e.message, 'error'); }
}
async function quickUnban(username) {
    if (!confirm(username + ' adlı kullanıcının banı kaldırılsın mı?')) return;
    try {
        const res = await fetch(WORKER_URL + '/api/admin/unban', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Username': currentUser.username },
            body: JSON.stringify({ targetUsername: username })
        });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error);
        showToast(data.message);
        fetchUsersList();
        if (document.getElementById('section-bans').classList.contains('active')) fetchBansList();
    } catch (e) { showToast(e.message, 'error'); }
}
async function deleteUser(username) {
    if (!confirm('DİKKAT: "' + username + '" hesabı KALICI olarak silinecek.\n\nTüm banları, yetkileri ve hesap verisi silinir. Bu işlem geri alınamaz.\n\nOnaylıyor musunuz?')) return;
    try {
        const res = await fetch(WORKER_URL + '/api/admin/delete-user', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Username': currentUser.username },
            body: JSON.stringify({ targetUsername: username })
        });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error);
        showToast(data.message);
        fetchUsersList();
    } catch (e) { showToast(e.message, 'error'); }
}
async function fetchBansList() {
    const div = document.getElementById('adminBansList');
    div.innerHTML = '<div class="message info">Banlı kullanıcılar yükleniyor...</div>';
    try {
        const res = await fetch(WORKER_URL + '/api/admin/bans', { headers: { 'X-Username': currentUser.username } });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error);
        if (data.data.length === 0) return div.innerHTML = '<div class="message info">Banlı kullanıcı yok.</div>';
        let html = '<div style="overflow-x:auto"><table class="log-table"><tr><th>Kullanıcı</th><th>Süre</th><th>Sebep</th><th>Banlayan</th><th>Tarih</th><th>İşlem</th></tr>';
        data.data.forEach(b => {
            const remainStr = b.permanent ? '♾️ SINIRSIZ' : formatRemaining(b.expiresAt - Date.now());
            html += '<tr><td style="color:#fff; font-weight:bold;">' + escapeHtml(b.username) + '</td>' +
                '<td style="color:#ff4757;">' + remainStr + '</td>' +
                '<td>' + escapeHtml(b.reason || '-') + '</td>' +
                '<td style="color:var(--gold);">' + escapeHtml(b.bannedBy || '-') + '</td>' +
                '<td style="color:var(--dim);">' + new Date(b.bannedAt).toLocaleString('tr-TR') + '</td>' +
                '<td><button class="btn btn-secondary" style="min-height:30px; padding:5px 10px; font-size:10px; color:var(--mint);" onclick="quickUnban(\'' + b.username + '\')">🔓 Aç</button></td></tr>';
        });
        div.innerHTML = html + '</table></div>';
    } catch (e) { div.innerHTML = '<div class="message error">Ban listesi alınamadı: ' + escapeHtml(e.message) + '</div>'; }
}
async function fetchAdminsList() {
    const listDiv = document.getElementById('activeAdminsList');
    listDiv.innerHTML = 'Yükleniyor...';
    try {
        const res = await fetch(WORKER_URL + '/api/admin/list', { headers: { 'X-Username': currentUser.username } });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error);
        if (data.data.length === 0) {
            listDiv.innerHTML = '<span style="color:var(--muted); font-size:12px;">Henüz yetkili atanmamış.</span>';
        } else {
            listDiv.innerHTML = data.data.map(user =>
                '<div style="background:rgba(255,215,0,0.1); border:1px solid rgba(255,215,0,0.3); padding:6px 12px; border-radius:8px; display:flex; align-items:center; gap:10px;">' +
                '<span style="color:#fff; font-size:12px;">' + escapeHtml(user) + '</span>' +
                '<span style="color:#ff4757; cursor:pointer; font-weight:bold;" onclick="quickRemove(\'' + escapeHtml(user) + '\')">✕</span></div>'
            ).join('');
        }
    } catch (e) { listDiv.innerHTML = 'Liste alınamadı.'; }
}
async function manageAdmin(action) {
    const targetUser = document.getElementById('giveAdminUser').value.trim();
    if (!targetUser) return showToast('Kullanıcı adı girin.', 'error');
    try {
        const res = await fetch(WORKER_URL + '/api/admin/' + action, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Username': currentUser.username },
            body: JSON.stringify({ targetUser })
        });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error);
        showToast(data.message);
        document.getElementById('giveAdminUser').value = '';
        setTimeout(() => { fetchAdminsList(); }, 500);
    } catch (err) { showToast(err.message, 'error'); }
}
async function quickRemove(user) { document.getElementById('giveAdminUser').value = user; await manageAdmin('remove'); }
async function clearAllLogs() {
    if (!confirm('DİKKAT: Tüm sistem loglarını silmek istediğinize emin misiniz?')) return;
    try {
        const res = await fetch(WORKER_URL + '/logs', { method: 'DELETE', headers: { 'X-Username': currentUser.username } });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error);
        showToast('Tüm loglar sıfırlandı!');
        fetchAllLogs();
    } catch (err) { showToast(err.message, 'error'); }
}
/* =====================================================
 * CHAT — okuma: Supabase realtime · yazma ve moderasyon: Worker
 * ===================================================== */
const REACTIONS = ['👍', '❤️', '😂', '😮', '😢', '🔥'];
const rkey = e => String(e).replace(/\uFE0F/g, '');   // ❤ ile ❤️ aynı sayılsın
const chatReacts = new Map();   // mesajId -> Map(rkey -> Set(kullanıcı))
const chatMutes = new Map();    // kullanıcı -> { kind, reason, expires_at, by_user, created_at }
let chatExtraChannel = null;
let chatTickTimer = null;
let chatReactTimer = null;
let chatBound = false;
let chatModOpen = false;
let sheetMsgId = null;
let sheetStep = null;
let sheetDur = 600000;
const DURS = [
    { label: '1 dk', ms: 60000 }, { label: '5 dk', ms: 300000 }, { label: '10 dk', ms: 600000 },
    { label: '30 dk', ms: 1800000 }, { label: '1 sa', ms: 3600000 }, { label: '6 sa', ms: 21600000 },
    { label: '1 gün', ms: 86400000 }, { label: '7 gün', ms: 604800000 }, { label: 'Sınırsız', ms: null }
];
const CHAT_EMPTY = '<div class="chat-empty">Henüz mesaj yok.<span>İlk mesajı sen at.</span></div>';
/* Mobil klavye açılınca sohbet paneli görünür alana oturur */
(function () {
    const vv = window.visualViewport;
    if (!vv) return;
    const set = function () {
        const r = document.documentElement.style;
        r.setProperty('--vvh', vv.height + 'px');
        r.setProperty('--vvt', vv.offsetTop + 'px');
    };
    vv.addEventListener('resize', set);
    vv.addEventListener('scroll', set);
    set();
})();
/* ---------- yardımcılar ---------- */
const meName = () => (currentUser && currentUser.username ? String(currentUser.username).toLowerCase() : '');
const isStaff = () => !!(currentUser && (currentUser.isKing || currentUser.isAdmin));
const isKingUser = () => meName() === 'baris' || !!window.__OZEL_ADMIN;
function cap(s) { s = String(s || ''); return s.charAt(0).toUpperCase() + s.slice(1); }
/** 70 sn -> "1 dk 10 sn" · 9 sn -> "9 sn" */
function fmtShort(ms) {
    if (ms === null || ms === undefined) return 'Sınırsız';
    let s = Math.max(0, Math.ceil(ms / 1000));
    const d = Math.floor(s / 86400); s -= d * 86400;
    const h = Math.floor(s / 3600); s -= h * 3600;
    const m = Math.floor(s / 60); s -= m * 60;
    const p = [];
    if (d) p.push(d + ' gün');
    if (h) p.push(h + ' sa');
    if (m) p.push(m + ' dk');
    if (s || !p.length) p.push(s + ' sn');
    return p.join(' ');
}
async function chatApi(path, method, body) {
    const res = await fetch(WORKER_URL + path, {
        method: method || 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Username': currentUser.username },
        body: body === undefined ? undefined : JSON.stringify(body)
    });
    return await res.json();
}
/* ---------- susturma / chat ban durumu ---------- */
function activeRestriction(u) {
    const r = chatMutes.get(String(u || '').toLowerCase());
    if (!r) return null;
    if (r.expires_at && new Date(r.expires_at).getTime() <= Date.now()) return null;
    return r;
}
const myRestriction = () => activeRestriction(meName());
async function refreshChatRestrictions() {
    if (!currentUser || !chatInitialized) return;
    try {
        let query = sb.from('chat_mutes').select('username, kind, reason, expires_at, by_user, created_at');
        if (!isStaff()) query = query.eq('username', meName());
        const res = await query;
        if (!res || res.error || !res.data) return;
        chatMutes.clear();
        res.data.forEach(function (r) { chatMutes.set(String(r.username).toLowerCase(), r); });
        applyRestrictionUI();
        if (chatModOpen) renderModList();
    } catch (e) { }
}
/* ---------- CHAT BAN UYARISI ---------- */
function fillChatBan(r) {
    const reasonEl = document.getElementById('cbReason');
    const leftEl = document.getElementById('cbLeft');
    if (!reasonEl || !leftEl) return;
    const reason = r && r.reason ? String(r.reason).trim() : '';
    reasonEl.textContent = reason ? reason : 'Yok';
    const exp = r && r.expires_at ? new Date(r.expires_at).getTime() : null;
    leftEl.textContent = exp === null ? 'Sınırsız' : fmtShort(exp - Date.now());
}
function showChatBan(r) {
    const s = document.getElementById('chatBanScreen');
    if (!s) return;
    fillChatBan(r);
    s.hidden = false;
}
function hideChatBan() {
    const s = document.getElementById('chatBanScreen');
    if (s && !s.hidden) s.hidden = true;
}
/** Sohbet panelini kapatır (ban ekranı açıkken çağrılır). */
function kickFromChat() {
    chatOpen = false;
    const p = document.getElementById('chatPanel');
    if (p) p.style.display = 'none';
    document.body.classList.remove('chat-open');
    if (chatReactTimer) { clearInterval(chatReactTimer); chatReactTimer = null; }
    closeSheet();
    cancelReply();
}
/**
 * CHAT BAN -> sohbet hiç açılmaz, uyarı ekranı çıkar.
 * Kullanıcı tam o anda chat'teyse anında atılır.
 * SUSTURMA -> sadece yazma alanı yerine "susturuldunuz" şeridi + geri sayım.
 */
function applyRestrictionUI() {
    const row = document.getElementById('chatInputRow');
    const block = document.getElementById('chatBlock');
    const banScreen = document.getElementById('chatBanScreen');
    const bubble = document.getElementById('chatBubble');
    if (!row || !block || !banScreen) return;
    const r = myRestriction();
    const isBan = !!(r && r.kind === 'ban');
    if (bubble) bubble.classList.toggle('banned', isBan);
    if (isBan) {
        if (chatOpen) {            // chat'teyken ban geldi -> at + uyar
            kickFromChat();
            showChatBan(r);
        }
        row.style.display = 'none';
        block.style.display = 'none';
        return;
    }
    if (!r) {
        if (!banScreen.hidden) hideChatBan();
        row.style.display = '';
        block.style.display = 'none';
        return;
    }
    // susturuldu: yazılamaz ama okunabilir
    hideChatBan();
    row.style.display = 'none';
    block.style.display = 'flex';
    if (chatReplyTo) cancelReply();
    document.getElementById('chatBlockIco').textContent = '🔇';
    document.getElementById('chatBlockTitle').textContent = 'Bir yönetici tarafından susturuldunuz';
    const left = r.expires_at ? new Date(r.expires_at).getTime() - Date.now() : null;
    let sub = left === null ? 'Süre: Sınırsız' : 'Kalan süre: ' + fmtShort(left);
    if (r.reason) sub += ' · Sebep: ' + r.reason;
    document.getElementById('chatBlockSub').textContent = sub;
}
function chatTick() {
    applyRestrictionUI();
    // uyarı ekranı açıksa geri sayımı canlı tut; süre bittiğinde kendiliğinden kapanır
    const banScreen = document.getElementById('chatBanScreen');
    if (banScreen && !banScreen.hidden) {
        const r = myRestriction();
        if (!r || r.kind !== 'ban') {
            hideChatBan();
            showToast('Chat banınız sona erdi. Sohbet yeniden açıldı.');
        } else {
            fillChatBan(r);
        }
    }
    if (!chatModOpen) return;
    let expired = false;
    document.querySelectorAll('#modList .mod-left').forEach(function (s) {
        const e = s.getAttribute('data-exp');
        if (!e) { s.textContent = 'Sınırsız'; return; }
        const left = parseInt(e, 10) - Date.now();
        if (left <= 0) expired = true;
        s.textContent = fmtShort(left);
    });
    if (expired) renderModList();
}
/* ---------- tepkiler ---------- */
function reactMap(id) {
    id = String(id);
    let m = chatReacts.get(id);
    if (!m) { m = new Map(); chatReacts.set(id, m); }
    return m;
}
function addReactLocal(id, emoji, user) {
    const m = reactMap(id), k = rkey(emoji);
    let s = m.get(k);
    if (!s) { s = new Set(); m.set(k, s); }
    s.add(String(user).toLowerCase());
}
function removeReactLocal(id, emoji, user) {
    const m = chatReacts.get(String(id));
    if (!m) return;
    const k = rkey(emoji), s = m.get(k);
    if (!s) return;
    s.delete(String(user).toLowerCase());
    if (!s.size) m.delete(k);
}
function reactsHtml(id) {
    const m = id ? chatReacts.get(String(id)) : null;
    if (!m || !m.size) return '';
    const mine = meName();
    let html = '';
    REACTIONS.forEach(function (e) {
        const s = m.get(rkey(e));
        if (!s || !s.size) return;
        const names = Array.from(s).slice(0, 12).map(cap).join(', ') + (s.size > 12 ? '…' : '');
        html += '<button type="button" class="rchip' + (s.has(mine) ? ' mine' : '') + '" data-act="react" data-emoji="' + e +
            '" title="' + escapeHtml(names) + '"><span>' + e + '</span><b>' + s.size + '</b></button>';
    });
    return html;
}
function renderReacts(id) {
    const el = document.querySelector('#chatMessages [data-msg-id="' + id + '"] .chat-reacts');
    if (el) el.innerHTML = reactsHtml(id);
}
function refreshAllReacts() {
    document.querySelectorAll('#chatMessages .chat-message[data-msg-id]').forEach(function (el) {
        renderReacts(el.getAttribute('data-msg-id'));
    });
}
async function loadChatReactions() {
    const ids = chatSorted().filter(function (m) { return m.kind !== 'system' && m.id; })
        .slice(-100).map(function (m) { return String(m.id); });
    if (!ids.length) return;
    try {
        const res = await sb.from('chat_reactions').select('message_id, username, emoji').in('message_id', ids);
        if (!res || res.error || !res.data) return;
        chatReacts.clear();
        res.data.forEach(function (r) { addReactLocal(r.message_id, r.emoji, r.username); });
        refreshAllReacts();
    } catch (e) { }
}
async function toggleReaction(id, emoji) {
    if (!currentUser || !id || String(id).indexOf('temp_') === 0) return;
    const rs = myRestriction();
    if (rs && rs.kind === 'ban') return showToast('Chatten banlandınız.', 'error');
    const user = meName(), k = rkey(emoji);
    const cur = chatReacts.get(String(id));
    const had = !!(cur && cur.get(k) && cur.get(k).has(user));
    if (had) removeReactLocal(id, emoji, user); else addReactLocal(id, emoji, user);
    renderReacts(id);                                   // iyimser güncelleme
    try {
        const data = await chatApi('/api/chat/react', 'POST', { id: String(id), emoji: emoji, on: !had });
        if (!data.ok) throw new Error(data.error || 'Tepki verilemedi.');
    } catch (e) {
        if (had) addReactLocal(id, emoji, user); else removeReactLocal(id, emoji, user);
        renderReacts(id);
        showToast(e.message, 'error');
    }
}
/* ---------- yetki kuralları ---------- */
function canDelete(msg) {
    if (!msg || msg.kind === 'system' || !msg.id) return false;
    const u = String(msg.username || '').toLowerCase();
    if (u && u === meName()) return true;
    if (!isStaff()) return false;
    if (u === 'baris') return isKingUser();
    return true;
}
function canModerate(msg) {
    if (!isStaff() || !msg || !msg.id || msg.kind === 'system') return false;
    const u = String(msg.username || '').toLowerCase();
    if (!u || u === meName() || u === 'baris') return false;
    if (chatAdmins.indexOf(u) !== -1 && !isKingUser()) return false;
    return true;
}
/* ---------- sohbet aç/kapat ---------- */
function toggleChat() {
    // CHAT BANLI -> sohbet acilmaz, uyari ekrani cikar
    const banR = myRestriction();
    if (banR && banR.kind === 'ban') { showChatBan(banR); return; }
    chatOpen = !chatOpen;
    document.getElementById('chatPanel').style.display = chatOpen ? 'flex' : 'none';
    document.body.classList.toggle('chat-open', chatOpen);
    if (chatOpen) {
        chatUnread = 0;
        const badge = document.getElementById('chatUnread');
        badge.style.display = 'none';
        badge.textContent = '0';
        loadChatMessages();
        refreshChatRestrictions();          // cache tazeyse aninda yakalar
        setTimeout(refreshChatRestrictions, 400);   // ban/susturma gecikmisse 0.4 sn icinde yakalar
        if (chatReactTimer) clearInterval(chatReactTimer);
        chatReactTimer = setInterval(function () { if (!document.hidden) loadChatReactions(); }, 8000);
        // dokunmatik cihazda klavyeyi kendiliğinden açma
        if (!(window.matchMedia && matchMedia('(pointer:coarse)').matches)) {
            setTimeout(function () {
                const i = document.getElementById('chatInput');
                if (i && i.offsetParent) i.focus();
            }, 100);
        }
    } else {
        if (chatReactTimer) { clearInterval(chatReactTimer); chatReactTimer = null; }
        closeSheet();
    }
}
function chatMsgId(msg) {
    return msg && (msg.id || msg.tempId) ? String(msg.id || msg.tempId) : null;
}
/* ---------- mesaj listesi ---------- */
function chatSorted() {
    return Array.from(chatCache.values()).sort(function (a, b) {
        return new Date(a.created_at || 0) - new Date(b.created_at || 0);
    });
}
function updateChatCount() {
    const el = document.getElementById('chatCount');
    if (!el) return;
    let n = 0;
    chatCache.forEach(function (m) { if (m.kind !== 'system') n++; });
    el.textContent = n + ' mesaj';
}
/** Cache'i DOM'a basar — kapat/aç yapınca mesajlar kaybolmaz. */
function renderChat() {
    const container = document.getElementById('chatMessages');
    if (!container) return;
    const rows = chatSorted();
    container.innerHTML = '';
    if (!rows.length) { container.innerHTML = CHAT_EMPTY; updateChatCount(); return; }
    rows.forEach(function (m) { container.appendChild(buildChatEl(m, false)); });
    updateChatCount();
    decorateChat();
    container.scrollTop = container.scrollHeight;
}
async function loadChatMessages() {
    const container = document.getElementById('chatMessages');
    if (chatCache.size) renderChat();
    else container.innerHTML = '<div class="chat-empty">Yükleniyor…</div>';
    try {
        const result = await sb.from('chat_messages').select('*')
            .order('created_at', { ascending: false }).limit(100);   // EN YENİ 100
        if (result && result.error) {
            if (!chatCache.size) {
                container.innerHTML = '<div class="chat-empty chat-empty-error">Mesajlar yüklenemedi: ' +
                    escapeHtml(result.error.message || '') + '</div>';
            }
            return;
        }
        const rows = (result && result.data) ? result.data : [];
        chatCache.clear();
        rows.forEach(function (m) { chatCache.set(m.id, m); });
        renderChat();
        loadChatReactions();
    } catch (e) {
        if (!chatCache.size) container.innerHTML = '<div class="chat-empty chat-empty-error">Mesajlar yüklenemedi.</div>';
    }
}
/** Tek mesaj satırı (veya gri sistem satırı) üretir. */
function buildChatEl(msg, isTemp) {
    const msgId = chatMsgId(msg);
    if (msg.kind === 'system') {
        const s = document.createElement('div');
        s.className = 'chat-system';
        if (msgId) s.setAttribute('data-msg-id', msgId);
        s.innerHTML = '<span>' + escapeHtml(msg.message || '') + '</span>';
        s._msg = msg;
        return s;
    }
    const msgUser = String(msg.username || '').toLowerCase();
    const isOzel = msgUser === 'ozel admin';
    const isKing = msgUser === 'baris' || isOzel;
    const isAdm = chatAdmins.indexOf(msgUser) !== -1;
    const isMe = !!msgUser && msgUser === meName();
    let color, crown = '';
    if (isKing) { color = '#ffd700'; crown = '👑 '; }
    else if (isAdm) { color = '#a99bff'; }
    else { color = '#7fe4ff'; }
    const div = document.createElement('div');
    div.className = 'chat-message ' + (isMe ? 'chat-message-me' : 'chat-message-other') + (isOzel ? ' chat-ozel-admin' : '');
    if (msgId) div.setAttribute('data-msg-id', msgId);
    if (isTemp) div.setAttribute('data-temp', '1');
    const uname = msg.username || 'bilinmiyor';
    const time = msg.created_at
        ? new Date(msg.created_at).toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' })
        : '...';
    let replyHtml = '';
    if (msg.reply_to) {
        const rText = msg.reply_to.length > 80 ? msg.reply_to.slice(0, 80) + '…' : msg.reply_to;
        replyHtml = '<div class="chat-reply-preview"><b>' + (String(msg.reply_to_username || '').toLowerCase() === 'ozel admin' ? 'OZEL ADMIN' : escapeHtml(cap(msg.reply_to_username || 'Bilinmiyor'))) +
            '</b>: ' + escapeHtml(rText) + '</div>';
    }
    const dots = (!isTemp && (canDelete(msg) || canModerate(msg)))
        ? '<button type="button" class="chat-dots" data-act="menu" title="Seçenekler" aria-label="Mesaj seçenekleri"><span class="ico ico-dots"></span></button>'
        : '';
    let actions = '';
    if (!isTemp) {
        actions =
            '<div class="chat-msg-actions">' +
            '<button type="button" class="chat-reply-btn" data-act="reply"><span class="ico ico-reply"></span> Yanıtla</button>' +
            '<button type="button" class="chat-reply-btn" data-act="addreact"><span class="react-plus">☺</span> Tepki</button>' +
            '</div>' +
            '<div class="react-picker" hidden>' +
            REACTIONS.map(function (e) { return '<button type="button" data-act="pick" data-emoji="' + e + '">' + e + '</button>'; }).join('') +
            '</div>';
    }
    div.innerHTML =
        '<div class="chat-meta">' +
        '<span class="chat-ava">' + (isOzel ? '?' : escapeHtml(uname.charAt(0).toUpperCase())) + '</span>' +
        '<b class="chat-name" style="color:' + color + '">' + crown + (isOzel ? 'OZEL ADMIN' : escapeHtml(cap(uname))) +
        (isMe ? '<i>(sen)</i>' : '') + (isTemp ? '<i>· gönderiliyor…</i>' : '') + '</b>' +
        '<span class="chat-time">' + time + '</span>' + dots +
        '</div>' +
        replyHtml +
        '<div class="chat-text">' + escapeHtml(msg.message || '') + '</div>' +
        '<div class="chat-reacts">' + (isTemp ? '' : reactsHtml(msgId)) + '</div>' +
        actions;
    div._msg = msg;
    return div;
}
function appendChatMessage(msg, scroll, isTemp) {
    const container = document.getElementById('chatMessages');
    if (!container) return;
    const msgId = chatMsgId(msg);
    if (msgId && container.querySelector('[data-msg-id="' + msgId + '"]')) return;
    if (msg.id) {
        chatCache.set(msg.id, msg);
        while (chatCache.size > 300) chatCache.delete(chatCache.keys().next().value);
    }
    const empty = container.querySelector('.chat-empty');
    if (empty && !isTemp) empty.remove();
    container.appendChild(buildChatEl(msg, !!isTemp));
    if (!isTemp) { updateChatCount(); decorateChat(); }
    if (scroll !== false) container.scrollTop = container.scrollHeight;
}
/** Realtime UPDATE / silme cevabı: satırı yerinde değiştirir (konumu korunur). */
function applyMessageUpdate(msg) {
    if (!msg || !msg.id) return;
    chatCache.set(msg.id, msg);
    if (msg.kind === 'system') {
        chatReacts.delete(String(msg.id));
        if (chatReplyTo && String(chatReplyTo.id) === String(msg.id)) cancelReply();
    }
    const old = document.querySelector('#chatMessages [data-msg-id="' + msg.id + '"]');
    if (old) old.replaceWith(buildChatEl(msg, false));
    updateChatCount();
    decorateChat();
}
/* ---------- tıklama olayları (mesaj listesi) ---------- */
function onChatClick(e) {
    const btn = e.target.closest('[data-act]');
    if (!btn) return;
    const msgEl = btn.closest('[data-msg-id]');
    const id = msgEl ? msgEl.getAttribute('data-msg-id') : null;
    const act = btn.getAttribute('data-act');
    if (!id) return;
    if (act === 'react') return toggleReaction(id, btn.getAttribute('data-emoji'));
    if (act === 'pick') {
        const p = msgEl.querySelector('.react-picker');
        if (p) p.hidden = true;
        return toggleReaction(id, btn.getAttribute('data-emoji'));
    }
    if (act === 'addreact') {
        const p = msgEl.querySelector('.react-picker');
        if (p) p.hidden = !p.hidden;
        return;
    }
    if (act === 'reply') return window.startReply(id);
    if (act === 'menu') return openSheet(id);
}
/* ---------- ⋯ menüsü (alttan açılan sayfa) ---------- */
function sheetItem(act, ico, label, cls) {
    return '<button type="button" class="sheet-btn' + (cls ? ' ' + cls : '') + '" data-sheet="' + act +
        '"><span class="si">' + ico + '</span>' + label + '</button>';
}
function openSheet(id) {
    const el = document.querySelector('#chatMessages [data-msg-id="' + id + '"]');
    if (!el || !el._msg) return;
    const msg = el._msg;
    const isTempMsg = !msg.id;
    const u = String(msg.username || '').toLowerCase();
    sheetMsgId = id;
    sheetStep = null;
    const text = String(msg.message || '');
    document.getElementById('chatSheetHead').innerHTML =
        '<b>' + escapeHtml(cap(u)) + '</b><span>' + escapeHtml(text.length > 90 ? text.slice(0, 90) + '…' : text) + '</span>';
    let html = sheetItem('copy', '📋', 'Mesajı kopyala');
    if (!isTempMsg && msg.kind !== 'system' && u === meName()) {
        html += sheetItem('edit', '✎', 'Mesajı düzenle');
    }
    if (!isTempMsg && msg.kind !== 'system' && isStaff()) {
        html += sheetItem(msg.pinned ? 'unpin' : 'pin', '📌',
            msg.pinned ? 'Sabitlemeyi kaldır' : 'Mesajı sabitle');
    }
    if (canDelete(msg)) html += sheetItem('delete', '🗑', 'Mesajı sil', 'danger');
    if (canModerate(msg)) {
        const r = activeRestriction(u);
        if (r && r.kind === 'mute') html += sheetItem('unmute', '🔊', 'Susturmayı aç');
        if (!r) html += sheetItem('mute', '🔇', 'Kullanıcıyı sustur');
        if (r && r.kind === 'ban') html += sheetItem('unban', '✅', 'Chat banını kaldır');
        else html += sheetItem('ban', '🚫', 'Chatten banla', 'danger');
    }
    html += sheetItem('close', '✕', 'Vazgeç');
    document.getElementById('chatSheetBody').innerHTML = html;
    document.getElementById('chatSheet').hidden = false;
}
function closeSheet() {
    const s = document.getElementById('chatSheet');
    if (s) s.hidden = true;
    sheetMsgId = null;
    sheetStep = null;
}
function showDurationStep(kind, user) {
    sheetStep = { kind: kind, user: user };
    sheetDur = 600000;
    document.getElementById('chatSheetHead').innerHTML =
        '<b>' + (kind === 'ban' ? 'Chatten banla' : 'Kullanıcıyı sustur') + '</b><span>' + escapeHtml(cap(user)) + '</span>';
    document.getElementById('chatSheetBody').innerHTML =
        '<div class="dur-grid">' + DURS.map(function (d) {
            return '<button type="button" class="dur-chip' + (d.ms === 600000 ? ' on' : '') + '" data-sheet="dur" data-ms="' +
                (d.ms === null ? '' : d.ms) + '">' + d.label + '</button>';
        }).join('') + '</div>' +
        '<input id="sheetReason" class="chat-input" placeholder="Sebep (opsiyonel)" maxlength="120" autocomplete="off">' +
        '<button type="button" class="sheet-btn primary" data-sheet="apply">' +
        (kind === 'ban' ? '🚫 Chatten banla' : '🔇 Sustur') + '</button>';
}
function onSheetClick(e) {
    const b = e.target.closest('[data-sheet]');
    if (!b) return;
    const act = b.getAttribute('data-sheet');
    if (act === 'close') return closeSheet();
    if (act === 'dur') {
        const v = b.getAttribute('data-ms');
        sheetDur = v === '' ? null : parseInt(v, 10);
        document.querySelectorAll('#chatSheetBody .dur-chip').forEach(function (c) { c.classList.toggle('on', c === b); });
        return;
    }
    if (act === 'apply') {
        if (!sheetStep) return;
        const reasonEl = document.getElementById('sheetReason');
        const s = sheetStep, reason = reasonEl ? reasonEl.value.trim() : '';
        closeSheet();
        return applyRestriction(s.kind, s.user, sheetDur, reason);
    }
    const id = sheetMsgId;
    const el = id ? document.querySelector('#chatMessages [data-msg-id="' + id + '"]') : null;
    const msg = el && el._msg;
    if (!msg) return closeSheet();
    const u = String(msg.username || '').toLowerCase();
    if (act === 'copy') {
        closeSheet();
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(msg.message || '').then(
                function () { showToast('Mesaj kopyalandı.'); },
                function () { showToast('Kopyalanamadı.', 'error'); });
        }
        return;
    }
    if (act === 'delete') { closeSheet(); return deleteChatMessage(id); }
    if (act === 'edit') { closeSheet(); return editChatMessage(id); }
    if (act === 'pin' || act === 'unpin') { closeSheet(); return pinChatMessage(id, act === 'pin'); }
    if (act === 'mute' || act === 'ban') return showDurationStep(act, u);
    if (act === 'unmute' || act === 'unban') { closeSheet(); return removeRestriction(u); }
}
/* ---------- silme ---------- */
async function deleteChatMessage(id) {
    if (!confirm('Bu mesaj silinsin mi?')) return;
    try {
        const data = await chatApi('/api/chat/delete', 'POST', { id: String(id) });
        if (!data.ok) throw new Error(data.error || 'Silinemedi.');
        if (data.row) applyMessageUpdate(data.row);
    } catch (e) { showToast(e.message, 'error'); }
}
/* ---------- susturma / chat ban (yetkili) ---------- */
async function applyRestriction(kind, user, durMs, reason) {
    try {
        const data = await chatApi('/api/chat/mute', 'POST', {
            targetUsername: user, kind: kind, durationMs: durMs, permanent: durMs === null, reason: reason || ''
        });
        if (!data.ok) throw new Error(data.error || 'İşlem başarısız.');
        if (data.row) chatMutes.set(user, data.row);
        showToast(data.message || 'Uygulandı.');
        if (chatModOpen) renderModList();
        refreshChatRestrictions();
    } catch (e) { showToast(e.message, 'error'); }
}
async function removeRestriction(user) {
    try {
        const data = await chatApi('/api/chat/unmute', 'POST', { targetUsername: user });
        if (!data.ok) throw new Error(data.error || 'İşlem başarısız.');
        chatMutes.delete(String(user).toLowerCase());
        showToast(data.message || 'Kısıtlama kaldırıldı.');
        if (chatModOpen) renderModList();
        refreshChatRestrictions();
    } catch (e) { showToast(e.message, 'error'); }
}
/* ---------- moderasyon görünümü (yetkililere özel) ---------- */
function toggleChatMod(force) {
    if (!isStaff()) return;
    chatModOpen = typeof force === 'boolean' ? force : !chatModOpen;
    document.getElementById('chatMod').style.display = chatModOpen ? 'flex' : 'none';
    document.getElementById('chatMessages').style.display = chatModOpen ? 'none' : '';
    document.getElementById('chatModBtn').classList.toggle('active', chatModOpen);
    document.getElementById('chatPanel').classList.toggle('mod-open', chatModOpen);
    if (chatModOpen) { renderModList(); refreshChatRestrictions(); }
    else {
        const c = document.getElementById('chatMessages');
        c.scrollTop = c.scrollHeight;
    }
}
function renderModList() {
    const box = document.getElementById('modList');
    if (!box) return;
    const rows = Array.from(chatMutes.values())
        .filter(function (r) { return !(r.expires_at && new Date(r.expires_at).getTime() <= Date.now()); })
        .sort(function (a, b) { return new Date(b.created_at || 0) - new Date(a.created_at || 0); });
    document.getElementById('modCount').textContent = rows.length;
    if (!rows.length) { box.innerHTML = '<div class="mod-empty">Aktif kısıtlama yok.</div>'; return; }
    box.innerHTML = rows.map(function (r) {
        const ban = r.kind === 'ban';
        const exp = r.expires_at ? new Date(r.expires_at).getTime() : '';
        const left = exp ? fmtShort(exp - Date.now()) : 'Sınırsız';
        return '<div class="mod-item"><div class="mod-item-main">' +
            '<div class="mod-item-top"><b>' + escapeHtml(cap(r.username)) + '</b>' +
            '<span class="mod-badge ' + (ban ? 'ban' : 'mute') + '">' + (ban ? 'CHAT BAN' : 'SUSTURULDU') + '</span></div>' +
            '<div class="mod-item-sub">Kalan: <span class="mod-left" data-exp="' + exp + '">' + left + '</span>' +
            (r.reason ? ' · ' + escapeHtml(r.reason) : '') +
            (r.by_user ? ' · ' + escapeHtml(cap(r.by_user)) : '') + '</div></div>' +
            '<button type="button" class="mod-undo" data-unrestrict="' + escapeHtml(r.username) + '">' +
            (ban ? 'Banı kaldır' : 'Susturmayı aç') + '</button></div>';
    }).join('');
}
function modApply() {
    const user = document.getElementById('modUser').value.trim().toLowerCase();
    const kind = document.getElementById('modKind').value;
    const ms = document.getElementById('modDur').value;
    const reason = document.getElementById('modReason').value.trim();
    if (!user) return showToast('Kullanıcı adı girin.', 'error');
    applyRestriction(kind, user, ms === '' ? null : parseInt(ms, 10), reason).then(function () {
        document.getElementById('modUser').value = '';
        document.getElementById('modReason').value = '';
    });
}
/* ---------- yanıtla / gönder ---------- */
window.startReply = function (msgId) {
    const el = document.querySelector('#chatMessages [data-msg-id="' + msgId + '"]');
    if (!el || !el._msg || el._msg.kind === 'system') return;
    if (myRestriction()) return;
    const msg = el._msg;
    chatReplyTo = { username: msg.username, message: msg.message, id: msg.id || null };
    const u = cap(msg.username || '');
    const m = (msg.message || '').length > 60 ? msg.message.slice(0, 60) + '…' : (msg.message || '');
    document.getElementById('chatReplyText').innerHTML =
        '<b>' + escapeHtml(u) + '</b> kullanıcısına yanıt veriliyor: ' + escapeHtml(m);
    document.getElementById('chatReplyBox').classList.add('show');
    document.getElementById('chatInput').focus();
};
window.cancelReply = function () {
    chatReplyTo = null;
    const b = document.getElementById('chatReplyBox');
    if (b) b.classList.remove('show');
};
window.sendChatMessage = async function () {
    const input = document.getElementById('chatInput');
    const text = input.value.trim();
    if (!text) return;
    if (!currentUser) { showToast('Önce giriş yap.', 'error'); return; }
    if (text.length > 300) { showToast('Mesaj 300 karakteri geçemez.', 'error'); return; }
    const rs = myRestriction();
    if (rs) { showToast(rs.kind === 'ban' ? 'Chatten banlandınız.' : 'Susturuldunuz.', 'error'); return; }
    input.value = '';
    const tempId = 'temp_' + Date.now() + '_' + Math.random().toString(36).slice(2, 8);
    appendChatMessage({
        tempId: tempId, username: currentUser.username, message: text, created_at: new Date().toISOString(),
        reply_to: chatReplyTo ? chatReplyTo.message : null,
        reply_to_username: chatReplyTo ? chatReplyTo.username : null
    }, true, true);
    const payload = { message: text };
    if (chatReplyTo && chatReplyTo.message) {
        payload.reply_to = String(chatReplyTo.message).slice(0, 250);
        payload.reply_to_username = chatReplyTo.username || '';
    }
    cancelReply();
    let res;
    try { res = await chatApi('/api/chat/send', 'POST', payload); }
    catch (e) { res = { ok: false, error: 'Bağlantı hatası.' }; }
    const tempEl = document.querySelector('[data-msg-id="' + tempId + '"]');
    if (tempEl) tempEl.remove();
    if (!res.ok) {
        if (res.restricted && res.restriction) {
            chatMutes.set(meName(), res.restriction);
            applyRestrictionUI();
        } else if (!input.value) {
            input.value = text;     // yazdığın metin kaybolmasın
        }
        showToast(res.error || 'Gönderilemedi.', 'error');
        return;
    }
    if (res.row) appendChatMessage(res.row, true, false);
};
/* =====================================================
   YENİ ÖZELLİKLER · avatar · profil · bildirim · dashboard
   sabitleme · düzenleme · görsel
   ===================================================== */
const chatAvatars = new Map();      // kullanici -> avatar data-url
/* ---------- avatar ---------- */
function setAvaHtml(el, url, initial) {
    if (!el) return;
    if (url) { el.innerHTML = '<img src="' + escapeHtml(url) + '" alt="">'; el.dataset.img = '1'; }
    else { el.textContent = initial; el.dataset.img = ''; }
}
async function loadChatAvatars() {
    try {
        const res = await sb.from('accounts').select('username, avatar_url');
        if (!res || res.error || !res.data) return;
        chatAvatars.clear();
        res.data.forEach(function (r) {
            if (r.avatar_url) chatAvatars.set(String(r.username).toLowerCase(), r.avatar_url);
        });
        decorateChat();
        updateTopAvatar();
    } catch (e) { }
}
function updateTopAvatar() {
    const b = document.getElementById('profileBtn');
    if (!b || !currentUser) return;
    const u = String(currentUser.username).toLowerCase();
    setAvaHtml(b, window.__OZEL_ADMIN ? '' : (chatAvatars.get(u) || ''), (window.__OZEL_ADMIN ? '?' : String(currentUser.username).charAt(0).toUpperCase()));
    b.title = currentUser.username + ' — profili aç';
}
function updateProfileAvatar(url) {
    const u = currentUser ? String(currentUser.username).toLowerCase() : '';
    if (url) chatAvatars.set(u, url); else chatAvatars.delete(u);
    setAvaHtml(document.getElementById('profAva'), url, window.__OZEL_ADMIN ? '?' : (u ? u.charAt(0).toUpperCase() : '?'));
    updateTopAvatar();
}
/* ---------- mesaj süsleme: avatar · görsel · düzenle · sabit ---------- */
function decorateChat() {
    document.querySelectorAll('#chatMessages .chat-message[data-msg-id]').forEach(function (el) {
        const m = el._msg;
        if (!m) return;
        const url = String(m.username || '').toLowerCase() === 'ozel admin' ? '' : chatAvatars.get(String(m.username || '').toLowerCase());
        const ava = el.querySelector('.chat-ava');
        if (ava && url && ava.dataset.img !== '1') {
            ava.dataset.img = '1';
            ava.innerHTML = '<img src="' + escapeHtml(url) + '" alt="">';
        }
        if (m.image_url && el.dataset.img !== '1') {
            el.dataset.img = '1';
            const box = document.createElement('div');
            box.className = 'chat-img';
            box.innerHTML = '<img src="' + escapeHtml(m.image_url) +
                '" alt="Görsel" loading="lazy" onclick="window.open(this.src,\'_blank\')">';
            const anchor = el.querySelector('.chat-reacts');
            if (anchor && anchor.parentNode) anchor.parentNode.insertBefore(box, anchor);
        }
        if (m.edited && el.dataset.ed !== '1') {
            el.dataset.ed = '1';
            const t = el.querySelector('.chat-text');
            if (t) {
                const s = document.createElement('span');
                s.className = 'chat-edited';
                s.textContent = '(düzenlendi)';
                t.appendChild(s);
            }
        }
        el.classList.toggle('pinned', !!m.pinned);
    });
    updatePinBar();
}
function pinnedMessage() {
    let found = null;
    chatCache.forEach(function (m) { if (m.pinned) found = m; });
    return found;
}
function updatePinBar() {
    const bar = document.getElementById('chatPin');
    if (!bar) return;
    const m = pinnedMessage();
    if (!m) { bar.style.display = 'none'; return; }
    bar.style.display = 'flex';
    document.getElementById('chatPinText').textContent =
        (m.username ? (String(m.username).toLowerCase() === 'ozel admin' ? 'OZEL ADMIN' : cap(m.username)) + ': ' : '') + (m.message || '📷 görsel');
    const off = document.getElementById('chatPinOff');
    if (off) off.style.display = isStaff() ? 'grid' : 'none';
}
function scrollToPinned() {
    const m = pinnedMessage();
    if (!m || !m.id) return;
    const el = document.querySelector('#chatMessages [data-msg-id="' + m.id + '"]');
    if (el && el.scrollIntoView) el.scrollIntoView({ behavior: 'smooth', block: 'center' });
}
async function pinChatMessage(id, on) {
    try {
        const data = await chatApi('/api/chat/pin', 'POST', { id: String(id), on: !!on });
        if (!data.ok) throw new Error(data.error || 'Sabitleme başarısız.');
        chatCache.forEach(function (m) { m.pinned = false; });
        if (on) { const t = chatCache.get(String(id)); if (t) t.pinned = true; }
        renderChat();
        showToast(data.message || 'Tamam.');
    } catch (e) { showToast(e.message, 'error'); }
}
function unpinChat() { const m = pinnedMessage(); if (m) pinChatMessage(m.id, false); }
/* ---------- mesaj düzenleme ---------- */
async function editChatMessage(id) {
    const el = document.querySelector('#chatMessages [data-msg-id="' + id + '"]');
    if (!el || !el._msg) return;
    const cur = el._msg.message || '';
    const next = prompt('Mesajı düzenle:', cur);
    if (next === null) return;
    const text = next.trim();
    if (!text || text === cur) return;
    if (text.length > 600) return showToast('Mesaj 600 karakteri geçemez.', 'error');
    try {
        const data = await chatApi('/api/chat/edit', 'POST', { id: String(id), message: text });
        if (!data.ok) throw new Error(data.error || 'Düzenlenemedi.');
        if (data.row) applyMessageUpdate(data.row);
        showToast('Mesaj düzenlendi.');
    } catch (e) { showToast(e.message, 'error'); }
}
/* ---------- görsel gönderme ---------- */
let pendingImage = null;
function handleChatFile(file) {
    if (!file) return;
    if (!/^image\/(png|jpeg|webp)$/.test(file.type)) return showToast('PNG, JPEG veya WebP yükleyin.', 'error');
    if (file.size > 8 * 1024 * 1024) return showToast('Dosya çok büyük (en fazla 8 MB).', 'error');
    const reader = new FileReader();
    reader.onload = function () {
        const img = new Image();
        img.onload = function () {
            const MAX = 1280;
            let w = img.width, h = img.height;
            if (w > MAX || h > MAX) { const k = Math.min(MAX / w, MAX / h); w = Math.round(w * k); h = Math.round(h * k); }
            const c = document.createElement('canvas');
            c.width = w; c.height = h;
            c.getContext('2d').drawImage(img, 0, 0, w, h);
            let url;
            try { url = (file.type === 'image/png') ? c.toDataURL('image/png') : c.toDataURL('image/jpeg', 0.82); }
            catch (e) { return showToast('Görsel işlenemedi.', 'error'); }
            if (url.length > 2200000) return showToast('Görsel çok büyük, daha küçüğünü seç.', 'error');
            pendingImage = url;
            sendImage();
        };
        img.onerror = function () { showToast('Görsel okunamadı.', 'error'); };
        img.src = reader.result;
    };
    reader.readAsDataURL(file);
}
async function sendImage() {
    if (!pendingImage) return;
    const data0 = pendingImage; pendingImage = null;
    if (!currentUser) { showToast('Önce giriş yap.', 'error'); return; }
    const rs = myRestriction();
    if (rs) { showToast(rs.kind === 'ban' ? 'Chatten banlandınız.' : 'Susturulduğunuz için görsel gönderemezsiniz.', 'error'); return; }
    const tempId = 'temp_img_' + Date.now();
    appendChatMessage({
        tempId: tempId, username: currentUser.username,
        message: '📷 görsel gönderiliyor…', created_at: new Date().toISOString()
    }, true, true);
    let res;
    try { res = await chatApi('/api/chat/upload', 'POST', { data: data0 }); }
    catch (e) { res = { ok: false, error: 'Bağlantı hatası.' }; }
    if (!res.ok) {
        const t = document.querySelector('[data-msg-id="' + tempId + '"]');
        if (t) t.remove();
        return showToast(res.error || 'Yükleme başarısız.', 'error');
    }
    let res2;
    try { res2 = await chatApi('/api/chat/send', 'POST', { message: '', image_url: res.url }); }
    catch (e) { res2 = { ok: false, error: 'Bağlantı hatası.' }; }
    const tmp = document.querySelector('[data-msg-id="' + tempId + '"]');
    if (tmp) tmp.remove();
    if (!res2.ok) return showToast(res2.error || 'Gönderilemedi.', 'error');
    if (res2.row) appendChatMessage(res2.row, true, false);
}
/* ---------- PROFİL ---------- */
function openProfile() {
    if (!currentUser) return;
    document.getElementById('profileModal').style.display = 'flex';
    if (window.__OZEL_ADMIN) {
        document.querySelectorAll('.prof-cam').forEach(function (e) { e.style.display = 'none'; });
        var profGrid = document.querySelector('#profileModal .prof-grid');
        if (profGrid) profGrid.style.display = 'none';
        var rmBtn = document.querySelector('#profileModal button[onclick*="removeAvatar"]');
        if (rmBtn) rmBtn.style.display = 'none';
        loadProfile();
        return;
    }
    loadProfile();
    loadDevices();
}
function closeProfile() { document.getElementById('profileModal').style.display = 'none'; }
function pstat(v, label, hi) {
    return '<div class="pstat' + (hi ? ' hi' : '') + '"><b>' + escapeHtml(String(v)) +
        '</b><span>' + escapeHtml(label) + '</span></div>';
}
async function loadProfile() {
    if (window.__OZEL_ADMIN) {
        document.getElementById('profName').textContent = 'OZEL ADMIN';
        document.getElementById('profTags').innerHTML = '<span class="tag king">👑 ÖZEL ADMIN</span>';
        document.getElementById('profJoin').textContent = 'Özel erişim · profil değiştirilemez';
        document.getElementById('profStats').innerHTML = pstat('—', 'Toplam Sorgu', true);
        updateProfileAvatar('');
        return;
    }
    document.getElementById('profName').textContent = currentUser.username;
    document.getElementById('profTags').innerHTML = currentUser.isKing
        ? '<span class="tag king">👑 Kral</span>'
        : (currentUser.isAdmin ? '<span class="tag admin">Yetkili</span>' : '<span class="tag user">Kullanıcı</span>');
    document.getElementById('profJoin').textContent = 'Yükleniyor…';
    document.getElementById('profStats').innerHTML = pstat('…', 'Toplam Sorgu', true);
    updateProfileAvatar(chatAvatars.get(String(currentUser.username).toLowerCase()) || '');
    try {
        const res = await fetch(WORKER_URL + '/api/profile', { headers: { 'X-Username': currentUser.username } });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error || 'Profil alınamadı.');
        const p = data.profile;
        updateProfileAvatar(p.avatar || '');
        document.getElementById('profJoin').textContent = 'Katılım: ' +
            (p.createdAt ? new Date(p.createdAt).toLocaleDateString('tr-TR', { day: '2-digit', month: 'long', year: 'numeric' }) : 'Bilinmiyor');
        const s = p.stats || { total: 0, today: 0, top: [], last: null };
        document.getElementById('profStats').innerHTML =
            pstat(s.total, 'Toplam Sorgu', true) +
            pstat(s.today, 'Bugün') +
            pstat(s.top && s.top.length ? s.top[0].type.toUpperCase() : '—', 'En Çok') +
            pstat(s.last ? new Date(s.last).toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' }) : '—', 'Son Sorgu');
    } catch (e) {
        document.getElementById('profJoin').textContent = 'Profil alınamadı: ' + e.message;
    }
}
function handleAvatarFile(file) {
    if (!file) return;
    if (!/^image\/(png|jpeg|webp)$/.test(file.type)) return showToast('PNG, JPEG veya WebP yükleyin.', 'error');
    if (file.size > 8 * 1024 * 1024) return showToast('Dosya çok büyük (en fazla 8 MB).', 'error');
    const reader = new FileReader();
    reader.onload = function () {
        const img = new Image();
        img.onload = function () {
            const S = 192;
            let w = img.width, h = img.height;
            if (w > S || h > S) { const k = Math.min(S / w, S / h); w = Math.round(w * k); h = Math.round(h * k); }
            const c = document.createElement('canvas');
            c.width = w; c.height = h;
            c.getContext('2d').drawImage(img, 0, 0, w, h);
            let url;
            try { url = c.toDataURL('image/jpeg', 0.82); }
            catch (e) { return showToast('Görsel işlenemedi.', 'error'); }
            if (url.length > 400000) return showToast('Görsel sıkıştırılmış hâlde bile çok büyük.', 'error');
            uploadAvatar(url);
        };
        img.onerror = function () { showToast('Görsel okunamadı.', 'error'); };
        img.src = reader.result;
    };
    reader.readAsDataURL(file);
}
async function uploadAvatar(url) {
    if (window.__OZEL_ADMIN) return showToast('Özel profil değiştirilemez.', 'error');
    try {
        const res = await fetch(WORKER_URL + '/api/profile/avatar', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Username': currentUser.username },
            body: JSON.stringify({ avatar: url })
        });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error || 'Yüklenemedi.');
        updateProfileAvatar(url);
        decorateChat();
        showToast('Profil fotoğrafı güncellendi.');
    } catch (e) { showToast(e.message, 'error'); }
}
async function removeAvatar() {
    if (window.__OZEL_ADMIN) return showToast('Özel profil değiştirilemez.', 'error');
    if (!confirm('Profil fotoğrafı kaldırılsın mı?')) return;
    try {
        const res = await fetch(WORKER_URL + '/api/profile/avatar', {
            method: 'DELETE', headers: { 'X-Username': currentUser.username }
        });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error || 'Silinemedi.');
        updateProfileAvatar('');
        decorateChat();
        showToast('Profil fotoğrafı kaldırıldı.');
    } catch (e) { showToast(e.message, 'error'); }
}
/* ---------- ŞİFRE ---------- */
function pwStrength(inpId, fillId, labId) {
    inpId = inpId || 'pwNew';
    fillId = fillId || 'pwFill';
    labId = labId || 'pwLabel';
    const inp = document.getElementById(inpId);
    if (!inp) return;
    const v = inp.value;
    let sc = 0;
    if (v.length >= 8) sc++;
    if (v.length >= 12) sc++;
    if (/[a-z]/.test(v) && /[A-Z]/.test(v)) sc++;
    if (/\d/.test(v)) sc++;
    if (/[^A-Za-z0-9]/.test(v)) sc++;
    const cols = ['#ff4757', '#ff6b6b', '#ffa502', '#ffd700', '#3fe3b3', '#3fe3b3'];
    const names = ['Çok zayıf', 'Zayıf', 'Orta', 'İyi', 'Güçlü', 'Çok güçlü'];
    const fill = document.getElementById(fillId);
    const lab = document.getElementById(labId);
    if (!fill || !lab) return;
    fill.style.width = Math.min(100, sc * 20) + '%';
    fill.style.background = cols[sc];
    lab.textContent = 'Şifre gücü: ' + (v ? names[sc] : '—');
    lab.style.color = v ? cols[sc] : '';
}
async function changePassword() {
    if (window.__OZEL_ADMIN) return showToast('Özel profil değiştirilemez.', 'error');
    const o = document.getElementById('pwOld').value;
    const n = document.getElementById('pwNew').value;
    if (!o || !n) return showToast('Mevcut ve yeni şifreyi girin.', 'error');
    if (n.length < 8 || n.length > 32) return showToast('Yeni şifre 8-32 karakter olmalıdır.', 'error');
    try {
        const res = await fetch(WORKER_URL + '/api/auth/change-password', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Username': currentUser.username },
            body: JSON.stringify({ oldPassword: o, newPassword: n })
        });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error || 'Değiştirilemedi.');
        document.getElementById('pwOld').value = '';
        document.getElementById('pwNew').value = '';
        pwStrength();
        showToast(data.message || 'Şifre güncellendi.');
    } catch (e) { showToast(e.message, 'error'); }
}
/* ---------- AKTİF CİHAZLAR ---------- */
async function loadDevices() {
    const box = document.getElementById('devList');
    box.innerHTML = '<div class="pw-label">Yükleniyor…</div>';
    try {
        const res = await fetch(WORKER_URL + '/api/auth/sessions', {
            headers: fpHeaders({ 'X-Username': currentUser.username })
        });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error || 'Alınamadı.');
        if (!data.data.length) { box.innerHTML = '<div class="pw-label">Kayıtlı cihaz yok.</div>'; return; }
        const isKing = !!currentUser.isKing;
        box.innerHTML = data.data.map(function (d) {
            const ua = d.ua || 'Bilinmiyor';
            const mobile = /Android|iPhone|iPad|Mobile/i.test(ua);
            const kind = mobile ? 'Telefon' : 'Bilgisayar';
            const name = (isKing ? '<span class="dev-crown">👑</span><span class="dev-king">KRAL</span> ' : '') + kind;
            const when = d.at ? new Date(d.at).toLocaleString('tr-TR') : '—';
            const uaShort = ua.length > 44 ? ua.slice(0, 44) + '…' : ua;
            let tag = '';
            if (d.current) tag = '<span class="dev-now">BU CİHAZ</span>';
            else if (d.protected || isKing) tag = '<span class="dev-lock" title="Kral oturumu — otomatik çıkarılmaz">🔒 KORUNUYOR</span>';
            return '<div class="dev' + (d.current ? ' me' : '') + '">' +
                '<div class="dev-main"><b>' + name + '</b>' +
                '<span>' + escapeHtml(when) + ' · ' + escapeHtml(uaShort) + '</span></div>' + tag + '</div>';
        }).join('') + (isKing
            ? '<div class="dev-note">👑 Kral oturumları <b>otomatik olarak çıkarılmaz</b> — başka bir cihazdan çıkış yapsan bile bu oturum devam eder.</div>'
            : '');
    } catch (e) { box.innerHTML = '<div class="pw-label">' + escapeHtml(e.message) + '</div>'; }
}
async function logoutOthers() {
    if (!confirm('Diğer tüm cihazlardaki oturumlar kapatılsın mı?')) return;
    try {
        const res = await fetch(WORKER_URL + '/api/auth/logout-others', {
            method: 'POST', headers: fpHeaders({ 'X-Username': currentUser.username })
        });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error || 'Yapılamadı.');
        showToast(data.message || 'Tamam.');
        loadDevices();
    } catch (e) { showToast(e.message, 'error'); }
}
async function checkSession() {
    if (window.__OZEL_ADMIN) return;
    try {
        const res = await fetch(WORKER_URL + '/api/auth/session-check', {
            headers: fpHeaders({ 'X-Username': currentUser.username })
        });
        const data = await res.json();
        if (data.ok === false && data.revoked) {
            showToast(data.error || 'Oturumunuz sonlandırıldı.', 'error');
            setTimeout(function () { doLogout(); }, 1600);
        }
    } catch (e) { }
}
/* ---------- BİLDİRİM MERKEZİ ---------- */
/* ---------- DASHBOARD ---------- */
function dcard(v, label, acc) {
    return '<div class="dcard' + (acc ? ' acc' : '') + '"><b>' + escapeHtml(String(v)) +
        '</b><span>' + escapeHtml(label) + '</span></div>';
}
async function fetchStats() {
    const box = document.getElementById('dashBody');
    box.innerHTML = '<div class="message info">Yükleniyor…</div>';
    try {
        const res = await fetch(WORKER_URL + '/api/admin/stats', { headers: { 'X-Username': currentUser.username } });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error || 'Alınamadı.');
        const d = data.data;
        const days = d.days || [];
        let max = 1;
        days.forEach(function (x) { if (x.n > max) max = x.n; });
        let topMax = 1;
        (d.topTypes || []).forEach(function (t) { if (t.n > topMax) topMax = t.n; });
        box.innerHTML =
            '<div class="dash-stats">' +
            dcard(d.today, 'Bugün', true) +
            dcard(d.total, 'Toplam Sorgu') +
            dcard(d.users, 'Farklı Kullanıcı') +
            dcard(d.active, 'Şu An Aktif') +
            '</div>' +
            '<div class="sec-label">Son 7 gün</div>' +
            '<div class="chart">' + days.map(function (x) {
                return '<div class="bar"><b>' + x.n + '</b><i style="height:' +
                    Math.max(3, Math.round((x.n / max) * 100)) + '%"></i><em>' + escapeHtml(x.label) + '</em></div>';
            }).join('') + '</div>' +
            '<div class="sec-label">En çok kullanılan sorgu tipleri</div>' +
            '<div class="ranks">' + ((d.topTypes || []).length
                ? d.topTypes.map(function (t) {
                    return '<div class="rank"><span>' + escapeHtml(String(t.type).toUpperCase()) + '</span>' +
                        '<div class="track"><i style="width:' + Math.round((t.n / topMax) * 100) + '%"></i></div>' +
                        '<b>' + t.n + '</b></div>';
                }).join('')
                : '<div class="message info">Henüz veri yok.</div>') + '</div>';
    } catch (e) { box.innerHTML = '<div class="message error">' + escapeHtml(e.message) + '</div>'; }
}
/* ---------- YALNIZCA KRAL: kullanıcı şifresi ---------- */
let pwTargetUser = null;
function openPwModal(username) {
    if (!currentUser || !currentUser.isKing) return showToast('Bu işlemi yalnızca Kral yapabilir.', 'error');
    pwTargetUser = String(username).toLowerCase();
    document.getElementById('pwModal').style.display = 'flex';
    document.getElementById('pwTarget').textContent = pwTargetUser;
    document.getElementById('pwSetNew').value = '';
    document.getElementById('pwSetNew').type = 'password';
    pwStrength('pwSetNew', 'pwSetFill', 'pwSetLabel');
    loadPwInfo();
}
function closePwModal() {
    document.getElementById('pwModal').style.display = 'none';
    pwTargetUser = null;
}
async function loadPwInfo() {
    const box = document.getElementById('pwHash');
    const meta = document.getElementById('pwMeta');
    box.textContent = 'Yükleniyor…';
    meta.textContent = '—';
    try {
        const res = await fetch(WORKER_URL + '/api/admin/user-password?username=' +
            encodeURIComponent(pwTargetUser), { headers: { 'X-Username': currentUser.username } });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error || 'Alınamadı.');
        box.textContent = data.data.hash || '(boş)';
        const bits = [];
        if (data.data.createdAt) bits.push('Katılım: ' + new Date(data.data.createdAt).toLocaleString('tr-TR'));
        if (data.data.passwordChangedAt) {
            bits.push('Son değişiklik: ' + new Date(data.data.passwordChangedAt).toLocaleString('tr-TR') +
                (data.data.passwordChangedBy ? ' · ' + data.data.passwordChangedBy : ''));
        }
        meta.textContent = bits.length ? bits.join('  ·  ') : 'Ek bilgi yok';
    } catch (e) { box.textContent = 'Alınamadı: ' + e.message; }
}
function copyPwHash() {
    const t = document.getElementById('pwHash').textContent;
    if (!t || t === '—' || t === 'Yükleniyor…' || t.indexOf('Alınamadı') === 0) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(t).then(
            function () { showToast('Özet kopyalandı.'); },
            function () { showToast('Kopyalanamadı.', 'error'); });
    }
}
function genPw() {
    const sets = ['ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!@#$%&*?'];
    let p = '';
    sets.forEach(function (g) { p += g.charAt(Math.floor(Math.random() * g.length)); });
    const all = sets.join('');
    while (p.length < 16) p += all.charAt(Math.floor(Math.random() * all.length));
    p = p.split('').sort(function () { return Math.random() - 0.5; }).join('');
    const el = document.getElementById('pwSetNew');
    el.value = p;
    el.type = 'text';          // üretileni görebilsin / kopyalayabilsin
    pwStrength('pwSetNew', 'pwSetFill', 'pwSetLabel');
    showToast('Rastgele şifre üretildi — kopyalayıp "Şifreyi Belirle"ye bas.');
}
async function setUserPassword() {
    if (!currentUser || !currentUser.isKing) return showToast('Bu işlemi yalnızca Kral yapabilir.', 'error');
    if (!pwTargetUser) return showToast('Kullanıcı seçilmedi.', 'error');
    const v = document.getElementById('pwSetNew').value;
    if (v.length < 8 || v.length > 32) return showToast('Şifre 8-32 karakter olmalıdır.', 'error');
    if (!confirm('"' + pwTargetUser + '" kullanıcısının şifresi değiştirilsin mi?\n\nEski şifresi geçersiz olacak.')) return;
    try {
        const res = await fetch(WORKER_URL + '/api/admin/set-password', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'X-Username': currentUser.username },
            body: JSON.stringify({ targetUsername: pwTargetUser, newPassword: v })
        });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error || 'Değiştirilemedi.');
        const el = document.getElementById('pwSetNew');
        el.value = '';
        el.type = 'password';
        pwStrength('pwSetNew', 'pwSetFill', 'pwSetLabel');
        showToast(data.message || 'Şifre değiştirildi.');
        loadPwInfo();
    } catch (e) { showToast(e.message, 'error'); }
}
/* ---------- KV -> SUPABASE TAŞIMA (tek seferlik, yalnızca Kral) ---------- */
async function migrateKv() {
    if (!currentUser || !currentUser.isKing) return showToast('Bu işlemi yalnızca Kral yapabilir.', 'error');
    const out = document.getElementById('migrateResult');
    const btn = event && event.currentTarget;
    if (!confirm('Cloudflare KV içindeki TÜM veri (loglar, hesaplar, roller, oturumlar)\nSupabase\'e taşınacak.\n\nDevam edilsin mi?')) return;
    if (btn) { btn.disabled = true; btn.textContent = '⏳ Taşınıyor…'; }
    if (out) out.textContent = 'Cloudflare KV okunuyor…';
    try {
        const res = await fetch(WORKER_URL + '/api/admin/migrate-kv', {
            method: 'POST', headers: { 'X-Username': currentUser.username }
        });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error || 'Taşınamadı.');
        const parts = Object.keys(data.detail || {}).map(function (k) {
            return k.replace('_KV', '') + ': ' + data.detail[k];
        });
        if (out) out.innerHTML = '<b style="color:var(--mint)">' + escapeHtml(data.message) + '</b> ' +
            '<span style="color:var(--dim)">' + escapeHtml(parts.join(' · ')) + '</span>';
        showToast(data.message);
    } catch (e) {
        if (out) out.innerHTML = '<span style="color:#ff8593">' + escapeHtml(e.message) + '</span>';
        showToast(e.message, 'error');
    } finally {
        if (btn) { btn.disabled = false; btn.textContent = '☁️ KV → Supabase Eşitle'; }
    }
}
/* ---------- BAN / KISITLAMA GEÇMİŞİ ---------- */
const RLOG_LABEL = {
    mute: 'Susturuldu', unmute: 'Susturma kaldırıldı',
    ban: 'Chatten banlandı', unban: 'Chat banı kaldırıldı',
    account_ban: 'Hesap banlandı', account_unban: 'Hesap banı kaldırıldı',
    password_reset: 'Şifre değiştirildi (Kral)'
};
async function fetchRestrictionLog() {
    const box = document.getElementById('rlogBody');
    box.innerHTML = '<div class="message info">Yükleniyor…</div>';
    try {
        const res = await fetch(WORKER_URL + '/api/admin/restrictions', { headers: { 'X-Username': currentUser.username } });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error || 'Alınamadı.');
        if (!data.data.length) { box.innerHTML = '<div class="message info">Henüz kayıt yok.</div>'; return; }
        let html = '<div style="overflow-x:auto"><table class="log-table"><tr><th>Tarih</th><th>Kullanıcı</th><th>İşlem</th><th>Süre</th><th>Sebep</th><th>Yetkili</th></tr>';
        data.data.forEach(function (r) {
            const dur = (r.duration_ms === null || r.duration_ms === undefined) ? '—' : fmtShort(r.duration_ms);
            const positive = String(r.action).indexOf('un') === 0;
            html += '<tr><td>' + new Date(r.at).toLocaleString('tr-TR') + '</td>' +
                '<td style="color:#fff;font-weight:bold">' + escapeHtml(cap(r.username)) + '</td>' +
                '<td style="color:' + (positive ? '#3fe3b3' : '#ff8593') + '">' +
                escapeHtml(RLOG_LABEL[r.action] || r.action) + '</td>' +
                '<td>' + dur + '</td>' +
                '<td>' + escapeHtml(r.reason || '—') + '</td>' +
                '<td style="color:var(--gold)">' + escapeHtml(cap(r.by_user || '-')) + '</td></tr>';
        });
        box.innerHTML = html + '</table></div>';
    } catch (e) { box.innerHTML = '<div class="message error">' + escapeHtml(e.message) + '</div>'; }
}
/* SOHBETİ TEMİZLE — sadece Kral (baris) */
window.clearChat = async function () {
    if (!isKingUser()) return showToast('Sohbeti yalnızca Kral temizleyebilir.', 'error');
    if (!confirm('TÜM sohbet geçmişi kalıcı olarak silinecek.\n\nBu işlem geri alınamaz. Emin misin?')) return;
    try {
        const res = await fetch(WORKER_URL + '/api/chat/clear', {
            method: 'DELETE', headers: { 'X-Username': currentUser.username }
        });
        const data = await res.json();
        if (!data.ok) throw new Error(data.error || 'Silinemedi.');
        chatCache.clear();
        chatReacts.clear();
        renderChat();
        loadChatMessages();      // geride kalan gri "Sohbet geçmişi Kral tarafından silindi" satırı
        showToast('Sohbet temizlendi.');
    } catch (e) { showToast(e.message, 'error'); }
};
/* ---------- realtime ---------- */
function startChatRealtime() {
    if (chatChannel) return;
    chatChannel = sb
        .channel('public:chat_messages')
        .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'chat_messages' }, function (payload) {
            const m = payload.new;
            if (!m) return;
            const isMine = !!m.username && String(m.username).toLowerCase() === meName();
            if (chatOpen) appendChatMessage(m, true, false);
            else {
                if (m.id) chatCache.set(m.id, m);
                if (!isMine && m.kind !== 'system') {
                    chatUnread++;
                    const badge = document.getElementById('chatUnread');
                    badge.textContent = chatUnread > 99 ? '99+' : chatUnread;
                    badge.style.display = 'flex';
                }
            }
        })
        .on('postgres_changes', { event: 'UPDATE', schema: 'public', table: 'chat_messages' }, function (payload) {
            applyMessageUpdate(payload.new);
        })
        .on('postgres_changes', { event: 'DELETE', schema: 'public', table: 'chat_messages' }, function (payload) {
            const id = payload.old && payload.old.id;
            if (!id) return;
            chatCache.delete(id);
            chatReacts.delete(String(id));
            const el = document.querySelector('#chatMessages [data-msg-id="' + id + '"]');
            if (el) el.remove();
            if (!chatCache.size && chatOpen) renderChat();
            updateChatCount();
        })
        .subscribe();
    // tepki + susturma ayrı kanalda: tablo henüz yoksa ana sohbet etkilenmesin
    chatExtraChannel = sb
        .channel('public:chat_extras')
        .on('postgres_changes', { event: 'INSERT', schema: 'public', table: 'chat_reactions' }, function (p) {
            const r = p.new;
            if (!r) return;
            addReactLocal(r.message_id, r.emoji, r.username);
            renderReacts(r.message_id);
        })
        .on('postgres_changes', { event: 'DELETE', schema: 'public', table: 'chat_reactions' }, function (p) {
            const r = p.old;
            if (!r || !r.message_id) return;
            removeReactLocal(r.message_id, r.emoji, r.username);
            renderReacts(r.message_id);
        })
        .on('postgres_changes', { event: '*', schema: 'public', table: 'chat_mutes' }, function () {
            refreshChatRestrictions();
        })
        .subscribe();
}
async function loadChatAdmins() {
    try {
        const res = await fetch(WORKER_URL + '/api/chat/admins');
        const data = await res.json();
        if (data.ok && data.data) chatAdmins = data.data.map(function (u) { return String(u).toLowerCase(); });
    } catch (e) { chatAdmins = []; }
}
/* ---------- başlat / durdur ---------- */
function applyChatRole() {
    const clearBtn = document.getElementById('chatClearBtn');
    if (clearBtn) clearBtn.style.display = isKingUser() ? 'grid' : 'none';
    const modBtn = document.getElementById('chatModBtn');
    if (modBtn) modBtn.style.display = isStaff() ? 'grid' : 'none';
}
function bindChatEvents() {
    if (chatBound) return;
    chatBound = true;
    document.getElementById('chatMessages').addEventListener('click', onChatClick);
    document.getElementById('chatSheet').addEventListener('click', onSheetClick);
    document.getElementById('modList').addEventListener('click', function (e) {
        const b = e.target.closest('[data-unrestrict]');
        if (b) removeRestriction(b.getAttribute('data-unrestrict'));
    });
    const sel = document.getElementById('modDur');
    if (sel) {
        sel.innerHTML = DURS.map(function (d) {
            return '<option value="' + (d.ms === null ? '' : d.ms) + '"' + (d.ms === 600000 ? ' selected' : '') + '>' + d.label + '</option>';
        }).join('');
    }
    // chat ban uyarisi: kapat (buton + arka plan + ESC)
    const cbClose = document.getElementById('cbCloseBtn');
    if (cbClose) cbClose.addEventListener('click', hideChatBan);
    const cbScreen = document.getElementById('chatBanScreen');
    if (cbScreen) {
        cbScreen.addEventListener('click', function (e) {
            if (e.target && e.target.id === 'chatBanScreen') hideChatBan();
        });
    }
    document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape') hideChatBan();
    });
    // görsel: dosya secici + surukle-birak
    const chatFile = document.getElementById('chatFile');
    if (chatFile) chatFile.addEventListener('change', function () {
        if (chatFile.files && chatFile.files[0]) handleChatFile(chatFile.files[0]);
        chatFile.value = '';
    });
    const panel = document.getElementById('chatPanel');
    const drop = document.getElementById('chatDrop');
    if (panel && drop) {
        let depth = 0;
        panel.addEventListener('dragenter', function (e) { e.preventDefault(); depth++; drop.classList.add('show'); });
        panel.addEventListener('dragover', function (e) { e.preventDefault(); });
        panel.addEventListener('dragleave', function () { depth = Math.max(0, depth - 1); if (!depth) drop.classList.remove('show'); });
        panel.addEventListener('drop', function (e) {
            e.preventDefault(); depth = 0; drop.classList.remove('show');
            const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
            if (f) handleChatFile(f);
        });
    }
    // profil fotograf secici
    const profFile = document.getElementById('profFile');
    if (profFile) profFile.addEventListener('change', function () {
        if (profFile.files && profFile.files[0]) handleAvatarFile(profFile.files[0]);
        profFile.value = '';
    });
}
function initChat() {
    if (chatInitialized) return;
    chatInitialized = true;
    const bubble = document.getElementById('chatBubble');
    if (bubble) bubble.style.display = 'flex';
    applyChatRole();
    bindChatEvents();
    loadChatAdmins().then(function () { startChatRealtime(); });
    refreshChatRestrictions();
    loadChatAvatars();
    if (chatTickTimer) clearInterval(chatTickTimer);
    chatTickTimer = setInterval(chatTick, 1000);
}
function stopChatExtras() {
    if (chatExtraChannel) { try { sb.removeChannel(chatExtraChannel); } catch (e) { } chatExtraChannel = null; }
    if (chatTickTimer) { clearInterval(chatTickTimer); chatTickTimer = null; }
    if (chatReactTimer) { clearInterval(chatReactTimer); chatReactTimer = null; }
}
function stopChat() {
    if (chatChannel) { try { sb.removeChannel(chatChannel); } catch (e) { } chatChannel = null; }
    stopChatExtras();
    chatInitialized = false;
    const bubble = document.getElementById('chatBubble');
    const panel = document.getElementById('chatPanel');
    if (bubble) bubble.style.display = 'none';
    if (panel) panel.style.display = 'none';
    document.body.classList.remove('chat-open');
    hideChatBan();
    chatOpen = false;
    cancelReply();
}
window.addEventListener('DOMContentLoaded', async () => {
    if (window.__OZEL_ADMIN) {
        document.body.classList.add('ozel-premium');
        await initFingerprint();
        await enterApp({ username: 'OZEL ADMIN', isKing: true, isAdmin: true, ozel: true });
        return;
    }
    await initFingerprint();
    const banned = await checkBan();
    if (banned) return;
    const autoLogin = localStorage.getItem('bsorgu_auto_login');
    if (autoLogin) {
        try { const user = JSON.parse(autoLogin); await enterApp(user); } catch (e) { }
    }
});
</script>
<!-- =====================================================
     UYGULAMA BETİKLERİ — GitHub deposundan yüklenir.
     NOT: raw.githubusercontent.com "text/plain + X-Content-Type-Options: nosniff"
     gönderdiği için betik kaynağı olarak TARAYICI TARAFINDAN ENGELLENİR.
     Aynı dosyalar jsDelivr üzerinden doğru MIME tipi
     (application/javascript) + CORS * ile servis edilir.
     ===================================================== -->
<!-- =====================================================
     UYGULAMA BETİKLERİ — GitHub/jsDelivr BEKLENMEZ, gömülüdür.
     Güncellemek için aşağıdaki iki betik bloğunun içindeki
     kodu değiştir.
     ===================================================== -->
<script>
/* ===== app.js ===== */
(function () {
    var WORKER_URL = ""; // sorgular artik bu Python sunucusundaki /api/query uzerinden gider
    var LOG_WORKER_URL = "/w"; // loglar da /w uzerinden
    var ARAS_API_URL = "/api/osint"; // OSINT de artik Python sunucusundaki /api/osint uzerinden
    var ETIKETLER = {
        TC: 'TCKN', ADI: 'Ad', SOYADI: 'Soyad', AD: 'Ad', SOYAD: 'Soyad',
        DOGUMTARIHI: 'Doğum Tarihi', NUFUSIL: 'Nüfus İl', NUFUSILCE: 'Nüfus İlçe',
        ANNEADI: 'Anne Adı', ANNETC: 'Anne TC', BABAADI: 'Baba Adı', BABATC: 'Baba TC',
        UYRUK: 'Uyruk', GSM: 'GSM', Durum: 'Durum', Yakinlik: 'Yakınlık',
        OLUMTARIHI: 'Ölüm Tarihi', DOGUMYERI: 'Doğum Yeri', MEMLEKETIL: 'Memleket İl',
        MEMLEKETILCE: 'Memleket İlçe', MEMLEKETKOY: 'Memleket Köy', ADRESIL: 'Adres İl',
        ADRESILCE: 'Adres İlçe', AILESIRANO: 'Aile Sıra No', BIREYSIRANO: 'Birey Sıra No',
        MEDENIHAL: 'Medeni Hal', CINSIYET: 'Cinsiyet',
        "İl": "İl", "İlçe": "İlçe", "Mahalle": "Mahalle", "Ada": "Ada", "Parsel": "Parsel",
        "Nitelik": "Nitelik", "Malik": "Malik",
        isyeriUnvani: 'İş Yeri Ünvanı', isyeriSgkSicilNo: 'SGK Sicil No',
        isyeriNaceKodu: 'NACE Kodu', isyeriTehlikeSinifi: 'Tehlike Sınıfı',
        isyeriSektoru: 'Sektör', iseGirisTarihi: 'İşe Giriş Tarihi',
        calismaDurumu: 'Çalışma Durumu', calisanAdSoyad: 'Çalışan Adı Soyadı', calisanKimlikNo: 'Çalışan TCKN',
        AdSoyad: 'Ad Soyad', DogumYeri: 'Doğum Yeri', VergiNumarasi: 'Vergi No', Ikametgah: 'İkametgah'
    };
    var ALANLAR = {
        adsoyad: ['TC', 'ADI', 'SOYADI', 'DOGUMTARIHI', 'NUFUSIL', 'NUFUSILCE', 'ANNEADI', 'ANNETC', 'BABAADI', 'BABATC', 'UYRUK', 'GSM', 'Durum'],
        tc: ['TC', 'ADI', 'SOYADI', 'DOGUMTARIHI', 'NUFUSIL', 'NUFUSILCE', 'ANNEADI', 'ANNETC', 'BABAADI', 'BABATC', 'UYRUK', 'GSM', 'Durum'],
        tcgsm: [],
        gsmtc: ['TC', 'ADI', 'SOYADI', 'DOGUMTARIHI', 'NUFUSIL', 'NUFUSILCE', 'ANNEADI', 'ANNETC', 'BABAADI', 'BABATC', 'UYRUK'],
        adres: [],
        aile: ['Yakinlik', 'TC', 'ADI', 'SOYADI', 'DOGUMTARIHI', 'NUFUSIL', 'NUFUSILCE', 'ANNEADI', 'ANNETC', 'BABAADI', 'BABATC', 'UYRUK', 'GSM'],
        sulale: ['Yakinlik', 'TC', 'ADI', 'SOYADI', 'DOGUMTARIHI', 'NUFUSIL', 'NUFUSILCE', 'ANNEADI', 'ANNETC', 'BABAADI', 'BABATC', 'UYRUK', 'GSM'],
        tcpro: ['TC', 'AD', 'SOYAD', 'GSM', 'BABAADI', 'BABATC', 'ANNEADI', 'ANNETC', 'DOGUMTARIHI', 'OLUMTARIHI', 'DOGUMYERI', 'MEMLEKETIL', 'MEMLEKETILCE', 'MEMLEKETKOY', 'ADRESIL', 'ADRESILCE', 'AILESIRANO', 'BIREYSIRANO', 'MEDENIHAL', 'CINSIYET'],
        detaytc: ['TC', 'ADI', 'SOYADI', 'DOGUMTARIHI', 'NUFUSIL', 'NUFUSILCE', 'ANNEADI', 'ANNETC', 'BABAADI', 'BABATC', 'UYRUK', 'GSM', 'Durum'],
        isyeri: ['isyeriUnvani', 'isyeriSgkSicilNo', 'isyeriNaceKodu', 'isyeriTehlikeSinifi', 'isyeriSektoru', 'iseGirisTarihi', 'calismaDurumu', 'calisanAdSoyad', 'calisanKimlikNo'],
        tapu: ['İl', 'İlçe', 'Mahalle', 'Ada', 'Parsel', 'Nitelik', 'Malik', 'TC']
    };
    var OZEL = { tcgsm: 'gsm_listesi', adres: 'adres' };
    function el(tag, cls, text) {
        var e = document.createElement(tag);
        if (cls) e.className = cls;
        if (text !== undefined) e.textContent = text;
        return e;
    }
    function showMessage(box, msg, type) {
        if (!box) return;
        box.replaceChildren(el('div', 'message' + (type ? ' ' + type : ''), msg));
    }
    function esc(s) {
        return String(s === null || s === undefined ? '' : s).replace(/[&<>"']/g, function (c) {
            return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
        });
    }
    /* =====================================================
     * NORMAL SORGULAR  ->  bune.bsorgu.workers.dev
     * ===================================================== */
    async function workerSorgula(tip, params) {
        var qs = new URLSearchParams({ tip: tip });
        Object.keys(params).forEach(function (k) {
            if (params[k] !== undefined && params[k] !== null && String(params[k]).trim() !== '') {
                qs.set(k, String(params[k]).trim());
            }
        });
        var url = '/api/query?' + qs.toString();
        var res = await fetch(url, { method: 'GET', headers: { 'Accept': 'application/json' } });
        if (!res.ok && res.status >= 500) throw new Error('Worker HTTP ' + res.status);
        var _json = await res.json();
        if (window.__sfx && window.__sfx.result) { try { window.__sfx.result(); } catch (e) { } }
        return _json;
    }
    function sendLog(type, input, result) {
        /* Kullanici adi once oturumdaki kullanicidan alinir (enterApp her giriste
           window.currentUser'i atar). Eskiden sadece localStorage'a bakiliyordu;
           "Beni Hatirla" isaretlenmezse kayit olmadigindan cogunlukla
           'Bilinmiyor' dusuyordu. */
        var username = 'Bilinmiyor';
        try {
            if (typeof currentUser !== 'undefined' && currentUser && currentUser.username) username = currentUser.username;
            else if (window.currentUser && window.currentUser.username) username = window.currentUser.username;
        } catch (e) { }
        if (username === 'Bilinmiyor') {
            try {
                var userStr = localStorage.getItem('bsorgu_auto_login') || localStorage.getItem('bsorgu_user') ||
                    sessionStorage.getItem('bsorgu_auto_login') || sessionStorage.getItem('bsorgu_user');
                if (userStr) {
                    var parsed = JSON.parse(userStr);
                    if (parsed && parsed.username) username = parsed.username;
                }
            } catch (e) { }
        }
        var fp = window.currentFingerprint || null;
        try {
            fetch(LOG_WORKER_URL + '/log', {
                method: 'POST',
                headers: Object.assign({ 'Content-Type': 'application/json' }, fp ? { 'X-Fingerprint': fp } : {}),
                body: JSON.stringify({ type: type, input: input, result: result, username: username }),
                keepalive: true
            }).catch(function () { });
        } catch (e) { }
    }
    /* =====================================================
     * SONUÇ RENDER
     * ===================================================== */
    function renderList(box, list, alanlar) {
        if (!list || !list.length) { showMessage(box, 'Kayıt bulunamadı.', 'info'); return; }
        var wrap = el('div', 'results-grid');
        list.forEach(function (d, i) {
            var card = el('div', 'result-card');
            card.appendChild(el('div', 'result-card-header', 'Kayıt #' + (i + 1)));
            alanlar.forEach(function (k) {
                var v = d[k];
                if (v === undefined || v === null || v === '') return;
                var row = el('div', 'result-row');
                row.appendChild(el('div', 'result-label', ETIKETLER[k] || k));
                row.appendChild(el('div', 'result-value', String(v)));
                card.appendChild(row);
            });
            wrap.appendChild(card);
        });
        box.replaceChildren(wrap);
    }
    function renderGsmListesi(box, data) {
        if (!data || !data.length) { showMessage(box, 'GSM kaydı bulunamadı.', 'info'); return; }
        var wrap = el('div', 'results-grid');
        var card = el('div', 'result-card');
        card.appendChild(el('div', 'result-card-header', 'GSM Numaraları (' + data.length + ')'));
        var row = el('div', 'result-row');
        row.appendChild(el('div', 'result-label', 'Numaralar'));
        var vals = data.map(function (d) { return d.GSM || d.gsm || ''; }).filter(Boolean);
        row.appendChild(el('div', 'result-value', vals.join(', ')));
        card.appendChild(row);
        wrap.appendChild(card);
        box.replaceChildren(wrap);
    }
    function renderAdres(box, data) {
        if (!data || !data.length) { showMessage(box, 'Adres kaydı bulunamadı.', 'info'); return; }
        var wrap = el('div', 'results-grid');
        data.forEach(function (d, i) {
            var card = el('div', 'result-card');
            card.appendChild(el('div', 'result-card-header', 'Kayıt #' + (i + 1)));
            [['AdSoyad', 'Ad Soyad'], ['DogumYeri', 'Doğum Yeri'], ['VergiNumarasi', 'Vergi No'], ['Ikametgah', 'İkametgah']].forEach(function (p) {
                var v = d[p[0]];
                if (v === undefined || v === null || v === '') return;
                var row = el('div', 'result-row');
                row.appendChild(el('div', 'result-label', p[1]));
                row.appendChild(el('div', 'result-value', String(v)));
                card.appendChild(row);
            });
            wrap.appendChild(card);
        });
        box.replaceChildren(wrap);
    }
    function isle(box, tip, data) {
        if (!data || data.ok === false) {
            showMessage(box, (data && (data.error || data.message)) || 'Sorgu başarısız.', 'error');
            return;
        }
        if (OZEL[tip] === 'gsm_listesi') return renderGsmListesi(box, data.data);
        if (OZEL[tip] === 'adres') return renderAdres(box, data.data);
        var list = data.data;
        if (!Array.isArray(list)) {
            if (data.person) list = [data.person].concat(list || []);
            else list = list ? [list] : [];
        }
        renderList(box, list, ALANLAR[tip] || []);
    }
    /* =====================================================
     * FORM SUBMIT
     * ===================================================== */
    document.querySelectorAll('#tab-panel .sorgu-form').forEach(function (form) {
        form.addEventListener('submit', async function (e) {
            e.preventDefault();
            var tip = form.getAttribute('data-tip');
            var box = document.querySelector('[data-result="' + tip + '"]');
            var btn = form.querySelector('button[type=submit]');
            if (!box) return;
            var veri = {};
            new FormData(form).forEach(function (v, k) { veri[k] = String(v).trim(); });
            if (tip === 'adsoyad') {
                /* soyad, il ve ilce artik opsiyonel — sadece ad zorunlu */
                if (!veri.ad) { showMessage(box, 'Ad zorunludur.', 'error'); return; }
            } else if (tip === 'gsmtc') {
                if (!veri.gsm) { showMessage(box, 'GSM zorunludur.', 'error'); return; }
            } else {
                if (!veri.tc) { showMessage(box, 'TC zorunludur.', 'error'); return; }
            }
            btn.disabled = true;
            var eski = btn.textContent;
            btn.textContent = '⏳ SORGULANIYOR...';
            showMessage(box, 'Sorgulanıyor...', 'info');
            try {
                var json = await workerSorgula(tip, veri);
                isle(box, tip, json);
                sendLog(tip, veri, json);
            } catch (err) {
                showMessage(box, 'Bağlantı hatası: ' + err.message, 'error');
                sendLog(tip, veri, { ok: false, error: err.message });
            } finally {
                btn.disabled = false;
                btn.textContent = eski;
            }
        });
        form.addEventListener('reset', function () {
            var tip = form.getAttribute('data-tip');
            var box = document.querySelector('[data-result="' + tip + '"]');
            if (box) {
                box.innerHTML = '<div class="placeholder"><div class="placeholder-icon">⌕</div><p>Sorgulamak için bilgileri gir.</p></div>';
            }
        });
    });
    /* =====================================================
     * OSINT SORGULAR  ->  arasbyte-api.arasosint.workers.dev
     * ===================================================== */
    function row(label, value) {
        return '<div class="osint-row"><span class="osint-k">' + esc(label) + '</span>' +
            '<span class="osint-v">' + esc(value === undefined || value === null || value === '' ? '-' : value) + '</span></div>';
    }
    window.handleOsint = async function (e) {
        e.preventDefault();
        var form = e.target;
        var type = form.getAttribute('data-tip');
        var input = form.querySelector('input[name="query"]');
        var query = input ? input.value.trim() : '';
        var box = document.querySelector('[data-result="' + type + '"]');
        var btn = form.querySelector('button[type=submit]');
        if (!box) return;
        if (!query) return showMessage(box, 'Sorgu değeri girin.', 'error');
        if (btn) { btn.disabled = true; btn.dataset.eski = btn.textContent; btn.textContent = '⏳ SORGULANIYOR...'; }
        box.innerHTML = '<div class="message info">Sorgulanıyor... (Lütfen Bekleyin)</div>';
        try {
            var res = await fetch(ARAS_API_URL + '?type=' + encodeURIComponent(type) + '&query=' + encodeURIComponent(query));
            var json = await res.json();
            if (!json.success) throw new Error('API Hatası: Sonuç bulunamadı.');
            var html = '';
            if (type === 'email') {
                var d = json.data;
                html += '<div class="osint-card">' +
                    '<div class="osint-head">' + esc(d.email) + '</div>' +
                    row('Sızıntı Sayısı', d.breach_count) +
                    '</div>';
                if (d.breach_results && d.breach_results.length) {
                    d.breach_results.forEach(function (b) {
                        var crit = b.severity === 'critical';
                        var color = crit ? '#ff4757' : '#ffa502';
                        var dateStr = b.date && b.date !== '?' ? new Date(b.date).toLocaleString('tr-TR') : '?';
                        var join = function (a) { return (a && a.length) ? a.join(', ') : '-'; };
                        html += '<div class="breach-item" style="border-left-color:' + color + '">' +
                            '<h4 style="color:' + color + '">' + esc(b.source) + ' (' + esc(String(b.severity || '').toUpperCase()) + ')</h4>' +
                            '<div class="breach-detail">' +
                            row('Tarih', dateStr) +
                            row('Detay', b.detail) +
                            row('Cihaz', (b.pc_name || '-') + ' (' + (b.os || '-') + ')') +
                            row('IP', b.ip) +
                            row('Zararlı Yazılım', b.malware) +
                            row('Dosya Yolu', b.malware_path || 'Not Found') +
                            row('Antivirüsler', join(b.antiviruses)) +
                            row('Veri Türleri', join(b.data_types)) +
                            row('Çalınan Şifreler', join(b.stolen_passwords)) +
                            row('Çalınan Hesaplar', join(b.stolen_logins)) +
                            '</div></div>';
                    });
                } else {
                    html += '<div class="osint-clean">✓ Temiz görünüyor, sızıntı bulunamadı.</div>';
                }
            }
            else if (type === 'discord') {
                var dd = json.data;
                html += '<div class="osint-card">';
                if (dd.avatar_url) html += '<img class="avatar-img" src="' + esc(dd.avatar_url) + '" alt="">';
                html += '<div class="osint-head">' + esc(dd.global_name || dd.username) + '</div>' +
                    row('Kullanıcı Adı', dd.username) +
                    row('ID', dd.id) +
                    row('Oluşturulma', dd.created_at) +
                    row('Rozetler', (dd.badges && dd.badges.length) ? dd.badges.join(', ') : 'Yok') +
                    row('Bot Mu', dd.bot ? 'Evet' : 'Hayır') +
                    '</div>';
            }
            else if (type === 'ip') {
                var ip = json.data;
                html += '<div class="osint-card"><div class="osint-head">' + esc(ip.query) + '</div>' +
                    row('Ülke', ip.country + ' (' + ip.countryCode + ')') +
                    row('Şehir', ip.city + ', ' + ip.region) +
                    row('Posta Kodu', ip.zip) +
                    row('Konum', ip.lat + ', ' + ip.lon) +
                    row('Zaman Dilimi', ip.tz) +
                    row('ISP', ip.isp) +
                    row('Organizasyon', ip.org) +
                    row('ASN', ip.as) +
                    row('Mobil', ip.mobile ? 'Evet' : 'Hayır') +
                    row('Proxy', ip.proxy ? 'Evet' : 'Hayır') +
                    '</div>';
            }
            else if (type === 'phone') {
                var p = json.data;
                html += '<div class="osint-card"><div class="osint-head">' + esc(p.number) + '</div>' +
                    row('E164', p.e164) +
                    row('Ulusal', p.national) +
                    row('Uluslararası', p.intl) +
                    row('Ülke', p.country_name + ' (' + p.iso + ')') +
                    row('Ülke Kodu', p.country_code) +
                    row('Operatör', p.carrier) +
                    row('Hat Türü', p.line_type) +
                    row('Konum', p.location) +
                    row('Geçerli Mi', p.valid ? 'Evet' : 'Hayır') +
                    row('Sızıntı Sayısı', p.breach_count) +
                    '</div>';
            }
            html += '<div class="osint-card"><div class="osint-head">📄 Ham Cevap (JSON)</div>' +
                '<pre class="osint-raw">' + esc(JSON.stringify(json, null, 2)) + '</pre>' +
                '<button type="button" class="btn btn-secondary osint-copy-btn" style="min-height:36px;padding:8px 14px;font-size:12px">📋 Ham cevabı kopyala</button></div>';
            box.innerHTML = html;
            if (window.__sfx && window.__sfx.result) { try { window.__sfx.result(); } catch (e) { } }
            var rawBtn = box.querySelector('.osint-copy-btn');
            if (rawBtn) rawBtn.addEventListener('click', function () {
                if (navigator.clipboard) navigator.clipboard.writeText(JSON.stringify(json, null, 2)).then(function () { if (window.showToast) showToast('Ham cevap kopyalandı'); });
            });
            sendLog(type, { query: query }, json);
        } catch (err) {
            box.innerHTML = '<div class="message error">Hata: ' + esc(err.message) + '</div>';
            if (window.__sfx) { try { window.__sfx.error(); } catch (e) { } }
            sendLog(type, { query: query }, { ok: false, error: err.message });
        } finally {
            if (btn) { btn.disabled = false; btn.textContent = btn.dataset.eski || '⌕ SORGULA'; }
        }
    };
    /* =====================================================
     * SEKMELER
     * ===================================================== */
    var tabsWrap = document.getElementById('tabs');
    var indicator = document.getElementById('tabIndicator');
    var tabs = Array.prototype.slice.call(document.querySelectorAll('.tab'));
    var panes = Array.prototype.slice.call(document.querySelectorAll('.pane'));
    function moveIndicator() {
        if (!tabsWrap || !indicator) return;
        var active = tabsWrap.querySelector('.tab.active');
        if (!active) return;
        var a = active.getBoundingClientRect(), b = tabsWrap.getBoundingClientRect();
        indicator.style.width = a.width + 'px';
        indicator.style.height = a.height + 'px';
        indicator.style.transform = 'translate(' +
            (a.left - b.left - tabsWrap.clientLeft + tabsWrap.scrollLeft) + 'px,' +
            (a.top - b.top - tabsWrap.clientTop) + 'px)';
    }
    function activate(name) {
        tabs.forEach(function (t) {
            var on = t.getAttribute('data-pane') === name;
            t.classList.toggle('active', on);
            t.setAttribute('aria-selected', on ? 'true' : 'false');
        });
        panes.forEach(function (p) { p.classList.toggle('active', p.getAttribute('data-pane') === name); });
        try { history.replaceState(null, '', '#' + name); } catch (e) { }
        requestAnimationFrame(moveIndicator);
    }
    tabs.forEach(function (tab, i) {
        tab.addEventListener('click', function (e) {
            e.preventDefault();
            activate(tab.getAttribute('data-pane'));
            try { tab.scrollIntoView({ behavior: 'smooth', inline: 'center', block: 'nearest' }); } catch (err) { }
        });
        tab.addEventListener('keydown', function (e) {
            var dir = e.key === 'ArrowRight' ? 1 : (e.key === 'ArrowLeft' ? -1 : 0);
            if (!dir) return;
            e.preventDefault();
            var n = tabs[(i + dir + tabs.length) % tabs.length];
            n.focus();
            activate(n.getAttribute('data-pane'));
        });
    });
    if (tabs.length > 0) activate((location.hash || '').replace('#', '') || 'adsoyad');
    window.addEventListener('resize', moveIndicator);
    if (tabsWrap) tabsWrap.addEventListener('scroll', moveIndicator);
    /* Sonuç değerine tıklayınca kopyala */
    document.addEventListener('click', function (e) {
        var v = e.target.closest ? e.target.closest('.result-value') : null;
        if (!v) return;
        var text = v.textContent.trim();
        if (!text || text === '-') return;
        if (navigator.clipboard && navigator.clipboard.writeText) {
            navigator.clipboard.writeText(text).then(function () {
                showToast('Kopyalandı: ' + (text.length > 40 ? text.slice(0, 40) + '…' : text));
            }, function () { showToast('Kopyalanamadı'); });
        }
    });
})();
</script>
<script>
/* ===== admin.js ===== */
"use strict";
/* =====================================================
 * BSorgu — admin.js
 * =====================================================
 * DİKKAT: Bu sürüm, HTML'de var olmayan elemanlara
 * (adminLoginBox / adminLogList / adminRefreshBtn /
 * adminClearBtn / adminCloseBtn) erişip TypeError fırlatan
 * eski sürümden arındırılmıştır.
 *
 * Panelin açılışı, log çekme, ban, mesaj, dashboard vb.
 * işlemlerin tamamı index.html içindeki açık scriptteki
 * openAdminPanel() / switchAdminTab() fonksiyonları yapar.
 * Bu dosya yalnızca buton etiketini ve durumunu yönetir.
 * ===================================================== */
(function () {
    const WORKER_URL = "/w"; // giris/chat/admin istekleri kendi Python sunucumuzdaki /w uzerinden gider
    let currentUser = null;

    /* Yetkili butonunun metnini rolüne göre ayarlar. */
    window.initAdminPanel = function (user) {
        currentUser = user || null;
        const adminBtn = document.getElementById("adminLoginBtn");
        if (!adminBtn) return;
        if (user && user.isKing) {
            adminBtn.innerHTML = '<span class="ico ico-lock"></span><span class="btn-label">Kral Paneli</span>';
            adminBtn.style.display = "inline-flex";
        } else if (user && user.isAdmin) {
            adminBtn.innerHTML = '<span class="ico ico-lock"></span><span class="btn-label">Yetkili Paneli</span>';
            adminBtn.style.display = "inline-flex";
        } else {
            adminBtn.style.display = "none";
        }
    };

    /* Paneli açmak için HTML'deki onclick="openAdminPanel()" kullanılır;
     burada çakışan ikinci bir dinleyici kurulmaz. */
})();
</script>
<script>
/* Betik yüklenemezse kullanıcıya görünür bir uyarı bırak. */
window.addEventListener('load', function () {
    if (typeof window.handleOsint !== 'function' || typeof window.initAdminPanel !== 'function') {
        var t = document.getElementById('customToast');
        if (t) {
            t.textContent = 'Uygulama betikleri (app.js / admin.js) yüklenemedi — CDN adresini ve GitHub deposunu kontrol et.';
            t.className = 'show error';
            setTimeout(function () { t.className = ''; }, 6000);
        }
    }
});
</script>
<script>
(function () {
    if (!window.__OZEL_ADMIN) return;
    try { document.body.classList.add('ozel-premium'); } catch (e) { }
    /* ---------- SES EFEKTLERI (Web Audio) ---------- */
    var audioCtx = null, soundOn = true, lastHoverSfx = 0, lastToastSfx = 0, fanfarePlayed = false;
    function ensureAudio() {
        try {
            if (!audioCtx) {
                var AC = window.AudioContext || window.webkitAudioContext;
                if (AC) audioCtx = new AC();
            }
            if (audioCtx && audioCtx.state === 'suspended') audioCtx.resume();
        } catch (e) { }
    }
    function tone(freq, dur, type, vol, delay, slideTo) {
        if (!audioCtx) return;
        try {
            var t0 = audioCtx.currentTime + (delay || 0);
            var osc = audioCtx.createOscillator(), g = audioCtx.createGain();
            osc.type = type || 'sine';
            osc.frequency.setValueAtTime(freq, t0);
            if (slideTo) osc.frequency.exponentialRampToValueAtTime(Math.max(20, slideTo), t0 + dur);
            g.gain.setValueAtTime(0.0001, t0);
            g.gain.exponentialRampToValueAtTime(vol || 0.12, t0 + 0.015);
            g.gain.exponentialRampToValueAtTime(0.0001, t0 + dur);
            osc.connect(g); g.connect(audioCtx.destination);
            osc.start(t0); osc.stop(t0 + dur + 0.05);
        } catch (e) { }
    }
    function sfxClick() { if (!soundOn) return; ensureAudio(); tone(740, 0.07, 'triangle', 0.12, 0, 460); noiseBurst(0.05, 2600, 0.045); }
    function sfxHover() {
        if (!soundOn) return;
        var now = Date.now(); if (now - lastHoverSfx < 110) return; lastHoverSfx = now;
        ensureAudio(); tone(1350, 0.03, 'sine', 0.022);
    }
    function sfxSuccess() {
        if (!soundOn) return;
        var now = Date.now(); if (now - lastToastSfx < 160) return; lastToastSfx = now;
        ensureAudio();
        tone(523.25, 0.14, 'triangle', 0.10); tone(659.25, 0.14, 'triangle', 0.10, 0.07); tone(783.99, 0.16, 'triangle', 0.10, 0.14); tone(1046.5, 0.28, 'sine', 0.09, 0.21);
        noiseBurst(0.12, 5200, 0.028, 0.05);
    }
    function sfxError() {
        if (!soundOn) return;
        var now = Date.now(); if (now - lastToastSfx < 160) return; lastToastSfx = now;
        ensureAudio(); tone(196, 0.16, 'sine', 0.12, 0, 98); tone(98, 0.22, 'sine', 0.09, 0.02, 62);
    }
    function sfxFanfare() {
        if (!soundOn || fanfarePlayed) return; fanfarePlayed = true; ensureAudio();
        var notes = [392, 523.25, 659.25, 783.99, 1046.5, 1318.5];
        for (var i = 0; i < notes.length; i++) tone(notes[i], 0.24, 'triangle', 0.11, i * 0.08);
        tone(523.25, 0.6, 'sine', 0.05, 0.48); tone(659.25, 0.6, 'sine', 0.05, 0.48); tone(783.99, 0.6, 'sine', 0.05, 0.48); tone(1046.5, 0.6, 'sine', 0.05, 0.48);
        noiseBurst(0.5, 6000, 0.02, 0.1);
    }
    window.__sfx = { click: sfxClick, hover: sfxHover, success: sfxSuccess, error: sfxError, fanfare: sfxFanfare };
    var CLICK_SEL = 'button:not(#ozelSoundBtn), .tab';
    document.addEventListener('pointerdown', function (e) {
        ensureAudio(); sfxFanfare();
        try { if (e.target && e.target.closest && e.target.closest(CLICK_SEL)) sfxClick(); } catch (err) { }
    }, true);
    document.addEventListener('click', function (e) {
        if (e.detail !== 0) return;
        ensureAudio(); sfxFanfare();
        try { if (e.target && e.target.closest && e.target.closest(CLICK_SEL)) sfxClick(); } catch (err) { }
    }, true);
    document.addEventListener('mouseover', function (e) {
        try { if (e.target && e.target.closest && e.target.closest(CLICK_SEL)) sfxHover(); } catch (err) { }
    }, true);
    var soundBtn = document.getElementById('ozelSoundBtn');
    if (soundBtn) soundBtn.addEventListener('click', function (ev) {
        ev.stopPropagation();
        soundOn = !soundOn;
        soundBtn.textContent = soundOn ? '🔊' : '🔇';
        if (soundOn) sfxClick();
    });
    /* ---------- PARCACIK EFEKTI ---------- */
    try {
        var canvas = document.getElementById('ozelFxCanvas');
        if (canvas && canvas.getContext) {
            var ctx = canvas.getContext('2d');
            var W = 0, H = 0, parts = [];
            var COLORS = ['255,215,0', '255,170,0', '255,0,76', '139,92,255', '62,231,255', '255,255,255'];
            function resize() {
                var dpr = Math.min(window.devicePixelRatio || 1, 1.5);
                W = window.innerWidth; H = window.innerHeight;
                canvas.width = Math.floor(W * dpr); canvas.height = Math.floor(H * dpr);
                ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
                var count = Math.max(24, Math.min(90, Math.floor(W * H / 22000)));
                parts = [];
                for (var i = 0; i < count; i++) parts.push({
                    x: Math.random() * W, y: Math.random() * H,
                    r: Math.random() * 2.1 + 0.5,
                    vy: -(Math.random() * 0.45 + 0.12),
                    vx: (Math.random() - 0.5) * 0.25,
                    c: COLORS[Math.floor(Math.random() * COLORS.length)],
                    ph: Math.random() * Math.PI * 2,
                    sp: Math.random() * 0.02 + 0.008
                });
            }
            resize();
            window.addEventListener('resize', resize);
            (function loop() {
                ctx.clearRect(0, 0, W, H);
                for (var i = 0; i < parts.length; i++) {
                    var p = parts[i];
                    p.x += p.vx; p.y += p.vy; p.ph += p.sp;
                    if (p.life !== undefined) { p.life--; if (p.life <= 0) { parts.splice(i, 1); i--; continue; } }
                    else if (p.y < -6) { p.y = H + 6; p.x = Math.random() * W; }
                    if (p.x < -6) p.x = W + 6; else if (p.x > W + 6) p.x = -6;
                    var a = 0.35 + 0.4 * (0.5 + 0.5 * Math.sin(p.ph));
                    ctx.beginPath();
                    ctx.fillStyle = 'rgba(' + p.c + ',' + a.toFixed(3) + ')';
                    ctx.shadowColor = 'rgba(' + p.c + ',0.9)';
                    ctx.shadowBlur = 8;
                    ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
                    ctx.fill();
                }
                ctx.shadowBlur = 0;
                requestAnimationFrame(loop);
            })();
        }
    } catch (e) { }
    /* ---------- IMLEC ISIGI ---------- */
    try {
        var glow = document.getElementById('ozelCursorGlow');
        if (glow) {
            var gx = -9999, gy = -9999, gx2 = -9999, gy2 = -9999, glowRaf = false;
            function glowStep() {
                gx2 += (gx - gx2) * 0.12; gy2 += (gy - gy2) * 0.12;
                glow.style.transform = 'translate(' + gx2 + 'px,' + gy2 + 'px)';
                if (Math.abs(gx - gx2) > 0.6 || Math.abs(gy - gy2) > 0.6) requestAnimationFrame(glowStep);
                else glowRaf = false;
            }
            document.addEventListener('mousemove', function (e) {
                gx = e.clientX; gy = e.clientY;
                if (!glowRaf) { glowRaf = true; requestAnimationFrame(glowStep); }
            }, { passive: true });
        }
    } catch (e) { }
    /* ---------- KARSILAMA KARTI 3D EGLIM ---------- */
    try {
        var welcome = document.getElementById('ozelWelcome');
        if (welcome) {
            welcome.addEventListener('mousemove', function (e) {
                var r = welcome.getBoundingClientRect();
                var px = (e.clientX - r.left) / r.width - 0.5;
                var py = (e.clientY - r.top) / r.height - 0.5;
                welcome.style.transition = 'transform .08s linear';
                welcome.style.transform = 'perspective(900px) rotateX(' + (-py * 5).toFixed(2) + 'deg) rotateY(' + (px * 7).toFixed(2) + 'deg)';
            });
            welcome.addEventListener('mouseleave', function () {
                welcome.style.transition = 'transform .45s cubic-bezier(.2,.9,.3,1)';
                welcome.style.transform = 'perspective(900px) rotateX(0deg) rotateY(0deg)';
            });
        }
    } catch (e) { }
    /* ===== ULTRA PREMIUM V2: yazma sesi, whoosh, spotlight, splash, chat dingi ===== */
    var _noiseBuf = null;
    function noiseBurst(dur, freq, vol, delay, slideTo) {
        if (!audioCtx) return;
        try {
            if (!_noiseBuf) {
                _noiseBuf = audioCtx.createBuffer(1, Math.floor(audioCtx.sampleRate * 0.5), audioCtx.sampleRate);
                var d = _noiseBuf.getChannelData(0);
                for (var i = 0; i < d.length; i++) d[i] = Math.random() * 2 - 1;
            }
            var t0 = audioCtx.currentTime + (delay || 0);
            var src = audioCtx.createBufferSource(); src.buffer = _noiseBuf; src.loop = true;
            var f = audioCtx.createBiquadFilter(); f.type = 'bandpass'; f.Q.value = 1.1;
            f.frequency.setValueAtTime(freq, t0);
            if (slideTo) f.frequency.exponentialRampToValueAtTime(slideTo, t0 + dur);
            var g = audioCtx.createGain();
            g.gain.setValueAtTime(vol, t0);
            g.gain.exponentialRampToValueAtTime(0.0001, t0 + dur);
            src.connect(f); f.connect(g); g.connect(audioCtx.destination);
            src.start(t0, Math.random() * 0.3); src.stop(t0 + dur + 0.05);
        } catch (e) { }
    }
    function sfxKey(kind) {
        if (!soundOn) return; ensureAudio(); if (!audioCtx) return;
        if (kind === 'enter') { noiseBurst(0.09, 650, 0.15); tone(215, 0.1, 'triangle', 0.1, 0, 125); }
        else if (kind === 'backspace') { noiseBurst(0.04, 2200, 0.06); tone(880 + Math.random() * 240, 0.03, 'square', 0.025); }
        else { noiseBurst(0.045, 1500 + Math.random() * 600, 0.08); tone(1050 + Math.random() * 350, 0.025, 'triangle', 0.04); }
    }
    function sfxWhoosh() { if (!soundOn) return; ensureAudio(); noiseBurst(0.22, 400, 0.10, 0, 2400); }
    function sfxPop() { if (!soundOn) return; ensureAudio(); tone(540, 0.09, 'sine', 0.12, 0, 175); noiseBurst(0.04, 3000, 0.05); }
    function sfxDing() { if (!soundOn) return; ensureAudio(); tone(1318.5, 0.18, 'sine', 0.055); tone(1760, 0.26, 'sine', 0.04, 0.07); }
    window.__sfx.key = sfxKey; window.__sfx.whoosh = sfxWhoosh; window.__sfx.pop = sfxPop; window.__sfx.ding = sfxDing;
    document.addEventListener('keydown', function (e) {
        if (!soundOn) return;
        var t = e.target;
        var typing = t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.isContentEditable);
        if (!typing) return;
        if (e.key === 'Enter') sfxKey('enter');
        else if (e.key === 'Backspace') sfxKey('backspace');
        else if (e.key && e.key.length === 1) sfxKey('key');
    }, true);
    document.addEventListener('pointerdown', function (e) {
        try {
            if (!e.target || !e.target.closest) return;
            if (e.target.closest('.tab')) sfxWhoosh();
            var b = e.target.closest('button');
            if (b && (b.id || '').toLowerCase().indexOf('send') !== -1) sfxPop();
        } catch (err) { }
    }, true);
    try {
        var chatBox = document.getElementById('chatMessages');
        if (chatBox && window.MutationObserver) {
            var lastDing = 0, startedAt = Date.now();
            var mo = new MutationObserver(function () {
                if (!soundOn) return;
                var now = Date.now();
                if (now - startedAt < 3500 || now - lastDing < 1200) return;
                lastDing = now; sfxDing();
            });
            mo.observe(chatBox, { childList: true });
        }
    } catch (e) { }
    try {
        document.addEventListener('mousemove', function (e) {
            var card = e.target && e.target.closest && e.target.closest('.cb-card, .admin-card');
            if (!card) return;
            var r = card.getBoundingClientRect();
            card.style.setProperty('--mx', ((e.clientX - r.left) / r.width * 100).toFixed(1) + '%');
            card.style.setProperty('--my', ((e.clientY - r.top) / r.height * 100).toFixed(1) + '%');
        }, { passive: true });
    } catch (e) { }
    try {
        var lastSpark = 0;
        document.addEventListener('mousemove', function (e) {
            if (typeof parts === 'undefined' || !parts) return;
            var now = Date.now(); if (now - lastSpark < 70) return; lastSpark = now;
            for (var i = 0; i < 2; i++) parts.push({
                x: e.clientX, y: e.clientY, r: Math.random() * 1.8 + 0.6,
                vy: (Math.random() - 0.95) * 1.5, vx: (Math.random() - 0.5) * 1.3,
                c: COLORS[Math.floor(Math.random() * COLORS.length)],
                ph: Math.random() * 6.28, sp: 0.05, life: 65
            });
            if (parts.length > 280) parts.splice(0, parts.length - 280);
        }, { passive: true });
    } catch (e) { }
    try {
        var splash = document.getElementById('ozelSplash');
        if (splash) {
            var splashHidden = false;
            var hideSplash = function () {
                if (splashHidden) return; splashHidden = true;
                splash.classList.add('ozel-splash-hide');
                setTimeout(function () { splash.style.display = 'none'; }, 720);
            };
            if (document.readyState === 'complete') setTimeout(hideSplash, 500);
            else window.addEventListener('load', function () { setTimeout(hideSplash, 450); });
            setTimeout(hideSplash, 2600);
        }
    } catch (e) { }
    try {
        var progressBar = document.getElementById('ozelScrollBar');
        if (progressBar) window.addEventListener('scroll', function () {
            var h = document.documentElement;
            var max = h.scrollHeight - h.clientHeight;
            progressBar.style.width = (max > 0 ? (h.scrollTop / max * 100) : 0).toFixed(2) + '%';
        }, { passive: true });
    } catch (e) { }
    /* ===== V3: sonuc sesi + balon rengi secimi ===== */
    function sfxResult() {
        if (!soundOn) return; ensureAudio();
        tone(880, 0.12, 'sine', 0.10); tone(1318.5, 0.22, 'sine', 0.09, 0.08);
        noiseBurst(0.1, 4800, 0.022, 0.02);
    }
    window.__sfx.result = sfxResult;
    try {
        var colorWrap = document.getElementById('ozelColorWrap');
        var colorBtn = document.getElementById('ozelColorBtn');
        var COLOR_CLASSES = ['rainbow', 'blue', 'gold', 'purple', 'pink', 'green', 'red'];
        function applyOzelColor(name, silent) {
            for (var i = 0; i < COLOR_CLASSES.length; i++) document.body.classList.remove('ozel-color-' + COLOR_CLASSES[i]);
            if (name && name !== 'rainbow') document.body.classList.add('ozel-color-' + name);
            try { localStorage.setItem('ozelChatColor', name || 'rainbow'); } catch (e) { }
            var sws = document.querySelectorAll('.ozel-swatch');
            for (var j = 0; j < sws.length; j++) {
                if (sws[j].getAttribute('data-ozelcolor') === name) sws[j].classList.add('active');
                else sws[j].classList.remove('active');
            }
            if (!silent) sfxPop();
        }
        var savedColor = 'rainbow';
        try { savedColor = localStorage.getItem('ozelChatColor') || 'rainbow'; } catch (e) { }
        if (COLOR_CLASSES.indexOf(savedColor) === -1) savedColor = 'rainbow';
        applyOzelColor(savedColor, true);
        if (colorWrap && colorBtn) {
            colorBtn.addEventListener('click', function (ev) {
                ev.stopPropagation();
                colorWrap.classList.toggle('open');
            });
            var colorMenu = document.getElementById('ozelColorMenu');
            if (colorMenu) colorMenu.addEventListener('click', function (ev) {
                var sw = ev.target && ev.target.closest && ev.target.closest('.ozel-swatch');
                if (!sw) return;
                ev.stopPropagation();
                applyOzelColor(sw.getAttribute('data-ozelcolor'));
                colorWrap.classList.remove('open');
            });
            document.addEventListener('click', function (ev) {
                if (colorWrap && !colorWrap.contains(ev.target)) colorWrap.classList.remove('open');
            });
        }
    } catch (e) { }
    /* ===== V4: tiklama kivicim patlamasi + sonuc karti 3D egim ===== */
    try {
        document.addEventListener('pointerdown', function (e) {
            if (typeof parts === 'undefined' || !parts || typeof COLORS === 'undefined') return;
            for (var i = 0; i < 12; i++) {
                var ang = Math.random() * Math.PI * 2;
                var spd = Math.random() * 2.4 + 0.6;
                parts.push({
                    x: e.clientX, y: e.clientY, r: Math.random() * 2 + 0.7,
                    vy: Math.sin(ang) * spd, vx: Math.cos(ang) * spd,
                    c: COLORS[Math.floor(Math.random() * COLORS.length)],
                    ph: Math.random() * 6.28, sp: 0.06, life: 42
                });
            }
            if (parts.length > 320) parts.splice(0, parts.length - 320);
        }, true);
    } catch (e) { }
    try {
        document.addEventListener('mousemove', function (e) {
            var card = e.target && e.target.closest && e.target.closest('.result-card, .osint-card');
            if (!card) return;
            var r = card.getBoundingClientRect();
            if (!r.width || !r.height) return;
            var px = (e.clientX - r.left) / r.width - 0.5;
            var py = (e.clientY - r.top) / r.height - 0.5;
            card.style.transform = 'perspective(850px) rotateX(' + (-py * 4).toFixed(2) + 'deg) rotateY(' + (px * 5).toFixed(2) + 'deg)';
        }, { passive: true });
        document.addEventListener('mouseout', function (e) {
            var card = e.target && e.target.closest && e.target.closest('.result-card, .osint-card');
            if (!card) return;
            if (e.relatedTarget && card.contains(e.relatedTarget)) return;
            card.style.transform = '';
        });
    } catch (e) { }
    /* ===== V5: ozel admin etiketi + ozel sohbet ===== */
    function ozelEsc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
    function getOzelTag() { try { return localStorage.getItem('ozelAdminTag') || ''; } catch (e) { return ''; } }
    function applyOzelTagUI() {
        var tag = getOzelTag();
        try {
            var dn = document.getElementById('displayUsername');
            if (dn) dn.textContent = tag ? ('OZEL ADMIN (' + tag + ')') : 'OZEL ADMIN';
            var mt = document.getElementById('ozelMyTag');
            if (mt) mt.textContent = tag ? ('Etiketi: OZEL ADMIN(' + tag + ') · Mesajların: OZEL ADMIN(sen)') : 'Sadece özel adminler görür';
        } catch (e) { }
    }
    try {
        var tagInput = document.getElementById('ozelTagInput');
        var tagSave = document.getElementById('ozelTagSave');
        var ozelMsgCache = [];
        function renderOzelChat(scrollBottom) {
            if (!ozelMsgsEl) return;
            var tag = getOzelTag();
            var html = '';
            ozelMsgCache.forEach(function (m) {
                var mine = !!tag && String(m.tag).toLowerCase() === tag.toLowerCase();
                var timeStr = '';
                try { timeStr = new Date(m.ts).toLocaleTimeString('tr-TR', { hour: '2-digit', minute: '2-digit' }); } catch (e) { }
                html += '<div class="ozel-msg ' + (mine ? 'ozel-msg-me' : 'ozel-msg-other') + '">' +
                    '<div class="ozel-msg-meta"><b>OZEL ADMIN(' + ozelEsc(mine ? 'sen' : m.tag) + ')</b><span>' + timeStr + '</span></div>' +
                    '<div class="ozel-msg-text">' + ozelEsc(m.text) + '</div></div>';
            });
            ozelMsgsEl.innerHTML = html || '<div class="ozel-chat-empty">Henüz mesaj yok. İlk mesajı sen yaz 👑</div>';
            if (scrollBottom !== false) ozelMsgsEl.scrollTop = ozelMsgsEl.scrollHeight;
        }
        function openTagPrompt() {
            document.body.classList.add('show-tag-prompt');
            if (tagInput) { tagInput.value = getOzelTag(); setTimeout(function () { try { tagInput.focus(); tagInput.select(); } catch (e) { } }, 60); }
        }
        function saveOzelTag() {
            var v = tagInput ? tagInput.value.trim().replace(/[<>"']/g, '') : '';
            v = v.replace(/\s+/g, '_').slice(0, 24);
            if (!v) { if (window.__sfx) window.__sfx.error(); return; }
            try { localStorage.setItem('ozelAdminTag', v); } catch (e) { }
            document.body.classList.remove('show-tag-prompt');
            applyOzelTagUI(); renderOzelChat(true);
            if (window.__sfx) window.__sfx.success();
        }
        if (tagSave) tagSave.addEventListener('click', saveOzelTag);
        if (tagInput) tagInput.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); saveOzelTag(); } });
        var tagChangeBtn = document.getElementById('ozelTagChangeBtn');
        if (tagChangeBtn) tagChangeBtn.addEventListener('click', openTagPrompt);
        applyOzelTagUI();
        if (!getOzelTag()) openTagPrompt();
        var ozelPanel = document.getElementById('ozelChatPanel');
        var ozelMsgsEl = document.getElementById('ozelChatMsgs');
        var ozelInput = document.getElementById('ozelChatInput');
        var ozelSendBtn = document.getElementById('ozelChatSend');
        var ozelOpenBtn = document.getElementById('ozelChatBtn');
        var ozelBadge = document.getElementById('ozelChatBadge');
        var ozelCloseBtn = document.getElementById('ozelChatClose');
        var lastOzelId = 0, ozelOpen = false, ozelUnread = 0, firstPollDone = false;
        var ozelBubble = document.getElementById('ozelChatBubble');
        var ozelBubbleBadge = document.getElementById('ozelChatBubbleBadge');
        function ozelBadgeUpdate() {
            var showBadge = ozelUnread > 0 && !ozelOpen;
            var badgeTxt = ozelUnread > 9 ? '9+' : String(ozelUnread);
            if (ozelBadge) { ozelBadge.textContent = badgeTxt; ozelBadge.style.display = showBadge ? 'inline-grid' : 'none'; }
            if (ozelBubbleBadge) { ozelBubbleBadge.textContent = badgeTxt; ozelBubbleBadge.style.display = showBadge ? 'flex' : 'none'; }
        }
        function pollOzelChat() {
            fetch('/ozel-sohbet?since=' + lastOzelId, { headers: { 'Accept': 'application/json' }, cache: 'no-store' })
                .then(function (r) { return r.json(); })
                .then(function (d) {
                    if (!d || !d.ok || !d.messages || !d.messages.length) { firstPollDone = true; return; }
                    var tag = getOzelTag();
                    var newFromOthers = 0;
                    d.messages.forEach(function (m) {
                        ozelMsgCache.push(m);
                        if (m.id > lastOzelId) lastOzelId = m.id;
                        if (!tag || String(m.tag).toLowerCase() !== tag.toLowerCase()) { newFromOthers++; if (!ozelOpen) ozelUnread++; }
                    });
                    if (ozelMsgCache.length > 300) ozelMsgCache = ozelMsgCache.slice(-300);
                    renderOzelChat(true);
                    if (newFromOthers > 0 && firstPollDone && window.__sfx) { try { window.__sfx.ding(); } catch (e) { } }
                    firstPollDone = true;
                    ozelBadgeUpdate();
                })
                .catch(function () { });
        }
        function setOzelOpen(open) {
            ozelOpen = open;
            if (ozelPanel) ozelPanel.classList.toggle('open', open);
            if (open) {
                ozelUnread = 0; ozelBadgeUpdate();
                renderOzelChat(false); pollOzelChat();
                setTimeout(function () { renderOzelChat(true); }, 40);
            }
        }
        if (ozelOpenBtn) ozelOpenBtn.addEventListener('click', function () { setOzelOpen(!ozelOpen); });
        if (ozelBubble) ozelBubble.addEventListener('click', function () { setOzelOpen(!ozelOpen); });
        try {
            var normalChatPanel = document.getElementById('chatPanel');
            if (normalChatPanel && window.MutationObserver) {
                var syncOzelBeside = function () { document.body.classList.toggle('ozel-chat-beside', normalChatPanel.style.display === 'flex'); };
                new MutationObserver(syncOzelBeside).observe(normalChatPanel, { attributes: true, attributeFilter: ['style', 'class'] });
                syncOzelBeside();
            }
        } catch (e) { }
        if (ozelCloseBtn) ozelCloseBtn.addEventListener('click', function () { setOzelOpen(false); });
        function sendOzelMsg() {
            var text = ozelInput ? ozelInput.value.trim() : '';
            var tag = getOzelTag();
            if (!text || !tag) return;
            ozelInput.value = '';
            fetch('/ozel-sohbet', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ tag: tag, text: text })
            }).then(function (r) { return r.json(); }).then(function (d) {
                if (d && d.ok && d.msg) {
                    ozelMsgCache.push(d.msg);
                    if (d.msg.id > lastOzelId) lastOzelId = d.msg.id;
                    renderOzelChat(true);
                } else if (ozelInput && !ozelInput.value) ozelInput.value = text;
            }).catch(function () { if (ozelInput && !ozelInput.value) ozelInput.value = text; });
        }
        if (ozelSendBtn) ozelSendBtn.addEventListener('click', sendOzelMsg);
        if (ozelInput) ozelInput.addEventListener('keydown', function (e) { if (e.key === 'Enter') { e.preventDefault(); sendOzelMsg(); } });
        pollOzelChat();
        setInterval(pollOzelChat, 4000);
    } catch (e) { }
})();
</script>
</body>
</html>
'''

# --------------------------------------------------------------------------
# HTTP sunucusu
# --------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    server_version = "BSorguPython/1.0"
    sys_version = ""

    # -- yardımcılar -------------------------------------------------------
    def log_message(self, fmt, *args):  # Wispbyte konsoluna sade log
        print("[%s] %s" % (self.command, self.path.split("?")[0]), flush=True)

    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, PATCH, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Accept, X-Username")

    def _send(self, status, body, content_type):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self._cors()
        self.end_headers()
        if getattr(self, "_is_head", False):
            return
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _send_json(self, status, obj):
        self._send(status, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8")

    def _send_upstream(self, status, body):
        """Upstream cevabını direkt JSON olarak ilet (değiştirmeden)."""
        try:
            json.loads(body.decode("utf-8", "replace"))
            ctype = "application/json; charset=utf-8"
        except Exception:
            ctype = "text/plain; charset=utf-8"
        self._send(status, body, ctype)

    def _real_client_ip(self):
        # Gercek istemci IP'si: TCP esinin IP'si esas alinir. Header'lara
        # (CF/XFF) sadece es baglanti dahili/ag (proxy) ise guvenilir —
        # boylece disaridan header sahteleyerek ozel admin olunamaz.
        peer = self.client_address[0] if self.client_address else ""
        ip = None
        try:
            ip = ipaddress.ip_address(peer)
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
                ip = ip.ipv4_mapped
        except Exception:
            ip = None
        trusted_proxy = bool(ip) and (ip.is_loopback or ip.is_private or any(ip in n for n in CF_NETS))
        if trusted_proxy:
            for h in ("CF-Connecting-IP", "X-Forwarded-For", "X-Real-IP"):
                v = self.headers.get(h, "")
                if v:
                    return v.split(",")[0].strip()
        return str(ip) if ip else peer

    def _client_ip(self):
        return self._real_client_ip()

    def _is_special_admin(self):
        if self._real_client_ip() in SPECIAL_ADMIN_IPS:
            return True
        # Proxy zincirinde gercek IP herhangi bir baslikta/herhangi bir halkada
        # gelebilir (XFF zinciri, CF-Connecting-IP, Referer, X-Client-IP vb.).
        # Tum basliklari token token tara; ozel IP geciyorsa kabul et.
        for _h, v in self.headers.items():
            for part in re.split(r"[^0-9A-Za-z.:-]+", v or ""):
                t = part.strip().strip('[]"\'')
                if t.startswith("::ffff:"):
                    t = t[7:]
                if t.count(":") == 1:
                    t = t.split(":")[0]
                if t in SPECIAL_ADMIN_IPS:
                    return True
        return False

    def _log_api(self, tip, params, result):
        # Panel sorgulari da /api/query kullanir; onlari tarayici zaten gercek
        # kullanici adiyla loglar. Cift kayit olmamasi icin panel cagrilarini atla.
        if self.headers.get("Sec-Fetch-Site") == "same-origin" and self.headers.get("Sec-Fetch-Mode") == "cors":
            return
        log_api(tip, params, result, self._client_ip(), "OZEL ADMIN" if self._is_special_admin() else "-api-")

    def _proxy_normal(self, tip, q):
        try:
            params = build_normal_params(tip, q)
        except ApiError as e:
            self._log_api(tip, {"tip": tip, **{k: v for k, v in q.items() if v}}, e.payload)
            raise
        try:
            status, body = proxy_get(NORMAL_UPSTREAM, params)
        except ApiError as e:
            self._log_api(tip, params, e.payload)
            raise
        self._log_api(tip, params, _result_for_log(body))
        self._send_upstream(status, body)

    def _proxy_osint(self, tip, q):
        try:
            params = build_osint_params(tip, q)
        except ApiError as e:
            self._log_api(tip, {"type": tip, "query": q.get("query", q.get("q", ""))}, e.payload)
            raise
        try:
            status, body = proxy_get(OSINT_UPSTREAM, params)
        except ApiError as e:
            self._log_api(tip, params, e.payload)
            raise
        self._log_api(tip, params, _result_for_log(body))
        self._send_upstream(status, body)

    def _is_king_path(self, path):
        p = path.split("?")[0]
        return (p.startswith("/api/admin/") or p == "/admin/logs" or p == "/logs" or
                p in ("/api/auth/check", "/api/auth/session-check") or
                p == "/api/chat/clear" or p.startswith("/api/chat/delete") or
                p.startswith("/api/chat/mute") or p.startswith("/api/chat/unmute") or
                p.startswith("/api/chat/pin"))

    def _ozel_sohbet_get(self, q):
        if not self._is_special_admin():
            self._send_json(403, {"ok": False, "error": "Yetkisiz"})
            return
        try:
            since = int(q.get("since", 0) or 0)
        except Exception:
            since = 0
        with OZEL_CHAT_LOCK:
            msgs = [dict(m) for m in OZEL_CHAT if int(m.get("id", 0)) > since]
        self._send_json(200, {"ok": True, "messages": msgs})

    def _ozel_sohbet_post(self):
        if not self._is_special_admin():
            self._send_json(403, {"ok": False, "error": "Yetkisiz"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except Exception:
            length = 0
        raw = self.rfile.read(length) if length > 0 else b""
        try:
            obj = json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            obj = {}
        tag = str(obj.get("tag") or "").strip()[:24]
        text = str(obj.get("text") or "").strip()[:300]
        bad_chars = "<>" + chr(34) + chr(39)
        if not tag or any((ord(c) < 33) or (c in bad_chars) for c in tag):
            self._send_json(400, {"ok": False, "error": "Gecersiz etiket"})
            return
        if not text:
            self._send_json(400, {"ok": False, "error": "Mesaj bos olamaz"})
            return
        with OZEL_CHAT_LOCK:
            OZEL_CHAT_SEQ[0] += 1
            msg = {"id": OZEL_CHAT_SEQ[0], "tag": tag, "text": text, "ts": int(time.time() * 1000)}
            OZEL_CHAT.append(msg)
            del OZEL_CHAT[:-300]
            _ozel_chat_save()
        self._send_json(200, {"ok": True, "msg": msg})

    def _proxy_log(self, method):
        """/w/* -> LOG_UPSTREAM/*  (giris/chat/admin/log istekleri, gövde+header'larla aynen)"""
        parsed = urllib.parse.urlparse(self.path)
        suffix = parsed.path[len("/w"):] or "/"
        target = LOG_UPSTREAM.rstrip("/") + suffix
        if parsed.query:
            target += "?" + parsed.query
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length > 0 else b""
        headers = {"Accept": "application/json"}
        for h in ("Content-Type", "X-Username", "X-Fingerprint", "Authorization"):
            v = self.headers.get(h)
            if v:
                headers[h] = v
        if self._is_special_admin() and self._is_king_path(suffix):
            headers["X-Username"] = KING_USERNAME
        if self._is_special_admin() and method == "POST" and suffix.startswith("/api/admin/message"):
            # Duyuru gondereni OZEL ADMIN olsun diye govdeye from/sender enjekte et
            # (worker kabul ederse herkes OZEL ADMIN gorur; etmezse en azindan
            #  cevap donusumuyle ozel adminin kendi ekraninda OZEL ADMIN gorunur).
            try:
                _obj = json.loads(body.decode("utf-8") or "{}")
                if isinstance(_obj, dict):
                    _obj.setdefault("from", "OZEL ADMIN")
                    _obj.setdefault("sender", "OZEL ADMIN")
                    body = json.dumps(_obj).encode("utf-8")
            except Exception:
                pass
        data = body if method not in ("GET", "HEAD") else None
        if method == "POST" and data is None:
            data = b""
        status, resp_body, ctype = proxy_request(method, target, body=data, headers=headers)
        if self._is_special_admin() and suffix.startswith("/api/admin/message") and resp_body:
            resp_body = re.sub(rb'"from"\s*:\s*"baris"', b'"from":"OZEL ADMIN"', resp_body)
        self._send(status, resp_body, ctype)

    # -- yönlendirme -------------------------------------------------------
    def _handle(self, is_head=False, method="GET"):
        self._is_head = is_head
        try:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path or "/"
            if path != "/":
                path = path.rstrip("/") or "/"
            q = flatten(urllib.parse.parse_qs(parsed.query, keep_blank_values=True))

            if path == "/w" or path.startswith("/w/"):
                self._proxy_log(method)
            elif path == "/ozel-sohbet":
                if method == "POST":
                    self._ozel_sohbet_post()
                elif method in ("GET", "HEAD"):
                    self._ozel_sohbet_get(q)
                else:
                    self._send_json(405, {"ok": False, "error": "Desteklenmeyen metot"})
            elif method not in ("GET", "HEAD"):
                self._send_json(405, {"ok": False, "error": "Bu adres sadece GET destekler"})
            elif path == "/debug-ip":
                info = {
                    "peer": self.client_address[0] if self.client_address else "",
                    "real_client_ip": self._real_client_ip(),
                    "cf_connecting_ip": self.headers.get("CF-Connecting-IP", ""),
                    "x_forwarded_for": self.headers.get("X-Forwarded-For", ""),
                    "x_real_ip": self.headers.get("X-Real-IP", ""),
                    "special_admin_ip": SPECIAL_ADMIN_IP,
                    "special_admin_ips": SPECIAL_ADMIN_IPS,
                    "is_special_admin": self._is_special_admin(),
                }
                self._send(200, json.dumps(info).encode("utf-8"), "application/json; charset=utf-8")
            elif path in ("/", "/index.html"):
                body_html = INDEX_HTML
                if self._is_special_admin():
                    body_html = body_html.replace("</head>", "<style>#authScreen{display:none!important}#downloadPanel{display:none!important}#ozelWelcome{display:block!important}#ozelSplash{display:flex!important}</style><script>window.__OZEL_ADMIN=true;</script></head>", 1)
                print(f"[IP] peer={self.client_address[0] if self.client_address else ' '} gercek={self._real_client_ip()} ozel={self._is_special_admin()}")
                self._send(200, body_html.encode("utf-8"), "text/html; charset=utf-8")
            elif path == "/favicon.ico":
                self._send(204, b"", "text/plain")
            elif path == "/health":
                self._send_json(200, {"ok": True, "service": "BSorgu",
                                      "port": self.server.server_address[1]})
            elif path == "/api":
                self._send_json(200, api_info())
            elif path == "/api/query":
                self._proxy_normal(resolve_normal_tip(q), q)
            elif path == "/api/osint":
                self._proxy_osint(resolve_osint_tip(q), q)
            elif path.startswith("/api/osint/"):
                self._proxy_osint(resolve_osint_tip(q, forced=path[len("/api/osint/"):]), q)
            elif path.startswith("/api/"):
                tip = path[len("/api/"):].strip().lower()
                if tip in NORMAL_TIPS:  # /api/tc?tc=... , /api/adsoyad?ad=... gibi
                    self._proxy_normal(tip, q)
                else:
                    raise ApiError(404, {"ok": False, "error": "Bilinmeyen API adresi: " + path,
                                         "tips": list(NORMAL_TIPS), "types": list(OSINT_TIPS)})
            else:
                raise ApiError(404, {"ok": False, "error": "Bulunamadı: " + path,
                                     "hint": "Ana sayfa: /api  ·  Sorgu: /api/query?tip=tc&tc=...  ·  OSINT: /api/osint?type=ip&query=..."})
        except ApiError as e:
            self._send_json(e.status, e.payload)
        except Exception as e:  # beklenmedik hata
            print("HATA:", repr(e), flush=True)
            self._send_json(500, {"ok": False, "error": "Sunucu hatası: " + str(e)})

    # -- HTTP metodları -----------------------------------------------------
    def do_GET(self):
        self._handle(False, "GET")

    def do_HEAD(self):
        self._handle(True, "HEAD")

    def do_OPTIONS(self):
        self._is_head = True
        self.send_response(204)
        self._cors()
        self.send_header("Access-Control-Max-Age", "86400")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _method_not_allowed(self):
        self._is_head = False
        self._send_json(405, {"ok": False, "error": "Bu adres sadece GET destekler"})

    def do_POST(self):
        self._handle(False, "POST")

    def do_PUT(self):
        self._handle(False, "PUT")

    def do_DELETE(self):
        self._handle(False, "DELETE")

    def do_PATCH(self):
        self._handle(False, "PATCH")


def main():
    port = PORT
    host = HOST
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        a = args[i]
        if a.isdigit():
            port = int(a)
        elif a.startswith("--port="):
            port = int(a.split("=", 1)[1])
        elif a == "--port" and i + 1 < len(args):
            port = int(args[i + 1]); i += 1
        elif a.startswith("--host="):
            host = a.split("=", 1)[1]
        i += 1
    server = ThreadingHTTPServer((host, port), Handler)
    server.daemon_threads = True
    print("✅ BSorgu çalışıyor → http://%s:%s" % (host, port), flush=True)
    print("   Panel : /", flush=True)
    print("   Kendi makinende aç: http://127.0.0.1:%s" % port, flush=True)
    print(f"   Domain: {BASE_URL}  (URL'de port yok; sunucu içeride {port} dinliyor)", flush=True)
    print("   API   : GET /api/query?tip=adsoyad&ad=Ahmet&soyad=Yilmaz&il=Bursa&ilce=Osmangazi", flush=True)
    print("           GET /api/osint?type=ip&query=1.1.1.1", flush=True)
    print("   Liste : GET /api", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n⛔ Kapatıldı.", flush=True)
        server.shutdown()


if __name__ == "__main__":
    main()
