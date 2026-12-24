#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Server kích hoạt tương thích client FASTKickAI (License.java).

Giao thức xem PROTOCOL.md. Dùng private RSA (SHA256withRSA, PKCS#1 v1.5) để ký chuỗi lic.

Ví dụ:
  python3 server.py serve --key keys/priv.pem --store keys/store.json --port 8000
  python3 server.py add    --key keys/priv.pem --store keys/store.json --keyid DEMO --days 365 --dev ABCD-1234
  python3 server.py add    --key keys/priv.pem --store keys/store.json --keyid VIP --days 0      # 0 = vĩnh viễn
"""
import argparse
import base64
import hmac
import json
import os
import secrets
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

DAY = 86400
PERPETUAL = 4102444800  # 2100-01-01, client hiển thị "vĩnh viễn" khi expiry >= mốc này


def norm(s: str) -> str:
    """Giống License.norm(): trim, viết hoa, chỉ giữ A-Z 0-9 '-'."""
    out = []
    for ch in (s or "").strip().upper():
        if ch.isascii() and (ch.isalnum() or ch == "-"):
            out.append(ch)
    return "".join(out)


class Store:
    def __init__(self, path):
        self.path = path
        self.lock = threading.RLock()
        self.data = {"admin": "",
                     "update": {"code": 626, "minCode": 626, "name": "", "notes": "", "url": ""},
                     "keys": {}}
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    self.data.update(json.load(f))
            except Exception:
                pass
        self.data.setdefault("keys", {})

    def save(self):
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.path)


def make_lic(priv, key, dev, issued, expiry, last_check):
    prefix = "FK1|%s|%s|%d|%d|%d" % (key, dev, issued, expiry, last_check)
    sig = priv.sign(prefix.encode("utf-8"), padding.PKCS1v15(), hashes.SHA256())
    return prefix + "|" + base64.b64encode(sig).decode("ascii")


def load_priv(path):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_priv_from_env():
    encoded = os.environ.get("FASTKICK_PRIVATE_KEY_B64", "")
    if not encoded:
        raise ValueError("Cần --key hoặc biến FASTKICK_PRIVATE_KEY_B64")
    try:
        pem = base64.b64decode(encoded, validate=True)
        return serialization.load_pem_private_key(pem, password=None)
    except (ValueError, TypeError) as e:
        raise ValueError("FASTKICK_PRIVATE_KEY_B64 không hợp lệ") from e


def build_check_resp(priv, store, key, dev):
    key_n = norm(key)
    dev = (dev or "").strip()
    with store.lock:
        rec = store.data["keys"].get(key_n)
        if rec is None:
            return {"ok": False, "msg": "Key không hợp lệ"}
        if rec.get("dev") and rec["dev"] != dev:
            return {"ok": False, "msg": "Key này đã kích hoạt trên máy khác"}
        now = int(time.time())
        rec["issued"] = int(rec.get("issued") or now)
        rec["expiry"] = int(rec.get("expiry") or (now + DAY * 365))
        rec["last"] = now
        store.save()
        lic = make_lic(priv, key_n, dev, rec["issued"], rec["expiry"], now)
    return {"ok": True, "lic": lic}


def build_trial_resp(priv, store, dev, days=3):
    dev = (dev or "").strip()
    tid = "TRIAL:" + dev
    with store.lock:
        rec = store.data["keys"].setdefault(tid, {})
        now = int(time.time())
        rec["issued"] = int(rec.get("issued") or now)
        floor = now + days * DAY
        rec["expiry"] = max(int(rec.get("expiry") or 0), floor)
        rec["dev"] = dev
        rec["last"] = now
        store.save()
        lic = make_lic(priv, "TRIAL", dev, rec["issued"], rec["expiry"], now)
    return {"ok": True, "lic": lic}


def build_info_resp(store):
    return {"ok": True, "admin": store.data.get("admin", ""),
            "update": store.data.get("update", {})}


class Handler(BaseHTTPRequestHandler):
    priv = None
    store = None

    def log_message(self, fmt, *args):
        sys.stdout.write("[%s] %s\n" % (time.strftime("%F %T"), fmt % args))

    def _send(self, obj, status=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        try:
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            action = (qs.get("action", [""])[0]).strip()
            key = qs.get("key", [""])[0]
            dev = qs.get("dev", [""])[0]
            if action == "check":
                self._send(build_check_resp(self.priv, self.store, key, dev))
            elif action == "trial":
                self._send(build_trial_resp(self.priv, self.store, dev))
            elif action == "info":
                self._send(build_info_resp(self.store))
            else:
                self._send({"ok": False, "msg": "action không hợp lệ"}, 400)
        except Exception as e:
            self._send({"ok": False, "msg": "Lỗi server: %s" % e}, 500)

    def do_POST(self):
        if urllib.parse.urlparse(self.path).path != "/admin/keys":
            self._send({"ok": False, "msg": "Endpoint không hợp lệ"}, 404)
            return

        admin_token = os.environ.get("FASTKICK_ADMIN_TOKEN", "")
        if not admin_token:
            self._send({"ok": False, "msg": "Chức năng quản trị chưa được cấu hình"}, 503)
            return
        authorization = self.headers.get("Authorization", "")
        supplied_token = authorization[7:] if authorization.startswith("Bearer ") else ""
        if not hmac.compare_digest(supplied_token, admin_token):
            self._send({"ok": False, "msg": "Không được phép"}, 401)
            return

        try:
            content_length = int(self.headers.get("Content-Length", ""))
            if content_length < 0 or content_length > 4096:
                self._send({"ok": False, "msg": "Kích thước yêu cầu không hợp lệ"}, 413)
                return
            payload = json.loads(self.rfile.read(content_length))
            if not isinstance(payload, dict):
                raise ValueError("JSON phải là object")
            days = payload.get("days", 365)
            dev = payload.get("dev", "")
            if isinstance(days, bool) or not isinstance(days, int) or days < 0 or days > 36500:
                raise ValueError("days phải là số nguyên từ 0 đến 36500")
            if not isinstance(dev, str) or len(dev.strip()) > 128:
                raise ValueError("dev phải là chuỗi tối đa 128 ký tự")
        except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as e:
            self._send({"ok": False, "msg": "Yêu cầu không hợp lệ: %s" % e}, 400)
            return

        now = int(time.time())
        expiry = PERPETUAL if days == 0 else now + days * DAY
        with self.store.lock:
            while True:
                key = "FK-" + secrets.token_hex(8).upper()
                if key not in self.store.data["keys"]:
                    break
            self.store.data["keys"][key] = {
                "dev": dev.strip(), "issued": now, "expiry": expiry, "last": now
            }
            self.store.save()
        self._send({
            "ok": True,
            "key": key,
            "expiresAt": expiry,
            "dev": dev.strip(),
        }, 201)


def cmd_serve(a):
    priv = load_priv(a.key) if a.key else load_priv_from_env()
    store = Store(a.store)
    if a.admin:
        store.data["admin"] = a.admin
        store.save()
    if a.update_file and os.path.exists(a.update_file):
        with open(a.update_file, "r", encoding="utf-8") as f:
            store.data["update"] = json.load(f)
        store.save()
    Handler.priv, Handler.store = priv, store
    httpd = ThreadingHTTPServer((a.host, a.port), Handler)
    print("FASTKickAI license server chạy tại http://%s:%d (store: %s)" % (a.host, a.port, a.store))
    httpd.serve_forever()


def cmd_add(a):
    priv = load_priv(a.key)
    store = Store(a.store)
    now = int(time.time())
    key_n = norm(a.keyid)
    expiry = PERPETUAL if a.days <= 0 else now + a.days * DAY
    store.data["keys"][key_n] = {"dev": (a.dev or "").strip(),
                                 "issued": now, "expiry": expiry, "last": now}
    store.save()
    lic = make_lic(priv, key_n, (a.dev or "").strip(), now, expiry, now)
    print(lic)
    if a.lic_out:
        with open(a.lic_out, "w", encoding="utf-8") as f:
            f.write(lic + "\n")
        print("Đã ghi:", a.lic_out)


def main():
    p = argparse.ArgumentParser(description="Server kích hoạt FASTKickAI tương thích client cũ")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("serve", help="chạy HTTP server")
    s.add_argument("--key", default="", help="đường dẫn priv.pem; nếu bỏ qua dùng FASTKICK_PRIVATE_KEY_B64")
    s.add_argument("--store", default=os.environ.get("FASTKICK_STORE", "keys/store.json"))
    s.add_argument("--host", default="0.0.0.0")
    s.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8000")))
    s.add_argument("--admin", default="", help="chuỗi admin trả về (sđt zalo.me hoặc URL)")
    s.add_argument("--update-file", default="", help="JSON object update {code,minCode,name,notes,url}")
    s.set_defaults(func=cmd_serve)

    a = sub.add_parser("add", help="thêm / phát hành một key offline rồi in chuỗi lic")
    a.add_argument("--key", required=True)
    a.add_argument("--store", default="keys/store.json")
    a.add_argument("--keyid", required=True, help="ID key (sẽ chuẩn hóa thành A-Z0-9-)")
    a.add_argument("--days", type=float, default=365, help="số hạn ngày; 0 = vĩnh viễn")
    a.add_argument("--dev", default="", help="gắn mã máy (rỗng = không gắn)")
    a.add_argument("--lic-out", default="")
    a.set_defaults(func=cmd_add)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
