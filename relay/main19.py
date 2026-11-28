#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Telegram -> (name + password ZIP) -> Soroush Plus relay, with a small web panel.
Only the Python standard library is needed (kurigram is auto-installed the first
time a file bigger than 20 MB arrives).
"""
import asyncio, collections, copy, glob, hashlib, html, http.cookies, importlib, importlib.util, json, os, queue
import platform, re, secrets, shutil, struct, subprocess, sys, threading, time, urllib.error
import urllib.parse, urllib.request, uuid, zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
os.chdir(BASE_DIR)
LIBS = os.path.join(BASE_DIR, "libs")
sys.path.insert(0, LIBS)
CONFIG_FILE, SUBS_FILE, WORK_DIR = "config.json", "subs.json", "work"
MAX_BOT_API_FILE = 20 * 1024 * 1024

DEFAULTS = {"tg_token": "", "sp_token": "", "api_id": "", "api_hash": "",
            "admin_id": "", "zip_password": "hamid", "panel_key": "",
            # حساب شخصی سروش (برای فایل بالای ۵۰MB): session رشته‌ای + چت مقصد
            "sp_session": "", "sp_dest_id": "", "sp_dest_name": "",
            "web_mode": "big"}  # big = فقط بالای ۵۰MB، always = همیشه (علاوه بر ربات)، off = خاموش

# ----------------------------------------------------------------- utilities
LOG = collections.deque(maxlen=80)
_log_seen = {}
STATE = {"mt": "تست نشده"}


def log(msg):
    line = f"{time.strftime('%H:%M:%S')}  {msg}"
    LOG.append(line)
    print(line, flush=True)


def log_once(key, msg):
    if _log_seen.get(key) != msg:
        _log_seen[key] = msg
        log(msg)


_cfg_lock = threading.Lock()


def load_cfg():
    cfg = dict(DEFAULTS)
    try:
        with open(CONFIG_FILE, encoding="utf-8") as f:
            cfg.update(json.load(f))
    except Exception:
        pass
    return cfg


def save_cfg(cfg):
    with _cfg_lock:
        tmp = CONFIG_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=1)
        os.replace(tmp, CONFIG_FILE)


_subs_lock = threading.Lock()


def load_subs():
    try:
        with open(SUBS_FILE, encoding="utf-8") as f:
            return set(map(str, json.load(f)))
    except Exception:
        return set()


def _write_subs(s):
    with open(SUBS_FILE, "w", encoding="utf-8") as f:
        json.dump(sorted(s), f)


def add_subs(ids):
    with _subs_lock:
        s = load_subs()
        n = len(s)
        s.update(str(i) for i in ids if str(i).strip())
        if len(s) != n:
            _write_subs(s)


def remove_sub(i):
    with _subs_lock:
        s = load_subs()
        if str(i) in s:
            s.discard(str(i))
            _write_subs(s)


def api(base, method, payload=None, timeout=60):
    data = json.dumps(payload or {}).encode()
    req = urllib.request.Request(f"{base}/{method}", data=data,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        try:
            j = json.loads(e.read().decode("utf-8", "replace"))
        except Exception:
            j = {}
        j.setdefault("ok", False)
        j.setdefault("description", f"HTTP {e.code}")
        j["_status"] = e.code
        return j
    except Exception as e:
        return {"ok": False, "description": f"{type(e).__name__}: {e}"}


tg_base = lambda cfg: f"https://api.telegram.org/bot{cfg['tg_token']}"
sp_base = lambda cfg: f"https://api.splus.ir/bot{cfg['sp_token']}"


def tg_say(cfg, chat_id, text):
    return api(tg_base(cfg), "sendMessage", {"chat_id": chat_id, "text": text})


def clean_name(s):
    s = s.translate(str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789"))
    s = re.sub(r'[\\/:*?"<>|\r\n]+', "_", s).strip()[:100]
    return ("_" + s) if s.startswith("-") else s


# ------------------------------------------------------- ZIP (ZipCrypto, pure python)
def _crc_table():
    t = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (0xEDB88320 ^ (c >> 1)) if c & 1 else c >> 1
        t.append(c)
    return t


CRC_T = _crc_table()


def _encrypt(data, st):
    k0, k1, k2 = st
    T = CRC_T
    out = bytearray(len(data))
    for i, c in enumerate(data):
        t = (k2 | 2) & 0xFFFF
        out[i] = c ^ (((t * (t ^ 1)) >> 8) & 0xFF)
        k0 = T[(k0 ^ c) & 0xFF] ^ (k0 >> 8)
        k1 = (((k1 + (k0 & 0xFF)) & 0xFFFFFFFF) * 134775813 + 1) & 0xFFFFFFFF
        k2 = T[(k2 ^ (k1 >> 24)) & 0xFF] ^ (k2 >> 8)
    st[0], st[1], st[2] = k0, k1, k2
    return bytes(out)


def py_zipcrypto(src, arcname, out_path, password):
    crc, size = 0, 0
    with open(src, "rb") as f:
        while True:
            c = f.read(1 << 20)
            if not c:
                break
            crc = zlib.crc32(c, crc)
            size += len(c)
    crc &= 0xFFFFFFFF
    st = [0x12345678, 0x23456789, 0x34567890]
    _encrypt(password.encode(), st)  # initialise keys with the password
    header = bytearray(os.urandom(12))
    header[11] = (crc >> 24) & 0xFF
    enc_header = _encrypt(bytes(header), st)

    name = arcname.encode("utf-8")
    t = time.localtime()
    dtime = (t.tm_hour << 11) | (t.tm_min << 5) | (t.tm_sec >> 1)
    ddate = ((t.tm_year - 1980) << 9) | (t.tm_mon << 5) | t.tm_mday
    csize = size + 12
    local = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0x0801, 0, dtime, ddate,
                        crc, csize, size, len(name), 0) + name
    with open(out_path, "wb") as out, open(src, "rb") as f:
        out.write(local)
        out.write(enc_header)
        while True:
            c = f.read(1 << 20)
            if not c:
                break
            out.write(_encrypt(c, st))
        cd_off = out.tell()
        central = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0x0801, 0,
                              dtime, ddate, crc, csize, size, len(name), 0, 0, 0, 0, 0, 0) + name
        out.write(central)
        out.write(struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(central), cd_off, 0))


SEVENZ = os.path.join(LIBS, "7zz")


def get_7z():
    """Find a fast 7-Zip binary; if missing, try to download the official static build once per hour."""
    for n in ("7zz", "7z", "7za"):
        p = shutil.which(n)
        if p:
            return p
    if os.path.exists(SEVENZ) and os.access(SEVENZ, os.X_OK):
        return SEVENZ
    flag = os.path.join(LIBS, ".7z_tried")
    if os.path.exists(flag) and time.time() - os.path.getmtime(flag) < 3600:
        return None
    os.makedirs(LIBS, exist_ok=True)
    open(flag, "w").close()
    arch = "arm64" if platform.machine().lower() in ("aarch64", "arm64") else "x64"
    import tarfile, io
    for ver in ("2501", "2500", "2409", "2408", "2407"):
        for url in (f"https://www.7-zip.org/a/7z{ver}-linux-{arch}.tar.xz",
                    f"https://github.com/ip7z/7zip/releases/download/{ver[:2]}.{ver[2:]}/7z{ver}-linux-{arch}.tar.xz"):
            try:
                with urllib.request.urlopen(url, timeout=60) as r:
                    blob = r.read()
                with tarfile.open(fileobj=io.BytesIO(blob), mode="r:xz") as t:
                    member = t.extractfile("7zz")
                    with open(SEVENZ, "wb") as f:
                        f.write(member.read())
                os.chmod(SEVENZ, 0o755)
                out = subprocess.run([SEVENZ], capture_output=True, timeout=20)
                if b"7-Zip" in out.stdout + out.stderr:
                    log(f"7-Zip سریع نصب شد (نسخه {ver})")
                    return SEVENZ
                os.remove(SEVENZ)
            except Exception:
                continue
    log("دانلود 7-Zip ممکن نشد؛ زیپ پایتونی استفاده می‌شود")
    return None


def _punch_hole(fd, offset, length):
    """Free disk blocks of an already-processed part of a file (file size stays the same). Returns True on success."""
    try:
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        libc.fallocate.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_longlong, ctypes.c_longlong]
        # FALLOC_FL_KEEP_SIZE (1) | FALLOC_FL_PUNCH_HOLE (2)
        return libc.fallocate(fd, 3, offset, length) == 0
    except Exception:
        return False


def stream_zip(src, inner_name, zip_path, password):
    """Zip `src` while deleting the already-zipped part of it, so peak disk use is ~1x instead of 2x."""
    size = os.path.getsize(src)
    CH = 8 << 20
    state = {"punched": 0}

    def feed(write, flush, alive):
        with open(src, "r+b") as f:
            fd, pos = f.fileno(), 0
            while True:
                buf = f.read(CH)
                if not buf:
                    break
                write(buf)
                flush()
                if not alive():
                    raise RuntimeError("برنامهٔ زیپ متوقف شد")
                if _punch_hole(fd, pos, len(buf)):
                    state["punched"] += len(buf)
                pos += len(buf)

    z7 = get_7z()
    if z7:
        try:
            if os.path.exists(zip_path):
                os.remove(zip_path)
            p = subprocess.Popen([z7, "a", "-tzip", "-mx=0", "-mem=ZipCrypto", f"-p{password}", "-y",
                                  "-bso0", "-bsp0", f"-si{inner_name}", zip_path],
                                 stdin=subprocess.PIPE, cwd=WORK_DIR)
            feed(p.stdin.write, p.stdin.flush, lambda: p.poll() is None)
            p.stdin.close()
            rc = p.wait()
            if rc == 0 and os.path.exists(zip_path) and os.path.getsize(zip_path) >= size:
                os.remove(src)
                return
            raise RuntimeError(f"7-Zip کد {rc}")
        except Exception as e:
            log(f"زیپ همزمان با 7-Zip ناموفق: {type(e).__name__}: {e}")
            if state["punched"]:
                raise RuntimeError("زیپ وسط کار شکست خورد و بخشی از فیلم پاک شده؛ فیلم را دوباره بفرست") from e
            state["punched"] = 0
    # pure-python fallback (slower): CRC pass first, then encrypt-and-free pass
    log("زیپ همزمان با پایتون (کندتر)")
    crc = 0
    with open(src, "rb") as f:
        while True:
            c = f.read(1 << 20)
            if not c:
                break
            crc = zlib.crc32(c, crc)
    crc &= 0xFFFFFFFF
    st = [0x12345678, 0x23456789, 0x34567890]
    _encrypt(password.encode(), st)
    header = bytearray(os.urandom(12))
    header[11] = (crc >> 24) & 0xFF
    enc_header = _encrypt(bytes(header), st)
    name = inner_name.encode("utf-8")
    t = time.localtime()
    dtime = (t.tm_hour << 11) | (t.tm_min << 5) | (t.tm_sec >> 1)
    ddate = ((t.tm_year - 1980) << 9) | (t.tm_mon << 5) | t.tm_mday
    csize = size + 12
    local = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0x0801, 0, dtime, ddate,
                        crc, csize, size, len(name), 0) + name
    with open(zip_path, "wb") as out:
        out.write(local)
        out.write(enc_header)
        feed(lambda b: out.write(_encrypt(b, st)), out.flush, lambda: True)
        cd_off = out.tell()
        central = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0x0801, 0,
                              dtime, ddate, crc, csize, size, len(name), 0, 0, 0, 0, 0, 0) + name
        out.write(central)
        out.write(struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(central), cd_off, 0))
    os.remove(src)


def make_zip(src, inner_name, zip_path, password, stream=False):
    inner_path = os.path.join(WORK_DIR, inner_name)
    os.replace(src, inner_path)
    if stream:
        stream_zip(inner_path, inner_name, zip_path, password)
        return
    zip_name = os.path.basename(zip_path)
    done = False
    zbin = shutil.which("zip")
    if zbin:
        try:
            subprocess.run([zbin, "-9", "-q", "-j", "-P", password, zip_path, inner_path], check=True)
            done = True
        except Exception as e:
            log(f"zip ناموفق: {e}")
    if not done:
        z7 = get_7z()
        if z7:
            try:
                if os.path.exists(zip_path):
                    os.remove(zip_path)
                subprocess.run([z7, "a", "-tzip", "-mx=9", "-mem=ZipCrypto", f"-p{password}",
                                "-y", "-bso0", "-bsp0", zip_name, inner_name],
                               check=True, cwd=WORK_DIR)
                done = True
            except Exception as e:
                log(f"7-Zip ناموفق: {e}")
    if not done:
        log("از زیپ پایتونی استفاده می‌شود (کندتر)")
        if os.path.exists(zip_path):
            os.remove(zip_path)
        py_zipcrypto(inner_path, inner_name, zip_path, password)
    os.remove(inner_path)


# ------------------------------------------------------- Soroush upload (streaming)
class MultiPart:
    def __init__(self, fields, field_name, filename, path, ctype="application/zip"):
        self.boundary = uuid.uuid4().hex
        b = self.boundary
        head = b""
        for k, v in fields.items():
            head += (f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n').encode()
        head += (f'--{b}\r\nContent-Disposition: form-data; name="{field_name}"; '
                 f'filename="{filename}"\r\nContent-Type: {ctype}\r\n\r\n').encode()
        self.head = head
        self.tail = f"\r\n--{b}--\r\n".encode()
        self.f = open(path, "rb")
        self.length = len(head) + os.path.getsize(path) + len(self.tail)

    def read(self, n=65536):
        if self.head:
            out, self.head = self.head[:n], self.head[n:]
            return out
        if self.f:
            d = self.f.read(n)
            if d:
                return d
            self.f.close()
            self.f = None
        out, self.tail = self.tail[:n], self.tail[n:]
        return out

    def close(self):
        if self.f:
            self.f.close()
            self.f = None


def sp_upload(cfg, chat_id, caption, zip_path, zip_name):
    fields = {"chat_id": chat_id}
    if caption:
        fields["caption"] = caption
    mp = MultiPart(fields, "document", zip_name, zip_path)
    req = urllib.request.Request(
        f"{sp_base(cfg)}/sendDocument", data=mp, method="POST",
        headers={"Content-Type": f"multipart/form-data; boundary={mp.boundary}",
                 "Content-Length": str(mp.length)})
    try:
        with urllib.request.urlopen(req, timeout=1800) as r:
            return json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        try:
            j = json.loads(e.read().decode("utf-8", "replace"))
        except Exception:
            j = {}
        j.setdefault("ok", False)
        j["_status"] = e.code
        return j
    except Exception as e:
        return {"ok": False, "description": f"{type(e).__name__}: {e}"}
    finally:
        mp.close()


def sp_send(cfg, chat_id, caption, zip_path, zip_name, file_id):
    """Send zip to one user. Re-uses Soroush file_id when possible."""
    if file_id:
        r = api(sp_base(cfg), "sendDocument",
                {"chat_id": chat_id, "document": file_id, "caption": caption}, timeout=60)
        if r.get("ok"):
            return r, file_id
    r = sp_upload(cfg, chat_id, caption, zip_path, zip_name)
    res = r.get("result") or {}
    doc = res.get("document") if isinstance(res, dict) else None
    fid = doc.get("file_id") if isinstance(doc, dict) else None
    return r, (fid or file_id)


# ------------------------------------------------------- MTProto download (>20MB)
def ensure_pyrogram():
    if not importlib.util.find_spec("pyrogram"):
        log("در حال نصب kurigram (فقط بار اول)...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "--no-cache-dir",
                               "--target", LIBS, "kurigram"])
    # optional C crypto: makes MTProto download MUCH faster (may fail without a wheel/compiler)
    flag = os.path.join(LIBS, ".tgcrypto_tried")
    if not importlib.util.find_spec("tgcrypto") and not os.path.exists(flag):
        r = subprocess.run([sys.executable, "-m", "pip", "install", "--no-cache-dir",
                            "--target", LIBS, "tgcrypto"], capture_output=True, text=True)
        os.makedirs(LIBS, exist_ok=True)
        open(flag, "w").close()
        log("tgcrypto نصب شد (دانلود سریع)" if r.returncode == 0
            else "tgcrypto نصب نشد؛ دانلود بزرگ کندتر است")
    importlib.invalidate_caches()


def _slow_cpu_tuning():
    # on weak hosts pure-python AES is slow: give every request much more time
    try:
        from pyrogram.session import Session
        Session.WAIT_TIMEOUT = 180
    except Exception as e:
        log(f"tuning skipped: {e}")


def proxy_arg():
    """اگر سیکرت PROXY_URL (مثلاً socks5://user:pass@ip:port) تنظیم شده باشد، پروکسی را برمی‌گرداند."""
    raw = os.environ.get("PROXY_URL", "").strip()
    if not raw:
        return None
    u = urllib.parse.urlparse(raw)
    return {"scheme": u.scheme or "socks5", "hostname": u.hostname, "port": u.port,
            "username": urllib.parse.unquote(u.username or "") or None,
            "password": urllib.parse.unquote(u.password or "") or None}


async def mtproto_download(cfg, file_id):
    from pyrogram import Client
    _slow_cpu_tuning()
    last = [0]

    def prog(cur, total):
        pct = int(cur * 100 / total) if total else 0
        if pct >= last[0] + 20:
            last[0] = pct
            log(f"دانلود از تلگرام: {pct}%")

    async with Client("relay", api_id=int(cfg["api_id"]), api_hash=cfg["api_hash"],
                      bot_token=cfg["tg_token"], in_memory=True, proxy=proxy_arg()) as app:
        return await app.download_media(
            file_id, file_name=os.path.join(WORK_DIR, "dl") + os.sep, progress=prog)


async def mtproto_test(cfg):
    from pyrogram import Client
    async with Client("relay_test", api_id=int(cfg["api_id"]), api_hash=cfg["api_hash"],
                      bot_token=cfg["tg_token"], in_memory=True, proxy=proxy_arg()) as app:
        me = await app.get_me()
        return f"@{me.username}"


def run_mtest():
    cfg = load_cfg()
    if not (cfg["api_id"] and cfg["api_hash"] and cfg["tg_token"]):
        STATE["mt"] = "❌ api_id / api_hash / توکن تلگرام کامل نیست"
        return
    try:
        STATE["mt"] = "⏳ در حال تست..."
        ensure_pyrogram()
        who = asyncio.run(mtproto_test(cfg))
        STATE["mt"] = f"✅ وصل است ({who})"
    except Exception as e:
        STATE["mt"] = f"❌ {type(e).__name__}: {str(e)[:150]}"
    log(f"تست MTProto: {STATE['mt']}")


# ------------------------------------------------------- Soroush personal account (no browser, tiny RAM)
# Telethon-style MTProto clients for Soroush Plus; all share the same API, the first that installs is used.
# nsplusthon first: the original splusthon cannot upload files (RPC 422 FILE_REQUEST_RECEIVED_ON_CONNECTION_SERVER,
# its issues #4/#9); nsplusthon uploads through the dedicated media connection.
SP_LIBS = ("nsplusthon", "splusthon", "samyarpy")
SP_BOT_LIMIT = 49 * 1024 * 1024
_sp_mod = [None]
_sp_name = [None]
GH_ZIP = "https://github.com/Amogrotex/NSplusthon/archive/v1.zip"


def reset_sp_lib(purge_old=True, upgrade=False):
    """Drop the loaded Soroush lib from memory (and the old splusthon from disk) so nsplusthon is loaded fresh."""
    _sp_mod[0] = None
    for k in [k for k in sys.modules if k.split(".")[0] in SP_LIBS]:
        del sys.modules[k]
    if purge_old:
        for n in ("splusthon", "samyarpy"):
            for d in glob.glob(os.path.join(LIBS, n + "*")):
                shutil.rmtree(d, ignore_errors=True)
    if upgrade:
        for d in glob.glob(os.path.join(LIBS, "nsplusthon*")):
            shutil.rmtree(d, ignore_errors=True)
        for src in (GH_ZIP, "nsplusthon"):
            try:
                log(f"نصب nsplusthon از {'گیت‌هاب' if src == GH_ZIP else 'PyPI'}...")
                subprocess.check_call([sys.executable, "-m", "pip", "install", "--no-cache-dir", "--upgrade",
                                       "--target", LIBS, src])
                break
            except Exception as e:
                log(f"نصب ناموفق ({src[:30]}): {str(e)[:150]}")
    importlib.invalidate_caches()


def sp_diag(client):
    """Dump upload internals of the loaded Soroush lib into sp_diag2.txt (for debugging error 422)."""
    import inspect
    out = []
    try:
        mod = _sp_mod[0][0]
        root = os.path.dirname(mod.__file__)
        out.append(f"lib={_sp_name[0]} version={getattr(mod, '__version__', '?')} net={SPUSER.net}")
        for fn in ("_create_exported_sender", "_get_dc", "_connect_sender", "_connect"):
            f = getattr(client, fn, None)
            if f:
                try:
                    out.append(f"\n===== {fn} =====\n" + inspect.getsource(f)[:3000])
                except Exception as e:
                    out.append(f"{fn}: no source ({e})")
        try:
            lines = open(os.path.join(root, "client", "uploads.py"), encoding="utf-8").read().split("\n")
            out.append("\n===== uploads.py 640-800 =====\n" + "\n".join(f"{i+1}: {l}" for i, l in enumerate(lines) if 639 <= i < 800))
        except Exception as e:
            out.append(f"uploads.py: {e}")
        out.append("\n===== grep init/params =====")
        for dp, _, fs in os.walk(root):
            for fn in fs:
                if fn.endswith(".py") and ("alltlobjects" not in fn):
                    fp = os.path.join(dp, fn)
                    try:
                        for i, ln in enumerate(open(fp, encoding="utf-8", errors="ignore"), 1):
                            if re.search(r"_init_request|InitConnectionRequest|MTProtoSender\(|JsonObject\b", ln) and "tl/types" not in fp.replace("\\", "/"):
                                out.append(f"{os.path.relpath(fp, root)}:{i}: {ln.strip()[:170]}")
                    except Exception:
                        pass
        try:
            from nsplusthon.tl import functions as _F
            out.append("\nInitConnectionRequest sig: " + str(inspect.signature(_F.InitConnectionRequest.__init__)))
        except Exception as e:
            out.append(f"sig error: {e}")
    except Exception as e:
        out.append(f"diag error: {type(e).__name__}: {e}")
    try:
        with open(os.path.join(BASE_DIR, "sp_diag2.txt"), "w", encoding="utf-8") as f:
            f.write("\n".join(out)[:60000])
        log("اطلاعات عیب‌یابی در فایل sp_diag2.txt ذخیره شد")
    except Exception:
        pass


def ensure_fast_aes():
    """cryptg = C implementation of AES-IGE used by Telethon-style libs; makes uploads many times faster."""
    try:
        if importlib.util.find_spec("cryptg"):
            return True
    except Exception:
        pass
    flag = os.path.join(LIBS, ".cryptg_tried")
    if os.path.exists(flag) and time.time() - os.path.getmtime(flag) < 6 * 3600:
        return False
    os.makedirs(LIBS, exist_ok=True)
    open(flag, "w").close()
    log("در حال نصب cryptg (رمزنگاری سریع، فقط بار اول)...")
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "--no-cache-dir", "--only-binary=:all:",
                               "--target", LIBS, "cryptg"])
        importlib.invalidate_caches()
        return bool(importlib.util.find_spec("cryptg"))
    except Exception as e:
        log(f"نصب cryptg ممکن نشد: {str(e)[:150]}")
        return False


def ensure_sp_lib():
    if _sp_mod[0]:
        return _sp_mod[0]
    last = None
    fast = ensure_fast_aes()
    for name in SP_LIBS:
        try:
            if not importlib.util.find_spec(name):
                log(f"در حال نصب {name} (فقط بار اول)...")
                subprocess.check_call([sys.executable, "-m", "pip", "install", "--no-cache-dir",
                                       "--target", LIBS, name])
                importlib.invalidate_caches()
            mod = importlib.import_module(name)
            sess = importlib.import_module(name + ".sessions")
            _sp_mod[0] = (mod, sess.StringSession)
            _sp_name[0] = name
            log(f"کتابخانه سروش: {name} {getattr(mod, '__version__', '')}")
            try:
                aes = importlib.import_module(name + ".crypto.aes")
                used = getattr(aes, "cryptg", None) is not None
                log(f"رمزنگاری سریع (cryptg): {'فعال ✅' if used else ('نصب شده ولی استفاده نمی‌شود ⚠️' if fast else 'غیرفعال ❌ (پایتون خالص، کند)')}")
            except Exception as e:
                log(f"بررسی رمزنگاری ممکن نشد: {type(e).__name__}")
            return _sp_mod[0]
        except Exception as e:
            last = e
            log(f"{name} آماده نشد: {str(e)[:150]}")
    raise RuntimeError(f"نصب کتابخانه سروش ممکن نشد: {last}")


def _digits(s):
    return (s or "").translate(str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789"))


def norm_phone(raw):
    d = re.sub(r"\D", "", _digits(raw))
    if d.startswith("00"):
        d = d[2:]
    if d.startswith("09"):
        d = "98" + d[1:]
    elif d.startswith("9") and len(d) == 10:
        d = "98" + d
    return "+" + d


UPLOAD_HOST = "im-server-1.splus.ir"  # host the official web client uses for file transfer (seen via PCAPdroid)

UPLOAD_PROFILES = (
    (("connection", "upload"),),
    (("type", "upload"),),
    (("connection_type", "upload"),),
    (("upload", True),),
    (("connection", "media"),),
    (("kind", "upload"),),
    (("mode", "upload"),),
    (("is_upload", True),),
    (("media", True),),
    (("connection", "file"),),
    (("purpose", "upload"),),
    (("dc_type", "upload"),),
    (("connection", "upload"), ("tz_offset", 12600)),
)


UPLOAD_WORKERS = 2            # اتصال هم‌زمان برای فایل‌های بزرگ (اگر سرور محدودیت داد، ۲ بگذار)
UPLOAD_MAX_PART = 512 * 1024  # حداکثر اندازهٔ هر بخش در MTProto


class UploadSetupError(Exception):
    """خطا قبل از شروع ارسال داده (اتصال یا احراز هویت). فقط در این حالت روش بعدی امتحان می‌شود."""


def _json_params(types, profile):
    def _jv(v):
        if isinstance(v, bool):
            return types.JsonBool(v)
        if isinstance(v, (int, float)):
            return types.JsonNumber(float(v))
        return types.JsonString(str(v))
    return types.JsonObject([types.JsonObjectValue(k, _jv(v)) for k, v in profile])


class SPUser:
    """Runs the Soroush user-client in its own asyncio thread. Imported lazily, so RAM is only used when needed."""

    def __init__(self):
        self.loop = None
        self.client = None
        self.phone = None
        self.code_hash = None
        self.busy = False
        self.progress = ""
        self.net = None
        self._lk = threading.Lock()

    def _get_loop(self):
        with self._lk:
            if self.loop is None:
                self.loop = asyncio.new_event_loop()
                threading.Thread(target=self.loop.run_forever, daemon=True).start()
        return self.loop

    def run(self, fn, *a, timeout=180):
        import concurrent.futures
        fut = asyncio.run_coroutine_threadsafe(fn(*a), self._get_loop())
        try:
            return fut.result(timeout)
        except (TimeoutError, concurrent.futures.TimeoutError):
            fut.cancel()
            raise RuntimeError("مهلت تمام شد (اتصال به سروش پاسخ نداد)")

    async def _c(self):
        if self.client is None:
            mod, SS = await asyncio.get_running_loop().run_in_executor(None, ensure_sp_lib)
            sess = SS(load_cfg().get("sp_session", ""))
            try:
                self.client = mod.SoroushClient(sess, network=self.net) if self.net else mod.SoroushClient(sess)
            except TypeError:
                self.client = mod.SoroushClient(sess)
        if not self.client.is_connected():
            await self.client.connect()
        return self.client

    async def a_send_code(self, phone):
        c = await self._c()
        if await c.is_user_authorized():
            return "این حساب قبلاً وارد شده است"
        r = await c.send_code_request(phone)
        self.phone, self.code_hash = phone, getattr(r, "phone_code_hash", None)
        return "📨 کد ارسال شد (داخل خود سروش یا پیامک را ببین)"

    async def a_sign_in(self, code, password):
        c = await self._c()
        try:
            if password:
                await c.sign_in(password=password)
            else:
                if not self.phone:
                    raise RuntimeError("اول شماره را بنویس و «ارسال کد» را بزن")
                kw = {"phone_code_hash": self.code_hash} if self.code_hash else {}
                await c.sign_in(self.phone, code, **kw)
        except Exception as e:
            if type(e).__name__ == "SessionPasswordNeededError":
                return "need_password"
            raise
        cfg = load_cfg()
        cfg["sp_session"] = c.session.save()
        save_cfg(cfg)
        log("ورود به حساب شخصی سروش انجام شد")
        return "ok"

    async def a_dialogs(self):
        c = await self._c()
        if not await c.is_user_authorized():
            raise RuntimeError("اول وارد حساب شو")
        out = [{"id": "me", "name": "⭐ پیام‌های ذخیره‌شده"}]
        for d in await c.get_dialogs(limit=60):
            out.append({"id": str(d.id), "name": str(getattr(d, "name", None) or d.id)[:60]})
        return out

    @staticmethod
    async def _close_senders(senders):
        for s in senders:
            try:
                await s.disconnect()
            except Exception:
                pass

    async def a_upload(self, path, dest, caption, cb):
        c = await self._c()
        if not await c.is_user_authorized():
            raise RuntimeError("حساب سروش وارد نشده یا نشست منقضی شده؛ در پنل دوباره وارد شو")
        ent = "me"
        if str(dest) != "me":
            ent = None
            async for d in c.iter_dialogs(limit=300):
                if str(d.id) == str(dest):
                    ent = d.entity
                    break
            if ent is None:
                raise RuntimeError("چت مقصد پیدا نشد؛ در پنل دوباره انتخابش کن")

        # فقط اگر اتصال راه‌اندازی نشد، روش بعدی امتحان می‌شود (هنوز داده‌ای فرستاده نشده)
        handle, errs = None, []
        for mode in ("shared", "export"):
            try:
                handle = await self._upload_parallel(c, path, cb, mode, UPLOAD_HOST)
                log(f"آپلود موفق ({mode})")
                break
            except UploadSetupError as e:
                errs.append(f"{mode}: {str(e)[:120]}")
                log(f"روش {mode} ناموفق: {e}")

        if handle is None:
            # آخرین راه: آپلود معمولی کتابخانه
            try:
                await c.send_file(ent, path, force_document=True,
                                  caption=caption or None, progress_callback=cb)
                return
            except Exception as e:
                raise RuntimeError("آپلود ناموفق: " + " | ".join(errs)
                                   + f" | normal: {str(e)[:100]}") from e

        # فایل یک‌بار کامل آپلود شده؛ فقط ارسال پیام را دوباره امتحان کن (بدون آپلود مجدد)
        last = None
        for attempt in range(3):
            try:
                await c.send_file(ent, handle, force_document=True, caption=caption or None)
                log("✅ فایل به مقصد ارسال شد")
                return
            except Exception as e:
                last = e
                log(f"ارسال فایل آپلودشده، تلاش {attempt + 1}: {type(e).__name__}: {str(e)[:120]}")
                await asyncio.sleep(3)
        raise RuntimeError(f"فایل آپلود شد ولی ارسال به مقصد ناموفق بود: {str(last)[:200]}")

    async def _upload_parallel(self, c, path, cb, mode, host):
        """آپلود با چند اتصال هم‌زمان. فقط خطای راه‌اندازی اتصال را UploadSetupError می‌کند."""
        pk = _sp_name[0]
        pb = importlib.import_module(pk + ".client.plusbaseclient")
        types = importlib.import_module(pk + ".tl.types")
        custom = importlib.import_module(pk + ".tl.custom")
        utils = importlib.import_module(pk + ".utils")
        helpers = importlib.import_module(pk + ".helpers")
        funcs = pb.functions

        size = os.path.getsize(path)
        is_big = size > 10 * 1024 * 1024
        part_size = min(int(utils.get_appropriated_part_size(size) * 1024), UPLOAD_MAX_PART)
        count = max(1, (size + part_size - 1) // part_size)
        workers = UPLOAD_WORKERS if is_big else 1  # md5 فقط با ترتیب درست محاسبه می‌شود
        params = _json_params(types, UPLOAD_PROFILES[0])
        file_id = helpers.generate_random_long()
        name = os.path.basename(path)
        md5 = None if is_big else hashlib.md5()

        senders = []
        try:
            dc_id = c.session.dc_id
            dc = await c._get_dc(dc_id)
            key = c._sender.auth_key if mode == "shared" else None
            auth = await c(funcs.auth.ExportAuthorizationRequest(dc_id)) if mode == "export" else None
            for _ in range(workers):
                s = pb.MTProtoSender(key, loggers=c._log)
                await s.connect(c._connection(host or dc.ip_address, dc.port, dc.id,
                                              loggers=c._log, proxy=c._proxy, local_addr=c._local_addr))
                senders.append(s)
                if auth is not None:
                    init = copy.copy(c._init_request)
                    init.query = funcs.auth.ImportAuthorizationRequest(id=auth.id, bytes=auth.bytes)
                    await s.send(funcs.InvokeWithLayerRequest(pb.LAYER, init))
        except Exception as e:
            await self._close_senders(senders)
            raise UploadSetupError(f"{type(e).__name__}: {e}") from e

        def wrap_init(req):
            init = copy.copy(c._init_request)
            init.params = params
            init.query = req
            return funcs.InvokeWithLayerRequest(pb.LAYER, init)

        done = [0]

        async def run_worker(sender, idxs):
            first = True
            with open(path, "rb") as f:
                for i in idxs:
                    f.seek(i * part_size)
                    part = f.read(part_size)
                    if is_big:
                        req = funcs.upload.SaveBigFilePartRequest(file_id, i, count, part)
                    else:
                        md5.update(part)
                        req = funcs.upload.SaveFilePartRequest(file_id, i, part)
                    if first:  # اولین درخواست هر اتصال باید با InitConnection(params) همراه باشد
                        req = wrap_init(req)
                        first = False
                    if not await sender.send(req):
                        raise RuntimeError(f"بخش {i} آپلود نشد")
                    done[0] += len(part)
                    cb(done[0], size)

        try:
            await asyncio.gather(*(run_worker(s, range(w, count, workers))
                                   for w, s in enumerate(senders)))
        finally:
            await self._close_senders(senders)

        if is_big:
            return types.InputFileBig(file_id, count, name)
        return custom.InputSizedFile(file_id, count, name, md5=md5, size=size)

    async def a_logout(self):
        if self.client is not None:
            try:
                await self.client.disconnect()
            except Exception:
                pass
        self.client = None
        cfg = load_cfg()
        cfg["sp_session"] = ""
        save_cfg(cfg)

    # ---- blocking API for other threads
    def send_code(self, phone):
        return self.run(self.a_send_code, norm_phone(phone), timeout=240)

    def sign_in(self, code, password):
        return self.run(self.a_sign_in, re.sub(r"\D", "", _digits(code)), password, timeout=120)

    def dialogs(self):
        return self.run(self.a_dialogs, timeout=180)

    def logout(self):
        return self.run(self.a_logout, timeout=30)

    def upload(self, path, caption=""):
        cfg = load_cfg()
        last = [-10]
        self.busy, self.progress = True, "شروع..."

        def cb(sent, total):
            pct = int(sent * 100 / total) if total else 0
            self.progress = f"{pct}% ({sent // 1048576}/{(total or 0) // 1048576} MB)"
            if pct >= last[0] + 10:
                last[0] = pct
                log(f"آپلود در سروش: {pct}%")

        try:
            return self.run(self.a_upload, path, cfg["sp_dest_id"], caption, cb, timeout=6 * 3600)
        finally:
            self.busy, self.progress = False, ""


SPUSER = SPUser()


def cleanup_old_browser():
    """Earlier versions used a headless Chromium (hundreds of MB). Delete its leftovers to free disk."""
    import glob
    freed = 0
    targets = [os.path.join(LIBS, n) for n in ("browsers", "syslibs", "apt")]
    targets += glob.glob(os.path.join(LIBS, "playwright*")) + glob.glob(os.path.join(LIBS, "pyee*"))
    targets += glob.glob(os.path.join(LIBS, "greenlet*"))
    targets += [os.path.join(BASE_DIR, n) for n in ("sp_profile", "home", "probe_profile", "probe.log",
                                                    "sp_macro.json", "sp_test.txt")]
    for t in targets:
        if not os.path.exists(t):
            continue
        try:
            if os.path.isdir(t):
                for r, _, fs in os.walk(t):
                    for f in fs:
                        try:
                            freed += os.path.getsize(os.path.join(r, f))
                        except OSError:
                            pass
                shutil.rmtree(t, ignore_errors=True)
            else:
                freed += os.path.getsize(t)
                os.remove(t)
        except Exception:
            pass
    if freed > 1048576:
        log(f"فایل‌های مرورگر قدیمی پاک شد ({freed // 1048576} MB آزاد شد)")


# ------------------------------------------------------- job processing
JOBS = queue.Queue()
PENDING = {}


def download_video(cfg, job):
    size = job.get("size") or 0
    if size <= MAX_BOT_API_FILE:
        r = api(tg_base(cfg), "getFile", {"file_id": job["file_id"]})
        if r.get("ok"):
            fp = r["result"]["file_path"]
            ext = os.path.splitext(fp)[1] or ".mp4"
            dest = os.path.join(WORK_DIR, "dl" + ext)
            url = f"https://api.telegram.org/file/bot{cfg['tg_token']}/{fp}"
            with urllib.request.urlopen(url, timeout=600) as resp, open(dest, "wb") as out:
                shutil.copyfileobj(resp, out, 1 << 20)
            return dest
        if "too big" not in r.get("description", "").lower():
            raise RuntimeError(f"getFile: {r.get('description')}")
    if not (cfg["api_id"] and cfg["api_hash"]):
        raise RuntimeError("حجم فیلم بیشتر از ۲۰ مگابایت است. api_id و api_hash را در پنل وارد کنید.")
    ensure_pyrogram()
    path = asyncio.run(mtproto_download(cfg, job["file_id"]))
    if not path:
        raise RuntimeError("دانلود MTProto ناموفق بود")
    return path


SPLIT_PART = 45 * 1024 * 1024


def split_file(path, part_size=SPLIT_PART):
    parts = []
    base = os.path.basename(path)
    with open(path, "rb") as f:
        i = 1
        while True:
            cp = os.path.join(os.path.dirname(path), f"{base}.{i:03d}")
            written = 0
            with open(cp, "wb") as out:
                while written < part_size:
                    buf = f.read(min(8 << 20, part_size - written))
                    if not buf:
                        break
                    out.write(buf)
                    written += len(buf)
            if written == 0:
                os.remove(cp)
                break
            parts.append((cp, os.path.basename(cp)))
            i += 1
    os.remove(path)
    return parts


TRANSCODE_OVER = 300 * 1024 * 1024  # بالاتر از این حجم، ابتدا فیلم با H.264 کوچک می‌شود


def transcode(src, out_path, crf="28"):
    """فشرده‌سازی تصویری با H.264 و CRF 28: رزولوشن ثابت، کاهش حجم بیشتر با افت کیفیت قابل‌قبول."""
    if not shutil.which("ffmpeg"):
        log("ffmpeg پیدا نشد؛ فیلم بدون کوچک‌سازی ارسال می‌شود")
        return src
    cmd = ["ffmpeg", "-y", "-hide_banner", "-loglevel", "error", "-i", src,
           "-c:v", "libx264", "-preset", "fast", "-crf", crf,
           "-c:a", "aac", "-b:a", "128k", "-movflags", "+faststart", out_path]
    r = subprocess.run(cmd)
    if r.returncode != 0 or not os.path.exists(out_path) or os.path.getsize(out_path) >= os.path.getsize(src):
        log("فشرده‌سازی فیلم ناموفق یا بی‌فایده بود؛ فایل اصلی استفاده می‌شود")
        if os.path.exists(out_path):
            os.remove(out_path)
        return src
    log(f"فیلم فشرده شد: {os.path.getsize(src) // 1048576}MB → {os.path.getsize(out_path) // 1048576}MB")
    return out_path


def run_job(job):
    cfg = load_cfg()
    chat = job["chat_id"]
    name = clean_name(job["name"]) or "video"
    subs = sorted(load_subs())
    mode = cfg.get("web_mode", "big")
    # a file over ~50 MB cannot go through the Soroush bot; with personal-account mode on, the bot is not needed
    need_bot = False  # فقط حساب شخصی سروش استفاده می‌شود؛ توکن ربات سروش لازم نیست
    if need_bot and not cfg["sp_token"]:
        tg_say(cfg, chat, "❌ توکن سروش در پنل وارد نشده.")
        return
    if need_bot and not subs:
        tg_say(cfg, chat, "هنوز هیچ کاربری ربات سروش را شروع نکرده است.")
        return
    shutil.rmtree(WORK_DIR, ignore_errors=True)
    os.makedirs(WORK_DIR)
    size = job.get("size") or 0
    free = shutil.disk_usage(WORK_DIR).free
    stream = bool(size and free < size * 2.1)
    if stream:
        if free < size * 1.15:
            raise RuntimeError(f"فضای دیسک کم است: آزاد {free // 1048576}MB، لازم حدود {int(size * 1.15) // 1048576}MB")
        tg_say(cfg, chat, "ℹ️ فضای دیسک محدود است؛ زیپ همزمان با پاک شدن فیلم انجام می‌شود (کمی کندتر).")

    tg_say(cfg, chat, "⬇️ دانلود فیلم از تلگرام شروع شد...")
    src = download_video(cfg, job)
    crf = str(job.get("crf") or "").strip()
    if crf == "0":
        log("فشرده‌سازی تصویری انتخاب نشده؛ فیلم بدون تغییر")
    elif crf.isdigit() or os.path.getsize(src) > TRANSCODE_OVER:
        crf = crf if crf.isdigit() else "28"
        tg_say(cfg, chat, f"🎞 در حال فشرده‌سازی تصویری (CRF {crf})...")
        new = transcode(src, os.path.join(WORK_DIR, "small.mp4"), crf)
        if new != src:
            os.remove(src)
            src = new
    ext = os.path.splitext(src)[1] or ".mp4"
    zip_name = f"{name}.zip"
    zip_path = os.path.join(WORK_DIR, zip_name)
    tg_say(cfg, chat, "📦 در حال ساخت زیپ...")
    make_zip(src, f"{name}{ext}", zip_path, cfg["zip_password"] or "hamid", stream)
    zsize = os.path.getsize(zip_path)
    mb = zsize / 1048576
    big = zsize > SP_BOT_LIMIT
    use_web = True  # همه‌ی فایل‌ها با حساب شخصی سروش ارسال می‌شوند
    web_failed = False
    if use_web:
        tg_say(cfg, chat, f"👤 «{zip_name}» ({mb:.1f} MB) آماده شد؛ ارسال با حساب شخصی سروش...")
        try:
            if not (cfg.get("sp_session") and cfg.get("sp_dest_id")):
                raise RuntimeError("حساب شخصی سروش یا چت مقصد در پنل (👤 حساب سروش) تنظیم نشده")
            SPUSER.upload(zip_path, job["caption"])
            tg_say(cfg, chat, f"✅ فایل در «{cfg.get('sp_dest_name') or 'مقصد'}» ارسال شد.")
        except Exception as e:
            log(f"ارسال با حساب شخصی: {type(e).__name__}: {e}")
            tg_say(cfg, chat, f"❌ ارسال با حساب شخصی: {str(e)[:300]}")
            web_failed = True
    if web_failed:
        return
    web_ok = use_web and not web_failed
    if big and web_ok:
        return
    parts = [(zip_path, zip_name)]
    if big:
        if not subs or not cfg["sp_token"]:
            tg_say(cfg, chat, "❌ ارسال با حساب شخصی ناموفق بود و ربات سروش/کاربر هم تنظیم نیست.")
            return
        tg_say(cfg, chat, "✂️ فایل به بخش‌های ۴۵ مگابایتی تقسیم و با ربات ارسال می‌شود...")
        parts = split_file(zip_path)
    n = len(parts)
    tg_say(cfg, chat, f"📤 {n} فایل ({mb:.1f} MB) آماده شد؛ ارسال برای {len(subs)} کاربر...")
    dead, ok, fail = set(), 0, 0
    for idx, (ppath, pname) in enumerate(parts, 1):
        cap = job["caption"] or ""
        if n > 1:
            cap = (cap + "\n" if cap else "") + f"بخش {idx} از {n}"
        fid = None
        for sid in subs:
            if sid in dead:
                continue
            r, fid = sp_send(cfg, sid, cap, ppath, pname, fid)
            if r.get("ok"):
                ok += 1
            else:
                fail += 1
                log(f"ارسال {pname} به {sid} ناموفق: {r.get('description')}")
                if r.get("_status") in (400, 403):
                    remove_sub(sid)
                    dead.add(sid)
        if n > 1:
            tg_say(cfg, chat, f"✅ بخش {idx} از {n} ارسال شد")
    msg = f"✅ ارسال شد: {ok}\n❌ ناموفق: {fail}"
    if n > 1:
        msg += f"\n\nℹ️ همهٔ بخش‌ها را در یک پوشه بریز و با ZArchiver/7-Zip فایل «{zip_name}.001» را باز کن."
    tg_say(cfg, chat, msg)


def job_loop():
    while True:
        job = JOBS.get()
        try:
            run_job(job)
        except Exception as e:
            log(f"خطا در کار: {e}")
            tg_say(load_cfg(), job["chat_id"], f"❌ خطا: {str(e)[:300]}")
        finally:
            shutil.rmtree(WORK_DIR, ignore_errors=True)


# ------------------------------------------------------- Telegram / Soroush polling
def handle_tg(u, cfg):
    msg = u.get("message")
    if not msg:
        return
    chat = msg["chat"]["id"]
    uid = str((msg.get("from") or {}).get("id", ""))
    if not cfg["admin_id"]:
        tg_say(cfg, chat, f"آیدی عددی شما: {uid}\nاین را در پنل (admin_id) وارد کنید.")
        return
    if uid != str(cfg["admin_id"]):
        return

    media = msg.get("video")
    doc = msg.get("document")
    if not media and doc and (doc.get("mime_type") or "").startswith("video/"):
        media = doc
    if media:
        PENDING[uid] = {"file_id": media["file_id"], "size": media.get("file_size") or 0,
                        "caption": msg.get("caption") or ""}
        tg_say(cfg, chat, "📝 اسم این فیلم چی باشه؟ (مثلاً 50)\nبرای انصراف: /cancel")
        return

    text = (msg.get("text") or "").strip()
    if text == "/cancel":
        PENDING.pop(uid, None)
        tg_say(cfg, chat, "لغو شد.")
        return
    p = PENDING.get(uid)
    if not p or not text or text.startswith("/"):
        tg_say(cfg, chat, "یک فیلم برای من بفرستید.")
        return
    if not clean_name(text):
        tg_say(cfg, chat, "اسم نامعتبر است، دوباره بفرستید.")
        return
    PENDING.pop(uid, None)
    JOBS.put({**p, "name": text, "chat_id": chat})
    tg_say(cfg, chat, f"🚀 «{clean_name(text)}.zip» در صف قرار گرفت. (صف: {JOBS.qsize()})")


def tg_poll_loop():
    offset, cleaned = None, None
    while True:
        cfg = load_cfg()
        if not cfg["tg_token"]:
            time.sleep(3)
            continue
        if cleaned != cfg["tg_token"]:
            api(tg_base(cfg), "deleteWebhook", {})
            cleaned, offset = cfg["tg_token"], None
        payload = {"timeout": 25, "allowed_updates": ["message"]}
        if offset:
            payload["offset"] = offset
        r = api(tg_base(cfg), "getUpdates", payload, timeout=45)
        if not r.get("ok"):
            log_once("tg", f"تلگرام getUpdates: {r.get('description')}")
            time.sleep(5)
            continue
        _log_seen.pop("tg", None)
        for u in r.get("result", []):
            offset = u["update_id"] + 1
            try:
                handle_tg(u, cfg)
            except Exception as e:
                log(f"خطا در پیام تلگرام: {e}")


def handle_sp(u, cfg):
    msg = u.get("message")
    if not msg or not msg.get("chat"):
        return
    cid = str(msg["chat"]["id"])
    text = (msg.get("text") or "").strip()
    if text.startswith("/stop"):
        remove_sub(cid)
        api(sp_base(cfg), "sendMessage", {"chat_id": cid, "text": "لغو شد. دیگر فیلمی دریافت نخواهید کرد."})
        return
    add_subs([cid])
    if text.startswith("/start"):
        api(sp_base(cfg), "sendMessage", {
            "chat_id": cid,
            "text": "سلام! ✅ ثبت شدید. فیلم‌های جدید برایتان ارسال می‌شود.\nبرای لغو: /stop"})


def sp_poll_loop():
    offset, cleaned = None, None
    while True:
        cfg = load_cfg()
        if not cfg["sp_token"]:
            time.sleep(3)
            continue
        if cleaned != cfg["sp_token"]:
            api(sp_base(cfg), "deleteWebhook", {})
            cleaned, offset = cfg["sp_token"], None
        t0 = time.time()
        payload = {"timeout": 20}
        if offset:
            payload["offset"] = offset
        r = api(sp_base(cfg), "getUpdates", payload, timeout=45)
        if not r.get("ok"):
            log_once("sp", f"سروش getUpdates: {r.get('description')}")
            time.sleep(5)
            continue
        _log_seen.pop("sp", None)
        for u in r.get("result", []) or []:
            if "update_id" in u:
                offset = u["update_id"] + 1
            try:
                handle_sp(u, cfg)
            except Exception as e:
                log(f"خطا در پیام سروش: {e}")
        if time.time() - t0 < 1:
            time.sleep(1.5)


# ------------------------------------------------------- web panel
CSS = """body{font-family:sans-serif;background:#111;color:#eee;margin:0;padding:12px;max-width:640px;margin:auto}
h2{margin:8px 0}.card{background:#1d1d22;border-radius:12px;padding:12px;margin:10px 0}
input,textarea{width:100%;box-sizing:border-box;background:#2a2a31;color:#eee;border:1px solid #444;
border-radius:8px;padding:10px;margin:4px 0 10px;font-size:15px}
button{background:#3b82f6;color:#fff;border:0;border-radius:8px;padding:10px 16px;font-size:15px}
.row{display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid #2c2c33}
pre{white-space:pre-wrap;font-size:12px;direction:ltr;text-align:left;max-height:300px;overflow:auto}
label{font-size:13px;color:#aaa}"""


def status_rows():
    cfg = load_cfg()
    rows = []

    def chk(label, base, token):
        if not token:
            rows.append((label, "❌ توکن وارد نشده"))
            return
        r = api(base, "getMe", {}, timeout=10)
        if r.get("ok"):
            u = (r.get("result") or {}).get("username") or (r.get("result") or {}).get("name") or ""
            rows.append((label, f"✅ وصل است {('@' + u) if u else ''}"))
        else:
            rows.append((label, f"❌ {r.get('description')}"))

    chk("ربات تلگرام", tg_base(cfg), cfg["tg_token"])
    chk("ربات سروش", sp_base(cfg), cfg["sp_token"])
    rows.append(("MTProto (فایل بالای ۲۰MB)", STATE["mt"] if cfg["api_id"] and cfg["api_hash"]
                 else "⚠️ api_id/api_hash وارد نشده"))
    rows.append(("حساب شخصی سروش (فایل بالای ۵۰MB)",
                 ("✅ وارد شده" if cfg["sp_session"] else "❌ وارد نشده")
                 + (f" | مقصد: {cfg['sp_dest_name']}" if cfg["sp_dest_id"] else " | مقصد ❌")))
    rows.append(("ادمین", cfg["admin_id"] or "⚠️ هنوز تنظیم نشده"))
    rows.append(("کاربران سروش", str(len(load_subs()))))
    try:
        free = shutil.disk_usage(BASE_DIR).free // 1048576
        rows.append(("فضای آزاد دیسک", f"{free} MB"))
    except Exception:
        pass
    fast = shutil.which("zip") or shutil.which("7zz") or (os.path.exists(SEVENZ) and SEVENZ)
    rows.append(("ابزار zip", "✅ سریع آماده است" if fast else "⚠️ نیست (زیپ پایتونی، کندتر)"))
    return rows


def page():
    cfg = load_cfg()
    saved = lambda k: "✅ ذخیره شده (برای تغییر، مقدار جدید بنویس)" if cfg[k] else "وارد نشده"
    st = "".join(f"<div class=row><span>{html.escape(a)}</span><span>{html.escape(b)}</span></div>"
                 for a, b in status_rows())
    return f"""<!doctype html><html dir=rtl lang=fa><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>پنل</title><style>{CSS}</style></head><body>
<h2>📊 وضعیت</h2><div class=card>{st}<p><a style="color:#8ab4ff" href="/">🔄 بروزرسانی</a></p></div>
<h2>👤 حساب شخصی سروش</h2><div class=card><a style="color:#8ab4ff" href="/web">ورود به حساب و انتخاب چت مقصد (برای فایل بالای ۵۰MB)</a></div>
<h2>⚙️ تنظیمات</h2><form class=card method=post action=/save>
<label>توکن ربات تلگرام — {saved('tg_token')}</label><input name=tg_token autocomplete=off>
<label>توکن ربات سروش — {saved('sp_token')}</label><input name=sp_token autocomplete=off>
<label>api_id — {saved('api_id')}</label><input name=api_id autocomplete=off>
<label>api_hash — {saved('api_hash')}</label><input name=api_hash autocomplete=off>
<label>آیدی عددی ادمین (تلگرام)</label><input name=admin_id value="{html.escape(cfg['admin_id'])}">
<label>رمز زیپ</label><input name=zip_password value="{html.escape(cfg['zip_password'])}">
<label>ارسال با حساب شخصی سروش</label><select name=web_mode style="width:100%;padding:10px;margin:4px 0 10px;background:#2a2a31;color:#eee;border-radius:8px">
<option value=big{' selected' if cfg['web_mode'] == 'big' else ''}>فقط فایل بالای ۵۰MB</option>
<option value=always{' selected' if cfg['web_mode'] == 'always' else ''}>همیشه (علاوه بر ربات)</option>
<option value=off{' selected' if cfg['web_mode'] == 'off' else ''}>خاموش</option></select>
<button>ذخیره</button></form>
<form class=card method=post action=/mtest><label>تست اتصال MTProto (بعد از ذخیره api_id و api_hash)</label>
<button>تست MTProto</button></form>
<form class=card method=post action=/subs><label>افزودن دستی آیدی کاربران سروش (با کاما یا خط جدید)</label>
<textarea name=ids rows=3></textarea><button>افزودن</button></form>
<h2>📜 گزارش</h2><div class=card><pre>{html.escape(chr(10).join(LOG))}</pre></div>
</body></html>"""


WEB_HTML = """<!doctype html><html dir=rtl lang=fa><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><title>حساب سروش</title><style>__CSS__
button{margin:3px 2px}#msg{color:#fc6;font-size:13px;min-height:18px;margin-top:6px}</style></head><body>
<h2>👤 حساب شخصی سروش</h2>
<div class=card><div id=st>...</div><div id=pr style="font-size:13px;color:#8f8"></div>
<a style="color:#8ab4ff" href="/">⬅ پنل</a></div>
<div class=card><b>۱) ورود</b><br><label>شماره موبایل (مثل 09123456789)</label><input id=ph inputmode=tel>
<button onclick="act('send_code',{phone:ph.value})">📨 ارسال کد</button>
<label>کد تأیید</label><input id=cd inputmode=numeric>
<div id=pwbox style="display:none"><label>رمز دو مرحله‌ای</label><input id=pw type=password autocomplete=off></div>
<button onclick="act('sign_in',{code:cd.value,password:pw.value})">✅ ورود</button><div id=msg></div></div>
<div class=card><b>۲) چت مقصد</b><div id=dest style="color:#aaa;font-size:13px"></div>
<button onclick="act('dialogs')">📋 نمایش چت‌ها</button><div id=list></div></div>
<div class=card><b>۳) ابزار</b><br><button onclick="act('test')">🧪 ارسال فایل تست به مقصد</button>
<button onclick="if(confirm('از حساب خارج شوم؟'))act('logout')">🚪 خروج از حساب</button></div>
<script>
const $=id=>document.getElementById(id);
async function act(a,x){$('msg').textContent='⏳ صبر کن...';
 try{const r=await fetch('/web/act',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},
 body:new URLSearchParams(Object.assign({a:a},x||{}))});const j=await r.json();$('msg').textContent=j.msg||'';
 if(j.need_password)$('pwbox').style.display='block';if(j.chats)showChats(j.chats);stat()}catch(e){$('msg').textContent='خطای ارتباط'}}
function showChats(l){const box=$('list');box.innerHTML='';l.forEach(c=>{const b=document.createElement('button');
 b.textContent=c.name;b.style.cssText='display:block;width:100%;margin:4px 0;text-align:right';
 b.onclick=()=>act('set_dest',{id:c.id,name:c.name});box.appendChild(b)})}
async function stat(){try{const j=await (await fetch('/web/status')).json();
 $('st').textContent=j.logged?'✅ وارد شده':'❌ وارد نشده';$('pr').textContent=j.busy?('در حال آپلود: '+j.progress):'';
 $('dest').textContent='مقصد فعلی: '+(j.dest||'—')}catch(e){}}
stat();setInterval(stat,3000);
</script></body></html>"""


def web_page():
    return WEB_HTML.replace("__CSS__", CSS)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _authed(self):
        key = load_cfg()["panel_key"]
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        if q.get("k", [""])[0] == key:
            return "set"
        c = http.cookies.SimpleCookie(self.headers.get("Cookie", ""))
        if "k" in c and c["k"].value == key:
            return "ok"
        return None

    def _send(self, code, body, extra=None, ctype="text/html; charset=utf-8"):
        b = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def _redirect(self):
        self.send_response(303)
        self.send_header("Location", "/")
        self.end_headers()

    def _json(self, obj):
        self._send(200, json.dumps(obj, ensure_ascii=False), ctype="application/json; charset=utf-8")

    def do_GET(self):
        a = self._authed()
        if not a:
            return self._send(403, "forbidden")
        extra = [("Set-Cookie", f"k={load_cfg()['panel_key']}; Path=/; HttpOnly")] if a == "set" else []
        path = urllib.parse.urlparse(self.path).path
        if path == "/web/status":
            cfg = load_cfg()
            return self._json({"logged": bool(cfg["sp_session"]), "dest": cfg["sp_dest_name"],
                               "busy": SPUSER.busy, "progress": SPUSER.progress})
        if path == "/web":
            return self._send(200, web_page(), extra)
        self._send(200, page(), extra)

    def _web_act(self, get):
        a, out = get("a"), {"ok": True, "msg": ""}
        try:
            if a == "send_code":
                out["msg"] = SPUSER.send_code(get("phone"))
            elif a == "sign_in":
                if SPUSER.sign_in(get("code"), get("password")) == "need_password":
                    out.update(msg="رمز دو مرحله‌ای لازم است؛ رمز را بنویس و دوباره «ورود» بزن", need_password=True)
                else:
                    out["msg"] = "✅ وارد شدی. حالا «نمایش چت‌ها» را بزن."
            elif a == "dialogs":
                out["chats"], out["msg"] = SPUSER.dialogs(), "یک چت را انتخاب کن (فقط یک بار لازم است)"
            elif a == "set_dest":
                cfg = load_cfg()
                cfg["sp_dest_id"], cfg["sp_dest_name"] = get("id"), get("name")[:60]
                save_cfg(cfg)
                out["msg"] = f"✅ مقصد ذخیره شد: {get('name')}"
            elif a == "test":
                cfg = load_cfg()
                if not (cfg["sp_session"] and cfg["sp_dest_id"]):
                    raise RuntimeError("اول وارد شو و چت مقصد را انتخاب کن")
                tp = os.path.join(BASE_DIR, "sp_test.txt")
                with open(tp, "w", encoding="utf-8") as f:
                    f.write("test\n")
                try:
                    SPUSER.upload(tp, "")
                finally:
                    os.remove(tp)
                out["msg"] = "✅ فایل تست ارسال شد؛ داخل چت مقصد را ببین"
            elif a == "logout":
                SPUSER.logout()
                out["msg"] = "از حساب خارج شدی"
        except Exception as e:
            out = {"ok": False, "msg": f"❌ {type(e).__name__}: {str(e)[:250]}"}
        self._json(out)

    def do_POST(self):
        if not self._authed():
            return self._send(403, "forbidden")
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
        get = lambda k: (form.get(k, [""])[0]).strip()
        path = urllib.parse.urlparse(self.path).path
        if path == "/web/act":
            return self._web_act(get)
        if path == "/save":
            cfg = load_cfg()
            for k in ("tg_token", "sp_token", "api_id", "api_hash"):
                if get(k):
                    cfg[k] = get(k)
            cfg["admin_id"] = get("admin_id")
            cfg["zip_password"] = get("zip_password") or "hamid"
            cfg["web_mode"] = get("web_mode") if get("web_mode") in ("big", "always", "off") else "big"
            save_cfg(cfg)
            log("تنظیمات ذخیره شد")
        elif path == "/mtest":
            threading.Thread(target=run_mtest, daemon=True).start()
        elif path == "/subs":
            ids = re.split(r"[,\s]+", get("ids"))
            add_subs([i for i in ids if i])
            log(f"{len([i for i in ids if i])} آیدی اضافه شد")
        self._redirect()


def public_ip():
    for u in ("https://api.ipify.org", "https://ifconfig.me/ip"):
        try:
            with urllib.request.urlopen(u, timeout=6) as r:
                return r.read().decode().strip()
        except Exception:
            continue
    return "IP-SERVER"


def main():
    cfg = load_cfg()
    if not cfg["panel_key"]:
        cfg["panel_key"] = secrets.token_urlsafe(12)
        save_cfg(cfg)
    port = int(os.environ.get("SERVER_PORT") or os.environ.get("PORT") or 8080)
    threading.Thread(target=get_7z, daemon=True).start()
    threading.Thread(target=cleanup_old_browser, daemon=True).start()
    for fn in (tg_poll_loop, sp_poll_loop, job_loop):
        threading.Thread(target=fn, daemon=True).start()
    try:
        srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    except OSError as e:
        log(f"❌ باز کردن پورت {port} ممکن نشد: {e}")
        while True:
            time.sleep(60)
    ip = public_ip()
    log("=" * 40)
    log(f"آدرس پنل: http://{ip}:{port}/?k={cfg['panel_key']}")
    log("=" * 40)
    srv.serve_forever()


if __name__ == "__main__":
    main()
