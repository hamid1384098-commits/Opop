#!/usr/bin/env python3
"""GitHub Actions runner: config را از Worker می‌گیرد، منطق main-19 را برای یک فایل اجرا می‌کند و تغییرات را برمی‌گرداند."""
import json, os, sys, urllib.request

W = os.environ["WORKER_URL"].rstrip("/")
TOK = os.environ["INTERNAL_TOKEN"]
HERE = os.path.dirname(os.path.abspath(__file__))


def api(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(W + path, data=data, method=method,
                               headers={"Authorization": "Bearer " + TOK,
                                        "Content-Type": "application/json",
                                        "User-Agent": "curl/8.5.0",
                                        "Accept": "*/*"})
    with urllib.request.urlopen(r, timeout=60) as resp:
        return json.loads(resp.read().decode())


def main():
    d = api("GET", "/internal/config")
    cfg = dict(d["config"])
    cfg.update({
        "tg_token": os.environ["TG_TOKEN"],
        "sp_token": os.environ.get("SP_TOKEN", ""),
        "api_id": os.environ["API_ID"],
        "api_hash": os.environ["API_HASH"],
        "admin_id": "",
    })
    with open(os.path.join(HERE, "config.json"), "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False)
    with open(os.path.join(HERE, "subs.json"), "w", encoding="utf-8") as f:
        json.dump(d["subs"], f)
    before = set(map(str, d["subs"]))

    job = {
        "file_id": os.environ["FILE_ID"],
        "size": int(os.environ["SIZE"]),
        "name": os.environ["NAME"],
        "caption": os.environ.get("CAPTION", ""),
        "chat_id": os.environ["CHAT_ID"],
        "crf": os.environ.get("CRF", ""),
        "job_id": os.environ.get("JOB_ID", ""),
    }

    # main-19.py در همین پوشه است؛ import آن فقط توابع را تعریف می‌کند و ربات را اجرا نمی‌کند
    import main19 as m

    status = 0
    try:
        m.run_job(job)
    except Exception as e:
        status = 1
        print("error:", e, flush=True)
        m.tg_say(m.load_cfg(), job["chat_id"], f"❌ خطا: {str(e)[:300]}")
    finally:
        removed = sorted(before - set(map(str, m.load_subs())))
        if removed:
            api("POST", "/internal/state", {"remove_subs": removed})
        jid = os.environ.get("JOB_ID", "")
        if jid:
            try:
                api("POST", "/internal/job_done", {"job_id": jid, "ok": status == 0, "msg": ""})
            except Exception as e:
                print("job_done error:", e, flush=True)
    sys.exit(status)


if __name__ == "__main__":
    main()
