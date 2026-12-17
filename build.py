#!/usr/bin/env python3
"""勤務表ページの埋め込みデータ（pdata）を作り直す。

使い方: python3 build.py <DBの書き出しフォルダ> <HTML> [<HTML> ...]
DBの書き出しフォルダには doctors/ shifts/ absences/ closures/ の JSON（1件1ファイル）を置く。
時給・帰った時間・超過などは勤務表（index.html）には入れない。
社労士さん用の kyuyo.html には、給与集計だけを社労士さんのコード（meta/codes.sharoushi）で暗号化して入れる。
応援医（publicHidden）の勤務は本人のアクセスコード（doctors.secretCode）で、
院長・副院長・スタッフ用の全員分（＋変更ログ）は meta/codes の director・vice・staff のコードで、それぞれ暗号化して入れる。
"""
import base64, datetime, glob, hashlib, json, os, re, sys

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except ImportError:  # 自動更新の環境に無ければ入れる
    os.system(f"{sys.executable} -m pip install -q --break-system-packages cryptography")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ITER = 200000
EDIT_URL = "https://claude.ai/artifact/8QZeU1BT5pbi8eQe1JJrLR"
SLOT_ORDER = {"AM": 0, "PM": 1, "TUE_EVE": 2}


def load(db, col):
    out = []
    for f in sorted(glob.glob(os.path.join(db, col, "*.json"))):
        x = json.load(open(f, encoding="utf-8"))
        out.append(x.get("data", x) if isinstance(x, dict) else x)
    return out


def b64(b):
    return base64.b64encode(b).decode()


def encrypt(code, obj, doc_id):
    pt = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()
    salt = hashlib.sha256(("salt|" + doc_id + "|" + code).encode()).digest()[:16]
    key = hashlib.pbkdf2_hmac("sha256", code.encode(), salt, ITER, 32)
    iv = hashlib.sha256(("iv|" + code).encode() + pt).digest()[:12]  # 同じ内容なら同じ暗号文（変更判定のため）
    return {"s": b64(salt), "i": b64(iv), "c": b64(AESGCM(key).encrypt(iv, pt, None))}


def timespan(s):
    """途中から・途中までの勤務の時間帯。開始と時間があれば「9:00〜11:00」、開始だけなら「17:15」。"""
    st = str(s.get("startTime") or "")
    try:
        h, m = map(int, st.split(":"))
        hrs = float(s.get("hours") or 0)
        if hrs > 0:
            end = h * 60 + m + round(hrs * 60)
            return f"{h}:{m:02d}〜{end // 60}:{end % 60:02d}"
    except ValueError:
        pass
    return st


def decrypt(code, blob):
    pt = None
    try:
        salt = base64.b64decode(blob["s"])
        key = hashlib.pbkdf2_hmac("sha256", code.encode(), salt, ITER, 32)
        pt = AESGCM(key).decrypt(base64.b64decode(blob["i"]), base64.b64decode(blob["c"]), None)
    except Exception:
        return None
    return json.loads(pt)


def old_state(old, meta):
    """前回の勤務表から（日付, 枠, 医師ID）の全件と変更ログを復元する。院長用の鍵の中身を院長コードで開く。"""
    code = str(meta.get("director") or "").strip().upper()
    if not code or not old:
        return None, None
    want = b64(hashlib.sha256(("salt|staff-director|" + code).encode()).digest()[:16])
    for b in old.get("secret") or []:
        if b.get("s") == want:
            P = decrypt(code, b)
            if P is None:
                return None, None
            full = {(x[0], x[1], x[2]) for x in old.get("shifts") or [] if x[2] != "_support"}
            full |= {(x[0], x[1], x[2]) for x in P.get("shifts") or [] if len(x) < 4}  # 仮は比べない
            return full, P.get("log")
    return None, None


def changelog(old_full, old_log, shifts, docs, today, now_jst):
    """前回と今回を比べて「追加・交代・取消」をログに足す（今日以降の勤務だけ）。"""
    log = list(old_log or [])
    if old_full is not None:
        new_full = {(s["date"], s["slot"], s["doctorId"]) for s in shifts if not s.get("tentative")}
        t = today.isoformat()
        gone = sorted(x for x in old_full - new_full if x[0] >= t)
        came = sorted(x for x in new_full - old_full if x[0] >= t)
        name = lambda i: (docs.get(i) or {}).get("name", "?")
        at = now_jst.strftime("%Y-%m-%dT%H:%M")
        for key in sorted({(x[0], x[1]) for x in gone + came}, key=lambda k: (k[0], SLOT_ORDER[k[1]])):
            r = [x[2] for x in gone if (x[0], x[1]) == key]
            a = [x[2] for x in came if (x[0], x[1]) == key]
            while r and a:
                log.append({"at": at, "d": key[0], "s": key[1], "t": "chg", "a": name(a.pop(0)), "b": name(r.pop(0))})
            log += [{"at": at, "d": key[0], "s": key[1], "t": "add", "a": name(i)} for i in a]
            log += [{"at": at, "d": key[0], "s": key[1], "t": "del", "b": name(i)} for i in r]
    keep = (now_jst - datetime.timedelta(days=45)).strftime("%Y-%m-%dT%H:%M")
    return [e for e in log if e.get("at", "") >= keep][-120:]


def build(db, old=None, seed=None):
    now_jst = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=9)))
    jst = now_jst.date()
    first = jst.replace(day=1)
    base = (first - datetime.timedelta(days=1)).replace(day=1).isoformat()  # 前の月の1日

    docs = {d["id"]: d for d in load(db, "doctors")}
    shifts = [s for s in load(db, "shifts") if s.get("date", "") >= base and s.get("doctorId") in docs
              and s.get("slot") in SLOT_ORDER]
    shifts.sort(key=lambda s: (s["date"], SLOT_ORDER[s["slot"]]))
    hidden = lambda d: bool(d.get("publicHidden"))

    tent = lambda s: bool(s.get("tentative"))  # 仮押さえ：院長・副院長・スタッフにだけ「仮」で見せる
    pub = [s for s in shifts if not s.get("hidden") and not hidden(docs[s["doctorId"]]) and not tent(s)]
    used = {s["doctorId"] for s in pub}
    ordered = sorted(docs.values(), key=lambda d: (d.get("order", 0), d.get("name", "")))
    doctors = [{"id": d["id"], "name": d["name"], "color": d.get("color") or "#2F6F62"}
               for d in ordered if not hidden(d) and (d.get("active", True) is not False or d["id"] in used)]

    absences = []
    for a in sorted(load(db, "absences"), key=lambda x: x.get("date", "")):
        if a.get("date", "") < base:
            continue
        for w in ("director", "vice", "viceExtra"):
            for p in a.get(w) or []:
                absences.append([a["date"], w, p])
    closed = [[c["date"], c.get("note") or "休診"] for c in sorted(load(db, "closures"), key=lambda x: x.get("date", ""))
              if c.get("date", "") >= base]

    secret = []
    pubd = lambda d: {"id": d["id"], "name": d["name"], "color": d.get("color") or "#2F6F62"}
    hid_docs = [d for d in ordered if hidden(d)]
    # 応援医本人：自分の勤務だけ
    for d in hid_docs:
        code = str(d.get("secretCode") or "").strip().upper()
        if not code:
            continue
        mine = [[s["date"], s["slot"], d["id"]] for s in shifts if s["doctorId"] == d["id"]]
        secret.append(encrypt(code, {"kind": "doctor", "doctors": [pubd(d)], "shifts": mine}, d["id"]))
    # 院長・副院長：非常勤に隠している勤務（応援医＋日ごとの非公開）をすべて
    meta = {}
    for m in load(db, "meta"):
        if m.get("id") == "codes" or "director" in m or "vice" in m or "staff" in m:
            meta.update(m)
    old_full, old_log = old_state(old, meta)
    if old_log is None and seed is not None:
        old_log = seed
    log = changelog(old_full, old_log, shifts, docs, jst, now_jst)
    staff_shifts = [[s["date"], s["slot"], s["doctorId"]] + (["仮"] if tent(s) else []) for s in shifts
                    if hidden(docs[s["doctorId"]]) or s.get("hidden") or tent(s)]
    # 初勤務：その先生のいちばん最初の勤務が今日以降なら「初」。院長とスタッフ（リーダー）の合言葉にだけ入れる
    earliest = {}
    for s in load(db, "shifts"):
        if s.get("doctorId") in docs and s.get("slot") in SLOT_ORDER and s.get("date"):
            k = (s["date"], SLOT_ORDER[s["slot"]])
            if s["doctorId"] not in earliest or k < earliest[s["doctorId"]][0]:
                earliest[s["doctorId"]] = (k, s["slot"])
    first = sorted([k[0], slot, i] for i, (k, slot) in earliest.items() if k[0] >= jst.isoformat())
    for key, label in (("director", "院長"), ("vice", "副院長"), ("staff", "スタッフ")):
        code = str(meta.get(key) or "").strip().upper()
        if code:
            blob = {"kind": "staff", "label": label, "doctors": [pubd(d) for d in hid_docs], "shifts": staff_shifts,
                    "log": log, "short": key != "staff"}  # 不足一覧は院長・副院長だけ
            if key != "vice" and first:
                blob["first"] = first
            if key == "director":  # 院長だけ、時給・入力用の院長アプリへのボタンを出す（院長のログインが必要なページ）
                blob["edit"] = EDIT_URL
            secret.append(encrypt(code, blob, "staff-" + key))

    return {"app": "doctor-shift-public", "doctors": doctors,
            "shifts": sorted([[s["date"], s["slot"], s["doctorId"]] + ([timespan(s)] if s.get("startTime") else []) for s in pub] +
                             [[s["date"], s["slot"], "_support"] for s in shifts if s not in pub and not tent(s)],  # 応援医・非公開は名前なし
                             key=lambda x: (x[0], SLOT_ORDER[x[1]])),
            "absences": absences, "closed": closed, "secret": secret}


# ===== 社労士さん用の給与ページ（kyuyo.html）=====
# 院長アプリの「給与集計」と同じ計算。meta/codes の sharoushi のコードで暗号化して入れる。
BONUS_YEN = {"kyubo": 2000, "toujitsu": 5000}


def _num(v, fb=0):
    try:
        return float(v) if v not in (None, "") else fb
    except (TypeError, ValueError):
        return fb


def _wages(doc, key):
    wam = _num(doc.get("wageWeekdayAM"), _num(doc.get("wageAM")))
    wpm = _num(doc.get("wageWeekdayPM"), _num(doc.get("wagePM")))
    w = {"wageWeekdayAM": wam, "wageWeekdayPM": wpm, "wageSatAM": _num(doc.get("wageSatAM"), wam),
         "wageSatPM": _num(doc.get("wageSatPM"), wpm), "wageTuesEve": _num(doc.get("wageTuesEve"), wpm)}
    for h in sorted([h for h in (doc.get("wageHistory") or []) if re.match(r"^\d{4}-\d{2}-\d{2}$", str(h.get("from", "")))],
                    key=lambda h: h["from"]):
        if h["from"] <= key:
            w = {k: _num(h.get(k)) for k in w}
    return w


def _pay_line(s, doc):
    d = datetime.date.fromisoformat(s["date"]); sat = d.weekday() == 5; slot = s["slot"]
    w = _wages(doc, s["date"])
    base = w["wageTuesEve"] if slot == "TUE_EVE" else (w["wageSatAM"] if sat else w["wageWeekdayAM"]) if slot == "AM" else (w["wageSatPM"] if sat else w["wageWeekdayPM"])
    b = s.get("bonus") if s.get("bonus") in BONUS_YEN else ""
    by = (_num(s.get("bonusYen")) or BONUS_YEN[b]) if b else 0
    once = by if b == "toujitsu" else 0  # 当日緊急は1回いくら（時給・超過には足さない）。急募は時給に上乗せ
    wage = base + (by - once) if base else 0
    h = _num(s.get("hours")) if _num(s.get("hours")) > 0 else (3 if slot == "AM" else 1.5 if slot == "TUE_EVE" else 2 if sat else 3)
    flat = _num(s.get("flatFee")) if _num(s.get("flatFee")) > 0 else 0
    ot = 0 if flat else _num(s.get("overtimeHours"))
    reg = flat or h * wage + once
    return {"d": s["date"], "s": slot, "h": h, "w": wage, "reg": round(reg), "ot": ot, "otp": round(ot * wage), "flat": bool(flat),
            "out": s.get("outTime") or "", "bonus": ({"kyubo": "急募", "toujitsu": "当日緊急"}.get(b, "") + (f" +¥{int(once):,}" if once and not flat else ""))}


def _pay_month_range(y, m):
    py, pm = (y, m - 1) if m > 1 else (y - 1, 12)
    return datetime.date(py, pm, 21).isoformat(), datetime.date(y, m, 20).isoformat()


def build_pay(db):
    docs = {d["id"]: d for d in load(db, "doctors")}
    shifts = [s for s in load(db, "shifts") if s.get("doctorId") in docs and s.get("slot") in SLOT_ORDER and not s.get("tentative")]
    if not shifts:
        return {"months": []}
    jst = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=9))).date()
    first = min(s["date"] for s in shifts)
    fy, fm, fd = map(int, first.split("-"))
    y, m = (fy, fm + 1) if fd > 20 else (fy, fm)
    if m > 12: y, m = y + 1, 1
    cy, cm = (jst.year, jst.month + 1) if jst.day > 20 else (jst.year, jst.month)
    if cm > 12: cy, cm = cy + 1, 1
    months = []
    while (y, m) <= (cy, cm):
        st_, en = _pay_month_range(y, m)
        rows = {}
        for s in sorted(shifts, key=lambda s: (s["date"], SLOT_ORDER[s["slot"]])):
            if st_ <= s["date"] <= en:
                doc = docs[s["doctorId"]]
                r = rows.setdefault(doc["id"], {"name": doc.get("name", ""), "o": doc.get("order", 0), "det": []})
                r["det"].append(_pay_line(s, doc))
        out = []
        for r in sorted(rows.values(), key=lambda r: (r["o"], r["name"])):
            det = r["det"]
            out.append({"name": r["name"], "n": len(det), "h": sum(x["h"] for x in det), "reg": sum(x["reg"] for x in det),
                        "ot": sum(x["ot"] for x in det), "otp": sum(x["otp"] for x in det), "det": det})
        months.append({"ym": f"{y}-{m:02d}", "start": st_, "end": en, "rows": out})
        y, m = (y, m + 1) if m < 12 else (y + 1, 1)
    return {"kind": "pay", "months": months}


def write_pay(db, path):
    if not os.path.exists(path):
        return
    meta = {}
    for mm in load(db, "meta"):
        if mm.get("id") == "codes" or "director" in mm:
            meta.update(mm)
    code = str(meta.get("sharoushi") or "").strip().upper()
    if not code:
        print(f"SKIP {path}（社労士さんのコード未設定）"); return
    pay = build_pay(db)
    blob = encrypt(code, pay, "pay-sharoushi")
    html = open(path, encoding="utf-8").read()
    m = PDATA.search(html)
    old = json.loads(m.group(2)) if m else {}
    if old.get("secret") == [blob]:
        print(f"NOCHANGE {path}"); return
    data = {"app": "doctor-pay-sharoushi", "secret": [blob], "updatedAt": datetime.datetime.now(datetime.timezone.utc).isoformat()}
    js = json.dumps(data, ensure_ascii=False).replace("<", "\\u003c")
    open(path, "w", encoding="utf-8").write(PDATA.sub(lambda mm: mm.group(1) + js + mm.group(3), html, count=1))
    print(f"CHANGED {path} months={len(pay['months'])}")


PDATA = re.compile(r'(<script type="application/json" id="pdata">)(.*?)(</script>)', re.S)


def main():
    args = sys.argv[1:]
    seed = None
    if "--seed" in args:  # 初回だけ：変更ログの初期値（JSON）
        i = args.index("--seed"); seed = json.load(open(args[i + 1], encoding="utf-8")); del args[i:i + 2]
    db, files = args[0], args[1:]
    m0 = PDATA.search(open(files[0], encoding="utf-8").read())
    new = build(db, json.loads(m0.group(2)) if m0 else None, seed)
    for path in files:
        html = open(path, encoding="utf-8").read()
        m = PDATA.search(html)
        old = json.loads(m.group(2)) if m else {}
        same = all(old.get(k, []) == new[k] for k in ("doctors", "shifts", "absences", "closed", "secret"))
        if same:
            print(f"NOCHANGE {path}")
            continue
        data = dict(new, updatedAt=datetime.datetime.now(datetime.timezone.utc).isoformat())
        js = json.dumps(data, ensure_ascii=False).replace("<", "\\u003c")
        open(path, "w", encoding="utf-8").write(PDATA.sub(lambda m: m.group(1) + js + m.group(3), html, count=1))
        print(f"CHANGED {path} shifts={len(new['shifts'])} secret={len(new['secret'])}")
    write_pay(db, os.path.join(os.path.dirname(os.path.abspath(files[0])), "kyuyo.html"))  # 社労士さん用（あれば）


if __name__ == "__main__":
    main()
