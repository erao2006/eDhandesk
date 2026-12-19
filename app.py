import base64
import hashlib
import hmac
import json
import struct
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import requests
import streamlit as st

st.set_page_config(page_title="Live Desk", page_icon="📈", layout="centered",
                   initial_sidebar_state="collapsed")

BASE = "https://api.dhan.co/v2"
AUTH_URL = "https://auth.dhan.co/app/generateAccessToken"
UNDS = {"NIFTY": 13, "BANKNIFTY": 25, "SENSEX": 51, "FINNIFTY": 27, "MIDCPNIFTY": 442}

# Nifty 50 constituents -> Dhan NSE_EQ security IDs. Verify against Dhan's scrip master;
# the breadth card shows "N of 50" so a wrong or missing ID is visible.
NIFTY50 = {
    "RELIANCE": 2885, "TCS": 11536, "HDFCBANK": 1333, "ICICIBANK": 4963, "INFY": 1594,
    "BHARTIARTL": 10604, "SBIN": 3045, "ITC": 1660, "LT": 11483, "HINDUNILVR": 1394,
    "KOTAKBANK": 1922, "AXISBANK": 5900, "BAJFINANCE": 317, "MARUTI": 10999,
    "SUNPHARMA": 3351, "TITAN": 3506, "ASIANPAINT": 236, "ULTRACEMCO": 11532,
    "NTPC": 11630, "ONGC": 2475, "POWERGRID": 14977, "TATASTEEL": 3499, "WIPRO": 3787,
    "HCLTECH": 7229, "M&M": 2031, "ADANIPORTS": 15083, "ADANIENT": 25, "COALINDIA": 20374,
    "JSWSTEEL": 11723, "NESTLEIND": 17963, "BAJAJFINSV": 16675, "TECHM": 13538,
    "GRASIM": 1232, "HINDALCO": 1363, "CIPLA": 694, "DRREDDY": 881, "EICHERMOT": 910,
    "APOLLOHOSP": 157, "SBILIFE": 21808, "HDFCLIFE": 467, "TATACONSUM": 3432,
    "BAJAJ-AUTO": 16669, "SHRIRAMFIN": 4306, "TRENT": 1964, "BEL": 383, "ETERNAL": 5097,
    "JIOFIN": 18143, "TATAMOTORS": 3456, "INDUSINDBK": 5258,
}

# Approximate Nifty 50 weights (%). Update from NSE's monthly index factsheet.
HEAVY = {"HDFCBANK": 12.9, "ICICIBANK": 9.0, "RELIANCE": 8.1, "INFY": 4.9,
         "BHARTIARTL": 4.7, "LT": 4.0, "ITC": 3.5, "TCS": 3.4,
         "AXISBANK": 3.0, "SBIN": 2.9}

st.markdown("""
<style>
.block-container{padding-top:1.2rem;padding-bottom:3rem;max-width:560px}
.oc{width:100%;border-collapse:collapse;font-size:13px;font-variant-numeric:tabular-nums}
.oc th{font-weight:600;opacity:.6;font-size:11px;padding:4px 3px;text-align:right}
.oc td{padding:7px 4px;text-align:right;border-top:1px solid rgba(128,128,128,.25);white-space:nowrap}
.oc td.k{text-align:center;font-weight:700;background:rgba(128,128,128,.12)}
.oc tr.atm td.k{background:#2457d6;color:#fff}
.up{color:#1aa56a}.dn{color:#e0524f}
.pos{display:flex;justify-content:space-between;padding:8px 0;border-top:1px solid rgba(128,128,128,.25)}
.pos small{opacity:.6}
div[data-testid="stHorizontalBlock"]{flex-wrap:nowrap!important;gap:.5rem!important}
div[data-testid="stHorizontalBlock"]>div[data-testid="stColumn"],
div[data-testid="stHorizontalBlock"]>div[data-testid="column"]{min-width:0!important;flex:1 1 0!important;width:auto!important}
</style>
""", unsafe_allow_html=True)


# ---------------------------------------------------------------- password gate
def gate():
    pw = st.secrets.get("APP_PASSWORD", "")
    if not pw or st.session_state.get("ok"):
        return
    entered = st.text_input("Password", type="password")
    if entered and hmac.compare_digest(entered, str(pw)):
        st.session_state["ok"] = True
        st.rerun()
    elif entered:
        st.error("Wrong password.")
    st.stop()


#gate()


# ---------------------------------------------------------------- token management
@st.cache_resource
def _store():
    return {"token": str(st.secrets.get("DHAN_ACCESS_TOKEN", "")).strip(), "lock": threading.Lock(),
            "err": "", "renew_after": 0, "gen_after": 0}


RENEW_BELOW = 2 * 3600      # only try to renew in the last 2 hours of the 24h token
RENEW_COOLDOWN = 15 * 60    # after a failed renew, don't try again for 15 min
GEN_COOLDOWN = 150          # never attempt a login (TOTP) more than once per 2.5 min


def _jwt_exp(tok):
    try:
        p = tok.split(".")[1]
        p += "=" * (-len(p) % 4)
        return json.loads(base64.urlsafe_b64decode(p))["exp"]
    except Exception:
        return 0


def _totp(secret):
    key = base64.b32decode(secret.replace(" ", "").upper() + "=" * (-len(secret.replace(" ", "")) % 8))
    h = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 10**6:06d}"


def _cid():
    return str(st.secrets.get("DHAN_CLIENT_ID", "")).strip()


def _renew(tok):
    r = requests.get(f"{BASE}/RenewToken", headers={"access-token": tok, "dhanClientId": _cid()}, timeout=15)
    j = r.json()
    new = j.get("accessToken") or j.get("access_token")
    if not r.ok or not new:
        raise RuntimeError(j.get("errorMessage") or j.get("message") or "Renew refused")
    return new


def _generate():
    pin, secret = str(st.secrets.get("PIN", "")), str(st.secrets.get("TOTP_SECRET", ""))
    if not pin or not secret:
        raise RuntimeError("Token expired. Update ACCESS_TOKEN in Secrets, or add PIN and TOTP_SECRET for automatic login.")
    r = requests.post(AUTH_URL, params={"dhanClientId": _cid(), "pin": pin, "totp": _totp(secret)}, timeout=15)
    j = r.json()
    if not r.ok or not j.get("accessToken"):
        raise RuntimeError(j.get("message") or j.get("errorMessage") or "Automatic login failed")
    return j["accessToken"]


def token(force=False, bad=None):
    """Return a usable token. `bad` is the token the server just rejected (401)."""
    s = _store()
    with s["lock"]:
        now = time.time()
        tok = s["token"]
        # Another call already replaced the rejected token: just use the new one.
        if force and bad and tok != bad:
            return tok
        left = _jwt_exp(tok) - now
        valid = bool(tok) and left > 0
        have_login = bool(st.secrets.get("PIN") and st.secrets.get("TOTP_SECRET"))

        # Near expiry: one renew attempt, then a cooldown (success or failure).
        if valid and not force and left < RENEW_BELOW and now >= s["renew_after"]:
            s["renew_after"] = now + RENEW_COOLDOWN
            try:
                s["token"] = _renew(tok)
                s["renew_after"] = 0
                s["err"] = ""
                return s["token"]
            except Exception as e:
                s["err"] = f"Renew failed: {e}"

        # Expired or rejected by the server: log in, rate-limited.
        if (not valid or force) and have_login:
            if now < s["gen_after"]:
                raise RuntimeError(s["err"] or "Auto-login on cooldown, retrying shortly")
            s["gen_after"] = now + GEN_COOLDOWN
            try:
                s["token"] = _generate()
                s["err"] = ""
                return s["token"]
            except Exception as e:
                s["err"] = f"Auto-login failed: {e}"
                raise

        if not valid:
            raise RuntimeError("Token expired. Update ACCESS_TOKEN in Secrets, or add PIN and TOTP_SECRET.")
        return tok


# ---------------------------------------------------------------- API
# ---------------------------------------------------------------- real / paper flag and order proxy
LIVE_TRADING = False   # <<< THE ONE FLAG. True = real orders, False = paper only.
#                        A LIVE_TRADING key in Secrets (true/false) overrides this line.
# Secrets for the static IP: PROXY_URL = "http://user:pass@[2001:db8::1234]:3128"   (IPv6 goes in [ ])
#                            or "socks5h://user:pass@[2001:db8::1234]:1080"  (needs: pip install requests[socks])
# Only order calls (place / cancel) use the proxy. Data, positions and funds calls go direct.


def is_live():
    v = st.secrets.get("LIVE_TRADING", LIVE_TRADING)
    return v if isinstance(v, bool) else str(v).strip().lower() in ("1", "true", "yes", "on", "live")


def proxy_url():
    return str(st.secrets.get("PROXY_URL", "")).strip()


def proxy_label():
    u = proxy_url()
    if not u:
        return "direct, no proxy"
    try:
        h = urlparse(u)
        host = f"[{h.hostname}]" if ":" in (h.hostname or "") else str(h.hostname)
        return f"proxy {host}" + (f":{h.port}" if h.port else "")
    except Exception:
        return "proxy"


def api(path, body=None, _retry=True, method=None, orders=False):
    """`orders=True` sends the call through PROXY_URL (your whitelisted static IP)."""
    tok = token()
    headers = {"access-token": tok, "client-id": _cid(), "Accept": "application/json"}
    m = method or ("GET" if body is None else "POST")
    if body is not None:
        headers["Content-Type"] = "application/json"
    px = {"http": proxy_url(), "https": proxy_url()} if (orders and proxy_url()) else None
    try:
        r = requests.request(m, BASE + path, headers=headers, json=body, proxies=px, timeout=20 if orders else 15)
    except requests.exceptions.ProxyError as e:
        raise RuntimeError(f"Proxy unreachable ({proxy_label()}): {e}")
    try:
        j = r.json()
    except Exception:
        j = {}
    failed = (not r.ok) or (isinstance(j, dict) and (j.get("errorCode") or j.get("status") == "failed"))
    if failed:
        if _retry and (r.status_code == 401 or (isinstance(j, dict) and j.get("errorCode") in ("DH-901", "DH-902"))):
            token(force=True, bad=tok)
            return api(path, body, _retry=False, method=method, orders=orders)
        msg = (isinstance(j, dict) and (j.get("errorMessage") or j.get("message"))) or f"Request failed ({r.status_code})"
        if orders and re.search(r"\bIP\b", str(msg), re.I):
            msg += " (check that the proxy's outgoing IP is the one whitelisted at Dhan)"
        raise RuntimeError(msg)
    return j


def expiries(und):
    """Expiry list per index, kept for an hour. After a failure (for example Dhan's
    rate limit) it waits 30 seconds before trying again instead of retrying on every rerun."""
    cache = st.session_state.setdefault("_exp", {})
    ent = cache.get(und)
    now = time.time()
    if ent and ent["list"] and now - ent["t"] < 3600:
        return ent["list"]
    if ent and ent.get("fail") and now - ent["fail"] < 30:
        if ent["list"]:
            return ent["list"]
        raise RuntimeError(ent["msg"] + " (waiting before retry; tap Refresh now)")
    try:
        j = api("/optionchain/expirylist", {"UnderlyingScrip": UNDS[und], "UnderlyingSeg": "IDX_I"})
        lst = sorted(j.get("data", []))
        cache[und] = {"list": lst, "t": now}
        return lst
    except Exception as e:
        cache[und] = {"list": ent["list"] if ent else [], "t": ent["t"] if ent else 0,
                      "fail": now, "msg": str(e)}
        raise


@st.cache_data(ttl=5, show_spinner=False)
def chain(und, expiry):
    return api("/optionchain", {"UnderlyingScrip": UNDS[und], "UnderlyingSeg": "IDX_I", "Expiry": expiry})


@st.cache_data(ttl=5, show_spinner=False)
def quotes():
    # One call for Nifty 50 stocks (breadth) and the three indices (header row)
    return api("/marketfeed/quote", {"NSE_EQ": list(NIFTY50.values()), "IDX_I": [13, 25, 51]})


@st.cache_data(ttl=900, show_spinner=False)
def prev_day(sec_id, day):
    """Previous trading day's High/Low/Close from Dhan daily candles. `day` (today, IST) only keys the cache.
    Returns (data, error); a failure is cached for 15 min so the 10s refresh doesn't hammer the API."""
    try:
        end = datetime.strptime(day, "%Y-%m-%d")
        j = api("/charts/historical", {
            "securityId": str(sec_id), "exchangeSegment": "IDX_I", "instrument": "INDEX",
            "expiryCode": 0, "oi": False,
            "fromDate": (end - timedelta(days=12)).strftime("%Y-%m-%d"),
            "toDate": (end + timedelta(days=1)).strftime("%Y-%m-%d")})
        hi, lo, cl, ts = j.get("high") or [], j.get("low") or [], j.get("close") or [], j.get("timestamp") or []
        ist = timezone(timedelta(hours=5, minutes=30))
        for i in range(len(cl) - 1, -1, -1):
            t = ts[i] + (315532800 if ts[i] < 1.6e9 else 0)   # some Dhan responses count from 1980
            if datetime.fromtimestamp(t, ist).strftime("%Y-%m-%d") < day:
                return {"h": hi[i], "l": lo[i], "c": cl[i], "d": datetime.fromtimestamp(t, ist).strftime("%d %b")}, ""
        return None, "No earlier daily candle returned."
    except Exception as e:
        return None, str(e)


def pivots(h, l, c):
    p = (h + l + c) / 3
    return {"R2": p + (h - l), "R1": 2 * p - l, "Pivot": p, "S1": 2 * p - h, "S2": p - (h - l)}


@st.cache_data(ttl=20, show_spinner=False)
def candles5(sec_id, day):
    """Completed 5-minute candles (last few sessions) -> (list of dicts, error). Cached 20s; failures too."""
    try:
        end = datetime.strptime(day, "%Y-%m-%d")
        j = api("/charts/intraday", {
            "securityId": str(sec_id), "exchangeSegment": "IDX_I", "instrument": "INDEX",
            "interval": "5", "oi": False,
            "fromDate": (end - timedelta(days=5)).strftime("%Y-%m-%d") + " 09:15:00",
            "toDate": end.strftime("%Y-%m-%d") + " 15:30:00"})
        o, h, l, c, ts = (j.get(k) or [] for k in ("open", "high", "low", "close", "timestamp"))
        ist, out, now = timezone(timedelta(hours=5, minutes=30)), [], time.time()
        for i in range(len(c)):
            t = ts[i] + (315532800 if ts[i] < 1.6e9 else 0)
            if t + 300 > now:               # still forming: ignore
                continue
            out.append({"o": o[i], "h": h[i], "l": l[i], "c": c[i], "t": datetime.fromtimestamp(t, ist)})
        return out, ("" if out else "No 5-minute candles returned.")
    except Exception as e:
        return [], str(e)


def read3(cs):
    """Rule-based read of the last 3 completed candles. Returns (score, reasons). Not a forecast."""
    a, b, c = cs[-3:]
    sc, why = 0, []
    if a["c"] < b["c"] < c["c"]:
        sc += 2; why.append("3 higher closes")
    elif a["c"] > b["c"] > c["c"]:
        sc -= 2; why.append("3 lower closes")
    if b["h"] > a["h"] and c["h"] > b["h"] and b["l"] > a["l"] and c["l"] > b["l"]:
        sc += 2; why.append("higher highs and higher lows")
    elif b["h"] < a["h"] and c["h"] < b["h"] and b["l"] < a["l"] and c["l"] < b["l"]:
        sc -= 2; why.append("lower highs and lower lows")
    greens = sum(x["c"] > x["o"] for x in (a, b, c))
    sc += greens - (3 - greens) if greens in (0, 3) else 0
    rng = (c["h"] - c["l"]) or 1e-9
    body = (c["c"] - c["o"]) / rng
    if abs(body) >= 0.6:
        sc += 1 if body > 0 else -1; why.append("last candle strong " + ("green" if body > 0 else "red"))
    up_w, lo_w = (c["h"] - max(c["o"], c["c"])) / rng, (min(c["o"], c["c"]) - c["l"]) / rng
    if up_w >= 0.5:
        sc -= 1; why.append("long upper wick (selling at highs)")
    if lo_w >= 0.5:
        sc += 1; why.append("long lower wick (buying at lows)")
    return sc, why or ["mixed candles, no clear pattern"]


# ---------------------------------------------------------------- formatting
def inr(n, d=2):
    return f"{n:,.{d}f}"


def lakh(n):
    a = abs(n)
    if a >= 1e7:
        return f"{n / 1e7:.2f} Cr"
    if a >= 1e5:
        return f"{n / 1e5:.1f} L"
    if a >= 1e3:
        return f"{n / 1e3:.1f} K"
    return f"{int(n)}"


def cls(n):
    return "up" if n > 0 else "dn" if n < 0 else ""


# ---------------------------------------------------------------- signal engine
IST = timezone(timedelta(hours=5, minutes=30))

PARAMS = {
    "OI_PCT_MIN": 100.0,         # opposite-side OI increase vs previous day, %
    "MAX_SELL_QTY": 50000,       # contract's total pending sell quantity must be below this
    "BREADTH_READINGS": 3,       # top-10 weighted readings: their average is compared with the oldest
    "FIRST_CANDLE": "09:25",     # first evaluation candle (start time)
    "LAST_CANDLE": "14:30",      # last evaluation candle (start time, closes 14:35)
    "REF_BACK": 2,               # compare with the 2nd previous 5-min candle
    "MAX_WICK": 5.0,             # CE: high - close, PE: close - low, in index points
    "STRIKE_STEPS_CE": [0, -1, -2],  # CE contract pick: ATM, then 1 and 2 strikes ITM (below spot)
    "STRIKE_STEPS_PE": [0, -1, -2],  # PE contract pick: ATM, then 1 and 2 strikes ITM (above spot)
    "OI_STEPS": [0, -1, -2],     # OI check: ATM, then 1 and 2 strikes ITM (negative = ITM)
    "OI_OTM_OF": "Traded contract",  # whose OTM direction the OI check follows (ITM is the reverse)
    "EVAL_WINDOW_MIN": 5,        # evaluate only this soon after the candle closes
    "SL_POINTS": 20.0,
    "TARGET_POINTS": 40.0,
    "LOTS": 1,
    "LOT_QTY": 0,                # 0 = use LOT_SIZE below; otherwise units per lot
    # --- order execution (real orders only)
    "ORDER_TYPE": "LIMIT",       # LIMIT or MARKET entry
    "ENTRY_BUFFER": 0.0,         # LIMIT only: price = signal LTP + buffer (1 to 2 fills faster)
    "PRODUCT_TYPE": "INTRADAY",  # INTRADAY or MARGIN
    "TRAILING_JUMP": 0.0,        # Dhan super-order trailing stop jump, 0 = off
    "ENTRY_TIMEOUT_SEC": 60,     # cancel an entry still unfilled after this many seconds, 0 = never
    "ORDER_START": "09:20",      # real orders only inside this window
    "ORDER_END": "15:00",
    "MAX_LOTS": 5,               # refuse to send a real order above this many lots
    "MAX_TRADES_PER_DAY": 0,     # real trades per day, 0 = no limit
    "DAILY_LOSS_LIMIT": 0.0,     # Rs: no new real order once day P&L is this far below zero, 0 = off
}
LOT_SIZE = {"NIFTY": 65, "BANKNIFTY": 30, "SENSEX": 20, "FINNIFTY": 60, "MIDCPNIFTY": 120}  # verify with Dhan


@st.cache_resource
def _book():
    # Shared by all sessions; cleared when the app restarts
    return {"done": {}, "log": [], "open": None, "breadth": {}, "count": {}, "ppnl": {}, "lock": threading.Lock()}


def log(msg):
    _book()["log"].append(f"{datetime.now(IST):%d %b %H:%M:%S}  {msg}")
    del _book()["log"][:-200]


def at(now, hhmm):
    h, m = map(int, hhmm.split(":"))
    return now.replace(hour=h, minute=m, second=0, microsecond=0)


def eval_times(now, p):
    """Start times of every 5-minute candle to be evaluated today."""
    t, out = at(now, p["FIRST_CANDLE"]), []
    while t <= at(now, p["LAST_CANDLE"]):
        out.append(t)
        t += timedelta(minutes=5)
    return out


def ema(values, n):
    k, e = 2 / (n + 1), values[0]
    for v in values[1:]:
        e = v * k + e * (1 - k)
    return e


def breadth_readings(t, p):
    """Top-10 weighted % move at the close of the last BREADTH_READINGS candles up to candle `t`."""
    key = (t, p["BREADTH_READINGS"])
    if key in _book()["breadth"]:
        return _book()["breadth"][key]
    q = (quotes().get("data") or {}).get("NSE_EQ", {})
    stamps = [t - timedelta(minutes=5 * i) for i in range(p["BREADTH_READINGS"] - 1, -1, -1)]
    sums, wsum = [0.0] * len(stamps), 0.0
    day = t.strftime("%Y-%m-%d")
    for sym, w in HEAVY.items():
        sid = NIFTY50[sym]
        pc = ((q.get(str(sid)) or {}).get("ohlc") or {}).get("close")
        j = api("/charts/intraday", {"securityId": str(sid), "exchangeSegment": "NSE_EQ", "instrument": "EQUITY",
                                     "interval": "5", "oi": False,
                                     "fromDate": day + " 09:15:00", "toDate": day + " 15:30:00"})
        closes = {int(t): c for t, c in zip(j.get("timestamp") or [], j.get("close") or [])}
        vals = [closes.get(int(s.timestamp())) for s in stamps]
        if pc and None not in vals:
            wsum += w
            sums = [a + w * (v - pc) / pc * 100 for a, v in zip(sums, vals)]
        time.sleep(0.25)
    if wsum < 0.8 * sum(HEAVY.values()):
        raise RuntimeError("Too few heavyweight candles returned")
    out = [s / wsum for s in sums]
    _book()["breadth"][key] = out
    return out


def chain_view(und, expiry, p):
    d = chain(und, expiry).get("data", {})
    oc, spot = d.get("oc", {}), float(d.get("last_price") or 0)
    keys = {float(k): k for k in oc}
    ss = sorted(keys)
    if not ss:
        raise RuntimeError("No option chain returned")
    atm = min(range(len(ss)), key=lambda i: abs(ss[i] - spot))
    return oc, keys, ss, atm


def otm_indexes(atm, side, p, steps=None):
    """Chain positions of ATM and the OTM strikes for CE (upwards) or PE (downwards).
    Negative steps give ITM strikes."""
    d = 1 if side == "CE" else -1
    return [atm + d * step for step in (p["STRIKE_STEPS"] if steps is None else steps)]


def opposite_oi(und, expiry, side, p):
    """OI change vs previous day, per strike, on the side opposite to the trade.
    Returns (passed, detail). Checks ATM + 2 ITM strikes; every one must be above OI_PCT_MIN."""
    oc, keys, ss, atm = chain_view(und, expiry, p)
    opp = "pe" if side == "CE" else "ce"
    direction = side if p["OI_OTM_OF"] == "Traded contract" else opp.upper()
    parts, passed = [], True
    for i in otm_indexes(atm, direction, p, p["OI_STEPS"]):
        leg = (oc[keys[ss[i]]].get(opp) or {}) if 0 <= i < len(ss) else {}
        prev = leg.get("previous_oi") or 0
        pct = ((leg.get("oi") or 0) - prev) / prev * 100 if prev else None
        passed = passed and pct is not None and pct > p["OI_PCT_MIN"]
        name = f"{int(ss[i])}" if 0 <= i < len(ss) else "?"
        parts.append(f"{name} {pct:+.0f}%" if pct is not None else f"{name} n/a")
    return passed, f"{opp.upper()} OI " + ", ".join(parts)


def pick_contract(und, expiry, side, p):
    """CE: first of ATM / ITM1 / ITM2 (e.g. spot 25750 -> 25750, 25700, 25650).
    PE: first of ATM / ITM1 / ITM2 (e.g. spot 25750 -> 25750, 25800, 25850). Picks the first whose total sell (offer) quantity is under the limit."""
    oc, keys, ss, atm = chain_view(und, expiry, p)
    seg = "BSE_FNO" if und == "SENSEX" else "NSE_FNO"
    cands = []
    steps = p["STRIKE_STEPS_CE"] if side == "CE" else p["STRIKE_STEPS_PE"]
    for i in otm_indexes(atm, side, p, steps):
        if 0 <= i < len(ss):
            leg = oc[keys[ss[i]]].get(side.lower()) or {}
            if leg.get("security_id"):
                cands.append((ss[i], int(leg["security_id"])))
    if not cands:
        raise RuntimeError("Option chain has no security IDs for the candidate strikes")
    q = (api("/marketfeed/quote", {seg: [c[1] for c in cands]}).get("data") or {}).get(seg, {})
    checked = []
    for strike, sid in cands:
        x = q.get(str(sid)) or {}
        sell, ltp = x.get("sell_quantity"), x.get("last_price")
        ok = sell is not None and ltp and sell < p["MAX_SELL_QTY"]
        shown = "n/a" if sell is None else lakh(sell)
        checked.append(f"{int(strike)} {side} sell {shown} {'✅' if ok else '❌'}")
        if ok:
            return {"strike": int(strike), "side": side, "sid": sid, "seg": seg, "ltp": ltp}, checked
    return None, checked


def check(cs, t, lv, und, expiry, p):
    """Returns (verdict, {CE: [(label, passed, detail)], PE: [...]}) or None if candles are missing."""
    by_t = {x["t"]: x for x in cs}
    ref_t = t - timedelta(minutes=5 * p["REF_BACK"])
    if t not in by_t or ref_t not in by_t:
        return None
    cur, ref = by_t[t], by_t[ref_t]
    closes = [x["c"] for x in cs if x["t"] <= t]
    e9, e21, P = ema(closes, 9), ema(closes, 21), lv["Pivot"]
    br = breadth_readings(t, p)
    # Signed comparison, so it also holds for negative readings: -0.40 is above -0.53
    avg, oldest = sum(br) / len(br), br[0]
    gap = round(avg - oldest, 6)
    c = cur["c"]
    res = {}
    for side, s, opp in (("CE", 1, "pe"), ("PE", -1, "ce")):
        word = "above" if s > 0 else "below"
        edge, key = ("high", "h") if s > 0 else ("low", "l")
        wick = round(s * (cur[key] - c), 2)
        oi_ok, oi_text = opposite_oi(und, expiry, side, p)
        res[side] = [
            (f"{t:%H:%M} close {word} {ref_t:%H:%M} {edge}, within {p['MAX_WICK']:g} of own {edge}",
             s * (c - ref[key]) > 0 and wick <= p["MAX_WICK"],
             f"{c:,.1f} / ref {ref[key]:,.1f}, gap {wick:.1f}"),
            (f"{t:%H:%M} close {word} pivot", s * (c - P) > 0, f"{c:,.1f} / P {P:,.1f}"),
            (f"Top-10 3-reading avg {word} oldest", s * gap > 0, " → ".join(f"{v:+.2f}" for v in br) + f" (avg {avg:+.2f})"),
            (f"{opp.upper()} OI up over {p['OI_PCT_MIN']:.0f}% (ATM + 2 ITM)", oi_ok, oi_text),
            (f"{t:%H:%M} close {word} EMA 9/21", s * (c - e9) > 0 and s * (c - e21) > 0, f"{e9:,.1f} / {e21:,.1f}"),
        ]
    verdict = next((k for k, v in res.items() if all(ok for _, ok, _ in v)), "SIDEWAYS")
    return verdict, res


def tick(x):
    return round(round(x / 0.05) * 0.05, 2)


def day_pnl():
    pos = api("/positions")
    return sum((x.get("realizedProfit") or 0) + (x.get("unrealizedProfit") or 0)
               for x in (pos if isinstance(pos, list) else []))


def live_block(now, p):
    """Reason a real order must not be sent right now, or '' if it may go."""
    if now.weekday() >= 5:
        return "weekend"
    if not (at(now, p["ORDER_START"]) <= now <= at(now, p["ORDER_END"])):
        return f"outside order window {p['ORDER_START']} to {p['ORDER_END']}"
    if p["LOTS"] > p["MAX_LOTS"]:
        return f"{p['LOTS']} lots is above MAX_LOTS {p['MAX_LOTS']}"
    n = _book().setdefault("count", {}).get(now.date(), 0)
    if p["MAX_TRADES_PER_DAY"] and n >= p["MAX_TRADES_PER_DAY"]:
        return f"MAX_TRADES_PER_DAY {p['MAX_TRADES_PER_DAY']} reached"
    if p["DAILY_LOSS_LIMIT"]:
        pnl = day_pnl()
        if pnl <= -p["DAILY_LOSS_LIMIT"]:
            return f"day P&L {pnl:,.0f} is past the loss limit"
    return ""


def place_super_order(o, p, tag):
    """BUY super order (entry + target + stop loss) through the proxy. Returns (order id, entry price sent)."""
    price = 0 if p["ORDER_TYPE"] == "MARKET" else tick(o["entry"] + p["ENTRY_BUFFER"])
    body = {"dhanClientId": _cid(), "correlationId": tag, "transactionType": "BUY",
            "exchangeSegment": o["seg"], "productType": p["PRODUCT_TYPE"], "orderType": p["ORDER_TYPE"],
            "securityId": str(o["sid"]), "quantity": int(o["qty"]), "price": price,
            "targetPrice": tick(o["target"]), "stopLossPrice": tick(o["sl"]),
            "trailingJump": p["TRAILING_JUMP"]}
    j = api("/super/orders", body, orders=True)
    oid = j.get("orderId") if isinstance(j, dict) else None
    if not oid:
        raise RuntimeError(f"No order id in reply: {j}")
    return str(oid), price


def order_status(oid):
    j = api("/super/orders")
    for x in (j if isinstance(j, list) else []):
        if str(x.get("orderId")) == str(oid):
            return str(x.get("orderStatus") or "").upper()
    return ""


def open_positions():
    pos = api("/positions")
    return [x for x in (pos if isinstance(pos, list) else [])
            if x.get("netQty") and "FNO" in str(x.get("exchangeSegment"))]


def watch_live(o, p, held):
    book = _book()
    q = (api("/marketfeed/quote", {o["seg"]: [o["sid"]]}).get("data") or {}).get(o["seg"], {})
    o["now"] = (q.get(str(o["sid"])) or {}).get("last_price") or o.get("now")
    if not o.get("oid"):
        return
    age = time.time() - o["t0"]
    stat = order_status(o["oid"])
    o["status"] = stat or o.get("status", "")
    if stat in ("REJECTED", "CANCELLED", "EXPIRED"):
        log(f"{o['name']}: order {o['oid']} {stat}. Checks resume.")
        book["open"] = None
    elif stat == "CLOSED" or (stat and stat not in ("PENDING", "TRANSIT") and not held and age > 30):
        log(f"{o['name']}: order {o['oid']} finished ({stat}). Checks resume.")
        book["open"] = None
    elif stat in ("PENDING", "TRANSIT") and p["ENTRY_TIMEOUT_SEC"] and age > p["ENTRY_TIMEOUT_SEC"] \
            and not o.get("cancel_sent"):
        o["cancel_sent"] = True
        try:
            api(f"/super/orders/{o['oid']}/ENTRY_LEG", method="DELETE", orders=True)
            log(f"{o['name']}: entry not filled in {p['ENTRY_TIMEOUT_SEC']}s, cancel sent")
        except Exception as e:
            log(f"{o['name']}: CANCEL FAILED, {e}. Check Dhan order book.")


def watch_open(p, held):
    book = _book()
    o = book["open"]
    if not o:
        return
    if o.get("mode") == "LIVE":
        return watch_live(o, p, held)
    q = (api("/marketfeed/quote", {o["seg"]: [o["sid"]]}).get("data") or {}).get(o["seg"], {})
    ltp = (q.get(str(o["sid"])) or {}).get("last_price")
    o["now"] = ltp or o.get("now")
    hit = ltp and ("Target" if ltp >= o["target"] else "SL" if ltp <= o["sl"] else "")
    if hit:
        pl = (ltp - o["entry"]) * o["qty"]
        day = datetime.now(IST).date()
        book.setdefault("ppnl", {})[day] = book.setdefault("ppnl", {}).get(day, 0) + pl
        log(f"{o['name']}: PAPER {hit} at {ltp:.2f}, P&L {pl:+,.0f}. Checks resume.")
        book["open"] = None


def signal_panel(und, expiry, p):
    now = datetime.now(IST)
    book = _book()
    cs, err = candles5(UNDS[und], now.strftime("%Y-%m-%d"))
    if err:
        st.warning(f"Candles: {err}")
    # Classic daily pivot from the previous trading day's High/Low/Close
    pday, perr = prev_day(UNDS[und], now.strftime("%Y-%m-%d"))
    if perr:
        st.warning(f"Pivot: {perr}")
    lv = pivots(pday["h"], pday["l"], pday["c"]) if pday else None
    try:
        held = open_positions()
        watch_open(p, held)
    except Exception as e:
        st.warning(f"Positions unknown, signals paused: {e}")
        held = None

    with book["lock"]:
        window = timedelta(minutes=5 + p["EVAL_WINDOW_MIN"])
        due = [t for t in eval_times(now, p) if now >= t + timedelta(minutes=5)]
        missed = [t for t in due if (now.date(), und, t) not in book["done"] and now > t + window]
        if missed:
            for t in missed:
                book["done"][(now.date(), und, t)] = ("MISSED", None)
            log(f"{und}: {len(missed)} candle(s) not checked, {missed[0]:%H:%M} to {missed[-1]:%H:%M}")
        for t in due:
            key = (now.date(), und, t)
            if key in book["done"]:
                continue
            name = f"{und} {t:%H:%M}"
            if held is None or not lv or not expiry:
                continue
            elif held or book["open"]:
                book["done"][key] = ("BLOCKED", None)
                log(f"{name}: skipped, a position is open")
            else:
                try:
                    out = check(cs, t, lv, und, expiry, p)
                    if not out:
                        continue
                    verdict, res = out
                    if verdict != "SIDEWAYS":
                        c, checked = pick_contract(und, expiry, verdict, p)
                        log(f"{name}: " + " · ".join(checked))
                        if c:
                            e = c["ltp"]
                            live = is_live()
                            o = dict(c, name=f"{und} {c['strike']} {c['side']}", expiry=expiry, entry=e,
                                     target=e + p["TARGET_POINTS"], sl=max(0.05, e - p["SL_POINTS"]),
                                     qty=p["LOTS"] * (p["LOT_QTY"] or LOT_SIZE[und]), now=e,
                                     mode="LIVE" if live else "PAPER", t0=time.time(), oid=None, status="")
                            why = live_block(now, p) if live else ""
                            if why:
                                log(f"{name}: REAL ORDER BLOCKED, {why}")
                                verdict += " (blocked)"
                            elif live:
                                try:
                                    tag = f"LD{now:%y%m%d}{t:%H%M}{c['side']}"
                                    o["oid"], sent = place_super_order(o, p, tag)
                                    cnt = book.setdefault("count", {})
                                    cnt[now.date()] = cnt.get(now.date(), 0) + 1
                                    book["open"] = o
                                    log(f"{name}: REAL super order {o['oid']} sent, BUY {o['qty']} {o['name']} "
                                        f"{p['ORDER_TYPE']} {sent}, target {tick(o['target'])}, SL {tick(o['sl'])}")
                                except Exception as ex:
                                    log(f"{name}: REAL ORDER FAILED, {ex}. Check the Dhan order book before acting.")
                                    verdict += " (order failed)"
                            else:
                                book["open"] = o
                                log(f"{name}: PAPER trade opened, BUY {o['qty']} {o['name']} at {e:.2f}")
                        else:
                            verdict += " (no contract)"
                    book["done"][key] = (verdict, res)
                    for side, rows in res.items():
                        log(f"{name} {side}: " + " ".join(f"C{i}{'✅' if ok else '❌'}" for i, (_, ok, _) in enumerate(rows, 1)))
                    log(f"{name}: {verdict}")
                except Exception as e:
                    st.warning(f"{name}: {e} (retrying)")

    # Mode banner
    live = is_live()
    ppnl = book.setdefault("ppnl", {}).get(now.date(), 0)
    st.markdown(
        f"<div style='background:{'#b00020' if live else '#33415c'};color:#fff;border-radius:12px;padding:8px 14px;"
        f"margin-bottom:8px'><b>{'🔴 LIVE: real orders' if live else '🟢 PAPER: no orders sent'}</b>"
        f"<br><small>Orders via {proxy_label()}"
        + ("" if live else f" · paper P&L today ₹ {ppnl:+,.0f}") + "</small></div>", unsafe_allow_html=True)

    # Status card
    o = book["open"]
    today = [(k[2], v) for k, v in book["done"].items() if k[0] == now.date() and k[1] == und]
    upcoming = [t + timedelta(minutes=5) for t in eval_times(now, p)]
    nxt = next((x for x in upcoming if x > now), None)
    if o:
        head, colour = f"{o.get('mode', 'PAPER')} · {o['side']} · {o['name']}", "#12805a" if o["side"] == "CE" else "#b83b38"
        sub = (f"Entry {o['entry']:.2f} · Target {o['target']:.2f} · SL {o['sl']:.2f} · Now {o['now']:.2f}"
               + (f" · {o['status']}" if o.get("status") else ""))
    elif held:
        head, colour, sub = "Position open", "#8a6100", "Checks are paused until it closes"
    else:
        head, colour = ("Watching" if nxt else "Done for today"), "#33415c"
        sub = f"Next check {nxt:%H:%M}" if nxt else "No checks after the last candle"
    st.markdown(f"<div style='background:{colour};color:#fff;border-radius:12px;padding:14px'>"
                f"<b style='font-size:20px'>{head}</b><br>{sub}</div>", unsafe_allow_html=True)
    if o:
        live_o = o.get("mode") == "LIVE"
        if live_o:
            st.caption(f"Real super order {o.get('oid')}. Dhan handles the target and stop loss.")
        else:
            st.caption("Paper trade. Ticket below if you want to place it by hand in Claude.")
        if not live_o:
            st.code(f"Place a Dhan super order: BUY {o['qty']} {o['name']} expiry {o['expiry']} "
                f"(securityId {o['sid']}, {o['seg']}), INTRADAY, LIMIT {o['entry']:.2f}, "
                f"target {o['target']:.2f}, stop loss {o['sl']:.2f}. Check for open positions first.", language=None)
        if st.button("Forget this trade (does not cancel the order)" if live_o else "I did not take this trade / clear", use_container_width=True):
            log(f"{o['name']}: cleared by hand")
            book["open"] = None
            st.rerun()

    # Latest checklist
    checked = sorted((g, v) for g, v in today if v[1])
    if checked:
        g, (verdict, res) = checked[-1]
        st.markdown(f"**{g:%H:%M} candle: {verdict}**")
        rows = "".join(
            f"<tr><td style='text-align:left;white-space:normal'>{ce[0].replace(' above ', ' above/below ').replace(' high', ' high/low').replace('PE OI', 'Opposite OI')}"
            f"<br><small>CE {ce[2]} · PE {pe[2]}</small></td><td>{'✅' if ce[1] else '❌'}</td><td>{'✅' if pe[1] else '❌'}</td></tr>"
            for ce, pe in zip(res["CE"], res["PE"]))
        st.markdown(f"<table class='oc'><tr><th style='text-align:left'>Condition</th><th>CE</th><th>PE</th></tr>{rows}</table>",
                    unsafe_allow_html=True)

    # Today's pivot table
    st.markdown("**Daily pivot" + (f" (from {pday['d']} H/L/C)" if pday else "") + "**")
    if lv:
        st.markdown("<table class='oc'>" + "".join(
            f"<tr><td class='k'>{k}</td><td><b>{v:,.2f}</b></td></tr>" for k, v in lv.items()) + "</table>",
            unsafe_allow_html=True)
    else:
        st.caption("Previous day's candle not available.")

    st.markdown("**Log**")
    st.code("\n".join(reversed(book["log"][-25:])) or "Nothing checked yet.", language=None)
    st.download_button("Download log", "\n".join(book["log"]), "signal_log.txt", use_container_width=True)
    st.caption("C1–C5 follow the checklist order. Target/SL are checked only at each refresh.")


# ---------------------------------------------------------------- controls (outside the refreshing block)
st.title("Live Desk")
view = st.radio("View", ["Signals", "Full desk"], horizontal=True, label_visibility="collapsed")
row1 = st.columns([1.1, 1.3, 0.9])      # Index | Expiry | Centre strike, side by side
row2 = st.columns(2)                    # Refresh | Auto-refresh
if row2[0].button("↻ Refresh", use_container_width=True):
    quotes.clear()
    chain.clear()
    st.session_state.get("_exp", {}).pop(st.session_state.get("und", "NIFTY"), None)
auto = row2[1].toggle("Auto 10s", value=True)
und = row1[0].selectbox("Index", list(UNDS), key="und")
try:
    exp_list = expiries(und)
except Exception as e:
    exp_list = []
    st.warning(f"Expiries: {e}")
expiry = row1[1].selectbox("Expiry", exp_list, key="expiry") if exp_list else None
centre = row1[2].number_input("Centre", min_value=0, value=0, step=50, key="centre",
                              help="Centre strike. 0 = automatic (at the money)")


# ---------------------------------------------------------------- live block
def desk():
    ist = datetime.now(timezone(timedelta(hours=5, minutes=30)))
    st.caption(f"Updated {ist:%H:%M:%S} IST" + (" · auto-refresh on" if auto else " · tap Refresh now to update"))

    # Index strip: Nifty 50, Bank Nifty, Sensex in one row
    try:
        qi = (quotes().get("data") or {}).get("IDX_I", {})
        th = "<th style='text-align:center'>{}</th>"
        td = "<td style='text-align:center'><b>{}</b><br><span class='{}'>{}</span></td>"
        heads, cells = "", ""
        for name, sid in (("NIFTY 50", 13), ("BANK NIFTY", 25), ("SENSEX", 51)):
            x = qi.get(str(sid)) or {}
            ltp = x.get("last_price") or 0
            pc = (x.get("ohlc") or {}).get("close") or 0
            chg = (ltp - pc) if (ltp and pc) else (x.get("net_change") or 0)
            pct = f" ({chg / pc * 100:+.2f}%)" if pc else ""
            heads += th.format(name)
            cells += td.format(inr(ltp), cls(chg), f"{chg:+,.2f}{pct}")
        st.markdown(f"<table class='oc'><tr>{heads}</tr><tr>{cells}</tr></table>", unsafe_allow_html=True)
    except Exception as e:
        st.warning(f"Indices: {e}")

    # Breadth
    st.subheader("Nifty 50 breadth")
    try:
        q = (quotes().get("data") or {}).get("NSE_EQ", {})
        a = d = u = 0
        for x in q.values():
            ltp, pc = x.get("last_price") or 0, (x.get("ohlc") or {}).get("close") or 0
            if not ltp or not pc:
                continue
            a, d, u = (a + 1, d, u) if ltp > pc else (a, d + 1, u) if ltp < pc else (a, d, u + 1)
        n = a + d + u
        ratio = f"{a / d:.2f}" if d else ("∞" if a else "–")
        st.markdown(
            "<table class='oc'><tr><th style='text-align:center'>Adv</th><th style='text-align:center'>Dec</th>"
            "<th style='text-align:center'>Unch</th><th style='text-align:center'>A/D</th></tr>"
            f"<tr><td class='up' style='text-align:center;font-weight:700'>{a}</td>"
            f"<td class='dn' style='text-align:center;font-weight:700'>{d}</td>"
            f"<td style='text-align:center;font-weight:700'>{u}</td>"
            f"<td style='text-align:center;font-weight:700'>{ratio}</td></tr></table>",
            unsafe_allow_html=True)
        st.caption(f"{n} of {len(NIFTY50)} stocks priced" + ("" if n == len(NIFTY50) else " · check security IDs in app.py"))
    except Exception as e:
        st.warning(f"Breadth: {e}")

    # Heavyweights
    st.subheader("Top 10 heavyweights")
    try:
        q = (quotes().get("data") or {}).get("NSE_EQ", {})
        rows, wsum, wmove = [], 0.0, 0.0
        for sym, w in HEAVY.items():
            x = q.get(str(NIFTY50[sym])) or {}
            ltp = x.get("last_price") or 0
            pc = (x.get("ohlc") or {}).get("close") or 0
            pct = (ltp - pc) / pc * 100 if (ltp and pc) else 0
            if ltp and pc:
                wsum += w
                wmove += w * pct
            rows.append(f"<tr><td style='text-align:left'><b>{sym}</b></td><td>{w:.1f}%</td>"
                        f"<td>{inr(ltp) if ltp else '–'}</td>"
                        f"<td class='{cls(pct)}'>{pct:+.2f}%</td></tr>")
        st.markdown("<table class='oc'><tr><th style='text-align:left'>Stock</th><th>Wt</th><th>LTP</th><th>Chg</th></tr>"
                    + "".join(rows) + "</table>", unsafe_allow_html=True)
        if wsum:
            st.caption(f"Weighted move of these stocks: {wmove / wsum:+.2f}%  ·  weights are approximate")
    except Exception as e:
        st.warning(f"Heavyweights: {e}")

    # Pivot levels (classic) for the selected index
    st.subheader(f"Pivot levels · {und}")
    try:
        today = datetime.now(timezone(timedelta(hours=5, minutes=30))).strftime("%Y-%m-%d")
        pd_, err = prev_day(UNDS[und], today)
        if not pd_:
            raise RuntimeError(err or "No data")
        lv = pivots(pd_["h"], pd_["l"], pd_["c"])
        x = ((quotes().get("data") or {}).get("IDX_I", {})).get(str(UNDS[und])) or {}
        ltp = x.get("last_price") or 0
        near = min(lv, key=lambda k: abs(lv[k] - ltp)) if ltp else None
        rows = []
        for name, v in lv.items():
            c_ = "up" if name.startswith("S") else "dn" if name.startswith("R") else ""
            dist = f"{(v - ltp) / ltp * 100:+.2f}%" if ltp else "–"
            rows.append(f"<tr class='{'atm' if name == near else ''}'><td class='k'>{name}</td>"
                        f"<td class='{c_}'><b>{inr(v)}</b></td><td>{dist}</td></tr>")
        st.markdown("<table class='oc'><tr><th style='text-align:center'>Level</th><th>Price</th><th>From LTP</th></tr>"
                    + "".join(rows) + "</table>", unsafe_allow_html=True)
        st.caption(f"From {pd_['d']}: H {inr(pd_['h'])} · L {inr(pd_['l'])} · C {inr(pd_['c'])}"
                   + (f"  ·  LTP {inr(ltp)}" if ltp else ""))
    except Exception as e:
        st.warning(f"Pivots: {e}")

    # Last three 5-minute candles
    st.subheader(f"5-min read · {und}")
    try:
        today = datetime.now(timezone(timedelta(hours=5, minutes=30))).strftime("%Y-%m-%d")
        cs, err = candles5(UNDS[und], today)
        if len(cs) < 3:
            raise RuntimeError(err or "Need at least 3 completed candles.")
        sc, why = read3(cs)
        last3 = cs[-3:]
        bias, bc = (("Bullish bias", "up") if sc >= 3 else ("Bearish bias", "dn") if sc <= -3 else ("Neutral / choppy", ""))
        rows = []
        for x in last3:
            k = "up" if x["c"] > x["o"] else "dn" if x["c"] < x["o"] else ""
            stamp = f"{x['t']:%H:%M}" + ("" if x["t"].strftime("%Y-%m-%d") == today else f" {x['t']:%d %b}")
            rows.append(f"<tr><td class='k'>{stamp}</td><td>{inr(x['o'])}</td><td>{inr(x['h'])}</td>"
                        f"<td>{inr(x['l'])}</td><td class='{k}'><b>{inr(x['c'])}</b></td></tr>")
        st.markdown("<table class='oc'><tr><th style='text-align:center'>Time</th><th>O</th><th>H</th><th>L</th><th>C</th></tr>"
                    + "".join(rows) + "</table>", unsafe_allow_html=True)
        hi, lo = max(x["h"] for x in last3), min(x["l"] for x in last3)
        st.markdown(f"<b class='{bc}'>{bias}</b> (score {sc:+d}) · " + ", ".join(why), unsafe_allow_html=True)
        st.caption(f"Above {inr(hi)} (3-candle high) the up-move is confirmed; below {inr(lo)} (3-candle low) it fails. "
                   "Rule-based read of price action, not a forecast; unreliable in sideways markets.")
    except Exception as e:
        st.warning(f"5-min candles: {e}")

    # OI
    st.subheader("Open interest · 5 strikes each side")
    try:
        if not expiry:
            raise RuntimeError("No expiry available.")
        d_ = chain(und, expiry).get("data", {})
        oc, spot = d_.get("oc", {}), float(d_.get("last_price") or 0)
        strikes = sorted(float(k) for k in oc)
        if not strikes:
            raise RuntimeError("No option chain returned.")
        want = float(centre) if centre else spot
        ci = min(range(len(strikes)), key=lambda i: abs(strikes[i] - want))
        sel = strikes[max(0, ci - 5): ci + 6]
        keymap = {float(k): k for k in oc}
        rows, mx, sc, sp = [], 1, 0, 0
        for s in sel:
            e = oc[keymap[s]]
            ce, pe = e.get("ce") or {}, e.get("pe") or {}
            cpv, ppv = ce.get("previous_oi") or 0, pe.get("previous_oi") or 0
            r = (s, ce.get("oi") or 0, (ce.get("oi") or 0) - cpv,
                 pe.get("oi") or 0, (pe.get("oi") or 0) - ppv, cpv, ppv)
            rows.append(r)
            mx = max(mx, r[1], r[3])
            sc += r[1]
            sp += r[3]
        html = ["<table class='oc'><tr><th>Call OI</th><th>Chg</th><th style='text-align:center'>Strike</th><th>Chg</th><th>Put OI</th></tr>"]
        for s, co, cc, po, pc_, cpv, ppv in rows:
            cp, pp = co / mx * 100, po / mx * 100
            cpct = f"{cc / cpv * 100:+.1f}%" if cpv else "–"
            ppct = f"{pc_ / ppv * 100:+.1f}%" if ppv else "–"
            html.append(
                f"<tr class='{'atm' if s == strikes[ci] else ''}'>"
                f"<td style='background:linear-gradient(to left,rgba(224,82,79,.28) {cp:.0f}%,transparent {cp:.0f}%)'>{lakh(co)}</td>"
                f"<td class='{cls(cc)}'>{'+' if cc > 0 else ''}{lakh(cc)}<br><small>{cpct}</small></td>"
                f"<td class='k'>{int(s)}</td>"
                f"<td class='{cls(pc_)}'>{'+' if pc_ > 0 else ''}{lakh(pc_)}<br><small>{ppct}</small></td>"
                f"<td style='background:linear-gradient(to right,rgba(26,165,106,.28) {pp:.0f}%,transparent {pp:.0f}%)'>{lakh(po)}</td></tr>")
        html.append("</table>")
        st.markdown("".join(html), unsafe_allow_html=True)
        st.caption(f"Spot {inr(spot)}  ·  Put/Call ratio for these strikes {sp / sc:.2f}" if sc else f"Spot {inr(spot)}")
    except Exception as e:
        st.warning(f"Option chain: {e}")

    # Funds
    try:
        f = api("/fundlimit")
        st.metric("Funds available", f"₹ {inr(f.get('availabelBalance', f.get('availableBalance', 0)))}")
        st.caption(f"Used ₹ {inr(f.get('utilizedAmount', 0))}  ·  Withdrawable ₹ {inr(f.get('withdrawableBalance', 0))}")
    except Exception as e:
        st.warning(f"Funds: {e}")

    # Positions
    st.subheader("Positions")
    try:
        pos = api("/positions")
        pos = pos if isinstance(pos, list) else []
        total = sum((p.get("realizedProfit") or 0) + (p.get("unrealizedProfit") or 0) for p in pos)
        if pos:
            st.markdown(f"Day P&L: <b class='{cls(total)}'>₹ {inr(total)}</b>", unsafe_allow_html=True)
            rows = []
            for p in sorted(pos, key=lambda x: x.get("netQty", 0) == 0):
                q = p.get("netQty", 0)
                pl = (p.get("realizedProfit") or 0) + (p.get("unrealizedProfit") or 0)
                avg = p.get("buyAvg") if q > 0 else p.get("sellAvg")
                state = "Closed" if q == 0 else f"{'Long' if q > 0 else 'Short'} {abs(q)} @ {inr(avg or 0)}"
                rows.append(f"<div class='pos'><div><b>{p.get('tradingSymbol', p.get('securityId'))}</b><br>"
                            f"<small>{state}</small></div><b class='{cls(pl)}'>{'+' if pl > 0 else ''}{inr(pl)}</b></div>")
            st.markdown("".join(rows), unsafe_allow_html=True)
        else:
            st.caption("No positions today.")
    except Exception as e:
        st.warning(f"Positions: {e}")

P = dict(PARAMS)


def _hhmm(label, key):
    v = st.text_input(label, value=PARAMS[key]).strip()
    return v if re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", v) else PARAMS[key]


def _ints(label, key, help=None):
    raw = st.text_input(label, value=", ".join(map(str, PARAMS[key])), help=help)
    try:
        return [int(x) for x in raw.replace(" ", "").split(",") if x] or PARAMS[key]
    except ValueError:
        return PARAMS[key]


if view == "Signals":
    with st.expander("Settings"):
        st.caption(f"Mode: {'LIVE' if is_live() else 'PAPER'} (set LIVE_TRADING in Secrets) · Orders: {proxy_label()}")
        st.markdown("**Candle rule (C1)**")
        P["FIRST_CANDLE"] = _hhmm("First candle (HH:MM)", "FIRST_CANDLE")
        P["LAST_CANDLE"] = _hhmm("Last candle (HH:MM)", "LAST_CANDLE")
        P["REF_BACK"] = st.number_input("Compare with Nth previous candle", min_value=1, value=PARAMS["REF_BACK"], step=1)
        P["MAX_WICK"] = st.number_input("Max gap, close to high/low (points)", min_value=0.0, value=PARAMS["MAX_WICK"], step=1.0)
        P["EVAL_WINDOW_MIN"] = st.number_input("Check only within N min of candle close", min_value=1,
                                               value=PARAMS["EVAL_WINDOW_MIN"], step=1)
        st.markdown("**Breadth (C3)**")
        P["BREADTH_READINGS"] = st.number_input("Top-10 readings (avg vs oldest)", min_value=2,
                                                value=PARAMS["BREADTH_READINGS"], step=1)
        st.markdown("**Opposite OI (C4)**")
        P["OI_PCT_MIN"] = st.number_input("Min opposite OI increase %", min_value=0.0, value=PARAMS["OI_PCT_MIN"], step=5.0)
        P["OI_STEPS"] = _ints("OI strikes (0 = ATM, negative = ITM)", "OI_STEPS")
        P["OI_OTM_OF"] = st.selectbox("OI check: OTM direction of", ["Traded contract", "OI side"],
                                      help="Traded contract: for a PE trade, CE OI at ATM and 2 strikes above (ITM). "
                                           "OI side: CE OI at ATM and 2 strikes below.")
        st.markdown("**Contract selection**")
        P["MAX_SELL_QTY"] = st.number_input("Max sell quantity", min_value=0, value=PARAMS["MAX_SELL_QTY"], step=5000)
        P["STRIKE_STEPS_CE"] = _ints("CE strikes tried in order (0 = ATM, negative = ITM)", "STRIKE_STEPS_CE")
        P["STRIKE_STEPS_PE"] = _ints("PE strikes tried in order (0 = ATM, negative = ITM)", "STRIKE_STEPS_PE")
        st.markdown("**Size and exits**")
        P["LOTS"] = st.number_input("Lots", min_value=1, value=PARAMS["LOTS"], step=1)
        P["LOT_QTY"] = st.number_input(f"Units per lot ({und})", min_value=1, value=LOT_SIZE[und], step=1)
        P["TARGET_POINTS"] = st.number_input("Target (premium points)", min_value=0.0, value=PARAMS["TARGET_POINTS"], step=1.0)
        P["SL_POINTS"] = st.number_input("Stop loss (premium points)", min_value=0.0, value=PARAMS["SL_POINTS"], step=1.0)
        P["TRAILING_JUMP"] = st.number_input("Trailing jump (0 = off)", min_value=0.0, value=PARAMS["TRAILING_JUMP"], step=1.0)
        st.markdown("**Real orders**")
        P["ORDER_TYPE"] = st.selectbox("Entry order type", ["LIMIT", "MARKET"])
        P["ENTRY_BUFFER"] = st.number_input("Limit buffer above LTP (points)", min_value=0.0, value=PARAMS["ENTRY_BUFFER"], step=0.5)
        P["PRODUCT_TYPE"] = st.selectbox("Product", ["INTRADAY", "MARGIN"])
        P["ENTRY_TIMEOUT_SEC"] = st.number_input("Cancel unfilled entry after (sec, 0 = never)", min_value=0,
                                                 value=PARAMS["ENTRY_TIMEOUT_SEC"], step=15)
        P["ORDER_START"] = _hhmm("Real orders from (HH:MM)", "ORDER_START")
        P["ORDER_END"] = _hhmm("Real orders until (HH:MM)", "ORDER_END")
        P["MAX_LOTS"] = st.number_input("Max lots per real order", min_value=1, value=PARAMS["MAX_LOTS"], step=1)
        P["MAX_TRADES_PER_DAY"] = st.number_input("Max real trades per day (0 = no limit)", min_value=0,
                                                  value=PARAMS["MAX_TRADES_PER_DAY"], step=1)
        P["DAILY_LOSS_LIMIT"] = st.number_input("Daily loss limit ₹ (0 = off)", min_value=0.0,
                                                value=PARAMS["DAILY_LOSS_LIMIT"], step=500.0)
        if st.button("Test proxy (show outgoing IP)"):
            px = {"http": proxy_url(), "https": proxy_url()} if proxy_url() else None
            try:
                st.code(requests.get("https://api64.ipify.org", proxies=px, timeout=10).text, language=None)
                st.caption("This must be the IP whitelisted at Dhan.")
            except Exception as ex:
                st.warning(f"Proxy test failed: {ex}")


def signals():
    try:
        signal_panel(und, expiry, P)
    except Exception as e:
        st.warning(f"Signals: {e}")


if not _cid():
    st.error("Add CLIENT_ID and ACCESS_TOKEN in the app's Secrets (see secrets.toml.example).")
else:
    st.fragment(run_every=10 if auto else None)(signals if view == "Signals" else desk)()