"""Tu Cobro - backend Flask. Persistencia JSON atómica con copias diarias (data.json + backups/)."""
import csv, io, json, math, os, re, secrets, shutil, threading, time, uuid
from datetime import datetime, timedelta
from flask import Flask, jsonify, request, Response
from werkzeug.security import generate_password_hash as gen, check_password_hash as chk

BASE = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE, "data.json")
TTL = 30 * 86400
LOCK = threading.RLock()
FAILS = {}  # intentos fallidos (login, admin, recuperar): clave -> (n, último)
app = Flask(__name__, static_folder="static", static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = 1_000_000
db = json.load(open(DB_FILE, encoding="utf-8")) if os.path.exists(DB_FILE) else {"users": {}}
db.setdefault("sessions", {})
DB_MTIME = os.path.getmtime(DB_FILE) if os.path.exists(DB_FILE) else 0

# La clave para crear usuarios en /admin se define por fuera del código (variable
# de entorno ADMIN_KEY). Si no la configuras, usa una de ejemplo e insegura y te lo
# avisa en la consola del servidor para que la cambies antes de publicar la página.
ADMIN_KEY = os.getenv("ADMIN_KEY", "cambia-esta-clave-ya")
if ADMIN_KEY == "cambia-esta-clave-ya":
    print("ADVERTENCIA: ADMIN_KEY no está configurada: usando una clave de ejemplo insegura.\n"
          "Define la variable de entorno ADMIN_KEY antes de usar /admin con clientes reales.")

def save():
    global DB_MTIME
    tmp = DB_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f: json.dump(db, f, ensure_ascii=False)
    os.replace(tmp, DB_FILE)
    DB_MTIME = os.path.getmtime(DB_FILE)
    bd = os.path.join(BASE, "backups"); os.makedirs(bd, exist_ok=True)
    shutil.copy(DB_FILE, os.path.join(bd, f"data-{datetime.now():%Y%m%d}.json"))
    for old in sorted(os.listdir(bd))[:-14]: os.remove(os.path.join(bd, old))

def refrescar_db():
    # Si el servidor corre con más de un proceso (p. ej. varios workers de gunicorn),
    # cada uno tiene su propia copia en memoria. Eso hace que un usuario creado por un
    # proceso parezca "no guardado" si la siguiente petición la atiende otro proceso.
    # Por eso, antes de cada petición revisamos si el archivo cambió en disco y, si
    # fue así, recargamos la copia en memoria de este proceso.
    global DB_MTIME
    try:
        m = os.path.getmtime(DB_FILE)
    except FileNotFoundError:
        return
    if m > DB_MTIME:
        with LOCK:
            nuevo = json.load(open(DB_FILE, encoding="utf-8"))
            db.clear(); db.update(nuevo); db.setdefault("sessions", {})
            DB_MTIME = m

@app.before_request
def _lock():
    LOCK.acquire()
    refrescar_db()
@app.teardown_request
def _unlock(e): LOCK.release()
@app.after_request
def headers(r):
    r.headers.update({"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
                      "Referrer-Policy": "same-origin", "Cache-Control": "no-store" if request.path.startswith("/api") else "no-cache"})
    return r

def err(msg, code=400): return jsonify(error=msg), code
def okdate(s): return bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", s or ""))
def digits(s): return "".join(c for c in str(s) if c.isdigit())

def throttled(key):
    n, t = FAILS.get(key, (0, 0))
    return n >= 5 and time.time() - t < 600
def failed(key): FAILS[key] = (FAILS.get(key, (0, 0))[0] + 1, time.time())

def es_hash(v): return isinstance(v, str) and (v.startswith("pbkdf2:") or v.startswith("scrypt:"))
def verificar_clave(guardado, intento):
    """Funciona tanto con claves ya cifradas como con las que quedaron en texto plano
    de una versión anterior, para no dejar a nadie bloqueado al actualizar el código."""
    if es_hash(guardado): return chk(guardado, intento)
    return guardado == intento  # texto plano heredado

def public(u):
    return {
        "id": u.get("id", ""),
        "usuario": u.get("usuario", ""),
        "email": u.get("email", ""),
        "tel": u.get("tel", ""),
        "nombre": u.get("nombre", ""),
        "foto": u.get("foto", "")
    }

def tok(t): return str(t or "")

def session(u):
    t = secrets.token_urlsafe(32)
    now = time.time()
    db["sessions"] = {k: v for k, v in db["sessions"].items() if v["exp"] > now}
    db["sessions"][tok(t)] = {"uid": u["id"], "exp": now + TTL}
    save()
    return jsonify(token=t, user=public(u))

def me():
    s = db["sessions"].get(tok(request.headers.get("X-Token", "")))
    u = db["users"].get(s["uid"]) if s and s["exp"] > time.time() else None
    if u:
        for k, v in (("extras", []), ("cierres", {}), ("gastos", []), ("bases", {}), ("credits", [])): u.setdefault(k, v)
    return u

def find(key):
    k = (key or "").strip().lower()
    return next((u for u in db["users"].values() if k and k == u["usuario"].lower()), None)

@app.get("/")
def index(): return app.send_static_file("index.html")

# ---------- Panel de administración para crear usuarios ----------
ADMIN_SHELL_CSS = """
<style>
:root{--ac:#10b981;--on:#fff;--bg:#0a110f;--txt:#e9f3ef;--mut:#92a69e;--glass:rgba(24,36,32,.55);--bd:rgba(255,255,255,.09);--solid:#16221e;--sh:0 12px 32px rgba(0,0,0,.45);--inp:rgba(255,255,255,.06)}
*{box-sizing:border-box;margin:0;-webkit-tap-highlight-color:transparent}
body{font-family:Manrope,system-ui,sans-serif;background:var(--bg);color:var(--txt);min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px}
body::before,body::after{content:"";position:fixed;border-radius:50%;filter:blur(90px);z-index:-1;background:var(--ac)}
body::before{width:300px;height:300px;top:-80px;right:-90px;opacity:.3}body::after{width:260px;height:260px;bottom:40px;left:-100px;opacity:.18}
.glass{background:var(--glass);border:1px solid var(--bd);box-shadow:var(--sh);backdrop-filter:blur(18px) saturate(1.4);-webkit-backdrop-filter:blur(18px) saturate(1.4)}
.card{width:100%;max-width:380px;border-radius:24px;padding:28px}
.brand{text-align:center;margin-bottom:18px}
.av{width:60px;height:60px;border-radius:20px;background:linear-gradient(140deg,var(--ac),color-mix(in srgb,var(--ac) 60%,#000));display:grid;place-items:center;color:#fff;font-size:1.5rem;margin:0 auto 10px}
.brand h1{font-size:1.3rem;font-weight:800}.brand p{color:var(--mut);font-size:.82rem;margin-top:4px}
label{display:block;font-size:.76rem;font-weight:700;color:var(--mut);margin:14px 0 6px;text-transform:uppercase;letter-spacing:.03em}
input{width:100%;padding:13px 14px;border-radius:14px;border:1px solid var(--bd);background:var(--inp);color:var(--txt);font:inherit;outline:0}
input:focus{border-color:var(--ac);box-shadow:0 0 0 3px color-mix(in srgb,var(--ac) 25%,transparent)}
.pass-box{position:relative}.pass-box input{padding-right:42px}
.pass-toggle{position:absolute;right:10px;top:50%;transform:translateY(-50%);background:none;border:0;color:var(--mut);cursor:pointer;font-size:1rem}
.btn{width:100%;padding:14px;border:0;border-radius:15px;background:var(--ac);color:#fff;font:800 .92rem Manrope;cursor:pointer;margin-top:18px}
.link{display:block;text-align:center;color:var(--ac);font:700 .82rem Manrope;margin-top:14px;text-decoration:none}
.msg{padding:12px 14px;border-radius:14px;font-weight:700;font-size:.85rem;margin-bottom:14px}
.msg.ok{background:rgba(16,185,129,.16);color:#10b981}
.msg.err{background:rgba(239,68,68,.16);color:#ef4444}
</style>
<link href="https://fonts.googleapis.com/css2?family=Manrope:wght@400;600;700;800&display=swap" rel="stylesheet">
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.2/css/all.min.css">
"""

def admin_page(mensaje=None, ok=False):
    msg_html = ""
    if mensaje:
        msg_html = '<div class="msg ' + ("ok" if ok else "err") + '">' + mensaje + "</div>"
    return ("""<!DOCTYPE html><html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Administrador . Tu Cobro</title>"""
        + ADMIN_SHELL_CSS +
        """</head><body><div class="glass card">
<div class="brand"><div class="av"><i class="fa-solid fa-user-shield"></i></div><h1>Panel de administrador</h1><p>Crea el acceso de un nuevo cliente</p></div>"""
        + msg_html +
        """<form method="POST">
<label>Clave maestra</label>
<div class="pass-box"><input name="admin_key" id="ak" type="password" required autocomplete="off"><button type="button" class="pass-toggle" onclick="const i=document.getElementById('ak');i.type=i.type==='password'?'text':'password'"><i class="fa-solid fa-eye"></i></button></div>
<label>Usuario</label><input name="usuario" required minlength="3" autocomplete="off">
<label>Contraseña</label><input name="password" type="password" required minlength="6" autocomplete="new-password">
<label>Código de seguridad (PIN)</label><input name="pin" required minlength="4" inputmode="numeric" autocomplete="off">
<label>Nombre visible (opcional)</label><input name="nombre" maxlength="40" autocomplete="off">
<button class="btn" type="submit">Crear usuario</button>
</form><a class="link" href="/">Volver al inicio</a></div></body></html>""")

@app.route("/admin", methods=["GET", "POST"])
def admin_panel():
    if request.method == "POST":
        key = f"admin:{request.remote_addr}"
        if throttled(key):
            return admin_page("Demasiados intentos. Espera 10 minutos e inténtalo de nuevo.", ok=False), 429
        if request.form.get("admin_key") != ADMIN_KEY:
            failed(key)
            return admin_page("Clave de administrador incorrecta.", ok=False), 403
        FAILS.pop(key, None)
        uname = request.form.get("usuario", "").strip()
        pwd = request.form.get("password", "").strip()
        pin = request.form.get("pin", "").strip()
        nombre = request.form.get("nombre", "").strip()[:40]
        if len(uname) < 3 or len(pwd) < 6 or len(pin) < 4:
            return admin_page("Usuario (mín. 3), contraseña (mín. 6) y PIN (mín. 4) son obligatorios.", ok=False), 400
        if find(uname):
            return admin_page(f"El usuario '{uname}' ya existe en el sistema.", ok=False), 400
        uid = uuid.uuid4().hex[:10]
        db["users"][uid] = {
            "id": uid, "usuario": uname, "nombre": nombre or uname,
            "password": gen(pwd), "pin": gen(pin),
            "foto": "", "credits": [], "gastos": [], "extras": [], "bases": {}, "cierres": {}
        }
        save()
        return admin_page(f"Cliente '{uname}' creado con éxito. Ya puede iniciar sesión.", ok=True)
    return admin_page()

# ---------- Autenticación ----------
@app.post("/api/login")
def login():
    d = request.json or {}
    key = f"login:{request.remote_addr}:{str(d.get('id', '')).lower()}"
    if throttled(key): return err("Demasiados intentos. Espera 10 minutos e inténtalo de nuevo", 429)
    u = find(d.get("id"))
    intento_pass = str(d.get("password", ""))
    if not u or not verificar_clave(u.get("password", ""), intento_pass):
        failed(key)
        return err("Usuario o contraseña incorrectos", 401)
    FAILS.pop(key, None)
    if not es_hash(u.get("password", "")):  # migración silenciosa de claves antiguas en texto plano
        u["password"] = gen(intento_pass)
        save()
    return session(u)

@app.post("/api/recover")
def recover():
    d = request.json or {}
    key = f"rec:{request.remote_addr}:{str(d.get('id', '')).lower()}"
    if throttled(key): return err("Demasiados intentos. Espera 10 minutos", 429)
    u = find(d.get("id"))
    if not u or not verificar_clave(u.get("pin", ""), str(d.get("pin", ""))) or len(d.get("password", "")) < 6:
        failed(key)
        return err("Usuario o código incorrecto, o contraseña menor a 6 caracteres", 401)
    FAILS.pop(key, None)
    u["password"] = gen(str(d.get("password")))
    if not es_hash(u.get("pin", "")): u["pin"] = gen(str(d.get("pin")))
    for k in [k for k, v in db["sessions"].items() if v["uid"] == u["id"]]: del db["sessions"][k]
    save()
    return jsonify(ok=True)

@app.post("/api/logout")
def logout():
    db["sessions"].pop(tok(request.headers.get("X-Token", "")), None); save()
    return jsonify(ok=True)

@app.get("/api/me")
def whoami():
    u = me()
    return (jsonify(user=public(u)) if u else err("Sesión expirada", 401))

@app.put("/api/profile")
def profile():
    u = me()
    if not u: return err("Sesión expirada", 401)
    d = request.json or {}
    if "nombre" in d: u["nombre"] = str(d["nombre"]).strip()[:40]
    if "foto" in d and str(d["foto"]).startswith("data:image/") and len(d["foto"]) < 400_000: u["foto"] = d["foto"]
    save()
    return jsonify(user=public(u))

# ---------- Cobros ----------
def closed(u, f): return bool(u["cierres"].get(f))

def prev_day_str(d):
    dt = datetime.strptime(d, "%Y-%m-%d") - timedelta(days=1)
    return dt.strftime("%Y-%m-%d")

def summary(u, d):
    prev_d = prev_day_str(d)
    rows, todos_creditos, activos, hist, completados = [], [], [], [], []
    rec = 0
    abonos_dia_anterior = 0
    cartera = 0
    capital_activo = 0
    total_cancelado = 0
    total_cartulinas_activas = 0
    total_abonadas = 0
    boletas_dia = 0

    for c in u["credits"]:
        abonos = c.get("abonos", [])
        pagado = sum(a["monto"] for a in abonos)
        saldo = max(round(c["total"] - pagado), 0)
        hoy_abonos = [a for a in abonos if a["fecha"] == d]
        hoy = sum(a["monto"] for a in hoy_abonos)
        hoy_registrado = len(hoy_abonos) > 0
        boletas_dia += len(hoy_abonos)

        abonos_dia_anterior += sum(a["monto"] for a in abonos if a["fecha"] == prev_d)
        rec += hoy
        cartera += saldo

        bal = c["total"]
        for idx, a in enumerate(abonos):
            bal -= a["monto"]
            hist.append(dict(
                cid=c["id"],
                idx=idx,
                fecha=a["fecha"],
                cliente=c["cliente"],
                monto=int(a["monto"]),
                saldo=int(max(round(bal), 0))
            ))

        if saldo > 0:
            total_cartulinas_activas += 1
            capital_activo += int(c.get("capital", 0))
            activos.append(dict(
                id=c["id"],
                cliente=c["cliente"],
                cc=c.get("cc", ""),
                direccion=c.get("direccion", ""),
                tel=c.get("tel", ""),
                capital=int(c.get("capital", 0)),
                interes=c.get("interes", 0),
                dias=c.get("dias", 24),
                total=int(c["total"]),
                saldo=int(saldo)
            ))
            if pagado > 0:
                total_abonadas += 1
        else:
            total_cancelado += int(c["total"])
            completados.append(dict(id=c["id"], cliente=c["cliente"], total=int(c["total"])))

        todos_creditos.append(dict(
            id=c["id"],
            cliente=c["cliente"],
            cc=c.get("cc", ""),
            direccion=c.get("direccion", ""),
            tel=c.get("tel", ""),
            capital=int(c.get("capital", 0)),
            interes=c.get("interes", 0),
            dias=c.get("dias", 24),
            saldo=int(saldo),
            cuota=int(c["cuota"])
        ))

        if saldo > 0 or hoy_registrado:
            est = "Pagado" if (hoy >= c["cuota"] and c["cuota"] > 0) or saldo <= 0 else ("En espera" if c.get("espera") == d else "Pendiente")
            rows.append({
                **{k: c.get(k, "") for k in ("id", "cliente", "cc", "direccion", "tel")},
                "capital": int(c.get("capital", 0)),
                "interes": c.get("interes", 0),
                "dias": c.get("dias", 24),
                "total": int(c["total"]),
                "cuota": int(c["cuota"]),
                "saldo": int(saldo),
                "hoy": int(hoy),
                "hoy_registrado": hoy_registrado,
                "estado": est,
                "faltan": int(math.ceil(saldo / c["cuota"]) if saldo and c["cuota"] else 0)
            })

    creditos_dia = sum(c["capital"] for c in u["credits"] if c["fecha"] == d)
    gastos = [g for g in u["gastos"] if g["fecha"] == d]
    extras = [x for x in u["extras"] if x["fecha"] == d]
    gt = sum(g["monto"] for g in gastos)
    et = sum(x["monto"] for x in extras)
    base = u["bases"].get(d, 0)
    ingresos = rec + et
    egresos = creditos_dia + gt
    acumulado = base + rec + et - gt
    caja = base + ingresos - egresos

    hist.sort(key=lambda h: h["fecha"], reverse=True)
    return dict(
        rows=rows,
        todos_creditos=todos_creditos,
        activos=activos,
        completados=completados,
        historial=hist[:80],
        recaudo=int(rec),
        cartera=int(cartera),
        base=int(base),
        creditos=int(creditos_dia),
        abonos_dia_anterior=int(abonos_dia_anterior),
        ingresos=int(ingresos),
        egresos=int(egresos),
        acumulado=int(acumulado),
        boletas=int(boletas_dia),
        total_cartulinas_activas=int(total_cartulinas_activas),
        total_abonadas=int(total_abonadas),
        capital_activo=int(capital_activo),
        total_cancelado=int(total_cancelado),
        gastos=gastos,
        gastos_total=int(gt),
        extras=extras,
        extras_total=int(et),
        abierta=not closed(u, d),
        caja=int(caja)
    )

def guard(f):
    u = me()
    if not u: return None, err("Sesión expirada", 401)
    if not okdate(f): return None, err("Fecha inválida")
    if closed(u, f): return None, err("La caja de ese día está cerrada. Ábrela para registrar movimientos", 423)
    return u, None

@app.get("/api/data")
def data():
    u = me()
    if not u: return err("Sesión expirada", 401)
    if not okdate(request.args.get("date")): return err("Fecha inválida")
    return jsonify(summary(u, request.args["date"]))

@app.get("/api/reports/boletas")
def report_boletas():
    u = me()
    if not u: return err("Sesión expirada", 401)
    desde = request.args.get("desde", "")
    hasta = request.args.get("hasta", "")
    if not okdate(desde) or not okdate(hasta):
        return err("Rango de fechas inválido")
    if desde > hasta:
        return err("La fecha inicial no puede ser mayor que la fecha final")
    items = []
    for c in u["credits"]:
        for a in c.get("abonos", []):
            f = a.get("fecha", "")
            if desde <= f <= hasta:
                items.append({
                    "fecha": f,
                    "cliente": c["cliente"],
                    "monto": int(a.get("monto", 0))
                })
    items.sort(key=lambda x: x["fecha"], reverse=True)
    return jsonify(desde=desde, hasta=hasta, total_boletas=len(items), items=items[:150])

@app.post("/api/credits")
def new_credit():
    d = request.json or {}
    u, e = guard(d.get("fecha"))
    if e: return e
    try:
        cap, it, dias = float(d["capital"]), float(d["interes"]), int(d["dias"])
        assert 0 < cap < 1e10 and 0 <= it <= 1000 and 0 < dias <= 1000 and str(d.get("cliente", "")).strip()
    except Exception: return err("Revisa cliente, capital, interés y plazo")
    total = cap * (1 + it / 100)
    nc = dict(id=uuid.uuid4().hex[:8], cliente=d["cliente"].strip()[:80], cc=digits(d.get("cc", ""))[:15],
              direccion=str(d.get("direccion", "")).strip()[:120], tel=digits(d.get("tel", ""))[:15], capital=int(cap),
              interes=it, dias=dias, total=int(round(total)), cuota=int(math.ceil(total / dias)), fecha=d["fecha"], abonos=[])
    ids, pos = [c["id"] for c in u["credits"]], d.get("despues", "")
    u["credits"].insert(ids.index(pos) + 1 if pos in ids else (0 if not pos else len(ids)), nc)
    save()
    return jsonify(ok=True)

@app.post("/api/credits/<cid>/edit")
def edit_credit(cid):
    u = me()
    if not u: return err("Sesión expirada", 401)
    c = next((c for c in u["credits"] if c["id"] == cid), None)
    if not c: return err("Crédito no encontrado", 404)
    d = request.json or {}
    try:
        cap, it, dias = float(d["capital"]), float(d["interes"]), int(d["dias"])
        assert 0 < cap < 1e10 and 0 <= it <= 1000 and 0 < dias <= 1000 and str(d.get("cliente", "")).strip()
    except Exception: return err("Revisa cliente, capital, interés y plazo")
    total = cap * (1 + it / 100)
    c["cliente"] = d["cliente"].strip()[:80]
    c["cc"] = digits(d.get("cc", c.get("cc", "")))[:15]
    c["direccion"] = str(d.get("direccion", c.get("direccion", ""))).strip()[:120]
    c["tel"] = digits(d.get("tel", c.get("tel", "")))[:15]
    c["capital"] = int(cap)
    c["interes"] = it
    c["dias"] = dias
    c["total"] = int(round(total))
    c["cuota"] = int(math.ceil(total / dias))

    if "despues" in d:
        u["credits"] = [x for x in u["credits"] if x["id"] != cid]
        ids, pos = [x["id"] for x in u["credits"]], d.get("despues", "")
        u["credits"].insert(ids.index(pos) + 1 if pos in ids else (0 if not pos else len(ids)), c)

    save()
    return jsonify(ok=True)

@app.post("/api/credits/<cid>/pay")
def pay(cid):
    d = request.json or {}
    u, e = guard(d.get("fecha"))
    if e: return e
    c = next((c for c in u["credits"] if c["id"] == cid), None)
    try:
        m = float(d["monto"])
        assert 0 <= m < 1e10 and c
    except Exception: return err("Monto inválido")
    c["abonos"].append(dict(fecha=d["fecha"], monto=int(round(m))))
    c.pop("espera", None)
    save()
    return jsonify(ok=True)

@app.get("/api/credits/<cid>/abonos")
def credit_abonos(cid):
    u = me()
    if not u: return err("Sesión expirada", 401)
    c = next((c for c in u["credits"] if c["id"] == cid), None)
    if not c: return err("Crédito no encontrado", 404)
    abonos = c.get("abonos", [])
    items = [{"idx": i, "fecha": a.get("fecha", ""), "monto": int(a.get("monto", 0))} for i, a in enumerate(abonos)]
    items.sort(key=lambda x: x["fecha"], reverse=True)
    return jsonify(cliente=c["cliente"], total=int(c["total"]), items=items)

@app.post("/api/credits/<cid>/pay/delete")
def delete_pay(cid):
    u = me()
    if not u: return err("Sesión expirada", 401)
    c = next((c for c in u["credits"] if c["id"] == cid), None)
    if not c: return err("Crédito no encontrado", 404)
    d = request.json or {}
    fecha = d.get("fecha")
    if fecha and not okdate(fecha): return err("Fecha inválida")

    abonos = c.get("abonos", [])
    idx = d.get("index")
    if isinstance(idx, int) and 0 <= idx < len(abonos):
        abonos.pop(idx)
    elif fecha:
        for i in range(len(abonos) - 1, -1, -1):
            if abonos[i].get("fecha") == fecha:
                abonos.pop(i)
                break
    else:
        return err("Indica la fecha o el abono a eliminar")

    c["abonos"] = abonos
    save()
    return jsonify(ok=True)

@app.post("/api/credits/<cid>/wait")
def wait(cid):
    d = request.json or {}
    u, e = guard(d.get("fecha"))
    if e: return e
    c = next((c for c in u["credits"] if c["id"] == cid), None)
    if c: c["espera"] = d["fecha"]; save()
    return jsonify(ok=True)

@app.post("/api/credits/<cid>/delete")
def delete_credit(cid):
    u = me()
    if not u: return err("Sesión expirada", 401)
    u["credits"] = [c for c in u["credits"] if c["id"] != cid]
    save()
    return jsonify(ok=True)

@app.post("/api/cash")
def cash():
    d = request.json or {}
    if d.get("tipo") == "cierre":
        u = me()
        if not u: return err("Sesión expirada", 401)
        if not okdate(d.get("fecha")): return err("Fecha inválida")
        (u["cierres"].pop(d["fecha"], None) if d.get("abierta") else u["cierres"].__setitem__(d["fecha"], True))
        save(); return jsonify(ok=True)
    u, e = guard(d.get("fecha"))
    if e: return e
    try: m = float(d["monto"]); assert 0 <= m < 1e10
    except Exception: return err("Monto inválido")
    t, concepto = d.get("tipo"), (str(d.get("concepto", "")).strip() or "Sin concepto")[:60]
    if t == "base": u["bases"][d["fecha"]] = int(m)
    elif t == "gasto": u["gastos"].append(dict(fecha=d["fecha"], concepto=concepto, monto=int(m)))
    elif t == "extra": u["extras"].append(dict(fecha=d["fecha"], concepto=concepto, monto=int(m)))
    else: return err("Operación inválida")
    save()
    return jsonify(ok=True)

def safe(v):
    v = str(v)
    return "'" + v if v[:1] in "=+-@" else v

@app.get("/api/export")
def export():
    u = me()
    if not u: return err("Sesión expirada", 401)
    d = request.args.get("date", "")
    if not okdate(d): return err("Fecha inválida")
    s, out = summary(u, d), io.StringIO()
    w = csv.writer(out, delimiter=';')
    w.writerow(["Tu Cobro", d])
    w.writerow([])
    w.writerow(["Base", int(s["base"])])
    w.writerow(["Créditos", int(s["creditos"])])
    w.writerow(["Total Abonos Día anterior", int(s["abonos_dia_anterior"])])
    w.writerow(["Ingresos", int(s["ingresos"])])
    w.writerow(["Egresos", int(s["egresos"])])
    w.writerow(["Acumulado", int(s["acumulado"])])
    w.writerow(["Boletas", int(s["boletas"])])
    w.writerow(["Total cartulinas activas", int(s["total_cartulinas_activas"])])
    w.writerow(["Total abonadas", int(s["total_abonadas"])])
    w.writerow(["Capital activo", int(s["capital_activo"])])
    w.writerow(["Total cancelado", int(s["total_cancelado"])])
    w.writerow([])
    w.writerow(["CLIENTE", "CUOTA", "CUOTA PENDIENTE", "ABONO HOY", "SALDO", "ESTADO"])
    for r in s["rows"]:
        pago_hoy = int(r["hoy"])
        estado_txt = "PAGADO" if pago_hoy > 0 else "PENDIENTE"
        w.writerow([safe(r["cliente"]), int(r["cuota"]), int(r["faltan"]), pago_hoy, int(r["saldo"]), estado_txt])
    return Response("\ufeff" + out.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f"attachment; filename=tu-cobro-{d}.csv"})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", 5000)), debug=os.getenv("TUCOBRO_DEBUG") == "1")
