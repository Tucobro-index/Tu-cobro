"""Tu Cobro - backend Flask. Persistencia JSON atómica con copias diarias (data.json + backups/)."""
import csv, io, json, math, os, re, secrets, shutil, threading, time, uuid
from datetime import datetime, timedelta
from flask import Flask, jsonify, request, Response

BASE = os.path.dirname(os.path.abspath(__file__))
DB_FILE = os.path.join(BASE, "data.json")
TTL = 30 * 86400
LOCK = threading.RLock()
app = Flask(__name__, static_folder="static", static_url_path="/static")
app.config["MAX_CONTENT_LENGTH"] = 1_000_000
db = json.load(open(DB_FILE, encoding="utf-8")) if os.path.exists(DB_FILE) else {"users": {}}
db.setdefault("sessions", {})

def save():
    tmp = DB_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f: json.dump(db, f, ensure_ascii=False)
    os.replace(tmp, DB_FILE)
    bd = os.path.join(BASE, "backups"); os.makedirs(bd, exist_ok=True)
    shutil.copy(DB_FILE, os.path.join(bd, f"data-{datetime.now():%Y%m%d}.json"))
    for old in sorted(os.listdir(bd))[:-14]: os.remove(os.path.join(bd, old))

@app.before_request
def _lock(): LOCK.acquire()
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

# ---------- Panel de Administración Privado para Crear Usuarios ----------
@app.route("/admin", methods=["GET", "POST"])
def admin_panel():
    if request.method == "POST":
        ADMIN_SECRET = "sebastian2026"
        if request.form.get("admin_key") != ADMIN_SECRET:
            return "<h3>❌ Clave de administrador incorrecta. <a href='/admin'>Volver</a></h3>", 403
        uname = request.form.get("usuario", "").strip()
        pwd = request.form.get("password", "").strip()
        pin = request.form.get("pin", "").strip()
        if not uname or not pwd or not pin:
            return "<h3>❌ Todos los campos son obligatorios. <a href='/admin'>Volver</a></h3>", 400
        if find(uname):
            return f"<h3>❌ El usuario '{uname}' ya existe en el sistema. <a href='/admin'>Volver</a></h3>", 400
        uid = uuid.uuid4().hex[:10]
        db["users"][uid] = {
            "id": uid, "usuario": uname, "nombre": uname, "password": pwd, "pin": pin,
            "foto": "", "credits": [], "gastos": [], "extras": [], "bases": {}, "cierres": {}
        }
        save()
        return f"<h3>✅ ¡Cliente '{uname}' creado con éxito! <a href='/'>Ir al inicio de sesión</a></h3>"
    return '''<!DOCTYPE html>
<html lang="es">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Admin - Tu Cobro</title>
<style>body{font-family:sans-serif;background:#0a110f;color:#fff;display:grid;place-items:center;height:100vh;margin:0}
form{background:#16221e;padding:24px;border-radius:16px;width:320px;box-shadow:0 10px 30px rgba(0,0,0,.5);display:flex;flex-direction:column;gap:12px}
input,button{padding:12px;border-radius:10px;border:1px solid rgba(255,255,255,.1);background:rgba(255,255,255,.05);color:#fff;font-size:1rem;outline:0}
input:focus{border-color:#10b981}
button{background:#10b981;cursor:pointer;font-weight:bold;border:0;margin-top:6px}
h3{margin:0 0 10px;text-align:center;color:#10b981}
a{color:#10b981;text-decoration:none;font-size:.9rem;text-align:center}
</style>
</head>
<body>
<form method="POST">
  <h3>Crear Nuevo Cliente</h3>
  <input name="admin_key" type="password" placeholder="Clave maestra de admin" required>
  <input name="usuario" placeholder="Usuario del cliente" required>
  <input name="password" type="password" placeholder="Contraseña" required>
  <input name="pin" placeholder="PIN de seguridad (4 dígitos)" required>
  <button type="submit">Guardar Cuenta</button>
  <a href="/">Volver al inicio</a>
</form>
</body>
</html>'''

# ---------- Autenticación ----------
@app.post("/api/login")
def login():
    d = request.json or {}
    u = find(d.get("id"))
    if not u or u.get("password") != str(d.get("password", "")):
        return err("Usuario o contraseña incorrectos", 401)
    return session(u)

@app.post("/api/recover")
def recover():
    d = request.json or {}
    u = find(d.get("id"))
    if not u or str(u.get("pin", "")) != str(d.get("pin", "")) or len(d.get("password", "")) < 6:
        return err("Usuario o código incorrecto, o contraseña menor a 6 caracteres", 401)
    u["password"] = str(d.get("password"))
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
