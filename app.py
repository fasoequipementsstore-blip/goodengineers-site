"""GOOD ENGINEERS - site public + reception des candidatures.

Donnees : SQLite + fichiers dans DATA_DIR (volume persistant /data).
Espace admin : /admin, protege par ADMIN_USER / ADMIN_PASSWORD (variables d'environnement).
"""
import csv
import hashlib
import hmac
import io
import os
import re
import secrets
import sqlite3
import time
import uuid
from datetime import datetime, timezone

from flask import (Flask, Response, abort, g, jsonify, redirect, render_template_string,
                   request, send_file, send_from_directory, url_for)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.environ.get("DATA_DIR", "/data")
UPLOAD_DIR = os.path.join(DATA_DIR, "uploads")
DB_PATH = os.path.join(DATA_DIR, "candidatures.db")
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
SECRET = os.environ.get("SECRET_KEY") or secrets.token_hex(32)

CV_MAX = 5 * 1024 * 1024
PHOTO_MAX = 2 * 1024 * 1024
RATE_LIMIT = 5          # candidatures par IP
RATE_WINDOW = 3600      # par heure

FILIERES = {
    "ciel-ouvert": "Mine à Ciel Ouvert (Industriel)",
    "souterrain": "Mine Souterraine (Industriel)",
    "traitement": "Traitement des Minerais (Industriel)",
    "artisanal": "Mine Artisanale",
}
EXPERIENCES = {"0": "Aucune", "1-2": "1 à 2 ans", "3-5": "3 à 5 ans", "5+": "Plus de 5 ans"}
STATUTS = {"nouveau": "Nouveau", "en-cours": "En cours d'étude", "retenu": "Retenu", "non-retenu": "Non retenu"}

os.makedirs(UPLOAD_DIR, exist_ok=True)

app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = 8 * 1024 * 1024

_hits = {}


# ---------------------------------------------------------------- base de donnees
def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA journal_mode=WAL")
    return g.db


@app.teardown_appcontext
def _close(_exc):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""CREATE TABLE IF NOT EXISTS candidatures (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ref TEXT UNIQUE NOT NULL,
        cree_le TEXT NOT NULL,
        nom TEXT NOT NULL, prenom TEXT NOT NULL,
        email TEXT NOT NULL, telephone TEXT NOT NULL,
        date_naissance TEXT, nationalite TEXT,
        diplome TEXT, etablissement TEXT,
        filiere TEXT NOT NULL, experience TEXT,
        motivation TEXT,
        cv_fichier TEXT, cv_nom TEXT,
        photo_fichier TEXT, photo_nom TEXT,
        statut TEXT NOT NULL DEFAULT 'nouveau',
        notes TEXT DEFAULT '',
        ip TEXT)""")
    conn.commit()
    conn.close()


init_db()


# ---------------------------------------------------------------- utilitaires
@app.after_request
def _headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    return resp


def client_ip():
    fwd = request.headers.get("X-Forwarded-For", "")
    return (fwd.split(",")[0].strip() if fwd else request.remote_addr) or "?"


def rate_limited(ip):
    now = time.time()
    hits = [t for t in _hits.get(ip, []) if now - t < RATE_WINDOW]
    _hits[ip] = hits
    if len(hits) >= RATE_LIMIT:
        return True
    hits.append(now)
    return False


def clean(value, maxlen=200):
    return (value or "").strip()[:maxlen]


def check_file(storage, kind):
    """Retourne (bytes, extension) ou leve ValueError."""
    if not storage or not storage.filename:
        return None, None
    data = storage.read()
    if not data:
        return None, None
    name = storage.filename.lower()
    if kind == "cv":
        if len(data) > CV_MAX:
            raise ValueError("Le CV dépasse 5 Mo.")
        if name.endswith(".pdf") and data[:4] == b"%PDF":
            return data, "pdf"
        if name.endswith(".docx") and data[:2] == b"PK":
            return data, "docx"
        if name.endswith(".doc") and data[:8] == bytes.fromhex("D0CF11E0A1B11AE1"):
            return data, "doc"
        raise ValueError("Le CV doit être un fichier PDF, DOC ou DOCX valide.")
    if len(data) > PHOTO_MAX:
        raise ValueError("La photo dépasse 2 Mo.")
    if data[:3] == b"\xff\xd8\xff":
        return data, "jpg"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return data, "png"
    raise ValueError("La photo doit être une image JPG ou PNG.")


def save_file(data, ext):
    fname = uuid.uuid4().hex + "." + ext
    with open(os.path.join(UPLOAD_DIR, fname), "wb") as fh:
        fh.write(data)
    return fname


# ---------------------------------------------------------------- site public
@app.route("/")
def index():
    return send_from_directory(BASE_DIR, "index.html")


@app.route("/img/<path:filename>")
def images(filename):
    return send_from_directory(os.path.join(BASE_DIR, "img"), filename, max_age=86400)


@app.route("/health")
def health():
    return "ok"


@app.route("/api/candidature", methods=["POST"])
def candidature():
    f = request.form
    if f.get("website"):  # champ piege anti-robots
        return jsonify(ok=True, ref="GE-OK")
    ip = client_ip()
    if rate_limited(ip):
        return jsonify(ok=False, error="Trop de candidatures depuis cette connexion. Réessayez plus tard."), 429

    data = {k: clean(f.get(k)) for k in (
        "nom", "prenom", "email", "telephone", "dateNaissance", "nationalite",
        "diplome", "etablissement", "filiere", "experience")}
    data["motivation"] = clean(f.get("motivation"), 4000)

    missing = [k for k in ("nom", "prenom", "email", "telephone", "dateNaissance", "nationalite", "filiere") if not data[k]]
    if missing:
        return jsonify(ok=False, error="Merci de remplir tous les champs obligatoires."), 400
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", data["email"]):
        return jsonify(ok=False, error="Adresse email invalide."), 400
    if data["filiere"] not in FILIERES:
        return jsonify(ok=False, error="Filière invalide."), 400
    if data["experience"] not in EXPERIENCES:
        data["experience"] = "0"
    if f.get("consentement") != "oui":
        return jsonify(ok=False, error="Merci d'accepter le traitement de vos données."), 400

    try:
        cv_data, cv_ext = check_file(request.files.get("cv"), "cv")
        ph_data, ph_ext = check_file(request.files.get("photo"), "photo")
    except ValueError as exc:
        return jsonify(ok=False, error=str(exc)), 400
    if not cv_data:
        return jsonify(ok=False, error="Merci de joindre votre CV."), 400

    cv_file = save_file(cv_data, cv_ext)
    ph_file = save_file(ph_data, ph_ext) if ph_data else None
    ref = "GE-" + datetime.now(timezone.utc).strftime("%y%m") + "-" + secrets.token_hex(3).upper()

    db().execute(
        """INSERT INTO candidatures (ref, cree_le, nom, prenom, email, telephone, date_naissance,
        nationalite, diplome, etablissement, filiere, experience, motivation,
        cv_fichier, cv_nom, photo_fichier, photo_nom, ip)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (ref, datetime.now(timezone.utc).isoformat(timespec="seconds"), data["nom"].upper(), data["prenom"],
         data["email"], data["telephone"], data["dateNaissance"], data["nationalite"], data["diplome"],
         data["etablissement"], data["filiere"], data["experience"], data["motivation"],
         cv_file, clean(request.files["cv"].filename, 150), ph_file,
         clean(request.files["photo"].filename, 150) if ph_file else None, ip))
    db().commit()
    return jsonify(ok=True, ref=ref)


# ---------------------------------------------------------------- espace admin
def require_admin():
    if not ADMIN_PASSWORD:
        abort(Response("Espace admin désactivé : définissez ADMIN_PASSWORD dans Coolify.", 503))
    auth = request.authorization
    ok = auth and hmac.compare_digest(auth.username or "", ADMIN_USER) and \
        hmac.compare_digest(auth.password or "", ADMIN_PASSWORD)
    if not ok:
        abort(Response("Authentification requise", 401,
                       {"WWW-Authenticate": 'Basic realm="GOOD ENGINEERS Admin", charset="UTF-8"'}))


def csrf_token():
    return hmac.new(SECRET.encode(), b"csrf-admin", hashlib.sha256).hexdigest()


def check_csrf():
    if not hmac.compare_digest(request.form.get("csrf", ""), csrf_token()):
        abort(400)


ADMIN_CSS = """
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Public Sans',Arial,sans-serif;background:#141414;color:#EDEAE3;font-size:14px}
a{color:#FFC20E}
header{background:#0B0B0B;border-bottom:6px solid #FFC20E;padding:14px 28px;display:flex;align-items:center;gap:14px}
header img{height:46px;border-radius:6px}
header h1{font-family:Oswald,Arial,sans-serif;font-size:20px;text-transform:uppercase;letter-spacing:.06em}
header h1 span{color:#FFC20E}
header nav{margin-left:auto;display:flex;gap:16px}
main{padding:28px;max-width:1300px;margin:0 auto}
.stats{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:22px}
.stat{background:#1E1E1E;border-left:4px solid #FFC20E;padding:12px 18px;border-radius:6px;min-width:140px}
.stat b{display:block;font-family:Oswald,Arial,sans-serif;font-size:26px;color:#FFC20E}
form.filtres{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:16px}
input,select,textarea{background:#1E1E1E;border:1px solid #3A3A3A;color:#EDEAE3;padding:9px 12px;border-radius:6px;font:inherit}
textarea{width:100%;min-height:90px}
button,.btn{background:#FFC20E;color:#111;border:none;padding:9px 16px;border-radius:6px;font-weight:700;cursor:pointer;text-decoration:none;display:inline-block}
.btn-sec{background:#2A2A2A;color:#EDEAE3}
.btn-danger{background:#B3261E;color:#fff}
table{width:100%;border-collapse:collapse;background:#1B1B1B;border-radius:8px;overflow:hidden}
th{background:#0B0B0B;color:#FFC20E;text-align:left;padding:10px;font-size:12px;text-transform:uppercase;letter-spacing:.05em}
td{padding:10px;border-top:1px solid #2A2A2A;vertical-align:top}
tr:hover td{background:#222}
.badge{padding:3px 9px;border-radius:20px;font-size:12px;font-weight:700;white-space:nowrap}
.b-nouveau{background:#FFC20E;color:#111}.b-en-cours{background:#2F6FDB;color:#fff}
.b-retenu{background:#1E8E3E;color:#fff}.b-non-retenu{background:#555;color:#fff}
.fiche{display:grid;grid-template-columns:200px 1fr;gap:28px;background:#1B1B1B;padding:24px;border-radius:10px}
.fiche img{width:200px;border-radius:8px;border:2px solid #FFC20E}
.nophoto{width:200px;height:240px;background:#222;border-radius:8px;display:flex;align-items:center;justify-content:center;color:#777}
dl{display:grid;grid-template-columns:180px 1fr;gap:8px 16px}
dt{color:#9A968E}
.bloc{margin-top:22px}
.bloc h3{font-family:Oswald,Arial,sans-serif;color:#FFC20E;text-transform:uppercase;margin-bottom:10px}
.motiv{white-space:pre-wrap;background:#141414;padding:14px;border-radius:6px;line-height:1.6}
.vide{padding:40px;text-align:center;color:#888;background:#1B1B1B;border-radius:8px}
@media(max-width:760px){.fiche{grid-template-columns:1fr}dl{grid-template-columns:1fr}main{padding:16px}}
"""

ADMIN_HEAD = """<!DOCTYPE html><html lang="fr"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>Candidatures - GOOD ENGINEERS</title><link rel="icon" href="/img/favicon.png">
<link href="https://fonts.googleapis.com/css2?family=Oswald:wght@500;700&family=Public+Sans:wght@400;600;700&display=swap" rel="stylesheet">
<style>{{ css|safe }}</style></head><body>
<header><img src="/img/logo.jpg" alt=""><h1>Good <span>Engineers</span> — Candidatures</h1>
<nav><a href="/admin">Liste</a><a href="/admin/export.csv">Export CSV</a><a href="/">Site public</a></nav></header><main>"""

LIST_TPL = ADMIN_HEAD + """
<div class="stats">
  <div class="stat"><b>{{ total }}</b>Candidatures</div>
  {% for k, label in statuts.items() %}<div class="stat"><b>{{ counts.get(k, 0) }}</b>{{ label }}</div>{% endfor %}
</div>
<form class="filtres" method="get">
  <input name="q" value="{{ q }}" placeholder="Nom, email, téléphone, réf.">
  <select name="filiere"><option value="">Toutes filières</option>
  {% for k, v in filieres.items() %}<option value="{{ k }}" {{ 'selected' if k == filiere }}>{{ v }}</option>{% endfor %}</select>
  <select name="statut"><option value="">Tous statuts</option>
  {% for k, v in statuts.items() %}<option value="{{ k }}" {{ 'selected' if k == statut }}>{{ v }}</option>{% endfor %}</select>
  <button>Filtrer</button> <a class="btn btn-sec" href="/admin">Réinitialiser</a>
</form>
{% if rows %}
<table><tr><th>Réf.</th><th>Date</th><th>Candidat</th><th>Contact</th><th>Filière</th><th>Expérience</th><th>Statut</th><th></th></tr>
{% for r in rows %}<tr>
<td>{{ r.ref }}</td><td>{{ r.cree_le[:10] }}</td>
<td><b>{{ r.nom }}</b> {{ r.prenom }}<br><small>{{ r.diplome or '' }}</small></td>
<td>{{ r.email }}<br>{{ r.telephone }}</td>
<td>{{ filieres.get(r.filiere, r.filiere) }}</td><td>{{ experiences.get(r.experience, '') }}</td>
<td><span class="badge b-{{ r.statut }}">{{ statuts.get(r.statut, r.statut) }}</span></td>
<td><a class="btn" href="/admin/c/{{ r.id }}">Ouvrir</a></td></tr>{% endfor %}
</table>
{% else %}<div class="vide">Aucune candidature pour le moment.</div>{% endif %}
</main></body></html>"""

FICHE_TPL = ADMIN_HEAD + """
<p style="margin-bottom:14px"><a href="/admin">← Retour à la liste</a></p>
<div class="fiche">
  <div>{% if r.photo_fichier %}<img src="/admin/fichier/{{ r.id }}/photo" alt="Photo">{% else %}<div class="nophoto">Pas de photo</div>{% endif %}
  <p style="margin-top:14px"><a class="btn" href="/admin/fichier/{{ r.id }}/cv">Télécharger le CV</a></p></div>
  <div>
    <h2 style="font-family:Oswald,Arial;font-size:28px;margin-bottom:4px">{{ r.nom }} {{ r.prenom }}</h2>
    <p style="margin-bottom:18px;color:#9A968E">Réf. {{ r.ref }} · reçue le {{ r.cree_le.replace('T', ' à ')[:19] }} UTC ·
    <span class="badge b-{{ r.statut }}">{{ statuts.get(r.statut, r.statut) }}</span></p>
    <dl>
      <dt>Email</dt><dd><a href="mailto:{{ r.email }}">{{ r.email }}</a></dd>
      <dt>Téléphone</dt><dd>{{ r.telephone }}</dd>
      <dt>Date de naissance</dt><dd>{{ r.date_naissance }}</dd>
      <dt>Nationalité</dt><dd>{{ r.nationalite }}</dd>
      <dt>Dernier diplôme</dt><dd>{{ r.diplome or '—' }}</dd>
      <dt>Établissement</dt><dd>{{ r.etablissement or '—' }}</dd>
      <dt>Filière souhaitée</dt><dd>{{ filieres.get(r.filiere, r.filiere) }}</dd>
      <dt>Expérience</dt><dd>{{ experiences.get(r.experience, '') }}</dd>
      <dt>CV</dt><dd>{{ r.cv_nom }}</dd>
    </dl>
    <div class="bloc"><h3>Motivation</h3><div class="motiv">{{ r.motivation or '—' }}</div></div>
    <div class="bloc"><h3>Suivi</h3>
      <form method="post" action="/admin/c/{{ r.id }}/suivi">
        <input type="hidden" name="csrf" value="{{ csrf }}">
        <p style="margin-bottom:10px"><select name="statut">{% for k, v in statuts.items() %}
        <option value="{{ k }}" {{ 'selected' if k == r.statut }}>{{ v }}</option>{% endfor %}</select></p>
        <textarea name="notes" placeholder="Notes internes (entretien, remarques...)">{{ r.notes or '' }}</textarea>
        <p style="margin-top:10px"><button>Enregistrer</button></p>
      </form>
    </div>
    <div class="bloc">
      <form method="post" action="/admin/c/{{ r.id }}/supprimer" onsubmit="return confirm('Supprimer définitivement cette candidature et ses fichiers ?')">
        <input type="hidden" name="csrf" value="{{ csrf }}"><button class="btn-danger">Supprimer la candidature</button>
      </form>
    </div>
  </div>
</div>
</main></body></html>"""


def tpl_ctx(**kw):
    kw.update(css=ADMIN_CSS, filieres=FILIERES, statuts=STATUTS, experiences=EXPERIENCES, csrf=csrf_token())
    return kw


def get_row(cid):
    row = db().execute("SELECT * FROM candidatures WHERE id=?", (cid,)).fetchone()
    if not row:
        abort(404)
    return row


@app.route("/admin")
def admin_list():
    require_admin()
    q, filiere, statut = clean(request.args.get("q")), request.args.get("filiere", ""), request.args.get("statut", "")
    sql, args = "SELECT * FROM candidatures WHERE 1=1", []
    if q:
        sql += " AND (nom LIKE ? OR prenom LIKE ? OR email LIKE ? OR telephone LIKE ? OR ref LIKE ?)"
        args += ["%" + q + "%"] * 5
    if filiere in FILIERES:
        sql += " AND filiere=?"
        args.append(filiere)
    if statut in STATUTS:
        sql += " AND statut=?"
        args.append(statut)
    rows = db().execute(sql + " ORDER BY id DESC", args).fetchall()
    counts = dict(db().execute("SELECT statut, COUNT(*) FROM candidatures GROUP BY statut").fetchall())
    total = db().execute("SELECT COUNT(*) FROM candidatures").fetchone()[0]
    return render_template_string(LIST_TPL, **tpl_ctx(rows=rows, counts=counts, total=total,
                                                      q=q, filiere=filiere, statut=statut))


@app.route("/admin/c/<int:cid>")
def admin_fiche(cid):
    require_admin()
    return render_template_string(FICHE_TPL, **tpl_ctx(r=get_row(cid)))


@app.route("/admin/c/<int:cid>/suivi", methods=["POST"])
def admin_suivi(cid):
    require_admin()
    check_csrf()
    get_row(cid)
    statut = request.form.get("statut")
    if statut not in STATUTS:
        abort(400)
    db().execute("UPDATE candidatures SET statut=?, notes=? WHERE id=?",
                 (statut, clean(request.form.get("notes"), 4000), cid))
    db().commit()
    return redirect(url_for("admin_fiche", cid=cid))


@app.route("/admin/c/<int:cid>/supprimer", methods=["POST"])
def admin_supprimer(cid):
    require_admin()
    check_csrf()
    row = get_row(cid)
    for fname in (row["cv_fichier"], row["photo_fichier"]):
        if fname:
            try:
                os.remove(os.path.join(UPLOAD_DIR, fname))
            except OSError:
                pass
    db().execute("DELETE FROM candidatures WHERE id=?", (cid,))
    db().commit()
    return redirect(url_for("admin_list"))


@app.route("/admin/fichier/<int:cid>/<kind>")
def admin_fichier(cid, kind):
    require_admin()
    row = get_row(cid)
    if kind == "cv" and row["cv_fichier"]:
        ext = row["cv_fichier"].rsplit(".", 1)[1]
        nom = re.sub(r"[^A-Za-z0-9_-]", "_", row["nom"] + "_" + row["prenom"])
        return send_file(os.path.join(UPLOAD_DIR, row["cv_fichier"]), as_attachment=True,
                         download_name="CV_" + nom + "." + ext)
    if kind == "photo" and row["photo_fichier"]:
        return send_file(os.path.join(UPLOAD_DIR, row["photo_fichier"]))
    abort(404)


@app.route("/admin/export.csv")
def admin_export():
    require_admin()
    rows = db().execute("SELECT * FROM candidatures ORDER BY id").fetchall()
    out = io.StringIO()
    w = csv.writer(out, delimiter=";")
    w.writerow(["Réf", "Date", "Nom", "Prénom", "Email", "Téléphone", "Date de naissance", "Nationalité",
                "Diplôme", "Établissement", "Filière", "Expérience", "Statut", "Notes", "Motivation"])
    for r in rows:
        w.writerow([r["ref"], r["cree_le"], r["nom"], r["prenom"], r["email"], r["telephone"],
                    r["date_naissance"], r["nationalite"], r["diplome"], r["etablissement"],
                    FILIERES.get(r["filiere"], r["filiere"]), EXPERIENCES.get(r["experience"], ""),
                    STATUTS.get(r["statut"], r["statut"]), r["notes"], r["motivation"]])
    return Response("﻿" + out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=candidatures-good-engineers.csv"})


@app.errorhandler(413)
def too_large(_e):
    return jsonify(ok=False, error="Fichiers trop volumineux (8 Mo maximum au total)."), 413
