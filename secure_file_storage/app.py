"""
app.py
Flask application entry point for Secure File Storage with Web3 + Auth.
"""

import hashlib
import os
import csv
import io

from flask import (
    Flask,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for,
    Response,
)
from dotenv import load_dotenv
from werkzeug.utils import secure_filename

from models import db, User, FileRecord, AuditLog
from auth import auth_bp, bcrypt, login_required, current_user
from blockchain import BlockchainManager
from encryption import decrypt_file, encrypt_file

load_dotenv()

UPLOAD_FOLDER = "uploads"
ENCRYPTED_FOLDER = "encrypted"
DECRYPTED_FOLDER = "decrypted"
ALLOWED_EXTENSIONS = {
    "txt", "pdf", "png", "jpg", "jpeg", "gif",
    "docx", "xlsx", "csv", "zip", "mp3", "mp4",
}
MAX_CONTENT_LENGTH = 50 * 1024 * 1024

app = Flask(__name__, template_folder=os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates"))
app.secret_key = os.getenv("FLASK_SECRET", "dev-secret-change-in-prod")
app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv("DATABASE_URL", "sqlite:///secure_storage.db")
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.config["MAX_CONTENT_LENGTH"] = MAX_CONTENT_LENGTH

db.init_app(app)
bcrypt.init_app(app)
app.register_blueprint(auth_bp)

blockchain = BlockchainManager()

for folder in [UPLOAD_FOLDER, ENCRYPTED_FOLDER, DECRYPTED_FOLDER]:
    os.makedirs(folder, exist_ok=True)

with app.app_context():
    db.create_all()


def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def sha256_of_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def user_encrypted_folder(username: str) -> str:
    folder = os.path.join(ENCRYPTED_FOLDER, username)
    os.makedirs(folder, exist_ok=True)
    return folder


def user_decrypted_folder(username: str) -> str:
    folder = os.path.join(DECRYPTED_FOLDER, username)
    os.makedirs(folder, exist_ok=True)
    return folder


def annotate_file_versions(records: list[FileRecord]) -> list[FileRecord]:
    """Annotate records with per-filename version numbers without schema changes."""
    totals: dict[str, int] = {}
    for rec in records:
        totals[rec.file_name] = totals.get(rec.file_name, 0) + 1

    seen: dict[str, int] = {}
    for rec in records:
        seen[rec.file_name] = seen.get(rec.file_name, 0) + 1
        rec.version_no = totals[rec.file_name] - seen[rec.file_name] + 1
        rec.is_latest_version = rec.version_no == totals[rec.file_name]
    return records


def log_event(action: str, status: str, message: str, user: User | None = None):
    try:
        evt = AuditLog(
            user_id=user.id if user else None,
            username=user.username if user else None,
            action=action,
            status=status,
            message=message[:512],
            ip_address=(request.headers.get("X-Forwarded-For") or request.remote_addr or "")[:64],
            user_agent=(request.user_agent.string or "")[:255],
        )
        db.session.add(evt)
        db.session.commit()
    except Exception:
        db.session.rollback()


@app.route("/")
def index():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("auth.login"))


@app.route("/dashboard")
@login_required
def dashboard():
    user = current_user()
    records = FileRecord.query.filter_by(user_id=user.id).order_by(FileRecord.uploaded_at.desc()).all()
    records = annotate_file_versions(records)
    chain_info = blockchain.get_ganache_info()
    recent_events = AuditLog.query.filter_by(user_id=user.id).order_by(AuditLog.created_at.desc()).limit(8).all()
    tx_hashes = [r.tx_hash for r in records[:8] if r.tx_hash]
    tx_status_map = blockchain.get_tx_status_map(tx_hashes)
    return render_template(
        "dashboard.html",
        user=user,
        records=records,
        chain_info=chain_info,
        recent_events=recent_events,
        tx_status_map=tx_status_map,
    )


@app.route("/upload", methods=["POST"])
@login_required
def upload():
    user = current_user()

    if "file" not in request.files:
        flash("No file part in the request.", "danger")
        return redirect(url_for("dashboard"))

    uploaded_file = request.files["file"]
    if uploaded_file.filename == "":
        flash("No file selected.", "danger")
        return redirect(url_for("dashboard"))

    if not allowed_file(uploaded_file.filename):
        flash("File type not allowed.", "danger")
        return redirect(url_for("dashboard"))

    filename = secure_filename(uploaded_file.filename)
    upload_path = os.path.join(UPLOAD_FOLDER, f"{user.username}_{filename}")
    enc_folder = user_encrypted_folder(user.username)
    existing_versions = FileRecord.query.filter_by(user_id=user.id, file_name=filename).count()
    version_no = existing_versions + 1
    enc_filename = f"{filename}.v{version_no}.enc"
    enc_path = os.path.join(enc_folder, enc_filename)

    try:
        uploaded_file.save(upload_path)
        encrypt_file(upload_path, enc_path)
        file_hash = sha256_of_file(enc_path)

        wallet = session.get("wallet") or user.wallet_address or None
        tx_result = blockchain.register_file(
            file_name=f"{filename}::v{version_no}",
            file_hash=file_hash,
            uploader_user=user.username,
            wallet_address=wallet,
        )

        record = FileRecord(
            user_id=user.id,
            file_name=filename,
            enc_file_name=enc_filename,
            file_hash=file_hash,
            tx_hash=tx_result.get("tx_hash"),
            block_number=tx_result.get("block_number"),
            chain_index=tx_result.get("record_index"),
            wallet_address=wallet,
        )
        db.session.add(record)
        db.session.commit()

        os.remove(upload_path)
        log_event("upload", "success", f"Uploaded and registered: {filename} (v{version_no})", user=user)
        flash(f"Uploaded and registered: {filename} (v{version_no})", "success")
        return redirect(url_for("dashboard"))

    except Exception as exc:
        for path in [upload_path, enc_path]:
            if os.path.exists(path):
                os.remove(path)
        log_event("upload", "danger", f"Upload failed: {exc}", user=user)
        flash(f"Upload failed: {exc}", "danger")
        return redirect(url_for("dashboard"))


@app.route("/download", methods=["GET", "POST"])
@login_required
def download():
    user = current_user()
    records = FileRecord.query.filter_by(user_id=user.id).order_by(FileRecord.uploaded_at.desc()).all()
    records = annotate_file_versions(records)

    if request.method == "GET":
        return render_template("download.html", user=user, records=records)

    record_id = request.form.get("record_id", "").strip()
    record = FileRecord.query.filter_by(id=record_id, user_id=user.id).first()

    if not record:
        log_event("download", "danger", "Download attempted for missing record", user=user)
        flash("File record not found.", "danger")
        return redirect(url_for("download"))

    enc_folder = user_encrypted_folder(user.username)
    enc_path = os.path.join(enc_folder, record.enc_file_name)

    if not os.path.exists(enc_path):
        log_event("download", "danger", f"Encrypted file missing: {record.enc_file_name}", user=user)
        flash(f"Encrypted file missing from server: {record.enc_file_name}", "danger")
        return redirect(url_for("download"))

    current_hash = sha256_of_file(enc_path)
    chain_record = None

    if record.chain_index is not None:
        chain_record = blockchain.get_record(record.chain_index)
        stored_hash = chain_record["file_hash"] if chain_record else record.file_hash
    else:
        stored_hash = record.file_hash

    tampered = current_hash != stored_hash

    if tampered:
        log_event("download", "danger", f"Tamper detected: {record.file_name}", user=user)
        return render_template(
            "download_result.html",
            user=user,
            success=False,
            tampered=True,
            filename=record.file_name,
            stored_hash=stored_hash,
            computed_hash=current_hash,
            error="FILE TAMPERED! Hash mismatch detected.",
            record=record.to_dict(),
        )

    dec_folder = user_decrypted_folder(user.username)
    dec_path = os.path.join(dec_folder, record.file_name)
    try:
        decrypt_file(enc_path, dec_path)
        log_event("download", "success", f"Downloaded file: {record.file_name}", user=user)
        response = send_file(dec_path, as_attachment=True, download_name=record.file_name)

        @response.call_on_close
        def cleanup():
            try:
                if os.path.exists(dec_path):
                    os.remove(dec_path)
            except Exception:
                pass

        return response
    except Exception as exc:
        log_event("download", "danger", f"Decryption failed: {exc}", user=user)
        flash(f"Decryption failed: {exc}", "danger")
        return redirect(url_for("download"))


@app.route("/verify", methods=["GET", "POST"])
@login_required
def verify():
    user = current_user()
    records = FileRecord.query.filter_by(user_id=user.id).order_by(FileRecord.uploaded_at.desc()).all()
    records = annotate_file_versions(records)
    verify_result = session.pop("verify_result", None)

    if request.method == "GET":
        return render_template("verify.html", user=user, records=records, verify_result=verify_result)

    record_id = request.form.get("record_id", "").strip()
    record = FileRecord.query.filter_by(id=record_id, user_id=user.id).first()

    if not record:
        log_event("verify", "danger", "Verify attempted for missing record", user=user)
        flash("File not found.", "danger")
        return redirect(url_for("verify"))

    enc_path = os.path.join(user_encrypted_folder(user.username), record.enc_file_name)
    if not os.path.exists(enc_path):
        log_event("verify", "danger", "Verify failed because encrypted file missing", user=user)
        flash("Encrypted file missing from server.", "danger")
        return redirect(url_for("verify"))

    current_hash = sha256_of_file(enc_path)
    chain_record = blockchain.get_record(record.chain_index) if record.chain_index is not None else None
    stored_hash = chain_record["file_hash"] if chain_record else record.file_hash
    tampered = current_hash != stored_hash

    session["verify_result"] = {
        "filename": record.file_name,
        "version_no": next((r.version_no for r in records if r.id == record.id), None),
        "stored_hash": stored_hash,
        "computed_hash": current_hash,
        "tampered": tampered,
    }

    if tampered:
        log_event("verify", "danger", f"Integrity check failed: {record.file_name}", user=user)
        flash(f"Integrity check failed for {record.file_name}. Hash mismatch detected.", "danger")
    else:
        log_event("verify", "success", f"Integrity verified: {record.file_name}", user=user)
        flash(f"Integrity verified: {record.file_name}", "success")

    return redirect(url_for("verify"))


@app.route("/chain")
@login_required
def chain_view():
    user = current_user()
    chain_info = blockchain.get_ganache_info()
    contract_options = blockchain.get_contract_history()

    selected_contract = (request.args.get("contract") or "").strip()
    if not selected_contract:
        selected_contract = chain_info.get("contract_address") or ""

    if selected_contract:
        all_records = blockchain.get_all_records_for_address(selected_contract)
        all_records = [r for r in all_records if r.get("uploader_user") == user.username]
    else:
        all_records = []

    return render_template(
        "chain.html",
        user=user,
        records=all_records,
        chain_info=chain_info,
        contract_options=contract_options,
        selected_contract=selected_contract,
    )


@app.route("/api/chain-info")
@login_required
def api_chain_info():
    return jsonify(blockchain.get_ganache_info())


@app.route("/security")
@login_required
def security_view():
    user = current_user()

    action = (request.args.get("action") or "").strip()
    status = (request.args.get("status") or "").strip()
    q = (request.args.get("q") or "").strip()
    date_from = (request.args.get("from") or "").strip()
    date_to = (request.args.get("to") or "").strip()
    export_fmt = (request.args.get("format") or "").strip().lower()

    query = AuditLog.query.filter_by(user_id=user.id)
    if action:
        query = query.filter(AuditLog.action == action)
    if status:
        query = query.filter(AuditLog.status == status)
    if q:
        like = f"%{q}%"
        query = query.filter((AuditLog.message.ilike(like)) | (AuditLog.action.ilike(like)))
    if date_from:
        query = query.filter(AuditLog.created_at >= f"{date_from} 00:00:00")
    if date_to:
        query = query.filter(AuditLog.created_at <= f"{date_to} 23:59:59")

    events = query.order_by(AuditLog.created_at.desc()).all()

    if export_fmt == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["created_at", "action", "status", "message", "ip_address", "user_agent"])
        for ev in events:
            writer.writerow([
                ev.created_at.strftime("%Y-%m-%d %H:%M:%S"),
                ev.action,
                ev.status,
                ev.message,
                ev.ip_address or "",
                ev.user_agent or "",
            ])
        filename = f"security_audit_{user.username}.csv"
        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment; filename={filename}"},
        )

    actions = [a[0] for a in db.session.query(AuditLog.action).filter_by(user_id=user.id).distinct().order_by(AuditLog.action)]
    statuses = [s[0] for s in db.session.query(AuditLog.status).filter_by(user_id=user.id).distinct().order_by(AuditLog.status)]
    return render_template(
        "security.html",
        user=user,
        events=events,
        actions=actions,
        statuses=statuses,
        filters={"action": action, "status": status, "q": q, "from": date_from, "to": date_to},
    )


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
