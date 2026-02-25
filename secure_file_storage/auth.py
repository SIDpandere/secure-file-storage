"""
auth.py
Authentication Blueprint: register, login, logout, MetaMask wallet linking.
"""

import re
from flask import (
    Blueprint,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
    jsonify,
)
from flask_bcrypt import Bcrypt
from models import db, User, AuditLog

auth_bp = Blueprint("auth", __name__, url_prefix="/auth")
bcrypt = Bcrypt()


def _audit(action: str, status: str, message: str, user: User | None = None, username: str | None = None):
    try:
        evt = AuditLog(
            user_id=user.id if user else None,
            username=(user.username if user else username),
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


def is_valid_eth_address(address: str) -> bool:
    return bool(re.match(r"^0x[0-9a-fA-F]{40}$", address))


def login_required(f):
    """Decorator to protect routes."""
    from functools import wraps

    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in to access this page.", "warning")
            return redirect(url_for("auth.login"))
        return f(*args, **kwargs)

    return decorated


def current_user():
    """Return the logged-in User object or None."""
    uid = session.get("user_id")
    if uid:
        return User.query.get(uid)
    return None


@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")

        errors = []
        if not username or len(username) < 3:
            errors.append("Username must be at least 3 characters.")
        if not email or "@" not in email:
            errors.append("Valid email required.")
        if len(password) < 8:
            errors.append("Password must be at least 8 characters.")
        if password != confirm:
            errors.append("Passwords do not match.")
        if User.query.filter_by(username=username).first():
            errors.append("Username already taken.")
        if User.query.filter_by(email=email).first():
            errors.append("Email already registered.")

        if errors:
            for e in errors:
                flash(e, "danger")
            _audit("register", "danger", "; ".join(errors), username=username or None)
            return render_template("register.html", username=username, email=email)

        pw_hash = bcrypt.generate_password_hash(password).decode("utf-8")
        user = User(username=username, email=email, password_hash=pw_hash)
        db.session.add(user)
        db.session.commit()

        session["user_id"] = user.id
        session["username"] = user.username
        session["wallet"] = user.wallet_address or ""
        _audit("register", "success", "New account registered", user=user)
        flash(f"Welcome, {username}! Your account has been created.", "success")
        return redirect(url_for("dashboard"))

    return render_template("register.html")


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        user = User.query.filter_by(username=username).first()
        if not user or not bcrypt.check_password_hash(user.password_hash, password):
            flash("Invalid username or password.", "danger")
            _audit("login", "danger", "Failed login attempt", username=username or None)
            return render_template("login.html", username=username)

        if not user.is_active:
            flash("Your account has been deactivated.", "danger")
            _audit("login", "danger", "Blocked login for deactivated account", user=user)
            return render_template("login.html")

        session["user_id"] = user.id
        session["username"] = user.username
        session["wallet"] = user.wallet_address or ""
        _audit("login", "success", "User logged in", user=user)
        flash(f"Welcome back, {user.username}!", "success")
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@auth_bp.route("/logout")
def logout():
    user = User.query.get(session["user_id"]) if "user_id" in session else None
    if user:
        _audit("logout", "info", "User logged out", user=user)
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("auth.login"))


@auth_bp.route("/link-wallet", methods=["POST"])
def link_wallet():
    """Link a MetaMask wallet address to the logged-in account."""
    if "user_id" not in session:
        return jsonify({"success": False, "error": "Not authenticated"}), 401

    data = request.get_json(silent=True) or {}
    address = data.get("address", "").strip()

    if not is_valid_eth_address(address):
        return jsonify({"success": False, "error": "Invalid Ethereum address"}), 400

    user = User.query.get(session["user_id"])
    if not user:
        return jsonify({"success": False, "error": "User not found"}), 404

    user.wallet_address = address
    session["wallet"] = address
    db.session.commit()
    _audit("wallet_link", "success", f"Wallet linked: {address}", user=user)

    return jsonify({"success": True, "address": address})


@auth_bp.route("/unlink-wallet", methods=["POST"])
def unlink_wallet():
    """Remove the linked MetaMask wallet."""
    if "user_id" not in session:
        return jsonify({"success": False, "error": "Not authenticated"}), 401

    user = User.query.get(session["user_id"])
    if user:
        user.wallet_address = None
        session["wallet"] = ""
        db.session.commit()
        _audit("wallet_unlink", "info", "Wallet unlinked", user=user)

    return jsonify({"success": True})


@auth_bp.route("/profile")
@login_required
def profile():
    user = current_user()
    return render_template("profile.html", user=user)
