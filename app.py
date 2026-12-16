import base64
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import html
import json
import os
import secrets
import statistics
import time
from typing import Optional
from urllib.parse import quote
import urllib.request
from zoneinfo import ZoneInfo

import psycopg
from fastapi import BackgroundTasks, Cookie, FastAPI, Form
from fastapi.responses import HTMLResponse, RedirectResponse

DB_URL = os.getenv(
    "DATABASE_URL",
    "postgresql://app_user:strong_password@127.0.0.1:5432/app_db"
)
if DB_URL.startswith("postgres://"):
    DB_URL = DB_URL.replace("postgres://", "postgresql://", 1)

SITE_NAME = "POTERP.IN"
APPS_SCRIPT_URL = os.getenv("APPS_SCRIPT_URL", "")
BREVO_API_KEY = os.getenv("BREVO_API_KEY", "")
SENDER_EMAIL = os.getenv("SENDER_EMAIL", "harris15374@gmail.com")
CAPTCHA_SECRET = hashlib.sha256(f"poterp-captcha:{DB_URL}".encode("utf-8")).digest()


# --- 1. Database Tables Setup ---

def setup_all_tables():
    with psycopg.connect(DB_URL) as conn:
        with conn.cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id SERIAL PRIMARY KEY,
                    full_name TEXT NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS user_sessions (
                    token TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS auth_logs (
                    id SERIAL PRIMARY KEY,
                    user_email TEXT NOT NULL,
                    action TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS login_otps (
                    challenge_token TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    user_email TEXT NOT NULL,
                    full_name TEXT NOT NULL,
                    otp_code TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    expires_at TIMESTAMPTZ NOT NULL,
                    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
                );
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS workers (
                    worker_id VARCHAR(30) PRIMARY KEY,
                    name TEXT NOT NULL,
                    role TEXT NOT NULL,
                    phone TEXT NOT NULL DEFAULT '',
                    shift TEXT NOT NULL DEFAULT '',
                    department TEXT NOT NULL DEFAULT ''
                );
            """)
            cur.execute("ALTER TABLE workers ADD COLUMN IF NOT EXISTS phone TEXT NOT NULL DEFAULT '';")
            cur.execute("ALTER TABLE workers ADD COLUMN IF NOT EXISTS shift TEXT NOT NULL DEFAULT '';")
            cur.execute("ALTER TABLE workers ADD COLUMN IF NOT EXISTS department TEXT NOT NULL DEFAULT '';")

            cur.execute("""
                CREATE TABLE IF NOT EXISTS operations_metrics (
                    id SERIAL PRIMARY KEY,
                    order_ref TEXT NOT NULL,
                    prep_mins DOUBLE PRECISION NOT NULL,
                    bill_amount DOUBLE PRECISION NOT NULL DEFAULT 0,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                );
            """)
            cur.execute("SELECT COUNT(*) FROM operations_metrics;")
            count_row = cur.fetchone()
            if count_row is not None and count_row[0] == 0:
                seed_orders = [
                    ("ORD-101", 6.2, 420.0),
                    ("ORD-102", 7.4, 580.0),
                    ("ORD-103", 8.1, 310.0),
                    ("ORD-104", 7.8, 640.0),
                    ("ORD-105", 8.5, 490.0),
                    ("ORD-106", 9.2, 720.0),
                    ("ORD-107", 6.8, 350.0),
                    ("ORD-108", 7.9, 510.0),
                    ("ORD-109", 8.3, 460.0),
                    ("ORD-110", 11.4, 890.0),
                    ("ORD-111", 7.1, 295.0),
                    ("ORD-112", 8.7, 610.0),
                    ("ORD-113", 13.8, 1150.0),
                    ("ORD-114", 7.6, 440.0),
                ]
                cur.executemany(
                    "INSERT INTO operations_metrics (order_ref, prep_mins, bill_amount) VALUES (%s, %s, %s);",
                    seed_orders
                )


@asynccontextmanager
async def lifespan(app: FastAPI):
    setup_all_tables()
    yield


app = FastAPI(title=SITE_NAME, lifespan=lifespan)


# --- 2. Password Security, CAPTCHA, Email & Session Helpers ---

def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return f"{salt.hex()}:{digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt_hex, digest_hex = stored_hash.split(":", 1)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(digest_hex)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
        return hmac.compare_digest(actual, expected)
    except ValueError:
        return False


def generate_captcha() -> tuple[str, str]:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    code = "".join(secrets.choice(alphabet) for _ in range(5))
    expires_ts = int(time.time()) + 300
    sig = hmac.new(
        CAPTCHA_SECRET,
        f"{code}:{expires_ts}".encode("utf-8"),
        hashlib.sha256
    ).hexdigest()
    token = f"{expires_ts}:{sig}"

    lines = []
    for _ in range(4):
        x1, y1 = secrets.randbelow(130), secrets.randbelow(36)
        x2, y2 = secrets.randbelow(130), secrets.randbelow(36)
        color = "#426358" if secrets.randbelow(2) == 0 else "#d99b16"
        lines.append(
            f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" '
            f'stroke="{color}" stroke-width="1.2" opacity="0.45" />'
        )

    dots = []
    for _ in range(14):
        cx, cy = secrets.randbelow(126) + 2, secrets.randbelow(32) + 2
        dots.append(f'<circle cx="{cx}" cy="{cy}" r="1.1" fill="#426358" opacity="0.35" />')

    chars = []
    for idx, ch in enumerate(code):
        x = 14 + idx * 22
        y = 25 + (secrets.randbelow(5) - 2)
        angle = secrets.randbelow(25) - 12
        chars.append(
            f'<text x="{x}" y="{y}" font-family="monospace" font-size="20" '
            f'font-weight="700" fill="#243630" transform="rotate({angle} {x} {y})">{ch}</text>'
        )

    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="130" height="36" viewBox="0 0 130 36">'
        '<rect width="130" height="36" rx="6" fill="#fbf5e8" />'
        + "".join(lines)
        + "".join(dots)
        + "".join(chars)
        + "</svg>"
    )
    data_uri = "data:image/svg+xml;base64," + base64.b64encode(svg.encode("utf-8")).decode("ascii")
    return data_uri, token


def verify_captcha(user_input: str, captcha_token: str) -> bool:
    try:
        expires_str, sig = captcha_token.split(":", 1)
        if int(time.time()) > int(expires_str):
            return False
        clean_code = user_input.strip().upper()
        expected_sig = hmac.new(
            CAPTCHA_SECRET,
            f"{clean_code}:{expires_str}".encode("utf-8"),
            hashlib.sha256
        ).hexdigest()
        return hmac.compare_digest(sig, expected_sig)
    except (ValueError, TypeError):
        return False


def get_current_user(session_token: Optional[str]):
    if not session_token:
        return None
    with psycopg.connect(DB_URL) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT u.id, u.full_name, u.email
                FROM users u
                JOIN user_sessions s ON s.user_id = u.id
                WHERE s.token = %s;
                """,
                (session_token,)
            )
            return cur.fetchone()


def send_email(to_email: str, full_name: str, subject: str, html_body: str, log_tag: str):
    if APPS_SCRIPT_URL:
        payload = json.dumps({
            "to": to_email,
            "subject": subject,
            "html": html_body,
        }).encode("utf-8")
        req = urllib.request.Request(
            APPS_SCRIPT_URL,
            data=payload,
            headers={"Content-Type": "text/plain;charset=utf-8"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                print(f"[{log_tag} sent via Apps Script] to={to_email} status={resp.status}", flush=True)
                return
        except Exception as exc:
            print(f"[{log_tag} Apps Script failed] to={to_email} error={exc}", flush=True)

    if not BREVO_API_KEY:
        print(f"[{log_tag} skipped] No email provider configured.", flush=True)
        return

    payload = {
        "sender": {"name": SITE_NAME, "email": SENDER_EMAIL},
        "to": [{"email": to_email, "name": full_name}],
        "subject": subject,
        "htmlContent": html_body,
    }

    req = urllib.request.Request(
        "https://api.brevo.com/v3/smtp/email",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "accept": "application/json",
            "content-type": "application/json",
            "api-key": BREVO_API_KEY,
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            print(f"[{log_tag} sent via Brevo] to={to_email} status={resp.status}", flush=True)
    except Exception as exc:
        print(f"[{log_tag} Brevo failed] to={to_email} error={exc}", flush=True)


def send_login_otp_email(user_email: str, full_name: str, otp_code: str):
    print(f"[Login OTP generated] to={user_email} otp={otp_code}", flush=True)
    html_body = f"""
    <div style="font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#426358;padding:24px;">
      <div style="max-width:480px;margin:0 auto;background:#fbf5e8;border-radius:16px;padding:28px;color:#243630;">
        <span style="background:#426358;color:#fdc437;font-size:11px;font-weight:700;letter-spacing:0.08em;padding:4px 9px;border-radius:6px;">
          {html.escape(SITE_NAME)}
        </span>
        <h2 style="margin:14px 0 8px;font-size:20px;">Your Login OTP</h2>
        <p style="font-size:14px;line-height:1.5;">
          Hi <strong>{html.escape(full_name)}</strong>, use the 6-digit One-Time Password below to complete your sign-in to <strong>{html.escape(SITE_NAME)}</strong>:
        </p>
        <div style="background:#426358;color:#fdc437;font-size:28px;font-weight:700;letter-spacing:0.24em;text-align:center;border-radius:10px;padding:14px;margin:18px 0;">
          {html.escape(otp_code)}
        </div>
        <p style="font-size:12px;color:#5b6e67;margin-bottom:0;">
          This OTP expires in 5 minutes. Do not share this code with anyone.
        </p>
      </div>
    </div>
    """
    send_email(
        to_email=user_email,
        full_name=full_name,
        subject=f"{SITE_NAME} — Your Login OTP ({otp_code})",
        html_body=html_body,
        log_tag="Login OTP email"
    )


def send_login_confirmation_email(user_email: str, full_name: str, login_time_ist: str):
    html_body = f"""
    <div style="font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#426358;padding:24px;">
      <div style="max-width:480px;margin:0 auto;background:#fbf5e8;border-radius:16px;padding:28px;color:#243630;">
        <span style="background:#426358;color:#fdc437;font-size:11px;font-weight:700;letter-spacing:0.08em;padding:4px 9px;border-radius:6px;">
          {html.escape(SITE_NAME)}
        </span>
        <h2 style="margin:14px 0 8px;font-size:20px;">Login Confirmation</h2>
        <p style="font-size:14px;line-height:1.5;">
          Hi <strong>{html.escape(full_name)}</strong>, your account (<strong>{html.escape(user_email)}</strong>) just signed in to <strong>{html.escape(SITE_NAME)}</strong>.
        </p>
        <div style="background:#f4ecdc;border:1px solid #e3dac7;border-radius:10px;padding:12px 14px;margin:16px 0;font-size:13px;">
          <strong>Time:</strong> {html.escape(login_time_ist)}<br/>
          <strong>Portal:</strong> https://poterp.abrdns.com
        </div>
        <p style="font-size:12px;color:#5b6e67;margin-bottom:0;">
          If this wasn't you, reset your password immediately at https://poterp.abrdns.com/reset-password.
        </p>
      </div>
    </div>
    """
    send_email(
        to_email=user_email,
        full_name=full_name,
        subject=f"{SITE_NAME} — Login Confirmation",
        html_body=html_body,
        log_tag="Login confirmation email"
    )


# --- 3. Operations Analytics & Workers CRUD Functions ---

def get_operations_metrics():
    with psycopg.connect(DB_URL) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, order_ref, prep_mins, bill_amount
                FROM operations_metrics
                ORDER BY id ASC;
                """
            )
            return cur.fetchall()


def add_operation_metric(order_ref: str, prep_mins: float, bill_amount: float):
    with psycopg.connect(DB_URL) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO operations_metrics (order_ref, prep_mins, bill_amount) VALUES (%s, %s, %s);",
                (order_ref, prep_mins, bill_amount)
            )


def delete_operation_metric(metric_id: int) -> bool:
    with psycopg.connect(DB_URL) as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM operations_metrics WHERE id = %s;", (metric_id,))
            return cur.rowcount > 0


def build_sla_distribution_chart(rows, sla_target: float = 10.0) -> tuple[str, dict]:
    if not rows:
        empty_stats = {
            "count": 0,
            "mean": "0.0m",
            "median": "0.0m",
            "on_time_rate": "100%",
            "breaches": 0,
            "revenue": "₹0",
        }
        return '<p class="subtitle" style="padding:16px;margin:0;">No orders logged yet. Add an order below to view the chart.</p>', empty_stats

    refs = [str(r[1]) for r in rows]
    values = [float(r[2]) for r in rows]
    bills = [float(r[3]) for r in rows]

    mean_val = statistics.mean(values)
    median_val = statistics.median(values)
    breaches = sum(1 for v in values if v > sla_target)
    on_time_pct = round(((len(values) - breaches) / len(values)) * 100)
    total_rev = sum(bills)

    # Cap visual axis at 20 mins so extreme outliers do not squish normal 6-14m bars
    visual_cap = 20.0
    sla_bottom_pct = round((sla_target / visual_cap) * 100, 1)

    bar_cols_html = []
    bar_labels_html = []
    for ref, val, bill in zip(refs, values, bills):
        if val <= sla_target:
            bar_color = "#426358"
            status_text = "On-Time (≤ 10m)"
        elif val <= 15.0:
            bar_color = "#e09f1f"
            status_text = "Slight Delay (10–15m)"
        else:
            bar_color = "#b42318"
            status_text = "Critical Delay (> 15m)"

        height_pct = min(84.0, max(6.0, round((val / visual_cap) * 100, 1)))
        val_label = f"{val:.1f}m"
        tooltip = f"{ref}: {val:.1f} mins • {status_text} • Bill ₹{bill:,.0f}"

        bar_cols_html.append(f"""
        <div class="bar-col" title="{html.escape(tooltip)}">
            <span class="bar-val" style="color:{bar_color};">{html.escape(val_label)}</span>
            <div class="bar-fill" style="height:{height_pct}%;background:{bar_color};"></div>
        </div>
        """)
        bar_labels_html.append(f'<div class="bar-lbl">{html.escape(ref)}</div>')

    total_orders = len(values)
    buckets = [
        ("Fast (< 8m)", sum(1 for v in values if v < 8.0), "#2f6f5e"),
        ("On-Time (8–10m)", sum(1 for v in values if 8.0 <= v <= sla_target), "#5c8d7d"),
        ("Delayed (10–15m)", sum(1 for v in values if sla_target < v <= 15.0), "#e09f1f"),
        ("Outlier (> 15m)", sum(1 for v in values if v > 15.0), "#b42318"),
    ]

    bucket_rows_html = []
    for b_label, b_count, b_color in buckets:
        b_pct = round((b_count / total_orders) * 100) if total_orders else 0
        bar_w = max(b_pct, 2) if b_count > 0 else 0
        unit_word = "order" if b_count == 1 else "orders"
        bucket_rows_html.append(f"""
        <div class="bucket-item">
            <div class="bucket-top">
                <span class="bucket-name">{html.escape(b_label)}</span>
                <span class="bucket-stat">{b_count} {unit_word} ({b_pct}%)</span>
            </div>
            <div class="bucket-track">
                <div class="bucket-fill" style="width:{bar_w}%;background:{b_color};"></div>
            </div>
        </div>
        """)

    chart_html = f"""
    <div class="sla-chart-wrap">
        <div class="chart-header-row">
            <div>
                <div class="chart-title">Order-by-Order Preparation Time (Minutes)</div>
                <div class="chart-sub">Swipe sideways to view all orders • Dashed line marks the {sla_target:.0f}m SLA target</div>
            </div>
            <div class="chart-legend">
                <span><i style="background:#426358;"></i>On-Time (≤10m)</span>
                <span><i style="background:#e09f1f;"></i>Delayed (10–15m)</span>
                <span><i style="background:#b42318;"></i>Critical (&gt;15m)</span>
            </div>
        </div>

        <div class="bar-scroll-box">
            <div class="bar-scroll-inner">
                <div class="bars-plot">
                    <div class="sla-line" style="bottom:{sla_bottom_pct}%;">
                        <span>SLA: {sla_target:.0f}m</span>
                    </div>
                    {''.join(bar_cols_html)}
                </div>
                <div class="bars-labels">
                    {''.join(bar_labels_html)}
                </div>
            </div>
        </div>

        <div class="bucket-section">
            <div class="chart-title" style="margin-bottom:12px;">Orders Grouped by Speed Category</div>
            {''.join(bucket_rows_html)}
        </div>
    </div>
    """

    stats = {
        "count": total_orders,
        "mean": f"{mean_val:.1f}m",
        "median": f"{median_val:.1f}m",
        "on_time_rate": f"{on_time_pct}%",
        "breaches": breaches,
        "revenue": f"₹{total_rev:,.0f}",
    }
    return chart_html, stats


def add_worker(worker_id: str, name: str, role: str, phone: str, shift: str, department: str) -> bool:
    try:
        with psycopg.connect(DB_URL) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO workers (worker_id, name, role, phone, shift, department)
                    VALUES (%s, %s, %s, %s, %s, %s);
                    """,
                    (worker_id, name, role, phone, shift, department)
                )
        return True
    except psycopg.IntegrityError:
        return False


def get_all_workers():
    with psycopg.connect(DB_URL) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT worker_id, name, role, phone, shift, department
                FROM workers
                ORDER BY worker_id;
                """
            )
            return cur.fetchall()


def get_worker_by_id(worker_id: str):
    with psycopg.connect(DB_URL) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT worker_id, name, role, phone, shift, department
                FROM workers
                WHERE worker_id = %s;
                """,
                (worker_id,)
            )
            return cur.fetchone()


def update_worker(worker_id: str, name: str, role: str, phone: str, shift: str, department: str) -> bool:
    with psycopg.connect(DB_URL) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE workers
                SET name = %s, role = %s, phone = %s, shift = %s, department = %s
                WHERE worker_id = %s;
                """,
                (name, role, phone, shift, department, worker_id)
            )
            return cur.rowcount > 0


def delete_worker(worker_id: str) -> bool:
    with psycopg.connect(DB_URL) as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM workers WHERE worker_id = %s;", (worker_id,))
            return cur.rowcount > 0


# --- 4. Sage & Yellow Frosted Auth Layout ---

def render_auth_page(page_title: str, inner_html: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>{html.escape(SITE_NAME)} — {html.escape(page_title)}</title>
    <style>
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, sans-serif;
            background-color: #426358;
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 16px;
            overflow-x: hidden;
            position: relative;
        }}
        .scene {{
            position: relative;
            width: min(820px, 100%);
            min-height: 540px;
            display: flex;
            align-items: center;
            justify-content: center;
        }}
        .blob {{
            position: absolute;
            background: #fdc437;
            border-radius: 50%;
            z-index: 1;
            pointer-events: none;
        }}
        .blob-top {{
            width: 520px;
            height: 450px;
            top: -155px;
            left: -95px;
            transform: rotate(-18deg);
        }}
        .blob-bottom {{
            width: 520px;
            height: 450px;
            bottom: -165px;
            right: -95px;
            transform: rotate(-18deg);
        }}
        .glass-container {{
            position: relative;
            z-index: 2;
            width: 100%;
            min-height: 540px;
            background: rgba(251, 245, 232, 0.86);
            backdrop-filter: blur(22px);
            -webkit-backdrop-filter: blur(22px);
            border-radius: 28px;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            padding: 32px 16px;
            box-shadow: 0 24px 50px rgba(24, 38, 33, 0.18);
        }}
        .brand-header {{
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 6px;
            margin-bottom: 16px;
        }}
        .brand-name {{
            font-size: 15px;
            font-weight: 700;
            letter-spacing: 0.08em;
            color: #243630;
        }}
        .auth-card {{
            background: #426358;
            width: 100%;
            max-width: 340px;
            padding: 26px 22px 22px;
            border-radius: 14px;
            color: #ffffff;
            box-shadow: 0 12px 28px rgba(31, 49, 43, 0.16);
        }}
        .auth-card h1 {{
            font-size: 22px;
            font-weight: 600;
            letter-spacing: -0.01em;
            margin-bottom: 18px;
            color: #ffffff;
        }}
        label {{
            display: block;
            font-size: 11.5px;
            font-weight: 500;
            color: #dce7e3;
            margin-bottom: 6px;
        }}
        .field-wrap {{
            position: relative;
            margin-bottom: 14px;
        }}
        input {{
            width: 100%;
            height: 36px;
            padding: 0 12px;
            background: #fbf5e8;
            border: 1px solid transparent;
            border-radius: 6px;
            font-size: 13px;
            color: #243630;
            outline: none;
            transition: border-color 0.15s, box-shadow 0.15s;
        }}
        input::placeholder {{
            color: #b5afa3;
        }}
        input:focus {{
            border-color: #fdc437;
            box-shadow: 0 0 0 2px rgba(253, 196, 55, 0.28);
        }}
        .pw-input {{
            padding-right: 36px;
        }}
        .otp-input {{
            text-align: center;
            font-size: 18px;
            font-weight: 700;
            letter-spacing: 0.28em;
            font-family: monospace;
        }}
        .captcha-row {{
            display: flex;
            align-items: center;
            gap: 8px;
            margin-bottom: 14px;
        }}
        .captcha-img {{
            width: 130px;
            height: 36px;
            border-radius: 6px;
            flex-shrink: 0;
            display: block;
        }}
        .refresh-btn {{
            height: 36px;
            padding: 0 9px;
            background: rgba(251, 245, 232, 0.18);
            color: #fdc437;
            border: 1px solid rgba(253, 196, 55, 0.45);
            border-radius: 6px;
            font-size: 14px;
            font-weight: 700;
            text-decoration: none;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            flex-shrink: 0;
        }}
        .refresh-btn:hover {{
            background: rgba(251, 245, 232, 0.28);
        }}
        .captcha-input {{
            text-transform: uppercase;
            letter-spacing: 0.12em;
            font-weight: 600;
        }}
        .eye-btn {{
            position: absolute;
            right: 9px;
            top: 50%;
            transform: translateY(-50%);
            background: none;
            border: none;
            cursor: pointer;
            color: #5b6e67;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 2px;
        }}
        .eye-btn:hover {{
            color: #243630;
        }}
        .forgot-row {{
            display: flex;
            justify-content: flex-end;
            margin-top: -6px;
            margin-bottom: 12px;
        }}
        .forgot-row a {{
            color: #fdc437;
            font-size: 11.5px;
            font-weight: 600;
            text-decoration: none;
        }}
        .forgot-row a:hover {{
            text-decoration: underline;
        }}
        .submit-btn {{
            width: 100%;
            height: 36px;
            margin-top: 6px;
            background: #fdc437;
            color: #243630;
            border: none;
            border-radius: 6px;
            font-size: 12.5px;
            font-weight: 600;
            cursor: pointer;
            transition: background 0.15s, transform 0.05s;
        }}
        .submit-btn:hover {{
            background: #f5ba27;
        }}
        .submit-btn:active {{
            transform: translateY(1px);
        }}
        .secondary-btn {{
            width: 100%;
            height: 34px;
            margin-top: 8px;
            background: transparent;
            color: #fdc437;
            border: 1px solid rgba(253, 196, 55, 0.55);
            border-radius: 6px;
            font-size: 12px;
            font-weight: 600;
            cursor: pointer;
        }}
        .secondary-btn:hover {{
            background: rgba(253, 196, 55, 0.12);
        }}
        .alert {{
            padding: 9px 11px;
            border-radius: 6px;
            font-size: 12px;
            margin-bottom: 14px;
            line-height: 1.4;
        }}
        .alert.error {{
            background: rgba(255, 224, 224, 0.95);
            color: #8f1d1d;
        }}
        .alert.success {{
            background: rgba(251, 245, 232, 0.95);
            color: #24473b;
        }}
        .auth-footer {{
            margin-top: 16px;
            text-align: center;
            font-size: 12px;
            color: #cfe0da;
        }}
        .auth-footer a {{
            color: #fdc437;
            text-decoration: none;
            font-weight: 600;
        }}
        .auth-footer a:hover {{
            text-decoration: underline;
        }}
    </style>
</head>
<body>
    <div class="scene">
        <div class="blob blob-top"></div>
        <div class="blob blob-bottom"></div>

        <div class="glass-container">
            <div class="brand-header">
                <svg width="36" height="36" viewBox="0 0 36 36" fill="none" aria-hidden="true">
                    <rect x="6" y="13" width="15" height="15" rx="4" fill="#FDC437"/>
                    <rect x="14" y="6" width="16" height="15" rx="6" fill="#FDC437"/>
                </svg>
                <span class="brand-name">{html.escape(SITE_NAME)}</span>
            </div>
            <div class="auth-card">
                {inner_html}
            </div>
        </div>
    </div>

    <script>
        function togglePassword(inputId, btn) {{
            const field = document.getElementById(inputId);
            if (!field) return;
            const isHidden = field.type === "password";
            field.type = isHidden ? "text" : "password";
            btn.setAttribute("aria-label", isHidden ? "Hide password" : "Show password");
        }}
    </script>
</body>
</html>"""


def render_dashboard_page(page_title: str, body: str, wide: bool = True) -> str:
    max_width = "1020px" if wide else "440px"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>{html.escape(SITE_NAME)} — {html.escape(page_title)}</title>
    <style>
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", Roboto, sans-serif;
            background: #426358;
            color: #1d1d1f;
            min-height: 100vh;
            display: flex;
            align-items: flex-start;
            justify-content: center;
            padding: 32px 18px;
        }}
        .card {{
            background: #fbf5e8;
            width: 100%;
            max-width: {max_width};
            padding: 28px;
            border-radius: 22px;
            box-shadow: 0 18px 40px rgba(20, 34, 29, 0.22);
        }}
        .topbar {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 12px;
            margin-bottom: 22px;
            padding-bottom: 16px;
            border-bottom: 1px solid #e3dac7;
        }}
        .brand-row {{
            display: flex;
            align-items: center;
            gap: 10px;
            margin-bottom: 4px;
        }}
        .brand-pill {{
            background: #426358;
            color: #fdc437;
            font-size: 11px;
            font-weight: 700;
            letter-spacing: 0.08em;
            padding: 4px 9px;
            border-radius: 6px;
        }}
        h1 {{ font-size: 22px; font-weight: 600; color: #243630; margin-bottom: 4px; }}
        h2 {{ font-size: 16px; font-weight: 600; color: #243630; margin-bottom: 14px; }}
        .subtitle {{ font-size: 13.5px; color: #5b6e67; margin-bottom: 20px; word-break: break-word; }}
        .topbar .subtitle {{ margin-bottom: 0; }}
        label {{ display: block; font-size: 12px; font-weight: 600; margin-bottom: 6px; color: #3a4f48; }}
        input {{
            width: 100%;
            padding: 10px 12px;
            background: #ffffff;
            border: 1px solid #d5ccb9;
            border-radius: 8px;
            font-size: 14px;
            margin-bottom: 14px;
            outline: none;
        }}
        input:focus {{ border-color: #426358; }}
        .form-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
            gap: 12px;
            align-items: end;
        }}
        .form-grid input {{ margin-bottom: 0; }}
        .kpi-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(125px, 1fr));
            gap: 10px;
            margin-bottom: 16px;
        }}
        .kpi-card {{
            background: #ffffff;
            border: 1px solid #e3dac7;
            border-radius: 10px;
            padding: 10px 12px;
            min-width: 0;
        }}
        .kpi-label {{
            font-size: 10.5px;
            text-transform: uppercase;
            letter-spacing: 0.04em;
            color: #5b6e67;
            margin-bottom: 4px;
        }}
        .kpi-value {{
            font-size: 17px;
            font-weight: 700;
            color: #243630;
        }}
        .kpi-value.good {{ color: #2f6f5e; }}
        .kpi-value.warn {{ color: #b42318; }}
        .chart-frame {{
            background: #ffffff;
            border: 1px solid #e3dac7;
            border-radius: 12px;
            padding: 16px;
            margin-bottom: 16px;
            overflow: hidden;
        }}
        .chart-header-row {{
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: flex-start;
            gap: 8px;
            margin-bottom: 12px;
        }}
        .chart-title {{
            font-size: 14.5px;
            font-weight: 700;
            color: #243630;
        }}
        .chart-sub {{
            font-size: 12px;
            color: #5b6e67;
            margin-top: 2px;
        }}
        .chart-legend {{
            display: flex;
            flex-wrap: wrap;
            gap: 10px;
            font-size: 11.5px;
            color: #3a4f48;
        }}
        .chart-legend span {{
            display: inline-flex;
            align-items: center;
            gap: 5px;
        }}
        .chart-legend i {{
            display: inline-block;
            width: 10px;
            height: 10px;
            border-radius: 3px;
        }}
        .bar-scroll-box {{
            overflow-x: auto;
            -webkit-overflow-scrolling: touch;
            padding-bottom: 6px;
            margin-bottom: 16px;
        }}
        .bar-scroll-inner {{
            display: inline-flex;
            flex-direction: column;
            min-width: 100%;
        }}
        .bars-plot {{
            position: relative;
            height: 165px;
            display: flex;
            align-items: flex-end;
            justify-content: space-between;
            gap: 8px;
            padding: 0 6px;
            border-bottom: 1px solid #e3dac7;
        }}
        .sla-line {{
            position: absolute;
            left: 0;
            right: 0;
            border-top: 2px dashed #b42318;
            z-index: 2;
            pointer-events: none;
        }}
        .sla-line span {{
            position: absolute;
            left: 4px;
            top: -19px;
            background: #fde8e8;
            color: #b42318;
            font-size: 10.5px;
            font-weight: 700;
            padding: 1px 6px;
            border-radius: 4px;
        }}
        .bar-col {{
            flex: 1 0 56px;
            min-width: 56px;
            height: 100%;
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: flex-end;
        }}
        .bar-val {{
            font-size: 11px;
            font-weight: 700;
            margin-bottom: 4px;
            white-space: nowrap;
        }}
        .bar-fill {{
            width: 34px;
            border-radius: 6px 6px 0 0;
            transition: opacity 0.15s;
        }}
        .bar-col:hover .bar-fill {{
            opacity: 0.82;
        }}
        .bars-labels {{
            display: flex;
            justify-content: space-between;
            gap: 8px;
            padding: 6px 6px 0;
        }}
        .bar-lbl {{
            flex: 1 0 56px;
            min-width: 56px;
            text-align: center;
            font-size: 10.5px;
            font-weight: 600;
            color: #5b6e67;
            white-space: nowrap;
        }}
        .bucket-section {{
            padding-top: 2px;
        }}
        .bucket-item {{
            margin-bottom: 11px;
        }}
        .bucket-item:last-child {{
            margin-bottom: 0;
        }}
        .bucket-top {{
            display: flex;
            justify-content: space-between;
            align-items: baseline;
            gap: 8px;
            margin-bottom: 5px;
            font-size: 13px;
        }}
        .bucket-name {{
            font-weight: 600;
            color: #243630;
        }}
        .bucket-stat {{
            font-weight: 600;
            color: #5b6e67;
            font-size: 12px;
            white-space: nowrap;
        }}
        .bucket-track {{
            width: 100%;
            height: 11px;
            background: #f4ecdc;
            border-radius: 999px;
            overflow: hidden;
        }}
        .bucket-fill {{
            height: 100%;
            border-radius: 999px;
        }}
        details.orders-drawer {{
            margin-top: 14px;
            background: #ffffff;
            border: 1px solid #e3dac7;
            border-radius: 10px;
            padding: 10px 14px;
        }}
        details.orders-drawer summary {{
            cursor: pointer;
            font-size: 13px;
            font-weight: 600;
            color: #426358;
        }}
        .badge {{
            display: inline-block;
            padding: 3px 8px;
            border-radius: 999px;
            font-size: 11.5px;
            font-weight: 600;
            white-space: nowrap;
        }}
        .badge.ok {{ background: #e6f4ee; color: #24473b; }}
        .badge.late {{ background: #fde8e8; color: #b42318; }}
        button, .btn {{
            display: inline-block;
            padding: 10px 16px;
            background: #fdc437;
            color: #243630;
            border: none;
            border-radius: 8px;
            font-size: 14px;
            font-weight: 600;
            cursor: pointer;
            text-decoration: none;
            text-align: center;
        }}
        button:hover, .btn:hover {{ background: #f5ba27; }}
        button.full {{ width: 100%; margin-top: 4px; }}
        button.secondary, .btn.secondary {{ background: #426358; color: #ffffff; }}
        button.secondary:hover, .btn.secondary:hover {{ background: #345047; }}
        button.danger {{ background: #fde8e8; color: #b42318; padding: 6px 11px; font-size: 12.5px; }}
        button.danger:hover {{ background: #fbd5d5; }}
        .btn.small {{ padding: 7px 12px; font-size: 13px; }}
        .alert {{
            padding: 11px 14px;
            border-radius: 10px;
            font-size: 13px;
            margin-bottom: 18px;
        }}
        .alert.error {{ background: #fde8e8; color: #b42318; border: 1px solid #f8b4b4; }}
        .alert.success {{ background: #e6f4ee; color: #24473b; border: 1px solid #b7decb; }}
        .footer-link {{ text-align: center; margin-top: 18px; font-size: 14px; }}
        .footer-link a {{ color: #426358; font-weight: 600; text-decoration: none; }}
        .section-box {{
            background: #f4ecdc;
            border: 1px solid #e3dac7;
            border-radius: 14px;
            padding: 18px;
            margin-bottom: 22px;
        }}
        .table-wrap {{ overflow-x: auto; -webkit-overflow-scrolling: touch; }}
        table {{ width: 100%; border-collapse: collapse; font-size: 13.5px; background: #ffffff; border-radius: 12px; overflow: hidden; }}
        th, td {{
            text-align: left;
            padding: 10px 11px;
            border-bottom: 1px solid #eee7d8;
            white-space: nowrap;
        }}
        th {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.04em; color: #5b6e67; background: #f4ecdc; }}
        .actions {{ display: flex; gap: 8px; align-items: center; }}

        @media (max-width: 640px) {{
            body {{ padding: 14px 10px 76px; }}
            .card {{ padding: 18px 14px; border-radius: 16px; }}
            h1 {{ font-size: 19px; }}
            .section-box {{ padding: 14px 12px; border-radius: 12px; }}
            .chart-frame {{ padding: 12px 10px; }}
            .kpi-grid {{ grid-template-columns: repeat(2, 1fr); gap: 8px; }}
            .kpi-value {{ font-size: 16px; }}
            .bucket-top {{ font-size: 12.5px; }}
        }}
    </style>
</head>
<body>
    <div class="card">
        {body}
    </div>
</body>
</html>"""


EYE_ICON_SVG = """
<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
    <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path>
    <circle cx="12" cy="12" r="3"></circle>
</svg>
"""


def render_login_otp_page(challenge_token: str, email: str, error: str = "", info: str = "") -> str:
    if error:
        banner = f'<div class="alert error">{html.escape(error)}</div>'
    elif info:
        banner = f'<div class="alert success">{html.escape(info)}</div>'
    else:
        banner = (
            f'<div class="alert success">'
            f'We sent a 6-digit OTP to <strong>{html.escape(email)}</strong>. It expires in 5 minutes.'
            f'</div>'
        )

    inner = f"""
    <h1>Verify Login OTP</h1>
    {banner}
    <form method="post" action="/login/verify-otp">
        <input type="hidden" name="challenge_token" value="{html.escape(challenge_token)}" />
        <label for="otp">Enter 6-Digit OTP</label>
        <div class="field-wrap">
            <input
                id="otp"
                class="otp-input"
                name="otp"
                type="text"
                inputmode="numeric"
                pattern="[0-9]{{6}}"
                maxlength="6"
                placeholder="••••••"
                autocomplete="one-time-code"
                required
                autofocus
            />
        </div>
        <button type="submit" class="submit-btn">Verify &amp; Log In</button>
    </form>
    <form method="post" action="/login/resend-otp">
        <input type="hidden" name="challenge_token" value="{html.escape(challenge_token)}" />
        <button type="submit" class="secondary-btn">Resend OTP</button>
    </form>
    <div class="auth-footer">
        Wrong account? <a href="/login">Back to login</a>
    </div>
    """
    return render_auth_page("Verify OTP", inner)


# --- 5. Login (CAPTCHA + OTP), Signup, Reset Password & Logout Routes ---

@app.get("/")
def home(session_token: Optional[str] = Cookie(default=None)):
    if get_current_user(session_token):
        return RedirectResponse(url="/dashboard", status_code=303)
    return RedirectResponse(url="/login", status_code=303)


@app.get("/login", response_class=HTMLResponse)
def login_page(error: str = "", msg: str = ""):
    banner = ""
    if error:
        banner = f'<div class="alert error">{html.escape(error)}</div>'
    elif msg:
        banner = f'<div class="alert success">{html.escape(msg)}</div>'

    captcha_img, captcha_token = generate_captcha()

    inner = f"""
    <h1>Login</h1>
    {banner}
    <form method="post" action="/login">
        <input type="hidden" name="captcha_token" value="{html.escape(captcha_token)}" />

        <label for="email">Email</label>
        <div class="field-wrap">
            <input id="email" name="email" type="email" placeholder="Enter email" required />
        </div>

        <label for="password">Password</label>
        <div class="field-wrap">
            <input id="password" class="pw-input" name="password" type="password" placeholder="••••••" required />
            <button type="button" class="eye-btn" aria-label="Show password" onclick="togglePassword('password', this)">
                {EYE_ICON_SVG}
            </button>
        </div>

        <label for="captcha_code">Security CAPTCHA</label>
        <div class="captcha-row">
            <img src="{captcha_img}" alt="CAPTCHA code" class="captcha-img" />
            <a href="/login" class="refresh-btn" title="Refresh CAPTCHA" aria-label="Refresh CAPTCHA">&#8635;</a>
            <input
                id="captcha_code"
                class="captcha-input"
                name="captcha_code"
                type="text"
                maxlength="5"
                placeholder="Code"
                autocomplete="off"
                required
            />
        </div>

        <div class="forgot-row">
            <a href="/reset-password">Reset Password?</a>
        </div>

        <button type="submit" class="submit-btn">Send Login OTP</button>
    </form>
    <div class="auth-footer">
        New to {html.escape(SITE_NAME)}? <a href="/signup">Create account</a>
    </div>
    """
    return render_auth_page("Login", inner)


@app.post("/login", response_class=HTMLResponse)
def login_submit(
    background_tasks: BackgroundTasks,
    email: str = Form(...),
    password: str = Form(...),
    captcha_code: str = Form(...),
    captcha_token: str = Form(...)
):
    if not verify_captcha(captcha_code, captcha_token):
        return RedirectResponse(url="/login?error=Invalid+or+expired+CAPTCHA.+Try+again.", status_code=303)

    clean_email = email.strip().lower()
    with psycopg.connect(DB_URL) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, full_name, password_hash FROM users WHERE email = %s;", (clean_email,))
            row = cur.fetchone()

    if not row or not verify_password(password, row[2]):
        return RedirectResponse(url="/login?error=Invalid+email+or+password.", status_code=303)

    user_id, full_name, _ = row
    challenge_token = secrets.token_urlsafe(32)
    otp_code = f"{secrets.randbelow(1_000_000):06d}"
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=5)

    with psycopg.connect(DB_URL) as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM login_otps WHERE user_id = %s OR expires_at < NOW();", (user_id,))
            cur.execute(
                """
                INSERT INTO login_otps (challenge_token, user_id, user_email, full_name, otp_code, expires_at)
                VALUES (%s, %s, %s, %s, %s, %s);
                """,
                (challenge_token, user_id, clean_email, full_name, otp_code, expires_at)
            )

    background_tasks.add_task(send_login_otp_email, clean_email, full_name, otp_code)
    return render_login_otp_page(challenge_token=challenge_token, email=clean_email)


@app.post("/login/verify-otp", response_class=HTMLResponse)
def login_verify_otp(
    background_tasks: BackgroundTasks,
    challenge_token: str = Form(...),
    otp: str = Form(...)
):
    with psycopg.connect(DB_URL) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT user_id, user_email, full_name, otp_code, attempts, expires_at
                FROM login_otps
                WHERE challenge_token = %s;
                """,
                (challenge_token,)
            )
            row = cur.fetchone()

            if not row:
                return RedirectResponse(url="/login?error=OTP+session+expired.+Please+log+in+again.", status_code=303)

            user_id, user_email, full_name, expected_otp, attempts, expires_at = row

            if datetime.now(timezone.utc) > expires_at:
                cur.execute("DELETE FROM login_otps WHERE challenge_token = %s;", (challenge_token,))
                return RedirectResponse(url="/login?error=OTP+expired.+Please+log+in+again.", status_code=303)

            if attempts >= 5:
                cur.execute("DELETE FROM login_otps WHERE challenge_token = %s;", (challenge_token,))
                return RedirectResponse(url="/login?error=Too+many+wrong+OTP+attempts.+Log+in+again.", status_code=303)

            if not hmac.compare_digest(otp.strip(), expected_otp):
                cur.execute(
                    "UPDATE login_otps SET attempts = attempts + 1 WHERE challenge_token = %s;",
                    (challenge_token,)
                )
                return render_login_otp_page(
                    challenge_token=challenge_token,
                    email=user_email,
                    error="Incorrect 6-digit OTP. Check your inbox and try again."
                )

            cur.execute("DELETE FROM login_otps WHERE challenge_token = %s;", (challenge_token,))
            session_token = secrets.token_urlsafe(32)
            cur.execute("INSERT INTO user_sessions (token, user_id) VALUES (%s, %s);", (session_token, user_id))
            cur.execute(
                "INSERT INTO auth_logs (user_email, action) VALUES (%s, %s);",
                (user_email, "LOGIN")
            )

    login_time_ist = datetime.now(ZoneInfo("Asia/Kolkata")).strftime("%d %b %Y, %I:%M %p IST")
    background_tasks.add_task(send_login_confirmation_email, user_email, full_name, login_time_ist)

    response = RedirectResponse(url="/dashboard", status_code=303)
    response.set_cookie(key="session_token", value=session_token, httponly=True, samesite="lax")
    return response


@app.post("/login/resend-otp", response_class=HTMLResponse)
def login_resend_otp(background_tasks: BackgroundTasks, challenge_token: str = Form(...)):
    new_otp = f"{secrets.randbelow(1_000_000):06d}"
    new_expiry = datetime.now(timezone.utc) + timedelta(minutes=5)

    with psycopg.connect(DB_URL) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE login_otps
                SET otp_code = %s, attempts = 0, expires_at = %s
                WHERE challenge_token = %s
                RETURNING user_email, full_name;
                """,
                (new_otp, new_expiry, challenge_token)
            )
            row = cur.fetchone()

    if not row:
        return RedirectResponse(url="/login?error=OTP+session+expired.+Please+log+in+again.", status_code=303)

    user_email, full_name = row
    background_tasks.add_task(send_login_otp_email, user_email, full_name, new_otp)
    return render_login_otp_page(
        challenge_token=challenge_token,
        email=user_email,
        info=f"A new 6-digit OTP was sent to {user_email}."
    )


def render_reset_form(step: str = "verify", email: str = "", full_name: str = "", error: str = "") -> str:
    banner = f'<div class="alert error">{html.escape(error)}</div>' if error else ""

    if step == "verify":
        inner = f"""
        <h1>Reset Password</h1>
        {banner}
        <form method="post" action="/reset-password">
            <input type="hidden" name="step" value="verify" />
            <label for="email">Confirm Your Email ID</label>
            <div class="field-wrap">
                <input id="email" name="email" type="email" placeholder="Enter registered email" required />
            </div>
            <button type="submit" class="submit-btn">Confirm Email</button>
        </form>
        <div class="auth-footer">
            Remembered it? <a href="/login">Back to login</a>
        </div>
        """
    else:
        inner = f"""
        <h1>Reset Password</h1>
        {banner}
        <div class="alert success">
            Email confirmed for <strong>{html.escape(full_name)}</strong> ({html.escape(email)})
        </div>
        <form method="post" action="/reset-password">
            <input type="hidden" name="step" value="update" />
            <input type="hidden" name="email" value="{html.escape(email)}" />

            <label for="new_password">New Password</label>
            <div class="field-wrap">
                <input id="new_password" class="pw-input" name="new_password" type="password" minlength="6" placeholder="Min 6 characters" required />
                <button type="button" class="eye-btn" aria-label="Show password" onclick="togglePassword('new_password', this)">
                    {EYE_ICON_SVG}
                </button>
            </div>

            <label for="confirm_password">Confirm New Password</label>
            <div class="field-wrap">
                <input id="confirm_password" class="pw-input" name="confirm_password" type="password" minlength="6" placeholder="Re-enter new password" required />
                <button type="button" class="eye-btn" aria-label="Show password" onclick="togglePassword('confirm_password', this)">
                    {EYE_ICON_SVG}
                </button>
            </div>

            <button type="submit" class="submit-btn">Reset Password</button>
        </form>
        <div class="auth-footer">
            <a href="/login">Back to login</a>
        </div>
        """
    return render_auth_page("Reset Password", inner)


@app.get("/reset-password", response_class=HTMLResponse)
def reset_password_page():
    return render_reset_form(step="verify")


@app.post("/reset-password", response_class=HTMLResponse)
def reset_password_submit(
    step: str = Form(...),
    email: str = Form(...),
    new_password: str = Form(""),
    confirm_password: str = Form("")
):
    clean_email = email.strip().lower()

    with psycopg.connect(DB_URL) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, full_name FROM users WHERE email = %s;", (clean_email,))
            user_row = cur.fetchone()

            if not user_row:
                return render_reset_form(step="verify", error="No account found with that email ID.")

            user_id, full_name = user_row

            if step == "verify":
                return render_reset_form(step="update", email=clean_email, full_name=full_name)

            if len(new_password) < 6:
                return render_reset_form(
                    step="update",
                    email=clean_email,
                    full_name=full_name,
                    error="Password must be at least 6 characters."
                )

            if new_password != confirm_password:
                return render_reset_form(
                    step="update",
                    email=clean_email,
                    full_name=full_name,
                    error="Passwords do not match. Try again."
                )

            pw_hash = hash_password(new_password)
            cur.execute("UPDATE users SET password_hash = %s WHERE id = %s;", (pw_hash, user_id))
            cur.execute("DELETE FROM user_sessions WHERE user_id = %s;", (user_id,))

    return RedirectResponse(url="/login?msg=Password+reset+successfully.+Please+log+in.", status_code=303)


@app.get("/signup", response_class=HTMLResponse)
def signup_page(error: str = ""):
    banner = f'<div class="alert error">{html.escape(error)}</div>' if error else ""
    inner = f"""
    <h1>Create Account</h1>
    {banner}
    <form method="post" action="/signup">
        <label for="full_name">Full Name</label>
        <div class="field-wrap">
            <input id="full_name" name="full_name" type="text" placeholder="Enter your name" required />
        </div>

        <label for="email">Email</label>
        <div class="field-wrap">
            <input id="email" name="email" type="email" placeholder="Enter email" required />
        </div>

        <label for="password">Password</label>
        <div class="field-wrap">
            <input id="password" class="pw-input" name="password" type="password" minlength="6" placeholder="Min 6 characters" required />
            <button type="button" class="eye-btn" aria-label="Show password" onclick="togglePassword('password', this)">
                {EYE_ICON_SVG}
            </button>
        </div>

        <button type="submit" class="submit-btn">Sign Up</button>
    </form>
    <div class="auth-footer">
        Already registered? <a href="/login">Back to login</a>
    </div>
    """
    return render_auth_page("Create Account", inner)


@app.post("/signup")
def signup_submit(full_name: str = Form(...), email: str = Form(...), password: str = Form(...)):
    clean_name = full_name.strip()
    clean_email = email.strip().lower()

    if not clean_name or not clean_email or len(password) < 6:
        return RedirectResponse(
            url="/signup?error=Fill+all+fields+(password+at+least+6+characters).",
            status_code=303
        )

    pw_hash = hash_password(password)
    try:
        with psycopg.connect(DB_URL) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO users (full_name, email, password_hash) VALUES (%s, %s, %s);",
                    (clean_name, clean_email, pw_hash)
                )
    except psycopg.IntegrityError:
        return RedirectResponse(
            url="/signup?error=Email+already+registered.",
            status_code=303
        )

    return RedirectResponse(url="/login?msg=Account+created.+Please+log+in.", status_code=303)


@app.post("/logout")
def logout(session_token: Optional[str] = Cookie(default=None)):
    if session_token:
        with psycopg.connect(DB_URL) as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    SELECT u.email
                    FROM users u
                    JOIN user_sessions s ON s.user_id = u.id
                    WHERE s.token = %s;
                    """,
                    (session_token,)
                )
                user_row = cur.fetchone()
                if user_row:
                    cur.execute(
                        "INSERT INTO auth_logs (user_email, action) VALUES (%s, %s);",
                        (user_row[0], "LOGOUT")
                    )
                cur.execute("DELETE FROM user_sessions WHERE token = %s;", (session_token,))

    response = RedirectResponse(url="/login?msg=Logged+out+successfully.", status_code=303)
    response.delete_cookie(key="session_token")
    return response


# --- 6. Protected Enterprise Dashboard (Operations SLA + Workers CRUD) ---

@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(session_token: Optional[str] = Cookie(default=None), error: str = "", msg: str = ""):
    user = get_current_user(session_token)
    if not user:
        return RedirectResponse(url="/login?error=Please+log+in+first.", status_code=303)

    _, full_name, email = user
    workers = get_all_workers()
    metrics_rows = get_operations_metrics()
    chart_html, sla_stats = build_sla_distribution_chart(metrics_rows, sla_target=10.0)

    banner = ""
    if error:
        banner = f'<div class="alert error">{html.escape(error)}</div>'
    elif msg:
        banner = f'<div class="alert success">{html.escape(msg)}</div>'

    order_rows_html = ""
    for m_id, order_ref, prep_mins, bill_amount in reversed(metrics_rows):
        is_late = float(prep_mins) > 10.0
        status_badge = (
            '<span class="badge late">Delayed (&gt;10m)</span>'
            if is_late
            else '<span class="badge ok">On-Time (≤10m)</span>'
        )
        order_rows_html += f"""
        <tr>
            <td><strong>{html.escape(str(order_ref))}</strong></td>
            <td>{float(prep_mins):.1f} mins</td>
            <td>₹{float(bill_amount):,.0f}</td>
            <td>{status_badge}</td>
            <td>
                <form method="post" action="/metrics/delete/{m_id}" style="margin:0;">
                    <button type="submit" class="danger">Delete</button>
                </form>
            </td>
        </tr>
        """

    if not workers:
        table_html = '<p class="subtitle" style="margin-bottom:0;">No workers found yet. Add your first worker below.</p>'
    else:
        rows_html = ""
        for worker_id, name, role, phone, shift, department in workers:
            safe_id = quote(worker_id, safe="")
            rows_html += f"""
            <tr>
                <td><strong>{html.escape(worker_id)}</strong></td>
                <td>{html.escape(name)}</td>
                <td>{html.escape(role)}</td>
                <td>{html.escape(department)}</td>
                <td>{html.escape(shift)}</td>
                <td>{html.escape(phone)}</td>
                <td>
                    <div class="actions">
                        <a class="btn secondary small" href="/workers/edit/{safe_id}">Edit</a>
                        <form method="post" action="/workers/delete/{safe_id}" style="margin:0;">
                            <button type="submit" class="danger">Delete</button>
                        </form>
                    </div>
                </td>
            </tr>
            """
        table_html = f"""
        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>Name</th>
                        <th>Role</th>
                        <th>Department</th>
                        <th>Shift</th>
                        <th>Phone</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>
                    {rows_html}
                </tbody>
            </table>
        </div>
        """

    body = f"""
    <div class="topbar">
        <div>
            <div class="brand-row">
                <span class="brand-pill">{html.escape(SITE_NAME)}</span>
            </div>
            <h1>Operations &amp; Workforce Console</h1>
            <p class="subtitle">Signed in as <strong>{html.escape(full_name)}</strong> ({html.escape(email)})</p>
        </div>
        <form method="post" action="/logout" style="margin:0;">
            <button type="submit" class="secondary">Log Out</button>
        </form>
    </div>

    {banner}

    <div class="section-box">
        <h2>Kitchen SLA &amp; Operations Overview</h2>
        <div class="kpi-grid">
            <div class="kpi-card">
                <div class="kpi-label">Total Orders</div>
                <div class="kpi-value">{sla_stats['count']}</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">Average Prep</div>
                <div class="kpi-value">{sla_stats['mean']}</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">Typical (Median)</div>
                <div class="kpi-value">{sla_stats['median']}</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">On-Time Rate</div>
                <div class="kpi-value good">{sla_stats['on_time_rate']}</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">Delayed (&gt;10m)</div>
                <div class="kpi-value warn">{sla_stats['breaches']}</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-label">Total Billing</div>
                <div class="kpi-value">{sla_stats['revenue']}</div>
            </div>
        </div>

        <div class="chart-frame">
            {chart_html}
        </div>

        <form method="post" action="/metrics/add">
            <div class="form-grid">
                <div>
                    <label>Order ID</label>
                    <input name="order_ref" placeholder="ORD-115" required />
                </div>
                <div>
                    <label>Prep Time (mins)</label>
                    <input name="prep_mins" type="number" step="0.1" min="0.5" max="120" placeholder="8.4" required />
                </div>
                <div>
                    <label>Bill Amount (₹)</label>
                    <input name="bill_amount" type="number" step="1" min="0" placeholder="540" required />
                </div>
                <div>
                    <button type="submit" style="width:100%;">Log Order Metric</button>
                </div>
            </div>
        </form>

        <details class="orders-drawer">
            <summary>View or Delete Logged Orders ({len(metrics_rows)})</summary>
            <div class="table-wrap" style="margin-top:12px;">
                <table>
                    <thead>
                        <tr>
                            <th>Order ID</th>
                            <th>Prep Time</th>
                            <th>Bill Amount</th>
                            <th>SLA Status</th>
                            <th>Action</th>
                        </tr>
                    </thead>
                    <tbody>
                        {order_rows_html}
                    </tbody>
                </table>
            </div>
        </details>
    </div>

    <div class="section-box">
        <h2>Add a New Worker</h2>
        <form method="post" action="/workers/add">
            <div class="form-grid">
                <div>
                    <label>Worker ID</label>
                    <input name="worker_id" placeholder="W01" required />
                </div>
                <div>
                    <label>Name</label>
                    <input name="name" placeholder="Full Name" required />
                </div>
                <div>
                    <label>Role</label>
                    <input name="role" placeholder="Cashier / Cook" required />
                </div>
                <div>
                    <label>Department</label>
                    <input name="department" placeholder="Operations" required />
                </div>
                <div>
                    <label>Shift</label>
                    <input name="shift" placeholder="Morning" required />
                </div>
                <div>
                    <label>Phone</label>
                    <input name="phone" placeholder="9876543210" required />
                </div>
                <div>
                    <button type="submit" style="width:100%;">Add Worker</button>
                </div>
            </div>
        </form>
    </div>

    <h2>Saved Workers ({len(workers)})</h2>
    {table_html}
    """
    return render_dashboard_page("Operations & Workforce Console", body, wide=True)


@app.post("/metrics/add")
def create_metric_route(
    session_token: Optional[str] = Cookie(default=None),
    order_ref: str = Form(...),
    prep_mins: float = Form(...),
    bill_amount: float = Form(...)
):
    if not get_current_user(session_token):
        return RedirectResponse(url="/login?error=Please+log+in+first.", status_code=303)

    clean_ref = order_ref.strip().upper()
    if not clean_ref or prep_mins <= 0:
        return RedirectResponse(url="/dashboard?error=Enter+a+valid+Order+ID+and+prep+time.", status_code=303)

    add_operation_metric(clean_ref, float(prep_mins), float(bill_amount))
    return RedirectResponse(url=f"/dashboard?msg=Logged+order+{quote(clean_ref)}+({prep_mins:.1f}+mins).", status_code=303)


@app.post("/metrics/delete/{metric_id}")
def delete_metric_route(metric_id: int, session_token: Optional[str] = Cookie(default=None)):
    if not get_current_user(session_token):
        return RedirectResponse(url="/login?error=Please+log+in+first.", status_code=303)

    if delete_operation_metric(metric_id):
        return RedirectResponse(url="/dashboard?msg=Deleted+order+metric.", status_code=303)
    return RedirectResponse(url="/dashboard?error=Order+metric+not+found.", status_code=303)


@app.post("/workers/add")
def create_worker_route(
    session_token: Optional[str] = Cookie(default=None),
    worker_id: str = Form(...),
    name: str = Form(...),
    role: str = Form(...),
    department: str = Form(...),
    shift: str = Form(...),
    phone: str = Form(...)
):
    if not get_current_user(session_token):
        return RedirectResponse(url="/login?error=Please+log+in+first.", status_code=303)

    w_id = worker_id.strip()
    w_name = name.strip()
    w_role = role.strip()
    w_dept = department.strip()
    w_shift = shift.strip()
    w_phone = phone.strip()

    if not all([w_id, w_name, w_role, w_dept, w_shift, w_phone]):
        return RedirectResponse(url="/dashboard?error=All+worker+fields+are+required.", status_code=303)

    if add_worker(w_id, w_name, w_role, w_phone, w_shift, w_dept):
        return RedirectResponse(url=f"/dashboard?msg=Added+worker+{quote(w_id)}.", status_code=303)
    return RedirectResponse(url=f"/dashboard?error=Worker+ID+{quote(w_id)}+already+exists.", status_code=303)


@app.get("/workers/edit/{worker_id}", response_class=HTMLResponse)
def edit_worker_page(worker_id: str, session_token: Optional[str] = Cookie(default=None)):
    if not get_current_user(session_token):
        return RedirectResponse(url="/login?error=Please+log+in+first.", status_code=303)

    existing = get_worker_by_id(worker_id)
    if not existing:
        return RedirectResponse(url="/dashboard?error=Worker+not+found.", status_code=303)

    w_id, name, role, phone, shift, department = existing
    safe_id = quote(w_id, safe="")

    body = f"""
    <div class="brand-row">
        <span class="brand-pill">{html.escape(SITE_NAME)}</span>
    </div>
    <h1>Edit Worker ({html.escape(w_id)})</h1>
    <p class="subtitle">Update details in PostgreSQL</p>
    <form method="post" action="/workers/edit/{safe_id}">
        <label>Name</label>
        <input name="name" value="{html.escape(name)}" required />

        <label>Role</label>
        <input name="role" value="{html.escape(role)}" required />

        <label>Department</label>
        <input name="department" value="{html.escape(department)}" required />

        <label>Shift</label>
        <input name="shift" value="{html.escape(shift)}" required />

        <label>Phone</label>
        <input name="phone" value="{html.escape(phone)}" required />

        <button type="submit" class="full">Save Changes</button>
    </form>
    <div class="footer-link">
        <a href="/dashboard">Cancel and go back</a>
    </div>
    """
    return render_dashboard_page(f"Edit {w_id}", body, wide=False)


@app.post("/workers/edit/{worker_id}")
def edit_worker_submit(
    worker_id: str,
    session_token: Optional[str] = Cookie(default=None),
    name: str = Form(...),
    role: str = Form(...),
    department: str = Form(...),
    shift: str = Form(...),
    phone: str = Form(...)
):
    if not get_current_user(session_token):
        return RedirectResponse(url="/login?error=Please+log+in+first.", status_code=303)

    if update_worker(worker_id, name.strip(), role.strip(), phone.strip(), shift.strip(), department.strip()):
        return RedirectResponse(url=f"/dashboard?msg=Updated+worker+{quote(worker_id)}.", status_code=303)
    return RedirectResponse(url="/dashboard?error=Could+not+update+worker.", status_code=303)


@app.post("/workers/delete/{worker_id}")
def delete_worker_route(worker_id: str, session_token: Optional[str] = Cookie(default=None)):
    if not get_current_user(session_token):
        return RedirectResponse(url="/login?error=Please+log+in+first.", status_code=303)

    if delete_worker(worker_id):
        return RedirectResponse(url=f"/dashboard?msg=Deleted+worker+{quote(worker_id)}.", status_code=303)
    return RedirectResponse(url="/dashboard?error=Worker+not+found.", status_code=303)
