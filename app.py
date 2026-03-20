import os, re, secrets, html
from functools import wraps
from cryptography.fernet import Fernet

import bcrypt
import mysql.connector
from dotenv import load_dotenv
from flask import Flask, flash, redirect, render_template, request, session, url_for

load_dotenv()

_fernet = Fernet(os.getenv("KEY").encode())

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', secrets.token_hex(32))

DB_CONFIG = {
    'host': os.environ.get('DB_HOST', 'localhost'),
    'port': int(os.environ.get('DB_PORT', 3306)),
    'user': os.environ.get('DB_USER', 'root'),
    'password': os.environ.get('DB_PASSWORD', ''),
    'database': os.environ.get('DB_NAME', 'ecommerce_db'),
    'autocommit': True,
}


# ── DB -------------------------------------------------------
def get_db():
    try:
        return mysql.connector.connect(**DB_CONFIG)
    except mysql.connector.Error as exc:
        app.logger.error("DB connection error: %s", exc)
        return None


# ── Crypto---------------------------------------------------
def encrypt(value: str) -> str:
    if not value:
        return ""
    return _fernet.encrypt(value.encode()).decode()


def decrypt(value: str) -> str:
    if not value:
        return ""
    try:
        return _fernet.decrypt(value.encode()).decode()
    except Exception:
        return value


def sanitize(value) -> str:
    if value is None:
        return ""
    return html.escape(str(value).strip())


def valid_email(email: str) -> bool:
    return bool(re.match(
        r'^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$', email
    ))


def validate_password(pw: str):
    if len(pw) < 8:
        return False, "Password must be at least 8 characters."
    if not re.search(r'[A-Za-z]', pw):
        return False, "Password must contain at least one letter."
    if not re.search(r'\d', pw):
        return False, "Password must contain at least one digit."
    return True, ""


def hash_pw(pw: str) -> str:
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()


def check_pw(pw: str, hashed: str) -> bool:
    return bcrypt.checkpw(pw.encode(), hashed.encode())


def decrypt_record(rec: dict) -> dict:
    """Replace enc_* fields with their decrypted values for template use."""
    if not rec:
        return rec
    rec = dict(rec)
    if rec.get('enc_username'):
        rec['username'] = decrypt(rec['enc_username'])
    if rec.get('enc_email'):
        rec['email'] = decrypt(rec['enc_email'])
    if rec.get('enc_full_name'):
        rec['full_name'] = decrypt(rec['enc_full_name'])
    return rec


# ── Auth decorators ───────────────────────────────────────────
def admin_required(fn):
    @wraps(fn)
    def decorated(*args, **kwargs):
        if 'admin_id' not in session:
            flash('Admin login required.', 'error')
            return redirect(url_for('admin_login'))
        return fn(*args, **kwargs)
    return decorated


def user_required(fn):
    @wraps(fn)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to continue.', 'error')
            return redirect(url_for('user_login'))
        return fn(*args, **kwargs)
    return decorated


def seller_required(fn):
    @wraps(fn)
    def decorated(*args, **kwargs):
        if 'seller_id' not in session:
            flash('Seller login required.', 'error')
            return redirect(url_for('seller_login'))
        return fn(*args, **kwargs)
    return decorated


@app.route('/')
def index():
    return redirect(url_for('user_login'))


# ADMIN--------------------------------------------------------------------

@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    if 'admin_id' in session:
        return redirect(url_for('admin_users'))

    if request.method == 'POST':
        username = sanitize(request.form.get('username', ''))
        password = request.form.get('password', '')

        if not username or not password:
            flash('All fields are required.', 'error')
            return render_template('admin/login.html')

        conn = get_db()
        if not conn:
            flash('Database unavailable.', 'error')
            return render_template('admin/login.html')
        try:
            cur = conn.cursor(dictionary=True)
            cur.execute("SELECT * FROM admins WHERE username = %s", (username,))
            admin = cur.fetchone()
            if admin and check_pw(password, admin['password_hash']):
                session.clear()
                session['admin_id']       = admin['id']
                session['admin_username'] = admin['username']
                flash(f"Welcome back, {admin['username']}!", 'success')
                return redirect(url_for('admin_users'))
            flash('Invalid username or password.', 'error')
        finally:
            cur.close(); conn.close()

    return render_template('admin/login.html')


@app.route('/admin/logout')
def admin_logout():
    session.pop('admin_id', None)
    session.pop('admin_username', None)
    flash('Logged out successfully.', 'success')
    return redirect(url_for('admin_login'))




@app.route('/admin/users')
@admin_required
def admin_users():
    conn = get_db()
    users = []
    if conn:
        try:
            cur = conn.cursor(dictionary=True)
            cur.execute("SELECT * FROM users ORDER BY created_at DESC")
            users = [decrypt_record(u) for u in cur.fetchall()]
        finally:
            cur.close(); conn.close()
    return render_template('admin/users.html', users=users)


@app.route('/admin/users/create', methods=['POST'])
@admin_required
def admin_create_user():
    username = sanitize(request.form.get('username', ''))
    email = sanitize(request.form.get('email', ''))
    password = request.form.get('password', '')
    full_name = sanitize(request.form.get('full_name', ''))

    if not username or not email or not password:
        flash('Username, email and password are required.', 'error')
        return redirect(url_for('admin_users'))

    ok, msg = validate_password(password)
    if not ok:
        flash(msg, 'error'); return redirect(url_for('admin_users'))

    if not valid_email(email):
        flash('Invalid email address.', 'error'); return redirect(url_for('admin_users'))

    conn = get_db()
    if not conn:
        flash('Database unavailable.', 'error'); return redirect(url_for('admin_users'))
    try:
        cur = conn.cursor()
        cur.execute("SELECT id FROM users WHERE email = %s", (email,))
        if cur.fetchone():
            flash('Email already exists.', 'error'); return redirect(url_for('admin_users'))
        cur.execute("SELECT id FROM users WHERE username = %s", (username,))
        if cur.fetchone():
            flash('Username already taken.', 'error'); return redirect(url_for('admin_users'))

        cur.execute(
            """INSERT INTO users (username, enc_username, email, enc_email,
               password_hash, full_name, enc_full_name)
               VALUES (%s,%s,%s,%s,%s,%s,%s)""",
            (username, encrypt(username), email, encrypt(email),
             hash_pw(password), full_name, encrypt(full_name))
        )
        flash('User created successfully.', 'success')
    finally:
        cur.close(); conn.close()

    return redirect(url_for('admin_users'))


@app.route('/admin/users/update/<int:uid>', methods=['POST'])
@admin_required
def admin_update_user(uid):
    username  = sanitize(request.form.get('username', ''))
    email     = sanitize(request.form.get('email', ''))
    full_name = sanitize(request.form.get('full_name', ''))
    new_pw    = request.form.get('password', '')

    if not username or not email:
        flash('Username and email are required.', 'error')
        return redirect(url_for('admin_users'))

    if not valid_email(email):
        flash('Invalid email address.', 'error'); return redirect(url_for('admin_users'))

    conn = get_db()
    if not conn:
        flash('Database unavailable.', 'error'); return redirect(url_for('admin_users'))
    try:
        cur = conn.cursor()
        cur.execute("SELECT id FROM users WHERE email=%s AND id!=%s", (email, uid))
        if cur.fetchone():
            flash('Email already in use.', 'error'); return redirect(url_for('admin_users'))
        cur.execute("SELECT id FROM users WHERE username=%s AND id!=%s", (username, uid))
        if cur.fetchone():
            flash('Username already taken.', 'error'); return redirect(url_for('admin_users'))

        if new_pw:
            ok, msg = validate_password(new_pw)
            if not ok:
                flash(msg, 'error'); return redirect(url_for('admin_users'))
            cur.execute(
                """UPDATE users SET username=%s, enc_username=%s, email=%s, enc_email=%s,
                   password_hash=%s, full_name=%s, enc_full_name=%s WHERE id=%s""",
                (username, encrypt(username), email, encrypt(email),
                 hash_pw(new_pw), full_name, encrypt(full_name), uid)
            )
        else:
            cur.execute(
                """UPDATE users SET username=%s, enc_username=%s, email=%s, enc_email=%s,
                   full_name=%s, enc_full_name=%s WHERE id=%s""",
                (username, encrypt(username), email, encrypt(email),
                 full_name, encrypt(full_name), uid)
            )
        flash('User updated successfully.', 'success')
    finally:
        cur.close(); conn.close()

    return redirect(url_for('admin_users'))


@app.route('/admin/users/delete/<int:uid>', methods=['POST'])
@admin_required
def admin_delete_user(uid):
    conn = get_db()
    if not conn:
        flash('Database unavailable.', 'error'); return redirect(url_for('admin_users'))
    try:
        cur = conn.cursor()
        cur.execute("DELETE FROM users WHERE id=%s", (uid,))
        flash('User deleted.', 'success')
    finally:
        cur.close(); conn.close()
    return redirect(url_for('admin_users'))



@app.route('/admin/products')
@admin_required
def admin_products():
    conn = get_db()
    products = []
    if conn:
        try:
            cur = conn.cursor(dictionary=True)
            cur.execute("""
                SELECT p.*, s.username AS owner
                FROM products p
                LEFT JOIN sellers s ON s.id = p.seller_id
                ORDER BY p.created_at DESC
            """)
            products = cur.fetchall()
        finally:
            cur.close(); conn.close()
    return render_template('admin/products.html', products=products)


@app.route('/admin/products/create', methods=['POST'])
@admin_required
def admin_create_product():
    name = sanitize(request.form.get('name', ''))
    desc = sanitize(request.form.get('description', ''))
    price_raw = request.form.get('price', '0')

    if not name:
        flash('Product name is required.', 'error'); return redirect(url_for('admin_products'))

    try:
        price = round(float(price_raw), 2)
        if price < 0: raise ValueError
    except ValueError:
        flash('Invalid price.', 'error'); return redirect(url_for('admin_products'))

    conn = get_db()
    if not conn:
        flash('Database unavailable.', 'error'); return redirect(url_for('admin_products'))
    try:
        cur = conn.cursor()
        cur.execute("INSERT INTO products (name, description, price) VALUES (%s,%s,%s)",(name, desc, price))
        flash('Product created successfully.', 'success')
    finally:
        cur.close(); conn.close()

    return redirect(url_for('admin_products'))


@app.route('/admin/products/update/<int:pid>', methods=['POST'])
@admin_required
def admin_update_product(pid):
    name      = sanitize(request.form.get('name', ''))
    desc      = sanitize(request.form.get('description', ''))
    price_raw = request.form.get('price', '0')

    if not name:
        flash('Product name is required.', 'error'); return redirect(url_for('admin_products'))

    try:
        price = round(float(price_raw), 2)
        if price < 0: raise ValueError
    except ValueError:
        flash('Invalid price.', 'error'); return redirect(url_for('admin_products'))

    conn = get_db()
    if not conn:
        flash('Database unavailable.', 'error'); return redirect(url_for('admin_products'))
    try:
        cur = conn.cursor()
        cur.execute(
            "UPDATE products SET name=%s, description=%s, price=%s WHERE id=%s",
            (name, desc, price, pid)
        )
        flash('Product updated successfully.', 'success')
    finally:
        cur.close(); conn.close()

    return redirect(url_for('admin_products'))


@app.route('/admin/products/delete/<int:pid>', methods=['POST'])
@admin_required
def admin_delete_product(pid):
    conn = get_db()
    if not conn:
        flash('Database unavailable.', 'error'); return redirect(url_for('admin_products'))
    try:
        cur = conn.cursor()
        cur.execute("DELETE FROM products WHERE id=%s", (pid,))
        flash('Product deleted.', 'success')
    finally:
        cur.close(); conn.close()
    return redirect(url_for('admin_products'))


# USER -------------------------------------------------------------

@app.route('/user/login', methods=['GET', 'POST'])
def user_login():
    if 'user_id' in session:
        return redirect(url_for('user_products'))

    if request.method == 'POST':
        email    = sanitize(request.form.get('email', ''))
        password = request.form.get('password', '')

        if not email or not password:
            flash('All fields are required.', 'error')
            return render_template('user/login.html')

        conn = get_db()
        if not conn:
            flash('Database unavailable.', 'error')
            return render_template('user/login.html')
        try:
            cur = conn.cursor(dictionary=True)
            cur.execute("SELECT * FROM users WHERE email=%s", (email,))
            user = cur.fetchone()
            if user and check_pw(password, user['password_hash']):
                session.clear()
                session['user_id']       = user['id']
                session['user_username'] = user['username']
                flash('Welcome back!', 'success')
                return redirect(url_for('user_products'))
            flash('Invalid email or password.', 'error')
        finally:
            cur.close(); conn.close()

    return render_template('user/login.html')


@app.route('/user/logout')
def user_logout():
    session.pop('user_id', None)
    session.pop('user_username', None)
    flash('Logged out successfully.', 'success')
    return redirect(url_for('user_login'))


@app.route('/user/register', methods=['GET', 'POST'])
def user_register():
    if 'user_id' in session:
        return redirect(url_for('user_products'))

    if request.method == 'POST':
        username  = sanitize(request.form.get('username', ''))
        email = sanitize(request.form.get('email', ''))
        password  = request.form.get('password', '')
        confirm = request.form.get('confirm_password', '')
        full_name = sanitize(request.form.get('full_name', ''))

        if not username or not email or not password:
            flash('Username, email and password are required.', 'error')
            return render_template('user/register.html')

        if password != confirm:
            flash('Passwords do not match.', 'error')
            return render_template('user/register.html')

        ok, msg = validate_password(password)
        if not ok:
            flash(msg, 'error'); return render_template('user/register.html')

        if not valid_email(email):
            flash('Invalid email address.', 'error')
            return render_template('user/register.html')

        conn = get_db()
        if not conn:
            flash('Database unavailable.', 'error')
            return render_template('user/register.html')
        try:
            cur = conn.cursor()
            cur.execute("SELECT id FROM users WHERE email=%s", (email,))
            if cur.fetchone():
                flash('Email already registered.', 'error')
                return render_template('user/register.html')
            cur.execute("SELECT id FROM users WHERE username=%s", (username,))
            if cur.fetchone():
                flash('Username already taken.', 'error')
                return render_template('user/register.html')

            cur.execute(
                """INSERT INTO users (username, enc_username, email, enc_email,
                   password_hash, full_name, enc_full_name)
                   VALUES (%s,%s,%s,%s,%s,%s,%s)""",
                (username, encrypt(username), email, encrypt(email),
                 hash_pw(password), full_name, encrypt(full_name))
            )
            flash('Account created! Please log in.', 'success')
            return redirect(url_for('user_login'))
        finally:
            cur.close(); conn.close()

    return render_template('user/register.html')


@app.route('/user/products')
@user_required
def user_products():
    search = sanitize(request.args.get('q', ''))
    conn = get_db()
    products = []
    if conn:
        try:
            cur = conn.cursor(dictionary=True)
            if search:
                cur.execute(
                    """SELECT p.*, s.username AS owner
                       FROM products p LEFT JOIN sellers s ON s.id = p.seller_id
                       WHERE p.name LIKE %s OR p.description LIKE %s
                       ORDER BY p.created_at DESC""",
                    (f'%{search}%', f'%{search}%')
                )
            else:
                cur.execute("""
                    SELECT p.*, s.username AS owner
                    FROM products p LEFT JOIN sellers s ON s.id = p.seller_id
                    ORDER BY p.created_at DESC
                """)
            products = cur.fetchall()
        finally:
            cur.close(); conn.close()

    return render_template('user/products.html', products=products, search=search)


@app.route('/user/profile')
@user_required
def user_profile():
    conn = get_db()
    user = None
    if conn:
        try:
            cur = conn.cursor(dictionary=True)
            cur.execute("SELECT * FROM users WHERE id=%s", (session['user_id'],))
            user = decrypt_record(cur.fetchone())
        finally:
            cur.close(); conn.close()
    return render_template('user/profile.html', user=user)


@app.route('/user/profile/update', methods=['POST'])
@user_required
def user_update_profile():
    uid  = session['user_id']
    username = sanitize(request.form.get('username', ''))
    email = sanitize(request.form.get('email', ''))
    full_name = sanitize(request.form.get('full_name', ''))
    new_pw = request.form.get('password', '')

    if not username or not email:
        flash('Username and email are required.', 'error')
        return redirect(url_for('user_profile'))

    if not valid_email(email):
        flash('Invalid email address.', 'error'); return redirect(url_for('user_profile'))

    conn = get_db()
    if not conn:
        flash('Database unavailable.', 'error'); return redirect(url_for('user_profile'))
    try:
        cur = conn.cursor()
        cur.execute("SELECT id FROM users WHERE email=%s AND id!=%s", (email, uid))
        if cur.fetchone():
            flash('Email already in use.', 'error'); return redirect(url_for('user_profile'))
        cur.execute("SELECT id FROM users WHERE username=%s AND id!=%s", (username, uid))
        if cur.fetchone():
            flash('Username already taken.', 'error'); return redirect(url_for('user_profile'))

        if new_pw:
            ok, msg = validate_password(new_pw)
            if not ok:
                flash(msg, 'error'); return redirect(url_for('user_profile'))
            cur.execute(
                """UPDATE users SET username=%s, enc_username=%s, email=%s, enc_email=%s,
                   password_hash=%s, full_name=%s, enc_full_name=%s WHERE id=%s""",
                (username, encrypt(username), email, encrypt(email),
                 hash_pw(new_pw), full_name, encrypt(full_name), uid)
            )
        else:
            cur.execute(
                """UPDATE users SET username=%s, enc_username=%s, email=%s, enc_email=%s,
                   full_name=%s, enc_full_name=%s WHERE id=%s""",
                (username, encrypt(username), email, encrypt(email),
                 full_name, encrypt(full_name), uid)
            )
        session['user_username'] = username
        flash('Profile updated successfully.', 'success')
    finally:
        cur.close(); conn.close()

    return redirect(url_for('user_profile'))


@app.route('/user/profile/delete', methods=['POST'])
@user_required
def user_delete_account():
    conn = get_db()
    if not conn:
        flash('Database unavailable.', 'error'); return redirect(url_for('user_profile'))
    try:
        cur = conn.cursor()
        cur.execute("DELETE FROM users WHERE id=%s", (session['user_id'],))
        session.clear()
        flash('Your account has been deleted.', 'success')
        return redirect(url_for('user_login'))
    finally:
        cur.close(); conn.close()


# SELLER ---------------------------------------------------------

@app.route('/seller/login', methods=['GET', 'POST'])
def seller_login():
    if 'seller_id' in session:
        return redirect(url_for('seller_products'))

    if request.method == 'POST':
        email    = sanitize(request.form.get('email', ''))
        password = request.form.get('password', '')

        if not email or not password:
            flash('All fields are required.', 'error')
            return render_template('seller/login.html')

        conn = get_db()
        if not conn:
            flash('Database unavailable.', 'error')
            return render_template('seller/login.html')
        try:
            cur = conn.cursor(dictionary=True)
            cur.execute("SELECT * FROM sellers WHERE email=%s", (email,))
            seller = cur.fetchone()
            if seller and check_pw(password, seller['password_hash']):
                session.clear()
                session['seller_id']       = seller['id']
                session['seller_username'] = seller['username']
                flash('Welcome back!', 'success')
                return redirect(url_for('seller_products'))
            flash('Invalid email or password.', 'error')
        finally:
            cur.close(); conn.close()

    return render_template('seller/login.html')


@app.route('/seller/logout')
def seller_logout():
    session.pop('seller_id', None)
    session.pop('seller_username', None)
    flash('Logged out successfully.', 'success')
    return redirect(url_for('seller_login'))


@app.route('/seller/register', methods=['GET', 'POST'])
def seller_register():
    if 'seller_id' in session:
        return redirect(url_for('seller_products'))

    if request.method == 'POST':
        username = sanitize(request.form.get('username', ''))
        email = sanitize(request.form.get('email', ''))
        password = request.form.get('password', '')
        confirm = request.form.get('confirm_password', '')
        full_name = sanitize(request.form.get('full_name', ''))

        if not username or not email or not password:
            flash('Username, email and password are required.', 'error')
            return render_template('seller/register.html')

        if password != confirm:
            flash('Passwords do not match.', 'error')
            return render_template('seller/register.html')

        ok, msg = validate_password(password)
        if not ok:
            flash(msg, 'error'); return render_template('seller/register.html')

        if not valid_email(email):
            flash('Invalid email address.', 'error')
            return render_template('seller/register.html')

        conn = get_db()
        if not conn:
            flash('Database unavailable.', 'error')
            return render_template('seller/register.html')
        try:
            cur = conn.cursor()
            cur.execute("SELECT id FROM sellers WHERE email=%s", (email,))
            if cur.fetchone():
                flash('Email already registered.', 'error')
                return render_template('seller/register.html')
            cur.execute("SELECT id FROM sellers WHERE username=%s", (username,))
            if cur.fetchone():
                flash('Username already taken.', 'error')
                return render_template('seller/register.html')

            cur.execute(
                """INSERT INTO sellers (username, enc_username, email, enc_email,
                   password_hash, full_name, enc_full_name)
                   VALUES (%s,%s,%s,%s,%s,%s,%s)""",
                (username, encrypt(username), email, encrypt(email),
                 hash_pw(password), full_name, encrypt(full_name))
            )
            flash('Seller account created! Please log in.', 'success')
            return redirect(url_for('seller_login'))
        finally:
            cur.close(); conn.close()

    return render_template('seller/register.html')


@app.route('/seller/products')
@seller_required
def seller_products():
    conn = get_db()
    products = []
    if conn:
        try:
            cur = conn.cursor(dictionary=True)
            cur.execute(
                "SELECT * FROM products WHERE seller_id=%s ORDER BY created_at DESC",
                (session['seller_id'],)
            )
            products = cur.fetchall()
        finally:
            cur.close(); conn.close()
    return render_template('seller/products.html', products=products)


@app.route('/seller/products/create', methods=['POST'])
@seller_required
def seller_create_product():
    name = sanitize(request.form.get('name', ''))
    desc = sanitize(request.form.get('description', ''))
    price_raw = request.form.get('price', '0')

    if not name:
        flash('Product name is required.', 'error'); return redirect(url_for('seller_products'))

    try:
        price = round(float(price_raw), 2)
        if price < 0: raise ValueError
    except ValueError:
        flash('Invalid price.', 'error'); return redirect(url_for('seller_products'))

    conn = get_db()
    if not conn:
        flash('Database unavailable.', 'error'); return redirect(url_for('seller_products'))
    try:
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO products (seller_id, name, description, price) VALUES (%s,%s,%s,%s)",
            (session['seller_id'], name, desc, price)
        )
        flash('Product created successfully.', 'success')
    finally:
        cur.close(); conn.close()

    return redirect(url_for('seller_products'))


@app.route('/seller/products/update/<int:pid>', methods=['POST'])
@seller_required
def seller_update_product(pid):
    name = sanitize(request.form.get('name', ''))
    desc = sanitize(request.form.get('description', ''))
    price_raw = request.form.get('price', '0')

    if not name:
        flash('Product name is required.', 'error'); return redirect(url_for('seller_products'))

    try:
        price = round(float(price_raw), 2)
        if price < 0: raise ValueError
    except ValueError:
        flash('Invalid price.', 'error'); return redirect(url_for('seller_products'))

    conn = get_db()
    if not conn:
        flash('Database unavailable.', 'error'); return redirect(url_for('seller_products'))
    try:
        cur = conn.cursor()
        cur.execute("SELECT id FROM products WHERE id=%s AND seller_id=%s",
                    (pid, session['seller_id']))
        if not cur.fetchone():
            flash('Product not found.', 'error'); return redirect(url_for('seller_products'))
        cur.execute(
            "UPDATE products SET name=%s, description=%s, price=%s WHERE id=%s AND seller_id=%s",
            (name, desc, price, pid, session['seller_id'])
        )
        flash('Product updated successfully.', 'success')
    finally:
        cur.close(); conn.close()

    return redirect(url_for('seller_products'))


@app.route('/seller/products/delete/<int:pid>', methods=['POST'])
@seller_required
def seller_delete_product(pid):
    conn = get_db()
    if not conn:
        flash('Database unavailable.', 'error'); return redirect(url_for('seller_products'))
    try:
        cur = conn.cursor()
        cur.execute("DELETE FROM products WHERE id=%s AND seller_id=%s",
                    (pid, session['seller_id']))
        flash('Product deleted.', 'success')
    finally:
        cur.close(); conn.close()
    return redirect(url_for('seller_products'))


if __name__ == '__main__':
    app.run(debug=True)