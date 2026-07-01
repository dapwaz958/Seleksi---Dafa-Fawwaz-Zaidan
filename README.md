# Cell 1: Environment and Database Setup
!pip install fastapi uvicorn pydantic pyjwt passlib[bcrypt] gradio

import uuid
import sqlite3
import datetime
from fastapi import FastAPI, Header, HTTPException, Depends
from passlib.context import CryptContext

# --- System Configurations ---
SECRET_KEY = "SEAPEDIA_2026_KEY"
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# --- Initialize Global SQLite Database Architecture ---
def init_db():
    conn = sqlite3.connect('seapedia_monolith.db')
    cursor = conn.cursor()
    cursor.execute('''CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY, username TEXT UNIQUE, email TEXT UNIQUE, password_hash TEXT, roles TEXT)''')
    cursor.execute('''CREATE TABLE IF NOT EXISTS stores (id TEXT PRIMARY KEY, seller_id TEXT UNIQUE, store_name TEXT UNIQUE, description TEXT)''')
    cursor.execute('''CREATE TABLE IF NOT EXISTS products (id TEXT PRIMARY KEY, store_id TEXT, name TEXT, description TEXT, price REAL, stock INTEGER)''')
    cursor.execute('''CREATE TABLE IF NOT EXISTS buyer_wallets (buyer_id TEXT PRIMARY KEY, balance REAL DEFAULT 0.0)''')
    cursor.execute('''CREATE TABLE IF NOT EXISTS carts (buyer_id TEXT PRIMARY KEY, store_id TEXT)''')
    cursor.execute('''CREATE TABLE IF NOT EXISTS cart_items (buyer_id TEXT, product_id TEXT, quantity INTEGER, PRIMARY KEY(buyer_id, product_id))''')
    cursor.execute('''CREATE TABLE IF NOT EXISTS orders (id TEXT PRIMARY KEY, buyer_id TEXT, store_id TEXT, delivery_address TEXT, shipping_method TEXT, subtotal REAL, delivery_fee REAL, ppn REAL, final_total TEXT, current_status TEXT)''')
    cursor.execute('''CREATE TABLE IF NOT EXISTS application_reviews (id TEXT PRIMARY KEY, reviewer_name TEXT, rating INTEGER, comment TEXT)''')
    conn.commit()
    conn.close()

init_db()

def get_db_conn():
    conn = sqlite3.connect('seapedia_monolith.db')
    conn.row_factory = sqlite3.Row
    return conn

print("✅ Base Database Management Engine Configured Successfully!")

# Cell 2: Business Logic Engine
# Global state tracker mimicking frontend local session tokens
CURRENT_SESSION = {"user_id": None, "username": "Guest", "roles": [], "active_role": "Guest"}

def backend_register(username, email, password, roles):
    if not username or not email or not password or not roles:
        return "❌ Missing input fields."
    conn = get_db_conn()
    cursor = conn.cursor()
    try:
        user_id = str(uuid.uuid4())
        h_pass = pwd_context.hash(password)
        roles_str = ",".join(roles)
        cursor.execute("INSERT INTO users VALUES (?, ?, ?, ?, ?)", (user_id, username, email, h_pass, roles_str))
        if "Buyer" in roles:
            cursor.execute("INSERT INTO buyer_wallets VALUES (?, 0.0)", (user_id,))
        conn.commit()
        return f"✅ Registered successfully as {username}!"
    except sqlite3.IntegrityError:
        return "❌ Username or Email already exists."
    finally:
        conn.close()

def backend_login(username, password):
    global CURRENT_SESSION
    conn = get_db_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    user = cursor.fetchone()
    conn.close()
    
    if user and pwd_context.verify(password, user["password_hash"]):
        roles_list = user["roles"].split(",")
        CURRENT_SESSION = {
            "user_id": user["id"],
            "username": user["username"],
            "roles": roles_list,
            "active_role": roles_list[0] # Default directly to first assigned role
        }
        return f"✅ Welcome back {username}! Active role auto-selected: {CURRENT_SESSION['active_role']}"
    return "❌ Invalid credentials."

def add_app_review(name, rating, comment):
    conn = get_db_conn()
    cursor = conn.cursor()
    # Simple formatting swap for foundational XSS protection
    safe_comment = comment.replace("<", "&lt;").replace(">", "&gt;")
    cursor.execute("INSERT INTO application_reviews VALUES (?, ?, ?, ?)", (str(uuid.uuid4()), name, int(rating), safe_comment))
    conn.commit()
    conn.close()
    return "✅ Thank you for your marketplace platform review!"

def create_seller_store(store_name, desc):
    if CURRENT_SESSION["active_role"] != "Seller": return "❌ Access Denied: Switch role to Seller."
    conn = get_db_conn()
    cursor = conn.cursor()
    try:
        cursor.execute("INSERT INTO stores VALUES (?, ?, ?, ?)", (str(uuid.uuid4()), CURRENT_SESSION["user_id"], store_name, desc))
        conn.commit()
        return f"✅ Store '{store_name}' created safely!"
    except sqlite3.IntegrityError:
        return "❌ Store name taken or you already own a store."
    finally:
        conn.close()

def add_seller_product(name, desc, price, stock):
    if CURRENT_SESSION["active_role"] != "Seller": return "❌ Access Denied: Switch role to Seller."
    conn = get_db_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM stores WHERE seller_id = ?", (CURRENT_SESSION["user_id"],))
    store = cursor.fetchone()
    if not store: 
        conn.close()
        return "❌ Create a store dashboard context profile first."
    
    cursor.execute("INSERT INTO products VALUES (?, ?, ?, ?, ?, ?)", (str(uuid.uuid4()), store["id"], name, desc, float(price), int(stock)))
    conn.commit()
    conn.close()
    return f"✅ Product '{name}' added to your store inventory catalog!"

def add_to_buyer_cart(product_string, qty):
    if CURRENT_SESSION["active_role"] != "Buyer": return "❌ Access Denied: Switch role to Buyer."
    if not product_string: return "❌ Select a valid catalog product."
    
    prod_id = product_string.split(" | ID: ")[1]
    conn = get_db_conn()
    cursor = conn.cursor()
    
    cursor.execute("SELECT store_id, stock, name FROM products WHERE id = ?", (prod_id,))
    prod = cursor.fetchone()
    if int(qty) > prod["stock"]:
        conn.close()
        return f"❌ Stock limit hit. Available: {prod['stock']}"

    # Single-Store Rule Validation Check
    cursor.execute("SELECT store_id FROM carts WHERE buyer_id = ?", (CURRENT_SESSION["user_id"],))
    cart = cursor.fetchone()
    
    if not cart:
        cursor.execute("INSERT INTO carts VALUES (?, ?)", (CURRENT_SESSION["user_id"], prod["store_id"]))
    elif cart["store_id"] and cart["store_id"] != prod["store_id"]:
        conn.close()
        return "❌ SINGLE-STORE RULE VIOLATION: Your cart already has items from another store. Clear cart first."

    cursor.execute("INSERT INTO cart_items VALUES (?, ?, ?) ON CONFLICT(buyer_id, product_id) DO UPDATE SET quantity = quantity + ?", (CURRENT_SESSION["user_id"], prod_id, int(qty), int(qty)))
    conn.commit()
    conn.close()
    return f"✅ Added {qty}x '{prod['name']}' to your cart layout workspace."

def wallet_topup(amount):
    if CURRENT_SESSION["active_role"] != "Buyer": return "❌ Access Denied."
    conn = get_db_conn()
    cursor = conn.cursor()
    cursor.execute("UPDATE buyer_wallets SET balance = balance + ? WHERE buyer_id = ?", (float(amount), CURRENT_SESSION["user_id"]))
    conn.commit()
    conn.close()
    return f"✅ Successfully topped up wallet by Rp{float(amount):,}"

def execute_checkout(method, address):
    if CURRENT_SESSION["active_role"] != "Buyer": return "❌ Access Denied."
    if not address: return "❌ Delivery address field cannot be left blank."
    
    conn = get_db_conn()
    cursor = conn.cursor()
    
    cursor.execute("SELECT store_id FROM carts WHERE buyer_id = ?", (CURRENT_SESSION["user_id"],))
    cart = cursor.fetchone()
    if not cart or not cart["store_id"]:
        conn.close()
        return "❌ Your cart dashboard selection matrix is entirely empty."
        
    cursor.execute("SELECT ci.quantity, p.id, p.price, p.stock, p.name FROM cart_items ci JOIN products p ON ci.product_id = p.id WHERE ci.buyer_id = ?", (CURRENT_SESSION["user_id"],))
    items = cursor.fetchall()
    
    subtotal = sum([item["price"] * item["quantity"] for item in items])
    shipping_rates = {"Instant": 25000.0, "Next Day": 15000.0, "Regular": 9000.0}
    fee = shipping_rates.get(method, 9000.0)
    ppn = subtotal * 0.12
    total = subtotal + fee + ppn
    
    cursor.execute("SELECT balance FROM buyer_wallets WHERE buyer_id = ?", (CURRENT_SESSION["user_id"],))
    bal = cursor.fetchone()["balance"]
    if bal < total:
        conn.close()
        return f"❌ Insufficient wallet financial funds. Total: Rp{total:,.2f} | Balance: Rp{bal:,.2f}"
        
    # Deduct structural balance and clean context cart spaces
    cursor.execute("UPDATE buyer_wallets SET balance = balance - ? WHERE buyer_id = ?", (total, CURRENT_SESSION["user_id"]))
    for item in items:
        cursor.execute("UPDATE products SET stock = stock - ? WHERE id = ?", (item["quantity"], item["id"]))
        
    order_id = str(uuid.uuid4())[:8].upper()
    cursor.execute("INSERT INTO orders VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Sedang Dikemas')", (order_id, CURRENT_SESSION["user_id"], cart["store_id"], address, method, subtotal, fee, ppn, str(total)))
    cursor.execute("DELETE FROM cart_items WHERE buyer_id = ?", (CURRENT_SESSION["user_id"],))
    cursor.execute("UPDATE carts SET store_id = NULL WHERE buyer_id = ?", (CURRENT_SESSION["user_id"],))
    
    conn.commit()
    conn.close()
    return f"🎉 Order {order_id} Processed! Status: Sedang Dikemas. Paid: Rp{total:,.2f}"

# Cell 3: Live Gradio Marketplace Interface UI Viewport (Syntax-Safe Text Edition)
import gradio as gr

def update_session_display():
    return f"User: {CURRENT_SESSION['username']} | Active Role context: {CURRENT_SESSION['active_role']} | Owned Roles: {CURRENT_SESSION['roles']}"

def change_role(new_role):
    if new_role in CURRENT_SESSION["roles"]:
        CURRENT_SESSION["active_role"] = new_role
        return f"Session role changed to: {new_role}", update_session_display()
    return f"You do not own the role context: {new_role}", update_session_display()

def get_catalog_choices():
    conn = get_db_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT p.name, p.price, p.stock, s.store_name, p.id FROM products p JOIN stores s ON p.store_id = s.id")
    prods = cursor.fetchall()
    conn.close()
    return [f"{p['name']} (Rp{p['price']:,}) - Store: {p['store_name']} | Stock: {p['stock']} | ID: {p['id']}" for p in prods]

def render_reviews():
    conn = get_db_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT reviewer_name, rating, comment FROM application_reviews")
    data = cursor.fetchall()
    conn.close()
    return "\n".join([f"Rating: {r['rating']}/5 by {r['reviewer_name']}: {r['comment']}" for r in data])

# --- Building the Gradio Application Grid Interface ---
with gr.Blocks() as seapedia_app:
    gr.Markdown("# SEAPEDIA Comprehensive Marketplace App")
    session_status = gr.Markdown("User: Guest | Active Role: Guest")
    
    with gr.Tabs():
        # TAB 1: AUTHENTICATION
        with gr.TabItem("Security Auth Gate"):
            gr.Markdown("### Create Account or Sign In")
            with gr.Row():
                with gr.Column():
                    gr.Markdown("#### Register")
                    reg_user = gr.Textbox(label="Username")
                    reg_email = gr.Textbox(label="Email")
                    reg_pass = gr.Textbox(label="Password", type="password")
                    reg_roles = gr.CheckboxGroup(["Buyer", "Seller", "Driver"], label="Assign Profiles")
                    reg_btn = gr.Button("Register Account Entity")
                    reg_out = gr.Textbox(label="Registration Status Output")
                with gr.Column():
                    gr.Markdown("#### Login")
                    login_user = gr.Textbox(label="Username")
                    login_pass = gr.Textbox(label="Password", type="password")
                    login_btn = gr.Button("Login")
                    login_out = gr.Textbox(label="Login Status Output")
                    
                    gr.Markdown("---")
                    gr.Markdown("#### Context Swapper")
                    role_dropdown = gr.Dropdown(["Buyer", "Seller", "Driver"], label="Switch Workspace Framework Focus")
                    role_btn = gr.Button("Switch Active Role Context")

        # TAB 2: PUBLIC MARKETPLACE & REVIEWS
        with gr.TabItem("Public Marketplace"):
            gr.Markdown("### Catalog Browsing Accessible by Guests")
            refresh_catalog = gr.Button("Sync and Refresh Marketplace Products")
            catalog_list = gr.Dropdown(label="Live Available Store Items", choices=get_catalog_choices())
            
            gr.Markdown("---")
            gr.Markdown("### Platform Evaluation Reviews")
            with gr.Row():
                with gr.Column():
                    rev_name = gr.Textbox(label="Reviewer Name or Handle")
                    rev_rating = gr.Slider(1, 5, step=1, label="Rating Value Meter")
                    rev_comment = gr.Textbox(label="Feedback Description")
                    rev_btn = gr.Button("Submit Review")
                with gr.Column():
                    review_board = gr.TextArea(label="Public Testimonials Feed", value=render_reviews(), interactive=False)

        # TAB 3: SELLER DASHBOARD
        with gr.TabItem("Seller Hub"):
            gr.Markdown("### Store Profile Management")
            s_name = gr.Textbox(label="Unique Store Entity Name")
            s_desc = gr.Textbox(label="Operational Business Description")
            store_btn = gr.Button("Initialize Store Front")
            store_out = gr.Textbox(label="Store Status Feedback Output")
            
            gr.Markdown("---")
            gr.Markdown("### Inventory Logistics Mapping")
            p_name = gr.Textbox(label="Product Name")
            p_desc = gr.Textbox(label="Item Description Context")
            p_price = gr.Number(label="Base Pricing Value Structure in Rp")
            p_stock = gr.Number(label="Starting Units Quantities Allocation")
            prod_btn = gr.Button("Publish Item to Store Pipeline")
            prod_out = gr.Textbox(label="Product Status Output")

        # TAB 4: BUYER WORKSPACE
        with gr.TabItem("Buyer Shopping Hub"):
            gr.Markdown("### Wallet Infrastructure Management")
            topup_amt = gr.Number(label="Topup Funding Quantity in Rp")
            topup_btn = gr.Button("Execute Balance Ingestion")
            wallet_out = gr.Textbox(label="Financial Feedback Output")
            
            gr.Markdown("---")
            gr.Markdown("### Shopping Cart Workspace")
            cart_qty = gr.Slider(1, 10, step=1, value=1, label="Target Multiplier Quantity")
            cart_btn = gr.Button("Lock Product Selection into Active Cart")
            cart_out = gr.Textbox(label="Cart Operations Status")
            
            gr.Markdown("---")
            gr.Markdown("### Consolidated Billing Processing Engine")
            ship_method = gr.Radio(["Regular", "Next Day", "Instant"], label="Shipping Infrastructure Priority Choice")
            deliv_addr = gr.Textbox(label="Full Destinational Delivery Address Coordinates")
            checkout_btn = gr.Button("Commit Assets and Confirm Checkout Order")
            checkout_out = gr.Textbox(label="Invoice Settlement Summary Log Sheet")

    # --- Wireframe Dynamic Binding Events Logic Loops ---
    reg_btn.click(backend_register, [reg_user, reg_email, reg_pass, reg_roles], reg_out)
    login_btn.click(backend_login, [login_user, login_pass], login_out).then(update_session_display, outputs=session_status)
    role_btn.click(change_role, role_dropdown, [login_out, session_status])
    
    refresh_catalog.click(lambda: gr.Dropdown(choices=get_catalog_choices()), outputs=catalog_list)
    rev_btn.click(add_app_review, [rev_name, rev_rating, rev_comment], rev_out).then(render_reviews, outputs=review_board)
    
    store_btn.click(create_seller_store, [s_name, s_desc], store_out)
    prod_btn.click(add_seller_product, [p_name, p_desc, p_price, p_stock], prod_out)
    
    topup_btn.click(wallet_topup, topup_amt, wallet_out)
    cart_btn.click(add_to_buyer_cart, [catalog_list, cart_qty], cart_out)
    checkout_btn.click(execute_checkout, [ship_method, deliv_addr], checkout_out)

seapedia_app.launch(inline=True, share=True, theme=gr.themes.Soft())

# Cell 4: Security Hotfix for Bcrypt 72-Byte Limit

def backend_register(username, email, password, roles):
    if not username or not email or not password or not roles:
        return "❌ Missing input fields."
    conn = get_db_conn()
    cursor = conn.cursor()
    try:
        user_id = str(uuid.uuid4())
        
        # HOTFIX: Truncate password to 72 characters safely before hashing
        safe_password = password[:72]
        h_pass = pwd_context.hash(safe_password)
        
        roles_str = ",".join(roles)
        cursor.execute("INSERT INTO users VALUES (?, ?, ?, ?, ?)", (user_id, username, email, h_pass, roles_str))
        if "Buyer" in roles:
            cursor.execute("INSERT INTO buyer_wallets VALUES (?, 0.0)", (user_id,))
        conn.commit()
        return f"✅ Registered successfully as {username}!"
    except sqlite3.IntegrityError:
        return "❌ Username or Email already exists."
    finally:
        conn.close()

def backend_login(username, password):
    global CURRENT_SESSION
    conn = get_db_conn()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    user = cursor.fetchone()
    conn.close()
    
    # HOTFIX: Truncate password to 72 characters safely before verifying
    safe_password = password[:72]
    
    if user and pwd_context.verify(safe_password, user["password_hash"]):
        roles_list = user["roles"].split(",")
        CURRENT_SESSION = {
            "user_id": user["id"],
            "username": user["username"],
            "roles": roles_list,
            "active_role": roles_list[0]
        }
        return f"✅ Welcome back {username}! Active role auto-selected: {CURRENT_SESSION['active_role']}"
    return "❌ Invalid credentials."

print("🔧 Bcrypt 72-byte memory constraint hotfix applied successfully!")
