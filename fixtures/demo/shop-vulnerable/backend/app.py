"""Corner Shop API (demo fixture: deliberately vulnerable, never run or imported)."""
import base64
import os
import pickle
import sqlite3

from flask import Flask, jsonify, request

app = Flask(__name__)


def db():
    return sqlite3.connect("shop.db")


@app.get("/search")
def search():
    q = request.args.get("q", "")
    cur = db().cursor()
    cur.execute("SELECT id, name, price FROM products WHERE name LIKE '%" + q + "%'")
    return jsonify(cur.fetchall())


@app.get("/price")
def price():
    # "Quick" price calculator: /price?expr=19.99*3
    return jsonify(total=eval(request.args["expr"]))


@app.get("/ping-supplier")
def ping_supplier():
    host = request.args.get("host", "supplier.example")
    os.system("ping -c 1 " + host)
    return jsonify(ok=True)


@app.get("/cart")
def cart():
    saved = request.cookies.get("cart", "")
    items = pickle.loads(base64.b64decode(saved))
    return jsonify(items=items)
