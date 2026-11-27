"""Corner Shop API, fixed (demo fixture, never run or imported)."""
import ast
import json
import sqlite3
import subprocess

from flask import Flask, jsonify, request

app = Flask(__name__)

SUPPLIERS = {"main": "supplier.example", "backup": "backup-supplier.example"}


def db():
    return sqlite3.connect("shop.db")


@app.get("/search")
def search():
    q = request.args.get("q", "")
    cur = db().cursor()
    cur.execute("SELECT id, name, price FROM products WHERE name LIKE ?", ("%" + q + "%",))
    return jsonify(cur.fetchall())


@app.get("/price")
def price():
    # Only numbers are accepted; no expressions are evaluated.
    quantity = int(request.args["quantity"])
    unit = ast.literal_eval(request.args["unit_price"])
    return jsonify(total=round(quantity * float(unit), 2))


@app.get("/ping-supplier")
def ping_supplier():
    host = SUPPLIERS.get(request.args.get("supplier", "main"), "supplier.example")
    subprocess.run(["ping", "-c", "1", host], check=False)
    return jsonify(ok=True)


@app.get("/cart")
def cart():
    items = json.loads(request.cookies.get("cart", "[]"))
    return jsonify(items=items)
