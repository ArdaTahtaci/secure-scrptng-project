import base64
import pickle
from flask import Flask, request, make_response, render_template

app = Flask(__name__)


@app.route("/cart")
def view_cart():
    saved = request.cookies.get("cart_state")
    cart = {"items": [], "coupon": None}
    if saved:
        try:
            cart = pickle.loads(base64.urlsafe_b64decode(saved))
        except Exception:
            pass
    return render_template("cart.html", cart=cart)


@app.route("/cart/save", methods=["POST"])
def save_cart():
    cart = {"items": request.json.get("items", []), "coupon": request.json.get("coupon")}
    resp = make_response({"ok": True})
    resp.set_cookie("cart_state", base64.urlsafe_b64encode(pickle.dumps(cart)).decode())
    return resp
