from flask import Flask, request, jsonify, g
from .models import db, GiftCard, Wallet

app = Flask(__name__)


@app.route("/api/giftcards/redeem", methods=["POST"])
def redeem():
    code = request.json["code"]
    card = GiftCard.query.filter_by(code=code).first()
    if card is None or card.redeemed:
        return jsonify(error="invalid or used card"), 400

    wallet = Wallet.query.filter_by(user_id=g.user_id).first()
    wallet.balance += card.amount
    card.redeemed = True
    card.redeemed_by = g.user_id
    db.session.commit()
    return jsonify(balance=wallet.balance)
