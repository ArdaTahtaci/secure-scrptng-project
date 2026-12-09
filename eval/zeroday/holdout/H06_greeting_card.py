from flask import Flask, request, render_template_string

app = Flask(__name__)

CARD = """
<div class="card">
  <h1>Happy birthday, {name}!</h1>
  <p>From all of us at {{{{ company }}}}</p>
</div>
"""


@app.route("/cards/preview")
def preview_card():
    name = request.args.get("name", "friend")
    return render_template_string(CARD.format(name=name), company="Acme Gifts")
