"""Flask web app for encrypting and decrypting files."""
import io
import os

from flask import Flask, render_template_string, request, send_file

from cryptovault import DecryptionError, decrypt_bytes, encrypt_bytes

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = int(os.environ.get("MAX_UPLOAD_MB", 16)) * 1024 * 1024

PAGE = """
<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>CryptoVault</title>
<style>
body{font-family:system-ui;background:#0d1117;color:#e6edf3;max-width:480px;margin:2rem auto;padding:0 1rem}
form{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:1rem;margin:1rem 0}
input,button{width:100%;padding:.6rem;margin:.4rem 0;border-radius:6px;border:1px solid #30363d;background:#0d1117;color:inherit;box-sizing:border-box}
button{background:#238636;border:0;font-weight:600;cursor:pointer}.err{color:#f85149}
</style></head><body>
<h1>🔐 CryptoVault</h1><p>AES-256-GCM file encryption. Files are processed in memory and never stored.</p>
{% if error %}<p class="err">{{ error }}</p>{% endif %}
<form method="post" action="/encrypt" enctype="multipart/form-data"><h3>Encrypt</h3>
<input type="file" name="file" required><input type="password" name="password" placeholder="Password" required>
<button>Encrypt &amp; download</button></form>
<form method="post" action="/decrypt" enctype="multipart/form-data"><h3>Decrypt</h3>
<input type="file" name="file" required><input type="password" name="password" placeholder="Password" required>
<button>Decrypt &amp; download</button></form></body></html>
"""


def _inputs():
    f = request.files.get("file")
    pw = request.form.get("password", "")
    if not f or not f.filename or not pw:
        return None, None, "Please choose a file and enter a password."
    return f, pw, None


@app.get("/")
def index():
    return render_template_string(PAGE)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/encrypt")
def encrypt():
    f, pw, err = _inputs()
    if err:
        return render_template_string(PAGE, error=err), 400
    out = encrypt_bytes(f.read(), pw)
    name = os.path.basename(f.filename) + ".enc"
    return send_file(io.BytesIO(out), as_attachment=True, download_name=name)


@app.post("/decrypt")
def decrypt():
    f, pw, err = _inputs()
    if err:
        return render_template_string(PAGE, error=err), 400
    try:
        out = decrypt_bytes(f.read(), pw)
    except DecryptionError as e:
        return render_template_string(PAGE, error=str(e)), 400
    name = os.path.basename(f.filename)
    name = name[:-4] if name.endswith(".enc") else name + ".dec"
    return send_file(io.BytesIO(out), as_attachment=True, download_name=name)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
