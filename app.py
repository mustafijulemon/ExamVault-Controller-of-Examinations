import os
import io
from flask import Flask, render_template, request, jsonify, send_file
import crypto_engine as engine

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024  # 50 MB max file size


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/text/encrypt", methods=["POST"])
def api_encrypt_text():
    data = request.get_json()
    text = data.get("text", "")
    key = data.get("key", "")
    try:
        result = engine.encrypt_text(text, key)
        return jsonify({"success": True, "result": result})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 400


@app.route("/api/text/decrypt", methods=["POST"])
def api_decrypt_text():
    data = request.get_json()
    cipher = data.get("text", "")
    key = data.get("key", "")
    try:
        result = engine.decrypt_text(cipher, key)
        return jsonify({"success": True, "result": result})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 400


@app.route("/api/file/encrypt", methods=["POST"])
def api_encrypt_file():
    uploaded = request.files.get("file")
    key = request.form.get("key", "")
    disguise = request.form.get("disguise") == "true"

    if not uploaded or not key:
        return jsonify({"success": False, "error": "Question paper/file and secret key (k) are required."}), 400

    try:
        raw_data = uploaded.read()
        _, ext = os.path.splitext(uploaded.filename)
        encrypted_packet = engine.encrypt_bytes(raw_data, key, ext, disguise_as_png=disguise)

        out_ext = ".png" if disguise else ".exam"
        out_name = f"SEALED_{uploaded.filename}{out_ext}"

        return send_file(
            io.BytesIO(encrypted_packet),
            as_attachment=True,
            download_name=out_name,
            mimetype="application/octet-stream",
        )
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 400


@app.route("/api/file/decrypt", methods=["POST"])
def api_decrypt_file():
    uploaded = request.files.get("file")
    key = request.form.get("key", "")

    if not uploaded or not key:
        return jsonify({"success": False, "error": "Sealed file and secret key (k) are required."}), 400

    try:
        packet = uploaded.read()
        raw_data, original_ext = engine.decrypt_bytes(packet, key)

        base = uploaded.filename
        if base.startswith("SEALED_"):
            base = base[len("SEALED_"):]
        for suffix in [".exam", ".png"]:
            if base.endswith(suffix):
                base = base[: -len(suffix)]
        if not base.endswith(original_ext):
            base += original_ext

        return send_file(
            io.BytesIO(raw_data),
            as_attachment=True,
            download_name=f"VERIFIED_{base}",
            mimetype="application/octet-stream",
        )
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 400


@app.route("/api/hash", methods=["POST"])
def api_hash():
    algo = request.form.get("algorithm", "SHA-512")
    uploaded = request.files.get("file")
    text = request.form.get("text", "")

    try:
        if uploaded and uploaded.filename:
            digest = engine.generate_bytes_hash(uploaded.read(), algo)
        elif text:
            digest = engine.generate_text_hash(text, algo)
        else:
            return jsonify({"success": False, "error": "Enter text or upload a file to compute hash."}), 400

        return jsonify({"success": True, "hash": digest, "algorithm": algo})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 400


@app.route("/api/rsa-math", methods=["POST"])
def api_rsa_math():
    data = request.get_json()
    sample = data.get("sample", "CSE413")
    try:
        result = engine.rsa_syllabus_math_demo(sample)
        return jsonify({"success": True, "math": result})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 400


if __name__ == "__main__":
    app.run(debug=True, port=5000)