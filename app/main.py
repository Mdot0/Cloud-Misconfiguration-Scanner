from flask import Flask, jsonify
from scanner import run_scan, setup_test_resources

app = Flask(__name__)

@app.route("/scan")
def scan():
    try:
        setup_test_resources()
        report = run_scan()
        return jsonify(report.model_dump())
    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    app.run(debug=True)