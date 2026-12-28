import threading
import time
from flask import Flask, render_template, jsonify, request
import alert
import config
import main

app = Flask(__name__, template_folder="templates")


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/data")
def api_data():
    """Returns real-time metrics, packet feed, and security alert logs."""
    return jsonify(alert.get_dashboard_data())


@app.route("/api/test_alert", methods=["POST"])
def api_test_alert():
    """Simulates a test alert for UI verification."""
    data = request.json or {}
    rule = data.get("rule", "Manual Test Trigger")
    src = data.get("src_ip", "192.168.1.100")
    severity = data.get("severity", "WARNING")
    details = data.get("details", "Triggered via Web UI test button")

    alert.trigger_alert(
        rule_name=rule,
        src_ip=src,
        severity=severity,
        details=details
    )
    return jsonify({"status": "success", "message": "Test alert generated"})


def run_dashboard():
    """
    Launches the packet sniffer in a background thread and runs Flask web app.
    """
    # Start packet sniffer in background
    sniffer_thread = threading.Thread(target=main.start_sniffer, daemon=True)
    sniffer_thread.start()

    print(f"\n=======================================================")
    print(f" [+] IDS Web Dashboard Live at: http://127.0.0.1:{config.WEB_PORT}")
    print(f"=======================================================\n")

    app.run(host=config.WEB_HOST, port=config.WEB_PORT, debug=False, use_reloader=False)


if __name__ == "__main__":
    run_dashboard()
