from __future__ import annotations

import csv
import io
import json
import logging
import os
import shutil
import uuid
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from threading import Event, Lock, Thread
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
from zipfile import ZIP_DEFLATED, ZipFile

from flask import Flask, abort, jsonify, render_template, request, send_file, send_from_directory, url_for

from auth_manager import AuthenticationManager
from report_generator import ReportGenerator
from vulnerability_scanner import Vulnerability, VulnerabilityScanner
from web_crawler import WebCrawler


app = Flask(__name__, template_folder="templates", static_folder="static")

# App-level logger for request/scan diagnostics.
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parent
REPORTS_DIR = BASE_DIR / "reports"
SCAN_REPORTS_DIR = REPORTS_DIR / "scans"
SCAN_REPORTS_DIR.mkdir(parents=True, exist_ok=True)

SCAN_JOBS: Dict[str, Dict[str, Any]] = {}
SCAN_JOBS_LOCK = Lock()


class ScanCancelledError(RuntimeError):
    """Raised when a running scan receives a stop request."""


def _assert_not_cancelled(stop_event: Optional[Event]) -> None:
    if stop_event and stop_event.is_set():
        raise ScanCancelledError("Scan stopped by user request.")


def _job_view(job_id: str, include_result: bool = True) -> Optional[Dict[str, Any]]:
    with SCAN_JOBS_LOCK:
        job = SCAN_JOBS.get(job_id)
        if not job:
            return None

        view = {
            "job_id": job_id,
            "status": job.get("status"),
            "created_at": job.get("created_at"),
            "started_at": job.get("started_at"),
            "finished_at": job.get("finished_at"),
            "stop_requested": bool(job.get("stop_requested", False)),
            "error": job.get("error"),
        }
        if include_result and job.get("result") is not None:
            view["result"] = job.get("result")
        return view


def _get_running_job_id() -> Optional[str]:
    with SCAN_JOBS_LOCK:
        for job_id, job in SCAN_JOBS.items():
            if job.get("status") in {"queued", "running"}:
                return job_id
    return None


def _start_scan_job(payload: Dict[str, Any]) -> str:
    target_url = (payload.get("target") or "").strip()
    if not _is_valid_target(target_url):
        raise ValueError("Target URL must start with http:// or https://")

    running_job_id = _get_running_job_id()
    if running_job_id:
        raise ValueError(f"Another scan is already in progress: {running_job_id}")

    job_id = f"job_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
    stop_event = Event()

    with SCAN_JOBS_LOCK:
        SCAN_JOBS[job_id] = {
            "status": "queued",
            "created_at": datetime.now().isoformat(),
            "started_at": None,
            "finished_at": None,
            "stop_requested": False,
            "result": None,
            "error": None,
            "stop_event": stop_event,
        }

    def runner() -> None:
        with SCAN_JOBS_LOCK:
            job = SCAN_JOBS.get(job_id)
            if not job:
                return
            job["status"] = "running"
            job["started_at"] = datetime.now().isoformat()

        try:
            result = _run_scan(payload, stop_event=stop_event)
            with SCAN_JOBS_LOCK:
                job = SCAN_JOBS.get(job_id)
                if job:
                    job["status"] = "completed"
                    job["result"] = result
                    job["finished_at"] = datetime.now().isoformat()
        except ScanCancelledError as exc:
            with SCAN_JOBS_LOCK:
                job = SCAN_JOBS.get(job_id)
                if job:
                    job["status"] = "cancelled"
                    job["error"] = str(exc)
                    job["finished_at"] = datetime.now().isoformat()
        except ValueError as exc:
            with SCAN_JOBS_LOCK:
                job = SCAN_JOBS.get(job_id)
                if job:
                    job["status"] = "failed"
                    job["error"] = str(exc)
                    job["finished_at"] = datetime.now().isoformat()
        except Exception:
            logger.exception("Scan failed")
            with SCAN_JOBS_LOCK:
                job = SCAN_JOBS.get(job_id)
                if job:
                    job["status"] = "failed"
                    job["error"] = "Scan failed due to an internal error."
                    job["finished_at"] = datetime.now().isoformat()

    Thread(target=runner, daemon=True).start()
    return job_id


def _request_stop_scan_job(job_id: str) -> bool:
    with SCAN_JOBS_LOCK:
        job = SCAN_JOBS.get(job_id)
        if not job:
            return False
        if job.get("status") not in {"queued", "running"}:
            return False
        job["stop_requested"] = True
        stop_event = job.get("stop_event")
        if isinstance(stop_event, Event):
            stop_event.set()
    return True


def _is_valid_target(target: str) -> bool:
    return isinstance(target, str) and target.startswith(("http://", "https://"))


def _build_auth_config(payload: Dict[str, Any]) -> Optional[Dict[str, str]]:
    auth_type = (payload.get("auth_type") or "none").strip().lower()
    if auth_type == "none":
        return None

    if auth_type == "form":
        return {
            "type": "form",
            "username": (payload.get("username") or "").strip(),
            "password": payload.get("password") or "",
        }

    if auth_type == "basic":
        return {
            "type": "basic",
            "username": (payload.get("username") or "").strip(),
            "password": payload.get("password") or "",
        }

    if auth_type == "bearer":
        return {
            "type": "bearer",
            "token": (payload.get("token") or "").strip(),
        }

    return None


def _perform_authentication(
    auth_manager: AuthenticationManager,
    crawler: WebCrawler,
    auth_config: Optional[Dict[str, str]],
) -> bool:
    if not auth_config:
        return False

    auth_type = auth_config.get("type", "").lower()

    if auth_type == "form":
        login_forms = auth_manager.find_login_forms(crawler.base_url)
        if not login_forms:
            return False
        return auth_manager.authenticate_form_based(
            login_forms[0],
            auth_config.get("username", ""),
            auth_config.get("password", ""),
        )

    if auth_type == "basic":
        return auth_manager.authenticate_basic_auth(
            crawler.base_url,
            auth_config.get("username", ""),
            auth_config.get("password", ""),
        )

    if auth_type == "bearer":
        return auth_manager.authenticate_bearer_token(auth_config.get("token", ""))

    return False


def _apply_scan_filters(vulnerabilities: List[Vulnerability], exclude_low: bool) -> List[Vulnerability]:
    if not exclude_low:
        return vulnerabilities

    filtered: List[Vulnerability] = []
    for vuln in vulnerabilities:
        severity = vuln.severity.value.lower()
        if severity not in {"low", "informational"}:
            filtered.append(vuln)
    return filtered


def _serialize_vulnerabilities(vulnerabilities: List[Vulnerability]) -> List[Dict[str, Any]]:
    serialized: List[Dict[str, Any]] = []
    for vuln in vulnerabilities:
        vuln_dict = asdict(vuln)
        vuln_dict["type"] = vuln.type.value
        vuln_dict["severity"] = vuln.severity.value
        if not vuln_dict.get("evidence"):
            vuln_dict["evidence"] = "Evidence not captured by this check."
        serialized.append(vuln_dict)
    return serialized


def _build_statistics(
    vulnerabilities: List[Vulnerability],
    crawl_results: Dict[str, Any],
    summary: Dict[str, Any],
    executive: Dict[str, Any],
    scan_duration_seconds: float,
) -> Dict[str, Any]:
    severity_breakdown = summary.get("by_severity", {})
    top_types = sorted(
        summary.get("by_type", {}).items(),
        key=lambda item: item[1],
        reverse=True,
    )[:5]

    return {
        "scan_duration_seconds": round(scan_duration_seconds, 1),
        "pages_scanned": crawl_results.get("total_pages", 0),
        "forms_analyzed": len(crawl_results.get("forms", [])),
        "endpoints_discovered": len(crawl_results.get("endpoints", [])),
        "findings_total": len(vulnerabilities),
        "risk_score": executive.get("risk_score", 0),
        "risk_percentage": round(executive.get("risk_percentage", 0.0), 1),
        "security_posture": executive.get("security_posture", "N/A"),
        "severity_breakdown": severity_breakdown,
        "top_types": [{"type": vuln_type, "count": count} for vuln_type, count in top_types],
    }


def _persist_scan_bundle(
    scan_id: str,
    vulnerabilities: List[Vulnerability],
    scan_info: Dict[str, Any],
    summary: Dict[str, Any],
    executive: Dict[str, Any],
) -> Dict[str, Any]:
    scan_dir = SCAN_REPORTS_DIR / scan_id
    scan_dir.mkdir(parents=True, exist_ok=True)

    report_generator = ReportGenerator(output_dir=str(scan_dir))
    chart_filename = "chart.png"

    report_scan_info = dict(scan_info)
    report_scan_info["duration"] = scan_info.get("duration", "N/A")
    report_scan_info["vulnerabilities_found"] = len(vulnerabilities)
    report_scan_info["security_posture"] = executive.get("security_posture", "N/A")
    report_scan_info["risk_score"] = executive.get("risk_score", 0)
    report_scan_info["risk_percentage"] = executive.get("risk_percentage", 0.0)

    chart_path = report_generator.create_vulnerability_chart(vulnerabilities, chart_filename)

    html_path = report_generator.generate_html_report(
        vulnerabilities,
        report_scan_info,
        filename="report.html",
        chart_filename=chart_filename,
    )
    json_path = report_generator.generate_json_report(vulnerabilities, report_scan_info, filename="report.json")
    pdf_path = report_generator.generate_pdf_report(
        vulnerabilities,
        report_scan_info,
        filename="report.pdf",
        chart_filename=chart_filename,
    )
    console_report = report_generator.generate_console_report(vulnerabilities, report_scan_info)
    console_path = scan_dir / "report.txt"
    console_path.write_text(console_report, encoding="utf-8")

    chart_path = Path(chart_path) if chart_path else None

    csv_path = scan_dir / "findings.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as csv_file:
        writer = csv.DictWriter(
            csv_file,
            fieldnames=["type", "severity", "url", "parameter", "payload", "evidence", "remediation", "cwe_id"],
        )
        writer.writeheader()
        for vuln in vulnerabilities:
            writer.writerow(
                {
                    "type": vuln.type.value,
                    "severity": vuln.severity.value,
                    "url": vuln.url,
                    "parameter": vuln.parameter,
                    "payload": vuln.payload,
                    "evidence": vuln.evidence,
                    "remediation": vuln.remediation,
                    "cwe_id": vuln.cwe_id or "",
                }
            )

    manifest = {
        "scan_id": scan_id,
        "created_at": datetime.now().isoformat(),
        "scan_info": scan_info,
        "summary": summary,
        "executive_summary": executive,
        "files": {
            "html": "report.html",
            "json": "report.json",
            "pdf": "report.pdf",
            "csv": "findings.csv",
            "text": "report.txt",
            "chart": chart_filename if chart_path else None,
            "manifest": "manifest.json",
        },
    }

    manifest_path = scan_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    return {
        "scan_id": scan_id,
        "directory": str(scan_dir),
        "files": {
            "html": str(html_path),
            "json": str(json_path),
            "pdf": str(pdf_path),
            "csv": str(csv_path),
            "text": str(console_path),
            "chart": str(chart_path) if chart_path else None,
            "manifest": str(manifest_path),
        },
    }


def _read_manifest(scan_dir: Path) -> Optional[Dict[str, Any]]:
    manifest_path = scan_dir / "manifest.json"
    if not manifest_path.exists():
        return None

    try:
        return json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception:
        logger.warning("Could not read manifest: %s", manifest_path)
        return None


def _list_recent_reports(limit: int = 6) -> List[Dict[str, Any]]:
    reports: List[Dict[str, Any]] = []
    if not SCAN_REPORTS_DIR.exists():
        return reports

    for scan_dir in sorted(SCAN_REPORTS_DIR.iterdir(), key=lambda item: item.stat().st_mtime, reverse=True):
        if not scan_dir.is_dir():
            continue

        manifest = _read_manifest(scan_dir)
        if not manifest:
            continue

        reports.append({
            "scan_id": manifest.get("scan_id", scan_dir.name),
            "created_at": manifest.get("created_at"),
            "target_url": manifest.get("scan_info", {}).get("target_url", "N/A"),
            "security_posture": manifest.get("executive_summary", {}).get("security_posture", "N/A"),
            "findings": manifest.get("summary", {}).get("total", 0),
            "files": {
                key: url_for("download_report", scan_id=scan_dir.name, filename=value)
                for key, value in manifest.get("files", {}).items()
                if value
            },
            "bundle": url_for("download_report_bundle", scan_id=scan_dir.name),
            "delete": url_for("delete_report", scan_id=scan_dir.name),
        })

        if len(reports) >= limit:
            break

    return reports


def _run_scan(payload: Dict[str, Any], stop_event: Optional[Event] = None) -> Dict[str, Any]:
    scan_started = datetime.now()
    _assert_not_cancelled(stop_event)
    target_url = (payload.get("target") or "").strip()
    if not _is_valid_target(target_url):
        raise ValueError("Target URL must start with http:// or https://")

    max_depth = int(payload.get("max_depth", 2))
    delay = float(payload.get("delay", 0.5))
    exclude_low = bool(payload.get("exclude_low", False))
    fast_scan = bool(payload.get("fast_scan", False))

    crawler = WebCrawler(base_url=target_url, max_depth=max_depth, delay=delay)
    scanner = VulnerabilityScanner()
    auth_manager = AuthenticationManager(scanner.session)
    report_generator = ReportGenerator(output_dir="reports")

    if fast_scan:
        scanner.sql_payloads = scanner.sql_payloads[:3]
        scanner.xss_payloads = scanner.xss_payloads[:3]

    _assert_not_cancelled(stop_event)
    auth_config = _build_auth_config(payload)
    authenticated = _perform_authentication(auth_manager, crawler, auth_config)

    _assert_not_cancelled(stop_event)
    crawl_results = crawler.crawl(
        authenticated=authenticated,
        auth_cookies=auth_manager.auth_cookies if authenticated else None,
    )

    vulnerabilities: List[Vulnerability] = []
    discovered_parameters = crawl_results.get("parameters", {})

    for endpoint in crawl_results.get("endpoints", []):
        _assert_not_cancelled(stop_event)
        parsed = urlparse(endpoint)
        normalized_endpoint = parsed._replace(query="", fragment="").geturl()
        endpoint_params = discovered_parameters.get(endpoint, []) or discovered_parameters.get(normalized_endpoint, [])
        if endpoint_params:
            params_dict = {name: "test_value" for name in endpoint_params}
            endpoint_vulns = scanner.scan_endpoint(endpoint, params_dict)
        else:
            endpoint_vulns = scanner.scan_endpoint(endpoint)
        vulnerabilities.extend(endpoint_vulns)

    _assert_not_cancelled(stop_event)
    form_vulns = scanner.scan_forms(crawl_results.get("forms", []))
    vulnerabilities.extend(form_vulns)
    vulnerabilities = scanner.deduplicate_vulnerabilities(vulnerabilities)

    vulnerabilities = _apply_scan_filters(vulnerabilities, exclude_low=exclude_low)

    scanner.vulnerabilities = vulnerabilities
    summary = scanner.get_vulnerability_summary()
    executive = report_generator.generate_executive_summary(
        vulnerabilities,
        {
            "target_url": target_url,
            "scan_type": "Authenticated" if authenticated else "Unauthenticated",
            "pages_scanned": crawl_results.get("total_pages", 0),
            "forms_analyzed": len(crawl_results.get("forms", [])),
            "endpoints_discovered": len(crawl_results.get("endpoints", [])),
            "fast_scan": fast_scan,
            "exclude_low": exclude_low,
        },
    )

    scan_duration_seconds = (datetime.now() - scan_started).total_seconds()
    statistics = _build_statistics(
        vulnerabilities,
        crawl_results,
        summary,
        executive,
        scan_duration_seconds,
    )

    scan_id = f"{scan_started.strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:8]}"
    stored_reports = _persist_scan_bundle(
        scan_id,
        vulnerabilities,
        {
            "target_url": target_url,
            "authenticated": authenticated,
            "pages_scanned": crawl_results.get("total_pages", 0),
            "forms_found": len(crawl_results.get("forms", [])),
            "endpoints_found": len(crawl_results.get("endpoints", [])),
            "max_depth": max_depth,
            "delay": delay,
            "fast_scan": fast_scan,
            "exclude_low": exclude_low,
            "scan_type": "Authenticated" if authenticated else "Unauthenticated",
            "duration": f"{scan_duration_seconds:.1f} seconds",
        },
        summary,
        executive,
    )

    report_base = f"/api/reports/{scan_id}"
    chart_download_url = None
    chart_preview_url = None
    if stored_reports.get("files", {}).get("chart"):
        chart_download_url = f"{report_base}/chart.png"
        chart_preview_url = f"{report_base}/preview/chart.png"

    exports = {
        "html": f"{report_base}/report.html",
        "json": f"{report_base}/report.json",
        "pdf": f"{report_base}/report.pdf",
        "csv": f"{report_base}/findings.csv",
        "text": f"{report_base}/report.txt",
        "manifest": f"{report_base}/manifest.json",
    }

    if chart_preview_url and chart_download_url:
        exports["chart"] = chart_preview_url
        exports["chart_download"] = chart_download_url

    exports["bundle"] = f"{report_base}/bundle"

    return {
        "scan_id": scan_id,
        "scan_info": {
            "target_url": target_url,
            "authenticated": authenticated,
            "pages_scanned": crawl_results.get("total_pages", 0),
            "forms_found": len(crawl_results.get("forms", [])),
            "endpoints_found": len(crawl_results.get("endpoints", [])),
            "max_depth": max_depth,
            "delay": delay,
            "fast_scan": fast_scan,
            "exclude_low": exclude_low,
            "duration": f"{scan_duration_seconds:.1f} seconds",
        },
        "summary": summary,
        "executive_summary": executive,
        "statistics": statistics,
        "vulnerabilities": _serialize_vulnerabilities(vulnerabilities),
        "exports": exports,
        "stored_reports": stored_reports,
    }


@app.get("/")
def index() -> str:
    return render_template("index.html")


@app.post("/api/scan")
def scan_api():
    payload = request.get_json(silent=True) or {}

    try:
        result = _run_scan(payload)
        return jsonify({"ok": True, "result": result})
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    except Exception:
        logger.exception("Scan failed")
        return jsonify({"ok": False, "error": "Scan failed due to an internal error."}), 500


@app.post("/api/scan/start")
def scan_start_api():
    payload = request.get_json(silent=True) or {}
    try:
        job_id = _start_scan_job(payload)
        return jsonify({"ok": True, "job_id": job_id, "status": "queued"})
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 409


@app.get("/api/scan/status/<job_id>")
def scan_status_api(job_id: str):
    job = _job_view(job_id)
    if not job:
        return jsonify({"ok": False, "error": "Scan job not found."}), 404
    return jsonify({"ok": True, "job": job})


@app.post("/api/scan/stop/<job_id>")
def scan_stop_api(job_id: str):
    if not _request_stop_scan_job(job_id):
        return jsonify({"ok": False, "error": "Scan cannot be stopped (not found or already finished)."}), 400
    return jsonify({"ok": True, "message": "Stop requested."})


@app.get("/api/reports/recent")
def recent_reports():
    try:
        limit = int(request.args.get("limit", 6))
    except ValueError:
        limit = 6

    return jsonify({"ok": True, "reports": _list_recent_reports(limit=limit)})


@app.delete("/api/reports/<scan_id>")
def delete_report(scan_id: str):
    scan_dir = SCAN_REPORTS_DIR / scan_id
    if not scan_dir.exists() or not scan_dir.is_dir():
        return jsonify({"ok": False, "error": "Report not found."}), 404

    shutil.rmtree(scan_dir)
    return jsonify({"ok": True})


@app.delete("/api/reports")
def delete_all_reports():
    deleted = 0
    if SCAN_REPORTS_DIR.exists():
        for scan_dir in SCAN_REPORTS_DIR.iterdir():
            if scan_dir.is_dir():
                shutil.rmtree(scan_dir)
                deleted += 1
    return jsonify({"ok": True, "deleted": deleted})


@app.get("/api/reports/<scan_id>/bundle")
def download_report_bundle(scan_id: str):
    scan_dir = SCAN_REPORTS_DIR / scan_id
    if not scan_dir.exists() or not scan_dir.is_dir():
        abort(404)

    archive = io.BytesIO()
    with ZipFile(archive, mode="w", compression=ZIP_DEFLATED) as zip_file:
        for file_path in scan_dir.rglob("*"):
            if file_path.is_file():
                arcname = f"{scan_id}/{file_path.relative_to(scan_dir).as_posix()}"
                zip_file.write(file_path, arcname=arcname)

    archive.seek(0)
    return send_file(
        archive,
        mimetype="application/zip",
        as_attachment=True,
        download_name=f"{scan_id}.zip",
    )


@app.get("/api/reports/<scan_id>/<path:filename>")
def download_report(scan_id: str, filename: str):
    scan_dir = SCAN_REPORTS_DIR / scan_id
    if not scan_dir.exists() or not scan_dir.is_dir():
        abort(404)

    file_path = scan_dir / filename
    if not file_path.exists() or not file_path.is_file():
        abort(404)

    return send_from_directory(scan_dir, filename, as_attachment=True)


@app.get("/api/reports/<scan_id>/preview/<path:filename>")
def preview_report(scan_id: str, filename: str):
    scan_dir = SCAN_REPORTS_DIR / scan_id
    if not scan_dir.exists() or not scan_dir.is_dir():
        abort(404)

    file_path = scan_dir / filename
    if not file_path.exists() or not file_path.is_file():
        abort(404)

    return send_from_directory(scan_dir, filename, as_attachment=False)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
