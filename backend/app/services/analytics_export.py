"""Create dependency-free XLSX exports for the Module 6 threat report."""
from __future__ import annotations

import re
import zipfile
from datetime import date, datetime
from io import BytesIO
from xml.etree import ElementTree as ET

MAIN_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG_REL_NS = "http://schemas.openxmlformats.org/package/2006/relationships"
CONTENT_NS = "http://schemas.openxmlformats.org/package/2006/content-types"
ET.register_namespace("", MAIN_NS)
ET.register_namespace("r", REL_NS)


def _column_name(index: int) -> str:
    result = ""
    while index:
        index, remainder = divmod(index - 1, 26)
        result = chr(65 + remainder) + result
    return result


def _safe_text(value) -> str:
    if value is None:
        return ""
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    text = str(value)
    return re.sub(r"[\x00-\x08\x0B\x0C\x0E-\x1F]", "", text)


def _worksheet_xml(rows: list[list]) -> bytes:
    worksheet = ET.Element(f"{{{MAIN_NS}}}worksheet")
    sheet_data = ET.SubElement(worksheet, f"{{{MAIN_NS}}}sheetData")
    for row_number, values in enumerate(rows, start=1):
        row_node = ET.SubElement(sheet_data, f"{{{MAIN_NS}}}row", {"r": str(row_number)})
        for col_number, value in enumerate(values, start=1):
            if isinstance(value, bool):
                cell = ET.SubElement(row_node, f"{{{MAIN_NS}}}c", {"r": f"{_column_name(col_number)}{row_number}", "t": "b"})
                ET.SubElement(cell, f"{{{MAIN_NS}}}v").text = "1" if value else "0"
            elif isinstance(value, (int, float)):
                cell = ET.SubElement(row_node, f"{{{MAIN_NS}}}c", {"r": f"{_column_name(col_number)}{row_number}"})
                ET.SubElement(cell, f"{{{MAIN_NS}}}v").text = str(value)
            else:
                cell = ET.SubElement(row_node, f"{{{MAIN_NS}}}c", {"r": f"{_column_name(col_number)}{row_number}", "t": "inlineStr"})
                inline = ET.SubElement(cell, f"{{{MAIN_NS}}}is")
                text_node = ET.SubElement(inline, f"{{{MAIN_NS}}}t", {"{http://www.w3.org/XML/1998/namespace}space": "preserve"})
                text_node.text = _safe_text(value)
    return ET.tostring(worksheet, encoding="utf-8", xml_declaration=True)


def build_threat_report_xlsx(snapshot: dict) -> bytes:
    prediction = snapshot["prediction"]
    metrics = snapshot["metrics"]
    overview = [
        ["NetShield AI · Threat Intelligence Report"],
        ["Generated at", snapshot["generated_at"].isoformat()],
        ["Analysis window (minutes)", snapshot["window_minutes"]],
        ["Traffic assessment", snapshot["traffic_analysis"]["status"]],
        ["Traffic packets", snapshot["traffic"]["packet_count"]],
        ["Intrusion model status", prediction["status"]],
        ["Model holdout accuracy (0–100)", metrics["model_accuracy"]["score"] if metrics["model_accuracy"]["score"] is not None else "Not measured"],
        ["Forecasting score estimate (Module 4 holdout proxy)", metrics["forecast_accuracy"]["score"] if metrics["forecast_accuracy"]["score"] is not None else "Train Module 4 model"],
        ["Forecasting score note", metrics["forecast_accuracy"]["source"]],
        ["Forecast evidence coverage (0–100)", metrics["forecast_evidence"]["score"]],
        ["Suspicious activity level (0–100)", metrics["suspicious_activity"]["score"]],
        ["Recurring time windows (90 days)", snapshot["attack_trends"]["recurring_pattern_count"]],
        ["Report scope", "Existing traffic, prediction, anomaly, and alert data; a high risk score is not proof of compromise."],
    ]
    prediction_rows = [["Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol", "Risk Score", "Attack Probability (%)", "Repeat Probability (%)", "Packets", "Bytes", "Last Seen"]]
    for item in prediction.get("predictions", []):
        prediction_rows.append([item.get("source_ip"), item.get("source_port"), item.get("destination_ip"), item.get("destination_port"), item.get("protocol"), item.get("risk_score"), item.get("attack_probability"), item.get("repeat_probability"), item.get("packet_count"), item.get("total_bytes"), item.get("last_seen")])
    alert_rows = [["Incident ID", "Title", "Priority", "Risk Score", "Status", "Source IP", "Destination IP", "Protocol", "Reason", "First Seen", "Last Seen"]]
    for item in snapshot.get("alerts", []):
        alert_rows.append([item.get("id"), item.get("title"), item.get("priority"), item.get("risk_score"), item.get("status"), item.get("source_ip"), item.get("destination_ip"), item.get("protocol"), item.get("reason"), item.get("first_seen"), item.get("last_seen")])
    trend_rows = [["Weekday", "Hour Window", "Active Dates", "Alert Count", "High Priority Count", "Analyst Reports", "Recurring"]]
    for item in snapshot["attack_trends"]["patterns"]:
        trend_rows.append([item["day"], item["window"], item["active_days"], item["alert_count"], item["high_priority_count"], item["analyst_report_count"], item["recurring"]])
    anomaly_rows = [["Finding Type", "Classification", "Title", "Risk Score", "Source IP", "Description", "Detected At"]]
    for item in snapshot["anomaly"].get("classifications", []):
        anomaly_rows.append([item.get("finding_type"), item.get("classification"), item.get("title"), item.get("risk_score"), item.get("source_ip"), item.get("description"), item.get("detected_at")])

    sheets = [("Overview", overview), ("Predicted Threats", prediction_rows), ("Alert Incidents", alert_rows), ("Attack Trends", trend_rows), ("Anomaly Findings", anomaly_rows)]
    workbook = ET.Element(f"{{{MAIN_NS}}}workbook")
    sheets_node = ET.SubElement(workbook, f"{{{MAIN_NS}}}sheets")
    for index, (name, _rows) in enumerate(sheets, start=1):
        ET.SubElement(sheets_node, f"{{{MAIN_NS}}}sheet", {"name": name, "sheetId": str(index), f"{{{REL_NS}}}id": f"rId{index}"})
    workbook_xml = ET.tostring(workbook, encoding="utf-8", xml_declaration=True)

    package_rels = ET.Element(f"{{{PKG_REL_NS}}}Relationships")
    ET.SubElement(package_rels, f"{{{PKG_REL_NS}}}Relationship", {"Id": "rId1", "Type": "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument", "Target": "xl/workbook.xml"})

    workbook_rels = ET.Element(f"{{{PKG_REL_NS}}}Relationships")
    for index, (_name, _rows) in enumerate(sheets, start=1):
        ET.SubElement(workbook_rels, f"{{{PKG_REL_NS}}}Relationship", {"Id": f"rId{index}", "Type": "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet", "Target": f"worksheets/sheet{index}.xml"})

    content_types = ET.Element(f"{{{CONTENT_NS}}}Types")
    ET.SubElement(content_types, f"{{{CONTENT_NS}}}Default", {"Extension": "rels", "ContentType": "application/vnd.openxmlformats-package.relationships+xml"})
    ET.SubElement(content_types, f"{{{CONTENT_NS}}}Default", {"Extension": "xml", "ContentType": "application/xml"})
    ET.SubElement(content_types, f"{{{CONTENT_NS}}}Override", {"PartName": "/xl/workbook.xml", "ContentType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"})
    for index in range(1, len(sheets) + 1):
        ET.SubElement(content_types, f"{{{CONTENT_NS}}}Override", {"PartName": f"/xl/worksheets/sheet{index}.xml", "ContentType": "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"})

    output = BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", ET.tostring(content_types, encoding="utf-8", xml_declaration=True))
        archive.writestr("_rels/.rels", ET.tostring(package_rels, encoding="utf-8", xml_declaration=True))
        archive.writestr("xl/workbook.xml", workbook_xml)
        archive.writestr("xl/_rels/workbook.xml.rels", ET.tostring(workbook_rels, encoding="utf-8", xml_declaration=True))
        for index, (_name, rows) in enumerate(sheets, start=1):
            archive.writestr(f"xl/worksheets/sheet{index}.xml", _worksheet_xml(rows))
    return output.getvalue()
