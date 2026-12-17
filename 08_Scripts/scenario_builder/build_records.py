#!/usr/bin/env python3
"""Builds EX-03: lab management records supplied to the investigators (synthetic)."""
import csv, json, os
os.environ["SOURCE_DATE_EPOCH"] = "1795588200"   # 2026-11-25 06:30 UTC (11:30 PKT), date records were supplied
from pathlib import Path
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

OUT = Path(__file__).resolve().parent / "out"
truth = json.loads((OUT / "scenario_ground_truth.json").read_text())

media = [["Asset tag", "Make / model", "Serial number", "Encrypted", "Assigned to", "Status"],
         ["LAB-USB-01", "Kingston IronKey D300S 32GB", "0019E0A1B2C3D4E5", "Yes (AES-256 HW)", "Helios PI", "Active"],
         ["LAB-USB-02", "Kingston IronKey D300S 32GB", "0019E0A1B2C3D4F1", "Yes (AES-256 HW)", "Researcher A", "Active"],
         ["LAB-USB-03", "Kingston IronKey D300S 32GB", "0019E0A1B2C3D502", "Yes (AES-256 HW)", "Researcher B", "Active"],
         ["LAB-USB-04", "SanDisk Extreme PRO 64GB", "4C530001221005117283", "No", "Lab equipment pool", "Retired 2026-06"]]
transfers = [["Ref", "Date", "Project", "Data set", "Destination / channel", "Approved by", "Decision"],
             ["DT-2026-031", "2026-11-05", "Atlas", "Survey extract", "Partner univ. via SFTP", "Lab manager", "Approved"],
             ["DT-2026-032", "2026-11-13", "Helios", "Q3 summary slides", "Funding agency portal", "Helios PI", "Approved"],
             ["DT-2026-033", "2026-11-20", "Helios", "Full archive", "External reviewer (requested)", "Helios PI", "Declined - archive frozen"],
             ["DT-2026-034", "2026-11-23", "Orion", "Sensor data", "research-share.lab.internal", "Lab manager", "Approved"]]
archive = [["Field", "Value"], ["File name", "ProjectHelios_Archive.zip"], ["Size (bytes)", f"{truth['archive_size']:,}"],
           ["SHA-256", truth["archive_sha256"]], ["Archived", "2026-11-20 (PKT) by Helios PI"],
           ["Approved storage", "LAB-WS07 (/home/labuser/Projects/Helios) and research-share.lab.internal:/srv/helios"],
           ["Classification", "Confidential - no external distribution without written approval"]]
sensor = [["Field", "Value"], ["Sensor", "NETSENSOR-02 (SPAN of lab access switch uplink)"],
          ["Clock source", "University stratum-2 NTP; chronyc offset at export +0.003 s"],
          ["Capture filter", "host 10.20.30.45 (LAB-WS07)"], ["Window exported", "2026-11-24 08:50:00 - 09:40:00 UTC"],
          ["Exported by", "Network team (on-call engineer), 2026-11-25"],
          ["Workstation network", "LAB-WS07 = 10.20.30.45, MAC 3c:52:82:4a:91:07; DNS 10.20.1.53; NTP 10.20.1.1"]]

for name, rows in (("EX-03a_removable_media_register.csv", media), ("EX-03b_data_transfer_approvals_Nov2026.csv", transfers),
                   ("EX-03c_archive_reference_record.csv", archive), ("EX-03d_network_sensor_note.csv", sensor)):
    with open(OUT / name, "w", newline="") as f: csv.writer(f).writerows(rows)

ss = getSampleStyleSheet(); small = ss["BodyText"].clone("s"); small.fontSize = 8; small.leading = 10
def tbl(rows, widths):
    t = Table([[Paragraph(str(c), small) for c in r] for r in rows], colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f3b57")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                           ("GRID", (0, 0), (-1, -1), 0.4, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    return t
doc = SimpleDocTemplate(str(OUT / "EX-03_Lab_Management_Records.pdf"), pagesize=A4, title="EX-03 Lab management records (synthetic)",
                        author="Lab Manager (synthetic)", leftMargin=40, rightMargin=40, topMargin=40, bottomMargin=40)
st = [Paragraph("Research Lab - Records supplied to the forensic team", ss["Title"]),
      Paragraph("SYNTHETIC records created for the COMP-392 Digital Forensics CCP. Supplied by the Lab Manager on 2026-11-25 "
                "under the authorization in the case scope document.", small), Spacer(1, 8),
      Paragraph("A. Approved removable media register (Helios lab)", ss["Heading3"]), tbl(media, [60, 120, 95, 70, 90, 80]), Spacer(1, 6),
      Paragraph("B. Data transfer approval log - November 2026", ss["Heading3"]), tbl(transfers, [58, 55, 45, 80, 120, 62, 95]), Spacer(1, 6),
      Paragraph("C. Archive reference record (from the PI's archive register)", ss["Heading3"]), tbl(archive, [100, 415]), Spacer(1, 6),
      Paragraph("D. Network sensor export note", ss["Heading3"]), tbl(sensor, [100, 415]), Spacer(1, 6),
      Paragraph("E. Account note", ss["Heading3"]),
      Paragraph("LAB-WS07 is used by two researchers (Researcher A and Researcher B) through the shared local account 'labuser'. "
                "Identities are withheld from the forensic team; no badge, CCTV or attendance records were supplied.", small),
      Spacer(1, 14), Paragraph("Signed: ______________________ (Lab Manager)      Date: 2026-11-25", small)]
doc.build(st)
print("EX-03 written")
