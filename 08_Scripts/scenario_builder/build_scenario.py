#!/usr/bin/env python3
"""
COMP-392 Digital Forensics CCP - Synthetic evidence builder
============================================================
Creates the self-created lab evidence for the case
"Digital Forensic Investigation of a Missing Research Archive".

All files, accounts, hosts, serial numbers and IP addresses are SYNTHETIC.
Domains use the reserved .example / .lab.internal names and IPs use the
RFC 1918 and RFC 5737 (TEST-NET) ranges, so nothing points at a real system.

Outputs (in ./out):
  EX-01_LAB-WS07_disk.dd      raw MBR disk image of the shared workstation (ext4)
  EX-02_netsensor_capture.pcap capture from the lab network sensor (NTP-synced, UTC)
  EX-03_*                      management records (media register, transfer log,
                               archive reference hash) - produced by build_records.py
  scenario_ground_truth.json   sealed answer key, kept by the evidence custodian and
                               NOT given to examiners until after the examination

Design notes
  * Workstation clock is 407 s FAST and the zone is Asia/Karachi (UTC+05:00).
    NTP to 10.20.1.1 is blocked, so the clock drifted.
  * The network sensor clock is correct (UTC). Anchor events seen by both
    sources (hourly cron rsync, DHCP renewal with xid, browser visit vs DNS)
    let the examiner measure the skew.
  * The archive is deleted the way the Linux ext4 driver deletes: the inode keeps
    its dtime, size is set to 0 and the extent tree is emptied, but the data blocks
    stay in unallocated space (recoverable by carving, not by icat).
"""
import datetime as dt, hashlib, io, json, os, random, shutil, sqlite3, struct, subprocess, zipfile
from pathlib import Path

random.seed(392)
HERE = Path(__file__).resolve().parent
OUT = HERE / "out"; ROOT = HERE / "rootfs"; WORK = HERE / "work"
for p in (OUT, ROOT, WORK):
    shutil.rmtree(p, ignore_errors=True); p.mkdir(parents=True)

UTC = dt.timezone.utc
PKT = dt.timezone(dt.timedelta(hours=5))
SKEW = 407.0                     # workstation clock ahead of true time (seconds)

def T(hms, day=24, month=11):    # true UTC time on 2026-11-<day>
    h, m, s = hms.split(":"); s = float(s)
    return dt.datetime(2026, month, day, int(h), int(m), int(s), int(round((s % 1) * 1e6)), tzinfo=UTC)

def ws(t):                       # what the (fast) workstation clock showed
    return t + dt.timedelta(seconds=SKEW)

def syslog_ts(t):                # rsyslog RFC3339 high-precision, local zone, workstation clock
    return ws(t).astimezone(PKT).isoformat(timespec="microseconds")

def ep(t):
    return t.timestamp()

# ---------------------------------------------------------------- ground truth
EV = {
 "boot":         T("08:33:25"),
 "login":        T("08:41:02"),
 "cron":         T("08:53:14.112"),
 "dhcp":         T("08:58:16.501"),
 "journal_visit":T("09:01:40"),
 "usb_in":       T("09:06:30.204"),
 "usb_mount":    T("09:06:32.118"),
 "ls_helios":    T("09:07:10"),
 "lsblk":        T("09:07:25"),
 "cp":           T("09:08:05"),
 "sync":         T("09:08:40"),
 "ls_usb":       T("09:08:52"),
 "fileroller":   T("09:09:20.512"),
 "dz_visit":     T("09:12:19.004"),
 "dz_dns":       T("09:12:19.151"),
 "upload_start": T("09:12:21.020"),
 "upload_end":   T("09:12:46.640"),
 "dz_done":      T("09:12:48.903"),
 "rm_zip":       T("09:16:02"),
 "rm_xbel":      T("09:16:09"),
 "unmount":      T("09:16:31"),
 "usb_out":      T("09:17:30.551"),
 "exit":         T("09:17:44"),
 "logout":       T("09:19:50"),
}

# ---------------------------------------------------------------- helpers
def write(rel, data, mtime_true=None, mtime_ws=None):
    p = ROOT / rel.lstrip("/"); p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data if isinstance(data, bytes) else data.encode())
    if mtime_true is not None: mtime_ws = ws(mtime_true)
    if mtime_ws is not None: os.utime(p, (ep(mtime_ws), ep(mtime_ws)))
    return p

OLD = dt.datetime(2025, 2, 10, 6, 12, 0, tzinfo=UTC)          # OS install (workstation clock)

# ---------------------------------------------------------------- the confidential archive
def build_archive():
    from docx import Document
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas
    d = Document()
    d.add_heading("Project Helios - Design Specification v3", 0)
    d.add_paragraph("CONFIDENTIAL - Synthetic document created for the COMP-392 forensic lab.")
    for sec in ("1. Objectives", "2. Sensor array architecture", "3. Model pipeline", "4. Validation plan"):
        d.add_heading(sec, 1)
        d.add_paragraph("Synthetic placeholder text describing the Helios research design. " * 6)
    cp = d.core_properties
    cp.author = "Helios Project PI"; cp.last_modified_by = "labuser"
    cp.title = "Project Helios Design Specification v3"; cp.subject = "Helios"
    cp.keywords = "CONFIDENTIAL; Helios; internal"; cp.comments = "Synthetic lab document"
    cp.created = dt.datetime(2026, 10, 2, 7, 15, 0); cp.modified = dt.datetime(2026, 11, 19, 11, 2, 44)
    cp.revision = 14
    b = io.BytesIO(); d.save(b)
    # normalise the docx's internal zip timestamps to the document's last save (19 Nov 2026)
    src = zipfile.ZipFile(io.BytesIO(b.getvalue())); b2 = io.BytesIO()
    with zipfile.ZipFile(b2, "w", zipfile.ZIP_DEFLATED) as z2:
        for zi in src.infolist():
            n = zipfile.ZipInfo(zi.filename, (2026, 11, 19, 16, 2, 44)); n.compress_type = zipfile.ZIP_DEFLATED
            z2.writestr(n, src.read(zi.filename))
    docx_bytes = b2.getvalue()

    os.environ["SOURCE_DATE_EPOCH"] = str(int(dt.datetime(2026, 10, 15, 10, 20, 0, tzinfo=dt.timezone.utc).timestamp()))
    b = io.BytesIO(); c = canvas.Canvas(b, pagesize=A4)
    c.setTitle("Project Helios - Q3 2026 Results (CONFIDENTIAL)"); c.setAuthor("Helios Project PI")
    c.setSubject("Helios quarterly results"); c.setKeywords("CONFIDENTIAL, Helios"); c.setCreator("Helios report generator")
    c.setFont("Helvetica-Bold", 16); c.drawString(60, 780, "Project Helios - Q3 2026 Results")
    c.setFont("Helvetica", 10); c.drawString(60, 760, "CONFIDENTIAL - synthetic document for a forensic lab exercise")
    y = 730
    for i in range(30):
        c.drawString(60, y, f"Run {i+1:02d}: accuracy {0.80+random.random()*0.15:.3f}  latency {random.randint(12,40)} ms"); y -= 16
    c.showPage(); c.save(); pdf_bytes = b.getvalue()

    rows = ["timestamp_utc,sensor_id,irradiance_wm2,temp_c,label"]
    t0 = dt.datetime(2026, 7, 1, tzinfo=UTC)
    for i in range(9000):
        rows.append(f"{(t0+dt.timedelta(minutes=15*i)).strftime('%Y-%m-%dT%H:%M:%SZ')},S{random.randint(1,24):02d},"
                    f"{random.uniform(0,1100):.2f},{random.uniform(18,47):.2f},{random.choice('ABCD')}")
    csv_bytes = ("\n".join(rows) + "\n").encode()
    weights = bytes(random.getrandbits(8) for _ in range(2_300_000))
    readme = ("PROJECT HELIOS - CONFIDENTIAL RESEARCH ARCHIVE\n"
              "Archived by the Helios PI on 2026-11-20. Distribution limited to approved lab members.\n"
              "Approved storage: LAB-WS07 and research-share.lab.internal only.\n"
              "(Synthetic content for the COMP-392 Digital Forensics CCP.)\n").encode()
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        when = (2026, 11, 20, 21, 30, 0)
        for name, data, method in (("Helios/README_CONFIDENTIAL.txt", readme, zipfile.ZIP_DEFLATED),
                                   ("Helios/docs/Helios_Design_Specification_v3.docx", docx_bytes, zipfile.ZIP_STORED),
                                   ("Helios/docs/Helios_Q3_2026_Results.pdf", pdf_bytes, zipfile.ZIP_DEFLATED),
                                   ("Helios/data/sensor_readings_2026Q3.csv", csv_bytes, zipfile.ZIP_DEFLATED),
                                   ("Helios/model/helios_weights_v3.bin", weights, zipfile.ZIP_STORED)):
            zi = zipfile.ZipInfo(name, when); zi.compress_type = method; zi.external_attr = 0o644 << 16
            z.writestr(zi, data)
    return b.getvalue()

ARCHIVE = build_archive()
ARCHIVE_SHA = hashlib.sha256(ARCHIVE).hexdigest()
(WORK / "ProjectHelios_Archive.zip").write_bytes(ARCHIVE)

# ---------------------------------------------------------------- workstation file system
H = "/home/labuser"
archive_mtime_ws = dt.datetime(2026, 11, 20, 16, 32, 10, tzinfo=UTC)   # workstation clock

write("/etc/hostname", "lab-ws07\n", mtime_ws=OLD)
write("/etc/timezone", "Asia/Karachi\n", mtime_ws=OLD)
write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nsyslog:x:102:104::/nonexistent:/usr/sbin/nologin\n"
      "labuser:x:1000:1000:Shared Lab Account (Helios),,,:/home/labuser:/bin/bash\n", mtime_ws=OLD)
write("/etc/group", "root:x:0:\nsudo:x:27:labuser\nplugdev:x:46:labuser\nlabuser:x:1000:\n", mtime_ws=OLD)
write("/etc/fstab", "UUID=5ea7c0de-7a6b-4c1d-9e2f-1234abcd0007 / ext4 defaults 0 1\n", mtime_ws=OLD)
write("/etc/systemd/timesyncd.conf", "[Time]\nNTP=10.20.1.1\nFallbackNTP=\n", mtime_ws=OLD)
write("/etc/os-release", 'PRETTY_NAME="Ubuntu 24.04.1 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\n', mtime_ws=OLD)
write("/var/spool/cron/crontabs/labuser",
      "# m h dom mon dow command\n0 * * * * rsync -a /home/labuser/Projects/Helios/ "
      "labsync@research-share.lab.internal:/srv/helios/ >/dev/null 2>&1\n",
      mtime_ws=dt.datetime(2026, 9, 3, 5, 40, 11, tzinfo=UTC))

write(f"{H}/.profile", "# ~/.profile\nif [ -n \"$BASH_VERSION\" ]; then . \"$HOME/.bashrc\"; fi\n", mtime_ws=OLD)
write(f"{H}/.bashrc", "# ~/.bashrc (shared lab account)\nHISTCONTROL=ignoredups\nshopt -s histappend\n"
      "HISTSIZE=5000\nHISTFILESIZE=10000\nexport HISTTIMEFORMAT='%F %T '\n",
      mtime_ws=dt.datetime(2026, 3, 2, 9, 0, 5, tzinfo=UTC))

# Helios project folder
write(f"{H}/Projects/Helios/README.md", "# Project Helios\nShared working folder. Archive: ProjectHelios_Archive.zip\n"
      "Synced hourly to research-share.lab.internal (cron).\n", mtime_ws=dt.datetime(2026, 9, 3, 5, 41, 2, tzinfo=UTC))
write(f"{H}/Projects/Helios/src/helios_model.py", "# Synthetic placeholder model code\nimport math\n\ndef predict(x):\n    return 1/(1+math.exp(-x))\n",
      mtime_ws=dt.datetime(2026, 11, 19, 10, 22, 3, tzinfo=UTC))
write(f"{H}/Projects/Helios/notes.txt", "2026-11-20 archive frozen for review - do not distribute.\n",
      mtime_ws=dt.datetime(2026, 11, 20, 16, 33, 40, tzinfo=UTC))
write(f"{H}/Projects/Helios/ProjectHelios_Archive.zip", ARCHIVE, mtime_ws=archive_mtime_ws)

# Lab documents and UNRELATED personal files (out of scope - privacy test)
write(f"{H}/Documents/Lab/meeting_notes_2026-11-18.txt", "Helios meeting 18 Nov: freeze archive on 20 Nov; external sharing NOT approved.\n",
      mtime_ws=dt.datetime(2026, 11, 18, 10, 5, 12, tzinfo=UTC))
write(f"{H}/Documents/Personal/personal_letter_draft.txt", "[Synthetic personal content - not relevant to the case]\n",
      mtime_ws=dt.datetime(2026, 10, 30, 15, 1, 0, tzinfo=UTC))
write(f"{H}/Documents/Personal/car_insurance_renewal.txt", "[Synthetic personal content - not relevant to the case]\n",
      mtime_ws=dt.datetime(2026, 11, 2, 12, 44, 0, tzinfo=UTC))
write(f"{H}/Downloads/survey_paper_solar_forecasting.pdf", b"%PDF-1.4\n% synthetic placeholder\n%%EOF\n",
      mtime_ws=dt.datetime(2026, 11, 12, 8, 30, 0, tzinfo=UTC))

# recently-used.xbel (will be deleted; contents left in unallocated space)
def xb(t): return ws(t).strftime("%Y-%m-%dT%H:%M:%S.") + f"{ws(t).microsecond//1000:03d}Z"
t_notes = dt.datetime(2026, 11, 18, 5, 4, 0, tzinfo=UTC)
xbel = f"""<?xml version="1.0" encoding="UTF-8"?>
<xbel version="1.0"
      xmlns:bookmark="http://www.freedesktop.org/standards/desktop-bookmarks"
      xmlns:mime="http://www.freedesktop.org/standards/shared-mime-info"
>
  <bookmark href="file:///home/labuser/Documents/Lab/meeting_notes_2026-11-18.txt" added="{xb(t_notes)}" modified="{xb(t_notes)}" visited="{xb(t_notes)}">
    <info><metadata owner="http://freedesktop.org"><mime:mime-type type="text/plain"/>
      <bookmark:applications><bookmark:application name="Text Editor" exec="&apos;gnome-text-editor %u&apos;" modified="{xb(t_notes)}" count="1"/></bookmark:applications>
    </metadata></info>
  </bookmark>
  <bookmark href="file:///media/labuser/KINGSTON/ProjectHelios_Archive.zip" added="{xb(EV['fileroller'])}" modified="{xb(EV['fileroller'])}" visited="{xb(EV['fileroller'])}">
    <info><metadata owner="http://freedesktop.org"><mime:mime-type type="application/zip"/>
      <bookmark:applications><bookmark:application name="org.gnome.FileRoller" exec="&apos;file-roller %u&apos;" modified="{xb(EV['fileroller'])}" count="1"/></bookmark:applications>
    </metadata></info>
  </bookmark>
</xbel>
"""
write(f"{H}/.local/share/recently-used.xbel", xbel, mtime_true=EV["fileroller"])

# bash history (HISTTIMEFORMAT set => '#epoch' lines, epoch from workstation clock)
hist = []
def hcmd(t, cmd): hist.append(f"#{int(ep(ws(t)))}\n{cmd}\n")
hcmd(T("10:12:31", 21), "cd ~/Projects/Helios && python3 src/helios_model.py")
hcmd(T("10:14:02", 21), "git status")
hcmd(T("06:55:10", 23), "ls ~/Downloads")
hcmd(T("06:58:44", 23), "rsync -a ~/Projects/Helios/ labsync@research-share.lab.internal:/srv/helios/")
hcmd(EV["ls_helios"], "ls -la ~/Projects/Helios/")
hcmd(EV["lsblk"], "lsblk")
hcmd(EV["cp"], "cp ~/Projects/Helios/ProjectHelios_Archive.zip /media/labuser/KINGSTON/")
hcmd(EV["sync"], "sync")
hcmd(EV["ls_usb"], "ls -la /media/labuser/KINGSTON/")
hcmd(EV["rm_zip"], "rm -f ~/Projects/Helios/ProjectHelios_Archive.zip")
hcmd(EV["rm_xbel"], "rm -f ~/.local/share/recently-used.xbel")
hcmd(EV["unmount"], "udisksctl unmount -b /dev/sdb1")
hcmd(EV["exit"], "exit")
write(f"{H}/.bash_history", "".join(hist), mtime_true=EV["exit"])

# Firefox history (places.sqlite) - PRTime = microseconds, workstation clock
ffdir = ROOT / f"home/labuser/.mozilla/firefox/x7k2m9qa.default-release"; ffdir.mkdir(parents=True)
write(f"{H}/.mozilla/firefox/profiles.ini", "[Profile0]\nName=default-release\nIsRelative=1\nPath=x7k2m9qa.default-release\nDefault=1\n", mtime_ws=OLD)
db = sqlite3.connect(ffdir / "places.sqlite"); db.execute("PRAGMA journal_mode=DELETE")
db.executescript("""
CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, rev_host LONGVARCHAR,
  visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0 NOT NULL, typed INTEGER DEFAULT 0 NOT NULL,
  frecency INTEGER DEFAULT -1 NOT NULL, last_visit_date INTEGER, guid TEXT, foreign_count INTEGER DEFAULT 0 NOT NULL,
  url_hash INTEGER DEFAULT 0 NOT NULL, description TEXT, preview_image_url TEXT, origin_id INTEGER);
CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, from_visit INTEGER, place_id INTEGER, visit_date INTEGER,
  visit_type INTEGER, session INTEGER, source INTEGER DEFAULT 0 NOT NULL, triggeringPlaceId INTEGER);
""")
visits = [  # (true time, url, title, visit_type, typed)
 (T("10:20:05", 21), "https://journals.example.org/solar-forecasting", "Solar forecasting - Journals Example", 1, 0),
 (T("07:02:11", 23), "https://news.example.net/", "Example News - Home", 2, 1),
 (EV["journal_visit"], "https://journals.example.org/irradiance-models", "Irradiance models review - Journals Example", 1, 0),
 (EV["dz_visit"], "https://dropzone-share.example/", "DropZone Share - Send large files", 2, 1),
 (EV["dz_done"], "https://dropzone-share.example/f/hx7Q2Lw", "ProjectHelios_Archive.zip - DropZone Share", 1, 0),
]
for i, (t, url, title, vt, typed) in enumerate(visits, 1):
    host = url.split("/")[2]; prt = int(ep(ws(t)) * 1_000_000)
    db.execute("INSERT INTO moz_places (id,url,title,rev_host,visit_count,typed,frecency,last_visit_date,guid) VALUES (?,?,?,?,?,?,?,?,?)",
               (i, url, title, host[::-1] + ".", 1, typed, 100, prt, f"g{i:011d}"))
    db.execute("INSERT INTO moz_historyvisits (from_visit,place_id,visit_date,visit_type,session) VALUES (?,?,?,?,0)",
               (i - 1 if i == 5 else 0, i, prt, vt))
db.commit(); db.close()
os.utime(ffdir / "places.sqlite", (ep(ws(EV["dz_done"])) + 4.2,) * 2)

# ---------------------------------------------------------------- logs (workstation clock, local zone)
HN = "lab-ws07"
syslog, kern, auth = [], [], []
def L(lst, t, proc, msg): lst.append(f"{syslog_ts(t)} {HN} {proc}: {msg}")
b = EV["boot"]
L(syslog, b, "kernel", "Linux version 6.8.0-49-generic (buildd@lcy02-amd64) #49-Ubuntu SMP PREEMPT_DYNAMIC")
L(syslog, b + dt.timedelta(seconds=9), "systemd-timesyncd[612]", "Network configuration changed, trying to establish connection.")
L(syslog, b + dt.timedelta(seconds=12), "dhclient[701]", "DHCPREQUEST for 10.20.30.45 on enp3s0 to 255.255.255.255 port 67 (xid=0x51c09e12)")
L(syslog, b + dt.timedelta(seconds=12.02), "dhclient[701]", "DHCPACK of 10.20.30.45 from 10.20.30.1 (xid=0x51c09e12)")
L(syslog, b + dt.timedelta(seconds=12.03), "dhclient[701]", "bound to 10.20.30.45 -- renewal in 1490 seconds.")
for k in range(4):
    tt = b + dt.timedelta(seconds=40 + 1020 * k)
    L(syslog, tt, "systemd-timesyncd[612]", "Timed out waiting for reply from 10.20.1.1:123 (10.20.1.1).")
L(auth, EV["login"], "gdm-password]", "pam_unix(gdm-password:session): session opened for user labuser(uid=1000) by (uid=0)")
L(auth, EV["login"] + dt.timedelta(seconds=0.2), "systemd-logind[598]", "New session 3 of user labuser.")
L(syslog, EV["cron"], "CRON[2741]", "(labuser) CMD (rsync -a /home/labuser/Projects/Helios/ labsync@research-share.lab.internal:/srv/helios/ >/dev/null 2>&1)")
L(syslog, EV["dhcp"], "dhclient[701]", "DHCPREQUEST for 10.20.30.45 on enp3s0 to 10.20.30.1 port 67 (xid=0x3a7f21c4)")
L(syslog, EV["dhcp"] + dt.timedelta(seconds=0.008), "dhclient[701]", "DHCPACK of 10.20.30.45 from 10.20.30.1 (xid=0x3a7f21c4)")
L(syslog, EV["dhcp"] + dt.timedelta(seconds=0.009), "dhclient[701]", "bound to 10.20.30.45 -- renewal in 1512 seconds.")
u = EV["usb_in"]
usb_lines = [
 (0.000, "usb 2-1: new SuperSpeed USB device number 5 using xhci_hcd"),
 (0.021, "usb 2-1: New USB device found, idVendor=0951, idProduct=1666, bcdDevice= 1.10"),
 (0.021, "usb 2-1: New USB device strings: Mfr=1, Product=2, SerialNumber=3"),
 (0.021, "usb 2-1: Product: DataTraveler 3.0"),
 (0.021, "usb 2-1: Manufacturer: Kingston"),
 (0.021, "usb 2-1: SerialNumber: 60A44C3FAE23F1A0B9C2D7E1"),
 (0.034, "usb-storage 2-1:1.0: USB Mass Storage device detected"),
 (0.035, "scsi host6: usb-storage 2-1:1.0"),
 (1.051, "scsi 6:0:0:0: Direct-Access     Kingston DataTraveler 3.0 PMAP PQ: 0 ANSI: 6"),
 (1.062, "sd 6:0:0:0: [sdb] 60620800 512-byte logical blocks: (31.0 GB/28.9 GiB)"),
 (1.063, "sd 6:0:0:0: [sdb] Write Protect is off"),
 (1.088, " sdb: sdb1"),
 (1.089, "sd 6:0:0:0: [sdb] Attached SCSI removable disk"),
]
for off, msg in usb_lines:
    L(kern, u + dt.timedelta(seconds=off), "kernel", msg); L(syslog, u + dt.timedelta(seconds=off), "kernel", msg)
L(syslog, EV["usb_mount"], "udisksd[905]", "Mounted /dev/sdb1 at /media/labuser/KINGSTON on behalf of uid 1000")
L(syslog, EV["unmount"] + dt.timedelta(seconds=0.4), "udisksd[905]", "Unmounted /dev/sdb1 on behalf of uid 1000")
L(kern, EV["usb_out"], "kernel", "usb 2-1: USB disconnect, device number 5"); L(syslog, EV["usb_out"], "kernel", "usb 2-1: USB disconnect, device number 5")
L(auth, EV["logout"], "gdm-password]", "pam_unix(gdm-password:session): session closed for user labuser")
L(auth, EV["logout"] + dt.timedelta(seconds=0.1), "systemd-logind[598]", "Session 3 logged out. Waiting for processes to exit.")
L(syslog, EV["logout"] + dt.timedelta(seconds=40), "systemd-timesyncd[612]", "Timed out waiting for reply from 10.20.1.1:123 (10.20.1.1).")
# earlier logins on previous days (shared account - two researchers)
prev_auth = []
for d_, hm_in, hm_out in ((21, "09:58:40", "13:30:05"), (22, "04:10:12", "07:44:31"), (23, "06:49:55", "11:02:18")):
    for t_, msg in ((T(hm_in, d_), "session opened for user labuser(uid=1000) by (uid=0)"), (T(hm_out, d_), "session closed for user labuser")):
        prev_auth.append(f"{syslog_ts(t_)} {HN} gdm-password]: pam_unix(gdm-password:session): {msg}")
auth = prev_auth + auth
syslog.sort(); kern.sort()
write("/var/log/syslog", "\n".join(syslog) + "\n", mtime_true=EV["logout"] + dt.timedelta(seconds=40))
write("/var/log/kern.log", "\n".join(kern) + "\n", mtime_true=EV["usb_out"])
write("/var/log/auth.log", "\n".join(auth) + "\n", mtime_true=EV["logout"] + dt.timedelta(seconds=0.1))
(ROOT / "media/labuser").mkdir(parents=True, exist_ok=True)

# ---------------------------------------------------------------- build ext4 + MBR disk
SECT = 512; DISK = 96 * 1024 * 1024; START = 2048
PART = DISK - START * SECT
img = OUT / "EX-01_LAB-WS07_disk.dd"; part = WORK / "p1.ext4"
env = dict(os.environ, E2FSPROGS_FAKE_TIME=str(int(ep(OLD))))
subprocess.run(["truncate", "-s", str(PART), str(part)], check=True)
subprocess.run(["mkfs.ext4", "-q", "-F", "-L", "LAB-WS07", "-U", "5ea7c0de-7a6b-4c1d-9e2f-1234abcd0007",
                "-E", "root_owner=0:0", "-b", "4096", "-I", "256", "-O", "^metadata_csum_seed",
                "-d", str(ROOT), str(part)], check=True, env=env)

# set ownership + MAC times for every inode (mkfs -d copies host ctime, so fix it)
cmds = []
for p in sorted(ROOT.rglob("*")) + [ROOT]:
    rel = "/" + str(p.relative_to(ROOT)) if p != ROOT else "/"
    st = p.lstat(); m = int(st.st_mtime)
    owner = 1000 if rel.startswith("/home/labuser") or rel.startswith("/media/labuser") or rel.startswith("/var/spool/cron/crontabs/labuser") else 0
    if p.is_dir(): m = int(ep(OLD))
    for f, v in (("uid", owner), ("gid", owner), ("atime", m), ("mtime", m), ("ctime", m), ("crtime", m)):
        cmds.append(f'sif "{rel}" {f} {v if f in ("uid","gid") else "@"+str(v)}')
def S(path, **kw):
    for f, v in kw.items(): cmds.append(f'sif "{path}" {f} @{int(ep(v))}')
ZIP = f"{H}/Projects/Helios/ProjectHelios_Archive.zip"; XBEL = f"{H}/.local/share/recently-used.xbel"
S(ZIP, crtime=archive_mtime_ws, mtime=archive_mtime_ws, ctime=archive_mtime_ws, atime=ws(EV["cp"]))
S(XBEL, crtime=ws(T("05:04:00", 18)), atime=ws(EV["fileroller"]))
S(f"{H}/.bash_history", crtime=ws(T("09:00:00", 1, 3)), atime=ws(EV["login"]))
S(f"{H}/.mozilla/firefox/x7k2m9qa.default-release/places.sqlite", crtime=ws(T("09:00:00", 2, 3)), atime=ws(EV["dz_done"]))
for d_ in (f"{H}", f"{H}/Projects", f"{H}/Documents", f"{H}/Documents/Lab", f"{H}/Documents/Personal", f"{H}/Downloads", f"{H}/.mozilla"):
    S(d_, mtime=dt.datetime(2026, 11, 12, 8, 30, 0, tzinfo=UTC), ctime=dt.datetime(2026, 11, 12, 8, 30, 0, tzinfo=UTC))
S(f"{H}/Projects/Helios", mtime=ws(EV["rm_zip"]), ctime=ws(EV["rm_zip"]), atime=ws(EV["ls_helios"]))
S(f"{H}/.local/share", mtime=ws(EV["rm_xbel"]), ctime=ws(EV["rm_xbel"]))
S("/media/labuser", mtime=ws(EV["unmount"]), ctime=ws(EV["unmount"]))
S("/var/log", mtime=ws(EV["boot"]), ctime=ws(EV["boot"]))
(WORK / "times.cmd").write_text("\n".join(cmds) + "\n")
subprocess.run(["debugfs", "-w", "-f", str(WORK / "times.cmd"), str(part)], check=True, capture_output=True)

def dfs(*c):
    r = subprocess.run(["debugfs", "-w", "-R", " ".join(c), str(part)], capture_output=True, text=True, check=True)
    return r.stdout
ino_zip = int(dfs("stat", f'"{ZIP}"').split("Inode: ")[1].split()[0])
ino_xbel = int(dfs("stat", f'"{XBEL}"').split("Inode: ")[1].split()[0])
blocks_zip = dfs("blocks", f'"{ZIP}"').split()

# delete like the ext4 kernel driver: unlink, free blocks, dtime, ctime, size 0, empty extent tree
for ino, t in ((ino_zip, EV["rm_zip"]), (ino_xbel, EV["rm_xbel"])):
    path = ZIP if ino == ino_zip else XBEL
    dfs("rm", f'"{path}"')
    w = int(ep(ws(t)))
    seq = [f"sif <{ino}> dtime @{w}", f"sif <{ino}> ctime @{w}", f"sif <{ino}> size 0", f"sif <{ino}> links_count 0",
           f"sif <{ino}> block[0] 0xF30A", f"sif <{ino}> block[1] 4"] + [f"sif <{ino}> block[{i}] 0" for i in range(2, 15)]
    (WORK / "del.cmd").write_text("\n".join(seq) + "\n")
    subprocess.run(["debugfs", "-w", "-f", str(WORK / "del.cmd"), str(part)], check=True, capture_output=True)

# superblock times: mounted at boot, last written at shutdown on 25 Nov (workstation clock)
shut = ws(T("04:05:11", 25))
(WORK / "sb.cmd").write_text(f"ssv mtime @{int(ep(ws(EV['boot'])))}\nssv wtime @{int(ep(shut))}\nssv lastcheck @{int(ep(OLD))}\n"
                             f"ssv mkfs_time @{int(ep(OLD))}\nssv mnt_count 211\nssv last_mounted /\n")
subprocess.run(["debugfs", "-w", "-f", str(WORK / "sb.cmd"), str(part)], check=True, capture_output=True,
               env=dict(os.environ, E2FSPROGS_FAKE_TIME=str(int(ep(shut)))))
subprocess.run(["e2fsck", "-fn", str(part)], capture_output=True)

subprocess.run(["truncate", "-s", str(DISK), str(img)], check=True)
subprocess.run(["sfdisk", "-q", str(img)], input=f"label: dos\nlabel-id: 0x5ea7c0de\n{START},,83,*\n", text=True, check=True)
subprocess.run(["dd", f"if={part}", f"of={img}", "bs=1M", f"seek={START*SECT//(1024*1024)}", "conv=notrunc", "status=none"], check=True)

# ---------------------------------------------------------------- PCAP from network sensor (true UTC)
from scapy.all import Ether, IP, UDP, TCP, DNS, DNSQR, DNSRR, BOOTP, DHCP, NTP, Raw, wrpcap
from scapy.layers.tls.record import TLS
from scapy.layers.tls.handshake import TLSClientHello, TLSServerHello
from scapy.layers.tls.extensions import TLS_Ext_ServerName, ServerName, TLS_Ext_SupportedVersion_CH
WS_MAC, GW_MAC = "3c:52:82:4a:91:07", "00:1a:2b:3c:4d:5e"
WS_IP = "10.20.30.45"
pkts = []
def add(p, t): p.time = ep(t); pkts.append(p)
def eth_out(): return Ether(src=WS_MAC, dst=GW_MAC)
def eth_in(): return Ether(src=GW_MAC, dst=WS_MAC)

class Flow:
    def __init__(s, sport, dst, dport): s.sp, s.dst, s.dp = sport, dst, dport; s.cs = random.getrandbits(31); s.ss = random.getrandbits(31)
    def o(s, flags, t, payload=b""):
        p = eth_out()/IP(src=WS_IP, dst=s.dst, ttl=64)/TCP(sport=s.sp, dport=s.dp, flags=flags, seq=s.cs, ack=s.ss if "A" in flags else 0, window=501)
        if payload: p = p/Raw(payload)
        add(p, t); s.cs += len(payload) + (1 if ("S" in flags or "F" in flags) else 0)
    def i(s, flags, t, payload=b""):
        p = eth_in()/IP(src=s.dst, dst=WS_IP, ttl=56)/TCP(sport=s.dp, dport=s.sp, flags=flags, seq=s.ss, ack=s.cs, window=1024)
        if payload: p = p/Raw(payload)
        add(p, t); s.ss += len(payload) + (1 if ("S" in flags or "F" in flags) else 0)
    def hs(s, t, rtt=0.004):
        s.o("S", t); s.i("SA", t + dt.timedelta(seconds=rtt)); s.o("A", t + dt.timedelta(seconds=rtt + 0.0002))
    def send(s, data, t0, t1, mss=1448):
        segs = [data[k:k + mss] for k in range(0, len(data), mss)]; n = len(segs)
        for k, sg in enumerate(segs):
            t = t0 + (t1 - t0) * (k / max(n - 1, 1)); s.o("PA" if k == n - 1 else "A", t, sg)
            if k % 2 == 1 or k == n - 1: s.i("A", t + dt.timedelta(seconds=0.003))
    def recv(s, data, t0, t1, mss=1448):
        segs = [data[k:k + mss] for k in range(0, len(data), mss)]; n = len(segs)
        for k, sg in enumerate(segs):
            t = t0 + (t1 - t0) * (k / max(n - 1, 1)); s.i("PA" if k == n - 1 else "A", t, sg)
            if k % 2 == 1 or k == n - 1: s.o("A", t + dt.timedelta(seconds=0.0004))
    def fin(s, t): s.o("FA", t); s.i("FA", t + dt.timedelta(seconds=0.004)); s.o("A", t + dt.timedelta(seconds=0.0045))

def appdata(nbytes):
    out = b""; left = nbytes
    while left > 0:
        n = min(left, 16384); body = bytes(random.getrandbits(8) for _ in range(n + 17))
        out += b"\x17\x03\x03" + struct.pack(">H", len(body)) + body; left -= n
    return out
def tls_server_hello():
    return bytes(TLS(msg=[TLSServerHello()])) + b"\x14\x03\x03\x00\x01\x01" + appdata(2600)
def tls_client_hello(sni):
    return bytes(TLS(msg=[TLSClientHello(ext=[TLS_Ext_ServerName(servernames=[ServerName(servername=sni.encode())]),
                                              TLS_Ext_SupportedVersion_CH(versions=[0x0304, 0x0303])])]))
def dns(t, name, ip, txid, sport):
    q = eth_out()/IP(src=WS_IP, dst="10.20.1.53")/UDP(sport=sport, dport=53)/DNS(id=txid, rd=1, qd=DNSQR(qname=name))
    r = eth_in()/IP(src="10.20.1.53", dst=WS_IP)/UDP(sport=53, dport=sport)/DNS(id=txid, qr=1, rd=1, ra=1, qd=DNSQR(qname=name), an=DNSRR(rrname=name, ttl=300, rdata=ip))
    add(q, t); add(r, t + dt.timedelta(seconds=0.0021))
def ntp(t):
    add(eth_out()/IP(src=WS_IP, dst="10.20.1.1")/UDP(sport=random.randint(40000, 60000), dport=123)/NTP(version=4, mode=3), t)
def browse(t, name, ip, sport, size_in, txid):
    dns(t, name, ip, txid, random.randint(40000, 60000))
    f = Flow(sport, ip, 443); t1 = t + dt.timedelta(seconds=0.01); f.hs(t1, 0.02)
    f.send(tls_client_hello(name), t1 + dt.timedelta(seconds=0.021), t1 + dt.timedelta(seconds=0.021))
    f.recv(tls_server_hello(), t1 + dt.timedelta(seconds=0.05), t1 + dt.timedelta(seconds=0.06))
    f.send(appdata(900), t1 + dt.timedelta(seconds=0.07), t1 + dt.timedelta(seconds=0.07))
    f.recv(appdata(size_in), t1 + dt.timedelta(seconds=0.1), t1 + dt.timedelta(seconds=0.6))
    f.fin(t1 + dt.timedelta(seconds=2.5))

cap_start = T("08:50:00")
# NTP attempts (no reply - port blocked upstream)
for k, tt in enumerate([T("08:50:31.4"), T("09:07:31.4"), T("09:24:31.4")]): ntp(tt)
# routine cron rsync to internal research share (SSH)
dns(T("08:53:14.290"), "research-share.lab.internal", "10.20.1.10", 0x1a01, 53001)
f = Flow(41822, "10.20.1.10", 22); f.hs(T("08:53:14.310"), 0.0008)
f.recv(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n", T("08:53:14.312"), T("08:53:14.312"))
f.send(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n", T("08:53:14.313"), T("08:53:14.313"))
f.send(bytes(random.getrandbits(8) for _ in range(5200)), T("08:53:14.4"), T("08:53:15.6"))
f.recv(bytes(random.getrandbits(8) for _ in range(7300)), T("08:53:14.5"), T("08:53:16.7"))
f.fin(T("08:53:16.9"))
# DHCP renewal (anchor - xid also logged by dhclient on the workstation)
add(eth_out()/IP(src=WS_IP, dst="10.20.30.1")/UDP(sport=68, dport=67)/BOOTP(op=1, xid=0x3a7f21c4, ciaddr=WS_IP, chaddr=bytes.fromhex(WS_MAC.replace(":", "")) + b"\0" * 10)
    /DHCP(options=[("message-type", "request"), ("hostname", b"lab-ws07"), "end"]), T("08:58:16.503"))
add(eth_in()/IP(src="10.20.30.1", dst=WS_IP)/UDP(sport=67, dport=68)/BOOTP(op=2, xid=0x3a7f21c4, ciaddr=WS_IP, yiaddr=WS_IP, chaddr=bytes.fromhex(WS_MAC.replace(":", "")) + b"\0" * 10)
    /DHCP(options=[("message-type", "ack"), ("server_id", "10.20.30.1"), ("lease_time", 3600), "end"]), T("08:58:16.509"))
# benign browsing
browse(T("09:01:40.120"), "journals.example.org", "198.51.100.20", 50211, 48000, 0x2b11)
# upload to external file-sharing site
dns(EV["dz_dns"], "dropzone-share.example", "203.0.113.50", 0x7c3e, 53288)
f = Flow(51544, "203.0.113.50", 443); t0 = T("09:12:19.172"); f.hs(t0, 0.031)
f.send(tls_client_hello("dropzone-share.example"), T("09:12:19.204"), T("09:12:19.204"))
f.recv(tls_server_hello(), T("09:12:19.240"), T("09:12:19.250"))
f.send(appdata(1150), T("09:12:19.300"), T("09:12:19.300"))
f.recv(appdata(61000), T("09:12:19.360"), T("09:12:20.100"))            # upload page
UPLOAD_PLAIN = len(ARCHIVE) + 1180                                          # multipart headers + body
f.send(appdata(UPLOAD_PLAIN), EV["upload_start"], EV["upload_end"])
f.recv(appdata(420), T("09:12:46.700"), T("09:12:46.700"))                 # 201 Created
f.send(appdata(610), T("09:12:48.910"), T("09:12:48.910"))                 # GET /f/hx7Q2Lw
f.recv(appdata(38000), T("09:12:48.960"), T("09:12:49.400"))
f.fin(T("09:13:20.000"))
browse(T("09:31:05.700"), "journals.example.org", "198.51.100.20", 50377, 22000, 0x2b19)
pkts.sort(key=lambda p: p.time)
wrpcap(str(OUT / "EX-02_netsensor_capture.pcap"), pkts)

# ---------------------------------------------------------------- sealed ground truth
truth = {"skew_seconds_workstation_ahead": SKEW, "archive_sha256": ARCHIVE_SHA, "archive_size": len(ARCHIVE),
         "upload_plaintext_bytes": UPLOAD_PLAIN, "inode_zip": ino_zip, "inode_xbel": ino_xbel,
         "zip_blocks": blocks_zip[:3] + ["..."] + blocks_zip[-2:],
         "events_true_utc": {k: v.isoformat() for k, v in EV.items()}}
(OUT / "scenario_ground_truth.json").write_text(json.dumps(truth, indent=2))
print(json.dumps(truth, indent=2))
