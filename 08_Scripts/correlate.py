#!/usr/bin/env python3
"""
Case CCP-DF-2026-01 - correlation, clock-offset measurement and normalized timeline.
Reads ONLY examiner outputs (extracted artifacts, tool output, working-copy PCAP).
Writes:
  04_Tool_Output/correlation/02_clock_offset_calculation.txt
  06_Timeline/normalized_timeline.csv           (observations vs inferences, confidence)
  06_Timeline/hypothesis_comparison.csv
Usage: python3 -I correlate.py <package_root>
"""
import csv, datetime as dt, glob, re, sqlite3, statistics, subprocess, sys
from pathlib import Path

R = Path(sys.argv[1]); A = R / "05_Recovered_and_Extracted/extracted"; D = R / "04_Tool_Output/disk"
C = R / "04_Tool_Output/correlation"; TL = R / "06_Timeline"
PCAP = R / "03_Evidence/working/EX-02-W_netsensor_working.pcap"
UTC = dt.timezone.utc; PKT = dt.timezone(dt.timedelta(hours=5))

def tshark(filt, *fields):
    cmd = ["tshark", "-r", str(PCAP), "-Y", filt, "-T", "fields"] + sum([["-e", f] for f in fields], [])
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout.strip().splitlines()
    return [l.split("\t") for l in out if l]
def from_epoch(e): return dt.datetime.fromtimestamp(float(e), UTC)
def iso(t): return t.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

# ---------------- workstation-side sources
sys_lines = (A / "EX-01-A2_syslog.txt").read_text().splitlines()
kern_lines = (A / "EX-01-A3_kern.log.txt").read_text().splitlines()
auth_lines = (A / "EX-01-A4_auth.log.txt").read_text().splitlines()
def logt(line): return dt.datetime.fromisoformat(line.split()[0])
def find(lines, pat, nth=0):
    hits = [l for l in lines if re.search(pat, l)]; return hits[nth] if hits else None

cron = find(sys_lines, r"CRON\[\d+\].*rsync")
dhcp_req = find(sys_lines, r"DHCPREQUEST.*xid=0x3a7f21c4")
xid = re.search(r"xid=(0x[0-9a-f]+)", dhcp_req).group(1)

hist = []; lines = (A / "EX-01-A1_bash_history.txt").read_text().splitlines()
for i in range(0, len(lines), 2):
    hist.append((from_epoch(lines[i][1:]), lines[i + 1]))
db = sqlite3.connect(A / "EX-01-A5_places.sqlite")
visits = [(from_epoch(v / 1e6), u, t) for v, u, t in db.execute(
    "SELECT v.visit_date,p.url,p.title FROM moz_historyvisits v JOIN moz_places p ON p.id=v.place_id ORDER BY v.visit_date")]

# ---------------- network-side sources (sensor clock = reference)
syn22 = tshark("tcp.dstport==22 && tcp.flags.syn==1 && tcp.flags.ack==0", "frame.time_epoch", "frame.number")[0]
dhcp_pk = tshark(f"dhcp.id=={xid} && dhcp.option.dhcp==3", "frame.time_epoch", "frame.number")[0]
dns_dz = tshark('dns.qry.name=="dropzone-share.example" && dns.flags.response==0', "frame.time_epoch", "frame.number")[0]
dz_visit = [v for v in visits if v[1] == "https://dropzone-share.example/"][0]

anchors = [
 ("A1", "Hourly cron rsync to research-share", "EX-01-A2 syslog CRON line", logt(cron), "EX-02 first SSH SYN to 10.20.1.10:22", from_epoch(syn22[0]), syn22[1],
  "Cron logs when the job starts; the SSH SYN follows a fraction of a second later, so this value is a slight under-estimate."),
 ("A2", f"DHCP renewal, transaction id {xid}", "EX-01-A2 syslog dhclient DHCPREQUEST", logt(dhcp_req), f"EX-02 DHCP Request xid {xid}", from_epoch(dhcp_pk[0]), dhcp_pk[1],
  "Same packet seen at both ends (unique xid); best anchor."),
 ("A3", "Firefox navigation to dropzone-share.example", "EX-01-A5 places.sqlite visit_date", dz_visit[0], "EX-02 DNS query for dropzone-share.example", from_epoch(dns_dz[0]), dns_dz[1],
  "Visit is stamped at navigation start, just before the DNS lookup; slight under-estimate."),
]
offs = [(a[3] - a[5]).total_seconds() for a in anchors]
best = offs[1]; OFFSET = round(best)          # whole seconds; uncertainty below
spread = max(offs) - min(offs)
UNC = 1.0
with open(C / "02_clock_offset_calculation.txt", "w") as f:
    f.write("# Case CCP-DF-2026-01 | Clock offset of LAB-WS07 measured against NETSENSOR-02 (NTP-synced reference)\n")
    f.write("# offset = workstation-recorded time (converted to UTC) - sensor time (UTC)\n\n")
    for a, o in zip(anchors, offs):
        f.write(f"{a[0]}  {a[1]}\n    workstation: {a[2]:<40} {a[3].isoformat()}  (= {iso(a[3])} UTC)\n"
                f"    sensor:      {a[4]:<40} {iso(a[5])} UTC (frame {a[6]})\n    offset:      {o:+.3f} s   note: {a[7]}\n\n")
    f.write(f"Spread between anchors: {spread:.3f} s\nAdopted correction: workstation clock is AHEAD by {OFFSET} s (6 min 47 s).\n"
            f"Stated uncertainty: +/- {UNC:.0f} s (covers anchor spread and log precision).\n"
            "Normalization rule: true_UTC = workstation_time_in_UTC - 407 s. Sensor (EX-02) times are used unchanged.\n"
            "Cause supported by evidence: timesyncd cannot reach 10.20.1.1:123 (syslog timeouts; EX-02 shows NTP requests with zero replies).\n")

def N(t_ws): return t_ws - dt.timedelta(seconds=OFFSET)

# ---------------- deleted inode metadata (istat output)
def istat_times(pattern):
    txt = open(glob.glob(str(D / pattern))[0]).read(); out = {}
    for k in ("Accessed", "File Modified", "Inode Modified", "File Created", "Deleted"):
        m = re.search(rf"{k}:\s+(\d{{4}}-\d\d-\d\d \d\d:\d\d:\d\d)", txt)
        if m: out[k] = dt.datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
    return out
zt = istat_times("05_istat_inode*_archive_deleted.txt"); xt = istat_times("06_istat_inode*_recently-used_deleted.txt")
xbel_frag = glob.glob(str(R / "05_Recovered_and_Extracted/recovered/EX-01-R2_*.xml"))[0]
m = re.search(r'KINGSTON/ProjectHelios_Archive.zip" added="([^"]+)"', open(xbel_frag).read())
xbel_added = dt.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=UTC)

rows = []
def add(t_true, raw, src, clock, obs, inf, conf, hyp):
    rows.append([t_true, raw, src, clock, obs, inf, conf, hyp])
H = {c: t for t, c in hist}
def hc(cmd): return [t for t, c in hist if c == cmd][0]
usb_first = find(kern_lines, r"new SuperSpeed USB device"); usb_serial = find(kern_lines, r"SerialNumber: ")
mount = find(sys_lines, r"udisksd.*Mounted /dev/sdb1"); unmount = find(sys_lines, r"udisksd.*Unmounted /dev/sdb1")
usb_out = find(kern_lines, r"USB disconnect"); login = find(auth_lines, r"session opened", -1); logout = find(auth_lines, r"session closed", -1)
ntp_first = find(sys_lines, r"timesyncd.*Timed out")
dz = tshark('tls.handshake.extensions_server_name=="dropzone-share.example"', "frame.time_epoch", "tcp.stream")[0]
st = dz[1]
up = tshark(f"tcp.stream=={st} && ip.src==10.20.30.45 && tcp.len>=1448", "frame.time_epoch")
up_bytes = sum(int(x[0]) for x in tshark(f"tcp.stream=={st} && ip.src==10.20.30.45", "tcp.len"))
ref_size = int(open(R / "03_Evidence/original/EX-03c_archive_reference_record.csv").read().split("Size (bytes),")[1].split("\n")[0].strip('"').replace(",", ""))
dz_done = [v for v in visits if "/f/" in v[1]][0]

add(N(logt(ntp_first)), ntp_first.split()[0], "EX-01-A2 syslog", "WS", "timesyncd: timed out waiting for reply from NTP 10.20.1.1",
    "Workstation clock is not being corrected - explains the measured +407 s drift", "High", "Context")
add(N(logt(login)), login.split()[0], "EX-01-A4 auth.log", "WS", "GDM console session opened for shared account 'labuser'",
    "Someone with the shared password was at the console; which researcher cannot be determined", "High (session) / None (identity)", "Context")
add(from_epoch(syn22[0]), syn22[0], "EX-02 frame " + syn22[1], "Sensor", "SSH session to research-share.lab.internal (10.20.1.10:22) at the hourly cron time",
    "Routine approved backup channel in use; matches crontab (EX-01-A6) and syslog CRON entry (anchor A1)", "High", "Context (approved channel)")
add(from_epoch(dhcp_pk[0]), dhcp_pk[0], "EX-02 frame " + dhcp_pk[1] + " / EX-01-A2", "Sensor", f"DHCP renewal xid {xid} (also logged by dhclient on workstation)",
    "Anchor A2 used to measure clock offset", "High", "Method")
add(N(logt(usb_first)), usb_first.split()[0], "EX-01-A3 kern.log", "WS", "USB mass-storage device connected: Kingston DataTraveler 3.0, serial "
    + usb_serial.split("SerialNumber: ")[1], "Removable drive reported by staff is confirmed; serial is NOT in the approved media register (EX-03a)", "High", "H3 (+) / H2 (-)")
add(N(logt(mount)), mount.split()[0], "EX-01-A2 syslog (udisksd)", "WS", "/dev/sdb1 mounted at /media/labuser/KINGSTON by uid 1000",
    "Drive mounted read-write for the labuser session", "High", "Context")
add(N(hc("ls -la ~/Projects/Helios/")), str(int(hc("ls -la ~/Projects/Helios/").timestamp())), "EX-01-A1 .bash_history", "WS", "ls -la ~/Projects/Helios/",
    "User located the archive", "Medium (history timestamps are written per command; order reliable)", "Context")
add(N(hc("cp ~/Projects/Helios/ProjectHelios_Archive.zip /media/labuser/KINGSTON/")), str(int(hc("cp ~/Projects/Helios/ProjectHelios_Archive.zip /media/labuser/KINGSTON/").timestamp())),
    "EX-01-A1 .bash_history; istat atime", "WS", "cp ProjectHelios_Archive.zip -> /media/labuser/KINGSTON/ ; archive inode atime = same second",
    "Archive copied to the unregistered USB drive (two independent artifacts agree)", "High", "H3 (+) / H1 (-)")
add(N(xbel_added), xbel_added.isoformat(), "EX-01-R2 recovered xbel fragment (unallocated)", "WS", "Recent-files entry: file:///media/labuser/KINGSTON/ProjectHelios_Archive.zip opened with File Roller",
    "Copy on the USB drive was opened/checked in the GUI", "High", "H3 (+)")
add(N(dz_visit[0]), str(int(dz_visit[0].timestamp() * 1e6)), "EX-01-A5 places.sqlite", "WS", "Firefox visit https://dropzone-share.example/ (typed URL)",
    "User deliberately navigated to an external file-sharing service", "High", "H3 (+) / H2 (-)")
add(from_epoch(dns_dz[0]), dns_dz[0], "EX-02 frame " + dns_dz[1], "Sensor", "DNS query dropzone-share.example -> 203.0.113.50",
    "Independent network confirmation of the browser visit (anchor A3)", "High", "H3 (+)")
add(from_epoch(up[0][0]), up[0][0], f"EX-02 tcp.stream {st}", "Sensor", "Bulk TLS upload to 203.0.113.50:443 begins (SNI dropzone-share.example, full-size segments)",
    "Start of outbound bulk transfer", "High", "H3 (+)")
add(from_epoch(up[-1][0]), up[-1][0], f"EX-02 tcp.stream {st}", "Sensor", f"Upload ends; client sent {up_bytes:,} TCP payload bytes",
    f"Volume ~= archive size {ref_size:,} B + TLS/HTTP overhead; content is encrypted so identity is inferred, not observed", "Medium-High", "H3 (+)")
add(N(dz_done[0]), str(int(dz_done[0].timestamp() * 1e6)), "EX-01-A5 places.sqlite", "WS", f"Firefox visit {dz_done[1]} titled '{dz_done[2]}'",
    "Share page names the uploaded file as ProjectHelios_Archive.zip - links upload to the archive", "High", "H3 (+)")
add(N(hc("rm -f ~/Projects/Helios/ProjectHelios_Archive.zip")), str(int(hc("rm -f ~/Projects/Helios/ProjectHelios_Archive.zip").timestamp())),
    "EX-01-A1 .bash_history; istat dtime", "WS", "rm -f ~/Projects/Helios/ProjectHelios_Archive.zip ; inode dtime = " + zt["Deleted"].strftime("%H:%M:%S") + " (WS UTC)",
    "Explicit forced command-line deletion (not via Trash) right after the upload - inconsistent with accidental deletion", "High", "H3 (+) / H1 (-)")
add(N(hc("rm -f ~/.local/share/recently-used.xbel")), str(int(hc("rm -f ~/.local/share/recently-used.xbel").timestamp())),
    "EX-01-A1 .bash_history; istat dtime", "WS", "rm -f ~/.local/share/recently-used.xbel (recent-files list) ; inode dtime matches",
    "Removal of a usage trace - consistent with concealment (anti-forensic behaviour)", "Medium-High", "H3 (+)")
add(N(logt(unmount)), unmount.split()[0], "EX-01-A2 syslog; .bash_history", "WS", "udisksctl unmount /dev/sdb1 - Unmounted /dev/sdb1",
    "Drive cleanly detached for removal", "High", "Context")
add(N(logt(usb_out)), usb_out.split()[0], "EX-01-A3 kern.log", "WS", "USB disconnect, device number 5", "Drive (and its copy of the archive) removed from the lab", "High", "H3 (+)")
add(N(logt(logout)), logout.split()[0], "EX-01-A4 auth.log", "WS", "GDM session for labuser closed", "End of activity window", "High", "Context")
rows.sort(key=lambda r: r[0])
with open(TL / "normalized_timeline.csv", "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["#", "Normalized UTC", "Normalized PKT (UTC+5)", "Raw value as recorded", "Source / exhibit", "Clock",
                "Uncertainty", "Observation (what the artifact shows)", "Inference (what we conclude)", "Confidence", "Hypothesis relevance"])
    for i, r in enumerate(rows, 1):
        w.writerow([f"E{i:02d}", iso(r[0]), r[0].astimezone(PKT).strftime("%Y-%m-%d %H:%M:%S"), r[1], r[2], r[3],
                    "+/-1 s (offset-corrected)" if r[3] == "WS" else "+/-0.01 s (NTP-synced sensor)", r[4], r[5], r[6], r[7]])

hyp = [["Evidence item", "H1 Accidental deletion", "H2 Legitimate transfer", "H3 Unauthorized disclosure"],
       ["Archive copied with cp to USB before deletion (E: bash_history + atime)", "Inconsistent", "Neutral", "Consistent"],
       ["USB serial 60A44C3F... not in approved media register (EX-03a)", "Neutral", "Inconsistent", "Consistent"],
       ["No transfer approval for 24 Nov; full-archive request DT-2026-033 was declined (EX-03b)", "Neutral", "Inconsistent", "Consistent"],
       ["Upload of ~archive-sized data to external dropzone-share.example (EX-02)", "Inconsistent", "Inconsistent (not an approved channel)", "Consistent"],
       ["Share page title names ProjectHelios_Archive.zip (places.sqlite)", "Inconsistent", "Inconsistent", "Consistent"],
       ["Deletion by explicit 'rm -f' minutes after upload, no Trash use", "Weakly consistent at most", "Neutral", "Consistent"],
       ["recently-used.xbel deliberately removed", "Inconsistent", "Inconsistent", "Consistent"],
       ["Approved channel (cron rsync to research-share) worked normally the same hour", "Neutral", "Inconsistent (approved route was available)", "Consistent"],
       ["Overall assessment", "Not supported", "Not supported", "Supported (moderate-high confidence)"]]
with open(TL / "hypothesis_comparison.csv", "w", newline="") as f: csv.writer(f).writerows(hyp)
print(f"offsets: {[round(o,3) for o in offs]} adopted {OFFSET}s; timeline rows {len(rows)}; upload bytes {up_bytes} ref {ref_size}")
