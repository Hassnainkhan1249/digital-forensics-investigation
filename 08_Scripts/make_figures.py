#!/usr/bin/env python3
"""Renders annotated terminal captures (07_Screenshots/*.png) from the saved tool output in 04_Tool_Output.
Each figure shows the exact command and the relevant output lines; red boxes + notes mark the evidence."""
import re, sys, glob, subprocess
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

R = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
OUT = R / "07_Screenshots"; OUT.mkdir(exist_ok=True)
MONO = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 15)
MONOB = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf", 15)
SANS = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 19)
NOTE = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 14)
PROMPT = "examiner@forensic-lab:/cases/CCP-DF-2026-01$ "
W_CH = 128

def body(path, start=None, stop=None, grep=None, maxlines=40):
    lines = [l.rstrip("\n") for l in open(R / path, errors="replace") if not l.startswith("# ")]
    if grep: lines = [l for l in lines if re.search(grep, l)]
    return lines[start:stop][:maxlines]
def cmd_of(path):
    for l in open(R / path):
        if l.startswith("# Command: "): return l[11:].strip()
def short(c, n=W_CH - len(PROMPT)):
    c = c.replace("03_Evidence/working/", "").replace("05_Recovered_and_Extracted/", "")
    return c if len(c) <= n else c[: n - 3] + "..."

def render(name, title, blocks, marks):
    """blocks: list of (command, [lines]); marks: list of (regex, note)."""
    rows = []
    for c, ls in blocks:
        rows.append(("cmd", PROMPT + short(c)))
        rows += [("out", l[:W_CH].expandtabs(8)[:W_CH]) for l in ls]
        rows.append(("out", ""))
    lh, cw = 25, MONO.getlength("M")
    width = int(cw * W_CH) + 60 + 330; head = 46
    height = head + 30 + lh * len(rows) + 20
    im = Image.new("RGB", (width, height), "#1e1e1e"); d = ImageDraw.Draw(im)
    d.rectangle([0, 0, width, head], fill="#2d2d30")
    for i, col in enumerate(("#ff5f56", "#ffbd2e", "#27c93f")): d.ellipse([14 + i * 22, 16, 28 + i * 22, 30], fill=col)
    d.text((90, 12), title, font=SANS, fill="#ffffff")
    y = head + 15; boxes = []
    for kind, text in rows:
        d.text((24, y), text, font=MONOB if kind == "cmd" else MONO, fill="#7ec8ff" if kind == "cmd" else "#d4d4d4")
        if kind == "out":
            for rx, note in marks:
                if text and re.search(rx, text): boxes.append((y, len(text), note)); break
        y += lh
    used = set()
    for (yy, n, note) in boxes:
        x1 = 24 + cw * min(n, W_CH) + 6
        d.rectangle([18, yy - 3, x1, yy + lh - 3], outline="#ff3b30", width=2)
        if note and note not in used:
            used.add(note); nx = int(cw * W_CH) + 60
            d.line([x1, yy + lh // 2, nx - 6, yy + lh // 2], fill="#ff3b30", width=2)
            tw = 320; words = note.split(); lines_ = [""];
            for w_ in words:
                if NOTE.getlength(lines_[-1] + " " + w_) > tw - 16: lines_.append(w_)
                else: lines_[-1] = (lines_[-1] + " " + w_).strip()
            bh = 18 * len(lines_) + 4
            d.rectangle([nx - 6, yy - 2, nx - 6 + tw, yy - 2 + bh], fill="#ffeb3b", outline="#ff3b30", width=2)
            for k, ln in enumerate(lines_): d.text((nx + 2, yy + 1 + 18 * k), ln, font=NOTE, fill="#000000")
    im.save(OUT / name)
    print("wrote", name)

D, N, C, H = "04_Tool_Output/disk/", "04_Tool_Output/network/", "04_Tool_Output/correlation/", "03_Evidence/hash_records/"
f = lambda p: glob.glob(str(R / p))[0].replace(str(R) + "/", "")

render("Fig01_integrity_verification.png", "Figure 1 - EX-01/EX-02 working copies verified against originals (SHA-256, hashdeep)",
       [("sha256sum original/EX-01... working/EX-01-W... original/EX-02... working/EX-02-W...", body(H + "04_verify_working_vs_original.txt")),
        (cmd_of(H + "05_hashdeep_audit.txt"), body(H + "05_hashdeep_audit.txt", maxlines=12))],
       [(r"^MATCH", "Working copy hash = original hash"), (r"Audit passed", "hashdeep audit: both files matched known hashes"),
        (r"0f4628251cd1.*EX-01", "EX-01 SHA-256"), (r"10da3fb6536a.*EX-02", "EX-02 SHA-256")])
render("Fig02_partition_and_deleted_entries.png", "Figure 2 - Partition layout and deleted directory entries (mmls, fls -d)",
       [(cmd_of(D + "01_mmls_partitions.txt"), body(D + "01_mmls_partitions.txt")),
        ("fls -r -d -p -o 2048 EX-01-W_LAB-WS07_working.dd", [l.split("\t")[0] + "\t" + l.split("\t")[1] for l in body(D + "04_fls_deleted_entries.txt") if "\t" in l])],
       [(r"Linux \(0x83\)", "ext4 volume starts at sector 2048"), (r"ProjectHelios_Archive", "Deleted archive - inode 44"),
        (r"recently-used", "Deleted recent-files list - inode 27")])
render("Fig03_inode44_metadata_and_failed_icat.png", "Figure 3 - Deleted archive inode: times, size 0, no blocks; icat recovery unsuccessful",
       [(cmd_of(f(D + "05_istat_inode*_archive_deleted.txt")), body(f(D + "05_istat_inode*_archive_deleted.txt"))),
        ("icat -r -o 2048 EX-01-W_LAB-WS07_working.dd 44 > /tmp/icat_44.bin", body(f(D + "08_icat_recovery_attempt_inode*.txt"), grep="bytes|Result"))],
       [(r"^size: 0", "ext4 zeroed size + extents on delete"), (r"^Accessed", "atime = cp to USB (WS clock 09:14:52 = 09:08:05 true)"),
        (r"^Deleted", "dtime 09:22:49 WS = 09:16:02 UTC true"), (r"bytes recovered", "Metadata recovery failed - documented"),])
render("Fig04_carving_and_hash_match.png", "Figure 4 - Foremost carving of unallocated space; carved ZIP matches reference hash",
       [(cmd_of(D + "10_blkls_unallocated_extract.txt").split(";")[0], body(D + "10_blkls_unallocated_extract.txt", 0, 2)),
        ("foremost -v -t zip,pdf,jpg,png,doc -i /tmp/EX-01-W_unalloc.blkls -o /tmp/foremost_out", body(D + "11b_foremost_audit.txt", 10, 18)),
        ("sha256sum recovered/EX-01-R1_carved_00000008.zip  # compare with EX-03c", body(D + "12_carved_zip_hash_vs_reference.txt", 0, 3))],
       [(r"00000008.zip", "ZIP header found in unallocated space"), (r"RESULT: MATCH", "Bit-identical to archive in PI register (EX-03c)"),
        (r"^Reference", "")])
render("Fig05_xbel_fragment_unallocated.png", "Figure 5 - Deleted recently-used.xbel located in unallocated block 2580 (blkcalc / blkcat)",
       [("grep -a -b -o 'file:///media/labuser/KINGSTON/...' /tmp/EX-01-W_unalloc.blkls", body(D + "14_unallocated_keyword_search.txt", 0, 2)),
        ("blkcat -o 2048 EX-01-W_LAB-WS07_working.dd 2580", body(D + "15_blkcalc_blkcat_xbel_fragment.txt", grep=r"bookmark href|application name"))],
       [(r"KINGSTON/ProjectHelios_Archive.zip\" added", "Archive opened from the USB drive (File Roller) at 09:16:07 WS = 09:09:20 UTC"),
        (r"^724:", "Keyword hit in unallocated space"), (r"FileRoller", "")])
render("Fig06_usb_and_shell_history.png", "Figure 6 - USB device (kern.log) and command history (.bash_history, decoded epochs)",
       [("grep -E 'usb 2-1|sdb|udisksd' extracted/EX-01-A3_kern.log.txt extracted/EX-01-A2_syslog.txt",
         [l.split(":", 1)[1] if ":" in l else l for l in body(D + "19_log_search_usb_mount.txt", grep=r"kern.log.*(new Super|Product|Manufacturer|SerialNumber:|sdb1$|disconnect)|udisksd")]),
        ("decode extracted/EX-01-A1_bash_history.txt (HISTTIMEFORMAT epochs, workstation clock)", body(D + "17_bash_history_decoded.txt", 4, 13))],
       [(r"SerialNumber: 60A4", "Serial NOT in approved media register (EX-03a)"), (r"cp ~/Projects", "Archive copied to USB"),
        (r"rm -f ~/Projects", "Forced delete of the archive"), (r"rm -f ~/.local", "Recent-files trace removed"), (r"Mounted /dev/sdb1", "")])
render("Fig07_firefox_history.png", "Figure 7 - Firefox places.sqlite: visits to external file-sharing service",
       [("sqlite3 extracted/EX-01-A5_places.sqlite \"SELECT ... FROM moz_historyvisits JOIN moz_places ...\"",
         [l[:128] for l in body(D + "18_firefox_history_query.txt")])],
       [(r"dropzone-share.example/ ", "Typed visit to external upload site"), (r"hx7Q2Lw", "Share page titled with the archive file name")])
render("Fig08_network_dns_sni_volume.png", "Figure 8 - EX-02: DNS, TLS SNI and outbound volume to 203.0.113.50 (TShark)",
       [("tshark -r EX-02-W... -Y dns -T fields ...", body(N + "04_dns_queries.txt")),
        ("tshark -r EX-02-W... -Y 'tls.handshake.type==1' -T fields ... server_name", body(N + "05_tls_sni.txt")),
        ("tshark -r EX-02-W... -q -z conv,tcp,tcp.stream==2 ; sum tcp.len per direction", body(N + "09_dropzone_stream_volume.txt", 4, 13))],
       [(r"dropzone-share.example,203", "DNS lookup of upload site"), (r",dropzone-share.example$", "TLS ClientHello SNI"),
        (r"Client->server TCP payload", "2.44 MB sent = archive size + ~0.26 % overhead"), (r"1729 2532 kB", "")])
render("Fig09_clock_offset.png", "Figure 9 - Clock offset of LAB-WS07 measured from three anchor events",
       [("python3 -I 08_Scripts/correlate.py .   # writes 02_clock_offset_calculation.txt", body(C + "02_clock_offset_calculation.txt"))],
       [(r"offset:.*406.998", "Best anchor: same DHCP packet (xid) at both ends"), (r"Adopted correction", "Normalize: true UTC = WS UTC - 407 s"),
        (r"offset:.*406.802", ""), (r"offset:.*406.853", "")])
render("Fig10_exiftool_recovered.png", "Figure 10 - ExifTool metadata of documents inside the recovered archive",
       [("exiftool -G1 -a -s recovered/EX-01-R1_contents/Helios/docs/*",
         body(D + "13_exiftool_recovered_documents.txt", grep=r"========|\] (Title|Creator|Author|Keywords|CreateDate|ModifyDate|LastModifiedBy|Subject)\s"))],
       [(r"Keywords.*CONFIDENTIAL", "Classified CONFIDENTIAL in metadata"), (r"LastModifiedBy", "")])
