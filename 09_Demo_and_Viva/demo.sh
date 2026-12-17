#!/usr/bin/env bash
# Live demonstration - CCP-DF-2026-01 (about 8 minutes). Run from the package root:
#     bash 09_Demo_and_Viva/demo.sh
# Press Enter to move between steps. Needs: sleuthkit, foremost, hashdeep, tshark, sqlite3, python3.
export TZ=UTC LC_ALL=C
cd "$(dirname "$0")/.." || exit 1
IMG=03_Evidence/working/EX-01-W_LAB-WS07_working.dd
PCAP=03_Evidence/working/EX-02-W_netsensor_working.pcap
step() { echo; echo "================================================================"; echo "STEP $1: $2"; echo "================================================================"; }
pause() { read -r -p "[Enter] to continue..." _; }
run() { echo "\$ $*"; bash -c "$*" 2>&1 | grep -v 'Running as user "root"'; }

step 1 "Integrity verification - originals vs working copies"
run "sha256sum 03_Evidence/original/EX-01_LAB-WS07_disk.dd $IMG 03_Evidence/original/EX-02_netsensor_capture.pcap $PCAP"
run "cd 03_Evidence/working && sed 's#EX-01_LAB-WS07_disk.dd#EX-01-W_LAB-WS07_working.dd#; s#EX-02_netsensor_capture.pcap#EX-02-W_netsensor_working.pcap#' ../hash_records/hashdeep_known_EX-01_EX-02.txt > /tmp/known.txt && hashdeep -c sha256 -b -a -k /tmp/known.txt EX-01-W_LAB-WS07_working.dd EX-02-W_netsensor_working.pcap && echo 'hashdeep: Audit passed'"
pause

step 2 "Deleted archive - partition, deleted names, inode metadata, failed icat"
run "mmls $IMG"
run "fls -r -d -p -o 2048 $IMG"
run "istat -z UTC -o 2048 $IMG 44 | sed -n '1,20p'"
run "icat -r -o 2048 $IMG 44 | wc -c   # 0 bytes = metadata recovery fails on ext4"
pause

step 3 "Carving - unallocated space -> foremost -> hash vs reference"
run "blkls -o 2048 $IMG > /tmp/demo_unalloc.bin && rm -rf /tmp/demo_fm && foremost -q -t zip -i /tmp/demo_unalloc.bin -o /tmp/demo_fm >/dev/null; ls -l /tmp/demo_fm/zip/"
run "sha256sum /tmp/demo_fm/zip/*.zip; tr -d '\r' < 03_Evidence/original/EX-03c_archive_reference_record.csv | grep SHA-256"
pause

step 4 "Workstation artifacts - USB serial, shell history, browser history"
A=05_Recovered_and_Extracted/extracted
run "grep -E 'SerialNumber:|Mounted|disconnect' $A/EX-01-A3_kern.log.txt $A/EX-01-A2_syslog.txt"
run "tr -d '\r' < 03_Evidence/original/EX-03a_removable_media_register.csv"
run "paste -d' ' - - < $A/EX-01-A1_bash_history.txt | tail -9"
run "sqlite3 $A/EX-01-A5_places.sqlite \"SELECT datetime(v.visit_date/1000000,'unixepoch') AS ws_utc, p.url, p.title FROM moz_historyvisits v JOIN moz_places p ON p.id=v.place_id WHERE p.url LIKE '%dropzone%';\""
pause

step 5 "Network evidence - DNS, TLS SNI, upload volume"
run "tshark -r $PCAP -t ud -Y 'dns.qry.name contains \"dropzone\"' -T fields -e _ws.col.Time -e dns.flags.response -e dns.a"
run "tshark -r $PCAP -t ud -Y 'tls.handshake.extensions_server_name' -T fields -e _ws.col.Time -e ip.dst -e tls.handshake.extensions_server_name"
run "tshark -r $PCAP -Y 'tcp.stream==2 && ip.src==10.20.30.45' -T fields -e tcp.len | awk '{s+=\$1} END{print \"bytes sent to 203.0.113.50:\", s}'"
pause

step 6 "Correlation - measure clock offset, normalize one event by hand"
run "grep -E 'CRON|DHCPREQUEST for 10.20.30.45 on enp3s0 to 10.20.30.1' $A/EX-01-A2_syslog.txt"
run "tshark -r $PCAP -t ud -Y 'dhcp.id==0x3a7f21c4 && dhcp.option.dhcp==3' -T fields -e _ws.col.Time -e dhcp.id"
echo "  -> dhclient says 14:05:03.501 PKT = 09:05:03.501 UTC ; sensor says 08:58:16.503 UTC ; offset = +406.998 s (~407 s)"
run "echo 'cp command epoch 1795511692 (workstation) -> true UTC:'; date -u -d @\$((1795511692-407)) '+%F %T UTC'"
run "python3 -c \"import csv; [print(r[0].ljust(4), r[1].ljust(24), r[7][:95]) for r in csv.reader(open('06_Timeline/normalized_timeline.csv'))]\""
echo; echo "Demo complete: integrity verified, archive recovered, USB + upload correlated on one clock."
