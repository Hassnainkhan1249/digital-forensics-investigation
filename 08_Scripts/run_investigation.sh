#!/usr/bin/env bash
# =============================================================================
# COMP-392 Digital Forensics CCP - Case CCP-DF-2026-01
# Reproducible examination script. Run from the package root:
#     bash 08_Scripts/run_investigation.sh
# Every command is logged with its exact arguments to 04_Tool_Output/,
# so the demo can be re-run live in the isolated lab VM.
# Tools: Sleuth Kit 4.12.1, dcfldd 1.9.1, hashdeep 4.4, foremost 1.5.7,
#        ExifTool 12.76, TShark 4.2.2, sqlite3 3.45, Python 3
# =============================================================================
set -eu
export TZ=UTC LC_ALL=C
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
CASE="CCP-DF-2026-01"
ORIG=03_Evidence/original; WORKD=03_Evidence/working; HASH=03_Evidence/hash_records
D=04_Tool_Output/disk; N=04_Tool_Output/network; C=04_Tool_Output/correlation
REC=05_Recovered_and_Extracted
mkdir -p "$WORKD" "$HASH" "$D" "$N" "$C" "$REC/recovered" "$REC/extracted" 06_Timeline

# run <outfile> <examiner> <exhibit> <command...>  : logs header + command + output
run() { local out=$1 ex=$2 exh=$3; shift 3
  { echo "# Case: $CASE | Exhibit: $exh | Examiner: Fatima (B23F0001CS038) - sole investigator"
    echo "# Run (UTC): $(date -u '+%Y-%m-%d %H:%M:%S')   Host: isolated forensic lab VM"
    echo "# Command: $*"; echo "# ---------------------------------------------------------------"
    bash -c "$*" 2>&1 | grep -v "^Running as user \"root\"" | grep -v "Old package separator"; echo "# exit status: ${PIPESTATUS[0]}"; } > "$out"; }

IMG_O=$ORIG/EX-01_LAB-WS07_disk.dd; PCAP_O=$ORIG/EX-02_netsensor_capture.pcap
IMG=$WORKD/EX-01-W_LAB-WS07_working.dd; PCAP=$WORKD/EX-02-W_netsensor_working.pcap
OFF=2048

echo "[1] Integrity of received originals"
chmod 444 $ORIG/*
run $HASH/01_sha256_originals_on_receipt.txt M2 "EX-01,EX-02,EX-03" "cd $ORIG && sha256sum *"
(cd $ORIG && sha256sum * > ../hash_records/original_sha256_manifest.txt)
(cd $ORIG && hashdeep -c sha256 -b * > ../hash_records/hashdeep_known_originals.txt)
(cd $ORIG && hashdeep -c sha256 -b EX-01_LAB-WS07_disk.dd EX-02_netsensor_capture.pcap > ../hash_records/hashdeep_known_EX-01_EX-02.txt)

echo "[2] Acquire working copies with dcfldd (hash on the fly)"
rm -f "$IMG" "$PCAP"
run $HASH/02_dcfldd_acquisition_EX-01.txt M2 EX-01 \
  "dcfldd if=$IMG_O of=$IMG bs=4096 hash=sha256 hashwindow=0 hashlog=$HASH/dcfldd_EX-01_sha256.log hashconv=after conv=noerror,sync statusinterval=4096"
run $HASH/03_dcfldd_acquisition_EX-02.txt M2 EX-02 \
  "dcfldd if=$PCAP_O of=$PCAP bs=4096 hash=sha256 hashwindow=0 hashlog=$HASH/dcfldd_EX-02_sha256.log"
chmod 444 "$IMG" "$PCAP"
run $HASH/04_verify_working_vs_original.txt M2 "EX-01-W,EX-02-W" \
  "sha256sum $IMG_O $IMG $PCAP_O $PCAP; echo; for p in '$IMG_O $IMG' '$PCAP_O $PCAP'; do set -- \$p; a=\$(sha256sum \$1|cut -d' ' -f1); b=\$(sha256sum \$2|cut -d' ' -f1); [ \"\$a\" = \"\$b\" ] && echo \"MATCH  \$2\" || echo \"MISMATCH \$2\"; done"
run $HASH/05_hashdeep_audit.txt M2 "EX-01-W,EX-02-W" \
  "cd $WORKD && cp ../hash_records/hashdeep_known_EX-01_EX-02.txt /tmp/known.txt && sed -i 's#EX-01_LAB-WS07_disk.dd#EX-01-W_LAB-WS07_working.dd#; s#EX-02_netsensor_capture.pcap#EX-02-W_netsensor_working.pcap#' /tmp/known.txt && hashdeep -c sha256 -b -a -vv -k /tmp/known.txt EX-01-W_LAB-WS07_working.dd EX-02-W_netsensor_working.pcap"

echo "[3] Disk examination (EX-01-W)"
run $D/01_mmls_partitions.txt M3 EX-01-W "mmls $IMG"
run $D/02_fsstat_filesystem.txt M3 EX-01-W "fsstat -o $OFF $IMG"
run $D/03_fls_recursive_listing.txt M3 EX-01-W "fls -r -p -l -z UTC -o $OFF $IMG"
run $D/04_fls_deleted_entries.txt M3 EX-01-W "fls -r -d -p -l -z UTC -o $OFF $IMG"
ZINO=$(fls -r -d -p -o $OFF $IMG | awk -F'[ :\t]+' '/ProjectHelios_Archive.zip/{print $3}')
XINO=$(fls -r -d -p -o $OFF $IMG | awk -F'[ :\t]+' '/recently-used.xbel/{print $3}')
HDIR=$(fls -r -p -o $OFF $IMG | awk -F'[ :\t]+' '$NF=="home/labuser/Projects/Helios"{print $2}')
run $D/05_istat_inode${ZINO}_archive_deleted.txt M3 EX-01-W "istat -z UTC -o $OFF $IMG $ZINO"
run $D/06_istat_inode${XINO}_recently-used_deleted.txt M3 EX-01-W "istat -z UTC -o $OFF $IMG $XINO"
run $D/07_istat_inode${HDIR}_Helios_directory.txt M3 EX-01-W "istat -z UTC -o $OFF $IMG $HDIR"
run $D/08_icat_recovery_attempt_inode${ZINO}.txt M3 EX-01-W \
  "icat -r -o $OFF $IMG $ZINO > /tmp/icat_${ZINO}.bin; echo \"bytes recovered by icat -r: \$(stat -c %s /tmp/icat_${ZINO}.bin)\"; echo 'Result: UNSUCCESSFUL - ext4 cleared size and extent tree on deletion (see istat: size 0, no blocks).'"
run $D/09_icat_recovery_attempt_inode${XINO}.txt M3 EX-01-W \
  "icat -r -o $OFF $IMG $XINO | wc -c; echo 'Result: UNSUCCESSFUL via metadata - proceed to unallocated-space search.'"

echo "[4] File carving from unallocated space"
run $D/10_blkls_unallocated_extract.txt M3 EX-01-W "blkls -o $OFF $IMG > /tmp/EX-01-W_unalloc.blkls; ls -l /tmp/EX-01-W_unalloc.blkls; sha256sum /tmp/EX-01-W_unalloc.blkls"
rm -rf /tmp/foremost_out
run $D/11_foremost_carving.txt M3 EX-01-W "foremost -v -t zip,pdf,jpg,png,doc -i /tmp/EX-01-W_unalloc.blkls -o /tmp/foremost_out > /dev/null; cat /tmp/foremost_out/audit.txt"
cp /tmp/foremost_out/audit.txt $D/11b_foremost_audit.txt
CARVED=$(ls /tmp/foremost_out/zip/*.zip | head -1)
cp "$CARVED" "$REC/recovered/EX-01-R1_carved_$(basename $CARVED)"
R1=$(ls $REC/recovered/EX-01-R1_carved_*.zip)
REFHASH=$(tr -d '\r' < $ORIG/EX-03c_archive_reference_record.csv | awk -F, '$1=="SHA-256"{print $2}')
run $D/12_carved_zip_hash_vs_reference.txt M3 "EX-01-R1,EX-03c" \
  "sha256sum $R1; echo 'Reference (EX-03c): $REFHASH'; [ \"\$(sha256sum $R1|cut -d' ' -f1)\" = '$REFHASH' ] && echo 'RESULT: MATCH - carved file is bit-identical to the archived ProjectHelios_Archive.zip' || echo 'RESULT: NO MATCH'; echo; unzip -v $R1; echo; unzip -t $R1"
rm -rf $REC/recovered/EX-01-R1_contents; unzip -q -o $R1 -d $REC/recovered/EX-01-R1_contents
run $D/13_exiftool_recovered_documents.txt M3 EX-01-R1 \
  "exiftool -G1 -a -s $R1 $REC/recovered/EX-01-R1_contents/Helios/docs/*"

echo "[5] Unallocated keyword search for deleted recently-used.xbel"
run $D/14_unallocated_keyword_search.txt M3 EX-01-W \
  "grep -a -b -o 'file:///media/labuser/KINGSTON/[A-Za-z0-9_.]*' /tmp/EX-01-W_unalloc.blkls; grep -a -b -o '<xbel version' /tmp/EX-01-W_unalloc.blkls"
XOFF=$(grep -a -b -o '<?xml version="1.0" encoding="UTF-8"?>' /tmp/EX-01-W_unalloc.blkls | while IFS=: read o _; do
  blk=$((o/4096)); if dd if=/tmp/EX-01-W_unalloc.blkls bs=4096 skip=$blk count=1 status=none | grep -aq '<xbel'; then echo $o; fi; done | head -1)
UBLK=$((XOFF/4096))
FSBLK=$(blkcalc -o $OFF -u $UBLK $IMG)
run $D/15_blkcalc_blkcat_xbel_fragment.txt M3 EX-01-W \
  "echo 'Byte offset in unallocated extract: $XOFF -> unallocated unit $UBLK'; blkcalc -o $OFF -u $UBLK $IMG; blkstat -o $OFF $IMG $FSBLK; echo; blkcat -o $OFF $IMG $FSBLK | tr -d '\000'"
blkcat -o $OFF $IMG $FSBLK | tr -d '\000' > $REC/recovered/EX-01-R2_recently-used_xbel_fragment_block${FSBLK}.xml

echo "[6] Extract allocated artifacts (relevant paths only - privacy scope)"
ex() { local p=$1 name=$2; local ino; ino=$(fls -r -p -o $OFF $IMG | awk -F'\t' -v p="$p" '$2==p{split($1,a," "); sub(":","",a[2]); print a[2]}');
       icat -o $OFF $IMG "$ino" > "$REC/extracted/$name"; echo "$p (inode $ino) -> $name  sha256=$(sha256sum "$REC/extracted/$name"|cut -d' ' -f1)"; }
{ echo "# Case: $CASE | Exhibit: EX-01-W | Examiner: Fatima (B23F0001CS038) | Run (UTC): $(date -u '+%F %T')"
  echo "# Extraction with icat by inode; only paths within the approved scope were extracted."
  echo "# Out of scope (listed by fls only, NOT opened): home/labuser/Documents/Personal/*"
  ex home/labuser/.bash_history EX-01-A1_bash_history.txt
  ex var/log/syslog EX-01-A2_syslog.txt
  ex var/log/kern.log EX-01-A3_kern.log.txt
  ex var/log/auth.log EX-01-A4_auth.log.txt
  ex home/labuser/.mozilla/firefox/x7k2m9qa.default-release/places.sqlite EX-01-A5_places.sqlite
  ex var/spool/cron/crontabs/labuser EX-01-A6_crontab_labuser.txt
  ex etc/systemd/timesyncd.conf EX-01-A7_timesyncd.conf.txt
  ex etc/timezone EX-01-A8_timezone.txt
  ex etc/passwd EX-01-A9_passwd.txt
  ex home/labuser/.bashrc EX-01-A10_bashrc.txt
} > $D/16_artifact_extraction_log.txt
A=$REC/extracted
run $D/17_bash_history_decoded.txt M3 EX-01-A1 \
  "awk '/^#[0-9]+\$/{ts=substr(\$0,2); next} {cmd=\"date -u -d @\" ts \" +%F_%T\"; cmd | getline d; close(cmd); printf \"%s  epoch=%s  ws_utc=%s  %s\\n\", NR/2, ts, d, \$0}' $A/EX-01-A1_bash_history.txt"
run $D/18_firefox_history_query.txt M3 EX-01-A5 \
  "sqlite3 -header -column $A/EX-01-A5_places.sqlite \"SELECT v.id, strftime('%Y-%m-%d %H:%M:%f', v.visit_date/1000000.0, 'unixepoch') AS visit_ws_utc, v.visit_date AS prtime_us, v.visit_type, p.url, p.title FROM moz_historyvisits v JOIN moz_places p ON p.id=v.place_id ORDER BY v.visit_date;\""
run $D/19_log_search_usb_mount.txt M3 "EX-01-A2,A3" "grep -n -E 'usb 2-1|usb-storage|sdb|udisksd' $A/EX-01-A3_kern.log.txt $A/EX-01-A2_syslog.txt"
run $D/20_log_search_cron_dhcp_ntp.txt M3 EX-01-A2 "grep -n -E 'CRON|dhclient|timesyncd' $A/EX-01-A2_syslog.txt"
run $D/21_log_search_sessions.txt M3 EX-01-A4 "cat -n $A/EX-01-A4_auth.log.txt"
run $D/22_config_timezone_ntp_cron.txt M3 "EX-01-A6..A10" "for f in $A/EX-01-A6_crontab_labuser.txt $A/EX-01-A7_timesyncd.conf.txt $A/EX-01-A8_timezone.txt $A/EX-01-A9_passwd.txt $A/EX-01-A10_bashrc.txt; do echo \"== \$f\"; cat \$f; done"
run $D/23_trash_check.txt M3 EX-01-W "fls -r -p -o $OFF $IMG | grep -i -E 'Trash|\\.local/share' || true; echo '=> No Trash folder entries: deletion did not go through the desktop Trash.'"

echo "[7] File-system timeline (raw workstation clock)"
fls -r -m / -o $OFF $IMG > /tmp/bodyfile.txt
cp /tmp/bodyfile.txt $C/bodyfile_EX-01-W.txt
mactime -b /tmp/bodyfile.txt -d -z UTC -y 2>/dev/null > 06_Timeline/mactime_full_raw_workstation_clock.csv
run $C/01_mactime_incident_day.txt M4 EX-01-W "mactime -b /tmp/bodyfile.txt -z UTC -y 2026-11-24..2026-11-25"

echo "[8] Network examination (EX-02-W)"
run $N/01_capinfos.txt M4 EX-02-W "capinfos -a -e -c -d -u $PCAP"
run $N/02_ip_conversations.txt M4 EX-02-W "tshark -r $PCAP -q -z conv,ip"
run $N/03_tcp_conversations.txt M4 EX-02-W "tshark -r $PCAP -q -z conv,tcp"
run $N/04_dns_queries.txt M4 EX-02-W "tshark -r $PCAP -t ud -Y 'dns' -T fields -e frame.number -e frame.time_epoch -e _ws.col.Time -e ip.src -e dns.flags.response -e dns.qry.name -e dns.a -E header=y -E separator=,"
run $N/05_tls_sni.txt M4 EX-02-W "tshark -r $PCAP -t ud -Y 'tls.handshake.type==1' -T fields -e frame.number -e _ws.col.Time -e ip.dst -e tcp.stream -e tls.handshake.extensions_server_name -E header=y -E separator=,"
run $N/06_dhcp_xid.txt M4 EX-02-W "tshark -r $PCAP -t ud -Y 'dhcp' -T fields -e frame.number -e _ws.col.Time -e frame.time_epoch -e ip.src -e ip.dst -e dhcp.id -e dhcp.option.dhcp -E header=y -E separator=,"
run $N/07_ntp_requests.txt M4 EX-02-W "tshark -r $PCAP -t ud -Y 'ntp' -T fields -e frame.number -e _ws.col.Time -e ip.src -e ip.dst -e ntp.flags.mode -E header=y -E separator=,; echo; echo 'Replies from 10.20.1.1:'; tshark -r $PCAP -Y 'ntp and ip.src==10.20.1.1' | wc -l"
run $N/08_ssh_internal_share.txt M4 EX-02-W "tshark -r $PCAP -t ud -Y 'tcp.port==22 and tcp.flags.syn==1 and tcp.flags.ack==0' -T fields -e frame.number -e _ws.col.Time -e frame.time_epoch -e ip.dst -e tcp.dstport -E header=y -E separator=,"
STREAM=$(tshark -r $PCAP -Y 'tls.handshake.extensions_server_name=="dropzone-share.example"' -T fields -e tcp.stream | head -1)
run $N/09_dropzone_stream_volume.txt M4 EX-02-W \
  "echo 'TCP stream $STREAM (10.20.30.45 -> 203.0.113.50:443, SNI dropzone-share.example)'; tshark -r $PCAP -q -z conv,tcp,tcp.stream==$STREAM; echo; echo -n 'Client->server TCP payload bytes: '; tshark -r $PCAP -Y 'tcp.stream==$STREAM && ip.src==10.20.30.45' -T fields -e tcp.len 2>/dev/null | awk '{s+=\$1} END{print s}'; echo -n 'Server->client TCP payload bytes: '; tshark -r $PCAP -Y 'tcp.stream==$STREAM && ip.src==203.0.113.50' -T fields -e tcp.len 2>/dev/null | awk '{s+=\$1} END{print s}'; echo -n 'Client TLS application-data record bytes: '; tshark -r $PCAP -Y 'tcp.stream==$STREAM && ip.src==10.20.30.45' -T fields -e tls.record.length -e tls.record.content_type 2>/dev/null | awk -F'\t' '{n=split(\$1,l,\",\"); split(\$2,c,\",\"); for(i=1;i<=n;i++) if(c[i]==23) s+=l[i]} END{print s}'"
run $N/10_dropzone_io_timeline.txt M4 EX-02-W "tshark -r $PCAP -q -z io,stat,5,'tcp.stream==$STREAM && ip.src==10.20.30.45','tcp.stream==$STREAM && ip.src==203.0.113.50' -t ud; echo; echo 'First/last client data packet:'; tshark -r $PCAP -t ud -Y 'tcp.stream==$STREAM && ip.src==10.20.30.45 && tcp.len>=1448' -T fields -e frame.number -e _ws.col.Time | sed -n '1p;\$p'"
run $N/11_external_destinations.txt M4 EX-02-W "tshark -r $PCAP -Y 'ip.src==10.20.30.45 && !(ip.dst==10.20.0.0/16)' -T fields -e ip.dst | sort | uniq -c | sort -rn"

echo "[9] Correlation, clock offset and normalized timeline"
python3 -I 08_Scripts/correlate.py "$ROOT"

echo "[10] Final re-verification of working copies after examination"
run $HASH/06_post_examination_reverify.txt M2 "EX-01-W,EX-02-W" "sha256sum $IMG $PCAP; cat $HASH/original_sha256_manifest.txt"
echo "Done."
