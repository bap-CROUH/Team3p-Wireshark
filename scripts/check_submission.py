#!/usr/bin/env python3
"""
check_submission.py — Automated inspection, repo audit, and submission ZIP verifier
for Team3p-Wireshark (Project 2: Wireshark — DNS, SMTP & Traceroute Analysis).

Subcommands:
  inspect <file.pcapng>      Read-only summary of a capture using tshark.
  check-repo                 Audit Package/, docs/screenshots/, docs/console_logs/, docs/report/.
  verify-zip <archive.zip>   Strictly verify submission ZIP against Project 2 rules.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple


# ---------------------------------------------------------------------------
# Console & ANSI Helpers (Windows-safe UTF-8)
# ---------------------------------------------------------------------------

def configure_console() -> bool:
    """Ensure UTF-8 output on Windows console and enable ANSI colors if supported."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    if not sys.stdout.isatty():
        return False

    if os.name == "nt":
        try:
            import ctypes
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
                if kernel32.SetConsoleMode(handle, mode.value | 0x0004):
                    return True
        except Exception:
            return False
        return False
    return True


USE_COLOR = configure_console()


def c_text(text: str, code: str) -> str:
    if not USE_COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"


def badge_pass(msg: str) -> str:
    return f"{c_text('[PASS]', '1;32')} {msg}"


def badge_warn(msg: str) -> str:
    return f"{c_text('[WARN]', '1;33')} {msg}"


def badge_fail(msg: str) -> str:
    return f"{c_text('[FAIL]', '1;31')} {msg}"


def badge_info(msg: str) -> str:
    return f"{c_text('[INFO]', '1;36')} {msg}"


def print_header(title: str) -> None:
    line = "=" * max(64, len(title) + 4)
    print(c_text(line, "1;34"))
    print(c_text(f"  {title}", "1;34"))
    print(c_text(line, "1;34"))


def print_table(headers: Sequence[str], rows: Sequence[Sequence[str]], max_col_width: int = 56) -> None:
    """Render a clean fixed-width ASCII/UTF-8 table."""
    if not rows:
        return
    num_cols = len(headers)
    widths = [len(h) for h in headers]
    norm_rows: List[List[str]] = []
    for row in rows:
        norm = []
        for idx in range(num_cols):
            val = str(row[idx]) if idx < len(row) else ""
            if len(val) > max_col_width:
                val = val[: max_col_width - 3] + "..."
            norm.append(val)
            if len(val) > widths[idx]:
                widths[idx] = len(val)
        norm_rows.append(norm)

    sep = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    fmt = "| " + " | ".join(f"{{:<{w}}}" for w in widths) + " |"
    print(sep)
    print(c_text(fmt.format(*headers), "1;37"))
    print(sep)
    for r in norm_rows:
        print(fmt.format(*r))
    print(sep)


# ---------------------------------------------------------------------------
# Capture Magic Byte Validation & tshark Discovery
# ---------------------------------------------------------------------------

VALID_CAPTURE_MAGICS = {
    b"\x0a\x0d\x0d\x0a": "pcapng",
    b"\xd4\xc3\xb2\xa1": "pcap (little-endian)",
    b"\xa1\xb2\xc3\xd4": "pcap (big-endian)",
    b"\x4d\x3c\xb2\xa1": "pcap-ns (little-endian)",
    b"\xa1\xb2\x3c\x4d": "pcap-ns (big-endian)",
}


def detect_capture_magic(header: bytes) -> Optional[str]:
    if len(header) < 4:
        return None
    return VALID_CAPTURE_MAGICS.get(header[:4])


def find_tshark() -> Optional[str]:
    found = shutil.which("tshark")
    if found:
        return found
    candidates = [
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
    ]
    for cand in candidates:
        if os.path.isfile(cand):
            return cand
    return None


def run_tshark_fields(
    tshark_path: str,
    pcap_path: Path,
    fields: Sequence[str],
    display_filter: Optional[str] = None,
    relative_seq: bool = False,
) -> List[List[str]]:
    """Run tshark in read-only mode and return rows split by tab."""
    cmd: List[str] = [tshark_path, "-r", str(pcap_path), "-n"]
    if relative_seq:
        cmd.extend(["-o", "tcp.relative_sequence_numbers:TRUE"])
    if display_filter:
        cmd.extend(["-Y", display_filter])
    cmd.extend(["-T", "fields", "-E", "separator=\t"])
    for f in fields:
        cmd.extend(["-e", f])

    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.strip() or f"tshark exited with code {proc.returncode}"
        raise RuntimeError(err)

    rows: List[List[str]] = []
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < len(fields):
            parts.extend([""] * (len(fields) - len(parts)))
        rows.append(parts[: len(fields)])
    return rows


# ---------------------------------------------------------------------------
# Subcommand 1: inspect <file.pcapng>
# ---------------------------------------------------------------------------

DNS_TYPE_MAP: Dict[str, str] = {
    "1": "A",
    "2": "NS",
    "5": "CNAME",
    "6": "SOA",
    "12": "PTR",
    "15": "MX",
    "16": "TXT",
    "28": "AAAA",
    "33": "SRV",
    "65": "HTTPS",
    "255": "ANY",
}

DNS_RCODE_MAP: Dict[str, str] = {
    "0": "0 (NOERROR)",
    "1": "1 (FORMERR)",
    "2": "2 (SERVFAIL)",
    "3": "3 (NXDOMAIN)",
    "4": "4 (NOTIMP)",
    "5": "5 (REFUSED)",
}


def norm_bool_bit(val: str) -> str:
    v = val.strip().lower()
    if v in ("1", "true"):
        return "1"
    if v in ("0", "false"):
        return "0"
    return val.strip() or "-"


def format_dns_type(val: str) -> str:
    v = val.strip()
    if not v:
        return "-"
    parts = [DNS_TYPE_MAP.get(p.strip(), p.strip()) for p in v.split(",")]
    return ",".join(parts)


def format_dns_rcode(val: str) -> str:
    v = val.strip()
    if not v:
        return "-"
    return DNS_RCODE_MAP.get(v, v)


def cmd_inspect(args: argparse.Namespace) -> int:
    pcap_path = Path(args.file).expanduser().resolve()
    if not pcap_path.is_file():
        print(badge_fail(f"File not found: {pcap_path}"))
        return 1

    with pcap_path.open("rb") as fh:
        magic_kind = detect_capture_magic(fh.read(4))
    if not magic_kind:
        print(badge_fail(f"Not a valid .pcapng/.pcap file: {pcap_path}"))
        return 1

    tshark_path = find_tshark()
    if not tshark_path:
        print(badge_fail("Could not find 'tshark' in PATH or C:\\Program Files\\Wireshark\\tshark.exe"))
        return 2

    print_header(f"INSPECT CAPTURE: {pcap_path.name}")
    print(badge_info(f"Path:   {pcap_path}"))
    print(badge_info(f"Format: {magic_kind} | Size: {pcap_path.stat().st_size:,} bytes"))
    print(badge_info(f"tshark: {tshark_path}"))

    # 1. General frame stats
    frame_rows = run_tshark_fields(
        tshark_path,
        pcap_path,
        ["frame.number", "frame.time_relative", "frame.len"],
    )
    total_frames = len(frame_rows)
    total_bytes = sum(int(r[2]) for r in frame_rows if r[2].isdigit())
    duration = 0.0
    if frame_rows:
        times = [float(r[1]) for r in frame_rows if r[1]]
        if times:
            duration = max(times) - min(times)

    print()
    print_table(
        ["Total Frames", "Total Bytes on Wire", "Capture Duration (s)"],
        [[f"{total_frames:,}", f"{total_bytes:,}", f"{duration:.6f}"]],
    )

    # 2. DNS section
    dns_rows = run_tshark_fields(
        tshark_path,
        pcap_path,
        [
            "frame.number",
            "frame.time_relative",
            "ip.proto",
            "udp.srcport",
            "udp.dstport",
            "tcp.srcport",
            "tcp.dstport",
            "frame.len",
            "dns.flags.response",
            "dns.flags.truncated",
            "dns.flags.rcode",
            "dns.qry.name",
            "dns.qry.type",
            "_ws.col.Info",
        ],
        display_filter="dns",
    )
    if dns_rows:
        print()
        print(c_text(f"--- DNS Traffic Summary ({len(dns_rows)} packet(s)) ---", "1;35"))
        dns_table: List[List[str]] = []
        malformed_count = 0
        for r in dns_rows:
            no_, t_rel, proto, u_src, u_dst, t_src, t_dst, flen, qr, tc, rcode, qname, qtype, info = r
            if t_src or t_dst:
                l4 = "TCP"
                ports = f"{t_src} -> {t_dst}"
            elif u_src or u_dst:
                l4 = "UDP"
                ports = f"{u_src} -> {u_dst}"
            else:
                l4 = proto or "?"
                ports = "-"
            qr_bit = norm_bool_bit(qr)
            qr_lbl = "1 (Resp)" if qr_bit == "1" else ("0 (Query)" if qr_bit == "0" else "-")
            tc_bit = norm_bool_bit(tc)
            qtype_str = format_dns_type(qtype)
            q_str = f"{qname or '<Root>'} ({qtype_str})"
            if "malformed" in info.lower():
                malformed_count += 1
                q_str = f"[Malformed/Non-DNS] {q_str}"
            t_fmt = f"{float(t_rel):.6f}" if t_rel else "-"
            dns_table.append([
                no_,
                t_fmt,
                l4,
                ports,
                flen,
                qr_lbl,
                tc_bit,
                format_dns_rcode(rcode),
                q_str,
            ])
        print_table(
            ["No.", "Time", "L4", "SrcPort -> DstPort", "Frame Len", "QR", "TC", "RCODE", "Query Name / Type"],
            dns_table,
            max_col_width=44,
        )
        if malformed_count:
            print(badge_warn(f"{malformed_count} packet(s) decoded as DNS are marked Malformed (typical for traceroute -p 53 UDP probes)."))

    # 3. SMTP section
    smtp_probe_rows = run_tshark_fields(
        tshark_path,
        pcap_path,
        ["tcp.stream"],
        display_filter="smtp",
    )
    if smtp_probe_rows:
        streams = sorted({r[0] for r in smtp_probe_rows if r[0].isdigit()}, key=int)
        stream_filter = " || ".join(f"tcp.stream eq {s}" for s in streams)
        smtp_filter = f"({stream_filter}) && (tcp.len > 0 || tcp.analysis.flags)" if stream_filter else "(tcp.len > 0 || tcp.analysis.flags)"
        tcp_len_rows = run_tshark_fields(
            tshark_path,
            pcap_path,
            ["frame.number"],
            display_filter=f"({stream_filter}) && tcp.len > 0" if stream_filter else "tcp.len > 0",
        )
        syn_rows = run_tshark_fields(
            tshark_path,
            pcap_path,
            ["frame.number", "tcp.srcport", "tcp.dstport", "tcp.options.mss_val", "_ws.col.Info"],
            display_filter=f"({stream_filter}) && tcp.flags.syn == 1" if stream_filter else "tcp.flags.syn == 1",
            relative_seq=True,
        )
        smtp_rows = run_tshark_fields(
            tshark_path,
            pcap_path,
            [
                "frame.number",
                "frame.time_relative",
                "tcp.srcport",
                "tcp.dstport",
                "tcp.len",
                "tcp.seq",
                "tcp.ack",
                "tcp.options.timestamp.tsval",
                "tcp.options.timestamp.tsecr",
                "_ws.col.Info",
            ],
            display_filter=smtp_filter,
            relative_seq=True,
        )
        print()
        print(c_text(f"--- SMTP / TCP Analysis (tcp.len > 0 count: {len(tcp_len_rows)}, displayed rows: {len(smtp_rows)}) ---", "1;35"))
        if syn_rows:
            print(badge_info("TCP Handshake (SYN / SYN-ACK) & MSS:"))
            syn_tbl = [
                [r[0], f"{r[1]} -> {r[2]}", r[3] or "-", r[4]]
                for r in syn_rows
            ]
            print_table(["No.", "SrcPort -> DstPort", "MSS", "Info"], syn_tbl, max_col_width=64)

        smtp_tbl: List[List[str]] = []
        for r in smtp_rows:
            no_, t_rel, sp, dp, tlen, seq, ack, tsval, tsecr, info = r
            t_fmt = f"{float(t_rel):.6f}" if t_rel else "-"
            smtp_tbl.append([
                no_,
                t_fmt,
                f"{sp} -> {dp}",
                tlen or "0",
                seq or "-",
                ack or "-",
                tsval or "-",
                tsecr or "-",
                info,
            ])
        print_table(
            ["No.", "Time", "SrcPort -> DstPort", "TCP Len", "Rel Seq", "Rel Ack", "TSval", "TSecr", "Info"],
            smtp_tbl,
            max_col_width=46,
        )

    # 4. Traceroute / ICMP section
    icmp_te_rows = run_tshark_fields(tshark_path, pcap_path, ["frame.number"], display_filter="icmp.type == 11")
    icmp_du_rows = run_tshark_fields(tshark_path, pcap_path, ["frame.number"], display_filter="icmp.type == 3")
    icmp_er_rows = run_tshark_fields(tshark_path, pcap_path, ["frame.number"], display_filter="icmp.type == 0")
    icmp_echo_probes = run_tshark_fields(
        tshark_path, pcap_path, ["frame.number"], display_filter="ip.dst == 8.8.8.8 && icmp && icmp.type == 8"
    )
    udp_low_ttl = run_tshark_fields(
        tshark_path, pcap_path, ["frame.number"], display_filter="ip.dst == 8.8.8.8 && udp && ip.ttl < 64"
    )

    is_traceroute = any([icmp_te_rows, icmp_du_rows, icmp_er_rows, icmp_echo_probes, udp_low_ttl])
    if is_traceroute:
        udp_probes = run_tshark_fields(
            tshark_path,
            pcap_path,
            ["frame.number", "ip.ttl", "udp.srcport", "udp.dstport", "udp.length"],
            display_filter="ip.dst == 8.8.8.8 && udp",
        )
        print()
        print(c_text("--- Traceroute (8.8.8.8 / ICMP) Summary ---", "1;35"))
        print_table(
            ["Metric / Filter", "Packet Count"],
            [
                ["UDP probes (ip.dst == 8.8.8.8 && udp)", str(len(udp_probes))],
                ["ICMP Echo probes (ip.dst == 8.8.8.8 && icmp && icmp.type == 8)", str(len(icmp_echo_probes))],
                ["ICMP Time Exceeded (icmp.type == 11)", str(len(icmp_te_rows))],
                ["ICMP Destination Unreachable (icmp.type == 3)", str(len(icmp_du_rows))],
                ["ICMP Echo Reply (icmp.type == 0)", str(len(icmp_er_rows))],
            ],
        )
        if udp_probes:
            print()
            print(badge_info("First 6 UDP Probes (ip.dst == 8.8.8.8 && udp):"))
            probe_tbl = []
            for r in udp_probes[:6]:
                no_, ttl, sp, dp, ulen = r
                payload_len = str(int(ulen) - 8) if ulen.isdigit() else "-"
                probe_tbl.append([no_, ttl, sp, dp, f"{ulen} ({payload_len}B payload)"])
            print_table(
                ["No.", "TTL", "SrcPort", "DstPort", "UDP Len"],
                probe_tbl,
            )

    if not dns_rows and not smtp_probe_rows and not is_traceroute:
        print()
        print(badge_warn("No DNS, SMTP, or Traceroute (8.8.8.8/ICMP) packets detected in this capture."))

    return 0


# ---------------------------------------------------------------------------
# Subcommand 2: check-repo
# ---------------------------------------------------------------------------

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp", ".bmp"}


def resolve_repo_root(explicit_repo: Optional[str]) -> Path:
    if explicit_repo:
        return Path(explicit_repo).expanduser().resolve()
    script_parent = Path(__file__).resolve().parent.parent
    if (script_parent / "Package").is_dir() and (script_parent / "docs").is_dir():
        return script_parent
    return Path.cwd().resolve()


def cmd_check_repo(args: argparse.Namespace) -> int:
    repo = resolve_repo_root(args.repo)
    print_header(f"REPO AUDIT: {repo}")
    has_critical_error = False

    # 1. Package/ audit
    pkg_dir = repo / "Package"
    allowed_pkg = {".gitkeep", "dns_udp_tcp.pcapng", "traceroute.pcapng"}
    print(c_text("--- 1. Checking Package/ ---", "1;36"))
    if not pkg_dir.is_dir():
        print(badge_fail(f"Missing directory: {pkg_dir}"))
        has_critical_error = True
    else:
        entries = sorted(p.name for p in pkg_dir.iterdir())
        unexpected = [name for name in entries if name not in allowed_pkg]
        if "smtp-2026.pcapng" in unexpected:
            print(badge_fail("CRITICAL: 'smtp-2026.pcapng' MUST NOT be placed inside Package/! Remove it from Package/ immediately."))
            has_critical_error = True
        other_unexpected = [name for name in unexpected if name != "smtp-2026.pcapng"]
        if other_unexpected:
            print(badge_fail(f"Unexpected file(s)/folder(s) in Package/: {', '.join(other_unexpected)}"))
            has_critical_error = True
        if not unexpected:
            print(badge_pass("No forbidden or unexpected files in Package/."))

        for req_pcap in ("dns_udp_tcp.pcapng", "traceroute.pcapng"):
            fpath = pkg_dir / req_pcap
            if fpath.is_file():
                size = fpath.stat().st_size
                with fpath.open("rb") as fh:
                    magic = detect_capture_magic(fh.read(4))
                if size == 0:
                    print(badge_fail(f"Package/{req_pcap} is empty (0 bytes)."))
                    has_critical_error = True
                elif not magic:
                    print(badge_fail(f"Package/{req_pcap} has invalid pcap/pcapng header!"))
                    has_critical_error = True
                else:
                    print(badge_pass(f"Package/{req_pcap} ready ({size:,} bytes, {magic})."))
            else:
                print(badge_warn(f"Package/{req_pcap} not captured yet."))

    # 2. Screenshots audit
    print()
    print(c_text("--- 2. Checking docs/screenshots/ ---", "1;36"))
    for part in ("part1", "part2", "part3"):
        pdir = repo / "docs" / "screenshots" / part
        if not pdir.is_dir():
            print(badge_warn(f"Missing folder: docs/screenshots/{part}/"))
            continue
        imgs = [f for f in pdir.iterdir() if f.is_file() and f.suffix.lower() in IMAGE_EXTS]
        others = [f.name for f in pdir.iterdir() if f.name != ".gitkeep" and f.suffix.lower() not in IMAGE_EXTS]
        msg = f"docs/screenshots/{part}/: {len(imgs)} image(s)"
        if others:
            msg += f" (other files: {', '.join(others)})"
        print(badge_pass(msg) if imgs else badge_info(msg + " (none yet)"))

    # 3. Console logs audit
    print()
    print(c_text("--- 3. Checking docs/console_logs/ ---", "1;36"))
    log_dir = repo / "docs" / "console_logs"
    if not log_dir.is_dir():
        print(badge_warn("Missing folder: docs/console_logs/"))
    else:
        logs = sorted(f.name for f in log_dir.iterdir() if f.is_file() and f.name != ".gitkeep")
        if logs:
            print(badge_pass(f"Found {len(logs)} log file(s): {', '.join(logs)}"))
        else:
            print(badge_info("docs/console_logs/: 0 log files yet."))

    # 4. Report drafts & PDF audit
    print()
    print(c_text("--- 4. Checking docs/report/ ---", "1;36"))
    rep_dir = repo / "docs" / "report"
    if not rep_dir.is_dir():
        print(badge_warn("Missing folder: docs/report/"))
    else:
        rep_files = sorted(
            f for f in rep_dir.iterdir()
            if f.is_file() and f.name != ".gitkeep" and not f.name.startswith("~$")
        )
        pdfs = [f for f in rep_files if f.suffix.lower() == ".pdf"]
        drafts = [f for f in rep_files if f.suffix.lower() != ".pdf"]
        if pdfs:
            for p in pdfs:
                print(badge_pass(f"PDF: {p.name} ({p.stat().st_size:,} bytes)"))
        else:
            print(badge_info("No final PDF in docs/report/ yet."))
        if drafts:
            print(badge_info(f"Draft/source files ({len(drafts)}): {', '.join(d.name for d in drafts)}"))
        elif not pdfs:
            print(badge_info("docs/report/: empty (only .gitkeep)."))

    print()
    if has_critical_error:
        print(badge_fail("Repo audit found CRITICAL issue(s). Please fix before building submission ZIP."))
        return 1
    print(badge_pass("Repo structure is clean (no forbidden files in Package/)."))
    return 0


# ---------------------------------------------------------------------------
# Subcommand 3: verify-zip <duong_dan_file.zip>
# ---------------------------------------------------------------------------

ZIP_NAME_RE = re.compile(r"^([A-Za-z0-9]+)_([A-Za-z0-9]+)(?:_([A-Za-z0-9]+))?\.zip$")


def cmd_verify_zip(args: argparse.Namespace) -> int:
    zip_path = Path(args.zip_file).expanduser().resolve()
    print_header(f"VERIFY SUBMISSION ZIP: {zip_path.name}")
    failures: List[str] = []
    warnings: List[str] = []

    if not zip_path.is_file():
        print(badge_fail(f"ZIP file not found: {zip_path}"))
        return 1

    m = ZIP_NAME_RE.match(zip_path.name)
    if not m:
        failures.append(
            f"Invalid ZIP filename '{zip_path.name}'. Must be '<MSSV1>_<MSSV2>.zip' or '<MSSV1>_<MSSV2>_<MSSV3>.zip' (alphanumeric IDs, no spaces)."
        )
        root_name = zip_path.stem
    else:
        root_name = zip_path.stem
        ids = [g for g in m.groups() if g]
        if any(tok.lower().startswith("studentid") for tok in ids):
            warnings.append("Filename still uses placeholder 'StudentID*'; replace with real Student IDs before Moodle upload.")
        print(badge_pass(f"ZIP filename matches {len(ids)}-member format: {zip_path.name}"))

    expected_files = {
        f"{root_name}/Package/dns_udp_tcp.pcapng",
        f"{root_name}/Package/traceroute.pcapng",
        f"{root_name}/{root_name}.pdf",
    }

    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            bad_member = zf.testzip()
            if bad_member is not None:
                failures.append(f"Corrupt ZIP entry detected: {bad_member}")

            infos = zf.infolist()
            file_entries: Dict[str, zipfile.ZipInfo] = {}
            top_levels = set()

            for info in infos:
                norm_name = info.filename.replace("\\", "/")
                if norm_name.startswith("/"):
                    failures.append(f"Absolute path entry in ZIP: {norm_name}")
                    continue
                parts = [p for p in norm_name.split("/") if p]
                if parts:
                    top_levels.add(parts[0])
                if info.is_dir() or norm_name.endswith("/"):
                    # Also reject extraneous top-level/nested directories like __MACOSX
                    if parts and parts[0] != root_name:
                        failures.append(f"Unexpected root directory '{parts[0]}/' (expected only '{root_name}/').")
                    elif len(parts) >= 2 and parts[1] != "Package":
                        failures.append(f"Unexpected subdirectory '{norm_name}' inside '{root_name}/' (only 'Package/' is allowed).")
                    continue
                file_entries[norm_name] = info

            if top_levels != {root_name}:
                failures.append(
                    f"Root folder mismatch: found {sorted(top_levels)}, expected exactly ['{root_name}']."
                )

            actual_paths = set(file_entries.keys())
            missing = sorted(expected_files - actual_paths)
            extra = sorted(actual_paths - expected_files)

            for miss in missing:
                failures.append(f"Missing required file: {miss}")
            for ext in extra:
                failures.append(f"Forbidden/extra file in ZIP: {ext}")

            # Content & header validation for the 3 required files
            for req in sorted(expected_files):
                if req not in file_entries:
                    continue
                info = file_entries[req]
                if info.file_size <= 0:
                    failures.append(f"Required file is empty (0 bytes): {req}")
                    continue
                with zf.open(info, "r") as member:
                    header = member.read(8)
                if req.endswith(".pcapng"):
                    magic = detect_capture_magic(header[:4])
                    if not magic:
                        failures.append(f"Invalid capture magic bytes in '{req}' (got {header[:4].hex()}).")
                    else:
                        print(badge_pass(f"{req} ({info.file_size:,} bytes, {magic})"))
                elif req.endswith(".pdf"):
                    if not header.startswith(b"%PDF-"):
                        failures.append(f"Invalid PDF header in '{req}' (expected '%PDF-', got {header[:5]!r}).")
                    else:
                        print(badge_pass(f"{req} ({info.file_size:,} bytes, valid %PDF- header)"))

    except zipfile.BadZipFile as exc:
        failures.append(f"Not a valid ZIP archive: {exc}")

    for w in warnings:
        print(badge_warn(w))

    print()
    if failures:
        for err in failures:
            print(badge_fail(err))
        print()
        print(badge_fail(f"VERIFICATION FAILED ({len(failures)} error(s)). Fix before submitting to Moodle!"))
        return 1

    print(badge_pass("VERIFICATION PASSED: ZIP contains exactly the 3 required valid files and matches submission spec 100%!"))
    return 0


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="check_submission.py",
        description="Wireshark Project 2 inspection, repository audit, and Moodle ZIP verification tool.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_inspect = sub.add_parser("inspect", help="Inspect a .pcapng/.pcap file read-only with tshark.")
    p_inspect.add_argument("file", help="Path to .pcapng or .pcap file.")
    p_inspect.set_defaults(func=cmd_inspect)

    p_repo = sub.add_parser("check-repo", help="Audit Team3p-Wireshark repo folders and Package/ cleanliness.")
    p_repo.add_argument("--repo", default=None, help="Optional path to repository root.")
    p_repo.set_defaults(func=cmd_check_repo)

    p_zip = sub.add_parser("verify-zip", help="Strictly verify submission .zip archive structure & headers.")
    p_zip.add_argument("zip_file", help="Path to <MSSV1>_<MSSV2>[_<MSSV3>].zip file.")
    p_zip.set_defaults(func=cmd_verify_zip)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
