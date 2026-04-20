#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import re
import csv
import json
import time
import socket
import random
import ipaddress
import subprocess
import urllib.request
import urllib.parse
import concurrent.futures
from dataclasses import dataclass, asdict
from typing import Optional, Iterator, List, Dict, Any


# =========================================================
# COLORS
# =========================================================
class C:
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    BOLD = '\033[1m'
    DIM = '\033[2m'
    END = '\033[0m'


def color(text: str, c: str) -> str:
    return f"{c}{text}{C.END}"


def clear():
    os.system("clear")


# =========================================================
# CONFIG / CONST
# =========================================================
APP_NAME = "hurs4nd Scan"
APP_SUBTITLE = "ASN / TXT Ping & Packet Loss Scanner"
VERSION = "2.0.0"

STATE_DIR = ".hurs4nd_scan_state"
DEFAULT_THREADS = 64
DEFAULT_PING_COUNT = 3
DEFAULT_TIMEOUT = 1.0
DEFAULT_FLUSH_EVERY = 100
DEFAULT_OUTPUT_DIR = "results"

PING_PACKET_RE = re.compile(
    r"(?P<tx>\d+)\s+packets transmitted,\s+(?P<rx>\d+)\s+(?:packets )?received.*?(?P<loss>\d+(?:\.\d+)?)%\s+packet loss",
    re.IGNORECASE | re.DOTALL,
)

PING_RTT_RE = re.compile(
    r"(?:round-trip|rtt)\s+min/avg/max/(?:mdev|stddev)\s*=\s*"
    r"(?P<min>\d+(?:\.\d+)?)/(?P<avg>\d+(?:\.\d+)?)/(?P<max>\d+(?:\.\d+)?)/(?P<std>\d+(?:\.\d+)?)\s*ms",
    re.IGNORECASE,
)


# =========================================================
# MODELS
# =========================================================
@dataclass
class PingResult:
    ip: str
    sent: int
    received: int
    packet_loss_percent: float
    min_ms: Optional[float]
    avg_ms: Optional[float]
    max_ms: Optional[float]
    stddev_ms: Optional[float]
    status: str
    error: Optional[str] = None


@dataclass
class ScanStats:
    scanned: int = 0
    alive: int = 0
    dead: int = 0
    lossy: int = 0
    errors: int = 0
    started_at: float = 0.0


# =========================================================
# HELPERS
# =========================================================
def ensure_dir(path: str):
    os.makedirs(path, exist_ok=True)


def sanitize_filename(s: str) -> str:
    s = s.strip().replace(" ", "_")
    s = re.sub(r"[^a-zA-Z0-9_\-\.]", "_", s)
    return s or "scan"


def normalize_asn(asn: str) -> str:
    asn = asn.strip().upper()
    if not asn.startswith("AS"):
        asn = "AS" + asn
    return asn


def now_ts() -> str:
    return time.strftime("%Y%m%d_%H%M%S")


def human_time(seconds: float) -> str:
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}s"
    minutes, sec = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m {sec}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h {minutes}m {sec}s"


def is_ip_or_cidr(line: str) -> bool:
    try:
        if "/" in line:
            ipaddress.ip_network(line, strict=False)
        else:
            ipaddress.ip_address(line)
        return True
    except ValueError:
        return False


# =========================================================
# ASN PREFIX FETCH
# =========================================================
def fetch_prefixes_from_ripestat(asn: str) -> List[str]:
    asn = normalize_asn(asn)
    url = "https://stat.ripe.net/data/announced-prefixes/data.json?resource=" + urllib.parse.quote(asn)

    req = urllib.request.Request(
        url,
        headers={"User-Agent": "Mozilla/5.0 hurs4nd-scan"}
    )

    with urllib.request.urlopen(req, timeout=20) as resp:
        data = json.loads(resp.read().decode("utf-8", errors="replace"))

    prefixes = []
    for item in data.get("data", {}).get("prefixes", []):
        prefix = item.get("prefix")
        if not prefix:
            continue
        if ":" in prefix:
            continue
        try:
            ipaddress.ip_network(prefix, strict=False)
            prefixes.append(prefix)
        except ValueError:
            pass

    return sorted(set(prefixes))


# =========================================================
# INPUT STREAMS
# =========================================================
def iter_ips_from_network(network: ipaddress.IPv4Network) -> Iterator[str]:
    for ip in network.hosts():
        yield str(ip)


def iter_ips_from_prefixes(prefixes: List[str], shuffle_prefixes: bool = False) -> Iterator[str]:
    nets = []
    for p in prefixes:
        try:
            net = ipaddress.ip_network(p, strict=False)
            if net.version == 4:
                nets.append(net)
        except ValueError:
            pass

    nets.sort(key=lambda n: (n.prefixlen, str(n.network_address)))
    if shuffle_prefixes:
        random.shuffle(nets)

    for net in nets:
        for ip in iter_ips_from_network(net):
            yield ip


def load_targets_from_file(path: str) -> Dict[str, List[str]]:
    ips = []
    cidrs = []

    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if not is_ip_or_cidr(line):
                continue

            try:
                if "/" in line:
                    net = ipaddress.ip_network(line, strict=False)
                    if net.version == 4:
                        cidrs.append(line)
                else:
                    ip = ipaddress.ip_address(line)
                    if ip.version == 4:
                        ips.append(line)
            except ValueError:
                pass

    return {
        "ips": sorted(set(ips)),
        "cidrs": sorted(set(cidrs)),
    }


def iter_ips_from_file(path: str) -> Iterator[str]:
    data = load_targets_from_file(path)

    # сначала одиночные IP
    for ip in data["ips"]:
        yield ip

    # затем CIDR полностью, потоково
    for cidr in data["cidrs"]:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            if net.version != 4:
                continue
            for ip in net.hosts():
                yield str(ip)
        except ValueError:
            continue


# =========================================================
# PING
# =========================================================
def ping_ip(ip: str, count: int = 3, timeout: float = 1.0) -> PingResult:
    wait_sec = max(1, int(round(timeout)))

    cmd = [
        "ping",
        "-c", str(count),
        "-W", str(wait_sec),
        ip
    ]

    env = os.environ.copy()
    env["LANG"] = "C"
    env["LC_ALL"] = "C"

    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=(count * wait_sec) + 3,
            env=env
        )
    except subprocess.TimeoutExpired:
        return PingResult(ip, count, 0, 100.0, None, None, None, None, "timeout", "ping timeout")
    except FileNotFoundError:
        return PingResult(ip, count, 0, 100.0, None, None, None, None, "error", "ping command not found")
    except Exception as e:
        return PingResult(ip, count, 0, 100.0, None, None, None, None, "error", str(e))

    output = (proc.stdout or "") + "\n" + (proc.stderr or "")

    packet_match = PING_PACKET_RE.search(output)
    rtt_match = PING_RTT_RE.search(output)

    if packet_match:
        sent = int(packet_match.group("tx"))
        received = int(packet_match.group("rx"))
        loss = float(packet_match.group("loss"))
    else:
        sent = count
        received = 0
        loss = 100.0

    min_ms = avg_ms = max_ms = stddev_ms = None
    if rtt_match:
        min_ms = float(rtt_match.group("min"))
        avg_ms = float(rtt_match.group("avg"))
        max_ms = float(rtt_match.group("max"))
        stddev_ms = float(rtt_match.group("std"))

    if received == 0:
        status = "dead"
    elif loss > 0:
        status = "lossy"
    else:
        status = "alive"

    err = None if proc.returncode in (0, 1) else output.strip()[:400]

    return PingResult(
        ip=ip,
        sent=sent,
        received=received,
        packet_loss_percent=loss,
        min_ms=min_ms,
        avg_ms=avg_ms,
        max_ms=max_ms,
        stddev_ms=stddev_ms,
        status=status,
        error=err,
    )


# =========================================================
# WRITER
# =========================================================
class ResultWriter:
    def __init__(self, base_prefix: str, output_dir: str):
        ensure_dir(output_dir)

        ts = now_ts()
        safe_prefix = sanitize_filename(base_prefix)

        self.csv_path = os.path.join(output_dir, f"{safe_prefix}_{ts}.csv")
        self.jsonl_path = os.path.join(output_dir, f"{safe_prefix}_{ts}.jsonl")
        self.alive_txt_path = os.path.join(output_dir, f"{safe_prefix}_{ts}_alive.txt")
        self.dead_txt_path = os.path.join(output_dir, f"{safe_prefix}_{ts}_dead.txt")
        self.lossy_txt_path = os.path.join(output_dir, f"{safe_prefix}_{ts}_lossy.txt")
        self.best_txt_path = os.path.join(output_dir, f"{safe_prefix}_{ts}_best.txt")
        self.summary_json_path = os.path.join(output_dir, f"{safe_prefix}_{ts}_summary.json")

        self.csv_file = open(self.csv_path, "w", newline="", encoding="utf-8")
        self.jsonl_file = open(self.jsonl_path, "w", encoding="utf-8")
        self.alive_file = open(self.alive_txt_path, "w", encoding="utf-8")
        self.dead_file = open(self.dead_txt_path, "w", encoding="utf-8")
        self.lossy_file = open(self.lossy_txt_path, "w", encoding="utf-8")
        self.best_file = open(self.best_txt_path, "w", encoding="utf-8")

        self.csv_writer = csv.DictWriter(
            self.csv_file,
            fieldnames=[
                "ip", "sent", "received", "packet_loss_percent",
                "min_ms", "avg_ms", "max_ms", "stddev_ms",
                "status", "error"
            ]
        )
        self.csv_writer.writeheader()

        self.best_candidates: List[PingResult] = []

    def write(self, result: PingResult):
        data = asdict(result)
        self.csv_writer.writerow(data)
        self.jsonl_file.write(json.dumps(data, ensure_ascii=False) + "\n")

        avg = f"{result.avg_ms:.2f}" if result.avg_ms is not None else "N/A"
        line = f"{result.ip} | avg={avg}ms | loss={result.packet_loss_percent}% | status={result.status}\n"

        if result.received > 0:
            self.alive_file.write(line)
            if result.packet_loss_percent > 0:
                self.lossy_file.write(line)
        else:
            self.dead_file.write(line)

        if result.received > 0:
            self.best_candidates.append(result)

    def flush(self):
        self.csv_file.flush()
        self.jsonl_file.flush()
        self.alive_file.flush()
        self.dead_file.flush()
        self.lossy_file.flush()
        self.best_file.flush()

    def finalize(self, stats: ScanStats):
        # топ лучших: сначала lowest loss, потом lowest avg_ms
        best = sorted(
            self.best_candidates,
            key=lambda r: (
                r.packet_loss_percent,
                r.avg_ms if r.avg_ms is not None else 999999.0
            )
        )[:200]

        for r in best:
            avg = f"{r.avg_ms:.2f}" if r.avg_ms is not None else "N/A"
            self.best_file.write(f"{r.ip} | avg={avg}ms | loss={r.packet_loss_percent}% | status={r.status}\n")

        summary = {
            "scanned": stats.scanned,
            "alive": stats.alive,
            "dead": stats.dead,
            "lossy": stats.lossy,
            "errors": stats.errors,
            "duration_seconds": round(time.time() - stats.started_at, 2) if stats.started_at else None,
            "files": {
                "csv": self.csv_path,
                "jsonl": self.jsonl_path,
                "alive_txt": self.alive_txt_path,
                "dead_txt": self.dead_txt_path,
                "lossy_txt": self.lossy_txt_path,
                "best_txt": self.best_txt_path,
            }
        }

        with open(self.summary_json_path, "w", encoding="utf-8") as f:
            json.dump(summary, f, ensure_ascii=False, indent=2)

        self.flush()
        self.close()

    def close(self):
        try:
            self.csv_file.close()
        except:
            pass
        try:
            self.jsonl_file.close()
        except:
            pass
        try:
            self.alive_file.close()
        except:
            pass
        try:
            self.dead_file.close()
        except:
            pass
        try:
            self.lossy_file.close()
        except:
            pass
        try:
            self.best_file.close()
        except:
            pass


# =========================================================
# CHECKPOINT / RESUME
# =========================================================
def state_file_path(scan_id: str) -> str:
    ensure_dir(STATE_DIR)
    return os.path.join(STATE_DIR, sanitize_filename(scan_id) + ".json")


def save_state(scan_id: str, data: Dict[str, Any]):
    path = state_file_path(scan_id)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def load_state(scan_id: str) -> Optional[Dict[str, Any]]:
    path = state_file_path(scan_id)
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def delete_state(scan_id: str):
    path = state_file_path(scan_id)
    if os.path.exists(path):
        os.remove(path)


# =========================================================
# SCAN ENGINE
# =========================================================
class ScanEngine:
    def __init__(self, threads: int, ping_count: int, timeout: float, flush_every: int = DEFAULT_FLUSH_EVERY):
        self.threads = threads
        self.ping_count = ping_count
        self.timeout = timeout
        self.flush_every = flush_every

    def scan_stream(
        self,
        ip_iter: Iterator[str],
        writer: ResultWriter,
        scan_id: str,
        source_meta: Dict[str, Any],
        skip_first_n: int = 0,
    ) -> ScanStats:
        stats = ScanStats(scanned=0, alive=0, dead=0, lossy=0, errors=0, started_at=time.time())

        pending: Dict[Any, str] = {}
        submitted = 0
        completed = 0
        skipped = 0

        executor = concurrent.futures.ThreadPoolExecutor(max_workers=self.threads)

        def submit_more():
            nonlocal submitted, skipped
            while len(pending) < self.threads * 2:
                try:
                    ip = next(ip_iter)
                except StopIteration:
                    break

                if skipped < skip_first_n:
                    skipped += 1
                    continue

                fut = executor.submit(ping_ip, ip, self.ping_count, self.timeout)
                pending[fut] = ip
                submitted += 1

        try:
            submit_more()

            last_print = 0.0

            while pending:
                done, _ = concurrent.futures.wait(
                    pending.keys(),
                    return_when=concurrent.futures.FIRST_COMPLETED,
                    timeout=0.5
                )

                for fut in done:
                    ip = pending.pop(fut)
                    completed += 1

                    try:
                        result = fut.result()
                    except Exception as e:
                        result = PingResult(ip, self.ping_count, 0, 100.0, None, None, None, None, "error", str(e))

                    writer.write(result)

                    stats.scanned += 1
                    if result.status == "alive":
                        stats.alive += 1
                    elif result.status == "lossy":
                        stats.lossy += 1
                        if result.received > 0:
                            stats.alive += 1
                    elif result.status in ("dead", "timeout"):
                        stats.dead += 1
                    elif result.status == "error":
                        stats.errors += 1

                    if stats.scanned % self.flush_every == 0:
                        writer.flush()
                        save_state(scan_id, {
                            "source_meta": source_meta,
                            "processed_hosts": skip_first_n + stats.scanned,
                            "updated_at": time.time(),
                        })

                submit_more()

                now = time.time()
                if now - last_print >= 0.5:
                    elapsed = now - stats.started_at
                    speed = stats.scanned / elapsed if elapsed > 0 else 0.0
                    print(
                        f"\r"
                        f"scanned={stats.scanned} | "
                        f"alive={stats.alive} | "
                        f"lossy={stats.lossy} | "
                        f"dead={stats.dead} | "
                        f"errors={stats.errors} | "
                        f"speed={speed:.1f}/s   ",
                        end="",
                        flush=True
                    )
                    last_print = now

            writer.flush()
            save_state(scan_id, {
                "source_meta": source_meta,
                "processed_hosts": skip_first_n + stats.scanned,
                "updated_at": time.time(),
                "completed": True,
            })

            print()
            return stats

        finally:
            executor.shutdown(wait=False)


# =========================================================
# UI
# =========================================================
class Hurs4ndScanApp:
    def __init__(self):
        self.threads = DEFAULT_THREADS
        self.ping_count = DEFAULT_PING_COUNT
        self.timeout = DEFAULT_TIMEOUT
        self.flush_every = DEFAULT_FLUSH_EVERY
        self.output_dir = DEFAULT_OUTPUT_DIR

    def banner(self):
        print(color(r"""
██╗  ██╗██╗   ██╗██████╗ ███████╗██╗  ██╗███╗   ██╗██████╗ 
██║  ██║██║   ██║██╔══██╗██╔════╝██║  ██║████╗  ██║██╔══██╗
███████║██║   ██║██████╔╝███████╗███████║██╔██╗ ██║██║  ██║
██╔══██║██║   ██║██╔══██╗╚════██║██╔══██║██║╚██╗██║██║  ██║
██║  ██║╚██████╔╝██║  ██║███████║██║  ██║██║ ╚████║██████╔╝
╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═════╝ 
""", C.CYAN))
        print(color(f"{APP_NAME}  v{VERSION}", C.WHITE))
        print(color(APP_SUBTITLE, C.DIM))
        print()

    def pause(self):
        input(color("\nPress Enter...", C.DIM))

    def show_main(self):
        print(color("1) Scan by ASN", C.GREEN))
        print(color("2) Scan from TXT file", C.GREEN))
        print(color("3) Resume previous scan", C.YELLOW))
        print(color("4) Settings", C.YELLOW))
        print(color("5) Show state files", C.YELLOW))
        print(color("0) Exit", C.RED))
        print()

    def settings_menu(self):
        while True:
            clear()
            self.banner()
            print(color("SETTINGS\n", C.BOLD))
            print(f"1) Threads      : {self.threads}")
            print(f"2) Ping count   : {self.ping_count}")
            print(f"3) Timeout      : {self.timeout}")
            print(f"4) Flush every  : {self.flush_every}")
            print(f"5) Output dir   : {self.output_dir}")
            print("0) Back\n")

            choice = input("Select: ").strip()

            if choice == "0":
                return
            elif choice == "1":
                try:
                    v = int(input("Threads (1-512): ").strip())
                    if 1 <= v <= 512:
                        self.threads = v
                except:
                    pass
            elif choice == "2":
                try:
                    v = int(input("Ping count (1-20): ").strip())
                    if 1 <= v <= 20:
                        self.ping_count = v
                except:
                    pass
            elif choice == "3":
                try:
                    v = float(input("Timeout seconds (1-10): ").strip())
                    if 1 <= v <= 10:
                        self.timeout = v
                except:
                    pass
            elif choice == "4":
                try:
                    v = int(input("Flush every N results: ").strip())
                    if v >= 1:
                        self.flush_every = v
                except:
                    pass
            elif choice == "5":
                v = input("Output dir: ").strip()
                if v:
                    self.output_dir = v

    def show_state_files(self):
        clear()
        self.banner()
        ensure_dir(STATE_DIR)
        files = sorted(os.listdir(STATE_DIR))
        if not files:
            print(color("No state files.", C.YELLOW))
            self.pause()
            return

        print(color("STATE FILES:\n", C.BOLD))
        for i, name in enumerate(files, 1):
            print(f"{i}) {name}")
        self.pause()

    def run_asn_scan(self):
        clear()
        self.banner()

        asn = input("Enter ASN (e.g. AS24940 or 24940): ").strip()
        if not asn:
            return

        asn = normalize_asn(asn)
        print(color(f"\n[+] Fetching prefixes for {asn}...", C.CYAN))
        try:
            prefixes = fetch_prefixes_from_ripestat(asn)
        except Exception as e:
            print(color(f"[!] Failed to fetch prefixes: {e}", C.RED))
            self.pause()
            return

        if not prefixes:
            print(color("[!] No IPv4 prefixes found.", C.RED))
            self.pause()
            return

        total_hosts = 0
        for p in prefixes:
            try:
                net = ipaddress.ip_network(p, strict=False)
                if net.version == 4:
                    total_hosts += max(net.num_addresses - 2, 0)
            except:
                pass

        print(color(f"[+] Prefixes found: {len(prefixes)}", C.GREEN))
        print(color(f"[+] Total potential hosts: {total_hosts:,}", C.GREEN))
        print(color("[*] Full scan mode is enabled (not only /24).", C.YELLOW))

        confirm = input("\nStart full scan? [y/N]: ").strip().lower()
        if confirm != "y":
            return

        scan_id = f"asn_{asn}"
        source_meta = {
            "type": "asn",
            "asn": asn,
            "prefixes": prefixes,
        }

        state = load_state(scan_id)
        skip_first_n = 0
        if state and not state.get("completed"):
            print(color(f"[!] Found unfinished state for {asn}", C.YELLOW))
            print(color(f"    Processed hosts before: {state.get('processed_hosts', 0):,}", C.YELLOW))
            use_resume = input("Resume from checkpoint? [Y/n]: ").strip().lower()
            if use_resume != "n":
                skip_first_n = int(state.get("processed_hosts", 0))

        writer = ResultWriter(base_prefix=f"hurs4nd_asn_{asn}", output_dir=self.output_dir)
        engine = ScanEngine(
            threads=self.threads,
            ping_count=self.ping_count,
            timeout=self.timeout,
            flush_every=self.flush_every,
        )

        started = time.time()
        try:
            stats = engine.scan_stream(
                ip_iter=iter_ips_from_prefixes(prefixes),
                writer=writer,
                scan_id=scan_id,
                source_meta=source_meta,
                skip_first_n=skip_first_n,
            )
            writer.finalize(stats)
        except KeyboardInterrupt:
            writer.flush()
            save_state(scan_id, {
                "source_meta": source_meta,
                "processed_hosts": skip_first_n + stats.scanned if 'stats' in locals() else skip_first_n,
                "updated_at": time.time(),
                "completed": False,
            })
            print(color("\n[!] Scan interrupted. Progress saved.", C.YELLOW))
            self.pause()
            return
        except Exception as e:
            writer.flush()
            print(color(f"\n[!] Scan error: {e}", C.RED))
            self.pause()
            return

        elapsed = time.time() - started
        delete_state(scan_id)

        print(color("\n[✓] Scan completed", C.GREEN))
        print(color(f"[✓] Time: {human_time(elapsed)}", C.GREEN))
        print(color(f"[✓] Scanned: {stats.scanned:,}", C.GREEN))
        print(color(f"[✓] Alive: {stats.alive:,}", C.GREEN))
        print(color(f"[✓] Lossy: {stats.lossy:,}", C.GREEN))
        print(color(f"[✓] Dead: {stats.dead:,}", C.GREEN))
        print(color(f"[✓] Errors: {stats.errors:,}", C.GREEN))
        print()
        print(writer.csv_path)
        print(writer.jsonl_path)
        print(writer.alive_txt_path)
        print(writer.dead_txt_path)
        print(writer.lossy_txt_path)
        print(writer.best_txt_path)
        print(writer.summary_json_path)
        self.pause()

    def run_file_scan(self):
        clear()
        self.banner()

        path = input("Enter TXT file path: ").strip()
        if not path:
            return
        if not os.path.exists(path):
            print(color("[!] File not found.", C.RED))
            self.pause()
            return

        data = load_targets_from_file(path)
        ips_count = len(data["ips"])
        cidrs_count = len(data["cidrs"])

        total_hosts_from_cidrs = 0
        for c in data["cidrs"]:
            try:
                net = ipaddress.ip_network(c, strict=False)
                if net.version == 4:
                    total_hosts_from_cidrs += max(net.num_addresses - 2, 0)
            except:
                pass

        total_est = ips_count + total_hosts_from_cidrs

        print(color(f"[+] Single IPs: {ips_count}", C.GREEN))
        print(color(f"[+] CIDRs: {cidrs_count}", C.GREEN))
        print(color(f"[+] Estimated total hosts: {total_est:,}", C.GREEN))

        confirm = input("\nStart scan? [y/N]: ").strip().lower()
        if confirm != "y":
            return

        file_key = sanitize_filename(os.path.abspath(path))
        scan_id = f"file_{file_key}"
        source_meta = {
            "type": "file",
            "path": os.path.abspath(path),
        }

        state = load_state(scan_id)
        skip_first_n = 0
        if state and not state.get("completed"):
            print(color("[!] Found unfinished state for this file.", C.YELLOW))
            print(color(f"    Processed hosts before: {state.get('processed_hosts', 0):,}", C.YELLOW))
            use_resume = input("Resume from checkpoint? [Y/n]: ").strip().lower()
            if use_resume != "n":
                skip_first_n = int(state.get("processed_hosts", 0))

        base_name = os.path.splitext(os.path.basename(path))[0]
        writer = ResultWriter(base_prefix=f"hurs4nd_file_{base_name}", output_dir=self.output_dir)
        engine = ScanEngine(
            threads=self.threads,
            ping_count=self.ping_count,
            timeout=self.timeout,
            flush_every=self.flush_every,
        )

        started = time.time()
        try:
            stats = engine.scan_stream(
                ip_iter=iter_ips_from_file(path),
                writer=writer,
                scan_id=scan_id,
                source_meta=source_meta,
                skip_first_n=skip_first_n,
            )
            writer.finalize(stats)
        except KeyboardInterrupt:
            writer.flush()
            save_state(scan_id, {
                "source_meta": source_meta,
                "processed_hosts": skip_first_n + stats.scanned if 'stats' in locals() else skip_first_n,
                "updated_at": time.time(),
                "completed": False,
            })
            print(color("\n[!] Scan interrupted. Progress saved.", C.YELLOW))
            self.pause()
            return
        except Exception as e:
            writer.flush()
            print(color(f"\n[!] Scan error: {e}", C.RED))
            self.pause()
            return

        elapsed = time.time() - started
        delete_state(scan_id)

        print(color("\n[✓] Scan completed", C.GREEN))
        print(color(f"[✓] Time: {human_time(elapsed)}", C.GREEN))
        print(color(f"[✓] Scanned: {stats.scanned:,}", C.GREEN))
        print(color(f"[✓] Alive: {stats.alive:,}", C.GREEN))
        print(color(f"[✓] Lossy: {stats.lossy:,}", C.GREEN))
        print(color(f"[✓] Dead: {stats.dead:,}", C.GREEN))
        print(color(f"[✓] Errors: {stats.errors:,}", C.GREEN))
        print()
        print(writer.csv_path)
        print(writer.jsonl_path)
        print(writer.alive_txt_path)
        print(writer.dead_txt_path)
        print(writer.lossy_txt_path)
        print(writer.best_txt_path)
        print(writer.summary_json_path)
        self.pause()

    def resume_scan(self):
        clear()
        self.banner()
        ensure_dir(STATE_DIR)
        files = sorted(os.listdir(STATE_DIR))
        if not files:
            print(color("No unfinished scans found.", C.YELLOW))
            self.pause()
            return

        print(color("Select state file:\n", C.BOLD))
        for i, name in enumerate(files, 1):
            print(f"{i}) {name}")
        print("0) Back\n")

        choice = input("Choice: ").strip()
        if choice == "0":
            return
        if not choice.isdigit():
            return
        idx = int(choice)
        if idx < 1 or idx > len(files):
            return

        name = files[idx - 1]
        path = os.path.join(STATE_DIR, name)

        with open(path, "r", encoding="utf-8") as f:
            state = json.load(f)

        source_meta = state.get("source_meta", {})
        processed_hosts = int(state.get("processed_hosts", 0))

        print()
        print(color(f"Processed before: {processed_hosts:,}", C.CYAN))
        print(color(f"Source type: {source_meta.get('type')}", C.CYAN))

        stype = source_meta.get("type")
        if stype == "asn":
            asn = source_meta.get("asn")
            prefixes = source_meta.get("prefixes", [])
            if not asn or not prefixes:
                print(color("[!] Bad ASN state file.", C.RED))
                self.pause()
                return

            writer = ResultWriter(base_prefix=f"hurs4nd_asn_{asn}_resumed", output_dir=self.output_dir)
            engine = ScanEngine(
                threads=self.threads,
                ping_count=self.ping_count,
                timeout=self.timeout,
                flush_every=self.flush_every,
            )

            started = time.time()
            try:
                stats = engine.scan_stream(
                    ip_iter=iter_ips_from_prefixes(prefixes),
                    writer=writer,
                    scan_id=f"asn_{asn}",
                    source_meta=source_meta,
                    skip_first_n=processed_hosts,
                )
                writer.finalize(stats)
            except KeyboardInterrupt:
                writer.flush()
                print(color("\n[!] Interrupted again. Progress saved.", C.YELLOW))
                self.pause()
                return

            elapsed = time.time() - started
            delete_state(f"asn_{asn}")

            print(color("\n[✓] Resume completed", C.GREEN))
            print(color(f"[✓] Time: {human_time(elapsed)}", C.GREEN))
            print(color(f"[✓] New scanned this session: {stats.scanned:,}", C.GREEN))
            print(writer.csv_path)
            print(writer.best_txt_path)
            self.pause()
            return

        elif stype == "file":
            file_path = source_meta.get("path")
            if not file_path or not os.path.exists(file_path):
                print(color("[!] Original file not found.", C.RED))
                self.pause()
                return

            base_name = os.path.splitext(os.path.basename(file_path))[0]
            writer = ResultWriter(base_prefix=f"hurs4nd_file_{base_name}_resumed", output_dir=self.output_dir)
            engine = ScanEngine(
                threads=self.threads,
                ping_count=self.ping_count,
                timeout=self.timeout,
                flush_every=self.flush_every,
            )

            started = time.time()
            try:
                stats = engine.scan_stream(
                    ip_iter=iter_ips_from_file(file_path),
                    writer=writer,
                    scan_id=f"file_{sanitize_filename(os.path.abspath(file_path))}",
                    source_meta=source_meta,
                    skip_first_n=processed_hosts,
                )
                writer.finalize(stats)
            except KeyboardInterrupt:
                writer.flush()
                print(color("\n[!] Interrupted again. Progress saved.", C.YELLOW))
                self.pause()
                return

            elapsed = time.time() - started
            delete_state(f"file_{sanitize_filename(os.path.abspath(file_path))}")

            print(color("\n[✓] Resume completed", C.GREEN))
            print(color(f"[✓] Time: {human_time(elapsed)}", C.GREEN))
            print(color(f"[✓] New scanned this session: {stats.scanned:,}", C.GREEN))
            print(writer.csv_path)
            print(writer.best_txt_path)
            self.pause()
            return

        else:
            print(color("[!] Unknown state type.", C.RED))
            self.pause()

    def run(self):
        while True:
            clear()
            self.banner()
            self.show_main()
            choice = input("Select option: ").strip()

            if choice == "0":
                print(color("\nBye.\n", C.CYAN))
                break
            elif choice == "1":
                self.run_asn_scan()
            elif choice == "2":
                self.run_file_scan()
            elif choice == "3":
                self.resume_scan()
            elif choice == "4":
                self.settings_menu()
            elif choice == "5":
                self.show_state_files()


if __name__ == "__main__":
    app = Hurs4ndScanApp()
    app.run()
PY