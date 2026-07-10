import socket
import datetime
import time
import os
import sys
import json
import re
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed


class Color:
    ENABLED = sys.stdout.isatty()

    @staticmethod
    def _wrap(code, text):
        return f"\033[{code}m{text}\033[0m" if Color.ENABLED else text

    @staticmethod
    def green(t):  return Color._wrap("92", t)
    @staticmethod
    def red(t):    return Color._wrap("91", t)
    @staticmethod
    def yellow(t): return Color._wrap("93", t)
    @staticmethod
    def cyan(t):   return Color._wrap("96", t)
    @staticmethod
    def bold(t):   return Color._wrap("1", t)
    @staticmethod
    def dim(t):    return Color._wrap("2", t)


class ProgressBar:
    def __init__(self, total, width=36, label="Scanning"):
        self.total = max(total, 1)
        self.width = width
        self.label = label
        self.done = 0
        self.start_time = time.time()

    def update(self, increment=1):
        self.done += increment
        fraction = self.done / self.total
        filled = int(self.width * fraction)
        bar = "█" * filled + "░" * (self.width - filled)
        elapsed = time.time() - self.start_time
        rate = self.done / elapsed if elapsed > 0 else 0
        remaining = (self.total - self.done) / rate if rate > 0 else 0
        eta = f"{remaining:4.1f}s" if remaining < 999 else "  --"
        sys.stdout.write(
            f"\r{self.label}: |{Color.cyan(bar)}| "
            f"{self.done}/{self.total} ports  ETA {eta}   "
        )
        sys.stdout.flush()

    def finish(self):
        elapsed = time.time() - self.start_time
        sys.stdout.write(f"\r{' ' * (self.width + 60)}\r")
        print(f"{self.label} complete in {elapsed:.2f}s ({self.total} ports).")


class Scanner:
    def __init__(self, target_ip, target_hostname):
        self.target_ip = target_ip
        self.target_hostname = target_hostname
        self.scan_start_time = None
        self.scan_end_time = None

    def perform_scan(self, targets):
        raise NotImplementedError("Subclasses must implement perform_scan()")


class PortScanner(Scanner):
    def __init__(self, target_ip, target_hostname, common_ports=None,
                 max_workers=100, timeout=1.0):
        super().__init__(target_ip, target_hostname)
        self.open_ports = []       # list of dicts: {port}
        self.closed_ports = []
        self.max_workers = max_workers
        self.timeout = timeout
        self.common_ports = common_ports or {}

    def perform_scan(self, ports_to_scan):
        self.scan_start_time = datetime.datetime.now()
        print(
            f"\nStarting scan on {Color.bold(self.target_hostname)} "
            f"({self.target_ip}) at {self.scan_start_time.strftime('%Y-%m-%d %H:%M:%S')}"
        )
        print(Color.dim(f"Ports: {len(ports_to_scan)}  |  Threads: {self.max_workers}  |  Timeout: {self.timeout}s"))
        print("-" * 52)

        progress = ProgressBar(len(ports_to_scan))

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(self._scan_port, port): port for port in ports_to_scan}
            for future in as_completed(futures):
                port = futures[future]
                try:
                    is_open = future.result()
                except Exception:
                    is_open = False

                if is_open:
                    self.open_ports.append({"port": port})
                    service = self.common_ports.get(port, "Unknown")
                    sys.stdout.write("\r" + " " * 90 + "\r")
                    print(f"  {Color.green('OPEN')}  {port:<6} {service}")
                else:
                    self.closed_ports.append(port)
                progress.update()

        progress.finish()

        self.scan_end_time = datetime.datetime.now()
        print(f"Scan finished at {self.scan_end_time.strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"Total scan duration: {self.scan_end_time - self.scan_start_time}")

        return self.open_ports, self.closed_ports

    def _scan_port(self, port):
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            result = sock.connect_ex((self.target_ip, port))
            return result == 0
        except socket.error:
            return False
        finally:
            try:
                sock.close()
            except Exception:
                pass


class ScanResult:
    def __init__(self, target_ip, target_hostname, open_ports, closed_ports, start_time, end_time):
        self.target_ip = target_ip
        self.target_hostname = target_hostname
        self.open_ports = open_ports      # list of {"port": int}
        self.closed_ports = closed_ports  # list of int
        self.start_time = start_time
        self.end_time = end_time
        self.duration = end_time - start_time


class ReportGenerator:
    def __init__(self, scan_result, common_ports_dict):
        self.result = scan_result
        self.common_ports = common_ports_dict

    def generate_report_text(self):
        r = self.result
        lines = []
        lines.append("=" * 54)
        lines.append("               PORT SCAN REPORT")
        lines.append("=" * 54)
        lines.append(f"Date:            {r.start_time.strftime('%Y-%m-%d')}")
        lines.append(f"Time:            {r.start_time.strftime('%H:%M:%S')}")
        lines.append(f"Target:          {r.target_hostname}")
        lines.append(f"Resolved IP:     {r.target_ip}")
        lines.append(f"Scan Duration:   {r.duration}")
        lines.append("-" * 54)
        total = len(r.open_ports) + len(r.closed_ports)
        lines.append(f"Ports Scanned:   {total}")
        lines.append(f"Open Ports:      {len(r.open_ports)}")
        lines.append(f"Closed/Filtered: {len(r.closed_ports)}")
        lines.append("-" * 54)
        lines.append("Open Ports Detail:")
        lines.append(f"  {'PORT':<8}{'SERVICE'}")
        if not r.open_ports:
            lines.append("  No open ports found.")
        else:
            for entry in sorted(r.open_ports, key=lambda e: e["port"]):
                port = entry["port"]
                service = self.common_ports.get(port, "Unknown")
                lines.append(f"  {port:<8}{service}")
        lines.append("=" * 54)
        return "\n".join(lines)

    def generate_report_dict(self):
        r = self.result
        return {
            "target_hostname": r.target_hostname,
            "target_ip": r.target_ip,
            "start_time": r.start_time.isoformat(),
            "end_time": r.end_time.isoformat(),
            "duration_seconds": r.duration.total_seconds(),
            "ports_scanned": len(r.open_ports) + len(r.closed_ports),
            "open_ports": [
                {
                    "port": e["port"],
                    "service": self.common_ports.get(e["port"], "Unknown"),
                }
                for e in sorted(r.open_ports, key=lambda e: e["port"])
            ],
            "closed_ports": sorted(r.closed_ports),
        }

    def save_report(self, filename="report.txt"):
        try:
            if filename.lower().endswith(".json"):
                content = json.dumps(self.generate_report_dict(), indent=2)
            else:
                content = self.generate_report_text()
            with open(filename, 'w') as file:
                file.write(content)
            print(Color.green(f"\nReport successfully saved to {filename}"))
        except IOError as e:
            print(Color.red(f"\nError saving report to {filename}: {e}"))
        except Exception as e:
            print(Color.red(f"\nAn unexpected error occurred while saving the report: {e}"))


class Application:
    def __init__(self):
        self.common_ports = {
            20: "FTP Data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
            53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP",
            110: "POP3", 111: "RPCbind", 123: "NTP", 135: "MS RPC",
            139: "NetBIOS", 143: "IMAP", 161: "SNMP", 194: "IRC",
            389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
            514: "Syslog", 587: "SMTP (Submission)", 636: "LDAPS",
            993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1521: "Oracle DB",
            2049: "NFS", 27017: "MongoDB", 3306: "MySQL", 3389: "RDP",
            5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP Proxy",
            8443: "HTTPS Alt", 9200: "Elasticsearch",
        }
        self.last_report = None
        self.last_report_text = None
        print(Color.bold("Port Scanner Application Initialized."))

    DEFAULT_MAX_WORKERS = 100
    DEFAULT_TIMEOUT = 1.0

    
    _HOSTNAME_LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")

    def _is_valid_hostname(self, hostname):
        
        if not hostname or len(hostname) > 253:
            return False

  
        if re.fullmatch(r"[0-9.]+", hostname):
            return False

        candidate = hostname[:-1] if hostname.endswith(".") else hostname
        labels = candidate.split(".")
        if not labels:
            return False

        return all(self._HOSTNAME_LABEL_RE.match(label) for label in labels)

    def _display_menu(self):
        print("\n" + "=" * 38)
        print(Color.bold("      Python Port Scanner"))
        print("=" * 38)
        print("1. Scan Common Ports")
        print("2. Scan Custom Port Range")
        print("3. View Last Report")
        print("4. About")
        print("5. Exit")

    def _view_last_report(self):
        if self.last_report_text:
            print("\n" + self.last_report_text)
        else:
            print(Color.yellow("No report available yet. Please perform a scan first."))

    def _display_about(self):
        print("\nPython Port Scanner for authorized security testing")
        print("Version: 2.0")
        print("Developed by: Kribesh Thapa")
        print("Features: concurrent TCP connect scanning,")
        print("          progress/ETA display, text and JSON reports.")
        print(Color.yellow("Only scan hosts you own or are authorized to test."))

    def _run_scan(self, target_ip, original_target, ports_to_scan):
        scanner = PortScanner(
            target_ip, original_target,
            common_ports=self.common_ports,
            max_workers=self.DEFAULT_MAX_WORKERS,
            timeout=self.DEFAULT_TIMEOUT,
        )
        open_ports, closed_ports = scanner.perform_scan(ports_to_scan)
        scan_result = ScanResult(
            target_ip, original_target, open_ports, closed_ports,
            scanner.scan_start_time, scanner.scan_end_time
        )
        self._process_scan_result(scan_result)

    def _scan_common_ports(self, target_ip, original_target):
        print(f"Scanning {len(self.common_ports)} common ports on {original_target} ({target_ip})...")
        self._run_scan(target_ip, original_target, list(self.common_ports.keys()))

    def _scan_custom_ports(self, target_ip, original_target):
        while True:
            port_range_input = input("Enter port range: ").strip()
            if not port_range_input:
                print("Port range cannot be empty.")
                continue
            try:
                ports_to_scan = []
                if '-' in port_range_input:
                    start_port, end_port = map(int, port_range_input.split('-'))
                    if not (1 <= start_port <= 65535 and 1 <= end_port <= 65535 and start_port <= end_port):
                        print("Invalid range. Ports must be 1-65535 and start <= end.")
                        continue
                    ports_to_scan = list(range(start_port, end_port + 1))
                elif ',' in port_range_input:
                    ports_to_scan = [int(p.strip()) for p in port_range_input.split(',')]
                    if not all(1 <= p <= 65535 for p in ports_to_scan):
                        print("Invalid port number in list. Ports must be 1-65535.")
                        continue
                else:
                    port = int(port_range_input)
                    if not (1 <= port <= 65535):
                        print("Invalid port number. Port must be 1-65535.")
                        continue
                    ports_to_scan = [port]
                break
            except ValueError:
                print("Invalid input. Use a range (1-1000) or comma-separated ports (80,443).")
                continue

        print(f"Scanning {len(ports_to_scan)} port(s) on {original_target} ({target_ip})...")
        self._run_scan(target_ip, original_target, ports_to_scan)

    def _process_scan_result(self, scan_result):
        self.last_report = scan_result
        report_generator = ReportGenerator(scan_result, self.common_ports)
        self.last_report_text = report_generator.generate_report_text()

        print("\n" + Color.bold("Scan Summary:"))
        print(f"Target: {scan_result.target_hostname} ({scan_result.target_ip})")
        total = len(scan_result.open_ports) + len(scan_result.closed_ports)
        print(f"Total Ports Scanned: {total}")
        print(f"Open Ports: {Color.green(str(len(scan_result.open_ports)))}")
        if scan_result.open_ports:
            print(f"  {'PORT':<8}{'SERVICE'}")
            for entry in sorted(scan_result.open_ports, key=lambda e: e["port"]):
                port = entry["port"]
                service = self.common_ports.get(port, "Unknown Service")
                print(f"  {Color.green(str(port)):<17}{service}")
        print(f"Closed/Filtered Ports: {len(scan_result.closed_ports)}")
        print(f"Scan Duration: {scan_result.duration}")

        while True:
            save_choice = input("\nSave this report? (yes/no): ").lower().strip()
            if save_choice == 'yes':
                fmt = input("Format - (t)ext or (j)son? [t]: ").strip().lower()
                default_name = "report.json" if fmt == "j" else "report.txt"
                filename = input(f"Filename [{default_name}]: ").strip() or default_name
                if os.path.exists(filename):
                    if input(f"'{filename}' exists. Overwrite? (yes/no): ").lower().strip() != 'yes':
                        new_filename = input("Enter a new filename: ").strip()
                        if not new_filename:
                            print("No filename provided. Report not saved.")
                            break
                        filename = new_filename
                report_generator.save_report(filename)
                break
            elif save_choice == 'no':
                print("Report not saved.")
                break
            else:
                print("Invalid choice. Please enter 'yes' or 'no'.")

    def _get_target(self):
        while True:
            target_input = input("Enter target IP address or hostname: ").strip()
            if not target_input:
                print("Target cannot be empty. Please try again.")
                continue

           
            try:
                ip_obj = ipaddress.ip_address(target_input)
                return str(ip_obj), target_input
            except ValueError:
                pass

          
            if not self._is_valid_hostname(target_input):
                print(Color.red(f"Error: '{target_input}' is not a valid IP address or hostname."))
                continue

            try:
                ip_address = socket.gethostbyname(target_input)
                ipaddress.ip_address(ip_address)  # sanity check the resolved result too
                return ip_address, target_input
            except socket.gaierror:
                print(Color.red(f"Error: Could not resolve hostname '{target_input}'."))
            except ValueError:
                print(Color.red(f"Error: Invalid IP address or hostname '{target_input}'."))

    def run(self):
        while True:
            try:
                self._display_menu()
                choice = input("Enter your choice: ").strip()

                if choice == '1':
                    print("\n--- Scan Common Ports ---")
                    target_ip, original_target = self._get_target()
                    if target_ip:
                        try:
                            self._scan_common_ports(target_ip, original_target)
                        except KeyboardInterrupt:
                            print("\nScan interrupted by user (Ctrl+C).")

                elif choice == '2':
                    print("\n--- Scan Custom Port Range ---")
                    target_ip, original_target = self._get_target()
                    if target_ip:
                        try:
                            self._scan_custom_ports(target_ip, original_target)
                        except KeyboardInterrupt:
                            print("\nScan interrupted by user (Ctrl+C).")

                elif choice == '3':
                    print("\n--- View Last Report ---")
                    self._view_last_report()
                elif choice == '4':
                    print("\n--- About ---")
                    self._display_about()
                elif choice == '5':
                    print("Exiting Port Scanner. Goodbye!")
                    break
                else:
                    print("Invalid choice. Please try again.")
            except KeyboardInterrupt:
                print("\nApplication interrupted by user (Ctrl+C). Exiting...")
                break
            except Exception as e:
                print(Color.red(f"\nAn unexpected error occurred in the main loop: {e}"))


if __name__ == "__main__":
    app = Application()
    app.run()