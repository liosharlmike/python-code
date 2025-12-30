import os
import sys
import subprocess
from datetime import datetime

def check_root():
    if os.geteuid() != 0:
        print("Please run as root.")
        sys.exit(1)

def create_output_dir():
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    output_dir = os.path.join("/root", "usb_scan_reports", timestamp)
    os.makedirs(output_dir, exist_ok=True)
    return output_dir

def run_nmap(ip_range, output_dir):
    print("[+] Running Nmap host discovery and port scan...")
    nmap_cmd = ["nmap", "-sS", "-Pn", "-T4", ip_range, "-oG", os.path.join(output_dir, "initial_scan.txt")]
    try:
        subprocess.run(nmap_cmd, check=True)
    except subprocess.CalledProcessError as e:
        print(f"[-] Nmap scan failed: {e}")
        sys.exit(1)
    except FileNotFoundError:
        print("[-] Nmap not found. Please install nmap.")
        sys.exit(1)

def parse_nmap_output(scan_file):
    hosts = {}
    with open(scan_file, 'r') as f:
        for line in f:
            if line.startswith("Host:") and "Ports:" in line:
                parts = line.split()
                if len(parts) > 1:
                    ip = parts[1]
                    # Extract port information
                    port_info = ""
                    for part in parts:
                        if part.startswith("Ports:"):
                            port_info = part[7:]  # Remove "Ports:" prefix
                            break
                    hosts[ip] = port_info
    return hosts

def display_hosts(hosts):
    print("\n[+] Hosts with open ports found:")
    for idx, (ip, ports) in enumerate(hosts.items(), 1):
        print(f"{idx}) {ip} - Open Ports: {ports}")

def get_user_choice(hosts):
    print("\nSelect a target IP for vulnerability scan:")
    try:
        choice = int(input("Enter the number corresponding to the IP: "))
        if 1 <= choice <= len(hosts):
            return list(hosts.keys())[choice - 1]
        else:
            print("Invalid choice. Exiting.")
            sys.exit(1)
    except ValueError:
        print("Invalid input. Exiting.")
        sys.exit(1)

def run_tool(tool_name, args, output_file):
    try:
        print(f"[+] Running {tool_name}...")
        with open(output_file, 'w') as f:
            subprocess.run(args, stdout=f, stderr=subprocess.STDOUT, check=True)
    except FileNotFoundError:
        print(f"[-] {tool_name} not found. Skipping.")
        with open(output_file, 'w') as f:
            f.write(f"{tool_name} not found. Install {tool_name} to use this feature.\n")
    except subprocess.CalledProcessError as e:
        print(f"[-] {tool_name} failed: {e}")
        with open(output_file, 'w') as f:
            f.write(f"{tool_name} execution failed: {e}\n")

def run_tools(selected_ip, host_dir):
    # Run Nikto
    run_tool("Nikto", ["nikto", "-host", selected_ip], os.path.join(host_dir, "nikto.txt"))
    
    # Run WhatWeb
    run_tool("WhatWeb", ["whatweb", "-v", f"http://{selected_ip}"], os.path.join(host_dir, "whatweb.txt"))
    
    # Run SQLMap
    run_tool("SQLMap", [
        "sqlmap", "-u", f"http://{selected_ip}", "--batch", "--crawl=1",
        "--level=1", "--risk=1", "--threads=2"
    ], os.path.join(host_dir, "sqlmap.txt"))

def generate_summary(selected_ip, host_dir):
    summary_file = os.path.join(host_dir, "summary.txt")
    with open(summary_file, 'w') as out:
        out.write(f"Vulnerability Scan Summary for {selected_ip}\n")
        out.write("------------------------------------------\n")
        
        # WhatWeb Output
        out.write("\nWhatWeb Output:\n")
        try:
            with open(os.path.join(host_dir, "whatweb.txt")) as f:
                out.write(f.read())
        except FileNotFoundError:
            out.write("WhatWeb report not found.\n")
        
        # Nikto Vulnerabilities
        out.write("\nNikto Vulnerabilities:\n")
        try:
            with open(os.path.join(host_dir, "nikto.txt")) as f:
                for line in f:
                    if any(keyword in line.lower() for keyword in ["osvdb", "server:", "vulnerable"]):
                        out.write(line)
        except FileNotFoundError:
            out.write("Nikto report not found.\n")
        
        # SQLMap Findings
        out.write("\nSQLMap Findings:\n")
        try:
            with open(os.path.join(host_dir, "sqlmap.txt")) as f:
                for line in f:
                    if any(keyword in line.lower() for keyword in ["sql", "parameter", "vulnerable"]):
                        out.write(line)
        except FileNotFoundError:
            out.write("SQLMap report not found.\n")
    
    print("\n[+] All done! Reports saved in", host_dir)
    print("\nSummary:")
    try:
        with open(summary_file) as f:
            print(f.read())
    except FileNotFoundError:
        print("Summary file not found.")

def main():
    check_root()
    print("Welcome to Liosharl Toolkit")
    output_dir = create_output_dir()
    ip_range = input("Enter the IP range to scan (e.g., 192.168.0.0/24): ")
    
    run_nmap(ip_range, output_dir)
    scan_file = os.path.join(output_dir, "initial_scan.txt")
    hosts = parse_nmap_output(scan_file)
    
    if not hosts:
        print("No live hosts found. Exiting.")
        sys.exit(0)
    
    display_hosts(hosts)
    selected_ip = get_user_choice(hosts)
    print(f"[+] Performing vulnerability analysis on {selected_ip}...")
    
    host_dir = os.path.join(output_dir, selected_ip)
    os.makedirs(host_dir, exist_ok=True)
    
    run_tools(selected_ip, host_dir)
    generate_summary(selected_ip, host_dir)

if __name__ == "__main__":
    main()