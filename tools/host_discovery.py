from scapy.all import ARP, Ether, srp
import errno
import psutil
import ipaddress
import socket
import re
import uuid
import os
import ssl

DEFAULT_PORTS = [21, 22, 23, 80, 443, 554, 8080, 8443, 8983]
PORT_NAMES = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    80: "http",
    443: "https",
    554: "rtsp",
    8080: "http-proxy",
    8443: "https-alt",
    8983: "solr",
}


def find_local_networks():
    networks = []
    for name,addresses in psutil.net_if_addrs().items():
        stats = psutil.net_if_stats().get(name)
        if stats is None or not stats.isup:
            continue
        for address in addresses:
            if address.family != socket.AF_INET or not address.netmask:
                continue
            interface = ipaddress.ip_interface( f'{address.address}/{address.netmask}')

            if interface.ip.is_loopback or interface.ip.is_link_local:
                continue
            networks.append((name, interface.ip, interface.network))

    if not networks:
        return("no ip4 networks found")
    if len(networks) != 1:
        return(networks)
    else:
        network_name, _, network = networks[0]
        return scan_network(network, network_name)
        
        
def scan_network(target_ip, interface_name):
    arp = ARP(pdst=str(target_ip))
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")
    packet = ether / arp
    result = srp(packet, iface=interface_name, timeout=5, verbose=0)[0]
    clients = []

    for sent, received in result:
        clients.append({"ip": received.psrc, "mac": received.hwsrc})

    return clients

def scan_ports(host, ports=None):
    if ports is None:
        ports = DEFAULT_PORTS
    scanned_ports = []
    # opened_ports = []
     # closed_ports=[]

    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.5)
            result = sock.connect_ex((host, port))
            
        if result == 0:
            status = "open"
        elif result == errno.ECONNREFUSED:
            status = "closed"
        else:
            status = "no_response"

        scanned_ports.append({
            "port": port,
            "service": PORT_NAMES.get(port, "unknown"),
            "status": status,
        })

    return scanned_ports
        
def inspect_service(host,ports):
    inspection_result = []
    for port in ports:
        service = "unknown"
        version = "unknown"
        name = "unknown"
        banner = ""
        try:
            with socket.create_connection((host, port), timeout=2) as s:
                s.settimeout(2)
                if port in (80, 8080):
                    request = (
                        f"GET / HTTP/1.1\r\n"
                        f"Host: {host}\r\n"
                        "Connection: close\r\n"
                        "\r\n"
                    )
                    s.sendall(request.encode("ascii"))
                    response = s.recv(4096)
                    http_text = response.decode("utf-8", errors="replace")
                    if http_text.startswith("HTTP/"):
                        name = "HTTP"
                        service = "HTTP"
                        title_match = re.search(
                            r"<title>Apache Tomcat/([^<]+)</title>",
                            http_text,
                            re.IGNORECASE,
                        )
                        if title_match:
                            service = "Apache Tomcat"
                            version = title_match.group(1).strip()
                    for line in http_text.splitlines():
                        if line.lower().startswith("server:"):
                            value = line.split(":", 1)[1].strip()
                            if "/" in value:
                                service,version = value.split("/", 1)
                            else:
                                service = value
                            break
                else:
                    try:
                        raw_banner = s.recv(1024)
                        banner = raw_banner.decode("utf-8", errors="replace").strip()
                    except socket.timeout:
                        banner = ""

                    if banner.startswith("SSH-"):
                        name = "SSH"
                        info = banner.split("-", 2)[2]
                        if "_" in info:
                            service, version = info.rsplit("_", 1)
                        else:
                            service = info

        except OSError:
            pass

        inspection_result.append({
            "port": port,
            "name": name,
            "service": service,
            "version": version,
        })

    return inspection_result


def check_http_put(host, port, scheme):
    try:
        target_ip = ipaddress.ip_address(host)
    except ValueError:
        return {"status": "refused", "reason": "Use an IP address inside an authorized lab CIDR."}

    authorized_cidrs = os.getenv("TS_AUTHORIZED_CIDRS", "")
    try:
        lab_networks = [
            ipaddress.ip_network(value.strip(), strict=False)
            for value in authorized_cidrs.split(",")
            if value.strip()
        ]
    except ValueError:
        return {"status": "error", "reason": "TS_AUTHORIZED_CIDRS contains an invalid CIDR."}

    if (
        not target_ip.is_private
        or target_ip.is_loopback
        or target_ip.is_link_local
        or not any(target_ip in network for network in lab_networks)
    ):
        return {"status": "refused", "reason": "Target is outside the configured authorized lab CIDRs."}

    if not isinstance(port, int) or not 1 <= port <= 65535:
        return {"status": "refused", "reason": "Port must be between 1 and 65535."}
    if scheme not in ("http", "https"):
        return {"status": "refused", "reason": "Scheme must be http or https."}

    filename = f".ts-lab-check-{uuid.uuid4().hex}.txt"
    marker = f"temporary-lab-marker-{uuid.uuid4().hex}"

    def send_http(method, path, body=""):
        request = (
            f"{method} {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Content-Length: {len(body.encode('utf-8'))}\r\n"
            "Connection: close\r\n\r\n"
            f"{body}"
        )
        with socket.create_connection((host, port), timeout=3) as sock:
            sock.settimeout(3)
            if scheme == "https":
                context = ssl.create_default_context()
                sock = context.wrap_socket(sock, server_hostname=host)
            sock.sendall(request.encode("utf-8"))
            chunks = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        response = b"".join(chunks).decode("utf-8", errors="replace")
        status_line = response.splitlines()[0] if response else ""
        status_match = re.search(r"HTTP/\S+\s+(\d{3})", status_line)
        return (int(status_match.group(1)) if status_match else None), response

    put_status = None
    read_back = False
    cleanup_status = None
    uploaded_path = None
    try:
        for path in (f"/{filename}", f"/{filename}/"):
            put_status, _ = send_http("PUT", path, marker)
            if put_status in (200, 201, 202, 204):
                uploaded_path = path
                break

        if uploaded_path:
            read_path = uploaded_path.rstrip("/")
            _, get_response = send_http("GET", read_path)
            read_back = marker in get_response
    except OSError as error:
        return {"status": "error", "reason": str(error)}
    finally:
        if uploaded_path:
            try:
                cleanup_status, _ = send_http("DELETE", uploaded_path.rstrip("/"))
                if cleanup_status not in (200, 202, 204) and uploaded_path.endswith("/"):
                    cleanup_status, _ = send_http("DELETE", uploaded_path)
            except OSError:
                cleanup_status = None

    confirmed = uploaded_path is not None and read_back
    return {
        "status": "writable_put_confirmed" if confirmed else "not_confirmed",
        "details": "The service accepted and served a temporary plain-text file via HTTP PUT." if confirmed else "The temporary-file check did not confirm writable HTTP PUT behavior.",
        "put_status": put_status,
        "marker_read_back": read_back,
        "cleanup_status": cleanup_status,
        "scope": f"{scheme}://{host}:{port}",
        "note": "This confirms writable PUT behavior only; it does not by itself identify a specific CVE. A non-success cleanup_status means the marker may need manual removal.",
    }


                





                
                  

   
        
        





            
