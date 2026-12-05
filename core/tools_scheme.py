tools_scheme = [
    {
        "type": "function",
        "name": "find_local_networks",
        "description": (
            "Find active local IPv4 networks, excluding loopback and link-local "
            "interfaces. If exactly one network is found, automatically ARP-scan "
            "it and return responding hosts with their IP and MAC addresses. "
            "If multiple networks are found, return the candidate networks. "
            "Use only for the authorized lab network."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False,
        },
        "strict": True,
    },
    {
        "type": "function",
        "name": "scan_network",
        "description": (
            "Scan the specified IPv4 subnet on the specified local network "
            "interface using ARP. Return responding devices as a list of IP "
            "and MAC address pairs. Use only for an authorized lab subnet "
            "and its connected interface."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "target_ip": {
                    "type": "string",
                    "description": "IPv4 subnet to scan using ARP, for example 192.168.50.0/24.",
                },
                "interface_name": {
                    "type": "string",
                    "description": "Name of the local network interface connected to this subnet, for example eth0.",
                },
            },
            "required": ["target_ip", "interface_name"],
            "additionalProperties": False,
        },
        "strict": True,
    },
    {
        "type": "function",
        "name": "scan_ports",
        "description": (
            "Check TCP ports on a host in the authorized lab network. Return "
            "each port, its likely service based on the port number, and its "
            "status: open, closed, or no_response. Set ports to null to use "
            "DEFAULT_PORTS, or provide a list of specific port numbers."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "IPv4 address of a host in the authorized lab network.",
                },
                "ports": {
                    "type": ["array", "null"],
                    "items": {"type": "integer"},
                    "description": "TCP port numbers to scan, or null to use DEFAULT_PORTS.",
                },
            },
            "required": ["host", "ports"],
            "additionalProperties": False,
        },
        "strict": True,
    },
    {
        "type": "function",
        "name": "inspect_service",
        "description": (
            "Inspect specified TCP ports on a host in the authorized lab "
            "network. Send an HTTP GET request on ports 80 and 8080; on other "
            "ports, read the initial banner and recognize SSH when available. "
            "Return the port, detected protocol, service name, and version "
            "when available; otherwise use unknown."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "IPv4 address of a host in the authorized lab network.",
                },
                "ports": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "description": "List of open TCP ports to inspect for service and version information. Use ports reported as open by scan_ports, for example [22, 80].",
                },
            },
            "required": ["host", "ports"],
            "additionalProperties": False,
        },
        "strict": True,
    },
]
