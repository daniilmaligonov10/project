from tools.host_discovery import (
    find_local_networks,
    scan_network,
    scan_ports,
    inspect_service,
)

tools_dict = {
    "find_local_networks":find_local_networks,
    "scan_network": scan_network,
    "scan_ports": scan_ports,
    "inspect_service": inspect_service,
}

def execute_tool(func, arg):
    if func in tools_dict:
        function = tools_dict[func]
        return function(**arg)
    else:
        return("invalid function name")
