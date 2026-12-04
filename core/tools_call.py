from tools.host_discovery import (
    find_local_networks,
    scan_network,
    scan_ports,
    inspect_service,
    check_http_put,
)

tools_dict = {
    "find_local_networks":find_local_networks,
    "scan_network": scan_network,
    "scan_ports": scan_ports,
    "inspect_service": inspect_service,
    "check_http_put": check_http_put,
}

def execute_tool(func, arg):
    if func in tools_dict:
        function = tools_dict[func]
        return function(**arg)
    else:
        return("invalid function name")
