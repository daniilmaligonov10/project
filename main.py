import os
from core.agent import run_agent
if __name__ == "__main__":
    lab_cidr = os.getenv("LAB_CIDR")
    lab_cve = os.getenv("LAB_CVE_ID", "selected lab scenario")
    target = f"authorized {lab_cve} lab on subnet {lab_cidr}" if lab_cidr else f"authorized {lab_cve} lab"
    print(run_agent(target))
