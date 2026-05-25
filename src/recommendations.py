RECOMMENDATIONS = {
    "Interface Flap": "Check cable, SFP/transceiver, remote peer, interface counters, speed/duplex, and port-channel configuration.",
    "MAC Flap": "Check L2 loop, STP topology, duplicate uplinks, port-channel consistency, VLAN design, and connected endpoint movement.",
    "Process Hog": "Check switch CPU, process utilization, IOS-XE known bugs, control-plane load, and consider software upgrade if recurring.",
    "Config Change": "Validate user, source IP, change ticket, configuration diff, and whether the change aligns with maintenance window.",
    "Unsupported Transceiver": "Replace with supported optics or verify vendor compatibility and platform transceiver support matrix.",
    "License Warning": "Check Cisco Smart Licensing registration, entitlement status, and renewal/registration path.",
    "Login Burst": "Verify user activity, source IP, AAA logs, access policy, and check for scripted or unauthorized login attempts.",
}


def get_recommendation(issue_type: str) -> str:
    return RECOMMENDATIONS.get(issue_type, "Investigate related logs, affected device, recent changes, and operational impact.")
