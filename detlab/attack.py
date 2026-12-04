"""ATT&CK Enterprise names and tactics for the techniques this lab touches.

Hand-maintained (no network fetch). Tactic labels follow ATT&CK v16. Only the
first tactic is used for grouping in the report.
"""

TECHNIQUES = {
    "T1007": ("System Service Discovery", ["discovery"]),
    "T1012": ("Query Registry", ["discovery"]),
    "T1016": ("System Network Configuration Discovery", ["discovery"]),
    "T1027": ("Obfuscated Files or Information", ["defense-evasion"]),
    "T1027.010": ("Obfuscated Files or Information: Command Obfuscation", ["defense-evasion"]),
    "T1033": ("System Owner/User Discovery", ["discovery"]),
    "T1036.003": ("Masquerading: Rename Legitimate Utilities", ["defense-evasion"]),
    "T1036.005": ("Masquerading: Match Legitimate Resource Name or Location", ["defense-evasion"]),
    "T1049": ("System Network Connections Discovery", ["discovery"]),
    "T1057": ("Process Discovery", ["discovery"]),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", ["execution"]),
    "T1059.005": ("Command and Scripting Interpreter: Visual Basic", ["execution"]),
    "T1069.001": ("Permission Groups Discovery: Local Groups", ["discovery"]),
    "T1070.004": ("Indicator Removal: File Deletion", ["defense-evasion"]),
    "T1082": ("System Information Discovery", ["discovery"]),
    "T1083": ("File and Directory Discovery", ["discovery"]),
    "T1087.001": ("Account Discovery: Local Account", ["discovery"]),
    "T1112": ("Modify Registry", ["defense-evasion", "persistence"]),
    "T1124": ("System Time Discovery", ["discovery"]),
    "T1135": ("Network Share Discovery", ["discovery"]),
    "T1140": ("Deobfuscate/Decode Files or Information", ["defense-evasion"]),
    "T1201": ("Password Policy Discovery", ["discovery"]),
    "T1202": ("Indirect Command Execution", ["defense-evasion"]),
    "T1222.001": ("File and Directory Permissions Modification: Windows File and Directory Permissions Modification",
                  ["defense-evasion"]),
    "T1490": ("Inhibit System Recovery", ["impact"]),
    "T1547.001": ("Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
                  ["persistence", "privilege-escalation"]),
    "T1564.001": ("Hide Artifacts: Hidden Files and Directories", ["defense-evasion"]),
    "T1564.004": ("Hide Artifacts: NTFS File Attributes", ["defense-evasion"]),
    "T1614.001": ("System Location Discovery: System Language Discovery", ["discovery"]),
}

TACTIC_ORDER = ["execution", "persistence", "privilege-escalation", "defense-evasion", "discovery", "impact"]


def name(tid: str) -> str:
    return TECHNIQUES.get(tid, (tid, []))[0]


def tactic(tid: str) -> str:
    tactics = TECHNIQUES.get(tid, ("", ["other"]))[1]
    return tactics[0] if tactics else "other"
