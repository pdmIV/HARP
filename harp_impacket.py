"""Resolve Impacket entry points once inside the selected Kali runtime."""

GUIDANCE = (
    "Use impacket.tools from the session context as the installed launcher map. "
    "Prefer an available impacket-* executable; use a listed Python script only "
    "when its executable is absent. Do not assume a documentation examples path, "
    "reprobe the installation, or read impacket.__version__ to locate a command. "
    "If a needed tool is missing from the map, inspect that exact tool once."
)

PYTHON_PROBE = r"""
import shlex,shutil
from pathlib import Path

names={
 'secretsdump':('impacket-secretsdump','secretsdump.py'),
 'getnpusers':('impacket-GetNPUsers','GetNPUsers.py'),
 'lookupsid':('impacket-lookupsid','lookupsid.py'),
 'getadusers':('impacket-GetADUsers','GetADUsers.py'),
 'dacledit':('impacket-dacledit','dacledit.py'),
 'addcomputer':('impacket-addcomputer','addcomputer.py'),
 'finddelegation':('impacket-findDelegation','findDelegation.py'),
 'getst':('impacket-getST','getST.py'),
 'gettgt':('impacket-getTGT','getTGT.py'),
 'mssqlclient':('impacket-mssqlclient','mssqlclient.py'),
 'psexec':('impacket-psexec','psexec.py'),
 'wmiexec':('impacket-wmiexec','wmiexec.py'),
}
examples=(Path('/usr/share/doc/python3-impacket/examples'),
          Path('/usr/share/impacket/examples'))
impacket_tools={}
for key,(entry,script) in names.items():
    executable=shutil.which(entry)
    if executable:
        impacket_tools[key]=shlex.quote(executable)
        continue
    found=next((root/script for root in examples if (root/script).is_file()),None)
    if found:
        impacket_tools[key]='python3 '+shlex.quote(str(found))
"""


def card(tools) -> dict:
    allowed = {"secretsdump", "getnpusers", "lookupsid", "getadusers", "dacledit",
               "addcomputer", "finddelegation", "getst", "gettgt", "mssqlclient",
               "psexec", "wmiexec"}
    if (not isinstance(tools, dict) or any(key not in allowed or
            not isinstance(value, str) or not value or len(value) > 300
            for key, value in tools.items())):
        return {"available": False, "tools": {}, "error": "Impacket path check did not return a valid tool map"}
    return {"available": bool(tools), "tools": tools}
