#!/usr/bin/env python3
"""Generate tests/fixtures/contoso.json: a fictional, deterministic replay of every sfscan query.

All names, IDs and IPs are made up (Contoso, TEST-NET addresses). Rerun after adding a check:
    python tools/gen_contoso_fixture.py
"""
from __future__ import annotations

import json
import random
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "tests" / "fixtures" / "contoso.json"

TENANT = "c0ffee00-1234-4abc-9def-00000000c0de"
MCSB = "1f3afdf9-d0c9-4c3d-847f-89da613e70a8"
NIST = "179d1daa-458f-4e47-8086-2a68d0d6c38f"
OWNER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
CONTRIB = "b24988ac-6180-42a0-ab88-20f7382dd24c"

rnd = random.Random(20261205)


SUBS = [
    # key, name, mg chain (immediate parent first), env, location
    ("prodcore", "Contoso-Prod-Core", ["contoso-prod", "contoso-landingzones", TENANT], "prod", "canadacentral"),
    ("prodapps", "Contoso-Prod-Apps", ["contoso-prod", "contoso-landingzones", TENANT], "prod", "canadacentral"),
    ("conn", "Contoso-Connectivity", ["contoso-platform", TENANT], "prod", "canadacentral"),
    ("ident", "Contoso-Identity", ["contoso-platform", TENANT], "prod", "canadaeast"),
    ("devtest", "Contoso-Dev-Test", ["contoso-nonprod", "contoso-landingzones", TENANT], "dev", "eastus2"),
    ("sandbox", "Contoso-Sandbox", [TENANT], "sandbox", "eastus"),
    ("legacy", "Contoso-Legacy-DC", ["contoso-legacy", TENANT], "prod", "eastus"),
]
SUB_ID = {k: f"0c0a{i:04d}-5b5c-4d1e-9f00-c0a0000{i:05d}" for i, (k, *_r) in enumerate(SUBS, 1)}
SUB_ID["disabled"] = "0c0a0099-5b5c-4d1e-9f00-c0a000000099"
SUB_META = {k: (n, chain, env, loc) for k, n, chain, env, loc in SUBS}


def rid(sub: str, rg: str, rtype: str, name: str) -> str:
    return f"/subscriptions/{SUB_ID[sub]}/resourceGroups/{rg}/providers/{rtype}/{name}"


def base(sub: str, rg: str, rtype: str, name: str, tags: Dict[str, str] = None, loc: str = None) -> Dict[str, Any]:
    return {"id": rid(sub, rg, rtype, name), "name": name, "resourceGroup": rg, "subscriptionId": SUB_ID[sub],
            "location": loc or SUB_META[sub][3], "tags": tags if tags is not None else {}, "type": rtype.lower()}


def env_tags(sub: str, full: bool = True) -> Dict[str, str]:
    env = SUB_META[sub][2]
    t = {"environment": "production" if env == "prod" else env}
    if full:
        t.update({"owner": "cloudops@contoso.example", "costcenter": "CC-" + str(4100 + list(SUB_META).index(sub))})
    return t


queries: Dict[str, Any] = {}

# ---- subscriptions ----------------------------------------------------------
queries["subscriptions"] = [
    {"subscriptionId": SUB_ID[k], "name": n, "state": "Enabled", "tenantId": TENANT,
     "mgChain": [{"name": c, "displayName": c} for c in chain]} for k, n, chain, _e, _l in SUBS
] + [{"subscriptionId": SUB_ID["disabled"], "name": "Contoso-Old-Trial", "state": "Disabled", "tenantId": TENANT,
      "mgChain": [{"name": TENANT}]}]

# ---- VMs --------------------------------------------------------------------
VM_PLAN = {"prodcore": 22, "prodapps": 18, "conn": 4, "ident": 4, "devtest": 16, "sandbox": 6, "legacy": 12}
IMAGES = [
    ("Windows", "WindowsServer", "2022-datacenter-azure-edition", "Windows Server 2022 Datacenter", "10.0.20348"),
    ("Windows", "WindowsServer", "2019-Datacenter", "Windows Server 2019 Datacenter", "10.0.17763"),
    ("Windows", "WindowsServer", "2016-Datacenter", "Windows Server 2016 Datacenter", "10.0.14393"),
    ("Windows", "WindowsServer", "2012-R2-Datacenter", "Windows Server 2012 R2 Datacenter", "6.3.9600"),
    ("Linux", "0001-com-ubuntu-server-jammy", "22_04-lts-gen2", "ubuntu", "22.04"),
    ("Linux", "RHEL", "8-lvm-gen2", "redhat", "8.9"),
]
SIZES = ["Standard_D4s_v5", "Standard_D2s_v5", "Standard_E8s_v5", "Standard_D4s_v3", "Standard_DS2_v2",
         "Standard_B2ms", "Standard_F4s_v2", "Standard_D8as_v5"]
vms: List[Dict[str, Any]] = []
for sub, count in VM_PLAN.items():
    for i in range(1, count + 1):
        legacy = sub == "legacy"
        img = IMAGES[rnd.choice([2, 3, 3, 4]) if legacy else rnd.choice([0, 0, 1, 1, 2, 4, 4, 5])]
        os_type, offer, sku, os_name, os_ver = img
        role = {"Windows": ["app", "web", "sql", "dc", "file"], "Linux": ["api", "web", "kafka", "nginx"]}[os_type]
        name = f"vm-{sub[:4]}-{rnd.choice(role)}-{i:02d}"
        rg = f"rg-{sub}-{'compute' if i % 3 else 'data'}"
        v = base(sub, rg, "Microsoft.Compute/virtualMachines", name, env_tags(sub, full=i % 4 != 0))
        prod = SUB_META[sub][2] == "prod"
        v.update({
            "zones": [str(1 + i % 3)] if prod and i % 5 not in (0, 1) else [],
            "vmSize": rnd.choice(SIZES[:3] if prod and not legacy else SIZES),
            "osType": os_type, "offer": offer, "sku": sku,
            "osName": os_name if i % 6 else "", "osVersion": os_ver,
            "powerState": "PowerState/running", "avset": "", "vmss": "",
        })
        if sub == "devtest" and i % 5 == 0:
            v["powerState"] = "PowerState/stopped"
        if sub == "sandbox" and i % 3 == 0:
            v["powerState"] = "PowerState/deallocated"
        if prod and i % 5 == 1:
            v["avset"] = rid(sub, rg, "Microsoft.Compute/availabilitySets", f"avset-{sub}-01")
        vms.append(v)
del v
queries["vms"] = vms

# Backup: prod-core 80 %, prod-apps 60 %, connectivity/identity all, others none.
protect_ratio = {"prodcore": 0.8, "prodapps": 0.6, "conn": 1.0, "ident": 1.0, "devtest": 0.0, "sandbox": 0.0,
                 "legacy": 0.25}
protected = []
for sub in VM_PLAN:
    subs_vms = [x for x in vms if x["subscriptionId"] == SUB_ID[sub]]
    for x in subs_vms[: int(len(subs_vms) * protect_ratio[sub])]:
        protected.append({"src": x["id"].lower()})
queries["protected"] = protected

queries["arc"] = [
    dict(base("legacy", "rg-legacy-arc", "Microsoft.HybridCompute/machines", f"onprem-fs{i:02d}"),
         osName="windows", osSku=sku, osVersion=ver, osType="windows", status="Connected")
    for i, (sku, ver) in enumerate([("Windows Server 2012 R2 Standard", "6.3.9600"),
                                    ("Windows Server 2016 Datacenter", "10.0.14393"),
                                    ("Windows Server 2022 Standard", "10.0.20348"),
                                    ("Windows Server 2012 R2 Datacenter", "6.3.9600")], 1)
] + [dict(base("legacy", "rg-legacy-arc", "Microsoft.HybridCompute/machines", "onprem-lnx01"),
          osName="linux", osSku="Ubuntu 20.04", osVersion="20.04", osType="linux", status="Connected")]

# ---- Defender ----------------------------------------------------------------
PLANS = ["VirtualMachines", "SqlServers", "StorageAccounts", "Containers", "KeyVaults", "AppServices", "Arm",
         "CloudPosture"]
ON = {"prodcore": PLANS, "prodapps": PLANS[:6] + ["CloudPosture"], "conn": ["VirtualMachines", "Arm", "CloudPosture"],
      "ident": ["VirtualMachines", "KeyVaults", "Arm", "CloudPosture"], "devtest": ["CloudPosture"], "sandbox": [],
      "legacy": ["VirtualMachines"]}
queries["pricings"] = [{"subscriptionId": SUB_ID[s], "plan": p, "tier": "Standard" if p in ON[s] else "Free",
                        "subPlan": "P2" if p == "VirtualMachines" and p in ON[s] else ""}
                       for s in ON for p in PLANS]
SCORES = {"prodcore": 0.78, "prodapps": 0.64, "conn": 0.71, "ident": 0.82, "devtest": 0.41, "sandbox": 0.29,
          "legacy": 0.36}
queries["DEF-02"] = [{"subscriptionId": SUB_ID[s], "current": round(p * 58, 2), "maxScore": 58, "pct": p}
                     for s, p in SCORES.items()]
ASSESS = [
    ("Machines should have vulnerability findings resolved", "High", "vm"),
    ("Management ports of virtual machines should be protected with just-in-time network access control", "High", "vm"),
    ("Storage accounts should restrict network access using virtual network rules", "Medium", "st"),
    ("Key Vault secrets should have an expiration date", "Medium", "kv"),
    ("System updates should be installed on your machines (powered by Azure Update Manager)", "High", "vm"),
    ("Azure Defender for SQL should be enabled for unprotected SQL Managed Instances", "High", "sql"),
    ("EDR solution should be installed on Virtual Machines", "High", "vm"),
    ("Diagnostic logs in Key Vault should be enabled", "Low", "kv"),
    ("Guest Configuration extension should be installed on machines", "Medium", "vm"),
]
d3 = []
for s in SUB_META:
    sv = [x for x in vms if x["subscriptionId"] == SUB_ID[s]]
    for j, (title, sev, kind) in enumerate(ASSESS):
        if rnd.random() < 0.35 and s in ("prodcore", "ident"):
            continue
        n = max(1, int(len(sv) * rnd.uniform(0.2, 0.9))) if kind == "vm" else rnd.randint(1, 6)
        sample = sv[0]["id"] if kind == "vm" and sv else rid(s, f"rg-{s}-data", "Microsoft.KeyVault/vaults", f"kv-{s}-01")
        d3.append({"subscriptionId": SUB_ID[s], "key": f"a{j:03d}c0de-0000-4000-8000-000000000{j:03d}",
                   "rec": title, "sev": sev, "n": n, "sample": sample})
# per-package container image findings come back rolled up per registry (see the DEF-03 KQL)
acr = rid("prodapps", "rg-prodapps-shared", "Microsoft.ContainerRegistry/registries", "crcontosoapps").lower()
for sev, n, imgs in (("High", 37, 4), ("Medium", 58, 6)):
    d3.append({"subscriptionId": SUB_ID["prodapps"], "key": "image-vulns", "rec": "", "sev": sev, "n": n,
               "imgs": imgs, "reg": acr, "sample": acr + "/securityentitydata/repositories-web-images-sha256:0c0a"})
queries["DEF-03"] = d3

# ---- Storage and PaaS --------------------------------------------------------
storage = []
for s in SUB_META:
    for i in range(1, {"prodcore": 6, "prodapps": 5, "devtest": 5, "sandbox": 3, "legacy": 4}.get(s, 2) + 1):
        st = base(s, f"rg-{s}-data", "Microsoft.Storage/storageAccounts", f"st{s[:6]}{i:02d}cto", env_tags(s))
        st.update({"kind": "StorageV2", "pna": "Enabled", "blobPublic": "false", "httpsOnly": "true", "tls": "TLS1_2",
                   "defaultAction": "Deny", "pe": 1})
        if s in ("devtest", "sandbox") and i % 2:
            st.update({"blobPublic": "true", "defaultAction": "Allow", "pe": 0})
        if s == "legacy":
            st.update({"blobPublic": "" if i % 2 else "true", "tls": "TLS1_0" if i < 3 else "", "defaultAction": "Allow",
                       "pe": 0, "httpsOnly": "false" if i == 1 else "true"})
        if s == "prodapps" and i == 5:
            st.update({"tls": "TLS1_1", "pe": 0, "defaultAction": "Allow"})
        storage.append(st)
queries["storage"] = storage

net07 = []
for s in SUB_META:
    net07.append(dict(base(s, f"rg-{s}-sec", "Microsoft.KeyVault/vaults", f"kv-{s}-01", env_tags(s)), kind="",
                      pna="Enabled" if s in ("devtest", "sandbox", "legacy") else "Disabled", pe=0,
                      kvDefault="Allow", ipRules=0, vnetFilter=""))
for s in ("prodcore", "prodapps", "devtest", "legacy"):
    net07.append(dict(base(s, f"rg-{s}-data", "Microsoft.Sql/servers", f"sql-{s}-01", env_tags(s)), kind="v12.0",
                      pna="Enabled", pe=1 if s == "prodcore" else 0, kvDefault="", ipRules=0, vnetFilter=""))
    net07.append(dict(base(s, f"rg-{s}-web", "Microsoft.Web/sites", f"app-{s}-portal", env_tags(s)), kind="app",
                      pna="", pe=0, kvDefault="", ipRules=0, vnetFilter=""))
net07.append(dict(base("prodapps", "rg-prodapps-data", "Microsoft.DocumentDB/databaseAccounts", "cosmos-orders",
                       env_tags("prodapps")), kind="GlobalDocumentDB", pna="Enabled", pe=0, kvDefault="", ipRules=0,
                  vnetFilter="false"))
queries["NET-07"] = net07

defs = []
for s in ("devtest", "sandbox", "legacy", "conn"):
    for r in [x for x in vms if x["subscriptionId"] == SUB_ID[s]][:4] + [x for x in storage if x["subscriptionId"] == SUB_ID[s]]:
        defs.append({k: r[k] for k in ("id", "name", "type", "resourceGroup", "subscriptionId", "location", "tags")})
    for r in [x for x in net07 if x["subscriptionId"] == SUB_ID[s]]:
        defs.append({k: r[k] for k in ("id", "name", "type", "resourceGroup", "subscriptionId", "location", "tags")})
queries["DEF-04"] = defs

# ---- Policy --------------------------------------------------------------------
MG = "/providers/Microsoft.Management/managementGroups/"
queries["policyassign"] = [
    {"id": MG + "contoso-landingzones/providers/Microsoft.Authorization/policyAssignments/mcsb", "name": "mcsb",
     "subscriptionId": "", "scope": MG + "contoso-landingzones",
     "defId": f"/providers/microsoft.authorization/policysetdefinitions/{MCSB}",
     "displayName": "Microsoft cloud security benchmark", "enforcementMode": "Default"},
    {"id": MG + "contoso-platform/providers/Microsoft.Authorization/policyAssignments/mcsb-plat", "name": "mcsb-plat",
     "subscriptionId": "", "scope": MG + "contoso-platform",
     "defId": f"/providers/microsoft.authorization/policysetdefinitions/{MCSB}",
     "displayName": "Microsoft cloud security benchmark", "enforcementMode": "Default"},
    {"id": f"/subscriptions/{SUB_ID['prodcore']}/providers/Microsoft.Authorization/policyAssignments/nist",
     "name": "nist", "subscriptionId": SUB_ID["prodcore"], "scope": f"/subscriptions/{SUB_ID['prodcore']}",
     "defId": f"/providers/microsoft.authorization/policysetdefinitions/{NIST}",
     "displayName": "NIST SP 800-53 Rev. 5", "enforcementMode": "Default"},
    {"id": MG + "contoso-landingzones/providers/Microsoft.Authorization/policyAssignments/deny-pip",
     "name": "deny-pip", "subscriptionId": "", "scope": MG + "contoso-landingzones",
     "defId": "/providers/microsoft.authorization/policydefinitions/83a86a26-fd1f-447c-b59d-e51f44264114",
     "displayName": "Network interfaces should not have public IPs", "enforcementMode": "DoNotEnforce"},
    {"id": f"/subscriptions/{SUB_ID['devtest']}/providers/Microsoft.Authorization/policyAssignments/allowed-loc",
     "name": "allowed-loc", "subscriptionId": SUB_ID["devtest"], "scope": f"/subscriptions/{SUB_ID['devtest']}",
     "defId": "/providers/microsoft.authorization/policydefinitions/e56962a6-4747-49cd-b67b-bf8b01975c4c",
     "displayName": "Allowed locations", "enforcementMode": "DoNotEnforce"},
]
pol04 = []
for s in SUB_META:
    pol04.append({"subscriptionId": SUB_ID[s], "effect": "audit", "n": rnd.randint(200, 2500)})
    pol04.append({"subscriptionId": SUB_ID[s], "effect": "auditifnotexists", "n": rnd.randint(100, 900)})
    if s in ("prodcore", "prodapps", "conn"):
        pol04.append({"subscriptionId": SUB_ID[s], "effect": "deny", "n": rnd.randint(20, 120)})
queries["POL-04"] = pol04
POLDEFS = [
    ("013e242c-8828-4970-87b3-ab247555486d", "Azure Backup should be enabled for Virtual Machines"),
    ("22730e10-96f6-4aac-ad84-9383d35b5917", "Management ports should be closed on your virtual machines"),
    ("34c877ad-507e-4c82-993e-3452a6e0ad3c", "Storage accounts should restrict network access"),
    ("a4af4a39-4135-47fb-b175-47fbdf85311d", "App Service apps should only be accessible over HTTPS"),
    ("0961003e-5a0a-4549-abde-af6a37f2724d", "Virtual machines should encrypt temp disks, caches, and data flows"),
]
pol05 = []
for s in SUB_META:
    for d, _dn in POLDEFS:
        if rnd.random() < 0.7:
            pol05.append({"subscriptionId": SUB_ID[s], "defId": f"/providers/microsoft.authorization/policydefinitions/{d}",
                          "assignName": "mcsb" if s != "sandbox" else "sandbox-audit", "n": rnd.randint(1, 30)})
queries["POL-05"] = pol05
queries["POL-05-names"] = [{"id": f"/providers/microsoft.authorization/policydefinitions/{d}", "dn": dn}
                           for d, dn in POLDEFS]

rgs = []
for s in SUB_META:
    for suffix in ("compute", "data", "sec", "web", "net"):
        rgs.append({"id": f"/subscriptions/{SUB_ID[s]}/resourceGroups/rg-{s}-{suffix}", "name": f"rg-{s}-{suffix}",
                    "subscriptionId": SUB_ID[s], "location": SUB_META[s][3],
                    "tags": env_tags(s, full=s in ("prodcore", "conn", "ident") or suffix == "data"), "managedBy": ""})
    rgs.append({"id": f"/subscriptions/{SUB_ID[s]}/resourceGroups/NetworkWatcherRG", "name": "NetworkWatcherRG",
                "subscriptionId": SUB_ID[s], "location": SUB_META[s][3], "tags": {}, "managedBy": ""})
queries["rgs"] = rgs

# ---- Network ------------------------------------------------------------------
net01 = [
    dict(base("legacy", "rg-legacy-net", "Microsoft.Network/networkSecurityGroups", "nsg-legacy-mgmt"), attached=3,
         ruleName="Allow-RDP-Any", src="*", srcs=[], port="3389", ports=[], protocol="Tcp", priority=100),
    dict(base("legacy", "rg-legacy-net", "Microsoft.Network/networkSecurityGroups", "nsg-legacy-mgmt"), attached=3,
         ruleName="Allow-SMB", src="Internet", srcs=[], port="445", ports=[], protocol="Tcp", priority=110),
    dict(base("devtest", "rg-devtest-net", "Microsoft.Network/networkSecurityGroups", "nsg-devtest-jump"), attached=1,
         ruleName="ssh-from-anywhere", src="0.0.0.0/0", srcs=[], port="22", ports=[], protocol="*", priority=200),
    dict(base("devtest", "rg-devtest-net", "Microsoft.Network/networkSecurityGroups", "nsg-devtest-db"), attached=1,
         ruleName="sql-test", src="", srcs=["Internet"], port="", ports=["1433", "5432"], protocol="Tcp", priority=300),
    dict(base("sandbox", "rg-sandbox-net", "Microsoft.Network/networkSecurityGroups", "nsg-sandbox-open"), attached=1,
         ruleName="AllowAll", src="*", srcs=[], port="*", ports=[], protocol="*", priority=4000),
    dict(base("prodapps", "rg-prodapps-net", "Microsoft.Network/networkSecurityGroups", "nsg-prodapps-old"),
         attached=0, ruleName="Temp-RDP", src="Any", srcs=[], port="3389", ports=[], protocol="Tcp", priority=150),
    dict(base("conn", "rg-conn-net", "Microsoft.Network/networkSecurityGroups", "nsg-conn-web"), attached=2,
         ruleName="Allow-HTTPS", src="Internet", srcs=[], port="443", ports=[], protocol="Tcp", priority=100),
]
queries["NET-01"] = net01
pip_vms = [x for x in vms if x["subscriptionId"] in (SUB_ID["legacy"], SUB_ID["devtest"], SUB_ID["sandbox"])][::3]
queries["NET-02"] = [{"vmId": x["id"], "pipId": x["id"].rsplit("/providers/", 1)[0]
                      + f"/providers/Microsoft.Network/publicIPAddresses/pip-{x['name']}",
                      "ip": f"203.0.113.{10 + i}", "subscriptionId": x["subscriptionId"],
                      "resourceGroup": x["resourceGroup"], "location": x["location"]} for i, x in enumerate(pip_vms)]
net03 = []
for s, sn in (("devtest", "snet-app"), ("devtest", "snet-db"), ("sandbox", "default"), ("legacy", "snet-servers"),
              ("legacy", "GatewaySubnet"), ("conn", "AzureFirewallSubnet"), ("prodapps", "snet-integration")):
    net03.append(dict(base(s, f"rg-{s}-net", "Microsoft.Network/virtualNetworks", f"vnet-{s}-01"), sname=sn,
                      prefix=f"10.{list(SUB_META).index(s) + 10}.{len(net03)}.0/24", delegations=0))
queries["NET-03"] = net03
topo = []
for s, (v, p, fw, bas, gw, ddos) in {"conn": (2, 6, 1, 1, 2, 2), "prodcore": (2, 2, 0, 0, 0, 0),
                                     "prodapps": (1, 1, 0, 0, 0, 0), "ident": (1, 1, 0, 0, 0, 0),
                                     "devtest": (2, 1, 0, 1, 0, 0), "sandbox": (1, 0, 0, 0, 0, 0),
                                     "legacy": (1, 0, 0, 1, 1, 0)}.items():
    topo.append({"subscriptionId": SUB_ID[s], "type": "microsoft.network/virtualnetworks", "n": v, "peerings": p,
                 "ddosOn": ddos})
    for t, n in (("azurefirewalls", fw), ("bastionhosts", bas), ("virtualnetworkgateways", gw)):
        if n:
            topo.append({"subscriptionId": SUB_ID[s], "type": f"microsoft.network/{t}", "n": n, "peerings": 0,
                         "ddosOn": 0})
    if s == "conn":
        topo.append({"subscriptionId": SUB_ID[s], "type": "microsoft.network/ddosprotectionplans", "n": 1,
                     "peerings": 0, "ddosOn": 0})
queries["topology"] = topo

# ---- Resilience ------------------------------------------------------------------
queries["RES-02"] = [
    dict(base("prodcore", "rg-prodcore-bcdr", "Microsoft.RecoveryServices/vaults", "rsv-prodcore-cc"),
         softDelete="AlwaysON", immutability="Locked", redundancy="GeoRedundant"),
    dict(base("prodapps", "rg-prodapps-bcdr", "Microsoft.RecoveryServices/vaults", "rsv-prodapps-cc"),
         softDelete="Enabled", immutability="", redundancy="GeoRedundant"),
    dict(base("conn", "rg-conn-bcdr", "Microsoft.RecoveryServices/vaults", "rsv-conn-cc"),
         softDelete="Enabled", immutability="Unlocked", redundancy="ZoneRedundant"),
    dict(base("ident", "rg-ident-bcdr", "Microsoft.RecoveryServices/vaults", "rsv-ident-ce"),
         softDelete="Enabled", immutability="Disabled", redundancy="LocallyRedundant"),
    dict(base("legacy", "rg-legacy-bcdr", "Microsoft.RecoveryServices/vaults", "rsv-legacy-eus"),
         softDelete="Disabled", immutability="", redundancy="LocallyRedundant"),
]
queries["RES-05"] = [{"subscriptionId": SUB_ID[s], "scopes": [f"/subscriptions/{SUB_ID[s]}"]}
                     for s in ("prodcore", "prodapps", "conn", "ident")]

# ---- Lifecycle -------------------------------------------------------------------
queries["LCM-02"] = {"error": "permission",
                     "message": "(SubscriptionNotRegistered) The subscription is not registered to use namespace "
                                "'Microsoft.SqlVirtualMachine'."}
lcm03 = [dict({k: x[k] for k in ("id", "name", "type", "resourceGroup", "subscriptionId", "location", "tags")},
              size=x["vmSize"], cap=1) for x in vms]
lcm03.append(dict(base("prodapps", "rg-prodapps-compute", "Microsoft.Compute/virtualMachineScaleSets", "vmss-prodapps-web"),
                  size="Standard_D4s_v3", cap=6))
queries["LCM-03"] = lcm03

# ---- Advisor ---------------------------------------------------------------------
adv = []


def advisor(s: str, target: str, cat: str, impact: str, problem: str, solution: str, rec: str, **extra: Any) -> None:
    row = {"id": target + f"/providers/Microsoft.Advisor/recommendations/{rec}-{len(adv):04d}",
           "subscriptionId": SUB_ID[s], "resourceGroup": target.split("/resourceGroups/")[1].split("/")[0]
           if "/resourceGroups/" in target else "", "category": cat, "impact": impact, "subCategory": "",
           "problem": problem, "solution": solution, "impactedField": "", "impactedValue": target.rsplit("/", 1)[-1],
           "resId": target.lower(), "recType": rec, "annualSavings": None, "savings": None, "currency": "",
           "retirementDate": "", "retirementFeature": "", "learnMore": ""}
    row.update(extra)
    adv.append(row)


for x in [v for v in vms if v["subscriptionId"] in (SUB_ID["devtest"], SUB_ID["prodapps"], SUB_ID["sandbox"])][::2]:
    s = next(k for k, v in SUB_ID.items() if v == x["subscriptionId"])
    advisor(s, x["id"], "Cost", "High", "Right-size or shutdown underutilized virtual machines",
            "Resize or shut down the VM to save money", "e10b1381-5f0a-47ff-8c7b-37bd13d7c974",
            annualSavings=round(rnd.uniform(400, 4200), 2), currency="CAD")
for s in ("prodcore", "prodapps"):
    advisor(s, f"/subscriptions/{SUB_ID[s]}", "Cost", "High", "Consider virtual machine reserved instance to save "
            "over your on-demand costs", "Buy reserved instances", "84b1a508-fc21-49da-979e-96894f1665df",
            annualSavings=round(rnd.uniform(15000, 42000), 2), currency="CAD")
for st in [x for x in storage if x["subscriptionId"] == SUB_ID["legacy"]][:2]:
    advisor("legacy", st["id"], "HighAvailability", "Medium", "Upgrade to TLS 1.2 before TLS 1.0 and 1.1 retirement",
            "Set the minimum TLS version to 1.2", "tls-retire", subCategory="ServiceUpgradeAndRetirement",
            retirementDate="2026-02-03", retirementFeature="TLS 1.0 and 1.1 on Azure Storage",
            learnMore="https://learn.microsoft.com/azure/storage/common/transport-layer-security-configure-minimum-version")
advisor("legacy", rid("legacy", "rg-legacy-net", "Microsoft.Network/publicIPAddresses", "pip-legacy-vpn"),
        "HighAvailability", "High", "Upgrade Basic SKU public IP addresses to Standard SKU",
        "Upgrade the public IP to Standard SKU", "basic-pip", subCategory="ServiceUpgradeAndRetirement",
        retirementDate="2025-09-30", retirementFeature="Basic SKU public IP addresses",
        learnMore="https://learn.microsoft.com/azure/virtual-network/ip-services/public-ip-basic-upgrade-guidance")
advisor("devtest", rid("devtest", "rg-devtest-data", "Microsoft.DBforMySQL/servers", "mysql-devtest-01"),
        "HighAvailability", "High", "Migrate Azure Database for MySQL Single Server to Flexible Server",
        "Plan the migration to Flexible Server", "mysql-single", subCategory="ServiceUpgradeAndRetirement",
        retirementDate="2024-09-16", retirementFeature="Azure Database for MySQL Single Server")
for s in ("prodcore", "prodapps"):
    advisor(s, rid(s, f"rg-{s}-data", "Microsoft.Sql/servers", f"sql-{s}-01"), "HighAvailability", "High",
            "Enable zone redundancy for Azure SQL Database", "Turn on zone redundancy", "sql-zr")
advisor("prodapps", rid("prodapps", "rg-prodapps-web", "Microsoft.Web/serverFarms", "asp-prodapps-p1"),
        "HighAvailability", "High", "Scale out your App Service plan to at least two instances",
        "Increase the instance count to 2 or more", "asp-scale")
advisor("prodcore", rid("prodcore", "rg-prodcore-sec", "Microsoft.KeyVault/vaults", "kv-prodcore-01"), "Security",
        "High", "Key vaults should have purge protection enabled", "Enable purge protection", "kv-purge")
queries["advisor"] = adv

# ---- Cost --------------------------------------------------------------------------
queries["CST-01"] = [dict(base(s, f"rg-{s}-compute", "Microsoft.Compute/disks", f"disk-{s}-old-{i:02d}", env_tags(s, False)),
                          sizeGb=rnd.choice([32, 128, 256, 512, 1024]), diskSku=rnd.choice(["Premium_LRS", "StandardSSD_LRS"]),
                          created=f"2025-0{rnd.randint(1, 9)}-1{rnd.randint(0, 9)}T10:00:00Z")
                     for s in ("devtest", "legacy", "sandbox", "prodapps") for i in range(1, rnd.randint(2, 6))]
queries["CST-02"] = [dict(base(s, f"rg-{s}-net", "Microsoft.Network/publicIPAddresses", f"pip-{s}-unused-{i}"),
                          ip=f"198.51.100.{20 + j}" if i % 2 else "", pipSku="Basic" if s == "legacy" else "Standard")
                     for j, (s, i) in enumerate([("devtest", 1), ("devtest", 2), ("legacy", 1), ("sandbox", 1)])]
queries["CST-03"] = [base(s, f"rg-{s}-net", "Microsoft.Network/networkInterfaces", f"nic-{s}-orphan-{i}")
                     for s, i in (("devtest", 1), ("devtest", 2), ("legacy", 1), ("sandbox", 1), ("sandbox", 2))]
queries["CST-05"] = [dict(base(s, f"rg-{s}-compute", "Microsoft.Compute/snapshots", f"snap-{s}-{i:02d}"),
                          created=f"2025-0{i}-0{i}T08:00:00Z", sizeGb=rnd.choice([128, 256, 512]))
                     for s in ("legacy", "devtest") for i in range(1, 5)]
queries["CST-06"] = [dict(base(s, f"rg-{s}-web", "Microsoft.Web/serverFarms", f"asp-{s}-empty"), tier=t, planSku=k)
                     for s, t, k in (("devtest", "PremiumV3", "P1v3"), ("legacy", "Standard", "S1"))]
queries["CST-07"] = [{"id": f"/subscriptions/{SUB_ID[s]}/resourceGroups/{n}", "name": n, "subscriptionId": SUB_ID[s],
                      "location": SUB_META[s][3], "tags": {}}
                     for s, n in (("sandbox", "rg-test-123"), ("sandbox", "rg-demo-old"), ("devtest", "rg-poc-2024"),
                                  ("legacy", "rg-migration-temp"), ("devtest", "NetworkWatcherRG"))]

# ---- Identity ----------------------------------------------------------------------
roles = []


def role(scope: str, ptype: str, role_id: str, n: int) -> None:
    roles.append({"id": f"{scope}/providers/Microsoft.Authorization/roleAssignments/r{len(roles):04d}",
                  "subscriptionId": scope.split("/")[2] if scope.startswith("/subscriptions/") else "",
                  "scope": scope, "principalId": f"9a{n:06d}-1111-4222-8333-0000000{n:05d}",
                  "principalType": ptype, "roleId": role_id})


k = 0
for s, owners in (("prodcore", ["Group", "User", "User"]), ("legacy", ["User"] * 5 + ["ServicePrincipal"]),
                  ("devtest", ["User"] * 4 + ["Group"]), ("sandbox", ["User", "User"]),
                  ("prodapps", ["Group", "ServicePrincipal"])):
    for ptype in owners:
        k += 1
        role(f"/subscriptions/{SUB_ID[s]}", ptype, OWNER, k)
for ptype, rl, scope in (("User", OWNER, MG + "contoso-landingzones"), ("Group", CONTRIB, MG + TENANT),
                         ("ServicePrincipal", OWNER, MG + "contoso-platform"), ("User", OWNER, "/")):
    k += 1
    role(scope, ptype, rl, k)
k += 1
role(f"/subscriptions/{SUB_ID['prodapps']}/resourceGroups/rg-prodapps-web", "ServicePrincipal", OWNER, k)
queries["roles"] = roles

# ---- Baseline resource counts ------------------------------------------------------
counts: Dict[str, Dict[str, int]] = {}
for coll in (vms, queries["arc"], storage, net07, queries["CST-01"], queries["CST-02"], queries["CST-03"],
             queries["CST-05"], queries["CST-06"], queries["RES-02"]):
    for r in coll:
        counts.setdefault(r["subscriptionId"], {}).setdefault(r["type"], 0)
        counts[r["subscriptionId"]][r["type"]] += 1
for s in SUB_META:
    c = counts.setdefault(SUB_ID[s], {})
    n_vm = c.get("microsoft.compute/virtualmachines", 0)
    c["microsoft.compute/disks"] = c.get("microsoft.compute/disks", 0) + n_vm * 2
    c["microsoft.network/networkinterfaces"] = c.get("microsoft.network/networkinterfaces", 0) + n_vm
    c["microsoft.compute/virtualmachines/extensions"] = n_vm * 4
    c["microsoft.network/networksecuritygroups"] = 4
    c["microsoft.network/virtualnetworks"] = next(t["n"] for t in topo if t["subscriptionId"] == SUB_ID[s]
                                                  and t["type"] == "microsoft.network/virtualnetworks")
    c["microsoft.insights/components"] = rnd.randint(2, 12)
    c["microsoft.operationalinsights/workspaces"] = 1
counts[SUB_ID["prodapps"]]["microsoft.compute/virtualmachinescalesets"] = 1
counts[SUB_ID["prodapps"]]["microsoft.containerservice/managedclusters"] = 2
counts[SUB_ID["devtest"]]["microsoft.containerservice/managedclusters"] = 1
queries["baseline"] = [{"subscriptionId": sid, "type": t, "n": n} for sid, d in counts.items() for t, n in d.items()]

replay = {
    "_comment": "Fictional Contoso data for tests and samples. Not from any real tenant.",
    "now": "2026-12-05T09:30:00-05:00",
    "account": {"user": {"name": "cloudadmin@contoso.example", "type": "user"}, "tenantId": TENANT,
                "name": "Contoso-Prod-Core"},
    "queries": queries,
}
OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text(json.dumps(replay, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"wrote {OUT.relative_to(ROOT)}: {sum(len(v) for v in queries.values() if isinstance(v, list))} rows, "
      f"{len(queries)} queries")
