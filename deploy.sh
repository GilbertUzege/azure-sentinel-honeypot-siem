#!/usr/bin/env bash
# =============================================================================
# Azure Sentinel Honeypot SIEM - one-shot deployment
# Run in Azure Cloud Shell (Bash) from the repo root:   bash scripts/deploy.sh
#
# Creates: resource group, Log Analytics workspace, Microsoft Sentinel,
#          exposed Windows honeypot VM, Azure Monitor Agent + DCR,
#          2 analytics rules, enrichment playbook + automation rule.
#
# WARNING: the VM is deliberately exposed to the internet. Use a strong,
#          unique password, put nothing of value on it, and run
#          scripts/cleanup.sh when you are done.
# =============================================================================
set -euo pipefail

# ---- Config (override with env vars) ----------------------------------------
LOCATION="${LOCATION:-switzerlandnorth}"     # workspace, Sentinel, playbook
VM_LOCATION="${VM_LOCATION:-swedencentral}" # free-trial subs are often blocked from VM sizes in smaller regions
RG="${RG:-rg-sentinel-honeypot}"
WS="${WS:-law-honeypot-$RANDOM}"
VM="${VM:-honeypot-vm}"
VM_SIZE="${VM_SIZE:-Standard_B2s_v2}"
VM_IMAGE="${VM_IMAGE:-Win2022Datacenter}"
ADMIN_USER="${ADMIN_USER:-hpadmin$RANDOM}"   # avoid 'admin'/'administrator'
DCR_NAME="dcr-honeypot-security-logons"

if [[ -z "${ADMIN_PASS:-}" ]]; then
  read -r -s -p "Honeypot VM password (12+ chars, upper/lower/digit/symbol): " ADMIN_PASS; echo
fi

SUB_ID=$(az account show --query id -o tsv)
TENANT_ID=$(az account show --query tenantId -o tsv)
echo ">> Subscription: $SUB_ID | Region: $LOCATION | RG: $RG"

retry() { local n=0; until "$@"; do n=$((n+1)); [[ $n -ge 6 ]] && return 1; echo "   retrying in 20s..."; sleep 20; done; }

# ---- 1. Resource group + workspace + Sentinel -------------------------------
echo ">> [1/7] Resource group & Log Analytics workspace"
az group create -n "$RG" -l "$LOCATION" -o none
az monitor log-analytics workspace create -g "$RG" -n "$WS" -l "$LOCATION" -o none
WS_ID=$(az monitor log-analytics workspace show -g "$RG" -n "$WS" --query id -o tsv)

echo ">> [2/7] Enabling Microsoft Sentinel on $WS"
az rest --method put \
  --url "https://management.azure.com${WS_ID}/providers/Microsoft.SecurityInsights/onboardingStates/default?api-version=2024-03-01" \
  --body '{"properties":{}}' -o none

# ---- 2. Honeypot VM -----------------------------------------------------------
echo ">> [3/7] Creating honeypot VM ($VM_IMAGE, $VM_SIZE)"
az vm create -g "$RG" -n "$VM" -l "$VM_LOCATION" \
  --image "$VM_IMAGE" --size "$VM_SIZE" \
  --admin-username "$ADMIN_USER" --admin-password "$ADMIN_PASS" \
  --public-ip-sku Standard --nsg "${VM}-nsg" \
  --assign-identity --os-disk-delete-option Delete \
  --nic-delete-option Delete -o none

echo "   Opening NSG to ALL inbound traffic (honeypot)"
az network nsg rule create -g "$RG" --nsg-name "${VM}-nsg" -n ALLOW-ALL-INBOUND-HONEYPOT \
  --priority 100 --direction Inbound --access Allow --protocol '*' \
  --source-address-prefixes '*' --source-port-ranges '*' \
  --destination-address-prefixes '*' --destination-port-ranges '*' -o none

echo "   Disabling Windows Firewall inside the VM"
az vm run-command invoke -g "$RG" -n "$VM" --command-id RunPowerShellScript \
  --scripts "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False" -o none

# ---- 3. Azure Monitor Agent + Data Collection Rule ---------------------------
echo ">> [4/7] Installing Azure Monitor Agent + DCR (Event IDs 4624/4625)"
az vm extension set -g "$RG" --vm-name "$VM" --name AzureMonitorWindowsAgent \
  --publisher Microsoft.Azure.Monitor --enable-auto-upgrade true -o none

DCR_BODY=$(sed -e "s|__LOCATION__|$LOCATION|" -e "s|__WORKSPACE_ID__|$WS_ID|" scripts/dcr-security-logons.json)
DCR_ID="/subscriptions/$SUB_ID/resourceGroups/$RG/providers/Microsoft.Insights/dataCollectionRules/$DCR_NAME"
az rest --method put --url "https://management.azure.com${DCR_ID}?api-version=2022-06-01" --body "$DCR_BODY" -o none

VM_ID=$(az vm show -g "$RG" -n "$VM" --query id -o tsv)
az rest --method put \
  --url "https://management.azure.com${VM_ID}/providers/Microsoft.Insights/dataCollectionRuleAssociations/${DCR_NAME}-assoc?api-version=2022-06-01" \
  --body "{\"properties\":{\"dataCollectionRuleId\":\"$DCR_ID\"}}" -o none

# ---- 4. Analytics rules -------------------------------------------------------
echo ">> [5/7] Deploying analytics rules"
retry az deployment group create -g "$RG" -n honeypot-rules \
  --template-file analytics-rules/honeypot-rules.json \
  --parameters workspaceName="$WS" -o none

# ---- 5. Playbook + permissions + automation rule -----------------------------
echo ">> [6/7] Deploying enrichment playbook (Logic App)"
PB_PRINCIPAL=$(az deployment group create -g "$RG" -n honeypot-playbook \
  --template-file playbooks/honeypot-enrich-incident.json \
  --query properties.outputs.playbookPrincipalId.value -o tsv)
PB_ID=$(az resource show -g "$RG" -n Honeypot-Enrich-Incident --resource-type Microsoft.Logic/workflows --query id -o tsv)
RG_SCOPE="/subscriptions/$SUB_ID/resourceGroups/$RG"

echo "   Granting playbook identity 'Microsoft Sentinel Responder'"
retry az role assignment create --assignee-object-id "$PB_PRINCIPAL" --assignee-principal-type ServicePrincipal \
  --role "Microsoft Sentinel Responder" --scope "$RG_SCOPE" -o none

echo "   Granting Sentinel permission to run playbooks in $RG"
# 98785600-... is the well-known appId of the 'Azure Security Insights' (Sentinel) service principal
az role assignment create --assignee 98785600-1bb7-4fb9-b9fa-19afe2c8a360 \
  --role "Microsoft Sentinel Automation Contributor" --scope "$RG_SCOPE" -o none \
  || echo "   (!) Could not assign - set it in Sentinel > Settings > Playbook permissions"

echo ">> [7/7] Automation rule: run playbook on every new incident"
AR_ID=$(cat /proc/sys/kernel/random/uuid)
az rest --method put \
  --url "https://management.azure.com${WS_ID}/providers/Microsoft.SecurityInsights/automationRules/${AR_ID}?api-version=2023-02-01" \
  --body "{\"properties\":{\"displayName\":\"Honeypot - auto-enrich new incidents\",\"order\":1,
    \"triggeringLogic\":{\"isEnabled\":true,\"triggersOn\":\"Incidents\",\"triggersWhen\":\"Created\",\"conditions\":[]},
    \"actions\":[{\"order\":1,\"actionType\":\"RunPlaybook\",\"actionConfiguration\":{\"logicAppResourceId\":\"$PB_ID\",\"tenantId\":\"$TENANT_ID\"}}]}}" -o none \
  || echo "   (!) Automation rule failed - create it in Sentinel > Automation (see docs/LAB-GUIDE.md step 8)"

PUBLIC_IP=$(az vm show -d -g "$RG" -n "$VM" --query publicIps -o tsv)
cat <<EOF

=============================================================
 Deployment complete
   Resource group : $RG
   Workspace      : $WS
   Honeypot VM    : $VM  ($PUBLIC_IP)
   Admin user     : $ADMIN_USER
 Next: wait 15-60 min, then run kql/01-failed-rdp-logons.kql
       in Sentinel > Logs. Import workbooks/attack-map.json.
 Cleanup when done: bash scripts/cleanup.sh
=============================================================
EOF
