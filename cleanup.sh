#!/usr/bin/env bash
# Deletes EVERYTHING created by deploy.sh (VM, workspace + logs, Sentinel, playbook).
# Export your screenshots and query results first.
set -euo pipefail
RG="${RG:-rg-sentinel-honeypot}"
read -r -p "Permanently delete resource group '$RG' and all its data? Type the name to confirm: " CONFIRM
[[ "$CONFIRM" == "$RG" ]] || { echo "Aborted."; exit 1; }
az group delete -n "$RG" --yes --no-wait
echo "Deletion started. Check the portal; it takes ~5-10 minutes."
