# penthound-connector

Outbound-only egress relay you deploy in a **target account's** cluster so the Penthound
control plane can pentest that account's **private** targets — no VPC peering, no inbound
exposure. It dials a WireGuard hub outbound, NATs an **allowlisted** set of target CIDRs,
and registers/heartbeats with the control plane's `/api/connectors` API.

> WireGuard topology values (`hub.*`, overlay, AllowedIPs) are finalized by the Phase 0
> spike (`deploy/spike`). This chart parameterizes them so validated settings drop into
> values without template changes.

## Onboard a connector

1. **Control plane (admin):** provision the record + scope, and mint an agent key:
   ```sh
   curl -X POST $CP/api/connectors -H "X-API-Key: $ADMIN" -H 'content-type: application/json' \
     -d '{"name":"acct-b","label":"Account B","scope_cidrs":["10.20.0.0/16"]}'
   # a `connector`-role API key (role ships built-in):
   curl -X POST $CP/api/auth/keys -H "X-API-Key: $ADMIN" -H 'content-type: application/json' \
     -d '{"name":"acct-b-agent","role":"connector"}'      # returns the secret ONCE
   ```
2. **Target cluster:** create the credential Secret + a WireGuard key, then install:
   ```sh
   wg genkey > wg.key
   kubectl -n penthound-connector create secret generic penthound-connector-acct-b \
     --from-literal=api-key="pwn_..." --from-file=wg-private-key=wg.key

   helm upgrade --install acct-b deploy/helm/penthound-connector -n penthound-connector --create-namespace \
     --set connector.name=acct-b \
     --set controlPlane.url=https://venery.dev.example.com \
     --set hub.endpoint=<hub-nlb>:51820 --set hub.publicKey=<hub-wg-pubkey> \
     --set-json 'scope.targetCidrs=["10.20.0.0/16"]' \
     --set existingSecret=penthound-connector-acct-b
   ```
3. **Verify:** the connector appears in `GET /api/connectors` with a recent `last_seen`
   and its `wg_pubkey` populated.

The target cluster's namespace must permit `NET_ADMIN` + `/dev/net/tun` (PSA `privileged`).
`scope.targetCidrs` is enforced twice — at the control plane (scan admission) and here at
the connector's NAT (only those CIDRs are forwarded; the rest is dropped).
