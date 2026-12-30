# penthound-hub

The A-side WireGuard rendezvous that connectors dial into (outbound). Deploy once in
cluster A alongside the control plane; each target-account connector then dials this
hub's UDP NLB. The hub routes each connector's allowlisted target CIDRs to its peer.

```sh
wg genkey | tee hub.key | wg pubkey > hub.pub    # hub.pub → each connector's hub.publicKey
kubectl -n venery create secret generic penthound-hub --from-file=wg-private-key=hub.key

helm upgrade --install penthound-hub deploy/helm/penthound-hub -n venery \
  --set existingSecret=penthound-hub \
  --set 'service.loadBalancerSourceRanges={<acctB-egress-ip>/32}' \
  --set-json 'peers=[{"name":"acct-b","publicKey":"<connector-pubkey>","overlayIp":"10.99.0.2","targetCidrs":["10.20.0.0/16"]}]'
```

Get the NLB address (`kubectl -n venery get svc penthound-hub`) and feed it +
`hub.pub` into each connector's `hub.endpoint` / `hub.publicKey`.

> Peers are values-driven for now; a follow-on can reconcile them from the
> `/api/connectors` registry automatically. The **sandbox → hub** leg (how a scan's
> sandbox puts its target egress into this tunnel) is Phase 3, finalized by the
> `deploy/spike` result (likely: the sandbox is itself a WG peer of this hub).
