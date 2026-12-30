# Phase 0 spike — validate the connector egress mechanism (THROWAWAY)

Goal: prove the core assumption behind the Penthound connector **before** writing any
mechanism-specific code. Specifically, that:

1. a connector pod in **account B** can dial **outbound-only** to a WireGuard endpoint
   in **cluster A** (account B opens **no inbound ports**, no VPC peering/PrivateLink), and
2. traffic from A reaches a **private target in B** over that tunnel (connector NATs), and
3. **Caido capture still works** when a tool's egress is routed through the tunnel.

Everything here is disposable — delete it after (see Teardown). Nothing is wired into
the app; this only de-risks the design.

## Topology (2-node core spike)

```
 cluster A (account A)                              account B
 ┌───────────────────────────┐   WireGuard UDP   ┌──────────────────────────┐
 │ gateway pod  (wg 10.99.0.1)│◀════ 51820 ══════│ connector pod (wg 10.99.0.2)│
 │ + Caido + curl  (the test) │   (B dials A)    │ + NAT/MASQUERADE → target   │──▶ private target
 │ exposed via UDP NLB         │                  │ (dials out; no Service)     │   (e.g. 10.20.x.x)
 └───────────────────────────┘                   └──────────────────────────┘
```

Why the test runs **on the gateway pod**: under the **AWS VPC CNI**, a pod's egress is
routed by destination IP through the VPC route tables — so a plain
`ip route add <targetCIDR> via <gatewayPodIP>` from a *different* pod will **not** deliver
a non-VPC target to the gateway. A WireGuard interface with `AllowedIPs=<targetCIDR>`
sidesteps that: the target route lives on the WG interface (crypto-routing), and only the
WG **UDP** packets traverse the VPC (to a routable endpoint). So the decisive, minimal
proof is to curl the target **from the pod that owns `wg0`**. How an *arbitrary sandbox*
pod gets its egress into the tunnel is the **key finding this spike informs** (see
"What to conclude").

## Prerequisites

- `kubectl` context for **cluster A** and for **account B's cluster** (or any B host that
  can run a WireGuard pod and reach the private target).
- A **private target** in B: `TARGET_IP` (e.g. an internal ALB / ClusterIP-backed pod)
  and `TARGET_CIDR` (e.g. `10.20.0.0/16`).
- Namespaces that permit `NET_ADMIN` (PSA `privileged` or equivalent). The spike manifests
  assume namespace **`wg-spike`** on each side.
- The gateway's UDP `:51820` must be reachable **from B** — an internet-facing UDP NLB is
  simplest (restrict its source to B's egress IP). This is the only listener; **B opens
  nothing**.

## Steps

```sh
# 0) throwaway namespaces (PSA privileged so NET_ADMIN + tun are allowed)
kubectl --context A  create ns wg-spike
kubectl --context A  label ns wg-spike pod-security.kubernetes.io/enforce=privileged --overwrite
kubectl --context B  create ns wg-spike
kubectl --context B  label ns wg-spike pod-security.kubernetes.io/enforce=privileged --overwrite

# 1) generate two keypairs
wg genkey | tee gw.key   | wg pubkey > gw.pub
wg genkey | tee conn.key | wg pubkey > conn.pub

# 2) deploy the gateway (A) first so we can get its NLB address
kubectl --context A -n wg-spike apply -f gateway-a.yaml
GW_ENDPOINT=$(kubectl --context A -n wg-spike get svc wg-gateway \
  -o jsonpath='{.status.loadBalancer.ingress[0].hostname}{.status.loadBalancer.ingress[0].ip}')
echo "gateway endpoint: ${GW_ENDPOINT}:51820"

# 3) gateway wg0.conf (peer = connector; NO Endpoint — B dials in; MASQUERADE toward wg0)
kubectl --context A -n wg-spike create secret generic wg-config --from-literal=wg0.conf="$(cat <<EOF
[Interface]
Address = 10.99.0.1/24
ListenPort = 51820
PrivateKey = $(cat gw.key)
PostUp = sysctl -w net.ipv4.ip_forward=1; iptables -t nat -A POSTROUTING -o wg0 -j MASQUERADE
[Peer]
PublicKey = $(cat conn.pub)
AllowedIPs = 10.99.0.2/32, ${TARGET_CIDR}
PersistentKeepalive = 25
EOF
)"

# 4) connector wg0.conf (peer = gateway; dials OUT; MASQUERADE toward the B network)
kubectl --context B -n wg-spike create secret generic wg-config --from-literal=wg0.conf="$(cat <<EOF
[Interface]
Address = 10.99.0.2/24
PrivateKey = $(cat conn.key)
PostUp = sysctl -w net.ipv4.ip_forward=1; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
[Peer]
PublicKey = $(cat gw.pub)
Endpoint = ${GW_ENDPOINT}:51820
AllowedIPs = 10.99.0.0/24
PersistentKeepalive = 25
EOF
)"

# 5) roll the pods so they pick up the secret
kubectl --context A -n wg-spike rollout restart deploy/wg-gateway
kubectl --context B -n wg-spike apply -f connector-b.yaml

# 6) confirm the handshake (from either side; latest-handshake should be recent)
kubectl --context A -n wg-spike exec deploy/wg-gateway -- wg show
kubectl --context B -n wg-spike exec deploy/wg-connector -- wg show
```

## Verify (the three claims)

```sh
GW=$(kubectl --context A -n wg-spike get pod -l app=wg-gateway -o name | head -1)

# (1)+(2) reachability over the tunnel — target route lives on wg0 (AllowedIPs)
kubectl --context A -n wg-spike exec $GW -- ip route get ${TARGET_IP}      # -> dev wg0
kubectl --context A -n wg-spike exec $GW -- curl -s -o /dev/null -w '%{http_code}\n' \
  --max-time 8 http://${TARGET_IP}/                                        # -> a real HTTP code

# outbound-only proof: the connector has NO Service / no inbound rule
kubectl --context B -n wg-spike get svc            # -> none for the connector
```

(3) **Caido capture** is validated in the follow-on, not this minimal kit: once the
sandbox-integration approach is chosen (see below), run the real `penthound-sandbox` image as
a WG peer with `AllowedIPs=<targetCIDR>` and confirm its Caido request log shows the
target hit. Claims (1)+(2) above are the decisive mechanism proof; Caido sits *in front*
of the same wg0 route, so it "just works" once a tool's egress lands on wg0.

```sh
: # (verification continues in "What to conclude")
```

## What to conclude (this is the point)

- **Green on (1)-(3):** the WireGuard L3 relay works and preserves Caido — proceed to
  Phases 2-3. The open design question the spike answers next: **how a per-scan sandbox
  pod (not the gateway) puts its target egress into the tunnel.** Given VPC-CNI, the
  robust answer is almost certainly **"the sandbox itself is a WG peer of an in-cluster
  hub"** (sandbox `wg0` with `AllowedIPs=<targetCIDR>`), NOT `ip route via podIP`. If so,
  **Phase 3 becomes "bring up a WG peer in the sandbox entrypoint"**, not a plain route add
  — update the plan accordingly.
- **Red on (2):** likely the NLB isn't reachable from B, or `TARGET_CIDR`/NAT is wrong, or
  the node lacks the WireGuard module (fall back to the userspace impl — the manifests
  already force `wireguard-go`).
- **Red on (3):** Caido isn't re-originating over wg0 — check the gateway's `wg0`
  `AllowedIPs` includes `TARGET_CIDR` and `ip_forward=1`.

## Teardown

```sh
kubectl --context A delete ns wg-spike
kubectl --context B delete ns wg-spike
rm -f gw.key gw.pub conn.key conn.pub
```
