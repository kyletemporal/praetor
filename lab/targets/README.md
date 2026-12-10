# Lab targets

Every target in the lab is a deliberately vulnerable application that we run ourselves.
Targets live only on the internal `praetor-lab-targets` Docker network (172.30.99.0/24,
`internal: true`: no egress, no route to the host or to PRAETOR infrastructure).

| Target | Image | Address | In scope via |
|---|---|---|---|
| OWASP Juice Shop | `bkimminich/juice-shop:v20.5.0` | `http://juice-shop:3000` (172.30.99.10) | `Scope.domains=("juice-shop",)` |

The lab RoE (`praetor/control_plane/engagements.py: LAB_SCOPE`) allows only these targets
and explicitly excludes the infrastructure hostnames and the network gateway.

To add a target: add a service on the `targets` network in `lab/docker-compose.yml`, add it
to `LAB_SCOPE`, and add a row here. Never attach a target to the `core` network.
