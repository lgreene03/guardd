# Guard on a Kubernetes node

**Built:** nothing for a cluster. Guard on Linux does name a node’s own secrets: a session on the node that runs as root is refused the kubelet’s keys, the cluster’s keys and tokens, and the usual places of K3s and RKE2 (R-101, `crates/policy/src/system.rs`). A root session is not contained on Linux, so this is not a boundary against one. A pod’s service account token is named but not seen, because its tmpfs is not marked. Guard also names the sockets of the container engines; by default an agent’s or a script’s connection to one is told, not refused (`--root-sockets`). CRI-O’s own socket is not among them. Both are for sessions on the machine itself.

**Run:** nothing on Kubernetes. No cluster was used, and the VM check of R-101 has no case for a node’s files.

**Only designed:** knowing a container’s pod, sessions in containers, marks for each pod, and an installation for a node. Every fact here about Kubernetes, its runtimes and the clouds was read, not tried.

## What it is for

On a node the person whose access Guard keeps is the cluster’s operator. They chose each image and its command, so a workload’s own processes would be outside every session, as the developer’s programs are on a laptop. Kubernetes confines them to their pod. What it cannot say is that a credential the pod holds is for the server, and not for a shell the server was made to start. That is the gap Guard would fill.

## What would be a session

| What starts | Its kind | By default |
|---|---|---|
| A program that a workload’s listening server starts, other than its own code | `exposed` | Told of the pod’s token and secrets; refused Guard, the node’s startup places, the runtime’s sockets, the kubelet’s credentials and the node’s cloud identity |
| An install script that a container runs | `package` | Refused, as everywhere |
| A build pod, whole, where the cluster marks it | `pipeline` | As a CI step |
| `kubectl exec`, an exec probe, an ephemeral container | `remote` | As for `exposed`; the pod’s token and secrets refused too once false refusals are measured |
| A node debugging pod | `remote` | Outside the claim; every start told |
| An agent run as a pod | `agent` | As an agent |

The listening server itself would be a session only as an option, off by default.

## How it would hold one

Three things the kernel keeps say where a process belongs: its place in the unified cgroup hierarchy names its pod and container; its PID namespace, which it cannot leave, holds a whole container; and a cgroup in Guard’s own hierarchy holds a session inside one, as on a developer’s machine.

Guard would refuse or, for `exposed` and `remote` sessions at first, tell of the workload’s token and its secrets kept as files. It would refuse every session the node’s cloud identity, the kubelet’s credentials, the runtime’s sockets, the node’s startup places and Guard itself. The workload’s own cloud identity, the metadata service and other pods’ files are targets as well. Guard would mark files pod by pod. A mark on the whole file system, as on a laptop, would likely put every open of every container in Guard’s path.

It would run first as a service of the host, from the node’s image: that is what is built, and it can start before the kubelet. A DaemonSet would come second, for images whose root cannot be changed, such as Bottlerocket and Container-Optimized OS. Settings would be a file of root’s on the node; a pod’s annotation could only make them stricter. When a decision is late, the kubelet and the node’s own services would be let through. Nothing would leave the node by default.

## Limits of the design

1. **Guard’s claim would hold only for pods that meet Kubernetes’ Baseline standard.** Any other pod is judged but not said to be contained, a privileged pod least of all: it can reach the kernel, or Guard.
2. An exploit inside the serving process is unseen while the listener itself is not a session.
3. A secret in a process’s environment reaches whatever that process starts.
4. Below Linux 6.8, which two of the managed images read still ship, Guard’s BPF programs cannot read its cgroups. A narrower form would hold sessions there.
5. A kernel started with `cgroup_no_v1=named` has no place for Guard’s hierarchy. Under lockdown’s confidentiality mode Guard’s BPF programs do not load.
6. A DaemonSet leaves the time from the kubelet’s start to its own unwatched, and a cluster credential can remove it.
7. The network beyond the metadata service, the API server and the kubelet’s own port among it, is not covered.
8. GKE Autopilot cannot run it. GKE’s Dataplane V2 does not support BPF programs of others, which leaves the file rules alone.
9. Static pods’ manifests, `/etc/kubernetes/manifests`, are not among the files R-101 names today.
10. Unverified until a probe has run: the chain of processes behind `kubectl exec`, how an ephemeral container is marked, whether one open in a container is seen twice, and the path Guard would read for it.
11. Windows nodes are not considered, and CI runners on Kubernetes are untried (`docs/design/ci.md`).

## What is needed next

Kubernetes comes after Linux machines, CI and the roots for code from outside (`docs/roadmap.md`). The first step is the probes that need no Guard code. They need a small cluster in the Linux VM. Then come the map from process to pod, telling only; the marks for each pod; exec sessions; the server’s children; the metadata service; and the package.

Not decided yet: the shape, the boundary of the claim, whether a node may hold a credential for the API server (no is proposed), and whether a namespace may ask that its containers not start while Guard is down (off by default is proposed).
