# Security

## Operating the monitor

- Restrict who can change the image, target list, CA bundles and evidence. These inputs affect outbound connections and the trustworthiness of results. DNS can point to private addresses. Use network controls in addition to the target list.
- Use a dedicated namespace with restricted access to workload creation, pod logs and ConfigMaps. The chart requests no Kubernetes API permissions. Use a trusted image pinned by digest. Keep the compiler and CA bundle current.
- The optional NetworkPolicy disables ingress and permits the egress rules you specify. Set `networkPolicy.enabled` to true with rules for DNS and approved TLS services. Empty rules allow no outbound traffic under this policy. Verify that your CNI enforces it and check other policies that may grant access.
- Treat logs as sensitive. The ConfigMap includes target DNS names. Logs include display names, hashes of host and port, results, timestamps and any supplied inventory metadata. Hashes of predictable names can be guessed. Use non-sensitive aliases and choose an appropriate retention period.
- Inventory comes from operators. Independently validate the cited evidence before making consequential decisions. Keep credentials, keys and sensitive notes out of inventory records.

## Desktop privacy

Run the desktop companion as your own user. Keep process names, PIDs, ports and browser observations private. The companion reads local process and socket metadata without administrator privileges. It cannot certify coverage of protected processes or infer an application's negotiated encryption from a socket.

The browser command launches Chrome or Chromium in a new temporary profile with a private DevTools pipe. DevTools has privileged access within that session. Network events may contain sensitive URLs, headers and request data in memory. The monitor extracts transport details and a per-run hostname alias. It does not request response bodies, write a capture or export cookies, URL paths, queries or headers. The optional `-show-hosts` flag reveals hostnames. The browser itself still contacts sites and may perform normal browser network activity.

Use only test pages. Downloads can persist outside the temporary profile. Normal shutdown attempts to remove the profile. A crash or forced termination may leave a `krnali-pqc-chrome-*` directory in the OS temporary folder. Confirm the associated session has stopped before removing leftovers. Redirected output, terminal scrollback and recordings can persist separately.

The optional browser integration test uses a newly generated certificate key for its loopback fixtures and trusts that key only in its isolated test process. The normal browser command uses standard certificate validation.

## Reporting a vulnerability

Use the repository's private vulnerability reporting feature if available, or contact the maintainers privately. Include the affected version, a minimal synthetic example and the observed impact. Keep real credentials, internal hostnames, raw reports and customer data out of public issues.
