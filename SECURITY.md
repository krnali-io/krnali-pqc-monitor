# Security

## Operating the monitor

- Restrict who can change the image, target list, CA bundles and evidence. These inputs affect outbound connections and the trustworthiness of results. DNS can point to private addresses. Use network controls in addition to the target list.
- Use a dedicated namespace with restricted access to workload creation, pod logs and ConfigMaps. The chart requests no Kubernetes API permissions. Use a trusted image pinned by digest. Keep the compiler and CA bundle current.
- The optional NetworkPolicy disables ingress and permits the egress rules you specify. Set `networkPolicy.enabled` to true with rules for DNS and approved TLS services. Empty rules allow no outbound traffic under this policy. Verify that your CNI enforces it and check other policies that may grant access.
- Treat logs as sensitive. The ConfigMap includes target DNS names. Logs include display names, hashes of host and port, results, timestamps and any supplied inventory metadata. Hashes of predictable names can be guessed. Use non-sensitive aliases and choose an appropriate retention period.
- Inventory comes from operators. Independently validate the cited evidence before making consequential decisions. Keep credentials, keys and sensitive notes out of inventory records.

## Reporting a vulnerability

Use the repository's private vulnerability reporting feature if available, or contact the maintainers privately. Include the affected version, a minimal synthetic example and the observed impact. Keep real credentials, internal hostnames, raw reports and customer data out of public issues.
