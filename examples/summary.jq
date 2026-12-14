# Display the TLS observations from one monitor snapshot in an ANSI terminal.
def pad($width): . + (" " * ([$width - length, 1] | max));
def counts($result): map(select(.outcome == $result)) | length;
def badge:
  if . == "hybrid" then "\u001b[1;32m✓  hybrid"
  elif . == "classical" then "\u001b[1;33m!  classical"
  else "\u001b[1;35m?  unknown"
  end + "\u001b[0m";

.observations |
(([.[].name | length] + [10] | max) + 2) as $width |
"\u001b[1;36mKrnali PQC Monitor\u001b[0m   /   TLS key exchange",
"",
(.[] | (.name | pad($width)) + ((.tls // "—") | pad(11))
     + ((.group // .reason // "—") | pad(23)) + (.outcome | badge)),
"",
"\(counts("hybrid")) hybrid    \(counts("classical")) classical    \(counts("unknown")) unknown"
