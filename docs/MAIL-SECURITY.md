# Mail Credibility, Spoofing & Spam Tests

## Module 16 - Mail Credibility ("would other servers trust us?")
| Test | Why it matters | Result |
|------|----------------|--------|
| SMTP banner hostname = server FQDN | Mismatch/`localhost` is a spam signal | WARN / FAIL |
| PTR exists and equals HELO name; not a generic ISP name | Gmail/Microsoft reject mail without rDNS | FAIL no PTR, WARN mismatch |
| SPF / DMARC present; SPF authorises this IP | Outbound mail fails authentication otherwise | FAIL / WARN |
| DMARC `pct<100`, alignment mode | Partial enforcement | WARN / INFO |
| Local DKIM signer present (opendkim, Exim dkim, rspamd) | Unsigned mail scores worse | WARN |
| Domain not on DBL / SURBL / URIBL | Listed domains are blocked by content filters | FAIL |
| Domain age (whois) < 30 days | New domains start with poor reputation | WARN |
| `postmaster@` and `abuse@` accepted | Required by RFC 5321/2142; needed for feedback loops | WARN |
| STARTTLS offered on port 25 | Opportunistic encryption expected by large receivers | FAIL |

## Module 17 - Spoofing, Relay & Spam Protection
| Test | Why it matters | Result |
|------|----------------|--------|
| Open relay probe (RCPT to third party, never DATA) | Open relays get blacklisted within hours | FAIL external / WARN over loopback |
| VRFY / EXPN disabled | Account enumeration | WARN |
| AUTH not advertised before STARTTLS | Cleartext credentials | WARN |
| SPF `-all`, DMARC `p=reject` | Decides whether others can forge your domain | FAIL none/p=none, WARN soft |
| Filter services running (rspamd/spamassassin, clamav, opendkim/opendmarc/policyd-spf) | Inbound spoof/spam/malware defence | WARN each missing |
| Exim ACL: sender verify, HELO verify, DNSBL, SPF/DKIM/DMARC logic, spam & AV hooks, rate limit (Postfix equivalents) | Config-level defence in depth | WARN each missing |
| Submission port: STARTTLS and relay requires auth | Prevents unauthenticated relay | FAIL |
| Auth-failure volume, policy rejections in recent log | Brute force / filter effectiveness | WARN > 500 failures |
| Queue size, frozen messages | Compromised-account / backscatter indicator | FAIL > 500, WARN > 100 |

**Run the relay test from outside.** Exim trusts `127.0.0.1`, so a loopback test cannot prove you are not an open relay.
From another host: `AF_SMTP_HOST=<public-ip> ./af-tools -m 17`.

**Resolver caveat.** Spamhaus refuses queries from large public resolvers; AF Studio treats those answers as
inconclusive. DNS-dependent checks are skipped (INFO) when the resolver is unreachable instead of reporting false failures.

## Fixing common findings
```dns
example.com.          TXT "v=spf1 mx ip4:203.0.113.10 -all"
_dmarc.example.com.   TXT "v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@example.com; adkim=r; aspf=r"
default._domainkey.example.com. TXT "v=DKIM1; k=rsa; p=<public key from opendkim-genkey>"
```
Roll DMARC out `p=none` -> `quarantine` -> `reject` after reading aggregate reports for 2-4 weeks.
PTR is set at your hosting provider: `203.0.113.10 -> mail.example.com`, with `mail.example.com A 203.0.113.10`.

Exim rate limiting example (ACL, `acl_check_rcpt`):
`ratelimit = 100 / 1h / strict / $authenticated_id` -> `defer message = Sending rate exceeded`.
HELO check: `require verify = helo` is too strict for some senders; prefer `warn` + score in rspamd.
