# Filtering DNS Forwarder with DNS-over-HTTPS

***Filtering DNS Forwarder*** is a DNS forwarder in Python that listens on UDP port 53. Queries for domains on a deny list are answered with a forged `NXDOMAIN`; all other queries are forwarded to an upstream resolver, either over classic UDP or over DNS-over-HTTPS (DoH, RFC 8484). Every query is logged as `domain type ALLOW|DENY`.

- **Course:** CSCI 6760 Computer Networks, University of Georgia (UGA), Fall 2022 (Project 3), part of my M.S. in Computer Science
- **Stack:** Python, Scapy, `requests`, UDP sockets
- **Team:** two people

## How it works

```mermaid
flowchart LR
    C[Client, for example dig] -- "DNS query, UDP 53" --> F[dns_forwarder.py]
    F --> P["Parse the query with Scapy:<br/>name, type, id"]
    P --> D{Name on the deny list?}
    D -- yes --> N["Forge an NXDOMAIN reply<br/>with the same id and question"]
    D -- no --> U{Upstream}
    U -- "-d" --> R["Resolver over UDP 53"]
    U -- "--doh / --doh_server" --> H["DoH server, HTTPS GET<br/>/dns-query?dns=base64url"]
    R --> A[Relay the answer]
    H --> A
    N --> C
    A --> C
    P --> L[("Log: domain type ALLOW or DENY")]
```

1. The forwarder receives the raw bytes of a query and reads the question section with Scapy (`DNS`, `DNSQR`): the domain name, the query type and the 16-bit id.
2. The name is compared with the deny list, one domain per line.
3. A denied name gets a forged reply: same id, same question, the response flag set and the reply code `NXDOMAIN` (3). The client believes the name does not exist.
4. An allowed name is forwarded unchanged, either to a resolver over UDP, or to a DoH server as described in RFC 8484: an HTTPS `GET` to `/dns-query` with the DNS message base64url-encoded, without padding, in the `dns` parameter.
5. The upstream answer goes back to the client as it came, and one line is appended to the log.

## Run it

Needs Python 3 and the right to bind port 53 (root on Linux and macOS).

```bash
pip install -r requirements.txt

# forward allowed names to a resolver over UDP
sudo python dns_forwarder.py -d 1.1.1.1 -f deny_list.example.txt -l queries.log

# or forward them over DNS-over-HTTPS (default server 8.8.8.8)
sudo python dns_forwarder.py --doh -f deny_list.example.txt -l queries.log

# or choose the DoH server
sudo python dns_forwarder.py --doh_server 1.1.1.1 -f deny_list.example.txt -l queries.log
```

| Option | Meaning |
|---|---|
| `-d DST_IP` | Upstream resolver, reached over UDP port 53. |
| `--doh` | Use the default DoH server (8.8.8.8). |
| `--doh_server IP` | Use this DoH server. |
| `-f DENY_LIST_FILE` | File with the domain names to block, one per line. Required. |
| `-l LOG_FILE` | Append-only log of every query. |
| `--listen IP` | Address to listen on. Default: all interfaces. |

Then, from another terminal:

```bash
dig @127.0.0.1 example.com
dig @127.0.0.1 ads.example.com
```

## Example session

Four queries against a forwarder started with `-d 1.1.1.1` and the example deny list.

What the client sees:

```
example.com            NOERROR   104.20.23.154, 172.66.147.243
ads.example.com        NXDOMAIN
www.uga.edu            NOERROR   d3ryuyg07tle9a.cloudfront.net., 99.84.132.38, 99.84.132.2, ...
tracker.example.net    NXDOMAIN
```

The blocked query in full, as `dig` prints it. The answer carries the query's id and question, no records, and comes back in 0 ms because the forwarder writes it itself:

```
$ dig @127.0.0.1 ads.example.com +tries=1 +time=5
;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 55247
;; flags: qr rd ra; QUERY: 1, ANSWER: 0, AUTHORITY: 0, ADDITIONAL: 0

;; QUESTION SECTION:
;ads.example.com.		IN	A

;; Query time: 0 msec
;; SERVER: 127.0.0.1#53(127.0.0.1) (UDP)
;; MSG SIZE  rcvd: 33
```

What the forwarder prints:

```
[SERVER started] Server is listening on UDP 127.0.0.1:53

Checking if URL example.com entered is allowed using file: deny_list.example.txt
Given URL example.com is allowed
This entry would be added to the log file : example.com A ALLOW
Query would be forwarded to the DNS server : 1.1.1.1
[CLIENT started] UDP client socket has been created.
Sending DNS request message to the DNS resolver.
Sending DNS response to the DIG client : ('127.0.0.1', 61087)

Checking if URL ads.example.com entered is allowed using file: deny_list.example.txt
Given URL ads.example.com is not allowed
This entry would be added to the log file : ads.example.com A DENY
Since given domain name is not allowed, creating and sending forged DNS response to the client.
Sending DNS response to the DIG client : ('127.0.0.1', 61089)
```

The log file afterwards:

```
example.com A ALLOW
ads.example.com A DENY
www.uga.edu A ALLOW
tracker.example.net A DENY
```

The same allowed query with `--doh` instead of `-d 1.1.1.1`. The client sees the same answer; only the road to the resolver changes:

```
Checking if domain name example.com entered is allowed using file: deny_list.example.txt
Given URL example.com is allowed
This entry would be added to the log file : example.com A ALLOW
Query would be forwarded to DoH resolver : 8.8.8.8
[CLIENT started] TCP client socket has been created.
Final DoH request URL is : https://8.8.8.8:443/dns-query?dns=nt8BAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE
Sending HTTPS request message to the DoH resolver.
Response received from DoH resolver. Status code: 200
Sending DNS response to the DIG client : ('127.0.0.1', 33129)
```

## Key takeaways

- The DNS wire format, learned by parsing queries and extracting the question section.
- A reply is matched to its query by the 16-bit id and the question, so a forged answer has to copy both and set the response flag, or the client drops it.
- DNS-over-HTTPS carries the same DNS message inside an HTTPS request, base64url-encoded because it travels in a URL.
- Working with two sockets at once: one serves the clients, the other talks to the resolver.

## Limits

- One query is handled at a time, and answers are not cached.
- UDP only on the client side: no DNS over TCP, so very large answers are not supported.
- If the upstream does not answer, the query is not retried.
