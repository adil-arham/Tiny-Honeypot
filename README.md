# tiny-honeypot
# Tiny Honeypot

A small login honeypot in Python (standard library only). It shows a fake
login prompt, records every attempt, and always says "Login incorrect".

## How it works

```mermaid
flowchart LR
    A[Client] -->|connects| B[Fake login prompt]
    B -->|username + password| C[(honeypot.log)]
    B -->|always| D[Login incorrect]
    C --> E[report.py summary]
```

## Run

```bash
python honeypot.py                 # listens on 127.0.0.1:2323
nc 127.0.0.1 2323                  # in a second terminal
python report.py                   # summary of the log
python -m unittest discover -s tests -t .
```

## Safety design

- No shell and no command execution
- Listens on localhost unless you pass `--host`
- Limits on line length, idle time and simultaneous clients
- Control characters are removed before logging

## Responsible use

Run it only on machines and networks you own or have permission to use.
The log holds IP addresses and whatever people type, including real
passwords typed by mistake, so keep it private. It is in `.gitignore`.

## Ideas for later

- Log rotation
- Alerts after repeated attempts from one IP
- Charts of attempts over time
