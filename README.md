# Kyanet Lens

A browser extension that underlines IP addresses and domains on any page. Click one and a small card shows network, location, DNS, registration and threat info from free public sources. Works in Chrome (and other Chromium browsers) and Firefox 121+.

![card](docs/card.png)

## What it does

- Finds public IPv4, IPv6 and domain names in page text, including content added later. Private ranges, file names like `app.js` and version numbers are ignored.
- Does nothing until you click. No lookups happen in the background.
- IP card: network and ASN, RPKI status, location, ISP, reverse DNS, abuse contact, Tor exit and Feodo botnet lists, GreyNoise tag, OTX pulse count, and an estimated threat label.
- Domain card: A, AAAA, NS, MX, SPF, registrar and dates, OTX pulse count.
- A VirusTotal button that asks only when you press it, with your own API key.
- Dark card, no analytics, no accounts.

## Install (unpacked)

Chrome, Edge, Brave: open `chrome://extensions`, switch on Developer mode, choose "Load unpacked" and pick this folder.

Firefox: open `about:debugging#/runtime/this-firefox`, choose "Load Temporary Add-on" and pick `manifest.json`. (Not yet tested in Firefox by the author, only in Chrome. Reports welcome.)

Options (toolbar icon): turn underlining off, list sites to skip, add optional VirusTotal and GreyNoise keys.

## What leaves your browser

Page text is scanned locally and never sent anywhere. When you click an item, only that IP or domain goes to these sources, straight from your browser:

| Data | Source |
| --- | --- |
| ASN, prefix, RPKI, abuse contact | RIPEstat (stat.ripe.net) |
| Location, ISP | ipwho.is |
| DNS and reverse DNS | Cloudflare DNS over HTTPS |
| Domain registration | RDAP through rdap.org |
| Tor exit list | check.torproject.org (list downloaded, checked locally) |
| Botnet C2 list | feodotracker.abuse.ch (list downloaded, checked locally) |
| Scanner tag | GreyNoise Community API |
| Pulse count | AlienVault OTX |
| Engine verdicts | VirusTotal, only on button press with your key |

Answers are cached in memory for between 15 minutes and 24 hours. The free sources have rate limits, so a card may say "rate limited, try later". The threat label is an estimate and a clean result is not a guarantee. Be kind to the free services and follow their terms.

## Develop

```
npm test        # detection tests, no network
npm run zip     # build kyanet-lens.zip for a store upload
```

Files: `src/detect.js` (finding IPs and domains), `src/content.js` (underline and card), `src/background.js` (lookups), `src/options.*` (settings).

MIT licensed.
