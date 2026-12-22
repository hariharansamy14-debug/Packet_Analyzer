# Packet Analyzer

A browser-based packet decoder for raw Ethernet frames. The server supports Ethernet, IPv4, TCP, UDP, and ICMP parsing and optionally stores analyzed packets in MySQL.

## Deployed link
http://lucky-pegasus-f94c46.netlify.app

## Run locally

```powershell
npm install
npm start
```

Open http://localhost:3000.

## Database (optional)

Packet analysis works without MySQL. To enable saving, create a MySQL database and configure:

```text
DB_HOST=localhost
DB_PORT=3306
DB_USER=root
DB_PASSWORD=your-password
DB_NAME=packet_analyser
```

The server creates the `analyzed_packets` table automatically when the database is available.

## Tests

```powershell
npm test
```
