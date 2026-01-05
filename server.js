const raw = require("raw-socket");
const fs = require("node:fs");
const path = require("node:path");

const socket = raw.createSocket({ protocol: raw.Protocol.ICMP });
const icmpLogPath = path.join(__dirname, "icmp_log.jsonl");
console.log("Listening for ICMP (echo requests) on 0.0.0.0 ...");

socket.on("message", (_buffer, source) => {
	console.log("ICMP from", source);
	const entry = { ip: source, ts: new Date().toISOString() };
	fs.appendFile(icmpLogPath, JSON.stringify(entry) + "\n", (err) => {
		if (err) console.error("Log write failed:", err.message);
	});
});

socket.on("error", (err) => {
	console.error("Socket error:", err.message);
});

socket.on("close", () => {
	console.log("Socket closed");
});

const keepAlive = setInterval(() => {}, 1 << 30);

process.on("SIGINT", () => {
	clearInterval(keepAlive);
	try {
		socket.close();
	} catch (_) {}
	process.exit(0);
});
