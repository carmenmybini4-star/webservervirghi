const express = require("express");
const path = require("path");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const fs = require("fs");

const app = express();
const PORT = process.env.PORT || 3000;
const recentLogs = [];
const MAX_LOGS = 100;
const logFile = path.join(__dirname, "logs", "security.log");
fs.mkdirSync(path.dirname(logFile), { recursive: true });

// Menyembunyikan identitas Express
app.disable("x-powered-by");

// Security headers
app.use(helmet());

// Membatasi permintaan
app.use(rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 100,
    standardHeaders: "draft-7",
    legacyHeaders: false,
    message: "Terlalu banyak permintaan."
}));

// Pemantauan aktivitas server
app.use((req, res, next) => {
    const start = Date.now();

    res.on("finish", () => {
        const waktu = new Date().toISOString();
        const catatan = {
            waktu,
            metode: req.method,
            halaman: req.path,
            status: res.statusCode,
            durasi: Date.now() - start + "ms"
        };
recentLogs.unshift(catatan);

if (recentLogs.length > MAX_LOGS) {
    recentLogs.pop();
}
        const baris = JSON.stringify(catatan) + "\n";

        fs.appendFile(logFile, baris, (err) => {
            if (err) {
                console.error("Gagal menyimpan log keamanan.");
            }
        });

        console.log("[VIRGHI SECURITY]", baris.trim());
    });

    next();
});

// API log internal dengan perlindungan token
app.get("/internal/logs", (req, res) => {
    const crypto = require("crypto");
    const token = process.env.LOG_ACCESS_TOKEN;
    const auth = req.headers.authorization || "";

    if (!token || !auth.startsWith("Bearer ")) {
        return res.status(401).json({
            error: "Akses ditolak"
        });
    }

    const receivedToken = auth.slice(7);

    const a = Buffer.from(receivedToken);
    const b = Buffer.from(token);

    if (
        a.length !== b.length ||
        !crypto.timingSafeEqual(a, b)
    ) {
        return res.status(403).json({
            error: "Token tidak valid"
        });
    }

    res.json({
        logs: recentLogs
    });
});
// Hanya menerima GET dan HEAD
app.use((req, res, next) => {
    if (!["GET", "HEAD"].includes(req.method)) {
        return res.status(405).send("Metode tidak diizinkan.");
    }
    next();
});

// Pemberitahuan keamanan
app.get("/keamanan", (req, res) => {
    res.send(`
        <html lang="id">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Virghi Security</title>
        </head>
        <body style="background:#071426;color:white;font-family:Arial;text-align:center;padding:50px 20px">
            <h1>🔐 VIRGHI SECURITY</h1>
            <h2>Web server ini sudah dilindungi oleh keamanan siber.</h2>
            <p>Sistem perlindungan Virghi Learning aktif.</p>
            <a href="/" style="color:#38bdf8">Kembali ke website</a>
        </body>
        </html>
    `);
});

// Dashboard keamanan khusus localhost
app.get("/virghi-admin", (req, res) => {
    const ip = req.socket.remoteAddress;

    if (
        ip !== "127.0.0.1" &&
        ip !== "::1" &&
        ip !== "::ffff:127.0.0.1"
    ) {
        return res.status(403).send("Akses ditolak.");
    }

    fs.readFile(logFile, "utf8", (err, data) => {
        const logs = err ? [] : data
            .split("\n")
            .filter(Boolean)
            .slice(-100)
            .map(line => {
                try {
                    return JSON.parse(line);
                } catch {
                    return null;
                }
            })
            .filter(Boolean)
            .reverse();
const esc = value => String(value).replace(/[&<>"']/g, c => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
}[c]));
        const total = logs.length;
        const berhasil = logs.filter(x => x.status >= 200 && x.status < 400).length;
        const gagal = logs.filter(x => x.status >= 400).length;

        res.send(`
            <!DOCTYPE html>
            <html lang="id">
            <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1">
                <title>Virghi Security Dashboard</title>
                <style>
                    body {
                        background: #071426;
                        color: white;
                        font-family: Arial;
                        padding: 20px;
                    }
                    h1 { color: #38bdf8; }
                    .card {
                        background: #10243d;
                        padding: 18px;
                        margin: 12px 0;
                        border-radius: 12px;
                    }
                    .angka { font-size: 28px; font-weight: bold; }
                    table {
                        width: 100%;
                        border-collapse: collapse;
                    }
                    td, th {
                        padding: 10px;
                        border-bottom: 1px solid #345;
                        text-align: left;
                    }
                    .tabel { overflow-x: auto; }
                </style>
            </head>
            <body>
                <h1>🔐 VIRGHI SECURITY</h1>
                <p>Dashboard pemantauan Web server Virghi</p>

                <div class="card">
                    <h3>Status Server</h3>
                    <p style="color:#4ade80">● SERVER AKTIF</p>
                </div>

                <div class="card">
                    <h3>Total Aktivitas Terbaru</h3>
                    <div class="angka">${total}</div>
                </div>

                <div class="card">
                    <h3>Permintaan Berhasil</h3>
                    <div class="angka">${berhasil}</div>
                </div>

                <div class="card">
                    <h3>Permintaan Gagal</h3>
                    <div class="angka">${gagal}</div>
                </div>

                <div class="card">
                    <h3>Riwayat Aktivitas Terbaru</h3>
                    <div class="tabel">
                    <table>
                        <tr>
                            <th>Waktu</th>
                            <th>Halaman</th>
                            <th>Status</th>
                        </tr>
                        ${logs.map(x => `
                            <tr>
                                <td>${esc(x.waktu)}</td>
<td>${esc(x.halaman)}</td>
<td>${esc(x.status)}</td>
                            </tr>
                        `).join("")}
                    </table>
                    </div>
                </div>
            </body>
            </html>
        `);
    });
});
// Website utama
app.use(express.static(path.join(__dirname, "public")));

// Halaman tidak ditemukan
app.use((req, res) => {
    res.status(404).send("Halaman tidak ditemukan.");
});

// Menjalankan server
app.listen(PORT, "0.0.0.0", () => {
    console.log("================================");
    console.log("     VIRGHI WEB SERVER");
    console.log("================================");
    console.log("Perlindungan keamanan aktif");
    console.log("Pemantauan aktivitas aktif");
    console.log(`Server aktif di port ${PORT}`);
});
